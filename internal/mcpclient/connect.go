package mcpclient

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kjelly/pilot/internal/mcpwire"
)

// maxPreReadyNoise bounds what may precede the ready line (for example
// output from the remote login shell's startup files).
const maxPreReadyNoise = 64 << 10

// sshBinary is the ssh client; a variable so tests can point at a stub.
var sshBinary = "ssh"

// Options is one pilot-mcp invocation against one profile.
type Options struct {
	ProfileName   string
	Profile       Profile
	Image         string // --image; overrides Profile.Target.Image
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
	CacheDir      string
	StatePath     string
	ClientVersion string
	ClientUser    string
	// RawGrant is --raw-grant: the id of the one-use grant a raw session
	// claims. A raw profile needs it; any other profile refuses it.
	RawGrant string
}

func (o *Options) image() (string, error) {
	img := o.Image
	if img == "" {
		img = o.Profile.Target.Image
	}
	if img == "" {
		return "", &Error{Code: CodeProfileInvalid, Msg: "no image: set target.image in the profile or pass --image <repository>:<tag>"}
	}
	if err := ValidateImage(img); err != nil {
		return "", &Error{Code: CodeProfileInvalid, Msg: "--image: " + err.Error()}
	}
	return img, nil
}

// checkRawGrant ties --raw-grant to the profile's mode: a raw profile needs
// a well-formed grant id, and a profile of any other mode must not be given
// one (it would be ignored, which hides a mistake). It runs before Git, SSH
// or the snapshot, so a refusal costs nothing on the deploy node.
func (o *Options) checkRawGrant() error {
	if o.Profile.Mode != mcpwire.ModeRaw {
		if o.RawGrant != "" {
			return &Error{Code: CodeProfileInvalid, Msg: fmt.Sprintf("--raw-grant needs a profile with mode %s; this profile's mode is %s", mcpwire.ModeRaw, o.Profile.Mode)}
		}
		return nil
	}
	switch {
	case o.RawGrant == "":
		return &Error{Code: CodeProfileInvalid, Msg: "a raw profile needs --raw-grant <grant id>: a raw session is authorized by a one-use grant the deploy node holds, never by the profile"}
	case !mcpwire.ValidGrantID(o.RawGrant):
		return &Error{Code: CodeProfileInvalid, Msg: "--raw-grant must be a grant id (32 lowercase hexadecimal characters)"}
	}
	return nil
}

// rawStartupHint adds what to do when a raw session fails with a code an
// image from before raw mode gives: it rejects --mode raw or --raw-grant as
// an unknown flag or value (COMMAND_INVALID).
func rawStartupHint(o *Options, err *Error) *Error {
	if o.Profile.Mode != mcpwire.ModeRaw || err == nil || err.RemoteCode != mcpwire.CodeCommandInvalid {
		return err
	}
	hinted := *err
	hinted.Msg += " (the deploy node's image may not support raw mode; run pilot-mcp doctor, which reports the modes the image serves)"
	return &hinted
}

func (o *Options) sshConfig() (string, error) {
	if o.Profile.Target.SSHConfig == "" {
		return "", nil
	}
	return ExpandHome(o.Profile.Target.SSHConfig)
}

// tailBuffer forwards writes and keeps the last max bytes, so the remote's
// error line can be parsed after ssh exits.
type tailBuffer struct {
	mu  sync.Mutex
	out io.Writer
	buf []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	if t.out != nil {
		if _, err := t.out.Write(p); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}

// sshProc is one running `ssh <host> '<docker run …>'`.
type sshProc struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	pipe   io.ReadCloser // ssh's stdout, under stdout
	stdout *bufio.Reader
	stderr *tailBuffer

	waitOnce sync.Once
	exit     int
	reaped   atomic.Bool
	killOnce sync.Once
}

func startSSH(o *Options, argv []string, withStdin bool) (*sshProc, error) {
	remote, err := shellJoin(argv)
	if err != nil {
		return nil, &Error{Code: CodeProfileInvalid, Msg: err.Error()}
	}
	cfg, err := o.sshConfig()
	if err != nil {
		return nil, &Error{Code: CodeProfileInvalid, Msg: err.Error()}
	}
	cmd := exec.Command(sshBinary, sshArgs(o.Profile, cfg, remote)...)
	isolate(cmd)
	p := &sshProc{cmd: cmd, stderr: &tailBuffer{out: o.Stderr, max: 64 << 10}}
	cmd.Stderr = p.stderr
	if withStdin {
		if p.stdin, err = cmd.StdinPipe(); err != nil {
			return nil, err
		}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	p.pipe = stdout
	p.stdout = bufio.NewReaderSize(stdout, 64<<10)
	if err := cmd.Start(); err != nil {
		return nil, &Error{Code: CodeSSHFailed, Msg: "start ssh: " + err.Error()}
	}
	return p, nil
}

// wait reaps ssh once its stdout is drained and returns its exit status.
// It may be called more than once.
func (p *sshProc) wait() int {
	p.waitOnce.Do(func() {
		err := p.cmd.Wait()
		var exitErr *exec.ExitError
		switch {
		case err == nil, errors.Is(err, exec.ErrWaitDelay):
			p.exit = 0 // ErrWaitDelay: ssh succeeded; a helper kept a pipe open
		case errors.As(err, &exitErr) && exitErr.ExitCode() >= 0:
			p.exit = exitErr.ExitCode()
		default:
			p.exit = 255
		}
		p.reaped.Store(true)
	})
	return p.exit
}

// waitCtx is wait that observes ctx: ssh may keep running after its stdout
// closed (a remote that closed its descriptors, or a dropped connection
// waiting for the exit status), so a signal kills it instead of waiting.
func (p *sshProc) waitCtx(ctx context.Context) (int, error) {
	done := make(chan int, 1)
	go func() { done <- p.wait() }()
	select {
	case exit := <-done:
		return exit, nil
	case <-ctx.Done():
		p.kill()
		return 0, ctx.Err()
	}
}

// kill ends ssh and every helper in its process group, closes its stdout
// (a helper that left the group may still hold it) and reaps it. It may be
// called more than once; it does not signal once ssh has been reaped.
func (p *sshProc) kill() {
	p.killOnce.Do(func() {
		if !p.reaped.Load() {
			_ = killGroup(p.cmd)
		}
		_ = p.pipe.Close()
	})
	p.wait()
}

// readAll reads ssh's stdout to EOF, at most limit bytes. When ctx ends
// first it kills ssh (kill), which unblocks the read, and returns
// ctx.Err().
func (p *sshProc) readAll(ctx context.Context, limit int64) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(p.stdout, limit))
		done <- result{data, err}
	}()
	select {
	case r := <-done:
		return r.data, r.err
	case <-ctx.Done():
		p.kill()
		<-done
		return nil, ctx.Err()
	}
}

// stop closes ssh's stdin, gives the remote 5 seconds to end, then kills
// ssh's process group.
func (p *sshProc) stop() {
	if p.stdin != nil {
		p.stdin.Close()
	}
	exited := make(chan struct{})
	go func() {
		p.wait()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		p.kill()
		<-exited
	}
}

// readReady reads lines until the ready line, forwarding anything before
// it to stderr. It fails after maxPreReadyNoise bytes or at EOF.
func readReady(r *bufio.Reader, stderr io.Writer) (mcpwire.Ready, error) {
	var noise int
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		noise += len(chunk)
		if errors.Is(err, bufio.ErrBufferFull) {
			if noise > maxPreReadyNoise {
				return mcpwire.Ready{}, fmt.Errorf("no ready line within %d bytes", maxPreReadyNoise)
			}
			continue
		}
		if err != nil {
			return mcpwire.Ready{}, err
		}
		text := string(line)
		line = nil
		if strings.HasPrefix(text, mcpwire.ReadyPrefix) {
			return mcpwire.ParseReady(text)
		}
		fmt.Fprintf(stderr, "pilot-mcp: remote output before the session started: %s", text)
		if noise > maxPreReadyNoise {
			return mcpwire.Ready{}, fmt.Errorf("no ready line within %d bytes", maxPreReadyNoise)
		}
	}
}

// startSession runs everything up to a verified ready line: resolve Git,
// build the snapshot, start the container over SSH, send the snapshot,
// and check the ready line against the profile.
func startSession(ctx context.Context, o *Options) (*sshProc, mcpwire.Ready, *Snapshot, error) {
	return startTracked(ctx, o, &Startup{Elapsed: map[string]int64{}})
}

func startTracked(ctx context.Context, o *Options, trace *Startup) (*sshProc, mcpwire.Ready, *Snapshot, error) {
	trace.step("image")
	if err := o.checkRawGrant(); err != nil {
		return nil, mcpwire.Ready{}, nil, err
	}
	image, err := o.image()
	if err != nil {
		return nil, mcpwire.Ready{}, nil, err
	}
	trace.step("git_cache")
	repo, err := openGitCache(ctx, o.CacheDir, o.Profile.Source.URL, o.Profile.gitTimeout())
	if err != nil {
		return nil, mcpwire.Ready{}, nil, &Error{Code: CodeGitFailed, Msg: "git cache: " + err.Error()}
	}
	trace.step("git_resolve")
	commit, err := trace.resolve(ctx, func(ctx context.Context) (string, error) { return repo.resolve(ctx, o.Profile.Source.Ref) })
	if err != nil {
		return nil, mcpwire.Ready{}, nil, err
	}
	trace.step("snapshot")
	snap, err := buildSnapshot(ctx, repo, o.Profile.Source, commit, o.Profile.Target.Env, o.ClientVersion, o.ClientUser)
	if err != nil {
		return nil, mcpwire.Ready{}, nil, err
	}
	for _, p := range snap.Removed {
		fmt.Fprintf(o.Stderr, "pilot-mcp: not sent (provided by the deploy node or reserved): %s\n", p)
	}

	trace.step("ssh_spawn")
	// Nothing below retries or restarts the session: a raw grant is used up
	// the moment the deploy node claims it, so a second ssh could never
	// succeed and must not even be tried.
	proc, err := startSSH(o, sessionCommand(o.Profile.Target, image, o.Profile.Mode, o.RawGrant), true)
	if err != nil {
		return nil, mcpwire.Ready{}, nil, err
	}
	trace.step("remote_ready")
	// Write the snapshot while reading stdout, so neither side blocks the
	// other; a remote that rejects early closes its stdin (EPIPE here).
	go func() { _, _ = proc.stdin.Write(snap.Framed) }()

	type readyResult struct {
		ready mcpwire.Ready
		err   error
	}
	got := make(chan readyResult, 1)
	go func() {
		r, err := readReady(proc.stdout, o.Stderr)
		got <- readyResult{r, err}
	}()
	timer := time.NewTimer(o.Profile.startupTimeout())
	defer timer.Stop()
	var res readyResult
	select {
	case res = <-got:
	case <-timer.C:
		proc.stop()
		return nil, mcpwire.Ready{}, nil, &Error{Code: CodeRemoteRuntime, Msg: fmt.Sprintf("no ready line within %s (timeouts.startup_seconds)", o.Profile.startupTimeout())}
	case <-ctx.Done():
		proc.stop()
		return nil, mcpwire.Ready{}, nil, ctx.Err()
	}
	if res.err != nil {
		if !errors.Is(res.err, io.EOF) && !errors.Is(res.err, io.ErrUnexpectedEOF) {
			// The remote is still running (noise overflow or a malformed
			// ready line); waiting would block.
			proc.stop()
			return nil, mcpwire.Ready{}, nil, &Error{Code: CodeRemoteRuntime, Msg: "session did not start: " + res.err.Error()}
		}
		exit, err := proc.waitCtx(ctx)
		if err != nil {
			return nil, mcpwire.Ready{}, nil, err
		}
		if exit != 0 {
			return nil, mcpwire.Ready{}, nil, rawStartupHint(o, remoteFailure(exit, proc.stderr.String()))
		}
		return nil, mcpwire.Ready{}, nil, &Error{Code: CodeRemoteRuntime, Msg: "the remote ended before the session started"}
	}
	r := res.ready
	if r.Mode != o.Profile.Mode || r.Env != o.Profile.Target.Env {
		proc.stop()
		return nil, mcpwire.Ready{}, nil, &Error{Code: CodeRemoteRejected, Msg: fmt.Sprintf("deploy node started a %s session for %s, the profile asks for %s/%s", r.Mode, r.Env, o.Profile.Mode, o.Profile.Target.Env)}
	}
	// o.RawGrant is empty unless the profile is raw, so a session that
	// reports a grant the client did not ask for is refused too.
	if r.RawGrant != o.RawGrant {
		proc.stop()
		return nil, mcpwire.Ready{}, nil, &Error{Code: CodeRemoteRejected, Msg: fmt.Sprintf("deploy node started a session on grant %q, this connection asked for %q", r.RawGrant, o.RawGrant)}
	}
	if err := appendRecord(o.StatePath, Record{
		Time: time.Now().UTC(), Profile: o.ProfileName, Env: r.Env, Image: image, Mode: r.Mode,
		SessionID: r.SessionID, CommitSHA: r.CommitSHA, ContentDigest: r.ContentDigest, RawGrant: r.RawGrant,
	}); err != nil {
		fmt.Fprintf(o.Stderr, "pilot-mcp: warning: could not record the session: %v\n", err)
	}
	fmt.Fprintf(o.Stderr, "pilot-mcp: session %s (%s, %s, commit %s)\n", r.SessionID, r.Mode, r.Env, r.CommitSHA)
	return proc, r, snap, nil
}

// Connect is `pilot-mcp connect`: start the session, then relay the
// agent's stdin and stdout until either side ends. Nothing but MCP bytes
// is ever written to Stdout.
func Connect(ctx context.Context, o *Options) error {
	trace := &Startup{Time: time.Now().UTC(), Profile: o.ProfileName, Elapsed: map[string]int64{}}
	proc, ready, _, err := startTracked(ctx, o, trace)
	trace.SessionID = ready.SessionID
	if saveErr := trace.finish(ctx, o.StatePath, err); saveErr != nil {
		fmt.Fprintln(o.Stderr, "pilot-mcp: could not save startup history")
	}
	if err != nil {
		return err
	}
	go func() {
		_, _ = io.Copy(proc.stdin, o.Stdin)
		proc.stdin.Close()
	}()
	copied := make(chan error, 1)
	go func() {
		// proc.stdout may already hold MCP bytes read past the ready line.
		_, err := io.Copy(o.Stdout, proc.stdout)
		copied <- err
	}()
	select {
	case <-copied:
	case <-ctx.Done():
		proc.stop()
		return ctx.Err()
	}
	exit, err := proc.waitCtx(ctx)
	if err != nil {
		return err
	}
	if exit != 0 {
		return remoteFailure(exit, proc.stderr.String())
	}
	return nil
}

// CurrentUser is the local user name recorded (unverified) in the manifest.
func CurrentUser() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "unknown"
}
