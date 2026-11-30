package vmremote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/kjelly/pilot/internal/childproc"
	"github.com/kjelly/pilot/internal/config"
	"github.com/kjelly/pilot/internal/vmtarget"
)

// Client sends requests to the worker on one remote host. Its methods are
// safe for concurrent use; at most Remote.MaxParallel requests are in
// flight at a time.
type Client struct {
	// Remote is the validated remote; an empty RemoteDataDir is resolved
	// from the remote $HOME by EnsureWorker.
	Remote config.ResolvedRemote
	// SSH is the ssh program; "" is "ssh".
	SSH string
	// Executable returns the binary uploaded as the worker; nil is
	// os.Executable.
	Executable func() (string, error)
	// Stderr receives the remote side's stderr (the worker's progress and
	// diagnostics, ssh's own messages); nil is os.Stderr.
	Stderr io.Writer

	semOnce sync.Once
	sem     chan struct{}

	mu      sync.Mutex
	worker  string // remote path of the worker binary, once prepared
	dataDir string // remote data dir, once resolved
}

// NewClient returns a Client for r.
func NewClient(r config.ResolvedRemote) *Client {
	return &Client{Remote: r}
}

// TransportError is a request that got no valid response: ssh failed, the
// remote host or the worker did not answer, the answer was not one
// response, or the request timed out. For an operation that changes the
// remote host the result is unknown, and the error says how to find out.
type TransportError struct {
	Remote string
	Op     string
	Reason string
	// Stderr is the end of what ssh and the worker wrote to stderr.
	Stderr string
	// NotSent: no ssh was started for the request, so nothing reached the
	// remote host (a signal had already ended pilot's requests).
	NotSent bool
}

func (e *TransportError) Error() string {
	msg := fmt.Sprintf("remote %s: %s: %s", e.Remote, e.Op, e.Reason)
	if e.Stderr != "" {
		msg += ": " + e.Stderr
	}
	if e.Unknown() {
		msg += fmt.Sprintf("; the result is unknown: run `pilot vm-target list --remote %s` to see what the remote host has", e.Remote)
	}
	return msg
}

// Unknown reports whether the operation may have changed the remote host.
func (e *TransportError) Unknown() bool { return !e.NotSent && mutatingOps[e.Op] }

// RemoteError is a request the worker ran and reported as failed.
type RemoteError struct {
	Remote  string
	Op      string
	Kind    string
	Message string
}

func (e *RemoteError) Error() string {
	return fmt.Sprintf("remote %s: %s", e.Remote, e.Message)
}

// Is lets errors.Is see a remote not_found as vmtarget.ErrNotFound and a
// remote uuid_mismatch as vmtarget.ErrUUIDMismatch.
func (e *RemoteError) Is(target error) bool {
	return e.Kind == KindNotFound && target == vmtarget.ErrNotFound ||
		e.Kind == KindUUIDMismatch && target == vmtarget.ErrUUIDMismatch
}

// Do runs one operation on the remote host and returns the worker's
// successful response. A worker-reported failure is a *RemoteError, a
// missing or invalid response a *TransportError.
func (c *Client) Do(ctx context.Context, op, name string, args any) (*Response, error) {
	if err := c.EnsureWorker(ctx); err != nil {
		return nil, err
	}
	req := Request{V: ProtocolVersion, Op: op, Name: name}
	if args != nil {
		raw, err := json.Marshal(args)
		if err != nil {
			return nil, fmt.Errorf("vmremote: encode the args of %s: %w", op, err)
		}
		req.Args = raw
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("vmremote: encode the request: %w", err)
	}
	if len(body) > MaxRequestBytes {
		return nil, fmt.Errorf("vmremote: the %s request is %d bytes, more than the %d a worker accepts", op, len(body), MaxRequestBytes)
	}
	release, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	c.mu.Lock()
	worker, dataDir := c.worker, c.dataDir
	c.mu.Unlock()
	script := "exec " + worker + " vm-target worker --state-dir " + dataDir + "/state --vm-dir " + c.Remote.VMDir
	info := runInfo{op: op, name: name}
	switch a := args.(type) {
	case TagArgs:
		info.tag = a.Tag
	case *TagArgs:
		info.tag = a.Tag
	}
	res := c.run(ctx, info, bytes.NewReader(body), MaxResponseBytes, script)
	return c.classify(op, res)
}

// classify turns one worker run into its response or error (spec §4.4).
func (c *Client) classify(op string, res runResult) (*Response, error) {
	transport := func(reason string) error {
		return &TransportError{Remote: c.Remote.ID, Op: op, Reason: reason, Stderr: res.stderrTail}
	}
	switch {
	case res.notSent != nil:
		err := transport(res.notSent.Error()).(*TransportError)
		err.NotSent = true
		return nil, err
	case res.interrupted != nil:
		return nil, transport("interrupted by " + signalName(res.interrupted))
	case res.timedOut:
		return nil, transport(fmt.Sprintf("no response within %s", c.requestTimeout()))
	case res.startErr != nil:
		return nil, transport("start ssh: " + res.startErr.Error())
	case res.exitCode == 255:
		return nil, transport("ssh failed (exit 255)")
	case res.exitCode != 0:
		return nil, transport(fmt.Sprintf("the worker exited %d without a response", res.exitCode))
	case res.overflow:
		return nil, transport(fmt.Sprintf("the response exceeds %d bytes", MaxResponseBytes))
	}
	var resp Response
	if err := decodeStrict(res.stdout, &resp); err != nil {
		return nil, transport("the worker's stdout is not exactly one response (" + err.Error() + ")")
	}
	switch {
	case resp.V != ProtocolVersion:
		return nil, transport(fmt.Sprintf("response protocol version %d, want %d", resp.V, ProtocolVersion))
	case resp.OK && resp.Error != nil, !resp.OK && resp.Error == nil:
		return nil, transport("the response's ok and error disagree")
	case !resp.OK:
		return nil, &RemoteError{Remote: c.Remote.ID, Op: op, Kind: resp.Error.Kind, Message: resp.Error.Message}
	}
	return &resp, nil
}

func (c *Client) acquire(ctx context.Context) (func(), error) {
	c.semOnce.Do(func() {
		n := c.Remote.MaxParallel
		if n < 1 {
			n = 1
		}
		c.sem = make(chan struct{}, n)
	})
	select {
	case c.sem <- struct{}{}:
		return func() { <-c.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// runResult is one ssh run.
type runResult struct {
	stdout     []byte
	overflow   bool
	stderrTail string
	exitCode   int
	timedOut   bool
	startErr   error
	// interrupted is the signal that ended this ssh; notSent the reason no
	// ssh was started (a signal had ended pilot's requests): see interrupt.go.
	interrupted os.Signal
	notSent     error
}

// sshArgs is the ssh argv that runs script under `sh -c` on the remote host:
// the remote login shell may be any shell, and sh gives the script one
// meaning. script holds only fixed text, validated paths and hex digests;
// it must not contain a single quote.
func (c *Client) sshArgs(script string) []string {
	if strings.Contains(script, "'") {
		panic("vmremote: a remote script must not contain a single quote: " + script)
	}
	return []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=20",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=4",
		c.Remote.SSHHost,
		"--",
		"sh -c '" + script + "'",
	}
}

// run runs script on the remote host with stdin, bounded by the remote's
// request timeout; ssh and everything it started are killed when it ends.
// info names the request for the line printed when a signal interrupts it.
func (c *Client) run(ctx context.Context, info runInfo, stdin io.Reader, maxStdout int, script string) runResult {
	ctx, cancel := context.WithTimeout(ctx, c.requestTimeout())
	defer cancel()
	ssh := c.SSH
	if ssh == "" {
		ssh = "ssh"
	}
	cmd := exec.CommandContext(ctx, ssh, c.sshArgs(script)...)
	childproc.Isolate(cmd)
	cmd.Stdin = stdin
	stdout := &limitedBuffer{max: maxStdout}
	tail := &tailBuffer{max: 2048}
	cmd.Stdout = stdout
	cmd.Stderr = io.MultiWriter(c.errOut(), tail)
	in, err := guard.start(c, info, cmd)
	if err != nil {
		var ns *errNotSent
		if errors.As(err, &ns) {
			<-ns.handled
			return runResult{notSent: ns}
		}
		return runResult{startErr: childproc.Cause(ctx, err)}
	}
	err = cmd.Wait()
	sig, handled := guard.end(in)
	res := runResult{stdout: stdout.buf.Bytes(), overflow: stdout.overflow, stderrTail: tail.String()}
	if sig != nil {
		// pilot is about to be ended with sig: do not let anything that
		// depends on this result (an exit status) get there first.
		<-handled
		res.interrupted = sig
		return res
	}
	if ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		res.timedOut = true
		return res
	}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		res.exitCode = exitErr.ExitCode()
	default:
		res.startErr = childproc.Cause(ctx, err)
	}
	return res
}

// limitedBuffer keeps at most max bytes and records that more arrived.
type limitedBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); len(p) > room {
		if room > 0 {
			b.buf.Write(p[:room])
		}
		b.overflow = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.max:]...)
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.buf))
}

// requestTimeout bounds one ssh run.
func (c *Client) requestTimeout() time.Duration {
	if c.Remote.RequestTimeout > 0 {
		return c.Remote.RequestTimeout
	}
	return config.DefaultRemoteRequestTimeout
}
