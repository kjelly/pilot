package vmremote

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"

	"github.com/kjelly/pilot/internal/config"
)

// workerPruneDays is how long an uploaded worker binary that is no longer
// the current one stays on the remote host (spec §4.5).
const workerPruneDays = 7

// EnsureWorker makes the controller's own binary runnable as the worker on
// the remote host (spec §4.5): it refuses a remote whose OS or architecture
// differs, resolves the remote data dir, and uploads the binary to
// <data dir>/bin/pilot-<sha256> unless a file with that digest is already
// there. It runs once per Client; a failure is retried by the next call.
func (c *Client) EnsureWorker(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.worker != "" {
		return nil
	}
	fail := func(format string, a ...any) error {
		return fmt.Errorf("remote %s: prepare the worker: %s", c.Remote.ID, fmt.Sprintf(format, a...))
	}
	exe, err := c.executable()
	if err != nil {
		return fail("find this pilot binary: %v", err)
	}
	sum, err := fileSHA256(exe)
	if err != nil {
		return fail("hash %s: %v", exe, err)
	}

	out, err := c.setup(ctx, nil, "uname -sm")
	if err != nil {
		return fail("read the remote platform: %v", err)
	}
	remote := strings.TrimSpace(out)
	if !platformMatches(remote, runtime.GOOS, runtime.GOARCH) {
		return fail("this pilot is %s/%s but the remote host is %q (uname -sm): the worker is this binary, so both must match", runtime.GOOS, runtime.GOARCH, remote)
	}

	dir := c.Remote.RemoteDataDir
	if dir == "" {
		home, err := c.setup(ctx, nil, `printf %s "$HOME"`)
		if err != nil {
			return fail("read the remote $HOME: %v", err)
		}
		dir = strings.TrimRight(home, "/") + "/.local/share/pilot-remote"
		if !config.ValidRemotePath(dir) {
			return fail("the remote $HOME %q makes the data dir %q, which pilot cannot put on a command line; set remote_data_dir", home, dir)
		}
	}
	final := dir + "/bin/pilot-" + sum

	present, err := c.remoteDigest(ctx, final, true)
	if err != nil {
		return fail("check %s: %v", final, err)
	}
	if present != sum {
		if err := c.upload(ctx, exe, dir, final, sum); err != nil {
			return fail("%v", err)
		}
		if got, err := c.remoteDigest(ctx, final, false); err != nil || got != sum {
			return fail("the uploaded %s has digest %q, want %s (%v)", final, got, sum, err)
		}
		// A binary that cannot start there (a different C library, a
		// noexec mount) fails here, with its own message, not on the
		// first request.
		if _, err := c.setup(ctx, nil, final+" version"); err != nil {
			return fail("the uploaded worker does not run on the remote host: %v", err)
		}
		c.prune(ctx, dir, sum)
	}
	c.worker, c.dataDir = final, dir
	return nil
}

// WorkerSHA256 is the digest of the worker binary on the remote host, ""
// before EnsureWorker succeeded.
func (c *Client) WorkerSHA256() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, sum, ok := strings.Cut(c.worker, "/bin/pilot-")
	if !ok {
		return ""
	}
	return sum
}

func (c *Client) executable() (string, error) {
	if c.Executable != nil {
		return c.Executable()
	}
	return os.Executable()
}

// setup runs one preparation script and returns its stdout; any failure,
// including a non-zero exit, is an error carrying the stderr tail.
func (c *Client) setup(ctx context.Context, stdin io.Reader, script string) (string, error) {
	res := c.run(ctx, runInfo{}, stdin, 1<<20, script)
	switch {
	case res.notSent != nil:
		return "", res.notSent
	case res.interrupted != nil:
		return "", fmt.Errorf("interrupted by %s", signalName(res.interrupted))
	case res.timedOut:
		return "", fmt.Errorf("no answer within %s", c.requestTimeout())
	case res.startErr != nil:
		return "", fmt.Errorf("start ssh: %w", res.startErr)
	case res.exitCode == 255:
		return "", fmt.Errorf("ssh failed (exit 255): %s", res.stderrTail)
	case res.exitCode != 0:
		return "", fmt.Errorf("`%s` exited %d: %s", script, res.exitCode, res.stderrTail)
	case res.overflow:
		return "", fmt.Errorf("`%s` printed more than expected", script)
	}
	return string(res.stdout), nil
}

// remoteDigest is the sha256 of path on the remote host, or "" when there
// is no such file. touch marks a present binary as in use, so prune keeps
// it.
func (c *Client) remoteDigest(ctx context.Context, path string, touch bool) (string, error) {
	script := "if [ -f " + path + " ]; then sha256sum " + path + "; fi"
	if touch {
		script = "if [ -f " + path + " ]; then touch -c " + path + " && sha256sum " + path + "; fi"
	}
	out, err := c.setup(ctx, nil, script)
	if err != nil {
		return "", err
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return "", nil
	}
	digest, _, _ := strings.Cut(out, " ")
	if len(digest) != sha256.Size*2 {
		return "", fmt.Errorf("unexpected sha256sum output %q", out)
	}
	return digest, nil
}

// upload copies exe to final through a temporary file in the same directory.
// The final name only ever receives a file whose sha256 is sum: the script
// checks the digest of what arrived before it renames, so a stream that was
// cut (the ssh was killed, the connection dropped: sshd closes stdin and cat
// sees a clean EOF) leaves nothing at the final name, and the temporary file
// is removed.
func (c *Client) upload(ctx context.Context, exe, dir, final, sum string) error {
	f, err := os.Open(exe)
	if err != nil {
		return fmt.Errorf("open %s: %w", exe, err)
	}
	defer f.Close()
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	tmp := dir + "/bin/.pilot-upload-" + sum[:12] + "-" + hex.EncodeToString(nonce)
	script := uploadScript(dir, tmp, final, sum)
	if _, err := c.setup(ctx, f, script); err != nil {
		if _, rmErr := c.setup(context.WithoutCancel(ctx), nil, "rm -f "+tmp); rmErr != nil {
			slog.Warn("remote worker upload: could not remove the partial upload", "remote", c.Remote.ID, "path", tmp, "err", rmErr)
		}
		return fmt.Errorf("upload this pilot binary to %s: %w", final, err)
	}
	return nil
}

// uploadScript is the remote command that stores stdin at final: it writes
// tmp, publishes it (mode 0755, rename) only when its sha256 is sum, and
// otherwise removes tmp and exits 1 with a message. It holds only fixed text,
// validated paths and the hex digest, and no single quote (see sshArgs).
// sha256sum is the tool EnsureWorker's digest check already needs.
func uploadScript(dir, tmp, final, sum string) string {
	return "umask 077 && mkdir -p " + dir + "/bin && { cat > " + tmp +
		` && [ "$(sha256sum ` + tmp + ` | cut -d" " -f1)" = ` + sum + ` ]` +
		" && chmod 0755 " + tmp + " && mv -f " + tmp + " " + final + "; } || " +
		"{ rm -f " + tmp + "; echo the upload was not published: it is incomplete or its sha256 differs >&2; exit 1; }"
}

// prune removes worker binaries that are no longer the current one and have
// not been used for workerPruneDays, and stale partial uploads. A failure is
// only logged: the new worker is already in place.
func (c *Client) prune(ctx context.Context, dir, sum string) {
	script := fmt.Sprintf(`find %s/bin -maxdepth 1 -type f \( -name "pilot-*" ! -name "pilot-%s" -mtime +%d -o -name ".pilot-upload-*" -mmin +60 \) -delete`, dir, sum, workerPruneDays-1)
	if _, err := c.setup(ctx, nil, script); err != nil {
		slog.Warn("remote worker: could not prune old worker binaries", "remote", c.Remote.ID, "err", err)
	}
}

// platformMatches reports whether a remote `uname -sm` is the platform this
// binary was built for.
func platformMatches(unameSM, goos, goarch string) bool {
	kernel, machine, ok := strings.Cut(unameSM, " ")
	if !ok || !strings.EqualFold(kernel, goos) {
		return false
	}
	arch := map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[machine]
	return arch != "" && arch == goarch
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
