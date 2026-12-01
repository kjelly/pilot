package vmremote

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/vmtarget"
)

func testBinaryDigest(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sum, err := fileSHA256(exe)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

// TestClientRoundTripOverSSH: a request goes through ssh to the uploaded
// worker and back. The remote command line is fixed text plus validated
// paths; the request travels on stdin only.
func TestClientRoundTripOverSSH(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	resp, err := e.client.Do(context.Background(), OpList, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Targets) != 2 || resp.Targets[0].Name != "alice-a" {
		t.Fatalf("targets = %+v", resp.Targets)
	}
	resp, err = e.client.Do(context.Background(), OpExec, "tester-x", ExecArgs{Argv: []string{"id", "-u"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Exec.ExitCode != 7 {
		t.Fatalf("a guest command's exit code is the result, not an error: %+v", resp.Exec)
	}
	worker := e.dir + "/bin/pilot-" + testBinaryDigest(t)
	want := "cmd sh -c 'exec " + worker + " vm-target worker --state-dir " + e.dir + "/state --vm-dir /srv/vms'"
	var cmds []string
	for _, l := range lines(t, e.sshLog) {
		if strings.HasPrefix(l, "cmd ") {
			cmds = append(cmds, l)
		}
		if strings.HasPrefix(l, "arg ") && strings.Contains(l, "tester-x") {
			t.Fatalf("a request value reached the ssh command line: %q", l)
		}
	}
	if cmds[len(cmds)-1] != want || cmds[len(cmds)-2] != want {
		t.Fatalf("worker command lines = %q\nwant %q", cmds, want)
	}
	for _, opt := range []string{"arg -T", "arg BatchMode=yes", "arg kvm-lab"} {
		if !strings.Contains(strings.Join(lines(t, e.sshLog), "\n"), opt) {
			t.Errorf("ssh was not run with %q", opt)
		}
	}
	if got := lines(t, e.workerLog); len(got) != 2 || got[0] != "list" {
		t.Fatalf("worker calls = %q", got)
	}
	if !strings.Contains(e.stderr.String(), "fake worker: serving") {
		t.Errorf("the worker's stderr did not reach the client's Stderr: %q", e.stderr.String())
	}
}

// TestClientExecStdinStaysOutOfOutput: exec stdin reaches the guest command
// byte for byte, and neither the client's stderr nor any error carries it.
func TestClientExecStdinStaysOutOfOutput(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	secret := []byte("pa$$w0rd'\"`$(id)\n")
	if _, err := e.client.Do(context.Background(), OpExec, "tester-x", ExecArgs{Argv: []string{"kinit"}, Stdin: secret}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(e.stdinFile)
	if err != nil || string(got) != string(secret) {
		t.Fatalf("the guest command got stdin %q (%v), want %q", got, err, secret)
	}
	_, err = e.client.Do(context.Background(), OpExec, "tester-x", ExecArgs{Argv: []string{"fail-call"}, Stdin: secret})
	if err == nil {
		t.Fatal("want the exec failure")
	}
	for where, text := range map[string]string{"error": err.Error(), "stderr": e.stderr.String(), "ssh log": strings.Join(lines(t, e.sshLog), "\n"), "worker log": strings.Join(lines(t, e.workerLog), "\n")} {
		if strings.Contains(text, "pa$$w0rd") {
			t.Errorf("the exec stdin leaked into the %s: %q", where, text)
		}
	}
}

// TestClientClassifiesOutcomes: the four outcomes of spec §4.4 each get
// their own error, and an operation that changes the remote host says its
// result is unknown when no response came.
func TestClientClassifiesOutcomes(t *testing.T) {
	t.Run("ssh fails", func(t *testing.T) {
		e := newRemoteEnv(t, "serve")
		if err := e.client.EnsureWorker(context.Background()); err != nil {
			t.Fatal(err)
		}
		t.Setenv("FAKE_SSH_FAIL", "1")
		_, err := e.client.Do(context.Background(), OpUp, "tester-x", UpArgs{BaseImage: "ubuntu-24.04"})
		var te *TransportError
		if !errors.As(err, &te) || !te.Unknown() || !strings.Contains(err.Error(), "ssh failed (exit 255)") ||
			!strings.Contains(err.Error(), "Could not resolve hostname") || !strings.Contains(err.Error(), "the result is unknown: run `pilot vm-target list --remote lab`") {
			t.Fatalf("up over a failed ssh: %v", err)
		}
		_, err = e.client.Do(context.Background(), OpGet, "tester-x", nil)
		if !errors.As(err, &te) || te.Unknown() || strings.Contains(err.Error(), "result is unknown") {
			t.Fatalf("a read-only op over a failed ssh is not of unknown result: %v", err)
		}
	})
	t.Run("worker reports a failure", func(t *testing.T) {
		e := newRemoteEnv(t, "serve")
		_, err := e.client.Do(context.Background(), OpGet, "missing", nil)
		var re *RemoteError
		if !errors.As(err, &re) || re.Kind != KindNotFound || !errors.Is(err, vmtarget.ErrNotFound) {
			t.Fatalf("missing target: %v", err)
		}
		_, err = e.client.Do(context.Background(), OpExec, "x", ExecArgs{Argv: []string{"fail-call"}})
		if !errors.As(err, &re) || re.Kind != KindFailed || errors.Is(err, vmtarget.ErrNotFound) {
			t.Fatalf("failed exec: %v", err)
		}
	})
	t.Run("guest command exits non-zero", func(t *testing.T) {
		e := newRemoteEnv(t, "serve")
		resp, err := e.client.Do(context.Background(), OpExec, "x", ExecArgs{Argv: []string{"false"}})
		if err != nil || resp.Exec.ExitCode != 7 {
			t.Fatalf("exec: %+v, %v", resp, err)
		}
	})
	for _, tc := range []struct{ mode, want string }{
		{"stray-stdout", "the worker's stdout is not exactly one response"},
		{"crash", "the worker exited 3 without a response"},
		{"no-response", "the worker's stdout is not exactly one response"},
		{"bad-version", "response protocol version 2, want 1"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			e := newRemoteEnv(t, tc.mode)
			_, err := e.client.Do(context.Background(), OpSnapshot, "x", TagArgs{Tag: "t"})
			var te *TransportError
			if !errors.As(err, &te) || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "result is unknown") {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestClientTimeoutKillsTheWorker: a request past the timeout ends with a
// transport error, and ssh and the worker it started are gone.
func TestClientTimeoutKillsTheWorker(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	if err := e.client.EnsureWorker(context.Background()); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(t.TempDir(), "pid")
	t.Setenv("VMREMOTE_TEST_WORKER", "hang")
	t.Setenv("VMREMOTE_TEST_PIDFILE", pidFile)
	e.client.Remote.RequestTimeout = 500 * time.Millisecond
	start := time.Now()
	_, err := e.client.Do(context.Background(), OpReset, "x", nil)
	var te *TransportError
	if !errors.As(err, &te) || !strings.Contains(err.Error(), "no response within 500ms") || !te.Unknown() {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the timeout took %s", d)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(string(raw))
	deadline := time.Now().Add(5 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("the worker (pid %d) outlived the timeout", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestClientRefusesAnOversizedRequest: a request larger than a worker
// accepts is refused before ssh runs.
func TestClientRefusesAnOversizedRequest(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	if err := e.client.EnsureWorker(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := len(lines(t, e.sshLog))
	_, err := e.client.Do(context.Background(), OpExec, "x", ExecArgs{Argv: []string{"cat"}, Stdin: make([]byte, MaxRequestBytes)})
	if err == nil || !strings.Contains(err.Error(), "more than the") {
		t.Fatalf("err = %v", err)
	}
	if after := len(lines(t, e.sshLog)); after != before {
		t.Fatalf("ssh ran for a refused request")
	}
}

// TestAcquireBoundsParallelRequests: at most MaxParallel requests hold a
// slot; the next one waits for its context.
func TestAcquireBoundsParallelRequests(t *testing.T) {
	c := &Client{Remote: remoteConfig("/x")}
	c.Remote.MaxParallel = 1
	release, err := c.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.acquire(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second acquire = %v, want to wait", err)
	}
	release()
	if r2, err := c.acquire(context.Background()); err != nil {
		t.Fatal(err)
	} else {
		r2()
	}
}

// TestDoNeverExceedsMaxParallel: through the request path, Do runs at most
// MaxParallel worker requests at once however many callers there are (the
// bound protects the KVM host's sshd MaxSessions/MaxStartups, spec §9), and
// every caller still completes. Each worker process holds its request open
// until the gate is released and records how many requests were open when
// it started; the test waits (polling, with a timeout) until the bound is
// reached, checks that no further request starts, then releases the gate.
func TestDoNeverExceedsMaxParallel(t *testing.T) {
	const callers = 6
	e := newRemoteEnv(t, "gate")
	gate := t.TempDir()
	if err := os.Mkdir(filepath.Join(gate, "active"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMREMOTE_TEST_GATE", gate)
	bound := e.client.Remote.MaxParallel
	if bound < 1 || bound >= callers {
		t.Fatalf("test setup: MaxParallel = %d, want 1 <= MaxParallel < %d", bound, callers)
	}
	// Prepare the worker first: the upload is not what is under test.
	if err := e.client.EnsureWorker(context.Background()); err != nil {
		t.Fatal(err)
	}
	open := func() int {
		entries, _ := os.ReadDir(filepath.Join(gate, "active"))
		return len(entries)
	}
	var release sync.Once
	releaseGate := func() { release.Do(func() { _ = os.WriteFile(filepath.Join(gate, "release"), nil, 0o600) }) }
	t.Cleanup(releaseGate)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func(i int) {
			_, err := e.client.Do(ctx, OpGet, "n"+strconv.Itoa(i), nil)
			errs <- err
		}(i)
	}
	// The slots fill up...
	deadline := time.Now().Add(30 * time.Second)
	for open() < bound && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	// ...and the callers beyond them have nothing to start: give a request
	// that is wrongly let through time to start before looking.
	time.Sleep(300 * time.Millisecond)
	if got := open(); got != bound {
		t.Fatalf("%d requests open at once with %d callers, want exactly MaxParallel = %d", got, callers, bound)
	}
	releaseGate()
	for i := 0; i < callers; i++ {
		if err := <-errs; err != nil {
			t.Errorf("a caller failed: %v", err)
		}
	}
	peak, started := 0, 0
	for _, l := range lines(t, filepath.Join(gate, "peak.log")) {
		n, err := strconv.Atoi(l)
		if err != nil {
			t.Fatalf("peak.log line %q", l)
		}
		peak, started = max(peak, n), started+1
	}
	if started != callers || peak != bound {
		t.Fatalf("workers started = %d (want %d), peak concurrency seen by a worker = %d (want MaxParallel = %d)", started, callers, peak, bound)
	}
}

// TestSSHArgsRefuseAQuote: a script with a single quote would break out of
// the `sh -c '...'` wrapper; building one is a programming error.
func TestSSHArgsRefuseAQuote(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("want a panic")
		}
	}()
	(&Client{Remote: remoteConfig("/x")}).sshArgs("echo 'x'")
}
