package vmremote

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/config"
	"github.com/kjelly/pilot/internal/vmtarget"
)

// The tests run the real Client against a fake ssh (a shell script that
// runs the remote command locally, the way a remote login shell would) and
// this test binary as the uploaded worker: TestMain turns it into a worker
// when VMREMOTE_TEST_WORKER names a mode.
func TestMain(m *testing.M) {
	if mode := os.Getenv("VMREMOTE_TEST_WORKER"); mode != "" {
		os.Exit(fakeWorkerMain(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeWorkerMain is the uploaded binary in a test: `version` is the probe
// EnsureWorker runs after an upload, `vm-target worker ...` serves one
// request in the given mode.
func fakeWorkerMain(mode string, args []string) int {
	if len(args) > 0 && args[0] == "version" {
		if mode == "broken-binary" {
			fmt.Fprintln(os.Stderr, "cannot execute binary file: Exec format error")
			return 126
		}
		fmt.Println("pilot test-worker")
		return 0
	}
	if len(args) < 2 || args[0] != "vm-target" || args[1] != "worker" {
		fmt.Fprintf(os.Stderr, "fake worker: unexpected args %q\n", args)
		return 2
	}
	switch mode {
	case "stray-stdout":
		fmt.Println("▶ downloading official cloud image for ubuntu-24.04...")
	case "crash":
		fmt.Print(`{"v":1,"ok":`)
		return 3
	case "no-response":
		return 0
	case "bad-version":
		fmt.Println(`{"v":2,"ok":true,"error":null}`)
		return 0
	case "hang":
		if f := os.Getenv("VMREMOTE_TEST_PIDFILE"); f != "" {
			_ = os.WriteFile(f, []byte(strconv.Itoa(os.Getpid())), 0o600)
		}
		time.Sleep(time.Hour)
		return 0
	}
	if mode == "gate" {
		// Hold the request open until the test releases the gate, and
		// record how many requests were open at once (see gateWorker).
		defer gateWorker(os.Getenv("VMREMOTE_TEST_GATE"))()
	}
	fmt.Fprintln(os.Stderr, "fake worker: serving")
	if err := Serve(context.Background(), os.Stdin, os.Stdout, &fakeManager{log: os.Getenv("VMREMOTE_TEST_LOG"), stdinFile: os.Getenv("VMREMOTE_TEST_STDIN")}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// gateWorker registers this worker process as an open request under dir/active,
// appends the number of open requests it saw to dir/peak.log, and waits for
// dir/release (at most 30 s, so a broken test cannot hang). The returned
// function deregisters the request; the worker runs it after it has answered,
// and before it exits, i.e. before the client's slot is released.
func gateWorker(dir string) func() {
	active := filepath.Join(dir, "active")
	me := filepath.Join(active, strconv.Itoa(os.Getpid()))
	_ = os.WriteFile(me, nil, 0o600)
	entries, _ := os.ReadDir(active)
	if f, err := os.OpenFile(filepath.Join(dir, "peak.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		fmt.Fprintln(f, len(entries))
		_ = f.Close()
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "release")); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	return func() { _ = os.Remove(me) }
}

// fakeManager records each call (one line per call to log, when set) and
// answers with canned targets. A name ending in "missing" has no target, and
// so has one ending in "up-fails" (its failed up was torn down). A name ending
// in "hostkey-unreadable" is a running target whose guest host key file
// cannot be read: it comes back without a host key and every read of the key
// exits 1, so get, up and the worker's host-key enrichment all fail for it,
// while list (state only) and down still work. A name ending in "down-fails"
// has a down that fails; one ending in "down-unknown" has a down that refuses
// because libvirt could not be asked (vmtarget.ErrDomainUnknown); one ending in "down-crashes" has a down whose worker
// dies without a response (list the name in VMREMOTE_TEST_LIST_EXTRA, with
// the name prefix, so that the controller finds it).
type fakeManager struct {
	log       string
	stdinFile string
	calls     []string
}

func (f *fakeManager) record(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	f.calls = append(f.calls, line)
	if f.log == "" {
		return
	}
	file, err := os.OpenFile(f.log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		fmt.Fprintln(file, line)
		_ = file.Close()
	}
}

// guestHostKey is an ed25519 public key made with ssh-keygen for these
// tests, as the guest's host key file holds it (with its comment).
const (
	guestHostKeyFile = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKBbxX4yOrVeK5yC4wJBvbJqLSnJhwn6n0O+XJgzUMs1 root@dev-guest\n"
	guestHostKey     = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKBbxX4yOrVeK5yC4wJBvbJqLSnJhwn6n0O+XJgzUMs1"
)

func fakeTarget(name string) *vmtarget.Target {
	// Hosts starts with the target's own name, as vmtarget's Up stores it
	// (captured from a worker's state on the acceptance host).
	t := &vmtarget.Target{Name: name, Status: vmtarget.StatusRunning, IP: "192.168.122.101", SSHUser: "root", SSHPort: 22,
		Network: "default", KeyPath: "/remote/vms/" + name + "/id_ed25519", Hosts: []string{name, "dns"},
		DomainUUID: "0aea78d3-778e-4a60-b2d8-35e41947dfbd", HostKey: guestHostKey}
	if strings.HasSuffix(name, "hostkey-unreadable") {
		t.HostKey = ""
	}
	switch name {
	case "nokey":
		t.HostKey = "" // recorded without a host key; the guest has one
	case "nokey-unreadable":
		t.HostKey = "" // and the guest's file cannot be read
	case "stopped":
		t.Status, t.HostKey = vmtarget.StatusStopped, ""
	case "booting":
		// The domain runs but its Up has not got an IP yet (state seen on
		// the acceptance host after an up's connection was cut).
		t.IP, t.HostKey = "", ""
	}
	return t
}

func notFound(name string) error { return fmt.Errorf("lookup %q: %w", name, vmtarget.ErrNotFound) }

func (f *fakeManager) Up(_ context.Context, o vmtarget.Options) (*vmtarget.Target, error) {
	b, _ := json.Marshal(o)
	f.record("up %s %s", o.Name, b)
	if strings.HasSuffix(o.Name, "up-fails") {
		return nil, fmt.Errorf("vmtarget: prepare base image: permission denied")
	}
	if strings.HasSuffix(o.Name, "up-exists") {
		// What vmtarget answers for a name it already holds.
		return nil, fmt.Errorf("vmtarget: target %q already in state (status=running); `pilot vm-target down` it first", o.Name)
	}
	return fakeTarget(o.Name), nil
}

func (f *fakeManager) Get(_ context.Context, name string) (*vmtarget.Target, error) {
	f.record("get %s", name)
	if strings.HasSuffix(name, "missing") || strings.HasSuffix(name, "up-fails") {
		return nil, notFound(name)
	}
	return fakeTarget(name), nil
}

func (f *fakeManager) List(context.Context) ([]vmtarget.Target, error) {
	f.record("list")
	out := []vmtarget.Target{*fakeTarget("alice-a"), *fakeTarget("bob-b")}
	// VMREMOTE_TEST_LIST_EXTRA names more (remote domain) targets, comma
	// separated: the ones a test of down needs the worker's state to hold.
	for _, n := range strings.Split(os.Getenv("VMREMOTE_TEST_LIST_EXTRA"), ",") {
		if n != "" {
			out = append(out, *fakeTarget(n))
		}
	}
	return out, nil
}

func (f *fakeManager) Down(_ context.Context, name string) error {
	f.record("down %s", name)
	if strings.HasSuffix(name, "down-fails") {
		// A down that ran and failed (the worker answers kind failed).
		return fmt.Errorf("vmtarget: destroy %s: virsh: permission denied", name)
	}
	if strings.HasSuffix(name, "down-unknown") {
		// libvirt could not be asked: the Manager refuses and keeps everything.
		return fmt.Errorf("vmtarget: could not confirm the domain %q is gone; nothing else was removed: %w", name, vmtarget.ErrDomainUnknown)
	}
	if strings.HasSuffix(name, "down-crashes") {
		// The worker process dies in the middle of the request: no
		// response reaches the controller (a transport failure), and the
		// result of the down is unknown.
		fmt.Fprintln(os.Stderr, "fake worker: killed during down")
		os.Exit(3)
	}
	return nil
}

func (f *fakeManager) ExecStdin(_ context.Context, name string, argv []string, stdin io.Reader) (*vmtarget.CommandResult, error) {
	f.record("exec %s %q stdin=%t", name, argv, stdin != nil)
	if stdin != nil && f.stdinFile != "" {
		data, _ := io.ReadAll(stdin)
		_ = os.WriteFile(f.stdinFile, data, 0o600)
	}
	if strings.HasSuffix(name, "missing") {
		return nil, notFound(name)
	}
	if strings.Join(argv, " ") == strings.Join(vmtarget.HostKeyCommand, " ") {
		if name == "nokey-unreadable" || strings.HasSuffix(name, "hostkey-unreadable") {
			return &vmtarget.CommandResult{Stderr: "cat: /etc/ssh/ssh_host_ed25519_key.pub: No such file or directory", ExitCode: 1}, nil
		}
		return &vmtarget.CommandResult{Stdout: guestHostKeyFile}, nil
	}
	if strings.HasSuffix(name, "uuid-changed") {
		return nil, fmt.Errorf("exec: %w", vmtarget.ErrUUIDMismatch)
	}
	if len(argv) > 0 && argv[0] == "fail-call" {
		return nil, fmt.Errorf("ssh to the guest failed")
	}
	return &vmtarget.CommandResult{Stdout: "out:" + strings.Join(argv, " "), Stderr: "err-line", ExitCode: 7}, nil
}

func (f *fakeManager) Snapshot(_ context.Context, name, tag string) error {
	f.record("snapshot %s %s", name, tag)
	return nil
}

func (f *fakeManager) Rollback(_ context.Context, name, tag string) error {
	f.record("rollback %s %s", name, tag)
	if strings.HasSuffix(name, "missing") {
		return notFound(name)
	}
	return nil
}

func (f *fakeManager) Reset(_ context.Context, name string) error {
	f.record("reset %s", name)
	return nil
}

func (f *fakeManager) ResizeDisk(_ context.Context, name string, gb int) error {
	f.record("resize_disk %s %d", name, gb)
	return nil
}

// fakeSSH is an ssh that runs the remote command on this host: it records
// its options and the host to $FAKE_SSH_LOG, then runs the command string
// with /bin/sh -c as a remote login shell would. FAKE_SSH_FAIL makes it
// fail as a real ssh does for an unknown host (captured: exit 255).
const fakeSSH = `#!/bin/sh
log="${FAKE_SSH_LOG:-/dev/null}"
while [ $# -gt 0 ] && [ "$1" != "--" ]; do printf '%s\n' "arg $1" >> "$log"; shift; done
shift
printf '%s\n' "cmd $*" >> "$log"
if [ -n "$FAKE_SSH_FAIL" ]; then
  echo "ssh: Could not resolve hostname kvm-lab: Name or service not known" >&2
  exit 255
fi
exec /bin/sh -c "$*"
`

// remoteEnv is one fake remote host: a data dir on this host, a fake ssh
// and the worker mode the uploaded binary runs in.
type remoteEnv struct {
	dir, sshLog, workerLog, stdinFile string
	client                            *Client
	stderr                            *lockedBuffer
}

func newRemoteEnv(t *testing.T, mode string) *remoteEnv {
	t.Helper()
	root := t.TempDir()
	e := &remoteEnv{
		dir:       filepath.Join(root, "remote-data"),
		sshLog:    filepath.Join(root, "ssh.log"),
		workerLog: filepath.Join(root, "worker.log"),
		stdinFile: filepath.Join(root, "stdin"),
		stderr:    &lockedBuffer{},
	}
	ssh := filepath.Join(root, "ssh")
	if err := os.WriteFile(ssh, []byte(fakeSSH), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_SSH_LOG", e.sshLog)
	t.Setenv("VMREMOTE_TEST_WORKER", mode)
	t.Setenv("VMREMOTE_TEST_LOG", e.workerLog)
	t.Setenv("VMREMOTE_TEST_STDIN", e.stdinFile)
	e.client = &Client{
		Remote: remoteConfig(e.dir),
		SSH:    ssh,
		Stderr: e.stderr,
	}
	return e
}

// lines returns the lines of a log file.
func lines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// lockedBuffer collects the client's stderr; ssh's stderr is copied in by
// exec's goroutine.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

func remoteConfig(dir string) config.ResolvedRemote {
	return config.ResolvedRemote{ID: "lab", SSHHost: "kvm-lab", RemoteDataDir: dir, VMDir: "/srv/vms",
		NamePrefix: "tester", MaxParallel: 2, RequestTimeout: 30 * time.Second}
}
