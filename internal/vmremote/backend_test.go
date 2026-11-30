package vmremote

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/kjelly/pilot/internal/vmtarget"
)

// factLog records Backend.DropFacts calls.
type factLog struct {
	mu    sync.Mutex
	calls [][]string
}

func (f *factLog) drop(_ context.Context, hosts []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, slices.Clone(hosts))
	return nil
}

func newBackend(t *testing.T, e *remoteEnv) (*Backend, *factLog) {
	t.Helper()
	if _, err := os.Stat("/usr/bin/ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	facts := &factLog{}
	return &Backend{Client: e.client, DataDir: t.TempDir(), DropFacts: facts.drop}, facts
}

// TestBackendUp: the remote domain carries the name prefix, the
// controller's public key is authorized in the guest, the guest host key
// is pinned, and the target comes back as this host's view of it.
func TestBackendUp(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	b, facts := newBackend(t, e)
	tg, err := b.Up(context.Background(), vmtarget.Options{Name: "dev-dns", BaseImage: "ubuntu-24.04", Hosts: []string{"dns"}})
	if err != nil {
		t.Fatal(err)
	}
	calls := lines(t, e.workerLog)
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "up tester-dev-dns ") {
		t.Fatalf("worker calls = %q", calls)
	}
	s, _ := NewSession(b.DataDir, "lab", "dev-dns")
	pub, err := os.ReadFile(s.KeyPath() + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(calls[0], `"ExtraAuthorizedKeys":["`+strings.TrimSpace(string(pub))+`"]`) {
		t.Fatalf("the controller key was not sent: %s", calls[0])
	}
	if tg.Name != "dev-dns" || tg.KeyPath != s.KeyPath() || tg.Dir != s.Dir || tg.OverlayPath != "" || tg.SeedPath != "" || tg.Conn == nil ||
		tg.Conn.ProxyJump != "kvm-lab" || tg.Conn.HostKeyAlias != "pilot-lab-tester-dev-dns" || tg.Conn.KnownHostsFile != s.KnownHostsPath() {
		t.Fatalf("local view = %+v (conn %+v)", tg, tg.Conn)
	}
	known, err := os.ReadFile(s.KnownHostsPath())
	if err != nil || string(known) != "pilot-lab-tester-dev-dns "+guestHostKey+"\n" {
		t.Fatalf("pinned known_hosts = %q, %v", known, err)
	}
	if len(facts.calls) != 1 || strings.Join(facts.calls[0], ",") != "dev-dns,dns" {
		t.Fatalf("fact drops = %v", facts.calls)
	}
	if err := tg.CheckConn(); err != nil {
		t.Fatalf("the new target is not connectable from here: %v", err)
	}
	// The remote domain is not an alias of the logical name.
	if strings.Join(tg.Hosts, ",") != "dev-dns,dns" {
		t.Fatalf("hosts = %q, want the logical name and its alias", tg.Hosts)
	}
	inv, err := tg.RenderInventory()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(inv, "tester-dev-dns:") || !strings.Contains(inv, "    dns:\n      hosts:\n        dev-dns: {}") {
		t.Fatalf("inventory groups:\n%s", inv)
	}
}

// TestBackendUpRefusesServices: a remote target bootstraps without host
// services; asking for them is refused before anything runs remotely.
func TestBackendUpRefusesServices(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	b, _ := newBackend(t, e)
	_, err := b.Up(context.Background(), vmtarget.Options{Name: "x", BaseImage: "u", Services: &vmtarget.ServiceBootstrap{}})
	if err == nil || !strings.Contains(err.Error(), "services: none only") {
		t.Fatalf("err = %v", err)
	}
	if got := lines(t, e.sshLog); len(got) != 0 {
		t.Fatalf("ssh ran: %q", got)
	}
}

// TestBackendListShowsOnlyItsPrefix: List keeps this controller's targets
// (name prefix removed) and counts the others.
func TestBackendListShowsOnlyItsPrefix(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	e.client.Remote.NamePrefix = "alice"
	b, _ := newBackend(t, e)
	own, others, err := b.ListWithOthers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(own) != 1 || own[0].Name != "a" || own[0].Conn == nil || others != 1 {
		t.Fatalf("own = %+v, others = %d", own, others)
	}
	if _, err := os.Stat(own[0].Conn.KnownHostsFile); !os.IsNotExist(err) {
		t.Fatalf("list pinned a host key: %v", err)
	}
}

// TestBackendDown removes the remote target, then this host's session and
// cached facts; a target the remote host no longer has is already down.
func TestBackendDown(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	t.Setenv("VMREMOTE_TEST_LIST_EXTRA", "tester-dev-dns")
	b, facts := newBackend(t, e)
	if _, err := b.Up(context.Background(), vmtarget.Options{Name: "dev-dns", BaseImage: "u", Hosts: []string{"dns"}}); err != nil {
		t.Fatal(err)
	}
	if err := b.Down(context.Background(), "dev-dns"); err != nil {
		t.Fatal(err)
	}
	if got := lines(t, e.workerLog); !slices.Contains(got, "down tester-dev-dns") {
		t.Fatalf("worker calls = %q", got)
	}
	s, _ := NewSession(b.DataDir, "lab", "dev-dns")
	if _, err := os.Stat(s.Dir); !os.IsNotExist(err) {
		t.Fatalf("the session survived Down: %v", err)
	}
	if last := facts.calls[len(facts.calls)-1]; strings.Join(last, ",") != "dev-dns,dns" {
		t.Fatalf("fact drops = %v", facts.calls)
	}
	if err := b.Down(context.Background(), "gone-missing"); err != nil {
		t.Fatalf("Down of a target the remote host does not have: %v", err)
	}
}

// TestBackendExecAndRevert: exec stdin and the guest exit code cross the
// boundary unchanged; rollback and reset re-pin and drop cached facts.
func TestBackendExecAndRevert(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	b, facts := newBackend(t, e)
	res, err := b.ExecStdin(context.Background(), "dev-dns", []string{"kinit"}, strings.NewReader("pw\n"))
	if err != nil || res.ExitCode != 7 || res.Stdout != "out:kinit" {
		t.Fatalf("exec = %+v, %v", res, err)
	}
	if got, _ := os.ReadFile(e.stdinFile); string(got) != "pw\n" {
		t.Fatalf("guest stdin = %q", got)
	}
	for op, run := range map[string]func() error{
		"rollback": func() error { return b.Rollback(context.Background(), "dev-dns", "s1") },
		"reset":    func() error { return b.Reset(context.Background(), "dev-dns") },
	} {
		facts.calls = nil
		if err := run(); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		if len(facts.calls) != 1 || strings.Join(facts.calls[0], ",") != "dev-dns,dns" {
			t.Fatalf("%s fact drops = %v", op, facts.calls)
		}
		s, _ := NewSession(b.DataDir, "lab", "dev-dns")
		if known, err := os.ReadFile(s.KnownHostsPath()); err != nil || !strings.Contains(string(known), guestHostKey) {
			t.Fatalf("%s did not pin the host key: %q %v", op, known, err)
		}
	}
	if err := b.Rollback(context.Background(), "gone-missing", "s1"); !errors.Is(err, vmtarget.ErrNotFound) {
		t.Fatalf("rollback of a missing target: %v", err)
	}
	if _, err := b.ExecStdin(context.Background(), "uuid-changed", []string{"id"}, nil); !errors.Is(err, vmtarget.ErrUUIDMismatch) {
		t.Fatalf("exec on a domain pilot did not create: %v", err)
	}
}

// TestBackendUpFailureLeavesNoSession: an up the worker reports as failed
// created nothing remotely, so no session is left here; with
// keep-on-failure the session stays to reach what was kept.
func TestBackendUpFailureLeavesNoSession(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	b, _ := newBackend(t, e)
	// Each case has its own target name (and so its own session directory):
	// a failed up removes only a session it created, so cases sharing one
	// name would depend on their order. The fake worker fails an up by the
	// "up-fails" name suffix.
	for _, c := range []struct {
		name        string
		keep        bool
		wantSession bool
	}{
		{"dev-drop-up-fails", false, false},
		{"dev-keep-up-fails", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := b.Up(context.Background(), vmtarget.Options{Name: c.name, BaseImage: "u", KeepOnFailure: c.keep})
			var re *RemoteError
			if !errors.As(err, &re) {
				t.Fatalf("keep=%v: err = %v", c.keep, err)
			}
			s, _ := NewSession(b.DataDir, "lab", c.name)
			if _, statErr := os.Stat(s.Dir); (statErr == nil) != c.wantSession {
				t.Fatalf("keep=%v: session present = %v", c.keep, statErr == nil)
			}
		})
	}
	// A missing target is named as the user typed it.
	if _, err := b.Get(context.Background(), "gone-missing"); !errors.Is(err, vmtarget.ErrNotFound) || !strings.Contains(err.Error(), `no target named "gone-missing" on remote lab (domain tester-gone-missing)`) {
		t.Fatalf("get of a missing target: %v", err)
	}
}

// TestBackendUpFailureKeepsAnExistingSession: an up the worker refuses
// because the target already exists must not touch what reaches it: the
// controller key and pinned known_hosts of the live target stay, and its
// cached facts are not dropped (nothing was created).
func TestBackendUpFailureKeepsAnExistingSession(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	b, facts := newBackend(t, e)
	s, _ := NewSession(b.DataDir, "lab", "dev-up-exists")
	if _, err := s.EnsureKey(context.Background(), "pilot-remote-lab"); err != nil {
		t.Fatal(err)
	}
	if err := s.PinHostKey("pilot-lab-tester-dev-up-exists", guestHostKey); err != nil {
		t.Fatal(err)
	}
	key, _ := os.ReadFile(s.KeyPath())
	known, _ := os.ReadFile(s.KnownHostsPath())

	_, err := b.Up(context.Background(), vmtarget.Options{Name: "dev-up-exists", BaseImage: "u", Hosts: []string{"dns"}})
	var re *RemoteError
	if !errors.As(err, &re) || !strings.Contains(err.Error(), "already in state") {
		t.Fatalf("err = %v, want the worker's refusal", err)
	}
	if got, err := os.ReadFile(s.KeyPath()); err != nil || string(got) != string(key) {
		t.Fatalf("the live target's key after the failed up: %q, %v", got, err)
	}
	if got, err := os.ReadFile(s.KnownHostsPath()); err != nil || string(got) != string(known) {
		t.Fatalf("the live target's known_hosts after the failed up: %q, %v", got, err)
	}
	if len(facts.calls) != 0 {
		t.Fatalf("cached facts were dropped by an up that created nothing: %v", facts.calls)
	}
	// The same refusal for a name with no session yet: the worker's get says
	// the target exists, so the session this call created is kept (it is
	// not removed on an inference), and the error says how to clean up.
	s2, _ := NewSession(b.DataDir, "lab", "other-up-exists")
	_, err = b.Up(context.Background(), vmtarget.Options{Name: "other-up-exists", BaseImage: "u"})
	if !errors.As(err, &re) || !strings.Contains(err.Error(), "pilot vm-target down --remote lab --name other-up-exists") {
		t.Fatalf("err = %v, want the worker's refusal and the down hint", err)
	}
	if _, err := os.Stat(s2.KeyPath()); err != nil {
		t.Fatalf("the session was removed although the worker still holds the target: %v", err)
	}
}

// TestBackendRefusesANameThatIsNotADirectoryName: every operation refuses a
// name that would put the session outside the session tree before it runs
// anything remotely, and nothing outside is touched.
func TestBackendRefusesANameThatIsNotADirectoryName(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	b, facts := newBackend(t, e)
	ctx := context.Background()
	victim := filepath.Join(b.DataDir, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	sessions := filepath.Join(b.DataDir, "vm-target-remote")
	other := filepath.Join(sessions, "lab", "other")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"..", ".", "../../victim", "a/b", "", "a b", strings.Repeat("a", 129)} {
		ops := map[string]func() error{
			"up":     func() error { _, err := b.Up(ctx, vmtarget.Options{Name: name, BaseImage: "u"}); return err },
			"get":    func() error { _, err := b.Get(ctx, name); return err },
			"down":   func() error { return b.Down(ctx, name) },
			"exec":   func() error { _, err := b.ExecStdin(ctx, name, []string{"id"}, nil); return err },
			"snap":   func() error { return b.Snapshot(ctx, name, "t") },
			"roll":   func() error { return b.Rollback(ctx, name, "t") },
			"reset":  func() error { return b.Reset(ctx, name) },
			"resize": func() error { return b.ResizeDisk(ctx, name, 20) },
		}
		for op, run := range ops {
			if err := run(); err == nil || !strings.Contains(err.Error(), "invalid target name") {
				t.Errorf("%s %q: err = %v", op, name, err)
			}
		}
	}
	if got := lines(t, e.sshLog); len(got) != 0 {
		t.Fatalf("ssh ran for a refused name: %q", got)
	}
	if len(facts.calls) != 0 {
		t.Fatalf("facts dropped for a refused name: %v", facts.calls)
	}
	for _, p := range []string{victim, sessions, other} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}
	if _, err := NewSession(b.DataDir, "lab", "dev-dns_1.x"); err != nil {
		t.Fatalf("a plain name is refused: %v", err)
	}
}
