package vmremote

import (
	"context"
	"errors"
	"os"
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
	for keep, wantSession := range map[bool]bool{false: false, true: true} {
		_, err := b.Up(context.Background(), vmtarget.Options{Name: "up-fails", BaseImage: "u", KeepOnFailure: keep})
		var re *RemoteError
		if !errors.As(err, &re) {
			t.Fatalf("keep=%v: err = %v", keep, err)
		}
		s, _ := NewSession(b.DataDir, "lab", "up-fails")
		if _, statErr := os.Stat(s.Dir); (statErr == nil) != wantSession {
			t.Fatalf("keep=%v: session present = %v", keep, statErr == nil)
		}
	}
	// A missing target is named as the user typed it.
	if _, err := b.Get(context.Background(), "gone-missing"); !errors.Is(err, vmtarget.ErrNotFound) || !strings.Contains(err.Error(), `no target named "gone-missing" on remote lab (domain tester-gone-missing)`) {
		t.Fatalf("get of a missing target: %v", err)
	}
}
