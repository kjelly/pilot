package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/factcache"
	"github.com/kjelly/pilot/internal/statefile"
	"github.com/kjelly/pilot/internal/vmtarget"
)

// These drive merge gate P2 MG3 (spec §5.6) from the cobra commands through the
// real worker binary and a fake ssh: libvirt that cannot be asked is not libvirt
// saying the domain is gone, so nothing is removed on either host.

// e2eNewVirshCalls is what the simulated libvirt was asked since log was read.
func e2eNewVirshCalls(t *testing.T, e *e2eRemote, before string) []string {
	t.Helper()
	now := readOrEmpty(e.virshLog)
	if !strings.HasPrefix(now, before) {
		t.Fatalf("the virsh log was rewritten")
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(strings.TrimPrefix(now, before)), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			out = append(out, f[0])
		}
	}
	return out
}

// readOrEmpty is the content of path, "" while the file does not exist (the
// simulated virsh creates its log on the first call).
func readOrEmpty(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

func e2eBaseImage(t *testing.T) string {
	t.Helper()
	base := filepath.Join(t.TempDir(), "base.qcow2")
	if err := os.WriteFile(base, []byte("fake-qcow2"), 0o644); err != nil {
		t.Fatal(err)
	}
	return base
}

// e2eSeedFacts puts cached facts of dev-dns in the local runtime cache, as a
// deploy would have, and returns the file.
func e2eSeedFacts(t *testing.T, e *e2eRemote) string {
	t.Helper()
	dir := factcache.RuntimeDir(e.localData)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "dev-dns")
	if err := os.WriteFile(f, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

// TestRemoteDownDoesNotDropTheSessionWhenLibvirtCannotBeAsked (E1): the worker's
// libvirt is unreachable. `down --remote` fails; the remote record, the remote VM
// dir with the worker key, the libvirt domain, the three local session files and
// the cached facts all stay, and the worker asked libvirt nothing but lookups
// (no destroy, undefine or DHCP change). Once libvirt answers, the same command
// succeeds and removes everything.
func TestRemoteDownDoesNotDropTheSessionWhenLibvirtCannotBeAsked(t *testing.T) {
	e := newE2ERemote(t)
	e.run(t, "vm-target", "up", "--remote", "lab", "--name", "dev-dns", "--base-image", e2eBaseImage(t))
	session := filepath.Join(e.localData, "vm-target-remote", "lab", "dev-dns")
	facts := e2eSeedFacts(t, e)
	remoteDir := filepath.Join(e.vmDir, "tester-dev-dns")

	before := readOrEmpty(e.virshLog)
	e.libvirtDown(t, true)
	out, err := executeVT(t, "vm-target", "down", "--remote", "lab", "--name", "dev-dns")
	if err == nil || !strings.Contains(err.Error(), "libvirt could not tell whether the domain exists") || !strings.Contains(err.Error(), "No such file or directory") {
		t.Fatalf("down with libvirt unreachable: err = %v\n%s", err, out)
	}
	for _, c := range e2eNewVirshCalls(t, e, before) {
		switch c {
		case "destroy", "undefine", "net-update", "net-dumpxml":
			t.Errorf("the worker ran virsh %s although libvirt could not be asked", c)
		}
	}
	e.libvirtDown(t, false)
	if st := e.state(t); len(st) != 1 {
		t.Fatalf("the remote record was dropped: %v", st)
	}
	if _, err := os.Stat(filepath.Join(remoteDir, "id_ed25519")); err != nil {
		t.Fatalf("the remote target dir or its worker key is gone: %v", err)
	}
	if len(e.domains(t)) != 1 {
		t.Fatalf("libvirt holds %v", e.domains(t))
	}
	for _, f := range []string{"id_ed25519", "id_ed25519.pub", "known_hosts"} {
		if _, err := os.Stat(filepath.Join(session, f)); err != nil {
			t.Errorf("the local session file %s was removed: %v", f, err)
		}
	}
	if _, err := os.Stat(facts); err != nil {
		t.Errorf("the cached facts were cleared: %v", err)
	}

	e.run(t, "vm-target", "down", "--remote", "lab", "--name", "dev-dns")
	if st := e.state(t); len(st) != 0 || len(e.domains(t)) != 0 {
		t.Fatalf("after the retry the remote state is %v and libvirt holds %v", st, e.domains(t))
	}
	for _, gone := range []string{session, remoteDir, facts} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("%s survived the successful down: %v", gone, err)
		}
	}
}

// TestRemoteDownOfADomainRemovedBehindPilotsBack (E2): libvirt answers that the
// domain does not exist (someone ran virsh undefine): down succeeds, runs
// no destroy or undefine, and clears the remote record and the local session.
func TestRemoteDownOfADomainRemovedBehindPilotsBack(t *testing.T) {
	e := newE2ERemote(t)
	e.run(t, "vm-target", "up", "--remote", "lab", "--name", "dev-dns", "--base-image", e2eBaseImage(t))
	session := filepath.Join(e.localData, "vm-target-remote", "lab", "dev-dns")
	if err := os.Remove(filepath.Join(e.virsh+".d", "tester-dev-dns")); err != nil {
		t.Fatal(err)
	}
	before := readOrEmpty(e.virshLog)
	e.run(t, "vm-target", "down", "--remote", "lab", "--name", "dev-dns")
	for _, c := range e2eNewVirshCalls(t, e, before) {
		if c == "destroy" || c == "undefine" {
			t.Errorf("down ran virsh %s for a domain libvirt says is not there", c)
		}
	}
	if st := e.state(t); len(st) != 0 {
		t.Fatalf("remote state after down = %v", st)
	}
	for _, gone := range []string{session, filepath.Join(e.vmDir, "tester-dev-dns")} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("%s survived down: %v", gone, err)
		}
	}
}

// TestRemoteUpWithAnUnconfirmedCleanupKeepsTheSession (E3): the guest's host key
// cannot be read (the worker's Up fails) and libvirt goes away at that moment, so
// the worker cannot confirm its own teardown. The remote record and the local
// session stay, the error says how to remove the target, `list --remote` shows
// it, and the printed down command removes everything once libvirt is back.
func TestRemoteUpWithAnUnconfirmedCleanupKeepsTheSession(t *testing.T) {
	e := newE2ERemote(t)
	if err := os.WriteFile(e.virsh+".outage-at-hostkey", []byte(e2eLibvirtOutage), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := executeVT(t, "vm-target", "up", "--remote", "lab", "--name", "dev-dns", "--base-image", e2eBaseImage(t))
	if err == nil {
		t.Fatalf("up succeeded without a host key:\n%s", out)
	}
	for _, want := range []string{"kept in state", "`pilot vm-target down --remote lab --name dev-dns`"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("up error %q does not say %q", err, want)
		}
	}
	session := filepath.Join(e.localData, "vm-target-remote", "lab", "dev-dns")
	if _, serr := os.Stat(filepath.Join(session, "id_ed25519")); serr != nil {
		t.Fatalf("the local session was removed although the remote target may exist: %v", serr)
	}
	if st := e.state(t); len(st) != 1 {
		t.Fatalf("the remote record was dropped: %v", st)
	}
	if got := e.run(t, "vm-target", "list", "--remote", "lab"); !strings.Contains(got, "dev-dns") {
		t.Fatalf("list --remote does not show the kept target:\n%s", got)
	}
	e.libvirtDown(t, false)
	if err := os.Remove(e.virsh + ".outage-at-hostkey"); err != nil {
		t.Fatal(err)
	}
	e.run(t, "vm-target", "down", "--remote", "lab", "--name", "dev-dns")
	if st := e.state(t); len(st) != 0 || len(e.domains(t)) != 0 {
		t.Fatalf("after down the remote state is %v and libvirt holds %v", st, e.domains(t))
	}
	if _, serr := os.Stat(session); !os.IsNotExist(serr) {
		t.Fatalf("the local session survived down: %v", serr)
	}
}

// TestLocalDownFailsAndKeepsStateWhenLibvirtCannotBeAsked (E4): the local
// behaviour change that comes with the class fix. `vm-target down` used to drop
// the state and the target dir whatever libvirt said; it now fails and keeps
// them, with and without a recorded domain UUID, and succeeds once libvirt
// answers.
func TestLocalDownFailsAndKeepsStateWhenLibvirtCannotBeAsked(t *testing.T) {
	for _, withUUID := range []bool{true, false} {
		name := "without a recorded UUID"
		if withUUID {
			name = "with a recorded UUID"
		}
		t.Run(name, func(t *testing.T) {
			e := newE2ERemote(t)
			vmDir := filepath.Join(t.TempDir(), "vms")
			saved := vtVMDir
			t.Cleanup(func() { vtVMDir = saved })
			vtVMDir = vmDir
			dir := filepath.Join(vmDir, "loc")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "id_ed25519"), []byte("k"), 0o600); err != nil {
				t.Fatal(err)
			}
			tg := vmtarget.Target{Name: "loc", Status: vmtarget.StatusRunning, Dir: dir, KeyPath: filepath.Join(dir, "id_ed25519")}
			if withUUID {
				tg.DomainUUID = "11111111-2222-4333-8444-555555555555"
				if err := os.MkdirAll(e.virsh+".d", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(e.virsh+".d", "loc"), []byte(tg.DomainUUID+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			store, err := statefile.New[vmtarget.Target](e.localData, "vm-targets.json", 1, "vmtarget")
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Save([]vmtarget.Target{tg}); err != nil {
				t.Fatal(err)
			}

			before := readOrEmpty(e.virshLog)
			e.libvirtDown(t, true)
			out, derr := executeVT(t, "vm-target", "down", "--name", "loc")
			if derr == nil || !strings.Contains(derr.Error(), "libvirt could not tell whether the domain exists") {
				t.Fatalf("down with libvirt unreachable: err = %v\n%s", derr, out)
			}
			for _, c := range e2eNewVirshCalls(t, e, before) {
				if c == "destroy" || c == "undefine" || c == "net-update" || c == "net-dumpxml" {
					t.Errorf("down ran virsh %s although libvirt could not be asked", c)
				}
			}
			if got, lerr := store.Load(); lerr != nil || len(got) != 1 || got[0].Name != "loc" {
				t.Fatalf("the local state was dropped: %v, %v", got, lerr)
			}
			if _, serr := os.Stat(filepath.Join(dir, "id_ed25519")); serr != nil {
				t.Fatalf("the target dir was removed: %v", serr)
			}
			e.libvirtDown(t, false)
			if _, derr := executeVT(t, "vm-target", "down", "--name", "loc"); derr != nil {
				t.Fatalf("down once libvirt answers: %v", derr)
			}
			if got, _ := store.Load(); len(got) != 0 {
				t.Fatalf("state after the retry: %v", got)
			}
		})
	}
}
