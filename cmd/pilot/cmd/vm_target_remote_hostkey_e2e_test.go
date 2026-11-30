package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The remote host-key class (INV-R), end to end through cobra, ssh and a real
// worker Manager: the controller removes its session (the only way to reach or
// clean the target) only after the worker says the target is absent, and a
// guest whose host key cannot be read never keeps `down` from removing it.

// hostKeyE2E is a remote host whose guest ssh is the given shell body, and a
// base image for it.
func hostKeyE2E(t *testing.T, guestSSH string) (*e2eRemote, string) {
	t.Helper()
	e := newE2ERemote(t)
	base := filepath.Join(t.TempDir(), "base.qcow2")
	if err := os.WriteFile(base, []byte("fake-qcow2"), 0o644); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(t.TempDir(), "guest-ssh")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\n"+guestSSH+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PILOT_SSH_BIN", shim)
	return e, base
}

// TestVMTargetRemoteUpHostKeyUnreadableTearsDown (MR-1, R3): the guest comes
// up but its host key file cannot be read. The worker's Up fails as any failed
// up: it destroys and undefines the domain and clears its state; the
// controller then confirms the absence with the worker and removes the
// session it created. Nothing is left on either host.
func TestVMTargetRemoteUpHostKeyUnreadableTearsDown(t *testing.T) {
	e, base := hostKeyE2E(t, `case "$*" in
  *ssh_host_ed25519_key.pub*) echo 'cat: /etc/ssh/ssh_host_ed25519_key.pub: No such file or directory' >&2; exit 1 ;;
esac
exit 0`)
	out, err := executeVT(t, "vm-target", "up", "--remote", "lab", "--name", "dev-dns", "--base-image", base)
	if err == nil || !strings.Contains(err.Error(), "host key") {
		t.Fatalf("up err = %v, want a failure naming the host key\n%s", err, out)
	}
	if st := e.state(t); len(st) != 0 {
		t.Fatalf("remote state after the failed up = %v", st)
	}
	// Teardown acts on the domain's UUID (not its name) and libvirt confirms
	// it is gone before anything else is removed.
	virsh := mustRead(t, e.virshLog)
	for _, want := range []string{"destroy ", "undefine "} {
		if !strings.Contains(virsh, want) {
			t.Errorf("the worker did not run virsh %q:\n%s", want, virsh)
		}
	}
	if strings.Contains(virsh, "destroy tester-dev-dns") || strings.Contains(virsh, "undefine tester-dev-dns") {
		t.Errorf("the worker tore the domain down by name:\n%s", virsh)
	}
	if left := e.domains(t); len(left) != 0 {
		t.Errorf("libvirt still holds %v after the failed up", left)
	}
	session := filepath.Join(e.localData, "vm-target-remote", "lab", "dev-dns")
	if _, err := os.Stat(session); !os.IsNotExist(err) {
		t.Fatalf("the local session survived a torn-down target: %v", err)
	}
	if out, err := executeVT(t, "vm-target", "list", "--remote", "lab"); err != nil || !strings.Contains(out, "no targets") {
		t.Fatalf("list after the failed up: %q, %v", out, err)
	}
}

// TestVMTargetRemoteKeptFailedUpCanBeDowned (SA-1, R3): with --keep-on-failure
// the guest's ssh never answers, so the kept VM has no host key and a get of
// it fails. The controller keeps the session, and `down` removes the VM, the
// worker's state and the session anyway.
func TestVMTargetRemoteKeptFailedUpCanBeDowned(t *testing.T) {
	e, base := hostKeyE2E(t, `echo 'ssh: connect to host 192.168.122.42 port 22: Connection refused' >&2
exit 255`)
	savedKeep, savedSSHT := vtKeepOnFailure, vtSSHTimeout
	t.Cleanup(func() { vtKeepOnFailure, vtSSHTimeout = savedKeep, savedSSHT })
	out, err := executeVT(t, "vm-target", "up", "--remote", "lab", "--name", "dev-keep", "--base-image", base, "--keep-on-failure", "--ssh-timeout", "1s")
	if err == nil {
		t.Fatalf("up succeeded although the guest ssh never answers\n%s", out)
	}
	if want := "pilot vm-target down --remote lab --name dev-keep"; !strings.Contains(err.Error(), want) {
		t.Fatalf("up err = %v, want the cleanup hint %q", err, want)
	}
	if st := e.state(t); len(st) != 1 {
		t.Fatalf("remote state after the kept failure = %v", st)
	}
	session := filepath.Join(e.localData, "vm-target-remote", "lab", "dev-keep")
	if _, err := os.Stat(filepath.Join(session, "id_ed25519")); err != nil {
		t.Fatalf("the kept target's controller key: %v", err)
	}

	// The same guest cannot answer a get either: that must not block down.
	if out, err := executeVT(t, "vm-target", "show-inventory", "--remote", "lab", "--name", "dev-keep"); err == nil {
		t.Fatalf("show-inventory of a target without a host key succeeded:\n%s", out)
	}
	if out, err := executeVT(t, "vm-target", "down", "--remote", "lab", "--name", "dev-keep"); err != nil {
		t.Fatalf("down of the kept target: %v\n%s", err, out)
	}
	if st := e.state(t); len(st) != 0 {
		t.Fatalf("remote state after down = %v", st)
	}
	if _, err := os.Stat(session); !os.IsNotExist(err) {
		t.Fatalf("the session survived down: %v", err)
	}
	if virsh := mustRead(t, e.virshLog); !strings.Contains(virsh, "destroy ") || strings.Contains(virsh, "destroy tester-dev-keep") {
		t.Fatalf("down did not destroy the domain by its UUID:\n%s", virsh)
	}
	if left := e.domains(t); len(left) != 0 {
		t.Fatalf("libvirt still holds %v after down", left)
	}
}
