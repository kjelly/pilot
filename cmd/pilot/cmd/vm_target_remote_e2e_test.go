package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Public keys made with ssh-keygen for these tests (no private half kept).
const (
	e2eControllerPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJU7Z6Wpb7hgx8yHhWmeEAw9/nLRShdIeII6ycI1Vtzn pilot-remote-lab"
	e2eGuestHostKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKBbxX4yOrVeK5yC4wJBvbJqLSnJhwn6n0O+XJgzUMs1"
	e2eUUID          = "0aea78d3-778e-4a60-b2d8-35e41947dfbd"
)

// e2eRemote is a remote KVM host simulated on this machine: an ssh that
// runs the remote command here (/bin/sh -c, as a login shell would), a real
// pilot binary uploaded as the worker, and shims for the tools the worker's
// vmtarget runs (virsh, qemu-img, cloud-localds, setfacl, the guest ssh).
type e2eRemote struct {
	dataDir, vmDir, localData, virshLog, sshLog string
}

func newE2ERemote(t *testing.T) *e2eRemote {
	t.Helper()
	if testing.Short() {
		t.Skip("builds pilot")
	}
	resetVtRemote(t)
	bin := buildPilotBinary(t)
	root := t.TempDir()
	e := &e2eRemote{
		dataDir:   filepath.Join(root, "remote-data"),
		vmDir:     filepath.Join(root, "remote-vms"),
		localData: filepath.Join(root, "local-data"),
		virshLog:  filepath.Join(root, "virsh.log"),
		sshLog:    filepath.Join(root, "ssh.log"),
	}
	shims := filepath.Join(root, "shims")
	if err := os.MkdirAll(shims, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) string {
		p := filepath.Join(shims, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The jump: record the remote command, then run it here.
	ssh := write("ssh", `log="`+e.sshLog+`"
while [ $# -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift
printf '%s\n' "$*" >> "$log"
exec /bin/sh -c "$*"`)
	t.Setenv("PILOT_VIRSH_BIN", write("virsh", `echo "$@" >> "`+e.virshLog+`"
case "$1" in
  dominfo) exit 1 ;;
  domifaddr) echo " vnet0      52:54:00:aa:bb:cc    ipv4         192.168.122.42/24" ;;
  net-dhcp-leases) echo " Expiry Time           MAC address         Protocol   IP address           Hostname" ;;
  net-dumpxml) echo "<network><ip><dhcp><range start='192.168.122.2' end='192.168.122.254'/></dhcp></ip></network>" ;;
  domuuid) printf '%s\n\n' "${E2E_UUID:-`+e2eUUID+`}" ;;
  domstate) echo running ;;
esac
exit 0`))
	t.Setenv("PILOT_QEMU_IMG_BIN", write("qemu-img", "exit 0"))
	t.Setenv("PILOT_CLOUD_LOCALDS_BIN", write("cloud-localds", `: > "$1"`))
	t.Setenv("PILOT_SETFACL_BIN", write("setfacl", "exit 0"))
	// The guest: its host key file, the clock recovery after a revert,
	// and success for anything else.
	t.Setenv("PILOT_SSH_BIN", write("guest-ssh", `case "$*" in
  *ssh_host_ed25519_key.pub*) echo "`+e2eGuestHostKey+` root@dev-guest" ;;
  *pilot-restore-clock*) date -u +%s ;;
esac
exit 0`))
	// Both the worker's and the controller's keys come from this keygen.
	t.Setenv("PILOT_SSH_KEYGEN_BIN", write("ssh-keygen", `f=""
while [ $# -gt 0 ]; do [ "$1" = "-f" ] && f="$2"; shift; done
echo private > "$f"; echo "`+e2eControllerPub+`" > "$f.pub"`))
	// Neither side may clean this machine's real Ansible fact cache.
	t.Setenv("ANSIBLE_CACHE_PLUGIN", "memory")

	cfg := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(cfg, []byte("vm_target:\n  remotes:\n    lab:\n      ssh_host: kvm-lab\n      name_prefix: tester\n"+
		"      remote_data_dir: "+e.dataDir+"\n      vm_dir: "+e.vmDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	savedCfg, savedData, savedSSH, savedExe := cfgFile, dataDir, vtRemoteSSH, vtRemoteExecutable
	t.Cleanup(func() { cfgFile, dataDir, vtRemoteSSH, vtRemoteExecutable = savedCfg, savedData, savedSSH, savedExe })
	cfgFile, dataDir = cfg, e.localData
	vtRemoteSSH = ssh
	vtRemoteExecutable = func() (string, error) { return bin, nil }
	savedName, savedBase, savedSnap, savedRoll := vtName, vtBaseImage, vtSnapTag, vtRollTag
	t.Cleanup(func() { vtName, vtBaseImage, vtSnapTag, vtRollTag = savedName, savedBase, savedSnap, savedRoll })
	return e
}

func (e *e2eRemote) state(t *testing.T) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.dataDir, "state", "vm-targets.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Targets []map[string]any `json:"targets"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("remote state %s: %v", data, err)
	}
	return doc.Targets
}

func (e *e2eRemote) run(t *testing.T, args ...string) string {
	t.Helper()
	out, err := executeVT(t, args...)
	if err != nil {
		t.Fatalf("pilot %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// TestVMTargetRemoteEndToEnd drives the Phase 1 commands from their cobra
// entry through ssh to a real pilot worker and back (spec §6, AGENTS.md
// §5.15): the VM exists only in the remote state, the local side holds the
// controller key and the pinned host key, and the inventory reaches the
// guest through the jump host.
func TestVMTargetRemoteEndToEnd(t *testing.T) {
	e := newE2ERemote(t)
	base := filepath.Join(t.TempDir(), "base.qcow2")
	if err := os.WriteFile(base, []byte("fake-qcow2"), 0o644); err != nil {
		t.Fatal(err)
	}

	out := e.run(t, "vm-target", "up", "--remote", "lab", "--name", "dev-dns", "--base-image", base)
	for _, want := range []string{"✓ target dev-dns up", "ip        : 192.168.122.42", "`pilot vm-target show-inventory --remote lab --name dev-dns`"} {
		if !strings.Contains(out, want) {
			t.Errorf("up output is missing %q:\n%s", want, out)
		}
	}
	st := e.state(t)
	if len(st) != 1 || st[0]["name"] != "tester-dev-dns" || st[0]["domain_uuid"] != e2eUUID || st[0]["host_key"] != e2eGuestHostKey {
		t.Fatalf("remote state = %v", st)
	}
	userData, err := os.ReadFile(filepath.Join(e.vmDir, "tester-dev-dns", "user-data"))
	if err != nil || strings.Count(string(userData), e2eControllerPub) < 1 {
		t.Fatalf("the guest does not authorize the controller key (%v):\n%s", err, userData)
	}
	if _, err := os.Stat(filepath.Join(e.localData, "vm-targets.json")); !os.IsNotExist(err) {
		t.Fatalf("a remote up wrote this host's vm-target state: %v", err)
	}
	session := filepath.Join(e.localData, "vm-target-remote", "lab", "dev-dns")
	known, err := os.ReadFile(filepath.Join(session, "known_hosts"))
	if err != nil || string(known) != "pilot-lab-tester-dev-dns "+e2eGuestHostKey+"\n" {
		t.Fatalf("pinned known_hosts = %q, %v", known, err)
	}

	if out := e.run(t, "vm-target", "list", "--remote", "lab"); !strings.Contains(out, "dev-dns") || strings.Contains(out, "tester-dev-dns") {
		t.Fatalf("list:\n%s", out)
	}
	inv := e.run(t, "vm-target", "show-inventory", "--remote", "lab", "--name", "dev-dns")
	for _, want := range []string{
		"    dev-dns:\n", "ansible_host: 192.168.122.42",
		"ansible_ssh_private_key_file: " + filepath.Join(session, "id_ed25519"),
		"ansible_ssh_common_args: -o ProxyJump=kvm-lab -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=" + filepath.Join(session, "known_hosts") + " -o HostKeyAlias=pilot-lab-tester-dev-dns",
	} {
		if !strings.Contains(inv, want) {
			t.Errorf("inventory is missing %q:\n%s", want, inv)
		}
	}
	if strings.Contains(inv, "tester-dev-dns:") {
		t.Fatalf("the remote domain became an inventory group:\n%s", inv)
	}
	if strings.Contains(inv, e.vmDir) || strings.Contains(inv, e.dataDir) {
		t.Fatalf("the inventory names a path on the remote host:\n%s", inv)
	}

	e.run(t, "vm-target", "exec", "--remote", "lab", "--name", "dev-dns", "--", "true")
	e.run(t, "vm-target", "snapshot", "--remote", "lab", "--name", "dev-dns", "--tag", "s1")
	e.run(t, "vm-target", "rollback", "--remote", "lab", "--name", "dev-dns", "--tag", "s1")
	virsh, _ := os.ReadFile(e.virshLog)
	for _, want := range []string{"snapshot-create-as tester-dev-dns s1", "snapshot-revert tester-dev-dns s1"} {
		if !strings.Contains(string(virsh), want) {
			t.Errorf("the worker did not run virsh %q:\n%s", want, virsh)
		}
	}

	// A domain with the target's name that pilot did not create.
	t.Setenv("E2E_UUID", "7a36c49b-25ff-4f05-aeb4-45b135dcaf2e")
	if out, err := executeVT(t, "vm-target", "down", "--remote", "lab", "--name", "dev-dns"); err == nil || !strings.Contains(err.Error(), "refusing to touch a domain pilot did not create") {
		t.Fatalf("down of a foreign domain: %v\n%s", err, out)
	}
	if len(e.state(t)) != 1 {
		t.Fatal("a refused down removed the remote record")
	}
	t.Setenv("E2E_UUID", e2eUUID)

	e.run(t, "vm-target", "down", "--remote", "lab", "--name", "dev-dns")
	if st := e.state(t); len(st) != 0 {
		t.Fatalf("remote state after down = %v", st)
	}
	if _, err := os.Stat(session); !os.IsNotExist(err) {
		t.Fatalf("the local session survived down: %v", err)
	}
	if out, err := executeVT(t, "vm-target", "down", "--remote", "lab", "--name", "dev-dns"); err == nil || !strings.Contains(err.Error(), `no target named "tester-dev-dns"`) {
		t.Fatalf("a second down must report the missing target: %v\n%s", err, out)
	}
	for _, line := range strings.Split(strings.TrimSpace(mustRead(t, e.sshLog)), "\n") {
		if !strings.HasPrefix(line, "sh -c '") {
			t.Fatalf("a remote command not wrapped in sh -c: %q", line)
		}
	}
}

// TestVMTargetRemoteRefusesWhatItCannotDo: the combinations spec §3.2 rules
// out are refused before anything runs on either host.
func TestVMTargetRemoteRefusesWhatItCannotDo(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"vm-target", "up", "--remote", "lab", "--name", "x", "--services", "local"}, "does not support host services"},
		{[]string{"vm-target", "up", "--remote", "lab", "--name", "x", "--vm-dir", "/srv/vms"}, "--vm-dir is a directory on this host"},
		{[]string{"vm-target", "run", "--remote", "lab", "--name", "x", "--sandbox", "playbooks/test/hello-localhost.yml"}, "--sandbox does not support remote"},
		{[]string{"vm-target", "test", "--remote", "lab", "--name", "x", "--playbook", "p.yml", "--spec", "s.md", "--evidence-controller", "pinned", "--evidence-record", "r.md"}, "--evidence-controller does not support remote"},
		{[]string{"vm-target", "topology", "up", "--remote", "lab", "--topology", "x.yaml"}, ""},
	} {
		t.Run(strings.Join(tc.args[1:3], " "), func(t *testing.T) {
			resetVtRemote(t)
			remoteTestConfig(t, "")
			// These flags bind package variables that other commands (the
			// topology test's evidence flags) read too: restore them.
			savedVMDir, savedServices, savedName := vtVMDir, vtServices, vtName
			savedRecord, savedController := vtEvidenceRecord, vtEvidenceController
			t.Cleanup(func() {
				vtVMDir, vtServices, vtName = savedVMDir, savedServices, savedName
				vtEvidenceRecord, vtEvidenceController = savedRecord, savedController
			})
			vtVMDir, vtServices, vtName = "", "none", ""
			log := unreachableRemote(t)
			out, err := executeVT(t, tc.args...)
			if err == nil || tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}
			if tc.want == "" && strings.Contains(out, "no targets") {
				t.Fatalf("ran on this host: %s", out)
			}
			if tc.want != "" {
				if data, _ := os.ReadFile(log); len(data) != 0 {
					t.Fatalf("ssh ran for a refused command: %s", data)
				}
			}
		})
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
