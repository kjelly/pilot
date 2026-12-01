package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Public keys made with ssh-keygen for these tests (no private half kept).
const (
	e2eControllerPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJU7Z6Wpb7hgx8yHhWmeEAw9/nLRShdIeII6ycI1Vtzn pilot-remote-lab"
	e2eGuestHostKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKBbxX4yOrVeK5yC4wJBvbJqLSnJhwn6n0O+XJgzUMs1"
	// A placeholder UUID for a domain pilot did not create.
	e2eForeignUUID = "bbbbbbbb-2222-4222-8222-222222222222"
)

// e2eRemote is a remote KVM host simulated on this machine: an ssh that
// runs the remote command here (/bin/sh -c, as a login shell would), this
// test binary uploaded as the worker and acting as pilot (it has no libvirt
// QEMU account to grant, so only that step is replaced), and shims for the
// tools the worker's vmtarget runs (virsh, qemu-img, cloud-localds, setfacl,
// the guest ssh).
type e2eRemote struct {
	dataDir, vmDir, localData, virshLog, sshLog string
	// virsh is the shim path; its state lives next to it (see the shim).
	virsh string
}

func newE2ERemote(t *testing.T) *e2eRemote {
	t.Helper()
	resetVtRemote(t)
	// The uploaded worker is this test binary acting as pilot (see
	// runAsPilotIfRequested); the fake ssh passes the variable on.
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(testAsPilotEnv, "1")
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
	// libvirt as far as the worker's vmtarget asks it: defined domains are files
	// in <shim>.d (name -> UUID; `define` adds one with a UUID made from the
	// name, `undefine` removes it by name or UUID), `domuuid` and
	// `list --all --name` read them in the shapes captured from libvirt 12.0.0.
	// <shim>.outage, when it exists, makes every call print its content on
	// stderr and exit 1, as virsh does when libvirt cannot be reached.
	e.virsh = write("virsh", `echo "$@" >> "`+e.virshLog+`"
if [ -f "$0.outage" ]; then cat "$0.outage" >&2; exit 1; fi
case "$1" in
  define)
    n=$(sed -n 's/.*<name>\(.*\)<\/name>.*/\1/p' "$2" | head -n 1)
    h=$(printf '%s' "$n" | cksum | cut -d' ' -f1)
    mkdir -p "$0.d"; printf '%08x-0000-4000-8000-%012x\n' "$h" "$h" > "$0.d/$n"; exit 0 ;;
  domuuid)
    if [ ! -f "$0.d/$2" ]; then echo "error: failed to get domain '$2'" >&2; exit 1; fi
    printf '%s\n\n' "$(cat "$0.d/$2")"; exit 0 ;;
  list)
    for f in "$0.d"/*; do [ -e "$f" ] && echo "$(basename "$f")"; done
    echo; exit 0 ;;
  undefine)
    for f in "$0.d"/*; do
      [ -e "$f" ] || continue
      if [ "$(basename "$f")" = "$2" ] || [ "$(cat "$f")" = "$2" ]; then rm -f "$f"; fi
    done
    exit 0 ;;
  domifaddr) echo " vnet0      52:54:00:aa:bb:cc    ipv4         192.168.122.42/24" ;;
  net-dhcp-leases) echo " Expiry Time           MAC address         Protocol   IP address           Hostname" ;;
  net-dumpxml) echo "<network><ip><dhcp><range start='192.168.122.2' end='192.168.122.254'/></dhcp></ip></network>" ;;
  domstate) echo running ;;
esac
exit 0`)
	t.Setenv("PILOT_VIRSH_BIN", e.virsh)
	t.Setenv("PILOT_QEMU_IMG_BIN", write("qemu-img", "exit 0"))
	t.Setenv("PILOT_CLOUD_LOCALDS_BIN", write("cloud-localds", `: > "$1"`))
	t.Setenv("PILOT_SETFACL_BIN", write("setfacl", "exit 0"))
	// The guest: its host key file, the clock recovery after a revert,
	// and success for anything else.
	// <virsh shim>.outage-at-hostkey (a file holding virsh's stderr) makes the
	// host key read fail and take libvirt away with it: the moment a remote Up
	// fails with a libvirt that cannot confirm its own cleanup.
	t.Setenv("PILOT_SSH_BIN", write("guest-ssh", `case "$*" in
  *ssh_host_ed25519_key.pub*)
    if [ -f "`+e.virsh+`.outage-at-hostkey" ]; then cp "`+e.virsh+`.outage-at-hostkey" "`+e.virsh+`.outage"; echo "cat: /etc/ssh/ssh_host_ed25519_key.pub: No such file or directory" >&2; exit 1; fi
    echo "`+e2eGuestHostKey+` root@dev-guest" ;;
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

// domains lists the libvirt domains of the simulated host, name to UUID.
func (e *e2eRemote) domains(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(e.virsh + ".d")
	if os.IsNotExist(err) {
		return out
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range entries {
		out[de.Name()] = strings.TrimSpace(mustRead(t, filepath.Join(e.virsh+".d", de.Name())))
	}
	return out
}

// libvirtDown makes every virsh call of the simulated host fail the way virsh
// does when its daemon socket does not exist (the real capture in
// internal/vmtarget/testdata/virsh-capture); up lifts it.
func (e *e2eRemote) libvirtDown(t *testing.T, down bool) {
	t.Helper()
	p := e.virsh + ".outage"
	if !down {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(p, []byte(e2eLibvirtOutage), 0o644); err != nil {
		t.Fatal(err)
	}
}

// e2eLibvirtOutage is virsh's stderr when its daemon socket is missing, from
// internal/vmtarget/testdata/virsh-capture/domuuid-nosocket.stderr (libvirt 12.0.0).
const e2eLibvirtOutage = "error: failed to connect to the hypervisor\nerror: Failed to connect socket to '/run/pilot-test/missing.sock': No such file or directory\n\n"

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
	if len(st) != 1 || st[0]["name"] != "tester-dev-dns" || st[0]["domain_uuid"] == "" || st[0]["domain_uuid"] != e.domains(t)["tester-dev-dns"] || st[0]["host_key"] != e2eGuestHostKey {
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
	recordedUUID := e.domains(t)["tester-dev-dns"]
	if err := os.WriteFile(e.virsh+".d/tester-dev-dns", []byte(e2eForeignUUID+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := executeVT(t, "vm-target", "down", "--remote", "lab", "--name", "dev-dns"); err == nil || !strings.Contains(err.Error(), "refusing to touch a domain pilot did not create") {
		t.Fatalf("down of a foreign domain: %v\n%s", err, out)
	}
	if len(e.state(t)) != 1 {
		t.Fatal("a refused down removed the remote record")
	}
	// The refused down must not take the local way in with it: the session
	// (controller key, public key, pinned known_hosts) is removed only after
	// the worker's down succeeded or answered not_found.
	for _, f := range []string{"id_ed25519", "id_ed25519.pub", "known_hosts"} {
		if _, err := os.Stat(filepath.Join(session, f)); err != nil {
			t.Fatalf("a refused down removed the local session file %s: %v", f, err)
		}
	}
	if err := os.WriteFile(e.virsh+".d/tester-dev-dns", []byte(recordedUUID+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	e.run(t, "vm-target", "down", "--remote", "lab", "--name", "dev-dns")
	if left := e.domains(t); len(left) != 0 {
		t.Fatalf("libvirt still holds %v after down", left)
	}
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

// TestVMTargetRemoteDuplicateUpKeepsTheLiveTargetsSession: an `up` of a name
// that already exists is refused by the worker, and must leave the live
// target reachable: its controller key and pinned host key are the only way
// in, so a failed second up may not remove them (nor drop its cached facts).
func TestVMTargetRemoteDuplicateUpKeepsTheLiveTargetsSession(t *testing.T) {
	e := newE2ERemote(t)
	base := filepath.Join(t.TempDir(), "base.qcow2")
	if err := os.WriteFile(base, []byte("fake-qcow2"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.run(t, "vm-target", "up", "--remote", "lab", "--name", "dev-dns", "--base-image", base)
	session := filepath.Join(e.localData, "vm-target-remote", "lab", "dev-dns")
	before := map[string]string{}
	for _, f := range []string{"id_ed25519", "id_ed25519.pub", "known_hosts"} {
		before[f] = mustRead(t, filepath.Join(session, f))
	}
	invBefore := e.run(t, "vm-target", "show-inventory", "--remote", "lab", "--name", "dev-dns")

	out, err := executeVT(t, "vm-target", "up", "--remote", "lab", "--name", "dev-dns", "--base-image", base)
	if err == nil || !strings.Contains(err.Error(), "already in state") {
		t.Fatalf("the duplicate up must be refused by the worker: err = %v\n%s", err, out)
	}
	if st := e.state(t); len(st) != 1 {
		t.Fatalf("remote state = %v", st)
	}
	for f, want := range before {
		got, rerr := os.ReadFile(filepath.Join(session, f))
		if rerr != nil || string(got) != want {
			t.Errorf("after the failed duplicate up the live target's %s is %q (%v), want it unchanged", f, got, rerr)
		}
	}
	if inv := e.run(t, "vm-target", "show-inventory", "--remote", "lab", "--name", "dev-dns"); inv != invBefore {
		t.Fatalf("show-inventory changed:\n%s\nwas:\n%s", inv, invBefore)
	}
	e.run(t, "vm-target", "ssh", "--remote", "lab", "--name", "dev-dns", "--", "true")
	e.run(t, "vm-target", "exec", "--remote", "lab", "--name", "dev-dns", "--", "true")
	// A fresh name that fails still leaves nothing (TestBackendUpFailureLeavesNoSession).
}

// TestVMTargetRemoteRefusesATargetNameThatIsNotADirectoryName: the logical
// name is a directory under the session tree that down and a failed up
// delete recursively, so a name with a path in it is refused before any
// ssh or filesystem change.
func TestVMTargetRemoteRefusesATargetNameThatIsNotADirectoryName(t *testing.T) {
	e := newE2ERemote(t)
	base := filepath.Join(t.TempDir(), "base.qcow2")
	if err := os.WriteFile(base, []byte("fake-qcow2"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Something outside the session tree that a traversal would delete.
	victim := filepath.Join(e.localData, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(victim, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions := filepath.Join(e.localData, "vm-target-remote")
	if err := os.MkdirAll(filepath.Join(sessions, "lab", "other"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"..", ".", "../../victim", "a/b"} {
		for _, args := range [][]string{
			{"vm-target", "up", "--remote", "lab", "--name", name, "--base-image", base},
			{"vm-target", "down", "--remote", "lab", "--name", name},
			{"vm-target", "show-inventory", "--remote", "lab", "--name", name},
		} {
			out, err := executeVT(t, args...)
			if err == nil || !strings.Contains(err.Error(), "invalid target name") {
				t.Errorf("%s: err = %v, want an invalid target name refusal\n%s", strings.Join(args[1:], " "), err, out)
			}
		}
	}
	if data, _ := os.ReadFile(e.sshLog); len(data) != 0 {
		t.Fatalf("ssh ran for a refused name: %s", data)
	}
	if got := mustRead(t, keep); got != "x" {
		t.Fatalf("a file outside the session tree changed: %q", got)
	}
	if _, err := os.Stat(filepath.Join(sessions, "lab", "other")); err != nil {
		t.Fatalf("another target's session was removed: %v", err)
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
		{[]string{"vm-target", "topology", "test", "--remote", "lab", "--topology", "x.yaml", "--playbook", "p.yml", "--verify", "s.md", "--evidence-controller", "pinned", "--evidence-record", "r.md"}, "topology test: --evidence-controller does not support remote"},
		{[]string{"vm-target", "topology", "up", "--remote", "lab", "--topology", "x.yaml"}, ""},
	} {
		t.Run(strings.Join(tc.args[1:3], " "), func(t *testing.T) {
			resetVtRemote(t)
			remoteTestConfig(t, "")
			// These flags bind package variables that other commands (the
			// topology test's evidence flags) read too: restore them.
			savedVMDir, savedServices, savedName := vtVMDir, vtServices, vtName
			savedRecord, savedController := vtEvidenceRecord, vtEvidenceController
			savedTopo, savedPlaybook, savedVerify := vtTopoSpecPath, vtTopoTestPlaybook, slices.Clone(vtTopoTestVerify)
			t.Cleanup(func() {
				vtVMDir, vtServices, vtName = savedVMDir, savedServices, savedName
				vtEvidenceRecord, vtEvidenceController = savedRecord, savedController
				vtTopoSpecPath, vtTopoTestPlaybook, vtTopoTestVerify = savedTopo, savedPlaybook, savedVerify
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

// TestVMTargetRemoteTopologyUpStopsWhenANodesExistenceIsUnknown: in a
// non-fresh `topology up` only "no such target" means a node is absent. A
// transport failure of the existence check leaves the node's state unknown,
// so no node is created (an up of a node that is live would be refused by
// the worker, and a request that did arrive must not be followed by
// another).
func TestVMTargetRemoteTopologyUpStopsWhenANodesExistenceIsUnknown(t *testing.T) {
	e := newE2ERemote(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "base.qcow2")
	if err := os.WriteFile(base, []byte("fake-qcow2"), 0o644); err != nil {
		t.Fatal(err)
	}
	topo := filepath.Join(dir, "remote-lab.yaml")
	if err := os.WriteFile(topo, []byte("services: none\nnodes:\n"+
		"  - name: dev-dns\n    base_image: "+base+"\n    groups: [dns]\n"+
		"  - name: dev-client\n    base_image: "+base+"\n    groups: [client]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	savedTopo, savedFresh := vtTopoSpecPath, vtTopoUpFresh
	t.Cleanup(func() { vtTopoSpecPath, vtTopoUpFresh = savedTopo, savedFresh })
	// dev-dns exists; dev-client does not.
	e.run(t, "vm-target", "up", "--remote", "lab", "--name", "dev-dns", "--base-image", base)

	// An ssh that records each worker request and cuts the connection of
	// the existence check of dev-client (ssh's own failure, exit 255).
	reqLog := filepath.Join(t.TempDir(), "requests.log")
	realSSH := vtRemoteSSH
	wrapper := filepath.Join(t.TempDir(), "ssh")
	script := "#!/bin/sh\ntmp=$(mktemp)\ncat > \"$tmp\"\n" +
		"grep -o '\"op\":\"[a-z_]*\",\"name\":\"[A-Za-z0-9_.-]*\"' \"$tmp\" >> " + reqLog + "\n" +
		"if grep -q '\"op\":\"get\",\"name\":\"tester-dev-client\"' \"$tmp\"; then\n" +
		"  rm -f \"$tmp\"; echo 'client_loop: send disconnect: Broken pipe' >&2; exit 255\nfi\n" +
		"exec " + realSSH + " \"$@\" < \"$tmp\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	vtRemoteSSH = wrapper

	out, err := executeVT(t, "vm-target", "topology", "up", "--remote", "lab", "--topology", topo)
	if err == nil || !strings.Contains(err.Error(), `node "dev-client": cannot tell whether it exists`) || !strings.Contains(err.Error(), "ssh failed (exit 255)") {
		t.Fatalf("err = %v, want the unknown existence to stop the run\n%s", err, out)
	}
	if strings.Contains(out, "provisioning") {
		t.Fatalf("a node was provisioned:\n%s", out)
	}
	got := mustRead(t, reqLog)
	if !strings.Contains(got, `"op":"get","name":"tester-dev-dns"`) || !strings.Contains(got, `"op":"get","name":"tester-dev-client"`) {
		t.Fatalf("the existence checks did not reach the worker (the test proves nothing):\n%s", got)
	}
	if strings.Contains(got, `"op":"up"`) {
		t.Fatalf("an up was issued after the existence check failed:\n%s", got)
	}
	if st := e.state(t); len(st) != 1 {
		t.Fatalf("remote state = %v", st)
	}
}

// TestVMTargetRemoteTopologyEndToEnd drives `topology up --fresh`,
// `topology inventory`, `topology snapshot`/`rollback` and `topology down`
// with --remote (spec §5.8, §7 W10): both nodes exist only on the remote
// host under the name prefix, they are wired to each other through the
// worker, the inventory reaches each through the jump host, --fresh refuses
// a node that already exists, and down leaves nothing on either side.
func TestVMTargetRemoteTopologyEndToEnd(t *testing.T) {
	e := newE2ERemote(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "base.qcow2")
	if err := os.WriteFile(base, []byte("fake-qcow2"), 0o644); err != nil {
		t.Fatal(err)
	}
	topo := filepath.Join(dir, "remote-lab.yaml")
	if err := os.WriteFile(topo, []byte("services: none\nnodes:\n"+
		"  - name: dev-dns\n    base_image: "+base+"\n    groups: [dns]\n    wire: [dev-client]\n"+
		"  - name: dev-client\n    base_image: "+base+"\n    groups: [client]\n    wire: [dev-dns]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Flags of other topology commands bind these too: restore them.
	savedTopo, savedFresh, savedTag := vtTopoSpecPath, vtTopoUpFresh, vtTopoTag
	t.Cleanup(func() { vtTopoSpecPath, vtTopoUpFresh, vtTopoTag = savedTopo, savedFresh, savedTag })

	out := e.run(t, "vm-target", "topology", "up", "--remote", "lab", "--topology", topo, "--fresh")
	for _, want := range []string{"✓ wired dev-client -> dev-dns", "✓ wired dev-dns -> dev-client"} {
		if !strings.Contains(out, want) {
			t.Errorf("topology up output is missing %q:\n%s", want, out)
		}
	}
	names := map[string]bool{}
	for _, tg := range e.state(t) {
		names[tg["name"].(string)] = true
	}
	if len(names) != 2 || !names["tester-dev-dns"] || !names["tester-dev-client"] {
		t.Fatalf("remote state names = %v", names)
	}
	if _, err := os.Stat(filepath.Join(e.localData, "vm-targets.json")); !os.IsNotExist(err) {
		t.Fatalf("a remote topology wrote this host's vm-target state: %v", err)
	}

	inv := filepath.Join(dir, "inventory.yml")
	e.run(t, "vm-target", "topology", "inventory", "--remote", "lab", "--topology", topo, "--out", inv)
	text := mustRead(t, inv)
	for _, want := range []string{"    dev-dns:\n", "    dev-client:\n", "-o ProxyJump=kvm-lab", "-o HostKeyAlias=pilot-lab-tester-dev-dns", "-o HostKeyAlias=pilot-lab-tester-dev-client",
		"    dns:\n      hosts:\n        dev-dns: {}", "    client:\n      hosts:\n        dev-client: {}"} {
		if !strings.Contains(text, want) {
			t.Errorf("topology inventory is missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "tester-dev-dns:") || strings.Contains(text, e.vmDir) {
		t.Fatalf("the inventory names the remote domain or a remote path:\n%s", text)
	}

	e.run(t, "vm-target", "topology", "snapshot", "--remote", "lab", "--topology", topo, "--tag", "t1")
	e.run(t, "vm-target", "topology", "rollback", "--remote", "lab", "--topology", topo, "--tag", "t1")
	virsh := mustRead(t, e.virshLog)
	for _, want := range []string{"snapshot-create-as tester-dev-dns t1", "snapshot-create-as tester-dev-client t1", "snapshot-revert tester-dev-dns t1", "snapshot-revert tester-dev-client t1"} {
		if !strings.Contains(virsh, want) {
			t.Errorf("the worker did not run virsh %q", want)
		}
	}

	// --fresh refuses a topology whose node already exists, before
	// creating anything.
	before := len(e.state(t))
	if out, err := executeVT(t, "vm-target", "topology", "up", "--remote", "lab", "--topology", topo, "--fresh"); err == nil || !strings.Contains(err.Error(), `--fresh requires node "dev-dns" to be absent`) {
		t.Fatalf("--fresh over an existing topology: %v\n%s", err, out)
	}
	if len(e.state(t)) != before {
		t.Fatal("a refused --fresh changed the remote state")
	}

	e.run(t, "vm-target", "topology", "down", "--remote", "lab", "--topology", topo)
	if st := e.state(t); len(st) != 0 {
		t.Fatalf("remote state after topology down = %v", st)
	}
	if entries, _ := os.ReadDir(filepath.Join(e.localData, "vm-target-remote", "lab")); len(entries) != 0 {
		t.Fatalf("sessions left after topology down: %v", entries)
	}
}

// TestVMTargetRemoteTopologyRefusesHostServices: a remote topology cannot
// use host services; asking for them is refused before ssh runs.
func TestVMTargetRemoteTopologyRefusesHostServices(t *testing.T) {
	for name, header := range map[string]string{
		"services local":        "services: local\n",
		"service capabilities":  "service_capabilities: [apt]\n",
		"a node's capabilities": "",
	} {
		t.Run(name, func(t *testing.T) {
			resetVtRemote(t)
			remoteTestConfig(t, "")
			log := unreachableRemote(t)
			savedTopo := vtTopoSpecPath
			t.Cleanup(func() { vtTopoSpecPath = savedTopo })
			node := "  - name: n1\n    base_image: ubuntu-24.04\n"
			if header == "" {
				node += "    service_capabilities: [apt]\n"
			}
			topo := filepath.Join(t.TempDir(), "t.yaml")
			if err := os.WriteFile(topo, []byte(header+"nodes:\n"+node), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := executeVT(t, "vm-target", "topology", "up", "--remote", "lab", "--topology", topo)
			if err == nil || !strings.Contains(err.Error(), "does not support host services") {
				t.Fatalf("err = %v\n%s", err, out)
			}
			if data, _ := os.ReadFile(log); len(data) != 0 {
				t.Fatalf("ssh ran: %s", data)
			}
		})
	}
}

// TestVMTargetTopologySharesOneRemoteBackend: every node of a remote
// topology goes through one Backend, so max_parallel bounds the whole
// topology; this host still gets a Manager per node.
func TestVMTargetTopologySharesOneRemoteBackend(t *testing.T) {
	resetVtRemote(t)
	remoteTestConfig(t, "lab")
	a, err := vtTopoBackend()
	if err != nil {
		t.Fatal(err)
	}
	b, err := vtTopoBackend()
	if err != nil {
		t.Fatal(err)
	}
	if vtRemoteBackend(a) == nil || a != b {
		t.Fatalf("remote backends %p and %p are not one", a, b)
	}
	_ = vtRemote.Set("")
	l1, err := vtTopoBackend()
	if err != nil {
		t.Fatal(err)
	}
	l2, _ := vtTopoBackend()
	if vtRemoteBackend(l1) != nil || l1 == l2 {
		t.Fatalf("local managers %p and %p: want two separate ones", l1, l2)
	}
}
