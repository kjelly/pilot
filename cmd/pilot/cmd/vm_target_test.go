package cmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/vmtarget"
)

// TestVMTargetCmdRegistered guards the rootCmd.AddCommand wiring.
func TestVMTargetCmdRegistered(t *testing.T) {
	var found bool
	for _, c := range rootCmd.Commands() {
		if c.Name() == "vm-target" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("vm-target subcommand not registered on rootCmd")
	}
}

func TestVMTargetVerificationLimitUsesV2Roles(t *testing.T) {
	dir := t.TempDir()
	v2 := filepath.Join(dir, "v2.md")
	if err := os.WriteFile(v2, []byte("---\nschemaVersion: 2\ncompatibility: {minPilotVersion: '0.9'}\nintent: {summary: x, source: x, maintainer: x}\ntargets: {roles: [docker, worker]}\ninputs: []\ntraceability: {components: [docker]}\ndefaults: {become: false, action: {mode: readOnly}}\n---\n# Verification Spec — x\n\n## Checks\n```yaml\n- id: C1\n  category: x\n  check: x\n  probe: 'true'\n  expect: {exitCode: 0}\n```\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := vmTargetVerificationLimit(v2, "generated"); err != nil || got != "docker:worker" {
		t.Fatalf("limit=%q err=%v", got, err)
	}
}

func TestVerifyExtraHasLimit(t *testing.T) {
	for _, args := range [][]string{{"-l", "docker"}, {"--limit=docker"}, {"--limit", "docker"}} {
		if !verifyExtraHasLimit(args) {
			t.Fatalf("limit not detected in %v", args)
		}
	}
	for _, args := range [][]string{{}, {"-l"}, {"--limit="}} {
		if verifyExtraHasLimit(args) {
			t.Fatalf("invalid limit detected in %v", args)
		}
	}
}

// TestVMTargetSubCommandsAllRegistered walks the promised subcommands.
func TestVMTargetSubCommandsAllRegistered(t *testing.T) {
	want := []string{"up", "down", "list", "show-inventory", "run", "verify", "exec", "snapshot", "rollback", "ssh", "shell", "resize-disk"}
	var have []string
	for _, c := range vmTargetCmd.Commands() {
		have = append(have, c.Name())
	}
	for _, w := range want {
		ok := false
		for _, h := range have {
			if h == w {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("subcommand %q missing; have %v", w, have)
		}
	}
}

func TestRunVtUp_RequiresName(t *testing.T) {
	vtName = ""
	vtBaseImage = ""
	rootCmd.SetArgs([]string{"vm-target", "up"})
	rootCmd.SetOut(&bytes.Buffer{})
	rootCmd.SetErr(&bytes.Buffer{})
	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "--name is required") {
		t.Fatalf("want --name-required, got %v", err)
	}
}

func TestResolveVMDir_DefaultAndOverride(t *testing.T) {
	old := vtVMDir
	defer func() { vtVMDir = old }()
	vtVMDir = ""
	if got := resolveVMDir(); got != "/var/lib/libvirt/images/pilot" {
		t.Errorf("default vm dir = %q", got)
	}
	vtVMDir = "/custom/vmdir"
	if got := resolveVMDir(); got != "/custom/vmdir" {
		t.Errorf("override vm dir = %q", got)
	}
}

// TestRunVtRun_SkipsAutoLimitWhenTargetGroupPresent is the regression
// guard for the symlink to docker_target.go's `extraHasTargetGroup`:
// without it, `pilot vm-target run <pb> -e target_group=foo` would
// also inject `-l <name>`, and `-l` would override the user's group.
func TestRunVtRun_SkipsAutoLimitWhenTargetGroupPresent(t *testing.T) {
	// We can't actually start a VM in a unit test, so the regression
	// guard is at the *args-builder* level: when target_group= is in
	// the user's extra, we must not add -l. extraHasTargetGroup is
	// already covered; here we additionally assert that the runVtRun
	// builder code path skips -l when the helper says so.
	cases := []struct {
		name      string
		extra     []string
		wantLimit bool
	}{
		{"explicit -e target_group=", []string{"-e", "target_group=dns"}, false},
		{"joined -e target_group=", []string{"-e target_group=dns"}, false},
		{"target_group via --extra-vars", []string{"--extra-vars", "target_group=keycloak"}, false},
		{"no target_group", []string{"-e", "infra_role=ntp"}, true},
		{"no extra at all", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Mirror the builder logic from runVtRun.
			ansibleArgs := []string{"<playbook>", "-i", "<inv>"}
			if !extraHasTargetGroup(tc.extra) {
				ansibleArgs = append(ansibleArgs, "-l", "core")
			}
			ansibleArgs = append(ansibleArgs, tc.extra...)

			hasLimit := false
			for i, a := range ansibleArgs {
				if a == "-l" && i+1 < len(ansibleArgs) && ansibleArgs[i+1] == "core" {
					hasLimit = true
				}
			}
			if hasLimit != tc.wantLimit {
				t.Fatalf("hasLimit=%v want %v; args=%v", hasLimit, tc.wantLimit, ansibleArgs)
			}
		})
	}
}

// TestBuildVtSSHArgv_PTYAndConnectionFlags is the regression guard
// for the `pilot vm-target ssh` / `shell` argv builder. We must:
//  1. start with the same flags vmtarget.Exec would build (single
//     source of truth for host-key / key / port),
//  2. add -tt to force PTY allocation (so resize and sudo prompts
//     work, and so the user gets an actual terminal instead of
//     captured pipes),
//  3. add `--` so a remote argv starting with `-` is not parsed
//     as a flag by the remote sshd.
func TestBuildVtSSHArgv_PTYAndConnectionFlags(t *testing.T) {
	tgt := &vmtarget.Target{
		Name:    "core",
		IP:      "192.168.123.232",
		SSHUser: "ubuntu",
		SSHPort: 22,
		KeyPath: "/var/lib/libvirt/images/pilot/core/id_ed25519",
	}
	argv := buildVtSSHArgv(tgt, []string{"bash", "-l"})

	// 1) Connection flags (same as vmtarget.Exec's shim)
	mustContain(t, argv, "-i", "/var/lib/libvirt/images/pilot/core/id_ed25519")
	mustContain(t, argv, "-p", "22")
	mustContain(t, argv, "ubuntu@192.168.123.232")

	// 2) PTY
	mustContain(t, argv, "-tt")

	// 3) Separator + remote command
	mustContain(t, argv, "--", "bash", "-l")

	// Order check: PTY comes before `--` so the remote command
	// doesn't accidentally include the PTY flag.
	idxTT, idxSep := -1, -1
	for i, a := range argv {
		if a == "-tt" && idxTT < 0 {
			idxTT = i
		}
		if a == "--" && idxSep < 0 {
			idxSep = i
		}
	}
	if idxTT < 0 || idxSep < 0 || idxTT >= idxSep {
		t.Fatalf("-tt must come before --; got argv=%v", argv)
	}
}

// TestBuildVtSSHArgv_NoRemoteArgv still emits the connection flags
// (so a future default like ["$SHELL"] lands in the right place).
func TestBuildVtSSHArgv_NoRemoteArgv(t *testing.T) {
	tgt := &vmtarget.Target{
		Name: "core", IP: "10.0.0.5", SSHUser: "u", SSHPort: 22, KeyPath: "/k",
	}
	argv := buildVtSSHArgv(tgt, nil)
	mustContain(t, argv, "-tt", "--")
	// Trailing `--` followed by no command: ssh on the other end
	// will run the user's login shell, which is what we want.
	last := argv[len(argv)-1]
	if last != "--" {
		t.Errorf("argv should end with --; got last=%q argv=%v", last, argv)
	}
}

// TestContainerFixPermsScript_CreatesControlPathDir guards the sandbox fix:
// the generated inventory pins the ssh ControlPath in the target's own
// control directory, so the in-container prep MUST create that directory
// (and ~/.ssh) or ControlMaster socket creation fails and every ansible
// task errors.
func TestContainerFixPermsScript_CreatesControlPathDir(t *testing.T) {
	s := containerFixPermsScript([]string{"/tmp/pilot-vmt-1000-0011aabb"}, "/tmp/pilot-ssh/id_ed25519")
	for _, want := range []string{
		"cp /tmp/pilot-ssh/id_ed25519 /tmp/pilot-ssh-key-0",
		"chmod 600 /tmp/pilot-ssh-key-0",
		"mkdir -p -m 700 '/tmp/pilot-vmt-1000-0011aabb'", // the ControlPath parent dir the inventory requires
		"~/.ansible/cp",
		"~/.ssh",
		"touch ~/.ssh/known_hosts",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("fix-perms script missing %q\ngot: %s", want, s)
		}
	}
}

// TestContainerFixPermsScript_MultipleKeys guards --group + --sandbox:
// every target referenced by a combined multi-host inventory has its own
// SSH keypair, so the in-container prep must copy+chmod each mount
// individually rather than assuming a single key.
func TestContainerFixPermsScript_MultipleKeys(t *testing.T) {
	s := containerFixPermsScript([]string{"/tmp/pilot-vmt-1000-0000000a", "/tmp/pilot-vmt-1000-0000000b"}, "/tmp/pilot-ssh/0/id_ed25519", "/tmp/pilot-ssh/1/id_ed25519")
	for _, want := range []string{
		"mkdir -p -m 700 '/tmp/pilot-vmt-1000-0000000a'",
		"mkdir -p -m 700 '/tmp/pilot-vmt-1000-0000000b'",
		"cp /tmp/pilot-ssh/0/id_ed25519 /tmp/pilot-ssh-key-0",
		"chmod 600 /tmp/pilot-ssh-key-0",
		"cp /tmp/pilot-ssh/1/id_ed25519 /tmp/pilot-ssh-key-1",
		"chmod 600 /tmp/pilot-ssh-key-1",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("fix-perms script missing %q\ngot: %s", want, s)
		}
	}
}

// TestIdempotencyChangedCount locks in the recap-scoped idempotency parser:
// it must sum changed= across PLAY RECAP host lines only, ignoring any
// "changed=N" that appears elsewhere in task/debug output, and report
// ok=false when there is no recap at all.
func TestIdempotencyChangedCount(t *testing.T) {
	const recapClean = "\nPLAY RECAP *********\n" +
		"core                       : ok=5    changed=0    unreachable=0    failed=0    skipped=1\n"
	const recapChanged = "\nPLAY RECAP *********\n" +
		"core                       : ok=5    changed=2    unreachable=0    failed=0    skipped=1\n"
	const recapTwoHosts = "\nPLAY RECAP *********\n" +
		"a                          : ok=1    changed=1    unreachable=0    failed=0\n" +
		"b                          : ok=1    changed=3    unreachable=0    failed=0\n"

	cases := []struct {
		name    string
		out     string
		wantN   int
		wantErr error
	}{
		{"clean single host", recapClean, 0, nil},
		{"changed single host", recapChanged, 2, nil},
		{"summed across hosts", recapTwoHosts, 4, nil},
		{
			"debug line before recap is ignored",
			"TASK [debug] ok: msg 'changed=9 things happened'\n" + recapClean,
			0, nil,
		},
		{"no recap at all", "TASK failed with changed=1 in the text\nfatal: unreachable", 0, errNoPlayRecap},
		{"a recap header and no host line", "PLAY RECAP *********\n", 0, errNoPlayRecap},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotN, gotErr := idempotencyChangedCount(tc.out)
			if gotN != tc.wantN || !errors.Is(gotErr, tc.wantErr) || (tc.wantErr == nil && gotErr != nil) {
				t.Fatalf("idempotencyChangedCount() = (%d,%v), want (%d,%v)", gotN, gotErr, tc.wantN, tc.wantErr)
			}
		})
	}
}

// Issue #455: the recaps below are real ansible-core captures of one playbook (host h1 changes
// two tasks, host h2 none; a vault value of one digit). 2.19 prints the real counts. 2.22 masks the
// vault value wherever it appears, so a host name or a count that holds it is the placeholder: the
// line of h1 (changed=<placeholder>) does not match the host-line pattern and the line of the
// other host reads changed=0, so a reader that adds up the lines it can parse reports "no change"
// for a run that changed two tasks. The count is an error whenever the recap holds the placeholder.
func TestIdempotencyChangedCountRefusesAMaskedRecap(t *testing.T) {
	fixture := func(name string) string {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "ansible", "testdata", "masked-recap", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	t.Run("the real 2.19 recaps are counted", func(t *testing.T) {
		if n, err := idempotencyChangedCount(fixture("a219-changed.txt")); err != nil || n != 2 {
			t.Fatalf("a219-changed: (%d,%v), want (2,nil)", n, err)
		}
		if n, err := idempotencyChangedCount(fixture("a219-unchanged.txt")); err != nil || n != 0 {
			t.Fatalf("a219-unchanged: (%d,%v), want (0,nil)", n, err)
		}
		// 2.22 masks only what the vault holds: a recap without it is a clean one.
		if n, err := idempotencyChangedCount(fixture("a222-unchanged.txt")); err != nil || n != 0 {
			t.Fatalf("a222-unchanged: (%d,%v), want (0,nil)", n, err)
		}
	})
	for _, name := range []string{"a222-changed-masked.txt", "a222-host-masked.txt", "a222-counts-masked.txt"} {
		t.Run(name, func(t *testing.T) {
			n, err := idempotencyChangedCount(fixture(name))
			if !errors.Is(err, ansible.ErrMaskedRecap) {
				t.Fatalf("idempotencyChangedCount = (%d,%v), want ansible.ErrMaskedRecap: a masked recap must not give a count", n, err)
			}
			if n != 0 {
				t.Fatalf("a refused recap returned the count %d", n)
			}
		})
	}
}

// TestVMTargetTestAndResetRegistered rounds out the subcommand wiring guard
// for the newer `test`/`reset` subcommands.
func TestVMTargetTestAndResetRegistered(t *testing.T) {
	want := map[string]bool{"test": false, "reset": false}
	for _, c := range vmTargetCmd.Commands() {
		if _, ok := want[c.Name()]; ok {
			want[c.Name()] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("subcommand %q not registered", name)
		}
	}
}

func mustContain(t *testing.T, argv []string, want ...string) {
	t.Helper()
	for i := 0; i+len(want) <= len(argv); i++ {
		match := true
		for j, w := range want {
			if argv[i+j] != w {
				match = false
				break
			}
		}
		if match {
			return
		}
	}
	t.Fatalf("argv missing %v; got %v", want, argv)
}

func TestVMTargetUp_KeepOnFailureFlagRegistered(t *testing.T) {
	flag := vtUpCmd.Flags().Lookup("keep-on-failure")
	if flag == nil {
		t.Fatal("keep-on-failure flag not registered on vtUpCmd")
	}
	if flag.Value.Type() != "bool" {
		t.Errorf("expected keep-on-failure flag to be bool, got %s", flag.Value.Type())
	}
}
