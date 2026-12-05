package cmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/hotfix"
	"github.com/kjelly/pilot/internal/tools"
)

// The acceptance of `pilot hotfix wazuh-manager-upgrade` runs rows that need `become` (C1-C3 and C12). When the
// operator chose to type the sudo password for the run, the observation and the apply take it with
// --ask-become-pass; the acceptance probes have no stdin and a timeout, so they take it from the environment of
// their own process. These tests drive the real hotfixManagerVerify (the production value, not the seam the CLI
// harness replaces) and the real tools.VerifySpecTool against a fake `ansible` that behaves like a manager whose
// sudo wants a password: it accepts only the right ANSIBLE_BECOME_PASS and records every call.

const hotfixBecomeTestPassword = "s3cret-pw"

// hotfixBecomeFake installs the fake ansible and returns the file it logs to. A call is logged as
// `<argv> | become_env=<1|0|wrong>` (never the value). It answers `--list-hosts` like Ansible does, the sudo
// check (the read-only manager-version observation) with the captured document of a 4.14.11 manager when the
// password is right, and every other call (the probes) with a passing `0` when it is a become call carrying the
// right password; a become call without it fails as sudo does.
func hotfixBecomeFake(t *testing.T) string {
	t.Helper()
	return hotfixBecomeFakeMode(t, false)
}

// hotfixBecomeFakeMode is hotfixBecomeFake; passwordlessSudo makes it accept a become call without a password,
// like a manager whose sudo is NOPASSWD. A `--list-hosts` for the whole inventory (`all`, no -l) answers with
// three hosts, so a call that is not scoped to the manager is visible to the tests; every narrower pattern, or
// `-l`, answers with the manager only.
func hotfixBecomeFakeMode(t *testing.T, passwordlessSudo bool) string {
	t.Helper()
	passwordless := "0"
	if passwordlessSudo {
		passwordless = "1"
	}
	bin := t.TempDir()
	work := t.TempDir()
	logPath := filepath.Join(work, "calls.log")
	versionDoc := filepath.Join(work, "version.json")
	if err := os.WriteFile(versionDoc, []byte(hotfixMgrUpVersionDoc(t, "4.14.11")), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := `#!/bin/sh
state=unset
if [ -n "${ANSIBLE_BECOME_PASS+x}" ]; then
  if [ "$ANSIBLE_BECOME_PASS" = '` + hotfixBecomeTestPassword + `' ]; then state=1; else state=wrong; fi
fi
echo "ansible $* | become_env=$state" >> '` + logPath + `'
case "$*" in
  *--list-hosts*)
    case "$*" in
      "all "*" -l "*) printf '  hosts (1):\n    mgr-1\n' ;;
      "all "*) printf '  hosts (3):\n    agent-1\n    log-1\n    mgr-1\n' ;;
      *) printf '  hosts (1):\n    mgr-1\n' ;;
    esac
    exit 0 ;;
esac
become=0
for a in "$@"; do [ "$a" = "-b" ] && become=1; done
if [ "$become" = 1 ] && [ "$state" != 1 ] && [ '` + passwordless + `' != 1 ]; then
  printf '%s\n' '{"plays":[{"tasks":[{"hosts":{"mgr-1":{"failed":true,"msg":"Incorrect sudo password","rc":1,"stdout":"","stderr":"","unreachable":false}}}]}]}'
  exit 2
fi
case "$*" in
  *manager-version*) cat '` + versionDoc + `'; exit 0 ;;
esac
printf '%s\n' '{"plays":[{"tasks":[{"hosts":{"mgr-1":{"changed":true,"failed":false,"rc":0,"stdout":"0","stderr":"","unreachable":false}}}]}]}'
`
	if err := os.WriteFile(filepath.Join(bin, "ansible"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "ansible-inventory"), []byte("#!/bin/sh\necho '{}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func hotfixBecomeCalls(t *testing.T, logPath string) []string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func runHotfixBecomeVerify(t *testing.T, askBecome bool, stdin string) (rows []tools.VerifyRow, logPath, output string, err error) {
	t.Helper()
	return runHotfixBecomeVerifyIn(t, askBecome, stdin, false, "")
}

// runHotfixBecomeVerifyIn is runHotfixBecomeVerify with the fake's sudo mode and the directory the command runs
// in (empty: the repository root, where docs/verification/wazuh-manager.md is read).
func runHotfixBecomeVerifyIn(t *testing.T, askBecome bool, stdin string, passwordlessSudo bool, dir string) (rows []tools.VerifyRow, logPath, output string, err error) {
	t.Helper()
	root := repoRootForTest(t)
	t.Chdir(filepath.Join(root, "cmd", "pilot", "cmd")) // the fixture is read relative to the package directory
	logPath = hotfixBecomeFakeMode(t, passwordlessSudo)
	if dir == "" {
		dir = root
	}
	t.Chdir(dir) // the spec path the command reads is relative to the repository root
	var out bytes.Buffer
	rows, err = hotfixManagerVerify(context.Background(), hotfixManagerVerifyParams{
		Inventory: filepath.Join(t.TempDir(), "inventory.yml"), Manager: "mgr-1", Stage: "sandbox",
		Vault: vaultInput{AskBecomePass: askBecome}, Stdin: strings.NewReader(stdin), Out: &out, Timeout: 30 * time.Second,
	})
	return rows, logPath, out.String(), err
}

// TestHotfixManagerVerifyKeepsTheSudoPasswordChoice is the regression for the merge review's P2: the acceptance
// dropped --ask-become-pass, so on a manager whose sudo needs a password C1-C3 and C12 failed after a successful
// upgrade. Every probe is now a become call that carries the one password the operator typed, and the password
// is on no argv, in no call that is not a probe or the check of the password itself, and not in the output.
func TestHotfixManagerVerifyKeepsTheSudoPasswordChoice(t *testing.T) {
	rows, logPath, out, err := runHotfixBecomeVerify(t, true, hotfixBecomeTestPassword+"\n")
	if err != nil {
		t.Fatalf("hotfixManagerVerify: %v", err)
	}
	if err := judgeManagerVerifyRows(rows, "mgr-1", hotfix.WazuhManagerUpgradeVerifyRows()); err != nil {
		t.Fatalf("the acceptance rows did not pass with the right sudo password: %v (rows %+v)", err, rows)
	}
	log := strings.Join(hotfixBecomeCalls(t, logPath), "\n")
	if strings.Contains(log, hotfixBecomeTestPassword) || strings.Contains(out, hotfixBecomeTestPassword) {
		t.Fatalf("the sudo password is on an argv or in the output:\n%s\n%s", log, out)
	}
	if strings.Contains(log, "--ask-become-pass") {
		t.Fatalf("the probes cannot prompt: --ask-become-pass must not reach them:\n%s", log)
	}
	probes, checks := 0, 0
	for _, call := range hotfixBecomeCalls(t, logPath) {
		switch {
		case strings.Contains(call, "--list-hosts"), strings.Contains(call, "ansible-inventory"):
			// Resolution does not run a probe and does not get the password.
			if !strings.HasSuffix(call, "become_env=unset") {
				t.Errorf("a host resolution call got the sudo password: %s", call)
			}
		case strings.Contains(call, "manager-version"):
			checks++
			if !strings.HasSuffix(call, "become_env=1") || !strings.Contains(call, " -b ") {
				t.Errorf("the password check is not a become call with the password: %s", call)
			}
		case strings.Contains(call, " -m raw "):
			// The connection warm-up needs no privilege.
		default:
			probes++
			if !strings.Contains(call, " -b ") || !strings.HasSuffix(call, "become_env=1") {
				t.Errorf("a probe is not a become call carrying the password: %s", call)
			}
		}
	}
	if checks != 1 {
		t.Errorf("the password must be checked once, got %d checks", checks)
	}
	if probes != len(hotfix.WazuhManagerUpgradeVerifyRows()) {
		t.Errorf("probe calls = %d, want one per acceptance row (%d)", probes, len(hotfix.WazuhManagerUpgradeVerifyRows()))
	}
}

// A mistyped password is found by the check, before any probe runs, and asked for again; three failures stop
// the acceptance without running a probe, with an error that says the password was the problem.
func TestHotfixManagerVerifyAsksAgainOnAWrongSudoPassword(t *testing.T) {
	rows, logPath, out, err := runHotfixBecomeVerify(t, true, "wrong\n"+hotfixBecomeTestPassword+"\n")
	if err != nil {
		t.Fatalf("hotfixManagerVerify after one wrong password: %v", err)
	}
	if err := judgeManagerVerifyRows(rows, "mgr-1", hotfix.WazuhManagerUpgradeVerifyRows()); err != nil {
		t.Fatalf("rows after one wrong password: %v", err)
	}
	if !strings.Contains(out, "1/3") {
		t.Errorf("the operator is not told the first password failed:\n%s", out)
	}
	_ = logPath

	_, logPath, _, err = runHotfixBecomeVerify(t, true, "a\nb\nc\n")
	if err == nil || !strings.Contains(err.Error(), "sudo 密碼") {
		t.Fatalf("three wrong passwords: err = %v, want a sudo password error", err)
	}
	for _, call := range hotfixBecomeCalls(t, logPath) {
		if strings.Contains(call, "-m shell") || strings.Contains(call, "sh -c") {
			t.Errorf("a probe ran although no password passed the check: %s", call)
		}
	}
}

// Without the choice, nothing changes: no prompt, no password in any environment.
func TestHotfixManagerVerifyWithoutTheSudoPasswordChoiceCarriesNone(t *testing.T) {
	rows, logPath, _, err := runHotfixBecomeVerify(t, false, "must-not-be-read\n")
	if err != nil {
		t.Fatalf("hotfixManagerVerify: %v", err)
	}
	// The fake fails a become call that has no password, so a manager that wants one fails the rows, as before.
	if judgeManagerVerifyRows(rows, "mgr-1", hotfix.WazuhManagerUpgradeVerifyRows()) == nil {
		t.Fatalf("rows passed without a sudo password against a manager that needs one: %+v", rows)
	}
	for _, call := range hotfixBecomeCalls(t, logPath) {
		if !strings.HasSuffix(call, "become_env=unset") {
			t.Errorf("a call carried a sudo password the operator did not give: %s", call)
		}
	}
}

// hotfixVerifyScopeViolations reports every call of the acceptance that is not a host listing and is not a call
// on the manager, and every call that writes (the copy module, or the pilot-verify.env file).
func hotfixVerifyScopeViolations(calls []string, manager string) []string {
	var bad []string
	for _, call := range calls {
		argv := strings.TrimPrefix(call, "ansible ")
		if strings.Contains(argv, "pilot-verify.env") || strings.Contains(argv, " -m copy ") {
			bad = append(bad, "writes a target file: "+call)
			continue
		}
		if strings.Contains(argv, "--list-hosts") {
			continue
		}
		if fields := strings.Fields(argv); len(fields) == 0 || fields[0] != manager {
			bad = append(bad, "call on something other than the manager: "+call)
		}
	}
	return bad
}

// TestHotfixManagerVerifyReachesOnlyTheManagerWithIssuerSet is the regression for the merge review's P2: with
// KEYCLOAK_ISSUER in the operator's environment, the v1 verifier wrote /etc/pilot-verify.env to every inventory
// host (`ansible all -m copy`) before the manager scope was applied, so the read-only acceptance of the hotfix
// changed hosts outside the one authorized manager. The fake answers `all` with three hosts, so a call that is
// not scoped to the manager is visible. Both sudo choices: the typed password and none.
func TestHotfixManagerVerifyReachesOnlyTheManagerWithIssuerSet(t *testing.T) {
	for _, tc := range []struct {
		name      string
		askBecome bool
		stdin     string
		nopasswd  bool
	}{
		{"typed sudo password", true, hotfixBecomeTestPassword + "\n", false},
		{"no sudo password", false, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEYCLOAK_ISSUER", "https://idp.example.invalid/realms/x")
			rows, logPath, _, err := runHotfixBecomeVerifyIn(t, tc.askBecome, tc.stdin, tc.nopasswd, "")
			if err != nil {
				t.Fatalf("hotfixManagerVerify: %v", err)
			}
			if err := judgeManagerVerifyRows(rows, "mgr-1", hotfix.WazuhManagerUpgradeVerifyRows()); err != nil {
				t.Fatalf("the acceptance rows did not pass: %v (rows %+v)", err, rows)
			}
			calls := hotfixBecomeCalls(t, logPath)
			if bad := hotfixVerifyScopeViolations(calls, "mgr-1"); len(bad) > 0 {
				t.Fatalf("the acceptance went outside the manager:\n%s\nall calls:\n%s", strings.Join(bad, "\n"), strings.Join(calls, "\n"))
			}
			probes := 0
			for _, call := range calls {
				if !strings.Contains(call, "--list-hosts") && !strings.Contains(call, "manager-version") {
					probes++
				}
			}
			if want := len(hotfix.WazuhManagerUpgradeVerifyRows()); probes != 4 || probes != want {
				t.Errorf("probe calls = %d, want 4 (C1, C2, C3, C12; the hotfix lists %d rows)", probes, want)
			}
		})
	}
}

// The scope oracle of the test above must see what it is for: the literal call the removed staging made, and a
// probe on another host, are violations; a listing and a probe on the manager are not.
func TestHotfixVerifyScopeOracleFlagsWritesAndForeignHosts(t *testing.T) {
	bad := []string{
		`ansible all -i /tmp/inventory.yml -m copy -a dest=/etc/pilot-verify.env content="KEYCLOAK_ISSUER=x\n" mode=0644 | become_env=unset`,
		`ansible agent-1 -i /tmp/inventory.yml -m command -a true | become_env=unset`,
		`ansible mgr-1 -i /tmp/inventory.yml -m copy -a dest=/etc/x content=y | become_env=unset`,
	}
	for _, call := range bad {
		if len(hotfixVerifyScopeViolations([]string{call}, "mgr-1")) == 0 {
			t.Errorf("the scope check did not flag %q", call)
		}
	}
	good := []string{
		"ansible all -i /tmp/inventory.yml --list-hosts | become_env=unset",
		"ansible mgr-1 -i /tmp/inventory.yml -m command -a true -b | become_env=1",
	}
	if got := hotfixVerifyScopeViolations(good, "mgr-1"); len(got) != 0 {
		t.Errorf("the scope check flagged calls of a read-only acceptance: %v", got)
	}
}

const hotfixIsolatedMutationSpec = `---
schemaVersion: 2
compatibility: {minPilotVersion: "0.9"}
intent: {summary: wazuh-manager acceptance, source: test, maintainer: sre}
targets: {roles: [wazuh-manager]}
inputs: []
traceability: {components: [wazuh-manager]}
defaults:
  become: false
  action: {mode: readOnly}
---
# Verification Spec — wazuh-manager (test copy)

## Checks
` + "```yaml" + `
- id: C1
  category: container
  check: a row that would mutate
  probe: "touch /tmp/pilot-hotfix-test-marker && printf 0"
  action:
    mode: isolatedMutation
    authorization: explicit
    residualRisk: temporary test marker
    cleanup:
      required: true
      probe: "rm -f /tmp/pilot-hotfix-test-marker"
      expect: {exitCode: 0}
  expect: {stdout: {equals: "0"}}
- id: C2
  category: container
  check: read only
  probe: "printf 0"
  expect: {stdout: {equals: "0"}}
- id: C3
  category: container
  check: read only
  probe: "printf 0"
  expect: {stdout: {equals: "0"}}
- id: C12
  category: functional
  check: read only
  probe: "printf 0"
  expect: {stdout: {equals: "0"}}
` + "```" + `
`

// TestHotfixManagerVerifyRefusesAnIsolatedMutationRow: the acceptance is read-only. If the spec ever moves to v2
// and a selected row is an isolatedMutation row, the verifier refuses it instead of the hotfix authorizing it.
func TestHotfixManagerVerifyRefusesAnIsolatedMutationRow(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, filepath.FromSlash(hotfix.WazuhManagerUpgradeSpec))
	if err := os.MkdirAll(filepath.Dir(specPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(specPath, []byte(hotfixIsolatedMutationSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	_, logPath, _, err := runHotfixBecomeVerifyIn(t, false, "", true, dir)
	if err == nil || !strings.Contains(err.Error(), "requires the isolatedMutation authorization runner") {
		t.Fatalf("err = %v, want a refusal that names the isolatedMutation authorization runner", err)
	}
	if _, statErr := os.Stat(logPath); statErr == nil {
		for _, call := range hotfixBecomeCalls(t, logPath) {
			if call != "" && !strings.Contains(call, "--list-hosts") {
				t.Errorf("a probe ran although the isolatedMutation row was refused: %s", call)
			}
		}
	}
}

// TestHotfixReadBecomePasswordReadsOneLineWithoutOverReading: stdin is shared with the Ansible runs, so the
// reader takes exactly one line and leaves the rest.
func TestHotfixReadBecomePasswordReadsOneLineWithoutOverReading(t *testing.T) {
	in := strings.NewReader("first\r\nsecond\n")
	got, err := hotfixReadBecomePassword(in, &bytes.Buffer{})
	if err != nil || got != "first" {
		t.Fatalf("first read = %q, %v; want \"first\"", got, err)
	}
	rest, _ := hotfixReadBecomePassword(in, &bytes.Buffer{})
	if rest != "second" {
		t.Fatalf("second read = %q; the first read consumed more than its line", rest)
	}
}
