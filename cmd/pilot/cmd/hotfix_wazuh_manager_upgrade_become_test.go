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
    printf '  hosts (1):\n    mgr-1\n'; exit 0 ;;
esac
become=0
for a in "$@"; do [ "$a" = "-b" ] && become=1; done
if [ "$become" = 1 ] && [ "$state" != 1 ]; then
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
	root := repoRootForTest(t)
	t.Chdir(filepath.Join(root, "cmd", "pilot", "cmd")) // the fixture is read relative to the package directory
	logPath = hotfixBecomeFake(t)
	t.Chdir(root) // the spec path the command reads is relative to the repository root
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
