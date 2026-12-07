package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/spec"
)

// requireLiveAnsible finds the ansible and ansible-vault the test drives. Where the series is one
// pilot supports it is the real thing; a CI job that runs these tests has the pinned toolchain
// (ansible_core_pin_consistency_test.go), so a missing binary there is a failure and not a skip.
func requireLiveAnsible(t *testing.T) (series string) {
	t.Helper()
	for _, bin := range []string{"ansible", "ansible-vault", "python3"} {
		if _, err := exec.LookPath(bin); err != nil {
			if os.Getenv("CI") != "" || os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
				t.Fatalf("%s is not on PATH: %v", bin, err)
			}
			t.Skipf("%s is not on PATH: %v", bin, err)
		}
	}
	out, err := exec.Command("ansible", "--version").Output()
	if err != nil {
		t.Fatalf("ansible --version: %v", err)
	}
	first, _, _ := strings.Cut(string(out), "\n")
	series, ok := ansible.SeriesOfVersionLine(first)
	if !ok || !ansible.SeriesSupported(series) {
		t.Skipf("%q is not an ansible-core series pilot supports", first)
	}
	return series
}

// liveMaskedFixture is a local inventory and a vault-encrypted group_vars file whose one value is word,
// opened with a vault password drawn at run time (nothing secret is in a file of the repo).
func liveMaskedFixture(t *testing.T, word string) *VerifySpecTool {
	t.Helper()
	dir := t.TempDir()
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "vault-pass")
	if err := os.WriteFile(pw, []byte(hex.EncodeToString(buf)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "vars.plain.yml")
	if err := os.WriteFile(plain, []byte("pilot_masktest_word: \""+word+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// group_vars next to the inventory: both the per-host JSON run and the one-line run load it, the
	// way an operator's vault does, and the vault password comes from the environment.
	if err := os.MkdirAll(filepath.Join(dir, "group_vars"), 0o700); err != nil {
		t.Fatal(err)
	}
	vars := filepath.Join(dir, "group_vars", "all.yml")
	if out, err := exec.Command("ansible-vault", "encrypt", "--vault-password-file", pw, "--output", vars, plain).CombinedOutput(); err != nil {
		t.Fatalf("ansible-vault encrypt: %v: %s", err, out)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	inv := filepath.Join(dir, "inventory.ini")
	if err := os.WriteFile(inv, []byte("h1 ansible_connection=local ansible_python_interpreter="+python+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "ansible.cfg")
	if err := os.WriteFile(cfg, []byte("[defaults]\nhost_key_checking = False\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &VerifySpecTool{
		Inventory: inv,
		Env:       []string{"ANSIBLE_CONFIG=" + cfg, "ANSIBLE_VAULT_PASSWORD_FILE=" + pw, "ANSIBLE_HOME=" + filepath.Join(dir, "home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(dir, "tmp")},
	}
}

// The recurrence guard of issue #455's field-name half, against the real Ansible on the machine:
// the vault holds the word `stdout`, and a row whose command exited 2 (and printed the 2) expects 0.
// ansible-core 2.19 prints the real result, so the row fails on the echoed 2. ansible-core 2.22
// prints the placeholder for the key `stdout`, and the row must be refused, not passed: before
// the fix it passed on 2.22 (stdout "" and no failure).
func TestLiveVaultValueThatIsAFieldNameDoesNotPassARow(t *testing.T) {
	series := requireLiveAnsible(t)
	tool := liveMaskedFixture(t, "stdout")
	row := spec.Row{ID: "C1", Command: "sh -c 'exit 2'; echo $?", Expected: "0"}

	rows := tool.runAnsiblePerHost(context.Background(), row, []string{"h1"}, 60, 1, nil)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	oneLine := tool.runAnsibleAdHoc(context.Background(), row, "h1", 60)

	for name, got := range map[string]VerifyRow{"per-host": rows[0], "one-line": oneLine} {
		switch series {
		case "2.19":
			if got.Status != "fail" || !strings.Contains(got.Detail, "rc-from-stdout=2") {
				t.Errorf("ansible-core %s, %s: %+v, want fail on the echoed 2", series, name, got)
			}
		default:
			if got.Status != "fail" || got.ProbeStatus != string(callbackStatusRunnerError) || !strings.Contains(got.Detail, ansible.MaskPlaceholder) {
				t.Errorf("ansible-core %s, %s: %+v, want fail with probe_status runner_error that names the placeholder: the output is masked and is not compared with Expected", series, name, got)
			}
		}
	}
}
