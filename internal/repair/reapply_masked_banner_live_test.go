package repair

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// liveBannerRun runs the real ansible-playbook of the machine, as `ansible-playbook --check`, over a
// one-host inventory whose group_vars file is vault-encrypted and holds the one string `word`, opened
// with a vault password drawn at run time (nothing secret is in a file of the repo). It skips where
// no supported series is installed, and fails in a CI job that is meant to have the toolchain.
func liveBannerRun(t *testing.T, word, playbook string, args ...string) (series, stdout string, exit int) {
	t.Helper()
	for _, bin := range []string{"ansible-playbook", "ansible-vault", "python3"} {
		if _, err := exec.LookPath(bin); err != nil {
			if os.Getenv("CI") != "" || os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
				t.Fatalf("%s is not on PATH: %v", bin, err)
			}
			t.Skipf("%s is not on PATH: %v", bin, err)
		}
	}
	version, err := exec.Command("ansible-playbook", "--version").Output()
	if err != nil {
		t.Fatalf("ansible-playbook --version: %v", err)
	}
	first, _, _ := strings.Cut(string(version), "\n")
	series, ok := ansible.SeriesOfVersionLine(first)
	if !ok || !ansible.SeriesSupported(series) {
		t.Skipf("%q is not an ansible-core series pilot supports", first)
	}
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
	if err := os.MkdirAll(filepath.Join(dir, "group_vars"), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ansible-vault", "encrypt", "--vault-password-file", pw, "--output", filepath.Join(dir, "group_vars", "all.yml"), plain).CombinedOutput(); err != nil {
		t.Fatalf("ansible-vault encrypt: %v: %s", err, out)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "inventory.ini"), []byte("h1 ansible_connection=local ansible_python_interpreter="+python+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ansible.cfg"), []byte("[defaults]\nhost_key_checking = False\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "play.yml"), []byte(playbook), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ansible-playbook", append([]string{"-i", filepath.Join(dir, "inventory.ini"), filepath.Join(dir, "play.yml")}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "ANSIBLE_CONFIG="+filepath.Join(dir, "ansible.cfg"), "ANSIBLE_VAULT_PASSWORD_FILE="+pw,
		"ANSIBLE_HOME="+filepath.Join(dir, "home"), "ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "tmp"), "ANSIBLE_NOCOLOR=1")
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run()
	exit = 0
	if ee, ok := err.(*exec.ExitError); ok {
		exit = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("ansible-playbook: %v", err)
	}
	return series, out.String(), exit
}

// The recurrence guard of the banner half of issue #455, against the real Ansible on the machine:
// the vault holds the word PLAY, and the check-mode run skips the task that renders the config
// (`when: not ansible_check_mode`). ansible-core 2.19 prints the recap, so the preview is
// unsupported because a task was skipped. ansible-core 2.22 prints the banner as "<placeholder>
// RECAP", so there is no anchor to find, and the preview must be unsupported because the recap is
// masked, not supported with nothing to change (which is what it was).
func TestLiveMaskedBannerDoesNotMakeACheckModePreviewTrusted(t *testing.T) {
	series, stdout, exit := liveBannerRun(t, "PLAY", `- name: Check controller recap
  hosts: all
  gather_facts: false
  tasks:
    - name: render the config
      ansible.builtin.debug:
        msg: hello
    - name: restart the service
      ansible.builtin.command: /usr/bin/true
      when: not ansible_check_mode
`, "--check", "--diff")
	if exit != 0 {
		t.Fatalf("ansible-core %s: exit %d, want 0 (the run is fine, only its display is masked): %s", series, exit, stdout)
	}
	preview, err := runPreview(context.Background(), func(context.Context, string, string, string, string) (string, int, error) {
		return stdout, exit, nil
	}, "play.yml", "inventory.ini", "h1", "sandbox")
	if err != nil {
		t.Fatal(err)
	}
	if preview.Supported {
		t.Fatalf("ansible-core %s: the preview of a run that skipped its config task is supported (estimated %d changes)", series, preview.EstimatedChanged)
	}
	switch series {
	case "2.19":
		if !strings.Contains(preview.UnsupportedReason, "1 task(s) were skipped") {
			t.Errorf("ansible-core %s: reason = %q, want the skipped task", series, preview.UnsupportedReason)
		}
	default:
		if !strings.Contains(preview.UnsupportedReason, ansible.MaskPlaceholder) {
			t.Errorf("ansible-core %s: reason = %q, want it to say the recap is masked (names the placeholder)", series, preview.UnsupportedReason)
		}
	}
}
