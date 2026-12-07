package cmd

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// liveBannerRun runs the real ansible-playbook of the machine over a one-host inventory, with the
// vault-encrypted vars file `-e @vault.yml` holding the one string `word`, opened with a vault
// password drawn at run time (nothing secret is in a file of the repo). It skips where no supported
// series is installed, and fails in a CI job that is meant to have the toolchain.
func liveBannerRun(t *testing.T, word, playbook string) (series, stdout string, exit int) {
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
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("vault-pass", hex.EncodeToString(buf)+"\n")
	plain := write("vars.plain.yml", "pilot_masktest_word: \""+word+"\"\n")
	vault := filepath.Join(dir, "vault.yml")
	if out, err := exec.Command("ansible-vault", "encrypt", "--vault-password-file", pw, "--output", vault, plain).CombinedOutput(); err != nil {
		t.Fatalf("ansible-vault encrypt: %v: %s", err, out)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	inv := write("inventory.ini", "h1 ansible_connection=local ansible_python_interpreter="+python+"\n")
	cfg := write("ansible.cfg", "[defaults]\nhost_key_checking = False\n")
	play := write("play.yml", playbook)
	cmd := exec.Command("ansible-playbook", "-i", inv, "-e", "@"+vault, play)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "ANSIBLE_CONFIG="+cfg, "ANSIBLE_VAULT_PASSWORD_FILE="+pw,
		"ANSIBLE_HOME="+filepath.Join(dir, "home"), "ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "tmp"), "ANSIBLE_NOCOLOR=1")
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		exit = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("ansible-playbook: %v", err)
	}
	return series, out.String(), exit
}

// The recurrence guard of the banner half of issue #455 for the readers of the deploy transaction,
// against the real Ansible on the machine: the vault holds the word PLAY and the play matches no
// host. ansible-core 2.19 prints the recap with no host, which is "no host matched" (checkAppliedHosts
// refuses, as it always did). ansible-core 2.22 prints the play header and the banner masked, so
// there is no anchor to find, and checkAppliedHosts, which tolerates a run with no recap when it is
// not asked for every host, must refuse it as a masked recap and not accept it as a run it cannot see.
func TestLiveMaskedBannerIsRefusedByTheDeployReaders(t *testing.T) {
	series, stdout, exit := liveBannerRun(t, "PLAY", `- name: Nothing matches
  hosts: nosuchgroup
  gather_facts: false
  tasks:
    - name: touch
      ansible.builtin.command: /usr/bin/true
`)
	if exit != 0 {
		t.Fatalf("ansible-core %s: exit %d, want 0: %s", series, exit, stdout)
	}
	for _, requireEvery := range []bool{false, true} {
		err := checkAppliedHosts(stdout, []string{"h1"}, requireEvery)
		if err == nil {
			t.Fatalf("ansible-core %s, requireEvery=%v: a run that applied to no host was accepted", series, requireEvery)
		}
		switch series {
		case "2.19":
			if !strings.Contains(err.Error(), "沒有比對到任何預定主機") || strings.Contains(err.Error(), ansible.MaskPlaceholder) {
				t.Errorf("ansible-core %s: err = %v, want the plain no-hosts-matched failure", series, err)
			}
		default:
			if !strings.Contains(err.Error(), ansible.MaskPlaceholder) {
				t.Errorf("ansible-core %s: err = %v, want a refusal that names the placeholder (the recap is masked)", series, err)
			}
		}
	}
	_, countErr := idempotencyChangedCount(stdout)
	switch series {
	case "2.19":
		if !errors.Is(countErr, errNoPlayRecap) {
			t.Errorf("ansible-core %s: idempotencyChangedCount err = %v, want the absent-hosts error", series, countErr)
		}
	default:
		if !errors.Is(countErr, ansible.ErrMaskedRecap) {
			t.Errorf("ansible-core %s: idempotencyChangedCount err = %v, want ansible.ErrMaskedRecap", series, countErr)
		}
	}
}
