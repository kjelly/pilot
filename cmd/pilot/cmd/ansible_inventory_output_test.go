package cmd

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
)

// Issue #455: ansible-core 2.22 masks every vault-decrypted value in what Ansible DISPLAYS, and
// `ansible-inventory --list` displays its listing unless it is told to write it (--output). pilot
// starts ansible-inventory through ansible.InventoryArgs at every start, so the document it reads
// is the one Ansible writes, with the real values. These tests do not need the 2.22 lane to mean
// something: the fake ansible-inventory below does what 2.22 does, whatever Ansible is installed.
// It prints the real document only when it is asked to write it (`--output /dev/stdout`), and the
// document with the placeholder where the vault value was otherwise, so a start that forgets the
// channel reads the placeholder and the test fails. The vault value is made up when the test runs:
// nothing secret is in the repository.

func madeUpToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "t" + hex.EncodeToString(b)
}

// maskingInventory is a fake ansible-inventory on PATH. real is what Ansible writes to --output;
// what it displays is real with every occurrence of secret replaced by the placeholder, which is
// what 2.22 does to a vault-decrypted value (a substring replace, in keys and in values).
type maskingInventory struct {
	record string // file the arguments of every start are appended to, one line per start
}

func installMaskingInventory(t *testing.T, real, secret string) maskingInventory {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	realPath := write("real.json", real, 0o600)
	maskedPath := write("masked.json", strings.ReplaceAll(real, secret, ansible.MaskPlaceholder), 0o600)
	record := filepath.Join(dir, "record")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + record + `"
prev=
for arg in "$@"; do
  if [ "$prev" = "--output" ] && [ "$arg" = "/dev/stdout" ]; then
    cat "` + realPath + `"
    exit 0
  fi
  prev=$arg
done
cat "` + maskedPath + `"
`
	write("ansible-inventory", script, 0o755)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return maskingInventory{record: record}
}

// starts returns the argument lines of the ansible-inventory starts so far.
func (m maskingInventory) starts(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(m.record)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

// wroteItsOutput reports whether args asked Ansible to write the document to the process's stdout.
func wroteItsOutput(args string) bool {
	return strings.HasSuffix(args, " --output /dev/stdout")
}

func (m maskingInventory) requireOneStartThatWritesItsOutput(t *testing.T) {
	t.Helper()
	starts := m.starts(t)
	if len(starts) != 1 || !wroteItsOutput(starts[0]) {
		t.Fatalf("ansible-inventory starts = %q, want exactly one that ends with --output /dev/stdout", starts)
	}
}

const maskingListing = `{"_meta":{"hostvars":{"ipa-1":{"ansible_host":"%SECRET%","bind_value":"%SECRET%-x"}}},"all":{"children":["ungrouped","freeipa-server"]},"freeipa-server":{"hosts":["ipa-1"]},"ungrouped":{}}`

func listingWith(secret string) string { return strings.ReplaceAll(maskingListing, "%SECRET%", secret) }

// A vault value that is the whole ansible_host of a host: what a reader acts on is the address,
// and the fake gives it the placeholder when the document is displayed.
func TestListingStartsAskAnsibleToWriteTheDocument(t *testing.T) {
	t.Run("the deploy snapshot (the preflight, the lock and the run's variables read it)", func(t *testing.T) {
		secret := madeUpToken(t)
		fake := installMaskingInventory(t, listingWith(secret), secret)
		snapshot, err := loadDeployInventorySnapshotWithArgs(context.Background(), "inventory.yml", []string{"-e", "@vars.yml"})
		if err != nil {
			t.Fatalf("the listing was refused: %v", err)
		}
		if got := snapshot.HostVars["ipa-1"]["ansible_host"]; got != secret {
			t.Fatalf("ansible_host of ipa-1 is not the vault value: the snapshot read a masked listing (contains the placeholder: %v)", ansible.Masked(toString(got)))
		}
		fake.requireOneStartThatWritesItsOutput(t)
	})

	t.Run("the deploy runner's variables", func(t *testing.T) {
		secret := madeUpToken(t)
		fake := installMaskingInventory(t, listingWith(secret), secret)
		hostVars, err := resolveInventoryVariables(context.Background(), "inventory.yml", nil, vaultInput{ExtraVarsFile: "vars.yml"})
		if err != nil {
			t.Fatalf("the listing was refused: %v", err)
		}
		if got := hostVars["ipa-1"]["ansible_host"]; got != secret {
			t.Fatalf("ansible_host of ipa-1 is not the vault value: the preflight read a masked listing (contains the placeholder: %v)", ansible.Masked(toString(got)))
		}
		fake.requireOneStartThatWritesItsOutput(t)
	})

	t.Run("the extra-vars listing that decides the target group", func(t *testing.T) {
		secret := madeUpToken(t)
		doc := `{"_meta":{"hostvars":{"localhost":{"target_group":"grp-` + secret + `"}}},"all":{"children":["ungrouped"]},"ungrouped":{"hosts":["localhost"]}}`
		fake := installMaskingInventory(t, doc, secret)
		group, err := loadEffectiveTargetGroup(context.Background(), []string{"-e", "@vars.yml"})
		if err != nil {
			t.Fatalf("the listing was refused: %v", err)
		}
		if group != "grp-"+secret {
			t.Fatalf("the target group is not the vault-based value the playbook runs on (contains the placeholder: %v)", ansible.Masked(group))
		}
		fake.requireOneStartThatWritesItsOutput(t)
	})

	t.Run("pilot network-check", func(t *testing.T) {
		secret := madeUpToken(t)
		fake := installMaskingInventory(t, listingWith(secret), secret)
		resolved, err := resolveNetworkCheckInventory(context.Background(), "inventory.yml")
		if err != nil {
			t.Fatal(err)
		}
		if got := resolved.HostAddr("ipa-1"); got != secret {
			t.Fatalf("the address a probe would connect to is not the vault value (contains the placeholder: %v)", ansible.Masked(got))
		}
		fake.requireOneStartThatWritesItsOutput(t)
	})
}

func toString(v any) string {
	s, _ := v.(string)
	return s
}

// The twin: a listing that is displayed (no --output, which is what every start was before) is
// what the fake masks, so the tests above are not vacuous, and the refusals that stay as the
// second line still refuse it. A start that bypasses the helper is caught by the guard
// (TestRegression_ListingReadersAreClassifiedAgainstMasking); this is the behaviour behind it.
func TestAMaskedListingIsStillRefusedWhereTheValueDecides(t *testing.T) {
	secret := madeUpToken(t)
	installMaskingInventory(t, `{"_meta":{"hostvars":{"localhost":{"target_group":"`+secret+`"}}},"all":{"children":["ungrouped"]},"ungrouped":{"hosts":["localhost"]}}`, secret)
	// The same listing, displayed: target_group holds the placeholder.
	command := deployAnsibleCommand(context.Background(), "ansible-inventory", "-i", "inventory.yml", "--list", "-e", "@vars.yml")
	out, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !ansible.Masked(string(out)) {
		t.Fatalf("the fake did not mask a displayed listing: %q", out)
	}
	snapshot, err := parseDeployInventorySnapshot(string(out))
	if err != nil {
		t.Fatalf("the masked document did not parse: %v", err)
	}
	if _, err := targetGroupFromExtraVars(snapshot.HostVars["localhost"]); err == nil || !strings.Contains(err.Error(), ansible.MaskPlaceholder) {
		t.Fatalf("the masked target_group was not refused naming the placeholder: %v", err)
	}
}

// What 2.22 really does, with a real ansible-inventory and a vault-encrypted vars file whose value
// is made up here: every start that reads a listing gets the real value. On 2.19 nothing masks and
// the test passes for that reason; on 2.22 it is the oracle of the channel (the same four tests
// above fail there if the helper is left out).
func TestListingStartsReadVaultValuesFromRealAnsible(t *testing.T) {
	inventory, vars, password, secret := realVaultFiles(t)
	args := []string{"-e", "@" + vars, "--vault-password-file", password}

	t.Run("the deploy snapshot", func(t *testing.T) {
		snapshot, err := loadDeployInventorySnapshotWithArgs(context.Background(), inventory, args)
		if err != nil {
			t.Fatalf("the listing was refused: %v", err)
		}
		if got := snapshot.HostVars["ipa-1"]["bind_value"]; got != secret {
			t.Fatalf("bind_value of ipa-1 is not the vault value (contains the placeholder: %v)", ansible.Masked(toString(got)))
		}
	})
	t.Run("the deploy runner's variables", func(t *testing.T) {
		hostVars, err := resolveInventoryVariables(context.Background(), inventory, nil, vaultInput{ExtraVarsFile: vars, VaultPasswordFile: password})
		if err != nil {
			t.Fatalf("the listing was refused: %v", err)
		}
		if got := hostVars["ipa-1"]["bind_value"]; got != secret {
			t.Fatalf("bind_value of ipa-1 is not the vault value (contains the placeholder: %v)", ansible.Masked(toString(got)))
		}
	})
	t.Run("the extra-vars listing that decides the target group", func(t *testing.T) {
		group, err := loadEffectiveTargetGroup(context.Background(), args)
		if err != nil {
			t.Fatalf("the listing was refused: %v", err)
		}
		if group != "grp-"+secret {
			t.Fatalf("the target group is not the vault-based value (contains the placeholder: %v)", ansible.Masked(group))
		}
	})
	t.Run("pilot network-check with the vault in the environment", func(t *testing.T) {
		// network-check hands Ansible no -e: the vault value is the address of ipa-2 in an encrypted
		// host_vars file, and the vault password comes from the environment.
		encrypted := encryptedHostVarsInventory(t, password, secret)
		t.Setenv("ANSIBLE_VAULT_PASSWORD_FILE", password)
		resolved, err := resolveNetworkCheckInventory(context.Background(), encrypted)
		if err != nil {
			t.Fatal(err)
		}
		if got := resolved.HostAddr("ipa-2"); got != secret {
			t.Fatalf("the address a probe would connect to is not the vault value (contains the placeholder: %v)", ansible.Masked(got))
		}
	})
}

// realVaultFiles writes, in a temp dir, an inventory with two hosts, a vault-encrypted extra vars
// file and a vault password file, all with values made up now. It skips when ansible-vault or
// ansible-inventory is not installed, as the other tests that run real Ansible do.
func realVaultFiles(t *testing.T) (inventory, vars, password, secret string) {
	t.Helper()
	for _, tool := range []string{"ansible-vault", "ansible-inventory"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed: %v", tool, err)
		}
	}
	secret = madeUpToken(t)
	dir := t.TempDir()
	write := func(rel, body string) string {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	inventory = write("inventory.yml", "all:\n  children:\n    freeipa-server:\n      hosts:\n        ipa-1:\n          ansible_connection: local\n        ipa-2:\n          ansible_connection: local\n")
	password = write("vault-password", madeUpToken(t)+"\n")
	vars = write("extra.yml", "bind_value: "+secret+"\ntarget_group: grp-"+secret+"\n")
	if out, err := exec.Command("ansible-vault", "encrypt", "--vault-password-file", password, vars).CombinedOutput(); err != nil {
		t.Fatalf("ansible-vault encrypt: %v\n%s", err, out)
	}
	t.Setenv("ANSIBLE_HOME", t.TempDir())
	return inventory, vars, password, secret
}

// encryptedHostVarsInventory is an inventory in which ipa-2's ansible_host is the whole content of a
// vault-encrypted host_vars file: the one way a vault value reaches `ansible-inventory --list`
// without an -e argument (an inline !vault variable is listed in its encrypted form). pilot's own
// secret-storage lint refuses such a file in a deploy workspace; pilot network-check reads it as
// Ansible does.
func encryptedHostVarsInventory(t *testing.T, password, secret string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "host_vars"), 0o700); err != nil {
		t.Fatal(err)
	}
	inventory := filepath.Join(dir, "inventory.yml")
	if err := os.WriteFile(inventory, []byte("all:\n  children:\n    freeipa-server:\n      hosts:\n        ipa-2:\n          ansible_connection: local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hostVars := filepath.Join(dir, "host_vars", "ipa-2.yml")
	if err := os.WriteFile(hostVars, []byte("ansible_host: "+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ansible-vault", "encrypt", "--vault-password-file", password, hostVars).CombinedOutput(); err != nil {
		t.Fatalf("ansible-vault encrypt: %v\n%s", err, out)
	}
	return inventory
}
