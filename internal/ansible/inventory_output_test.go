package ansible

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The channel pilot reads an ansible-inventory listing through (issue #455): `--output
// /dev/stdout` has Ansible write the document itself instead of displaying it, and ansible-core
// 2.22 masks only what it displays. The oracle is the real ansible-inventory with a real
// vault-encrypted vars file whose value is made up when the test runs (nothing secret is in the
// repository): the run's values are read back, and what the placeholder replaced is looked for.

// requireAnsibleTool finds an Ansible entry point: a missing one skips the test on a developer
// machine and fails it in CI (where every job that runs Go tests installs Ansible), so the oracle
// cannot go quiet there.
func requireAnsibleTool(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s is not installed, and the Go test jobs install Ansible: %v", name, err)
		}
		t.Skipf("%s is not installed: %v", name, err)
	}
	return path
}

// ansibleCoreSeries is the "<major>.<minor>" of ansible-core the entry point at path belongs to:
// `ansible-inventory [core 2.22.1]` is "2.22".
func ansibleCoreSeries(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		t.Fatalf("%s --version: %v", path, err)
	}
	m := regexp.MustCompile(`\[core (\d+)\.(\d+)\.`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("%s --version has no core version: %q", path, out)
	}
	return string(m[1]) + "." + string(m[2])
}

// seriesAtLeast reports whether series ("2.22") is the given series or a later one.
func seriesAtLeast(t *testing.T, series string, major, minor int) bool {
	t.Helper()
	parts := strings.SplitN(series, ".", 2)
	haveMajor, err1 := strconv.Atoi(parts[0])
	haveMinor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		t.Fatalf("series %q is not <major>.<minor>", series)
	}
	return haveMajor > major || (haveMajor == major && haveMinor >= minor)
}

// madeUpValue is a value no one chose: a random token, so a test cannot pass because it matched a
// constant, and nothing that looks like a credential is ever in the repository.
func madeUpValue(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "v-" + hex.EncodeToString(b)
}

type vaultWorkspace struct {
	inventory string   // inventory.yml, one local host
	extra     []string // -e @<encrypted vars file> --vault-password-file <file>
	value     string   // the value of bind_value inside the encrypted vars file
	number    string   // the value of retention_days inside it (a number)
}

// newVaultWorkspace writes an inventory and an encrypted vars file, the way an operator's
// .vault/main.yaml is passed with -e.
func newVaultWorkspace(t *testing.T) vaultWorkspace {
	t.Helper()
	vault := requireAnsibleTool(t, "ansible-vault")
	dir := t.TempDir()
	w := vaultWorkspace{inventory: filepath.Join(dir, "inventory.yml"), value: madeUpValue(t), number: "7"}
	write := func(name, body string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("inventory.yml", "all:\n  hosts:\n    h1:\n      ansible_connection: local\n", 0o600)
	password := write("vault-password", madeUpValue(t)+"\n", 0o600)
	vars := write("main.yaml", "bind_value: "+w.value+"\nretention_days: "+w.number+"\n", 0o600)
	out, err := exec.Command(vault, "encrypt", "--vault-password-file", password, vars).CombinedOutput()
	if err != nil {
		t.Fatalf("ansible-vault encrypt: %v\n%s", err, out)
	}
	w.extra = []string{"-e", "@" + vars, "--vault-password-file", password}
	return w
}

// list runs the real ansible-inventory with args and returns its stdout.
func (w vaultWorkspace) list(t *testing.T, args []string) []byte {
	t.Helper()
	path := requireAnsibleTool(t, "ansible-inventory")
	cmd := exec.Command(path, args...)
	cmd.Env = append(os.Environ(), "ANSIBLE_HOME="+t.TempDir(), "ANSIBLE_LOG_PATH="+os.DevNull)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %s: %v\n%s", path, strings.Join(args, " "), err, stderr.String())
	}
	return stdout.Bytes()
}

func (w vaultWorkspace) listArgs() []string {
	return append([]string{"-i", w.inventory, "--list"}, w.extra...)
}

func TestInventoryArgs(t *testing.T) {
	in := []string{"-i", "inventory.yml", "--list", "-e", "@vault.yml"}
	got := InventoryArgs(in...)
	want := []string{"-i", "inventory.yml", "--list", "-e", "@vault.yml", "--output", "/dev/stdout"}
	if !slices.Equal(got, want) {
		t.Fatalf("InventoryArgs(%v) = %v, want %v", in, got, want)
	}
	if !slices.Equal(in, []string{"-i", "inventory.yml", "--list", "-e", "@vault.yml"}) {
		t.Fatalf("InventoryArgs changed its argument: %v", in)
	}
	// A slice with spare capacity is not written into: two callers that share a prefix get two lists.
	prefix := make([]string, 2, 8)
	copy(prefix, []string{"-i", "x"})
	a, b := InventoryArgs(prefix...), InventoryArgs(prefix...)
	a[0] = "changed"
	if b[0] != "-i" || prefix[0] != "-i" {
		t.Fatalf("the results share storage: %v %v %v", a, b, prefix)
	}
	if got := InventoryArgs(); !slices.Equal(got, []string{"--output", "/dev/stdout"}) {
		t.Fatalf("InventoryArgs() = %v", got)
	}
}

// What the channel gives: with --output /dev/stdout a real ansible-inventory prints the real
// value of a vault-encrypted vars file, and with the arguments of a display it prints the
// placeholder on the Ansible versions that mask. Both outcomes are asserted for the Ansible this
// test runs on, so the test is the same oracle on 2.19 (where the channel makes no difference)
// and on 2.22 (where it makes all of it).
func TestInventoryOutputChannelCarriesTheRealValues(t *testing.T) {
	w := newVaultWorkspace(t)
	series := ansibleCoreSeries(t, requireAnsibleTool(t, "ansible-inventory"))

	var doc struct {
		Meta struct {
			Hostvars map[string]map[string]any `json:"hostvars"`
		} `json:"_meta"`
	}
	channel := w.list(t, InventoryArgs(w.listArgs()...))
	if err := json.Unmarshal(channel, &doc); err != nil {
		t.Fatalf("the --output document is not JSON (ansible-core %s): %v", series, err)
	}
	vars := doc.Meta.Hostvars["h1"]
	if vars["bind_value"] != w.value {
		t.Fatalf("bind_value in the --output document is not the encrypted file's value (ansible-core %s)", series)
	}
	if vars["retention_days"] != float64(7) {
		t.Fatalf("retention_days in the --output document = %v, want the number 7 (ansible-core %s)", vars["retention_days"], series)
	}
	if Masked(string(channel)) {
		t.Fatalf("the --output document holds the placeholder (ansible-core %s)", series)
	}

	t.Run("the displayed listing is what 2.22 masks", func(t *testing.T) {
		if !seriesAtLeast(t, series, 2, 22) {
			t.Skipf("ansible-core %s does not mask what it displays: the channel changes nothing here", series)
		}
		displayed := w.list(t, w.listArgs())
		if strings.Contains(string(displayed), w.value) || !Masked(string(displayed)) {
			t.Fatalf("a displayed listing was not masked on ansible-core %s: this Ansible no longer masks it, and the channel is not needed", series)
		}
		if json.Valid(displayed) {
			// The vault number is masked unquoted: the document is not JSON.
			t.Fatalf("a displayed listing with a masked number should not be JSON on ansible-core %s", series)
		}
	})
}

// The --host form (the verify command reads a host's pilot_inputs with it) has the same channel.
func TestInventoryOutputChannelCarriesTheRealHostValues(t *testing.T) {
	w := newVaultWorkspace(t)
	series := ansibleCoreSeries(t, requireAnsibleTool(t, "ansible-inventory"))
	args := append([]string{"-i", w.inventory, "--host", "h1"}, w.extra...)
	var vars map[string]any
	if err := json.Unmarshal(w.list(t, InventoryArgs(args...)), &vars); err != nil {
		t.Fatalf("the --host --output document is not JSON (ansible-core %s): %v", series, err)
	}
	if vars["bind_value"] != w.value {
		t.Fatalf("bind_value of --host h1 is not the encrypted file's value (ansible-core %s)", series)
	}
}
