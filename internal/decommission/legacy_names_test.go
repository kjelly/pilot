package decommission

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/inventory"
)

// legacyHostWorkspace renders a hosts.yml holding the legacy-named host and one other host.
func legacyHostWorkspace(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	hf := &inventory.HostsFile{Hosts: []inventory.Host{
		{Name: name, AnsibleHost: "10.0.0.9"},
		{Name: "keep-1", AnsibleHost: "10.0.0.10", Roles: []string{"docker"}},
	}}
	rendered, err := inventory.Render(hf)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	writeWorkspaceFile(t, dir, "hosts.yml", rendered)
	return dir
}

// TestFinalizer_ARemovedHostWithALegacyName proves the names Ansible reads without trouble
// (a space, an `@`, a non-ASCII word, an IPv6-looking name) were writable before the
// writer-level name policy and still can be finalized and removed: the host leaves hosts.yml,
// its host_vars file is removed and said so in the receipt, and the survivor is kept.
func TestFinalizer_ARemovedHostWithALegacyName(t *testing.T) {
	for _, name := range []string{"web 1", "web@1", "資料庫1", "fe80::1"} {
		t.Run(name, func(t *testing.T) {
			if level, _ := ansibleliteral.HostNameFinding(name); level != ansibleliteral.LevelWarning {
				t.Fatalf("%q is level %v: not a warning-class legacy name", name, level)
			}
			dir := legacyHostWorkspace(t, name)
			file, err := inventory.HostVarsFileName(name)
			if err != nil {
				t.Fatalf("HostVarsFileName(%q): %v", name, err)
			}
			writeWorkspaceFile(t, dir, filepath.Join("host_vars", file), "some_var: 1\n")
			ds := NewStore(openTestStore(t))
			plan := planZeroRoleHost(t, dir, name, ds)
			result, err := Finalize(context.Background(), finalizeInputFor(dir, name, plan, nil, "legacy", ds))
			if err != nil {
				t.Fatalf("Finalize: %v", err)
			}
			if result.Status != "completed" {
				t.Fatalf("Status = %q", result.Status)
			}
			data, err := os.ReadFile(filepath.Join(dir, "hosts.yml"))
			if err != nil {
				t.Fatal(err)
			}
			hf, err := inventory.Parse(data)
			if err != nil {
				t.Fatalf("parse after finalize: %v\n%s", err, data)
			}
			if len(hf.Hosts) != 1 || hf.Hosts[0].Name != "keep-1" {
				t.Fatalf("hosts after finalize = %+v", hf.Hosts)
			}
			if _, err := os.Stat(filepath.Join(dir, "host_vars", file)); !os.IsNotExist(err) {
				t.Fatalf("the host_vars file of %q was left behind (%v)", name, err)
			}
			warned := false
			for _, w := range result.Receipt.Warnings {
				if strings.Contains(w, "host_vars/<host>.yml removed") {
					warned = true
				}
			}
			if !warned {
				t.Fatalf("the receipt does not say the host_vars file was removed: %v", result.Receipt.Warnings)
			}
		})
	}
}

// TestRemoveHostVarsFileIfPresentReportsWhatItCouldNotDo is the finalizer's half of "report,
// never skip in silence": a name that is not one file name is not looked for and the receipt
// says so (and nothing outside host_vars is touched); a file that cannot be removed is
// reported as left behind.
func TestRemoveHostVarsFileIfPresentReportsWhatItCouldNotDo(t *testing.T) {
	t.Run("a path-shaped name is reported and nothing outside host_vars is removed", func(t *testing.T) {
		dir := t.TempDir()
		victim := filepath.Join(dir, "victim.yml")
		if err := os.WriteFile(victim, []byte("x: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "host_vars"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"../victim", "a/b", `a\b`, ".", ".."} {
			removed, warning := removeHostVarsFileIfPresent(dir, name)
			if removed || !strings.Contains(warning, "was not looked for") {
				t.Fatalf("%q: removed=%v warning=%q", name, removed, warning)
			}
			if strings.Contains(warning, name) && name != "." && name != ".." {
				t.Fatalf("the warning repeats the name %q: %q", name, warning)
			}
		}
		if _, err := os.Stat(victim); err != nil {
			t.Fatalf("a file outside host_vars was touched: %v", err)
		}
	})
	t.Run("a file that cannot be removed is reported as remaining", func(t *testing.T) {
		dir := t.TempDir()
		// A non-empty directory where the file should be: Remove fails, the receipt says so.
		stuck := filepath.Join(dir, "host_vars", "stuck.yml")
		if err := os.MkdirAll(stuck, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stuck, "child"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		removed, warning := removeHostVarsFileIfPresent(dir, "stuck")
		if removed || !strings.Contains(warning, "could not be removed and remains") {
			t.Fatalf("removed=%v warning=%q", removed, warning)
		}
	})
	t.Run("no file is no warning", func(t *testing.T) {
		removed, warning := removeHostVarsFileIfPresent(t.TempDir(), "absent")
		if removed || warning != "" {
			t.Fatalf("removed=%v warning=%q", removed, warning)
		}
	})
	t.Run("a file is removed and not reported", func(t *testing.T) {
		dir := t.TempDir()
		writeWorkspaceFile(t, dir, "host_vars/web 1.yml", "a: 1\n")
		removed, warning := removeHostVarsFileIfPresent(dir, "web 1")
		if !removed || warning != "" {
			t.Fatalf("removed=%v warning=%q", removed, warning)
		}
	})
}

// TestScanHostVarsWarnsInsteadOfSkipping: a host whose host_vars file could not be looked for
// yields a warning in the plan, not a clean-looking empty result.
func TestScanHostVarsWarnsInsteadOfSkipping(t *testing.T) {
	dir := t.TempDir()
	if ref, warn := scanHostVars(dir, "../victim"); ref != nil || warn == nil || warn.Code != "host_vars_unscannable" {
		t.Fatalf("a path-shaped name: ref=%v warning=%v", ref, warn)
	}
	// host_vars is a file: Stat fails with ENOTDIR, which is not "no such file".
	writeWorkspaceFile(t, dir, "host_vars", "not a directory\n")
	if ref, warn := scanHostVars(dir, "web"); ref != nil || warn == nil || warn.Code != "host_vars_unscannable" {
		t.Fatalf("an unreadable host_vars: ref=%v warning=%v", ref, warn)
	}
	clean := t.TempDir()
	if ref, warn := scanHostVars(clean, "web"); ref != nil || warn != nil {
		t.Fatalf("no file: ref=%v warning=%v", ref, warn)
	}
	writeWorkspaceFile(t, clean, "host_vars/web 1.yml", "a: 1\n")
	if ref, warn := scanHostVars(clean, "web 1"); ref == nil || warn != nil || ref.Identity != filepath.Join("host_vars", "web 1.yml") {
		t.Fatalf("a legacy name with a file: ref=%v warning=%v", ref, warn)
	}
}

// TestProviderFQDNIsTheHostNameAndRefusesALiteralAddressFallback: the identity handed to the
// providers is the inventory name; an empty name falls back to the address only when the
// address is not a template-shaped literal.
func TestProviderFQDNIsTheHostNameAndRefusesALiteralAddressFallback(t *testing.T) {
	if got := providerFQDN(inventory.Host{Name: "web-1.example.com", AnsibleHost: "10.0.0.1"}); got != "web-1.example.com" {
		t.Fatalf("name wins: %q", got)
	}
	if got := providerFQDN(inventory.Host{AnsibleHost: "10.0.0.1"}); got != "10.0.0.1" {
		t.Fatalf("plain address fallback: %q", got)
	}
	payload := "{{ lookup('pipe','id') }}"
	literal := inventory.Host{AnsibleHost: payload, Literal: map[string]bool{"ansible_host": true}}
	if got := providerFQDN(literal); got != "" {
		t.Fatalf("a literal address was used as an identity: %q", got)
	}
	untagged := inventory.Host{AnsibleHost: payload}
	if got := providerFQDN(untagged); got != payload {
		t.Fatalf("an operator's own (untagged) value is passed as it always was: %q", got)
	}
}

// TestRosterPathForRefusesALiteralOnTheHostItselfWhateverTheOtherHostsSay: the host's own
// value is read through the choke point before any other host is consulted; a plain
// roster on another host must not be substituted for a refused one.
func TestRosterPathForRefusesALiteralOnTheHostItselfWhateverTheOtherHostsSay(t *testing.T) {
	literal := inventory.Host{Name: "web1", Extra: map[string]string{"freeipa_roster_file": "{{ lookup('pipe','id') }}"},
		Literal: map[string]bool{"extra:freeipa_roster_file": true}}
	other := inventory.Host{Name: "ipa1", Extra: map[string]string{"freeipa_roster_file": ".vault/ipa-identity.yaml"}}
	got, err := RosterPathFor("/ws", []inventory.Host{other}, literal)
	var refused *ansibleliteral.RefusedLiteral
	if !errors.As(err, &refused) || got != "" {
		t.Fatalf("got %q, %v: want a RefusedLiteral and no path", got, err)
	}
	if refused.Owner != "web1" || refused.Field != "freeipa_roster_file" {
		t.Fatalf("the refusal names %+v", refused)
	}
	// the control: the same host with a plain value resolves.
	plain := inventory.Host{Name: "web1", Extra: map[string]string{"freeipa_roster_file": "r.yaml"}}
	if got, err := RosterPathFor("/ws", nil, plain); err != nil || got != "/ws/r.yaml" {
		t.Fatalf("plain value: %q, %v", got, err)
	}
}
