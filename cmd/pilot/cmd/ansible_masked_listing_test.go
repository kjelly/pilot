package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/inventory"
)

// The pieces of the masked-output refusal (issue #456) that the end-to-end rows in
// reconcile_golang_masked_output_test.go and identity_lock_masked_output_test.go reach through the
// command: the loader's parse failure, the host accessor and the run's variables of the Go engine.
// The listings are real captures of ansible-core 2.22.0.

func readMaskedFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(maskedFixturePath(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Every capture holds the placeholder the code reads (ansible.MaskPlaceholder is what Ansible
// 2.22.0 printed, not a copy that nothing keeps equal), and the set is the one the rows use.
func TestTheMaskedCapturesAreMaskedOutput(t *testing.T) {
	entries, err := os.ReadDir(maskedFixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 10 {
		t.Fatalf("%d captures in %s, want the 10 the tests list", len(entries), maskedFixtureDir)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(maskedFixtureRoot, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !ansible.Masked(string(data)) {
			t.Errorf("%s holds no placeholder as ansible.MaskPlaceholder spells it: the constant is not what ansible-core 2.22.0 prints, or the file is not a capture of masked output", e.Name())
		}
		if strings.Contains(string(data), "sentinel") {
			t.Errorf("%s holds the word sentinel: a capture of masked output holds no value", e.Name())
		}
	}
}

// parseDeployInventorySnapshot reads a masked listing that is JSON, and refuses one that is not,
// naming the masking (the base says only "invalid character '$'"), without a word of the document.
func TestParseDeployInventorySnapshotOfMaskedOutput(t *testing.T) {
	for _, name := range []string{"run-vars-list.stdout", "name-masked-list.stdout", "host-masked-list.stdout", "host-key-masked-list.stdout", "varless-host-list.stdout"} {
		t.Run(name+" parses", func(t *testing.T) {
			snapshot, err := parseDeployInventorySnapshot(readMaskedFixture(t, name))
			if err != nil {
				t.Fatalf("a masked listing that is JSON was refused: %v", err)
			}
			if !ansible.Masked(snapshot.Raw) {
				t.Fatal("the snapshot lost the document it was read from")
			}
		})
	}
	for _, name := range []string{"number-masked-list.stdout"} {
		t.Run(name+" does not parse and says why", func(t *testing.T) {
			raw := readMaskedFixture(t, name)
			_, err := parseDeployInventorySnapshot(raw)
			if err == nil {
				t.Fatal("a listing with an unquoted masked number parsed")
			}
			if !errors.Is(err, errAnsibleMasked) || !strings.Contains(err.Error(), "2.22") || !strings.Contains(err.Error(), "invalid character") {
				t.Fatalf("the error does not name the masking and keep the parser's own: %v", err)
			}
			for _, word := range []string{"freeipa_roster_file", "ipa_admin_password", "192.0.2.10", "ipa-1"} {
				if strings.Contains(err.Error(), word) {
					t.Errorf("the error holds text of the document (%q): %v", word, err)
				}
			}
		})
	}
	t.Run("a document that is not JSON and holds no placeholder is not called masked", func(t *testing.T) {
		_, err := parseDeployInventorySnapshot("{\"_meta\": ")
		if err == nil || errors.Is(err, errAnsibleMasked) || strings.Contains(err.Error(), "2.22") {
			t.Fatalf("err = %v: a parse failure with no placeholder was blamed on the masking", err)
		}
	})
}

func TestListingParseErrorKeepsTheParsersOwnError(t *testing.T) {
	cause := errors.New("invalid character 'x'")
	if err := listingParseError("parse", "plain text", cause); !errors.Is(err, cause) || errors.Is(err, errAnsibleMasked) {
		t.Fatalf("a document with no placeholder: %v", err)
	}
	err := listingParseError("parse", "DOCTEXT-ONE "+ansible.MaskPlaceholder+" DOCTEXT-TWO", cause)
	if !errors.Is(err, cause) || !errors.Is(err, errAnsibleMasked) {
		t.Fatalf("a document with the placeholder: %v", err)
	}
	if strings.Contains(err.Error(), "DOCTEXT") {
		t.Fatalf("the document is in the error: %v", err)
	}
}

// hostVarsOf: the host entry of a masked listing is read or refused, and a listing with no
// placeholder is read exactly as before.
func TestHostVarsOf(t *testing.T) {
	snapshot := func(t *testing.T, name string) deployInventorySnapshot {
		t.Helper()
		s, err := parseDeployInventorySnapshot(readMaskedFixture(t, name))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	plain := deployInventorySnapshot{
		Raw:      `{"_meta": {"hostvars": {"ipa-1": {"ansible_host": "192.0.2.10"}}}, "freeipa-server": {"hosts": ["ipa-1", "bare"]}}`,
		Groups:   map[string][]string{"freeipa-server": {"bare", "ipa-1"}},
		HostVars: map[string]map[string]any{"ipa-1": {"ansible_host": "192.0.2.10"}},
	}
	for _, tc := range []struct {
		name     string
		snapshot func(*testing.T) deployInventorySnapshot
		host     string
		wantOK   bool
		wantErr  string // empty: no error
		wantKey  string // a variable the returned map has
	}{
		{"a host with variables, in a masked listing, none of whose names is masked", func(t *testing.T) deployInventorySnapshot { return snapshot(t, "run-vars-list.stdout") }, "ipa-1", true, "", "ansible_host"},
		{"a variable name that is masked", func(t *testing.T) deployInventorySnapshot { return snapshot(t, "name-masked-list.stdout") }, "ipa-1", false, "a variable name of ipa-1", ""},
		{"the name of the host is masked: the real name has no entry and no group", func(t *testing.T) deployInventorySnapshot { return snapshot(t, "host-key-masked-list.stdout") }, "ipa-1.lab.example.test", false, "its name is the masked one", ""},
		{"the host asked for is the masked name", func(t *testing.T) deployInventorySnapshot { return snapshot(t, "host-key-masked-list.stdout") }, "ipa-1.$REDACTED$", false, "the name of the host holds the placeholder", ""},
		{"a host with no variables that a group names, in a listing masked for another host", func(t *testing.T) deployInventorySnapshot { return snapshot(t, "varless-host-list.stdout") }, "ipa-1", false, "", ""},
		{"a host with variables in a listing with no placeholder", func(*testing.T) deployInventorySnapshot { return plain }, "ipa-1", true, "", "ansible_host"},
		{"a host with no variables in a listing with no placeholder, named by a group", func(*testing.T) deployInventorySnapshot { return plain }, "bare", false, "", ""},
		{"a host the listing does not name, in a listing with no placeholder: as before", func(*testing.T) deployInventorySnapshot { return plain }, "nowhere", false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vars, ok, err := tc.snapshot(t).hostVarsOf(tc.host)
			if tc.wantErr != "" {
				if err == nil || !errors.Is(err, errAnsibleMasked) || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "2.22") {
					t.Fatalf("err = %v, want a refusal that names the masking and %q", err, tc.wantErr)
				}
				if ok || vars != nil {
					t.Fatalf("a refusal carries variables: ok %v, %v", ok, vars)
				}
				return
			}
			if err != nil || ok != tc.wantOK {
				t.Fatalf("ok %v, err %v, want ok %v and no error", ok, err, tc.wantOK)
			}
			if tc.wantKey != "" {
				if _, has := vars[tc.wantKey]; !has {
					t.Fatalf("the variables do not hold %s: %v", tc.wantKey, vars)
				}
			}
		})
	}
}

// golangRunVars is what a password reference is resolved against. A listing Ansible masked,
// or a host in it whose entry is masked, is a run of the masked kind (the reference is then
// refused as masked), and a host the listing does not have, with no masking, is still no run.
func TestGolangRunVarsOfMaskedOutput(t *testing.T) {
	for _, tc := range []struct {
		name       string
		capture    string
		host       string
		wantRun    bool // a non-nil run
		wantMasked bool
		wantVar    string // a variable the run holds
	}{
		{"a masked listing the host is read from", "run-vars-list.stdout", "ipa-1", true, false, "ipa_default_initial_password"},
		{"the listing does not parse: a masked number", "number-masked-list.stdout", "ipa-1", true, true, ""},
		{"the variable's name is masked", "name-masked-list.stdout", "ipa-1", true, true, ""},
		{"the host's name is masked", "host-key-masked-list.stdout", "ipa-1.lab.example.test", true, true, ""},
		{"a host with no variables, named by a group", "varless-host-list.stdout", "ipa-1", false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roster := pwRefRoster(`"{{ ipa_default_initial_password }}"`)
			dir := pwRefWorkspace(t, roster, "some_other_variable: a-value-nobody-reads\n", false)
			if tc.host != "ipa-1" {
				pwRefRenameHost(t, dir, tc.host)
			}
			t.Setenv("PILOT_ROOT", t.TempDir())
			maskedInventoryReplay(t, maskedReplay{runVars: tc.capture})
			ctx := withDeployAnsibleRuntime(context.Background(), deployAnsibleRuntime{})
			run := golangRunVars(ctx, "inventory.yml", tc.host, []byte(roster))
			if (run != nil) != tc.wantRun {
				t.Fatalf("run = %v, want a run: %v", run, tc.wantRun)
			}
			if run == nil {
				return
			}
			if run.Masked != tc.wantMasked {
				t.Fatalf("Masked = %v, want %v", run.Masked, tc.wantMasked)
			}
			if tc.wantVar != "" {
				if _, has := run.HostVars[tc.wantVar]; !has {
					t.Fatalf("the run does not hold %s", tc.wantVar)
				}
			}
			// What the resolver says of the reference is the masked reason whenever the run is
			// masked or the value is the placeholder: never a value, never "undefined".
			if got, reason := run.UserInitialPassword("{{ ipa_default_initial_password }}"); got != "" || reason != inventory.PasswordReasonAnsibleMasked {
				t.Fatalf("UserInitialPassword = (value kept %v, %s), want the masked reason", got != "", reason)
			}
		})
	}
}

// maskedVariableName is the one predicate for "a variable read by name may be the one that is
// missing": the names of a map, not its values.
func TestMaskedVariableName(t *testing.T) {
	for _, tc := range []struct {
		name string
		vars map[string]any
		want bool
	}{
		{"nil", nil, false},
		{"no names masked", map[string]any{"target_group": "web", "ipa_note": "x"}, false},
		{"a masked name", map[string]any{"target_" + ansible.MaskPlaceholder: "web"}, true},
		{"a name that is the placeholder", map[string]any{ansible.MaskPlaceholder: "web"}, true},
		{"a masked value is not a masked name", map[string]any{"ipa_note": ansible.MaskPlaceholder}, false},
		{"a masked key below the top level is not a variable name here", map[string]any{"a": map[string]any{"b_" + ansible.MaskPlaceholder: 1}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := maskedVariableName(tc.vars); got != tc.want {
				t.Fatalf("maskedVariableName(%v) = %v, want %v", tc.vars, got, tc.want)
			}
		})
	}
	// The real capture: the one host of the extra-vars listing has the name target_<mask>.
	snapshot, err := parseDeployInventorySnapshot(readMaskedFixture(t, "extra-vars-name-masked-list.stdout"))
	if err != nil {
		t.Fatal(err)
	}
	if !maskedVariableName(snapshot.HostVars["localhost"]) {
		t.Fatal("the capture's masked variable name was not seen")
	}
}
