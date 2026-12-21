package ansibleliteral

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// hostileNames are the texts that end a YAML key or a flow-list item, start a
// comment or a template, or escape a directory: none of them may pass any of the
// four name checks. The first three are the payloads of the review of d3557493.
// The same corpus is read by the writer and action tests of the other packages
// (testdata/hostile-names.json), so every slot is tried with every text.
var hostileNames = loadHostileNames()

func loadHostileNames() []string {
	data, err := os.ReadFile("testdata/hostile-names.json")
	if err != nil {
		panic(err)
	}
	var names []string
	if err := json.Unmarshal(data, &names); err != nil {
		panic(err)
	}
	return names
}

var legitHostNames = []string{"web1", "web-1", "web_1", "web.example.com", "WEB1", "10.0.0.1", "a", "0", "_x", "ipa-1.corp.example", "lkvs-b200-u05", strings.Repeat("a", 253)}
var legitKeys = []string{"ansible_python_interpreter", "freeipa_roster_file", "x", "_x", "a1", "a.b", "a-b", "Site", strings.Repeat("a", 253)}

func TestHostNameAllowlist(t *testing.T) {
	for _, s := range legitHostNames {
		if err := CheckHostName(s); err != nil {
			t.Errorf("CheckHostName(%q) = %v, a legitimate name was refused", s, err)
		}
	}
	for _, s := range hostileNames {
		if err := CheckHostName(s); err == nil {
			t.Errorf("CheckHostName(%q) accepted a hostile name", s)
		}
	}
}

func TestKeyAndVarNameAllowlists(t *testing.T) {
	for _, s := range legitKeys {
		if err := CheckKey(s); err != nil {
			t.Errorf("CheckKey(%q) = %v", s, err)
		}
	}
	for _, s := range hostileNames {
		if err := CheckKey(s); err == nil {
			t.Errorf("CheckKey(%q) accepted a hostile key", s)
		}
		if err := CheckVarName(s); err == nil {
			t.Errorf("CheckVarName(%q) accepted a hostile name", s)
		}
	}
	// A new variable is an Ansible identifier; an existing key may also hold . and -.
	for _, s := range []string{"a-b", "a.b", "1a", "-a"} {
		if err := CheckVarName(s); err == nil {
			t.Errorf("CheckVarName(%q) accepted a name that is not an identifier", s)
		}
	}
	for _, s := range []string{"a", "_a", "A1_b", "ansible_ssh_common_args"} {
		if err := CheckVarName(s); err != nil {
			t.Errorf("CheckVarName(%q) = %v", s, err)
		}
	}
}

func TestRoleNameAllowlist(t *testing.T) {
	for _, s := range []string{"dns", "freeipa-server", "restic-maintainer", "wazuh-fim", "a_b", "a.b"} {
		if err := CheckRoleName(s); err != nil {
			t.Errorf("CheckRoleName(%q) = %v", s, err)
		}
	}
	for _, s := range hostileNames {
		if err := CheckRoleName(s); err == nil {
			t.Errorf("CheckRoleName(%q) accepted a hostile role name", s)
		}
	}
	for _, s := range []string{"_a", ".a", "-a"} {
		if err := CheckRoleName(s); err == nil {
			t.Errorf("CheckRoleName(%q) accepted a role that starts with %q", s, s[:1])
		}
	}
}

// A refusal says what kind of name it was and never repeats the text.
func TestNameErrorNeverRepeatsTheText(t *testing.T) {
	for _, s := range hostileNames {
		for _, err := range []error{CheckHostName(s), CheckKey(s), CheckVarName(s), CheckRoleName(s)} {
			var ne *NameError
			if !errors.As(err, &ne) {
				t.Fatalf("%q: not a *NameError: %v", s, err)
			}
			if len(s) >= 3 && strings.Contains(err.Error(), s) {
				t.Errorf("the refusal of %q repeats it: %v", s, err)
			}
		}
	}
}
