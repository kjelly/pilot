package ansibleliteral

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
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

// The writer layer (EncodeKey) writes every name an existing hosts file can hold, and
// refuses only what no encoding can make safe.
func TestEncodeKeyIsBareForAPlainNameAndQuotedOtherwise(t *testing.T) {
	for _, s := range append(append([]string{}, legitHostNames...), "web-1.example.com", "1web", "a.b.c.d", "ipa-1") {
		if s == "0" {
			continue // an integer to a YAML loader: quoted, see below
		}
		if got, err := EncodeKey(KindHostName, s); err != nil || got != s {
			t.Errorf("EncodeKey(%q) = %q, %v: a plain name must be written bare, as it always was", s, got, err)
		}
	}
	for s, want := range map[string]string{
		"fe80::1": `"fe80::1"`, "web@1": `"web@1"`, "web 1": `"web 1"`, "資料庫1": `"資料庫1"`, "*.example.com": `"*.example.com"`,
		"host:22": `"host:22"`, "x: y": `"x: y"`, `x"y`: `"x\"y"`, `x\y`: `"x\\y"`, "-a": `"-a"`, "<<": `"<<"`, "a,b": `"a,b"`,
		// Plain-looking texts a YAML loader would not read back as the string.
		"0": `"0"`, "no": `"no"`, "null": `"null"`, "1e3": `"1e3"`, "1.5": `"1.5"`, "0x1F": `"0x1F"`, "1_000": `"1_000"`, "Yes": `"Yes"`,
	} {
		if got, err := EncodeKey(KindHostName, s); err != nil || got != want {
			t.Errorf("EncodeKey(%q) = %q, %v, want %q", s, got, err, want)
		}
	}
	// Whatever it writes, a YAML loader reads back as exactly that string.
	for _, s := range append(append([]string{}, hostileNames...), "fe80::1", "web 1", "0", "no", "1.5", "~") {
		enc, err := EncodeKey(KindHostName, s)
		if err != nil {
			if CheckStructure(KindHostName, s) == nil {
				t.Errorf("EncodeKey(%q) refused a name CheckStructure accepts: %v", s, err)
			}
			continue
		}
		var got map[string]int
		if err := yaml.Unmarshal([]byte(enc+": 1\n"), &got); err != nil || len(got) != 1 || got[s] != 1 {
			t.Errorf("EncodeKey(%q) = %q does not read back as that single key: %v %v", s, enc, got, err)
		}
	}
}

func TestCheckStructureRefusesWhatNoEncodingCanWrite(t *testing.T) {
	for _, s := range []string{"", "x\ny", "x\ry", "x\ty", "x\x00y", "x\u2028y", "x\u2029y", "x\u0085y", "x\x7fy", "\ufeffx", "x\xffy", strings.Repeat("a", 1001), "{{ a }}", "a{b", "{%x%}", "#jinja2:variable_start_string:'[%'", "#x"} {
		err := CheckStructure(KindHostName, s)
		var ne *NameError
		if !errors.As(err, &ne) || !ne.Structural {
			t.Errorf("CheckStructure(%q) = %v, want a structural refusal", s, err)
		} else if len(s) >= 4 && strings.Contains(err.Error(), s) {
			t.Errorf("the refusal repeats %q: %v", s, err)
		}
		if _, err := EncodeKey(KindVarKey, s); err == nil {
			t.Errorf("EncodeKey(%q) wrote a name CheckStructure refuses", s)
		}
	}
	for _, s := range []string{"fe80::1", "web@1", "web 1", "資料庫1", "*.example.com", strings.Repeat("a", 1000)} {
		if err := CheckStructure(KindHostName, s); err != nil {
			t.Errorf("CheckStructure(%q) = %v, a name the writer must keep writing", s, err)
		}
	}
}

func TestCheckPathComponent(t *testing.T) {
	for _, s := range []string{"web1", "fe80::1", "web 1", "資料庫1", "a.b"} {
		if err := CheckPathComponent(KindFileName, s); err != nil {
			t.Errorf("CheckPathComponent(%q) = %v", s, err)
		}
	}
	for _, s := range []string{".", "..", "a/b", `a\b`, "../x", "/etc/passwd", "a\nb", ""} {
		if err := CheckPathComponent(KindFileName, s); err == nil {
			t.Errorf("CheckPathComponent(%q) accepted a name that is not one file name", s)
		}
	}
}

// HostNameFinding is what `pilot inventory lint` says; the writers accept every name it
// reports as a warning and CheckStructure refuses none of the names it reports at all.
func TestHostNameFindingLevels(t *testing.T) {
	for s, want := range map[string]NameLevel{
		"web1": LevelOK, "web-1.example.com": LevelOK, "10.0.0.1": LevelOK,
		"fe80::1": LevelWarning, "web@1": LevelWarning, "web 1": LevelWarning, "資料庫1": LevelWarning, "0": LevelWarning,
		"*.example.com": LevelError, "web?": LevelError, "web[1:3]": LevelError, "host:22": LevelError,
	} {
		level, msg := HostNameFinding(s)
		if level != want || (level != LevelOK && msg == "") {
			t.Errorf("HostNameFinding(%q) = %q, %q, want %q with a message", s, level, msg, want)
		}
		if strings.Contains(msg, s) && len(s) > 3 {
			t.Errorf("the finding for %q repeats it: %s", s, msg)
		}
	}
}
