package ansibleliteral

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestPossiblyTemplateTable(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"", false},
		{"192.0.2.10", false},
		{"deploy", false},
		{"~/.ssh/id_ed25519", false},
		{"/etc/pilot/key.pem", false},
		{"true", false},
		{"300", false},
		{"ünïcode-ホスト", false},
		{"{{ lookup('pipe','id') }}", true},
		{"{% if x %}y{% endif %}", true},
		{"{# note #}", true},
		{"#jinja2:variable_start_string:'[%'", true},
		{"a{b", true}, // the superset: any brace
		{"x #jinja2:", false},
		{" #jinja2:x", false}, // Ansible checks startswith, no strip; no brace, no leading '#': not a template
		{"#", true},
	} {
		if got := PossiblyTemplate(tc.in); got != tc.want {
			t.Errorf("PossiblyTemplate(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// TestDecideTable is the whole truth table of who writes what over what: a
// value that did not change keeps its state in both modes; a changed value is
// a literal only when a Client wrote something Ansible could treat as a
// template. Each row is something a regression in either direction would flip.
func TestDecideTable(t *testing.T) {
	const tmpl = "{{ lookup('pipe','id') }}"
	for _, tc := range []struct {
		name      string
		trust     Trust
		value     string
		hadOld    bool
		oldValue  string
		oldLit    bool
		wantLit   bool
		rationale string
	}{
		{"client new template", Client, tmpl, false, "", false, true, "a client's new template is data"},
		{"client changed to template", Client, tmpl, true, "deploy", false, true, "a client's changed value is data"},
		{"client plain value", Client, "deploy", true, "root", false, false, "a plain value is written byte for byte"},
		{"client same value over operator template", Client, tmpl, true, tmpl, false, false, "an operator's own template is not turned into a literal by a client that wrote the same text"},
		{"client same value over literal", Client, tmpl, true, tmpl, true, true, "an existing tag survives"},
		{"operator new template", Operator, tmpl, false, "", false, false, "the operator's value is trusted"},
		{"operator changed over literal", Operator, tmpl, true, "x", true, false, "the operator's new value is untagged"},
		{"operator same value over literal", Operator, tmpl, true, tmpl, true, true, "an existing tag survives a read-modify-write in every mode"},
		{"operator plain over literal", Operator, "deploy", true, tmpl, true, false, "a new plain value carries no tag"},
		{"client plain over literal", Client, "deploy", true, tmpl, true, false, "a new plain value carries no tag"},
	} {
		if got := Decide(tc.trust, tc.value, tc.hadOld, tc.oldValue, tc.oldLit); got != tc.wantLit {
			t.Errorf("%s: Decide = %v, want %v (%s)", tc.name, got, tc.wantLit, tc.rationale)
		}
	}
}

func TestScalarKeepsTheLegacyQuotingAndTagsLiterals(t *testing.T) {
	if got := Scalar(`a"b\c`, false); got != `"a\"b\\c"` {
		t.Fatalf("legacy quoting changed: %s", got)
	}
	if got := Scalar("plain", true); got != `!unsafe "plain"` {
		t.Fatalf("literal = %s", got)
	}
	// Every text the YAML encoder must carry round-trips as a tagged scalar.
	for _, v := range []string{
		"{{ lookup('pipe','touch M') }}", "{% if x %}{% endif %}", "{# c #}", "#jinja2:variable_start_string:'[%'",
		"a\"b\\c", "tab\there", "line\nbreak", "ホスト {{ x }} é", "\x00nul", strings.Repeat("{{ x }} ", 60), "",
	} {
		doc := "k: " + Scalar(v, true) + "\n"
		var node yaml.Node
		if err := yaml.Unmarshal([]byte(doc), &node); err != nil {
			t.Fatalf("%q: %v\n%s", v, err, doc)
		}
		val := node.Content[0].Content[1]
		if !IsTagged(val) || val.Value != v {
			t.Errorf("%q round-tripped as tag=%q value=%q", v, val.Tag, val.Value)
		}
	}
}

func TestUnwrapAndStringVar(t *testing.T) {
	wrapped := map[string]any{UnsafeKey: "x"}
	if s, ok := Unwrap(wrapped); !ok || s != "x" {
		t.Fatalf("Unwrap = %q %v", s, ok)
	}
	for _, v := range []any{"x", 3, nil, map[string]any{}, map[string]any{UnsafeKey: 3}, map[string]any{UnsafeKey: "x", "other": "y"}} {
		if _, ok := Unwrap(v); ok {
			t.Errorf("Unwrap(%#v) accepted what is not a wrapped string", v)
		}
	}
	if s, lit, ok := StringVar("plain"); s != "plain" || lit || !ok {
		t.Fatal("plain string misread")
	}
	if s, lit, ok := StringVar(wrapped); s != "x" || !lit || !ok {
		t.Fatal("wrapped string misread")
	}
	if _, _, ok := StringVar(3.0); ok {
		t.Fatal("a number is not a string var")
	}
	if PlainValue(wrapped) != "x" || PlainValue(7) != 7 {
		t.Fatal("PlainValue")
	}
}

// ansiblePython returns the interpreter of the ansible on PATH: the first line
// of the `ansible` entry point is its shebang. The tests below run whichever
// supported series is first on PATH; CI runs them for both.
func ansiblePython(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("ansible")
	if err != nil {
		if os.Getenv("CI") != "" || os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
			t.Fatalf("ansible is required in CI: %v", err)
		}
		t.Skipf("ansible not installed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line, _, _ := bytes.Cut(data, []byte("\n"))
	if !bytes.HasPrefix(line, []byte("#!")) {
		t.Skipf("the ansible entry point %s has no shebang", path)
	}
	fields := strings.Fields(string(line[2:]))
	if len(fields) == 0 {
		t.Skip("empty shebang")
	}
	return fields[0]
}

const askAnsible = `
import json, sys, warnings
warnings.simplefilter("ignore")
from ansible._internal._templating._jinja_bits import is_possibly_template
print(json.dumps([bool(is_possibly_template(s)) for s in json.load(sys.stdin)]))
`

// TestPossiblyTemplateCoversAnsible (G3) is the consistency test between the
// predicate pilot uses and ansible-core's own is_possibly_template, for the
// series on PATH: for every string in a corpus and a seeded fuzz, whenever
// Ansible says the string may be a template, PossiblyTemplate says so too. A
// predicate that is narrower than Ansible's lets a template through untagged;
// being wider only tags a harmless string.
func TestPossiblyTemplateCoversAnsible(t *testing.T) {
	python := ansiblePython(t)
	corpus := []string{
		"", "plain", "{{", "{%", "{#", "}}", "{", "#jinja2:", "#jinja2:a:b", "x#jinja2:", " #jinja2:", "#JINJA2:", "{ {", "{{}}", "{{ 1 }}",
		"a{{b", "{%-", "{#-", "\\{{", "{\u200b{", "＃jinja2:", "\x00{{", "{{\n}}", "$HOME", "${x}", "%(x)s", "<% x %>", "[% x %]",
	}
	rng := rand.New(rand.NewSource(633))
	alphabet := []string{"{", "}", "%", "#", " ", "j", "i", "n", "a", "2", ":", "\\", "'", "\"", "\n", "\t", "x", "é", "-", "[", "]"}
	for i := 0; i < 1500; i++ {
		var b strings.Builder
		for j, n := 0, rng.Intn(14); j < n; j++ {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		corpus = append(corpus, b.String())
		if i%7 == 0 {
			corpus = append(corpus, "#jinja2:"+b.String())
		}
	}
	input, err := json.Marshal(corpus)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(python, "-W", "ignore", "-c", askAnsible)
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("asking ansible: %v\n%s", err, stderr.String())
	}
	var theirs []bool
	if err := json.Unmarshal(out, &theirs); err != nil || len(theirs) != len(corpus) {
		t.Fatalf("answer %q: %v", out, err)
	}
	ansibleSays := 0
	for i, s := range corpus {
		if theirs[i] {
			ansibleSays++
			if !PossiblyTemplate(s) {
				t.Errorf("ansible reads %q as a possible template, PossiblyTemplate does not", s)
			}
		}
	}
	if ansibleSays < 100 {
		t.Fatalf("the corpus exercised only %d templates; the consistency test has no teeth", ansibleSays)
	}
	// The control: Ansible does answer false for plain text, so "all true" is not
	// what makes the loop above pass.
	if theirs[1] {
		t.Fatal("ansible reported plain text as a template")
	}
}
