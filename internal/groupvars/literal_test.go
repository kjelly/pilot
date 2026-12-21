package groupvars

import (
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansibleliteral"
)

const hostile = "{{ lookup('pipe','touch M') }}"

var clientPolicy = ansibleliteral.Policy{Trust: ansibleliteral.Client}

func entry(t *testing.T, d *Doc, key string) Entry {
	t.Helper()
	for _, e := range d.Entries() {
		if e.Key == key {
			return e
		}
	}
	t.Fatalf("no entry %s in:\n%s", key, d.Bytes())
	return Entry{}
}

func TestEntriesReadAnUnsafeTag(t *testing.T) {
	d := Parse([]byte("a: !unsafe \"{{ x }}\"\nb: \"{{ y }}\"\nc: !unsafe plain  # note\nd: !unsafe \"q\\\"uo\\\\te\\ttab\"\n"))
	for key, want := range map[string]struct {
		value   string
		literal bool
	}{
		"a": {"{{ x }}", true}, "b": {"{{ y }}", false}, "c": {"plain", true}, "d": {"q\"uo\\te\ttab", true},
	} {
		e := entry(t, d, key)
		if e.Value != want.value || e.Literal != want.literal {
			t.Errorf("%s: Value=%q Literal=%v, want %q %v", key, e.Value, e.Literal, want.value, want.literal)
		}
	}
}

func TestSetValueWithTable(t *testing.T) {
	const file = "# comment\nuser: root\ntmpl: \"{{ operator_value }}\"\ntagged: !unsafe \"{{ kept }}\"\n# off: \"example\"\n"
	for _, tc := range []struct {
		name, key, value string
		policy           ansibleliteral.Policy
		want             string // the whole line afterwards
	}{
		{"client writes a template", "user", hostile, clientPolicy, `user: !unsafe "` + hostile + `"`},
		{"client writes a plain value", "user", "deploy", clientPolicy, `user: deploy`},
		{"client writes a path", "user", "/etc/pilot/key.pem", clientPolicy, `user: /etc/pilot/key.pem`},
		{"operator writes a template", "user", hostile, ansibleliteral.Policy{}, `user: "` + hostile + `"`},
		{"client rewrites the operator's own template with the same text", "tmpl", "{{ operator_value }}", clientPolicy, `tmpl: "{{ operator_value }}"`},
		{"client writes the same text over a literal", "tagged", "{{ kept }}", clientPolicy, `tagged: !unsafe "{{ kept }}"`},
		{"operator writes the same text over a literal", "tagged", "{{ kept }}", ansibleliteral.Policy{}, `tagged: !unsafe "{{ kept }}"`},
		{"operator changes a literal", "tagged", hostile, ansibleliteral.Policy{}, `tagged: "` + hostile + `"`},
		{"client plain over a literal", "tagged", "plain", clientPolicy, `tagged: plain`},
		{"client activates a commented line with a template", "off", hostile, clientPolicy, `off: !unsafe "` + hostile + `"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := Parse([]byte(file))
			if err := d.SetValueWith(entry(t, d, tc.key).Line, tc.value, tc.policy); err != nil {
				t.Fatal(err)
			}
			var line string
			for _, l := range strings.Split(string(d.Bytes()), "\n") {
				if strings.HasPrefix(l, tc.key+":") {
					line = l
				}
			}
			if line != tc.want {
				t.Fatalf("line = %q, want %q", line, tc.want)
			}
			// What was written must read back as what was meant.
			back := entry(t, Parse(d.Bytes()), tc.key)
			if back.Value != tc.value {
				t.Fatalf("read back %q, want %q", back.Value, tc.value)
			}
		})
	}
}

func TestWritingTheValueAThatLineAlreadyHoldsLeavesTheBytes(t *testing.T) {
	const file = "a: 'single'\nb: \"{{ x }}\"\nc: !unsafe \"{{ y }}\"\nd:   plain\n"
	for _, p := range []ansibleliteral.Policy{{}, clientPolicy} {
		d := Parse([]byte(file))
		for _, e := range d.Entries() {
			if err := d.SetValueWith(e.Line, e.Value, p); err != nil {
				t.Fatal(err)
			}
		}
		if string(d.Bytes()) != file {
			t.Fatalf("trust %v changed the bytes of an unchanged write:\n%s", p.Trust, d.Bytes())
		}
	}
}

func TestListItemsKeepTheirTagThroughSetList(t *testing.T) {
	const file = "paths: [\"/etc\", !unsafe \"{{ a }}, b\", \"{{ operator }}\"]\n"
	d := Parse([]byte(file))
	le := d.ListEntries()[0]
	if got := strings.Join(le.Values, "|"); got != "/etc|{{ a }}, b|{{ operator }}" {
		t.Fatalf("values = %q", got)
	}
	if !(len(le.Literal) == 3 && !le.Literal[0] && le.Literal[1] && !le.Literal[2]) {
		t.Fatalf("literal bits = %v", le.Literal)
	}
	// Nothing changed: the same list is written, and the line is left alone.
	if err := d.SetListWith(le.Line, le.Values, clientPolicy); err != nil {
		t.Fatal(err)
	}
	if string(d.Bytes()) != file {
		t.Fatalf("an unchanged list was rewritten:\n%s", d.Bytes())
	}
	// A client appends a template and a plain item: only the new template is a literal,
	// the existing tagged item keeps its tag and the operator's own template stays untagged.
	if err := d.SetListWith(le.Line, append(append([]string{}, le.Values...), hostile, "/var"), clientPolicy); err != nil {
		t.Fatal(err)
	}
	back := d.ListEntries()[0]
	wantBits := []bool{false, true, false, true, false}
	if len(back.Literal) != 5 {
		t.Fatalf("back = %+v", back)
	}
	for i, w := range wantBits {
		if back.Literal[i] != w {
			t.Errorf("item %d (%q) literal = %v, want %v\n%s", i, back.Values[i], back.Literal[i], w, d.Bytes())
		}
	}
	// An operator replaces the tagged item: untagged afterwards.
	if err := d.SetListWith(le.Line, []string{"/etc", "{{ operator_new }}"}, ansibleliteral.Policy{}); err != nil {
		t.Fatal(err)
	}
	for i, lit := range d.ListEntries()[0].Literal {
		if lit {
			t.Errorf("item %d is a literal after an operator rewrite", i)
		}
	}
}

func TestEscapedQuoteInAListItemDoesNotSplitIt(t *testing.T) {
	d := Parse([]byte("l: [\"a\"]\n"))
	if err := d.SetListWith(d.ListEntries()[0].Line, []string{`q"uote, comma`, hostile}, clientPolicy); err != nil {
		t.Fatal(err)
	}
	got := d.ListEntries()[0]
	if len(got.Values) != 2 || got.Values[0] != `q"uote, comma` || got.Values[1] != hostile || !got.Literal[1] {
		t.Fatalf("%+v\n%s", got, d.Bytes())
	}
}

// TestLegitimateValuesAreWrittenAsTheyAlwaysWere pins the bytes of everything
// an operator or a client legitimately writes: no tag, same quoting, in both
// modes.
func TestLegitimateValuesAreWrittenAsTheyAlwaysWere(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"192.0.2.10", "192.0.2.10"}, {"deploy", "deploy"}, {"~/.ssh/id_ed25519", `"~/.ssh/id_ed25519"`},
		{"/etc/pilot", "/etc/pilot"}, {"true", "true"}, {"300", "300"}, {"ホスト", `"ホスト"`}, {"a b", `"a b"`}, {"", `""`},
		{`quote"d`, `"quote\"d"`},
	} {
		for _, p := range []ansibleliteral.Policy{{}, clientPolicy} {
			d := Parse([]byte("k: old\n"))
			if err := d.SetValueWith(0, tc.value, p); err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(d.Bytes())); got != "k: "+tc.want {
				t.Errorf("trust %v: %q wrote %q, want %q", p.Trust, tc.value, got, "k: "+tc.want)
			}
		}
	}
}
