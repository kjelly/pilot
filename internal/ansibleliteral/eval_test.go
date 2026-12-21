package ansibleliteral

import (
	"errors"
	"strings"
	"testing"
)

const evalPayload = "{{ lookup('pipe','touch /tmp/M') }}"

func TestForEvaluation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		text    string
		literal bool
		refused bool
	}{
		{"plain address", "192.0.2.10", false, false},
		{"literal address that is not a template", "192.0.2.10", true, false},
		{"literal host name with dots", "web-1.example.com", true, false},
		{"untagged template is the operator's own", evalPayload, false, false},
		{"literal template", evalPayload, true, true},
		{"literal statement block", "{% if x %}y{% endif %}", true, true},
		{"literal comment block", "{# x #}", true, true},
		{"literal overrides header", "#jinja2:variable_start_string:'[%'", true, true},
		{"literal with a single brace", "a{b", true, true},
		{"empty literal", "", true, false},
	} {
		got, err := ForEvaluation("host1", "ansible_host", tc.text, tc.literal)
		if tc.refused {
			var r *RefusedLiteral
			if !errors.As(err, &r) || got != "" {
				t.Errorf("%s: got %q, %v; want a *RefusedLiteral", tc.name, got, err)
				continue
			}
			if r.Owner != "host1" || r.Field != "ansible_host" || strings.Contains(err.Error(), tc.text) && len(tc.text) > 3 {
				t.Errorf("%s: the refusal must name the host and the field and not repeat the text: %v", tc.name, err)
			}
			continue
		}
		if err != nil || got != tc.text {
			t.Errorf("%s: got %q, %v; want the text unchanged", tc.name, got, err)
		}
	}
}

func TestVarForEvaluation(t *testing.T) {
	wrapped := func(s string) any { return map[string]any{UnsafeKey: s} }
	for _, tc := range []struct {
		name    string
		v       any
		want    string
		found   bool
		refused bool
	}{
		{"plain string", "192.0.2.10", "192.0.2.10", true, false},
		{"plain template string is the operator's", evalPayload, evalPayload, true, false},
		{"wrapped plain text", wrapped("192.0.2.10"), "192.0.2.10", true, false},
		{"wrapped template", wrapped(evalPayload), "", true, true},
		{"not a string", 22, "", false, false},
		{"nil", nil, "", false, false},
		{"a map that is not the wrapper", map[string]any{"a": "b"}, "", false, false},
	} {
		got, found, err := VarForEvaluation("h", "ansible_host", tc.v)
		if (err != nil) != tc.refused || found != tc.found || got != tc.want {
			t.Errorf("%s: got (%q, %v, %v)", tc.name, got, found, err)
		}
	}
}

func TestMissingNote(t *testing.T) {
	if MissingNote("x") != "" || MissingNote(nil) != "" || MissingNote(map[string]any{UnsafeKey: "plain"}) != "" {
		t.Error("a value that is not a template-shaped literal gets no note")
	}
	if n := MissingNote(map[string]any{UnsafeKey: evalPayload}); !strings.Contains(n, "!unsafe") || strings.Contains(n, "lookup") {
		t.Errorf("note = %q: must say !unsafe and not repeat the text", n)
	}
	if !IsTemplateLiteral(map[string]any{UnsafeKey: evalPayload}) || IsTemplateLiteral(evalPayload) {
		t.Error("IsTemplateLiteral: a wrapped template is one, a plain string is not")
	}
}
