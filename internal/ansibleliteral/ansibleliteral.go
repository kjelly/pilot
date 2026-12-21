// Package ansibleliteral is the one place pilot decides whether a free-text
// value it writes into a YAML file that Ansible loads (hosts.yml and the
// inventory.yml generated from it, group_vars, host_vars, and the
// freeipa-dns and internal-endpoint manifests) is carried as data or may be
// evaluated as a Jinja template by Ansible on the deploy node (issue #633,
// spec docs/superpowers/specs/2026-10-30-pilot-mcp-remote-access-spec.md §16
// item 28).
//
// A value Ansible reads from a YAML inventory or vars file is trusted as a
// template: `{{ lookup('pipe', ...) }}` in an `ansible_user` runs on the
// controller. A value tagged `!unsafe` is data. The rule is a trust policy:
//
//   - Operator (the local `pilot edit`, local `pilot mcp serve --allow-write`,
//     decommission and every other pilot-owned writer): values are written
//     exactly as they always were, untagged, so an operator's own
//     `"{{ vault_x }}"` keeps working.
//   - Client (a remote MCP edit session, remoteServeOptions): a value the
//     session CHANGED, and that Ansible could treat as a template, is written
//     as `!unsafe "..."`. A value the session did not change keeps whatever it
//     had, in every mode. Values that cannot be templates are written byte for
//     byte as before: tagging everything would turn a plain `ansible_host` into
//     {"__ansible_unsafe": ...} in `ansible-inventory --list` and break every
//     reader of it.
package ansibleliteral

import (
	"strings"

	"go.yaml.in/yaml/v3"
)

// Tag is the YAML tag Ansible reads as "this string is data, never a template".
const Tag = "!unsafe"

// UnsafeKey is the key `ansible-inventory --list` prints a tagged value under:
// {"__ansible_unsafe": "<the string>"}.
const UnsafeKey = "__ansible_unsafe"

// Trust says who the writer is acting for.
type Trust int

const (
	// Operator is a writer acting for the operator at their own terminal (or a
	// pilot-owned process): changed values are written untagged.
	Operator Trust = iota
	// Client is a writer acting for a remote MCP client: a changed value that
	// Ansible could treat as a template is written as a literal.
	Client
)

// String names t for diagnostics.
func (t Trust) String() string {
	if t == Client {
		return "client"
	}
	return "operator"
}

// jinja2Header is the prefix that makes Ansible read the start of a string as
// template overrides (`#jinja2:variable_start_string:'[%'`...), so a `{{`-only
// check is not enough.
const jinja2Header = "#jinja2:"

// PossiblyTemplate reports whether Ansible could treat s as a template: a
// deliberate superset of ansible-core's own is_possibly_template (a string that
// starts with `#jinja2:` or contains `{{`, `{%` or `{#`; the same in 2.19 and
// 2.22). The superset is "contains `{`, or starts with `#`", so it stays true if
// the overrides header or a delimiter changes shape, and it is checked against
// the installed ansible-core by TestPossiblyTemplateCoversAnsible.
func PossiblyTemplate(s string) bool {
	return strings.Contains(s, "{") || strings.HasPrefix(s, "#")
}

// Decide says whether the value now being written must carry the tag. hadOld
// reports that the file already had this value's slot, oldValue what it held and
// oldLiteral whether that was tagged. A value that did not change keeps its
// state, whoever writes it (so an existing tag survives a read-modify-write in
// every mode, and an operator's own untagged `{{ vault_x }}` is not turned into
// a literal by a client that wrote the same text). A value that changed is a
// literal exactly when a Client wrote it and Ansible could treat it as a
// template.
func Decide(t Trust, value string, hadOld bool, oldValue string, oldLiteral bool) bool {
	if hadOld && oldValue == value {
		return oldLiteral
	}
	return t == Client && PossiblyTemplate(value)
}

// LiteralNode is the YAML node for s as data: `!unsafe "<s>"`, double-quoted, so
// every quote, backslash, control character and non-ASCII character round-trips
// through Ansible (verified for 2.19 and 2.22).
func LiteralNode(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: Tag, Style: yaml.DoubleQuotedStyle, Value: s}
}

// Scalar is the one place a hand-written YAML file gets a double-quoted scalar:
// the way pilot has always quoted values (a double-quoted string with `\` and
// `"` escaped) when literal is false, and `!unsafe "..."` produced by the YAML
// encoder when it is true.
func Scalar(s string, literal bool) string {
	if !literal {
		return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
	}
	out, err := yaml.Marshal(LiteralNode(s))
	if err != nil {
		// A string always encodes; keep a loud, safe fallback rather than
		// emitting an untagged template.
		return Tag + ` "` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
	}
	return strings.TrimRight(string(out), "\n")
}

// IsTagged reports whether n is a scalar carrying the literal tag.
func IsTagged(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.ScalarNode && n.Tag == Tag
}

// Unwrap returns the string inside a value `ansible-inventory --list` printed
// for a tagged string ({"__ansible_unsafe": "..."}), and false for anything else.
func Unwrap(v any) (string, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 1 {
		return "", false
	}
	s, ok := m[UnsafeKey].(string)
	return s, ok
}

// StringVar reads a string out of a host variable of an `ansible-inventory --list`
// listing: the string and literal=false for a plain string, the wrapped string
// and literal=true for a value stored as `!unsafe`, and ok=false for anything
// that is not a string. A reader that only needs the text (an address to show,
// a user name to dial with) takes s; one that would hand the text to something
// that evaluates templates (an `-e key=value` extra var) must refuse a literal
// for which PossiblyTemplate(s) is true.
func StringVar(v any) (s string, literal, ok bool) {
	if str, isString := v.(string); isString {
		return str, false, true
	}
	if str, isLiteral := Unwrap(v); isLiteral {
		return str, true, true
	}
	return "", false, false
}

// PlainValue is v with a tagged-string wrapper removed, and v itself otherwise:
// the one way a reader of `ansible-inventory --list` output reads a value that
// might have been written as a literal.
func PlainValue(v any) any {
	if s, ok := Unwrap(v); ok {
		return s
	}
	return v
}

// Policy describes one write: who writes, and where the changed values go.
type Policy struct {
	Trust Trust
	// Warn, when set, is told about each value Decide turned into a literal
	// because a Client wrote it (what, a short label such as "host web1
	// ansible_user"), so a plan or apply can tell the caller that a template
	// reference they wrote is now text.
	Warn func(what string)
}

// Literalized records that a value became a literal because of the policy.
func (p Policy) Literalized(what string) {
	if p.Warn != nil {
		p.Warn(what)
	}
}

// Decide is Decide with p's trust; it reports to Warn when the value turned into
// a literal because of a Client write.
func (p Policy) Decide(what, value string, hadOld bool, oldValue string, oldLiteral bool) bool {
	lit := Decide(p.Trust, value, hadOld, oldValue, oldLiteral)
	if lit && !(hadOld && oldValue == value) {
		p.Literalized(what)
	}
	return lit
}
