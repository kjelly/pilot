package ansibleliteral

import "fmt"

// A value stored as an `!unsafe` literal is data to Ansible, and only as long as
// it stays in a place that keeps the tag. Every pilot reader that takes such a
// value out of hosts.yml (inventory.Parse) or out of `ansible-inventory --list`
// ({"__ansible_unsafe": ...}) and hands it to something that EVALUATES text -- an
// `-e key=value` extra var, a roster that is loaded with include_vars, a file
// pilot writes without the tag -- would wash the literal back into a template
// (issue #633, review of d3557493: `ansible_host` of `{{ lookup('pipe', ...) }}`
// became `-e siem_forward_host={{ ... }}` and a roster `ip_address`).
//
// This file is the one choke point for that: a reader that feeds an evaluated
// sink takes the text through ForEvaluation or VarForEvaluation, which refuse a
// literal that Ansible could treat as a template (a legitimate address, user or
// path is never one), naming the owner and the field and never repeating the
// text. A reader that only shows or dials the text does not need them, and one
// that writes the text back into a file keeps the tag (Policy, LiteralNode).
// TestRegression_EveryReaderOfAHostValueIsClassified keeps each reader in one of
// those classes.

// RefusedLiteral is the refusal of a template-shaped `!unsafe` literal at a sink
// that would evaluate it. It names the owner (a host) and the field, not the
// text.
type RefusedLiteral struct{ Owner, Field string }

func (e *RefusedLiteral) Error() string {
	return fmt.Sprintf("%q: %s is stored as an !unsafe literal that looks like a template, and pilot will not pass it on to Ansible as a value Ansible evaluates (an extra var or a generated file): write the plain value (the text is not repeated)", e.Owner, e.Field)
}

// ForEvaluation returns text for a sink that Ansible evaluates: text unchanged
// unless literal says it was stored as `!unsafe` and PossiblyTemplate(text), in
// which case it is refused. A plain (untagged) value is the operator's own and is
// passed as it always was.
func ForEvaluation(owner, field, text string, literal bool) (string, error) {
	if literal && PossiblyTemplate(text) {
		return "", &RefusedLiteral{Owner: owner, Field: field}
	}
	return text, nil
}

// VarForEvaluation reads a string host variable out of an `ansible-inventory
// --list` listing (StringVar) for a sink Ansible evaluates: ok=false when v is
// not a string, a *RefusedLiteral when it is a template-shaped literal.
func VarForEvaluation(owner, field string, v any) (text string, ok bool, err error) {
	s, literal, ok := StringVar(v)
	if !ok {
		return "", false, nil
	}
	if s, err = ForEvaluation(owner, field, s, literal); err != nil {
		return "", true, err
	}
	return s, true, nil
}

// IsTemplateLiteral reports whether v, a value of an `ansible-inventory --list`
// listing, is a string stored as `!unsafe` that PossiblyTemplate: the value a
// reader that only knows plain strings reads as missing.
func IsTemplateLiteral(v any) bool {
	s, literal, ok := StringVar(v)
	return ok && literal && PossiblyTemplate(s)
}

// MissingNote is the clause a reader that treats a non-string value as "not set"
// appends to its message when the value is in fact a template-shaped literal, so
// the message says why (the value is there, and pilot does not use it) instead of
// sending the operator to look for a value that is not missing. "" for any other
// value.
func MissingNote(v any) string {
	if IsTemplateLiteral(v) {
		return " (the value is stored as an !unsafe literal that looks like a template, so pilot does not use it: write the plain value)"
	}
	return ""
}
