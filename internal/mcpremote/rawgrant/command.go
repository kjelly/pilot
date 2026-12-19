package rawgrant

import (
	"regexp"
	"strings"
)

// A raw command is data a remote client sent. It is run as
// `ansible <host> -m command -a <command>`, and the Ansible on the deploy node
// reads that -a text as it would read a value an operator typed: before the
// command module sees it, the controller evaluates Jinja in it, so text such as
// {{ 6 * 7 }} is replaced by its result on the deploy node and is not an
// argument of the command at all. What Ansible does with the command on the
// deploy node is outside what a grant approved, so the gate refuses every
// command that holds text Ansible would act on there. This file is the one
// place that says what that text is.
//
// The list was checked against ansible-core 2.19 and 2.22 (the series in
// ansible.SupportedSeries) with a harmless arithmetic expression as the probe;
// the session does not start on any other series (ReasonAnsibleUnsupported),
// because a series that has not been checked may read more.

// templateDelimiters are the three openers of Jinja: an expression, a
// statement and a comment. Ansible looks for them in the raw text.
var templateDelimiters = []string{"{{", "{%", "{#"}

// jinjaOverrideHeader is the first-line marker with which a value can switch
// Jinja's delimiters to others, so it may hold none of the three above and
// still be evaluated. It is refused wherever it appears, in any letter case
// (Ansible reads it only at the start of the value, after a leading space is
// dropped, but a text check that has to be right does not depend on that).
const jinjaOverrideHeader = "#jinja2:"

// ansibleEscape is the set of backslash escapes ansible-core decodes in the -a
// text, in its parse_kv, before it evaluates the result: it can spell any
// character, so a delimiter or the header above need not appear in the text as
// it is sent. The other escapes it decodes (a doubled backslash, quotes, \n and
// the like) cannot make a brace, a percent sign, a hash or a letter, so they
// are not refused. The pattern is deliberately a superset of Ansible's: an
// escape written after a doubled backslash is refused too.
var ansibleEscape = regexp.MustCompile(`\\(?:U[0-9a-fA-F]{8}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|N\{[^}]+\})`)

// RefusedSyntax lists how every form that TemplateSyntaxIn refuses is spelled
// in the documents and in the tool's description, which must name each of
// them (the documents are checked against this list).
func RefusedSyntax() []string {
	return append(append([]string(nil), templateDelimiters...), jinjaOverrideHeader, `\x`, `\u`, `\U`, `\N{`)
}

// TemplateSyntaxIn reports the first form of text that Ansible would evaluate
// or decode on the deploy node before sending the command to its host, found in
// command, and "" when command holds none. It reads the command exactly as it
// was sent: nothing is trimmed, split or normalized first, because each
// normalization is a way to make text that the check does not see and Ansible
// does. The answer names the form and never repeats any of the command.
func TemplateSyntaxIn(command string) string {
	for _, d := range templateDelimiters {
		if strings.Contains(command, d) {
			return d
		}
	}
	if strings.Contains(strings.ToLower(command), jinjaOverrideHeader) {
		return jinjaOverrideHeader
	}
	if ansibleEscape.MatchString(command) {
		return `a \x, \u, \U or \N{…} escape`
	}
	return ""
}

// commandRefusalDetail is what a refusal says besides its reason code. It
// names the forms, never the command.
const commandRefusalDetail = `raw commands may hold no Jinja syntax ({{, {%, {# or a #jinja2: line) and no \x, \u, \U or \N{...} escape: ` +
	`Ansible evaluates or decodes them on the deploy node before the command reaches the host`

// commandRefusal is the refusal for a command that holds template syntax, or
// nil. found is what TemplateSyntaxIn returned.
func commandRefusal(command string) *DenyError {
	found := TemplateSyntaxIn(command)
	if found == "" {
		return nil
	}
	return deny(ReasonCommandRefused, "%s", "the command holds "+found+": "+commandRefusalDetail)
}
