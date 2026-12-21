package ansibleliteral

import (
	"fmt"
	"regexp"
)

// Names and keys are the part of a YAML file that no value policy can protect:
// a host name, a variable name or a role name is written as a mapping key (or a
// flow-sequence item) with no quoting, so a newline, a `:`, a `#` or a quote in
// it ends the key and lets the rest of the text become structure of the file
// (issue #633, review of d3557493: an extra var key of `x: "{{ ... }}" #` turned
// the file into an untagged template). Every name pilot writes into a file
// Ansible loads is therefore checked against an allowlist here, at the writer
// (inventory.Render, inventory.Generate, the host_vars skeleton) and again where
// an action accepts it, and a name that does not match is refused with a fixed
// message that does not repeat the text.
//
// The allowlist is a plain-scalar alphabet: a name that matches it is the same
// bytes whether it is written bare or encoded, so a legitimate name is written
// exactly as it always was.

var (
	// hostNameRe: an inventory host name (also a file name in host_vars/ and a
	// group member): ASCII letters, digits, `_`, `-`, `.`, starting with a letter,
	// digit or `_` so it can be neither `.`/`..` nor a YAML indicator.
	hostNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}$`)
	// keyRe: a key a writer puts into a mapping (a var, an extra var, an
	// annotation key): a letter or `_`, then the plain-scalar alphabet.
	keyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,252}$`)
	// varNameRe: the name of a new Ansible variable an action creates: a Python
	// identifier, which is what Ansible can reference in an expression.
	varNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,252}$`)
	// roleNameRe: a role (group) name in a roles list.
	roleNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$`)
)

// NameKind says what a refused name was meant to be.
type NameKind string

const (
	KindHostName NameKind = "host name"
	KindVarKey   NameKind = "variable key"
	KindVarName  NameKind = "variable name"
	KindRoleName NameKind = "role name"
	KindFileName NameKind = "file name"
)

// NameError is a refusal of a name that cannot be written safely. It never
// carries the name: the text came from a client and is not repeated back into
// logs, plans or files.
type NameError struct{ Kind NameKind }

func (e *NameError) Error() string {
	return fmt.Sprintf("invalid %s: use ASCII letters, digits, '_', '-' and '.' only (the text is not repeated)", e.Kind)
}

func check(kind NameKind, re *regexp.Regexp, s string) error {
	if !re.MatchString(s) {
		return &NameError{Kind: kind}
	}
	return nil
}

// CheckHostName refuses an inventory host name that is not a plain-scalar name.
func CheckHostName(s string) error { return check(KindHostName, hostNameRe, s) }

// CheckKey refuses a mapping key a writer would put into a file (a fleet var,
// an extra var, an annotation key) that is not a plain-scalar key. It is the
// writer-level check, wide enough for every key an existing hosts.yml can hold.
func CheckKey(s string) error { return check(KindVarKey, keyRe, s) }

// CheckVarName refuses the name of a NEW variable that is not an Ansible
// identifier (`^[A-Za-z_][A-Za-z0-9_]*$`): the check an action or a prompt makes
// before it adds a variable.
func CheckVarName(s string) error { return check(KindVarName, varNameRe, s) }

// CheckRoleName refuses a role name that is not a plain-scalar name.
func CheckRoleName(s string) error { return check(KindRoleName, roleNameRe, s) }

// CheckFileName refuses the name of a file in a workspace directory (a group_vars
// file) that is not a plain name: no path separator, never `.` or `..`.
func CheckFileName(s string) error { return check(KindFileName, hostNameRe, s) }
