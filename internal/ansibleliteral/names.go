package ansibleliteral

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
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
type NameError struct {
	Kind NameKind
	// Structural marks the writer layer's refusal (CheckStructure): text no
	// encoding can write, as opposed to the entry layer's allowlist.
	Structural bool
}

func (e *NameError) Error() string {
	if e.Structural {
		return fmt.Sprintf("invalid %s: it is empty, too long, has a line break or control character, or looks like a template (the text is not repeated)", e.Kind)
	}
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

// Two layers hold a name. The ENTRY layer (CheckHostName, CheckKey, CheckVarName,
// CheckRoleName, CheckFileName above) is the strict allowlist an action, a prompt
// or the MCP tools apply to a NEW name a client or a person types in. The WRITER
// layer (EncodeKey, CheckPathComponent below) is what inventory.Render,
// inventory.Generate and the host_vars skeleton apply to every name already in a
// hosts file, whatever wrote it: it must keep writing the names the tool has
// always written (a host named `fe80::1`, `web 1`, `web@1`, `資料庫1` is a real
// inventory that must stay deployable and decommissionable, AGENTS.md section
// 5.14), so it does not insist on the allowlist. It writes the key through a
// YAML-safe encoding (bare when it is a plain scalar, so a legitimate name is
// byte for byte what it always was; double-quoted when it is not) and refuses
// only what no quoting can make safe: a line break or control character (it ends
// the key or the comment), a name Ansible could read as a template, an empty or
// over-long name.

// maxKeyBytes is below PyYAML's 1024-character limit on an implicit (single
// line) mapping key.
const maxKeyBytes = 1000

// bareKeyRe is the plain-scalar alphabet a key is written in without quoting:
// everything the entry allowlist accepts as a host name.
var bareKeyRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// notAString matches the plain-looking texts a YAML loader resolves to something
// other than a string (an integer, a float, a boolean, null): written bare as a
// key they would not read back as the name (a host `0` or `no`), so they are
// quoted. An address such as 10.0.0.1 or a name such as 1web is a string and
// stays bare.
var notAString = regexp.MustCompile(`^(?i:` +
	`[-+]?(0|[1-9][0-9_]*)|[-+]?0[0-7_]+|0x[0-9a-f_]+|0o[0-7_]+|0b[01_]+|` +
	`[-+]?([0-9][0-9_]*)?\.[0-9_]*(e[-+]?[0-9]+)?|[-+]?[0-9][0-9_]*e[-+]?[0-9]+|` +
	`true|false|yes|no|on|off|y|n|null)$`)

// lineBreakOrControl reports whether r ends a line in YAML 1.1 (PyYAML: NEL,
// LS, PS) or is a control character (this includes NUL, tab and DEL), or is the
// byte order mark or a replacement of invalid text.
func lineBreakOrControl(r rune) bool {
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\u0085' || r == '\ufeff' || r == utf8.RuneError
}

// CheckStructure refuses text no encoding can write into a key, a flow list item
// or a comment of a YAML file: the same refusal for every name the writers
// accept, whatever its kind. It never repeats the text.
func CheckStructure(kind NameKind, s string) error {
	if s == "" || len(s) > maxKeyBytes || !utf8.ValidString(s) || strings.IndexFunc(s, lineBreakOrControl) >= 0 || PossiblyTemplate(s) {
		return &NameError{Kind: kind, Structural: true}
	}
	return nil
}

// EncodeKey is s as the text of a YAML mapping key or flow-sequence item: bare
// when s is a plain scalar (the name is written exactly as it always was),
// double-quoted otherwise (a space, a `:`, a `@`, a non-ASCII letter, a leading
// `*` or `-`...), after CheckStructure. The encoded text parses back to s as a
// string in the YAML loaders pilot uses, except for a plain name that is itself
// date-shaped (`2001-01-01`): it is written bare exactly as before, and Ansible's
// loader reads it as a date (spec §16 item 28, residual limit 0b).
func EncodeKey(kind NameKind, s string) (string, error) {
	if err := CheckStructure(kind, s); err != nil {
		return "", err
	}
	if bareKeyRe.MatchString(s) && !notAString.MatchString(s) {
		return s, nil
	}
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`, nil
}

// CheckPathComponent refuses a name that is not one file name of a directory
// pilot writes into (host_vars/<name>.yml): a path separator, `.`, `..`, or
// anything CheckStructure refuses.
func CheckPathComponent(kind NameKind, s string) error {
	if err := CheckStructure(kind, s); err != nil {
		return err
	}
	if s == "." || s == ".." || strings.ContainsAny(s, `/\`) {
		return &NameError{Kind: kind, Structural: true}
	}
	return nil
}

// NameLevel is how serious a finding about a host name is.
type NameLevel string

const (
	// LevelOK: a plain name, written as it always was.
	LevelOK NameLevel = ""
	// LevelWarning: the name is written quoted; Ansible reads it as given.
	LevelWarning NameLevel = "warning"
	// LevelError: Ansible does not read the name as the host name pilot has (a
	// glob, a range or `host:port`): a host by that name is never the host
	// pilot plans against.
	LevelError NameLevel = "error"
)

// HostNameFinding says what `pilot inventory lint` should say about a host name:
// the level and a message with a fix hint, empty for a plain name. The writers
// (EncodeKey) accept every name this reports as a warning, and refuse nothing
// this reports, so the lint and the writers describe the same set: a name Ansible
// misreads is an error (Generate refuses to write an inventory with a lint error,
// Render keeps the draft), a name that is merely not plain is a warning.
func HostNameFinding(name string) (NameLevel, string) {
	switch {
	case strings.ContainsAny(name, "*?"):
		return LevelError, "host name contains a glob character (* or ?): Ansible reads it as a host pattern, not as this host; rename the host (use letters, digits, '.', '-', '_')"
	case strings.Contains(name, "[") || strings.Contains(name, "]"):
		return LevelError, "host name contains [ or ]: Ansible expands a [a:b] range into several hosts; rename the host (use letters, digits, '.', '-', '_')"
	case strings.Count(name, ":") == 1:
		return LevelError, "host name looks like host:port: Ansible splits the port off and registers a different host name; rename the host and set ansible_port as a variable"
	case !bareKeyRe.MatchString(name) || notAString.MatchString(name):
		return LevelWarning, "host name is not a plain name (letters, digits, '.', '-', '_'): pilot writes it quoted and it works, but tools and playbooks that build file names, principals or DNS names from it may not; prefer a plain name for a new host"
	}
	return LevelOK, ""
}
