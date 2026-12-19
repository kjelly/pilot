package diagnose

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// A command a remote client sent is data, not an Ansible module-argument
// string. `ansible <host> -m command -a <text>` reads <text> on the deploy node
// (the controller) with its own grammars before the command module on the
// managed host ever sees it: key=value options, a JSON object when the text
// starts with `{` and ends with `}`, Jinja in either, backslash escapes, and a
// `#jinja2:` header. Each of them lets a client's string change what runs, and
// the one place that decides what Ansible reads is the argument this file
// builds. LiteralCommandArgs is that place, and the only encoder (issue #633).
//
// The argument is a JSON object with exactly one key, `_raw_params`, whose
// value is marked `__ansible_unsafe`:
//
//	{"_raw_params":{"__ansible_unsafe":"<the command, as a JSON string>"}}
//
// It is the JSON grammar, so no key=value splitting happens; and the string is
// unsafe, so Ansible does not evaluate Jinja in it. The command module then
// receives the text as its free-form argument and splits it into an argument
// vector the way Python's shlex.split does. There is no shell on the managed
// host: `$(...)`, backquotes, globs, pipes and redirections do nothing. The
// command module still applies its own expand_argument_vars (on by default):
// a `$NAME`, a `${NAME}`, a leading `~` and a leading `~user` in an argument
// are expanded on the managed host, from the environment and the user database
// of the remote account, which is the same thing that happens to any command
// Ansible runs. The text is not made strictly literal beyond that, and callers
// say so (spec section 8.5).
//
// What the encoding and the refusals below are checked against is the
// ansible-core of ansible.SupportedSeries (2.19 and 2.22): the tests run the
// real Ansible of each series. A series that was not checked is not assumed.

// MaxLiteralCommandBytes is the longest command LiteralCommandArgs accepts. It
// is a limit on the text the client sent, chosen with the worst case of the
// encoding in mind: a control character becomes the six bytes `\u00XX`, so a
// command of this length is at most six times as long once encoded
// (98 304 bytes, plus the fixed frame), which stays under the 128 KiB (131 072
// byte) limit Linux puts on one argument (MAX_ARG_STRLEN) of the ansible
// process it is passed to. A larger value would turn a refusal here into an
// E2BIG failure there.
const MaxLiteralCommandBytes = 16384

// LiteralCommandKind says why LiteralCommandArgs refused a command. It is a
// closed set; documents and tests list it through LiteralCommandKinds.
type LiteralCommandKind string

const (
	// LiteralCommandEmpty is a command with nothing in it but white space.
	LiteralCommandEmpty LiteralCommandKind = "empty"
	// LiteralCommandNUL is a command with a NUL byte: a NUL cannot be part of
	// an argument of a process, so what the host would do with it is undefined.
	LiteralCommandNUL LiteralCommandKind = "nul"
	// LiteralCommandNotUTF8 is a command that is not valid UTF-8: JSON cannot
	// carry it unchanged, and the text a host would see would differ from the
	// text that was approved and recorded.
	LiteralCommandNotUTF8 LiteralCommandKind = "not_utf8"
	// LiteralCommandTooLong is a command over MaxLiteralCommandBytes.
	LiteralCommandTooLong LiteralCommandKind = "too_long"
	// LiteralCommandEncoding is a failure of the encoder's own check: the text
	// it produced did not decode back to the command. It cannot be caused by a
	// client; it is here so that an encoder that is wrong refuses instead of
	// running something else.
	LiteralCommandEncoding LiteralCommandKind = "encoding"
)

// LiteralCommandKinds lists every LiteralCommandKind, for documents and tests.
func LiteralCommandKinds() []LiteralCommandKind {
	return []LiteralCommandKind{LiteralCommandEmpty, LiteralCommandNUL, LiteralCommandNotUTF8, LiteralCommandTooLong, LiteralCommandEncoding}
}

// LiteralCommandError is the refusal of LiteralCommandArgs. Its text is fixed
// for each kind and never holds any of the command.
type LiteralCommandError struct {
	Kind LiteralCommandKind
}

// Error returns the fixed text of the kind.
func (e *LiteralCommandError) Error() string {
	switch e.Kind {
	case LiteralCommandEmpty:
		return "the command is empty"
	case LiteralCommandNUL:
		return "the command holds a NUL byte"
	case LiteralCommandNotUTF8:
		return "the command is not valid UTF-8"
	case LiteralCommandTooLong:
		return fmt.Sprintf("the command is longer than %d bytes", MaxLiteralCommandBytes)
	case LiteralCommandEncoding:
		return "the command could not be encoded as a literal module argument"
	}
	return "the command could not be used as a literal module argument"
}

// literalUnsafe and literalArgs are the shape LiteralCommandArgs emits. The same
// types decode the encoder's own output, so the shape is written once.
type literalUnsafe struct {
	Value string `json:"__ansible_unsafe"`
}

type literalArgs struct {
	RawParams literalUnsafe `json:"_raw_params"`
}

// LiteralCommandArgs returns the value of ansible's -a for a command that is to
// be run as written (see the comment at the top of this file), or a
// *LiteralCommandError. A command that is empty or only white space, holds a
// NUL, is not valid UTF-8 or is longer than MaxLiteralCommandBytes is refused;
// nothing else about the text is judged, because nothing else in it is read by
// anything on the deploy node.
//
// The output is the encoding of the command and nothing else: it never
// depends on a setting, is deterministic, and does not escape &, < and > (an
// escape would only make it longer). Before it is returned it is decoded again
// with unknown fields refused and compared with the command; a mismatch is a
// LiteralCommandEncoding refusal.
func LiteralCommandArgs(command string) (string, error) {
	switch {
	case strings.TrimSpace(command) == "":
		return "", &LiteralCommandError{Kind: LiteralCommandEmpty}
	case len(command) > MaxLiteralCommandBytes:
		return "", &LiteralCommandError{Kind: LiteralCommandTooLong}
	case strings.IndexByte(command, 0) >= 0:
		return "", &LiteralCommandError{Kind: LiteralCommandNUL}
	case !utf8.ValidString(command):
		return "", &LiteralCommandError{Kind: LiteralCommandNotUTF8}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(literalArgs{RawParams: literalUnsafe{Value: command}}); err != nil {
		return "", &LiteralCommandError{Kind: LiteralCommandEncoding}
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	if !literalArgsRoundTrip(out, command) {
		return "", &LiteralCommandError{Kind: LiteralCommandEncoding}
	}
	return out, nil
}

// literalArgsRoundTrip reports whether encoded is exactly one JSON value of the
// literalArgs shape holding command: the keys are the two expected ones, once
// each and in that order (a repeated key would let a decoder pick either),
// nothing else is in the object, and nothing follows the value. The value is
// then decoded once more with unknown fields refused and compared with command.
func literalArgsRoundTrip(encoded, command string) bool {
	if !utf8.ValidString(encoded) {
		return false
	}
	toks := json.NewDecoder(strings.NewReader(encoded))
	for _, want := range []json.Token{json.Delim('{'), "_raw_params", json.Delim('{'), "__ansible_unsafe"} {
		if got, err := toks.Token(); err != nil || got != want {
			return false
		}
	}
	if got, err := toks.Token(); err != nil {
		return false
	} else if _, isString := got.(string); !isString {
		return false
	}
	for _, want := range []json.Token{json.Delim('}'), json.Delim('}')} {
		if got, err := toks.Token(); err != nil || got != want {
			return false
		}
	}
	// Nothing may follow the value: Token reports io.EOF only at the end of the
	// input (More would not notice a stray closing brace).
	if _, err := toks.Token(); err != io.EOF {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(encoded))
	dec.DisallowUnknownFields()
	var back literalArgs
	if err := dec.Decode(&back); err != nil {
		return false
	}
	return back.RawParams.Value == command
}
