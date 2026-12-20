package diagnose

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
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

// LiteralCommandError is the refusal of LiteralCommandArgs and StepModuleArgs.
// Its text is fixed for each kind (and for each Field, which only code names)
// and never holds any of the text that was refused.
type LiteralCommandError struct {
	Kind LiteralCommandKind
	// Field names which client field the text came from ("query"), when a
	// handler checked a field before building a step. It is a fixed word of
	// the handler, never the client's.
	Field string
}

// Error returns the fixed text of the kind.
func (e *LiteralCommandError) Error() string {
	if e.Field != "" {
		return e.Field + " is not accepted: " + e.reason("the value")
	}
	return e.reason("the command")
}

func (e *LiteralCommandError) reason(subject string) string {
	switch e.Kind {
	case LiteralCommandEmpty:
		return subject + " is empty"
	case LiteralCommandNUL:
		return subject + " holds a NUL byte"
	case LiteralCommandNotUTF8:
		return subject + " is not valid UTF-8"
	case LiteralCommandTooLong:
		return fmt.Sprintf("%s is longer than %d bytes", subject, MaxLiteralCommandBytes)
	case LiteralCommandEncoding:
		return subject + " could not be encoded as a literal module argument"
	}
	return subject + " could not be used as a literal module argument"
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
	if refusal := checkLiteralText("", command, false); refusal != nil {
		return "", refusal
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

// checkLiteralText is the one judgment of what text can be carried as a
// literal argument: not empty (unless allowEmpty), at most
// MaxLiteralCommandBytes, no NUL and valid UTF-8. Nothing else about text is
// judged. A nil result is acceptance.
func checkLiteralText(field, text string, allowEmpty bool) *LiteralCommandError {
	switch {
	case !allowEmpty && strings.TrimSpace(text) == "":
		return &LiteralCommandError{Kind: LiteralCommandEmpty, Field: field}
	case len(text) > MaxLiteralCommandBytes:
		return &LiteralCommandError{Kind: LiteralCommandTooLong, Field: field}
	case strings.IndexByte(text, 0) >= 0:
		return &LiteralCommandError{Kind: LiteralCommandNUL, Field: field}
	case !utf8.ValidString(text):
		return &LiteralCommandError{Kind: LiteralCommandNotUTF8, Field: field}
	}
	return nil
}

// CheckClientText is what a tool handler asks of one free-text field of its
// input before it builds a step from it: the text is refused (a
// *LiteralCommandError whose text names only field, a fixed word the handler
// writes, and the kind, never the text) when it is empty, longer than
// MaxLiteralCommandBytes, holds a NUL or is not valid UTF-8. An optional field
// that the client left empty is accepted by CheckOptionalClientText.
func CheckClientText(field, text string) error {
	if refusal := checkLiteralText(field, text, false); refusal != nil {
		return refusal
	}
	return nil
}

// CheckOptionalClientText is CheckClientText for a field that may be left
// empty.
func CheckOptionalClientText(field, text string) error {
	if refusal := checkLiteralText(field, text, true); refusal != nil {
		return refusal
	}
	return nil
}

// expandArgumentVarsKey is the module argument that stops the command module
// from expanding $NAME and a leading ~ in an argv element on the managed host.
const expandArgumentVarsKey = "expand_argument_vars"

// literalArgv is the shape StepModuleArgs emits for a step with an argument
// vector: every element is unsafe, and the command module is told not to
// expand $NAME or a leading ~ in them. The same type decodes it.
type literalArgv struct {
	Argv               []literalUnsafe `json:"argv"`
	ExpandArgumentVars bool            `json:"expand_argument_vars"`
}

// StepModuleArgs is the value of ansible's -a for step, and the only place
// that makes one. Every step RunSteps runs goes through it, so no text of any
// step is ever read by Ansible on the deploy node: the argument is JSON whose
// strings are all marked unsafe, so there is no key=value splitting and no
// Jinja evaluation (see the top of this file).
//
// A step with Argv is run as exactly that argument vector, with
// expand_argument_vars false (nothing is expanded on the host either); its
// module must be "command". Any other step is Command, as LiteralCommandArgs
// encodes it, for module "command" or "shell". Any other module is refused. The
// refusal is a *LiteralCommandError with a fixed text.
func StepModuleArgs(step Step) (string, error) {
	switch step.Module {
	case "command", "shell":
	default:
		return "", &LiteralCommandError{Kind: LiteralCommandEncoding}
	}
	if step.Argv == nil {
		return LiteralCommandArgs(step.Command)
	}
	// Command of an Argv step is the display of the vector (ArgvStep): it is
	// never run, and a step whose display says something else is not built by
	// ArgvStep, so it is not run.
	if step.Module != "command" || len(step.Argv) == 0 || (step.Command != "" && step.Command != ArgvText(step.Argv)) {
		return "", &LiteralCommandError{Kind: LiteralCommandEncoding}
	}
	total := 0
	elems := make([]literalUnsafe, 0, len(step.Argv))
	for _, a := range step.Argv {
		total += len(a)
		if refusal := checkLiteralText("", a, true); refusal != nil && refusal.Kind != LiteralCommandTooLong {
			return "", &LiteralCommandError{Kind: refusal.Kind}
		}
		elems = append(elems, literalUnsafe{Value: a})
	}
	if total > MaxLiteralCommandBytes {
		return "", &LiteralCommandError{Kind: LiteralCommandTooLong}
	}
	if strings.TrimSpace(step.Argv[0]) == "" {
		return "", &LiteralCommandError{Kind: LiteralCommandEmpty}
	}
	out, err := encodeLiteral(literalArgv{Argv: elems, ExpandArgumentVars: false})
	if err != nil {
		return "", &LiteralCommandError{Kind: LiteralCommandEncoding}
	}
	back, ok := decodeLiteralArgv(out)
	if !ok || !slices.Equal(back, step.Argv) {
		return "", &LiteralCommandError{Kind: LiteralCommandEncoding}
	}
	return out, nil
}

// encodeLiteral is the JSON encoding every literal argument uses: no HTML
// escaping (an escape would only make the argument longer) and no trailing
// newline.
func encodeLiteral(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// decodeLiteralArgv reads what StepModuleArgs emits for an argument vector:
// exactly the two expected keys, every element unsafe-marked, nothing after
// the value, and the bytes equal to what the encoder would write for what was
// read (so a repeated key, another order, an extra space or an escape the
// encoder would not write is not the encoder's output).
func decodeLiteralArgv(arg string) ([]string, bool) {
	if !utf8.ValidString(arg) {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(arg))
	dec.DisallowUnknownFields()
	var back literalArgv
	if err := dec.Decode(&back); err != nil || back.ExpandArgumentVars {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	argv := make([]string, len(back.Argv))
	for i, e := range back.Argv {
		argv[i] = e.Value
	}
	again, err := encodeLiteral(literalArgv{Argv: back.Argv})
	if err != nil || again != arg || len(back.Argv) == 0 {
		return nil, false
	}
	return argv, true
}

// LiteralModuleArgs is a literal argument read back: the command text of the
// -a value LiteralCommandArgs made, or the argument vector of the one
// StepModuleArgs made for a step with Argv.
type LiteralModuleArgs struct {
	// Command is the command text of a Command step ("" for Argv).
	Command string
	// Argv is the argument vector of an Argv step (nil for a Command step).
	Argv []string
}

// Text is the one-line text a person (or an audit record, or a test that
// stands in for a host) reads for the argument: the command itself, or the
// argument vector with the words that need it quoted the way a shell would.
func (l LiteralModuleArgs) Text() string {
	if l.Argv == nil {
		return l.Command
	}
	return ArgvText(l.Argv)
}

// DecodeLiteralModuleArgs reads an -a value back and says whether it is a
// literal argument of StepModuleArgs: nothing else is (the text of a
// command, a JSON object of another shape, a value that was altered). It is
// the single decoder: the production runner's assertion, the tests and the
// lints all use it.
func DecodeLiteralModuleArgs(arg string) (LiteralModuleArgs, bool) {
	if argv, ok := decodeLiteralArgv(arg); ok {
		return LiteralModuleArgs{Argv: argv}, true
	}
	if !utf8.ValidString(arg) {
		return LiteralModuleArgs{}, false
	}
	dec := json.NewDecoder(strings.NewReader(arg))
	dec.DisallowUnknownFields()
	var back literalArgs
	if err := dec.Decode(&back); err != nil || !literalArgsRoundTrip(arg, back.RawParams.Value) {
		return LiteralModuleArgs{}, false
	}
	// Byte for byte what the encoder writes: no white space around it, no
	// other spelling of a character (what Ansible reads first is the first
	// byte of the value).
	if again, err := LiteralCommandArgs(back.RawParams.Value); err != nil || again != arg {
		return LiteralModuleArgs{}, false
	}
	return LiteralModuleArgs{Command: back.RawParams.Value}, true
}

// LiteralModuleArgsText is DecodeLiteralModuleArgs(arg).Text(), for a caller
// that wants only the words (a fake runner keyed by command text, a log).
func LiteralModuleArgsText(arg string) (string, bool) {
	l, ok := DecodeLiteralModuleArgs(arg)
	if !ok {
		return "", false
	}
	return l.Text(), true
}

// argvBare is what a word may hold and be written without quotes in ArgvText.
func argvBare(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:@%+,-", r)
}

// ArgvText writes an argument vector as one line: a word that holds only
// letters, digits and _./:@%+,- is bare, any other word is single-quoted
// (shlexQuote). It is a display; nothing is run from it.
func ArgvText(argv []string) string {
	words := make([]string, len(argv))
	for i, a := range argv {
		bare := a != ""
		for _, r := range a {
			if !argvBare(r) {
				bare = false
				break
			}
		}
		if bare {
			words[i] = a
		} else {
			words[i] = shlexQuote(a)
		}
	}
	return strings.Join(words, " ")
}
