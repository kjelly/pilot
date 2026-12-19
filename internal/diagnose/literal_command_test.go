package diagnose

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// maxArgBytes is Linux's limit on one argument of a process (MAX_ARG_STRLEN,
// 32 pages): an `ansible ... -a <value>` whose value is longer cannot be
// started (E2BIG), so the encoded value has to stay below it for every command
// the encoder accepts.
const maxArgBytes = 128 * 1024

// decodeLiteral reads the encoder's output with a generic decoder, so that
// the test does not share the encoder's own types: it must be exactly one
// object, with one key `_raw_params` whose value is an object with one key
// `__ansible_unsafe` whose value is a string.
func decodeLiteral(t *testing.T, encoded string) string {
	t.Helper()
	var outer map[string]json.RawMessage
	if err := json.Unmarshal([]byte(encoded), &outer); err != nil {
		t.Fatalf("the output is not a JSON object: %v\n%q", err, encoded)
	}
	if len(outer) != 1 || outer["_raw_params"] == nil {
		t.Fatalf("the output's keys are %v, want exactly _raw_params", outer)
	}
	var inner map[string]json.RawMessage
	if err := json.Unmarshal(outer["_raw_params"], &inner); err != nil {
		t.Fatalf("_raw_params is not an object: %v", err)
	}
	if len(inner) != 1 || inner["__ansible_unsafe"] == nil {
		t.Fatalf("_raw_params' keys are %v, want exactly __ansible_unsafe", inner)
	}
	var command string
	if err := json.Unmarshal(inner["__ansible_unsafe"], &command); err != nil {
		t.Fatalf("__ansible_unsafe is not a string: %v", err)
	}
	return command
}

// The shape is fixed: this is the exact text of the argument, so a change to
// the marker, the key, the escaping or the key order fails here and not on a
// managed host.
func TestLiteralCommandArgsExactShape(t *testing.T) {
	cases := []struct{ name, command, want string }{
		{"a plain command", "systemctl status nginx", `{"_raw_params":{"__ansible_unsafe":"systemctl status nginx"}}`},
		{"a probe that Jinja would evaluate", "echo {{ 6 * 7 }}", `{"_raw_params":{"__ansible_unsafe":"echo {{ 6 * 7 }}"}}`},
		{"a probe with a statement and a comment", "echo {% if 6 * 7 == 42 %}x{% endif %}{# c #}", `{"_raw_params":{"__ansible_unsafe":"echo {% if 6 * 7 == 42 %}x{% endif %}{# c #}"}}`},
		{"HTML characters are not escaped", "echo a&b<c>d", `{"_raw_params":{"__ansible_unsafe":"echo a&b<c>d"}}`},
		{"quotes and backslashes", `echo "a" 'b' \x41 \\`, `{"_raw_params":{"__ansible_unsafe":"echo \"a\" 'b' \\x41 \\\\"}}`},
		{"a line break and a tab", "echo a\n\tb", `{"_raw_params":{"__ansible_unsafe":"echo a\n\tb"}}`},
		{"a control character", "echo \x01", `{"_raw_params":{"__ansible_unsafe":"echo \u0001"}}`},
		{"non-ASCII text stays as it is", "echo 中文 é", `{"_raw_params":{"__ansible_unsafe":"echo 中文 é"}}`},
		{"a command that is itself JSON", `{"_raw_params":"echo hi"}`, `{"_raw_params":{"__ansible_unsafe":"{\"_raw_params\":\"echo hi\"}"}}`},
		{"a command that is a brace pair", "{ echo hi; }", `{"_raw_params":{"__ansible_unsafe":"{ echo hi; }"}}`},
		{"a key=value command", "chdir=/tmp pwd", `{"_raw_params":{"__ansible_unsafe":"chdir=/tmp pwd"}}`},
		{"the override header", "#jinja2: lstrip_blocks: True\necho x", `{"_raw_params":{"__ansible_unsafe":"#jinja2: lstrip_blocks: True\necho x"}}`},
		{"white space around a command is kept", "  echo x  ", `{"_raw_params":{"__ansible_unsafe":"  echo x  "}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := LiteralCommandArgs(tc.command)
			if err != nil {
				t.Fatalf("LiteralCommandArgs(%q): %v", tc.command, err)
			}
			if got != tc.want {
				t.Fatalf("LiteralCommandArgs(%q) =\n  %s\nwant\n  %s", tc.command, got, tc.want)
			}
			if back := decodeLiteral(t, got); back != tc.command {
				t.Fatalf("the output decodes to %q, want %q", back, tc.command)
			}
			if !strings.HasPrefix(got, "{") || strings.ContainsAny(got, "\n\r") {
				t.Fatalf("the output must be one line that starts with a brace: %q", got)
			}
		})
	}
}

// A refused command is refused for a stated, typed reason, with fixed text
// that does not repeat any of the command; everything else is accepted.
func TestLiteralCommandArgsRefusals(t *testing.T) {
	refused := []struct {
		name    string
		command string
		kind    LiteralCommandKind
	}{
		{"the empty string", "", LiteralCommandEmpty},
		{"a space", " ", LiteralCommandEmpty},
		{"white space of every kind", " \t\r\n\v\f", LiteralCommandEmpty},
		{"Unicode white space (what strings.TrimSpace trims)", "\u00a0\u2028\u3000", LiteralCommandEmpty},
		{"a NUL alone", "\x00", LiteralCommandNUL},
		{"a NUL in a command", "echo a\x00b", LiteralCommandNUL},
		{"a NUL at the end", "echo a\x00", LiteralCommandNUL},
		{"a NUL after white space", "  \x00", LiteralCommandNUL},
		{"a stray continuation byte", "echo \x80", LiteralCommandNotUTF8},
		{"an invalid lead byte", "echo \xff", LiteralCommandNotUTF8},
		{"a truncated sequence", "echo \xe4\xb8", LiteralCommandNotUTF8},
		{"a UTF-16 surrogate encoded as UTF-8", "echo \xed\xa0\x80", LiteralCommandNotUTF8},
		{"an overlong encoding of a slash", "echo \xc0\xaf", LiteralCommandNotUTF8},
		{"one byte over the limit", strings.Repeat("a", MaxLiteralCommandBytes+1), LiteralCommandTooLong},
		{"far over the limit", strings.Repeat("a", 1<<20), LiteralCommandTooLong},
		{"over the limit with a NUL", strings.Repeat("a", MaxLiteralCommandBytes) + "\x00", LiteralCommandTooLong},
	}
	for _, tc := range refused {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			got, err := LiteralCommandArgs(tc.command)
			var lce *LiteralCommandError
			if !errors.As(err, &lce) || lce.Kind != tc.kind || got != "" {
				t.Fatalf("LiteralCommandArgs = %q, %v, want a %s refusal and no argument", got, err, tc.kind)
			}
			text := err.Error()
			if text == "" {
				t.Fatal("the refusal has no text")
			}
			// The text is fixed for the kind: it is the same whatever the command was.
			other := &LiteralCommandError{Kind: tc.kind}
			if text != other.Error() {
				t.Fatalf("the refusal's text depends on the command: %q", text)
			}
			for _, part := range []string{"echo", "\x00", "\xff"} {
				if strings.Contains(tc.command, part) && strings.Contains(text, part) {
					t.Fatalf("the refusal repeats part of the command (%q): %q", part, text)
				}
			}
		})
	}

	accepted := []struct{ name, command string }{
		{"one character", "x"},
		{"exactly the limit", strings.Repeat("a", MaxLiteralCommandBytes)},
		{"exactly the limit of two-byte characters", strings.Repeat("é", MaxLiteralCommandBytes/2)},
		{"a DEL character", "echo \x7f"},
		{"U+2028", "echo a\u2028b"},
		{"a character outside the BMP", "echo \U0001F600"},
		{"the replacement character itself", "echo \uFFFD"},
		{"a lone closing brace", "}"},
	}
	for _, tc := range accepted {
		t.Run("accepted/"+tc.name, func(t *testing.T) {
			got, err := LiteralCommandArgs(tc.command)
			if err != nil {
				t.Fatalf("LiteralCommandArgs: %v", err)
			}
			if back := decodeLiteral(t, got); back != tc.command {
				t.Fatalf("the output decodes to %q, want %q", back, tc.command)
			}
		})
	}
}

// The limit is chosen for the encoding's worst case: whatever the characters
// are, an accepted command encodes to less than one process argument can hold.
// A limit that is raised without checking the encoding fails here, which is
// the E2BIG failure it would be on a deploy node.
func TestLiteralCommandArgsStaysUnderTheArgumentLimitInTheWorstCase(t *testing.T) {
	worst := map[string]string{
		"control characters, six bytes each":             "\x01",
		"DEL stays one byte":                             "\x7f",
		"ampersands (HTML escaping would make them six)": "&",
		"less-than signs":                                "<",
		"quotes, two each":                               `"`,
		"backslashes, two each":                          `\`,
		"U+2028, escaped":                                "\u2028",
		"four-byte characters":                           "\U0001F600",
		"line breaks":                                    "\n",
	}
	for name, unit := range worst {
		t.Run(name, func(t *testing.T) {
			// A leading letter keeps the worst-case text from being white space only.
			command := "x" + strings.Repeat(unit, (MaxLiteralCommandBytes-1)/len(unit))
			got, err := LiteralCommandArgs(command)
			if err != nil {
				t.Fatalf("LiteralCommandArgs: %v", err)
			}
			if len(got) >= maxArgBytes {
				t.Fatalf("a %d-byte command encodes to %d bytes, which a process cannot take as one argument (limit %d)", len(command), len(got), maxArgBytes)
			}
			if back := decodeLiteral(t, got); back != command {
				t.Fatal("the worst case does not decode to the command")
			}
		})
	}
	// The six-fold case is the worst there is, and the limit is what keeps it
	// under the argument limit: this states the arithmetic where the constant is.
	got, err := LiteralCommandArgs(strings.Repeat("\x01", MaxLiteralCommandBytes))
	if err != nil {
		t.Fatal(err)
	}
	frame := len(`{"_raw_params":{"__ansible_unsafe":""}}`)
	if want := 6*MaxLiteralCommandBytes + frame; len(got) != want {
		t.Fatalf("the worst case is %d bytes, the arithmetic says %d", len(got), want)
	}
	if 6*MaxLiteralCommandBytes+frame >= maxArgBytes {
		t.Fatalf("MaxLiteralCommandBytes (%d) allows an encoding of %d bytes, over the argument limit %d", MaxLiteralCommandBytes, 6*MaxLiteralCommandBytes+frame, maxArgBytes)
	}
}

// Each kind has its own fixed text, and the set the documents list is the set
// the encoder can return.
func TestLiteralCommandKindsAreDistinctAndNamed(t *testing.T) {
	seen := map[string]LiteralCommandKind{}
	kinds := LiteralCommandKinds()
	if len(kinds) != 5 {
		t.Fatalf("LiteralCommandKinds = %v", kinds)
	}
	for _, k := range kinds {
		text := (&LiteralCommandError{Kind: k}).Error()
		if text == "" || strings.Contains(text, "could not be used as a literal module argument") {
			t.Errorf("kind %q has no text of its own: %q", k, text)
		}
		if other, dup := seen[text]; dup {
			t.Errorf("kinds %q and %q share the text %q", k, other, text)
		}
		seen[text] = k
		if string(k) == "" || strings.ContainsAny(string(k), " -") {
			t.Errorf("kind %q is not a snake_case token", k)
		}
	}
	if text := (&LiteralCommandError{Kind: "other"}).Error(); text == "" {
		t.Error("an unknown kind has no text")
	}
	if !strings.Contains((&LiteralCommandError{Kind: LiteralCommandTooLong}).Error(), "16384") {
		t.Error("the too_long text does not state the limit")
	}
}

// The encoder checks its own output. A shape that is not exactly the one it
// writes, in any way, is not accepted.
func TestLiteralArgsRoundTripRejectsAnythingButItsOwnShape(t *testing.T) {
	const command = "echo hi"
	good := `{"_raw_params":{"__ansible_unsafe":"echo hi"}}`
	if !literalArgsRoundTrip(good, command) {
		t.Fatal("the encoder's own shape is rejected")
	}
	bad := map[string]string{
		"a different command":                 `{"_raw_params":{"__ansible_unsafe":"echo ho"}}`,
		"an extra top-level key":              `{"_raw_params":{"__ansible_unsafe":"echo hi"},"_uses_shell":true}`,
		"an extra key inside":                 `{"_raw_params":{"__ansible_unsafe":"echo hi","x":1}}`,
		"the marker missing":                  `{"_raw_params":"echo hi"}`,
		"a second value":                      good + good,
		"a stray closing brace":               good + "}",
		"trailing text":                       good + " x",
		"a different first key":               `{"_uses_shell":true,"_raw_params":{"__ansible_unsafe":"echo hi"}}`,
		"a duplicate key (the last one wins)": `{"_raw_params":{"__ansible_unsafe":"x","__ansible_unsafe":"echo hi"}}`,
		"not JSON":                            "echo hi",
		"empty":                               "",
	}
	for name, encoded := range bad {
		if literalArgsRoundTrip(encoded, command) {
			t.Errorf("%s: %q was accepted", name, encoded)
		}
	}
}

// For any text at all, the encoder either refuses with a typed error or
// returns an argument that is valid JSON of the fixed shape which decodes back
// to the text. The seeds are the interesting corners; `go test -fuzz` runs it
// on arbitrary bytes.
func FuzzLiteralCommandArgs(f *testing.F) {
	for _, seed := range []string{
		"", " ", "echo hi", "echo {{ 6 * 7 }}", "{ echo hi; }", `{"_raw_params":"x"}`, "chdir=/tmp pwd",
		"echo \x00", "echo \xff", "echo \xed\xa0\x80", "a&b<c>d", "\u2028", "\"\\", strings.Repeat("\x01", 64),
		"#jinja2: x\necho y", `\x41\u0041\N{LATIN SMALL LETTER A}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, command string) {
		got, err := LiteralCommandArgs(command)
		if err != nil {
			var lce *LiteralCommandError
			if !errors.As(err, &lce) {
				t.Fatalf("an untyped refusal: %v", err)
			}
			if got != "" {
				t.Fatalf("a refusal came with an argument: %q", got)
			}
			// A refusal for a reason the command does not have is a bug.
			switch lce.Kind {
			case LiteralCommandEmpty:
				if strings.TrimSpace(command) != "" {
					t.Fatalf("a non-empty command was refused as empty: %q", command)
				}
			case LiteralCommandNUL:
				if !strings.Contains(command, "\x00") {
					t.Fatalf("a command with no NUL was refused as holding one: %q", command)
				}
			case LiteralCommandNotUTF8:
				if utf8.ValidString(command) {
					t.Fatalf("a valid command was refused as not UTF-8: %q", command)
				}
			case LiteralCommandTooLong:
				if len(command) <= MaxLiteralCommandBytes {
					t.Fatalf("a short command was refused as too long: %d bytes", len(command))
				}
			default:
				t.Fatalf("the encoder's own check failed for %q: %v", command, err)
			}
			return
		}
		if !utf8.ValidString(command) || strings.Contains(command, "\x00") || len(command) > MaxLiteralCommandBytes || strings.TrimSpace(command) == "" {
			t.Fatalf("a command that must be refused was accepted: %q", command)
		}
		if !json.Valid([]byte(got)) || len(got) >= maxArgBytes {
			t.Fatalf("the output is not valid JSON or is too long: %d bytes", len(got))
		}
		if back := decodeLiteral(t, got); back != command {
			t.Fatalf("the output decodes to %q, want %q", back, command)
		}
	})
}
