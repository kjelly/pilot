package rawgrant

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/kjelly/pilot/internal/ansible"
)

// MaxSummaryBytes bounds the command summary an audit event carries.
const MaxSummaryBytes = 512

const redactedMarker = "[REDACTED]"

// Summary is what the audit trail keeps of a command: a redacted, bounded
// rendering, and the facts that remain true of the original (its size and
// word count). The original is never stored and no hash of it is: a hash of
// a short secret can be guessed.
type Summary struct {
	// Summary is the command with secrets masked, at most MaxSummaryBytes.
	Summary string `json:"summary"`
	// Bytes is the length of the command as received.
	Bytes int `json:"bytes"`
	// Argc is how many words the command had.
	Argc int `json:"argc"`
	// Redacted is true when anything was masked.
	Redacted bool `json:"redacted"`
	// Truncated is true when Summary is cut short of the redacted command.
	Truncated bool `json:"truncated"`
}

var (
	// userinfo of a URL: scheme://user:password@host, and scheme://user@host.
	urlUserinfo = regexp.MustCompile(`(?i)([a-z][a-z0-9+.\-]*://)[^\s/@]*@`)
	// "Bearer abc", "Basic abc" inside one word, as in a quoted header value.
	authScheme = regexp.MustCompile(`(?i)\b(bearer|basic|negotiate|digest)([ \t]+)\S+`)
	// "Authorization: <anything>" inside one word: the value is the whole
	// rest, whatever scheme it starts with.
	authHeader = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization\s*[:=]).*`)
	// An Authorization header name on its own word ("Authorization:"); the
	// value is the word or two after it.
	headerName = regexp.MustCompile(`(?i)^(?:proxy-)?authorization\s*[:=]?$`)
	// An authentication scheme word, whose credential is the next word.
	authSchemeWord = regexp.MustCompile(`(?i)^(?:bearer|basic|negotiate|digest)$`)
	// A word that is only a secret-valued option: the value is the next word.
	secretOption = regexp.MustCompile(`(?i)^--?(?:password|passwd|pass|pwd|passphrase|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|client[-_]?secret|vault[-_]?password|credentials?)$`)
	// A word that ends where its value starts: "password=", "DB_TOKEN:".
	secretAssign = regexp.MustCompile(`(?i)(?:password|passwd|passphrase|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|client[-_]?secret|authorization)[A-Za-z0-9_.-]*["']?\s*[:=]$`)
	// A PEM block: from its BEGIN line to its END line, or to the end of the
	// command when there is no END.
	pemBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*-----.*?(?:-----END [A-Z0-9 ]*-----|$)`)
)

// Summarize redacts and bounds command for the audit trail. It masks the
// shapes that carry a secret on a command line and that this package can
// recognize: a secret-named assignment or option (password=…, --token …),
// the value of an Authorization header or a Bearer/Basic credential, URL
// user information, and a PEM block or any word with a newline in it. A
// secret that is only a positional argument looks like any other word and
// is kept: do not put secrets on a command line (runbook, "what the trail
// holds").
//
// It never fails: a command that does not split into words (an unclosed
// quote) is summarized by whitespace.
func Summarize(command string) Summary {
	s := Summary{Bytes: len(command)}
	text := pemBlock.ReplaceAllStringFunc(command, func(string) string {
		s.Redacted = true
		return redactedMarker
	})
	words, ok := splitCommand(text)
	if !ok {
		words = strings.Fields(text)
	}
	s.Argc = len(words)
	out := make([]string, 0, len(words))
	// mask is how many of the next words are a secret's value. After an
	// Authorization header name, the value is "<scheme> <credential>" or just
	// "<credential>": an authentication scheme word is masked and the word
	// after it is too.
	mask, afterHeader := 0, false
	for _, w := range words {
		var masked string
		if mask > 0 {
			masked = redactedMarker
			mask--
			if afterHeader && authSchemeWord.MatchString(w) {
				mask++
			}
			afterHeader = afterHeader && mask > 0
		} else {
			masked = redactWord(w)
			switch {
			case headerName.MatchString(w):
				mask, afterHeader = 1, true
			case secretOption.MatchString(w), secretAssign.MatchString(w), authSchemeWord.MatchString(w):
				mask = 1
			}
		}
		if masked != w {
			s.Redacted = true
		}
		out = append(out, quoteWord(masked))
	}
	joined := strings.Join(out, " ")
	if len(joined) > MaxSummaryBytes {
		cut := MaxSummaryBytes
		for cut > 0 && !utf8.RuneStart(joined[cut]) {
			cut--
		}
		joined, s.Truncated = joined[:cut], true
	}
	s.Summary = joined
	return s
}

// redactWord masks the secrets one word carries.
func redactWord(w string) string {
	if strings.ContainsAny(w, "\r\n") || strings.Contains(w, "-----BEGIN") {
		return redactedMarker
	}
	w = urlUserinfo.ReplaceAllString(w, "${1}"+redactedMarker+"@")
	w = authHeader.ReplaceAllString(w, "${1} "+redactedMarker)
	w = authScheme.ReplaceAllString(w, "${1}${2}"+redactedMarker)
	return ansible.RedactSecrets(w)
}

// quoteWord renders a word so that the summary reads as one command line:
// a word with whitespace or quotes is quoted, anything else is left alone.
func quoteWord(w string) string {
	if w == "" || strings.ContainsAny(w, " \t'\"\\") {
		return strconv.Quote(w)
	}
	return w
}

// splitCommand splits a command into words the way a POSIX shell would for
// quoting (single quotes, double quotes, backslash), which is how Ansible's
// command module reads its free-form string. ok is false for an unclosed
// quote or a trailing backslash.
func splitCommand(s string) (words []string, ok bool) {
	var cur strings.Builder
	inWord := false
	flush := func() {
		if inWord {
			words = append(words, cur.String())
			cur.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch r {
		case ' ', '\t', '\n', '\r':
			flush()
		case '\\':
			if i >= len(s) {
				return nil, false
			}
			next, n := utf8.DecodeRuneInString(s[i:])
			i += n
			cur.WriteRune(next)
			inWord = true
		case '\'':
			end := strings.IndexByte(s[i:], '\'')
			if end < 0 {
				return nil, false
			}
			cur.WriteString(s[i : i+end])
			i += end + 1
			inWord = true
		case '"':
			inWord = true
			for {
				if i >= len(s) {
					return nil, false
				}
				c, n := utf8.DecodeRuneInString(s[i:])
				i += n
				if c == '"' {
					break
				}
				if c == '\\' && i < len(s) {
					esc, n := utf8.DecodeRuneInString(s[i:])
					if esc == '"' || esc == '\\' || esc == '$' || esc == '`' {
						cur.WriteRune(esc)
						i += n
						continue
					}
				}
				cur.WriteRune(c)
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	flush()
	return words, true
}
