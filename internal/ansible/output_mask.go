package ansible

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// MaskPlaceholder is the text ansible-core 2.22 and later print in place of a secret in
// everything Ansible DISPLAYS: the stdout and the log of ansible-playbook and `ansible` (the PLAY
// RECAP, task results, diffs, the JSON and one-line callbacks), and what `ansible-inventory` prints
// to the terminal (the default fixed value of mask_string in
// ansible/module_utils/_internal/_secrets.py). Every vault-decrypted value, and every string or
// number of a vault-encrypted vars file, is masked, and the mask is a substring replacement over
// the printed text: a value can come out partly masked ("x-<placeholder>-y"), a host name or a
// variable name that holds a vault value is masked in the keys and in the group host lists, a
// count or an exit code that equals a vault value is masked (a masked number is printed
// unquoted, which makes JSON invalid and a PLAY RECAP line unparseable), and a vault value that
// is a part of a word masks that part of the word ("h2" becomes "h<placeholder>" when a vault
// value is "2"). The names of what a result holds are text too: a vault value "stdout" prints the
// key `stdout` of a JSON result (and `stdout_lines`) as the placeholder, a second key that collides
// gets " (2)" after it, and the one-line callback's "(stdout)" label is masked the same way, so a
// field is missing from the result and not only wrong (DecodeResult, ErrMaskedResultKey). Nothing
// that is displayed has an option to turn it off.
//
// What is not displayed is not masked: the stats file of the pilot_result callback, a file a
// module writes, and the document `ansible-inventory --output` writes (InventoryArgs). pilot
// reads a value only from those, and refuses what it reads from the displayed output when it
// holds the placeholder (TestRegression_DisplayedOutputReadersAreClassifiedAgainstMasking).
//
// It is the one place the literal is spelled (TestMaskPlaceholderIsSpelledOnce): a reader of
// Ansible's printed output that must not take the placeholder for a value asks Masked, and a
// message that names it uses this constant. Output is only ever masked by Ansible 2.22 and later;
// the pilot-cli image pins 2.19, which prints the real values.
const MaskPlaceholder = "$REDACTED$"

// MaskedCause is the sentence every refusal of a masked read says about why the value is not in
// what pilot read. It names no value: a masked listing holds none, and a partly masked one holds
// real fragments of the secret, so nothing that holds the text may be echoed. A listing is only
// masked when it did not come through InventoryArgs (a fake in a test, or an Ansible that masks
// `--output` too): the sentence says what the Ansible versions do, not that pilot asked wrongly.
const MaskedCause = "ansible-core 2.22 and later print " + MaskPlaceholder +
	" in place of every vault-decrypted value (and of every string or number of a vault-encrypted vars file) in what Ansible displays, ansible-inventory's terminal output included, so the real value is not in the output pilot read (pilot lists with --output, which ansible-core 2.22.0 and 2.22.1 do not mask)"

// MaskedDisplayCause is the sentence the refusals of displayed Ansible output (a PLAY RECAP, a
// callback, an ad-hoc result) say: the counts, host names and values in it are not the real ones,
// so no reading of it is a result. There is no `--output` for these; pilot reads a run's outcome
// from the pilot_result stats file where it needs one, and refuses what it can only read here.
const MaskedDisplayCause = "ansible-core 2.22 and later print " + MaskPlaceholder +
	" in place of every vault-decrypted value (and of every string or number of a vault-encrypted vars file) in what Ansible displays, in whole or in part, so a count, a host name, an exit code or a value read from the displayed output may not be the real one"

// MaskedRemedy is what a refusal of masked output tells the operator to do about it: the output is
// the Ansible version's, so either the value that was masked is not one the run's vault holds, or
// the run happens where Ansible does not mask (the pilot-cli image pins 2.19).
const MaskedRemedy = "keep the values that appear in the output pilot reads out of the run's vault, or run where Ansible does not mask what it displays (ansible-core 2.19, the pilot-cli image's pin)"

// ErrMaskedResultKey is what DecodeResult returns for the result of one host whose JSON object has
// a key that holds MaskPlaceholder. The mask is a substring replacement over the printed text, and
// the keys of a result are printed text too: a vault value that is a callback field's name (or
// a part of it: "std", "out", "failed") makes ansible-core 2.22 print the placeholder (and the
// placeholder plus " (2)" when two keys collide, "std" plus the placeholder when only a part is
// masked) where the field's name was, so the field is simply not in the document: a stdout, stderr, rc, failed or
// unreachable that a reader decodes by name reads as its zero value ("" and false, no rc), which
// is how a failed or unreachable probe used to pass (issue #455; real captures of 2.22.0 and
// 2.22.1 in internal/tools/testdata/ansible-masked). Wrap it with %w and test it with errors.Is.
var ErrMaskedResultKey = errors.New("a field name of the host's result holds " + MaskPlaceholder +
	", so the field itself (stdout, stderr, rc, failed or unreachable) may be missing from what pilot read and an empty output or a missing failure is not what the host reported (" +
	MaskedDisplayCause + "); " + MaskedRemedy)

// DecodeResult decodes the JSON object raw, one host's result of the JSON callback, into dst, unless
// a top-level key of it holds MaskPlaceholder (ErrMaskedResultKey). Every decoder of a callback's
// host result goes through it: a decoder that reads fields by name and ignores the names it does not
// know cannot see that the name it looks for was masked away.
//
// Only the keys are checked here, and any key that holds the placeholder is refused, whether or not
// it could have been a field the reader wants: a masked key cannot be told from another (a vault
// value "end" and a vault value "stdout" both print the key as exactly the placeholder), and the
// reader cannot know what it lost. The values are the caller's to check, because a masked value is
// not always a refusal: a vault value of 2 masks the 2 in a timestamp ("start", "end", "delta"),
// which no verdict reads, and a reader that does not read that field must not be refused for it
// (TestMaskedTimestampValuesAreStillJudged). Input that is not an object is handed to the decoder
// as it is, so it fails the way it always did.
func DecodeResult(raw json.RawMessage, dst any) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err == nil {
		for key := range keys {
			if Masked(key) {
				return ErrMaskedResultKey
			}
		}
	}
	return json.Unmarshal(raw, dst)
}

// Masked reports whether s holds MaskPlaceholder: whether Ansible masked all of it or a part.
func Masked(s string) bool { return strings.Contains(s, MaskPlaceholder) }

// MaskedValue reports whether a value decoded from Ansible's JSON output (string, bool, float64,
// nil, []any or map[string]any) holds MaskPlaceholder in a string or in a mapping key at any depth.
func MaskedValue(v any) bool {
	switch x := v.(type) {
	case string:
		return Masked(x)
	case []any:
		for _, item := range x {
			if MaskedValue(item) {
				return true
			}
		}
	case map[string]any:
		for key, item := range x {
			if Masked(key) || MaskedValue(item) {
				return true
			}
		}
	}
	return false
}

// recapBanner is the banner ansible-playbook prints before the counts of a run. It is spelled here
// and in the readers' own anchors only; TestRegression_RecapBannerIsLocatedOnlyByTheChokePoint
// requires every function that spells it to ask RecapMasked or LocateRecap first.
const recapBanner = "PLAY RECAP"

var recapANSIRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// RecapMasked reports whether the PLAY RECAP of output cannot be read because Ansible masked it:
// it is the one place that decides, and every reader of a recap's banner, hosts or counts asks it
// (or LocateRecap, which asks it) BEFORE it acts on "there is no recap" or on the lines it parses.
// The output is masked when either
//
//   - the banner is there and something from it to the end holds MaskPlaceholder: a host line whose
//     changed= or ok= is masked does not parse and is skipped (the other hosts' lines still do, so
//     a reader that sums the lines it can read sees 0 where the run changed something), a host
//     name that holds a vault value is masked in the line and names no host, and a count that
//     begins with a masked digit string reads as a different number; or
//   - the banner itself was masked: ansible-core 2.22 replaces every substring of the printed text
//     that equals a vault value, case-sensitively, and a vault value that is a part of the words
//     "PLAY RECAP" ("PLAY", "RECAP", "Y R") makes the banner print as, for example,
//     "<placeholder> RECAP ***". The anchor a reader searches for is then not in the output, and
//     "no PLAY RECAP" read as "nothing happened" is how a check-mode run that skipped its config
//     tasks was trusted as a preview with no changes (issue #455, merge gate P2). A masked
//     banner has the shape of the banner with the masked part in place of the placeholder: a line
//     that holds the placeholder and whose other pieces, with the asterisks and the blanks
//     taken off, are each a part of "PLAY RECAP", and that is not nothing but the placeholder
//     (at least one piece of the words is left, or the line ends with the asterisks of a banner).
//
// What it does not do is take any placeholder in the output for a masked recap: a run with no
// recap at all (the syntax check, a non-default stdout callback) that prints the placeholder in a
// task name, a play name or a note is not a masked recap, and readers of such output (ParseRecap's
// "found" for L1, a caller that tolerates no recap) keep working. The lines that are not the banner
// do not have its shape: "PLAY [<placeholder>] ***" has brackets, a host line has counts.
func RecapMasked(output string) bool {
	clean := recapANSIRe.ReplaceAllString(output, "")
	if idx := strings.Index(clean, recapBanner); idx >= 0 && Masked(clean[idx:]) {
		return true
	}
	if !Masked(clean) {
		return false
	}
	for _, line := range strings.Split(clean, "\n") {
		if maskedBannerLine(line) {
			return true
		}
	}
	return false
}

// maskedBannerLine reports whether line has the shape of the PLAY RECAP banner with a part of it
// replaced by MaskPlaceholder (RecapMasked).
func maskedBannerLine(line string) bool {
	if !Masked(line) {
		return false
	}
	line = strings.TrimRight(line, " \t\r")
	pieces := strings.Split(line, MaskPlaceholder)
	left := false
	for _, piece := range pieces {
		piece = strings.Trim(piece, "* \t\r")
		if piece == "" {
			continue
		}
		if !strings.Contains(recapBanner, piece) {
			return false
		}
		left = true
	}
	return left || strings.HasSuffix(line, "***")
}

// LocateRecap is how a reader finds the PLAY RECAP of output: recap is the output from the first
// banner to the end and ok says it is there, unless the recap is masked (RecapMasked), which is
// ErrMaskedRecap and neither a recap nor the absence of one. A reader that decides on "there is no
// recap" (a run that skipped nothing, a run that matched no host) goes through it, or asks
// RecapMasked before it looks for the banner itself, because a masked banner is not in the output
// to be found.
func LocateRecap(output string) (recap string, ok bool, err error) {
	if RecapMasked(output) {
		return "", false, ErrMaskedRecap
	}
	idx := strings.Index(output, recapBanner)
	if idx < 0 {
		return "", false, nil
	}
	return output[idx:], true, nil
}

// ErrMaskedRecap is what every reader of the hosts or counts of a PLAY RECAP returns for a recap
// that holds MaskPlaceholder (RecapMasked). It says the result is neither a pass nor a failure of
// the playbook, why (MaskedDisplayCause), and what to do: the recap of the run is not readable, so
// nothing may be concluded from the lines that happen to parse, and the run's own exit status is
// the only thing that is left. The remedy is to run where Ansible does not mask the recap
// (ansible-core 2.19, the pilot-cli image's pin), or to keep the vault values that can appear in a
// recap (a host name, a short word, a number) out of the vault of the run. Wrap it with %w and
// test it with errors.Is.
var ErrMaskedRecap = errors.New("the PLAY RECAP holds " + MaskPlaceholder +
	", so its host names and counts are not the real ones, and nothing is concluded from the lines of it that parse (" + MaskedDisplayCause +
	"); the run's exit status is all that is left: run where Ansible does not mask the recap (ansible-core 2.19, the pilot-cli image's pin), or keep vault values that can appear in a recap (a host name, a short word, a number) out of the run's vault")
