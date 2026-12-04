package ansible

import (
	"errors"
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
// value is "2"). Nothing that is displayed has an option to turn it off.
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

// RecapMasked reports whether the PLAY RECAP of output holds MaskPlaceholder, from the first
// "PLAY RECAP" banner to the end. A recap that holds it cannot be counted: a host line whose
// changed= or ok= is masked does not parse and is skipped (the other hosts' lines still do, so a
// reader that sums the lines it can read sees 0 where the run changed something), a host name that
// holds a vault value is masked in the line and names no host, and a count that begins with a
// masked digit string reads as a different number. Every reader of the counts of a recap asks
// this first and refuses a recap that is masked, with MaskedDisplayCause.
func RecapMasked(output string) bool {
	idx := strings.Index(output, "PLAY RECAP")
	return idx >= 0 && Masked(output[idx:])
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
