package ansible

import (
	"bytes"
	"strings"
)

// MaskPlaceholder is the text ansible-core 2.22 and later print in place of a secret in
// everything Ansible displays, `ansible-inventory --list` and `--host` included (the fixed
// default of mask_string in ansible/module_utils/_internal/_secrets.py). Every vault-decrypted
// value, and every string or number of a vault-encrypted vars file, is masked, and the mask is a
// substring replacement over the printed document: a value can come out partly masked
// ("x-<placeholder>-y"), a host name or a variable name that holds a vault value is masked in the
// keys and in the group host lists, and a masked number is printed unquoted, which makes the JSON
// invalid. There is no option to turn it off.
//
// It is the one place the literal is spelled (TestMaskPlaceholderIsSpelledOnce): a reader of
// Ansible's printed output that must not take the placeholder for a value asks Masked, and a
// message that names it uses this constant. Output is only ever masked by Ansible 2.22 and later;
// the pilot-cli image pins 2.19, which prints the real values.
const MaskPlaceholder = "$REDACTED$"

// MaskedCause is the sentence every refusal of a masked read says about why the value is not in
// what pilot read. It names no value: a masked listing holds none, and a partly masked one holds
// real fragments of the secret, so nothing that holds the text may be echoed.
const MaskedCause = "ansible-core 2.22 and later print " + MaskPlaceholder +
	" in place of every vault-decrypted value (and of every string or number of a vault-encrypted vars file) in what ansible-inventory lists, so the real value is not in the output pilot reads"

// Masked reports whether s holds MaskPlaceholder: whether Ansible masked all of it or a part.
func Masked(s string) bool { return strings.Contains(s, MaskPlaceholder) }

// MaskedBytes is Masked for output that is not parsed yet, such as a listing before its JSON is
// decoded (a masked number makes that decoding fail, and the failure must name the cause).
func MaskedBytes(b []byte) bool { return bytes.Contains(b, []byte(MaskPlaceholder)) }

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
