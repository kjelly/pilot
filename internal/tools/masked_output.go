package tools

import "github.com/kjelly/pilot/internal/ansible"

// maskedProbeCause is what a row says when the output it is judged by holds
// ansible.MaskPlaceholder (issue #455). ansible-core 2.22 and later print the placeholder in place
// of every vault-decrypted value (and of every string or number of a vault-encrypted vars file) in
// what Ansible displays, a row's stdout included: a `cmd; echo $?` row whose echoed 2 equals such a
// value prints the placeholder, no integer is found in it, and the matcher used to fall back to the
// process rc, which is 0 for that idiom, so `Expected: 0` passed for a command that failed. Nothing
// is compared with a masked output; the row is a failure that says why and what to do.
const maskedProbeCause = "the output the row is judged by holds " + ansible.MaskPlaceholder +
	", which ansible-core 2.22 and later print in place of a vault-decrypted value (and of every string or number of a vault-encrypted vars file) in what Ansible displays, so what the row printed (a number, a word) is not what the host printed and no Expected is compared with it: " +
	"keep the values a row prints out of the run's vault, or run where Ansible does not mask what it displays (ansible-core 2.19, the pilot-cli image's pin)"

// adHocOutputMasked reports whether the part of an ad-hoc run's detail that a matcher reads (the
// remote stdout after the runner prefix and the one-line wrapper, or the whole text when it is not
// a recognised result line) holds the placeholder. A placeholder in the wrapper's own words (a host
// column, a deprecation warning) is not in what the row printed, and is not a refusal.
func adHocOutputMasked(detail string) bool {
	return ansible.Masked(stripRunnerPrefix(detail))
}
