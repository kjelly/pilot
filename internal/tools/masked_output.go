package tools

import (
	"strings"

	"github.com/kjelly/pilot/internal/ansible"
)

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

// adHocOutputMasked reports whether what a one-line ad-hoc run printed for the row holds the
// placeholder, in the part a matcher reads (the remote stdout after the runner prefix and the
// one-line wrapper, or the whole text when it is not a recognised result line) or anywhere after the
// result line's "| rc=N": the "(stdout)" and "(stderr)" labels are printed text, and a vault value
// that is "stdout" prints the label as the placeholder, which leaves unwrapAdhocOneline no stdout
// segment to cut out and a row that read as an empty output (issue #455). A placeholder in the
// wrapper's own words before the rc (a host column, the status word) or in a deprecation warning is
// not in what the row printed, and is not a refusal.
func adHocOutputMasked(detail string) bool {
	if ansible.Masked(stripRunnerPrefix(detail)) {
		return true
	}
	lines := strings.Split(detail, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		// The same last result line unwrapAdhocOneline reads.
		if loc := adhocResultLineRe.FindStringIndex(line); loc != nil {
			return ansible.Masked(line[loc[1]:])
		}
	}
	return false
}
