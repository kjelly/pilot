package providers

import (
	"errors"
	"fmt"

	"github.com/kjelly/pilot/internal/ansible"
)

// ErrMaskedOutput is what a reader of a decommission playbook's displayed output returns when the
// thing it looks for (a marker, an agent list entry, a HOST_INSPECT block) is not in the output
// and the output holds ansible.MaskPlaceholder. ansible-core 2.22 replaces every substring of what
// it displays that equals a vault value, so a marker such as IPA_CLIENT_ENROLLED=true is printed
// as IPA_CLIENT_ENROLLED=<placeholder> when a vault value is "true", and "no marker" read as "not
// enrolled" is a converged step that was never run (issue #455). It is only an error when the
// output is masked: an absent marker in output that holds no placeholder keeps its meaning (the
// host is unreachable, the component is already gone), and decommission must still work then.
// Wrap it with %w and test it with errors.Is.
var ErrMaskedOutput = errors.New("the output holds " + ansible.MaskPlaceholder +
	" where pilot looks for what the playbook printed, so its absence is not an answer")

// maskedOutputError says what pilot could not read, why (ansible.MaskedDisplayCause) and what to
// do (ansible.MaskedRemedy). It names no value of the output: a partly masked output holds real
// fragments of a secret.
func maskedOutputError(what string) error {
	return fmt.Errorf("%s: %w (%s); %s", what, ErrMaskedOutput, ansible.MaskedDisplayCause, ansible.MaskedRemedy)
}
