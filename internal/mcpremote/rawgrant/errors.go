package rawgrant

import (
	"errors"
	"fmt"
)

// Reason codes. They are the stable part of every refusal: the wire error
// line, the tool error and the audit trail all carry one, and runbooks and
// scripts match on them.
const (
	ReasonNotConfigured       = "raw_not_configured"
	ReasonGrantNotFound       = "grant_not_found"
	ReasonGrantInvalid        = "grant_invalid"
	ReasonSignatureInvalid    = "signature_invalid"
	ReasonPrincipalNotListed  = "principal_not_listed"
	ReasonNotYetValid         = "grant_not_yet_valid"
	ReasonExpired             = "grant_expired"
	ReasonWindowTooLong       = "grant_window_too_long"
	ReasonEnvMismatch         = "env_mismatch"
	ReasonDigestMismatch      = "content_digest_mismatch"
	ReasonHostNotInInventory  = "host_not_in_inventory"
	ReasonAlreadyUsed         = "grant_already_used"
	ReasonClaimMismatch       = "claim_mismatch"
	ReasonHostNotGranted      = "host_not_granted"
	ReasonConnectionNotSSH    = "connection_not_ssh"
	ReasonVerifierUnavailable = "verifier_unavailable"
	// ReasonClaimFailed is a claim that could not be made for a reason other
	// than the grant being used: the claims directory is not writable.
	ReasonClaimFailed = "claim_failed"
	// ReasonCommandRefused is a command that cannot be carried as a literal
	// module argument (diagnose.LiteralCommandArgs): empty, longer than
	// diagnose.MaxLiteralCommandBytes, holding a NUL, or not valid UTF-8. It is
	// a call refusal: the grant and the host were fine, the command was not run.
	// Text that Ansible would evaluate is not a reason: it is passed as data.
	// Through the MCP tool an empty command never gets here: the tool answers
	// invalid_param first, so the gate's "empty" detail is seen only by a caller
	// that reaches BeginCall directly.
	ReasonCommandRefused = "command_refused"
	// ReasonAnsibleUnsupported is a session that cannot start because the
	// deploy node's ansible-core is not one of ansible.SupportedSeries, or its
	// version could not be read: that Ansible leaves the literal argument
	// alone was verified for the supported series only.
	ReasonAnsibleUnsupported = "ansible_unsupported"
)

// Reasons lists every reason code, for documentation and tests.
var Reasons = []string{
	ReasonNotConfigured, ReasonGrantNotFound, ReasonGrantInvalid, ReasonSignatureInvalid,
	ReasonPrincipalNotListed, ReasonNotYetValid, ReasonExpired, ReasonWindowTooLong,
	ReasonEnvMismatch, ReasonDigestMismatch, ReasonHostNotInInventory, ReasonAlreadyUsed,
	ReasonClaimMismatch, ReasonHostNotGranted, ReasonConnectionNotSSH, ReasonVerifierUnavailable,
	ReasonClaimFailed, ReasonCommandRefused, ReasonAnsibleUnsupported,
}

// DenyError is a refusal: the grant, the host or the time is not what the
// session or the call needs. Reason is one of the Reason constants; Detail
// says what was found, never the content of a file.
type DenyError struct {
	Reason string
	Detail string
	// AuditErr is set when the refusal could not be recorded in the audit
	// trail. The refusal stands either way.
	AuditErr error
}

// Error returns the reason code and, when there is one, what was found.
func (e *DenyError) Error() string {
	if e.Detail == "" {
		return e.Reason
	}
	return e.Reason + ": " + e.Detail
}

func deny(reason, format string, args ...any) *DenyError {
	return &DenyError{Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// ReasonOf returns err's reason code, or "" when err is not a DenyError.
func ReasonOf(err error) string {
	var d *DenyError
	if errors.As(err, &d) {
		return d.Reason
	}
	return ""
}

// AuditError is a failure to record an audit event. A call whose call_start
// failed must not run; a failed call_end means the trail of a call that ran
// is incomplete and the caller must say so.
type AuditError struct {
	Event string
	Err   error
}

// Error names the event that could not be recorded.
func (e *AuditError) Error() string {
	return fmt.Sprintf("audit: cannot record %s: %v", e.Event, e.Err)
}

// Unwrap returns the write error.
func (e *AuditError) Unwrap() error { return e.Err }
