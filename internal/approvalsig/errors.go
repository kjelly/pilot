package approvalsig

import (
	"errors"
	"fmt"
)

// Code is a stable refusal code. Callers report and branch on the code; the
// detail text may change between releases.
type Code string

// Refusal codes. They are part of the format contract
// (docs/approval-signature-format.md lists them).
const (
	// CodeMalformed: the string, the signature blob or the signed content is
	// not shaped as the format requires (wrong characters, a missing or
	// misplaced field, trailing data, a non-canonical encoding).
	CodeMalformed Code = "malformed"
	// CodeTooLarge: the string is longer than MaxTokenLen. Verifying refuses
	// such a string; signing refuses to produce one (the host list, or the
	// signature of a large key, does not fit).
	CodeTooLarge Code = "too_large"
	// CodeFormatVersionUnsupported: the string or the signed content states
	// a format version this package does not implement.
	CodeFormatVersionUnsupported Code = "format_version_unsupported"
	// CodeNamespaceMismatch: the signature was made for another purpose (a
	// revocation offered as an approval or the reverse, or an SSH signature
	// made by other software).
	CodeNamespaceMismatch Code = "namespace_mismatch"
	// CodeKeyTypeUnsupported: the key is not Ed25519, ECDSA P-256 or RSA of
	// at least MinRSABits, or the signature does not use the one algorithm
	// allowed for its key type.
	CodeKeyTypeUnsupported Code = "key_type_unsupported"
	// CodeSignatureInvalid: the signature does not verify for the content
	// under the key it names.
	CodeSignatureInvalid Code = "signature_invalid"
	// CodeFieldInvalid: a field is present but its value is not allowed (no
	// expiry, an empty list, a wildcard written as anything but the marker,
	// a rule between fields broken).
	CodeFieldInvalid Code = "field_invalid"
	// CodeApprovalNotYetValid: the approval carries a not-before time that
	// has not been reached.
	CodeApprovalNotYetValid Code = "approval_not_yet_valid"
	// CodeApprovalExpired: the approval's expiry time has been reached.
	CodeApprovalExpired Code = "approval_expired"
	// CodeRevocationMismatch: the revocation names another approval id or
	// another environment than the approval it is applied to.
	CodeRevocationMismatch Code = "revocation_mismatch"
	// CodeAttachmentsUnsupported: the approval carries attachment digests
	// and the program asked for one without
	// (VerifiedApproval.RequireNoAttachments).
	CodeAttachmentsUnsupported Code = "attachments_unsupported"
	// CodeRosterInvalid: an allowed-signers file cannot be used as written.
	CodeRosterInvalid Code = "roster_invalid"
	// CodeSignerUnknown: the key is not listed for the environment.
	CodeSignerUnknown Code = "signer_unknown"
	// CodeSignerNamespaceNotAllowed: the key is listed, but not for this
	// kind of signature.
	CodeSignerNamespaceNotAllowed Code = "signer_namespace_not_allowed"
	// CodeSignerNotYetValid: the key is listed, but its valid-after time has
	// not been reached.
	CodeSignerNotYetValid Code = "signer_not_yet_valid"
	// CodeSignerExpired: the key is listed, but its valid-before time has
	// passed.
	CodeSignerExpired Code = "signer_expired"
)

// Error is every refusal this package returns. Detail names fields and
// reasons; it never echoes a value taken from the input.
type Error struct {
	Code   Code
	Detail string
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Detail }

func refuse(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// CodeOf returns the refusal code carried by err, or "" when err is nil or
// is not a refusal of this package.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
