package approvalsig

import (
	"encoding/base64"
	"strings"

	"golang.org/x/crypto/ssh"
)

// MaxTokenLen is the longest signed string accepted, in characters. A signed
// approval with an RSA-4096 key and a short scope is about 2,000 characters;
// the limit leaves room for long host lists and stays far below the size of
// a CI trigger input. The limit binds the producers as well as the verifier:
// SignApproval, SignRevocation and FromSSHSignature never return a longer
// string, they refuse with CodeTooLarge.
const MaxTokenLen = 16384

var b64 = base64.RawURLEncoding.Strict()

// encodeToken joins the three parts into the one-line output form. Every
// character is a letter, a digit, "-", "_" or ".". It checks its own output
// with the verifier's decodeToken (the way signBlob checks its signature with
// verifyBlob), so a string it returns is one the verifier does not refuse for
// its shape or size; a string that would be too long is refused with
// CodeTooLarge and "" is returned.
func encodeToken(namespace string, payload, sigBlob []byte) (string, error) {
	s := namespace + "." + b64.EncodeToString(payload) + "." + b64.EncodeToString(sigBlob)
	if _, _, err := decodeToken(s, namespace); err != nil {
		if CodeOf(err) == CodeTooLarge {
			return "", refuse(CodeTooLarge, "the signed string would be %d characters, longer than %d", len(s), MaxTokenLen)
		}
		return "", err
	}
	return s, nil
}

func decodePart(what, s string) ([]byte, error) {
	if s == "" {
		return nil, refuse(CodeMalformed, "%s is empty", what)
	}
	// encoding/base64 skips CR and LF inside its input; this format does not.
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return nil, refuse(CodeMalformed, "%s has a character outside unpadded base64url", what)
		}
	}
	b, err := b64.DecodeString(s)
	if err != nil {
		return nil, refuse(CodeMalformed, "%s is not unpadded base64url", what)
	}
	return b, nil
}

// decodeToken splits a signed string. White space and a byte order mark
// around it are ignored (they come from copying and pasting); inside it
// nothing is tolerated.
func decodeToken(s, want string) (payload, sigBlob []byte, err error) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "\ufeff"))
	if len(s) > MaxTokenLen {
		return nil, nil, refuse(CodeTooLarge, "the signed string is longer than %d characters", MaxTokenLen)
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, nil, refuse(CodeMalformed, "the signed string is not namespace.payload.signature")
	}
	if err := checkNamespace("the signed string", parts[0], want); err != nil {
		return nil, nil, err
	}
	if payload, err = decodePart("the payload", parts[1]); err != nil {
		return nil, nil, err
	}
	if sigBlob, err = decodePart("the signature", parts[2]); err != nil {
		return nil, nil, err
	}
	return payload, sigBlob, nil
}

// SignApproval signs a and returns the one-line signed string. signer holds
// the approver's key, or stands for it in an SSH agent
// (golang.org/x/crypto/ssh/agent); this package never sees a private key
// file. An approval the format does not allow (no expiry, an empty scope
// list, ...) is refused and nothing is signed.
func SignApproval(signer ssh.Signer, a Approval) (string, error) {
	payload, err := a.MarshalCanonical()
	if err != nil {
		return "", err
	}
	return signPayload(signer, NamespaceApproval, payload)
}

// SignRevocation signs r and returns the one-line signed string.
func SignRevocation(signer ssh.Signer, r Revocation) (string, error) {
	payload, err := r.MarshalCanonical()
	if err != nil {
		return "", err
	}
	return signPayload(signer, NamespaceRevocation, payload)
}

// VerifiedApproval is an approval whose signature has been checked.
type VerifiedApproval struct {
	Approval
	// ID is the approval id computed from the signed content.
	ID string
	// PublicKey is the key that signed. It is not yet known to be an
	// approver's key: ask a Roster.
	PublicKey ssh.PublicKey
	// Payload is the signed content, byte for byte.
	Payload []byte
}

// VerifyApproval checks a signed approval string: its shape, the key type,
// the namespace, the signature, and that the signed content is a valid
// approval in canonical form. It does not check the time (CheckTime), the
// signer (Roster.Lookup) or any policy.
func VerifyApproval(token string) (*VerifiedApproval, error) {
	payload, pub, content, err := verifyToken(token, NamespaceApproval)
	if err != nil {
		return nil, err
	}
	return &VerifiedApproval{Approval: content.(Approval), ID: idOf(payload), PublicKey: pub, Payload: payload}, nil
}

// RequireNoAttachments refuses an approval that carries attachment digests.
// How the ciphertexts travel with an approval is not defined yet, so every
// program that accepts approvals calls this after VerifyApproval: an
// approval whose attachments were silently dropped would be carried out
// without the secrets its approver bound to it.
func (v *VerifiedApproval) RequireNoAttachments() error {
	if len(v.Attachments) != 0 {
		return refuse(CodeAttachmentsUnsupported, "the approval carries %d attachment digest(s), and this program cannot take delivery of attachments", len(v.Attachments))
	}
	return nil
}

// VerifiedRevocation is a revocation whose signature has been checked.
type VerifiedRevocation struct {
	Revocation
	// PublicKey is the key that signed; see VerifiedApproval.PublicKey.
	PublicKey ssh.PublicKey
	// Payload is the signed content, byte for byte.
	Payload []byte
}

// VerifyRevocation checks a signed revocation string the way VerifyApproval
// checks an approval.
func VerifyRevocation(token string) (*VerifiedRevocation, error) {
	payload, pub, content, err := verifyToken(token, NamespaceRevocation)
	if err != nil {
		return nil, err
	}
	return &VerifiedRevocation{Revocation: content.(Revocation), PublicKey: pub, Payload: payload}, nil
}

// Revokes reports whether the revocation is for this approval: the full
// approval id and the environment must both be the approval's. A revocation
// signed for one approval therefore cannot be sent against another.
func (r Revocation) Revokes(a *VerifiedApproval) error {
	if r.ApprovalID != a.ID {
		return refuse(CodeRevocationMismatch, "the revocation names another approval id")
	}
	if r.Environment != a.Environment {
		return refuse(CodeRevocationMismatch, "the revocation names another environment")
	}
	return nil
}

// Namespace returns which kind of signed string token claims to be (the
// namespace of one of the purposes this package signs: NamespaceApproval or
// NamespaceRevocation), without verifying anything.
func Namespace(token string) (string, error) {
	var first *Error
	for _, p := range purposes {
		ns := p.namespace()
		_, _, err := decodeToken(token, ns)
		if err == nil {
			return ns, nil
		}
		if e, _ := err.(*Error); e != nil && e.Code != CodeNamespaceMismatch && first == nil {
			first = e
		}
	}
	if first == nil {
		first = refuse(CodeMalformed, "the signed string does not start with a pilot namespace")
	}
	return "", first
}

// SSHSignature splits a signed string into the two files ssh-keygen works
// with: the signed message and the armored signature. With them,
//
//	ssh-keygen -Y verify -f <allowed signers> -I <identity> -n <namespace> -s <signature file> < <message file>
//
// checks the same signature without this package. Nothing is verified here.
func SSHSignature(token string) (namespace string, message, armored []byte, err error) {
	if namespace, err = Namespace(token); err != nil {
		return "", nil, nil, err
	}
	message, blob, err := decodeToken(token, namespace)
	if err != nil {
		return "", nil, nil, err
	}
	return namespace, message, armor(blob), nil
}

// FromSSHSignature builds the one-line signed string from a message and an
// armored signature made by "ssh-keygen -Y sign -n <namespace>" over it. The
// result is not verified; pass it to the verify function of its purpose
// (VerifyApproval, VerifyRevocation). It returns a string the verifier does not
// refuse for its shape or size: more than MaxTokenLen characters is refused
// with CodeTooLarge, an empty message or signature with CodeMalformed.
func FromSSHSignature(namespace string, message, armored []byte) (string, error) {
	if _, ok := purposeOf(namespace); !ok {
		return "", refuse(CodeNamespaceMismatch, "not a pilot namespace")
	}
	blob, err := dearmor(armored)
	if err != nil {
		return "", err
	}
	return encodeToken(namespace, message, blob)
}
