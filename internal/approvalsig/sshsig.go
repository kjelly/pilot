package approvalsig

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"

	"golang.org/x/crypto/ssh"
)

// This file is the OpenSSH signature format (PROTOCOL.sshsig), restricted to
// what approvals use: version 1, SHA-512 as the message hash, an empty
// reserved field, and three key types. It is implemented here, on top of
// golang.org/x/crypto/ssh for keys and signature primitives, and never runs
// ssh-keygen; the interoperability tests check it against ssh-keygen.

// MinRSABits is the smallest RSA key accepted.
const MinRSABits = 3072

const (
	sigMagic   = "SSHSIG"
	sigVersion = 1
	sigHash    = "sha512"
	pemType    = "SSH SIGNATURE"
)

// signatureFormat returns the one signature algorithm allowed for pub, or a
// refusal when its type is not on the list. Certificates, the FIDO security
// key types ("sk-"), other curves, DSA and short RSA keys all end here. A key
// held in a PIV or PKCS#11 token, a TPM or a Secure Enclave is a plain ECDSA
// P-256 or RSA key on the wire and is accepted as one.
func signatureFormat(pub ssh.PublicKey) (string, error) {
	// Read the key from its wire form: a key handed out by an agent is an
	// opaque blob with a type label, and the label is not what decides.
	pub, err := ssh.ParsePublicKey(pub.Marshal())
	if err != nil {
		return "", refuse(CodeKeyTypeUnsupported, "the key cannot be read as a supported key")
	}
	switch pub.Type() {
	case ssh.KeyAlgoED25519:
		return ssh.KeyAlgoED25519, nil
	case ssh.KeyAlgoECDSA256:
		return ssh.KeyAlgoECDSA256, nil
	case ssh.KeyAlgoRSA:
		ck, ok := pub.(ssh.CryptoPublicKey)
		if !ok {
			return "", refuse(CodeKeyTypeUnsupported, "the RSA key cannot be inspected")
		}
		rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
		if !ok {
			return "", refuse(CodeKeyTypeUnsupported, "the RSA key cannot be inspected")
		}
		if rk.N.BitLen() < MinRSABits {
			return "", refuse(CodeKeyTypeUnsupported, "RSA keys must be at least %d bits", MinRSABits)
		}
		return ssh.KeyAlgoRSASHA512, nil
	}
	return "", refuse(CodeKeyTypeUnsupported, "only Ed25519, ECDSA P-256 and RSA (at least %d bits) keys are accepted", MinRSABits)
}

func appendString(b []byte, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func readString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// signedData is what the key actually signs: the message hash wrapped with
// the namespace, so a signature for one namespace says nothing in another.
func signedData(namespace string, message []byte) []byte {
	h := sha512.Sum512(message)
	b := []byte(sigMagic)
	b = appendString(b, []byte(namespace))
	b = appendString(b, nil)
	b = appendString(b, []byte(sigHash))
	return appendString(b, h[:])
}

// signBlob signs message under namespace, which must be the namespace of a
// purpose on the table (purpose.go), and returns the binary signature
// blob (what ssh-keygen wraps in its "BEGIN SSH SIGNATURE" armor). The
// signer may hold the key itself or be an SSH agent's signer.
func signBlob(signer ssh.Signer, namespace string, message []byte) ([]byte, error) {
	if _, ok := purposeOf(namespace); !ok {
		return nil, refuse(CodeNamespaceMismatch, "not a pilot namespace")
	}
	pub := signer.PublicKey()
	format, err := signatureFormat(pub)
	if err != nil {
		return nil, err
	}
	data := signedData(namespace, message)
	var sig *ssh.Signature
	if format == ssh.KeyAlgoRSASHA512 {
		as, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, refuse(CodeKeyTypeUnsupported, "the RSA signer cannot be asked for an rsa-sha2-512 signature")
		}
		sig, err = as.SignWithAlgorithm(rand.Reader, data, format)
	} else {
		sig, err = signer.Sign(rand.Reader, data)
	}
	if err != nil {
		return nil, err
	}
	if sig.Format != format || len(sig.Rest) != 0 {
		return nil, refuse(CodeKeyTypeUnsupported, "the signer returned a signature in another algorithm than %s", format)
	}

	b := []byte(sigMagic)
	b = binary.BigEndian.AppendUint32(b, sigVersion)
	b = appendString(b, pub.Marshal())
	b = appendString(b, []byte(namespace))
	b = appendString(b, nil)
	b = appendString(b, []byte(sigHash))
	b = appendString(b, appendString(appendString(nil, []byte(sig.Format)), sig.Blob))

	// A signer outside this process (an agent, a hardware token) is not
	// trusted to have signed what it was asked to.
	if _, err := verifyBlob(b, namespace, message); err != nil {
		return nil, err
	}
	return b, nil
}

// verifyBlob checks a signature blob against message for namespace and
// returns the key that signed it. Whether that key is trusted is not decided
// here.
func verifyBlob(blob []byte, namespace string, message []byte) (ssh.PublicKey, error) {
	bad := func(what string) (ssh.PublicKey, error) {
		return nil, refuse(CodeMalformed, "signature: %s", what)
	}
	if _, ok := purposeOf(namespace); !ok {
		return nil, refuse(CodeNamespaceMismatch, "not a pilot namespace")
	}
	rest, ok := bytes.CutPrefix(blob, []byte(sigMagic))
	if !ok {
		return bad("not an SSH signature")
	}
	if len(rest) < 4 {
		return bad("truncated")
	}
	if v := binary.BigEndian.Uint32(rest); v != sigVersion {
		return nil, refuse(CodeFormatVersionUnsupported, "SSH signature version %d is not supported", v)
	}
	rest = rest[4:]
	var part [5][]byte // public key, namespace, reserved, hash algorithm, signature
	for i := range part {
		if part[i], rest, ok = readString(rest); !ok {
			return bad("truncated")
		}
	}
	if len(rest) != 0 {
		return bad("trailing data")
	}

	pub, err := ssh.ParsePublicKey(part[0])
	if err != nil {
		return nil, refuse(CodeKeyTypeUnsupported, "the signature's public key cannot be read as a supported key")
	}
	format, err := signatureFormat(pub)
	if err != nil {
		return nil, err
	}
	if string(part[1]) != namespace {
		return nil, refuse(CodeNamespaceMismatch, "the signature was not made for %s", namespace)
	}
	if len(part[2]) != 0 {
		return bad("the reserved field is not empty")
	}
	if string(part[3]) != sigHash {
		return nil, refuse(CodeKeyTypeUnsupported, "only %s is accepted as the message hash", sigHash)
	}

	sigFormat, r, ok := readString(part[4])
	if !ok {
		return bad("truncated")
	}
	sigBlob, r, ok := readString(r)
	if !ok || len(r) != 0 {
		return bad("the signature field is not one algorithm and one value")
	}
	if string(sigFormat) != format {
		return nil, refuse(CodeKeyTypeUnsupported, "a %s key must sign with %s", pub.Type(), format)
	}
	if err := pub.Verify(signedData(namespace, message), &ssh.Signature{Format: format, Blob: sigBlob}); err != nil {
		return nil, refuse(CodeSignatureInvalid, "the signature does not verify for this content and key")
	}
	return pub, nil
}

// armor wraps a signature blob the way ssh-keygen writes a signature file.
func armor(blob []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: blob})
}

// dearmor reads a signature file written by ssh-keygen (or by armor).
func dearmor(armored []byte) ([]byte, error) {
	block, rest := pem.Decode(armored)
	if block == nil || block.Type != pemType || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, refuse(CodeMalformed, "not one armored SSH signature")
	}
	return block.Bytes, nil
}
