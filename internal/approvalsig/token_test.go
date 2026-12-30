package approvalsig

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var tokenRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func TestSignAndVerifyEveryKeyType(t *testing.T) {
	for _, kn := range supported {
		for _, via := range []string{"key", "agent"} {
			for name, a := range samples() {
				t.Run(kn+"/"+via+"/"+name, func(t *testing.T) {
					k := key(kn)
					signer := k.signer
					if via == "agent" {
						signer = agentSigner(t, k)
					}
					token, err := SignApproval(signer, a)
					if err != nil {
						t.Fatalf("SignApproval: %v", err)
					}
					if !tokenRe.MatchString(token) || len(token) > MaxTokenLen {
						t.Fatalf("token is not one short line of form-safe characters (%d chars)", len(token))
					}
					v, err := VerifyApproval(token)
					if err != nil {
						t.Fatalf("VerifyApproval: %v", err)
					}
					if !bytes.Equal(v.PublicKey.Marshal(), k.signer.PublicKey().Marshal()) {
						t.Fatalf("verified key is not the signer's key")
					}
					want := mustCanonical(t, a)
					if !bytes.Equal(v.Payload, want) {
						t.Fatalf("verified payload differs from the signed content")
					}
					back, _ := ParseApproval(want)
					if !reflect.DeepEqual(v.Approval, back) {
						t.Fatalf("verified approval = %+v, want %+v", v.Approval, back)
					}
					if id, _ := a.ID(); v.ID != id {
						t.Fatalf("verified id %s, signer-side id %s", v.ID, id)
					}
				})
			}
		}
	}
}

func TestSignAndVerifyRevocation(t *testing.T) {
	approval, err := SignApproval(key("ed25519").signer, periodScope())
	if err != nil {
		t.Fatal(err)
	}
	va, err := VerifyApproval(approval)
	if err != nil {
		t.Fatal(err)
	}
	for _, kn := range supported {
		t.Run(kn, func(t *testing.T) {
			r := Revocation{ApprovalID: va.ID, Environment: "prod", Time: t0}
			token, err := SignRevocation(agentSigner(t, key(kn)), r)
			if err != nil {
				t.Fatalf("SignRevocation: %v", err)
			}
			vr, err := VerifyRevocation(token)
			if err != nil {
				t.Fatalf("VerifyRevocation: %v", err)
			}
			if !reflect.DeepEqual(vr.Revocation, r) {
				t.Fatalf("revocation = %+v, want %+v", vr.Revocation, r)
			}
			if err := vr.Revokes(va); err != nil {
				t.Fatalf("Revokes: %v", err)
			}
		})
	}
}

func TestRevocationForAnotherApprovalDoesNotMatch(t *testing.T) {
	sign := func(a Approval) *VerifiedApproval {
		token, err := SignApproval(key("ed25519").signer, a)
		if err != nil {
			t.Fatal(err)
		}
		v, err := VerifyApproval(token)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	target := sign(periodScope())
	other := periodScope()
	other.Nonce = "ffffffffffffffffffffffffffffffff" // differs in the nonce only
	sibling := sign(other)

	r := Revocation{ApprovalID: target.ID, Environment: "prod", Time: t0}
	wantCode(t, r.Revokes(target), "")
	wantCode(t, r.Revokes(sibling), CodeRevocationMismatch)

	wrongEnv := r
	wrongEnv.Environment = "staging"
	wantCode(t, wrongEnv.Revokes(target), CodeRevocationMismatch)

	// The id is compared whole: one that differs in its last character only
	// is another approval.
	last := "0"
	if strings.HasSuffix(target.ID, "0") {
		last = "1"
	}
	near := r
	near.ApprovalID = target.ID[:len(target.ID)-1] + last
	if _, err := near.MarshalCanonical(); err != nil {
		t.Fatalf("control: the near id is not a well-formed id: %v", err)
	}
	wantCode(t, near.Revokes(target), CodeRevocationMismatch)
}

// Changing any field of the signed content, in any sample and for any key
// type, breaks the signature.
func TestTamperingWithAnyFieldIsRefused(t *testing.T) {
	for _, kn := range supported {
		for name, a := range samples() {
			token, err := SignApproval(key(kn).signer, a)
			if err != nil {
				t.Fatal(err)
			}
			payload, blob, err := decodeToken(token, NamespaceApproval)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyApproval(encodeToken(NamespaceApproval, payload, blob)); err != nil {
				t.Fatalf("control: re-encoded token does not verify: %v", err)
			}
			for _, line := range strings.Split(strings.TrimSuffix(string(payload), "\n"), "\n")[1:] {
				field, value, _ := strings.Cut(line, "=")
				for _, forged := range forgeries(field, value) {
					t.Run(kn+"/"+name+"/"+field+"="+forged, func(t *testing.T) {
						p := replaceLine(t, payload, field, forged)
						// The forged content is itself well formed: only the
						// signature stands between it and acceptance.
						if _, err := ParseApproval(p); err != nil {
							t.Fatalf("forgery is not valid content, the test proves nothing: %v", err)
						}
						_, err := VerifyApproval(encodeToken(NamespaceApproval, p, blob))
						wantCode(t, err, CodeSignatureInvalid)
					})
				}
			}
		}
	}
}

// forgeries returns valid replacement values for a field, different from
// the signed one.
func forgeries(field, value string) []string {
	pick := func(options ...string) []string {
		var out []string
		for _, o := range options {
			if o != value {
				out = append(out, o)
			}
		}
		return out
	}
	switch field {
	case "environment":
		return pick("prod", "staging", "sandbox")
	case "plan-id":
		return pick("plan-20261229-9999")
	case "plan-digest":
		return pick(strings.Replace(testDigest, "3f6a", "0000", 1))
	case "operations":
		return pick("*", "apply")
	case "components":
		return pick("*", "freeipa-server")
	case "hosts":
		return pick("*", "db-1.example.test")
	case "not-before":
		return pick("-", "2026-12-29T00:00:00Z")
	case "expires":
		return pick("2027-12-29T09:00:00Z")
	case "max-uses":
		if value == "-" {
			return nil // a one-time approval cannot carry a count
		}
		return pick("-", "1000000")
	case "attachments":
		// Dropped, replaced by another ciphertext's digest, and added to.
		return pick("-", "ssh-deploy-key:sha256:"+digestB, "ssh-deploy-key:sha256:"+digestA+",z-extra:sha256:"+digestB)
	case "nonce":
		return pick("ffffffffffffffffffffffffffffffff")
	}
	return nil // type and binding are covered by TestTypeAndBindingCannotBeSwapped
}

func TestTypeAndBindingCannotBeSwapped(t *testing.T) {
	// period+plan and one-time+plan differ in the type line only.
	a := periodPlan()
	a.MaxUses = 0
	token, err := SignApproval(key("ed25519").signer, a)
	if err != nil {
		t.Fatal(err)
	}
	payload, blob, _ := decodeToken(token, NamespaceApproval)
	p := replaceLine(t, payload, "type", "one-time")
	if _, err := ParseApproval(p); err != nil {
		t.Fatalf("forgery is not valid content: %v", err)
	}
	_, err = VerifyApproval(encodeToken(NamespaceApproval, p, blob))
	wantCode(t, err, CodeSignatureInvalid)
}

func TestSignatureFromAnotherKeyIsRefused(t *testing.T) {
	a := oneTime()
	payload := mustCanonical(t, a)
	for _, kn := range supported {
		t.Run(kn, func(t *testing.T) {
			token, err := SignApproval(key(kn).signer, a)
			if err != nil {
				t.Fatal(err)
			}
			_, blob, _ := decodeToken(token, NamespaceApproval)

			// The same signature, presented under another key.
			rest := blob[len(sigMagic)+4:]
			_, afterKey, _ := readString(rest)
			swapped := []byte(sigMagic)
			swapped = binary.BigEndian.AppendUint32(swapped, sigVersion)
			swapped = appendString(swapped, key("ed25519-other").signer.PublicKey().Marshal())
			swapped = append(swapped, afterKey...)
			_, err = VerifyApproval(encodeToken(NamespaceApproval, payload, swapped))
			if kn == "ed25519" {
				wantCode(t, err, CodeSignatureInvalid)
			} else {
				// the signature algorithm no longer belongs to the key type
				wantCode(t, err, CodeKeyTypeUnsupported)
			}
		})
	}
	// A genuine signature by another key verifies, and names that other key:
	// the caller's roster lookup is what refuses it.
	token, _ := SignApproval(key("ed25519-other").signer, a)
	v, err := VerifyApproval(token)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(v.PublicKey.Marshal(), key("ed25519").signer.PublicKey().Marshal()) {
		t.Fatalf("a signature by one key was attributed to another")
	}
}

func TestNamespacesCannotStandInForEachOther(t *testing.T) {
	signer := key("ed25519").signer
	approval, _ := SignApproval(signer, periodScope())
	id, _ := periodScope().ID()
	revocation, _ := SignRevocation(signer, Revocation{ApprovalID: id, Environment: "prod", Time: t0})

	t.Run("approval string offered as a revocation", func(t *testing.T) {
		_, err := VerifyRevocation(approval)
		wantCode(t, err, CodeNamespaceMismatch)
	})
	t.Run("revocation string offered as an approval", func(t *testing.T) {
		_, err := VerifyApproval(revocation)
		wantCode(t, err, CodeNamespaceMismatch)
	})
	t.Run("approval relabelled as a revocation", func(t *testing.T) {
		_, err := VerifyRevocation(strings.Replace(approval, NamespaceApproval, NamespaceRevocation, 1))
		wantCode(t, err, CodeNamespaceMismatch)
	})
	t.Run("revocation relabelled as an approval", func(t *testing.T) {
		_, err := VerifyApproval(strings.Replace(revocation, NamespaceRevocation, NamespaceApproval, 1))
		wantCode(t, err, CodeNamespaceMismatch)
	})
	t.Run("namespace rewritten inside the signature", func(t *testing.T) {
		payload, blob, _ := decodeToken(approval, NamespaceApproval)
		forged := bytes.Replace(blob, appendString(nil, []byte(NamespaceApproval)), appendString(nil, []byte(NamespaceRevocation)), 1)
		_, err := VerifyRevocation(encodeToken(NamespaceRevocation, payload, forged))
		wantCode(t, err, CodeSignatureInvalid)
	})
	t.Run("revocation content signed under the approval namespace", func(t *testing.T) {
		rp, _ := Revocation{ApprovalID: id, Environment: "prod", Time: t0}.MarshalCanonical()
		_, err := VerifyApproval(signRaw(t, signer, NamespaceApproval, rp))
		wantCode(t, err, CodeNamespaceMismatch)
	})
	t.Run("approval content signed under the revocation namespace", func(t *testing.T) {
		_, err := VerifyRevocation(signRaw(t, signer, NamespaceRevocation, mustCanonical(t, periodScope())))
		wantCode(t, err, CodeNamespaceMismatch)
	})
	for _, ns := range []string{"file", "git", "email", "pilot-approval-v2", "pilot-approval"} {
		t.Run("signature made for namespace "+ns, func(t *testing.T) {
			payload := mustCanonical(t, periodScope())
			blob := rawBlob(t, signer, "", ns, sigHash, payload)
			_, err := VerifyApproval(encodeToken(NamespaceApproval, payload, blob))
			wantCode(t, err, CodeNamespaceMismatch)
		})
	}
}

// Content that is genuinely signed but not a valid approval is refused on
// its content: a correct signature never makes invalid content acceptable.
func TestGenuinelySignedInvalidContentIsRefused(t *testing.T) {
	signer := key("ed25519").signer
	scope := mustCanonical(t, periodScope())
	for _, c := range []struct {
		name    string
		payload []byte
		code    Code
	}{
		{"no expiry line", dropLine(t, scope, "expires"), CodeMalformed},
		{"expiry set to none", replaceLine(t, scope, "expires", "-"), CodeFieldInvalid},
		{"wildcard written as an empty list", replaceLine(t, scope, "components", ""), CodeFieldInvalid},
		{"scope field left out", dropLine(t, scope, "components"), CodeMalformed},
		{"format version 2 content", bytes.Replace(scope, []byte("pilot-approval-v1\n"), []byte("pilot-approval-v2\n"), 1), CodeFormatVersionUnsupported},
		{"not canonical", replaceLine(t, scope, "components", "ntp,host-monitoring"), CodeMalformed},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := VerifyApproval(signRaw(t, signer, NamespaceApproval, c.payload))
			wantCode(t, err, c.code)
		})
	}
	// Positive control: the same path accepts valid content.
	if _, err := VerifyApproval(signRaw(t, signer, NamespaceApproval, scope)); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestSignRefusesInvalidContentBeforeSigning(t *testing.T) {
	a := periodScope()
	a.Expires = a.NotBefore // not after not-before
	_, err := SignApproval(refusingSigner{t}, a)
	wantCode(t, err, CodeFieldInvalid)

	b := periodScope()
	b.Components = Set{} // "all" left unset instead of written as the marker
	_, err = SignApproval(refusingSigner{t}, b)
	wantCode(t, err, CodeFieldInvalid)

	c := oneTime()
	c.Expires = time.Time{} // no expiry
	_, err = SignApproval(refusingSigner{t}, c)
	wantCode(t, err, CodeFieldInvalid)

	_, err = SignRevocation(refusingSigner{t}, Revocation{ApprovalID: "apr-00", Environment: "prod", Time: t0})
	wantCode(t, err, CodeFieldInvalid)
}

// refusingSigner fails the test if it is ever asked to sign.
type refusingSigner struct{ t *testing.T }

func (r refusingSigner) PublicKey() ssh.PublicKey { return key("ed25519").signer.PublicKey() }
func (r refusingSigner) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	r.t.Fatalf("the signer was asked to sign invalid content")
	return nil, nil
}

func TestFormatVersionInTheStringIsChecked(t *testing.T) {
	token, _ := SignApproval(key("ed25519").signer, oneTime())
	for _, v := range []string{"pilot-approval-v2", "pilot-approval-v0", "pilot-approval-v11"} {
		_, err := VerifyApproval(strings.Replace(token, NamespaceApproval, v, 1))
		wantCode(t, err, CodeFormatVersionUnsupported)
	}
	_, err := VerifyApproval(strings.Replace(token, NamespaceApproval, "pilot-approval", 1))
	wantCode(t, err, CodeMalformed)

	// An SSH signature blob of another version.
	payload, blob, _ := decodeToken(token, NamespaceApproval)
	v2 := append([]byte(nil), blob...)
	binary.BigEndian.PutUint32(v2[len(sigMagic):], 2)
	_, err = VerifyApproval(encodeToken(NamespaceApproval, payload, v2))
	wantCode(t, err, CodeFormatVersionUnsupported)
}

func TestUnsupportedKeysAndAlgorithmsAreRefused(t *testing.T) {
	payload := mustCanonical(t, oneTime())
	verify := func(blob []byte) error {
		_, err := VerifyApproval(encodeToken(NamespaceApproval, payload, blob))
		return err
	}

	for _, kn := range []string{"rsa-2048", "ecdsa-p384", "ecdsa-p521"} {
		t.Run(kn+" cannot sign", func(t *testing.T) {
			_, err := SignApproval(key(kn).signer, oneTime())
			wantCode(t, err, CodeKeyTypeUnsupported)
		})
		t.Run(kn+" signature is refused", func(t *testing.T) {
			algo := ""
			if kn == "rsa-2048" {
				algo = ssh.KeyAlgoRSASHA512
			}
			blob := rawBlob(t, key(kn).signer, algo, NamespaceApproval, sigHash, payload)
			// Control: the signature itself is good; only the key type is not.
			if err := verifyRaw(key(kn).signer.PublicKey(), blob, payload); err != nil {
				t.Fatalf("control: the crafted signature does not verify on its own: %v", err)
			}
			wantCode(t, verify(blob), CodeKeyTypeUnsupported)
		})
	}

	t.Run("RSA signing with SHA-256", func(t *testing.T) {
		wantCode(t, verify(rawBlob(t, key("rsa-3072").signer, ssh.KeyAlgoRSASHA256, NamespaceApproval, sigHash, payload)), CodeKeyTypeUnsupported)
	})
	t.Run("RSA signing with SHA-1", func(t *testing.T) {
		wantCode(t, verify(rawBlob(t, key("rsa-3072").signer, ssh.KeyAlgoRSA, NamespaceApproval, sigHash, payload)), CodeKeyTypeUnsupported)
	})
	t.Run("message hash sha256", func(t *testing.T) {
		wantCode(t, verify(rawBlob(t, key("ed25519").signer, "", NamespaceApproval, "sha256", payload)), CodeKeyTypeUnsupported)
	})
	t.Run("non-empty reserved field", func(t *testing.T) {
		k := key("ed25519").signer
		wantCode(t, verify(buildBlob(k.PublicKey().Marshal(), NamespaceApproval, "x", sigHash, ssh.KeyAlgoED25519, make([]byte, 64))), CodeMalformed)
	})

	// FIDO security key types are refused although the signature, with its
	// flags and counter, is genuine (securityKeyBlob checks that it is).
	for _, sk := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		t.Run("FIDO security key "+sk, func(t *testing.T) {
			wantCode(t, verify(securityKeyBlob(t, sk, NamespaceApproval, payload)), CodeKeyTypeUnsupported)
		})
	}

	t.Run("certificate", func(t *testing.T) {
		k := key("ed25519")
		cert := &ssh.Certificate{Key: k.signer.PublicKey(), CertType: ssh.UserCert, ValidBefore: ssh.CertTimeInfinity, KeyId: "approver"}
		if err := cert.SignCert(rand.Reader, key("ed25519-other").signer); err != nil {
			t.Fatal(err)
		}
		certSigner, err := ssh.NewCertSigner(cert, k.signer)
		if err != nil {
			t.Fatal(err)
		}
		_, err = SignApproval(certSigner, oneTime())
		wantCode(t, err, CodeKeyTypeUnsupported)
		wantCode(t, verify(rawBlob(t, certSigner, "", NamespaceApproval, sigHash, payload)), CodeKeyTypeUnsupported)
	})

	t.Run("signer that answers in another algorithm", func(t *testing.T) {
		_, err := SignApproval(sha1Signer{key("rsa-3072").signer.(ssh.AlgorithmSigner)}, oneTime())
		wantCode(t, err, CodeKeyTypeUnsupported)
	})
}

// A signer outside the process (an agent, a token) that returns a signature
// of the right algorithm over something else: nothing is handed out.
func TestSignChecksWhatTheSignerReturned(t *testing.T) {
	for _, kn := range supported {
		t.Run(kn, func(t *testing.T) {
			token, err := SignApproval(lyingSigner{key(kn).signer.(ssh.AlgorithmSigner)}, oneTime())
			wantCode(t, err, CodeSignatureInvalid)
			if token != "" {
				t.Fatalf("a string was returned with the refusal")
			}
		})
	}
}

// lyingSigner signs other data than it was given.
type lyingSigner struct{ ssh.AlgorithmSigner }

func (s lyingSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.AlgorithmSigner.Sign(r, append([]byte("x"), data...))
}

func (s lyingSigner) SignWithAlgorithm(r io.Reader, data []byte, algo string) (*ssh.Signature, error) {
	return s.AlgorithmSigner.SignWithAlgorithm(r, append([]byte("x"), data...), algo)
}

// sha1Signer ignores the requested algorithm, as an old agent may.
type sha1Signer struct{ ssh.AlgorithmSigner }

func (s sha1Signer) SignWithAlgorithm(r io.Reader, data []byte, _ string) (*ssh.Signature, error) {
	return s.AlgorithmSigner.SignWithAlgorithm(r, data, ssh.KeyAlgoRSA)
}

// verifyRaw checks a blob's signature with no key-type rule at all.
func verifyRaw(pub ssh.PublicKey, blob, message []byte) error {
	rest := blob[len(sigMagic)+4:]
	var sigField []byte
	for len(rest) > 0 {
		sigField, rest, _ = readString(rest)
	}
	format, r, _ := readString(sigField)
	value, _, _ := readString(r)
	return pub.Verify(signedData(NamespaceApproval, message), &ssh.Signature{Format: string(format), Blob: value})
}

func TestStringShapeIsStrictInsideAndLenientAround(t *testing.T) {
	token, _ := SignApproval(key("ed25519").signer, oneTime())
	for name, s := range map[string]string{
		"trailing line feed":      token + "\n",
		"trailing CRLF":           token + "\r\n",
		"surrounding spaces":      "  \t" + token + "  ",
		"leading byte order mark": "\ufeff" + token,
		"BOM and line feeds":      "\n\ufeff" + token + "\n\n",
	} {
		t.Run("accepted: "+name, func(t *testing.T) {
			if _, err := VerifyApproval(s); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
	parts := strings.Split(token, ".")
	mid := len(parts[1]) / 2
	for name, c := range map[string]struct {
		s    string
		code Code
	}{
		"line feed inside":         {parts[0] + "." + parts[1][:mid] + "\n" + parts[1][mid:] + "." + parts[2], CodeMalformed},
		"space inside":             {parts[0] + "." + parts[1][:mid] + " " + parts[1][mid:] + "." + parts[2], CodeMalformed},
		"padded base64":            {parts[0] + "." + parts[1] + "=." + parts[2], CodeMalformed},
		"standard base64 alphabet": {parts[0] + "." + parts[1] + "." + strings.Repeat("+", 4), CodeMalformed},
		"two parts":                {parts[0] + "." + parts[1], CodeMalformed},
		"four parts":               {token + ".extra", CodeMalformed},
		"empty payload":            {parts[0] + ".." + parts[2], CodeMalformed},
		"empty signature":          {parts[0] + "." + parts[1] + ".", CodeMalformed},
		"empty":                    {"", CodeMalformed},
		"truncated signature":      {token[:len(token)-8], CodeMalformed},
		"trailing signature bytes": {token + "AAAA", CodeMalformed},
		"too long":                 {token + strings.Repeat("A", MaxTokenLen), CodeTooLarge},
		"armored ssh signature":    {"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----", CodeMalformed},
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			_, err := VerifyApproval(c.s)
			wantCode(t, err, c.code)
		})
	}
}

func TestNamespaceOfAString(t *testing.T) {
	signer := key("ed25519").signer
	approval, _ := SignApproval(signer, oneTime())
	id, _ := oneTime().ID()
	revocation, _ := SignRevocation(signer, Revocation{ApprovalID: id, Environment: "prod", Time: t0})
	if ns, err := Namespace(approval); err != nil || ns != NamespaceApproval {
		t.Fatalf("Namespace(approval) = %q, %v", ns, err)
	}
	if ns, err := Namespace(" " + revocation + "\n"); err != nil || ns != NamespaceRevocation {
		t.Fatalf("Namespace(revocation) = %q, %v", ns, err)
	}
	_, err := Namespace(strings.Replace(approval, NamespaceApproval, "pilot-approval-v7", 1))
	wantCode(t, err, CodeFormatVersionUnsupported)
	_, err = Namespace("hello")
	wantCode(t, err, CodeMalformed)
}

// A program that cannot take delivery of attachments must refuse an
// approval that has any; RequireNoAttachments is how it does.
func TestRequireNoAttachments(t *testing.T) {
	for name, a := range samples() {
		t.Run(name, func(t *testing.T) {
			v, err := VerifyApproval(mustSign(t, a))
			if err != nil {
				t.Fatalf("an approval with or without attachments must verify: %v", err)
			}
			err = v.RequireNoAttachments()
			if len(a.Attachments) == 0 {
				if err != nil {
					t.Fatalf("an approval without attachments was refused: %v", err)
				}
				return
			}
			wantCode(t, err, CodeAttachmentsUnsupported)
			if len(v.Attachments) != len(a.Attachments) {
				t.Fatalf("verified approval has %d attachments, signed %d", len(v.Attachments), len(a.Attachments))
			}
			for _, at := range v.Attachments {
				if strings.Contains(err.Error(), at.SHA256) {
					t.Fatalf("the refusal repeats a digest: %v", err)
				}
			}
		})
	}
	seen := 0
	for _, a := range samples() {
		if len(a.Attachments) != 0 {
			seen++
		}
	}
	if seen == 0 || seen == len(samples()) {
		t.Fatalf("the samples do not cover both an approval with attachments and one without")
	}
}
