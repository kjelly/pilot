package approvalsig

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The exported namespace constants name the entries of the table; the table
// is what the code consults.
func TestPurposeTableIsTheTwoExportedNamespaces(t *testing.T) {
	var got []string
	for _, p := range builtinPurposes() {
		ns := p.namespace()
		got = append(got, ns)
		if m := namespaceRe.FindStringSubmatch(ns); m == nil || m[1] != p.name {
			t.Errorf("namespace %s of purpose %s does not read back as that purpose", ns, p.name)
		}
		if p.parse == nil {
			t.Errorf("purpose %s has no parse function", p.name)
		}
	}
	want := []string{NamespaceApproval, NamespaceRevocation}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("the table holds %v, want exactly %v", got, want)
	}
	if len(purposes) != len(want) {
		t.Fatalf("the live table has %d entries; a test left its own table behind", len(purposes))
	}
}

// withPurposes adds entries to the table for the duration of one test. Only
// tests can do this: the package has no interface that registers a purpose.
func withPurposes(t *testing.T, extra ...purpose) {
	t.Helper()
	saved := purposes
	purposes = append(builtinPurposes(), extra...)
	t.Cleanup(func() { purposes = saved })
}

// power is the content type of a made-up third purpose: a request to power
// a fixed target on or off. It exists in this test only.
type power struct{ Target, Action, Expires, Nonce string }

const namespacePower = "pilot-power-v1"

func (p power) canonical() []byte {
	return []byte(namespacePower + "\ntarget=" + p.Target + "\naction=" + p.Action + "\nexpires=" + p.Expires + "\nnonce=" + p.Nonce + "\n")
}

// parsePower is everything the made-up purpose brings besides its table
// entry. It uses the same helpers as the two real parsers.
func parsePower(b []byte) (any, error) {
	kv, err := fields(b, namespacePower)
	if err != nil {
		return nil, err
	}
	r := &reader{kv: kv}
	var p power
	for _, f := range []struct {
		key string
		to  *string
	}{{"target", &p.Target}, {"action", &p.Action}, {"expires", &p.Expires}, {"nonce", &p.Nonce}} {
		if *f.to, err = r.next(f.key); err != nil {
			return nil, err
		}
	}
	if err := r.end(); err != nil {
		return nil, err
	}
	if !hostRe.MatchString(p.Target) || (p.Action != "on" && p.Action != "off") || !nonceRe.MatchString(p.Nonce) {
		return nil, refuse(CodeFieldInvalid, "not a valid power request")
	}
	if _, err := decodeTime("expires", p.Expires); err != nil {
		return nil, err
	}
	return p, nil
}

var powerPurpose = purpose{name: "power", version: 1, parse: parsePower}

// A third purpose is one table entry and one content type. Signing,
// verifying, the output string and the roster work for it with no other
// change, and its signatures and the existing purposes' signatures cannot
// stand in for each other.
func TestAThirdPurposeIsOnlyATableEntry(t *testing.T) {
	signer := key("ed25519").signer
	request := power{Target: "pdu-3.example.test", Action: "off", Expires: "2026-12-29T09:00:00Z", Nonce: "606162636465666768696a6b6c6d6e6f"}
	payload := request.canonical()
	rosterText := `alice ` + authorizedKey(signer.PublicKey()) + "\n" +
		`bob namespaces="` + namespacePower + `" ` + authorizedKey(key("ecdsa-p256").signer.PublicKey()) + "\n" +
		`carol namespaces="` + NamespaceApproval + `" ` + authorizedKey(key("rsa-3072").signer.PublicKey()) + "\n"

	refusedEverywhere := func(t *testing.T, token string) {
		t.Helper()
		_, err := signPayload(signer, namespacePower, payload)
		wantCode(t, err, CodeNamespaceMismatch)
		_, err = signBlob(signer, namespacePower, payload)
		wantCode(t, err, CodeNamespaceMismatch)
		_, err = FromSSHSignature(namespacePower, payload, nil)
		wantCode(t, err, CodeNamespaceMismatch)
		_, err = ParseAllowedSigners(strings.NewReader(rosterText))
		wantCode(t, err, CodeRosterInvalid)
		r, err := NewRoster(map[string][]Approver{"prod": {{Identity: "alice", PublicKey: signer.PublicKey()}}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.Lookup("prod", signer.PublicKey(), namespacePower, t0)
		wantCode(t, err, CodeNamespaceMismatch)
		if token != "" {
			_, _, _, err = verifyToken(token, namespacePower)
			wantCode(t, err, CodeNamespaceMismatch)
			_, err = Namespace(token)
			wantCode(t, err, CodeMalformed)
			_, _, _, err = SSHSignature(token)
			wantCode(t, err, CodeMalformed)
		}
	}
	t.Run("before it is on the table it is refused everywhere", func(t *testing.T) { refusedEverywhere(t, "") })

	var token string
	t.Run("on the table", func(t *testing.T) {
		withPurposes(t, powerPurpose)

		var err error
		if token, err = signPayload(signer, namespacePower, payload); err != nil {
			t.Fatalf("sign: %v", err)
		}
		if !strings.HasPrefix(token, namespacePower+".") || strings.Count(token, ".") != 2 {
			t.Fatalf("output string is not namespace.payload.signature: %s", token)
		}
		got, pub, content, err := verifyToken(token, namespacePower)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if !bytes.Equal(got, payload) || content != request || !bytes.Equal(pub.Marshal(), signer.PublicKey().Marshal()) {
			t.Fatalf("verify returned %q, %+v", got, content)
		}
		if ns, err := Namespace(" " + token + "\n"); err != nil || ns != namespacePower {
			t.Fatalf("Namespace = %q, %v", ns, err)
		}
		ns, message, armored, err := SSHSignature(token)
		if err != nil || ns != namespacePower || !bytes.Equal(message, payload) {
			t.Fatalf("SSHSignature = %q, %q, %v", ns, message, err)
		}
		if back, err := FromSSHSignature(ns, message, armored); err != nil || back != token {
			t.Fatalf("FromSSHSignature does not give the string back: %v", err)
		}
		for _, kn := range supported {
			tk, err := signPayload(agentSigner(t, key(kn)), namespacePower, payload)
			if err != nil {
				t.Fatalf("%s through an agent: %v", kn, err)
			}
			if _, _, _, err := verifyToken(tk, namespacePower); err != nil {
				t.Fatalf("%s through an agent: %v", kn, err)
			}
		}

		t.Run("roster", func(t *testing.T) {
			list, err := ParseAllowedSigners(strings.NewReader(rosterText))
			if err != nil {
				t.Fatalf("a roster naming the new namespace is refused: %v", err)
			}
			r, err := NewRoster(map[string][]Approver{"prod": list})
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct {
				keyName, namespace, identity string
				code                         Code
			}{
				{"ed25519", namespacePower, "alice", ""}, // no namespaces option: every purpose
				{"ecdsa-p256", namespacePower, "bob", ""},
				{"ecdsa-p256", NamespaceApproval, "", CodeSignerNamespaceNotAllowed},
				{"rsa-3072", NamespaceApproval, "carol", ""},
				{"rsa-3072", namespacePower, "", CodeSignerNamespaceNotAllowed},
				{"ed25519", "pilot-power-v2", "", CodeNamespaceMismatch},
			} {
				ap, err := r.Lookup("prod", key(c.keyName).signer.PublicKey(), c.namespace, t0)
				if CodeOf(err) != c.code || ap.Identity != c.identity {
					t.Errorf("Lookup(%s, %s) = %q, %v; want %q, code %q", c.keyName, c.namespace, ap.Identity, err, c.identity, c.code)
				}
			}
			_, err = ParseAllowedSigners(strings.NewReader(`alice namespaces="` + namespacePower + `,` + namespacePower + `" ` + authorizedKey(signer.PublicKey()) + "\n"))
			wantCode(t, err, CodeRosterInvalid)
			three := `alice namespaces="` + NamespaceApproval + `,` + NamespaceRevocation + `,` + namespacePower + `" ` + authorizedKey(signer.PublicKey()) + "\n"
			if _, err := ParseAllowedSigners(strings.NewReader(three)); err != nil {
				t.Fatalf("three namespaces on one line: %v", err)
			}
		})

		approval := mustSign(t, periodScope())
		approvalPayload := mustCanonical(t, periodScope())
		verifyPower := func(tk string) error { _, _, _, err := verifyToken(tk, namespacePower); return err }
		verifyApproval := func(tk string) error { _, err := VerifyApproval(tk); return err }
		verifyRevocation := func(tk string) error { _, err := VerifyRevocation(tk); return err }
		_, powerBlob, _ := decodeToken(token, namespacePower)
		_, approvalBlob, _ := decodeToken(approval, NamespaceApproval)
		rewrite := func(blob []byte, from, to string) []byte {
			out := bytes.Replace(blob, appendString(nil, []byte(from)), appendString(nil, []byte(to)), 1)
			if bytes.Equal(out, blob) {
				t.Fatalf("the blob does not name %s", from)
			}
			return out
		}
		for _, c := range []struct {
			name string
			err  error
			code Code
		}{
			{"power string offered as an approval", verifyApproval(token), CodeNamespaceMismatch},
			{"power string offered as a revocation", verifyRevocation(token), CodeNamespaceMismatch},
			{"approval string offered as a power request", verifyPower(approval), CodeNamespaceMismatch},
			{"power string relabelled as an approval", verifyApproval(strings.Replace(token, namespacePower, NamespaceApproval, 1)), CodeNamespaceMismatch},
			{"approval string relabelled as a power request", verifyPower(strings.Replace(approval, NamespaceApproval, namespacePower, 1)), CodeNamespaceMismatch},
			{"power signature with its namespace rewritten to approval",
				verifyApproval(encodeToken(NamespaceApproval, payload, rewrite(powerBlob, namespacePower, NamespaceApproval))), CodeSignatureInvalid},
			{"approval signature with its namespace rewritten to power",
				verifyPower(encodeToken(namespacePower, approvalPayload, rewrite(approvalBlob, NamespaceApproval, namespacePower))), CodeSignatureInvalid},
			{"power signature attached to approval content", verifyApproval(encodeToken(NamespaceApproval, approvalPayload, powerBlob)), CodeNamespaceMismatch},
			{"approval signature attached to power content", verifyPower(encodeToken(namespacePower, payload, approvalBlob)), CodeNamespaceMismatch},
			{"power content genuinely signed under the approval namespace", verifyApproval(signRaw(t, signer, NamespaceApproval, payload)), CodeNamespaceMismatch},
			{"approval content genuinely signed under the power namespace", verifyPower(signRaw(t, signer, namespacePower, approvalPayload)), CodeNamespaceMismatch},
			{"power string of another version", verifyPower(strings.Replace(token, namespacePower, "pilot-power-v2", 1)), CodeFormatVersionUnsupported},
			{"power content of another version", verifyPower(signRaw(t, signer, namespacePower, bytes.Replace(payload, []byte(namespacePower), []byte("pilot-power-v2"), 1))), CodeFormatVersionUnsupported},
			{"power content changed after signing", verifyPower(encodeToken(namespacePower, bytes.Replace(payload, []byte("action=off"), []byte("action=on"), 1), powerBlob)), CodeSignatureInvalid},
			{"invalid power content genuinely signed", verifyPower(signRaw(t, signer, namespacePower, bytes.Replace(payload, []byte("action=off"), []byte("action=cycle"), 1))), CodeFieldInvalid},
			{"control: the power string", verifyPower(token), ""},
			{"control: the approval string", verifyApproval(approval), ""},
		} {
			if CodeOf(c.err) != c.code {
				t.Errorf("%s: code %q (%v), want %q", c.name, CodeOf(c.err), c.err, c.code)
			}
		}
	})

	t.Run("after it is off the table it is refused again", func(t *testing.T) { refusedEverywhere(t, token) })
}

// The purpose name may contain "-", and a namespace is read as the longest
// name followed by its version.
func TestNamespaceIsReadAgainstTheTable(t *testing.T) {
	withPurposes(t, powerPurpose, purpose{name: "power-request", version: 2, parse: parsePower})
	for _, c := range []struct {
		got, want string
		code      Code
	}{
		{NamespaceApproval, NamespaceApproval, ""},
		{"pilot-power-request-v2", "pilot-power-request-v2", ""},
		{"pilot-power-request-v1", "pilot-power-request-v2", CodeFormatVersionUnsupported},
		{"pilot-power-request-v2", namespacePower, CodeNamespaceMismatch},
		{namespacePower, "pilot-power-request-v2", CodeNamespaceMismatch},
		{"pilot-approval-v2", NamespaceApproval, CodeFormatVersionUnsupported},
		{"pilot-revocation-v9", NamespaceApproval, CodeNamespaceMismatch},
		{"pilot-reboot-v1", NamespaceApproval, CodeMalformed}, // not on the table
		{"pilot-approval", NamespaceApproval, CodeMalformed},
		{"pilot-approval-v", NamespaceApproval, CodeMalformed},
		{"pilot-Approval-v1", NamespaceApproval, CodeMalformed},
		{"git", NamespaceApproval, CodeMalformed},
		{"", NamespaceApproval, CodeMalformed},
		{NamespaceApproval, "pilot-reboot-v1", CodeNamespaceMismatch}, // the caller asks for what is not on the table
	} {
		if err := checkNamespace("it", c.got, c.want); CodeOf(err) != c.code {
			t.Errorf("checkNamespace(%q, want %q) = %v; want code %q", c.got, c.want, err, c.code)
		}
	}
}

// countingSigner counts how often the key is asked to sign.
type countingSigner struct {
	ssh.Signer
	asked int
}

func (c *countingSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	c.asked++
	return c.Signer.Sign(rand, data)
}

// A namespace that is not on the table is refused before the key is asked
// for anything: an approver is never prompted to touch a token or unlock an
// agent for a signature this package would not accept.
func TestSigningForANamespaceOffTheTableNeverReachesTheKey(t *testing.T) {
	signer := &countingSigner{Signer: key("ed25519").signer}
	for _, ns := range []string{namespacePower, "git", "file", "", "pilot-approval-v2"} {
		_, err := signPayload(signer, ns, []byte(ns+"\n"))
		wantCode(t, err, CodeNamespaceMismatch)
	}
	if signer.asked != 0 {
		t.Fatalf("the key was asked to sign %d time(s)", signer.asked)
	}
	if _, err := SignApproval(signer, oneTime()); err != nil || signer.asked != 1 {
		t.Fatalf("control: a real approval asked the key %d time(s), %v", signer.asked, err)
	}
}
