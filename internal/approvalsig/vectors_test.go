package approvalsig

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testdata/vectors.json is the cross-implementation contract of the format:
// another implementation, or a later version of this one, must produce the
// same canonical text and approval id for the same fields, accept every
// string under "signed", and refuse every string under "invalid_signed"
// with the stated code.
//
// The file holds public keys and signatures only. The private keys that
// made the signatures were generated for one run of
//
//	go test ./internal/approvalsig -run TestVectors -update-vectors
//
// and discarded (AGENTS.md §6 forbids private keys in the repository), so
// regenerating replaces every key and signature; the canonical section does
// not change unless the format does.
var updateVectors = flag.Bool("update-vectors", false, "regenerate testdata/vectors.json with fresh throwaway keys (needs ssh-keygen)")

const vectorsPath = "testdata/vectors.json"

type vectorSet struct {
	All   bool     `json:"all,omitempty"`
	Names []string `json:"names,omitempty"`
}

type vectorAttachment struct {
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
}

type vectorFields struct {
	Type        string     `json:"type,omitempty"`
	Binding     string     `json:"binding,omitempty"`
	Environment string     `json:"environment"`
	PlanID      string     `json:"plan_id,omitempty"`
	PlanDigest  string     `json:"plan_digest,omitempty"`
	Operations  *vectorSet `json:"operations,omitempty"`
	Components  *vectorSet `json:"components,omitempty"`
	Hosts       *vectorSet `json:"hosts,omitempty"`
	NotBefore   string     `json:"not_before,omitempty"`
	Expires     string     `json:"expires,omitempty"`
	MaxUses     int        `json:"max_uses,omitempty"`
	// Attachments is in canonical order; absent means none.
	Attachments []vectorAttachment `json:"attachments,omitempty"`
	Nonce       string             `json:"nonce,omitempty"`
	// revocations
	ApprovalID string `json:"approval_id,omitempty"`
	Time       string `json:"time,omitempty"`
}

type canonicalVector struct {
	Name      string       `json:"name"`
	Kind      string       `json:"kind"` // "approval" or "revocation"
	Fields    vectorFields `json:"fields"`
	Canonical string       `json:"canonical"`
	// ApprovalID is the id computed from Canonical (approvals only).
	ApprovalID string `json:"approval_id,omitempty"`
}

type invalidCanonicalVector struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Canonical string `json:"canonical"`
	Code      Code   `json:"code"`
}

type signedVector struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	KeyType    string `json:"key_type"`
	PublicKey  string `json:"public_key"`
	SignedBy   string `json:"signed_by"` // "pilot" or "ssh-keygen"
	Token      string `json:"token"`
	Canonical  string `json:"canonical"`
	ApprovalID string `json:"approval_id,omitempty"`
}

type invalidSignedVector struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // what the string is offered as
	// SignatureGenuine is true when the signature verifies for the content
	// under its key and namespace: the refusal then rests on the content or
	// the key rules alone.
	SignatureGenuine bool   `json:"signature_genuine"`
	Token            string `json:"token"`
	Code             Code   `json:"code"`
}

type vectorFile struct {
	FormatVersion    int                      `json:"format_version"`
	About            string                   `json:"about"`
	Canonical        []canonicalVector        `json:"canonical"`
	InvalidCanonical []invalidCanonicalVector `json:"invalid_canonical"`
	Signed           []signedVector           `json:"signed"`
	InvalidSigned    []invalidSignedVector    `json:"invalid_signed"`
}

func setVector(s Set) *vectorSet {
	if !s.All && s.Names == nil {
		return nil
	}
	return &vectorSet{All: s.All, Names: s.Names}
}

func timeVector(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeLayout)
}

func approvalFields(a Approval) vectorFields {
	var attachments []vectorAttachment
	for _, at := range a.Attachments {
		attachments = append(attachments, vectorAttachment(at))
	}
	return vectorFields{
		Attachments: attachments,
		Type:        string(a.Type), Binding: string(a.Binding), Environment: a.Environment,
		PlanID: a.PlanID, PlanDigest: a.PlanDigest,
		Operations: setVector(a.Operations), Components: setVector(a.Components), Hosts: setVector(a.Hosts),
		NotBefore: timeVector(a.NotBefore), Expires: timeVector(a.Expires), MaxUses: a.MaxUses, Nonce: a.Nonce,
	}
}

func fieldsApproval(t *testing.T, f vectorFields) Approval {
	t.Helper()
	parse := func(s string) time.Time {
		if s == "" {
			return time.Time{}
		}
		v, err := time.Parse(timeLayout, s)
		if err != nil {
			t.Fatalf("vector time %q: %v", s, err)
		}
		return v
	}
	set := func(v *vectorSet) Set {
		if v == nil {
			return Set{}
		}
		return Set{All: v.All, Names: v.Names}
	}
	var attachments []Attachment
	for _, at := range f.Attachments {
		attachments = append(attachments, Attachment(at))
	}
	return Approval{
		Attachments: attachments,
		Type:        Type(f.Type), Binding: Binding(f.Binding), Environment: f.Environment,
		PlanID: f.PlanID, PlanDigest: f.PlanDigest,
		Operations: set(f.Operations), Components: set(f.Components), Hosts: set(f.Hosts),
		NotBefore: parse(f.NotBefore), Expires: parse(f.Expires), MaxUses: f.MaxUses, Nonce: f.Nonce,
	}
}

// canonicalVectors is deterministic: it depends on the format only.
func canonicalVectors(t *testing.T) ([]canonicalVector, []invalidCanonicalVector) {
	t.Helper()
	var good []canonicalVector
	names := make([]string, 0, len(samples()))
	for name := range samples() {
		names = append(names, name)
	}
	extra := map[string]Approval{}
	uses := periodWildcard()
	uses.MaxUses, uses.NotBefore = 1, t0
	extra["period-wildcard-with-not-before-and-one-use"] = uses
	full := periodPlan()
	full.Attachments = manyAttachments(MaxAttachments)
	extra["period-plan-with-the-most-attachments"] = full
	hosts := periodScope()
	hosts.Operations, hosts.Components, hosts.MaxUses, hosts.NotBefore = AllOf(), Only("ntp"), 0, time.Time{}
	extra["period-scope-all-operations-one-component"] = hosts
	for name := range extra {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		a, ok := samples()[name]
		if !ok {
			a = extra[name]
		}
		b := mustCanonical(t, a)
		parsed, err := ParseApproval(b)
		if err != nil {
			t.Fatal(err)
		}
		good = append(good, canonicalVector{Name: name, Kind: "approval", Fields: approvalFields(parsed), Canonical: string(b), ApprovalID: idOf(b)})
	}
	id, _ := periodScope().ID()
	r := Revocation{ApprovalID: id, Environment: "prod", Time: t0}
	rb, err := r.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	good = append(good, canonicalVector{Name: "revocation", Kind: "revocation",
		Fields: vectorFields{ApprovalID: r.ApprovalID, Environment: r.Environment, Time: timeVector(r.Time)}, Canonical: string(rb)})

	scope := mustCanonical(t, periodScope())
	plan := mustCanonical(t, oneTime())
	s := func(b []byte) string { return string(b) }
	bad := []invalidCanonicalVector{
		{"expiry line missing", "approval", s(dropLine(t, scope, "expires")), CodeMalformed},
		{"expiry is the none marker", "approval", s(replaceLine(t, scope, "expires", "-")), CodeFieldInvalid},
		{"expiry not in UTC", "approval", s(replaceLine(t, scope, "expires", "2026-12-29T17:00:00+08:00")), CodeFieldInvalid},
		{"expiry not after not-before", "approval", s(replaceLine(t, scope, "expires", "2026-12-29T05:00:00Z")), CodeFieldInvalid},
		{"wildcard components written as an empty list", "approval", s(replaceLine(t, scope, "components", "")), CodeFieldInvalid},
		{"wildcard operations written as an empty list", "approval", s(replaceLine(t, scope, "operations", "")), CodeFieldInvalid},
		{"wildcard hosts written as an empty list", "approval", s(replaceLine(t, scope, "hosts", "")), CodeFieldInvalid},
		{"components line missing", "approval", s(dropLine(t, scope, "components")), CodeMalformed},
		{"hosts line missing", "approval", s(dropLine(t, scope, "hosts")), CodeMalformed},
		{"wildcard mixed with a name", "approval", s(replaceLine(t, scope, "components", "*,ntp")), CodeFieldInvalid},
		{"list not sorted", "approval", s(replaceLine(t, scope, "components", "ntp,host-monitoring")), CodeMalformed},
		{"max-uses with a leading zero", "approval", s(replaceLine(t, scope, "max-uses", "03")), CodeMalformed},
		{"max-uses zero", "approval", s(replaceLine(t, scope, "max-uses", "0")), CodeFieldInvalid},
		{"max-uses on a one-time approval", "approval", s(replaceLine(t, plan, "max-uses", "1")), CodeFieldInvalid},
		{"one-time approval bound to a scope", "approval", s(replaceLine(t, replaceLine(t, scope, "type", "one-time"), "max-uses", "-")), CodeFieldInvalid},
		{"CRLF line ends", "approval", strings.ReplaceAll(s(scope), "\n", "\r\n"), CodeMalformed},
		{"no final line feed", "approval", strings.TrimSuffix(s(scope), "\n"), CodeMalformed},
		{"unknown extra field", "approval", s(scope) + "comment=x\n", CodeMalformed},
		{"format version 2", "approval", strings.Replace(s(scope), NamespaceApproval, "pilot-approval-v2", 1), CodeFormatVersionUnsupported},
		{"revocation content offered as an approval", "approval", s(rb), CodeNamespaceMismatch},
		{"approval content offered as a revocation", "revocation", s(scope), CodeNamespaceMismatch},
		{"revocation with an approval id prefix", "revocation", s(replaceLine(t, rb, "approval-id", id[:16])), CodeFieldInvalid},
		{"revocation without a time", "revocation", s(dropLine(t, rb, "time")), CodeMalformed},
		{"attachments line missing", "approval", s(dropLine(t, scope, "attachments")), CodeMalformed},
		{"attachments empty instead of the none marker", "approval", s(replaceLine(t, scope, "attachments", "")), CodeFieldInvalid},
		{"attachments after the nonce", "approval", s(dropLine(t, scope, "attachments")) + "attachments=-\n", CodeMalformed},
		{"attachment digest in upper case", "approval", s(replaceLine(t, scope, "attachments", "ssh-deploy-key:sha256:"+strings.ToUpper(digestA))), CodeFieldInvalid},
		{"attachment kind in upper case", "approval", s(replaceLine(t, scope, "attachments", "SSH-deploy-key:sha256:"+digestA)), CodeFieldInvalid},
		{"attachment with sha512", "approval", s(replaceLine(t, scope, "attachments", "ssh-deploy-key:sha512:"+digestA+digestA)), CodeFieldInvalid},
		{"attachment without a digest algorithm", "approval", s(replaceLine(t, scope, "attachments", "ssh-deploy-key:"+digestA)), CodeFieldInvalid},
		{"attachment digest one character short", "approval", s(replaceLine(t, scope, "attachments", "ssh-deploy-key:sha256:"+digestA[:63])), CodeFieldInvalid},
		{"attachment kind listed twice", "approval", s(replaceLine(t, scope, "attachments", "ssh-deploy-key:sha256:"+digestA+",ssh-deploy-key:sha256:"+digestB)), CodeFieldInvalid},
		{"attachments not sorted", "approval", s(replaceLine(t, scope, "attachments", "ssh-deploy-key:sha256:"+digestA+",secrets-decryption-key:sha256:"+digestB)), CodeMalformed},
		{"nine attachments", "approval", s(replaceLine(t, scope, "attachments", encodeList(manyAttachments(MaxAttachments+1)))), CodeFieldInvalid},
		{"attachments on a revocation", "revocation", s(rb) + "attachments=-\n", CodeMalformed},
	}
	return good, bad
}

func generateVectors(t *testing.T) vectorFile {
	t.Helper()
	requireSSHKeygen(t)
	good, bad := canonicalVectors(t)
	f := vectorFile{
		FormatVersion: FormatVersion,
		About: "Test vectors of the pilot approval signature format (docs/approval-signature-format.md). " +
			"Public keys and signatures only; the private keys were generated for one run and discarded. " +
			"Regenerate with: go test ./internal/approvalsig -run TestVectors -update-vectors",
		Canonical: good, InvalidCanonical: bad,
	}
	scope, plan := mustCanonical(t, periodScope()), mustCanonical(t, oneTime())
	wild := mustCanonical(t, periodWildcard())
	attached := mustCanonical(t, oneTimeAttached())
	scopeID := idOf(scope)
	rev, _ := Revocation{ApprovalID: scopeID, Environment: "prod", Time: t0}.MarshalCanonical()

	for _, kn := range supported {
		k := key(kn)
		pub := authorizedKey(k.signer.PublicKey())
		for _, c := range []struct {
			name, kind, ns string
			payload        []byte
		}{
			{"one-time", "approval", NamespaceApproval, plan},
			{"period-scope", "approval", NamespaceApproval, scope},
			{"period-wildcard", "approval", NamespaceApproval, wild},
			{"one-time-with-two-attachments", "approval", NamespaceApproval, attached},
			{"revocation", "revocation", NamespaceRevocation, rev},
		} {
			v := signedVector{Name: c.name + " signed by pilot with " + kn, Kind: c.kind, KeyType: k.signer.PublicKey().Type(),
				PublicKey: pub, SignedBy: "pilot", Token: signRaw(t, k.signer, c.ns, c.payload), Canonical: string(c.payload)}
			if c.kind == "approval" {
				v.ApprovalID = idOf(c.payload)
			}
			f.Signed = append(f.Signed, v)
		}
	}
	for _, name := range []string{"ed25519", "ecdsa-p256", "rsa-3072"} {
		keyPath, pub := opensshKey(t, opensshKeyTypes[name]...)
		for _, c := range []struct {
			name, kind, ns string
			payload        []byte
		}{
			{"period-scope", "approval", NamespaceApproval, scope},
			{"revocation", "revocation", NamespaceRevocation, rev},
		} {
			token, err := FromSSHSignature(c.ns, c.payload, opensshSign(t, keyPath, c.ns, c.payload))
			if err != nil {
				t.Fatal(err)
			}
			v := signedVector{Name: c.name + " signed by ssh-keygen with " + name, Kind: c.kind, KeyType: pub.Type(),
				PublicKey: authorizedKey(pub), SignedBy: "ssh-keygen", Token: token, Canonical: string(c.payload)}
			if c.kind == "approval" {
				v.ApprovalID = idOf(c.payload)
			}
			f.Signed = append(f.Signed, v)
		}
	}

	ed := key("ed25519").signer
	good1 := signRaw(t, ed, NamespaceApproval, scope)
	_, blob, _ := decodeToken(good1, NamespaceApproval)
	goodRev := signRaw(t, ed, NamespaceRevocation, rev)
	add := func(name, kind string, genuine bool, token string, code Code) {
		f.InvalidSigned = append(f.InvalidSigned, invalidSignedVector{Name: name, Kind: kind, SignatureGenuine: genuine, Token: token, Code: code})
	}
	raw := func(signer ssh.Signer, algo, ns, hash string, payload []byte) string {
		return encodeToken(NamespaceApproval, payload, rawBlob(t, signer, algo, ns, hash, payload))
	}
	add("components changed to the wildcard after signing", "approval", false,
		encodeToken(NamespaceApproval, replaceLine(t, scope, "components", "*"), blob), CodeSignatureInvalid)
	add("environment changed after signing", "approval", false,
		encodeToken(NamespaceApproval, replaceLine(t, scope, "environment", "staging"), blob), CodeSignatureInvalid)
	add("expiry moved later after signing", "approval", false,
		encodeToken(NamespaceApproval, replaceLine(t, scope, "expires", "2027-12-29T09:00:00Z"), blob), CodeSignatureInvalid)
	add("nonce changed after signing", "approval", false,
		encodeToken(NamespaceApproval, replaceLine(t, scope, "nonce", "ffffffffffffffffffffffffffffffff"), blob), CodeSignatureInvalid)
	{
		_, attachedBlob, _ := decodeToken(signRaw(t, ed, NamespaceApproval, attached), NamespaceApproval)
		add("attachments removed after signing", "approval", false,
			encodeToken(NamespaceApproval, replaceLine(t, attached, "attachments", "-"), attachedBlob), CodeSignatureInvalid)
		add("attachment digest replaced after signing", "approval", false,
			encodeToken(NamespaceApproval, replaceLine(t, attached, "attachments",
				"secrets-decryption-key:sha256:"+digestB+",ssh-deploy-key:sha256:"+digestB), attachedBlob), CodeSignatureInvalid)
		add("attachment added after signing", "approval", false,
			encodeToken(NamespaceApproval, replaceLine(t, scope, "attachments", "ssh-deploy-key:sha256:"+digestA), blob), CodeSignatureInvalid)
	}
	add("attachments line missing from signed content", "approval", true,
		signRaw(t, ed, NamespaceApproval, dropLine(t, scope, "attachments")), CodeMalformed)
	add("attachments empty in signed content", "approval", true,
		signRaw(t, ed, NamespaceApproval, replaceLine(t, scope, "attachments", "")), CodeFieldInvalid)
	add("attachment with sha512 in signed content", "approval", true,
		signRaw(t, ed, NamespaceApproval, replaceLine(t, scope, "attachments", "ssh-deploy-key:sha512:"+digestA+digestA)), CodeFieldInvalid)
	for _, sk := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		// A FIDO key's signature, complete with its flags and counter, so
		// the refusal rests on the key type alone.
		add("FIDO security key "+sk, "approval", true,
			encodeToken(NamespaceApproval, scope, securityKeyBlob(t, sk, NamespaceApproval, scope)), CodeKeyTypeUnsupported)
	}
	add("signature of one approval attached to another", "approval", false,
		encodeToken(NamespaceApproval, plan, blob), CodeSignatureInvalid)
	{
		_, afterKey, _ := readString(blob[len(sigMagic)+4:])
		swapped := append([]byte(sigMagic), 0, 0, 0, sigVersion)
		swapped = appendString(swapped, key("ed25519-other").signer.PublicKey().Marshal())
		add("public key replaced by another key", "approval", false,
			encodeToken(NamespaceApproval, scope, append(swapped, afterKey...)), CodeSignatureInvalid)
	}
	add("approval offered as a revocation", "revocation", true, good1, CodeNamespaceMismatch)
	add("revocation offered as an approval", "approval", true, goodRev, CodeNamespaceMismatch)
	add("approval relabelled as a revocation", "revocation", false,
		strings.Replace(good1, NamespaceApproval, NamespaceRevocation, 1), CodeNamespaceMismatch)
	add("signature made for the git namespace", "approval", true, raw(ed, "", "git", sigHash, scope), CodeNamespaceMismatch)
	add("signature made for the file namespace", "approval", true, raw(ed, "", "file", sigHash, scope), CodeNamespaceMismatch)
	add("expiry line missing from signed content", "approval", true,
		signRaw(t, ed, NamespaceApproval, dropLine(t, scope, "expires")), CodeMalformed)
	add("expiry set to none in signed content", "approval", true,
		signRaw(t, ed, NamespaceApproval, replaceLine(t, scope, "expires", "-")), CodeFieldInvalid)
	add("wildcard written as an empty list in signed content", "approval", true,
		signRaw(t, ed, NamespaceApproval, replaceLine(t, scope, "components", "")), CodeFieldInvalid)
	add("scope field left out of signed content", "approval", true,
		signRaw(t, ed, NamespaceApproval, dropLine(t, scope, "operations")), CodeMalformed)
	add("signed content of format version 2", "approval", true,
		signRaw(t, ed, NamespaceApproval, bytes.Replace(scope, []byte(NamespaceApproval), []byte("pilot-approval-v2"), 1)), CodeFormatVersionUnsupported)
	add("string of format version 2", "approval", false,
		strings.Replace(good1, NamespaceApproval, "pilot-approval-v2", 1), CodeFormatVersionUnsupported)
	add("revocation naming an approval id prefix", "revocation", true,
		signRaw(t, ed, NamespaceRevocation, replaceLine(t, rev, "approval-id", scopeID[:16])), CodeFieldInvalid)
	add("RSA 2048 key", "approval", true, raw(key("rsa-2048").signer, ssh.KeyAlgoRSASHA512, NamespaceApproval, sigHash, scope), CodeKeyTypeUnsupported)
	add("ECDSA P-384 key", "approval", true, raw(key("ecdsa-p384").signer, "", NamespaceApproval, sigHash, scope), CodeKeyTypeUnsupported)
	add("ECDSA P-521 key", "approval", true, raw(key("ecdsa-p521").signer, "", NamespaceApproval, sigHash, scope), CodeKeyTypeUnsupported)
	add("RSA 3072 key signing with rsa-sha2-256", "approval", true, raw(key("rsa-3072").signer, ssh.KeyAlgoRSASHA256, NamespaceApproval, sigHash, scope), CodeKeyTypeUnsupported)
	add("RSA 3072 key signing with ssh-rsa (SHA-1)", "approval", true, raw(key("rsa-3072").signer, ssh.KeyAlgoRSA, NamespaceApproval, sigHash, scope), CodeKeyTypeUnsupported)
	{
		edKey, _ := opensshKey(t, "-t", "ed25519")
		token, _ := FromSSHSignature(NamespaceApproval, scope, opensshSign(t, edKey, NamespaceApproval, scope, "-O", "hashalg=sha256"))
		add("ssh-keygen signature with message hash sha256", "approval", true, token, CodeKeyTypeUnsupported)
	}
	parts := strings.Split(good1, ".")
	add("base64 with padding", "approval", false, parts[0]+"."+parts[1]+"=."+parts[2], CodeMalformed)
	add("line feed inside the string", "approval", false, parts[0]+"."+parts[1][:40]+"\n"+parts[1][40:]+"."+parts[2], CodeMalformed)
	add("signature part missing", "approval", false, parts[0]+"."+parts[1], CodeMalformed)
	add("signature truncated", "approval", false, good1[:len(good1)-12], CodeMalformed)
	return f
}

func verifyVector(kind, token string) (pub ssh.PublicKey, payload []byte, id string, err error) {
	if kind == "revocation" {
		v, err := VerifyRevocation(token)
		if err != nil {
			return nil, nil, "", err
		}
		return v.PublicKey, v.Payload, "", nil
	}
	v, err := VerifyApproval(token)
	if err != nil {
		return nil, nil, "", err
	}
	return v.PublicKey, v.Payload, v.ID, nil
}

func TestVectors(t *testing.T) {
	if *updateVectors {
		f := generateVectors(t)
		b, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(vectorsPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("read vectors (regenerate with -update-vectors): %v", err)
	}
	var f vectorFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if f.FormatVersion != FormatVersion {
		t.Fatalf("vectors are for format version %d", f.FormatVersion)
	}

	// The canonical section is a function of the format: the committed file
	// must be exactly what this code produces today.
	good, bad := canonicalVectors(t)
	if !reflect.DeepEqual(f.Canonical, good) || !reflect.DeepEqual(f.InvalidCanonical, bad) {
		t.Errorf("the canonical vectors in %s differ from what the code produces; the format changed, or the file is stale", vectorsPath)
	}

	for _, v := range f.Canonical {
		t.Run("canonical/"+v.Name, func(t *testing.T) {
			if v.Kind == "revocation" {
				when, err := time.Parse(timeLayout, v.Fields.Time)
				if err != nil {
					t.Fatal(err)
				}
				r := Revocation{ApprovalID: v.Fields.ApprovalID, Environment: v.Fields.Environment, Time: when}
				b, err := r.MarshalCanonical()
				if err != nil || string(b) != v.Canonical {
					t.Fatalf("fields -> canonical: %q, %v", b, err)
				}
				back, err := ParseRevocation([]byte(v.Canonical))
				if err != nil || !reflect.DeepEqual(back, r) {
					t.Fatalf("canonical -> fields: %+v, %v", back, err)
				}
				return
			}
			a := fieldsApproval(t, v.Fields)
			b, err := a.MarshalCanonical()
			if err != nil || string(b) != v.Canonical {
				t.Fatalf("fields -> canonical: %q, %v", b, err)
			}
			back, err := ParseApproval([]byte(v.Canonical))
			if err != nil || !reflect.DeepEqual(approvalFields(back), v.Fields) {
				t.Fatalf("canonical -> fields: %+v, %v", back, err)
			}
			if id, _ := a.ID(); id != v.ApprovalID {
				t.Fatalf("approval id %s, vector says %s", id, v.ApprovalID)
			}
		})
	}
	for _, v := range f.InvalidCanonical {
		t.Run("invalid canonical/"+v.Name, func(t *testing.T) {
			var err error
			if v.Kind == "revocation" {
				_, err = ParseRevocation([]byte(v.Canonical))
			} else {
				_, err = ParseApproval([]byte(v.Canonical))
			}
			wantCode(t, err, v.Code)
		})
	}

	seen := map[string]int{}
	for _, v := range f.Signed {
		seen[v.KeyType+" by "+v.SignedBy]++
		t.Run("signed/"+v.Name, func(t *testing.T) {
			want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(v.PublicKey))
			if err != nil {
				t.Fatalf("vector public key: %v", err)
			}
			pub, payload, id, err := verifyVector(v.Kind, v.Token)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if !bytes.Equal(pub.Marshal(), want.Marshal()) {
				t.Fatalf("verified key is not the vector's public key")
			}
			if string(payload) != v.Canonical || id != v.ApprovalID {
				t.Fatalf("payload or id differs from the vector")
			}
			other := "revocation"
			if v.Kind == "revocation" {
				other = "approval"
			}
			_, _, _, err = verifyVector(other, v.Token)
			wantCode(t, err, CodeNamespaceMismatch)
		})
	}
	for _, keyType := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSA} {
		for _, by := range []string{"pilot", "ssh-keygen"} {
			if seen[keyType+" by "+by] == 0 {
				t.Errorf("no signed vector for %s signed by %s", keyType, by)
			}
		}
	}
	codes := map[Code]int{}
	for _, v := range f.InvalidSigned {
		codes[v.Code]++
		t.Run("invalid signed/"+v.Name, func(t *testing.T) {
			_, _, _, err := verifyVector(v.Kind, v.Token)
			wantCode(t, err, v.Code)
		})
	}
	for _, sk := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		found := false
		for _, v := range f.InvalidSigned {
			_, blob, err := decodeToken(v.Token, NamespaceApproval)
			if err != nil || v.Code != CodeKeyTypeUnsupported || !v.SignatureGenuine {
				continue
			}
			if keyBlob, _, ok := readString(blob[min(len(blob), len(sigMagic)+4):]); ok {
				if pub, err := ssh.ParsePublicKey(keyBlob); err == nil && pub.Type() == sk {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("no invalid signed vector carries a genuine signature by a %s key", sk)
		}
	}
	for _, code := range []Code{CodeSignatureInvalid, CodeNamespaceMismatch, CodeMalformed, CodeFieldInvalid, CodeFormatVersionUnsupported, CodeKeyTypeUnsupported} {
		if codes[code] == 0 {
			t.Errorf("no invalid signed vector is refused with %s", code)
		}
	}
}
