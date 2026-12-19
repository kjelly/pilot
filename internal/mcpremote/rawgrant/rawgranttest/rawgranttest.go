// Package rawgranttest is the approver's side of raw mode for tests outside
// internal/mcpremote/rawgrant: it makes a throwaway SSH key, writes the
// allowed_signers file and signs and installs grants under a vault's mcp-raw/
// with the real ssh-keygen, so that a test exercises the real verification.
//
// It is test support. No binary imports it, and a private key made here
// never leaves the test's temporary directory (nothing in the repository
// holds one, and the keys are generated at run time).
package rawgranttest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
)

// timeLayout is the UTC form a grant's times are written in.
const timeLayout = "2006-01-02T15:04:05Z"

// SSHKeygen returns the path of ssh-keygen. A machine without one skips the
// test, except in CI, where a skipped signature test would leave the
// verification unproven (the rule requireRestic follows too).
func SSHKeygen(t testing.TB) string {
	t.Helper()
	for _, dir := range []string{"/usr/bin", "/bin"} {
		p := filepath.Join(dir, "ssh-keygen")
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatal("ssh-keygen is required in CI: install openssh-client")
	}
	t.Skip("ssh-keygen is not installed")
	return ""
}

func run(t testing.TB, stdin []byte, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, SSHKeygen(t), args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("ssh-keygen %v: %v: %s", args, err, errb.String())
	}
	return out.Bytes()
}

// Signer is a throwaway SSH key made for one test.
type Signer struct {
	path string
	// Pub is the "ssh-ed25519 AAAA..." form of the public key.
	Pub string
}

// NewSigner makes an ed25519 key in a fresh temporary directory.
func NewSigner(t testing.TB, name string) Signer {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	run(t, nil, "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", path)
	pub, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(pub))
	return Signer{path: path, Pub: f[0] + " " + f[1]}
}

// Sign makes an SSHSIG signature over data in namespace.
func (s Signer) Sign(t testing.TB, namespace string, data []byte) []byte {
	t.Helper()
	return run(t, data, "-Y", "sign", "-n", namespace, "-f", s.path)
}

// SignersLine is the allowed_signers line that lets s sign grants as principal.
func (s Signer) SignersLine(principal string) string {
	return fmt.Sprintf("%s namespaces=%q %s\n", principal, rawgrant.Namespace, s.Pub)
}

// Approver is who signs grants: a key and the principal allowed_signers names
// it by.
type Approver struct {
	Key       Signer
	Principal string
}

// NewApprover makes an approver with a fresh key.
func NewApprover(t testing.TB) Approver {
	t.Helper()
	return Approver{Key: NewSigner(t, "approver"), Principal: "approver@example.invalid"}
}

// GrantSpec is what a test varies in a grant. A zero field takes a working
// default: a random id, window from five minutes ago to an hour from now,
// the commit left out, and a reason.
type GrantSpec struct {
	ID            string
	Env           string
	Hosts         []string
	ContentDigest string
	CommitSHA     string
	NotBefore     time.Time
	NotAfter      time.Time
	Reason        string
	// Principal overrides the approver's principal in the grant.
	Principal string
	// Mutate changes the grant document just before it is signed, for the
	// malformed and hostile cases.
	Mutate func(map[string]any)
}

// NewID returns a random well-formed grant id.
func NewID(t testing.TB) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

// Document returns the grant document spec describes (before Mutate).
func (a Approver) Document(t testing.TB, spec GrantSpec) map[string]any {
	t.Helper()
	id := spec.ID
	if id == "" {
		id = NewID(t)
	}
	notBefore, notAfter := spec.NotBefore, spec.NotAfter
	if notBefore.IsZero() {
		notBefore = time.Now().Add(-5 * time.Minute)
	}
	if notAfter.IsZero() {
		notAfter = time.Now().Add(time.Hour)
	}
	principal := spec.Principal
	if principal == "" {
		principal = a.Principal
	}
	reason := spec.Reason
	if reason == "" {
		reason = "test grant"
	}
	doc := map[string]any{
		"schema": rawgrant.Schema, "id": id, "env": spec.Env, "principal": principal,
		"hosts": spec.Hosts, "content_digest": spec.ContentDigest,
		"not_before": notBefore.UTC().Format(timeLayout), "not_after": notAfter.UTC().Format(timeLayout),
		"reason": reason,
	}
	if spec.CommitSHA != "" {
		doc["commit_sha"] = spec.CommitSHA
	}
	if spec.Mutate != nil {
		spec.Mutate(doc)
	}
	return doc
}

// RawDir is vault's mcp-raw directory.
func RawDir(vault string) string { return filepath.Join(vault, "mcp-raw") }

// GrantPath is where the grant with id is installed under vault.
func GrantPath(vault, id string) string { return filepath.Join(RawDir(vault), "grants", id+".json") }

// SigPath is where the signature of the grant with id is installed.
func SigPath(vault, id string) string { return GrantPath(vault, id) + ".sig" }

// SignersPath is vault's allowed_signers file.
func SignersPath(vault string) string { return filepath.Join(RawDir(vault), "allowed_signers") }

func write(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// InstallSigners writes vault's allowed_signers so that the approver may sign.
func (a Approver) InstallSigners(t testing.TB, vault string) {
	t.Helper()
	write(t, SignersPath(vault), []byte(a.Key.SignersLine(a.Principal)))
}

// Installed is a grant a test put on the deploy node.
type Installed struct {
	ID string
	// Grant and Sig are the exact installed bytes.
	Grant, Sig []byte
	Document   map[string]any
}

// InstallGrant signs the grant spec describes and installs it and its
// signature under vault/mcp-raw/grants/. It does not touch allowed_signers
// (InstallSigners does).
func (a Approver) InstallGrant(t testing.TB, vault string, spec GrantSpec) Installed {
	t.Helper()
	doc := a.Document(t, spec)
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return a.InstallSigned(t, vault, fmt.Sprint(doc["id"]), data)
}

// InstallSigned signs data and installs it as the grant with id, whatever
// data holds (the tests of a grant whose id differs from its file name).
func (a Approver) InstallSigned(t testing.TB, vault, id string, data []byte) Installed {
	t.Helper()
	sig := a.Key.Sign(t, rawgrant.Namespace, data)
	write(t, GrantPath(vault, id), data)
	write(t, SigPath(vault, id), sig)
	var doc map[string]any
	_ = json.Unmarshal(data, &doc)
	return Installed{ID: id, Grant: data, Sig: sig, Document: doc}
}

// Remove deletes the installed grant and its signature.
func Remove(t testing.TB, vault, id string) {
	t.Helper()
	for _, p := range []string{GrantPath(vault, id), SigPath(vault, id)} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}
