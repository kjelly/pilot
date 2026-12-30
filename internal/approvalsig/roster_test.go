package approvalsig

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func authorizedKey(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func pubOf(name string) ssh.PublicKey { return key(name).signer.PublicKey() }

func writeRoster(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRosterLookup(t *testing.T) {
	alice, bob, carol := authorizedKey(pubOf("ed25519")), authorizedKey(pubOf("ecdsa-p256")), authorizedKey(pubOf("rsa-3072"))
	dir := writeRoster(t, map[string]string{
		"prod.allowed_signers": "# production approvers\n\n" +
			"alice " + alice + " laptop key\n" +
			`bob namespaces="pilot-approval-v1" ` + bob + "\n" +
			`carol namespaces="pilot-approval-v1,pilot-revocation-v1",valid-after="20261201Z",valid-before="20270101000000Z" ` + carol + "\n",
		"staging.allowed_signers": "alice " + alice + "\n",
		"README.md":               "not a roster file\n",
	})
	r, err := LoadRoster(dir)
	if err != nil {
		t.Fatalf("LoadRoster: %v", err)
	}
	if got := r.Environments(); !reflect.DeepEqual(got, []string{"prod", "staging"}) {
		t.Fatalf("environments = %v", got)
	}
	now := time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name     string
		env      string
		key      string
		ns       string
		at       time.Time
		identity string
		code     Code
	}{
		{"listed key approves", "prod", "ed25519", NamespaceApproval, now, "alice", ""},
		{"listed key revokes", "prod", "ed25519", NamespaceRevocation, now, "alice", ""},
		{"same key in a second environment", "staging", "ed25519", NamespaceApproval, now, "alice", ""},
		{"key not listed for this environment", "staging", "ecdsa-p256", NamespaceApproval, now, "", CodeSignerUnknown},
		{"key not listed anywhere", "prod", "ed25519-other", NamespaceApproval, now, "", CodeSignerUnknown},
		{"environment without a roster", "sandbox", "ed25519", NamespaceApproval, now, "", CodeSignerUnknown},
		{"namespace allowed", "prod", "ecdsa-p256", NamespaceApproval, now, "bob", ""},
		{"namespace not allowed", "prod", "ecdsa-p256", NamespaceRevocation, now, "", CodeSignerNamespaceNotAllowed},
		{"inside the validity window", "prod", "rsa-3072", NamespaceRevocation, now, "carol", ""},
		{"at valid-after", "prod", "rsa-3072", NamespaceApproval, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "carol", ""},
		{"a second before valid-after", "prod", "rsa-3072", NamespaceApproval, time.Date(2026, 11, 30, 23, 59, 59, 0, time.UTC), "", CodeSignerNotYetValid},
		{"at valid-before", "prod", "rsa-3072", NamespaceApproval, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "carol", ""},
		{"a second after valid-before", "prod", "rsa-3072", NamespaceApproval, time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC), "", CodeSignerExpired},
		{"not a pilot namespace", "prod", "ed25519", "git", now, "", CodeNamespaceMismatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			ap, err := r.Lookup(c.env, pubOf(c.key), c.ns, c.at)
			wantCode(t, err, c.code)
			if ap.Identity != c.identity {
				t.Fatalf("identity = %q, want %q", ap.Identity, c.identity)
			}
		})
	}
	if _, err := r.Lookup("prod", nil, NamespaceApproval, now); CodeOf(err) != CodeSignerUnknown {
		t.Fatalf("nil key: %v", err)
	}
}

// Rotation: the old and the new key of one identity are both listed, each
// with its own window.
func TestRosterRotationOverlap(t *testing.T) {
	oldKey, newKey := authorizedKey(pubOf("ed25519")), authorizedKey(pubOf("ed25519-other"))
	dir := writeRoster(t, map[string]string{
		"prod.allowed_signers": `alice valid-before="20270115Z" ` + oldKey + "\n" +
			`alice valid-after="20270101Z" ` + newKey + "\n",
	})
	r, err := LoadRoster(dir)
	if err != nil {
		t.Fatal(err)
	}
	day := func(m time.Month, d int) time.Time { return time.Date(2027, m, d, 12, 0, 0, 0, time.UTC) }
	check := func(name string, at time.Time, want Code) {
		t.Helper()
		_, err := r.Lookup("prod", pubOf(name), NamespaceApproval, at)
		wantCode(t, err, want)
	}
	check("ed25519", day(1, 10), "")
	check("ed25519-other", day(1, 10), "")
	check("ed25519", day(1, 20), CodeSignerExpired)
	check("ed25519-other", day(1, 20), "")
	check("ed25519-other", time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC), CodeSignerNotYetValid)
}

// A key listed twice: a line that allows the signature is enough, whatever
// its position.
func TestRosterKeyListedTwice(t *testing.T) {
	k := authorizedKey(pubOf("ed25519"))
	for _, lines := range [][]string{
		{`alice valid-before="20260101Z" ` + k, `alice valid-after="20261201Z" ` + k},
		{`alice valid-after="20261201Z" ` + k, `alice valid-before="20260101Z" ` + k},
	} {
		r, err := LoadRoster(writeRoster(t, map[string]string{"prod.allowed_signers": strings.Join(lines, "\n") + "\n"}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.Lookup("prod", pubOf("ed25519"), NamespaceApproval, time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC))
		wantCode(t, err, "")
		// Between the two windows no line allows it; the refusal is the same
		// whichever line comes first.
		_, err = r.Lookup("prod", pubOf("ed25519"), NamespaceApproval, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
		wantCode(t, err, CodeSignerExpired)
	}
}

func TestRosterFileIsRefusedWhole(t *testing.T) {
	good := authorizedKey(pubOf("ed25519"))
	other := authorizedKey(pubOf("ed25519-other"))
	keyFields := strings.Fields(good)
	skKey := "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABHNzaDo="
	for name, line := range map[string]string{
		"unknown option":                  `alice environments="prod" ` + good,
		"cert-authority":                  `alice cert-authority ` + good,
		"option without quotes":           `alice namespaces=pilot-approval-v1 ` + good,
		"foreign namespace":               `alice namespaces="git" ` + good,
		"namespace pattern":               `alice namespaces="pilot-*" ` + good,
		"empty namespaces":                `alice namespaces="" ` + good,
		"namespace listed twice":          `alice namespaces="pilot-approval-v1,pilot-approval-v1" ` + good,
		"option given twice":              `alice valid-after="20260101Z",valid-after="20260201Z" ` + good,
		"local-time valid-after":          `alice valid-after="20260101" ` + good,
		"malformed valid-before":          `alice valid-before="2026-01-01Z" ` + good,
		"window ends before it starts":    `alice valid-after="20270101Z",valid-before="20260101Z" ` + good,
		"identity list":                   `alice,bob ` + good,
		"identity pattern":                `*@example.test ` + good,
		"negated identity":                `!alice ` + good,
		"no key":                          `alice ssh-ed25519`,
		"key is not base64":               `alice ssh-ed25519 not*base64`,
		"key type does not match the key": `alice ssh-rsa ` + keyFields[1],
		"RSA 2048":                        `alice ` + authorizedKey(pubOf("rsa-2048")),
		"ECDSA P-384":                     `alice ` + authorizedKey(pubOf("ecdsa-p384")),
		"hardware-backed key":             `alice ` + skKey,
		"one key under two identities":    "alice " + good + "\nmallory " + good,
		"unbalanced quote":                `alice namespaces="pilot-approval-v1 ` + good,
	} {
		t.Run(name, func(t *testing.T) {
			// The broken line sits between two good ones: nothing of the file
			// is used.
			content := "bob " + other + "\n" + line + "\ncarol " + authorizedKey(pubOf("ecdsa-p256")) + "\n"
			_, err := LoadRoster(writeRoster(t, map[string]string{"prod.allowed_signers": content}))
			wantCode(t, err, CodeRosterInvalid)
			if err != nil && strings.Contains(err.Error(), keyFields[1]) {
				t.Fatalf("the refusal echoes file content: %v", err)
			}
		})
	}

	t.Run("file named after an invalid environment", func(t *testing.T) {
		_, err := LoadRoster(writeRoster(t, map[string]string{"Prod.allowed_signers": "alice " + good + "\n"}))
		wantCode(t, err, CodeRosterInvalid)
	})
	t.Run("directory missing", func(t *testing.T) {
		_, err := LoadRoster(filepath.Join(t.TempDir(), "absent"))
		wantCode(t, err, CodeRosterInvalid)
	})
	t.Run("roster file is a directory", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "prod.allowed_signers"), 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := LoadRoster(dir)
		wantCode(t, err, CodeRosterInvalid)
	})
	t.Run("empty directory is an empty roster", func(t *testing.T) {
		r, err := LoadRoster(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.Lookup("prod", pubOf("ed25519"), NamespaceApproval, t0)
		wantCode(t, err, CodeSignerUnknown)
	})
	t.Run("empty file lists nobody", func(t *testing.T) {
		r, err := LoadRoster(writeRoster(t, map[string]string{"prod.allowed_signers": "# nobody yet\n"}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.Lookup("prod", pubOf("ed25519"), NamespaceApproval, t0)
		wantCode(t, err, CodeSignerUnknown)
	})
}

// From a signed string to "this approver may approve this, here, now".
func TestVerifyThenLookup(t *testing.T) {
	dir := writeRoster(t, map[string]string{
		"prod.allowed_signers":    "alice " + authorizedKey(pubOf("ed25519")) + "\n",
		"staging.allowed_signers": "bob " + authorizedKey(pubOf("ecdsa-p256")) + "\n",
	})
	r, err := LoadRoster(dir)
	if err != nil {
		t.Fatal(err)
	}
	judge := func(signer ssh.Signer, a Approval) (string, error) {
		token, err := SignApproval(signer, a)
		if err != nil {
			t.Fatal(err)
		}
		v, err := VerifyApproval(token)
		if err != nil {
			return "", err
		}
		ap, err := r.Lookup(v.Environment, v.PublicKey, NamespaceApproval, t0)
		return ap.Identity, err
	}
	if id, err := judge(key("ed25519").signer, oneTime()); err != nil || id != "alice" {
		t.Fatalf("alice approving prod: %q, %v", id, err)
	}
	// bob is an approver, but for staging: a prod approval he signs has a
	// good signature and is still not an approval of prod.
	_, err = judge(key("ecdsa-p256").signer, oneTime())
	wantCode(t, err, CodeSignerUnknown)
	if id, err := judge(key("ecdsa-p256").signer, periodWildcard()); err != nil || id != "bob" {
		t.Fatalf("bob approving staging: %q, %v", id, err)
	}
}
