package approvalsig

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// These tests hold the implementation against OpenSSH itself: what
// ssh-keygen signs must verify here, and what is signed here must verify
// with ssh-keygen. The package never runs ssh-keygen; only the tests do.

// requireSSHKeygen skips on a developer machine without ssh-keygen and
// fails in CI, where a silent skip would drop the interoperability proof.
func requireSSHKeygen(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("ssh-keygen is required in CI: %v", err)
		}
		t.Skip("ssh-keygen not found")
	}
	return path
}

func sshKeygen(t *testing.T, stdin []byte, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := exec.Command(requireSSHKeygen(t), args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	return out.String(), errb.String(), err
}

// opensshKey makes a key pair with ssh-keygen in a temporary directory and
// returns the private key path and the parsed public key.
func opensshKey(t *testing.T, args ...string) (string, ssh.PublicKey) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	if _, stderr, err := sshKeygen(t, nil, append([]string{"-q", "-N", "", "-C", "test", "-f", path}, args...)...); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, stderr)
	}
	line, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		t.Fatal(err)
	}
	return path, pub
}

func opensshSign(t *testing.T, keyPath, namespace string, message []byte, extra ...string) []byte {
	t.Helper()
	args := append([]string{"-Y", "sign", "-q", "-f", keyPath, "-n", namespace}, extra...)
	out, stderr, err := sshKeygen(t, message, args...)
	if err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v: %s", err, stderr)
	}
	return []byte(out)
}

var opensshKeyTypes = map[string][]string{
	"ed25519":    {"-t", "ed25519"},
	"ecdsa-p256": {"-t", "ecdsa", "-b", "256"},
	"rsa-3072":   {"-t", "rsa", "-b", "3072"},
	"rsa-4096":   {"-t", "rsa", "-b", "4096"},
}

func TestInteropVerifiesWhatSSHKeygenSigns(t *testing.T) {
	requireSSHKeygen(t)
	for name, args := range opensshKeyTypes {
		t.Run(name, func(t *testing.T) {
			keyPath, pub := opensshKey(t, args...)

			payload := mustCanonical(t, periodScope())
			token, err := FromSSHSignature(NamespaceApproval, payload, opensshSign(t, keyPath, NamespaceApproval, payload))
			if err != nil {
				t.Fatalf("FromSSHSignature: %v", err)
			}
			v, err := VerifyApproval(token)
			if err != nil {
				t.Fatalf("VerifyApproval of an ssh-keygen signature: %v", err)
			}
			if !bytes.Equal(v.PublicKey.Marshal(), pub.Marshal()) {
				t.Fatalf("verified key is not the ssh-keygen key")
			}
			if id, _ := periodScope().ID(); v.ID != id {
				t.Fatalf("id %s, want %s", v.ID, id)
			}

			rp, _ := Revocation{ApprovalID: v.ID, Environment: "prod", Time: t0}.MarshalCanonical()
			rtoken, err := FromSSHSignature(NamespaceRevocation, rp, opensshSign(t, keyPath, NamespaceRevocation, rp))
			if err != nil {
				t.Fatal(err)
			}
			vr, err := VerifyRevocation(rtoken)
			if err != nil {
				t.Fatalf("VerifyRevocation of an ssh-keygen signature: %v", err)
			}
			if err := vr.Revokes(v); err != nil {
				t.Fatal(err)
			}

			// Tampering is caught on ssh-keygen's signatures too.
			forged := replaceLine(t, payload, "components", "*")
			ftoken, _ := FromSSHSignature(NamespaceApproval, forged, opensshSign(t, keyPath, NamespaceApproval, payload))
			_, err = VerifyApproval(ftoken)
			wantCode(t, err, CodeSignatureInvalid)
		})
	}
}

func TestInteropRefusesOtherSSHKeygenSignatures(t *testing.T) {
	requireSSHKeygen(t)
	payload := mustCanonical(t, oneTime())
	edKey, _ := opensshKey(t, "-t", "ed25519")
	verify := func(armored []byte) error {
		token, err := FromSSHSignature(NamespaceApproval, payload, armored)
		if err != nil {
			return err
		}
		_, err = VerifyApproval(token)
		return err
	}
	if err := verify(opensshSign(t, edKey, NamespaceApproval, payload)); err != nil {
		t.Fatalf("control: %v", err)
	}

	for _, ns := range []string{"file", "git", NamespaceRevocation} {
		t.Run("namespace "+ns, func(t *testing.T) {
			wantCode(t, verify(opensshSign(t, edKey, ns, payload)), CodeNamespaceMismatch)
		})
	}
	t.Run("message hash sha256", func(t *testing.T) {
		wantCode(t, verify(opensshSign(t, edKey, NamespaceApproval, payload, "-O", "hashalg=sha256")), CodeKeyTypeUnsupported)
	})
	for name, args := range map[string][]string{
		"rsa-2048":   {"-t", "rsa", "-b", "2048"},
		"ecdsa-p384": {"-t", "ecdsa", "-b", "384"},
		"ecdsa-p521": {"-t", "ecdsa", "-b", "521"},
	} {
		t.Run("key type "+name, func(t *testing.T) {
			keyPath, _ := opensshKey(t, args...)
			wantCode(t, verify(opensshSign(t, keyPath, NamespaceApproval, payload)), CodeKeyTypeUnsupported)
		})
	}
	t.Run("signature by another key over other content", func(t *testing.T) {
		other, _ := opensshKey(t, "-t", "ed25519")
		wantCode(t, verify(opensshSign(t, other, NamespaceApproval, mustCanonical(t, periodScope()))), CodeSignatureInvalid)
	})
}

// What this package signs, ssh-keygen verifies, using a roster file exactly
// as LoadRoster reads it.
func TestInteropSSHKeygenVerifiesWhatWeSign(t *testing.T) {
	requireSSHKeygen(t)
	for _, kn := range supported {
		for _, via := range []string{"key", "agent"} {
			t.Run(kn+"/"+via, func(t *testing.T) {
				k := key(kn)
				signer := k.signer
				if via == "agent" {
					signer = agentSigner(t, k)
				}
				dir := writeRoster(t, map[string]string{
					"prod.allowed_signers": "# approvers of prod\n" +
						`alice namespaces="pilot-approval-v1,pilot-revocation-v1",valid-after="20261201Z",valid-before="20270101000000Z" ` +
						authorizedKey(k.signer.PublicKey()) + " alice's key\n",
				})
				rosterFile := filepath.Join(dir, "prod"+RosterFileSuffix)
				if _, err := LoadRoster(dir); err != nil {
					t.Fatalf("LoadRoster: %v", err)
				}

				check := func(token, wantNamespace string) {
					t.Helper()
					ns, message, armored, err := SSHSignature(token)
					if err != nil || ns != wantNamespace {
						t.Fatalf("SSHSignature: %q, %v", ns, err)
					}
					sigFile := filepath.Join(t.TempDir(), "sig")
					if err := os.WriteFile(sigFile, armored, 0o600); err != nil {
						t.Fatal(err)
					}
					args := []string{"-Y", "verify", "-f", rosterFile, "-I", "alice", "-n", ns, "-s", sigFile, "-O", "verify-time=20261229050000Z"}
					if out, stderr, err := sshKeygen(t, message, args...); err != nil {
						t.Fatalf("ssh-keygen -Y verify refused our signature: %v: %s%s", err, out, stderr)
					}
					// ssh-keygen does tell a good signature from a bad one here.
					bad := append(append([]byte(nil), message...), 'x')
					if _, _, err := sshKeygen(t, bad, args...); err == nil {
						t.Fatalf("control: ssh-keygen accepted the signature over other content")
					}
					wrongNS := NamespaceRevocation
					if ns == NamespaceRevocation {
						wrongNS = NamespaceApproval
					}
					args[7] = wrongNS
					if _, _, err := sshKeygen(t, message, args...); err == nil {
						t.Fatalf("control: ssh-keygen accepted the signature under namespace %s", wrongNS)
					}
				}

				approval, err := SignApproval(signer, periodScope())
				if err != nil {
					t.Fatal(err)
				}
				check(approval, NamespaceApproval)
				id, _ := periodScope().ID()
				revocation, err := SignRevocation(signer, Revocation{ApprovalID: id, Environment: "prod", Time: t0})
				if err != nil {
					t.Fatal(err)
				}
				check(revocation, NamespaceRevocation)
			})
		}
	}
}

// The roster reader and ssh-keygen agree on the validity window of a line.
func TestInteropRosterWindowMatchesSSHKeygen(t *testing.T) {
	requireSSHKeygen(t)
	k := key("ed25519")
	dir := writeRoster(t, map[string]string{
		"prod.allowed_signers": `alice valid-after="20261201Z",valid-before="20270101000000Z" ` + authorizedKey(k.signer.PublicKey()) + "\n",
	})
	r, err := LoadRoster(dir)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := SignApproval(k.signer, oneTime())
	_, message, armored, _ := SSHSignature(token)
	sigFile := filepath.Join(t.TempDir(), "sig")
	if err := os.WriteFile(sigFile, armored, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"20261130235959Z", "20261201000000Z", "20261229050000Z", "20270101000000Z", "20270101000001Z"} {
		when, ok := rosterTime(at)
		if !ok {
			t.Fatalf("bad test time %s", at)
		}
		_, ours := r.Lookup("prod", k.signer.PublicKey(), NamespaceApproval, when)
		_, stderr, theirs := sshKeygen(t, message, "-Y", "verify", "-f", filepath.Join(dir, "prod"+RosterFileSuffix),
			"-I", "alice", "-n", NamespaceApproval, "-s", sigFile, "-O", "verify-time="+at)
		if (ours == nil) != (theirs == nil) {
			t.Errorf("at %s: this package says %v, ssh-keygen says %v (%s)", at, ours, theirs, strings.TrimSpace(stderr))
		}
	}
}
