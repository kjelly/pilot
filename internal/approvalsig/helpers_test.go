package approvalsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Every key in these tests is generated at run time and thrown away. No
// private key is written into the repository (AGENTS.md §6).

type testKey struct {
	name   string
	priv   crypto.Signer
	signer ssh.Signer
}

var (
	keysOnce sync.Once
	keys     map[string]testKey
)

func mustSigner(priv crypto.Signer) ssh.Signer {
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		panic(err)
	}
	return s
}

// allKeys returns one key of every type the tests need, generated once per
// test binary (RSA generation is slow).
func allKeys() map[string]testKey {
	keysOnce.Do(func() {
		keys = map[string]testKey{}
		add := func(name string, priv crypto.Signer, err error) {
			if err != nil {
				panic(err)
			}
			keys[name] = testKey{name: name, priv: priv, signer: mustSigner(priv)}
		}
		_, ed, err := ed25519.GenerateKey(rand.Reader)
		add("ed25519", ed, err)
		_, ed2, err := ed25519.GenerateKey(rand.Reader)
		add("ed25519-other", ed2, err)
		p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		add("ecdsa-p256", p256, err)
		p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		add("ecdsa-p384", p384, err)
		p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		add("ecdsa-p521", p521, err)
		r3072, err := rsa.GenerateKey(rand.Reader, 3072)
		add("rsa-3072", r3072, err)
		r2048, err := rsa.GenerateKey(rand.Reader, 2048)
		add("rsa-2048", r2048, err)
	})
	return keys
}

// supported names the three key types the format accepts.
var supported = []string{"ed25519", "ecdsa-p256", "rsa-3072"}

func key(name string) testKey { return allKeys()[name] }

// agentSigner returns a signer for k that reaches the key only through the
// SSH agent protocol, as pilot-approve will.
func agentSigner(t *testing.T, k testKey) ssh.Signer {
	t.Helper()
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: k.priv}); err != nil {
		t.Fatalf("add key to agent: %v", err)
	}
	server, client := net.Pipe()
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})
	go func() { _ = agent.ServeAgent(keyring, server) }()
	signers, err := agent.NewClient(client).Signers()
	if err != nil || len(signers) != 1 {
		t.Fatalf("agent signers: %v (%d)", err, len(signers))
	}
	return signers[0]
}

var (
	t0 = time.Date(2026, 12, 29, 5, 0, 0, 0, time.UTC)
	t1 = time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
)

const testDigest = "sha256:3f6a0c9d1e2b4a5f60718293a4b5c6d7e8f9011223344556677889900aabbccd"

func oneTime() Approval {
	return Approval{
		Type: TypeOneTime, Binding: BindingPlan, Environment: "prod",
		PlanID: "plan-20261229-0001", PlanDigest: testDigest,
		Expires: t1, Nonce: "000102030405060708090a0b0c0d0e0f",
	}
}

func periodScope() Approval {
	return Approval{
		Type: TypePeriod, Binding: BindingScope, Environment: "prod",
		Operations: Only("preview", "apply"), Components: Only("ntp", "host-monitoring"),
		Hosts:     Only("web-1.example.test", "db-1.example.test"),
		NotBefore: t0, Expires: t1, MaxUses: 3, Nonce: "101112131415161718191a1b1c1d1e1f",
	}
}

func periodWildcard() Approval {
	return Approval{
		Type: TypePeriod, Binding: BindingScope, Environment: "staging",
		Operations: AllOf(), Components: AllOf(), Hosts: AllOf(),
		Expires: t1, Nonce: "202122232425262728292a2b2c2d2e2f",
	}
}

func periodPlan() Approval {
	return Approval{
		Type: TypePeriod, Binding: BindingPlan, Environment: "prod",
		PlanID: "plan-20261229-0002", PlanDigest: testDigest,
		NotBefore: t0, Expires: t1, MaxUses: 2, Nonce: "303132333435363738393a3b3c3d3e3f",
	}
}

// Digests of attachments in the samples: the SHA-256 of testCiphertext and
// of testCiphertext2.
var (
	testCiphertext  = []byte("ciphertext of a deploy key, opaque to this package")
	testCiphertext2 = []byte("ciphertext of a secrets decryption key, opaque to this package")
)

// oneTimeAttached is a one-time approval that carries two attachments,
// given out of canonical order.
func oneTimeAttached() Approval {
	a := oneTime()
	a.Nonce = "404142434445464748494a4b4c4d4e4f"
	a.Attachments = []Attachment{
		AttachmentOf("ssh-deploy-key", testCiphertext),
		AttachmentOf("secrets-decryption-key", testCiphertext2),
	}
	return a
}

// periodScopeAttached is a period approval that carries one attachment.
func periodScopeAttached() Approval {
	a := periodScope()
	a.Nonce = "505152535455565758595a5b5c5d5e5f"
	a.Attachments = []Attachment{AttachmentOf("ssh-deploy-key", testCiphertext)}
	return a
}

func samples() map[string]Approval {
	return map[string]Approval{
		"one-time": oneTime(), "period-scope": periodScope(),
		"period-wildcard": periodWildcard(), "period-plan": periodPlan(),
		"one-time-with-two-attachments":    oneTimeAttached(),
		"period-scope-with-one-attachment": periodScopeAttached(),
	}
}

func mustCanonical(t *testing.T, a Approval) []byte {
	t.Helper()
	b, err := a.MarshalCanonical()
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	return b
}

// rawBlob builds a signature blob with none of signBlob's checks, so tests
// can present what a non-conforming or hostile signer would produce.
func rawBlob(t *testing.T, signer ssh.Signer, algo, namespace, hash string, message []byte) []byte {
	t.Helper()
	data := signedData(namespace, message)
	var sig *ssh.Signature
	var err error
	if as, ok := signer.(ssh.AlgorithmSigner); ok && algo != "" {
		sig, err = as.SignWithAlgorithm(rand.Reader, data, algo)
	} else {
		sig, err = signer.Sign(rand.Reader, data)
	}
	if err != nil {
		t.Fatalf("raw sign: %v", err)
	}
	return buildBlob(signer.PublicKey().Marshal(), namespace, "", hash, sig.Format, sig.Blob)
}

func buildBlob(pub []byte, namespace, reserved, hash, sigFormat string, sigValue []byte) []byte {
	b := []byte(sigMagic)
	b = binary.BigEndian.AppendUint32(b, sigVersion)
	b = appendString(b, pub)
	b = appendString(b, []byte(namespace))
	b = appendString(b, []byte(reserved))
	b = appendString(b, []byte(hash))
	return appendString(b, appendString(appendString(nil, []byte(sigFormat)), sigValue))
}

// securityKeyBlob builds a signature blob as a FIDO security key of type
// keyType ("sk-ssh-ed25519@openssh.com" or
// "sk-ecdsa-sha2-nistp256@openssh.com") makes it: the key signs the
// application, the flags (user presence set) and a counter along with the
// data. The key is a throwaway software key; the signature is genuine,
// which the function checks before it returns.
func securityKeyBlob(t *testing.T, keyType, namespace string, message []byte) []byte {
	t.Helper()
	const application = "ssh:"
	const flags, counter = 0x01, 7
	data := signedData(namespace, message)
	app, msg := sha256.Sum256([]byte(application)), sha256.Sum256(data)
	signed := append(app[:], flags)
	signed = binary.BigEndian.AppendUint32(signed, counter)
	signed = append(signed, msg[:]...)

	pub := appendString(nil, []byte(keyType))
	var value []byte
	switch keyType {
	case ssh.KeyAlgoSKED25519:
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub = appendString(pub, public)
		value = ed25519.Sign(private, signed)
	case ssh.KeyAlgoSKECDSA256:
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		point, err := private.PublicKey.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		pub = appendString(appendString(pub, []byte("nistp256")), point.Bytes())
		digest := sha256.Sum256(signed)
		r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		value = ssh.Marshal(struct{ R, S *big.Int }{r, s})
	default:
		t.Fatalf("not a security key type: %s", keyType)
	}
	pub = appendString(pub, []byte(application))
	rest := binary.BigEndian.AppendUint32([]byte{flags}, counter)

	parsed, err := ssh.ParsePublicKey(pub)
	if err != nil || parsed.Type() != keyType {
		t.Fatalf("control: the security key does not parse as %s: %v", keyType, err)
	}
	if err := parsed.Verify(data, &ssh.Signature{Format: keyType, Blob: value, Rest: rest}); err != nil {
		t.Fatalf("control: the security key signature does not verify on its own: %v", err)
	}

	b := []byte(sigMagic)
	b = binary.BigEndian.AppendUint32(b, sigVersion)
	b = appendString(b, pub)
	b = appendString(b, []byte(namespace))
	b = appendString(b, nil)
	b = appendString(b, []byte(sigHash))
	return appendString(b, append(appendString(appendString(nil, []byte(keyType)), value), rest...))
}

// signRaw signs arbitrary bytes as if they were valid content: the
// signature is genuine, so a refusal can only come from the content checks.
func signRaw(t *testing.T, signer ssh.Signer, namespace string, payload []byte) string {
	t.Helper()
	blob, err := signBlob(signer, namespace, payload)
	if err != nil {
		t.Fatalf("signBlob: %v", err)
	}
	return rawToken(namespace, payload, blob)
}

func wantCode(t *testing.T, err error, want Code) {
	t.Helper()
	if got := CodeOf(err); got != want {
		t.Fatalf("code = %q (err: %v), want %q", got, err, want)
	}
}

// replaceLine returns payload with the value of the line "key=" replaced.
func replaceLine(t *testing.T, payload []byte, key, value string) []byte {
	t.Helper()
	lines := strings.Split(string(payload), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, key+"=") {
			lines[i] = key + "=" + value
			return []byte(strings.Join(lines, "\n"))
		}
	}
	t.Fatalf("no line %s= in payload", key)
	return nil
}

// dropLine returns payload without the line "key=".
func dropLine(t *testing.T, payload []byte, key string) []byte {
	t.Helper()
	var out []string
	found := false
	for _, l := range strings.Split(string(payload), "\n") {
		if strings.HasPrefix(l, key+"=") {
			found = true
			continue
		}
		out = append(out, l)
	}
	if !found {
		t.Fatalf("no line %s= in payload", key)
	}
	return []byte(strings.Join(out, "\n"))
}

// rawToken joins the three parts with none of encodeToken's checks, so tests
// can present the strings a hostile or broken producer would make.
func rawToken(namespace string, payload, sigBlob []byte) string {
	return namespace + "." + b64.EncodeToString(payload) + "." + b64.EncodeToString(sigBlob)
}
