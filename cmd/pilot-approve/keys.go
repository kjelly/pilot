package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/kjelly/pilot/internal/approvalsig"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// agentKey is one key the agent offers.
type agentKey struct {
	pub     ssh.PublicKey
	comment string
	refusal error // why approvalsig does not sign with it; nil when it does
}

func (k agentKey) String() string {
	return fmt.Sprintf("%s  %s  %q", ssh.FingerprintSHA256(k.pub), k.pub.Type(), k.comment)
}

func (a *app) connectAgent() (agent.ExtendedAgent, io.Closer, error) {
	conn, err := a.dialAgent()
	if err != nil {
		return nil, nil, keyError("cannot reach the SSH agent: %w", err)
	}
	return agent.NewClient(conn), conn, nil
}

func listKeys(ag agent.Agent) ([]agentKey, error) {
	list, err := ag.List()
	if err != nil {
		return nil, keyError("the SSH agent did not list its keys: %w", err)
	}
	if len(list) == 0 {
		return nil, keyError("the SSH agent holds no keys; add yours with ssh-add")
	}
	keys := make([]agentKey, len(list))
	for i, k := range list {
		keys[i] = agentKey{pub: k, comment: k.Comment, refusal: keyRefusal(k)}
	}
	return keys, nil
}

// errProbe is what probeSigner answers instead of signing.
var errProbe = errors.New("probe")

// probeSigner has a public key and never signs.
type probeSigner struct{ pub ssh.PublicKey }

func (p probeSigner) PublicKey() ssh.PublicKey { return p.pub }

func (p probeSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) { return nil, errProbe }

func (p probeSigner) SignWithAlgorithm(io.Reader, []byte, string) (*ssh.Signature, error) {
	return nil, errProbe
}

// keyRefusal returns why approvalsig would not sign with pub, or nil. The list
// of accepted keys is approvalsig's and is not repeated here: approvalsig
// checks the key before it asks a signer for anything, so reaching the probe
// means the key is accepted.
func keyRefusal(pub ssh.PublicKey) error {
	_, err := approvalsig.SignRevocation(probeSigner{pub}, approvalsig.Revocation{
		ApprovalID: "apr-" + strings.Repeat("0", 40), Environment: "probe", Time: time.Unix(0, 0),
	})
	if errors.Is(err, errProbe) {
		return nil
	}
	if strings.HasPrefix(pub.Type(), "sk-") && approvalsig.CodeOf(err) == approvalsig.CodeKeyTypeUnsupported {
		return &approvalsig.Error{Code: approvalsig.CodeKeyTypeUnsupported, Detail: fmt.Sprintf(
			"FIDO security key types (sk-) are not supported by signature format version %d", approvalsig.FormatVersion)}
	}
	return err
}

// selectKey picks the key to sign with. want is the --key value: a SHA256
// fingerprint, a public key line, or "" when the agent holds a single key.
func (a *app) selectKey(keys []agentKey, want string) (agentKey, error) {
	matches := func(agentKey) bool { return len(keys) == 1 }
	switch {
	case want == "":
	case strings.HasPrefix(want, "SHA256:"):
		matches = func(k agentKey) bool { return ssh.FingerprintSHA256(k.pub) == want }
	default:
		pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(want))
		if err != nil || len(bytes.TrimSpace(rest)) != 0 {
			return agentKey{}, invalid(`--key: give a full fingerprint ("SHA256:...") or one public key ("ssh-ed25519 AAAA..."); a file name is not accepted`)
		}
		matches = func(k agentKey) bool { return bytes.Equal(k.pub.Marshal(), pub.Marshal()) }
	}
	for _, k := range keys {
		if !matches(k) {
			continue
		}
		if k.refusal != nil {
			return agentKey{}, keyError("%s cannot sign: %w", ssh.FingerprintSHA256(k.pub), k.refusal)
		}
		return k, nil
	}
	fmt.Fprintln(a.errOut, "Keys in the SSH agent:")
	for _, k := range keys {
		note := ""
		if k.refusal != nil {
			note = "  (not supported)"
		}
		fmt.Fprintf(a.errOut, "  %s%s\n", k, note)
	}
	if want == "" {
		return agentKey{}, keyError("the SSH agent holds %d keys; choose one with --key", len(keys))
	}
	return agentKey{}, keyError("the SSH agent does not hold the key given with --key")
}

func (a *app) keysCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "keys",
		Short: "List the keys in the SSH agent and whether they can sign",
		Long: `List the keys the SSH agent offers, one per line: whether pilot-approve can
sign with it, the fingerprint (the value for --key), the key type and the
comment. For a key that cannot sign, the reason follows on the next line.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ag, conn, err := a.connectAgent()
			if err != nil {
				return err
			}
			defer conn.Close()
			keys, err := listKeys(ag)
			if err != nil {
				return err
			}
			for _, k := range keys {
				if k.refusal == nil {
					fmt.Fprintf(a.out, "supported      %s\n", k)
				} else {
					fmt.Fprintf(a.out, "NOT SUPPORTED  %s\n               %v\n", k, k.refusal)
				}
			}
			return nil
		},
	}
}
