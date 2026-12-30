package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/kjelly/pilot/internal/approvalsig"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// signOptions are the flags every sign command has.
type signOptions struct {
	key    string
	yes    bool
	output string
}

func (o *signOptions) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.key, "key", "", `the key to sign with: its fingerprint ("SHA256:...") or the public key itself; required when the SSH agent holds more than one`)
	cmd.Flags().BoolVar(&o.yes, "yes", false, "sign without asking for confirmation; required when standard input is not a terminal")
	cmd.Flags().StringVar(&o.output, "output", "", "write the signed string to this new file instead of standard output")
}

// timeOptions are the flags of the times of an approval.
type timeOptions struct {
	notBefore, expires string
	expiresIn          time.Duration
}

func (o *timeOptions) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.expires, "expires", "", "when the approval expires, with a time zone: 2026-12-30T18:00:00+08:00 or 2026-12-30T10:00:00Z")
	cmd.Flags().DurationVar(&o.expiresIn, "expires-in", 0, "when the approval expires, counted from now: 90m, 4h, 72h")
}

// expiry returns the expiry time the flags state. There is no default.
func (o *timeOptions) expiry(cmd *cobra.Command, now time.Time) (time.Time, error) {
	at, in := cmd.Flags().Changed("expires"), cmd.Flags().Changed("expires-in")
	switch {
	case at && in:
		return time.Time{}, invalid("expires: give --expires or --expires-in, not both")
	case at:
		return parseTime("--expires", o.expires)
	case !in:
		return time.Time{}, invalid("expires: every approval must have an expiry time; give --expires or --expires-in")
	case o.expiresIn < time.Second:
		return time.Time{}, invalid("expires: --expires-in must be at least 1s")
	}
	return now.Add(o.expiresIn).Truncate(time.Second), nil
}

// parseTime reads a time that states its zone. A time without one is
// refused: reading it as local time or as UTC would be a guess.
func parseTime(flag, v string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04Z07:00"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, nil
		}
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04", time.DateTime, "2006-01-02 15:04", time.DateOnly} {
		if _, err := time.Parse(layout, v); err == nil {
			return time.Time{}, invalid("%s: the time does not state a time zone; write it as 2026-12-30T18:00:00+08:00 or 2026-12-30T10:00:00Z", flag)
		}
	}
	return time.Time{}, invalid("%s: not a time; write it as 2026-12-30T18:00:00+08:00 or 2026-12-30T10:00:00Z", flag)
}

// parseScope reads one scope flag: names separated by commas, the flag
// repeated, or the wildcard alone. approvalsig refuses everything else.
func parseScope(values []string) approvalsig.Set {
	if len(values) == 1 {
		switch values[0] {
		case approvalsig.Wildcard:
			return approvalsig.AllOf()
		case "":
			return approvalsig.Only()
		}
	}
	var names []string
	for _, v := range values {
		names = append(names, strings.Split(v, ",")...)
	}
	return approvalsig.Only(names...)
}

func (a *app) signCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Sign an approval or a revocation",
		Long: `Sign an approval or a revocation. The content is shown on standard error and
signed after you confirm it. Standard output gets the signed string and
nothing else, so it can be piped or redirected.

The deploy host decides whether it accepts the result: its policy can be
stricter than the format, and pilot-approve does not know it.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return errors.New("say what to sign: one-time, period or revocation (see pilot-approve sign --help)")
		},
	}
	cmd.AddCommand(a.signOneTimeCmd(), a.signPeriodCmd(), a.signRevocationCmd())
	return cmd
}

func (a *app) signOneTimeCmd() *cobra.Command {
	var o signOptions
	var t timeOptions
	ap := approvalsig.Approval{Type: approvalsig.TypeOneTime, Binding: approvalsig.BindingPlan}
	cmd := &cobra.Command{
		Use:   "one-time",
		Short: "Sign an approval of one plan, used up by the first run that claims it",
		Long: `Sign an approval of exactly one plan. Copy the plan id and the digest from the
output of the preview, and compare them with what is shown before you confirm.`,
		Example: `  pilot-approve sign one-time --environment prod --plan-id <id> --plan-digest <digest> --expires-in 2h`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			if ap.Expires, err = t.expiry(cmd, a.now()); err != nil {
				return err
			}
			return a.signApproval(o, ap)
		},
	}
	cmd.Flags().StringVar(&ap.Environment, "environment", "", "the environment the approval is for (required)")
	cmd.Flags().StringVar(&ap.PlanID, "plan-id", "", "the plan id (required)")
	cmd.Flags().StringVar(&ap.PlanDigest, "plan-digest", "", "the plan digest (required)")
	t.register(cmd)
	o.register(cmd)
	return cmd
}

func (a *app) signPeriodCmd() *cobra.Command {
	var o signOptions
	var t timeOptions
	var operations, components, hosts []string
	ap := approvalsig.Approval{Type: approvalsig.TypePeriod}
	cmd := &cobra.Command{
		Use:   "period",
		Short: "Sign an approval that stays valid for a period, for a scope or for one plan",
		Long: `Sign an approval that can be used until it expires or its uses run out.

It is bound either to a scope or to one plan:

  scope  --operations, --components and --hosts, all three. Each is a list of
         names separated by commas, or '*' for all. Leaving one out is an
         error; it never means "all". Quote the '*' so that the shell does not
         expand it. This approves plans you have not seen.
  plan   --plan-id and --plan-digest.

When a scope field is '*', confirming means typing the environment name.`,
		Example: `  pilot-approve sign period --environment prod --operations apply,preview --components host-monitoring,ntp --hosts '*' --expires-in 4h --max-uses 3
  pilot-approve sign period --environment prod --plan-id <id> --plan-digest <digest> --not-before 2026-12-30T13:00:00+08:00 --expires 2026-12-30T17:00:00+08:00`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			changed := cmd.Flags().Changed
			var missing []string
			scope := false
			for _, name := range []string{"operations", "components", "hosts"} {
				if changed(name) {
					scope = true
				} else {
					missing = append(missing, "--"+name)
				}
			}
			switch plan := changed("plan-id") || changed("plan-digest"); {
			case plan && scope:
				return invalid("binding: give a scope or a plan, not both")
			case plan:
				ap.Binding = approvalsig.BindingPlan
			case !scope:
				return invalid("binding: give a scope (--operations, --components, --hosts) or a plan (--plan-id, --plan-digest)")
			case len(missing) != 0:
				return invalid("the scope is incomplete: %s not given; write '%s' to cover all", strings.Join(missing, " and "), approvalsig.Wildcard)
			default:
				ap.Binding = approvalsig.BindingScope
				ap.Operations, ap.Components, ap.Hosts = parseScope(operations), parseScope(components), parseScope(hosts)
			}
			// approvalsig reads 0 as "no limit stated"; a limit of 0 that was
			// typed must not become that.
			if changed("max-uses") && ap.MaxUses < 1 {
				return invalid("max-uses: must be between 1 and %d", approvalsig.MaxUsesLimit)
			}
			var err error
			if changed("not-before") {
				if ap.NotBefore, err = parseTime("--not-before", t.notBefore); err != nil {
					return err
				}
			}
			if ap.Expires, err = t.expiry(cmd, a.now()); err != nil {
				return err
			}
			return a.signApproval(o, ap)
		},
	}
	f := cmd.Flags()
	f.StringVar(&ap.Environment, "environment", "", "the environment the approval is for (required)")
	f.StringArrayVar(&operations, "operations", nil, "operations the approval covers: names separated by commas, or '*'")
	f.StringArrayVar(&components, "components", nil, "components the approval covers: names separated by commas, or '*'")
	f.StringArrayVar(&hosts, "hosts", nil, "target hosts the approval covers: names separated by commas, or '*'")
	f.StringVar(&ap.PlanID, "plan-id", "", "bind the approval to this plan instead of a scope")
	f.StringVar(&ap.PlanDigest, "plan-digest", "", "the digest of that plan")
	f.StringVar(&t.notBefore, "not-before", "", "when the approval becomes valid, with a time zone (default: as soon as it is accepted)")
	f.IntVar(&ap.MaxUses, "max-uses", 0, "how many runs may use the approval (default: no limit stated)")
	t.register(cmd)
	o.register(cmd)
	return cmd
}

func (a *app) signRevocationCmd() *cobra.Command {
	var o signOptions
	var r approvalsig.Revocation
	cmd := &cobra.Command{
		Use:     "revocation",
		Short:   "Sign the revocation of an approval",
		Long:    `Sign the revocation of an approval. The full approval id is required; the first few characters are not enough. "pilot-approve inspect" shows the id of an approval you still have.`,
		Example: `  pilot-approve sign revocation --environment prod --approval-id <full approval id>`,
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			r.Time = a.now().Truncate(time.Second)
			payload, err := r.MarshalCanonical()
			if err != nil {
				return err
			}
			shown, err := approvalsig.ParseRevocation(payload)
			if err != nil {
				return err
			}
			return a.sign(o, request{
				payload: payload,
				fields:  a.revocationFields(shown),
				confirm: "yes",
				sign: func(s ssh.Signer) (string, []byte, error) {
					token, err := approvalsig.SignRevocation(s, shown)
					if err != nil {
						return "", nil, err
					}
					v, err := approvalsig.VerifyRevocation(token)
					if err != nil {
						return "", nil, err
					}
					return token, v.Payload, nil
				},
			})
		},
	}
	cmd.Flags().StringVar(&r.ApprovalID, "approval-id", "", "the full id of the approval to revoke (required)")
	cmd.Flags().StringVar(&r.Environment, "environment", "", "the environment of that approval (required)")
	o.register(cmd)
	return cmd
}

func (a *app) signApproval(o signOptions, ap approvalsig.Approval) error {
	var err error
	if ap.Nonce, err = approvalsig.NewNonce(); err != nil {
		return &exitError{exitInternal, err}
	}
	// What is shown is read back from the bytes to be signed, not taken from
	// the flags.
	payload, err := ap.MarshalCanonical()
	if err != nil {
		return err
	}
	shown, err := approvalsig.ParseApproval(payload)
	if err != nil {
		return err
	}
	if err := shown.CheckTime(a.now()); approvalsig.CodeOf(err) == approvalsig.CodeApprovalExpired {
		return err
	}
	id, err := shown.ID()
	if err != nil {
		return err
	}
	warnings, wildcard := approvalWarnings(shown)
	confirm := "yes"
	if wildcard {
		confirm = shown.Environment
	}
	return a.sign(o, request{
		payload:  payload,
		fields:   a.approvalFields(shown, id),
		warnings: warnings,
		confirm:  confirm,
		sign: func(s ssh.Signer) (string, []byte, error) {
			token, err := approvalsig.SignApproval(s, shown)
			if err != nil {
				return "", nil, err
			}
			v, err := approvalsig.VerifyApproval(token)
			if err != nil {
				return "", nil, err
			}
			return token, v.Payload, nil
		},
	})
}

// request is one thing to sign, already valid.
type request struct {
	payload  []byte // the bytes that will be signed
	fields   []field
	warnings []string
	confirm  string // what the user types to sign
	// sign returns the signed string and the content read back from it.
	sign func(ssh.Signer) (token string, payload []byte, err error)
}

// sign shows r, asks, signs and writes the signed string.
func (a *app) sign(o signOptions, r request) error {
	if o.output != "" {
		if _, err := os.Lstat(o.output); err == nil {
			return errors.New("--output: the file already exists; it is not overwritten")
		}
	}
	ag, conn, err := a.connectAgent()
	if err != nil {
		return err
	}
	defer conn.Close()
	keys, err := listKeys(ag)
	if err != nil {
		return err
	}
	key, err := a.selectKey(keys, o.key)
	if err != nil {
		return err
	}

	fmt.Fprintln(a.errOut, "About to sign:")
	printFields(a.errOut, append(r.fields, field{"signing key", ssh.FingerprintSHA256(key.pub) + " " + key.pub.Type()}))
	for _, w := range r.warnings {
		fmt.Fprintln(a.errOut, "*** "+w)
	}
	if err := a.confirm(o.yes, r.confirm); err != nil {
		return err
	}

	signer, err := signerFor(ag, key)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.errOut, "Waiting for the SSH agent; it may ask you to unlock or touch the key.")
	token, signed, err := r.sign(signer)
	if err != nil {
		if approvalsig.CodeOf(err) == approvalsig.CodeTooLarge {
			return err
		}
		return keyError("nothing was signed: %w", err)
	}
	if !bytes.Equal(signed, r.payload) {
		return &exitError{exitInternal, errors.New("the signed content is not what was shown; the signature is discarded")}
	}
	return a.writeToken(o.output, token)
}

func signerFor(ag agent.Agent, key agentKey) (ssh.Signer, error) {
	signers, err := ag.Signers()
	if err != nil {
		return nil, keyError("the SSH agent did not list its keys: %w", err)
	}
	for _, s := range signers {
		if bytes.Equal(s.PublicKey().Marshal(), key.pub.Marshal()) {
			return s, nil
		}
	}
	return nil, keyError("the SSH agent no longer holds the key")
}

// confirm asks the user to type want. It never signs silently: without a
// terminal to ask on, only --yes goes ahead.
func (a *app) confirm(yes bool, want string) error {
	if yes {
		fmt.Fprintln(a.errOut, "Not asking for confirmation (--yes).")
		return nil
	}
	if !a.interactive() {
		return errors.New("standard input is not a terminal, so nobody can confirm; nothing was signed (use --yes to sign without confirmation)")
	}
	fmt.Fprintf(a.errOut, "Type %q to sign, anything else to cancel: ", want)
	line, err := bufio.NewReader(a.in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return &exitError{exitInternal, fmt.Errorf("read standard input: %w", err)}
	}
	if strings.TrimSpace(line) != want {
		return &exitError{exitCancelled, errors.New("cancelled; nothing was signed")}
	}
	return nil
}

func (a *app) writeToken(path, token string) error {
	if path == "" {
		if _, err := io.WriteString(a.out, token+"\n"); err != nil {
			return &exitError{exitInternal, fmt.Errorf("write standard output: %w", err)}
		}
		fmt.Fprintln(a.errOut, "Signed. The string has not been sent anywhere; deliver it yourself.")
		return nil
	}
	// 0600: whoever reads the string can deliver it before the approver does.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		_, err = f.WriteString(token + "\n")
		err = errors.Join(err, f.Close())
		if err != nil {
			os.Remove(path)
		}
	}
	if err != nil {
		return &exitError{exitInternal, fmt.Errorf("the signed string could not be written and is discarded: %w", err)}
	}
	fmt.Fprintf(a.errOut, "Signed. The string is in %s. It has not been sent anywhere; deliver it yourself.\n", path)
	return nil
}
