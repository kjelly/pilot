package main

import (
	"fmt"
	"io"

	"github.com/kjelly/pilot/internal/approvalsig"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

func (a *app) inspectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "inspect [signed string]",
		Short: "Check a signed string and show what it says",
		Long: `Check the format and the signature of a signed string and show whether it is an
approval or a revocation, its fields, the approval id and the fingerprint of
the key that signed it. Without an argument the string is read from standard
input.

A string that is refused is reported with its code and exit code 2, and its
fields are not shown: nothing vouches for them.

A valid signature only says that this key signed this content. Not checked:
whether the key belongs to an approver, whether the approval is valid at this
time, whether it has been used or revoked, and what the deployment policy
allows.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) == 1 {
				return a.inspect(args[0])
			}
			if a.interactive() {
				fmt.Fprintln(a.errOut, "Paste the signed string and press Enter, then end the input (Ctrl-D; on Windows Ctrl-Z and Enter).")
			}
			// More than any accepted string with room for white space; the
			// rest is not needed to refuse it.
			b, err := io.ReadAll(io.LimitReader(a.in, 4*approvalsig.MaxTokenLen))
			if err != nil {
				return &exitError{exitInternal, fmt.Errorf("read standard input: %w", err)}
			}
			return a.inspect(string(b))
		},
	}
}

func (a *app) inspect(token string) error {
	ns, err := approvalsig.Namespace(token)
	if err != nil {
		fmt.Fprintln(a.out, "NOT VALID")
		return err
	}
	var fields []field
	var pub ssh.PublicKey
	switch ns {
	case approvalsig.NamespaceApproval:
		var v *approvalsig.VerifiedApproval
		if v, err = approvalsig.VerifyApproval(token); err == nil {
			fields, pub = a.approvalFields(v.Approval, v.ID), v.PublicKey
		}
	case approvalsig.NamespaceRevocation:
		var v *approvalsig.VerifiedRevocation
		if v, err = approvalsig.VerifyRevocation(token); err == nil {
			fields, pub = a.revocationFields(v.Revocation), v.PublicKey
		}
	default:
		err = &approvalsig.Error{Code: approvalsig.CodeNamespaceMismatch, Detail: "the string is neither an approval nor a revocation"}
	}
	if err != nil {
		fmt.Fprintf(a.out, "NOT VALID (offered as %s)\n", ns)
		return err
	}
	fmt.Fprintln(a.out, "VALID SIGNATURE")
	printFields(a.out, append(fields, field{"signing key", ssh.FingerprintSHA256(pub) + " " + pub.Type()}))
	fmt.Fprintln(a.out, "Not checked: whether this key is an approver's, the time, use, revocation and policy.")
	return nil
}
