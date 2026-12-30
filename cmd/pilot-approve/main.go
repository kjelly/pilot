// Command pilot-approve is the approver's signing tool (kjelly/pilot#706).
// It runs on the approver's own machine, offline, and turns an approval or a
// revocation into one signed line of text. The signature, the signed content
// and the approval id come from internal/approvalsig, the package pilot
// verifies with; this program has no format of its own.
//
// The key stays in the SSH agent: no private key file is read. The program
// opens no network connection and reads no workspace, inventory or deployment
// secret (deps_test.go holds that true). It builds for Linux, macOS and
// Windows.
//
// Operator guide: docs/pilot-approve.md.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"

	"github.com/kjelly/pilot/internal/approvalsig"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// version is set with -ldflags "-X main.version=…".
var version = "dev"

// Exit codes. They are documented in the root help and docs/pilot-approve.md.
const (
	exitOK        = 0
	exitInternal  = 1 // the result could not be written, or an unexpected failure
	exitInvalid   = 2 // the input is invalid, or a string was refused
	exitKey       = 3 // the SSH agent or the key
	exitCancelled = 4 // the user did not confirm, or interrupted
)

// app is the program with everything it takes from its surroundings, so a
// test can replace each of them.
type app struct {
	in          io.Reader
	out, errOut io.Writer
	interactive func() bool // stdin is a terminal
	now         func() time.Time
	local       *time.Location
	dialAgent   func() (io.ReadWriteCloser, error)
}

// exitError gives err an exit code other than exitInvalid.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func keyError(format string, args ...any) error {
	return &exitError{exitKey, fmt.Errorf(format, args...)}
}

// invalid is a refusal this program decides before approvalsig sees the
// input. It carries the code approvalsig gives an invalid field.
func invalid(format string, args ...any) error {
	return &approvalsig.Error{Code: approvalsig.CodeFieldInvalid, Detail: fmt.Sprintf(format, args...)}
}

func main() {
	// An interrupt ends the program at once, also while it waits for an
	// answer or for the agent.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		fmt.Fprintln(os.Stderr, "\npilot-approve: cancelled")
		os.Exit(exitCancelled)
	}()

	a := &app{
		in: os.Stdin, out: os.Stdout, errOut: os.Stderr,
		interactive: func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		now:         time.Now,
		local:       time.Local,
		dialAgent:   dialAgent,
	}
	os.Exit(a.run(os.Args[1:]))
}

func (a *app) run(args []string) int {
	root := a.rootCmd()
	root.SetArgs(args)
	root.SetIn(a.in)
	root.SetOut(a.out)
	root.SetErr(a.errOut)
	err := root.Execute()
	if err == nil {
		return exitOK
	}
	fmt.Fprintln(a.errOut, "pilot-approve: "+withoutSignedStrings(err.Error()))
	if e, ok := errors.AsType[*exitError](err); ok {
		return e.code
	}
	return exitInvalid
}

var signedStringRe = regexp.MustCompile(`pilot-[a-z0-9-]+-v[0-9]+\.[A-Za-z0-9_.=-]*`)

// withoutSignedStrings removes signed strings from an error message. Usage
// errors quote the argument they are about, and a signed string pasted in the
// wrong place would be one.
func withoutSignedStrings(msg string) string {
	return signedStringRe.ReplaceAllString(msg, "<signed string>")
}

func (a *app) rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "pilot-approve",
		Short: "Sign pilot approvals and revocations with a key in your SSH agent",
		Long: `pilot-approve signs a deployment approval, or the revocation of one, on the
approver's own machine and prints the result as one line of text. It works
offline: it opens no network connection and does not read a workspace, an
inventory or any deployment secret.

The signing key stays in your SSH agent; private key files are never read.
Linux and macOS use the agent at $SSH_AUTH_SOCK, Windows uses the OpenSSH
agent service. Supported keys: Ed25519, ECDSA P-256 and RSA of at least 3072
bits. "pilot-approve keys" shows what your agent offers.

There is no command to send a signed string yet. Deliver it yourself.

Exit codes:
  0  done
  1  the result could not be written
  2  invalid input, or a string that was refused
  3  a problem with the SSH agent or the key
  4  cancelled; nothing was signed`,
		Example: `  pilot-approve keys
  pilot-approve sign one-time --environment prod --plan-id <id> --plan-digest <digest> --expires-in 2h
  pilot-approve sign period --environment prod --operations apply,preview --components ntp --hosts '*' --expires 2026-12-30T18:00:00+08:00
  pilot-approve sign revocation --environment prod --approval-id <full approval id>
  pilot-approve inspect <signed string>`,
		SilenceErrors: true,
		SilenceUsage:  true,
		Args:          cobra.NoArgs,
		RunE:          func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.AddCommand(a.signCmd(), a.inspectCmd(), a.keysCmd(), &cobra.Command{
		Use:   "version",
		Short: "Print the program version and the signature format version it supports",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			_, err := fmt.Fprintf(a.out, "pilot-approve %s\nsignature format version: %d (%s, %s)\n",
				version, approvalsig.FormatVersion, approvalsig.NamespaceApproval, approvalsig.NamespaceRevocation)
			return err
		},
	})
	return root
}
