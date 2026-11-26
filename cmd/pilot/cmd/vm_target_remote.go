package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/kjelly/pilot/internal/config"
	"github.com/kjelly/pilot/internal/vmremote"
	"github.com/kjelly/pilot/internal/vmtarget"
)

// optionalString is a string flag that records whether it was given, so an
// explicit empty value (`--remote ""`, the local host) differs from an
// absent one (default_remote decides).
type optionalString struct {
	value string
	set   bool
}

func (o *optionalString) String() string { return o.value }

// Set records the value and that the flag was given.
func (o *optionalString) Set(s string) error {
	o.value, o.set = s, true
	return nil
}

func (o *optionalString) Type() string { return "string" }

// vtRemote is `vm-target --remote <id>`
// (docs/superpowers/specs/2026-11-26-remote-vm-target-spec.md §4.2). The
// commands that parse their own flags (run, verify) fill it through
// extractRemoteFlag.
var vtRemote optionalString

func init() {
	vmTargetCmd.PersistentFlags().Var(&vtRemote, "remote",
		`create and manage the VMs on a remote KVM host from the config file's vm_target.remotes (default: vm_target.default_remote; "" is this host)`)
}

// extractRemoteFlag removes `--remote <id>` and `--remote=<id>` from args,
// for the commands with DisableFlagParsing, and reports whether the flag was
// there. Arguments after a bare "--" belong to the child command and are
// left alone.
func extractRemoteFlag(args []string) (rest []string, value string, found bool) {
	rest = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return append(rest, args[i:]...), value, found
		case a == "--remote" && i+1 < len(args):
			value, found = args[i+1], true
			i++
		case strings.HasPrefix(a, "--remote="):
			value, found = strings.TrimPrefix(a, "--remote="), true
		default:
			rest = append(rest, a)
		}
	}
	return rest, value, found
}

// applyRemoteFlag extracts --remote from the args of a command that parses
// its own flags and records it in vtRemote.
func applyRemoteFlag(args []string) []string {
	rest, v, found := extractRemoteFlag(args)
	if found {
		_ = vtRemote.Set(v)
	}
	return rest
}

// vtSelectedRemote is the remote host this vm-target command runs against,
// or nil for this host. A config file that cannot be read is an error
// unless `--remote ""` picked this host explicitly: whether default_remote
// picks a remote host is then unknown, and guessing "local" would create the
// VMs on the wrong host.
func vtSelectedRemote() (*config.ResolvedRemote, error) {
	if vtRemote.set && vtRemote.value == "" {
		return nil, nil
	}
	cfg, err := loadConfigStrict()
	if err != nil {
		return nil, fmt.Errorf("vm-target: read the config file to resolve vm_target remotes: %w", err)
	}
	return cfg.VMTarget.Resolve(vtRemote.value, vtRemote.set)
}

// errRemoteNotSupported is what a vm-target command returns for a remote
// it cannot run against yet.
func errRemoteNotSupported(r *config.ResolvedRemote) error {
	return fmt.Errorf("vm-target: remote %q is configured, but remote vm-targets are not supported by this pilot yet", r.ID)
}

// ---- worker (remote side) -------------------------------------------------

var (
	vtWorkerStateDir string
	vtWorkerVMDir    string
)

// vtWorkerCmd is the remote end of `--remote`: the controller runs it over
// ssh for each request, with one JSON request on stdin and one JSON
// response on stdout (spec §4.4). It is not meant to be run by hand.
var vtWorkerCmd = &cobra.Command{
	Use:    "worker",
	Short:  "Serve one remote vm-target request on stdin (run by pilot over ssh)",
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE:   runVtWorker,
}

func init() {
	vmTargetCmd.AddCommand(vtWorkerCmd)
	vtWorkerCmd.Flags().StringVar(&vtWorkerStateDir, "state-dir", "", "directory of the worker's vm-targets.json")
	vtWorkerCmd.Flags().StringVar(&vtWorkerVMDir, "vm-dir", "", "directory of the overlays and seed ISOs")
}

func runVtWorker(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()
	if !config.ValidRemotePath(vtWorkerStateDir) || !config.ValidRemotePath(vtWorkerVMDir) {
		return vmremote.Fail(out, fmt.Errorf("worker: --state-dir %q and --vm-dir %q must be absolute paths", vtWorkerStateDir, vtWorkerVMDir))
	}
	var m *vmtarget.Manager
	var err error
	if s := vtManagerHostSeams; s != nil {
		m, err = vmtarget.NewManagerWithHostSeams(vtWorkerStateDir, vtWorkerVMDir, *s)
	} else {
		m, err = vmtarget.NewManager(vtWorkerStateDir, vtWorkerVMDir)
	}
	if err != nil {
		return vmremote.Fail(out, fmt.Errorf("worker: %w", err))
	}
	// Stdout carries only the response.
	m.SetProgress(cmd.ErrOrStderr())
	return vmremote.Serve(cmd.Context(), cmd.InOrStdin(), out, m)
}
