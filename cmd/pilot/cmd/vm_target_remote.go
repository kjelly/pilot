package cmd

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/kjelly/pilot/internal/config"
	"github.com/kjelly/pilot/internal/evidence"
	"github.com/kjelly/pilot/internal/factcache"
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
		return nil, fmt.Errorf("vm-target: read the config file to resolve vm_target remotes: %w (pass --remote \"\" to use this host without it)", err)
	}
	return cfg.VMTarget.Resolve(vtRemote.value, vtRemote.set)
}

// vtTopoBackend is the backend a topology command (and each of its
// per-node goroutines) uses. This host gets a new Manager per call: a local
// Manager.Up holds its mutex for the whole boot, so goroutines sharing one
// would only queue. A remote gets one Backend per remote, config and data
// dir, shared by every call: its client prepares the worker once and keeps
// the requests in flight within max_parallel (spec §5.8).
func vtTopoBackend() (vtBackend, error) {
	r, err := vtSelectedRemote()
	if err != nil {
		return nil, err
	}
	if r == nil {
		return vtNewLocalManager()
	}
	key := strings.Join([]string{cfgFile, resolvePilotDataDir(), r.ID, vtRemoteSSH}, "\x00")
	vtTopoBackendsMu.Lock()
	defer vtTopoBackendsMu.Unlock()
	if b, ok := vtTopoBackends[key]; ok {
		return b, nil
	}
	b, err := vtNewBackend()
	if err != nil {
		return nil, err
	}
	vtTopoBackends[key] = b
	return b, nil
}

var (
	vtTopoBackendsMu sync.Mutex
	vtTopoBackends   = map[string]vtBackend{}
)

// vtBackend is what the single-target vm-target commands call on the host
// that runs the VMs: *vmtarget.Manager for this host, *vmremote.Backend for
// a remote one (spec §5.1). It lists exactly the methods the commands use.
type vtBackend interface {
	Up(ctx context.Context, opt vmtarget.Options) (*vmtarget.Target, error)
	Get(ctx context.Context, name string) (*vmtarget.Target, error)
	List(ctx context.Context) ([]vmtarget.Target, error)
	Down(ctx context.Context, name string) error
	ExecStdin(ctx context.Context, name string, argv []string, stdin io.Reader) (*vmtarget.CommandResult, error)
	Snapshot(ctx context.Context, name, tag string) error
	Rollback(ctx context.Context, name, tag string) error
	Reset(ctx context.Context, name string) error
	ResizeDisk(ctx context.Context, name string, newGB int) error
}

var (
	_ vtBackend = (*vmtarget.Manager)(nil)
	_ vtBackend = (*vmremote.Backend)(nil)
)

// Test seams of the remote backend: the ssh program ("" is ssh) and the
// binary uploaded as the worker (nil is this one). Only tests set them.
var (
	vtRemoteSSH        string
	vtRemoteExecutable func() (string, error)
)

// vtNewBackend returns the backend of the selected host: this host's
// Manager, or the remote host's Backend. A remote command never falls back
// to this host.
func vtNewBackend() (vtBackend, error) {
	r, err := vtSelectedRemote()
	if err != nil {
		return nil, err
	}
	if r == nil {
		return vtNewLocalManager()
	}
	if vtVMDir != "" {
		return nil, fmt.Errorf("vm-target: --vm-dir is a directory on this host; remote %q keeps its VMs in its configured vm_dir", r.ID)
	}
	// Every ssh of a remote request runs in a session of its own, out of reach
	// of the terminal's signals: the guard ends them when a signal ends pilot
	// (spec §4.4). This host's backend never catches a signal (services.go).
	vmremote.HandleInterrupts(vmremote.StartupSignals())
	client := vmremote.NewClient(*r)
	client.SSH, client.Executable = vtRemoteSSH, vtRemoteExecutable
	dir := resolvePilotDataDir()
	return &vmremote.Backend{Client: client, DataDir: dir, DropFacts: factcache.Dropper(dir)}, nil
}

// vtRemoteBackend is b as a remote backend, or nil for this host.
func vtRemoteBackend(b vtBackend) *vmremote.Backend {
	rb, _ := b.(*vmremote.Backend)
	return rb
}

// vtEvidenceTarget is t as an evidence record lists it. A remote target
// names its remote by the config id only (spec §5.7): never the remote
// host's name, address or ssh alias. Its base image digest comes from the
// remote host, where the image is.
func vtEvidenceTarget(b vtBackend, t *vmtarget.Target) evidence.Target {
	et := evidence.Target{Name: t.Name, Groups: t.Hosts, IP: t.IP, BaseImage: t.BaseImage, BaseImageSHA256: t.BaseImageSHA256}
	if rb := vtRemoteBackend(b); rb != nil {
		et.Remote = &evidence.RemoteTarget{ID: rb.Client.Remote.ID, Domain: rb.Domain(t.Name), DomainUUID: t.DomainUUID, WorkerSHA256: rb.Client.WorkerSHA256()}
	}
	return et
}

// vtRemoteFlagFor is the ` --remote ...` to put after the subcommand in every
// `pilot vm-target ...` hint for a command that ran on b, so that the hint,
// run as printed, lands on the same host (spec §5.2). Every such hint is
// built with it (a lint of the vm_target*.go files holds them to that):
//
//   - a remote host, whether picked by --remote or by default_remote:
//     ` --remote <id>`;
//   - this host picked explicitly with `--remote ""` while a default_remote
//     would otherwise decide (or the config cannot be read to tell): the
//     explicit ` --remote ""`;
//   - this host with no default_remote to mistake it for: "".
//
// Without this, a hint printed after a remote run silently acts on this
// host's VMs (a teardown hint deletes a local VM of the same name), and one
// printed after `--remote ""` acts on the default remote.
func vtRemoteFlagFor(b vtBackend) string {
	if rb := vtRemoteBackend(b); rb != nil {
		return " --remote " + rb.Client.Remote.ID
	}
	if vtRemote.set && vtRemote.value == "" {
		if cfg, err := loadConfigStrict(); err == nil && cfg.VMTarget.DefaultRemote == "" {
			return ""
		}
		return ` --remote ""`
	}
	return ""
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
