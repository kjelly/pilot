// Package vmtarget manages "QEMU/KVM virtual machines used as target
// hosts" for pilot. It is the higher-fidelity sibling of
// internal/dockertarget:
//
//   - internal/dockertarget  a docker container as a disposable target
//     host (shares the host kernel; great for
//     package/config/systemd-service testing).
//
//   - internal/vmtarget      a real VM as a disposable target host
//     (its own kernel; needed for kernel modules,
//     reboot/bootloader, LVM/filesystem, SELinux
//     enforcing, real networking — anything a
//     shared-kernel container cannot faithfully
//     reproduce).
//
// Both expose the same shape (Up/Down/Get/List/Exec/RenderInventory +
// Snapshot/Rollback) so the CLI and the agent loop treat them
// uniformly. A vmtarget renders an `ansible_connection: ssh` inventory,
// so the proven SSH path does the actual ansible work — the only new,
// failure-prone code is "provision a VM, wait for it to boot, hand back
// an SSH endpoint", which is deliberately the smallest possible surface.
//
// Correct-by-construction design choices:
//
//   - Immutable golden image + per-target qcow2 overlay. The base image
//     is never written to; all writes land in <dir>/overlay.qcow2. A
//     fresh Up is therefore always pristine, and a rollback that
//     recreates the overlay is byte-clean by construction.
//
//   - Declarative provisioning via cloud-init (NoCloud seed ISO). Same
//     inputs => same VM. No imperative "ssh in and configure" step.
//
//   - Authoritative IP: we never guess the VM's address. After boot we
//     ask libvirt (`virsh domifaddr`, sourced from the network's dnsmasq
//     leases) for the real lease and use that. Bounded polling, loud
//     failure.
//
//   - Tag-based snapshot/rollback delegates to libvirt
//     (`virsh snapshot-create-as` / `snapshot-revert`), which owns qcow2
//     snapshot correctness (atomic, exact disk state).
package vmtarget

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kjelly/pilot/internal/factcache"
	"github.com/kjelly/pilot/internal/services"
	"github.com/kjelly/pilot/internal/sshcontrol"
	"github.com/kjelly/pilot/internal/statefile"
	"github.com/kjelly/pilot/internal/targetalias"
)

// Status is the lifecycle state of a vm target.
type Status string

const (
	StatusRunning Status = "running"
	StatusStopped Status = "stopped"
	StatusMissing Status = "missing" // record exists in state but domain is gone
	// StatusCreating marks a name reserved in state by an in-flight Up,
	// before the domain exists. The reservation is what makes concurrent
	// Ups safe: it is inserted under the cross-process state lock, so a
	// second Up of the same name fails fast instead of racing the first
	// one's artifacts. A record stuck in "creating" (the Up process
	// crashed) is cleaned with `pilot vm-target down`.
	StatusCreating Status = "creating"
)

const stateVersion = 1

// Target describes one libvirt domain that pilot is using as a target host.
type Target struct {
	// ServiceConsumer persists beyond CLI exit and is released only after verified teardown.
	ServiceConsumer *services.Consumer `json:"service_consumer,omitempty"`
	Name            string             `json:"name"` // libvirt domain name AND ansible inventory host key
	BaseImage       string             `json:"base_image"`
	Status          Status             `json:"status"`
	// MAC is deterministically derived from Name so the same target
	// always claims the same address from the network's DHCP pool.
	MAC string `json:"mac"`
	// IP is the address libvirt reported once the VM acquired a lease.
	// Empty until the VM has booted far enough to DHCP.
	IP       string `json:"ip,omitempty"`
	SSHUser  string `json:"ssh_user"`
	SSHPort  int    `json:"ssh_port"`
	Network  string `json:"network"`
	VCPUs    int    `json:"vcpus"`
	MemoryMB int    `json:"memory_mb"`
	// DiskGB is the root disk virtual size in GiB. The per-target qcow2
	// overlay is created at this size (grown from the smaller base
	// image's virtual size); the guest's cloud-init grows the root
	// partition to fill it on first boot. 0 means "inherit the base
	// image's size" — the value for legacy targets created before this
	// field existed.
	DiskGB int `json:"disk_gb,omitempty"`
	// Dir is the per-target scratch dir holding overlay.qcow2, seed.iso
	// and the ephemeral SSH keypair.
	Dir         string `json:"dir"`
	OverlayPath string `json:"overlay_path"`
	SeedPath    string `json:"seed_path"`
	KeyPath     string `json:"key_path"`
	// Hosts, when non-empty, gives the target multiple ansible host
	// names all routing to the same VM (mirrors dockertarget.Hosts).
	Hosts []string `json:"hosts,omitempty"`
	// DomainUUID is the libvirt UUID of the domain Up created; operations
	// refuse a domain of the same name with another UUID. Empty for
	// targets created before it was kept or when it could not be read.
	DomainUUID string `json:"domain_uuid,omitempty"`
	// HostKey is the guest's ed25519 host key (`ssh-ed25519 <base64>`),
	// read once SSH answered; a remote controller pins it. Empty when it
	// could not be read.
	HostKey string `json:"host_key,omitempty"`
	// BaseImageSHA256 is the digest of BaseImage when Up created the
	// target, computed where the image is (a remote host's worker), so an
	// evidence record never hashes a path on another machine.
	BaseImageSHA256 string    `json:"base_image_sha256,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	StartedAt       time.Time `json:"started_at"`

	// Conn, when set, replaces the local connection settings everywhere a
	// target turns into ssh arguments or an inventory entry (SSHBaseArgs,
	// ControlDir, RenderInventory): a remote vm-target's guest is reached
	// through a jump host with a pinned host key. It is never persisted.
	Conn *ConnProfile `json:"-"`
}

// ConnProfile is how this host reaches a remote vm-target's guest
// (docs/superpowers/specs/2026-11-26-remote-vm-target-spec.md §5.4):
// through the KVM host as a ProxyJump, with the controller's own key
// (Target.KeyPath) only, and a host key pinned under an alias that does
// not depend on the guest IP.
type ConnProfile struct {
	// ProxyJump is the ~/.ssh/config alias of the KVM host.
	ProxyJump string
	// KnownHostsFile holds only the pinned guest host key.
	KnownHostsFile string
	// HostKeyAlias is the name the host key is pinned under.
	HostKeyAlias string
	// ControlKey identifies the guest for its ControlMaster directory:
	// the remote and the remote domain name, since two remote hosts can
	// hand out the same guest IP and a local name.
	ControlKey string
}

// commonArgs are the ssh options of the profile, in the order the
// inventory and SSHBaseArgs write them.
func (c *ConnProfile) commonArgs() []string {
	return []string{
		"-o", "ProxyJump=" + c.ProxyJump,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + c.KnownHostsFile,
		"-o", "HostKeyAlias=" + c.HostKeyAlias,
	}
}

// CheckConn reports a target this host cannot connect to as its profile
// says: the controller key or the pinned known_hosts is missing (the
// target was created from another controller data dir, or its host key
// was never pinned). A target without a profile is always fine.
func (t *Target) CheckConn() error {
	if t.Conn == nil {
		return nil
	}
	for what, path := range map[string]string{"controller key": t.KeyPath, "pinned known_hosts": t.Conn.KnownHostsFile} {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("vmtarget: cannot connect to %q: its %s %s is missing (a remote target is reachable only from the controller data dir that created it): %w", t.Name, what, path, err)
		}
	}
	return nil
}

// Options bundles user-facing knobs for Up.
type Options struct {
	Name          string // required; domain name AND ansible host key
	BaseImage     string // required; path to a qcow2 cloud image (read-only backing)
	SSHUser       string // login user created/authorised via cloud-init; default "root"
	VCPUs         int    // default 2
	MemoryMB      int    // default 2048
	DiskGB        int    // root disk virtual size in GiB; default 30
	Network       string // libvirt network name; default "default"
	Hosts         []string
	SSHTimeout    time.Duration // override sshTimeout  (0 = use default 2m)
	BootTimeout   time.Duration // override bootTimeout (0 = use default 3m)
	KeepOnFailure bool          // keep VM on failure for debugging
	// ExtraAuthorizedKeys are public keys authorized for the login user
	// besides the target's own (a remote controller's key); they must pass
	// ValidateAuthorizedKeys.
	ExtraAuthorizedKeys []string
	// RequireIdentity makes Up fail (and tear down, or keep under
	// KeepOnFailure, like any other failed Up) when the started guest's host
	// key or its libvirt domain UUID cannot be read: a remote worker sets it,
	// because the controller can reach the target only through a host key
	// pinned from the worker's answer, and the UUID is the only thing that
	// later tells an operation the domain is the one pilot created. It is not
	// a wire field. Local Up leaves it false: it warns only, since a local
	// target is reached with the manager's own key.
	RequireIdentity bool
	// Services optionally bootstraps the guest from host-local package/image
	// services. A nil value preserves the legacy SSH-only cloud-init.
	Services *ServiceBootstrap
}

// state is the on-disk JSON shape, versioned like dockertarget's.
type state struct {
	Version int      `json:"version"`
	Targets []Target `json:"targets"`
}

// Manager owns the lifecycle of all vm targets rooted at a data dir.
// Safe for concurrent use within a process (mutex) and across processes:
// every state read-modify-write goes through statefile.Store.Mutate, which
// holds an exclusive flock across the whole load→modify→save cycle.
// Atomic rewrites alone were NOT enough — two parallel `vm-target up`
// processes each re-persisted the stale snapshot they loaded minutes
// earlier, and the last writer silently dropped the other's entry
// (hit for real 2026-07-06, leaving an orphan libvirt domain).
type Manager struct {
	mu       sync.Mutex
	imgMu    sync.Mutex // serializes base-image prepare (download/customize)
	stateDir string
	store    *statefile.Store[Target]
	vmDir    string // where per-target qcow2/seed live (libvirt-accessible)
	now      func() time.Time

	// dialReachable reports whether a real TCP connection to addr succeeds
	// within timeout — waitForIP's last-resort check that a VM is actually
	// up and using its static DHCP reservation (Real bug #12) when neither
	// domifaddr nor net-dhcp-leases has caught up yet. A field (not a
	// package function) so tests can stub it out deterministically instead
	// of depending on the sandbox's real network stack/routing, matching
	// how virsh/ssh are shimmed at the process level rather than in Go.
	dialReachable func(ctx context.Context, addr string, timeout time.Duration) bool

	// grantLibvirtQEMUOverlayAccess gives libvirt's QEMU account access to the
	// private VM directory, overlay, and cloud-init ISO before virsh starts it.
	// It is a field so unit tests can replace the host ACL operation deterministically.
	grantLibvirtQEMUOverlayAccess func(ctx context.Context, path string) error

	// dropFacts removes the Ansible fact-cache entries of the given
	// inventory host names from the cache ansible.cfg resolves and from
	// the one `pilot deploy` reads under stateDir (factcache.DropAll).
	// Up calls it before creating anything, teardown after removing
	// the VM and Rollback (so Reset too) after reverting a snapshot, so a
	// VM recreated under a name used within the cache timeout, or put
	// back to an earlier state, never gets facts of the machine it no
	// longer is. A field so tests can record the calls.
	dropFacts func(ctx context.Context, hosts []string) error

	// progress receives the manager's progress lines (image download and
	// customization, virt-customize's own stdout). nil is os.Stdout, read at
	// write time. A remote vm-target worker points it at stderr: its stdout
	// carries only the JSON response (remote vm-target spec §4.4).
	progress io.Writer

	// Tunables — real defaults in NewManager; tests shrink them so the
	// boot/ssh polling loops return immediately against shims.
	bootTimeout  time.Duration
	sshTimeout   time.Duration
	pollInterval time.Duration
}

// defaultDropFacts is what NewManager wires into Manager.dropFacts, bound
// to the manager's stateDir. That directory is the pilot data dir
// (resolveStateDir in cmd/pilot/cmd), which is where deploy keeps its fact
// cache, so a lifecycle command and a later deploy of the same data dir see
// the same cache. The package tests replace it in TestMain so no test reads
// or cleans the fact cache of the machine running them.
var defaultDropFacts = factcache.Dropper

// NewManager constructs a Manager. stateDir holds the json metadata
// (docker-targets.json sibling: vm-targets.json). vmDir is where the
// qcow2 overlays / seed ISOs live — it must be readable+writable by the
// libvirt qemu process, so it defaults to a libvirt-friendly location
// rather than under $HOME.
func NewManager(stateDir, vmDir string) (*Manager, error) {
	if stateDir == "" {
		return nil, errors.New("vmtarget: stateDir is required")
	}
	if vmDir == "" {
		vmDir = "/var/lib/libvirt/images/pilot"
	}
	store, err := statefile.New[Target](stateDir, "vm-targets.json", stateVersion, "vmtarget")
	if err != nil {
		return nil, err
	}
	return &Manager{
		stateDir:                      stateDir,
		store:                         store,
		vmDir:                         vmDir,
		now:                           time.Now,
		dialReachable:                 realDialReachable,
		grantLibvirtQEMUOverlayAccess: grantLibvirtQEMUOverlayAccess,
		dropFacts:                     defaultDropFacts(stateDir),
		bootTimeout:                   3 * time.Minute,
		sshTimeout:                    2 * time.Minute,
		pollInterval:                  2 * time.Second,
	}, nil
}

// SetProgress sets where the manager writes its progress lines; nil
// restores the default, os.Stdout. Set it before the manager is used:
// it is configuration of the manager, not a per-call option.
func (m *Manager) SetProgress(w io.Writer) { m.progress = w }

// progressWriter is the writer progress lines go to.
func (m *Manager) progressWriter() io.Writer {
	if m.progress != nil {
		return m.progress
	}
	return os.Stdout
}

// ---- state load/save (atomic; mirrors dockertarget) -----------------------

// load/save delegate persistence to the shared, tested statefile.Store
// (atomic write + version check). The local *state shape is kept so the
// rest of the package (Up/Down/Get/List) is untouched.
func (m *Manager) load() (*state, error) {
	targets, err := m.store.Load()
	if err != nil {
		return nil, err
	}
	return &state{Version: stateVersion, Targets: targets}, nil
}

// NOTE: there is deliberately no matching save(*state) helper anymore —
// re-saving a previously-loaded snapshot is exactly the last-writer-wins
// bug this package was bitten by. All writes go through m.store.Mutate.

// ---- external command seams -----------------------------------------------

// ErrNotFound matches (errors.Is) the error of an operation on a name that
// has no target in state. A remote vm-target worker reports it as its own
// kind, so the controller can tell "no such VM" from a failure.
var ErrNotFound = errors.New("vmtarget: no such target")

// notFoundError keeps the message these errors always had and matches
// ErrNotFound.
type notFoundError struct{ name, suffix string }

func (e *notFoundError) Error() string {
	return fmt.Sprintf("vmtarget: no target named %q%s", e.name, e.suffix)
}

func (e *notFoundError) Is(target error) bool { return target == ErrNotFound }

// CommandResult is the outcome of a command run in the guest (Exec,
// ExecStdin): its output and exit code. A non-zero ExitCode is the guest
// command's own failure, not an error of the call.
type CommandResult = cmdResult

type cmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// run executes a binary identified by an env-overridable name. The env
// override lets tests point each tool at a shim and lets power users
// pick alternative binaries. timeout bounds a single call.
func run(ctx context.Context, envKey, dflt string, timeout time.Duration, args ...string) (*cmdResult, error) {
	return runIO(ctx, envKey, dflt, timeout, nil, args...)
}

// runIO is run with an optional stdin. When stdin is non-nil it is wired to
// the child process (used by Exec to forward a piped stdin — e.g. a password
// piped into `kinit` on the target). All other callers pass nil.
func runIO(ctx context.Context, envKey, dflt string, timeout time.Duration, stdin io.Reader, args ...string) (*cmdResult, error) {
	bin := os.Getenv(envKey)
	if bin == "" {
		bin = dflt
	}
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(c, bin, args...)
	if envKey == "PILOT_VIRSH_BIN" {
		// vm-target owns system-level libvirt domains and DHCP reservations.
		// Never let an ambient virsh default URI silently switch it to a
		// per-user session connection, where the same network/domain names may
		// not exist.
		//
		// virsh reads VIRSH_DEFAULT_CONNECT_URI before LIBVIRT_DEFAULT_URI
		// (real capture), so an inherited one would still win: drop it.
		cmd.Env = virshEnv(os.Environ())
	}
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := &cmdResult{Stdout: stdout.String(), Stderr: stderr.String()}
	if exitErr, ok := err.(*exec.ExitError); ok {
		res.ExitCode = exitErr.ExitCode()
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("%s %s: %w", bin, strings.Join(args, " "), err)
	}
	return res, nil
}

// virshEnv is env as vm-target's virsh runs in it: no inherited
// VIRSH_DEFAULT_CONNECT_URI, and the system connection.
func virshEnv(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "VIRSH_DEFAULT_CONNECT_URI=") || strings.HasPrefix(kv, "LIBVIRT_DEFAULT_URI=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "LIBVIRT_DEFAULT_URI=qemu:///system")
}

func (m *Manager) virsh(ctx context.Context, args ...string) (*cmdResult, error) {
	return m.virshWithTimeout(ctx, 60*time.Second, args...)
}

// virshWithTimeout is virsh with a caller-chosen deadline. Most virsh calls
// are quick queries (60s is ample), but a running-VM snapshot/rollback also
// dumps/restores the full guest RAM to disk, which for a multi-GB VM on slow
// storage routinely exceeds 60s. Killing virsh mid-snapshot leaves the
// snapshot half-done server-side while the CLI reports a bogus (empty-stderr,
// non-zero) failure — so those operations pass a generous budget instead.
func (m *Manager) virshWithTimeout(ctx context.Context, timeout time.Duration, args ...string) (*cmdResult, error) {
	return run(ctx, "PILOT_VIRSH_BIN", "virsh", timeout, args...)
}

// snapshotOpTimeout bounds a running-VM snapshot/rollback (includes the guest
// RAM dump/restore). Deliberately large: the failure mode it prevents (SIGKILL
// mid-snapshot) is far worse than waiting.
const snapshotOpTimeout = 5 * time.Minute

func (m *Manager) qemuImg(ctx context.Context, args ...string) (*cmdResult, error) {
	return run(ctx, "PILOT_QEMU_IMG_BIN", "qemu-img", 5*time.Minute, args...)
}

func (m *Manager) cloudLocalds(ctx context.Context, args ...string) (*cmdResult, error) {
	return run(ctx, "PILOT_CLOUD_LOCALDS_BIN", "cloud-localds", 60*time.Second, args...)
}

// grantLibvirtQEMUOverlayAccess grants the local libvirt QEMU service account
// only the access a freshly created domain needs: traverse its private
// directory, write its overlay, and read its cloud-init ISO. Ubuntu commonly
// uses libvirt-qemu; Fedora-family systems commonly use qemu. The caller owns
// these artifacts, so setting POSIX ACLs needs no privileged helper.
func grantLibvirtQEMUOverlayAccess(ctx context.Context, overlayPath string) error {
	dir := filepath.Dir(overlayPath)
	seedPath := filepath.Join(dir, "seed.iso")
	for _, account := range []string{"libvirt-qemu", "qemu"} {
		if _, err := user.Lookup(account); err != nil {
			continue
		}
		for _, acl := range []struct {
			path string
			rule string
			what string
		}{
			{dir, "u:" + account + ":x", "VM directory"},
			{overlayPath, "u:" + account + ":rw", "overlay"},
			{seedPath, "u:" + account + ":r", "cloud-init ISO"},
		} {
			res, err := run(ctx, "PILOT_SETFACL_BIN", "setfacl", 60*time.Second, "-m", acl.rule, acl.path)
			if err != nil {
				return fmt.Errorf("vmtarget: grant QEMU %s ACL: %w", acl.what, err)
			}
			if res.ExitCode != 0 {
				return fmt.Errorf("vmtarget: grant QEMU %s ACL: %s", acl.what, res.Stderr)
			}
		}
		return nil
	}
	return errors.New("vmtarget: cannot find a local libvirt QEMU account (tried libvirt-qemu, qemu)")
}

func (m *Manager) sshKeygen(ctx context.Context, args ...string) (*cmdResult, error) {
	return run(ctx, "PILOT_SSH_KEYGEN_BIN", "ssh-keygen", 30*time.Second, args...)
}

func (m *Manager) ssh(ctx context.Context, t *Target, argv []string, stdin io.Reader) (*cmdResult, error) {
	args := SSHBaseArgs(t)
	// ssh flattens all command arguments into a SINGLE space-joined string
	// that the remote LOGIN SHELL re-parses. Appending argv unquoted
	// therefore corrupts any element containing spaces or shell metachars —
	// e.g. `sh -c "echo a | tee f"` arrives at the remote as
	// `sh -c echo a | tee f`, i.e. `sh -c echo` piped into `tee`. Shell-quote
	// each element and join so the remote shell reconstructs the exact argv
	// the caller passed (this is what makes `sh -c "<multi word>"` work).
	args = append(args, shellJoinArgv(argv))
	return runIO(ctx, "PILOT_SSH_BIN", "ssh", 60*time.Second, stdin, args...)
}

// shellJoinArgv renders argv into one POSIX-sh command string that a remote
// shell will re-split into exactly argv. See ssh() for why this is required.
func shellJoinArgv(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = shellQuoteArg(a)
	}
	return strings.Join(parts, " ")
}

// shellQuoteArg single-quotes s if it contains anything outside a
// conservative "safe" set, so the remote shell treats it as one literal
// argument. Safe args (plain flags/paths) pass through unquoted to keep
// logs readable. Embedded single quotes are escaped the POSIX way ('\”).
func shellQuoteArg(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		switch r {
		case '-', '_', '/', '.', ':', '=', '@', ',', '+':
			continue
		}
		safe = false
		break
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// SSHBaseArgs are the connection flags shared by Exec and readiness
// probing, exported so the CLI's `vm-target ssh` / `shell`
// subcommands can build the same argv (with `-tt` for PTY on top)
// without re-listing every flag here. Host-key checking is disabled
// because the VM is disposable and its host key changes on every
// recreate — the security tradeoff is intentional for throwaway test
// targets (mirrors the docker-target stance of not caring about
// target hardening).
func SSHBaseArgs(t *Target) []string {
	if t.Conn != nil {
		args := append([]string{"-i", t.KeyPath}, t.Conn.commonArgs()...)
		return append(args,
			"-o", "ConnectTimeout=20",
			"-o", "BatchMode=yes",
			"-p", fmt.Sprintf("%d", t.SSHPort),
			fmt.Sprintf("%s@%s", t.SSHUser, t.IP),
		)
	}
	return []string{
		"-i", t.KeyPath,
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=5",
		"-o", "BatchMode=yes",
		"-p", fmt.Sprintf("%d", t.SSHPort),
		fmt.Sprintf("%s@%s", t.SSHUser, t.IP),
	}
}

// ---- Up -------------------------------------------------------------------

// Up provisions a new VM target and blocks until it has a DHCP lease and
// answers SSH. On any failure after the domain is defined, it tears the
// half-built target down so we never leak a domain or disk.
// CleanSnapshotTag is the libvirt snapshot tag captured automatically at
// the end of a successful Up. `vm-target reset` reverts to it, giving the
// dev/test loop a seconds-fast return to a pristine, freshly-booted VM
// instead of a full down/up reprovision.
const CleanSnapshotTag = "clean"

// DefaultDiskGB is the root disk size used when Options.DiskGB is 0. Cloud
// images ship a small virtual size (~2-4 GiB); 30 GiB gives apply/verify
// runs headroom for packages, pulled container images, and logs without the
// user having to think about it.
const DefaultDiskGB = 30

// DefaultVCPUs is the vCPU count used when Options.VCPUs is 0.
const DefaultVCPUs = 2

// DefaultMemoryMB is the memory size used when Options.MemoryMB is 0.
const DefaultMemoryMB = 2048

func (m *Manager) Up(ctx context.Context, opt Options) (_ *Target, upErr error) {
	if opt.Services != nil {
		if err := opt.Services.Validate(); err != nil {
			return nil, err
		}
	}
	if opt.Name == "" {
		return nil, errors.New("vmtarget: name is required")
	}
	if !validName(opt.Name) {
		return nil, fmt.Errorf("vmtarget: invalid name %q (want [a-zA-Z0-9_.-]+)", opt.Name)
	}
	extraKeys, err := ValidateAuthorizedKeys(opt.ExtraAuthorizedKeys)
	if err != nil {
		return nil, err
	}
	unlockDomain, err := services.LockConsumerDomain(ctx, opt.Name)
	if err != nil {
		return nil, err
	}
	defer unlockDomain()
	baseAbs, err := m.PrepareBaseImage(ctx, opt.BaseImage)
	if err != nil {
		return nil, fmt.Errorf("vmtarget: prepare base image: %w", err)
	}
	baseSHA, hashErr := baseImageSHA256(baseAbs)
	if hashErr != nil {
		slog.Warn("could not hash the base image; evidence will not record its digest", "image", baseAbs, "err", hashErr)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Advisory duplicate check first, for the precise error message when
	// the name belongs to a pilot-owned target (the authoritative,
	// race-closing check is the reservation Mutate below).
	existingTargets, err := m.store.Load()
	if err != nil {
		return nil, err
	}
	for _, existing := range existingTargets {
		if existing.Name == opt.Name {
			return nil, fmt.Errorf("vmtarget: target %q already in state (status=%s); run `pilot vm-target down --name %s` first", opt.Name, existing.Status, opt.Name)
		}
	}
	// Refuse to hijack an unrelated libvirt domain with the same name.
	// Must stay BEFORE the reservation: this failure path must not run
	// any cleanup (a teardown here would destroy the foreign domain).
	// A probe that fails is not "no such domain": refuse (nothing is reserved
	// yet, so there is nothing to clean up).
	existing, lerr := m.lookupDomain(ctx, opt.Name)
	if lerr != nil {
		return nil, fmt.Errorf("vmtarget: cannot tell whether a domain named %q exists: %w", opt.Name, lerr)
	}
	if !existing.Absent {
		return nil, fmt.Errorf("vmtarget: a libvirt domain named %q already exists outside pilot state; pick a different --name or remove it first", opt.Name)
	}
	hosts := dedupeHosts(opt.Name, opt.Hosts)
	// Facts cached for these names belong to whatever had them before.
	// Fail before creating anything if they cannot be dropped: a new VM
	// that Ansible believes has the old one's addresses and OS is worse
	// than no VM.
	if err := m.dropFacts(ctx, hosts); err != nil {
		return nil, fmt.Errorf("vmtarget: drop cached Ansible facts for %v: %w", hosts, err)
	}

	user := opt.SSHUser
	if user == "" {
		user = "root"
	}
	vcpus := opt.VCPUs
	if vcpus == 0 {
		vcpus = DefaultVCPUs
	}
	mem := opt.MemoryMB
	if mem == 0 {
		mem = DefaultMemoryMB
	}
	disk := opt.DiskGB
	if disk == 0 {
		disk = DefaultDiskGB
	}
	network := opt.Network
	if network == "" {
		network = "default"
	}

	dir := filepath.Join(m.vmDir, opt.Name)
	now := m.now()
	tg := &Target{
		Name:            opt.Name,
		BaseImage:       baseAbs,
		BaseImageSHA256: baseSHA,
		Status:          StatusCreating,
		MAC:             macFor(opt.Name),
		SSHUser:         user,
		SSHPort:         22,
		Network:         network,
		VCPUs:           vcpus,
		MemoryMB:        mem,
		DiskGB:          disk,
		Dir:             dir,
		OverlayPath:     filepath.Join(dir, "overlay.qcow2"),
		SeedPath:        filepath.Join(dir, "seed.iso"),
		KeyPath:         filepath.Join(dir, "id_ed25519"),
		Hosts:           hosts,
		CreatedAt:       now,
		StartedAt:       now,
	}
	if err = m.registerServiceConsumer(ctx, tg, opt.Services); err != nil {
		return nil, fmt.Errorf("vmtarget: register service consumer: %w", err)
	}

	// Reserve the name in state BEFORE creating any on-disk or libvirt
	// artifact, under the cross-process lock. This is the authoritative
	// duplicate check: a second concurrent Up of the same name fails
	// right here — before it could define a domain or run a teardown
	// that would destroy the first Up's artifacts (domain name and
	// target dir are both derived from the name, so they'd be shared).
	// It also closes the lost-entry race for DIFFERENT names: every
	// writer re-reads the latest state inside the lock instead of
	// re-persisting a snapshot loaded minutes earlier.
	if err = m.store.Mutate(func(targets []Target) ([]Target, error) {
		for _, existing := range targets {
			if existing.Name == opt.Name {
				return nil, fmt.Errorf("vmtarget: target %q already in state (status=%s); run `pilot vm-target down --name %s` first", opt.Name, existing.Status, opt.Name)
			}
		}
		return append(targets, *tg), nil
	}); err != nil {
		return nil, err
	}

	// From here on, any failure must clean up the on-disk artifacts, any
	// defined domain, AND the reservation above. The cleanup closure
	// references tg (the local build target), NOT the return value —
	// `return nil, err` must not be able to null out what teardown
	// operates on. (err is already in scope from the calls above; the
	// defer captures it.)
	defer func() {
		if err != nil {
			if opt.KeepOnFailure {
				fmt.Fprintf(os.Stderr, "  ⚠ --keep-on-failure is set; preserving VM %q and its state/files for investigation.\n", tg.Name)
				fmt.Fprintf(os.Stderr, "  ⚠ To tear down later, run: pilot vm-target down --name %s\n", tg.Name)
				tg.Status = StatusStopped
				_ = m.store.Mutate(func(targets []Target) ([]Target, error) {
					for i := range targets {
						if targets[i].Name == tg.Name {
							targets[i] = *tg
							return targets, nil
						}
					}
					// Reservation vanished (e.g. a concurrent down);
					// restore the record so the kept artifacts stay
					// discoverable.
					return append(targets, *tg), nil
				})
				return
			}
			if tg.ServiceConsumer != nil {
				if cleanupErr := m.teardownServiceConsumer(ctx, tg); cleanupErr != nil {
					slog.Warn("service consumer cleanup unverified; retaining target and registration", "target", tg.Name, "err", cleanupErr)
					return
				}
			} else if cleanupErr := m.teardownAfterFailedUp(ctx, tg); cleanupErr != nil {
				// libvirt did not confirm the domain is gone: dropping the record
				// would orphan a domain (and, for a remote worker, make `get`
				// answer not_found so the controller deletes its only way to
				// reach it). Keep the record, like the service consumer branch.
				slog.Warn("target cleanup unconfirmed; retaining target in state", "target", tg.Name, "err", cleanupErr)
				upErr = fmt.Errorf("%w; the target %q was kept in state because its cleanup was not confirmed (%w); `vm-target down` removes it", upErr, tg.Name, cleanupErr)
				return
			}
			_ = m.store.Mutate(func(targets []Target) ([]Target, error) {
				out := targets[:0]
				for _, existing := range targets {
					if existing.Name != tg.Name {
						out = append(out, existing)
					}
				}
				return out, nil
			})
		}
	}()

	if err = os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("vmtarget: mkdir target dir: %w", err)
	}
	if err = m.generateKey(ctx, tg); err != nil {
		return nil, err
	}
	var pubKey []byte
	if pubKey, err = os.ReadFile(tg.KeyPath + ".pub"); err != nil {
		return nil, fmt.Errorf("vmtarget: read public key: %w", err)
	}
	if err = m.buildSeed(ctx, tg, string(pubKey), extraKeys, opt.Services); err != nil {
		return nil, err
	}
	if err = m.createOverlay(ctx, tg); err != nil {
		return nil, err
	}
	if m.grantLibvirtQEMUOverlayAccess != nil {
		if err = m.grantLibvirtQEMUOverlayAccess(ctx, tg.OverlayPath); err != nil {
			return nil, err
		}
	}
	reservedIP, err := m.allocateStaticIP(ctx, tg)
	if err != nil {
		return nil, fmt.Errorf("vmtarget: static IP allocation: %w", err)
	}

	// Capture pre-existing DHCP leases for our MAC so waitForIP
	// can ignore them — they're from previous VM runs, not this one.
	preExistingLeases := m.captureLeaseSet(ctx, tg.Network, tg.MAC)

	if err = m.defineAndStart(ctx, tg); err != nil {
		return nil, err
	}
	// Resolve the effective timeouts for THIS call as locals. They must
	// not be written back onto the Manager: the timeout knobs are
	// per-Up options, and mutating m.{ssh,boot}Timeout would leak one
	// call's override onto every later operation that reuses the same
	// Manager (e.g. the agent loop, or a second Up without options).
	bootTimeout := m.bootTimeout
	if opt.BootTimeout > 0 {
		bootTimeout = opt.BootTimeout
	}
	sshTimeout := m.sshTimeout
	if opt.SSHTimeout > 0 {
		sshTimeout = opt.SSHTimeout
	}
	if err = m.waitForIP(ctx, tg, preExistingLeases, bootTimeout, reservedIP); err != nil {
		return nil, err
	}
	if err = m.waitForSSH(ctx, tg, sshTimeout); err != nil {
		return nil, err
	}
	identityErr := m.recordIdentity(ctx, tg)
	if opt.RequireIdentity && (tg.HostKey == "" || tg.DomainUUID == "") {
		// err is the variable the teardown defer above reads (do not shadow
		// it): the target is torn down, or kept under KeepOnFailure.
		if identityErr == nil {
			identityErr = errors.New("no host key or domain UUID")
		}
		err = fmt.Errorf("vmtarget: read the guest host key and the libvirt domain UUID of %q (a remote controller needs both to reach and recognise it): %w", tg.Name, identityErr)
		return nil, err
	}
	tg.Status = StatusRunning

	// Promote the reservation to the final record — again under the
	// cross-process lock, on the FRESH state (never the snapshot from the
	// top of Up).
	if err = m.store.Mutate(func(targets []Target) ([]Target, error) {
		for i := range targets {
			if targets[i].Name == tg.Name {
				targets[i] = *tg
				return targets, nil
			}
		}
		// Reservation vanished mid-create (concurrent down): re-add
		// rather than lose a running domain's record.
		return append(targets, *tg), nil
	}); err != nil {
		return nil, err
	}

	// Capture a "clean" checkpoint of the freshly-booted VM so the
	// dev/test loop can reset to a pristine state in seconds
	// (`vm-target reset`) instead of paying a full down/up reprovision.
	// A running-domain snapshot includes RAM, so a later revert returns
	// an already-booted VM — no re-wait for DHCP/SSH. Best-effort: a
	// failure here must NOT null out the named err (that would trigger
	// the teardown defer and destroy an otherwise-healthy target).
	if snapRes, snapErr := m.virsh(ctx, "snapshot-create-as", tg.Name, CleanSnapshotTag); snapErr != nil || (snapRes != nil && snapRes.ExitCode != 0) {
		detail := ""
		if snapErr != nil {
			detail = snapErr.Error()
		} else {
			detail = snapRes.Stderr
		}
		fmt.Fprintf(os.Stderr, "  ⚠ %s: could not create %q snapshot (%s); `vm-target reset` unavailable until you snapshot manually\n", tg.Name, CleanSnapshotTag, strings.TrimSpace(detail))
	}
	return tg, nil
}

// generateKey writes an ephemeral ed25519 keypair into the target dir.
// Removes any pre-existing key first so ssh-keygen never sees an "Overwrite (y/n)?"
// prompt (which would fail in non-interactive contexts).
func (m *Manager) generateKey(ctx context.Context, t *Target) error {
	// Remove existing key so ssh-keygen never prompts for overwrite.
	_ = os.Remove(t.KeyPath)
	_ = os.Remove(t.KeyPath + ".pub")
	res, err := m.sshKeygen(ctx, "-t", "ed25519", "-N", "", "-q", "-f", t.KeyPath, "-C", "pilot-vm-target:"+t.Name)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("vmtarget: ssh-keygen failed: %s", res.Stderr)
	}
	return nil
}

// buildSeed writes cloud-init user-data + meta-data and packs them into
// a NoCloud seed ISO. Provisioning is fully declarative: the only thing
// injected is the SSH public key (authorised for the login user) and the
// hostname.
func (m *Manager) buildSeed(ctx context.Context, t *Target, pubKey string, extraKeys []string, services *ServiceBootstrap) error {
	userData, err := renderUserData(t, pubKey, extraKeys, services)
	if err != nil {
		return fmt.Errorf("vmtarget: render user-data: %w", err)
	}
	metaData := fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", t.Name, t.Name)

	udPath := filepath.Join(t.Dir, "user-data")
	mdPath := filepath.Join(t.Dir, "meta-data")
	if err := os.WriteFile(udPath, []byte(userData), 0o644); err != nil {
		return fmt.Errorf("vmtarget: write user-data: %w", err)
	}
	if err := os.WriteFile(mdPath, []byte(metaData), 0o644); err != nil {
		return fmt.Errorf("vmtarget: write meta-data: %w", err)
	}
	res, err := m.cloudLocalds(ctx, t.SeedPath, udPath, mdPath)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("vmtarget: cloud-localds failed: %s", res.Stderr)
	}
	return nil
}

// renderUserData produces the cloud-config that authorises the SSH key
// (and any validated extra keys) for the login user. For root we both flip
// disable_root off and write the keys directly, so cloud images with varied
// root policies all work. Without extra keys the output is what it always
// was.
func renderUserData(t *Target, pubKey string, extraKeys []string, services *ServiceBootstrap) (string, error) {
	keys := append([]string{strings.TrimSpace(pubKey)}, extraKeys...)
	var sb strings.Builder
	sb.WriteString("#cloud-config\n")
	fmt.Fprintf(&sb, "hostname: %s\n", t.Name)
	sb.WriteString("preserve_hostname: false\n")
	sb.WriteString("ssh_pwauth: false\n")
	if t.SSHUser == "root" {
		sb.WriteString("disable_root: false\n")
		sb.WriteString("users:\n")
		sb.WriteString("  - name: root\n")
		sb.WriteString("    lock_passwd: true\n")
		sb.WriteString("    ssh_authorized_keys:\n")
		for _, k := range keys {
			fmt.Fprintf(&sb, "      - %s\n", k)
		}
		// Belt and suspenders for images that ignore the users: block
		// for root.
		sb.WriteString("write_files:\n")
		sb.WriteString("  - path: /root/.ssh/authorized_keys\n")
		sb.WriteString("    permissions: '0600'\n")
		sb.WriteString("    content: |\n")
		for _, k := range keys {
			fmt.Fprintf(&sb, "      %s\n", k)
		}
	} else {
		sb.WriteString("users:\n")
		fmt.Fprintf(&sb, "  - name: %s\n", t.SSHUser)
		sb.WriteString("    sudo: ALL=(ALL) NOPASSWD:ALL\n")
		sb.WriteString("    groups: [sudo, wheel]\n")
		sb.WriteString("    shell: /bin/bash\n")
		sb.WriteString("    ssh_authorized_keys:\n")
		for _, k := range keys {
			fmt.Fprintf(&sb, "      - %s\n", k)
		}
	}
	if services != nil {
		fragment, err := services.RenderCloudInit()
		if err != nil {
			return "", err
		}
		if t.SSHUser != "root" {
			// The root branch already opened write_files for authorized_keys.
			sb.WriteString("write_files:\n")
		}
		if t.SSHUser == "root" {
			fragment = strings.TrimPrefix(fragment, "write_files:\n")
		}
		sb.WriteString(fragment)
	}
	return sb.String(), nil
}

// createOverlay creates the per-target qcow2 overlay backed by the
// immutable base image. All writes land here; the base is never touched.
func (m *Manager) createOverlay(ctx context.Context, t *Target) error {
	args := []string{"create", "-f", "qcow2", "-b", t.BaseImage, "-F", "qcow2", t.OverlayPath}
	// A non-zero DiskGB sizes the overlay larger than the (small) base
	// image's virtual size. qemu-img refuses a size smaller than the
	// backing file, so a too-small request surfaces as a clear error here
	// rather than a silent truncation.
	if t.DiskGB > 0 {
		args = append(args, fmt.Sprintf("%dG", t.DiskGB))
	}
	res, err := m.qemuImg(ctx, args...)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 && t.DiskGB > 0 && backingUnreadable(t.BaseImage) {
		// libvirt's DAC driver hands every image of a running domain's
		// backing chain to its qemu account (mode 0600) and does not
		// always give it back (seen on Ubuntu 24.04 hosts), so qemu-img,
		// running as this user, cannot open the backing file to read its
		// size. -u skips that read: the size is given, and qemu, which
		// owns the file, opens it at boot. What -u gives up is the check
		// that the size is not below the backing image's.
		fmt.Fprintf(m.progressWriter(), "warning: the base image %s is not readable by this user (libvirt owns it); creating the overlay without reading it\n", t.BaseImage)
		unsafe := append([]string{"create", "-u"}, args[1:]...)
		if res, err = m.qemuImg(ctx, unsafe...); err != nil {
			return err
		}
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("vmtarget: qemu-img create overlay failed: %s", res.Stderr)
	}
	return nil
}

// backingUnreadable reports whether this user is denied reading path.
func backingUnreadable(path string) bool {
	f, err := os.Open(path)
	if err == nil {
		_ = f.Close()
		return false
	}
	return errors.Is(err, os.ErrPermission)
}

// defineAndStart writes the domain XML, defines it persistently, then
// starts it. We define (not create-transient) so status/snapshot queries
// have a stable domain to talk to.
func (m *Manager) defineAndStart(ctx context.Context, t *Target) error {
	xml := renderDomainXML(t)
	xmlPath := filepath.Join(t.Dir, "domain.xml")
	if err := os.WriteFile(xmlPath, []byte(xml), 0o644); err != nil {
		return fmt.Errorf("vmtarget: write domain xml: %w", err)
	}
	if res, err := m.virsh(ctx, "define", xmlPath); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("vmtarget: virsh define failed: %s", res.Stderr)
	}
	if res, err := m.virsh(ctx, "start", t.Name); err != nil {
		return err
	} else if res.ExitCode != 0 {
		return fmt.Errorf("vmtarget: virsh start failed: %s", res.Stderr)
	}
	return nil
}

// waitForIP waits for the VM to acquire an IP address. We use
// domifaddr (which queries the live kernel ARP table) as the primary
// source, since it immediately reflects the IP the VM is actually using.
// net-dhcp-leases is only used as a fallback to detect stale leases.
//
// This two-source approach fixes the "DHCP table shows old lease" bug:
// - domifaddr always shows the current IP from the kernel ARP table
// - net-dhcp-leases may show stale leases from previous VM runs
//
// reservedIP is the static DHCP host reservation Up already made for this
// exact MAC (allocateStaticIP) — a real bug (minimal-poc-architecture.md
// runbook, "Real bug #12"): a static-host reservation does not always
// produce a dynamic net-dhcp-leases entry, and domifaddr's ARP-table
// source can also lag, so a VM that has genuinely booted and is reachable
// could still stall here for the full bootTimeout with both sources
// silent. When both come up empty on an iteration, we additionally try a
// short, bounded TCP dial to reservedIP:t.SSHPort as independent evidence
// the VM is actually up and using that address (not merely "we configured
// a reservation") — this is the same signal waitForSSH itself relies on
// next, just checked earlier and without shelling out to the (in tests,
// unconditionally-succeeding) ssh binary. A genuinely stuck VM still times
// out normally: nothing is listening on reservedIP, so the dial fails too.
//
// Bounded by bootTimeout (passed in so a per-Up override does not have to
// mutate shared Manager state). Progress is reported to stderr.
func (m *Manager) waitForIP(ctx context.Context, t *Target, preExisting map[string]time.Time, bootTimeout time.Duration, reservedIP string) error {
	deadline := m.now().Add(bootTimeout)
	var lastDetail string
	lastReport := m.now()

	for {
		// Primary: try domifaddr first (kernel ARP, always current).
		ips, err := m.getIPsFromDomifaddr(ctx, t.Name)
		if err == nil && len(ips) > 0 {
			var validIP string
			var leasesOut string
			for _, ip := range ips {
				preExp, exists := preExisting[ip]
				if !exists {
					validIP = ip
					break
				}
				// It exists in preExisting. Let's check if the lease has been renewed.
				if leasesOut == "" {
					res, lerr := m.virsh(ctx, "net-dhcp-leases", t.Network)
					if lerr == nil && res.ExitCode == 0 {
						leasesOut = res.Stdout
					}
				}
				if leasesOut != "" {
					if currentExp, ok := ipLeaseExpiry(leasesOut, t.MAC, ip); ok {
						if !currentExp.Equal(preExp) {
							validIP = ip
							break
						}
					}
				}
			}
			if validIP != "" {
				t.IP = validIP
				return nil
			}
			lastDetail = "no new or renewed IP in domifaddr yet"
		} else if err != nil {
			lastDetail = err.Error()
		} else {
			lastDetail = "no IP in domifaddr yet"
		}

		// Fallback: check net-dhcp-leases for a fresh lease.
		//
		// MAC-strict: we accept ONLY a lease whose MAC is ours. We must
		// never fall back to "the latest lease overall" here: on a shared
		// network vm2 boots while vm1 already holds a lease, and an
		// any-lease fallback would hand vm2 vm1's IP during the window
		// before vm2 has DHCPed. Since Up allocates a static reservation
		// for our exact MAC before boot, our lease is guaranteed to appear
		// under our MAC once the VM leases — there is no legitimate reason
		// to accept some other VM's address.
		res, err := m.virsh(ctx, "net-dhcp-leases", t.Network)
		if err == nil && res.ExitCode == 0 {
			dhcpIP, expiry := macLeaseInfo(res.Stdout, t.MAC)
			if dhcpIP != "" {
				preExp, ok := preExisting[dhcpIP]
				if !ok || !expiry.Equal(preExp) {
					t.IP = dhcpIP
					return nil
				}
				lastDetail = fmt.Sprintf("stale pre-existing lease %s (exp %s), waiting for renewal", dhcpIP, expiry.Format("15:04:05"))
			} else {
				lastDetail = fmt.Sprintf("no active lease for MAC %s yet", t.MAC)
			}
		}

		// Last resort: neither domifaddr nor net-dhcp-leases has any
		// evidence for our MAC this iteration. reservedIP is the static
		// DHCP host reservation Up already made for this exact MAC, so it
		// is the only address dnsmasq will ever hand this VM — but we
		// still require real, independent proof the VM is up and using it
		// (a short TCP dial to its SSH port) rather than trusting the
		// reservation alone, so a genuinely stuck/dead VM still times out
		// below exactly as before.
		if reservedIP != "" && m.dialReachable(ctx, net.JoinHostPort(reservedIP, fmt.Sprintf("%d", t.SSHPort)), 500*time.Millisecond) {
			t.IP = reservedIP
			return nil
		}

		if m.now().After(deadline) {
			tail := ""
			if lastDetail != "" {
				tail = fmt.Sprintf("; last: %s", lastDetail)
			}
			return fmt.Errorf("vmtarget: timed out waiting for %q to acquire an IP (waited %s)%s", t.Name, bootTimeout, tail)
		}
		// Periodic progress.
		if m.now().Sub(lastReport) >= 10*time.Second {
			elapsed := m.now().Sub(deadline.Add(-bootTimeout)).Round(time.Second)
			suffix := ""
			if lastDetail != "" {
				suffix = fmt.Sprintf("  (%s)", lastDetail)
			}
			fmt.Fprintf(os.Stderr, "  … %s waiting for IP (elapsed %s)%s\n", t.Name, elapsed, suffix)
			lastReport = m.now()
		}
		if err := sleep(ctx, m.pollInterval); err != nil {
			return err
		}
	}
}

// getIPsFromDomifaddr runs "virsh domifaddr <name>" and returns all IPv4
// addresses found in the output. Returns an error only on virsh failure.
func (m *Manager) getIPsFromDomifaddr(ctx context.Context, name string) ([]string, error) {
	res, err := m.virsh(ctx, "domifaddr", name)
	if err != nil {
		return nil, fmt.Errorf("domifaddr: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("domifaddr exit %d: %s", res.ExitCode, res.Stderr)
	}
	lines := strings.Split(res.Stdout, "\n")
	var ips []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		ip := ipv4CIDR.FindString(line)
		if ip == "" {
			continue
		}
		if idx := strings.Index(ip, "/"); idx >= 0 {
			ip = ip[:idx]
		}
		ips = append(ips, ip)
	}
	return ips, nil
}

// realDialReachable is the production implementation of Manager.dialReachable.
func realDialReachable(ctx context.Context, addr string, timeout time.Duration) bool {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := net.Dialer{}
	conn, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// ipLeaseExpiry parses net-dhcp-leases output and returns the lease expiry time for a specific MAC and IP.
func ipLeaseExpiry(out, mac, ip string) (time.Time, bool) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, mac) || !strings.Contains(line, ip) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		exp, err := time.Parse("2006-01-02 15:04:05", fields[0]+" "+fields[1])
		if err == nil {
			return exp, true
		}
	}
	return time.Time{}, false
}

// waitForSSH blocks until the VM answers SSH with the injected key, i.e.
// cloud-init has applied the key and sshd is up. Bounded by sshTimeout
// (passed in so a per-Up override does not have to mutate shared Manager
// state). Progress and the last diagnostic are reported to stderr.
func (m *Manager) waitForSSH(ctx context.Context, t *Target, sshTimeout time.Duration) error {
	deadline := m.now().Add(sshTimeout)
	var lastDetail string
	lastReport := m.now()
	for {
		res, err := m.ssh(ctx, t, []string{"true"}, nil)
		if err == nil && res.ExitCode == 0 {
			return nil
		}
		// Capture the last meaningful diagnostic.
		if err != nil {
			lastDetail = err.Error()
		} else if res.ExitCode != 0 {
			detail := strings.TrimSpace(res.Stderr)
			if detail == "" {
				detail = fmt.Sprintf("exit code %d (no stderr)", res.ExitCode)
			}
			lastDetail = detail
		}
		if m.now().After(deadline) {
			tail := ""
			if lastDetail != "" {
				tail = fmt.Sprintf("; last: %s", lastDetail)
			}
			return fmt.Errorf("vmtarget: timed out waiting for %q to answer SSH at %s (waited %s)%s", t.Name, t.IP, sshTimeout, tail)
		}
		// Periodic progress.
		if m.now().Sub(lastReport) >= 10*time.Second {
			elapsed := m.now().Sub(deadline.Add(-sshTimeout)).Round(time.Second)
			suffix := ""
			if lastDetail != "" {
				suffix = fmt.Sprintf("  (%s)", lastDetail)
			}
			fmt.Fprintf(os.Stderr, "  … %s waiting for SSH at %s (elapsed %s)%s\n", t.Name, t.IP, elapsed, suffix)
			lastReport = m.now()
		}
		if err := sleep(ctx, m.pollInterval); err != nil {
			return err
		}
	}
}

// teardownAfterFailedUp is teardown for Up's failure path: it asks libvirt
// about the domain first.
func (m *Manager) teardownAfterFailedUp(ctx context.Context, t *Target) error {
	l, err := m.lookupDomain(ctx, t.Name)
	if err != nil {
		return err
	}
	return m.teardown(ctx, t, l)
}

// teardown removes the domain l describes and then t's on-disk artifacts. It
// returns an error, and removes nothing else, unless libvirt confirms the
// domain is gone: destroy and undefine act on the domain's UUID (a domain
// recreated under the name in between is not touched), their own exit codes are
// not trusted (undefine of a running domain succeeds and leaves it transient),
// and libvirt is asked again afterwards. Used both by Down and by Up's failure
// path; l is the lookup the caller made before acting.
func (m *Manager) teardown(ctx context.Context, t *Target, l domainLookup) error {
	if !l.Absent {
		destroy, derr := m.virsh(ctx, "destroy", l.UUID) // "not running" is fine
		// undefine MUST clear snapshot (and managed-save / nvram) metadata,
		// or libvirt refuses to undefine any domain that has ever been
		// snapshotted — leaving a dangling defined domain pointing at a disk
		// we are about to delete. The internal qcow2 snapshots live inside
		// the overlay, which RemoveAll below discards anyway.
		undefine, uerr := m.virsh(ctx, "undefine", l.UUID,
			"--snapshots-metadata", "--managed-save", "--nvram")
		after, err := m.lookupDomain(ctx, t.Name)
		if err != nil {
			return fmt.Errorf("vmtarget: could not confirm the domain %q is gone; nothing else was removed: %w", t.Name, err)
		}
		if !after.Absent {
			return fmt.Errorf("vmtarget: the domain %q still exists after destroy and undefine; nothing else was removed (%s; %s)",
				t.Name, virshOutcome("destroy", destroy, derr), virshOutcome("undefine", undefine, uerr))
		}
	}
	m.cleanupTargetArtifacts(ctx, t)
	return nil
}

func (m *Manager) cleanupTargetArtifacts(ctx context.Context, t *Target) {
	if err := m.removeStaticIP(ctx, t); err != nil {
		slog.Warn("failed to remove static IP reservation", "target", t.Name, "err", err)
	}
	if t.Dir != "" {
		_ = os.RemoveAll(t.Dir)
	}
	if err := sshcontrol.Remove(t.ControlDir()); err != nil {
		slog.Warn("failed to remove SSH control directory", "target", t.Name, "err", err)
	}
	// Best effort here: if the cache cannot be cleaned now, the next Up of
	// the same name refuses to start until it can.
	if err := m.dropFacts(ctx, t.inventoryNames()); err != nil {
		slog.Warn("failed to drop cached Ansible facts", "target", t.Name, "err", err)
	}
}

// ---- Down -----------------------------------------------------------------

// Down destroys the VM, undefines the domain, removes the per-target
// artifacts, and drops the state record. It is idempotent for a CONFIRMED
// absence: a target whose domain libvirt positively reports gone still has
// its state cleaned and returns nil, and an unknown name is treated as
// already torn down rather than an error — retried teardown loops
// (topology down, ephemeral cleanup) must not fail just because a prior pass
// already removed the record. It is not idempotent for "libvirt could not
// answer": that is ErrDomainUnknown and nothing is removed, because the domain
// may still exist. Callers that need to surface a typo'd name (the
// single-target `vm-target down` CLI command) check existence themselves
// before calling Down.
func (m *Manager) Down(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("vmtarget: name is required")
	}
	unlockDomain, err := services.LockConsumerDomain(ctx, name)
	if err != nil {
		return err
	}
	defer unlockDomain()
	m.mu.Lock()
	defer m.mu.Unlock()

	targets, err := m.store.Load()
	if err != nil {
		return err
	}
	var found *Target
	for i := range targets {
		if targets[i].Name == name {
			found = &targets[i]
			break
		}
	}
	if found == nil {
		// Idempotent: a target that was already removed is already gone.
		return nil
	}
	// Teardown happens OUTSIDE the state lock (it can take minutes for a
	// running domain); the record is then dropped under the lock via
	// Mutate so a concurrent writer's entries are never clobbered. If the
	// record vanished in between (a racing Down), removal is a no-op.
	// The record goes only after libvirt confirmed the domain is gone: a
	// lookup that fails (ErrDomainUnknown) or a domain that survives teardown
	// leaves the record, the target dir and the DHCP reservation in place.
	if found.ServiceConsumer != nil {
		if err := m.checkDomainUUID(ctx, found); err != nil {
			return err
		}
		if err := m.teardownServiceConsumer(ctx, found); err != nil {
			return err
		}
	} else {
		l, err := m.lookupDomain(ctx, found.Name)
		if err != nil {
			return err
		}
		if err := uuidMismatchFor(found, l); err != nil {
			return err
		}
		if err := m.teardown(ctx, found, l); err != nil {
			return err
		}
	}
	return m.store.Mutate(func(targets []Target) ([]Target, error) {
		out := targets[:0]
		for _, t := range targets {
			if t.Name != name {
				out = append(out, t)
			}
		}
		return out, nil
	})
}

// ---- Get / List -----------------------------------------------------------

func (m *Manager) Get(ctx context.Context, name string) (*Target, error) {
	if name == "" {
		return nil, errors.New("vmtarget: name is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return nil, err
	}
	for _, t := range s.Targets {
		if t.Name == name {
			live := t
			live.Status = m.refreshStatus(ctx, t)
			return &live, nil
		}
	}
	return nil, &notFoundError{name: name}
}

func (m *Manager) List(ctx context.Context) ([]Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return nil, err
	}
	out := make([]Target, 0, len(s.Targets))
	for _, t := range s.Targets {
		live := t
		live.Status = m.refreshStatus(ctx, t)
		out = append(out, live)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// refreshStatus is only safe with m.mu held. `virsh domstate` reports
// "running" / "shut off" / etc; anything we can't read is Missing.
func (m *Manager) refreshStatus(ctx context.Context, t Target) Status {
	res, err := m.virsh(ctx, "domstate", t.Name)
	if err != nil || res.ExitCode != 0 {
		// A reservation's domain legitimately doesn't exist yet — keep
		// reporting "creating" (an in-flight or crashed Up), not
		// "missing".
		if t.Status == StatusCreating {
			return StatusCreating
		}
		return StatusMissing
	}
	switch strings.TrimSpace(strings.ToLower(res.Stdout)) {
	case "running":
		return StatusRunning
	case "shut off", "shutoff", "crashed", "paused", "pmsuspended":
		return StatusStopped
	default:
		return StatusMissing
	}
}

// ---- Exec -----------------------------------------------------------------

// Exec runs argv inside the VM over SSH. No LOCAL host shell is involved
// (matches dockertarget's no-shell contract), but argv is shell-quoted so the
// REMOTE shell reconstructs it faithfully — so `sh -c "<multi word cmd>"`
// works as written. For a piped stdin (e.g. a password into `kinit`), use
// ExecStdin.
func (m *Manager) Exec(ctx context.Context, name string, argv []string) (*cmdResult, error) {
	return m.ExecStdin(ctx, name, argv, nil)
}

// ExecStdin is Exec with stdin forwarded to the remote command. stdin may be
// nil (no input). Useful for feeding a secret to a target-side tool over a
// pipe instead of exposing it in argv (ps-visible on the remote).
func (m *Manager) ExecStdin(ctx context.Context, name string, argv []string, stdin io.Reader) (*cmdResult, error) {
	if name == "" {
		return nil, errors.New("vmtarget: name is required")
	}
	if len(argv) == 0 {
		return nil, errors.New("vmtarget: argv is required")
	}
	t, err := m.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	if err := m.checkDomainUUID(ctx, t); err != nil {
		return nil, err
	}
	if t.IP == "" {
		return nil, fmt.Errorf("vmtarget: target %q has no IP yet", name)
	}
	return m.ssh(ctx, t, argv, stdin)
}

// ---- Snapshot / Rollback (delegated to libvirt) ---------------------------

// Snapshot captures the VM's current disk+memory state under a tag via
// libvirt's qcow2 snapshot support. Mirrors `pilot docker-target
// snapshot` but is atomic and exact (libvirt owns the correctness).
func (m *Manager) Snapshot(ctx context.Context, name, tag string) error {
	if name == "" || tag == "" {
		return errors.New("vmtarget: name and tag are required")
	}
	t, err := m.Get(ctx, name)
	if err != nil {
		return err
	}
	if err := m.checkDomainUUID(ctx, t); err != nil {
		return err
	}
	res, err := m.virshWithTimeout(ctx, snapshotOpTimeout, "snapshot-create-as", t.Name, tag)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("vmtarget: snapshot-create-as failed: %s", res.Stderr)
	}
	return nil
}

// Rollback reverts the VM to a previously captured snapshot tag and, for a
// running guest, restores its wall clock from the host before returning.
func (m *Manager) Rollback(ctx context.Context, name, tag string) error {
	if name == "" || tag == "" {
		return errors.New("vmtarget: name and tag are required")
	}
	t, err := m.Get(ctx, name)
	if err != nil {
		return err
	}
	if err := m.checkDomainUUID(ctx, t); err != nil {
		return err
	}
	res, err := m.virshWithTimeout(ctx, snapshotOpTimeout, "snapshot-revert", t.Name, tag)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("vmtarget: snapshot-revert failed: %s", res.Stderr)
	}
	// The guest is now the one the snapshot captured: facts cached since
	// then (packages, services, files) describe a machine that no longer
	// exists. Drop them for every name of the target before anything else
	// talks to it; Reset and every CLI rollback path come through here.
	if err := m.dropFacts(ctx, t.inventoryNames()); err != nil {
		return fmt.Errorf("vmtarget: snapshot %q restored for %q, but its cached Ansible facts could not be dropped: %w", tag, name, err)
	}
	// Memory snapshots restore the guest's old clock and time-daemon state.
	// Every rollback caller (including Reset and topology auto-rollback) must
	// wait for a usable clock, rather than leaving the next Kerberos operation
	// to discover the skew. A stopped snapshot will get its clock at boot.
	t, err = m.Get(ctx, name)
	if err == nil && t.Status == StatusStopped {
		return nil
	}
	if err == nil {
		err = m.restoreGuestClock(ctx, t)
	}
	if err != nil {
		return fmt.Errorf("vmtarget: snapshot %q restored for %q, but clock recovery failed: %w", tag, name, err)
	}
	return nil
}

// Reset reverts the target to the automatic "clean" checkpoint captured
// at Up time. It is the fast path for the dev/test loop: instead of
// `down` + `up` (a full reprovision + boot wait), reset restores the
// pristine post-boot state in seconds.
func (m *Manager) Reset(ctx context.Context, name string) error {
	if err := m.Rollback(ctx, name, CleanSnapshotTag); err != nil {
		return fmt.Errorf("vmtarget: reset to %q snapshot failed: %w", CleanSnapshotTag, err)
	}
	return nil
}

// ---- ResizeDisk -----------------------------------------------------------

// ResizeDisk grows the root disk of an existing target to newGB GiB.
// Only grow is supported — shrinking a qcow2 overlay is destructive and
// not a safe online operation.
//
// The tool used depends on whether the VM is running, because a running
// VM's qemu process holds an exclusive write-lock on (and typically owns,
// as libvirt-qemu) the overlay file:
//
//   - Running: `virsh blockresize <domain> <overlay> <newGB>G` — libvirtd
//     directs the running qemu process (the lock holder) to grow the qcow2
//     in place AND notifies the guest kernel, so the larger block device is
//     visible immediately with no reboot (the guest can then `growpart` +
//     `resize2fs`). Running `qemu-img resize` directly here fails with
//     "Permission denied" / "Failed to get shared write lock".
//   - Stopped: `qemu-img resize overlay.qcow2 <newGB>G` — no qemu process,
//     so the file is unlocked and writable; the guest sees the new size on
//     next boot.
//
// The target's DiskGB in the state file is updated on success.
func (m *Manager) ResizeDisk(ctx context.Context, name string, newGB int) error {
	if name == "" {
		return errors.New("vmtarget: name is required")
	}
	if newGB <= 0 {
		return fmt.Errorf("vmtarget: disk size must be a positive integer (got %d)", newGB)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	s, err := m.load()
	if err != nil {
		return err
	}
	idx := -1
	for i, t := range s.Targets {
		if t.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return &notFoundError{name: name, suffix: " in state"}
	}
	t := &s.Targets[idx]
	if err := m.checkDomainUUID(ctx, t); err != nil {
		return err
	}

	// Guard: only grow. A current DiskGB of 0 means "legacy / base image
	// size" — we don't know the exact size, so we allow the resize and
	// let qemu-img enforce the "no shrink past backing" invariant.
	if t.DiskGB > 0 && newGB <= t.DiskGB {
		return fmt.Errorf("vmtarget: new size %dG must be larger than current %dG (shrink is not supported)", newGB, t.DiskGB)
	}

	// Grow the disk with the tool that respects the running qemu's lock:
	// virsh blockresize while running (goes through libvirtd → the lock
	// holder), qemu-img resize while stopped (direct file access).
	sizeArg := fmt.Sprintf("%dG", newGB)
	if m.refreshStatus(ctx, *t) == StatusRunning {
		res, err := m.virsh(ctx, "blockresize", t.Name, t.OverlayPath, sizeArg)
		if err != nil {
			return fmt.Errorf("vmtarget: virsh blockresize: %w", err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("vmtarget: virsh blockresize failed: %s", res.Stderr)
		}
	} else {
		res, err := m.qemuImg(ctx, "resize", t.OverlayPath, sizeArg)
		if err != nil {
			return fmt.Errorf("vmtarget: qemu-img resize: %w", err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("vmtarget: qemu-img resize failed: %s", res.Stderr)
		}
	}

	// Persist the new size — by name on the FRESH state under the
	// cross-process lock, not by re-saving the snapshot loaded before the
	// (possibly slow) resize ran.
	return m.store.Mutate(func(targets []Target) ([]Target, error) {
		for i := range targets {
			if targets[i].Name == name {
				targets[i].DiskGB = newGB
				return targets, nil
			}
		}
		return nil, fmt.Errorf("vmtarget: target %q disappeared from state during resize", name)
	})
}

// ---- RenderInventory ------------------------------------------------------

// RenderInventory renders a YAML inventory targeting this VM via
// ansible_connection=ssh. The VM is exactly one inventory host, keyed by
// the target Name. Every alias in t.Hosts (passed as
// `--hosts dns,ntp,keycloak` at `up` time) is a single-host child group
// in `all.children` whose only member is that host (see targetalias), so
// `-l <alias>`, `hosts: "{{ target_group }}"` with an alias, and a spec
// whose targets are alias groups all select this one VM.
//
// This is what lets `pilot vm-target run` + a role-gated apply
// playbook (`-e infra_role=ntp -e target_group=ntp`) work end-to-end
// with no human-built inventory.
//
// Rendering creates the target's SSH control directory (see ControlDir),
// because ssh exits 255 instead of connecting when ControlMaster cannot
// bind its socket.
func (t *Target) RenderInventory() (string, error) {
	if t == nil {
		return "", errors.New("vmtarget: nil target")
	}
	if t.IP == "" {
		return "", fmt.Errorf("vmtarget: target %q has no IP yet", t.Name)
	}
	var sb strings.Builder
	sb.WriteString("# Generated by pilot vm-target — do not edit by hand.\n")
	sb.WriteString("all:\n")
	sb.WriteString("  hosts:\n")
	if err := writeSSHHost(&sb, t.Name, t); err != nil {
		return "", err
	}
	targetalias.WriteChildren(&sb, t.Name, t.Hosts)
	return sb.String(), nil
}

// ControlDir is this target's private SSH ControlMaster directory:
// <sshcontrol.Base()>/pilot-vmt-<uid>-<hash of name and creation time>.
// Keying it on the creation time gives a VM recreated under the same
// name a new directory, so it never reaches a master left over from the
// VM it replaced; teardown removes the directory.
func (t *Target) ControlDir() string {
	if t.Conn != nil {
		return sshcontrol.Dir("vmr", t.Conn.ControlKey+"\x00"+t.CreatedAt.UTC().Format(time.RFC3339Nano))
	}
	return sshcontrol.Dir("vmt", t.Name+"\x00"+t.CreatedAt.UTC().Format(time.RFC3339Nano))
}

// inventoryNames returns every inventory host name this target has
// owned: its Name and its aliases (targets saved before aliases existed
// have an empty Hosts).
func (t *Target) inventoryNames() []string {
	return dedupeHosts(t.Name, t.Hosts)
}

// writeSSHHost writes t's `all.hosts` entry under key. The ControlPath goes in
// ansible_ssh_args, not ansible_ssh_common_args: Ansible puts ssh_args
// first on the ssh command line and OpenSSH keeps the first value of each
// option, so a ControlPath in common args loses to the one in the repo
// ansible.cfg's ssh_args (shared by every target and session). A host
// variable also outranks ANSIBLE_SSH_ARGS and ansible.cfg.
func writeSSHHost(sb *strings.Builder, key string, t *Target) error {
	if err := t.CheckConn(); err != nil {
		return err
	}
	dir := t.ControlDir()
	if err := sshcontrol.Ensure(dir); err != nil {
		return fmt.Errorf("vmtarget: %w", err)
	}
	fmt.Fprintf(sb, "    %s:\n", key)
	fmt.Fprintf(sb, "      ansible_connection: ssh\n")
	fmt.Fprintf(sb, "      ansible_host: %s\n", t.IP)
	fmt.Fprintf(sb, "      ansible_user: %s\n", t.SSHUser)
	fmt.Fprintf(sb, "      ansible_port: %d\n", t.SSHPort)
	fmt.Fprintf(sb, "      ansible_ssh_private_key_file: %s\n", t.KeyPath)
	fmt.Fprintf(sb, "      ansible_ssh_args: -o ControlMaster=auto -o ControlPath=%s -o ControlPersist=60s\n", strconv.Quote(sshcontrol.ControlPath(dir)))
	if t.Conn != nil {
		// sshdial (the Go engine, the identity lock) reads the same
		// entry: every option here is one its allowlist takes.
		fmt.Fprintf(sb, "      ansible_ssh_common_args: %s\n", strings.Join(t.Conn.commonArgs(), " "))
	} else {
		fmt.Fprintf(sb, "      ansible_ssh_common_args: -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null\n")
	}
	// Pipelining collapses each task to a single SSH round-trip
	// (no per-task sftp of the module) — a large win on the many
	// small tasks in a hardening playbook. Cloud images have no
	// sudoers `requiretty`, so this is safe. Belt-and-suspenders
	// with the repo ansible.cfg for when ansible is run from a
	// different cwd (e.g. a staged temp inventory).
	fmt.Fprintf(sb, "      ansible_ssh_pipelining: true\n")
	return nil
}

// RenderGroupedInventory combines several already-running targets into a
// single ansible inventory with real ansible groups. RenderInventory
// (above) is single-target: its `Hosts` aliases are groups of that one
// VM, which can't express a multi-node topology
// (e.g. a FreeIPA primary + replica + client that must reach each other
// as distinct hosts). This lets a playbook's own `hosts: ipa_masters` /
// `hosts: ipa_replicas` pattern match real per-VM entries instead of
// requiring a `-e target_group=all` workaround.
//
// targets maps target name -> its resolved *Target (every one of them
// must have an IP, i.e. be running). groupOrder lists group names in the
// order they should appear in the rendered YAML (for deterministic
// output); groups maps each group name to its member target names, which
// must all be present in targets.
func RenderGroupedInventory(targets map[string]*Target, groupOrder []string, groups map[string][]string) (string, error) {
	if len(targets) == 0 {
		return "", errors.New("vmtarget: no targets given")
	}
	names := make([]string, 0, len(targets))
	for n := range targets {
		names = append(names, n)
	}
	sort.Strings(names)

	var sb strings.Builder
	sb.WriteString("# Generated by pilot vm-target — do not edit by hand.\n")
	sb.WriteString("all:\n  hosts:\n")
	for _, n := range names {
		t := targets[n]
		if t == nil {
			return "", fmt.Errorf("vmtarget: nil target for %q", n)
		}
		if t.IP == "" {
			return "", fmt.Errorf("vmtarget: target %q has no IP yet", n)
		}
		if err := writeSSHHost(&sb, n, t); err != nil {
			return "", err
		}
	}
	if len(groupOrder) > 0 {
		sb.WriteString("  children:\n")
		for _, g := range groupOrder {
			fmt.Fprintf(&sb, "    %s:\n      hosts:\n", g)
			for _, member := range groups[g] {
				if _, ok := targets[member]; !ok {
					return "", fmt.Errorf("vmtarget: group %q references target %q, which was not resolved", g, member)
				}
				fmt.Fprintf(&sb, "        %s: {}\n", member)
			}
		}
	}
	return sb.String(), nil
}

// ---- helpers --------------------------------------------------------------

// macFor derives a deterministic, locally-administered MAC from the
// target name using the QEMU OUI (52:54:00). Deterministic so the same
// target always claims the same DHCP lease.
func macFor(name string) string {
	sum := sha256.Sum256([]byte(name))
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", sum[0], sum[1], sum[2])
}

// dedupeHosts builds the alias list with the primary name first, then
// de-duplicated valid extras (invalid extras are silently dropped here;
// Up validates the primary name separately).
func dedupeHosts(primary string, extra []string) []string {
	hosts := []string{primary}
	seen := map[string]bool{primary: true}
	for _, h := range extra {
		if !seen[h] && validName(h) {
			hosts = append(hosts, h)
			seen[h] = true
		}
	}
	return hosts
}

var ipv4CIDR = regexp.MustCompile(`(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/\d+`)

// captureLeaseSet queries net-dhcp-leases and returns a set of
// (IP → expiry) for the given MAC ONLY. Used by Up to snapshot the
// pre-existing state before starting the VM, so waitForIP can
// ignore stale leases from previous runs.
//
// NOTE: we only collect leases for THIS MAC. Collecting leases for all
// MACs caused the "IP conflict" bug where a new VM would see another
// host's old lease and incorrectly treat it as pre-existing, causing
// waitForIP to skip the new lease and use the wrong IP.
func (m *Manager) captureLeaseSet(ctx context.Context, network, mac string) map[string]time.Time {
	set := make(map[string]time.Time)
	res, err := m.virsh(ctx, "net-dhcp-leases", network)
	if err != nil || res.ExitCode != 0 {
		return set
	}
	lines := strings.Split(res.Stdout, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, mac) {
			continue
		}
		ip := ipv4CIDR.FindString(line)
		if ip == "" {
			continue
		}
		if idx := strings.Index(ip, "/"); idx >= 0 {
			ip = ip[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			ts := fields[0] + " " + fields[1]
			if t, err := time.Parse("2006-01-02 15:04:05", ts); err == nil {
				set[ip] = t
			}
		}
	}
	return set
}

// networkLockDir holds the per-network lock files. It is a fixed host-wide
// directory, not os.TempDir(): TMPDIR can differ between two pilots on one
// host (sudo, CI, a shell profile), and the lock only works if every pilot
// using a qemu:///system network opens the same file. Tests point it at a
// temporary directory.
var networkLockDir = "/tmp"

// networkLockPath is the lock file for one libvirt network. It depends on
// the network name only, never on the data dir or --vm-dir: two pilots that
// share a network can set either one differently.
func networkLockPath(network string) string {
	if network == "" {
		network = "default"
	}
	name := network
	if !validName(name) {
		name = fmt.Sprintf("sha256-%x", sha256.Sum256([]byte(network)))[:23]
	}
	return filepath.Join(networkLockDir, "pilot-vmtarget-network-"+name+".lock")
}

// openNetworkLock opens the lock file read-only, creating it if needed;
// flock does not need write access. It opens an existing file without
// O_CREATE: in a sticky world-writable directory such as /tmp, with
// fs.protected_regular set (the default on current distributions), an
// O_CREATE open of a file another user created fails with EACCES, even for
// root.
func openNetworkLock(path string) (*os.File, error) {
	for range 5 {
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if !errors.Is(err, os.ErrNotExist) {
			return f, err
		}
		f, err = os.OpenFile(path, os.O_RDONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
		if errors.Is(err, os.ErrExist) {
			continue // another pilot created it first
		}
		if err != nil {
			return nil, err
		}
		// The umask may have narrowed 0644; other users must be able to open it.
		if err := f.Chmod(0o644); err != nil {
			_ = f.Close()
			return nil, err
		}
		return f, nil
	}
	return nil, fmt.Errorf("%s kept disappearing while it was being opened", path)
}

// withNetworkLock serializes mutations of one libvirt network (static DHCP
// host entries) ACROSS processes via an advisory file lock. allocateStaticIP
// and removeStaticIP each do a read-modify-write on the network XML through
// `virsh net-update`; the Manager mutex only covers one process, so without
// this lock two concurrent `pilot vm-target up` invocations could scan the
// same free IP and reserve it for two different VMs.
//
// The network is shared by every pilot on the host, so the lock is keyed on
// the network alone (networkLockPath): two processes with different data
// dirs or VM dirs must still serialize.
func (m *Manager) withNetworkLock(network string, fn func() error) error {
	lockPath := networkLockPath(network)
	f, err := openNetworkLock(lockPath)
	if err != nil {
		return fmt.Errorf("vmtarget: open network lock %s: %w", lockPath, err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("vmtarget: acquire network lock: %w", err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

// macLeaseInfo returns the latest-expiring lease belonging to mac ONLY,
// or ("", zero) if mac has no lease. Unlike latestLeaseInfo it never
// falls back to another host's lease — this is what waitForIP needs so a
// booting VM cannot latch onto a sibling VM's address during the window
// before it has acquired its own lease.
func macLeaseInfo(out, mac string) (string, time.Time) {
	var ip string
	var expiry time.Time
	if mac == "" {
		return "", time.Time{}
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, mac) {
			continue
		}
		leaseIP := ipv4CIDR.FindString(line)
		if leaseIP == "" {
			continue
		}
		if idx := strings.Index(leaseIP, "/"); idx >= 0 {
			leaseIP = leaseIP[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		exp, err := time.Parse("2006-01-02 15:04:05", fields[0]+" "+fields[1])
		if err != nil {
			continue
		}
		if exp.After(expiry) {
			expiry = exp
			ip = leaseIP
		}
	}
	return ip, expiry
}

// validName mirrors dockertarget.validName so names are portable across
// the inventory, state file, libvirt domain name, and CLI.
func validName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == '-':
		default:
			return false
		}
	}
	return true
}

// sleep is a context-aware sleep used by the polling loops.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ---- Static DHCP Reservation (IP conflict prevention) -----------------------

// allocateStaticIP finds an unused IP in the network's DHCP range and
// registers a permanent <host> entry so the VM always gets the same address.
// This prevents the "two VMs get the same IP" problem that occurs when:
//  1. VM A has an active lease for IP X
//  2. VM B's deterministic MAC produces the same lease, DHCP gives X again
//  3. → IP conflict, neither VM can be reached reliably
//
// The reservation is persistent (written to network config), so even after
// host reboots the static entries survive.
//
// Returns the allocated IP string, or an error.
//
// The whole scan-then-reserve is done under a cross-process file lock: the
// in-process mutex (m.mu) only serializes Up calls within one process, but
// two separate `pilot vm-target up` processes would otherwise both
// net-dumpxml, both pick the same first-free IP, and hand it to two VMs.
func (m *Manager) allocateStaticIP(ctx context.Context, t *Target) (string, error) {
	var ip string
	err := m.withNetworkLock(t.Network, func() error {
		var e error
		ip, e = m.allocateStaticIPLocked(ctx, t)
		return e
	})
	return ip, err
}

func (m *Manager) allocateStaticIPLocked(ctx context.Context, t *Target) (string, error) {
	network := t.Network
	if network == "" {
		network = "default"
	}

	// 1. Get current network XML so we know the DHCP range.
	netRes, err := m.virsh(ctx, "net-dumpxml", network)
	if err != nil {
		return "", fmt.Errorf("vmtarget: net-dumpxml %s: %w", network, err)
	}
	if netRes.ExitCode != 0 {
		return "", fmt.Errorf("vmtarget: net-dumpxml %s failed: %s", network, netRes.Stderr)
	}

	// If a static IP reservation already exists for this MAC, reuse it.
	if existingIP := findStaticIPForMAC(netRes.Stdout, t.MAC); existingIP != "" {
		fmt.Fprintf(os.Stderr, "  ✓ reusing existing static IP %s for %s (MAC %s) on network %s\n",
			existingIP, t.Name, t.MAC, network)
		return existingIP, nil
	}

	// 2. Parse the DHCP range and existing static <host> entries from XML.
	rangeStart, rangeEnd, err := parseDHCPRange(netRes.Stdout)
	if err != nil {
		return "", fmt.Errorf("vmtarget: parse DHCP range from network %s: %w", network, err)
	}

	// 3. Collect all IPs already in use: dynamic leases + static <host> entries.
	used := make(map[string]bool)
	if err := m.collectUsedIPs(ctx, network, netRes.Stdout, used); err != nil {
		return "", fmt.Errorf("vmtarget: collect used IPs: %w", err)
	}

	// 4. Scan the DHCP range for the first unused IP.
	ip, err := findFreeIP(rangeStart, rangeEnd, used)
	if err != nil {
		return "", fmt.Errorf("vmtarget: no free IP in range %s-%s: %w", rangeStart, rangeEnd, err)
	}

	// 5. Register the static host entry with libvirt.
	//    This makes the DHCP server always give `ip` to `t.MAC`.
	hostXML := fmt.Sprintf(`<host mac='%s' ip='%s'/>`, t.MAC, ip)
	res, err := m.virsh(ctx, "net-update", network, "add", "ip-dhcp-host",
		"--live", "--config", hostXML)
	if err != nil {
		return "", fmt.Errorf("vmtarget: net-update add ip-dhcp-host: %w", err)
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("vmtarget: net-update failed: %s", res.Stderr)
	}

	fmt.Fprintf(os.Stderr, "  ✓ reserved static IP %s for %s (MAC %s) on network %s\n",
		ip, t.Name, t.MAC, network)
	return ip, nil
}

// parseDHCPRange extracts <range start='x.x.x.x' end='y.y.y.y'/> from the
// libvirt network XML.
func parseDHCPRange(xmlContent string) (start, end string, err error) {
	startRe := regexp.MustCompile(`(?i)<range[^>]+start=['"]([\d.]+)['"][^>]*/?>`)
	endRe := regexp.MustCompile(`(?i)<range[^>]+end=['"]([\d.]+)['"][^>]*/?>`)

	sm := startRe.FindStringSubmatch(xmlContent)
	em := endRe.FindStringSubmatch(xmlContent)
	if len(sm) < 2 || len(em) < 2 {
		return "", "", fmt.Errorf("no <range start=... end=...> found in network XML")
	}
	return sm[1], em[1], nil
}

// collectUsedIPs populates `used` with every IP currently in use on the
// network: dynamic DHCP leases from net-dhcp-leases, plus static <host>
// entries parsed from the network XML.
func (m *Manager) collectUsedIPs(ctx context.Context, network, netXML string, used map[string]bool) error {
	// Dynamic leases.
	res, err := m.virsh(ctx, "net-dhcp-leases", network)
	if err == nil && res.ExitCode == 0 {
		for _, ip := range extractIPsFromLeases(res.Stdout) {
			used[ip] = true
		}
	}

	// Static <host> entries already configured in the network.
	for _, ip := range extractStaticHostIPs(netXML) {
		used[ip] = true
	}

	return nil
}

// extractIPsFromLeases parses `virsh net-dhcp-leases` output and returns all
// assigned IPs (without the /prefix).
func extractIPsFromLeases(output string) []string {
	var ips []string
	re := regexp.MustCompile(`(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/\d+`)
	for _, match := range re.FindAllStringSubmatch(output, -1) {
		if len(match) >= 2 {
			ips = append(ips, match[1])
		}
	}
	return ips
}

// extractStaticHostIPs parses <host mac='...' ip='x.x.x.x'/> entries from the
// libvirt network XML and returns the IP addresses.
func extractStaticHostIPs(xmlContent string) []string {
	var ips []string
	re := regexp.MustCompile(`(?i)<host[^>]+ip=['"]([\d.]+)['"][^>]*/?>`)
	for _, match := range re.FindAllStringSubmatch(xmlContent, -1) {
		if len(match) >= 2 {
			ips = append(ips, match[1])
		}
	}
	return ips
}

// ipToUint32 and uint32ToIP convert a dotted-quad IPv4 address to a uint32
// and back, for numeric range scanning.
func ipToUint32(ipStr string) (uint32, error) {
	var b [4]byte
	if _, err := fmt.Fscanf(strings.NewReader(ipStr), "%d.%d.%d.%d",
		&b[0], &b[1], &b[2], &b[3]); err != nil {
		return 0, err
	}
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), nil
}

func uint32ToIP(n uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

// findFreeIP scans from rangeStart to rangeEnd (inclusive) and returns the
// first IP not in `used`. rangeStart and rangeEnd are inclusive.
func findFreeIP(rangeStart, rangeEnd string, used map[string]bool) (string, error) {
	start, err := ipToUint32(rangeStart)
	if err != nil {
		return "", err
	}
	end, err := ipToUint32(rangeEnd)
	if err != nil {
		return "", err
	}
	if end < start {
		return "", fmt.Errorf("range end %s < start %s", rangeEnd, rangeStart)
	}
	for ip := start; ip <= end; ip++ {
		s := uint32ToIP(ip)
		if !used[s] {
			return s, nil
		}
	}
	return "", fmt.Errorf("no free IP in range %s-%s", rangeStart, rangeEnd)
}

// removeStaticIP deletes the static DHCP host reservation for the target.
// Held under the same cross-process network lock as allocateStaticIP so a
// concurrent teardown and bring-up cannot interleave their read-modify-write
// of the network's <host> entries.
func (m *Manager) removeStaticIP(ctx context.Context, t *Target) error {
	return m.withNetworkLock(t.Network, func() error { return m.removeStaticIPLocked(ctx, t) })
}

func (m *Manager) removeStaticIPLocked(ctx context.Context, t *Target) error {
	network := t.Network
	if network == "" {
		network = "default"
	}
	netRes, err := m.virsh(ctx, "net-dumpxml", network)
	if err != nil {
		return fmt.Errorf("net-dumpxml %s: %w", network, err)
	}
	if netRes.ExitCode != 0 {
		return fmt.Errorf("net-dumpxml %s failed: %s", network, netRes.Stderr)
	}

	ip := findStaticIPForMAC(netRes.Stdout, t.MAC)
	if ip == "" {
		return nil
	}

	hostXML := fmt.Sprintf(`<host mac='%s' ip='%s'/>`, t.MAC, ip)
	res, err := m.virsh(ctx, "net-update", network, "delete", "ip-dhcp-host",
		"--live", "--config", hostXML)
	if err != nil {
		return fmt.Errorf("net-update delete ip-dhcp-host: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("net-update delete failed: %s", res.Stderr)
	}
	return nil
}

// findStaticIPForMAC extracts the ip address allocated to mac from the libvirt network XML.
func findStaticIPForMAC(xmlContent, mac string) string {
	re := regexp.MustCompile(`(?i)<host\s+([^>]+)/?>`)
	matches := re.FindAllStringSubmatch(xmlContent, -1)
	for _, m := range matches {
		attrs := m[1]
		if strings.Contains(strings.ToLower(attrs), strings.ToLower(mac)) {
			ipRe := regexp.MustCompile(`(?i)ip=['"]([\d.]+)['"]`)
			ipMatch := ipRe.FindStringSubmatch(attrs)
			if len(ipMatch) >= 2 {
				return ipMatch[1]
			}
		}
	}
	return ""
}
