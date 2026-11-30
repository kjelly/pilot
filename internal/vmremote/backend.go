package vmremote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/kjelly/pilot/internal/sshcontrol"
	"github.com/kjelly/pilot/internal/vmtarget"
)

// Backend runs the vm-target operations of this host's CLI on a remote
// KVM host (spec §5.2). Names are logical: the remote domain is
// <name prefix>-<name>, and every target it returns is a local view of the
// remote one — KeyPath is the controller's key, Dir the local session
// directory, and Conn reaches the guest through the KVM host.
type Backend struct {
	Client *Client
	// DataDir is this host's pilot data dir: the sessions live under it.
	DataDir string
	// DropFacts removes this host's cached Ansible facts of inventory
	// names (factcache.Dropper of DataDir): a deploy here reads those, not
	// the remote host's.
	DropFacts func(ctx context.Context, hosts []string) error
}

func (b *Backend) remoteID() string { return b.Client.Remote.ID }

// Domain is the remote libvirt domain name of a logical name.
func (b *Backend) Domain(name string) string { return b.Client.Remote.NamePrefix + "-" + name }

func (b *Backend) session(name string) (*Session, error) {
	return NewSession(b.DataDir, b.remoteID(), name)
}

// local turns the worker's view of a target into this host's view. The
// remote paths are dropped; a running target's host key is pinned.
func (b *Backend) local(rt *Target, name string) (*vmtarget.Target, error) {
	s, err := b.session(name)
	if err != nil {
		return nil, err
	}
	t := rt.Target
	domain := t.Name
	t.Name = name
	// The worker's Up lists the target's own name first in Hosts, as a
	// local Up does: here that is the remote domain, which must not
	// become an alias group of the logical name.
	t.Hosts = append([]string(nil), t.Hosts...)
	for i, h := range t.Hosts {
		if h == domain {
			t.Hosts[i] = name
		}
	}
	t.Dir, t.OverlayPath, t.SeedPath = s.Dir, "", ""
	t.KeyPath = s.KeyPath()
	t.Conn = &vmtarget.ConnProfile{
		ProxyJump:      b.Client.Remote.SSHHost,
		KnownHostsFile: s.KnownHostsPath(),
		HostKeyAlias:   HostKeyAlias(b.remoteID(), domain),
		ControlKey:     b.remoteID() + "\x00" + domain,
	}
	if t.Status == vmtarget.StatusRunning && t.HostKey != "" {
		if err := s.PinHostKey(t.Conn.HostKeyAlias, t.HostKey); err != nil {
			return nil, err
		}
	}
	return &t, nil
}

// inventoryNames are the names this host may hold cached facts for.
func inventoryNames(name string, hosts []string) []string {
	out := []string{name}
	for _, h := range hosts {
		if h != "" && h != name && !containsString(out, h) {
			out = append(out, h)
		}
	}
	return out
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (b *Backend) dropFacts(ctx context.Context, names []string) error {
	if b.DropFacts == nil {
		return nil
	}
	if err := b.DropFacts(ctx, names); err != nil {
		return fmt.Errorf("drop this host's cached Ansible facts for %v: %w", names, err)
	}
	return nil
}

// Up creates the target on the remote host with the controller's key
// authorized, and pins the guest host key the worker read.
func (b *Backend) Up(ctx context.Context, opt vmtarget.Options) (*vmtarget.Target, error) {
	if opt.Services != nil {
		return nil, errors.New("vmremote: a remote target cannot use host services (services: none only)")
	}
	s, err := b.session(opt.Name)
	if err != nil {
		return nil, err
	}
	// Only a session this call creates may be removed by it: a name that
	// already has one belongs to a target that may be live (the worker
	// refuses a duplicate up with a RemoteError), and its key and pinned
	// host key are the only way in.
	createdSession := !s.Exists()
	pub, err := s.EnsureKey(ctx, "pilot-remote-"+b.remoteID())
	if err != nil {
		if createdSession {
			s.removeOrWarn(opt.Name)
		}
		return nil, err
	}
	resp, err := b.Client.Do(ctx, OpUp, b.Domain(opt.Name), UpArgs{
		BaseImage: opt.BaseImage, SSHUser: opt.SSHUser, VCPUs: opt.VCPUs, MemoryMB: opt.MemoryMB,
		DiskGB: opt.DiskGB, Network: opt.Network, Hosts: opt.Hosts, SSHTimeout: opt.SSHTimeout,
		BootTimeout: opt.BootTimeout, KeepOnFailure: opt.KeepOnFailure,
		ExtraAuthorizedKeys: append([]string{pub}, opt.ExtraAuthorizedKeys...),
	})
	if err != nil {
		// The worker answered: its Up failed and tore down what it built
		// (unless asked to keep it), so a session this call created has
		// nothing to reach. A session that was already there belongs to a
		// target that may exist (a duplicate up fails the same way) and
		// stays. A transport failure leaves the result unknown; the
		// session stays for the down that cleans up. The cached facts are
		// not touched: nothing was created.
		var re *RemoteError
		if errors.As(err, &re) && !opt.KeepOnFailure && createdSession {
			s.removeOrWarn(opt.Name)
		}
		return nil, err
	}
	// The target exists now: facts cached under its names are another
	// machine's.
	if err := b.dropFacts(ctx, inventoryNames(opt.Name, opt.Hosts)); err != nil {
		return nil, err
	}
	if resp.Target == nil || resp.Target.HostKey == "" {
		return nil, fmt.Errorf("vmremote: the remote host created %s without a host key to pin; remove it with `pilot vm-target down --remote %s --name %s`", b.Domain(opt.Name), b.remoteID(), opt.Name)
	}
	return b.local(resp.Target, opt.Name)
}

func (s *Session) removeOrWarn(name string) {
	if err := s.Remove(); err != nil {
		slog.Warn("could not remove the session of a failed up", "target", name, "err", err)
	}
}

// Get returns the local view of the target and re-pins a running target's
// host key from the worker's record.
func (b *Backend) Get(ctx context.Context, name string) (*vmtarget.Target, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	resp, err := b.Client.Do(ctx, OpGet, b.Domain(name), nil)
	if errors.Is(err, vmtarget.ErrNotFound) {
		return nil, fmt.Errorf("no target named %q on remote %s (domain %s): %w", name, b.remoteID(), b.Domain(name), err)
	}
	if err != nil {
		return nil, err
	}
	return b.local(resp.Target, name)
}

// List returns this controller's targets: those with its name prefix.
func (b *Backend) List(ctx context.Context) ([]vmtarget.Target, error) {
	own, _, err := b.ListWithOthers(ctx)
	return own, err
}

// ListWithOthers is List plus the number of targets on the remote host
// that belong to other name prefixes.
func (b *Backend) ListWithOthers(ctx context.Context) ([]vmtarget.Target, int, error) {
	resp, err := b.Client.Do(ctx, OpList, "", nil)
	if err != nil {
		return nil, 0, err
	}
	prefix := b.Client.Remote.NamePrefix + "-"
	var own []vmtarget.Target
	others := 0
	for i := range resp.Targets {
		name, ok := strings.CutPrefix(resp.Targets[i].Name, prefix)
		if !ok || ValidName(name) != nil {
			others++
			continue
		}
		t := resp.Targets[i]
		// List never pins: it only shows the targets.
		t.HostKey = ""
		lt, err := b.local(&t, name)
		if err != nil {
			return nil, 0, err
		}
		own = append(own, *lt)
	}
	return own, others, nil
}

// Down removes the target from the remote host, then this host's session,
// SSH control directory and cached facts. A target the remote host no
// longer has is already down.
func (b *Backend) Down(ctx context.Context, name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	hosts := []string(nil)
	var controlDir string
	if t, err := b.Get(ctx, name); err == nil {
		hosts, controlDir = t.Hosts, t.ControlDir()
	} else if !errors.Is(err, vmtarget.ErrNotFound) {
		return err
	}
	if _, err := b.Client.Do(ctx, OpDown, b.Domain(name), nil); err != nil && !errors.Is(err, vmtarget.ErrNotFound) {
		return err
	}
	s, err := b.session(name)
	if err != nil {
		return err
	}
	if err := s.Remove(); err != nil {
		return fmt.Errorf("vmremote: remove the session of %s: %w", name, err)
	}
	if controlDir != "" {
		if err := sshcontrol.Remove(controlDir); err != nil {
			slog.Warn("failed to remove SSH control directory", "target", name, "err", err)
		}
	}
	return b.dropFacts(ctx, inventoryNames(name, hosts))
}

// ExecStdin runs argv in the guest through the worker; the guest
// command's exit code is in the result, not an error.
func (b *Backend) ExecStdin(ctx context.Context, name string, argv []string, stdin io.Reader) (*vmtarget.CommandResult, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	args := ExecArgs{Argv: argv}
	if stdin != nil {
		data, err := io.ReadAll(io.LimitReader(stdin, MaxRequestBytes+1))
		if err != nil {
			return nil, fmt.Errorf("vmremote: read the stdin for the guest command: %w", err)
		}
		args.Stdin = data
	}
	resp, err := b.Client.Do(ctx, OpExec, b.Domain(name), args)
	if err != nil {
		return nil, err
	}
	return &vmtarget.CommandResult{Stdout: string(resp.Exec.Stdout), Stderr: string(resp.Exec.Stderr), ExitCode: resp.Exec.ExitCode}, nil
}

// Snapshot captures the target under tag on the remote host.
func (b *Backend) Snapshot(ctx context.Context, name, tag string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	_, err := b.Client.Do(ctx, OpSnapshot, b.Domain(name), TagArgs{Tag: tag})
	return err
}

// Rollback reverts the target to tag, re-pins its host key and drops this
// host's cached facts of it (the guest is the machine the snapshot
// captured).
func (b *Backend) Rollback(ctx context.Context, name, tag string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	resp, err := b.Client.Do(ctx, OpRollback, b.Domain(name), TagArgs{Tag: tag})
	if err != nil {
		return err
	}
	return b.afterRevert(ctx, resp, name)
}

// Reset reverts the target to its clean snapshot, like Rollback.
func (b *Backend) Reset(ctx context.Context, name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	resp, err := b.Client.Do(ctx, OpReset, b.Domain(name), nil)
	if err != nil {
		return err
	}
	return b.afterRevert(ctx, resp, name)
}

func (b *Backend) afterRevert(ctx context.Context, resp *Response, name string) error {
	if resp.Target == nil {
		return fmt.Errorf("vmremote: the remote host reverted %s but did not return it", name)
	}
	t, err := b.local(resp.Target, name)
	if err != nil {
		return err
	}
	return b.dropFacts(ctx, inventoryNames(name, t.Hosts))
}

// ResizeDisk grows the target's root disk on the remote host.
func (b *Backend) ResizeDisk(ctx context.Context, name string, newGB int) error {
	if err := ValidName(name); err != nil {
		return err
	}
	_, err := b.Client.Do(ctx, OpResizeDisk, b.Domain(name), ResizeArgs{NewGB: newGB})
	return err
}
