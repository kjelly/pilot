package config

import (
	"fmt"
	"os/user"
	"regexp"
	"sort"
	"strings"
	"time"
)

// VMTargetConfig is the `vm_target` section: the remote KVM hosts a
// `pilot vm-target --remote <id>` command can create its VMs on
// (docs/superpowers/specs/2026-11-26-remote-vm-target-spec.md §4.1).
type VMTargetConfig struct {
	// DefaultRemote is the remote used when --remote is not given; empty
	// means the local libvirt host.
	DefaultRemote string `yaml:"default_remote,omitempty"`
	// Remotes maps a remote id to its settings.
	Remotes map[string]VMTargetRemote `yaml:"remotes,omitempty"`
}

// VMTargetRemote is one remote KVM host as written in the config file.
type VMTargetRemote struct {
	// SSHHost is the ~/.ssh/config Host alias pilot runs `ssh` against.
	// pilot never reads that host's login key: ssh resolves it.
	SSHHost string `yaml:"ssh_host"`
	// RemoteDataDir holds the worker's state and uploaded binaries on the
	// remote host; empty is <remote $HOME>/.local/share/pilot-remote.
	RemoteDataDir string `yaml:"remote_data_dir,omitempty"`
	// VMDir holds the overlays and seed ISOs on the remote host; empty is
	// /var/lib/libvirt/images/pilot.
	VMDir string `yaml:"vm_dir,omitempty"`
	// NamePrefix is prepended to every libvirt domain name on the remote
	// host; empty is the local user name.
	NamePrefix string `yaml:"name_prefix,omitempty"`
	// MaxParallel bounds the SSH requests in flight to the remote; 0 is 4.
	MaxParallel int `yaml:"max_parallel,omitempty"`
	// RequestTimeout bounds one request; 0 is 15m.
	RequestTimeout time.Duration `yaml:"request_timeout,omitempty"`
}

// ResolvedRemote is a remote after validation, with every default applied
// except RemoteDataDir (only the remote host knows its $HOME).
type ResolvedRemote struct {
	ID             string
	SSHHost        string
	RemoteDataDir  string // empty: the caller asks the remote for $HOME
	VMDir          string
	NamePrefix     string
	MaxParallel    int
	RequestTimeout time.Duration
}

// Defaults and bounds of a remote (spec §4.1). MaxParallelLimit stays below
// the 10 sessions OpenSSH's MaxSessions/MaxStartups default to.
const (
	DefaultRemoteVMDir          = "/var/lib/libvirt/images/pilot"
	DefaultRemoteMaxParallel    = 4
	MaxParallelLimit            = 8
	DefaultRemoteRequestTimeout = 15 * time.Minute
)

var (
	remoteIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)
	sshHostRe    = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	remotePathRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
)

// currentUserName is the local user name a remote's default name prefix
// comes from; a variable so tests can pin it.
var currentUserName = func() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return u.Username, nil
}

// ValidRemotePath reports whether p may name a directory on a remote host:
// absolute, only [A-Za-z0-9._/-] and no ".." component. pilot puts such
// paths on an ssh command line, so nothing a remote shell would interpret
// can pass.
func ValidRemotePath(p string) bool {
	if !remotePathRe.MatchString(p) {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// Resolve picks the remote a vm-target command runs against. flagSet says
// whether --remote was given at all: a given flag wins over default_remote,
// and `--remote ""` explicitly picks the local host. A nil result with a nil
// error is the local host. An unknown or invalid remote is an error, never
// a fallback to the local host.
func (c VMTargetConfig) Resolve(flagValue string, flagSet bool) (*ResolvedRemote, error) {
	id := c.DefaultRemote
	source := "vm_target.default_remote"
	if flagSet {
		id, source = flagValue, "--remote"
	}
	if id == "" {
		return nil, nil
	}
	r, ok := c.Remotes[id]
	if !ok {
		known := make([]string, 0, len(c.Remotes))
		for k := range c.Remotes {
			known = append(known, k)
		}
		sort.Strings(known)
		if len(known) == 0 {
			return nil, fmt.Errorf("%s %q: the config file has no vm_target.remotes", source, id)
		}
		return nil, fmt.Errorf("%s %q: no such remote in vm_target.remotes (have: %s)", source, id, strings.Join(known, ", "))
	}
	return r.resolve(id)
}

func (r VMTargetRemote) resolve(id string) (*ResolvedRemote, error) {
	field := func(name string) string { return "vm_target.remotes." + id + "." + name }
	if !remoteIDRe.MatchString(id) {
		return nil, fmt.Errorf("vm_target.remotes: remote id %q must match %s", id, remoteIDRe)
	}
	if r.SSHHost == "" {
		return nil, fmt.Errorf("%s is required", field("ssh_host"))
	}
	if !sshHostRe.MatchString(r.SSHHost) || strings.HasPrefix(r.SSHHost, "-") {
		return nil, fmt.Errorf("%s %q must match %s and not start with -", field("ssh_host"), r.SSHHost, sshHostRe)
	}
	out := &ResolvedRemote{
		ID:             id,
		SSHHost:        r.SSHHost,
		RemoteDataDir:  r.RemoteDataDir,
		VMDir:          r.VMDir,
		NamePrefix:     r.NamePrefix,
		MaxParallel:    r.MaxParallel,
		RequestTimeout: r.RequestTimeout,
	}
	if out.RemoteDataDir != "" && !ValidRemotePath(out.RemoteDataDir) {
		return nil, fmt.Errorf("%s %q must be an absolute path of [A-Za-z0-9._/-] with no \"..\" component", field("remote_data_dir"), out.RemoteDataDir)
	}
	if out.VMDir == "" {
		out.VMDir = DefaultRemoteVMDir
	} else if !ValidRemotePath(out.VMDir) {
		return nil, fmt.Errorf("%s %q must be an absolute path of [A-Za-z0-9._/-] with no \"..\" component", field("vm_dir"), out.VMDir)
	}
	if out.NamePrefix == "" {
		name, err := currentUserName()
		if err != nil {
			return nil, fmt.Errorf("%s is empty and the local user name cannot be read: %w", field("name_prefix"), err)
		}
		if !remoteIDRe.MatchString(name) {
			return nil, fmt.Errorf("%s is empty and the local user name %q is not a valid prefix (%s); set name_prefix", field("name_prefix"), name, remoteIDRe)
		}
		out.NamePrefix = name
	} else if !remoteIDRe.MatchString(out.NamePrefix) {
		return nil, fmt.Errorf("%s %q must match %s", field("name_prefix"), out.NamePrefix, remoteIDRe)
	}
	switch {
	case out.MaxParallel == 0:
		out.MaxParallel = DefaultRemoteMaxParallel
	case out.MaxParallel < 1 || out.MaxParallel > MaxParallelLimit:
		return nil, fmt.Errorf("%s %d must be between 1 and %d", field("max_parallel"), out.MaxParallel, MaxParallelLimit)
	}
	switch {
	case out.RequestTimeout == 0:
		out.RequestTimeout = DefaultRemoteRequestTimeout
	case out.RequestTimeout < 0:
		return nil, fmt.Errorf("%s %s must be positive", field("request_timeout"), out.RequestTimeout)
	}
	return out, nil
}
