package vmremote

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/kjelly/pilot/internal/vmtarget"
)

// Session is the controller's local state for one remote target (spec
// §5.3): the key the controller logs in to the guest with and the
// known_hosts that pins the guest's host key. It lives under the local
// data dir; no private key ever leaves this host.
type Session struct {
	// Dir is <data dir>/vm-target-remote/<remote id>/<logical name>.
	Dir string
}

// sessionPathRe is what a session path may contain: it reaches ssh as the
// value of -i and -o UserKnownHostsFile in an inventory, which the Go
// engine's sshdial parses and checks (its optionValueRe), and Ansible
// splits on blanks. No ',' (UserKnownHostsFile takes a list) and no ':'.
var sessionPathRe = regexp.MustCompile(`^/[A-Za-z0-9._/@+=-]+$`)

// hostKeyAliasRe is the shape sshdial accepts for HostKeyAlias.
var hostKeyAliasRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ValidName reports whether name can be a target's logical name: the rule
// vmtarget applies to a local name ([A-Za-z0-9_.-], at most 128 bytes),
// minus "." and "..", because the name becomes a directory under the
// session tree that Remove deletes recursively.
func ValidName(name string) error {
	bad := fmt.Errorf("vmremote: invalid target name %q (want [a-zA-Z0-9_.-]+, at most 128 bytes, not . or ..)", name)
	if name == "" || len(name) > 128 || name == "." || name == ".." {
		return bad
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
		default:
			return bad
		}
	}
	return nil
}

// NewSession returns the session of the target name on remote remoteID,
// refusing a name that is not a plain directory name and a data dir that
// cannot be written into an inventory.
func NewSession(dataDir, remoteID, name string) (*Session, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(abs, "vm-target-remote", remoteID, name)
	if !sessionPathRe.MatchString(dir) {
		return nil, fmt.Errorf("vmremote: the session directory %q has a character an inventory ssh option cannot carry; use a --data-dir of [A-Za-z0-9._/@+=-] only", dir)
	}
	return &Session{Dir: dir}, nil
}

// KeyPath is the controller's private key for the guest.
func (s *Session) KeyPath() string { return filepath.Join(s.Dir, "id_ed25519") }

// KnownHostsPath is the file that pins the guest's host key.
func (s *Session) KnownHostsPath() string { return filepath.Join(s.Dir, "known_hosts") }

// HostKeyAlias is the name the guest's host key is pinned under: the
// remote and the remote domain name, not the guest IP, which another
// remote host (or a later VM) can hand out again.
func HostKeyAlias(remoteID, domain string) string {
	return "pilot-" + remoteID + "-" + domain
}

// EnsureKey creates the session directory (0700) and the controller's
// ed25519 key (0600) unless they exist, and returns the public key line.
// When it fails it removes a directory it created in this call and nothing
// else: no request has reached the remote host yet, so there is no target
// the session could be the way to.
func (s *Session) EnsureKey(ctx context.Context, comment string) (pub string, err error) {
	created := !s.Exists()
	defer func() {
		if err != nil && created {
			if rerr := s.Remove(); rerr != nil {
				slog.Warn("could not remove the session directory this call created", "dir", s.Dir, "err", rerr)
			}
		}
	}()
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return "", fmt.Errorf("vmremote: create %s: %w", s.Dir, err)
	}
	if err := os.Chmod(s.Dir, 0o700); err != nil {
		return "", err
	}
	if _, err := os.Stat(s.KeyPath()); os.IsNotExist(err) {
		keygen := os.Getenv("PILOT_SSH_KEYGEN_BIN")
		if keygen == "" {
			keygen = "ssh-keygen"
		}
		var stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, keygen, "-t", "ed25519", "-N", "", "-q", "-f", s.KeyPath(), "-C", comment)
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("vmremote: ssh-keygen: %w: %s", err, strings.TrimSpace(stderr.String()))
		}
	} else if err != nil {
		return "", err
	}
	if err := os.Chmod(s.KeyPath(), 0o600); err != nil {
		return "", err
	}
	data, err := os.ReadFile(s.KeyPath() + ".pub")
	if err != nil {
		return "", fmt.Errorf("vmremote: read the controller public key: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

// PinHostKey writes known_hosts with the guest's host key under alias, and
// nothing else: a key the guest presents that is not this one fails ssh's
// StrictHostKeyChecking=yes. The file is replaced atomically (0600).
func (s *Session) PinHostKey(alias, hostKey string) error {
	key, err := vmtarget.ParseHostKey(hostKey)
	if err != nil {
		return fmt.Errorf("vmremote: refuse to pin the host key of %s: %w", alias, err)
	}
	if !hostKeyAliasRe.MatchString(alias) {
		return fmt.Errorf("vmremote: invalid host key alias %q", alias)
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, ".known_hosts-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := fmt.Fprintf(tmp, "%s %s\n", alias, key); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.KnownHostsPath())
}

// Exists reports whether the session directory is already there (or cannot
// be told not to be): a caller about to create the session uses it to know
// whether it may remove the session again if its operation fails.
func (s *Session) Exists() bool {
	_, err := os.Lstat(s.Dir)
	return !os.IsNotExist(err)
}

// Remove deletes the session directory (the target is gone).
func (s *Session) Remove() error { return os.RemoveAll(s.Dir) }
