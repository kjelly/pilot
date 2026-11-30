package vmtarget

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
)

// The guest identity a remote controller pins: the extra SSH keys it puts
// in the guest, the guest's own host key, and the libvirt domain UUID that
// keeps an operation on a name from reaching a domain pilot did not create
// (docs/superpowers/specs/2026-11-26-remote-vm-target-spec.md §5.3, §5.6).

// maxAuthorizedKeyBytes bounds one authorized_keys line.
const maxAuthorizedKeyBytes = 8 << 10

// commentWordRe is a word of an authorized key's comment pilot accepts.
var commentWordRe = regexp.MustCompile(`^[A-Za-z0-9._@+=/-]+$`)

var authorizedKeyTypes = map[string]bool{
	"ssh-ed25519": true, "ssh-rsa": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
}

// ValidateAuthorizedKeys checks public keys meant for the guest's
// authorized_keys and returns them without duplicates. Each must be one
// line of `<type> <base64> [comment]` with a known key type first: options
// such as command= or from= cannot be smuggled in, and nothing can break
// out of the cloud-config line the key is written to.
func ValidateAuthorizedKeys(keys []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for i, k := range keys {
		if len(k) > maxAuthorizedKeyBytes {
			return nil, fmt.Errorf("vmtarget: authorized key %d is longer than %d bytes", i+1, maxAuthorizedKeyBytes)
		}
		for _, r := range k {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("vmtarget: authorized key %d contains a control character", i+1)
			}
		}
		fields := strings.Fields(k)
		if len(fields) < 2 {
			return nil, fmt.Errorf("vmtarget: authorized key %d is not `<type> <base64> [comment]`", i+1)
		}
		if !authorizedKeyTypes[fields[0]] {
			return nil, fmt.Errorf("vmtarget: authorized key %d starts with %q, not a key type (options such as command= are not accepted)", i+1, fields[0])
		}
		if _, err := base64.StdEncoding.DecodeString(fields[1]); err != nil {
			return nil, fmt.Errorf("vmtarget: authorized key %d: the key is not base64: %w", i+1, err)
		}
		for _, f := range fields[2:] {
			// The key lands in a plain cloud-config scalar: a comment word
			// such as `a:` or `#x` would change what that line means.
			if !commentWordRe.MatchString(f) {
				return nil, fmt.Errorf("vmtarget: authorized key %d has a comment word pilot does not write into cloud-config: %q", i+1, f)
			}
		}
		line := strings.Join(fields, " ")
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	return out, nil
}

// hostKeyPath is the guest host key a controller pins.
const hostKeyPath = "/etc/ssh/ssh_host_ed25519_key.pub"

// HostKeyCommand is the guest command whose output ParseHostKey reads.
var HostKeyCommand = []string{"cat", hostKeyPath}

// ParseHostKey reads the guest's ed25519 host public key from the output
// of HostKeyCommand and returns it as `ssh-ed25519 <base64>`, without the
// comment (it names the guest's host name, not the key).
func ParseHostKey(out string) (string, error) {
	out = strings.TrimSpace(out)
	if out == "" || strings.Contains(out, "\n") {
		return "", fmt.Errorf("vmtarget: %s is not one line", hostKeyPath)
	}
	fields := strings.Fields(out)
	if len(fields) < 2 || fields[0] != "ssh-ed25519" {
		return "", fmt.Errorf("vmtarget: %s is not an ssh-ed25519 public key", hostKeyPath)
	}
	raw, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return "", fmt.Errorf("vmtarget: %s: the key is not base64: %w", hostKeyPath, err)
	}
	// The wire form is string "ssh-ed25519" then a 32-byte key.
	if len(raw) != 4+len("ssh-ed25519")+4+32 || string(raw[4:4+len("ssh-ed25519")]) != "ssh-ed25519" {
		return "", fmt.Errorf("vmtarget: %s does not hold an ed25519 key", hostKeyPath)
	}
	return fields[0] + " " + fields[1], nil
}

// readHostKey reads t's host key over the manager's own SSH; "" when it
// cannot (the caller decides whether that is an error).
func (m *Manager) readHostKey(ctx context.Context, t *Target) (string, error) {
	res, err := m.ssh(ctx, t, HostKeyCommand, nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("vmtarget: read %s: exit %d: %s", hostKeyPath, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return ParseHostKey(res.Stdout)
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ErrUUIDMismatch matches (errors.Is) an operation refused because the
// libvirt domain with the target's name is not the domain pilot created.
var ErrUUIDMismatch = errors.New("vmtarget: the domain is not the one pilot created")

type uuidMismatchError struct{ name, want, got string }

func (e *uuidMismatchError) Error() string {
	return fmt.Sprintf("vmtarget: the libvirt domain %q has UUID %s, not the %s pilot created; refusing to touch a domain pilot did not create", e.name, e.got, e.want)
}

func (e *uuidMismatchError) Is(target error) bool { return target == ErrUUIDMismatch }

// ErrDomainUnknown matches (errors.Is) a refusal because libvirt could not
// say whether the domain exists: virsh could not run or reach libvirt, was
// killed, or answered something that is neither a UUID nor a domain list
// without the name. It is never a confirmed absence and never ErrNotFound:
// every caller that would act on "the domain is gone" (drop state, delete the
// target dir, tell a controller to forget its session) must refuse instead
// (docs/superpowers/specs/2026-11-26-remote-vm-target-spec.md §5.6).
var ErrDomainUnknown = errors.New("vmtarget: libvirt could not tell whether the domain exists")

// domainLookup is what libvirt said about a domain name: a UUID (the domain
// exists) or Absent (libvirt positively confirmed it does not). The third
// outcome, "cannot tell", is the error ErrDomainUnknown, not a value of this
// type, so it cannot be mistaken for either.
type domainLookup struct {
	UUID   string
	Absent bool
}

// maxLookupDetail bounds the virsh stderr kept in an ErrDomainUnknown message.
const maxLookupDetail = 300

// virshOutcome describes one virsh call for an error message: its exit code
// and stderr, or why it could not run.
func virshOutcome(args string, res *cmdResult, err error) string {
	if err != nil {
		return fmt.Sprintf("virsh %s: %v", args, err)
	}
	detail := strings.TrimSpace(res.Stderr)
	if len(detail) > maxLookupDetail {
		detail = detail[:maxLookupDetail] + "..."
	}
	return fmt.Sprintf("virsh %s: exit %d: %s", args, res.ExitCode, detail)
}

// lookupDomain asks libvirt about the domain named name. The domain is present
// only when `virsh domuuid` exits 0 and prints exactly one UUID. Otherwise
// `virsh list --all --name` decides: it must run, exit 0 and list no line equal
// to name for the domain to be confirmed absent; any other outcome (including
// a list that shows the name while domuuid had no UUID) is ErrDomainUnknown.
// Absence is never read from the text of an error: the real captures show a
// missing domain and an unreachable libvirt both exit 1, and the wording of
// the former differs between libvirt versions.
func (m *Manager) lookupDomain(ctx context.Context, name string) (domainLookup, error) {
	res, err := m.virsh(ctx, "domuuid", name)
	if err == nil && res.ExitCode == 0 {
		if u := strings.ToLower(strings.TrimSpace(res.Stdout)); uuidRe.MatchString(u) {
			return domainLookup{UUID: u}, nil
		}
	}
	first := virshOutcome("domuuid", res, err)
	list, lerr := m.virsh(ctx, "list", "--all", "--name")
	if lerr != nil || list.ExitCode != 0 {
		return domainLookup{}, fmt.Errorf("%w: %q: %s; %s", ErrDomainUnknown, name, first, virshOutcome("list --all --name", list, lerr))
	}
	for _, line := range strings.Split(list.Stdout, "\n") {
		if strings.TrimSpace(line) == name {
			return domainLookup{}, fmt.Errorf("%w: %q is listed but its UUID could not be read: %s", ErrDomainUnknown, name, first)
		}
	}
	return domainLookup{Absent: true}, nil
}

// uuidMismatchFor is the refusal for a domain whose UUID is not the one t
// recorded; nil when t has no recorded UUID or the domain is not present.
func uuidMismatchFor(t *Target, l domainLookup) error {
	if t.DomainUUID == "" || l.UUID == "" || l.UUID == t.DomainUUID {
		return nil
	}
	return &uuidMismatchError{name: t.Name, want: t.DomainUUID, got: l.UUID}
}

// checkDomainUUID refuses t when a domain with its name exists under
// another UUID than the one recorded at Up, and when libvirt cannot say
// whether it does (ErrDomainUnknown: the ownership guarantee must not be
// silently off). A target recorded without a UUID (created before UUIDs were
// kept, or a local Up that could not read it) is not checked, and neither is
// a domain libvirt confirms is absent: what each operation does for a
// missing domain stays as it was.
func (m *Manager) checkDomainUUID(ctx context.Context, t *Target) error {
	if t.DomainUUID == "" {
		return nil
	}
	l, err := m.lookupDomain(ctx, t.Name)
	if err != nil {
		return err
	}
	return uuidMismatchFor(t, l)
}

// recordIdentity reads what Up records about a started domain: its UUID
// and the guest's host key. Neither stops a local Up when unreadable (a
// local target is reached with the manager's own key and no pinned host
// key); a remote worker sets Options.RequireIdentity and Up fails on the
// error this returns, which names every part that could not be read (nil
// when both were read).
func (m *Manager) recordIdentity(ctx context.Context, t *Target) error {
	var uuidErr error
	if l, err := m.lookupDomain(ctx, t.Name); err != nil {
		uuidErr = err
	} else if l.UUID == "" {
		uuidErr = fmt.Errorf("libvirt reports no domain named %q", t.Name)
	} else {
		t.DomainUUID = l.UUID
	}
	if uuidErr != nil {
		slog.Warn("could not read the libvirt domain UUID; later operations will not check it", "target", t.Name, "err", uuidErr)
	}
	k, hostKeyErr := m.readHostKey(ctx, t)
	if hostKeyErr != nil {
		slog.Debug("could not read the guest host key", "target", t.Name, "err", hostKeyErr)
	} else {
		t.HostKey = k
	}
	switch {
	case uuidErr != nil && hostKeyErr != nil:
		return fmt.Errorf("%w; %w", uuidErr, hostKeyErr)
	case uuidErr != nil:
		return uuidErr
	default:
		return hostKeyErr
	}
}

// baseImageSHA256 is the digest of a base image. libvirt hands a backing
// file to its qemu account (mode 0600) while a domain uses it, so the
// digest is also kept next to the image (<image>.sha256: digest, size and
// mtime) when it could be computed, and reused while the image's size and
// mtime still match.
func baseImageSHA256(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	sidecar := path + ".sha256"
	stamp := fmt.Sprintf("%d %d", fi.Size(), fi.ModTime().UnixNano())
	if data, err := os.ReadFile(sidecar); err == nil {
		if sum, rest, ok := strings.Cut(strings.TrimSpace(string(data)), " "); ok && rest == stamp && len(sum) == sha256.Size*2 {
			return sum, nil
		}
	}
	sum, err := fileSHA256(path)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(sidecar, []byte(sum+" "+stamp+"\n"), 0o644); err != nil {
		slog.Debug("could not keep the base image digest", "path", sidecar, "err", err)
	}
	return sum, nil
}

// fileSHA256 is the hex digest of the file at path.
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
