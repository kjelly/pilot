package rawgrant

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kjelly/pilot/internal/mcpwire"
)

// Names under the environment's .vault.
const (
	rawDirName     = "mcp-raw"
	signersName    = "allowed_signers"
	grantsDirName  = "grants"
	grantSuffix    = ".json"
	sigSuffix      = ".json.sig"
	claimsDirName  = "raw-claims"
	auditDirName   = "audit"
	auditRawName   = "raw"
	maxSignersSize = 64 << 10
	maxSigSize     = 16 << 10
)

// Layout derives every path the raw gate reads or writes from the two
// absolute roots pilot mcp remote was given: the environment's read-only
// .vault and its data dir. Callers resolve those two paths once (§5.11);
// nothing here calls filepath.Abs again, and the grant id is checked before
// it becomes part of a name.
type Layout struct {
	vault string
	data  string
}

// NewLayout returns the Layout for the two roots, which must be absolute.
func NewLayout(vaultDir, dataDir string) (Layout, error) {
	for name, p := range map[string]string{"vault directory": vaultDir, "data directory": dataDir} {
		if !filepath.IsAbs(p) {
			return Layout{}, fmt.Errorf("the %s %q must be an absolute path", name, p)
		}
	}
	return Layout{vault: vaultDir, data: dataDir}, nil
}

// RawDir is the directory the operator installs signers and grants in.
func (l Layout) RawDir() string { return filepath.Join(l.vault, rawDirName) }

// SignersPath is the allowed_signers file.
func (l Layout) SignersPath() string { return filepath.Join(l.RawDir(), signersName) }

// GrantPath is where the grant with id is installed; id must be a valid
// grant id, which is never joined into a path otherwise.
func (l Layout) GrantPath(id string) string {
	return filepath.Join(l.RawDir(), grantsDirName, id+grantSuffix)
}

// SigPath is where the signature of the grant with id is installed.
func (l Layout) SigPath(id string) string {
	return filepath.Join(l.RawDir(), grantsDirName, id+sigSuffix)
}

// ClaimsDir holds one file per claimed grant.
func (l Layout) ClaimsDir() string {
	return filepath.Join(l.data, mcpwire.DataMCPDir, claimsDirName)
}

// ClaimPath is the claim of the grant with id.
func (l Layout) ClaimPath(id string) string { return filepath.Join(l.ClaimsDir(), id+grantSuffix) }

// AuditRoot holds one directory per raw session.
func (l Layout) AuditRoot() string {
	return filepath.Join(l.data, mcpwire.DataMCPDir, auditDirName, auditRawName)
}

// AuditDir is the audit directory of session sessionID.
func (l Layout) AuditDir(sessionID string) string { return filepath.Join(l.AuditRoot(), sessionID) }

// Sources are the three files an authorization is made from, read once so
// that verification and parsing see the same bytes.
type Sources struct {
	AllowedSigners []byte
	Grant          []byte
	Sig            []byte
}

// readSources reads allowed_signers, the grant and its signature from the
// deploy node. mcp-raw and grants must be real directories, every file a
// regular file that group and others cannot write, opened without following
// a symlink. A refusal is a *DenyError.
func (l Layout) readSources(id string) (Sources, error) {
	if !mcpwire.ValidGrantID(id) {
		return Sources{}, deny(ReasonGrantInvalid, "the grant id must be 32 lowercase hexadecimal characters")
	}
	vroot, err := os.OpenRoot(l.vault)
	if err != nil {
		return Sources{}, deny(ReasonNotConfigured, "cannot open the vault directory: %s", describeIOError(err))
	}
	defer vroot.Close()
	if err := requireRealDir(vroot, rawDirName); err != nil {
		return Sources{}, deny(ReasonNotConfigured, "%s/ is not set up: %s", rawDirName, describeIOError(err))
	}
	rroot, err := vroot.OpenRoot(rawDirName)
	if err != nil {
		return Sources{}, deny(ReasonNotConfigured, "cannot open %s/: %s", rawDirName, describeIOError(err))
	}
	defer rroot.Close()

	var src Sources
	if src.AllowedSigners, err = readRegularFile(rroot, signersName, maxSignersSize); err != nil {
		return Sources{}, deny(ReasonNotConfigured, "%s/%s: %s", rawDirName, signersName, describeIOError(err))
	}
	if strings.TrimSpace(string(src.AllowedSigners)) == "" {
		return Sources{}, deny(ReasonNotConfigured, "%s/%s is empty: no one may approve a raw session", rawDirName, signersName)
	}
	if err := requireRealDir(rroot, grantsDirName); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Sources{}, deny(ReasonGrantNotFound, "%s/%s/ does not exist", rawDirName, grantsDirName)
		}
		return Sources{}, deny(ReasonGrantInvalid, "%s/%s/: %s", rawDirName, grantsDirName, describeIOError(err))
	}
	groot, err := rroot.OpenRoot(grantsDirName)
	if err != nil {
		return Sources{}, deny(ReasonGrantInvalid, "cannot open %s/%s/: %s", rawDirName, grantsDirName, describeIOError(err))
	}
	defer groot.Close()
	if src.Grant, err = readRegularFile(groot, id+grantSuffix, MaxGrantBytes); err != nil {
		return Sources{}, grantFileProblem("grant", err)
	}
	if src.Sig, err = readRegularFile(groot, id+sigSuffix, maxSigSize); err != nil {
		return Sources{}, grantFileProblem("signature", err)
	}
	return src, nil
}

func grantFileProblem(what string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return deny(ReasonGrantNotFound, "the %s file is not installed", what)
	}
	return deny(ReasonGrantInvalid, "the %s file: %s", what, describeIOError(err))
}

// requireRealDir checks that name, inside root, is a directory and not a
// symlink to one.
func requireRealDir(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is %s, not a directory", name, describeMode(info.Mode()))
	}
	return nil
}

func describeMode(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "a symlink"
	case m.IsRegular():
		return "a regular file"
	case m.IsDir():
		return "a directory"
	default:
		return "a special file"
	}
}

// readRegularFile reads name, inside root, up to max bytes. The file must be
// a regular file that is neither group- nor world-writable; a symlink or a
// FIFO is refused before it is opened (a FIFO would block), and the open
// itself does not follow a symlink and does not block.
func readRegularFile(root *os.Root, name string, max int64) ([]byte, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("it is %s, not a regular file", describeMode(before.Mode()))
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !info.Mode().IsRegular() || !os.SameFile(before, info):
		return nil, errors.New("it changed while it was being opened")
	case info.Mode().Perm()&0o022 != 0:
		return nil, fmt.Errorf("it is writable by group or others (mode %04o)", info.Mode().Perm())
	case info.Size() > max:
		return nil, fmt.Errorf("it is larger than %d bytes", max)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("it is larger than %d bytes", max)
	}
	return data, nil
}

// describeIOError says what went wrong with a file in words that tell the
// operator what to fix, without a path or any file content.
func describeIOError(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "does not exist"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied: the container runs as root without CAP_DAC_OVERRIDE, so every file under mcp-raw/ must be owned by root (or readable by others) on the deploy node"
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// openDataDirs opens the data dir and, inside it, rel as a directory root,
// creating the directories (mode 0700) that are missing. rel must be a
// clean relative path.
func openDataDirs(dataDir, rel string) (*os.Root, error) {
	if !fs.ValidPath(rel) || rel == "." || path.IsAbs(rel) {
		return nil, fmt.Errorf("invalid directory %q", rel)
	}
	droot, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer droot.Close()
	if err := droot.MkdirAll(rel, 0o700); err != nil {
		return nil, err
	}
	if err := requireRealDir(droot, rel); err != nil {
		return nil, err
	}
	return droot.OpenRoot(rel)
}
