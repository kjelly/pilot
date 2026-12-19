package rawgrant

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
	"time"

	"github.com/kjelly/pilot/internal/mcpwire"
)

// ErrAlreadyClaimed is returned by ClaimGrant when the grant has been
// claimed before, by this session or another.
var ErrAlreadyClaimed = errors.New("the grant has already been claimed")

// Claim is the record that makes a grant one session's: a file created
// exclusively under the data dir the moment the session starts. It binds the
// grant (by hash) to the session, so a call can tell whether the grant it
// finds on disk is the one this session started with.
type Claim struct {
	SessionID   string `json:"session_id"`
	GrantSHA256 string `json:"grant_sha256"`
	SigSHA256   string `json:"sig_sha256"`
	ClaimedAt   string `json:"claimed_at"` // RFC 3339, UTC
}

const maxClaimBytes = 4 << 10

// sha256Hex returns the lowercase hex SHA-256 of data.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// claimGrant claims the grant with id for c.SessionID. The claim file is
// created with O_EXCL: of any number of sessions racing for one grant, one
// creates it and the others get ErrAlreadyClaimed (carrying, when it can be
// read, the claiming session). The file and the directory are synced before
// it returns. Nothing ever removes or rewrites a claim: a grant that was used
// is used for good, even if the session that used it failed to start.
func (l Layout) claimGrant(id string, c Claim) error {
	if !mcpwire.ValidGrantID(id) {
		return fmt.Errorf("invalid grant id")
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	root, err := openDataDirs(l.data, mcpwire.DataMCPDir+"/"+claimsDirName)
	if err != nil {
		return fmt.Errorf("claims directory: %w", err)
	}
	defer root.Close()
	f, err := root.OpenFile(id+grantSuffix, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return l.alreadyClaimed(root, id)
		}
		return fmt.Errorf("create the claim: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write the claim: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync the claim: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close the claim: %w", err)
	}
	if err := syncDir(root); err != nil {
		return fmt.Errorf("sync the claims directory: %w", err)
	}
	return nil
}

// claimedError carries who holds a claim, when that can be read.
type claimedError struct{ by string }

// Error says the grant was claimed, and by whom when that is known.
func (e *claimedError) Error() string {
	if e.by == "" {
		return ErrAlreadyClaimed.Error()
	}
	return fmt.Sprintf("%v (by session %s)", ErrAlreadyClaimed, e.by)
}

// Unwrap makes errors.Is(err, ErrAlreadyClaimed) true.
func (e *claimedError) Unwrap() error { return ErrAlreadyClaimed }

func (l Layout) alreadyClaimed(root *os.Root, id string) error {
	// A claim that cannot be read or is half written still counts as used.
	c, err := readClaimIn(root, id)
	if err != nil || !mcpwire.ValidSessionID(c.SessionID) {
		return &claimedError{}
	}
	return &claimedError{by: c.SessionID}
}

// readClaim reads the claim of the grant with id.
func (l Layout) readClaim(id string) (Claim, error) {
	root, err := openClaimsRoot(l.data)
	if err != nil {
		return Claim{}, err
	}
	defer root.Close()
	return readClaimIn(root, id)
}

func openClaimsRoot(dataDir string) (*os.Root, error) {
	droot, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer droot.Close()
	rel := mcpwire.DataMCPDir + "/" + claimsDirName
	if err := requireRealDir(droot, rel); err != nil {
		return nil, err
	}
	return droot.OpenRoot(rel)
}

func readClaimIn(root *os.Root, id string) (Claim, error) {
	f, err := root.OpenFile(id+grantSuffix, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Claim{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Claim{}, err
	}
	if !info.Mode().IsRegular() {
		return Claim{}, errors.New("the claim is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxClaimBytes+1))
	if err != nil {
		return Claim{}, err
	}
	if len(data) > maxClaimBytes {
		return Claim{}, errors.New("the claim is too large")
	}
	var c Claim
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Claim{}, fmt.Errorf("the claim is not readable: %w", err)
	}
	if c.GrantSHA256 == "" || !mcpwire.ValidSessionID(c.SessionID) {
		return Claim{}, errors.New("the claim is incomplete")
	}
	return c, nil
}

// claimedAt formats a claim time.
func claimedAt(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// syncDir fsyncs the directory root names, so a file created in it survives
// a crash.
func syncDir(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
