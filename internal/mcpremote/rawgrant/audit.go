package rawgrant

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"syscall"

	"github.com/kjelly/pilot/internal/mcpwire"
)

// AuditSchema is the schema field of every audit event.
const AuditSchema = "pilot-mcp-raw-audit/v1"

// Event names.
const (
	EventSessionStart  = "session_start"
	EventSessionDenied = "session_denied"
	EventGrantClaimed  = "grant_claimed"
	EventCallDenied    = "call_denied"
	EventCallStart     = "call_start"
	EventCallEnd       = "call_end"
	EventSessionEnd    = "session_end"
)

// AuditWriter stores one audit event document durably under a name of the
// form <seq:06d>-<event>.json. A name is written once: WriteEvent never
// replaces a document, and a failure leaves no partial document behind
// under that name. The default writer is DirAuditWriter; Config.Audit
// replaces it, which is how a test makes the disk fail.
type AuditWriter interface {
	WriteEvent(name string, data []byte) error
	Close() error
}

var auditNamePattern = regexp.MustCompile(`^[0-9]{6}-[a-z_]{1,32}\.json$`)

// DirAuditWriter writes each event as its own file, created exclusively
// (mode 0600), synced, with the directory synced after it. Files are only
// ever added; nothing here modifies or deletes a finished event.
type DirAuditWriter struct {
	root *os.Root
}

// NewDirAuditWriter creates (mode 0700) and opens the audit directory of
// session sessionID, under <data>/mcp/audit/raw/.
func NewDirAuditWriter(l Layout, sessionID string) (*DirAuditWriter, error) {
	if !mcpwire.ValidSessionID(sessionID) {
		return nil, errors.New("invalid session id")
	}
	root, err := openDataDirs(l.data, mcpwire.DataMCPDir+"/"+auditDirName+"/"+auditRawName+"/"+sessionID)
	if err != nil {
		return nil, err
	}
	return &DirAuditWriter{root: root}, nil
}

// WriteEvent stores one event document.
func (w *DirAuditWriter) WriteEvent(name string, data []byte) error {
	if !auditNamePattern.MatchString(name) {
		return fmt.Errorf("invalid audit file name %q", name)
	}
	f, err := w.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		w.discard(name)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		w.discard(name)
		return err
	}
	if err := f.Close(); err != nil {
		w.discard(name)
		return err
	}
	return syncDir(w.root)
}

// discard removes a document that could not be completed, so a reader of the
// trail never meets a half-written event. The sequence number stays used: a
// gap marks the failed write.
func (w *DirAuditWriter) discard(name string) { _ = w.root.Remove(name) }

// Close releases the directory.
func (w *DirAuditWriter) Close() error { return w.root.Close() }
