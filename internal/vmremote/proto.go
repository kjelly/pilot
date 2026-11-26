// Package vmremote runs vm-target operations on a remote KVM host: the
// controller (Client) starts `pilot vm-target worker` over ssh for each
// request, writes one JSON request to its stdin and reads one JSON response
// from its stdout. There is no long-lived connection, framing or daemon, and
// nothing a caller supplies reaches the remote command line: that line holds
// only fixed words and paths that passed config validation
// (docs/superpowers/specs/2026-11-26-remote-vm-target-spec.md §4.4, D4).
//
// The worker is the controller's own binary, uploaded by EnsureWorker, so
// both ends always speak the same version of this protocol.
package vmremote

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/kjelly/pilot/internal/vmtarget"
)

// ProtocolVersion is the "v" of every request and response.
const ProtocolVersion = 1

// MaxRequestBytes bounds a request; a larger one is refused unread.
const MaxRequestBytes = 16 << 20

// MaxResponseBytes bounds what the controller reads from the worker's
// stdout (exec output is carried in the response).
const MaxResponseBytes = 64 << 20

// Operations a worker performs.
const (
	OpUp         = "up"
	OpGet        = "get"
	OpList       = "list"
	OpDown       = "down"
	OpExec       = "exec"
	OpSnapshot   = "snapshot"
	OpRollback   = "rollback"
	OpReset      = "reset"
	OpResizeDisk = "resize_disk"
)

// mutatingOps change the remote host; a transport failure leaves their
// result unknown.
var mutatingOps = map[string]bool{OpUp: true, OpDown: true, OpSnapshot: true, OpRollback: true, OpReset: true, OpResizeDisk: true}

// Error kinds a worker reports.
const (
	KindNotFound       = "not_found"
	KindUUIDMismatch   = "uuid_mismatch"
	KindInvalidRequest = "invalid_request"
	KindFailed         = "failed"
)

// Request is one operation on one target (Name is the libvirt domain name
// on the remote host; empty for list).
type Request struct {
	V    int             `json:"v"`
	Op   string          `json:"op"`
	Name string          `json:"name,omitempty"`
	Args json.RawMessage `json:"args,omitempty"`
}

// UpArgs are the vmtarget.Options a remote Up accepts. Services is not
// among them: a remote target bootstraps without host services (spec §3.2).
type UpArgs struct {
	BaseImage     string        `json:"base_image"`
	SSHUser       string        `json:"ssh_user,omitempty"`
	VCPUs         int           `json:"vcpus,omitempty"`
	MemoryMB      int           `json:"memory_mb,omitempty"`
	DiskGB        int           `json:"disk_gb,omitempty"`
	Network       string        `json:"network,omitempty"`
	Hosts         []string      `json:"hosts,omitempty"`
	SSHTimeout    time.Duration `json:"ssh_timeout,omitempty"`
	BootTimeout   time.Duration `json:"boot_timeout,omitempty"`
	KeepOnFailure bool          `json:"keep_on_failure,omitempty"`
	// ExtraAuthorizedKeys are the controller's public keys; the worker's
	// vmtarget validates them (vmtarget.ValidateAuthorizedKeys).
	ExtraAuthorizedKeys []string `json:"extra_authorized_keys,omitempty"`
}

// ExecArgs run argv in the guest with Stdin as its standard input. Stdin
// may hold a secret: the worker never logs it or puts it in an error.
type ExecArgs struct {
	Argv  []string `json:"argv"`
	Stdin []byte   `json:"stdin_b64,omitempty"`
}

// TagArgs name a snapshot.
type TagArgs struct {
	Tag string `json:"tag"`
}

// ResizeArgs grow the root disk.
type ResizeArgs struct {
	NewGB int `json:"new_gb"`
}

// Response is the worker's answer. OK false carries Error.
type Response struct {
	V       int         `json:"v"`
	OK      bool        `json:"ok"`
	Target  *Target     `json:"target,omitempty"`
	Targets []Target    `json:"targets,omitempty"`
	Exec    *ExecResult `json:"exec,omitempty"`
	Error   *Error      `json:"error"`
}

// Target is a target as the worker's Manager sees it. Its paths (Dir,
// KeyPath, ...) are paths on the remote host. A running target in a
// response to up, get, rollback or reset always carries its HostKey.
type Target struct {
	vmtarget.Target
}

// ExecResult is a guest command's output and exit code.
type ExecResult struct {
	Stdout   []byte `json:"stdout_b64"`
	Stderr   []byte `json:"stderr_b64"`
	ExitCode int    `json:"exit_code"`
}

// Error is a failure the worker reports.
type Error struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

// decodeStrict decodes exactly one JSON value into v: unknown fields and
// anything after the value are errors.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("more than one JSON value")
	}
	return nil
}
