package rawgrant

import (
	"context"
	"errors"
	"slices"
)

// Outcomes of a call, as call_end records them.
const (
	OutcomeCompleted      = "completed"       // the command ran and exited 0
	OutcomeCommandNonzero = "command_nonzero" // the command ran and exited non-zero
	OutcomeUnreachable    = "unreachable"     // ansible could not reach the host
	OutcomeTimeout        = "timeout"         // the step ran out of time
	OutcomeInterrupted    = "interrupted"     // the request was cancelled
	OutcomeUnknown        = "unknown"         // no result that says which of the above
)

// Error kinds of a call_end: a closed set, so that no text from a command's
// output or from Ansible's stderr can reach the trail through an error.
const (
	ErrKindNone             = ""
	ErrKindRequestCancelled = "request_cancelled"
	ErrKindTimeout          = "timeout"
	ErrKindUnreachable      = "unreachable"
	ErrKindRunError         = "run_error"
	ErrKindNoResult         = "no_result"
	ErrKindModuleFailed     = "module_failed"
)

var (
	outcomes   = []string{OutcomeCompleted, OutcomeCommandNonzero, OutcomeUnreachable, OutcomeTimeout, OutcomeInterrupted, OutcomeUnknown}
	errorKinds = []string{ErrKindNone, ErrKindRequestCancelled, ErrKindTimeout, ErrKindUnreachable, ErrKindRunError, ErrKindNoResult, ErrKindModuleFailed}
	endReasons = []string{"client_disconnect", "max_duration", "shutdown", "error"}
)

// GrantRef is what every event says about the grant.
type GrantRef struct {
	ID                   string `json:"id"`
	SHA256               string `json:"sha256,omitempty"`
	SigSHA256            string `json:"sig_sha256,omitempty"`
	Principal            string `json:"principal,omitempty"`
	SignerType           string `json:"signer_type,omitempty"`
	SignerFP             string `json:"signer_fp,omitempty"`
	NotAfter             string `json:"not_after,omitempty"`
	AllowedSignersSHA256 string `json:"allowed_signers_sha256,omitempty"`
}

// ClientRef is what the client said about itself. None of it is verified:
// the user name comes from the snapshot manifest and the MCP client name from
// its own initialize message. The operator's identity is the grant's
// principal (the approver) and the SSH login that reached the deploy node,
// which the container cannot see.
type ClientRef struct {
	User      string `json:"user,omitempty"`
	MCPClient string `json:"mcp_client,omitempty"`
	Verified  bool   `json:"verified"`
}

// TargetRef is the host a call names and how the inventory reaches it.
type TargetRef struct {
	Host         string `json:"host"`
	ResolvedAddr string `json:"resolved_addr,omitempty"`
	Connection   string `json:"connection,omitempty"`
	RemoteUser   string `json:"remote_user,omitempty"`
	Become       bool   `json:"become"`
}

// ResultRef is the outcome of a call, recorded by call_end. It holds sizes,
// never output.
type ResultRef struct {
	Outcome     string `json:"outcome"`
	RC          int    `json:"rc"`
	RCKnown     bool   `json:"rc_known"`
	DurationMS  int64  `json:"duration_ms"`
	StdoutBytes int    `json:"stdout_bytes"`
	StderrBytes int    `json:"stderr_bytes"`
	ErrorKind   string `json:"error_kind"`
}

// Event is one audit document.
type Event struct {
	Schema            string     `json:"schema"`
	Event             string     `json:"event"`
	Seq               int        `json:"seq"`
	CallID            string     `json:"call_id,omitempty"`
	SessionID         string     `json:"session_id"`
	Env               string     `json:"env"`
	Time              string     `json:"time"`
	Grant             GrantRef   `json:"grant"`
	Client            ClientRef  `json:"client"`
	CommitSHA         string     `json:"commit_sha,omitempty"`
	ContentDigest     string     `json:"content_digest,omitempty"`
	PilotBinarySHA256 string     `json:"pilot_binary_sha256,omitempty"`
	Target            *TargetRef `json:"target,omitempty"`
	Command           *Summary   `json:"command,omitempty"`
	Result            *ResultRef `json:"result,omitempty"`
	// Reason is the refusal's reason code on session_denied and call_denied,
	// and why the session ended on session_end. Detail is the refusal's
	// explanation.
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// ClassifyInput is what a caller knows about how a command call ended.
type ClassifyInput struct {
	// RunErr is the error the ad-hoc run returned (it may wrap ansible's
	// stderr; ClassifyOutcome only looks at its kind, never its text).
	RunErr error
	// RequestErr is the request context's error at the end of the call:
	// non-nil when the client cancelled or the request's own deadline passed.
	RequestErr error
	// Unreachable is Ansible's unreachable verdict for the host.
	Unreachable bool
	// RC and RCKnown are the command's exit status, when there is one.
	RC      int
	RCKnown bool
}

// ClassifyOutcome maps how a call ended to the Outcome and ErrorKind the
// trail records. A cancelled request is interrupted whatever else happened
// (the result, if any, may be partial); a step that ran out of time is a
// timeout; a host that was not reached is unreachable; otherwise the
// command's own exit status decides, and the absence of one is unknown.
func ClassifyOutcome(in ClassifyInput) (outcome, errorKind string) {
	switch {
	case errors.Is(in.RequestErr, context.Canceled):
		return OutcomeInterrupted, ErrKindRequestCancelled
	case errors.Is(in.RunErr, context.DeadlineExceeded), errors.Is(in.RequestErr, context.DeadlineExceeded):
		return OutcomeTimeout, ErrKindTimeout
	case errors.Is(in.RunErr, context.Canceled):
		return OutcomeInterrupted, ErrKindRequestCancelled
	case in.Unreachable:
		return OutcomeUnreachable, ErrKindUnreachable
	case in.RunErr != nil:
		return OutcomeUnknown, ErrKindRunError
	case !in.RCKnown:
		return OutcomeUnknown, ErrKindNoResult
	case in.RC == 0:
		return OutcomeCompleted, ErrKindNone
	default:
		return OutcomeCommandNonzero, ErrKindNone
	}
}

// pick returns v when it is one of allowed, and fallback otherwise.
func pick(v string, allowed []string, fallback string) string {
	if slices.Contains(allowed, v) {
		return v
	}
	return fallback
}
