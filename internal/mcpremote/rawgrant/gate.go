package rawgrant

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/mcpwire"
)

// ErrHostNotInInventory is what a HostResolver returns for a name that is not
// an exact inventory host.
var ErrHostNotInInventory = errors.New("the host is not in the inventory")

// ErrClosed is returned for a call after the session ended.
var ErrClosed = errors.New("the raw session has ended")

// HostInfo is how the inventory reaches one host, as the caller's inventory
// resolution reports it.
type HostInfo struct {
	// Connection is the effective ansible_connection; "" means it is not
	// set, which Ansible runs as ssh. A value that is a template, or any
	// connection but ssh (local, docker, kubectl, …), is refused: a raw
	// command must reach a remote host over SSH, and "the host" must not
	// turn out to be the deploy node's own container.
	Connection   string
	ResolvedAddr string
	RemoteUser   string
	Become       bool
}

// HostResolver looks a host up in the session's inventory. The gate calls it
// at startup for every host of the grant and again on every call, so the
// answer is never older than the call.
type HostResolver interface {
	// ResolveHost returns ErrHostNotInInventory unless host is exactly one
	// inventory host name (never a pattern or a group).
	ResolveHost(ctx context.Context, host string) (HostInfo, error)
}

// Config is one raw session.
type Config struct {
	Env       string
	SessionID string
	GrantID   string
	// ContentDigest is the digest of the snapshot this session serves; the
	// grant must have been approved for exactly it.
	ContentDigest     string
	CommitSHA         string
	PilotBinarySHA256 string
	// ClientUser is the (unverified) user name from the snapshot manifest.
	ClientUser string

	// VaultDir and DataDir are the absolute roots (mcpwire.ContainerVaultDir
	// and ContainerDataDir in the container).
	VaultDir string
	DataDir  string

	Hosts HostResolver
	// AnsibleVersion returns the first line `ansible --version` prints on this
	// deploy node ("ansible [core 2.19.2]"). Start refuses a session whose
	// series is not one of ansible.SupportedSeries, or whose version cannot be
	// read (ReasonAnsibleUnsupported): what raw refuses in a command is only
	// known to be complete for the supported series. Required: a gate without
	// it does not start.
	AnsibleVersion func(ctx context.Context) (string, error)
	// Verifier is ssh-keygen; nil uses the default Verifier.
	Verifier *Verifier
	// Audit replaces the directory writer, so that a test can fail the disk.
	Audit AuditWriter
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
}

// Gate is a started raw session: its grant verified and claimed. Every call
// goes through BeginCall.
type Gate struct {
	cfg      Config
	layout   Layout
	verifier *Verifier
	audit    AuditWriter

	mu       sync.Mutex // guards seq, closed, inflight and every event write
	seq      int
	closed   bool
	inflight int // calls that BeginCall returned and Call.End has not yet recorded

	notAfter time.Time
}

func (g *Gate) now() time.Time {
	if g.cfg.Now != nil {
		return g.cfg.Now()
	}
	return time.Now()
}

// Authorization is what a successful check of one host found.
type Authorization struct {
	Host     HostInfo
	Grant    GrantRef
	NotAfter time.Time
}

// Start verifies and claims the grant. It writes nothing outside the audit
// directory and the claim file, and it does so in this order: verify the
// grant, check that the deploy node's ansible-core is a supported series,
// check every host of the grant, record session_start (a session that cannot
// be recorded never claims), claim the grant exclusively, record
// grant_claimed. It returns a
// *DenyError for a grant that is not good (after recording session_denied),
// an *AuditError when the trail cannot be written, or another error for
// anything else; in each case no session exists and the caller sends no
// ready line.
func Start(ctx context.Context, cfg Config) (*Gate, error) {
	g, err := newGate(cfg)
	if err != nil {
		return nil, err
	}
	v, derr := g.verify(ctx, g.now(), false)
	if derr == nil {
		derr = g.checkAnsible(ctx)
	}
	if derr == nil {
		derr = g.checkAllHosts(ctx, v.grant)
	}
	if derr != nil {
		g.recordDenial(EventSessionDenied, v.ref, nil, nil, "", derr)
		_ = g.audit.Close()
		return nil, derr
	}
	if err := g.record(Event{Event: EventSessionStart, Grant: v.ref}); err != nil {
		_ = g.audit.Close()
		return nil, err
	}
	claim := Claim{SessionID: cfg.SessionID, GrantSHA256: v.ref.SHA256, SigSHA256: v.ref.SigSHA256, ClaimedAt: claimedAt(g.now())}
	if err := g.layout.claimGrant(cfg.GrantID, claim); err != nil {
		var d *DenyError
		if errors.Is(err, ErrAlreadyClaimed) {
			d = deny(ReasonAlreadyUsed, "%v", err)
		} else {
			d = deny(ReasonClaimFailed, "%v", err)
		}
		g.recordDenial(EventSessionDenied, v.ref, nil, nil, "", d)
		_ = g.audit.Close()
		if errors.Is(err, ErrAlreadyClaimed) {
			return nil, d
		}
		return nil, fmt.Errorf("rawgrant: claim the grant: %w", err)
	}
	if err := g.record(Event{Event: EventGrantClaimed, Grant: v.ref}); err != nil {
		_ = g.audit.Close()
		return nil, err
	}
	g.notAfter = v.grant.NotAfter
	return g, nil
}

func newGate(cfg Config) (*Gate, error) {
	switch {
	case !mcpwire.ValidEnv(cfg.Env):
		return nil, fmt.Errorf("rawgrant: invalid environment %q", cfg.Env)
	case !mcpwire.ValidSessionID(cfg.SessionID):
		return nil, errors.New("rawgrant: invalid session id")
	case !mcpwire.ValidGrantID(cfg.GrantID):
		return nil, deny(ReasonGrantInvalid, "the grant id must be 32 lowercase hexadecimal characters")
	case cfg.Hosts == nil:
		return nil, errors.New("rawgrant: no host resolver")
	case cfg.AnsibleVersion == nil:
		return nil, errors.New("rawgrant: no ansible version probe")
	}
	layout, err := NewLayout(cfg.VaultDir, cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("rawgrant: %w", err)
	}
	g := &Gate{cfg: cfg, layout: layout, verifier: cfg.Verifier, audit: cfg.Audit}
	if g.audit == nil {
		w, err := NewDirAuditWriter(layout, cfg.SessionID)
		if err != nil {
			return nil, &AuditError{Event: EventSessionStart, Err: err}
		}
		g.audit = w
	}
	return g, nil
}

// verified is a grant that passed every check of the moment.
type verified struct {
	grant Grant
	ref   GrantRef
	src   Sources
}

// verify reads the three files, checks the signature, parses the grant and
// checks it against the session and now. It does everything from scratch:
// there is no cached result to reuse. v.ref is filled as far as the
// verification got, so that a refusal can be recorded with what is known.
// With claim set it also checks the claim this session made.
func (g *Gate) verify(ctx context.Context, now time.Time, claim bool) (verified, *DenyError) {
	v := verified{ref: GrantRef{ID: g.cfg.GrantID}}
	src, err := g.layout.readSources(g.cfg.GrantID)
	if err != nil {
		return v, asDeny(err)
	}
	v.src = src
	v.ref.SHA256, v.ref.SigSHA256, v.ref.AllowedSignersSHA256 = sha256Hex(src.Grant), sha256Hex(src.Sig), sha256Hex(src.AllowedSigners)

	grant, err := ParseGrant(src.Grant)
	if err != nil {
		return v, asDeny(err)
	}
	v.ref.Principal, v.ref.NotAfter = grant.Principal, grant.NotAfter.Format(timeLayout)
	verifier := g.verifier
	if verifier == nil {
		verifier = &Verifier{}
	}
	got, err := verifier.Verify(ctx, src.AllowedSigners, src.Grant, src.Sig, grant.Principal)
	if err != nil {
		return v, asDeny(err)
	}
	v.ref.SignerType, v.ref.SignerFP = got.KeyType, got.Fingerprint
	if err := grant.Check(g.cfg.GrantID, g.cfg.Env, g.cfg.ContentDigest, now); err != nil {
		return v, asDeny(err)
	}
	v.grant = grant
	if claim {
		if d := g.checkClaim(src.Grant); d != nil {
			return v, d
		}
	}
	return v, nil
}

func asDeny(err error) *DenyError {
	var d *DenyError
	if errors.As(err, &d) {
		return d
	}
	return deny(ReasonGrantInvalid, "%v", err)
}

// checkClaim confirms that the claim on disk is this session's and is for
// the grant bytes that were just verified.
func (g *Gate) checkClaim(grantBytes []byte) *DenyError {
	c, err := g.layout.readClaim(g.cfg.GrantID)
	switch {
	case err != nil:
		return deny(ReasonClaimMismatch, "this session's claim on the grant is missing or unreadable")
	case c.SessionID != g.cfg.SessionID:
		return deny(ReasonClaimMismatch, "the grant is claimed by another session")
	case c.GrantSHA256 != sha256Hex(grantBytes):
		return deny(ReasonClaimMismatch, "the grant on disk is not the one this session claimed")
	}
	return nil
}

// isSSH reports whether an effective ansible_connection is SSH. Unset is
// SSH, which is Ansible's default; every other value, including a template
// that might become anything, is not.
func isSSH(connection string) bool {
	return connection == "" || connection == "ssh" || connection == "ansible.builtin.ssh"
}

// checkHost resolves host in the inventory and requires SSH.
func (g *Gate) checkHost(ctx context.Context, host string) (HostInfo, *DenyError) {
	info, err := g.cfg.Hosts.ResolveHost(ctx, host)
	switch {
	case errors.Is(err, ErrHostNotInInventory):
		return HostInfo{}, deny(ReasonHostNotInInventory, "%s is not an inventory host", quoteShort(host))
	case err != nil:
		return HostInfo{}, deny(ReasonHostNotInInventory, "%s could not be resolved in the inventory", quoteShort(host))
	case !isSSH(info.Connection):
		return info, deny(ReasonConnectionNotSSH, "%s is not reached over ssh (ansible_connection is %s)", quoteShort(host), quoteShort(info.Connection))
	}
	return info, nil
}

func (g *Gate) checkAllHosts(ctx context.Context, grant Grant) *DenyError {
	for _, h := range grant.Hosts {
		if _, d := g.checkHost(ctx, h); d != nil {
			return d
		}
	}
	return nil
}

// checkAnsible refuses a deploy node whose ansible-core is not a series raw
// supports. The literal argument LiteralCommandArgs builds (Call.ModuleArgs)
// is what keeps a client's text from being read by Ansible on the controller;
// that was verified for ansible.SupportedSeries only, so another series, or an
// answer that cannot be read, is a refusal and never a guess. It is asked once,
// when the session starts: the image does not change under a running session.
func (g *Gate) checkAnsible(ctx context.Context) *DenyError {
	line, err := g.cfg.AnsibleVersion(ctx)
	if err != nil {
		return deny(ReasonAnsibleUnsupported, "the ansible-core version of this deploy node could not be read: %s", clip(err.Error(), 200))
	}
	series, ok := ansible.SeriesOfVersionLine(line)
	switch {
	case !ok:
		return deny(ReasonAnsibleUnsupported, "ansible --version did not report an ansible-core version (first line %s)", quoteShort(line))
	case !ansible.SeriesSupported(series):
		return deny(ReasonAnsibleUnsupported, "ansible-core %s is not a series raw supports (supported: %s)", series, strings.Join(ansible.SupportedSeries, ", "))
	}
	return nil
}

// Authorize re-reads allowed_signers, the grant, its signature and the claim,
// verifies them again and checks the clock and the host. It writes nothing.
// A call must not use an Authorization from before: BeginCall is the way to
// run one.
func (g *Gate) Authorize(ctx context.Context, host string) (Authorization, error) {
	a, _, err := g.authorize(ctx, host)
	return a, err
}

func (g *Gate) authorize(ctx context.Context, host string) (Authorization, GrantRef, error) {
	v, d := g.verify(ctx, g.now(), true)
	if d != nil {
		return Authorization{}, v.ref, d
	}
	if !v.grant.Has(host) {
		return Authorization{}, v.ref, deny(ReasonHostNotGranted, "%s is not one of the hosts this grant approved", quoteShort(host))
	}
	info, d := g.checkHost(ctx, host)
	if d != nil {
		return Authorization{Host: info}, v.ref, d
	}
	return Authorization{Host: info, Grant: v.ref, NotAfter: v.grant.NotAfter}, v.ref, nil
}

// NotAfter is when the grant ends.
func (g *Gate) NotAfter() time.Time { return g.notAfter }

// GrantID is the grant this session claimed.
func (g *Gate) GrantID() string { return g.cfg.GrantID }

// CallRequest is one tool call, before it runs.
type CallRequest struct {
	Host    string
	Command string
	// MCPClient is the client's own name and version from its initialize
	// message (unverified).
	MCPClient string
}

// Call is an authorized, recorded call. The caller runs the command only
// after BeginCall returned it, then ends it.
type Call struct {
	ID         string
	Host       string
	Authorized Authorization
	// ModuleArgs is the value to give `ansible -m command -a` for this call's
	// command: diagnose.LiteralCommandArgs of the command the client sent. It
	// is the only form of the command that may be handed to Ansible (the
	// client's own text is read by Ansible's argument parsers on the deploy
	// node), and it exists only on a call that was authorized and whose start is
	// on disk.
	ModuleArgs string
	g          *Gate
	ref        GrantRef
	target     TargetRef
	summary    Summary
	mcpClient  string
	start      time.Time
	mu         sync.Mutex
	ended      bool
}

// callEndWait bounds how long End waits for calls that have started and not
// ended: the process's own commands are killed with the session's context, so
// they end promptly, and a handler that never ends its call must not hold the
// session open.
var callEndWait = 10 * time.Second

// BeginCall decides whether one command may run now. It re-verifies
// everything (Authorize), refuses a command that cannot be carried as a literal
// module argument (command_refused: empty, over the limit, a NUL, not UTF-8;
// diagnose.LiteralCommandArgs), and only then records call_start, synced to
// disk, before it returns: when the start cannot be recorded it returns an
// *AuditError and the command must not run. A refusal is a *DenyError,
// recorded as call_denied. The Call it returns carries ModuleArgs, the one
// argument the command may be run with. Every Call that is returned must be
// ended (Call.End): Gate.End waits for the ones still running before it records
// session_end.
func (g *Gate) BeginCall(ctx context.Context, req CallRequest) (*Call, error) {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil, ErrClosed
	}
	g.inflight++
	g.mu.Unlock()
	returned := false
	defer func() {
		if !returned {
			g.callFinished()
		}
	}()
	summary := Summarize(req.Command)
	id, err := randomID()
	if err != nil {
		return nil, fmt.Errorf("rawgrant: call id: %w", err)
	}
	auth, ref, err := g.authorize(ctx, req.Host)
	if err != nil {
		var d *DenyError
		if !errors.As(err, &d) {
			d = deny(ReasonGrantInvalid, "%v", err)
		}
		g.recordDenial(EventCallDenied, ref, &TargetRef{Host: clip(req.Host, maxHostBytes)}, &summary, id, d)
		return nil, d
	}
	target := TargetRef{
		Host: req.Host, ResolvedAddr: auth.Host.ResolvedAddr, Connection: "ssh",
		RemoteUser: auth.Host.RemoteUser, Become: auth.Host.Become,
	}
	// The command is untrusted data and is turned into its literal module
	// argument after the grant and the host are checked, so that a call the
	// grant does not allow gets its authorization reason, and before call_start,
	// so that a command that cannot be run has no start in the trail. It is
	// read exactly as sent. The argument is built once, here, and is what the
	// Call hands out.
	moduleArgs, d := moduleArgsFor(req.Command)
	if d != nil {
		g.recordDenial(EventCallDenied, ref, &target, &summary, id, d)
		return nil, d
	}
	c := &Call{
		ID: id, Host: req.Host, Authorized: auth, ModuleArgs: moduleArgs, g: g, ref: auth.Grant, summary: summary, mcpClient: req.MCPClient,
		target: target,
		start:  g.now(),
	}
	if err := g.record(Event{Event: EventCallStart, CallID: id, Grant: c.ref, Target: &c.target, Command: &c.summary, Client: ClientRef{MCPClient: clip(req.MCPClient, 200)}}); err != nil {
		return nil, err
	}
	returned = true
	return c, nil
}

func (g *Gate) callFinished() {
	g.mu.Lock()
	g.inflight--
	g.mu.Unlock()
}

// waitForCalls waits, up to d, for every started call to end.
func (g *Gate) waitForCalls(d time.Duration) {
	deadline := time.Now().Add(d)
	for {
		g.mu.Lock()
		n := g.inflight
		g.mu.Unlock()
		if n == 0 || !time.Now().Before(deadline) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// CallResult is how a call ended. It carries sizes, never output.
type CallResult struct {
	Outcome     string
	RC          int
	RCKnown     bool
	StdoutBytes int
	StderrBytes int
	ErrorKind   string
}

// End records call_end. It does not take a context: the request may already
// be cancelled, and the trail of a command that ran must still be completed.
// A failure is an *AuditError, and the caller reports the call's trail as
// incomplete (the command has run either way).
func (c *Call) End(res CallResult) error {
	c.mu.Lock()
	if c.ended {
		c.mu.Unlock()
		return errors.New("rawgrant: the call has already ended")
	}
	c.ended = true
	c.mu.Unlock()
	defer c.g.callFinished()
	return c.g.record(Event{
		Event: EventCallEnd, CallID: c.ID, Grant: c.ref, Target: &c.target, Command: &c.summary,
		Client: ClientRef{MCPClient: clip(c.mcpClient, 200)},
		Result: &ResultRef{
			Outcome: pick(res.Outcome, outcomes, OutcomeUnknown), RC: res.RC, RCKnown: res.RCKnown,
			DurationMS:  c.g.now().Sub(c.start).Milliseconds(),
			StdoutBytes: max(res.StdoutBytes, 0), StderrBytes: max(res.StderrBytes, 0),
			ErrorKind: pick(res.ErrorKind, errorKinds, ErrKindRunError),
		},
	})
}

// End records session_end and releases the audit directory. No call begins
// once End has started; the calls that already began are given a bounded
// time to record their call_end first, so that session_end is the last event
// of a session that ended cleanly. A session that has no session_end in its
// directory did not end cleanly: the process was killed or the node went
// down. why is one of client_disconnect, max_duration, shutdown or error.
func (g *Gate) End(why string) error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	g.mu.Unlock()
	g.waitForCalls(callEndWait)
	err := g.record(Event{Event: EventSessionEnd, Reason: pick(why, endReasons, "error")})
	if cerr := g.audit.Close(); err == nil && cerr != nil {
		err = cerr
	}
	return err
}

// record writes one event: the next sequence number, then the document. A
// sequence number is used even when the write fails, so a gap in the trail
// is the mark of a failed write.
func (g *Gate) record(ev Event) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.seq++
	ev.Schema, ev.Seq = AuditSchema, g.seq
	ev.SessionID, ev.Env = g.cfg.SessionID, g.cfg.Env
	ev.Time = g.now().UTC().Format(time.RFC3339Nano)
	if ev.Grant.ID == "" {
		ev.Grant.ID = g.cfg.GrantID
	}
	ev.Client.User, ev.Client.Verified = clip(g.cfg.ClientUser, 200), false
	ev.CommitSHA, ev.ContentDigest, ev.PilotBinarySHA256 = g.cfg.CommitSHA, g.cfg.ContentDigest, g.cfg.PilotBinarySHA256
	data, err := json.Marshal(ev)
	if err != nil {
		return &AuditError{Event: ev.Event, Err: err}
	}
	if err := g.audit.WriteEvent(fmt.Sprintf("%06d-%s.json", ev.Seq, ev.Event), append(data, '\n')); err != nil {
		return &AuditError{Event: ev.Event, Err: err}
	}
	return nil
}

// recordDenial records a refusal. The refusal stands when the record fails;
// the failure is kept on the DenyError.
func (g *Gate) recordDenial(event string, ref GrantRef, target *TargetRef, summary *Summary, callID string, d *DenyError) {
	if err := g.record(Event{Event: event, CallID: callID, Grant: ref, Target: target, Command: summary, Reason: d.Reason, Detail: clip(d.Detail, 300)}); err != nil {
		d.AuditErr = err
	}
}

func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// clip bounds a string that came from outside before it is written down.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
