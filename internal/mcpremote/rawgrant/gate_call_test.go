package rawgrant

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func (r *rig) call(g *Gate, host, command string) (*Call, error) {
	return g.BeginCall(context.Background(), CallRequest{Host: host, Command: command, MCPClient: "test-client 1.0"})
}

func TestRawCallRunsAndIsRecordedBeforeAndAfter(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	dir := r.auditDir(sessionA)

	c, err := r.call(g, "web-1", "systemctl status nginx")
	if err != nil {
		t.Fatal(err)
	}
	// The command would run here: call_start is already on disk.
	events := eventsOf(t, dir)
	start := lastEvent(t, events)
	if start.Event != EventCallStart || start.CallID != c.ID || start.Seq != 3 {
		t.Fatalf("at execution time the last event is %+v", start)
	}
	if start.Target == nil || start.Target.Host != "web-1" || start.Target.ResolvedAddr != "192.0.2.10" || start.Target.Connection != "ssh" ||
		start.Target.RemoteUser != "ops" || !start.Target.Become {
		t.Fatalf("target = %+v", start.Target)
	}
	if start.Command == nil || start.Command.Summary != "systemctl status nginx" || start.Command.Argc != 3 || start.Command.Bytes != len("systemctl status nginx") {
		t.Fatalf("command = %+v", start.Command)
	}
	if start.Client.MCPClient != "test-client 1.0" || start.Client.Verified {
		t.Fatalf("client = %+v", start.Client)
	}
	if c.Authorized.Host.RemoteUser != "ops" || c.Authorized.NotAfter.IsZero() {
		t.Fatalf("authorization = %+v", c.Authorized)
	}

	r.clk.advance(1500 * time.Millisecond)
	if err := c.End(CallResult{Outcome: OutcomeCompleted, RC: 0, RCKnown: true, StdoutBytes: 120, StderrBytes: 3}); err != nil {
		t.Fatal(err)
	}
	end := lastEvent(t, eventsOf(t, dir))
	if end.Event != EventCallEnd || end.CallID != c.ID || end.Result == nil {
		t.Fatalf("call_end = %+v", end)
	}
	if res := *end.Result; res.Outcome != OutcomeCompleted || res.RC != 0 || !res.RCKnown || res.DurationMS != 1500 || res.StdoutBytes != 120 || res.StderrBytes != 3 || res.ErrorKind != "" {
		t.Fatalf("result = %+v", res)
	}
	if end.Command == nil || end.Command.Summary != "systemctl status nginx" {
		t.Fatalf("call_end lost the command: %+v", end.Command)
	}
	if err := c.End(CallResult{Outcome: OutcomeCompleted}); err == nil {
		t.Fatal("a call ended twice")
	}
	if n := len(eventsOf(t, dir)); n != 4 {
		t.Fatalf("a second End wrote %d events", n)
	}
}

func TestRawCallEndedAfterTheRequestIsCancelledIsStillRecorded(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	ctx, cancel := context.WithCancel(context.Background())
	c, err := g.BeginCall(ctx, CallRequest{Host: "web-1", Command: "sleep 100"})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	outcome, kind := ClassifyOutcome(ClassifyInput{RequestErr: ctx.Err(), RunErr: ctx.Err()})
	if err := c.End(CallResult{Outcome: outcome, ErrorKind: kind}); err != nil {
		t.Fatal(err)
	}
	end := lastEvent(t, eventsOf(t, r.auditDir(sessionA)))
	if end.Event != EventCallEnd || end.Result.Outcome != OutcomeInterrupted || end.Result.ErrorKind != ErrKindRequestCancelled {
		t.Fatalf("call_end = %+v", end.Result)
	}
	// A request that is already cancelled does not start a call.
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	c2, err := g.BeginCall(ctx2, CallRequest{Host: "web-1", Command: "uptime"})
	if c2 != nil || ReasonOf(err) != ReasonVerifierUnavailable {
		t.Fatalf("BeginCall with a cancelled request = %v, %v", c2, err)
	}
	for _, ev := range eventsOf(t, r.auditDir(sessionA)) {
		if ev.Event == EventCallStart && ev.CallID != c.ID {
			t.Fatalf("a cancelled request was recorded as started: %+v", ev)
		}
	}
}

// Every call starts from the files on disk, not from what the session saw at
// startup. Each row changes one thing under a running session and asserts
// that the next call is refused, recorded as call_denied, and never recorded
// as started.
func TestRawCallReverifiesEverythingEachTime(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "ssh-keygen")
	cases := []struct {
		name    string
		host    string
		command string
		change  func(r *rig, g *Gate)
		reason  string
	}{
		{"the control", "web-1", "uptime", func(r *rig, g *Gate) {}, ""},
		{"the grant expires", "web-1", "uptime", func(r *rig, g *Gate) { r.clk.set(time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)) }, ReasonExpired},
		{"one second before the end is still fine", "web-1", "uptime", func(r *rig, g *Gate) { r.clk.set(time.Date(2026, 12, 19, 0, 59, 59, 0, time.UTC)) }, ""},
		{"the grant is deleted", "web-1", "uptime", func(r *rig, g *Gate) { os.Remove(filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json")) }, ReasonGrantNotFound},
		{"the signature is deleted", "web-1", "uptime", func(r *rig, g *Gate) {
			os.Remove(filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json.sig"))
		}, ReasonGrantNotFound},
		{"the signer is removed from allowed_signers", "web-1", "uptime", func(r *rig, g *Gate) {
			r.writeFile("mcp-raw/allowed_signers", []byte(newSigner(t, "other").signersLine(principalAlice)))
		}, ReasonSignatureInvalid},
		{"allowed_signers is emptied", "web-1", "uptime", func(r *rig, g *Gate) { r.writeFile("mcp-raw/allowed_signers", nil) }, ReasonNotConfigured},
		{"the signer is demoted to another principal", "web-1", "uptime", func(r *rig, g *Gate) {
			r.writeFile("mcp-raw/allowed_signers", []byte(r.key.signersLine("bob@example.invalid")))
		}, ReasonPrincipalNotListed},
		{"the grant is replaced by another valid one with the same id", "web-1", "uptime", func(r *rig, g *Gate) {
			r.grant["hosts"] = []string{"web-1", "web-2", "db-1"}
			r.resign()
		}, ReasonClaimMismatch},
		{"the grant is replaced by another valid one that is shorter", "web-1", "uptime", func(r *rig, g *Gate) {
			r.grant["not_after"] = "2026-12-19T00:30:00Z"
			r.resign()
		}, ReasonClaimMismatch},
		{"the grant is rewritten without its signature changing", "web-1", "uptime", func(r *rig, g *Gate) {
			r.install(append(append([]byte{}, r.signed...), ' '), r.sig)
		}, ReasonSignatureInvalid},
		{"the claim is deleted", "web-1", "uptime", func(r *rig, g *Gate) { os.Remove(r.claimFile()) }, ReasonClaimMismatch},
		{"the claim names another session", "web-1", "uptime", func(r *rig, g *Gate) {
			l := newLayoutT(t, r.vault, r.data)
			c, _ := l.readClaim(testGrantID)
			c.SessionID = sessionB
			rewriteClaim(t, r, c)
		}, ReasonClaimMismatch},
		{"the claim names another grant", "web-1", "uptime", func(r *rig, g *Gate) {
			l := newLayoutT(t, r.vault, r.data)
			c, _ := l.readClaim(testGrantID)
			c.GrantSHA256 = sha256Hex([]byte("another grant"))
			rewriteClaim(t, r, c)
		}, ReasonClaimMismatch},
		{"the claim is garbage", "web-1", "uptime", func(r *rig, g *Gate) { mustWriteFile(r.t, r.claimFile(), []byte("x"), 0o600) }, ReasonClaimMismatch},
		{"a host the grant does not name", "db-1", "uptime", func(r *rig, g *Gate) {}, ReasonHostNotGranted},
		{"a host that is neither granted nor in the inventory", "ghost", "uptime", func(r *rig, g *Gate) {}, ReasonHostNotGranted},
		{"the host all", "all", "uptime", func(r *rig, g *Gate) {}, ReasonHostNotGranted},
		{"a host pattern", "web*", "uptime", func(r *rig, g *Gate) {}, ReasonHostNotGranted},
		{"a host list", "web-1,web-2", "uptime", func(r *rig, g *Gate) {}, ReasonHostNotGranted},
		{"a host in another case", "WEB-1", "uptime", func(r *rig, g *Gate) {}, ReasonHostNotGranted},
		{"a host with a trailing space", "web-1 ", "uptime", func(r *rig, g *Gate) {}, ReasonHostNotGranted},
		{"an empty host", "", "uptime", func(r *rig, g *Gate) {}, ReasonHostNotGranted},
		{"a host that is no longer in the inventory", "web-1", "uptime", func(r *rig, g *Gate) { r.inv.remove("web-1") }, ReasonHostNotInInventory},
		{"a host whose connection became local", "web-1", "uptime", func(r *rig, g *Gate) { r.inv.set("web-1", HostInfo{Connection: "local"}) }, ReasonConnectionNotSSH},
		{"a host whose connection became a template", "web-1", "uptime", func(r *rig, g *Gate) {
			r.inv.set("web-1", HostInfo{Connection: "{{ conn }}"})
		}, ReasonConnectionNotSSH},
		{"a host whose connection is explicitly ssh", "web-1", "uptime", func(r *rig, g *Gate) { r.inv.set("web-1", HostInfo{Connection: "ssh"}) }, ""},
		{"a host whose connection is the ssh module", "web-1", "uptime", func(r *rig, g *Gate) { r.inv.set("web-1", HostInfo{Connection: "ansible.builtin.ssh"}) }, ""},
		{"the verifier goes missing", "web-1", "uptime", func(r *rig, g *Gate) { g.verifier.Binary = missing }, ReasonVerifierUnavailable},
		{"the grant file becomes writable by others", "web-1", "uptime", func(r *rig, g *Gate) {
			mustChmod(r.t, filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json"), 0o666)
		}, ReasonGrantInvalid},
		{"the grant becomes a symlink", "web-1", "uptime", func(r *rig, g *Gate) {
			p := filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json")
			copyTo := filepath.Join(t.TempDir(), "g.json")
			mustWriteFile(r.t, copyTo, r.signed, 0o644)
			os.Remove(p)
			mustSymlink(r.t, copyTo, p)
		}, ReasonGrantInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			cfg := r.config(sessionA)
			cfg.Verifier = &Verifier{} // a pointer the case can change
			g, err := Start(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer endGate(t, g, "shutdown")
			tc.change(r, g)
			before := len(eventsOf(t, r.auditDir(sessionA)))
			c, err := r.call(g, tc.host, tc.command)
			events := eventsOf(t, r.auditDir(sessionA))
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("BeginCall: %v", err)
				}
				if last := lastEvent(t, events); last.Event != EventCallStart || last.CallID != c.ID {
					t.Fatalf("last event = %+v", last)
				}
				return
			}
			if c != nil {
				t.Fatalf("BeginCall succeeded; want %s", tc.reason)
			}
			d := denyOf(t, err, tc.reason)
			if d.AuditErr != nil {
				t.Fatalf("the refusal was not recorded: %v", d.AuditErr)
			}
			if len(events) != before+1 {
				t.Fatalf("a refused call wrote %d events, want 1 (call_denied): %v", len(events)-before, eventNames(events[before:]))
			}
			denied := lastEvent(t, events)
			if denied.Event != EventCallDenied || denied.Reason != tc.reason || denied.CallID == "" || denied.Target == nil || denied.Target.Host != tc.host && len(tc.host) < 200 {
				t.Fatalf("call_denied = %+v", denied)
			}
			for _, ev := range events {
				if ev.Event == EventCallStart {
					t.Fatalf("a refused call was recorded as started: %+v", ev)
				}
			}
		})
	}
}

func rewriteClaim(t *testing.T, r *rig, c Claim) {
	t.Helper()
	// The claim is never rewritten by the gate; tests do it from outside.
	data := []byte(`{"session_id":"` + c.SessionID + `","grant_sha256":"` + c.GrantSHA256 + `","sig_sha256":"` + c.SigSHA256 + `","claimed_at":"` + c.ClaimedAt + `"}`)
	if err := os.WriteFile(r.claimFile(), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A grant that was good at startup and then revoked (its file removed, its
// signer removed) stops the next call. A gate that kept the startup result
// would let the session go on until it ended.
func TestRawGrantRevokedMidSessionStopsTheNextCall(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	c, err := r.call(g, "web-1", "uptime")
	if err != nil {
		t.Fatal(err)
	}
	endCall(t, c, CallResult{Outcome: OutcomeCompleted, RC: 0, RCKnown: true})

	os.Remove(filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json"))
	_, err = r.call(g, "web-1", "uptime")
	wantDeny(t, err, ReasonGrantNotFound)
	// Putting it back puts the session back: nothing was cached either way.
	r.install(r.signed, r.sig)
	if c, err := r.call(g, "web-1", "uptime"); err != nil {
		t.Fatalf("after the grant came back: %v", err)
	} else {
		endCall(t, c, CallResult{Outcome: OutcomeCompleted, RC: 0, RCKnown: true})
	}
	// Removing the approver's key from allowed_signers revokes it as well.
	r.writeFile("mcp-raw/allowed_signers", []byte(newSigner(t, "someone-else").signersLine(principalAlice)))
	_, err = r.call(g, "web-1", "uptime")
	wantDeny(t, err, ReasonSignatureInvalid)
}

func TestRawGrantExpiredMidSessionStopsTheNextCall(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	for _, at := range []time.Time{
		time.Date(2026, 12, 19, 0, 59, 59, 0, time.UTC),
	} {
		r.clk.set(at)
		c, err := r.call(g, "web-1", "uptime")
		if err != nil {
			t.Fatalf("at %s: %v", at, err)
		}
		endCall(t, c, CallResult{Outcome: OutcomeCompleted, RC: 0, RCKnown: true})
	}
	r.clk.set(time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC))
	_, err := r.call(g, "web-1", "uptime")
	wantDeny(t, err, ReasonExpired)
	r.clk.advance(24 * time.Hour)
	_, err = r.call(g, "web-1", "uptime")
	wantDeny(t, err, ReasonExpired)
}

func TestRawAuthorizeWritesNothingAndRechecks(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	before := auditNames(t, r.auditDir(sessionA))
	a, err := g.Authorize(context.Background(), "web-2")
	if err != nil || a.Host.ResolvedAddr != "192.0.2.11" || a.Grant.ID != testGrantID || a.NotAfter.IsZero() {
		t.Fatalf("Authorize = %+v, %v", a, err)
	}
	if after := auditNames(t, r.auditDir(sessionA)); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("Authorize wrote audit files: %v -> %v", before, after)
	}
	r.clk.set(time.Date(2026, 12, 19, 2, 0, 0, 0, time.UTC))
	if _, err := g.Authorize(context.Background(), "web-2"); ReasonOf(err) != ReasonExpired {
		t.Fatalf("Authorize after expiry = %v", err)
	}
}

func TestRawCallAfterTheSessionEndedIsRefused(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	if err := g.End("shutdown"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.call(g, "web-1", "uptime"); !errors.Is(err, ErrClosed) {
		t.Fatalf("BeginCall after End = %v", err)
	}
	if err := g.End("shutdown"); err != nil {
		t.Fatalf("a second End = %v", err)
	}
	if names := eventNames(eventsOf(t, r.auditDir(sessionA))); names[len(names)-1] != EventSessionEnd || len(names) != 3 {
		t.Fatalf("events = %v", names)
	}
}

// --- the trail is part of the call ------------------------------------------

// A command whose start could not be recorded must not run. The caller runs
// a command only when BeginCall returns a call, so a failed pre-record has to
// come back as an error and no call.
func TestRawCallNotRunWhenPreRecordFails(t *testing.T) {
	r := newRig(t)
	cfg := r.config(sessionA)
	inner, err := NewDirAuditWriter(newLayoutT(t, r.vault, r.data), sessionA)
	if err != nil {
		t.Fatal(err)
	}
	audit := &failingAudit{inner: inner, fail: failOn(EventCallStart)}
	cfg.Audit = audit
	g, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer endGate(t, g, "shutdown")

	ran := false
	c, err := g.BeginCall(context.Background(), CallRequest{Host: "web-1", Command: "reboot"})
	if err == nil && c != nil {
		ran = true // this is where the runner would execute the command
	}
	if ran {
		t.Fatal("BeginCall returned a call although call_start could not be recorded")
	}
	var ae *AuditError
	if !errors.As(err, &ae) || ae.Event != EventCallStart {
		t.Fatalf("BeginCall = %v", err)
	}
	for _, name := range auditNames(t, r.auditDir(sessionA)) {
		if strings.Contains(name, EventCallStart) {
			t.Fatalf("a call_start file exists: %s", name)
		}
	}
	// A healthy disk again: the next call works and its sequence number is
	// the next one after the gap, so the failed attempt is visible as a gap.
	audit.fail = nil
	c, err = g.BeginCall(context.Background(), CallRequest{Host: "web-1", Command: "uptime"})
	if err != nil {
		t.Fatal(err)
	}
	if last := lastEvent(t, eventsOf(t, r.auditDir(sessionA))); last.Event != EventCallStart || last.Seq != 4 || last.CallID != c.ID {
		t.Fatalf("after the failure: %+v", last)
	}
	names := auditNames(t, r.auditDir(sessionA))
	if strings.Join(names, ",") != "000001-session_start.json,000002-grant_claimed.json,000004-call_start.json" {
		t.Fatalf("files = %v", names)
	}
}

func TestRawCallEndFailureIsReportedAndTheCallStillEnded(t *testing.T) {
	r := newRig(t)
	cfg := r.config(sessionA)
	inner, err := NewDirAuditWriter(newLayoutT(t, r.vault, r.data), sessionA)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit = &failingAudit{inner: inner, fail: failOn(EventCallEnd)}
	g, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer endGate(t, g, "shutdown")
	c, err := r.call(g, "web-1", "uptime")
	if err != nil {
		t.Fatal(err)
	}
	err = c.End(CallResult{Outcome: OutcomeCompleted, RC: 0, RCKnown: true})
	var ae *AuditError
	if !errors.As(err, &ae) || ae.Event != EventCallEnd {
		t.Fatalf("End = %v", err)
	}
	// The trail shows a call that started and never ended.
	events := eventsOf(t, r.auditDir(sessionA))
	if hasEvent(events, EventCallEnd) || !hasEvent(events, EventCallStart) {
		t.Fatalf("events = %v", eventNames(events))
	}
}

func TestRawSessionEndFailureIsReported(t *testing.T) {
	r := newRig(t)
	cfg := r.config(sessionA)
	inner, err := NewDirAuditWriter(newLayoutT(t, r.vault, r.data), sessionA)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit = &failingAudit{inner: inner, fail: failOn(EventSessionEnd)}
	g, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var ae *AuditError
	if err := g.End("client_disconnect"); !errors.As(err, &ae) || ae.Event != EventSessionEnd {
		t.Fatalf("End = %v", err)
	}
	// The session is over for calls either way.
	if _, err := r.call(g, "web-1", "uptime"); !errors.Is(err, ErrClosed) {
		t.Fatalf("BeginCall after a failed End = %v", err)
	}
}

func TestRawCallDenialIsRefusedEvenWhenItCannotBeRecorded(t *testing.T) {
	r := newRig(t)
	cfg := r.config(sessionA)
	inner, err := NewDirAuditWriter(newLayoutT(t, r.vault, r.data), sessionA)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit = &failingAudit{inner: inner, fail: failOn(EventCallDenied)}
	g, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer endGate(t, g, "shutdown")
	c, err := r.call(g, "db-1", "uptime")
	d := denyOf(t, err, ReasonHostNotGranted)
	if c != nil {
		t.Fatal("a refused call returned a call")
	}
	var ae *AuditError
	if !errors.As(d.AuditErr, &ae) || ae.Event != EventCallDenied {
		t.Fatalf("AuditErr = %v", d.AuditErr)
	}
}

// --- outcomes ---------------------------------------------------------------

func TestClassifyOutcome(t *testing.T) {
	canceled, deadline, boom := context.Canceled, context.DeadlineExceeded, errors.New("ansible exited 2: some text that must not be kept")
	cases := []struct {
		name        string
		in          ClassifyInput
		outcome     string
		errorKind   string
		unreachable bool
	}{
		{"exit 0", ClassifyInput{RC: 0, RCKnown: true}, OutcomeCompleted, ErrKindNone, false},
		{"exit 1", ClassifyInput{RC: 1, RCKnown: true}, OutcomeCommandNonzero, ErrKindNone, false},
		{"exit 127", ClassifyInput{RC: 127, RCKnown: true}, OutcomeCommandNonzero, ErrKindNone, false},
		{"exit -1", ClassifyInput{RC: -1, RCKnown: true}, OutcomeCommandNonzero, ErrKindNone, false},
		{"no rc and no error", ClassifyInput{}, OutcomeUnknown, ErrKindNoResult, false},
		{"rc 0 that is not known", ClassifyInput{RC: 0}, OutcomeUnknown, ErrKindNoResult, false},
		{"unreachable", ClassifyInput{Unreachable: true}, OutcomeUnreachable, ErrKindUnreachable, true},
		{"unreachable with an rc", ClassifyInput{Unreachable: true, RC: 0, RCKnown: true}, OutcomeUnreachable, ErrKindUnreachable, true},
		{"a run error", ClassifyInput{RunErr: boom}, OutcomeUnknown, ErrKindRunError, false},
		{"a run error with an rc", ClassifyInput{RunErr: boom, RC: 0, RCKnown: true}, OutcomeUnknown, ErrKindRunError, false},
		{"the step timed out", ClassifyInput{RunErr: deadline}, OutcomeTimeout, ErrKindTimeout, false},
		{"the step timed out wrapped", ClassifyInput{RunErr: errors.Join(boom, deadline)}, OutcomeTimeout, ErrKindTimeout, false},
		{"the request's deadline passed", ClassifyInput{RequestErr: deadline}, OutcomeTimeout, ErrKindTimeout, false},
		{"the run was cancelled", ClassifyInput{RunErr: canceled}, OutcomeInterrupted, ErrKindRequestCancelled, false},
		{"the request was cancelled", ClassifyInput{RequestErr: canceled}, OutcomeInterrupted, ErrKindRequestCancelled, false},
		{"cancelled beats a partial result", ClassifyInput{RequestErr: canceled, RC: 0, RCKnown: true}, OutcomeInterrupted, ErrKindRequestCancelled, false},
		{"cancelled beats a timeout", ClassifyInput{RequestErr: canceled, RunErr: deadline}, OutcomeInterrupted, ErrKindRequestCancelled, false},
		{"cancelled beats unreachable", ClassifyInput{RequestErr: canceled, Unreachable: true}, OutcomeInterrupted, ErrKindRequestCancelled, false},
		{"a timeout beats unreachable", ClassifyInput{RunErr: deadline, Unreachable: true}, OutcomeTimeout, ErrKindTimeout, false},
		{"a timeout beats a result", ClassifyInput{RunErr: deadline, RC: 0, RCKnown: true}, OutcomeTimeout, ErrKindTimeout, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outcome, kind := ClassifyOutcome(tc.in)
			if outcome != tc.outcome || kind != tc.errorKind {
				t.Fatalf("ClassifyOutcome = %s/%s, want %s/%s", outcome, kind, tc.outcome, tc.errorKind)
			}
			if !contains(outcomes, outcome) || !contains(errorKinds, kind) {
				t.Fatalf("ClassifyOutcome returned %s/%s, which is not in the closed sets", outcome, kind)
			}
		})
	}
}

func contains(set []string, v string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

// Whatever a caller puts in a result, the trail holds a word from the closed
// sets; a message cannot reach it through the outcome or the error kind.
func TestRawCallEndNormalizesWhatItIsGiven(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	secret := sentinel(t, "q")
	for _, res := range []CallResult{
		{Outcome: secret, ErrorKind: secret},
		{Outcome: "COMPLETED", ErrorKind: "Timeout"},
		{Outcome: "", ErrorKind: "run_error: " + secret},
		{Outcome: OutcomeCompleted, RC: 3, RCKnown: true, StdoutBytes: -5, StderrBytes: -1},
	} {
		c, err := r.call(g, "web-1", "uptime")
		if err != nil {
			t.Fatal(err)
		}
		if err := c.End(res); err != nil {
			t.Fatal(err)
		}
		end := lastEvent(t, eventsOf(t, r.auditDir(sessionA))).Result
		if !contains(outcomes, end.Outcome) || !contains(errorKinds, end.ErrorKind) || end.StdoutBytes < 0 || end.StderrBytes < 0 {
			t.Fatalf("recorded %+v for %+v", end, res)
		}
	}
	if hits := treeContains(t, r.data, secret); len(hits) != 0 {
		t.Fatalf("a result's text reached the trail: %v", hits)
	}
	if err := g.End(secret); err != nil {
		t.Fatal(err)
	}
	if last := lastEvent(t, eventsOf(t, r.auditDir(sessionA))); last.Reason != "error" {
		t.Fatalf("session_end reason = %q", last.Reason)
	}
	if hits := treeContains(t, r.data, secret); len(hits) != 0 {
		t.Fatalf("a session end reason reached the trail: %v", hits)
	}
}

// --- nothing secret reaches the disk -----------------------------------------

func TestRawNothingSecretReachesTheDataDir(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	s1, s2, s3, s4 := sentinel(t, "q"), sentinel(t, "q"), sentinel(t, "q"), sentinel(t, "q")
	auth := "Author" + "ization"
	commands := []string{
		"mysql --password " + s1 + " -e 'select 1'",
		"curl -H '" + auth + ": Bearer " + s2 + "' https://example.invalid/x",
		"git clone https://u:" + s3 + "@example.invalid/r.git",
		"DB_TOKEN=" + s4 + " ./run",
	}
	for _, cmd := range commands {
		c, err := r.call(g, "web-1", cmd)
		if err != nil {
			t.Fatal(err)
		}
		// The output of a command is only ever a size. Nothing of it is passed
		// to the gate; this is the whole of what End takes.
		if err := c.End(CallResult{Outcome: OutcomeCommandNonzero, RC: 1, RCKnown: true, StdoutBytes: 10, StderrBytes: 10}); err != nil {
			t.Fatal(err)
		}
	}
	// A refused call carries the same summary, redacted the same way.
	if _, err := r.call(g, "db-1", commands[0]); err == nil {
		t.Fatal("db-1 is not granted")
	}
	// A refused call names the host it was asked for, but only up to a bound.
	if _, err := r.call(g, strings.Repeat("h", 300), "uptime"); err == nil {
		t.Fatal("that host is not granted")
	}
	endGate(t, g, "client_disconnect")
	for _, s := range []string{s1, s2, s3, s4} {
		if hits := treeContains(t, r.data, s); len(hits) != 0 {
			t.Errorf("a secret reached the data dir: %v", hits)
		}
		if hits := treeContains(t, r.data, s[:8]); len(hits) != 0 {
			t.Errorf("part of a secret reached the data dir: %v", hits)
		}
	}
	// The one place a caller-chosen name appears is bounded.
	for _, ev := range eventsOf(t, r.auditDir(sessionA)) {
		if ev.Target != nil && len(ev.Target.Host) > maxHostBytes {
			t.Errorf("an unbounded host name in %s", ev.Event)
		}
	}
	// And the redacted summary is what is recorded.
	var seen int
	for _, ev := range eventsOf(t, r.auditDir(sessionA)) {
		if ev.Event == EventCallStart && ev.Command != nil && ev.Command.Redacted {
			seen++
		}
	}
	if seen != len(commands) {
		t.Fatalf("%d of %d commands were recorded as redacted", seen, len(commands))
	}
}

// --- ordering and concurrency -----------------------------------------------

func TestRawCallsFromManyGoroutinesKeepOneSequence(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	const n = 24
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := r.call(g, "web-1", "uptime")
			if err != nil {
				t.Error(err)
				return
			}
			if err := c.End(CallResult{Outcome: OutcomeCompleted, RC: 0, RCKnown: true}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	events := eventsOf(t, r.auditDir(sessionA))
	if len(events) != 2+2*n {
		t.Fatalf("%d events, want %d", len(events), 2+2*n)
	}
	starts := map[string]bool{}
	for i, ev := range events {
		if ev.Seq != i+1 {
			t.Fatalf("event %d has seq %d", i, ev.Seq)
		}
		switch ev.Event {
		case EventCallStart:
			starts[ev.CallID] = true
		case EventCallEnd:
			if !starts[ev.CallID] {
				t.Fatalf("call_end %s precedes its call_start", ev.CallID)
			}
		}
	}
	if len(starts) != n {
		t.Fatalf("%d distinct calls, want %d", len(starts), n)
	}
}

// A session that ends while a command is running is ended in order: the
// command's call_end is recorded first and session_end is the last event, and
// no new call begins once the end has started.
func TestRawSessionEndWaitsForACallThatIsStillRunning(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	c, err := r.call(g, "web-1", "sleep 30")
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- g.End("max_duration") }()

	// End has started: no session_end while the call is open, and a new call
	// is refused.
	deadline := time.Now().Add(5 * time.Second)
	for {
		g.mu.Lock()
		closed := g.closed
		g.mu.Unlock()
		if closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("End did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if c2, err := r.call(g, "web-1", "uptime"); c2 != nil || !errors.Is(err, ErrClosed) {
		t.Fatalf("a call began after the session started to end: %v, %v", c2, err)
	}
	select {
	case err := <-ended:
		t.Fatalf("End returned (%v) while a call was still running", err)
	case <-time.After(100 * time.Millisecond):
	}
	if hasEvent(eventsOf(t, r.auditDir(sessionA)), EventSessionEnd) {
		t.Fatal("session_end was written before the running call ended")
	}

	outcome, kind := ClassifyOutcome(ClassifyInput{RunErr: context.DeadlineExceeded})
	if err := c.End(CallResult{Outcome: outcome, ErrorKind: kind}); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	events := eventsOf(t, r.auditDir(sessionA))
	if last := lastEvent(t, events); last.Event != EventSessionEnd || last.Reason != "max_duration" {
		t.Fatalf("last event = %+v", last)
	}
	want := []string{EventSessionStart, EventGrantClaimed, EventCallStart, EventCallEnd, EventSessionEnd}
	if got := eventNames(events); !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

// The wait is bounded: a handler that never ends its call cannot keep the
// session, and the process, open. The trail then shows the call without a
// call_end, which is the mark of a call that did not finish.
func TestRawSessionEndGivesUpOnACallThatNeverEnds(t *testing.T) {
	prev := callEndWait
	callEndWait = 100 * time.Millisecond
	t.Cleanup(func() { callEndWait = prev })

	r := newRig(t)
	g := r.mustStart(sessionA)
	if _, err := r.call(g, "web-1", "sleep 30"); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if err := g.End("shutdown"); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("End waited %s", took)
	}
	want := []string{EventSessionStart, EventGrantClaimed, EventCallStart, EventSessionEnd}
	if got := eventNames(eventsOf(t, r.auditDir(sessionA))); !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

// A call that was refused or whose start could not be recorded never runs, so
// it must not hold End back either.
func TestRawSessionEndDoesNotWaitForCallsThatNeverStarted(t *testing.T) {
	prev := callEndWait
	callEndWait = 30 * time.Second
	t.Cleanup(func() { callEndWait = prev })

	r := newRig(t)
	g := r.mustStart(sessionA)
	if _, err := r.call(g, "db-1", "uptime"); ReasonOf(err) != ReasonHostNotGranted {
		t.Fatalf("a host outside the grant: %v", err)
	}
	began := time.Now()
	if err := g.End("client_disconnect"); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("End waited %s for a call that was refused", took)
	}
}
