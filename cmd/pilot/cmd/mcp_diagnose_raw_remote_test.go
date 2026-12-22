package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/kjelly/pilot/internal/mcpremote"
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant/rawgranttest"
	"github.com/kjelly/pilot/internal/mcpwire"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// rawClock is the gate's settable time source.
type rawClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *rawClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *rawClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// rawCmdHosts is the inventory a gate under test is asking: the tests change
// it while the session runs.
type rawCmdHosts struct {
	mu    sync.Mutex
	hosts map[string]rawgrant.HostInfo
}

func (h *rawCmdHosts) ResolveHost(_ context.Context, host string) (rawgrant.HostInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	info, ok := h.hosts[host]
	if !ok {
		return rawgrant.HostInfo{}, rawgrant.ErrHostNotInInventory
	}
	return info, nil
}

func (h *rawCmdHosts) set(host string, info rawgrant.HostInfo) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hosts[host] = info
}

const rawCmdSession = "11111111111111111111111111111111"

// rawCmdRig is a started raw gate with a real signed grant for host web1, a
// deploy node's vault and data directory, and a settable clock and inventory.
type rawCmdRig struct {
	t       *testing.T
	vault   string
	data    string
	grantID string
	clk     *rawClock
	hosts   *rawCmdHosts
	gate    *rawgrant.Gate
}

func newRawCmdRig(t *testing.T) *rawCmdRig {
	t.Helper()
	rawgranttest.SSHKeygen(t)
	r := &rawCmdRig{
		t: t, vault: t.TempDir(), data: t.TempDir(),
		clk: &rawClock{t: time.Now()},
		hosts: &rawCmdHosts{hosts: map[string]rawgrant.HostInfo{
			"web1": {Connection: "ssh", ResolvedAddr: "192.0.2.10", RemoteUser: "ops", Become: true},
			"web2": {Connection: "ssh", ResolvedAddr: "192.0.2.11", RemoteUser: "ops"},
		}},
	}
	ap := rawgranttest.NewApprover(t)
	ap.InstallSigners(t, r.vault)
	r.grantID = ap.InstallGrant(t, r.vault, rawgranttest.GrantSpec{
		Env: "prod", Hosts: []string{"web1"}, ContentDigest: strings.Repeat("a", 64),
		NotBefore: r.clk.Now().Add(-5 * time.Minute), NotAfter: r.clk.Now().Add(time.Hour),
	}).ID
	gate, err := rawgrant.Start(context.Background(), rawgrant.Config{
		Env: "prod", SessionID: rawCmdSession, GrantID: r.grantID, ContentDigest: strings.Repeat("a", 64),
		CommitSHA: strings.Repeat("c", 40), PilotBinarySHA256: strings.Repeat("d", 64), ClientUser: "bob",
		VaultDir: r.vault, DataDir: r.data, Hosts: r.hosts, Now: r.clk.Now,
		AnsibleVersion: func(context.Context) (string, error) {
			return "ansible [core " + ansible.DefaultSeries + ".0]", nil
		},
	})
	if err != nil {
		t.Fatalf("rawgrant.Start: %v", err)
	}
	t.Cleanup(func() { _ = gate.End("shutdown") })
	r.gate = gate
	return r
}

func (r *rawCmdRig) auditDir() string {
	return filepath.Join(r.data, "mcp", "audit", "raw", rawCmdSession)
}

// events reads the session's trail in order.
func (r *rawCmdRig) events() []rawgrant.Event {
	r.t.Helper()
	entries, err := os.ReadDir(r.auditDir())
	if err != nil {
		r.t.Fatal(err)
	}
	var out []rawgrant.Event
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(r.auditDir(), e.Name()))
		if err != nil {
			r.t.Fatal(err)
		}
		var ev rawgrant.Event
		if err := json.Unmarshal(data, &ev); err != nil {
			r.t.Fatalf("%s: %v", e.Name(), err)
		}
		out = append(out, ev)
	}
	return out
}

func (r *rawCmdRig) eventNames() []string {
	var names []string
	for _, e := range r.events() {
		names = append(names, e.Event)
	}
	return names
}

func (r *rawCmdRig) lastEvent(name string) *rawgrant.Event {
	events := r.events()
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Event == name {
			return &events[i]
		}
	}
	return nil
}

// recordingRunner is a fake ad-hoc runner: it counts its calls, keeps the
// commands it was given and lets a test act while "the command runs".
type recordingRunner struct {
	mu       sync.Mutex
	commands []string
	during   func(ctx context.Context)
	reply    func(ctx context.Context) (string, int, error)
}

func (f *recordingRunner) run(ctx context.Context, args []string, _ int) (string, int, error) {
	f.mu.Lock()
	f.commands = append(f.commands, args[len(args)-1])
	during, reply := f.during, f.reply
	f.mu.Unlock()
	if during != nil {
		during(ctx)
	}
	if reply == nil {
		return "", 0, errors.New("recordingRunner has no reply")
	}
	return reply(ctx)
}

func (f *recordingRunner) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.commands)
}

func replyDoc(t *testing.T, doc string) func(context.Context) (string, int, error) {
	return func(context.Context) (string, int, error) { return doc, 0, nil }
}

// rawCall serves pilot_diagnose_run behind the rig's gate and calls it.
type rawCall struct {
	result *mcp.CallToolResult
	out    diagnoseRawRunOutput
	err    mcpToolError
}

func (r *rawCmdRig) serve(t *testing.T, opts diagnoseMCPToolsOptions) *mcp.ClientSession {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "raw-test", Version: "1"}, nil)
	registerDiagnoseRunToolGated(server, opts, r.gate)
	return connectDiagnoseTestServer(t, server)
}

func callRaw(t *testing.T, session *mcp.ClientSession, host, command string) rawCall {
	t.Helper()
	return callRawCtx(t, context.Background(), session, host, command)
}

func callRawCtx(t *testing.T, ctx context.Context, session *mcp.ClientSession, host, command string) rawCall {
	t.Helper()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "pilot_diagnose_run", Arguments: map[string]any{"host": host, "command": command}})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	c := rawCall{result: res}
	if res.IsError {
		text := res.Content[0].(*mcp.TextContent).Text
		if err := json.Unmarshal([]byte(text), &c.err); err != nil {
			t.Fatalf("error content %q: %v", text, err)
		}
		return c
	}
	data, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &c.out); err != nil {
		t.Fatalf("structured content %s: %v", data, err)
	}
	return c
}

func rawToolOpts(t *testing.T, runner diagnose.AdHocRunner) diagnoseMCPToolsOptions {
	t.Helper()
	opts := baseDiagnoseOpts(t, "unused-inventory.yml", runner)
	return opts
}

// The trail says the command is about to run before it runs: that is what
// makes a command that was run but not recorded impossible.
func TestRawRunRecordsCallStartBeforeTheCommandRuns(t *testing.T) {
	r := newRawCmdRig(t)
	var during []string
	var startedOpen bool
	runner := &recordingRunner{}
	runner.during = func(context.Context) {
		during = r.eventNames()
		if ev := r.lastEvent(rawgrant.EventCallStart); ev != nil {
			startedOpen = r.lastEvent(rawgrant.EventCallEnd) == nil && ev.Command != nil && ev.Target != nil && ev.Target.Host == "web1"
		}
	}
	runner.reply = replyDoc(t, diagnoseOKDoc(t, "web1", 0, "ok"))

	got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", "systemctl restart nginx")
	if got.result.IsError {
		t.Fatalf("call refused: %+v", got.err)
	}
	if want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventCallStart}; !slices.Equal(during, want) || !startedOpen {
		t.Fatalf("while the command ran the trail was %v (call_start open: %v), want %v", during, startedOpen, want)
	}
	if want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventCallStart, rawgrant.EventCallEnd}; !slices.Equal(r.eventNames(), want) {
		t.Fatalf("trail = %v, want %v", r.eventNames(), want)
	}
	if calls, want := runner.calls(), []string{literalArgOf(t, "systemctl restart nginx")}; !slices.Equal(calls, want) {
		t.Fatalf("runner got %v, want %v: the command must run as the literal argument and nothing else may run (no identity probe)", calls, want)
	}
	end := r.lastEvent(rawgrant.EventCallEnd)
	if end.Result == nil || end.Result.Outcome != rawgrant.OutcomeCompleted || !end.Result.RCKnown || end.Result.RC != 0 || end.CallID != got.out.RawCallID {
		t.Fatalf("call_end = %+v, response call id %q", end, got.out.RawCallID)
	}
	if got.out.AuditStatus != "persisted" || got.out.Stdout != "ok" || got.out.RCKnown != true || got.out.Outcome == "" {
		t.Fatalf("response = %+v", got.out)
	}
}

// What a call is allowed to do is decided again for every call from what is
// on the deploy node now: a call the gate refuses never reaches the runner
// and is recorded as call_denied with the reason.
func TestRawRunRefusedCallsNeverReachTheRunner(t *testing.T) {
	cases := []struct {
		name   string
		host   string
		setup  func(r *rawCmdRig)
		reason string // "" is the control: the call runs
	}{
		{"the control", "web1", func(r *rawCmdRig) {}, ""},
		{"a host the grant does not name", "web2", func(r *rawCmdRig) {}, rawgrant.ReasonHostNotGranted},
		{"a host that is nobody's", "ghost", func(r *rawCmdRig) {}, rawgrant.ReasonHostNotGranted},
		{"a group name", "all", func(r *rawCmdRig) {}, rawgrant.ReasonHostNotGranted},
		{"a host pattern", "web*", func(r *rawCmdRig) {}, rawgrant.ReasonHostNotGranted},
		{"the grant has expired", "web1", func(r *rawCmdRig) { r.clk.set(r.clk.Now().Add(2 * time.Hour)) }, rawgrant.ReasonExpired},
		{"the grant was deleted", "web1", func(r *rawCmdRig) { rawgranttest.Remove(r.t, r.vault, r.grantID) }, rawgrant.ReasonGrantNotFound},
		{"the host left the inventory", "web1", func(r *rawCmdRig) { delete(r.hosts.hosts, "web1") }, rawgrant.ReasonHostNotInInventory},
		{"the host is now reached with the local connection", "web1", func(r *rawCmdRig) {
			r.hosts.set("web1", rawgrant.HostInfo{Connection: "local"})
		}, rawgrant.ReasonConnectionNotSSH},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRawCmdRig(t)
			tc.setup(r)
			runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, tc.host, 0, "ran"))}
			got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), tc.host, "id")
			if tc.reason == "" {
				if got.result.IsError || len(runner.calls()) != 1 {
					t.Fatalf("the control was refused or did not run: %+v, runner %v", got.err, runner.calls())
				}
				return
			}
			if !got.result.IsError || got.err.Code != mcpErrRawNotAuthorized || !strings.HasPrefix(got.err.Message, tc.reason) {
				t.Fatalf("result = %+v / %+v, want %s: %s", got.result, got.err, mcpErrRawNotAuthorized, tc.reason)
			}
			if !strings.Contains(got.err.Message, "not run") {
				t.Errorf("the refusal does not say the command was not run: %q", got.err.Message)
			}
			if n := len(runner.calls()); n != 0 {
				t.Fatalf("a refused call reached the runner %d times: %v", n, runner.calls())
			}
			denied := r.lastEvent(rawgrant.EventCallDenied)
			if denied == nil || denied.Reason != tc.reason || r.lastEvent(rawgrant.EventCallStart) != nil {
				t.Fatalf("trail = %v, call_denied = %+v, want one call_denied for %s and no call_start", r.eventNames(), denied, tc.reason)
			}
		})
	}
}

// A call whose start cannot be recorded does not run: a command with no
// trail is worse than a command that did not run.
func TestRawRunWithoutARecordedStartIsNotRun(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	r := newRawCmdRig(t)
	runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "ran"))}
	session := r.serve(t, rawToolOpts(t, runner.run))

	// The control: while the trail is writable the same call runs.
	if got := callRaw(t, session, "web1", "id"); got.result.IsError || len(runner.calls()) != 1 {
		t.Fatalf("control: %+v, runner %v", got.err, runner.calls())
	}

	if err := os.Chmod(r.auditDir(), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(r.auditDir(), 0o700) })
	got := callRaw(t, session, "web1", "id")
	if !got.result.IsError || got.err.Code != mcpErrRecordingFailed || !strings.Contains(got.err.Message, "not run") {
		t.Fatalf("result = %+v / %+v, want %s and the command not run", got.result, got.err, mcpErrRecordingFailed)
	}
	if n := len(runner.calls()); n != 1 {
		t.Fatalf("the runner was called %d times, want only the control's call", n)
	}
}

// When the end cannot be recorded the command has run: the response says
// the trail is incomplete and still carries the result.
func TestRawRunWithAnUnrecordableEndReportsAnIncompleteTrail(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	r := newRawCmdRig(t)
	runner := &recordingRunner{
		during: func(context.Context) {
			if err := os.Chmod(r.auditDir(), 0o500); err != nil {
				t.Error(err)
			}
		},
		reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "result")),
	}
	t.Cleanup(func() { _ = os.Chmod(r.auditDir(), 0o700) })
	got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", "id")
	if got.result.IsError || got.out.Stdout != "result" || got.out.AuditStatus != "incomplete" || got.out.AuditError == "" {
		t.Fatalf("response = %+v (error %+v), want the result with audit_status incomplete", got.out, got.err)
	}
	if err := os.Chmod(r.auditDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if r.lastEvent(rawgrant.EventCallStart) == nil || r.lastEvent(rawgrant.EventCallEnd) != nil {
		t.Fatalf("trail = %v, want a call_start and no call_end", r.eventNames())
	}
}

func rawDocWith(t *testing.T, host string, fields map[string]any) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"plays": []any{map[string]any{"tasks": []any{map[string]any{"hosts": map[string]any{host: fields}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Every way a call can end is one outcome of the closed set, with sizes and
// never text.
func TestRawRunOutcomesAreRecordedFromWhatTheStepReturned(t *testing.T) {
	cases := []struct {
		name    string
		reply   func(t *testing.T) func(context.Context) (string, int, error)
		outcome string
		kind    string
		rc      int
		rcKnown bool
	}{
		{"exit 0", func(t *testing.T) func(context.Context) (string, int, error) {
			return replyDoc(t, diagnoseOKDoc(t, "web1", 0, "fine"))
		}, rawgrant.OutcomeCompleted, "", 0, true},
		{"exit 3", func(t *testing.T) func(context.Context) (string, int, error) {
			return replyDoc(t, diagnoseOKDoc(t, "web1", 3, "inactive"))
		}, rawgrant.OutcomeCommandNonzero, "", 3, true},
		{"the host is unreachable", func(t *testing.T) func(context.Context) (string, int, error) {
			return replyDoc(t, rawDocWith(t, "web1", map[string]any{"unreachable": true, "msg": "Failed to connect to the host via ssh"}))
		}, rawgrant.OutcomeUnreachable, rawgrant.ErrKindUnreachable, 0, false},
		{"the step ran out of time", func(t *testing.T) func(context.Context) (string, int, error) {
			return func(context.Context) (string, int, error) {
				return "", 0, fmt.Errorf("ansible diagnose step timed out after 20s: %w: ", context.DeadlineExceeded)
			}
		}, rawgrant.OutcomeTimeout, rawgrant.ErrKindTimeout, 0, false},
		{"the runner failed", func(t *testing.T) func(context.Context) (string, int, error) {
			return func(context.Context) (string, int, error) { return "", 0, errors.New("ansible is not installed") }
		}, rawgrant.OutcomeUnknown, rawgrant.ErrKindRunError, 0, false},
		{"no result at all", func(t *testing.T) func(context.Context) (string, int, error) {
			return replyDoc(t, rawDocWith(t, "web1", map[string]any{"changed": false}))
		}, rawgrant.OutcomeUnknown, rawgrant.ErrKindNoResult, 0, false},
		{"ansible's own wrapper failed", func(t *testing.T) func(context.Context) (string, int, error) {
			return replyDoc(t, rawDocWith(t, "web1", map[string]any{"failed": true, "rc": 1, "module_stdout": "", "module_stderr": "Shared connection to 192.0.2.10 closed.", "msg": "MODULE FAILURE"}))
		}, rawgrant.OutcomeUnknown, rawgrant.ErrKindModuleFailed, 0, false},
		{"failed although the command exited 0", func(t *testing.T) func(context.Context) (string, int, error) {
			return replyDoc(t, rawDocWith(t, "web1", map[string]any{"failed": true, "rc": 0, "stdout": "x", "msg": "non-zero return code"}))
		}, rawgrant.OutcomeUnknown, rawgrant.ErrKindModuleFailed, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRawCmdRig(t)
			runner := &recordingRunner{reply: tc.reply(t)}
			got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", "uptime")
			if got.result.IsError {
				t.Fatalf("a call that ran is not a tool error: %+v", got.err)
			}
			end := r.lastEvent(rawgrant.EventCallEnd)
			if end == nil || end.Result == nil {
				t.Fatalf("trail = %v, want a call_end", r.eventNames())
			}
			res := end.Result
			if res.Outcome != tc.outcome || res.ErrorKind != tc.kind || res.RC != tc.rc || res.RCKnown != tc.rcKnown && tc.outcome != rawgrant.OutcomeUnknown {
				t.Fatalf("call_end result = %+v, want outcome %s kind %q rc %d known %v", res, tc.outcome, tc.kind, tc.rc, tc.rcKnown)
			}
			if got.out.AuditStatus != "persisted" {
				t.Fatalf("audit_status = %q", got.out.AuditStatus)
			}
		})
	}
}

// A client that gives up on the call leaves a call_end behind that says so.
func TestRawRunCancelledCallIsRecordedAsInterrupted(t *testing.T) {
	r := newRawCmdRig(t)
	started := make(chan struct{})
	runner := &recordingRunner{reply: func(ctx context.Context) (string, int, error) {
		close(started)
		<-ctx.Done()
		return "", 0, fmt.Errorf("ansible diagnose step: %w", ctx.Err())
	}}
	session := r.serve(t, rawToolOpts(t, runner.run))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = session.CallTool(ctx, &mcp.CallToolParams{Name: "pilot_diagnose_run", Arguments: map[string]any{"host": "web1", "command": "sleep 600"}})
	}()
	<-started
	cancel()
	<-done
	deadline := time.Now().Add(10 * time.Second)
	for r.lastEvent(rawgrant.EventCallEnd) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("no call_end after the client cancelled; trail = %v", r.eventNames())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if res := r.lastEvent(rawgrant.EventCallEnd).Result; res.Outcome != rawgrant.OutcomeInterrupted || res.ErrorKind != rawgrant.ErrKindRequestCancelled {
		t.Fatalf("call_end result = %+v", res)
	}
}

// The command is stopped when the grant ends, not left to run past it.
func TestRawRunCommandsAreBoundedByTheGrantsEnd(t *testing.T) {
	r := newRawCmdRig(t)
	var deadline time.Time
	var has bool
	runner := &recordingRunner{during: func(ctx context.Context) { deadline, has = ctx.Deadline() }, reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "x"))}
	callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", "id")
	if !has || !deadline.Equal(r.gate.NotAfter()) {
		t.Fatalf("the command's context deadline = %v (set %v), want the grant's end %v", deadline, has, r.gate.NotAfter())
	}
}

// Nothing a command printed reaches a file on the deploy node: not the trail,
// not the claim, not the diagnose audit directory (no evidence is written),
// while the agent still gets the (bounded, redacted) output it asked for.
func TestRawRunKeepsOutputOutOfEveryFileOnTheDeployNode(t *testing.T) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	sentinel := "out-" + hex.EncodeToString(buf)
	errSentinel := "err-" + hex.EncodeToString(buf)

	r := newRawCmdRig(t)
	opts := rawToolOpts(t, nil)
	runner := &recordingRunner{reply: replyDoc(t, diagnoseDocWithStderr(t, "web1", 1, sentinel+"\n", errSentinel+"\n"))}
	opts.AdHocRunner = runner.run
	got := callRaw(t, r.serve(t, opts), "web1", "cat /etc/hostname")
	if !strings.Contains(got.out.Stdout, sentinel) || !strings.Contains(got.out.Stderr, errSentinel) {
		t.Fatalf("the agent did not get the output: %+v", got.out)
	}
	end := r.lastEvent(rawgrant.EventCallEnd).Result
	if end.StdoutBytes != len(sentinel)+1 || end.StderrBytes != len(errSentinel)+1 {
		t.Fatalf("call_end sizes = %d/%d, want %d/%d", end.StdoutBytes, end.StderrBytes, len(sentinel)+1, len(errSentinel)+1)
	}
	files := 0
	for _, root := range []string{r.data, r.vault, opts.AuditDir} {
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			files++
			data, _ := os.ReadFile(path)
			if strings.Contains(string(data), sentinel) || strings.Contains(string(data), errSentinel) {
				t.Errorf("%s holds command output", path)
			}
			return nil
		})
	}
	if files < 5 {
		t.Fatalf("only %d files were checked: the walk is not seeing the trail", files)
	}
	entries, _ := os.ReadDir(opts.AuditDir)
	if len(entries) != 0 {
		t.Fatalf("a raw call wrote %d entries under the diagnose audit directory: no evidence is kept for it", len(entries))
	}
}

// The response reports what the inventory configures for the host and the
// trail's call id; it does not name a diagnose audit directory the agent
// could not read anyway.
func TestRawRunResponseCarriesTheConfiguredIdentityAndNoAuditDirectory(t *testing.T) {
	r := newRawCmdRig(t)
	runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "x"))}
	got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", "id")
	if got.out.ConfiguredRemoteUser != "ops" || !got.out.ConfiguredBecome || got.out.ResolvedAddr != "192.0.2.10" || got.out.RawCallID == "" || got.out.Host != "web1" || got.out.Command != "id" {
		t.Fatalf("response = %+v", got.out)
	}
	raw, err := json.Marshal(got.result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "audit_directory") {
		t.Fatalf("response names an audit directory: %s", raw)
	}
}

func TestRawRunEmptyCommandIsRefusedBeforeTheGate(t *testing.T) {
	r := newRawCmdRig(t)
	runner := &recordingRunner{reply: replyDoc(t, "")}
	got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", "   ")
	if !got.result.IsError || got.err.Code != mcpErrInvalidParam || len(runner.calls()) != 0 {
		t.Fatalf("result = %+v, runner %v", got.err, runner.calls())
	}
	if slices.Contains(r.eventNames(), rawgrant.EventCallStart) || slices.Contains(r.eventNames(), rawgrant.EventCallDenied) {
		t.Fatalf("trail = %v: an empty command is not a call", r.eventNames())
	}
}

// After the session ended no call begins.
func TestRawRunAfterTheSessionEndedIsRefused(t *testing.T) {
	r := newRawCmdRig(t)
	runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "x"))}
	session := r.serve(t, rawToolOpts(t, runner.run))
	if err := r.gate.End("shutdown"); err != nil {
		t.Fatal(err)
	}
	got := callRaw(t, session, "web1", "id")
	if !got.result.IsError || got.err.Code != mcpErrRawNotAuthorized || len(runner.calls()) != 0 {
		t.Fatalf("result = %+v, runner %v", got.err, runner.calls())
	}
}

// A command that panics in the runner still gets its call_end.
func TestRawRunAPanickingRunnerStillEndsTheCall(t *testing.T) {
	r := newRawCmdRig(t)
	runner := &recordingRunner{reply: func(context.Context) (string, int, error) { panic("boom") }}
	got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", "id")
	if !got.result.IsError {
		t.Fatalf("a panic is a tool error: %+v", got.out)
	}
	end := r.lastEvent(rawgrant.EventCallEnd)
	if end == nil || end.Result == nil || end.Result.Outcome != rawgrant.OutcomeUnknown || end.Result.ErrorKind != rawgrant.ErrKindRunError {
		t.Fatalf("trail = %v, call_end = %+v", r.eventNames(), end)
	}
}

// With the real runner and a real ansible, a command's output goes to the
// agent and to nowhere on the deploy node: not into the trail and not into
// ansible.log (issue #632 keeps results out of the controller log). The gate's
// inventory answers "ssh" while the real inventory this runs against is the
// local fixture, so no ssh server is needed; what is under test is the
// runner and its log, not the connection.
func TestRawRunKeepsCommandOutputOutOfTheAnsibleLog(t *testing.T) {
	requireRealAnsible(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	sentinel := "logline-" + hex.EncodeToString(buf)
	newFakeHostTools(t, "case \"$1\" in\nlogs) printf '%s\\n' '"+sentinel+"';;\n*) exit 1;;\nesac\n", "")

	run := func(t *testing.T, runner diagnose.AdHocRunner) (diagnoseRawRunOutput, string, *rawCmdRig) {
		t.Helper()
		r := newRawCmdRig(t)
		opts := baseDiagnoseOpts(t, writeDiagnoseFixtureInventory(t), runner)
		opts.StepTimeout = 20 * time.Second
		got := callRaw(t, r.serve(t, opts), "web1", "docker logs pilot-thing")
		if got.result.IsError {
			t.Fatalf("call refused: %+v", got.err)
		}
		return got.out, ansibleLogFiles(t, opts.AnsibleRuntime.LogPath), r
	}

	// The premise: a runner that leaves the controller log on records the output.
	t.Run("the premise: with the controller log on the output is in it", func(t *testing.T) {
		out, log, _ := run(t, logOnRunner())
		if !strings.Contains(out.Stdout, sentinel) || !strings.Contains(log, sentinel) {
			t.Fatalf("response holds the output: %v; ansible.log holds it: %v: this test shows nothing", strings.Contains(out.Stdout, sentinel), strings.Contains(log, sentinel))
		}
	})
	t.Run("the production runner keeps it out of the log and the trail", func(t *testing.T) {
		out, log, r := run(t, nil)
		if !strings.Contains(out.Stdout, sentinel) {
			t.Fatalf("the agent did not get the output: %+v", out)
		}
		if strings.Contains(log, sentinel) {
			t.Fatal("ansible.log holds the command's output")
		}
		_ = filepath.WalkDir(r.data, func(path string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if data, _ := os.ReadFile(path); strings.Contains(string(data), sentinel) {
					t.Errorf("%s holds the command's output", path)
				}
			}
			return nil
		})
		if res := r.lastEvent(rawgrant.EventCallEnd).Result; res.Outcome != rawgrant.OutcomeCompleted || res.StdoutBytes != len(sentinel) {
			t.Fatalf("call_end = %+v", res)
		}
	})
}

// ---- the server around the tool -----------------------------------------

// A remote session never serves pilot_diagnose_run without a gate: the server
// does not start, rather than falling back to the ungated local tool.
func TestNewMCPServerRefusesRawToolsWithoutAGateWhenOneIsRequired(t *testing.T) {
	opts := mcpServeOptions{Dir: t.TempDir(), AuditDir: t.TempDir(), EnableDiagnose: true, EnableDiagnoseRaw: true, RequireRawGate: true, DiagnoseInventory: writeDiagnoseFixtureInventory(t), DiagnoseStepTimeout: time.Second}
	if _, err := newMCPServer(opts); err == nil || !strings.Contains(err.Error(), "raw gate") {
		t.Fatalf("newMCPServer without a gate: %v, want a refusal naming the gate", err)
	}
	// A typed nil pointer is no gate either.
	var nilGate *rawgrant.Gate
	opts.RawGate = nilGate
	if _, err := newMCPServer(opts); err == nil {
		t.Fatal("newMCPServer accepted a nil *rawgrant.Gate as a gate")
	}
	// The control: with a gate it starts, and the local server (no requirement,
	// no gate) still starts with the tool it has always had.
	r := newRawCmdRig(t)
	opts.RawGate = r.gate
	if _, err := newMCPServer(opts); err != nil {
		t.Fatalf("newMCPServer with a gate: %v", err)
	}
	local := opts
	local.RawGate, local.RequireRawGate = nil, false
	if _, err := newMCPServer(local); err != nil {
		t.Fatalf("the local server: %v", err)
	}
}

// serveMCPSession serves opts over in-memory transports and returns the
// client's session; the server stops when the test ends.
func serveMCPSession(t *testing.T, opts mcpServeOptions) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	st, ct := mcp.NewInMemoryTransports()
	served := make(chan error, 1)
	go func() { served <- serveMCP(ctx, opts, st) }()
	client := mcp.NewClient(&mcp.Implementation{Name: "raw-serve-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, ct, nil)
	if err != nil {
		cancel()
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() {
		_ = session.Close()
		cancel()
		if err := <-served; err != nil {
			t.Logf("serveMCP returned: %v", err)
		}
	})
	return session
}

// Which tool a server registers for pilot_diagnose_run depends on the gate and
// on nothing else: the same tool name is the controlled one with a gate and
// the original one without. They are told apart by what a call does: only the
// controlled tool writes the gate's trail (and reports its call id), and only
// the original writes diagnose evidence and names its audit directory. This is
// the full server path: serveMCP, registration, a real ansible against the
// local fixture inventory.
func TestServeMCPRegistersTheControlledToolOnlyWithAGate(t *testing.T) {
	requireRealAnsible(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	useRawTestDataDir(t)
	inv := writeDiagnoseFixtureInventory(t)
	r := newRawCmdRig(t)
	base := mcpServeOptions{Dir: t.TempDir(), AuditDir: t.TempDir(), EnableDiagnose: true, EnableDiagnoseRaw: true, DiagnoseInventory: inv, DiagnoseStepTimeout: 20 * time.Second}

	gatedOpts := base
	gatedOpts.RawGate, gatedOpts.RequireRawGate = r.gate, true
	gated := callRaw(t, serveMCPSession(t, gatedOpts), "web1", "id -un")
	if gated.result.IsError || gated.out.RawCallID == "" || gated.out.Stdout == "" {
		t.Fatalf("gated call: %+v / %+v", gated.out, gated.err)
	}
	if want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventCallStart, rawgrant.EventCallEnd}; !slices.Equal(r.eventNames(), want) {
		t.Fatalf("the gated server's trail = %v, want %v", r.eventNames(), want)
	}
	if entries, _ := os.ReadDir(gatedOpts.AuditDir); len(entries) != 0 {
		t.Fatalf("the controlled tool wrote %d entries of diagnose evidence", len(entries))
	}

	before := r.eventNames()
	local := callRaw(t, serveMCPSession(t, base), "web1", "id -un")
	if local.result.IsError || local.out.Stdout == "" {
		t.Fatalf("local call: %+v / %+v", local.out, local.err)
	}
	raw, err := json.Marshal(local.result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "audit_directory") || local.out.RawCallID != "" {
		t.Fatalf("the local tool's response changed shape: %s", raw)
	}
	if !slices.Equal(r.eventNames(), before) {
		t.Fatalf("the local tool wrote to a gate's trail: %v", r.eventNames())
	}
	if entries, _ := os.ReadDir(base.AuditDir); len(entries) == 0 {
		t.Fatal("the local tool no longer writes its audit record")
	}
}

// A raw session whose options carry no gate is not serveable: it fails to
// start instead of serving the ungated local tool.
func TestRemoteServeOptionsRawWithoutAGateDoesNotServe(t *testing.T) {
	noGate := remoteServeOptions(mcpremote.ServeOptions{Mode: mcpwire.ModeRaw, Dir: t.TempDir(), AuditDir: t.TempDir(), DiagnoseInventory: writeDiagnoseFixtureInventory(t)})
	if !noGate.EnableDiagnoseRaw || noGate.RawGate != nil || !noGate.RequireRawGate {
		t.Fatalf("remoteServeOptions = %+v", noGate)
	}
	if _, err := newMCPServer(noGate); err == nil {
		t.Fatal("a raw session without a gate started a server")
	}
}

// ---- the inventory resolver ---------------------------------------------

// useRawTestDataDir points the process's data directory at a temporary one,
// where the resolver prepares its Ansible runtime.
func useRawTestDataDir(t *testing.T) {
	t.Helper()
	prev := dataDir
	dataDir = t.TempDir()
	t.Cleanup(func() { dataDir = prev })
}

func writeRawInventory(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inventory.yml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The resolver tells the gate how the inventory reaches a host. What the gate
// accepts is an unset connection or ssh; every other spelling must come out
// as something that is not ssh.
func TestRawInventoryResolverReportsHowEachHostIsReached(t *testing.T) {
	requireRealAnsible(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	useRawTestDataDir(t)
	inv := writeRawInventory(t, `all:
  children:
    web:
      hosts:
        plain: {ansible_host: 192.0.2.1}
        viassh: {ansible_host: 192.0.2.2, ansible_connection: ssh, ansible_user: ops, ansible_become: true}
        viafqcn: {ansible_host: 192.0.2.3, ansible_connection: ansible.builtin.ssh, ansible_become: "yes"}
        local1: {ansible_connection: local}
        docker1: {ansible_connection: docker}
        templated: {ansible_host: 192.0.2.4, ansible_connection: "{{ lookup('env', 'PILOT_CONN') }}"}
        number: {ansible_host: 192.0.2.5, ansible_connection: 22}
        empty: {ansible_host: 192.0.2.6, ansible_connection: ""}
        upper: {ansible_host: 192.0.2.7, ansible_connection: SSH}
`)
	resolver, err := newRawInventoryResolver(inv)
	if err != nil {
		t.Fatal(err)
	}
	connectionOK := func(info rawgrant.HostInfo) bool {
		return info.Connection == "" || info.Connection == "ssh" || info.Connection == "ansible.builtin.ssh"
	}
	cases := []struct {
		host   string
		ssh    bool
		addr   string
		user   string
		become bool
	}{
		{"plain", true, "192.0.2.1", "", false},
		{"viassh", true, "192.0.2.2", "ops", true},
		{"viafqcn", true, "192.0.2.3", "", true},
		{"local1", false, "", "", false},
		{"docker1", false, "", "", false},
		{"templated", false, "192.0.2.4", "", false},
		{"number", false, "192.0.2.5", "", false},
		{"empty", false, "192.0.2.6", "", false},
		{"upper", false, "192.0.2.7", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			info, err := resolver.ResolveHost(context.Background(), tc.host)
			if err != nil {
				t.Fatalf("ResolveHost: %v", err)
			}
			if connectionOK(info) != tc.ssh {
				t.Fatalf("connection %q is accepted as ssh = %v, want %v", info.Connection, connectionOK(info), tc.ssh)
			}
			if tc.addr != "" && info.ResolvedAddr != tc.addr || info.RemoteUser != tc.user || info.Become != tc.become {
				t.Fatalf("info = %+v, want addr %q user %q become %v", info, tc.addr, tc.user, tc.become)
			}
		})
	}
	// Names that are not exactly one inventory host.
	for _, name := range []string{"web", "all", "web*", "plain,viassh", "PLAIN", "plain ", "", "ghost", "!plain", "plain:viassh"} {
		if _, err := resolver.ResolveHost(context.Background(), name); !errors.Is(err, rawgrant.ErrHostNotInInventory) {
			t.Errorf("ResolveHost(%q) = %v, want ErrHostNotInInventory", name, err)
		}
	}
}

// The inventory is read again for every call: a host that is changed while a
// session runs is judged on what it is now.
func TestRawInventoryResolverIsNeverCached(t *testing.T) {
	requireRealAnsible(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	useRawTestDataDir(t)
	path := writeRawInventory(t, "all:\n  hosts:\n    h1: {ansible_host: 192.0.2.1}\n")
	resolver, err := newRawInventoryResolver(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := resolver.ResolveHost(context.Background(), "h1")
	if err != nil || info.ResolvedAddr != "192.0.2.1" {
		t.Fatalf("first: %+v %v", info, err)
	}
	if err := os.WriteFile(path, []byte("all:\n  hosts:\n    h1: {ansible_host: 192.0.2.9, ansible_connection: local}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err = resolver.ResolveHost(context.Background(), "h1")
	if err != nil || info.ResolvedAddr != "192.0.2.9" || info.Connection != "local" {
		t.Fatalf("after the inventory changed: %+v %v", info, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.ResolveHost(context.Background(), "h1"); err == nil || errors.Is(err, rawgrant.ErrHostNotInInventory) {
		t.Fatalf("without an inventory file: %v, want a failure that is not 'host not in inventory'", err)
	}
}

// The resolver does not read a host entry in which Ansible masked a variable
// name: the gate would read the missing ansible_connection as ssh.
func TestRawInventoryResolverRefusesAHostEntryWithAMaskedVariableName(t *testing.T) {
	requireRealAnsible(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	useRawTestDataDir(t)
	masked := "ansible_" + ansible.MaskPlaceholder
	path := writeRawInventory(t, "all:\n  hosts:\n    h1: {ansible_host: 192.0.2.1, \""+masked+"\": x}\n    h2: {ansible_host: 192.0.2.2}\n")
	resolver, err := newRawInventoryResolver(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.ResolveHost(context.Background(), "h1"); err == nil || errors.Is(err, rawgrant.ErrHostNotInInventory) || !strings.Contains(err.Error(), "masked") {
		t.Fatalf("a host entry with a masked variable name: %v, want a refusal that is not 'host not in inventory'", err)
	}
	// The control: another host of the same listing is read.
	if info, err := resolver.ResolveHost(context.Background(), "h2"); err != nil || info.ResolvedAddr != "192.0.2.2" {
		t.Fatalf("control: %+v %v", info, err)
	}
}

func TestRawConnectionOfDoesNotLetASetValueLookUnset(t *testing.T) {
	cases := []struct {
		vars map[string]any
		want string
	}{
		{map[string]any{}, ""},
		{map[string]any{"ansible_connection": "ssh"}, "ssh"},
		{map[string]any{"ansible_connection": ""}, "<empty>"},
		{map[string]any{"ansible_connection": nil}, "<<nil>>"},
		{map[string]any{"ansible_connection": 22.0}, "<float64>"},
		{map[string]any{"ansible_connection": []any{"ssh"}}, "<[]interface {}>"},
	}
	for _, tc := range cases {
		got := rawConnectionOf(tc.vars)
		if got != tc.want {
			t.Errorf("rawConnectionOf(%v) = %q, want %q", tc.vars, got, tc.want)
		}
		info := rawgrant.HostInfo{Connection: got}
		if tc.want != "" && tc.want != "ssh" && (info.Connection == "" || info.Connection == "ssh" || info.Connection == "ansible.builtin.ssh") {
			t.Errorf("%v reads as ssh", tc.vars)
		}
	}
}

func TestRawAnsibleBool(t *testing.T) {
	for v, want := range map[any]bool{true: true, false: false, "yes": true, "True": true, " on ": true, "1": true, "no": false, "": false, 1.0: true, 0.0: false, nil: false, "{{ x }}": false} {
		if got := rawAnsibleBool(v); got != want {
			t.Errorf("rawAnsibleBool(%#v) = %v, want %v", v, got, want)
		}
	}
}
