package rawgrant

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/diagnose"
)

// A raw command is data a client sent, and the Ansible on the deploy node reads
// its -a argument with grammars of its own before the host sees anything. The
// gate keeps the client's text out of that argument: it hands out only
// diagnose.LiteralCommandArgs of the command (Call.ModuleArgs), and refuses
// the commands that cannot be carried that way (issue #633). These tests stay
// on this side of Ansible; that the real Ansible of each supported series
// leaves the argument alone, and that the tool uses nothing else, is proved in
// cmd/pilot/cmd (TestRawRunCommandTextIsNeverReadByTheDeployNode).

// refusedCommands cannot be carried as a literal module argument.
var refusedCommands = []struct {
	name, command string
	kind          diagnose.LiteralCommandKind
}{
	{"an empty command", "", diagnose.LiteralCommandEmpty},
	{"white space only", " \t\n", diagnose.LiteralCommandEmpty},
	{"a NUL byte", "echo a\x00b", diagnose.LiteralCommandNUL},
	{"a NUL byte after white space", "  \x00", diagnose.LiteralCommandNUL},
	{"bytes that are not UTF-8", "echo \xff\xfe", diagnose.LiteralCommandNotUTF8},
	{"a UTF-8 encoded surrogate", "echo \xed\xa0\x80", diagnose.LiteralCommandNotUTF8},
	{"one byte over the limit", strings.Repeat("a", diagnose.MaxLiteralCommandBytes+1), diagnose.LiteralCommandTooLong},
	{"a command far over the limit", strings.Repeat("a ", 1<<19), diagnose.LiteralCommandTooLong},
}

// carriedCommands are what the earlier text check refused, and more that a
// diagnostic command may hold: text that Ansible's own grammars would act on if
// it read them. None is refused now; each is carried as data.
var carriedCommands = []string{
	"systemctl status nginx",
	"echo {{ 6 * 7 }}",
	"echo {% if 6 * 7 == 42 %}yes{% endif %}",
	"echo a{# c #}b",
	"docker ps --format '{{.Names}}'",
	"docker inspect --format '{{.State.Status}}' web",
	"#jinja2: variable_start_string:\"[[\"\necho [[ 6 * 7 ]]",
	`echo \x7b\x7b6*7\x7d\x7d`,
	`echo \u007b \U0000007b \N{LEFT CURLY BRACKET}`,
	"chdir=/tmp pwd",
	"stdin=hello cat",
	"creates=/tmp/x echo hi",
	"{ echo hi; }",
	`{"_raw_params":"echo {{ 6 * 7 }}"}`,
	`{"_raw_params":"echo a | tr a b","_uses_shell":true}`,
	"echo $(id) `id` ${HOME} ~",
	"echo a | tr a b > /dev/null; true && false || true",
	"echo 'it''s' \"a b\" \\",
	"echo \u200b ｛｛ 6 * 7 ｝｝",
	strings.Repeat("a ", diagnose.MaxLiteralCommandBytes/2),
}

// The gate's argument is the encoder's, byte for byte, for every command it
// carries, and a refusal is for the kind of failure and says nothing of the
// command.
func TestModuleArgsForIsTheLiteralEncodingOrAFixedRefusal(t *testing.T) {
	for _, command := range carriedCommands {
		want, err := diagnose.LiteralCommandArgs(command)
		if err != nil {
			t.Fatalf("the encoder refused %q: %v", command, err)
		}
		got, d := moduleArgsFor(command)
		if d != nil || got != want {
			t.Fatalf("moduleArgsFor(%q) = %q, %v; want %q", command, got, d, want)
		}
		if got == command {
			t.Fatalf("the argument for %q is the client's own text", command)
		}
	}
	for _, tc := range refusedCommands {
		t.Run(tc.name, func(t *testing.T) {
			args, d := moduleArgsFor(tc.command)
			if d == nil || d.Reason != ReasonCommandRefused || args != "" {
				t.Fatalf("moduleArgsFor = %q, %v, want a %s refusal and no argument", args, d, ReasonCommandRefused)
			}
			// The detail is the kind and the encoder's fixed text; it is the same
			// whatever the command was and holds none of it.
			want := string(tc.kind) + ": " + (&diagnose.LiteralCommandError{Kind: tc.kind}).Error()
			if d.Detail != want {
				t.Fatalf("detail = %q, want %q", d.Detail, want)
			}
			for _, part := range []string{"echo", "\x00", "\xff", "aaaa"} {
				if strings.Contains(tc.command, part) && strings.Contains(d.Detail, part) {
					t.Errorf("the refusal repeats part of the command (%q): %s", part, d.Detail)
				}
			}
		})
	}
	// An error that is not the encoder's typed refusal is still a refusal with
	// the reason code and no text from the error.
	_, d := moduleArgsFor("")
	if d == nil || !strings.HasPrefix(d.Error(), ReasonCommandRefused+": ") {
		t.Fatalf("error text = %v", d)
	}
}

// The Call that BeginCall returns carries the argument, and it is the only
// form of the command the Call has: it is the encoder's output for the exact
// text sent, whether or not that text means anything to Ansible.
func TestRawCallHandsOutOnlyTheLiteralArgument(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	for _, command := range carriedCommands {
		c, err := r.call(g, "web-1", command)
		if err != nil {
			t.Fatalf("BeginCall(%q) = %v", command, err)
		}
		want, _ := diagnose.LiteralCommandArgs(command)
		if c.ModuleArgs != want || c.ModuleArgs == "" {
			t.Fatalf("ModuleArgs for %q = %q, want %q", command, c.ModuleArgs, want)
		}
		endCall(t, c, CallResult{Outcome: OutcomeCompleted, RCKnown: true})
	}
}

// The gate refuses a command that cannot be carried before it records a start:
// the trail shows the refusal as call_denied (with the target the grant allowed
// and the command's redacted summary), a call_start never exists for it, no
// Call and so no argument comes out, and the session goes on.
func TestRawCallRefusesACommandThatCannotBeCarriedBeforeRecordingAStart(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	dir := r.auditDir(sessionA)

	// The control: the same session, a command that holds what the earlier check
	// refused, begins, and has a start in the trail.
	control, err := r.call(g, "web-1", "echo {{ 6 * 7 }}")
	if err != nil {
		t.Fatalf("the control command was refused: %v", err)
	}
	endCall(t, control, CallResult{Outcome: OutcomeCompleted, RCKnown: true})

	for _, tc := range refusedCommands {
		before := len(eventsOf(t, dir))
		c, err := r.call(g, "web-1", tc.command)
		if c != nil || ReasonOf(err) != ReasonCommandRefused {
			t.Fatalf("%s: BeginCall = %v, %v, want a %s refusal and no call", tc.name, c, err, ReasonCommandRefused)
		}
		d := denyOf(t, err, ReasonCommandRefused)
		if !strings.HasPrefix(d.Error(), ReasonCommandRefused+": "+string(tc.kind)+": ") || !strings.Contains(d.Detail, (&diagnose.LiteralCommandError{Kind: tc.kind}).Error()) {
			t.Errorf("%s: the refusal does not say why: %q", tc.name, d.Error())
		}
		events := eventsOf(t, dir)
		if len(events) != before+1 {
			t.Fatalf("%s: %d events were written for one refusal", tc.name, len(events)-before)
		}
		ev := lastEvent(t, events)
		if ev.Event != EventCallDenied || ev.Reason != ReasonCommandRefused || ev.CallID == "" {
			t.Fatalf("%s: event = %+v, want call_denied for %s", tc.name, ev, ReasonCommandRefused)
		}
		if ev.Target == nil || ev.Target.Host != "web-1" || ev.Target.Connection != "ssh" || ev.Target.ResolvedAddr != "192.0.2.10" {
			t.Fatalf("%s: target = %+v: the refusal records the host the grant allowed", tc.name, ev.Target)
		}
		if ev.Command == nil || ev.Command.Bytes != len(tc.command) {
			t.Fatalf("%s: command = %+v", tc.name, ev.Command)
		}
	}
	// Only the control was started, in the trail and in the gate.
	starts := 0
	for _, ev := range eventsOf(t, dir) {
		if ev.Event == EventCallStart {
			starts++
		}
	}
	if starts != 1 {
		t.Fatalf("%d call_start events, want 1 (the control's)", starts)
	}
	// A refusal leaves nothing the session waits for.
	began := time.Now()
	if err := g.End("shutdown"); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > callEndWait/2 {
		t.Fatalf("End waited %v for a call that was never started", took)
	}
	if last := lastEvent(t, eventsOf(t, dir)); last.Event != EventSessionEnd {
		t.Fatalf("last event = %s", last.Event)
	}
}

// The refusal is recorded with the same redaction as a call: a refused command
// can hold a secret too.
func TestRawCallRefusalRecordsARedactedSummaryAndNoText(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	_, err := r.call(g, "web-1", "curl -H 'Authorization: Bearer hunter2hunter2' --data password=hunter3hunter3 \x00")
	wantDeny(t, err, ReasonCommandRefused)
	ev := lastEvent(t, eventsOf(t, r.auditDir(sessionA)))
	if ev.Command == nil || !ev.Command.Redacted || strings.Contains(ev.Command.Summary, "hunter") {
		t.Fatalf("summary = %+v", ev.Command)
	}
	if hits := treeContains(t, r.data, "hunter"); len(hits) != 0 {
		t.Fatalf("a secret reached the data dir: %v", hits)
	}
	if strings.Contains(ev.Detail, "curl") || strings.Contains(ev.Detail, "hunter") {
		t.Fatalf("detail = %q holds part of the command", ev.Detail)
	}
}

// What the grant allows is decided first: a call that is not authorized gets
// its authorization reason even when its command is also refused, so the
// refusal never tells a caller about a host or a grant it may not use, and a
// command check cannot hide a revoked grant.
func TestRawCallAuthorizationComesBeforeTheCommandCheck(t *testing.T) {
	const unusable = "echo a\x00b"
	cases := []struct {
		name   string
		host   string
		change func(r *rig)
		reason string
	}{
		{"the control: authorized, so the command is judged", "web-1", func(r *rig) {}, ReasonCommandRefused},
		{"a host the grant does not name", "db-1", func(r *rig) {}, ReasonHostNotGranted},
		{"a host nobody has", "ghost", func(r *rig) {}, ReasonHostNotGranted},
		{"a pattern", "web-*", func(r *rig) {}, ReasonHostNotGranted},
		{"the grant has expired", "web-1", func(r *rig) { r.clk.set(time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)) }, ReasonExpired},
		{"the grant was deleted", "web-1", func(r *rig) {
			if err := os.Remove(filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json")); err != nil {
				r.t.Fatal(err)
			}
		}, ReasonGrantNotFound},
		{"the host left the inventory", "web-1", func(r *rig) { r.inv.remove("web-1") }, ReasonHostNotInInventory},
		{"the host is not reached over ssh", "web-1", func(r *rig) { r.inv.set("web-1", HostInfo{Connection: "local"}) }, ReasonConnectionNotSSH},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			g := r.mustStart(sessionA)
			tc.change(r)
			c, err := r.call(g, tc.host, unusable)
			if c != nil || ReasonOf(err) != tc.reason {
				t.Fatalf("BeginCall = %v, %v, want a %s refusal", c, err, tc.reason)
			}
			ev := lastEvent(t, eventsOf(t, r.auditDir(sessionA)))
			if ev.Event != EventCallDenied || ev.Reason != tc.reason {
				t.Fatalf("event = %+v, want call_denied for %s", ev, tc.reason)
			}
		})
	}
}

// A command that is refused is not remembered as an approval: the next ordinary
// command on the same session runs, and a refused one is refused again.
func TestRawCallRefusalDoesNotChangeWhatTheSessionAllows(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)
	for i := 0; i < 3; i++ {
		_, err := r.call(g, "web-1", "echo a\x00b")
		wantDeny(t, err, ReasonCommandRefused)
		c, err := r.call(g, "web-1", "echo ok")
		if err != nil {
			t.Fatalf("round %d: an ordinary command was refused after a refused one: %v", i, err)
		}
		endCall(t, c, CallResult{Outcome: OutcomeCompleted, RCKnown: true})
	}
	events := eventsOf(t, r.auditDir(sessionA))
	var denied, started int
	for _, ev := range events {
		switch ev.Event {
		case EventCallDenied:
			denied++
		case EventCallStart:
			started++
		}
	}
	if denied != 3 || started != 3 {
		t.Fatalf("%d call_denied and %d call_start events, want 3 and 3: %v", denied, started, eventNames(events))
	}
}

// A refusal whose record cannot be written is still a refusal, and says the
// record failed; the command is not run on the strength of an unwritable trail.
func TestRawCallCommandRefusalStandsWhenItCannotBeRecorded(t *testing.T) {
	r := newRig(t)
	inner, err := NewDirAuditWriter(newLayoutT(t, r.vault, r.data), sessionA)
	if err != nil {
		t.Fatal(err)
	}
	cfg := r.config(sessionA)
	cfg.Audit = &failingAudit{inner: inner, fail: failOn(EventCallDenied)}
	g, err := Start(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.End("shutdown") })
	c, err := r.call(g, "web-1", "echo a\x00b")
	d := denyOf(t, err, ReasonCommandRefused)
	var audit *AuditError
	if c != nil || d.AuditErr == nil || !errors.As(d.AuditErr, &audit) {
		t.Fatalf("call = %v, refusal = %+v: want a refusal that carries the audit failure", c, d)
	}
}
