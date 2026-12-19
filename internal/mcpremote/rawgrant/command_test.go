package rawgrant

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A raw command is data a client sent, and Ansible on the deploy node reads it
// before the host does. These tests are the guard that keeps text Ansible would
// evaluate there out of the trail's "started" calls (issue #633). They stay on
// this side of Ansible: that Ansible really does evaluate each refused form,
// and that the gate keeps it from being asked, is proved in cmd/pilot/cmd
// (TestRawRunTemplateSyntaxIsNeverEvaluatedOnTheDeployNode).

// Each form is written the way an agent could send it. The refused rows are
// the three delimiters, the override line that can swap them for others, and
// the escapes Ansible decodes first; the allowed rows are the look-alikes a
// text check that is too broad would refuse, and a diagnostic command has every
// reason to contain.
func TestTemplateSyntaxInRefusesWhatAnsibleEvaluatesAndNothingElse(t *testing.T) {
	refused := []struct {
		name, command, found string
	}{
		{"an expression", "echo {{ 6 * 7 }}", "{{"},
		{"an expression with no space", "echo {{6*7}}", "{{"},
		{"only the opening", "echo {{", "{{"},
		{"a statement", "echo {% if 1 %}x{% endif %}", "{%"},
		{"only the opening of a statement", "{%", "{%"},
		{"a comment", "echo a{# c #}b", "{#"},
		{"only the opening of a comment", "echo {#", "{#"},
		{"inside single quotes", "echo '{{'", "{{"},
		{"inside double quotes", `echo "x{%y"`, "{%"},
		{"in the middle of an argument", "docker ps --format={{.Names}}", "{{"},
		{"in a format argument", "docker inspect --format '{{.State.Status}}' web", "{{"},
		{"after whitespace and a tab", "echo\t  {{ x }}", "{{"},
		{"on a later line", "echo a\n{{ x }}", "{{"},
		{"after a carriage return", "echo a\r{{ x }}", "{{"},
		{"at the very end", "echo ok {{", "{{"},
		{"the override line", "#jinja2: variable_start_string:\"[[\", variable_end_string:\"]]\"\necho [[ 6 * 7 ]]", "#jinja2:"},
		{"the override line without a space", "#jinja2:variable_start_string:\"[[\"\necho x", "#jinja2:"},
		{"the override line after a space", " #jinja2: lstrip_blocks: True\necho x", "#jinja2:"},
		{"the override line after a newline", "\n#jinja2: lstrip_blocks: True\necho x", "#jinja2:"},
		{"the override line in capitals", "#JINJA2: lstrip_blocks: True\necho x", "#jinja2:"},
		{"the override line in the middle", "echo x #jinja2: y", "#jinja2:"},
		{"a two-digit hexadecimal escape", `echo \x41`, `a \x, \u, \U or \N{…} escape`},
		{"a hexadecimal escape in capitals", `echo \x4A`, `a \x, \u, \U or \N{…} escape`},
		{"a four-digit unicode escape", `echo \u007b`, `a \x, \u, \U or \N{…} escape`},
		{"an eight-digit unicode escape", `echo \U0000007b`, `a \x, \u, \U or \N{…} escape`},
		{"a named unicode escape", `echo \N{LEFT CURLY BRACKET}`, `a \x, \u, \U or \N{…} escape`},
		{"an escape after a key and an equals sign", `chdir="\x2f" echo hi`, `a \x, \u, \U or \N{…} escape`},
		{"an escape after a doubled backslash (a superset on purpose)", `echo \\x41`, `a \x, \u, \U or \N{…} escape`},
		{"a delimiter first, an escape later", `echo {{ \x41`, "{{"},
	}
	for _, tc := range refused {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			if got := TemplateSyntaxIn(tc.command); got != tc.found {
				t.Fatalf("TemplateSyntaxIn(%q) = %q, want %q", tc.command, got, tc.found)
			}
			d := commandRefusal(tc.command)
			if d == nil || d.Reason != ReasonCommandRefused {
				t.Fatalf("commandRefusal(%q) = %v", tc.command, d)
			}
			// The refusal names the form, never the command.
			for _, secret := range []string{"echo", "docker", "chdir", "variable_start_string"} {
				if strings.Contains(d.Detail, secret) && strings.Contains(tc.command, secret) {
					t.Errorf("the refusal repeats part of the command (%q): %s", secret, d.Detail)
				}
			}
		})
	}

	allowed := []struct{ name, command string }{
		{"a plain command", "systemctl status nginx"},
		{"one opening brace", "echo {"},
		{"one closing brace", "echo }"},
		{"two closing braces", "echo }}"},
		{"a shell-style variable", "echo ${x} ${HOME}"},
		{"two braces with a space between", "echo { {"},
		{"an empty brace pair", "echo {}"},
		{"find's placeholder", "find /etc -name x -exec ls {} +"},
		{"a brace and a percent sign apart", "echo { %"},
		{"a percent sign and a brace", "date +%s{"},
		{"a hash and a brace apart", "echo { #"},
		{"awk's braces", "awk '{print $1}' /etc/hosts"},
		{"a brace, a space and a hash comment", "echo a { # b }"},
		{"a hash that is not the override line", "echo #jinja"},
		{"the override line with a space inside it", "echo # jinja2: x"},
		{"the word without a hash", "echo jinja2: x"},
		{"full-width braces", "echo ｛｛ 6 * 7 ｝｝"},
		{"a zero-width space between two braces", "echo {\u200b{ 6 * 7 }\u200b}"},
		{"an escape that is too short", `echo \x4 \u12 \U1234567`},
		{"an escape with no hexadecimal digit", `echo \xZZ \uzzzz \Uzzzzzzzz`},
		{"a backslash and a word", `echo C:\users\name`},
		{"a named escape with no name", `echo \N{}`},
		{"a bare \\N", `echo \N`},
		{"the escapes that cannot spell a brace", `echo a\nb\tc\\d \'q\' \"r\"`},
		{"an octal escape", `echo \173\173`},
		{"a line break and text", "echo a\necho b"},
		{"a long command", strings.Repeat("a ", 500) + "b"},
	}
	for _, tc := range allowed {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			if got := TemplateSyntaxIn(tc.command); got != "" {
				t.Fatalf("TemplateSyntaxIn(%q) = %q, want it to be left alone", tc.command, got)
			}
			if d := commandRefusal(tc.command); d != nil {
				t.Fatalf("commandRefusal(%q) = %v", tc.command, d)
			}
		})
	}
}

// The documents and the tool's description state the refused forms; they read
// them from this list, so a form added to the check and not to the list fails
// their tests, and a list entry no check refuses fails here.
func TestRefusedSyntaxListsEveryFormTheCheckRefuses(t *testing.T) {
	spelled := map[string]string{
		"{{": "echo {{", "{%": "echo {%", "{#": "echo {#", "#jinja2:": "#jinja2: x",
		`\x`: `echo \x41`, `\u`: `echo \u007b`, `\U`: `echo \U0000007b`, `\N{`: `echo \N{LEFT CURLY BRACKET}`,
	}
	list := RefusedSyntax()
	for _, form := range list {
		command, ok := spelled[form]
		if !ok {
			t.Errorf("RefusedSyntax lists %q, which this test has no example of", form)
			continue
		}
		if TemplateSyntaxIn(command) == "" {
			t.Errorf("RefusedSyntax lists %q but TemplateSyntaxIn lets %q through", form, command)
		}
	}
	for form := range spelled {
		if !slices.Contains(list, form) {
			t.Errorf("TemplateSyntaxIn refuses %q but RefusedSyntax does not list it", form)
		}
	}
	// RefusedSyntax hands out a copy.
	list[0] = "changed"
	if RefusedSyntax()[0] == "changed" {
		t.Error("RefusedSyntax returns the package's own slice")
	}
}

// The gate refuses the command before it records a start: the trail shows the
// refusal as call_denied (with the target the grant allowed and the command's
// redacted summary), a call_start never exists, and the session goes on.
func TestRawCallRefusesACommandWithTemplateSyntaxBeforeRecordingAStart(t *testing.T) {
	commands := []string{
		"echo {{ 6 * 7 }}",
		"echo {% if 1 %}x{% endif %}",
		"echo {# c #}",
		"#jinja2: variable_start_string:\"[[\", variable_end_string:\"]]\"\necho [[ 6 * 7 ]]",
		`chdir="\x7b\x7b 6*7 \x7d\x7d" echo hi`,
		`echo \x7b\x7b6*7\x7d\x7d\=x`,
	}
	r := newRig(t)
	g := r.mustStart(sessionA)
	dir := r.auditDir(sessionA)

	// The control: the same session, an ordinary command, begins.
	control, err := r.call(g, "web-1", "echo ${x} { } {} { {")
	if err != nil {
		t.Fatalf("the control command was refused: %v", err)
	}
	endCall(t, control, CallResult{Outcome: OutcomeCompleted, RCKnown: true})

	for _, command := range commands {
		before := len(eventsOf(t, dir))
		c, err := r.call(g, "web-1", command)
		if c != nil || ReasonOf(err) != ReasonCommandRefused {
			t.Fatalf("BeginCall(%q) = %v, %v, want a %s refusal and no call", command, c, err, ReasonCommandRefused)
		}
		d := denyOf(t, err, ReasonCommandRefused)
		if !strings.HasPrefix(d.Error(), ReasonCommandRefused+": ") || !strings.Contains(d.Detail, "deploy node") {
			t.Errorf("the refusal does not say why: %q", d.Error())
		}
		events := eventsOf(t, dir)
		if len(events) != before+1 {
			t.Fatalf("%d events were written for one refusal", len(events)-before)
		}
		ev := lastEvent(t, events)
		if ev.Event != EventCallDenied || ev.Reason != ReasonCommandRefused || ev.CallID == "" {
			t.Fatalf("event = %+v, want call_denied for %s", ev, ReasonCommandRefused)
		}
		if ev.Target == nil || ev.Target.Host != "web-1" || ev.Target.Connection != "ssh" || ev.Target.ResolvedAddr != "192.0.2.10" {
			t.Fatalf("target = %+v: the refusal records the host the grant allowed", ev.Target)
		}
		if ev.Command == nil || ev.Command.Bytes != len(command) {
			t.Fatalf("command = %+v", ev.Command)
		}
	}
	// None of the refused commands was started, in the trail or in the gate.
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
	_, err := r.call(g, "web-1", "curl -H 'Authorization: Bearer hunter2hunter2' --data password=hunter3hunter3 {{ x }}")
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
	const template = "echo {{ 6 * 7 }}"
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
			c, err := r.call(g, tc.host, template)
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
		_, err := r.call(g, "web-1", "echo {{ x }}")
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
	c, err := r.call(g, "web-1", "echo {{ x }}")
	d := denyOf(t, err, ReasonCommandRefused)
	var audit *AuditError
	if c != nil || d.AuditErr == nil || !errors.As(d.AuditErr, &audit) {
		t.Fatalf("call = %v, refusal = %+v: want a refusal that carries the audit failure", c, d)
	}
}
