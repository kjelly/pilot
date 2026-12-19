package cmd

import (
	"context"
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
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant/rawgranttest"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A raw command is untrusted data, and the Ansible on the deploy node reads it
// before the managed host does (issue #633). These tests are the isolated
// security regression for that: the commands are sent through the controlled
// pilot_diagnose_run exactly as a client would send them, against a gate with a
// real signed grant, and what is checked is what happened on the deploy node:
// the runner (which is what would start Ansible) was never reached, and the
// trail says why.
//
// The probes use only an arithmetic expression: whether the deploy node
// evaluated a command shows as 42 in the output, and a command that was not
// evaluated shows its own text.

// templateProbes are commands for which a deploy node's Ansible produces
// `evaluated` on stdout instead of the command's own text. Each is one of the
// forms rawgrant.TemplateSyntaxIn refuses.
var templateProbes = []struct {
	name      string
	command   string
	evaluated string
}{
	{"an expression", "echo {{ 6 * 7 }}", "42"},
	{"a statement", "echo {% if 6 * 7 == 42 %}yes{% endif %}", "yes"},
	{"a comment", "echo a{# c #}b", "ab"},
	{"an override line that swaps the delimiters", "#jinja2: variable_start_string:\"[[\", variable_end_string:\"]]\"\necho [[ 6 * 7 ]]", "42"},
	{"escapes that spell the delimiters", `echo \x7b\x7b6*7\x7d\x7d\=x`, "42=x"},
}

// countingRunner counts the calls that reach an ad-hoc runner, and keeps the
// commands it was handed.
type countingRunner struct {
	inner diagnose.AdHocRunner
	mu    sync.Mutex
	args  [][]string
}

func (c *countingRunner) run(ctx context.Context, args []string, timeoutSeconds int) (string, int, error) {
	c.mu.Lock()
	c.args = append(c.args, slices.Clone(args))
	c.mu.Unlock()
	return c.inner(ctx, args, timeoutSeconds)
}

func (c *countingRunner) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.args)
}

// requireRawRefusal checks everything a refused command must leave: the
// controlled tool's error, no runner call, and the trail's call_denied with no
// call_start after the refusal.
func requireRawRefusal(t *testing.T, r *rawCmdRig, got rawCall, runnerCalls int, command string) {
	t.Helper()
	if !got.result.IsError || got.err.Code != mcpErrRawNotAuthorized || !strings.HasPrefix(got.err.Message, rawgrant.ReasonCommandRefused+": ") {
		t.Fatalf("%q: result = %+v / %+v, want %s: %s", command, got.result, got.err, mcpErrRawNotAuthorized, rawgrant.ReasonCommandRefused)
	}
	if !strings.Contains(got.err.Message, "not run") {
		t.Errorf("the refusal does not say the command was not run: %q", got.err.Message)
	}
	if runnerCalls != 0 {
		t.Fatalf("%q reached the runner %d times", command, runnerCalls)
	}
	denied := r.lastEvent(rawgrant.EventCallDenied)
	if denied == nil || denied.Reason != rawgrant.ReasonCommandRefused || denied.Command == nil || denied.Command.Bytes != len(command) {
		t.Fatalf("%q: call_denied = %+v, want one for %s", command, denied, rawgrant.ReasonCommandRefused)
	}
	if r.lastEvent(rawgrant.EventCallStart) != nil {
		t.Fatalf("%q: the trail holds a call_start: %v", command, r.eventNames())
	}
}

// The controlled tool refuses what Ansible would evaluate, runs the look-alikes
// as they were sent, and judges the grant first. The fake runner records what
// would have been started.
func TestRawRunRefusesTemplateSyntaxBeforeTheRunner(t *testing.T) {
	refused := []string{
		"echo {{ 6 * 7 }}",
		"echo {{",
		"echo {%",
		"echo {#",
		"echo '{{'",
		`echo "{%"`,
		"docker ps --format '{{.Names}}'",
		"echo\t{{ x }}",
		"echo a\n{{ x }}",
		" echo {#",
		"#jinja2: lstrip_blocks: True\necho x",
		" #jinja2:x",
		"echo a #JINJA2: b",
		`echo \x41`,
		`chdir="\u007b" echo hi`,
		`echo \U0000007b`,
		`echo \N{LEFT CURLY BRACKET}`,
	}
	for _, command := range refused {
		t.Run("refused/"+command, func(t *testing.T) {
			r := newRawCmdRig(t)
			runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "ran"))}
			got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", command)
			requireRawRefusal(t, r, got, len(runner.calls()), command)
			if want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventCallDenied}; !slices.Equal(r.eventNames(), want) {
				t.Fatalf("trail = %v, want %v", r.eventNames(), want)
			}
		})
	}

	allowed := []string{
		"systemctl status nginx",
		"echo {",
		"echo }}",
		"echo ${x} ${HOME}",
		"echo { {",
		"echo {}",
		"find /etc -name x -exec ls {} +",
		"echo { %",
		"awk '{print $1}' /etc/hosts",
		"echo # jinja2: x",
		"echo ｛｛ 6 * 7 ｝｝",
		"echo {\u200b{ 6 * 7 }\u200b}",
		`echo \x4 \xZZ \u12 \N{}`,
		`echo a\nb\tc\\d`,
	}
	for _, command := range allowed {
		t.Run("allowed/"+command, func(t *testing.T) {
			r := newRawCmdRig(t)
			runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "ran"))}
			got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", command)
			if got.result.IsError {
				t.Fatalf("%q was refused: %+v", command, got.err)
			}
			if calls := runner.calls(); !slices.Equal(calls, []string{command}) {
				t.Fatalf("runner got %q, want the command exactly as sent", calls)
			}
			if r.lastEvent(rawgrant.EventCallStart) == nil || r.lastEvent(rawgrant.EventCallDenied) != nil {
				t.Fatalf("trail = %v", r.eventNames())
			}
		})
	}
}

// A call the grant does not allow is refused for the grant, whatever its
// command holds.
func TestRawRunTemplateRefusalComesAfterTheGrantAndHostChecks(t *testing.T) {
	cases := []struct {
		name   string
		host   string
		setup  func(r *rawCmdRig)
		reason string
	}{
		{"the control", "web1", func(r *rawCmdRig) {}, rawgrant.ReasonCommandRefused},
		{"a host the grant does not name", "web2", func(r *rawCmdRig) {}, rawgrant.ReasonHostNotGranted},
		{"the grant has expired", "web1", func(r *rawCmdRig) { r.clk.set(r.clk.Now().Add(2 * time.Hour)) }, rawgrant.ReasonExpired},
		{"the host is reached with the local connection", "web1", func(r *rawCmdRig) {
			r.hosts.set("web1", rawgrant.HostInfo{Connection: "local"})
		}, rawgrant.ReasonConnectionNotSSH},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRawCmdRig(t)
			tc.setup(r)
			runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, tc.host, 0, "ran"))}
			got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), tc.host, "echo {{ 6 * 7 }}")
			if !got.result.IsError || got.err.Code != mcpErrRawNotAuthorized || !strings.HasPrefix(got.err.Message, tc.reason+": ") {
				t.Fatalf("result = %+v / %+v, want %s", got.result, got.err, tc.reason)
			}
			if n := len(runner.calls()); n != 0 {
				t.Fatalf("a refused call reached the runner %d times", n)
			}
			if denied := r.lastEvent(rawgrant.EventCallDenied); denied == nil || denied.Reason != tc.reason {
				t.Fatalf("call_denied = %+v, want %s", denied, tc.reason)
			}
		})
	}
}

// The agent reads the limit where it reads the tool: the description and the
// command parameter name every refused form, and neither still claims that
// expansion is not interpreted (which was true of the shell and not of the
// controller).
func TestRawToolStatesWhatItRefuses(t *testing.T) {
	r := newRawCmdRig(t)
	session := r.serve(t, rawToolOpts(t, (&recordingRunner{}).run))
	tools, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var tool *mcp.Tool
	for _, tl := range tools.Tools {
		if tl.Name == "pilot_diagnose_run" {
			tool = tl
		}
	}
	if tool == nil {
		t.Fatalf("pilot_diagnose_run is not listed: %v", tools.Tools)
	}
	schema, err := json.Marshal(tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Properties map[string]struct {
			Description string `json:"description"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(schema, &parsed); err != nil {
		t.Fatal(err)
	}
	param := parsed.Properties["command"].Description
	if param == "" {
		t.Fatalf("the command parameter has no description: %s", schema)
	}
	for _, form := range rawgrant.RefusedSyntax() {
		for what, text := range map[string]string{"the tool description": tool.Description, "the command parameter": param} {
			if !strings.Contains(text, form) {
				t.Errorf("%s does not name the refused form %q:\n%s", what, form, text)
			}
		}
	}
	if !strings.Contains(tool.Description, rawgrant.ReasonCommandRefused) {
		t.Errorf("the tool description does not say what a refusal looks like (%s)", rawgrant.ReasonCommandRefused)
	}
	// "No shell" is true on the host and says nothing about the deploy node:
	// the description must not leave it as the whole story (the local tool's
	// text, which was the whole story, said "expansion ... not interpreted").
	for _, stale := range []string{"argv is exec'd directly", "no shell interpretation", "expansion are not supported", "/expansion are not interpreted)"} {
		for what, text := range map[string]string{"the tool description": tool.Description, "the command parameter": param} {
			if strings.Contains(text, stale) {
				t.Errorf("%s still carries the local tool's claim %q:\n%s", what, stale, text)
			}
		}
	}
	for _, want := range []string{"deploy node", "Jinja"} {
		if !strings.Contains(tool.Description, want) {
			t.Errorf("the tool description does not say that Ansible evaluates the command on the deploy node (%q missing)", want)
		}
	}
	// The local tool is not this tool: its input type is unchanged.
	local := mcp.NewServer(&mcp.Implementation{Name: "local", Version: "1"}, nil)
	registerDiagnoseRunTool(local, rawToolOpts(t, (&recordingRunner{}).run))
	localSession := connectDiagnoseTestServer(t, local)
	localTools, err := localSession.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range localTools.Tools {
		if tl.Name == "pilot_diagnose_run" && strings.Contains(tl.Description, rawgrant.ReasonCommandRefused) {
			t.Errorf("the local pilot_diagnose_run describes the controlled tool's refusal: %s", tl.Description)
		}
	}
}

// requireSupportedAnsible skips on a machine whose ansible-core is not a
// supported series (a developer's machine), and fails in CI: the image and
// every CI lane install a supported series, so there the run must happen.
func requireSupportedAnsible(t *testing.T) string {
	t.Helper()
	requireDiagnoseTool(t, "ansible")
	line, err := rawAnsibleVersion(context.Background())
	if err != nil {
		t.Fatalf("rawAnsibleVersion: %v", err)
	}
	series, ok := ansible.SeriesOfVersionLine(line)
	if !ok || !ansible.SeriesSupported(series) {
		if os.Getenv("CI") != "" || os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
			t.Fatalf("the ansible-core on PATH (%q) is not a supported series (%v)", line, ansible.SupportedSeries)
		}
		t.Skipf("the ansible-core on PATH (%q) is not a supported series (%v)", line, ansible.SupportedSeries)
	}
	return line
}

// The isolated regression, with the real Ansible, on a synthetic local
// inventory under temporary directories (no managed host is touched).
//
// The control sends each probe straight through the same runner raw uses and
// shows that the deploy node's Ansible evaluates it, which is the premise of
// the whole guard; a test that only showed a refusal would pass against an
// Ansible that never evaluated anything. The experiment sends the same command
// through the controlled tool and shows that nothing was run, nothing was
// evaluated, and the trail says why. The last part shows that what is allowed
// reaches the same runner as it was sent.
func TestRawRunTemplateSyntaxIsNeverEvaluatedOnTheDeployNode(t *testing.T) {
	useRawTestDataDir(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	series := requireSupportedAnsible(t)
	t.Logf("ansible: %s", series)
	inventory := writeDiagnoseFixtureInventory(t)

	// evaluate is the control: the probe through the real runner, with no gate.
	control := baseDiagnoseOpts(t, inventory, nil)
	evaluate := func(command string) string {
		ctx := withDeployAnsibleRuntime(context.Background(), scopedDiagnoseAnsibleRuntime(control.AnsibleRuntime))
		step := diagnose.Step{ID: "probe", Module: "command", Command: command}
		res := diagnose.RunSteps(ctx, realDiagnoseAdHocRunner(), inventory, "web1", []diagnose.Step{step}, 20*time.Second)[0].Result
		if res.RunErr != nil || !res.RCKnown || res.RC != 0 {
			t.Fatalf("the probe %q did not run: %+v", command, res)
		}
		return strings.TrimSpace(res.Stdout)
	}

	for _, probe := range templateProbes {
		t.Run(probe.name, func(t *testing.T) {
			// The control: Ansible evaluates it.
			if got := evaluate(probe.command); got != probe.evaluated {
				t.Fatalf("the control printed %q, want %q: this Ansible no longer evaluates the form, and the guard is not what is tested", got, probe.evaluated)
			}

			// The experiment: the same command through the controlled tool.
			r := newRawCmdRig(t)
			counting := &countingRunner{inner: realDiagnoseAdHocRunner()}
			opts := baseDiagnoseOpts(t, inventory, counting.run)
			got := callRaw(t, r.serve(t, opts), "web1", probe.command)
			requireRawRefusal(t, r, got, counting.calls(), probe.command)
			raw, err := json.Marshal(got.result)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), `"`+probe.evaluated+`"`) || got.out.Stdout != "" || got.out.RawCallID != "" {
				t.Fatalf("a refused command produced output: %s", raw)
			}
		})
	}

	t.Run("what is allowed reaches the runner as it was sent", func(t *testing.T) {
		for _, command := range []string{
			"echo ${x} { } {} { {",
			"echo {\u200b{ 6 * 7 }\u200b}",
			"echo ｛｛ 6 * 7 ｝｝",
			"echo a { # b",
		} {
			r := newRawCmdRig(t)
			counting := &countingRunner{inner: realDiagnoseAdHocRunner()}
			got := callRaw(t, r.serve(t, baseDiagnoseOpts(t, inventory, counting.run)), "web1", command)
			if got.result.IsError || counting.calls() != 1 {
				t.Fatalf("%q: %+v, runner calls %d", command, got.err, counting.calls())
			}
			want := strings.TrimPrefix(command, "echo ")
			if strings.TrimSpace(got.out.Stdout) != want {
				t.Fatalf("%q printed %q, want its own text %q (it was changed on the deploy node)", command, got.out.Stdout, want)
			}
			if counting.args[0][len(counting.args[0])-1] != command {
				t.Fatalf("the runner was handed %q", counting.args[0])
			}
		}
	})
}

// ---- the ansible series check -------------------------------------------

// fakeAnsibleOnPath puts an `ansible` that prints body on PATH.
func fakeAnsibleOnPath(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ansible"), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// rawAnsibleVersion reads the first line `ansible --version` prints, from
// stdout only, with the deploy node's own ansible.
func TestRawAnsibleVersionReadsTheFirstLineOfTheDeployNodesAnsible(t *testing.T) {
	useRawTestDataDir(t)
	fakeAnsibleOnPath(t, "echo 'a warning on stderr' >&2\nprintf 'ansible [core 2.22.0]\\n  config file = None\\n'\n")
	got, err := rawAnsibleVersion(context.Background())
	if err != nil || got != "ansible [core 2.22.0]" {
		t.Fatalf("rawAnsibleVersion = %q, %v", got, err)
	}

	// A failing ansible, a missing one and a hung one are errors, never a line.
	fakeAnsibleOnPath(t, "echo boom >&2\nexit 3\n")
	if got, err := rawAnsibleVersion(context.Background()); err == nil {
		t.Fatalf("a failing ansible gave %q", got)
	}
	t.Setenv("PATH", t.TempDir())
	if got, err := rawAnsibleVersion(context.Background()); err == nil {
		t.Fatalf("no ansible gave %q", got)
	}
}

func TestRawAnsibleVersionIsAskedOfTheRealAnsible(t *testing.T) {
	useRawTestDataDir(t)
	requireDiagnoseTool(t, "ansible")
	line, err := rawAnsibleVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ansible.SeriesOfVersionLine(line); !ok {
		t.Fatalf("the first line of the real `ansible --version` (%q) carries no ansible-core version", line)
	}
}

// The probe the session is wired with decides whether the gate starts: an
// ansible-core outside the supported series refuses the session (and does not
// claim the grant), and a supported one starts it, with the same grant.
func TestRawSessionStartIsDecidedByTheDeployNodesAnsible(t *testing.T) {
	rawgranttest.SSHKeygen(t)
	useRawTestDataDir(t)
	start := func(t *testing.T, vault, data, grantID, session string) (*rawgrant.Gate, error) {
		return rawgrant.Start(context.Background(), rawgrant.Config{
			Env: "prod", SessionID: session, GrantID: grantID, ContentDigest: strings.Repeat("a", 64),
			CommitSHA: strings.Repeat("c", 40), PilotBinarySHA256: strings.Repeat("d", 64), ClientUser: "bob",
			VaultDir: vault, DataDir: data,
			Hosts:          &rawCmdHosts{hosts: map[string]rawgrant.HostInfo{"web1": {Connection: "ssh"}}},
			AnsibleVersion: rawAnsibleVersion,
		})
	}
	vault, data := t.TempDir(), t.TempDir()
	ap := rawgranttest.NewApprover(t)
	ap.InstallSigners(t, vault)
	grantID := ap.InstallGrant(t, vault, rawgranttest.GrantSpec{
		Env: "prod", Hosts: []string{"web1"}, ContentDigest: strings.Repeat("a", 64),
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(time.Hour),
	}).ID

	unsupported := "2.9.27"
	if ansible.SeriesSupported("2.9") {
		t.Fatalf("2.9 is supported now: pick another series for this test")
	}
	fakeAnsibleOnPath(t, fmt.Sprintf("printf 'ansible [core %s]\\n'\n", unsupported))
	g, err := start(t, vault, data, grantID, rawCmdSession)
	if g != nil {
		_ = g.End("shutdown")
		t.Fatal("a session started on an ansible-core that raw does not support")
	}
	var d *rawgrant.DenyError
	if !errors.As(err, &d) || d.Reason != rawgrant.ReasonAnsibleUnsupported || !strings.Contains(d.Detail, "2.9") {
		t.Fatalf("Start = %v, want %s naming the series", err, rawgrant.ReasonAnsibleUnsupported)
	}
	if _, err := os.Stat(filepath.Join(data, "mcp", "raw-claims", grantID+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused session claimed the grant: %v", err)
	}

	// The same grant starts a session on every supported series.
	for i, series := range ansible.SupportedSeries {
		fakeAnsibleOnPath(t, fmt.Sprintf("printf 'ansible [core %s.1]\\n'\n", series))
		session := fmt.Sprintf("%032d", i+2)
		if i > 0 {
			// The first success claims the grant: use a new one for the next.
			grantID = ap.InstallGrant(t, vault, rawgranttest.GrantSpec{
				Env: "prod", Hosts: []string{"web1"}, ContentDigest: strings.Repeat("a", 64),
				NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(time.Hour),
			}).ID
		}
		g, err := start(t, vault, data, grantID, session)
		if err != nil {
			t.Fatalf("ansible-core %s: Start: %v", series, err)
		}
		_ = g.End("shutdown")
	}
}
