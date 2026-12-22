package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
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

// A raw command is untrusted data, and the Ansible on the deploy node reads the
// argument it is given for -a before the managed host does (issue #633). The
// controlled tool therefore never gives Ansible the client's text: it gives it
// the literal argument the gate built (rawgrant.Call.ModuleArgs, which is
// diagnose.LiteralCommandArgs of the command). These tests are the isolated
// security regression for that. The commands are sent through the controlled
// pilot_diagnose_run exactly as a client would send them, against a gate with a
// real signed grant, and what is checked is what happened on the deploy node:
// what the runner (which is what would start Ansible) was handed, and, with the
// real Ansible of whichever supported series is on PATH, what ran.
//
// The probes use only harmless commands: an arithmetic expression, whose result
// shows as 42 when the deploy node evaluated it, and echo.

func literalArgOf(t *testing.T, command string) string {
	t.Helper()
	args, err := diagnose.LiteralCommandArgs(command)
	if err != nil {
		t.Fatalf("LiteralCommandArgs(%q): %v", command, err)
	}
	return args
}

// countingRunner counts the calls that reach an ad-hoc runner, and keeps the
// arguments it was handed.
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

// lastArg is the value Ansible was given for -a on the call'th run.
func (c *countingRunner) lastArg(call int) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.args[call]
	return a[len(a)-1]
}

// requireRawRefusal checks everything a refused command must leave: the
// controlled tool's error, no runner call, and the trail's call_denied with no
// call_start after the refusal.
func requireRawRefusal(t *testing.T, r *rawCmdRig, got rawCall, runnerCalls int, command string) {
	t.Helper()
	if !got.result.IsError || got.err.Code != mcpErrRawNotAuthorized || !strings.HasPrefix(got.err.Message, rawgrant.ReasonCommandRefused+": ") {
		t.Fatalf("%.40q: result = %+v / %+v, want %s: %s", command, got.result, got.err, mcpErrRawNotAuthorized, rawgrant.ReasonCommandRefused)
	}
	if !strings.Contains(got.err.Message, "not run") {
		t.Errorf("the refusal does not say the command was not run: %q", got.err.Message)
	}
	if runnerCalls != 0 {
		t.Fatalf("%.40q reached the runner %d times", command, runnerCalls)
	}
	denied := r.lastEvent(rawgrant.EventCallDenied)
	if denied == nil || denied.Reason != rawgrant.ReasonCommandRefused || denied.Command == nil || denied.Command.Bytes != len(command) {
		t.Fatalf("%.40q: call_denied = %+v, want one for %s", command, denied, rawgrant.ReasonCommandRefused)
	}
	if r.lastEvent(rawgrant.EventCallStart) != nil {
		t.Fatalf("%.40q: the trail holds a call_start: %v", command, r.eventNames())
	}
	if strings.Contains(got.err.Message, command) && len(command) > 8 {
		t.Fatalf("the refusal repeats the command: %q", got.err.Message)
	}
}

// What the runner is handed for a command is the literal argument, whatever
// the command holds, including everything the earlier text check refused and
// every form Ansible's own grammars would read; the answer to the client still
// shows the command it sent.
func TestRawRunPassesTheLiteralArgumentToTheRunner(t *testing.T) {
	commands := []string{
		"systemctl status nginx",
		"echo {{ 6 * 7 }}",
		"echo {% if 6 * 7 == 42 %}yes{% endif %}",
		"echo a{# c #}b",
		"docker ps --format '{{.Names}}'",
		"#jinja2: variable_start_string:\"[[\", variable_end_string:\"]]\"\necho [[ 6 * 7 ]]",
		`echo \x7b\x7b6*7\x7d\x7d`,
		"chdir=/tmp pwd",
		"stdin=hello cat",
		"{ echo hi; }",
		`{"_raw_params":"echo {{ 6 * 7 }}"}`,
		`{"_raw_params":"echo a | tr a b","_uses_shell":true}`,
		"echo $(id) ${HOME} ~",
		"echo \u200b ｛｛ 6 * 7 ｝｝",
	}
	for _, command := range commands {
		t.Run(command, func(t *testing.T) {
			r := newRawCmdRig(t)
			runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "ran"))}
			got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", command)
			if got.result.IsError {
				t.Fatalf("%q was refused: %+v", command, got.err)
			}
			want := literalArgOf(t, command)
			if calls := runner.calls(); !slices.Equal(calls, []string{want}) {
				t.Fatalf("the runner was handed %q, want the literal argument %q", calls, want)
			}
			if want == command {
				t.Fatalf("the literal argument is the client's own text for %q", command)
			}
			if got.out.Command != command {
				t.Fatalf("the response shows the command %q, want the one the client sent", got.out.Command)
			}
			if want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventCallStart, rawgrant.EventCallEnd}; !slices.Equal(r.eventNames(), want) {
				t.Fatalf("trail = %v, want %v", r.eventNames(), want)
			}
			if start := r.lastEvent(rawgrant.EventCallStart); start.Command == nil || start.Command.Bytes != len(command) {
				t.Fatalf("call_start = %+v: its summary describes the client's command", start)
			}
		})
	}
}

// What cannot be carried as a literal argument is refused before the runner,
// with the closed reason and no start in the trail. (An empty command never
// reaches the gate: the tool answers invalid_param first, as it always did.
// Text that is not valid UTF-8 cannot be sent over MCP at all: JSON replaces
// it; the gate's own test covers it.)
func TestRawRunRefusesWhatCannotBeCarriedBeforeTheRunner(t *testing.T) {
	refused := map[string]string{
		"a NUL byte":              "echo a\x00b",
		"a NUL byte at the end":   "echo a\x00",
		"one byte over the limit": strings.Repeat("a", diagnose.MaxLiteralCommandBytes+1),
		"far over the limit":      "echo " + strings.Repeat("a ", 100000),
	}
	for name, command := range refused {
		t.Run(name, func(t *testing.T) {
			r := newRawCmdRig(t)
			runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "ran"))}
			got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", command)
			requireRawRefusal(t, r, got, len(runner.calls()), command)
			if want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventCallDenied}; !slices.Equal(r.eventNames(), want) {
				t.Fatalf("trail = %v, want %v", r.eventNames(), want)
			}
		})
	}

	t.Run("the limit itself is carried", func(t *testing.T) {
		r := newRawCmdRig(t)
		command := strings.Repeat("a", diagnose.MaxLiteralCommandBytes)
		runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "ran"))}
		got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", command)
		if got.result.IsError || len(runner.calls()) != 1 {
			t.Fatalf("a command of exactly %d bytes was refused: %+v", diagnose.MaxLiteralCommandBytes, got.err)
		}
	})

	t.Run("an empty command is invalid_param, before the gate", func(t *testing.T) {
		r := newRawCmdRig(t)
		runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "ran"))}
		got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", "  \t")
		if !got.result.IsError || got.err.Code != mcpErrInvalidParam || len(runner.calls()) != 0 {
			t.Fatalf("result = %+v / %+v", got.result, got.err)
		}
		if want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed}; !slices.Equal(r.eventNames(), want) {
			t.Fatalf("trail = %v, want only the session's start", r.eventNames())
		}
	})
}

// A call the grant does not allow is refused for the grant, whatever its
// command holds.
func TestRawRunCommandRefusalComesAfterTheGrantAndHostChecks(t *testing.T) {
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
			got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), tc.host, "echo a\x00b")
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

// The agent reads what the tool does where it reads the tool: the description
// and the command parameter say that the command is passed as data, how the
// host splits it, what is still expanded there, what is refused and why, and
// neither keeps the claims of the earlier text check or of the local tool.
func TestRawToolStatesWhatItDoes(t *testing.T) {
	description, param := rawToolTexts(t)
	limit := fmt.Sprint(diagnose.MaxLiteralCommandBytes)
	for what, text := range map[string]string{"the tool description": description, "the command parameter": param} {
		for _, want := range []string{"shlex.split", "no shell", limit, "NUL", "UTF-8", "$NAME", "${NAME}", "~", "~user", "chdir=", "deploy node", "as written"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s does not say %q:\n%s", what, want, text)
			}
		}
		// What the earlier text check refused is not refused any more, and the
		// tool must not still say so.
		for _, stale := range []string{"REFUSES", "cannot be used here", "evaluates Jinja in it", "a #jinja2: line", `\\x, \\u`} {
			if strings.Contains(text, stale) {
				t.Errorf("%s still carries the earlier claim %q:\n%s", what, stale, text)
			}
		}
		// The local tool's text said that expansion is not interpreted: it is, on
		// the host, for the variables and the leading ~ the command module expands.
		for _, stale := range []string{"argv is exec'd directly", "no shell interpretation", "expansion are not supported", "variable expansion are not interpreted"} {
			if strings.Contains(text, stale) {
				t.Errorf("%s still carries the claim %q:\n%s", what, stale, text)
			}
		}
	}
	if !strings.Contains(description, rawgrant.ReasonCommandRefused) {
		t.Errorf("the tool description does not say what a refusal looks like (%s)", rawgrant.ReasonCommandRefused)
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

// runVerbatim runs one ad-hoc call with argument as the value of -a, exactly,
// through run, and decodes the answer as RunSteps would. It is the control of
// the tests that show what Ansible does with a text it was not given encoded.
func runVerbatim(t *testing.T, ctx context.Context, run diagnose.AdHocRunner, inventory, host, argument string) diagnose.AdHocResult {
	t.Helper()
	args := []string{host, "-i", inventory, "-T", "20", "-m", "command", "-a", argument}
	raw, _, err := run(ctx, args, 20)
	result, decodeErr := diagnose.DecodeAdHocResult(raw, host)
	if err != nil {
		result.RunErr = err
	} else if decodeErr != nil {
		result.RunErr = decodeErr
	}
	return result
}

// literalProbe is one command, with what the deploy node's Ansible does with it
// when the client's own text is the -a argument (the control: what the
// controlled tool no longer does) and what must happen when it goes through the
// controlled tool (the experiment).
type literalProbe struct {
	name    string
	command string
	// The control: the output of the evaluating Ansible, or how the run fails.
	controlStdout string
	controlNoRC   bool // the run ends with a failure and no command result
	controlRunErr bool // Ansible's own command line fails before it produces a result
	// The experiment: what the command printed, or that it did not run.
	stdout string
	notRun bool
}

var literalProbes = []literalProbe{
	{name: "an expression", command: "echo {{ 6 * 7 }}", controlStdout: "42", stdout: "{{ 6 * 7 }}"},
	{name: "a statement", command: "echo {% if 6 * 7 == 42 %}yes{% endif %}", controlStdout: "yes", stdout: "{% if 6 * 7 == 42 %}yes{% endif %}"},
	{name: "a comment", command: "echo a{# c #}b", controlStdout: "ab", stdout: "a{# c #}b"},
	{name: "an override line that swaps the delimiters", command: "#jinja2: variable_start_string:\"[[\", variable_end_string:\"]]\"\necho [[ 6 * 7 ]]", controlStdout: "42", notRun: true},
	{name: "escapes that spell the delimiters", command: `echo \x7b\x7b6*7\x7d\x7d\=x`, controlStdout: "42=x", stdout: "x7bx7b6*7x7dx7d=x"},
	{name: "a key=value option that changes the directory", command: "chdir=/tmp pwd", controlStdout: "/tmp", notRun: true},
	{name: "a key=value option that feeds the standard input", command: "stdin=hello cat", controlStdout: "hello", notRun: true},
	{name: "a JSON object of module arguments", command: `{"_raw_params":"echo {{ 6 * 7 }}"}`, controlStdout: "42", notRun: true},
	{name: "a JSON object that asks for a shell", command: `{"_raw_params":"echo a | tr a b","_uses_shell":true}`, controlStdout: "b", notRun: true},
	{name: "a pair of braces", command: "{ echo hi; }", controlRunErr: true, notRun: true},
	{name: "a go-template argument", command: "echo --format '{{.Names}}'", controlNoRC: true, stdout: "--format {{.Names}}"},
}

// The isolated regression, with the real Ansible of the series on PATH, on a
// synthetic local inventory under temporary directories (no managed host is
// touched; run it with each supported series first on PATH).
//
// The control sends each probe straight through the same runner raw uses, with
// the client's text as the -a argument, and shows that the deploy node's
// Ansible reads it (evaluates it, decodes it as options or as JSON, or fails on
// it): that is the premise of the whole design, and a test that only showed the
// tool's behavior would pass against an Ansible that never read anything. The
// experiment sends the same command through the controlled tool and shows that
// the runner was handed the literal argument, once, and that the command ran
// as the managed host's command module reads it: split like shlex.split, no
// option, no evaluation. The rest pin what the documents say about what
// still happens on the host and what an operator's setting does.
func TestRawRunCommandTextIsNeverReadByTheDeployNode(t *testing.T) {
	useRawTestDataDir(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	series := requireSupportedAnsible(t)
	t.Logf("ansible: %s", series)
	inventory := writeDiagnoseFixtureInventory(t)

	control := baseDiagnoseOpts(t, inventory, nil)
	// runWith is the control: it gives the deploy node's Ansible the text as the
	// -a argument, verbatim, which is what no step does any more (RunSteps
	// encodes every step), by calling the unchecked runner directly. The
	// production runner refuses such an argument (the first assertion below), so
	// only this control can show what the deploy node's Ansible would do.
	runWith := func(argument string) diagnose.AdHocResult {
		ctx := withDeployAnsibleRuntime(context.Background(), scopedDiagnoseAnsibleRuntime(control.AnsibleRuntime))
		return runVerbatim(t, ctx, execDiagnoseAdHoc(), inventory, "web1", argument)
	}
	if refused := runVerbatim(t, withDeployAnsibleRuntime(context.Background(), scopedDiagnoseAnsibleRuntime(control.AnsibleRuntime)), realDiagnoseAdHocRunner(), inventory, "web1", "echo {{ 6 * 7 }}"); refused.RunErr == nil || refused.Stdout != "" {
		t.Fatalf("the production runner ran a verbatim -a argument: %+v", refused)
	}

	for _, probe := range literalProbes {
		t.Run(probe.name, func(t *testing.T) {
			// The control: Ansible reads the client's text.
			res := runWith(probe.command)
			switch {
			case probe.controlRunErr:
				if res.RunErr == nil {
					t.Fatalf("the control produced a result (%+v): this Ansible no longer chokes on the form, and the tool is not what is tested", res)
				}
			case probe.controlNoRC:
				if res.RunErr != nil || res.RCKnown || !res.Failed {
					t.Fatalf("the control = %+v, want a failure with no command result", res)
				}
			default:
				if res.RunErr != nil || !res.RCKnown || res.RC != 0 || strings.TrimSpace(res.Stdout) != probe.controlStdout {
					t.Fatalf("the control printed %q (rc %d, %v), want %q: this Ansible no longer reads the form, and the tool is not what is tested", res.Stdout, res.RC, res.RunErr, probe.controlStdout)
				}
			}

			// The experiment: the same command through the controlled tool.
			r := newRawCmdRig(t)
			counting := &countingRunner{inner: realDiagnoseAdHocRunner()}
			got := callRaw(t, r.serve(t, baseDiagnoseOpts(t, inventory, counting.run)), "web1", probe.command)
			if got.result.IsError || counting.calls() != 1 {
				t.Fatalf("the call failed or ran %d times: %+v", counting.calls(), got.err)
			}
			if arg := counting.lastArg(0); arg != literalArgOf(t, probe.command) {
				t.Fatalf("Ansible was handed %q, want the literal argument", arg)
			}
			if got.out.Command != probe.command {
				t.Fatalf("the response shows the command %q, want the one the client sent", got.out.Command)
			}
			if probe.notRun {
				if got.out.Outcome == "completed" || got.out.Stdout != "" {
					t.Fatalf("the text ran as a command (outcome %s, stdout %q)", got.out.Outcome, got.out.Stdout)
				}
			} else if got.out.Outcome != "completed" || got.out.RC != 0 || got.out.Error != "" || strings.TrimSpace(got.out.Stdout) != probe.stdout {
				t.Fatalf("outcome %s, rc %d, stdout %q; want the command's own words %q", got.out.Outcome, got.out.RC, got.out.Stdout, probe.stdout)
			}
			if want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventCallStart, rawgrant.EventCallEnd}; !slices.Equal(r.eventNames(), want) {
				t.Fatalf("trail = %v, want %v", r.eventNames(), want)
			}
		})
	}

	// The marker is what keeps Jinja away: the same JSON object without it is
	// evaluated, with it the text is data.
	t.Run("the unsafe marker is what keeps the text from being evaluated", func(t *testing.T) {
		const command = "echo {{ 6 * 7 }}"
		unmarked, err := json.Marshal(map[string]string{"_raw_params": command})
		if err != nil {
			t.Fatal(err)
		}
		if res := runWith(string(unmarked)); res.RunErr != nil || strings.TrimSpace(res.Stdout) != "42" {
			t.Fatalf("the unmarked object printed %q (%v): this Ansible no longer evaluates it", res.Stdout, res.RunErr)
		}
		if res := runWith(literalArgOf(t, command)); res.RunErr != nil || strings.TrimSpace(res.Stdout) != "{{ 6 * 7 }}" {
			t.Fatalf("the marked argument printed %q (%v)", res.Stdout, res.RunErr)
		}
	})

	// What the documents say still happens, on the host: the command module
	// expands $NAME, ${NAME} and a leading ~ in an argument from the remote
	// account's environment, and nothing else of a shell. (The local connection
	// makes the "host" this process's own environment.)
	t.Run("the host still expands variables and a leading tilde, and nothing else", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		var b [6]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		value := "v" + hex.EncodeToString(b[:])
		t.Setenv("PILOT_LITERAL_PROBE", value)
		r := newRawCmdRig(t)
		counting := &countingRunner{inner: realDiagnoseAdHocRunner()}
		session := r.serve(t, baseDiagnoseOpts(t, inventory, counting.run))
		got := callRaw(t, session, "web1", "echo $PILOT_LITERAL_PROBE ${PILOT_LITERAL_PROBE}x ~ ~/y")
		if want := value + " " + value + "x " + home + " " + home + "/y"; strings.TrimSpace(got.out.Stdout) != want {
			t.Fatalf("stdout = %q, want %q", got.out.Stdout, want)
		}
		got = callRaw(t, session, "web1", "echo $(echo 6) a;b >c | d")
		if want := "$(echo 6) a;b >c | d"; strings.TrimSpace(got.out.Stdout) != want {
			t.Fatalf("stdout = %q, want the words as they are (there is no shell): %q", got.out.Stdout, want)
		}
	})

	// The same module expands a leading ~user to that account's home (the user
	// database of the host, not its environment), and only there: ~+, an account
	// that does not exist, a ~ inside a word and $$ are left as they are.
	t.Run("the host also expands a leading ~user, and still nothing else of a shell", func(t *testing.T) {
		root, err := user.Lookup("root")
		if err != nil || root.HomeDir == "" {
			t.Skipf("this machine has no root account to look up: %v", err)
		}
		r := newRawCmdRig(t)
		counting := &countingRunner{inner: realDiagnoseAdHocRunner()}
		session := r.serve(t, baseDiagnoseOpts(t, inventory, counting.run))
		got := callRaw(t, session, "web1", "echo ~root ~root/y ~+ ~no-such-account-pilot x~root $$")
		if want := root.HomeDir + " " + root.HomeDir + "/y ~+ ~no-such-account-pilot x~root $$"; strings.TrimSpace(got.out.Stdout) != want {
			t.Fatalf("stdout = %q, want %q", got.out.Stdout, want)
		}
	})

	// The largest command with the encoding's worst case reaches Ansible: a
	// process argument that is too long would be an E2BIG failure here.
	t.Run("the longest command with the worst encoding runs", func(t *testing.T) {
		command := "echo " + strings.Repeat("\x01", diagnose.MaxLiteralCommandBytes-len("echo "))
		if len(command) != diagnose.MaxLiteralCommandBytes {
			t.Fatalf("the probe is %d bytes", len(command))
		}
		r := newRawCmdRig(t)
		counting := &countingRunner{inner: realDiagnoseAdHocRunner()}
		got := callRaw(t, r.serve(t, baseDiagnoseOpts(t, inventory, counting.run)), "web1", command)
		if got.result.IsError || got.out.Outcome != "completed" || got.out.Error != "" || len(got.out.Stdout) != len(command)-len("echo ") {
			t.Fatalf("outcome %s, error %q, %d bytes of stdout: %+v", got.out.Outcome, got.out.Error, len(got.out.Stdout), got.err)
		}
		if n := len(counting.lastArg(0)); n < 6*(diagnose.MaxLiteralCommandBytes-len("echo ")) || n >= 128*1024 {
			t.Fatalf("the argument is %d bytes: this probe does not exercise the worst case", n)
		}
	})

	// An operator can make Ansible refuse any text that is not trusted as a
	// template and holds a Jinja delimiter (an untrusted-template setting of
	// ansible-core). The marker makes the client's text untrusted, so a command
	// that holds {{ then fails closed: nothing runs. A command without it is not
	// affected.
	t.Run("an operator's strict template setting makes a command with a delimiter fail closed", func(t *testing.T) {
		t.Setenv("_ANSIBLE_TEMPLAR_UNTRUSTED_TEMPLATE_BEHAVIOR", "error")
		r := newRawCmdRig(t)
		session := r.serve(t, baseDiagnoseOpts(t, inventory, (&countingRunner{inner: realDiagnoseAdHocRunner()}).run))
		got := callRaw(t, session, "web1", "echo {{ 6 * 7 }}")
		if got.result.IsError || got.out.Outcome == "completed" || got.out.Stdout != "" || got.out.RCKnown {
			t.Fatalf("the setting did not stop the command: %+v", got.out)
		}
		got = callRaw(t, session, "web1", "echo ok")
		if got.result.IsError || got.out.Outcome != "completed" || strings.TrimSpace(got.out.Stdout) != "ok" {
			t.Fatalf("a command with no delimiter was affected: %+v", got.out)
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
