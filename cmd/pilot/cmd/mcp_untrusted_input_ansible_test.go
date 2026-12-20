package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A client's text is data to every MCP tool that sends it on to a host, and
// the controller (the deploy node) never evaluates it as a template
// (issue #633). These are the isolated regression tests for the observe
// tools that carry a free-text field (logs, security_logs, metrics) and for the
// local raw tool, with the real Ansible of whichever supported series is first
// on PATH, a local-connection inventory under temporary directories, and a fake
// curl: no managed host is touched.
//
// What a payload does when the controller evaluates it is to create a marker
// file (`lookup("pipe","touch <marker>")` runs on the controller). Every test
// that shows the marker is absent is paired with a control that gives the
// same payload to the same runner as the verbatim -a argument, which is what
// the tools did before, and shows the marker appears: without the control
// "no marker" would also be the result of an Ansible that evaluates nothing.

// fakeCurlRig is a PATH directory holding a curl that records its arguments (one
// file per call, NUL-separated) and answers like Loki or Thanos would.
type fakeCurlRig struct {
	logDir string
}

func newFakeCurlRig(t *testing.T) *fakeCurlRig {
	t.Helper()
	bin, logDir := t.TempDir(), t.TempDir()
	script := "#!/bin/sh\nf=\"" + logDir + "/call.$$\"\nfor a in \"$@\"; do printf '%s\\0' \"$a\" >> \"$f\"; done\nprintf '{\"status\":\"success\",\"data\":{\"result\":[]}}\\nHTTP_STATUS:200'\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return &fakeCurlRig{logDir: logDir}
}

// calls is the argument vector of every curl run so far.
func (r *fakeCurlRig) calls(t *testing.T) [][]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(r.logDir, "call.*"))
	if err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00"))
	}
	return out
}

// dataArgs is the values of the --data-urlencode words of one curl call.
func dataArgs(argv []string) []string {
	var values []string
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "--data-urlencode" {
			values = append(values, argv[i+1])
		}
	}
	return values
}

type untrustedRig struct {
	t       *testing.T
	curl    *fakeCurlRig
	session *mcp.ClientSession
	marker  string
	payload string
	// inventory is the local-connection inventory the tools run against.
	inventory string
}

func newUntrustedRig(t *testing.T, raw bool) *untrustedRig {
	t.Helper()
	useRawTestDataDir(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	series := requireSupportedAnsible(t)
	t.Logf("ansible: %s", series)
	r := &untrustedRig{t: t, curl: newFakeCurlRig(t)}
	dir := t.TempDir()
	r.inventory = filepath.Join(dir, "inventory.yml")
	body := `all:
  hosts:
    web1: {ansible_connection: local, ansible_host: 127.0.0.1}
  children:
    dashboard: {hosts: {web1: {}}}
    thanos-query: {hosts: {web1: {}}}
`
	if err := os.WriteFile(r.inventory, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := newMCPServer(mcpServeOptions{
		Dir: dir, AuditDir: t.TempDir(), DiagnoseInventory: r.inventory,
		EnableDiagnose: true, EnableDiagnoseRaw: raw, DiagnoseStepTimeout: 20 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.session = connectDiagnoseTestServer(t, server)
	r.marker = filepath.Join(t.TempDir(), "evaluated-on-the-controller")
	r.payload = `{{ lookup("pipe","touch ` + r.marker + `") }}`
	return r
}

func (r *untrustedRig) markerExists() bool {
	_, err := os.Stat(r.marker)
	return err == nil
}

// call runs one tool and returns its structured output (nil for a tool error,
// whose text is returned instead).
func (r *untrustedRig) call(name string, args map[string]any) (map[string]any, string) {
	r.t.Helper()
	res, err := r.session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		r.t.Fatalf("%s: %v", name, err)
	}
	if res.IsError {
		text := ""
		if len(res.Content) > 0 {
			text, _ = res.Content[0].(*mcp.TextContent).Text, true
		}
		return nil, text
	}
	data, err := json.Marshal(res.StructuredContent)
	if err != nil {
		r.t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		r.t.Fatal(err)
	}
	return out, ""
}

// control gives text to the real, unchecked runner as the verbatim -a argument
// for the command module: what the controller's Ansible did with a client's
// text before every step was encoded.
func (r *untrustedRig) control(text string) diagnose.AdHocResult {
	r.t.Helper()
	runtime, err := prepareDeployAnsibleRuntime(r.t.TempDir())
	if err != nil {
		r.t.Fatal(err)
	}
	ctx := withDeployAnsibleRuntime(context.Background(), scopedDiagnoseAnsibleRuntime(runtime))
	return runVerbatim(r.t, ctx, execDiagnoseAdHoc(), r.inventory, "web1", text)
}

// oldCurlCommand is the command the logs and metrics tools used to send:
// the query shell-quoted into one command string.
func oldCurlCommand(query string) string {
	return "curl -sS -G http://127.0.0.1:3100/loki/api/v1/query_range --data-urlencode " + shlexQuoteForTest(query) + ` -w '\nHTTP_STATUS:%{http_code}'`
}

func shlexQuoteForTest(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }

// The control of every test below: the evaluating Ansible does create the
// marker, so a marker that is absent after a tool call means something.
func TestUntrustedInputControlTheControllerEvaluatesAVerbatimArgument(t *testing.T) {
	r := newUntrustedRig(t, false)
	res := r.control(oldCurlCommand(r.payload))
	if res.RunErr != nil {
		t.Fatalf("the control run failed: %v", res.RunErr)
	}
	if !r.markerExists() {
		t.Fatalf("the deploy node's Ansible did not evaluate the verbatim argument (stdout %q): this Ansible no longer reads it, and the tests of the tools prove nothing", res.Stdout)
	}
}

func TestObserveQueryFieldsAreNeverEvaluatedOnTheController(t *testing.T) {
	r := newUntrustedRig(t, false)
	type tc struct {
		name string
		tool string
		args map[string]any
		// field is the one that carries r.payload; want is the data-urlencode
		// value curl must receive for it.
		want func(payload string) string
	}
	cases := []tc{
		{"logs query", "pilot_diagnose_logs", map[string]any{"query": "PAYLOAD", "include_ansible_noise": true}, func(p string) string { return "query=" + p }},
		{"logs direction", "pilot_diagnose_logs", map[string]any{"query": `{job="x"}`, "direction": "PAYLOAD", "include_ansible_noise": true}, func(p string) string { return "direction=" + p }},
		{"metrics query", "pilot_diagnose_metrics", map[string]any{"query": "PAYLOAD"}, func(p string) string { return "query=" + p }},
		{"metrics time", "pilot_diagnose_metrics", map[string]any{"query": "up", "time": "PAYLOAD"}, func(p string) string { return "time=" + p }},
		{"metrics step", "pilot_diagnose_metrics", map[string]any{"query": "up", "start": "2026-01-01T00:00:00Z", "end": "2026-01-01T01:00:00Z", "step": "PAYLOAD"}, func(p string) string { return "step=" + p }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := len(r.curl.calls(t))
			args := map[string]any{}
			for k, v := range c.args {
				if v == "PAYLOAD" {
					v = r.payload
				}
				args[k] = v
			}
			out, refusal := r.call(c.tool, args)
			if out == nil {
				t.Fatalf("%s was refused: %s", c.tool, refusal)
			}
			if r.markerExists() {
				t.Fatalf("the controller evaluated the client's text (the marker exists)")
			}
			calls := r.curl.calls(t)
			if len(calls) != before+1 {
				t.Fatalf("curl ran %d times, want one more than %d (the step did not run, or ran twice)", len(calls), before)
			}
			if got := dataArgs(calls[len(calls)-1]); !slices.Contains(got, c.want(r.payload)) {
				t.Fatalf("curl received %q, want a word %q byte for byte", got, c.want(r.payload))
			}
			if out["error"] != nil && out["error"] != "" {
				t.Fatalf("the tool reported an error: %v", out["error"])
			}
		})
	}

	// The security logs tool composes its LogQL from host and search (it
	// escapes them): the payload is carried inside a quoted string, and is never
	// evaluated.
	t.Run("security_logs host, search and direction", func(t *testing.T) {
		before := len(r.curl.calls(t))
		out, refusal := r.call("pilot_diagnose_security_logs", map[string]any{"host": r.payload, "search": r.payload, "direction": r.payload, "include_ansible_noise": true})
		if out == nil {
			t.Fatalf("pilot_diagnose_security_logs was refused: %s", refusal)
		}
		if r.markerExists() {
			t.Fatal("the controller evaluated the client's text (the marker exists)")
		}
		calls := r.curl.calls(t)
		if len(calls) != before+1 {
			t.Fatalf("curl ran %d times, want one more than %d", len(calls), before)
		}
		words := dataArgs(calls[len(calls)-1])
		if !slices.Contains(words, "direction="+r.payload) {
			t.Fatalf("curl received %q: direction is not carried byte for byte", words)
		}
		query := ""
		for _, w := range words {
			if strings.HasPrefix(w, "query=") {
				query = w
			}
		}
		if !strings.Contains(query, "lookup(") || !strings.Contains(query, "{{") {
			t.Fatalf("the composed query %q does not carry the host and search text", query)
		}
	})

	// A control per tool family: what the same text does when it is the verbatim
	// -a argument.
	t.Run("control: the same payload as a verbatim argument creates the marker", func(t *testing.T) {
		if r.markerExists() {
			t.Fatal("the marker exists before the control")
		}
		if res := r.control(oldCurlCommand(r.payload)); res.RunErr != nil || !r.markerExists() {
			t.Fatalf("the control did not evaluate the payload: %+v", res)
		}
	})
}

// A LogQL or PromQL query that uses braces, brackets, quotes and Go-template
// text reaches curl byte for byte, and so does a `$NAME` or a leading `~` (the
// managed host does not expand them in a query either).
func TestObserveQueriesReachCurlByteForByte(t *testing.T) {
	r := newUntrustedRig(t, false)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PILOT_QUERY_PROBE", "expanded")
	logQL := []string{
		`{job="pilot-siem"} | json | line_format "{{.msg}}"`,
		`{job="pilot-siem"} |= "error" != "debug" | label_format level="{{ .severity | upper }}"`,
		`sum by (host) (count_over_time({job="x"}[5m]))`,
		`{job=~"a|b"} | logfmt | duration > 10s and msg=~"it's $PILOT_QUERY_PROBE ~ ${PILOT_QUERY_PROBE} ~/x"`,
		"{job=\"x\"}\n|= \"multi\nline\"",
	}
	promQL := []string{
		`sum by (mode) (rate(node_cpu_seconds_total{mode!="idle"}[5m])) > 0.5`,
		`up{job=~"a|b"} offset 5m`,
		`label_replace(up, "dst", "$1", "src", "(.*)")`,
		`up{instance="~/x", note="$PILOT_QUERY_PROBE"}`,
	}
	run := func(tool string, field string, queries []string, extra map[string]any) {
		for _, q := range queries {
			before := len(r.curl.calls(t))
			args := map[string]any{field: q}
			for k, v := range extra {
				args[k] = v
			}
			out, refusal := r.call(tool, args)
			if out == nil {
				t.Fatalf("%s(%q) was refused: %s", tool, q, refusal)
			}
			calls := r.curl.calls(t)
			if len(calls) != before+1 {
				t.Fatalf("%s(%q): curl ran %d times, want one more than %d", tool, q, len(calls), before)
			}
			if got := dataArgs(calls[len(calls)-1]); !slices.Contains(got, "query="+q) {
				t.Fatalf("%s: curl received %q, want query=%q byte for byte", tool, got, q)
			}
		}
	}
	run("pilot_diagnose_logs", "query", logQL, map[string]any{"include_ansible_noise": true})
	run("pilot_diagnose_metrics", "query", promQL, nil)
	if r.markerExists() {
		t.Fatal("the marker exists")
	}
}

// A query that cannot be carried is refused with a fixed text before anything
// runs: more than 16 KiB (alone or with the other fields), a NUL byte, and an
// empty one. The refusal never repeats the query.
func TestObserveQueriesThatCannotBeCarriedAreRefusedBeforeAnythingRuns(t *testing.T) {
	r := newUntrustedRig(t, false)
	secret := "S3CRET-QUERY-TEXT"
	cases := []struct {
		name string
		tool string
		args map[string]any
		want string
	}{
		{"logs query over the limit", "pilot_diagnose_logs", map[string]any{"query": secret + strings.Repeat("a", diagnose.MaxLiteralCommandBytes)}, "query is not accepted: the value is longer than 16384 bytes"},
		{"logs query with a NUL", "pilot_diagnose_logs", map[string]any{"query": secret + "\x00"}, "query is not accepted: the value holds a NUL byte"},
		{"logs direction with a NUL", "pilot_diagnose_logs", map[string]any{"query": "{a=\"b\"}", "direction": secret + "\x00"}, "direction is not accepted: the value holds a NUL byte"},
		{"metrics query over the limit", "pilot_diagnose_metrics", map[string]any{"query": secret + strings.Repeat("a", diagnose.MaxLiteralCommandBytes)}, "query is not accepted: the value is longer than 16384 bytes"},
		{"metrics time with a NUL", "pilot_diagnose_metrics", map[string]any{"query": "up", "time": secret + "\x00"}, "time is not accepted: the value holds a NUL byte"},
		{"security_logs search over the limit", "pilot_diagnose_security_logs", map[string]any{"search": secret + strings.Repeat("a", diagnose.MaxLiteralCommandBytes)}, "search is not accepted: the value is longer than 16384 bytes"},
		{"metrics fields that fit alone but not together", "pilot_diagnose_metrics", map[string]any{"query": strings.Repeat("a", diagnose.MaxLiteralCommandBytes), "time": "now"}, "query is not accepted: the value is longer than 16384 bytes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := len(r.curl.calls(t))
			out, refusal := r.call(c.tool, c.args)
			if out != nil {
				t.Fatalf("the call was not refused: %+v", out)
			}
			var failure mcpToolError
			if err := json.Unmarshal([]byte(refusal), &failure); err != nil || failure.Code != mcpErrInvalidParam || failure.Message != c.want {
				t.Fatalf("refusal = %q (%v), want invalid_param %q", refusal, err, c.want)
			}
			if strings.Contains(refusal, secret) {
				t.Fatalf("the refusal repeats the query: %q", refusal)
			}
			if n := len(r.curl.calls(t)); n != before {
				t.Fatalf("a refused call ran curl")
			}
		})
	}
}

// Local raw (`pilot mcp serve --enable-diagnose-raw`) carries the command to
// Ansible as data as well: the same probes as the controlled tool, the marker.
func TestLocalRawCommandIsNeverEvaluatedOnTheController(t *testing.T) {
	r := newUntrustedRig(t, true)
	for _, probe := range literalProbes {
		t.Run(probe.name, func(t *testing.T) {
			out, refusal := r.call("pilot_diagnose_run", map[string]any{"host": "web1", "command": probe.command})
			if out == nil {
				t.Fatalf("pilot_diagnose_run was refused: %s", refusal)
			}
			if probe.notRun {
				if out["outcome"] == "completed" || out["stdout"] != nil && out["stdout"] != "" {
					t.Fatalf("the text ran as a command: %v", out)
				}
				return
			}
			stdout, _ := out["stdout"].(string)
			if out["outcome"] != "completed" || strings.TrimSpace(stdout) != probe.stdout {
				t.Fatalf("outcome %v, stdout %q; want the command's own words %q", out["outcome"], stdout, probe.stdout)
			}
		})
	}
	t.Run("the marker payload", func(t *testing.T) {
		out, refusal := r.call("pilot_diagnose_run", map[string]any{"host": "web1", "command": "echo " + r.payload})
		if out == nil {
			t.Fatalf("pilot_diagnose_run was refused: %s", refusal)
		}
		if r.markerExists() {
			t.Fatal("the controller evaluated the client's command (the marker exists)")
		}
		// The host's command module splits the command like shlex.split, which
		// takes the double quotes off: the words are otherwise the client's own.
		if stdout, _ := out["stdout"].(string); strings.TrimSpace(stdout) != strings.ReplaceAll(r.payload, `"`, "") {
			t.Fatalf("stdout = %q, want the command's own words, split like shlex.split", stdout)
		}
	})
	t.Run("control: the same command as a verbatim argument creates the marker", func(t *testing.T) {
		os.Remove(r.marker)
		if res := r.control("echo " + r.payload); res.RunErr != nil || !r.markerExists() {
			t.Fatalf("the control did not evaluate the command: %+v", res)
		}
	})
	t.Run("a command over the limit or with a NUL is refused as invalid_param before anything runs", func(t *testing.T) {
		for _, command := range []string{strings.Repeat("a", diagnose.MaxLiteralCommandBytes+1), "echo a\x00b"} {
			out, refusal := r.call("pilot_diagnose_run", map[string]any{"host": "web1", "command": command})
			var failure mcpToolError
			if out != nil || json.Unmarshal([]byte(refusal), &failure) != nil || failure.Code != mcpErrInvalidParam || !strings.HasPrefix(failure.Message, "command is not accepted: ") {
				t.Fatalf("refusal = %q (output %v)", refusal, out)
			}
			if bytes.Contains([]byte(refusal), []byte("echo a")) {
				t.Fatalf("the refusal repeats the command: %q", refusal)
			}
		}
	})
}

// The controlled (remote) raw tool, with a marker: the same payload through the
// gate, and the control with the verbatim argument.
func TestRemoteRawCommandNeverCreatesTheControllerMarker(t *testing.T) {
	useRawTestDataDir(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	series := requireSupportedAnsible(t)
	t.Logf("ansible: %s", series)
	inventory := writeDiagnoseFixtureInventory(t)
	marker := filepath.Join(t.TempDir(), "evaluated-on-the-controller")
	payload := `{{ lookup("pipe","touch ` + marker + `") }}`

	r := newRawCmdRig(t)
	counting := &countingRunner{inner: realDiagnoseAdHocRunner()}
	got := callRaw(t, r.serve(t, baseDiagnoseOpts(t, inventory, counting.run)), "web1", "echo "+payload)
	if got.result.IsError || counting.calls() != 1 {
		t.Fatalf("the call failed or ran %d times: %+v", counting.calls(), got.err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the controller evaluated the client's command (the marker exists)")
	}
	if want := literalArgOf(t, "echo "+payload); counting.lastArg(0) != want {
		t.Fatalf("Ansible was handed %q, want the gate's literal argument %q", counting.lastArg(0), want)
	}
	if strings.TrimSpace(got.out.Stdout) != strings.ReplaceAll(payload, `"`, "") {
		t.Fatalf("stdout = %q, want the command's own words, split like shlex.split", got.out.Stdout)
	}

	control := baseDiagnoseOpts(t, inventory, nil)
	ctx := withDeployAnsibleRuntime(context.Background(), scopedDiagnoseAnsibleRuntime(control.AnsibleRuntime))
	if res := runVerbatim(t, ctx, execDiagnoseAdHoc(), inventory, "web1", "echo "+payload); res.RunErr != nil {
		t.Fatalf("the control run failed: %v", res.RunErr)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the control did not evaluate the command: %v", err)
	}
}
