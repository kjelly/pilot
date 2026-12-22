package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/kjelly/pilot/internal/mcpremote"
	"github.com/kjelly/pilot/internal/mcpwire"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The deploy node's Ansible reads the value it is given for -a before a managed
// host does (issue #633): Jinja in it is evaluated on the deploy node, a JSON
// object is read as module arguments, key=value words are options. A tool of
// any mode that sends a client's text on must therefore never give Ansible that
// text as the -a argument. diagnose.StepModuleArgs is the one encoder, RunSteps
// applies it to every step, and the production runner refuses anything else.
//
// This test is the behavior counterpart of the syntax-tree lint
// (internal/diagnose, TestRegression_EveryAnsibleAdHocArgumentIsBuiltByStepModuleArgs):
// it builds the real MCP server with every flag on, lists its tools, puts a
// hostile string into every string field of every tool's input schema (and into
// every element of the string-array fields), and checks every -a the runner is
// given. A tool added later is covered without anyone listing it.

// hostilePayload holds what Ansible reads on the controller: a Jinja
// expression that would create the marker file, a statement, a key=value option
// that changes the directory, and a JSON object of module arguments.
func hostilePayload(marker string) string {
	return `{{ lookup("pipe","touch ` + marker + `") }}{% if 1 %}x{% endif %} chdir=/ {"_raw_params":"id","_uses_shell":true}`
}

// adHocLog records every ad-hoc call the server's tools make, with the tool
// call that made it.
type adHocLog struct {
	mu      sync.Mutex
	current string
	calls   []adHocCallRecord
}

type adHocCallRecord struct {
	tool string
	args []string
}

func (l *adHocLog) setTool(name string) {
	l.mu.Lock()
	l.current = name
	l.mu.Unlock()
}

func (l *adHocLog) run(t *testing.T) diagnose.AdHocRunner {
	return func(_ context.Context, args []string, _ int) (string, int, error) {
		l.mu.Lock()
		l.calls = append(l.calls, adHocCallRecord{tool: l.current, args: slices.Clone(args)})
		l.mu.Unlock()
		return diagnoseOKDoc(t, args[0], 0, "ok"), 0, nil
	}
}

// literalCallsOnly fails the test for every recorded call whose -a is not a
// literal module argument, and returns the decoded words of each call (empty for
// the ones that failed), index for index.
func literalCallsOnly(t *testing.T, calls []adHocCallRecord) []string {
	t.Helper()
	var words []string
	for _, c := range calls {
		if err := checkLiteralModuleArgs(c.args); err != nil {
			t.Errorf("%s: the runner was handed an argument that is not literal: %v (args %q)", c.tool, err, c.args)
			words = append(words, "")
			continue
		}
		words = append(words, adHocWords(c.args))
	}
	return words
}

// schemaFields reads the string and string-array properties of a tool's input
// schema, and which are required.
func schemaFields(t *testing.T, tool *mcp.Tool) (strs, arrays, required []string) {
	t.Helper()
	data, err := json.Marshal(tool.InputSchema)
	if err != nil {
		t.Fatalf("%s: input schema: %v", tool.Name, err)
	}
	var schema struct {
		Required   []string `json:"required"`
		Properties map[string]struct {
			Type  any `json:"type"`
			Items *struct {
				Type any `json:"type"`
			} `json:"items"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("%s: input schema %s: %v", tool.Name, data, err)
	}
	isType := func(v any, want string) bool {
		switch x := v.(type) {
		case string:
			return x == want
		case []any:
			for _, e := range x {
				if e == want {
					return true
				}
			}
		}
		return false
	}
	for name, p := range schema.Properties {
		switch {
		case isType(p.Type, "string"):
			strs = append(strs, name)
		case isType(p.Type, "array") && p.Items != nil && isType(p.Items.Type, "string"):
			arrays = append(arrays, name)
		}
	}
	sort.Strings(strs)
	sort.Strings(arrays)
	return strs, arrays, schema.Required
}

// benignValue is a value for a field of a tool the test is not attacking, so
// that the tool gets as far as the runner when it can.
func benignValue(name string) string {
	switch name {
	case "host", "source_host", "client_host", "pilot_host":
		return "web1"
	case "user", "users":
		return "alice"
	case "name", "internal_name", "external_name":
		return "web1.example.test"
	case "component":
		return "dcgm-exporter"
	case "lookback", "window":
		return "1h"
	case "signal_id":
		return "sig-1"
	case "target":
		return "node-1"
	case "command":
		return "true"
	case "scope":
		return "monitoring"
	case "group":
		return "dashboard"
	}
	return "x"
}

func literalArgsServer(t *testing.T, log *adHocLog) *mcp.ClientSession {
	t.Helper()
	useRawTestDataDir(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	t.Chdir(repoRootForTest(t))
	dir := t.TempDir()
	inventory := filepath.Join(dir, "inventory.yml")
	body := `all:
  hosts:
    web1: {ansible_connection: local, ansible_host: 127.0.0.1}
  children:
    dashboard: {hosts: {web1: {}}}
    thanos-query: {hosts: {web1: {}}}
`
	if err := os.WriteFile(inventory, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := newMCPServer(mcpServeOptions{
		Dir: dir, AuditDir: t.TempDir(), DiagnoseInventory: inventory,
		AllowWrite: true, EnableDiagnose: true, EnableDiagnoseActive: true, EnableDiagnoseRaw: true, EnableRepair: true,
		DiagnoseStepTimeout: 5e9,
		AdHocRunner:         log.run(t),
		RawAnsibleVersion:   func(context.Context) (string, error) { return "ansible [core 2.19.2]", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return connectDiagnoseTestServer(t, server)
}

// Every ad-hoc argument any tool of the server with every flag on gives the
// runner is a literal module argument, whatever hostile text its input holds.
func TestRegression_EveryToolGivesAnsibleOnlyLiteralModuleArguments(t *testing.T) {
	log := &adHocLog{}
	session := literalArgsServer(t, log)
	ctx := context.Background()
	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "evaluated-on-the-controller")
	payload := hostilePayload(marker)

	type attack struct {
		tool, field string
	}
	var attacks []attack
	fieldsSeen := 0
	for _, tool := range listed.Tools {
		strs, arrays, required := schemaFields(t, tool)
		base := map[string]any{}
		for _, r := range required {
			base[r] = benignValue(r)
		}
		for _, name := range append(slices.Clone(strs), arrays...) {
			if _, isRequired := base[name]; !isRequired && slices.Contains(arrays, name) {
				base[name] = []string{benignValue(name)}
			}
		}
		set := func(args map[string]any, name string) {
			if slices.Contains(arrays, name) {
				args[name] = []string{payload}
			} else {
				args[name] = payload
			}
		}
		call := func(args map[string]any, field string) {
			log.setTool(tool.Name)
			// A tool may refuse the call; what is checked is what reaches the runner.
			// A tool may refuse the call (most refuse a hostile value in a field
			// they validate, which is the other way a client's text can be kept from
			// Ansible); what is checked is what reaches the runner.
			if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool.Name, Arguments: args}); err != nil {
				t.Logf("%s(%s): %v", tool.Name, field, err)
			}
			attacks = append(attacks, attack{tool.Name, field})
		}
		// The baseline: the tool as a client uses it, with nothing hostile in it.
		// What reaches the runner here is the normal function of the tool, and it
		// must be literal too.
		baseline := map[string]any{}
		for k, v := range base {
			baseline[k] = v
		}
		call(baseline, "(baseline)")
		for _, name := range append(slices.Clone(strs), arrays...) {
			fieldsSeen++
			args := map[string]any{}
			for k, v := range base {
				if slices.Contains(arrays, k) && k != name {
					args[k] = []string{benignValue(k)}
				} else if k != name {
					args[k] = v
				}
			}
			set(args, name)
			call(args, name)
		}
		all := map[string]any{}
		for _, name := range append(slices.Clone(strs), arrays...) {
			set(all, name)
		}
		for k, v := range base {
			if _, ok := all[k]; !ok {
				all[k] = v
			}
		}
		call(all, "(all fields)")
	}

	// The marker is what the deploy node would have created had it evaluated a
	// payload; the runner is a fake, so this also shows no handler evaluates
	// client text itself.
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("something on the deploy node evaluated the payload (created %s)", marker)
	}

	log.mu.Lock()
	calls := slices.Clone(log.calls)
	log.mu.Unlock()
	words := literalCallsOnly(t, calls)

	// Coverage: the test must not pass because nothing reached the runner.
	if len(listed.Tools) < 25 || fieldsSeen < 30 {
		t.Fatalf("the sweep saw %d tools and %d string fields: the server is not being read", len(listed.Tools), fieldsSeen)
	}
	if len(calls) < 30 {
		t.Fatalf("only %d ad-hoc calls reached the runner for %d attacks: the sweep covers too little", len(calls), len(attacks))
	}
	reached := map[string]bool{}
	for _, c := range calls {
		reached[c.tool] = true
	}
	// These reach the runner with this inventory and the benign values above
	// (the others refuse a baseline call for want of a deployed role or a
	// contract the fixture does not have, and are covered by their refusals and
	// by the syntax-tree lint). A tool dropping out of this list means the sweep
	// lost coverage.
	for _, tool := range []string{"pilot_diagnose_sudo", "pilot_diagnose_dns", "pilot_diagnose_host_health"} {
		if !reached[tool] {
			t.Errorf("%s did not reach the runner with benign input: the sweep lost coverage", tool)
		}
	}
	// The tools that send a client's free text on to a host (a query, a raw
	// command) must have the hostile text arrive as data, byte for byte.
	for _, tool := range []string{"pilot_diagnose_logs", "pilot_diagnose_metrics", "pilot_diagnose_security_logs", "pilot_diagnose_run"} {
		if !reached[tool] {
			t.Errorf("%s never reached the runner: the sweep does not cover it", tool)
			continue
		}
		carried := false
		for i, c := range calls {
			if c.tool == tool && strings.Contains(words[i], payload) {
				carried = true
			}
		}
		if !carried {
			// security_logs escapes what it puts in its LogQL: its payload is
			// carried inside a quoted string, not verbatim.
			if tool != "pilot_diagnose_security_logs" {
				t.Errorf("%s: no runner call carried the hostile text byte for byte", tool)
			}
		}
	}
	var reachedNames []string
	for name := range reached {
		reachedNames = append(reachedNames, name)
	}
	sort.Strings(reachedNames)
	t.Logf("%d tools, %d string fields, %d attacks, %d ad-hoc calls reaching %d tools: %s", len(listed.Tools), fieldsSeen, len(attacks), len(calls), len(reached), strings.Join(reachedNames, " "))
}

// observe and edit sessions list exactly what they listed before raw mode was
// added; raw lists the same plus pilot_diagnose_run. Adding or removing a tool
// of any of the three fails here, which is the point: the sweeps above and the
// environment matrix say what a tool of a mode is allowed to do.
var (
	remoteObserveTools = []string{
		"pilot_delivery_provenance", "pilot_delivery_run_get", "pilot_diagnose_component", "pilot_diagnose_delivery",
		"pilot_diagnose_detection", "pilot_diagnose_dns", "pilot_diagnose_dns_architecture", "pilot_diagnose_drift",
		"pilot_diagnose_evidence_get", "pilot_diagnose_fleet_health", "pilot_diagnose_host_health", "pilot_diagnose_login",
		"pilot_diagnose_logs", "pilot_diagnose_metrics", "pilot_diagnose_monitoring_pipeline", "pilot_diagnose_monitoring_target",
		"pilot_diagnose_network_path", "pilot_diagnose_recent_changes", "pilot_diagnose_security_logs", "pilot_diagnose_session_get",
		"pilot_diagnose_session_start", "pilot_diagnose_sudo", "pilot_edit_capabilities", "pilot_edit_inspect", "pilot_edit_plan",
		"pilot_environment_overview", "pilot_workspace_integrity",
	}
	remoteEditTools = append(slices.Clone(remoteObserveTools), "pilot_edit_apply")
	remoteRawTools  = append(slices.Clone(remoteObserveTools), "pilot_diagnose_run")
)

func TestRemoteSessionToolListsAreExact(t *testing.T) {
	useRawTestDataDir(t)
	want := map[string][]string{mcpwire.ModeObserve: remoteObserveTools, mcpwire.ModeEdit: remoteEditTools, mcpwire.ModeRaw: remoteRawTools}
	for _, mode := range mcpwire.Modes {
		so := mcpremote.ServeOptions{Dir: t.TempDir(), AuditDir: t.TempDir(), DiagnoseInventory: "unused", Mode: mode, AllowWrite: mode == mcpwire.ModeEdit}
		if mode == mcpwire.ModeRaw {
			so.Raw = newRawCmdRig(t).gate
		}
		var got []string
		for name := range serveMCPToolNames(t, remoteServeOptions(so)) {
			got = append(got, name)
		}
		sort.Strings(got)
		expected := slices.Clone(want[mode])
		sort.Strings(expected)
		if !slices.Equal(got, expected) {
			t.Errorf("%s session lists\n  %q\nwant\n  %q", mode, got, expected)
		}
		if mode != mcpwire.ModeRaw && slices.Contains(got, "pilot_diagnose_run") {
			t.Errorf("a %s session lists pilot_diagnose_run", mode)
		}
	}
	// A tool added or removed is a difference the lists above show; prove they
	// would: one more name, one less name.
	if slices.Equal(append(slices.Clone(remoteObserveTools), "pilot_new_tool"), remoteObserveTools) || slices.Equal(remoteObserveTools[1:], remoteObserveTools) {
		t.Fatal("the golden list does not notice an added or removed tool")
	}
}

// Local raw is refused unless this node's ansible-core is a supported series;
// the observe tools have no such restriction.
func TestLocalRawIsRefusedOnAnUnsupportedOrUnreadableAnsibleCore(t *testing.T) {
	useRawTestDataDir(t)
	dir := t.TempDir()
	base := mcpServeOptions{Dir: dir, AuditDir: t.TempDir(), DiagnoseInventory: filepath.Join(dir, "inventory.yml")}
	version := func(line string, err error) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return line, err }
	}
	cases := []struct {
		name    string
		raw     bool
		version func(context.Context) (string, error)
		refused bool
		detail  string
	}{
		{"a supported series 2.19 enables it", true, version("ansible [core 2.19.15]", nil), false, ""},
		{"a supported series 2.22 enables it", true, version("ansible [core 2.22.1]", nil), false, ""},
		{"2.20 is not a supported series", true, version("ansible [core 2.20.1]", nil), true, "2.20"},
		{"an old version line is refused", true, version("ansible 2.9.27", nil), true, ""},
		{"a line without a version", true, version("something else", nil), true, "did not report"},
		{"a version that cannot be read", true, version("", fmt.Errorf("no ansible")), true, "could not be read"},
		{"the observe tools do not ask", false, version("ansible [core 2.20.1]", nil), false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := base
			opts.EnableDiagnose = true
			opts.EnableDiagnoseRaw = tc.raw
			opts.RawAnsibleVersion = tc.version
			server, err := newMCPServer(opts)
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "refusing to enable pilot_diagnose_run") || !strings.Contains(err.Error(), tc.detail) {
					t.Fatalf("newMCPServer error = %v, want a refusal that says %q", err, tc.detail)
				}
				return
			}
			if err != nil {
				t.Fatalf("newMCPServer error = %v", err)
			}
			if tc.raw {
				names := map[string]bool{}
				listed, lerr := connectDiagnoseTestServer(t, server).ListTools(context.Background(), nil)
				if lerr != nil {
					t.Fatal(lerr)
				}
				for _, tl := range listed.Tools {
					names[tl.Name] = true
				}
				if !names["pilot_diagnose_run"] {
					t.Fatal("local raw is enabled but pilot_diagnose_run is not listed")
				}
			}
		})
	}
}
