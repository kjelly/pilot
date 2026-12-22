package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The longest a single raw command may run is stated in the spec and in the
// runbook; remoteDiagnoseStepTimeout is what the controlled tool enforces
// (AGENTS.md section 5.7: the same fact in two places needs a test). The
// limits that live in internal/mcpremote/rawgrant are checked there, in
// docs_consistency_test.go, which this one mirrors for the one value that
// belongs to this package.
func TestRawCommandLimitInDocsMatchesTheControlledTool(t *testing.T) {
	root := repoRootForTest(t)
	re := regexp.MustCompile(`單次(?:指令)?最多 (\d+) 秒`)
	want := int(remoteDiagnoseStepTimeout.Seconds())
	for _, rel := range []string{
		"docs/superpowers/specs/2026-10-30-pilot-mcp-remote-access-spec.md",
		"docs/runbooks/mcp-remote-access.md",
	} {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("the document that states the raw command limit is missing: %v", err)
		}
		text := strings.Join(strings.Fields(string(data)), " ")
		matches := re.FindAllStringSubmatch(text, -1)
		if len(matches) == 0 {
			t.Errorf("%s no longer states how long one raw command may run", rel)
		}
		for _, m := range matches {
			got, err := strconv.Atoi(m[1])
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("%s says one raw command may run %d seconds, remoteDiagnoseStepTimeout is %d", rel, got, want)
			}
		}
	}
}

const (
	rawDocSpecRel    = "docs/superpowers/specs/2026-10-30-pilot-mcp-remote-access-spec.md"
	rawDocRunbookRel = "docs/runbooks/mcp-remote-access.md"
)

// rawDocLines reads a tracked document with its line structure.
func rawDocLines(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRootForTest(t), rel))
	if err != nil {
		t.Fatalf("the document that states the raw command contract is missing: %v", err)
	}
	return string(data)
}

// rawDocSection returns the lines after the first line of doc that starts with
// start, up to the first later line that starts with one of ends. A section that
// is not there fails the test: a lock that reads nothing proves nothing.
func rawDocSection(t *testing.T, doc, start string, ends ...string) string {
	t.Helper()
	lines := strings.Split(doc, "\n")
	from := -1
	for i, l := range lines {
		if strings.HasPrefix(l, start) {
			from = i + 1
			break
		}
	}
	if from < 0 {
		t.Fatalf("no section starts with %q", start)
	}
	to := len(lines)
	for i := from; i < len(lines) && to == len(lines); i++ {
		for _, e := range ends {
			if strings.HasPrefix(lines[i], e) {
				to = i
				break
			}
		}
	}
	return strings.Join(lines[from:to], "\n")
}

// rawDocLine returns the first line of doc that starts with prefix.
func rawDocLine(t *testing.T, doc, prefix string) string {
	t.Helper()
	for _, l := range strings.Split(doc, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	t.Fatalf("no line starts with %q", prefix)
	return ""
}

func rawFlat(s string) string { return strings.Join(strings.Fields(s), " ") }

// rawOutputTag is the JSON name of a field of the controlled tool's response, so
// that a document naming a field is held to the name the response really has.
func rawOutputTag(t *testing.T, field string) string {
	t.Helper()
	f, ok := reflect.TypeOf(diagnoseRawRunOutput{}).FieldByName(field)
	if !ok {
		t.Fatalf("diagnoseRawRunOutput has no field %s", field)
	}
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	if name == "" || name == "-" {
		t.Fatalf("diagnoseRawRunOutput.%s has no JSON name", field)
	}
	return name
}

// rawToolTexts is what an agent reads about pilot_diagnose_run: the tool's
// description and the description of its command parameter.
func rawToolTexts(t *testing.T) (description, param string) {
	t.Helper()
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
	param = parsed.Properties["command"].Description
	if param == "" {
		t.Fatalf("the command parameter has no description: %s", schema)
	}
	return tool.Description, param
}

// An empty command (nothing but white space, of any Unicode kind) is not a
// command_refused: the tool answers invalid_param before the gate, so the call
// is not in the trail at all. The gate's own "empty" detail is seen only by a
// caller that reaches BeginCall directly. The runbook, the spec, the tool's
// description and the help say that, and say it in the words of the code: this
// test drives the handler with the commands and reads what happened, and holds
// every place that states it to the error code it saw.
func TestRawDocsSayWhereAnEmptyCommandIsRefused(t *testing.T) {
	// What the handler does.
	r := newRawCmdRig(t)
	runner := &recordingRunner{reply: replyDoc(t, diagnoseOKDoc(t, "web1", 0, "ran"))}
	session := r.serve(t, rawToolOpts(t, runner.run))
	for _, command := range []string{"", " ", "  \t\n", "\u00a0", "\u2028", "\u0085", "\u3000 \u00a0"} {
		got := callRaw(t, session, "web1", command)
		if !got.result.IsError || got.err.Code != mcpErrInvalidParam {
			t.Fatalf("the command %q: result = %+v / %+v, want a tool error %s", command, got.result, got.err, mcpErrInvalidParam)
		}
	}
	if calls := runner.calls(); len(calls) != 0 {
		t.Fatalf("the runner was called for an empty command: %v", calls)
	}
	if want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed}; !slices.Equal(r.eventNames(), want) {
		t.Fatalf("trail = %v, want only the session's own events %v: an empty command is not a call", r.eventNames(), want)
	}
	// The gate itself, called directly, does refuse it as command_refused: that is
	// the only way its "empty" detail is seen.
	direct := newRawCmdRig(t)
	_, err := direct.gate.BeginCall(context.Background(), rawgrant.CallRequest{Host: "web1", Command: ""})
	var deny *rawgrant.DenyError
	if !errors.As(err, &deny) || deny.Reason != rawgrant.ReasonCommandRefused || !strings.HasPrefix(deny.Detail, string(diagnose.LiteralCommandEmpty)) {
		t.Fatalf("BeginCall(empty) = %v, want %s with the detail %s", err, rawgrant.ReasonCommandRefused, diagnose.LiteralCommandEmpty)
	}
	if direct.lastEvent(rawgrant.EventCallDenied) == nil {
		t.Fatalf("trail = %v: the direct refusal is recorded as call_denied, which the tool's refusal is not", direct.eventNames())
	}

	// What the documents say about it.
	runbook, spec := rawDocLines(t, rawDocRunbookRel), rawDocLines(t, rawDocSpecRel)
	places := map[string]string{
		"the runbook's section 5.1":          rawDocSection(t, runbook, "### 5.1 ", "### ", "## "),
		"the runbook's command_refused row":  rawDocLine(t, runbook, "| `"+rawgrant.ReasonCommandRefused+"` |"),
		"the runbook's troubleshooting rows": rawDocLine(t, runbook, "| 工具錯誤 `"+mcpErrInvalidParam+"`"),
		"the spec's decision D12":            rawDocLine(t, spec, "| D12 |"),
		"the spec's command_refused row":     rawDocLine(t, spec, "| `"+rawgrant.ReasonCommandRefused+"` |"),
		"the spec's section 8.4":             rawDocSection(t, spec, "### 8.4 ", "### ", "## "),
	}
	for name, text := range places {
		flat := rawFlat(text)
		for _, want := range []string{mcpErrInvalidParam, "稽核事件"} {
			if !strings.Contains(flat, want) {
				t.Errorf("%s does not say %q: an empty command is %s before the gate and leaves no audit event", name, want, mcpErrInvalidParam)
			}
		}
		if !strings.Contains(flat, "不進 gate") {
			t.Errorf("%s does not say an empty command does not reach the gate", name)
		}
	}
	for name, doc := range map[string]string{"the runbook": runbook, "the spec": spec} {
		if flat := rawFlat(doc); strings.Contains(flat, "<empty|") {
			t.Errorf("%s still lists empty among the kinds the tool refuses with command_refused", name)
		}
	}

	// What the tool, the help and the README say.
	description, param := rawToolTexts(t)
	readme, err := os.ReadFile(filepath.Join(repoRootForTest(t), "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"the tool description":         description,
		"the command parameter":        param,
		"the help of pilot mcp remote": mcpRemoteSessionCmd.Long,
		"the README":                   string(readme),
	} {
		flat := rawFlat(text)
		if !strings.Contains(flat, mcpErrInvalidParam) {
			t.Errorf("%s does not say an empty command is %s", name, mcpErrInvalidParam)
		}
		for _, stale := range []string{"only when it is empty", "Refused, and not run: an empty command", "(empty, over 16384", "command: empty, over 16384"} {
			if strings.Contains(flat, stale) {
				t.Errorf("%s still lists an empty command among the command_refused kinds (%q)", name, stale)
			}
		}
	}
}

// The command module on the managed host expands more than a lone ~: a
// leading ~user is the account database's home too (observed with ansible-core
// 2.19 and 2.22; TestRawRunCommandTextIsNeverReadByTheDeployNode runs it). Every
// place that tells an agent or an operator what the host still does says so.
func TestRawDocsStateTheHostExpandsAUserHomeToo(t *testing.T) {
	description, param := rawToolTexts(t)
	readme, err := os.ReadFile(filepath.Join(repoRootForTest(t), "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	runbook, spec := rawDocLines(t, rawDocRunbookRel), rawDocLines(t, rawDocSpecRel)
	texts := map[string]string{
		"the tool description":         description,
		"the command parameter":        param,
		"the help of pilot mcp remote": mcpRemoteSessionCmd.Long,
		"the README":                   string(readme),
		"the runbook's section 5.1":    rawDocSection(t, runbook, "### 5.1 ", "### ", "## "),
		"the spec's decision D12":      rawDocLine(t, spec, "| D12 |"),
		"the spec's section 8.4":       rawDocSection(t, spec, "### 8.4 ", "### ", "## "),
		"the spec's section 8.5":       rawDocSection(t, spec, "### 8.5 ", "### ", "## "),
		"the spec's limit 24":          rawDocLine(t, spec, "24. **"),
	}
	for name, text := range texts {
		if flat := rawFlat(text); !strings.Contains(flat, "~user") {
			t.Errorf("%s does not say the host expands a leading ~user as well as a leading ~", name)
		}
	}
}
