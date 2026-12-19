package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/mcpremote"
	"github.com/kjelly/pilot/internal/mcpwire"
)

// The literal-argument guarantee covers the command of pilot_diagnose_run and
// nothing else a raw session offers, and the response of that tool carries what
// Ansible said (issue #633, review F14 and F15). Both are limits the operator
// is told about: the tests show the behavior the documents describe, so a
// change to either has to change the documents too.
func TestRawDocsStateWhatTheLiteralGuaranteeDoesNotCover(t *testing.T) {
	// F15: a raw session has the observe tools the documents name, which are not
	// given the encoding.
	raw := mcpremote.ServeOptions{Mode: mcpwire.ModeRaw, Dir: t.TempDir(), AuditDir: t.TempDir(), DiagnoseInventory: "unused", Raw: newRawCmdRig(t).gate}
	names := serveMCPToolNames(t, remoteServeOptions(raw))
	observeTools := []string{"pilot_diagnose_logs", "pilot_diagnose_metrics"}
	for _, tool := range observeTools {
		if !names[tool] {
			t.Errorf("a raw session does not list %s: the documents name it as outside the literal guarantee", tool)
		}
	}

	// F14: Ansible's own message is in the response, whole.
	capture := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(repoRootForTest(t), "internal", "diagnose", "testdata", "adhoc", name))
		if err != nil {
			t.Fatal(err)
		}
		doc := strings.ReplaceAll(string(data), `"localhost"`, `"web1"`)
		if doc == string(data) {
			t.Fatalf("%s no longer names the host localhost", name)
		}
		return doc
	}
	t.Run("an unreachable host's message is Ansible's text", func(t *testing.T) {
		r := newRawCmdRig(t)
		got := callRaw(t, r.serve(t, rawToolOpts(t, (&recordingRunner{reply: replyDoc(t, capture("unreachable.json"))}).run)), "web1", "id")
		if got.result.IsError || got.out.Outcome != "unreachable" || got.out.Error != "" {
			t.Fatalf("response = %+v / %+v", got.out, got.err)
		}
		// The captured message holds a path of the account Ansible ran as.
		if !strings.Contains(got.out.Message, "/home/operator/.ansible/tmp") {
			t.Fatalf("message = %q: it no longer carries Ansible's text, so the documents' limit no longer holds", got.out.Message)
		}
	})
	t.Run("a command that could not start repeats it in error", func(t *testing.T) {
		r := newRawCmdRig(t)
		got := callRaw(t, r.serve(t, rawToolOpts(t, (&recordingRunner{reply: replyDoc(t, capture("missing-executable.json"))}).run)), "web1", "id")
		if got.result.IsError || got.out.Message == "" || got.out.Error != got.out.Message {
			t.Fatalf("message = %q, error = %q: the documents say error repeats message here", got.out.Message, got.out.Error)
		}
	})

	// What the documents say.
	runbook, spec := rawDocLines(t, rawDocRunbookRel), rawDocLines(t, rawDocSpecRel)
	places := map[string]string{
		"the runbook's section 5.1": rawDocSection(t, runbook, "### 5.1 ", "### ", "## "),
		"the spec's section 8.5":    rawDocSection(t, spec, "### 8.5 ", "### ", "## "),
		"the spec's limits":         rawDocSection(t, spec, "## 16. ", "## "),
	}
	message := "`" + rawOutputTag(t, "Message") + "`"
	for name, text := range places {
		flat := rawFlat(text)
		for _, tool := range observeTools {
			if !strings.Contains(flat, tool) {
				t.Errorf("%s does not say that %s is outside the literal guarantee", name, tool)
			}
		}
		if !strings.Contains(flat, message) || !strings.Contains(flat, "msg") {
			t.Errorf("%s does not say that the response's %s is Ansible's msg", name, message)
		}
		if !strings.Contains(flat, "另案") {
			t.Errorf("%s does not say that the tools outside the guarantee are another matter", name)
		}
	}
	// The guarantee is not stated without its range.
	if flat := rawFlat(rawDocLine(t, spec, "| D12 |")); !strings.Contains(flat, "只涵蓋 `pilot_diagnose_run` 的 `command`") {
		t.Error("the spec's decision D12 states the guarantee without saying it covers only the command of pilot_diagnose_run")
	}
	if flat := rawFlat(rawDocSection(t, runbook, "### 5.1 ", "### ", "## ")); !strings.Contains(flat, "保證只涵蓋這個欄位") {
		t.Error("the runbook states the guarantee without saying it covers only the command field")
	}
}
