package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/mcpremote"
	"github.com/kjelly/pilot/internal/mcpwire"
)

// The literal-argument guarantee covers every step diagnose.RunSteps sends
// (the observe tools that carry a client's text, the local raw tool and the raw
// session's pilot_diagnose_run). What edit mode stores in a workspace is data by a
// different mechanism (`!unsafe`, edit_literal.go), and the documents state what that
// does not cover. The response of pilot_diagnose_run carries what Ansible said (issue #633,
// review F14, and the maintainer's conditions of 2026-12-20). The limits are
// ones the operator is told about: the tests show the behavior the documents
// describe, so a change to either has to change the documents too.
func TestRawDocsStateWhatTheLiteralGuaranteeDoesNotCover(t *testing.T) {
	// A raw session has the observe tools the documents name; they are given
	// the same encoding as the raw tool (the documents say so).
	raw := mcpremote.ServeOptions{Mode: mcpwire.ModeRaw, Dir: t.TempDir(), AuditDir: t.TempDir(), DiagnoseInventory: "unused", Raw: newRawCmdRig(t).gate}
	names := serveMCPToolNames(t, remoteServeOptions(raw))
	observeTools := []string{"pilot_diagnose_logs", "pilot_diagnose_security_logs", "pilot_diagnose_metrics"}
	for _, tool := range observeTools {
		if !names[tool] {
			t.Errorf("a raw session does not list %s: the documents name it as covered by the literal guarantee", tool)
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
				t.Errorf("%s does not name %s among the tools the literal guarantee covers", name, tool)
			}
		}
		if !strings.Contains(flat, message) || !strings.Contains(flat, "msg") {
			t.Errorf("%s does not say that the response's %s is Ansible's msg", name, message)
		}
		// What edit mode stores is data too since the second part of the maintainer's
		// conditions (issue #633): the documents say how (an `!unsafe` literal) and, where the
		// guarantee is, what that does not cover. They no longer call edit "the deploy node's
		// trust level".
		if !strings.Contains(flat, "edit") || !strings.Contains(flat, "`!unsafe`") {
			t.Errorf("%s does not say that what edit mode stores is kept as an `!unsafe` literal", name)
		}
		if strings.Contains(flat, "信任等級") {
			t.Errorf("%s still calls edit mode the deploy node's trust level", name)
		}
	}
	// The guarantee is not stated without its range.
	if flat := rawFlat(rawDocLine(t, spec, "| D12 |")); !strings.Contains(flat, "`diagnose.StepModuleArgs`") || !strings.Contains(flat, "§16 第 27、28 項") {
		t.Error("the spec's decision D12 does not say that every step goes through StepModuleArgs, nor where its limits are")
	}
	if flat := rawFlat(rawDocSection(t, runbook, "### 5.1 ", "### ", "## ")); !strings.Contains(flat, "client 的文字一律是資料") || !strings.Contains(flat, "這個保證不涵蓋") {
		t.Error("the runbook states the guarantee without saying what it covers and what it does not")
	}
}
