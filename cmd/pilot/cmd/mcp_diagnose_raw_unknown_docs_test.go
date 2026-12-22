package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
)

// A command the managed host cannot start ends as outcome unknown, with no
// usable return code: that is a failure to run it, not a command that exited 0,
// and the runbook says how to read it in the names the response has. The result
// is a real ansible-core capture (internal/diagnose/testdata/adhoc).
func TestRawDocsSayHowToReadACommandThatCouldNotStart(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRootForTest(t), "internal", "diagnose", "testdata", "adhoc", "missing-executable.json"))
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(data), `"localhost"`, `"web1"`)
	if doc == string(data) {
		t.Fatal("the capture no longer names the host localhost")
	}
	r := newRawCmdRig(t)
	runner := &recordingRunner{reply: replyDoc(t, doc)}
	got := callRaw(t, r.serve(t, rawToolOpts(t, runner.run)), "web1", "chdir=/tmp pwd")
	out := got.out
	if got.result.IsError || len(runner.calls()) != 1 {
		t.Fatalf("the call failed or ran %d times: %+v", len(runner.calls()), got.err)
	}
	if out.Outcome != "unknown" || out.RCKnown || !out.CommandStartFailed || !out.Failed || out.LauncherRC != 2 || !out.LauncherRCKnown || out.Message != "Error executing command." {
		t.Fatalf("response = %+v: a command that could not start is outcome unknown, no known rc, command_start_failed", out)
	}
	if out.RC != 0 {
		t.Fatalf("rc = %d: the response carries no return code for it, and the runbook says a 0 there means nothing", out.RC)
	}
	end := r.lastEvent(rawgrant.EventCallEnd)
	if end == nil || end.Result == nil || end.Result.Outcome != rawgrant.OutcomeUnknown || end.Result.RCKnown || end.Result.ErrorKind != rawgrant.ErrKindModuleFailed {
		t.Fatalf("call_end = %+v, want outcome %s, no known rc, error kind %s", end, rawgrant.OutcomeUnknown, rawgrant.ErrKindModuleFailed)
	}

	runbook := rawDocLines(t, rawDocRunbookRel)
	places := map[string]string{
		"the runbook's section 5.1": rawDocSection(t, runbook, "### 5.1 ", "### ", "## "),
		"the runbook's section 6":   rawDocSection(t, runbook, "## 6. ", "## "),
	}
	names := []string{rawOutputTag(t, "Failed"), rawOutputTag(t, "CommandStartFailed"), rawOutputTag(t, "RCKnown"), rawOutputTag(t, "Outcome"), rawOutputTag(t, "RC"), rawOutputTag(t, "LauncherRC")}
	for name, text := range places {
		flat := rawFlat(text)
		for _, want := range names {
			// A field is named on its own (`rc`) or with the value it has (`rc_known: false`).
			if !strings.Contains(flat, "`"+want+"`") && !strings.Contains(flat, "`"+want+":") {
				t.Errorf("%s does not name the response field %s", name, want)
			}
		}
		for _, want := range []string{"\"unknown\"", "不可信", "不是成功"} {
			if !strings.Contains(flat, want) {
				t.Errorf("%s does not say %s", name, want)
			}
		}
	}
}
