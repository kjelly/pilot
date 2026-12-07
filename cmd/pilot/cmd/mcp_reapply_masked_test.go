package cmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Issue #455, from the tool's door: the reapply tools run a real canonical apply whose recap
// ansible-core 2.22 masks where it holds a vault value. The recaps are real captures
// (internal/ansible/testdata/masked-recap) with the host name of the captured run replaced by the
// host of the test inventory.

func maskedRecapFor(t *testing.T, name, host string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "ansible", "testdata", "masked-recap", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "hx", host)
}

func TestRepairReapplyApplyHandlerDoesNotReportAPartialMaskedCount(t *testing.T) {
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	inv := writeDiagnoseMultiGroupFixtureInventory(t, map[string]string{"alertmanager": "web1"})
	fake := &diagnoseFakeRunner{byCommand: map[string]func() (string, int, error){
		"systemctl is-active docker.service": func() (string, int, error) { return diagnoseOKDoc(t, "web1", 0, "active"), 0, nil },
	}}
	apply := func(fixture string) reapplyApplyOutput {
		t.Helper()
		execute := func(ctx context.Context, playbookPath, inventory, host, stage string) (string, int, error) {
			return maskedRecapFor(t, fixture, host), 0, nil
		}
		opts := baseReapplyOpts(t, inv, fake.run, fakePreviewRunnerNoChanges(), execute)
		opts.VerifyExecutor = fakeVerifyExecutorAllPass{}
		_, planOut, err := repairReapplyPlanHandler(opts)(context.Background(), &mcp.CallToolRequest{}, reapplyPlanInput{
			IncidentID: "inc-1", Host: "web1", Component: "alertmanager", Action: "reapply",
		})
		if err != nil {
			t.Fatalf("plan handler error = %v", err)
		}
		_, out, err := repairReapplyApplyHandler(opts)(context.Background(), &mcp.CallToolRequest{}, reapplyApplyInput(planOut))
		if err != nil {
			t.Fatalf("apply handler error = %v", err)
		}
		return out
	}

	// The same run, masked by 2.22 and not masked by 2.19: it changed 12 things.
	masked := apply("a222-partial-count-masked.txt")
	if masked.Changed != -1 || !strings.Contains(masked.ChangedNote, ansible.MaskPlaceholder) {
		t.Fatalf("Changed = %d, ChangedNote = %q: a recap that says changed=1<placeholder> is not a run that changed 1 thing", masked.Changed, masked.ChangedNote)
	}
	// What the exit status and the verification say is not in doubt.
	if !masked.ExecutionOK || masked.Result == "" {
		t.Fatalf("a masked recap must not change the outcome the exit status gives: %+v", masked)
	}
	plain := apply("a219-partial-count.txt")
	if plain.Changed != 12 || plain.ChangedNote != "" {
		t.Fatalf("Changed = %d, ChangedNote = %q for the unmasked run, want 12 and no note", plain.Changed, plain.ChangedNote)
	}
}

func TestRepairReapplyPlanHandlerMarksAMaskedPreviewUnsupported(t *testing.T) {
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	inv := writeDiagnoseMultiGroupFixtureInventory(t, map[string]string{"alertmanager": "web1"})
	fake := &diagnoseFakeRunner{byCommand: map[string]func() (string, int, error){
		"systemctl is-active docker.service": func() (string, int, error) { return diagnoseOKDoc(t, "web1", 0, "active"), 0, nil },
	}}
	preview := func(ctx context.Context, playbookPath, inventory, host, stage string) (string, int, error) {
		return maskedRecapFor(t, "a222-check-skipped-masked.txt", host), 0, nil
	}
	opts := baseReapplyOpts(t, inv, fake.run, preview, fakeExecuteRunnerSuccess())
	_, out, err := repairReapplyPlanHandler(opts)(context.Background(), &mcp.CallToolRequest{}, reapplyPlanInput{
		IncidentID: "inc-1", Host: "web1", Component: "alertmanager", Action: "reapply",
	})
	if err != nil {
		t.Fatalf("plan handler error = %v", err)
	}
	if out.Plan.PreviewSupported || !strings.Contains(out.Plan.PreviewUnsupportedReason, ansible.MaskPlaceholder) {
		t.Fatalf("preview supported=%v reason=%q: a check-mode run whose skipped= count is masked is not a preview with nothing skipped", out.Plan.PreviewSupported, out.Plan.PreviewUnsupportedReason)
	}
}
