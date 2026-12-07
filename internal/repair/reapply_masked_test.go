package repair

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455: what the repair package reads out of a displayed PLAY RECAP (the changed= count of
// the apply, the skipped= count that decides whether a check-mode preview can be trusted) is
// masked by ansible-core 2.22 where it equals a vault value. The recaps are real captures
// (internal/ansible/testdata/masked-recap): a vault value of "2" turns `changed=12` into
// `changed=1<placeholder>`, which `changed=(\d+)` read as 1, and a vault value of "2" turns
// `skipped=2` into `skipped=<placeholder>`, which `skipped=(\d+)` did not match: "none skipped".

func maskedRecapFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "ansible", "testdata", "masked-recap", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseRecapChangedRefusesAMaskedRecap(t *testing.T) {
	for _, tc := range []struct{ fixture, host string }{
		{"a222-partial-count-masked.txt", "hx"}, // changed=12 printed as changed=1<placeholder>: the old reader said 1
		{"a222-changed-masked.txt", "h1"},       // changed=<placeholder>
		{"a222-counts-masked.txt", "h1"},        // ok= and changed= both masked
		{"a222-host-masked.txt", "h1"},          // the other host's name is masked, this host's line is fine
	} {
		n, err := parseRecapChanged(maskedRecapFixture(t, tc.fixture), tc.host)
		if !errors.Is(err, ansible.ErrMaskedRecap) {
			t.Errorf("%s: parseRecapChanged = (%d, %v), want ansible.ErrMaskedRecap: a count read out of a masked recap is not the run's", tc.fixture, n, err)
		}
		if n != -1 {
			t.Errorf("%s: count = %d, want -1 (not known)", tc.fixture, n)
		}
	}
}

// The twins: the same runs where nothing is masked are counted as before.
func TestParseRecapChangedReadsTheRealRecapsThatAreNotMasked(t *testing.T) {
	for _, tc := range []struct {
		fixture, host string
		want          int
	}{
		{"a219-partial-count.txt", "hx", 12},
		{"a219-changed.txt", "h1", 2},
		{"a219-changed.txt", "h2", 0},
		{"a222-unchanged.txt", "ha", 0},
	} {
		n, err := parseRecapChanged(maskedRecapFixture(t, tc.fixture), tc.host)
		if err != nil || n != tc.want {
			t.Errorf("%s %s: parseRecapChanged = (%d, %v), want (%d, nil)", tc.fixture, tc.host, n, err, tc.want)
		}
	}
}

func executeFor(t *testing.T, stdout string, exitCode int, host string) ReapplyExecuteResult {
	t.Helper()
	run := func(ctx context.Context, playbookPath, inventory, h, stage string) (string, int, error) {
		return stdout, exitCode, nil
	}
	return ReapplyExecute(context.Background(), run, "/tmp/inv.yml", ReapplyPlan{Host: host, Resolved: ReapplyResolvedInput{PlaybookPath: "p.yml"}})
}

// The apply's own outcome is its exit status, which Ansible does not mask: a masked recap
// withholds the count (-1) and says why, it neither turns a successful run into a failed one nor
// reports the partial number as the run's.
func TestReapplyExecuteWithholdsTheCountOfAMaskedRecap(t *testing.T) {
	stdout := maskedRecapFixture(t, "a222-partial-count-masked.txt")
	ok := executeFor(t, stdout, 0, "hx")
	if ok.Result != "" || ok.Changed != -1 || !strings.Contains(ok.ChangedNote, ansible.MaskPlaceholder) {
		t.Fatalf("a successful run with a masked recap = %+v, want Result \"\", Changed -1 and a note that names the placeholder (the old reader said Changed=1 for a run that changed 12)", ok)
	}
	failed := executeFor(t, stdout, 2, "hx")
	if failed.Result != ReapplyApplyFailedPartial || failed.Changed != -1 || failed.ChangedNote == "" {
		t.Fatalf("a failed run with a masked recap = %+v, want the exit status's verdict, Changed -1 and the note", failed)
	}
	clean := executeFor(t, maskedRecapFixture(t, "a219-partial-count.txt"), 0, "hx")
	if clean.Result != "" || clean.Changed != 12 || clean.ChangedNote != "" {
		t.Fatalf("the same run unmasked = %+v, want Changed 12 and no note", clean)
	}
}

func TestPreviewSkippedCountRefusesAMaskedRecap(t *testing.T) {
	masked := maskedRecapFixture(t, "a222-check-skipped-masked.txt")
	n, err := previewSkippedCount(masked)
	if !errors.Is(err, ansible.ErrMaskedRecap) || n != -1 {
		t.Fatalf("previewSkippedCount(masked) = (%d, %v), want (-1, ansible.ErrMaskedRecap): skipped=<placeholder> is not \"nothing was skipped\"", n, err)
	}
	// The twin: the same check-mode run on an Ansible that prints the count.
	n, err = previewSkippedCount(maskedRecapFixture(t, "a219-check-skipped.txt"))
	if err != nil || n != 2 {
		t.Fatalf("previewSkippedCount(unmasked) = (%d, %v), want (2, nil)", n, err)
	}
	// And a recap with no skipped count at all stays "none found", not an error.
	if n, err := previewSkippedCount("no recap here"); err != nil || n != -1 {
		t.Fatalf("previewSkippedCount(no recap) = (%d, %v), want (-1, nil)", n, err)
	}
}

// The plan: the preview of a check-mode run whose skipped count is masked is unsupported and says
// why; the old plan trusted it (skipped none found, so Supported, with 0 files to change) while
// the real run skipped the tasks that render the config.
func TestBuildReapplyPlanDoesNotTrustAMaskedCheckModePreview(t *testing.T) {
	root, relPath := reapplyTestRepoRoot(t)
	catalog := testCatalog(t, reapplyTestContract(relPath))
	build := func(stdout string) ReapplyPlan {
		t.Helper()
		p, err := BuildReapplyPlan(context.Background(), catalog, reapplyTestResolvedInventory(), noDeps, fakePreview(true, stdout, 0, nil),
			root, "/tmp/inv.yml", "plan-1", "inc-1", "web-1", "prometheus", "reapply", time.Now())
		if err != nil {
			t.Fatalf("BuildReapplyPlan: %v", err)
		}
		return p
	}

	masked := build(maskedRecapFixture(t, "a222-check-skipped-masked.txt"))
	if masked.Resolved.PreviewSupported {
		t.Fatal("PreviewSupported = true for a check-mode run whose skipped= count is masked: the preview cannot be trusted to reflect real changes")
	}
	reason := masked.Resolved.PreviewUnsupportedReason
	if !strings.Contains(reason, ansible.MaskPlaceholder) || !strings.Contains(reason, "ansible-core 2.19") {
		t.Fatalf("PreviewUnsupportedReason = %q, want it to name the placeholder and say what to do (run where Ansible does not mask the recap)", reason)
	}

	// The twin on a recap that is not masked: a skipped task is the unsupported preview it always was.
	skipped := build(maskedRecapFixture(t, "a219-check-skipped.txt"))
	if skipped.Resolved.PreviewSupported || !strings.Contains(skipped.Resolved.PreviewUnsupportedReason, "2 task(s) were skipped") {
		t.Fatalf("an unmasked recap with skipped=2: supported=%v reason=%q", skipped.Resolved.PreviewSupported, skipped.Resolved.PreviewUnsupportedReason)
	}
	// And a clean unmasked preview (nothing skipped) is still supported.
	clean := build(maskedRecapFixture(t, "a219-unchanged.txt"))
	if !clean.Resolved.PreviewSupported {
		t.Fatalf("a clean preview is unsupported: %q", clean.Resolved.PreviewUnsupportedReason)
	}
}
