package repair

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455, merge gate P2: a vault value that is a word of "PLAY RECAP" prints the banner as
// "<placeholder> RECAP ***", so the literal anchor is not in the output and "no recap" was read as
// "no task was skipped". The captures are real runs of the same playbooks on ansible-core 2.19.2
// and 2.22.1 (internal/ansible/testdata/masked-recap).

func TestPreviewSkippedCountRefusesAMaskedBanner(t *testing.T) {
	n, err := previewSkippedCount(maskedRecapFixture(t, "a222-banner-masked-check-skipped.txt"))
	if !errors.Is(err, ansible.ErrMaskedRecap) || n != -1 {
		t.Fatalf("previewSkippedCount(banner masked) = (%d, %v), want (-1, ansible.ErrMaskedRecap): the banner is not there to be found, and that is not \"nothing was skipped\"", n, err)
	}
	// The twin: the same check run on 2.19 keeps the banner and its skipped=1.
	n, err = previewSkippedCount(maskedRecapFixture(t, "a219-banner-check-skipped.txt"))
	if err != nil || n != 1 {
		t.Fatalf("previewSkippedCount(2.19) = (%d, %v), want (1, nil)", n, err)
	}
}

func TestHasRecapLineCountsAMaskedBanner(t *testing.T) {
	for name, want := range map[string]bool{
		"a222-banner-masked-check-skipped.txt": true,
		"a222-banner-masked-nomatch.txt":       true,
		"a219-banner-check-skipped.txt":        true,
		"a219-banner-nomatch.txt":              true,
	} {
		if got := hasRecapLine(maskedRecapFixture(t, name)); got != want {
			t.Errorf("hasRecapLine(%s) = %v, want %v", name, got, want)
		}
	}
	if hasRecapLine("playbook: x.yml\n") || hasRecapLine("note "+ansible.MaskPlaceholder) {
		t.Error("output with no recap, with or without the placeholder, has a recap line")
	}
}

func buildWithPreview(t *testing.T, stdout string, exit int) ReapplyPlan {
	t.Helper()
	root, relPath := reapplyTestRepoRoot(t)
	catalog := testCatalog(t, reapplyTestContract(relPath))
	p, err := BuildReapplyPlan(context.Background(), catalog, reapplyTestResolvedInventory(), noDeps, fakePreview(true, stdout, exit, nil),
		root, "/tmp/inv.yml", "plan-1", "inc-1", "web-1", "prometheus", "reapply", time.Now())
	if err != nil {
		t.Fatalf("BuildReapplyPlan: %v", err)
	}
	return p
}

// The plan of a check-mode run that exited 0 and skipped its config tasks, with the banner masked:
// the old plan said Supported with 0 files to change.
func TestBuildReapplyPlanDoesNotTrustAMaskedBannerPreview(t *testing.T) {
	masked := buildWithPreview(t, maskedRecapFixture(t, "a222-banner-masked-check-skipped.txt"), 0)
	if masked.Resolved.PreviewSupported {
		t.Fatal("PreviewSupported = true for a check-mode run whose PLAY RECAP banner is masked: nothing says no task was skipped")
	}
	reason := masked.Resolved.PreviewUnsupportedReason
	if !strings.Contains(reason, ansible.MaskPlaceholder) || !strings.Contains(reason, "ansible-core 2.19") {
		t.Fatalf("PreviewUnsupportedReason = %q, want it to name the placeholder and say what to do", reason)
	}
	// A nonzero exit with the banner masked is the same refusal and the same reason, not "failed".
	failed := buildWithPreview(t, maskedRecapFixture(t, "a222-banner-masked-check-skipped.txt"), 2)
	if failed.Resolved.PreviewSupported || !strings.Contains(failed.Resolved.PreviewUnsupportedReason, ansible.MaskPlaceholder) {
		t.Fatalf("exit 2 with a masked banner: supported=%v reason=%q, want unsupported and the placeholder named", failed.Resolved.PreviewSupported, failed.Resolved.PreviewUnsupportedReason)
	}

	// The 2.19 twin: unsupported because a task was skipped, as it always was.
	twin := buildWithPreview(t, maskedRecapFixture(t, "a219-banner-check-skipped.txt"), 0)
	if twin.Resolved.PreviewSupported || !strings.Contains(twin.Resolved.PreviewUnsupportedReason, "1 task(s) were skipped") {
		t.Fatalf("2.19 twin: supported=%v reason=%q, want unsupported on skipped=1", twin.Resolved.PreviewSupported, twin.Resolved.PreviewUnsupportedReason)
	}
	// And a real recap with nothing skipped is still a supported preview.
	clean := buildWithPreview(t, maskedRecapFixture(t, "a219-banner-changed.txt"), 0)
	if !clean.Resolved.PreviewSupported {
		t.Fatalf("a clean 2.19 recap with nothing skipped is unsupported: %q", clean.Resolved.PreviewUnsupportedReason)
	}
}

// A run that exited 0 and printed no recap at all has no skipped count to judge, and "none found"
// is not "none skipped".
func TestBuildReapplyPlanDoesNotTrustAZeroExitWithNoRecap(t *testing.T) {
	for name, stdout := range map[string]string{"empty output": "", "output with no recap": "TASK [x] ***\nok: [web-1]\n"} {
		p := buildWithPreview(t, stdout, 0)
		if p.Resolved.PreviewSupported {
			t.Errorf("%s: PreviewSupported = true for a check-mode run that exited 0 and printed no PLAY RECAP", name)
		}
		if !strings.Contains(p.Resolved.PreviewUnsupportedReason, "PLAY RECAP") {
			t.Errorf("%s: PreviewUnsupportedReason = %q, want it to say there was no PLAY RECAP", name, p.Resolved.PreviewUnsupportedReason)
		}
	}
	// A nonzero exit with no recap keeps its own, older reason.
	failed := buildWithPreview(t, "", 2)
	if failed.Resolved.PreviewSupported || !strings.Contains(failed.Resolved.PreviewUnsupportedReason, "check-mode run failed (exit 2)") {
		t.Fatalf("exit 2, no recap: supported=%v reason=%q", failed.Resolved.PreviewSupported, failed.Resolved.PreviewUnsupportedReason)
	}
}

func TestParseRecapChangedRefusesAMaskedBanner(t *testing.T) {
	for _, tc := range []struct{ fixture, host string }{
		{"a222-banner-masked-changed.txt", "h1"},
		{"a222-banner-masked-changed.txt", "h2"},
		{"a222-banner-masked-nomatch.txt", "h1"},
	} {
		n, err := parseRecapChanged(maskedRecapFixture(t, tc.fixture), tc.host)
		if !errors.Is(err, ansible.ErrMaskedRecap) || n != -1 {
			t.Errorf("%s %s: parseRecapChanged = (%d, %v), want (-1, ansible.ErrMaskedRecap): the count of a recap whose banner is masked is not the run's", tc.fixture, tc.host, n, err)
		}
	}
	// The 2.19 twin is counted.
	for host, want := range map[string]int{"h1": 1, "h2": 0} {
		if n, err := parseRecapChanged(maskedRecapFixture(t, "a219-banner-changed.txt"), host); err != nil || n != want {
			t.Errorf("2.19 twin %s: parseRecapChanged = (%d, %v), want (%d, nil)", host, n, err, want)
		}
	}
	// Through the executor: the run's exit status stands, the count is withheld with the reason.
	ok := executeFor(t, maskedRecapFixture(t, "a222-banner-masked-changed.txt"), 0, "h1")
	if ok.Result != "" || ok.Changed != -1 || !strings.Contains(ok.ChangedNote, ansible.MaskPlaceholder) {
		t.Fatalf("ReapplyExecute with a masked banner = %+v, want Result \"\", Changed -1 and a note that names the placeholder", ok)
	}
	clean := executeFor(t, maskedRecapFixture(t, "a219-banner-changed.txt"), 0, "h1")
	if clean.Changed != 1 || clean.ChangedNote != "" {
		t.Fatalf("ReapplyExecute with the 2.19 twin = %+v, want Changed 1 and no note", clean)
	}
}
