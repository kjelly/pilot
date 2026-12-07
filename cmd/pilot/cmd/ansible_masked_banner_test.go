package cmd

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/delivery"
)

// Issue #455, merge gate P2: a vault value that is a word of "PLAY RECAP" prints the banner as
// "<placeholder> RECAP ***", so the literal anchor each reader of a recap searches for is not in
// the output, and "no recap" was read as an answer. The captures are real runs of the same playbooks
// on ansible-core 2.19.2 and 2.22.1 (internal/ansible/testdata/masked-recap; hosts h1/h2, the vault
// value is the synthetic word PLAY or RECAP).

func bannerFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "ansible", "testdata", "masked-recap", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestIdempotencyChangedCountRefusesAMaskedBanner(t *testing.T) {
	for _, name := range []string{"a222-banner-masked-changed.txt", "a222-banner-masked-check-skipped.txt", "a222-banner-masked-nomatch.txt"} {
		n, err := idempotencyChangedCount(bannerFixture(t, name))
		if !errors.Is(err, ansible.ErrMaskedRecap) || n != 0 {
			t.Errorf("%s: idempotencyChangedCount = (%d, %v), want ansible.ErrMaskedRecap and not the \"no PLAY RECAP\" error: a masked banner is not an absent one", name, n, err)
		}
		if errors.Is(err, errNoPlayRecap) {
			t.Errorf("%s: the refusal is the one for an absent recap", name)
		}
	}
	// The twins: the same runs on 2.19.
	if n, err := idempotencyChangedCount(bannerFixture(t, "a219-banner-changed.txt")); err != nil || n != 1 {
		t.Fatalf("2.19 changed run: (%d, %v), want (1, nil)", n, err)
	}
	if n, err := idempotencyChangedCount(bannerFixture(t, "a219-banner-check-skipped.txt")); err != nil || n != 0 {
		t.Fatalf("2.19 check run: (%d, %v), want (0, nil)", n, err)
	}
	if _, err := idempotencyChangedCount(bannerFixture(t, "a219-banner-nomatch.txt")); !errors.Is(err, errNoPlayRecap) {
		t.Fatalf("2.19 run that matched no host: err = %v, want the absent-recap error it always was", err)
	}
	if _, err := idempotencyChangedCount("playbook: x.yml\n"); !errors.Is(err, errNoPlayRecap) {
		t.Fatalf("no recap: err = %v, want errNoPlayRecap", err)
	}
}

// checkAppliedHosts with requireEvery false tolerates a run with no recap (a non-default stdout
// callback prints none), and so is the reader that took a masked banner for one: a masked banner
// is refused whatever requireEvery says, and the tolerance for output that has no recap stays.
func TestCheckAppliedHostsRefusesAMaskedBanner(t *testing.T) {
	for _, name := range []string{"a222-banner-masked-nomatch.txt", "a222-banner-masked-changed.txt", "a222-banner-masked-check-skipped.txt"} {
		for _, requireEvery := range []bool{false, true} {
			err := checkAppliedHosts(bannerFixture(t, name), []string{"h1"}, requireEvery)
			if err == nil || !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "ansible-core 2.19") {
				t.Errorf("%s requireEvery=%v: err = %v, want a refusal that names the placeholder and what to do", name, requireEvery, err)
			}
		}
	}
	// The 2.19 twins keep their answers.
	err := checkAppliedHosts(bannerFixture(t, "a219-banner-nomatch.txt"), []string{"h1"}, false)
	if err == nil || !strings.Contains(err.Error(), "沒有比對到任何預定主機") || strings.Contains(err.Error(), ansible.MaskPlaceholder) {
		t.Fatalf("2.19 run that matched no host: err = %v, want the plain no-hosts-matched failure", err)
	}
	if err := checkAppliedHosts(bannerFixture(t, "a219-banner-changed.txt"), []string{"h1", "h2"}, true); err != nil {
		t.Fatalf("2.19 changed run: %v", err)
	}
	if err := checkAppliedHosts(bannerFixture(t, "a219-banner-check-skipped.txt"), []string{"h1"}, false); err != nil {
		t.Fatalf("2.19 check run: %v", err)
	}
	// Output with no recap and no masked banner is still left to the exit code when requireEvery is false.
	if err := checkAppliedHosts("PLAY ["+ansible.MaskPlaceholder+"] ***\n", []string{"h1"}, false); err != nil {
		t.Fatalf("output with no recap: %v", err)
	}
}

// The deploy transaction: ansible-playbook prints a recap whose banner is masked and exits 0, in the
// preview and in the apply. A run that matched no host used to be accepted as applied.
func TestDeployRefusesAMaskedBannerInPreviewAndApply(t *testing.T) {
	run := func(t *testing.T, fixture string, preview bool) (delivery.Result, error) {
		t.Helper()
		abs, err := filepath.Abs(filepath.Join("..", "..", "..", "internal", "ansible", "testdata", "masked-recap", fixture))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(abs); err != nil {
			t.Fatal(err)
		}
		h := newDeployLockHarness(t)
		h.runner.Binary = writeScript(t, "ansible-playbook", "#!/bin/sh\ncat \"$BANNER_RECAP\"\n")
		t.Setenv("BANNER_RECAP", abs)
		return h.run(identityPlaybookForTest, deploymentTransactionOptions{
			Authorization: &deploymentAuthorization{Preview: preview},
			AppliedHosts:  []string{"h1"},
		})
	}
	for _, tc := range []struct {
		name       string
		preview    bool
		failedStep string
	}{{"preview", true, "preview"}, {"apply", false, "apply"}} {
		t.Run("a masked banner fails the "+tc.name, func(t *testing.T) {
			result, err := run(t, "a222-banner-masked-nomatch.txt", tc.preview)
			if err == nil || !strings.Contains(err.Error(), ansible.MaskPlaceholder) {
				t.Fatalf("err = %v, want the refusal of a masked recap", err)
			}
			if result.Outcome == delivery.OutcomeSuccess || result.FailedStep != tc.failedStep {
				t.Fatalf("result = %+v, want failed at %s", result, tc.failedStep)
			}
		})
		t.Run("the 2.19 recap of a run that applied passes the "+tc.name, func(t *testing.T) {
			result, err := run(t, "a219-banner-changed.txt", tc.preview)
			if err != nil || result.Outcome != delivery.OutcomeSuccess {
				t.Fatalf("outcome = %s, err = %v", result.Outcome, err)
			}
		})
	}
}

// The evidence step: a masked banner is not "no recap", so the step fails and records no table; the
// syntax check's output (no banner, no masked banner) passes with no table, as before.
func TestEvidenceStepRefusesAMaskedBanner(t *testing.T) {
	captures := map[string]string{
		"masked":   bannerFixture(t, "a222-banner-masked-changed.txt"),
		"twin":     bannerFixture(t, "a219-banner-changed.txt"),
		"syntax":   "\nplaybook: playbooks/site.yml\n",
		"mentions": "playbook: playbooks/site.yml\n[NOTE]: " + ansible.MaskPlaceholder + "\n",
	}
	root := copyFixtureTree(t)
	t.Chdir(root)
	withEvidenceFlags(t, filepath.Join(root, "docs/evidence/demo/masked-banner.md"))
	sess, err := newEvidenceSession([]string{"playbooks/site.yml"}, nil, nil, vtTestEvidenceSteps)
	if err != nil {
		t.Fatal(err)
	}
	emit := func(name string) func(io.Writer) error {
		return func(w io.Writer) error { _, e := io.WriteString(w, captures[name]); return e }
	}
	err = sess.step("L4 apply", io.Discard, emit("masked"))
	if !errors.Is(err, ansible.ErrMaskedRecap) {
		t.Fatalf("a masked banner was recorded without an error: %v", err)
	}
	if got := sess.rec.Steps[0]; got.Status != "fail" || got.Recap != nil || !strings.Contains(got.Note, ansible.MaskPlaceholder) {
		t.Fatalf("the step of a masked banner = %+v, want a failed step with no recap table that says why", got)
	}
	if err := sess.step("L6 idempotency", io.Discard, emit("twin")); err != nil {
		t.Fatal(err)
	}
	if got := sess.rec.Steps[1]; got.Status != "pass" || len(got.Recap) != 2 {
		t.Fatalf("the step of a real recap = %+v, want a passed step with the two hosts", got)
	}
	for i, name := range []string{"syntax", "mentions"} {
		if err := sess.step("L1 syntax "+name, io.Discard, emit(name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := sess.rec.Steps[2+i]; got.Status != "pass" || got.Recap != nil {
			t.Fatalf("%s: step = %+v, want a passed step with no recap table", name, got)
		}
	}
}
