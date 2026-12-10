package hotfix

import (
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// The bookkeeping report (PILOT_MIGRATE_CLEANUP) of `pilot hotfix wazuh-manager-migrate`: what the always section
// of the move play left behind, judged from return codes. It is the RESULT of key removal, claim release and journal
// clearing; the rescue's claims_kept is only a decision.

const migCleanupOK = "PILOT_MIGRATE_CLEANUP source_key=removed target_key=removed source_claim=released target_claim=released source_journal=na target_journal=na"

func TestParseMigrateCleanup(t *testing.T) {
	for name, c := range map[string]struct {
		line string
		want MigrateCleanup
	}{
		"everything done": {migCleanupOK, MigrateCleanup{"removed", "removed", "released", "released", "na", "na"}},
		"journals cleared": {"PILOT_MIGRATE_CLEANUP source_key=removed target_key=removed source_claim=released target_claim=released source_journal=cleared target_journal=cleared",
			MigrateCleanup{"removed", "removed", "released", "released", "cleared", "cleared"}},
		"every kind of left": {"PILOT_MIGRATE_CLEANUP source_key=left target_key=left source_claim=left target_claim=left source_journal=left target_journal=left",
			MigrateCleanup{"left", "left", "left", "left", "left", "left"}},
		"claims kept by the rescue": {"PILOT_MIGRATE_CLEANUP source_key=removed target_key=na source_claim=kept target_claim=na source_journal=na target_journal=na",
			MigrateCleanup{"removed", "na", "kept", "na", "na", "na"}},
		"claims and journals kept by the rescue": {"PILOT_MIGRATE_CLEANUP source_key=removed target_key=removed source_claim=kept target_claim=kept source_journal=kept target_journal=kept",
			MigrateCleanup{"removed", "removed", "kept", "kept", "kept", "kept"}},
	} {
		got, found, err := ParseMigrateCleanup(debugLine(c.line))
		if err != nil || !found || got != c.want {
			t.Errorf("%s: got %+v found %v err %v, want %+v", name, got, found, err, c.want)
		}
	}
	// Identical repeats are one report.
	if _, found, err := ParseMigrateCleanup(debugLine(migCleanupOK) + debugLine(migCleanupOK)); err != nil || !found {
		t.Errorf("an identical repeat: found %v err %v", found, err)
	}
}

// Absent, masked, of another shape and conflicting: none of them is a state. Each has a passing twin above.
func TestParseMigrateCleanupUnknownIsNeverAState(t *testing.T) {
	if _, found, err := ParseMigrateCleanup(observationOutput()); found || err != nil {
		t.Errorf("no report: found %v err %v, want not found and no error (the caller says unknown)", found, err)
	}
	for _, line := range []string{
		"PILOT_" + ansible.MaskPlaceholder + "_CLEANUP source_key=removed target_key=removed source_claim=released target_claim=released source_journal=na target_journal=na",
		"PILOT_MIGRATE_CLEANUP source_key=" + ansible.MaskPlaceholder + " target_key=removed source_claim=released target_claim=released source_journal=na target_journal=na",
		"PILOT_MIGRATE_CLEANUP source_key=removed target_key=removed source_claim=released target_claim=released source_journal=na target_journal=" + ansible.MaskPlaceholder,
		"PILOT_MIGRATE_CLEANUP source_key=removed target_key=removed source_" + ansible.MaskPlaceholder + "=released target_claim=released source_journal=na target_journal=na",
	} {
		got, found, err := ParseMigrateCleanup(debugLine(line))
		if found {
			t.Errorf("%s: read as %+v", line, got)
			continue
		}
		requireMaskedRefusal(t, line, err)
	}
	for name, line := range map[string]string{
		"a value the playbook does not define": strings.Replace(migCleanupOK, "source_claim=released", "source_claim=gone", 1),
		"a claim value on a key":               strings.Replace(migCleanupOK, "source_key=removed", "source_key=released", 1),
		"a missing field":                      strings.Replace(migCleanupOK, " target_journal=na", "", 1),
		"a renamed field":                      strings.Replace(migCleanupOK, "source_claim=", "source_claims=", 1),
		"a host name instead of a role":        strings.Replace(migCleanupOK, "source_key=removed", "it-core_key=removed", 1),
	} {
		if got, found, err := ParseMigrateCleanup(debugLine(line)); found || err == nil {
			t.Errorf("%s: read as %+v (found %v, err %v)", name, got, found, err)
		}
	}
	other := strings.Replace(migCleanupOK, "target_key=removed", "target_key=left", 1)
	if _, found, err := ParseMigrateCleanup(debugLine(migCleanupOK) + debugLine(other)); found || err == nil {
		t.Error("two different reports must not read as one")
	}
}

// The real capture: ansible-core 2.19.2 and 2.22.1 running the production report task, plus the masked shape 2.22
// prints for a vault value (placeholder and made-up values only).
func TestParseMigrateCleanupReadsTheRealCaptures(t *testing.T) {
	want := MigrateCleanup{"removed", "left", "released", "left", "na", "cleared"}
	for _, name := range []string{"ansible-2.19-migrate-cleanup-marker.txt", "ansible-2.22-migrate-cleanup-marker.txt"} {
		got, found, err := ParseMigrateCleanup(manifest(t, name))
		if err != nil || !found || got != want {
			t.Errorf("%s: got %+v found %v err %v, want %+v", name, got, found, err, want)
		}
	}
	for _, name := range []string{"ansible-2.22-masked-migrate-cleanup-value.txt", "ansible-2.22-masked-migrate-cleanup-field.txt"} {
		_, found, err := ParseMigrateCleanup(manifest(t, name))
		if found {
			t.Errorf("%s: a masked report was read as a state", name)
		}
		requireMaskedRefusal(t, name, err)
	}
}

func TestMigrateCleanupDescribeNeverSaysReleasedWithoutTheReport(t *testing.T) {
	clean, _, _ := ParseMigrateCleanup(debugLine(migCleanupOK))
	if got := clean.Describe("a", "b"); !strings.Contains(got, "都已收乾淨") || len(clean.Left("a", "b")) != 0 {
		t.Errorf("the all-done report must read as clean: %q", got)
	}
	for name, c := range map[string]struct {
		mutate func(*MigrateCleanup)
		want   string
	}{
		"source key left":     {func(c *MigrateCleanup) { c.SourceKey = "left" }, "a 的 暫時金鑰沒有移除"},
		"target key left":     {func(c *MigrateCleanup) { c.TargetKey = "left" }, "b 的 暫時金鑰沒有移除"},
		"source claim left":   {func(c *MigrateCleanup) { c.SourceClaim = "left" }, "a 的 writer claim 沒有釋放"},
		"target claim left":   {func(c *MigrateCleanup) { c.TargetClaim = "left" }, "b 的 writer claim 沒有釋放"},
		"source journal left": {func(c *MigrateCleanup) { c.SourceJournal = "left" }, "a 的 journal 沒有清除"},
		"target journal left": {func(c *MigrateCleanup) { c.TargetJournal = "left" }, "b 的 journal 沒有清除"},
	} {
		r := clean
		c.mutate(&r)
		got := r.Describe("a", "b")
		if !strings.Contains(got, c.want) || strings.Contains(got, "都已收乾淨") || !strings.Contains(got, "§5.3") {
			t.Errorf("%s: %q lacks %q, or claims clean, or does not point at the runbook", name, got, c.want)
		}
	}
	kept := clean
	kept.SourceClaim, kept.TargetClaim = "kept", "kept"
	if got := kept.Describe("a", "b"); !strings.Contains(got, "依 rescue 的決定保留在 a、b") || strings.Contains(got, "都已收乾淨") {
		t.Errorf("a claim the rescue kept: %q", got)
	}
	// The rescue kept the claims AND the journals (the recovery was not proven): the report must say the journals are
	// still there. "No leftover" would be false, and the source's journal is the only record of A's original restart
	// policies. Nothing here may be worded as released, cleared or clean.
	for name, c := range map[string]MigrateCleanup{
		"both journals kept":       {"removed", "removed", "kept", "kept", "kept", "kept"},
		"only the source kept":     {"removed", "removed", "kept", "kept", "kept", "na"},
		"journals kept, claims na": {"removed", "removed", "na", "na", "kept", "kept"},
	} {
		got := c.Describe("a", "b")
		for _, forbidden := range []string{"沒有殘留", "已清除", "已釋放", "收乾淨"} {
			if strings.Contains(got, forbidden) {
				t.Errorf("%s: %q says %q although a journal is kept", name, got, forbidden)
			}
		}
		if !strings.Contains(got, "journal 依 rescue 的決定保留在 a") || !strings.Contains(got, "restart policy") {
			t.Errorf("%s: %q does not say the source journal is kept and what it holds", name, got)
		}
	}
	// A done value is worded as done, but only for the host that reported it; a mixed report says both.
	mixed := MigrateCleanup{"removed", "left", "released", "kept", "cleared", "kept"}
	got := mixed.Describe("a", "b")
	for _, want := range []string{"b 的 暫時金鑰沒有移除", "writer claim 依 rescue 的決定保留在 b", "journal 依 rescue 的決定保留在 b", "a 的 暫時金鑰已移除", "a 的 writer claim 已釋放", "a 的 journal 已清除"} {
		if !strings.Contains(got, want) {
			t.Errorf("mixed report: %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "b 的 journal 已清除") || strings.Contains(got, "b 的 writer claim 已釋放") || strings.Contains(got, "收乾淨") {
		t.Errorf("mixed report overclaims: %q", got)
	}
	// With no report, or an unreadable one, the sentence is "unknown" and never "released".
	for name, output := range map[string]string{
		"no report":          observationOutput(),
		"a masked report":    debugLine(strings.Replace(migCleanupOK, "target_key=removed", "target_key="+ansible.MaskPlaceholder, 1)),
		"another shape":      debugLine(strings.Replace(migCleanupOK, "source_claim=released", "source_claim=gone", 1)),
		"conflicting report": debugLine(migCleanupOK) + debugLine(strings.Replace(migCleanupOK, "source_key=removed", "source_key=left", 1)),
	} {
		got := DescribeMigrateCleanup(output, "a", "b")
		if !strings.Contains(got, "不知道") && !strings.Contains(got, "讀不到") || strings.Contains(got, "已釋放") || strings.Contains(got, "已收乾淨") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// The recovered rescue text no longer promises a release it cannot see.
func TestMigrateRescueRecoveredTextDoesNotPromiseARelease(t *testing.T) {
	recovered, _, _ := ParseMigrateRescue(debugLine(migRescueOK))
	got := recovered.Describe("a", "b")
	if !strings.Contains(got, "已回復") || strings.Contains(got, "已釋放") || !strings.Contains(got, "PILOT_MIGRATE_CLEANUP") {
		t.Errorf("recovered text: %q", got)
	}
}

func TestReadMigrateResultSeparatesNoReportFromAnUnreadableOne(t *testing.T) {
	if _, _, found, err := ReadMigrateResult(observationOutput()); found || err != nil {
		t.Errorf("no report: found %v err %v", found, err)
	}
	line := "PILOT_MIGRATE_RESULT outcome=migrated source=a target=b version=4.14.1 agents_switched=1 agents_pending=0"
	result, agents, found, err := ReadMigrateResult(debugLine("PILOT_MIGRATE_AGENT host=w1 outcome=switched") + debugLine(line))
	if err != nil || !found || result.Target != "b" || len(agents) != 1 || agents[0].Outcome != MigrateAgentSwitched {
		t.Errorf("a report: %+v %+v found %v err %v", result, agents, found, err)
	}
	if _, _, found, err := ReadMigrateResult(debugLine(strings.Replace(line, "target=b", "target="+ansible.MaskPlaceholder, 1))); found {
		t.Error("a masked report was read")
	} else {
		requireMaskedRefusal(t, "masked result", err)
	}
	if _, _, found, err := ReadMigrateResult(debugLine(strings.Replace(line, "outcome=migrated", "outcome=done", 1))); found || err == nil {
		t.Errorf("an undefined outcome: found %v err %v", found, err)
	}
}

func TestMigrateAgentOutcomeUnknownIsNeverASuccess(t *testing.T) {
	agents, err := ParseMigrateAgents(debugLine("PILOT_MIGRATE_AGENT host=w1 outcome=unknown") + debugLine("PILOT_MIGRATE_AGENT host=w2 outcome=switched"))
	if err != nil || len(agents) != 2 || agents[0].Outcome != MigrateAgentUnknown {
		t.Fatalf("agents %+v err %v", agents, err)
	}
	good := MigrateResult{Outcome: MigrateOutcomeMigrated, Source: "a", Target: "b", Version: "4.14.1", AgentsSwitched: 1}
	if err := JudgeMigrateResult(good, agents, "a", "b", "4.14.1"); err == nil || !strings.Contains(err.Error(), "w1") {
		t.Errorf("an agent whose switch was never proven must not be a success: %v", err)
	}
	if err := JudgeMigrateResult(good, agents[1:], "a", "b", "4.14.1"); err != nil {
		t.Errorf("the passing twin: %v", err)
	}
	if _, err := ParseMigrateAgents(debugLine("PILOT_MIGRATE_AGENT host=w1 outcome=" + ansible.MaskPlaceholder)); err == nil {
		t.Error("a masked agent line was read")
	}
}

// The real captures of the report task with claims and journals the rescue kept (ansible-core 2.19.2 and 2.22.1), and
// the masked shape 2.22.1 prints when a vault value is `kept` (placeholder and made-up values only). A kept journal is
// read as kept, never as "na" or gone, and its sentence says the journal is still there.
func TestParseMigrateCleanupReadsTheKeptCaptures(t *testing.T) {
	want := MigrateCleanup{"removed", "removed", "kept", "kept", "kept", "kept"}
	for _, name := range []string{"ansible-2.19-migrate-cleanup-kept-marker.txt", "ansible-2.22-migrate-cleanup-kept-marker.txt"} {
		got, found, err := ParseMigrateCleanup(manifest(t, name))
		if err != nil || !found || got != want {
			t.Errorf("%s: got %+v found %v err %v, want %+v", name, got, found, err, want)
			continue
		}
		text := got.Describe("a", "b")
		for _, forbidden := range []string{"沒有殘留", "已清除", "已釋放", "收乾淨"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s: %q says %q", name, text, forbidden)
			}
		}
		if !strings.Contains(text, "journal 依 rescue 的決定保留在 a、b") {
			t.Errorf("%s: %q does not say the journals are still there", name, text)
		}
	}
	got, found, err := ParseMigrateCleanup(manifest(t, "ansible-2.22-masked-migrate-cleanup-kept-value.txt"))
	if found {
		t.Errorf("a masked kept report was read as %+v", got)
	}
	requireMaskedRefusal(t, "masked kept report", err)
}
