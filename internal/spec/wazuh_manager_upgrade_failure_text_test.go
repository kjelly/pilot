package spec

import (
	"regexp"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/hotfix"
)

// A failed `pilot hotfix wazuh-manager-upgrade` apply says "the old stack is back" or "recovery failed too" only when the
// coordinator's refusal says it (kjelly/pilot#576). The coordinator and the hotfix are separate programs, so the two words
// they agree on are checked against the coordinator's own source: a wording change on either side fails here instead of turning
// a failed recovery into the neutral message (or worse, into a claim of success).

var (
	coordinatorOuterRecovered = regexp.MustCompile(`raise Refused\('(central upgrade failed; [^']*)'\) from failure`)
	coordinatorOuterFailed    = regexp.MustCompile(`raise Refused\('(central upgrade failed [^']*)'\) from recovery`)
)

// coordinatorFailureOuters is the two outer texts Central.execute raises after a failed upgrade: its recovered end and its
// failed-recovery end. Empty strings mean the source no longer has that shape.
func coordinatorFailureOuters(source string) (recovered, failed string) {
	if m := coordinatorOuterRecovered.FindStringSubmatch(source); m != nil {
		recovered = m[1]
	}
	if m := coordinatorOuterFailed.FindStringSubmatch(source); m != nil {
		failed = m[1]
	}
	return recovered, failed
}

func TestRegression_WazuhManagerUpgradeApplyFailureTextsAgree(t *testing.T) {
	source := readRepoFile(t, "playbooks/apply/files/wazuh-transaction.py")
	recovered, failed := coordinatorFailureOuters(source)
	if !strings.Contains(recovered, hotfix.CoordinatorRecoveredText) {
		t.Errorf("Central.execute's recovered refusal %q does not contain the hotfix's %q: a recovered stack would be reported as unproven",
			recovered, hotfix.CoordinatorRecoveredText)
	}
	if !strings.Contains(failed, hotfix.CoordinatorRecoveryFailedText) {
		t.Errorf("Central.execute's failed-recovery refusal %q does not contain the hotfix's %q: a failed recovery would be reported as unproven",
			failed, hotfix.CoordinatorRecoveryFailedText)
	}
	// The two never contain each other's marker (failure wins in ClassifyApplyRecovery, but a recovered text must not look failed).
	if strings.Contains(recovered, hotfix.CoordinatorRecoveryFailedText) || strings.Contains(failed, hotfix.CoordinatorRecoveredText) {
		t.Errorf("the recovered and failed-recovery refusals overlap: %q / %q", recovered, failed)
	}
	// What the hotfix classifies is the whole chain main() prints, the outer text first.
	for text, want := range map[string]hotfix.ApplyRecovery{
		"central refused: " + recovered + " | caused by: native failure": hotfix.RecoveryProven,
		"central refused: " + failed + " | caused by: native failure":    hotfix.RecoveryFailed,
	} {
		if got := hotfix.ClassifyApplyRecovery([]string{text}); got != want {
			t.Errorf("ClassifyApplyRecovery(%q) = %d, want %d", text, got, want)
		}
	}
}

func TestWazuhManagerUpgradeFailureTextParserFires(t *testing.T) {
	good := "raise Refused('central upgrade failed AND recovery failed; persistent journal retained') from recovery\n" +
		"raise Refused('central upgrade failed; previous images, data and availability recovered') from failure\n"
	recovered, failed := coordinatorFailureOuters(good)
	if !strings.Contains(recovered, hotfix.CoordinatorRecoveredText) || !strings.Contains(failed, hotfix.CoordinatorRecoveryFailedText) {
		t.Fatalf("the parser does not read the real shape: %q / %q", recovered, failed)
	}
	for name, drifted := range map[string]string{
		"recovered wording changed": strings.Replace(good, "previous images, data and availability recovered", "old stack restored", 1),
		"failed wording changed":    strings.Replace(good, "AND recovery failed", "and the rollback failed", 1),
		"raise shape changed":       strings.ReplaceAll(good, ") from ", ") # from "),
	} {
		recovered, failed := coordinatorFailureOuters(drifted)
		if strings.Contains(recovered, hotfix.CoordinatorRecoveredText) && strings.Contains(failed, hotfix.CoordinatorRecoveryFailedText) {
			t.Errorf("%s: the drift was not detected", name)
		}
	}
}
