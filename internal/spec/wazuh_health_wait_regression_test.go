package spec

import (
	"regexp"
	"strconv"
	"testing"
	"time"
)

// kjelly/pilot#579 (class fixed-wait-shorter-than-the-work-it-supervises, the second occurrence after #576).
//
// wazuh-transaction.py and wazuh-manager-migrate.py wait for a recovering stack with one rule, written once as a block
// that is byte-identical in both files (each helper is delivered to the host on its own): the deadline moves forward while
// the indexer's shards show progress, the wait fails after HEALTH_STALL_SECONDS without it and ends at
// HEALTH_CEILING_SECONDS in all. The behavior, the sameness of the two copies and the guard against a second hand-rolled
// health wait are locked by testdata/wazuh_health_wait_test.py; this file runs it and locks the one relation Python cannot
// see: the ceiling against the --timeout defaults of the two hotfix commands that run these waits inside one ansible call.

// TestWazuhHealthWaitControls runs the Python controls: the rule on both copies, the copies being one, the guard.
func TestWazuhHealthWaitControls(t *testing.T) {
	runWazuhHarness(t, "testdata/wazuh_health_wait_test.py", "Wazuh progress-based health wait controls")
}

const (
	upgradeHotfixSource = "../../cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go"
	migrateHotfixSource = "../../cmd/pilot/cmd/hotfix_wazuh_manager_migrate.go"

	// What one apply call does besides waiting, on the small data set of the #576 drills (an 8.7 GiB manager): the arm of
	// docs/evidence/wazuh-manager/issue-576.md that ran two full 1200 s waits took 2890 s, so 490 s is everything else
	// (the cold backup, the image load, the restore, the verification). A production manager holds more, hence the headroom.
	healthWaitRestSeconds = 490
	// Less headroom than this on top of the waits and the rest is not a ceiling, it is the time of a good day. 3h leaves 3110 s.
	healthWaitMinHeadroomSeconds = 1800
)

// healthWaitBudget is the longest an apply call can legitimately run: `waits` full waits at the ceiling, the rest of the
// work, and the headroom.
func healthWaitBudget(ceilingSeconds, waits, restSeconds, headroomSeconds int) time.Duration {
	return time.Duration(waits*ceilingSeconds+restSeconds+headroomSeconds) * time.Second
}

func goDurationConst(t *testing.T, source, name string) time.Duration {
	t.Helper()
	m := regexp.MustCompile(`(?m)^const ` + regexp.QuoteMeta(name) + ` = "([^"]+)"$`).FindStringSubmatch(source)
	if m == nil {
		t.Fatalf("no string constant %s", name)
	}
	d, err := time.ParseDuration(m[1])
	if err != nil {
		t.Fatalf("%s = %q is not a Go duration: %v", name, m[1], err)
	}
	return d
}

func helperSeconds(t *testing.T, source, name string) int {
	t.Helper()
	n, err := strconv.Atoi(pyConst(t, source, name))
	if err != nil {
		t.Fatalf("%s is not an integer constant: %v", name, err)
	}
	return n
}

// TestRegression_HealthWaitCeilingFitsTheHotfixTimeouts locks the one relation between the waits and the commands that
// run them. Without it, raising HEALTH_CEILING_SECONDS (or lowering a default) silently lets ansible-playbook be killed
// in the middle of a coordinator transaction, which is what the generous default exists to prevent.
func TestRegression_HealthWaitCeilingFitsTheHotfixTimeouts(t *testing.T) {
	tx := readHotfixFile(t, wazuhTxPath)
	helper := readHotfixFile(t, migrateHelperPath)
	ceiling := helperSeconds(t, tx, "HEALTH_CEILING_SECONDS")
	stall := helperSeconds(t, tx, "HEALTH_STALL_SECONDS")
	if got := helperSeconds(t, helper, "HEALTH_CEILING_SECONDS"); got != ceiling {
		t.Errorf("the migration helper's ceiling is %d s, the coordinator's is %d s", got, ceiling)
	}
	if got := helperSeconds(t, helper, "HEALTH_STALL_SECONDS"); got != stall {
		t.Errorf("the migration helper's stall window is %d s, the coordinator's is %d s", got, stall)
	}
	if stall < 1200 {
		// The stall window is the budget the wait had before #579 (and the one #576 had just raised to): a shorter window would
		// make a wait without progress give up earlier than it ever did, which is the regression #576 fixed.
		t.Errorf("HEALTH_STALL_SECONDS = %d: a wait without progress must not end before the former fixed budget of 1200 s", stall)
	}
	if stall >= ceiling {
		t.Errorf("HEALTH_STALL_SECONDS = %d is not below HEALTH_CEILING_SECONDS = %d: the ceiling could never be reached by progress", stall, ceiling)
	}

	// pilot hotfix wazuh-manager-upgrade: one apply call waits for the stack twice at most (after the switch, and after the
	// rollback that follows a failed switch).
	upgrade := goDurationConst(t, readHotfixFile(t, upgradeHotfixSource), "hotfixMgrUpDefaultTimeout")
	need := healthWaitBudget(ceiling, 2, healthWaitRestSeconds, healthWaitMinHeadroomSeconds)
	if upgrade < need {
		t.Errorf("hotfixMgrUpDefaultTimeout = %s is below %s: 2 x HEALTH_CEILING_SECONDS (%d s) + %d s for the rest of the work + %d s of headroom; "+
			"ansible-playbook would be killed in the middle of the transaction", upgrade, need, ceiling, healthWaitRestSeconds, healthWaitMinHeadroomSeconds)
	}

	// pilot hotfix wazuh-manager-migrate: the longest failing path of its one apply call waits for the restored stack to
	// start (start_target, at most the ceiling), then its rescue waits for the source indexer (at most the ceiling) and for
	// the manager to answer (the stall window; there are no shards to follow). The rest is not measured here: 1800 s is the
	// same headroom, not a measurement of the migration itself (that depends on the data and is the operator's to size).
	migrate := goDurationConst(t, readHotfixFile(t, migrateHotfixSource), "hotfixMigrateDefaultTimeout")
	worst := time.Duration(2*ceiling+stall+healthWaitMinHeadroomSeconds) * time.Second
	if migrate < worst {
		t.Errorf("hotfixMigrateDefaultTimeout = %s is below %s: the waits of its longest failing path (2 x %d s + %d s) + %d s of headroom",
			migrate, worst, ceiling, stall, healthWaitMinHeadroomSeconds)
	}
}

// TestHealthWaitBudgetFires gives the relation a side that fails (section 5.12): 2h with a one hour ceiling does not fit,
// 3h does, and a ceiling that grows past the default is caught.
func TestHealthWaitBudgetFires(t *testing.T) {
	for _, c := range []struct {
		name                      string
		timeout                   time.Duration
		ceiling, waits, rest, gap int
		fits                      bool
	}{
		{"the former 2h default with the 3600 s ceiling", 2 * time.Hour, 3600, 2, healthWaitRestSeconds, healthWaitMinHeadroomSeconds, false},
		{"the 3h default with the 3600 s ceiling", 3 * time.Hour, 3600, 2, healthWaitRestSeconds, healthWaitMinHeadroomSeconds, true},
		{"the 3h default once the ceiling grows to 5400 s", 3 * time.Hour, 5400, 2, healthWaitRestSeconds, healthWaitMinHeadroomSeconds, false},
		{"the 3h default with the stall-only (1200 s) ceiling", 3 * time.Hour, 1200, 2, healthWaitRestSeconds, healthWaitMinHeadroomSeconds, true},
		{"a single wait, 2h", 2 * time.Hour, 3600, 1, healthWaitRestSeconds, healthWaitMinHeadroomSeconds, true},
	} {
		if got := c.timeout >= healthWaitBudget(c.ceiling, c.waits, c.rest, c.gap); got != c.fits {
			t.Errorf("%s: fits = %v, want %v (budget %s)", c.name, got, c.fits, healthWaitBudget(c.ceiling, c.waits, c.rest, c.gap))
		}
	}
	if got := goDurationConst(t, "const hotfixMgrUpDefaultTimeout = \"3h\"\n", "hotfixMgrUpDefaultTimeout"); got != 3*time.Hour {
		t.Errorf("goDurationConst read %s from a 3h constant", got)
	}
}
