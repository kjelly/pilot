package spec

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A claim that fails on only one of the two hosts (class claim-recorded-by-a-task-another-hosts-failure-can-skip).
// The move play is any_errors_fatal and both hosts take a host-wide Wazuh writer claim in one task. When the claim
// fails on one host the play ends at the end of that task, and the host that already holds its claim goes straight to
// the rescue without running anything that comes after the task. The claim used to be recorded (migrate_writer_claimed)
// by a LATER task, so that host's real writer-active.json was reported as "no claim" and never released.
//
// These scenarios run the production claim, record and fail tasks (taken out of the real playbook by name) under a
// real ansible-playbook, then the production rescue and always sections. The fake coordinator keeps a claim file per
// host, so "was it released" is read from what a host still holds, not from a log line the playbook could write itself.

func claimTasks(t *testing.T) []any {
	t.Helper()
	return []any{
		bkTask(t, "Claim the host-wide Wazuh writer"),
		bkTask(t, "Record this play's successful writer claim"),
		bkTask(t, "Fail the run on a host whose writer claim could not be taken"),
	}
}

// claimScenario runs the production claim, record, fail and stop-source tasks, then the production rescue and always.
func claimScenario(t *testing.T, refused map[string]string) rescueRun {
	t.Helper()
	return runRescueScenario(t, rescueScenario{
		Marker: "absent", RealClaims: true, ClaimRefused: refused, Tasks: append(claimTasks(t), bkTask(t, "Stop the source stack")),
		Confirmed: "4.14.1", ObservedVersion: "4.14.1", Images: "wazuh/wazuh-manager:4.14.1",
	})
}

func cleanupLine(out string) map[string]string {
	m := regexp.MustCompile(`PILOT_MIGRATE_CLEANUP ([^"\\]*)`).FindStringSubmatch(out)
	fields := map[string]string{}
	if m != nil {
		for _, f := range strings.Fields(m[1]) {
			if k, v, ok := strings.Cut(f, "="); ok {
				fields[k] = v
			}
		}
	}
	return fields
}

func (r rescueRun) hostCalls(host, action string) int {
	n := 0
	for _, e := range r.HostEvents {
		if e == host+" "+action {
			n++
		}
	}
	return n
}

// wantNamedFailure asserts the run failed on the host with the helper's own reason, not just somewhere.
func wantNamedFailure(t *testing.T, r rescueRun, host, reason string) {
	t.Helper()
	re := regexp.MustCompile(`fatal: \[` + host + `\]: FAILED! => [^\n]*writer claim could not be taken on ` + host + `[^\n]*` + regexp.QuoteMeta(reason))
	if !re.MatchString(r.Out) {
		t.Errorf("the run must fail on %s naming the helper's reason %q:\n%s", host, reason, r.Out)
	}
}

const (
	claimRefusedA = "another Wazuh writer owns this host; inspect and explicitly resume if interrupted"
	claimRefusedB = "unfinished component journal prevents a new Wazuh writer"
)

// The control: both claims succeed, the stack move starts, and the run ends clean with both claims gone.
func TestRegression_WazuhManagerMigrateClaimsOnBothHostsAreTakenAndReleased(t *testing.T) {
	r := claimScenario(t, nil)
	if r.RC != 0 || r.Marker != nil {
		t.Fatalf("rc %d, rescue %v:\n%s", r.RC, r.Marker, r.Out)
	}
	if r.count("stop-source") != 1 {
		t.Errorf("the move did not go past the claims: %v", r.Events)
	}
	for _, h := range []string{rescueSource, rescueTarget} {
		if r.hostCalls(h, "writer-claim") != 1 || r.hostCalls(h, "writer-release") != 1 {
			t.Errorf("%s: want one claim and one release: %v", h, r.HostEvents)
		}
	}
	if len(r.Claims) != 0 {
		t.Errorf("a claim leaked: %v", r.Claims)
	}
	if c := cleanupLine(r.Out); c["source_claim"] != "released" || c["target_claim"] != "released" {
		t.Errorf("PILOT_MIGRATE_CLEANUP %v\n%s", c, r.Out)
	}
}

// Only the target's claim fails: the source's real claim is released, nothing is released on the target (it never held
// one), the run fails naming the target and the helper's reason, and nothing was stopped.
func TestRegression_WazuhManagerMigrateATargetClaimFailureReleasesTheSourceClaim(t *testing.T) {
	r := claimScenario(t, map[string]string{rescueTarget: claimRefusedA})
	if r.RC == 0 {
		t.Fatalf("a refused claim must fail the run:\n%s", r.Out)
	}
	wantNamedFailure(t, r, rescueTarget, claimRefusedA)
	if r.count("stop-source") != 0 {
		t.Errorf("the migration went on after a refused claim: %v", r.Events)
	}
	if r.hostCalls(rescueSource, "writer-release") != 1 || r.hostCalls(rescueTarget, "writer-release") != 0 {
		t.Errorf("only the host that held a claim may be released: %v", r.HostEvents)
	}
	if len(r.Claims) != 0 {
		t.Errorf("a claim file is still held on %v, the source's claim was not released", r.Claims)
	}
	if c := cleanupLine(r.Out); c["source_claim"] != "released" || c["target_claim"] != "na" {
		t.Errorf("PILOT_MIGRATE_CLEANUP %v, want source released and target na\n%s", c, r.Out)
	}
	// Only the source held a claim, so only the source's recovery step applies (the runbook says the same).
	wantMarker(t, r, map[string]string{"cutover": "no", "target_stopped": "na", "source_resumed": "yes", "target_cleaned": "na", "claims_kept": "no"})
}

// The mirror image: only the source's claim fails, and the target's claim is the one that is released.
func TestRegression_WazuhManagerMigrateASourceClaimFailureReleasesTheTargetClaim(t *testing.T) {
	r := claimScenario(t, map[string]string{rescueSource: claimRefusedB})
	if r.RC == 0 {
		t.Fatalf("a refused claim must fail the run:\n%s", r.Out)
	}
	wantNamedFailure(t, r, rescueSource, claimRefusedB)
	if r.count("stop-source") != 0 {
		t.Errorf("the migration went on after a refused claim: %v", r.Events)
	}
	if r.hostCalls(rescueTarget, "writer-release") != 1 || r.hostCalls(rescueSource, "writer-release") != 0 {
		t.Errorf("only the host that held a claim may be released: %v", r.HostEvents)
	}
	if len(r.Claims) != 0 {
		t.Errorf("a claim file is still held on %v, the target's claim was not released", r.Claims)
	}
	if c := cleanupLine(r.Out); c["target_claim"] != "released" || c["source_claim"] != "na" {
		t.Errorf("PILOT_MIGRATE_CLEANUP %v, want target released and source na\n%s", c, r.Out)
	}
	wantMarker(t, r, map[string]string{"cutover": "no", "target_stopped": "yes", "source_resumed": "na", "target_cleaned": "yes", "claims_kept": "no"})
}

// Both claims fail: nothing is released (neither host holds one), both failures name their host, and the run fails.
func TestRegression_WazuhManagerMigrateWhenNeitherClaimIsTakenNothingIsReleased(t *testing.T) {
	r := claimScenario(t, map[string]string{rescueSource: claimRefusedA, rescueTarget: claimRefusedB})
	if r.RC == 0 {
		t.Fatalf("a refused claim must fail the run:\n%s", r.Out)
	}
	wantNamedFailure(t, r, rescueSource, claimRefusedA)
	wantNamedFailure(t, r, rescueTarget, claimRefusedB)
	if r.count("writer-release") != 0 || r.count("stop-source") != 0 || len(r.Claims) != 0 {
		t.Errorf("events %v claims %v", r.HostEvents, r.Claims)
	}
	if c := cleanupLine(r.Out); c["source_claim"] != "na" || c["target_claim"] != "na" {
		t.Errorf("PILOT_MIGRATE_CLEANUP %v, want both na\n%s", c, r.Out)
	}
	wantMarker(t, r, map[string]string{"cutover": "no", "target_stopped": "na", "source_resumed": "na", "target_cleaned": "na", "claims_kept": "no"})
}

// The tags: a tagged run that takes the claims takes the failure with it, and a tagged run that does not run the claim
// never fails on a claim it did not try. Both are read from the tags of the production tasks, which is what the
// --tags selection filters on.
func TestRegression_WazuhManagerMigrateClaimFailureTaskRunsWheneverTheClaimDoes(t *testing.T) {
	claim, fail, record := bkTask(t, "Claim the host-wide Wazuh writer"), bkTask(t, "Fail the run on a host whose writer claim"), bkTask(t, "Record this play's successful writer claim")
	tags := func(task map[string]any) []string {
		var out []string
		if raw, ok := task["tags"].([]any); ok {
			for _, v := range raw {
				out = append(out, v.(string))
			}
		}
		slices.Sort(out)
		return out
	}
	if !slices.Equal(tags(claim), tags(fail)) {
		t.Errorf("the claim runs under %v but the failure on it under %v", tags(claim), tags(fail))
	}
	if !slices.Equal(tags(record), []string{"always"}) {
		t.Errorf("the record must run under every selection (it is read by the always section): %v", tags(record))
	}
	if ie, _ := claim["ignore_errors"].(bool); !ie {
		t.Errorf("the claim must not fail the play by itself: a host that already holds its claim would skip the record")
	}
}

// A host that is gone when the claim is taken (reached over ssh to a closed port) is not a claim either: its result
// carries no return code and no failed key, so a record that only asked "did it succeed" would count it as a claim.
// The other host's real claim is neither released nor reported as "no claim": the rescue cannot read the source's
// cutover marker, so it does nothing and keeps the claim on purpose, and the bookkeeping report says kept.
func TestRegression_WazuhManagerMigrateAHostGoneAtTheClaimIsNotAClaimAndTheOtherClaimIsReportedKept(t *testing.T) {
	r := runBookkeeping(t, bkScenario{RealClaims: true, Unreachable: []string{bkSource}})
	if r.RC == 0 {
		t.Fatalf("a host that could not claim must fail the run:\n%s", r.Out)
	}
	if !regexp.MustCompile(`fatal: \[` + bkSource + `\]: FAILED! => [^\n]*writer claim could not be taken on ` + bkSource).MatchString(r.Out) {
		t.Errorf("the run must fail naming %s:\n%s", bkSource, r.Out)
	}
	if r.hostCalls(bkSource, "writer-claim") != 0 || r.hostCalls(bkTarget, "writer-claim") != 1 {
		t.Errorf("claims %v", r.HostEvents)
	}
	if r.count("finish-source") != 0 {
		t.Errorf("the move went on: %v", r.Events)
	}
	if !slices.Equal(r.Claims, []string{bkTarget}) {
		t.Errorf("the target's claim is kept (the source's cutover marker cannot be read), claims held: %v", r.Claims)
	}
	r.wantCleanup(t, map[string]string{"source_claim": "na", "target_claim": "kept"})
}
