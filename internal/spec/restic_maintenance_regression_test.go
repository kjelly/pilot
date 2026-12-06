package spec

import (
	"os"
	"strings"
	"testing"
)

// TestRegression_ResticMaintenanceSpec locks the declarative contract of the
// central retention/prune role (kjelly/pilot#473): the checklist rows, and the
// structural invariants of its apply and decommission playbooks. The
// behaviors (one forget per member with that member's own retention, the
// gates, the rescue, the real restic oracle) are in restic_retention_scope_test.go
// and restic_apply_rescue_test.go.
func TestRegression_ResticMaintenanceSpec(t *testing.T) {
	const specPath = "../../docs/verification/restic-maintenance.md"
	s, err := Parse(specPath)
	if err != nil {
		t.Fatalf("parse %s: %v", specPath, err)
	}

	wantIDs := []string{"C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10"}
	if len(s.Rows) != len(wantIDs) {
		t.Fatalf("rows=%d want=%d", len(s.Rows), len(wantIDs))
	}
	cmd := map[string]string{}
	expected := map[string]string{}
	for i, id := range wantIDs {
		if s.Rows[i].ID != id {
			t.Errorf("row[%d] id=%q want=%q", i, s.Rows[i].ID, id)
		}
	}
	for _, row := range s.Rows {
		cmd[row.ID] = row.Command
		expected[row.ID] = strings.TrimSpace(row.Expected)
		switch strings.ToLower(expected[row.ID]) {
		case "ok", "normal", "reasonable", "sufficient", "合理", "正常", "足夠", "~active":
			t.Errorf("row %s uses a vague or inactive-matching expected %q", row.ID, row.Expected)
		}
	}

	// C1 is the mode, C5 counts the single prune; every other row is rc-based.
	if expected["C1"] != "700" {
		t.Errorf("C1 expected must be the bare numeric mode 700, got %q", expected["C1"])
	}
	if expected["C5"] != "1" {
		t.Errorf("C5 expected must be exactly one prune (1), got %q", expected["C5"])
	}
	for _, id := range wantIDs {
		if id != "C1" && id != "C5" && expected[id] != "0" {
			t.Errorf("%s expected must be rc-based 0, got %q", id, expected[id])
		}
	}

	const script = "/usr/local/bin/pilot-restic-maintenance.sh"
	for _, id := range []string{"C1", "C2", "C3", "C4", "C5", "C6"} {
		if !strings.Contains(cmd[id], script) {
			t.Errorf("%s must inspect %s, got %q", id, script, cmd[id])
		}
	}
	// The scope rows must ignore comments (a comment mentioning a command must
	// neither satisfy nor trip them) and must not pass for a missing script.
	for _, id := range []string{"C3", "C4", "C5", "C6"} {
		if !strings.Contains(cmd[id], "grep -vE '^[[:space:]]*#'") {
			t.Errorf("%s must exclude comment lines, got %q", id, cmd[id])
		}
	}
	for _, id := range []string{"C4", "C6"} {
		if !strings.Contains(cmd[id], "test -f "+script+" &&") {
			t.Errorf("%s is a negative check and must not pass when the script is missing, got %q", id, cmd[id])
		}
	}
	if !strings.Contains(cmd["C3"], "restic forget") || !strings.Contains(cmd["C3"], "--host") {
		t.Errorf("C3 must require a forget with --host, got %q", cmd["C3"])
	}
	if !strings.Contains(cmd["C6"], "--prune") {
		t.Errorf("C6 must forbid the --prune flag, got %q", cmd["C6"])
	}
	if !strings.Contains(cmd["C9"], "RESTIC_MAINTENANCE_DRY_RUN=1") || !strings.Contains(cmd["C9"], script) {
		t.Errorf("C9 must run the script in dry-run mode, got %q", cmd["C9"])
	}
	for _, id := range []string{"C7", "C8"} {
		if !strings.Contains(cmd[id], "restic-maintenance.timer") {
			t.Errorf("%s must check restic-maintenance.timer, got %q", id, cmd[id])
		}
	}
	if !strings.Contains(cmd["C10"], "/etc/pilot/restic-env") {
		t.Errorf("C10 must check the restic-backup env file, got %q", cmd["C10"])
	}

	if findings := Lint(s); HasErrors(findings) {
		t.Errorf("Lint produced errors:\n%s", joinFindings(findings))
	}

	apply := mustReadResticFile(t, "../../playbooks/apply/restic-maintenance-apply.yml")
	for _, want := range []string{
		// Gates
		"FATAL(restic_maintainer_not_member)",
		"FATAL(restic_multiple_maintainers)",
		// One maintainer per repository (kjelly/pilot#473 PR 2): the gate counts only
		// the maintainers among the hosts that share THIS host's repository.
		"restic_maintenance_members | intersect(groups.get('restic-maintainer', [])) | length == 1",
		"file: tasks/restic-repositories.yml",
		// One forget per member, scoped by the lower-cased inventory name, then one prune.
		"restic forget --retry-lock",
		"--host {{ rule.host | lower | quote }}",
		"restic prune --retry-lock",
		"RESTIC_MAINTENANCE_DRY_RUN",
		// A from-scratch --check preview ends for the host instead of failing (AGENTS.md §4.0/§4.5).
		"ansible.builtin.meta: end_host",
		// Reuses restic-backup's env file; owns no secret of its own.
		". {{ restic_env_path }}",
		// Retention defaults, per member.
		"hostvars[item].restic_retention_daily | default(7)",
		"hostvars[item].restic_retention_weekly | default(4)",
		"hostvars[item].restic_retention_monthly | default(6)",
		// Row tags
		"tags: [C1, C2, C3, C4, C5, C6]",
		"tags: [C7, C8]",
	} {
		if !strings.Contains(apply, want) {
			t.Errorf("restic-maintenance-apply.yml missing %q", want)
		}
	}
	for _, forbidden := range []string{"restic_password", "restic_aws_secret_access_key", "--prune"} {
		for _, line := range strings.Split(apply, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if strings.Contains(line, forbidden) {
				t.Errorf("restic-maintenance-apply.yml must not contain %q outside comments: %q", forbidden, strings.TrimSpace(line))
			}
		}
	}
	// apply installs; it never runs the maintenance itself.
	if strings.Contains(apply, "name: restic-maintenance.service\n            state: started") {
		t.Error("apply must not start restic-maintenance.service")
	}

	decom := mustReadResticFile(t, "../../playbooks/decommission/restic-maintenance-decommission.yml")
	for _, want := range []string{
		"PILOT_COMPONENT_DECOMMISSIONED",
		"restic-maintenance.timer",
		"Gate: stage must match this host's inventory environment group",
	} {
		if !strings.Contains(decom, want) {
			t.Errorf("restic-maintenance-decommission.yml missing %q", want)
		}
	}
	for _, forbidden := range []string{"restic forget", "restic prune", "restic-env"} {
		for _, line := range strings.Split(decom, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if strings.Contains(line, forbidden) {
				t.Errorf("the decommission must never touch the repository or the restic-backup env file: %q", strings.TrimSpace(line))
			}
		}
	}

	contract := mustReadResticFile(t, "../../contracts/restic-maintenance.yaml")
	for _, want := range []string{
		"role: restic-maintainer",
		// One maintainer per repository, so several hosts may be maintainers when
		// they keep different repositories (#473 PR 2, decision D7).
		"hostCardinality: one-or-more",
		"{component: restic-backup, required: true, relation: sameHosts}",
		"decommission: playbooks/decommission/restic-maintenance-decommission.yml",
	} {
		if !strings.Contains(contract, want) {
			t.Errorf("contracts/restic-maintenance.yaml missing %q", want)
		}
	}
}

func mustReadResticFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}
