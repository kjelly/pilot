package spec

import (
	"os"
	"strings"
	"testing"
)

// TestRegression_ResticBackupSpec locks the declarative contract of the
// cross-cutting S3-backed restic backup role.
func TestRegression_ResticBackupSpec(t *testing.T) {
	const specPath = "../../docs/verification/restic-backup.md"
	s, err := Parse(specPath)
	if err != nil {
		t.Fatalf("parse %s: %v", specPath, err)
	}

	wantIDs := []string{"C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11", "C12", "C13"}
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
		case "ok", "normal", "reasonable", "sufficient", "合理", "正常", "足夠":
			t.Errorf("row %s uses vague expected %q", row.ID, row.Expected)
		}
	}

	for _, id := range wantIDs {
		if id == "C3" {
			continue
		}
		if expected[id] != "0" {
			t.Errorf("%s expected must be rc-based 0, got %q", id, expected[id])
		}
	}
	if expected["C3"] != "600" || strings.HasPrefix(expected["C3"], "~") || strings.HasPrefix(expected["C3"], "0") {
		t.Errorf("C3 expected must be bare numeric mode 600, got %q", expected["C3"])
	}
	for _, row := range s.Rows {
		if strings.EqualFold(strings.TrimSpace(row.Expected), "~active") {
			t.Errorf("row %s uses ~active (matches inactive); use rc-based systemctl is-active", row.ID)
		}
	}

	for _, id := range []string{"C4", "C5", "C6"} {
		if !strings.Contains(cmd[id], ". /etc/pilot/restic-env") {
			t.Errorf("%s must source /etc/pilot/restic-env before invoking restic, got %q", id, cmd[id])
		}
	}
	if !strings.Contains(cmd["C4"], "restic snapshots") {
		t.Errorf("C4 must check restic snapshots succeeds, got %q", cmd["C4"])
	}
	for _, id := range []string{"C5", "C6"} {
		if !strings.Contains(cmd[id], "--retry-lock 120s") {
			t.Errorf("%s must wait safely for concurrent shared-repository access, got %q", id, cmd[id])
		}
	}
	if !strings.Contains(cmd["C6"], "restic check") {
		t.Errorf("C6 must run restic check, got %q", cmd["C6"])
	}
	// v1.7 (issue #473, PR 2): per-host repositories. C13 proves the credential is
	// limited to its own prefix by probing a sibling path nobody owns.
	if !strings.Contains(cmd["C13"], ". /etc/pilot/restic-env") ||
		!strings.Contains(cmd["C13"], "-isolation-probe") ||
		!strings.Contains(cmd["C13"], "Access Denied") {
		t.Errorf("C13 must source the env file and expect Access Denied on the sibling probe path, got %q", cmd["C13"])
	}
	if !strings.Contains(cmd["C10"], "s3-backup-server") {
		t.Errorf("C10 must reference the site-independent s3-backup-server alias, got %q", cmd["C10"])
	}
	// v1.6 (issue #473): the client script must not forget or prune; it pins the
	// snapshot host name; the timer rows compare the declared intent with the
	// real state in both directions and only enforce snapshots when scheduled.
	if !strings.Contains(cmd["C7"], "forget|prune") || !strings.Contains(cmd["C7"], "test -f") {
		t.Errorf("C7 must check that the client script has no forget/prune (and that the script exists), got %q", cmd["C7"])
	}
	if !strings.Contains(cmd["C11"], "restic backup") || !strings.Contains(cmd["C11"], "--host") {
		t.Errorf("C11 must check that the backup command pins --host, got %q", cmd["C11"])
	}
	if !strings.Contains(cmd["C12"], "restic-backup.service") {
		t.Errorf("C12 must check the service unit exists, got %q", cmd["C12"])
	}
	for _, id := range []string{"C5", "C6", "C8", "C9"} {
		if !strings.Contains(cmd[id], "RESTIC_TIMER_ENABLED") {
			t.Errorf("%s must depend on the declared timer intent (RESTIC_TIMER_ENABLED), got %q", id, cmd[id])
		}
	}
	// A negative assertion must never be derived from a failed query: C8/C9 read
	// the state with `systemctl show --value` (rc 0 for every state, so a non-zero
	// rc is an error) and say "unknown" (2) for anything else. The behavior is
	// executed in restic_backup_timer_rows_test.go; this locks the shape.
	for id, prop := range map[string]string{"C8": "--property=UnitFileState", "C9": "--property=ActiveState"} {
		if !strings.Contains(cmd[id], "systemctl show "+prop) || !strings.Contains(cmd[id], "--value") {
			t.Errorf("%s must read the state with `systemctl show %s --value`, got %q", id, prop, cmd[id])
		}
		for _, banned := range []string{"is-enabled", "is-active", "$((1 -"} {
			if strings.Contains(cmd[id], banned) {
				t.Errorf("%s must not contain %q (a failed query would read as 'not enabled/active' and be inverted into a pass), got %q", id, banned, cmd[id])
			}
		}
	}
	for _, id := range []string{"C5", "C6", "C8", "C9"} {
		if !strings.Contains(cmd[id], `case "${RESTIC_TIMER_ENABLED-false}" in`) {
			t.Errorf("%s must switch on the intent value with a case (an intent that is not true/false is 2, never 0), got %q", id, cmd[id])
		}
		if strings.Contains(cmd[id], "RESTIC_TIMER_ENABLED:-") || strings.Contains(cmd[id], `!= true`) {
			t.Errorf("%s must not treat every intent other than true as false, got %q", id, cmd[id])
		}
	}

	findings := Lint(s)
	if HasErrors(findings) {
		t.Errorf("Lint produced errors:\n%s", joinFindings(findings))
	}
	pb, err := Generate(s, GenerateOptions{IncludeRaw: true})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	covered := map[string]bool{}
	for _, task := range pb.Tasks {
		for _, id := range task.SourceIDs {
			covered[id] = true
		}
	}
	for _, id := range wantIDs {
		if !covered[id] {
			t.Errorf("spec row %s is not covered by any generated task", id)
		}
	}

	playbookRaw, err := os.ReadFile("../../playbooks/apply/restic-backup-apply.yml")
	if err != nil {
		t.Fatalf("read restic-backup-apply.yml: %v", err)
	}
	apply := string(playbookRaw)
	for _, secret := range []string{"restic_aws_access_key_id", "restic_aws_secret_access_key", "restic_password"} {
		if strings.Contains(apply, secret+": \"\"") || strings.Contains(apply, secret+": ''") {
			t.Errorf("playbook must not default %s to an empty string", secret)
		}
	}
	for _, want := range []string{
		"restic_aws_access_key_id is defined and restic_aws_access_key_id | length > 0",
		"restic_password is defined and restic_password | length > 0",
		"Gate: backup destination must be resolvable",
		// Defaulted in pre_tasks, not play vars:, so group_vars/host_vars win.
		`restic_backup_paths: "{{ restic_backup_paths | default(['/etc']) }}"`,
		"restic_backup_paths | join",
		`restic_backup_timer_persistent: "{{ restic_backup_timer_persistent | default(false) }}"`,
		`restic_backup_randomized_delay: "{{ restic_backup_randomized_delay | default('1h') }}"`,
		"RandomizedDelaySec={{ restic_backup_randomized_delay }}",
		"restic backup --retry-lock \"${RESTIC_LOCK_RETRY}\"",
		"--retry-lock \"${RESTIC_LOCK_RETRY}\"",
		// v1.6: the snapshot host name is the lower-cased inventory name, which is
		// also what the maintainer's `forget --host` uses.
		"--host {{ inventory_hostname | lower | quote }}",
		// #360: every env value is shell-quoted with the quote filter.
		"export RESTIC_PASSWORD={{ restic_password | quote }}",
		"export AWS_SECRET_ACCESS_KEY={{ restic_aws_secret_access_key | quote }}",
		"export RESTIC_TIMER_ENABLED=",
		"Gate: restic_backup_timer_enabled must be a boolean when it is set",
		"WARN(restic_no_maintainer)",
		"WARN(restic_legacy_timer_untouched)",
	} {
		if !strings.Contains(apply, want) {
			t.Errorf("restic-backup-apply.yml missing %q", want)
		}
	}
	if strings.Contains(apply, "Run one backup now if needed") ||
		strings.Contains(apply, "name: restic-backup.service\n            state: started") {
		t.Fatal("apply must not synchronously start restic-backup.service")
	}
	// The client no longer retains or prunes (issue #473): neither command in the
	// script, nor the retention values in the env file.
	for _, forbidden := range []string{"restic forget", "--prune", "RESTIC_RETENTION_", "--keep-daily"} {
		for _, line := range strings.Split(apply, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "export RESTIC_BACKUP_PATHS") {
				continue
			}
			if strings.Contains(trimmed, forbidden) {
				t.Errorf("restic-backup-apply.yml must not contain %q outside comments: %q", forbidden, trimmed)
			}
		}
	}
	// #360: no env value may be wrapped in single quotes around a raw Jinja
	// expression any more.
	for _, line := range strings.Split(apply, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "export ") && strings.Contains(line, "='{{") {
			t.Errorf("env value written between single quotes (breaks on a quote, #360): %q", strings.TrimSpace(line))
		}
	}
	// "unset" and an explicit false differ, so the timer variable is never defaulted.
	if strings.Contains(apply, `restic_backup_timer_enabled: "{{ restic_backup_timer_enabled | default`) {
		t.Error("restic_backup_timer_enabled must not be defaulted: unset (leave the timer alone) differs from false (remove it)")
	}
}
