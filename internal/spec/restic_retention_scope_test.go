package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Issue #473: with several hosts sharing one restic repository, the old backup
// script on EVERY host ran `restic forget --keep-* --prune` with no --host, so
// each host trimmed the snapshots of all the others with its own retention.
// Now the clients only add snapshots and the restic-maintainer host applies
// each member's own retention to that member's snapshots.

// resticMaintenanceOpts is a maintainer (localhost) sharing one repository with
// host-b. The env file restic-backup renders is stood in for by a seeded file.
func resticMaintenanceOpts(h *resticHarness) resticRunOpts {
	h.write("etc/pilot/restic-env", "export RESTIC_REPOSITORY=/nonexistent/repo\nexport RESTIC_LOCK_RETRY=1s\n", 0o600)
	return resticRunOpts{
		Playbook: "restic-maintenance-apply.yml",
		Groups: map[string][]string{
			"restic-backup":     {"localhost", "host-b"},
			"restic-maintainer": {"localhost"},
		},
		HostVars: map[string]map[string]any{
			"host-b": {"restic_retention_daily": 3, "restic_retention_weekly": 0, "restic_retention_monthly": 0},
		},
		FakeRestic: true,
	}
}

// commandLines returns the script's lines that are not comments or blank.
func commandLines(script string) []string {
	var out []string
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func TestRegression_ResticMaintenanceScriptScopesEveryForgetToItsMember(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	opts := resticMaintenanceOpts(h)
	opts.Groups["restic-backup"] = append(opts.Groups["restic-backup"], "Host-C")
	opts.HostVars["Host-C"] = map[string]any{"restic_retention_daily": 30, "restic_retention_weekly": 0, "restic_retention_monthly": 0}

	run := h.run(opts)
	if run.Failed() {
		t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	script, ok := h.read("usr/local/bin/pilot-restic-maintenance.sh")
	if !ok {
		t.Fatal("the maintenance script was not rendered")
	}
	if info, err := os.Stat(h.p("usr/local/bin/pilot-restic-maintenance.sh")); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("the script must be mode 0700, got %v %v", info, err)
	}

	var forgets, prunes []string
	lastForget, firstPrune := -1, -1
	for i, line := range commandLines(script) {
		switch {
		case strings.HasPrefix(line, "restic forget"):
			forgets = append(forgets, line)
			lastForget = i
			if !strings.Contains(line, "--host ") {
				t.Errorf("a forget without --host would trim every host: %q", line)
			}
		case strings.HasPrefix(line, "restic prune"):
			prunes = append(prunes, line)
			if firstPrune < 0 {
				firstPrune = i
			}
		}
		if strings.Contains(line, "--prune") {
			t.Errorf("forget must not carry --prune (one prune does it): %q", line)
		}
	}
	if len(prunes) != 1 || firstPrune < lastForget {
		t.Fatalf("want exactly one prune, after the last forget; got %d prunes\n%s", len(prunes), script)
	}
	// Every member's own retention, on that member's snapshots, with the
	// lower-cased inventory name that restic-backup records as --host.
	for _, want := range []string{
		"--host localhost --keep-daily 7 --keep-weekly 4 --keep-monthly 6",
		"--host host-b --keep-daily 3 --keep-weekly 0 --keep-monthly 0",
		"--host host-c --keep-daily 30 --keep-weekly 0 --keep-monthly 0",
	} {
		found := false
		for _, f := range forgets {
			if strings.Contains(f, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("no forget line with %q\n%s", want, script)
		}
	}
	if len(forgets) != 3 {
		t.Errorf("want one forget per member (3), got %d", len(forgets))
	}
	if !h.flag("restic-maintenance.timer", "enabled") || !h.flag("restic-maintenance.timer", "active") {
		t.Error("the maintenance timer must be installed, enabled and active")
	}
	if len(h.callsMatching("restic-maintenance.service", "start")) > 0 {
		t.Error("apply must not run the maintenance itself")
	}
	if again := h.run(opts); again.Failed() || again.anyChanged() {
		t.Fatalf("second apply: failed=%v changed=%v\n%s", again.Failed(), again.anyChanged(), again.Raw)
	}
}

func TestRegression_ResticMaintenanceGates(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		mutate   func(o *resticRunOpts)
		wantFail string
	}{
		{"a maintainer that is not a restic-backup member", func(o *resticRunOpts) {
			o.Groups["restic-backup"] = []string{"host-b"}
		}, "FATAL(restic_maintainer_not_member)"},
		{"two maintainers of the same repository, even when only one is run", func(o *resticRunOpts) {
			o.Groups["restic-backup"] = append(o.Groups["restic-backup"], "other-m")
			o.Groups["restic-maintainer"] = []string{"localhost", "other-m"}
		}, "FATAL(restic_multiple_maintainers)"},
		{"a retention that is not a number", func(o *resticRunOpts) {
			o.HostVars["host-b"]["restic_retention_daily"] = "abc"
		}, "host-b: restic_retention_daily/weekly/monthly must each be a non-negative integer"},
		{"a negative retention", func(o *resticRunOpts) {
			o.HostVars["host-b"]["restic_retention_daily"] = -1
		}, "host-b: restic_retention_daily/weekly/monthly must each be a non-negative integer"},
		{"a retention with no rule set", func(o *resticRunOpts) {
			o.HostVars["host-b"] = map[string]any{"restic_retention_daily": 0, "restic_retention_weekly": 0, "restic_retention_monthly": 0}
		}, "at least one must be greater than zero"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			opts := resticMaintenanceOpts(h)
			tc.mutate(&opts)
			run := h.run(opts)
			if !run.Failed() || !strings.Contains(run.failureMsg(), tc.wantFail) {
				t.Fatalf("want a failure containing %q, got failed=%v %q", tc.wantFail, run.Failed(), run.failureMsg())
			}
			if h.exists("usr/local/bin/pilot-restic-maintenance.sh") || h.flag("restic-maintenance.timer", "enabled") {
				t.Fatal("a gate must fail before anything is installed")
			}
		})
	}
}

// One maintainer per repository (kjelly/pilot#473 PR 2): a maintainer prunes the
// members that share ITS repository and never touches another repository, which
// has a maintainer of its own. Two repositories with one maintainer each are fine.
func TestRegression_ResticMaintenanceOwnsOnlyItsOwnRepository(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		local, b  map[string]any
		wantShare bool
	}{
		{"different explicit repositories",
			map[string]any{"restic_repository": "s3:https://a.invalid/x"},
			map[string]any{"restic_repository": "s3:https://b.invalid/y"}, false},
		{"the same default alias pointing at different S3 hosts",
			map[string]any{"restic_s3_target_host": "10.0.0.1"},
			map[string]any{"restic_s3_target_host": "10.0.0.2"}, false},
		{"the same default alias pointing at the same S3 host",
			map[string]any{"restic_s3_target_host": "10.0.0.1"},
			map[string]any{"restic_s3_target_host": "10.0.0.1"}, true},
		{"the same explicit repository",
			map[string]any{"restic_repository": "s3:https://a.invalid/x"},
			map[string]any{"restic_repository": "s3:https://a.invalid/x"}, true},
		{"different prefixes in the same bucket",
			map[string]any{"restic_s3_prefix": "host-a"},
			map[string]any{"restic_s3_prefix": "host-b"}, false},
		{"the same prefix in the same bucket",
			map[string]any{"restic_s3_prefix": "shared"},
			map[string]any{"restic_s3_prefix": "shared"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			opts := resticMaintenanceOpts(h)
			opts.HostVars["localhost"] = tc.local
			for k, v := range tc.b {
				opts.HostVars["host-b"][k] = v
			}
			run := h.run(opts)
			if run.Failed() {
				t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
			}
			script, _ := h.read("usr/local/bin/pilot-restic-maintenance.sh")
			hasB := strings.Contains(script, "--host host-b ")
			hasSelf := strings.Contains(script, "--host localhost ")
			if !hasSelf {
				t.Fatalf("a maintainer always maintains itself\n%s", script)
			}
			if tc.wantShare != hasB {
				t.Fatalf("members of the same repository are maintained, members of another are not (want shared=%v, script has host-b: %v)\n%s", tc.wantShare, hasB, script)
			}
			if strings.Contains(run.messages(), "foreign_member") {
				t.Fatalf("a member of another repository is no longer a warning here (it has its own maintainer):\n%s", run.messages())
			}
			// Boundary of this check: it reads only the tasks' own messages (the
			// failure texts), not the task facts. The repository string does appear
			// in the facts of "Resolve every member's repository location": a
			// repository is non-secret by contract (secret: false), and a URL with
			// userinfo would be visible there. What stays true is that the gate
			// messages do not repeat it.
			if strings.Contains(run.messages(), "s3:https://") {
				t.Fatal("the gate messages must not repeat a repository string (it is non-secret by contract, but a URL with userinfo would leak through them)")
			}
		})
	}
}

func TestRegression_ResticMaintenanceNeedsTheBackupRoleOnTheHost(t *testing.T) {
	t.Parallel()
	t.Run("a --check preview of a from-scratch host ends without failing", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		opts := resticMaintenanceOpts(h)
		if err := os.Remove(h.p("etc/pilot/restic-env")); err != nil {
			t.Fatal(err)
		}
		opts.Check = true
		run := h.run(opts)
		if run.Failed() {
			t.Fatalf("a check-mode preview before restic-backup was applied must not fail: %s\n%s", run.failureMsg(), run.Raw)
		}
		if !strings.Contains(run.messages(), "check mode: restic or") {
			t.Fatalf("expected the explanatory preview message:\n%s", run.messages())
		}
		if _, ran := run.task("Step 1: Render the maintenance script"); ran {
			t.Fatal("the preview must end for this host before rendering anything")
		}
		if h.exists("usr/local/bin/pilot-restic-maintenance.sh") {
			t.Fatal("--check wrote a file")
		}
	})
	t.Run("a real run without the env file fails closed", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		opts := resticMaintenanceOpts(h)
		if err := os.Remove(h.p("etc/pilot/restic-env")); err != nil {
			t.Fatal(err)
		}
		run := h.run(opts)
		if !run.Failed() || !strings.Contains(run.failureMsg(), "Apply restic-backup to this host first") {
			t.Fatalf("expected the fail-closed gate, got failed=%v %q", run.Failed(), run.failureMsg())
		}
		if h.exists("usr/local/bin/pilot-restic-maintenance.sh") {
			t.Fatal("nothing may be written without the restic-backup env file")
		}
	})
}

func TestRegression_ResticMaintenanceRescueRemovesWhatItCreated(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	opts := resticMaintenanceOpts(h)
	opts.Env = []string{"FAKE_SYSTEMCTL_FAIL=start:restic-maintenance.timer"}
	run := h.run(opts)
	if !run.Failed() {
		t.Fatalf("expected the apply to fail:\n%s", run.Raw)
	}
	for _, rel := range []string{
		"usr/local/bin/pilot-restic-maintenance.sh",
		"etc/systemd/system/restic-maintenance.service", "etc/systemd/system/restic-maintenance.timer",
	} {
		if h.exists(rel) {
			t.Fatalf("%s must be removed after a failed first apply", rel)
		}
	}
	if h.flag("restic-maintenance.timer", "enabled") || h.flag("restic-maintenance.timer", "active") {
		t.Fatal("the timer this run enabled must be stopped and disabled again")
	}
	if !h.exists("etc/pilot/restic-env") {
		t.Fatal("the env file belongs to restic-backup; the maintenance rescue must never remove it")
	}
	// The timer never became active (its start failed), so the module only needs
	// to disable it; either call shows the rescue handled the timer it touched.
	if len(h.callsMatching("disable", "restic-maintenance.timer"))+len(h.callsMatching("stop", "restic-maintenance.timer")) == 0 {
		t.Fatal("the rescue must have disabled or stopped the timer it touched")
	}
}

// A failed systemd task reports changed=false even when `enable` already moved
// the timer; the rescue must still return it to the recorded state.
func TestRegression_ResticMaintenanceRescueCountsAFailedEnableAsTouched(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	opts := resticMaintenanceOpts(h)
	if run := h.run(opts); run.Failed() {
		t.Fatalf("setup apply failed: %s", run.failureMsg())
	}
	// The files are exactly what the next apply renders; only the timer was
	// switched off, so the next apply's only change is the enable.
	h.seedUnitFlags("restic-maintenance.timer", false, false)
	h.resetCalls()

	failing := opts
	failing.Env = []string{"FAKE_SYSTEMCTL_FAIL=start:restic-maintenance.timer"}
	run := h.run(failing)
	if !run.Failed() {
		t.Fatalf("expected the apply to fail:\n%s", run.Raw)
	}
	if enable, ok := run.task("Step 5: Ensure restic-maintenance.timer enabled+started"); !ok || !enable.Failed || enable.Changed {
		t.Fatalf("the premise of this test is a failed, changed=false enable task, got %+v", enable)
	}
	if len(h.callsMatching("enable", "restic-maintenance.timer")) == 0 {
		t.Fatalf("the premise of this test is that `enable` ran before the failed start: %v", h.calls())
	}
	if h.flag("restic-maintenance.timer", "enabled") || h.flag("restic-maintenance.timer", "active") {
		t.Fatalf("the timer was recorded disabled and inactive; the failed enable left it enabled=%v active=%v",
			h.flag("restic-maintenance.timer", "enabled"), h.flag("restic-maintenance.timer", "active"))
	}
}

// The real thing: a throwaway repository shared by host-a and host-b, real
// restic, the rendered scripts. host-b keeps fewer snapshots than host-a.
func TestRegression_ResticMaintenanceNeverTrimsAnotherHostsSnapshots(t *testing.T) {
	t.Parallel()
	resticBin := requireRestic(t)
	h := newResticHarness(t)
	repo, cache, data := h.p("repo"), h.p("cache"), h.p("data")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "file"), []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	repoEnv := []string{"RESTIC_REPOSITORY=" + repo, "RESTIC_PASSWORD=throwaway", "RESTIC_CACHE_DIR=" + cache}
	restic := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command(resticBin, args...)
		cmd.Env = append(os.Environ(), repoEnv...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("restic %v: %v\n%s", args, err, out)
		}
		return out
	}
	count := func(host string) int {
		t.Helper()
		var snaps []struct{}
		if err := json.Unmarshal(restic("snapshots", "--json", "--host", host), &snaps); err != nil {
			t.Fatal(err)
		}
		return len(snaps)
	}
	seed := func(hosts ...string) {
		t.Helper()
		for _, host := range hosts {
			for daysAgo := 9; daysAgo >= 0; daysAgo-- {
				at := time.Now().AddDate(0, 0, -daysAgo).Format("2006-01-02 15:04:05")
				restic("backup", "--host", host, "--time", at, data)
			}
		}
	}
	restic("init")
	seed("host-a", "host-b")
	if count("host-a") != 10 || count("host-b") != 10 {
		t.Fatalf("setup: want 10 and 10 snapshots, got %d and %d", count("host-a"), count("host-b"))
	}

	// The maintainer is host-a. host-a keeps 7 daily snapshots, host-b only 3.
	h.write("etc/pilot/restic-env", fmt.Sprintf(
		"export RESTIC_REPOSITORY=%s\nexport RESTIC_PASSWORD=throwaway\nexport RESTIC_LOCK_RETRY=30s\n", repo), 0o600)
	run := h.run(resticRunOpts{
		Playbook: "restic-maintenance-apply.yml",
		Host:     "host-a",
		Groups:   map[string][]string{"restic-backup": {"host-a", "host-b"}, "restic-maintainer": {"host-a"}},
		HostVars: map[string]map[string]any{
			"host-a": {"restic_retention_daily": 7, "restic_retention_weekly": 0, "restic_retention_monthly": 0},
			"host-b": {"restic_retention_daily": 3, "restic_retention_weekly": 0, "restic_retention_monthly": 0},
		},
		Extra: map[string]any{"restic_lock_retry": "30s"},
	})
	if run.Failed() {
		t.Fatalf("rendering the maintenance script failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	script := h.p("usr/local/bin/pilot-restic-maintenance.sh")
	runScript := func(extraEnv ...string) {
		t.Helper()
		cmd := exec.Command("bash", script)
		cmd.Env = append(append(os.Environ(), repoEnv...), extraEnv...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("maintenance script: %v\n%s", err, out)
		}
	}

	runScript("RESTIC_MAINTENANCE_DRY_RUN=1")
	if count("host-a") != 10 || count("host-b") != 10 {
		t.Fatalf("a dry run must change nothing, got %d and %d snapshots", count("host-a"), count("host-b"))
	}
	runScript()
	if a, b := count("host-a"), count("host-b"); a != 7 || b != 3 {
		t.Fatalf("each host must keep ITS OWN retention: want host-a=7 host-b=3, got host-a=%d host-b=%d", a, b)
	}
	runScript()
	if a, b := count("host-a"), count("host-b"); a != 7 || b != 3 {
		t.Fatalf("a second run must be stable, got host-a=%d host-b=%d", a, b)
	}
	restic("check")

	// Control: the old client behavior (forget with no --host) trims everyone to
	// the shortest retention, so this oracle does see #473 when it is present.
	restic("forget", "--keep-daily", "3", "--prune")
	if a := count("host-a"); a != 3 {
		t.Fatalf("control: a forget with no --host must have trimmed host-a to 3 (the bug), got %d", a)
	}
}

// The client side of the same story: the rendered backup script runs no forget
// or prune, and records the snapshot under the lower-cased inventory name.
func TestRegression_ResticClientBackupScriptOnlyAddsSnapshotsUnderTheInventoryName(t *testing.T) {
	t.Parallel()
	resticBin := requireRestic(t)
	h := newResticHarness(t)
	repo, cache, data := h.p("repo"), h.p("cache"), h.p("data")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "file"), []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	vars := resticBackupVars()
	vars["restic_repository"] = repo
	vars["restic_password"] = "throwaway"
	vars["restic_backup_paths"] = []string{data}
	vars["restic_lock_retry"] = "30s"
	env := []string{"RESTIC_CACHE_DIR=" + cache}
	run := h.run(resticRunOpts{
		Playbook: "restic-backup-apply.yml",
		Host:     "Host-A", // an inventory name with upper case: the snapshot host must be lower case
		Groups:   map[string][]string{"restic-backup": {"Host-A"}},
		Extra:    vars,
		Env:      env,
	})
	if run.Failed() {
		t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	script, _ := h.read("usr/local/bin/pilot-restic-backup.sh")
	for _, line := range commandLines(script) {
		if strings.Contains(line, "restic forget") || strings.Contains(line, "restic prune") {
			t.Fatalf("the client script must not forget or prune: %q", line)
		}
	}
	cmd := exec.Command("bash", h.p("usr/local/bin/pilot-restic-backup.sh"))
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("backup script: %v\n%s", err, out)
	}
	snaps := exec.Command(resticBin, "snapshots", "--json")
	snaps.Env = append(os.Environ(), "RESTIC_REPOSITORY="+repo, "RESTIC_PASSWORD=throwaway", "RESTIC_CACHE_DIR="+cache)
	out, err := snaps.Output()
	if err != nil {
		t.Fatalf("restic snapshots: %v", err)
	}
	var got []struct {
		Hostname string `json:"hostname"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Hostname != "host-a" {
		t.Fatalf("want one snapshot recorded for host-a (the lower-cased inventory name), got %+v", got)
	}
}

// The snapshot host name is written in two places: the client's `restic backup
// --host` and the maintainer's `restic forget --host`. They must be the same
// name or the maintainer never matches the snapshots the client records
// (AGENTS.md §5.7: a pair that must change together needs a consistency test).
func TestRegression_ResticClientAndMaintainerAgreeOnTheSnapshotHostName(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	const inventoryName = "Host-A" // upper case on purpose: both sides must lower-case it
	groups := map[string][]string{"restic-backup": {inventoryName}, "restic-maintainer": {inventoryName}}

	vars := resticBackupVars()
	if run := h.run(resticRunOpts{Playbook: "restic-backup-apply.yml", Host: inventoryName, Groups: groups, Extra: vars, FakeRestic: true}); run.Failed() {
		t.Fatalf("restic-backup apply failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	if run := h.run(resticRunOpts{Playbook: "restic-maintenance-apply.yml", Host: inventoryName, Groups: groups, FakeRestic: true}); run.Failed() {
		t.Fatalf("restic-maintenance apply failed: %s\n%s", run.failureMsg(), run.Raw)
	}

	hostArg := func(rel, command string) string {
		t.Helper()
		script, _ := h.read(rel)
		for _, line := range commandLines(script) {
			if !strings.HasPrefix(line, command) {
				continue
			}
			fields := strings.Fields(line)
			for i, f := range fields {
				if f == "--host" && i+1 < len(fields) {
					return fields[i+1]
				}
			}
		}
		t.Fatalf("no %q line with --host in %s:\n%s", command, rel, script)
		return ""
	}
	client := hostArg("usr/local/bin/pilot-restic-backup.sh", "restic backup")
	maintainer := hostArg("usr/local/bin/pilot-restic-maintenance.sh", "restic forget")
	if client != maintainer || client != "host-a" {
		t.Fatalf("the client records snapshots as %q but the maintainer forgets %q; both must be the lower-cased inventory name %q",
			client, maintainer, "host-a")
	}
}
