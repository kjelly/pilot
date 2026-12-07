package spec

import (
	"strings"
	"testing"
)

// Behavior tests for restic-backup-apply.yml's timer opt-in (D2), its rescue
// (#399) and its two warnings, and for restic-maintenance-apply.yml's gates and
// rescue. They run the production play through a real ansible-playbook with a
// fake systemctl; see restic_apply_testlib_test.go.

func resticBackupOpts(extra map[string]any) resticRunOpts {
	vars := resticBackupVars()
	for k, v := range extra {
		vars[k] = v
	}
	return resticRunOpts{
		Playbook:   "restic-backup-apply.yml",
		Groups:     map[string][]string{"restic-backup": {"localhost"}},
		Extra:      vars,
		FakeRestic: true,
	}
}

const (
	resticTimerUnit   = "restic-backup.timer"
	resticServiceUnit = "restic-backup.service"
)

func TestRegression_ResticBackupTimerIsOptIn(t *testing.T) {
	t.Parallel()

	t.Run("unset installs no timer, only the service, and is idempotent", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		run := h.run(resticBackupOpts(nil))
		if run.Failed() {
			t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if h.exists("etc/systemd/system/" + resticTimerUnit) {
			t.Fatal("a timer unit was installed although restic_backup_timer_enabled is unset")
		}
		if !h.exists("etc/systemd/system/" + resticServiceUnit) {
			t.Fatal("the service unit must always be installed (manual `systemctl start`)")
		}
		if got := h.callsMatching("restic-backup.timer"); len(got) > 0 {
			for _, c := range got {
				if strings.Contains(c, "enable") || strings.Contains(c, "start") {
					t.Fatalf("the timer was enabled or started: %v", got)
				}
			}
		}
		if got := h.sourceEnv("etc/pilot/restic-env", "RESTIC_TIMER_ENABLED")["RESTIC_TIMER_ENABLED"]; got != "false" {
			t.Fatalf("env must record the intent false when unset, got %q", got)
		}
		if env, _ := h.read("etc/pilot/restic-env"); strings.Contains(env, "RESTIC_RETENTION") {
			t.Fatalf("the client env must not carry retention any more:\n%s", env)
		}
		if again := h.run(resticBackupOpts(nil)); again.Failed() || again.anyChanged() {
			t.Fatalf("second apply: failed=%v changed=%v\n%s", again.Failed(), again.anyChanged(), again.Raw)
		}
	})

	t.Run("true installs and starts the timer and is idempotent", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		opts := resticBackupOpts(map[string]any{"restic_backup_timer_enabled": true})
		if run := h.run(opts); run.Failed() {
			t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if !h.exists("etc/systemd/system/"+resticTimerUnit) || !h.flag(resticTimerUnit, "enabled") || !h.flag(resticTimerUnit, "active") {
			t.Fatal("the timer must be installed, enabled and active")
		}
		if got := h.sourceEnv("etc/pilot/restic-env", "RESTIC_TIMER_ENABLED")["RESTIC_TIMER_ENABLED"]; got != "true" {
			t.Fatalf("env must record the intent true, got %q", got)
		}
		if again := h.run(opts); again.Failed() || again.anyChanged() {
			t.Fatalf("second apply: failed=%v changed=%v\n%s", again.Failed(), again.anyChanged(), again.Raw)
		}
	})

	t.Run("an explicit false removes an existing timer and stays removed", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		if run := h.run(resticBackupOpts(map[string]any{"restic_backup_timer_enabled": true})); run.Failed() {
			t.Fatalf("setup apply failed: %s", run.failureMsg())
		}
		off := resticBackupOpts(map[string]any{"restic_backup_timer_enabled": false})
		if run := h.run(off); run.Failed() {
			t.Fatalf("apply with false failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if h.exists("etc/systemd/system/"+resticTimerUnit) || h.flag(resticTimerUnit, "enabled") || h.flag(resticTimerUnit, "active") {
			t.Fatal("an explicit false must stop, disable and remove the timer")
		}
		if again := h.run(off); again.Failed() || again.anyChanged() {
			t.Fatalf("applying false again must change nothing: failed=%v changed=%v\n%s", again.Failed(), again.anyChanged(), again.Raw)
		}
	})

	t.Run("unset leaves a legacy timer untouched and warns", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		const legacy = "[Unit]\nDescription=legacy v1.5 timer\n"
		h.seedUnit(resticTimerUnit, legacy, true, true)
		run := h.run(resticBackupOpts(nil))
		if run.Failed() {
			t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if !strings.Contains(run.messages(), "WARN(restic_legacy_timer_untouched)") {
			t.Fatalf("no legacy-timer warning:\n%s", run.messages())
		}
		got, _ := h.read("etc/systemd/system/" + resticTimerUnit)
		if got != legacy || !h.flag(resticTimerUnit, "enabled") || !h.flag(resticTimerUnit, "active") {
			t.Fatalf("the legacy timer must stay exactly as it was (content %q)", got)
		}
		if len(h.callsMatching("restic-backup.timer", "stop")) > 0 || len(h.callsMatching("restic-backup.timer", "disable")) > 0 {
			t.Fatalf("the legacy timer was stopped or disabled: %v", h.calls())
		}
	})

	t.Run("no legacy warning without a legacy timer, or once the intent is explicit", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		if run := h.run(resticBackupOpts(nil)); strings.Contains(run.messages(), "WARN(restic_legacy_timer_untouched)") {
			t.Fatal("warned although there is no timer")
		}
		h2 := newResticHarness(t)
		h2.seedUnit(resticTimerUnit, "[Unit]\nDescription=old\n", true, true)
		run := h2.run(resticBackupOpts(map[string]any{"restic_backup_timer_enabled": true}))
		if strings.Contains(run.messages(), "WARN(restic_legacy_timer_untouched)") {
			t.Fatal("warned although the intent is explicit")
		}
	})

	t.Run("a value that is not a boolean fails before anything changes", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedUnit(resticTimerUnit, "[Unit]\nDescription=old\n", true, true)
		run := h.run(resticBackupOpts(map[string]any{"restic_backup_timer_enabled": "ture"}))
		if !run.Failed() || !strings.Contains(run.failureMsg(), "is not a boolean") {
			t.Fatalf("a typo must fail the gate, got failed=%v msg=%q", run.Failed(), run.failureMsg())
		}
		if h.exists("etc/pilot/restic-env") || !h.flag(resticTimerUnit, "enabled") {
			t.Fatal("the typo gate must run before any change (a typo must not remove a working timer)")
		}
	})
}

// AGENTS.md §4.0: a --check preview of a from-scratch host must neither fail
// nor write anything (an earlier class of bug only showed up on a fresh host).
func TestRegression_ResticBackupCheckModeOnAFreshHost(t *testing.T) {
	t.Parallel()
	for name, extra := range map[string]map[string]any{
		"timer unset": nil,
		"timer true":  {"restic_backup_timer_enabled": true},
		"timer false": {"restic_backup_timer_enabled": false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			opts := resticBackupOpts(extra)
			opts.Check = true
			run := h.run(opts)
			if run.Failed() {
				t.Fatalf("a --check preview of a fresh host must not fail: %s\n%s", run.failureMsg(), run.Raw)
			}
			for _, rel := range []string{
				"etc/pilot/restic-env", "usr/local/bin/pilot-restic-backup.sh",
				"etc/systemd/system/" + resticServiceUnit, "etc/systemd/system/" + resticTimerUnit,
			} {
				if h.exists(rel) {
					t.Fatalf("--check wrote %s", rel)
				}
			}
			for _, c := range h.calls() {
				for _, mutating := range []string{"enable", "disable", "start", "stop", "restart"} {
					if strings.HasPrefix(c, mutating+" ") {
						t.Fatalf("--check ran a mutating systemctl command: %q", c)
					}
				}
			}
		})
	}
}

func TestRegression_ResticBackupRescueOnlyUndoesWhatTheRunChanged(t *testing.T) {
	t.Parallel()

	t.Run("a failure before anything changed leaves a healthy host alone", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		opts := resticBackupOpts(map[string]any{"restic_backup_timer_enabled": true})
		if run := h.run(opts); run.Failed() {
			t.Fatalf("setup apply failed: %s", run.failureMsg())
		}
		envBefore, _ := h.read("etc/pilot/restic-env")
		h.resetCalls()

		// The S3 endpoint is briefly unreachable: restic fails, nothing was rewritten.
		failing := opts
		failing.Env = []string{"FAKE_RESTIC_RC=1"}
		run := h.run(failing)
		if !run.Failed() {
			t.Fatalf("expected the apply to fail:\n%s", run.Raw)
		}
		if !run.ran("ROLLBACK — surface the original failure") {
			t.Fatalf("the rescue did not run:\n%s", run.Raw)
		}
		if got := h.callsMatching("restic-backup.timer"); len(got) > 0 {
			for _, c := range got {
				if strings.HasPrefix(c, "stop") || strings.HasPrefix(c, "disable") {
					t.Fatalf("a healthy timer was stopped or disabled: %v", h.calls())
				}
			}
		}
		if !h.flag(resticTimerUnit, "enabled") || !h.flag(resticTimerUnit, "active") {
			t.Fatal("the timer of a healthy host must still be enabled and active")
		}
		if envAfter, _ := h.read("etc/pilot/restic-env"); envAfter != envBefore {
			t.Fatal("the credentials file must be left exactly as it was")
		}
		if !h.exists("usr/local/bin/pilot-restic-backup.sh") || !h.exists("etc/systemd/system/"+resticServiceUnit) {
			t.Fatal("the script and service unit must still be there")
		}
		if !strings.Contains(run.finalMsg(), "did not reach the timer") {
			t.Fatalf("the final message must say the timer was not touched: %s", run.finalMsg())
		}
	})

	t.Run("a failure after changes on a fresh host removes what this run created", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		opts := resticBackupOpts(map[string]any{"restic_backup_timer_enabled": true})
		opts.Env = []string{"FAKE_RESTIC_RC=1"}
		run := h.run(opts)
		if !run.Failed() {
			t.Fatalf("expected the apply to fail:\n%s", run.Raw)
		}
		for _, rel := range []string{
			"etc/pilot/restic-env", "usr/local/bin/pilot-restic-backup.sh",
			"etc/systemd/system/" + resticServiceUnit, "etc/systemd/system/" + resticTimerUnit,
		} {
			if h.exists(rel) {
				t.Fatalf("%s must be removed after a failed first apply (no credentials left behind)", rel)
			}
		}
		if h.flag(resticTimerUnit, "enabled") || h.flag(resticTimerUnit, "active") {
			t.Fatal("the timer this run enabled must be stopped and disabled again")
		}
	})

	t.Run("a failure after changes on an existing host restores the previous files and the timer state", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		const (
			oldEnv     = "export AWS_ACCESS_KEY_ID='old-key'\nexport RESTIC_PASSWORD='old-password'\nexport RESTIC_TIMER_ENABLED='true'\n"
			oldScript  = "#!/bin/bash\n# the previous backup script\n"
			oldService = "[Unit]\nDescription=previous service\n"
			oldTimer   = "[Unit]\nDescription=previous timer\n[Timer]\nOnCalendar=daily\n"
		)
		h.write("etc/pilot/restic-env", oldEnv, 0o600)
		h.write("usr/local/bin/pilot-restic-backup.sh", oldScript, 0o700)
		h.seedUnit(resticServiceUnit, oldService, false, false)
		h.seedUnit(resticTimerUnit, oldTimer, true, true)
		h.resetCalls()

		opts := resticBackupOpts(map[string]any{"restic_backup_timer_enabled": true})
		opts.Env = []string{"FAKE_RESTIC_RC=1"}
		run := h.run(opts)
		if !run.Failed() {
			t.Fatalf("expected the apply to fail:\n%s", run.Raw)
		}
		for rel, want := range map[string]string{
			"etc/pilot/restic-env":                    oldEnv,
			"usr/local/bin/pilot-restic-backup.sh":    oldScript,
			"etc/systemd/system/" + resticServiceUnit: oldService,
			"etc/systemd/system/" + resticTimerUnit:   oldTimer,
		} {
			if got, _ := h.read(rel); got != want {
				t.Fatalf("%s was not restored byte for byte:\n got %q\nwant %q", rel, got, want)
			}
		}
		if !h.flag(resticTimerUnit, "enabled") || !h.flag(resticTimerUnit, "active") {
			t.Fatal("the timer must be returned to enabled and active, as it was before this run")
		}
		if len(h.callsMatching("restic-backup.timer", "stop")) == 0 {
			t.Fatal("this run touched the timer, so the rescue must have stopped it before restoring the files")
		}
	})

	// A failed systemd task reports changed=false even when it already moved the
	// timer (`enable` worked, the `start` after it failed). The rescue must count a
	// failed task as "touched", or it leaves the timer enabled although it was
	// recorded as disabled.
	t.Run("an enable whose start fails is rolled back to the recorded state", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		opts := resticBackupOpts(map[string]any{"restic_backup_timer_enabled": true})
		if run := h.run(opts); run.Failed() {
			t.Fatalf("setup apply failed: %s", run.failureMsg())
		}
		// The files are exactly what the next apply renders; only the timer was
		// switched off by the operator, so the next apply's only change is the enable.
		h.seedUnitFlags(resticTimerUnit, false, false)
		envBefore, _ := h.read("etc/pilot/restic-env")
		h.resetCalls()

		failing := opts
		failing.Env = []string{"FAKE_SYSTEMCTL_FAIL=start:" + resticTimerUnit}
		run := h.run(failing)
		if !run.Failed() {
			t.Fatalf("expected the apply to fail:\n%s", run.Raw)
		}
		if enable, ok := run.task("Step 9: Ensure restic-backup.timer enabled+started"); !ok || !enable.Failed || enable.Changed {
			t.Fatalf("the premise of this test is a failed, changed=false enable task, got %+v", enable)
		}
		if len(h.callsMatching("enable", resticTimerUnit)) == 0 {
			t.Fatalf("the premise of this test is that `enable` ran before the failed start: %v", h.calls())
		}
		if h.flag(resticTimerUnit, "enabled") || h.flag(resticTimerUnit, "active") {
			t.Fatalf("the timer was recorded disabled and inactive; the failed enable left it enabled=%v active=%v",
				h.flag(resticTimerUnit, "enabled"), h.flag(resticTimerUnit, "active"))
		}
		if envAfter, _ := h.read("etc/pilot/restic-env"); envAfter != envBefore {
			t.Fatal("the env file must be restored to its previous content")
		}
	})

	t.Run("a systemd that cannot be read fails closed before any change and runs no rescue", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		opts := resticBackupOpts(map[string]any{"restic_backup_timer_enabled": true})
		opts.Env = []string{"FAKE_SYSTEMCTL_SHOW_FAIL=1"}
		run := h.run(opts)
		if !run.Failed() || !strings.Contains(run.failureMsg(), "cannot read the original state of restic-backup.timer") {
			t.Fatalf("expected the fail-closed gate, got failed=%v %q", run.Failed(), run.failureMsg())
		}
		if h.exists("etc/pilot/restic-env") || h.exists("usr/local/bin/pilot-restic-backup.sh") {
			t.Fatal("nothing may be written when the original state cannot be read")
		}
		for _, tk := range run.Tasks {
			if strings.HasPrefix(tk.Name, "ROLLBACK") {
				t.Fatalf("the rescue must not run for a refusal outside the block: %s", tk.Name)
			}
		}
	})
}

func TestRegression_ResticNoMaintainerWarning(t *testing.T) {
	t.Parallel()
	const sentinel = "WARN(restic_no_maintainer)"
	for _, tc := range []struct {
		name       string
		timer      any // restic_backup_timer_enabled on the host under test; nil = unset
		otherTimer any // restic_backup_timer_enabled on another restic-backup member; nil = unset / no such host
		maintainer bool
		legacy     bool // the host under test already has an enabled timer
		want       bool
	}{
		{"timer enabled here, no maintainer", true, nil, false, false, true},
		{"timer enabled here, a maintainer exists", true, nil, true, false, false},
		{"only another member enables it, no maintainer (judged from the inventory)", nil, true, false, false, true},
		{"only another member enables it, a maintainer exists", nil, true, true, false, false},
		{"nobody schedules a backup", nil, nil, false, false, false},
		{"explicit false everywhere", false, false, false, false, false},
		{"legacy enabled timer here (variable unset), no maintainer", nil, nil, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			opts := resticBackupOpts(nil)
			groups := map[string][]string{"restic-backup": {"localhost"}}
			hostVars := map[string]map[string]any{}
			if tc.timer != nil {
				hostVars["localhost"] = map[string]any{"restic_backup_timer_enabled": tc.timer}
			}
			if tc.otherTimer != nil {
				groups["restic-backup"] = append(groups["restic-backup"], "other-1")
				hostVars["other-1"] = map[string]any{"restic_backup_timer_enabled": tc.otherTimer}
			}
			if tc.maintainer {
				// A maintainer is a member of the repository it maintains: it must
				// also be in restic-backup, on the same (default) repository.
				groups["restic-maintainer"] = []string{"other-m"}
				groups["restic-backup"] = append(groups["restic-backup"], "other-m")
			}
			if tc.legacy {
				h.seedUnit(resticTimerUnit, "[Unit]\nDescription=legacy\n", true, true)
			}
			opts.Groups, opts.HostVars = groups, hostVars
			run := h.run(opts)
			if run.Failed() {
				t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
			}
			if got := strings.Contains(run.messages(), sentinel); got != tc.want {
				t.Fatalf("warning present = %v, want %v\n%s", got, tc.want, run.messages())
			}
		})
	}
}

// The env file holds the S3 key, the S3 secret and the repository password.
// The read-only rollback probes slurp it (and the rescue writes it back), so the
// only thing keeping its content, as base64, out of Ansible's output is the
// no_log on those tasks; the run below goes through both and looks for every
// secret, as plain text and as base64, in the whole callback output. With the
// probe or the restore losing its no_log, the sentinels of the file that
// existed before the run appear in the output of the failing run.
func TestRegression_ResticBackupCredentialsStayOutOfOutput(t *testing.T) {
	t.Parallel()
	const (
		oldKey      = "SENTINEL-OLD-S3-KEY-ID-0001"
		oldSecret   = "SENTINEL-OLD-S3-SECRET-0002"
		oldPassword = "SENTINEL-OLD-REPO-PASSWORD-0003"
		newKey      = "SENTINEL-NEW-S3-KEY-ID-0004"
		newSecret   = "SENTINEL-NEW-S3-SECRET-0005"
		newPassword = "SENTINEL-NEW-REPO-PASSWORD-0006"
		oldEnv      = "export AWS_ACCESS_KEY_ID=" + oldKey + "\n" +
			"export AWS_SECRET_ACCESS_KEY=" + oldSecret + "\n" +
			"export RESTIC_REPOSITORY=s3:https://s3.example.invalid/previous\n" +
			"export RESTIC_PASSWORD=" + oldPassword + "\n" +
			"export RESTIC_TIMER_ENABLED=true\n"
	)
	secrets := []string{oldKey, oldSecret, oldPassword, oldEnv, newKey, newSecret, newPassword}
	opts := func(h *resticHarness) resticRunOpts {
		h.write("etc/pilot/restic-env", oldEnv, 0o600)
		h.write("usr/local/bin/pilot-restic-backup.sh", "#!/bin/bash\n# the previous backup script\n", 0o700)
		h.seedUnit(resticServiceUnit, "[Unit]\nDescription=previous service\n", false, false)
		h.seedUnit(resticTimerUnit, "[Unit]\nDescription=previous timer\n[Timer]\nOnCalendar=daily\n", true, true)
		return resticBackupOpts(map[string]any{
			"restic_backup_timer_enabled":  true,
			"restic_aws_access_key_id":     newKey,
			"restic_aws_secret_access_key": newSecret,
			"restic_password":              newPassword,
		})
	}

	t.Run("a failing run that reads the old env file and restores it", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		failing := opts(h)
		failing.Env = []string{"FAKE_RESTIC_RC=1"}
		run := h.run(failing)
		if !run.Failed() {
			t.Fatalf("expected the apply to fail:\n%s", run.Raw)
		}
		// The premise: the probe read the existing env file and the rescue wrote it back.
		if !run.ran("Step 0c:") || !run.ran("ROLLBACK — restore the files that existed before this run") {
			t.Fatalf("the premise of this test is that the probe and the restore both ran:\n%v", run.Tasks)
		}
		if got, _ := h.read("etc/pilot/restic-env"); got != oldEnv {
			t.Fatalf("the env file must be restored byte for byte, got %q", got)
		}
		assertNoSecretInOutput(t, run, "failing run", secrets...)
	})

	t.Run("a successful run that reads the old env file and replaces it", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		run := h.run(opts(h))
		if run.Failed() {
			t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if !run.ran("Step 0c:") {
			t.Fatalf("the premise of this test is that the probe read the existing files:\n%v", run.Tasks)
		}
		if got, _ := h.read("etc/pilot/restic-env"); !strings.Contains(got, newPassword) || strings.Contains(got, oldPassword) {
			t.Fatalf("the premise of this test is that the env file now holds the configured values, got %q", got)
		}
		assertNoSecretInOutput(t, run, "successful run", secrets...)
	})
}
