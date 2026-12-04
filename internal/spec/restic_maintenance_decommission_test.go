package spec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Behavior tests for playbooks/decommission/restic-maintenance-decommission.yml
// (kjelly/pilot#473 review): a decommission must stop a restic-maintenance
// service that is already running, and must not report success — in a full run
// or in `--tags inspect`, which is what the Go provider reads on resume — while
// either unit is still active. They run the PRODUCTION decommission play through
// a real ansible-playbook.
//
// Harness limits (the same fake as the apply tests, restic_apply_testlib_test.go):
//   - systemctl is a stateful fake script, not systemd. The fake models "a unit
//     running in memory while its unit file is gone" with a <unit>.runtime file,
//     and a `stop` that does not stop with FAKE_SYSTEMCTL_STOP_NOOP.
//   - The play runs on localhost with `become` removed, and every path it
//     removes is redirected into a temp dir.
//   - The rc (5) and stderr of `systemctl stop` on a unit that is not loaded
//     are a real capture (vm-target, Ubuntu 24.04.4, systemd 255.4-1ubuntu8.16).
//     A stopped running oneshot ends as ActiveState=failed on systemd (it is
//     killed with SIGTERM). The fake ends "inactive" by default and models
//     "failed failed" with FAKE_SYSTEMCTL_STOP_RESULT=failed; the playbook has
//     to accept both, and the failed-as-quiescent tests below pin that.
//     `systemctl reset-failed` is modeled from real captures: a failed unit goes
//     back to inactive (rc 0), another loaded unit is unchanged (rc 0), and with
//     strict mode an unknown unit fails with rc 1 and "Unit X not loaded.". On
//     real systemd the failed oneshot stays behind as a not-found/failed ghost
//     after its unit file is removed, which the playbook has to clear.
//   - Real systemd's SIGTERM/SIGKILL of the restic child (KillMode=control-group,
//     TimeoutStopSec) is not exercised; only that the playbook asks systemd to
//     stop the unit and refuses to proceed unless systemd then reports it down.

const (
	decomTimerUnit   = "restic-maintenance.timer"
	decomServiceUnit = "restic-maintenance.service"

	decomScript  = "usr/local/bin/pilot-restic-maintenance.sh"
	decomService = "etc/systemd/system/" + decomServiceUnit
	decomTimer   = "etc/systemd/system/" + decomTimerUnit

	decomMarker = "PILOT_COMPONENT_DECOMMISSIONED="
)

func decomOpts(extraEnv []string, tags ...string) resticRunOpts {
	return resticRunOpts{
		Playbook:    "restic-maintenance-decommission.yml",
		PlaybookDir: "decommission",
		Groups:      map[string][]string{"restic-maintainer": {"localhost"}},
		Env:         extraEnv,
		Tags:        tags,
	}
}

// strictStop makes the fake fail a stop of a unit that is not loaded, so a test
// notices a playbook that stops something that is not there.
var strictStop = []string{"FAKE_SYSTEMCTL_STRICT_STOP=1"}

// seedMaintenance installs the script and both unit files; the timer is enabled
// and active, the service idle.
func (h *resticHarness) seedMaintenance() {
	h.t.Helper()
	h.write(decomScript, "#!/bin/sh\n", 0o700)
	h.seedUnit(decomServiceUnit, "[Service]\n", false, false)
	h.seedUnit(decomTimerUnit, "[Timer]\n", true, true)
}

// removeMaintenanceFiles models the resume state: the files are gone but the
// units' runtime state (set with seedRuntime) is still there.
func (h *resticHarness) removeMaintenanceFiles() {
	h.t.Helper()
	for _, rel := range []string{decomScript, decomService, decomTimer} {
		if err := os.Remove(h.p(rel)); err != nil && !os.IsNotExist(err) {
			h.t.Fatal(err)
		}
	}
	for _, unit := range []string{decomTimerUnit, decomServiceUnit} {
		for _, kind := range []string{"enabled", "active"} {
			_ = os.Remove(filepath.Join(h.state, unit+"."+kind))
		}
	}
}

func (h *resticHarness) anyMaintenanceFile() bool {
	return h.exists(decomScript) || h.exists(decomService) || h.exists(decomTimer)
}

// markers returns the value of every PILOT_COMPONENT_DECOMMISSIONED= line the
// run printed, and fails when the marker text appears anywhere else in the
// output (the Go provider's regex matches it anywhere in stdout).
func markers(t *testing.T, run resticRun) []string {
	t.Helper()
	var got []string
	for _, tk := range run.Tasks {
		if strings.HasPrefix(tk.Msg, decomMarker) {
			got = append(got, strings.TrimPrefix(strings.TrimSpace(tk.Msg), decomMarker))
		}
	}
	if n := strings.Count(strings.ToLower(run.Raw), strings.ToLower(decomMarker)); n != len(got) {
		t.Fatalf("the marker text appears %d times in the output but only %d marker lines were printed:\n%s", n, len(got), run.Raw)
	}
	return got
}

func requireMarker(t *testing.T, run resticRun, want string) {
	t.Helper()
	if got := markers(t, run); len(got) != 1 || got[0] != want {
		t.Fatalf("want exactly one %s%s line, got %v\n%s", decomMarker, want, got, run.Raw)
	}
}

func indexOfCall(calls []string, sub string) int {
	for i, c := range calls {
		if strings.Contains(c, sub) {
			return i
		}
	}
	return -1
}

func TestRegression_ResticMaintenanceDecommissionStopsARunningService(t *testing.T) {
	t.Parallel()
	for _, state := range []struct{ active, sub string }{{"activating", "start"}, {"active", "running"}} {
		t.Run(state.active, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			h.seedMaintenance()
			h.seedRuntime(decomServiceUnit, state.active, state.sub)

			// Before the fix this is "true" the moment the files are gone.
			if pre := h.run(decomOpts(strictStop, "inspect")); pre.Failed() {
				t.Fatalf("inspect failed: %s", pre.failureMsg())
			} else {
				requireMarker(t, pre, "false")
			}

			run := h.run(decomOpts(strictStop))
			if run.Failed() {
				t.Fatalf("decommission failed: %s\n%s", run.failureMsg(), run.Raw)
			}
			calls := h.calls()
			timerStop := indexOfCall(calls, "stop "+decomTimerUnit)
			serviceStop := indexOfCall(calls, "stop "+decomServiceUnit)
			if serviceStop < 0 {
				t.Fatalf("a running %s was never stopped; calls: %v", decomServiceUnit, calls)
			}
			if timerStop < 0 || timerStop > serviceStop {
				t.Fatalf("the timer must be stopped before the service (timer at %d, service at %d): %v", timerStop, serviceStop, calls)
			}
			if got := h.runtimeState(decomServiceUnit); got != "" {
				t.Fatalf("the service is still %q after the decommission", got)
			}
			if h.anyMaintenanceFile() {
				t.Fatal("the script or a unit file is still present")
			}
			if h.flag(decomTimerUnit, "active") || h.flag(decomTimerUnit, "enabled") {
				t.Fatal("the timer is still active or enabled")
			}
			after := h.run(decomOpts(strictStop, "inspect"))
			if after.Failed() {
				t.Fatalf("inspect failed: %s", after.failureMsg())
			}
			requireMarker(t, after, "true")
		})
	}
}

func TestRegression_ResticMaintenanceDecommissionInspectSeesARunningService(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	// Resume state of an interrupted decommission (or an operator who removed the
	// files by hand): files gone, the service still running in memory.
	h.seedRuntime(decomServiceUnit, "activating", "start")

	inspect := h.run(decomOpts(strictStop, "inspect"))
	if inspect.Failed() {
		t.Fatalf("inspect failed: %s\n%s", inspect.failureMsg(), inspect.Raw)
	}
	requireMarker(t, inspect, "false")
	for _, c := range h.calls() {
		if !strings.HasPrefix(c, "show ") && !strings.HasPrefix(c, "--version") {
			t.Fatalf("inspect must be read-only, but systemctl was called with %q (calls: %v)", c, h.calls())
		}
	}

	// The step is therefore not skipped on resume, and the full run finishes it.
	h.resetCalls()
	run := h.run(decomOpts(strictStop))
	if run.Failed() {
		t.Fatalf("the resumed decommission failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	if got := h.callsMatching("stop " + decomServiceUnit); len(got) != 1 {
		t.Fatalf("want one stop of the service, got %v", h.calls())
	}
	if got := h.callsMatching("stop " + decomTimerUnit); len(got) != 0 {
		t.Fatalf("the timer is not running and its unit file is gone; it must not be stopped: %v", got)
	}
	requireMarker(t, h.run(decomOpts(strictStop, "inspect")), "true")
}

func TestRegression_ResticMaintenanceDecommissionRefusesAFailedStop(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	h.seedMaintenance()
	h.seedRuntime(decomServiceUnit, "activating", "start")

	run := h.run(decomOpts(append([]string{"FAKE_SYSTEMCTL_FAIL=stop:" + decomServiceUnit}, strictStop...)))
	if !run.Failed() {
		t.Fatalf("a failed stop of the running service must fail the decommission\n%s", run.Raw)
	}
	if !h.anyMaintenanceFile() || !h.exists(decomScript) || !h.exists(decomService) || !h.exists(decomTimer) {
		t.Fatal("the files must stay in place when the service could not be stopped, so a resume retries")
	}
	if got := h.runtimeState(decomServiceUnit); got != "activating start" {
		t.Fatalf("the injected failure must leave the service as it was, got %q", got)
	}
	final := run.messages()
	for _, want := range []string{"Service state after the failure", "NOT confirmed stopped", "ActiveState=activating", "injected failure"} {
		if !strings.Contains(final, want) {
			t.Errorf("the rescue output must say %q:\n%s", want, final)
		}
	}
	if strings.Contains(final, "Service state after the failure: stopped") {
		t.Errorf("the rescue claims the service is stopped:\n%s", final)
	}
	requireMarker(t, h.run(decomOpts(strictStop, "inspect")), "false")
}

// The stop exits 0 but the unit is still running: only the state check after the
// stop catches it (AGENTS §5.12: the gate has to be shown to fire).
func TestRegression_ResticMaintenanceDecommissionVerifiesQuiescenceAfterStop(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	h.seedMaintenance()
	h.seedRuntime(decomServiceUnit, "activating", "start")

	run := h.run(decomOpts(append([]string{"FAKE_SYSTEMCTL_STOP_NOOP=" + decomServiceUnit}, strictStop...)))
	if !run.Failed() {
		t.Fatalf("a stop that left the service running must fail the decommission\n%s", run.Raw)
	}
	if len(h.callsMatching("stop "+decomServiceUnit)) == 0 {
		t.Fatalf("the stop was never attempted: %v", h.calls())
	}
	gate, ok := run.task("Gate: the timer and the service must be inactive or failed before removal")
	if !ok || !gate.Failed {
		t.Fatalf("the quiescence gate did not fire; tasks: %+v", run.Tasks)
	}
	for _, want := range []string{decomServiceUnit, "activating"} {
		if !strings.Contains(gate.Msg, want) {
			t.Errorf("the gate message must name %q: %s", want, gate.Msg)
		}
	}
	if !h.exists(decomScript) || !h.exists(decomService) || !h.exists(decomTimer) {
		t.Fatal("the files must not be removed while the service still runs")
	}
	if !strings.Contains(run.messages(), "NOT confirmed stopped") || strings.Contains(run.messages(), "Service state after the failure: stopped") {
		t.Errorf("the rescue must not claim the service stopped:\n%s", run.messages())
	}
}

func TestRegression_ResticMaintenanceDecommissionIdleAndIdempotent(t *testing.T) {
	t.Parallel()

	t.Run("an installed but idle service is not stopped, and a second run changes nothing", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedMaintenance()
		run := h.run(decomOpts(strictStop))
		if run.Failed() {
			t.Fatalf("decommission failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if got := h.callsMatching("stop " + decomServiceUnit); len(got) != 0 {
			t.Fatalf("an idle service must not be stopped (real systemd errors for an unloaded unit): %v", got)
		}
		if h.anyMaintenanceFile() {
			t.Fatal("files left behind")
		}
		h.resetCalls()
		again := h.run(decomOpts(strictStop))
		if again.Failed() || again.anyChanged() {
			t.Fatalf("the second run must succeed with nothing changed (failed=%v changed=%v)\n%s", again.Failed(), again.anyChanged(), again.Raw)
		}
		for _, c := range h.calls() {
			if strings.HasPrefix(c, "stop") || strings.HasPrefix(c, "disable") || strings.HasPrefix(c, "daemon-reload") {
				t.Fatalf("the second run issued %q (calls: %v)", c, h.calls())
			}
		}
		requireMarker(t, h.run(decomOpts(strictStop, "inspect")), "true")
	})

	t.Run("a host that never had the component succeeds with nothing changed", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		run := h.run(decomOpts(strictStop))
		if run.Failed() || run.anyChanged() {
			t.Fatalf("failed=%v changed=%v\n%s", run.Failed(), run.anyChanged(), run.Raw)
		}
		if got := h.callsMatching("stop"); len(got) != 0 {
			t.Fatalf("nothing is installed, nothing may be stopped: %v", got)
		}
		requireMarker(t, run, "true") // nothing installed and nothing running
		requireMarker(t, h.run(decomOpts(strictStop, "inspect")), "true")
	})
}

// systemctl show is the only evidence that nothing is running. When it cannot
// answer, the decommission must not guess in either direction.
func TestRegression_ResticMaintenanceDecommissionQueryFailureFailsClosed(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	h.seedMaintenance()
	h.seedRuntime(decomServiceUnit, "activating", "start")

	inspect := h.run(decomOpts([]string{"FAKE_SYSTEMCTL_SHOW_FAIL=1"}, "inspect"))
	if !inspect.Failed() {
		t.Fatalf("inspect must exit non-zero when systemctl show fails\n%s", inspect.Raw)
	}
	if got := markers(t, inspect); len(got) != 0 {
		t.Fatalf("inspect printed a marker (%v) although it could not tell the state", got)
	}

	// The same with the files already gone: the file-only answer would be "true".
	h.removeMaintenanceFiles()
	files := h.run(decomOpts([]string{"FAKE_SYSTEMCTL_SHOW_FAIL=1"}, "inspect"))
	if !files.Failed() || len(markers(t, files)) != 0 {
		t.Fatalf("inspect with the files gone and an unanswerable systemctl show must fail without a marker\n%s", files.Raw)
	}

	h2 := newResticHarness(t)
	h2.seedMaintenance()
	run := h2.run(decomOpts([]string{"FAKE_SYSTEMCTL_SHOW_FAIL=1"}))
	if !run.Failed() {
		t.Fatalf("the full run must fail when systemctl show fails\n%s", run.Raw)
	}
	if !h2.exists(decomScript) || !h2.exists(decomService) || !h2.exists(decomTimer) {
		t.Fatal("files were removed although the run could not tell whether the service is running")
	}
	if got := h2.callsMatching("stop"); len(got) != 0 {
		t.Fatalf("nothing may be stopped or removed before the state is known: %v", got)
	}
}

func TestRegression_ResticMaintenanceDecommissionCheckModeChangesNothing(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	h.seedMaintenance()
	h.seedRuntime(decomServiceUnit, "activating", "start")

	run := h.run(resticRunOpts{
		Playbook: "restic-maintenance-decommission.yml", PlaybookDir: "decommission",
		Groups: map[string][]string{"restic-maintainer": {"localhost"}},
		Env:    strictStop, Check: true,
	})
	if run.Failed() {
		t.Fatalf("--check failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	for _, c := range h.calls() {
		if !strings.HasPrefix(c, "show ") && !strings.HasPrefix(c, "--version") {
			t.Fatalf("--check must only read state, but systemctl was called with %q (calls: %v)", c, h.calls())
		}
	}
	if !h.exists(decomScript) || !h.exists(decomService) || !h.exists(decomTimer) {
		t.Fatal("--check removed a file")
	}
	if got := h.runtimeState(decomServiceUnit); got != "activating start" {
		t.Fatalf("--check changed the service state to %q", got)
	}
	if !h.flag(decomTimerUnit, "active") || !h.flag(decomTimerUnit, "enabled") {
		t.Fatal("--check changed the timer")
	}
	if run.anyChanged() {
		t.Fatalf("--check reported a change\n%s", run.Raw)
	}
}

// The timer's unit file is already gone but the timer is still loaded and
// active (resume after a manual removal): the systemd module cannot act on it,
// so the playbook stops it by name.
func TestRegression_ResticMaintenanceDecommissionStopsATimerWhoseFileIsGone(t *testing.T) {
	t.Parallel()
	h := newResticHarness(t)
	h.seedRuntime(decomTimerUnit, "active", "waiting")

	inspect := h.run(decomOpts(strictStop, "inspect"))
	if inspect.Failed() {
		t.Fatalf("inspect failed: %s", inspect.failureMsg())
	}
	requireMarker(t, inspect, "false")

	run := h.run(decomOpts(strictStop))
	if run.Failed() {
		t.Fatalf("decommission failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	if got := h.callsMatching("stop " + decomTimerUnit); len(got) != 1 {
		t.Fatalf("want one stop of the timer, got %v", h.calls())
	}
	if got := h.callsMatching("stop " + decomServiceUnit); len(got) != 0 {
		t.Fatalf("the service is not running and must not be stopped: %v", got)
	}
	requireMarker(t, h.run(decomOpts(strictStop, "inspect")), "true")
}

// Structure that the behavior tests rely on and a later edit could silently
// undo: nothing is removed before the service is stopped and confirmed down, and
// no stop task may swallow its failure.
func TestRegression_ResticMaintenanceDecommissionStopsBeforeItRemoves(t *testing.T) {
	t.Parallel()
	play := loadFirstPlayIn(t, "decommission", "restic-maintenance-decommission.yml")
	var block []any
	for _, task := range play["tasks"].([]any) {
		if b, ok := task.(map[string]any)["block"].([]any); ok {
			block = b
		}
	}
	if len(block) == 0 {
		t.Fatal("the decommission play has no block")
	}
	removeAt, serviceStopAt, gateAt := -1, -1, -1
	for i, raw := range block {
		task := raw.(map[string]any)
		name, _ := task["name"].(string)
		body, err := yaml.Marshal(task)
		if err != nil {
			t.Fatal(err)
		}
		text := string(body)
		switch {
		case strings.Contains(name, "remove the timer, service unit and script"):
			removeAt = i
		case strings.Contains(name, "stop the maintenance service"):
			serviceStopAt = i
			if !strings.Contains(text, "systemctl") || !strings.Contains(text, "restic_maintenance_decom_service_unit") {
				t.Errorf("the service stop task does not stop the service unit: %s", text)
			}
		case strings.HasPrefix(name, "Gate: the timer and the service must be inactive or failed"):
			gateAt = i
		}
		if isStopTask(task) {
			if _, swallowed := task["failed_when"]; swallowed {
				t.Errorf("stop task %q has failed_when; a failed stop must fail the run", name)
			}
			if task["ignore_errors"] != nil {
				t.Errorf("stop task %q has ignore_errors", name)
			}
		}
	}
	if removeAt < 0 || serviceStopAt < 0 || gateAt < 0 {
		t.Fatalf("missing task: remove=%d serviceStop=%d gate=%d", removeAt, serviceStopAt, gateAt)
	}
	if serviceStopAt >= gateAt || gateAt >= removeAt {
		t.Errorf("order must be stop service (%d) < quiescence gate (%d) < remove files (%d)", serviceStopAt, gateAt, removeAt)
	}
}

// isStopTask reports whether a task asks systemd to stop a unit: a
// `systemctl stop` argv, or the systemd module with state: stopped.
func isStopTask(task map[string]any) bool {
	if cmd, ok := task["ansible.builtin.command"].(map[string]any); ok {
		argv, _ := cmd["argv"].([]any)
		for _, a := range argv {
			if a == "stop" {
				return true
			}
		}
	}
	if sd, ok := task["ansible.builtin.systemd"].(map[string]any); ok {
		return sd["state"] == "stopped"
	}
	return false
}

const stopEndsFailed = "FAKE_SYSTEMCTL_STOP_RESULT=failed"

// On real systemd a stopped running oneshot ends as ActiveState=failed, not
// inactive. Narrowing the quiescent states to [inactive] would make every real
// stop fail the gate.
func TestRegression_ResticMaintenanceDecommissionAcceptsFailedAsQuiescent(t *testing.T) {
	t.Parallel()

	t.Run("a stop that ends the service as failed passes the gate", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedMaintenance()
		h.seedRuntime(decomServiceUnit, "activating", "start")
		run := h.run(decomOpts(append([]string{stopEndsFailed}, strictStop...)))
		if run.Failed() {
			t.Fatalf("decommission failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if len(h.callsMatching("stop "+decomServiceUnit)) != 1 {
			t.Fatalf("want one stop of the service: %v", h.calls())
		}
		// The stop leaves it failed; the decommission then clears that (see
		// ...ClearsTheFailedStateItLeavesBehind).
		if len(h.callsMatching("reset-failed "+decomServiceUnit)) != 1 {
			t.Fatalf("the failed state must be cleared once: %v", h.calls())
		}
		if h.anyMaintenanceFile() {
			t.Fatal("files left behind")
		}
		requireMarker(t, h.run(decomOpts(strictStop, "inspect")), "true")
	})

	t.Run("a service that is already failed is not stopped again", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedMaintenance()
		h.seedRuntime(decomServiceUnit, "failed", "failed")
		run := h.run(decomOpts(strictStop))
		if run.Failed() {
			t.Fatalf("decommission failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if got := h.callsMatching("stop " + decomServiceUnit); len(got) != 0 {
			t.Fatalf("a failed service must not be stopped: %v", got)
		}
		if h.anyMaintenanceFile() {
			t.Fatal("files left behind")
		}
		requireMarker(t, h.run(decomOpts(strictStop, "inspect")), "true")
	})
}

// The rescue says what is really on the disk. A failure after the removal
// (daemon-reload) must not be reported as "files still in place", and a failure
// before it must list all three.
func TestRegression_ResticMaintenanceDecommissionRescueReportsWhatIsLeft(t *testing.T) {
	t.Parallel()

	t.Run("failure after the removal reports the files as gone", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedMaintenance()
		run := h.run(decomOpts(append([]string{"FAKE_SYSTEMCTL_FAIL=daemon-reload:"}, strictStop...)))
		if !run.Failed() {
			t.Fatalf("the injected daemon-reload failure must fail the run\n%s", run.Raw)
		}
		if h.anyMaintenanceFile() {
			t.Fatal("test setup: the files should already be removed when daemon-reload fails")
		}
		msg := run.messages()
		if !strings.Contains(msg, "Files still present: none") {
			t.Errorf("the rescue must report that no file is left:\n%s", msg)
		}
		removedLine := ""
		for _, line := range strings.Split(msg, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "Files already removed: ") {
				removedLine = line
			}
		}
		for _, rel := range []string{decomScript, decomService, decomTimer} {
			if !strings.Contains(removedLine, h.p(rel)) {
				t.Errorf("the rescue must list %s as removed (line %q):\n%s", rel, removedLine, msg)
			}
		}
		if strings.Contains(msg, "still in place") {
			t.Errorf("the rescue still claims the files are in place:\n%s", msg)
		}
	})

	t.Run("failure before the removal lists every file as present", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedMaintenance()
		h.seedRuntime(decomServiceUnit, "activating", "start")
		run := h.run(decomOpts(append([]string{"FAKE_SYSTEMCTL_FAIL=stop:" + decomServiceUnit}, strictStop...)))
		if !run.Failed() {
			t.Fatalf("expected a failed run\n%s", run.Raw)
		}
		msg := run.messages()
		if !strings.Contains(msg, "Files already removed: none") {
			t.Errorf("nothing was removed yet:\n%s", msg)
		}
		for _, rel := range []string{decomScript, decomService, decomTimer} {
			if !strings.Contains(msg, h.p(rel)) {
				t.Errorf("the rescue must list %s as present:\n%s", rel, msg)
			}
		}
	})
}

// activeStateOf asks the fake systemctl what it reports for a unit now.
func (h *resticHarness) activeStateOf(unit string) string {
	h.t.Helper()
	cmd := exec.Command(filepath.Join(h.bin, "systemctl"), "show", "--property=ActiveState", unit)
	cmd.Env = append(os.Environ(), "FAKE_SYSTEMCTL_DIR="+h.state, "FAKE_UNIT_DIR="+h.p("etc/systemd/system"))
	out, err := cmd.Output()
	if err != nil {
		h.t.Fatal(err)
	}
	h.resetCallsKeep(len(out))
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "ActiveState="))
}

// resetCallsKeep drops the calls.log line the helper's own `show` just wrote, so
// assertions on the playbook's calls are not disturbed.
func (h *resticHarness) resetCallsKeep(_ int) {
	calls := h.calls()
	if len(calls) == 0 {
		return
	}
	calls = calls[:len(calls)-1]
	body := ""
	if len(calls) > 0 {
		body = strings.Join(calls, "\n") + "\n"
	}
	if err := os.WriteFile(filepath.Join(h.state, "calls.log"), []byte(body), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// On real systemd a stopped running oneshot ends as ActiveState=failed and, once
// its unit file is removed, stays behind as a not-found/failed ghost: it is
// listed by `systemctl --failed` and the host reports "degraded". The
// decommission clears exactly that, and only that.
func TestRegression_ResticMaintenanceDecommissionClearsTheFailedStateItLeavesBehind(t *testing.T) {
	t.Parallel()

	t.Run("a stop that ends the service failed is followed by reset-failed after the reload", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedMaintenance()
		h.seedRuntime(decomServiceUnit, "activating", "start")
		run := h.run(decomOpts(append([]string{stopEndsFailed}, strictStop...)))
		if run.Failed() {
			t.Fatalf("decommission failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		calls := h.calls()
		reload := indexOfCall(calls, "daemon-reload")
		reset := indexOfCall(calls, "reset-failed "+decomServiceUnit)
		if reset < 0 || reload < 0 || reset < reload {
			t.Fatalf("reset-failed must run after daemon-reload (reload %d, reset %d): %v", reload, reset, calls)
		}
		if got := h.callsMatching("reset-failed"); len(got) != 1 {
			t.Fatalf("reset-failed must be called only for the failed service: %v", got)
		}
		if got := h.activeStateOf(decomServiceUnit); got != "inactive" {
			t.Fatalf("the service must end inactive, not a failed ghost, got %q", got)
		}
		requireMarker(t, h.run(decomOpts(strictStop, "inspect")), "true")
	})

	t.Run("a service that is already failed is reset without a stop", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedMaintenance()
		h.seedRuntime(decomServiceUnit, "failed", "failed")
		run := h.run(decomOpts(strictStop))
		if run.Failed() {
			t.Fatalf("decommission failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if got := h.callsMatching("stop " + decomServiceUnit); len(got) != 0 {
			t.Fatalf("a failed service must not be stopped: %v", got)
		}
		if got := h.callsMatching("reset-failed " + decomServiceUnit); len(got) != 1 {
			t.Fatalf("want one reset-failed of the service: %v", h.calls())
		}
		if got := h.activeStateOf(decomServiceUnit); got != "inactive" {
			t.Fatalf("the service must end inactive, got %q", got)
		}
	})

	t.Run("an idle host and a never-installed host never call reset-failed", func(t *testing.T) {
		t.Parallel()
		idle := newResticHarness(t)
		idle.seedMaintenance()
		if run := idle.run(decomOpts(strictStop)); run.Failed() {
			t.Fatalf("idle: %s\n%s", run.failureMsg(), run.Raw)
		}
		if got := idle.callsMatching("reset-failed"); len(got) != 0 {
			t.Fatalf("an inactive unit must not be reset (real systemd: rc 1 for an unloaded unit): %v", got)
		}
		fresh := newResticHarness(t)
		if run := fresh.run(decomOpts(strictStop)); run.Failed() {
			t.Fatalf("never installed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if got := fresh.callsMatching("reset-failed"); len(got) != 0 {
			t.Fatalf("a never-installed unit must not be reset: %v", got)
		}
	})

	t.Run("a failed reset fails the run and the rescue reports the files as gone", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedMaintenance()
		h.seedRuntime(decomServiceUnit, "activating", "start")
		run := h.run(decomOpts(append([]string{stopEndsFailed, "FAKE_SYSTEMCTL_FAIL=reset-failed:" + decomServiceUnit}, strictStop...)))
		if !run.Failed() {
			t.Fatalf("a failed reset-failed must fail the run\n%s", run.Raw)
		}
		if h.anyMaintenanceFile() {
			t.Fatal("test setup: the files should be removed before the reset")
		}
		msg := run.messages()
		if !strings.Contains(msg, "Files still present: none") || strings.Contains(msg, "still in place") {
			t.Errorf("the rescue must say the files are gone:\n%s", msg)
		}
		if !strings.Contains(msg, "injected failure") {
			t.Errorf("the failure of reset-failed must be surfaced:\n%s", msg)
		}
	})

	t.Run("check mode resets nothing", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedMaintenance()
		h.seedRuntime(decomServiceUnit, "failed", "failed")
		run := h.run(resticRunOpts{
			Playbook: "restic-maintenance-decommission.yml", PlaybookDir: "decommission",
			Groups: map[string][]string{"restic-maintainer": {"localhost"}},
			Env:    strictStop, Check: true,
		})
		if run.Failed() {
			t.Fatalf("--check failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if got := h.callsMatching("reset-failed"); len(got) != 0 {
			t.Fatalf("--check called reset-failed: %v", got)
		}
		if got := h.runtimeState(decomServiceUnit); got != "failed failed" {
			t.Fatalf("--check changed the service state to %q", got)
		}
	})
}
