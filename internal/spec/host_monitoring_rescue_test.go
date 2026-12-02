package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// Behavior tests for host-monitoring-apply.yml's rescue (kjelly/pilot#399).
//
// The old rescue stopped and disabled node_exporter whatever step failed, so an
// apt download timeout, or a `--tags` run that failed early, took the
// monitoring of a healthy host down. The rescue now puts back only what the run
// changed. These tests run the PRODUCTION play, block and rescue, through a real
// ansible-playbook with a fake systemctl (restic_apply_testlib_test.go). The
// steps that install packages, create the user or download the release are
// replaced or dropped, and root ownership is removed because the test is not
// root; the gates, the read-only rollback probes, the block's other tasks and
// the rescue are untouched.

const (
	hmService        = "node_exporter.service"
	hmOldBinary      = "#!/bin/sh\necho 'node_exporter, version 1.11.0 (old build)'\n"
	hmNewBinary      = "#!/bin/sh\necho 'node_exporter, version 1.12.1 (new build)'\n"
	hmOldUnit        = "[Unit]\nDescription=previous node exporter\n[Service]\nExecStart=/previous\n"
	hmOldWebConfig   = "basic_auth_users:\n  prometheus: $2y$10$SENTINEL-OLD-BCRYPT-HASH-0001\n"
	hmOldFingerprint = "SENTINEL-OLD-CREDENTIAL-FINGERPRINT-0002"
	hmNewHashMarker  = "SENTINEL-NEW-BCRYPT-HASH-0003" // printed by the htpasswd shim
	hmOldHashMarker  = "SENTINEL-OLD-BCRYPT-HASH-0001"
	hmBasicAuthPass  = "SENTINEL-BASIC-AUTH-PASSWORD-0004"
)

// hostMonitoringTransform rewrites the loaded production play for the test.
func hostMonitoringTransform(play map[string]any) {
	tasks := play["tasks"].([]any)
	blockTask := tasks[0].(map[string]any)
	var kept []any
	for _, raw := range blockTask["block"].([]any) {
		m := raw.(map[string]any)
		name, _ := m["name"].(string)
		switch {
		case strings.HasPrefix(name, "Step 1:"), // creates a system user
			strings.HasPrefix(name, "Step 3:"), // extracts the tarball (the test stages the extracted dir)
			strings.HasPrefix(name, "Step 5:"): // installs htpasswd (apt/dnf); a shim stands in
			continue
		case strings.HasPrefix(name, "Step 2:"):
			// The download is a stand-in that registers the same result: changed
			// when the pinned version is not installed. test_download_cmd=false
			// makes it fail, like a download timeout.
			kept = append(kept, map[string]any{
				"name":                    "Step 2: Download node_exporter (test stand-in)",
				"tags":                    m["tags"],
				"when":                    m["when"],
				"register":                "node_exporter_download",
				"changed_when":            true,
				"ansible.builtin.command": "{{ test_download_cmd | default('true') }}",
			})
			continue
		}
		for _, v := range m {
			if args, ok := v.(map[string]any); ok {
				delete(args, "owner")
				delete(args, "group")
			}
		}
		kept = append(kept, m)
	}
	blockTask["block"] = kept
}

func hostMonitoringArch(t *testing.T) string {
	t.Helper()
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return runtime.GOARCH
	}
	t.Skipf("host-monitoring pins release checksums for amd64 and arm64 only, not %s", runtime.GOARCH)
	return ""
}

// stageRelease puts the "extracted release" where Step 4 copies it from.
func (h *resticHarness) stageRelease(t *testing.T) {
	t.Helper()
	h.write("tmp/node_exporter-1.12.1.linux-"+hostMonitoringArch(t)+"/node_exporter", hmNewBinary, 0o755)
}

// seedHealthyMonitoring installs the previous generation of everything the
// apply writes, with the service enabled and active.
func (h *resticHarness) seedHealthyMonitoring() {
	h.t.Helper()
	h.write("usr/local/bin/node_exporter", hmOldBinary, 0o755)
	h.write("etc/node_exporter/web-config.yml", hmOldWebConfig, 0o640)
	h.write("etc/node_exporter/.basic_auth.fingerprint", hmOldFingerprint, 0o600)
	h.seedUnit(hmService, hmOldUnit, true, true)
}

// hostMonitoringState is every file the apply writes, for before/after checks.
func (h *resticHarness) hostMonitoringState() map[string]string {
	state := map[string]string{}
	for _, rel := range []string{
		"usr/local/bin/node_exporter", "etc/systemd/system/" + hmService,
		"etc/node_exporter/web-config.yml", "etc/node_exporter/.basic_auth.fingerprint",
	} {
		content, ok := h.read(rel)
		if !ok {
			content = "<absent>"
		}
		state[rel] = content
	}
	return state
}

func (h *resticHarness) assertHostMonitoringState(want map[string]string) {
	h.t.Helper()
	for rel, content := range want {
		got, ok := h.read(rel)
		if !ok {
			got = "<absent>"
		}
		if got != content {
			h.t.Fatalf("%s was not left as it should be:\n got %q\nwant %q", rel, got, content)
		}
	}
}

// leftoverBackups lists the previous-binary copies Step 4 makes.
func (h *resticHarness) leftoverBackups() []string {
	matches, _ := filepath.Glob(h.p("usr/local/bin/node_exporter.*"))
	return matches
}

func hostMonitoringOpts(h *resticHarness, extra map[string]any) resticRunOpts {
	vars := map[string]any{
		"node_exporter_basic_auth_password": hmBasicAuthPass,
		// An unlikely port, so the port-occupied detection finds nothing on the
		// machine running the test.
		"node_exporter_port":           59117,
		"node_exporter_binary_path":    h.p("usr/local/bin/node_exporter"),
		"node_exporter_unit_path":      h.p("etc/systemd/system/" + hmService),
		"node_exporter_webconfig_path": h.p("etc/node_exporter/web-config.yml"),
		"node_exporter_textfile_dir":   h.p("var/lib/node_exporter/textfile"),
		"node_exporter_download_dir":   h.p("tmp"),
	}
	for k, v := range extra {
		vars[k] = v
	}
	return resticRunOpts{
		Playbook:  "host-monitoring-apply.yml",
		Groups:    map[string][]string{"host-monitoring": {"localhost"}},
		Extra:     vars,
		Transform: hostMonitoringTransform,
	}
}

func stoppedOrDisabled(h *resticHarness) []string {
	var out []string
	for _, c := range h.callsMatching(hmService) {
		if strings.HasPrefix(c, "stop") || strings.HasPrefix(c, "disable") {
			out = append(out, c)
		}
	}
	return out
}

func TestRegression_HostMonitoringRescueOnlyUndoesWhatTheRunChanged(t *testing.T) {
	t.Parallel()
	hostMonitoringArch(t)

	t.Run("a failure before anything changed leaves a healthy host alone", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedHealthyMonitoring()
		h.stageRelease(t)
		before := h.hostMonitoringState()
		h.resetCalls()

		// The release download times out: nothing on the host was rewritten.
		failing := hostMonitoringOpts(h, map[string]any{"test_download_cmd": "false"})
		run := h.run(failing)
		if !run.Failed() {
			t.Fatalf("expected the apply to fail:\n%s", run.Raw)
		}
		if !run.ran("ROLLBACK — surface the original failure") {
			t.Fatalf("the rescue did not run:\n%s", run.Raw)
		}
		if got := stoppedOrDisabled(h); len(got) > 0 {
			t.Fatalf("a healthy node_exporter was stopped or disabled: %v", got)
		}
		if !h.flag(hmService, "enabled") || !h.flag(hmService, "active") {
			t.Fatal("the service of a healthy host must still be enabled and active")
		}
		h.assertHostMonitoringState(before)
		if !strings.Contains(run.finalMsg(), "did not start, enable or restart it") {
			t.Fatalf("the final message must say the service was not touched: %s", run.finalMsg())
		}
	})

	t.Run("a failure after the binary was replaced puts the old binary back and does not stop the service", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedHealthyMonitoring()
		h.stageRelease(t)
		before := h.hostMonitoringState()
		h.resetCalls()

		// Step 4 replaces the binary; the new credential then needs htpasswd,
		// which fails (the apt mirror was down in the incident this models).
		failing := hostMonitoringOpts(h, nil)
		failing.Env = []string{"FAKE_HTPASSWD_FAIL=1"}
		run := h.run(failing)
		if !run.Failed() {
			t.Fatalf("expected the apply to fail:\n%s", run.Raw)
		}
		if step4, ok := run.task("Step 4:"); !ok || !step4.Changed {
			t.Fatalf("the premise of this test is that Step 4 replaced the binary before the failure: %+v", step4)
		}
		if tk, ok := run.task("Step 8:"); !ok || !tk.Failed {
			t.Fatalf("the premise of this test is a failed Step 8, got %+v", tk)
		}
		if got := stoppedOrDisabled(h); len(got) > 0 {
			t.Fatalf("the service process was never touched, but it was stopped or disabled: %v", got)
		}
		if !h.flag(hmService, "enabled") || !h.flag(hmService, "active") {
			t.Fatal("the service must still be enabled and active")
		}
		h.assertHostMonitoringState(before)
		if left := h.leftoverBackups(); len(left) > 0 {
			t.Fatalf("the kept binary copy must be removed once it was put back: %v", left)
		}
	})

	t.Run("a restart that fails restores the old files and starts the old service again", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedHealthyMonitoring()
		h.stageRelease(t)
		before := h.hostMonitoringState()
		h.resetCalls()

		// The new build does not come up: the restart fails and has stopped the
		// old process. The failed task reports changed=false, so only a rescue
		// that counts a failed task as "touched" notices.
		failing := hostMonitoringOpts(h, nil)
		failing.Env = []string{"FAKE_SYSTEMCTL_FAIL=restart:" + hmService}
		run := h.run(failing)
		if !run.Failed() {
			t.Fatalf("expected the apply to fail:\n%s", run.Raw)
		}
		if restart, ok := run.task("Step 13:"); !ok || !restart.Failed || restart.Changed {
			t.Fatalf("the premise of this test is a failed, changed=false restart, got %+v", restart)
		}
		if start, ok := run.task("Step 12:"); !ok || start.Changed || start.Failed {
			t.Fatalf("the premise of this test is that Step 12 did not change a running service, got %+v", start)
		}
		h.assertHostMonitoringState(before)
		if left := h.leftoverBackups(); len(left) > 0 {
			t.Fatalf("the kept binary copy must be removed once it was put back: %v", left)
		}
		if !h.flag(hmService, "enabled") || !h.flag(hmService, "active") {
			t.Fatalf("the old service must be running again, as it was before this run (enabled=%v active=%v); calls: %v",
				h.flag(hmService, "enabled"), h.flag(hmService, "active"), h.calls())
		}
		if strings.Contains(run.Raw, hmOldHashMarker) || strings.Contains(run.Raw, hmNewHashMarker) {
			t.Fatal("the credential hash of web-config.yml must not appear in the output (no_log)")
		}
	})

	t.Run("a failure on a fresh host removes everything this run created", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.stageRelease(t)
		h.resetCalls()

		// `enable` works and the `start` after it fails.
		failing := hostMonitoringOpts(h, nil)
		failing.Env = []string{"FAKE_SYSTEMCTL_FAIL=start:" + hmService}
		run := h.run(failing)
		if !run.Failed() {
			t.Fatalf("expected the apply to fail:\n%s", run.Raw)
		}
		if start, ok := run.task("Step 12:"); !ok || !start.Failed {
			t.Fatalf("the premise of this test is a failed Step 12, got %+v", start)
		}
		for _, rel := range []string{
			"usr/local/bin/node_exporter", "etc/systemd/system/" + hmService,
			"etc/node_exporter/web-config.yml", "etc/node_exporter/.basic_auth.fingerprint",
		} {
			if h.exists(rel) {
				t.Fatalf("%s must be removed after a failed first apply (no credential or unit left behind)", rel)
			}
		}
		if h.flag(hmService, "enabled") || h.flag(hmService, "active") {
			t.Fatal("the service this run enabled must be stopped and disabled again")
		}
		if left := h.leftoverBackups(); len(left) > 0 {
			t.Fatalf("no binary copy may be left behind: %v", left)
		}
	})

	t.Run("a successful upgrade keeps no backup and a second apply changes nothing", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedHealthyMonitoring()
		h.stageRelease(t)
		h.resetCalls()

		opts := hostMonitoringOpts(h, nil)
		run := h.run(opts)
		if run.Failed() {
			t.Fatalf("upgrade failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if got, _ := h.read("usr/local/bin/node_exporter"); got != hmNewBinary {
			t.Fatalf("the binary was not upgraded: %q", got)
		}
		if len(h.callsMatching(hmService, "restart")) == 0 {
			t.Fatalf("the upgraded binary must be restarted: %v", h.calls())
		}
		if left := h.leftoverBackups(); len(left) > 0 {
			t.Fatalf("Step 14 must remove the previous-binary copy after a successful apply: %v", left)
		}
		if again := h.run(opts); again.Failed() || again.anyChanged() {
			t.Fatalf("second apply: failed=%v changed=%v\n%s", again.Failed(), again.anyChanged(), again.Raw)
		}
	})
}

func TestRegression_HostMonitoringRollbackProbes(t *testing.T) {
	t.Parallel()
	hostMonitoringArch(t)

	t.Run("a systemd that cannot be read fails closed before any change and runs no rescue", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.stageRelease(t)
		opts := hostMonitoringOpts(h, nil)
		opts.Env = []string{"FAKE_SYSTEMCTL_SHOW_FAIL=1"}
		run := h.run(opts)
		if !run.Failed() || !strings.Contains(run.failureMsg(), "cannot read the original state of node_exporter.service") {
			t.Fatalf("expected the fail-closed gate, got failed=%v %q", run.Failed(), run.failureMsg())
		}
		if h.exists("usr/local/bin/node_exporter") || h.exists("etc/node_exporter/web-config.yml") {
			t.Fatal("nothing may be written when the original state cannot be read")
		}
		for _, tk := range run.Tasks {
			if strings.HasPrefix(tk.Name, "ROLLBACK") {
				t.Fatalf("the rescue must not run for a refusal outside the block: %s", tk.Name)
			}
		}
	})

	t.Run("a host whose port is served by something else needs no systemctl", func(t *testing.T) {
		t.Parallel()
		if _, err := exec.LookPath("ss"); err != nil {
			t.Skipf("ss not installed: %v", err)
		}
		// The Kubernetes DaemonSet case: some other process owns the port. Such a
		// host may not have systemd at all (Talos, Flatcar), so the new probes
		// must not run there.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		port := ln.Addr().(*net.TCPAddr).Port

		h := newResticHarness(t)
		h.stageRelease(t)
		opts := hostMonitoringOpts(h, map[string]any{"node_exporter_port": port})
		opts.Env = []string{"FAKE_SYSTEMCTL_SHOW_FAIL=1"}
		run := h.run(opts)
		if run.Failed() {
			t.Fatalf("a host served by something else must still be skipped, not failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if !run.ran("Report: skipping native install") {
			t.Fatalf("the skip report did not run (port %s):\n%s", strconv.Itoa(port), run.Raw)
		}
		for _, name := range []string{"Step 0:", "Step 0b:", "Step 0c:"} {
			if run.ran(name) {
				t.Fatalf("%s must be skipped on a host the play does not manage", name)
			}
		}
		if h.exists("usr/local/bin/node_exporter") {
			t.Fatal("nothing may be installed on a host served by something else")
		}
	})

	t.Run("--check on a fresh host succeeds and changes nothing", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.stageRelease(t)
		opts := hostMonitoringOpts(h, nil)
		opts.Check = true
		run := h.run(opts)
		if run.Failed() {
			t.Fatalf("--check on a fresh host failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if h.exists("usr/local/bin/node_exporter") || h.exists("etc/systemd/system/"+hmService) {
			t.Fatal("--check must not install anything")
		}
		if got := h.callsMatching(hmService, "enable"); len(got) > 0 {
			t.Fatalf("--check must not enable the service: %v", got)
		}
	})
}

// web-config.yml holds the bcrypt hash and .basic_auth.fingerprint a hash of the
// credential. The read-only rollback probe slurps both (as base64) and the
// rescue writes them back, so the only thing keeping them out of Ansible's
// output is the no_log on those tasks. The runs below go through the probe and,
// for the failing one, through the restore, and look in the whole callback
// output for the files that existed before the run (whole content and the
// sentinels in it), the new hash and the configured password, each as plain
// text and as base64. Removing the no_log of the probe or of the restore puts
// the old files' base64 into the output.
func TestRegression_HostMonitoringCredentialsStayOutOfOutput(t *testing.T) {
	t.Parallel()
	hostMonitoringArch(t)
	newFingerprint := sha256.Sum256([]byte("prometheus:" + hmBasicAuthPass))
	secrets := []string{
		hmOldWebConfig, hmOldHashMarker, hmOldFingerprint,
		hmNewHashMarker, hmBasicAuthPass, hex.EncodeToString(newFingerprint[:]),
	}

	t.Run("a failing run that reads the old credential files and restores them", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedHealthyMonitoring()
		h.stageRelease(t)
		before := h.hostMonitoringState()
		failing := hostMonitoringOpts(h, nil)
		failing.Env = []string{"FAKE_SYSTEMCTL_FAIL=restart:" + hmService}
		run := h.run(failing)
		if !run.Failed() {
			t.Fatalf("expected the apply to fail:\n%s", run.Raw)
		}
		// The premise: the probe read the existing files, the run wrote the new
		// credential, and the rescue put the old files back.
		if !run.ran("Step 0c:") || !run.ran("ROLLBACK — restore the small files that existed before this run") {
			t.Fatalf("the premise of this test is that the probe and the restore both ran:\n%v", run.Tasks)
		}
		if tk, ok := run.task("Step 9: Render web-config.yml"); !ok || !tk.Changed {
			t.Fatalf("the premise of this test is that the new credential was written before the failure: %+v", tk)
		}
		h.assertHostMonitoringState(before)
		assertNoSecretInOutput(t, run, "failing run", secrets...)
	})

	t.Run("a successful run that reads the old credential files and replaces them", func(t *testing.T) {
		t.Parallel()
		h := newResticHarness(t)
		h.seedHealthyMonitoring()
		h.stageRelease(t)
		run := h.run(hostMonitoringOpts(h, nil))
		if run.Failed() {
			t.Fatalf("upgrade failed: %s\n%s", run.failureMsg(), run.Raw)
		}
		if !run.ran("Step 0c:") {
			t.Fatalf("the premise of this test is that the probe read the existing files:\n%v", run.Tasks)
		}
		if got, _ := h.read("etc/node_exporter/web-config.yml"); !strings.Contains(got, hmNewHashMarker) || strings.Contains(got, hmOldHashMarker) {
			t.Fatalf("the premise of this test is that web-config.yml now holds the new hash, got %q", got)
		}
		assertNoSecretInOutput(t, run, "successful run", secrets...)
	})
}
