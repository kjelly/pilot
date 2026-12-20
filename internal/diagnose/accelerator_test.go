package diagnose

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func smiResult(rc int, stdout, stderr string) AdHocResult {
	return AdHocResult{RCKnown: true, RC: rc, Stdout: stdout, Stderr: stderr}
}

func TestAcceleratorSteps(t *testing.T) {
	steps := AcceleratorSteps("nvidia", 5*time.Second)
	if len(steps) != 2 || steps[0].ID != "accelerator-driver" || steps[1].ID != "accelerator-smi" {
		t.Fatalf("steps = %+v", steps)
	}
	if steps[0].Command != "cat /sys/module/nvidia/version" {
		t.Fatalf("driver probe = %q", steps[0].Command)
	}
	// nvidia-smi never runs without a limit of its own: a wedged driver hangs it.
	for _, tc := range []struct {
		step time.Duration
		want string
	}{
		{0, "timeout -k 2 10 nvidia-smi -L"},                                    // default 20s budget, capped
		{5 * time.Second, "timeout -k 2 2 nvidia-smi -L"},                       // minimum
		{12 * time.Second, "timeout -k 2 7 nvidia-smi -L"},                      // budget - grace - slack
		{120 * time.Second, "timeout -k 2 10 nvidia-smi -L"},                    // cap
		{time.Second, "timeout -k 2 2 nvidia-smi -L"},                           // never below the minimum
		{20 * time.Second, "timeout -k 2 10 nvidia-smi -L"},                     // 15s -> cap
		{9 * time.Second, "timeout -k 2 4 nvidia-smi -L"},                       // 9-2-3
		{10*time.Second + 500*time.Millisecond, "timeout -k 2 5 nvidia-smi -L"}, // whole seconds
	} {
		got := AcceleratorSteps("nvidia", tc.step)[1].Command
		if got != tc.want {
			t.Errorf("step budget %s: %q, want %q", tc.step, got, tc.want)
		}
		// The limit plus the kill grace and launch slack stays inside the budget
		// (when the budget is large enough to hold the minimum limit at all).
		if tc.step >= 7*time.Second {
			var inner int
			if _, err := fmt.Sscanf(got, "timeout -k 2 %d", &inner); err != nil {
				t.Fatalf("cannot read the inner limit of %q: %v", got, err)
			}
			if time.Duration(inner)*time.Second+smiKillGrace+smiSlack > tc.step {
				t.Errorf("budget %s cannot hold %q", tc.step, got)
			}
		}
	}
	if AcceleratorSteps("amd", time.Second) != nil || AcceleratorSteps("", time.Second) != nil {
		t.Fatal("an unknown accelerator kind produced steps")
	}
	for _, s := range steps {
		if containsJinja(s.Command) {
			t.Fatalf("%q holds a Jinja delimiter", s.Command)
		}
	}
}

func TestObserveAccelerator(t *testing.T) {
	moduleOK := smiResult(0, string(readTestdata(t, "dcgm/nvidia-module-version.txt")), "")
	moduleMissing := smiResult(1, "", string(readTestdata(t, "dcgm/nvidia-module-missing.stderr")))
	smiOK := smiResult(0, string(readTestdata(t, "dcgm/nvidia-smi-L.txt")), "")
	noDevices := smiResult(6, string(readTestdata(t, "dcgm/nvidia-smi-no-devices.synthetic.txt")), "")
	noDevicesStderr := smiResult(6, "", string(readTestdata(t, "dcgm/nvidia-smi-no-devices.synthetic.txt")))
	driverGone := smiResult(9, "", string(readTestdata(t, "dcgm/nvidia-smi-driver-unavailable.synthetic.txt")))
	driverGoneStdout := smiResult(9, string(readTestdata(t, "dcgm/nvidia-smi-driver-unavailable.synthetic.txt")), "")
	mismatch := smiResult(18, "", string(readTestdata(t, "dcgm/nvidia-smi-version-mismatch.synthetic.txt")))
	unreach := AdHocResult{Unreachable: true}
	missing, err := os.ReadFile("testdata/adhoc/missing-executable.json")
	if err != nil {
		t.Fatal(err)
	}
	toolMissing, err := DecodeAdHocResult(string(missing), "localhost")
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		driver, smi AdHocResult
		overall     string
		driverSt    string
		smiSt       string
		gpus        int
	}{
		"healthy (real captures)":               {moduleOK, smiOK, StatusOK, StatusOK, StatusOK, 1},
		"module loaded, smi found no GPU":       {moduleOK, noDevices, StatusNoGPU, StatusOK, StatusNoGPU, 0},
		"no devices message on stderr":          {moduleOK, noDevicesStderr, StatusNoGPU, StatusOK, StatusNoGPU, 0},
		"module loaded, driver unavailable":     {moduleOK, driverGone, StatusDriverUnavailable, StatusOK, StatusDriverUnavailable, 0},
		"driver message on stdout":              {moduleOK, driverGoneStdout, StatusDriverUnavailable, StatusOK, StatusDriverUnavailable, 0},
		"library mismatch":                      {moduleOK, mismatch, StatusDriverUnavailable, StatusOK, StatusDriverUnavailable, 0},
		"module not loaded, tool missing":       {moduleMissing, smiResult(127, "", "timeout: failed to run command 'nvidia-smi': No such file or directory"), StatusNotLoaded, StatusNotLoaded, StatusToolMissing, 0},
		"module not loaded, smi driver message": {moduleMissing, driverGone, StatusNotLoaded, StatusNotLoaded, StatusDriverUnavailable, 0},
		"module loaded, tool missing":           {moduleOK, smiResult(127, "", "timeout: failed to run command 'nvidia-smi': No such file or directory"), StatusToolMissing, StatusOK, StatusToolMissing, 0},
		// The program Ansible starts is `timeout`: its absence says nothing about nvidia-smi.
		"module loaded, timeout missing (ansible)": {moduleOK, toolMissing, StatusUnknown, StatusOK, StatusUnknown, 0},
		"module not loaded, timeout missing":       {moduleMissing, toolMissing, StatusNotLoaded, StatusNotLoaded, StatusUnknown, 0},
		"smi hung (timeout rc 124)":                {moduleOK, smiResult(124, "", ""), StatusTimeout, StatusOK, StatusTimeout, 0},
		"smi hung and had to be killed (137)":      {moduleOK, smiResult(137, "", ""), StatusTimeout, StatusOK, StatusTimeout, 0},
		"smi could not be exec'd (126)":            {moduleOK, smiResult(126, "", "Permission denied"), StatusFailed, StatusOK, StatusFailed, 0},
		"smi refused by the device (rc 4)":         {moduleOK, smiResult(4, "", "Insufficient Permissions"), StatusPermissionDenied, StatusOK, StatusPermissionDenied, 0},
		"smi fails with an unknown code":           {moduleOK, smiResult(2, "", "bad flag"), StatusFailed, StatusOK, StatusFailed, 0},
		"smi succeeds but lists nothing":           {moduleOK, smiResult(0, "", ""), StatusFailed, StatusOK, StatusFailed, 0},
		"driver probe failed, smi healthy":         {smiResult(2, "", "cat: weird"), smiOK, StatusOK, StatusFailed, StatusOK, 1},
		"host unreachable":                         {unreach, unreach, StatusUnknown, StatusUnknown, StatusUnknown, 0},
		"driver unreachable, smi no GPU":           {unreach, noDevices, StatusNoGPU, StatusUnknown, StatusNoGPU, 0},
		"module loaded, smi never answered":        {moduleOK, unreach, StatusUnknown, StatusOK, StatusUnknown, 0},
		"runner timeout on smi":                    {moduleOK, AdHocResult{RunErr: fmt.Errorf("ansible diagnose step timed out after 5s")}, StatusTimeout, StatusOK, StatusTimeout, 0},
		"unexpected module version format":         {smiResult(0, "garbage; rm -rf", ""), smiOK, StatusOK, StatusUnknown, StatusOK, 1},
		"module version file unreadable (rc 13)":   {smiResult(1, "", "cat: x: Permission denied"), smiOK, StatusOK, StatusFailed, StatusOK, 1},
	} {
		t.Run(name, func(t *testing.T) {
			got := ObserveAccelerator("nvidia", tc.driver, tc.smi)
			if got.Status != tc.overall || got.Driver.Status != tc.driverSt || got.SMI.Status != tc.smiSt || got.SMI.GPUCount != tc.gpus {
				t.Fatalf("accelerator = %s / driver %s / smi %s / %d gpus: %+v", got.Status, got.Driver.Status, got.SMI.Status, got.SMI.GPUCount, got)
			}
			if got.Status != StatusOK && got.Reason == "" {
				t.Fatalf("no reason for %s", got.Status)
			}
			if got.Kind != "nvidia" || strings.Join(got.StepIDs, ",") != "accelerator-driver,accelerator-smi" {
				t.Fatalf("kind/steps = %q %v", got.Kind, got.StepIDs)
			}
		})
	}
	healthy := ObserveAccelerator("nvidia", moduleOK, smiOK)
	if healthy.Driver.Version != "620.73.04" {
		t.Fatalf("driver version = %q", healthy.Driver.Version)
	}
	// The version is a format-checked token; whatever else the file holds is dropped.
	if got := observeNvidiaModule(smiResult(0, "1.2.3\nextra", "")); got.Status != StatusUnknown || got.Version != "" {
		t.Fatalf("multi-line version accepted: %+v", got)
	}
}

// `timeout -k 2 N nvidia-smi -L` can be "not found" in two ways, and a third
// look-alike is nvidia-smi exiting 127 itself. Only the first is a missing
// nvidia-smi; the stderr texts are real captures of timeout(1) from GNU
// coreutils, uutils and busybox (testdata/dcgm/timeout-command-not-found.*).
func TestObserveNvidiaSMIToolMissingIsNotTimeoutMissing(t *testing.T) {
	moduleOK := smiResult(0, "620.73.04\n", "")
	for _, name := range []string{"gnu", "gnu-c-locale", "uutils", "busybox"} {
		t.Run("timeout reports nvidia-smi missing, "+name, func(t *testing.T) {
			stderr := string(readTestdata(t, "dcgm/timeout-command-not-found."+name+".stderr"))
			got := ObserveAccelerator("nvidia", moduleOK, smiResult(127, "", stderr))
			if got.SMI.Status != StatusToolMissing || !strings.Contains(got.SMI.Reason, "nvidia-smi was not found") {
				t.Fatalf("smi = %+v", got.SMI)
			}
		})
	}

	missingExec, err := os.ReadFile("testdata/adhoc/missing-executable.json")
	if err != nil {
		t.Fatal(err)
	}
	launcherMissing, err := DecodeAdHocResult(string(missingExec), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("ansible could not start timeout itself", func(t *testing.T) {
		got := ObserveAccelerator("nvidia", moduleOK, launcherMissing)
		if got.SMI.Status != StatusUnknown || got.Status != StatusUnknown {
			t.Fatalf("a missing `timeout` was reported as %s: %+v", got.SMI.Status, got.SMI)
		}
		if !strings.Contains(got.SMI.Reason, "`timeout`") || !strings.Contains(got.SMI.Reason, "nvidia-smi was not run") {
			t.Fatalf("the reason does not name timeout: %q", got.SMI.Reason)
		}
		if got.SMI.Status == StatusToolMissing || strings.Contains(got.SMI.Reason, "nvidia-smi was not found") {
			t.Fatalf("a missing timeout was called a missing nvidia-smi: %+v", got.SMI)
		}
	})

	loader := strings.TrimSpace(string(readTestdata(t, "dcgm/nvidia-smi-missing-library.stderr")))
	for name, r := range map[string]AdHocResult{
		"nvidia-smi exits 127 because a library it loads is missing (real capture)": smiResult(127, "", loader),
		"127 with nothing on stderr":               smiResult(127, "", ""),
		"127 with a message that is not timeout's": smiResult(127, "", "nvidia-smi: No such file or directory"),
		"127 from a translated timeout message":    smiResult(127, "", "timeout: kein Befehl gefunden"),
		"timeout's text on stdout only":            smiResult(127, "timeout: failed to run command 'nvidia-smi': No such file or directory", ""),
	} {
		t.Run(name, func(t *testing.T) {
			got := ObserveAccelerator("nvidia", moduleOK, r)
			if got.SMI.Status != StatusFailed || got.Status != StatusFailed {
				t.Fatalf("an unattributed 127 is %s, want failed (no claim that the tool is missing): %+v", got.SMI.Status, got.SMI)
			}
			if !strings.Contains(got.SMI.Reason, "not shown whether nvidia-smi is missing") {
				t.Fatalf("the reason does not say it cannot tell: %q", got.SMI.Reason)
			}
		})
	}
}
