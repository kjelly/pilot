package diagnose

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455: a diagnosis reads each step's stdout, rc and message out of the JSON callback, which
// ansible-core 2.22 masks where a value equals a vault value. The documents are real captures of
// `ansible h1 -m shell -a "sh -c 'exit 2'; echo $?"` with a vault-encrypted vars file whose value is the
// number 2 (internal/tools/testdata/ansible-masked): 2.19 prints the echoed 2, 2.22 the placeholder.

func maskedCallback(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "tools", "testdata", "ansible-masked", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDecodeAdHocResultRefusesAMaskedStep(t *testing.T) {
	_, err := DecodeAdHocResult(maskedCallback(t, "json-rc-echo-a222-masked.json"), "h1")
	if err == nil || !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "ansible-core 2.19") {
		t.Fatalf("err = %v, want a refusal that names the placeholder and says what to do: the step's stdout is not what the host printed", err)
	}
	// A document whose numbers are masked is not JSON; the refusal says why.
	_, err = DecodeAdHocResult(maskedCallback(t, "json-number-a222-masked.json"), "h1")
	if err == nil || !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "ansible-core 2.19") {
		t.Fatalf("err = %v, want the JSON failure to say that Ansible masked it", err)
	}
}

func TestDecodeAdHocResultReadsTheSameStepWhenNothingIsMasked(t *testing.T) {
	res, err := DecodeAdHocResult(maskedCallback(t, "json-rc-echo-a219.json"), "h1")
	if err != nil || res.Stdout != "2" || !res.RCKnown || res.RC != 0 {
		t.Fatalf("DecodeAdHocResult = (%+v, %v), want the echoed 2 and the command's rc 0", res, err)
	}
}

// A step that went wrong is a RunErr, which is not an observation of the host.
func TestRunStepsReportsAMaskedStepAsARunError(t *testing.T) {
	run := func(_ context.Context, _ []string, _ int) (string, int, error) {
		return maskedCallback(t, "json-rc-echo-a222-masked.json"), 0, nil
	}
	results := RunSteps(context.Background(), run, "inventory.yml", "h1", []Step{{ID: "rc", Module: "shell", Command: "sh -c 'exit 2'; echo $?"}}, 5*time.Second)
	if len(results) != 1 || results[0].Result.RunErr == nil || results[0].Result.HasCommandResult() {
		t.Fatalf("results = %+v, want a RunErr and no command result", results)
	}
}

// Issue #455, the second half: ansible-core 2.22 masks the NAMES of a result's fields too. A vault
// value `stdout` prints the key as the placeholder, the decoder (which reads by name and ignores
// what it does not know) found no stdout, no rc and no failed, and the step read as a command that
// succeeded with an empty output. The captures are real 2.19.15 and 2.22.x runs
// (internal/tools/testdata/ansible-masked), one per field that went missing.
func TestDecodeAdHocResultRefusesAMaskedResultKey(t *testing.T) {
	for _, name := range []string{
		"json-key-stdout-a222-masked.json",
		"json-key-partial-a222-masked.json",
		"json-key-stderr-a222-masked.json",
		"json-key-unreachable-a222-masked.json",
		"json-key-failed-a222-masked.json",
		"json-key-collision-a222-masked.json",
	} {
		res, err := DecodeAdHocResult(maskedCallback(t, name), "h1")
		if !errors.Is(err, ansible.ErrMaskedResultKey) || !strings.Contains(err.Error(), "h1") {
			t.Errorf("%s: err = %v, want the masked-field-name refusal for h1", name, err)
		}
		if res.CommandSucceeded() || res.HasCommandResult() {
			t.Errorf("%s: result %+v is evidence of a command that succeeded; a field that is not there proves nothing", name, res)
		}
	}
	// The 2.19 twins print every name: the same decoder reads them as before.
	res, err := DecodeAdHocResult(maskedCallback(t, "json-key-stdout-a219.json"), "h1")
	if err != nil || res.Stdout != "2" || !res.RCKnown || res.RC != 0 || !res.CommandSucceeded() {
		t.Fatalf("stdout twin: DecodeAdHocResult = (%+v, %v), want the echoed 2 and a success", res, err)
	}
	if res, err := DecodeAdHocResult(maskedCallback(t, "json-key-unreachable-a219.json"), "h1"); err != nil || !res.Unreachable || res.CommandSucceeded() {
		t.Fatalf("unreachable twin: DecodeAdHocResult = (%+v, %v), want unreachable", res, err)
	}
	if res, err := DecodeAdHocResult(maskedCallback(t, "json-key-failed-a219.json"), "h1"); err != nil || !res.Failed || res.CommandSucceeded() {
		t.Fatalf("failed twin: DecodeAdHocResult = (%+v, %v), want failed", res, err)
	}
	// A masked VALUE that is not one the diagnosis reads (the dates of a vault value of 2) is not a
	// refusal.
	if res, err := DecodeAdHocResult(maskedCallback(t, "json-timestamps-a222-masked.json"), "h1"); err != nil || res.Stdout != "0" || !res.CommandSucceeded() {
		t.Fatalf("masked dates: DecodeAdHocResult = (%+v, %v), want the real stdout 0 and a success", res, err)
	}
}

// healthStepRunner answers every host_health step with a real 2.19 result document whose stdout is
// replaced by what that step would print on a healthy host, except failedUnits, which is the
// document the test passes.
func healthStepRunner(t *testing.T, failedUnits string) AdHocRunner {
	t.Helper()
	stdoutByCommand := map[string]string{
		"cat /proc/uptime":                                          "123456.78 98765.43\n",
		"cat /proc/loadavg":                                         "0.10 0.20 0.15 1/234 5678\n",
		"cat /proc/meminfo":                                         "MemTotal:       16384000 kB\nMemAvailable:   12000000 kB\n",
		"timedatectl show -p NTPSynchronized --value":               "yes\n",
		"ip -o link show":                                           "1: lo: <LOOPBACK,UP>\n",
		"systemctl is-active node_exporter":                         "active",
		"journalctl -k -p err --no-pager -n 20 2>/dev/null || true": "",
		"df -P -T -x tmpfs -x devtmpfs -x squashfs 2>/dev/null; echo ---INODES---; df -Pi -T -x tmpfs -x devtmpfs -x squashfs 2>/dev/null": "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100000 10000 90000 10% /\n---INODES---\nFilesystem Type Inodes IUsed IFree IUse% Mounted on\n/dev/sda1 ext4 100000 5000 95000 5% /\n",
	}
	base := maskedCallback(t, "json-key-stdout-a219.json")
	return func(_ context.Context, args []string, _ int) (string, int, error) {
		command := stepWords(t, args)
		if command == "systemctl list-units --state=failed --no-legend --plain --no-pager" {
			return failedUnits, 0, nil
		}
		stdout, ok := stdoutByCommand[command]
		if !ok {
			t.Fatalf("unexpected host_health command %q", command)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(base), &doc); err != nil {
			t.Fatal(err)
		}
		host := doc["plays"].([]any)[0].(map[string]any)["tasks"].([]any)[0].(map[string]any)["hosts"].(map[string]any)["h1"].(map[string]any)
		host["stdout"] = stdout
		host["stdout_lines"] = strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(out), 0, nil
	}
}

// The consequence of the decoder above: failed-units whose result lost its stdout read as an empty
// FailedUnits and host_health reported the host healthy.
func TestHostHealthDoesNotReadAMaskedFieldNameAsHealthy(t *testing.T) {
	health := func(failedUnits string) HostHealthOutput {
		results := RunSteps(context.Background(), healthStepRunner(t, failedUnits), "inventory.yml", "h1", HostHealthSteps(), 5*time.Second)
		return BuildHostHealthOutput(true, results)
	}
	// 2.19: the host has a failed unit (the capture's stdout, "2", stands for the unit list).
	out := health(maskedCallback(t, "json-key-stdout-a219.json"))
	if out.Verdict != "degraded" || len(out.FailedUnits) != 1 || out.FailedUnits[0] != "2" {
		t.Fatalf("unmasked: verdict %q, FailedUnits %q, want degraded with the unit the host printed", out.Verdict, out.FailedUnits)
	}
	// 2.22: the stdout key is the placeholder. The step is a run error and the verdict says the
	// evidence is not enough; it is never a healthy host with no failed units.
	out = health(maskedCallback(t, "json-key-stdout-a222-masked.json"))
	if out.Verdict != "insufficient_evidence" || len(out.FailedUnits) != 0 {
		t.Fatalf("masked: verdict %q, FailedUnits %q, want insufficient_evidence: a failed-units list that is not in the result is not an empty list", out.Verdict, out.FailedUnits)
	}
	var step StepResult
	for _, r := range out.Steps {
		if r.Step.ID == "failed-units" {
			step = r
		}
	}
	if !errors.Is(step.Result.RunErr, ansible.ErrMaskedResultKey) {
		t.Fatalf("the failed-units step's RunErr = %v, want the masked-field-name refusal", step.Result.RunErr)
	}
	// And the healthy host stays healthy: an empty list that Ansible really printed is empty.
	healthy := health(strings.Replace(maskedCallback(t, "json-key-stdout-a219.json"), `"stdout": "2"`, `"stdout": ""`, 1))
	if healthy.Verdict != "healthy" {
		t.Fatalf("unmasked, no failed units: verdict %q, want healthy", healthy.Verdict)
	}
}
