package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/diagnose"
)

// These tests run the diagnosis steps through a real ansible-core (the
// production runner, a local connection) and a real `timeout` and `ss`. The
// only fakes are the programs the host cannot be assumed to have: `docker`
// and `nvidia-smi` are scripts in a directory put first on PATH that print
// what the real tools printed (testdata/dcgm captures).

func requireDiagnoseTool(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		if os.Getenv("CI") != "" || os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
			t.Fatalf("%s is required in CI: %v", name, err)
		}
		t.Skipf("%s not installed: %v", name, err)
	}
}

func dcgmFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "diagnose", "testdata", "dcgm", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// fakeHostTools writes docker and nvidia-smi scripts into a directory that is
// put first on PATH. Every call of the fake docker appends its argv, one
// element per line and a blank line after the call, to <dir>/docker.argv.
type fakeHostTools struct{ dir string }

func newFakeHostTools(t *testing.T, dockerBody, smiBody string) fakeHostTools {
	t.Helper()
	dir := t.TempDir()
	if dockerBody != "" {
		script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> " + dir + "/docker.argv; done\nprintf '\\n' >> " + dir + "/docker.argv\n" + dockerBody
		if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if smiBody != "" {
		if err := os.WriteFile(filepath.Join(dir, "nvidia-smi"), []byte("#!/bin/sh\n"+smiBody), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return fakeHostTools{dir: dir}
}

func (f fakeHostTools) dockerCalls(t *testing.T) [][]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, "docker.argv"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	for _, block := range strings.Split(strings.TrimSpace(string(data)), "\n\n") {
		calls = append(calls, strings.Split(strings.TrimSpace(block), "\n"))
	}
	return calls
}

func runRealDiagnoseSteps(t *testing.T, steps []diagnose.Step, timeout time.Duration) []diagnose.StepResult {
	t.Helper()
	requireRealAnsible(t)
	inv := writeDiagnoseFixtureInventory(t)
	runtime, err := prepareDeployAnsibleRuntime(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := withDeployAnsibleRuntime(context.Background(), scopedDiagnoseAnsibleRuntime(runtime))
	return diagnose.RunSteps(ctx, realDiagnoseAdHocRunner(), inv, "web1", steps, timeout)
}

// The defect this change fixes: an ad-hoc `-a` string is templated by Ansible
// before it runs, so the old docker runtime-state command never reached
// Docker. The fake docker proves it was not run; the replacement is run, and
// each of the daemon's real answers is classified.
func TestRealAnsible_DockerInspectStepRunsAndIsClassified(t *testing.T) {
	const name = "pilot-dcgm-exporter"
	running := dcgmFixture(t, "inspect-running.json")
	exited := dcgmFixture(t, "inspect-exited-0.json")
	scenarios := map[string]struct {
		body   string
		status string
	}{
		"absent": {"printf '[]\\n'\nprintf '%s\\n' 'Error response from daemon: No such container: " + name + "' >&2\nexit 1\n", diagnose.StatusAbsent},
		"daemon unreachable (rc 1 and stdout [] like a missing container)": {"printf '[]\\n'\nprintf '%s\\n' " + shellQuote(strings.TrimSpace(dcgmFixture(t, "docker-daemon-unreachable.stderr"))) + " >&2\nexit 1\n", diagnose.StatusUnknown},
		"permission denied": {"printf '[]\\n'\nprintf '%s\\n' " + shellQuote(strings.TrimSpace(dcgmFixture(t, "docker-permission-denied.stderr"))) + " >&2\nexit 1\n", diagnose.StatusPermissionDenied},
		"running":           {"cat <<'JSON'\n" + running + "JSON\n", diagnose.StatusOK},
		"exited":            {"cat <<'JSON'\n" + exited + "JSON\n", diagnose.StatusExited},
	}
	for label, sc := range scenarios {
		t.Run(label, func(t *testing.T) {
			tools := newFakeHostTools(t, sc.body, "")
			results := runRealDiagnoseSteps(t, []diagnose.Step{diagnose.DockerInspectStep(name)}, 20*time.Second)
			if got := diagnose.ParseDockerInspect(name, results[0].Result).Section.Status; got != sc.status {
				t.Fatalf("status = %q, want %q; result=%+v", got, sc.status, results[0].Result)
			}
			calls := tools.dockerCalls(t)
			if len(calls) != 1 || strings.Join(calls[0], " ") != "inspect --type container "+name {
				t.Fatalf("docker was called as %v, want exactly `docker inspect --type container %s`", calls, name)
			}
		})
	}

	t.Run("the old command is templated by Ansible and never runs", func(t *testing.T) {
		tools := newFakeHostTools(t, "printf 'running\\n'\n", "")
		old := diagnose.Step{ID: "runtime-state", Module: "command",
			Command: "docker inspect -f '{{.State.Status}}' '" + name + "' 2>/dev/null || echo absent"}
		results := runRealDiagnoseSteps(t, []diagnose.Step{old}, 20*time.Second)
		r := results[0].Result
		if r.HasCommandResult() {
			t.Fatalf("the templated command produced a command result: %+v", r)
		}
		if calls := tools.dockerCalls(t); len(calls) != 0 {
			t.Fatalf("docker was reached by the old command: %v", calls)
		}
		combined := r.Message + r.ModuleStderr + fmt.Sprint(r.RunErr)
		t.Logf("the templated command's result: %.300s", combined)
		if !strings.Contains(combined, "Finalization of task args") && !strings.Contains(combined, "emplat") {
			t.Fatalf("the failure does not look like a template error: %q", combined)
		}
	})
}

// docker logs: the argv is exactly the documented one (no `2>&1`, no shell),
// and the container's output, which docker prints on its own stderr, is read.
func TestRealAnsible_DockerLogsStepReadsBothStreams(t *testing.T) {
	const name = "pilot-dcgm-exporter"
	tools := newFakeHostTools(t, "cat <<'LOG' >&2\n"+dcgmFixture(t, "docker-logs.stderr")+"LOG\n", "")
	spec := diagnose.ComponentSpec{RuntimeKind: "docker", RuntimeName: name, LogsSource: "docker", LogsLookback: 30 * time.Minute}
	inspect := []diagnose.StepResult{{Step: diagnose.Step{ID: "runtime-state"}, Result: diagnose.AdHocResult{RCKnown: true, Stdout: dcgmFixture(t, "inspect-running.json")}}}
	step, ok := diagnose.ComponentLogsStep(spec, inspect)
	if !ok {
		t.Fatal("no logs step")
	}
	results := runRealDiagnoseSteps(t, []diagnose.Step{step}, 20*time.Second)
	logs := diagnose.ParseDockerLogs(spec, diagnose.ContainerSection{Running: true}, results[0].Result)
	if logs.Status != diagnose.StatusOK || len(logs.Lines) != 4 {
		t.Fatalf("logs = %+v result=%+v", logs, results[0].Result)
	}
	calls := tools.dockerCalls(t)
	if len(calls) != 1 || strings.Join(calls[0], " ") != "logs --timestamps --since 1800s --tail 50 "+name {
		t.Fatalf("docker was called as %v", calls)
	}
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// `timeout -k 2 N nvidia-smi -L` through a real ansible and a real timeout:
// the hang is cut off by `timeout` (rc 124) before the step's own budget, so
// the result is a classifiable one, not a step that never answered.
func TestRealAnsible_NvidiaSMIStepIsBoundedAndClassified(t *testing.T) {
	requireDiagnoseTool(t, "timeout")
	moduleOK := diagnose.AdHocResult{RCKnown: true, Stdout: "620.73.04\n"}
	cases := map[string]struct {
		body   string
		status string
	}{
		"healthy":            {"printf '%s\\n' " + shellQuote(strings.TrimSpace(dcgmFixture(t, "nvidia-smi-L.txt"))) + "\n", diagnose.StatusOK},
		"no devices":         {"printf 'No devices were found\\n'\nexit 6\n", diagnose.StatusNoGPU},
		"driver unavailable": {"printf '%s\\n' " + shellQuote(strings.TrimSpace(dcgmFixture(t, "nvidia-smi-driver-unavailable.synthetic.txt"))) + " >&2\nexit 9\n", diagnose.StatusDriverUnavailable},
		"hangs":              {"exec sleep 60\n", diagnose.StatusTimeout},
	}
	for label, sc := range cases {
		t.Run(label, func(t *testing.T) {
			newFakeHostTools(t, "", sc.body)
			const budget = 9 * time.Second
			steps := diagnose.AcceleratorSteps("nvidia", budget)
			start := time.Now()
			results := runRealDiagnoseSteps(t, steps[1:], budget)
			elapsed := time.Since(start)
			got := diagnose.ObserveAccelerator("nvidia", moduleOK, results[0].Result)
			if got.SMI.Status != sc.status {
				t.Fatalf("nvidia-smi status = %q, want %q; command=%q result=%+v", got.SMI.Status, sc.status, steps[1].Command, results[0].Result)
			}
			if elapsed > budget+10*time.Second {
				t.Fatalf("the step took %s", elapsed)
			}
		})
	}
}

// ss against a real listening socket and a closed port.
func TestRealAnsible_ListenStepSeesARealSocket(t *testing.T) {
	requireDiagnoseTool(t, "ss")
	_, port := listenOnLoopback(t) // closed by the helper's cleanup
	closed := closedLoopbackPort(t)
	results := runRealDiagnoseSteps(t, []diagnose.Step{diagnose.ListenStep(port), diagnose.ListenStep(closed)}, 20*time.Second)

	spec := diagnose.ListenSpec{Endpoint: "metrics", PortVar: "p", Port: port, PortSource: "inventory", PortNote: "n"}
	open := diagnose.ObserveListen(spec, results[0].Result, nil)
	if open.HostSocket.Status != diagnose.StatusOK || len(open.HostSocket.Addresses) == 0 || !strings.HasSuffix(open.HostSocket.Addresses[0], fmt.Sprintf(":%d", port)) {
		t.Fatalf("listening socket = %+v result=%+v", open.HostSocket, results[0].Result)
	}
	spec.Port = closed
	shut := diagnose.ObserveListen(spec, results[1].Result, nil)
	if shut.HostSocket.Status != diagnose.StatusNotListening {
		t.Fatalf("closed port = %+v result=%+v", shut.HostSocket, results[1].Result)
	}
}

func TestRealAnsible_FakeToolsAreDecodable(t *testing.T) {
	// A guard on the harness itself: the scenario JSON fixtures stay valid.
	var docs []map[string]any
	if err := json.Unmarshal([]byte(dcgmFixture(t, "inspect-running.json")), &docs); err != nil || len(docs) != 1 {
		t.Fatalf("fixture: %v", err)
	}
}
