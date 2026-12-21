package diagnose

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// dcgmWorld is what the host answers to each of the dcgm diagnosis steps.
type dcgmWorld struct {
	inspect, module, smi, socket AdHocResult
	logs                         AdHocResult
}

func healthyWorld(t *testing.T) dcgmWorld {
	t.Helper()
	return dcgmWorld{
		inspect: inspectDoc(t, func(d map[string]any) {
			d["NetworkSettings"] = map[string]any{"Ports": ports9400("0.0.0.0", "9400")}
		}),
		module: smiResult(0, string(readTestdata(t, "dcgm/nvidia-module-version.txt")), ""),
		smi:    smiResult(0, string(readTestdata(t, "dcgm/nvidia-smi-L.txt")), ""),
		socket: ssResult("LISTEN 0 4096 0.0.0.0:9400 0.0.0.0:*\n"),
		logs:   logResult("", string(readTestdata(t, "dcgm/docker-logs.stderr"))),
	}
}

// steps runs the spec's steps against the world: the way RunComponentSteps
// would, without a host.
func (w dcgmWorld) steps(spec ComponentSpec) []StepResult {
	answers := map[string]AdHocResult{
		"runtime-state": w.inspect, "accelerator-driver": w.module, "accelerator-smi": w.smi, "listen-socket": w.socket,
	}
	var results []StepResult
	for _, s := range ComponentSteps(spec, nil) {
		results = append(results, StepResult{Step: s, Result: answers[s.ID]})
	}
	if step, ok := ComponentLogsStep(spec, results); ok {
		results = append(results, StepResult{Step: step, Result: w.logs})
	}
	return results
}

func dcgmComponentSpec(port int) ComponentSpec {
	spec := dcgmSpec()
	spec.Accelerator = "nvidia"
	spec.StepTimeout = 5 * time.Second
	spec.Listen = &ListenSpec{Endpoint: "metrics", PortVar: "dcgm_exporter_port", Port: port, PortSource: "contract_default", PortBasis: "n"}
	return spec
}

func TestBuildComponentOutput_DCGMScenarios(t *testing.T) {
	type check func(t *testing.T, out ComponentOutput)
	status := func(f func(ComponentOutput) string, want string) check {
		return func(t *testing.T, out ComponentOutput) {
			t.Helper()
			if got := f(out); got != want {
				t.Fatalf("status = %q, want %q", got, want)
			}
		}
	}
	container := func(o ComponentOutput) string { return o.Container.Status }
	accel := func(o ComponentOutput) string { return o.Accelerator.Status }
	listen := func(o ComponentOutput) string { return o.Listen.Status }
	logs := func(o ComponentOutput) string { return o.Logs.Status }

	cases := []struct {
		name    string
		mutate  func(t *testing.T, w *dcgmWorld)
		verdict string
		checks  []check
	}{
		{"normal", func(*testing.T, *dcgmWorld) {}, "healthy",
			[]check{status(container, StatusOK), status(accel, StatusOK), status(listen, StatusOK), status(logs, StatusOK)}},
		{"container absent: driver and port are still checked", func(t *testing.T, w *dcgmWorld) {
			w.inspect = absentInspectResult(t, testContainer).Result
			w.socket = ssResult("")
		}, "degraded", []check{
			status(container, StatusAbsent), status(accel, StatusOK), status(listen, StatusNotListening), status(logs, StatusNotApplicable),
			func(t *testing.T, o ComponentOutput) {
				if o.Accelerator.Driver.Version != "620.73.04" || o.Listen.HostSocket.Status != StatusNotListening || o.Listen.DockerMapping.Status != StatusNotApplicable {
					t.Fatalf("driver/port were not reported next to an absent container: %+v / %+v", o.Accelerator, o.Listen)
				}
			}}},
		{"abnormal exit (3)", func(t *testing.T, w *dcgmWorld) {
			w.inspect = inspectDoc(t, func(d map[string]any) {
				st := stateOf(d)
				st["Status"], st["Running"], st["ExitCode"] = "exited", false, float64(3)
				d["NetworkSettings"] = map[string]any{"Ports": map[string]any{}}
				d["HostConfig"].(map[string]any)["PortBindings"] = ports9400("0.0.0.0", "9400")
			})
			w.socket = ssResult("")
		}, "degraded", []check{status(container, StatusExited), func(t *testing.T, o ComponentOutput) {
			if o.Container.ExitCode == nil || *o.Container.ExitCode != 3 || o.RuntimeRunning || !o.RuntimePresent {
				t.Fatalf("container = %+v", o.Container)
			}
		}}},
		{"restart loop", func(t *testing.T, w *dcgmWorld) {
			w.inspect = inspectDoc(t, func(d map[string]any) {
				st := stateOf(d)
				st["Status"], st["Running"], st["Restarting"], st["ExitCode"] = "restarting", true, true, float64(1)
				d["RestartCount"] = float64(27)
			})
			w.socket = ssResult("")
		}, "degraded", []check{status(container, StatusRestarting), func(t *testing.T, o ComponentOutput) {
			if o.Container.RestartCount == nil || *o.Container.RestartCount != 27 || !o.Container.Restarting || o.RuntimeRunning {
				t.Fatalf("container = %+v", o.Container)
			}
		}}},
		{"never started container", func(t *testing.T, w *dcgmWorld) {
			w.inspect = inspectResult(t, "inspect-created.json")
			w.socket = ssResult("")
		}, "degraded", []check{status(container, StatusNotRunning), func(t *testing.T, o ComponentOutput) {
			if o.Container.ExitRecorded || o.Container.ExitCode != nil {
				t.Fatalf("a never-started container reported an exit: %+v", o.Container)
			}
		}}},
		{"driver unavailable", func(t *testing.T, w *dcgmWorld) {
			w.smi = smiResult(9, "", string(readTestdata(t, "dcgm/nvidia-smi-driver-unavailable.synthetic.txt")))
		}, "degraded", []check{status(accel, StatusDriverUnavailable), status(container, StatusOK), status(listen, StatusOK)}},
		{"driver not loaded and no nvidia-smi", func(t *testing.T, w *dcgmWorld) {
			w.module = smiResult(1, "", string(readTestdata(t, "dcgm/nvidia-module-missing.stderr")))
			w.smi = smiResult(127, "", "timeout: failed to run command 'nvidia-smi': No such file or directory")
		}, "degraded", []check{status(accel, StatusNotLoaded)}},
		{"no GPU", func(t *testing.T, w *dcgmWorld) {
			w.smi = smiResult(6, string(readTestdata(t, "dcgm/nvidia-smi-no-devices.synthetic.txt")), "")
		}, "degraded", []check{status(accel, StatusNoGPU)}},
		{"nvidia-smi missing with the module loaded: not a verdict", func(t *testing.T, w *dcgmWorld) {
			w.smi = smiResult(127, "", "timeout: failed to run command 'nvidia-smi': No such file or directory")
		}, "insufficient_evidence", []check{status(accel, StatusToolMissing)}},
		{"nvidia-smi timeout: not a verdict", func(t *testing.T, w *dcgmWorld) {
			w.smi = smiResult(124, "", "")
		}, "insufficient_evidence", []check{status(accel, StatusTimeout)}},
		{"not listening", func(t *testing.T, w *dcgmWorld) {
			w.inspect = inspectDoc(t, func(d map[string]any) { d["NetworkSettings"] = map[string]any{"Ports": map[string]any{}} })
			w.socket = ssResult("")
		}, "degraded", []check{status(listen, StatusNotListening), func(t *testing.T, o ComponentOutput) {
			if o.Listen.DockerMapping.Status != StatusAbsent {
				t.Fatalf("mapping = %+v", o.Listen.DockerMapping)
			}
		}}},
		{"docker publishes the port but no host socket (D4): reported, not degraded", func(t *testing.T, w *dcgmWorld) {
			w.socket = ssResult("")
		}, "healthy", []check{status(listen, StatusNotListening), func(t *testing.T, o ComponentOutput) {
			if o.Listen.DockerMapping.Status != StatusOK || o.Listen.HostSocket.Status != StatusNotListening {
				t.Fatalf("listen = %+v", o.Listen)
			}
		}}},
		{"docker mapping unknown while no socket: not a verdict", func(t *testing.T, w *dcgmWorld) {
			w.inspect = AdHocResult{RCKnown: true, RC: 1, Stdout: "[]", Stderr: string(readTestdata(t, "dcgm/docker-permission-denied.stderr"))}
			w.socket = ssResult("")
		}, "insufficient_evidence", []check{status(container, StatusPermissionDenied), status(listen, StatusNotListening)}},
		{"docker daemon unreachable", func(t *testing.T, w *dcgmWorld) {
			w.inspect = AdHocResult{RCKnown: true, RC: 1, Stdout: "[]", Stderr: string(readTestdata(t, "dcgm/docker-daemon-unreachable.stderr"))}
		}, "insufficient_evidence", []check{status(container, StatusUnknown), func(t *testing.T, o ComponentOutput) {
			if o.RuntimePresent || o.RuntimeRunning {
				t.Fatalf("an unreachable daemon was read as a runtime state: %+v", o)
			}
		}}},
		{"log read fails but everything else is fine", func(t *testing.T, w *dcgmWorld) {
			w.logs = AdHocResult{RCKnown: true, RC: 1, Stderr: "weird"}
		}, "insufficient_evidence", []check{status(logs, StatusUnknown), status(container, StatusOK), status(accel, StatusOK), status(listen, StatusOK)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := healthyWorld(t)
			tc.mutate(t, &w)
			spec := dcgmComponentSpec(9400)
			out := BuildComponentOutput(spec, "docs/verification/dcgm-exporter.md", nil, w.steps(spec))
			if out.Verdict != tc.verdict {
				t.Fatalf("verdict = %q, want %q; out=%+v", out.Verdict, tc.verdict, out)
			}
			for _, c := range tc.checks {
				c(t, out)
			}
		})
	}
}

// A custom port reaches the socket probe and the docker mapping comparison.
func TestBuildComponentOutput_DCGMCustomPort(t *testing.T) {
	w := healthyWorld(t)
	w.inspect = inspectDoc(t, func(d map[string]any) {
		d["NetworkSettings"] = map[string]any{"Ports": ports9400("0.0.0.0", "9500")}
	})
	w.socket = ssResult("LISTEN 0 4096 0.0.0.0:9500 0.0.0.0:*\n")
	spec := dcgmComponentSpec(9500)
	results := w.steps(spec)
	var probe string
	for _, r := range results {
		if r.Step.ID == "listen-socket" {
			probe = r.Step.Command
		}
	}
	if probe != `ss -Htln "sport = :9500"` {
		t.Fatalf("socket probe = %q", probe)
	}
	out := BuildComponentOutput(spec, "", nil, results)
	if out.Verdict != "healthy" || out.Listen.Port != 9500 || out.Listen.HostSocket.Addresses[0] != "0.0.0.0:9500" || out.Listen.DockerMapping.Status != StatusOK {
		t.Fatalf("custom port out = %+v", out.Listen)
	}
	// A default-port world answered for a 9500 spec is not accepted: the
	// socket is on another port than the one asked for.
	w.socket = ssResult("LISTEN 0 4096 0.0.0.0:9400 0.0.0.0:*\n")
	out = BuildComponentOutput(spec, "", nil, w.steps(spec))
	if out.Listen.HostSocket.Status != StatusUnknown {
		t.Fatalf("a socket on another port was accepted: %+v", out.Listen.HostSocket)
	}
}

// Invariant: a step that could not be answered makes ITS part unknown and
// leaves every other part as observed. One unreachable step does not clear
// the rest.
func TestBuildComponentOutput_PerPartitionUnknown(t *testing.T) {
	unreachable := AdHocResult{Unreachable: true}
	for _, tc := range []struct {
		step    string
		unknown func(o ComponentOutput) string
		others  func(o ComponentOutput) map[string]string
	}{
		{"runtime-state", func(o ComponentOutput) string { return o.Container.Status }, func(o ComponentOutput) map[string]string {
			return map[string]string{"accelerator": o.Accelerator.Status, "host socket": o.Listen.HostSocket.Status}
		}},
		{"accelerator-smi", func(o ComponentOutput) string { return o.Accelerator.SMI.Status }, func(o ComponentOutput) map[string]string {
			return map[string]string{"container": o.Container.Status, "driver": o.Accelerator.Driver.Status, "host socket": o.Listen.HostSocket.Status}
		}},
		{"accelerator-driver", func(o ComponentOutput) string { return o.Accelerator.Driver.Status }, func(o ComponentOutput) map[string]string {
			return map[string]string{"container": o.Container.Status, "smi": o.Accelerator.SMI.Status, "host socket": o.Listen.HostSocket.Status}
		}},
		{"listen-socket", func(o ComponentOutput) string { return o.Listen.HostSocket.Status }, func(o ComponentOutput) map[string]string {
			return map[string]string{"container": o.Container.Status, "accelerator": o.Accelerator.Status, "docker mapping": o.Listen.DockerMapping.Status}
		}},
		{"recent-errors", func(o ComponentOutput) string { return o.Logs.Status }, func(o ComponentOutput) map[string]string {
			return map[string]string{"container": o.Container.Status, "accelerator": o.Accelerator.Status, "host socket": o.Listen.HostSocket.Status}
		}},
	} {
		t.Run(tc.step, func(t *testing.T) {
			spec := dcgmComponentSpec(9400)
			results := healthyWorld(t).steps(spec)
			for i := range results {
				if results[i].Step.ID == tc.step {
					results[i].Result = unreachable
				}
			}
			out := BuildComponentOutput(spec, "", nil, results)
			if got := tc.unknown(out); got != StatusUnknown {
				t.Fatalf("%s part = %q, want unknown", tc.step, got)
			}
			for name, got := range tc.others(out) {
				if got != StatusOK {
					t.Errorf("%s = %q after only %s was unreachable, want ok (the rest must stay as observed)", name, got, tc.step)
				}
			}
			if out.Verdict != "insufficient_evidence" {
				t.Fatalf("verdict = %q", out.Verdict)
			}
		})
	}
	// Only when no step reached the host at all is the verdict "unreachable".
	spec := dcgmComponentSpec(9400)
	results := healthyWorld(t).steps(spec)
	for i := range results {
		results[i].Result = unreachable
	}
	if got := BuildComponentOutput(spec, "", nil, results).Verdict; got != "unreachable" {
		t.Fatalf("all steps unreachable: verdict %q", got)
	}
}

// Step commands are fixed text built from the contract and the host's own
// validated values.
func TestComponentSteps_DCGMCommands(t *testing.T) {
	spec := dcgmComponentSpec(9500)
	want := map[string]string{
		"runtime-state":      "docker inspect --type container 'pilot-dcgm-exporter'",
		"accelerator-driver": "cat /sys/module/nvidia/version",
		"accelerator-smi":    "timeout -k 2 2 nvidia-smi -L",
		"listen-socket":      `ss -Htln "sport = :9500"`,
	}
	got := map[string]string{}
	for _, s := range ComponentSteps(spec, nil) {
		got[s.ID] = s.Command
		if s.Module != "command" {
			t.Errorf("step %s uses module %q; the diagnosis uses the command module (argv, no shell)", s.ID, s.Module)
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("steps = %v\nwant    %v", got, want)
	}
	for id, command := range got {
		if containsJinja(command) || strings.ContainsAny(command, "|&;$`><\n") {
			t.Errorf("step %s command %q holds a Jinja delimiter or a shell operator", id, command)
		}
	}
}

// Observability must not depend on the logs section: a contract with a docker
// runtime but no logs source reports no logs section.
func TestBuildComponentOutput_NoLogsSourceNoLogsSection(t *testing.T) {
	spec := dcgmComponentSpec(9400)
	spec.LogsSource = ""
	w := healthyWorld(t)
	out := BuildComponentOutput(spec, "", nil, w.steps(spec))
	if out.Logs != nil || len(out.RecentErrorLines) != 0 || out.Verdict != "healthy" {
		t.Fatalf("out = %+v", out)
	}
}
