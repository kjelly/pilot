package diagnose

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

const testContainer = "pilot-dcgm-exporter"

func inspectResult(t *testing.T, fixture string) AdHocResult {
	t.Helper()
	return AdHocResult{RCKnown: true, Stdout: string(readTestdata(t, "dcgm/"+fixture))}
}

// inspectDoc builds a docker inspect document in the shape of the real
// captures (testdata/dcgm/inspect-*.json), for the states no capture exists
// for. mutate may change the decoded document.
func inspectDoc(t *testing.T, mutate func(doc map[string]any)) AdHocResult {
	t.Helper()
	var docs []map[string]any
	if err := json.Unmarshal(readTestdata(t, "dcgm/inspect-running.json"), &docs); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(docs[0])
	}
	data, err := json.Marshal(docs)
	if err != nil {
		t.Fatal(err)
	}
	return AdHocResult{RCKnown: true, Stdout: string(data)}
}

func stateOf(doc map[string]any) map[string]any { return doc["State"].(map[string]any) }

func TestParseDockerInspect_RealCaptures(t *testing.T) {
	cases := []struct {
		fixture    string
		status     string
		running    bool
		exitRec    bool
		exitCode   *int
		policy     string
		health     string
		dockerErr  bool
		bindings   int
		bindingSrc string
	}{
		{"inspect-running.json", StatusOK, true, true, intp(0), "unless-stopped", "", false, 1, "live"},
		{"inspect-exited-0.json", StatusExited, false, true, intp(0), "unless-stopped", "", false, 1, "configured"},
		{"inspect-exited-128.json", StatusExited, false, true, intp(128), "always", "unhealthy", true, 1, "configured"},
		// A created container was never stopped: Docker prints State.ExitCode 0,
		// which is not an exit code anything produced.
		{"inspect-created.json", StatusNotRunning, false, false, nil, "unless-stopped", "", false, 0, "configured"},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			obs := ParseDockerInspect(testContainer, inspectResult(t, tc.fixture))
			sec := obs.Section
			if sec.Status != tc.status || sec.Running != tc.running || sec.ExitRecorded != tc.exitRec {
				t.Fatalf("section = %+v", sec)
			}
			if (sec.ExitCode == nil) != (tc.exitCode == nil) || (tc.exitCode != nil && *sec.ExitCode != *tc.exitCode) {
				t.Fatalf("exit code = %v, want %v", sec.ExitCode, tc.exitCode)
			}
			if !tc.exitRec && sec.FinishedAt != "" {
				t.Fatalf("a container with no exit record reported finished_at %q", sec.FinishedAt)
			}
			if sec.RestartPolicy == nil || sec.RestartPolicy.Name != tc.policy || sec.RestartCount == nil || *sec.RestartCount != 0 {
				t.Fatalf("restart = %+v / %v", sec.RestartPolicy, sec.RestartCount)
			}
			if sec.Health != tc.health || (sec.DockerError != "") != tc.dockerErr {
				t.Fatalf("health=%q dockerError=%q", sec.Health, sec.DockerError)
			}
			if len(obs.Bindings) != tc.bindings || obs.BindingsSource != tc.bindingSrc || !obs.Present {
				t.Fatalf("bindings = %+v from %s present=%v", obs.Bindings, obs.BindingsSource, obs.Present)
			}
		})
	}
}

func intp(n int) *int { return &n }

func TestParseDockerInspect_AbsentOnlyForTheDaemonsNoSuchContainerAnswer(t *testing.T) {
	stderr := string(readTestdata(t, "dcgm/docker-no-such-container.stderr"))
	obs := ParseDockerInspect("pilot-dcgm-exporter-nonexistent", AdHocResult{RCKnown: true, RC: 1, Stdout: "[]\n", Stderr: stderr})
	if obs.Section.Status != StatusAbsent || obs.Present {
		t.Fatalf("a missing container was not classified absent: %+v", obs.Section)
	}

	// The negative controls are real captures: docker 29 prints the same rc 1
	// and the same "[]" when it cannot reach the daemon, so rc and stdout alone
	// would call every unreachable daemon an absent container.
	for _, tc := range []struct {
		fixture string
		want    string
	}{
		{"docker-daemon-unreachable.stderr", StatusUnknown},
		{"docker-daemon-unreachable-tcp.stderr", StatusUnknown},
		{"docker-permission-denied.stderr", StatusPermissionDenied},
		{"docker-permission-denied-pre29.synthetic.stderr", StatusPermissionDenied},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			obs := ParseDockerInspect(testContainer, AdHocResult{RCKnown: true, RC: 1, Stdout: "[]\n", Stderr: string(readTestdata(t, "dcgm/"+tc.fixture))})
			if obs.Section.Status != tc.want || obs.Present || obs.Section.Reason == "" {
				t.Fatalf("section = %+v, want %s", obs.Section, tc.want)
			}
		})
	}

	// "No such container" with anything else off is not enough either.
	for name, r := range map[string]AdHocResult{
		"rc 2":               {RCKnown: true, RC: 2, Stdout: "[]", Stderr: stderr},
		"non-empty stdout":   {RCKnown: true, RC: 1, Stdout: "[{}]", Stderr: stderr},
		"no stderr":          {RCKnown: true, RC: 1, Stdout: "[]"},
		"empty stdout":       {RCKnown: true, RC: 1, Stdout: "", Stderr: stderr},
		"unrelated stderr":   {RCKnown: true, RC: 1, Stdout: "[]", Stderr: "something odd"},
		"rc 0, empty array":  {RCKnown: true, RC: 0, Stdout: "[]"},
		"rc 0, not JSON":     {RCKnown: true, RC: 0, Stdout: "running"},
		"rc 0, two objects":  {RCKnown: true, RC: 0, Stdout: "[{},{}]"},
		"rc 0, empty stdout": {RCKnown: true, RC: 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := ParseDockerInspect(testContainer, r).Section
			if got.Status == StatusAbsent || got.Status == StatusOK {
				t.Fatalf("%+v was read as %s", r, got.Status)
			}
		})
	}
}

func TestParseDockerInspect_ToolAndRunnerFailuresAreNotAbsent(t *testing.T) {
	missing, err := os.ReadFile("testdata/adhoc/missing-executable.json")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeAdHocResult(string(missing), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		r    AdHocResult
		want string
	}{
		"docker CLI not found (real ansible capture)": {decoded, StatusToolMissing},
		"rc 127 from a shell wrapper":                 {AdHocResult{RCKnown: true, RC: 127}, StatusToolMissing},
		"host unreachable":                            {AdHocResult{Unreachable: true}, StatusUnknown},
		"module failed":                               {AdHocResult{ModuleFailed: true, Message: "module blew up"}, StatusUnknown},
		"runner timed out":                            {AdHocResult{RunErr: fmt.Errorf("ansible diagnose step timed out after 5s")}, StatusTimeout},
		"runner failed":                               {AdHocResult{RunErr: fmt.Errorf("ansible not found")}, StatusUnknown},
		"unrecognised rc 1":                           {AdHocResult{RCKnown: true, RC: 1, Stdout: "[]", Stderr: "boom"}, StatusUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			got := ParseDockerInspect(testContainer, tc.r).Section
			if got.Status != tc.want || got.Reason == "" || strings.Join(got.StepIDs, ",") != "runtime-state" {
				t.Fatalf("section = %+v, want status %s", got, tc.want)
			}
		})
	}
}

func TestParseDockerInspect_RestartLoopAndExitStates(t *testing.T) {
	// Restart loop: Docker reports State.Status "restarting" with Restarting true.
	loop := ParseDockerInspect(testContainer, inspectDoc(t, func(doc map[string]any) {
		st := stateOf(doc)
		st["Status"], st["Running"], st["Restarting"], st["ExitCode"] = "restarting", true, true, float64(1)
		doc["RestartCount"] = float64(14)
	}))
	if loop.Section.Status != StatusRestarting || !loop.Section.Restarting || loop.Section.RestartCount == nil || *loop.Section.RestartCount != 14 {
		t.Fatalf("restart loop = %+v", loop.Section)
	}
	if loop.Section.ExitCode == nil || *loop.Section.ExitCode != 1 {
		t.Fatalf("restart loop exit code = %v", loop.Section.ExitCode)
	}

	// Abnormal exit: code 3, OOM kill flag carried.
	exited := ParseDockerInspect(testContainer, inspectDoc(t, func(doc map[string]any) {
		st := stateOf(doc)
		st["Status"], st["Running"], st["ExitCode"], st["OOMKilled"] = "exited", false, float64(3), true
	}))
	if exited.Section.Status != StatusExited || exited.Section.ExitCode == nil || *exited.Section.ExitCode != 3 || !exited.Section.OOMKilled || exited.Section.Running {
		t.Fatalf("exited(3) = %+v", exited.Section)
	}

	paused := ParseDockerInspect(testContainer, inspectDoc(t, func(doc map[string]any) {
		stateOf(doc)["Status"], stateOf(doc)["Paused"] = "paused", true
	}))
	if paused.Section.Status != StatusNotRunning || !paused.Section.Paused {
		t.Fatalf("paused = %+v", paused.Section)
	}

	// Documents that contradict themselves or lack what the verdict needs are
	// "unknown", never a guess.
	for name, mutate := range map[string]func(map[string]any){
		"running status but Running false": func(d map[string]any) { stateOf(d)["Running"] = false },
		"no State.Status":                  func(d map[string]any) { delete(stateOf(d), "Status") },
		"no State.FinishedAt":              func(d map[string]any) { delete(stateOf(d), "FinishedAt") },
		"unparsable FinishedAt":            func(d map[string]any) { stateOf(d)["FinishedAt"] = "yesterday" },
		"a different container":            func(d map[string]any) { d["Name"] = "/pilot-other" },
		"unrecognised status":              func(d map[string]any) { stateOf(d)["Status"] = "teleporting" },
	} {
		t.Run(name, func(t *testing.T) {
			got := ParseDockerInspect(testContainer, inspectDoc(t, mutate)).Section
			if got.Status != StatusUnknown {
				t.Fatalf("section = %+v, want unknown", got)
			}
		})
	}
}

// The inspect document carries Config.Env. Neither the parsed section nor the
// evidence view of the step may carry anything of it. The sentinel is made at
// run time and never written to a file.
func TestParseDockerInspect_NeverCarriesTheEnvironment(t *testing.T) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	sentinel := "s3ntinel-" + hex.EncodeToString(buf)
	r := inspectDoc(t, func(doc map[string]any) {
		doc["Config"] = map[string]any{"Env": []any{"DCGM_EXPORTER_BASIC_AUTH_PASSWORD=" + sentinel, "TOKEN=" + sentinel}, "Cmd": []any{sentinel}}
		doc["Mounts"] = []any{map[string]any{"Source": "/etc/" + sentinel}}
		stateOf(doc)["Health"] = map[string]any{"Status": "healthy", "Log": []any{map[string]any{"Output": sentinel}}}
		stateOf(doc)["Error"] = "password=" + sentinel
	})
	obs := ParseDockerInspect(testContainer, r)
	section, err := json.Marshal(obs.Section)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(section), sentinel) {
		t.Fatalf("the section carries the environment or health output: %s", section)
	}
	if obs.Section.Health != "healthy" || !strings.Contains(obs.Section.DockerError, "[REDACTED]") {
		t.Fatalf("health=%q dockerError=%q", obs.Section.Health, obs.Section.DockerError)
	}
	step := DockerInspectStep(testContainer)
	view := EvidenceView(StepResult{Step: step, Result: r})
	if strings.Contains(view.Stdout, sentinel) || strings.Contains(view.Stderr, sentinel) {
		t.Fatalf("the evidence view of the inspect step carries the environment: %s", view.Stdout)
	}
	if !strings.Contains(view.Stdout, `"status":"ok"`) {
		t.Fatalf("evidence view is not the projection: %s", view.Stdout)
	}
	// The unprojected result does carry it: the view is what removes it.
	if !strings.Contains(r.Stdout, sentinel) {
		t.Fatal("test fixture lost its sentinel")
	}
}

func TestObserveRuntime(t *testing.T) {
	absent := absentInspectResult(t, "pilot-x").Result
	running := inspectResult(t, "inspect-running.json")
	exited := inspectResult(t, "inspect-exited-0.json")
	for name, tc := range map[string]struct {
		kind string
		r    AdHocResult
		want RuntimeState
	}{
		"docker running":            {"docker", running, RuntimeRunning},
		"docker exited":             {"docker", exited, RuntimeDown},
		"docker absent":             {"docker", absent, RuntimeDown},
		"docker daemon unreachable": {"docker", AdHocResult{RCKnown: true, RC: 1, Stdout: "[]", Stderr: string(readTestdata(t, "dcgm/docker-daemon-unreachable.stderr"))}, RuntimeUnknown},
		"docker module failed":      {"docker", AdHocResult{ModuleFailed: true, Message: "x"}, RuntimeUnknown},
		"docker unreachable host":   {"docker", AdHocResult{Unreachable: true}, RuntimeUnknown},
		"systemd active":            {"systemd", AdHocResult{RCKnown: true, Stdout: "active\n"}, RuntimeRunning},
		"systemd inactive rc 3":     {"systemd", AdHocResult{RCKnown: true, RC: 3, Stdout: "inactive\n"}, RuntimeDown},
		"systemd inactive rc 0":     {"systemd", AdHocResult{RCKnown: true, RC: 0, Stdout: "inactive\n"}, RuntimeDown},
		"systemd module failed":     {"systemd", AdHocResult{ModuleFailed: true}, RuntimeUnknown},
		"unknown kind":              {"none", running, RuntimeUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			name := testContainer
			if tc.r.Stdout == absent.Stdout && tc.r.Stderr == absent.Stderr {
				name = "pilot-x"
			}
			if got := ObserveRuntime(tc.kind, name, tc.r); got.State != tc.want {
				t.Fatalf("ObserveRuntime = %+v, want %s", got, tc.want)
			}
		})
	}
}
