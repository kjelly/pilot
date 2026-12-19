package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/kjelly/pilot/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// answer is what one fake host command returns.
type answer struct {
	rc          int
	stdout      string
	stderr      string
	unreachable bool
	err         error
	// capture is a real ad-hoc callback document (testdata/adhoc) whose host
	// is "localhost"; it is answered as is for the target host.
	capture string
}

func (a answer) doc(t *testing.T, host string) (string, int, error) {
	t.Helper()
	if a.err != nil {
		return "", 0, a.err
	}
	if a.capture != "" {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "diagnose", "testdata", "adhoc", a.capture))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(data), `"localhost"`, fmt.Sprintf("%q", host)), 0, nil
	}
	if a.unreachable {
		doc := map[string]any{"plays": []any{map[string]any{"tasks": []any{map[string]any{"hosts": map[string]any{
			host: map[string]any{"unreachable": true, "msg": "Failed to connect to the host via ssh"},
		}}}}}}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return string(data), 0, nil
	}
	return diagnoseDocWithStderr(t, host, a.rc, a.stdout, a.stderr), 0, nil
}

// dcgmHost answers the commands a dcgm-exporter diagnosis runs; any other
// command is a test failure, which is how a hard-coded port or a changed
// command is caught.
type dcgmHost struct {
	inspect, module, smi, socket, logs answer
	port                               int
	calls                              []string
}

func fx(t *testing.T, name string) string { return dcgmFixture(t, name) }

func healthyDCGMHost(t *testing.T, port int) *dcgmHost {
	t.Helper()
	var docs []map[string]any
	if err := json.Unmarshal([]byte(fx(t, "inspect-running.json")), &docs); err != nil {
		t.Fatal(err)
	}
	docs[0]["NetworkSettings"] = map[string]any{"Ports": map[string]any{"9400/tcp": []any{map[string]any{"HostIp": "0.0.0.0", "HostPort": fmt.Sprint(port)}}}}
	inspect, _ := json.Marshal(docs)
	return &dcgmHost{
		port:    port,
		inspect: answer{stdout: string(inspect)},
		module:  answer{stdout: fx(t, "nvidia-module-version.txt")},
		smi:     answer{stdout: fx(t, "nvidia-smi-L.txt")},
		socket:  answer{stdout: fmt.Sprintf("LISTEN 0 4096 0.0.0.0:%d 0.0.0.0:*\n", port)},
		logs:    answer{stderr: fx(t, "docker-logs.stderr")},
	}
}

func (h *dcgmHost) run(t *testing.T) diagnose.AdHocRunner {
	return func(_ context.Context, args []string, _ int) (string, int, error) {
		command := args[len(args)-1]
		h.calls = append(h.calls, command)
		var a answer
		switch {
		case command == "docker inspect --type container 'pilot-dcgm-exporter'":
			a = h.inspect
		case command == "cat /sys/module/nvidia/version":
			a = h.module
		case command == "timeout -k 2 2 nvidia-smi -L":
			a = h.smi
		case command == fmt.Sprintf(`ss -Htln "sport = :%d"`, h.port):
			a = h.socket
		case strings.HasPrefix(command, "docker logs --timestamps --since ") && strings.HasSuffix(command, " --tail 50 'pilot-dcgm-exporter'"):
			a = h.logs
		default:
			t.Errorf("unexpected command %q", command)
			return "", 0, fmt.Errorf("no fake response configured for command %q", command)
		}
		return a.doc(t, args[0])
	}
}

func (h *dcgmHost) called(prefix string) bool {
	for _, c := range h.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// dcgmInventory is a one-host inventory; vars are the host's variables.
func dcgmInventory(t *testing.T, vars string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inventory.yml")
	data := "all:\n  hosts:\n    web1: {ansible_connection: local, ansible_host: 127.0.0.1" + vars + "}\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func diagnoseDCGM(t *testing.T, inv string, h *dcgmHost) (diagnoseComponentOutput, string) {
	t.Helper()
	requireRealAnsible(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	opts := baseDiagnoseOpts(t, inv, h.run(t))
	// The execution identity is observed (not left to a real `id -un`), so the
	// audit record's completeness depends only on what the diagnosis reports.
	opts.IdentityRunner = evidenceIdentityRunner(t)
	result, out, err := diagnoseComponentHandler(opts)(context.Background(), &mcp.CallToolRequest{}, diagnoseComponentInput{Host: "web1", Component: "dcgm-exporter"})
	if err != nil || result != nil {
		t.Fatalf("handler err=%v result=%+v calls=%v", err, result, h.calls)
	}
	return out, filepath.Join(opts.AuditDir, "diagnose", out.EvidenceID, "record.json")
}

func TestDiagnoseComponentHandler_DCGMNormal(t *testing.T) {
	h := healthyDCGMHost(t, 9400)
	out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)
	if out.Verdict != "healthy" {
		t.Fatalf("verdict = %q; %+v calls=%v", out.Verdict, out, h.calls)
	}
	if out.Container == nil || out.Container.Status != diagnose.StatusOK || out.Container.Name != "pilot-dcgm-exporter" || out.Container.RestartPolicy == nil || out.Container.RestartPolicy.Name != "unless-stopped" {
		t.Fatalf("container = %+v", out.Container)
	}
	if out.Accelerator == nil || out.Accelerator.Status != diagnose.StatusOK || out.Accelerator.Driver.Version != "620.73.04" || out.Accelerator.SMI.GPUCount != 1 {
		t.Fatalf("accelerator = %+v", out.Accelerator)
	}
	if out.Listen == nil || out.Listen.Port != 9400 || out.Listen.PortSource != "contract_default" || out.Listen.HostSocket.Status != diagnose.StatusOK || out.Listen.DockerMapping.Status != diagnose.StatusOK {
		t.Fatalf("listen = %+v", out.Listen)
	}
	if out.Logs == nil || out.Logs.Status != diagnose.StatusOK || len(out.Logs.Lines) != 4 || len(out.RecentErrorLines) != 4 {
		t.Fatalf("logs = %+v", out.Logs)
	}
	if out.VerifySpec != "docs/verification/dcgm-exporter.md" || !out.RuntimeRunning || out.ReadinessConfigured {
		t.Fatalf("summary fields = %+v", out)
	}
	// Every section names the steps its status was derived from.
	ids := map[string]bool{}
	for _, s := range out.Steps {
		ids[s.ID] = true
	}
	for _, section := range []diagnose.Section{out.Container.Section, out.Accelerator.Section, out.Listen.Section, out.Logs.Section} {
		for _, id := range section.StepIDs {
			if !ids[id] {
				t.Errorf("section %+v names step %q which is not in steps[]", section, id)
			}
		}
	}
}

func TestDiagnoseComponentHandler_DCGMContainerAbsentStillChecksDriverAndPort(t *testing.T) {
	h := healthyDCGMHost(t, 9400)
	h.inspect = answer{rc: 1, stdout: "[]", stderr: strings.TrimSpace(fx(t, "docker-no-such-container.stderr"))}
	h.socket = answer{}
	out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)
	if out.Verdict != "degraded" || out.Container.Status != diagnose.StatusAbsent || out.RuntimePresent {
		t.Fatalf("out = %+v", out)
	}
	if out.Accelerator.Status != diagnose.StatusOK || out.Accelerator.Driver.Version == "" {
		t.Fatalf("the driver was not reported next to an absent container: %+v", out.Accelerator)
	}
	if out.Listen.Status != diagnose.StatusNotListening || out.Listen.HostSocket.Status != diagnose.StatusNotListening || out.Listen.DockerMapping.Status != diagnose.StatusNotApplicable {
		t.Fatalf("the port was not reported next to an absent container: %+v", out.Listen)
	}
	if out.Logs == nil || out.Logs.Status != diagnose.StatusNotApplicable {
		t.Fatalf("logs = %+v", out.Logs)
	}
	for _, prefix := range []string{"cat /sys/module/nvidia/version", "timeout -k 2 2 nvidia-smi -L", "ss -Htln"} {
		if !h.called(prefix) {
			t.Errorf("%q was not run when the container is absent; calls=%v", prefix, h.calls)
		}
	}
	if h.called("docker logs") {
		t.Errorf("a log read was attempted for a container that does not exist: %v", h.calls)
	}
}

func TestDiagnoseComponentHandler_DCGMContainerStates(t *testing.T) {
	inspect := func(t *testing.T, mutate func(d map[string]any)) answer {
		t.Helper()
		var docs []map[string]any
		if err := json.Unmarshal([]byte(fx(t, "inspect-running.json")), &docs); err != nil {
			t.Fatal(err)
		}
		mutate(docs[0])
		data, _ := json.Marshal(docs)
		return answer{stdout: string(data)}
	}
	state := func(d map[string]any) map[string]any { return d["State"].(map[string]any) }

	t.Run("abnormal exit", func(t *testing.T) {
		h := healthyDCGMHost(t, 9400)
		h.inspect = inspect(t, func(d map[string]any) {
			state(d)["Status"], state(d)["Running"], state(d)["ExitCode"] = "exited", false, 3
			d["NetworkSettings"] = map[string]any{"Ports": map[string]any{}}
			d["HostConfig"].(map[string]any)["PortBindings"] = map[string]any{"9400/tcp": []any{map[string]any{"HostIp": "", "HostPort": "9400"}}}
		})
		h.socket = answer{}
		out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)
		if out.Verdict != "degraded" || out.Container.Status != diagnose.StatusExited || out.Container.ExitCode == nil || *out.Container.ExitCode != 3 || !out.Container.ExitRecorded {
			t.Fatalf("out = %+v container=%+v", out.Verdict, out.Container)
		}
		// The exited container's log is read in the window before its exit.
		var logs string
		for _, c := range h.calls {
			if strings.HasPrefix(c, "docker logs") {
				logs = c
			}
		}
		if !strings.Contains(logs, "--since 2026-12-17T06:27:16.475085629Z --until 2026-12-17T06:57:16.475085629Z") {
			t.Fatalf("log window = %q", logs)
		}
	})
	t.Run("restart loop", func(t *testing.T) {
		h := healthyDCGMHost(t, 9400)
		h.inspect = inspect(t, func(d map[string]any) {
			state(d)["Status"], state(d)["Running"], state(d)["Restarting"], state(d)["ExitCode"] = "restarting", true, true, 1
			d["RestartCount"] = 41
		})
		h.socket = answer{}
		out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)
		if out.Verdict != "degraded" || out.Container.Status != diagnose.StatusRestarting || !out.Container.Restarting || out.Container.RestartCount == nil || *out.Container.RestartCount != 41 {
			t.Fatalf("out = %q container=%+v", out.Verdict, out.Container)
		}
		if out.RuntimeRunning {
			t.Fatal("a container in a restart loop was reported running")
		}
	})
	t.Run("no exit record", func(t *testing.T) {
		h := healthyDCGMHost(t, 9400)
		var created []map[string]any
		if err := json.Unmarshal([]byte(fx(t, "inspect-created.json")), &created); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(created)
		h.inspect = answer{stdout: string(data)}
		h.socket = answer{}
		out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)
		if out.Container.Status != diagnose.StatusNotRunning || out.Container.ExitRecorded || out.Container.ExitCode != nil {
			t.Fatalf("container = %+v", out.Container)
		}
	})
}

func TestDiagnoseComponentHandler_DCGMAccelerator(t *testing.T) {
	for _, tc := range []struct {
		name    string
		smi     answer
		module  *answer
		status  string
		verdict string
	}{
		{"driver unavailable", answer{rc: 9, stderr: strings.TrimSpace(fx(t, "nvidia-smi-driver-unavailable.synthetic.txt"))}, nil, diagnose.StatusDriverUnavailable, "degraded"},
		{"no GPU", answer{rc: 6, stdout: "No devices were found\n"}, nil, diagnose.StatusNoGPU, "degraded"},
		{"module not loaded", answer{rc: 127, stderr: "timeout: failed to run command 'nvidia-smi': No such file or directory"},
			&answer{rc: 1, stderr: strings.TrimSpace(fx(t, "nvidia-module-missing.stderr"))}, diagnose.StatusNotLoaded, "degraded"},
		{"nvidia-smi missing", answer{rc: 127, stderr: strings.TrimSpace(fx(t, "timeout-command-not-found.gnu-c-locale.stderr"))}, nil, diagnose.StatusToolMissing, "insufficient_evidence"},
		// `timeout` itself could not be started: nvidia-smi was never run, so
		// nothing is known about it, and it is not "tool_missing".
		{"timeout missing", answer{capture: "missing-executable.json"}, nil, diagnose.StatusUnknown, "insufficient_evidence"},
		// nvidia-smi (its dynamic loader) exited 127 itself: not a missing tool.
		{"nvidia-smi exits 127 itself", answer{rc: 127, stderr: strings.TrimSpace(fx(t, "nvidia-smi-missing-library.stderr"))}, nil, diagnose.StatusFailed, "insufficient_evidence"},
		{"nvidia-smi timeout", answer{rc: 124}, nil, diagnose.StatusTimeout, "insufficient_evidence"},
		{"nvidia-smi killed", answer{rc: 137}, nil, diagnose.StatusTimeout, "insufficient_evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := healthyDCGMHost(t, 9400)
			h.smi = tc.smi
			if tc.module != nil {
				h.module = *tc.module
			}
			out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)
			if out.Accelerator.Status != tc.status || out.Verdict != tc.verdict {
				t.Fatalf("accelerator %s verdict %s: %+v", out.Accelerator.Status, out.Verdict, out.Accelerator)
			}
			// The failure is the accelerator's: the container and the port keep
			// the status they were observed with.
			if out.Container.Status != diagnose.StatusOK || out.Listen.Status != diagnose.StatusOK {
				t.Fatalf("an accelerator failure changed the other parts: %+v %+v", out.Container, out.Listen)
			}
		})
	}
}

func TestDiagnoseComponentHandler_DCGMListen(t *testing.T) {
	t.Run("not listening and docker does not publish the port", func(t *testing.T) {
		h := healthyDCGMHost(t, 9400)
		h.socket = answer{}
		h.inspect = withoutPorts(t, h.inspect)
		out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)
		if out.Verdict != "degraded" || out.Listen.Status != diagnose.StatusNotListening || out.Listen.DockerMapping.Status != diagnose.StatusAbsent {
			t.Fatalf("listen = %+v verdict %s", out.Listen, out.Verdict)
		}
	})
	t.Run("docker publishes the port but there is no host socket: shown, not degraded", func(t *testing.T) {
		h := healthyDCGMHost(t, 9400)
		h.socket = answer{}
		out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)
		if out.Verdict != "healthy" || out.Listen.HostSocket.Status != diagnose.StatusNotListening || out.Listen.DockerMapping.Status != diagnose.StatusOK {
			t.Fatalf("listen = %+v verdict %s", out.Listen, out.Verdict)
		}
	})
	t.Run("custom port from the inventory", func(t *testing.T) {
		h := healthyDCGMHost(t, 9500)
		out, _ := diagnoseDCGM(t, dcgmInventory(t, ", dcgm_exporter_port: 9500"), h)
		if out.Verdict != "healthy" || out.Listen.Port != 9500 || out.Listen.PortSource != "inventory" || out.Listen.HostSocket.Addresses[0] != "0.0.0.0:9500" {
			t.Fatalf("listen = %+v verdict %s calls=%v", out.Listen, out.Verdict, h.calls)
		}
		if !h.called(`ss -Htln "sport = :9500"`) || h.called(`ss -Htln "sport = :9400"`) {
			t.Fatalf("calls = %v", h.calls)
		}
	})
	t.Run("a port that is not a TCP port is unknown and reaches no command", func(t *testing.T) {
		// The masked values stand for an Ansible that masks the listing pilot
		// reads too (issue #455): the placeholder, whole or in part, is not the
		// real port and reaches no command.
		masked := ansible.MaskPlaceholder
		for _, vars := range []string{`, dcgm_exporter_port: "9400; reboot"`, ", dcgm_exporter_port: 70000", `, dcgm_exporter_port: "{{ vault_dcgm_port }}"`,
			`, dcgm_exporter_port: "` + masked + `"`, `, dcgm_exporter_port: "94` + masked + `"`, `, dcgm_exporter_port: "` + masked + `00"`} {
			h := healthyDCGMHost(t, 9400)
			out, _ := diagnoseDCGM(t, dcgmInventory(t, vars), h)
			if out.Listen.Status != diagnose.StatusUnknown || out.Listen.Port != 0 || out.Listen.PortSource != "unresolved" || out.Verdict != "insufficient_evidence" {
				t.Fatalf("%s: listen = %+v verdict %s", vars, out.Listen, out.Verdict)
			}
			if h.called("ss ") {
				t.Fatalf("%s: a socket probe ran for an unresolved port: %v", vars, h.calls)
			}
			for _, c := range h.calls {
				if strings.Contains(c, masked) {
					t.Fatalf("%s: a masked value reached a command: %q", vars, c)
				}
			}
			if strings.Contains(vars, masked) && !strings.Contains(out.Listen.Reason, "masked") {
				t.Fatalf("%s: the reason does not name the masking: %q", vars, out.Listen.Reason)
			}
			// The other parts are reported as observed.
			if out.Container.Status != diagnose.StatusOK || out.Accelerator.Status != diagnose.StatusOK {
				t.Fatalf("%s: an unresolved port changed the other parts", vars)
			}
		}
	})
}

func withoutPorts(t *testing.T, a answer) answer {
	t.Helper()
	var docs []map[string]any
	if err := json.Unmarshal([]byte(a.stdout), &docs); err != nil {
		t.Fatal(err)
	}
	docs[0]["NetworkSettings"] = map[string]any{"Ports": map[string]any{}}
	docs[0]["HostConfig"].(map[string]any)["PortBindings"] = map[string]any{}
	data, _ := json.Marshal(docs)
	return answer{stdout: string(data)}
}

// The invariant behind the partitioned output: a step that could not be run
// leaves its own part unknown and every other part as observed.
func TestDiagnoseComponentHandler_DCGMUnreachableStepOnlyClearsItsOwnPart(t *testing.T) {
	part := map[string]func(o diagnoseComponentOutput) string{
		"container":   func(o diagnoseComponentOutput) string { return o.Container.Status },
		"driver":      func(o diagnoseComponentOutput) string { return o.Accelerator.Driver.Status },
		"nvidia-smi":  func(o diagnoseComponentOutput) string { return o.Accelerator.SMI.Status },
		"host socket": func(o diagnoseComponentOutput) string { return o.Listen.HostSocket.Status },
		"logs":        func(o diagnoseComponentOutput) string { return o.Logs.Status },
	}
	for broken := range part {
		t.Run(broken, func(t *testing.T) {
			h := healthyDCGMHost(t, 9400)
			switch broken {
			case "container":
				h.inspect = answer{unreachable: true}
			case "driver":
				h.module = answer{unreachable: true}
			case "nvidia-smi":
				h.smi = answer{unreachable: true}
			case "host socket":
				h.socket = answer{unreachable: true}
			case "logs":
				h.logs = answer{unreachable: true}
			}
			out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)
			for name, get := range part {
				got := get(out)
				if name == broken {
					if got != diagnose.StatusUnknown {
						t.Errorf("%s = %q, want unknown", name, got)
					}
					continue
				}
				if got != diagnose.StatusOK {
					t.Errorf("%s = %q although only %s was unreachable", name, got, broken)
				}
			}
			if out.Verdict != "insufficient_evidence" {
				t.Fatalf("verdict = %q", out.Verdict)
			}
		})
	}
	// Nothing reached the host at all: that is "unreachable".
	h := healthyDCGMHost(t, 9400)
	h.inspect, h.module, h.smi, h.socket, h.logs = answer{unreachable: true}, answer{unreachable: true}, answer{unreachable: true}, answer{unreachable: true}, answer{unreachable: true}
	out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)
	if out.Verdict != "unreachable" {
		t.Fatalf("verdict = %q, want unreachable", out.Verdict)
	}
}

// Redaction and the environment: nothing secret reaches the MCP output or the
// persisted audit record. Every sentinel is generated here, at run time, and is
// never written to a source file; the record is a temp directory file.
func TestDiagnoseComponentHandler_DCGMNeverExposesSecrets(t *testing.T) {
	random := func() string {
		buf := make([]byte, 12)
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		return "tk" + hex.EncodeToString(buf)
	}
	envSecret, logSecret, errSecret, logSecret2 := random(), random(), random(), random()
	h := healthyDCGMHost(t, 9400)
	var docs []map[string]any
	if err := json.Unmarshal([]byte(h.inspect.stdout), &docs); err != nil {
		t.Fatal(err)
	}
	docs[0]["Config"] = map[string]any{"Env": []any{"DCGM_EXPORTER_BASIC_AUTH_PASSWORD=" + envSecret, "API_KEY=" + envSecret}}
	docs[0]["State"].(map[string]any)["Error"] = "start failed password=" + errSecret
	docs[0]["State"].(map[string]any)["Health"] = map[string]any{"Status": "healthy", "Log": []any{map[string]any{"Output": "token=" + envSecret}}}
	data, _ := json.Marshal(docs)
	h.inspect = answer{stdout: string(data)}
	h.logs = answer{
		stdout: "2026-12-17T06:57:18.000000000Z level=error msg=\"scrape\" password=" + logSecret + " user=x\n",
		stderr: "2026-12-17T06:57:19.000000000Z api_key: " + logSecret2 + "\n2026-12-17T06:57:20.000000000Z " + strings.Repeat("z", 3000) + "\n",
	}
	out, recordPath := diagnoseDCGM(t, dcgmInventory(t, ""), h)

	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, blob := range map[string]string{"the MCP output": string(encoded), "the audit record": string(record)} {
		for label, secret := range map[string]string{"environment": envSecret, "log password": logSecret, "log api key": logSecret2, "State.Error": errSecret} {
			if strings.Contains(blob, secret) {
				t.Errorf("%s carries the %s secret", name, label)
			}
		}
		if strings.Contains(blob, `"Config"`) || strings.Contains(blob, "BASIC_AUTH_PASSWORD") {
			t.Errorf("%s carries the raw inspect document", name)
		}
	}
	if !out.Logs.Redacted || !out.Logs.Truncated || out.Logs.TruncatedBy[0] != "line_length" {
		t.Fatalf("logs = redacted %v truncated %v by %v", out.Logs.Redacted, out.Logs.Truncated, out.Logs.TruncatedBy)
	}
	if !strings.Contains(out.Container.DockerError, "[REDACTED]") {
		t.Fatalf("docker_error = %q", out.Container.DockerError)
	}
	// The inspect step's evidence is the projection, in both places.
	var projection string
	for _, s := range out.Steps {
		if s.ID == "runtime-state" {
			projection = s.Stdout
		}
	}
	var section diagnose.ContainerSection
	if err := json.Unmarshal([]byte(projection), &section); err != nil || section.Status != diagnose.StatusOK {
		t.Fatalf("the inspect step evidence is not the projection: %q (%v)", projection, err)
	}
	var rec diagnoseAuditRecord
	if err := json.Unmarshal(record, &rec); err != nil {
		t.Fatal(err)
	}
	for _, s := range rec.Steps {
		if s.ID == "runtime-state" && strings.Contains(s.Stdout, "Config") {
			t.Fatalf("audit step %q carries the inspect document", s.ID)
		}
		if s.ID == "recent-errors" && (len(s.Stdout) > diagnose.LogMaxBytes+diagnose.LogTailLines*40 || strings.Contains(s.Stdout, logSecret)) {
			t.Fatalf("audit log step is not the bounded redacted view (%d bytes)", len(s.Stdout))
		}
	}
	// The command that was run is recorded exactly.
	var sawInspect bool
	for _, s := range rec.Steps {
		if s.ID == "runtime-state" {
			sawInspect = s.Command == "docker inspect --type container 'pilot-dcgm-exporter'"
		}
	}
	if !sawInspect {
		t.Fatal("the audit record lost the exact inspect command")
	}
}

// The monitoring pipeline reads the same runtime observation: an absent or
// exited container is "down", and an unanswered or unreadable result is
// "unknown" instead of "running".
func TestMonitoringPipelineRuntimeStageReadsTheContainerState(t *testing.T) {
	requireRealAnsible(t)
	exited := fx(t, "inspect-exited-0.json")
	running := fx(t, "inspect-running.json")
	noSuch := strings.TrimSpace(fx(t, "docker-no-such-container.stderr"))
	unreachable := strings.TrimSpace(fx(t, "docker-daemon-unreachable.stderr"))
	for _, tc := range []struct {
		name  string
		reply func(t *testing.T, host string) (string, int, error)
		stage string
	}{
		{"running", func(t *testing.T, h string) (string, int, error) {
			return diagnoseOKDoc(t, h, 0, strings.ReplaceAll(running, "/pilot-dcgm-exporter", "/pilot-snmp-exporter")), 0, nil
		}, "running"},
		{"exited", func(t *testing.T, h string) (string, int, error) {
			return diagnoseOKDoc(t, h, 0, strings.ReplaceAll(exited, "/pilot-dcgm-exporter", "/pilot-snmp-exporter")), 0, nil
		}, "down"},
		{"absent", func(t *testing.T, h string) (string, int, error) {
			return diagnoseDocWithStderr(t, h, 1, "[]", noSuch), 0, nil
		}, "down"},
		{"daemon unreachable", func(t *testing.T, h string) (string, int, error) {
			return diagnoseDocWithStderr(t, h, 1, "[]", unreachable), 0, nil
		}, "unknown"},
		{"module failed (the old reading took a missing return code for zero)", func(t *testing.T, h string) (string, int, error) {
			return "", 0, fmt.Errorf("ansible produced no valid callback")
		}, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, inv := writeEvidenceSNMPWorkspace(t)
			previous := dataDir
			dataDir = t.TempDir()
			t.Cleanup(func() { dataDir = previous })
			st, err := openSpecStore()
			if err != nil {
				t.Fatal(err)
			}
			writer, err := store.StartRun(context.Background(), st, store.RunStarted{RunID: "snmp-runtime-stage", Component: "snmp-exporter", Hosts: []string{"exporter"}, Inventory: inv})
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.Finish(context.Background(), store.RunFinished{Outcome: "success"}); err != nil {
				t.Fatal(err)
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			runner := func(_ context.Context, args []string, _ int) (string, int, error) {
				command := args[len(args)-1]
				if strings.HasPrefix(command, "docker inspect") {
					if command != "docker inspect --type container 'pilot-snmp-exporter'" {
						t.Errorf("runtime command = %q", command)
					}
					return tc.reply(t, args[0])
				}
				return diagnoseOKDoc(t, args[0], 0, "regular file\t1\t2"), 0, nil
			}
			opts := baseDiagnoseOpts(t, inv, runner)
			opts.WorkspaceDir = root
			opts.IdentityRunner = evidenceIdentityRunner(t)
			result, out, err := diagnoseMonitoringPipelineHandler(opts)(context.Background(), nil, monitoringPipelineInput{Target: "core-sw-01"})
			if err != nil || result != nil {
				t.Fatalf("pipeline %v %+v", err, result)
			}
			if out.Stages["runtime"] != tc.stage {
				t.Fatalf("runtime stage = %q, want %q (verdict %s)", out.Stages["runtime"], tc.stage, out.Verdict)
			}
			if tc.stage == "down" && out.Verdict != "exporter_down" {
				t.Fatalf("verdict = %q, want exporter_down", out.Verdict)
			}
			if tc.stage != "down" && out.Verdict == "exporter_down" {
				t.Fatalf("verdict = exporter_down for a runtime that is %s", tc.stage)
			}
		})
	}
}

// A diagnosis that observed everything it set out to is complete evidence. The
// note that says where the port was read from is standing information, not a
// report that evidence is missing; only a port pilot could not resolve (which
// is missing evidence) is incomplete (kjelly/pilot#632 review).
func TestDiagnoseComponentHandler_DCGMEvidenceCompleteness(t *testing.T) {
	audited := func(t *testing.T, vars string, h *dcgmHost) (diagnoseComponentOutput, diagnoseAuditRecord) {
		t.Helper()
		out, _ := diagnoseDCGM(t, dcgmInventory(t, vars), h)
		rec, _, err := readDiagnoseArtifact(out.AuditDirectory)
		if err != nil {
			t.Fatal(err)
		}
		return out, rec
	}
	for name, vars := range map[string]string{
		"the contract default port": "",
		"a port from the inventory": ", dcgm_exporter_port: 9500",
	} {
		t.Run("healthy, "+name, func(t *testing.T) {
			port := 9400
			if vars != "" {
				port = 9500
			}
			out, rec := audited(t, vars, healthyDCGMHost(t, port))
			if out.Verdict != "healthy" || out.Listen.PortBasis == "" || out.Listen.PortNote != "" {
				t.Fatalf("verdict %q listen = %+v", out.Verdict, out.Listen)
			}
			if rec.EvidenceCompleteness != "complete" || out.EvidenceCompleteness != "complete" {
				t.Fatalf("a healthy, fully observed diagnosis is %s: %v", rec.EvidenceCompleteness, rec.IncompleteReasons)
			}
		})
	}
	for name, vars := range map[string]string{
		"an unrendered template": `, dcgm_exporter_port: "{{ vault_dcgm_port }}"`,
		"a masked value":         `, dcgm_exporter_port: "` + ansible.MaskPlaceholder + `"`,
	} {
		t.Run("unresolved port, "+name, func(t *testing.T) {
			out, rec := audited(t, vars, healthyDCGMHost(t, 9400))
			if out.Listen.Status != diagnose.StatusUnknown || out.Listen.PortNote == "" || out.Listen.PortBasis != "" {
				t.Fatalf("listen = %+v", out.Listen)
			}
			if rec.EvidenceCompleteness != "incomplete" || !strings.Contains(strings.Join(rec.IncompleteReasons, ","), "diagnosis_reported_missing_evidence") {
				t.Fatalf("a port that could not be resolved is missing evidence, got %s: %v", rec.EvidenceCompleteness, rec.IncompleteReasons)
			}
		})
	}
}

// The log text in one diagnosis response has an explicit bound: three copies
// (the logs section, the flat recent_error_lines kept for existing readers, and
// the step evidence), each at most diagnose.LogMaxBytes (the evidence carries
// one more line saying how many older lines were dropped). A container that
// writes fifty maximum-size lines must not grow any of them past that.
func TestDiagnoseComponentHandler_DCGMLogTextIsBounded(t *testing.T) {
	var lines []string
	for i := 0; i < diagnose.LogTailLines; i++ {
		lines = append(lines, fmt.Sprintf("2026-12-17T06:00:%02d.000000000Z %03d %s", i, i, strings.Repeat("x", diagnose.LogMaxLineBytes-40)))
	}
	h := healthyDCGMHost(t, 9400)
	h.logs = answer{stderr: strings.Join(lines, "\n") + "\n"}
	out, _ := diagnoseDCGM(t, dcgmInventory(t, ""), h)

	size := func(ls []string) int { return len(strings.Join(ls, "\n")) }
	if out.Logs == nil || size(out.Logs.Lines) > diagnose.LogMaxBytes || out.Logs.Lines[0] == "" {
		t.Fatalf("logs section = %d bytes of %d lines", size(out.Logs.Lines), len(out.Logs.Lines))
	}
	if strings.Join(out.RecentErrorLines, "\n") != strings.Join(out.Logs.Lines, "\n") {
		t.Fatalf("the flat recent_error_lines (kept for existing readers) differ from logs.lines")
	}
	var evidence string
	for _, s := range out.Steps {
		if s.ID == "recent-errors" {
			evidence = s.Stdout
		}
	}
	if evidence == "" || !strings.Contains(evidence, "[pilot omitted ") {
		t.Fatalf("the log step evidence = %q", evidence)
	}
	const note = 200
	if len(evidence) > diagnose.LogMaxBytes+note {
		t.Fatalf("the log step evidence holds %d bytes", len(evidence))
	}
	total := size(out.Logs.Lines) + size(out.RecentErrorLines) + len(evidence)
	if total > 3*diagnose.LogMaxBytes+note {
		t.Fatalf("the log text in the response is %d bytes, over 3 x %d", total, diagnose.LogMaxBytes)
	}
	// What the audit record persists is the same bounded evidence.
	rec, _, err := readDiagnoseArtifact(out.AuditDirectory)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rec.Steps {
		if s.ID == "recent-errors" && len(s.Stdout) > diagnose.LogMaxBytes+note {
			t.Fatalf("the audit record holds %d bytes of log text", len(s.Stdout))
		}
	}
}
