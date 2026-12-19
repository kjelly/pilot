package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/kjelly/pilot/internal/networkcheck"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A diagnose step's result is printed whole by Ansible's JSON callback, and with
// the runtime's ANSIBLE_LOG_PATH it lands in ansible.log verbatim; the log's
// redaction masks only assignments whose name looks like a secret. Since
// `docker inspect --type container <name>` runs (issue #632), the document of a
// snmp-exporter container comes back with Config.Env, where the exporter's
// env_file keeps SNMP_<REF>_COMMUNITY and SNMP_<REF>_USERNAME (names that are
// not password-like). The MCP output and the audit record hold a projection of
// it (diagnose.EvidenceView); the controller log must hold none of it either.
//
// The values are random per run and exist only in this process and its
// temporary directories.

type snmpLogSentinels map[string]string

func newSNMPLogSentinels(t *testing.T) snmpLogSentinels {
	t.Helper()
	s := snmpLogSentinels{}
	for _, k := range []string{"community", "username", "auth", "priv", "label", "logline"} {
		b := make([]byte, 12)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		s[k] = "sent-" + k + "-" + hex.EncodeToString(b)
	}
	return s
}

// snmpInspectDocument is the running-container fixture of the dcgm captures,
// renamed and given the environment of an snmp-exporter container.
func snmpInspectDocument(t *testing.T, s snmpLogSentinels) string {
	t.Helper()
	var docs []map[string]any
	if err := json.Unmarshal([]byte(dcgmFixture(t, "inspect-running.json")), &docs); err != nil {
		t.Fatal(err)
	}
	docs[0]["Name"] = "/pilot-snmp-exporter"
	docs[0]["Config"] = map[string]any{
		"Env": []any{
			"SNMP_NETGEAR_COMMUNITY=" + s["community"],
			"SNMP_NETV3_USERNAME=" + s["username"],
			"SNMP_NETV3_AUTH_PASSWORD=" + s["auth"],
			"SNMP_NETV3_PRIV_PASSWORD=" + s["priv"],
		},
		"Labels": map[string]any{"note": s["label"]},
	}
	b, err := json.Marshal(docs)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fakeSNMPDocker answers `docker inspect` with the document and `docker logs`
// with one line that carries a sentinel.
func fakeSNMPDocker(t *testing.T, s snmpLogSentinels) fakeHostTools {
	t.Helper()
	return newFakeHostTools(t, "case \"$1\" in\ninspect) cat <<'EOF2'\n"+snmpInspectDocument(t, s)+"\nEOF2\n;;\nlogs) printf '%s\\n' '"+s["logline"]+"';;\n*) exit 1;;\nesac\n", "")
}

// leaks returns the names of the sentinels that appear in data.
func (s snmpLogSentinels) leaks(data string) []string {
	var found []string
	for k, v := range s {
		if strings.Contains(data, v) {
			found = append(found, k)
		}
	}
	return found
}

// ansibleLogFiles reads the active log and every rotated copy next to it.
func ansibleLogFiles(t *testing.T, logPath string) string {
	t.Helper()
	matches, err := filepath.Glob(logPath + "*")
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, m := range matches {
		data, err := os.ReadFile(m)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(data)
	}
	return all.String()
}

// logOnRunner is the runner as it was before the controller log was switched
// off for a diagnose step: the same command, callback and log hold, without
// keepValuesOutOfAnsibleLog. It is the premise of the tests below, and shows
// that they can see a leak.
func logOnRunner() diagnose.AdHocRunner {
	return func(ctx context.Context, args []string, timeoutSeconds int) (string, int, error) {
		cctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
		defer cancel()
		command := deployAnsibleCommand(cctx, "ansible", args...)
		if command.Env == nil {
			command.Env = os.Environ()
		}
		command.Env = append(command.Env, "ANSIBLE_LOAD_CALLBACK_PLUGINS=1", "ANSIBLE_STDOUT_CALLBACK=ansible.posix.json")
		var stdout strings.Builder
		command.Stdout = &stdout
		release, err := ansible.HoldCommandLog(cctx, command)
		if err != nil {
			return "", 0, err
		}
		runErr := command.Run()
		release()
		var exitErr *exec.ExitError
		if runErr != nil && !errors.As(runErr, &exitErr) {
			return stdout.String(), 0, runErr
		}
		return stdout.String(), 0, nil
	}
}

func TestDiagnoseStepsKeepContainerEnvironmentOutOfTheAnsibleLog(t *testing.T) {
	requireRealAnsible(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))

	inspectStep := diagnose.DockerInspectStep("pilot-snmp-exporter")
	logsStep := diagnose.Step{ID: "logs", Description: "container output", Module: "command", Command: "docker logs pilot-snmp-exporter"}

	runSteps := func(t *testing.T, runner diagnose.AdHocRunner) string {
		t.Helper()
		sent := newSNMPLogSentinels(t)
		fakeSNMPDocker(t, sent)
		runtime, err := prepareDeployAnsibleRuntime(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		ctx := withDeployAnsibleRuntime(context.Background(), scopedDiagnoseAnsibleRuntime(runtime))
		results := diagnose.RunSteps(ctx, runner, writeDiagnoseFixtureInventory(t), "web1", []diagnose.Step{inspectStep, logsStep}, 20*time.Second)
		for _, r := range results {
			if !r.Result.HasCommandResult() {
				t.Fatalf("step %s produced no command result: %+v", r.Step.ID, r.Result)
			}
		}
		// What the step read is still what the diagnosis works from.
		if got := diagnose.ParseDockerInspect("pilot-snmp-exporter", results[0].Result).Section.Status; got != diagnose.StatusOK {
			t.Fatalf("inspect status = %q", got)
		}
		return strings.Join(sent.leaks(ansibleLogFiles(t, runtime.LogPath)), ",")
	}

	// The premise: with the controller log on, the whole inspect document and the
	// container's output are in it. Without this the cases below would show nothing.
	t.Run("the premise: a runner that leaves the controller log on records them", func(t *testing.T) {
		got := runSteps(t, logOnRunner())
		for _, want := range []string{"community", "username", "label", "logline"} {
			if !strings.Contains(got, want) {
				t.Fatalf("the log of a runner with the controller log on does not hold %q (holds %q): this test shows nothing", want, got)
			}
		}
	})

	t.Run("the production runner writes none of them to the controller log", func(t *testing.T) {
		if got := runSteps(t, realDiagnoseAdHocRunner()); got != "" {
			t.Fatalf("ansible.log holds %s", got)
		}
	})
}

func TestDiagnoseComponentSNMPKeepsContainerEnvironmentOutOfOutputAuditAndAnsibleLog(t *testing.T) {
	requireRealAnsible(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	sent := newSNMPLogSentinels(t)
	tools := fakeSNMPDocker(t, sent)

	opts := baseDiagnoseOpts(t, writeDiagnoseFixtureInventory(t), nil)
	opts.StepTimeout = 20 * time.Second
	opts.IdentityRunner = evidenceIdentityRunner(t)
	_, out, err := diagnoseComponentHandler(opts)(context.Background(), &mcp.CallToolRequest{}, diagnoseComponentInput{Host: "web1", Component: "snmp-exporter"})
	if err != nil {
		t.Fatal(err)
	}
	inspected := false
	for _, call := range tools.dockerCalls(t) {
		if strings.Join(call, " ") == "inspect --type container pilot-snmp-exporter" {
			inspected = true
		}
	}
	if !inspected {
		t.Fatalf("docker inspect was not run (calls %v): the diagnosis read nothing to keep out of the log", tools.dockerCalls(t))
	}

	enc, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := sent.leaks(string(enc)); len(got) > 0 {
		t.Errorf("the MCP output holds %v", got)
	}
	_ = filepath.WalkDir(opts.AuditDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		raw, _ := os.ReadFile(path)
		if got := sent.leaks(string(raw)); len(got) > 0 {
			t.Errorf("audit file %s holds %v", path, got)
		}
		return nil
	})
	if got := sent.leaks(ansibleLogFiles(t, opts.AnsibleRuntime.LogPath)); len(got) > 0 {
		t.Errorf("ansible.log holds %v", got)
	}
}

// The repair dependency preflight reads the same runtime-state step of a
// sameHosts dependency through the same runner.
func TestRepairDependencyPreflightKeepsContainerEnvironmentOutOfTheAnsibleLog(t *testing.T) {
	requireRealAnsible(t)
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	sent := newSNMPLogSentinels(t)
	fakeSNMPDocker(t, sent)

	catalog, err := contract.NewCatalog([]contract.Contract{
		{ID: "snmp-exporter", Diagnostics: contract.Diagnostics{Runtime: contract.DiagnosticsRuntime{Kind: "docker", Name: "pilot-snmp-exporter"}}},
		{ID: "consumer", Dependencies: []contract.Dependency{{Component: "snmp-exporter", Required: true, Relation: "sameHosts"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := prepareDeployAnsibleRuntime(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	opts := repairMCPToolsOptions{Inventory: writeDiagnoseFixtureInventory(t), StepTimeout: 20 * time.Second, AnsibleRuntime: runtime}
	ctx := withDeployAnsibleRuntime(context.Background(), scopedDiagnoseAnsibleRuntime(runtime))
	statuses, err := reapplyDependenciesFunc(opts)(ctx, catalog, networkcheck.ResolvedInventory{}, "web1", "consumer")
	if err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 1 || !statuses[0].Healthy {
		t.Fatalf("dependency statuses = %+v: the preflight did not read the running container", statuses)
	}
	if got := sent.leaks(ansibleLogFiles(t, runtime.LogPath)); len(got) > 0 {
		t.Errorf("ansible.log holds %v", got)
	}
}
