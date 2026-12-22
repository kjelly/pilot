package repair

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/kjelly/pilot/internal/networkcheck"
)

func fakeStdoutRunner(byModuleArgs map[string]string) func(ctx context.Context, args []string, timeoutSeconds int) (string, int, error) {
	return func(ctx context.Context, args []string, timeoutSeconds int) (string, int, error) {
		host := args[0]
		// args = [host, -i, inv, -T, timeout, -m, module, -a, command]
		command := adHocWords(args)
		stdout := byModuleArgs[command]
		doc := map[string]any{"plays": []any{map[string]any{"tasks": []any{map[string]any{"hosts": map[string]any{
			host: map[string]any{"stdout": stdout, "rc": 0, "failed": false, "unreachable": false},
		}}}}}}
		b, _ := json.Marshal(doc)
		return string(b), 0, nil
	}
}

func preflightTestCatalog(t *testing.T) contract.Catalog {
	t.Helper()
	catalog, err := contract.NewCatalog([]contract.Contract{
		{ID: "docker", Diagnostics: contract.Diagnostics{Runtime: contract.DiagnosticsRuntime{Kind: "systemd", Name: "docker.service"}}},
		{ID: "alertmanager", Endpoints: []contract.Endpoint{{Name: "api", Port: 9093}}},
		{ID: "prometheus", Dependencies: []contract.Dependency{
			{Component: "docker", Required: true, Relation: "sameHosts"},
			{Component: "alertmanager", Required: true, Relation: "providerEndpoint", Endpoints: []string{"api"}},
		}, Bindings: []contract.Binding{
			{Input: "alertmanager_target_host", From: contract.BindingFrom{Component: "alertmanager", Endpoint: "api"}},
		}},
	})
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	return catalog
}

func TestPreflightDependencies_AllHealthy(t *testing.T) {
	catalog := preflightTestCatalog(t)
	resolved := networkcheck.ResolvedInventory{HostVars: map[string]map[string]any{
		"web-1": {"alertmanager_target_host": "10.0.0.5"},
	}}
	fake := fakeStdoutRunner(map[string]string{
		"systemctl is-active docker.service": "active",
		// dependency-0 command varies by port/host in the real command
		// string, so match by substring instead of exact key below.
	})
	// wrap to match dependency-N's dynamic /dev/tcp command by substring
	runner := func(ctx context.Context, args []string, timeoutSeconds int) (string, int, error) {
		cmd := adHocWords(args)
		if cmd == "systemctl is-active docker.service" {
			return fake(ctx, args, timeoutSeconds)
		}
		host := args[0]
		doc := map[string]any{"plays": []any{map[string]any{"tasks": []any{map[string]any{"hosts": map[string]any{
			host: map[string]any{"stdout": "reachable", "rc": 0, "failed": false, "unreachable": false},
		}}}}}}
		b, _ := json.Marshal(doc)
		return string(b), 0, nil
	}

	statuses, err := PreflightDependencies(context.Background(), runner, "/tmp/inv.yml", catalog, resolved, "web-1", "prometheus", 5*time.Second)
	if err != nil {
		t.Fatalf("PreflightDependencies: %v", err)
	}
	if len(statuses) != 2 {
		t.Fatalf("got %d statuses, want 2: %+v", len(statuses), statuses)
	}
	ok, failing := AllRequiredHealthy(statuses)
	if !ok {
		t.Fatalf("AllRequiredHealthy = false, failing=%v, statuses=%+v", failing, statuses)
	}
}

func TestPreflightDependencies_SameHostUnhealthyBlocks(t *testing.T) {
	catalog := preflightTestCatalog(t)
	resolved := networkcheck.ResolvedInventory{HostVars: map[string]map[string]any{
		"web-1": {"alertmanager_target_host": "10.0.0.5"},
	}}
	runner := func(ctx context.Context, args []string, timeoutSeconds int) (string, int, error) {
		host := args[0]
		cmd := adHocWords(args)
		stdout := "reachable"
		if cmd == "systemctl is-active docker.service" {
			stdout = "inactive"
		}
		doc := map[string]any{"plays": []any{map[string]any{"tasks": []any{map[string]any{"hosts": map[string]any{
			host: map[string]any{"stdout": stdout, "rc": 0, "failed": false, "unreachable": false},
		}}}}}}
		b, _ := json.Marshal(doc)
		return string(b), 0, nil
	}

	statuses, err := PreflightDependencies(context.Background(), runner, "/tmp/inv.yml", catalog, resolved, "web-1", "prometheus", 5*time.Second)
	if err != nil {
		t.Fatalf("PreflightDependencies: %v", err)
	}
	ok, failing := AllRequiredHealthy(statuses)
	if ok {
		t.Fatalf("AllRequiredHealthy = true, want false (docker.service is inactive): %+v", statuses)
	}
	if len(failing) != 1 || failing[0] != "docker" {
		t.Errorf("failing = %v, want [docker]", failing)
	}
}

func TestPreflightDependencies_UnresolvedBindingIsUnhealthyNotSkipped(t *testing.T) {
	catalog := preflightTestCatalog(t)
	// No alertmanager_target_host resolved for this host at all.
	resolved := networkcheck.ResolvedInventory{HostVars: map[string]map[string]any{"web-1": {}}}
	runner := fakeStdoutRunner(map[string]string{"systemctl is-active docker.service": "active"})

	statuses, err := PreflightDependencies(context.Background(), runner, "/tmp/inv.yml", catalog, resolved, "web-1", "prometheus", 5*time.Second)
	if err != nil {
		t.Fatalf("PreflightDependencies: %v", err)
	}
	ok, failing := AllRequiredHealthy(statuses)
	if ok {
		t.Fatalf("AllRequiredHealthy = true, want false (alertmanager has no resolved binding): %+v", statuses)
	}
	if len(failing) != 1 || failing[0] != "alertmanager" {
		t.Errorf("failing = %v, want [alertmanager]", failing)
	}
}

func TestPreflightDependencies_UnknownComponentErrors(t *testing.T) {
	catalog := preflightTestCatalog(t)
	resolved := networkcheck.ResolvedInventory{}
	runner := fakeStdoutRunner(nil)
	if _, err := PreflightDependencies(context.Background(), runner, "/tmp/inv.yml", catalog, resolved, "web-1", "not-a-component", 5*time.Second); err == nil {
		t.Fatal("expected an error for an unknown component")
	}
}

// A sameHosts dependency whose runtime is a docker container is judged from
// `docker inspect`'s own answer (the reading shared with
// pilot_diagnose_component), not from whatever the command printed. Only a
// container that is running is healthy; a container that is gone and a daemon
// that could not be asked are different words, and the second is "unknown" with
// docker's reason rather than a quiet "not running" (kjelly/pilot#632 review).
// The inspect documents and docker's error texts are the captures in
// internal/diagnose/testdata/dcgm.
func TestPreflightDependencies_DockerRuntimeSameHost(t *testing.T) {
	const container = "pilot-dcgm-exporter"
	fixture := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "diagnose", "testdata", "dcgm", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	catalog, err := contract.NewCatalog([]contract.Contract{
		{ID: "dcgm-exporter", Diagnostics: contract.Diagnostics{Runtime: contract.DiagnosticsRuntime{Kind: "docker", Name: container}}},
		{ID: "gpu-consumer", Dependencies: []contract.Dependency{{Component: "dcgm-exporter", Required: true, Relation: "sameHosts"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	type reply struct {
		rc          int
		stdout      string
		stderr      string
		unreachable bool
	}
	cases := map[string]struct {
		reply   reply
		healthy bool
		detail  string // a prefix of the status detail
	}{
		"running":                                {reply{stdout: fixture("inspect-running.json")}, true, "runtime state: running"},
		"exited":                                 {reply{stdout: fixture("inspect-exited-0.json")}, false, "runtime state: exited"},
		"created, never started":                 {reply{stdout: fixture("inspect-created.json")}, false, "runtime state: created"},
		"container does not exist":               {reply{rc: 1, stdout: "[]\n", stderr: fixture("docker-no-such-container.stderr")}, false, "runtime state: absent"},
		"daemon cannot be reached":               {reply{rc: 1, stdout: "[]\n", stderr: fixture("docker-daemon-unreachable.stderr")}, false, "runtime state unknown: "},
		"permission denied":                      {reply{rc: 1, stdout: "[]\n", stderr: fixture("docker-permission-denied.stderr")}, false, "runtime state unknown: "},
		"output that is not an inspect document": {reply{stdout: "running\n"}, false, "runtime state unknown: "},
		"host unreachable":                       {reply{unreachable: true}, false, "runtime-state check did not run"},
	}
	wantCommand := "docker inspect --type container '" + container + "'"
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			runner := func(_ context.Context, args []string, _ int) (string, int, error) {
				if got := adHocWords(args); got != wantCommand {
					t.Errorf("runtime-state command = %q, want %q", got, wantCommand)
				}
				result := map[string]any{"stdout": tc.reply.stdout, "stderr": tc.reply.stderr, "rc": tc.reply.rc, "failed": tc.reply.rc != 0, "unreachable": tc.reply.unreachable}
				doc := map[string]any{"plays": []any{map[string]any{"tasks": []any{map[string]any{"hosts": map[string]any{args[0]: result}}}}}}
				b, _ := json.Marshal(doc)
				return string(b), 0, nil
			}
			statuses, err := PreflightDependencies(context.Background(), runner, "/tmp/inv.yml", catalog, networkcheck.ResolvedInventory{}, "web-1", "gpu-consumer", 5*time.Second)
			if err != nil || len(statuses) != 1 {
				t.Fatalf("statuses = %+v, err = %v", statuses, err)
			}
			got := statuses[0]
			if got.Healthy != tc.healthy || !strings.HasPrefix(got.Detail, tc.detail) {
				t.Fatalf("status = healthy %v, detail %q; want healthy %v, detail starting %q", got.Healthy, got.Detail, tc.healthy, tc.detail)
			}
			if !tc.healthy {
				if ok, failing := AllRequiredHealthy(statuses); ok || len(failing) != 1 {
					t.Fatalf("a dependency that is not running did not block: ok=%v failing=%v", ok, failing)
				}
			}
			if strings.HasPrefix(tc.detail, "runtime state unknown: ") && strings.TrimPrefix(got.Detail, tc.detail) == "" {
				t.Fatalf("an unknown state carries no reason: %q", got.Detail)
			}
		})
	}
}

// adHocWords is what a runner that stands in for a managed host reads of the -a
// argument of one ad-hoc call: the command text, or the argument vector as one
// line (diagnose.ArgvText). The production runner refuses any -a that is not the
// literal argument diagnose.StepModuleArgs makes, so a fake keyed by command
// asserts the same, and a plain or altered argument reads as a marked text no
// key matches.
func adHocWords(args []string) string {
	if text, ok := diagnose.LiteralModuleArgsText(args[len(args)-1]); ok {
		return text
	}
	return "\x00not a literal module argument: " + args[len(args)-1]
}
