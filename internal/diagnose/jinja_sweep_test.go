package diagnose

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/contract"
)

func loadRepoCatalog(t *testing.T) contract.Catalog {
	t.Helper()
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "contracts")); err != nil {
		t.Skipf("not run from a source tree: %v", err)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	loader, err := contract.NewLoader(abs)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

// This sweep runs the generators: every real contract's diagnostics, under
// hostile and unusual inventory values, through every step generator and both
// phases, and sends every step through RunSteps with a recording runner. Every
// -a Ansible would be given must be a literal module argument (a Jinja opener
// in a command is then data, so it is no longer something to refuse), the
// module is one of the two the diagnosis uses, and a step with an argument
// vector shows exactly that vector. It reports how many contracts it covered,
// so a catalog that stopped loading cannot pass it silently.
func TestEveryGeneratedDiagnoseStepIsHandedToAnsibleAsLiteralData(t *testing.T) {
	catalog := loadRepoCatalog(t)
	hostVarSets := []map[string]any{
		nil,
		{"dcgm_exporter_port": 9500},
		{"dcgm_exporter_port": "{{ hostile }}"},
		{"dcgm_exporter_port": "9400; reboot"},
		{"dcgm_exporter_port": "{% if x %}1{% endif %}"},
	}
	var recorded []Step
	covered, argvSteps := 0, 0
	for _, comp := range catalog.Components() {
		if !comp.Diagnostics.Configured() {
			continue
		}
		covered++
		for _, hostVars := range hostVarSets {
			spec := NewComponentSpec(comp, hostVars, 0)
			var all []Step
			all = append(all, ComponentSteps(spec, []DependencyEndpointCheck{{Component: "dep", Host: "10.0.0.5", Port: 9093}})...)
			if rs := RuntimeStateStep(comp.Diagnostics.Runtime.Kind, comp.Diagnostics.Runtime.Name); rs != nil {
				all = append(all, *rs)
			}
			for _, fixture := range []string{"inspect-running.json", "inspect-exited-0.json", "inspect-created.json"} {
				results := []StepResult{{Step: Step{ID: "runtime-state"}, Result: inspectResult(t, fixture)}}
				if step, ok := ComponentLogsStep(spec, results); ok {
					all = append(all, step)
				}
			}
			var artifacts []string
			for _, a := range comp.Diagnostics.Artifacts {
				artifacts = append(artifacts, a.Path)
			}
			all = append(all, ArtifactSteps(artifacts)...)
			recorded = append(recorded, all...)
		}
	}
	var seen []string
	runner := func(_ context.Context, args []string, _ int) (string, int, error) {
		seen = append(seen, strings.Join(args, "\x00"))
		return `{"plays":[{"tasks":[{"hosts":{"web1":{"rc":0,"stdout":"ok"}}}]}]}`, 0, nil
	}
	results := RunSteps(context.Background(), runner, "inv.yml", "web1", recorded, time.Second)
	if len(results) != len(recorded) || len(seen) != len(recorded) {
		t.Fatalf("%d steps, %d results, %d runner calls: a step did not reach the runner", len(recorded), len(results), len(seen))
	}
	for i, step := range recorded {
		args := strings.Split(seen[i], "\x00")
		if err := requireLiteral(args); err != nil {
			t.Errorf("step %s (%q): %v", step.ID, step.Command, err)
			continue
		}
		if step.Module != "command" && step.Module != "shell" {
			t.Errorf("step %s uses module %q", step.ID, step.Module)
		}
		if step.Argv != nil {
			argvSteps++
			if step.Command != ArgvText(step.Argv) {
				t.Errorf("step %s: its display %q is not its vector %q", step.ID, step.Command, step.Argv)
			}
			continue
		}
		if step.Command == "" || strings.TrimSpace(step.Command) != step.Command {
			t.Errorf("step %s has command %q", step.ID, step.Command)
		}
	}
	if covered < 7 || len(recorded) < 100 || argvSteps < 5 {
		t.Fatalf("the sweep covered %d contracts, %d steps, %d argument-vector steps; the catalog is not being read", covered, len(recorded), argvSteps)
	}
}
