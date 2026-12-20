package diagnose

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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

// The syntax-tree guard reads the text of the generators. This one runs them:
// every real contract's diagnostics, under hostile and unusual inventory
// values, through every step generator and both phases, and fails on a command
// that holds a Jinja opener or is not one of the two modules the diagnosis
// uses. It also reports how many contracts it covered, so a catalog that
// stopped loading cannot pass it silently.
func TestNoGeneratedDiagnoseStepHoldsAJinjaDelimiter(t *testing.T) {
	catalog := loadRepoCatalog(t)
	hostVarSets := []map[string]any{
		nil,
		{"dcgm_exporter_port": 9500},
		{"dcgm_exporter_port": "{{ hostile }}"},
		{"dcgm_exporter_port": "9400; reboot"},
		{"dcgm_exporter_port": "{% if x %}1{% endif %}"},
	}
	covered, steps := 0, 0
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
			for _, s := range all {
				steps++
				if containsJinja(s.Command) {
					t.Errorf("%s: step %s holds a Jinja delimiter: %q", comp.ID, s.ID, s.Command)
				}
				if s.Module != "command" && s.Module != "shell" {
					t.Errorf("%s: step %s uses module %q", comp.ID, s.ID, s.Module)
				}
				if s.Command == "" || strings.TrimSpace(s.Command) != s.Command {
					t.Errorf("%s: step %s has command %q", comp.ID, s.ID, s.Command)
				}
			}
		}
	}
	if covered < 7 || steps < 100 {
		t.Fatalf("the sweep covered %d contracts and %d steps; the catalog is not being read", covered, steps)
	}
}
