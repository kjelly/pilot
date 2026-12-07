package spec

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestRegression_ContainerHostAliasHarnessRunsInCI locks the wiring of the
// issue #506 harness (AGENTS.md section 5.7). The runtime and gate tests skip
// without Docker, images and Ansible, so a green Go test job proves nothing
// about them: `make container-host-alias-test` runs every one of them with
// PILOT_REQUIRE_CONTAINER_TESTS=1 (a missing prerequisite is a failure), and
// CI's playbook-integration matrix runs that target after installing Ansible
// and Go. The pure lint tests of container_host_alias_regression_test.go need
// neither and run in the ordinary shard.
func TestRegression_ContainerHostAliasHarnessRunsInCI(t *testing.T) {
	makefile, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^container-host-alias-test:.*\n\tPILOT_REQUIRE_CONTAINER_TESTS=1 go test .* -run '([^']+)' \./internal/spec/`).FindSubmatch(makefile)
	if m == nil {
		t.Fatal("Makefile: no container-host-alias-test target that runs ./internal/spec/ with PILOT_REQUIRE_CONTAINER_TESTS=1")
	}
	run, err := regexp.Compile(strings.ReplaceAll(string(m[1]), "$$", "$"))
	if err != nil {
		t.Fatalf("container-host-alias-test -run %q: %v", m[1], err)
	}
	count := 0
	for _, file := range []string{
		"container_host_alias_gate_regression_test.go",
		"container_host_alias_runtime_regression_test.go",
	} {
		src, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range src.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			count++
			if !run.MatchString(fn.Name.Name) {
				t.Errorf("make container-host-alias-test -run %q does not select %s, so CI would never run it", m[1], fn.Name.Name)
			}
		}
	}
	if count < 8 {
		t.Fatalf("only %d tests found in the harness files; the wiring check lost track of them", count)
	}

	data, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Strategy struct{ Matrix yaml.Node }
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	var matrix struct{ Target []string }
	job := workflow.Jobs["playbook-integration"]
	if err := job.Strategy.Matrix.Decode(&matrix); err != nil {
		t.Fatal(err)
	}
	listed := false
	for _, target := range matrix.Target {
		listed = listed || target == "container-host-alias-test"
	}
	if !listed {
		t.Fatal("ci.yml playbook-integration matrix omits container-host-alias-test")
	}
}
