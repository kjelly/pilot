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
			Steps []struct {
				Run, Uses string
				Env       map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	job := workflow.Jobs["test"]
	ansible, requests, goSetup, testRun := -1, -1, -1, -1
	for i, step := range job.Steps {
		if strings.Contains(step.Run, "pip install") && strings.Contains(step.Run, "ansible-core") {
			ansible = i
			if strings.Contains(step.Run, "requests") {
				requests = i
			}
		}
		if strings.HasPrefix(step.Uses, "actions/setup-go@") {
			goSetup = i
		}
		if strings.TrimSpace(step.Run) == "make test-race" && step.Env["PILOT_REQUIRE_CONTAINER_TESTS"] == "1" {
			testRun = i
		}
	}
	if testRun < 0 || ansible < 0 || requests < 0 || goSetup < 0 || ansible >= testRun || goSetup >= testRun {
		t.Fatalf("ci.yml test job must install ansible-core+requests and Go before running make test-race with PILOT_REQUIRE_CONTAINER_TESTS=1: ansible=%d requests=%d go=%d test=%d", ansible, requests, goSetup, testRun)
	}
}
