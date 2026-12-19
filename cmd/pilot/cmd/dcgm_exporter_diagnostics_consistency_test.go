package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/diagnose"
	"go.yaml.in/yaml/v3"
)

// The dcgm-exporter diagnostics say, in contracts/dcgm-exporter.yaml, which
// container to inspect, which port variable and endpoint to check and that the
// GPU is probed with nvidia-smi. The apply playbook decides the same things in
// its own words (container name play var, the `ports:` mapping, the port
// default, the `nvidia-smi -L` gate). Two statements of one fact (AGENTS.md
// 5.7): a rename on either side without the other makes a diagnosis check a
// container that is not the one apply starts, or a port apply does not publish,
// and report it as absent or not listening. This test reads both and fails on
// any difference.

var dcgmDefaultCall = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\|\s*default\(\s*(\d+)\s*\)\s*\}\}$`)
var dcgmPortMapping = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}:(\d+)$`)
var dcgmVarRef = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$`)

// dcgmDiagnosticsDrift returns every disagreement between the dcgm-exporter
// contract and the playbook text; none means they agree.
func dcgmDiagnosticsDrift(c contract.Contract, playbook []byte) []string {
	var drift []string
	fail := func(format string, args ...any) { drift = append(drift, fmt.Sprintf(format, args...)) }

	var plays []struct {
		Vars     map[string]any   `yaml:"vars"`
		PreTasks []map[string]any `yaml:"pre_tasks"`
		Tasks    []map[string]any `yaml:"tasks"`
	}
	if err := yaml.Unmarshal(playbook, &plays); err != nil {
		return []string{"the playbook does not parse: " + err.Error()}
	}
	var all []map[string]any
	var walk func(tasks []map[string]any)
	walk = func(tasks []map[string]any) {
		for _, task := range tasks {
			all = append(all, task)
			for _, key := range []string{"block", "rescue", "always"} {
				if children, ok := task[key].([]any); ok {
					var nested []map[string]any
					for _, child := range children {
						if m, ok := child.(map[string]any); ok {
							nested = append(nested, m)
						}
					}
					walk(nested)
				}
			}
		}
	}
	playContainer := ""
	for _, play := range plays {
		if name, ok := play.Vars["dcgm_exporter_container_name"].(string); ok {
			playContainer = name
		}
		walk(play.PreTasks)
		walk(play.Tasks)
	}

	d := c.Diagnostics
	if d.Runtime.Kind != "docker" {
		fail("diagnostics.runtime.kind = %q, apply runs a docker container", d.Runtime.Kind)
	}
	if playContainer == "" {
		fail("the playbook declares no dcgm_exporter_container_name play var")
	} else if d.Runtime.Name != playContainer {
		fail("diagnostics.runtime.name = %q but the playbook runs the container %q", d.Runtime.Name, playContainer)
	}

	// The container task: named by the play var, publishing <portVar>:<endpoint port>.
	var container map[string]any
	for _, task := range all {
		if m, ok := task["community.docker.docker_container"].(map[string]any); ok {
			if name, _ := m["name"].(string); dcgmVarRef.MatchString(name) && dcgmVarRef.FindStringSubmatch(name)[1] == "dcgm_exporter_container_name" {
				if state, _ := m["state"].(string); state == "started" {
					container = m
				}
			}
		}
	}
	if container == nil {
		fail("the playbook has no docker_container task that starts the container named by dcgm_exporter_container_name")
	}

	var endpointPort int
	for _, e := range c.Endpoints {
		if e.Name == d.Listen.Endpoint {
			endpointPort = e.Port
		}
	}
	if endpointPort == 0 {
		fail("diagnostics.listen.endpoint %q is not an endpoint of the contract", d.Listen.Endpoint)
	}
	if container != nil {
		published := false
		ports, _ := container["ports"].([]any)
		for _, p := range ports {
			s, _ := p.(string)
			if m := dcgmPortMapping.FindStringSubmatch(s); m != nil {
				if m[1] == d.Listen.PortVar && m[2] == strconv.Itoa(endpointPort) {
					published = true
				}
			}
		}
		if !published {
			fail("the container task publishes %v, not \"{{ %s }}:%d\" (diagnostics.listen portVar and endpoint port)", ports, d.Listen.PortVar, endpointPort)
		}
	}

	// The port default the playbook applies, the contract's groupVar default
	// and the endpoint's port are one number.
	var playbookDefault = -1
	for _, task := range all {
		facts, _ := task["ansible.builtin.set_fact"].(map[string]any)
		if value, ok := facts[d.Listen.PortVar].(string); ok {
			if m := dcgmDefaultCall.FindStringSubmatch(value); m != nil && m[1] == d.Listen.PortVar {
				playbookDefault, _ = strconv.Atoi(m[2])
			}
		}
	}
	if playbookDefault < 0 {
		fail("the playbook does not default %s with `| default(<port>)`", d.Listen.PortVar)
	} else if playbookDefault != endpointPort {
		fail("the playbook defaults %s to %d but the endpoint is %d", d.Listen.PortVar, playbookDefault, endpointPort)
	}
	foundVar := false
	for _, g := range c.GroupVars {
		if g.Name == d.Listen.PortVar {
			foundVar = true
			if n, ok := contract.NormalizeInteger(g.Default); !ok || int(n) != endpointPort {
				fail("groupVar %s default %v is not the endpoint port %d", g.Name, g.Default, endpointPort)
			}
		}
	}
	if !foundVar {
		fail("diagnostics.listen.portVar %q is not a groupVar", d.Listen.PortVar)
	}

	// The GPU probe: the playbook's own gate.
	gate := false
	for _, task := range all {
		if command, _ := task["ansible.builtin.command"].(string); command == strings.Join(diagnose.NvidiaSMIArgs, " ") {
			gate = true
		}
	}
	if d.Accelerator.Kind != "nvidia" {
		fail("diagnostics.accelerator.kind = %q, apply gates on an NVIDIA GPU", d.Accelerator.Kind)
	}
	if !gate {
		fail("the playbook has no `ansible.builtin.command: %s` gate; the diagnosis probes the GPU with it", strings.Join(diagnose.NvidiaSMIArgs, " "))
	}
	steps := diagnose.AcceleratorSteps(d.Accelerator.Kind, 0)
	if len(steps) != 2 || !strings.HasSuffix(steps[1].Command, " "+strings.Join(diagnose.NvidiaSMIArgs, " ")) {
		fail("the accelerator probe is not `nvidia-smi -L`: %+v", steps)
	}

	// The diagnosis inspects the container the playbook starts, as a docker runtime.
	if rs := diagnose.RuntimeStateStep(d.Runtime.Kind, d.Runtime.Name); rs == nil || !strings.HasSuffix(rs.Command, " '"+playContainer+"'") {
		fail("the runtime-state step does not inspect %q", playContainer)
	}
	// Basic Auth and a variable host port make a fixed readiness URL wrong.
	if d.Readiness.Endpoint != "" {
		fail("diagnostics.readiness is set; the exporter answers 401 to an unauthenticated probe and its host port is %s", d.Listen.PortVar)
	}
	return drift
}

func dcgmContractAndPlaybook(t *testing.T) (contract.Contract, []byte) {
	t.Helper()
	root := repoRootForTest(t)
	loader, err := contract.NewLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	c, ok := catalog.Component("dcgm-exporter")
	if !ok {
		t.Fatal("no dcgm-exporter contract")
	}
	data, err := os.ReadFile(filepath.Join(root, "playbooks", "apply", "dcgm-exporter-apply.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return c, data
}

func TestDCGMExporterDiagnosticsAgreeWithTheApplyPlaybook(t *testing.T) {
	c, playbook := dcgmContractAndPlaybook(t)
	if drift := dcgmDiagnosticsDrift(c, playbook); len(drift) > 0 {
		t.Fatalf("contracts/dcgm-exporter.yaml diagnostics and playbooks/apply/dcgm-exporter-apply.yml disagree:\n  %s", strings.Join(drift, "\n  "))
	}
}

// The agreement check is only worth having if it fails when one side moves.
func TestDCGMExporterDiagnosticsDriftCheckFires(t *testing.T) {
	c, playbook := dcgmContractAndPlaybook(t)
	text := string(playbook)
	replace := func(old, new string) []byte {
		t.Helper()
		if !strings.Contains(text, old) {
			t.Fatalf("the mutation anchor %q is no longer in the playbook; update this test", old)
		}
		return []byte(strings.Replace(text, old, new, 1))
	}
	cases := map[string]struct {
		contract func(c *contract.Contract)
		playbook []byte
	}{
		"the playbook renames the container":      {nil, replace("dcgm_exporter_container_name: pilot-dcgm-exporter", "dcgm_exporter_container_name: pilot-dcgm-exporter-v2")},
		"the contract renames the container":      {func(c *contract.Contract) { c.Diagnostics.Runtime.Name = "dcgm" }, playbook},
		"the playbook publishes another port":     {nil, replace(`- "{{ dcgm_exporter_port }}:9400"`, `- "{{ dcgm_exporter_port }}:9401"`)},
		"the playbook publishes another var":      {nil, replace(`- "{{ dcgm_exporter_port }}:9400"`, `- "{{ dcgm_exporter_metrics_port }}:9400"`)},
		"the playbook changes the port default":   {nil, replace("dcgm_exporter_port | default(9400)", "dcgm_exporter_port | default(9401)")},
		"the contract renames the port var":       {func(c *contract.Contract) { c.Diagnostics.Listen.PortVar = "dcgm_port" }, playbook},
		"the contract points at another endpoint": {func(c *contract.Contract) { c.Diagnostics.Listen.Endpoint = "other" }, playbook},
		"the contract default drifts": {func(c *contract.Contract) {
			c.GroupVars = append([]contract.GroupVar(nil), c.GroupVars...)
			for i := range c.GroupVars {
				if c.GroupVars[i].Name == "dcgm_exporter_port" {
					c.GroupVars[i].Default = 9401
				}
			}
		}, playbook},
		"the playbook probes the GPU differently": {nil, replace("ansible.builtin.command: nvidia-smi -L", "ansible.builtin.command: nvidia-smi -q")},
		"the contract declares readiness": {func(c *contract.Contract) {
			c.Diagnostics.Readiness = contract.DiagnosticsReadiness{Endpoint: "metrics", Path: "/metrics"}
		}, playbook},
		"the contract declares another accelerator": {func(c *contract.Contract) { c.Diagnostics.Accelerator.Kind = "amd" }, playbook},
		"the playbook no longer starts a container": {nil, replace("state: started\n            restart_policy: unless-stopped", "state: present\n            restart_policy: unless-stopped")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			mutated := c
			if tc.contract != nil {
				tc.contract(&mutated)
			}
			if drift := dcgmDiagnosticsDrift(mutated, tc.playbook); len(drift) == 0 {
				t.Fatal("the drift check accepted a disagreement between the contract and the playbook")
			}
		})
	}
}
