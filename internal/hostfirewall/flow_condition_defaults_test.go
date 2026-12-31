package hostfirewall

// G-A3 (kjelly/pilot#660, merge-gate round 3): the value a firewall condition reads while its input
// is unset is the consumer or provider playbook's own default. The firewall helper must not guess it:
// a condition that treats an unset input as "off" while the playbook treats it as "on" (or the other
// way round, or reads "" as unset where the playbook does not) opens ports for connections that
// never happen, or leaves a real connection closed. The table carries the unset value and the
// unset mode of every condition; this test reads the playbook text behind each input and requires
// the same literal and the same `default(x)` / `default(x, true)` form, so a changed playbook
// default fails here until the contract (or the playbook) is brought back in step.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// unsetReading is one place a playbook reads an input with its default.
type unsetReading struct {
	File    string
	Literal string // the default's literal as the playbook writes it: false, true, 'auto', [], ''
	Empty   bool   // default(x, true): an empty value counts as unset
}

// playbookUnsetReadings registers, for every input a flow condition or a group-input selector
// reads, the playbook readings that decide what unset means. A condition input missing from here
// fails the test, and so does an entry no condition uses any more.
var playbookUnsetReadings = map[string][]unsetReading{
	"alertmanager_forward_to_agent_controller": {{"playbooks/apply/alertmanager-apply.yml", "false", false}},
	"siem_receiver_relp_enabled":               {{"playbooks/apply/log-server-apply.yml", "false", false}},
	"freeipa_setup_dns": {
		{"playbooks/apply/freeipa-server-apply.yml", "true", false},
		{"playbooks/apply/freeipa-server-replica-apply.yml", "true", false},
		{"playbooks/apply/tasks/freeipa-dns-client-resolver.yml", "true", false},
	},
	"freeipa_client_topology_mode":                     {{"playbooks/apply/tasks/freeipa-server-pool.yml", "'auto'", false}},
	"pilot_access_gateway_recording_session_store_url": {{"playbooks/apply/pilot-access-gateway-apply.yml", "''", true}},
	"node_exporter_targets":                            {{"playbooks/apply/prometheus-apply.yml", "[]", true}},
	"dcgm_exporter_targets":                            {{"playbooks/apply/prometheus-apply.yml", "[]", true}},
	"thanos_query_store_group":                         {{"playbooks/apply/thanos-query-apply.yml", "'prometheus'", false}},
	"freeipa_dns_client_servers":                       {{"playbooks/apply/tasks/freeipa-dns-client-resolver.yml", "[]", true}},
}

// closedSetGates are the playbook gates that list the legal values of a closed-set input; the
// condition's `allowed` list must equal them.
var closedSetGates = map[string]struct {
	File    string
	Pattern string // one capture group: the bracketed list
}{
	"freeipa_client_topology_mode": {"playbooks/apply/tasks/freeipa-server-pool.yml", `freeipa_client_topology_mode_input in (\[[^\]]*\])`},
}

// renderLiteral writes a table value the way a Jinja default writes it.
func renderLiteral(value any, kind string) string {
	switch v := value.(type) {
	case nil:
		if kind == "stringList" {
			return "[]"
		}
		return "''"
	case bool:
		if v {
			return "true"
		}
		return "false"
	case string:
		return "'" + v + "'"
	}
	return fmt.Sprint(value)
}

type unsetUse struct {
	Where, Input, Literal string
	Empty                 bool
}

// tableUnsetUses lists every input a condition or a group-input scope reads with the unset value
// and mode the table carries for it.
func tableUnsetUses(table Table) []unsetUse {
	var uses []unsetUse
	add := func(where string, c Condition) {
		uses = append(uses, unsetUse{where, c.Input, renderLiteral(c.Unset, c.Type), c.UnsetWhen == "empty"})
	}
	for _, endpoint := range table.Endpoints {
		for _, c := range endpoint.When {
			add(endpoint.ID+" (provider side)", c)
		}
		for _, consumer := range endpoint.Consumers {
			for _, c := range consumer.When {
				add(endpoint.ID+" <- "+consumer.Component, c)
			}
			if consumer.Scope == "group-input" {
				uses = append(uses, unsetUse{endpoint.ID + " <- " + consumer.Component, consumer.Input,
					renderLiteral(consumer.UnsetValue, "string"), consumer.UnsetWhen == "empty"})
			}
		}
	}
	return uses
}

// defaultPattern matches `<input> | default(<literal>[, true])` with any spacing and either quote.
func defaultPattern(input, literal string, empty bool) *regexp.Regexp {
	quoted := regexp.QuoteMeta(literal)
	if strings.HasPrefix(literal, "'") {
		quoted = `['"]` + regexp.QuoteMeta(strings.Trim(literal, "'")) + `['"]`
	}
	tail := `\s*\)`
	if empty {
		tail = `\s*,\s*true\s*\)`
	}
	return regexp.MustCompile(regexp.QuoteMeta(input) + `\s*\|\s*default\(\s*` + quoted + tail)
}

// unsetValueProblems is the whole check.
func unsetValueProblems(table Table, root string, readings map[string][]unsetReading, gates map[string]struct {
	File    string
	Pattern string
}) []string {
	var problems []string
	seen := map[string]bool{}
	read := func(rel string) string {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			problems = append(problems, fmt.Sprintf("read %s: %v", rel, err))
		}
		return string(raw)
	}
	for _, use := range tableUnsetUses(table) {
		seen[use.Input] = true
		list, ok := readings[use.Input]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s reads %s but playbookUnsetReadings does not say which playbook default its unset value is", use.Where, use.Input))
			continue
		}
		for _, reading := range list {
			if reading.Literal != use.Literal || reading.Empty != use.Empty {
				problems = append(problems, fmt.Sprintf("%s: %s is unset as %s (empty counts as unset: %v) in the table but the registry says the playbook reads default(%s%s)",
					use.Where, use.Input, use.Literal, use.Empty, reading.Literal, map[bool]string{true: ", true", false: ""}[reading.Empty]))
				continue
			}
			if !defaultPattern(use.Input, reading.Literal, reading.Empty).MatchString(read(reading.File)) {
				problems = append(problems, fmt.Sprintf("%s: %s no longer reads `%s | default(%s%s)` in %s, so the unset value the firewall assumes may not be the playbook's",
					use.Where, use.Input, use.Input, reading.Literal, map[bool]string{true: ", true", false: ""}[reading.Empty], reading.File))
			}
		}
	}
	for input := range readings {
		if !seen[input] {
			problems = append(problems, fmt.Sprintf("playbookUnsetReadings[%q] is stale: no condition or group-input scope reads it", input))
		}
	}
	for _, endpoint := range table.Endpoints {
		conditions := append([]Condition(nil), endpoint.When...)
		for _, consumer := range endpoint.Consumers {
			conditions = append(conditions, consumer.When...)
		}
		for _, c := range conditions {
			if len(c.Allowed) == 0 {
				continue
			}
			gate, ok := gates[c.Input]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s: %s lists allowed values but closedSetGates does not name the playbook gate that decides them", endpoint.ID, c.Input))
				continue
			}
			match := regexp.MustCompile(gate.Pattern).FindStringSubmatch(read(gate.File))
			if match == nil {
				problems = append(problems, fmt.Sprintf("%s: the gate of %s is no longer in %s", endpoint.ID, c.Input, gate.File))
				continue
			}
			var listed []string
			for _, item := range strings.Split(strings.Trim(match[1], "[]"), ",") {
				listed = append(listed, strings.Trim(strings.TrimSpace(item), `'"`))
			}
			sort.Strings(listed)
			want := append([]string(nil), c.Allowed...)
			sort.Strings(want)
			if strings.Join(listed, ",") != strings.Join(want, ",") {
				problems = append(problems, fmt.Sprintf("%s: allowed values of %s are %v in the table but the playbook gate lists %v", endpoint.ID, c.Input, want, listed))
			}
		}
	}
	sort.Strings(problems)
	return problems
}

func TestRegression_FirewallUnsetValuesMatchThePlaybooks(t *testing.T) {
	problems := unsetValueProblems(Build(loadComponents(t)), repoRoot(t), playbookUnsetReadings, closedSetGates)
	if len(problems) > 0 {
		t.Fatalf("%d firewall condition(s) assume an unset value the playbooks do not:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
}

// TestFirewallUnsetValueCheckFires proves the check both ways: the committed state passes, and a
// changed table value, a flipped unset mode, a changed playbook default, a missing registry entry and a
// stale one each fail it.
func TestFirewallUnsetValueCheckFires(t *testing.T) {
	root := repoRoot(t)
	good := Build(loadComponents(t))
	if problems := unsetValueProblems(good, root, playbookUnsetReadings, closedSetGates); len(problems) != 0 {
		t.Fatalf("the committed state must pass: %v", problems)
	}
	mutate := func(edit func(Table)) Table {
		out := Build(loadComponents(t))
		edit(out)
		return out
	}
	forEachCondition := func(table Table, input string, edit func(*Condition)) {
		for i := range table.Endpoints {
			for j := range table.Endpoints[i].When {
				if table.Endpoints[i].When[j].Input == input {
					edit(&table.Endpoints[i].When[j])
				}
			}
			for k := range table.Endpoints[i].Consumers {
				for j := range table.Endpoints[i].Consumers[k].When {
					if table.Endpoints[i].Consumers[k].When[j].Input == input {
						edit(&table.Endpoints[i].Consumers[k].When[j])
					}
				}
			}
		}
	}
	cases := []struct {
		name  string
		table Table
		want  string
	}{
		{"the relp unset value flipped", mutate(func(t Table) {
			forEachCondition(t, "siem_receiver_relp_enabled", func(c *Condition) { c.Unset = true })
		}), "siem_receiver_relp_enabled is unset as true"},
		{"the relp unset mode flipped", mutate(func(t Table) {
			forEachCondition(t, "siem_receiver_relp_enabled", func(c *Condition) { c.UnsetWhen = "empty" })
		}), "siem_receiver_relp_enabled is unset as false (empty counts as unset: true)"},
		{"the topology unset value changed", mutate(func(t Table) {
			forEachCondition(t, "freeipa_client_topology_mode", func(c *Condition) { c.Unset = "ha" })
		}), "freeipa_client_topology_mode is unset as 'ha'"},
		{"the topology allowed set changed", mutate(func(t Table) {
			forEachCondition(t, "freeipa_client_topology_mode", func(c *Condition) { c.Allowed = []string{"auto", "single"} })
		}), "allowed values of freeipa_client_topology_mode"},
		{"a list input's unset mode flipped", mutate(func(t Table) {
			forEachCondition(t, "node_exporter_targets", func(c *Condition) { c.UnsetWhen = "undefined" })
		}), "node_exporter_targets is unset as [] (empty counts as unset: false)"},
		{"the store group default changed", mutate(func(t Table) {
			for i := range t.Endpoints {
				for k := range t.Endpoints[i].Consumers {
					if t.Endpoints[i].Consumers[k].Input == "thanos_query_store_group" {
						t.Endpoints[i].Consumers[k].UnsetValue = "prom"
					}
				}
			}
		}), "thanos_query_store_group is unset as 'prom'"},
		{"a condition input the registry does not know", mutate(func(t Table) {
			t.Endpoints[0].When = append(t.Endpoints[0].When, Condition{Input: "brand_new_input", Op: "equals", Type: "boolean", Value: true, UnsetWhen: "undefined", Unset: false})
		}), "brand_new_input but playbookUnsetReadings does not say"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.Join(unsetValueProblems(tc.table, root, playbookUnsetReadings, closedSetGates), "\n")
			if !strings.Contains(text, tc.want) {
				t.Fatalf("want a problem containing %q, got:\n%s", tc.want, text)
			}
		})
	}
	t.Run("a changed playbook default", func(t *testing.T) {
		copyRoot := t.TempDir()
		for _, readings := range playbookUnsetReadings {
			for _, reading := range readings {
				raw, err := os.ReadFile(filepath.Join(root, reading.File))
				if err != nil {
					t.Fatal(err)
				}
				text := string(raw)
				if reading.File == "playbooks/apply/thanos-query-apply.yml" {
					text = strings.Replace(text, "default('prometheus')", "default('prom')", -1)
				}
				dest := filepath.Join(copyRoot, reading.File)
				if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dest, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, gate := range closedSetGates {
			raw, _ := os.ReadFile(filepath.Join(root, gate.File))
			dest := filepath.Join(copyRoot, gate.File)
			_ = os.MkdirAll(filepath.Dir(dest), 0o755)
			if err := os.WriteFile(dest, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		text := strings.Join(unsetValueProblems(good, copyRoot, playbookUnsetReadings, closedSetGates), "\n")
		if !strings.Contains(text, "thanos_query_store_group no longer reads `thanos_query_store_group | default('prometheus')`") {
			t.Fatalf("a changed playbook default must fail the check, got:\n%s", text)
		}
	})
	t.Run("a stale registry entry", func(t *testing.T) {
		readings := map[string][]unsetReading{}
		for k, v := range playbookUnsetReadings {
			readings[k] = v
		}
		readings["no_longer_read"] = []unsetReading{{"playbooks/apply/alertmanager-apply.yml", "false", false}}
		if text := strings.Join(unsetValueProblems(good, root, readings, closedSetGates), "\n"); !strings.Contains(text, `playbookUnsetReadings["no_longer_read"] is stale`) {
			t.Fatalf("a stale entry must fail, got %q", text)
		}
	})
}

// TestRegression_LoginProbeSelectorUnsetValuesMatchThePlaybook: the selector's unset values are the
// defaults login-probe-apply.yml writes for the same inputs (default(x, true): "" counts as unset).
func TestRegression_LoginProbeSelectorUnsetValuesMatchThePlaybook(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "playbooks/apply/login-probe-apply.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	var selector *ProbeSelector
	for _, endpoint := range Build(loadComponents(t)).Endpoints {
		for _, consumer := range endpoint.Consumers {
			if consumer.Scope == "login-probe-targets" {
				selector = consumer.Selector
			}
		}
	}
	if selector == nil {
		t.Fatal("no login-probe-targets consumer in the table")
	}
	for _, want := range []string{
		fmt.Sprintf(`login_probe_target_group | default('%s', true)`, selector.TargetGroupUnset),
		fmt.Sprintf(`login_probe_ssh_port | default(%d, true)`, selector.SSHPortUnset),
		fmt.Sprintf(`freeipa_domain | default('%s', true)`, selector.DomainUnset),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("login-probe-apply.yml no longer contains %q, so the selector's unset value is not the probe's", want)
		}
	}
}
