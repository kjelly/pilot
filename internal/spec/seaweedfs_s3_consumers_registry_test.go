package spec

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Consistency of the S3 consumer registry (AGENTS.md section 5.7; issue #473,
// PR 2 review). playbooks/apply/tasks/seaweedfs-s3-consumers.yml lists the
// services, besides restic-backup, that use the SeaweedFS S3 server, so
// seaweedfs-s3-apply.yml can refuse a per-repository s3.json that would lock
// them out. The same fact is recorded in three other places, and each is a way
// for a consumer to be missed:
//
//   - the contracts: a component with a binding from {seaweedfs-s3, s3} uses the server;
//   - the contracts' groupVars: the names the registry reads from hostvars;
//   - prometheus-apply.yml and thanos-query-apply.yml: the defaults of the alias, the
//     port and the endpoint that decide where a consumer really connects.
//
// (The predicate that decides "the endpoint is the alias" is the fourth copy; it
// is kept equal by TestRegression_S3AliasModeIsOneDefinition, which lists the
// registry's copy in aliasModeSites.)

const s3ConsumersTaskFile = "../../playbooks/apply/tasks/seaweedfs-s3-consumers.yml"

type s3RegistryEntry struct {
	Group, EndpointVar, AliasVar, AliasDefault, PortVar, PortDefault string
}

func str(v any) string { return fmt.Sprint(v) }

// loadS3ConsumerRegistry reads the registry from the task that holds it.
func loadS3ConsumerRegistry(t *testing.T) []s3RegistryEntry {
	t.Helper()
	list, _ := loadYAML(t, s3ConsumersTaskFile).([]any)
	for _, item := range list {
		task, _ := item.(map[string]any)
		vars, _ := task["vars"].(map[string]any)
		reg, ok := vars["_registry"].([]any)
		if !ok {
			continue
		}
		var out []s3RegistryEntry
		for _, e := range reg {
			m, _ := e.(map[string]any)
			// An entry field nothing reads is a rule that looks enforced (the removed
			// target_var made an alias consumer count only when its target matched).
			for k := range m {
				if !slices.Contains([]string{"group", "endpoint_var", "alias_var", "alias_default", "port_var", "port_default"}, k) {
					t.Errorf("%s: registry entry %v has a field %q that the registry does not define", s3ConsumersTaskFile, m["group"], k)
				}
			}
			out = append(out, s3RegistryEntry{
				Group: str(m["group"]), EndpointVar: str(m["endpoint_var"]), AliasVar: str(m["alias_var"]),
				AliasDefault: str(m["alias_default"]), PortVar: str(m["port_var"]), PortDefault: str(m["port_default"]),
			})
		}
		return out
	}
	t.Fatalf("%s: no task with a _registry var", s3ConsumersTaskFile)
	return nil
}

type s3Contract struct {
	ID, Role string
	Bindings []struct {
		Input string `yaml:"input"`
		From  struct {
			Component string `yaml:"component"`
			Endpoint  string `yaml:"endpoint"`
		} `yaml:"from"`
	} `yaml:"bindings"`
	GroupVars []struct {
		Name string `yaml:"name"`
	} `yaml:"groupVars"`
}

func loadS3Contracts(t *testing.T) []s3Contract {
	t.Helper()
	files, err := filepath.Glob("../../contracts/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no contracts found: %v", err)
	}
	var out []s3Contract
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var c s3Contract
		if err := yaml.Unmarshal(raw, &c); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		c.ID = strings.TrimSuffix(filepath.Base(f), ".yaml")
		out = append(out, c)
	}
	return out
}

// s3RegistryProblems is every way the registry disagrees with the contracts: the
// pure function the tests below, and their negative controls, run.
func s3RegistryProblems(reg []s3RegistryEntry, contracts []s3Contract) []string {
	var problems []string
	bound := map[string]bool{}
	byRole := map[string]s3Contract{}
	for _, c := range contracts {
		byRole[c.Role] = c
		for _, b := range c.Bindings {
			if b.From.Component == "seaweedfs-s3" && b.From.Endpoint == "s3" {
				bound[c.Role] = true
			}
		}
	}
	listed := map[string]bool{"restic-backup": true} // restic members are handled by the identities themselves
	for _, e := range reg {
		listed[e.Group] = true
	}
	for role := range bound {
		if !listed[role] {
			problems = append(problems, fmt.Sprintf("contract %q has a binding from seaweedfs-s3 (it uses the S3 server) but is not in the registry", role))
		}
	}
	for role := range listed {
		if !bound[role] {
			problems = append(problems, fmt.Sprintf("registry group %q has no contract binding from seaweedfs-s3", role))
		}
	}
	for _, e := range reg {
		c, ok := byRole[e.Group]
		if !ok {
			problems = append(problems, fmt.Sprintf("registry group %q is not the role of any contract", e.Group))
			continue
		}
		names := map[string]bool{}
		for _, g := range c.GroupVars {
			names[g.Name] = true
		}
		for label, v := range map[string]string{"endpoint_var": e.EndpointVar, "alias_var": e.AliasVar, "port_var": e.PortVar} {
			if !names[v] {
				problems = append(problems, fmt.Sprintf("registry %s %s=%q is not a groupVar of contract %q", e.Group, label, v, c.ID))
			}
		}
	}
	return problems
}

// T1 and T2: the registry equals the contracts' view of who uses the S3 server,
// and reads variables the contracts declare.
func TestRegression_SeaweedS3ConsumerRegistryMatchesTheContracts(t *testing.T) {
	reg := loadS3ConsumerRegistry(t)
	if len(reg) == 0 {
		t.Fatal("the registry is empty")
	}
	for _, p := range s3RegistryProblems(reg, loadS3Contracts(t)) {
		t.Error(p)
	}
}

// Negative controls: the checks fire. A consumer dropped from the registry (what a
// new S3 user looks like before it is added) and a renamed variable are each found.
func TestSeaweedS3ConsumerRegistryChecksFire(t *testing.T) {
	reg := loadS3ConsumerRegistry(t)
	contracts := loadS3Contracts(t)
	if p := s3RegistryProblems(reg, contracts); len(p) != 0 {
		t.Fatalf("the real registry must be clean first: %v", p)
	}
	for _, group := range []string{"prometheus", "thanos-query"} {
		var without []s3RegistryEntry
		for _, e := range reg {
			if e.Group != group {
				without = append(without, e)
			}
		}
		if p := s3RegistryProblems(without, contracts); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), group) {
			t.Errorf("dropping %s from the registry went unnoticed: %v", group, p)
		}
	}
	renamed := slices.Clone(reg)
	renamed[0].EndpointVar = "thanos_s3_endpoin"
	if p := s3RegistryProblems(renamed, contracts); len(p) == 0 {
		t.Error("a registry variable that is not a groupVar went unnoticed")
	}
	extra := append(slices.Clone(reg), s3RegistryEntry{Group: "no-such-role"})
	if p := s3RegistryProblems(extra, contracts); len(p) == 0 {
		t.Error("a registry group with no contract went unnoticed")
	}
}

// T3: the registry's alias, port and endpoint defaults are the consumer
// playbooks' own, so "where does this host connect" is computed from what the
// playbook would use.
func TestRegression_SeaweedS3ConsumerRegistryDefaultsMatchThePlaybooks(t *testing.T) {
	reg := loadS3ConsumerRegistry(t)
	defaultRe := func(v string) *regexp.Regexp {
		return regexp.MustCompile(`^\{\{\s*` + regexp.QuoteMeta(v) + `\s*\|\s*default\((.+)\)\s*\}\}$`)
	}
	for _, e := range reg {
		src := aliasLabPlaybooks + "/" + e.Group + "-apply.yml"
		check := func(fact, want string) {
			tasks := findLabTasks(t, src, func(task map[string]any) bool { return setsFact(task, fact) })
			if len(tasks) != 1 {
				t.Errorf("%s: want one task setting %s, found %d", src, fact, len(tasks))
				return
			}
			got := strings.Join(strings.Fields(yamlText(aliasTaskArgs(tasks[0].(map[string]any), "ansible.builtin.set_fact", "set_fact")[fact])), " ")
			m := defaultRe(fact).FindStringSubmatch(got)
			if m == nil {
				t.Errorf("%s: %s is not `%s | default(...)`: %s", src, fact, fact, got)
				return
			}
			if strings.TrimSpace(strings.Trim(m[1], "'\"")) != want {
				t.Errorf("%s: %s defaults to %s, the registry has %s", src, fact, m[1], want)
			}
			if strings.Contains(m[1], ", true") {
				t.Errorf("%s: %s uses default(..., true): the registry reads it with plain default()", src, fact)
			}
		}
		check(e.AliasVar, e.AliasDefault)
		check(e.PortVar, e.PortDefault)
		check(e.EndpointVar, e.AliasVar+" ~ ':' ~ "+e.PortVar)
	}

	// The registry task composes the same defaults, with plain default() (no `true`:
	// an empty string set by an operator stays empty, as in the consumers).
	list, _ := loadYAML(t, s3ConsumersTaskFile).([]any)
	for _, item := range list {
		task, _ := item.(map[string]any)
		vars, _ := task["vars"].(map[string]any)
		if _, ok := vars["_endpoint"]; !ok {
			continue
		}
		for name, wantInfix := range map[string]string{
			"_alias":    "default(item.1.alias_default)",
			"_port":     "default(item.1.port_default)",
			"_endpoint": "default(_alias ~ ':' ~ _port)",
		} {
			text := yamlText(vars[name])
			if !strings.Contains(text, wantInfix) || strings.Contains(text, ", true") {
				t.Errorf("task var %s = %q: want a plain %s", name, text, wantInfix)
			}
		}
		return
	}
	t.Fatal("the task that computes the consumer endpoints was not found")
}

// The playbook includes the registry task only in per-repository mode and gates
// on its output before any rendering, with the tags that make both run in every
// tagged run.
func TestRegression_SeaweedS3ConsumerGateIsBeforeAnyRender(t *testing.T) {
	src := aliasLabPlaybooks + "/seaweedfs-s3-apply.yml"
	plays, _ := loadYAML(t, src).([]any)
	play, _ := plays[0].(map[string]any)
	pre, _ := play["pre_tasks"].([]any)
	names := func(list []any) []string {
		var out []string
		for _, it := range list {
			m, _ := it.(map[string]any)
			out = append(out, fmt.Sprint(m["name"]))
		}
		return out
	}
	index := func(prefix string) int {
		for i, n := range names(pre) {
			if strings.HasPrefix(n, prefix) {
				return i
			}
		}
		return -1
	}
	inc, gate, mode := index("Find the other services that use this S3 server"), index("Gate: per-repository mode must not take access away"), index("Decide the S3 identity mode")
	if inc < 0 || gate < 0 || mode < 0 || !(mode < inc && inc < gate) {
		t.Fatalf("the include (%d) and the gate (%d) must follow the mode decision (%d) in pre_tasks: %v", inc, gate, mode, names(pre))
	}
	for _, i := range []int{inc, gate} {
		task, _ := pre[i].(map[string]any)
		if !strings.Contains(yamlText(task["tags"]), "always") {
			t.Errorf("%v must be tagged always", task["name"])
		}
	}
	gateTask, _ := pre[gate].(map[string]any)
	if _, hasWhen := gateTask["when"]; hasWhen {
		t.Error("the gate must always be evaluated (its own condition handles legacy mode), not skipped by a when:")
	}
	// No task of the play renders or writes before the gate: the render tasks are in tasks:.
	for _, n := range names(play["tasks"].([]any)) {
		if strings.Contains(n, "render s3.json") {
			return
		}
	}
	t.Fatal("the render tasks are not in tasks: any more; revisit this test")
}
