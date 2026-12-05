package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The Go preflight (groupVarsEitherOrSatisfied, run by `pilot deploy` and by the
// workspace completeness check) is a MIRROR of the "Gate: ..." assert the apply
// playbooks run. A mirror kept by hand drifts (AGENTS.md section 5.7): kjelly/pilot#506
// changed prometheus-apply.yml and thanos-query-apply.yml from "the alias is a
// substring of the endpoint" to "the endpoint's host part IS the alias" and the
// Go side kept the substring test, so an endpoint such as
// thanos-s3-backend.example.net:443 passed the playbook and failed the preflight.
//
// This test drives ONE table of (alias, endpoint) rows through both sides: the Go
// function, and the playbook's own tasks, extracted from the real file and run by
// the real ansible-playbook (the alias-mode fact where the playbook has one, then
// the gate assert, with no target host set). The two verdicts must agree, except
// for the one row class the Go side deliberately treats more strictly than the
// playbook (a blank endpoint, see the table).

type eitherOrSide struct {
	// mode, when non-empty, names the fact the playbook derives from the
	// endpoint and alias before its gate reads it.
	mode string
	// gate returns true for the assert that is the destination gate.
	gate func(task map[string]any) bool
	// aliasVar and endpointVar are the playbook's names for the two inputs.
	aliasVar, endpointVar, targetVar string
	// effectiveVar, when non-empty, is the variable the gate really reads when it
	// is not the endpoint input itself: the playbook derives it from the input
	// (restic-backup-apply.yml: restic_repository_effective, from
	// tasks/restic-repositories.yml) before the gate. The harness sets it the way
	// production does: the endpoint when it is non-empty, otherwise
	// emptyDefault(alias), the default location, which goes through the alias.
	// A blank endpoint therefore reaches the gate as the alias, and the playbook
	// refuses it exactly as the Go preflight does (no goStricter exception).
	effectiveVar string
	emptyDefault func(alias string) string
}

// gateVar is the name of the variable the destination gate reads.
func (s eitherOrSide) gateVar() string {
	if s.effectiveVar != "" {
		return s.effectiveVar
	}
	return s.endpointVar
}

// blankIsStricterInGo reports whether a blank endpoint passes the playbook gate
// while the Go preflight refuses it (the prometheus and thanos-query case: the
// gate reads the blank endpoint itself, and blank is not the alias).
func (s eitherOrSide) blankIsStricterInGo() bool { return s.effectiveVar == "" }

var eitherOrSides = map[string]struct {
	playbook string
	side     eitherOrSide
}{
	"prometheus": {"playbooks/apply/prometheus-apply.yml", eitherOrSide{
		mode: "thanos_s3_alias_mode", gate: eitherOrTaskNamed("Gate: S3 destination must be resolvable"),
		aliasVar: "thanos_s3_alias", endpointVar: "thanos_s3_endpoint", targetVar: "thanos_s3_target_host"}},
	"thanos-query": {"playbooks/apply/thanos-query-apply.yml", eitherOrSide{
		mode: "thanos_s3_alias_mode", gate: eitherOrTaskNamed("Gate: S3 destination must be resolvable"),
		aliasVar: "thanos_s3_alias", endpointVar: "thanos_s3_endpoint", targetVar: "thanos_s3_target_host"}},
	"restic-backup": {"playbooks/apply/restic-backup-apply.yml", eitherOrSide{
		gate:     eitherOrTaskNamed("Gate: backup destination must be resolvable"),
		aliasVar: "restic_s3_alias", endpointVar: "restic_repository", targetVar: "restic_s3_target_host",
		effectiveVar: "restic_repository_effective",
		emptyDefault: resticDefaultRepository}},
}

func eitherOrTaskNamed(name string) func(map[string]any) bool {
	return func(task map[string]any) bool { n, _ := task["name"].(string); return n == name }
}

// eitherOrTasks returns the tasks of the first play's pre_tasks and tasks (blocks
// flattened) that match, as the YAML maps the playbook parses to.
func eitherOrTasks(t *testing.T, path string, match func(map[string]any) bool) []any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRootForTest(t), path))
	if err != nil {
		t.Fatal(err)
	}
	var plays []map[string]any
	if err := yaml.Unmarshal(raw, &plays); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var found []any
	var walk func(list any)
	walk = func(list any) {
		items, _ := list.([]any)
		for _, item := range items {
			task, _ := item.(map[string]any)
			if task == nil {
				continue
			}
			if block, ok := task["block"]; ok {
				walk(block)
				continue
			}
			if match(task) {
				found = append(found, task)
			}
		}
	}
	walk(plays[0]["pre_tasks"])
	walk(plays[0]["tasks"])
	return found
}

func eitherOrSetsFact(name string) func(map[string]any) bool {
	return func(task map[string]any) bool {
		for _, module := range []string{"ansible.builtin.set_fact", "set_fact"} {
			if args, ok := task[module].(map[string]any); ok {
				if _, ok := args[name]; ok {
					return true
				}
			}
		}
		return false
	}
}

type eitherOrRow struct {
	alias, endpoint string
	// goStricter marks the one deliberate difference: the playbook's gate passes
	// a blank endpoint (it is not the alias), the Go preflight does not (a blank
	// endpoint is not an address either; see groupVarsEitherOrSatisfied).
	goStricter bool
}

func eitherOrRows(defaultAlias string) []eitherOrRow {
	upper := strings.ToUpper(defaultAlias)
	return []eitherOrRow{
		{alias: defaultAlias, endpoint: defaultAlias + ":443"},
		{alias: defaultAlias, endpoint: upper + ":443"},
		{alias: defaultAlias, endpoint: defaultAlias},
		{alias: defaultAlias, endpoint: defaultAlias + ":"},
		{alias: defaultAlias, endpoint: defaultAlias + ".example.net:443"},
		{alias: defaultAlias, endpoint: "x-" + defaultAlias + ":443"},
		{alias: defaultAlias, endpoint: "s3.example.net:443"},
		{alias: defaultAlias, endpoint: "10.0.0.5:8333"},
		{alias: defaultAlias, endpoint: "s3:https://" + defaultAlias + ":8333/bucket"},
		{alias: defaultAlias, endpoint: "s3:https://" + defaultAlias + ".example.net:8333/bucket"},
		{alias: defaultAlias, endpoint: "s3:https://" + upper + ":8333/bucket"},
		{alias: defaultAlias, endpoint: "s3:https://s3.example.net/bucket"},
		{alias: defaultAlias, endpoint: "", goStricter: true},
		{alias: "s3.internal", endpoint: "s3.internal:9000"},
		{alias: "s3.internal", endpoint: "S3.Internal:9000"},
		{alias: "s3.internal", endpoint: "s3.internal.example.com:9000"},
		{alias: "s3.internal", endpoint: "s3.example.net:443"},
	}
}

// eitherOrAnsibleVerdicts runs the side's mode task and gate for every row with
// no target host and returns whether the gate passed.
func eitherOrAnsibleVerdicts(t *testing.T, playbook string, side eitherOrSide, rows []eitherOrRow) []bool {
	t.Helper()
	var tasks []any
	if side.mode != "" {
		modes := eitherOrTasks(t, playbook, eitherOrSetsFact(side.mode))
		if len(modes) != 1 {
			t.Fatalf("%s: want exactly one task setting %s, found %d", playbook, side.mode, len(modes))
		}
		tasks = append(tasks, modes...)
	}
	gates := eitherOrTasks(t, playbook, side.gate)
	if len(gates) != 1 {
		t.Fatalf("%s: want exactly one destination gate, found %d", playbook, len(gates))
	}
	tasks = append(tasks, gates...)

	var blocks []any
	for i, row := range rows {
		facts := map[string]any{side.aliasVar: row.alias, side.endpointVar: row.endpoint, side.targetVar: ""}
		if side.effectiveVar != "" {
			effective := row.endpoint
			if effective == "" {
				effective = side.emptyDefault(row.alias)
			}
			facts[side.effectiveVar] = effective
		}
		block := []any{map[string]any{"ansible.builtin.set_fact": facts}}
		block = append(block, tasks...)
		block = append(block, map[string]any{"ansible.builtin.debug": map[string]any{"msg": fmt.Sprintf("CASE %d PASSED", i)}})
		blocks = append(blocks, map[string]any{
			"block": block,
			"rescue": []any{map[string]any{"ansible.builtin.debug": map[string]any{
				"msg": fmt.Sprintf("CASE %d REFUSED", i),
			}}},
		})
	}
	raw, err := yaml.Marshal([]any{map[string]any{"hosts": "all", "connection": "local", "gather_facts": false, "tasks": blocks}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pb := filepath.Join(dir, "play.yml")
	if err := os.WriteFile(pb, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ansible-playbook", "-i", "localhost,", pb)
	cmd.Env = append(os.Environ(),
		"ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "tmp"),
		"ANSIBLE_REMOTE_TEMP="+filepath.Join(dir, "rtmp"),
		"ANSIBLE_HOME="+filepath.Join(dir, "home"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ansible-playbook: %v\n%s", err, out)
	}
	verdicts := make([]bool, len(rows))
	seen := make([]bool, len(rows))
	for _, m := range regexp.MustCompile(`CASE (\d+) (PASSED|REFUSED)`).FindAllStringSubmatch(string(out), -1) {
		var i int
		_, _ = fmt.Sscanf(m[1], "%d", &i)
		if i < len(rows) {
			verdicts[i], seen[i] = m[2] == "PASSED", true
		}
	}
	for i, ok := range seen {
		if !ok {
			t.Fatalf("no verdict for row %d (%+v):\n%s", i, rows[i], out)
		}
	}
	return verdicts
}

func TestGroupVarsEitherOrMirrorsThePlaybookGate(t *testing.T) {
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		if os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
			t.Fatal(err)
		}
		t.Skip("ansible-playbook not installed")
	}
	if len(eitherOrSides) != len(groupVarsEitherOrRequirements) {
		t.Fatalf("the test covers %d playbooks, the catalog has %d entries: add the new one to eitherOrSides",
			len(eitherOrSides), len(groupVarsEitherOrRequirements))
	}
	for _, req := range groupVarsEitherOrRequirements {
		covered, ok := eitherOrSides[req.Stem]
		if !ok {
			t.Fatalf("catalog entry %q has no playbook side in this test", req.Stem)
		}
		t.Run(req.Stem, func(t *testing.T) {
			rows := eitherOrRows(req.Alias)
			verdicts := eitherOrAnsibleVerdicts(t, covered.playbook, covered.side, rows)
			distinct := map[bool]int{}
			for i, row := range rows {
				// The catalog hard-codes the default alias; the playbook's alias is a
				// variable, so the table also runs a non-default alias through the
				// same function by overriding it here.
				r := req
				r.Alias = row.alias
				got := groupVarsEitherOrSatisfied(r, "", true, row.endpoint)
				want := verdicts[i]
				if row.goStricter && covered.side.blankIsStricterInGo() {
					if got || !want {
						t.Errorf("%s: alias %q endpoint %q: the Go preflight is documented to refuse a blank endpoint the playbook passes; got Go=%v playbook=%v",
							req.Stem, row.alias, row.endpoint, got, want)
					}
					continue
				}
				distinct[want]++
				if got != want {
					t.Errorf("%s: alias %q endpoint %q: the playbook gate passes=%v, groupVarsEitherOrSatisfied=%v (HostEquals=%v)",
						req.Stem, row.alias, row.endpoint, want, got, req.HostEquals)
				}
			}
			if distinct[true] == 0 || distinct[false] == 0 {
				t.Errorf("%s: the table never exercises both verdicts (%v); it proves nothing", req.Stem, distinct)
			}
		})
	}
}

// TestGroupVarsEitherOrCatalogSplitsTheTwoMeanings pins which entries use which
// test, from the playbook text: an entry that reads the alias-mode fact is
// HostEquals, an entry that still tests `alias in endpoint` is not.
func TestGroupVarsEitherOrCatalogSplitsTheTwoMeanings(t *testing.T) {
	for _, req := range groupVarsEitherOrRequirements {
		covered := eitherOrSides[req.Stem]
		raw, err := os.ReadFile(filepath.Join(repoRootForTest(t), covered.playbook))
		if err != nil {
			t.Fatal(err)
		}
		readsMode := covered.side.mode != "" && strings.Contains(string(raw), covered.side.mode)
		substring := regexp.MustCompile(covered.side.aliasVar + `\s+(not\s+)?in\s+` + covered.side.gateVar() + `\b`).Match(raw)
		if req.HostEquals != readsMode {
			t.Errorf("%s: HostEquals=%v but the playbook reads the alias-mode fact: %v", req.Stem, req.HostEquals, readsMode)
		}
		if req.HostEquals == substring {
			t.Errorf("%s: HostEquals=%v but the playbook tests a substring of the endpoint: %v", req.Stem, req.HostEquals, substring)
		}
	}
}

// resticDefaultRepository is the location tasks/restic-repositories.yml gives a
// member with no restic_repository and no restic_s3_prefix: the alias, the
// default port and the default bucket. The harness above uses it for a blank
// endpoint; TestResticDefaultRepositoryMatchesTheSharedComputation keeps the three
// pieces equal to the playbook's own.
func resticDefaultRepository(alias string) string {
	return "s3:http://" + alias + ":8333/pilot-restic-backup"
}

func TestResticDefaultRepositoryMatchesTheSharedComputation(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRootForTest(t), "playbooks/apply/tasks/restic-repositories.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"'s3:http://' ~ _alias ~ ':' ~ (hostvars[item].restic_s3_port | default(8333, true))",
		"(hostvars[item].restic_s3_bucket | default('pilot-restic-backup', true))",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("tasks/restic-repositories.yml no longer computes the default repository as %q; update resticDefaultRepository to match", want)
		}
	}
	if got := resticDefaultRepository("ALIAS"); got != "s3:http://ALIAS:8333/pilot-restic-backup" {
		t.Errorf("resticDefaultRepository = %q", got)
	}
}
