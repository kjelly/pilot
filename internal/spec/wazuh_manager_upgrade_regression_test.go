package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/kjelly/pilot/internal/hotfix"
)

// Issue #488: the central upgrade 4.14.1 -> 4.14.11 and the way its single-use authorization travels.
//
// The same fact (which central transitions are supported) is written in several places: the coordinator's
// CENTRAL_TRANSITIONS table (the authority), the coordinator's typed refusal text, the hotfix's target and
// source constants, and the transition tables of the spec, the hotfix runbook and the manager group_vars
// example. AGENTS.md 5.7: a pair written down twice needs a consistency test, and one that has been made to fail.

const coordinatorSource = "../../playbooks/apply/files/wazuh-transaction.py"

type transitionPair struct{ Source, Target string }

func (p transitionPair) String() string { return p.Source + " -> " + p.Target }

// coordinatorFacts is what the coordinator source says about central transitions, read from its syntax tree
// (nothing is imported or executed): the CENTRAL_TRANSITIONS table and every fixed refusal text that names
// the supported upgrades.
type coordinatorFacts struct {
	Table    [][]string `json:"table"`
	Refusals []string   `json:"refusals"`
}

const coordinatorFactsScript = `import ast, json, sys
tree = ast.parse(open(sys.argv[1]).read())
table, refusals = None, []
for node in ast.walk(tree):
    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'CENTRAL_TRANSITIONS' for t in node.targets):
        table = ast.literal_eval(node.value)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'Refused' and node.args \
            and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) and 'only explicit central' in node.args[0].value:
        refusals.append(node.args[0].value)
if table is None:
    sys.exit('CENTRAL_TRANSITIONS is not assigned a literal in ' + sys.argv[1])
print(json.dumps({'table': table, 'refusals': refusals}))`

func readCoordinatorFacts(t *testing.T) ([]transitionPair, []string) {
	t.Helper()
	// A missing interpreter is a hard failure, not a skip: a skipped consistency test checks nothing.
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is required to read the coordinator's transition table: %v", err)
	}
	out, err := exec.Command(python, "-I", "-c", coordinatorFactsScript, coordinatorSource).Output()
	if err != nil {
		t.Fatalf("reading CENTRAL_TRANSITIONS from %s: %v", coordinatorSource, err)
	}
	var facts coordinatorFacts
	if err := json.Unmarshal(out, &facts); err != nil {
		t.Fatalf("unreadable coordinator facts %q: %v", out, err)
	}
	var pairs []transitionPair
	for _, row := range facts.Table {
		if len(row) != 2 {
			t.Fatalf("CENTRAL_TRANSITIONS row %v is not a (source, target) pair", row)
		}
		pairs = append(pairs, transitionPair{row[0], row[1]})
	}
	if len(pairs) == 0 {
		t.Fatal("CENTRAL_TRANSITIONS is empty")
	}
	return pairs, facts.Refusals
}

func pairSet(pairs []transitionPair) map[transitionPair]bool {
	set := map[transitionPair]bool{}
	for _, p := range pairs {
		set[p] = true
	}
	return set
}

// diffPairs says how got differs from want ("" when they are the same set).
func diffPairs(want, got []transitionPair) string {
	w, g := pairSet(want), pairSet(got)
	var problems []string
	for p := range w {
		if !g[p] {
			problems = append(problems, "missing "+p.String())
		}
	}
	for p := range g {
		if !w[p] {
			problems = append(problems, "unexpected "+p.String())
		}
	}
	sort.Strings(problems)
	return strings.Join(problems, ", ")
}

var transitionArrow = regexp.MustCompile(`([0-9]+\.[0-9]+\.[0-9]+) (?:->|→) ([0-9]+\.[0-9]+\.[0-9]+)`)

// pairsInText returns every "A -> B" (or "A → B") release pair of a text, in order.
func pairsInText(text string) []transitionPair {
	var out []transitionPair
	for _, m := range transitionArrow.FindAllStringSubmatch(text, -1) {
		out = append(out, transitionPair{m[1], m[2]})
	}
	return out
}

var transitionTableRow = regexp.MustCompile(`^\|\s*([0-9]+\.[0-9]+\.[0-9]+)\s*\|\s*([0-9]+\.[0-9]+\.[0-9]+)\s*\|`)

// pairsInMarkdownTable returns the rows of the transition table that follows the header `| 來源 | 目標 | 入口 |`.
func pairsInMarkdownTable(markdown string) ([]transitionPair, error) {
	lines := strings.Split(markdown, "\n")
	for i, line := range lines {
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(cells) < 3 || strings.TrimSpace(cells[0]) != "來源" || strings.TrimSpace(cells[1]) != "目標" {
			continue
		}
		var out []transitionPair
		for _, row := range lines[i+1:] {
			if strings.HasPrefix(strings.TrimSpace(row), "|--") || strings.HasPrefix(strings.TrimSpace(row), "| --") {
				continue
			}
			m := transitionTableRow.FindStringSubmatch(strings.TrimSpace(row))
			if m == nil {
				break
			}
			out = append(out, transitionPair{m[1], m[2]})
		}
		return out, nil
	}
	return nil, fmt.Errorf("no transition table (header `| 來源 | 目標 | 入口 |`) found")
}

var exampleTransitionLine = regexp.MustCompile(`(?m)^#\s+([0-9]+\.[0-9]+\.[0-9]+) -> ([0-9]+\.[0-9]+\.[0-9]+)\s*$`)

// pairsInExample returns the transitions the group_vars example lists as one commented `#   A -> B` line each.
func pairsInExample(text string) []transitionPair {
	var out []transitionPair
	for _, m := range exampleTransitionLine.FindAllStringSubmatch(text, -1) {
		out = append(out, transitionPair{m[1], m[2]})
	}
	return out
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The coordinator's table is the one authority; every other statement of the supported transitions must equal
// it, and the hotfix's constants must be a pair of it.
func TestRegression_WazuhManagerUpgradeTransitionsAgree(t *testing.T) {
	table, refusals := readCoordinatorFacts(t)

	// Go: the hotfix's target is listed as a target and its sources are exactly the sources of that target.
	var sourcesOfTarget []string
	for _, p := range table {
		if p.Target == hotfix.WazuhManagerUpgradeTarget {
			sourcesOfTarget = append(sourcesOfTarget, p.Source)
		}
	}
	if len(sourcesOfTarget) == 0 {
		t.Fatalf("hotfix target %s is not a target of CENTRAL_TRANSITIONS %v: the coordinator would refuse every run", hotfix.WazuhManagerUpgradeTarget, table)
	}
	sort.Strings(sourcesOfTarget)
	goSources := hotfix.WazuhManagerUpgradeSources()
	sort.Strings(goSources)
	if strings.Join(sourcesOfTarget, ",") != strings.Join(goSources, ",") {
		t.Errorf("hotfix sources %v differ from the coordinator's sources of %s: %v", goSources, hotfix.WazuhManagerUpgradeTarget, sourcesOfTarget)
	}

	// The typed refusal names exactly the table's pairs, and there is exactly one such text.
	if len(refusals) != 1 {
		t.Fatalf("the coordinator has %d fixed refusals naming the supported upgrades, want exactly 1: %q", len(refusals), refusals)
	}
	if d := diffPairs(table, pairsInText(refusals[0])); d != "" {
		t.Errorf("the coordinator's refusal %q differs from CENTRAL_TRANSITIONS: %s", refusals[0], d)
	}

	// Documents: the spec and the hotfix runbook carry the table, the example lists the same pairs.
	for _, doc := range []string{"docs/verification/wazuh-manager.md", "docs/runbooks/hotfix-wazuh-manager-upgrade.md"} {
		got, err := pairsInMarkdownTable(readRepoFile(t, doc))
		if err != nil {
			t.Errorf("%s: %v", doc, err)
			continue
		}
		if d := diffPairs(table, got); d != "" {
			t.Errorf("%s lists transitions that differ from CENTRAL_TRANSITIONS: %s", doc, d)
		}
	}
	if d := diffPairs(table, pairsInExample(readRepoFile(t, "group_vars/wazuh-manager.example.yml"))); d != "" {
		t.Errorf("group_vars/wazuh-manager.example.yml lists transitions that differ from CENTRAL_TRANSITIONS: %s", d)
	}
}

// The command talks to the playbook and the coordinator by names that the playbook owns: the coordinator's
// install path, the playbook file and the three variables it reads. A rename on either side must fail here.
func TestRegression_WazuhManagerUpgradeHotfixNamesMatchThePlaybook(t *testing.T) {
	if _, err := os.Stat(filepath.Join("..", "..", hotfix.WazuhManagerUpgradePlaybook)); err != nil {
		t.Fatalf("the hotfix runs %s, which does not exist: %v", hotfix.WazuhManagerUpgradePlaybook, err)
	}
	raw := readRepoFile(t, hotfix.WazuhManagerUpgradePlaybook)
	installs := regexp.MustCompile(`(?s)name: "Install the root-owned Wazuh transaction coordinator".*?dest: (\S+)`).FindStringSubmatch(raw)
	if installs == nil || installs[1] != hotfix.CoordinatorInstallPath {
		t.Errorf("the playbook installs the coordinator at %v, the hotfix reads it at %q", installs, hotfix.CoordinatorInstallPath)
	}
	for _, name := range []string{hotfix.UpgradeAuthorizationVar, hotfix.TargetReleaseVar, hotfix.RsyslogAckVar,
		hotfix.UpgradeOnlyFromVar, hotfix.WriterResumeOwnerVar, hotfix.ConfirmPreviousStoppedVar} {
		if !strings.Contains(raw, name) {
			t.Errorf("the hotfix passes -e %s, which %s never reads", name, hotfix.WazuhManagerUpgradePlaybook)
		}
	}
	// The fixed values are the whole input (the release the command observed is the only one that is not a
	// constant), and the coordinator is asked by --upgrade and --upgrade-only-from only through the playbook's own
	// rendering of the two variables (never by a flag the command could add).
	got, err := hotfix.ManagerUpgradeExtraVars("4.14.1")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"wazuh_upgrade=true", "wazuh_docker_version=" + hotfix.WazuhManagerUpgradeTarget, "wazuh_ack_rsyslog_downtime_and_replay=true",
		"wazuh_upgrade_only_from=4.14.1", "wazuh_writer_resume_owner=", "wazuh_confirm_previous_operation_stopped=false"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("ManagerUpgradeExtraVars = %v, want %v", got, want)
	}
	if _, err := hotfix.ManagerUpgradeExtraVars("4.14.9"); err == nil {
		t.Errorf("ManagerUpgradeExtraVars accepted a source the command does not list")
	}
	// The coordinator's flag and its outcome words, and the marker the playbook prints and the command parses.
	coordinator := readRepoFile(t, "playbooks/apply/files/wazuh-transaction.py")
	if !strings.Contains(raw, "--upgrade-only-from") || !strings.Contains(coordinator, "--upgrade-only-from") {
		t.Errorf("the playbook and the coordinator must both name --upgrade-only-from")
	}
	for _, outcome := range []string{hotfix.OutcomeUpgraded, hotfix.OutcomeAlreadyTarget, hotfix.OutcomePlannedUpgrade} {
		if !strings.Contains(coordinator, "'"+outcome+"'") {
			t.Errorf("the coordinator never reports the outcome %q the hotfix parses", outcome)
		}
	}
	if !strings.Contains(raw, "PILOT_WAZUH_CENTRAL outcome={{ ") || !strings.Contains(raw, " source={{ ") || !strings.Contains(raw, " target={{ ") {
		t.Errorf("the playbook does not print the PILOT_WAZUH_CENTRAL outcome/source/target marker the hotfix parses")
	}
	if _, err := hotfix.ParseCentralOutcome("PILOT_WAZUH_CENTRAL outcome=upgraded source=4.14.1 target=4.14.11"); err != nil {
		t.Errorf("the hotfix cannot parse the marker shape the playbook prints: %v", err)
	}
}

// The parsers behind the agreement test must see drift: each mutation of a copy of the real text is
// detected, otherwise a green agreement test would prove nothing.
func TestWazuhManagerUpgradeTransitionParsersFire(t *testing.T) {
	table, _ := readCoordinatorFacts(t)
	spec := readRepoFile(t, "docs/verification/wazuh-manager.md")
	example := readRepoFile(t, "group_vars/wazuh-manager.example.yml")
	runbook := readRepoFile(t, "docs/runbooks/hotfix-wazuh-manager-upgrade.md")

	mustParse := func(text string) []transitionPair {
		pairs, err := pairsInMarkdownTable(text)
		if err != nil {
			t.Fatal(err)
		}
		return pairs
	}
	for name, text := range map[string]string{"spec": spec, "runbook": runbook} {
		if d := diffPairs(table, mustParse(text)); d != "" {
			t.Fatalf("%s must agree before it can be mutated: %s", name, d)
		}
		// A table row removed, a target changed and an unsupported pair added are each drift.
		rows := regexp.MustCompile(`(?m)^\|\s*4\.14\.1\s*\|\s*4\.14\.11\s*\|.*\n`)
		if !rows.MatchString(text) {
			t.Fatalf("%s has no 4.14.1 -> 4.14.11 row", name)
		}
		for what, mutated := range map[string]string{
			"row removed":    rows.ReplaceAllString(text, ""),
			"target changed": strings.Replace(text, "| 4.14.1 | 4.14.11 |", "| 4.14.1 | 4.14.10 |", 1),
			"pair added":     rows.ReplaceAllStringFunc(text, func(row string) string { return row + "| 4.14.9 | 4.14.11 | x |\n" }),
		} {
			if mutated == text {
				t.Fatalf("%s %s: the mutation changed nothing", name, what)
			}
			if diffPairs(table, mustParse(mutated)) == "" {
				t.Errorf("%s %s: drift went unnoticed", name, what)
			}
		}
	}
	if d := diffPairs(table, pairsInExample(example)); d != "" {
		t.Fatalf("the example must agree before it can be mutated: %s", d)
	}
	for what, mutated := range map[string]string{
		"line removed": regexp.MustCompile(`(?m)^#\s+4\.14\.1 -> 4\.14\.11\s*\n`).ReplaceAllString(example, ""),
		"pair added":   example + "#   4.14.9 -> 4.14.11\n",
	} {
		if mutated == example || diffPairs(table, pairsInExample(mutated)) == "" {
			t.Errorf("example %s: drift went unnoticed", what)
		}
	}
	// A refusal text that names another pair is drift too.
	_, refusals := readCoordinatorFacts(t)
	if d := diffPairs(table, pairsInText(strings.Replace(refusals[0], "4.14.1 -> 4.14.11", "4.14.1 -> 4.14.10", 1))); d == "" {
		t.Error("a refusal text naming another pair went unnoticed")
	}
}

// ---- The single-use authorization is never persisted -------------------------------------------------------

// upgradeKeyLine matches a line that is shaped like the variable being assigned: `wazuh_upgrade:` as a YAML key,
// a list item, a quoted key, or any of those inside a comment. A commented key counts because a deployment
// configuration repository's check accepts a commented key-like line, and uncommenting it is one keystroke.
// A prose mention such as `-e wazuh_upgrade=true` has no colon and is not a key.
var upgradeKeyLine = keyLineRegexp(hotfix.UpgradeAuthorizationVar)

// keyLineRegexp is upgradeKeyLine for one variable name.
func keyLineRegexp(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^[ \t]*(?:#[ \t]*)*(?:-[ \t]+)?["']?` + regexp.QuoteMeta(name) + `["']?[ \t]*:`)
}

func upgradeKeyLines(text string) []string { return keyLines(upgradeKeyLine, text) }

func keyLines(re *regexp.Regexp, text string) []string {
	var out []string
	for _, loc := range re.FindAllStringIndex(text, -1) {
		line := text[strings.LastIndex(text[:loc[0]+1], "\n")+1:]
		if i := strings.Index(line, "\n"); i >= 0 {
			line = line[:i]
		}
		out = append(out, strings.TrimSpace(line))
	}
	return out
}

// persistedInputFiles are the places an operator's standing configuration comes from or is copied from: the
// group_vars and host_vars examples, the example inventories and vault, and every playbook (a `vars:` entry or
// a set_fact would make the authorization part of the code).
func persistedInputFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, root := range []string{"group_vars", "host_vars", "playbooks", "contracts", "examples"} {
		_ = filepath.Walk(filepath.Join("..", "..", root), func(path string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && (strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml")) {
				files = append(files, path)
			}
			return nil
		})
	}
	for _, name := range []string{"inventory.example.yml", "hosts.example.yml", "vault.example.all.yaml"} {
		files = append(files, filepath.Join("..", "..", name))
	}
	if len(files) < 100 {
		t.Fatalf("the scan found only %d files; it must actually see the repo's examples and playbooks", len(files))
	}
	return files
}

// wazuh_upgrade authorizes one controlled upgrade of an existing stack. Written into a contract's groupVars, a
// group_vars example (even commented out) or a playbook's own variables it would authorize every later
// deployment instead, so it may only ever travel as the one `-e` that `pilot hotfix wazuh-manager-upgrade`
// passes. Nothing else in the program may supply it either.
func TestRegression_WazuhUpgradeAuthorizationIsNeverPersisted(t *testing.T) {
	// The single-use authorization and the release the hotfix observed travel the same way: as `-e` values of
	// `pilot hotfix wazuh-manager-upgrade` only. A standing wazuh_upgrade_only_from would hand every later
	// deployment the version-only path (the play would end for the host before the ordinary tasks).
	for _, name := range []string{hotfix.UpgradeAuthorizationVar, hotfix.UpgradeOnlyFromVar} {
		t.Run(name, func(t *testing.T) { checkNeverPersisted(t, name) })
	}
}

func checkNeverPersisted(t *testing.T, name string) {
	t.Helper()
	keyRe := keyLineRegexp(name)
	for _, path := range persistedInputFiles(t) {
		data, err := os.ReadFile(path)
		if err != nil {
			continue // an example that does not exist is not a persisted value
		}
		for _, line := range keyLines(keyRe, string(data)) {
			t.Errorf("%s has a line shaped like %s being assigned: %q", path, name, line)
		}
		if strings.Contains(path, "contracts") {
			var c struct {
				GroupVars []struct {
					Name string `yaml:"name"`
				} `yaml:"groupVars"`
			}
			if err := yaml.Unmarshal(data, &c); err == nil {
				for _, v := range c.GroupVars {
					if v.Name == name {
						t.Errorf("%s declares %s as an inventory input", path, v.Name)
					}
				}
			}
		}
	}
	// Program: only the hotfix package assigns the variable (as a quoted name or as `name=`) in non-test Go, so no
	// deploy or reconcile path can carry it. Prose that names it (a help text) is not an assignment.
	assigns := regexp.MustCompile("[\"'`]" + name + "[\"'`=]|" + name + "=")
	var holders []string
	_ = filepath.Walk(filepath.Join("..", ".."), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			// Every dot-directory (.git, .agents, .claude, .github) and tmp are skipped: no Go program lives there,
			// and a walk that opened skill or docs content would be a reader of the narrow CI paths
			// (cmd/pilot/cmd ci_impact_narrow_readers_test.go). Only non-test .go files are ever opened.
			if name := info.Name(); name != ".." && (strings.HasPrefix(name, ".") || name == "tmp" || name == "vendor" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if data, err := os.ReadFile(path); err == nil && assigns.Match(data) {
			holders = append(holders, filepath.ToSlash(path))
		}
		return nil
	})
	if len(holders) != 1 || !strings.HasSuffix(holders[0], "internal/hotfix/wazuh_manager_upgrade.go") {
		t.Errorf("%s may be named only by internal/hotfix/wazuh_manager_upgrade.go, found in %v", name, holders)
	}
}

// The scan must catch what it exists for: an injected commented key, a plain key, a list item and a quoted
// key are found; prose that merely mentions the `-e` form is not.
func TestWazuhUpgradeAuthorizationScanFires(t *testing.T) {
	base := readRepoFile(t, "group_vars/wazuh-manager.example.yml")
	if lines := upgradeKeyLines(base); len(lines) != 0 {
		t.Fatalf("the example must be clean before it can be mutated: %q", lines)
	}
	for _, injected := range []string{"# wazuh_upgrade: true", "#wazuh_upgrade: true", "wazuh_upgrade: true", "  wazuh_upgrade: \"true\"",
		"# - wazuh_upgrade: true", `"wazuh_upgrade": true`, "#    wazuh_upgrade : true"} {
		if lines := upgradeKeyLines(base + "\n" + injected + "\n"); len(lines) != 1 {
			t.Errorf("injecting %q: found %q, want exactly that line", injected, lines)
		}
	}
	// The same scan for the release the hotfix observed: its key is found, the authorization's and the prose are not.
	onlyFrom := keyLineRegexp(hotfix.UpgradeOnlyFromVar)
	if lines := keyLines(onlyFrom, base); len(lines) != 0 {
		t.Fatalf("the example must be clean before it can be mutated: %q", lines)
	}
	for _, injected := range []string{"# wazuh_upgrade_only_from: 4.14.1", "wazuh_upgrade_only_from: \"4.14.1\"", "  - wazuh_upgrade_only_from: x", `"wazuh_upgrade_only_from": x`} {
		if lines := keyLines(onlyFrom, base+"\n"+injected+"\n"); len(lines) != 1 {
			t.Errorf("injecting %q: found %q, want exactly that line", injected, lines)
		}
	}
	for _, other := range []string{"wazuh_upgrade: true", "# see wazuh_upgrade_only_from=4.14.1 on the command line", "# wazuh_upgrade_only_fromage: x"} {
		if lines := keyLines(onlyFrom, base+"\n"+other+"\n"); len(lines) != 0 {
			t.Errorf("%q is not that key but was reported: %q", other, lines)
		}
	}
	if lines := upgradeKeyLines(base + "\nwazuh_upgrade_only_from: 4.14.1\n"); len(lines) != 0 {
		t.Errorf("the authorization scan reported the only-from key: %q", lines)
	}
	for _, prose := range []string{"# an upgrade needs a one-time wazuh_upgrade=true on the command line", "# wazuh_upgrade=true", "# not_wazuh_upgrade: x",
		"# wazuh_upgrade_note: x", "# see wazuh_upgrade: the single-use authorization"} {
		if lines := upgradeKeyLines(base + "\n" + prose + "\n"); len(lines) != 0 {
			t.Errorf("prose %q is not a key but was reported: %q", prose, lines)
		}
	}
}
