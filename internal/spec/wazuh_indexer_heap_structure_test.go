package spec

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Structure of the Indexer heap change (Issue #505, spec C13): the name is the
// same everywhere it is written, the tasks are tagged so a tag-scoped run keeps
// the compose file and the container in step, nothing that holds the stack's
// credentials prints them, and a version-only or upgrade run never reaches the
// heap tasks. The behavior of each task is in wazuh_indexer_heap_regression_test.go.

const heapVariable = "wazuh_indexer_heap_mb"

// heapOrdinaryBlock is the block that a finished version-only or upgrade
// transaction skips (`when: not wazuh_finish_host`).
const heapOrdinaryBlock = "Apply the selected Wazuh tasks only after policy is recomputed under ownership"

// heapTaskNames returns every task name of the first play in document order,
// with each task's map, descending into block/rescue/always.
func heapTaskList(t *testing.T) ([]string, map[string]map[string]any) {
	t.Helper()
	play := loadFirstPlay(t, "wazuh-manager-apply.yml")
	var names []string
	by := map[string]map[string]any{}
	var walk func(any)
	walk = func(list any) {
		items, _ := list.([]any)
		for _, item := range items {
			task, _ := item.(map[string]any)
			if task == nil {
				continue
			}
			if name, _ := task["name"].(string); name != "" {
				if _, dup := by[name]; dup {
					t.Fatalf("two tasks are named %q", name)
				}
				names = append(names, name)
				by[name] = task
			}
			for _, section := range []string{"block", "rescue", "always"} {
				walk(task[section])
			}
		}
	}
	walk(play["pre_tasks"])
	walk(play["tasks"])
	return names, by
}

// heapTags returns a task's tags as strings.
func heapTags(task map[string]any) []string {
	var tags []string
	switch v := task["tags"].(type) {
	case []any:
		for _, tag := range v {
			tags = append(tags, fmt.Sprint(tag))
		}
	case string:
		tags = append(tags, v)
	}
	return tags
}

// heapPos returns the document position of a task, failing the test when it
// does not exist.
func heapPos(t *testing.T, names []string, prefix string) int {
	t.Helper()
	for i, name := range names {
		if strings.HasPrefix(name, prefix) {
			return i
		}
	}
	t.Fatalf("no task named %q...", prefix)
	return -1
}

// heapOwnTasks are the tasks the heap feature adds to the playbook: they are
// recognised by their (spec C13) label or their step number.
func heapOwnTask(name string) bool {
	if strings.Contains(name, "(spec C13)") {
		return true
	}
	for _, prefix := range []string{"Step 7c: Keep only the Indexer heap"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func TestRegression_WazuhIndexerHeapNamesAgreeEverywhere(t *testing.T) {
	t.Parallel()
	read := func(path string) string {
		raw, err := os.ReadFile(filepath.Join("..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	// Contract: an optional integer, no default (unset means "not managed"), not a secret.
	var contract struct {
		GroupVars []map[string]any `yaml:"groupVars"`
	}
	if err := yaml.Unmarshal([]byte(read("contracts/wazuh-manager.yaml")), &contract); err != nil {
		t.Fatal(err)
	}
	var found map[string]any
	for _, v := range contract.GroupVars {
		if v["name"] == heapVariable {
			found = v
		}
	}
	if found == nil {
		t.Fatalf("contracts/wazuh-manager.yaml groupVars has no %s", heapVariable)
	}
	if found["type"] != "integer" || found["required"] != false || found["secret"] != false {
		t.Errorf("contract entry %v: want an optional, non-secret integer", found)
	}
	if _, hasDefault := found["default"]; hasDefault {
		t.Errorf("contract entry %v must have no default: unset means the heap is not managed", found)
	}

	// Spec §1.5 variable contract table row.
	if !regexp.MustCompile("(?m)^\\| `" + heapVariable + "` \\|").MatchString(read("docs/verification/wazuh-manager.md")) {
		t.Errorf("the spec's variable table has no row for %s", heapVariable)
	}

	// Example group_vars: a commented example only; a live key would make every host of the group managed.
	example := read("group_vars/wazuh-manager.example.yml")
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(example), &doc); err != nil {
		t.Fatal(err)
	}
	if _, live := doc[heapVariable]; live {
		t.Errorf("group_vars/wazuh-manager.example.yml must not set %s: it may only be a commented example", heapVariable)
	}
	if !strings.Contains(example, "# "+heapVariable+":") {
		t.Errorf("group_vars/wazuh-manager.example.yml does not show %s", heapVariable)
	}

	// Playbook: read from inventory, never declared in the play's vars (§4.5 point 3), facts gathered for the headroom gate.
	play := loadFirstPlay(t, "wazuh-manager-apply.yml")
	if vars, _ := play["vars"].(map[string]any); vars != nil {
		if _, declared := vars[heapVariable]; declared {
			t.Errorf("%s must not be declared in the play vars: it would shadow the inventory value", heapVariable)
		}
	}
	if play["gather_facts"] != true {
		t.Error("the headroom gate reads ansible_memtotal_mb: the play must gather facts")
	}
	if !strings.Contains(read("playbooks/apply/wazuh-manager-apply.yml"), heapVariable+" | default(none)") {
		t.Errorf("the playbook must read %s with default(none): default(x, true) would turn 0 and false into unset", heapVariable)
	}

	// Runbook: the contract, the deploy catalog and the example point at section 5; it must explain the setting.
	runbook := read("docs/runbooks/wazuh-manager.md")
	if !strings.Contains(runbook, heapVariable) || !regexp.MustCompile(`(?m)^## 5\.`).MatchString(runbook) {
		t.Errorf("docs/runbooks/wazuh-manager.md has no section 5 that documents %s", heapVariable)
	}

	// D5: the active main compose file, never an override file (the coordinator reads only the main file).
	if strings.Contains(strings.ToLower(read("playbooks/apply/wazuh-manager-apply.yml")), "compose.override") {
		t.Error("the heap must be written into the main compose file, not a docker-compose.override.yml")
	}
}

// TestRegression_WazuhIndexerHeapValueDomainAgreesEverywhere (§5.7): the accepted
// values of wazuh_indexer_heap_mb (a range and a multiple) are written in five
// places - the playbook's own header, the spec's variable table and operational
// section, the runbook and the example group_vars. The playbook's input gate is
// the single source: its three numbers are read from it, and every other place
// must state each of them. Before the multiple of 16 existed, four of the five
// places said "any whole number" without anyone noticing that the rule had changed.
func TestRegression_WazuhIndexerHeapValueDomainAgreesEverywhere(t *testing.T) {
	t.Parallel()
	read := func(path string) string {
		raw, err := os.ReadFile(filepath.Join("..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	_, by := heapTaskList(t)
	assertion, _ := by[heapInputGate]["ansible.builtin.assert"].(map[string]any)
	that, _ := assertion["that"].([]any)
	numbers := map[string]string{}
	for key, re := range map[string]*regexp.Regexp{
		"minimum":  regexp.MustCompile(`\| int\) >= (\d+)$`),
		"maximum":  regexp.MustCompile(`\| int\) <= (\d+)$`),
		"multiple": regexp.MustCompile(`\| int\) % (\d+) == 0$`),
	} {
		for _, cond := range that {
			if m := re.FindStringSubmatch(fmt.Sprint(cond)); m != nil {
				numbers[key] = m[1]
			}
		}
		if numbers[key] == "" {
			t.Fatalf("the input gate has no %s condition of the expected shape: %v", key, that)
		}
	}

	between := func(path, from, to string) string {
		text := read(path)
		i := strings.Index(text, from)
		if i < 0 {
			t.Fatalf("%s has no %q", path, from)
		}
		j := strings.Index(text[i:], to)
		if j < 0 {
			t.Fatalf("%s has no %q after %q", path, to, from)
		}
		return text[i : i+j]
	}
	lo, hi, multiple := numbers["minimum"], numbers["maximum"], numbers["multiple"]
	for _, place := range []struct {
		where, text string
		want        []string
	}{
		{"the playbook header", between("playbooks/apply/wazuh-manager-apply.yml", "#   wazuh_indexer_heap_mb  optional", "# Stage gating"),
			[]string{lo, hi, "multiple of " + multiple}},
		{"the spec variable table row", between("docs/verification/wazuh-manager.md", "| `"+heapVariable+"` |", "\n"),
			[]string{lo, hi, multiple + " 的倍數"}},
		{"the spec variable paragraph", between("docs/verification/wazuh-manager.md", "輸入必須是 ", "被拒絕"),
			[]string{lo, hi, multiple + " 的倍數"}},
		{"the spec operational section", between("docs/verification/wazuh-manager.md", "- Indexer heap and headroom (Issue #505)", "- Official Wazuh single-node"),
			[]string{hi, "multiple of " + multiple + " MiB"}},
		{"the runbook headroom table", between("docs/runbooks/wazuh-manager.md", "| heap < "+lo+" 或 > "+hi+" |", "\n\n"),
			[]string{lo, hi, multiple + " 的倍數"}},
		{"the runbook input format", between("docs/runbooks/wazuh-manager.md", "### 5.3 ", "### 5.4 "),
			[]string{lo, hi, multiple + " 的倍數"}},
		{"the example group_vars", between("group_vars/wazuh-manager.example.yml", "# Indexer JVM heap in MiB", "# wazuh_indexer_heap_mb:"),
			[]string{lo, hi, "multiple of " + multiple}},
	} {
		for _, want := range place.want {
			if !strings.Contains(place.text, want) {
				t.Errorf("%s does not state %q, which the input gate enforces (range %s..%s, multiple of %s)", place.where, want, lo, hi, multiple)
			}
		}
	}
}

func TestRegression_WazuhIndexerHeapTasksAreTaggedAndPlaced(t *testing.T) {
	t.Parallel()
	names, by := heapTaskList(t)

	covered := map[string]bool{}
	for _, list := range [][]string{heapInputTasks, heapReadTasks, heapWriteTasks, heapJVMTasks} {
		for _, name := range list {
			covered[name] = true
		}
	}
	const (
		rescueRecreate = "ROLLBACK — recreate the indexer with its restored heap (spec C13)"
		rescueWait     = "ROLLBACK — wait for the restored indexer HTTPS API (spec C13)"
	)
	covered[rescueRecreate], covered[rescueWait] = true, true
	covered["Step 8: Compose up the official single-node project (spec C1-C3, C13)"] = true
	// The run helpers need the production names to exist: a rename fails here, not as a skipped test.
	for name := range covered {
		if _, ok := by[name]; !ok {
			t.Errorf("the tests run a task named %q that the playbook does not have", name)
		}
	}
	for _, name := range names {
		if heapOwnTask(name) && !covered[name] {
			t.Errorf("task %q belongs to the heap feature but no test exercises it (add it to the harness task lists)", name)
		}
	}

	// Tags: the input gates always run; every other heap task is selectable by C13; the rewrite's tags are a
	// subset of Step 8's, so a run that rewrites also brings the stack up (a rewritten file with an
	// unrecreated indexer is refused by the coordinator's patch upgrade).
	composeUp := heapTags(by["Step 8: Compose up the official single-node project (spec C1-C3, C13)"])
	has := func(tags []string, want string) bool {
		for _, tag := range tags {
			if tag == want {
				return true
			}
		}
		return false
	}
	if !has(composeUp, "C13") {
		t.Error("Step 8 (compose up) must carry the C13 tag")
	}
	for _, tag := range heapTags(by[heapRewriteTask]) {
		if !has(composeUp, tag) {
			t.Errorf("the rewrite's tag %s is not one of Step 8's tags %v", tag, composeUp)
		}
	}
	if !has(heapTags(by[heapRewriteTask]), "C13") {
		t.Error("the rewrite must carry the C13 tag")
	}
	for _, name := range heapInputTasks {
		if !has(heapTags(by[name]), "always") {
			t.Errorf("input task %q must be tagged always: a --tags run would skip it while the tagged tasks that rely on it still run", name)
		}
	}
	for _, name := range heapConcat(heapReadTasks, heapWriteTasks, heapJVMTasks) {
		tags := heapTags(by[name])
		if len(tags) == 0 || !has(tags, "C13") {
			t.Errorf("task %q must carry the C13 tag (got %v)", name, tags)
		}
		for _, tag := range tags {
			if !has(composeUp, tag) {
				t.Errorf("task %q has tag %s that Step 8 does not: it would run without a compose-up, or the reverse", name, tag)
			}
		}
	}
	for _, name := range []string{rescueRecreate, rescueWait} {
		if tags := heapTags(by[name]); len(tags) != 1 || tags[0] != "always" {
			t.Errorf("rescue task %q must be tagged always (§4.4), got %v", name, tags)
		}
	}
	// An always task runs on every run, so it must not be able to report "changed": only facts, checks and messages.
	for _, name := range heapInputTasks {
		for _, module := range []string{"ansible.builtin.command", "ansible.builtin.shell", "ansible.builtin.script", "ansible.builtin.raw"} {
			if _, bad := by[name][module]; bad {
				t.Errorf("always task %q uses %s: it could report changed on every run", name, module)
			}
		}
	}

	// Placement: every heap task is inside the ordinary block, which a finished version-only or upgrade
	// transaction skips; the input tasks are its first tasks, before anything that changes state.
	block := by[heapOrdinaryBlock]
	if block == nil || block["when"] != "not wazuh_finish_host" {
		t.Fatalf("the ordinary block %q must be conditional on `not wazuh_finish_host`", heapOrdinaryBlock)
	}
	inside := map[string]bool{}
	var collect func(any)
	collect = func(list any) {
		items, _ := list.([]any)
		for _, item := range items {
			task, _ := item.(map[string]any)
			if task == nil {
				continue
			}
			if name, _ := task["name"].(string); name != "" {
				inside[name] = true
			}
			for _, section := range []string{"block", "rescue", "always"} {
				collect(task[section])
			}
		}
	}
	collect(block["block"])
	for name := range covered {
		if !inside[name] {
			t.Errorf("task %q is outside the ordinary block: a version-only or upgrade run could reach it", name)
		}
	}
	first := heapPos(t, names, heapOrdinaryBlock)
	for i, name := range heapInputTasks {
		if names[first+1+i] != name {
			t.Errorf("the ordinary block's task %d is %q, want the heap input task %q before any state-changing task", i+1, names[first+1+i], name)
		}
	}

	// Order: read side after the port remap and before certificates and compose up; write side before compose
	// up; the wait and the JVM gate after the 401 wait; the rescue recreates before the final failure.
	order := []string{
		"Finish the version-only transaction after verified upgrade or recovery",
		heapOrdinaryBlock,
		"Step 4b: Remap the dashboard off host port 443",
		"Step 4c: Look for the active Compose file",
		heapLayoutGate,
		"Step 5: Generate the indexer TLS cert chain",
		"Snapshot: inspect files before Wazuh forwarding mutation",
		heapRewriteTask,
		heapReadbackGate,
		"Step 8: Compose up the official single-node project",
		"Step 11: Wait for the indexer HTTPS API to answer 401",
		heapJVMTasks[0],
		heapJVMTasks[1],
		heapJVMTasks[2],
		"Verify selected local reader and replay before ordinary commit",
		"ROLLBACK — restore the previous files with their original metadata",
		rescueRecreate,
		rescueWait,
		"ROLLBACK — surface the original failure",
	}
	prev := -1
	for _, prefix := range order {
		at := heapPos(t, names, prefix)
		if at <= prev {
			t.Errorf("%q is out of order in the playbook", prefix)
		}
		prev = at
	}

	// The rewrite is one ansible.builtin.replace of the active main compose file.
	rewrite := by[heapRewriteTask]
	replace, _ := rewrite["ansible.builtin.replace"].(map[string]any)
	replacePath, _ := replace["path"].(string)
	if replace == nil || !strings.HasSuffix(replacePath, "/docker-compose.yml") {
		t.Errorf("the rewrite must be an ansible.builtin.replace of the main docker-compose.yml, got %v", rewrite)
	}

	// The rescue recreates only the indexer, only when this run rendered a heap and Step 8 then went on to use it.
	recreate, _ := by[rescueRecreate]["community.docker.docker_compose_v2"].(map[string]any)
	services, _ := recreate["services"].([]any)
	if recreate["recreate"] != "always" || len(services) != 1 || services[0] != "wazuh.indexer" {
		t.Errorf("the rescue must recreate exactly wazuh.indexer with recreate: always, got %v", recreate)
	}
	conds, _ := by[rescueRecreate]["when"].([]any)
	joined := ""
	for _, c := range conds {
		joined += fmt.Sprint(c) + "\n"
	}
	if !strings.Contains(joined, "wazuh_indexer_heap_rewrite is defined") ||
		!strings.Contains(joined, "wazuh_indexer_heap_rewrite is changed\n") ||
		strings.Contains(joined, "wazuh_indexer_heap_rewrite is failed") ||
		!strings.Contains(joined, "wazuh_compose_result is defined") ||
		!strings.Contains(joined, "wazuh_compose_result is changed or wazuh_compose_result is failed") {
		t.Errorf("the rescue recreate must read the rewrite (a file: changed only) AND Step 8 (the process that recreates the indexer: changed or failed, AGENTS.md 4.5 point 19), got %q", joined)
	}

	// The compose file is appended to the forwarding snapshot at the END, and only for a managed host:
	// wazuh_forward_had_config reads results[2] by position.
	loop, _ := by["Snapshot: inspect files before Wazuh forwarding mutation"]["loop"].(string)
	appended := regexp.MustCompile(`'/etc/apparmor\.d/local/usr\.sbin\.rsyslogd'\]\s*\+ \(\[wazuh_single_node_dir ~ '/docker-compose\.yml'\] if \(wazuh_indexer_heap_managed \| bool\) else \[\]\)`)
	if !appended.MatchString(strings.Join(strings.Fields(loop), " ")) {
		t.Errorf("the compose file must be appended last to the snapshot list, and only when the heap is managed: %q", loop)
	}
	facts, _ := by["Snapshot: retain forwarding presence for disable transition"]["ansible.builtin.set_fact"].(map[string]any)
	hadConfig, _ := facts["wazuh_forward_had_config"].(string)
	if !strings.Contains(hadConfig, "results[2]") {
		t.Error("the by-position read of the snapshot list changed: re-check where the compose file is appended")
	}
}

// TestRegression_WazuhIndexerHeapCredentialTasksSuppressOutputAndDiff: every
// heap task that reads or writes the compose file or its resolved
// configuration (both hold the stack's credentials) suppresses its output and
// its diff. The sites are also registered in
// TestRegression_WazuhCredentialBearingTasksSuppressOutputAndDiff.
func TestRegression_WazuhIndexerHeapCredentialTasksSuppressOutputAndDiff(t *testing.T) {
	t.Parallel()
	_, by := heapTaskList(t)
	for _, name := range []string{
		"Step 4c: Read the active Compose file (spec C13)",
		"Step 4c: Read the effective Compose configuration (spec C13)",
		"Step 4c: Analyse the Indexer JVM options line (spec C13)",
		heapRewriteTask,
		"Step 7c: Read back the effective Compose configuration (spec C13)",
		"Step 7c: Keep only the Indexer heap Compose resolves",
	} {
		task := by[name]
		if task == nil {
			t.Fatalf("no task %q", name)
		}
		if task["no_log"] != true || task["diff"] != false {
			t.Errorf("%q must set no_log: true and diff: false", name)
		}
	}
}
