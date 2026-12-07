package spec

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Locks for `pilot hotfix wazuh-manager-migrate` (docs/verification/wazuh-manager-migrate-hotfix.md): the
// spec's rows and variable contract, the facts the helper duplicates from the coordinator and the apply
// playbook (AGENTS.md section 5.7), the order of the playbook's steps and what its rescue may never do, and
// the split-brain gate this change adds to wazuh-manager-apply.yml (with both a case that must trip it and
// one that must not, section 5.12).

const (
	migrateSpecPath     = "../../docs/verification/wazuh-manager-migrate-hotfix.md"
	migratePlaybookPath = "../../playbooks/apply/wazuh-manager-migrate-hotfix.yml"
	migrateHelperPath   = "../../playbooks/apply/files/wazuh-manager-migrate.py"
	migrateApplyPath    = "../../playbooks/apply/wazuh-manager-apply.yml"
	migrateAlertTasks   = "../../playbooks/apply/tasks/wazuh-alert-forward.yml"
)

// TestWazuhManagerMigratePythonControls runs the helper's unit controls (real tar round trip, the file-level
// manifest, the key lifecycle, the stop order, the cutover refusals), each refusal with a passing twin.
func TestWazuhManagerMigratePythonControls(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is required for the migration helper's controls: %v", err)
	}
	if _, err := exec.LookPath("tar"); err != nil {
		t.Fatalf("tar is required for the migration helper's controls: %v", err)
	}
	output, err := exec.Command(python, "-B", "-I", "-W", "ignore", "testdata/wazuh_manager_migrate_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("wazuh-manager-migrate.py controls failed: %v\n%s", err, output)
	}
	ran := regexp.MustCompile(`(?m)^Ran ([0-9]+) tests?`).FindSubmatch(output)
	if ran == nil || string(ran[1]) == "0" {
		t.Fatalf("no unittest summary, so nothing proves the controls ran:\n%s", output)
	}
	if regexp.MustCompile(`(?m)^OK \(.*skipped=`).Match(output) {
		t.Fatalf("the controls skipped tests; every control must execute:\n%s", output)
	}
}

func TestWazuhManagerMigrateSpecRows(t *testing.T) {
	s, err := Parse(migrateSpecPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Rows) != 13 {
		t.Fatalf("rows = %d, want C1..C13", len(s.Rows))
	}
	for i, row := range s.Rows {
		if want := "C" + strconv.Itoa(i+1); row.ID != want {
			t.Errorf("row %d is %s, want %s (contiguous, no gaps)", i, row.ID, want)
		}
		if strings.TrimSpace(row.Expected) != "0" {
			t.Errorf("%s Expected = %q: every row prints a lone 0 on success", row.ID, row.Expected)
		}
		if strings.Contains(row.Command, `\|`) {
			t.Errorf("%s uses an escaped pipe, which the parser does not unescape", row.ID)
		}
		if !strings.HasPrefix(row.Command, "sh -c '") {
			t.Errorf("%s is not wrapped in sh -c '...': a bare pipe would split the table column", row.ID)
		}
		if !strings.Contains(row.Command, "echo 0") || !strings.Contains(row.Command, "echo 1") {
			t.Errorf("%s does not print an explicit 0 or 1, so a missing tool could not fail it", row.ID)
		}
	}
	for _, f := range Lint(s) {
		if f.Severity == SeverityError {
			t.Errorf("lint error: %+v", f)
		}
	}
}

// The variables the spec documents are exactly the ones the playbook reads, and none of them is an inventory
// input: a contract groupVars or a group_vars example that named one would let a persisted value drive the
// migration (AGENTS.md section 4.0, the same reason wazuh_upgrade is never persisted).
func TestWazuhManagerMigrateVariableContract(t *testing.T) {
	spec := readHotfixFile(t, migrateSpecPath)
	playbook := readHotfixFile(t, migratePlaybookPath)
	name := regexp.MustCompile(`pilot_migrate_[a-z_]+`)
	used := map[string]bool{}
	for _, m := range name.FindAllString(withoutYAMLComments(playbook), -1) {
		used[m] = true
	}
	section := spec[strings.Index(spec, "## 1.5 依賴變數契約"):]
	section = section[:strings.Index(section, "## 2. Checklist")]
	documented := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^\\| `(pilot_migrate_[a-z_]+)`").FindAllStringSubmatch(section, -1) {
		documented[m[1]] = true
	}
	if !sameKeys(used, documented) {
		t.Errorf("playbook reads %v but spec section 1.5 documents %v", keysOf(used), keysOf(documented))
	}
	if strings.Contains(section, "target_group") || strings.Contains(section, "switch_agents") {
		t.Error("spec section 1.5 documents a variable the playbook does not read")
	}
	for _, dir := range []string{"../../contracts", "../../group_vars", "../../inventory.example.yml"} {
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			data, _ := os.ReadFile(path)
			if name.Match(data) {
				t.Errorf("%s names a pilot_migrate_* variable: these are per-run values, never inventory inputs", path)
			}
			return nil
		})
	}
}

func sameKeys(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func keysOf(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The helper does not import the coordinator (a durable transaction that is not modified here), so every fact
// it duplicates is locked equal to its source. Break any one and the matching assertion names it.
func TestWazuhManagerMigrateConstantsAgree(t *testing.T) {
	helper := readHotfixFile(t, migrateHelperPath)
	tx := readHotfixFile(t, wazuhTxPath)
	apply := readHotfixFile(t, migrateApplyPath)
	playbook := readHotfixFile(t, migratePlaybookPath)
	spec := readHotfixFile(t, migrateSpecPath)

	if got, want := pyConst(t, helper, "ROOT"), pyConst(t, tx, "ROOT"); got != want {
		t.Errorf("helper ROOT %s != coordinator ROOT %s", got, want)
	}
	if !strings.Contains(tx, "managed_root=Path('/opt/pilot/wazuh-docker')") || pyConst(t, helper, "COMPOSE_ROOT") != "Path('/opt/pilot/wazuh-docker')" {
		t.Error("the compose root the helper recreates is not the coordinator's managed root")
	}
	if got := pyConst(t, helper, "COORDINATOR"); got != "Path('/usr/local/sbin/pilot-wazuh-transaction')" || !strings.Contains(apply, "dest: /usr/local/sbin/pilot-wazuh-transaction") {
		t.Errorf("coordinator path: helper %s, apply playbook installs elsewhere", got)
	}
	if !strings.Contains(playbook, "dest: /usr/local/sbin/pilot-wazuh-transaction") {
		t.Error("the migration playbook installs the coordinator on the target somewhere other than where the apply playbook does")
	}
	if got := pyConst(t, helper, "PROJECT"); got != "'single-node'" {
		t.Errorf("compose project = %s: the three container names and the spec rows assume single-node", got)
	}
	for _, c := range []string{"manager", "indexer", "dashboard"} {
		if !strings.Contains(spec, "single-node-wazuh."+c+"-1") && !strings.Contains(spec, "single-node-wazuh.$c-1") {
			t.Errorf("the spec never names the %s container the helper manages", c)
		}
	}
	// The away marker: written by the helper, refused by the apply gate, required by C10, all the same path.
	away := "/var/backups/pilot/wazuh/migrated-away.json"
	if pyConst(t, helper, "AWAY") != "ROOT / 'migrated-away.json'" || !strings.Contains(apply, away) || !strings.Contains(spec, away) {
		t.Error("the migrated-away marker path differs between the helper, wazuh-manager-apply.yml and the spec")
	}
	// A host rsyslog reader is refused by tag; the tag is the one the reader's own tasks write.
	if tag := strings.Trim(pyConst(t, helper, "READER_TAG"), "'"); !strings.Contains(readHotfixFile(t, migrateAlertTasks), tag) {
		t.Errorf("READER_TAG %q does not appear in %s", tag, migrateAlertTasks)
	}
	if !strings.Contains(readHotfixFile(t, "../../docs/verification/wazuh-manager.md"), "/usr/share/wazuh-indexer/config/certs") ||
		strings.Trim(pyConst(t, helper, "INDEXER_CERTS"), "'") != "/usr/share/wazuh-indexer/config/certs/" {
		t.Error("the indexer certificate directory differs from the one wazuh-manager.md C13 reads")
	}
	// Capacity: the coordinator's formula, written once in the helper.
	if !strings.Contains(tx, "* 1.2 + 1024 ** 3") || pyConst(t, helper, "HEADROOM") != "1.2" || pyConst(t, helper, "FLOOR") != "1024 ** 3" {
		t.Error("the capacity rule differs from the coordinator's (size x 1.2 + 1 GiB)")
	}
	// Marker keys: every key a spec row reads is a key the helper writes.
	keys := regexp.MustCompile(`'([a-z_0-9]+)': (?:str|int|list)`).FindAllStringSubmatch(helper[strings.Index(helper, "RESULT_KEYS"):], -1)
	written := map[string]bool{}
	for _, k := range keys {
		written[k[1]] = true
	}
	for _, m := range regexp.MustCompile(`\\"([a-z_0-9]+)\\": \*`).FindAllStringSubmatch(spec, -1) {
		if m[1] != "count" && !written[m[1]] {
			t.Errorf("a spec row reads marker key %q that the helper never writes", m[1])
		}
	}
	// The native version is read with the coordinator's own pattern (the coordinator refuses that read while a
	// writer is active, and this run holds the writer until the end).
	const versionPattern = `^WAZUH_VERSION="v?(4\.14\.[0-9]+)"$`
	if !strings.Contains(tx, "r'"+versionPattern+"'") || !strings.Contains(helper, "r'"+versionPattern+"'") {
		t.Error("the native version pattern differs between the coordinator's manager-version and the helper's target-version")
	}
	// The SIEM alias carried to the target is the alias the apply playbook pins.
	if !strings.Contains(apply, "siem-log-server") || !strings.Contains(playbook, "siem-log-server") {
		t.Error("the siem-log-server alias differs between the apply playbook and the migration")
	}
}

type migratePlay struct {
	Name           string           `yaml:"name"`
	Hosts          string           `yaml:"hosts"`
	AnyErrorsFatal bool             `yaml:"any_errors_fatal"`
	Vars           map[string]any   `yaml:"vars"`
	PreTasks       []map[string]any `yaml:"pre_tasks"`
	Tasks          []map[string]any `yaml:"tasks"`
}

func migratePlays(t *testing.T) []migratePlay {
	t.Helper()
	var plays []migratePlay
	if err := yaml.Unmarshal([]byte(readHotfixFile(t, migratePlaybookPath)), &plays); err != nil {
		t.Fatal(err)
	}
	if len(plays) != 3 {
		t.Fatalf("plays = %d, want observe, move, agents", len(plays))
	}
	return plays
}

var migrateAction = regexp.MustCompile(`wazuh-manager-migrate\.py ([a-z-]+)`)

func migrateActions(t *testing.T, tasks []map[string]any) []string {
	t.Helper()
	var out []string
	for _, task := range tasks {
		if m := migrateAction.FindStringSubmatch(taskText(t, task)); m != nil {
			action := m[1]
			if action == "send" && strings.Contains(taskText(t, task), "--probe") {
				action = "send-probe"
			}
			out = append(out, action)
		}
	}
	return out
}

func migrateBlock(t *testing.T) map[string]any {
	t.Helper()
	for _, task := range migratePlays(t)[1].Tasks {
		if _, ok := task["block"]; ok {
			return task
		}
	}
	t.Fatal("the move play has no block")
	return nil
}

func asTasks(v any) []map[string]any {
	var out []map[string]any
	for _, item := range v.([]any) {
		out = append(out, item.(map[string]any))
	}
	return out
}

// The data is only safe if the steps run in this order: nothing is sent before the probe proved the channel,
// nothing is stopped before the images are on the target, nothing is restored before the staged bytes verify,
// the target runs and is verified before the source is retired, and retiring the source is last.
func TestWazuhManagerMigrateStepOrder(t *testing.T) {
	block := asTasks(migrateBlock(t)["block"])
	got := migrateActions(t, block)
	want := []string{"key-generate", "key-install", "send-probe", "pull-images", "stop-source", "source-facts", "backup",
		"send", "stage-verify", "restore", "start-target", "target-version", "observe-target", "write-result", "cleanup-staging", "finish-source", "clear-journal"}
	// write-result runs once per host, so collapse repeats before comparing.
	var collapsed []string
	for _, a := range got {
		if len(collapsed) == 0 || collapsed[len(collapsed)-1] != a {
			collapsed = append(collapsed, a)
		}
	}
	if !slices.Equal(collapsed, want) {
		t.Fatalf("block order\n got %v\nwant %v", collapsed, want)
	}
	// The cutover is recorded immediately after the source is retired, and only the cosmetic journal clearing
	// (which cannot fail the run) may follow it: anything that could fail after the cutover would run the rescue
	// for a migration that already happened.
	if n := len(block); block[n-2]["name"] != "Record that the cutover happened" || block[n-1]["failed_when"] != false ||
		!strings.Contains(taskText(t, block[n-1]), "clear-journal") {
		t.Errorf("after finish-source the block may only record the cutover and clear the journal without failing; ends with %q, %q",
			block[n-2]["name"], block[n-1]["name"])
	}
	// No action that starts a manager on the source exists outside the rescue, and nothing after finish-source
	// but the cutover record can fail the run into a rescue that would think the source is still untouched.
	text := readHotfixFile(t, migratePlaybookPath)
	if n := strings.Count(withoutYAMLComments(text), "resume-source"); n != 1 {
		t.Errorf("resume-source appears %d times; it may exist exactly once, in the rescue", n)
	}
}

func TestWazuhManagerMigrateRescueNeverRestartsASourceThatWasRetired(t *testing.T) {
	block := migrateBlock(t)
	rescue, always := asTasks(block["rescue"]), asTasks(block["always"])
	if len(rescue) == 0 || len(always) == 0 {
		t.Fatal("the move block lost its rescue or always section")
	}
	for _, section := range [][]map[string]any{rescue, always} {
		for _, task := range section {
			if !slices.Contains(taskTags(task), "always") {
				t.Errorf("%q is not tagged always: a --tags run would skip the recovery", task["name"])
			}
		}
	}
	got := migrateActions(t, rescue)
	if !slices.Equal(got, []string{"resume-source", "cleanup-target"}) {
		t.Errorf("rescue actions = %v, want resume-source then cleanup-target", got)
	}
	for _, task := range rescue {
		text := taskText(t, task)
		if strings.Contains(text, "resume-source") || strings.Contains(text, "cleanup-target") {
			if !strings.Contains(text, "migrate_cutover_done") {
				t.Errorf("%q does not check the cutover: it could undo a finished migration", task["name"])
			}
			if task["run_once"] != true || task["delegate_to"] == nil {
				t.Errorf("%q must be run_once and delegated so any_errors_fatal cannot leave it without a rescue", task["name"])
			}
			if task["failed_when"] != false {
				t.Errorf("%q must not fail the rescue itself: the final fail task reports the original failure", task["name"])
			}
		}
		for _, forbidden := range []string{"start-target", "finish-source", "restore ", "stop-source"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("the rescue runs %q", forbidden)
			}
		}
	}
	if rescue[len(rescue)-1]["ansible.builtin.fail"] == nil {
		t.Error("the rescue must end in fail so it can never turn a failed migration into a success")
	}
	if a := migrateActions(t, always); !slices.Equal(a, []string{"key-remove"}) {
		t.Errorf("always runs migration actions %v, want exactly key-remove", a)
	}
	var alwaysText string
	for _, task := range always {
		alwaysText += taskText(t, task)
	}
	if !strings.Contains(alwaysText, "writer-release") || !strings.Contains(alwaysText, "migrate_writer_claimed") {
		t.Error("the always section must release the writer on exactly the hosts that claimed it")
	}
}

// Section 4.3 and 4.4 shape for all three plays: a confirm gate, the environment cross-check and the prod
// attestation gate, each tagged always. (TestRegression_EveryApplyPlayHasAStageGate checks the same
// repo-wide; this names the play when one is lost.)
func TestWazuhManagerMigrateEveryPlayHasTheStageGates(t *testing.T) {
	for i, play := range migratePlays(t) {
		var gates []string
		for _, task := range append(append([]map[string]any{}, play.PreTasks...), play.Tasks...) {
			if _, ok := task["ansible.builtin.assert"]; ok {
				if !slices.Contains(taskTags(task), "always") {
					t.Errorf("play %d gate %q is not tagged always", i, task["name"])
				}
				gates = append(gates, taskText(t, task))
			}
		}
		joined := strings.Join(gates, "\n")
		for _, want := range []string{"confirm_staging", "group_names", "staging_attested_within_hours"} {
			if !strings.Contains(joined, want) {
				t.Errorf("play %d (%s) lacks the gate on %s", i, play.Name, want)
			}
		}
		for _, name := range []string{"stage", "confirm_staging", "confirm_prod", "staging_attested_within_hours"} {
			if _, ok := play.Vars[name]; !ok {
				t.Errorf("play %d does not default %s", i, name)
			}
		}
	}
}

// The agent switch runs after the cutover and may fail without touching the data, so it is its own play that
// does not stop on the first failing agent, and it reports the pending agents instead of hiding them.
func TestWazuhManagerMigrateAgentPlayKeepsGoingAndReports(t *testing.T) {
	agents := migratePlays(t)[2]
	if agents.AnyErrorsFatal {
		t.Error("one unreachable agent must not stop the switch of the others")
	}
	// An agent whose alias could not be moved fails the run even if it reconnects to the target by itself (a real
	// run with the agent unit masked reported success: the agent had read the new /etc/hosts and reconnected).
	var failTask map[string]any
	for _, task := range agents.Tasks {
		if task["ansible.builtin.fail"] != nil {
			failTask = task
		}
	}
	if failTask == nil || !strings.Contains(taskText(t, failTask), "migrate_unmoved_hosts") {
		t.Error("the final fail task no longer fails on agents whose alias could not be moved")
	}
	for _, want := range []string{"migrate_unmoved_hosts", "'failed', 'unreachable'", "wazuh-fim", "PILOT_MIGRATE_AGENT", "PILOT_MIGRATE_RESULT", "pending"} {
		if !strings.Contains(readHotfixFile(t, migratePlaybookPath), want) {
			t.Errorf("the agent play lost %q", want)
		}
	}
}

// The split-brain gate in wazuh-manager-apply.yml, behaviour: with the marker present the apply refuses, in
// every mode (plain, --check, --tags); without it the same tasks pass. A gate that was only ever seen to pass
// proves nothing (section 5.12).
func TestWazuhManagerApplyRefusesAMigratedAwayHost(t *testing.T) {
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("ansible-playbook is required in CI: %v", err)
		}
		t.Skip("ansible-playbook is not installed")
	}
	var plays []struct {
		PreTasks []map[string]any `yaml:"pre_tasks"`
	}
	if err := yaml.Unmarshal([]byte(readHotfixFile(t, migrateApplyPath)), &plays); err != nil {
		t.Fatal(err)
	}
	var gate []map[string]any
	for _, play := range plays {
		for _, task := range play.PreTasks {
			name, _ := task["name"].(string)
			if strings.Contains(name, "migrated-away marker") || strings.Contains(name, "was migrated to another host") {
				gate = append(gate, task)
			}
		}
	}
	if len(gate) != 2 {
		t.Fatalf("found %d migrated-away tasks in wazuh-manager-apply.yml pre_tasks, want the stat and the assert", len(gate))
	}
	for _, task := range gate {
		if !slices.Contains(taskTags(task), "always") {
			t.Errorf("%q is not tagged always: --tags would skip the split-brain gate", task["name"])
		}
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "migrated-away.json")
	body, err := yaml.Marshal(gate)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(body), "/var/backups/pilot/wazuh/migrated-away.json", marker)
	if text == string(body) {
		t.Fatal("the gate no longer reads /var/backups/pilot/wazuh/migrated-away.json")
	}
	var tasks []any
	if err := yaml.Unmarshal([]byte(text), &tasks); err != nil {
		t.Fatal(err)
	}
	playbook, err := yaml.Marshal([]map[string]any{{
		"hosts": "localhost", "connection": "local", "gather_facts": false,
		"tasks": append(tasks, map[string]any{"name": "reached the end", "ansible.builtin.debug": map[string]any{"msg": "GATE-PASSED"}, "tags": []string{"C3"}}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gate.yml")
	if err := os.WriteFile(path, playbook, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		cmd := exec.Command("ansible-playbook", append([]string{"-i", "localhost,", path}, args...)...)
		cmd.Env = append(os.Environ(), "ANSIBLE_HOME="+filepath.Join(dir, "home"), "ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "tmp"),
			"ANSIBLE_NOCOLOR=1", "ANSIBLE_HOST_KEY_CHECKING=False")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, args := range [][]string{nil, {"--check"}, {"--tags", "C3"}} {
		if out, err := run(args...); err != nil || !strings.Contains(out, "GATE-PASSED") {
			t.Errorf("no marker, args %v: the gate must pass: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(marker, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"--check"}, {"--tags", "C3"}} {
		out, err := run(args...)
		if err == nil || strings.Contains(out, "GATE-PASSED") {
			t.Errorf("marker present, args %v: the gate must refuse before anything else runs\n%s", args, out)
		}
		if !strings.Contains(out, "migrated-away.json") {
			t.Errorf("marker present, args %v: the refusal does not name the marker\n%s", args, out)
		}
	}
}
