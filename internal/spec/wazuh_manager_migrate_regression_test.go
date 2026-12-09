package spec

import (
	"fmt"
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
	// writer is active, and this run holds the writer until the end). The same read is used twice: target-version
	// after the move, and stop-source on the source, under the claim, to compare it with the confirmed version
	// before anything is changed.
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

// migrateInputGatePlayName is the controller-only play that gates the two host inputs. It is the first play of the
// playbook, runs in every mode and is the only play without the stage gates (everyApplyPlayStageGateAllowlist).
const migrateInputGatePlayName = "Wazuh manager migration — gate the host inputs (controller only, read-only)"

// migrateAllPlays is every play of the playbook, in order: the input gate, observe, move, agents.
func migrateAllPlays(t *testing.T) []migratePlay {
	t.Helper()
	var plays []migratePlay
	if err := yaml.Unmarshal([]byte(readHotfixFile(t, migratePlaybookPath)), &plays); err != nil {
		t.Fatal(err)
	}
	if len(plays) != 4 {
		t.Fatalf("plays = %d, want the input gate, observe, move, agents", len(plays))
	}
	if plays[0].Name != migrateInputGatePlayName {
		t.Fatalf("the first play is %q, want the input gate %q: nothing may run before the host inputs are checked", plays[0].Name, migrateInputGatePlayName)
	}
	return plays
}

// migratePlays is the three plays that act on hosts, in order: observe, move, agents. Each carries the stage gates.
func migratePlays(t *testing.T) []migratePlay {
	t.Helper()
	return migrateAllPlays(t)[1:]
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
	// Retiring the source is the cutover. After it the block may only record that the move finished (a fact only the
	// agent play's gate reads) and clear the journal: anything that could fail after the cutover would run the rescue for a
	// migration that already happened, and the journal clearing is bookkeeping, so a failure or an unreachable host there
	// must change nothing. ignore_unreachable alone is not enough (in an any_errors_fatal play an unreachable host still
	// ends the play and sends every host into the rescue; ansible-core 2.19.2, 2.20.1 and 2.22.1), so the task carries a
	// literal ignore_errors: true as well (a templated value is read differently by 2.19 and 2.22) and registers its
	// result for the always section's single judgement; failed_when: false would hide the return code that judgement reads.
	n := len(block)
	if n < 3 || !strings.Contains(taskText(t, block[n-3]), "finish-source") {
		t.Fatalf("the block must end finish-source, the move-finished record, clear-journal; it ends with %q", block[n-3]["name"])
	}
	record, clear := block[n-2], block[n-1]
	if _, ok := record["ansible.builtin.set_fact"]; !ok || !strings.Contains(taskText(t, record), "migrate_move_completed") || record["run_once"] != true {
		t.Errorf("after finish-source the block must first record migrate_move_completed with a run_once set_fact; got %q", record["name"])
	}
	if !slices.Equal(taskTags(record), taskTags(block[n-3])) {
		t.Errorf("the move-finished record is tagged %v, finish-source %v: a --tags run that does not retire the source must not record the move as finished", taskTags(record), taskTags(block[n-3]))
	}
	if !strings.Contains(taskText(t, clear), "clear-journal") || clear["ignore_errors"] != true || clear["ignore_unreachable"] != true ||
		clear["failed_when"] != nil || clear["register"] != "migrate_journal_cleared" {
		t.Errorf("clear-journal must carry the literal ignore_errors: true and ignore_unreachable: true, register migrate_journal_cleared and have no failed_when; got %v", clear)
	}
	journalRead := false
	for _, task := range asTasks(migrateBlock(t)["always"]) {
		journalRead = journalRead || strings.Contains(taskText(t, task), "migrate_journal_cleared")
	}
	if !journalRead {
		t.Error("nothing in the always section reads migrate_journal_cleared: a journal left behind would be reported as cleared")
	}
	// migrate_move_completed is set in exactly one place, after finish-source, reset by play B's Reset, and read only by
	// the agent play's gate: the rescue decides the cutover from the durable marker and never from this fact.
	plays := migratePlays(t)
	var setters, readers []string
	for i, play := range plays {
		for _, section := range [][]map[string]any{play.PreTasks, play.Tasks} {
			for _, task := range section {
				text := taskText(t, task)
				if !strings.Contains(text, "migrate_move_completed") {
					continue
				}
				if _, ok := task["block"]; ok {
					// a block task is judged through its children below
					text = ""
				}
				if text != "" {
					if _, isFact := task["ansible.builtin.set_fact"]; isFact {
						setters = append(setters, plays[i].Name+" / "+task["name"].(string))
					} else {
						readers = append(readers, plays[i].Name+" / "+task["name"].(string))
					}
				}
			}
		}
	}
	for _, task := range block {
		if strings.Contains(taskText(t, task), "migrate_move_completed") {
			setters = append(setters, "block / "+task["name"].(string))
		}
	}
	if len(setters) != 2 || len(readers) != 1 || !strings.Contains(readers[0], "Gate: the stack move finished in this run") {
		t.Errorf("migrate_move_completed: setters %v (want Play B's Reset and the record after finish-source), readers %v (want only the agent play's gate)", setters, readers)
	}
	for _, section := range []string{"rescue", "always"} {
		for _, task := range asTasks(migrateBlock(t)[section]) {
			if strings.Contains(taskText(t, task), "migrate_move_completed") {
				t.Errorf("the %s task %q reads migrate_move_completed: the rescue must read the durable marker, never a fact", section, task["name"])
			}
		}
	}
	// No action that starts a manager on the source exists outside the rescue.
	text := readHotfixFile(t, migratePlaybookPath)
	if n := strings.Count(withoutYAMLComments(text), "resume-source"); n != 1 {
		t.Errorf("resume-source appears %d times; it may exist exactly once, in the rescue", n)
	}
	if strings.Contains(withoutYAMLComments(text), "migrate_cutover_done") {
		t.Error("the playbook still keeps the cutover in a fact of this run; the rescue must read the migrated-away marker itself")
	}
}

// The rescue's structure (its behaviour is run for real in wazuh_manager_migrate_rescue_test.go): the target's
// containers are removed and proven gone before the source may start, the source is proven back before the
// target's data goes, the cutover is decided from the durable marker, and nothing can be undone by a rescue that
// failed to read it.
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
	if !slices.Equal(got, []string{"stop-target", "resume-source", "cleanup-target"}) {
		t.Errorf("rescue actions = %v, want stop-target, resume-source, cleanup-target (the source may only start after the target is proven down, and the target is only cleaned after the source is proven back)", got)
	}
	var stat map[string]any
	for _, task := range rescue {
		text := taskText(t, task)
		if strings.Contains(text, "migrated-away.json") {
			stat = task
		}
		if !strings.Contains(text, "stop-target") && !strings.Contains(text, "resume-source") && !strings.Contains(text, "cleanup-target") {
			continue
		}
		if !strings.Contains(text, "migrate_rescue_cutover == 'no'") {
			t.Errorf("%q does not require the durable cutover read to say no: it could undo a finished migration", task["name"])
		}
		if task["run_once"] != true || task["delegate_to"] == nil {
			t.Errorf("%q must be run_once and delegated so any_errors_fatal cannot leave it without a rescue", task["name"])
		}
		if task["ignore_errors"] != true || task["ignore_unreachable"] != true {
			t.Errorf("%q must neither fail nor abort the rescue (ignore_errors and ignore_unreachable): the judgement task reads its result", task["name"])
		}
		if task["failed_when"] != nil {
			t.Errorf("%q hides its return code with failed_when; the judgement reads rc", task["name"])
		}
		for _, forbidden := range []string{"start-target", "finish-source", "restore ", "stop-source"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("the rescue runs %q", forbidden)
			}
		}
	}
	if stat == nil || stat["ansible.builtin.stat"] == nil {
		t.Error("the rescue must read the migrated-away marker with a stat on the source")
	}
	if rescue[len(rescue)-1]["ansible.builtin.fail"] == nil {
		t.Error("the rescue must end in fail so it can never turn a failed migration into a success")
	}
	if a := migrateActions(t, always); !slices.Equal(a, []string{"key-remove"}) {
		t.Errorf("always runs migration actions %v, want exactly key-remove", a)
	}
	var release map[string]any
	for _, task := range always {
		if strings.Contains(taskText(t, task), "writer-release") {
			release = task
		}
	}
	if release == nil {
		t.Fatal("the always section must release the writer")
	}
	text := taskText(t, release)
	if !strings.Contains(text, "migrate_writer_claimed") || !strings.Contains(text, "migrate_release_decision") {
		t.Error("the release must run on exactly the hosts that claimed it, and after a rescue only when the recovery was proven")
	}
	// The decision is made once, by the run_once executor from its own facts. Reading migrate_in_rescue or
	// migrate_release_ok per host (hostvars[item]) lets a host dropped in the middle of the block keep the Reset
	// value false and be released although the rescue kept the claims (N1).
	if strings.Contains(text, "migrate_in_rescue") || strings.Contains(text, "migrate_release_ok") || strings.Contains(text, "hostvars[item].migrate_release") {
		t.Error("the release reads the rescue's facts per host; it must read the single decision migrate_release_decision")
	}
	var decision map[string]any
	for _, task := range always {
		if strings.Contains(taskText(t, task), "migrate_release_decision:") {
			decision = task
		}
	}
	if decision == nil || decision["run_once"] != true || !strings.Contains(taskText(t, decision), "migrate_in_rescue") || !strings.Contains(taskText(t, decision), "migrate_release_ok") {
		t.Fatalf("the always section must decide the release once, in a run_once set_fact that reads the rescue's facts: %v", decision)
	}
	for _, task := range always {
		if task["name"] == decision["name"] {
			break
		}
		if strings.Contains(taskText(t, task), "writer-release") || strings.Contains(taskText(t, task), "key-remove") {
			t.Errorf("%q runs before the release decision is made", task["name"])
		}
	}
	// Every bookkeeping task of the always section carries the literal ignore_errors: true next to ignore_unreachable.
	for _, task := range always {
		text := taskText(t, task)
		if (strings.Contains(text, "key-remove") || strings.Contains(text, "writer-release")) && (task["ignore_errors"] != true || task["ignore_unreachable"] != true || task["failed_when"] != nil) {
			t.Errorf("%q must carry the literal ignore_errors: true and ignore_unreachable: true and no failed_when", task["name"])
		}
	}
	if release["ignore_errors"] != true || release["ignore_unreachable"] != true {
		t.Error("a release that fails must not fail the play: after the cutover it is bookkeeping, and the last play reports it")
	}
}

// The cold backup's room is judged in the read-only observe play, where nothing has been stopped yet: a refusal after
// the source stack is down (where backup() used to be the first to notice) is downtime for nothing. The helper
// refuses an inspection without room too, so this gate is the visible second judgement; it must stay an always-tagged
// assert on the source that compares the free bytes the inspection reported with the bytes the backup needs.
func TestWazuhManagerMigrateObservePlayGatesTheBackupRoomBeforeAnyChange(t *testing.T) {
	observe := migratePlays(t)[0]
	var gate map[string]any
	for _, task := range append(append([]map[string]any{}, observe.PreTasks...), observe.Tasks...) {
		if text := taskText(t, task); strings.Contains(text, "root_free_bytes") && strings.Contains(text, "need_bytes") {
			if gate != nil {
				t.Fatalf("two tasks compare the free bytes with the bytes needed: %q and %q", gate["name"], task["name"])
			}
			gate = task
		}
	}
	if gate == nil {
		t.Fatal("the observe play has no gate comparing root_free_bytes with need_bytes; the room would first be judged after the source stopped")
	}
	if _, ok := gate["ansible.builtin.assert"]; !ok {
		t.Errorf("%q must be an assert (a fail-closed gate), not another module", gate["name"])
	}
	if !strings.Contains(taskText(t, gate), "root_free_bytes | int >= migrate_info.need_bytes | int") {
		t.Errorf("%q must require the free bytes to cover the bytes needed, as integers", gate["name"])
	}
	if !slices.Contains(taskTags(gate), "always") {
		t.Errorf("%q must be tagged always: --tags would otherwise skip the gate and the move would run", gate["name"])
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

// ---- the host inputs of the playbook (make playbook-lint, and a run that lacks -e)

// migrateRepoRoot is the repository root: the directory make playbook-lint runs ansible-playbook from.
const migrateRepoRoot = "../.."

// migratePlaybooksWithHostInputs are every playbook whose `hosts:` is built from pilot_migrate_source or
// pilot_migrate_target. Each must pass --syntax-check with no -e at all: the migration playbook is an
// ordinary playbooks/apply/*.yml for make playbook-lint, which is blocking, and the chain and the after-fixture
// are what `vm-target topology test` runs (its L1 is the same syntax check).
var migratePlaybooksWithHostInputs = []string{
	migratePlaybookPath,
	"../../playbooks/test/wazuh-manager-migrate-chain.yml",
	"../../playbooks/test/fixtures/wazuh-manager-migrate-after.yml",
}

func migrateAnsiblePlaybook(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("ansible-playbook")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("ansible-playbook is required in CI: %v", err)
		}
		t.Skip("ansible-playbook is not installed")
	}
	return path
}

// migrateRunAnsible runs ansible-playbook from the repository root (so ansible.cfg applies, as in make) and
// returns the combined output and the exit status (-1 when it did not run at all).
func migrateRunAnsible(t *testing.T, args ...string) (string, int) {
	t.Helper()
	root, err := filepath.Abs(migrateRepoRoot)
	if err != nil {
		t.Fatal(err)
	}
	// Playbook arguments are relative to the test's package directory: make them absolute, then run from the root.
	abs := make([]string, len(args))
	for i, a := range args {
		abs[i] = a
		if strings.HasSuffix(a, ".yml") && strings.HasPrefix(a, "../") {
			if p, perr := filepath.Abs(a); perr == nil && !strings.HasSuffix(a, "inventory.yml") {
				abs[i] = p
			}
		}
	}
	cmd := exec.Command(migrateAnsiblePlaybook(t), abs...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCAL_TEMP="+t.TempDir(), "ANSIBLE_HOST_KEY_CHECKING=False")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return string(out), exit.ExitCode()
	}
	t.Fatalf("ansible-playbook did not run: %v", err)
	return "", -1
}

// `make playbook-lint` runs `ansible-playbook --syntax-check` over every playbooks/apply/*.yml with no -e, and
// the playbooks' `hosts:` are templated from the two inputs. Without a default for them the check failed with
// "'pilot_migrate_source' is undefined" (rc 4), which the hotfix's first runs worked around with --skip-lint.
func TestWazuhManagerMigrateSyntaxChecksWithoutExtraVars(t *testing.T) {
	migrateAnsiblePlaybook(t)
	for _, playbook := range migratePlaybooksWithHostInputs {
		out, rc := migrateRunAnsible(t, "--syntax-check", playbook)
		if rc != 0 {
			t.Errorf("ansible-playbook --syntax-check %s (no -e) = %d, want 0:\n%s", filepath.Base(playbook), rc, out)
		}
	}
}

// migrateInputInventory is a synthetic inventory shaped like the one the playbook's own gates ask for: one
// wazuh-manager that is the source, a docker host as the target, one agent. Every host is local, and nothing
// below runs a task on any of them.
const migrateInputInventory = `all:
  hosts:
    localhost: {ansible_connection: local}
    src-a: {ansible_connection: local}
    tgt-b: {ansible_connection: local}
    agent-c: {ansible_connection: local}
  children:
    wazuh-manager: {hosts: {src-a: {}}}
    docker: {hosts: {src-a: {}, tgt-b: {}}}
    wazuh-fim: {hosts: {agent-c: {}}}
`

func migrateWriteInventory(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inventory.yml")
	if err := os.WriteFile(path, []byte(migrateInputInventory), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// migrateListedHosts reads `ansible-playbook --list-hosts`: for each play, in order, the hosts it would run on.
func migrateListedHosts(out string) [][]string {
	var plays [][]string
	inHosts := false
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "play #"):
			plays = append(plays, nil)
			inHosts = false
		case strings.HasPrefix(trimmed, "hosts ("):
			inHosts = true
		case inHosts && trimmed != "" && len(plays) > 0:
			plays[len(plays)-1] = append(plays[len(plays)-1], trimmed)
		case trimmed == "":
			inHosts = false
		}
	}
	for _, hosts := range plays {
		sort.Strings(hosts)
	}
	return plays
}

// The input gate, behaviour (section 5.12: a gate that was only ever seen to pass proves nothing). Every input the
// plays' `hosts:` could not safely take is refused by the gate before the first host play starts, with the gate's
// own message and ansible's failure status (2): not a syntax error (4), and above all not "no hosts matched" with
// status 0, which is what the `!all` default would be without it. The same inputs that pass select exactly the
// source and the target (and the agents in the last play).
func TestWazuhManagerMigrateHostInputGate(t *testing.T) {
	migrateAnsiblePlaybook(t)
	inventory := migrateWriteInventory(t)
	const gateTask = "Gate: pilot_migrate_source and pilot_migrate_target name two different inventory hosts"
	const firstHostPlay = "PLAY [Wazuh manager migration — observe both hosts"
	vars := func(source, target string) []string {
		var args []string
		if source != "" {
			args = append(args, "-e", "pilot_migrate_source="+source)
		}
		if target != "" {
			args = append(args, "-e", "pilot_migrate_target="+target)
		}
		return args
	}
	refused := map[string][]string{
		"neither variable":                vars("", ""),
		"only the source":                 vars("src-a", ""),
		"only the target":                 vars("", "tgt-b"),
		"all as the source":               vars("all", "tgt-b"),
		"a group as the target":           vars("src-a", "docker"),
		"the manager group as the source": vars("wazuh-manager", "tgt-b"),
		"the same host twice":             vars("src-a", "src-a"),
		"a host the inventory lacks":      vars("src-a", "elsewhere"),
		"a pattern with a comma":          vars("src-a,tgt-b", "tgt-b"),
		"a wildcard":                      vars("src-*", "tgt-b"),
		"a negation":                      vars("src-a", "!tgt-b"),
		"an empty source":                 {"-e", "pilot_migrate_source=", "-e", "pilot_migrate_target=tgt-b"},
	}
	for name, args := range refused {
		out, rc := migrateRunAnsible(t, append([]string{"-i", inventory, migratePlaybookPath}, args...)...)
		if rc != 2 {
			t.Errorf("%s: ansible-playbook exited %d, want 2 (a failed gate; 0 would be \"no hosts matched\", 4 a syntax error):\n%s", name, rc, out)
		}
		if !strings.Contains(out, gateTask) || !strings.Contains(out, "Pass -e pilot_migrate_source=<host>") {
			t.Errorf("%s: the refusal is not the input gate's:\n%s", name, out)
		}
		if strings.Contains(out, firstHostPlay) || strings.Contains(out, "skipping: no hosts matched") {
			t.Errorf("%s: a host play started or matched nothing after the gate:\n%s", name, out)
		}
	}

	// The same gate, accepting: with both inputs valid it passes (--limit localhost keeps every host play out of
	// the run, so only the controller-only gate runs) and the plays select exactly the two hosts and the agents.
	out, rc := migrateRunAnsible(t, append([]string{"-i", inventory, migratePlaybookPath, "--limit", "localhost"}, vars("src-a", "tgt-b")...)...)
	if rc != 0 || !strings.Contains(out, gateTask) || !strings.Contains(out, "ok=1") || strings.Contains(out, "FAILED") {
		t.Errorf("valid inputs: the gate must pass (rc %d):\n%s", rc, out)
	}
	out, rc = migrateRunAnsible(t, append([]string{"-i", inventory, migratePlaybookPath, "--list-hosts"}, vars("src-a", "tgt-b")...)...)
	if rc != 0 {
		t.Fatalf("--list-hosts with valid inputs = %d:\n%s", rc, out)
	}
	want := [][]string{{"localhost"}, {"src-a", "tgt-b"}, {"src-a", "tgt-b"}, {"agent-c", "src-a", "tgt-b"}}
	got := migrateListedHosts(out)
	if len(got) != len(want) {
		t.Fatalf("plays listed = %v, want %v:\n%s", got, want, out)
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("play %d would run on %v, want %v", i+1, got[i], want[i])
		}
	}
	// Without the inputs the host plays select nobody (the default is the pattern that matches no host), so nothing
	// can be mutated by a run that gets past a lost gate: the three plays after the gate list no host.
	out, rc = migrateRunAnsible(t, "-i", inventory, migratePlaybookPath, "--list-hosts")
	if rc != 0 {
		t.Fatalf("--list-hosts with no inputs = %d:\n%s", rc, out)
	}
	if got := migrateListedHosts(out); len(got) != 4 || len(got[1])+len(got[2])+len(got[3]) != 0 {
		t.Errorf("without inputs the host plays would run on %v, want no host in the three plays after the gate", got)
	}
}

// The gate is the first play, controller-only and read-only, and the only play without the stage gates; it has to
// stay in everyApplyPlayStageGateAllowlist for the repo-wide lint, and nothing in it may mutate anything.
func TestWazuhManagerMigrateInputGatePlayIsReadOnlyAndAllowlisted(t *testing.T) {
	gate := migrateAllPlays(t)[0]
	if gate.Hosts != "localhost" {
		t.Errorf("the input gate runs on %q, want the controller only (localhost)", gate.Hosts)
	}
	raw := readHotfixFile(t, migratePlaybookPath)
	if !strings.Contains(raw, "gather_facts: false\n  become: false\n  tasks:\n    - name: \"Gate: pilot_migrate_source") {
		t.Error("the input gate must not gather facts or escalate")
	}
	if len(gate.PreTasks) != 0 || len(gate.Tasks) != 1 {
		t.Fatalf("the input gate has %d pre_tasks and %d tasks, want exactly one assert", len(gate.PreTasks), len(gate.Tasks))
	}
	task := gate.Tasks[0]
	if task["ansible.builtin.assert"] == nil || !slices.Contains(taskTags(task), "always") {
		t.Errorf("the input gate's only task must be an assert tagged always: %v", task)
	}
	text := taskText(t, task)
	for _, want := range []string{"is defined", "is string", "is match(", "in hostvars", "not in groups", "!="} {
		if !strings.Contains(text, want) {
			t.Errorf("the input gate lost its check %q", want)
		}
	}
	key := migratePlaybookPathRel + "|" + migrateInputGatePlayName
	if _, ok := everyApplyPlayStageGateAllowlist[key]; !ok {
		t.Errorf("the input gate play is not in everyApplyPlayStageGateAllowlist under %q", key)
	}
	for _, play := range migratePlays(t) {
		if _, ok := everyApplyPlayStageGateAllowlist[migratePlaybookPathRel+"|"+play.Name]; ok {
			t.Errorf("play %q acts on hosts and must carry the stage gates, not an allowlist entry", play.Name)
		}
		if !strings.Contains(play.Hosts, "default('!all')") {
			t.Errorf("play %q hosts %q lacks the `!all` default that keeps --syntax-check working", play.Name, play.Hosts)
		}
	}
}

const migratePlaybookPathRel = "playbooks/apply/wazuh-manager-migrate-hotfix.yml"

// The operator's command reads the playbook's one-line reports (PILOT_MIGRATE_RESCUE, PILOT_MIGRATE_CLEANUP, ...) by
// counting every occurrence of the marker name against the occurrences that have the full shape; any other occurrence
// (a failure message that says "read PILOT_MIGRATE_RESCUE") makes the count differ, and the command then calls the
// report unreadable and says "unknown" in exactly the run where the report matters. So a marker name appears in the
// playbook's printed text only at the start of the marker's own line.
func TestRegression_WazuhManagerMigrateMarkerNamesAppearOnlyInTheMarkerLines(t *testing.T) {
	var raw any
	if err := yaml.Unmarshal([]byte(readHotfixFile(t, migratePlaybookPath)), &raw); err != nil {
		t.Fatal(err)
	}
	marker := regexp.MustCompile(`PILOT_MIGRATE_[A-Z]+`)
	lineStart := regexp.MustCompile(`^\s*PILOT_MIGRATE_[A-Z]+( |$)`)
	var markers, strays int
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch x := v.(type) {
		case string:
			found := marker.FindAllString(x, -1)
			if len(found) == 0 {
				return
			}
			if len(found) == 1 && lineStart.MatchString(x) {
				markers++
				return
			}
			strays++
			t.Errorf("%s prints a marker name outside a marker line: %q", path, x)
		case map[string]any:
			for k, e := range x {
				walk(e, path+"/"+k)
			}
		case []any:
			for i, e := range x {
				walk(e, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
	walk(raw, "")
	if markers < 6 || strays != 0 {
		t.Errorf("found %d marker lines and %d stray mentions (want at least the six marker lines and no stray)", markers, strays)
	}
}
