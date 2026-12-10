package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Behaviour of the migration playbook's rescue and always sections (class
// migration-recovery-acts-on-plan-not-durable-state). The production tasks are taken out of the real playbook
// and run by a real ansible-playbook against two local hosts, with the helper and the coordinator replaced by
// fakes that log every action and answer from a scenario file. The only thing a scenario controls is what the
// helpers answer, whether a host holds its writer claim, and whether the migrated-away marker exists: every
// decision under test is the playbook's own.

const (
	rescueSource = "src-a"
	rescueTarget = "tgt-b"
	rescueMarker = "/var/backups/pilot/wazuh/migrated-away.json"
)

// Defaults of the fake helper: the answer a healthy helper gives for each action the rescue and always sections run.
var rescueHelperDefaults = map[string]rescueAnswer{
	"stop-target":    {RC: 0, Out: `{"remaining": [], "stopped": true}`},
	"resume-source":  {RC: 0, Out: `{"policies": {"manager": "always"}, "verified": true}`},
	"cleanup-target": {RC: 0, Out: `{"changed": true}`},
	"key-remove":     {RC: 0, Out: `{"changed": false}`},
}

type rescueAnswer struct {
	RC  int    `json:"rc"`
	Out string `json:"out"`
}

type rescueScenario struct {
	// Helper overrides the fake helper's answer for an action.
	Helper map[string]rescueAnswer `json:"helper"`
	// ReleaseRC is the return code of the n-th writer-release call (default 0).
	ReleaseRC []int `json:"release_rc"`
	// CoordinatorRC makes the fake coordinator fail an action other than a release with that return code (for
	// example the agent's writer-claim or agent-start-budget-ensure).
	CoordinatorRC map[string]int `json:"coordinator_rc"`
	// ClaimRefused makes the fake coordinator refuse the writer-claim on a host with that typed answer (the helper's
	// own shape: rc 1 and {"error": ..., "error_kind": "refused"}); the other hosts keep a real claim file.
	ClaimRefused map[string]string `json:"claim_refused"`
	// Marker: "exists", "absent" or "unreadable" (the marker's parent is a regular file: stat fails with ENOTDIR).
	Marker string `json:"-"`
	// Claimed says per host whether it holds the writer claim this run took (default true).
	Claimed map[string]bool `json:"-"`
	// BlockFails makes the block fail (the rescue runs); otherwise the block succeeds.
	BlockFails bool `json:"-"`
	// Tasks are production tasks put at the start of the block (before the injected failure, or before the success
	// record), so a scenario can run the real task and let the fake helper answer it.
	Tasks []any `json:"-"`
	// RealClaims runs the claim through the production claim, record and fail tasks (put into Tasks by the scenario)
	// instead of seeding migrate_writer_claimed, and gives every host its own claim file: the fake coordinator creates
	// it on a writer-claim and removes it on a writer-release, so what a host still holds at the end is visible.
	RealClaims bool `json:"-"`
	// Confirmed is passed as -e pilot_migrate_confirmed_version (empty: not passed, as a run that does not come through
	// pilot hotfix); ObservedVersion and Images are the source's migrate_version and migrate_info.images that Play A would
	// have recorded.
	Confirmed       string `json:"-"`
	ObservedVersion string `json:"-"`
	Images          string `json:"-"`
}

type rescueRun struct {
	Out    string
	RC     int
	Events []string
	// Argv is the arguments (after the script name) of every call of the fake helper, in order.
	Argv   [][]string
	Marker map[string]string
	// HostEvents is "<host> <action>" for every coordinator call, and Claims the hosts whose claim file is still
	// there at the end (both only in a RealClaims scenario).
	HostEvents []string
	Claims     []string
}

const rescueHelperSource = `import json, sys
scn = json.load(open(%s))
action = sys.argv[1]
with open(%s, 'a') as log:
    log.write(action + '\n')
    with open(log.name + '.argv', 'a') as argv_log:
        argv_log.write(json.dumps(sys.argv[1:]) + '\n')
spec = (scn.get('helper') or {}).get(action) or %s.get(action) or {'rc': 0, 'out': '{}'}
print(spec['out'])
sys.exit(spec['rc'])
`

const rescueCoordinatorSource = `import json, os, sys
scn = json.load(open(%s))
action = sys.argv[1]
with open(%s, 'a') as log:
    log.write(action + '\n')
counter = %s
n = int(open(counter).read()) if os.path.exists(counter) else 0
open(counter, 'w').write(str(n + 1))
host, claims = os.environ.get('PILOT_FAKE_HOST'), os.environ.get('PILOT_FAKE_CLAIMS')
if host and claims:
    with open(log.name + '.hosts', 'a') as hosts_log:
        hosts_log.write(host + ' ' + action + '\n')
    claim_file = os.path.join(claims, host)
    if action == 'writer-claim':
        refused = (scn.get('claim_refused') or {}).get(host)
        if refused:
            print(json.dumps({'error': refused, 'error_kind': 'refused'}))
            sys.exit(1)
        open(claim_file, 'w').write(sys.argv[sys.argv.index('--owner') + 1])
        print(json.dumps({'owner': 'x', 'component': 'central', 'mode': 'apply'}))
        sys.exit(0)
    if action == 'writer-release' and os.path.exists(claim_file):
        os.remove(claim_file)
failing = (scn.get('coordinator_rc') or {}).get(action)
if failing:
    print('{}')
    sys.exit(failing)
codes = scn.get('release_rc') or []
rc = codes[n] if n < len(codes) else 0
print(json.dumps({'released': rc == 0}))
sys.exit(rc)
`

// rescueTasks returns the production tasks of the move block's section, with the marker path swapped for the
// scenario's path.
func rescueSection(t *testing.T, section, markerPath string) []any {
	t.Helper()
	body, err := yaml.Marshal(migrateBlock(t)[section])
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(body), rescueMarker, markerPath)
	if !strings.Contains(string(body), rescueMarker) && section == "rescue" {
		t.Fatal("the rescue no longer reads " + rescueMarker)
	}
	var tasks []any
	if err := yaml.Unmarshal([]byte(text), &tasks); err != nil {
		t.Fatal(err)
	}
	return tasks
}

func rescuePlayTask(t *testing.T, play migratePlay, name string, pre bool) any {
	t.Helper()
	tasks := play.Tasks
	if pre {
		tasks = play.PreTasks
	}
	for _, task := range tasks {
		if n, _ := task["name"].(string); strings.HasPrefix(n, name) {
			return task
		}
	}
	t.Fatalf("the playbook has no task starting %q", name)
	return nil
}

func runRescueScenario(t *testing.T, sc rescueScenario) rescueRun {
	t.Helper()
	migrateAnsiblePlaybook(t)
	dir := t.TempDir()
	files := filepath.Join(dir, "files")
	if err := os.MkdirAll(files, 0o755); err != nil {
		t.Fatal(err)
	}
	log, scenarioPath, counter := filepath.Join(dir, "events.log"), filepath.Join(dir, "scenario.json"), filepath.Join(dir, "release.count")
	argvLog := log + ".argv"
	defaults, _ := json.Marshal(rescueHelperDefaults)
	write := func(path, text string) {
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	body, _ := json.Marshal(sc)
	write(scenarioPath, string(body))
	write(filepath.Join(files, "wazuh-manager-migrate.py"),
		fmt.Sprintf(rescueHelperSource, pyQuote(scenarioPath), pyQuote(log), string(defaults)))
	write(filepath.Join(files, "wazuh-transaction.py"),
		fmt.Sprintf(rescueCoordinatorSource, pyQuote(scenarioPath), pyQuote(log), pyQuote(counter)))

	markerPath := filepath.Join(dir, "state", "migrated-away.json")
	if err := os.MkdirAll(filepath.Dir(markerPath), 0o755); err != nil {
		t.Fatal(err)
	}
	switch sc.Marker {
	case "exists":
		write(markerPath, "{}\n")
	case "unreadable":
		markerPath = filepath.Join(dir, "afile", "migrated-away.json")
		write(filepath.Join(dir, "afile"), "not a directory\n")
	}

	plays := migratePlays(t)
	reset := rescuePlayTask(t, plays[1], "Reset this run's state", true)
	claimed := func(host string) bool {
		if v, ok := sc.Claimed[host]; ok {
			return v
		}
		return true
	}
	claimsDir := filepath.Join(dir, "claims")
	if err := os.MkdirAll(claimsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	block := append([]any{}, sc.Tasks...)
	if sc.BlockFails {
		block = append(block, map[string]any{"name": "the injected failure", "ansible.builtin.fail": map[string]any{"msg": "injected"}, "tags": []string{"always"}})
	} else {
		// A block that succeeds ends with the production journal clearing, exactly as the real block does: without it
		// the always section would (rightly) report a journal that nothing cleared.
		block = append(block, map[string]any{"name": "the block succeeds", "ansible.builtin.debug": map[string]any{"msg": "block ok"}, "tags": []string{"always"}},
			bkTask(t, "Clear this run's journal on both hosts"))
	}
	moveTasks := []any{
		map[string]any{"name": "the owner", "ansible.builtin.set_fact": map[string]any{"migrate_owner_uuid": map[string]any{"stdout": "0123456789abcdef0123456789abcdef"}}},
		reset,
	}
	if !sc.RealClaims {
		moveTasks = append(moveTasks, map[string]any{"name": "the scenario's claims", "ansible.builtin.set_fact": map[string]any{"migrate_writer_claimed": "{{ scenario_claimed | bool }}"}})
	}
	moveTasks = append(moveTasks, map[string]any{
		"name":   "the move block",
		"block":  block,
		"rescue": rescueSection(t, "rescue", markerPath),
		"always": rescueSection(t, "always", markerPath),
	})
	agentTail := []any{rescuePlayTask(t, plays[2], "Fail the run when an agent could not be moved", false)}
	move := map[string]any{"name": "move", "hosts": rescueSource + "," + rescueTarget, "gather_facts": false, "become": false, "any_errors_fatal": true,
		"vars": map[string]any{"pilot_migrate_source": rescueSource, "pilot_migrate_target": rescueTarget}, "tasks": moveTasks}
	if sc.RealClaims {
		// The two hosts are the same machine here; the fake coordinator tells them apart by this environment. A release is
		// run once and delegated to each host in turn: the host it acts on is the loop item, not the host it runs for.
		move["environment"] = map[string]any{"PILOT_FAKE_HOST": "{{ item if item is defined else inventory_hostname }}", "PILOT_FAKE_CLAIMS": claimsDir}
	}
	playbook, err := yaml.Marshal([]map[string]any{
		move,
		{"name": "agents", "hosts": rescueSource + "," + rescueTarget, "gather_facts": false, "become": false, "any_errors_fatal": false,
			"vars": map[string]any{"pilot_migrate_source": rescueSource, "pilot_migrate_target": rescueTarget}, "tasks": agentTail},
	})
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "play.yml"), string(playbook))
	sourceVars := map[string]any{"ansible_connection": "local", "ansible_python_interpreter": "{{ ansible_playbook_python }}", "scenario_claimed": claimed(rescueSource)}
	if sc.Images != "" || sc.ObservedVersion != "" {
		sourceVars["migrate_info"] = map[string]any{"images": sc.Images}
		sourceVars["migrate_version"] = sc.ObservedVersion
	}
	inventory := map[string]any{"all": map[string]any{"hosts": map[string]any{
		rescueSource: sourceVars,
		rescueTarget: map[string]any{"ansible_connection": "local", "ansible_python_interpreter": "{{ ansible_playbook_python }}", "scenario_claimed": claimed(rescueTarget)},
	}}}
	inv, _ := yaml.Marshal(inventory)
	write(filepath.Join(dir, "inventory.yml"), string(inv))
	write(filepath.Join(dir, "ansible.cfg"), "[defaults]\nhost_key_checking = False\ngathering = explicit\ninterpreter_python = auto_silent\nlocalhost_warning = False\n")

	args := []string{"-i", filepath.Join(dir, "inventory.yml"), filepath.Join(dir, "play.yml")}
	if sc.Confirmed != "" {
		args = append(args, "-e", "pilot_migrate_confirmed_version="+sc.Confirmed)
	}
	cmd := exec.Command("ansible-playbook", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "ANSIBLE_CONFIG="+filepath.Join(dir, "ansible.cfg"), "ANSIBLE_HOME="+filepath.Join(dir, "home"),
		"ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "tmp"), "ANSIBLE_NOCOLOR=1", "ANSIBLE_FORCE_COLOR=0")
	out, err := cmd.CombinedOutput()
	run := rescueRun{Out: string(out)}
	if exit, ok := err.(*exec.ExitError); ok {
		run.RC = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("ansible-playbook did not run: %v\n%s", err, out)
	}
	if raw, err := os.ReadFile(log); err == nil {
		run.Events = strings.Fields(string(raw))
	}
	if raw, err := os.ReadFile(argvLog); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var one []string
			if err := json.Unmarshal([]byte(line), &one); err != nil {
				t.Fatalf("the fake helper wrote an argv line that is not JSON: %q", line)
			}
			run.Argv = append(run.Argv, one)
		}
	}
	if raw, err := os.ReadFile(log + ".hosts"); err == nil {
		run.HostEvents = strings.Split(strings.TrimSpace(string(raw)), "\n")
	}
	if left, err := os.ReadDir(claimsDir); err == nil {
		for _, e := range left {
			run.Claims = append(run.Claims, e.Name())
		}
	}
	if m := regexp.MustCompile(`PILOT_MIGRATE_RESCUE ([^"\\]*)`).FindStringSubmatch(run.Out); m != nil {
		run.Marker = map[string]string{}
		for _, field := range strings.Fields(m[1]) {
			if k, v, ok := strings.Cut(field, "="); ok {
				run.Marker[k] = v
			}
		}
	}
	return run
}

func pyQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (r rescueRun) index(event string) int { return slices.Index(r.Events, event) }
func (r rescueRun) count(event string) int {
	n := 0
	for _, e := range r.Events {
		if e == event {
			n++
		}
	}
	return n
}

func (r rescueRun) mustMarker(t *testing.T) map[string]string {
	t.Helper()
	if r.Marker == nil {
		t.Fatalf("the rescue printed no PILOT_MIGRATE_RESCUE line:\n%s", r.Out)
	}
	return r.Marker
}

func wantMarker(t *testing.T, r rescueRun, want map[string]string) {
	t.Helper()
	got := r.mustMarker(t)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("PILOT_MIGRATE_RESCUE %s=%q, want %q (all: %v)\n%s", k, got[k], v, got, r.Out)
		}
	}
}

// Before the cutover: the target's containers are removed and proven gone, then the source is restarted and
// proven, then the target is cleaned, and only then are the claims released. The order is what keeps two managers
// from running on one set of agents: the old rescue restarted the source first.
func TestRegression_WazuhManagerMigrateRescueRecoversInTheOnlySafeOrder(t *testing.T) {
	r := runRescueScenario(t, rescueScenario{Marker: "absent", BlockFails: true})
	if r.RC != 2 {
		t.Fatalf("a failed move must fail the run (rc 2), got %d:\n%s", r.RC, r.Out)
	}
	wantMarker(t, r, map[string]string{"cutover": "no", "target_stopped": "yes", "source_resumed": "yes", "target_cleaned": "yes", "claims_kept": "no"})
	order := []string{"stop-target", "resume-source", "cleanup-target"}
	for i, a := range order {
		if r.count(a) != 1 {
			t.Fatalf("%s ran %d times, want 1: %v", a, r.count(a), r.Events)
		}
		if i > 0 && r.index(order[i-1]) > r.index(a) {
			t.Errorf("%s ran before %s: %v", a, order[i-1], r.Events)
		}
	}
	// Both claims are released, after every recovery step and after the key was removed.
	if r.count("writer-release") != 2 || r.index("writer-release") < r.index("cleanup-target") {
		t.Errorf("claims released %d times, first at %d, cleanup at %d: %v", r.count("writer-release"), r.index("writer-release"), r.index("cleanup-target"), r.Events)
	}
	if r.count("key-remove") != 2 {
		t.Errorf("key-remove ran %d times, want once per host: %v", r.count("key-remove"), r.Events)
	}
}

// The cutover is the marker on the source, read when the rescue runs; a fact this run remembers is not consulted.
func TestRegression_WazuhManagerMigrateRescueNeverUndoesAFinishedCutover(t *testing.T) {
	r := runRescueScenario(t, rescueScenario{Marker: "exists", BlockFails: true})
	if r.RC != 2 {
		t.Fatalf("rc = %d, want 2:\n%s", r.RC, r.Out)
	}
	wantMarker(t, r, map[string]string{"cutover": "yes", "target_stopped": "na", "source_resumed": "na", "target_cleaned": "na", "claims_kept": "no"})
	for _, a := range []string{"stop-target", "resume-source", "cleanup-target"} {
		if r.count(a) != 0 {
			t.Errorf("%s ran after the cutover: %v", a, r.Events)
		}
	}
	if r.count("writer-release") != 2 {
		t.Errorf("the claims must be released after a finished cutover: %v", r.Events)
	}
	// The passing twin of the test above: the very same failure without the marker recovers.
	twin := runRescueScenario(t, rescueScenario{Marker: "absent", BlockFails: true})
	if twin.count("resume-source") != 1 {
		t.Errorf("without the marker the rescue must restart the source: %v", twin.Events)
	}
}

// A marker that cannot be read is neither yes nor no: nothing is started or removed, and the claims stay.
func TestRegression_WazuhManagerMigrateRescueDoesNothingWhenTheCutoverIsUnknown(t *testing.T) {
	r := runRescueScenario(t, rescueScenario{Marker: "unreadable", BlockFails: true})
	if r.RC != 2 {
		t.Fatalf("rc = %d, want 2:\n%s", r.RC, r.Out)
	}
	wantMarker(t, r, map[string]string{"cutover": "unknown", "claims_kept": "yes"})
	for _, a := range []string{"stop-target", "resume-source", "cleanup-target", "writer-release"} {
		if r.count(a) != 0 {
			t.Errorf("%s ran although the cutover is unknown: %v", a, r.Events)
		}
	}
	if r.count("key-remove") != 2 {
		t.Errorf("the temporary key must still be removed on both hosts: %v", r.Events)
	}
}

// Each recovery step is judged from its return code and the helper's own answer. A step that fails, or exits 0
// without the answer that proves it, stops everything after it and keeps the claims. Every case has the healthy
// run above as its passing twin.
func TestRegression_WazuhManagerMigrateRescueStopsAtTheFirstUnprovenStep(t *testing.T) {
	cases := []struct {
		name     string
		helper   map[string]rescueAnswer
		marker   map[string]string
		absent   []string
		claimsOn bool
	}{
		{"the target's containers cannot be removed", map[string]rescueAnswer{"stop-target": {RC: 1, Out: `{"error": "refused"}`}},
			map[string]string{"target_stopped": "no", "source_resumed": "no", "target_cleaned": "no"}, []string{"resume-source", "cleanup-target"}, true},
		{"stop-target exits 0 without proving it", map[string]rescueAnswer{"stop-target": {RC: 0, Out: `{}`}},
			map[string]string{"target_stopped": "no", "source_resumed": "no"}, []string{"resume-source", "cleanup-target"}, true},
		{"the source cannot be restarted", map[string]rescueAnswer{"resume-source": {RC: 1, Out: `{"error": "refused"}`}},
			map[string]string{"target_stopped": "yes", "source_resumed": "no", "target_cleaned": "no"}, []string{"cleanup-target"}, true},
		{"resume-source exits 0 without verifying", map[string]rescueAnswer{"resume-source": {RC: 0, Out: `{"verified": false}`}},
			map[string]string{"source_resumed": "no", "target_cleaned": "no"}, []string{"cleanup-target"}, true},
		{"the target cleanup fails", map[string]rescueAnswer{"cleanup-target": {RC: 1, Out: `{"error": "refused"}`}},
			map[string]string{"target_stopped": "yes", "source_resumed": "yes", "target_cleaned": "no"}, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := runRescueScenario(t, rescueScenario{Marker: "absent", BlockFails: true, Helper: tc.helper})
			if r.RC != 2 {
				t.Fatalf("rc = %d, want 2:\n%s", r.RC, r.Out)
			}
			tc.marker["cutover"], tc.marker["claims_kept"] = "no", "yes"
			wantMarker(t, r, tc.marker)
			for _, a := range tc.absent {
				if r.count(a) != 0 {
					t.Errorf("%s ran after an unproven step: %v", a, r.Events)
				}
			}
			if r.count("writer-release") != 0 {
				t.Errorf("a recovery that is not proven must keep the claims: %v", r.Events)
			}
			if r.count("key-remove") != 2 {
				t.Errorf("the temporary key must still be removed: %v", r.Events)
			}
		})
	}
}

// A host that never held its claim was never touched by this run: its recovery step does not apply and does not
// block the other host's.
func TestRegression_WazuhManagerMigrateRescueSkipsTheHostThatNeverClaimed(t *testing.T) {
	r := runRescueScenario(t, rescueScenario{Marker: "absent", BlockFails: true, Claimed: map[string]bool{rescueSource: false}})
	if r.RC != 2 {
		t.Fatalf("rc = %d, want 2:\n%s", r.RC, r.Out)
	}
	wantMarker(t, r, map[string]string{"cutover": "no", "target_stopped": "yes", "source_resumed": "na", "target_cleaned": "yes", "claims_kept": "no"})
	if r.count("resume-source") != 0 || r.count("writer-release") != 1 {
		t.Errorf("only the claiming host is released and nothing is resumed on the other: %v", r.Events)
	}
}

// After the cutover a claim that cannot be released is bookkeeping: it must not fail the move play (so the agents
// are still switched), and the last play reports it and fails the run so the operator sees it.
func TestRegression_WazuhManagerMigrateReleaseFailureNeverFailsTheMoveButIsReported(t *testing.T) {
	r := runRescueScenario(t, rescueScenario{Marker: "exists", ReleaseRC: []int{0, 1}})
	if !strings.Contains(r.Out, "PLAY [agents]") {
		t.Fatalf("a failed release stopped the run before the agent play:\n%s", r.Out)
	}
	if r.RC != 2 || !strings.Contains(r.Out, "could not be released on "+rescueTarget) {
		t.Errorf("the agent play must fail naming %s (rc %d):\n%s", rescueTarget, r.RC, r.Out)
	}
	if strings.Contains(r.Out, "could not be released on "+rescueSource) {
		t.Errorf("the host whose release succeeded is named:\n%s", r.Out)
	}
	// The passing twin: every release succeeds, the move and the agent play both finish.
	ok := runRescueScenario(t, rescueScenario{Marker: "exists"})
	if ok.RC != 0 || ok.count("writer-release") != 2 {
		t.Errorf("clean releases must end the run with rc 0 (rc %d): %v\n%s", ok.RC, ok.Events, ok.Out)
	}
}

// A run that finished the block releases both claims and never prints a rescue line.
func TestRegression_WazuhManagerMigrateSuccessfulMoveReleasesAndDoesNotRescue(t *testing.T) {
	r := runRescueScenario(t, rescueScenario{Marker: "exists"})
	if r.RC != 0 || r.Marker != nil || r.count("writer-release") != 2 || r.count("resume-source") != 0 {
		t.Errorf("rc %d marker %v events %v:\n%s", r.RC, r.Marker, r.Events, r.Out)
	}
}
