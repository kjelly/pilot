package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Behaviour of the migration playbook after the cutover and across plays (class
// bookkeeping-failure-or-unreachable-changes-the-outcome-of-a-finished-step). The production tasks of the move
// play's block, rescue and always sections and of the agent play are taken out of the real playbook and run by a
// real ansible-playbook, with the helper, the coordinator and the agent restart replaced by fakes that log what they
// were asked to do. A host that is "unreachable" is reached over ssh to a closed port, which is how ansible reports
// a host that went away. Everything under test (which task runs next, what is reported, what the run ends with) is
// the playbook's own decision; the scenario only controls what the fakes answer and which hosts are gone.

const (
	bkSource = "src-a"
	bkTarget = "tgt-b"
	bkAgentC = "agent-c"
	bkAgentD = "agent-d"
	bkAgentE = "agent-e"
)

type bkAgent struct {
	Name        string
	PinnedToSrc bool
	Unreachable bool
}

type bkScenario struct {
	Helper    map[string]rescueAnswer
	ReleaseRC []int
	// CoordinatorRC fails a coordinator action other than a release (the agent's writer-claim or start budget).
	CoordinatorRC map[string]int
	Unreachable   []string // hosts of the move play that are gone from the first connection on
	Probe         bool     // the block starts with a command on every host
	BlockFails    bool     // the block then fails on the source before the cutover
	// FailAfterCutover makes the block fail right after the cutover marker and the "move finished" record, before the
	// journal is cleared: the rescue then reads cutover=yes while no journal was cleared.
	FailAfterCutover bool
	// FinishOnSource makes the stand-in for finish-source run on the source itself (so a source that is gone cannot
	// reach the cutover); otherwise the cutover is made without a connection and only the later steps meet the
	// missing host.
	FinishOnSource bool
	Agents         []bkAgent
	Claimed        map[string]bool
	// RealClaims runs the production claim, record and fail tasks first (see rescueScenario.RealClaims) instead of seeding
	// migrate_writer_claimed from Claimed.
	RealClaims bool
}

type bkRun struct {
	rescueRun
	Cleanup map[string]string
}

// managerReleases counts the writer releases of the two manager hosts: the agents' own start-budget claim is taken
// and released afterwards (the first writer-claim event is always an agent's, the managers' claims are taken before
// the stand-ins run), so everything before it belongs to the managers.
func (r bkRun) managerReleases() int {
	n := 0
	for _, e := range r.Events {
		if e == "writer-claim" {
			break
		}
		if e == "writer-release" {
			n++
		}
	}
	return n
}

// agentBudgetOrder says whether the agent's events run in the order the restart needs: claim, start budget,
// restart, and only then the release of that claim.
func (r bkRun) agentBudgetOrder() bool {
	idx := func(name string, from int) int {
		for i := from; i < len(r.Events); i++ {
			if r.Events[i] == name {
				return i
			}
		}
		return -1
	}
	c := idx("writer-claim", 0)
	if c < 0 {
		return false
	}
	b := idx("agent-start-budget-ensure", c)
	rs := idx("agent-restart", b)
	rel := idx("writer-release", rs)
	return b > c && rs > b && rel > rs
}

var bkHelperDefaults = map[string]rescueAnswer{
	"stop-target":    {RC: 0, Out: `{"remaining": [], "stopped": true}`},
	"resume-source":  {RC: 0, Out: `{"policies": {"manager": "always"}, "verified": true}`},
	"cleanup-target": {RC: 0, Out: `{"changed": true}`},
	"key-remove":     {RC: 0, Out: `{"changed": false}`},
	"clear-journal":  {RC: 0, Out: `{"changed": true}`},
	"observe-target": {RC: 0, Out: `{"active_agent_ids": []}`},
}

// bkTask returns the production task of the move block's block section whose name starts with the prefix.
func bkTask(t *testing.T, prefix string) map[string]any {
	t.Helper()
	for _, task := range asTasks(migrateBlock(t)["block"]) {
		if n, _ := task["name"].(string); strings.HasPrefix(n, prefix) {
			return task
		}
	}
	t.Fatalf("the move block has no task starting %q", prefix)
	return nil
}

// bkStandIns walks a decoded task list and replaces, in place, every mapping that carries the systemd module with
// a logged stand-in and every value that is exactly the agent's hosts file with the scenario's per-agent copy.
func bkReplaceSystemd(v any, log string) any {
	switch x := v.(type) {
	case string:
		if x == "/etc/hosts" {
			return "{{ scenario_hosts_file }}"
		}
		return x
	case map[string]any:
		if _, ok := x["ansible.builtin.systemd"]; ok {
			delete(x, "ansible.builtin.systemd")
			x["ansible.builtin.shell"] = "echo agent-restart >> " + log
			x["changed_when"] = false
			return x
		}
		for k, e := range x {
			x[k] = bkReplaceSystemd(e, log)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = bkReplaceSystemd(e, log)
		}
		return x
	case []map[string]any:
		for i, e := range x {
			bkReplaceSystemd(e, log)
			x[i] = e
		}
		return x
	}
	return v
}

func bkRoundTrip(t *testing.T, v any, replace func(string) string) any {
	t.Helper()
	body, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := yaml.Unmarshal([]byte(replace(string(body))), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func bkGone(host string) map[string]any {
	return map[string]any{
		"ansible_connection": "ssh", "ansible_host": "127.0.0.1", "ansible_port": 9, "ansible_user": "nobody",
		"ansible_ssh_common_args": "-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3",
	}
}

func runBookkeeping(t *testing.T, sc bkScenario) bkRun {
	t.Helper()
	migrateAnsiblePlaybook(t)
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh is not installed")
	}
	dir := t.TempDir()
	files := filepath.Join(dir, "files")
	if err := os.MkdirAll(files, 0o755); err != nil {
		t.Fatal(err)
	}
	log, scenarioPath, counter := filepath.Join(dir, "events.log"), filepath.Join(dir, "scenario.json"), filepath.Join(dir, "release.count")
	write := func(path, text string) {
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	defaults, _ := json.Marshal(bkHelperDefaults)
	body, _ := json.Marshal(rescueScenario{Helper: sc.Helper, ReleaseRC: sc.ReleaseRC, CoordinatorRC: sc.CoordinatorRC})
	write(scenarioPath, string(body))
	write(filepath.Join(files, "wazuh-manager-migrate.py"), fmt.Sprintf(rescueHelperSource, pyQuote(scenarioPath), pyQuote(log), string(defaults)))
	write(filepath.Join(files, "wazuh-transaction.py"), fmt.Sprintf(rescueCoordinatorSource, pyQuote(scenarioPath), pyQuote(log), pyQuote(counter)))

	markerPath := filepath.Join(dir, "state", "migrated-away.json")
	if err := os.MkdirAll(filepath.Dir(markerPath), 0o755); err != nil {
		t.Fatal(err)
	}
	// The cutover marker exists only after the stand-in for finish-source ran: the scenario never pre-creates it.
	finish := fmt.Sprintf("echo finish-source >> %s && touch %s", log, markerPath)

	plays := migratePlays(t)
	reset := rescuePlayTask(t, plays[1], "Reset this run's state", true)
	claimed := func(host string) bool {
		if v, ok := sc.Claimed[host]; ok {
			return v
		}
		return true
	}
	gone := map[string]bool{}
	for _, h := range sc.Unreachable {
		gone[h] = true
	}
	block := []any{}
	claimsDir := filepath.Join(dir, "claims")
	if err := os.MkdirAll(claimsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if sc.RealClaims {
		block = append(block, claimTasks(t)...)
	}
	if sc.Probe {
		block = append(block, map[string]any{"name": "probe every host", "ansible.builtin.command": "/bin/true", "changed_when": false})
	}
	if sc.BlockFails {
		block = append(block, map[string]any{"name": "the injected failure", "ansible.builtin.fail": map[string]any{"msg": "injected"}, "when": "inventory_hostname == pilot_migrate_source"})
	}
	standIn := map[string]any{"name": "stand-in for finish-source", "ansible.builtin.shell": finish, "delegate_to": "localhost", "run_once": true, "changed_when": false}
	if sc.FinishOnSource {
		standIn = map[string]any{"name": "stand-in for finish-source", "ansible.builtin.shell": finish, "when": "inventory_hostname == pilot_migrate_source", "changed_when": false}
	}
	block = append(block, standIn, bkTask(t, "Record that the stack move finished"))
	if sc.FailAfterCutover {
		block = append(block, map[string]any{"name": "the injected failure after the cutover", "ansible.builtin.fail": map[string]any{"msg": "injected"}, "run_once": true})
	}
	block = append(block, bkTask(t, "Clear this run's journal on both hosts"))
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

	agents := sc.Agents
	if agents == nil {
		agents = []bkAgent{{Name: bkAgentC, PinnedToSrc: true}}
	}
	same := func(s string) string { return s }
	agentVars := map[string]any{"pilot_migrate_source": bkSource, "pilot_migrate_target": bkTarget}
	for k, v := range plays[2].Vars {
		agentVars[k] = v
	}
	agentPlay := map[string]any{
		"name": "agents", "hosts": bkSource + "," + bkTarget + ",wazuh-fim", "gather_facts": false, "become": false,
		"any_errors_fatal": false, "vars": agentVars,
		"pre_tasks": bkReplaceSystemd(bkRoundTrip(t, plays[2].PreTasks, same), log),
		"tasks":     bkReplaceSystemd(bkRoundTrip(t, plays[2].Tasks, same), log),
	}
	moveVars := map[string]any{"pilot_migrate_source": bkSource, "pilot_migrate_target": bkTarget}
	move := map[string]any{"name": "move", "hosts": bkSource + "," + bkTarget, "gather_facts": false, "become": false,
		"any_errors_fatal": true, "vars": moveVars, "tasks": moveTasks}
	if sc.RealClaims {
		move["environment"] = map[string]any{"PILOT_FAKE_HOST": "{{ item if item is defined else inventory_hostname }}", "PILOT_FAKE_CLAIMS": claimsDir}
	}
	playbook, err := yaml.Marshal([]any{
		move,
		agentPlay,
	})
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "play.yml"), string(playbook))

	local := func(extra map[string]any) map[string]any {
		h := map[string]any{"ansible_connection": "local", "ansible_python_interpreter": "{{ ansible_playbook_python }}"}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	host := func(name string, extra map[string]any) map[string]any {
		if gone[name] {
			h := bkGone(name)
			for k, v := range extra {
				h[k] = v
			}
			return h
		}
		return local(extra)
	}
	hosts := map[string]any{
		bkSource: host(bkSource, map[string]any{"scenario_claimed": claimed(bkSource), "ansible_all_ipv4_addresses": []string{"10.9.8.7"},
			"migrate_target_address": "10.9.8.9", "migrate_version": "4.14.1"}),
		bkTarget: host(bkTarget, map[string]any{"scenario_claimed": claimed(bkTarget)}),
	}
	fim := map[string]any{}
	for _, a := range agents {
		pin := "10.1.1.1"
		if a.PinnedToSrc {
			pin = "10.9.8.7"
		}
		hostsFile := filepath.Join(dir, "hosts-"+a.Name)
		write(hostsFile, pin+"\twazuh-manager\n")
		extra := map[string]any{"scenario_hosts_file": hostsFile}
		if a.Unreachable {
			hosts[a.Name] = bkGone(a.Name)
			for k, v := range extra {
				hosts[a.Name].(map[string]any)[k] = v
			}
		} else {
			hosts[a.Name] = local(extra)
		}
		fim[a.Name] = map[string]any{}
	}
	inv, _ := yaml.Marshal(map[string]any{"all": map[string]any{"hosts": hosts, "children": map[string]any{"wazuh-fim": map[string]any{"hosts": fim}}}})
	write(filepath.Join(dir, "inventory.yml"), string(inv))
	write(filepath.Join(dir, "ansible.cfg"), "[defaults]\nhost_key_checking = False\ngathering = explicit\ninterpreter_python = auto_silent\nlocalhost_warning = False\n")

	cmd := exec.Command("ansible-playbook", "-i", filepath.Join(dir, "inventory.yml"), filepath.Join(dir, "play.yml"))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "ANSIBLE_CONFIG="+filepath.Join(dir, "ansible.cfg"), "ANSIBLE_HOME="+filepath.Join(dir, "home"),
		"ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "tmp"), "ANSIBLE_NOCOLOR=1", "ANSIBLE_FORCE_COLOR=0")
	out, err := cmd.CombinedOutput()
	run := bkRun{rescueRun: rescueRun{Out: string(out)}}
	if exit, ok := err.(*exec.ExitError); ok {
		run.RC = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("ansible-playbook did not run: %v\n%s", err, out)
	}
	if raw, err := os.ReadFile(log); err == nil {
		run.Events = strings.Fields(string(raw))
	}
	if raw, err := os.ReadFile(log + ".hosts"); err == nil {
		run.HostEvents = strings.Split(strings.TrimSpace(string(raw)), "\n")
	}
	if left, err := os.ReadDir(claimsDir); err == nil {
		for _, e := range left {
			run.Claims = append(run.Claims, e.Name())
		}
	}
	fields := func(re string) map[string]string {
		m := regexp.MustCompile(re + ` ([^"\\]*)`).FindStringSubmatch(run.Out)
		if m == nil {
			return nil
		}
		out := map[string]string{}
		for _, f := range strings.Fields(m[1]) {
			if k, v, ok := strings.Cut(f, "="); ok {
				out[k] = v
			}
		}
		return out
	}
	run.Marker = fields(`PILOT_MIGRATE_RESCUE`)
	run.Cleanup = fields(`PILOT_MIGRATE_CLEANUP`)
	return run
}

func (r bkRun) wantCleanup(t *testing.T, want map[string]string) {
	t.Helper()
	if r.Cleanup == nil {
		t.Fatalf("no PILOT_MIGRATE_CLEANUP line (events %v):\n%s", r.Events, r.Out)
	}
	for k, v := range want {
		if r.Cleanup[k] != v {
			t.Errorf("PILOT_MIGRATE_CLEANUP %s=%q, want %q (all: %v)\n%s", k, r.Cleanup[k], v, r.Cleanup, r.Out)
		}
	}
}

func (r bkRun) agentLine(host string) string {
	m := regexp.MustCompile(`PILOT_MIGRATE_AGENT host=` + host + ` outcome=([a-z-]+)`).FindStringSubmatch(r.Out)
	if m == nil {
		return ""
	}
	return m[1]
}

func (r bkRun) result() map[string]string {
	m := regexp.MustCompile(`PILOT_MIGRATE_RESULT ([^"\\]*)`).FindStringSubmatch(r.Out)
	out := map[string]string{}
	if m != nil {
		for _, f := range strings.Fields(m[1]) {
			if k, v, ok := strings.Cut(f, "="); ok {
				out[k] = v
			}
		}
	}
	return out
}

var bkAllDone = map[string]string{
	"source_key": "removed", "target_key": "removed", "source_claim": "released", "target_claim": "released",
	"source_journal": "cleared", "target_journal": "cleared",
}

// A finished migration whose bookkeeping runs clean: the baseline the failing cases are read against.
func TestRegression_WazuhManagerMigrateBookkeepingCleanRunIsReportedClean(t *testing.T) {
	r := runBookkeeping(t, bkScenario{})
	if r.RC != 0 || r.Marker != nil {
		t.Fatalf("a clean run must end with rc 0 and no rescue (rc %d, rescue %v):\n%s", r.RC, r.Marker, r.Out)
	}
	r.wantCleanup(t, bkAllDone)
	if r.count("agent-restart") != 1 || r.count("clear-journal") != 2 || r.count("key-remove") != 2 || r.managerReleases() != 2 || r.count("writer-release") != 3 || r.count("agent-start-budget-ensure") != 1 || !r.agentBudgetOrder() {
		t.Errorf("events %v", r.Events)
	}
	if got := r.agentLine(bkAgentC); got != "switched" {
		t.Errorf("agent outcome %q, want switched:\n%s", got, r.Out)
	}
}

// R1, I1 and I5. Once the cutover marker exists the migration is finished: a source that goes away afterwards must
// leave the move play unchanged. The key removal, the claim release and the journal clearing on the other host
// still happen, the agents are still switched, nothing is rolled back, and what could not be done on the lost host
// is reported (marker and failure message) so the run does not end green on a source that still holds its claim.
func TestRegression_WazuhManagerMigrateBookkeepingOnAHostLostAfterTheCutoverDoesNotChangeTheOutcome(t *testing.T) {
	r := runBookkeeping(t, bkScenario{Unreachable: []string{bkSource}})
	if r.Marker != nil {
		t.Fatalf("a lost host after the cutover sent the run into the rescue: %v\n%s", r.Marker, r.Out)
	}
	if r.count("finish-source") != 1 || r.count("resume-source") != 0 || r.count("stop-target") != 0 || r.count("cleanup-target") != 0 {
		t.Errorf("the finished migration was touched: %v", r.Events)
	}
	if r.count("agent-restart") != 1 || r.agentLine(bkAgentC) != "switched" {
		t.Errorf("the agent was not switched after the cutover (events %v):\n%s", r.Events, r.Out)
	}
	if res := r.result(); res["outcome"] != "migrated" || res["agents_switched"] != "1" {
		t.Errorf("result %v", res)
	}
	r.wantCleanup(t, map[string]string{
		"source_key": "left", "source_claim": "left", "source_journal": "left",
		"target_key": "removed", "target_claim": "released", "target_journal": "cleared",
	})
	if r.managerReleases() != 1 || r.count("key-remove") != 1 || r.count("clear-journal") != 1 {
		t.Errorf("the reachable host's bookkeeping was skipped: %v", r.Events)
	}
	if r.RC == 0 {
		t.Errorf("the run ended green with the source's claim, key and journal left behind:\n%s", r.Out)
	}
	for _, want := range []string{
		"claim could not be released on " + bkSource,
		"transfer key could not be removed on " + bkSource,
		"journal could not be cleared on " + bkSource,
	} {
		if !strings.Contains(r.Out, want) {
			t.Errorf("the failure does not say %q:\n%s", want, r.Out)
		}
	}
	if strings.Contains(r.Out, "could not be released on "+bkTarget) {
		t.Errorf("the reachable host is blamed:\n%s", r.Out)
	}
}

// R1 and I5 for a bookkeeping step that FAILS on a reachable host (not only an unreachable one): the next steps still
// run, the claims are released, the agents are switched, and the failed step is the only thing reported.
func TestRegression_WazuhManagerMigrateAFailedBookkeepingStepNeverSkipsTheNextOnes(t *testing.T) {
	for _, tc := range []struct {
		action string
		want   map[string]string
		phrase string
	}{
		{"key-remove", map[string]string{"source_key": "left", "target_key": "left", "source_claim": "released", "target_claim": "released", "source_journal": "cleared", "target_journal": "cleared"}, "transfer key could not be removed on"},
		{"clear-journal", map[string]string{"source_key": "removed", "target_key": "removed", "source_claim": "released", "target_claim": "released", "source_journal": "left", "target_journal": "left"}, "journal could not be cleared on"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			r := runBookkeeping(t, bkScenario{Helper: map[string]rescueAnswer{tc.action: {RC: 1, Out: "{}"}}})
			if r.Marker != nil {
				t.Fatalf("a failed %s sent a finished migration into the rescue: %v\n%s", tc.action, r.Marker, r.Out)
			}
			r.wantCleanup(t, tc.want)
			if r.managerReleases() != 2 || r.count("agent-restart") != 1 || !r.agentBudgetOrder() || r.agentLine(bkAgentC) != "switched" {
				t.Errorf("a step after the failed %s was skipped: %v\n%s", tc.action, r.Events, r.Out)
			}
			if r.RC != 2 || !strings.Contains(r.Out, tc.phrase) {
				t.Errorf("the run must fail naming the leftover (%q), rc %d:\n%s", tc.phrase, r.RC, r.Out)
			}
		})
	}
}

// N2, I2. A host that is unreachable in an any_errors_fatal play does not stop the playbook: the agent play runs for
// the agents (they are not hosts of the earlier plays). The only thing that tells it the stack was not moved is the
// fact the move play sets after the cutover; without it an agent would be pinned to a target that holds no data.
func TestRegression_WazuhManagerMigrateNoAgentIsSwitchedWhenTheStackMoveDidNotFinish(t *testing.T) {
	r := runBookkeeping(t, bkScenario{Unreachable: []string{bkSource}, FinishOnSource: true})
	if !strings.Contains(r.Out, "PLAY [agents]") {
		t.Fatalf("the agent play did not even start, so this scenario does not test its gate:\n%s", r.Out)
	}
	if r.count("finish-source") != 0 {
		t.Fatalf("the cutover happened: %v", r.Events)
	}
	if r.count("agent-restart") != 0 || r.agentLine(bkAgentC) != "" {
		t.Errorf("an agent was switched although the stack move did not finish (events %v):\n%s", r.Events, r.Out)
	}
	if !strings.Contains(r.Out, "The stack move did not finish in this run") || r.RC == 0 {
		t.Errorf("the agent play must refuse with its reason and the run must fail (rc %d):\n%s", r.RC, r.Out)
	}
	if r.count("writer-release") != 0 {
		t.Errorf("a claim was released although the cutover is unknown: %v", r.Events)
	}
}

// N1, I3. A host that was dropped before the rescue keeps the values the play's reset gave it, so a release decision
// read from that host's facts would see "no rescue" and release the claim of a pair whose recovery was never proven.
// The decision comes from the run_once executor that ran the rescue: with the target gone the recovery is not
// proven, so neither claim is released and both are reported as kept.
func TestRegression_WazuhManagerMigrateReleaseDecisionIsNotReadFromAHostTheRescueNeverReached(t *testing.T) {
	r := runBookkeeping(t, bkScenario{Unreachable: []string{bkTarget}, Probe: true, BlockFails: true})
	if r.Marker == nil || r.Marker["cutover"] != "no" || r.Marker["claims_kept"] != "yes" {
		t.Fatalf("the rescue must run, find no cutover and keep the claims: %v\n%s", r.Marker, r.Out)
	}
	r.wantCleanup(t, map[string]string{"source_claim": "kept", "target_claim": "kept"})
	if r.count("writer-release") != 0 {
		t.Errorf("a claim was released without a proven recovery: %v", r.Events)
	}
	if r.count("agent-restart") != 0 {
		t.Errorf("an agent was switched after a failed move: %v", r.Events)
	}
}

// Reset-outcome. A wazuh-fim host that is lost before it proves anything is "unknown", not "skipped": it is listed
// in the failure; an agent that does not point at the source is skipped and not listed; the healthy agent is
// switched. Reading a lost host's outcome as skipped would have let a failed switch pass.
func TestRegression_WazuhManagerMigrateAnAgentLostBeforeItProvedAnythingIsListed(t *testing.T) {
	r := runBookkeeping(t, bkScenario{Agents: []bkAgent{
		{Name: bkAgentC, PinnedToSrc: true},
		{Name: bkAgentD, PinnedToSrc: true, Unreachable: true},
		{Name: bkAgentE},
	}})
	if r.agentLine(bkAgentC) != "switched" || r.agentLine(bkAgentE) != "skipped" {
		t.Errorf("agent c %q, agent e %q:\n%s", r.agentLine(bkAgentC), r.agentLine(bkAgentE), r.Out)
	}
	m := regexp.MustCompile(`The manager alias of ([^ ]+(?:, [^ ]+)*) could not be moved`).FindStringSubmatch(r.Out)
	if m == nil || m[1] != bkAgentD {
		t.Errorf("the failure must list exactly %s as unmoved, got %v:\n%s", bkAgentD, m, r.Out)
	}
	if r.RC == 0 {
		t.Errorf("the run ended green with an agent that could not be reached:\n%s", r.Out)
	}
}

// R3. Play A's capacity gate is a visible assert that refuses before anything stops. It needs both a passing and a
// triggering case against a real ansible-playbook (the gate is the production task, the facts are the helper's
// inspect fields).
func TestRegression_WazuhManagerMigrateCapacityGateRefusesBeforeAnythingStops(t *testing.T) {
	migrateAnsiblePlaybook(t)
	gate := rescuePlayTask(t, migratePlays(t)[0], "Gate: the source has room for the cold backup", false)
	run := func(free, need int64) (string, int) {
		dir := t.TempDir()
		play, err := yaml.Marshal([]any{map[string]any{
			"name": "capacity", "hosts": "localhost", "connection": "local", "gather_facts": false,
			"vars":  map[string]any{"pilot_migrate_source": "localhost"},
			"tasks": []any{map[string]any{"ansible.builtin.set_fact": map[string]any{"migrate_info": map[string]any{"root_free_bytes": free, "need_bytes": need}}}, gate},
		}})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "play.yml")
		if err := os.WriteFile(path, play, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ansible-playbook", "-i", "localhost,", path)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "ANSIBLE_HOME="+filepath.Join(dir, "home"), "ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "tmp"),
			"ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_INVENTORY_UNPARSED_WARNING=False")
		out, err := cmd.CombinedOutput()
		rc := 0
		if exit, ok := err.(*exec.ExitError); ok {
			rc = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("ansible-playbook did not run: %v\n%s", err, out)
		}
		return string(out), rc
	}
	if out, rc := run(2_000_000_000, 1_500_000_000); rc != 0 {
		t.Errorf("room for the backup must pass (rc %d):\n%s", rc, out)
	}
	if out, rc := run(1_500_000_000, 1_500_000_000); rc != 0 {
		t.Errorf("exactly enough room must pass (rc %d):\n%s", rc, out)
	}
	if out, rc := run(1_500_000_000, 1_500_000_001); rc == 0 || !strings.Contains(out, "1500000000 free bytes") || !strings.Contains(out, "needs 1500000001") || !strings.Contains(out, "Nothing was stopped") {
		t.Errorf("one byte short must refuse and say why (rc %d):\n%s", rc, out)
	}
}

// P2-1 (class report-states-more-than-the-marker-proves). When the rescue cannot prove the recovery it keeps the
// writer claims, and the block's clear-journal never ran: both hosts' journals are still there, and the source's is
// the only record of the restart policies stop-source changed. The always section used to judge a journal task that
// never ran as "na" (nothing to do), so the report read as "no leftover". A journal no step proved gone is "kept"
// when the recovery was not proven, "cleared" only for the journal a proven rescue step deletes, "left" when the
// cutover had already happened and nothing deleted it, and "na" only where the host had no journal step at all.
func TestRegression_WazuhManagerMigrateCleanupNeverReportsAnUnclearedJournalAsNothingToDo(t *testing.T) {
	cases := []struct {
		name   string
		sc     bkScenario
		marker map[string]string
		want   map[string]string
		events []string
	}{
		{"reviewer's case: nothing in the rescue is proven",
			bkScenario{BlockFails: true, Helper: map[string]rescueAnswer{"stop-target": {RC: 1, Out: `{"error": "refused"}`}}},
			map[string]string{"cutover": "no", "target_stopped": "no", "source_resumed": "no", "target_cleaned": "no", "claims_kept": "yes"},
			map[string]string{"source_key": "removed", "target_key": "removed", "source_claim": "kept", "target_claim": "kept", "source_journal": "kept", "target_journal": "kept"},
			nil},
		{"the target is gone, the recovery cannot be proven",
			bkScenario{Unreachable: []string{bkTarget}, Probe: true, BlockFails: true},
			map[string]string{"cutover": "no", "claims_kept": "yes"},
			map[string]string{"source_claim": "kept", "target_claim": "kept", "source_journal": "kept", "target_journal": "kept"},
			nil},
		{"the source resumed (its journal went with the proven resume), the target cleanup failed",
			bkScenario{BlockFails: true, Helper: map[string]rescueAnswer{"cleanup-target": {RC: 1, Out: `{"error": "refused"}`}}},
			map[string]string{"cutover": "no", "target_stopped": "yes", "source_resumed": "yes", "target_cleaned": "no", "claims_kept": "yes"},
			map[string]string{"source_claim": "kept", "target_claim": "kept", "source_journal": "cleared", "target_journal": "kept"},
			nil},
		{"a proven recovery: both journals went with their proven steps",
			bkScenario{BlockFails: true},
			map[string]string{"cutover": "no", "target_stopped": "yes", "source_resumed": "yes", "target_cleaned": "yes", "claims_kept": "no"},
			map[string]string{"source_claim": "released", "target_claim": "released", "source_journal": "cleared", "target_journal": "cleared"},
			nil},
		{"a proven recovery where the source never claimed: nothing to delete there",
			bkScenario{BlockFails: true, Claimed: map[string]bool{bkSource: false}},
			map[string]string{"cutover": "no", "source_resumed": "na", "target_cleaned": "yes", "claims_kept": "no"},
			map[string]string{"source_claim": "na", "target_claim": "released", "source_journal": "na", "target_journal": "cleared"},
			nil},
		{"the cutover happened and the block failed before the journal was cleared: nothing deleted it",
			bkScenario{FailAfterCutover: true},
			map[string]string{"cutover": "yes", "claims_kept": "no"},
			map[string]string{"source_claim": "released", "target_claim": "released", "source_journal": "left", "target_journal": "left"},
			nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := runBookkeeping(t, tc.sc)
			if r.Marker == nil {
				t.Fatalf("no PILOT_MIGRATE_RESCUE line:\n%s", r.Out)
			}
			for k, v := range tc.marker {
				if r.Marker[k] != v {
					t.Errorf("PILOT_MIGRATE_RESCUE %s=%q, want %q (all %v)", k, r.Marker[k], v, r.Marker)
				}
			}
			r.wantCleanup(t, tc.want)
			// The whole point: no journal is reported as "na" next to a claim the report shows as held or released.
			for _, role := range []string{"source", "target"} {
				if r.Cleanup[role+"_journal"] == "na" && r.Cleanup[role+"_claim"] != "na" {
					t.Errorf("%s_journal=na next to %s_claim=%s: a journal nothing cleared is not nothing to do (%v)", role, role, r.Cleanup[role+"_claim"], r.Cleanup)
				}
			}
		})
	}
}

// The target lost after the cutover (runbook 5.4, "B 在切換之後連不上"): the finished move is not undone and the agent
// is still switched, but nothing on the target can print the closing result or fail the run from there, so the run ends
// with rc 4 (unreachable), no PILOT_MIGRATE_RESULT and the target's bookkeeping reported as left. The command reads that
// as "no rescue report, unknown"; it never reads it as a finished migration.
func TestRegression_WazuhManagerMigrateATargetLostAfterTheCutoverIsReportedAsLeftNotAsDone(t *testing.T) {
	r := runBookkeeping(t, bkScenario{Unreachable: []string{bkTarget}})
	if r.Marker != nil || r.count("resume-source") != 0 || r.agentLine(bkAgentC) != "switched" {
		t.Fatalf("the finished move was touched or the agent not switched: marker %v events %v\n%s", r.Marker, r.Events, r.Out)
	}
	if r.RC != 4 || len(r.result()) != 0 {
		t.Errorf("rc %d result %v, want rc 4 and no PILOT_MIGRATE_RESULT:\n%s", r.RC, r.result(), r.Out)
	}
	r.wantCleanup(t, map[string]string{"target_key": "left", "target_claim": "left", "target_journal": "left",
		"source_key": "removed", "source_claim": "released", "source_journal": "cleared"})
}

// A restart of the agent happens only after the agent's start budget is installed (wazuh-fim spec C12, Issue #475).
// When the budget cannot be installed, or the writer claim it needs cannot be taken, the agent is not restarted: it is
// reported as failed and the run fails, and a claim that was taken is still released. The data is already on the
// target, so the stack's own bookkeeping is unaffected.
func TestRegression_WazuhManagerMigrateAgentIsNeverRestartedWithoutItsStartBudget(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fail      string
		wantClaim bool
	}{
		{"the start budget cannot be installed", "agent-start-budget-ensure", true},
		{"the writer claim cannot be taken", "writer-claim", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runBookkeeping(t, bkScenario{CoordinatorRC: map[string]int{tc.fail: 1}})
			if r.count("agent-restart") != 0 {
				t.Errorf("the agent was restarted without its start budget (events %v):\n%s", r.Events, r.Out)
			}
			if got := r.agentLine(bkAgentC); got != "failed" {
				t.Errorf("agent outcome %q, want failed:\n%s", got, r.Out)
			}
			if r.RC == 0 {
				t.Errorf("the run ended green although an agent could not be moved:\n%s", r.Out)
			}
			if tc.wantClaim && r.count("writer-release") != r.managerReleases()+1 {
				t.Errorf("the agent's writer claim was not released after the failure (events %v)", r.Events)
			}
			if !tc.wantClaim && r.count("writer-release") != r.managerReleases() {
				t.Errorf("a claim that was never taken was released (events %v)", r.Events)
			}
			r.wantCleanup(t, bkAllDone)
		})
	}
}
