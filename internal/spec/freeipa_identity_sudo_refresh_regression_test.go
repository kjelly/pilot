package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// Issue #214: a FreeIPA sudo rule that newly applies to a user or host
// reached the enrolled clients only through SSSD's smart/full refresh
// (15 min / 6 h) or a restart, because `sss_cache -E` only expires rules the
// client already holds. Live captures on Ubuntu 24.04 (SSSD 2.9.4) and
// AlmaLinux 9.8 (SSSD 2.9.8), 2026-10-31:
//
//	new rule, user added to an existing rule, host added to a hostgroup:
//	  `sss_cache -E` does not make `sudo -l -U` allow it; a restart does,
//	  after sudoLastFullRefreshTime advanced about 10 s later
//	group member added, command added to a command group, any revocation:
//	  `sss_cache -E` alone is enough
//
// The helper therefore restarts SSSD and only reports success once the
// client's own sudoLastFullRefreshTime is a value that was not there before
// and is later than the second the restart finished. "Not older than the
// restart" would accept the stopping SSSD instance's own write in the restart's
// second (or an older marker after a clock step back) as the start-up refresh;
// the fakes therefore publish the start-up refresh only after a delay, like the
// real one, and model those two writers explicitly.

// runSudoRefreshHelper runs the production helper as Ansible does
// (`python3 -c <program>` with JSON on stdin) against the fake sss tools.
func runSudoRefreshHelper(t *testing.T, program, host string, input string) (stdout, stderr string, rc int) {
	t.Helper()
	cmd := exec.Command("python3", "-c", program)
	cmd.Stdin = strings.NewReader(input)
	cmd.Env = append(os.Environ(), "CACHE_TEST_HOST="+host)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("python3 did not run: %v", err)
		}
		return out.String(), errb.String(), ee.ExitCode()
	}
	return out.String(), errb.String(), 0
}

// unfinishedClients returns the gate's failure entry from a run's failures.
func unfinishedClients(failures []string) string {
	for _, f := range failures {
		if strings.HasPrefix(f, sudoRefreshGate+":") {
			return f
		}
	}
	return ""
}

func readSudoRefreshProgram(t *testing.T) string {
	t.Helper()
	program, err := os.ReadFile(sudoRefreshProgram)
	if err != nil {
		t.Fatal(err)
	}
	return string(program)
}

// systemctlCallsOf returns the fake systemctl's calls in order, as "<host> <args>".
func systemctlCallsOf(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "systemctl-calls"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

// restartsOf returns the hosts whose SSSD the fake systemctl restarted.
func restartsOf(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "restarts"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(raw))
	slices.Sort(got)
	return got
}

func TestRegression_IdentitySSHCacheSudoRefreshHelper(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	const input = `{"domain": "ipa.pilot.internal", "timeout": 3, "interval": 0.2}`
	program := readSudoRefreshProgram(t)
	setup := func(t *testing.T) (string, func(name, value string)) {
		dir := t.TempDir()
		write := installSSHCacheFakes(t, dir)
		write("calls", "")
		return dir, write
	}

	// Both captured ldbsearch layouts (Ubuntu 2.9.4, AlmaLinux 2.9.8) converge.
	for _, mode := range []string{"ldbsearch-marker-ubuntu-2.9.4", "ldbsearch-marker-el9-2.9.8"} {
		t.Run("converges/"+mode, func(t *testing.T) {
			dir, write := setup(t)
			write("ldb-mode-h", mode)
			stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", input)
			if rc != 0 || !strings.Contains(stdout, `"converged": true`) {
				t.Fatalf("rc=%d stdout=%q stderr=%q", rc, stdout, stderr)
			}
			if got := readSSHCacheCalls(t, dir); !slices.Equal(got, []string{"h/*"}) {
				t.Fatalf("sss_cache calls = %v; want one global expiry", got)
			}
			if got := restartsOf(t, dir); !slices.Equal(got, []string{"h"}) {
				t.Fatalf("restarts = %v", got)
			}
		})
	}

	future := strconv.FormatInt(time.Now().Unix()+3600, 10)
	// The counterexamples. Each one fails on the invariant (no new full
	// refresh finished after the restart), not on a missing call.
	failures := []struct {
		name   string
		setup  func(write func(name, value string))
		want   string
		expire bool // sss_cache and the restart are still attempted
	}{
		{"offline: the restart does not advance the marker", func(w func(string, string)) { w("no-refresh-h", "") },
			"did not complete within 3s (sudoLastFullRefreshTime before=1, restarted at", true},
		{"no full refresh ever completed: container has no marker", func(w func(string, string)) { w("ldb-mode-h", "ldbsearch-no-container") },
			"now=None", true},
		{"restart fails", func(w func(string, string)) { w("fail-restart-h", "") }, "systemctl restart sssd failed (rc=5)", true},
		{"cache expiry fails", func(w func(string, string)) { w("fail-global-h", "") }, "sss_cache -E failed (rc=9)", false},
		// The race behind the review of #222: the stopping instance records a
		// refresh in the restart's second and the new one never refreshes.
		// "Not older than the restart" read that as the start-up refresh.
		{"the stopping instance's write in the restart's second is not the start-up refresh",
			func(w func(string, string)) { w("stale-refresh-h", ""); w("no-refresh-h", "") },
			"did not complete within 3s (sudoLastFullRefreshTime before=1, restarted at", true},
		// A marker from the future (clock stepped back since the last refresh)
		// is newer than the restart without being a refresh the restart caused.
		{"a marker newer than the restart that the restart did not change",
			func(w func(string, string)) { w("marker-h", future); w("no-refresh-h", "") },
			"before=" + future + ", restarted at", true},
		{"cache database unreadable: nothing is touched", func(w func(string, string)) { w("ldb-mode-h", "ldbsearch-no-db") },
			"cannot read the SSSD sudo cache (ldbsearch rc=1)", false},
	}
	for _, tc := range failures {
		t.Run("fails/"+tc.name, func(t *testing.T) {
			dir, write := setup(t)
			tc.setup(write)
			stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", input)
			if rc == 0 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("rc=%d stdout=%q stderr=%q; want failure containing %q", rc, stdout, stderr, tc.want)
			}
			if strings.Contains(stdout, "converged") {
				t.Fatalf("failure reported convergence: %q", stdout)
			}
			if !tc.expire && len(restartsOf(t, dir)) != 0 {
				t.Fatalf("SSSD was restarted although the precondition failed: %v", restartsOf(t, dir))
			}
		})
	}

	// The controls for the counterexamples above: the same writers, followed
	// by the start-up refresh, converge. A fake that never refreshes would
	// pass every failure case, so these show the helper keeps waiting for the
	// refresh it needs instead of failing on the stale value.
	converging := []struct {
		name  string
		setup func(write func(name, value string))
	}{
		{"the stopping instance writes first, then the start-up refresh lands",
			func(w func(string, string)) { w("stale-refresh-h", "") }},
		{"a marker from the future (clock stepped back), then the start-up refresh lands",
			func(w func(string, string)) { w("marker-h", future) }},
		{"no marker before (never refreshed): the start-up refresh creates it",
			func(w func(string, string)) { w("absent-until-refresh-h", "") }},
	}
	for _, tc := range converging {
		t.Run("converges/"+tc.name, func(t *testing.T) {
			dir, write := setup(t)
			tc.setup(write)
			stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", input)
			if rc != 0 || !strings.Contains(stdout, `"converged": true`) {
				t.Fatalf("rc=%d stdout=%q stderr=%q", rc, stdout, stderr)
			}
			if got := restartsOf(t, dir); !slices.Equal(got, []string{"h"}) {
				t.Fatalf("restarts = %v", got)
			}
		})
	}

	// A restart that fails or is killed by the helper's own timeout can leave
	// SSSD stopped, and the restart job may go on after systemctl is killed. So
	// the helper reads the unit state after the failure, starts SSSD again when
	// it is down, says which in the error, and still fails (PARTIAL).
	for _, tc := range []struct {
		name  string
		setup func(write func(name, value string))
		want  string
		calls []string // systemctl calls after the failure
		down  bool     // SSSD is still stopped afterwards
	}{
		{"the restart fails and SSSD is running", func(w func(string, string)) { w("fail-restart-h", "") },
			"systemctl restart sssd failed (rc=5); SSSD is active", []string{"h is-active sssd"}, false},
		{"the restart fails and leaves SSSD stopped: it is started again", func(w func(string, string)) { w("fail-restart-h", "down") },
			"systemctl restart sssd failed (rc=5); SSSD was inactive and was started", []string{"h is-active sssd", "h start sssd"}, false},
		{"the restart fails, SSSD is stopped and cannot be started", func(w func(string, string)) { w("fail-restart-h", "down"); w("fail-start-h", "") },
			"SSSD was inactive and could not be started (systemctl start rc=1)", []string{"h is-active sssd", "h start sssd"}, true},
		{"the restart hangs until the helper kills it: the state is read afterwards", func(w func(string, string)) { w("hang-restart-h", "down") },
			"systemctl restart sssd timed out; SSSD was inactive and was started", []string{"h is-active sssd", "h start sssd"}, false},
	} {
		t.Run("sssd state/"+tc.name, func(t *testing.T) {
			dir, write := setup(t)
			tc.setup(write)
			stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", input)
			if rc != 1 || !strings.Contains(stderr, tc.want) || strings.Contains(stdout, "converged") {
				t.Fatalf("rc=%d stdout=%q stderr=%q; want exit 1 with %q", rc, stdout, stderr, tc.want)
			}
			calls := systemctlCallsOf(t, dir)
			if len(calls) < 1 || calls[0] != "h restart sssd" || !slices.Equal(calls[1:], tc.calls) {
				t.Fatalf("systemctl calls = %q; want a restart then %q", calls, tc.calls)
			}
			if _, err := os.Stat(filepath.Join(dir, "sssd-down-h")); (err == nil) != tc.down {
				t.Fatalf("SSSD stopped afterwards = %v; want %v", err == nil, tc.down)
			}
		})
	}
	t.Run("sssd state/the cache expiry fails: SSSD was never touched and is checked", func(t *testing.T) {
		dir, write := setup(t)
		write("fail-global-h", "")
		_, stderr, rc := runSudoRefreshHelper(t, program, "h", input)
		if rc != 1 || !strings.Contains(stderr, "sss_cache -E failed (rc=9); SSSD is active") {
			t.Fatalf("rc=%d stderr=%q", rc, stderr)
		}
		if got := systemctlCallsOf(t, dir); !slices.Equal(got, []string{"h is-active sssd"}) {
			t.Fatalf("systemctl calls = %q; want only the state check, no restart", got)
		}
	})

	// Only the read before the restart fails fast. While SSSD comes up a read
	// can fail; that is retried until the deadline, and the last error is
	// reported when the refresh never shows.
	pollsOf := func(t *testing.T, dir string) int {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, "ldb-polls-h"))
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Run("reads that fail while SSSD comes up are retried", func(t *testing.T) {
		dir, write := setup(t)
		write("ldb-fail-after-restart-h", "3")
		stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", input)
		if rc != 0 || !strings.Contains(stdout, `"converged": true`) {
			t.Fatalf("rc=%d stdout=%q stderr=%q", rc, stdout, stderr)
		}
		if n := pollsOf(t, dir); n < 4 {
			t.Fatalf("ldbsearch ran %d times after the restart; want the 3 failures and then the polls that converged", n)
		}
	})
	t.Run("reads that keep failing after the restart end at the deadline with the last error", func(t *testing.T) {
		dir, write := setup(t)
		write("ldb-fail-after-restart-h", "always")
		stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", input)
		for _, want := range []string{"did not complete within 3s", "before=1, restarted at",
			"last read error: cannot read the SSSD sudo cache (ldbsearch rc=1)"} {
			if rc != 1 || !strings.Contains(stderr, want) {
				t.Fatalf("rc=%d stdout=%q stderr=%q; want exit 1 with %q", rc, stdout, stderr, want)
			}
		}
		if n := pollsOf(t, dir); n < 5 {
			t.Fatalf("only %d reads after the restart: the helper gave up at the first error", n)
		}
		if got := restartsOf(t, dir); !slices.Equal(got, []string{"h"}) {
			t.Fatalf("restarts = %v", got)
		}
	})

	// Mutation: the pre-#214 behaviour (expire only, no restart) must be
	// rejected by the helper's own check, because the marker never moves.
	t.Run("mutation: expire without restart is not convergence", func(t *testing.T) {
		dir, _ := setup(t)
		mutated := strings.Replace(program, `, (["systemctl", "restart", "sssd"], "restart"))`, `,)`, 1)
		if mutated == program {
			t.Fatal("mutation did not apply: helper no longer lists the restart command")
		}
		_, stderr, rc := runSudoRefreshHelper(t, mutated, "h", input)
		if rc == 0 || !strings.Contains(stderr, "did not complete within 3s") {
			t.Fatalf("expire-only helper rc=%d stderr=%q; want the convergence check to fail", rc, stderr)
		}
		if len(restartsOf(t, dir)) != 0 {
			t.Fatal("mutation still restarted SSSD")
		}
	})

	t.Run("rejects an invalid domain before touching anything", func(t *testing.T) {
		dir, _ := setup(t)
		_, stderr, rc := runSudoRefreshHelper(t, program, "h", `{"domain": "x;rm -rf /"}`)
		if rc == 0 || !strings.Contains(stderr, "invalid domain") {
			t.Fatalf("rc=%d stderr=%q", rc, stderr)
		}
		if got := readSSHCacheCalls(t, dir); len(got) != 0 || len(restartsOf(t, dir)) != 0 {
			t.Fatalf("calls=%v restarts=%v", got, restartsOf(t, dir))
		}
	})
}

// A client enrolled before ldb-tools joined freeipa-client-apply.yml has no
// ldbsearch. The helper must fail before touching SSSD, with the instruction
// that fixes it, not a Python traceback (the main upgrade path).
func TestRegression_IdentitySSHCacheSudoRefreshWithoutLdbTools(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	dir := t.TempDir()
	write := installSSHCacheFakes(t, dir)
	write("calls", "")
	// A PATH that holds only the fake sss_cache and systemctl: no ldbsearch,
	// whatever the machine running the test has installed.
	bin := t.TempDir()
	for _, name := range []string{"sss_cache", "systemctl"} {
		if err := os.Symlink(filepath.Join(dir, name), filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(python, "-c", readSudoRefreshProgram(t))
	cmd.Stdin = strings.NewReader(`{"domain": "ipa.pilot.internal", "timeout": 3}`)
	cmd.Env = append(os.Environ(), "PATH="+bin, "CACHE_TEST_HOST=old-client")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err = cmd.Run()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 1 {
		t.Fatalf("want exit 1, got %v; stderr=%q", err, stderr.String())
	}
	for _, want := range []string{"ldbsearch not found", "freeipa-client-apply.yml"} {
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("stderr %q lacks %q", stderr.String(), want)
		}
	}
	if strings.Contains(stderr.String(), "Traceback") {
		t.Fatalf("a Python traceback instead of the instruction: %q", stderr.String())
	}
	if got := readSSHCacheCalls(t, dir); len(got) != 0 || len(restartsOf(t, dir)) != 0 {
		t.Fatalf("SSSD was touched although the marker could not be read: calls=%v restarts=%v", got, restartsOf(t, dir))
	}
}

// The helper reads the marker with ldbsearch, so freeipa-client-apply.yml must
// install ldb-tools on both OS families, under the tags of the SSSD tools
// install. Dropping the package passes every runtime test above and fails every
// client's identity apply (AGENTS.md 5.7: a pair that must change together).
func TestRegression_IdentitySSHCacheSudoRefreshToolIsInstalledByClientApply(t *testing.T) {
	if !strings.Contains(readSudoRefreshProgram(t), `"ldbsearch"`) {
		t.Fatal("the helper no longer calls ldbsearch: update this pairing")
	}
	raw, err := os.ReadFile("../../playbooks/apply/freeipa-client-apply.yml")
	if err != nil {
		t.Fatal(err)
	}
	var plays []map[string]any
	if err := yaml.Unmarshal(raw, &plays); err != nil {
		t.Fatal(err)
	}
	var debian, redhat bool
	var walk func([]any)
	walk = func(all []any) {
		for _, value := range all {
			task, _ := value.(map[string]any)
			if task == nil {
				continue
			}
			tags := fmt.Sprint(task["tags"])
			if strings.Contains(fmt.Sprint(task["name"]), "install SSSD cache tools") {
				if !strings.Contains(tags, "C8") {
					t.Errorf("task %q lost its C8 tag: %s", task["name"], tags)
				}
				if vars, ok := task["vars"].(map[string]any); ok {
					debian = debian || strings.Contains(fmt.Sprint(vars["pilot_apt_packages"]), "ldb-tools")
				}
				if dnf, ok := task["ansible.builtin.dnf"].(map[string]any); ok {
					redhat = redhat || strings.Contains(fmt.Sprint(dnf["name"]), "ldb-tools")
				}
			}
			if inner, ok := task["block"].([]any); ok {
				walk(inner)
			}
		}
	}
	for _, play := range plays {
		for _, key := range []string{"pre_tasks", "tasks", "post_tasks"} {
			if tasks, ok := play[key].([]any); ok {
				walk(tasks)
			}
		}
	}
	if !debian || !redhat {
		t.Fatalf("freeipa-client-apply.yml must install ldb-tools on Debian (apt framework vars) and RedHat (dnf): debian=%v redhat=%v", debian, redhat)
	}
}

// The refresh tasks' own settings, parsed (substring checks would be satisfied
// by the SSH-key refresh task's identical lines): bounded connect and task time
// (a suspended client otherwise hangs the apply), errors collected for the
// planner and the gate, a gate that derives the clients it expects from the
// loop's inputs (one resolved list, shared), and a timeout, a number of
// attempts and a delay that an inventory value can still change. Since #470 the
// attempts are the tasks of a round file, included once per round.
func TestRegression_IdentitySSHCacheSudoRefreshTaskShape(t *testing.T) {
	raw, err := os.ReadFile(sshKeysPlaybook)
	if err != nil {
		t.Fatal(err)
	}
	var plays []map[string]any
	if err := yaml.Unmarshal(raw, &plays); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ipa_identity_sudo_refresh_timeout", "ipa_identity_sudo_refresh_attempts", "ipa_identity_sudo_refresh_retry_delay"} {
		if _, shadowed := plays[0]["vars"].(map[string]any)[name]; shadowed {
			t.Errorf("%s is a play var: it would shadow an inventory value (AGENTS.md 4.5 item 3)", name)
		}
	}
	found := map[string]map[string]any{}
	var walk func([]any)
	walk = func(all []any) {
		for _, value := range all {
			task, _ := value.(map[string]any)
			found[taskName(task)] = task
			if inner, ok := task["block"].([]any); ok {
				walk(inner)
			}
		}
	}
	walk(plays[0]["tasks"].([]any))
	ack := found["Acknowledge legacy authorization cache recovery"]
	resolve, firstPlan, firstRecord, include, gate := found[sudoRefreshResolve], found[sudoRefreshFirstPlan],
		found[sudoRefreshFirstRecord], found[sudoRefreshInclude], found[sudoRefreshGate]
	for name, task := range map[string]map[string]any{"resolve": resolve, "first plan": firstPlan, "first record": firstRecord,
		"include": include, "gate": gate, "acknowledgement": ack} {
		if task == nil {
			t.Fatalf("the %s task is missing", name)
		}
	}
	roundRaw, err := os.ReadFile(sudoRefreshRoundPath)
	if err != nil {
		t.Fatal(err)
	}
	var roundTasks []map[string]any
	if err := yaml.Unmarshal(roundRaw, &roundTasks); err != nil {
		t.Fatal(err)
	}
	var roundNames []string
	round := map[string]map[string]any{}
	for _, task := range roundTasks {
		roundNames = append(roundNames, taskName(task))
		round[taskName(task)] = task
	}
	if want := []string{sudoRefreshWait, sudoRefreshAttempt, sudoRefreshPlanRound, sudoRefreshRecordRound}; !slices.Equal(roundNames, want) {
		t.Fatalf("round file tasks = %q; want %q (the plan is recorded last, because every task before it reads it)", roundNames, want)
	}
	attempt := round[sudoRefreshAttempt]
	taskVars, _ := attempt["vars"].(map[string]any)
	if fmt.Sprint(taskVars["ansible_connect_timeout"]) != "5" || fmt.Sprint(taskVars["ansible_ssh_timeout"]) != "5" {
		t.Errorf("attempt connect timeouts = %v", taskVars)
	}
	if !strings.Contains(fmt.Sprint(attempt["timeout"]), "ipa_identity_sudo_refresh_timeout | default(60)") {
		t.Errorf("attempt task timeout must derive from the per-client bound, got %v", attempt["timeout"])
	}
	// The task's limit must outlast the helper's own worst case, or the helper's JSON
	// (the evidence the next round confirms with) is replaced by a bare task timeout.
	// A restart killed by the helper's timeout is followed by a state check and a
	// start (RECOVERY_FLOOR each, past the deadline); the connection takes up to
	// ansible_connect_timeout, and the become plugin waits ansible_ssh_timeout + 2 s
	// for the privilege escalation. The runbook states the same margin in its
	// worst-case formula (a pair that must change together, AGENTS.md 5.7).
	marginMatch := regexp.MustCompile(`\+ (\d+) \}\}\s*$`).FindStringSubmatch(fmt.Sprint(attempt["timeout"]))
	if marginMatch == nil {
		t.Fatalf("attempt task timeout %v is not `<timeout> + <margin>`", attempt["timeout"])
	}
	margin, _ := strconv.Atoi(marginMatch[1])
	recoveryFloor, _ := sudoRefreshEval(t, "RECOVERY_FLOOR").(float64)
	connect, _ := strconv.Atoi(fmt.Sprint(taskVars["ansible_connect_timeout"]))
	sshWait, _ := strconv.Atoi(fmt.Sprint(taskVars["ansible_ssh_timeout"]))
	if worst := 2*int(recoveryFloor) + connect + sshWait + 2; margin < worst {
		t.Errorf("attempt task timeout margin %d s is below the helper's worst case after its own timeout (%d s: 2 x %v recovery + %d connect + %d become)",
			margin, worst, recoveryFloor, connect, sshWait+2)
	}
	runbook, err := os.ReadFile("../../docs/runbooks/freeipa-identity.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, pattern := range []string{"`ipa_identity_sudo_refresh_timeout \\+ (\\d+)`", "`attempts × \\(timeout \\+ (\\d+)\\)"} {
		found := regexp.MustCompile(pattern).FindStringSubmatch(string(runbook))
		if found == nil || found[1] != marginMatch[1] {
			t.Errorf("the runbook's worst-case formula (%s) must use the task's margin %d: %v", pattern, margin, found)
		}
	}
	if attempt["ignore_errors"] != true || attempt["ignore_unreachable"] != true {
		t.Errorf("attempts must collect failures for the planner: ignore_errors=%v ignore_unreachable=%v", attempt["ignore_errors"], attempt["ignore_unreachable"])
	}
	if attempt["become"] != true || attempt["become_method"] != "ansible.builtin.sudo" || attempt["delegate_to"] != "{{ item.host }}" {
		t.Errorf("attempt must run as root on the client it is for: become=%v method=%v delegate_to=%v", attempt["become"], attempt["become_method"], attempt["delegate_to"])
	}
	// The round's work is what the plan says is still owed, not the resolved list:
	// that is how a client that finished is not contacted again.
	if got := strings.TrimSpace(fmt.Sprint(attempt["loop"])); got != "{{ ipa_sudo_refresh_plan.todo }}" {
		t.Errorf("attempt loop must read the plan's todo list, got %q", got)
	}
	for name, task := range round {
		conditions := whenList(task)
		for _, need := range []string{"not ansible_check_mode", "ipa_sudo_refresh_plan.todo | length > 0"} {
			if !slices.Contains(conditions, need) {
				t.Errorf("round task %q must carry %q (every task is guarded by the work still owed; a looped include decides its own when before any round runs): %v", name, need, conditions)
			}
		}
		if fmt.Sprint(task["tags"]) != fmt.Sprint(resolve["tags"]) {
			t.Errorf("round task %q tags = %v; want the resolving task's %v", name, task["tags"], resolve["tags"])
		}
	}
	// The rounds: an include per round, with the tags of the tasks it replaces
	// (apply: the tags of an include are not inherited by the tasks it includes,
	// AGENTS.md 4.5 item 8), and the conditions of the task that creates the plan
	// they read.
	includeArgs, _ := include["ansible.builtin.include_tasks"].(map[string]any)
	apply, _ := includeArgs["apply"].(map[string]any)
	if includeArgs["file"] != sudoRefreshRoundRel || fmt.Sprint(apply["tags"]) != fmt.Sprint(resolve["tags"]) {
		t.Errorf("the include must read %s with apply tags %v: %v", sudoRefreshRoundRel, resolve["tags"], includeArgs)
	}
	loopControl, _ := include["loop_control"].(map[string]any)
	if loopControl["loop_var"] != "ipa_sudo_refresh_round" || !strings.Contains(fmt.Sprint(include["loop"]), "ipa_sudo_refresh_attempts | default(1)") {
		t.Errorf("one include per round, over the attempts (default(1): undefined in --check): loop=%v loop_control=%v", include["loop"], loopControl)
	}
	if fmt.Sprint(include["when"]) != fmt.Sprint(firstPlan["when"]) || fmt.Sprint(firstRecord["when"]) != fmt.Sprint(firstPlan["when"]) {
		t.Errorf("the include and the tasks that plan the first round must share their conditions: %v / %v / %v", include["when"], firstPlan["when"], firstRecord["when"])
	}
	// The clients to refresh are resolved once and the plan, the loop's expectation
	// and the gate all read that result: two copies of the expression drifted apart
	// before (a substring test on the deferred hosts hid client-1 behind client-10
	// in both). The resolving task is a setter for tasks carrying the same tags and
	// conditions, so it runs whenever they do (AGENTS.md 4.4). The gate must stay
	// strict (no default on the list) so a missing list fails the apply.
	gateVars, _ := gate["vars"].(map[string]any)
	if got := strings.TrimSpace(fmt.Sprint(gateVars["ipa_sudo_refresh_expected"])); got != "{{ ipa_sudo_refresh_clients }}" {
		t.Errorf("gate must expect exactly the clients the rounds were given, got %q", got)
	}
	unfinished := fmt.Sprint(gateVars["ipa_sudo_refresh_unfinished"])
	if !strings.Contains(unfinished, "difference(") || !strings.Contains(unfinished, "ipa_sudo_refresh_plan") || strings.Contains(unfinished, "results") {
		t.Errorf("gate must subtract the clients the plan recorded as finished from the expected ones, and read nothing else: %v", unfinished)
	}
	setFact, _ := resolve["ansible.builtin.set_fact"].(map[string]any)
	resolveVars, _ := resolve["vars"].(map[string]any)
	resolved := fmt.Sprint(setFact["ipa_sudo_refresh_clients"])
	deferred := fmt.Sprint(resolveVars["ipa_sudo_deferred_hosts"])
	for _, want := range []string{"groups.get('freeipa-client'", "reject('in', ipa_sudo_deferred_hosts)"} {
		if !strings.Contains(resolved, want) {
			t.Errorf("resolved clients must derive from the inventory group minus the deferred hosts (missing %q): %s", want, resolved)
		}
	}
	for _, want := range []string{"pilot_deferred_hosts", "from_json", " is string"} {
		if !strings.Contains(deferred, want) {
			t.Errorf("deferred hosts passed as a string must be parsed as JSON (missing %q): %s", want, deferred)
		}
	}
	// The attempts and the delay are inventory inputs read with default(), through
	// differently named facts so that an inventory value is honoured and the fact
	// does not shadow it.
	for fact, input := range map[string]string{"ipa_sudo_refresh_attempts": "ipa_identity_sudo_refresh_attempts | default(3)",
		"ipa_sudo_refresh_retry_delay": "ipa_identity_sudo_refresh_retry_delay | default(5)"} {
		if !strings.Contains(fmt.Sprint(setFact[fact]), input) {
			t.Errorf("%s must read the inventory input with its default (%s): %v", fact, input, setFact[fact])
		}
	}
	// The acknowledgement clears the obligation only when no client was left
	// out, judged from the same list. It runs without the dirty condition the
	// refresh and the gate have, so the resolving task must not have it either
	// (the list would be undefined for the acknowledgement), and every
	// condition of the resolving task must be one the acknowledgement also has.
	ackWhen := fmt.Sprint(ack["when"])
	if !strings.Contains(ackWhen, "difference(ipa_sudo_refresh_clients)") || strings.Contains(ackWhen, "pilot_deferred_hosts") {
		t.Errorf("the acknowledgement must judge deferred clients from the resolved list, got %s", ackWhen)
	}
	for name, task := range map[string]map[string]any{"include": include, "gate": gate, "acknowledgement": ack, "first plan": firstPlan} {
		if fmt.Sprint(resolve["tags"]) != fmt.Sprint(task["tags"]) {
			t.Errorf("resolve and %s must share tags: %v / %v", name, resolve["tags"], task["tags"])
		}
	}
	resolveWhen, _ := resolve["when"].([]any)
	if len(resolveWhen) == 0 {
		t.Fatal("the resolving task has no conditions")
	}
	for _, condition := range resolveWhen {
		for name, task := range map[string]map[string]any{"include": include, "gate": gate, "acknowledgement": ack, "first plan": firstPlan} {
			if conditions, _ := task["when"].([]any); !slices.Contains(conditions, condition) {
				t.Errorf("resolve has the condition %v that the %s task does not: the %s task could run without the list", condition, name, name)
			}
		}
		if strings.Contains(fmt.Sprint(condition), "dirty") {
			t.Errorf("the resolving task must not wait for dirty (the acknowledgement does not): %v", condition)
		}
	}
}

// sudoRefreshRoundFiles returns the round file as runGatewayTasksWithFiles wants
// it, adapted to the fakes in dir: the attempt task gets the fake host's
// environment and, unless keepBecome, loses become (the test runs unprivileged;
// production uses root). The scenarios about a refused or slow sudo keep it and
// give each client a fake sudo (installFakeSudo).
func sudoRefreshRoundFiles(t *testing.T, dir string, keepBecome bool) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(sudoRefreshRoundPath)
	if err != nil {
		t.Fatal(err)
	}
	var tasks []map[string]any
	if err := yaml.Unmarshal(raw, &tasks); err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, task := range tasks {
		if taskName(task) != sudoRefreshAttempt {
			continue
		}
		seen = true
		if !keepBecome {
			delete(task, "become")
		}
		task["environment"] = map[string]any{"CACHE_TEST_HOST": "{{ item.host }}", "CACHE_TEST_DIR": dir}
	}
	if !seen {
		t.Fatalf("round file has no task %q", sudoRefreshAttempt)
	}
	out, err := yaml.Marshal(tasks)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{sudoRefreshRoundRel: string(out)}
}

// installFakeSudo gives each host its own stand-in for sudo (fake-sudo-<host>,
// all the same script) and returns the inventory variables that make Ansible's
// real sudo become plugin run it on a local connection with a 1 s become
// timeout. What it does is read from become-<host> in dir: "sleep" never grants
// the privilege (the plugin gives up: Ansible's own "Timed out waiting for become
// success", an unreachable result), "sleep-once" does that for the first call
// only, "sleep-call-N" for the Nth call only and "sleep-from-N" from the Nth call
// on, "deny" and "deny-once" refuse like sudo without a password (a failed
// result without a return code). "not-in-sudoers" grants the shell (prints the
// become success marker the plugin waits for) and then answers like sudo for a
// user it does not know, on stderr, and exits 1: Ansible reports the client's
// output as module_stderr with a return code ("Module result deserialization
// failed"), and "not-in-sudoers-stdout" says it on stdout (module_stdout).
// "non-utf8-stderr" and "non-utf8-stdout" do the same with bytes that are not
// UTF-8 (\377\376) between two readable words, which Ansible decodes with
// surrogateescape.
// Anything else runs the command. Every call is logged to become-calls, one host
// per line.
func installFakeSudo(t *testing.T, dir string, hosts ...string) func(host string) map[string]any {
	t.Helper()
	script := `#!/bin/sh
d=$(dirname "$0")
host=$(basename "$0" | sed s/^fake-sudo-//)
echo "$host" >> "$d/become-calls"
mode=$(cat "$d/become-$host" 2>/dev/null)
call=$(grep -c "^$host$" "$d/become-calls")
case "$mode" in
  sleep) sleep 4; exit 0 ;;
  sleep-once) : > "$d/become-$host"; sleep 4; exit 0 ;;
  sleep-call-*) [ "$call" = "${mode#sleep-call-}" ] && { sleep 4; exit 0; } ;;
  sleep-from-*) [ "$call" -ge "${mode#sleep-from-}" ] && { sleep 4; exit 0; } ;;
  deny) echo "sudo: a password is required" >&2; exit 1 ;;
  deny-once) : > "$d/become-$host"; echo "sudo: a password is required" >&2; exit 1 ;;
esac
while [ $# -gt 0 ]; do
  case "$1" in
    -p|-u) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
for last; do :; done
marker=$(printf '%s' "$last" | sed -n 's/.*\(BECOME-SUCCESS-[a-z]*\).*/\1/p')
case "$mode" in
  not-in-sudoers) echo "$marker"; echo "sudo: sorry, you are not in the sudoers file" >&2; exit 1 ;;
  not-in-sudoers-stdout) echo "$marker"; echo "sudo: sorry, you are not in the sudoers file"; exit 1 ;;
  non-utf8-stderr) echo "$marker"; printf 'sudo: before \377\376 after\n' >&2; exit 1 ;;
  non-utf8-stdout) echo "$marker"; printf 'sudo: before \377\376 after\n'; exit 1 ;;
esac
exec "$@"
`
	if err := os.WriteFile(filepath.Join(dir, "fake-sudo"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, host := range hosts {
		if err := os.Symlink(filepath.Join(dir, "fake-sudo"), filepath.Join(dir, "fake-sudo-"+host)); err != nil {
			t.Fatal(err)
		}
	}
	return func(host string) map[string]any {
		return map[string]any{"ansible_become_exe": filepath.Join(dir, "fake-sudo-"+host), "ansible_local_become_success_timeout": 1}
	}
}

// becomeCallsOf returns how many times each host's fake sudo was called.
func becomeCallsOf(t *testing.T, dir string) map[string]int {
	t.Helper()
	counts := map[string]int{}
	raw, err := os.ReadFile(filepath.Join(dir, "become-calls"))
	if os.IsNotExist(err) {
		return counts
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range strings.Fields(string(raw)) {
		counts[host]++
	}
	return counts
}

// sudoRefreshProductionTasks returns the production tasks of the given names
// from the identity playbook, in playbook order, adapted to run unprivileged
// against the fakes in dir (no become). The refresh attempts themselves are in
// the round file the looped include reads: see sudoRefreshRoundFiles.
func sudoRefreshProductionTasks(t *testing.T, dir string, names ...string) []any {
	t.Helper()
	raw, err := os.ReadFile(sshKeysPlaybook)
	if err != nil {
		t.Fatal(err)
	}
	var plays []map[string]any
	if err := yaml.Unmarshal(raw, &plays); err != nil {
		t.Fatal(err)
	}
	var tasks []any
	var collect func([]any)
	collect = func(all []any) {
		for _, value := range all {
			task := value.(map[string]any)
			if name, _ := task["name"].(string); slices.Contains(names, name) {
				delete(task, "become") // test runs unprivileged; production uses root
				tasks = append(tasks, task)
			}
			if inner, ok := task["block"].([]any); ok {
				collect(inner)
			}
		}
	}
	collect(plays[0]["tasks"].([]any))
	if len(tasks) != len(names) {
		t.Fatalf("production tasks %q found: %d", names, len(tasks))
	}
	return tasks
}

// localSudoRefreshClients declares test clients on a local connection, and a
// stand-in for the settlement the refresh task reads (sudo_test_dirty).
func localSudoRefreshClients(hosts ...string) []any {
	var tasks []any
	for _, host := range hosts {
		tasks = append(tasks, map[string]any{"name": "test inventory " + host, "tags": []string{"always"},
			"ansible.builtin.add_host": map[string]any{"name": host, "groups": "freeipa-client", "ansible_connection": "local"}})
	}
	return append(tasks, map[string]any{"name": "settlement", "tags": []string{"always"},
		"ansible.builtin.set_fact": map[string]any{"ipa_auth_cache_settle": map[string]any{"stdout": "{{ {'dirty': sudo_test_dirty} | to_json }}"}}})
}

// TestRegression_IdentitySSHCacheSudoRefreshPlaybook runs the production
// refresh task and gate through real Ansible: only sss_cache, ldbsearch and
// systemctl are fakes (built from real captures). It checks which clients are
// contacted, that one failing client neither blocks nor hides the others, and
// that the apply fails (PARTIAL) while any client has no completed refresh.
func TestRegression_IdentitySSHCacheSudoRefreshPlaybook(t *testing.T) {
	dir := t.TempDir()
	write := installSSHCacheFakes(t, dir)
	tasks := []any{}
	// client-b can be made unreachable: an unreachable loop item registers no
	// rc, which the gate must report instead of raising on.
	for _, host := range []string{"client-a", "client-b"} {
		connection, address := "local", "127.0.0.3"
		if host == "client-b" {
			connection = "{{ 'ssh' if sudo_test_unreachable | default(false) else 'local' }}"
			address = "127.0.0.2"
		}
		tasks = append(tasks, map[string]any{"name": "test inventory " + host, "tags": []string{"always"},
			"ansible.builtin.add_host": map[string]any{"name": host, "groups": "freeipa-client",
				"ansible_connection": connection, "ansible_host": address, "ansible_port": 1}})
	}
	tasks = append(tasks, map[string]any{"name": "settlement", "tags": []string{"always"},
		"ansible.builtin.set_fact": map[string]any{"ipa_auth_cache_settle": map[string]any{"stdout": "{{ {'dirty': sudo_test_dirty} | to_json }}"}}})
	inventory := slices.Clone(tasks)
	production := sudoRefreshProductionTasks(t, dir, sudoRefreshPlaybookTasks...)
	tasks = append(tasks, production...)
	files := sudoRefreshRoundFiles(t, dir, false)
	runTasks := func(tasks []any, vars, extra map[string]any, args ...string) ag82Run {
		t.Helper()
		return runGatewayTasksWithFiles(t, dir, tasks, vars, extra, files, args...)
	}
	vars := withSudoRefresh(t, map[string]any{"ipa_domain": "ipa.pilot.internal", "stage": "sandbox",
		"ipa_identity_refresh_sssd_cache": true, "sudo_test_dirty": true})
	// The fake's start-up refresh lands about 1.5 s after the restart and the
	// helper polls once a second: leave room for the third poll.
	vars["ipa_identity_sudo_refresh_timeout"] = 5

	reset := func() {
		t.Helper()
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if n := e.Name(); n == "restarts" || strings.HasPrefix(n, "marker-") || strings.HasPrefix(n, "no-refresh-") ||
				strings.HasPrefix(n, "fail-restart-") || strings.HasPrefix(n, "ldb-mode-") || strings.HasPrefix(n, "refresh-due-") ||
				strings.HasPrefix(n, "stale-refresh-") || strings.HasPrefix(n, "absent-until-refresh-") {
				_ = os.Remove(filepath.Join(dir, n))
			}
		}
		write("calls", "")
	}
	run := func(extra map[string]any, args ...string) ag82Run {
		t.Helper()
		reset()
		return runTasks(tasks, vars, extra, args...)
	}
	expect := func(label string, result ag82Run, success bool, restarted ...string) {
		t.Helper()
		if (result.rc == 0) != success {
			t.Fatalf("%s: rc=%d failures=%v\n%s", label, result.rc, result.failures, result.raw)
		}
		// The refresh task ignores its own errors for the gate to collect, so a
		// run that succeeds must not have recorded any: a preview that prints
		// "'item' is undefined" and goes on is not a clean preview.
		if success && len(result.failures) != 0 {
			t.Fatalf("%s: succeeded but recorded failures %v\n%s", label, result.failures, result.raw)
		}
		if got := restartsOf(t, dir); !slices.Equal(got, restarted) {
			t.Fatalf("%s: restarted %v; want %v\n%s", label, got, restarted, result.raw)
		}
	}

	expect("every client converges", run(nil), true, "client-a", "client-b")
	for _, host := range []string{"client-a", "client-b"} {
		raw, err := os.ReadFile(filepath.Join(dir, "marker-"+host))
		if err != nil {
			t.Fatalf("%s: marker not advanced: %v", host, err)
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err != nil || time.Since(time.Unix(n, 0)) > time.Minute {
			t.Fatalf("%s: marker %q is not a fresh epoch", host, raw)
		}
	}

	// A client whose SSSD cannot reach FreeIPA never completes the refresh:
	// the apply fails PARTIAL naming only that client, and the other client
	// was still refreshed.
	reset()
	write("no-refresh-client-b", "")
	partial := runTasks(tasks, vars, nil)
	if partial.rc == 0 {
		t.Fatalf("a client without a completed refresh must fail the apply\n%s", partial.raw)
	}
	if got := restartsOf(t, dir); !slices.Equal(got, []string{"client-a", "client-b"}) {
		t.Fatalf("restarted %v; want both (the failing client must not block the other)", got)
	}
	// The callback JSON-escapes the quotes of the host list.
	gateMessage := unfinishedClients(partial.failures)
	if !strings.Contains(gateMessage, `[\"client-b\"]`) || !strings.Contains(gateMessage, "PARTIAL") {
		t.Fatalf("gate message does not name only the unfinished client: %v", partial.failures)
	}

	expect("the next apply repeats the refresh once the client recovers", run(nil), true, "client-a", "client-b")

	// The stopping SSSD instance records a refresh in the restart's second and
	// the new instance never refreshes (the race the review of #222 found).
	// That is not a completed refresh: PARTIAL naming only that client. The
	// same writer followed by the real start-up refresh converges.
	reset()
	write("stale-refresh-client-b", "")
	write("no-refresh-client-b", "")
	stale := runTasks(tasks, vars, nil)
	if stale.rc == 0 {
		t.Fatalf("a marker written by the stopping instance must not count as the refresh\n%s", stale.raw)
	}
	if got := unfinishedClients(stale.failures); !strings.Contains(got, `[\"client-b\"]`) || !strings.Contains(got, "PARTIAL") {
		t.Fatalf("stale marker: gate did not report PARTIAL naming client-b: %v", stale.failures)
	}
	expect("the stopping instance writes, then the start-up refresh lands", func() ag82Run {
		reset()
		write("stale-refresh-client-b", "")
		return runTasks(tasks, vars, nil)
	}(), true, "client-a", "client-b")

	// An unreachable client registers no rc. Real SSH to a closed port, as in
	// the live run where a suspended client produced this failure.
	reset()
	unreachable := runTasks(tasks, vars, map[string]any{"sudo_test_unreachable": true})
	if unreachable.rc == 0 {
		t.Fatalf("an unreachable client must fail the apply\n%s", unreachable.raw)
	}
	if got := unfinishedClients(unreachable.failures); !strings.Contains(got, `[\"client-b\"]`) || !strings.Contains(got, "PARTIAL") {
		t.Fatalf("unreachable client: gate did not report PARTIAL naming client-b: %v", unreachable.failures)
	}
	if got := restartsOf(t, dir); !slices.Equal(got, []string{"client-a"}) {
		t.Fatalf("restarted %v; want only the reachable client-a", got)
	}

	// A deferred-hosts value that cannot be read must fail the apply before
	// any client is touched, never be read as "nothing deferred".
	reset()
	broken := runTasks(tasks, vars, map[string]any{"pilot_deferred_hosts": 5})
	if broken.rc == 0 {
		t.Fatalf("an unreadable pilot_deferred_hosts must fail the apply\n%s", broken.raw)
	}
	if got := restartsOf(t, dir); len(got) != 0 {
		t.Fatalf("restarted %v although the client list could not be resolved", got)
	}

	// The refresh task itself failing before it registers any item (here the
	// resolving task did not run, so its loop has no list) registers no
	// results. The gate must fail the apply, not read that as nothing to do.
	reset()
	withoutResolve := append(slices.Clone(inventory), production[1:]...)
	starved := runTasks(withoutResolve, vars, nil)
	if starved.rc == 0 {
		t.Fatalf("a refresh that could not even start must fail the apply\n%s", starved.raw)
	}
	if got := restartsOf(t, dir); len(got) != 0 {
		t.Fatalf("restarted %v although the refresh could not start", got)
	}

	// A failing restart is the same PARTIAL outcome.
	reset()
	write("fail-restart-client-a", "")
	if r := runTasks(tasks, vars, nil); r.rc == 0 || !strings.Contains(unfinishedClients(r.failures), `[\"client-a\"]`) {
		t.Fatalf("restart failure: rc=%d failures=%v", r.rc, r.failures)
	}
	_ = os.Remove(filepath.Join(dir, "fail-restart-client-a"))

	// No contact when nothing changed, in --check, with the option off, or
	// for a client pilot deferred; a deferred client does not fail the gate.
	expect("nothing changed", run(map[string]any{"sudo_test_dirty": false}), true)
	expect("check mode", run(nil, "--check"), true)
	expect("option off", run(map[string]any{"ipa_identity_refresh_sssd_cache": false}), true)
	expect("deferred client", run(map[string]any{"pilot_deferred_hosts": []string{"client-b"}}), true, "client-a")
}

// pilot passes the deferred hosts as one `-e pilot_deferred_hosts=["a","b"]`
// (cmd/pilot/cmd/deploy_availability.go deferredHostsExtraVar, passed through
// by ansibleExtraVarArgs unchanged; locked by
// TestDeferredHostsReachAnsibleAsAKeyValueExtraVar). Ansible 2.19 types that
// value as a string, so `reject('in', pilot_deferred_hosts)` was a substring
// test: with client-10 deferred, client-1 was silently left out of the refresh
// and out of the gate that checks it. The production resolving task, refresh
// task and gate run through real Ansible with colliding host names and that
// exact argv form; the refresh helper itself is a stand-in here (it is covered
// by TestRegression_IdentitySSHCacheSudoRefreshHelper and the playbook test),
// so a run costs milliseconds, not seconds per client. The acknowledgement that
// clears the durable obligation is the production task with the production
// journal helper: it must not run while a client is deferred (the same string
// made `intersect` always empty, so it always ran), and must run, reading a
// defined client list, when nothing was dirty.
func TestRegression_IdentitySSHCacheSudoRefreshDeferredHosts(t *testing.T) {
	dir := t.TempDir()
	write := installSSHCacheFakes(t, dir)
	hosts := []string{"client-1", "client-10", "client-2"}
	tasks := localSudoRefreshClients(hosts...)
	tasks = append(tasks, sudoRefreshProductionTasks(t, dir, append(slices.Clone(sudoRefreshPlaybookTasks), "Acknowledge legacy authorization cache recovery")...)...)
	files := sudoRefreshRoundFiles(t, dir, false)
	runTasks := func(tasks []any, vars, extra map[string]any, args ...string) ag82Run {
		t.Helper()
		return runGatewayTasksWithFiles(t, dir, tasks, vars, extra, files, args...)
	}
	cacheHelper, err := os.ReadFile("../../playbooks/apply/files/freeipa-ssh-key-cache.py")
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "journal.json")
	vars := withSudoRefresh(t, map[string]any{"ipa_domain": "ipa.pilot.internal", "stage": "sandbox",
		"ipa_identity_refresh_sssd_cache": true, "sudo_test_dirty": true,
		"ipa_ssh_cache_program": string(cacheHelper), "ipa_identity_ssh_cache_state_file": statePath})
	// A refresh that records the host it ran on and fails when no-refresh-<host>
	// exists, standing in for the helper (same stdin and exit contract: JSON with
	// the result on stdout). Its `plan` mode is the production planner, loaded from
	// the production file, so only the part that talks to SSSD is replaced.
	real, err := json.Marshal(readSudoRefreshProgram(t))
	if err != nil {
		t.Fatal(err)
	}
	vars["ipa_sudo_refresh_program"] = `import json, os, sys
ns = {"__name__": "production"}
exec(compile(` + string(real) + `, "production", "exec"), ns)
data = json.load(sys.stdin)
if data.get("mode") == "plan":
    print(json.dumps(ns["plan"](data)))
    sys.exit(0)
host, d = os.environ['CACHE_TEST_HOST'], os.environ['CACHE_TEST_DIR']
with open(d + '/restarts', 'a') as f:
    f.write(host + '\n')
if os.path.exists(d + '/no-refresh-' + host):
    print(json.dumps({"ok": False, "reason": "restart-failed", "retry": "none", "message": "stand-in failure"}))
    sys.exit(1)
print(json.dumps({"converged": True}))
`
	// Every run starts with the obligation recorded, as after a change.
	runFrom := func(pending bool, args ...string) ag82Run {
		t.Helper()
		_ = os.Remove(filepath.Join(dir, "restarts"))
		write("journal.json", fmt.Sprintf(`{"version": 1, "domain": "ipa.pilot.internal", "users": {}, "auth_pending": %v}`, pending))
		return runTasks(tasks, vars, nil, args...)
	}
	run := func(args ...string) ag82Run { t.Helper(); return runFrom(true, args...) }
	pending := func() bool {
		t.Helper()
		state, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(state), `"auth_pending": true`)
	}
	// pilotForm is pilot's argv for a deferred set: sorted, compact JSON, one
	// key=value extra var.
	pilotForm := func(deferred ...string) []string {
		encoded, err := json.Marshal(deferred)
		if err != nil {
			t.Fatal(err)
		}
		return []string{"-e", "pilot_deferred_hosts=" + string(encoded)}
	}
	listForm := func(deferred ...string) []string {
		encoded, err := json.Marshal(map[string]any{"pilot_deferred_hosts": deferred})
		if err != nil {
			t.Fatal(err)
		}
		return []string{"-e", string(encoded)}
	}
	contacted := func(label string, result ag82Run, success bool, want ...string) {
		t.Helper()
		if (result.rc == 0) != success {
			t.Fatalf("%s: rc=%d failures=%v\n%s", label, result.rc, result.failures, result.raw)
		}
		if success && len(result.failures) != 0 {
			t.Fatalf("%s: succeeded but recorded (ignored) failures %v\n%s", label, result.failures, result.raw)
		}
		if got := restartsOf(t, dir); !slices.Equal(got, want) {
			t.Fatalf("%s: refreshed %v; want %v (failures=%v)", label, got, want, result.failures)
		}
	}

	// Each prefix collision, in pilot's form and as a real list: only the named
	// hosts are skipped, everything else is refreshed.
	for _, tc := range []struct {
		deferred []string
		want     []string
	}{
		{nil, []string{"client-1", "client-10", "client-2"}},
		{[]string{"client-10"}, []string{"client-1", "client-2"}},
		{[]string{"client-1"}, []string{"client-10", "client-2"}},
		{[]string{"client-1", "client-2"}, []string{"client-10"}},
		{[]string{"client-1", "client-10", "client-2"}, nil},
	} {
		label := fmt.Sprintf("deferred %v", tc.deferred)
		deferred := tc.deferred
		if deferred == nil {
			deferred = []string{}
		}
		// The obligation is cleared only when every enrolled client was
		// refreshed: with any client deferred it stays for a later apply.
		for form, args := range map[string][]string{"pilot's key=value form": pilotForm(deferred...), "list": listForm(deferred...)} {
			contacted(label+" ("+form+")", run(args...), true, tc.want...)
			if got := pending(); got != (len(tc.deferred) > 0) {
				t.Fatalf("%s (%s): auth_pending=%v after the apply; want %v", label, form, got, len(tc.deferred) > 0)
			}
		}
	}
	contacted("pilot_deferred_hosts not given", run(), true, "client-1", "client-10", "client-2")
	if pending() {
		t.Fatal("nothing deferred: the obligation must be cleared")
	}

	// The gate expects exactly the clients the loop was given: client-1 fails
	// its refresh while client-10 is deferred. It was silently dropped by the
	// loop and the gate alike, so the apply reported success.
	write("no-refresh-client-1", "")
	failed := run(pilotForm("client-10")...)
	if failed.rc == 0 {
		t.Fatalf("client-1 did not refresh and is not deferred, yet the apply succeeded\n%s", failed.raw)
	}
	if got := restartsOf(t, dir); !slices.Equal(got, []string{"client-1", "client-2"}) {
		t.Fatalf("refreshed %v; want client-1 and client-2", got)
	}
	got := unfinishedClients(failed.failures)
	if !strings.Contains(got, `[\"client-1\"]`) || strings.Contains(got, "client-10") || !strings.Contains(got, "PARTIAL") {
		t.Fatalf("gate must name exactly client-1: %v", failed.failures)
	}
	if !pending() {
		t.Fatal("a client failed its refresh: the obligation must stay")
	}
	if err := os.Remove(filepath.Join(dir, "no-refresh-client-1")); err != nil {
		t.Fatal(err)
	}

	// Nothing dirty: the refresh and the gate do not run, the acknowledgement
	// does. It reads the resolved list, so that must be defined here too, and
	// with a client deferred it still does not run.
	for _, args := range [][]string{
		{"-e", `{"sudo_test_dirty": false}`},
		append(pilotForm("client-10"), "-e", `{"sudo_test_dirty": false}`),
	} {
		clean := runFrom(false, args...)
		contacted("nothing dirty", clean, true)
		if pending() {
			t.Fatal("nothing dirty: no obligation may appear")
		}
	}

	// A value that cannot be read as a host list fails before any client is
	// touched; it is not silently treated as "nothing deferred".
	for label, args := range map[string][]string{
		"a bare host name":    {"-e", "pilot_deferred_hosts=client-1"},
		"an empty value":      {"-e", "pilot_deferred_hosts="},
		"a number":            {"-e", `{"pilot_deferred_hosts": 5}`},
		"a null":              {"-e", `{"pilot_deferred_hosts": null}`},
		"truncated JSON text": {"-e", `pilot_deferred_hosts=["client-1"`},
	} {
		bad := run(args...)
		if bad.rc == 0 {
			t.Fatalf("%s: an unreadable pilot_deferred_hosts must fail the apply\n%s", label, bad.raw)
		}
		if got := restartsOf(t, dir); len(got) != 0 {
			t.Fatalf("%s: refreshed %v before failing", label, got)
		}
		if !pending() {
			t.Fatalf("%s: the obligation was cleared although nothing was refreshed", label)
		}
	}
}
