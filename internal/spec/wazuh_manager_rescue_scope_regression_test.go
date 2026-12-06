package spec

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// What the ordinary block's rescue puts back after a failed apply (Issue #505 review).
//
// The manager rescue used to recreate wazuh.manager, and wait for port 1514, whenever Step 9 had read the live
// configuration, which is every failure after Step 9: Step 9 only reads (`changed_when: false`), so a register that
// has run says nothing about a change. The Indexer heap added three failure points after Step 9 (Steps 11b-11d),
// so an apply that only changed the heap interrupted the manager's ingestion and analysis for nothing. The Indexer
// rescue had the mirror problem: it looked at the heap rewrite (a file) and not at Step 8 (the process), so a failure
// between the rewrite and the compose up restarted an Indexer that had never been touched. Step 11b waited for the
// cluster on every run that manages the heap, so a cluster that was red for an unrelated reason failed an apply that
// had recreated nothing and sent it into the rescue.
//
// Every case runs the production tasks with real ansible-playbook: the heap input tasks, the stale-fact reset, the
// snapshot, Steps 7, 7a, 7b, 7c (a real `docker compose config`), 9, 11b-11d (a stand-in docker that answers the
// container calls) and the rescue's restore tasks, with their production `when`. The four tasks that need a Docker
// daemon (Step 8, Step 9a and the four rescue recreate/wait tasks) are replaced by recorders that keep the
// production name, tags, register and condition: what ran is read from the recorders, the effective state from the
// bytes of the Compose file and of ossec.conf.

const (
	rsStep7    = "Step 7: Remove the legacy managed UDP syslog_output on migration or disable"
	rsStep7a   = "Step 7a: Retire the managed development-only delivery localfile"
	rsStep8    = "Step 8: Compose up the official single-node project (spec C1-C3, C13)"
	rsStep9    = "Step 9: Read the live manager configuration"
	rsStep9a   = "Step 9a: Recreate the manager when managed configuration drifted"
	rsReset    = "Reset per-run ACL journal completion state"
	rsSnapStat = "Snapshot: inspect files before Wazuh forwarding mutation"
	rsSnapRead = "Snapshot: retain existing configuration content"
	rsSnapHad  = "Snapshot: retain forwarding presence for disable transition"
	rsRestore  = "ROLLBACK — restore the previous files with their original metadata"
	rsRemove   = "ROLLBACK — remove only newly created configuration files"
	rsMgrRe    = "ROLLBACK — recreate manager with its restored source configuration"
	rsMgrWait  = "ROLLBACK — wait for the restored manager agent listener"
	rsIdxRe    = "ROLLBACK — recreate the indexer with its restored heap (spec C13)"
	rsIdxWait  = "ROLLBACK — wait for the restored indexer HTTPS API (spec C13)"
	rsInject   = "INJECT: a synthetic failure at the chosen point"
	rsStale    = "STALE: facts an earlier play of the same run left behind"
)

const (
	rsCleanConf = "<ossec_config>\n  <global>\n    <jsonout_output>yes</jsonout_output>\n  </global>\n</ossec_config>\n"
	// rsLegacyConf holds the block Step 7 removes, written with the production marker.
	rsLegacyConf = "<ossec_config>\n  <global>\n    <jsonout_output>yes</jsonout_output>\n  </global>\n" +
		"<!-- BEGIN ANSIBLE MANAGED BLOCK (wazuh-manager-apply.yml siem forward) -->\n" +
		"  <syslog_output>\n    <server>192.0.2.10</server>\n    <port>514</port>\n  </syslog_output>\n" +
		"<!-- END ANSIBLE MANAGED BLOCK (wazuh-manager-apply.yml siem forward) -->\n</ossec_config>\n"
	// rsProbeConf holds the block Step 7a removes.
	rsProbeConf = "<ossec_config>\n  <global>\n    <jsonout_output>yes</jsonout_output>\n  </global>\n" +
		"<!-- BEGIN PILOT WAZUH DELIVERY PROBE -->\n" +
		"  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/pilot-probe.log</location>\n  </localfile>\n" +
		"<!-- END PILOT WAZUH DELIVERY PROBE -->\n</ossec_config>\n"
)

// rsFakeDocker serves what the tasks under test ask the Docker CLI: the real `docker compose config` (it needs no
// daemon), the live manager configuration from $RS_LIVE_CONF, and the two authenticated Indexer calls.
const rsFakeDocker = `
case "$1" in
  compose) exec "$RS_REAL_DOCKER" "$@" ;;
  exec)
    case "$*" in
      *manager-1*cat*) cat "$RS_LIVE_CONF" ;;
      *_cluster/health*) printf '{"cluster_name":"wazuh-cluster","status":"%s","timed_out":false}\n' "$RS_HEALTH" ;;
      *_nodes/_local/jvm*)
        if [ -n "$RS_JVM_FAIL" ]; then echo "curl: (22) The requested URL returned error: 503" >&2; exit 22; fi
        cat "$RS_JVM_JSON" ;;
      *) echo "unexpected docker $*" >&2; exit 9 ;;
    esac ;;
  *) echo "unexpected docker $*" >&2; exit 9 ;;
esac
`

// rsCase is one failed (or finished) apply.
type rsCase struct {
	name string
	// heap is wazuh_indexer_heap_mb; nil leaves the heap unmanaged.
	heap any
	// composeRendered starts from a Compose file that already renders heap (4096).
	composeRendered bool
	conf, live      string
	// failAfter is the production task (by name prefix) after which a synthetic failure is injected; "" injects none.
	failAfter string
	// step8Changed / step8Fails / step9aFails drive the recorders of the two compose-up tasks.
	step8Changed, step8Fails, step9aFails bool
	health                                string // cluster status the stand-in answers; default yellow
	jvmFails                              bool   // the JVM call fails; otherwise it answers 4096 MiB, so Step 11d passes
	tags                                  string
	stale                                 bool

	// What the case must show.
	wantFailed                     string // the first failed task ("" = the block finishes)
	wantMgr, wantIdx               bool   // manager recreate+wait ran / indexer recreate+wait ran
	want7, want7a, want9a, want11b bool
}

// rsRecorder turns a production task that needs a Docker daemon into a task that records it ran: the name, tags,
// register and `when` stay the production ones.
func rsRecorder(task map[string]any, changed, failed bool) map[string]any {
	for key := range task {
		if strings.HasPrefix(key, "ansible.") || strings.HasPrefix(key, "community.") {
			delete(task, key)
		}
	}
	for _, key := range []string{"retries", "delay", "until"} {
		delete(task, key)
	}
	task["ansible.builtin.shell"] = "true"
	// A failed docker module reports changed=false (AGENTS.md 4.5 point 19): the stand-in does the same, so a
	// condition that reads only `changed` cannot see the failure.
	task["changed_when"] = changed && !failed
	task["failed_when"] = failed
	return task
}

// rsSandbox points the production snapshot list at a temporary directory; the expression that appends the Compose
// file and the manager configuration stay the production ones.
func rsSandbox(t *testing.T, root string, task map[string]any) {
	t.Helper()
	loop, _ := task["loop"].(string)
	for from, to := range map[string]string{
		"'/etc/hosts'":                              "'" + filepath.Join(root, "hosts") + "'",
		"'/etc/rsyslog.d/31-pilot-wazuh.conf'":      "'" + filepath.Join(root, "31-pilot-wazuh.conf") + "'",
		"'/etc/rsyslog.d/pilot-wazuh/profile.json'": "'" + filepath.Join(root, "profile.json") + "'",
		"'/etc/apparmor.d/local/usr.sbin.rsyslogd'": "'" + filepath.Join(root, "usr.sbin.rsyslogd") + "'",
	} {
		if !strings.Contains(loop, from) {
			t.Fatalf("the production snapshot list no longer contains %s", from)
		}
		loop = strings.ReplaceAll(loop, from, to)
	}
	task["loop"] = loop
}

// rsRun runs one case and returns the result with the files' bytes before and after.
type rsOutcome struct {
	res                       heapResult
	composeBefore, confBefore string
	composeAfter, confAfter   string
}

func rsRun(t *testing.T, tc rsCase) rsOutcome {
	t.Helper()
	real := requireDockerCompose(t)
	root := t.TempDir()
	dir := filepath.Join(root, "stack")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(root, "ossec.conf")
	live := filepath.Join(root, "live-ossec.conf")
	writeFile(t, conf, tc.conf)
	writeFile(t, live, tc.live)
	jvm := filepath.Join(root, "jvm.json")
	writeFile(t, jvm, heapJVMDocument(t, 1, 4096*mib, 4096*mib, "true"))

	compose := heapFixtureText(t)
	if tc.composeRendered {
		compose = heapVariant(t, compose, heapUpstreamLine, `      - "OPENSEARCH_JAVA_OPTS=-Xms4g -Xmx4g"`)
	}

	play := loadFirstPlay(t, "wazuh-manager-apply.yml")
	pick := func(name string) map[string]any { return findNamedTask(t, play, name) }
	step8 := rsRecorder(pick(rsStep8), tc.step8Changed, tc.step8Fails)
	step9a := rsRecorder(pick(rsStep9a), true, tc.step9aFails)
	snapStat := pick(rsSnapStat)
	rsSandbox(t, root, snapStat)
	b11b := pick(heapJVMTasks[0])
	b11b["retries"], b11b["delay"] = 3, 0

	block := []any{snapStat, pick(rsSnapRead), pick(rsSnapHad),
		pick(rsStep7), pick(rsStep7a),
		pick(heapWriteTasks[0]), pick(heapWriteTasks[1]), pick(heapWriteTasks[2]), pick(heapWriteTasks[3]),
		step8, pick(rsStep9), step9a, b11b, pick(heapJVMTasks[1]), pick(heapJVMTasks[2])}
	if tc.failAfter != "" {
		inject := map[string]any{"name": rsInject, "tags": []any{"always"}, "ansible.builtin.fail": map[string]any{"msg": "synthetic failure"}}
		var withInject []any
		found := false
		for _, item := range block {
			withInject = append(withInject, item)
			if name, _ := item.(map[string]any)["name"].(string); strings.HasPrefix(name, tc.failAfter) {
				withInject = append(withInject, inject)
				found = true
			}
		}
		if !found {
			t.Fatalf("no task starts with %q", tc.failAfter)
		}
		block = withInject
	}
	rescue := []any{pick(rsRestore), pick(rsRemove),
		rsRecorder(pick(rsMgrRe), false, false), rsRecorder(pick(rsMgrWait), false, false),
		rsRecorder(pick(rsIdxRe), false, false), rsRecorder(pick(rsIdxWait), false, false)}

	extra := []any{}
	if tc.stale {
		// What an earlier play of the same run (audit-log-forwarding in site.yml, or an earlier wazuh-manager run
		// with other tags) left in the host's facts: every result "changed", the live read present.
		changed := map[string]any{"changed": true}
		extra = append(extra, map[string]any{"name": rsStale, "tags": []any{"always"}, "ansible.builtin.set_fact": map[string]any{
			"siem_forward_conf_result": changed, "wazuh_legacy_forward_conf_result": changed,
			"wazuh_delivery_probe_conf_result": changed, "wazuh_manager_drift_recreate": changed,
			"wazuh_indexer_heap_rewrite": changed, "wazuh_compose_result": changed,
			"wazuh_live_config": map[string]any{"rc": 0, "stdout": "stale"}}})
	}
	extra = append(extra, pick(rsReset), map[string]any{"block": block, "rescue": rescue})

	health := tc.health
	if health == "" {
		health = "yellow"
	}
	vars := map[string]any{"ansible_memtotal_mb": heapDefaultMemMiB}
	if tc.heap != nil {
		vars["wazuh_indexer_heap_mb"] = tc.heap
	}
	env := []string{"RS_REAL_DOCKER=" + real, "RS_LIVE_CONF=" + live, "RS_HEALTH=" + health, "RS_JVM_JSON=" + jvm}
	if tc.jvmFails {
		env = append(env, "RS_JVM_FAIL=1")
	}
	var args []string
	if tc.tags != "" {
		args = []string{"--tags", tc.tags}
	}
	res := runHeap(t, heapCase{vars: vars, dir: dir, compose: compose,
		playVars:   map[string]any{"wazuh_manager_conf": conf},
		tasks:      heapInputTasks,
		extraTasks: extra,
		fakeDocker: rsFakeDocker, env: env, args: args})
	return rsOutcome{res: res, composeBefore: compose, confBefore: tc.conf,
		composeAfter: res.readCompose(t), confAfter: readFile(t, conf)}
}

// rsCases covers the matrix of §5.12: each recreate has a case that must fire and a case that must not.
func rsCases() []rsCase {
	return []rsCase{
		{
			// 1. Only the heap changed and Step 11c fails: the Indexer was recreated from the new file, the manager
			// was never touched.
			name: "only the heap changed and 11c fails", heap: 4096, conf: rsCleanConf, live: rsCleanConf,
			step8Changed: true, jvmFails: true,
			wantFailed: heapJVMTasks[1], wantIdx: true, want11b: true,
		},
		{
			// 2. The heap was already rendered, Step 8 changed nothing, the cluster is red: Step 11b does not wait, the
			// failure of Step 11c leaves nothing to put back.
			name: "heap unchanged, cluster red, 11c fails", heap: 4096, composeRendered: true, conf: rsCleanConf, live: rsCleanConf,
			health: "red", jvmFails: true,
			wantFailed: heapJVMTasks[1],
		},
		{
			// 2b. The same host with a JVM that runs the rendered heap: the apply succeeds although the cluster is red
			// (it recreated nothing, so it is not waiting for shards to recover); Step 11d still checks the JVM.
			name: "heap unchanged, cluster red, the JVM is right: the apply succeeds", heap: 4096, composeRendered: true, conf: rsCleanConf, live: rsCleanConf,
			health: "red",
		},
		{
			// 2c. The Indexer was recreated (Step 8 changed) and the cluster stays red: Step 11b fails the apply and the
			// rescue puts the Indexer back.
			name: "heap changed, Step 8 changed, cluster stays red", heap: 4096, conf: rsCleanConf, live: rsCleanConf,
			step8Changed: true, health: "red",
			wantFailed: heapJVMTasks[0], wantIdx: true, want11b: true,
		},
		{
			// 3. The legacy block is in the file and in the live configuration: Step 7 changed, Step 9a recreated the
			// manager, then Step 11c fails: the manager and the Indexer are both put back (the direction that must fire).
			name: "legacy block in the file and live, 11c fails", heap: 4096, conf: rsLegacyConf, live: rsLegacyConf,
			step8Changed: true, jvmFails: true,
			wantFailed: heapJVMTasks[1], wantMgr: true, wantIdx: true, want7: true, want9a: true, want11b: true,
		},
		{
			// 4. Only Step 7 changed the file, the live configuration has no marker (9a is skipped).
			name: "only Step 7 changed the file", conf: rsLegacyConf, live: rsCleanConf, failAfter: "Step 9a:",
			wantFailed: rsInject, wantMgr: true, want7: true,
		},
		{
			// 4b. The same for Step 7a.
			name: "only Step 7a changed the file", conf: rsProbeConf, live: rsCleanConf, failAfter: "Step 9a:",
			wantFailed: rsInject, wantMgr: true, want7a: true,
		},
		{
			// 5. The file is clean but the live configuration still carries the marker: Step 9a recreated the manager.
			name: "clean file, live marker: Step 9a changed", conf: rsCleanConf, live: rsLegacyConf, failAfter: "Step 9a:",
			wantFailed: rsInject, wantMgr: true, want9a: true,
		},
		{
			name: "clean file, live probe marker: Step 9a changed", conf: rsCleanConf, live: rsProbeConf, failAfter: "Step 9a:",
			wantFailed: rsInject, wantMgr: true, want9a: true,
		},
		{
			// 6. Step 9a itself fails: the manager may be gone, it is recreated.
			name: "Step 9a fails", conf: rsCleanConf, live: rsLegacyConf, step9aFails: true,
			wantFailed: rsStep9a, wantMgr: true, want9a: true,
		},
		{
			// 7. A failure after the rewrite and before Step 8: the Indexer still runs the old heap and the restored
			// file says the same, so nothing is recreated.
			name: "failure between the rewrite and Step 8", heap: 4096, conf: rsCleanConf, live: rsCleanConf,
			failAfter: "Step 7c: Gate", wantFailed: rsInject,
		},
		{
			// 8. Step 8 itself fails after the rewrite: the compose up may have stopped the old Indexer, it is recreated.
			name: "Step 8 fails after the rewrite", heap: 4096, conf: rsCleanConf, live: rsCleanConf, step8Fails: true,
			wantFailed: rsStep8, wantIdx: true,
		},
		{
			// 9. A host that does not manage the heap, no marker anywhere, a failure at the end of the block.
			name: "unmanaged host, nothing touched, late failure", conf: rsCleanConf, live: rsCleanConf, failAfter: "Step 11d",
			wantFailed: rsInject,
		},
		{
			// 10a. Stale facts from an earlier play, a failure before this run touched anything: the reset makes every
			// one of them "skipped", so nothing is recreated (without it: manager and Indexer both).
			name: "stale facts, failure before Step 7", heap: 4096, conf: rsCleanConf, live: rsCleanConf, stale: true,
			failAfter: rsSnapHad, wantFailed: rsInject,
		},
		{
			// 10b. The same stale facts and the run of case 1: the result is case 1's.
			name: "stale facts, only the heap changed and 11c fails", heap: 4096, conf: rsCleanConf, live: rsCleanConf, stale: true,
			step8Changed: true, jvmFails: true,
			wantFailed: heapJVMTasks[1], wantIdx: true, want11b: true,
		},
		{
			// 11a. --tags C13: Steps 7, 7a, 9 and 9a are not selected, so the manager is never touched, whatever the
			// files hold; the Indexer follows the heap rule.
			name: "tags C13: the manager is not touched", heap: 4096, conf: rsLegacyConf, live: rsLegacyConf, tags: "C13",
			step8Changed: true, jvmFails: true,
			wantFailed: heapJVMTasks[1], wantIdx: true, want11b: true,
		},
		{
			name: "tags C13, heap already rendered: nothing is recreated", heap: 4096, composeRendered: true, conf: rsLegacyConf, live: rsLegacyConf, tags: "C13",
			jvmFails: true, wantFailed: heapJVMTasks[1],
		},
		{
			// 11b. --tags C11: the manager is touched (Step 7 and 9a), the Indexer is not (Steps 7b and 8 are not selected).
			name: "tags C11: the Indexer is not touched", heap: 4096, conf: rsLegacyConf, live: rsLegacyConf, tags: "C11",
			failAfter: "Step 9a:", wantFailed: rsInject, wantMgr: true, want7: true, want9a: true,
		},
	}
}

func TestRegression_WazuhManagerRescueRecreatesOnlyWhatTheRunTouched(t *testing.T) {
	t.Parallel()
	requireDockerCompose(t)
	for _, tc := range rsCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := rsRun(t, tc)
			res := out.res
			if !res.exitOK {
				t.Fatalf("the run did not end in a handled rescue (failed %q: %s)\n%s", res.failedName, res.failedMsg, res.output)
			}
			if res.failedName != tc.wantFailed {
				t.Fatalf("first failed task = %q (%s), want %q", res.failedName, res.failedMsg, tc.wantFailed)
			}
			// Premises: the case is what it says it is.
			for _, p := range []struct {
				name string
				got  bool
				want bool
			}{
				{"Step 7 changed the file", res.by[rsStep7].Changed, tc.want7},
				{"Step 7a changed the file", res.by[rsStep7a].Changed, tc.want7a},
				{"Step 9a ran", res.ran(rsStep9a), tc.want9a},
				{"Step 11b ran", res.ran(heapJVMTasks[0]), tc.want11b},
			} {
				if p.got != p.want {
					t.Errorf("%s = %v, want %v", p.name, p.got, p.want)
				}
			}
			// The effect: what the rescue recreated and waited for.
			for _, p := range []struct {
				what string
				got  bool
				want bool
			}{
				{"manager recreated", res.ran(rsMgrRe), tc.wantMgr},
				{"port 1514 waited for", res.ran(rsMgrWait), tc.wantMgr},
				{"indexer recreated", res.ran(rsIdxRe), tc.wantIdx},
				{"indexer 401 waited for", res.ran(rsIdxWait), tc.wantIdx},
			} {
				if p.got != p.want {
					t.Errorf("%s = %v, want %v", p.what, p.got, p.want)
				}
			}
			// The files: a failed run is put back byte for byte; a finished run keeps what it wrote.
			if tc.wantFailed != "" {
				if out.composeAfter != out.composeBefore {
					t.Error("the rescue did not put the Compose file back byte for byte")
				}
				if out.confAfter != out.confBefore {
					t.Error("the rescue did not put ossec.conf back byte for byte")
				}
			} else if out.composeAfter != out.composeBefore {
				t.Error("a run that rendered nothing changed the Compose file")
			}
		})
	}
}

// TestRegression_WazuhManagerRescueConditionsAreOneRulePerContainer is the structure behind the matrix: the two
// manager rescue tasks (recreate, wait for 1514) have the same condition, and so do the two Indexer rescue tasks;
// every result the conditions read is reset by an `always` task and registered by exactly one production task
// whose tags are the tags of the task it stands for; no other playbook registers the same name (a register outlives
// its play, and site.yml runs audit-log-forwarding before wazuh-manager).
func TestRegression_WazuhManagerRescueConditionsAreOneRulePerContainer(t *testing.T) {
	t.Parallel()
	_, by := heapTaskList(t)
	when := func(name string) string {
		task := by[name]
		if task == nil {
			t.Fatalf("no task %q", name)
		}
		switch w := task["when"].(type) {
		case []any:
			var parts []string
			for _, c := range w {
				parts = append(parts, strings.Join(strings.Fields(fmt.Sprint(c)), " "))
			}
			return strings.Join(parts, "\n")
		default:
			return strings.Join(strings.Fields(fmt.Sprint(w)), " ")
		}
	}
	if when(rsMgrRe) != when(rsMgrWait) {
		t.Errorf("the manager recreate and its 1514 wait must share one condition:\n%s\n---\n%s", when(rsMgrRe), when(rsMgrWait))
	}
	if when(rsIdxRe) != when(rsIdxWait) {
		t.Errorf("the Indexer recreate and its 401 wait must share one condition:\n%s\n---\n%s", when(rsIdxRe), when(rsIdxWait))
	}

	// The manager rule keeps the old condition and adds the run's own evidence.
	mgr := when(rsMgrRe)
	for _, want := range []string{
		"wazuh_live_config is defined and not (wazuh_live_config is skipped)",
		"wazuh_legacy_forward_conf_result is changed",
		"wazuh_delivery_probe_conf_result is changed",
		"wazuh_manager_drift_recreate is changed",
		"wazuh_manager_drift_recreate is failed",
	} {
		if !strings.Contains(mgr, want) {
			t.Errorf("the manager rescue condition lacks %q:\n%s", want, mgr)
		}
	}
	// Files (Steps 7 and 7a) count when changed; Step 9a is a process and counts when changed or failed
	// (AGENTS.md 4.5 point 19). A bare read result (Step 9) never counts.
	if strings.Contains(mgr, "wazuh_legacy_forward_conf_result is failed") || strings.Contains(mgr, "wazuh_delivery_probe_conf_result is failed") {
		t.Errorf("a file result counts only when changed:\n%s", mgr)
	}
	if strings.Contains(strings.Replace(mgr, "wazuh_live_config is defined and not (wazuh_live_config is skipped)", "", 1), "wazuh_live_config") {
		t.Errorf("Step 9 only reads the live configuration; it must not be evidence that the manager was touched:\n%s", mgr)
	}

	// The Indexer rule: the rewrite (a file) changed AND Step 8 (a process) changed or failed.
	idx := when(rsIdxRe)
	for _, want := range []string{
		"wazuh_indexer_heap_rewrite is defined",
		"wazuh_indexer_heap_rewrite is changed",
		"wazuh_compose_result is defined",
		"wazuh_compose_result is changed or wazuh_compose_result is failed",
	} {
		if !strings.Contains(idx, want) {
			t.Errorf("the Indexer rescue condition lacks %q:\n%s", want, idx)
		}
	}
	if strings.Contains(idx, "wazuh_indexer_heap_rewrite is failed") {
		t.Errorf("a failed rewrite changed nothing: it must not count as touching the running Indexer:\n%s", idx)
	}

	// Step 11b waits only for a run whose compose up changed something; 11c and 11d stay unconditional beyond the heap.
	if w := when(heapJVMTasks[0]); !strings.Contains(w, "wazuh_indexer_heap_managed | bool") || !strings.Contains(w, "(wazuh_compose_result | default({})) is changed") {
		t.Errorf("Step 11b must wait only after a compose up that changed something (read with default, it is skipped under --tags):\n%s", w)
	}
	for _, name := range heapJVMTasks[1:] {
		if w := when(name); w != "wazuh_indexer_heap_managed | bool" {
			t.Errorf("%q is the effective-state check of every apply that manages the heap, got when: %s", name, w)
		}
	}

	// Every result the rescue reads is reset by an `always` task, to the value a skipped task registers.
	reset, _ := by[rsReset]["ansible.builtin.set_fact"].(map[string]any)
	if tags := heapTags(by[rsReset]); len(tags) != 1 || tags[0] != "always" {
		t.Errorf("the reset must be tagged always, got %v", tags)
	}
	setters := map[string]string{
		"wazuh_legacy_forward_conf_result": rsStep7,
		"wazuh_delivery_probe_conf_result": rsStep7a,
		"wazuh_manager_drift_recreate":     rsStep9a,
		"wazuh_indexer_heap_rewrite":       heapRewriteTask,
		"wazuh_compose_result":             rsStep8,
		"wazuh_live_config":                rsStep9,
	}
	for register, setter := range setters {
		value, ok := reset[register].(map[string]any)
		if !ok || value["skipped"] != true || len(value) != 1 {
			t.Errorf("the reset must set %s to {skipped: true}, got %v", register, reset[register])
		}
		if got := by[setter]["register"]; got != register {
			t.Errorf("task %q registers %v, want %s", setter, got, register)
		}
	}
	for _, pair := range [][2]string{{rsStep7, rsStep9}, {rsStep7a, rsStep9}, {rsStep9a, rsStep9}} {
		if fmt.Sprint(heapTags(by[pair[0]])) != fmt.Sprint(heapTags(by[pair[1]])) {
			t.Errorf("%q and %q must carry the same tags: a --tags run that rewrites the file also reads the live configuration", pair[0], pair[1])
		}
	}
	for _, name := range []string{heapRewriteTask, heapJVMTasks[0]} {
		if fmt.Sprint(heapTags(by[name])) != fmt.Sprint(heapTags(by[rsStep8])) {
			t.Errorf("%q and Step 8 must carry the same tags, got %v and %v", name, heapTags(by[name]), heapTags(by[rsStep8]))
		}
	}

	// No other playbook registers one of these names, and wazuh-manager no longer registers the audit playbook's
	// name: a register outlives its play, and site.yml runs audit-log-forwarding first.
	var files []string
	if err := filepath.WalkDir("../../playbooks", func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && (strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml")) {
			files = append(files, path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if filepath.Base(file) == "wazuh-manager-apply.yml" {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for register := range setters {
			if regexp.MustCompile(`(?m)^\s*register:\s*` + register + `\s*$`).Match(raw) {
				t.Errorf("%s also registers %s: the value outlives the play and could be read by wazuh-manager's rescue", file, register)
			}
		}
	}
	raw, err := os.ReadFile("../../playbooks/apply/wazuh-manager-apply.yml")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`\bsiem_forward_conf_result\b`).Match(raw) {
		t.Error("wazuh-manager-apply.yml must not use siem_forward_conf_result: audit-log-forwarding registers it and site.yml runs that playbook first")
	}
}
