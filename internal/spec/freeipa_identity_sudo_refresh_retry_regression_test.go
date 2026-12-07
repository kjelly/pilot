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
)

// Issue #470: the sudo full refresh made one attempt per client, so a client
// that was briefly slow to grant sudo (the ssh plugin waits 7 s for the become
// prompt: an unreachable result) or whose refresh landed after the wait gave up
// made the whole apply PARTIAL, and only repeating the whole apply cured it. The
// attempts now run in rounds inside the apply (tasks/freeipa-identity-sudo-
// refresh-round.yml): a planner (the helper's `plan` mode) reads each round's
// results, from the structure of Ansible's result and the helper's own JSON,
// and says which clients are finished, which get another attempt (a full one,
// or a confirmation that reads the marker again before restarting SSSD again),
// and which stop with the original diagnostics because trying again cannot
// help. These tests cover, in order: the planner on result shapes captured from
// real Ansible (ansible-core 2.19.2: a become timeout, a refused sudo, a task
// timeout, a missing program), every reason the helper reports read back by the
// planner, the confirm mode, and the production tasks end to end with real
// Ansible and its real sudo become plugin pointed at a fake sudo. The shape of
// an unreachable/refused sudo over real ssh is the same structure (unreachable;
// failed without a return code) and is captured on a vm-target by the evidence
// run, not here.

// planSudoRefresh runs the production file in plan mode and returns its JSON.
func planSudoRefresh(t *testing.T, input map[string]any) (out map[string]any, stderr string, rc int) {
	t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, rc := runSudoRefreshHelper(t, readSudoRefreshProgram(t), "controller", string(body))
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("plan printed %q (stderr %q): %v", stdout, stderr, err)
	}
	return out, stderr, rc
}

// sudoRefreshReasons reads REASONS from the production file.
func sudoRefreshReasons(t *testing.T) map[string]string {
	t.Helper()
	script := `import json, sys
ns = {"__name__": "production"}
exec(compile(open(sys.argv[1]).read(), sys.argv[1], "exec"), ns)
print(json.dumps(ns["REASONS"]))`
	out, err := exec.Command("python3", "-B", "-c", script, sudoRefreshProgram).Output()
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	if err := json.Unmarshal(out, &reasons); err != nil {
		t.Fatal(err)
	}
	return reasons
}

func planState(todo ...map[string]any) map[string]any {
	given := []any{}
	for _, entry := range todo {
		given = append(given, entry)
	}
	return map[string]any{"todo": given}
}

func refreshTodo(host string) map[string]any { return map[string]any{"host": host, "mode": "refresh"} }

func TestRegression_IdentitySudoRefreshPlannerReadsRealResultShapes(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	// Result shapes recorded from ansible-core 2.19.2 running this task (a loop
	// item, ignore_errors and ignore_unreachable) against a local connection whose
	// sudo is a script: the plugin's own messages, not text written for this test.
	becomeTimeout := map[string]any{"msg": "Task failed: Timed out waiting for become success.", "unreachable": true}
	becomeDenied := map[string]any{"failed": true,
		"msg": "Task failed: Premature end of stream waiting for become success.\n>>> Standard Error\nsudo: a password is required"}
	taskTimeout := map[string]any{"failed": true, "msg": "Task failed: Timed out after 1 second(s).", "timedout": map[string]any{"period": 1}}
	programMissing := map[string]any{"failed": true, "msg": "Error executing command.", "rc": 2, "stdout": "", "stderr": ""}
	helperRC1NoJSON := map[string]any{"failed": true, "msg": "non-zero return code", "rc": 1, "stderr": "boom", "stdout": ""}
	converged := map[string]any{"rc": 0, "stdout": `{"converged": true, "waited": 2.1}`, "stderr": ""}
	notConverged := map[string]any{"rc": 0, "stdout": `{"converged": false}`, "stderr": ""}
	refreshTimeout := map[string]any{"failed": true, "msg": "non-zero return code", "rc": 1,
		"stdout": `{"before": 5, "restarted": 100, "ok": false, "reason": "refresh-timeout", "retry": "confirm", "message": "did not complete"}`,
		"stderr": "did not complete"}
	restartFailed := map[string]any{"failed": true, "msg": "non-zero return code", "rc": 1,
		"stdout": `{"ok": false, "reason": "restart-failed", "retry": "none", "message": "systemctl restart sssd failed (rc=5); SSSD is active"}`,
		"stderr": "systemctl restart sssd failed (rc=5); SSSD is active"}
	// The client's process ended before the helper printed anything, after the
	// become plugin had its success marker (a fake sudo that grants the shell and
	// then refuses like sudo for an unknown user, exit 1), recorded from
	// ansible-core 2.19.2: no stdout/stderr, the output is module_stdout or
	// module_stderr next to a return code.
	notInSudoersStderr := map[string]any{"failed": true, "changed": false, "rc": 1,
		"msg":           "Module result deserialization failed: No start of json char found",
		"module_stderr": "sudo: sorry, you are not in the sudoers file\n", "module_stdout": ""}
	notInSudoersStdout := map[string]any{"failed": true, "changed": false, "rc": 1,
		"msg":           "Module result deserialization failed: No start of json char found",
		"module_stdout": "sudo: sorry, you are not in the sudoers file\n", "module_stderr": ""}
	// A helper reason the planner does not know must not read as a retryable one.
	unknownReason := map[string]any{"failed": true, "rc": 1, "stdout": `{"ok": false, "reason": "something-new", "retry": "retrigger"}`, "stderr": "x"}

	cases := []struct {
		name   string
		result map[string]any // nil: the task registered nothing for the client
		reason string         // "" = finished
		retry  string
		next   map[string]any // the entry for the next round; nil = none
		inMsg  string
	}{
		{"become timeout (unreachable): another full attempt", becomeTimeout, "unreachable", "retrigger", refreshTodo("c1"), "Timed out waiting for become success"},
		{"refused sudo (failed, no return code): stop with the diagnostics", becomeDenied, "task-failed", "none", nil, "sudo: a password is required"},
		{"task timeout: another full attempt", taskTimeout, "task-timeout", "retrigger", refreshTodo("c1"), "Timed out after 1 second"},
		{"program not found (rc 2, no helper output): stop", programMissing, "helper-no-output", "none", nil, "Error executing command"},
		{"helper failed without JSON: stop, with its stderr", helperRC1NoJSON, "helper-no-output", "none", nil, "boom"},
		{"helper exited 0 without a finished refresh: stop", notConverged, "helper-no-output", "none", nil, "without reporting a finished refresh"},
		{"the refresh did not show in time: confirm it with the attempt's own evidence", refreshTimeout, "refresh-timeout", "confirm",
			map[string]any{"host": "c1", "mode": "confirm", "before": float64(5), "restarted": float64(100)}, "did not complete"},
		{"restart failed: stop", restartFailed, "restart-failed", "none", nil, "systemctl restart sssd failed (rc=5)"},
		{"process ended without JSON, output in module_stderr: stop, with sudo's own words", notInSudoersStderr, "helper-no-output", "none", nil,
			"Module result deserialization failed: No start of json char found; sudo: sorry, you are not in the sudoers file"},
		{"process ended without JSON, output in module_stdout: stop, with sudo's own words", notInSudoersStdout, "helper-no-output", "none", nil,
			"Module result deserialization failed: No start of json char found; sudo: sorry, you are not in the sudoers file"},
		{"a reason the planner does not know: stop", unknownReason, "helper-no-output", "none", nil, "x"},
		{"skipped: stop (never counted as done)", map[string]any{"skipped": true}, "skipped", "none", nil, "skipped"},
		{"no result for an attempt that was given: stop", nil, "no-result", "none", nil, "registered no result"},
		{"finished", converged, "", "", nil, ""},
	}
	reasons := sudoRefreshReasons(t)
	covered := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			results := []any{}
			if tc.result != nil {
				row := map[string]any{"item": refreshTodo("c1")}
				for k, v := range tc.result {
					row[k] = v
				}
				results = append(results, row)
			}
			out, stderr, rc := planSudoRefresh(t, map[string]any{"mode": "plan", "round": 1, "max_rounds": 3,
				"clients": []string{"c1"}, "state": planState(refreshTodo("c1")), "results": results})
			if rc != 0 {
				t.Fatalf("plan rc=%d stderr=%q out=%v", rc, stderr, out)
			}
			todo, _ := out["todo"].([]any)
			if tc.reason == "" {
				if fmt.Sprint(out["done"]) != "[c1]" || len(todo) != 0 || fmt.Sprint(out["unfinished"]) != "[]" {
					t.Fatalf("a finished attempt must be done with nothing left: %v", out)
				}
				return
			}
			covered[tc.reason] = true
			last, _ := out["last"].(map[string]any)["c1"].(map[string]any)
			if last["reason"] != tc.reason || last["retry"] != tc.retry || reasons[tc.reason] != tc.retry && tc.reason != "helper-no-output" {
				t.Fatalf("last = %v; want reason %q retry %q (table says %q)", last, tc.reason, tc.retry, reasons[tc.reason])
			}
			if !strings.Contains(fmt.Sprint(last["message"]), tc.inMsg) {
				t.Fatalf("the original diagnostics were lost: message %q lacks %q", last["message"], tc.inMsg)
			}
			if fmt.Sprint(out["unfinished"]) != "[c1]" || fmt.Sprint(out["done"]) != "[]" {
				t.Fatalf("an attempt that did not finish must leave the client unfinished: %v", out)
			}
			switch {
			case tc.next == nil && len(todo) != 0:
				t.Fatalf("no further attempt may be planned, got %v", todo)
			case tc.next != nil && (len(todo) != 1 || fmt.Sprint(todo[0]) != fmt.Sprint(tc.next)):
				t.Fatalf("next round = %v; want [%v]", todo, tc.next)
			}
		})
	}
	// Every reason the planner itself decides on has a case above; the ones the
	// helper reports are covered by the next test.
	for _, reason := range []string{"unreachable", "task-timeout", "task-failed", "helper-no-output", "skipped", "no-result"} {
		if !covered[reason] {
			t.Errorf("planner-side reason %q has no case", reason)
		}
	}
}

// Rounds: finished clients stay finished and are not contacted again, a client
// that finishes on a later round is done whatever the earlier rounds saw, and
// the last allowed attempt plans nothing but keeps the reason.
func TestRegression_IdentitySudoRefreshPlannerAcrossRounds(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	row := func(host string, extra map[string]any) map[string]any {
		r := map[string]any{"item": refreshTodo(host)}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	unreachable := map[string]any{"msg": "Task failed: Timed out waiting for become success.", "unreachable": true}
	converged := map[string]any{"rc": 0, "stdout": `{"converged": true}`}
	clients := []string{"a", "b", "c"}
	round0, _, rc := planSudoRefresh(t, map[string]any{"mode": "plan", "round": 0, "max_rounds": 3, "clients": clients})
	if rc != 0 || fmt.Sprint(round0["todo"]) != "[map[host:a mode:refresh] map[host:b mode:refresh] map[host:c mode:refresh]]" {
		t.Fatalf("round 0 must give every client a full first attempt: rc=%d %v", rc, round0)
	}
	round1, _, _ := planSudoRefresh(t, map[string]any{"mode": "plan", "round": 1, "max_rounds": 3, "clients": clients, "state": round0,
		"results": []any{row("a", converged), row("b", unreachable), row("c", unreachable)}})
	if fmt.Sprint(round1["done"]) != "[a]" || fmt.Sprint(round1["todo"]) != "[map[host:b mode:refresh] map[host:c mode:refresh]]" {
		t.Fatalf("after round 1: %v", round1)
	}
	round2, _, _ := planSudoRefresh(t, map[string]any{"mode": "plan", "round": 2, "max_rounds": 3, "clients": clients, "state": round1,
		"results": []any{row("b", converged), row("c", unreachable)}})
	if fmt.Sprint(round2["done"]) != "[a b]" || fmt.Sprint(round2["todo"]) != "[map[host:c mode:refresh]]" || fmt.Sprint(round2["attempts"]) != "map[a:1 b:2 c:2]" {
		t.Fatalf("after round 2 (b finished on its second attempt, c did not): %v", round2)
	}
	if _, stale := round2["last"].(map[string]any)["b"]; stale {
		t.Fatalf("a client that finished still carries its earlier failure: %v", round2["last"])
	}
	round3, _, _ := planSudoRefresh(t, map[string]any{"mode": "plan", "round": 3, "max_rounds": 3, "clients": clients, "state": round2,
		"results": []any{row("c", unreachable)}})
	last, _ := round3["last"].(map[string]any)["c"].(map[string]any)
	if fmt.Sprint(round3["todo"]) != "[]" || fmt.Sprint(round3["unfinished"]) != "[c]" || last["attempts"] != float64(3) || last["reason"] != "unreachable" {
		t.Fatalf("the last attempt must plan nothing and keep the reason: %v", round3)
	}
	// A client the plan does not know about is never reported as done, and a
	// result the plan did not ask for does not make a client done.
	stray, _, _ := planSudoRefresh(t, map[string]any{"mode": "plan", "round": 1, "max_rounds": 3, "clients": []string{"a"},
		"state": planState(refreshTodo("a")), "results": []any{row("stranger", converged)}})
	if fmt.Sprint(stray["done"]) != "[]" || fmt.Sprint(stray["unfinished"]) != "[a]" {
		t.Fatalf("a result for a client that was not asked cannot finish another: %v", stray)
	}
	// Malformed input fails loudly (a planner that guessed would let the apply pass).
	_, stderr, rc := planSudoRefresh(t, map[string]any{"mode": "plan", "round": 1})
	if rc != 1 || !strings.Contains(stderr, "clients") {
		t.Fatalf("a plan without clients must fail: rc=%d stderr=%q", rc, stderr)
	}
}

// A confirmation only reads the marker, so when it could not run (the client was
// unreachable, the task timed out) it is confirmed again with the same evidence
// instead of turning into a second restart; what it found out when it did run is
// decided as before. Every case is bounded by the number of attempts.
func TestRegression_IdentitySudoRefreshConfirmRoundKeepsConfirming(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	confirmTodo := map[string]any{"host": "c1", "mode": "confirm", "before": float64(5), "restarted": float64(100)}
	unreachable := map[string]any{"msg": "Task failed: Timed out waiting for become success.", "unreachable": true}
	taskTimeout := map[string]any{"failed": true, "msg": "Task failed: Timed out after 1 second(s).", "timedout": map[string]any{"period": 1}}
	notConfirmed := map[string]any{"failed": true, "rc": 1, "stderr": "not confirmed",
		"stdout": `{"before": 5, "restarted": 100, "ok": false, "reason": "refresh-not-confirmed", "retry": "retrigger", "message": "not confirmed"}`}
	refused := map[string]any{"failed": true, "msg": "Task failed: Premature end of stream waiting for become success.\n>>> Standard Error\nsudo: a password is required"}
	cases := []struct {
		name   string
		given  map[string]any // the entry the client was given this round
		result map[string]any
		round  int
		reason string
		retry  string
		next   map[string]any // nil = nothing planned
	}{
		{"confirmation unreachable: confirm again, same evidence", confirmTodo, unreachable, 2, "unreachable", "confirm", confirmTodo},
		{"confirmation timed out as a task: confirm again, same evidence", confirmTodo, taskTimeout, 2, "task-timeout", "confirm", confirmTodo},
		{"confirmation ran and found no evidence: only now trigger again", confirmTodo, notConfirmed, 2, "refresh-not-confirmed", "retrigger", refreshTodo("c1")},
		{"confirmation refused: stop", confirmTodo, refused, 2, "task-failed", "none", nil},
		{"the first attempt unreachable stays a full attempt", refreshTodo("c1"), unreachable, 1, "unreachable", "retrigger", refreshTodo("c1")},
		{"the last allowed attempt plans nothing, whatever kind", confirmTodo, unreachable, 3, "unreachable", "confirm", nil},
		// A confirmation entry without its evidence cannot be repeated.
		{"confirmation without a restart time: full attempt instead", map[string]any{"host": "c1", "mode": "confirm"}, unreachable, 2, "unreachable", "retrigger", refreshTodo("c1")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := map[string]any{"item": tc.given}
			for k, v := range tc.result {
				row[k] = v
			}
			out, stderr, rc := planSudoRefresh(t, map[string]any{"mode": "plan", "round": tc.round, "max_rounds": 3, "clients": []string{"c1"},
				"state": map[string]any{"todo": []any{tc.given}, "attempts": map[string]any{"c1": tc.round - 1}}, "results": []any{row}})
			if rc != 0 {
				t.Fatalf("plan rc=%d stderr=%q", rc, stderr)
			}
			last, _ := out["last"].(map[string]any)["c1"].(map[string]any)
			if last["reason"] != tc.reason || last["retry"] != tc.retry {
				t.Fatalf("last = %v; want reason %q retry %q", last, tc.reason, tc.retry)
			}
			todo, _ := out["todo"].([]any)
			switch {
			case tc.next == nil && len(todo) != 0:
				t.Fatalf("nothing may be planned, got %v", todo)
			case tc.next != nil && (len(todo) != 1 || fmt.Sprint(todo[0]) != fmt.Sprint(tc.next)):
				t.Fatalf("next = %v; want [%v]", todo, tc.next)
			}
		})
	}
	// And a confirmation that ran and found the refresh is simply done.
	out, _, _ := planSudoRefresh(t, map[string]any{"mode": "plan", "round": 2, "max_rounds": 3, "clients": []string{"c1"},
		"state": planState(confirmTodo), "results": []any{map[string]any{"item": confirmTodo, "rc": 0, "stdout": `{"converged": true, "confirmed": true}`}}})
	if fmt.Sprint(out["done"]) != "[c1]" || fmt.Sprint(out["todo"]) != "[]" {
		t.Fatalf("a confirmed refresh is finished: %v", out)
	}
}

// Every reason the helper reports, produced by the real helper against the fakes
// and read back by the planner: the table in REASONS (one file for both) says
// what happens next, and a reason added to one side without the other fails.
func TestRegression_IdentitySudoRefreshHelperReasonsAreReadByThePlanner(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	program := readSudoRefreshProgram(t)
	const input = `{"domain": "ipa.pilot.internal", "timeout": 2, "interval": 0.2}`
	future := "9999999999"
	cases := []struct {
		reason string
		retry  string
		input  string
		setup  map[string]string
	}{
		{"invalid-input", "none", `{"domain": "x;rm -rf /"}`, nil},
		{"marker-unreadable", "none", input, map[string]string{"ldb-mode-h": "ldbsearch-no-db"}},
		{"marker-read-timeout", "retrigger", input, map[string]string{"hang-ldb-before-h": ""}},
		{"expire-failed", "none", input, map[string]string{"fail-global-h": ""}},
		{"expire-timeout", "retrigger", input, map[string]string{"hang-global-h": ""}},
		{"restart-failed", "none", input, map[string]string{"fail-restart-h": ""}},
		{"restart-timeout", "confirm", input, map[string]string{"hang-restart-h": ""}},
		{"refresh-timeout", "confirm", input, map[string]string{"no-refresh-h": ""}},
		{"refresh-not-confirmed", "retrigger", `{"mode": "confirm", "domain": "ipa.pilot.internal", "timeout": 2, "interval": 0.2, "before": 1, "restarted": ` + future + `}`, nil},
	}
	reasons := sudoRefreshReasons(t)
	covered := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.reason, func(t *testing.T) {
			dir := t.TempDir()
			write := installSSHCacheFakes(t, dir)
			write("calls", "")
			for name, value := range tc.setup {
				write(name, value)
			}
			stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", tc.input)
			var reported map[string]any
			if err := json.Unmarshal([]byte(stdout), &reported); err != nil || rc != 1 {
				t.Fatalf("rc=%d stdout=%q stderr=%q: want exit 1 and one JSON object", rc, stdout, stderr)
			}
			if reported["ok"] != false || reported["reason"] != tc.reason || reported["retry"] != tc.retry || reasons[tc.reason] != tc.retry {
				t.Fatalf("helper reported %v; want reason %q retry %q (table %q)", reported, tc.reason, tc.retry, reasons[tc.reason])
			}
			if strings.TrimSpace(stderr) != reported["message"] {
				t.Fatalf("stderr %q and the JSON message %q must say the same thing", stderr, reported["message"])
			}
			out, _, prc := planSudoRefresh(t, map[string]any{"mode": "plan", "round": 1, "max_rounds": 3, "clients": []string{"h"},
				"state": planState(refreshTodo("h")), "results": []any{map[string]any{"item": refreshTodo("h"), "failed": true, "rc": 1,
					"msg": "non-zero return code", "stdout": stdout, "stderr": stderr}}})
			todo, _ := out["todo"].([]any)
			last, _ := out["last"].(map[string]any)["h"].(map[string]any)
			if prc != 0 || last["reason"] != tc.reason || last["retry"] != tc.retry {
				t.Fatalf("the planner read %v; want reason %q retry %q", last, tc.reason, tc.retry)
			}
			switch tc.retry {
			case "none":
				if len(todo) != 0 {
					t.Fatalf("a reason with retry none planned %v", todo)
				}
			case "retrigger":
				if len(todo) != 1 || todo[0].(map[string]any)["mode"] != "refresh" {
					t.Fatalf("retrigger must plan a full attempt, got %v", todo)
				}
			case "confirm":
				// The evidence the helper reported is what the next round confirms with:
				// the second the restart returned or, for a restart killed by the
				// timeout, the moment it was issued; exactly the keys it reported.
				entry, _ := todo[0].(map[string]any)
				carried := 0
				for _, key := range []string{"restarted", "issued"} {
					if reported[key] != nil {
						carried++
					}
					if entry[key] != reported[key] {
						t.Fatalf("confirm entry %s = %v; the helper reported %v (entry %v)", key, entry[key], reported[key], entry)
					}
				}
				if len(todo) != 1 || entry["mode"] != "confirm" || entry["before"] != reported["before"] || carried != 1 {
					t.Fatalf("confirm must plan a read of the same attempt's marker (before %v, evidence reported: %d), got %v", reported["before"], carried, todo)
				}
			}
			covered[tc.reason] = true
		})
	}
	// tool-missing needs a PATH without the tool, so it is its own case.
	t.Run("tool-missing", func(t *testing.T) {
		python, err := exec.LookPath("python3")
		if err != nil {
			t.Skip(err)
		}
		dir := t.TempDir()
		installSSHCacheFakes(t, dir)
		bin := t.TempDir()
		for _, name := range []string{"sss_cache", "systemctl"} {
			if err := os.Symlink(filepath.Join(dir, name), filepath.Join(bin, name)); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(python, "-c", program)
		cmd.Stdin = strings.NewReader(input)
		cmd.Env = append(os.Environ(), "PATH="+bin, "CACHE_TEST_HOST=h")
		out, _ := cmd.Output()
		var reported map[string]any
		if err := json.Unmarshal(out, &reported); err != nil || reported["reason"] != "tool-missing" || reported["retry"] != "none" ||
			!strings.Contains(fmt.Sprint(reported["message"]), "ldbsearch not found") {
			t.Fatalf("reported %q: %v", out, err)
		}
		covered["tool-missing"] = true
	})
	for reason := range reasons {
		switch reason {
		case "unreachable", "task-timeout", "task-failed", "helper-no-output", "skipped", "no-result":
			continue // decided by the planner from Ansible's result, covered above
		}
		if !covered[reason] {
			t.Errorf("the helper reason %q has no case: a reason nobody produces is a retry decision nobody tested", reason)
		}
	}
}

// Confirm mode reads the marker and touches nothing: an earlier attempt's
// refresh that landed after it gave up is accepted without another restart, one
// that never landed is not, and neither is the stopping instance's own write.
func TestRegression_IdentitySudoRefreshConfirmReadsOnly(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	program := readSudoRefreshProgram(t)
	for _, tc := range []struct {
		name      string
		marker    string // the marker the cache holds now ("" = the fake's default, 1)
		before    string
		restarted string // "" = 100
		want      bool
	}{
		{"the refresh landed after the earlier attempt gave up", "4000000000", "1", "", true},
		{"the marker is still the one from before the restart", "1", "1", "", false},
		{"a marker not later than the restart is not the start-up refresh", "50", "1", "", false},
		{"no refresh ever completed before and none has now", "", "null", "", false},
		// The marker before the restart (T) is later than the restart (T-5: the clock
		// was stepped back). A marker that is still T is not the start-up refresh
		// however late it looks, only the `before` guard says so; the same attempt
		// accepts T+1.
		{"clock stepped back: the marker is still the one from before, later than the restart", "1000", "1000", "995", false},
		{"clock stepped back: the same attempt once the marker has moved on", "1001", "1000", "995", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := installSSHCacheFakes(t, dir)
			write("calls", "")
			if tc.marker != "" {
				write("marker-h", tc.marker)
			}
			if tc.before == "null" {
				write("ldb-mode-h", "ldbsearch-no-container")
			}
			restarted := tc.restarted
			if restarted == "" {
				restarted = "100"
			}
			input := fmt.Sprintf(`{"mode": "confirm", "domain": "ipa.pilot.internal", "timeout": 2, "interval": 0.2, "before": %s, "restarted": %s}`, tc.before, restarted)
			stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", input)
			if tc.want != (rc == 0 && strings.Contains(stdout, `"confirmed": true`)) {
				t.Fatalf("rc=%d stdout=%q stderr=%q; want accepted=%v", rc, stdout, stderr, tc.want)
			}
			if !tc.want && !strings.Contains(stderr, "was not confirmed within 2s") {
				t.Fatalf("a refusal must say it was not confirmed: %q", stderr)
			}
			if got := readSSHCacheCalls(t, dir); len(got) != 0 || len(restartsOf(t, dir)) != 0 || len(systemctlCallsOf(t, dir)) != 0 {
				t.Fatalf("confirm touched SSSD: sss_cache %v, systemctl %v", got, systemctlCallsOf(t, dir))
			}
		})
	}
	t.Run("it needs the restart time of the attempt it confirms", func(t *testing.T) {
		dir := t.TempDir()
		installSSHCacheFakes(t, dir)
		_, stderr, rc := runSudoRefreshHelper(t, program, "h", `{"mode": "confirm", "domain": "ipa.pilot.internal"}`)
		if rc != 1 || !strings.Contains(stderr, "restart time") {
			t.Fatalf("rc=%d stderr=%q", rc, stderr)
		}
	})
}

// sudoRefreshRetryEnv is the production refresh tasks run through real Ansible
// against the fakes, with the real become plugin on a fake sudo per client.
type sudoRefreshRetryEnv struct {
	t       *testing.T
	dir     string
	write   func(name, value string)
	tasks   []any
	files   map[string]string
	vars    map[string]any
	journal string
}

func newSudoRefreshRetryEnv(t *testing.T) *sudoRefreshRetryEnv {
	t.Helper()
	dir := t.TempDir()
	e := &sudoRefreshRetryEnv{t: t, dir: dir, write: installSSHCacheFakes(t, dir), journal: filepath.Join(dir, "journal.json")}
	sudoVars := installFakeSudo(t, dir, "client-a", "client-b")
	for _, host := range []string{"client-a", "client-b"} {
		vars := map[string]any{"name": host, "groups": "freeipa-client", "ansible_connection": "local"}
		for k, v := range sudoVars(host) {
			vars[k] = v
		}
		e.tasks = append(e.tasks, map[string]any{"name": "test inventory " + host, "tags": []string{"always"}, "ansible.builtin.add_host": vars})
	}
	e.tasks = append(e.tasks,
		map[string]any{"name": "settlement", "tags": []string{"always"},
			"ansible.builtin.set_fact": map[string]any{"ipa_auth_cache_settle": map[string]any{"stdout": "{{ {'dirty': true} | to_json }}"}}},
		// Stands for everything that precedes the refresh in a real apply (the FreeIPA
		// writes, the user reconcile): it must run once however many rounds follow.
		map[string]any{"name": "stand-in for the FreeIPA writes", "tags": []string{"always"}, "changed_when": false,
			"ansible.builtin.shell": "echo write >> " + filepath.Join(dir, "writes")})
	e.tasks = append(e.tasks, sudoRefreshProductionTasks(t, dir, append(slices.Clone(sudoRefreshPlaybookTasks), "Acknowledge legacy authorization cache recovery")...)...)
	e.files = sudoRefreshRoundFiles(t, dir, true)
	cacheHelper, err := os.ReadFile("../../playbooks/apply/files/freeipa-ssh-key-cache.py")
	if err != nil {
		t.Fatal(err)
	}
	e.vars = withSudoRefresh(t, map[string]any{"ipa_domain": "ipa.pilot.internal", "stage": "sandbox", "ipa_identity_refresh_sssd_cache": true,
		"ipa_ssh_cache_program": string(cacheHelper), "ipa_identity_ssh_cache_state_file": e.journal})
	// The fake start-up refresh lands 1.5 s after the restart and the helper polls
	// once a second: three seconds leave room for the second poll.
	e.vars["ipa_identity_sudo_refresh_timeout"] = 3
	e.vars["ipa_identity_sudo_refresh_attempts"] = 3
	return e
}

func (e *sudoRefreshRetryEnv) run(extra map[string]any) ag82Run {
	e.t.Helper()
	e.write("journal.json", `{"version": 1, "domain": "ipa.pilot.internal", "users": {}, "auth_pending": true}`)
	return runGatewayTasksWithFiles(e.t, e.dir, e.tasks, e.vars, extra, e.files)
}

func (e *sudoRefreshRetryEnv) pending() bool {
	e.t.Helper()
	raw, err := os.ReadFile(e.journal)
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.Contains(string(raw), `"auth_pending": true`)
}

// calls says, per host, how often sudo was asked for, SSSD was restarted and its
// cache expired, and how many times the FreeIPA stand-in ran.
func (e *sudoRefreshRetryEnv) calls() (become map[string]int, restarts map[string]int, expiries map[string]int, writes int) {
	e.t.Helper()
	restarts, expiries = map[string]int{}, map[string]int{}
	for _, host := range restartsOf(e.t, e.dir) {
		restarts[host]++
	}
	for _, call := range readSSHCacheCalls(e.t, e.dir) {
		expiries[strings.TrimSuffix(call, "/*")]++
	}
	if raw, err := os.ReadFile(filepath.Join(e.dir, "writes")); err == nil {
		writes = len(strings.Fields(string(raw)))
	}
	return becomeCallsOf(e.t, e.dir), restarts, expiries, writes
}

// executedTasks counts how many times a task of that name ran on a host (was
// not skipped), from the JSON callback: a task an include runs once per round
// appears once per round.
func executedTasks(t *testing.T, raw, name string) int {
	t.Helper()
	var cb struct {
		Plays []struct {
			Tasks []struct {
				Task  struct{ Name string } `json:"task"`
				Hosts map[string]struct {
					Skipped bool `json:"skipped"`
				} `json:"hosts"`
			} `json:"tasks"`
		} `json:"plays"`
	}
	if err := json.Unmarshal([]byte(raw), &cb); err != nil {
		t.Fatalf("parse JSON callback output: %v", err)
	}
	ran := 0
	for _, play := range cb.Plays {
		for _, task := range play.Tasks {
			if task.Task.Name != name {
				continue
			}
			for _, host := range task.Hosts {
				if !host.Skipped {
					ran++
				}
			}
		}
	}
	return ran
}

// The scenarios of the Issue. Each failure that must be retried is injected
// into the client's sudo or SSSD; only Ansible and the processes SSSD tools
// would be are real or fakes of real captures, the decisions are the production
// tasks' own.
func TestRegression_IdentitySudoRefreshRetriesWithinTheApply(t *testing.T) {
	gate := func(result ag82Run) string { return unfinishedClients(result.failures) }
	counts := func(m map[string]int) string { return fmt.Sprint(m) }

	t.Run("AC1: one client's first attempt times out becoming root, its second succeeds", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		e.write("become-client-b", "sleep-once")
		result := e.run(nil)
		become, restarts, expiries, writes := e.calls()
		if result.rc != 0 || gate(result) != "" {
			t.Fatalf("a transient become timeout must be absorbed by the retry: rc=%d failures=%v\n%s", result.rc, result.failures, result.raw)
		}
		// Only the client that failed is contacted again; the client that finished
		// is not, and neither is anything before the refresh.
		if counts(become) != "map[client-a:1 client-b:2]" || counts(restarts) != "map[client-a:1 client-b:1]" || counts(expiries) != "map[client-a:1 client-b:1]" || writes != 1 {
			t.Fatalf("sudo calls %v, restarts %v, expiries %v, FreeIPA stand-in ran %d times", become, restarts, expiries, writes)
		}
		if e.pending() {
			t.Fatal("every client finished: the obligation must be acknowledged")
		}
	})

	t.Run("AC1 control: with one attempt the same failure is PARTIAL (the behaviour before #470)", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		e.write("become-client-b", "sleep-once")
		result := e.run(map[string]any{"ipa_identity_sudo_refresh_attempts": 1})
		become, _, _, _ := e.calls()
		if result.rc == 0 || !strings.Contains(gate(result), `[\"client-b\"]`) || counts(become) != "map[client-a:1 client-b:1]" || !e.pending() {
			t.Fatalf("rc=%d become=%v pending=%v failures=%v", result.rc, become, e.pending(), result.failures)
		}
	})

	t.Run("AC3: a client that keeps timing out is retried a bounded number of times, then PARTIAL names it", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		e.write("become-client-b", "sleep")
		result := e.run(nil)
		become, restarts, _, writes := e.calls()
		message := gate(result)
		if result.rc == 0 || counts(become) != "map[client-a:1 client-b:3]" || counts(restarts) != "map[client-a:1]" || writes != 1 {
			t.Fatalf("rc=%d sudo calls %v restarts %v writes %d\n%s", result.rc, become, restarts, writes, result.raw)
		}
		for _, want := range []string{`[\"client-b\"]`, "PARTIAL", `\"reason\": \"unreachable\"`, `\"attempts\": 3`, "Timed out waiting for become success", "FreeIPA changes are retained"} {
			if !strings.Contains(message, want) {
				t.Fatalf("the gate message lacks %q: %s", want, message)
			}
		}
		if strings.Contains(message, "client-a") {
			t.Fatalf("the client that finished is listed as unfinished: %s", message)
		}
		if !e.pending() {
			t.Fatal("a client never finished: FreeIPA changes stay owed (the journal obligation must not be acknowledged)")
		}
	})

	t.Run("AC3: a refused sudo is not retried and keeps its diagnostics", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		e.write("become-client-b", "deny")
		result := e.run(nil)
		become, restarts, _, _ := e.calls()
		message := gate(result)
		if result.rc == 0 || counts(become) != "map[client-a:1 client-b:1]" || counts(restarts) != "map[client-a:1]" {
			t.Fatalf("a refused sudo must not be tried again: rc=%d sudo calls %v restarts %v\n%s", result.rc, become, restarts, result.raw)
		}
		for _, want := range []string{`[\"client-b\"]`, "PARTIAL", "sudo: a password is required", `\"reason\": \"task-failed\"`, `\"retry\": \"none\"`, `\"attempts\": 1`} {
			if !strings.Contains(message, want) {
				t.Fatalf("the gate message lacks %q: %s", want, message)
			}
		}
		if !e.pending() {
			t.Fatal("the obligation must stay owed")
		}
	})

	t.Run("AC3: a failing restart is not retried either", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		e.write("fail-restart-client-b", "")
		result := e.run(nil)
		become, restarts, _, _ := e.calls()
		if result.rc == 0 || counts(become) != "map[client-a:1 client-b:1]" || counts(restarts) != "map[client-a:1 client-b:1]" ||
			!strings.Contains(gate(result), `\"reason\": \"restart-failed\"`) {
			t.Fatalf("rc=%d sudo calls %v restarts %v failures=%v", result.rc, become, restarts, result.failures)
		}
	})

	// The refresh lands after the first attempt gave up waiting (3 s): the next
	// round reads the marker first and finds it, so SSSD is not restarted twice.
	// With the pause long enough the refresh is there on the first read; with no
	// pause it lands while the confirmation is still waiting.
	for _, delay := range []int{0, 3} {
		t.Run(fmt.Sprintf("AC2: the refresh lands after the first wait gave up, pause %d s: confirmed, no second restart", delay), func(t *testing.T) {
			e := newSudoRefreshRetryEnv(t)
			e.write("late-refresh-client-b", "4.5")
			result := e.run(map[string]any{"ipa_identity_sudo_refresh_retry_delay": delay})
			become, restarts, expiries, _ := e.calls()
			if result.rc != 0 || gate(result) != "" {
				t.Fatalf("rc=%d failures=%v\n%s", result.rc, result.failures, result.raw)
			}
			if counts(restarts) != "map[client-a:1 client-b:1]" || counts(expiries) != "map[client-a:1 client-b:1]" || counts(become) != "map[client-a:1 client-b:2]" {
				t.Fatalf("restarts %v, expiries %v, sudo calls %v: the confirmation must read, not restart", restarts, expiries, become)
			}
			if e.pending() {
				t.Fatal("confirmed: the obligation must be acknowledged")
			}
		})
	}

	// No evidence of a refresh at all (SSSD cannot reach FreeIPA, or the only write
	// is the stopping instance's own): the confirmation fails and only then is the
	// refresh triggered again, once, with the attempts bounded.
	for name, setup := range map[string][]string{
		"SSSD never refreshes":               {"no-refresh-client-b"},
		"only the stopping instance's write": {"no-refresh-client-b", "stale-refresh-client-b"},
	} {
		t.Run("AC2: no evidence of the refresh, "+name+": confirm, then trigger again, then PARTIAL", func(t *testing.T) {
			e := newSudoRefreshRetryEnv(t)
			for _, file := range setup {
				e.write(file, "")
			}
			result := e.run(nil)
			become, restarts, expiries, _ := e.calls()
			message := gate(result)
			// Round 1 restarts, round 2 only reads, round 3 (no evidence) restarts again.
			if result.rc == 0 || counts(restarts) != "map[client-a:1 client-b:2]" || counts(expiries) != "map[client-a:1 client-b:2]" || counts(become) != "map[client-a:1 client-b:3]" {
				t.Fatalf("rc=%d restarts %v expiries %v sudo calls %v\n%s", result.rc, restarts, expiries, become, result.raw)
			}
			for _, want := range []string{`[\"client-b\"]`, "PARTIAL", `\"attempts\": 3`, "sudoLastFullRefreshTime before="} {
				if !strings.Contains(message, want) {
					t.Fatalf("the gate message lacks %q: %s", want, message)
				}
			}
			if !e.pending() {
				t.Fatal("the obligation must stay owed")
			}
		})
	}

	// The marker before the restart is in the future (the clock was stepped back,
	// or a refresh that predates the restart is stamped later than it): a read that
	// still finds that very value is not the start-up refresh, however late it
	// looks. Only the guard on the marker from before the restart says so, since the
	// value is later than the restart; without it the confirmation is accepted and
	// the apply succeeds on a client that never refreshed.
	t.Run("AC2: the marker from before the restart is later than the restart and is still there: not a refresh", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		e.write("marker-client-b", "4000000000")
		e.write("no-refresh-client-b", "")
		result := e.run(nil)
		become, restarts, expiries, _ := e.calls()
		message := gate(result)
		// Round 1 restarts, round 2 only reads and finds the old value, round 3 restarts again.
		if result.rc == 0 || counts(restarts) != "map[client-a:1 client-b:2]" || counts(expiries) != "map[client-a:1 client-b:2]" || counts(become) != "map[client-a:1 client-b:3]" {
			t.Fatalf("rc=%d restarts %v expiries %v sudo calls %v\n%s", result.rc, restarts, expiries, become, result.raw)
		}
		for _, want := range []string{`[\"client-b\"]`, "PARTIAL", "sudoLastFullRefreshTime before=4000000000"} {
			if !strings.Contains(message, want) {
				t.Fatalf("the gate message lacks %q: %s", want, message)
			}
		}
		if !e.pending() {
			t.Fatal("the obligation must stay owed")
		}
	})

	t.Run("AC2: the marker from before the restart is later than the restart, a refresh lands late: confirmed", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		e.write("marker-client-b", "4000000000")
		e.write("late-refresh-client-b", "4.5")
		result := e.run(nil)
		become, restarts, _, _ := e.calls()
		if result.rc != 0 || gate(result) != "" || counts(restarts) != "map[client-a:1 client-b:1]" || counts(become) != "map[client-a:1 client-b:2]" || e.pending() {
			t.Fatalf("rc=%d restarts %v sudo calls %v pending=%v\n%s", result.rc, restarts, become, e.pending(), result.raw)
		}
	})

	// A confirmation reads and touches nothing, so when it could not run the
	// refresh of the earlier attempt may well have landed: confirm again, do not
	// restart SSSD a second time. The attempts still bound it.
	t.Run("AC2: the confirmation is unreachable once, the next one confirms: still one restart", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		e.write("late-refresh-client-b", "4.5")
		e.write("become-client-b", "sleep-call-2")
		result := e.run(nil)
		become, restarts, expiries, writes := e.calls()
		if result.rc != 0 || gate(result) != "" {
			t.Fatalf("rc=%d failures=%v\n%s", result.rc, result.failures, result.raw)
		}
		if counts(become) != "map[client-a:1 client-b:3]" || counts(restarts) != "map[client-a:1 client-b:1]" || counts(expiries) != "map[client-a:1 client-b:1]" || writes != 1 {
			t.Fatalf("sudo calls %v restarts %v expiries %v writes %d: an unreachable confirmation must be confirmed again, not restarted", become, restarts, expiries, writes)
		}
		if e.pending() {
			t.Fatal("confirmed: the obligation must be acknowledged")
		}
	})

	t.Run("AC2: a confirmation that stays unreachable is bounded by the attempts and never restarts SSSD again", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		e.write("late-refresh-client-b", "4.5")
		e.write("become-client-b", "sleep-from-2")
		result := e.run(nil)
		become, restarts, _, _ := e.calls()
		message := gate(result)
		if result.rc == 0 || counts(become) != "map[client-a:1 client-b:3]" || counts(restarts) != "map[client-a:1 client-b:1]" {
			t.Fatalf("rc=%d sudo calls %v restarts %v\n%s", result.rc, become, restarts, result.raw)
		}
		for _, want := range []string{`[\"client-b\"]`, "PARTIAL", `\"reason\": \"unreachable\"`, `\"retry\": \"confirm\"`, `\"attempts\": 3`, "Timed out waiting for become success"} {
			if !strings.Contains(message, want) {
				t.Fatalf("the gate message lacks %q: %s", want, message)
			}
		}
		if !e.pending() {
			t.Fatal("the obligation must stay owed")
		}
	})

	// A process that ends before the helper prints anything leaves Ansible's own
	// "Module result deserialization failed" and, in module_stdout/module_stderr, the
	// only words there are about why: they must reach the gate, and it is not retried.
	for _, mode := range []string{"not-in-sudoers", "not-in-sudoers-stdout"} {
		t.Run("AC3: the client's process ends without JSON ("+mode+"): not retried, its own words are kept", func(t *testing.T) {
			e := newSudoRefreshRetryEnv(t)
			e.write("become-client-b", mode)
			result := e.run(nil)
			become, restarts, _, _ := e.calls()
			message := gate(result)
			if result.rc == 0 || counts(become) != "map[client-a:1 client-b:1]" || counts(restarts) != "map[client-a:1]" {
				t.Fatalf("rc=%d sudo calls %v restarts %v\n%s", result.rc, become, restarts, result.raw)
			}
			for _, want := range []string{`[\"client-b\"]`, "PARTIAL", "sudo: sorry, you are not in the sudoers file", "Module result deserialization failed",
				`\"reason\": \"helper-no-output\"`, `\"retry\": \"none\"`, `\"attempts\": 1`} {
				if !strings.Contains(message, want) {
					t.Fatalf("the gate message lacks %q: %s", want, message)
				}
			}
			if !e.pending() {
				t.Fatal("the obligation must stay owed")
			}
		})
	}

	// Ansible decodes a client's output with surrogateescape, so bytes that are not
	// UTF-8 reach the plan as lone surrogates; a plan that carries them cannot be
	// read back by from_json ("Refusing to deserialize an invalid UTF8 string
	// value"), and the named PARTIAL message would be lost to that failure.
	for _, mode := range []string{"non-utf8-stderr", "non-utf8-stdout"} {
		t.Run("AC3: the client's output is not UTF-8 ("+mode+"): the named PARTIAL keeps the readable words", func(t *testing.T) {
			e := newSudoRefreshRetryEnv(t)
			e.write("become-client-b", mode)
			result := e.run(nil)
			become, restarts, _, _ := e.calls()
			message := gate(result)
			if result.rc == 0 || counts(become) != "map[client-a:1 client-b:1]" || counts(restarts) != "map[client-a:1]" {
				t.Fatalf("rc=%d sudo calls %v restarts %v\n%s", result.rc, become, restarts, result.raw)
			}
			// The raw output carries the helper's source (whose comments quote from_json's
			// refusal), so a task that could not read the plan back is looked for among
			// the failed tasks, not in the text.
			for _, failure := range result.failures {
				if strings.HasPrefix(failure, sudoRefreshRecordRound+":") || strings.HasPrefix(failure, sudoRefreshPlanRound+":") ||
					strings.Contains(failure, "Refusing to deserialize") {
					t.Fatalf("the plan could not be read back (from_json refused it): %s", failure)
				}
			}
			if strings.Contains(result.stderr, "Refusing to deserialize") {
				t.Fatalf("the plan could not be read back (from_json refused it):\n%s", result.stderr)
			}
			for _, want := range []string{`[\"client-b\"]`, "PARTIAL", "sudo: before", "after", "Module result deserialization failed",
				`\"reason\": \"helper-no-output\"`, `\"retry\": \"none\"`, `\"attempts\": 1`} {
				if !strings.Contains(message, want) {
					t.Fatalf("the gate message lacks %q: %s", want, message)
				}
			}
			if !e.pending() {
				t.Fatal("the obligation must stay owed")
			}
		})
	}

	// The pause comes only before a round that has work: not before the first, and
	// not before one with nothing left to do.
	t.Run("retry delay: nothing failed, no wait runs at all", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		result := e.run(map[string]any{"ipa_identity_sudo_refresh_retry_delay": 2})
		if result.rc != 0 || gate(result) != "" {
			t.Fatalf("rc=%d failures=%v", result.rc, result.failures)
		}
		if ran := executedTasks(t, result.raw, sudoRefreshWait); ran != 0 {
			t.Fatalf("the wait ran %d time(s) although every client finished in the first round", ran)
		}
	})

	t.Run("retry delay: one client retried, exactly one wait, before its second round", func(t *testing.T) {
		e := newSudoRefreshRetryEnv(t)
		e.write("become-client-b", "sleep-once")
		result := e.run(map[string]any{"ipa_identity_sudo_refresh_retry_delay": 1})
		if result.rc != 0 || gate(result) != "" {
			t.Fatalf("rc=%d failures=%v", result.rc, result.failures)
		}
		if ran := executedTasks(t, result.raw, sudoRefreshWait); ran != 1 {
			t.Fatalf("the wait ran %d time(s); want one, before round 2 (none before round 1, none before the empty round 3)", ran)
		}
	})
}

// ipa_identity_sudo_refresh_attempts and ipa_identity_sudo_refresh_retry_delay
// are operator inputs read by the production resolving task, which clamps them
// (rounds 1..10, pause 0..60 s) and reads a value it cannot turn into a number
// as 0, so as the lower bound. The runbook states these ranges, so they are
// checked on the production task, with real Ansible.
func TestRegression_IdentitySudoRefreshOptionsAreClamped(t *testing.T) {
	read := func(t *testing.T, extra map[string]any) [2]int {
		t.Helper()
		dir := t.TempDir()
		tasks := sudoRefreshProductionTasks(t, dir, sudoRefreshResolve)
		tasks = append(tasks, map[string]any{"name": "report the resolved options", "tags": []string{"always"},
			"ansible.builtin.debug": map[string]any{"msg": "{{ [ipa_sudo_refresh_attempts | int, ipa_sudo_refresh_retry_delay | int] | to_json }}"}})
		vars := map[string]any{"ipa_identity_refresh_sssd_cache": true, "stage": "sandbox"}
		result := runGatewayTasksWithFiles(t, dir, tasks, vars, extra, nil)
		if result.rc != 0 {
			t.Fatalf("rc=%d\n%s", result.rc, result.raw)
		}
		var cb struct {
			Plays []struct {
				Tasks []struct {
					Task  struct{ Name string } `json:"task"`
					Hosts map[string]struct {
						Msg string `json:"msg"`
					} `json:"hosts"`
				} `json:"tasks"`
			} `json:"plays"`
		}
		if err := json.Unmarshal([]byte(result.raw), &cb); err != nil {
			t.Fatal(err)
		}
		for _, play := range cb.Plays {
			for _, task := range play.Tasks {
				if task.Task.Name == "report the resolved options" {
					var got [2]int
					if err := json.Unmarshal([]byte(task.Hosts["localhost"].Msg), &got); err != nil {
						t.Fatalf("the options %q are not [rounds, pause]: %v", task.Hosts["localhost"].Msg, err)
					}
					return got
				}
			}
		}
		t.Fatalf("the report task did not run\n%s", result.raw)
		return [2]int{}
	}
	for _, tc := range []struct {
		name  string
		extra map[string]any
		want  [2]int
	}{
		{"unset: the defaults, 3 rounds and 5 s", nil, [2]int{3, 5}},
		{"in range", map[string]any{"ipa_identity_sudo_refresh_attempts": 4, "ipa_identity_sudo_refresh_retry_delay": 7}, [2]int{4, 7}},
		{"the upper bounds are kept", map[string]any{"ipa_identity_sudo_refresh_attempts": 10, "ipa_identity_sudo_refresh_retry_delay": 60}, [2]int{10, 60}},
		{"0 runs one round with no pause", map[string]any{"ipa_identity_sudo_refresh_attempts": 0, "ipa_identity_sudo_refresh_retry_delay": 0}, [2]int{1, 0}},
		{"a negative number is read as the lower bound", map[string]any{"ipa_identity_sudo_refresh_attempts": -4, "ipa_identity_sudo_refresh_retry_delay": -4}, [2]int{1, 0}},
		{"99 is cut to 10 rounds and a 60 s pause", map[string]any{"ipa_identity_sudo_refresh_attempts": 99, "ipa_identity_sudo_refresh_retry_delay": 99}, [2]int{10, 60}},
		{"a number written as a string is read as that number", map[string]any{"ipa_identity_sudo_refresh_attempts": "7", "ipa_identity_sudo_refresh_retry_delay": "9"}, [2]int{7, 9}},
		{"a value that is not a number is read as 0, so one round and no pause", map[string]any{"ipa_identity_sudo_refresh_attempts": "abc", "ipa_identity_sudo_refresh_retry_delay": "abc"}, [2]int{1, 0}},
		{"an empty value is read as 0 as well", map[string]any{"ipa_identity_sudo_refresh_attempts": "", "ipa_identity_sudo_refresh_retry_delay": ""}, [2]int{1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := read(t, tc.extra); got != tc.want {
				t.Fatalf("[rounds, pause] = %v, want %v", got, tc.want)
			}
		})
	}
}

// Ansible decodes a client's output with surrogateescape, so bytes that are not
// UTF-8 reach the plan as lone surrogates (JSON \udcff escapes in what Ansible's
// to_json hands over). The plan is read back by the playbook's from_json, which
// refuses a lone surrogate, so the plan must not print one: it becomes "?" and the
// readable text around it stays. Every field a message is taken from is covered.
func TestRegression_IdentitySudoRefreshPlanNeverPrintsALoneSurrogate(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	surrogate := regexp.MustCompile(`(?i)\\ud[89a-f][0-9a-f]{2}`)
	const readable = "sudo: before \\udcff\\udcfe after"
	row := func(fields string) string {
		return `{"mode": "plan", "round": 1, "max_rounds": 3, "clients": ["c1"],
 "state": {"todo": [{"host": "c1", "mode": "refresh"}], "attempts": {"c1": 0}},
 "results": [{"item": {"host": "c1", "mode": "refresh"}, ` + fields + `}]}`
	}
	deserialization := `"msg": "Module result deserialization failed: No start of json char found"`
	for _, tc := range []struct {
		name   string
		fields string
		reason string
		want   string
	}{
		{"module_stderr", `"failed": true, "rc": 1, ` + deserialization + `, "module_stdout": "", "module_stderr": "` + readable + `\n"`,
			"helper-no-output", "Module result deserialization failed: No start of json char found; sudo: before ?? after"},
		{"module_stdout", `"failed": true, "rc": 1, ` + deserialization + `, "module_stdout": "` + readable + `\n", "module_stderr": ""`,
			"helper-no-output", "Module result deserialization failed: No start of json char found; sudo: before ?? after"},
		{"stderr", `"failed": true, "rc": 1, "stdout": "", "stderr": "` + readable + `\n"`, "helper-no-output", "sudo: before ?? after"},
		{"msg of a task that failed before the helper ran", `"failed": true, "msg": "` + readable + `"`, "task-failed", "sudo: before ?? after"},
		{"msg of an unreachable client", `"unreachable": true, "msg": "` + readable + `"`, "unreachable", "sudo: before ?? after"},
		{"the message in the helper's own JSON", `"failed": true, "rc": 1, "stdout": "{\"ok\": false, \"reason\": \"restart-failed\", \"message\": \"restart ` + `\\udcff` + ` failed\"}"`,
			"restart-failed", "restart ? failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, rc := runSudoRefreshHelper(t, readSudoRefreshProgram(t), "controller", row(tc.fields))
			if rc != 0 {
				t.Fatalf("plan rc=%d stderr=%q", rc, stderr)
			}
			if surrogate.MatchString(stdout) {
				t.Fatalf("the plan carries a lone surrogate, which from_json refuses: %s", stdout)
			}
			// What reads it back is strict: loading and encoding every string must work.
			check := exec.Command("python3", "-B", "-c", `import json, sys
def walk(v):
    if isinstance(v, str):
        v.encode("utf-8")
    elif isinstance(v, dict):
        for k, x in v.items():
            walk(k); walk(x)
    elif isinstance(v, list):
        for x in v:
            walk(x)
walk(json.loads(sys.stdin.read()))`)
			check.Stdin = strings.NewReader(stdout)
			if out, err := check.CombinedOutput(); err != nil {
				t.Fatalf("the plan cannot be read back strictly: %v\n%s\n%s", err, out, stdout)
			}
			var out map[string]any
			if err := json.Unmarshal([]byte(stdout), &out); err != nil {
				t.Fatal(err)
			}
			last, _ := out["last"].(map[string]any)["c1"].(map[string]any)
			if last["reason"] != tc.reason || last["message"] != tc.want {
				t.Fatalf("last = %v; want reason %q and message %q", last, tc.reason, tc.want)
			}
		})
	}
}

// A restart killed by the helper's own timeout is not a restart that did not
// happen. `systemctl restart` only waits for its job: when the client kills it,
// the job goes on, and the new SSSD instance (with its start-up refresh) can come
// up after the helper has gone. Repeating the whole refresh then restarts SSSD a
// second time instead of confirming the first (issue #470, expected behaviour 2).
// So the helper reports when it issued the restart, and the next round confirms:
// it must first see that a new instance became active after that moment, and
// only then does a refresh marker count (merge review P2 of PR #527).

// sudoRefreshEval runs the production helper's own definitions and returns
// json.dumps(<expr>), so a table the planner and the helper share is read from
// the file and not copied into a test.
func sudoRefreshEval(t *testing.T, expr string) any {
	t.Helper()
	script := `import json, sys
ns = {"__name__": "production"}
exec(compile(open(sys.argv[1]).read(), sys.argv[1], "exec"), ns)
print(json.dumps(eval(sys.argv[2], ns)))`
	out, err := exec.Command("python3", "-B", "-c", script, sudoRefreshProgram, expr).Output()
	if err != nil {
		t.Fatalf("evaluating %s in the helper: %v", expr, err)
	}
	var value any
	if err := json.Unmarshal(out, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

// monotonicMicros reads CLOCK_MONOTONIC in microseconds, the clock systemd stamps
// its units with and the helper's `issued` is read from (python's time.monotonic_ns
// is that clock on Linux, so the helper and this test agree).
func monotonicMicros(t *testing.T) int64 {
	t.Helper()
	out, err := exec.Command("python3", "-c", "import time; print(time.monotonic_ns() // 1000)").Output()
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
	}
	t.Fatalf("%s never appeared", path)
}

// The helper reports what the next round needs: the marker before the restart and
// the moment the restart was issued, and no `restarted` (it never returned). Only
// the restart's timeout carries it; the other failures hand over nothing.
func TestRegression_IdentitySudoRefreshRestartTimeoutReportsWhenItWasIssued(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	program := readSudoRefreshProgram(t)
	const input = `{"domain": "ipa.pilot.internal", "timeout": 2, "interval": 0.2}`
	run := func(t *testing.T, setup map[string]string) (map[string]any, int64, int64) {
		t.Helper()
		dir := t.TempDir()
		write := installSSHCacheFakes(t, dir)
		write("calls", "")
		for name, value := range setup {
			write(name, value)
		}
		low := monotonicMicros(t)
		stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", input)
		high := monotonicMicros(t)
		var reported map[string]any
		if err := json.Unmarshal([]byte(stdout), &reported); err != nil || rc != 1 {
			t.Fatalf("rc=%d stdout=%q stderr=%q: want exit 1 and one JSON object", rc, stdout, stderr)
		}
		return reported, low, high
	}

	t.Run("a restart killed by the timeout reports before and issued, not restarted", func(t *testing.T) {
		reported, low, high := run(t, map[string]string{"hang-restart-h": "down"})
		issued, isNumber := reported["issued"].(float64)
		if reported["reason"] != "restart-timeout" || reported["retry"] != "confirm" || reported["before"] != float64(1) || !isNumber {
			t.Fatalf("reported %v; want reason restart-timeout, retry confirm, before 1 and a numeric issued", reported)
		}
		if _, has := reported["restarted"]; has {
			t.Fatalf("the restart never returned, so there is no restart time to report: %v", reported)
		}
		// The moment is the monotonic microsecond the restart was issued, so it lies
		// between two reads of that clock around the helper's whole run.
		if int64(issued) < low || int64(issued) > high || issued != float64(int64(issued)) {
			t.Fatalf("issued = %v; want an integer microsecond between %d and %d", reported["issued"], low, high)
		}
		// Still recovered like before: SSSD was stopped by the killed restart.
		if !strings.Contains(fmt.Sprint(reported["message"]), "systemctl restart sssd timed out; SSSD was inactive and was started") {
			t.Fatalf("the recovery of SSSD must stay in the message: %v", reported["message"])
		}
	})
	for name, setup := range map[string]map[string]string{
		"a failing restart reports no evidence":                {"fail-restart-h": ""},
		"an expiry that timed out reports none":                {"hang-global-h": ""},
		"a refresh that did not show reports the restart time": {"no-refresh-h": ""},
	} {
		t.Run(name, func(t *testing.T) {
			reported, _, _ := run(t, setup)
			_, hasIssued := reported["issued"]
			_, hasRestarted := reported["restarted"]
			if hasIssued || hasRestarted != (reported["reason"] == "refresh-timeout") {
				t.Fatalf("reported %v: only the restart's timeout reports `issued`, and only a restart that returned reports `restarted`", reported)
			}
		})
	}
}

// What the planner does with the evidence, one definition for every reader: the
// keys a failed attempt can hand over (EVIDENCE_KEYS), the downgrade of a confirm
// that has nothing to confirm with (next_retry), and a confirmation that could not
// run keeping the same evidence.
func TestRegression_IdentitySudoRefreshPlannerConfirmsWithIssued(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	if got := fmt.Sprint(sudoRefreshEval(t, "list(EVIDENCE_KEYS)")); got != "[before restarted issued]" {
		t.Fatalf("EVIDENCE_KEYS = %s", got)
	}
	retry := func(reason string, evidence string, confirming bool) string {
		return sudoRefreshEval(t, fmt.Sprintf("next_retry(%q, %s, %s)", reason, evidence, map[bool]string{true: "True", false: "False"}[confirming])).(string)
	}
	for _, tc := range []struct {
		name       string
		reason     string
		evidence   string
		confirming bool
		want       string
	}{
		{"restart-timeout with issued confirms", "restart-timeout", `{"before": 5, "issued": 123}`, false, "confirm"},
		{"restart-timeout without evidence is triggered again", "restart-timeout", `{}`, false, "retrigger"},
		{"refresh-timeout with restarted confirms", "refresh-timeout", `{"restarted": 100}`, false, "confirm"},
		{"refresh-timeout without evidence is triggered again", "refresh-timeout", `{"before": 5}`, false, "retrigger"},
		{"a boolean is not a moment", "restart-timeout", `{"issued": True}`, false, "retrigger"},
		{"a float is not a moment", "restart-timeout", `{"issued": 1.5}`, false, "retrigger"},
		{"a string is not a moment", "restart-timeout", `{"issued": "123"}`, false, "retrigger"},
		{"a refusal stays a refusal whatever it carries", "restart-failed", `{"issued": 123}`, false, "none"},
		{"a confirmation that could not run is confirmed again", "unreachable", `{"issued": 123}`, true, "confirm"},
		{"a first attempt that could not run is attempted again", "unreachable", `{"issued": 123}`, false, "retrigger"},
		{"a confirmation that could not run, nothing to confirm with", "task-timeout", `{}`, true, "retrigger"},
		{"a confirmation that ran and found nothing is triggered again", "refresh-not-confirmed", `{"issued": 123}`, true, "retrigger"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := retry(tc.reason, tc.evidence, tc.confirming); got != tc.want {
				t.Fatalf("next_retry(%s, %s, confirming=%v) = %s; want %s", tc.reason, tc.evidence, tc.confirming, got, tc.want)
			}
		})
	}

	restartTimeout := func(fields string) map[string]any {
		return map[string]any{"failed": true, "msg": "non-zero return code", "rc": 1, "stderr": "restart timed out",
			"stdout": `{` + fields + `"ok": false, "reason": "restart-timeout", "retry": "confirm", "message": "systemctl restart sssd timed out; SSSD is active"}`}
	}
	next := func(t *testing.T, given map[string]any, result map[string]any, round int) (map[string]any, map[string]any) {
		t.Helper()
		row := map[string]any{"item": given}
		for k, v := range result {
			row[k] = v
		}
		out, stderr, rc := planSudoRefresh(t, map[string]any{"mode": "plan", "round": round, "max_rounds": 3, "clients": []string{"c1"},
			"state": map[string]any{"todo": []any{given}, "attempts": map[string]any{"c1": round - 1}}, "results": []any{row}})
		if rc != 0 {
			t.Fatalf("plan rc=%d stderr=%q", rc, stderr)
		}
		last, _ := out["last"].(map[string]any)["c1"].(map[string]any)
		todo, _ := out["todo"].([]any)
		var entry map[string]any
		if len(todo) == 1 {
			entry, _ = todo[0].(map[string]any)
		} else if len(todo) != 0 {
			t.Fatalf("one client, got %v", todo)
		}
		return last, entry
	}
	issuedEntry := map[string]any{"host": "c1", "mode": "confirm", "before": float64(5), "issued": float64(123456789012)}

	t.Run("a restart killed by the timeout plans a confirmation with issued", func(t *testing.T) {
		last, entry := next(t, refreshTodo("c1"), restartTimeout(`"before": 5, "issued": 123456789012, `), 1)
		if last["reason"] != "restart-timeout" || last["retry"] != "confirm" || fmt.Sprint(entry) != fmt.Sprint(issuedEntry) {
			t.Fatalf("last %v, next %v; want a confirm entry %v", last, entry, issuedEntry)
		}
		if _, has := entry["restarted"]; has {
			t.Fatalf("the entry invents a restart time: %v", entry)
		}
	})
	t.Run("without issued the same failure is a full attempt, never a confirmation of nothing", func(t *testing.T) {
		last, entry := next(t, refreshTodo("c1"), restartTimeout(`"before": 5, `), 1)
		if last["retry"] != "retrigger" || fmt.Sprint(entry) != fmt.Sprint(refreshTodo("c1")) {
			t.Fatalf("last %v, next %v", last, entry)
		}
	})
	t.Run("a confirmation that could not run keeps issued", func(t *testing.T) {
		for name, result := range map[string]map[string]any{
			"unreachable":  {"msg": "Task failed: Timed out waiting for become success.", "unreachable": true},
			"task timeout": {"failed": true, "msg": "Task failed: Timed out after 1 second(s).", "timedout": map[string]any{"period": 1}},
		} {
			last, entry := next(t, issuedEntry, result, 2)
			if last["retry"] != "confirm" || fmt.Sprint(entry) != fmt.Sprint(issuedEntry) {
				t.Fatalf("%s: last %v, next %v; want the same confirmation again", name, last, entry)
			}
		}
	})
	t.Run("a confirmation that ran and found nothing triggers the refresh again", func(t *testing.T) {
		notConfirmed := map[string]any{"failed": true, "rc": 1, "stderr": "not confirmed",
			"stdout": `{"before": 5, "issued": 123456789012, "ok": false, "reason": "refresh-not-confirmed", "retry": "retrigger", "message": "not confirmed"}`}
		last, entry := next(t, issuedEntry, notConfirmed, 2)
		if last["retry"] != "retrigger" || fmt.Sprint(entry) != fmt.Sprint(refreshTodo("c1")) {
			t.Fatalf("last %v, next %v", last, entry)
		}
	})
	// Every key a failure can carry survives the classifier and the next entry.
	t.Run("every evidence key survives to the next round", func(t *testing.T) {
		both := restartTimeout(`"before": 5, "restarted": 100, "issued": 200, `)
		_, entry := next(t, refreshTodo("c1"), both, 1)
		if entry["before"] != float64(5) || entry["restarted"] != float64(100) || entry["issued"] != float64(200) {
			t.Fatalf("entry %v lost a key of EVIDENCE_KEYS", entry)
		}
	})
}

// The confirmation with only `issued` reads, and the only thing it may run besides
// ldbsearch is `systemctl show`. It accepts a refresh only when a new SSSD instance
// became active after the restart was issued and the marker is a value that was
// not there before and is later than the second that instance became active (the
// same rule a restart that returned has, with that second as the floor).
func TestRegression_IdentitySudoRefreshConfirmWithIssuedProvesANewInstance(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	program := readSudoRefreshProgram(t)
	const showCall = "h show -p ActiveState -p ActiveEnterTimestampMonotonic sssd"
	type setup struct {
		issuedAgo int64 // microseconds before now the restart was issued
		enterAgo  int64 // microseconds before now the new instance became active (0: not set, the boot-time default)
		marker    int64 // seconds before now the marker was written (0: not written, stays 1)
		due       int   // the start-up refresh becomes due this many seconds from now
		files     map[string]string
	}
	const second = 1_000_000
	cases := []struct {
		name  string
		setup setup
		want  bool
		msg   string // in the message of a refusal
	}{
		// (a) The restart took effect after the helper gave up and its refresh lands late.
		{"a new instance became active and its refresh lands late", setup{issuedAgo: 5 * second, enterAgo: 4 * second, due: 1}, true, ""},
		{"a new instance became active and its refresh is already recorded", setup{issuedAgo: 5 * second, enterAgo: 4 * second, marker: 1}, true, ""},
		// (b) A marker the stopping instance wrote before it stopped is not the start-up refresh.
		{"only the stopping instance's write: the marker is older than the new instance", setup{issuedAgo: 5 * second, enterAgo: 4 * second, marker: 5},
			false, "an instance became active at"},
		{"a new instance and no refresh at all", setup{issuedAgo: 5 * second, enterAgo: 4 * second}, false, "an instance became active at"},
		// (c) No new instance: whatever the marker did, nothing says the restart took effect.
		{"no new instance but the marker changed (the fail-open case)", setup{issuedAgo: 5 * second, marker: 1}, false,
			"no SSSD instance became active after the restart was issued"},
		{"the instance that is active entered before the restart was issued", setup{issuedAgo: 5 * second, enterAgo: 6 * second, marker: 1}, false,
			"no SSSD instance became active after the restart was issued"},
		{"the new instance is still activating", setup{issuedAgo: 5 * second, enterAgo: 4 * second, marker: 1,
			files: map[string]string{"restart-pending-h": "activating"}}, false, "no SSSD instance became active after the restart was issued"},
		{"SSSD is stopped", setup{issuedAgo: 5 * second, enterAgo: 4 * second, marker: 1, files: map[string]string{"sssd-down-h": ""}}, false,
			"no SSSD instance became active after the restart was issued"},
		// The state of the unit cannot be read: a poll error, like a marker that cannot be read.
		{"systemctl show fails", setup{issuedAgo: 5 * second, enterAgo: 4 * second, marker: 1, files: map[string]string{"show-mode-h": "fail"}}, false,
			"last read error: cannot read the SSSD unit state (systemctl show rc=1)"},
		{"systemctl show prints no properties", setup{issuedAgo: 5 * second, enterAgo: 4 * second, marker: 1, files: map[string]string{"show-mode-h": "garbage"}}, false,
			"last read error: cannot read the SSSD unit state (systemctl show printed no usable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := installSSHCacheFakes(t, dir)
			write("calls", "")
			now := monotonicMicros(t)
			unix := time.Now().Unix()
			if tc.setup.enterAgo != 0 {
				write("active-enter-h", strconv.FormatInt(now-tc.setup.enterAgo, 10))
			}
			if tc.setup.marker != 0 {
				write("marker-h", strconv.FormatInt(unix-tc.setup.marker, 10))
			}
			if tc.setup.due != 0 {
				write("refresh-due-h", strconv.FormatFloat(float64(time.Now().UnixNano())/1e9+float64(tc.setup.due), 'f', 3, 64))
			}
			for name, value := range tc.setup.files {
				write(name, value)
			}
			input := fmt.Sprintf(`{"mode": "confirm", "domain": "ipa.pilot.internal", "timeout": 3, "interval": 0.2, "before": 1, "issued": %d}`, now-tc.setup.issuedAgo)
			stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", input)
			accepted := rc == 0 && strings.Contains(stdout, `"confirmed": true`)
			if accepted != tc.want {
				t.Fatalf("rc=%d stdout=%q stderr=%q; want accepted=%v", rc, stdout, stderr, tc.want)
			}
			if !tc.want {
				if !strings.Contains(stderr, "was not confirmed within 3s") || !strings.Contains(stderr, tc.msg) {
					t.Fatalf("a refusal must say it was not confirmed and why (%q): %q", tc.msg, stderr)
				}
				var reported map[string]any
				if err := json.Unmarshal([]byte(stdout), &reported); err != nil || reported["reason"] != "refresh-not-confirmed" || reported["retry"] != "retrigger" {
					t.Fatalf("a confirmation that found nothing triggers the refresh again: %q (%v)", stdout, err)
				}
			}
			// Read only: sss_cache and a restart are never run, and the only systemctl
			// the confirmation runs is `show`.
			if got := readSSHCacheCalls(t, dir); len(got) != 0 || len(restartsOf(t, dir)) != 0 {
				t.Fatalf("confirm touched SSSD: sss_cache %v, restarts %v", got, restartsOf(t, dir))
			}
			calls := systemctlCallsOf(t, dir)
			if len(calls) == 0 {
				t.Fatal("a confirmation with only `issued` must ask systemd whether a new instance became active")
			}
			for _, call := range calls {
				if call != showCall {
					t.Fatalf("confirm ran %q; only %q is allowed (all calls %q)", call, showCall, calls)
				}
			}
		})
	}
	t.Run("it needs either the restart time or the moment it was issued", func(t *testing.T) {
		dir := t.TempDir()
		installSSHCacheFakes(t, dir)
		_, stderr, rc := runSudoRefreshHelper(t, program, "h", `{"mode": "confirm", "domain": "ipa.pilot.internal", "before": 1}`)
		if rc != 1 || !strings.Contains(stderr, "restart time") {
			t.Fatalf("rc=%d stderr=%q", rc, stderr)
		}
		_, stderr, rc = runSudoRefreshHelper(t, program, "h", `{"mode": "confirm", "domain": "ipa.pilot.internal", "before": 1, "issued": "soon"}`)
		if rc != 1 || !strings.Contains(stderr, "restart time") {
			t.Fatalf("an issued that is not an integer must be refused: rc=%d stderr=%q", rc, stderr)
		}
	})
}

// The helper's own two steps against a restart job that outlives the helper: the
// helper kills systemctl at its timeout and reports `issued`; the job completes
// afterwards; the confirmation then proves the new instance and the refresh. A
// restart that never took effect, or one whose only trace is the old instance's
// own late write, is not confirmed.
func TestRegression_IdentitySudoRefreshRestartKilledByTheTimeoutThenConfirmed(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	program := readSudoRefreshProgram(t)
	const attempt = `{"domain": "ipa.pilot.internal", "timeout": 2, "interval": 0.2}`
	for _, tc := range []struct {
		name  string
		setup map[string]string
		want  bool
	}{
		{"the job has started and completes after the helper gave up", map[string]string{"slow-restart-h": "3"}, true},
		{"the job is still queued when the helper gives up", map[string]string{"queued-restart-h": "3"}, true},
		{"the restart never takes effect", map[string]string{"hang-restart-h": ""}, false},
		{"the job completes but SSSD never refreshes", map[string]string{"slow-restart-h": "3", "no-refresh-h": ""}, false},
		{"the job completes, and only the stopping instance wrote a marker", map[string]string{"slow-restart-h": "3", "stale-refresh-h": "", "no-refresh-h": ""}, false},
		{"the restart never takes effect and the old instance writes a marker late", map[string]string{"hang-restart-h": "", "late-stale-write-h": "0.5"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := installSSHCacheFakes(t, dir)
			write("calls", "")
			for name, value := range tc.setup {
				write(name, value)
			}
			stdout, stderr, rc := runSudoRefreshHelper(t, program, "h", attempt)
			var reported map[string]any
			if err := json.Unmarshal([]byte(stdout), &reported); err != nil || rc != 1 || reported["reason"] != "restart-timeout" {
				t.Fatalf("round 1: rc=%d stdout=%q stderr=%q; want a restart that timed out", rc, stdout, stderr)
			}
			if _, completes := tc.setup["hang-restart-h"]; !completes {
				waitForFile(t, filepath.Join(dir, "restart-job-done-h"))
			}
			if _, late := tc.setup["late-stale-write-h"]; late {
				time.Sleep(time.Second)
			}
			input, err := json.Marshal(map[string]any{"mode": "confirm", "domain": "ipa.pilot.internal", "timeout": 3, "interval": 0.2,
				"before": reported["before"], "issued": reported["issued"]})
			if err != nil {
				t.Fatal(err)
			}
			stdout, stderr, rc = runSudoRefreshHelper(t, program, "h", string(input))
			if accepted := rc == 0 && strings.Contains(stdout, `"confirmed": true`); accepted != tc.want {
				t.Fatalf("round 2: rc=%d stdout=%q stderr=%q; want accepted=%v", rc, stdout, stderr, tc.want)
			}
			if got := restartsOf(t, dir); !slices.Equal(got, []string{"h"}) {
				t.Fatalf("restarts = %v; the confirmation must not restart SSSD again", got)
			}
		})
	}
}

// The same scenarios through the production tasks and real Ansible: the helper on
// each client, the planner between the rounds, the gate, the journal.
func TestRegression_IdentitySudoRefreshRestartTimeoutIsConfirmedNotRepeated(t *testing.T) {
	gate := func(result ag82Run) string { return unfinishedClients(result.failures) }
	counts := func(m map[string]int) string { return fmt.Sprint(m) }

	// The reviewer's case: the restart job outlives the helper's timeout (3 s) and
	// completes (4 s) before the next round. Round 2 must confirm it, not restart.
	for name, setup := range map[string]map[string]string{
		"slow: the job has started and completes after the timeout": {"slow-restart-client-b": "4"},
		"queued: the job has not started when the helper gives up":  {"queued-restart-client-b": "4.5"},
	} {
		t.Run("AC2: "+name+": confirmed, one restart", func(t *testing.T) {
			e := newSudoRefreshRetryEnv(t)
			for file, value := range setup {
				e.write(file, value)
			}
			// The pause before round 2 is longer than the job's remaining time and the
			// 1.5 s the new instance takes to schedule its refresh: the job has completed
			// before the confirmation starts.
			result := e.run(map[string]any{"ipa_identity_sudo_refresh_retry_delay": 3})
			become, restarts, expiries, writes := e.calls()
			if result.rc != 0 || gate(result) != "" {
				t.Fatalf("rc=%d failures=%v\n%s", result.rc, result.failures, result.raw)
			}
			if counts(restarts) != "map[client-a:1 client-b:1]" || counts(expiries) != "map[client-a:1 client-b:1]" || counts(become) != "map[client-a:1 client-b:2]" || writes != 1 {
				t.Fatalf("restarts %v, expiries %v, sudo calls %v, writes %d: the second round must confirm the restart that was already issued, not restart SSSD again",
					restarts, expiries, become, writes)
			}
			if e.pending() {
				t.Fatal("confirmed: the obligation must be acknowledged")
			}
		})
	}

	// Controls. Each one is the same timeout with a different outcome behind it; the
	// confirmation must refuse on the evidence, then the refresh is triggered again
	// once, with the attempts bounded.
	for _, tc := range []struct {
		name     string
		setup    map[string]string
		inOutput string // the confirmation's reason, in a helper result of round 2
	}{
		{"the restart never takes effect: no new instance, so the refresh is triggered again",
			map[string]string{"hang-restart-client-b": ""}, "before=1, no SSSD instance became active after the restart was issued"},
		{"the job completes but SSSD never refreshes: a new instance without a refresh is not confirmed",
			map[string]string{"slow-restart-client-b": "4", "no-refresh-client-b": ""}, "before=1, an instance became active at"},
		// The old instance writes a marker after the restart was issued and no new
		// instance ever comes up: a marker newer than the issue time is not evidence of
		// a restart. A confirmation that took it for one marks the client done.
		{"the restart never takes effect and the old instance writes a marker late: not a refresh",
			map[string]string{"hang-restart-client-b": "", "late-stale-write-client-b": "0.5"}, "before=1, no SSSD instance became active after the restart was issued"},
		{"a new instance whose only marker is the stopping instance's write",
			map[string]string{"slow-restart-client-b": "4", "stale-refresh-client-b": "", "no-refresh-client-b": ""}, "before=1, an instance became active at"},
	} {
		t.Run("AC2: "+tc.name, func(t *testing.T) {
			e := newSudoRefreshRetryEnv(t)
			for file, value := range tc.setup {
				e.write(file, value)
			}
			result := e.run(nil)
			become, restarts, expiries, _ := e.calls()
			message := gate(result)
			// Round 1 restarts, round 2 only reads and finds no evidence, round 3 restarts again.
			if result.rc == 0 || counts(restarts) != "map[client-a:1 client-b:2]" || counts(expiries) != "map[client-a:1 client-b:2]" || counts(become) != "map[client-a:1 client-b:3]" {
				t.Fatalf("rc=%d restarts %v expiries %v sudo calls %v\n%s", result.rc, restarts, expiries, become, result.raw)
			}
			for _, want := range []string{`[\"client-b\"]`, "PARTIAL", `\"attempts\": 3`, `\"reason\": \"restart-timeout\"`} {
				if !strings.Contains(message, want) {
					t.Fatalf("the gate message lacks %q: %s", want, message)
				}
			}
			if !strings.Contains(result.raw, tc.inOutput) {
				t.Fatalf("round 2's confirmation did not report %q:\n%s", tc.inOutput, result.raw)
			}
			if !e.pending() {
				t.Fatal("no client finished a refresh: the obligation must stay owed")
			}
		})
	}
}
