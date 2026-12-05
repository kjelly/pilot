package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Issue #244 part A: playbook-level properties of the Wazuh version contract
// that no single Python graph run pins down. Each has a negative control in
// TestWazuhVersionPlaybookInvariantsFire, which feeds the same checker the
// shape it must reject.

func loadWazuhTaskFile(t *testing.T, path string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var tasks []map[string]any
	if err := yaml.Unmarshal(raw, &tasks); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return tasks
}

// flattenWazuhTasks returns every task, descending into block/rescue/always.
func flattenWazuhTasks(items []any) []map[string]any {
	var out []map[string]any
	for _, item := range items {
		task, ok := item.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, task)
		for _, section := range []string{"block", "rescue", "always"} {
			children, _ := task[section].([]any)
			out = append(out, flattenWazuhTasks(children)...)
		}
	}
	return out
}

func wazuhTaskText(task map[string]any) string {
	raw, _ := json.Marshal(task)
	return string(raw)
}

func wazuhValueText(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func wazuhTaskTags(task map[string]any) string {
	raw, _ := json.Marshal(task["tags"])
	return string(raw)
}

// checkWazuhVersionPlaybook reports every violated property of one play.
func checkWazuhVersionPlaybook(play map[string]any, all []map[string]any, verifyTag, verifyName string) []string {
	var problems []string
	for _, task := range all {
		text := wazuhTaskText(task)
		name, _ := task["name"].(string)
		if strings.Contains(text, "wazuh-transaction") {
			// The coordinator's output is secret-free and typed; no_log would hide the
			// only explanation an operator gets for a refusal.
			if v, ok := task["no_log"]; ok && v != false {
				problems = append(problems, fmt.Sprintf("coordinator task %q hides its typed failure with no_log", name))
			}
		}
		if copyArgs, ok := task["ansible.builtin.copy"].(map[string]any); ok && copyArgs["dest"] == "/usr/local/sbin/pilot-wazuh-transaction" {
			if copyArgs["mode"] != "0700" || copyArgs["owner"] != "root" || copyArgs["group"] != "root" {
				problems = append(problems, fmt.Sprintf("coordinator copy %q must be root:root 0700", name))
			}
		}
		// Read-only observations run in check mode and never report a change.
		if script, ok := task["ansible.builtin.script"].(map[string]any); ok {
			cmd, _ := script["cmd"].(string)
			flat := " " + strings.Join(strings.Fields(cmd), " ") + " "
			if strings.Contains(flat, " central --version") && strings.Contains(flat, "--upgrade") {
				// The owner-held central entry point is an inspection unless the operator
				// authorized an upgrade, in which case it is the mutation itself: it must
				// run for real (check_mode: false) but only ever previews under --check,
				// and it must report a real change instead of hiding it.
				if task["check_mode"] != false {
					problems = append(problems, fmt.Sprintf("central inspect/execute task %q must set check_mode: false", name))
				}
				if v, ok := task["changed_when"]; !ok || v == false {
					problems = append(problems, fmt.Sprintf("central inspect/execute task %q must report an authorized change (changed_when must not be absent or false)", name))
				}
				if !strings.Contains(flat, "--preview") {
					problems = append(problems, fmt.Sprintf("central inspect/execute task %q must pass --preview under --check", name))
				}
			} else {
				for _, readOnly := range []string{" manager-version", " agent-check ", " agent-policy-check ", " central --version"} {
					if strings.Contains(flat, readOnly) {
						if task["check_mode"] != false || task["changed_when"] != false {
							problems = append(problems, fmt.Sprintf("read-only observation %q must set check_mode: false and changed_when: false", name))
						}
					}
				}
			}
		}
	}
	// The native verification must not sit inside a block whose rescue reverts
	// configuration: a failed verification is a failed run, not a rollback. It may
	// sit inside a writer-ownership block whose rescue only reports and settles.
	var verify map[string]any
	for _, task := range all {
		if task["name"] == verifyName {
			verify = task
		}
	}
	var scopes []map[string]any
	var locate func(items []any, chain []map[string]any) bool
	locate = func(items []any, chain []map[string]any) bool {
		for _, item := range items {
			task, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if task["name"] == verifyName {
				scopes = chain
				return true
			}
			children, _ := task["block"].([]any)
			if locate(children, append(append([]map[string]any{}, chain...), task)) {
				return true
			}
			// A verification placed in a rescue/always section is itself part of the recovery path.
			for _, section := range []string{"rescue", "always"} {
				recovery, _ := task[section].([]any)
				if locate(recovery, append(append([]map[string]any{}, chain...), map[string]any{"name": "recovery section", "rescue": []any{map[string]any{"name": "rollback"}}})) {
					return true
				}
			}
		}
		return false
	}
	found := false
	for _, section := range []string{"pre_tasks", "tasks"} {
		top, _ := play[section].([]any)
		if locate(top, nil) {
			found = true
			break
		}
	}
	revertsConfiguration := func(scope map[string]any) bool {
		rescue, _ := scope["rescue"].([]any)
		for _, task := range flattenWazuhTasks(rescue) {
			lower := strings.ToLower(wazuhTaskText(task))
			if strings.Contains(lower, "rollback") || strings.Contains(lower, "restore") || strings.Contains(lower, "recover") {
				return true
			}
		}
		return false
	}
	reverting, revertingName := false, ""
	for _, scope := range scopes {
		if revertsConfiguration(scope) {
			reverting = true
			revertingName, _ = scope["name"].(string)
			if revertingName == "" {
				revertingName = "(unnamed block)"
			}
		}
	}
	switch {
	case verify == nil || !found:
		problems = append(problems, "missing verification task "+verifyName)
	case reverting:
		problems = append(problems, verifyName+" is nested in the rollback scope "+fmt.Sprintf("%q", revertingName)+"; a failed verification would trigger the configuration rollback")
	case wazuhTaskTags(verify) != fmt.Sprintf(`["%s"]`, verifyTag):
		problems = append(problems, verifyName+" must carry exactly its row tag "+verifyTag)
	}
	return problems
}

func TestRegression_WazuhVersionPlaybookInvariants(t *testing.T) {
	for _, tc := range []struct {
		playbook, verifyTag, verifyName string
		files                           []string
	}{
		{"wazuh-fim-apply.yml", "C10", "Step 12: Verify the native agent release, version pin and availability (spec C10)",
			[]string{"../../playbooks/apply/tasks/wazuh-agent-pin.yml"}},
		{"wazuh-manager-apply.yml", "C12", "Verify native releases, retained-agent compatibility and readiness (spec C12)", nil},
	} {
		t.Run(tc.playbook, func(t *testing.T) {
			play := loadFirstPlay(t, tc.playbook)
			var all []map[string]any
			for _, section := range []string{"pre_tasks", "tasks"} {
				children, _ := play[section].([]any)
				all = append(all, flattenWazuhTasks(children)...)
			}
			for _, file := range tc.files {
				all = append(all, loadWazuhTaskFile(t, file)...)
			}
			if problems := checkWazuhVersionPlaybook(play, all, tc.verifyTag, tc.verifyName); len(problems) > 0 {
				t.Fatalf("%s: %s", tc.playbook, strings.Join(problems, "; "))
			}
		})
	}
}

// Each shape below is the property's violation; the checker must reject it.
func TestWazuhVersionPlaybookInvariantsFire(t *testing.T) {
	verify := map[string]any{"name": "verify", "tags": []any{"C10"}, "ansible.builtin.command": map[string]any{"argv": []any{"/usr/local/sbin/pilot-wazuh-transaction", "agent-verify"}}}
	good := func() (map[string]any, []map[string]any) {
		play := map[string]any{"tasks": []any{map[string]any{"name": "block", "block": []any{}}, verify}}
		return play, []map[string]any{verify}
	}
	if play, all := good(); len(checkWazuhVersionPlaybook(play, all, "C10", "verify")) != 0 {
		t.Fatalf("a conforming play was rejected: %v", checkWazuhVersionPlaybook(play, all, "C10", "verify"))
	}
	ownerOnly := map[string]any{"name": "own", "block": []any{verify},
		"rescue": []any{map[string]any{"name": "Surface the original failure"}}, "always": []any{map[string]any{"name": "Release the writer"}}}
	if play, all := good(); len(checkWazuhVersionPlaybook(map[string]any{"tasks": []any{ownerOnly}}, all, "C10", "verify")) != 0 {
		t.Fatalf("a writer-ownership block whose rescue only reports was rejected: %v", checkWazuhVersionPlaybook(map[string]any{"tasks": []any{ownerOnly}}, all, "C10", "verify"))
	} else {
		_ = play
	}
	cases := map[string]func() (map[string]any, []map[string]any){
		"no_log hides a refusal": func() (map[string]any, []map[string]any) {
			play, all := good()
			all = append(all, map[string]any{"name": "gate", "no_log": true, "ansible.builtin.script": map[string]any{"cmd": "files/wazuh-transaction.py agent-check --family x"}})
			return play, all
		},
		"coordinator copy is world readable": func() (map[string]any, []map[string]any) {
			play, all := good()
			all = append(all, map[string]any{"name": "copy", "ansible.builtin.copy": map[string]any{"dest": "/usr/local/sbin/pilot-wazuh-transaction", "owner": "root", "group": "root", "mode": "0755"}})
			return play, all
		},
		"observation reports changes": func() (map[string]any, []map[string]any) {
			play, all := good()
			all = append(all, map[string]any{"name": "check", "check_mode": false, "ansible.builtin.script": map[string]any{"cmd": "files/wazuh-transaction.py agent-check --family x"}})
			return play, all
		},
		"observation skipped in check mode": func() (map[string]any, []map[string]any) {
			play, all := good()
			all = append(all, map[string]any{"name": "manager", "changed_when": false, "ansible.builtin.script": map[string]any{"cmd": "files/wazuh-transaction.py manager-version"}})
			return play, all
		},
		"verification inside the rollback block": func() (map[string]any, []map[string]any) {
			play, all := good()
			play["tasks"] = []any{map[string]any{"name": "block", "block": []any{verify},
				"rescue": []any{map[string]any{"name": "ROLLBACK — restore the previous files"}}}}
			return play, all
		},
		"verification inside the rescue path": func() (map[string]any, []map[string]any) {
			play, all := good()
			play["tasks"] = []any{map[string]any{"name": "block", "block": []any{}, "rescue": []any{verify}}}
			return play, all
		},
		"central execute task hides an authorized change": func() (map[string]any, []map[string]any) {
			play, all := good()
			all = append(all, map[string]any{"name": "central", "check_mode": false, "changed_when": false,
				"ansible.builtin.script": map[string]any{"cmd": "files/wazuh-transaction.py central --version 4.14.1 --owner x --upgrade --preview"}})
			return play, all
		},
		"central execute task runs in check mode": func() (map[string]any, []map[string]any) {
			play, all := good()
			all = append(all, map[string]any{"name": "central", "changed_when": "x",
				"ansible.builtin.script": map[string]any{"cmd": "files/wazuh-transaction.py central --version 4.14.1 --owner x --upgrade --preview"}})
			return play, all
		},
		"central execute task lacks --preview": func() (map[string]any, []map[string]any) {
			play, all := good()
			all = append(all, map[string]any{"name": "central", "check_mode": false, "changed_when": "x",
				"ansible.builtin.script": map[string]any{"cmd": "files/wazuh-transaction.py central --version 4.14.1 --owner x --upgrade"}})
			return play, all
		},
		"verification loses its row tag": func() (map[string]any, []map[string]any) {
			play, _ := good()
			all := []map[string]any{{"name": "verify", "tags": []any{"always"}}}
			play["tasks"] = []any{all[0]}
			return play, all
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			play, all := build()
			if len(checkWazuhVersionPlaybook(play, all, "C10", "verify")) == 0 {
				t.Fatal("the violation was accepted")
			}
		})
	}
}

// ---- The version-only path of wazuh-manager-apply.yml (issue #488, round 2) --------------------------------

// checkWazuhVersionOnlyPath reports every violated property of the version-only path the hotfix depends on:
// the central call passes the observed release to the coordinator, a gate refuses a run whose coordinator
// reported no outcome, the marker the hotfix parses is printed, and the play ends for the host on the
// coordinator's version_only result (not only on "changed"), in that order, all of them in every --tags run.
func checkWazuhVersionOnlyPath(all []map[string]any) []string {
	var problems []string
	index := func(prefix string) (int, map[string]any) {
		for i, task := range all {
			if name, _ := task["name"].(string); strings.HasPrefix(name, prefix) {
				return i, task
			}
		}
		return -1, nil
	}
	cIdx, central := index("Inspect compatibility or execute the explicitly authorized central upgrade")
	gIdx, gate := index("Gate: a version-only run needs a coordinator outcome it can name")
	mIdx, marker := index("Disclose the version-only outcome for the hotfix")
	fIdx, finish := index("Finish the version-only transaction")
	for name, task := range map[string]map[string]any{"central call": central, "outcome gate": gate, "marker": marker, "finish": finish} {
		if task == nil {
			problems = append(problems, "missing the version-only task: "+name)
		}
	}
	if len(problems) > 0 {
		return problems
	}
	if cIdx >= gIdx || gIdx >= mIdx || mIdx >= fIdx {
		problems = append(problems, fmt.Sprintf("the version-only tasks are out of order (central %d, gate %d, marker %d, finish %d)", cIdx, gIdx, mIdx, fIdx))
	}
	if text := wazuhTaskText(central); !strings.Contains(text, "--upgrade-only-from") || !strings.Contains(text, "wazuh_upgrade_only_from") {
		problems = append(problems, "the central call does not pass --upgrade-only-from from wazuh_upgrade_only_from")
	}
	for name, task := range map[string]map[string]any{"outcome gate": gate, "marker": marker, "finish": finish} {
		if wazuhTaskTags(task) != `["always"]` {
			problems = append(problems, name+" must be tagged always: a --tags run must not skip it")
		}
		if v, ok := task["no_log"]; ok && v != false {
			problems = append(problems, name+" hides its result with no_log")
		}
	}
	for name, task := range map[string]map[string]any{"outcome gate": gate, "marker": marker} {
		if !strings.Contains(wazuhValueText(task["when"]), "wazuh_upgrade_only_from") {
			problems = append(problems, name+" must only run for a version-only run (when: wazuh_upgrade_only_from)")
		}
	}
	if text := wazuhTaskText(gate); !strings.Contains(text, "version_only") || !strings.Contains(text, "outcome") || !strings.Contains(text, "skipped") {
		problems = append(problems, "the outcome gate must require a non-skipped central call that reported version_only and an outcome")
	}
	if !strings.Contains(wazuhTaskText(marker), "PILOT_WAZUH_CENTRAL outcome=") {
		problems = append(problems, "the marker task does not print PILOT_WAZUH_CENTRAL outcome=")
	}
	when := wazuhValueText(finish["when"])
	if _, ok := finish["when"]; !ok || !strings.Contains(when, "version_only") || !strings.Contains(when, "wazuh_upgrade_only_from") {
		problems = append(problems, "the finish condition must end the host on the coordinator's version_only result of a version-only run, not only on changed")
	}
	return problems
}

func TestRegression_WazuhManagerVersionOnlyPath(t *testing.T) {
	play := loadFirstPlay(t, "wazuh-manager-apply.yml")
	var all []map[string]any
	for _, section := range []string{"pre_tasks", "tasks"} {
		children, _ := play[section].([]any)
		all = append(all, flattenWazuhTasks(children)...)
	}
	if problems := checkWazuhVersionOnlyPath(all); len(problems) > 0 {
		t.Fatalf("wazuh-manager-apply.yml: %s", strings.Join(problems, "; "))
	}
}

func TestWazuhVersionOnlyPathInvariantsFire(t *testing.T) {
	build := func() []map[string]any {
		play := loadFirstPlay(t, "wazuh-manager-apply.yml")
		var all []map[string]any
		for _, section := range []string{"pre_tasks", "tasks"} {
			children, _ := play[section].([]any)
			all = append(all, flattenWazuhTasks(children)...)
		}
		return all
	}
	if problems := checkWazuhVersionOnlyPath(build()); len(problems) != 0 {
		t.Fatalf("the real playbook must conform before it can be mutated: %v", problems)
	}
	find := func(all []map[string]any, prefix string) map[string]any {
		for _, task := range all {
			if name, _ := task["name"].(string); strings.HasPrefix(name, prefix) {
				return task
			}
		}
		t.Fatalf("no task %q", prefix)
		return nil
	}
	cases := map[string]func(all []map[string]any) []map[string]any{
		"finish ignores version_only (only changed ends the host)": func(all []map[string]any) []map[string]any {
			find(all, "Finish the version-only transaction")["when"] = []any{"not ansible_check_mode and (wazuh_central_transaction.stdout | from_json).changed | bool"}
			return all
		},
		"finish is not tagged always": func(all []map[string]any) []map[string]any {
			find(all, "Finish the version-only transaction")["tags"] = []any{"C1"}
			return all
		},
		"marker task removed": func(all []map[string]any) []map[string]any {
			var out []map[string]any
			for _, task := range all {
				if name, _ := task["name"].(string); !strings.HasPrefix(name, "Disclose the version-only outcome") {
					out = append(out, task)
				}
			}
			return out
		},
		"marker text changed": func(all []map[string]any) []map[string]any {
			find(all, "Disclose the version-only outcome")["ansible.builtin.debug"] = map[string]any{"msg": "outcome={{ x }}"}
			return all
		},
		"marker runs for every run": func(all []map[string]any) []map[string]any {
			find(all, "Disclose the version-only outcome")["when"] = "true"
			return all
		},
		"gate does not require a reported version_only": func(all []map[string]any) []map[string]any {
			find(all, "Gate: a version-only run needs a coordinator outcome")["ansible.builtin.assert"] = map[string]any{"that": []any{"true"}}
			return all
		},
		"gate skipped by --tags": func(all []map[string]any) []map[string]any {
			find(all, "Gate: a version-only run needs a coordinator outcome")["tags"] = []any{"C12"}
			return all
		},
		"central call does not pass the observed release": func(all []map[string]any) []map[string]any {
			find(all, "Inspect compatibility or execute the explicitly authorized central upgrade")["ansible.builtin.script"] = map[string]any{"cmd": "files/wazuh-transaction.py central --version x --upgrade --preview"}
			return all
		},
		"finish runs before the marker": func(all []map[string]any) []map[string]any {
			var finish, rest = find(all, "Finish the version-only transaction"), []map[string]any{}
			for _, task := range all {
				if name, _ := task["name"].(string); !strings.HasPrefix(name, "Finish the version-only transaction") {
					rest = append(rest, task)
				}
			}
			return append([]map[string]any{finish}, rest...)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if len(checkWazuhVersionOnlyPath(mutate(build()))) == 0 {
				t.Fatal("the violation was accepted")
			}
		})
	}
}
