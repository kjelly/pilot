package spec

import (
	"strings"
	"testing"
)

// The gates of the identity playbook that the Go HBAC stage of the mixed run (docs/superpowers/specs/
// 2026-11-19-freeipa-go-reconcile-phase3-hbac-spec.md §3.3) changes the meaning of, run with real Ansible:
//
//   - "roster supplies at least one data list" (F6): with pilot_identity_hbac_engine=go the roster's HBAC
//     rules are not in ipa_hbac_rules (Go's stage writes them), so a roster that is only HBAC (an admin
//     break-glass rule and the lockdown) has to count through its own hbac section, and a really empty
//     roster is still refused with the message that says which -e file is probably wrong;
//   - "the roster's HBAC belongs to the Go stage" (F4): an -e or vault value for one of the four lists the
//     go-mode switch empties outranks that switch (extra vars outrank set_fact), so the playbook and the Go
//     stage would write the same rules in one run; the gate refuses it and names the variable.

const dataListGate = "Gate: roster supplies at least one data list (catches the wrong -e file)"

// identityNamedTask is the named task of the first play (pre_tasks, then the private-cache block), without no_log
// when stripNoLog (the mini play has nothing to hide, and the callback output then carries the message).
func identityNamedTask(t *testing.T, name string, stripNoLog bool) map[string]any {
	t.Helper()
	for _, task := range allIdentityTasks(t) {
		if taskName(task) != name {
			continue
		}
		c := map[string]any{}
		for k, v := range task {
			if k != "no_log" || !stripNoLog {
				c[k] = v
			}
		}
		return c
	}
	t.Fatalf("no task %q", name)
	return nil
}

// identityPlayVars are the first play's own vars (the empty data lists and the defaults the tasks read), which a
// mini play needs before its own overrides.
func identityPlayVars(t *testing.T) map[string]any {
	t.Helper()
	vars := map[string]any{}
	playVars, _ := identityPlays(t, identityApplyPath)[0]["vars"].(map[string]any)
	for k, v := range playVars {
		vars[k] = v
	}
	return vars
}

func rosterWith(hbac any) map[string]any {
	r := map[string]any{"schema_version": 3}
	if hbac != nil {
		r["hbac"] = hbac
	}
	return r
}

func breakGlassRule() map[string]any {
	return map[string]any{"name": "break-glass", "subjects": map[string]any{"users": []any{"admin"}}, "targets": map[string]any{"hostcat": "all"}, "services": []any{"sshd"}}
}

func TestRegression_IdentityDataListGateCountsTheRostersHBACInGoMode(t *testing.T) {
	gate := identityNamedTask(t, dataListGate, false)
	if tags, _ := gate["tags"].([]any); !containsAny(tags, "always") {
		t.Fatalf("the gate is not tagged always: %v", gate["tags"])
	}
	for _, tc := range []struct {
		name    string
		vars    map[string]any
		trigger bool
	}{
		// Should pass.
		{"go: an admin break-glass rule and the lockdown, nothing else", map[string]any{hbacEngineVar: "go", "freeipa_roster": rosterWith(map[string]any{"disable_allow_all": true, "rules": []any{breakGlassRule()}})}, false},
		{"go: only a break-glass rule", map[string]any{hbacEngineVar: "go", "freeipa_roster": rosterWith(map[string]any{"rules": []any{breakGlassRule()}})}, false},
		{"go: only services", map[string]any{hbacEngineVar: "go", "freeipa_roster": rosterWith(map[string]any{"services": []any{map[string]any{"name": "custom-svc"}}})}, false},
		{"go: only the lockdown", map[string]any{hbacEngineVar: "go", "freeipa_roster": rosterWith(map[string]any{"disable_allow_all": true})}, false},
		{"go: only a rule marked absent (the stage deletes it)", map[string]any{hbacEngineVar: "go", "freeipa_roster": rosterWith(map[string]any{"rules": []any{map[string]any{"name": "old", "state": "absent"}}})}, false},
		{"go: nothing in the roster, a compiled grant rule", map[string]any{hbacEngineVar: "go", "freeipa_roster": rosterWith(nil), "ipa_hbac_rules": []any{map[string]any{"name": "pilot-grant-login-x"}}}, false},
		{"ansible: the lists the normalization built", map[string]any{"freeipa_roster": rosterWith(nil), "ipa_hbac_rules": []any{breakGlassRule()}}, false},
		// Should trigger.
		{"go: a roster without an hbac section", map[string]any{hbacEngineVar: "go", "freeipa_roster": rosterWith(nil)}, true},
		{"go: every hbac list empty and the lockdown off", map[string]any{hbacEngineVar: "go", "freeipa_roster": rosterWith(map[string]any{"rules": []any{}, "services": []any{}, "disable_allow_all": false})}, true},
		{"go: hbac is null", map[string]any{hbacEngineVar: "go", "freeipa_roster": map[string]any{"schema_version": 3, "hbac": nil}}, true},
		{"go: the lockdown spelled false", map[string]any{hbacEngineVar: "go", "freeipa_roster": rosterWith(map[string]any{"disable_allow_all": "false"})}, true},
		// The count of the roster's own hbac is Go mode's: an Ansible-engine run reads the lists the normalization
		// built, and a gate that read the roster there would count what that run did not.
		{"ansible: the roster has HBAC but the lists are empty", map[string]any{"freeipa_roster": rosterWith(map[string]any{"rules": []any{breakGlassRule()}})}, true},
		{"the other case of the word go does not count", map[string]any{hbacEngineVar: "Go", "freeipa_roster": rosterWith(map[string]any{"rules": []any{breakGlassRule()}})}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vars := identityPlayVars(t)
			for k, v := range tc.vars {
				vars[k] = v
			}
			rc, _, failed := runMini(t, vars, []any{gate}, "")
			msg, gateFailed := failed[dataListGate]
			if tc.trigger {
				if rc == 0 || !gateFailed {
					t.Fatalf("the gate let an empty roster through: rc=%d failed=%v", rc, failed)
				}
				if !strings.Contains(msg, "are all empty") || !strings.Contains(msg, "wrong -e file") || !strings.Contains(msg, "hbac.disable_allow_all") {
					t.Errorf("the refusal does not say what is empty and what to check: %q", msg)
				}
				return
			}
			if rc != 0 || gateFailed {
				t.Fatalf("the gate refused a roster with work in it: rc=%d msg=%q", rc, msg)
			}
		})
	}
}

// The same invariant through the real normalization tasks, not a hand-made list: the lists the play builds from an
// HBAC-only roster, in each engine, and the gate after them.
func TestRegression_IdentityDataListGateAfterTheRealNormalization(t *testing.T) {
	var chain []any
	for _, name := range []string{
		"Normalize canonical FreeIPA settings",
		"Normalize canonical HBAC rules for the compatibility reconciler",
		"Append v3.0 compiled grant HBAC rules (spec.md §9)",
		dataListGate,
	} {
		chain = append(chain, identityNamedTask(t, name, true))
	}
	hbacOnly := rosterWith(map[string]any{"disable_allow_all": true, "rules": []any{breakGlassRule()}})
	for _, tc := range []struct {
		name    string
		engine  string
		roster  map[string]any
		trigger bool
	}{
		{"an HBAC-only roster, Ansible engine", "ansible", hbacOnly, false},
		{"an HBAC-only roster, Go engine", "go", hbacOnly, false},
		{"an empty roster, Ansible engine", "ansible", rosterWith(nil), true},
		{"an empty roster, Go engine", "go", rosterWith(nil), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vars := identityPlayVars(t)
			vars["freeipa_roster"], vars["ipa_admin_password"] = tc.roster, "lab-password-1"
			if tc.engine == "go" {
				vars[hbacEngineVar] = "go"
			}
			rc, _, failed := runMini(t, vars, chain, "")
			_, gateFailed := failed[dataListGate]
			if tc.trigger != gateFailed || tc.trigger != (rc != 0) {
				t.Fatalf("rc=%d failed=%v, the gate should %s", rc, failed, map[bool]string{true: "refuse", false: "pass"}[tc.trigger])
			}
			if len(failed) > 1 || (len(failed) == 1 && !gateFailed) {
				t.Fatalf("a task other than the gate failed: %v", failed)
			}
		})
	}
}

func containsAny(list []any, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// ---- F4: an -e value outranks the go-mode switch ----

const goRosterGate = "Gate: with the HBAC engine go the roster's HBAC belongs to the Go stage, not to an -e or vault value"

// The four lists the go-mode switch empties are the ones an operator's or a vault file's `-e` can still set:
// an extra var outranks set_fact. These are the values that the gate must name.
var goRosterStyleExtras = []struct {
	name, variable string
	extra          map[string]any
}{
	{"the lockdown", "ipa_hbac_disable_allow_all", map[string]any{"ipa_hbac_disable_allow_all": true}},
	{"the lockdown spelled as a string", "ipa_hbac_disable_allow_all", map[string]any{"ipa_hbac_disable_allow_all": "true"}},
	{"a service", "ipa_hbac_services", map[string]any{"ipa_hbac_services": []any{map[string]any{"name": "custom-svc"}}}},
	{"a roster-style rule", "ipa_hbac_rules", map[string]any{"ipa_hbac_rules": []any{breakGlassRule()}}},
	{"an absent rule", "ipa_hbac_rules_absent", map[string]any{"ipa_hbac_rules_absent": []any{"old-rule"}}},
}

func grantRule() map[string]any {
	return map[string]any{"name": "pilot-grant-login-x", "users": []any{"bob"}, "services": []any{"sshd"}, "hostcat": "all", "enabled": true}
}

func TestRegression_IdentityGoModeRefusesRosterStyleExtraVars(t *testing.T) {
	gate := identityNamedTask(t, goRosterGate, false)
	if tags, _ := gate["tags"].([]any); !containsAny(tags, "always") {
		t.Fatalf("the gate is not tagged always: %v", gate["tags"])
	}
	// The gate is in pre_tasks, after the stage gates: it runs before any task that changes anything.
	pre := preTaskNames(t)
	idx, stageIdx := indexOf(pre, goRosterGate), indexOf(pre, "Gate: prod requires recent staging attestation")
	if idx < 0 || stageIdx < 0 || idx < stageIdx {
		t.Fatalf("the gate is not a pre_task after the stage gates: gate at %d, stage gate at %d", idx, stageIdx)
	}
	// Isolated gate, the lists as the play's tasks leave them.
	for _, tc := range goRosterStyleExtras {
		t.Run("go refuses "+tc.name, func(t *testing.T) {
			vars := identityPlayVars(t)
			vars[hbacEngineVar] = "go"
			rc, _, failed := runMiniExtra(t, vars, tc.extra, []any{gate}, "")
			msg, gateFailed := failed[goRosterGate]
			if rc == 0 || !gateFailed {
				t.Fatalf("the gate let a roster-style %s through: rc=%d failed=%v", tc.variable, rc, failed)
			}
			if !strings.Contains(msg, tc.variable) || !strings.Contains(msg, "Go stage") {
				t.Errorf("the refusal does not name %s and the Go stage: %q", tc.variable, msg)
			}
		})
		t.Run("ansible accepts "+tc.name, func(t *testing.T) {
			rc, _, failed := runMiniExtra(t, identityPlayVars(t), tc.extra, []any{gate}, "")
			if rc != 0 || len(failed) != 0 {
				t.Fatalf("the gate refused a run that is not in go mode: rc=%d failed=%v", rc, failed)
			}
		})
	}
	t.Run("go with nothing roster-style passes", func(t *testing.T) {
		vars := identityPlayVars(t)
		vars[hbacEngineVar] = "go"
		if rc, _, failed := runMiniExtra(t, vars, nil, []any{gate}, ""); rc != 0 || len(failed) != 0 {
			t.Fatalf("rc=%d failed=%v", rc, failed)
		}
	})
	t.Run("two at once name both", func(t *testing.T) {
		vars := identityPlayVars(t)
		vars[hbacEngineVar] = "go"
		_, _, failed := runMiniExtra(t, vars, map[string]any{"ipa_hbac_disable_allow_all": true, "ipa_hbac_rules_absent": []any{"x"}}, []any{gate}, "")
		msg := failed[goRosterGate]
		if !strings.Contains(msg, "ipa_hbac_disable_allow_all") || !strings.Contains(msg, "ipa_hbac_rules_absent") {
			t.Errorf("the refusal does not name both: %q", msg)
		}
	})
}

func preTaskNames(t *testing.T) []string {
	t.Helper()
	var names []string
	pre, _ := identityPlays(t, identityApplyPath)[0]["pre_tasks"].([]any)
	for _, raw := range pre {
		if task, ok := raw.(map[string]any); ok {
			names = append(names, taskName(task))
		}
	}
	return names
}

func indexOf(l []string, s string) int {
	for i, v := range l {
		if v == s {
			return i
		}
	}
	return -1
}

// With the real normalization tasks in front of the gate: the premise (an extra var survives the switch, so
// without the gate the playbook would write the roster's HBAC next to Go) and the gate that answers it.
func TestRegression_IdentityGoModeExtraVarsThroughTheRealNormalization(t *testing.T) {
	normalize := []string{
		"Normalize canonical FreeIPA settings",
		"Normalize canonical HBAC rules for the compatibility reconciler",
		"Normalize absent static HBAC rules for deletion (spec 2026-09-07 §6.1)",
		"Append v3.0 compiled grant HBAC rules (spec.md §9)",
	}
	var chain []any
	for _, name := range normalize {
		chain = append(chain, identityNamedTask(t, name, true))
	}
	withGate := append(append([]any{}, chain...), identityNamedTask(t, goRosterGate, true))
	const report = "report"
	probe := append(append([]any{}, chain...), map[string]any{"name": report, "ansible.builtin.debug": map[string]any{"msg": map[string]any{
		"lockdown": "{{ ipa_hbac_disable_allow_all | bool }}",
		"services": "{{ ipa_hbac_services | length }}",
		"rules":    "{{ ipa_hbac_rules | map(attribute='name') | list }}",
		"absent":   "{{ ipa_hbac_rules_absent }}",
	}}})
	roster := rosterWith(map[string]any{"disable_allow_all": true, "rules": []any{breakGlassRule()}})
	run := func(tasks []any, extra map[string]any, grants bool) (int, map[string]any, map[string]string) {
		vars := identityPlayVars(t)
		vars["freeipa_roster"], vars["ipa_admin_password"], vars[hbacEngineVar] = roster, "lab-password-1", "go"
		if grants {
			extra = mergeMaps(extra, map[string]any{"pilot_compiled_grant_hbac_rules": []any{grantRule()}})
		}
		return runMiniExtra(t, vars, extra, tasks, report)
	}

	// Premise: in go mode with no extra var, the lists are what the switch leaves (the grant rules only).
	rc, out, failed := run(probe, nil, true)
	if rc != 0 || out == nil {
		t.Fatalf("the normalization did not run: rc=%d failed=%v", rc, failed)
	}
	if out["lockdown"] != false || out["services"] != float64(0) || strings.Join(strList(out["rules"]), ",") != "pilot-grant-login-x" || len(strList(out["absent"])) != 0 {
		t.Fatalf("go mode without extra vars: %v", out)
	}
	// Premise: an extra var is still what the play reads after the switch.
	_, out, _ = run(probe, map[string]any{"ipa_hbac_disable_allow_all": true}, false)
	if out["lockdown"] != true {
		t.Fatalf("an -e ipa_hbac_disable_allow_all=true does not survive the go-mode switch (%v): the premise of the gate has changed", out)
	}

	for _, tc := range goRosterStyleExtras {
		for _, grants := range []bool{false, true} {
			name := tc.name
			if grants {
				name += " next to compiled grants"
			}
			t.Run("go refuses "+name, func(t *testing.T) {
				rc, _, failed := run(withGate, tc.extra, grants)
				msg, gateFailed := failed[goRosterGate]
				if rc == 0 || !gateFailed {
					t.Fatalf("the gate let it through: rc=%d failed=%v", rc, failed)
				}
				if !strings.Contains(msg, tc.variable) {
					t.Errorf("the refusal does not name %s: %q", tc.variable, msg)
				}
			})
		}
	}
	for _, grants := range []bool{false, true} {
		t.Run("go passes with the roster's own HBAC and no extra var", func(t *testing.T) {
			if rc, _, failed := run(withGate, nil, grants); rc != 0 || len(failed) != 0 {
				t.Fatalf("grants=%v rc=%d failed=%v", grants, rc, failed)
			}
		})
	}
	// The same -e values in an Ansible-engine run are the operator's business, as they were.
	vars := identityPlayVars(t)
	vars["freeipa_roster"], vars["ipa_admin_password"] = roster, "lab-password-1"
	if rc, _, failed := runMiniExtra(t, vars, map[string]any{"ipa_hbac_disable_allow_all": true}, withGate, report); rc != 0 || len(failed) != 0 {
		t.Fatalf("the gate refused an Ansible-engine run: rc=%d failed=%v", rc, failed)
	}
}

func mergeMaps(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func strList(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		out = append(out, x.(string))
	}
	return out
}
