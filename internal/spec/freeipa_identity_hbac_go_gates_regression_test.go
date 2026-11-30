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
//     roster is still refused with the message that says which -e file is probably wrong.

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
