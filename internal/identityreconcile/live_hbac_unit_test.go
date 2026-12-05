package identityreconcile

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The logic of the HBAC live driver that does not need the lab, on what the lab said: the lines are the commands of
// FreeIPA 4.13.4's own log (testdata/server-log-hbac-commands.txt, from the P3-5 lab run: reads, a direct
// hbacrule_disable, and batched writes, each batched write logged twice).

func TestCountHBACWritesCountsEachWriteOnce(t *testing.T) {
	raw, err := os.ReadFile("testdata/server-log-hbac-commands.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"hbacrule_disable", "hbacrule_remove_host", "hbacrule_mod", "hbacrule_add_user", "hbacrule_enable", "hbacrule_del", "hbacrule_mod", "hbacrule_add_host"}
	if got := countHBACWrites(string(raw)); !slices.Equal(got, want) {
		t.Errorf("writes %v, want %v", got, want)
	}
}

// The object each write names, as the real log spells it: the first argument, and for a delete the one inside the tuple.
func TestParseHBACWritesNamesTheObjectOfEachWrite(t *testing.T) {
	want := []hbacWriteCall{
		{"hbacrule_disable", "allow_all"}, {"hbacrule_remove_host", "p3a-login"}, {"hbacrule_mod", "p3a-login"}, {"hbacrule_add_user", "p3a-login"},
		{"hbacrule_enable", "p3a-login"}, {"hbacrule_del", "p3a-gone"}, {"hbacrule_mod", "p3a-login"}, {"hbacrule_add_host", "p3a-login"},
	}
	if got := parseHBACWrites(mustRead(t, "testdata/server-log-hbac-commands.txt")); !slices.Equal(got, want) {
		t.Errorf("writes %v, want %v", got, want)
	}
	got := parseHBACWrites(mustRead(t, "testdata/server-log-hbac-commands.txt"))
	if w := ruleWrites(got, "P3A-Login"); !slices.Equal(w, []string{"hbacrule_remove_host", "hbacrule_mod", "hbacrule_add_user", "hbacrule_enable", "hbacrule_mod", "hbacrule_add_host"}) {
		t.Errorf("the writes of the rule (asked for in another case): %v", w)
	}
}

// logLines is the lines of the real log that hold the given text, in the log's order.
func logLines(t *testing.T, contains ...string) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(mustRead(t, "testdata/server-log-hbac-commands.txt")), "\n") {
		for _, c := range contains {
			if strings.Contains(line, c) {
				out = append(out, line)
				break
			}
		}
	}
	return out
}

// F1's two orders, on the lines of the real log: they hold when the log is in the order the writer sends, and they fire when the
// same lines are in the other order. The disable of a rule is the real log's disable line with the rule's name.
func TestRuleWriteOrderChecksFireBothWays(t *testing.T) {
	addThenEnable := logLines(t, "batch: hbacrule_add_user('p3a-login'", "batch: hbacrule_enable('p3a-login'")
	if len(addThenEnable) != 2 {
		t.Fatalf("fixture lines: %v", addThenEnable)
	}
	if ok, why := enabledAfterEveryAdd(parseHBACWrites(strings.Join(addThenEnable, "\n")), "p3a-login"); !ok {
		t.Errorf("an add then the enable is refused: %s", why)
	}
	reversed := []string{addThenEnable[1], addThenEnable[0]}
	if ok, _ := enabledAfterEveryAdd(parseHBACWrites(strings.Join(reversed, "\n")), "p3a-login"); ok {
		t.Error("an enable before an add passes")
	}
	if ok, why := enabledAfterEveryAdd(parseHBACWrites(addThenEnable[0]), "p3a-login"); ok || !strings.Contains(why, "no hbacrule_enable") {
		t.Errorf("a rule that is never enabled: %v %q", ok, why)
	}

	disable := strings.Replace(logLines(t, "hbacrule_disable('allow_all'")[0], "allow_all", "p3a-login", 1)
	add := addThenEnable[0]
	if ok, why := disabledBeforeAnyAdd(parseHBACWrites(disable+"\n"+add), "p3a-login"); !ok {
		t.Errorf("the disable then an add is refused: %s", why)
	}
	if ok, why := disabledBeforeAnyAdd(parseHBACWrites(add+"\n"+disable), "p3a-login"); ok || !strings.Contains(why, "came before the disable") {
		t.Errorf("an add before the disable passes: %v %q", ok, why)
	}
	if ok, why := disabledBeforeAnyAdd(parseHBACWrites(add), "p3a-login"); ok || !strings.Contains(why, "no hbacrule_disable") {
		t.Errorf("a rule that is never disabled: %v %q", ok, why)
	}
	// Another rule's disable is not this rule's.
	if ok, _ := disabledBeforeAnyAdd(parseHBACWrites(logLines(t, "hbacrule_disable('allow_all'")[0]+"\n"+add), "p3a-login"); ok {
		t.Error("the disable of allow_all counts as the disable of p3a-login")
	}
}

// The case that fires: a log of reads only has no write, and the finds and shows are not mistaken for one.
func TestCountHBACWritesIgnoresReads(t *testing.T) {
	var reads []string
	for _, line := range strings.Split(strings.TrimSpace(mustRead(t, "testdata/server-log-hbac-commands.txt")), "\n") {
		if strings.Contains(line, "hbacrule_find(") || strings.Contains(line, "hbacsvc_find(") || strings.Contains(line, "hbacrule_show(") {
			reads = append(reads, line)
		}
	}
	if len(reads) == 0 {
		t.Fatal("the fixture has no read")
	}
	if got := countHBACWrites(strings.Join(reads, "\n")); len(got) != 0 {
		t.Errorf("reads counted as writes: %v", got)
	}
	// A member command is not its rule's own add, and an add is not the lockdown's disable.
	if got := countHBACWrites("ipa: INFO: x: hbacrule_add_host('r', hostgroup=('g',)): SUCCESS"); !slices.Equal(got, []string{"hbacrule_add_host"}) {
		t.Errorf("a member add is %v", got)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// parseLiveRules reads the CLI's raw output of the lab (testdata/hbacrule-find-all-raw.txt, FreeIPA 4.13.4): the
// built-in rules and one with each kind of member, disabled, and no category.
func TestParseLiveRulesReadsTheCLIsOutput(t *testing.T) {
	rules := parseLiveRules(mustRead(t, "testdata/hbacrule-find-all-raw.txt"))
	if len(rules) != 4 {
		t.Fatalf("%d rules, want 4: %v", len(rules), rules)
	}
	if r := rules["allow_all"]; r.Enabled || r.HostCat != "all" || r.UserCat != "all" || r.ServiceCat != "all" {
		t.Errorf("allow_all is %+v, want disabled with all three categories", r)
	}
	if r := rules["p26-admin"]; !r.Enabled || r.HostCat != "all" || !slices.Equal(r.Users, []string{"admin"}) || !slices.Equal(r.Services, []string{"sshd"}) {
		t.Errorf("p26-admin is %+v", r)
	}
	r := rules["p26-ssh"]
	if r.Enabled || r.HostCat != "" || !slices.Equal(r.Hostgroups, []string{"p26-targets"}) || !slices.Equal(r.Hosts, []string{"h3a-cli.ipa.pilot.internal"}) ||
		!slices.Equal(r.Groups, []string{"team-p26"}) || !slices.Equal(r.Services, []string{"sshd", "sudo"}) || len(r.Users) != 7 || r.Users[0] != "p26-adm" {
		t.Errorf("p26-ssh is %+v", r)
	}
}

// The case that fires: a rule on the server that differs from the roster is not taken for it, and an absent one is.
func TestExpectedRulesAgainstTheServersRules(t *testing.T) {
	live := parseLiveRules(mustRead(t, "testdata/hbacrule-find-all-raw.txt"))
	roster := rosterDoc{"hbac": map[string]any{"rules": []map[string]any{
		{"name": "P26-Admin", "enabled": true, "subjects": map[string]any{"users": []string{"admin"}}, "targets": map[string]any{"hostcat": "all"}, "services": []string{"sshd"}},
		{"name": "p26-gone", "state": "absent", "subjects": map[string]any{"users": []string{"admin"}}, "targets": map[string]any{"hostcat": "all"}, "services": []string{"sshd"}},
	}}}
	want, absent := expectedRules(roster)
	got := live["p26-admin"]
	if w := want["p26-admin"]; got.Enabled != w.Enabled || got.HostCat != w.HostCat || !slices.Equal(got.Users, w.Users) || !slices.Equal(got.Services, w.Services) {
		t.Errorf("the roster's rule (as spelled P26-Admin) is %+v and the server's %+v", w, got)
	}
	if !slices.Equal(absent, []string{"p26-gone"}) {
		t.Errorf("absent %v", absent)
	}
	if _, ok := live["p26-gone"]; ok {
		t.Error("the server has the rule the roster marks absent")
	}
	// The roster's rule with one more service than the server's is different.
	wide := roster["hbac"].(map[string]any)["rules"].([]map[string]any)[0]
	wide["services"] = []string{"sshd", "su"}
	want2, _ := expectedRules(roster)
	if slices.Equal(want2["p26-admin"].Services, live["p26-admin"].Services) {
		t.Error("a rule with another service reads as the server's")
	}
}

// failedHBACOps lists what did not end as a success or a no-op, with the final outcome (an unknown one that the read
// after the writes resolved as converged is a success), and nothing for a stage that has none.
func TestFailedHBACOpsListsOnlyWhatFailed(t *testing.T) {
	op := func(kind, object string, outcome Outcome, resolution string) OpResult {
		return OpResult{Operation: Operation{Kind: kind, Object: object}, Outcome: outcome, Resolution: resolution}
	}
	res := &HBACResult{Ops: []OpResult{
		op(KindHBACRuleCreate, "p26-off", OutcomeSuccess, ""),
		op(KindHBACUserAdd, "p26-off", OutcomeConflictFailed, ""),
		op(KindHBACServiceAdd, "p26-off", OutcomeNoop, ""),
		op(KindHBACRuleEnable, "p26-a", OutcomeUnknown, resolutionConverged),
		op(KindHBACRuleDisable, "p26-b", OutcomeUnknown, resolutionNotApplied),
		op(KindHBACRuleDelete, "p26-c", OutcomeNotExecuted, ""),
	}}
	want := []string{"hbac.rule.member_user.add p26-off: " + string(OutcomeConflictFailed), "hbac.rule.disable p26-b: " + string(OutcomeFailed), "hbac.rule.delete p26-c: " + string(OutcomeNotExecuted)}
	if got := failedHBACOps(res); !slices.Equal(got, want) {
		t.Errorf("failed %v, want %v", got, want)
	}
	if got := failedHBACOps(nil); len(got) != 0 {
		t.Errorf("a missing result has failures: %v", got)
	}
	if got := withoutName([]string{"a", "b", "a"}, "a"); !slices.Equal(got, []string{"b"}) {
		t.Errorf("withoutName = %v", got)
	}
}
