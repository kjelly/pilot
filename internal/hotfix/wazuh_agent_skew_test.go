package hotfix

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// ansible-debug-markers.txt is a real ansible-playbook capture (ansible-core, ANSIBLE_NOCOLOR=1) of
// the same ansible.builtin.debug tasks the hotfix playbook has, run on four localhost connections: one
// newer than the manager, one compatible, one with no agent, and one with no agent package whose audit
// plugin is still running (residue). It is regenerated from the playbook's own tasks by
// internal/spec TestWazuhAgentHotfixMarkersAreTheRealCapture, which also fails when the playbook's
// markers stop matching it.
func realMarkers(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/ansible-debug-markers.txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseObservationReadsARealCapture(t *testing.T) {
	obs, err := ParseObservation(realMarkers(t))
	if err != nil {
		t.Fatal(err)
	}
	if obs.ManagerHost != "mgr-1" || obs.ManagerVersion != "4.14.1" {
		t.Fatalf("manager = %s %s", obs.ManagerHost, obs.ManagerVersion)
	}
	want := map[string]HostState{
		"agent-new":  {Host: "agent-new", Installed: "4.14.9-1", Skewed: true, Registration: "003:agent-new"},
		"agent-ok":   {Host: "agent-ok", Installed: "4.14.1-1", Registration: "002:agent-ok"},
		"agent-none": {Host: "agent-none"},
		"agent-left": {Host: "agent-left", Residue: true},
	}
	if len(obs.Hosts) != len(want) {
		t.Fatalf("hosts = %+v", obs.Hosts)
	}
	for _, h := range obs.Hosts {
		if !reflect.DeepEqual(h, want[h.Host]) {
			t.Errorf("%s = %+v, want %+v", h.Host, h, want[h.Host])
		}
	}
	if got := obs.SkewedHosts(); !reflect.DeepEqual(got, []string{"agent-new"}) {
		t.Errorf("SkewedHosts = %v", got)
	}
	// residue is its own class: never counted as skewed, but changed (so confirmed) like a skewed host
	if got := obs.ResidueHosts(); !reflect.DeepEqual(got, []string{"agent-left"}) {
		t.Errorf("ResidueHosts = %v", got)
	}
	if got := obs.ActionableHosts(); !reflect.DeepEqual(got, []string{"agent-left", "agent-new"}) {
		t.Errorf("ActionableHosts = %v", got)
	}
}

func TestParseObservationIgnoresAnsiColor(t *testing.T) {
	colored := strings.ReplaceAll(realMarkers(t), "ok: [", "\x1b[0;32mok: [")
	if _, err := ParseObservation(colored); err != nil {
		t.Fatal(err)
	}
}

// Every refusal below is a run that must NOT read as "nothing to do". Each has the passing twin
// TestParseObservationReadsARealCapture (the unmodified capture).
func TestParseObservationRefusesAmbiguousRuns(t *testing.T) {
	good := realMarkers(t)
	cases := map[string]string{
		"no manager line":      strings.ReplaceAll(good, "PILOT_HOTFIX_MANAGER", "PILOT_HOTFIX_MGR"),
		"no host judged":       strings.ReplaceAll(good, "PILOT_HOTFIX_STATE", "PILOT_HOTFIX_STAT"),
		"empty output":         "",
		"two managers":         good + "\"PILOT_HOTFIX_MANAGER host=mgr-2 version=4.14.1\"\n",
		"one manager two vers": good + "\"PILOT_HOTFIX_MANAGER host=mgr-1 version=4.14.9\"\n",
		"host reported twice differently": good +
			"\"PILOT_HOTFIX_STATE host=agent-ok installed=4.14.9-1 skewed=true residue=false registration=002:agent-ok\"\n",
		"newer but nothing installed": strings.ReplaceAll(good,
			"host=agent-none installed=none skewed=false", "host=agent-none installed=none skewed=true"),
		"newer and residue at once": strings.ReplaceAll(good,
			"host=agent-new installed=4.14.9-1 skewed=true residue=false", "host=agent-new installed=4.14.9-1 skewed=true residue=true"),
		"residue with a package installed": strings.ReplaceAll(good,
			"host=agent-ok installed=4.14.1-1 skewed=false residue=false", "host=agent-ok installed=4.14.1-1 skewed=false residue=true"),
		"one state line without the residue field": strings.ReplaceAll(good,
			"host=agent-ok installed=4.14.1-1 skewed=false residue=false", "host=agent-ok installed=4.14.1-1 skewed=false"),
		"every state line of an older playbook, without the residue field": strings.ReplaceAll(good, " residue=false", ""),
		"a residue value that is neither true nor false": strings.ReplaceAll(good,
			"host=agent-none installed=none skewed=false residue=false", "host=agent-none installed=none skewed=false residue=maybe"),
	}
	for name, out := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseObservation(out); err == nil {
				t.Fatal("expected a refusal")
			}
		})
	}
	// a malformed line is refused by NAME, not silently dropped (which would read as "that host is fine")
	_, err := ParseObservation(strings.ReplaceAll(good, "host=agent-ok installed=4.14.1-1 skewed=false residue=false", "host=agent-ok installed=4.14.1-1 skewed=false"))
	if err == nil || !strings.Contains(err.Error(), "agent-ok") {
		t.Errorf("the refusal does not name the host: %v", err)
	}
}

func TestParseObservationAcceptsTheSameHostTwiceWhenItAgrees(t *testing.T) {
	obs, err := ParseObservation(realMarkers(t) +
		"\"PILOT_HOTFIX_STATE host=agent-ok installed=4.14.1-1 skewed=false residue=false registration=002:agent-ok\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.Hosts) != 4 {
		t.Fatalf("hosts = %d, want 4", len(obs.Hosts))
	}
}

func TestParseResults(t *testing.T) {
	got, err := ParseResults(realMarkers(t))
	if err != nil {
		t.Fatal(err)
	}
	// from the helper's own report of the removal, not from the read-only play's snapshot
	want := []Result{
		{Host: "agent-new", Outcome: OutcomeRemoved, Kind: KindSkewed, Source: "4.14.9-1", Manager: "4.14.1", Registration: "003:agent-new"},
		{Host: "agent-left", Outcome: OutcomeRemoved, Kind: KindResidue, Manager: "4.14.1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("results = %+v", got)
	}
}

// Every result line that lacks a field, or has the old shape, is refused by NAME and never read as a removal. The
// passing twin is TestParseResults (the unmodified capture).
func TestParseResultsRefusesALineThatLacksAField(t *testing.T) {
	good := realMarkers(t)
	line := "host=agent-left outcome=removed kind=residue source=none manager=4.14.1 registration=none"
	if !strings.Contains(good, line) {
		t.Fatalf("the capture has no %q", line)
	}
	for name, bad := range map[string]string{
		"no kind":                     "host=agent-left outcome=removed source=none manager=4.14.1 registration=none",
		"no source":                   "host=agent-left outcome=removed kind=residue manager=4.14.1 registration=none",
		"no manager":                  "host=agent-left outcome=removed kind=residue source=none registration=none",
		"no registration":             "host=agent-left outcome=removed kind=residue source=none manager=4.14.1",
		"no outcome":                  "host=agent-left kind=residue source=none manager=4.14.1 registration=none",
		"the old residue shape":       "host=agent-left outcome=removed residue=true registration=none",
		"a kind that is not one":      "host=agent-left outcome=removed kind=maybe source=none manager=4.14.1 registration=none",
		"an empty outcome":            "host=agent-left outcome= kind=residue source=none manager=4.14.1 registration=none",
		"fields in another order":     "host=agent-left outcome=removed source=none kind=residue manager=4.14.1 registration=none",
		"a kind in another case":      "host=agent-left outcome=removed kind=Residue source=none manager=4.14.1 registration=none",
		"an unknown extra on the end": "host=agent-left outcome=removed kind=residue source=none registration=none manager=4.14.1",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseResults(strings.ReplaceAll(good, line, bad))
			if err == nil || !strings.Contains(err.Error(), "agent-left") {
				t.Fatalf("a result line like %q must be refused by name: %v", bad, err)
			}
		})
	}
	t.Run("a host reported twice with different results", func(t *testing.T) {
		_, err := ParseResults(good + "\"PILOT_HOTFIX_RESULT host=agent-new outcome=would-remove kind=none source=none manager=none registration=none\"\n")
		if err == nil || !strings.Contains(err.Error(), "agent-new") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("the same result twice is one result", func(t *testing.T) {
		results, err := ParseResults(good + "\"PILOT_HOTFIX_RESULT host=agent-new outcome=removed kind=skewed source=4.14.9-1 manager=4.14.1 registration=003:agent-new\"\n")
		if err != nil || len(results) != 2 {
			t.Fatalf("%v %+v", err, results)
		}
	})
}

func TestRenderPlanSaysWhatWillAndWillNotHappen(t *testing.T) {
	obs, err := ParseObservation(realMarkers(t))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	obs.RenderPlan(&buf)
	text := buf.String()
	for _, want := range []string{"mgr-1", "4.14.1", "agent-new", "4.14.9-1", "移除 agent 並在 manager 取消登記", "不動（版本相容）", "（未安裝）", "清除遺留的 audit plugin（套件已不在）"} {
		if !strings.Contains(text, want) {
			t.Errorf("plan lacks %q:\n%s", want, text)
		}
	}
	// A compatible host must never be described as removed; a residue host is cleaned, never "removed" or
	// described as newer than the manager (it has no package to be newer).
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "agent-ok") && strings.Contains(line, "移除") {
			t.Errorf("a compatible host is shown as removed: %q", line)
		}
		if strings.Contains(line, "agent-left") && (strings.Contains(line, "移除") || strings.Contains(line, "比 manager 新") || !strings.Contains(line, "清除遺留")) {
			t.Errorf("the residue host is described wrongly: %q", line)
		}
		if strings.Contains(line, "agent-none") && strings.Contains(line, "清除") {
			t.Errorf("a host that merely has no agent is shown as cleaned: %q", line)
		}
	}
}

func TestConfirmedHostsExtraVarIsAJSONObject(t *testing.T) {
	value, err := ConfirmedHostsExtraVar([]string{"a", `b"c`})
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string][]string
	if err := json.Unmarshal([]byte(value), &parsed); err != nil {
		t.Fatalf("%q is not a JSON object: %v", value, err)
	}
	if !reflect.DeepEqual(parsed, map[string][]string{ConfirmedHostsVar: {"a", `b"c`}}) {
		t.Errorf("parsed = %v", parsed)
	}
	// not key=[...]: Ansible reads that as a string
	if strings.HasPrefix(value, ConfirmedHostsVar+"=") {
		t.Errorf("the value must be a JSON object, not key=value: %q", value)
	}
	// nothing confirmed is an empty list, not null: the playbook then refuses every host that needs the hotfix
	empty, _ := ConfirmedHostsExtraVar(nil)
	if empty != `{"pilot_hotfix_confirmed_hosts":[]}` {
		t.Errorf("empty = %q", empty)
	}
}

func obsOf(hosts ...HostState) Observation {
	return Observation{ManagerHost: "m", ManagerVersion: "4.14.1", Hosts: hosts}
}

// removedResult is what the helper reports for a removal of a skewed host that is exactly what the plan confirmed.
func removedResult(h HostState) Result {
	kind := KindSkewed
	if h.Residue {
		kind = KindResidue
	}
	return Result{Host: h.Host, Outcome: OutcomeRemoved, Kind: kind, Source: h.Installed, Manager: "4.14.1", Registration: h.Registration}
}

func TestSummarizeSuccessComesOnlyFromReportedRemovals(t *testing.T) {
	newer := HostState{Host: "a", Installed: "4.14.9-1", Skewed: true, Registration: "001:a"}
	ok := HostState{Host: "b", Installed: "4.14.1-1"}
	left := HostState{Host: "c", Residue: true}
	plan := obsOf(newer, ok)

	t.Run("removed", func(t *testing.T) {
		s := Summarize(plan, plan, []Result{removedResult(newer)})
		if !reflect.DeepEqual(s.Removed, []string{"a"}) || !reflect.DeepEqual(s.Compatible, []string{"b"}) || s.Failed() || len(s.Cleaned) != 0 {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("planned but never reported removed is incomplete", func(t *testing.T) {
		s := Summarize(plan, plan, nil)
		if !reflect.DeepEqual(s.Incomplete, []string{"a"}) || len(s.Removed) != 0 || len(s.Mismatched) != 0 {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("would-remove (check mode) is not a removal", func(t *testing.T) {
		s := Summarize(plan, plan, []Result{{Host: "a", Outcome: OutcomeWouldRemove, Kind: "none"}})
		if !reflect.DeepEqual(s.Incomplete, []string{"a"}) || len(s.Mismatched) != 0 {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("a planned host the apply run never judged is incomplete", func(t *testing.T) {
		s := Summarize(plan, obsOf(ok), nil)
		if !reflect.DeepEqual(s.Incomplete, []string{"a"}) {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("a residue host is cleaned, never counted as removed", func(t *testing.T) {
		s := Summarize(obsOf(newer, left), obsOf(newer, left), []Result{removedResult(newer), removedResult(left)})
		if !reflect.DeepEqual(s.Removed, []string{"a"}) || !reflect.DeepEqual(s.Cleaned, []string{"c"}) || s.Failed() {
			t.Fatalf("%+v", s)
		}
		var buf bytes.Buffer
		s.Render(&buf)
		for _, want := range []string{"已移除 agent：a", "已清除遺留的 audit plugin", "c"} {
			if !strings.Contains(buf.String(), want) {
				t.Errorf("summary lacks %q:\n%s", want, buf.String())
			}
		}
	})
	t.Run("a residue host the run never reported cleaned is incomplete", func(t *testing.T) {
		s := Summarize(obsOf(left), obsOf(left), nil)
		if !reflect.DeepEqual(s.Incomplete, []string{"c"}) || len(s.Cleaned) != 0 {
			t.Fatalf("%+v", s)
		}
	})
	t.Run("the names compare without case", func(t *testing.T) {
		upper := HostState{Host: "A", Installed: "4.14.9-1", Skewed: true, Registration: "001:A.Example"}
		lower := removedResult(HostState{Host: "a", Installed: "4.14.9-1", Registration: "001:a.example"})
		s := Summarize(obsOf(upper), obsOf(upper), []Result{lower})
		if s.Failed() || !reflect.DeepEqual(s.Removed, []string{"a"}) {
			t.Fatalf("%+v", s)
		}
	})
}

// A run whose report is not the state the operator confirmed is a failure that says why, never a success (issue
// #522, the second check after the playbook's and the helper's own refusals). Each case has the passing twin above.
func TestSummarizeRefusesWhatTheOperatorDidNotConfirm(t *testing.T) {
	newer := HostState{Host: "a", Installed: "4.14.9-1", Skewed: true, Registration: "001:a"}
	left := HostState{Host: "c", Residue: true}
	plan := obsOf(newer, left)

	moved := func(mod func(*Observation)) Observation {
		o := obsOf(newer, left)
		o.Hosts = append([]HostState(nil), o.Hosts...)
		mod(&o)
		return o
	}
	mutate := func(mod func(*Result)) []Result {
		r := removedResult(newer)
		mod(&r)
		return []Result{r, removedResult(left)}
	}
	cases := []struct {
		name    string
		apply   Observation
		results []Result
		subject string
		why     string
	}{
		{"the manager is another release", moved(func(o *Observation) { o.ManagerVersion = "4.14.9" }),
			[]Result{removedResult(newer), removedResult(left)}, "manager", "release 4.14.9"},
		{"the manager is another host", moved(func(o *Observation) { o.ManagerHost = "other" }),
			[]Result{removedResult(newer), removedResult(left)}, "manager", "manager other"},
		{"a planned host became compatible", moved(func(o *Observation) { o.Hosts[0] = HostState{Host: "a", Installed: "4.14.1-1"} }),
			[]Result{removedResult(left)}, "a", "compatible"},
		{"a planned residue host became skewed", moved(func(o *Observation) {
			o.Hosts[1] = HostState{Host: "c", Installed: "4.14.9-1", Skewed: true, Registration: "002:c"}
		}), []Result{removedResult(newer)}, "c", "skewed host now"},
		{"a planned host has another version now", moved(func(o *Observation) {
			o.Hosts[0] = HostState{Host: "a", Installed: "4.14.10-1", Skewed: true, Registration: "001:a"}
		}), []Result{removedResult(left)}, "a", "agent version 4.14.10-1"},
		{"a planned host has another enrollment now", moved(func(o *Observation) {
			o.Hosts[0] = HostState{Host: "a", Installed: "4.14.9-1", Skewed: true, Registration: "007:a"}
		}), []Result{removedResult(left)}, "a", "enrollment is 007:a now"},
		{"a planned host lost its enrollment", moved(func(o *Observation) {
			o.Hosts[0] = HostState{Host: "a", Installed: "4.14.9-1", Skewed: true}
		}), []Result{removedResult(left)}, "a", "enrollment is none now"},
		{"the removal found another kind", plan, mutate(func(r *Result) { r.Kind = KindResidue }), "a", "residue host, the plan confirmed a skewed host"},
		{"the removal found another version", plan, mutate(func(r *Result) { r.Source = "4.14.10-1" }), "a", "agent version 4.14.10-1"},
		{"the removal was made against another manager release", plan, mutate(func(r *Result) { r.Manager = "4.14.9" }), "a", "manager release 4.14.9"},
		{"the removal acted on another enrollment", plan, mutate(func(r *Result) { r.Registration = "009:a" }), "a", "enrollment 009:a"},
		{"the removal acted on no enrollment", plan, mutate(func(r *Result) { r.Registration = "" }), "a", "enrollment none"},
		{"a result with no outcome", plan, mutate(func(r *Result) { r.Outcome = "" }), "a", "neither removed nor would-remove"},
		{"a result with an outcome nobody defined", plan, mutate(func(r *Result) { r.Outcome = "removd" }), "a", "\"removd\""},
		{"a host changed that the plan did not list", plan, []Result{removedResult(newer), removedResult(left), removedResult(HostState{Host: "z", Installed: "4.14.9-1", Skewed: true, Registration: "005:z"})}, "z", "did not list it"},
		{"a host needs the hotfix now that the plan did not list", moved(func(o *Observation) {
			o.Hosts = append(o.Hosts, HostState{Host: "z", Installed: "4.14.9-1", Skewed: true})
		}),
			[]Result{removedResult(newer), removedResult(left)}, "z", "did not list it"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := Summarize(plan, tc.apply, tc.results)
			if !s.Failed() || len(s.Mismatched) == 0 {
				t.Fatalf("this run does not match the confirmed plan and must fail: %+v", s)
			}
			var found bool
			for _, m := range s.Mismatched {
				if strings.HasPrefix(m, tc.subject+": ") && strings.Contains(m, tc.why) {
					found = true
				}
			}
			if !found {
				t.Errorf("no mismatch says %q about %q: %v", tc.why, tc.subject, s.Mismatched)
			}
			// the host that did not match is never counted as done
			for _, done := range append(append([]string{}, s.Removed...), s.Cleaned...) {
				if done == tc.subject {
					t.Errorf("%s is counted as done although it did not match the plan: %+v", done, s)
				}
			}
			var buf bytes.Buffer
			s.Render(&buf)
			if !strings.Contains(buf.String(), "與你確認過的計畫不符") {
				t.Errorf("the summary does not say the run disagrees with the plan:\n%s", buf.String())
			}
		})
	}
	t.Run("twin: the same run that matches the plan succeeds", func(t *testing.T) {
		s := Summarize(plan, plan, []Result{removedResult(newer), removedResult(left)})
		if s.Failed() || !reflect.DeepEqual(s.Removed, []string{"a"}) || !reflect.DeepEqual(s.Cleaned, []string{"c"}) {
			t.Fatalf("%+v", s)
		}
	})
}

// The extra var that binds the apply run to the confirmed plan is built from the plan the operator saw (issue #522).
func TestConfirmedPlanIsBuiltFromTheConfirmedObservation(t *testing.T) {
	obs, err := ParseObservation(realMarkers(t))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := obs.ConfirmedPlan()
	if err != nil {
		t.Fatal(err)
	}
	want := ConfirmedPlan{
		Manager: ConfirmedManager{Host: "mgr-1", Version: "4.14.1"},
		Hosts: map[string]ConfirmedHost{
			"agent-new":  {Kind: KindSkewed, Installed: "4.14.9-1", Registration: &ConfirmedRegistration{ID: "003", Name: "agent-new"}},
			"agent-left": {Kind: KindResidue},
		},
	}
	if !reflect.DeepEqual(plan, want) {
		t.Fatalf("plan = %+v, want %+v", plan, want)
	}
	// a compatible host and a host with no agent are not listed: the operator did not confirm them
	for _, name := range []string{"agent-ok", "agent-none"} {
		if _, listed := plan.Hosts[name]; listed {
			t.Errorf("%s is listed in the confirmed plan although the hotfix would not change it", name)
		}
	}
	value, err := ConfirmedPlanExtraVar(plan)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]map[string]any
	if err := json.Unmarshal([]byte(value), &parsed); err != nil {
		t.Fatalf("%q is not a JSON object: %v", value, err)
	}
	if strings.HasPrefix(value, ConfirmedPlanVar+"=") {
		t.Errorf("the value must be a JSON object, not key=value (Ansible would read a string): %q", value)
	}
	body, ok := parsed[ConfirmedPlanVar]
	if !ok || len(parsed) != 1 {
		t.Fatalf("the object must carry exactly %s: %s", ConfirmedPlanVar, value)
	}
	if manager, _ := body["manager"].(map[string]any); manager["host"] != "mgr-1" || manager["version"] != "4.14.1" {
		t.Errorf("manager = %v", body["manager"])
	}
	hosts, _ := body["hosts"].(map[string]any)
	left, _ := hosts["agent-left"].(map[string]any)
	if left["kind"] != "residue" || left["installed"] != "" || left["registration"] != nil {
		t.Errorf("the residue host = %v (a missing enrollment is null, not absent)", hosts["agent-left"])
	}
	fresh, _ := hosts["agent-new"].(map[string]any)
	if reg, _ := fresh["registration"].(map[string]any); reg["id"] != "003" || reg["name"] != "agent-new" {
		t.Errorf("the skewed host = %v", hosts["agent-new"])
	}
}

func TestConfirmedPlanNamesHostsInLowercaseAndRefusesWhatItCannotBind(t *testing.T) {
	upper := HostState{Host: "Agent1.Example", Installed: "4.14.9-1", Skewed: true, Registration: "001:Agent1.Example"}
	plan, err := obsOf(upper).ConfirmedPlan()
	if err != nil {
		t.Fatal(err)
	}
	// the playbook looks a host up by inventory_hostname | lower (AGENTS.md section 5.13); the enrollment keeps its spelling
	if entry, ok := plan.Hosts["agent1.example"]; !ok || entry.Registration == nil || entry.Registration.Name != "Agent1.Example" {
		t.Fatalf("plan = %+v", plan)
	}
	// nothing to confirm is an empty object, not null: the playbook then refuses every host that needs the hotfix
	empty, err := obsOf().ConfirmedPlan()
	if err != nil {
		t.Fatal(err)
	}
	value, err := ConfirmedPlanExtraVar(empty)
	if err != nil || !strings.Contains(value, `"hosts":{}`) {
		t.Errorf("an empty plan = %q (%v)", value, err)
	}
	for name, obs := range map[string]Observation{
		"no manager":                         {Hosts: []HostState{upper}},
		"two hosts that differ only by case": obsOf(upper, HostState{Host: "agent1.example", Installed: "4.14.9-1", Skewed: true}),
		"a registration that is not id:name": obsOf(HostState{Host: "a", Installed: "4.14.9-1", Skewed: true, Registration: "001"}),
		"a registration with no id":          obsOf(HostState{Host: "a", Installed: "4.14.9-1", Skewed: true, Registration: ":name"}),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := obs.ConfirmedPlan(); err == nil {
				t.Fatal("expected a refusal")
			}
		})
	}
}

// ansible-failed-typed-refusal.txt is the real fatal line ansible-playbook printed when the helper
// refused a host (a Wazuh writer was active); only the VM's address is replaced.
func TestRefusalsReadsTheTypedReasonOutOfARealFailedTask(t *testing.T) {
	data, err := os.ReadFile("testdata/ansible-failed-typed-refusal.txt")
	if err != nil {
		t.Fatal(err)
	}
	got := Refusals(string(data))
	want := []string{"a Wazuh writer or unfinished transaction is active on this host (writer-active.json); recover or finish it before the hotfix"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Refusals = %q, want %q", got, want)
	}
	// the same reason printed twice (two hosts) is listed once; a failure with no typed reason lists none
	if got := Refusals(string(data) + string(data)); len(got) != 1 {
		t.Errorf("repeats = %q", got)
	}
	if got := Refusals(`fatal: [h]: FAILED! => {"msg": "non-zero return code", "rc": 2}`); len(got) != 0 {
		t.Errorf("a failure with no typed reason = %q", got)
	}
}

// The names the family guard in cmd/pilot/cmd (TestRegression_EveryHotfixSubcommandBindsTheRunToWhatWasConfirmed)
// states as literals, from outside this package: the variable that carries the confirmed plan and the two typed
// refusals the helper, the playbook and the runbook all say (AGENTS.md section 5.7). Changing one of these is a
// contract change for the runbook and for any operator who greps for the text.
func TestConfirmedStateNamesAreTheContractTheFamilyGuardStates(t *testing.T) {
	if ConfirmedPlanVar != "pilot_hotfix_confirmed_plan" {
		t.Errorf("ConfirmedPlanVar = %q", ConfirmedPlanVar)
	}
	if RefuseAgentChanged != "agent state changed since it was confirmed" {
		t.Errorf("RefuseAgentChanged = %q", RefuseAgentChanged)
	}
	if RefuseManagerChanged != "manager release changed since it was confirmed" {
		t.Errorf("RefuseManagerChanged = %q", RefuseManagerChanged)
	}
}

// The apply failures are real ansible-playbook renderings of a stand-in playbook that carries the production play
// names (testdata/README.md). RefusedBeforeRemovalPlay is positive evidence only: true for the pinned default
// callback showing the read-only play, a typed refusal and the recap; false for everything else, including every
// output that prints no play banners (json, minimal), where the old "no removal banner" inference promised that
// nothing was touched after a refusal in the removal play.
func TestRefusedBeforeRemovalPlayNeedsPositiveEvidence(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	before := read("ansible-skew-apply-failed-before-removal-play.txt")
	in := read("ansible-skew-apply-failed-in-removal-play.txt")
	for name, text := range map[string]string{"before": before, "in": in,
		"json before": read("ansible-skew-apply-failed-before-removal-play-json-callback.json"),
		"json in":     read("ansible-skew-apply-failed-in-removal-play-json-callback.json"),
		"minimal in":  read("ansible-skew-apply-failed-in-removal-play-minimal-callback.txt"),
		"minimal pre": read("ansible-skew-apply-failed-before-removal-play-minimal-callback.txt")} {
		if !ConfirmedStateChanged(text) {
			t.Fatalf("%s: fixture is not a state-changed refusal", name)
		}
	}
	// the banner line of the read-only play and the recap, to build the synthetic negatives from the real output
	recapAt := strings.Index(before, "PLAY RECAP")
	if recapAt < 0 {
		t.Fatal("fixture has no recap")
	}
	cases := []struct {
		name string
		out  string
		want bool
	}{
		{"default callback, refusal in the read-only play", before, true},
		{"default callback, refusal in the removal play", in, false},
		{"json callback, refusal in the removal play (no banners at all)", read("ansible-skew-apply-failed-in-removal-play-json-callback.json"), false},
		{"json callback, refusal in the read-only play (unknown format has no positive evidence)", read("ansible-skew-apply-failed-before-removal-play-json-callback.json"), false},
		{"minimal callback, refusal in the removal play", read("ansible-skew-apply-failed-in-removal-play-minimal-callback.txt"), false},
		{"minimal callback, refusal in the read-only play", read("ansible-skew-apply-failed-before-removal-play-minimal-callback.txt"), false},
		{"empty output", "", false},
		{"the refusal text alone", RefuseAgentChanged + ": agent-new", false},
		{"truncated: the recap was cut off", before[:recapAt], false},
		{"masked read-only banner", strings.Replace(before, "PLAY [Wazuh", "PLAY [$REDACTED$", 1), false},
		{"masked recap banner", strings.Replace(before, "PLAY RECAP", "$REDACTED$ RECAP", 1), false},
		{"masked recap counts", strings.Replace(before, "failed=1", "failed=$REDACTED$", 1), false},
		{"a placeholder in any line", strings.Replace(before, "Gate: this host", "Gate: $REDACTED$ host", 1), false},
		{"an extra unknown play banner", strings.Replace(before, "TASK [", "PLAY [something else] ***\n\nTASK [", 1), false},
		{"the removal play's banner after the read-only play's", before[:recapAt] + "PLAY [" + RemovalPlayName + "] ***\n\n" + before[recapAt:], false},
		{"an unknown first banner", strings.Replace(before, ObservePlayName, "some other play", 1), false},
		{"the refusal text only after the recap", strings.Replace(before, "agent state changed since it was confirmed", "failed", 2) + RefuseAgentChanged + "\n", false},
		{"a task that merely mentions the removal play", strings.Replace(before, "TASK [", "msg: PLAY ["+RemovalPlayName+"]\nTASK [", 1), true},
	}
	for _, c := range cases {
		if got := RefusedBeforeRemovalPlay(c.out); got != c.want {
			t.Errorf("%s: RefusedBeforeRemovalPlay = %v, want %v", c.name, got, c.want)
		}
	}
	// the typed refusal of the manager's release counts the same as the agent's
	mgr := strings.ReplaceAll(before, RefuseAgentChanged, RefuseManagerChanged)
	if !RefusedBeforeRemovalPlay(mgr) {
		t.Error("a read-only-play refusal of the manager's release was not recognised")
	}
}

// ObservePlayName and RemovalPlayName are the playbook's first and second play names (AGENTS.md section 5.7: one
// fact, two places).
func TestRemovalPlayNameIsThePlaybooksSecondPlay(t *testing.T) {
	data, err := os.ReadFile("../../playbooks/apply/wazuh-fim-agent-skew-hotfix.yml")
	if err != nil {
		t.Fatal(err)
	}
	var plays []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "- name: ") {
			plays = append(plays, strings.TrimPrefix(line, "- name: "))
		}
	}
	if len(plays) != 2 || plays[0] != ObservePlayName || plays[1] != RemovalPlayName {
		t.Fatalf("playbook plays = %q, want the first to be %q and the second %q", plays, ObservePlayName, RemovalPlayName)
	}
}
