package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #522: `pilot hotfix wazuh-agent-skew` plans, asks, then applies; the plan the operator confirmed was only
// used as a list of host names. A host (or the manager) that changed between the confirmation and the removal was
// removed anyway, on the strength of a state nobody confirmed. The apply run is now bound to the confirmed STATE
// (the manager's release and, per host, its kind, installed version and enrollment), and every mutation re-reads and
// compares it under the host's writer claim. These run the REAL playbook (see wazuh_agent_hotfix_playbook_test.go)
// over worlds that change while the run is going, and assert on the order of the events: what was refused before the
// first change, and that a refused run leaves no mutating call on the host that moved.
//
// Every refusing case has a passing twin: the same world with nothing moved (TestWazuhAgentHotfixMatchingPlan...).

// planHost is one host of the confirmed plan the way pilot hotfix writes it: the kind, the installed version
// ("" for none) and the enrollment (nil for none).
func planHost(kind, installed, id, name string) map[string]any {
	var registration any
	if id != "" {
		registration = map[string]any{"id": id, "name": name}
	}
	return map[string]any{"kind": kind, "installed": installed, "registration": registration}
}

// confirmedPlanArgs is the `-e` value pilot hotfix passes (a JSON object: a key=value would reach Ansible as a string).
func confirmedPlanArgs(t *testing.T, managerHost, managerVersion string, hosts map[string]map[string]any) []string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"pilot_hotfix_confirmed_plan": map[string]any{
		"manager": map[string]any{"host": managerHost, "version": managerVersion}, "hosts": hosts}})
	if err != nil {
		t.Fatal(err)
	}
	return []string{"-e", string(data)}
}

// matchingPlan is the plan of agentsWithOwnIDs (both agents newer than manager 4.14.1, each enrolled once).
func matchingPlan() map[string]map[string]any {
	return map[string]map[string]any{
		"agent1": planHost("skewed", "4.14.9-1", "001", "agent1.example"),
		"agent2": planHost("skewed", "4.14.9-1", "002", "agent2.example"),
	}
}

func (r hotfixPlaybookRun) callsOf(host, action string) []hotfixHelperCall {
	var out []hotfixHelperCall
	for _, call := range r.calls {
		if call.Host == host && call.Action == action {
			out = append(out, call)
		}
	}
	return out
}

// The refusals Play A makes against the plan: the apply run starts from a state that is not the one confirmed, so it
// refuses before the first host is touched.
func TestWazuhAgentHotfixPlanMismatchRefusesInPlayABeforeAnyChange(t *testing.T) {
	requireHotfixAnsible(t)
	const (
		agentChanged   = "agent state changed since it was confirmed"
		managerChanged = "manager release changed since it was confirmed"
	)
	cases := []struct {
		name   string
		plan   func(map[string]map[string]any)
		manage [2]string // the plan's manager host and version, when not the default
		hosts  []hotfixHost
		task   string
		host   string
		text   string
	}{
		{"the plan says residue and the host is skewed (T1)", func(p map[string]map[string]any) { p["agent1"] = planHost("residue", "", "", "") },
			[2]string{}, nil, "Inspect this host's agent", "agent1", agentChanged + " (kind)"},
		{"the plan names another installed version", func(p map[string]map[string]any) {
			p["agent1"] = planHost("skewed", "4.14.8-1", "001", "agent1.example")
		}, [2]string{}, nil, "Inspect this host's agent", "agent1", agentChanged + " (installed version)"},
		{"the plan names another enrollment ID", func(p map[string]map[string]any) {
			p["agent1"] = planHost("skewed", "4.14.9-1", "009", "agent1.example")
		}, [2]string{}, nil, "Inspect this host's agent", "agent1", agentChanged + " (enrollment)"},
		{"the plan names another enrollment name", func(p map[string]map[string]any) {
			p["agent1"] = planHost("skewed", "4.14.9-1", "001", "somebody-else.example")
		}, [2]string{}, nil, "Inspect this host's agent", "agent1", agentChanged + " (enrollment)"},
		{"the plan says no enrollment and the host has one", func(p map[string]map[string]any) {
			p["agent1"] = planHost("skewed", "4.14.9-1", "", "")
		}, [2]string{}, nil, "Inspect this host's agent", "agent1", agentChanged + " (enrollment)"},
		{"the plan names an enrollment and the host has none", func(map[string]map[string]any) {},
			[2]string{}, []hotfixHost{{name: "mgr"}, {name: "agent1", state: agentState("4.14.9-1", true, false, nil)}, {name: "agent2", state: agentState("4.14.9-1", true, false, map[string]string{"id": "002", "name": "agent2.example"})}},
			"Inspect this host's agent", "agent1", agentChanged + " (enrollment)"},
		{"the plan lists a host that is compatible now", func(map[string]map[string]any) {},
			[2]string{}, []hotfixHost{{name: "mgr"}, {name: "agent1", state: skewedState("agent1")}, {name: "agent2", state: agentState("4.14.1-1", false, false, nil)}},
			"Inspect this host's agent", "agent2", agentChanged + " (kind)"},
		{"the plan was made against another manager release", func(map[string]map[string]any) {}, [2]string{"mgr", "4.14.0"}, nil,
			"Inspect this host's agent", "agent1", managerChanged + " (release)"},
		{"the plan was made against another manager host", func(map[string]map[string]any) {}, [2]string{"other-manager", "4.14.1"}, nil,
			"Gate: the manager is the host the operator confirmed", "agent1", managerChanged},
		{"a host needs the hotfix that the plan did not list", func(p map[string]map[string]any) { delete(p, "agent2") }, [2]string{}, nil,
			"Gate: this host is one the operator confirmed", "agent2", agentChanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			plan := matchingPlan()
			tc.plan(plan)
			managerHost, managerVersion := "mgr", "4.14.1"
			if tc.manage != [2]string{} {
				managerHost, managerVersion = tc.manage[0], tc.manage[1]
			}
			hosts := tc.hosts
			if hosts == nil {
				hosts = agentsWithOwnIDs(nil, nil, nil)
			}
			args := append([]string{"-e", "stage=sandbox"}, confirmedPlanArgs(t, managerHost, managerVersion, plan)...)
			run := runHotfixPlaybook(t, hosts, twoAgentRegistry, nil, args...)
			run.refusedBeforeAnyChange(tc.task, tc.host)
			var said bool
			for _, f := range run.failures {
				if f.host == tc.host && (strings.Contains(f.msg, tc.text) || strings.Contains(f.stdout, tc.text)) {
					said = true
				}
			}
			if !said {
				t.Errorf("no refusal on %s says %q: %+v", tc.host, tc.text, run.failures)
			}
			if removals := strings.Join(run.docker(), ","); strings.Contains(removals, "remove") {
				t.Errorf("the manager registry was touched: %s", removals)
			}
		})
	}
}

// The twin of every refusal: the plan IS the state, so the run completes. What the playbook hands the helper is what
// was confirmed (the plan's own tokens, spelled the helper's way) and the manager's release as it re-reads it now; the
// verification call carries none of it. The result marker is built from what the helper reported it removed.
func TestWazuhAgentHotfixMatchingPlanIsAcceptedAndBindsEveryCall(t *testing.T) {
	requireHotfixAnsible(t)
	for _, tc := range []struct {
		name     string
		plan     func(map[string]map[string]any)
		withPlan bool
		inspect  string // what Play A's inspect of agent1 carries as --confirmed-registration ("" = no confirmed state at all)
		token    string // what Play B hands the helper for agent1's enrollment
	}{
		{"a plan from pilot hotfix", func(map[string]map[string]any) {}, true, "001:agent1.example", "001:agent1.example"},
		{"the plan spells the name in another case", func(p map[string]map[string]any) {
			p["agent1"] = planHost("skewed", "4.14.9-1", "001", "AGENT1.Example")
		}, true, "001:agent1.example", "001:agent1.example"},
		{"no plan at all (a run nobody confirmed, such as vm-target): Play A's own observation is the confirmation", nil, false, "", "001:agent1.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			args := []string{"-e", "stage=sandbox"}
			if tc.withPlan {
				plan := matchingPlan()
				tc.plan(plan)
				args = append(args, confirmedPlanArgs(t, "mgr", "4.14.1", plan)...)
			}
			run := runHotfixPlaybook(t, agentsWithOwnIDs(nil, nil, nil), twoAgentRegistry, nil, args...)
			if run.rc != 0 {
				t.Fatalf("rc=%d failures=%+v events=%v", run.rc, run.failures, run.events)
			}
			for _, host := range []string{"agent1", "agent2"} {
				if got := strings.Join(run.eventsOf(host), ","); got != "inspect,quiesce,remove,verify" {
					t.Errorf("%s events = %s", host, got)
				}
			}
			// Play A's inspect carries the confirmed state only when there is a plan to compare with
			inspects := run.callsOf("agent1", "inspect")
			if len(inspects) != 1 {
				t.Fatalf("agent1 inspect calls = %+v", inspects)
			}
			if got := inspects[0].Opts["--confirmed-registration"]; got != tc.inspect {
				t.Errorf("Play A's inspect carried --confirmed-registration %q, want %q", got, tc.inspect)
			}
			// Play B's calls are bound to the confirmed state, and to the manager's release as re-read under the claim
			for _, action := range []string{"quiesce", "remove"} {
				calls := run.callsOf("agent1", action)
				if len(calls) != 1 {
					t.Fatalf("agent1 %s calls = %+v", action, calls)
				}
				opts := calls[0].Opts
				for key, want := range map[string]string{"--manager": "4.14.1", "--confirmed-manager": "4.14.1", "--confirmed-kind": "skewed",
					"--confirmed-installed": "4.14.9-1", "--confirmed-registration": tc.token} {
					if opts[key] != want {
						t.Errorf("agent1 %s was called with %s=%q, want %q (all %v)", action, key, opts[key], want, opts)
					}
				}
				if opts["--owner"] == "" {
					t.Errorf("agent1 %s carries no writer owner: %v", action, opts)
				}
			}
			for key := range run.callsOf("agent1", "verify")[0].Opts {
				if strings.HasPrefix(key, "--confirmed-") {
					t.Errorf("the verification carries %s: it judges the end state, not the confirmed one", key)
				}
			}
			got := strings.Join(run.msgs, "\n")
			for _, want := range []string{
				"PILOT_HOTFIX_RESULT host=agent1 outcome=removed kind=skewed source=4.14.9-1 manager=4.14.1 registration=001:agent1.example",
				"PILOT_HOTFIX_RESULT host=agent2 outcome=removed kind=skewed source=4.14.9-1 manager=4.14.1 registration=002:agent2.example",
			} {
				if !strings.Contains(got, want) {
					t.Errorf("the result marker is not built from the helper's report: want %q in\n%s", want, got)
				}
			}
		})
	}
}

// moved is one thing that changes while the run is going, and how the playbook must answer it.
type hotfixMove struct {
	name    string
	hosts   func() []hotfixHost             // the world; the default is both agents skewed
	plan    func(map[string]map[string]any) // what the operator confirmed, when it is not the default world
	manager []hotfixManagerChange
	// after Play A has looked: what the refused host's events must be, and what the typed refusal says
	refused string // the host the run refuses on
	events  string // that host's events, comma-joined
	text    string
	// other hosts: the second agent's events when it must be untouched (Play B stops at the first refusal)
	other string
	// docker lists what the manager registry saw changed ("docker remove 001" ...)
	removed []string
}

const (
	agentChangedText   = "agent state changed since it was confirmed"
	managerChangedText = "manager release changed since it was confirmed"
)

func worldWithAgent1(later ...hotfixLater) func() []hotfixHost {
	return func() []hotfixHost {
		hosts := agentsWithOwnIDs(nil, nil, nil)
		hosts[1].later = later
		return hosts
	}
}

// Time of check versus time of use, in Play B (T4-T7 of issue #522): the state moves AFTER Play A looked, and the
// helper (or the manager re-read) catches it under the writer claim, before the first change to that host. Each row
// is run twice: with the plan pilot hotfix passes and without one (a vm-target run, where Play A's own observation is
// the confirmation); the refusal and the event order are the same.
func TestWazuhAgentHotfixStateThatMovesAfterPlayARefusesBeforeTheFirstChange(t *testing.T) {
	requireHotfixAnsible(t)
	skewedNow := skewedState("agent1")
	residueNow := agentState("", false, true, nil)
	cases := []hotfixMove{
		{name: "residue in Play A, skewed in Play B (T5)",
			hosts: func() []hotfixHost {
				hosts := agentsWithOwnIDs(nil, nil, nil)
				hosts[1] = hotfixHost{name: "agent1", state: residueNow, later: []hotfixLater{{after: "agent1 inspect", state: skewedNow}}}
				return hosts
			},
			plan:    func(p map[string]map[string]any) { p["agent1"] = planHost("residue", "", "", "") },
			refused: "agent1", events: "inspect,quiesce refused", text: agentChangedText + " (kind)", other: "inspect"},
		{name: "skewed in Play A, residue in Play B (its package was removed behind our back)",
			hosts:   worldWithAgent1(hotfixLater{after: "agent1 inspect", state: residueNow}),
			refused: "agent1", events: "inspect,quiesce refused", text: agentChangedText + " (kind)", other: "inspect"},
		{name: "skewed in Play A, compatible in Play B (the agent was downgraded) (T7)",
			hosts:   worldWithAgent1(hotfixLater{after: "agent1 inspect", state: agentState("4.14.1-1", false, false, nil)}),
			refused: "agent1", events: "inspect,quiesce refused", text: agentChangedText + " (kind)", other: "inspect"},
		{name: "skewed in Play A, another (newer) version in Play B",
			hosts:   worldWithAgent1(hotfixLater{after: "agent1 inspect", state: agentState("4.14.10-1", true, false, map[string]string{"id": "001", "name": "agent1.example"})}),
			refused: "agent1", events: "inspect,quiesce refused", text: agentChangedText + " (installed version)", other: "inspect"},
		{name: "re-enrolled under the same name: a new ID (T6a)",
			hosts:   worldWithAgent1(hotfixLater{after: "agent1 inspect", state: agentState("4.14.9-1", true, false, map[string]string{"id": "002", "name": "agent1.example"})}),
			refused: "agent1", events: "inspect,quiesce refused", text: agentChangedText + " (enrollment)", other: "inspect"},
		{name: "re-enrolled under another name: a new ID (T6b)",
			hosts:   worldWithAgent1(hotfixLater{after: "agent1 inspect", state: agentState("4.14.9-1", true, false, map[string]string{"id": "002", "name": "somebody-else.example"})}),
			refused: "agent1", events: "inspect,quiesce refused", text: agentChangedText + " (enrollment)", other: "inspect"},
		{name: "the enrollment disappeared",
			hosts:   worldWithAgent1(hotfixLater{after: "agent1 inspect", state: agentState("4.14.9-1", true, false, nil)}),
			refused: "agent1", events: "inspect,quiesce refused", text: agentChangedText + " (enrollment)", other: "inspect"},
		{name: "the manager was upgraded after Play A (T4)",
			manager: []hotfixManagerChange{{version: "4.14.1"}, {after: "agent2 inspect", version: "4.14.9"}},
			refused: "agent1", events: "inspect,quiesce refused", text: managerChangedText + " (release)", other: "inspect"},
		{name: "the manager's release moved to another value that changes nothing for the agents",
			manager: []hotfixManagerChange{{version: "4.14.1"}, {after: "agent2 inspect", version: "4.14.2"}},
			refused: "agent1", events: "inspect,quiesce refused", text: managerChangedText + " (release)", other: "inspect"},
		{name: "the manager was upgraded after the first host was done: the second host is untouched (T4)",
			manager: []hotfixManagerChange{{version: "4.14.1"}, {after: "agent1 verify", version: "4.14.9"}},
			refused: "agent2", events: "inspect,quiesce refused", text: managerChangedText + " (release)", other: "inspect,quiesce,remove,verify",
			removed: []string{"docker remove 001"}},
		{name: "the manager was upgraded while the host was being quiesced and deregistered: the removal is refused",
			manager: []hotfixManagerChange{{version: "4.14.1"}, {after: "agent1 quiesce", version: "4.14.9"}},
			refused: "agent1", events: "inspect,quiesce,remove refused", text: managerChangedText + " (release)", other: "inspect",
			removed: []string{"docker remove 001"}},
	}
	for _, tc := range cases {
		for _, withPlan := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s plan=%v", tc.name, withPlan), func(t *testing.T) {
				t.Parallel()
				hosts := agentsWithOwnIDs(nil, nil, nil)
				if tc.hosts != nil {
					hosts = tc.hosts()
				}
				args := []string{"-e", "stage=sandbox"}
				if withPlan {
					plan := matchingPlan()
					if tc.plan != nil {
						tc.plan(plan)
					}
					args = append(args, confirmedPlanArgs(t, "mgr", "4.14.1", plan)...)
				}
				run := runHotfixWorld(t, hotfixWorld{hosts: hosts, registry: twoAgentRegistry, manager: tc.manager}, args...)
				if run.rc == 0 || len(run.failures) == 0 {
					t.Fatalf("the run was not refused (rc=%d), events %v", run.rc, run.events)
				}
				// every failure is Play B's, on the host that moved: Play A (and so the confirmation) held
				for _, f := range run.failures {
					if f.play != playB || f.host != tc.refused {
						t.Errorf("unexpected failure %+v, want only Play B on %s", f, tc.refused)
					}
				}
				var said bool
				for _, f := range run.failures {
					if strings.Contains(f.stdout, tc.text) {
						said = true
					}
				}
				if !said {
					t.Errorf("no failure carries the typed refusal %q: %+v", tc.text, run.failures)
				}
				if got := strings.Join(run.eventsOf(tc.refused), ","); got != tc.events {
					t.Errorf("%s events = %s, want %s (all %v)", tc.refused, got, tc.events, run.events)
				}
				other := "agent2"
				if tc.refused == "agent2" {
					other = "agent1"
				}
				if got := strings.Join(run.eventsOf(other), ","); got != tc.other {
					t.Errorf("%s events = %s, want %s (all %v)", other, got, tc.other, run.events)
				}
				var removed []string
				for _, event := range run.docker() {
					if strings.HasPrefix(event, "docker remove") {
						removed = append(removed, event)
					}
				}
				if strings.Join(removed, ",") != strings.Join(tc.removed, ",") {
					t.Errorf("registry removals %v, want %v: a refused host must not be deregistered (events %v)", removed, tc.removed, run.events)
				}
				if last := run.events[len(run.events)-1]; last != "transaction writer-release" {
					t.Errorf("the writer of the refused host was not released: %v", run.events)
				}
			})
		}
	}
}

// A host that was compatible when the plan was made and has become newer than the manager since is not one the
// operator confirmed, so Play A (which looks again) refuses before changing anyone; a host that is only in Play B's
// list because Play A selected it cannot be one nobody looked at. And a host that needs nothing is never touched,
// whatever it becomes after Play A.
func TestWazuhAgentHotfixHostThatBecomesNewerAfterPlayAIsNeverTouched(t *testing.T) {
	requireHotfixAnsible(t)
	hosts := agentsWithOwnIDs(nil, nil, nil)
	hosts[2] = hotfixHost{name: "agent2", state: agentState("4.14.1-1", false, false, nil),
		later: []hotfixLater{{after: "agent2 inspect", state: agentState("4.14.9-1", true, false, map[string]string{"id": "002", "name": "agent2.example"})}}}
	plan := map[string]map[string]any{"agent1": planHost("skewed", "4.14.9-1", "001", "agent1.example")}
	run := runHotfixPlaybook(t, hosts, twoAgentRegistry, nil, append([]string{"-e", "stage=sandbox"}, confirmedPlanArgs(t, "mgr", "4.14.1", plan)...)...)
	if run.rc != 0 {
		t.Fatalf("rc=%d failures=%+v events=%v", run.rc, run.failures, run.events)
	}
	if got := strings.Join(run.eventsOf("agent2"), ","); got != "inspect" {
		t.Errorf("a host that was compatible when Play A looked was touched: %s", got)
	}
	if got := strings.Join(run.eventsOf("agent1"), ","); got != "inspect,quiesce,remove,verify" {
		t.Errorf("agent1 events = %s", got)
	}
}

// The Play B tasks hand the helper what was confirmed and what the manager's release is NOW; they never read Play A's
// snapshot of the host (hotfix_state, hotfix_skewed, hotfix_residue). This is the behavioural twin of
// TestRegression_PlayBDoesNotReadPlayASnapshots: a host whose registration moved between Play A and Play B reaches
// the helper with the CONFIRMED enrollment, never the current one.
func TestWazuhAgentHotfixHelperIsHandedTheConfirmedEnrollmentNotTheCurrentOne(t *testing.T) {
	requireHotfixAnsible(t)
	hosts := agentsWithOwnIDs(nil, nil, nil)[:2]
	hosts[1].later = []hotfixLater{{after: "agent1 inspect", state: agentState("4.14.9-1", true, false, map[string]string{"id": "002", "name": "agent1.example"})}}
	run := runHotfixPlaybook(t, hosts, agentRegistry(entry("001", "agent1.example")), nil, "-e", "stage=sandbox")
	if run.rc == 0 {
		t.Fatalf("a host that was re-enrolled after Play A was changed: events %v", run.events)
	}
	calls := run.callsOf("agent1", "quiesce")
	if len(calls) != 1 {
		t.Fatalf("quiesce calls = %+v", calls)
	}
	if got := calls[0].Opts["--confirmed-registration"]; got != "001:agent1.example" {
		t.Errorf("the helper was handed --confirmed-registration %q, want the one Play A saw (001:agent1.example), not the current 002:agent1.example", got)
	}
}

// What the fake helper decides is the real helper's contract, or every row above proves nothing about the real one
// (AGENTS.md section 5.7): the same states and the same confirmations go through the REAL require_confirmed and
// through the fake, and the typed refusal (or the acceptance) has to be identical, for the plain case and for every
// single-field difference.
func TestWazuhAgentHotfixFakeAgreesWithTheRealHelper(t *testing.T) {
	python := requireHotfixAnsible(t)
	type state struct {
		name, installed string
		residue         bool
		registration    *[2]string
	}
	states := []state{
		{"skewed", "4.14.9-1", false, &[2]string{"001", "agent1.example"}},
		{"newer skewed", "4.14.10-1", false, &[2]string{"001", "agent1.example"}},
		{"skewed, other enrollment", "4.14.9-1", false, &[2]string{"002", "Agent1.Example"}},
		{"skewed, no enrollment", "4.14.9-1", false, nil},
		{"compatible", "4.14.1-1", false, nil},
		{"residue", "", true, nil},
		{"no agent", "", false, nil},
	}
	type confirmed struct{ manager, kind, installed, registration string }
	var inputs []struct {
		State     state
		Manager   string
		Confirmed confirmed
	}
	for _, st := range states {
		for _, manager := range []string{"4.14.1", "4.14.2"} {
			kind := "none"
			switch {
			case st.residue:
				kind = "residue"
			case st.installed != "" && st.installed != "4.14.1-1":
				kind = "skewed"
			}
			installed := st.installed
			if installed == "" {
				installed = "none"
			}
			reg := "none"
			if st.registration != nil && kind == "skewed" {
				reg = st.registration[0] + ":" + strings.ToLower(st.registration[1])
			}
			base := confirmed{manager: manager, kind: kind, installed: installed, registration: reg}
			variants := []confirmed{base}
			for _, v := range []struct{ field, value string }{
				{"manager", "4.14.9"}, {"kind", "skewed"}, {"kind", "residue"}, {"kind", "none"}, {"installed", "4.14.8-1"}, {"installed", "none"},
				{"registration", "none"}, {"registration", "009:agent1.example"}, {"registration", "001:somebody-else.example"},
			} {
				c := base
				switch v.field {
				case "manager":
					c.manager = v.value
				case "kind":
					c.kind = v.value
				case "installed":
					c.installed = v.value
				case "registration":
					c.registration = v.value
				}
				if c != base {
					variants = append(variants, c)
				}
			}
			// the enrollment spelled in another case is the same enrollment
			if reg != "none" {
				upper := base
				upper.registration = strings.ToUpper(reg)
				variants = append(variants, upper)
			}
			for _, c := range variants {
				inputs = append(inputs, struct {
					State     state
					Manager   string
					Confirmed confirmed
				}{st, manager, c})
			}
		}
	}

	dir := t.TempDir()
	// the real helper's comparison, from its own source, for every input
	type realInput struct {
		Manager, Installed string
		Skewed, Residue    bool
		Registration       *map[string]string
		Confirmed          map[string]string
	}
	var real []realInput
	for _, in := range inputs {
		var registration *map[string]string
		skewed := in.State.installed != "" && in.State.installed != "4.14.1-1" && !in.State.residue
		if in.State.registration != nil && skewed {
			reg := map[string]string{"id": in.State.registration[0], "name": in.State.registration[1]}
			registration = &reg
		}
		real = append(real, realInput{Manager: in.Manager, Installed: in.State.installed, Skewed: skewed, Residue: in.State.residue,
			Registration: registration, Confirmed: map[string]string{"manager": in.Confirmed.manager, "kind": in.Confirmed.kind,
				"installed": in.Confirmed.installed, "registration": in.Confirmed.registration}})
	}
	data, err := json.Marshal(real)
	if err != nil {
		t.Fatal(err)
	}
	inputsPath := filepath.Join(dir, "inputs.json")
	if err := os.WriteFile(inputsPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	driver := `import importlib.util, json, sys
spec = importlib.util.spec_from_file_location('hotfix_real', sys.argv[1])
hot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hot)
out = []
for case in json.load(open(sys.argv[2])):
    state = {'manager': case['Manager'], 'installed': case['Installed'], 'skewed': case['Skewed'], 'residue': case['Residue'],
             'registration': case['Registration']}
    c = case['Confirmed']
    confirmed = hot.Confirmed(manager=c['manager'], kind=c['kind'], installed='' if c['installed'] == 'none' else c['installed'],
                              registration=c['registration'].lower())
    try:
        hot.Host.require_confirmed(state, confirmed)
        out.append('')
    except hot.Refused as exc:
        out.append(str(exc))
print(json.dumps(out))
`
	driverPath := filepath.Join(dir, "driver.py")
	if err := os.WriteFile(driverPath, []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	realOut, err := exec.Command(python, driverPath, filepath.Join("..", "..", "playbooks", "apply", "files", "wazuh-agent-hotfix.py"), inputsPath).CombinedOutput()
	if err != nil {
		t.Fatalf("the real helper's comparison did not run: %v\n%s", err, realOut)
	}
	var realRefusals []string
	if err := json.Unmarshal(realOut, &realRefusals); err != nil || len(realRefusals) != len(inputs) {
		t.Fatalf("real driver output: %v: %s", err, realOut)
	}

	// the fake helper, run for the same states: it is the script the playbook tests call
	root := filepath.Join(dir, "world")
	hostDir := filepath.Join(root, "remote", "agent1", "tmp")
	for _, d := range []string{hostDir, filepath.Join(root, "state")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fake := filepath.Join(hostDir, "wazuh-agent-hotfix.py")
	if err := os.WriteFile(fake, []byte(hotfixFakeHelper), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"events.log", "calls.jsonl"} {
		if err := os.WriteFile(filepath.Join(root, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var refused, accepted int
	for i, in := range inputs {
		state := map[string]any{"installed": in.State.installed, "residue": in.State.residue, "registration": nil}
		if in.State.registration != nil {
			state["registration"] = map[string]string{"id": in.State.registration[0], "name": in.State.registration[1]}
		}
		stateJSON, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "state", "agent1.json"), stateJSON, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(python, fake, "quiesce", "--manager", in.Manager, "--owner", "o",
			"--confirmed-manager", in.Confirmed.manager, "--confirmed-kind", in.Confirmed.kind,
			"--confirmed-installed", in.Confirmed.installed, "--confirmed-registration", in.Confirmed.registration)
		cmd.Env = append(os.Environ(), "HOTFIX_TEST_DIR="+root)
		out, runErr := cmd.Output()
		var fakeRefusal string
		if runErr != nil {
			var reply struct {
				Error string `json:"error"`
			}
			if jsonErr := json.Unmarshal(out, &reply); jsonErr != nil || reply.Error == "" {
				t.Fatalf("case %d: the fake helper failed without a typed refusal: %v %s", i, runErr, out)
			}
			fakeRefusal = reply.Error
		}
		if fakeRefusal != realRefusals[i] {
			t.Errorf("case %d (state %s, manager %s, confirmed %+v): the real helper says %q, the fake says %q", i, in.State.name, in.Manager, in.Confirmed, realRefusals[i], fakeRefusal)
		}
		if fakeRefusal == "" {
			accepted++
		} else {
			refused++
		}
	}
	// the matrix has to contain both answers, or an agreement on "always accept" would pass
	if accepted < len(states) || refused < 3*len(states) {
		t.Errorf("the matrix is not discriminating: %d accepted, %d refused of %d", accepted, refused, len(inputs))
	}
}
