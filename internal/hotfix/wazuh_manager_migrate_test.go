package hotfix

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

const (
	migSource = "PILOT_MIGRATE_SOURCE host=it-core version=4.14.1 agents=12 active=11 bytes=9663676416 volumes=9 reader=false"
	migTarget = "PILOT_MIGRATE_TARGET host=it-core-2 fresh=true free_bytes=53687091200"
)

// debugLine renders a marker the way ansible.builtin.debug prints it: inside a JSON string.
func debugLine(marker string) string {
	return `ok: [it-core] => {` + "\n" + `    "msg": "` + marker + `"` + "\n" + `}` + "\n"
}

func observationOutput(extra ...string) string {
	out := debugLine(migSource) + debugLine(migTarget)
	for _, e := range extra {
		out += debugLine(e)
	}
	return out
}

func TestMigrateExtraVars(t *testing.T) {
	got, err := MigrateExtraVars("a", "b", MigrateModeObserve, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pilot_migrate_source=a", "pilot_migrate_target=b", "pilot_migrate_mode=observe"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("observe vars = %v, want %v", got, want)
	}
	got, err = MigrateExtraVars("a", "b", MigrateModeApply, "4.14.1")
	if err != nil {
		t.Fatal(err)
	}
	if got[len(got)-1] != "pilot_migrate_confirmed_version=4.14.1" || got[len(got)-2] != "pilot_migrate_mode=apply" {
		t.Fatalf("apply vars = %v", got)
	}
}

func TestMigrateExtraVarsRefusesWhatItMustNotPass(t *testing.T) {
	cases := []struct {
		name                          string
		source, target, mode, version string
	}{
		{"same host", "a", "a", MigrateModeObserve, ""},
		{"pattern in source", "a,b", "c", MigrateModeObserve, ""},
		{"wildcard in target", "a", "all*", MigrateModeObserve, ""},
		{"negation", "a", "!b", MigrateModeObserve, ""},
		{"whitespace", "a b", "c", MigrateModeObserve, ""},
		{"empty", "", "c", MigrateModeObserve, ""},
		{"observe with a version", "a", "b", MigrateModeObserve, "4.14.1"},
		{"apply without a version", "a", "b", MigrateModeApply, ""},
		{"apply with a pre-release", "a", "b", MigrateModeApply, "4.14.1-rc1"},
		{"apply with another series", "a", "b", MigrateModeApply, "4.13.1"},
		{"unknown mode", "a", "b", "destroy", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, err := MigrateExtraVars(c.source, c.target, c.mode, c.version); err == nil {
				t.Fatalf("accepted %+v → %v", c, got)
			}
		})
	}
}

func TestParseMigrateObservation(t *testing.T) {
	obs, err := ParseMigrateObservation(observationOutput(
		"PILOT_MIGRATE_AGENT host=web1 outcome=would-switch",
		"PILOT_MIGRATE_AGENT host=web2 outcome=skipped",
		"PILOT_MIGRATE_AGENT host=web1 outcome=would-switch", // a second play printing the same fact
	))
	if err != nil {
		t.Fatal(err)
	}
	if obs.Source != (MigrateSource{Host: "it-core", Version: "4.14.1", Agents: 12, Active: 11, Bytes: 9663676416, Volumes: 9}) {
		t.Fatalf("source = %+v", obs.Source)
	}
	if obs.Target != (MigrateTarget{Host: "it-core-2", Fresh: true, FreeBytes: 53687091200}) {
		t.Fatalf("target = %+v", obs.Target)
	}
	if len(obs.Agents) != 2 || obs.Agents[0] != (MigrateAgent{Host: "web1", Outcome: MigrateAgentWouldSwitch}) || obs.Agents[1].Outcome != MigrateAgentSkipped {
		t.Fatalf("agents = %+v", obs.Agents)
	}
	if err := obs.ValidateFor("it-core", "it-core-2"); err != nil {
		t.Fatal(err)
	}
}

func TestParseMigrateObservationSeesThroughAnsiAndRepeats(t *testing.T) {
	out := "\x1b[0;32m" + observationOutput() + "\x1b[0m" + observationOutput()
	if _, err := ParseMigrateObservation(out); err != nil {
		t.Fatalf("identical repeats and colour codes must be one report: %v", err)
	}
}

func TestParseMigrateObservationRefuses(t *testing.T) {
	cases := []struct {
		name, out, contains string
	}{
		{"nothing", "PLAY RECAP", "沒有回報來源"},
		{"no target", debugLine(migSource), "沒有回報目標"},
		{"no source", debugLine(migTarget), "沒有回報來源"},
		{"source missing a field", debugLine("PILOT_MIGRATE_SOURCE host=it-core version=4.14.1 agents=1") + debugLine(migTarget), "格式不完整"},
		{"target missing a field", debugLine(migSource) + debugLine("PILOT_MIGRATE_TARGET host=b fresh=true"), "格式不完整"},
		{"target fresh is not a boolean", debugLine(migSource) + debugLine("PILOT_MIGRATE_TARGET host=b fresh=maybe free_bytes=1"), "格式不完整"},
		{"pre-release version", debugLine(strings.Replace(migSource, "4.14.1", "4.14.1-rc1", 1)) + debugLine(migTarget), "不是 4.14.x"},
		{"other series", debugLine(strings.Replace(migSource, "4.14.1", "4.13.1", 1)) + debugLine(migTarget), "不是 4.14.x"},
		{"two different sources", debugLine(migSource) + debugLine(strings.Replace(migSource, "agents=12", "agents=13", 1)) + debugLine(migTarget), "兩份不同的來源"},
		{"two different targets", debugLine(migSource) + debugLine(migTarget) + debugLine(strings.Replace(migTarget, "fresh=true", "fresh=false", 1)), "兩份不同的目標"},
		{"agent without outcome", observationOutput("PILOT_MIGRATE_AGENT host=web1"), "格式不完整"},
		{"agent with undefined outcome", observationOutput("PILOT_MIGRATE_AGENT host=web1 outcome=exploded"), "不是 playbook 定義"},
		{"agent reported twice differently", observationOutput("PILOT_MIGRATE_AGENT host=web1 outcome=switched", "PILOT_MIGRATE_AGENT host=web1 outcome=failed"), "兩個不同的結果"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseMigrateObservation(c.out)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.contains) {
				t.Fatalf("error %q does not mention %q", err, c.contains)
			}
		})
	}
}

func TestValidateForRefusesAReportAboutOtherHosts(t *testing.T) {
	obs, err := ParseMigrateObservation(observationOutput())
	if err != nil {
		t.Fatal(err)
	}
	if err := obs.ValidateFor("other", "it-core-2"); err == nil || !strings.Contains(err.Error(), "--from") {
		t.Fatalf("source mismatch: %v", err)
	}
	if err := obs.ValidateFor("it-core", "other"); err == nil || !strings.Contains(err.Error(), "--to") {
		t.Fatalf("target mismatch: %v", err)
	}
}

const migResult = "PILOT_MIGRATE_RESULT outcome=migrated source=it-core target=it-core-2 version=4.14.1 agents_switched=1 agents_pending=0"

func TestParseMigrateResult(t *testing.T) {
	out := debugLine("PILOT_MIGRATE_AGENT host=web1 outcome=switched") + debugLine("PILOT_MIGRATE_AGENT host=web2 outcome=skipped") + debugLine(migResult)
	result, agents, err := ParseMigrateResult(out)
	if err != nil {
		t.Fatal(err)
	}
	if result != (MigrateResult{Outcome: MigrateOutcomeMigrated, Source: "it-core", Target: "it-core-2", Version: "4.14.1", AgentsSwitched: 1}) {
		t.Fatalf("result = %+v", result)
	}
	if len(agents) != 2 {
		t.Fatalf("agents = %+v", agents)
	}
}

func TestParseMigrateResultRefuses(t *testing.T) {
	cases := []struct {
		name, out, contains string
	}{
		{"no result", "PLAY RECAP\nit-core : ok=3 changed=1 unreachable=0 failed=0", "沒有結果回報"},
		{"missing a field", debugLine("PILOT_MIGRATE_RESULT outcome=migrated source=a target=b version=4.14.1"), "格式不完整"},
		{"undefined outcome", debugLine(strings.Replace(migResult, "outcome=migrated", "outcome=teleported", 1)), "未定義"},
		{"pre-release version", debugLine(strings.Replace(migResult, "4.14.1", "4.14.1-rc1", 1)), "不是 4.14.x"},
		{"two different results", debugLine(migResult) + debugLine(strings.Replace(migResult, "agents_pending=0", "agents_pending=2", 1)), "兩份不同"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := ParseMigrateResult(c.out)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.contains) {
				t.Fatalf("error %q does not mention %q", err, c.contains)
			}
		})
	}
}

const recapBoth = `
PLAY RECAP *********************************************************************
it-core                    : ok=20   changed=5    unreachable=0    failed=0    skipped=3    rescued=0    ignored=0
it-core-2                  : ok=30   changed=9    unreachable=0    failed=0    skipped=1    rescued=0    ignored=0
`

func TestCheckMigrateRecap(t *testing.T) {
	if err := CheckMigrateRecap(recapBoth, "it-core", "it-core-2"); err != nil {
		t.Fatal(err)
	}
	// "it-core" must not match the "it-core-2" line (and the reverse): a prefix is another host.
	only2 := "PLAY RECAP ***\nit-core-2 : ok=1 changed=0 unreachable=0 failed=0\n"
	if err := CheckMigrateRecap(only2, "it-core", "it-core-2"); err == nil || !strings.Contains(err.Error(), "沒有主機 it-core") {
		t.Fatalf("a recap with only the target must be refused for the source: %v", err)
	}
}

func TestCheckMigrateRecapRefuses(t *testing.T) {
	cases := []struct{ name, out, contains string }{
		{"no recap", "ok", "沒有主機"},
		{"source failed", strings.Replace(recapBoth, "it-core                    : ok=20   changed=5    unreachable=0    failed=0", "it-core                    : ok=20   changed=5    unreachable=0    failed=1", 1), "failed=1"},
		{"target unreachable", strings.Replace(recapBoth, "it-core-2                  : ok=30   changed=9    unreachable=0", "it-core-2                  : ok=30   changed=9    unreachable=1", 1), "unreachable=1"},
		{"only the first recap counts", recapBoth + "PLAY RECAP ***\nit-core : ok=1 changed=0 unreachable=0 failed=0\n", "沒有主機 it-core-2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckMigrateRecap(c.out, "it-core", "it-core-2")
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.contains) {
				t.Fatalf("error %q does not mention %q", err, c.contains)
			}
		})
	}
}

func observed(t *testing.T, source, target string) MigrateObservation {
	t.Helper()
	obs, err := ParseMigrateObservation(debugLine(source) + debugLine(target))
	if err != nil {
		t.Fatal(err)
	}
	return obs
}

func TestPlanManagerMigrate(t *testing.T) {
	plan := PlanManagerMigrate(observed(t, migSource, migTarget))
	if plan.Refused() {
		t.Fatalf("a fresh target and no reader must proceed: %v", plan.Reasons)
	}
}

func TestPlanManagerMigrateRefuses(t *testing.T) {
	reader := strings.Replace(migSource, "reader=false", "reader=true", 1)
	dirty := strings.Replace(migTarget, "fresh=true", "fresh=false", 1)
	plan := PlanManagerMigrate(observed(t, reader, migTarget))
	if !plan.Refused() || !strings.Contains(plan.Reasons[0], "reader") {
		t.Fatalf("a host rsyslog reader must refuse: %v", plan.Reasons)
	}
	plan = PlanManagerMigrate(observed(t, migSource, dirty))
	if !plan.Refused() || !strings.Contains(plan.Reasons[0], "不是全新") {
		t.Fatalf("a target with traces must refuse: %v", plan.Reasons)
	}
	plan = PlanManagerMigrate(observed(t, reader, dirty))
	if len(plan.Reasons) != 2 {
		t.Fatalf("both reasons must be listed: %v", plan.Reasons)
	}
}

func TestRenderPlanCarriesTheRequiredWarnings(t *testing.T) {
	var out bytes.Buffer
	PlanManagerMigrate(observed(t, migSource, migTarget)).RenderPlan(&out)
	text := out.String()
	for _, want := range []string{"it-core", "it-core-2", "4.14.1", "9.0 GiB", "停止 it-core", "逐位元組", "不在保證內", "inventory", "不要對 it-core 跑 pilot deploy"} {
		if !strings.Contains(text, want) {
			t.Errorf("plan lacks %q:\n%s", want, text)
		}
	}
}

func TestRenderPlanOfARefusalSaysNothingWasChanged(t *testing.T) {
	var out bytes.Buffer
	PlanManagerMigrate(observed(t, migSource, strings.Replace(migTarget, "fresh=true", "fresh=false", 1))).RenderPlan(&out)
	text := out.String()
	if !strings.Contains(text, "❌ 拒絕") || !strings.Contains(text, "沒有變更任何東西") {
		t.Fatalf("refusal text:\n%s", text)
	}
	if strings.Contains(text, "將把 manager") {
		t.Fatalf("a refused plan must not describe the migration:\n%s", text)
	}
}

func TestHumanBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 9663676416: "9.0 GiB", 1 << 40: "1.0 TiB"} {
		if got := HumanBytes(n); got != want {
			t.Errorf("HumanBytes(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestJudgeMigrateResult(t *testing.T) {
	good := MigrateResult{Outcome: MigrateOutcomeMigrated, Source: "a", Target: "b", Version: "4.14.1", AgentsSwitched: 2}
	agents := []MigrateAgent{{"w1", MigrateAgentSwitched}, {"w2", MigrateAgentSwitched}, {"w3", MigrateAgentSkipped}}
	if err := JudgeMigrateResult(good, agents, "a", "b", "4.14.1"); err != nil {
		t.Fatal(err)
	}
	// No wazuh-fim host at all is a legitimate migration.
	if err := JudgeMigrateResult(MigrateResult{Outcome: MigrateOutcomeMigrated, Source: "a", Target: "b", Version: "4.14.1"}, nil, "a", "b", "4.14.1"); err != nil {
		t.Fatalf("no agents: %v", err)
	}
}

func TestJudgeMigrateResultRefuses(t *testing.T) {
	good := MigrateResult{Outcome: MigrateOutcomeMigrated, Source: "a", Target: "b", Version: "4.14.1", AgentsSwitched: 1}
	one := []MigrateAgent{{"w1", MigrateAgentSwitched}}
	with := func(f func(*MigrateResult)) MigrateResult { r := good; f(&r); return r }
	cases := []struct {
		name     string
		result   MigrateResult
		agents   []MigrateAgent
		contains string
	}{
		{"read-only outcome", with(func(r *MigrateResult) { r.Outcome = MigrateOutcomeWouldMigrate }), one, "必須是 migrated"},
		{"other source", with(func(r *MigrateResult) { r.Source = "x" }), one, "不符"},
		{"other target", with(func(r *MigrateResult) { r.Target = "x" }), one, "不符"},
		{"other version", with(func(r *MigrateResult) { r.Version = "4.14.9" }), one, "不符"},
		{"a failed agent", with(func(r *MigrateResult) { r.AgentsSwitched = 1 }), []MigrateAgent{{"w1", MigrateAgentSwitched}, {"w2", MigrateAgentFailed}}, "agent 切換失敗：w2"},
		{"a pending agent", with(func(r *MigrateResult) { r.AgentsPending = 1 }), one, "尚未切換"},
		{"a would-switch agent", good, []MigrateAgent{{"w1", MigrateAgentWouldSwitch}}, "唯讀"},
		{"count disagrees with lines", with(func(r *MigrateResult) { r.AgentsSwitched = 5 }), one, "無法判定"},
		{"count without lines", with(func(r *MigrateResult) { r.AgentsSwitched = 1 }), nil, "無法判定"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := JudgeMigrateResult(c.result, c.agents, "a", "b", "4.14.1")
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.contains) {
				t.Fatalf("error %q does not mention %q", err, c.contains)
			}
		})
	}
}

func TestJudgeMigrateResultFailureNeverStartsTheSource(t *testing.T) {
	err := JudgeMigrateResult(MigrateResult{Outcome: MigrateOutcomeMigrated, Source: "a", Target: "b", Version: "4.14.1", AgentsPending: 1}, nil, "a", "b", "4.14.1")
	if err == nil || !strings.Contains(err.Error(), "A 不會自動啟動") {
		t.Fatalf("a post-verification failure must say the source is not restarted: %v", err)
	}
}

func TestMigrateRowSetsAreTheSpecsRows(t *testing.T) {
	seen := map[string]string{}
	for _, id := range MigrateTargetRows() {
		seen[id] = "target"
	}
	for _, id := range MigrateSourceRows() {
		if side, dup := seen[id]; dup && id != "C11" {
			t.Fatalf("%s is on both sides (%s) but only C11 may be", id, side)
		}
		seen[id] = "source"
	}
	for i := 1; i <= 13; i++ {
		id := fmt.Sprintf("C%d", i)
		if _, ok := seen[id]; !ok {
			t.Errorf("spec row %s is in neither the target nor the source set", id)
		}
	}
}

// The marker lines and the PLAY RECAP of a real successful run on three fresh VMs (testdata/README.md) read
// the way the migration command needs: the observation, the result that judges as a success, and the recap
// that has every host with failed=0. The hand-written lines in the other tests only prove the parser against
// itself; this proves it against what the playbook really prints.
func TestMigrateParsersReadARealRun(t *testing.T) {
	data, err := os.ReadFile("testdata/migrate-run-markers.txt")
	if err != nil {
		t.Fatal(err)
	}
	obs, err := ParseMigrateObservation(string(data))
	if err != nil {
		t.Fatalf("observation: %v", err)
	}
	if obs.Source.Host != "wmg-a" || obs.Source.Version != "4.14.1" || obs.Source.Agents != 1 || obs.Source.Active != 1 ||
		obs.Source.Volumes != 14 || obs.Source.Reader || obs.Source.Bytes != 7371624448 {
		t.Errorf("source = %+v", obs.Source)
	}
	if obs.Target.Host != "wmg-b" || !obs.Target.Fresh {
		t.Errorf("target = %+v", obs.Target)
	}
	result, agents, err := ParseMigrateResult(string(data))
	if err != nil {
		t.Fatalf("result: %v", err)
	}
	if err := JudgeMigrateResult(result, agents, "wmg-a", "wmg-b", "4.14.1"); err != nil {
		t.Errorf("a real successful run must judge as success: %v", err)
	}
	if err := JudgeMigrateResult(result, agents, "wmg-a", "wmg-b", "4.14.9"); err == nil {
		t.Error("the same run judged against another version must not read as success")
	}
	for _, host := range []string{"wmg-a", "wmg-b", "wmg-agent"} {
		recap, ok := ParseRecapHost(string(data), host)
		if !ok || recap.Failed != 0 || recap.Unreachable != 0 || recap.Changed == 0 {
			t.Errorf("recap for %s = %+v ok=%v", host, recap, ok)
		}
	}
	if _, ok := ParseRecapHost(string(data), "wmg-missing"); ok {
		t.Error("a host that is not in the recap must not be found")
	}
}
