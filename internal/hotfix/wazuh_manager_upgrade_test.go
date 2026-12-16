package hotfix

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// adHocStdout reads the module stdout of one host out of an ansible.posix.json callback document, the form
// `pilot hotfix wazuh-manager-upgrade` observes the manager with. Where each testdata/ansible-adhoc-*.json comes
// from (a real manager, a real Ansible run against a local test host, or a composition of the two) is written
// in testdata/README.md; the assertions below use only what each file really contains.
func adHocStdout(t *testing.T, name, host string) (stdout string, rc int) {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Plays []struct {
			Tasks []struct {
				Hosts map[string]struct {
					Stdout string `json:"stdout"`
					RC     int    `json:"rc"`
				} `json:"hosts"`
			} `json:"tasks"`
		} `json:"plays"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	result, ok := doc.Plays[0].Tasks[0].Hosts[host]
	if !ok {
		t.Fatalf("%s has no result for %s", name, host)
	}
	return result.Stdout, result.RC
}

func TestManagerUpgradeExtraVarsAreFixedAndCarryNoOperatorInput(t *testing.T) {
	want := []string{
		"wazuh_upgrade=true", "wazuh_docker_version=4.14.11", "wazuh_ack_rsyslog_downtime_and_replay=true",
		"wazuh_upgrade_only_from=4.14.1", "wazuh_writer_resume_owner=", "wazuh_confirm_previous_operation_stopped=false",
	}
	got, err := ManagerUpgradeExtraVars("4.14.1")
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("ManagerUpgradeExtraVars(4.14.1) = %q, %v; want %q", got, err, want)
	}
	// The target is wazuh_docker_version only: wazuh_version would also ask the co-located agent to move.
	for _, value := range got {
		if strings.HasPrefix(value, "wazuh_version=") || strings.HasPrefix(value, "stage=") || strings.HasPrefix(value, "confirm_") {
			t.Errorf("fixed input %q must not carry a release shared with agents, a stage or a confirmation", value)
		}
	}
	// The break-glass inputs are pinned to "no resume": a vars file that sets them cannot take over a writer.
	for _, name := range []string{WriterResumeOwnerVar, ConfirmPreviousStoppedVar, UpgradeOnlyFromVar} {
		if !slices.ContainsFunc(got, func(v string) bool { return strings.HasPrefix(v, name+"=") }) {
			t.Errorf("%s is not pinned", name)
		}
	}
	// A caller cannot alter what the next call returns.
	got[0] = "wazuh_upgrade=false"
	if again, _ := ManagerUpgradeExtraVars("4.14.1"); !slices.Equal(again, want) {
		t.Fatalf("a caller mutated the fixed input: %q", again)
	}
	sources := WazuhManagerUpgradeSources()
	sources[0] = "9.9.9"
	if got := WazuhManagerUpgradeSources(); !slices.Equal(got, []string{"4.14.1"}) {
		t.Fatalf("a caller mutated the sources: %q", got)
	}
}

func TestManagerUpgradeExtraVarsRefuseASourceTheCommandDoesNotList(t *testing.T) {
	// The one non-constant value is the observed source; anything the command would have refused cannot be
	// passed to the playbook, whatever the caller asks.
	for _, source := range []string{"", "4.14.9", "4.14.11", "4.14.0", "4.14", "4.14.1-1", "5.0.0", "4.14.1 ", "4.14.1\n-e wazuh_upgrade=false"} {
		if got, err := ManagerUpgradeExtraVars(source); err == nil || got != nil {
			t.Errorf("ManagerUpgradeExtraVars(%q) = %q, %v; want a refusal", source, got, err)
		}
	}
}

func TestParseCentralOutcomeReadsThePlaybooksOwnMarker(t *testing.T) {
	// Both files are the real ansible-playbook rendering of the production "Disclose the version-only outcome for
	// the hotfix" task over a stand-in for the coordinator's result (testdata/README.md); not a VM capture.
	cases := map[string]CentralOutcome{
		"ansible-version-only-outcome-upgraded.txt":       {Outcome: OutcomeUpgraded, Source: "4.14.1", Target: "4.14.11"},
		"ansible-version-only-outcome-already-target.txt": {Outcome: OutcomeAlreadyTarget, Source: "4.14.11", Target: "4.14.11"},
	}
	for name, want := range cases {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseCentralOutcome(string(data))
		if err != nil || got != want {
			t.Errorf("%s: ParseCentralOutcome = %+v, %v; want %+v", name, got, err, want)
		}
		// The same output with terminal colour codes around it reads the same.
		coloured := strings.ReplaceAll(string(data), "PILOT_WAZUH_CENTRAL", "\x1b[0;32mPILOT_WAZUH_CENTRAL\x1b[0m")
		if got, err := ParseCentralOutcome(coloured); err != nil || got != want {
			t.Errorf("%s with colour: ParseCentralOutcome = %+v, %v", name, got, err)
		}
	}
}

func TestParseCentralOutcomeFailsClosed(t *testing.T) {
	real, err := os.ReadFile("testdata/ansible-version-only-outcome-upgraded.txt")
	if err != nil {
		t.Fatal(err)
	}
	marker := "PILOT_WAZUH_CENTRAL outcome=upgraded source=4.14.1 target=4.14.11"
	if !strings.Contains(string(real), marker) {
		t.Fatalf("the capture does not contain the marker this test rewrites")
	}
	refused := map[string]string{
		"no marker at all (a run that exited 0 without the version-only path)": string(recapOnly(t)),
		"empty":                       "",
		"an undefined outcome":        strings.Replace(string(real), "outcome=upgraded", "outcome=converged", 1),
		"a missing source":            strings.Replace(string(real), " source=4.14.1", "", 1),
		"a source that is not 4.14.x": strings.Replace(string(real), "source=4.14.1", "source=5.0.0", 1),
		"a target with a suffix":      strings.Replace(string(real), "target=4.14.11", "target=4.14.11-rc1", 1),
		"two different reports":       string(real) + strings.Replace(string(real), "outcome=upgraded", "outcome=already-target", 1),
	}
	for name, output := range refused {
		if got, err := ParseCentralOutcome(output); err == nil {
			t.Errorf("%s: ParseCentralOutcome accepted %+v", name, got)
		}
	}
	// The same report twice (two tasks printing it) is one report, not an ambiguity.
	if got, err := ParseCentralOutcome(string(real) + string(real)); err != nil || got.Outcome != OutcomeUpgraded {
		t.Errorf("a repeated identical report = %+v, %v", got, err)
	}
}

func recapOnly(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/ansible-recap-manager.txt")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseManagerVersionReadsTheCoordinatorsReport(t *testing.T) {
	stdout, rc := adHocStdout(t, "ansible-adhoc-manager-version.json", "mgr-1")
	if rc != 0 {
		t.Fatalf("capture rc = %d", rc)
	}
	got, err := ParseManagerVersion(stdout)
	if err != nil || got != "4.14.1" {
		t.Fatalf("ParseManagerVersion(real capture) = %q, %v", got, err)
	}
	for _, ok := range []string{`{"version": "4.14.11"}`, `{"version": "4.14.0"}`, "  {\"version\": \"4.14.9\"}\n"} {
		if _, err := ParseManagerVersion(ok); err != nil {
			t.Errorf("ParseManagerVersion(%q) = %v", ok, err)
		}
	}
	// Triggering cases: anything but exactly one stable 4.14.x release is refused, including the
	// coordinator's own typed failure (which has no version).
	refused, _ := adHocStdout(t, "ansible-adhoc-manager-version-refused.json", "mgr-1")
	for _, bad := range []string{"", "not json", `{}`, `{"version": ""}`, `{"version": "5.0.0"}`, `{"version": "4.14"}`,
		`{"version": "4.14.09"}`, `{"version": "v4.14.1"}`, `{"version": "4.14.1-1"}`, `{"version": 4.14}`, refused} {
		if got, err := ParseManagerVersion(bad); err == nil {
			t.Errorf("ParseManagerVersion(%q) = %q, want a refusal", bad, got)
		}
	}
}

func TestTypedErrorReadsTheCoordinatorsRefusalShapeAndNothingElse(t *testing.T) {
	stdout, rc := adHocStdout(t, "ansible-adhoc-manager-version-refused.json", "mgr-1")
	if rc != 1 {
		t.Fatalf("fixture rc = %d, want the coordinator's refusal exit 1", rc)
	}
	message, ok := TypedError(stdout)
	if !ok || message != "incomplete Wazuh transaction; explicit recovery with its owner is required" {
		t.Fatalf("TypedError(refusal fixture) = %q, %v", message, ok)
	}
	ordinary, _ := adHocStdout(t, "ansible-adhoc-manager-version.json", "mgr-1")
	for _, text := range []string{"", "Traceback (most recent call last)", ordinary, `{"error": "", "error_kind": "refused"}`,
		`{"error": "x", "error_kind": "secret-kind"}`, `{"error": "x"}`} {
		if message, ok := TypedError(text); ok {
			t.Errorf("TypedError(%q) = %q, want no typed failure", text, message)
		}
	}
}

func TestPlanManagerUpgradeDecidesFromTheObservedVersion(t *testing.T) {
	type row struct {
		current string
		action  ManagerUpgradeAction
		reason  string
	}
	for _, r := range []row{
		{"4.14.1", ManagerUpgrade, ""},
		{"4.14.11", ManagerAlreadyAtTarget, ""},
		// Triggering: everything else is refused before Ansible is run, each for its own reason.
		{"4.14.9", ManagerRefuse, "不是本指令支援的來源版本"},
		{"4.14.10", ManagerRefuse, "不是本指令支援的來源版本"},
		{"4.14.6", ManagerRefuse, "不是本指令支援的來源版本"},
		{"4.14.0", ManagerRefuse, "不是本指令支援的來源版本"},
		{"4.14.12", ManagerRefuse, "比目標 4.14.11 新"},
		{"4.14.100", ManagerRefuse, "比目標 4.14.11 新"},
		{"", ManagerRefuse, "無法判定"},
		{"5.0.0", ManagerRefuse, "無法判定"},
		{"4.14.01", ManagerRefuse, "無法判定"},
	} {
		plan := PlanManagerUpgrade("mgr-1", r.current)
		if plan.Action != r.action || !strings.Contains(plan.Reason, r.reason) || plan.Host != "mgr-1" || plan.Current != r.current || plan.Target != "4.14.11" {
			t.Errorf("PlanManagerUpgrade(%q) = %+v, want action %d reason containing %q", r.current, plan, r.action, r.reason)
		}
		if r.action != ManagerRefuse && plan.Reason != "" {
			t.Errorf("PlanManagerUpgrade(%q) carries a refusal reason %q", r.current, plan.Reason)
		}
	}
}

func TestRenderPlanStatesTheImpactWithoutClaimingWhatItCannotKnow(t *testing.T) {
	var up bytes.Buffer
	PlanManagerUpgrade("mgr-1", "4.14.1").RenderPlan(&up)
	for _, want := range []string{"mgr-1", "4.14.1", "4.14.11", "停止 manager、indexer、dashboard", "冷備份", "9–11 GiB 是 4.14.9 測試資料集上的觀察值", "隨資料量成長", "4.14.11 尚未量測", "任何一步失敗就嘗試回復", "回復本身也可能失敗",
		"已有主機 rsyslog reader", "重複事件", "從未有 reader", "不會動轉送設定", "不會遷移或變更轉送設定", "(null)"} {
		if !strings.Contains(up.String(), want) {
			t.Errorf("upgrade plan lacks %q:\n%s", want, up.String())
		}
	}
	// A same-host pilot-promtail (log-shipping) is stopped before the stack and restarted afterwards (kjelly/pilot#559): the plan
	// states the consequence conditionally, because only the coordinator can know whether one is there, and it never claims
	// that Loki receives everything (that is not verified).
	for _, want := range []string{"log-shipping 的 pilot-promtail", "先停止它再停止 manager 的三個容器", "重新啟動同一個容器", "不讀取 Wazuh alerts", "尚未驗證", "不要對這台執行 log-shipping 的 pilot deploy"} {
		if !strings.Contains(up.String(), want) {
			t.Errorf("upgrade plan lacks the pilot-promtail line %q:\n%s", want, up.String())
		}
	}
	for _, forbidden := range []string{"這台主機有 pilot-promtail", "沒有 pilot-promtail", "不會遺失", "完整送達 Loki", "已確認 Loki"} {
		if strings.Contains(up.String(), forbidden) {
			t.Errorf("upgrade plan claims what it cannot know or what is not verified: %q", forbidden)
		}
	}
	// The backup size is an observation on another release's dataset: it must never read as a promise.
	if strings.Contains(up.String(), "約 9–11 GiB；") {
		t.Errorf("the backup size is stated without its qualification:\n%s", up.String())
	}
	// The command cannot know whether a reader exists, so it must not say so for either case.
	for _, forbidden := range []string{"已有主機 rsyslog reader。", "沒有 reader。", "這台 manager 有 reader"} {
		if strings.Contains(up.String(), forbidden) {
			t.Errorf("upgrade plan claims a reader fact it cannot know: %q", forbidden)
		}
	}
	var same bytes.Buffer
	PlanManagerUpgrade("mgr-1", "4.14.11").RenderPlan(&same)
	if !strings.Contains(same.String(), "已是目標版本，沒有要做的事") || strings.Contains(same.String(), "冷備份") || strings.Contains(same.String(), "pilot-promtail") {
		t.Errorf("already-at-target plan is wrong:\n%s", same.String())
	}
	var refused bytes.Buffer
	PlanManagerUpgrade("mgr-1", "4.14.9").RenderPlan(&refused)
	if !strings.Contains(refused.String(), "拒絕") || !strings.Contains(refused.String(), "沒有變更任何東西") || strings.Contains(refused.String(), "冷備份") || strings.Contains(refused.String(), "pilot-promtail") {
		t.Errorf("refused plan is wrong:\n%s", refused.String())
	}
}

func TestCoordinatorRefusalsReadTheRealPlaybookOutput(t *testing.T) {
	data, err := os.ReadFile("testdata/ansible-coordinator-refusal.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"central refused: only explicit central 4.14.1 -> 4.14.9 and 4.14.1 -> 4.14.11 upgrades are supported"}
	if got := CoordinatorRefusals(string(data)); !slices.Equal(got, want) {
		t.Fatalf("CoordinatorRefusals(real capture) = %q, want %q", got, want)
	}
	// Only the playbook's own disclosure line is a refusal: without it the same run reports none (the failed
	// task's output is hidden by the playbook, so nothing else is guessed from), and a typed refusal of another
	// playbook (the skew hotfix's real capture) is not read as the coordinator's.
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "Wazuh coordinator refusal:") {
			kept = append(kept, line)
		}
	}
	if got := CoordinatorRefusals(strings.Join(kept, "\n")); len(got) != 0 {
		t.Fatalf("without the disclosure line CoordinatorRefusals = %q, want none", got)
	}
	// Triggering control: a successful run has nothing to report, and neither has another playbook's typed refusal.
	for _, name := range []string{"testdata/ansible-recap-manager.txt", "testdata/ansible-recap-no-hosts.txt", "testdata/ansible-failed-typed-refusal.txt"} {
		ok, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := CoordinatorRefusals(string(ok)); len(got) != 0 {
			t.Errorf("%s: CoordinatorRefusals = %q, want none", name, got)
		}
	}
	// Repeats are reported once.
	if got := CoordinatorRefusals(string(data) + string(data)); len(got) != 1 {
		t.Errorf("a repeated refusal is reported %d times", len(got))
	}
}

// kjelly/pilot#578: the refusal of a live layout directory that never settled carries `[purpose] root:directory rounds=n`; the
// reader takes it whole (brackets, colon, equals sign), and a recovery that failed on it is a failed recovery, never a proven one.
func TestCoordinatorRefusalsReadALiveLayoutRefusalWhole(t *testing.T) {
	data, err := os.ReadFile("testdata/ansible-coordinator-refusal-layout.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"central refused: central upgrade failed AND recovery failed; persistent journal retained | caused by: " +
		"live layout directory membership changed during inspection [central-recovery-scope] single-node_wazuh-indexer-data:/nodes/0/indices rounds=6"}
	got := CoordinatorRefusals(string(data))
	if !slices.Equal(got, want) {
		t.Fatalf("CoordinatorRefusals(layout refusal) = %q, want %q", got, want)
	}
	if ClassifyApplyRecovery(got) != RecoveryFailed {
		t.Errorf("a recovery that failed on a layout refusal must be classified as failed, got %d", ClassifyApplyRecovery(got))
	}
	// Control: the same layout text under a recovery that succeeded is a proven recovery (the text itself decides nothing).
	recovered := []string{"central refused: central upgrade failed; " + CoordinatorRecoveredText + " | caused by: " +
		"live layout directory membership changed during inspection [central-pre-stop] compose-dir:/ rounds=6"}
	if ClassifyApplyRecovery(recovered) != RecoveryProven {
		t.Errorf("a recovered stack whose first failure was a layout refusal is a proven recovery, got %d", ClassifyApplyRecovery(recovered))
	}
}

// kjelly/pilot#579: the coordinator's health wait refuses with `<label> timed out after N seconds (stalled|ceiling); shards <status>
// <percent>% init=<n> reloc=<n> unassigned=<n>; last probe: <reason>` (or `shards unknown`). The reader takes it whole (parentheses,
// percent sign, equals signs, semicolons), the fixed prefix `central health wait timed out after ` is the one it always had, and a
// recovery that failed after it is a failed recovery. Both forms are the composed fixture with the one segment replaced.
func TestCoordinatorRefusalsReadAHealthWaitRefusalWhole(t *testing.T) {
	data, err := os.ReadFile("testdata/ansible-coordinator-refusal-recovery-failed.txt")
	if err != nil {
		t.Fatal(err)
	}
	const stalled = "central health wait timed out after 1200 seconds (stalled); shards red 29.4% init=0 reloc=0 unassigned=24; last probe: indexer health failed"
	if !strings.Contains(string(data), stalled) {
		t.Fatalf("the composed fixture no longer carries the stalled wait text, so this test would prove nothing:\n%s", data)
	}
	for name, replacement := range map[string]string{
		"stalled":                       stalled,
		"the ceiling":                   "central health wait timed out after 3600 seconds (ceiling); shards red 50.0% init=3 reloc=12 unassigned=1000; last probe: indexer health failed",
		"shards that could not be read": "central health wait timed out after 1200 seconds (stalled); shards unknown; last probe: indexer health failed",
		"a healthy-looking cluster":     "central health wait timed out after 1200 seconds (stalled); shards green 100.0% init=0 reloc=0 unassigned=0; last probe: central stack is not healthy",
	} {
		t.Run(name, func(t *testing.T) {
			got := CoordinatorRefusals(strings.Replace(string(data), stalled, replacement, 1))
			want := "central refused: central upgrade failed AND recovery failed; persistent journal retained | caused by: " + replacement +
				" | caused by: required manager native daemons are not healthy"
			if len(got) != 1 || got[0] != want {
				t.Fatalf("CoordinatorRefusals = %q, want [%q]", got, want)
			}
			if ClassifyApplyRecovery(got) != RecoveryFailed {
				t.Errorf("a recovery that failed after a health wait must be classified as failed, got %d", ClassifyApplyRecovery(got))
			}
		})
	}
	// A truncated text (a cut `typed_error`) is read as far as it goes, never extended, and proves nothing about recovery.
	if got := CoordinatorRefusals(strings.Replace(string(data), stalled, "central health wait timed out after 1200 seconds (stal...", 1)); len(got) != 1 ||
		!strings.Contains(got[0], "(stal...") || ClassifyApplyRecovery(got) != RecoveryFailed {
		t.Errorf("a cut wait text must be read as written, got %q", got)
	}
}

// kjelly/pilot#589: the refusal of a process whose FD table is too big to classify names the process, the bound and which bound
// (`pid=… comm=[…] exe=[…] count=N bound=B kind=…`). The reader takes it whole (brackets, equals signs, slashes), the fixed prefix
// `source FD count exceeds bound` is the one it always had, and nothing about it says the stack was changed: it is a refusal in
// the preview, before any change.
func TestCoordinatorRefusalsReadANamedFDRefusalWhole(t *testing.T) {
	// kjelly/pilot#604: a refusal of one descriptor of a process now ends with the process and the descriptor, after the text the
	// playbook and this package already extract; the whole string is what an operator needs to find the process.
	data, err := os.ReadFile("testdata/ansible-coordinator-refusal-fd-named.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"central refused: orphan or unknown protected source FD: pid=3812 comm=[java] " +
		"exe=[/usr/share/wazuh-indexer/jdk/bin/java] fd=187"}
	got := CoordinatorRefusals(string(data))
	if !slices.Equal(got, want) {
		t.Fatalf("CoordinatorRefusals(named FD refusal) = %q, want %q", got, want)
	}
	if ClassifyApplyRecovery(got) != RecoveryUnproven {
		t.Errorf("a refusal that proves nothing about recovery must stay unproven, got %d", ClassifyApplyRecovery(got))
	}
}

func TestCoordinatorRefusalsReadAnFDBoundRefusalWhole(t *testing.T) {
	data, err := os.ReadFile("testdata/ansible-coordinator-refusal-fd-bound.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"central refused: source FD count exceeds bound: pid=3812 comm=[java] " +
		"exe=[/usr/share/wazuh-indexer/jdk/bin/java] count=16385 bound=16384 kind=classified"}
	got := CoordinatorRefusals(string(data))
	if !slices.Equal(got, want) {
		t.Fatalf("CoordinatorRefusals(FD bound refusal) = %q, want %q", got, want)
	}
	if ClassifyApplyRecovery(got) != RecoveryUnproven {
		t.Errorf("a refusal that proves nothing about recovery must stay unproven, got %d", ClassifyApplyRecovery(got))
	}
}

// kjelly/pilot#576: what a failed apply says about the stack is only what the coordinator's refusal proves.
func TestClassifyApplyRecoveryReadsOnlyWhatTheRefusalProves(t *testing.T) {
	read := func(name string) []string {
		t.Helper()
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return CoordinatorRefusals(string(data))
	}
	recovered := read("ansible-coordinator-refusal-recovered.txt")
	failed := read("ansible-coordinator-refusal-recovery-failed.txt")
	if len(recovered) != 1 || !strings.Contains(recovered[0], " | caused by: required manager native daemons are not healthy") {
		t.Fatalf("the recovered refusal is read whole, with its cause: %q", recovered)
	}
	if len(failed) != 1 || strings.Count(failed[0], " | caused by: ") != 2 || !strings.Contains(failed[0], "central health wait timed out after 1200 seconds (stalled); shards red 29.4% init=0 reloc=0 unassigned=24; last probe: indexer health failed") {
		t.Fatalf("the recovery-failed refusal is read whole, with both causes: %q", failed)
	}
	for name, tc := range map[string]struct {
		reasons []string
		want    ApplyRecovery
	}{
		"recovered (composed capture)":       {recovered, RecoveryProven},
		"recovery failed (composed capture)": {failed, RecoveryFailed},
		"an early refusal changed nothing":   {read("ansible-coordinator-refusal.txt"), RecoveryUnproven},
		"no refusal was read":                {nil, RecoveryUnproven},
		// Failure wins: a chain that names both is a failed recovery, never a recovered stack.
		"both texts, failure wins":             {[]string{"central refused: " + CoordinatorRecoveredText, "central refused: central upgrade failed " + CoordinatorRecoveryFailedText}, RecoveryFailed},
		"recovered after an unrelated refusal": {[]string{"reader admission refused: x", "central refused: central upgrade failed; " + CoordinatorRecoveredText}, RecoveryProven},
		"a partial wording proves nothing":     {[]string{"central refused: recovered", "central refused: recovery failed"}, RecoveryUnproven},
	} {
		if got := ClassifyApplyRecovery(tc.reasons); got != tc.want {
			t.Errorf("%s: ClassifyApplyRecovery = %d, want %d", name, got, tc.want)
		}
	}
}

func TestPlanScreenDoesNotPromiseARecovery(t *testing.T) {
	var plan bytes.Buffer
	PlanManagerUpgrade("mgr-1", "4.14.1").RenderPlan(&plan)
	text := plan.String()
	if !strings.Contains(text, "嘗試回復") || strings.Contains(text, "就回復舊版本與舊資料並回報") {
		t.Errorf("the plan promises a recovery instead of an attempt:\n%s", text)
	}
	if !strings.Contains(text, "回復本身也可能失敗") {
		t.Errorf("the plan does not say the recovery can fail:\n%s", text)
	}
}
