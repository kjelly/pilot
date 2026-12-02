package hotfix

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// adHocStdout reads the module stdout of one host out of a real ansible.posix.json callback document
// (testdata/ansible-adhoc-*.json: captured from `ansible <host> -m shell` printing what the coordinator's
// main() prints, the same ad-hoc path `pilot hotfix wazuh-manager-upgrade` observes the manager with).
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
	want := []string{"wazuh_upgrade=true", "wazuh_docker_version=4.14.11", "wazuh_ack_rsyslog_downtime_and_replay=true"}
	if got := ManagerUpgradeExtraVars(); !slices.Equal(got, want) {
		t.Fatalf("ManagerUpgradeExtraVars() = %q, want %q", got, want)
	}
	// The target is wazuh_docker_version only: wazuh_version would also ask the co-located agent to move.
	for _, value := range ManagerUpgradeExtraVars() {
		if strings.HasPrefix(value, "wazuh_version=") || strings.HasPrefix(value, "stage=") || strings.HasPrefix(value, "confirm_") {
			t.Errorf("fixed input %q must not carry a release shared with agents, a stage or a confirmation", value)
		}
	}
	// A caller cannot alter what the next call returns.
	first := ManagerUpgradeExtraVars()
	first[0] = "wazuh_upgrade=false"
	if got := ManagerUpgradeExtraVars(); !slices.Equal(got, want) {
		t.Fatalf("a caller mutated the fixed input: %q", got)
	}
	sources := WazuhManagerUpgradeSources()
	sources[0] = "9.9.9"
	if got := WazuhManagerUpgradeSources(); !slices.Equal(got, []string{"4.14.1"}) {
		t.Fatalf("a caller mutated the sources: %q", got)
	}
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

func TestTypedErrorReadsTheRealRefusalAndNothingElse(t *testing.T) {
	stdout, rc := adHocStdout(t, "ansible-adhoc-manager-version-refused.json", "mgr-1")
	if rc != 1 {
		t.Fatalf("capture rc = %d, want the coordinator's refusal exit 1", rc)
	}
	message, ok := TypedError(stdout)
	if !ok || message != "incomplete Wazuh transaction; explicit recovery with its owner is required" {
		t.Fatalf("TypedError(real capture) = %q, %v", message, ok)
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
	for _, want := range []string{"mgr-1", "4.14.1", "4.14.11", "停止 manager、indexer、dashboard", "冷備份", "9–11 GiB", "任何一步失敗就回復",
		"已有主機 rsyslog reader", "重複事件", "從未有 reader", "不會動轉送設定", "不會遷移或變更轉送設定", "(null)"} {
		if !strings.Contains(up.String(), want) {
			t.Errorf("upgrade plan lacks %q:\n%s", want, up.String())
		}
	}
	// The command cannot know whether a reader exists, so it must not say so for either case.
	for _, forbidden := range []string{"已有主機 rsyslog reader。", "沒有 reader。", "這台 manager 有 reader"} {
		if strings.Contains(up.String(), forbidden) {
			t.Errorf("upgrade plan claims a reader fact it cannot know: %q", forbidden)
		}
	}
	var same bytes.Buffer
	PlanManagerUpgrade("mgr-1", "4.14.11").RenderPlan(&same)
	if !strings.Contains(same.String(), "已是目標版本，沒有要做的事") || strings.Contains(same.String(), "冷備份") {
		t.Errorf("already-at-target plan is wrong:\n%s", same.String())
	}
	var refused bytes.Buffer
	PlanManagerUpgrade("mgr-1", "4.14.9").RenderPlan(&refused)
	if !strings.Contains(refused.String(), "拒絕") || !strings.Contains(refused.String(), "沒有變更任何東西") || strings.Contains(refused.String(), "冷備份") {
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
	// Without the playbook's disclosure line the failed task's own typed JSON is still read, never nothing.
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "Wazuh coordinator refusal:") {
			kept = append(kept, line)
		}
	}
	got := CoordinatorRefusals(strings.Join(kept, "\n"))
	if !slices.Equal(got, []string{"only explicit central 4.14.1 -> 4.14.9 and 4.14.1 -> 4.14.11 upgrades are supported"}) {
		t.Fatalf("fallback to the failed task's typed JSON = %q", got)
	}
	// Triggering control: a successful run has nothing to report.
	for _, name := range []string{"testdata/ansible-recap-manager.txt", "testdata/ansible-recap-no-hosts.txt"} {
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
