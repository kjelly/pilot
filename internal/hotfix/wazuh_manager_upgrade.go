package hotfix

// The deterministic parts of `pilot hotfix wazuh-manager-upgrade` (spec
// docs/verification/wazuh-manager.md, Issue #488): the one release it upgrades
// to, the fixed Ansible input that carries the single-use authorization, what
// an observed manager version means, and how the coordinator's typed refusal is
// read back. Nothing here runs a process or asks a question.
//
// The target and the authorization are decided HERE, by program, and nowhere
// else: no flag, inventory variable or answer can change them. Whether a pair
// of releases is a permitted central upgrade is decided exactly once, by the
// coordinator's CENTRAL_TRANSITIONS table (playbooks/apply/files/
// wazuh-transaction.py); the sources listed below only let this command refuse
// early and name the reason, and a consistency test keeps them equal to the
// table.

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// WazuhManagerUpgradePlaybook is the apply playbook the subcommand runs. It is the ordinary manager
// playbook, not an internal entry point: the upgrade transaction, its gates and the stage cross-check are
// the playbook's, this command only supplies the authorization and the target.
const WazuhManagerUpgradePlaybook = "playbooks/apply/wazuh-manager-apply.yml"

// CoordinatorInstallPath is where wazuh-manager-apply.yml installs the root-owned transaction coordinator on
// the manager; the command reads the manager's release through its read-only `manager-version` action.
const CoordinatorInstallPath = "/usr/local/sbin/pilot-wazuh-transaction"

// WazuhManagerUpgradeTarget is the only release `pilot hotfix wazuh-manager-upgrade` ever upgrades to. It is
// a constant on purpose: an operator or an inventory that could name the target could also name a release
// the coordinator has not been qualified for. It must be listed as a target in the coordinator's
// CENTRAL_TRANSITIONS (internal/spec TestRegression_WazuhManagerUpgradeTransitionsAgree).
const WazuhManagerUpgradeTarget = "4.14.11"

// wazuhManagerUpgradeSources are the releases this command upgrades from: the coordinator's sources of
// WazuhManagerUpgradeTarget.
var wazuhManagerUpgradeSources = []string{"4.14.1"}

// WazuhManagerUpgradeSources returns the releases a manager may be on for this command to upgrade it.
func WazuhManagerUpgradeSources() []string {
	return append([]string(nil), wazuhManagerUpgradeSources...)
}

// Extra-var names the command passes. They are the playbook's own variables; the values below are fixed.
const (
	// UpgradeAuthorizationVar is the playbook's single-use upgrade authorization (-e only, never inventory).
	UpgradeAuthorizationVar = "wazuh_upgrade"
	// TargetReleaseVar is the manager's release variable. wazuh_version is deliberately not used: it is shared
	// with the co-located wazuh-fim agent, which it would also ask to move.
	TargetReleaseVar = "wazuh_docker_version"
	// RsyslogAckVar confirms the shared rsyslog downtime and the replay of already-read alerts.
	RsyslogAckVar = "wazuh_ack_rsyslog_downtime_and_replay"
)

// ManagerUpgradeExtraVars is the whole fixed Ansible input of a manager upgrade, as `-e key=value` values.
// It takes no argument: nothing the operator chooses can reach it.
func ManagerUpgradeExtraVars() []string {
	return []string{
		UpgradeAuthorizationVar + "=true",
		TargetReleaseVar + "=" + WazuhManagerUpgradeTarget,
		RsyslogAckVar + "=true",
	}
}

var managerReleasePattern = regexp.MustCompile(`^4\.14\.(0|[1-9][0-9]*)$`)

// ParseManagerVersion reads the output of `pilot-wazuh-transaction manager-version`, the coordinator's
// read-only observation of the manager's native release, and refuses anything that is not exactly one
// stable 4.14.x release.
func ParseManagerVersion(stdout string) (string, error) {
	var value struct {
		Version string `json:"version"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(clean(stdout))), &value); err != nil {
		return "", fmt.Errorf("manager 版本的回報不是預期的 JSON：%w", err)
	}
	if !managerReleasePattern.MatchString(value.Version) {
		return "", fmt.Errorf("manager 回報的版本 %q 不是 4.14.x 的正式版本", value.Version)
	}
	return value.Version, nil
}

// TypedError reads the coordinator's typed failure ({"error": ..., "error_kind": ...}) out of a command's
// stdout. ok is false when the text is not one.
func TypedError(stdout string) (message string, ok bool) {
	var value struct {
		Error string `json:"error"`
		Kind  string `json:"error_kind"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(clean(stdout))), &value); err != nil || value.Error == "" {
		return "", false
	}
	if value.Kind != "refused" && value.Kind != "native" {
		return "", false
	}
	return value.Error, true
}

// ManagerUpgradeAction is what the observed manager version asks of the command.
type ManagerUpgradeAction int

const (
	// ManagerAlreadyAtTarget: nothing to do.
	ManagerAlreadyAtTarget ManagerUpgradeAction = iota
	// ManagerUpgrade: the manager is on a listed source release.
	ManagerUpgrade
	// ManagerRefuse: the release is neither the target nor a listed source.
	ManagerRefuse
)

// ManagerUpgradePlan is the decision for one observed manager.
type ManagerUpgradePlan struct {
	Host    string
	Current string
	Target  string
	Action  ManagerUpgradeAction
	// Reason says why the command refuses (ManagerRefuse only).
	Reason string
}

// releaseTuple parses a release already known to match managerReleasePattern.
func releaseTuple(release string) [3]int {
	var out [3]int
	for i, part := range strings.Split(release, ".") {
		out[i], _ = strconv.Atoi(part)
	}
	return out
}

// PlanManagerUpgrade decides what to do about a manager observed on current. It only classifies: the
// coordinator still decides, on the host, whether the upgrade is permitted.
func PlanManagerUpgrade(host, current string) ManagerUpgradePlan {
	plan := ManagerUpgradePlan{Host: host, Current: current, Target: WazuhManagerUpgradeTarget}
	switch {
	case !managerReleasePattern.MatchString(current):
		plan.Action, plan.Reason = ManagerRefuse, fmt.Sprintf("manager 的版本 %q 無法判定", current)
	case current == WazuhManagerUpgradeTarget:
		plan.Action = ManagerAlreadyAtTarget
	case greater(current, WazuhManagerUpgradeTarget):
		plan.Action, plan.Reason = ManagerRefuse, fmt.Sprintf("manager 的版本 %s 比目標 %s 新，本指令不降級", current, WazuhManagerUpgradeTarget)
	case contains(wazuhManagerUpgradeSources, current):
		plan.Action = ManagerUpgrade
	default:
		plan.Action, plan.Reason = ManagerRefuse, fmt.Sprintf("manager 的版本 %s 不是本指令支援的來源版本（只支援 %s → %s）", current, strings.Join(wazuhManagerUpgradeSources, "、"), WazuhManagerUpgradeTarget)
	}
	return plan
}

func greater(a, b string) bool {
	x, y := releaseTuple(a), releaseTuple(b)
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

// RenderPlan prints what the command found and, for an upgrade, what it is about to do. It never claims
// whether the host has a rsyslog reader: that is known only to the coordinator, so the consequence is stated
// for both cases and the command itself never touches forwarding.
func (p ManagerUpgradePlan) RenderPlan(w io.Writer) {
	fmt.Fprintf(w, "manager %s 目前的 Wazuh 版本：%s；本指令的目標版本：%s\n", p.Host, p.Current, p.Target)
	switch p.Action {
	case ManagerAlreadyAtTarget:
		fmt.Fprintln(w, "已是目標版本，沒有要做的事。")
	case ManagerRefuse:
		fmt.Fprintf(w, "❌ 拒絕：%s。沒有變更任何東西。\n", p.Reason)
	case ManagerUpgrade:
		fmt.Fprintln(w, "\n將執行的是 wazuh-manager 的受控中央升級（coordinator 的交易）：")
		fmt.Fprintln(w, "  • 停止 manager、indexer、dashboard 三個容器，冷備份全部 persistent volume、設定與憑證到 /var/backups/pilot/wazuh")
		fmt.Fprintf(w, "    （每次嘗試的備份約 9–11 GiB 是 4.14.9 測試資料集上的觀察值，隨資料量成長，%s 尚未量測；備份不會自動清除），\n", p.Target)
		fmt.Fprintf(w, "    只把三個官方 image 換成 %s，其餘設定與資料不動\n", p.Target)
		fmt.Fprintln(w, "  • 驗證三個元件的原生版本、資料與可用性；任何一步失敗就回復舊版本與舊資料並回報")
		fmt.Fprintln(w, "  • 升級期間中央停止接收與查詢事件")
		fmt.Fprintln(w, "  • 若這台 manager 已有主機 rsyslog reader（已啟用，或已停用但保留 queue）：升級會暫停共用的 rsyslog，")
		fmt.Fprintln(w, "    回復後可能重送最近的告警，造成重複事件；執行本指令即表示確認這個影響")
		fmt.Fprintln(w, "    若從未有 reader（只用 legacy container 的 <syslog_output>）：只做版本升級，不會動轉送設定")
		fmt.Fprintln(w, "  • 本指令不會遷移或變更轉送設定")
		fmt.Fprintln(w, "  • 登記表有版本為 (null) 的 agent、未完成的交易，或表外的版本組合時，在停機前就會被拒絕")
	}
}

// coordinatorRefusal is the plain-text line manager's apply playbook prints when the coordinator refused:
// its rescue tasks extract the bounded typed refusal (printable ASCII, no quotes or braces) and disclose it
// in an Ansible debug message. The refusal text ends at the closing quote of that message.
var coordinatorRefusal = regexp.MustCompile(`Wazuh coordinator refusal: ([^"\\\n]+)`)

// CoordinatorRefusals returns the typed reasons the coordinator refused with, in order and without repeats,
// so a failed run can say why: Ansible's own failure line only says "non-zero return code". It reads only the
// message the manager playbook itself discloses. The failed coordinator task's own output is not read: the
// playbook hides it (no_log), and a real refusal capture of the playbook carries nothing else to read.
func CoordinatorRefusals(output string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range coordinatorRefusal.FindAllStringSubmatch(clean(output), -1) {
		reason := strings.TrimSpace(m[1])
		if reason != "" && !seen[reason] {
			seen[reason] = true
			out = append(out, reason)
		}
	}
	return out
}
