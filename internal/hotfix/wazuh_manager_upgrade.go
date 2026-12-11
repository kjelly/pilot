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

	"github.com/kjelly/pilot/internal/ansible"
)

// WazuhManagerUpgradePlaybook is the apply playbook the subcommand runs. It is the ordinary manager
// playbook, not an internal entry point: the upgrade transaction, its gates and the stage cross-check are
// the playbook's, this command only supplies the authorization and the target.
const WazuhManagerUpgradePlaybook = "playbooks/apply/wazuh-manager-apply.yml"

// WazuhManagerUpgradeSpec is the verification spec the hotfix runs after the upgrade, and the rows of it that
// are the upgrade's own acceptance (the three containers running and the native-release / transaction /
// agent-version / daemon-health check). The other rows describe the whole role, not this upgrade, and some of
// them (C10, C11: the legacy forwarding block) are not something a version-only run touches.
const WazuhManagerUpgradeSpec = "docs/verification/wazuh-manager.md"

// WazuhManagerUpgradeVerifyRows returns the spec rows the hotfix requires to PASS on the manager.
func WazuhManagerUpgradeVerifyRows() []string { return []string{"C1", "C2", "C3", "C12"} }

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
	// UpgradeOnlyFromVar is the release this command observed and the operator confirmed (-e only, never
	// inventory). It makes the playbook run a version-only operation: the coordinator re-checks the release under
	// the host writer lock, and the play ends for the host right after it, so a manager that moved in between is
	// never given the ordinary tasks (which would also remove the legacy forwarding block).
	UpgradeOnlyFromVar = "wazuh_upgrade_only_from"
	// WriterResumeOwnerVar and ConfirmPreviousStoppedVar are the playbook's break-glass inputs. A vars file the
	// operator loads must not be able to turn this command into a writer takeover, so the command pins them to
	// "no resume" last.
	WriterResumeOwnerVar      = "wazuh_writer_resume_owner"
	ConfirmPreviousStoppedVar = "wazuh_confirm_previous_operation_stopped"
)

// ManagerUpgradeExtraVars is the whole fixed Ansible input of a manager upgrade, as `-e key=value` values.
// The only value that is not a constant is source: the release the command observed on the manager and the
// operator confirmed, which must be one the command lists as an upgrade source. An unlisted source is an error,
// so no caller can pass a value the command would otherwise have refused. Nothing the operator types can reach
// it.
func ManagerUpgradeExtraVars(source string) ([]string, error) {
	if !contains(wazuhManagerUpgradeSources, source) {
		return nil, fmt.Errorf("manager 的版本 %q 不是本指令支援的來源版本（只支援 %s → %s）", source, strings.Join(wazuhManagerUpgradeSources, "、"), WazuhManagerUpgradeTarget)
	}
	return []string{
		UpgradeAuthorizationVar + "=true",
		TargetReleaseVar + "=" + WazuhManagerUpgradeTarget,
		RsyslogAckVar + "=true",
		UpgradeOnlyFromVar + "=" + source,
		WriterResumeOwnerVar + "=",
		ConfirmPreviousStoppedVar + "=false",
	}, nil
}

// The outcomes the coordinator reports for a version-only run (wazuh-transaction.py, `--upgrade-only-from`).
const (
	// OutcomeUpgraded: this run performed the upgrade.
	OutcomeUpgraded = "upgraded"
	// OutcomeAlreadyTarget: the manager was already on the target when the coordinator looked under the writer
	// lock; nothing was changed (the upgrade was done by somebody else, or this is the rerun).
	OutcomeAlreadyTarget = "already-target"
	// OutcomePlannedUpgrade: the check-mode preview accepted the upgrade.
	OutcomePlannedUpgrade = "planned-upgrade"
)

// CentralOutcome is what the playbook's marker reports: the coordinator's outcome, the release it found under
// the writer lock and the release it moved (or would move) to.
type CentralOutcome struct {
	Outcome string
	Source  string
	Target  string
}

// centralOutcomeMarker is the line wazuh-manager-apply.yml's "Disclose the version-only outcome for the hotfix"
// task prints (versions only). The outcome is lowercase words and hyphens, the releases exact 4.14.x.
var centralOutcomeMarker = regexp.MustCompile(`(?m)PILOT_WAZUH_CENTRAL outcome=([a-z][a-z-]*) source=(4\.14\.(?:0|[1-9][0-9]*)) target=(4\.14\.(?:0|[1-9][0-9]*))(?:["'\s]|$)`)

// maskedOutputError is the refusal for something Ansible displayed that holds the placeholder: what it was, that its
// versions and outcome are not the real ones, why, and what to do. Nothing of the text is echoed (a masked value is
// partly real, and a version read out of it would be a guess).
func maskedOutputError(what string) error {
	return fmt.Errorf("%s含有 %s，其中的版本或結果不是真實的，不當作讀到的值（%s）；%s", what, ansible.MaskPlaceholder, ansible.MaskedDisplayCause, ansible.MaskedRemedy)
}

// ParseCentralOutcome reads the version-only marker out of a playbook run's output. It fails closed: no marker,
// an outcome the coordinator does not define, or two different reports (a run that handled more than one host)
// are errors, never a guess; a run that exited 0 without the marker did not run the version-only path.
func ParseCentralOutcome(output string) (CentralOutcome, error) {
	text := clean(output)
	if markerLineMasked(text, "PILOT_WAZUH_CENTRAL", " source=", " target=") {
		return CentralOutcome{}, maskedOutputError("PILOT_WAZUH_CENTRAL 的回報行（outcome、source、target）")
	}
	var found []CentralOutcome
	for _, m := range centralOutcomeMarker.FindAllStringSubmatch(text, -1) {
		report := CentralOutcome{Outcome: m[1], Source: m[2], Target: m[3]}
		switch report.Outcome {
		case OutcomeUpgraded, OutcomeAlreadyTarget, OutcomePlannedUpgrade:
		default:
			return CentralOutcome{}, fmt.Errorf("coordinator 回報了未定義的 outcome %q", report.Outcome)
		}
		if len(found) > 0 && found[0] != report {
			return CentralOutcome{}, fmt.Errorf("playbook 輸出了不同的 coordinator 回報（%+v 與 %+v），無法判定", found[0], report)
		}
		found = append(found, report)
	}
	if len(found) == 0 {
		return CentralOutcome{}, fmt.Errorf("playbook 的輸出沒有 version-only 的 coordinator 回報（PILOT_WAZUH_CENTRAL）：沒有走到 version-only 的路徑，不當作成功")
	}
	return found[0], nil
}

var managerReleasePattern = regexp.MustCompile(`^4\.14\.(0|[1-9][0-9]*)$`)

// ParseManagerVersion reads the output of `pilot-wazuh-transaction manager-version`, the coordinator's
// read-only observation of the manager's native release, and refuses anything that is not exactly one
// stable 4.14.x release.
func ParseManagerVersion(stdout string) (string, error) {
	if ansible.Masked(stdout) {
		return "", maskedOutputError("manager-version 的輸出")
	}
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
// whether the host has a rsyslog reader or a same-host pilot-promtail (kjelly/pilot#559): that is known only
// to the coordinator, so the consequence is stated for both cases and the command itself never touches
// forwarding.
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
		fmt.Fprintln(w, "  • 驗證三個元件的原生版本、資料與可用性；任何一步失敗就嘗試回復舊版本與舊資料並回報")
		fmt.Fprintln(w, "    回復本身也可能失敗（journal 與 host writer 保留，manager 可能停在升級中途）：指令只在 coordinator 回報已回復時才說已回復，")
		fmt.Fprintln(w, "    否則指向 runbook 的 break-glass 程序，不要直接重跑")
		fmt.Fprintln(w, "  • 升級期間中央停止接收與查詢事件")
		fmt.Fprintln(w, "  • 若這台 manager 已有主機 rsyslog reader（已啟用，或已停用但保留 queue）：升級會暫停共用的 rsyslog，")
		fmt.Fprintln(w, "    回復後可能重送最近的告警，造成重複事件；執行本指令即表示確認這個影響")
		fmt.Fprintln(w, "    若從未有 reader（只用 legacy container 的 <syslog_output>）：只做版本升級，不會動轉送設定")
		fmt.Fprintln(w, "  • 本指令不會遷移或變更轉送設定")
		fmt.Fprintln(w, "  • 若同一台主機有 log-shipping 的 pilot-promtail 容器（唯讀掛載 Wazuh 的 logs）：套用時先停止它再停止 manager 的三個容器，")
		fmt.Fprintln(w, "    並在升級完成、失敗回復或之後的回復處理結束時重新啟動同一個容器；這段期間它不讀取 Wazuh alerts")
		fmt.Fprintln(w, "    （重啟後是否補讀停止期間寫入的 alerts、Loki 是否完整收到、追趕時是否回 429 尚未驗證）；升級期間不要對這台執行 log-shipping 的 pilot deploy")
		fmt.Fprintln(w, "  • 登記表有版本為 (null) 的 agent、未完成的交易，或表外的版本組合時，在停機前就會被拒絕")
	}
}

// coordinatorRefusal is the plain-text line manager's apply playbook prints when the coordinator refused:
// its rescue tasks extract the bounded typed refusal (printable ASCII, no quotes or braces) and disclose it
// in an Ansible debug message. The refusal text ends at the closing quote of that message.
var coordinatorRefusal = regexp.MustCompile(`Wazuh coordinator refusal: ([^"\\\n]+)`)

// The two things a failed apply's typed refusal can SAY about what became of the stack, as the coordinator words them
// (playbooks/apply/files/wazuh-transaction.py, Central.execute; internal/spec TestRegression_WazuhManagerUpgradeApplyFailureTextsAgree
// keeps the three in step). The refusal text is the only evidence a failed apply leaves on the controller: ansible-playbook's own
// failure line says nothing about it, so nothing is claimed that these words do not.
const (
	// CoordinatorRecoveredText is the end of a failed upgrade the coordinator rolled back and then verified.
	CoordinatorRecoveredText = "previous images, data and availability recovered"
	// CoordinatorRecoveryFailedText is the end of a failed upgrade whose rollback failed too: journal and host writer stay.
	CoordinatorRecoveryFailedText = "AND recovery failed"
)

// ApplyRecovery is what the typed refusals of a failed apply prove about the stack.
type ApplyRecovery int

const (
	// RecoveryUnproven: no refusal says the stack was recovered or that recovery failed (an early refusal that changed nothing,
	// an interrupted run, a refusal that could not be read). Whether anything was changed is not known from the output.
	RecoveryUnproven ApplyRecovery = iota
	// RecoveryProven: the coordinator reports the old images, data and availability recovered, and nothing worse.
	RecoveryProven
	// RecoveryFailed: the coordinator reports that the upgrade failed AND its recovery failed (journal retained).
	RecoveryFailed
)

// ClassifyApplyRecovery reads what a failed apply's coordinator refusals (CoordinatorRefusals) say about recovery. Failure wins:
// a chain that names both (a recovered inner reason under a failed recovery) is a failed recovery, never a recovered stack.
func ClassifyApplyRecovery(reasons []string) ApplyRecovery {
	result := RecoveryUnproven
	for _, reason := range reasons {
		if strings.Contains(reason, CoordinatorRecoveryFailedText) {
			return RecoveryFailed
		}
		if strings.Contains(reason, CoordinatorRecoveredText) {
			result = RecoveryProven
		}
	}
	return result
}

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
