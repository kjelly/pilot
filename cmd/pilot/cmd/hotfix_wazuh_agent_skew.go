package cmd

import (
	"context"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/hotfix"
)

var (
	hotfixSkewDirFlag         string
	hotfixSkewInventoryFlag   string
	hotfixSkewTimeoutFlag     string
	hotfixSkewForceFlag       bool
	hotfixSkewPreviewOnlyFlag bool

	// hotfixStdinIsTerminal is the TTY probe, swapped by tests.
	hotfixStdinIsTerminal = func() bool { return deployStdinIsTerminal() }
)

var hotfixWazuhAgentSkewCmd = &cobra.Command{
	Use:   "wazuh-agent-skew",
	Short: "移除版本比 Wazuh manager 新的 agent，之後可用 pilot deploy 重新安裝",
	Long: `wazuh-fim-apply 對「agent 版本高於 manager」一律拒絕、沒有降級路徑，那些主機因此
無法再用 pilot deploy 重新安裝。這個子指令把它們整理回「沒有 agent」：

  1. 唯讀偵測：讀 manager 的原生版本 M，與每台 wazuh-fim 主機實際安裝的 agent 版本比較。
  2. 印出計畫（只有版本比 M 新的主機會被動）並確認。
  3. 先重新偵測，並在變更任何主機之前做完所有拒絕判斷（stage 確認與環境 group、manager 的
     登記表、你確認過的主機清單）。
  4. 逐台：停 agent → 在 manager 依記錄的 ID 與名稱取消登記 → 解除 pilot 加的 hold／
     versionlock → 移除 client.keys → 卸載套件 → 清除套件遺留的 audit plugin。每一步冪等，
     卸載是最後一個會讓主機「看起來沒事」的步驟，所以某一步失敗後重跑即可接續；controller
     被殺掉後殘留的 writer marker、卸載動作本身被殺掉，要先依 runbook 手動處理。

M 讀不到、版本無法判定、有進行中的 Wazuh 交易等任何無法確定的情況，整次在變更之前
拒絕，不做部分移除。版本相容或沒裝 agent 的主機完全不動。上一次移除在卸載之後才失敗，
留下的只剩還在跑的 audit plugin 時，那台主機也會列在計畫裡（「清除遺留的 audit plugin」）。

完成後用 pilot deploy 重新安裝（版本取 wazuh_version，未設定時為 M）。`,
	Args: cobra.NoArgs,
	RunE: runHotfixWazuhAgentSkew,
}

func init() {
	f := hotfixWazuhAgentSkewCmd.Flags()
	f.StringVar(&hotfixSkewDirFlag, "dir", ".", "workspace directory containing inventory.yml and hosts.yml (default: current directory)")
	f.StringVarP(&hotfixSkewInventoryFlag, "inventory", "i", "inventory.yml", "預先填入的 inventory 路徑(仍會再問一次，可直接按 Enter 採用)")
	f.StringVar(&hotfixSkewTimeoutFlag, "timeout", "30m", "每次 ansible-playbook 呼叫(偵測、套用，各自獨立計時)的逾時上限，Go duration 格式(例如 45m、1h30m)")
	f.BoolVar(&hotfixSkewForceFlag, "force", false, "不顯示互動提示：各欄位採用預設值，偵測到需要移除的主機時略過確認直接套用")
	f.BoolVar(&hotfixSkewPreviewOnlyFlag, "preview-only", false, "不顯示互動提示：各欄位採用預設值，只做唯讀偵測並印出計畫，不變更任何東西")
	f.StringVar(&limitFlag, "limit", "", "只偵測與處理這些 agent 主機(或 Ansible 的主機樣式)；manager 一律會被讀取")
	f.StringVar(&stageFlag, "stage", "", "直接指定 stage(sandbox、staging、prod)，不再詢問；在指令列指定 staging/prod 即視為確認；--force 沒帶 --stage 時一律是 sandbox")
	f.StringVar(&stagingAttestedHoursFlag, "staging-attested-within-hours", "", "--stage prod 必填：上次 staging 驗證距今幾小時(0-168)")
	hotfixCmd.AddCommand(hotfixWazuhAgentSkewCmd)
}

// hotfixSkewOutputEnv pins the default stdout callback, JSON result payloads and no colour for every
// ansible-playbook run of this command (see runHotfixWazuhAgentSkew).
var hotfixSkewOutputEnv = []string{
	"ANSIBLE_STDOUT_CALLBACK=default",
	"ANSIBLE_CALLBACK_RESULT_FORMAT=json",
	"ANSIBLE_NOCOLOR=1",
	"ANSIBLE_FORCE_COLOR=0",
}

func runHotfixWazuhAgentSkew(cmd *cobra.Command, _ []string) error {
	if hotfixSkewForceFlag && hotfixSkewPreviewOnlyFlag {
		return fmt.Errorf("--force 不能與 --preview-only 同時使用")
	}
	if err := validateStageFlags(stageFlag, stagingAttestedHoursFlag); err != nil {
		return err
	}
	if err := validateLimitFlag(limitFlag); err != nil {
		return err
	}
	timeout, err := parseDeployTimeout(hotfixSkewTimeoutFlag)
	if err != nil {
		return err
	}
	// Same defaults driver as deploy --force/--preview-only, installed before the TTY gate so
	// CI and cron can run it.
	if hotfixSkewForceFlag || hotfixSkewPreviewOnlyFlag {
		old := activePromptAutomation
		activePromptAutomation = &promptAutomation{useDefaults: true, forceApply: hotfixSkewForceFlag, previewOnly: hotfixSkewPreviewOnlyFlag}
		defer func() { activePromptAutomation = old }()
	}
	if !promptWorkflowAllowsNonTTY(hotfixStdinIsTerminal()) {
		return fmt.Errorf("pilot hotfix wazuh-agent-skew 需要互動式終端機(TTY)才能問問題；非互動場景請加 --preview-only(只印計畫)或 --force(採用預設值並直接套用)")
	}
	runtime, err := prepareDeployAnsibleRuntime(resolvePilotDataDir())
	if err != nil {
		return err
	}
	ctx := withDeployAnsibleRuntime(cmd.Context(), runtime)
	out := cmd.OutOrStdout()

	runner := ansible.NewRunner()
	runner.Timeout = timeout
	// Pin the output format every reader of this command was written against (ParseObservation, ParseResults,
	// Refusals, FailureSummary, RefusedBeforeRemovalPlay read the default stdout callback with JSON result
	// payloads). The runner inherits the operator's environment, and environment variables outrank ansible.cfg;
	// exec keeps the LAST value of a repeated variable, so these win over a shell that selected json, minimal or
	// oneline (precedent: internal/accessgrants driftProbeEnv). One runner serves the observe and the apply run.
	runner.Env = append(append([]string{}, runtime.Env...), hotfixSkewOutputEnv...)
	runner.LogPath = runtime.LogPath
	runner.StderrWriter = cmd.ErrOrStderr()

	fmt.Fprintln(out, "═══ pilot hotfix wazuh-agent-skew — 移除版本比 manager 新的 Wazuh agent ═══")
	fmt.Fprintln(out)

	// Workspace-relative, not pre-joined with --dir (see runDeployInteractive).
	invInput, err := runTextPrompt(promptInventory, "Inventory 檔路徑", hotfixSkewInventoryFlag, func(path string) error {
		return validateFileExists(workspacePath(hotfixSkewDirFlag, path))
	})
	if err != nil {
		return abortOrErr(err)
	}
	inv := workspacePath(hotfixSkewDirFlag, invInput)
	if regenerated, genErr := autoRegenerateInventoryFromHosts(cmd.ErrOrStderr(), inv); genErr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "警告：自動重新產生 inventory.yml 失敗（沿用現有檔案）：%v\n", genErr)
	} else if regenerated {
		fmt.Fprintf(out, "已從 hosts.yml 自動重新產生 %s\n", inv)
	}
	snapshot, err := loadDeployInventorySnapshot(ctx, inv)
	if err != nil {
		return err
	}
	if err := checkHotfixSkewInventory(snapshot); err != nil {
		return err
	}

	vault, err := promptVault(out, inv, "")
	if err != nil {
		return abortOrErr(err)
	}
	vault.AskBecomePass = promptBecome()
	if vault.AskVaultPass || vault.AskBecomePass {
		runner.Stdin = cmd.InOrStdin()
	}

	fmt.Fprintln(out, "→ 唯讀偵測：讀 manager 版本與每台 agent 主機實際安裝的版本…")
	plan, err := hotfixSkewObserve(ctx, runner, inv, vault)
	if err != nil {
		return err
	}
	fmt.Fprintln(out)
	plan.RenderPlan(out)
	fmt.Fprintln(out)
	actionable := plan.ActionableHosts()
	if len(actionable) == 0 {
		fmt.Fprintln(out, "✅ 沒有任何 agent 比 manager 新，也沒有需要清除的遺留 audit plugin，什麼都不需要做。")
		return nil
	}
	skewed, residue := plan.SkewedHosts(), plan.ResidueHosts()
	if hotfixSkewPreviewOnlyFlag {
		fmt.Fprintf(out, "✅ --preview-only：偵測完成，%d 台主機需要處理（移除 agent %d 台、清除遺留 audit plugin %d 台），沒有變更任何東西。\n", len(actionable), len(skewed), len(residue))
		return nil
	}

	decision, err := promptStageDecision(out, "hotfix wazuh-agent-skew")
	if err != nil {
		return abortOrErr(err)
	}
	if !runConfirmPrompt(promptExecutionConfirmApply, hotfixSkewConfirmText(len(skewed), len(residue)), false) {
		fmt.Fprintln(out, "已取消，沒有變更任何東西。")
		return nil
	}

	fmt.Fprintln(out, "→ 套用（先重新偵測，再逐台處理；每台在動它之前，都會再比對一次它還是不是你確認過的狀態）…")
	apply, results, err := hotfixSkewApply(ctx, runner, out, inv, vault, decision, plan)
	if err != nil {
		return err
	}
	summary := hotfix.Summarize(plan, apply, results)
	fmt.Fprintln(out)
	summary.Render(out)
	// Success is only what the run reported AND only when it is the state the operator confirmed (issue #522).
	if len(summary.Mismatched) > 0 {
		return fmt.Errorf("hotfix 的結果與你確認過的計畫不符，不當作成功：%v；重新執行同一個指令，會重新偵測並請你確認新的計畫（每一步冪等，已處理完的主機不會再動）", summary.Mismatched)
	}
	if len(summary.Incomplete) > 0 {
		return fmt.Errorf("hotfix 沒有完成：%v 沒有回報處理完成", summary.Incomplete)
	}
	if len(summary.Removed) > 0 || len(summary.Cleaned) > 0 {
		fmt.Fprintln(out, "\n接著用 pilot deploy 單一元件 wazuh-fim 重新安裝，版本取 wazuh_version（未設定時為 manager 的版本）。")
	}
	return nil
}

// hotfixSkewConfirmText is the question the operator answers (default No) for what the plan lists.
func hotfixSkewConfirmText(skewed, residue int) string {
	switch {
	case residue == 0:
		return fmt.Sprintf("要移除上面 %d 台主機的 Wazuh agent 嗎？（不可復原：套件會被卸載、manager 的登記會被刪除）", skewed)
	case skewed == 0:
		return fmt.Sprintf("要清除上面 %d 台主機遺留的 audit plugin 嗎？（這些主機的 agent 套件已經不在，只會重啟 auditd）", residue)
	}
	return fmt.Sprintf("要處理上面 %d 台主機嗎？（移除 %d 台的 Wazuh agent，不可復原：套件會被卸載、manager 的登記會被刪除；另清除 %d 台遺留的 audit plugin）", skewed+residue, skewed, residue)
}

// checkHotfixSkewInventory refuses early, with a plain message, an inventory the
// playbook would refuse anyway: the hotfix compares against exactly one manager.
func checkHotfixSkewInventory(snapshot deployInventorySnapshot) error {
	if n := len(snapshot.Groups["wazuh-manager"]); n != 1 {
		return fmt.Errorf("inventory 的 wazuh-manager group 必須恰好有一台主機（目前 %d 台）：hotfix 不會猜要跟哪個 manager 比較", n)
	}
	if len(snapshot.Groups["wazuh-fim"]) == 0 {
		return fmt.Errorf("inventory 的 wazuh-fim group 沒有任何主機，沒有 agent 可以偵測")
	}
	return nil
}

// hotfixSkewArgs is the argv of one ansible-playbook run of the skew playbook.
//
// The operator's vars file (-e @file, the vault) is still loaded, but it comes FIRST: Ansible gives the last -e the
// highest precedence, so pilot's own values, placed after it, win over anything the file sets: the stage and its
// confirmations, the observation mode, and above all the confirmed plan the apply run is bound to (issue #522; the
// same order as hotfixManagerUpgradeArgs). ansibleExtraVarArgs, which `pilot deploy` uses, puts the file last
// because there the file may legitimately override a value; here a vars file that could replace the confirmed plan,
// or set `stage: sandbox` for a host in `prod`, would defeat the confirmation. Refs #494 for the same defect in
// pilot deploy, which this change does not touch.
func hotfixSkewArgs(inv string, extra []string, vault vaultInput) []string {
	args := []string{hotfix.WazuhSkewPlaybook, "-i", inv}
	if limitFlag != "" {
		args = append(args, "--limit", limitFlag)
	}
	args = append(args, vault.args()...)
	for _, value := range extra {
		args = append(args, "-e", value)
	}
	return append(args, vault.becomeArgs()...)
}

// runHotfixSkewPlaybook runs the playbook and treats a non-zero exit as failure:
// ansible.Runner returns a nil error for a failed playbook, the failure is only in
// Result.ExitCode (AGENTS.md §5.8).
func runHotfixSkewPlaybook(ctx context.Context, runner *ansible.Runner, args []string) (*ansible.Result, error) {
	res, err := runner.Run(ctx, args...)
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		return res, fmt.Errorf("ansible-playbook 結束碼 %d：在逐台變更開始之前的失敗代表整次拒絕、沒有變更任何東西；若是逐台變更中途失敗，重跑同一個指令即可接續（每一步冪等；若主機已卸載 agent，重跑會把它列為「清除遺留的 audit plugin」；但若期間 manager 被升版、使該 agent 變成相容，重跑不會接續，見 runbook 的「剩餘時間窗」）；被殺掉的 run 殘留的 writer marker 或卸載到一半的套件，先依 runbook 處理", res.ExitCode)
	}
	return res, nil
}

func hotfixSkewObserve(ctx context.Context, runner *ansible.Runner, inv string, vault vaultInput) (hotfix.Observation, error) {
	res, err := runHotfixSkewPlaybook(ctx, runner, hotfixSkewArgs(inv, []string{hotfix.ObserveModeVar}, vault))
	if err != nil {
		return hotfix.Observation{}, hotfixSkewFailure(res, err)
	}
	obs, err := hotfix.ParseObservation(res.Stdout)
	if err != nil {
		return hotfix.Observation{}, fmt.Errorf("無法判讀偵測結果，整次拒絕、沒有變更任何東西：%w", err)
	}
	return obs, nil
}

// hotfixSkewApplyExtraVars is the extra vars of the apply run, in the order they are handed to ansible-playbook
// after the operator's vars file: the stage and its confirmations, the hosts the operator confirmed, and the
// confirmed plan. It is one function so the test that reads back what real Ansible resolves uses the production list.
func hotfixSkewApplyExtraVars(decision stageDecision, plan hotfix.Observation) ([]string, error) {
	hostsVar, err := hotfix.ConfirmedHostsExtraVar(plan.ActionableHosts())
	if err != nil {
		return nil, err
	}
	confirmed, err := plan.ConfirmedPlan()
	if err != nil {
		return nil, fmt.Errorf("無法把你確認過的計畫綁到套用上，整次拒絕、沒有變更任何東西：%w", err)
	}
	planVar, err := hotfix.ConfirmedPlanExtraVar(confirmed)
	if err != nil {
		return nil, err
	}
	extra := append([]string{"stage=" + decision.Stage}, decision.ConfirmVars...)
	return append(extra, hostsVar, planVar), nil
}

// hotfixSkewApply runs the apply play. It binds the run to the plan the operator confirmed, twice over: the hosts
// that may be changed (a host that became actionable after the plan was shown refuses the run before anything is
// changed) and the STATE each was confirmed in (the manager's release, and per host its kind, installed version
// and enrollment): the playbook hands that to the helper, which compares it with what it finds under the writer
// claim before it stops, deregisters or removes anything (issue #522).
func hotfixSkewApply(ctx context.Context, runner *ansible.Runner, out io.Writer, inv string, vault vaultInput, decision stageDecision, plan hotfix.Observation) (hotfix.Observation, []hotfix.Result, error) {
	extra, err := hotfixSkewApplyExtraVars(decision, plan)
	if err != nil {
		return hotfix.Observation{}, nil, err
	}
	applyRunner := *runner
	applyRunner.StdoutWriter = out
	res, err := runHotfixSkewPlaybook(ctx, &applyRunner, hotfixSkewArgs(inv, extra, vault))
	if err != nil {
		return hotfix.Observation{}, nil, hotfixSkewFailure(res, err)
	}
	obs, err := hotfix.ParseObservation(res.Stdout)
	if err != nil {
		return hotfix.Observation{}, nil, fmt.Errorf("套用結束了，但無法判讀它的回報，不當作成功：%w", err)
	}
	results, err := hotfix.ParseResults(res.Stdout)
	if err != nil {
		return hotfix.Observation{}, nil, fmt.Errorf("套用結束了，但無法判讀它的回報，不當作成功：%w", err)
	}
	return obs, results, nil
}

func hotfixSkewFailure(res *ansible.Result, err error) error {
	if res == nil {
		return err
	}
	output := res.Stdout + "\n" + res.Stderr
	reasons := ""
	for _, reason := range hotfix.Refusals(output) {
		reasons += "原因：" + reason + "\n"
	}
	if hotfix.ConfirmedStateChanged(output) {
		reasons += hotfixSkewStateChangedHint(hotfix.RefusedBeforeRemovalPlay(res.Stdout))
	}
	return fmt.Errorf("%w\n%s%s", err, reasons, ansible.FailureSummary(output))
}

// hotfixSkewStateChangedHint says what a "the state changed after you confirmed" refusal left behind. Only when the
// output PROVES the refusal came from the read-only play (provenUntouched: hotfix.RefusedBeforeRemovalPlay, the
// pinned default format showing just that play and its recap) is the operator told nothing was touched. In every
// other case, including output nobody can read (another callback, empty, truncated, masked), a host may have been
// changed: a refusal of the play that changes hosts can come after the agent was stopped and disabled, and even
// deregistered on the manager (the manager's release is re-read after the deregistration, right before the
// removal). If the manager was upgraded in the meantime the agent can now be compatible, and a rerun then has
// nothing to do: the host stays stopped and deregistered until `pilot deploy` enrolls it again (runbook,
// "剩餘時間窗"). The zero value is the conservative text.
func hotfixSkewStateChangedHint(provenUntouched bool) string {
	if provenUntouched {
		return "這是「確認計畫之後狀態改變了」的拒絕，發生在逐台變更開始之前：沒有任何主機被動到。重新執行同一個指令，會重新偵測並請你確認新的計畫。\n"
	}
	return "這是「確認計畫之後狀態改變了」的拒絕，發生在逐台變更的階段：已經處理完的主機維持完成，後面的主機不會再處理。" +
		"請不要假設被拒絕的那台沒有被動到：它可能已經被停止並停用 agent，甚至已經在 manager 取消登記（套件仍在；若是 manager 在取消登記之後被升版，這就是結果）。" +
		"重新執行同一個指令，會重新偵測並請你確認新的計畫；它仍比 manager 新時，會接續處理。" +
		"但如果 manager 升版後它已經相容，重跑只會回報沒有事情要做，不會接續：該主機會維持停止、已取消登記，" +
		"要執行 `pilot deploy --component wazuh-fim --limit <主機>` 重新納管（見 docs/runbooks/hotfix-wazuh-agent-skew.md 的「剩餘時間窗」一節）。\n"
}
