package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/delivery"
	"github.com/kjelly/pilot/internal/hotfix"
	"github.com/kjelly/pilot/internal/store"
	"github.com/kjelly/pilot/internal/tools"
)

var (
	hotfixMgrUpDirFlag         string
	hotfixMgrUpInventoryFlag   string
	hotfixMgrUpTimeoutFlag     string
	hotfixMgrUpForceFlag       bool
	hotfixMgrUpPreviewOnlyFlag bool
)

// hotfixMgrUpDefaultTimeout is the default --timeout, the ceiling of each Ansible call (observation, preview and
// apply are timed separately). It is deliberately generous: the observation and the preview take seconds, and
// the apply took about 7 minutes on a vm-target whose manager held about 8.7 GiB of Docker volumes (cold backup
// and image switch included), but a production manager holds much more and the backup time grows with the data.
// A timeout kills ansible-playbook and leaves the coordinator's transaction half done (recovering it needs the
// break-glass procedure), so the ceiling errs on the side of too long.
//
// 3h is derived, not picked (kjelly/pilot#579): the coordinator's health wait (HEALTH_CEILING_SECONDS, 3600 s in
// wazuh-transaction.py) can run twice inside the one apply call, once after the switch and once after the rollback
// that follows a failed switch, so 2 x 3600 s, plus about 490 s for everything else on the small data set of the #576
// drills (2890 s for two full 1200 s waits there), is 7690 s, already past the 2h (7200 s) this was before. 3h leaves
// 3110 s on top of that for the cold backup, image load and restore of a production-size manager, and for the one probe
// and one sample a wait may run past its deadline. internal/spec TestRegression_HealthWaitCeilingFitsTheHotfixTimeouts
// locks this relation to the coordinator's constant.
const hotfixMgrUpDefaultTimeout = "3h"

// hotfixManagerVersionCommand is the coordinator's read-only observation of the manager's native release:
// it takes a shared lock, refuses while a Wazuh transaction is unfinished, and creates nothing. The path is
// where wazuh-manager-apply.yml installs the coordinator (kept equal by internal/spec
// TestRegression_WazuhManagerUpgradeTransitionsAgree).
const hotfixManagerVersionCommand = hotfix.CoordinatorInstallPath + " manager-version"

var hotfixWazuhManagerUpgradeCmd = &cobra.Command{
	Use:   "wazuh-manager-upgrade",
	Short: "把 Wazuh manager（中央 stack）受控升級到 4.14.11（#476 的根因修正）",
	Long: `Wazuh authd 在 4.14.1–4.14.8 並行註冊多個 agent 時會把 wazuh-db 的 agent 資料列插錯對象，
4.14.9 起上游已修正。這個子指令把 manager 從 4.14.1 受控升級到 4.14.11：

  1. 唯讀偵測：讀 manager 目前的原生版本；已是 4.14.11 就什麼都不做，不是 4.14.1 就整次拒絕。
  2. 預覽：對 wazuh-manager-apply.yml 以 --check --diff 跑一次，由 coordinator 做它在預覽階段的判斷
     （轉換表、登記表、reader 資格、容量、Compose 版本一致性），不改動任何東西；canary、image 下載與
     provenance 檢查、停機之後的步驟要到套用時才執行，仍可能失敗（失敗時 coordinator 會嘗試回復）。
  3. 確認（預設 No）後才套用 coordinator 的升級交易：停止三個容器、冷備份、只換 image、驗證；
     失敗時 coordinator 會嘗試回復舊版本與舊資料。回復本身也可能失敗（journal 與 host writer 保留，manager 可能停在
     升級中途）：指令只在 coordinator 回報「已回復」時才這樣說；回報回復失敗時，輸出會逐項列出外層訊息與內層原因，
     並指向 runbook §5，不要直接重跑。
  4. 驗收：套用後再讀一次 manager 的原生版本，必須是 4.14.11；再跑 docs/verification/wazuh-manager.md 的
     C1、C2、C3、C12，全部通過；最後以相同的參數再套用一次，必須 changed=0 且 coordinator 回報 already-target
     （這次重跑只走 version-only 路徑，不會移除舊版遺留的轉送設定區塊）。任何一項沒過都不算完成，也不會自動回復。

升級的版本比對在 coordinator 的 writer lock 之內重做一次：偵測、預覽與套用之間 manager 的版本若變了
（例如別的執行已完成升級），coordinator 在任何變更之前以 typed 拒絕或 already-target 結束，不會對另一個版本升級。
從 stage 決定之後起，每次執行（含被拒絕、取消與失敗的）都在 pilot 的執行紀錄（history.db）留下一筆，只含版本與結果，不含 vars 檔的值；stage 提示被拒絕或取消、或更早的失敗不留紀錄。

目標版本、單次升級授權（wazuh_upgrade）、rsyslog 重送確認（wazuh_ack_rsyslog_downtime_and_replay）
與 stage 決定都由 pilot 固定帶入，沒有任何旗標或答案可以改變。操作者的 vars 檔（--force 會自動採用
<inventory 目錄>/.vault/main.yaml）仍會被載入，但 pilot 固定的值排在最後、優先序最高：vars 檔裡同名的
變數（不同的 wazuh_docker_version、wazuh_upgrade、stage、confirm_*）改不了它們；-e 的優先序也高於
inventory 的 group_vars／host_vars。執行本指令即表示確認升級期間停機、以及（manager 已有主機 rsyslog
reader 時）共用 rsyslog 停機與可能重送造成的重複事件。本指令不會遷移或變更轉送設定。

--timeout（預設 3h）是每次 ansible 呼叫（偵測、預覽、套用各自計時）的上限，不是預期時間：vm-target 上的升級約 7 分鐘
（manager 約 8.7 GiB 的 docker volume，含冷備份與換 image），正式環境的資料量大得多，備份時間隨資料量成長。套用這一次呼叫裡，
coordinator 等 stack 恢復健康最多等兩次（切換後、回復後），每次最長 1 小時（只要 indexer 的 shard 還在有進展才會等那麼久；沒有進展
20 分鐘就放棄），所以預設是這兩次的上限加上其餘步驟與餘裕。逾時會讓
ansible-playbook 被殺、把 coordinator 留在交易中途（要用 break-glass 回復），所以寧可上限寬鬆；偵測與預覽本來就只要幾秒。

前置條件不成立（登記表有版本為 (null) 的 agent、有未完成的交易、版本組合不在 coordinator 的轉換表）
一律在停機前拒絕、不改動任何東西。inventory 的 wazuh-manager group 必須恰好一台主機。

升級完成後，用設定變更把 wazuh_docker_version: "4.14.11" 補進 manager group 的 inventory，否則之後的
一般部署會因降級保護在 wazuh-manager 被拒。`,
	Args: cobra.NoArgs,
	RunE: runHotfixWazuhManagerUpgrade,
}

func init() {
	f := hotfixWazuhManagerUpgradeCmd.Flags()
	f.StringVar(&hotfixMgrUpDirFlag, "dir", ".", "workspace directory containing inventory.yml and hosts.yml (default: current directory)")
	f.StringVarP(&hotfixMgrUpInventoryFlag, "inventory", "i", "inventory.yml", "預先填入的 inventory 路徑(仍會再問一次，可直接按 Enter 採用)")
	f.StringVar(&hotfixMgrUpTimeoutFlag, "timeout", hotfixMgrUpDefaultTimeout, "每次 ansible 呼叫(偵測、預覽、套用，各自獨立計時)的逾時上限，Go duration 格式(例如 45m、3h)；這是上限，不是預期時間：vm-target 上的升級約 7 分鐘，正式環境資料量更大、備份時間隨資料量成長，逾時會讓 ansible-playbook 被殺、把 coordinator 留在交易中途(需要 break-glass 回復)，所以預設寧可寬鬆")
	f.BoolVar(&hotfixMgrUpForceFlag, "force", false, "不顯示互動提示：各欄位採用預設值，偵測到可升級時略過確認直接套用（即表示確認停機與重送的影響）")
	f.BoolVar(&hotfixMgrUpPreviewOnlyFlag, "preview-only", false, "不顯示互動提示：各欄位採用預設值，只做偵測與預覽（--check --diff），不變更任何東西")
	f.StringVar(&limitFlag, "limit", "", "限定可處理的主機範圍；必須選中 inventory 唯一的 wazuh-manager 主機，否則拒絕")
	f.StringVar(&stageFlag, "stage", "", "直接指定 stage(sandbox、staging、prod)，不再詢問；在指令列指定 staging/prod 即視為確認；--force 沒帶 --stage 時一律是 sandbox")
	f.StringVar(&stagingAttestedHoursFlag, "staging-attested-within-hours", "", "--stage prod 必填：上次 staging 驗證距今幾小時(0-168)")
	hotfixCmd.AddCommand(hotfixWazuhManagerUpgradeCmd)
}

func runHotfixWazuhManagerUpgrade(cmd *cobra.Command, _ []string) error {
	if hotfixMgrUpForceFlag && hotfixMgrUpPreviewOnlyFlag {
		return fmt.Errorf("--force 不能與 --preview-only 同時使用")
	}
	if err := validateStageFlags(stageFlag, stagingAttestedHoursFlag); err != nil {
		return err
	}
	if err := validateLimitFlag(limitFlag); err != nil {
		return err
	}
	timeout, err := parseDeployTimeout(hotfixMgrUpTimeoutFlag)
	if err != nil {
		return err
	}
	// Same defaults driver as deploy --force/--preview-only, installed before the TTY gate so CI and cron can run it.
	if hotfixMgrUpForceFlag || hotfixMgrUpPreviewOnlyFlag {
		old := activePromptAutomation
		activePromptAutomation = &promptAutomation{useDefaults: true, forceApply: hotfixMgrUpForceFlag, previewOnly: hotfixMgrUpPreviewOnlyFlag}
		defer func() { activePromptAutomation = old }()
	}
	if !promptWorkflowAllowsNonTTY(hotfixStdinIsTerminal()) {
		return fmt.Errorf("pilot hotfix wazuh-manager-upgrade 需要互動式終端機(TTY)才能問問題；非互動場景請加 --preview-only(只偵測與預覽)或 --force(採用預設值並直接套用)")
	}
	runtime, err := prepareDeployAnsibleRuntime(resolvePilotDataDir())
	if err != nil {
		return err
	}
	ctx := withDeployAnsibleRuntime(cmd.Context(), runtime)
	out := cmd.OutOrStdout()

	runner := ansible.NewRunner()
	runner.Timeout = timeout
	runner.Env = append(append([]string{}, runtime.Env...), "ANSIBLE_NOCOLOR=1")
	runner.LogPath = runtime.LogPath
	runner.StderrWriter = cmd.ErrOrStderr()

	fmt.Fprintln(out, "═══ pilot hotfix wazuh-manager-upgrade — Wazuh manager 受控升級到 "+hotfix.WazuhManagerUpgradeTarget+" ═══")
	fmt.Fprintln(out)

	// Workspace-relative, not pre-joined with --dir (see runDeployInteractive).
	invInput, err := runTextPrompt(promptInventory, "Inventory 檔路徑", hotfixMgrUpInventoryFlag, func(path string) error {
		return validateFileExists(workspacePath(hotfixMgrUpDirFlag, path))
	})
	if err != nil {
		return abortOrErr(err)
	}
	inv := workspacePath(hotfixMgrUpDirFlag, invInput)
	if regenerated, genErr := autoRegenerateInventoryFromHosts(cmd.ErrOrStderr(), inv); genErr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "警告：自動重新產生 inventory.yml 失敗（沿用現有檔案）：%v\n", genErr)
	} else if regenerated {
		fmt.Fprintf(out, "已從 hosts.yml 自動重新產生 %s\n", inv)
	}
	snapshot, err := loadDeployInventorySnapshot(ctx, inv)
	if err != nil {
		return err
	}
	manager, err := checkHotfixManagerUpgradeInventory(snapshot)
	if err != nil {
		return err
	}

	vault, err := promptVault(out, inv, "")
	if err != nil {
		return abortOrErr(err)
	}
	vault.AskBecomePass = promptBecome()
	var stdin io.Reader
	if vault.AskVaultPass || vault.AskBecomePass {
		stdin = cmd.InOrStdin()
		runner.Stdin = stdin
	}

	// The stage is decided before any Ansible call (the read-only observation included): the manager playbook's own
	// stage gates need it even for --check, and a stage that is refused or cancelled leaves nothing run. The command
	// does not derive the stage from the host's environment group (as wazuh-agent-skew does not): a staging/prod
	// host reached with the default stage is refused by the playbook's stage cross-check in the --check preview,
	// which changes nothing (AGENTS.md 4.3).
	decision, err := promptStageDecision(out, "hotfix wazuh-manager-upgrade")
	if err != nil {
		return abortOrErr(err)
	}

	// From here on every outcome is recorded: a refused, cancelled, failed or successful run leaves one delivery
	// run in the evidence store (the same history `pilot deploy` writes), so "what happened to this manager" is
	// answerable afterwards, not only from the terminal.
	st, err := openSpecStore()
	if err != nil {
		return fmt.Errorf("open hotfix evidence store: %w", err)
	}
	defer st.Close() //nolint:errcheck
	writer, err := store.StartRun(ctx, st, store.RunStarted{
		Stage: decision.Stage, Component: hotfixManagerRecordComponent, Components: []string{hotfixManagerRecordComponent},
		Playbook: hotfix.WazuhManagerUpgradePlaybook, Inventory: inv, Hosts: []string{manager},
		Metadata: hotfixManagerRunMetadata(),
	})
	if err != nil {
		return fmt.Errorf("start hotfix evidence run: %w", err)
	}
	writer.StartHeartbeat(ctx, 10*time.Second)
	fmt.Fprintf(out, "ℹ️  hotfix run: %s\n", writer.RunID())
	finished := false
	finish := func(outcome delivery.Outcome) error {
		finished = true
		exit := 1
		if outcome == delivery.OutcomeSuccess || outcome == delivery.OutcomeCancelled {
			exit = 0
		}
		return delivery.RetryTransientEvidence(ctx, func(c context.Context) error {
			return writer.Finish(c, store.RunFinished{Outcome: string(outcome), ExitCode: exit})
		})
	}
	defer func() {
		if !finished {
			_ = finish(delivery.OutcomeFailed)
		}
	}()
	note := func(ctx context.Context, operation, step string, payload map[string]any) error {
		event := store.Event{OperationID: operation, Type: hotfixEventObservation, Step: step, Payload: payload}
		return delivery.RetryTransientEvidence(ctx, func(c context.Context) error { return writer.AppendEvent(c, event) })
	}
	// endEarly closes the run of a command that stops before the transaction (nothing was changed) and returns
	// the command's own result, unless the record itself could not be written.
	endEarly := func(outcome delivery.Outcome, result error) error {
		if err := finish(outcome); err != nil {
			return fmt.Errorf("寫不下 hotfix 的執行紀錄：%w", err)
		}
		return result
	}

	fmt.Fprintln(out, "→ 唯讀偵測：讀 manager 目前的原生版本…")
	current, err := hotfixManagerObserve(ctx, timeout, inv, manager, vault, stdin)
	if err != nil {
		_ = note(ctx, "hotfix-observe", "observe", map[string]any{"status": "failed"})
		return endEarly(delivery.OutcomeFailed, err)
	}
	if err := note(ctx, "hotfix-observe", "observe", map[string]any{"status": "success", "release": current}); err != nil {
		return endEarly(delivery.OutcomeEvidenceFailed, fmt.Errorf("寫不下偵測結果的執行紀錄：%w", err))
	}
	fmt.Fprintln(out)
	plan := hotfix.PlanManagerUpgrade(manager, current)
	plan.RenderPlan(out)
	fmt.Fprintln(out)
	switch plan.Action {
	case hotfix.ManagerAlreadyAtTarget:
		fmt.Fprintln(out, "✅ manager 已是目標版本，沒有任何東西被執行。")
		return endEarly(delivery.OutcomeSuccess, nil)
	case hotfix.ManagerRefuse:
		return endEarly(delivery.OutcomeFailed, fmt.Errorf("hotfix 拒絕，沒有變更任何東西：%s", plan.Reason))
	}
	extra, err := hotfix.ManagerUpgradeExtraVars(current)
	if err != nil {
		return endEarly(delivery.OutcomeFailed, fmt.Errorf("hotfix 拒絕，沒有變更任何東西：%w", err))
	}
	extra = append(extra, "stage="+decision.Stage)
	extra = append(extra, decision.ConfirmVars...)
	// The fixed input is part of the argv's tail, after the operator's vars file (hotfixManagerUpgradeArgs). The
	// preview, the apply and the idempotency rerun use the same extra: what was previewed and confirmed is what runs.
	checkArgs := hotfixManagerUpgradeArgs(inv, manager, extra, vault, true)
	applyArgs := hotfixManagerUpgradeArgs(inv, manager, extra, vault, false)

	var applyOutcome hotfix.CentralOutcome
	applyRan := false
	transaction := delivery.Transaction{
		Writer: writer,
		Stage:  decision.Stage,
		Preview: func(ctx context.Context) error {
			fmt.Fprintln(out, "→ 預覽（--check --diff）：只問 coordinator 這次升級會不會被接受，不改動任何東西…")
			res, err := hotfixManagerRunPlaybook(ctx, runner, manager, checkArgs, "預覽")
			if err != nil {
				return err
			}
			reported, err := hotfix.ParseCentralOutcome(res.Stdout)
			if err != nil {
				return fmt.Errorf("預覽：%w；沒有變更任何東西", err)
			}
			if err := note(ctx, "hotfix-preview-outcome", "preview-outcome", centralOutcomePayload(reported)); err != nil {
				return fmt.Errorf("寫不下預覽結果的執行紀錄：%w", err)
			}
			if reported.Outcome == hotfix.OutcomeAlreadyTarget {
				return errHotfixAlreadyTarget
			}
			if reported.Outcome != hotfix.OutcomePlannedUpgrade || reported.Source != current || reported.Target != hotfix.WazuhManagerUpgradeTarget {
				return fmt.Errorf("預覽回報 %s（%s → %s），與觀察到的 %s → %s 不符，整次拒絕、沒有變更任何東西", reported.Outcome, reported.Source, reported.Target, current, hotfix.WazuhManagerUpgradeTarget)
			}
			fmt.Fprintf(out, "✅ 預覽通過：coordinator 在預覽階段的判斷（轉換表、登記表、reader 資格、容量、Compose 版本一致性）都沒有拒絕 %s → %s；沒有變更任何東西。canary、image 下載與 provenance 檢查、停機之後的步驟要到套用時才執行。\n", current, hotfix.WazuhManagerUpgradeTarget)
			return nil
		},
		Apply: func(ctx context.Context) error {
			if hotfixMgrUpPreviewOnlyFlag {
				return errPreviewOnlyStop
			}
			if !runConfirmPrompt(promptExecutionConfirmApply, hotfixManagerUpgradeConfirmText(manager, current), false) {
				return errHotfixDeclined
			}
			fmt.Fprintln(out, "→ 套用 coordinator 的升級交易…")
			applyRan = true
			applyRunner := *runner
			applyRunner.StdoutWriter = out
			res, err := hotfixManagerRunPlaybook(ctx, &applyRunner, manager, applyArgs, "套用")
			if err != nil {
				return err
			}
			reported, err := hotfix.ParseCentralOutcome(res.Stdout)
			if err != nil {
				return fmt.Errorf("套用的 ansible-playbook 結束碼是 0，但%w；先依 runbook 檢查 coordinator 的狀態", err)
			}
			applyOutcome = reported
			if err := note(ctx, "hotfix-apply-outcome", "apply-outcome", centralOutcomePayload(reported)); err != nil {
				return fmt.Errorf("寫不下套用結果的執行紀錄：%w", err)
			}
			switch {
			case reported.Outcome == hotfix.OutcomeUpgraded && reported.Source == current && reported.Target == hotfix.WazuhManagerUpgradeTarget:
			case reported.Outcome == hotfix.OutcomeAlreadyTarget && reported.Target == hotfix.WazuhManagerUpgradeTarget:
			default:
				return fmt.Errorf("套用回報 %s（%s → %s），與確認的 %s → %s 不符，不當作成功；先依 runbook 檢查 coordinator 的狀態", reported.Outcome, reported.Source, reported.Target, current, hotfix.WazuhManagerUpgradeTarget)
			}
			return nil
		},
		Verify: func(ctx context.Context) error {
			// Success is what the manager reports now, not that the playbook exited 0.
			fmt.Fprintln(out, "→ 驗收：重新讀取 manager 的原生版本，並跑 "+hotfix.WazuhManagerUpgradeSpec+" 的 "+strings.Join(hotfix.WazuhManagerUpgradeVerifyRows(), "、")+"…")
			after, err := hotfixManagerObserve(ctx, timeout, inv, manager, vault, stdin)
			if err != nil {
				return fmt.Errorf("升級的 ansible-playbook 結束了，但事後讀不到 manager 的版本，不當作成功：%w", err)
			}
			if after != hotfix.WazuhManagerUpgradeTarget {
				return fmt.Errorf("升級的 ansible-playbook 結束了，但 manager 回報的版本是 %s（不是 %s），不當作成功；先依 runbook 檢查 coordinator 的狀態", after, hotfix.WazuhManagerUpgradeTarget)
			}
			if err := note(ctx, "hotfix-version-after", "version-after", map[string]any{"release": after}); err != nil {
				return fmt.Errorf("寫不下事後版本的執行紀錄：%w", err)
			}
			rows, err := hotfixManagerVerify(ctx, hotfixManagerVerifyParams{Inventory: inv, Manager: manager, Stage: decision.Stage, Vault: vault, Writer: writer, Stdin: stdin, Out: out, Timeout: timeout})
			if err != nil {
				return fmt.Errorf("manager 已回報 %s，但 %s 的驗收沒能執行，不當作成功（沒有自動回復）：%w", after, hotfix.WazuhManagerUpgradeSpec, err)
			}
			if err := judgeManagerVerifyRows(rows, manager, hotfix.WazuhManagerUpgradeVerifyRows()); err != nil {
				return fmt.Errorf("manager 已回報 %s，但驗收沒有通過，不當作成功（沒有自動回復，升級已完成）：%w", after, err)
			}
			return nil
		},
		Idempotency: func(ctx context.Context) error {
			// The same apply, once more: the coordinator now finds the manager on the target, so it must report
			// already-target and the playbook must change nothing (the hotfix's own version-only path; the ordinary
			// tasks, which also retire the legacy forwarding block, are not part of this rerun).
			fmt.Fprintln(out, "→ 冪等性：以相同的參數再套用一次，必須 changed=0 且 coordinator 回報 already-target…")
			res, err := hotfixManagerRunPlaybook(ctx, runner, manager, applyArgs, "冪等重跑")
			if err != nil {
				return err
			}
			reported, err := hotfix.ParseCentralOutcome(res.Stdout)
			if err != nil {
				return fmt.Errorf("冪等重跑：%w", err)
			}
			if err := note(ctx, "hotfix-idempotency-outcome", "idempotency-outcome", centralOutcomePayload(reported)); err != nil {
				return fmt.Errorf("寫不下冪等重跑結果的執行紀錄：%w", err)
			}
			changed, ok, err := hotfixManagerRecapChanged(res.Stdout, manager)
			if err != nil {
				return hotfixManagerMaskedRecap("冪等重跑的 PLAY RECAP 被遮蔽，manager "+manager+" 的 changed 數不是真實的，無法判定，不當作成功", err)
			}
			if !ok {
				return fmt.Errorf("冪等重跑的 PLAY RECAP 沒有 manager %s 的 changed 數，無法判定，不當作成功", manager)
			}
			if changed != 0 {
				return fmt.Errorf("冪等重跑的 manager %s 回報 changed=%d（必須是 0），不當作成功", manager, changed)
			}
			if reported.Outcome != hotfix.OutcomeAlreadyTarget {
				return fmt.Errorf("冪等重跑的 coordinator 回報 %s（必須是 %s），不當作成功", reported.Outcome, hotfix.OutcomeAlreadyTarget)
			}
			return nil
		},
		IdempotencyPolicy: delivery.IdempotencyAlways,
		RollbackPolicy:    delivery.RollbackNone,
	}
	_, err = transaction.RunResult(ctx)
	finished = true // RunResult wrote the terminal event (or reported why it could not)
	switch {
	case err == nil:
	case errors.Is(err, errPreviewOnlyStop):
		fmt.Fprintln(out, "✅ --preview-only：沒有變更任何東西。")
		return nil
	case errors.Is(err, errHotfixAlreadyTarget):
		fmt.Fprintln(out, "✅ manager 在預覽時已是目標版本（偵測之後有別的執行完成了升級），這次執行沒有變更任何東西。")
		return nil
	case errors.Is(err, errHotfixDeclined):
		fmt.Fprintln(out, "已取消，沒有變更任何東西。")
		return nil
	default:
		return err
	}

	if applyRan && applyOutcome.Outcome == hotfix.OutcomeUpgraded {
		fmt.Fprintf(out, "\n✅ manager %s 已升級 %s → %s（原生版本已重新讀取確認；驗收 C1–C3、C12 通過；相同參數重跑 changed=0 且 coordinator 回報 already-target）。\n", manager, current, hotfix.WazuhManagerUpgradeTarget)
	} else {
		fmt.Fprintf(out, "\n✅ manager %s 在套用時已是 %s（偵測之後有別的執行完成了升級；這次執行沒有做升級，coordinator 回報 %s）。原生版本、驗收與冪等重跑都通過。\n", manager, hotfix.WazuhManagerUpgradeTarget, hotfix.OutcomeAlreadyTarget)
	}
	fmt.Fprintf(out, "接著：\n  1. 用設定變更把 wazuh_docker_version: %q 補進 manager group 的 inventory（否則之後的一般部署會因降級保護在 wazuh-manager 被拒）。\n", hotfix.WazuhManagerUpgradeTarget)
	fmt.Fprintln(out, "  2. 這個指令的相同參數重跑只走 version-only 路徑，不會移除舊版遺留的轉送設定區塊；完成上一步後再用一般的 pilot deploy 部署 wazuh-manager，並用 pilot verify docs/verification/wazuh-manager.md 確認其餘項目（C10、C11 等），以 agent_control -i 確認 agent 與 manager 的版本。")
	return nil
}

// Events of a hotfix run that are not delivery steps: what the read-only observation and the coordinator reported.
// Versions and outcomes only; nothing from the operator's vars file.
const hotfixEventObservation = "hotfix_observation"

// hotfixManagerRecordComponent is the component the run is recorded under in the delivery history.
const hotfixManagerRecordComponent = "wazuh-manager"

var (
	// errHotfixAlreadyTarget: the manager was already on the target when the preview ran (somebody else finished
	// the upgrade after the observation). Nothing was changed; it is a cancelled run, not a failure.
	errHotfixAlreadyTarget = fmt.Errorf("manager 在預覽時已是目標版本，沒有要做的事：%w", delivery.ErrCancelled)
	// errHotfixDeclined: the operator answered No to the confirmation.
	errHotfixDeclined = fmt.Errorf("操作者取消，沒有變更任何東西：%w", delivery.ErrCancelled)
)

func centralOutcomePayload(o hotfix.CentralOutcome) map[string]any {
	return map[string]any{"outcome": o.Outcome, "source": o.Source, "target": o.Target}
}

// hotfixManagerRunMetadata is the immutable audit summary of the run: the command, the fixed target and the names
// (never values) of what is pinned. No value from the operator's vars file or the vault belongs here.
func hotfixManagerRunMetadata() map[string]any {
	mode := "interactive"
	switch {
	case hotfixMgrUpForceFlag:
		mode = "force"
	case hotfixMgrUpPreviewOnlyFlag:
		mode = "preview-only"
	}
	return map[string]any{
		"hotfix":          "wazuh-manager-upgrade",
		"mode":            mode,
		"target_release":  hotfix.WazuhManagerUpgradeTarget,
		"source_releases": hotfix.WazuhManagerUpgradeSources(),
		"verify_spec":     hotfix.WazuhManagerUpgradeSpec,
		"verify_rows":     hotfix.WazuhManagerUpgradeVerifyRows(),
		"pinned_vars": []string{hotfix.UpgradeAuthorizationVar, hotfix.TargetReleaseVar, hotfix.RsyslogAckVar,
			hotfix.UpgradeOnlyFromVar, hotfix.WriterResumeOwnerVar, hotfix.ConfirmPreviousStoppedVar},
	}
}

// hotfixManagerVerifyParams is what the post-upgrade acceptance needs.
type hotfixManagerVerifyParams struct {
	Inventory string
	Manager   string
	Stage     string
	Vault     vaultInput
	Writer    *store.RunWriter
	// Stdin, Out and Timeout are for the sudo password prompt of the acceptance (Vault.AskBecomePass): where the
	// password is read from, where the question is written, and the ceiling of the one Ansible call that checks it.
	Stdin   io.Reader
	Out     io.Writer
	Timeout time.Duration
}

// hotfixBecomePasswordAttempts is how many times the acceptance asks for the sudo password before it gives up.
const hotfixBecomePasswordAttempts = 3

// hotfixBecomeEnvName is the environment variable the sudo become plugin reads the password from (ansible-core
// 2.19 `ansible-doc -t become sudo`, `become_pass`).
const hotfixBecomeEnvName = "ANSIBLE_BECOME_PASS"

// hotfixReadBecomePassword reads the sudo password for the acceptance probes: without echo from a terminal,
// otherwise one line from the reader, byte by byte so nothing meant for a later reader is consumed. It is a
// variable so a test can stand in for the terminal.
var hotfixReadBecomePassword = func(in io.Reader, out io.Writer) (string, error) {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(out, "sudo(become)密碼（驗收用，只存在這次執行的記憶體，不寫入任何檔案）：")
		raw, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(out)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
	var line []byte
	one := make([]byte, 1)
	for {
		n, err := in.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				break
			}
			line = append(line, one[0])
		}
		if err != nil {
			if err == io.EOF && len(line) > 0 {
				break
			}
			return "", err
		}
	}
	return strings.TrimSuffix(string(line), "\r"), nil
}

// hotfixAcquireBecomePassword asks for the sudo password once for the whole acceptance and proves it works on
// the manager before any probe uses it, so a typo is found here and not as four failed rows after the upgrade.
// The acceptance probes run with a timeout and without a stdin, so `--ask-become-pass` cannot prompt inside them
// (and concurrent probes would fight over the terminal): the password goes to them through the environment of
// the probe processes only (tools.VerifySpecTool.ProbeEnv), never through an argv element, a file or the record.
func hotfixAcquireBecomePassword(ctx context.Context, p hotfixManagerVerifyParams) (string, error) {
	if p.Stdin == nil {
		return "", errors.New("要輸入 sudo 密碼，但這次執行沒有可讀的輸入")
	}
	out := p.Out
	if out == nil {
		out = io.Discard
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	check := p.Vault
	check.AskBecomePass = false
	var lastErr error
	for attempt := 1; attempt <= hotfixBecomePasswordAttempts; attempt++ {
		password, err := hotfixReadBecomePassword(p.Stdin, out)
		if err != nil {
			return "", fmt.Errorf("讀不到 sudo 密碼：%w", err)
		}
		if password == "" {
			lastErr = errors.New("sudo 密碼是空的")
			fmt.Fprintf(out, "⚠️  %v（第 %d/%d 次）\n", lastErr, attempt, hotfixBecomePasswordAttempts)
			continue
		}
		// The same read-only observation the command starts with, now under the password: it passes only when
		// `sudo` on the manager accepts it.
		_, err = hotfixManagerObserveEnv(ctx, timeout, p.Inventory, p.Manager, check, p.Stdin, []string{hotfixBecomeEnvName + "=" + password})
		if err == nil {
			return password, nil
		}
		if ctx.Err() != nil {
			return "", err
		}
		// The observation's own error is not shown: it is written for the first read of the command ("nothing was
		// changed", "the coordinator may not be installed") and says the opposite of the truth here, where the
		// manager is already upgraded and the failure is the password (a real Ansible run reports a wrong sudo
		// password as a failed task with no return code).
		lastErr = errors.New("manager 上的 sudo 沒有接受這個密碼，或 manager 暫時連不上")
		fmt.Fprintf(out, "⚠️  這個密碼沒有通過檢查（第 %d/%d 次）：%v\n", attempt, hotfixBecomePasswordAttempts, lastErr)
	}
	return "", fmt.Errorf("sudo 密碼連續 %d 次沒有通過檢查（升級已完成，驗收沒有執行）：%w", hotfixBecomePasswordAttempts, lastErr)
}

// hotfixManagerVerify runs the acceptance rows against the manager and returns every row it observed. It is a
// variable so a test can stand in for the real probes; the production value is the same VerifySpecTool
// `pilot deploy` and `pilot verify` use, writing its observations to the run's evidence.
var hotfixManagerVerify = func(ctx context.Context, p hotfixManagerVerifyParams) ([]tools.VerifyRow, error) {
	selected := map[string]bool{}
	for _, id := range hotfix.WazuhManagerUpgradeVerifyRows() {
		selected[id] = true
	}
	runtime := deployAnsibleRuntimeFromContext(ctx)
	// The acceptance rows C1-C3 and C12 need `become`. When the operator chose to type the sudo password for this
	// run, the probes get it too: the choice must hold from the observation to the last row.
	var probeEnv []string
	if p.Vault.AskBecomePass {
		password, err := hotfixAcquireBecomePassword(ctx, p)
		if err != nil {
			return nil, err
		}
		probeEnv = []string{hotfixBecomeEnvName + "=" + password}
	}
	tool := &tools.VerifySpecTool{
		Inventory: p.Inventory, Limit: p.Manager, Host: p.Manager, EvidenceWriter: p.Writer,
		Stage: p.Stage, SelectedComponents: map[string]bool{hotfixManagerRecordComponent: true}, SelectedRowIDs: selected,
		// The acceptance is read-only: no effect for a v1 spec, and if the spec ever moves to v2 and a selected row is
		// isolatedMutation, Execute refuses instead of authorizing it.
		AllowIsolatedMutation: false, VaultArgs: p.Vault.args(), ProbeEnv: probeEnv,
		Env: runtime.Env, TempDir: runtime.TempDir,
	}
	result, err := tool.Execute(ctx, json.RawMessage(fmt.Sprintf(`{"spec_path":%q}`, hotfix.WazuhManagerUpgradeSpec)))
	if err != nil {
		return nil, err
	}
	if result.IsError {
		return nil, errors.New(strings.TrimSpace(result.Content))
	}
	return tools.ReadNDJSON(result.Content)
}

// judgeManagerVerifyRows requires every wanted row to have been observed on the manager and to have passed. A row
// that is missing, skipped or not applicable is not a pass: the acceptance is what ran, not what was asked for.
func judgeManagerVerifyRows(rows []tools.VerifyRow, manager string, want []string) error {
	var problems []string
	for _, row := range rows {
		if row.Status == "fail" {
			problems = append(problems, fmt.Sprintf("%s 在 %s 失敗：%s", row.ID, row.Host, strings.TrimSpace(row.Detail)))
		}
	}
	for _, id := range want {
		seen, passed := 0, 0
		var statuses []string
		for _, row := range rows {
			if row.ID != id || row.Host != manager {
				continue
			}
			seen++
			statuses = append(statuses, row.Status)
			if row.Status == "pass" {
				passed++
			}
		}
		switch {
		case seen == 0:
			problems = append(problems, fmt.Sprintf("%s 沒有在 manager %s 上留下結果", id, manager))
		case passed != seen:
			if !hotfixStatusListHas(statuses, "fail") {
				problems = append(problems, fmt.Sprintf("%s 的狀態是 %s，不是 pass", id, strings.Join(statuses, "、")))
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "；"))
	}
	return nil
}

func hotfixStatusListHas(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// hotfixManagerRecapChanged is the changed count of the manager's own line of the last PLAY RECAP, and whether
// there was one. A recap that holds the placeholder (ansible.LocateRecap) is an error and never a count: a vault value
// of "2" prints changed=12 as changed=1<placeholder> (read as 1) and a vault value of "0" prints changed=0 as
// changed=<placeholder>, which does not parse and would read as "no changed count" (issue #455).
func hotfixManagerRecapChanged(output, manager string) (int, bool, error) {
	if _, _, err := ansible.LocateRecap(output); err != nil {
		return 0, false, err
	}
	output = ansiEscapeRe.ReplaceAllString(output, "")
	idx := strings.LastIndex(output, "PLAY RECAP")
	if idx < 0 {
		return 0, false, nil
	}
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(manager) + `\s*:\s+ok=\d+\s+changed=(\d+)`)
	m := re.FindStringSubmatch(output[idx:])
	if m == nil {
		return 0, false, nil
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil, nil
}

// hotfixManagerUpgradeConfirmText is the question the operator answers (default No).
func hotfixManagerUpgradeConfirmText(manager, current string) string {
	return fmt.Sprintf("要把 manager %s 從 %s 升級到 %s 嗎？（會停止 manager、indexer、dashboard 並冷備份；已有主機 rsyslog reader 時會暫停共用 rsyslog、可能重送告警；執行即表示確認這些影響）", manager, current, hotfix.WazuhManagerUpgradeTarget)
}

// checkHotfixManagerUpgradeInventory refuses early, with a plain message, an inventory the command cannot
// act on: the upgrade is of exactly one manager, and it never guesses which.
func checkHotfixManagerUpgradeInventory(snapshot deployInventorySnapshot) (string, error) {
	hosts := snapshot.Groups["wazuh-manager"]
	if len(hosts) != 1 {
		return "", fmt.Errorf("inventory 的 wazuh-manager group 必須恰好有一台主機（目前 %d 台）：hotfix 不會猜要升級哪一台", len(hosts))
	}
	return hosts[0], nil
}

// hotfixManagerUpgradeArgs is the argv of one ansible-playbook run of the manager playbook, always limited to
// the one manager. The fixed upgrade input (target, authorization and the stage decision) is part of extra;
// check is the read-only preview.
//
// The operator's vars file (-e @file, the vault) is still loaded, but it comes FIRST: Ansible gives the last
// -e the highest precedence, so pilot's fixed values, placed after it, win over anything the file sets
// (a different wazuh_docker_version, the authorization set to false, stage, confirm_*). ansibleExtraVarArgs, which the
// other commands use, puts the file last; it is deliberately not used here, because there the file may
// legitimately override pilot's values and here it must not.
func hotfixManagerUpgradeArgs(inv, manager string, extra []string, vault vaultInput, check bool) []string {
	args := []string{hotfix.WazuhManagerUpgradePlaybook, "-i", inv, "--limit", manager}
	if check {
		args = append(args, "--check", "--diff")
	}
	args = append(args, vault.args()...)
	for _, value := range extra {
		args = append(args, "-e", value)
	}
	return append(args, vault.becomeArgs()...)
}

// hotfixManagerRunPlaybook runs the playbook and judges it by what it reported. ansible.Runner returns a nil
// error for a failed playbook, the failure is only in Result.ExitCode (AGENTS.md 5.8); and a playbook whose
// hosts matched nobody exits 0 with an empty PLAY RECAP, which must not read as success either.
func hotfixManagerRunPlaybook(ctx context.Context, runner *ansible.Runner, manager string, args []string, phase string) (*ansible.Result, error) {
	res, err := runner.Run(ctx, args...)
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		return res, hotfixManagerFailure(res, phase)
	}
	// A masked recap is asked about before "the manager is not in it" is answered (issue #455): a banner a vault
	// value masked ("PLAY") is not in the output to be found, and a manager name or count a vault value masked is
	// not the manager's line. Both are "the recap cannot be read", never "no host was processed". A manager line
	// that is whole in a recap is the manager's: the exit status above is the verdict, and a placeholder in a column
	// this check does not read does not change that.
	hosts, _, err := playRecapHosts(res.Stdout)
	if err != nil {
		return res, hotfixManagerMaskedRecap(phase+"的 ansible-playbook 結束碼是 0，但 PLAY RECAP 的標題被遮蔽，無法確認 manager "+manager+" 被處理，不當作成功", err)
	}
	if !hosts[manager] {
		if ansible.RecapMasked(res.Stdout) {
			return res, hotfixManagerMaskedRecap(phase+"的 ansible-playbook 結束碼是 0，但 PLAY RECAP 的內容被遮蔽，其中沒有 manager "+manager+" 的完整一行，無法確認它被處理，不當作成功", ansible.ErrMaskedRecap)
		}
		return res, fmt.Errorf("%s的 ansible-playbook 結束碼是 0，但 PLAY RECAP 沒有 manager %s：沒有任何主機被處理（--limit 或 target_group 沒有選到它），不當作成功", phase, manager)
	}
	return res, nil
}

// hotfixManagerMaskedRecap is the refusal for a PLAY RECAP that ansible-core 2.22 masked: what could not be done,
// then why (cause is ansible.ErrMaskedRecap, which holds the cause and the remedy).
func hotfixManagerMaskedRecap(what string, cause error) error {
	return fmt.Errorf("%s：%w", what, cause)
}

// hotfixManagerMaskedObservation is the refusal for what the ad-hoc observation printed when it holds the
// placeholder: the version, the host name or a field name of the result is not the real one.
func hotfixManagerMaskedObservation(manager, what string) error {
	return fmt.Errorf("讀不到 manager %s 的版本：%s；%s；%s；整次拒絕、沒有變更任何東西", manager, what, ansible.MaskedDisplayCause, ansible.MaskedRemedy)
}

func hotfixManagerFailure(res *ansible.Result, phase string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s的 ansible-playbook 結束碼 %d", phase, res.ExitCode)
	reasons := hotfix.CoordinatorRefusals(res.Stdout + "\n" + res.Stderr)
	for _, reason := range reasons {
		fmt.Fprintf(&b, "\n原因（coordinator 的 typed 拒絕）：%s", reason)
	}
	switch phase {
	case "預覽":
		b.WriteString("\n預覽失敗代表整次拒絕，沒有變更任何東西。")
	case "冪等重跑":
		b.WriteString("\n升級已完成並通過驗收，但相同參數的重跑失敗，不當作成功（沒有自動回復）；先依 runbook 檢查 manager 的狀態。")
	default:
		// What became of the stack is only what the coordinator's refusal says (hotfix.ClassifyApplyRecovery): a rollback can
		// fail too, and then the manager may sit half-upgraded with its journal retained, so "recovered" is never assumed.
		switch hotfix.ClassifyApplyRecovery(reasons) {
		case hotfix.RecoveryProven:
			b.WriteString("\ncoordinator 回報舊的 image、資料與可用性已回復（見上方原因），升級沒有完成。可用 --preview-only 重新讀取 manager 的版本；" +
				"修正上方原因之後可以重跑本指令。")
		case hotfix.RecoveryFailed:
			b.WriteString("\n升級失敗，而且 coordinator 的自動回復也失敗：journal 與 host writer 保留，manager 可能停在升級中途" +
				"（容器停止、版本或資料不確定）。不要重跑本指令，也不要手動改 journal；上方「原因」依序列出外層訊息與內層原因，" +
				"請依 runbook §5 先確認 journal 的 phase 與各容器的實際狀態，再決定 break-glass 回復。")
		default:
			b.WriteString("\n套用失敗，但沒有收到 coordinator 證明已回復的回報：是否有東西被改動、是否已回復，以上方原因與 manager 主機上的實際狀態為準" +
				"（`/var/backups/pilot/wazuh/central-active.json` 是否還在、各容器的版本）。被中斷的升級（process 被殺、runner 被取消）" +
				"或 journal 保留的情形請依 runbook 的 break-glass 程序（§5）處理，不要直接重跑。可用 --preview-only 重新讀取 manager 的版本。")
		}
	}
	return errors.New(b.String())
}

// hotfixManagerObserve reads the manager's native release through the coordinator's read-only observation,
// run as an ad-hoc command on the one manager host. Anything it cannot read exactly (a host that cannot be
// reached, a coordinator that is not installed or refuses, a report that is not one stable 4.14.x release)
// is a refusal: the command never acts on a guess.
func hotfixManagerObserve(ctx context.Context, timeout time.Duration, inv, manager string, vault vaultInput, stdin io.Reader) (string, error) {
	return hotfixManagerObserveEnv(ctx, timeout, inv, manager, vault, stdin, nil)
}

// hotfixManagerObserveEnv is hotfixManagerObserve with extra environment for the one ansible process (the sudo
// password check of the acceptance passes ANSIBLE_BECOME_PASS here).
func hotfixManagerObserveEnv(ctx context.Context, timeout time.Duration, inv, manager string, vault vaultInput, stdin io.Reader, extraEnv []string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{manager, "-i", inv}
	if limitFlag != "" {
		args = append(args, "--limit", limitFlag)
	}
	args = append(args, "-b", "-m", "ansible.builtin.command", "-a", hotfixManagerVersionCommand)
	args = append(args, vault.args()...)
	args = append(args, vault.becomeArgs()...)
	command := deployAnsibleCommand(cctx, "ansible", args...)
	if command.Env == nil {
		command.Env = os.Environ()
	}
	command.Env = append(command.Env, "ANSIBLE_LOAD_CALLBACK_PLUGINS=1", "ANSIBLE_STDOUT_CALLBACK=ansible.posix.json", "ANSIBLE_NOCOLOR=1")
	command.Env = append(command.Env, extraEnv...)
	if len(vault.args()) > 0 {
		// The -e and vault arguments carry decrypted values: not into the controller log.
		keepValuesOutOfAnsibleLog(command)
	}
	if vault.AskVaultPass || vault.AskBecomePass {
		command.Stdin = stdin
	}
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	release, err := ansible.HoldCommandLog(cctx, command)
	if err == nil {
		err = command.Run()
		release()
	}
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		if cctx.Err() != nil {
			return "", fmt.Errorf("讀取 manager %s 的版本逾時或被中斷：%w", manager, cctx.Err())
		}
		return "", fmt.Errorf("讀取 manager %s 的版本失敗：%w", manager, err)
	}
	// A failed module still prints its document (exit 2), so the document decides, not the exit status.
	// What Ansible displays is masked by ansible-core 2.22 (issue #455): a masked number (an rc equal to a vault
	// value) makes the document invalid JSON, a masked host name or key is not the manager's, and a masked field
	// name leaves the field out. Each is a refusal that says so, never "no result" and never a clean value.
	var doc adHocCallbackDoc
	text := stdout.String()
	if start := strings.Index(text, "{"); start >= 0 {
		if err := json.Unmarshal([]byte(text[start:]), &doc); err != nil && ansible.Masked(text) {
			return "", hotfixManagerMaskedObservation(manager, "ansible 印出的結果含有 "+ansible.MaskPlaceholder+"，不是合法的 JSON（被遮蔽的數字、例如結束碼，會讓文件失效）")
		}
	}
	for _, play := range doc.Plays {
		for _, task := range play.Tasks {
			raw, ok := task.Hosts[manager]
			if !ok {
				continue
			}
			var result adHocHostResult
			if err := ansible.DecodeResult(raw, &result); err != nil {
				if errors.Is(err, ansible.ErrMaskedResultKey) {
					return "", hotfixManagerMaskedObservation(manager, "它的結果有欄位名稱被遮蔽（stdout、rc、failed 或 unreachable 可能不在其中，空的輸出或沒有失敗不是主機的回報）")
				}
				return "", fmt.Errorf("讀不到 manager %s 的版本：無法解讀 ansible 的結果：%w；整次拒絕、沒有變更任何東西", manager, err)
			}
			switch {
			case result.Unreachable:
				return "", fmt.Errorf("連不上 manager %s，讀不到版本，整次拒絕、沒有變更任何東西", manager)
			case result.Failed || result.RC != 0:
				if ansible.Masked(result.Stdout) {
					return "", hotfixManagerMaskedObservation(manager, fmt.Sprintf("指令失敗（結束碼 %d），但它的輸出含有 %s，不引用被遮蔽的 coordinator 訊息", result.RC, ansible.MaskPlaceholder))
				}
				if message, typed := hotfix.TypedError(result.Stdout); typed {
					return "", fmt.Errorf("manager %s 的 coordinator 拒絕回報版本，整次拒絕、沒有變更任何東西：%s（有進行中的 Wazuh 交易時，依 runbook 的 break-glass 程序處理）", manager, message)
				}
				return "", fmt.Errorf("讀不到 manager %s 的版本（結束碼 %d），整次拒絕、沒有變更任何東西：coordinator（%s）可能還沒安裝，先用 pilot deploy 部署一次 wazuh-manager", manager, result.RC, hotfix.CoordinatorInstallPath)
			}
			version, err := hotfix.ParseManagerVersion(result.Stdout)
			if err != nil {
				return "", fmt.Errorf("manager %s：%w；整次拒絕、沒有變更任何東西", manager, err)
			}
			return version, nil
		}
	}
	if ansible.Masked(text) {
		// No result for the manager in a document that holds the placeholder: its host name, "hosts" or "tasks"
		// may be what was masked, so the manager's result may be there under a name pilot cannot read.
		return "", hotfixManagerMaskedObservation(manager, "ansible 的結果裡沒有 manager 的項目，而輸出含有 "+ansible.MaskPlaceholder+"（主機名稱或結果的欄位名稱可能被遮蔽），不能當作「沒有回報」")
	}
	return "", fmt.Errorf("讀不到 manager %s 的版本：ansible 沒有對它回報任何結果（--limit 沒有選到它，或主機不在 inventory）%s，整次拒絕、沒有變更任何東西", manager, hotfixManagerStderrHint(stderr.String()))
}

// hotfixManagerStderrHint is the first line of ansible's stderr, as a suffix, for the message of an observation
// that returned no result.
func hotfixManagerStderrHint(text string) string {
	line := strings.TrimSpace(strings.SplitN(strings.TrimSpace(text), "\n", 2)[0])
	if line == "" {
		return ""
	}
	return "：" + line
}
