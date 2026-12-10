package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/delivery"
	"github.com/kjelly/pilot/internal/hotfix"
	"github.com/kjelly/pilot/internal/store"
	"github.com/kjelly/pilot/internal/tools"
)

var (
	hotfixMigrateFromFlag        string
	hotfixMigrateToFlag          string
	hotfixMigrateDirFlag         string
	hotfixMigrateInventoryFlag   string
	hotfixMigrateTimeoutFlag     string
	hotfixMigrateForceFlag       bool
	hotfixMigratePreviewOnlyFlag bool
)

// hotfixMigrateDefaultTimeout is the default --timeout, the ceiling of each ansible-playbook call (the read-only
// observation and the apply are timed separately). The apply stops the manager, makes a cold backup, copies it
// from A to B, restores it and verifies it, so its time grows with the data (a vm-target manager holds about
// 9 GiB; production holds more). A timeout kills ansible-playbook half way through the move and leaves a writer
// marker and a temporary key behind, so the ceiling errs on the side of too long.
const hotfixMigrateDefaultTimeout = "3h"

var hotfixWazuhManagerMigrateCmd = &cobra.Command{
	Use:   "wazuh-manager-migrate",
	Short: "把 Wazuh manager（中央 stack）從 A 主機搬到 B 主機，服務可以中斷但不遺失資料",
	Long: `把 Wazuh manager、indexer、dashboard 三個容器與它們全部的 persistent volume 從 A 主機搬到 B 主機：

  1. 唯讀偵測：A 必須是 inventory wazuh-manager group 唯一的一台；B 必須在 docker group、
     不在 wazuh-manager group，而且完全沒有 Wazuh 中央元件的痕跡。印出計畫。
  2. 確認（預設 No）後才套用：停止 A 的服務、在 A 冷備份、以本次 run 才存在的暫時金鑰從 A 直接傳到 B、
     B 驗證 sha256 後還原並啟動；B 驗證通過之後才把 wazuh-fim agent 切換到 B（沿用原本的
     client.keys，不重新註冊）。
  3. 驗收：docs/verification/wazuh-manager-migrate-hotfix.md 的 B 上 C1–C7、C11–C13，A 上 C8–C11，
     全部通過才算完成；缺列、skip、not_applicable 都不算通過。驗收沒過不會自動回復（搬移本身已完成）。

資料保證：A 在停機那一刻已經持有的資料會在 B 上逐位元組等價，A 上的原始資料（volume 與 compose root）全程不被修改、搬完後保留。
（A 的容器設定會被改：停機期間 restart policy 設為 no，切換後維持 no；切換前失敗時由 rescue 還原並證實後才算回復。）
停機期間 agent 仍在送出的事件不在保證內（agent 緩衝滿了之後的事件由 agent 丟棄）。

A 已有主機 rsyslog reader 的 manager、B 不是全新的主機、版本讀不到等任何無法確定的情況，整次在停機之前
拒絕。本指令不會修改 inventory：搬完後請把 wazuh-manager group 從 A 換成 B，沒換之前不要對 A 跑
pilot deploy（會在 A 重新啟動 manager，兩個 manager 同時持有同一份 client.keys）。

--from、--to 必填。與 pilot deploy 相同的旗標（--dir、-i、--timeout、--stage、--force、--preview-only）語意相同；
沒有 --limit：來源與目標由 --from、--to 指定。stage 與它的確認由本指令固定帶入，排在操作者 vars 檔之後。
從 stage 決定之後起，每次執行（含被拒絕、取消與失敗的）都在 pilot 的執行紀錄（history.db）留下一筆，
只含版本與結果，不含 vars 檔的值。`,
	Args: cobra.NoArgs,
	RunE: runHotfixWazuhManagerMigrate,
}

func init() {
	f := hotfixWazuhManagerMigrateCmd.Flags()
	f.StringVar(&hotfixMigrateFromFlag, "from", "", "來源主機的 inventory 名稱：目前跑著 Wazuh manager 的那一台（必填，必須是 wazuh-manager group 唯一的主機）")
	f.StringVar(&hotfixMigrateToFlag, "to", "", "目標主機的 inventory 名稱：要接手 Wazuh manager 的那一台（必填，必須在 docker group、不在 wazuh-manager group，且沒有任何 Wazuh 中央元件的痕跡）")
	f.StringVar(&hotfixMigrateDirFlag, "dir", ".", "workspace directory containing inventory.yml and hosts.yml (default: current directory)")
	f.StringVarP(&hotfixMigrateInventoryFlag, "inventory", "i", "inventory.yml", "預先填入的 inventory 路徑(仍會再問一次，可直接按 Enter 採用)")
	f.StringVar(&hotfixMigrateTimeoutFlag, "timeout", hotfixMigrateDefaultTimeout, "每次 ansible-playbook 呼叫(偵測、套用，各自獨立計時)的逾時上限，Go duration 格式(例如 45m、4h)；這是上限，不是預期時間：套用要停機、冷備份、傳輸、還原與驗證，時間隨資料量成長；逾時會讓 ansible-playbook 被殺、留下 writer marker 與暫時金鑰(需要依 runbook 手動收尾)，所以預設寧可寬鬆")
	f.BoolVar(&hotfixMigrateForceFlag, "force", false, "不顯示互動提示：各欄位採用預設值，偵測通過時略過確認直接套用（即表示確認停機與資料保證的範圍）")
	f.BoolVar(&hotfixMigratePreviewOnlyFlag, "preview-only", false, "不顯示互動提示：各欄位採用預設值，只做唯讀偵測並印出計畫，不變更任何東西")
	f.StringVar(&stageFlag, "stage", "", "直接指定 stage(sandbox、staging、prod)，不再詢問；在指令列指定 staging/prod 即視為確認；--force 沒帶 --stage 時一律是 sandbox")
	f.StringVar(&stagingAttestedHoursFlag, "staging-attested-within-hours", "", "--stage prod 必填：上次 staging 驗證距今幾小時(0-168)")
	hotfixCmd.AddCommand(hotfixWazuhManagerMigrateCmd)
}

func runHotfixWazuhManagerMigrate(cmd *cobra.Command, _ []string) error {
	if hotfixMigrateForceFlag && hotfixMigratePreviewOnlyFlag {
		return fmt.Errorf("--force 不能與 --preview-only 同時使用")
	}
	from, to := hotfixMigrateFromFlag, hotfixMigrateToFlag
	if from == "" || to == "" {
		return fmt.Errorf("--from 與 --to 都必須指定（來源與目標主機的 inventory 名稱）")
	}
	for _, name := range []string{from, to} {
		if err := hotfix.ValidateMigrateHost(name); err != nil {
			return err
		}
	}
	if from == to {
		return fmt.Errorf("--from 與 --to 不能是同一台主機（%s）", from)
	}
	if err := validateStageFlags(stageFlag, stagingAttestedHoursFlag); err != nil {
		return err
	}
	timeout, err := parseDeployTimeout(hotfixMigrateTimeoutFlag)
	if err != nil {
		return err
	}
	// Same defaults driver as deploy --force/--preview-only, installed before the TTY gate so CI and cron can run it.
	if hotfixMigrateForceFlag || hotfixMigratePreviewOnlyFlag {
		old := activePromptAutomation
		activePromptAutomation = &promptAutomation{useDefaults: true, forceApply: hotfixMigrateForceFlag, previewOnly: hotfixMigratePreviewOnlyFlag}
		defer func() { activePromptAutomation = old }()
	}
	if !promptWorkflowAllowsNonTTY(hotfixStdinIsTerminal()) {
		return fmt.Errorf("pilot hotfix wazuh-manager-migrate 需要互動式終端機(TTY)才能問問題；非互動場景請加 --preview-only(只偵測並印計畫)或 --force(採用預設值並直接套用)")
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

	fmt.Fprintf(out, "═══ pilot hotfix wazuh-manager-migrate — Wazuh manager 從 %s 搬到 %s ═══\n\n", from, to)

	// Workspace-relative, not pre-joined with --dir (see runDeployInteractive).
	invInput, err := runTextPrompt(promptInventory, "Inventory 檔路徑", hotfixMigrateInventoryFlag, func(path string) error {
		return validateFileExists(workspacePath(hotfixMigrateDirFlag, path))
	})
	if err != nil {
		return abortOrErr(err)
	}
	inv := workspacePath(hotfixMigrateDirFlag, invInput)
	if regenerated, genErr := autoRegenerateInventoryFromHosts(cmd.ErrOrStderr(), inv); genErr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "警告：自動重新產生 inventory.yml 失敗（沿用現有檔案）：%v\n", genErr)
	} else if regenerated {
		fmt.Fprintf(out, "已從 hosts.yml 自動重新產生 %s\n", inv)
	}
	snapshot, err := loadDeployInventorySnapshot(ctx, inv)
	if err != nil {
		return err
	}
	if err := checkHotfixManagerMigrateInventory(snapshot, from, to); err != nil {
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

	// The stage is decided before any Ansible call (the read-only observation included): a stage that is refused
	// or cancelled leaves nothing run. The command does not derive the stage from either host's environment
	// group (as the other hotfixes do not): a staging/prod host reached with the default stage is refused by the
	// playbook's own stage cross-check in its read-only play, before anything is changed (AGENTS.md 4.3).
	decision, err := promptStageDecision(out, "hotfix wazuh-manager-migrate")
	if err != nil {
		return abortOrErr(err)
	}

	// From here on every outcome is recorded: a refused, cancelled, failed or successful run leaves one delivery
	// run in the evidence store (the same history `pilot deploy` writes).
	st, err := openSpecStore()
	if err != nil {
		return fmt.Errorf("open hotfix evidence store: %w", err)
	}
	defer st.Close() //nolint:errcheck
	writer, err := store.StartRun(ctx, st, store.RunStarted{
		Stage: decision.Stage, Component: hotfixManagerRecordComponent, Components: []string{hotfixManagerRecordComponent},
		Playbook: hotfix.WazuhManagerMigratePlaybook, Inventory: inv, Hosts: []string{from, to},
		Metadata: hotfixMigrateRunMetadata(from, to),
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

	fmt.Fprintln(out, "→ 唯讀偵測：來源 A 的版本、資料量與 agent，目標 B 是否全新…")
	observeExtra, err := hotfix.MigrateExtraVars(from, to, hotfix.MigrateModeObserve, "")
	if err != nil {
		return endEarly(delivery.OutcomeFailed, err)
	}
	// The stage decision travels with the read-only observation too. The playbook's stage gates themselves run only
	// in apply mode (each carries `when: pilot_migrate_mode == 'apply'`), so this observation does not refuse a stage
	// that does not match the hosts' environment group; the apply run does, in its first play and before anything is
	// changed, so nothing is ever migrated under a stage the inventory does not agree with.
	stageVars := append([]string{"stage=" + decision.Stage}, decision.ConfirmVars...)
	observeExtra = append(observeExtra, stageVars...)
	res, err := hotfixMigrateRunPlaybook(ctx, runner, from, to, hotfixMigrateArgs(inv, observeExtra, vault), "偵測")
	if err != nil {
		_ = note(ctx, "hotfix-observe", "observe", map[string]any{"status": "failed"})
		return endEarly(delivery.OutcomeFailed, err)
	}
	obs, err := hotfix.ParseMigrateObservation(res.Stdout)
	if err == nil {
		err = obs.ValidateFor(from, to)
	}
	if err != nil {
		_ = note(ctx, "hotfix-observe", "observe", map[string]any{"status": "failed"})
		return endEarly(delivery.OutcomeFailed, fmt.Errorf("無法判讀偵測結果，整次拒絕、沒有變更任何東西：%w", err))
	}
	plan := hotfix.PlanManagerMigrate(obs)
	if err := note(ctx, "hotfix-observe", "observe", hotfixMigrateObservationPayload(plan)); err != nil {
		return endEarly(delivery.OutcomeEvidenceFailed, fmt.Errorf("寫不下偵測結果的執行紀錄：%w", err))
	}
	fmt.Fprintln(out)
	plan.RenderPlan(out)
	fmt.Fprintln(out)
	if plan.Refused() {
		return endEarly(delivery.OutcomeFailed, fmt.Errorf("hotfix 拒絕，沒有變更任何東西：%s", strings.Join(plan.Reasons, "；")))
	}

	version := obs.Source.Version
	applyExtra, err := hotfix.MigrateExtraVars(from, to, hotfix.MigrateModeApply, version)
	if err != nil {
		return endEarly(delivery.OutcomeFailed, fmt.Errorf("hotfix 拒絕，沒有變更任何東西：%w", err))
	}
	applyExtra = append(applyExtra, stageVars...)
	applyArgs := hotfixMigrateArgs(inv, applyExtra, vault)

	transaction := delivery.Transaction{
		Writer: writer,
		Stage:  decision.Stage,
		Preview: func(ctx context.Context) error {
			// The read-only observation above is the preview; this step records what the operator was shown.
			if err := note(ctx, "hotfix-plan", "plan", hotfixMigrateObservationPayload(plan)); err != nil {
				return fmt.Errorf("寫不下計畫的執行紀錄：%w", err)
			}
			return nil
		},
		Apply: func(ctx context.Context) error {
			if hotfixMigratePreviewOnlyFlag {
				return errPreviewOnlyStop
			}
			if !runConfirmPrompt(promptExecutionConfirmApply, hotfixMigrateConfirmText(from, to, version), false) {
				return errHotfixDeclined
			}
			fmt.Fprintln(out, "→ 套用：停止 A、冷備份、傳到 B、還原並驗證、切換 agent…")
			applyRunner := *runner
			applyRunner.StdoutWriter = out
			res, err := hotfixMigrateRunPlaybook(ctx, &applyRunner, from, to, applyArgs, "套用")
			if err != nil {
				if res != nil && res.ExitCode != 0 {
					// What the rescue reported is evidence of the state both hosts were left in; keep it with the run.
					guide := hotfixMigrateRescueGuidance(res.Stdout+"\n"+res.Stderr, from, to)
					if noteErr := note(ctx, "hotfix-apply-rescue", "apply-rescue", hotfixMigrateRescuePayload(guide)); noteErr != nil {
						return fmt.Errorf("%w；也寫不下 rescue 回報的執行紀錄：%v", err, noteErr)
					}
				}
				return err
			}
			result, agents, err := hotfix.ParseMigrateResult(res.Stdout)
			if err != nil {
				return fmt.Errorf("套用的 ansible-playbook 結束碼是 0，但%w；先依 runbook 檢查 A 與 B 的狀態", err)
			}
			if err := note(ctx, "hotfix-apply-outcome", "apply-outcome", hotfixMigrateResultPayload(result, agents)); err != nil {
				return fmt.Errorf("寫不下套用結果的執行紀錄：%w", err)
			}
			if err := hotfix.JudgeMigrateResult(result, agents, from, to, version); err != nil {
				return fmt.Errorf("%w（沒有自動回復；先依 runbook 檢查 A 與 B 的狀態）", err)
			}
			return nil
		},
		Verify: func(ctx context.Context) error {
			// Success is what the two hosts report now, not that the playbook exited 0.
			fmt.Fprintln(out, "→ 驗收："+hotfix.WazuhManagerMigrateSpec+" 在 B 上的 "+strings.Join(hotfix.MigrateTargetRows(), "、")+"，在 A 上的 "+strings.Join(hotfix.MigrateSourceRows(), "、")+"…")
			var probeEnv []string
			if vault.AskBecomePass {
				// The same single prompt as the other hotfix's acceptance: the probes run with a timeout and no
				// stdin, so the password reaches them through their environment only. It is proven on B (the host
				// that now runs the manager) before any probe uses it.
				password, err := hotfixAcquireBecomePassword(ctx, hotfixManagerVerifyParams{Inventory: inv, Manager: to, Vault: vault, Stdin: stdin, Out: out, Timeout: timeout})
				if err != nil {
					return fmt.Errorf("搬移已完成，但 sudo 密碼沒能取得，驗收沒有執行，不當作成功（沒有自動回復）：%w", err)
				}
				probeEnv = []string{hotfixBecomeEnvName + "=" + password}
			}
			for _, side := range []struct {
				host string
				rows []string
			}{{to, hotfix.MigrateTargetRows()}, {from, hotfix.MigrateSourceRows()}} {
				rows, err := hotfixMigrateVerify(ctx, hotfixMigrateVerifyParams{Inventory: inv, Host: side.host, Rows: side.rows, Stage: decision.Stage, Vault: vault, Writer: writer, ProbeEnv: probeEnv})
				if err != nil {
					return fmt.Errorf("搬移已完成，但 %s 在 %s 上的驗收沒能執行，不當作成功（沒有自動回復）：%w", hotfix.WazuhManagerMigrateSpec, side.host, err)
				}
				if err := judgeManagerVerifyRows(rows, side.host, side.rows); err != nil {
					return fmt.Errorf("搬移已完成，但 %s 上的驗收沒有通過，不當作成功（沒有自動回復）：%w", side.host, err)
				}
			}
			return nil
		},
		// A second identical run is refused by design (the source carries migrated-away.json, and the target is no
		// longer fresh), so there is no idempotency rerun to make.
		IdempotencyPolicy: delivery.IdempotencyNever,
		RollbackPolicy:    delivery.RollbackNone,
	}
	_, err = transaction.RunResult(ctx)
	finished = true // RunResult wrote the terminal event (or reported why it could not)
	switch {
	case err == nil:
	case errors.Is(err, errPreviewOnlyStop):
		fmt.Fprintln(out, "✅ --preview-only：偵測完成，沒有變更任何東西。")
		return nil
	case errors.Is(err, errHotfixDeclined):
		fmt.Fprintln(out, "已取消，沒有變更任何東西。")
		return nil
	default:
		return err
	}

	fmt.Fprintf(out, "\n✅ manager %s 已從 %s 搬到 %s（資料驗收通過、agent 已切換、%s 上的 C1–C7、C11–C13 與 %s 上的 C8–C11 都通過）。\n", version, from, to, to, from)
	fmt.Fprintf(out, "%s 的容器已停止、volume 仍在（C8、C9 已驗收），保留作為回復點；本指令沒有修改 inventory，也不會刪除 %s 上的冷備份（沒有驗收列檢查它）。\n", from, from)
	fmt.Fprintf(out, "接著：\n  1. 請把 wazuh-manager group 從 %s 換成 %s（inventory 與 hosts.yml 都要改）；沒換之前不要對 %s 跑 pilot deploy。\n", from, to, from)
	fmt.Fprintln(out, "  2. 檢查其他可能直連舊 manager 位址的消費者（手寫的 dashboard bookmark、外部 API client 等）：本指令只切換 wazuh-fim 的 manager 位址別名。")
	return nil
}

// hotfixMigrateRunMetadata is the immutable audit summary of the run: the command, the two hosts and the names
// (never values) of what is pinned. No value from the operator's vars file or the vault belongs here.
func hotfixMigrateRunMetadata(from, to string) map[string]any {
	mode := "interactive"
	switch {
	case hotfixMigrateForceFlag:
		mode = "force"
	case hotfixMigratePreviewOnlyFlag:
		mode = "preview-only"
	}
	return map[string]any{
		"hotfix":      "wazuh-manager-migrate",
		"mode":        mode,
		"source_host": from,
		"target_host": to,
		"verify_spec": hotfix.WazuhManagerMigrateSpec,
		"verify_rows": map[string]any{"target": hotfix.MigrateTargetRows(), "source": hotfix.MigrateSourceRows()},
		"pinned_vars": []string{hotfix.MigrateSourceVar, hotfix.MigrateTargetVar, hotfix.MigrateModeVar, hotfix.MigrateConfirmedVersionVar,
			"stage", "confirm_staging", "confirm_prod", "staging_attested_within_hours"},
	}
}

// hotfixMigrateObservationPayload is what the plan recorded: versions, counts and verdicts, nothing else.
func hotfixMigrateObservationPayload(plan hotfix.MigratePlan) map[string]any {
	s, t := plan.Observation.Source, plan.Observation.Target
	return map[string]any{
		"status": "success", "version": s.Version, "agents": s.Agents, "active": s.Active, "bytes": s.Bytes,
		"volumes": s.Volumes, "reader": s.Reader, "target_fresh": t.Fresh, "target_free_bytes": t.FreeBytes,
		"agent_hosts": len(plan.Observation.Agents), "refused": plan.Refused(),
	}
}

// hotfixMigrateResultPayload is what the apply reported: the outcome, the hosts, the version and the counts.
func hotfixMigrateResultPayload(r hotfix.MigrateResult, agents []hotfix.MigrateAgent) map[string]any {
	outcomes := map[string]int{}
	for _, a := range agents {
		outcomes[a.Outcome]++
	}
	return map[string]any{
		"outcome": r.Outcome, "source": r.Source, "target": r.Target, "version": r.Version,
		"agents_switched": r.AgentsSwitched, "agents_pending": r.AgentsPending, "agent_outcomes": outcomes,
	}
}

// hotfixMigrateRescuePayload is the rescue's and the bookkeeping's reports as run evidence: states only, no host
// names or values. A run whose rescue reported nothing readable is recorded as such (reported=false), never as a
// state; the same for the bookkeeping report (cleanup_reported=false). claims_kept is the rescue's decision; the
// cleanup_* states are the results.
func hotfixMigrateRescuePayload(g hotfixMigrateGuide) map[string]any {
	payload := map[string]any{"reported": false, "cleanup_reported": false}
	if g.RescueFound {
		r := g.Rescue
		payload["reported"] = true
		payload["cutover"], payload["target_stopped"], payload["source_resumed"] = r.Cutover, r.TargetStopped, r.SourceResumed
		payload["target_cleaned"], payload["claims_kept"] = r.TargetCleaned, r.ClaimsKept
	}
	if g.CleanupFound {
		c := g.Cleanup
		payload["cleanup_reported"] = true
		payload["cleanup_source_key"], payload["cleanup_target_key"] = c.SourceKey, c.TargetKey
		payload["cleanup_source_claim"], payload["cleanup_target_claim"] = c.SourceClaim, c.TargetClaim
		payload["cleanup_source_journal"], payload["cleanup_target_journal"] = c.SourceJournal, c.TargetJournal
	}
	if g.MoveFinished {
		payload["move_finished"] = true
	}
	return payload
}

// hotfixMigrateArgs is the argv of one ansible-playbook run of the migration playbook. It is never limited:
// the playbook picks its two hosts from pilot_migrate_source and pilot_migrate_target.
//
// The operator's vars file (-e @file, the vault) is still loaded, but it comes FIRST: Ansible gives the last -e
// the highest precedence, so pilot's fixed values (the two hosts, the mode, the confirmed release, the stage
// decision), placed after it, win over anything the file sets. ansibleExtraVarArgs, which the other commands use,
// puts the file last; it is deliberately not used here, because there the file may legitimately override
// pilot's values and here it must not.
func hotfixMigrateArgs(inv string, extra []string, vault vaultInput) []string {
	args := []string{hotfix.WazuhManagerMigratePlaybook, "-i", inv}
	args = append(args, vault.args()...)
	for _, value := range extra {
		args = append(args, "-e", value)
	}
	return append(args, vault.becomeArgs()...)
}

// hotfixMigrateRunPlaybook runs the playbook and judges it by what it reported. ansible.Runner returns a nil
// error for a failed playbook, the failure is only in Result.ExitCode (AGENTS.md 5.8); and a playbook that
// exited 0 without processing both hosts (or with a failed or unreachable one) must not read as success either.
func hotfixMigrateRunPlaybook(ctx context.Context, runner *ansible.Runner, source, target string, args []string, phase string) (*ansible.Result, error) {
	res, err := runner.Run(ctx, args...)
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		return res, hotfixMigrateFailure(res, phase, source, target)
	}
	if err := hotfix.CheckMigrateRecap(res.Stdout, source, target); err != nil {
		if errors.Is(err, ansible.ErrMaskedRecap) && phase == "套用" {
			// The exit status was 0, so the playbook ran to its end: the manager may be on the target already. A
			// recap that cannot be read does not say it did not, and the operator must not run this again blind.
			return res, fmt.Errorf("%s的 ansible-playbook 結束碼是 0，但 %w；搬移可能已完成，先依 runbook 檢查 A 與 B 的狀態，不要直接重跑", phase, err)
		}
		return res, fmt.Errorf("%s的 ansible-playbook 結束碼是 0，但 %w", phase, err)
	}
	return res, nil
}

// hotfixMigrateMovePlay is the banner of the first play that changes a host. A failed run whose output never
// reached it failed in the input gate or the read-only observation, which change nothing.
const hotfixMigrateMovePlay = "PLAY [Wazuh manager migration — move the stack from the source to the target]"

// hotfixMigrateGuide is what a failed apply's output proves about the two hosts: the rescue's report, the closing
// bookkeeping report, and whether the closing result report was printed (the stack move finished).
type hotfixMigrateGuide struct {
	Text         string
	Rescue       hotfix.MigrateRescue
	RescueFound  bool
	Cleanup      hotfix.MigrateCleanup
	CleanupFound bool
	// MoveFinished is true when the run printed PILOT_MIGRATE_RESULT outcome=migrated: B holds the data and A stays
	// stopped, whatever failed afterwards.
	MoveFinished bool
}

// hotfixMigrateRescueGuidance is what a failed apply tells the operator, built only from what the run reported:
// the rescue's own one-line report (return codes and the helpers' answers), the bookkeeping report, and the closing
// result with the agent lines when the stack move finished and a later step failed. When there is none of them it
// says what the output does and does not show. It never states a recovery the run did not prove, never says a claim
// was released that the bookkeeping report does not show, and says "unknown" when a report is absent, masked or of a
// shape the playbook does not print.
func hotfixMigrateRescueGuidance(output, source, target string) hotfixMigrateGuide {
	rescue, found, err := hotfix.ParseMigrateRescue(output)
	if err != nil {
		return hotfixMigrateGuide{Text: "rescue 的回報讀不到（" + err.Error() + "），不知道 " + source + " 與 " + target + " 現在的狀態；不要重跑，先依 runbook 檢查兩台主機，兩者不可同時執行 manager。"}
	}
	cleanup, cleanupFound, _ := hotfix.ParseMigrateCleanup(output)
	guide := hotfixMigrateGuide{Rescue: rescue, RescueFound: found, Cleanup: cleanup, CleanupFound: cleanupFound}
	bookkeeping := hotfix.DescribeMigrateCleanup(output, source, target)
	switch {
	case found:
		guide.Text = rescue.Describe(source, target) + bookkeeping
		return guide
	case !ansible.Masked(output) && !strings.Contains(output, hotfixMigrateMovePlay):
		guide.Text = "失敗發生在第一個會變更主機的 play 之前（輸入檢查、偵測、前置 gate），沒有變更任何東西。"
		return guide
	}
	if result, agents, ok, resultErr := hotfix.ReadMigrateResult(output); resultErr == nil && ok && result.Outcome == hotfix.MigrateOutcomeMigrated {
		// The closing report was printed: the stack move finished (it is printed only after the cutover) and what
		// failed is a step after it. Nothing is rolled back and the source is never started again.
		guide.MoveFinished = true
		guide.Text = "搬移已完成（" + target + " 是資料持有者、" + source + " 維持停止，沒有自動回復），失敗的是搬移之後的步驟；不要重跑。" +
			hotfixMigrateAgentSentence(result, agents) + bookkeeping
		return guide
	}
	guide.Text = "沒有看到 rescue 的回報（rescue 沒有執行，或在回報之前就中斷），不知道 " + source + " 與 " + target + " 現在的狀態；" +
		"不要重跑，先依 runbook 檢查兩台主機，兩者不可同時執行 manager。被殺掉的 run（process 被殺、runner 被取消、逾時）" +
		"會留下 writer claim、journal 與暫時金鑰，也請依 runbook 手動收尾。" + hotfixMigrateSwitchedAgents(output) + bookkeeping
	return guide
}

// hotfixMigrateAgentSentence says, from the closing result's agent lines, which agents were switched and which were
// not.
func hotfixMigrateAgentSentence(result hotfix.MigrateResult, agents []hotfix.MigrateAgent) string {
	var switched, notMoved []string
	for _, a := range agents {
		switch a.Outcome {
		case hotfix.MigrateAgentSwitched:
			switched = append(switched, a.Host)
		case hotfix.MigrateAgentFailed, hotfix.MigrateAgentUnknown:
			notMoved = append(notMoved, a.Host)
		}
	}
	text := fmt.Sprintf("已切換到 B 的 agent：%d 台", len(switched))
	if len(switched) > 0 {
		text += "（" + strings.Join(switched, "、") + "）"
	}
	if len(notMoved) > 0 {
		text += "；沒有切換成功：" + strings.Join(notMoved, "、")
	}
	if result.AgentsPending > 0 {
		text += fmt.Sprintf("；還有 %d 個 agent 沒有在 B 上 Active", result.AgentsPending)
	}
	return text + "。"
}

// hotfixMigrateSwitchedAgents lists the agents the output shows switched, for a run whose other reports are absent.
func hotfixMigrateSwitchedAgents(output string) string {
	agents, err := hotfix.ParseMigrateAgents(output)
	if err != nil {
		return ""
	}
	var switched []string
	for _, a := range agents {
		if a.Outcome == hotfix.MigrateAgentSwitched {
			switched = append(switched, a.Host)
		}
	}
	if len(switched) == 0 {
		return ""
	}
	return "輸出顯示這些 agent 已被切換到 B：" + strings.Join(switched, "、") + "。"
}

func hotfixMigrateFailure(res *ansible.Result, phase, source, target string) error {
	var b strings.Builder
	output := res.Stdout + "\n" + res.Stderr
	fmt.Fprintf(&b, "%s的 ansible-playbook 結束碼 %d", phase, res.ExitCode)
	for _, reason := range hotfix.CoordinatorRefusals(output) {
		fmt.Fprintf(&b, "\n原因（coordinator 的 typed 拒絕）：%s", reason)
	}
	if summary := ansible.FailureSummary(output); summary != "" {
		fmt.Fprintf(&b, "\n%s", summary)
	}
	if phase == "偵測" {
		b.WriteString("\n偵測失敗代表整次拒絕，沒有變更任何東西。")
		return errors.New(b.String())
	}
	guide := hotfixMigrateRescueGuidance(output, source, target)
	b.WriteString("\n套用失敗：" + guide.Text + "可用 --preview-only 重新偵測。")
	return errors.New(b.String())
}

// hotfixMigrateConfirmText is the question the operator answers (default No).
func hotfixMigrateConfirmText(from, to, version string) string {
	return fmt.Sprintf("要把 manager %s 從 %s 搬到 %s 嗎？（會停止 %s 上的 manager、indexer、dashboard，中央停止接收與查詢事件直到切換完成；停機期間 agent 的事件不在資料保證內；搬完後 %s 的資料保留、inventory 要由你改；執行即表示確認這些影響）", version, from, to, from, from)
}

// checkHotfixManagerMigrateInventory refuses early, with a plain message, an inventory the playbook would refuse
// anyway: the source is the one manager the inventory names, the target is another host that has docker.
func checkHotfixManagerMigrateInventory(snapshot deployInventorySnapshot, from, to string) error {
	managers := snapshot.Groups["wazuh-manager"]
	if len(managers) != 1 {
		return fmt.Errorf("inventory 的 wazuh-manager group 必須恰好有一台主機（目前 %d 台）：hotfix 不會猜要搬哪一台", len(managers))
	}
	if managers[0] != from {
		return fmt.Errorf("--from %s 不是 inventory wazuh-manager group 唯一的主機（那一台是 %s）", from, managers[0])
	}
	if !snapshot.namesHost(to) {
		return fmt.Errorf("--to %s 不在 inventory 裡", to)
	}
	if !stringInList(snapshot.Groups["docker"], to) {
		return fmt.Errorf("--to %s 不在 inventory 的 docker group：目標主機要先有 docker 與 compose（先用 pilot deploy 部署 docker 元件）", to)
	}
	return nil
}

// hotfixMigrateVerifyParams is what the acceptance of one host needs.
type hotfixMigrateVerifyParams struct {
	Inventory string
	// Host is the one inventory host the rows run on; Rows are the spec rows to run there.
	Host  string
	Rows  []string
	Stage string
	Vault vaultInput
	// Writer receives the observations as the run's evidence.
	Writer *store.RunWriter
	// ProbeEnv is extra environment for the probe processes only (the sudo password, never an argv element).
	ProbeEnv []string
}

// hotfixMigrateVerify runs the selected acceptance rows against one host and returns every row it observed. It
// is a variable so a test can stand in for the real probes; the production value is the same VerifySpecTool
// `pilot deploy` and `pilot verify` use, writing its observations to the run's evidence.
var hotfixMigrateVerify = func(ctx context.Context, p hotfixMigrateVerifyParams) ([]tools.VerifyRow, error) {
	selected := map[string]bool{}
	for _, id := range p.Rows {
		selected[id] = true
	}
	runtime := deployAnsibleRuntimeFromContext(ctx)
	tool := &tools.VerifySpecTool{
		Inventory: p.Inventory, Limit: p.Host, Host: p.Host, EvidenceWriter: p.Writer,
		Stage: p.Stage, SelectedComponents: map[string]bool{hotfixManagerRecordComponent: true}, SelectedRowIDs: selected,
		// The acceptance is read-only: no effect for a v1 spec, and if the spec ever moves to v2 and a selected row is
		// isolatedMutation, Execute refuses instead of authorizing it.
		AllowIsolatedMutation: false, VaultArgs: p.Vault.args(), ProbeEnv: p.ProbeEnv,
		Env: runtime.Env, TempDir: runtime.TempDir,
	}
	result, err := tool.Execute(ctx, json.RawMessage(fmt.Sprintf(`{"spec_path":%q}`, hotfix.WazuhManagerMigrateSpec)))
	if err != nil {
		return nil, err
	}
	if result.IsError {
		return nil, errors.New(strings.TrimSpace(result.Content))
	}
	return tools.ReadNDJSON(result.Content)
}
