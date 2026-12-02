package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/hotfix"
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
const hotfixMgrUpDefaultTimeout = "2h"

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
     provenance 檢查、停機之後的步驟要到套用時才執行，仍可能失敗（失敗時 coordinator 會回復）。
  3. 確認（預設 No）後才套用 coordinator 的升級交易：停止三個容器、冷備份、只換 image、驗證；
     失敗會回復舊版本與舊資料。
  4. 套用後再讀一次 manager 的原生版本，必須是 4.14.11 才算完成。

目標版本、單次升級授權（wazuh_upgrade）、rsyslog 重送確認（wazuh_ack_rsyslog_downtime_and_replay）
與 stage 決定都由 pilot 固定帶入，沒有任何旗標或答案可以改變。操作者的 vars 檔（--force 會自動採用
<inventory 目錄>/.vault/main.yaml）仍會被載入，但 pilot 固定的值排在最後、優先序最高：vars 檔裡同名的
變數（不同的 wazuh_docker_version、wazuh_upgrade、stage、confirm_*）改不了它們；-e 的優先序也高於
inventory 的 group_vars／host_vars。執行本指令即表示確認升級期間停機、以及（manager 已有主機 rsyslog
reader 時）共用 rsyslog 停機與可能重送造成的重複事件。本指令不會遷移或變更轉送設定。

--timeout（預設 2h）是每次 ansible 呼叫（偵測、預覽、套用各自計時）的上限，不是預期時間：vm-target 上的升級約 7 分鐘
（manager 約 8.7 GiB 的 docker volume，含冷備份與換 image），正式環境的資料量大得多，備份時間隨資料量成長。逾時會讓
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
	extra := append(hotfix.ManagerUpgradeExtraVars(), "stage="+decision.Stage)
	extra = append(extra, decision.ConfirmVars...)

	fmt.Fprintln(out, "→ 唯讀偵測：讀 manager 目前的原生版本…")
	current, err := hotfixManagerObserve(ctx, timeout, inv, manager, vault, stdin)
	if err != nil {
		return err
	}
	fmt.Fprintln(out)
	plan := hotfix.PlanManagerUpgrade(manager, current)
	plan.RenderPlan(out)
	fmt.Fprintln(out)
	switch plan.Action {
	case hotfix.ManagerAlreadyAtTarget:
		fmt.Fprintln(out, "✅ manager 已是目標版本，沒有任何東西被執行。")
		return nil
	case hotfix.ManagerRefuse:
		return fmt.Errorf("hotfix 拒絕，沒有變更任何東西：%s", plan.Reason)
	}

	fmt.Fprintln(out, "→ 預覽（--check --diff）：只問 coordinator 這次升級會不會被接受，不改動任何東西…")
	if _, err := hotfixManagerRunPlaybook(ctx, runner, manager, hotfixManagerUpgradeArgs(inv, manager, extra, vault, true), "預覽"); err != nil {
		return err
	}
	fmt.Fprintf(out, "✅ 預覽通過：coordinator 在預覽階段的判斷（轉換表、登記表、reader 資格、容量、Compose 版本一致性）都沒有拒絕 %s → %s；沒有變更任何東西。canary、image 下載與 provenance 檢查、停機之後的步驟要到套用時才執行。\n", current, hotfix.WazuhManagerUpgradeTarget)
	if hotfixMgrUpPreviewOnlyFlag {
		fmt.Fprintln(out, "✅ --preview-only：沒有變更任何東西。")
		return nil
	}

	if !runConfirmPrompt(promptExecutionConfirmApply, hotfixManagerUpgradeConfirmText(manager, current), false) {
		fmt.Fprintln(out, "已取消，沒有變更任何東西。")
		return nil
	}

	fmt.Fprintln(out, "→ 套用 coordinator 的升級交易…")
	applyRunner := *runner
	applyRunner.StdoutWriter = out
	if _, err := hotfixManagerRunPlaybook(ctx, &applyRunner, manager, hotfixManagerUpgradeArgs(inv, manager, extra, vault, false), "套用"); err != nil {
		return err
	}

	// Success is what the manager reports now, not that the playbook exited 0.
	after, err := hotfixManagerObserve(ctx, timeout, inv, manager, vault, stdin)
	if err != nil {
		return fmt.Errorf("升級的 ansible-playbook 結束了，但事後讀不到 manager 的版本，不當作成功：%w", err)
	}
	if after != hotfix.WazuhManagerUpgradeTarget {
		return fmt.Errorf("升級的 ansible-playbook 結束了，但 manager 回報的版本是 %s（不是 %s），不當作成功；先依 runbook 檢查 coordinator 的狀態", after, hotfix.WazuhManagerUpgradeTarget)
	}
	fmt.Fprintf(out, "\n✅ manager %s 已升級 %s → %s（原生版本已重新讀取確認）。\n", manager, current, after)
	fmt.Fprintf(out, "接著：\n  1. 用設定變更把 wazuh_docker_version: %q 補進 manager group 的 inventory（否則之後的一般部署會因降級保護在 wazuh-manager 被拒）。\n", hotfix.WazuhManagerUpgradeTarget)
	fmt.Fprintln(out, "  2. 驗收：pilot verify docs/verification/wazuh-manager.md（C1–C3、C12），並以 agent_control -i 確認 agent 與 manager 的版本。")
	return nil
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
	if hosts, _ := playRecapHosts(res.Stdout); !hosts[manager] {
		return res, fmt.Errorf("%s的 ansible-playbook 結束碼是 0，但 PLAY RECAP 沒有 manager %s：沒有任何主機被處理（--limit 或 target_group 沒有選到它），不當作成功", phase, manager)
	}
	return res, nil
}

func hotfixManagerFailure(res *ansible.Result, phase string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s的 ansible-playbook 結束碼 %d", phase, res.ExitCode)
	for _, reason := range hotfix.CoordinatorRefusals(res.Stdout + "\n" + res.Stderr) {
		fmt.Fprintf(&b, "\n原因（coordinator 的 typed 拒絕）：%s", reason)
	}
	if phase == "預覽" {
		b.WriteString("\n預覽失敗代表整次拒絕，沒有變更任何東西。")
	} else {
		b.WriteString("\n升級交易失敗時 coordinator 會回復舊版本與舊資料並回報（見上方輸出）；被中斷的升級（process 被殺、runner 被取消）" +
			"請依 runbook 的 break-glass 程序處理，不要直接重跑。可用 --preview-only 重新讀取 manager 的版本。")
	}
	return errors.New(b.String())
}

// hotfixManagerObserve reads the manager's native release through the coordinator's read-only observation,
// run as an ad-hoc command on the one manager host. Anything it cannot read exactly (a host that cannot be
// reached, a coordinator that is not installed or refuses, a report that is not one stable 4.14.x release)
// is a refusal: the command never acts on a guess.
func hotfixManagerObserve(ctx context.Context, timeout time.Duration, inv, manager string, vault vaultInput, stdin io.Reader) (string, error) {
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
	var doc adHocCallbackDoc
	text := stdout.String()
	if start := strings.Index(text, "{"); start >= 0 {
		_ = json.Unmarshal([]byte(text[start:]), &doc)
	}
	for _, play := range doc.Plays {
		for _, task := range play.Tasks {
			result, ok := task.Hosts[manager]
			if !ok {
				continue
			}
			switch {
			case result.Unreachable:
				return "", fmt.Errorf("連不上 manager %s，讀不到版本，整次拒絕、沒有變更任何東西", manager)
			case result.Failed || result.RC != 0:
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
