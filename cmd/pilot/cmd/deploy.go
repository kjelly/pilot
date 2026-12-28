// deploy.go implements `pilot deploy`, an interactive promptui wizard
// that lets someone unfamiliar with Ansible run a real deployment
// without hand-assembling an `ansible-playbook ...` command line.
//
// It does not reimplement any deployment logic — it only walks the
// user through the same decisions DELIVERY.md documents (inventory
// path, preflight, full-site vs. single-component, stage gate,
// vault secrets, dry-run vs. apply) and then shells out to
// ansible-playbook via internal/ansible.Runner, streaming output live.
package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"
	"golang.org/x/term"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/childproc"
	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/delivery"
	"github.com/kjelly/pilot/internal/factcache"
	"github.com/kjelly/pilot/internal/identitylock"
	"github.com/kjelly/pilot/internal/inventory"
	"github.com/kjelly/pilot/internal/outbound"
	"github.com/kjelly/pilot/internal/spec"
	"github.com/kjelly/pilot/internal/sshcontrol"
	"github.com/kjelly/pilot/internal/sshdial"
	"github.com/kjelly/pilot/internal/store"
	"github.com/kjelly/pilot/internal/tools"
)

var deployInventoryFlag string
var deployDirFlag string
var deployTimeoutFlag string
var deployActionFlag string
var deployShowExperimental bool
var deployPlanComponents []string
var deployComponentFlags []string
var deployActionsPath string
var deployPresentation bool
var deployTracePath string
var deployForceFlag bool
var deployPreviewOnlyFlag bool

// stageFlag and stagingAttestedHoursFlag back --stage and
// --staging-attested-within-hours on both deploy and reconcile, which share
// promptStageDecision.
var stageFlag string

// limitFlag backs --limit on deploy and reconcile: the answer to the limit
// prompt, so a --force/--preview-only run (which takes every default) can still
// be limited to some hosts. Interactively it pre-fills the prompt.
var limitFlag string
var stagingAttestedHoursFlag string

// deployStdinIsTerminal is a variable so tests can simulate a missing TTY.
var deployStdinIsTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

type deployAnsibleRuntime struct {
	Env     []string
	TempDir string
	LogPath string

	// SSHControlDir is the directory Env's ANSIBLE_SSH_ARGS points its
	// ControlPath at (see ensureSSHControlDir). Exposed separately (not just
	// baked into Env) so a caller that needs a *scoped* ControlPath (see
	// scopedDiagnoseAnsibleRuntime) can rebuild ANSIBLE_SSH_ARGS without
	// parsing it back out of the opaque Env string.
	SSHControlDir string
}

// sshControlBaseEnv overrides the directory ensureSSHControlDir puts
// ControlMaster socket directories in (see sshcontrol.BaseEnv).
const sshControlBaseEnv = sshcontrol.BaseEnv

// ensureSSHControlDir returns, creating it if needed, the private directory
// for dataDir's SSH ControlMaster sockets:
// <sshcontrol.Base()>/pilot-ssh-<uid>-<first 4 bytes of sha256(abs dataDir), hex>.
// One directory per data dir keeps the previous isolation, so a workspace
// never reuses another workspace's authenticated master. The sockets inside
// are named by %C, a fixed-length hash, so the whole path stays about 75
// bytes however deep the data dir is and however long the host name is.
// sshcontrol.Ensure rejects an existing path that is a symlink or owned by
// another user and tightens loose permissions.
func ensureSSHControlDir(dataDir string) (string, error) {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return "", fmt.Errorf("resolve data directory %s: %w", dataDir, err)
	}
	dir := sshcontrol.Dir("ssh", abs)
	if err := sshcontrol.Ensure(dir); err != nil {
		return "", err
	}
	return dir, nil
}

type deployAnsibleEnvKey struct{}

// prepareDeployAnsibleRuntime keeps every controller-side Ansible artifact
// for a deploy under data-dir, except the SSH ControlMaster sockets, which
// need a short path (see ensureSSHControlDir). Remote module files
// intentionally remain on their managed host; they cannot be stored on the
// controller.
func prepareDeployAnsibleRuntime(dir string) (deployAnsibleRuntime, error) {
	root := filepath.Join(dir, "ansible")
	home := filepath.Join(root, "home")
	tmp := filepath.Join(root, "tmp")
	// factcache owns this location: vm-target and docker-target drop the
	// cached facts of hosts they recreate from the same directory.
	factCache := factcache.RuntimeDir(dir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return deployAnsibleRuntime{}, fmt.Errorf("create Ansible data directory %s: %w", root, err)
	}
	logPath := filepath.Join(root, "ansible.log")
	if err := ansible.MaintainLog(logPath); err != nil {
		return deployAnsibleRuntime{}, fmt.Errorf("maintain Ansible log: %w", err)
	}
	for _, path := range []string{home, tmp, factCache} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return deployAnsibleRuntime{}, fmt.Errorf("create Ansible data directory %s: %w", path, err)
		}
	}
	sshControl, err := ensureSSHControlDir(dir)
	if err != nil {
		return deployAnsibleRuntime{}, err
	}
	env := []string{
		"ANSIBLE_HOME=" + home,
		"ANSIBLE_LOCAL_TEMP=" + tmp,
	}
	// The cache plugin and directory (<data-dir>/ansible/fact-cache) are
	// spelled out only in factcache, whose DropAll cleans the same
	// directory when vm-target or docker-target recreate a host.
	env = append(env, factcache.RuntimeEnv(dir)...)
	env = append(env,
		"ANSIBLE_LOG_PATH="+logPath,
		"ANSIBLE_SSH_ARGS=-o ControlMaster=auto -o ControlPath="+strconv.Quote(sshcontrol.ControlPath(sshControl))+" -o ControlPersist=60s",
		"ANSIBLE_RETRY_FILES_ENABLED=False",
		// Collapses each task to one SSH round-trip instead of a
		// separate sftp-and-exec per task; safe because every target
		// image pilot provisions has no sudoers `requiretty`.
		"ANSIBLE_PIPELINING=True",
		// Default forks is 5, which serializes host 6+ behind the
		// first batch on any play targeting a full topology (site.yml)
		// or a wide overlay group. Only widens per-play SSH
		// concurrency — task/role order (e.g. FreeIPA server before
		// client, Wazuh manager before agent) is unaffected.
		"ANSIBLE_FORKS=20",
	)
	return deployAnsibleRuntime{
		TempDir:       tmp,
		SSHControlDir: sshControl,
		LogPath:       logPath,
		Env:           env,
	}, nil
}

func withDeployAnsibleRuntime(ctx context.Context, runtime deployAnsibleRuntime) context.Context {
	return context.WithValue(ctx, deployAnsibleEnvKey{}, runtime)
}

func deployAnsibleRuntimeFromContext(ctx context.Context) deployAnsibleRuntime {
	runtime, _ := ctx.Value(deployAnsibleEnvKey{}).(deployAnsibleRuntime)
	return runtime
}

type isolatedChildrenKey struct{}

// withIsolatedChildren marks ctx as the context of a command that cancels it
// on SIGINT, SIGTERM and SIGHUP itself, which is what lets the Ansible
// commands built from it run in their own session (childproc.Isolate): the
// terminal's signals no longer reach them, so pilot has to, and ctx ending
// kills them together with everything they started. Only the Go preview of
// pilot reconcile (spec §2.5) sets it; every other caller of
// deployAnsibleCommand keeps the process group and the exec.CommandContext
// behaviour it has always had.
func withIsolatedChildren(ctx context.Context) context.Context {
	return context.WithValue(ctx, isolatedChildrenKey{}, true)
}

func isolatedChildrenFromContext(ctx context.Context) bool {
	isolated, _ := ctx.Value(isolatedChildrenKey{}).(bool)
	return isolated
}

func deployAnsibleCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, name, args...)
	if runtime := deployAnsibleRuntimeFromContext(ctx); len(runtime.Env) > 0 {
		command.Env = append(os.Environ(), runtime.Env...)
	}
	if isolatedChildrenFromContext(ctx) {
		childproc.Isolate(command)
	}
	return command
}

var deployCmd = &cobra.Command{
	Use:   "deploy",
	Short: "互動式部署精靈 — 不需要熟悉 ansible-playbook 也能佈署",
	Long: `pilot deploy 用問答的方式引導你完成一次佈署：挑 inventory、挑要
套用的元件(或全站)、挑 stage(sandbox/staging/prod)、決定要不要先預覽
(--check --diff)，最後才真正執行 ansible-playbook，過程全程印出真實輸出。

這是 DELIVERY.md 手動組指令的替代路徑，行為完全一致(同一套 stage/confirm
gate、同一份 Playbook 對照表)——熟悉 Ansible 的人仍可以照 DELIVERY.md 手動執行。

` + identityLockDeployHelp,
	RunE: runDeploy,
}

func init() {
	deployCmd.Flags().StringVar(&deployDirFlag, "dir", ".", "workspace directory containing inventory.yml and hosts.yml (default: current directory)")
	deployCmd.Flags().StringVarP(&deployInventoryFlag, "inventory", "i", "inventory.yml", "預先填入的 inventory 路徑(精靈仍會再問一次，可直接按 Enter 採用)")
	deployCmd.Flags().StringVar(&deployTimeoutFlag, "timeout", "30m", "每次 ansible-playbook 呼叫(preflight/預覽/套用，各自獨立計時)的逾時上限，Go duration 格式(例如 45m、1h30m)；跑得比這個久會被強制中止")
	deployCmd.Flags().StringVar(&deployActionFlag, "action", "apply", "contract lifecycle action: apply, upgrade, or decommission (only declared actions may run)")
	deployCmd.Flags().StringArrayVar(&deployComponentFlags, "component", nil, "deploy a contract component instead of the scope/component prompts; repeatable")
	deployCmd.Flags().BoolVar(&deployShowExperimental, "show-experimental", false, "include experimental contract components after their evidence requirement is reviewed")
	deployCmd.Flags().StringVar(&deployActionsPath, "actions", "", "以 JSON scenario 自動回答 deploy TUI prompts")
	deployCmd.Flags().BoolVar(&deployPresentation, "presentation", false, "自動操作時顯示教學步驟與 prompt 畫面")
	deployCmd.Flags().StringVar(&deployTracePath, "trace-out", "", "將 automation prompt 以 JSONL 寫入指定檔案")
	deployCmd.Flags().BoolVar(&deployForceFlag, "force", false, "不顯示互動提示：各欄位採用精靈顯示的預設值，但預覽成功後會直接執行正式套用(略過預設為 No 的「要接著套用真正的變更嗎？」與正式套用確認)")
	deployCmd.Flags().BoolVar(&deployPreviewOnlyFlag, "preview-only", false, "不顯示互動提示：跟 --force 一樣採用精靈顯示的預設值，但只跑預覽(--check --diff)，不做正式套用；預覽通過才以結束碼 0 結束")
	deployCmd.Flags().StringVar(&limitFlag, "limit", "", "只對這些主機(或 Ansible 的主機樣式)執行，等同回答「要限定只套用到某台主機嗎？」；--force/--preview-only 也適用。其餘主機仍留在 inventory，只是不執行 play")
	deployCmd.Flags().StringVar(&stageFlag, "stage", "", "直接指定 stage(sandbox、staging、prod)，不再詢問；在指令列指定 staging/prod 即視為確認(等同 -e confirm_staging=true / confirm_prod=true)；--force/--preview-only 沒帶 --stage 時一律是 sandbox")
	deployCmd.Flags().StringVar(&stagingAttestedHoursFlag, "staging-attested-within-hours", "", "--stage prod 必填：上次 staging 驗證距今幾小時(0-168)")
	deployPlanCmd.Flags().StringArrayVar(&deployPlanComponents, "component", nil, "contract component to include; repeatable")
	deployCmd.AddCommand(deployPlanCmd)
	deployGraphCmd.Flags().StringVar(&deployGraphDirFlag, "dir", ".", "workspace directory containing inventory.yml (default: current directory)")
	deployGraphCmd.Flags().StringVarP(&deployGraphInventoryFlag, "inventory", "i", "inventory.yml", "inventory 路徑，用來解析每個角色 group 有哪些主機")
	deployGraphCmd.Flags().StringVar(&deployGraphViewFlag, "view", "component", "拓樸圖視角：component（元件依賴樹）、host（以主機為主，含跨主機依賴）、both（兩者都印）")
	deployCmd.AddCommand(deployGraphCmd)
	rootCmd.AddCommand(deployCmd)
}

var (
	deployGraphDirFlag       string
	deployGraphInventoryFlag string
	deployGraphViewFlag      string
)

var deployGraphCmd = &cobra.Command{
	Use:   "graph",
	Short: "顯示這份 inventory 的完整部署拓樸圖（元件、主機落點、依賴關係）",
	Long: `pilot deploy graph 讀 contracts/ 的依賴宣告，投影到你指定的
inventory 上，用 ASCII 圖畫出整體拓樸。純唯讀，不會變更任何東西，適合在
pilot deploy 前先看清楚整體拓樸。

--view 選擇視角：
  component（預設）依賴樹：元件先後（必要／選填）、落在哪台主機、每台承載彙總
  host              以主機為主：每台承載哪些角色、資源總和、跨主機服務依賴
  both              兩種視角都印`,
	Args: cobra.NoArgs,
	RunE: runDeployGraph,
}

func runDeployGraph(cmd *cobra.Command, _ []string) error {
	switch deployGraphViewFlag {
	case "component", "host", "both":
	default:
		return fmt.Errorf("--view 只接受 component、host 或 both（收到 %q）", deployGraphViewFlag)
	}
	root, err := resolveContractRoot("")
	if err != nil {
		return err
	}
	loader, err := contract.NewLoader(root)
	if err != nil {
		return err
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		return err
	}
	runtime, err := prepareDeployAnsibleRuntime(resolvePilotDataDir())
	if err != nil {
		return err
	}
	ctx := withDeployAnsibleRuntime(cmd.Context(), runtime)
	out := cmd.OutOrStdout()
	graphInventory := workspacePath(deployGraphDirFlag, deployGraphInventoryFlag)
	resolvedInv, notice, cleanup, err := expandIfSimplifiedHosts(graphInventory)
	if err != nil {
		return err
	}
	defer cleanup()
	if notice != "" {
		fmt.Fprintln(out, notice)
	}
	groups, err := resolveInventoryGroups(ctx, resolvedInv)
	if err != nil {
		return err
	}
	topo := buildInventoryTopology(catalog, groups)
	if deployGraphViewFlag == "component" || deployGraphViewFlag == "both" {
		renderInventoryTopology(out, topo, graphInventory)
	}
	if warning := siemReceiverWarning(topo); warning != "" {
		fmt.Fprintf(out, "⚠️  %s\n", warning)
	}
	if deployGraphViewFlag == "both" {
		fmt.Fprintln(out)
	}
	if deployGraphViewFlag == "host" || deployGraphViewFlag == "both" {
		renderHostTopology(out, topo, graphInventory)
	}
	return nil
}

var deployPlanCmd = &cobra.Command{
	Use:   "plan --component <id> [--component <id>...]",
	Short: "Show the contract-derived dependency plan without mutating hosts",
	Args:  cobra.NoArgs,
	RunE:  runDeployPlan,
}

func runDeployPlan(cmd *cobra.Command, _ []string) error {
	if len(deployPlanComponents) == 0 {
		return fmt.Errorf("at least one --component is required")
	}
	root, err := resolveContractRoot("")
	if err != nil {
		return err
	}
	loader, err := contract.NewLoader(root)
	if err != nil {
		return err
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		return err
	}
	plan, err := delivery.PlanComponents(catalog, deployPlanComponents, deployShowExperimental)
	if err != nil {
		return err
	}
	showComponentDeploymentOrder(cmd.OutOrStdout(), plan)
	return nil
}

// errDeployAborted marks a wizard step the user explicitly cancelled
// (Ctrl-C, Ctrl-D, or a "no" on a safety confirmation). runDeploy
// treats it as a clean, silent exit rather than a real failure.
var errDeployAborted = errors.New("已取消")

// errPreflightRejected distinguishes stopping after a failed preflight from a clean cancellation.
var errPreflightRejected = errors.New("前置檢查失敗，已停止部署")

func runDeploy(cmd *cobra.Command, args []string) error {
	if deployForceFlag && deployPreviewOnlyFlag {
		return fmt.Errorf("--force 不能與 --preview-only 同時使用")
	}
	if err := validateStageFlags(stageFlag, stagingAttestedHoursFlag); err != nil {
		return err
	}
	if err := validateLimitFlag(limitFlag); err != nil {
		return err
	}
	if deployActionsPath != "" {
		if len(deployComponentFlags) > 0 {
			return fmt.Errorf("--component 不能與 --actions 同時使用(scenario 自己回答 component)")
		}
		if limitFlag != "" {
			return fmt.Errorf("--limit 不能與 --actions 同時使用(scenario 自己回答 limit)")
		}
		if deployForceFlag {
			return fmt.Errorf("--force 不能與 --actions 同時使用")
		}
		if deployPreviewOnlyFlag {
			return fmt.Errorf("--preview-only 不能與 --actions 同時使用")
		}
		if stageFlag != "" {
			return fmt.Errorf("--stage 不能與 --actions 同時使用(scenario 自己回答 stage)")
		}
		return runStandalonePromptWorkflow(cmd, "deploy", deployActionsPath, deployPresentation, deployTracePath)
	}
	return runDeployInteractive(cmd, args)
}

func runDeployInteractive(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	// Validate the entire explicit selection before preparing controller state,
	// regenerating inventory, or migrating any roster. A bad final ID must not
	// leave side effects from an earlier valid ID.
	if len(deployComponentFlags) > 0 {
		if _, _, err := selectedDeployCatalog(deployComponentFlags, deployActionFlag); err != nil {
			return err
		}
	}

	// --force and --preview-only answer every prompt through the automation
	// driver, so it must be installed before the TTY gate: that is what lets
	// `pilot deploy --force` run from CI, cron, or `ssh host pilot deploy --force`.
	// --preview-only differs only in leaving forceApply off, so the
	// after-preview apply question keeps its default No.
	var defaults *promptAutomation
	if deployForceFlag || deployPreviewOnlyFlag {
		defaults = &promptAutomation{useDefaults: true, forceApply: deployForceFlag, previewOnly: deployPreviewOnlyFlag && len(deployComponentFlags) > 0}
		oldPrompt := activePromptAutomation
		activePromptAutomation = defaults
		defer func() { activePromptAutomation = oldPrompt }()
	}

	if !promptWorkflowAllowsNonTTY(deployStdinIsTerminal()) {
		return fmt.Errorf("pilot deploy 需要互動式終端機(TTY)才能問問題；非互動場景請加 --force（全部採用預設值並直接套用）或 --preview-only（全部採用預設值、只預覽不套用）、用 --actions 指定 JSON scenario 檔，或直接用 ansible-playbook（見 DELIVERY.md）")
	}

	timeout, err := parseDeployTimeout(deployTimeoutFlag)
	if err != nil {
		return err
	}
	runtime, err := prepareDeployAnsibleRuntime(resolvePilotDataDir())
	if err != nil {
		return err
	}
	ctx := withDeployAnsibleRuntime(cmd.Context(), runtime)

	runner := ansible.NewRunner()
	runner.Timeout = timeout
	runner.Env = runtime.Env
	runner.LogPath = runtime.LogPath
	runner.StdoutWriter = out
	runner.StderrWriter = cmd.ErrOrStderr()

	fmt.Fprintln(out, "═══ pilot deploy — 互動式部署精靈 ═══")
	fmt.Fprintln(out, "每一步都可以直接按 Enter 採用預設值；Ctrl-C 隨時可以取消。")
	fmt.Fprintln(out)

	// deployInventoryFlag is already workspace-relative (or absolute) —
	// it must NOT be pre-joined with deployDirFlag here, since the
	// validator below and the `inv :=` line further down both apply
	// workspacePath(deployDirFlag, ...) to whatever the user submits
	// (which defaults to accepting this very value unchanged). Doing the
	// join here too used to double it: with --dir foo and the default
	// inventory.yml, accepting the shown default resolved to
	// foo/foo/inventory.yml instead of foo/inventory.yml (found live
	// while demoing `pilot deploy --dir` against a fresh workspace).
	inventoryDefault := deployInventoryFlag
	invInput, err := runTextPrompt(promptInventory, "Inventory 檔路徑", inventoryDefault, func(path string) error {
		return validateFileExists(workspacePath(deployDirFlag, path))
	})
	if err != nil {
		return abortOrErr(err)
	}
	inv := workspacePath(deployDirFlag, invInput)

	// Best-effort: keep inv fresh relative to a sibling hosts.yml (edited
	// via `pilot edit`) before anything below reads it — see
	// autoRegenerateInventoryFromHosts's doc comment for why this never
	// hard-fails the run.
	if regenerated, genErr := autoRegenerateInventoryFromHosts(cmd.ErrOrStderr(), inv); genErr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "警告：自動重新產生 inventory.yml 失敗（沿用現有檔案）：%v\n", genErr)
	} else if regenerated {
		fmt.Fprintf(out, "已從 hosts.yml 自動重新產生 %s\n", inv)
	}

	// Hard, unskippable gate — runs before even the optional ansible-side
	// preflight below, let alone a real apply. See deploy_completeness.go.
	snapshot, err := loadDeployInventorySnapshot(ctx, inv)
	if err != nil {
		return err
	}
	violations, err := validateDeploymentCompletenessSnapshot(inv, snapshot)
	if err != nil {
		return err
	}
	if len(violations) > 0 {
		return formatCompletenessViolations(violations)
	}
	if err := ensureFreeIPARostersCurrentSnapshot(out, inv, snapshot); err != nil {
		return err
	}

	if runConfirmPrompt(promptTopologyPreview, "要不要先看一下這份 inventory 的拓樸圖？(pilot deploy graph --view both)", true) {
		previewInventoryGraph(out, inv, snapshot)
		fmt.Fprintln(out)
	}

	scopeIdx := 1
	if len(deployComponentFlags) == 0 {
		scopeIdx, err = runSelectPrompt(promptScope, "要佈署什麼？", []string{
			"全站部署(site.yml) — 一次套用 inventory 裡已經填好機器的所有元件",
			"單一元件 — 從清單挑一支 apply playbook",
		})
		if err != nil {
			return abortOrErr(err)
		}
	}

	if scopeIdx == 0 {
		err = runSiteDeploy(ctx, runner, out, inv, snapshot)
	} else {
		err = runCatalogPlaybookDeploy(ctx, runner, out, inv, deployActionFlag, false, snapshot)
	}
	if deployPreviewOnlyFlag {
		if len(deployComponentFlags) > 0 {
			// The batch already accounted for every planned preview, including
			// deferred playbooks. A single passing preview is insufficient.
			return err
		}
		return previewOnlyResult(out, err, defaults.previewPassed)
	}
	return abortOrErr(err)
}

// previewOnlyResult maps a --preview-only run to its exit status. Declining
// the after-preview apply question ends every successful run as
// errDeployAborted, but so would a cancellation before any preview ran, and
// CI must not read that as a passing preview.
func previewOnlyResult(out io.Writer, err error, previewPassed bool) error {
	if err != nil && !errors.Is(err, errDeployAborted) {
		return err
	}
	if !previewPassed {
		return fmt.Errorf("--preview-only：部署在預覽通過之前就停止了，沒有完成任何預覽")
	}
	fmt.Fprintln(out, "✅ --preview-only：預覽通過，沒有套用任何變更。")
	return nil
}

// parseDeployTimeout validates the --timeout flag value used as
// ansible.Runner's per-invocation (preflight/preview/apply, each
// timed independently) wall-clock ceiling. ansible.NewRunner defaults
// this to 30 minutes with no override anywhere in the call chain
// (see internal/ansible/runner.go) — a real apply that runs longer
// than that on a slower host or heavier topology gets silently
// SIGKILLed mid-run with no warning. This flag lets a caller raise
// (or lower) it instead of falling back to a manual ansible-playbook
// invocation outside pilot deploy.
func parseDeployTimeout(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("--timeout 不是合法的 duration(例如 45m、1h30m)：%q: %w", s, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("--timeout 必須是正數：%q", s)
	}
	return d, nil
}

// abortOrErr swallows errDeployAborted (and errors wrapping it) so a
// user-initiated cancel exits 0 instead of printing a scary "Error:".
func abortOrErr(err error) error {
	if errors.Is(err, errDeployAborted) {
		return nil
	}
	return err
}

// ---- shared prompt helpers -------------------------------------------------
//
// The actual prompt/select/confirm screens live in deploy_tui.go
// (runSelectPrompt/runTextPrompt/runConfirmPrompt, on top of the
// internal/tui Huh adapters, which also own the PILOT_DEBUG_MENU item
// dump) — what's left here are the validators every prompt call site
// still uses.

func validateFileExists(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return fmt.Errorf("不能留空")
	}
	if _, err := os.Stat(p); err != nil {
		return fmt.Errorf("找不到檔案: %s", p)
	}
	return nil
}

func validateOptionalKV(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, tok := range strings.Fields(s) {
		if !strings.Contains(tok, "=") {
			return fmt.Errorf("%q 不是 key=value 格式", tok)
		}
	}
	return nil
}

func validateHoursWithinWeek(s string) error {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("請輸入數字(小時)")
	}
	if n < 0 || n > 168 {
		return fmt.Errorf("必須是 0-168 之間(超過 7 天視為沒有效的 staging 驗證)")
	}
	return nil
}

// ---- inventory preview / preflight -----------------------------------------

// previewInventoryGraph renders the same contract-derived topology graph as
// `pilot deploy graph --view both` for the wizard's chosen inventory, so the
// preview a deploy/reconcile operator sees before committing to anything
// matches what they'd get by running that command directly.
func previewInventoryGraph(out io.Writer, inv string, snapshot deployInventorySnapshot) {
	root, err := resolveContractRoot("")
	if err != nil {
		fmt.Fprintf(out, "(無法載入 contracts：%v)\n", err)
		return
	}
	loader, err := contract.NewLoader(root)
	if err != nil {
		fmt.Fprintf(out, "(無法載入 contracts：%v)\n", err)
		return
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		fmt.Fprintf(out, "(無法載入 contracts：%v)\n", err)
		return
	}
	topo := buildInventoryTopology(catalog, snapshot.Groups)
	renderInventoryTopology(out, topo, inv)
	if warning := siemReceiverWarning(topo); warning != "" {
		fmt.Fprintf(out, "⚠️  %s\n", warning)
	}
	fmt.Fprintln(out)
	renderHostTopology(out, topo, inv)
}

// runPreflight offers to run playbooks/preflight.yml before anything
// else is applied. Returns ok=false when the user chose to stop
// instead of continuing past a failed (or skipped) preflight.
// runPreflight runs against the already-resolved execution limit. Callers must
// resolve deployment availability first, so an offline optional host cannot
// fail the SSH portion of a full preflight.
type preflightMode uint8

const (
	preflightFull preflightMode = iota
	preflightStatic
	preflightSkip
)

// deploymentAuthorization is collected once for a reconcile execution plan.
// Its presence means every child deployment has already been authorized by the
// operator and must not open another interactive prompt.
type deploymentAuthorization struct {
	Preflight preflightMode
	Preview   bool
	// PreviewOnly (reconcile --preview-only) previews every playbook in the
	// plan and applies none: each transaction ends in errPreviewOnlyStop once
	// its preview passes, and the plan moves on to the next playbook.
	PreviewOnly bool
	// previewOnlyRecords is what a PreviewOnly plan actually covered, one
	// entry per playbook, for its summary and exit status.
	previewOnlyRecords []previewOnlyRecord
}

// previewOnlyRecord is one playbook of a PreviewOnly plan. Deferred lists the
// unreachable optional hosts availability left out of its scope; when every
// target was deferred nothing ran and Previewed is false.
type previewOnlyRecord struct {
	Playbook  string
	Previewed bool
	Deferred  []string
}

func (a *deploymentAuthorization) recordPreviewOnly(playbook string, previewed bool, deferred []delivery.DeferredHost) {
	hosts := make([]string, 0, len(deferred))
	for _, d := range deferred {
		hosts = append(hosts, d.Host)
	}
	a.previewOnlyRecords = append(a.previewOnlyRecords, previewOnlyRecord{Playbook: playbook, Previewed: previewed, Deferred: hosts})
}

// errPreviewOnlyStop ends a transaction whose preview passed under a
// PreviewOnly authorization. It wraps delivery.ErrCancelled, so the skipped
// apply is recorded as cancelled and never rolled back.
var errPreviewOnlyStop = fmt.Errorf("預覽通過(--preview-only)，略過正式套用：%w", delivery.ErrCancelled)

// previewOnlySummary reports what a PreviewOnly plan covered. Deferred hosts
// of a previewed playbook are listed because the preview did not cover them.
// A playbook whose every target was deferred was not previewed at all, so the
// plan fails rather than pass unverified, matching deploy --preview-only. So
// does a plan with fewer records than planned playbooks, so that a path that
// skips a playbook without recording it cannot pass silently.
func previewOnlySummary(out io.Writer, records []previewOnlyRecord, planned int) error {
	if len(records) != planned {
		return fmt.Errorf("--preview-only：計畫有 %d 支 playbook，但只有 %d 支留下預覽結果", planned, len(records))
	}
	var previewed int
	var notPreviewed []string
	for _, r := range records {
		switch {
		case !r.Previewed:
			notPreviewed = append(notPreviewed, fmt.Sprintf("%s(延後：%s)", r.Playbook, strings.Join(r.Deferred, ", ")))
		case len(r.Deferred) > 0:
			previewed++
			fmt.Fprintf(out, "⚠️  %s 已預覽，但 optional 主機 %s 無法連線而延後，不在這次預覽範圍內。\n", r.Playbook, strings.Join(r.Deferred, ", "))
		default:
			previewed++
		}
	}
	if len(notPreviewed) > 0 {
		return fmt.Errorf("--preview-only：%d 支 playbook 的目標主機全部無法連線而延後，沒有預覽：%s", len(notPreviewed), strings.Join(notPreviewed, "；"))
	}
	if previewed == 0 {
		return fmt.Errorf("--preview-only：計畫中沒有任何 playbook 完成預覽")
	}
	fmt.Fprintf(out, "✅ --preview-only：%d 支 playbook 的預覽都通過，沒有套用任何變更。\n", previewed)
	return nil
}

func promptPreflightMode() (preflightMode, error) {
	idx, err := runSelectPrompt(promptPreflight, "要先跑前置檢查(preflight)嗎？", []string{
		"完整前置檢查(含 SSH 連線測試)",
		"只做靜態檢查(機器還沒開機/還連不上時用；不連線)",
		"跳過前置檢查",
	})
	if err != nil {
		return preflightSkip, err
	}
	return preflightMode(idx), nil
}

func runPreflight(ctx context.Context, runner *ansible.Runner, out io.Writer, inv, limit string) (bool, error) {
	mode, err := promptPreflightMode()
	if err != nil {
		return false, err
	}
	return runPreflightMode(ctx, runner, out, inv, limit, mode, true)
}

// runPreflightMode performs a preselected preflight mode. Reconcile batches
// pass promptOnFailure=false because the operator already authorized the full
// plan; a failed preflight then fails closed instead of pausing between two
// dependency applies for another question.
func runPreflightMode(ctx context.Context, runner *ansible.Runner, out io.Writer, inv, limit string, mode preflightMode, promptOnFailure bool) (bool, error) {
	if mode == preflightSkip {
		return true, nil
	}
	fmt.Fprintln(out, "── 執行 playbooks/preflight.yml ──")
	args := []string{"playbooks/preflight.yml", "-i", inv}
	if limit != "" {
		args = append(args, "--limit", limit)
	}
	if mode == preflightStatic {
		args = append(args, "--tags", "static")
	}
	res, err := runner.Run(ctx, args...)
	if err != nil {
		return false, fmt.Errorf("執行 preflight 失敗: %w", err)
	}
	fmt.Fprintln(out)
	if res.ExitCode == 0 {
		fmt.Fprintln(out, "✅ 前置檢查通過")
		return true, nil
	}
	fmt.Fprintf(out, "❌ 前置檢查沒有全過(結束碼 %d)\n", res.ExitCode)
	if !promptOnFailure {
		return false, nil
	}
	return runConfirmPrompt("preflight.continue_after_failure", "仍要繼續佈署嗎？(不建議 — 上面的錯誤通常代表 inventory 填錯或連不上機器)", false), nil
}

// ---- stage gate -------------------------------------------------------------

// stageDecision is the outcome of asking "sandbox / staging / prod",
// already carrying whatever confirm_* / attestation vars that choice
// requires. The caller still has to attach the stage value itself
// under the right variable name (stage vs. patch_stage for
// os-patch-sla, or both when driving the aggregate site.yml).
type stageDecision struct {
	Stage       string
	ConfirmVars []string // e.g. []string{"confirm_staging=true"}
}

// validateStageFlags rejects a bad --stage/--staging-attested-within-hours
// pair before the wizard touches anything.
func validateStageFlags(stage, attestedHours string) error {
	switch stage {
	case "", "sandbox", "staging":
		if attestedHours != "" {
			return fmt.Errorf("--staging-attested-within-hours 只能搭配 --stage prod")
		}
	case "prod":
		if attestedHours == "" {
			return fmt.Errorf("--stage prod 需要 --staging-attested-within-hours(上次 staging 驗證距今幾小時，0-168)")
		}
		if err := validateHoursWithinWeek(attestedHours); err != nil {
			return fmt.Errorf("--staging-attested-within-hours：%w", err)
		}
	default:
		return fmt.Errorf("--stage 只能是 sandbox、staging 或 prod：%q", stage)
	}
	return nil
}

// validateLimitFlag rejects a --limit that could not be one Ansible host
// pattern on one line; whether the hosts exist is Ansible's check.
func validateLimitFlag(limit string) error {
	if strings.ContainsAny(limit, "\r\n\t ") {
		return fmt.Errorf("--limit 不能含空白或換行(多台主機用逗號分隔)：%q", limit)
	}
	return nil
}

// stageDecisionFromFlag answers promptStageDecision from --stage. Naming
// staging or prod on the command line is the operator's confirmation, so the
// confirm prompts are skipped; the playbooks' stage-vs-environment-group
// assert still guards every host.
func stageDecisionFromFlag(out io.Writer, context, stage, attestedHours string) stageDecision {
	fmt.Fprintf(out, "[%s] stage 由 --stage 指定：%s\n", context, stage)
	switch stage {
	case "staging":
		fmt.Fprintln(out, "⚠️  即將對已歸類進 staging 的機器套用真正的變更。")
		return stageDecision{Stage: "staging", ConfirmVars: []string{"confirm_staging=true"}}
	case "prod":
		fmt.Fprintln(out, "⚠️  即將對已歸類進 prod 的機器套用真正的變更。")
		return stageDecision{
			Stage:       "prod",
			ConfirmVars: []string{"confirm_prod=true", "staging_attested_within_hours=" + strings.TrimSpace(attestedHours)},
		}
	}
	return stageDecision{Stage: "sandbox"}
}

func promptStageDecision(out io.Writer, context string) (stageDecision, error) {
	if stageFlag != "" {
		return stageDecisionFromFlag(out, context, stageFlag, stagingAttestedHoursFlag), nil
	}
	idx, err := runSelectPrompt(promptStage, fmt.Sprintf("[%s] 要套用到哪個 stage？", context), []string{
		"sandbox（預設；沙盒/測試機，不需要額外確認）",
		"staging（測試環境，需要額外確認）",
		"prod（正式環境，需要額外確認 + 近 7 天內的 staging 驗證證明）",
	})
	if err != nil {
		return stageDecision{}, err
	}
	switch idx {
	case 0:
		return stageDecision{Stage: "sandbox"}, nil
	case 1:
		fmt.Fprintln(out, "⚠️  即將對已歸類進 staging 的機器套用真正的變更。")
		if !runConfirmPrompt(promptStageConfirmStaging, "確定要繼續嗎？", false) {
			return stageDecision{}, errDeployAborted
		}
		return stageDecision{Stage: "staging", ConfirmVars: []string{"confirm_staging=true"}}, nil
	case 2:
		fmt.Fprintln(out, "⚠️  即將對已歸類進 prod 的機器套用真正的變更。")
		hours, err := runTextPrompt(promptStageAttestationHours, "上次 staging 驗證距今幾小時？(0-168，即 7 天內)", "24", validateHoursWithinWeek)
		if err != nil {
			return stageDecision{}, err
		}
		_, err = runTextPrompt(promptStageConfirmProd, `為避免手滑，請輸入大寫 "PROD" 以確認要套用到正式環境`, "", func(s string) error {
			if s != "PROD" {
				return fmt.Errorf(`必須完全輸入 "PROD"`)
			}
			return nil
		})
		if err != nil {
			return stageDecision{}, err
		}
		return stageDecision{
			Stage:       "prod",
			ConfirmVars: []string{"confirm_prod=true", "staging_attested_within_hours=" + hours},
		}, nil
	}
	return stageDecision{}, fmt.Errorf("unreachable")
}

// ---- seaweedfs-s3 signed-mode config -----------------------------------------

// defaultSeaweedfsS3ConfigPath is the target-host path seaweedfs-s3-apply.yml
// renders s3.json to (the container-side path is fixed; only this host-side
// bind-mount path is configurable). Matches the convention already used in
// inventories/jelly/group_vars/seaweedfs-s3.yml.
const defaultSeaweedfsS3ConfigPath = "/etc/seaweedfs/s3.json"

// promptSeaweedfsS3Config asks whether to enable SeaweedFS's signed-mode S3
// identity (vs. the sandbox-default anonymous access) and, if so, returns the
// -e seaweedfs_s3_config_path=<path> var — the playbook renders s3.json
// itself from restic_aws_access_key_id/secret (vault), so this is just the
// host-side path, never a locally-authored file. stage=prod already refuses
// anonymous access (see seaweedfs-s3-apply.yml's prod gate), so that case
// skips straight to asking for the path instead of offering to opt out.
func promptSeaweedfsS3Config(out io.Writer, stage string) ([]string, error) {
	defaultPath := defaultSeaweedfsS3ConfigPath
	if stage == "prod" {
		fmt.Fprintln(out, "ℹ️  stage=prod 不允許匿名 S3 存取，一定要設定簽章模式(seaweedfs_s3_config_path)。")
		path, err := runTextPrompt(promptS3ConfigPath, "s3.json 在目標主機上的路徑", defaultPath, nil)
		if err != nil {
			return nil, err
		}
		return []string{"seaweedfs_s3_config_path=" + path}, nil
	}

	idx, err := runSelectPrompt(promptS3AccessMode, "要不要啟用簽章模式 S3 存取？(sandbox 預設可以先跳過，用匿名存取)", []string{
		"不要 — 先用匿名存取(僅適合 sandbox，不建議正式環境)",
		"要 — 啟用簽章模式(預設單一 identity 憑證沿用 restic_aws_access_key_id / restic_aws_secret_access_key，走 vault；restic 設了 restic_s3_prefix 或多把 key 時改成每把 key 一個 identity，且這台 S3 不能同時給 Prometheus／Thanos 使用)",
	})
	if err != nil {
		return nil, err
	}
	if idx == 0 {
		return nil, nil
	}
	path, err := runTextPrompt(promptS3ConfigPath, "s3.json 在目標主機上的路徑", defaultPath, nil)
	if err != nil {
		return nil, err
	}
	return []string{"seaweedfs_s3_config_path=" + path}, nil
}

// ---- cross-role host address auto-detect --------------------------------------
//
// Several apply playbooks take an "IP/FQDN of some other role's host"
// variable (restic_s3_target_host, siem_forward_host, wazuh_manager_host,
// loki_target_host, thanos_s3_target_host, alertmanager_target_host,
// thanos_query_target_host, …), each following the same "that role lives in
// exactly one inventory group" convention. resolveGroupHost/promptAutoHostVar
// below is the one mechanism deployCatalog's autoHostVar entries drive,
// rather than one bespoke resolver per role.

// resolveGroupHost reads the wizard's already-resolved inventory snapshot for
// the first host in a named group and its ansible_host. That keeps every
// auto-host prompt consistent with the topology preview without launching a
// new ansible-inventory process for each prompt. Returns ok=false when the
// group is absent or empty; the caller then offers its manual fallback.
//
// When varName isn't in noFQDNUpgradeVars, the returned value is upgraded
// from the target's ansible_host IP to its FreeIPA FQDN whenever
// fqdnForGroupHost finds it safe to (target enrolled as freeipa-client,
// every one of consumerGroups already resolving via freeipa-dns-client) —
// see that function's doc comment for the exact eligibility rule.
//
// The value goes into an `-e key=value` extra var, which Ansible evaluates, so a
// host whose ansible_host is stored as an `!unsafe` literal that looks like a
// template is refused with a *ansibleliteral.RefusedLiteral (issue #633: the
// literal must not be washed back into a template); err is nil otherwise.
func resolveGroupHost(snapshot deployInventorySnapshot, group, varName string, consumerGroups []string) (host string, ok bool, err error) {
	ip, ipOK, err := parseGroupHostFromInventoryList(snapshot.Raw, group)
	if err != nil {
		return "", false, err
	}
	if !ipOK {
		return "", false, nil
	}
	if !noFQDNUpgradeVars[varName] {
		if fqdn, fqdnOK := fqdnForGroupHost(snapshot.Raw, group, consumerGroups); fqdnOK {
			return fqdn, true, nil
		}
	}
	return ip, true, nil
}

// parseGroupHostFromInventoryList pulls the first host of the named group
// (and its ansible_host, if set) out of `ansible-inventory --list`'s JSON.
// Split out from resolveGroupHost so the parsing logic is testable without
// shelling out to ansible-inventory.
func parseGroupHostFromInventoryList(listJSON, group string) (host string, ok bool, err error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(listJSON), &raw); err != nil {
		return "", false, nil
	}

	var groupData struct {
		Hosts []string `json:"hosts"`
	}
	groupJSON, present := raw[group]
	if !present {
		return "", false, nil
	}
	if err := json.Unmarshal(groupJSON, &groupData); err != nil || len(groupData.Hosts) == 0 {
		return "", false, nil
	}

	var meta struct {
		HostVars map[string]map[string]any `json:"hostvars"`
	}
	if err := json.Unmarshal(raw["_meta"], &meta); err == nil {
		if hv, ok := meta.HostVars[groupData.Hosts[0]]; ok {
			ah, found, refusal := ansibleliteral.VarForEvaluation(groupData.Hosts[0], "ansible_host", hv["ansible_host"])
			if refusal != nil {
				return "", false, refusal
			}
			if found && ah != "" {
				return ah, true, nil
			}
		}
	}
	return groupData.Hosts[0], true, nil
}

// freeipaClientGroup / freeipaDNSClientGroup name the two independent
// inventory groups (contracts.go: "互不相依") a cross-role host var's FQDN
// upgrade depends on: the target must actually carry a FreeIPA A record
// (freeipa-client) and every consumer of the value must already resolve it
// (freeipa-dns-client). Neither membership implies the other.
const (
	freeipaClientGroup    = "freeipa-client"
	freeipaDNSClientGroup = "freeipa-dns-client"
)

// noFQDNUpgradeVars lists cross-role host vars that must always stay an IP
// even when fqdnForGroupHost/fqdnForRoleHost would otherwise allow it.
// freeipa_server_ip feeds freeipa-client-apply.yml's own enrollment
// bootstrap (kinit against the server) — on a host whose inventory entry
// already declares freeipa-dns-client but hasn't actually finished
// applying that playbook yet, resolving the server by its FreeIPA FQDN
// would fail before FreeIPA DNS itself is reachable. Keeping this one var
// IP-only sidesteps that chicken-and-egg case entirely.
var noFQDNUpgradeVars = map[string]bool{
	"freeipa_server_ip": true,
}

// fqdnForGroupHost upgrades targetGroup's resolved host to its FreeIPA FQDN
// when — and only when — it's safe to: the target host is itself a
// freeipa-client (so an A record actually exists) and every host in every
// one of consumerGroups (the group(s) whose group_vars/-e will receive
// this value) already has freeipa-dns-client (so whoever reads the value
// can actually resolve it). An empty consumerGroups, an unresolvable
// consumer group, or a missing freeipa_domain hostvar all conservatively
// return ok=false — the caller falls back to the plain IP exactly as
// before this upgrade existed.
func fqdnForGroupHost(listJSON, targetGroup string, consumerGroups []string) (fqdn string, ok bool) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(listJSON), &raw); err != nil {
		return "", false
	}
	targetHost, ok := firstGroupHost(raw, targetGroup)
	if !ok {
		return "", false
	}
	if !inventoryGroupContains(raw, freeipaClientGroup, targetHost) {
		return "", false
	}
	if len(consumerGroups) == 0 {
		return "", false
	}
	for _, cg := range consumerGroups {
		if !inventoryGroupIsSubsetOf(raw, cg, freeipaDNSClientGroup) {
			return "", false
		}
	}

	var meta struct {
		HostVars map[string]map[string]any `json:"hostvars"`
	}
	if err := json.Unmarshal(raw["_meta"], &meta); err != nil {
		return "", false
	}
	// A template-shaped literal domain is not used (the address stays the plain
	// ansible_host): the FQDN would be passed on as an evaluated extra var.
	domain, _, domainErr := ansibleliteral.VarForEvaluation(targetHost, "freeipa_domain", meta.HostVars[targetHost]["freeipa_domain"])
	if domainErr != nil || domain == "" {
		return "", false
	}
	return targetHost + "." + domain, true
}

// firstGroupHost returns the first host listed under group in raw (an
// already-unmarshaled `ansible-inventory --list` top level), or ok=false
// for an absent or empty group.
func firstGroupHost(raw map[string]json.RawMessage, group string) (host string, ok bool) {
	var data struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.Unmarshal(raw[group], &data); err != nil || len(data.Hosts) == 0 {
		return "", false
	}
	return data.Hosts[0], true
}

func inventoryGroupHosts(raw map[string]json.RawMessage, group string) []string {
	var data struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.Unmarshal(raw[group], &data); err != nil {
		return nil
	}
	return data.Hosts
}

func inventoryGroupContains(raw map[string]json.RawMessage, group, host string) bool {
	for _, h := range inventoryGroupHosts(raw, group) {
		if h == host {
			return true
		}
	}
	return false
}

// inventoryGroupIsSubsetOf reports whether every host in group is also a
// member of supersetGroup. An absent/empty group is treated as NOT a
// subset — resolveGroupHost only calls this once it already knows
// consumerGroups is non-empty, so an empty membership here means the named
// group doesn't actually resolve in this inventory, which must decline the
// upgrade rather than vacuously approve it.
func inventoryGroupIsSubsetOf(raw map[string]json.RawMessage, group, supersetGroup string) bool {
	members := inventoryGroupHosts(raw, group)
	if len(members) == 0 {
		return false
	}
	superset := make(map[string]bool, len(members))
	for _, h := range inventoryGroupHosts(raw, supersetGroup) {
		superset[h] = true
	}
	for _, h := range members {
		if !superset[h] {
			return false
		}
	}
	return true
}

// autoHostVarConsumerGroups returns the DefaultGroup of every deployCatalog
// entry that auto-detects varName, deduped in catalog order. A var can be
// consumed by more than one component (e.g. siem_forward_host by both
// audit-log-forwarding and wazuh-manager) — a site-wide deploy's
// FQDN-eligibility check for it must hold for every one of them, not just
// the first, so callers must NOT stop at one match. Entries with no
// DefaultGroup set are skipped; inventoryGroupIsSubsetOf already treats an
// absent group as ineligible, so omitting it here just keeps the IP
// fallback instead of asserting a false negative some other way.
func autoHostVarConsumerGroups(varName string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, p := range deployCatalog {
		if p.DefaultGroup == "" {
			continue
		}
		for _, av := range p.AutoHostVars {
			if av.Var == varName && !seen[p.DefaultGroup] {
				seen[p.DefaultGroup] = true
				out = append(out, p.DefaultGroup)
			}
		}
	}
	return out
}

// siteAutoHostVars returns every distinct cross-role host variable the
// deploy catalog knows how to auto-detect, deduped by Var in catalog order
// (siem_forward_host and thanos_s3_target_host each appear under two
// components, always with the same source group). The site-wide flow walks
// this list so site.yml runs get the same auto-detection the
// single-component wizard has — before 2026-07-17 only the latter offered
// it, and a site-wide deploy silently relied on the user hand-typing every
// cross-role -e.
// siteAutoHostVarCandidate is what the site-wide wizard offers for av: the host
// the inventory names for it, unless group_vars already holds a real value. A
// host whose address is a template-shaped `!unsafe` literal is an error
// (resolveGroupHost), not a candidate: the offer becomes an `-e key=value`.
func siteAutoHostVarCandidate(snapshot deployInventorySnapshot, workspaceDir string, av autoHostVar) (host string, ok bool, err error) {
	host, ok, err = resolveGroupHost(snapshot, av.Group, av.Var, autoHostVarConsumerGroups(av.Var))
	if err != nil || !ok {
		return "", false, err
	}
	if configured, cfgErr := groupVarsKeyAlreadyConfigured(workspaceDir, av.Var); cfgErr == nil && configured {
		return "", false, nil
	}
	return host, true, nil
}

func siteAutoHostVars() []autoHostVar {
	seen := make(map[string]bool)
	var out []autoHostVar
	for _, p := range deployCatalog {
		for _, av := range p.AutoHostVars {
			if seen[av.Var] {
				continue
			}
			seen[av.Var] = true
			out = append(out, av)
		}
	}
	return out
}

// promptAutoHostVar fills in -e <av.Var>=<ip> automatically when it can
// resolve av.Group's host from inv, falling back to a manual prompt (blank
// = skip; the target playbook treats an unset value however it already
// does today — a hard gate failure for a required destination, or a silent
// feature-skip for an optional one). Asks nothing at all when workspaceDir's
// group_vars already has a real value for av.Var — see
// groupVarsKeyAlreadyConfigured. consumerGroups names the inventory
// group(s) that will actually receive this value (usually just the
// component being deployed) — see resolveGroupHost/fqdnForGroupHost for
// how it gates the IP->FQDN upgrade.
func promptAutoHostVar(out io.Writer, snapshot deployInventorySnapshot, workspaceDir string, av autoHostVar, consumerGroups []string) ([]string, error) {
	if configured, err := groupVarsKeyAlreadyConfigured(workspaceDir, av.Var); err == nil && configured {
		return nil, nil
	}
	host, ok, resolveErr := resolveGroupHost(snapshot, av.Group, av.Var, consumerGroups)
	if resolveErr != nil {
		return nil, resolveErr
	}
	if ok {
		q := fmt.Sprintf("偵測到這份 inventory 的 %s：%s，這次要用它嗎？(-e %s=%s)", av.Label, host, av.Var, host)
		if runConfirmPrompt("auto_host_var."+av.Var+".use_detected", q, true) {
			return []string{av.Var + "=" + host}, nil
		}
	}
	path, err := runTextPrompt(
		"auto_host_var."+av.Var+".value",
		fmt.Sprintf("%s 的 IP/FQDN(-e %s；留空 = 跳過)", av.Label, av.Var),
		"", nil,
	)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, nil
	}
	return []string{av.Var + "=" + path}, nil
}

// ---- vault / secrets --------------------------------------------------------

type vaultInput struct {
	ExtraVarsFile     string // -e @<file>
	VaultPasswordFile string // --vault-password-file <file>
	AskVaultPass      bool   // --ask-vault-pass (needs stdin wired to the terminal)
	AskBecomePass     bool   // --ask-become-pass (sudo password prompt; optional, independent of vault — see becomeArgs)
}

// defaultVaultFile returns the conventional vault vars file path next to an
// inventory (<inventory 目錄>/.vault/main.yaml — see `pilot inventory
// generate`'s skeleton output), or "" if no file exists there.
func defaultVaultFile(inv string) string {
	candidate := filepath.Join(filepath.Dir(inv), ".vault", "main.yaml")
	if _, err := os.Stat(candidate); err != nil {
		return ""
	}
	return candidate
}

// ansibleVaultHeaderPrefix is the fixed literal ansible-vault writes as the
// first bytes of any file it encrypts (e.g. "$ANSIBLE_VAULT;1.1;AES256\n").
// ansible-vault always encrypts the whole file, never just a value inside
// it, so checking this prefix is a reliable way to tell an encrypted vars
// file from a plaintext one without needing the password.
const ansibleVaultHeaderPrefix = "$ANSIBLE_VAULT;"

// isVaultEncrypted reports whether path looks like an ansible-vault
// encrypted file. A read failure (missing/unreadable file) is treated as
// "not encrypted" — validateFileExists already guarantees the path exists
// by the time this is called, and the ansible-playbook run itself is the
// real gate on the file actually being readable.
func isVaultEncrypted(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, len(ansibleVaultHeaderPrefix))
	n, _ := io.ReadFull(f, buf)
	return n == len(buf) && string(buf) == ansibleVaultHeaderPrefix
}

func promptVault(out io.Writer, inv, hint string) (vaultInput, error) {
	if hint != "" {
		fmt.Fprintf(out, "ℹ️  這個元件通常需要：%s\n", hint)
	}

	varsFile := ""
	autoFile := defaultVaultFile(inv)
	if autoFile != "" {
		if runConfirmPrompt(promptVaultUseDefault, fmt.Sprintf("偵測到 %s，這次佈署要用它當密碼變數檔嗎？", autoFile), true) {
			varsFile = autoFile
		}
	}

	if varsFile == "" {
		idx, err := runSelectPrompt(promptVaultNeedFile, "這次佈署需要密碼變數嗎？(例如 FreeIPA/Keycloak 的管理密碼，走 ansible-vault 加密檔)", []string{
			"不需要",
			"需要 — 我有一份 ansible-vault 加密的 vars 檔",
		})
		if err != nil {
			return vaultInput{}, err
		}
		if idx == 0 {
			return vaultInput{}, nil
		}
		varsFile, err = runTextPrompt(promptVaultFile, "vars 檔路徑(ansible-vault 加密過的 yaml)", "", validateFileExists)
		if err != nil {
			return vaultInput{}, err
		}
	}

	if !isVaultEncrypted(varsFile) {
		fmt.Fprintf(out, "ℹ️  %s 沒有加密(不是 ansible-vault 格式)，略過密碼詢問。\n", varsFile)
		return vaultInput{ExtraVarsFile: varsFile}, nil
	}

	decryptIdx, err := runSelectPrompt(promptVaultDecryptMethod, "怎麼解密？", []string{
		"用密碼檔(--vault-password-file)",
		"執行時手動輸入密碼(--ask-vault-pass)",
	})
	if err != nil {
		return vaultInput{}, err
	}
	if decryptIdx == 1 {
		return vaultInput{ExtraVarsFile: varsFile, AskVaultPass: true}, nil
	}
	passFile, err := runTextPrompt(promptVaultPasswordFile, "vault 密碼檔路徑", "", validateFileExists)
	if err != nil {
		return vaultInput{}, err
	}
	return vaultInput{ExtraVarsFile: varsFile, VaultPasswordFile: passFile}, nil
}

func (v vaultInput) args() []string {
	var out []string
	if v.ExtraVarsFile != "" {
		out = append(out, "-e", "@"+v.ExtraVarsFile)
	}
	if v.VaultPasswordFile != "" {
		out = append(out, "--vault-password-file", v.VaultPasswordFile)
	}
	if v.AskVaultPass {
		out = append(out, "--ask-vault-pass")
	}
	return out
}

// becomeArgs returns --ask-become-pass when the operator opted into sudo
// password prompting. Kept separate from args(): args() is also handed to
// `ansible-inventory` (resolveInventoryVariables), which does not accept
// --ask-become-pass and errors out on an unrecognized argument.
func (v vaultInput) becomeArgs() []string {
	if v.AskBecomePass {
		return []string{"--ask-become-pass"}
	}
	return nil
}

// promptBecome asks whether this deployment should prompt for a sudo
// (become) password at ansible-playbook run time. Optional and off by
// default: most pilot-provisioned hosts have NOPASSWD sudoers, so today's
// passwordless behavior is unchanged unless the operator opts in here.
func promptBecome() bool {
	return runConfirmPrompt(
		promptBecomePassword,
		"這次套用要手動輸入 sudo(become)密碼嗎？(--ask-become-pass；多數 pilot 主機 sudoers 已設 NOPASSWD，可略過)",
		false,
	)
}

// ---- execution: dry-run first, then optionally apply -----------------------

var confirmDeployment = runConfirmPrompt

// executeDeployment builds the final ansible-playbook argv from the
// choices gathered by the caller, offers a --check --diff preview
// first, and — only if that preview succeeds and the user asks for it
// — re-runs the same command for real. A failed preview or apply returns
// an error so pilot deploy exits non-zero; a clean user cancellation
// before a failed step remains a successful exit.
func executeDeployment(ctx context.Context, runner *ansible.Runner, out io.Writer, playbook, inv, limit, tags string, extraVars []string, vault vaultInput) error {
	return executeDeploymentTransaction(ctx, runner, out, playbook, inv, limit, tags, extraVars, vault, deploymentTransactionOptions{})
}

type deploymentTransactionOptions struct {
	Writer         delivery.EventWriter
	Preflight      delivery.StepFunc
	PrepareApply   delivery.StepFunc
	Verify         delivery.StepFunc
	Rollback       delivery.StepFunc
	Stage          string
	Idempotency    delivery.IdempotencyPolicy
	RollbackPolicy delivery.RollbackPolicy
	// ResultOut, if non-nil, receives the transaction's structured
	// Result (Outcome + FailedStep) — the outbound webhook's
	// terminal-publication step reads this instead of parsing an error
	// string (design spec §10, §19). Every existing caller that leaves
	// this nil is completely unaffected.
	ResultOut *delivery.Result
	// RuntimeRace enables Phase 6's mid-run shutdown-race classifier (spec
	// §17/§18) for the apply step only — never preview, never the
	// idempotency re-apply. Its zero value disables reclassification
	// entirely: the apply step's raw exit code decides pass/fail exactly
	// as it did before this feature existed.
	RuntimeRace deploymentRuntimeRaceOptions
	// Authorization is supplied by reconcile's batch planner after it has
	// collected every operator decision. A non-nil value prevents each
	// dependency transaction from reopening preflight/preview/apply prompts.
	Authorization *deploymentAuthorization
	// AppliedHosts lists the hosts this run exists to change. A preview or
	// apply whose PLAY RECAP names none of them matched no hosts and fails
	// instead of reporting success (checkAppliedHosts).
	AppliedHosts []string
	// RequireEveryAppliedHost requires every AppliedHosts entry in the
	// PLAY RECAP. Set for dependency runs: Pilot chose their hosts and
	// target_group, and the consumer relies on each provider host.
	RequireEveryAppliedHost bool
	// IdentityLock takes the FreeIPA server's /etc/ipa lock. Required when the
	// playbook is the identity apply playbook, and refused as nil before
	// anything runs, previews included (it is only an acquirer: a preview never
	// calls it): this function is the funnel of every deploy and reconcile run
	// of that playbook, and a new caller that builds its own options must not
	// be able to leave the lock out (identity_lock_funnel_test.go). The apply
	// step calls it after every confirmation and before PrepareApply, and the
	// lock is held until the transaction has ended, covering verify, the
	// idempotency re-apply and rollback. Ignored for every other playbook: a
	// component that is not the identity playbook never locks.
	IdentityLock identitylock.Acquirer
	// Mixed is set for the identity transaction of a mixed run (`pilot reconcile --engine golang
	// --scope full`, spec 2026-11-06 phase 2 section 8.3) and nothing else: the Go writer's work
	// is its PrepareApply, and it wraps the steps and the runs of the playbook (mixedTransaction).
	// Ignored for any other playbook.
	Mixed mixedTransaction
}

// playbookRun runs the transaction's playbook once, with extra arguments after its own.
type playbookRun func(ctx context.Context, extraArgs []string) (*ansible.Result, error)

// mixedTransaction is the hook of the mixed run into executeDeploymentTransaction. It exists only
// for the identity playbook, and the one place that decides which transaction gets one is
// executeRecordedDeploymentCore, from a marker on the context that only the command sets.
type mixedTransaction interface {
	// WrapStep wraps one step of the transaction: "preview", "apply", "verify" or "idempotency".
	// inner may be nil for a step the transaction does not have.
	WrapStep(step string, inner delivery.StepFunc) delivery.StepFunc
	// RunPlaybook runs the playbook for a step ("preview", "apply" or "idempotency") through run,
	// which it may hand arguments, and returns what the command returned.
	RunPlaybook(ctx context.Context, step string, run playbookRun) (*ansible.Result, error)
}

// deploymentRuntimeRaceOptions carries what executeDeploymentTransaction's
// apply step needs to tell "an optional host went transport-unreachable
// mid-run" apart from a real failure. ResultPath empty means disabled.
type deploymentRuntimeRaceOptions struct {
	// OptionalHosts is the set of hosts in the current run's effective
	// scope whose deployment_availability policy is optional (spec
	// §17.5 "every host with unreachable > 0 is policy optional").
	OptionalHosts map[string]bool
	// ResultPath is the JSON-lines file ansible_callback/pilot_result.py
	// appends to for this one apply invocation.
	ResultPath string
	// CallbackPluginsDir is the directory containing pilot_result.py.
	CallbackPluginsDir string
}

// executeDeploymentTransaction is the single preview→apply→verify path for
// interactive deploy. Keeping prompt cancellation as a typed transaction
// outcome preserves the historical exit-0 cancellation contract while still
// finalizing an evidence run when one was started.
func executeDeploymentTransaction(ctx context.Context, runner *ansible.Runner, out io.Writer, playbook, inv, limit, tags string, extraVars []string, vault vaultInput, options deploymentTransactionOptions) error {
	identity := identitylock.IsApplyPlaybook(playbook)
	if identity && options.IdentityLock == nil {
		return fmt.Errorf("deploy %s: %w", playbook, identitylock.ErrNoLock)
	}
	mixed := options.Mixed
	if !identity {
		mixed = nil
	}
	// held is the lock the apply step takes once everything has been confirmed.
	// Every later step runs under it and it is given back when the transaction
	// has ended (the deferred Release is after RunResult has returned).
	var held *identitylock.Held
	defer func() {
		if held != nil {
			_ = held.Release()
		}
	}()
	// commandCtx is the context a playbook run gets: bound to the lock when the
	// transaction holds one, so that losing it kills the playbook. The context
	// RunResult and the step evidence use is never bound: a step whose
	// evidence could not be written would turn `failed` into `evidence_failed`
	// and hide that the lock was lost.
	commandCtx := func(ctx context.Context) (context.Context, context.CancelFunc) {
		if held == nil {
			return ctx, func() {}
		}
		return held.Bind(ctx)
	}
	// lockLost is non-nil once a step that ran a command under the lock finds
	// it gone. Checked after the command, whatever its exit status was: killed
	// by the loss, it says nothing; exited 0, it did not run under the lock.
	lockLost := func() error {
		if held == nil {
			return nil
		}
		return held.Check()
	}
	baseArgs := []string{playbook, "-i", inv}
	if limit != "" {
		baseArgs = append(baseArgs, "--limit", limit)
	}
	if tags != "" {
		baseArgs = append(baseArgs, "--tags", tags)
	}
	baseArgs = append(baseArgs, ansibleExtraVarArgs(extraVars, vault)...)
	baseArgs = append(baseArgs, vault.becomeArgs()...)

	if vault.AskVaultPass || vault.AskBecomePass {
		runner.Stdin = os.Stdin
	}

	dryRunFirst := false
	if options.Authorization != nil {
		dryRunFirst = options.Authorization.Preview
	} else {
		dryRunFirst = confirmDeployment(promptExecutionPreview, "要先預覽(--check --diff)再決定要不要真的套用嗎？", true)
	}

	// announce prints the command about to run and asks its confirmation, and
	// returns the argv. It is split from execute so that the apply step can take
	// the identity lock after this last prompt and before the command: nobody
	// holds the lock while a question waits for an answer.
	announce := func(check, confirm bool) ([]string, error) {
		mode := "套用"
		args := baseArgs
		if check {
			mode = "預覽(--check --diff)"
			args = append([]string{"--check", "--diff"}, baseArgs...)
		}
		fmt.Fprintf(out, "\n▶ %s：ansible-playbook %s\n\n", mode, strings.Join(args, " "))
		question := "確定要執行正式套用指令嗎？"
		questionID := promptExecutionConfirmApply
		if check {
			question = "確定要執行預覽指令嗎？"
			questionID = promptExecutionConfirmPreview
		}
		if confirm && options.Authorization == nil && !confirmDeployment(questionID, question, true) {
			return nil, delivery.ErrCancelled
		}
		return args, nil
	}
	// runPlaybook runs the playbook once with args. The mixed run's hook adds to the command what
	// it needs (the file the playbook's observation is written to) and reads what the run left.
	runPlaybook := func(ctx context.Context, step string, args []string, raceCallback bool) (*ansible.Result, error) {
		run := func(ctx context.Context, extra []string) (*ansible.Result, error) {
			all := args
			if len(extra) > 0 {
				all = append(append([]string{}, args...), extra...)
			}
			if raceCallback {
				env := resultCallbackEnv(options.RuntimeRace.CallbackPluginsDir, options.RuntimeRace.ResultPath)
				return runner.RunWithExtraEnv(ctx, env, all...)
			}
			return runner.Run(ctx, all...)
		}
		if mixed != nil {
			return mixed.RunPlaybook(ctx, step, run)
		}
		return run(ctx, nil)
	}
	execute := func(ctx context.Context, check bool, args []string) (*ansible.Result, error) {
		if check {
			return runPlaybook(ctx, "preview", args, false)
		}
		return runPlaybook(ctx, "apply", args, options.RuntimeRace.ResultPath != "")
	}
	runOnce := func(ctx context.Context, check, confirm bool) (*ansible.Result, error) {
		args, err := announce(check, confirm)
		if err != nil {
			return nil, err
		}
		return execute(ctx, check, args)
	}

	preview := delivery.StepFunc(nil)
	if dryRunFirst {
		preview = func(ctx context.Context) error {
			res, err := runOnce(ctx, true, true)
			if err != nil {
				return err
			}
			fmt.Fprintln(out)
			if res.ExitCode != 0 {
				return fmt.Errorf("❌ 預覽失敗(結束碼 %d)，請看上面的輸出修正後再重新執行 pilot deploy", res.ExitCode)
			}
			if err := checkAppliedHosts(res.Stdout, options.AppliedHosts, options.RequireEveryAppliedHost); err != nil {
				return fmt.Errorf("❌ 預覽失敗：%w", err)
			}
			fmt.Fprintln(out, "✅ 預覽完成，沒有錯誤。")
			return nil
		}
	}
	apply := func(ctx context.Context) error {
		if options.Authorization != nil && options.Authorization.PreviewOnly {
			// Reached only after this transaction's preview passed.
			fmt.Fprintln(out, "✅ 預覽通過(--preview-only)，略過正式套用。")
			return errPreviewOnlyStop
		} else if options.Authorization != nil {
			// The parent reconcile plan already received one explicit approval
			// for every dependency and the selected component.
		} else if dryRunFirst {
			if !confirmDeployment(promptExecutionApplyAfterPreview, "預覽看起來沒問題，要接著套用真正的變更嗎？", false) {
				fmt.Fprintln(out, "先在這裡停下來，沒有套用任何變更。")
				return delivery.ErrCancelled
			}
		} else if !confirmDeployment(promptExecutionConfirmApply, "確定要執行正式套用指令嗎？", true) {
			return delivery.ErrCancelled
		}
		args, err := announce(false, dryRunFirst)
		if err != nil {
			return err
		}
		if identity {
			// After every prompt and before the first thing that changes FreeIPA
			// (PrepareApply, then the playbook): see IdentityLock.
			acquired, err := options.IdentityLock(ctx)
			if err != nil {
				return fmt.Errorf("❌ 無法取得 FreeIPA identity 鎖，沒有執行 %s：%w", playbook, err)
			}
			held = acquired
			ctx = held.Attach(ctx)
			fmt.Fprintf(out, "🔒 已取得 FreeIPA server %s 的 %s 鎖，執行期間持有\n", held.Host, sshdial.DefaultLockPath)
		}
		if options.PrepareApply != nil {
			if err := options.PrepareApply(ctx); err != nil {
				return err
			}
		}
		runCtx, cancel := commandCtx(ctx)
		defer cancel()
		res, err := execute(runCtx, false, args)
		if lost := lockLost(); lost != nil {
			return fmt.Errorf("❌ 套用被中止：%w", lost)
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(out)
		if res.ExitCode != 0 {
			if options.RuntimeRace.ResultPath != "" {
				outcome := ansible.ClassifyDeploymentOutcome(res.ExitCode, options.RuntimeRace.ResultPath, options.RuntimeRace.OptionalHosts)
				if outcome.Success {
					if err := checkAppliedHosts(res.Stdout, options.AppliedHosts, options.RequireEveryAppliedHost); err != nil {
						return fmt.Errorf("❌ 套用失敗：%w", err)
					}
					if len(outcome.DeferredHosts) > 0 {
						fmt.Fprintf(out, "⚠️  套用途中以下 optional 主機變成無法連線，視為 deferred（非錯誤，spec.md §17）：%s\n", strings.Join(outcome.DeferredHosts, ", "))
					}
					fmt.Fprintln(out, "✅ 套用完成。")
					return nil
				}
			}
			return fmt.Errorf("❌ 套用失敗(結束碼 %d)，請看上面的輸出", res.ExitCode)
		}
		if err := checkAppliedHosts(res.Stdout, options.AppliedHosts, options.RequireEveryAppliedHost); err != nil {
			return fmt.Errorf("❌ 套用失敗：%w", err)
		}
		fmt.Fprintln(out, "✅ 套用完成。")
		return nil
	}
	idempotency := delivery.StepFunc(nil)
	if options.Idempotency == delivery.IdempotencyAlways || options.Idempotency == delivery.IdempotencyStageGTEStaging {
		idempotency = func(ctx context.Context) error {
			fmt.Fprintln(out, "▶ 冪等性檢查：重新套用相同 playbook")
			runCtx, cancel := commandCtx(ctx)
			defer cancel()
			res, err := runPlaybook(runCtx, "idempotency", baseArgs, false)
			if lost := lockLost(); lost != nil {
				return fmt.Errorf("冪等性檢查被中止：%w", lost)
			}
			if err != nil {
				return fmt.Errorf("執行冪等性檢查失敗: %w", err)
			}
			if res.ExitCode != 0 {
				return fmt.Errorf("冪等性檢查失敗(結束碼 %d)", res.ExitCode)
			}
			changed, err := idempotencyChangedCount(res.Stdout)
			if err != nil {
				return fmt.Errorf("冪等性檢查無法確認 changed=0：%w", err)
			}
			if changed != 0 {
				return fmt.Errorf("冪等性檢查失敗：第二次套用仍有 %d 個變更", changed)
			}
			fmt.Fprintln(out, "✓ 冪等性檢查通過 (changed=0)")
			return nil
		}
	}
	verify, rollback := options.Verify, options.Rollback
	if identity && verify != nil {
		inner := verify
		verify = func(ctx context.Context) error {
			err := inner(ctx)
			// Read-only, so not cancelled by the loss; but what it read was not
			// read under the lock, so its result is void.
			if lost := lockLost(); lost != nil {
				return fmt.Errorf("驗證結果作廢：%w", lost)
			}
			return err
		}
	}
	if identity && rollback != nil {
		inner := rollback
		rollback = func(ctx context.Context) error {
			if held == nil {
				// The apply step failed before it had the lock (it was busy, or
				// refused): nothing ran, so there is nothing to roll back, and a
				// rollback playbook must not run without the lock.
				return fmt.Errorf("rollback not run: %w", identitylock.ErrNoLock)
			}
			runCtx, cancel := commandCtx(ctx)
			defer cancel()
			err := inner(runCtx)
			if lost := lockLost(); lost != nil {
				return fmt.Errorf("rollback 被中止：%w", lost)
			}
			return err
		}
	}
	if mixed != nil {
		// The mixed run's steps: the Go plan before the preview, the Go phase's failure shaped as a
		// partial application, the playbook's observation consumed by the verification, the Go plan
		// held to zero operations after the re-apply (spec section 8.3). Each wrapper sees the
		// step's own error and returns it, changed only to say that the Go writer had committed.
		if preview != nil {
			preview = mixed.WrapStep("preview", preview)
		}
		apply = mixed.WrapStep("apply", apply)
		verify = mixed.WrapStep("verify", verify)
		if idempotency != nil {
			idempotency = mixed.WrapStep("idempotency", idempotency)
		}
	}
	txn := delivery.Transaction{
		Preflight: options.Preflight, Preview: preview, Apply: apply, Verify: verify,
		Idempotency: idempotency, Rollback: rollback,
		Stage: options.Stage, IdempotencyPolicy: options.Idempotency, RollbackPolicy: options.RollbackPolicy,
	}
	if options.Writer != nil {
		txn.Writer = options.Writer
	}
	result, err := txn.RunResult(ctx)
	if options.ResultOut != nil {
		*options.ResultOut = result
	}
	if errors.Is(err, errPreviewOnlyStop) {
		return errPreviewOnlyStop
	}
	if errors.Is(err, delivery.ErrCancelled) {
		return errDeployAborted
	}
	if err != nil {
		return fmt.Errorf("delivery transaction %s: %w", result.Outcome, err)
	}
	return nil
}

// executeRecordedDeployment applies required sameHosts and explicitly managed
// endpoint dependencies first (see applyDeploymentDependencyChain), then
// applies playbook itself via executeRecordedDeploymentCore. Splitting
// the cascade from the core apply keeps the cascade a single,
// non-recursive walk of the contract graph: each dependency is applied
// through executeRecordedDeploymentCore directly, which never cascades
// again, so there is no risk of runaway recursion even if the contract
// catalog ever grows an apply cycle (rejected by deploymentDependencyChain).
func executeRecordedDeployment(ctx context.Context, runner *ansible.Runner, out io.Writer, playbook, inv, limit, tags string, extraVars []string, vault vaultInput, stage string, componentHints []string) error {
	_, err := executeRecordedDeploymentResult(ctx, runner, out, playbook, inv, limit, tags, extraVars, vault, stage, componentHints)
	return err
}

// executeRecordedDeploymentResult is executeRecordedDeployment's
// result-returning counterpart (design spec §28.3): every existing
// caller of executeRecordedDeployment is completely unaffected; new
// callers that need the structured DeploymentExecutionResult (the
// outbound webhook's terminal-publication step) call this instead.
func executeRecordedDeploymentResult(ctx context.Context, runner *ansible.Runner, out io.Writer, playbook, inv, limit, tags string, extraVars []string, vault vaultInput, stage string, componentHints []string) (DeploymentExecutionResult, error) {
	return executeRecordedDeploymentWithAuthorizationResult(ctx, runner, out, playbook, inv, limit, tags, extraVars, vault, stage, componentHints, nil, nil)
}

type reconcileExecutionPlan struct {
	Components          []string
	Chain               []contract.Contract
	DependencyLimits    map[string]string
	DependencyExtraVars map[string][]string
	ExtraVars           []string
	Playbook            string
	PrimaryHosts        []string
}

func prepareReconcileExecutionPlan(ctx context.Context, playbook, inv, limit, tags string, extraVars []string, vault vaultInput, componentHints []string) (reconcileExecutionPlan, error) {
	root, err := resolveContractRoot("")
	if err != nil {
		return reconcileExecutionPlan{}, err
	}
	loader, err := contract.NewLoader(root)
	if err != nil {
		return reconcileExecutionPlan{}, err
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		return reconcileExecutionPlan{}, fmt.Errorf("load contract catalog before reconcile: %w", err)
	}
	components, err := componentsForPlaybook(ctx, catalog, playbook, inv, limit, tags, componentHints)
	if err != nil {
		return reconcileExecutionPlan{}, err
	}
	_, selected, scope, _, _, err := resolveDeploymentScope(ctx, catalog, components, inv, limit, extraVars, playbook == "playbooks/site.yml")
	if err != nil {
		return reconcileExecutionPlan{}, err
	}
	var chain []contract.Contract
	if isComponentApply(catalog, components, playbook) {
		chain, err = deploymentDependencyChain(catalog, components)
		if err != nil {
			return reconcileExecutionPlan{}, err
		}
	}
	dependencyLimits, err := deploymentDependencyLimits(catalog, components, scope)
	if err != nil {
		return reconcileExecutionPlan{}, err
	}
	plan := reconcileExecutionPlan{Components: components, Chain: chain, DependencyLimits: dependencyLimits,
		ExtraVars: append([]string(nil), extraVars...), DependencyExtraVars: make(map[string][]string, len(chain)), Playbook: playbook}
	for _, id := range components {
		c, _ := catalog.Component(id)
		plan.PrimaryHosts = uniqueSortedHosts(append(plan.PrimaryHosts, scope.HostsByRole[c.Role]...))
	}
	for _, dependency := range chain {
		plan.DependencyExtraVars[dependency.ID] = dependencyTargetVars(extraVars, dependency.Role)
	}
	// Only opted-in managed providers need additional automatic endpoint
	// bindings. Preserve the input behavior of existing sameHosts-only plans.
	if hasManagedProviderDependency(catalog, components) {
		hostVars, err := resolveInventoryVariables(ctx, inv, extraVars, vault)
		if err != nil {
			return reconcileExecutionPlan{}, err
		}
		// The consumer's contract preflight also validates its bound support
		// graph. Carry defaults for that graph without adding mutation edges.
		for _, component := range selected {
			plan.ExtraVars, err = completeDependencyBindingVars(catalog, component, scope, hostVars, plan.ExtraVars)
			if err != nil {
				return reconcileExecutionPlan{}, err
			}
		}
		for _, dependency := range chain {
			vars, err := completeDependencyBindingVars(catalog, dependency, scope, hostVars, dependencyTargetVars(plan.ExtraVars, dependency.Role))
			if err != nil {
				return reconcileExecutionPlan{}, err
			}
			plan.DependencyExtraVars[dependency.ID] = vars
		}
	}
	return plan, nil
}

func renderReconcileExecutionPlan(out io.Writer, plan reconcileExecutionPlan) {
	fmt.Fprintln(out, "═══ Deployment execution plan ═══")
	for i, dependency := range plan.Chain {
		fmt.Fprintf(out, "  %d. %s — %s — hosts: %s\n", i+1, dependency.ID, dependency.Playbooks.Apply, plan.DependencyLimits[dependency.ID])
	}
	fmt.Fprintf(out, "  %d. %s — %s — hosts: %s\n", len(plan.Chain)+1, strings.Join(plan.Components, ", "), plan.Playbook, strings.Join(plan.PrimaryHosts, ","))
}

func promptReconcileExecutionAuthorization(plannedPlaybooks int) (*deploymentAuthorization, error) {
	preflight, err := promptPreflightMode()
	if err != nil {
		return nil, err
	}
	if activePromptAutomation != nil && activePromptAutomation.previewOnly {
		// Nothing will be applied, so there is no apply authorization to ask for.
		return &deploymentAuthorization{Preflight: preflight, Preview: true, PreviewOnly: true}, nil
	}
	preview := runConfirmPrompt(promptExecutionPreview, "要先對此計畫中的所有 playbook 預覽(--check --diff)嗎？", true)
	question := fmt.Sprintf("確認：若所有前置檢查與預覽都成功，將不再詢問並依序正式套用計畫中的 %d 支 playbook。", plannedPlaybooks)
	if !runConfirmPrompt(promptExecutionConfirmApply, question, false) {
		return nil, errDeployAborted
	}
	return &deploymentAuthorization{Preflight: preflight, Preview: preview}, nil
}

// precheckIdentityDeploy is the no-ssh half of the identity lock for a deploy
// or a reconcile run: when playbook is the identity apply playbook, the
// freeipa-server host the run would lock must be one the lock can be taken
// through (checkIdentityLockTarget). Any other playbook is not asked.
//
// The hosts are the candidates of the resolved scope (--limit and target_group
// honored) before availability dropped any: the host the apply step locks is
// one of them, and the contract's exactly-one cardinality fails a run with
// more at its own preflight anyway, only later.
func precheckIdentityDeploy(ctx context.Context, catalog contract.Catalog, components []string, playbook, inv, limit string, extraVars []string, vault vaultInput) error {
	if !identitylock.IsApplyPlaybook(playbook) {
		return nil
	}
	applied, _, scope, _, _, err := resolveDeploymentScope(ctx, catalog, components, inv, limit, extraVars, false)
	if err != nil {
		return err
	}
	// Non-nil even when empty: none resolved is "0 hosts", refused, not "resolve
	// the group again".
	hosts := append([]string{}, deploymentCandidateHosts(applied, scope)...)
	return checkIdentityLockTarget(ctx, identityLockRequest{Inventory: inv, Hosts: hosts, ExtraArgs: ansibleExtraVarArgs(extraVars, vault)})
}

// precheckIdentityBatch runs precheckIdentityDeploy for every request of a
// reconcile or deploy batch that is the identity playbook, before the batch
// shows its plan and asks the operator to authorize it.
func precheckIdentityBatch(ctx context.Context, requests []catalogDeploymentRequest) error {
	for _, request := range requests {
		if !identitylock.IsApplyPlaybook(request.playbook) {
			continue
		}
		root, err := resolveContractRoot("")
		if err != nil {
			return err
		}
		loader, err := contract.NewLoader(root)
		if err != nil {
			return err
		}
		catalog, err := loader.LoadDefaultCatalog()
		if err != nil {
			return fmt.Errorf("load contract catalog before deployment: %w", err)
		}
		components, err := componentsForPlaybook(ctx, catalog, request.playbook, request.inv, request.limit, request.tags, request.componentHints)
		if err != nil {
			return err
		}
		if err := precheckIdentityDeploy(ctx, catalog, components, request.playbook, request.inv, request.limit, request.extraVars, request.vault); err != nil {
			return err
		}
	}
	return nil
}

// executeRecordedDeploymentWithAuthorizationResult (design spec §28.3's
// pattern) aggregates the approved apply dependency chain's
// ComponentDeliveryResults with the
// requested component's own, in execution order, for the outbound
// webhook's terminal-publication step. On error it still returns
// whatever DeploymentExecutionResult was accumulated so far — a partial
// failure's completed dependencies remain visible to the caller.
func executeRecordedDeploymentWithAuthorizationResult(ctx context.Context, runner *ansible.Runner, out io.Writer, playbook, inv, limit, tags string, extraVars []string, vault vaultInput, stage string, componentHints []string, authorization *deploymentAuthorization, preparedPlan *reconcileExecutionPlan) (DeploymentExecutionResult, error) {
	root, err := resolveContractRoot("")
	if err != nil {
		return DeploymentExecutionResult{}, err
	}
	loader, err := contract.NewLoader(root)
	if err != nil {
		return DeploymentExecutionResult{}, err
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		return DeploymentExecutionResult{}, fmt.Errorf("load contract catalog before deployment: %w", err)
	}
	components, err := componentsForPlaybook(ctx, catalog, playbook, inv, limit, tags, componentHints)
	if err != nil {
		return DeploymentExecutionResult{}, err
	}
	// First, before the plan is shown or confirmed, before preflight, the
	// freeipa-server dependency, any preview and any ssh: the identity playbook
	// runs under the server's /etc/ipa lock, and an inventory the lock cannot be
	// taken through is refused here instead of after all of that. --preview-only
	// gets the same answer --force would (see checkIdentityLockTarget).
	err = precheckIdentityDeploy(ctx, catalog, components, playbook, inv, limit, extraVars, vault)
	if err != nil {
		return DeploymentExecutionResult{}, err
	}
	// Equally before the plan, the dependency chain, any preview and any ssh: a
	// roster password that refers to a variable nothing defines fails apply
	// inside a no_log task, whose fatal result is censored, so mid-run (issue #165).
	err = precheckRosterReferences(ctx, out, catalog, components, inv, limit, extraVars, vault)
	if err != nil {
		return DeploymentExecutionResult{}, err
	}
	// A normal deploy used to prompt once for each same-host dependency and
	// again for the requested component.  Besides being noisy, that split
	// transaction lets an automation run consume its confirmations while
	// applying docker and stop before the actual alertmanager playbook.  Treat
	// the resolved chain as one operator-approved deployment plan, matching
	// reconcile's established execution model.
	var plan reconcileExecutionPlan
	if preparedPlan != nil {
		plan = *preparedPlan
	} else if isComponentApply(catalog, components, playbook) {
		chain, chainErr := deploymentDependencyChain(catalog, components)
		if chainErr != nil {
			return DeploymentExecutionResult{}, chainErr
		}
		if len(chain) > 0 {
			plan, err = prepareReconcileExecutionPlan(ctx, playbook, inv, limit, tags, extraVars, vault, componentHints)
			if err != nil {
				return DeploymentExecutionResult{}, err
			}
			renderReconcileExecutionPlan(out, plan)
			if authorization == nil {
				authorization, err = promptReconcileExecutionAuthorization(len(chain) + 1)
				if err != nil {
					return DeploymentExecutionResult{}, err
				}
			}
		}
	}
	if plan.ExtraVars != nil {
		extraVars = plan.ExtraVars
	}
	dependencyResults, err := applyDeploymentDependencyChain(ctx, runner, out, catalog, components, playbook, inv, limit, extraVars, vault, stage, authorization, plan.DependencyLimits, plan.DependencyExtraVars)
	agg := DeploymentExecutionResult{Results: dependencyResults}
	if err != nil {
		return agg, err
	}
	var mainResult ComponentDeliveryResult
	err = executeRecordedDeploymentCore(ctx, runner, out, playbook, inv, limit, tags, extraVars, vault, stage, componentHints, authorization, false, &mainResult)
	if len(mainResult.ComponentIDs) > 0 {
		agg.Results = append(agg.Results, mainResult)
	}
	return agg, err
}

// sameHostsDependencyChain returns componentIDs' required sameHosts
// contract dependencies (e.g. docker for wazuh-manager — Wazuh's own
// manager runs as Docker containers on the same host), transitively,
// each appearing once, in dependency-first order. A component already
// in componentIDs is never itself returned (it's already being applied
// directly by the caller). Only sameHosts is walked: a providerEndpoint
// (or any other relation) dependency may already exist elsewhere in the
// fleet and must stay something the operator binds to explicitly, not
// something a deploy auto-installs on their behalf. Detects a cycle
// (which would only ever mean an authoring bug in the contract catalog
// itself, never real topology) and reports it as an error instead of
// recursing forever.
func sameHostsDependencyChain(catalog contract.Catalog, componentIDs []string) ([]contract.Contract, error) {
	return requiredApplyDependencyChain(catalog, componentIDs, false)
}

func deploymentDependencyChain(catalog contract.Catalog, componentIDs []string) ([]contract.Contract, error) {
	return requiredApplyDependencyChain(catalog, componentIDs, true)
}

func requiredApplyDependencyChain(catalog contract.Catalog, componentIDs []string, includeManagedProviders bool) ([]contract.Contract, error) {
	done := make(map[string]bool, len(componentIDs))
	for _, id := range componentIDs {
		done[id] = true
	}
	visiting := make(map[string]bool)
	var chain []contract.Contract
	var visit func(contract.Contract) error
	visit = func(c contract.Contract) error {
		visiting[c.ID] = true
		defer delete(visiting, c.ID)
		for _, dep := range c.Dependencies {
			if !appliedBeforeConsumer(dep, includeManagedProviders) {
				continue
			}
			if visiting[dep.Component] {
				return fmt.Errorf("apply dependency cycle detected at component %q", dep.Component)
			}
			if done[dep.Component] {
				continue
			}
			provider, ok := catalog.Component(dep.Component)
			if !ok {
				return fmt.Errorf("component %q dependency %q is absent from catalog", c.ID, dep.Component)
			}
			if err := visit(provider); err != nil {
				return err
			}
			done[dep.Component] = true
			chain = append(chain, provider)
		}
		return nil
	}
	for _, id := range componentIDs {
		c, ok := catalog.Component(id)
		if !ok {
			return nil, fmt.Errorf("component %q is absent from contract catalog", id)
		}
		if err := visit(c); err != nil {
			return nil, err
		}
	}
	return chain, nil
}

// applyDeploymentDependencyChain makes sure required sameHosts and opted-in
// managed providerEndpoint
// dependency of components has actually been applied to inv/limit
// before the caller's own playbook runs — resolveDeploymentScope only
// ever checked that the dependency's inventory group was non-empty, not
// that the dependency was ever really installed. Each dependency is
// applied through its own full executeRecordedDeploymentCore call
// (preflight/preview/apply/idempotency/evidence-run, exactly like a
// standalone deploy of that component), reusing this run's vault and
// stage/extraVars but never its --tags: a dependency's own spec rows
// use a different tag namespace (e.g. docker's are "docker-C1", not
// wazuh-manager's bare "C1"), so reusing tags here would silently skip
// its tasks instead of installing it. Every apply playbook in this
// catalog carries a required idempotency guarantee
// (evidenceRequirement.idempotency), so re-applying an already-
// satisfied dependency is expected to be a safe no-op. A no-op when
// playbook isn't actually an apply playbook for any of components (e.g.
// a decommission or rollback run must never re-provision a dependency).
// applyDeploymentDependencyChain returns one ComponentDeliveryResult per
// dependency it actually applied, in dependency-first order — even on
// error, whatever prefix of the chain completed is returned alongside
// it (design spec §28: a partial-failure workflow's completed
// dependencies still need to enter the aggregate).
func applyDeploymentDependencyChain(ctx context.Context, runner *ansible.Runner, out io.Writer, catalog contract.Catalog, components []string, playbook, inv, limit string, extraVars []string, vault vaultInput, stage string, authorization *deploymentAuthorization, dependencyLimits map[string]string, dependencyExtraVars map[string][]string) ([]ComponentDeliveryResult, error) {
	isApply := false
	for _, id := range components {
		if c, ok := catalog.Component(id); ok && c.Playbooks.Apply == playbook {
			isApply = true
			break
		}
	}
	if !isApply {
		return nil, nil
	}
	chain, err := deploymentDependencyChain(catalog, components)
	if err != nil {
		return nil, err
	}
	results := make([]ComponentDeliveryResult, 0, len(chain))
	for _, dep := range chain {
		fmt.Fprintf(out, "\n── 依賴串接：先套用 %s（%s 的必要自動套用依賴）──\n", dep.ID, strings.Join(components, ", "))
		dependencyLimit := limit
		if resolved, ok := dependencyLimits[dep.ID]; ok {
			dependencyLimit = resolved
		}
		var depResult ComponentDeliveryResult
		vars := dependencyTargetVars(extraVars, dep.Role)
		if resolved, ok := dependencyExtraVars[dep.ID]; ok {
			vars = resolved
		}
		err := executeRecordedDeploymentCore(ctx, runner, out, dep.Playbooks.Apply, inv, dependencyLimit, "", vars, vault, stage, []string{dep.ID}, authorization, true, &depResult)
		if len(depResult.ComponentIDs) > 0 {
			results = append(results, depResult)
		}
		if errors.Is(err, errPreviewOnlyStop) {
			// The dependency previewed cleanly; go on to preview the rest of the plan.
			continue
		}
		if err != nil {
			return results, fmt.Errorf("apply required dependency %q: %w", dep.ID, err)
		}
	}
	return results, nil
}

// executeRecordedDeploymentCore starts the append-only run before
// transaction preflight. Its evidence scope is the exact contract
// role/limit selected for apply, not every host that happens to exist
// in the inventory. Never cascades sameHosts dependencies itself — see
// executeRecordedDeployment, which always calls this.
//
// resultOut, if non-nil, receives this call's ComponentDeliveryResult
// once the underlying transaction actually starts (design spec §10,
// §28) — the outbound webhook's terminal-publication step reads it.
// Every existing caller passes nil and is completely unaffected. A
// pre-transaction failure (contract load, preflight rejection, ...)
// never populates it — the caller treats a nil-populated resultOut
// alongside a non-nil error as "this component never started".
//
// requireEveryHost makes the preview and apply fail unless every host the
// run changes appears in the PLAY RECAP (dependency runs); otherwise one is
// enough (see checkAppliedHosts).
func executeRecordedDeploymentCore(ctx context.Context, runner *ansible.Runner, out io.Writer, playbook, inv, limit, tags string, extraVars []string, vault vaultInput, stage string, componentHints []string, authorization *deploymentAuthorization, requireEveryHost bool, resultOut *ComponentDeliveryResult) error {
	if err := validateInventorySecretStorage(filepath.Dir(inv)); err != nil {
		return err
	}
	root, err := resolveContractRoot("")
	if err != nil {
		return err
	}
	loader, err := contract.NewLoader(root)
	if err != nil {
		return err
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		return fmt.Errorf("load contract catalog before deployment: %w", err)
	}
	components, err := componentsForPlaybook(ctx, catalog, playbook, inv, limit, tags, componentHints)
	if err != nil {
		return err
	}
	// The --limit the run was asked for: the mixed run's Go phase resolves the one FreeIPA server it
	// writes with it, as the preflight of the users-groups scope does, and checks that it is the
	// host this transaction locks. limit itself is widened below.
	requestedLimit := limit
	applied, selected, scope, hosts, dependencyExpandedLimit, err := resolveDeploymentScope(ctx, catalog, components, inv, limit, extraVars, playbook == "playbooks/site.yml")
	if err != nil {
		return err
	}
	components = contractIDs(applied)
	availabilityGroups, err := resolveInventoryGroups(ctx, inv)
	if err != nil {
		return fmt.Errorf("resolve delegated availability candidates: %w", err)
	}
	availabilityHosts := availabilityCandidateHosts(hosts, selected, availabilityGroups)

	// Deployment availability: an optional host an external operator
	// intentionally powered off must not fail this deployment (spec.md
	// §3/§12). This must run unconditionally, before any mutation, for
	// every path that reaches executeRecordedDeployment — see
	// deploy_availability.go.
	execScope, invalidReasons, optionalHosts, err := resolveDeploymentAvailability(ctx, inv, availabilityHosts, selected, scope, extraVars, vault)
	if err != nil {
		return err
	}
	if len(execScope.Blocking) > 0 {
		printAvailabilityBlocked(out, execScope.Blocking, invalidReasons)
		return deploymentBlockedError(execScope.Blocking, invalidReasons)
	}
	if !execScope.HasManagedHosts() {
		printAvailabilityNoOp(out, execScope.Deferred)
		if authorization != nil && authorization.PreviewOnly {
			// Nothing ran, so this playbook was not previewed.
			authorization.recordPreviewOnly(playbook, false, execScope.Deferred)
		}
		return nil
	}
	printAvailabilitySummary(out, execScope)
	limit = effectiveDeploymentLimit(playbook, limit, execScope.Candidates, execScope.Included, dependencyExpandedLimit)
	tagScopes := effectiveDeploymentTagScopes(playbook, tags, applied, selected, dependencyExpandedLimit)
	tags = tagScopes.Apply

	// The optional interactive preflight must run only after availability has
	// resolved the effective execution scope. Previously deploy/reconcile ran
	// it against the entire inventory before this point, so a deliberately
	// offline optional host could fail its SSH ping despite being deferred from
	// the apply run that followed.
	var ok bool
	if authorization != nil {
		ok, err = runPreflightMode(ctx, runner, out, inv, limit, authorization.Preflight, false)
	} else {
		ok, err = runPreflight(ctx, runner, out, inv, limit)
	}
	if err != nil {
		return err
	}
	if !ok {
		return errPreflightRejected
	}

	extraVars, err = autoFillFreeIPARosterFile(ctx, out, selected, scope, inv, extraVars, vault)
	if err != nil {
		return err
	}
	if err := autoFillFreeIPAClientHostsIntoRoster(ctx, out, selected, inv, extraVars, vault); err != nil {
		return err
	}
	extraVars, err = autoFillWorkspaceManifestFile(ctx, out, selected, scope, inv, extraVars, vault, "freeipa_dns_manifest_file", "freeipa-dns.yaml")
	if err != nil {
		return err
	}
	extraVars, err = autoFillWorkspaceManifestFile(ctx, out, selected, scope, inv, extraVars, vault, "internal_endpoint_manifest_file", "internal-endpoints.yaml")
	if err != nil {
		return err
	}
	extraVars, err = autoFillSNMPCatalogForSelected(out, selected, inv, extraVars)
	if err != nil {
		return err
	}
	extraVars, err = autoFillMonitoringFilesForSelected(out, selected, inv, extraVars)
	if err != nil {
		return err
	}
	inputs, err := resolveDeploymentInputs(ctx, selected, scope, inv, extraVars, vault)
	if err != nil {
		return err
	}
	// --limit protects ordinary Ansible targeting, but a playbook may make an
	// explicit cross-host delegated connection outside that limit.  Pass the
	// availability resolver's authoritative deferred set to the playbook so
	// such tasks cannot re-contact an intentionally offline optional host.
	deferredHostsExtraVar, err := deferredHostsExtraVar(execScope.Deferred)
	if err != nil {
		return fmt.Errorf("encode deferred deployment hosts: %w", err)
	}
	extraVars = append(extraVars, deferredHostsExtraVar)

	// The mixed run of `pilot reconcile --engine golang --scope full`: the one identity transaction
	// the command's marker on the context asks for, and no other (the dependency chain's
	// freeipa-server run, or any other playbook, never sees it). The Go engine writes the users and
	// groups before the playbook, which is told to skip them.
	var mixed *mixedStep
	if identitylock.IsApplyPlaybook(playbook) {
		if mixedRun := mixedIdentityRunFrom(ctx); mixedRun != nil {
			mixed, err = mixedRun.begin(inv, requestedLimit, stage)
			if err != nil {
				return err
			}
			defer mixed.close()
			extraVars = append(extraVars, mixed.extraVars()...)
		}
	}

	st, err := openSpecStore()
	if err != nil {
		return fmt.Errorf("open deployment evidence store: %w", err)
	}
	metadata := deploymentMetadata(root, playbook, components, extraVars, vault, tags, execScope.Deferred)
	if origin := actionsOrigin(os.Getenv); origin != nil {
		metadata["github_actions"] = origin
		// The run-wide host list can include dependencies and deferred hosts.
		// Record the eligible host set separately for each component.
		targets := make(map[string][]string, len(applied))
		for _, component := range applied {
			targets[component.ID] = deploymentAppliedHosts([]contract.Contract{component}, scope, execScope.Included)
		}
		metadata["component_targets"] = targets
	}
	addSiteRolesNotRunMetadata(ctx, playbook, metadata)
	if mixed != nil {
		mixed.addMetadata(metadata)
	}
	writer, err := store.StartRun(ctx, st, store.RunStarted{
		Stage: stage, Component: components[0], Components: components, Playbook: playbook,
		Inventory: inv, Hosts: hosts, Metadata: metadata,
	})
	if err != nil {
		_ = st.Close()
		return fmt.Errorf("start deployment evidence run: %w", err)
	}
	if mixed != nil {
		mixed.bind(writer)
	}
	writer.StartHeartbeat(ctx, 10*time.Second)
	fmt.Fprintf(out, "ℹ️  deployment run: %s\n", writer.RunID())

	preflight := func(ctx context.Context) error {
		facts := gatherHostFacts(ctx, inv, hosts, delivery.DiskPathsByHost(selected, scope))
		result, err := delivery.ValidateContractPreflight(delivery.PreflightRequest{
			Selected: selected, Scope: scope, Inputs: inputs, Facts: facts,
		})
		for _, warning := range result.Warnings {
			fmt.Fprintf(out, "⚠️  %s\n", warning)
		}
		return err
	}
	var verify delivery.StepFunc
	if !isDecommissionPlaybook(applied, playbook) {
		verify, err = autoDeployVerify(root, catalog, components, inv, limit, tagScopes.Verification, stage, vault, writer)
		if err != nil {
			_ = writer.Finish(ctx, store.RunFinished{Outcome: string(delivery.OutcomeFailed), ExitCode: 1})
			_ = st.Close()
			return err
		}
	}
	rollback, rollbackPolicy := deploymentRollbackStep(runner, out, applied, inv, limit, extraVars, vault)

	// Mid-run shutdown race (spec §17/§18): an optional host that was
	// reachable at Phase 5's pre-run probe but disconnects while
	// ansible-playbook is actually applying must not fail this
	// deployment either. resultPath empty (on prepare failure) leaves
	// RuntimeRace at its zero value, which disables reclassification —
	// the apply step then behaves exactly as it did before this feature
	// existed, so a result-file setup failure degrades to the pre-Phase-6
	// behavior rather than blocking deployment outright.
	resultPath, cleanupResult, resultErr := prepareDeploymentResultFile(ctx)
	if resultErr != nil {
		fmt.Fprintf(out, "⚠️  無法建立部署結果事件檔，套用途中的 optional 主機斷線將視為一般失敗：%v\n", resultErr)
	} else {
		defer cleanupResult()
	}
	runtimeRace := deploymentRuntimeRaceOptions{}
	if resultPath != "" {
		runtimeRace = deploymentRuntimeRaceOptions{
			OptionalHosts:      optionalHosts,
			ResultPath:         resultPath,
			CallbackPluginsDir: filepath.Join(root, "ansible_callback"),
		}
	}

	// The FreeIPA identity playbook runs under the server's /etc/ipa lock, taken
	// by the apply step after every confirmation (executeDeploymentTransaction).
	// This is where the host it locks is known: the included hosts of the
	// freeipa-server role this run was resolved to, which already honor
	// --limit, target_group and availability.
	appliedHosts := deploymentAppliedHosts(applied, scope, execScope.Included)
	var identityLock identitylock.Acquirer
	if identitylock.IsApplyPlaybook(playbook) {
		identityLock = newIdentityLock(identityLockRequest{
			// Non-nil even when empty: none resolved is "0 hosts", refused, not
			// "resolve the group again".
			Inventory: inv, Hosts: append([]string{}, appliedHosts...),
			// The same -e and vault arguments the apply step hands to
			// ansible-playbook (executeDeploymentTransaction's baseArgs).
			ExtraArgs: ansibleExtraVarArgs(extraVars, vault),
			Wait:      identityLockWaitFrom(ctx), Progress: identityLockProgressFrom(ctx),
		})
	}

	var txnResult delivery.Result
	transaction := deploymentTransactionOptions{
		Writer: writer, Preflight: preflight, Verify: verify, Rollback: rollback,
		Stage: stage, Idempotency: delivery.IdempotencyStageGTEStaging, RollbackPolicy: rollbackPolicy,
		RuntimeRace: runtimeRace, Authorization: authorization, ResultOut: &txnResult,
		AppliedHosts:            appliedHosts,
		RequireEveryAppliedHost: requireEveryHost,
		IdentityLock:            identityLock,
	}
	if mixed != nil {
		// The Go writer runs as PrepareApply, under the lock the apply step has taken and before the
		// playbook, which it does not let start when the Go phase did not apply and verify its plan.
		transaction.PrepareApply = mixed.PrepareApply
		transaction.Mixed = mixed
	}
	err = executeDeploymentTransaction(ctx, runner, out, playbook, inv, limit, tags, extraVars, vault, transaction)
	if mixed != nil {
		mixed.finished(txnResult, writer.RunID())
	}
	if resultOut != nil {
		*resultOut = ComponentDeliveryResult{ComponentIDs: components, RunID: writer.RunID(), Outcome: txnResult.Outcome, FailedStep: txnResult.FailedStep}
	}
	if errors.Is(err, errPreviewOnlyStop) {
		authorization.recordPreviewOnly(playbook, true, execScope.Deferred)
	}
	closeErr := st.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func isDecommissionPlaybook(components []contract.Contract, playbook string) bool {
	for _, component := range components {
		if component.Playbooks.Decommission != nil && *component.Playbooks.Decommission == playbook {
			return true
		}
	}
	return false
}

// componentsForPlaybook resolves which components a deploy run actually
// applies. For playbooks/site.yml with no explicit hints, an opt-in
// component (Site.Include: false) is included exactly when a host within
// inv/limit's scope has actually been assigned its role — not just when
// requestedTags happens to name it. Site.Include: true components were
// already unconditionally in scope; without this, a site-wide "全部部署"
// run silently skipped any opt-in component even when the operator's
// inventory explicitly assigned it to a --limit-selected host, with no
// error or warning (see review.md: it-core was assigned snmp-exporter,
// but a site-wide `--limit it-core` deploy never applied it — the operator
// had no way to discover the gap short of deploying it as its own
// single-component menu entry, which never goes through this branch at
// all because that path always supplies non-empty hints).
func componentsForPlaybook(ctx context.Context, catalog contract.Catalog, playbook, inv, limit, requestedTags string, hints []string) ([]string, error) {
	if len(hints) > 0 {
		components := append([]string(nil), hints...)
		sort.Strings(components)
		for _, id := range components {
			component, ok := catalog.Component(id)
			if !ok {
				return nil, fmt.Errorf("deployment component %q is not in the contract catalog", id)
			}
			if !contractOwnsPlaybook(component, playbook) {
				return nil, fmt.Errorf("component %q contract does not declare lifecycle playbook %s", id, playbook)
			}
		}
		return components, nil
	}
	requested := csvSet(requestedTags)
	var assignedOptInRoles map[string]bool
	var siteImported map[string]bool
	if playbook == "playbooks/site.yml" {
		var err error
		assignedOptInRoles, err = optInRolesAssignedInScope(ctx, catalog, inv, limit)
		if err != nil {
			return nil, fmt.Errorf("resolve opt-in role assignment for site-wide deployment: %w", err)
		}
		siteImported, err = siteYMLImportedPlaybooks()
		if err != nil {
			return nil, fmt.Errorf("resolve playbooks/site.yml's own import list: %w", err)
		}
	}
	components := make([]string, 0)
	for _, component := range catalog.Components() {
		if playbook == "playbooks/site.yml" && (component.Site.Include || assignedOptInRoles[component.Role]) {
			// Defense in depth beyond the opt-in sweep's own check
			// (optInRolesAssignedInScope already filters those): a
			// Site.Include:true component whose apply playbook was never
			// actually added to playbooks/site.yml (found live 2026-09-15:
			// reverse-proxy) must not be listed as part of the site-wide
			// plan either — it would never really run.
			if !siteImported[component.Playbooks.Apply] {
				continue
			}
			if len(requested) > 0 && !componentMatchesTags(component, requested) {
				continue
			}
			components = append(components, component.ID)
			continue
		}
		if component.Playbooks.Apply == playbook {
			components = append(components, component.ID)
		}
	}
	sort.Strings(components)
	if len(components) == 0 {
		// A clearer diagnosis for the single most confusing case this can
		// happen for: the requested tag names a real, valid component, but
		// it (or everything it could have matched) is single-component-
		// only — never reachable via playbooks/site.yml at all (found live
		// 2026-09-15: an operator explicitly requesting --tags pilot-
		// access-gateway for a site-wide deploy, right after the
		// siteYMLImportedPlaybooks fix correctly started refusing to
		// pretend that ever worked, had no way to tell "this tag is
		// meaningless" apart from "this component genuinely can't run
		// this way" from the bare error below alone).
		if playbook == "playbooks/site.yml" && len(requested) > 0 {
			var unreachable []string
			for _, component := range catalog.Components() {
				if componentMatchesTags(component, requested) {
					unreachable = append(unreachable, component.ID)
				}
			}
			if len(unreachable) > 0 {
				sort.Strings(unreachable)
				return nil, fmt.Errorf(
					"tags %q match %s, but none of their apply playbooks are import_playbook'd into "+
						"playbooks/site.yml — this component can only be deployed via pilot deploy's "+
						"單一元件/single-component mode (or, if it's meant to run site-wide, add the "+
						"import to playbooks/site.yml first)",
					requestedTags, strings.Join(unreachable, ", "))
			}
		}
		return nil, fmt.Errorf("deployment playbook %s and tags %q resolve no component contract", playbook, requestedTags)
	}
	return components, nil
}

// siteYMLImportedPlaybooks returns the set of apply-playbook paths (in the
// same "playbooks/apply/<x>.yml" form contract.Playbooks.Apply uses) that
// playbooks/site.yml actually `import_playbook`s. A component whose own
// apply playbook is NOT in this set can never run via site-wide deploy no
// matter what --tags/--limit is given — Ansible has nothing to match a tag
// against if the play was never parsed into the aggregate playbook file in
// the first place.
//
// Found live 2026-09-15: a real site-wide deploy with --limit <a
// pilot-access-gateway host> and explicit --tags naming that component
// recorded a "success" run — the delivery metadata even listed the
// component as selected — while the gateway service was never installed.
// playbooks/site.yml simply has no `import_playbook: apply/pilot-access-
// gateway-apply.yml` line (it's a deliberately day-2/opt-in component,
// spec'd to be deployed via its own single-component menu entry), so
// Ansible silently had nothing to run for that tag and the overall
// site.yml invocation still exited 0. The same investigation also found
// `reverse-proxy` — a Site.Include:true component, not even opt-in —
// missing from site.yml's import list entirely (fixed alongside this).
func siteYMLImportedPlaybooks() (map[string]bool, error) {
	root, err := resolveContractRoot("")
	if err != nil {
		return nil, err
	}
	siteYMLPath := filepath.Join(root, "playbooks", "site.yml")
	data, err := os.ReadFile(siteYMLPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", siteYMLPath, err)
	}
	var entries []map[string]any
	if err := yaml.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse %s: %w", siteYMLPath, err)
	}
	imported := make(map[string]bool, len(entries))
	for _, entry := range entries {
		raw, ok := entry["import_playbook"]
		if !ok {
			continue
		}
		rel, ok := raw.(string)
		if !ok || rel == "" {
			continue
		}
		imported["playbooks/"+rel] = true
	}
	return imported, nil
}

// optInRolesAssignedInScope returns the set of roles belonging to an
// opt-in (Site.Include: false) component that (a) have at least one
// inventory host within inv/limit's scope, AND (b) are actually reachable
// via playbooks/site.yml (see siteYMLImportedPlaybooks) — sweeping in a
// component site.yml can never execute would only misrepresent it as
// "selected"/"deployed" in the wizard's own summary and delivery-run
// metadata without ever touching a host. Reuses resolveInventoryGroups
// (raw role membership) and resolvePatternHosts (the same --limit
// pattern-matching ansible itself uses, including "all" as a real
// pattern) rather than reimplementing --limit's comma/wildcard/negation
// syntax.
func optInRolesAssignedInScope(ctx context.Context, catalog contract.Catalog, inv, limit string) (map[string]bool, error) {
	groups, err := resolveInventoryGroups(ctx, inv)
	if err != nil {
		return nil, err
	}
	scopeHosts, err := resolvePatternHosts(ctx, inv, "all", limit)
	if err != nil {
		return nil, err
	}
	inScope := make(map[string]bool, len(scopeHosts))
	for _, host := range scopeHosts {
		inScope[host] = true
	}
	imported, err := siteYMLImportedPlaybooks()
	if err != nil {
		return nil, fmt.Errorf("resolve playbooks/site.yml's own import list: %w", err)
	}
	roles := make(map[string]bool)
	for _, component := range catalog.Components() {
		// "all" is the pseudo-role every host belongs to, not an operator
		// explicitly assigning a host to this component — resolving it
		// as "assigned" would auto-include the component in literally
		// every site-wide deploy regardless of inventory (found live on
		// vm-target: freeipa-ca-trust, the one opt-in component with
		// role "all", started hard-failing every non-FreeIPA site-wide
		// deploy this way, since it also requires freeipa-server).
		if component.Site.Include || component.Role == "all" || roles[component.Role] {
			continue
		}
		if !imported[component.Playbooks.Apply] {
			continue
		}
		if roleHasHostInScope(groups, inScope, component.Role) {
			roles[component.Role] = true
		}
	}
	return roles, nil
}

func roleHasHostInScope(groups map[string][]string, inScope map[string]bool, role string) bool {
	for _, host := range groups[role] {
		if inScope[host] {
			return true
		}
	}
	return false
}

func contractOwnsPlaybook(component contract.Contract, playbook string) bool {
	if component.Playbooks.Apply == playbook {
		return true
	}
	for _, candidate := range []*string{component.Playbooks.Rollback, component.Playbooks.Upgrade, component.Playbooks.Decommission} {
		if candidate != nil && *candidate == playbook {
			return true
		}
	}
	return false
}

func csvSet(value string) map[string]bool {
	set := make(map[string]bool)
	for _, item := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' }) {
		if item = strings.TrimSpace(item); item != "" {
			set[item] = true
		}
	}
	return set
}

func componentMatchesTags(component contract.Contract, requested map[string]bool) bool {
	if requested[component.ID] || requested[component.Role] {
		return true
	}
	for _, tag := range component.Site.Tags {
		if requested[tag] {
			return true
		}
	}
	return false
}

// deploymentTagScopes keeps Ansible task selection separate from verification
// row selection. Apply may need extra coarse component tags when a limited
// site deploy brings in provider hosts; those implementation tags are not an
// operator request to select verification rows.
type deploymentTagScopes struct {
	Apply        string
	Verification string
}

// effectiveDeploymentTagScopes confines a site-wide dependency expansion to
// the components selected on the caller's original hosts plus their required
// providers. Without this, adding a provider host to --limit would let every
// unrelated site play that happens to target that host run as well. The
// automatic tags affect only Ansible apply; verification retains the tags the
// operator originally requested.
func effectiveDeploymentTagScopes(playbook, requestedTags string, applied, selected []contract.Contract, dependencyExpandedLimit bool) deploymentTagScopes {
	if playbook != "playbooks/site.yml" || !dependencyExpandedLimit {
		return deploymentTagScopes{Apply: requestedTags, Verification: requestedTags}
	}

	tags := csvSet(requestedTags)
	appliedIDs := make(map[string]bool, len(applied))
	for _, component := range applied {
		appliedIDs[component.ID] = true
	}
	for _, component := range selected {
		if requestedTags == "" || !appliedIDs[component.ID] {
			tags[component.ID] = true
		}
	}

	resolved := make([]string, 0, len(tags))
	for tag := range tags {
		resolved = append(resolved, tag)
	}
	sort.Strings(resolved)
	return deploymentTagScopes{Apply: strings.Join(resolved, ","), Verification: requestedTags}
}

func resolveDeploymentScope(ctx context.Context, catalog contract.Catalog, componentIDs []string, inventory, limit string, extraVars []string, allowEmpty bool) ([]contract.Contract, []contract.Contract, delivery.Scope, []string, bool, error) {
	targetOverride := extraVarValue(extraVars, "target_group")
	scope := delivery.Scope{HostsByRole: make(map[string][]string)}
	applied := make([]contract.Contract, 0, len(componentIDs))
	byID := make(map[string]contract.Contract)
	allHosts := make(map[string]struct{})
	inventoryGroups, err := resolveInventoryGroups(ctx, inventory)
	if err != nil {
		return nil, nil, scope, nil, false, err
	}

	resolve := func(component contract.Contract, override string, includeWholeRole bool) ([]string, error) {
		// A user-supplied --limit selects the primary mutation targets. Only
		// a providerEndpoint dependency may need a host outside that limit:
		// its provider serves consumers on different hosts. sameHosts and
		// planOnly dependencies deliberately retain the limit. In particular,
		// expanding a sameHosts dependency such as Docker would pull every
		// Docker host into a narrowly targeted deployment and preflight.
		if override == "" && includeWholeRole {
			hosts := append([]string(nil), inventoryGroups[component.Role]...)
			scope.HostsByRole[component.Role] = hosts
			return hosts, nil
		}
		if hosts, ok := scope.HostsByRole[component.Role]; ok && override == "" {
			return hosts, nil
		}
		if override == "" && limit == "" {
			hosts := append([]string(nil), inventoryGroups[component.Role]...)
			scope.HostsByRole[component.Role] = hosts
			return hosts, nil
		}
		pattern := component.Role
		if override != "" {
			pattern = override
		}
		hosts, err := resolvePatternHosts(ctx, inventory, pattern, limit)
		if err != nil {
			return nil, fmt.Errorf("resolve component %q role %q: %w", component.ID, pattern, err)
		}
		if override == "" {
			scope.HostsByRole[component.Role] = hosts
		}
		return hosts, nil
	}

	for _, id := range componentIDs {
		component, ok := catalog.Component(id)
		if !ok {
			return nil, nil, scope, nil, false, fmt.Errorf("component %q is absent from contract catalog", id)
		}
		hosts, err := resolve(component, targetOverride, false)
		if err != nil {
			return nil, nil, scope, nil, false, err
		}
		if len(hosts) == 0 && allowEmpty {
			continue
		}
		if len(hosts) == 0 {
			return nil, nil, scope, nil, false, fmt.Errorf("component %q role %q resolves no hosts", component.ID, component.Role)
		}
		scope.HostsByRole[component.Role] = hosts
		applied = append(applied, component)
		byID[component.ID] = component
		for _, host := range hosts {
			allHosts[host] = struct{}{}
		}
	}
	if len(applied) == 0 {
		return nil, nil, scope, nil, false, fmt.Errorf("selected deployment resolves no active component hosts")
	}

	dependencyExpandedLimit := false
	mergeScopeHosts := func(role string, hosts []string) []string {
		set := make(map[string]struct{}, len(scope.HostsByRole[role])+len(hosts))
		for _, host := range scope.HostsByRole[role] {
			set[host] = struct{}{}
		}
		for _, host := range hosts {
			set[host] = struct{}{}
		}
		merged := make([]string, 0, len(set))
		for host := range set {
			merged = append(merged, host)
		}
		sort.Strings(merged)
		scope.HostsByRole[role] = merged
		return merged
	}
	resolveDependencyHosts := func(consumer, provider contract.Contract, dependency contract.Dependency) ([]string, error) {
		if dependency.Relation == "providerEndpoint" {
			// A provider endpoint may live outside --limit: the selected
			// consumer needs to contact it remotely.
			return resolve(provider, "", true)
		}
		if dependency.Relation != "sameHosts" {
			return resolve(provider, "", false)
		}

		// A sameHosts dependency must follow the consumer's *resolved*
		// hosts. This is distinct from blindly reusing the original limit:
		// a providerEndpoint may first have expanded the graph to another
		// host, whose own sameHosts prerequisite belongs on that provider
		// host (wazuh-fim@p6k -> wazuh-manager@it-core -> docker@it-core).
		consumerHosts := scope.HostsByRole[consumer.Role]
		providerSet := make(map[string]bool, len(inventoryGroups[provider.Role]))
		for _, host := range inventoryGroups[provider.Role] {
			providerSet[host] = true
		}
		missing := make([]string, 0)
		for _, host := range consumerHosts {
			if !providerSet[host] {
				missing = append(missing, host)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			return nil, fmt.Errorf("component %q requires same-host dependency %q but role %q excludes selected host(s): %s", consumer.ID, provider.ID, provider.Role, strings.Join(missing, ", "))
		}
		return mergeScopeHosts(provider.Role, consumerHosts), nil
	}
	var addDependencies func(contract.Contract) error
	addDependencies = func(component contract.Contract) error {
		for _, dependency := range component.Dependencies {
			if !dependency.Required {
				continue
			}
			provider, ok := catalog.Component(dependency.Component)
			if !ok {
				return fmt.Errorf("component %q dependency %q is absent from catalog", component.ID, dependency.Component)
			}
			_, alreadySelected := byID[provider.ID]
			hosts, err := resolveDependencyHosts(component, provider, dependency)
			if err != nil {
				return err
			}
			if len(hosts) == 0 {
				return fmt.Errorf("component %q requires dependency %q but role %q resolves no hosts", component.ID, provider.ID, provider.Role)
			}
			byID[provider.ID] = provider
			for _, host := range hosts {
				if _, alreadySelected := allHosts[host]; !alreadySelected && limit != "" {
					dependencyExpandedLimit = true
				}
				allHosts[host] = struct{}{}
			}
			if !alreadySelected {
				if err := addDependencies(provider); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, component := range applied {
		if err := addDependencies(component); err != nil {
			return nil, nil, scope, nil, false, err
		}
	}

	selected := make([]contract.Contract, 0, len(byID))
	for _, component := range byID {
		selected = append(selected, component)
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].ID < selected[j].ID })
	hosts := make([]string, 0, len(allHosts))
	for host := range allHosts {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return applied, selected, scope, hosts, dependencyExpandedLimit, nil
}

// deployInventorySnapshot is one resolved ansible-inventory --list document
// captured at wizard entry. It is deliberately immutable: prompt choices use
// a coherent view of inventory while later deployment execution re-resolves
// with its chosen -e/vault inputs where that is semantically required.
type deployInventorySnapshot struct {
	Raw      string
	Groups   map[string][]string
	HostVars map[string]map[string]any
}

func loadDeployInventorySnapshot(ctx context.Context, inventory string) (deployInventorySnapshot, error) {
	return loadDeployInventorySnapshotWithArgs(ctx, inventory, nil)
}

// loadDeployInventorySnapshotWithArgs is loadDeployInventorySnapshot with the
// -e / vault arguments a playbook run is going to get (ansibleExtraVarArgs):
// Ansible merges them over the inventory in the order it will for the playbook,
// so the host variables are the effective ones — what the playbook will connect
// with — and not what the inventory alone says. nil asks for the inventory
// alone.
func loadDeployInventorySnapshotWithArgs(ctx context.Context, inventory string, extraArgs []string) (deployInventorySnapshot, error) {
	if err := validateInventorySecretStorage(filepath.Dir(inventory)); err != nil {
		return deployInventorySnapshot{}, err
	}
	// ansible.InventoryArgs: the listing is written by ansible-inventory itself (--output), not
	// displayed, so ansible-core 2.22's masking of a displayed vault value does not reach it.
	args := ansible.InventoryArgs(append([]string{"-i", inventory, "--list"}, extraArgs...)...)
	command := deployAnsibleCommand(ctx, "ansible-inventory", args...)
	if slices.Contains(extraArgs, "--ask-vault-pass") {
		// The only prompt that can come from this command, as in
		// resolveInventoryVariables.
		command.Stdin = os.Stdin
	}
	if len(extraArgs) > 0 {
		// With the -e and vault arguments the listing carries their decrypted
		// values on every host: not into the controller log.
		keepValuesOutOfAnsibleLog(command)
	}
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	release, err := ansible.HoldCommandLog(ctx, command)
	if err == nil {
		err = command.Run()
		release()
	}
	if err != nil {
		return deployInventorySnapshot{}, fmt.Errorf("ansible-inventory --list: %w: %s", childproc.Cause(ctx, err), strings.TrimSpace(stderr.String()))
	}
	return parseDeployInventorySnapshot(stdout.String())
}

func parseDeployInventorySnapshot(rawOutput string) (deployInventorySnapshot, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(rawOutput), &raw); err != nil {
		return deployInventorySnapshot{}, listingParseError("parse ansible-inventory output", rawOutput, err)
	}
	// In a listing that holds the placeholder, a missing container is not an empty one: the
	// structure decoded below must be there literally (issue #456).
	if err := listingStructureError(raw, rawOutput); err != nil {
		return deployInventorySnapshot{}, err
	}
	var meta struct {
		HostVars map[string]map[string]any `json:"hostvars"`
	}
	if metaRaw, ok := raw["_meta"]; ok {
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			return deployInventorySnapshot{}, listingParseError("parse ansible-inventory hostvars", rawOutput, err)
		}
	}
	if meta.HostVars == nil {
		meta.HostVars = make(map[string]map[string]any)
	}

	type group struct {
		Hosts    []string `json:"hosts"`
		Children []string `json:"children"`
	}
	groupsRaw := make(map[string]group, len(raw))
	for name, value := range raw {
		if name == "_meta" {
			continue
		}
		var entry group
		if err := json.Unmarshal(value, &entry); err != nil {
			what := fmt.Sprintf("parse inventory group %q", name)
			if ansible.Masked(rawOutput) {
				// The name may be a masked one: it is not echoed.
				what = "parse an inventory group"
			}
			return deployInventorySnapshot{}, listingParseError(what, rawOutput, err)
		}
		groupsRaw[name] = entry
	}
	resolved := make(map[string][]string, len(groupsRaw))
	visiting := make(map[string]bool)
	var expand func(string) ([]string, error)
	expand = func(group string) ([]string, error) {
		if hosts, ok := resolved[group]; ok {
			return hosts, nil
		}
		if visiting[group] {
			if ansible.Masked(rawOutput) {
				// Two groups whose names Ansible masked to the same text look like a cycle; the name
				// is not echoed.
				return nil, fmt.Errorf("%w (%s): the groups of the listing form a cycle", errAnsibleMasked, ansible.MaskedCause)
			}
			return nil, fmt.Errorf("inventory group cycle at %q", group)
		}
		visiting[group] = true
		set := make(map[string]struct{})
		entry := groupsRaw[group]
		for _, host := range entry.Hosts {
			set[host] = struct{}{}
		}
		for _, child := range entry.Children {
			hosts, err := expand(child)
			if err != nil {
				return nil, err
			}
			for _, host := range hosts {
				set[host] = struct{}{}
			}
		}
		delete(visiting, group)
		hosts := make([]string, 0, len(set))
		for host := range set {
			hosts = append(hosts, host)
		}
		sort.Strings(hosts)
		resolved[group] = hosts
		return hosts, nil
	}
	for group := range groupsRaw {
		if _, err := expand(group); err != nil {
			return deployInventorySnapshot{}, err
		}
	}
	return deployInventorySnapshot{Raw: rawOutput, Groups: resolved, HostVars: meta.HostVars}, nil
}

func resolveInventoryGroups(ctx context.Context, inventory string) (map[string][]string, error) {
	snapshot, err := loadDeployInventorySnapshot(ctx, inventory)
	if err != nil {
		return nil, err
	}
	return snapshot.Groups, nil
}

func resolvePatternHosts(ctx context.Context, inventory, pattern, limit string) ([]string, error) {
	args := []string{pattern, "-i", inventory, "--list-hosts"}
	if limit != "" {
		args = append(args, "--limit", limit)
	}
	command := deployAnsibleCommand(ctx, "ansible", args...)
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	release, err := ansible.HoldCommandLog(ctx, command)
	if err == nil {
		err = command.Run()
		release()
	}
	if err != nil && ctx.Err() != nil {
		// A run that ctx ended is not "zero hosts", whatever the killed
		// ansible had printed so far.
		return nil, fmt.Errorf("ansible %s --list-hosts: %w: %s", pattern, childproc.Cause(ctx, err), strings.TrimSpace(stderr.String()))
	}
	if err != nil {
		// Ansible reports "pattern matches zero hosts" inconsistently: without
		// --limit it is a [WARNING] (exit 0, "hosts (0):"); with --limit it is a
		// hard [ERROR] (non-zero exit). Normalize the latter to the same "zero
		// hosts" outcome so callers (e.g. resolveDeploymentScope's allowEmpty
		// skip for optional site components) see identical behavior either way.
		if limit != "" && strings.Contains(stderr.String(), "leaves us with no hosts to target") {
			return []string{}, nil
		}
		return nil, fmt.Errorf("ansible %s --list-hosts: %w: %s", pattern, childproc.Cause(ctx, err), strings.TrimSpace(stderr.String()))
	}
	hosts := make([]string, 0)
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "hosts (") {
			continue
		}
		hosts = append(hosts, line)
	}
	sort.Strings(hosts)
	return hosts, nil
}

func extraVarValue(extraVars []string, wanted string) string {
	for i := len(extraVars) - 1; i >= 0; i-- {
		key, value, ok := strings.Cut(extraVars[i], "=")
		if ok && key == wanted {
			return value
		}
	}
	return ""
}

// autoFillFreeIPARosterFile spares the operator from hand-typing the same
// freeipa_roster_file path onto every freeipa-nfs-client host now that the
// contract requires it there too (it used to be freeipa-nfs-server-only):
// it reuses whatever value the inventory's other hosts already resolve it
// to (the common case — freeipa-server/freeipa-nfs-server already carry
// it), else falls back to the workspace's conventional default path
// (<inventory dir>/.vault/ipa-identity.yaml) if that file actually exists
// on disk. Silent and best-effort, with no confirmation prompt (unlike
// promptAutoHostVar) — this runs inside executeRecordedDeployment, the one
// funnel every deploy entry point shares (interactive wizard, scripted -e
// flags, vm-target), and a new prompt here would renumber every scripted
// trec drive of the deploy wizard. If it can't resolve anything, extraVars
// comes back unchanged and the existing ValidateContractPreflight error
// fires exactly as it did before this function existed.
func autoFillFreeIPARosterFile(ctx context.Context, out io.Writer, selected []contract.Contract, scope delivery.Scope, inv string, extraVars []string, vault vaultInput) ([]string, error) {
	if extraVarValue(extraVars, "freeipa_roster_file") != "" {
		return extraVars, nil
	}

	var rosterHosts []string
	for _, component := range selected {
		for _, gv := range component.GroupVars {
			if gv.Name == "freeipa_roster_file" && gv.Required {
				rosterHosts = append(rosterHosts, scope.HostsByRole[component.Role]...)
				break
			}
		}
	}
	if len(rosterHosts) == 0 {
		return extraVars, nil
	}

	hostVars, err := resolveInventoryVariables(ctx, inv, extraVars, vault)
	if err != nil {
		return nil, err
	}

	def := filepath.Join(filepath.Dir(inv), ".vault", "ipa-identity.yaml")
	abs, err := filepath.Abs(def)
	if err != nil {
		return nil, err
	}
	_, statErr := os.Stat(abs)

	value := resolveRosterAutoFillValue(rosterHosts, hostVars, abs, statErr == nil)
	if value == "" {
		return extraVars, nil
	}
	fmt.Fprintf(out, "ℹ️  freeipa_roster_file 未設定，自動帶入 %s\n", value)
	return append(extraVars, "freeipa_roster_file="+value), nil
}

// resolveRosterAutoFillValue is autoFillFreeIPARosterFile's pure decision
// step, split out so it's testable without shelling out to
// ansible-inventory. rosterHosts is every host in scope a selected
// component's contract requires freeipa_roster_file for — note this is
// pooled across ALL co-selected components that declare the var (e.g. both
// freeipa-nfs-client and its required freeipa-nfs-server dependency), not
// just the one component actually missing a value. It picks a candidate
// value by reusing whatever any host in the whole inventory already
// resolves it to (falling back to the workspace default path), then backs
// off to "" ONLY if some rosterHosts entry already has an explicit value
// that DISAGREES with that candidate — some hosts may deliberately point at
// a different roster file, and a single blanket -e would silently override
// whichever of them already work correctly (-e beats host_vars/group_vars
// in Ansible's precedence). Comparing against the candidate (rather than
// backing off on ANY existing value, agreeing or not) matters in practice:
// on a real nfs-server + nfs-client topology the server's own host almost
// always already has its own explicit value — that's the normal, correct
// steady state, not a conflict — and treating it as one would make this
// function permanently inert for the exact "server already configured,
// clients still need it" case it exists to solve.
func resolveRosterAutoFillValue(rosterHosts []string, hostVars map[string]map[string]any, defaultPath string, defaultExists bool) string {
	candidate := rosterCandidatePath(hostVars, defaultPath, defaultExists)
	if candidate == "" {
		return ""
	}

	for _, host := range rosterHosts {
		if v, _ := hostVars[host]["freeipa_roster_file"].(string); strings.TrimSpace(v) != "" && v != candidate {
			return ""
		}
	}
	return candidate
}

// rosterCandidatePath picks the roster path resolveRosterAutoFillValue and
// autoFillFreeIPAClientHostsIntoRoster both need: whatever any host in the
// whole inventory already resolves freeipa_roster_file to (deterministic,
// first host in sorted name order), else defaultPath if it actually exists
// on disk, else "" (nothing to go on).
func rosterCandidatePath(hostVars map[string]map[string]any, defaultPath string, defaultExists bool) string {
	names := make([]string, 0, len(hostVars))
	for name := range hostVars {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if v, ok := hostVars[name]["freeipa_roster_file"].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	if defaultExists {
		return defaultPath
	}
	return ""
}

// autoFillFreeIPAClientHostsIntoRoster keeps the roster's own hosts: list
// in sync with every freeipa-client host actually being deployed — the
// same authoring gap inventory.AutoFillFreeIPAClientRosterHosts fixes
// from `pilot edit`'s roster screens, reached here too because the
// operator adding a new freeipa-client host to hosts.yml and deploying it
// doesn't necessarily ever open `pilot edit`'s roster manager. Silent and
// best-effort like autoFillFreeIPARosterFile above: a roster it can't
// read/write (encrypted, missing, locked) must not fail an otherwise
// unrelated deploy over a convenience step.
func autoFillFreeIPAClientHostsIntoRoster(ctx context.Context, out io.Writer, selected []contract.Contract, inv string, extraVars []string, vault vaultInput) error {
	if !anySelectedComponentHasRole(selected, "freeipa-client") {
		return nil
	}

	rosterPath := extraVarValue(extraVars, "freeipa_roster_file")
	if rosterPath == "" {
		hostVars, err := resolveInventoryVariables(ctx, inv, extraVars, vault)
		if err != nil {
			return err
		}
		def := filepath.Join(filepath.Dir(inv), ".vault", "ipa-identity.yaml")
		abs, err := filepath.Abs(def)
		if err != nil {
			return err
		}
		_, statErr := os.Stat(abs)
		rosterPath = rosterCandidatePath(hostVars, abs, statErr == nil)
	}
	if rosterPath == "" {
		return nil
	}

	dir := filepath.Dir(inv)
	added, err := mutateRosterSourceValue(editWriteScope{dir: dir}, rosterPath, func(rosterPath string) ([]string, error) {
		return inventory.AutoFillFreeIPAClientRosterHosts(filepath.Dir(inv), rosterPath)
	})
	if err != nil {
		var refused *ansibleliteral.RefusedLiteral
		if errors.As(err, &refused) {
			// Not a failure to be waved through: the roster would have received a
			// template-shaped literal as plain text. Nothing was written.
			return err
		}
		fmt.Fprintf(out, "⚠ roster 自動補完主機失敗（不影響本次部署）: %v\n", err)
		return nil
	}
	if len(added) == 0 {
		return nil
	}
	fmt.Fprintf(out, "ℹ️  roster 缺少 %d 台 freeipa-client 主機記錄，已自動加入: %s\n", len(added), strings.Join(added, ", "))
	return nil
}

func anySelectedComponentHasRole(selected []contract.Contract, role string) bool {
	for _, c := range selected {
		if c.Role == role {
			return true
		}
	}
	return false
}

// autoFillWorkspaceManifestFile spares the operator from hand-typing an
// absolute path to a workspace-convention manifest file (freeipa-dns's
// freeipa_dns_manifest_file -> <workspace>/freeipa-dns.yaml,
// internal-endpoint's internal_endpoint_manifest_file ->
// <workspace>/internal-endpoints.yaml) that this project's own runbooks
// already document as a fixed, predictable location — same "stop making the
// operator retype a value pilot can already see" motivation as
// autoFillFreeIPARosterFile, just simpler: unlike the roster, these
// manifests are only ever read by one host (whichever one carries the
// freeipa-dns/internal-endpoint role, HostCardinality exactly-one), so
// there's no "reuse a value another host already resolved" case — only
// "does the conventional file exist" to fall back to. Still backs off
// entirely if any host that needs it already has its own explicit value
// (via host_vars/hosts.yml), matching the roster autofill's same safety
// principle: -e beats host_vars in Ansible's precedence, so silently
// injecting a guessed path could otherwise clobber a deliberately different
// one.
func autoFillWorkspaceManifestFile(ctx context.Context, out io.Writer, selected []contract.Contract, scope delivery.Scope, inv string, extraVars []string, vault vaultInput, varName, conventionalRelPath string) ([]string, error) {
	if extraVarValue(extraVars, varName) != "" {
		return extraVars, nil
	}

	var hostsNeeding []string
	for _, component := range selected {
		for _, gv := range component.GroupVars {
			if gv.Name == varName && gv.Required {
				hostsNeeding = append(hostsNeeding, scope.HostsByRole[component.Role]...)
				break
			}
		}
	}
	if len(hostsNeeding) == 0 {
		return extraVars, nil
	}

	hostVars, err := resolveInventoryVariables(ctx, inv, extraVars, vault)
	if err != nil {
		return nil, err
	}

	def := filepath.Join(filepath.Dir(inv), conventionalRelPath)
	abs, err := filepath.Abs(def)
	if err != nil {
		return nil, err
	}
	_, statErr := os.Stat(abs)

	value := resolveWorkspaceManifestAutoFillValue(hostsNeeding, hostVars, varName, abs, statErr == nil)
	if value == "" {
		return extraVars, nil
	}
	fmt.Fprintf(out, "ℹ️  %s 未設定，自動帶入 %s\n", varName, value)
	return append(extraVars, varName+"="+value), nil
}

// resolveWorkspaceManifestAutoFillValue is autoFillWorkspaceManifestFile's
// pure decision step, split out so it's testable without shelling out to
// ansible-inventory — same reason resolveRosterAutoFillValue exists.
// hostsNeeding is every host in scope a selected component's contract
// requires varName for. Backs off (returns "") if any of them already has
// an explicit value, since -e would otherwise silently override it;
// otherwise falls back to defaultPath if that conventional file actually
// exists on disk.
func resolveWorkspaceManifestAutoFillValue(hostsNeeding []string, hostVars map[string]map[string]any, varName, defaultPath string, defaultExists bool) string {
	for _, host := range hostsNeeding {
		if v, _ := hostVars[host][varName].(string); strings.TrimSpace(v) != "" {
			return ""
		}
	}
	if !defaultExists {
		return ""
	}
	return defaultPath
}

// acceptedAutoHostVar is one "偵測到...這次要用它嗎？" prompt the operator
// answered yes to (or a single-component AutoHostVar filled via the manual
// text fallback) this run — collected so a successful deploy can persist it
// into group_vars, sparing every future run from asking again.
type acceptedAutoHostVar struct {
	Var, Value string
}

// persistAcceptedAutoHostVars writes every accepted var=value into
// group_vars via persistAutoHostVarToGroupVars, once a deploy has already
// genuinely succeeded using it — best-effort: a failure here must never
// turn an already-successful deploy into a reported failure, so errors are
// only surfaced as a warning.
func persistAcceptedAutoHostVars(out io.Writer, workspaceDir string, accepted []acceptedAutoHostVar) {
	for _, a := range accepted {
		if err := persistAutoHostVarToGroupVars(out, workspaceDir, a.Var, a.Value); err != nil {
			fmt.Fprintf(out, "⚠️  無法把 %s=%s 寫入 group_vars（下次還是會問一次）：%v\n", a.Var, a.Value, err)
		}
	}
}

func resolveDeploymentInputs(ctx context.Context, selected []contract.Contract, scope delivery.Scope, inventory string, extraVars []string, vault vaultInput) (map[string]map[string]any, error) {
	hostVars, err := resolveInventoryVariables(ctx, inventory, extraVars, vault)
	if err != nil {
		return nil, err
	}
	// Ansible has already merged inventory, key=value, JSON and vars files in
	// execution order. Reparsing key=value as YAML changes strings such as
	// numeric passwords and can override a later JSON or vars-file value.
	resolved := make(map[string]map[string]any, len(selected))
	for _, component := range selected {
		componentValues := make(map[string]any)
		for _, input := range component.GroupVars {
			for _, host := range scope.HostsByRole[component.Role] {
				if value, ok := hostVars[host][input.Name]; ok {
					// Preserve the existing -e flag=true/false interface, but
					// only for declared booleans. Strings must remain strings;
					// malformed booleans still fail contract validation.
					if text, ok := value.(string); ok && input.Type == "boolean" {
						switch strings.ToLower(text) {
						case "true":
							value = true
						case "false":
							value = false
						}
					}
					componentValues[input.Name] = value
					break
				}
			}
		}
		resolved[component.ID] = componentValues
	}
	return resolved, nil
}

func resolveInventoryVariables(ctx context.Context, inventory string, extraVars []string, vault vaultInput) (map[string]map[string]any, error) {
	args := []string{"-i", inventory, "--list"}
	args = append(args, ansibleExtraVarArgs(extraVars, vault)...)
	command := deployAnsibleCommand(ctx, "ansible-inventory", ansible.InventoryArgs(args...)...)
	command.Stdin = os.Stdin
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	release, err := ansible.HoldCommandLog(ctx, command)
	if err == nil {
		err = command.Run()
		release()
	}
	if err != nil {
		return nil, fmt.Errorf("resolve inventory variables: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	var raw struct {
		Meta struct {
			Hostvars map[string]map[string]any `json:"hostvars"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal([]byte(stdout.String()), &raw); err != nil {
		return nil, fmt.Errorf("parse inventory variables: %w", err)
	}
	if raw.Meta.Hostvars == nil {
		raw.Meta.Hostvars = make(map[string]map[string]any)
	}
	return raw.Meta.Hostvars, nil
}

func deploymentRollbackStep(runner *ansible.Runner, out io.Writer, selected []contract.Contract, inventory, limit string, extraVars []string, vault vaultInput) (delivery.StepFunc, delivery.RollbackPolicy) {
	rollbackPlaybooks := make([]string, 0)
	for i := len(selected) - 1; i >= 0; i-- {
		if selected[i].Playbooks.Rollback != nil {
			rollbackPlaybooks = append(rollbackPlaybooks, *selected[i].Playbooks.Rollback)
		}
	}
	if len(rollbackPlaybooks) == 0 {
		return nil, delivery.RollbackNone
	}
	return func(ctx context.Context) error {
		for _, playbook := range rollbackPlaybooks {
			args := []string{playbook, "-i", inventory}
			if limit != "" {
				args = append(args, "--limit", limit)
			}
			args = append(args, ansibleExtraVarArgs(extraVars, vault)...)
			args = append(args, vault.becomeArgs()...)
			fmt.Fprintf(out, "▶ 回滾：ansible-playbook %s\n", strings.Join(args, " "))
			result, err := runner.Run(ctx, args...)
			if err != nil {
				return err
			}
			if result.ExitCode != 0 {
				return fmt.Errorf("rollback playbook %s failed with exit code %d", playbook, result.ExitCode)
			}
		}
		return nil
	}, delivery.RollbackPlaybook
}

func contractIDs(contracts []contract.Contract) []string {
	ids := make([]string, 0, len(contracts))
	for _, component := range contracts {
		ids = append(ids, component.ID)
	}
	sort.Strings(ids)
	return ids
}

// extraVarKeys are the variable names one -e argument sets, for the run's metadata: the key of
// a `key=value` argument, or the top-level keys of a JSON object (`{"key": value}`: the form that
// carries a value Ansible's `key=value` would cut at a blank, such as the path of a file the
// mixed run's playbook writes). Never a value. Cutting a JSON object at its first `=` took a
// piece of a path for the key, or lost the argument. An @file argument, or a `{` argument that
// is not a JSON object, names nothing here, as before.
func extraVarKeys(extra string) []string {
	if trimmed := strings.TrimSpace(extra); strings.HasPrefix(trimmed, "{") {
		var object map[string]json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &object); err != nil {
			return nil
		}
		keys := make([]string, 0, len(object))
		for key := range object {
			if key != "" {
				keys = append(keys, key)
			}
		}
		return keys
	}
	key, _, found := strings.Cut(extra, "=")
	if found && key != "" {
		return []string{key}
	}
	return nil
}

func deploymentMetadata(root, playbook string, components, extraVars []string, vault vaultInput, tags string, deferred []delivery.DeferredHost) map[string]any {
	keys := make([]string, 0, len(extraVars))
	for _, extra := range extraVars {
		keys = append(keys, extraVarKeys(extra)...)
	}
	sort.Strings(keys)
	metadata := map[string]any{
		"extra_var_keys":   keys,
		"tags":             tags,
		"selection_mode":   "site",
		"selection_reason": "selected",
		"authorization":    "interactive-stage-confirmed",
		"authorized_at":    time.Now().UTC().Format(time.RFC3339Nano),
	}
	if tags != "" {
		selectedTags := make([]string, 0)
		for _, tag := range strings.Split(tags, ",") {
			tag = strings.TrimSpace(tag)
			if tag != "" {
				selectedTags = append(selectedTags, tag)
			}
		}
		if len(selectedTags) > 0 {
			metadata["selected_tags"] = selectedTags
		}
	}
	if vault.ExtraVarsFile != "" {
		metadata["vault_reference"] = filepath.Base(vault.ExtraVarsFile)
	}
	if vault.AskVaultPass {
		metadata["vault_password_prompted"] = true
	}
	if vault.AskBecomePass {
		metadata["become_password_prompted"] = true
	}
	if entries := deferredHostsMetadata(deferred); len(entries) > 0 {
		metadata["deferred_hosts"] = entries
	}
	digests := make(map[string]string)
	if digest, err := fileSHA256(filepath.Join(root, playbook)); err == nil {
		digests[playbook] = digest
	}
	for _, component := range components {
		path := filepath.Join(contract.DefaultDirectory, component+".yaml")
		if digest, err := fileSHA256(filepath.Join(root, path)); err == nil {
			digests[path] = digest
		}
	}
	if len(digests) > 0 {
		metadata["artifact_sha256"] = digests
	}
	command := exec.Command("git", "-C", root, "rev-parse", "HEAD")
	if output, err := command.Output(); err == nil {
		metadata["source_revision"] = strings.TrimSpace(string(output))
	}
	return metadata
}

func fileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return fmt.Sprintf("%x", digest[:]), nil
}

func autoDeployVerify(root string, catalog contract.Catalog, components []string, inventory, limit, tags, stage string, vault vaultInput, writer *store.RunWriter) (delivery.StepFunc, error) {
	auto := make([]string, 0, len(components))
	for _, id := range components {
		component, ok := catalog.Component(id)
		if !ok {
			return nil, fmt.Errorf("selected component %q disappeared from contract catalog", id)
		}
		if component.Verification.AutoDeploy != nil && *component.Verification.AutoDeploy {
			auto = append(auto, id)
		}
	}
	if len(auto) == 0 {
		return nil, nil
	}
	plans, err := delivery.PlanVerification(root, catalog, auto)
	if err != nil {
		return nil, err
	}
	plans, err = scopeVerificationPlans(catalog, plans, tags)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		selectedComponents := make(map[string]bool, len(components))
		for _, id := range components {
			selectedComponents[id] = true
		}
		for _, plan := range plans {
			selectedRows := make(map[string]bool, len(plan.Rows))
			for _, row := range plan.Rows {
				selectedRows[row.ID] = true
			}
			tool := &tools.VerifySpecTool{
				Inventory: inventory, Limit: limit, Host: plan.Role, EvidenceWriter: writer,
				Stage: stage, SelectedComponents: selectedComponents, SelectedRowIDs: selectedRows,
				AllowIsolatedMutation: true, VaultArgs: vault.args(),
				Env:     deployAnsibleRuntimeFromContext(ctx).Env,
				TempDir: deployAnsibleRuntimeFromContext(ctx).TempDir,
			}
			result, err := tool.Execute(ctx, json.RawMessage(fmt.Sprintf(`{"spec_path":%q}`, filepath.Join(root, plan.SpecPath))))
			if err != nil {
				return fmt.Errorf("execute auto verification %s: %w", plan.SpecPath, err)
			}
			if result.IsError {
				return fmt.Errorf("auto verification %s: %s", plan.SpecPath, strings.TrimSpace(result.Content))
			}
			rows, err := tools.ReadNDJSON(result.Content)
			if err != nil {
				return fmt.Errorf("decode auto verification %s: %w", plan.SpecPath, err)
			}
			for _, row := range rows {
				if row.Status == "fail" {
					return fmt.Errorf("auto verification %s %s on %s failed: %s", plan.SpecPath, row.ID, row.Host, row.Detail)
				}
			}
		}
		return nil
	}, nil
}

func scopeVerificationPlans(catalog contract.Catalog, plans []delivery.VerificationPlan, requestedTags string) ([]delivery.VerificationPlan, error) {
	requested := csvSet(requestedTags)
	if len(requested) == 0 {
		return plans, nil
	}
	if requested["never"] {
		return nil, fmt.Errorf("--tags never cannot produce a verifiable deployment scope")
	}
	known := map[string]bool{"always": true}
	selected := make([]delivery.VerificationPlan, 0, len(plans))
	for _, plan := range plans {
		component, ok := catalog.Component(plan.Component)
		if !ok {
			return nil, fmt.Errorf("verification plan component %q disappeared", plan.Component)
		}
		coarse := map[string]bool{component.ID: true, component.Role: true}
		for _, tag := range component.Site.Tags {
			coarse[tag] = true
		}
		for tag := range coarse {
			known[tag] = true
		}
		allRows := false
		for tag := range requested {
			if coarse[tag] {
				allRows = true
			}
		}
		rows := make([]spec.Row, 0, len(plan.Rows))
		for _, row := range plan.Rows {
			rowTags, err := contractRowTags(component, plan.SpecPath, row.ID)
			if err != nil {
				return nil, err
			}
			matched := allRows
			for _, tag := range rowTags {
				known[tag] = true
				if requested[tag] {
					matched = true
				}
			}
			if matched {
				rows = append(rows, row)
			}
		}
		if len(rows) > 0 {
			plan.Rows = rows
			selected = append(selected, plan)
		}
	}
	for tag := range requested {
		if !known[tag] {
			return nil, fmt.Errorf("--tags %q cannot be mapped unambiguously to contract verification rows", tag)
		}
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("--tags %q selected no auto-deploy verification rows", requestedTags)
	}
	return selected, nil
}

func contractRowTags(component contract.Contract, specPath, rowID string) ([]string, error) {
	ref := specPath + "#" + rowID
	switch component.Traceability.Mode {
	case "rowTags":
		if exemption, ok := component.Traceability.Exemptions[ref]; ok {
			return append([]string(nil), exemption.Tags...), nil
		}
		if component.Traceability.Tag == nil {
			return nil, fmt.Errorf("component %q rowTags traceability has no strategy", component.ID)
		}
		switch component.Traceability.Tag.Kind {
		case "bare":
			return []string{rowID}, nil
		case "rolePrefixed":
			return []string{component.Traceability.Tag.Prefix + "-" + rowID}, nil
		default:
			return nil, fmt.Errorf("component %q has unsupported row tag strategy %q", component.ID, component.Traceability.Tag.Kind)
		}
	case "mapped":
		if trace, ok := component.Traceability.Rows[ref]; ok {
			return append([]string(nil), trace.Tags...), nil
		}
		if exemption, ok := component.Traceability.Exemptions[ref]; ok {
			return append([]string(nil), exemption.Tags...), nil
		}
		return nil, fmt.Errorf("component %q row %s has no traceability mapping", component.ID, ref)
	default:
		return nil, fmt.Errorf("component %q has unsupported traceability mode %q", component.ID, component.Traceability.Mode)
	}
}

// ---- full-site flow ---------------------------------------------------------

func runSiteDeploy(ctx context.Context, runner *ansible.Runner, out io.Writer, inv string, snapshot deployInventorySnapshot) error {
	// Outbound webhook readiness (INV-3): an invalid integrations.yaml or
	// unready store fails the whole site deploy before any mutation.
	if _, err := webhookReadiness(filepath.Dir(inv)); err != nil {
		return err
	}
	fmt.Fprintln(out, "全站部署會套用 inventory 裡每一個已經填了機器、而且 playbooks/site.yml 有匯入的角色 group；")
	fmt.Fprintln(out, "沒填機器的角色會自動跳過，不需要為它們準備 group_vars/vault。")
	fmt.Fprintln(out, "site.yml 沒有匯入的角色，填了機器也不會套用；有的話，會在套用前與結果後列出。")
	fmt.Fprintln(out)

	// Show the topology this run will apply before asking anything, so the
	// operator can eyeball component placement and dependencies. Best-effort:
	// a failure to build it must never block the deploy.
	printSiteTopology(out, inv, snapshot)

	decision, err := promptStageDecision(out, "site.yml")
	if err != nil {
		return err
	}
	// site.yml aggregates every apply playbook; most read `stage`,
	// os-patch-sla reads `patch_stage` — set both so one answer here
	// covers every component (see AGENTS.md §4.3 / os-patch-sla note).
	extraVars := []string{"stage=" + decision.Stage, "patch_stage=" + decision.Stage}
	extraVars = append(extraVars, decision.ConfirmVars...)

	limit, err := runTextPrompt(promptLimit, "要限定只套用到某台主機嗎？(--limit，留空 = 不限定)", limitFlag, nil)
	if err != nil {
		return err
	}
	// nil, not validateOptionalKV: tags are bare comma/space-separated
	// identifiers (component IDs, roles, or check-row IDs like "C1"),
	// never key=value — the wrong validator here rejected the prompt's
	// own example input.
	tags, err := runTextPrompt(promptTags, "要只跑某幾類元件嗎？(--tags，例如 freeipa,keycloak；留空 = 全部)", "", nil)
	if err != nil {
		return err
	}

	vault, err := promptVault(out, inv, "inventory 有 freeipa-server、freeipa-nfs-server、keycloak 或 keycloak-db 機器時需要；NFS server 使用 canonical roster")
	if err != nil {
		return err
	}
	vault.AskBecomePass = promptBecome()

	// Cross-role host addresses (thanos_s3_target_host, siem_forward_host,
	// wazuh_manager_host, …): auto-detect from the inventory exactly like the
	// single-component flow. Only vars whose source group actually resolves
	// are offered — a role group with no hosts is skipped by site.yml anyway,
	// and its consumers fall back to their own default/gate behavior. A var
	// already configured with a real value in every group_vars file that
	// mentions it is trusted outright and never asked about — see
	// groupVarsKeyAlreadyConfigured's doc comment for why re-asking every
	// run despite an already-correct config was the actual complaint this
	// guards against.
	workspaceDir := filepath.Dir(inv)
	var acceptedAutoHostVars []acceptedAutoHostVar
	for _, av := range siteAutoHostVars() {
		host, ok, resolveErr := siteAutoHostVarCandidate(snapshot, workspaceDir, av)
		if resolveErr != nil {
			return resolveErr
		}
		if !ok {
			continue
		}
		q := fmt.Sprintf("偵測到這份 inventory 的 %s：%s，這次要用它嗎？(-e %s=%s)", av.Label, host, av.Var, host)
		if runConfirmPrompt("auto_host_var."+av.Var+".use_detected", q, true) {
			extraVars = append(extraVars, av.Var+"="+host)
			acceptedAutoHostVars = append(acceptedAutoHostVars, acceptedAutoHostVar{Var: av.Var, Value: host})
		}
	}

	extra, err := runTextPrompt(promptExtraVars, "還有其他 -e 變數要帶嗎？(格式 key=value，可空白分隔多個；留空 = 沒有)", "", validateOptionalKV)
	if err != nil {
		return err
	}
	extraVars = append(extraVars, strings.Fields(extra)...)

	// Issue #367: say which inventory-assigned roles site.yml will not run,
	// once, from the operator's own --limit. It is advisory only: it never
	// changes the selection below, and a failure to compute it is one warning
	// line (siteRolesNotRunReport). The same list is printed again next to the
	// result and recorded in the run's metadata (addSiteRolesNotRunMetadata).
	notRun := computeSiteRolesNotRun(ctx, inv, limit)
	printSiteRolesNotRun(out, notRun)
	ctx = withSiteRolesNotRun(ctx, notRun)

	workflowID := newWorkflowID()
	startedAt := time.Now()
	execResult, deployErr := executeRecordedDeploymentResult(ctx, runner, out, "playbooks/site.yml", inv, limit, tags, extraVars, vault, decision.Stage, nil)
	if deployErr == nil {
		persistAcceptedAutoHostVars(out, workspaceDir, acceptedAutoHostVars)
	}
	printSiteRolesNotRun(out, notRun)

	// Site deploy's requested/executed component sets are exactly what
	// the site.yml transaction itself resolved (design spec §28.2) —
	// there is no separate "user selection" narrower than that.
	resolvedComponents := componentIDsFromResults(execResult.Results)
	var effects []string
	if root, rerr := resolveContractRoot(""); rerr == nil {
		if loader, lerr := contract.NewLoader(root); lerr == nil {
			if catalog, cerr := loader.LoadDefaultCatalog(); cerr == nil {
				effects = outboundWorkflowEffects(catalog, resolvedComponents)
			}
		}
	}
	agg := aggregateDeploymentResult(execResult.Results)
	publishTerminalWorkflow(ctx, out, PublishTerminalWorkflowInput{
		WorkspaceDir:           workspaceDir,
		Inventory:              inv,
		ExtraVars:              extraVars,
		Vault:                  vault,
		Operation:              outbound.OperationDeploy,
		WorkflowID:             workflowID,
		RequestedComponents:    resolvedComponents,
		ExecutedComponents:     resolvedComponents,
		CompletedComponents:    agg.CompletedComponents,
		FailedComponent:        agg.FailedComponent,
		Effects:                effects,
		ConfirmedEffects:       agg.ConfirmedEffects,
		Result:                 agg.Result,
		ApplicationConsistency: agg.ApplicationConsistency,
		DeliveryRuns:           agg.DeliveryRuns,
		Failure:                agg.Failure,
		StartedAt:              startedAt,
		FinishedAt:             time.Now(),
	})
	return deployErr
}

// printSiteTopology renders the contract-derived topology graph for inv as a
// best-effort preview. Any error (missing ansible-inventory, unreadable
// contracts) is surfaced as a one-line notice and swallowed — the deploy
// itself is authoritative and must not be gated on this read-only view.
func printSiteTopology(out io.Writer, inv string, snapshot deployInventorySnapshot) {
	root, err := resolveContractRoot("")
	if err != nil {
		fmt.Fprintf(out, "（略過拓樸圖：%v）\n\n", err)
		return
	}
	loader, err := contract.NewLoader(root)
	if err != nil {
		fmt.Fprintf(out, "（略過拓樸圖：%v）\n\n", err)
		return
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		fmt.Fprintf(out, "（略過拓樸圖：%v）\n\n", err)
		return
	}
	topo := buildInventoryTopology(catalog, snapshot.Groups)
	renderInventoryTopology(out, topo, inv)
	if warning := siemReceiverWarning(topo); warning != "" {
		fmt.Fprintf(out, "⚠️  %s\n", warning)
	}
	fmt.Fprintln(out)
}

// ---- catalog playbook flow --------------------------------------------------

// workflowCatalogEntries is the shared eligibility policy for the TUI and CLI.
func workflowCatalogEntries(catalog contract.Catalog, reconcileOnly bool) []deployPlaybook {
	var entries []deployPlaybook
	for _, entry := range deployCatalog {
		if catalogEntryInWorkflow(entry, reconcileOnly) && (deployShowExperimental || !deployEntryExperimental(entry, catalog)) {
			entries = append(entries, entry)
		}
	}
	return entries
}

// selectedDeployCatalog resolves contract IDs, including aggregate menu entries
// such as core-infra-provider's ntp role. It never interprets IDs as Ansible tags.
func selectedDeployCatalog(ids []string, action string) (contract.Catalog, []deployPlaybook, error) {
	root, err := resolveContractRoot("")
	if err != nil {
		return contract.Catalog{}, nil, err
	}
	loader, err := contract.NewLoader(root)
	if err != nil {
		return contract.Catalog{}, nil, err
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		return contract.Catalog{}, nil, err
	}
	entries, err := selectDeployComponents(catalog, ids, action)
	return catalog, entries, err
}

// reconcileOnlyHint names the command that applies id when the deploy menu
// hides it because it is a day-2 reconciler (Reconcile without Deploy), so
// `pilot deploy --component host-firewall` says where the component went
// instead of only listing what is available. It returns "" for any other id.
func reconcileOnlyHint(id string) string {
	for _, entry := range deployCatalog {
		if entry.Reconcile && !entry.Deploy && slices.Contains(entryComponentIDs(entry), id) {
			return "it is a day-2 reconciler, apply it with `pilot reconcile --component " + entry.Key + "`"
		}
	}
	return ""
}

func selectDeployComponents(catalog contract.Catalog, ids []string, action string) ([]deployPlaybook, error) {
	if action != "apply" && action != "upgrade" && action != "decommission" {
		return nil, fmt.Errorf("--action must be apply, upgrade, or decommission")
	}
	byID := make(map[string]deployPlaybook)
	var available []string
	for _, entry := range workflowCatalogEntries(catalog, false) {
		for _, id := range entryComponentIDs(entry) {
			if _, ok := catalog.Component(id); !ok {
				continue
			}
			resolved := entry
			if len(entry.InfraRoles) > 0 {
				resolved.InfraRoles = []string{id}
			}
			byID[id] = resolved
			available = append(available, id)
		}
	}
	seen := make(map[string]bool)
	var selected []deployPlaybook
	for _, id := range ids {
		entry, ok := byID[id]
		if !ok {
			if hint := reconcileOnlyHint(id); hint != "" {
				return nil, fmt.Errorf("--component %q is not an available deploy component: %s (available: %s)", id, hint, strings.Join(available, ", "))
			}
			return nil, fmt.Errorf("--component %q is not an available deploy component (available: %s)", id, strings.Join(available, ", "))
		}
		if _, err := selectedActionPlaybook(catalog, []string{id}, action); err != nil {
			return nil, err
		}
		if !seen[id] {
			selected = append(selected, entry)
			seen[id] = true
		}
	}
	if _, err := delivery.PlanComponents(catalog, ids, deployShowExperimental); err != nil {
		return nil, err
	}
	return selected, nil
}

func runCatalogPlaybookDeploy(ctx context.Context, runner *ansible.Runner, out io.Writer, inv, action string, reconcileOnly bool, snapshot deployInventorySnapshot) error {
	if action != "apply" && action != "upgrade" && action != "decommission" {
		return fmt.Errorf("--action must be apply, upgrade, or decommission")
	}
	// Outbound webhook readiness (INV-3), before any component selection
	// prompt even starts. V1's operation types are deploy/reconcile only
	// (design spec §1) — upgrade/decommission actions are out of scope.
	if action == "apply" {
		if _, err := webhookReadiness(filepath.Dir(inv)); err != nil {
			return err
		}
	}
	root, err := resolveContractRoot("")
	if err != nil {
		return err
	}
	loader, err := contract.NewLoader(root)
	if err != nil {
		return err
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		return err
	}
	entries := workflowCatalogEntries(catalog, reconcileOnly)
	labels := make([]string, 0, len(deployCatalog))
	explicitDeploy := !reconcileOnly && len(deployComponentFlags) > 0
	if explicitDeploy {
		entries, err = selectDeployComponents(catalog, deployComponentFlags, action)
		if err != nil {
			return err
		}
	}
	for _, p := range entries {
		labels = append(labels, deployMenuLabel(p, catalog))
	}
	if len(entries) == 0 {
		if reconcileOnly {
			return fmt.Errorf("no day-2 reconcile components are available; add a contract-backed apply playbook before exposing it here")
		}
		return fmt.Errorf("no contract components are available; use --show-experimental only after reviewing their evidence requirements")
	}
	var selectedIndexes []int
	if explicitDeploy {
		for i := range entries {
			selectedIndexes = append(selectedIndexes, i)
		}
		fmt.Fprintf(out, "已由 --component 選擇 %d 個 deploy 元件，將依序執行。\n", len(selectedIndexes))
	} else if reconcileOnly && len(reconcileComponentFlags) > 0 {
		selectedIndexes, err = reconcileComponentIndexes(entries, reconcileComponentFlags)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "已由 --component 選擇 %d 個 day-2 reconcile 元件，將依序執行。\n", len(selectedIndexes))
	} else if reconcileOnly {
		selectedIndexes, err = runMultiSelectProgram("挑選要調和的 day-2 設定元件", labels)
		if err != nil {
			return err
		}
		if len(selectedIndexes) == 0 {
			return fmt.Errorf("至少要選擇一個 day-2 reconcile 元件")
		}
		fmt.Fprintf(out, "已選擇 %d 個 day-2 reconcile 元件，將依序執行。\n", len(selectedIndexes))
	} else {
		idx, selectErr := runSelectPrompt(promptComponent, "挑一個要佈署的元件 (contract 驅動)", labels)
		if selectErr != nil {
			return selectErr
		}
		selectedIndexes = []int{idx}
	}
	var batchInputs *catalogBatchInputs
	if (reconcileOnly || explicitDeploy) && len(selectedIndexes) > 1 {
		selectedEntries := make([]deployPlaybook, 0, len(selectedIndexes))
		for _, idx := range selectedIndexes {
			if idx < 0 || idx >= len(entries) {
				return fmt.Errorf("selected reconcile component index %d is out of range", idx)
			}
			selectedEntries = append(selectedEntries, entries[idx])
		}
		inputs, inputErr := promptCatalogBatchInputs(out, inv, selectedEntries)
		if inputErr != nil {
			return inputErr
		}
		batchInputs = &inputs
	}
	var reconcileRequests []catalogDeploymentRequest
	for i, idx := range selectedIndexes {
		if idx < 0 || idx >= len(entries) {
			return fmt.Errorf("selected reconcile component index %d is out of range", idx)
		}
		if len(selectedIndexes) > 1 {
			fmt.Fprintf(out, "\n── 執行第 %d/%d 個元件 ──\n", i+1, len(selectedIndexes))
		}
		if err := runCatalogPlaybookDeployEntry(ctx, runner, out, inv, action, catalog, entries[idx], batchInputs, snapshot, reconcileOnly || explicitDeploy, &reconcileRequests); err != nil {
			return err
		}
	}
	if reconcileOnly {
		return executeCatalogReconcileBatch(ctx, runner, out, reconcileRequests)
	}
	if explicitDeploy {
		return executeCatalogBatch(ctx, runner, out, reconcileRequests, outbound.OperationDeploy)
	}
	return nil
}

// reconcileComponentIndexes answers the reconcile checklist from --component
// keys. Indexes come back in menu order, as the checklist returns them.
func reconcileComponentIndexes(entries []deployPlaybook, keys []string) ([]int, error) {
	selected := make(map[string]bool, len(keys))
	for _, key := range keys {
		selected[key] = true
	}
	var indexes []int
	available := make([]string, 0, len(entries))
	for i, entry := range entries {
		available = append(available, entry.Key)
		if selected[entry.Key] {
			indexes = append(indexes, i)
			delete(selected, entry.Key)
		}
	}
	for _, key := range keys {
		if selected[key] {
			return nil, fmt.Errorf("--component %q 不是可用的 day-2 reconcile 元件(可用：%s)", key, strings.Join(available, ", "))
		}
	}
	return indexes, nil
}

// catalogBatchInputs contains prompts whose answer applies to every selected
// component. Component-specific target/stage/host questions remain
// in runCatalogPlaybookDeployEntry because their values can legitimately
// differ between entries.
type catalogBatchInputs struct {
	limit     string
	tags      string
	vault     vaultInput
	extraVars []string
}

// catalogDeploymentRequest is the fully answered, but not yet executed,
// payload for one catalog entry. Batches collect every selected request
// first so one authorization can cover the complete dependency plan.
type catalogDeploymentRequest struct {
	playbook             string
	inv                  string
	limit                string
	tags                 string
	extraVars            []string
	vault                vaultInput
	stage                string
	componentHints       []string
	workspaceDir         string
	acceptedAutoHostVars []acceptedAutoHostVar
}

func promptCatalogBatchInputs(out io.Writer, inv string, entries []deployPlaybook) (catalogBatchInputs, error) {
	limit, err := runTextPrompt(promptLimit, "要限定只套用到某台主機嗎？(--limit，留空 = 不限定)", limitFlag, nil)
	if err != nil {
		return catalogBatchInputs{}, err
	}
	// nil, not validateOptionalKV: tags are bare comma/space-separated
	// identifiers, never key=value.
	tags, err := runTextPrompt(promptTags, "要只跑某幾個檢查項目嗎？(--tags，例如 C1,C2；留空 = 全部)", "", nil)
	if err != nil {
		return catalogBatchInputs{}, err
	}
	vault, err := promptVault(out, inv, catalogBatchVaultHint(entries))
	if err != nil {
		return catalogBatchInputs{}, err
	}
	vault.AskBecomePass = promptBecome()
	extra, err := runTextPrompt(promptExtraVars, "還有其他 -e 變數要帶嗎？(格式 key=value，可空白分隔多個；留空 = 沒有)", "", validateOptionalKV)
	if err != nil {
		return catalogBatchInputs{}, err
	}
	return catalogBatchInputs{
		limit:     limit,
		tags:      tags,
		vault:     vault,
		extraVars: strings.Fields(extra),
	}, nil
}

func catalogBatchVaultHint(entries []deployPlaybook) string {
	seen := make(map[string]bool)
	hints := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.VaultHint == "" || seen[entry.VaultHint] {
			continue
		}
		seen[entry.VaultHint] = true
		hints = append(hints, entry.VaultHint)
	}
	return strings.Join(hints, "；")
}

func runCatalogPlaybookDeployEntry(ctx context.Context, runner *ansible.Runner, out io.Writer, inv, action string, catalog contract.Catalog, entry deployPlaybook, batchInputs *catalogBatchInputs, snapshot deployInventorySnapshot, collectRequest bool, requests *[]catalogDeploymentRequest) error {
	if entry.Note != "" {
		fmt.Fprintf(out, "ℹ️  %s\n", entry.Note)
	}

	var extraVars []string
	componentHints := []string{entry.Key}
	if len(entry.InfraRoles) > 0 {
		roleIdx := 0
		if len(deployComponentFlags) == 0 || len(entry.InfraRoles) != 1 {
			var err error
			roleIdx, err = runSelectPrompt(promptInfraRole, "選擇角色(infra_role)", entry.InfraRoles)
			if err != nil {
				return err
			}
		}
		role := entry.InfraRoles[roleIdx]
		extraVars = append(extraVars, "infra_role="+role)
		componentHints = []string{role}
	}
	if err := showContractActionPlan(out, catalog, componentHints, action); err != nil {
		return err
	}
	plan, err := delivery.PlanComponents(catalog, componentHints, deployShowExperimental)
	if err != nil {
		return err
	}
	showComponentDeploymentOrder(out, plan)
	actionPlaybook, err := selectedActionPlaybook(catalog, componentHints, action)
	if err != nil {
		return err
	}
	if action == "decommission" {
		for _, id := range componentHints {
			component, _ := catalog.Component(id)
			if component.Lifecycle.Decommission == nil {
				return fmt.Errorf("component %q has no declared data-retention/decommission policy", id)
			}
		}
		if !runConfirmPrompt("decommission.confirm", "decommission 會移除服務；已確認 contract 的資料保留／匯出政策並授權執行嗎？", false) {
			return errDeployAborted
		}
	}

	defaultGroup := entry.DefaultGroup
	switch {
	case defaultGroup != "":
		// use as-is
	case len(entry.InfraRoles) > 0:
		defaultGroup = "(跟 infra_role 相同)"
	default:
		defaultGroup = "(見上方提示)"
	}
	targetGroup := ""
	selectedContract, _ := catalog.Component(componentHints[0])
	if selectedContract.HostCardinality == "exactly-one" {
		groups, groupErr := resolveInventoryGroups(ctx, inv)
		if groupErr != nil {
			return groupErr
		}
		candidates := groups[selectedContract.Role]
		if len(candidates) > 1 && activePromptAutomation != nil && activePromptAutomation.useDefaults {
			// This choice has no safe default: the defaults driver would take the
			// first host in inventory order.
			return fmt.Errorf("%s 要求 exactly-one，但 %s group 有 %d 台主機(%s)；--force/--preview-only 不會代為選擇，請讓該 group 只剩一台主機，或以互動模式執行",
				selectedContract.ID, selectedContract.Role, len(candidates), strings.Join(candidates, ", "))
		}
		if len(candidates) > 1 {
			hostIndex, selectErr := runSelectPrompt("target_host", "此元件要求 exactly-one；請明確選擇目標主機", candidates)
			if selectErr != nil {
				return selectErr
			}
			targetGroup = candidates[hostIndex]
			fmt.Fprintf(out, "Contract cardinality selection: %s\n", targetGroup)
		}
	}
	if targetGroup == "" {
		targetGroup, err = runTextPrompt(
			promptTargetGroup,
			fmt.Sprintf("要限定只套用到哪個 group/host 嗎？(-e target_group=...；留空 = 用預設 group %q；可用交集語法如 'dns:&prod')", defaultGroup),
			"", nil,
		)
		if err != nil {
			return err
		}
	}
	if targetGroup != "" {
		extraVars = append(extraVars, "target_group="+targetGroup)
	}

	decision, err := promptStageDecision(out, entry.Label)
	if err != nil {
		return err
	}
	extraVars = append(extraVars, entry.StageVar+"="+decision.Stage)
	extraVars = append(extraVars, decision.ConfirmVars...)

	if entry.PromptS3Config {
		s3Vars, err := promptSeaweedfsS3Config(out, decision.Stage)
		if err != nil {
			return err
		}
		extraVars = append(extraVars, s3Vars...)
	}

	workspaceDir := filepath.Dir(inv)
	if entry.MonitoringFiles {
		monitoringVars, found, err := autoFillMonitoringFiles(workspaceDir)
		if err != nil {
			return err
		}
		if found {
			extraVars = append(extraVars, monitoringVars...)
			fmt.Fprintf(out, "已自動帶入外部 Prometheus monitoring 設定：%s、%s\n", monitoringVars[0], monitoringVars[1])
		}
	}
	// The consumer of these cross-role vars is whichever group actually
	// receives -e/target_group for this run: an explicit targetGroup
	// override if the operator gave one, else the catalog's own
	// DefaultGroup (not the display-only defaultGroup above, which may
	// hold placeholder text like "(見上方提示)" instead of a real group).
	consumerGroup := targetGroup
	if consumerGroup == "" {
		consumerGroup = entry.DefaultGroup
	}
	var consumerGroups []string
	if consumerGroup != "" {
		consumerGroups = []string{consumerGroup}
	}
	var acceptedAutoHostVars []acceptedAutoHostVar
	for _, av := range entry.AutoHostVars {
		hostVars, err := promptAutoHostVar(out, snapshot, workspaceDir, av, consumerGroups)
		if err != nil {
			return err
		}
		extraVars = append(extraVars, hostVars...)
		if len(hostVars) == 1 {
			if _, value, ok := strings.Cut(hostVars[0], "="); ok {
				acceptedAutoHostVars = append(acceptedAutoHostVars, acceptedAutoHostVar{Var: av.Var, Value: value})
			}
		}
	}

	var limit, tags string
	var vault vaultInput
	if batchInputs != nil {
		limit = batchInputs.limit
		tags = batchInputs.tags
		vault = batchInputs.vault
	} else {
		limit, err = runTextPrompt(promptLimit, "要限定只套用到某台主機嗎？(--limit，留空 = 不限定)", limitFlag, nil)
		if err != nil {
			return err
		}
		// nil, not validateOptionalKV: tags are bare comma/space-separated
		// identifiers, never key=value.
		tags, err = runTextPrompt(promptTags, "要只跑某幾個檢查項目嗎？(--tags，例如 C1,C2；留空 = 全部)", "", nil)
		if err != nil {
			return err
		}

		vault, err = promptVault(out, inv, entry.VaultHint)
		if err != nil {
			return err
		}
		vault.AskBecomePass = promptBecome()
	}

	if batchInputs != nil {
		// Append batch-level extra vars after component-specific stage and
		// auto-host vars, matching the ordering of the single-component flow.
		extraVars = append(extraVars, batchInputs.extraVars...)
	} else {
		extra, err := runTextPrompt(promptExtraVars, "還有其他 -e 變數要帶嗎？(格式 key=value，可空白分隔多個；留空 = 沒有)", "", validateOptionalKV)
		if err != nil {
			return err
		}
		extraVars = append(extraVars, strings.Fields(extra)...)
	}

	request := catalogDeploymentRequest{
		playbook:             actionPlaybook,
		inv:                  inv,
		limit:                limit,
		tags:                 tags,
		extraVars:            append([]string(nil), extraVars...),
		vault:                vault,
		stage:                decision.Stage,
		componentHints:       append([]string(nil), componentHints...),
		workspaceDir:         workspaceDir,
		acceptedAutoHostVars: append([]acceptedAutoHostVar(nil), acceptedAutoHostVars...),
	}
	if collectRequest {
		if requests == nil {
			return fmt.Errorf("internal error: catalog request collector is nil")
		}
		*requests = append(*requests, request)
		return nil
	}

	workflowID := newWorkflowID()
	startedAt := time.Now()
	execResult, deployErr := executeRecordedDeploymentResult(ctx, runner, out, request.playbook, request.inv, request.limit, request.tags, request.extraVars, request.vault, request.stage, request.componentHints)
	if deployErr == nil {
		persistAcceptedAutoHostVars(out, request.workspaceDir, request.acceptedAutoHostVars)
	}
	agg := aggregateDeploymentResult(execResult.Results)
	publishTerminalWorkflow(ctx, out, PublishTerminalWorkflowInput{
		WorkspaceDir:           request.workspaceDir,
		Inventory:              request.inv,
		ExtraVars:              request.extraVars,
		Vault:                  request.vault,
		Operation:              outbound.OperationDeploy,
		WorkflowID:             workflowID,
		RequestedComponents:    request.componentHints,
		ExecutedComponents:     componentIDsFromResults(execResult.Results),
		CompletedComponents:    agg.CompletedComponents,
		FailedComponent:        agg.FailedComponent,
		Effects:                outboundWorkflowEffects(catalog, request.componentHints),
		ConfirmedEffects:       agg.ConfirmedEffects,
		Result:                 agg.Result,
		ApplicationConsistency: agg.ApplicationConsistency,
		DeliveryRuns:           agg.DeliveryRuns,
		Failure:                agg.Failure,
		StartedAt:              startedAt,
		FinishedAt:             time.Now(),
	})
	return deployErr
}

func executeCatalogReconcileBatch(ctx context.Context, runner *ansible.Runner, out io.Writer, requests []catalogDeploymentRequest) error {
	return executeCatalogBatch(ctx, runner, out, requests, outbound.OperationReconcile)
}

func executeCatalogBatch(ctx context.Context, runner *ansible.Runner, out io.Writer, requests []catalogDeploymentRequest, operation outbound.OperationKind) error {
	if len(requests) == 0 {
		return fmt.Errorf("internal error: reconcile batch has no selected requests")
	}
	// Outbound webhook readiness (INV-3): an invalid integrations.yaml or
	// unready store fails the whole reconcile before any mutation.
	if _, err := webhookReadiness(requests[0].workspaceDir); err != nil {
		return err
	}
	// Before anything is planned or asked: a request for the identity playbook
	// whose lock the inventory cannot give is refused before the operator is
	// shown a plan to authorize (see checkIdentityLockTarget).
	err := precheckIdentityBatch(ctx, requests)
	if err != nil {
		return err
	}
	// The same for a roster reference nothing defines (precheckRosterReferences).
	err = precheckRosterReferencesBatch(ctx, out, requests)
	if err != nil {
		return err
	}
	plans := make([]reconcileExecutionPlan, len(requests))
	plannedPlaybooks := 0
	for i, request := range requests {
		plan, err := prepareReconcileExecutionPlan(ctx, request.playbook, request.inv, request.limit, request.tags, request.extraVars, request.vault, request.componentHints)
		if err != nil {
			return err
		}
		plans[i] = plan
		plannedPlaybooks += len(plan.Chain) + 1
	}

	fmt.Fprintf(out, "═══ %s batch execution plan ═══\n", operation)
	for i, plan := range plans {
		fmt.Fprintf(out, "── 選取項目 %d/%d ──\n", i+1, len(plans))
		renderReconcileExecutionPlan(out, plan)
	}
	authorization, err := promptReconcileExecutionAuthorization(plannedPlaybooks)
	if err != nil {
		return err
	}

	workflowID := newWorkflowID()
	startedAt := time.Now()
	var requestedComponents []string
	for _, request := range requests {
		requestedComponents = append(requestedComponents, request.componentHints...)
	}
	var agg DeploymentExecutionResult
	var execErr error
	for i, request := range requests {
		if len(requests) > 1 {
			fmt.Fprintf(out, "\n── 執行已授權項目 %d/%d ──\n", i+1, len(requests))
		}
		requestResult, err := executeRecordedDeploymentWithAuthorizationResult(ctx, runner, out, request.playbook, request.inv, request.limit, request.tags, request.extraVars, request.vault, request.stage, request.componentHints, authorization, &plans[i])
		agg = agg.merge(requestResult)
		if err != nil && !errors.Is(err, errPreviewOnlyStop) {
			execErr = err
			break
		}
		// A PreviewOnly request applied nothing, whether its main playbook
		// previewed (errPreviewOnlyStop) or was deferred (nil): persist nothing.
		if authorization.PreviewOnly {
			continue
		}
		persistAcceptedAutoHostVars(out, request.workspaceDir, request.acceptedAutoHostVars)
	}

	root, catalogErr := resolveContractRoot("")
	var effects []string
	if catalogErr == nil {
		if loader, lerr := contract.NewLoader(root); lerr == nil {
			if catalog, cerr := loader.LoadDefaultCatalog(); cerr == nil {
				effects = outboundWorkflowEffects(catalog, requestedComponents)
			}
		}
	}
	fields := aggregateDeploymentResult(agg.Results)
	publishTerminalWorkflow(ctx, out, PublishTerminalWorkflowInput{
		WorkspaceDir:           requests[0].workspaceDir,
		Inventory:              requests[0].inv,
		ExtraVars:              requests[0].extraVars,
		Vault:                  requests[0].vault,
		Operation:              operation,
		WorkflowID:             workflowID,
		RequestedComponents:    requestedComponents,
		ExecutedComponents:     componentIDsFromResults(agg.Results),
		CompletedComponents:    fields.CompletedComponents,
		FailedComponent:        fields.FailedComponent,
		Effects:                effects,
		ConfirmedEffects:       fields.ConfirmedEffects,
		Result:                 fields.Result,
		ApplicationConsistency: fields.ApplicationConsistency,
		DeliveryRuns:           fields.DeliveryRuns,
		Failure:                fields.Failure,
		StartedAt:              startedAt,
		FinishedAt:             time.Now(),
	})
	if execErr == nil && authorization.PreviewOnly {
		// Count what actually previewed: availability can turn a planned
		// playbook into a no-op that never reaches its preview.
		execErr = previewOnlySummary(out, authorization.previewOnlyRecords, plannedPlaybooks)
	}
	return execErr
}

// autoFillMonitoringFiles wires the workspace-owned external monitoring
// registry into prometheus-apply.yml. Both files must exist; missing files
// retain the normal Prometheus-without-external-targets behavior.
func autoFillMonitoringFiles(workspaceDir string) (vars []string, found bool, err error) {
	targets := filepath.Join(workspaceDir, "monitoring", "targets.yml")
	profiles := filepath.Join(workspaceDir, "monitoring", "scrape-profiles.yml")
	targetsInfo, targetsErr := os.Stat(targets)
	profilesInfo, profilesErr := os.Stat(profiles)
	if targetsErr != nil && !os.IsNotExist(targetsErr) {
		return nil, false, targetsErr
	}
	if profilesErr != nil && !os.IsNotExist(profilesErr) {
		return nil, false, profilesErr
	}
	targetsMissing := os.IsNotExist(targetsErr)
	profilesMissing := os.IsNotExist(profilesErr)
	if targetsMissing != profilesMissing {
		return nil, false, fmt.Errorf("external Prometheus monitoring registry is incomplete: both %s and %s are required", targets, profiles)
	}
	if targetsMissing || profilesMissing {
		return nil, false, nil
	}
	if targetsInfo.IsDir() || profilesInfo.IsDir() {
		return nil, false, fmt.Errorf("monitoring registry paths must be files: %s, %s", targets, profiles)
	}
	absTargets, err := filepath.Abs(targets)
	if err != nil {
		return nil, false, err
	}
	absProfiles, err := filepath.Abs(profiles)
	if err != nil {
		return nil, false, err
	}
	return []string{"monitoring_targets_file=" + absTargets, "monitoring_profiles_file=" + absProfiles}, true, nil
}

// autoFillSNMPCatalogFile wires the workspace-owned monitoring/snmp/catalog.yml
// into snmp-exporter-apply.yml's snmp_catalog_file variable, the same
// control-node-checkout convention as autoFillMonitoringFiles — a missing
// file just falls back to the playbook's own default (no modules/auth
// profiles declared).
func autoFillSNMPCatalogFile(workspaceDir string) (v string, found bool, err error) {
	catalog := filepath.Join(workspaceDir, "monitoring", "snmp", "catalog.yml")
	info, statErr := os.Stat(catalog)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return "", false, nil
		}
		return "", false, statErr
	}
	if info.IsDir() {
		return "", false, fmt.Errorf("snmp catalog path must be a file: %s", catalog)
	}
	abs, err := filepath.Abs(catalog)
	if err != nil {
		return "", false, err
	}
	return "snmp_catalog_file=" + abs, true, nil
}

// autoFillSNMPCatalogForSelected makes the workspace-owned SNMP catalog
// available to every deployment route that selects snmp-exporter.  This must
// live in executeRecordedDeploymentCore rather than the catalog-menu flow:
// a full-site deployment reaches the same snmp-exporter playbook but has no
// individual deployCatalogEntry from which to derive the extra var.  Ansible's
// file lookup runs from the controller's playbook directory, so the playbook's
// relative default cannot discover a catalog mounted at <workspace>/monitoring.
//
// An operator-provided -e snmp_catalog_file always wins.  This also preserves
// the existing single-component behavior while avoiding a duplicate extra var
// in routes that collect a manual -e value after their component selection.
func autoFillSNMPCatalogForSelected(out io.Writer, selected []contract.Contract, inv string, extraVars []string) ([]string, error) {
	if extraVarValue(extraVars, "snmp_catalog_file") != "" {
		return extraVars, nil
	}
	for _, component := range selected {
		if component.ID != "snmp-exporter" {
			continue
		}
		snmpVar, found, err := autoFillSNMPCatalogFile(filepath.Dir(inv))
		if err != nil {
			return nil, err
		}
		if found {
			fmt.Fprintf(out, "已自動帶入 SNMP catalog 設定：%s\n", snmpVar)
			return append(extraVars, snmpVar), nil
		}
		break
	}
	return extraVars, nil
}

// autoFillMonitoringFilesForSelected makes the workspace-owned external
// Prometheus registry available to every deployment route that selects
// prometheus.  This belongs in executeRecordedDeploymentCore rather than only
// in the catalog-menu flow: a full-site deployment reaches the same
// prometheus-apply.yml but has no individual deployCatalogEntry from which to
// derive the extra vars.  Ansible's file lookup runs on the controller, so
// the playbook's empty defaults cannot discover files mounted at
// <workspace>/monitoring.
//
// An operator-provided -e value always wins.  The registry remains optional:
// when either file is absent, autoFillMonitoringFiles returns no vars and the
// playbook keeps its existing no-external-targets behavior.
func autoFillMonitoringFilesForSelected(out io.Writer, selected []contract.Contract, inv string, extraVars []string) ([]string, error) {
	for _, component := range selected {
		if component.ID != "prometheus" {
			continue
		}
		monitoringVars, found, err := autoFillMonitoringFiles(filepath.Dir(inv))
		if err != nil {
			return nil, err
		}
		if !found {
			break
		}

		var added []string
		for _, monitoringVar := range monitoringVars {
			key, _, ok := strings.Cut(monitoringVar, "=")
			if !ok || extraVarValue(extraVars, key) != "" {
				continue
			}
			extraVars = append(extraVars, monitoringVar)
			added = append(added, monitoringVar)
		}
		if len(added) > 0 {
			fmt.Fprintf(out, "已自動帶入外部 Prometheus monitoring 設定：%s\n", strings.Join(added, "、"))
		}
		break
	}
	return extraVars, nil
}

// deployMenuLabel keeps catalog-only copywriting as a presentation projection,
// while contract id and role remain the source of truth for what is selected.
func deployMenuLabel(entry deployPlaybook, catalog contract.Catalog) string {
	ids := entryComponentIDs(entry)
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		component, ok := catalog.Component(id)
		if !ok {
			continue
		}
		parts = append(parts, component.ID+" (role="+component.Role+")")
	}
	if len(parts) == 0 {
		return entry.Label
	}
	return entry.Label + " — " + strings.Join(parts, ", ")
}

func entryComponentIDs(entry deployPlaybook) []string {
	if len(entry.InfraRoles) > 0 {
		return append([]string(nil), entry.InfraRoles...)
	}
	return []string{entry.Key}
}

func deployEntryExperimental(entry deployPlaybook, catalog contract.Catalog) bool {
	for _, id := range entryComponentIDs(entry) {
		component, ok := catalog.Component(id)
		if ok && component.Experimental {
			return true
		}
	}
	return false
}

func showComponentDeploymentOrder(out io.Writer, plan delivery.ComponentPlan) {
	parts := make([]string, 0, len(plan.Ordered))
	for _, component := range plan.Ordered {
		label := component.ID + "[" + component.Role + "]"
		if component.Experimental {
			label += "(EXPERIMENTAL)"
		}
		parts = append(parts, label)
	}
	fmt.Fprintf(out, "  dependency-first order: %s\n", strings.Join(parts, " → "))
	for _, component := range plan.Ordered {
		if component.Lifecycle.Backup != nil {
			fmt.Fprintf(out, "  backup policy %s: %s (%s)\n", component.ID, component.Lifecycle.Backup.Provider, strings.Join(component.Lifecycle.Backup.Paths, ","))
		}
	}
}

// showContractActionPlan exposes the contract dependency graph and lifecycle
// availability before the wizard asks for secrets or authorizes a mutation.
func showContractActionPlan(out io.Writer, catalog contract.Catalog, ids []string, action string) error {
	for _, id := range ids {
		component, ok := catalog.Component(id)
		if !ok {
			return fmt.Errorf("deploy catalog component %q has no contract", id)
		}
		var playbook *string
		switch action {
		case "apply":
			playbook = &component.Playbooks.Apply
		case "upgrade":
			playbook = component.Playbooks.Upgrade
		case "decommission":
			playbook = component.Playbooks.Decommission
		}
		if playbook == nil || strings.TrimSpace(*playbook) == "" {
			return fmt.Errorf("component %q does not declare a %s playbook", component.ID, action)
		}
		dependencies := make([]string, 0, len(component.Dependencies))
		for _, dependency := range component.Dependencies {
			if dependency.Required {
				dependencies = append(dependencies, dependency.Component+" ("+dependency.Relation+")")
			}
		}
		sort.Strings(dependencies)
		fmt.Fprintf(out, "\nContract plan: %s\n  action: %s\n  playbook: %s\n", component.ID, action, *playbook)
		if len(dependencies) == 0 {
			fmt.Fprintln(out, "  required dependencies: none")
		} else {
			fmt.Fprintf(out, "  required dependencies: %s\n", strings.Join(dependencies, ", "))
		}
	}
	return nil
}

func selectedActionPlaybook(catalog contract.Catalog, ids []string, action string) (string, error) {
	var selected string
	for _, id := range ids {
		component, ok := catalog.Component(id)
		if !ok {
			return "", fmt.Errorf("deploy catalog component %q has no contract", id)
		}
		var playbook string
		switch action {
		case "apply":
			playbook = component.Playbooks.Apply
		case "upgrade":
			if component.Playbooks.Upgrade != nil {
				playbook = *component.Playbooks.Upgrade
			}
		case "decommission":
			if component.Playbooks.Decommission != nil {
				playbook = *component.Playbooks.Decommission
			}
		default:
			return "", fmt.Errorf("unsupported contract action %q", action)
		}
		if playbook == "" {
			return "", fmt.Errorf("component %q does not declare a %s playbook", id, action)
		}
		if selected != "" && selected != playbook {
			return "", fmt.Errorf("selected components require different %s playbooks; run them as separate audited transactions", action)
		}
		selected = playbook
	}
	return selected, nil
}
