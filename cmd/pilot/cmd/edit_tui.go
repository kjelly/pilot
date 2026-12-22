// edit_tui.go implements the Bubble Tea router backing `pilot edit`,
// plus the top menu and the whole hosts.yml flow (the pure data
// helpers it and edit_tui_groupvars.go/edit_tui_vault.go depend on
// live in edit.go). It replaces the old promptui-driven nested-loop
// implementation
// with one continuous tea.Program for the entire `pilot edit`
// invocation: screens are replaced wholesale as the wizard advances
// instead of each step spinning up its own Program/prompt.
//
// This intentionally does not implement a generic push/pop navigation
// stack. Every "go back to a list" transition in this wizard already
// rebuilds that list from current data (the host list, group_vars
// entries, and vault keys can all change between visits), so there is
// nothing useful to pop back to — each transition explicitly names
// what screen comes next, mirroring the original code's control flow
// (a switch-case per menu choice) almost 1:1, just deferred into a
// callback the router invokes once the current screen finishes
// instead of running inline after a blocking prompt call returns.
//
// Cancel semantics: esc/ctrl+c on every screen steps back exactly one
// level — the same destination (and, where one already exists, the
// same dirty-gated discard confirmation) that screen's own explicit
// "back"/"cancel"/"🚪 不存檔離開" menu item already uses. It is not new
// behavior invented for esc; it's binding an already-correct action to
// a second key. The only screen where esc still quits the whole wizard
// is the top-level "要編輯什麼？" menu (pushTopMenu) — there is no level
// above it to go back to.
//
// This used to be the reverse (esc aborted the whole wizard everywhere,
// mirroring errDeployAborted propagating, unhandled, all the way up to
// runEdit's original abortOrErr — a straight port of the old promptui
// version's behavior). Two narrow exceptions were carved out first (the
// role checklist, then the whole 其他變數 CRUD flow) after each was
// separately reported as a surprising bug; a further report generalized
// this to every remaining screen, at which point the wizard-wide
// "quits everything" default was inverted instead of adding a longer
// list of one-off exceptions.
package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/inventory"
	"github.com/kjelly/pilot/internal/tui"
)

// editRouterModel is the single long-lived Bubble Tea model backing
// the whole `pilot edit` session.
type editRouterModel struct {
	current  screen
	onResult func(r *editRouterModel, s screen) tea.Cmd
	// factory builds every screen this router transitions to. Injected
	// rather than called as a package-level constructor so the widget
	// provider (Huh v2 in production; a deterministic test double where
	// a test needs one) can change without touching push*/workflow code
	// — see internal/tui.Factory and Core Invariant 2.
	factory tui.Factory
	// afterHostsSave is set only by the quick workspace path. It preserves
	// the established hosts editor while giving its successful save a
	// well-defined next step instead of always returning to the top menu.
	afterHostsSave func(r *editRouterModel) tea.Cmd

	banner string // shown above the current screen; explicitly set (or cleared to "") by every transition

	// planSource is the real workspace a plan's scratch copy was made
	// from, "" outside a plan; the vault save's roster sync maps the
	// copy's references to it onto the copy (editWriteScope.rosterWritePath).
	planSource string
	// transaction is set when the session is an apply that rolls back on
	// failure (applyEditScenario): with planSource it keeps roster writes
	// inside the session's .vault/ files (editWriteScope).
	transaction bool
	// writeRefused is the last roster write refused as busy
	// (rosterBusyBanner): shown as a banner at the terminal, it fails the
	// automation driver's step (takeStepFailure).
	writeRefused error
	// actionFailed is the last failure of a screen action that does more than
	// write a roster file (break-glass activation and deactivation: the
	// identity lock, ansible-playbook, local state), recorded where the
	// banner is built (failedAction). The banner is for the operator at the
	// terminal; an automation step that ended in it did not do what it was
	// asked, so the driver fails the step with this error (takeStepFailure),
	// and a scenario, --actions and an MCP apply cannot report as done what
	// the screen shows failed (AGENTS.md §5.8).
	actionFailed error
	// planWarnings are the steps of a plan that a plan cannot take: a screen
	// action that acts outside the workspace's files (planSkipped). The plan
	// does not run them and says so, since an MCP caller sees no banner; the
	// apply runs them, and fails the step if they fail (actionFailed).
	planWarnings []string
	// rosterSyncWarnings are the vault save's roster lines that need the
	// operator (rosterSyncLine.manual), which a plan or apply returns as
	// warnings: an MCP caller sees no banner.
	rosterSyncWarnings []string
	// literalTrust is who the session writes for (see edit_literal.go): Operator
	// at a terminal and for a local MCP server, Client for a remote session.
	literalTrust ansibleliteral.Trust
	// literalWarnings are the values the session stored as `!unsafe` literals
	// because a Client wrote them; a plan or apply reports them.
	literalWarnings []string

	lastWidth, lastHeight int

	quit bool
	err  error
}

// takeStepFailure returns and clears what the screens recorded as the failure
// of the step that just ran: a roster write refused as busy (writeRefused), or
// a screen action that ended in a failure banner (actionFailed). The write
// refusal comes first when both are set.
func (r *editRouterModel) takeStepFailure() error {
	err := r.writeRefused
	if err == nil {
		err = r.actionFailed
	}
	r.writeRefused, r.actionFailed = nil, nil
	return err
}

// planSkipped is what a screen action that acts outside the workspace's files
// does under a plan instead of acting (r.planSource is set): break-glass
// activation runs the identity apply playbook on the FreeIPA server and writes
// local state, which a plan's scratch copy of the workspace can neither preview
// nor contain. The plan reports the step as not taken (planWarnings) rather
// than as done or as failed: a failed plan could never be applied, and an apply
// is where the step runs and where it can fail. It returns the banner.
func (r *editRouterModel) planSkipped(action, name string) string {
	msg := fmt.Sprintf("plan 沒有執行 %s %s：它會對 FreeIPA 執行 ansible-playbook 並寫入本機狀態，plan 的暫存副本預覽不了；apply 才會執行，也可能失敗", action, name)
	r.planWarnings = append(r.planWarnings, msg)
	return "⚠️  " + msg
}

// failedAction is the one way a screen action reports that it failed: it
// records err, prefixed with what the action was doing, for the automation
// driver (actionFailed), and returns the banner that shows the operator err
// itself. A screen that builds a "❌" banner any other way leaves an
// automation step reporting success for an action that did not happen;
// TestRegression_FailureBannersAreRecordedForTheDriver locks the spelling.
func (r *editRouterModel) failedAction(doing string, err error) string {
	r.actionFailed = fmt.Errorf("%s: %w", doing, err)
	return "❌ " + err.Error()
}

// uiFactory returns r's injected Factory, defaulting to the Huh v2
// factory when unset. Several call sites (mostly tests) build a raw
// editRouterModel{} literal directly rather than going through
// newEditRouterModel, which would otherwise leave factory nil; push*
// functions should call this instead of reading r.factory directly so
// none of those call sites need to remember to set it themselves.
func (r *editRouterModel) uiFactory() tui.Factory {
	if r.factory == nil {
		r.factory = tui.NewHuhFactory()
	}
	return r.factory
}

func (r editRouterModel) Init() tea.Cmd {
	if r.current == nil {
		return nil
	}
	return r.current.Init()
}

// transitionTo replaces the current screen with s. onResult runs once
// s.Finished() becomes true; s is passed to it so the callback can
// read result accessors (Selected()/Value()/CheckedLabels()/...).
func (r *editRouterModel) transitionTo(s screen, banner string, onResult func(*editRouterModel, screen) tea.Cmd) tea.Cmd {
	r.current = s
	r.banner = banner
	r.onResult = onResult
	cmd := s.Init()
	if r.lastHeight > 0 {
		nm, sc := r.current.Update(tea.WindowSizeMsg{Height: r.lastHeight, Width: r.lastWidth})
		r.current = nm.(screen)
		cmd = tea.Batch(cmd, sc)
	}
	return cmd
}

// quitWizard aborts the whole `pilot edit` session. Only pushTopMenu's
// cancel handler still calls this directly — see the package doc
// comment above for why every other screen instead steps back one level.
func quitWizard(r *editRouterModel) tea.Cmd {
	r.quit = true
	return nil
}

func (r editRouterModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if wsz, ok := msg.(tea.WindowSizeMsg); ok {
		r.lastWidth, r.lastHeight = wsz.Width, wsz.Height
	}
	// vaultShelloutDoneMsg (edit_tui_vault.go) is the one message the
	// router itself must handle rather than forward to the current
	// screen: it's delivered once the ansible-vault edit subprocess
	// (suspended via tea.ExecProcess) exits, and decides the next
	// screen itself rather than being interpreted by whatever screen
	// happens to be "current" (there is none — the Program was
	// suspended, not showing any screen, while that subprocess ran).
	if m, ok := msg.(vaultShelloutDoneMsg); ok {
		// The roster was busy, so the editor never opened: say so, stay.
		if banner, busy := rosterBusyBanner(&r, m.path, m.err); busy {
			return r, pushVaultFilePicker(&r, m.dir, banner)
		}
		if m.err != nil {
			r.err = m.err
			return r, tea.Quit
		}
		cmd := pushVaultFilePicker(&r, m.dir, encryptedVaultSyncHint(m.dir, m.path))
		return r, cmd
	}
	if r.current == nil || r.quit {
		return r, tea.Quit
	}

	nm, cmd := r.current.Update(msg)
	r.current = nm.(screen)

	if !r.current.Finished() {
		return r, cmd
	}

	finished := r.current
	cb := r.onResult
	r.onResult = nil
	var cbCmd tea.Cmd
	if cb != nil {
		cbCmd = cb(&r, finished)
	}
	if r.quit || r.err != nil {
		return r, tea.Quit
	}
	return r, tea.Batch(cmd, cbCmd)
}

func (r editRouterModel) View() tea.View {
	if r.current == nil {
		return tea.NewView(r.banner)
	}
	prefix := ""
	if r.banner != "" {
		prefix = r.banner + "\n\n"
	}
	return composeView(prefix, r.current.View())
}

func newEditRouterModel(dir string) editRouterModel {
	var r editRouterModel
	r.factory = tui.NewHuhFactory()
	if err := validateInventorySecretStorage(dir); err != nil {
		r.err = err
		return r
	}
	pushTopMenu(&r, dir, "")
	return r
}

var editDir string
var editActionsPath string
var editPresentation bool
var editTracePath string

var editCmd = &cobra.Command{
	Use:   "edit",
	Short: "選單式編輯精靈 — 修改 hosts.yml / 角色範本 / group_vars / .vault 不需要會用文字編輯器",
	Long: `pilot edit 用問答/選單的方式編輯 hosts.yml(機器清單與角色)跟
role-presets.yml(常用角色範本)、group_vars/*.yml(角色的設定值，例如 FreeIPA
realm、DNS 位址...)，以及 .vault/*.yaml(明文 vault skeleton，或跳到
ansible-vault edit 編輯加密檔)。

適合不熟悉終端機文字編輯器(vim/nano)、只習慣 VSCode 之類 GUI 介面的人 ——
每一步都是從清單挑選或回答一個問題，存檔前會再確認一次。熟悉 YAML 的人
仍可以直接用文字編輯器改這些檔案，兩種方式改出來的檔案格式相容。

預設編輯目前資料夾底下的 hosts.yml / role-presets.yml / group_vars/ / .vault/；
用 --dir 指到另一個資料夾就會改編輯那裡的檔案 —— 適合同時維護多個環境
(envs/staging/、envs/prod/…)各自一包設定的情況。`,
	RunE: runEdit,
}

func init() {
	editCmd.Flags().StringVar(&editDir, "dir", ".", "要編輯哪個資料夾底下的 hosts.yml / group_vars/ / .vault/(預設目前資料夾)")
	editCmd.Flags().StringVar(&editActionsPath, "actions", "", "以 JSON scenario 自動操作 edit，並可接續 deploy/reconcile")
	editCmd.Flags().BoolVar(&editPresentation, "presentation", false, "自動操作時顯示教學步驟、展開後的按鍵與每個 TUI 畫面")
	editCmd.Flags().StringVar(&editTracePath, "trace-out", "", "將 automation action 以 JSONL 寫入指定檔案")
	rootCmd.AddCommand(editCmd)
}

func runEdit(cmd *cobra.Command, args []string) error {
	if err := validateInventorySecretStorage(editDir); err != nil {
		return err
	}
	out := cmd.OutOrStdout()

	// Check --actions flag FIRST: structured path does not require TTY
	if editActionsPath != "" {
		scenario, err := loadEditScenario(editActionsPath)
		if err != nil {
			return err
		}
		return runAutomatedEditWorkflow(cmd, scenario, editPresentation, editTracePath)
	}

	// TTY check only applies to interactive TUI path
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("pilot edit 需要互動式終端機(TTY)才能顯示選單；非互動場景請使用 --actions 參數指定 JSON scenario 檔案")
	}

	fmt.Fprintln(out, "═══ pilot edit — hosts.yml / 角色範本 / group_vars / .vault 編輯精靈 ═══")
	if editDir != "." {
		fmt.Fprintf(out, "編輯目標資料夾：%s\n", editDir)
	}
	fmt.Fprintln(out, "每一步都可以直接按 Enter 採用預設值；Ctrl-C 隨時可以取消。")
	fmt.Fprintln(out)

	router := newEditRouterModel(editDir)
	final, err := tea.NewProgram(router, tea.WithOutput(os.Stdout)).Run()
	if err != nil {
		return fmt.Errorf("編輯精靈失敗: %w", err)
	}
	return final.(editRouterModel).err
}

// ---- top menu ---------------------------------------------------------------

// topMenuChoices is the top-level `pilot edit` menu. pushTopMenu
// dispatches on Choice.ID (never on position), and tests navigate with
// topMenuIndex(id) — so inserting an item no longer silently re-targets
// every hard-coded DOWN count in the TUI tests.
func topMenuChoices() []tui.Choice {
	return []tui.Choice{
		{ID: "top.hosts", Label: "hosts.yml — 機器清單與角色"},
		{ID: "top.group_vars", Label: "group_vars/ — 角色的設定值(FreeIPA realm、DNS 位址...)"},
		{ID: "top.vault", Label: ".vault/ — vault 變數檔(明文 skeleton 或 ansible-vault 加密檔)"},
		{ID: "top.roster", Label: "roster — FreeIPA users/groups/sudo(canonical roster，可預覽/編輯/新增)"},
		{ID: "top.dns", Label: "freeipa-dns manifest — DNS zones/records(day-2 reconciler，可預覽/編輯/新增)"},
		{ID: "top.internal_endpoints", Label: "internal-endpoints manifest — internal DNS/TLS/routes(day-2 reconciler，可預覽/編輯/新增)"},
		{ID: "top.monitoring", Label: "monitoring — Prometheus external exporter targets/profiles(可預覽/編輯/新增)"},
		{ID: "top.alertmanager_receiver", Label: "Alertmanager 通知 — null/custom/Teams receiver"},
		{ID: "top.prometheus_labels", Label: "Prometheus 主機註解 labels — 哪些主機註解要變成 metrics label"},
		{ID: "top.completeness_check", Label: "🔍 檢查設定完整性 — 跟 pilot deploy 共用同一套規則"},
		{ID: "top.minimal_workspace", Label: "快速建立最小 workspace — 引導式設定並驗證可部署性"},
		{ID: "top.quit", Label: "離開"},
	}
}

func pushTopMenu(r *editRouterModel, dir, banner string) tea.Cmd {
	choices := topMenuChoices()
	spec := tui.SelectSpec{ScreenID: "edit.top", Title: "要編輯什麼？", Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), banner, func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			return quitWizard(r)
		}
		if m.Selected() < 0 || m.Selected() >= len(choices) {
			return nil
		}
		switch choices[m.Selected()].ID {
		case "top.hosts":
			r.afterHostsSave = nil
			return pushHostsPathPrompt(r, dir)
		case "top.group_vars":
			return pushGroupVarsFilePicker(r, dir, "")
		case "top.vault":
			return pushVaultFilePicker(r, dir, "")
		case "top.roster":
			return pushRosterPathPrompt(r, dir)
		case "top.dns":
			return pushDNSManifestPathPrompt(r, dir)
		case "top.internal_endpoints":
			return pushInternalEndpointManifestPathPrompt(r, dir)
		case "top.monitoring":
			return pushMonitoringManager(r, dir, "")
		case "top.alertmanager_receiver":
			return pushAlertmanagerReceiverManager(r, dir, "")
		case "top.prometheus_labels":
			return pushPrometheusAnnotationLabelsManager(r, dir, "")
		case "top.completeness_check":
			return pushConfigCompletenessCheck(r, dir)
		case "top.minimal_workspace":
			return pushMinimalWorkspaceWizard(r, dir, "")
		case "top.quit":
			r.quit = true
			return nil
		}
		return nil
	})
}

// pushConfigCompletenessCheck runs checkWorkspaceCompleteness (shared with
// pilot deploy's hard gate, see workspace_completeness.go /
// deploy_completeness.go) and shows the result as a banner on the top
// menu — a read-only report, nothing here writes to any file.
func pushConfigCompletenessCheck(r *editRouterModel, dir string) tea.Cmd {
	checks := checkWorkspaceCompleteness(dir)
	return pushTopMenu(r, dir, formatCompletenessReport(checks))
}

// ---- hosts.yml ----------------------------------------------------------

func pushHostsPathPrompt(r *editRouterModel, dir string) tea.Cmd {
	def := filepath.Join(dir, "hosts.yml")
	spec := tui.InputSpec{ScreenID: "hosts.path", Title: "hosts.yml 路徑", Default: def}
	return r.transitionTo(r.uiFactory().Input(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushTopMenu(r, dir, "")
		}
		return pushLoadOrInitHosts(r, dir, strings.TrimSpace(m.Value()))
	})
}

func pushLoadOrInitHosts(r *editRouterModel, dir, path string) tea.Cmd {
	data, err := os.ReadFile(path)
	if err == nil {
		hf, perr := inventory.Parse(data)
		if perr != nil {
			r.err = fmt.Errorf("%s 解析失敗: %w", path, perr)
			return nil
		}
		return pushHostList(r, dir, path, hf, "")
	}
	if !errors.Is(err, os.ErrNotExist) {
		r.err = fmt.Errorf("read %s: %w", path, err)
		return nil
	}
	question := fmt.Sprintf("%s 不存在，要從空白清單開始嗎？", path)
	// No ScreenID: this prompt never carried one, so it keeps falling back
	// to the generic "confirm" automation ID exactly as before.
	return r.transitionTo(r.uiFactory().Confirm(tui.ConfirmSpec{Title: question, Default: true}), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.ConfirmScreen)
		if !m.Value() {
			return quitWizard(r)
		}
		banner := fmt.Sprintf("從空白的 hosts.yml 開始，稍後存檔時會建立 %s。", path)
		return pushHostList(r, dir, path, &inventory.HostsFile{}, banner)
	})
}

func pushHostList(r *editRouterModel, dir, path string, hf *inventory.HostsFile, banner string) tea.Cmd {
	names := hostNames(hf)
	// A host's own name is its stable identity everywhere else in the
	// workspace (host_vars/<name>.yml, roster entries, --limit patterns),
	// so it is also this row's Choice.ID; the rendered label still carries
	// the 🖥 prefix and hostSummary's extra detail.
	choices := make([]tui.Choice, 0, len(names)+4)
	choices = append(choices, tui.Choice{ID: "hosts.list.create", Label: "➕ 新增主機"})
	for _, n := range names {
		choices = append(choices, tui.Choice{ID: n, Label: fmt.Sprintf("🖥  %s", hostSummary(hf, n))})
	}
	fleetVarsIdx := len(choices)
	choices = append(choices, tui.Choice{ID: "hosts.list.fleet_vars", Label: "⚙  共用變數(vars: — 所有主機共用的連線預設值，例如 ansible_user)"})
	choices = append(choices,
		tui.Choice{ID: "hosts.list.save", Label: "💾 存檔並離開"},
		tui.Choice{ID: "hosts.list.discard", Label: "🚪 不存檔離開"},
	)

	title := fmt.Sprintf("編輯 %s — 選一台主機，或選下面的操作", path)
	spec := tui.SelectSpec{ScreenID: "hosts.list", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), banner, func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors "🚪 不存檔離開" exactly — this screen has no dirty
			// flag of its own, so that item (and now esc) always confirms.
			return pushConfirmDiscardHosts(r, dir, path, hf)
		}
		idx := m.Selected()
		switch {
		case idx == 0:
			return pushAddHost(r, dir, path, hf)
		case idx == fleetVarsIdx:
			return pushFleetVarsMenu(r, dir, path, hf, "")
		case idx == len(choices)-2:
			return pushSaveHostsAndReturnTop(r, dir, path, hf)
		case idx == len(choices)-1:
			return pushConfirmDiscardHosts(r, dir, path, hf)
		default:
			return pushHostMenu(r, dir, path, hf, names[idx-1])
		}
	})
}

// pushFleetVarsMenu edits hf.Vars — the fleet-wide "vars:" block at the top
// of hosts.yml (shared connection defaults like ansible_user,
// ansible_ssh_private_key_file; see hosts.example.yml). It mirrors
// pushExtraVarsMenu's CRUD pattern exactly, just keyed to hf.Vars instead of
// one host's Extra — hosts.yml's own Render/Parse already round-trip
// Vars, this only adds the missing wizard screen for it.
func pushFleetVarsMenu(r *editRouterModel, dir, path string, hf *inventory.HostsFile, banner string) tea.Cmd {
	if hf.Vars == nil {
		hf.Vars = map[string]string{}
	}
	keys := sortedKeysOf(hf.Vars)
	// The var's key is its identity in hf.Vars, so it is also the row's
	// Choice.ID — the label additionally renders the current value, which
	// changes every time the var is edited.
	choices := make([]tui.Choice, 0, len(keys)+2)
	for _, k := range keys {
		choices = append(choices, tui.Choice{ID: k, Label: fmt.Sprintf("%s = %s", k, hf.Vars[k])})
	}
	choices = append(choices,
		tui.Choice{ID: "hosts.fleet_vars.add", Label: "➕ 新增變數"},
		tui.Choice{ID: "hosts.fleet_vars.back", Label: "↩  返回"},
	)
	title := "共用變數(vars: — 所有主機共用的連線預設值，例如 ansible_user)"
	spec := tui.SelectSpec{ScreenID: "hosts.fleet_vars", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), banner, func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			return pushHostList(r, dir, path, hf, "")
		}
		idx := m.Selected()
		switch {
		case idx == len(choices)-1:
			return pushHostList(r, dir, path, hf, "")
		case idx == len(choices)-2:
			return pushAddFleetVar(r, dir, path, hf)
		default:
			return pushFleetVarActionMenu(r, dir, path, hf, keys[idx])
		}
	})
}

func pushAddFleetVar(r *editRouterModel, dir, path string, hf *inventory.HostsFile) tea.Cmd {
	validate := func(s string) error {
		s = strings.TrimSpace(s)
		if s == "" {
			return fmt.Errorf("不能留空")
		}
		if err := ansibleliteral.CheckVarName(s); err != nil {
			return err
		}
		if _, ok := hf.Vars[s]; ok {
			return fmt.Errorf("變數 %q 已存在，請從清單選它來修改", s)
		}
		return nil
	}
	// No ScreenID here (nor on the two sibling fleet-var text inputs
	// below): these prompts never carried one, so they keep resolving to
	// the generic "text-input" automation ID exactly as before.
	return r.transitionTo(r.uiFactory().Input(tui.InputSpec{Title: "變數名稱", Validate: validate}), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushFleetVarsMenu(r, dir, path, hf, "")
		}
		return pushAddFleetVarValue(r, dir, path, hf, strings.TrimSpace(m.Value()))
	})
}

func pushAddFleetVarValue(r *editRouterModel, dir, path string, hf *inventory.HostsFile, key string) tea.Cmd {
	return r.transitionTo(r.uiFactory().Input(tui.InputSpec{Title: "變數值"}), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushFleetVarsMenu(r, dir, path, hf, "")
		}
		if hf.Vars == nil {
			hf.Vars = map[string]string{}
		}
		hf.Vars[key] = m.Value()
		return pushFleetVarsMenu(r, dir, path, hf, "")
	})
}

func pushFleetVarActionMenu(r *editRouterModel, dir, path string, hf *inventory.HostsFile, key string) tea.Cmd {
	title := fmt.Sprintf("變數 %s = %s", key, hf.Vars[key])
	choices := []tui.Choice{
		{ID: "hosts.fleet_var_action.edit", Label: "修改值"},
		{ID: "hosts.fleet_var_action.delete", Label: "刪除"},
		{ID: "hosts.fleet_var_action.back", Label: "返回"},
	}
	spec := tui.SelectSpec{ScreenID: "hosts.fleet_var_action", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			return pushFleetVarsMenu(r, dir, path, hf, "")
		}
		switch m.Selected() {
		case 0:
			return pushEditFleetVarValue(r, dir, path, hf, key)
		case 1:
			delete(hf.Vars, key)
			return pushFleetVarsMenu(r, dir, path, hf, "")
		case 2:
			return pushFleetVarsMenu(r, dir, path, hf, "")
		}
		return nil
	})
}

func pushEditFleetVarValue(r *editRouterModel, dir, path string, hf *inventory.HostsFile, key string) tea.Cmd {
	label := fmt.Sprintf("%s 的新值", key)
	return r.transitionTo(r.uiFactory().Input(tui.InputSpec{Title: label, Default: hf.Vars[key]}), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushFleetVarActionMenu(r, dir, path, hf, key)
		}
		hf.Vars[key] = m.Value()
		return pushFleetVarsMenu(r, dir, path, hf, "")
	})
}

func pushSaveHostsAndReturnTop(r *editRouterModel, dir, path string, hf *inventory.HostsFile) tea.Cmd {
	var buf strings.Builder
	if err := saveHostsWith(&buf, path, hf, r.literalPolicy(path)); err != nil {
		r.err = err
		return nil
	}
	if afterSave := r.afterHostsSave; afterSave != nil {
		r.afterHostsSave = nil
		return afterSave(r)
	}
	return pushTopMenu(r, dir, strings.TrimRight(buf.String(), "\n"))
}

func pushConfirmDiscardHosts(r *editRouterModel, dir, path string, hf *inventory.HostsFile) tea.Cmd {
	spec := tui.ConfirmSpec{ScreenID: "confirm.discard", Title: "確定不存檔離開嗎？這次的修改會遺失", Default: false}
	return r.transitionTo(r.uiFactory().Confirm(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.ConfirmScreen)
		if m.Value() {
			return pushTopMenu(r, dir, "")
		}
		return pushHostList(r, dir, path, hf, "")
	})
}

func pushAddHost(r *editRouterModel, dir, path string, hf *inventory.HostsFile) tea.Cmd {
	validate := func(s string) error {
		s = strings.TrimSpace(s)
		if s == "" {
			return fmt.Errorf("不能留空")
		}
		if err := ansibleliteral.CheckHostName(s); err != nil {
			return err
		}
		if findHost(hf, s) != nil {
			return fmt.Errorf("主機 %q 已存在", s)
		}
		return nil
	}
	return r.transitionTo(r.uiFactory().Input(tui.InputSpec{Title: "新主機名稱(唯一，例如 web-3)", Validate: validate}), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushHostList(r, dir, path, hf, "")
		}
		name := strings.TrimSpace(m.Value())
		hf.Hosts = append(hf.Hosts, inventory.Host{Name: name, Extra: map[string]string{}})
		return pushHostMenu(r, dir, path, hf, name)
	})
}

func pushHostMenu(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
	h := findHost(hf, name)
	if h == nil {
		return pushHostList(r, dir, path, hf, "") // deleted from within a sub-menu
	}
	items := hostMenuItems(h)
	choices := make([]tui.Choice, len(items))
	for i, item := range items {
		choices[i] = item.choice
	}

	title := fmt.Sprintf("主機 %q — 選要編輯的項目", name)
	spec := tui.SelectSpec{ScreenID: "hosts.item", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors "↩ 返回主機清單" — unconditional, no data at risk
			// (hf stays in memory regardless of which screen shows it).
			return pushHostList(r, dir, path, hf, "")
		}
		for _, item := range items {
			if m.SelectedID() == item.choice.ID {
				return item.open(r, dir, path, hf, name)
			}
		}
		return nil
	})
}

// hostMenuItem is the single registry for every editable host setting. The
// renderer and dispatcher both consume this metadata, so conditional items
// such as host_vars can never shift an index into another field's handler.
type hostMenuItem struct {
	choice tui.Choice
	open   func(*editRouterModel, string, string, *inventory.HostsFile, string) tea.Cmd
}

func hostMenuItems(h *inventory.Host) []hostMenuItem {
	items := []hostMenuItem{
		{tui.Choice{ID: "hosts.item.ansible_host", Label: fmt.Sprintf("ansible_host(連線位址)：%s", displayOrPlaceholder(h.AnsibleHost))}, func(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
			return pushAnsibleHostFieldEdit(r, dir, path, hf, name)
		}},
		{tui.Choice{ID: "hosts.item.ansible_user", Label: fmt.Sprintf("ansible_user(登入帳號)：%s", displayOrPlaceholder(h.AnsibleUser))}, func(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
			return pushHostFieldEdit(r, dir, path, hf, name, "ansible_user(登入帳號，留空 = 用 vars 裡的預設)", h.AnsibleUser, func(h *inventory.Host, v string) { h.AnsibleUser = v })
		}},
		{tui.Choice{ID: "hosts.item.ssh_key_file", Label: fmt.Sprintf("SSH 私鑰路徑：%s", displayOrPlaceholder(h.SSHKeyFile))}, func(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
			return pushHostFieldEdit(r, dir, path, hf, name, "SSH 私鑰路徑(留空 = 用 vars 裡的預設)", h.SSHKeyFile, func(h *inventory.Host, v string) { h.SSHKeyFile = v })
		}},
		{tui.Choice{ID: "hosts.item.env", Label: fmt.Sprintf("env(環境標籤)：%s", displayOrPlaceholder(h.Env))}, func(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
			return pushEnvMenu(r, dir, path, hf, name)
		}},
		{tui.Choice{ID: "hosts.item.roles", Label: fmt.Sprintf("角色(roles)：%s", displayOrPlaceholder(strings.Join(h.Roles, ", ")))}, func(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
			return pushRolesMenu(r, dir, path, hf, name)
		}},
		{tui.Choice{ID: "hosts.item.extra_vars", Label: fmt.Sprintf("其他變數(共 %d 個)", len(h.Extra))}, func(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
			return pushExtraVarsMenu(r, dir, path, hf, name, "")
		}},
		{tui.Choice{ID: "hosts.item.annotations", Label: fmt.Sprintf("註解 / 資產資訊(共 %d 個)", len(h.Annotations))}, func(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
			return pushAnnotationsMenu(r, dir, path, hf, name, "")
		}},
	}
	if len(inventory.HostVarsKeysForRoles(h.Roles)) > 0 {
		items = append(items, hostMenuItem{tui.Choice{ID: "hosts.item.host_vars", Label: fmt.Sprintf("host_vars/%s.yml(必填、無安全預設值的設定)", h.Name)}, func(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
			return pushHostVarsEditor(r, dir, path, hf, name)
		}})
	}
	return append(items,
		hostMenuItem{tui.Choice{ID: "hosts.item.deployment_availability", Label: fmt.Sprintf("部署可用性(離線時)：%s", deploymentAvailabilityLabel(h.DeploymentAvailability))}, pushDeploymentAvailabilityMenu},
		hostMenuItem{tui.Choice{ID: "hosts.item.ssh_recording", Label: fmt.Sprintf("SSH recording(經 Access Gateway 的終端錄影)：%s", sshRecordingLabel(h.SSHRecording))}, pushSSHRecordingMenu},
		hostMenuItem{tui.Choice{ID: "hosts.item.delete", Label: "🗑  下架 / Decommission 主機"}, pushDecommissionFlow},
		hostMenuItem{tui.Choice{ID: "hosts.item.back", Label: "↩  返回主機清單"}, func(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
			return pushHostList(r, dir, path, hf, "")
		}},
	)
}

func deploymentAvailabilityLabel(value inventory.DeploymentAvailability) string {
	if value == "" {
		return "required（預設）"
	}
	return string(value)
}

// pushDeploymentAvailabilityMenu edits the policy Pilot uses when this host
// cannot be reached. It deliberately changes the typed field rather than the
// passthrough Extra map so the setting remains visible as a first-class host
// property on future edits.
func pushDeploymentAvailabilityMenu(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
	choices := []tui.Choice{
		{ID: "required", Label: "required — 主機離線時，在套用前中止部署"},
		{ID: "optional", Label: "optional — 主機離線時延後此主機，其他主機繼續"},
		{ID: "back", Label: "↩  返回主機設定"},
	}
	spec := tui.SelectSpec{
		ScreenID:  "hosts.item.deployment_availability",
		Title:     "部署可用性 — 主機目前無法連線時怎麼處理",
		Choices:   choices,
		InitialID: string(hfHostDeploymentAvailability(hf, name)),
	}
	return r.transitionTo(r.uiFactory().Select(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() || m.SelectedID() == "back" {
			return pushHostMenu(r, dir, path, hf, name)
		}
		if h := findHost(hf, name); h != nil {
			h.DeploymentAvailability = inventory.DeploymentAvailability(m.SelectedID())
		}
		return pushHostMenu(r, dir, path, hf, name)
	})
}

// sshRecordingInherit is the choice/set_host_field value meaning "remove
// ssh_recording from this host" (per-host recording spec §25).
const sshRecordingInherit = "inherit"

func sshRecordingLabel(value inventory.SSHRecording) string {
	if value == "" {
		return "inherit（沿用 gateway 預設）"
	}
	return string(value)
}

// pushSSHRecordingMenu edits the host's per-host SSH recording policy. The
// choice IDs equal set_host_field's ssh_recording values so the automation
// driver can select them by ID; "inherit" removes the field entirely, which
// is deliberately distinct from an explicit "off".
func pushSSHRecordingMenu(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
	choices := []tui.Choice{
		{ID: sshRecordingInherit, Label: "Inherit gateway default — 移除此欄位，沿用 gateway 設定（內建預設 metadata = 不錄終端）"},
		{ID: string(inventory.SSHRecordingOff), Label: "Off — 明確不錄終端，即使 gateway 預設會錄"},
		{ID: string(inventory.SSHRecordingTerminalOutput), Label: "Terminal output — 錄下這台主機 SSH session 的終端輸出"},
		{ID: "back", Label: "↩  返回主機設定"},
	}
	initial := sshRecordingInherit
	if h := findHost(hf, name); h != nil && h.SSHRecording != "" {
		initial = string(h.SSHRecording)
	}
	spec := tui.SelectSpec{
		ScreenID:  "hosts.item.ssh_recording",
		Title:     "SSH recording — 經 pilot-access-gateway 連到這台主機時是否錄下終端",
		Choices:   choices,
		InitialID: initial,
	}
	return r.transitionTo(r.uiFactory().Select(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() || m.SelectedID() == "back" {
			return pushHostMenu(r, dir, path, hf, name)
		}
		if h := findHost(hf, name); h != nil {
			if m.SelectedID() == sshRecordingInherit {
				h.SSHRecording = ""
			} else {
				h.SSHRecording = inventory.SSHRecording(m.SelectedID())
			}
		}
		return pushHostMenu(r, dir, path, hf, name)
	})
}

func hfHostDeploymentAvailability(hf *inventory.HostsFile, name string) inventory.DeploymentAvailability {
	if h := findHost(hf, name); h != nil {
		return h.EffectiveDeploymentAvailability()
	}
	return inventory.DeploymentAvailabilityRequired
}

func pushHostFieldEdit(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name, label, current string, apply func(*inventory.Host, string)) tea.Cmd {
	return r.transitionTo(r.uiFactory().Input(tui.InputSpec{Title: label, Default: current}), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushHostMenu(r, dir, path, hf, name)
		}
		if h := findHost(hf, name); h != nil {
			apply(h, strings.TrimSpace(m.Value()))
		}
		return pushHostMenu(r, dir, path, hf, name)
	})
}

var envChoices = []string{"", "prod", "staging", "sandbox"}

func pushEnvMenu(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
	title := "env(環境標籤，給 -e target_group='dns:&prod' 這種交集查詢用)"
	// Row order must stay aligned with envChoices, which the callback
	// indexes by m.Selected(); the unset row gets an explicit ".unset" ID
	// because its envChoices value is the empty string.
	choices := []tui.Choice{
		{ID: "hosts.env.unset", Label: "(留空/不歸類，預設等同 sandbox)"},
		{ID: "hosts.env.prod", Label: "prod"},
		{ID: "hosts.env.staging", Label: "staging"},
		{ID: "hosts.env.sandbox", Label: "sandbox"},
	}
	spec := tui.SelectSpec{ScreenID: "hosts.env", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// no explicit "back" item exists (every item IS a choice), but
			// nothing has been applied yet, so cancel is a plain, safe
			// return with h.Env untouched.
			return pushHostMenu(r, dir, path, hf, name)
		}
		if h := findHost(hf, name); h != nil {
			h.Env = envChoices[m.Selected()]
		}
		return pushHostMenu(r, dir, path, hf, name)
	})
}

// pushRolesMenu offers a full space-to-toggle/enter-to-confirm
// checklist screen (pushRoleChecklist) plus two shortcuts for the
// common case that most hosts of the same kind end up needing the
// exact same role set: applying a role preset, managing the preset
// catalog, or copying wholesale from a host that's already configured.
// The apply/copy shortcuts only ever add roles (see unionRoles) — they
// never silently remove one — so the checklist remains the tool for
// removing anything a shortcut brought in that this host doesn't need.
func pushRolesMenu(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
	return pushRolesMenuBanner(r, dir, path, hf, name, "")
}

func pushRolesMenuBanner(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name, banner string) tea.Cmd {
	if findHost(hf, name) == nil {
		return pushHostList(r, dir, path, hf, "")
	}
	title := fmt.Sprintf("主機 %q 的角色", name)
	choices := []tui.Choice{
		{ID: "hosts.roles.checklist", Label: "☑  逐項勾選角色(方向鍵移動、space 勾選/取消、enter 完成)"},
		{ID: "hosts.roles.apply_preset", Label: "📋 套用常用角色範本"},
		{ID: "hosts.roles.manage_presets", Label: "⚙  管理角色範本"},
		{ID: "hosts.roles.copy_from_host", Label: "📄 複製自其他主機的角色"},
		{ID: "hosts.roles.done", Label: "✅ 完成"},
	}
	spec := tui.SelectSpec{ScreenID: "hosts.roles", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), banner, func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors "✅ 完成" (case 4) — roles changes are already
			// applied in-memory the moment the checklist/preset/copy
			// screens confirm, so there's nothing left to lose here.
			return pushHostMenu(r, dir, path, hf, name)
		}
		switch m.Selected() {
		case 0:
			return pushRoleChecklist(r, dir, path, hf, name)
		case 1:
			return pushApplyRolePreset(r, dir, path, hf, name)
		case 2:
			return pushRolePresetManager(r, dir, path, hf, name, "")
		case 3:
			return pushCopyRolesFromHost(r, dir, path, hf, name)
		case 4:
			return pushHostMenu(r, dir, path, hf, name)
		}
		return nil
	})
}

func pushRoleChecklist(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
	h := findHost(hf, name)
	if h == nil {
		return pushHostList(r, dir, path, hf, "")
	}
	roles := inventory.Roles()
	// A role's own name is its identity in hosts.yml, the deploy catalog
	// and every playbook tag, so it is both Label and ID here — same
	// pattern as pushRolePresetChecklist, which lists the identical
	// inventory.Roles() set.
	choices := make([]tui.MultiSelectChoice, len(roles))
	for i, ri := range roles {
		choices[i] = tui.MultiSelectChoice{
			Choice:  tui.Choice{ID: ri.Name, Label: ri.Name, Description: ri.Description},
			Checked: hasRole(h.Roles, ri.Name),
		}
	}
	title := fmt.Sprintf("主機 %q 的角色", name)
	beforeRoles := append([]string(nil), h.Roles...)
	spec := tui.MultiSelectSpec{ScreenID: "hosts.roles_checklist", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().MultiSelect(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.MultiSelectScreen)
		if m.Canceled() {
			// esc/ctrl+c inside the checklist: no change, back to the
			// roles menu (mirrors editRolesMenu's original explicit
			// errDeployAborted catch, from before this file's rewrite).
			return pushRolesMenu(r, dir, path, hf, name)
		}
		checked := m.CheckedLabels()
		sort.Strings(checked)
		if h := findHost(hf, name); h != nil {
			hadNFSServer := hasRole(h.Roles, "freeipa-nfs-server")
			h.Roles = checked
			if !hadNFSServer && hasRole(checked, "freeipa-nfs-server") {
				return pushNFSRoleBootstrap(r, dir, path, hf, name, beforeRoles)
			}
			if cmd := pushForcedHostVarsPrompt(r, dir, path, hf, name, beforeRoles); cmd != nil {
				return cmd
			}
		}
		return pushRolesMenuBanner(r, dir, path, hf, name, "")
	})
}

// nfsRosterBootstrapPasswordScreenID identifies pushNFSRoleBootstrap's own
// FreeIPA admin password prompt to the automation driver
// (resolveRoleChangeFollowUp, edit_automation_driver.go) the same way
// forcedHostVarsPromptScreenID identifies a forced host_vars prompt.
// Without a stable ID this screen is indistinguishable from any other
// unvalidated text-input, and the driver has no way to answer it — it used
// to fail with "unexpected text-input screen \"text-input\"".
const nfsRosterBootstrapPasswordScreenID = "nfs.roster_bootstrap.password"

// pushNFSRoleBootstrap fills the non-secret NFS wiring and, when the default
// roster does not exist yet, asks only for the one value that cannot be
// derived safely: the FreeIPA admin password. This keeps the common demo
// flow inside edit without pretending that NetApp is a Linux NFS server.
// beforeRoles is threaded through to the eventual pushForcedHostVarsPrompt
// call (pushNFSRoleBootstrapWithPassword) so that a role newly checked in
// the very same commit as freeipa-nfs-server (e.g. prometheus) still gets
// its own forced host_vars prompt instead of being silently skipped.
func pushNFSRoleBootstrap(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string, beforeRoles []string) tea.Cmd {
	h := findHost(hf, name)
	if h == nil {
		return pushHostList(r, dir, path, hf, "")
	}
	if h.Extra == nil {
		h.Extra = map[string]string{}
	}
	if strings.TrimSpace(h.Extra["freeipa_roster_file"]) == "" {
		// include_vars runs from the controller context, not the workspace
		// directory; store an absolute path so `edit --dir <workspace>` followed
		// by deploy can find the roster outside the repository.
		defaultPath, err := r.recordedPath(dir, filepath.Join(".vault", "ipa-identity.yaml"))
		if err != nil {
			return pushRolesMenuBanner(r, dir, path, hf, name, fmt.Sprintf("⚠️  無法建立 roster 絕對路徑：%v", err))
		}
		h.Extra["freeipa_roster_file"] = defaultPath
	}
	rosterPath := r.rosterWritePath(dir, h.Extra["freeipa_roster_file"])
	if _, err := os.Stat(rosterPath); err == nil {
		return pushRolesMenuBanner(r, dir, path, hf, name, autofixNFSRosterEntry(r, dir, *h))
	} else if !os.IsNotExist(err) {
		return pushRolesMenuBanner(r, dir, path, hf, name, fmt.Sprintf("⚠️  無法檢查 roster %s：%v", rosterPath, err))
	}

	if existing := existingFreeIPAAdminPassword(dir); existing != "" {
		// Skipping straight to the write — no password-prompt screen shows
		// at all here, so there's no "已自動設定 freeipa_roster_file=..."
		// banner to explain; just note the reuse.
		return pushNFSRoleBootstrapWithPassword(r, dir, path, hf, name, rosterPath, existing,
			"（沿用 .vault/main.yaml 現有的 ipa_admin_password，不用重新輸入）", beforeRoles)
	}

	banner := "已自動設定 freeipa_roster_file=" + h.Extra["freeipa_roster_file"] + "，接著建立最小 NFS roster。"
	validate := func(value string) error {
		if len([]rune(value)) < 8 {
			return fmt.Errorf("FreeIPA admin password 至少需要 8 個字元")
		}
		return nil
	}
	// Secret: true is load-bearing, not cosmetic — this is a FreeIPA
	// admin password, and without it the typed value would echo in
	// plaintext on screen and into any terminal recording.
	spec := tui.InputSpec{
		ScreenID: nfsRosterBootstrapPasswordScreenID,
		Title:    "FreeIPA admin password(不會顯示；至少 8 字元)",
		Validate: validate,
		Secret:   true,
	}
	return r.transitionTo(r.uiFactory().Input(spec), banner, func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushRolesMenuBanner(r, dir, path, hf, name, "⚠️  已設定 freeipa_roster_file，但尚未建立 roster；請重新選取 NFS role 完成 bootstrap。")
		}
		return pushNFSRoleBootstrapWithPassword(r, dir, path, hf, name, rosterPath, m.Value(), "", beforeRoles)
	})
}

// pushNFSRoleBootstrapWithPassword writes the minimal NFS roster plus
// keeps .vault/main.yaml's ipa_admin_password in sync, however password
// was obtained (typed fresh or reused via existingFreeIPAAdminPassword) —
// the shared commit point for pushNFSRoleBootstrap's two branches.
func pushNFSRoleBootstrapWithPassword(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name, rosterPath, password, extraNote string, beforeRoles []string) tea.Cmd {
	for _, source := range []string{rosterPath, filepath.Join(dir, ".vault", "main.yaml")} {
		if err := validateSecretSourcePath(dir, source); err != nil {
			r.err = err
			return nil
		}
	}
	h := findHost(hf, name)
	if h == nil {
		return pushHostList(r, dir, path, hf, "")
	}
	domain, _, err := nfsRosterFQDN(dir, h.Name)
	if err != nil {
		r.err = err
		return nil
	}
	if err := mutateRosterSource(r.writeScope(dir), rosterPath, func(rosterPath string) error {
		return inventory.WriteMinimalNFSServerRoster(rosterPath, h.Name, domain, "admin", password)
	}); err != nil {
		if banner, ok := rosterBusyBanner(r, rosterPath, err); ok {
			return pushRolesMenuBanner(r, dir, path, hf, name, banner)
		}
		r.err = err
		return nil
	}
	vaultPath := filepath.Join(dir, ".vault", "main.yaml")
	vaultNote := ""
	if _, statErr := os.Stat(vaultPath); os.IsNotExist(statErr) {
		if vaultErr := mutateRosterSource(r.writeScope(dir), vaultPath, func(vaultPath string) error { return inventory.WriteMinimalFreeIPAVault(vaultPath, password) }); vaultErr != nil {
			r.err = vaultErr
			return nil
		}
		vaultNote = fmt.Sprintf("；並建立 %s 的 ipa_admin_password", vaultPath)
	} else if statErr == nil {
		changed, vaultErr := mutateRosterSourceValue(r.writeScope(dir), vaultPath, func(vaultPath string) (bool, error) { return inventory.FillFreeIPAAdminPassword(vaultPath, password) })
		if vaultErr != nil {
			r.err = vaultErr
			return nil
		}
		if changed {
			vaultNote = fmt.Sprintf("；並填入 %s 的 ipa_admin_password", vaultPath)
		}
	}
	// A role that newly needs its own host_vars (e.g. prometheus's
	// prometheus_site_label) may have been checked in the very same
	// checklist/preset/copy commit as freeipa-nfs-server — without this,
	// returning straight to the roles menu here silently drops that
	// requirement forever, since the checklist commit only ever routes to
	// ONE of pushNFSRoleBootstrap or pushForcedHostVarsPrompt, never both.
	if cmd := pushForcedHostVarsPrompt(r, dir, path, hf, name, beforeRoles); cmd != nil {
		return cmd
	}
	return pushRolesMenuBanner(r, dir, path, hf, name, fmt.Sprintf("✅ 已建立最小 NFS roster %s（shares: []）%s；demo 可直接套用，production 請改用 NetApp 外部 provider。%s", rosterPath, vaultNote, extraNote))
}

// defaultNFSRosterDomain is the domain every apply playbook assumes when
// group_vars/freeipa.yml does not set freeipa_domain
// (freeipa-client-apply.yml's `freeipa_domain | default('ipa.pilot.internal')`).
const defaultNFSRosterDomain = "ipa.pilot.internal"

// nfsRosterFQDN is the FQDN of host's nfs service principal, the one place every
// writer that puts a host name derived from freeipa_domain into a roster
// (writeMissingNFSRosterEntries, autofixNFSRosterEntry, the NFS bootstrap) gets
// it, and it is called BEFORE the roster is opened, upgraded or locked so a
// refusal leaves the roster untouched. The domain is read with its tag by
// inventory.FreeIPADomain: a freeipa_domain a remote session stored as a
// template shaped `!unsafe` literal is a *ansibleliteral.RefusedLiteral, text that
// is not a DNS name is inventory.ErrInvalidFreeIPAValue, and neither falls back
// to the default (the roster is loaded with include_vars, which evaluates a
// template in a host name; issue #633, review of b640cd2c). A domain that is
// simply not set is the playbooks' default.
func nfsRosterFQDN(dir, hostName string) (domain, fqdn string, err error) {
	domain, err = inventory.FreeIPADomain(dir)
	switch {
	case err == nil:
	case errors.Is(err, inventory.ErrFreeIPADomainMissing) || errors.Is(err, os.ErrNotExist):
		domain = defaultNFSRosterDomain
	default:
		return "", "", err
	}
	fqdn, err = inventory.RosterHostFQDN(hostName, domain)
	if err != nil {
		return "", "", err
	}
	return domain, fqdn, nil
}

// autofixNFSRosterEntry appends a missing nfs.servers entry for h to its
// freeipa_roster_file, returning a one-line banner describing what
// happened — empty if there's nothing worth telling the user (no roster
// path set yet, or an entry already existed). A relative freeipa_roster_file
// is resolved against dir (the workspace `pilot edit --dir` is pointed at),
// matching writeMissingNFSRosterEntries' convention (inventory.go). A busy
// roster is reported through rosterBusyBanner, so automation fails the
// step instead of enabling the role without its nfs.servers entry.
func autofixNFSRosterEntry(r *editRouterModel, dir string, h inventory.Host) string {
	rosterPath := r.rosterWritePath(dir, h.Extra["freeipa_roster_file"])
	if rosterPath == "" {
		return ""
	}
	// A host name or domain that does not make a DNS name is refused before the
	// roster is touched in any way, the schema upgrade included.
	domain, _, nameErr := nfsRosterFQDN(dir, h.Name)
	if nameErr != nil {
		return fmt.Sprintf("⚠️  已勾選 freeipa-nfs-server，但不會補 roster %s 的 nfs.servers 項目：%v", rosterPath, nameErr)
	}
	// Auto-upgrade before mutating — same "roster-open/mutation boundary"
	// posture as pushRosterManager (edit_tui_roster.go). Best-effort: an
	// encrypted/invalid/locked roster isn't migrated here either, and
	// AppendMissingNFSServerStub below reports that exactly as it always
	// has, unmigrated or not.
	migrateNote := ""
	if result, err := mutateRosterSourceValue(r.writeScope(dir), rosterPath, func(rosterPath string) (inventory.RosterMigrationResult, error) {
		return inventory.EnsureRosterCurrent(rosterPath, inventory.RosterMigrationOptions{})
	}); err == nil && result.Changed {
		migrateNote = fmt.Sprintf("✅ Roster schema v%d detected. Automatically upgraded to schema v%d (backup: %s)", result.FromVersion, result.ToVersion, result.BackupPath)
	}
	prefixNote := func(s string) string {
		if migrateNote == "" {
			return s
		}
		return migrateNote + "\n" + s
	}
	appended, err := mutateRosterSourceValue(r.writeScope(dir), rosterPath, func(rosterPath string) (bool, error) {
		return inventory.AppendMissingNFSServerStub(rosterPath, h.Name, domain)
	})
	if banner, busy := rosterBusyBanner(r, rosterPath, err); busy {
		return prefixNote(banner)
	}
	switch {
	case err != nil:
		return prefixNote(fmt.Sprintf("⚠️  已勾選 freeipa-nfs-server，但無法檢查/補齊 roster %s 的 nfs.servers 項目（%v）；請自行確認", rosterPath, err))
	case appended:
		return prefixNote(fmt.Sprintf("✅ 已自動在 %s 補上 %s 的 nfs.servers 項目", rosterPath, h.Name))
	default:
		return migrateNote
	}
}

func pushApplyRolePreset(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
	presets, _, err := loadRolePresets(dir)
	if err != nil {
		r.err = err
		return nil
	}
	if len(presets) == 0 {
		emptySpec := tui.SelectSpec{
			ScreenID: "hosts.role_preset_apply",
			Title:    "套用哪個範本？",
			Choices:  []tui.Choice{{ID: "hosts.role_preset_apply.cancel", Label: "↩  取消"}},
		}
		return r.transitionTo(r.uiFactory().Select(emptySpec), "目前沒有角色範本；請從「管理角色範本」新增。", func(r *editRouterModel, s screen) tea.Cmd {
			return pushRolesMenu(r, dir, path, hf, name)
		})
	}
	// A preset's label is its identity in role-presets.yml (rolePreset has
	// no separate key), so it is also the row's Choice.ID; the rendered
	// label appends the preset's current role list, which changes whenever
	// the preset is edited.
	choices := make([]tui.Choice, len(presets)+1)
	for i, p := range presets {
		choices[i] = tui.Choice{ID: p.Label, Label: fmt.Sprintf("%s — %s", p.Label, strings.Join(p.Roles, ", "))}
	}
	choices[len(presets)] = tui.Choice{ID: "hosts.role_preset_apply.cancel", Label: "↩  取消"}
	title := "套用哪個範本？(把範本的角色加進目前已勾選的角色，不會移除既有的)"
	spec := tui.SelectSpec{ScreenID: "hosts.role_preset_apply", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors the trailing "↩ 取消" item.
			return pushRolesMenu(r, dir, path, hf, name)
		}
		if idx := m.Selected(); idx < len(presets) {
			if h := findHost(hf, name); h != nil {
				beforeRoles := append([]string(nil), h.Roles...)
				hadNFSServer := hasRole(h.Roles, "freeipa-nfs-server")
				h.Roles = unionRoles(h.Roles, presets[idx].Roles)
				if !hadNFSServer && hasRole(h.Roles, "freeipa-nfs-server") {
					return pushNFSRoleBootstrap(r, dir, path, hf, name, beforeRoles)
				}
				if cmd := pushForcedHostVarsPrompt(r, dir, path, hf, name, beforeRoles); cmd != nil {
					return cmd
				}
			}
		}
		return pushRolesMenu(r, dir, path, hf, name)
	})
}

func pushCopyRolesFromHost(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
	candidates := otherHostsWithRoles(hf, name)
	if len(candidates) == 0 {
		return pushRolesMenuBanner(r, dir, path, hf, name, "目前沒有其他已設定角色的主機可以複製。")
	}
	choices := make([]tui.Choice, len(candidates)+1)
	for i, c := range candidates {
		choices[i] = tui.Choice{ID: c.Name, Label: fmt.Sprintf("%s — %s", c.Name, strings.Join(c.Roles, ", "))}
	}
	choices[len(candidates)] = tui.Choice{ID: "hosts.role_copy_from_host.cancel", Label: "↩  取消"}
	title := fmt.Sprintf("把哪台主機的角色複製到 %q？(加進目前已勾選的角色)", name)
	spec := tui.SelectSpec{ScreenID: "hosts.role_copy_from_host", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// mirrors the trailing "↩ 取消" item.
			return pushRolesMenu(r, dir, path, hf, name)
		}
		if idx := m.Selected(); idx < len(candidates) {
			if h := findHost(hf, name); h != nil {
				beforeRoles := append([]string(nil), h.Roles...)
				hadNFSServer := hasRole(h.Roles, "freeipa-nfs-server")
				h.Roles = unionRoles(h.Roles, candidates[idx].Roles)
				if !hadNFSServer && hasRole(h.Roles, "freeipa-nfs-server") {
					return pushNFSRoleBootstrap(r, dir, path, hf, name, beforeRoles)
				}
				if cmd := pushForcedHostVarsPrompt(r, dir, path, hf, name, beforeRoles); cmd != nil {
					return cmd
				}
			}
		}
		return pushRolesMenu(r, dir, path, hf, name)
	})
}

// unionRoles returns dst with every role in add present, in sorted
// order, without duplicating one dst already has.
func unionRoles(dst, add []string) []string {
	for _, r := range add {
		if !hasRole(dst, r) {
			dst = append(dst, r)
		}
	}
	sort.Strings(dst)
	return dst
}

// otherHostsWithRoles returns every host in hf other than exclude
// that already has at least one role assigned — the candidate list
// for "copy roles from another host".
func otherHostsWithRoles(hf *inventory.HostsFile, exclude string) []inventory.Host {
	var out []inventory.Host
	for _, h := range hf.Hosts {
		if h.Name != exclude && len(h.Roles) > 0 {
			out = append(out, h)
		}
	}
	return out
}

func hasRole(roles []string, name string) bool {
	for _, r := range roles {
		if r == name {
			return true
		}
	}
	return false
}

func pushExtraVarsMenu(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name, banner string) tea.Cmd {
	h := findHost(hf, name)
	if h == nil {
		return pushHostList(r, dir, path, hf, "")
	}
	if h.Extra == nil {
		h.Extra = map[string]string{}
	}
	keys := sortedKeysOf(h.Extra)
	// Same convention as pushFleetVarsMenu: the var's key is its identity
	// in h.Extra, the label additionally renders the current value.
	choices := make([]tui.Choice, 0, len(keys)+2)
	for _, k := range keys {
		choices = append(choices, tui.Choice{ID: k, Label: fmt.Sprintf("%s = %s", k, h.Extra[k])})
	}
	choices = append(choices,
		tui.Choice{ID: "hosts.extra_vars.add", Label: "➕ 新增變數"},
		tui.Choice{ID: "hosts.extra_vars.back", Label: "↩  返回"},
	)
	title := fmt.Sprintf("主機 %q 的其他變數(例如 ipa_server_ip)", name)
	spec := tui.SelectSpec{ScreenID: "hosts.extra_vars", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), banner, func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			// esc/ctrl+c here: back to the host menu.
			return pushHostMenu(r, dir, path, hf, name)
		}
		idx := m.Selected()
		switch {
		case idx == len(choices)-1:
			return pushHostMenu(r, dir, path, hf, name)
		case idx == len(choices)-2:
			return pushAddExtraVar(r, dir, path, hf, name)
		default:
			return pushExtraVarActionMenu(r, dir, path, hf, name, keys[idx])
		}
	})
}

func pushAddExtraVar(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name string) tea.Cmd {
	h := findHost(hf, name)
	validate := func(s string) error {
		s = strings.TrimSpace(s)
		if s == "" {
			return fmt.Errorf("不能留空")
		}
		if err := ansibleliteral.CheckVarName(s); err != nil {
			return err
		}
		if h != nil {
			if _, ok := h.Extra[s]; ok {
				return fmt.Errorf("變數 %q 已存在，請從清單選它來修改", s)
			}
		}
		return nil
	}
	// No ScreenID (as before) on this and the two sibling extra-var text
	// inputs — see pushAddFleetVar's note.
	return r.transitionTo(r.uiFactory().Input(tui.InputSpec{Title: "變數名稱", Validate: validate}), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushExtraVarsMenu(r, dir, path, hf, name, "")
		}
		return pushAddExtraVarValue(r, dir, path, hf, name, strings.TrimSpace(m.Value()))
	})
}

func pushAddExtraVarValue(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name, key string) tea.Cmd {
	return r.transitionTo(r.uiFactory().Input(tui.InputSpec{Title: "變數值"}), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushExtraVarsMenu(r, dir, path, hf, name, "")
		}
		if h := findHost(hf, name); h != nil {
			if h.Extra == nil {
				h.Extra = map[string]string{}
			}
			h.Extra[key] = m.Value()
		}
		return pushExtraVarsMenu(r, dir, path, hf, name, "")
	})
}

func pushExtraVarActionMenu(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name, key string) tea.Cmd {
	h := findHost(hf, name)
	val := ""
	if h != nil {
		val = h.Extra[key]
	}
	title := fmt.Sprintf("變數 %s = %s", key, val)
	choices := []tui.Choice{
		{ID: "hosts.extra_var_action.edit", Label: "修改值"},
		{ID: "hosts.extra_var_action.delete", Label: "刪除"},
		{ID: "hosts.extra_var_action.back", Label: "返回"},
	}
	spec := tui.SelectSpec{ScreenID: "hosts.extra_var_action", Title: title, Choices: choices}
	return r.transitionTo(r.uiFactory().Select(spec), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.SelectScreen)
		if m.Canceled() {
			return pushExtraVarsMenu(r, dir, path, hf, name, "")
		}
		switch m.Selected() {
		case 0:
			return pushEditExtraVarValue(r, dir, path, hf, name, key)
		case 1:
			if h := findHost(hf, name); h != nil {
				delete(h.Extra, key)
			}
			return pushExtraVarsMenu(r, dir, path, hf, name, "")
		case 2:
			return pushExtraVarsMenu(r, dir, path, hf, name, "")
		}
		return nil
	})
}

func pushEditExtraVarValue(r *editRouterModel, dir, path string, hf *inventory.HostsFile, name, key string) tea.Cmd {
	h := findHost(hf, name)
	cur := ""
	if h != nil {
		cur = h.Extra[key]
	}
	label := fmt.Sprintf("%s 的新值", key)
	return r.transitionTo(r.uiFactory().Input(tui.InputSpec{Title: label, Default: cur}), "", func(r *editRouterModel, s screen) tea.Cmd {
		m := s.(tui.InputScreen)
		if m.Canceled() {
			return pushExtraVarActionMenu(r, dir, path, hf, name, key)
		}
		if h := findHost(hf, name); h != nil {
			h.Extra[key] = m.Value()
		}
		return pushExtraVarsMenu(r, dir, path, hf, name, "")
	})
}
