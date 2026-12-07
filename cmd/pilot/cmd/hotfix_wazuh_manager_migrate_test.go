package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/hotfix"
	"github.com/kjelly/pilot/internal/tools"
)

// The migration playbook's marker lines and PLAY RECAP below are STAND-INS written from the interface between
// the playbook and this command (internal/hotfix/wazuh_manager_migrate.go): they are rendered the way
// ansible.builtin.debug prints a msg, but they were not captured from a real run, because the playbook did not
// exist when this command was written. Replace them with a real capture once `vm-target topology test` has run
// (AGENTS.md 5.6); until then these tests prove the command's handling of the interface, not the playbook.
const (
	migrateTestFrom = "it-core"
	migrateTestTo   = "it-core-2"
)

func migrateDebug(marker string) string {
	return "ok: [" + migrateTestFrom + "] => {\n    \"msg\": \"" + marker + "\"\n}\n"
}

func migrateRecap(hosts ...string) string {
	var b strings.Builder
	b.WriteString("\nPLAY RECAP *********************************************************************\n")
	for _, host := range hosts {
		fmt.Fprintf(&b, "%-27s: ok=20   changed=5    unreachable=0    failed=0    skipped=3    rescued=0    ignored=0\n", host)
	}
	return b.String()
}

func migrateObserveOutput(sourceExtra, targetExtra string, agents ...string) string {
	out := migrateDebug("PILOT_MIGRATE_SOURCE host=" + migrateTestFrom + " version=4.14.1 agents=12 active=11 bytes=9663676416 volumes=9 reader=false" + sourceExtra)
	out += migrateDebug("PILOT_MIGRATE_TARGET host=" + migrateTestTo + " fresh=true free_bytes=53687091200" + targetExtra)
	for _, a := range agents {
		out += migrateDebug("PILOT_MIGRATE_AGENT host=" + a + " outcome=would-switch")
	}
	return out + migrateRecap(migrateTestFrom, migrateTestTo)
}

func migrateApplyOutput(outcome string, switched, pending int, agentOutcomes map[string]string) string {
	var names []string
	for name := range agentOutcomes {
		names = append(names, name)
	}
	sort.Strings(names)
	out := ""
	for _, name := range names {
		out += migrateDebug("PILOT_MIGRATE_AGENT host=" + name + " outcome=" + agentOutcomes[name])
	}
	out += migrateDebug(fmt.Sprintf("PILOT_MIGRATE_RESULT outcome=%s source=%s target=%s version=4.14.1 agents_switched=%d agents_pending=%d",
		outcome, migrateTestFrom, migrateTestTo, switched, pending))
	return out + migrateRecap(migrateTestFrom, migrateTestTo)
}

type hotfixMigrateConfig struct {
	// groups is the fake inventory's group -> hosts map (nil: the source alone in wazuh-manager, the target in
	// docker, one wazuh-fim agent host).
	groups      map[string][]string
	observeOut  string
	observeExit int
	applyOut    string
	applyExit   int
	// verify answers the acceptance seam per host (nil: every selected row passes).
	verify func(hotfixMigrateVerifyParams) ([]tools.VerifyRow, error)
}

type hotfixMigrateHarness struct {
	t            *testing.T
	log          string
	work         string
	verifyParams []hotfixMigrateVerifyParams
}

func newHotfixMigrateHarness(t *testing.T, cfg hotfixMigrateConfig) *hotfixMigrateHarness {
	t.Helper()
	if cfg.groups == nil {
		cfg.groups = map[string][]string{
			"wazuh-manager": {migrateTestFrom},
			"docker":        {migrateTestFrom, migrateTestTo},
			"wazuh-fim":     {"agent-1"},
		}
	}
	if cfg.observeOut == "" {
		cfg.observeOut = migrateObserveOutput("", "", "agent-1")
	}
	if cfg.applyOut == "" {
		cfg.applyOut = migrateApplyOutput(hotfix.MigrateOutcomeMigrated, 1, 0, map[string]string{"agent-1": hotfix.MigrateAgentSwitched})
	}
	bin := t.TempDir()
	work := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(work, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	logPath := filepath.Join(work, "calls.log")
	observe := write("observe.out", cfg.observeOut)
	apply := write("apply.out", cfg.applyOut)

	var groupNames []string
	for name := range cfg.groups {
		groupNames = append(groupNames, name)
	}
	sort.Strings(groupNames)
	var inventory strings.Builder
	inventory.WriteString(`{"_meta":{"hostvars":{}},"all":{"children":[`)
	for i, name := range groupNames {
		if i > 0 {
			inventory.WriteString(",")
		}
		fmt.Fprintf(&inventory, "%q", name)
	}
	inventory.WriteString("]}")
	for _, name := range groupNames {
		var hosts []string
		for _, h := range cfg.groups[name] {
			hosts = append(hosts, fmt.Sprintf("%q", h))
		}
		fmt.Fprintf(&inventory, ",%q:{\"hosts\":[%s]}", name, strings.Join(hosts, ","))
	}
	inventory.WriteString("}")

	files := map[string]string{
		"ansible-inventory": "#!/bin/sh\necho \"ansible-inventory $*\" >> '" + logPath + "'\nprintf '%s\\n' '" + inventory.String() + "'\n",
		"ansible-playbook": `#!/bin/sh
echo "ansible-playbook $*" >> '` + logPath + `'
case "$*" in
  *pilot_migrate_mode=observe*) cat '` + observe + `'; exit ` + fmt.Sprint(cfg.observeExit) + ` ;;
  *) cat '` + apply + `'; exit ` + fmt.Sprint(cfg.applyExit) + ` ;;
esac
`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(work, "inventory.yml"), []byte("all: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Every package-level value the command reads is saved and restored: the flag variables are shared with
	// deploy and the other hotfixes, and a test that leaves one behind changes the next one.
	prev := struct {
		from, to, dir, inv, timeout, stage, attested string
		force, preview                               bool
		tty                                          func() bool
		data                                         string
		prompt                                       *promptAutomation
		verify                                       func(context.Context, hotfixMigrateVerifyParams) ([]tools.VerifyRow, error)
	}{hotfixMigrateFromFlag, hotfixMigrateToFlag, hotfixMigrateDirFlag, hotfixMigrateInventoryFlag, hotfixMigrateTimeoutFlag, stageFlag, stagingAttestedHoursFlag,
		hotfixMigrateForceFlag, hotfixMigratePreviewOnlyFlag, hotfixStdinIsTerminal, dataDir, activePromptAutomation, hotfixMigrateVerify}
	t.Cleanup(func() {
		hotfixMigrateFromFlag, hotfixMigrateToFlag, hotfixMigrateDirFlag = prev.from, prev.to, prev.dir
		hotfixMigrateInventoryFlag, hotfixMigrateTimeoutFlag = prev.inv, prev.timeout
		stageFlag, stagingAttestedHoursFlag = prev.stage, prev.attested
		hotfixMigrateForceFlag, hotfixMigratePreviewOnlyFlag, hotfixStdinIsTerminal = prev.force, prev.preview, prev.tty
		dataDir, activePromptAutomation = prev.data, prev.prompt
		hotfixMigrateVerify = prev.verify
	})
	dataDir = t.TempDir()
	hotfixMigrateFromFlag, hotfixMigrateToFlag = migrateTestFrom, migrateTestTo
	hotfixMigrateDirFlag, hotfixMigrateInventoryFlag, hotfixMigrateTimeoutFlag = work, "inventory.yml", "30s"
	stageFlag, stagingAttestedHoursFlag = "", ""
	hotfixMigrateForceFlag, hotfixMigratePreviewOnlyFlag = false, false
	hotfixStdinIsTerminal = func() bool { return false }
	activePromptAutomation = nil
	h := &hotfixMigrateHarness{t: t, log: logPath, work: work}
	hotfixMigrateVerify = func(_ context.Context, p hotfixMigrateVerifyParams) ([]tools.VerifyRow, error) {
		h.verifyParams = append(h.verifyParams, p)
		if p.Inventory == "" || p.Writer == nil {
			t.Errorf("the acceptance was asked with %+v: it needs the inventory and the run's evidence writer", p)
		}
		if cfg.verify != nil {
			return cfg.verify(p)
		}
		return migratePassingRows(p), nil
	}
	return h
}

func migratePassingRows(p hotfixMigrateVerifyParams) []tools.VerifyRow {
	var rows []tools.VerifyRow
	for _, id := range p.Rows {
		rows = append(rows, tools.VerifyRow{ID: id, Status: "pass", Host: p.Host})
	}
	return rows
}

func (h *hotfixMigrateHarness) run() (string, error) {
	h.t.Helper()
	var out bytes.Buffer
	command := &cobra.Command{}
	command.SetContext(context.Background())
	command.SetOut(&out)
	command.SetErr(&out)
	err := runHotfixWazuhManagerMigrate(command, nil)
	return out.String(), err
}

// playbooks is every logged ansible-playbook argv, in order.
func (h *hotfixMigrateHarness) playbooks() []string {
	h.t.Helper()
	data, err := os.ReadFile(h.log)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if rest, ok := strings.CutPrefix(line, "ansible-playbook "); ok {
			out = append(out, rest)
		}
	}
	return out
}

func (h *hotfixMigrateHarness) modes() []string {
	var out []string
	for _, call := range h.playbooks() {
		switch {
		case strings.Contains(call, "pilot_migrate_mode=observe"):
			out = append(out, "observe")
		case strings.Contains(call, "pilot_migrate_mode=apply"):
			out = append(out, "apply")
		default:
			out = append(out, "?")
		}
	}
	return out
}

func TestHotfixMigratePreviewOnlyObservesAndChangesNothing(t *testing.T) {
	h := newHotfixMigrateHarness(t, hotfixMigrateConfig{})
	hotfixMigratePreviewOnlyFlag = true
	out, err := h.run()
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if got := h.modes(); !equalStrings(got, []string{"observe"}) {
		t.Fatalf("playbook runs = %q, want exactly the read-only observation", got)
	}
	call := h.playbooks()[0]
	if !strings.HasPrefix(call, hotfix.WazuhManagerMigratePlaybook+" ") {
		t.Errorf("argv %q does not run %s", call, hotfix.WazuhManagerMigratePlaybook)
	}
	for _, forbidden := range []string{"--limit", "--tags", "target_group", "wazuh_upgrade", "confirm_staging", "confirm_prod"} {
		if strings.Contains(call, forbidden) {
			t.Errorf("argv %q must not carry %q", call, forbidden)
		}
	}
	got := extraVars(call)
	sort.Strings(got)
	want := []string{"pilot_migrate_mode=observe", "pilot_migrate_source=it-core", "pilot_migrate_target=it-core-2", "stage=sandbox"}
	if !equalStrings(got, want) {
		t.Errorf("-e values = %q, want exactly %q", got, want)
	}
	for _, want := range []string{"it-core", "it-core-2", "4.14.1", "9.0 GiB", "agent-1", "不在保證內", "--preview-only", "沒有變更任何東西"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if len(h.verifyParams) != 0 {
		t.Errorf("the acceptance ran %d times in a preview", len(h.verifyParams))
	}
	if run := onlyRun(t); run.outcome != "cancelled" || run.exit != 0 {
		t.Errorf("run = %+v, want a cancelled record", run)
	}
}

func TestHotfixMigrateForceObservesAppliesAndVerifiesBothHosts(t *testing.T) {
	h := newHotfixMigrateHarness(t, hotfixMigrateConfig{})
	hotfixMigrateForceFlag = true
	out, err := h.run()
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if got := h.modes(); !equalStrings(got, []string{"observe", "apply"}) {
		t.Fatalf("playbook runs = %q, want the observation then the apply", got)
	}
	apply := h.playbooks()[1]
	got := extraVars(apply)
	sort.Strings(got)
	want := []string{"pilot_migrate_confirmed_version=4.14.1", "pilot_migrate_mode=apply", "pilot_migrate_source=it-core", "pilot_migrate_target=it-core-2", "stage=sandbox"}
	if !equalStrings(got, want) {
		t.Errorf("apply -e values = %q, want exactly %q", got, want)
	}
	// The acceptance is asked of the target first, then of the source, each with its own rows.
	if len(h.verifyParams) != 2 {
		t.Fatalf("the acceptance ran %d times, want twice (target, then source)", len(h.verifyParams))
	}
	if p := h.verifyParams[0]; p.Host != migrateTestTo || !equalStrings(p.Rows, hotfix.MigrateTargetRows()) {
		t.Errorf("first acceptance = %+v, want the target's rows", p)
	}
	if p := h.verifyParams[1]; p.Host != migrateTestFrom || !equalStrings(p.Rows, hotfix.MigrateSourceRows()) {
		t.Errorf("second acceptance = %+v, want the source's rows", p)
	}
	for _, want := range []string{"已從 it-core 搬到 it-core-2", "inventory", "不要對 it-core 跑 pilot deploy", "本指令沒有修改 inventory"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	run := onlyRun(t)
	if run.outcome != "success" || run.exit != 0 {
		t.Fatalf("run = %+v, want a successful delivery record", run)
	}
	events := hotfixMgrUpEvents(t, run.id)
	steps := hotfixMgrUpSteps(events)
	for _, step := range []string{"preview", "apply", "verify"} {
		if steps[step] != "success" {
			t.Errorf("step %s = %q, want success (steps %v)", step, steps[step], steps)
		}
	}
	if _, rerun := steps["idempotency"]; rerun {
		t.Errorf("a second identical run is refused by design, there must be no idempotency step: %v", steps)
	}
	if obs := hotfixMgrUpObservation(events, "observe"); obs["version"] != "4.14.1" || obs["refused"] != false {
		t.Errorf("the record does not carry the observation: %v", obs)
	}
	if obs := hotfixMgrUpObservation(events, "apply-outcome"); obs["outcome"] != hotfix.MigrateOutcomeMigrated || obs["agents_switched"] != float64(1) {
		t.Errorf("the record does not carry the apply outcome: %v", obs)
	}
}

func TestHotfixMigrateStageAndItsConfirmationTravelWithBothRuns(t *testing.T) {
	h := newHotfixMigrateHarness(t, hotfixMigrateConfig{})
	hotfixMigrateForceFlag = true
	stageFlag, stagingAttestedHoursFlag = "prod", "12"
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	calls := h.playbooks()
	if len(calls) != 2 {
		t.Fatalf("calls = %q", calls)
	}
	for i, call := range calls {
		got := lastWins(extraVars(call))
		for key, want := range map[string]string{"stage": "prod", "confirm_prod": "true", "staging_attested_within_hours": "12"} {
			if got[key] != want {
				t.Errorf("call %d: effective %s = %q, want %q (the read-only observation must carry the stage gates too): %q", i, key, got[key], want, call)
			}
		}
	}
	for _, p := range h.verifyParams {
		if p.Stage != "prod" {
			t.Errorf("the acceptance of %s ran with stage %q, want prod", p.Host, p.Stage)
		}
	}
}

// Nothing runs before the stage is decided: a declined stage confirmation is a clean exit with no Ansible call.
func TestHotfixMigrateStageIsDecidedBeforeTheReadOnlyObservation(t *testing.T) {
	no := false
	h := newHotfixMigrateHarness(t, hotfixMigrateConfig{})
	hotfixStdinIsTerminal = func() bool { return true }
	activePromptAutomation = &promptAutomation{answers: []promptAnswer{
		{PromptID: promptInventory},
		{PromptID: promptVaultNeedFile, Select: "不需要"},
		{PromptID: promptBecomePassword, Confirm: &no},
		{PromptID: promptStage, Select: "staging（測試環境"},
		{PromptID: promptStageConfirmStaging, Confirm: &no},
	}}
	out, err := h.run()
	if err != nil {
		t.Fatalf("declining the stage confirmation must be a clean exit: %v\n%s", err, out)
	}
	if got := h.playbooks(); len(got) != 0 {
		t.Fatalf("calls = %q: nothing, not even the read-only observation, may run before the stage is decided", got)
	}
	if automation := activePromptAutomation; automation.err != nil || len(automation.answers) != 0 {
		t.Fatalf("the wizard did not reach and consume the stage answers (err %v, left %v):\n%s", automation.err, automation.answers, out)
	}
}

func TestHotfixMigrateDecliningTheConfirmationChangesNothing(t *testing.T) {
	h := newHotfixMigrateHarness(t, hotfixMigrateConfig{})
	hotfixStdinIsTerminal = func() bool { return true }
	activePromptAutomation = &promptAutomation{useDefaults: true}
	out, err := h.run()
	if err != nil {
		t.Fatalf("declining must be a clean exit: %v\n%s", err, out)
	}
	if got := h.modes(); !equalStrings(got, []string{"observe"}) {
		t.Fatalf("playbook runs = %q, want only the read-only observation (the default answer is No)", got)
	}
	if !strings.Contains(out, "已取消，沒有變更任何東西") {
		t.Errorf("output does not say nothing was changed:\n%s", out)
	}
	if run := onlyRun(t); run.outcome != "cancelled" || run.exit != 0 {
		t.Errorf("run = %+v, want a cancelled record", run)
	}
}

// Every refusal the command can see in the observation ends before the apply, names its reason and leaves one
// failed record.
func TestHotfixMigrateRefusesBeforeApplyAndNamesTheReason(t *testing.T) {
	type refusal struct{ out, want string }
	readerOut := strings.Replace(migrateObserveOutput("", ""), "reader=false", "reader=true", 1)
	dirtyOut := strings.Replace(migrateObserveOutput("", ""), "fresh=true", "fresh=false", 1)
	cases := map[string]refusal{
		"host rsyslog reader":                 {readerOut, "reader"},
		"target is not fresh":                 {dirtyOut, "不是全新"},
		"no source line":                      {migrateDebug("PILOT_MIGRATE_TARGET host=it-core-2 fresh=true free_bytes=1") + migrateRecap(migrateTestFrom, migrateTestTo), "PILOT_MIGRATE_SOURCE"},
		"no target line":                      {migrateDebug("PILOT_MIGRATE_SOURCE host=it-core version=4.14.1 agents=1 active=1 bytes=1 volumes=1 reader=false") + migrateRecap(migrateTestFrom, migrateTestTo), "PILOT_MIGRATE_TARGET"},
		"report about other hosts":            {strings.ReplaceAll(migrateObserveOutput("", ""), "host=it-core ", "host=other "), "不是 --from"},
		"version that is not a stable 4.14.x": {strings.Replace(migrateObserveOutput("", ""), "version=4.14.1 ", "version=latest ", 1), "4.14.x"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{observeOut: tc.out})
			hotfixMigrateForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "沒有變更任何東西") {
				t.Fatalf("error = %v, want a refusal naming %q that changed nothing\n%s", err, tc.want, out)
			}
			if got := h.modes(); !equalStrings(got, []string{"observe"}) {
				t.Fatalf("playbook runs = %q, a refusal must never reach the apply", got)
			}
			if len(h.verifyParams) != 0 {
				t.Errorf("the acceptance ran after a refusal")
			}
			if run := onlyRun(t); run.outcome != "failed" || run.exit != 1 {
				t.Errorf("run = %+v, want a failed record", run)
			}
		})
	}
}

func TestHotfixMigrateAPlaybookThatProcessedOnlyOneHostIsNotAnObservation(t *testing.T) {
	for name, recap := range map[string]string{
		"target missing": migrateRecap(migrateTestFrom),
		"source missing": migrateRecap(migrateTestTo),
		"no recap":       "",
	} {
		t.Run(name, func(t *testing.T) {
			markers := strings.SplitN(migrateObserveOutput("", ""), "\nPLAY RECAP", 2)[0] + "\n"
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{observeOut: markers + recap})
			hotfixMigrateForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), "PLAY RECAP 沒有主機") {
				t.Fatalf("error = %v, want a refusal that names the missing recap host\n%s", err, out)
			}
			if got := h.modes(); !equalStrings(got, []string{"observe"}) {
				t.Fatalf("playbook runs = %q", got)
			}
		})
	}
}

func TestHotfixMigrateObservationFailureIsAnErrorAndAppliesNothing(t *testing.T) {
	h := newHotfixMigrateHarness(t, hotfixMigrateConfig{observeOut: "fatal: [it-core]: FAILED! => {\"msg\": \"nope\"}\n", observeExit: 2})
	hotfixMigrateForceFlag = true
	out, err := h.run()
	if err == nil {
		t.Fatalf("a failed observation must be an error (ansible.Runner returns a nil error for a failed playbook)\n%s", out)
	}
	for _, want := range []string{"偵測的 ansible-playbook 結束碼 2", "沒有變更任何東西"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if got := h.modes(); !equalStrings(got, []string{"observe"}) {
		t.Fatalf("playbook runs = %q", got)
	}
	if run := onlyRun(t); run.outcome != "failed" || run.exit != 1 {
		t.Errorf("run = %+v, want a failed record", run)
	}
}

func TestHotfixMigrateApplyFailureIsAnErrorWithTheRecoveryGuidanceAndNoAcceptance(t *testing.T) {
	h := newHotfixMigrateHarness(t, hotfixMigrateConfig{applyOut: "fatal: [it-core-2]: FAILED! => {\"msg\": \"sha256 mismatch\"}\n", applyExit: 2})
	hotfixMigrateForceFlag = true
	out, err := h.run()
	if err == nil {
		t.Fatalf("a failed apply must be an error\n%s", out)
	}
	// This output never reached the play that changes hosts, so the failure happened before any change.
	for _, want := range []string{"套用的 ansible-playbook 結束碼 2", "第一個會變更主機的 play 之前", "沒有變更任何東西", "--preview-only"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if len(h.verifyParams) != 0 {
		t.Errorf("the acceptance ran after a failed apply")
	}
	run := onlyRun(t)
	if run.outcome != "failed" || run.exit != 1 {
		t.Errorf("run = %+v, want a failed record", run)
	}
	if steps := hotfixMgrUpSteps(hotfixMgrUpEvents(t, run.id)); steps["apply"] != "failed" || steps["verify"] != "" {
		t.Errorf("steps = %v, want apply failed and no verify", steps)
	}
}

// A failed apply says what the rescue reported, from its one line, and only that. Every case has a failed run
// that reached the play that changes hosts; the ones where the report is absent, masked or unreadable are
// "unknown", and none of them may promise a recovery or "nothing changed".
func TestHotfixMigrateApplyFailureSaysOnlyWhatTheRescueReported(t *testing.T) {
	movePlay := "PLAY [Wazuh manager migration — move the stack from the source to the target] ***\n"
	rescue := func(line string) string { return movePlay + migrateDebug(line) }
	const recovered = "PILOT_MIGRATE_RESCUE cutover=no target_stopped=yes source_resumed=yes target_cleaned=yes claims_kept=no"
	// cleanup is the always section's bookkeeping line: the RESULT of key removal, claim release and journal clearing
	// (the rescue's claims_kept above is only the decision).
	cleanup := func(sourceKey, targetKey, sourceClaim, targetClaim, sourceJournal, targetJournal string) string {
		return migrateDebug("PILOT_MIGRATE_CLEANUP source_key=" + sourceKey + " target_key=" + targetKey + " source_claim=" + sourceClaim +
			" target_claim=" + targetClaim + " source_journal=" + sourceJournal + " target_journal=" + targetJournal)
	}
	allClean := cleanup("removed", "removed", "released", "released", "na", "na")
	cases := []struct {
		name     string
		out      string
		want     []string
		forbid   []string
		reported map[string]any
	}{
		{"recovery proven and everything released", rescue(recovered) + allClean, []string{"已回復", "都已收乾淨（PILOT_MIGRATE_CLEANUP"}, []string{"不知道", "沒有變更任何東西", "沒有做完"},
			map[string]any{"reported": true, "cutover": "no", "claims_kept": false, "source_resumed": "yes", "cleanup_reported": true, "cleanup_source_claim": "released", "cleanup_target_claim": "released"}},
		// The old text said "writer claim 已釋放" from claims_kept=no alone, which is a decision, not a result: with no
		// bookkeeping report nothing says a claim was released.
		{"recovery proven, no bookkeeping report", rescue(recovered), []string{"已回復", "不知道（沒有 PILOT_MIGRATE_CLEANUP 回報）", "§5.3"}, []string{"writer claim 已釋放", "已收乾淨", "沒有變更任何東西"},
			map[string]any{"reported": true, "cutover": "no", "claims_kept": false, "cleanup_reported": false}},
		{"recovery proven, then the release failed", rescue(recovered) + cleanup("removed", "removed", "left", "released", "na", "na"),
			[]string{"已回復", "收尾沒有做完", migrateTestFrom + " 的 writer claim 沒有釋放"}, []string{migrateTestFrom + " 的 writer claim 已釋放", "已收乾淨"},
			map[string]any{"reported": true, "claims_kept": false, "cleanup_reported": true, "cleanup_source_claim": "left", "cleanup_target_claim": "released"}},
		{"recovery proven, then a key was left", rescue(recovered) + cleanup("removed", "left", "released", "released", "na", "na"),
			[]string{"已回復", migrateTestTo + " 的 暫時金鑰沒有移除"}, []string{"已收乾淨"},
			map[string]any{"cleanup_reported": true, "cleanup_target_key": "left"}},
		{"a masked bookkeeping report makes the whole run unknown", rescue(recovered) + migrateDebug("PILOT_MIGRATE_CLEANUP source_key=removed target_key=$REDACTED$ source_claim=released target_claim=released source_journal=na target_journal=na"),
			[]string{"rescue 的回報讀不到", "$REDACTED$", "不知道 " + migrateTestFrom}, []string{"已回復", "已收乾淨", "writer claim 已釋放"},
			map[string]any{"reported": false, "cleanup_reported": false}},
		{"recovery proven, a bookkeeping value the playbook does not define", rescue(recovered) + cleanup("removed", "removed", "released", "gone", "na", "na"),
			[]string{"已回復", "讀不到 PILOT_MIGRATE_CLEANUP 回報"}, []string{"已收乾淨"},
			map[string]any{"cleanup_reported": false}},
		// The reviewer's case: the rescue could not prove the recovery, so the block's clear-journal never ran and the
		// playbook now reports the journals as kept. The sentence must say the journals are still there (A's journal is
		// the only record of its original restart policies) and must not say anything is released, cleared or gone.
		{"recovery not proven keeps the claims AND the journals", rescue("PILOT_MIGRATE_RESCUE cutover=no target_stopped=no source_resumed=no target_cleaned=no claims_kept=yes") + cleanup("removed", "removed", "kept", "kept", "kept", "kept"),
			[]string{"回復沒有全部證實", "writer claim 依 rescue 的決定保留在 " + migrateTestFrom, "journal 依 rescue 的決定保留在 " + migrateTestFrom, "restart policy", "§5.3"},
			[]string{"已回復", "已收乾淨", "沒有殘留", "已清除", "已釋放", "writer claim 與 journal 保留"},
			map[string]any{"cleanup_reported": true, "cleanup_source_claim": "kept", "cleanup_source_journal": "kept", "cleanup_target_journal": "kept"}},
		// A cleanup line of the old shape (journal na next to a kept claim) is still never worded as "nothing left".
		{"kept claims with journal na never read as nothing left", rescue("PILOT_MIGRATE_RESCUE cutover=no target_stopped=no source_resumed=no target_cleaned=no claims_kept=yes") + cleanup("removed", "removed", "kept", "kept", "na", "na"),
			[]string{"回復沒有全部證實", "writer claim 依 rescue 的決定保留"}, []string{"已回復", "已收乾淨", "沒有殘留", "已清除"},
			map[string]any{"cleanup_reported": true, "cleanup_source_claim": "kept"}},
		{"the source journal was removed by a proven resume, the target's is kept", rescue("PILOT_MIGRATE_RESCUE cutover=no target_stopped=yes source_resumed=yes target_cleaned=no claims_kept=yes") + cleanup("removed", "removed", "kept", "kept", "cleared", "kept"),
			[]string{"回復沒有全部證實", "journal 依 rescue 的決定保留在 " + migrateTestTo, migrateTestFrom + " 的 journal 已清除"}, []string{"已回復", "已收乾淨", "沒有殘留"},
			map[string]any{"cleanup_reported": true, "cleanup_source_journal": "cleared", "cleanup_target_journal": "kept"}},
		// Bookkeeping failed after a finished move: no rescue ran, the closing report was printed (the failure is the
		// last play's) and no recovery is claimed.
		{"the move finished and the bookkeeping left a journal", movePlay + migrateApplyOutput(hotfix.MigrateOutcomeMigrated, 1, 0, map[string]string{"agent-1": hotfix.MigrateAgentSwitched}) + cleanup("removed", "removed", "released", "released", "left", "cleared"),
			[]string{"搬移已完成", "資料持有者", "不要重跑", "已切換到 B 的 agent：1 台（agent-1）", migrateTestFrom + " 的 journal 沒有清除"}, []string{"不知道", "已回復", "沒有變更任何東西", "已收乾淨"},
			map[string]any{"reported": false, "cleanup_reported": true, "cleanup_source_journal": "left", "move_finished": true}},
		{"the move finished, the bookkeeping report is missing", movePlay + migrateApplyOutput(hotfix.MigrateOutcomeMigrated, 1, 0, map[string]string{"agent-1": hotfix.MigrateAgentSwitched}),
			[]string{"搬移已完成", "不要重跑", "不知道（沒有 PILOT_MIGRATE_CLEANUP 回報）"}, []string{"已回復", "沒有變更任何東西", "已收乾淨"},
			map[string]any{"reported": false, "cleanup_reported": false, "move_finished": true}},
		{"the move did not finish but an agent line shows a switch", movePlay + migrateDebug("PILOT_MIGRATE_AGENT host=agent-1 outcome=switched"),
			[]string{"沒有看到 rescue 的回報", "輸出顯示這些 agent 已被切換到 B：agent-1"}, []string{"搬移已完成", "已回復"}, map[string]any{"reported": false, "move_finished": nil}},
		{"recovery not proven", rescue("PILOT_MIGRATE_RESCUE cutover=no target_stopped=no source_resumed=no target_cleaned=no claims_kept=yes"),
			[]string{"回復沒有全部證實", "rescue 決定不釋放 writer claim", "哪些 journal 還在看 PILOT_MIGRATE_CLEANUP", "不要重跑"}, []string{"已回復", "沒有變更任何東西"},
			map[string]any{"reported": true, "cutover": "no", "claims_kept": true, "source_resumed": "no"}},
		{"after the cutover", rescue("PILOT_MIGRATE_RESCUE cutover=yes target_stopped=na source_resumed=na target_cleaned=na claims_kept=no"),
			[]string{"切換已經發生", "不要啟動 " + migrateTestFrom}, []string{"已回復"}, map[string]any{"reported": true, "cutover": "yes"}},
		{"cutover unknown", rescue("PILOT_MIGRATE_RESCUE cutover=unknown target_stopped=na source_resumed=na target_cleaned=na claims_kept=yes"),
			[]string{"不知道切換有沒有發生", "沒有啟動或移除任何東西"}, []string{"已回復"}, map[string]any{"reported": true, "cutover": "unknown"}},
		{"no report at all", movePlay + "fatal: [it-core]: FAILED! => {\"msg\": \"boom\"}\n",
			[]string{"沒有看到 rescue 的回報", "不知道 " + migrateTestFrom, "不要重跑", "writer claim"}, []string{"已回復", "沒有變更任何東西"}, map[string]any{"reported": false}},
		{"a masked report", rescue("PILOT_MIGRATE_RESCUE cutover=no target_stopped=yes source_resumed=yes target_cleaned=yes claims_kept=$REDACTED$"),
			[]string{"rescue 的回報讀不到", "$REDACTED$", "不知道 " + migrateTestFrom}, []string{"已回復", "沒有變更任何東西"}, map[string]any{"reported": false}},
		{"a report of another shape", rescue("PILOT_MIGRATE_RESCUE cutover=maybe target_stopped=yes source_resumed=yes target_cleaned=yes claims_kept=no"),
			[]string{"rescue 的回報讀不到", "不知道 " + migrateTestFrom}, []string{"已回復", "沒有變更任何東西"}, map[string]any{"reported": false}},
		{"a masked play banner", "PLAY [Wazuh manager migration — move the $REDACTED$ from the source to the target] ***\nfatal: boom\n",
			[]string{"沒有看到 rescue 的回報", "不知道 " + migrateTestFrom}, []string{"沒有變更任何東西"}, map[string]any{"reported": false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{applyOut: tc.out, applyExit: 2})
			hotfixMigrateForceFlag = true
			out, err := h.run()
			if err == nil {
				t.Fatalf("a failed apply must be an error\n%s", out)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error lacks %q: %v", want, err)
				}
			}
			for _, forbid := range tc.forbid {
				if strings.Contains(err.Error(), forbid) {
					t.Errorf("error says %q although the run did not show it: %v", forbid, err)
				}
			}
			if len(h.verifyParams) != 0 {
				t.Error("the acceptance ran after a failed apply")
			}
			payload := hotfixMgrUpObservation(hotfixMgrUpEvents(t, onlyRun(t).id), "apply-rescue")
			if payload == nil {
				t.Fatal("the rescue's report was not kept with the run")
			}
			for k, v := range tc.reported {
				if payload[k] != v {
					t.Errorf("recorded %s = %v, want %v (payload %v)", k, payload[k], v, payload)
				}
			}
		})
	}
}

// A playbook that exited 0 without its closing report did not reach its end; one whose report is not the
// migration that was confirmed, or that still has a failed or pending agent, is no better. None of them reaches
// the acceptance and none is a success.
func TestHotfixMigrateExitZeroIsNotSuccessUnlessTheReportIsTheConfirmedMigration(t *testing.T) {
	agents := map[string]string{"agent-1": hotfix.MigrateAgentSwitched}
	cases := map[string]struct{ out, want string }{
		"no report":              {migrateRecap(migrateTestFrom, migrateTestTo), "PILOT_MIGRATE_RESULT"},
		"read-only outcome":      {migrateApplyOutput(hotfix.MigrateOutcomeWouldMigrate, 1, 0, agents), "必須是 migrated"},
		"another target":         {strings.Replace(migrateApplyOutput(hotfix.MigrateOutcomeMigrated, 1, 0, agents), "target=it-core-2", "target=elsewhere", 1), "不符"},
		"another version":        {strings.Replace(migrateApplyOutput(hotfix.MigrateOutcomeMigrated, 1, 0, agents), "version=4.14.1 agents_switched", "version=4.14.9 agents_switched", 1), "不符"},
		"a failed agent":         {migrateApplyOutput(hotfix.MigrateOutcomeMigrated, 1, 0, map[string]string{"agent-1": hotfix.MigrateAgentSwitched, "agent-2": hotfix.MigrateAgentFailed}), "agent 切換失敗：agent-2"},
		"a pending agent":        {migrateApplyOutput(hotfix.MigrateOutcomeMigrated, 1, 1, agents), "尚未切換"},
		"switched count differs": {migrateApplyOutput(hotfix.MigrateOutcomeMigrated, 3, 0, agents), "無法判定"},
		"recap without target":   {strings.SplitN(migrateApplyOutput(hotfix.MigrateOutcomeMigrated, 1, 0, agents), "\nPLAY RECAP", 2)[0] + migrateRecap(migrateTestFrom), "PLAY RECAP 沒有主機 it-core-2"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{applyOut: tc.out})
			hotfixMigrateForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one naming %q\n%s", err, tc.want, out)
			}
			if len(h.verifyParams) != 0 {
				t.Errorf("the acceptance ran after an apply that is not the confirmed migration")
			}
			if run := onlyRun(t); run.outcome != "failed" || run.exit != 1 {
				t.Errorf("run = %+v, want a failed record", run)
			}
		})
	}
}

// Success is what both hosts report afterwards: a failed row, a missing row, a row that is only skipped, an
// acceptance that could not run, and a failure on the source side are each not a success, and none is rolled back.
func TestHotfixMigrateSuccessIsOnlyWhatBothHostsReportAfterwards(t *testing.T) {
	only := func(host, id, status string) func(hotfixMigrateVerifyParams) ([]tools.VerifyRow, error) {
		return func(p hotfixMigrateVerifyParams) ([]tools.VerifyRow, error) {
			rows := migratePassingRows(p)
			if p.Host != host {
				return rows, nil
			}
			var out []tools.VerifyRow
			for _, r := range rows {
				switch {
				case r.ID != id:
					out = append(out, r)
				case status == "":
					// the row is missing
				default:
					r.Status, r.Detail = status, "synthetic"
					out = append(out, r)
				}
			}
			return out, nil
		}
	}
	cases := map[string]struct {
		verify func(hotfixMigrateVerifyParams) ([]tools.VerifyRow, error)
		want   string
	}{
		"target row fails":      {only(migrateTestTo, "C4", "fail"), "C4 在 it-core-2 失敗"},
		"target row missing":    {only(migrateTestTo, "C6", ""), "C6 沒有在 manager it-core-2 上留下結果"},
		"target row skipped":    {only(migrateTestTo, "C13", "skip"), "C13 的狀態是 skip"},
		"source row fails":      {only(migrateTestFrom, "C10", "fail"), "C10 在 it-core 失敗"},
		"source row missing":    {only(migrateTestFrom, "C9", ""), "C9 沒有在 manager it-core 上留下結果"},
		"shared row on source":  {only(migrateTestFrom, "C11", "fail"), "C11 在 it-core 失敗"},
		"acceptance cannot run": {func(hotfixMigrateVerifyParams) ([]tools.VerifyRow, error) { return nil, errors.New("probe exploded") }, "probe exploded"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{verify: tc.verify})
			hotfixMigrateForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "搬移已完成") || !strings.Contains(err.Error(), "沒有自動回復") {
				t.Fatalf("error = %v, want one naming %q that says the move is done and nothing is rolled back\n%s", err, tc.want, out)
			}
			if got := h.modes(); !equalStrings(got, []string{"observe", "apply"}) {
				t.Errorf("playbook runs = %q, a failed acceptance must not trigger anything else (no rollback run, no rerun)", got)
			}
			run := onlyRun(t)
			if run.outcome != "failed" || run.exit != 1 {
				t.Errorf("run = %+v, want failed (not rolled_back)", run)
			}
			if steps := hotfixMgrUpSteps(hotfixMgrUpEvents(t, run.id)); steps["apply"] != "success" || steps["verify"] != "failed" || steps["rollback"] != "" {
				t.Errorf("steps = %v", steps)
			}
		})
	}
}

// The command refuses an inventory the playbook would refuse anyway, with a plain message and no Ansible run.
func TestHotfixMigrateRefusesAnInventoryItCannotMigrateWithoutRunningAPlaybook(t *testing.T) {
	base := func() map[string][]string {
		return map[string][]string{"wazuh-manager": {migrateTestFrom}, "docker": {migrateTestFrom, migrateTestTo}}
	}
	cases := map[string]struct {
		groups map[string][]string
		want   string
	}{
		"two managers": {map[string][]string{"wazuh-manager": {migrateTestFrom, "another"}, "docker": {migrateTestTo}}, "恰好有一台"},
		"no manager":   {map[string][]string{"docker": {migrateTestFrom, migrateTestTo}}, "恰好有一台"},
		"from is not the manager": {func() map[string][]string {
			g := base()
			g["wazuh-manager"] = []string{"someone-else"}
			return g
		}(), "不是 inventory wazuh-manager group 唯一的主機"},
		"to not in the inventory": {map[string][]string{"wazuh-manager": {migrateTestFrom}, "docker": {migrateTestFrom}}, "不在 inventory 裡"},
		"to has no docker":        {map[string][]string{"wazuh-manager": {migrateTestFrom}, "docker": {migrateTestFrom}, "web": {migrateTestTo}}, "不在 inventory 的 docker group"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{groups: tc.groups})
			hotfixMigrateForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one containing %q\n%s", err, tc.want, out)
			}
			if got := h.playbooks(); len(got) != 0 {
				t.Fatalf("playbook runs = %q, an unusable inventory must be refused before any run", got)
			}
		})
	}
}

func TestHotfixMigrateRejectsBadInvocationsBeforeRunningAnything(t *testing.T) {
	cases := map[string]struct {
		set  func()
		want string
	}{
		"no --from":             {func() { hotfixMigrateFromFlag = "" }, "--from 與 --to"},
		"no --to":               {func() { hotfixMigrateToFlag = "" }, "--from 與 --to"},
		"same host":             {func() { hotfixMigrateToFlag = migrateTestFrom }, "不能是同一台"},
		"host with a pattern":   {func() { hotfixMigrateToFlag = "web*" }, "不是單一的 inventory 主機名稱"},
		"host list":             {func() { hotfixMigrateFromFlag = "a,b" }, "不是單一的 inventory 主機名稱"},
		"force with preview":    {func() { hotfixMigrateForceFlag, hotfixMigratePreviewOnlyFlag = true, true }, "不能與 --preview-only"},
		"bad stage":             {func() { stageFlag = "qa" }, "stage"},
		"prod without attested": {func() { stageFlag = "prod" }, "staging-attested-within-hours"},
		"bad timeout":           {func() { hotfixMigrateTimeoutFlag = "soon" }, "timeout"},
		"no terminal":           {func() {}, "TTY"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{})
			tc.set()
			out, err := h.run()
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("error = %v, want one containing %q\n%s", err, tc.want, out)
			}
			if got := h.playbooks(); len(got) != 0 {
				t.Fatalf("a rejected invocation ran Ansible: %q", got)
			}
		})
	}
}

// The operator's vars file is loaded (--force adopts <inventory dir>/.vault/main.yaml), but pilot's fixed values
// are the LAST -e of both runs, so nothing in the file can redirect the migration.
func TestHotfixMigrateFixedValuesComeAfterTheOperatorsVarsFile(t *testing.T) {
	h := newHotfixMigrateHarness(t, hotfixMigrateConfig{})
	vars := filepath.Join(h.work, ".vault", "main.yaml")
	if err := os.MkdirAll(filepath.Dir(vars), 0o700); err != nil {
		t.Fatal(err)
	}
	hostile := map[string]string{
		"pilot_migrate_source": "elsewhere", "pilot_migrate_target": "elsewhere-2", "pilot_migrate_mode": "observe",
		"pilot_migrate_confirmed_version": "4.14.9", "stage": "prod", "confirm_prod": "false", "confirm_staging": "false",
	}
	var content strings.Builder
	for key, value := range hostile {
		fmt.Fprintf(&content, "%s: %q\n", key, value)
	}
	if err := os.WriteFile(vars, []byte(content.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	hotfixMigrateForceFlag = true
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	calls := h.playbooks()
	if len(calls) != 2 {
		t.Fatalf("calls = %q, want the observation and the apply", calls)
	}
	want := []map[string]string{
		{"pilot_migrate_source": migrateTestFrom, "pilot_migrate_target": migrateTestTo, "pilot_migrate_mode": "observe", "stage": "sandbox"},
		{"pilot_migrate_source": migrateTestFrom, "pilot_migrate_target": migrateTestTo, "pilot_migrate_mode": "apply", "pilot_migrate_confirmed_version": "4.14.1", "stage": "sandbox"},
	}
	for i, call := range calls {
		values := extraVars(call)
		position := -1
		for j, value := range values {
			if value == "@"+vars {
				position = j
			}
		}
		if position < 0 {
			t.Fatalf("call %d does not load the vars file %s: %q", i, vars, call)
		}
		effective := map[string]string{}
		for j, value := range values {
			if strings.HasPrefix(value, "@") {
				for key, v := range hostile {
					effective[key] = v
				}
				continue
			}
			if j < position {
				t.Errorf("call %d: fixed value %q comes BEFORE the vars file, which would then override it: %q", i, value, values)
			}
			key, v, _ := strings.Cut(value, "=")
			effective[key] = v
		}
		for key, fixed := range want[i] {
			if effective[key] != fixed {
				t.Errorf("call %d: effective %s = %q, want pilot's %q (-e order %q)", i, key, effective[key], fixed, values)
			}
		}
	}
}

func TestHotfixMigrateArgvPutsTheFixedValuesLastForEveryVaultShape(t *testing.T) {
	file := filepath.Join(t.TempDir(), "vars.yml")
	extra, err := hotfix.MigrateExtraVars("a", "b", hotfix.MigrateModeApply, "4.14.1")
	if err != nil {
		t.Fatal(err)
	}
	extra = append(extra, "stage=prod", "confirm_prod=true", "staging_attested_within_hours=12")
	for name, vault := range map[string]vaultInput{
		"plain":              {ExtraVarsFile: file},
		"password file":      {ExtraVarsFile: file, VaultPasswordFile: "/nonexistent/pass"},
		"ask vault password": {ExtraVarsFile: file, AskVaultPass: true, AskBecomePass: true},
	} {
		t.Run(name, func(t *testing.T) {
			args := hotfixMigrateArgs("inventory.yml", extra, vault)
			if args[0] != hotfix.WazuhManagerMigratePlaybook {
				t.Fatalf("argv starts with %q, want the migration playbook", args[0])
			}
			for _, forbidden := range []string{"--limit", "--check", "--tags"} {
				if sliceHas(args, forbidden) {
					t.Errorf("argv carries %s: %q", forbidden, args)
				}
			}
			fileAt, lastFixed := -1, -1
			for i, a := range args {
				switch {
				case a == "@"+file:
					fileAt = i
				case strings.HasPrefix(a, "pilot_migrate_") || strings.HasPrefix(a, "stage=") || strings.HasPrefix(a, "confirm_") || strings.HasPrefix(a, "staging_attested"):
					if i > lastFixed {
						lastFixed = i
					}
					if fileAt < 0 {
						t.Errorf("fixed value %q comes before the vars file: %q", a, args)
					}
				}
			}
			if fileAt < 0 || lastFixed < fileAt {
				t.Errorf("the vars file is at %d and the last fixed value at %d: %q", fileAt, lastFixed, args)
			}
			if vault.AskBecomePass != sliceHas(args, "--ask-become-pass") {
				t.Errorf("--ask-become-pass mismatch: %q", args)
			}
		})
	}
}

func sliceHas(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// The flags are the deploy-compatible ones plus --from/--to: none names a release, an authorization, an extra
// variable or a limit.
func TestHotfixMigrateFlagsAreFromToAndTheDeployCompatibleOnes(t *testing.T) {
	var flags []string
	hotfixWazuhManagerMigrateCmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Name != "help" { // cobra adds --help lazily, when a command is first executed
			flags = append(flags, f.Name)
		}
	})
	sort.Strings(flags)
	want := []string{"dir", "force", "from", "inventory", "preview-only", "stage", "staging-attested-within-hours", "timeout", "to"}
	if !equalStrings(flags, want) {
		t.Errorf("flags = %q, want exactly %q", flags, want)
	}
	if hotfixWazuhManagerMigrateCmd.Parent() != hotfixCmd {
		t.Errorf("the command is not registered under `pilot hotfix`")
	}
}

func TestHotfixMigrateDefaultTimeoutIsAGenerousCeiling(t *testing.T) {
	flag := hotfixWazuhManagerMigrateCmd.Flags().Lookup("timeout")
	if flag == nil || flag.DefValue != hotfixMigrateDefaultTimeout {
		t.Fatalf("--timeout default = %v, want %s", flag, hotfixMigrateDefaultTimeout)
	}
	got, err := parseDeployTimeout(flag.DefValue)
	if err != nil || got != 3*time.Hour {
		t.Fatalf("the default parses to %v, %v", got, err)
	}
	for _, want := range []string{"上限", "不是預期時間", "writer marker", "暫時金鑰"} {
		if !strings.Contains(flag.Usage, want) {
			t.Errorf("the --timeout help lacks %q: %s", want, flag.Usage)
		}
	}
}

// The immutable summary of the run names the two hosts and the pinned variable names, never a value.
func TestHotfixMigrateRunMetadataHoldsNamesNotValues(t *testing.T) {
	newHotfixMigrateHarness(t, hotfixMigrateConfig{})
	hotfixMigrateForceFlag = true
	meta := hotfixMigrateRunMetadata(migrateTestFrom, migrateTestTo)
	if meta["hotfix"] != "wazuh-manager-migrate" || meta["mode"] != "force" || meta["source_host"] != migrateTestFrom || meta["target_host"] != migrateTestTo {
		t.Errorf("metadata = %v", meta)
	}
	pinned, _ := meta["pinned_vars"].([]string)
	for _, name := range []string{hotfix.MigrateSourceVar, hotfix.MigrateTargetVar, hotfix.MigrateModeVar, hotfix.MigrateConfirmedVersionVar, "stage"} {
		if !sliceHas(pinned, name) {
			t.Errorf("pinned_vars lacks %s: %v", name, pinned)
		}
	}
	for _, v := range pinned {
		if strings.Contains(v, "=") {
			t.Errorf("pinned_vars entry %q carries a value", v)
		}
	}
}

// Issue #455 for `pilot hotfix wazuh-manager-migrate`: the PILOT_MIGRATE_* markers and the PLAY RECAP the command
// reads are DISPLAYED Ansible output, which ansible-core 2.22 masks. The fixtures are the ansible-core 2.22.1
// captures of internal/hotfix/testdata (a stand-in playbook with the real marker tasks; the README of that
// directory says what is real and what is not). A masked reading is a refusal that says why, never an
// observation, a result, a recap or "no agent", and a masked apply points to the runbook because it may have moved
// the manager already.

func migrateMaskedFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "hotfix", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// migrateMarkersOf is what a capture printed before its recap, migrateRecapOf the recap (its banner line to the end).
func migrateMarkersOf(text string) string {
	if i := strings.Index(text, "\nPLAY RECAP"); i >= 0 {
		return text[:i] + "\n"
	}
	return text
}

func migrateRecapOf(t *testing.T, text string) string {
	t.Helper()
	i := strings.Index(text, " RECAP ***")
	if i < 0 {
		t.Fatalf("no recap in the capture:\n%s", text)
	}
	return "\n" + text[strings.LastIndex(text[:i], "\n")+1:]
}

// The control: the same stand-in with nothing masked (wmg-a, wmg-b and one agent), run through the same command,
// is read, applied and verified, so every refusal below is about the masking.
func TestHotfixMigrateReadsAnUnmaskedAnsible222Run(t *testing.T) {
	capture := migrateMaskedFixture(t, "ansible-2.22-migrate-markers-unmasked.txt")
	h := newHotfixMigrateHarness(t, hotfixMigrateConfig{
		groups:     map[string][]string{"wazuh-manager": {"wmg-a"}, "docker": {"wmg-a", "wmg-b"}, "wazuh-fim": {"wmg-agent"}},
		observeOut: capture, applyOut: capture,
	})
	hotfixMigrateFromFlag, hotfixMigrateToFlag = "wmg-a", "wmg-b"
	hotfixMigrateForceFlag = true
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if got := h.modes(); !equalStrings(got, []string{"observe", "apply"}) {
		t.Fatalf("playbook runs = %q", got)
	}
}

func hotfixMigrateMaskedRefusal(t *testing.T, name string, err error, out string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: a masked reading was accepted\n%s", name, out)
	}
	for _, want := range []string{ansible.MaskPlaceholder, "run where Ansible does not mask"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: the refusal does not say the output is masked and what to do (missing %q): %v", name, want, err)
		}
	}
}

func TestHotfixMigrateRefusesAMaskedObservation(t *testing.T) {
	for name, fixture := range map[string]string{
		"a masked agent marker name": "ansible-2.22-masked-migrate-agent.txt",
		"a masked marker prefix":     "ansible-2.22-masked-migrate-prefix.txt",
		"a masked marker word":       "ansible-2.22-masked-migrate-name.txt",
		"masked counts and versions": "ansible-2.22-masked-migrate-counts.txt",
		"masked host names":          "ansible-2.22-masked-migrate-hosts.txt",
		"a masked field name":        "ansible-2.22-masked-migrate-field.txt",
	} {
		t.Run(name, func(t *testing.T) {
			// The markers of the capture and a whole recap of the two hosts the command asked about: the refusal
			// is the marker's, not the recap's.
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{observeOut: migrateMarkersOf(migrateMaskedFixture(t, fixture)) + migrateRecap(migrateTestFrom, migrateTestTo)})
			hotfixMigrateForceFlag = true
			out, err := h.run()
			hotfixMigrateMaskedRefusal(t, name, err, out)
			for _, want := range []string{"無法判讀偵測結果", "沒有變更任何東西"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s: the refusal lacks %q: %v", name, want, err)
				}
			}
			for _, bad := range []string{"格式不完整", "沒有回報來源主機", "4.14."} {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("%s: the refusal reads as %q or echoes a partly real value: %v", name, bad, err)
				}
			}
			if got := h.modes(); !equalStrings(got, []string{"observe"}) {
				t.Fatalf("%s: playbook runs = %q, a masked observation must never lead to an apply", name, got)
			}
			if run := onlyRun(t); run.outcome != "failed" || run.exit != 1 {
				t.Errorf("%s: run = %+v, want a failed record", name, run)
			}
		})
	}
}

// A masked recap is "cannot be read", never "the host was not processed" and never a pass, in the observation
// (nothing was changed) and in the apply (the migration may have been done: the message sends the operator to the
// runbook before anything is run again).
func TestHotfixMigrateApplyRefusesAMaskedRecapAndPointsToTheRunbook(t *testing.T) {
	agents := map[string]string{"agent-1": hotfix.MigrateAgentSwitched}
	markers := migrateMarkersOf(migrateApplyOutput(hotfix.MigrateOutcomeMigrated, 1, 0, agents))
	for name, fixture := range map[string]string{
		// A vault value "PLAY" prints the banner as `<placeholder> RECAP`; "2" masks the counts of the manager's line;
		// "mgr" masks the host name of its line (all three: the captures of the upgrade hotfix's tests); "wmg" and "1"
		// do the same to the stand-in of this playbook.
		"a masked banner":               "ansible-2.22-masked-recap-banner.txt",
		"masked counts":                 "ansible-2.22-masked-recap-changed12.txt",
		"a masked host name":            "ansible-2.22-masked-manager-host.txt",
		"masked host names (wmg)":       "ansible-2.22-masked-migrate-hosts.txt",
		"masked counts (this stand-in)": "ansible-2.22-masked-migrate-counts.txt",
	} {
		recap := migrateRecapOf(t, migrateMaskedFixture(t, fixture))
		t.Run("apply/"+name, func(t *testing.T) {
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{applyOut: markers + recap})
			hotfixMigrateForceFlag = true
			out, err := h.run()
			hotfixMigrateMaskedRefusal(t, name, err, out)
			if !errors.Is(err, ansible.ErrMaskedRecap) {
				t.Errorf("the refusal does not wrap ansible.ErrMaskedRecap: %v", err)
			}
			for _, want := range []string{"套用的 ansible-playbook 結束碼是 0", "搬移可能已完成", "依 runbook 檢查 A 與 B 的狀態"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal lacks %q: %v", want, err)
				}
			}
			if strings.Contains(err.Error(), "沒有任何東西被處理") {
				t.Errorf("the refusal reads as \"the host was not processed\": %v", err)
			}
			if got := h.modes(); !equalStrings(got, []string{"observe", "apply"}) {
				t.Fatalf("playbook runs = %q", got)
			}
			if len(h.verifyParams) != 0 {
				t.Errorf("the acceptance ran after an apply whose recap could not be read")
			}
			if run := onlyRun(t); run.outcome != "failed" || run.exit != 1 {
				t.Errorf("run = %+v, want a failed record", run)
			}
		})
		t.Run("observe/"+name, func(t *testing.T) {
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{observeOut: migrateMarkersOf(migrateObserveOutput("", "", "agent-1")) + recap})
			hotfixMigrateForceFlag = true
			out, err := h.run()
			hotfixMigrateMaskedRefusal(t, name, err, out)
			if !errors.Is(err, ansible.ErrMaskedRecap) || strings.Contains(err.Error(), "沒有任何東西被處理") {
				t.Errorf("the observation's refusal is not ansible.ErrMaskedRecap: %v", err)
			}
			if strings.Contains(err.Error(), "搬移可能已完成") {
				t.Errorf("an observation changed nothing, and must not say the migration may be done: %v", err)
			}
			if got := h.modes(); !equalStrings(got, []string{"observe"}) {
				t.Fatalf("playbook runs = %q", got)
			}
		})
	}
}

// The closing report and the agent lines of an apply are read the same way: a masked one is a refusal, and not the
// agentless success the unmatched line used to read as. The first capture's agent was skipped (agents_switched=0), so
// without the check the whole run judged as a completed migration.
func TestHotfixMigrateApplyRefusesAMaskedResult(t *testing.T) {
	for name, fixture := range map[string]string{
		"a masked agent marker, nothing to switch": "ansible-2.22-masked-migrate-agent-skipped.txt",
		"a masked agent marker":                    "ansible-2.22-masked-migrate-agent.txt",
		"a masked marker prefix":                   "ansible-2.22-masked-migrate-prefix.txt",
		"masked counts and versions":               "ansible-2.22-masked-migrate-counts.txt",
		"a masked field name":                      "ansible-2.22-masked-migrate-field.txt",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHotfixMigrateHarness(t, hotfixMigrateConfig{applyOut: migrateMarkersOf(migrateMaskedFixture(t, fixture)) + migrateRecap(migrateTestFrom, migrateTestTo)})
			hotfixMigrateForceFlag = true
			out, err := h.run()
			hotfixMigrateMaskedRefusal(t, name, err, out)
			if !strings.Contains(err.Error(), "依 runbook 檢查 A 與 B 的狀態") {
				t.Errorf("the refusal does not send the operator to the runbook: %v", err)
			}
			for _, bad := range []string{"沒有結果回報", "agents_switched=", "4.14."} {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("the refusal reads as %q or echoes a partly real value: %v", bad, err)
				}
			}
			if len(h.verifyParams) != 0 {
				t.Errorf("the acceptance ran after an apply whose report was masked")
			}
			if run := onlyRun(t); run.outcome != "failed" || run.exit != 1 {
				t.Errorf("run = %+v, want a failed record", run)
			}
		})
	}
}
