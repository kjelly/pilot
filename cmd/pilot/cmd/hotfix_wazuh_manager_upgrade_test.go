package cmd

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/kjelly/pilot/internal/hotfix"
	"github.com/kjelly/pilot/internal/tools"
)

// hotfixMgrUpHarness runs the real `pilot hotfix wazuh-manager-upgrade` entry point against fake
// ansible-inventory, ansible (the ad-hoc read-only observation of the manager) and ansible-playbook binaries
// that log their argv. What the fakes print is the Ansible output committed in internal/hotfix/testdata (the
// ad-hoc ansible.posix.json documents, the PLAY RECAP and the playbook's own refusal disclosure; the manager
// version and the refusal disclosure were captured on a real Wazuh 4.14.1 manager, and testdata/README.md says
// where every file comes from, including the one that is a composition), with only the field a test varies (the
// observed release, the exit status) substituted, so the whole path from the cobra flags through the parse to
// the exit status is exercised, not just the parser.
type hotfixMgrUpHarness struct {
	t   *testing.T
	log string
	// verifyCalls counts the post-upgrade acceptance runs (the seam hotfixManagerVerify stands in for the probes).
	verifyCalls int
	// verifyParams is what the entry point handed the acceptance on each call.
	verifyParams []hotfixManagerVerifyParams
}

type hotfixMgrUpAdhoc struct {
	doc  string
	exit int
}

type hotfixMgrUpConfig struct {
	managers    []string
	adhoc       []hotfixMgrUpAdhoc // one response per observation call; the last one repeats
	previewOut  string
	previewExit int
	applyOut    string
	applyExit   int
	// rerunOut and rerunExit are what the second non-check run (the idempotency rerun) prints.
	rerunOut  string
	rerunExit int
	// verifyRows is what the acceptance seam returns (nil: C1, C2, C3 and C12 all pass on the manager).
	verifyRows []tools.VerifyRow
	verifyErr  error
}

func hotfixMgrUpFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "hotfix", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// hotfixMgrUpVersionDoc is the captured ad-hoc document of a manager reporting 4.14.1, with only the
// reported release substituted (in the module's stdout and stdout_lines, the only two places it is reported).
func hotfixMgrUpVersionDoc(t *testing.T, release string) string {
	t.Helper()
	doc := hotfixMgrUpFixture(t, "ansible-adhoc-manager-version.json")
	const reported = `\"version\": \"4.14.1\"`
	if strings.Count(doc, reported) != 2 {
		t.Fatalf("the capture no longer reports the release in exactly stdout and stdout_lines")
	}
	return strings.ReplaceAll(doc, reported, `\"version\": \"`+release+`\"`)
}

func newHotfixMgrUpHarness(t *testing.T, cfg hotfixMgrUpConfig) *hotfixMgrUpHarness {
	t.Helper()
	if cfg.managers == nil {
		cfg.managers = []string{"mgr-1"}
	}
	// What the manager playbook prints for each run is the real Ansible rendering of its own marker task
	// (testdata/README.md): the preview reports planned-upgrade, the apply upgraded, the rerun already-target.
	if cfg.previewOut == "" {
		cfg.previewOut = hotfixMgrUpFixture(t, "ansible-version-only-outcome-planned-upgrade.txt")
	}
	if cfg.applyOut == "" {
		cfg.applyOut = hotfixMgrUpFixture(t, "ansible-version-only-outcome-upgraded.txt")
	}
	if cfg.rerunOut == "" {
		cfg.rerunOut = hotfixMgrUpFixture(t, "ansible-version-only-outcome-already-target.txt")
	}
	if len(cfg.adhoc) == 0 {
		cfg.adhoc = []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}}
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
	preview := write("preview.out", cfg.previewOut)
	apply := write("apply.out", cfg.applyOut)
	rerun := write("rerun.out", cfg.rerunOut)
	for i, response := range cfg.adhoc {
		write(fmt.Sprintf("adhoc.%d", i+1), response.doc)
		write(fmt.Sprintf("adhoc.%d.exit", i+1), fmt.Sprint(response.exit))
	}
	write("adhoc.last", cfg.adhoc[len(cfg.adhoc)-1].doc)
	write("adhoc.last.exit", fmt.Sprint(cfg.adhoc[len(cfg.adhoc)-1].exit))
	var quoted []string
	for _, manager := range cfg.managers {
		quoted = append(quoted, `"`+manager+`"`)
	}
	inventory := `{"_meta":{"hostvars":{}},"all":{"children":["wazuh-manager","wazuh-fim"]},` +
		`"wazuh-fim":{"hosts":["agent-1"]},"wazuh-manager":{"hosts":[` + strings.Join(quoted, ",") + `]}}`
	files := map[string]string{
		"ansible-inventory": "#!/bin/sh\necho \"ansible-inventory $*\" >> '" + logPath + "'\nprintf '%s\\n' '" + inventory + "'\n",
		"ansible": `#!/bin/sh
echo "ansible $*" >> '` + logPath + `'
count='` + work + `/adhoc.count'
n=$(cat "$count" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$count"
f='` + work + `/adhoc.'$n
[ -f "$f" ] || f='` + work + `/adhoc.last'
cat "$f"
exit $(cat "$f.exit")
`,
		"ansible-playbook": `#!/bin/sh
echo "ansible-playbook $*" >> '` + logPath + `'
case "$*" in
  *--check*) cat '` + preview + `'; exit ` + fmt.Sprint(cfg.previewExit) + ` ;;
  *) count='` + work + `/apply.count'
     n=$(cat "$count" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$count"
     if [ "$n" -eq 1 ]; then cat '` + apply + `'; exit ` + fmt.Sprint(cfg.applyExit) + `; fi
     cat '` + rerun + `'; exit ` + fmt.Sprint(cfg.rerunExit) + ` ;;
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
	// deploy and the other hotfix, and a test that leaves one behind changes the next one.
	prev := struct {
		dir, inv, timeout, stage, attested, limit string
		force, preview                            bool
		tty                                       func() bool
		data                                      string
		prompt                                    *promptAutomation
		verify                                    func(context.Context, hotfixManagerVerifyParams) ([]tools.VerifyRow, error)
	}{hotfixMgrUpDirFlag, hotfixMgrUpInventoryFlag, hotfixMgrUpTimeoutFlag, stageFlag, stagingAttestedHoursFlag, limitFlag,
		hotfixMgrUpForceFlag, hotfixMgrUpPreviewOnlyFlag, hotfixStdinIsTerminal, dataDir, activePromptAutomation, hotfixManagerVerify}
	t.Cleanup(func() {
		hotfixMgrUpDirFlag, hotfixMgrUpInventoryFlag, hotfixMgrUpTimeoutFlag = prev.dir, prev.inv, prev.timeout
		stageFlag, stagingAttestedHoursFlag, limitFlag = prev.stage, prev.attested, prev.limit
		hotfixMgrUpForceFlag, hotfixMgrUpPreviewOnlyFlag, hotfixStdinIsTerminal = prev.force, prev.preview, prev.tty
		dataDir, activePromptAutomation = prev.data, prev.prompt
		hotfixManagerVerify = prev.verify
	})
	dataDir = t.TempDir()
	hotfixMgrUpDirFlag, hotfixMgrUpInventoryFlag, hotfixMgrUpTimeoutFlag = work, "inventory.yml", "30s"
	stageFlag, stagingAttestedHoursFlag, limitFlag = "", "", ""
	hotfixMgrUpForceFlag, hotfixMgrUpPreviewOnlyFlag = false, false
	hotfixStdinIsTerminal = func() bool { return false }
	activePromptAutomation = nil
	h := &hotfixMgrUpHarness{t: t, log: logPath}
	hotfixManagerVerify = func(_ context.Context, p hotfixManagerVerifyParams) ([]tools.VerifyRow, error) {
		h.verifyCalls++
		h.verifyParams = append(h.verifyParams, p)
		if p.Manager != "mgr-1" || p.Inventory == "" || p.Writer == nil {
			t.Errorf("the acceptance was asked with %+v: it needs the manager, the inventory and the run's evidence writer", p)
		}
		if cfg.verifyErr != nil || cfg.verifyRows != nil {
			return cfg.verifyRows, cfg.verifyErr
		}
		return hotfixMgrUpPassingRows("mgr-1"), nil
	}
	return h
}

// hotfixMgrUpPassingRows is the acceptance rows of a healthy manager.
func hotfixMgrUpPassingRows(manager string) []tools.VerifyRow {
	var rows []tools.VerifyRow
	for _, id := range hotfix.WazuhManagerUpgradeVerifyRows() {
		rows = append(rows, tools.VerifyRow{ID: id, Status: "pass", Host: manager})
	}
	return rows
}

func (h *hotfixMgrUpHarness) run() (string, error) {
	h.t.Helper()
	var out bytes.Buffer
	command := &cobra.Command{}
	command.SetContext(context.Background())
	command.SetOut(&out)
	command.SetErr(&out)
	err := runHotfixWazuhManagerUpgrade(command, nil)
	return out.String(), err
}

// calls returns the argv log of one tool ("ansible", "ansible-playbook"), one entry per invocation.
func (h *hotfixMgrUpHarness) calls(tool string) []string {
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
		if rest, ok := strings.CutPrefix(line, tool+" "); ok {
			out = append(out, rest)
		}
	}
	return out
}

// order is every ansible/ansible-playbook call in the order it happened, as "ansible" or "playbook:check|apply".
func (h *hotfixMgrUpHarness) order() []string {
	h.t.Helper()
	data, err := os.ReadFile(h.log)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	applies := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		switch {
		case strings.HasPrefix(line, "ansible-playbook "):
			switch {
			case strings.Contains(line, "--check"):
				out = append(out, "playbook:check")
			case applies == 0:
				applies++
				out = append(out, "playbook:apply")
			default:
				out = append(out, "playbook:rerun")
			}
		case strings.HasPrefix(line, "ansible "):
			out = append(out, "ansible")
		}
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// extraVars returns every `-e` value of one logged ansible-playbook call.
func extraVars(call string) []string {
	fields := strings.Fields(call)
	var out []string
	for i, field := range fields {
		if field == "-e" && i+1 < len(fields) {
			out = append(out, fields[i+1])
		}
	}
	return out
}

func TestHotfixMgrUpPreviewOnlyObservesAndPreviewsAndChangesNothing(t *testing.T) {
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{})
	hotfixMgrUpPreviewOnlyFlag = true
	out, err := h.run()
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check"}) {
		t.Fatalf("calls = %q, want the read-only observation then the --check preview and nothing else", got)
	}
	observe := h.calls("ansible")[0]
	for _, want := range []string{"mgr-1 -i ", "inventory.yml -b -m ansible.builtin.command -a /usr/local/sbin/pilot-wazuh-transaction manager-version"} {
		if !strings.Contains(observe, want) {
			t.Errorf("observation argv %q lacks %q", observe, want)
		}
	}
	preview := h.calls("ansible-playbook")[0]
	for _, want := range []string{"playbooks/apply/wazuh-manager-apply.yml", "--limit mgr-1", "--check --diff",
		"-e wazuh_upgrade=true", "-e wazuh_docker_version=4.14.11", "-e wazuh_ack_rsyslog_downtime_and_replay=true", "-e stage=sandbox"} {
		if !strings.Contains(preview, want) {
			t.Errorf("preview argv %q lacks %q", preview, want)
		}
	}
	for _, forbidden := range []string{"wazuh_version=", "confirm_staging", "confirm_prod", "--tags", "wazuh_recover", "target_group"} {
		if strings.Contains(preview, forbidden) {
			t.Errorf("preview argv %q must not carry %q", preview, forbidden)
		}
	}
	for _, want := range []string{"4.14.1", "4.14.11", "預覽通過", "預覽階段的判斷", "要到套用時才執行", "沒有變更任何東西", "已有主機 rsyslog reader", "不會動轉送設定",
		"4.14.9 測試資料集上的觀察值"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// The preview returns before the canary, the image pull and the provenance check: it must not claim "all".
	if strings.Contains(out, "所有拒絕判斷") {
		t.Errorf("the preview claims every refusal check ran, but the coordinator returns before the canary and the image pull:\n%s", out)
	}
}

func TestHotfixMgrUpForceObservesPreviewsAppliesAndReadsTheVersionBack(t *testing.T) {
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{
		{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}})
	hotfixMgrUpForceFlag = true
	out, err := h.run()
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check", "playbook:apply", "ansible", "playbook:rerun"}) {
		t.Fatalf("calls = %q, want observe, preview, apply, the version read back and the idempotency rerun", got)
	}
	playbooks := h.calls("ansible-playbook")
	if strings.Contains(playbooks[1], "--check") || !strings.Contains(playbooks[1], "-e stage=sandbox") {
		t.Errorf("apply argv = %q, want stage=sandbox and no --check", playbooks[1])
	}
	// The apply carries exactly the preview's fixed input: what was previewed is what is applied.
	if a, b := extraVars(playbooks[0]), extraVars(playbooks[1]); !equalStrings(a, b) {
		t.Errorf("preview -e %q differ from apply -e %q", a, b)
	}
	for _, want := range []string{"已升級 4.14.1 → 4.14.11", "原生版本已重新讀取確認", "wazuh_docker_version", "C1–C3、C12"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// No flag, answer or variable can change what is authorized or what the target is: the only -e values the
// command ever passes are its three fixed ones and the stage decision, and the flags it offers are the deploy-
// compatible ones with nothing that names a release, an authorization or an extra variable.
func TestHotfixMgrUpCarriesNoOperatorControlledInput(t *testing.T) {
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{})
	hotfixMgrUpPreviewOnlyFlag = true
	limitFlag, stageFlag, stagingAttestedHoursFlag = "wazuh-manager", "prod", "12"
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	got := extraVars(h.calls("ansible-playbook")[0])
	sort.Strings(got)
	want := []string{"confirm_prod=true", "stage=prod", "staging_attested_within_hours=12",
		"wazuh_ack_rsyslog_downtime_and_replay=true", "wazuh_confirm_previous_operation_stopped=false", "wazuh_docker_version=4.14.11",
		"wazuh_upgrade=true", "wazuh_upgrade_only_from=4.14.1", "wazuh_writer_resume_owner="}
	if !equalStrings(got, want) {
		t.Errorf("-e values = %q, want exactly %q", got, want)
	}
	// --limit only narrows the observation; the playbook is always limited to the one manager.
	if observe, playbook := h.calls("ansible")[0], h.calls("ansible-playbook")[0]; !strings.Contains(observe, "--limit wazuh-manager") ||
		!strings.Contains(playbook, "--limit mgr-1") || strings.Contains(playbook, "--limit wazuh-manager") {
		t.Errorf("--limit handling is wrong: observe %q, playbook %q", observe, playbook)
	}
	var flags []string
	hotfixWazuhManagerUpgradeCmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Name != "help" { // cobra adds --help lazily, when a command is first executed
			flags = append(flags, f.Name)
		}
	})
	sort.Strings(flags)
	wantFlags := []string{"dir", "force", "inventory", "limit", "preview-only", "stage", "staging-attested-within-hours", "timeout"}
	if !equalStrings(flags, wantFlags) {
		t.Errorf("flags = %q, want exactly the deploy-compatible %q: none may name a release, an authorization or an extra variable", flags, wantFlags)
	}
}

func TestHotfixMgrUpAlreadyAtTheTargetDoesNothingAndIsNotAnError(t *testing.T) {
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}})
	hotfixMgrUpForceFlag = true
	out, err := h.run()
	if err != nil {
		t.Fatalf("an manager already on the target must not be an error: %v\n%s", err, out)
	}
	if got := h.order(); !equalStrings(got, []string{"ansible"}) {
		t.Fatalf("calls = %q, want only the read-only observation (no playbook run, in particular no ordinary apply carrying the acknowledgement)", got)
	}
	if !strings.Contains(out, "已是目標版本，沒有要做的事") {
		t.Errorf("output lacks the nothing-to-do message:\n%s", out)
	}
}

func TestHotfixMgrUpRefusesEveryOtherObservedVersionBeforeRunningAnything(t *testing.T) {
	for release, reason := range map[string]string{
		"4.14.9":  "不是本指令支援的來源版本",
		"4.14.10": "不是本指令支援的來源版本",
		"4.14.6":  "不是本指令支援的來源版本",
		"4.14.12": "比目標 4.14.11 新",
	} {
		t.Run(release, func(t *testing.T) {
			h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, release)}}})
			hotfixMgrUpForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), reason) || !strings.Contains(err.Error(), "沒有變更任何東西") {
				t.Fatalf("error = %v, want a refusal naming %q\n%s", err, reason, out)
			}
			if got := h.order(); !equalStrings(got, []string{"ansible"}) {
				t.Fatalf("calls = %q, a refused version must never reach a playbook", got)
			}
		})
	}
}

// Whatever the observation cannot read exactly is a whole-run refusal that names its cause: the typed
// refusal of a busy coordinator, an unreachable host, no result at all, and a report that is not a release.
func TestHotfixMgrUpRefusesAnObservationItCannotReadAndRunsNothing(t *testing.T) {
	garbage := strings.ReplaceAll(hotfixMgrUpVersionDoc(t, "4.14.1"), `\"version\": \"4.14.1\"`, `\"version\": \"latest\"`)
	for name, tc := range map[string]struct {
		adhoc hotfixMgrUpAdhoc
		want  string
	}{
		"typed refusal":    {hotfixMgrUpAdhoc{doc: hotfixMgrUpFixture(t, "ansible-adhoc-manager-version-refused.json"), exit: 2}, "incomplete Wazuh transaction; explicit recovery with its owner is required"},
		"unreachable":      {hotfixMgrUpAdhoc{doc: hotfixMgrUpFixture(t, "ansible-adhoc-unreachable.json"), exit: 4}, "連不上 manager mgr-1"},
		"no result":        {hotfixMgrUpAdhoc{doc: hotfixMgrUpFixture(t, "ansible-adhoc-no-hosts.json")}, "沒有對它回報任何結果"},
		"not json at all":  {hotfixMgrUpAdhoc{doc: "ERROR! something else\n", exit: 1}, "沒有對它回報任何結果"},
		"not a release":    {hotfixMgrUpAdhoc{doc: garbage}, "不是 4.14.x 的正式版本"},
		"empty":            {hotfixMgrUpAdhoc{doc: ""}, "沒有對它回報任何結果"},
		"report with text": {hotfixMgrUpAdhoc{doc: strings.ReplaceAll(hotfixMgrUpVersionDoc(t, "4.14.1"), `\"version\": \"4.14.1\"`, `\"note\": \"x\"`)}, "不是 4.14.x 的正式版本"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{tc.adhoc}})
			hotfixMgrUpForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "整次拒絕、沒有變更任何東西") {
				t.Fatalf("error = %v, want a whole-run refusal naming %q\n%s", err, tc.want, out)
			}
			if got := h.order(); !equalStrings(got, []string{"ansible"}) {
				t.Fatalf("calls = %q, an unreadable observation must never lead to a playbook run", got)
			}
		})
	}
}

func TestHotfixMgrUpPreviewFailureSurfacesTheCoordinatorsReasonAndAppliesNothing(t *testing.T) {
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{previewOut: hotfixMgrUpFixture(t, "ansible-coordinator-refusal.txt"), previewExit: 2})
	hotfixMgrUpForceFlag = true
	out, err := h.run()
	if err == nil {
		t.Fatalf("a failed preview must be an error (ansible.Runner returns a nil error for a failed playbook)\n%s", out)
	}
	for _, want := range []string{"預覽的 ansible-playbook 結束碼 2", "central refused: only explicit central 4.14.1 -> 4.14.9 and 4.14.1 -> 4.14.11 upgrades are supported", "沒有變更任何東西"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check"}) {
		t.Fatalf("calls = %q, a refused preview must never lead to the apply", got)
	}
}

// A playbook whose hosts matched nobody exits 0 with an empty PLAY RECAP; that is not a preview (or an apply)
// that happened.
func TestHotfixMgrUpAPlaybookThatProcessedNoHostIsNotSuccess(t *testing.T) {
	t.Run("preview", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{previewOut: hotfixMgrUpFixture(t, "ansible-recap-no-hosts.txt")})
		hotfixMgrUpForceFlag = true
		out, err := h.run()
		if err == nil || !strings.Contains(err.Error(), "PLAY RECAP 沒有 manager mgr-1") || !strings.Contains(err.Error(), "不當作成功") {
			t.Fatalf("error = %v\n%s", err, out)
		}
		if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check"}) {
			t.Fatalf("calls = %q", got)
		}
	})
	t.Run("apply", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{applyOut: hotfixMgrUpFixture(t, "ansible-recap-no-hosts.txt"),
			adhoc: []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}})
		hotfixMgrUpForceFlag = true
		out, err := h.run()
		if err == nil || !strings.Contains(err.Error(), "套用的 ansible-playbook 結束碼是 0，但 PLAY RECAP 沒有 manager mgr-1") {
			t.Fatalf("error = %v\n%s", err, out)
		}
		if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check", "playbook:apply"}) {
			t.Fatalf("calls = %q, an apply that processed nobody must not be read back as success", got)
		}
	})
}

// kjelly/pilot#576: what the command says about the stack after a failed apply is only what the coordinator's refusal proves. The
// three fixtures are the three things a refusal can say: it refused before changing anything (the real capture), it recovered
// the old stack, or its recovery failed as well. Each text is asserted present for its case and absent for the others.
func TestHotfixMgrUpApplyFailureIsAnErrorWithTheReasonAndTheBreakGlassPointer(t *testing.T) {
	const (
		claimsRecovered    = "舊的 image、資料與可用性已回復"
		claimsFailed       = "自動回復也失敗"
		claimsNeutral      = "沒有收到 coordinator 證明已回復的回報"
		formerPromise      = "coordinator 會回復舊版本與舊資料"
		pointsToBreakGlass = "break-glass"
	)
	for _, tc := range []struct {
		name, fixture string
		reason        string
		must, mustNot []string
	}{
		{"refused before changing anything", "ansible-coordinator-refusal.txt", "central refused: only explicit central",
			[]string{claimsNeutral, pointsToBreakGlass, "不要直接重跑"}, []string{claimsRecovered, claimsFailed, formerPromise}},
		{"recovered", "ansible-coordinator-refusal-recovered.txt",
			"central refused: central upgrade failed; previous images, data and availability recovered | caused by: required manager native daemons are not healthy",
			[]string{claimsRecovered, "--preview-only"}, []string{claimsFailed, claimsNeutral, formerPromise, "不要直接重跑"}},
		{"recovery failed", "ansible-coordinator-refusal-recovery-failed.txt",
			"central refused: central upgrade failed AND recovery failed; persistent journal retained | caused by: central health wait timed out after 1200 seconds",
			[]string{claimsFailed, "journal 與 host writer 保留", "runbook §5", "不要重跑本指令", "central health wait timed out after 1200 seconds",
				"(stalled); shards red 29.4% init=0 reloc=0 unassigned=24; last probe: indexer health failed",
				"required manager native daemons are not healthy"},
			[]string{claimsNeutral, formerPromise, "升級沒有完成"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{applyOut: hotfixMgrUpFixture(t, tc.fixture), applyExit: 2})
			hotfixMgrUpForceFlag = true
			out, err := h.run()
			if err == nil {
				t.Fatalf("a failed apply must be an error\n%s", out)
			}
			for _, want := range append([]string{"套用的 ansible-playbook 結束碼 2", tc.reason}, tc.must...) {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error lacks %q: %v", want, err)
				}
			}
			for _, unwanted := range tc.mustNot {
				if strings.Contains(err.Error(), unwanted) {
					t.Errorf("error must not say %q: %v", unwanted, err)
				}
			}
			if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check", "playbook:apply"}) {
				t.Fatalf("calls = %q, a failed apply is not followed by any success check", got)
			}
		})
	}
}

func TestHotfixMgrUpHelpAndPlanDoNotPromiseARecovery(t *testing.T) {
	long := hotfixWazuhManagerUpgradeCmd.Long
	for _, want := range []string{"嘗試回復", "回復本身也可能失敗"} {
		if !strings.Contains(long, want) {
			t.Errorf("the long help lacks %q", want)
		}
	}
	for _, unwanted := range []string{"失敗會回復舊版本與舊資料", "失敗時 coordinator 會回復）"} {
		if strings.Contains(long, unwanted) {
			t.Errorf("the long help still promises a recovery: %q", unwanted)
		}
	}
}

// An apply that exits 0 is not the upgrade: the manager's own native release, read back, is.
func TestHotfixMgrUpSuccessIsOnlyWhatTheManagerReportsAfterwards(t *testing.T) {
	for name, after := range map[string]string{"still the source": "4.14.1", "some other release": "4.14.9"} {
		t.Run(name, func(t *testing.T) {
			h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{
				{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, after)}}})
			hotfixMgrUpForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), "manager 回報的版本是 "+after) || !strings.Contains(err.Error(), "不當作成功") {
				t.Fatalf("error = %v, want a refusal to count the upgrade as done\n%s", err, out)
			}
		})
	}
	t.Run("unreadable afterwards", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{
			{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpFixture(t, "ansible-adhoc-unreachable.json"), exit: 4}}})
		hotfixMgrUpForceFlag = true
		if out, err := h.run(); err == nil || !strings.Contains(err.Error(), "事後讀不到 manager 的版本，不當作成功") {
			t.Fatalf("error = %v\n%s", err, out)
		}
	})
}

func TestHotfixMgrUpStageAndItsConfirmationTravelWithBothPlaybookRuns(t *testing.T) {
	for _, tc := range []struct {
		stage, attested string
		want            []string
		forbidden       []string
	}{
		{"staging", "", []string{"stage=staging", "confirm_staging=true"}, []string{"confirm_prod", "staging_attested"}},
		{"prod", "12", []string{"stage=prod", "confirm_prod=true", "staging_attested_within_hours=12"}, []string{"confirm_staging"}},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{
				{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}})
			hotfixMgrUpForceFlag = true
			stageFlag, stagingAttestedHoursFlag = tc.stage, tc.attested
			if out, err := h.run(); err != nil {
				t.Fatalf("error = %v\n%s", err, out)
			}
			for i, call := range h.calls("ansible-playbook") {
				for _, want := range tc.want {
					if !strings.Contains(call, want) {
						t.Errorf("call %d lacks %q: %q", i, want, call)
					}
				}
				for _, forbidden := range tc.forbidden {
					if strings.Contains(call, forbidden) {
						t.Errorf("call %d must not carry %q: %q", i, forbidden, call)
					}
				}
			}
		})
	}
}

// The stage prompt is answered before the first Ansible call of any kind (the read-only observation
// included): a stage that is refused or cancelled leaves nothing run. (A host in a staging or prod group
// reached with the default stage is refused later, by the playbook's own stage cross-check in the --check
// preview, which changes nothing; the command does not derive the stage from the host's group.)
func TestHotfixMgrUpStageIsDecidedBeforeTheReadOnlyObservation(t *testing.T) {
	no := false
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{})
	hotfixStdinIsTerminal = func() bool { return true }
	// The wizard's own answers up to the stage question; the operator then declines the staging confirmation.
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
	if got := h.order(); len(got) != 0 {
		t.Fatalf("calls = %q: nothing, not even the read-only observation, may run before the stage is decided", got)
	}
	if automation := activePromptAutomation; automation.err != nil || len(automation.answers) != 0 {
		t.Fatalf("the wizard did not reach and consume the stage answers (err %v, left %v):\n%s", automation.err, automation.answers, out)
	}
	// Control: the same wizard with the stage confirmed runs the observation first and the preview next.
	yes := true
	h = newHotfixMgrUpHarness(t, hotfixMgrUpConfig{})
	hotfixStdinIsTerminal = func() bool { return true }
	activePromptAutomation = &promptAutomation{answers: []promptAnswer{
		{PromptID: promptInventory},
		{PromptID: promptVaultNeedFile, Select: "不需要"},
		{PromptID: promptBecomePassword, Confirm: &no},
		{PromptID: promptStage, Select: "staging（測試環境"},
		{PromptID: promptStageConfirmStaging, Confirm: &yes},
		{PromptID: promptExecutionConfirmApply, Confirm: &no},
	}}
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check"}) {
		t.Fatalf("calls = %q, want the observation then the preview once the stage is confirmed", got)
	}
	if call := h.calls("ansible-playbook")[0]; !strings.Contains(call, "-e stage=staging") || !strings.Contains(call, "-e confirm_staging=true") {
		t.Errorf("the confirmed stage did not reach the preview: %q", call)
	}
}

// hostileVarsFile is an operator's vars file that tries every way of redirecting the upgrade: another release of
// the coordinator's table, no authorization, no acknowledgement, another stage and its confirmations.
const hostileVarsFile = `wazuh_docker_version: "4.14.9"
wazuh_upgrade: "false"
wazuh_ack_rsyslog_downtime_and_replay: "false"
stage: prod
confirm_prod: false
confirm_staging: false
staging_attested_within_hours: 999
wazuh_upgrade_only_from: "4.14.9"
wazuh_writer_resume_owner: "operator-1"
wazuh_confirm_previous_operation_stopped: "true"
`

// lastWins resolves a run's -e values the way Ansible does for the same variable: the last one wins. A vars file
// (@path) contributes the keys of hostileVarsFile at its position.
func lastWins(values []string) map[string]string {
	effective := map[string]string{}
	for _, value := range values {
		if strings.HasPrefix(value, "@") {
			for _, line := range strings.Split(strings.TrimSpace(hostileVarsFile), "\n") {
				key, val, _ := strings.Cut(line, ": ")
				effective[key] = strings.Trim(val, `"`)
			}
			continue
		}
		key, val, _ := strings.Cut(value, "=")
		effective[key] = val
	}
	return effective
}

// The operator's vars file is loaded (--force adopts <inventory dir>/.vault/main.yaml), but pilot's fixed values
// are the LAST -e of both runs, so nothing in the file can change what was previewed and confirmed.
func TestHotfixMgrUpFixedValuesComeAfterTheOperatorsVarsFile(t *testing.T) {
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{
		{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}})
	vars := filepath.Join(hotfixMgrUpDirFlag, ".vault", "main.yaml")
	if err := os.MkdirAll(filepath.Dir(vars), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vars, []byte(hostileVarsFile), 0o600); err != nil {
		t.Fatal(err)
	}
	hotfixMgrUpForceFlag = true
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	calls := h.calls("ansible-playbook")
	if len(calls) != 3 {
		t.Fatalf("calls = %q, want the preview, the apply and the idempotency rerun", calls)
	}
	want := map[string]string{"wazuh_upgrade": "true", "wazuh_docker_version": "4.14.11", "wazuh_ack_rsyslog_downtime_and_replay": "true", "stage": "sandbox",
		"wazuh_upgrade_only_from": "4.14.1", "wazuh_writer_resume_owner": "", "wazuh_confirm_previous_operation_stopped": "false"}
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
		for j, value := range values {
			if !strings.HasPrefix(value, "@") && j < position {
				t.Errorf("call %d: fixed value %q comes BEFORE the vars file, which would then override it: %q", i, value, values)
			}
		}
		for key, fixed := range want {
			if got := lastWins(values)[key]; got != fixed {
				t.Errorf("call %d: effective %s = %q, want pilot's %q (-e order %q)", i, key, got, fixed, values)
			}
		}
	}
}

// The same order for every way a vars file can reach the command (a plain file, one with a vault password file,
// one asking for the vault password), in both runs, and --ask-become-pass stays out of the way.
func TestHotfixMgrUpArgvPutsTheFixedValuesLastForEveryVaultShape(t *testing.T) {
	file := filepath.Join(t.TempDir(), "vars.yml")
	extra := append([]string{}, "wazuh_upgrade=true", "wazuh_docker_version=4.14.11", "wazuh_ack_rsyslog_downtime_and_replay=true", "wazuh_upgrade_only_from=4.14.1", "wazuh_writer_resume_owner=", "wazuh_confirm_previous_operation_stopped=false", "stage=prod", "confirm_prod=true", "staging_attested_within_hours=12")
	for name, vault := range map[string]vaultInput{
		"plain":              {ExtraVarsFile: file},
		"password file":      {ExtraVarsFile: file, VaultPasswordFile: "/nonexistent/pass"},
		"ask vault password": {ExtraVarsFile: file, AskVaultPass: true, AskBecomePass: true},
	} {
		for _, check := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s check=%v", name, check), func(t *testing.T) {
				args := hotfixManagerUpgradeArgs("inventory.yml", "mgr-1", extra, vault, check)
				joined := " " + strings.Join(args, " ") + " "
				if strings.Contains(joined, " --check ") != check {
					t.Errorf("--check = %v, want %v: %q", !check, check, args)
				}
				values := extraVars(joined)
				if len(values) != 1+len(extra) || values[0] != "@"+file || !equalStrings(values[1:], extra) {
					t.Errorf("-e values = %q, want the vars file first and then exactly the fixed %q", values, extra)
				}
				if vault.VaultPasswordFile != "" && !strings.Contains(joined, " --vault-password-file "+vault.VaultPasswordFile+" ") {
					t.Errorf("the vault password file was dropped: %q", args)
				}
				if vault.AskVaultPass && !strings.Contains(joined, " --ask-vault-pass ") {
					t.Errorf("--ask-vault-pass was dropped: %q", args)
				}
				if vault.AskBecomePass && args[len(args)-1] != "--ask-become-pass" {
					t.Errorf("--ask-become-pass is not last: %q", args)
				}
			})
		}
	}
}

// effectivePlaybook prints what Ansible itself resolves for the variables the upgrade depends on.
const effectivePlaybook = `- hosts: all
  gather_facts: false
  tasks:
    - name: effective values
      ansible.builtin.debug:
        msg:
          wazuh_upgrade: "{{ wazuh_upgrade | default('UNSET') }}"
          wazuh_docker_version: "{{ wazuh_docker_version | default('UNSET') }}"
          wazuh_ack_rsyslog_downtime_and_replay: "{{ wazuh_ack_rsyslog_downtime_and_replay | default('UNSET') }}"
          stage: "{{ stage | default('UNSET') }}"
          confirm_staging: "{{ confirm_staging | default('UNSET') }}"
          confirm_prod: "{{ confirm_prod | default('UNSET') }}"
          staging_attested_within_hours: "{{ staging_attested_within_hours | default('UNSET') }}"
          wazuh_upgrade_only_from: "{{ wazuh_upgrade_only_from | default('UNSET') }}"
          wazuh_writer_resume_owner: "{{ wazuh_writer_resume_owner | default('UNSET') }}"
          wazuh_confirm_previous_operation_stopped: "{{ wazuh_confirm_previous_operation_stopped | default('UNSET') }}"
`

// realAnsibleEffective runs the real ansible-playbook with the argv the command builds (the playbook swapped for
// effectivePlaybook) and reads back the values Ansible resolves.
func realAnsibleEffective(t *testing.T, argv func(playbook, inv string) []string) map[string]string {
	t.Helper()
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		t.Fatalf("the effective-value oracle needs a real ansible-playbook: %v", err)
	}
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yml")
	playbook := filepath.Join(dir, "effective.yml")
	for path, content := range map[string]string{
		inv:      "all:\n  hosts:\n    mgr-1:\n      ansible_connection: local\n",
		playbook: effectivePlaybook,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command("ansible-playbook", argv(playbook, inv)...)
	command.Dir = dir
	command.Env = append(os.Environ(), "ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "lt"), "ANSIBLE_REMOTE_TEMP="+filepath.Join(dir, "rt"), "ANSIBLE_CONFIG=")
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("ansible-playbook %q: %v\n%s", command.Args, err, out)
	}
	effective := map[string]string{}
	// Ansible prints a value that its templating read as a boolean or a number without quotes.
	for _, m := range regexp.MustCompile(`(?m)^\s+"(\w+)": ("[^"]*"|[^,\s]+),?$`).FindAllStringSubmatch(string(out), -1) {
		effective[m[1]] = strings.ToLower(strings.Trim(m[2], `"`))
	}
	if len(effective) < 10 {
		t.Fatalf("could not read the effective values from:\n%s", out)
	}
	return effective
}

// The oracle: with a vars file full of hostile values, REAL Ansible resolves pilot's fixed values for the argv the
// command builds, and resolves the hostile ones for the opposite order (the control that proves the oracle can tell).
func TestHotfixMgrUpFixedValuesWinUnderRealAnsible(t *testing.T) {
	vars := filepath.Join(t.TempDir(), "main.yaml")
	if err := os.WriteFile(vars, []byte(hostileVarsFile), 0o600); err != nil {
		t.Fatal(err)
	}
	vault := vaultInput{ExtraVarsFile: vars}
	// The fixed input is the command's own (production) list, so a pin that is dropped from it shows up as the
	// vars file's value winning below.
	fixed, err := hotfix.ManagerUpgradeExtraVars("4.14.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		extra []string
		want  map[string]string
		check []bool
	}{
		{"sandbox", append(append([]string{}, fixed...), "stage=sandbox"),
			map[string]string{"wazuh_upgrade": "true", "wazuh_docker_version": "4.14.11", "wazuh_ack_rsyslog_downtime_and_replay": "true", "stage": "sandbox",
				"wazuh_upgrade_only_from": "4.14.1", "wazuh_writer_resume_owner": "", "wazuh_confirm_previous_operation_stopped": "false"}, []bool{true, false}},
		{"staging", append(append([]string{}, fixed...), "stage=staging", "confirm_staging=true"),
			map[string]string{"stage": "staging", "confirm_staging": "true", "wazuh_docker_version": "4.14.11"}, []bool{true}},
		{"prod", append(append([]string{}, fixed...), "stage=prod", "confirm_prod=true", "staging_attested_within_hours=12"),
			map[string]string{"stage": "prod", "confirm_prod": "true", "staging_attested_within_hours": "12", "wazuh_upgrade": "true"}, []bool{true}},
	} {
		for _, check := range tc.check {
			t.Run(fmt.Sprintf("%s check=%v", tc.name, check), func(t *testing.T) {
				got := realAnsibleEffective(t, func(playbook, inv string) []string {
					args := hotfixManagerUpgradeArgs(inv, "mgr-1", tc.extra, vault, check)
					args[0] = playbook
					return args
				})
				for key, want := range tc.want {
					if got[key] != want {
						t.Errorf("real Ansible resolves %s = %q, want pilot's %q (all: %v)", key, got[key], want, got)
					}
				}
			})
		}
	}
	// Control: the opposite order, fixed values first and the vars file last, lets the file win. If this ever
	// stopped being true the oracle above would prove nothing.
	t.Run("control: fixed values first lets the vars file win", func(t *testing.T) {
		extra := append(append([]string{}, fixed...), "stage=sandbox")
		got := realAnsibleEffective(t, func(playbook, inv string) []string {
			args := []string{playbook, "-i", inv, "--limit", "mgr-1"}
			for _, value := range extra {
				args = append(args, "-e", value)
			}
			return append(args, vault.args()...)
		})
		want := map[string]string{"wazuh_upgrade": "false", "wazuh_docker_version": "4.14.9", "wazuh_ack_rsyslog_downtime_and_replay": "false", "stage": "prod",
			"wazuh_upgrade_only_from": "4.14.9", "wazuh_writer_resume_owner": "operator-1", "wazuh_confirm_previous_operation_stopped": "true"}
		for key, w := range want {
			if got[key] != w {
				t.Errorf("control: real Ansible resolves %s = %q, want the file's %q", key, got[key], w)
			}
		}
	})
}

func TestHotfixMgrUpInventoryMustHaveExactlyOneManager(t *testing.T) {
	for _, managers := range [][]string{{}, {"mgr-1", "mgr-2"}} {
		t.Run(fmt.Sprintf("%d managers", len(managers)), func(t *testing.T) {
			// A non-nil empty slice is an explicitly empty group (a nil one defaults to one manager).
			h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{managers: managers})
			hotfixMgrUpForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), "wazuh-manager group 必須恰好有一台主機") {
				t.Fatalf("error = %v\n%s", err, out)
			}
			if got := h.order(); len(got) != 0 {
				t.Fatalf("calls = %q, an inventory without exactly one manager must stop before any Ansible run", got)
			}
		})
	}
}

func TestHotfixMgrUpFlagValidationHappensBeforeAnyCall(t *testing.T) {
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{})
	hotfixMgrUpForceFlag, hotfixMgrUpPreviewOnlyFlag = true, true
	if _, err := h.run(); err == nil || !strings.Contains(err.Error(), "--force 不能與 --preview-only") {
		t.Fatalf("--force --preview-only: error = %v", err)
	}
	hotfixMgrUpForceFlag, hotfixMgrUpPreviewOnlyFlag = false, false
	stageFlag = "prod"
	if _, err := h.run(); err == nil || !strings.Contains(err.Error(), "--staging-attested-within-hours") {
		t.Fatalf("--stage prod without attestation: error = %v", err)
	}
	stageFlag, limitFlag = "", "a b"
	if _, err := h.run(); err == nil || !strings.Contains(err.Error(), "--limit") {
		t.Fatalf("bad --limit: error = %v", err)
	}
	limitFlag = ""
	if _, err := h.run(); err == nil || !strings.Contains(err.Error(), "TTY") {
		t.Fatalf("no TTY and no --force/--preview-only: error = %v", err)
	}
	if got := h.order(); len(got) != 0 {
		t.Fatalf("a rejected invocation ran Ansible: %q", got)
	}
}

// Declining the confirmation (the default answer is No) changes nothing: only the observation and the
// read-only preview happened, the command exits cleanly and says so.
func TestHotfixMgrUpDecliningTheConfirmationChangesNothing(t *testing.T) {
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{})
	hotfixStdinIsTerminal = func() bool { return true }
	activePromptAutomation = &promptAutomation{useDefaults: true}
	out, err := h.run()
	if err != nil {
		t.Fatalf("declining must be a clean exit: %v\n%s", err, out)
	}
	if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check"}) {
		t.Fatalf("calls = %q, want only the observation and the preview", got)
	}
	if !strings.Contains(out, "已取消，沒有變更任何東西") {
		t.Errorf("output does not say nothing was changed:\n%s", out)
	}
}

// --timeout is a ceiling for each Ansible call, and a timeout kills ansible-playbook in the middle of the
// coordinator's transaction, so the default errs on the side of too long.
func TestHotfixMgrUpDefaultTimeoutIsAGenerousCeiling(t *testing.T) {
	flag := hotfixWazuhManagerUpgradeCmd.Flags().Lookup("timeout")
	if flag == nil || flag.DefValue != "3h" {
		t.Fatalf("--timeout default = %v, want 3h", flag)
	}
	got, err := parseDeployTimeout(flag.DefValue)
	if err != nil || got != 3*time.Hour {
		t.Fatalf("the default parses to %v, %v", got, err)
	}
	for _, want := range []string{"上限", "不是預期時間", "約 7 分鐘", "break-glass"} {
		if !strings.Contains(flag.Usage, want) {
			t.Errorf("the --timeout help lacks %q: %s", want, flag.Usage)
		}
	}
	for _, want := range []string{"--timeout（預設 3h）", "上限，不是預期時間", "約 7 分鐘", "最多等兩次", "沒有進展", "break-glass", "寧可上限寬鬆"} {
		if !strings.Contains(hotfixWazuhManagerUpgradeCmd.Long, want) {
			t.Errorf("the command's long help lacks %q", want)
		}
	}
	// A non-positive or unparsable value is refused before anything runs.
	for _, bad := range []string{"0", "-5m", "soon"} {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{})
		hotfixMgrUpForceFlag, hotfixMgrUpTimeoutFlag = true, bad
		if _, err := h.run(); err == nil || !strings.Contains(err.Error(), "--timeout") {
			t.Errorf("--timeout %q: error = %v", bad, err)
		}
		if got := h.order(); len(got) != 0 {
			t.Errorf("--timeout %q ran Ansible: %q", bad, got)
		}
	}
}

func TestHotfixMgrUpIsRegisteredUnderHotfix(t *testing.T) {
	sub, _, err := rootCmd.Find([]string{"hotfix", "wazuh-manager-upgrade"})
	if err != nil || sub != hotfixWazuhManagerUpgradeCmd {
		t.Fatalf("pilot hotfix wazuh-manager-upgrade is not reachable: %v", err)
	}
	if sub.Args == nil {
		t.Errorf("the subcommand must reject positional arguments")
	}
}

type hotfixMgrUpEvent struct {
	typ, step, op string
	payload       map[string]any
	exit          sql.NullInt64
}

// hotfixMgrUpEvents reads back the events of the one run the command recorded (the append-only stream the
// evidence store keeps), in order.
func hotfixMgrUpEvents(t *testing.T, runID string) []hotfixMgrUpEvent {
	t.Helper()
	rows, err := storeDB(t).Query(`SELECT type, COALESCE(step, ''), operation_id, payload_json, exit_code FROM delivery_events WHERE run_id=? ORDER BY seq`, runID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var events []hotfixMgrUpEvent
	for rows.Next() {
		var e hotfixMgrUpEvent
		var payload string
		if err := rows.Scan(&e.typ, &e.step, &e.op, &payload, &e.exit); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(payload), &e.payload); err != nil {
			t.Fatalf("event %s has a payload that is not JSON: %v", e.op, err)
		}
		events = append(events, e)
	}
	return events
}

// hotfixMgrUpSteps is step -> status of the step_finished events of a run.
func hotfixMgrUpSteps(events []hotfixMgrUpEvent) map[string]string {
	steps := map[string]string{}
	for _, e := range events {
		if e.typ == "step_finished" {
			steps[e.step], _ = e.payload["status"].(string)
		}
	}
	return steps
}

// hotfixMgrUpObservation is the hotfix_observation event of one step, or nil.
func hotfixMgrUpObservation(events []hotfixMgrUpEvent, step string) map[string]any {
	for _, e := range events {
		if e.typ == "hotfix_observation" && e.step == step {
			return e.payload
		}
	}
	return nil
}

func hotfixMgrUpForced(t *testing.T, cfg hotfixMgrUpConfig) (*hotfixMgrUpHarness, string, error) {
	t.Helper()
	if cfg.adhoc == nil {
		cfg.adhoc = []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}
	}
	h := newHotfixMgrUpHarness(t, cfg)
	hotfixMgrUpForceFlag = true
	out, err := h.run()
	return h, out, err
}

// H1: the whole chain, and the durable record of it.
func TestHotfixMgrUpRecordsTheWholeChainInTheDeliveryHistory(t *testing.T) {
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{
		{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}})
	// A vars file full of values that must never reach the record.
	vars := filepath.Join(hotfixMgrUpDirFlag, ".vault", "main.yaml")
	if err := os.MkdirAll(filepath.Dir(vars), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vars, []byte("wazuh_writer_resume_owner: sentinel-owner-8841\nsecret_thing: sentinel-secret-8841\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hotfixMgrUpForceFlag = true
	out, err := h.run()
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if h.verifyCalls != 1 {
		t.Errorf("the acceptance ran %d times, want once", h.verifyCalls)
	}
	run := onlyRun(t)
	if run.outcome != "success" || run.exit != 0 {
		t.Fatalf("run = %+v, want a successful delivery record", run)
	}
	events := hotfixMgrUpEvents(t, run.id)
	steps := hotfixMgrUpSteps(events)
	for _, step := range []string{"preview", "apply", "verify", "idempotency"} {
		if steps[step] != "success" {
			t.Errorf("step %s = %q, want success (steps %v)", step, steps[step], steps)
		}
	}
	for step, want := range map[string]map[string]any{
		"observe":             {"status": "success", "release": "4.14.1"},
		"preview-outcome":     {"outcome": "planned-upgrade", "source": "4.14.1", "target": "4.14.11"},
		"apply-outcome":       {"outcome": "upgraded", "source": "4.14.1", "target": "4.14.11"},
		"version-after":       {"release": "4.14.11"},
		"idempotency-outcome": {"outcome": "already-target", "source": "4.14.11", "target": "4.14.11"},
	} {
		got := hotfixMgrUpObservation(events, step)
		for key, value := range want {
			if got[key] != value {
				t.Errorf("observation %s[%s] = %v, want %v (%v)", step, key, got[key], value, got)
			}
		}
	}
	started := events[0]
	if started.typ != "run_started" || started.payload["stage"] != "sandbox" || started.payload["playbook"] != hotfix.WazuhManagerUpgradePlaybook {
		t.Errorf("run_started = %+v", started.payload)
	}
	if hosts, _ := started.payload["hosts"].([]any); len(hosts) != 1 || hosts[0] != "mgr-1" {
		t.Errorf("hosts = %v, want the one manager", started.payload["hosts"])
	}
	metadata, _ := started.payload["metadata"].(map[string]any)
	if metadata["hotfix"] != "wazuh-manager-upgrade" || metadata["target_release"] != "4.14.11" || metadata["mode"] != "force" {
		t.Errorf("metadata = %v", metadata)
	}
	// Nothing from the operator's vars file (or any password) is in the stream.
	var all strings.Builder
	rows, err := storeDB(t).Query(`SELECT payload_json FROM delivery_events`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			t.Fatal(err)
		}
		all.WriteString(payload)
	}
	for _, leaked := range []string{"sentinel-owner-8841", "sentinel-secret-8841"} {
		if strings.Contains(all.String(), leaked) {
			t.Errorf("the delivery record contains %q from the operator's vars file", leaked)
		}
	}
}

// H2: the same-arguments rerun must change nothing and must say already-target.
func TestHotfixMgrUpIdempotencyRerunMustChangeNothingAndReportAlreadyTarget(t *testing.T) {
	changed := strings.Replace(hotfixMgrUpFixture(t, "ansible-version-only-outcome-already-target.txt"), "changed=0", "changed=2", 1)
	for name, tc := range map[string]struct {
		cfg  hotfixMgrUpConfig
		want string
	}{
		"changed":          {hotfixMgrUpConfig{rerunOut: changed}, "changed=2"},
		"not already":      {hotfixMgrUpConfig{rerunOut: hotfixMgrUpFixture(t, "ansible-version-only-outcome-upgraded.txt")}, "必須是 already-target"},
		"no marker":        {hotfixMgrUpConfig{rerunOut: hotfixMgrUpFixture(t, "ansible-recap-manager.txt")}, "PILOT_WAZUH_CENTRAL"},
		"rerun fails":      {hotfixMgrUpConfig{rerunOut: hotfixMgrUpFixture(t, "ansible-coordinator-refusal.txt"), rerunExit: 2}, "冪等重跑的 ansible-playbook 結束碼 2"},
		"no manager recap": {hotfixMgrUpConfig{rerunOut: hotfixMgrUpFixture(t, "ansible-recap-no-hosts.txt")}, "PLAY RECAP 沒有 manager mgr-1"},
	} {
		t.Run(name, func(t *testing.T) {
			h, out, err := hotfixMgrUpForced(t, tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q\n%s", err, tc.want, out)
			}
			if strings.Contains(out, "已升級 4.14.1 → 4.14.11") {
				t.Errorf("a failed idempotency rerun still printed the success line:\n%s", out)
			}
			if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check", "playbook:apply", "ansible", "playbook:rerun"}) {
				t.Errorf("calls = %q (a failed rerun must not trigger anything else, in particular no rollback run)", got)
			}
			run := onlyRun(t)
			if run.outcome != "failed" || run.exit != 1 {
				t.Errorf("run = %+v, want a failed record", run)
			}
			if steps := hotfixMgrUpSteps(hotfixMgrUpEvents(t, run.id)); steps["verify"] != "success" || steps["idempotency"] != "failed" {
				t.Errorf("steps = %v, want verify success and idempotency failed", steps)
			}
		})
	}
}

// H3: an apply that finds the manager already on the target did not upgrade it; it must not say it did.
func TestHotfixMgrUpApplyThatFindsTheTargetIsNotAnUpgrade(t *testing.T) {
	h, out, err := hotfixMgrUpForced(t, hotfixMgrUpConfig{applyOut: hotfixMgrUpFixture(t, "ansible-version-only-outcome-already-target.txt")})
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if strings.Contains(out, "已升級 4.14.1 → 4.14.11") {
		t.Errorf("claims an upgrade this run did not do:\n%s", out)
	}
	for _, want := range []string{"在套用時已是 4.14.11", "這次執行沒有做升級", "already-target"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	run := onlyRun(t)
	if got := hotfixMgrUpObservation(hotfixMgrUpEvents(t, run.id), "apply-outcome"); got["outcome"] != "already-target" {
		t.Errorf("the record does not say the apply found the target: %v", got)
	}
	if got := h.order(); len(got) != 5 {
		t.Errorf("calls = %q: the verification and the rerun still run", got)
	}
}

// The preview already finding the target (somebody else finished the upgrade after the observation): nothing is
// applied, the run is a cancelled record, the command is not an error.
func TestHotfixMgrUpPreviewThatFindsTheTargetAppliesNothing(t *testing.T) {
	h, out, err := hotfixMgrUpForced(t, hotfixMgrUpConfig{previewOut: hotfixMgrUpFixture(t, "ansible-version-only-outcome-already-target.txt")})
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check"}) {
		t.Fatalf("calls = %q, an already-upgraded manager must never reach the apply", got)
	}
	if !strings.Contains(out, "在預覽時已是目標版本") || strings.Contains(out, "已升級") {
		t.Errorf("output = %s", out)
	}
	if run := onlyRun(t); run.outcome != "cancelled" || run.exit != 0 {
		t.Errorf("run = %+v, want a cancelled record", run)
	}
}

// H4: a playbook that exits 0 without the coordinator's report did not run the version-only path.
func TestHotfixMgrUpExitZeroWithoutTheCoordinatorsReportIsNotSuccess(t *testing.T) {
	recap := hotfixMgrUpFixture(t, "ansible-recap-manager.txt")
	for name, tc := range map[string]struct {
		cfg   hotfixMgrUpConfig
		order []string
		want  string
	}{
		"preview": {hotfixMgrUpConfig{previewOut: recap}, []string{"ansible", "playbook:check"}, "預覽：playbook 的輸出沒有 version-only 的 coordinator 回報"},
		"apply":   {hotfixMgrUpConfig{applyOut: recap}, []string{"ansible", "playbook:check", "playbook:apply"}, "套用的 ansible-playbook 結束碼是 0，但playbook 的輸出沒有 version-only 的 coordinator 回報"},
	} {
		t.Run(name, func(t *testing.T) {
			h, out, err := hotfixMgrUpForced(t, tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q\n%s", err, tc.want, out)
			}
			if got := h.order(); !equalStrings(got, tc.order) {
				t.Errorf("calls = %q, want %q", got, tc.order)
			}
			if h.verifyCalls != 0 {
				t.Errorf("the acceptance ran after a run that did not report")
			}
			if run := onlyRun(t); run.outcome != "failed" || run.exit != 1 {
				t.Errorf("run = %+v, want a failed record", run)
			}
		})
	}
	// A report that is there but is not the upgrade that was confirmed is no better.
	wrongSource := func(fixture string) string {
		return strings.Replace(hotfixMgrUpFixture(t, fixture), "source=4.14.1 ", "source=4.14.9 ", 1)
	}
	for name, tc := range map[string]struct {
		cfg  hotfixMgrUpConfig
		want string
	}{
		"preview from another release": {hotfixMgrUpConfig{previewOut: wrongSource("ansible-version-only-outcome-planned-upgrade.txt")}, "與觀察到的 4.14.1 → 4.14.11 不符"},
		"apply from another release":   {hotfixMgrUpConfig{applyOut: wrongSource("ansible-version-only-outcome-upgraded.txt")}, "與確認的 4.14.1 → 4.14.11 不符"},
		"apply that only planned":      {hotfixMgrUpConfig{applyOut: hotfixMgrUpFixture(t, "ansible-version-only-outcome-planned-upgrade.txt")}, "與確認的 4.14.1 → 4.14.11 不符"},
		"preview that already did":     {hotfixMgrUpConfig{previewOut: hotfixMgrUpFixture(t, "ansible-version-only-outcome-upgraded.txt")}, "與觀察到的 4.14.1 → 4.14.11 不符"},
	} {
		t.Run(name, func(t *testing.T) {
			h, out, err := hotfixMgrUpForced(t, tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q\n%s", err, tc.want, out)
			}
			if h.verifyCalls != 0 {
				t.Errorf("the acceptance ran after a mismatching report")
			}
		})
	}
}

// H5: the acceptance rows are part of success, and a failure of them rolls nothing back.
func TestHotfixMgrUpAcceptanceFailureIsAFailureWithoutARollback(t *testing.T) {
	withRow := func(id, status string) []tools.VerifyRow {
		var rows []tools.VerifyRow
		for _, base := range hotfixMgrUpPassingRows("mgr-1") {
			if base.ID == id {
				rows = append(rows, tools.VerifyRow{ID: id, Status: status, Host: "mgr-1", Detail: "probe said no"})
			} else {
				rows = append(rows, base)
			}
		}
		return rows
	}
	for name, tc := range map[string]struct {
		cfg  hotfixMgrUpConfig
		want string
	}{
		"C12 fails":         {hotfixMgrUpConfig{verifyRows: withRow("C12", "fail")}, "C12 在 mgr-1 失敗：probe said no"},
		"C1 fails":          {hotfixMgrUpConfig{verifyRows: withRow("C1", "fail")}, "C1 在 mgr-1 失敗"},
		"C3 skipped":        {hotfixMgrUpConfig{verifyRows: withRow("C3", "skip")}, "C3 的狀態是 skip，不是 pass"},
		"C2 not applicable": {hotfixMgrUpConfig{verifyRows: withRow("C2", "not_applicable")}, "C2 的狀態是 not_applicable"},
		"a row never ran":   {hotfixMgrUpConfig{verifyRows: hotfixMgrUpPassingRows("mgr-1")[:3]}, "C12 沒有在 manager mgr-1 上留下結果"},
		"no rows at all":    {hotfixMgrUpConfig{verifyRows: []tools.VerifyRow{}}, "C1 沒有在 manager mgr-1 上留下結果"},
		"the probe errors":  {hotfixMgrUpConfig{verifyErr: errors.New("ansible exploded")}, "驗收沒能執行，不當作成功（沒有自動回復）：ansible exploded"},
	} {
		t.Run(name, func(t *testing.T) {
			h, out, err := hotfixMgrUpForced(t, tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q\n%s", err, tc.want, out)
			}
			if strings.Contains(out, "已升級 4.14.1 → 4.14.11") {
				t.Errorf("success line printed after a failed acceptance:\n%s", out)
			}
			// The upgrade is done: no further playbook run of any kind (no rerun, no rollback run).
			if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check", "playbook:apply", "ansible"}) {
				t.Errorf("calls = %q, a failed acceptance must stop after the version read-back", got)
			}
			run := onlyRun(t)
			if run.outcome != "failed" || run.exit != 1 {
				t.Errorf("run = %+v, want failed (not rolled_back)", run)
			}
			steps := hotfixMgrUpSteps(hotfixMgrUpEvents(t, run.id))
			if steps["apply"] != "success" || steps["verify"] != "failed" || steps["rollback"] != "" || steps["idempotency"] != "" {
				t.Errorf("steps = %v", steps)
			}
		})
	}
}

// H6: a run that stops before the apply is still one record, with the outcome it really had.
func TestHotfixMgrUpRunsThatChangeNothingAreRecordedToo(t *testing.T) {
	t.Run("preview-only", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{})
		hotfixMgrUpPreviewOnlyFlag = true
		if out, err := h.run(); err != nil {
			t.Fatalf("error = %v\n%s", err, out)
		}
		if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check"}) {
			t.Fatalf("calls = %q", got)
		}
		run := onlyRun(t)
		if run.outcome != "cancelled" || run.exit != 0 {
			t.Fatalf("run = %+v, want a cancelled record", run)
		}
		events := hotfixMgrUpEvents(t, run.id)
		if steps := hotfixMgrUpSteps(events); steps["preview"] != "success" {
			t.Errorf("steps = %v", steps)
		}
		if metadata, _ := events[0].payload["metadata"].(map[string]any); metadata["mode"] != "preview-only" {
			t.Errorf("metadata = %v", metadata)
		}
	})
	t.Run("declined at the prompt", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{})
		hotfixStdinIsTerminal = func() bool { return true }
		activePromptAutomation = &promptAutomation{useDefaults: true}
		if out, err := h.run(); err != nil {
			t.Fatalf("error = %v\n%s", err, out)
		}
		if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check"}) {
			t.Fatalf("calls = %q", got)
		}
		if run := onlyRun(t); run.outcome != "cancelled" || run.exit != 0 {
			t.Fatalf("run = %+v, want a cancelled record", run)
		}
	})
	t.Run("already at the target", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}})
		hotfixMgrUpForceFlag = true
		if out, err := h.run(); err != nil {
			t.Fatalf("error = %v\n%s", err, out)
		}
		run := onlyRun(t)
		if run.outcome != "success" {
			t.Fatalf("run = %+v", run)
		}
		if got := hotfixMgrUpObservation(hotfixMgrUpEvents(t, run.id), "observe"); got["release"] != "4.14.11" {
			t.Errorf("observation = %v", got)
		}
	})
	t.Run("refused version", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, "4.14.9")}}})
		hotfixMgrUpForceFlag = true
		if _, err := h.run(); err == nil {
			t.Fatal("expected a refusal")
		}
		if run := onlyRun(t); run.outcome != "failed" || run.exit != 1 {
			t.Fatalf("run = %+v, want a failed record", run)
		}
	})
	t.Run("unreadable observation", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{{doc: hotfixMgrUpFixture(t, "ansible-adhoc-unreachable.json"), exit: 4}}})
		hotfixMgrUpForceFlag = true
		if _, err := h.run(); err == nil {
			t.Fatal("expected a refusal")
		}
		run := onlyRun(t)
		if run.outcome != "failed" || run.exit != 1 {
			t.Fatalf("run = %+v, want a failed record", run)
		}
		if got := hotfixMgrUpObservation(hotfixMgrUpEvents(t, run.id), "observe"); got["status"] != "failed" {
			t.Errorf("observation = %v", got)
		}
	})
	t.Run("failed preview", func(t *testing.T) {
		h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{previewOut: hotfixMgrUpFixture(t, "ansible-coordinator-refusal.txt"), previewExit: 2})
		hotfixMgrUpForceFlag = true
		if _, err := h.run(); err == nil {
			t.Fatal("expected a refusal")
		}
		run := onlyRun(t)
		if run.outcome != "failed" || run.exit != 1 {
			t.Fatalf("run = %+v", run)
		}
		if steps := hotfixMgrUpSteps(hotfixMgrUpEvents(t, run.id)); steps["preview"] != "failed" || steps["apply"] != "" {
			t.Errorf("steps = %v", steps)
		}
	})
}

// The judge of the acceptance rows: what counts as a pass, and what does not.
func TestJudgeManagerVerifyRows(t *testing.T) {
	want := hotfix.WazuhManagerUpgradeVerifyRows()
	if got := strings.Join(want, ","); got != "C1,C2,C3,C12" {
		t.Fatalf("the acceptance rows are %s, want C1,C2,C3,C12", got)
	}
	pass := hotfixMgrUpPassingRows("mgr-1")
	if err := judgeManagerVerifyRows(pass, "mgr-1", want); err != nil {
		t.Errorf("all rows pass: %v", err)
	}
	other := hotfixMgrUpPassingRows("other-host")
	if err := judgeManagerVerifyRows(other, "mgr-1", want); err == nil || !strings.Contains(err.Error(), "C1 沒有在 manager mgr-1 上留下結果") {
		t.Errorf("rows of another host must not stand for the manager's: %v", err)
	}
	extra := append(append([]tools.VerifyRow{}, pass...), tools.VerifyRow{ID: "C9", Status: "fail", Host: "mgr-1", Detail: "x"})
	if err := judgeManagerVerifyRows(extra, "mgr-1", want); err == nil || !strings.Contains(err.Error(), "C9") {
		t.Errorf("any failing row is a failure: %v", err)
	}
}

// The entry point hands the acceptance everything the sudo password prompt needs. The acceptance itself is tested
// against the real verifier in hotfix_wazuh_manager_upgrade_become_test.go; this is the wiring between the two:
// without Stdin the real acceptance fails with "no readable input" whenever the operator chose --ask-become-pass,
// and no other test of the entry point would notice.
func TestHotfixMgrUpHandsTheAcceptanceTheSudoPasswordPromptInputs(t *testing.T) {
	yes := true
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{adhoc: []hotfixMgrUpAdhoc{{doc: hotfixMgrUpVersionDoc(t, "4.14.1")}, {doc: hotfixMgrUpVersionDoc(t, "4.14.11")}}})
	hotfixStdinIsTerminal = func() bool { return true }
	activePromptAutomation = &promptAutomation{answers: []promptAnswer{
		{PromptID: promptInventory},
		{PromptID: promptVaultNeedFile, Select: "不需要"},
		{PromptID: promptBecomePassword, Confirm: &yes},
		{PromptID: promptStage, Select: "sandbox"},
		{PromptID: promptExecutionConfirmApply, Confirm: &yes},
	}}
	out, err := h.run()
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if len(h.verifyParams) != 1 {
		t.Fatalf("the acceptance ran %d times, want once:\n%s", len(h.verifyParams), out)
	}
	p := h.verifyParams[0]
	if !p.Vault.AskBecomePass {
		t.Errorf("the operator's choice of the sudo password did not reach the acceptance: %+v", p.Vault)
	}
	if p.Stdin == nil || p.Out == nil || p.Timeout != 30*time.Second {
		t.Errorf("the acceptance cannot ask for the password: stdin %v, out %v, timeout %v (want the --timeout of 30s)", p.Stdin, p.Out, p.Timeout)
	}
}
