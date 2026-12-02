package cmd

import (
	"bytes"
	"context"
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
	if cfg.previewOut == "" {
		cfg.previewOut = hotfixMgrUpFixture(t, "ansible-recap-manager.txt")
	}
	if cfg.applyOut == "" {
		cfg.applyOut = hotfixMgrUpFixture(t, "ansible-recap-manager.txt")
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
	// deploy and the other hotfix, and a test that leaves one behind changes the next one.
	prev := struct {
		dir, inv, timeout, stage, attested, limit string
		force, preview                            bool
		tty                                       func() bool
		data                                      string
		prompt                                    *promptAutomation
	}{hotfixMgrUpDirFlag, hotfixMgrUpInventoryFlag, hotfixMgrUpTimeoutFlag, stageFlag, stagingAttestedHoursFlag, limitFlag,
		hotfixMgrUpForceFlag, hotfixMgrUpPreviewOnlyFlag, hotfixStdinIsTerminal, dataDir, activePromptAutomation}
	t.Cleanup(func() {
		hotfixMgrUpDirFlag, hotfixMgrUpInventoryFlag, hotfixMgrUpTimeoutFlag = prev.dir, prev.inv, prev.timeout
		stageFlag, stagingAttestedHoursFlag, limitFlag = prev.stage, prev.attested, prev.limit
		hotfixMgrUpForceFlag, hotfixMgrUpPreviewOnlyFlag, hotfixStdinIsTerminal = prev.force, prev.preview, prev.tty
		dataDir, activePromptAutomation = prev.data, prev.prompt
	})
	dataDir = t.TempDir()
	hotfixMgrUpDirFlag, hotfixMgrUpInventoryFlag, hotfixMgrUpTimeoutFlag = work, "inventory.yml", "30s"
	stageFlag, stagingAttestedHoursFlag, limitFlag = "", "", ""
	hotfixMgrUpForceFlag, hotfixMgrUpPreviewOnlyFlag = false, false
	hotfixStdinIsTerminal = func() bool { return false }
	activePromptAutomation = nil
	return &hotfixMgrUpHarness{t: t, log: logPath}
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
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		switch {
		case strings.HasPrefix(line, "ansible-playbook "):
			if strings.Contains(line, "--check") {
				out = append(out, "playbook:check")
			} else {
				out = append(out, "playbook:apply")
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
	for _, forbidden := range []string{"wazuh_version=", "confirm_", "--tags", "wazuh_recover", "wazuh_writer_resume_owner", "target_group"} {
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
	if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check", "playbook:apply", "ansible"}) {
		t.Fatalf("calls = %q, want observe, preview, apply, then the version read back", got)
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
		"wazuh_ack_rsyslog_downtime_and_replay=true", "wazuh_docker_version=4.14.11", "wazuh_upgrade=true"}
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

func TestHotfixMgrUpApplyFailureIsAnErrorWithTheReasonAndTheBreakGlassPointer(t *testing.T) {
	h := newHotfixMgrUpHarness(t, hotfixMgrUpConfig{applyOut: hotfixMgrUpFixture(t, "ansible-coordinator-refusal.txt"), applyExit: 2})
	hotfixMgrUpForceFlag = true
	out, err := h.run()
	if err == nil {
		t.Fatalf("a failed apply must be an error\n%s", out)
	}
	for _, want := range []string{"套用的 ansible-playbook 結束碼 2", "central refused: only explicit central", "回復舊版本與舊資料", "break-glass", "不要直接重跑"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if got := h.order(); !equalStrings(got, []string{"ansible", "playbook:check", "playbook:apply"}) {
		t.Fatalf("calls = %q, a failed apply is not followed by any success check", got)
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
	if len(calls) != 2 {
		t.Fatalf("calls = %q, want the preview and the apply", calls)
	}
	want := map[string]string{"wazuh_upgrade": "true", "wazuh_docker_version": "4.14.11", "wazuh_ack_rsyslog_downtime_and_replay": "true", "stage": "sandbox"}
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
	extra := append([]string{}, "wazuh_upgrade=true", "wazuh_docker_version=4.14.11", "wazuh_ack_rsyslog_downtime_and_replay=true", "stage=prod", "confirm_prod=true", "staging_attested_within_hours=12")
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
	if len(effective) < 7 {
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
	fixed := []string{"wazuh_upgrade=true", "wazuh_docker_version=4.14.11", "wazuh_ack_rsyslog_downtime_and_replay=true"}
	for _, tc := range []struct {
		name  string
		extra []string
		want  map[string]string
		check []bool
	}{
		{"sandbox", append(append([]string{}, fixed...), "stage=sandbox"),
			map[string]string{"wazuh_upgrade": "true", "wazuh_docker_version": "4.14.11", "wazuh_ack_rsyslog_downtime_and_replay": "true", "stage": "sandbox"}, []bool{true, false}},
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
		want := map[string]string{"wazuh_upgrade": "false", "wazuh_docker_version": "4.14.9", "wazuh_ack_rsyslog_downtime_and_replay": "false", "stage": "prod"}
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
	if flag == nil || flag.DefValue != "2h" {
		t.Fatalf("--timeout default = %v, want 2h", flag)
	}
	got, err := parseDeployTimeout(flag.DefValue)
	if err != nil || got != 2*time.Hour {
		t.Fatalf("the default parses to %v, %v", got, err)
	}
	for _, want := range []string{"上限", "不是預期時間", "約 7 分鐘", "break-glass"} {
		if !strings.Contains(flag.Usage, want) {
			t.Errorf("the --timeout help lacks %q: %s", want, flag.Usage)
		}
	}
	for _, want := range []string{"--timeout（預設 2h）", "上限，不是預期時間", "約 7 分鐘", "break-glass", "寧可上限寬鬆"} {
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
