package cmd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// hotfixMgrUpHarness runs the real `pilot hotfix wazuh-manager-upgrade` entry point against fake
// ansible-inventory, ansible (the ad-hoc read-only observation of the manager) and ansible-playbook binaries
// that log their argv. What the fakes print is the real Ansible capture committed in internal/hotfix/testdata
// (the ad-hoc ansible.posix.json documents, the PLAY RECAP and the playbook's own refusal disclosure), with
// only the field a test varies (the observed release, the exit status) substituted, so the whole path from the
// cobra flags through the parse to the exit status is exercised, not just the parser.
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
	for _, want := range []string{"4.14.1", "4.14.11", "預覽通過", "沒有變更任何東西", "已有主機 rsyslog reader", "不會動轉送設定"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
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

func TestHotfixMgrUpStageIsDecidedBeforeAnyCallAndTravelsWithItsConfirmation(t *testing.T) {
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

func TestHotfixMgrUpIsRegisteredUnderHotfix(t *testing.T) {
	sub, _, err := rootCmd.Find([]string{"hotfix", "wazuh-manager-upgrade"})
	if err != nil || sub != hotfixWazuhManagerUpgradeCmd {
		t.Fatalf("pilot hotfix wazuh-manager-upgrade is not reachable: %v", err)
	}
	if sub.Args == nil {
		t.Errorf("the subcommand must reject positional arguments")
	}
}
