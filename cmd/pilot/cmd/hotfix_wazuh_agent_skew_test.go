package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/kjelly/pilot/internal/hotfix"
)

// hotfixSkewHarness runs the real `pilot hotfix wazuh-agent-skew` entry point against a fake
// ansible-playbook. The playbook's stdout is the real ansible capture of the playbook's own
// marker tasks (internal/hotfix/testdata, kept equal to the playbook by internal/spec
// TestWazuhAgentHotfixMarkersAreTheRealCapture), so the whole path from the cobra flags through
// the parse to the exit status is exercised, not just the parser. The capture has four agent hosts:
// agent-new (newer than the manager), agent-ok (compatible), agent-none (no agent) and agent-left
// (no package, audit plugin still running: residue).
type hotfixSkewHarness struct {
	t       *testing.T
	argsLog string
	envLog  string
}

func newHotfixSkewHarness(t *testing.T, observeOut, applyOut string, observeExit, applyExit int) *hotfixSkewHarness {
	t.Helper()
	bin := t.TempDir()
	work := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(work, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	observe := write("observe.out", observeOut)
	apply := write("apply.out", applyOut)
	argsLog := filepath.Join(work, "args.log")
	envLog := filepath.Join(work, "env.log")
	inventory := `{"_meta":{"hostvars":{}},"all":{"children":["wazuh-fim","wazuh-manager"]},` +
		`"wazuh-fim":{"hosts":["agent-new","agent-ok","agent-none","agent-left"]},"wazuh-manager":{"hosts":["mgr-1"]}}`
	files := map[string]string{
		"ansible-inventory": "#!/bin/sh\nprintf '%s\\n' '" + inventory + "'\n",
		"ansible-playbook": `#!/bin/sh
echo "$*" >> '` + argsLog + `'
env | grep '^ANSIBLE_' | sort | tr '\n' ' ' >> '` + envLog + `'
echo >> '` + envLog + `'
case "$*" in
  *pilot_hotfix_mode=observe*) cat '` + observe + `'; exit ` + strconv.Itoa(observeExit) + ` ;;
  *) cat '` + apply + `'; exit ` + strconv.Itoa(applyExit) + ` ;;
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
	prev := struct {
		dir, inv, timeout, stage, attested, limit string
		force, preview                            bool
		tty                                       func() bool
		data                                      string
		prompt                                    *promptAutomation
	}{hotfixSkewDirFlag, hotfixSkewInventoryFlag, hotfixSkewTimeoutFlag, stageFlag, stagingAttestedHoursFlag, limitFlag,
		hotfixSkewForceFlag, hotfixSkewPreviewOnlyFlag, hotfixStdinIsTerminal, dataDir, activePromptAutomation}
	t.Cleanup(func() {
		hotfixSkewDirFlag, hotfixSkewInventoryFlag, hotfixSkewTimeoutFlag = prev.dir, prev.inv, prev.timeout
		stageFlag, stagingAttestedHoursFlag, limitFlag = prev.stage, prev.attested, prev.limit
		hotfixSkewForceFlag, hotfixSkewPreviewOnlyFlag, hotfixStdinIsTerminal = prev.force, prev.preview, prev.tty
		dataDir, activePromptAutomation = prev.data, prev.prompt
	})
	dataDir = t.TempDir()
	hotfixSkewDirFlag, hotfixSkewInventoryFlag, hotfixSkewTimeoutFlag = work, "inventory.yml", "30s"
	stageFlag, stagingAttestedHoursFlag, limitFlag = "", "", ""
	hotfixSkewForceFlag, hotfixSkewPreviewOnlyFlag = false, false
	hotfixStdinIsTerminal = func() bool { return false }
	activePromptAutomation = nil
	return &hotfixSkewHarness{t: t, argsLog: argsLog, envLog: envLog}
}

func (h *hotfixSkewHarness) run() (string, error) {
	h.t.Helper()
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	err := runHotfixWazuhAgentSkew(cmd, nil)
	return out.String(), err
}

// calls returns one entry per ansible-playbook invocation.
func (h *hotfixSkewHarness) calls() []string {
	h.t.Helper()
	data, err := os.ReadFile(h.argsLog)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

// envs returns the ANSIBLE_* environment of each ansible-playbook invocation, one entry per start.
func (h *hotfixSkewHarness) envs() []string {
	h.t.Helper()
	data, err := os.ReadFile(h.envLog)
	if err != nil {
		h.t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func realHotfixMarkers(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "hotfix", "testdata", "ansible-debug-markers.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func withoutLines(text, marker string) string {
	var keep []string
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, marker) {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}

func TestHotfixSkewPreviewOnlyPlansAndChangesNothing(t *testing.T) {
	markers := realHotfixMarkers(t)
	h := newHotfixSkewHarness(t, markers, markers, 0, 0)
	hotfixSkewPreviewOnlyFlag = true
	out, err := h.run()
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	calls := h.calls()
	if len(calls) != 1 || !strings.Contains(calls[0], "pilot_hotfix_mode=observe") {
		t.Fatalf("ansible-playbook calls = %q, want exactly the read-only observe run", calls)
	}
	if !strings.Contains(calls[0], "playbooks/apply/wazuh-fim-agent-skew-hotfix.yml") {
		t.Errorf("wrong playbook: %q", calls[0])
	}
	for _, want := range []string{"agent-new", "4.14.9-1", "agent-left", "清除遺留的 audit plugin（套件已不在）",
		"2 台主機需要處理（移除 agent 1 台、清除遺留 audit plugin 1 台）", "沒有變更任何東西"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestHotfixSkewNothingNewerAsksNothingAndRunsNothing(t *testing.T) {
	markers := strings.ReplaceAll(strings.ReplaceAll(realHotfixMarkers(t), "skewed=true", "skewed=false"), "residue=true", "residue=false")
	h := newHotfixSkewHarness(t, markers, markers, 0, 0)
	hotfixSkewForceFlag = true
	out, err := h.run()
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	if calls := h.calls(); len(calls) != 1 {
		t.Fatalf("calls = %q, want only the observe run when nothing needs the hotfix", calls)
	}
	if !strings.Contains(out, "什麼都不需要做") {
		t.Errorf("output lacks the nothing-to-do message:\n%s", out)
	}
}

func TestHotfixSkewForceObservesThenAppliesWithTheStage(t *testing.T) {
	markers := realHotfixMarkers(t)
	h := newHotfixSkewHarness(t, markers, markers, 0, 0)
	hotfixSkewForceFlag = true
	out, err := h.run()
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	calls := h.calls()
	if len(calls) != 2 {
		t.Fatalf("calls = %q, want observe then apply", calls)
	}
	if strings.Contains(calls[1], "pilot_hotfix_mode=observe") || !strings.Contains(calls[1], "stage=sandbox") {
		t.Errorf("apply call = %q, want stage=sandbox and no observe mode", calls[1])
	}
	if !strings.Contains(out, "已移除 agent：agent-new") || !strings.Contains(out, "pilot deploy") {
		t.Errorf("output lacks the result and the redeploy hint:\n%s", out)
	}
	// the residue host is reported on its own line and is not counted among the removed agents
	if !strings.Contains(out, "已清除遺留的 audit plugin（套件先前已移除）：agent-left") || strings.Contains(out, "已移除 agent：agent-left") {
		t.Errorf("the residue host is not reported as cleaned:\n%s", out)
	}
}

// What the operator confirmed (every actionable host of the plan, skewed and residue alike) is handed to the
// apply run as a JSON object value, so a host that became actionable after the plan refuses the run before
// anything is changed; the read-only observe run carries no such restriction (and no stage flags).
func TestHotfixSkewHandsTheConfirmedHostsToTheApplyRunOnly(t *testing.T) {
	markers := realHotfixMarkers(t)
	h := newHotfixSkewHarness(t, markers, markers, 0, 0)
	hotfixSkewForceFlag = true
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	calls := h.calls()
	if len(calls) != 2 {
		t.Fatalf("calls = %q", calls)
	}
	const want = `{"pilot_hotfix_confirmed_hosts":["agent-left","agent-new"]}`
	if !strings.Contains(calls[1], "-e "+want) {
		t.Errorf("the apply call does not carry the confirmed hosts as a JSON object value %s: %q", want, calls[1])
	}
	if strings.Contains(calls[0], "pilot_hotfix_confirmed_hosts") {
		t.Errorf("the observe call must not carry the confirmed hosts: %q", calls[0])
	}
	if strings.Contains(calls[1], "pilot_hotfix_confirmed_hosts=") {
		t.Errorf("the confirmed hosts must never be passed as key=[...]: %q", calls[1])
	}
}

// The apply run is bound to the STATE the operator confirmed, not only to the hosts (issue #522): the manager's
// release and, per host, its kind, installed version and enrollment, as one JSON object value. The observe run, which
// makes the plan, carries none of it. Every field is what the plan the operator saw said.
func TestHotfixSkewBindsTheApplyRunToTheConfirmedState(t *testing.T) {
	markers := realHotfixMarkers(t)
	h := newHotfixSkewHarness(t, markers, markers, 0, 0)
	hotfixSkewForceFlag = true
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	calls := h.calls()
	if len(calls) != 2 {
		t.Fatalf("calls = %q", calls)
	}
	value := confirmedPlanArg(t, calls[1])
	var parsed map[string]hotfix.ConfirmedPlan
	if err := json.Unmarshal([]byte(value), &parsed); err != nil {
		t.Fatalf("the confirmed plan is not a JSON object: %v: %s", err, value)
	}
	want := hotfix.ConfirmedPlan{
		Manager: hotfix.ConfirmedManager{Host: "mgr-1", Version: "4.14.1"},
		Hosts: map[string]hotfix.ConfirmedHost{
			"agent-new":  {Kind: hotfix.KindSkewed, Installed: "4.14.9-1", Registration: &hotfix.ConfirmedRegistration{ID: "003", Name: "agent-new"}},
			"agent-left": {Kind: hotfix.KindResidue},
		},
	}
	if !reflect.DeepEqual(parsed[hotfix.ConfirmedPlanVar], want) {
		t.Errorf("the apply run was bound to %+v, want what the plan said: %+v", parsed[hotfix.ConfirmedPlanVar], want)
	}
	if strings.Contains(calls[0], hotfix.ConfirmedPlanVar) {
		t.Errorf("the observe run must not carry the confirmed plan: %q", calls[0])
	}
	if strings.Contains(calls[1], hotfix.ConfirmedPlanVar+"=") {
		t.Errorf("the confirmed plan must never be passed as key=value: %q", calls[1])
	}
}

// confirmedPlanArg returns the `-e` value that carries the confirmed plan in a recorded ansible-playbook argv line.
func confirmedPlanArg(t *testing.T, call string) string {
	t.Helper()
	i := strings.Index(call, `{"`+hotfix.ConfirmedPlanVar+`"`)
	if i < 0 {
		t.Fatalf("the apply call does not carry the confirmed plan: %q", call)
	}
	value := call[i:]
	// the plan is the last JSON object before the next argument (no argument of the apply call follows it but --ask-become-pass)
	depth := 0
	for j, r := range value {
		switch r {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return value[:j+1]
			}
		}
	}
	t.Fatalf("an unterminated JSON value in %q", call)
	return ""
}

// The operator's vars file is still loaded, but pilot's own values come after it: Ansible gives the last -e the highest
// precedence, so a vars file cannot replace the stage and its confirmations, the observation mode, or the confirmed
// plan (the agent-skew half of #494; pilot deploy's own order is a separate defect and is not touched). The opposite
// order is what base did, and is shown here to be what would let the file win.
func TestHotfixSkewPutsItsOwnValuesAfterTheVarsFile(t *testing.T) {
	markers := realHotfixMarkers(t)
	h := newHotfixSkewHarness(t, markers, markers, 0, 0)
	hotfixSkewForceFlag = true
	vaultDir := filepath.Join(hotfixSkewDirFlag, ".vault")
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	varsFile := filepath.Join(vaultDir, "main.yaml")
	if err := os.WriteFile(varsFile, []byte("stage: sandbox\npilot_hotfix_mode: observe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	calls := h.calls()
	if len(calls) != 2 {
		t.Fatalf("calls = %q", calls)
	}
	for i, call := range calls {
		fileAt := strings.Index(call, "-e @"+varsFile)
		if fileAt < 0 {
			t.Fatalf("call %d does not load the operator's vars file: %q", i, call)
		}
		for _, own := range []string{"pilot_hotfix_mode=observe", "stage=sandbox", hotfix.ConfirmedHostsVar, hotfix.ConfirmedPlanVar} {
			at := strings.LastIndex(call, own)
			if at < 0 {
				continue
			}
			if at < fileAt {
				t.Errorf("call %d puts %s BEFORE the vars file, so the file wins over pilot's value: %q", i, own, call)
			}
		}
	}
	// what the file could otherwise have overridden is really there, after it
	if !strings.Contains(calls[0], "pilot_hotfix_mode=observe") || !strings.Contains(calls[1], "stage=sandbox") || !strings.Contains(calls[1], hotfix.ConfirmedPlanVar) {
		t.Errorf("the observe or apply call lacks pilot's own values: %q", calls)
	}
}

// From the real cobra entry: the flags the operator typed reach the playbook's argv, and the plan the operator saw
// reaches the apply run as the state it is bound to (section 5.15: from the real entry to the playbook's argv).
func TestHotfixSkewFromTheCobraEntryReachesThePlaybookArgv(t *testing.T) {
	markers := realHotfixMarkers(t)
	h := newHotfixSkewHarness(t, markers, markers, 0, 0)
	var out bytes.Buffer
	rootCmd.SetArgs([]string{"--data-dir", dataDir, "hotfix", "wazuh-agent-skew", "--force", "--dir", hotfixSkewDirFlag, "-i", "inventory.yml",
		"--stage", "prod", "--staging-attested-within-hours", "12", "--limit", "agent-new,agent-left"})
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	hotfixStdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { rootCmd.SetArgs(nil) })
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("Execute() error = %v\n%s", err, out.String())
	}
	calls := h.calls()
	if len(calls) != 2 {
		t.Fatalf("calls = %q", calls)
	}
	for _, want := range []string{"--limit agent-new,agent-left", "stage=prod", "confirm_prod=true", "staging_attested_within_hours=12", hotfix.ConfirmedPlanVar, hotfix.ConfirmedHostsVar} {
		if !strings.Contains(calls[1], want) {
			t.Errorf("the apply argv lacks %q: %q", want, calls[1])
		}
	}
}

// A run whose report is not the state the operator confirmed is a FAILURE that says why, never a success, even when
// ansible-playbook exited 0 and every host reported done (issue #522: the second check, on what the run printed).
func TestHotfixSkewFailsWhenTheRunIsNotWhatTheOperatorConfirmed(t *testing.T) {
	markers := realHotfixMarkers(t)
	cases := []struct {
		name  string
		apply string
		why   string
	}{
		{"the apply run saw another manager release", strings.ReplaceAll(markers, "PILOT_HOTFIX_MANAGER host=mgr-1 version=4.14.1", "PILOT_HOTFIX_MANAGER host=mgr-1 version=4.14.9"), "release 4.14.9"},
		{"the apply run used another manager host", strings.ReplaceAll(markers, "PILOT_HOTFIX_MANAGER host=mgr-1", "PILOT_HOTFIX_MANAGER host=mgr-2"), "manager mgr-2"},
		{"a planned host is compatible when the apply run looks at it",
			strings.ReplaceAll(strings.ReplaceAll(markers, "host=agent-new installed=4.14.9-1 skewed=true", "host=agent-new installed=4.14.1-1 skewed=false"),
				"PILOT_HOTFIX_RESULT host=agent-new outcome=removed", "PILOT_HOTFIX_RESULT host=agent-new outcome=would-remove"), "compatible"},
		{"the removal found another version than the plan",
			strings.ReplaceAll(markers, "outcome=removed kind=skewed source=4.14.9-1", "outcome=removed kind=skewed source=4.14.10-1"), "agent version 4.14.10-1"},
		{"the removal was made against another manager release",
			strings.ReplaceAll(markers, "kind=skewed source=4.14.9-1 manager=4.14.1", "kind=skewed source=4.14.9-1 manager=4.14.9"), "manager release 4.14.9"},
		{"the removal acted on another enrollment",
			strings.ReplaceAll(markers, "manager=4.14.1 registration=003:agent-new", "manager=4.14.1 registration=007:agent-new"), "enrollment 007:agent-new"},
		{"a result nobody defined the outcome of",
			strings.ReplaceAll(markers, "PILOT_HOTFIX_RESULT host=agent-new outcome=removed", "PILOT_HOTFIX_RESULT host=agent-new outcome=removd"), `"removd"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHotfixSkewHarness(t, markers, tc.apply, 0, 0)
			hotfixSkewForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), "與你確認過的計畫不符") || !strings.Contains(err.Error(), tc.why) {
				t.Fatalf("error = %v, want a failure that says the run is not the confirmed plan (%s)\n%s", err, tc.why, out)
			}
			if strings.Contains(out, "接著用 pilot deploy") {
				t.Errorf("a run that did not match the plan was told to go on to pilot deploy:\n%s", out)
			}
		})
	}
}

// A refusal because the state changed after the confirmation says so and what to do next (the typed texts are the
// helper's own, documented in the runbook); an unrelated failure gets no such hint.
func TestHotfixSkewSaysWhenTheStateChangedAfterTheConfirmation(t *testing.T) {
	markers := realHotfixMarkers(t)
	for _, text := range []string{hotfix.RefuseAgentChanged + " (kind)", hotfix.RefuseManagerChanged + " (release)"} {
		t.Run(text, func(t *testing.T) {
			h := newHotfixSkewHarness(t, markers, "fatal: [agent-new]: FAILED! => {\"msg\": \""+text+"\"}\n", 0, 2)
			hotfixSkewForceFlag = true
			_, err := h.run()
			if err == nil || !strings.Contains(err.Error(), "確認計畫之後狀態改變了") || !strings.Contains(err.Error(), "重新執行同一個指令") {
				t.Fatalf("error = %v, want the state-changed hint", err)
			}
			// a bare failure line has no banner and no recap: nothing proves where it stopped
			if strings.Contains(err.Error(), "沒有任何主機被動到") || !strings.Contains(err.Error(), "pilot deploy --component wazuh-fim") {
				t.Errorf("output without positive evidence was promised to have touched nothing:\n%v", err)
			}
		})
	}
	h := newHotfixSkewHarness(t, markers, "fatal: [agent-new]: FAILED! => {\"msg\": \"something else\"}\n", 0, 2)
	hotfixSkewForceFlag = true
	if _, err := h.run(); err == nil || strings.Contains(err.Error(), "確認計畫之後狀態改變了") {
		t.Fatalf("an unrelated failure must not get the state-changed hint: %v", err)
	}
}

func realHotfixSkewApplyFailure(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "hotfix", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// What a "the state changed after you confirmed" refusal says about the failing host depends on where the run
// stopped (kjelly/pilot#522 review): a refusal of the read-only play touched nothing, but one of the play that
// changes hosts can come after the agent was stopped and deregistered (the manager's release is re-read after the
// deregistration), and then it must not promise "nothing was touched" and must say that pilot deploy enrolls the
// host again when a rerun has nothing to do. Both outputs are real ansible-playbook renderings (testdata/README.md).
func TestHotfixSkewSaysWhatAStateChangedRefusalLeftBehind(t *testing.T) {
	markers := realHotfixMarkers(t)
	run := func(t *testing.T, applyOut string) string {
		t.Helper()
		h := newHotfixSkewHarness(t, markers, applyOut, 0, 2)
		hotfixSkewForceFlag = true
		_, err := h.run()
		if err == nil || !strings.Contains(err.Error(), "確認計畫之後狀態改變了") {
			t.Fatalf("error = %v, want the state-changed hint", err)
		}
		return err.Error()
	}

	t.Run("proven to be the read-only play (pinned default format): nothing was touched", func(t *testing.T) {
		msg := run(t, realHotfixSkewApplyFailure(t, "ansible-skew-apply-failed-before-removal-play.txt"))
		for _, want := range []string{"沒有任何主機被動到", "重新執行同一個指令"} {
			if !strings.Contains(msg, want) {
				t.Errorf("hint lacks %q:\n%s", want, msg)
			}
		}
		if strings.Contains(msg, "pilot deploy") || strings.Contains(msg, "已取消登記") {
			t.Errorf("a refusal before any change was told to re-enroll a host:\n%s", msg)
		}
	})

	// Output that is not the pinned default format has no play banners: the absence of the removal play's banner is
	// not evidence (kjelly/pilot#522 merge-gate round 2). Real json and minimal callback renderings of the same two
	// stand-in playbooks; none of them may promise that nothing was touched.
	conservative := func(t *testing.T, applyOut string) {
		t.Helper()
		msg := run(t, applyOut)
		for _, want := range []string{"不要假設被拒絕的那台沒有被動到", "pilot deploy --component wazuh-fim", "剩餘時間窗"} {
			if !strings.Contains(msg, want) {
				t.Errorf("hint lacks %q:\n%s", want, msg)
			}
		}
		if strings.Contains(msg, "沒有任何主機被動到") {
			t.Errorf("output without positive evidence was promised to have touched nothing:\n%s", msg)
		}
	}
	for _, c := range []struct{ name, fixture string }{
		{"json callback, refusal in the removal play", "ansible-skew-apply-failed-in-removal-play-json-callback.json"},
		{"json callback, refusal in the read-only play", "ansible-skew-apply-failed-before-removal-play-json-callback.json"},
		{"minimal callback, refusal in the removal play", "ansible-skew-apply-failed-in-removal-play-minimal-callback.txt"},
		{"minimal callback, refusal in the read-only play", "ansible-skew-apply-failed-before-removal-play-minimal-callback.txt"},
	} {
		t.Run(c.name+": the conservative text", func(t *testing.T) {
			conservative(t, realHotfixSkewApplyFailure(t, c.fixture))
		})
	}
	t.Run("the refusal text only on stderr and an empty stdout: the conservative text", func(t *testing.T) {
		h := newHotfixSkewHarness(t, realHotfixMarkers(t), "", 0, 2)
		// the harness prints the apply file on stdout; replace the fake with one that refuses on stderr only
		bin := t.TempDir()
		script := "#!/bin/sh\ncase \"$*\" in\n  *pilot_hotfix_mode=observe*) cat '" + filepath.Join(filepath.Dir(h.argsLog), "observe.out") + "'; exit 0 ;;\n" +
			"  *) echo '" + hotfix.RefuseManagerChanged + "' >&2; exit 2 ;;\nesac\n"
		if err := os.WriteFile(filepath.Join(bin, "ansible-playbook"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		hotfixSkewForceFlag = true
		_, err := h.run()
		if err == nil || !strings.Contains(err.Error(), "確認計畫之後狀態改變了") {
			t.Fatalf("error = %v, want the state-changed hint", err)
		}
		if strings.Contains(err.Error(), "沒有任何主機被動到") || !strings.Contains(err.Error(), "pilot deploy --component wazuh-fim") {
			t.Errorf("empty stdout was promised to have touched nothing:\n%v", err)
		}
	})

	t.Run("in the play that changes hosts: the host may be stopped and deregistered", func(t *testing.T) {
		msg := run(t, realHotfixSkewApplyFailure(t, "ansible-skew-apply-failed-in-removal-play.txt"))
		for _, want := range []string{"不要假設被拒絕的那台沒有被動到", "停止", "取消登記", "不會接續", "pilot deploy --component wazuh-fim", "剩餘時間窗"} {
			if !strings.Contains(msg, want) {
				t.Errorf("hint lacks %q:\n%s", want, msg)
			}
		}
		if strings.Contains(msg, "沒有任何主機被動到") || strings.Contains(msg, "沒有被動到（") {
			t.Errorf("a refusal after the removal play started was promised to have touched nothing:\n%s", msg)
		}
	})

	t.Run("a masked play banner is not read as the read-only play", func(t *testing.T) {
		out := strings.Replace(realHotfixSkewApplyFailure(t, "ansible-skew-apply-failed-in-removal-play.txt"), "PLAY [Wazuh agent skew hotfix \u2014 remove", "PLAY [$REDACTED$ \u2014 remove", 1)
		if msg := run(t, out); strings.Contains(msg, "沒有任何主機被動到") {
			t.Errorf("a masked banner was read as the read-only play:\n%s", msg)
		}
		out = strings.Replace(realHotfixSkewApplyFailure(t, "ansible-skew-apply-failed-before-removal-play.txt"), "PLAY [Wazuh", "PLAY [$REDACTED$", 1)
		if msg := run(t, out); strings.Contains(msg, "沒有任何主機被動到") {
			t.Errorf("a masked read-only banner was promised to have touched nothing:\n%s", msg)
		}
	})
}

// Every ansible-playbook this command starts (the observe run and the apply run) gets the output format the
// readers were written for, whatever the operator's shell selected: environment variables outrank ansible.cfg, so
// the pin has to be in the child's environment (kjelly/pilot#522 merge-gate round 2).
func TestHotfixSkewPinsTheOutputFormatOfEveryPlaybookRun(t *testing.T) {
	t.Setenv("ANSIBLE_STDOUT_CALLBACK", "ansible.posix.json")
	t.Setenv("ANSIBLE_CALLBACK_RESULT_FORMAT", "yaml")
	t.Setenv("ANSIBLE_FORCE_COLOR", "1")
	h := newHotfixSkewHarness(t, realHotfixMarkers(t), realHotfixMarkers(t), 0, 0)
	hotfixSkewForceFlag = true
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	envs := h.envs()
	if len(envs) != 2 {
		t.Fatalf("ansible-playbook started %d times, want the observe run and the apply run: %q", len(envs), envs)
	}
	for i, env := range envs {
		for _, want := range []string{"ANSIBLE_STDOUT_CALLBACK=default ", "ANSIBLE_CALLBACK_RESULT_FORMAT=json ", "ANSIBLE_NOCOLOR=1 ", "ANSIBLE_FORCE_COLOR=0 "} {
			if !strings.Contains(env+" ", want) {
				t.Errorf("run %d did not get %q: %s", i+1, strings.TrimSpace(want), env)
			}
		}
	}
}

// The pin works against a real ansible-playbook: an ANSIBLE_CONFIG that selects the minimal callback (which prints
// no play banners) is overridden by the environment this command builds, so the banners the hint reads are there.
func TestHotfixSkewOutputEnvBeatsAnsibleConfigUnderRealAnsible(t *testing.T) {
	bin, err := exec.LookPath("ansible-playbook")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("ansible-playbook is required in CI: %v", err)
		}
		t.Skip("ansible-playbook not installed")
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg := write("ansible.cfg", "[defaults]\nstdout_callback = minimal\n")
	inv := write("inv.ini", "h1 ansible_connection=local\n")
	play := write("play.yml", "- name: "+hotfix.ObservePlayName+"\n  hosts: all\n  gather_facts: false\n  tasks:\n    - ansible.builtin.debug: {msg: observed}\n")
	run := func(env []string) string {
		cmd := exec.Command(bin, "-i", inv, play)
		cmd.Env = append(append(os.Environ(), "ANSIBLE_CONFIG="+cfg, "ANSIBLE_HOME="+t.TempDir()), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ansible-playbook: %v\n%s", err, out)
		}
		return string(out)
	}
	if out := run(nil); strings.Contains(out, "PLAY [") {
		t.Fatalf("the control (minimal callback from ansible.cfg) printed a banner, so this test shows nothing:\n%s", out)
	}
	if out := run(hotfixSkewOutputEnv); !strings.Contains(out, "PLAY ["+hotfix.ObservePlayName+"]") || !strings.Contains(out, "PLAY RECAP") {
		t.Fatalf("the pinned environment did not give the default callback's banners:\n%s", out)
	}
}

// Only a residue host needs the hotfix: it is planned, confirmed and reported as a cleanup, never as a
// removed agent, and the prompt does not tell the operator a package will be uninstalled.
func TestHotfixSkewResidueOnlyIsPlannedAndReportedAsACleanup(t *testing.T) {
	markers := strings.ReplaceAll(realHotfixMarkers(t), "skewed=true", "skewed=false")
	// agent-new is not skewed in this plan, so the apply run does not remove it either
	h := newHotfixSkewHarness(t, markers, withoutLines(markers, "PILOT_HOTFIX_RESULT host=agent-new"), 0, 0)
	hotfixSkewForceFlag = true
	out, err := h.run()
	if err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	calls := h.calls()
	if len(calls) != 2 || !strings.Contains(calls[1], `{"pilot_hotfix_confirmed_hosts":["agent-left"]}`) {
		t.Fatalf("calls = %q, want observe then an apply for the residue host alone", calls)
	}
	if strings.Contains(out, "已移除 agent：") {
		t.Errorf("a residue host is reported as a removed agent:\n%s", out)
	}
	if !strings.Contains(out, "已清除遺留的 audit plugin") || !strings.Contains(out, "agent-left") {
		t.Errorf("the cleanup is not reported:\n%s", out)
	}
	if text := hotfixSkewConfirmText(0, 1); strings.Contains(text, "卸載") || !strings.Contains(text, "audit plugin") {
		t.Errorf("the prompt for a residue-only plan is wrong: %q", text)
	}
	if text := hotfixSkewConfirmText(2, 0); !strings.Contains(text, "不可復原") || strings.Contains(text, "audit plugin") {
		t.Errorf("the prompt for a skewed-only plan is wrong: %q", text)
	}
	if text := hotfixSkewConfirmText(2, 1); !strings.Contains(text, "3 台") || !strings.Contains(text, "audit plugin") || !strings.Contains(text, "不可復原") {
		t.Errorf("the prompt for a mixed plan is wrong: %q", text)
	}
}

// An apply run whose report cannot be read (a playbook that does not say whether a host was residue) is
// refused, never taken as success.
func TestHotfixSkewRefusesAnApplyReportItCannotRead(t *testing.T) {
	markers := realHotfixMarkers(t)
	for name, bad := range map[string]string{
		"a state line without the residue field": strings.ReplaceAll(markers, " residue=true", ""),
		"a result line without the kind":         strings.ReplaceAll(markers, "outcome=removed kind=residue", "outcome=removed"),
		"a result line of the old shape":         strings.ReplaceAll(markers, "outcome=removed kind=residue source=none manager=4.14.1", "outcome=removed residue=true"),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHotfixSkewHarness(t, markers, bad, 0, 0)
			hotfixSkewForceFlag = true
			out, err := h.run()
			if err == nil || !strings.Contains(err.Error(), "不當作成功") {
				t.Fatalf("error = %v, want a refusal to count an unreadable report as success\n%s", err, out)
			}
		})
	}
}

func TestHotfixSkewPassesLimitAndStageToThePlaybook(t *testing.T) {
	markers := realHotfixMarkers(t)
	h := newHotfixSkewHarness(t, markers, markers, 0, 0)
	hotfixSkewForceFlag = true
	limitFlag, stageFlag, stagingAttestedHoursFlag = "agent-new", "prod", "12"
	if out, err := h.run(); err != nil {
		t.Fatalf("error = %v\n%s", err, out)
	}
	calls := h.calls()
	if len(calls) != 2 {
		t.Fatalf("calls = %q", calls)
	}
	for i, call := range calls {
		if !strings.Contains(call, "--limit agent-new") {
			t.Errorf("call %d lacks --limit: %q", i, call)
		}
	}
	for _, want := range []string{"stage=prod", "confirm_prod=true", "staging_attested_within_hours=12"} {
		if !strings.Contains(calls[1], want) {
			t.Errorf("apply call lacks %q: %q", want, calls[1])
		}
	}
	if strings.Contains(calls[0], "stage=") {
		t.Errorf("the read-only observe run must not carry stage flags: %q", calls[0])
	}
}

// Success is only what the run reported: a planned host the apply never reported removed
// makes the command fail, and the failing exit codes are surfaced instead of swallowed.
func TestHotfixSkewFailsWhenAHostIsNotReportedRemoved(t *testing.T) {
	markers := realHotfixMarkers(t)
	noResult := withoutLines(markers, "PILOT_HOTFIX_RESULT")
	h := newHotfixSkewHarness(t, markers, noResult, 0, 0)
	hotfixSkewForceFlag = true
	out, err := h.run()
	if err == nil || !strings.Contains(err.Error(), "agent-new") || !strings.Contains(err.Error(), "agent-left") {
		t.Fatalf("error = %v, want a failure naming agent-new and agent-left\n%s", err, out)
	}
	if !strings.Contains(out, "沒有回報完成") {
		t.Errorf("output does not say the host was not reported done:\n%s", out)
	}
}

func TestHotfixSkewSurfacesAFailedPlaybookExit(t *testing.T) {
	markers := realHotfixMarkers(t)
	t.Run("observe fails: nothing is applied", func(t *testing.T) {
		h := newHotfixSkewHarness(t, markers, markers, 2, 0)
		hotfixSkewForceFlag = true
		if _, err := h.run(); err == nil || !strings.Contains(err.Error(), "結束碼 2") {
			t.Fatalf("error = %v", err)
		}
		if calls := h.calls(); len(calls) != 1 {
			t.Fatalf("calls = %q, want only the failed observe run", calls)
		}
	})
	t.Run("apply fails", func(t *testing.T) {
		h := newHotfixSkewHarness(t, markers, markers, 0, 2)
		hotfixSkewForceFlag = true
		if _, err := h.run(); err == nil || !strings.Contains(err.Error(), "結束碼 2") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestHotfixSkewRefusesAnObservationItCannotRead(t *testing.T) {
	h := newHotfixSkewHarness(t, "PLAY RECAP\n", "", 0, 0)
	hotfixSkewForceFlag = true
	if _, err := h.run(); err == nil || !strings.Contains(err.Error(), "整次拒絕") {
		t.Fatalf("error = %v, want a whole-run refusal", err)
	}
	if calls := h.calls(); len(calls) != 1 {
		t.Fatalf("calls = %q, an unreadable observation must never lead to an apply", calls)
	}
}

func TestHotfixSkewFlagValidation(t *testing.T) {
	markers := realHotfixMarkers(t)
	h := newHotfixSkewHarness(t, markers, markers, 0, 0)
	hotfixSkewForceFlag, hotfixSkewPreviewOnlyFlag = true, true
	if _, err := h.run(); err == nil || !strings.Contains(err.Error(), "--force 不能與 --preview-only") {
		t.Fatalf("--force --preview-only: error = %v", err)
	}
	hotfixSkewForceFlag, hotfixSkewPreviewOnlyFlag = false, false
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
	if calls := h.calls(); len(calls) != 0 {
		t.Fatalf("a rejected invocation ran ansible-playbook: %q", calls)
	}
}

func TestHotfixSkewIsRegisteredUnderHotfix(t *testing.T) {
	sub, _, err := rootCmd.Find([]string{"hotfix", "wazuh-agent-skew"})
	if err != nil || sub != hotfixWazuhAgentSkewCmd {
		t.Fatalf("pilot hotfix wazuh-agent-skew is not reachable: %v", err)
	}
	// The flags a deploy user already knows.
	for _, name := range []string{"dir", "inventory", "timeout", "limit", "stage", "staging-attested-within-hours", "force", "preview-only"} {
		if sub.Flags().Lookup(name) == nil {
			t.Errorf("missing deploy-compatible flag --%s", name)
		}
	}
}

// Declining the confirmation (the default answer is No) changes nothing: only the read-only observe
// run happened, the command exits cleanly, and says so. The real terminal widget is not exercised;
// the defaults driver answers the same prompt id the widget would be asked.
func TestHotfixSkewDecliningTheConfirmationChangesNothing(t *testing.T) {
	markers := realHotfixMarkers(t)
	h := newHotfixSkewHarness(t, markers, markers, 0, 0)
	hotfixStdinIsTerminal = func() bool { return true }
	activePromptAutomation = &promptAutomation{useDefaults: true}
	out, err := h.run()
	if err != nil {
		t.Fatalf("declining must be a clean exit: %v\n%s", err, out)
	}
	if calls := h.calls(); len(calls) != 1 || !strings.Contains(calls[0], "pilot_hotfix_mode=observe") {
		t.Fatalf("calls = %q, want only the read-only observe run", calls)
	}
	if !strings.Contains(out, "已取消，沒有變更任何東西") {
		t.Errorf("output does not say nothing was changed:\n%s", out)
	}
}
