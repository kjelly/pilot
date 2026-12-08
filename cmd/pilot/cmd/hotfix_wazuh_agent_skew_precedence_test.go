package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/hotfix"
)

// pilot hotfix wazuh-agent-skew loads the operator's vars file but hands its own values AFTER it (hotfixSkewArgs):
// Ansible gives the last -e the highest precedence, so the file cannot replace the stage and its confirmations, the
// observation mode, or the confirmed plan the apply run is bound to (issue #522; the agent-skew half of #494).
// These read back what REAL ansible-playbook resolves for the argv the command builds, and for the opposite order
// (the control that proves the oracle can tell).

// skewVarsFile is an operator's vars file that tries to redirect the hotfix: another stage with no confirmation, the
// read-only observation mode, a confirmed plan that lists a host nobody confirmed, and a confirmed-hosts list that
// names everything.
const skewVarsFile = `stage: sandbox
confirm_staging: true
confirm_prod: true
staging_attested_within_hours: 1
pilot_hotfix_mode: observe
pilot_hotfix_confirmed_hosts: [everything]
pilot_hotfix_confirmed_plan:
  manager: {host: other-manager, version: "9.9.9"}
  hosts: {everything: {kind: skewed, installed: "9.9.9-1", registration: null}}
`

const skewEffectivePlaybook = `- hosts: all
  gather_facts: false
  tasks:
    - name: effective values
      ansible.builtin.debug:
        msg:
          stage: "{{ stage | default('UNSET') }}"
          confirm_prod: "{{ confirm_prod | default('UNSET') }}"
          mode: "{{ pilot_hotfix_mode | default('UNSET') }}"
          hosts: "{{ pilot_hotfix_confirmed_hosts | default(['UNSET']) | join('+') }}"
          manager: "{{ pilot_hotfix_confirmed_plan.manager.host | default('UNSET') }}"
          version: "{{ pilot_hotfix_confirmed_plan.manager.version | default('UNSET') }}"
          planned: "{{ (pilot_hotfix_confirmed_plan.hosts | default({'UNSET': 1})).keys() | list | sort | join('+') }}"
`

func realSkewEffective(t *testing.T, argv func(playbook, inv string) []string) map[string]string {
	t.Helper()
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		t.Fatalf("the effective-value oracle needs a real ansible-playbook: %v", err)
	}
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yml")
	playbook := filepath.Join(dir, "effective.yml")
	for path, content := range map[string]string{
		inv:      "all:\n  hosts:\n    agent-new:\n      ansible_connection: local\n",
		playbook: skewEffectivePlaybook,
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

func TestHotfixSkewOwnValuesWinOverTheVarsFileUnderRealAnsible(t *testing.T) {
	vars := filepath.Join(t.TempDir(), "main.yaml")
	if err := os.WriteFile(vars, []byte(skewVarsFile), 0o600); err != nil {
		t.Fatal(err)
	}
	vault := vaultInput{ExtraVarsFile: vars}
	plan, err := hotfix.ParseObservation(realHotfixMarkers(t))
	if err != nil {
		t.Fatal(err)
	}
	decision := stageDecision{Stage: "prod", ConfirmVars: []string{"confirm_prod=true", "staging_attested_within_hours=12"}}
	// the production extra vars of the apply run, so a value dropped from that list shows up as the file's winning below
	extra, err := hotfixSkewApplyExtraVars(decision, plan)
	if err != nil {
		t.Fatal(err)
	}
	apply := realSkewEffective(t, func(playbook, inv string) []string {
		args := hotfixSkewArgs(inv, extra, vault)
		args[0] = playbook
		return args
	})
	for key, want := range map[string]string{"stage": "prod", "confirm_prod": "true", "hosts": "agent-left+agent-new", "manager": "mgr-1", "version": "4.14.1", "planned": "agent-left+agent-new"} {
		if !strings.EqualFold(apply[key], want) {
			t.Errorf("real Ansible resolves %s = %q for the apply run, want pilot's %q (all: %v)", key, apply[key], want, apply)
		}
	}
	// the observation: the mode is pilot's, not the file's (the file asks for observe; the apply run must not be one)
	observe := realSkewEffective(t, func(playbook, inv string) []string {
		args := hotfixSkewArgs(inv, []string{hotfix.ObserveModeVar}, vault)
		args[0] = playbook
		return args
	})
	if observe["mode"] != "observe" || observe["stage"] != "sandbox" {
		t.Errorf("observation = %v", observe)
	}
	// The control: the order base used (pilot's values first, the vars file last, ansibleExtraVarArgs) lets the file
	// win, including the confirmed plan. If this ever stopped being true the checks above would prove nothing.
	t.Run("control: pilot's values first lets the vars file win", func(t *testing.T) {
		got := realSkewEffective(t, func(playbook, inv string) []string {
			args := []string{playbook, "-i", inv}
			args = append(args, ansibleExtraVarArgs(extra, vault)...)
			return args
		})
		for key, want := range map[string]string{"stage": "sandbox", "mode": "observe", "hosts": "everything", "manager": "other-manager", "version": "9.9.9", "planned": "everything"} {
			if got[key] != want {
				t.Errorf("control: real Ansible resolves %s = %q, want the file's %q", key, got[key], want)
			}
		}
	})
}
