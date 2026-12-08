package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The class (kjelly/pilot#488 for the manager upgrade, #522 for the agent skew; SA class
// confirmed-state-not-rechecked-under-lock): a `pilot hotfix` subcommand observes, the operator confirms, and a
// later run acts. What the operator confirmed has to reach the run as an input the run compares with the state it
// finds under its own lock, and it has to be an input the operator's vars file cannot replace. Every subcommand of
// `pilot hotfix` therefore has to
//
//  1. name the variable that carries the confirmed state,
//  2. hand it to ansible-playbook AFTER the operator's vars file (Ansible gives the last -e the highest
//     precedence; ansibleExtraVarArgs, which pilot deploy uses, puts the file last on purpose and so cannot be used),
//  3. have the playbook consume that variable, and
//  4. refuse with a stable typed text, in the code that makes the refusal and in the runbook that tells the operator
//     what it means.
//
// A new subcommand without a row fails the completeness check; a row for a subcommand that no longer exists fails
// too. The rows use literals, not the Go constants, so that the guard states the contract from outside: the
// constants are pinned to these literals in the tests of their own packages.

type hotfixConfirmedStateRow struct {
	// confirmedVar carries what the operator confirmed (-e only, never persisted).
	confirmedVar string
	// build is the real argv builder of the subcommand, handed the operator's vault input and the extra -e values.
	build func(vault vaultInput, extra []string) []string
	// extra is the -e values to hand build: one carrying confirmedVar, in the spelling the command uses.
	extra []string
	// consumedBy is the playbook that has to read confirmedVar.
	consumedBy string
	// refusal is the typed text the refusal is made with; refusalIn lists the files that must say it (the code that
	// refuses, and the runbook).
	refusal   string
	refusalIn []string
}

var hotfixConfirmedStateFamily = map[string]hotfixConfirmedStateRow{
	"wazuh-agent-skew": {
		confirmedVar: "pilot_hotfix_confirmed_plan",
		build: func(vault vaultInput, extra []string) []string {
			return hotfixSkewArgs("inventory.yml", extra, vault)
		},
		extra:      []string{"stage=sandbox", `{"pilot_hotfix_confirmed_plan":{"manager":{"host":"m","version":"4.14.1"},"hosts":{}}}`},
		consumedBy: "playbooks/apply/wazuh-fim-agent-skew-hotfix.yml",
		refusal:    "agent state changed since it was confirmed",
		refusalIn: []string{
			"playbooks/apply/files/wazuh-agent-hotfix.py",
			"playbooks/apply/wazuh-fim-agent-skew-hotfix.yml",
			"docs/runbooks/hotfix-wazuh-agent-skew.md",
		},
	},
	"wazuh-manager-migrate": {
		confirmedVar: "pilot_migrate_confirmed_version",
		build: func(vault vaultInput, extra []string) []string {
			return hotfixMigrateArgs("inventory.yml", extra, vault)
		},
		extra:      []string{"stage=sandbox", "pilot_migrate_confirmed_version=4.14.1"},
		consumedBy: "playbooks/apply/wazuh-manager-migrate-hotfix.yml",
		refusal:    "its state changed after the plan was shown",
		refusalIn: []string{
			"playbooks/apply/wazuh-manager-migrate-hotfix.yml",
			"docs/runbooks/hotfix-wazuh-manager-migrate.md",
		},
	},
	"wazuh-manager-upgrade": {
		confirmedVar: "wazuh_upgrade_only_from",
		build: func(vault vaultInput, extra []string) []string {
			return hotfixManagerUpgradeArgs("inventory.yml", "manager-1", extra, vault, false)
		},
		extra:      []string{"stage=sandbox", "wazuh_upgrade_only_from=4.14.1"},
		consumedBy: "playbooks/apply/wazuh-manager-apply.yml",
		refusal:    "manager release changed since it was confirmed",
		refusalIn: []string{
			"playbooks/apply/files/wazuh-transaction.py",
			"docs/runbooks/hotfix-wazuh-manager-upgrade.md",
		},
	},
}

// hotfixConfirmedStateProblems judges one subcommand against the four obligations. argv is what its real builder
// produced for a vault input with a vars file; texts holds the files named by the row (path to content).
func hotfixConfirmedStateProblems(name string, row hotfixConfirmedStateRow, argv []string, texts map[string]string) []string {
	var problems []string
	var fileAt, varAt []int
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] != "-e" {
			continue
		}
		value := argv[i+1]
		switch {
		case strings.HasPrefix(value, "@"):
			fileAt = append(fileAt, i)
		case strings.HasPrefix(value, row.confirmedVar+"="), strings.HasPrefix(value, `{"`+row.confirmedVar+`"`):
			varAt = append(varAt, i)
		}
	}
	switch {
	case len(fileAt) == 0:
		problems = append(problems, fmt.Sprintf("%s: the argv carries no operator vars file (-e @file), so the ordering was not exercised: %v", name, argv))
	case len(varAt) == 0:
		problems = append(problems, fmt.Sprintf("%s: the argv does not carry the confirmed-state variable %s: %v", name, row.confirmedVar, argv))
	default:
		for _, v := range varAt {
			for _, f := range fileAt {
				if v < f {
					problems = append(problems, fmt.Sprintf("%s: %s is handed to ansible-playbook before the operator's vars file, so the file can replace what the operator confirmed", name, row.confirmedVar))
				}
			}
		}
	}
	if !strings.Contains(texts[row.consumedBy], row.confirmedVar) {
		problems = append(problems, fmt.Sprintf("%s: %s never reads %s, so the confirmed state does not reach the run", name, row.consumedBy, row.confirmedVar))
	}
	for _, file := range row.refusalIn {
		if !strings.Contains(texts[file], row.refusal) {
			problems = append(problems, fmt.Sprintf("%s: %s does not say the typed refusal %q", name, file, row.refusal))
		}
	}
	return problems
}

func TestRegression_EveryHotfixSubcommandBindsTheRunToWhatWasConfirmed(t *testing.T) {
	root := repoRootForTest(t)
	have := map[string]bool{}
	for _, c := range hotfixCmd.Commands() {
		have[c.Name()] = true
	}
	var names []string
	for name := range hotfixConfirmedStateFamily {
		names = append(names, name)
	}
	sort.Strings(names)
	for name := range have {
		if _, ok := hotfixConfirmedStateFamily[name]; !ok {
			t.Errorf("`pilot hotfix %s` has no row in hotfixConfirmedStateFamily: say which variable carries what the operator confirmed, "+
				"hand it to ansible-playbook after the vars file, and refuse with a typed text (kjelly/pilot#522)", name)
		}
	}
	for _, name := range names {
		if !have[name] {
			t.Errorf("hotfixConfirmedStateFamily has a row for %q, which is not a `pilot hotfix` subcommand any more", name)
		}
	}
	vault := vaultInput{ExtraVarsFile: "/operator/vars.yml", VaultPasswordFile: "/operator/vault-pass"}
	for _, name := range names {
		row := hotfixConfirmedStateFamily[name]
		texts := map[string]string{}
		for _, path := range append([]string{row.consumedBy}, row.refusalIn...) {
			data, err := os.ReadFile(filepath.Join(root, path))
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			texts[path] = string(data)
		}
		for _, problem := range hotfixConfirmedStateProblems(name, row, row.build(vault, row.extra), texts) {
			t.Error(problem)
		}
	}
}

// TestHotfixConfirmedStateGuardFires gives the checker a passing case and one triggering case per obligation, on
// synthetic argv and text, so a checker that stopped looking cannot make the family guard pass.
func TestHotfixConfirmedStateGuardFires(t *testing.T) {
	row := hotfixConfirmedStateRow{
		confirmedVar: "pilot_confirmed",
		consumedBy:   "play.yml",
		refusal:      "state changed since it was confirmed",
		refusalIn:    []string{"helper.py", "runbook.md"},
	}
	goodTexts := map[string]string{
		"play.yml":   "when: pilot_confirmed is defined",
		"helper.py":  "raise Refused('state changed since it was confirmed')",
		"runbook.md": "`state changed since it was confirmed`",
	}
	copyWith := func(path, content string) map[string]string {
		out := map[string]string{}
		for k, v := range goodTexts {
			out[k] = v
		}
		out[path] = content
		return out
	}
	cases := []struct {
		name  string
		argv  []string
		texts map[string]string
		want  string // empty: must pass
	}{
		{name: "the variable after the vars file, read by the playbook, refused in the code and the runbook",
			argv: []string{"pb.yml", "-e", "@/ops/vars.yml", "-e", "pilot_confirmed=x"}, texts: goodTexts},
		{name: "a JSON object value after the vars file",
			argv: []string{"pb.yml", "-e", "@/ops/vars.yml", "-e", `{"pilot_confirmed": {}}`}, texts: goodTexts},
		{name: "the variable before the vars file (the file wins)", want: "before the operator's vars file",
			argv: []string{"pb.yml", "-e", "pilot_confirmed=x", "-e", "@/ops/vars.yml"}, texts: goodTexts},
		{name: "the variable between two vars files", want: "before the operator's vars file",
			argv: []string{"pb.yml", "-e", "@/a.yml", "-e", "pilot_confirmed=x", "-e", "@/b.yml"}, texts: goodTexts},
		{name: "the variable is not in the argv at all", want: "does not carry the confirmed-state variable",
			argv: []string{"pb.yml", "-e", "@/ops/vars.yml", "-e", "stage=sandbox"}, texts: goodTexts},
		{name: "a variable that only has the same prefix", want: "does not carry the confirmed-state variable",
			argv: []string{"pb.yml", "-e", "@/ops/vars.yml", "-e", "pilot_confirmed_other=x"}, texts: goodTexts},
		{name: "no vars file, so nothing was ordered", want: "carries no operator vars file",
			argv: []string{"pb.yml", "-e", "pilot_confirmed=x"}, texts: goodTexts},
		{name: "the playbook never reads the variable", want: "never reads pilot_confirmed",
			argv: []string{"pb.yml", "-e", "@/ops/vars.yml", "-e", "pilot_confirmed=x"}, texts: copyWith("play.yml", "when: true")},
		{name: "the code does not say the typed refusal", want: "helper.py does not say the typed refusal",
			argv: []string{"pb.yml", "-e", "@/ops/vars.yml", "-e", "pilot_confirmed=x"}, texts: copyWith("helper.py", "raise Refused('something else')")},
		{name: "the runbook does not say the typed refusal", want: "runbook.md does not say the typed refusal",
			argv: []string{"pb.yml", "-e", "@/ops/vars.yml", "-e", "pilot_confirmed=x"}, texts: copyWith("runbook.md", "nothing here")},
		{name: "a file that could not be read says nothing", want: "helper.py does not say the typed refusal",
			argv: []string{"pb.yml", "-e", "@/ops/vars.yml", "-e", "pilot_confirmed=x"}, texts: map[string]string{"play.yml": goodTexts["play.yml"], "runbook.md": goodTexts["runbook.md"]}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems := hotfixConfirmedStateProblems("sub", row, tc.argv, tc.texts)
			if tc.want == "" {
				if len(problems) != 0 {
					t.Fatalf("a subcommand that meets every obligation was flagged: %v", problems)
				}
				return
			}
			for _, p := range problems {
				if strings.Contains(p, tc.want) {
					return
				}
			}
			t.Fatalf("no problem contains %q; problems: %v", tc.want, problems)
		})
	}
}
