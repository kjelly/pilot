package cmd

// Issue #660 (criteria 7 and 8a): host-firewall is a `pilot reconcile`
// component, not a `pilot deploy` one and not part of playbooks/site.yml, and
// its policy file is required while the firewall is present.
//
//	R1  the real catalog: reconcile lists it, deploy refuses it and says where it went
//	R2  the real preflight (contract inputRules): the policy file is required, absent is not
//	R3  `pilot reconcile --component host-firewall` through cobra: refused before any ansible-playbook
//	    without the policy file; previewed (never applied) with it; --limit only picks the hosts
//	R4  a site-wide `pilot deploy` does not run it and prints `pilot reconcile --component host-firewall`
//
// The fixtures are the real contracts/, the real playbooks/site.yml and the real cobra
// entry points, with fake ansible tools (the helpers of deploy_site_not_run_test.go).

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/delivery"
)

const hostFirewallReconcileCommand = "pilot reconcile --component host-firewall"

func TestHostFirewallIsAReconcileComponentOnly(t *testing.T) {
	root, catalog := loadRealCatalogForSiteTests(t)
	oldShow := deployShowExperimental
	t.Cleanup(func() { deployShowExperimental = oldShow })
	deployShowExperimental = false

	component, ok := catalog.Component("host-firewall")
	if !ok {
		t.Fatal("no host-firewall contract")
	}
	if component.Experimental {
		t.Fatal("host-firewall is experimental: `pilot reconcile` has no --show-experimental, so reconcile would hide it")
	}

	// deploy: not in the menu, refused by name with the command that applies it.
	for _, entry := range workflowCatalogEntries(catalog, false) {
		if slices.Contains(entryComponentIDs(entry), "host-firewall") {
			t.Fatalf("pilot deploy lists host-firewall: %+v", entry)
		}
	}
	for _, action := range []string{"apply", "upgrade", "decommission"} {
		_, err := selectDeployComponents(catalog, []string{"host-firewall"}, action)
		if err == nil {
			t.Fatalf("pilot deploy --component host-firewall --action %s was accepted", action)
		}
		if !strings.Contains(err.Error(), hostFirewallReconcileCommand) {
			t.Errorf("--action %s: the refusal does not name %q: %v", action, hostFirewallReconcileCommand, err)
		}
	}
	// A component that is no reconciler at all keeps the old message (no misleading hint).
	_, err := selectDeployComponents(catalog, []string{"no-such-component"}, "apply")
	if err == nil || strings.Contains(err.Error(), "pilot reconcile") {
		t.Fatalf("an unknown component got %v, want a refusal without a reconcile hint", err)
	}
	if hint := reconcileOnlyHint("reverse-proxy"); hint != "" {
		t.Fatalf("reverse-proxy is a deploy component but got the reconcile hint %q", hint)
	}

	// reconcile: listed and selectable, and it is the real apply playbook.
	entries := workflowCatalogEntries(catalog, true)
	indexes, err := reconcileComponentIndexes(entries, []string{"host-firewall"})
	if err != nil || len(indexes) != 1 {
		t.Fatalf("pilot reconcile --component host-firewall: %v (indexes %v)", err, indexes)
	}
	if got := entries[indexes[0]].Playbook; got != component.Playbooks.Apply {
		t.Fatalf("reconcile selects %s, want %s", got, component.Playbooks.Apply)
	}

	// Not in site.yml, in any form.
	data, err := os.ReadFile(filepath.Join(root, "playbooks", "site.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "host-firewall") {
		t.Fatal("playbooks/site.yml mentions host-firewall: the component is applied by pilot reconcile only (#660 criterion 7)")
	}
}

// R2: the contract's inputRules run in the preflight of every workflow, reconcile included.
func TestHostFirewallPolicyFileIsRequiredWhilePresent(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)
	component, _ := catalog.Component("host-firewall")
	scope := delivery.Scope{HostsByRole: map[string][]string{"host-firewall": {"h1"}}}
	for _, tc := range []struct {
		name    string
		inputs  map[string]any
		wantErr bool
	}{
		{name: "no inputs at all", inputs: map[string]any{}, wantErr: true},
		{name: "an empty policy file", inputs: map[string]any{"host_firewall_policy_file": ""}, wantErr: true},
		{name: "state present written out, no file", inputs: map[string]any{"host_firewall_state": "present"}, wantErr: true},
		{name: "state present, an empty file", inputs: map[string]any{"host_firewall_state": "present", "host_firewall_policy_file": ""}, wantErr: true},
		{name: "a policy file", inputs: map[string]any{"host_firewall_policy_file": "/srv/pilot/policy.yml"}},
		{name: "state present with a policy file", inputs: map[string]any{"host_firewall_state": "present", "host_firewall_policy_file": "/srv/pilot/policy.yml"}},
		{name: "absent needs no file", inputs: map[string]any{"host_firewall_state": "absent"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := delivery.ValidateContractPreflight(delivery.PreflightRequest{
				Selected: []contract.Contract{component},
				Scope:    scope,
				Inputs:   map[string]map[string]any{"host-firewall": tc.inputs},
			})
			switch {
			case tc.wantErr && err == nil:
				t.Fatal("the preflight accepted a present firewall without a policy file")
			case tc.wantErr && !strings.Contains(err.Error(), "host_firewall_policy_file"):
				t.Fatalf("the preflight refused for another reason: %v", err)
			case !tc.wantErr && err != nil:
				t.Fatalf("the preflight refused a valid input: %v", err)
			}
		})
	}
}

// hostFirewallReconcile runs `pilot reconcile --component host-firewall <args>` through cobra
// against an inventory whose host-firewall group is h1 and h2 (h3 carries another role).
func hostFirewallReconcile(t *testing.T, hostVars map[string]map[string]any, args ...string) hostFirewallRun {
	t.Helper()
	groups := map[string][]string{"host-firewall": {"h1", "h2"}, "reverse-proxy": {"h3"}}
	env := newSiteNotRunEnv(t, groups, nil)
	installFakeInventoryToolsWithHostVars(t, groups, hostVars)
	out, err := runReconcileCLI(t, append([]string{"--dir", env.ws, "--stage", "sandbox", "--component", "host-firewall"}, args...)...)
	var argv []string
	if data, readErr := os.ReadFile(env.argsLog); readErr == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if line != "" {
				argv = append(argv, strings.ReplaceAll(line, env.ws, "<ws>"))
			}
		}
	}
	return hostFirewallRun{out: out, err: err, argv: argv}
}

// hostFirewallRun is what one reconcile left behind: the output, the error, and every
// ansible-playbook argv (the workspace replaced by <ws>).
type hostFirewallRun struct {
	out  string
	err  error
	argv []string
}

func hostFirewallApplyRuns(argv []string) []string {
	var runs []string
	for _, line := range argv {
		if strings.Contains(line, "playbooks/apply/host-firewall-apply.yml") {
			runs = append(runs, line)
		}
	}
	return runs
}

func TestHostFirewallReconcileCLI(t *testing.T) {
	withPolicy := map[string]map[string]any{
		"h1": {"host_firewall_policy_file": "/srv/pilot/policy.yml"},
		"h2": {"host_firewall_policy_file": "/srv/pilot/policy.yml"},
	}

	t.Run("no policy file: refused before any ansible-playbook", func(t *testing.T) {
		run := hostFirewallReconcile(t, nil, "--preview-only")
		if run.err == nil || !strings.Contains(run.err.Error(), "host_firewall_policy_file") {
			t.Fatalf("reconcile without a policy file: err = %v\n%s", run.err, run.out)
		}
		if runs := hostFirewallApplyRuns(run.argv); len(runs) != 0 {
			t.Fatalf("ansible-playbook ran host-firewall-apply.yml although the policy file is missing: %q", runs)
		}
	})

	t.Run("an empty policy file is refused too", func(t *testing.T) {
		empty := map[string]map[string]any{"h1": {"host_firewall_policy_file": ""}, "h2": {"host_firewall_policy_file": ""}}
		run := hostFirewallReconcile(t, empty, "--preview-only")
		if run.err == nil || !strings.Contains(run.err.Error(), "host_firewall_policy_file") {
			t.Fatalf("reconcile with an empty policy file: err = %v", run.err)
		}
		if runs := hostFirewallApplyRuns(run.argv); len(runs) != 0 {
			t.Fatalf("ansible-playbook ran host-firewall-apply.yml: %q", runs)
		}
	})

	t.Run("with the policy file: previewed, never applied", func(t *testing.T) {
		run := hostFirewallReconcile(t, withPolicy, "--preview-only")
		if run.err != nil {
			t.Fatalf("pilot reconcile --component host-firewall --preview-only: %v\n%s", run.err, run.out)
		}
		runs := hostFirewallApplyRuns(run.argv)
		if len(runs) == 0 {
			t.Fatalf("host-firewall-apply.yml never ran:\n%q\n%s", run.argv, run.out)
		}
		for _, run := range runs {
			if !strings.HasPrefix(run, "--check --diff ") {
				t.Errorf("--preview-only ran an apply: %s", run)
			}
			for _, host := range []string{"h1", "h2"} {
				if !strings.Contains(run, host) {
					t.Errorf("the run does not cover %s: %s", host, run)
				}
			}
			if strings.Contains(run, "h3") {
				t.Errorf("the run reaches h3, which is not in the host-firewall group: %s", run)
			}
		}
	})

	t.Run("--limit picks the hosts and nothing else", func(t *testing.T) {
		run := hostFirewallReconcile(t, withPolicy, "--preview-only", "--limit", "h1")
		if run.err != nil {
			t.Fatalf("reconcile --limit h1: %v\n%s", run.err, run.out)
		}
		runs := hostFirewallApplyRuns(run.argv)
		if len(runs) == 0 {
			t.Fatalf("host-firewall-apply.yml never ran:\n%s", run.out)
		}
		for _, run := range runs {
			limit := ""
			if parts := strings.SplitN(run, "--limit ", 2); len(parts) == 2 {
				limit = strings.Fields(parts[1])[0]
			}
			if limit != "h1" {
				t.Errorf("--limit h1 ran with --limit %q: %s", limit, run)
			}
			// The allows pilot derives are computed by the playbook from the whole inventory:
			// pilot must not hand it a narrowed host or role list.
			for _, narrowed := range []string{"host_firewall_hosts", "host_firewall_limit", "host_firewall_auto"} {
				if strings.Contains(run, narrowed) {
					t.Errorf("pilot passes %s to the playbook: %s", narrowed, run)
				}
			}
		}
	})
}

// R4: a site-wide deploy does not run host-firewall and tells the operator how to apply it.
func TestHostFirewallSiteWideDeployListsTheReconcileCommand_CLI(t *testing.T) {
	groups := map[string][]string{"reverse-proxy": {"h1"}, "host-firewall": {"h1", "h2"}}
	run := siteCLIWithHostVars(t, groups, groups, map[string]map[string]any{}, "--preview-only")
	if run.err != nil {
		t.Fatalf("pilot deploy --preview-only: %v\n%s", run.err, run.out)
	}
	for _, argv := range run.playbooks {
		if strings.Contains(argv, "host-firewall") {
			t.Errorf("the site-wide deploy runs host-firewall: %s", argv)
		}
	}
	blocks := notRunBlocks(run.out)
	if len(blocks) == 0 {
		t.Fatalf("the site-wide deploy lists no role it does not run although host-firewall is assigned:\n%s", run.out)
	}
	var found bool
	for _, block := range blocks {
		text := strings.Join(block, "\n")
		if strings.Contains(text, "host-firewall") {
			found = true
			if !strings.Contains(text, hostFirewallReconcileCommand) {
				t.Errorf("the listing names host-firewall without %q:\n%s", hostFirewallReconcileCommand, text)
			}
			if strings.Contains(text, "pilot deploy --component host-firewall") {
				t.Errorf("the listing sends the operator to pilot deploy:\n%s", text)
			}
		}
	}
	if !found {
		t.Fatalf("host-firewall is not in the not-run listing:\n%s", run.out)
	}
}
