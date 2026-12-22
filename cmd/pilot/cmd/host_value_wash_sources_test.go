package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/decommission"
	"github.com/kjelly/pilot/internal/decommission/providers"
	"github.com/kjelly/pilot/internal/inventory"
)

// Isolated regressions for issue #633, review of b640cd2c: the class of F2/F4 reached three
// more sources. A value a remote session stored as an `!unsafe` literal is data in the file;
// a reader that takes it through a decoder that drops the tag (yaml.Unmarshal into a map or
// a string, Host.Extra) and hands the plain text to a place that evaluates it (an `-e` extra
// var, a roster that include_vars loads) washes it back into a template. Each source here
// has the same rows: the literal is refused naming the owner and the field (never the
// text), nothing downstream sees it, and the same text untagged is evaluated by the
// controller's Ansible (control), so the absence of the marker is the refusal's doing.

// decomWorkspace is a workspace with a freeipa-client host client1 whose extra var key is
// set to value by a remote-session edit (a literal when value looks like a template), and a
// fake ansible-playbook on PATH that records its argv and fails. It returns the workspace
// and the argv log.
func decomWorkspace(t *testing.T, trust ansibleliteral.Trust, hostsExtra string, steps []editAction) (root, argvLog string) {
	t.Helper()
	useRawTestDataDir(t)
	root = t.TempDir()
	writeFile(t, filepath.Join(root, "hosts.yml"), "hosts:\n  client1:\n    ansible_host: \"10.0.0.9\"\n    env: sandbox\n    roles: [freeipa-client]\n"+hostsExtra)
	writeFile(t, filepath.Join(root, "roster.yaml"), "schema_version: 2\nfreeipa: {server: ipa1.ipa.pilot.internal}\n")
	if len(steps) > 0 {
		res, err := applyEditScenario(root, "wash-sources-"+strings.ReplaceAll(t.Name(), "/", "-"), editScenario{Version: 1, Steps: append(steps, editAction{Action: "save_hosts"})}, editAgentSessionOptions{LiteralTrust: trust})
		if err != nil || res == nil || res.RolledBack {
			t.Fatalf("the session that stores the value: %v %+v", err, res)
		}
	}
	shim := t.TempDir()
	argvLog = filepath.Join(shim, "argv.log")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> " + argvLog + "; done\nexit 1\n"
	if err := os.WriteFile(filepath.Join(shim, "ansible-playbook"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shim+string(os.PathListSeparator)+os.Getenv("PATH"))
	return root, argvLog
}

func decomProvider(t *testing.T, root string) (providers.Provider, error) {
	t.Helper()
	provs, err := buildHostDecommissionProviders(root, "client1", contract.Catalog{}, io.Discard, noStageAuthorization())
	if err != nil {
		return nil, err
	}
	p := provs[providers.FreeIPAClientProviderID]
	if p == nil {
		t.Fatal("no freeipa-client provider")
	}
	return p, nil
}

func argvOf(t *testing.T, log string) string {
	t.Helper()
	data, _ := os.ReadFile(log)
	return string(data)
}

// runJSONExtraVar is runExtraVar for a JSON object, which is what the decommission provider
// hands ansible-playbook for its own bindings: the control that Ansible evaluates a string
// of it.
func runJSONExtraVar(t *testing.T, name, text string) {
	t.Helper()
	requireSupportedAnsible(t)
	pb := filepath.Join(t.TempDir(), "p.yml")
	body := "- hosts: localhost\n  gather_facts: false\n  connection: local\n  tasks:\n    - ansible.builtin.debug:\n        msg: \"{{ " + name + " }}\"\n"
	if err := os.WriteFile(pb, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c := exec.Command("ansible-playbook", pb, "-e", fmt.Sprintf("{%q: %q}", name, text))
	c.Env = append(os.Environ(), "ANSIBLE_HOME="+t.TempDir(), "ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_NOCOLOR=1")
	_ = c.Run()
}

// TestRegression_ATemplateShapedLiteralIsNotWashedIntoADecommissionExtraVar: the host's
// ipa_client_fqdn and freeipa_roster_file become `-e` extra vars of the playbooks a host
// decommission runs (the identity query, the uninstall, the converge). They were read from
// Host.Extra, which has no tag bit, and a template shaped literal went into ansible-playbook's
// argv as text Ansible evaluates.
func TestRegression_ATemplateShapedLiteralIsNotWashedIntoADecommissionExtraVar(t *testing.T) {
	requireSupportedAnsible(t)

	t.Run("ipa_client_fqdn: a template-shaped literal is refused before any playbook runs", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "DECOM-FQDN-MARKER")
		root, log := decomWorkspace(t, ansibleliteral.Client, "    freeipa_roster_file: roster.yaml\n",
			[]editAction{{Action: "add_extra_var", Host: "client1", Key: "ipa_client_fqdn", Value: payloadFor(marker)}})
		if hosts, _ := os.ReadFile(filepath.Join(root, "hosts.yml")); !strings.Contains(string(hosts), "!unsafe") {
			t.Fatalf("precondition: the session did not store a literal:\n%s", hosts)
		}
		p, err := decomProvider(t, root)
		if r := refusedLiteral(err); r == nil || r.Owner != "client1" || r.Field != "ipa_client_fqdn" || p != nil {
			t.Fatalf("buildHostDecommissionProviders = (%v, %v), want a *RefusedLiteral naming client1 and ipa_client_fqdn", p, err)
		}
		if strings.Contains(err.Error(), "lookup") {
			t.Errorf("the refusal repeats the text: %v", err)
		}
		if got := argvOf(t, log); got != "" {
			t.Errorf("a playbook ran after the refusal:\n%s", got)
		}
		if fileExists(marker) {
			t.Fatal("a marker exists")
		}
	})

	t.Run("freeipa_roster_file: a template-shaped literal on the host is refused", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "DECOM-ROSTER-MARKER")
		root, log := decomWorkspace(t, ansibleliteral.Client, "    freeipa_roster_file: roster.yaml\n",
			[]editAction{{Action: "edit_extra_var", Host: "client1", Key: "freeipa_roster_file", Value: payloadFor(marker)}})
		p, err := decomProvider(t, root)
		if r := refusedLiteral(err); r == nil || r.Owner != "client1" || r.Field != "freeipa_roster_file" || p != nil {
			t.Fatalf("buildHostDecommissionProviders = (%v, %v), want a *RefusedLiteral naming client1 and freeipa_roster_file", p, err)
		}
		if got := argvOf(t, log); got != "" {
			t.Errorf("a playbook ran after the refusal:\n%s", got)
		}
	})

	t.Run("freeipa_roster_file: a literal on ANOTHER host that the client falls back to is refused", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "DECOM-FALLBACK-MARKER")
		root, log := decomWorkspace(t, ansibleliteral.Client, "  ipa1:\n    ansible_host: \"10.0.0.2\"\n    env: sandbox\n    roles: [freeipa-server]\n    freeipa_roster_file: roster.yaml\n",
			[]editAction{{Action: "edit_extra_var", Host: "ipa1", Key: "freeipa_roster_file", Value: payloadFor(marker)}})
		_, err := decomProvider(t, root)
		if r := refusedLiteral(err); r == nil || r.Owner != "ipa1" || r.Field != "freeipa_roster_file" {
			t.Fatalf("buildHostDecommissionProviders = %v, want a *RefusedLiteral naming ipa1 and freeipa_roster_file", err)
		}
		if got := argvOf(t, log); got != "" {
			t.Errorf("a playbook ran after the refusal:\n%s", got)
		}
		// The planner, which scans the same path, refuses too (not a silent skip).
		_, perr := decommission.PlanHost(context.Background(), decommission.PlanInput{WorkspaceDir: root, HostName: "client1"})
		var de *decommission.Error
		if !errors.As(perr, &de) || strings.Contains(perr.Error(), "lookup") || !strings.Contains(perr.Error(), "freeipa_roster_file") {
			t.Fatalf("PlanHost = %v, want a refusal that names freeipa_roster_file and not its text", perr)
		}
	})

	t.Run("control: the same text, untagged, is evaluated as an extra var", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "CONTROL-MARKER")
		runJSONExtraVar(t, "pilot_decommission_target_fqdn", payloadFor(marker))
		if !fileExists(marker) {
			t.Fatal("control: Ansible did not evaluate the extra var, so the absent markers above prove nothing")
		}
	})

	t.Run("a canonical ipa_client_fqdn and a plain roster path are passed on", func(t *testing.T) {
		root, log := decomWorkspace(t, ansibleliteral.Client, "    freeipa_roster_file: roster.yaml\n",
			[]editAction{{Action: "add_extra_var", Host: "client1", Key: "ipa_client_fqdn", Value: "client1.ipa.pilot.internal"}})
		p, err := decomProvider(t, root)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = p.Plan(context.Background(), providers.PlanInput{HostName: "client1", FQDN: "client1", RosterPath: filepath.Join(root, "roster.yaml")})
		argv := argvOf(t, log)
		if !strings.Contains(argv, "freeipa_roster_file="+filepath.Join(root, "roster.yaml")) || !strings.Contains(argv, "client1.ipa.pilot.internal") {
			t.Fatalf("the plain values did not reach ansible-playbook:\n%s", argv)
		}
	})

	t.Run("a literal that is not a template is passed on as text", func(t *testing.T) {
		root, _ := decomWorkspace(t, ansibleliteral.Operator, "    freeipa_roster_file: roster.yaml\n    ipa_client_fqdn: !unsafe \"client1.ipa.pilot.internal\"\n", nil)
		if _, err := decomProvider(t, root); err != nil {
			t.Fatalf("a literal that cannot be a template was refused: %v", err)
		}
	})

	t.Run("an ipa_client_fqdn that is not a canonical FQDN is refused without repeating it", func(t *testing.T) {
		for _, bad := range []string{"shortname", "10.0.0.9", "client 1.example", "{{ vault_fqdn }}", "a..b"} {
			root, log := decomWorkspace(t, ansibleliteral.Operator, "    freeipa_roster_file: roster.yaml\n    ipa_client_fqdn: \""+bad+"\"\n", nil)
			_, err := decomProvider(t, root)
			if err == nil || strings.Contains(err.Error(), bad) {
				t.Errorf("ipa_client_fqdn %q: err = %v, want a refusal that does not repeat it", bad, err)
			}
			if argvOf(t, log) != "" {
				t.Errorf("ipa_client_fqdn %q: a playbook ran", bad)
			}
		}
	})

	t.Run("the provider holds the same line when a caller hands it the text", func(t *testing.T) {
		root, log := decomWorkspace(t, ansibleliteral.Operator, "", nil)
		for _, bad := range []string{payloadFor(filepath.Join(t.TempDir(), "X")), "short"} {
			p := providers.NewFreeIPAClientProvider(providers.FreeIPAClientProviderConfig{
				Executor: stubExec{}, InventoryAlias: "client1", InventoryFQDN: bad,
				ClientInventory: filepath.Join(root, "inventory.yml"), ServerInventory: filepath.Join(root, "inventory.yml"),
				IdentityApplyPlaybook: "playbooks/apply/freeipa-identity-apply.yml", DecommissionPlaybook: "playbooks/decommission/freeipa-client-decommission.yml",
			})
			if _, err := p.Plan(context.Background(), providers.PlanInput{HostName: "client1"}); err == nil || strings.Contains(err.Error(), "lookup") {
				t.Errorf("Plan with InventoryFQDN %q = %v, want a refusal that does not repeat it", bad, err)
			}
		}
		if argvOf(t, log) != "" {
			t.Error("a playbook ran")
		}
	})
}

// stubExec is an executor that must never run: a refusal comes before it.
type stubExec struct{}

func (stubExec) Run(context.Context, ...string) (*ansible.Result, error) {
	panic("the provider ran a playbook")
}

// TestRegression_ADomainStoredAsATemplateShapedLiteralIsNotWashedIntoARoster: the
// freeipa_domain of group_vars/freeipa.yml is the second file a roster host name and an
// nfs principal are built from (<host>.<domain>), written into the roster that include_vars
// loads. It was read with yaml.Unmarshal into a map, which drops `!unsafe`.
func TestRegression_ADomainStoredAsATemplateShapedLiteralIsNotWashedIntoARoster(t *testing.T) {
	requireSupportedAnsible(t)

	nfsWorkspace := func(t *testing.T, domainStep string) (dir, roster string) {
		t.Helper()
		useRawTestDataDir(t)
		dir = t.TempDir()
		writeFile(t, filepath.Join(dir, "hosts.yml"), "hosts:\n  nfs1:\n    ansible_host: \"10.0.0.9\"\n    roles: [freeipa-client, freeipa-nfs-server]\n    freeipa_roster_file: .vault/ipa-identity.yaml\n")
		for _, d := range []string{"group_vars", ".vault"} {
			if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeFile(t, filepath.Join(dir, "group_vars", "freeipa.yml"), "freeipa_domain: \"ipa.pilot.internal\"\n")
		roster = filepath.Join(dir, ".vault", "ipa-identity.yaml")
		writeFile(t, roster, "schema_version: 3\nfreeipa: {server: ipa1.ipa.pilot.internal}\nhosts: []\n")
		if domainStep != "" {
			res, err := applyEditScenario(dir, "wash-domain", editScenario{Version: 1, Steps: []editAction{
				{Action: "set_group_var", File: "freeipa.yml", Key: "freeipa_domain", Value: domainStep},
				{Action: "save_group_vars", File: "freeipa.yml"},
			}}, editAgentSessionOptions{LiteralTrust: ansibleliteral.Client})
			if err != nil || res == nil || res.RolledBack {
				t.Fatalf("the session that stores the domain: %v %+v", err, res)
			}
		}
		return dir, roster
	}
	sum := func(t *testing.T, path string) [32]byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(data)
	}
	listing := func(t *testing.T, dir string) string {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		return strings.Join(names, ",")
	}

	t.Run("NFS stub (every deploy, decommission and inventory generate): refused, roster untouched, no lock left", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "NFS-MARKER")
		dir, roster := nfsWorkspace(t, payloadFor(marker))
		if gv, _ := os.ReadFile(filepath.Join(dir, "group_vars", "freeipa.yml")); !strings.Contains(string(gv), "!unsafe") {
			t.Fatalf("precondition: the session did not store a literal:\n%s", gv)
		}
		beforeSum, beforeFiles := sum(t, roster), listing(t, filepath.Dir(roster))
		var stderr bytes.Buffer
		if _, err := autoRegenerateInventoryFromHosts(&stderr, filepath.Join(dir, "inventory.yml")); err != nil {
			t.Fatalf("regenerate: %v", err)
		}
		if sum(t, roster) != beforeSum || listing(t, filepath.Dir(roster)) != beforeFiles {
			body, _ := os.ReadFile(roster)
			t.Fatalf("the roster or its directory changed (files %s -> %s):\n%s", beforeFiles, listing(t, filepath.Dir(roster)), body)
		}
		out := stderr.String()
		if !strings.Contains(out, "group_vars/freeipa.yml") || !strings.Contains(out, "freeipa_domain") || strings.Contains(out, "lookup") {
			t.Errorf("the skip does not name the file and the key, or repeats the text:\n%s", out)
		}
		evaluateRoster(t, roster)
		if fileExists(marker) {
			t.Fatal("the controller's Ansible evaluated the domain after the roster was written")
		}
		// The TUI's autofix and the bootstrap share the refusal.
		r := newEditRouterModel(dir)
		h := inventory.Host{Name: "nfs1", Roles: []string{"freeipa-nfs-server"}, Extra: map[string]string{"freeipa_roster_file": roster}}
		if banner := autofixNFSRosterEntry(&r, dir, h); !strings.Contains(banner, "freeipa_domain") || strings.Contains(banner, "lookup") {
			t.Errorf("autofixNFSRosterEntry banner = %q, want a refusal naming freeipa_domain", banner)
		}
		if sum(t, roster) != beforeSum || listing(t, filepath.Dir(roster)) != beforeFiles {
			t.Fatal("the roster or its directory changed through the TUI autofix")
		}
		if _, _, err := nfsRosterFQDN(dir, "nfs1"); refusedLiteral(err) == nil {
			t.Errorf("nfsRosterFQDN = %v, want a *RefusedLiteral", err)
		}
	})

	t.Run("control: the roster entry the old code wrote is evaluated", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "CONTROL-NFS-MARKER")
		_, roster := nfsWorkspace(t, "")
		writeFile(t, roster, "schema_version: 3\nfreeipa: {server: ipa1.ipa.pilot.internal}\nnfs:\n  servers:\n    - host: nfs1.\""+payloadFor(marker)+"\"\n      state: present\n")
		body := "schema_version: 3\nfreeipa: {server: ipa1.ipa.pilot.internal}\nnfs:\n  servers:\n    - host: \"nfs1." + payloadFor(marker) + "\"\n      state: present\n"
		writeFile(t, roster, body)
		evaluateRoster(t, roster)
		if !fileExists(marker) {
			t.Fatal("control: Ansible did not evaluate the roster, so the absent markers above prove nothing")
		}
	})

	t.Run("roster autofill (a roster host's name is <short>.<domain>): refused, roster untouched", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "AUTOFILL-DOMAIN-MARKER")
		dir, roster := nfsWorkspace(t, payloadFor(marker))
		writeFile(t, filepath.Join(dir, "hosts.yml"), "hosts:\n  client1:\n    ansible_host: \"10.0.0.9\"\n    roles: [freeipa-client]\n    freeipa_roster_file: .vault/ipa-identity.yaml\n")
		beforeSum, beforeFiles := sum(t, roster), listing(t, filepath.Dir(roster))
		added, err := inventory.AutoFillFreeIPAClientRosterHosts(dir, roster)
		if r := refusedLiteral(err); r == nil || r.Owner != "group_vars/freeipa.yml" || r.Field != "freeipa_domain" || len(added) != 0 {
			t.Fatalf("AutoFillFreeIPAClientRosterHosts = (%v, %v), want a *RefusedLiteral naming group_vars/freeipa.yml and freeipa_domain", added, err)
		}
		if strings.Contains(err.Error(), "lookup") {
			t.Errorf("the refusal repeats the text: %v", err)
		}
		if sum(t, roster) != beforeSum || listing(t, filepath.Dir(roster)) != beforeFiles {
			t.Fatal("the roster or its directory changed")
		}
		evaluateRoster(t, roster)
		if fileExists(marker) {
			t.Fatal("the controller's Ansible evaluated the domain after the roster auto-fill")
		}
	})

	t.Run("a domain that is not a DNS name is refused whether or not it is tagged", func(t *testing.T) {
		for _, bad := range []string{"{{ vault_domain }}", "a b.example", "ipa.example/../x", "ipa..example", "10.0.0.1", "ipa.example\\"} {
			dir, roster := nfsWorkspace(t, "")
			writeFile(t, filepath.Join(dir, "group_vars", "freeipa.yml"), "freeipa_domain: '"+bad+"'\n")
			beforeSum := sum(t, roster)
			if _, err := inventory.FreeIPADomain(dir); !errors.Is(err, inventory.ErrInvalidFreeIPAValue) {
				t.Errorf("FreeIPADomain(%q) = %v, want ErrInvalidFreeIPAValue", bad, err)
			} else if strings.Contains(err.Error(), bad) {
				t.Errorf("the refusal of %q repeats it: %v", bad, err)
			}
			if _, err := inventory.AppendMissingNFSServerStub(roster, "nfs1", bad); err == nil {
				t.Errorf("AppendMissingNFSServerStub accepted the domain %q", bad)
			}
			if sum(t, roster) != beforeSum {
				t.Errorf("the roster changed for the domain %q", bad)
			}
		}
	})

	t.Run("a plain domain (any case) and a literal that cannot be a template are used", func(t *testing.T) {
		for _, domain := range []string{`"ipa.pilot.internal"`, `"IPA.Pilot.Internal"`, `!unsafe "ipa.pilot.internal"`} {
			dir, roster := nfsWorkspace(t, "")
			writeFile(t, filepath.Join(dir, "group_vars", "freeipa.yml"), "freeipa_domain: "+domain+"\n")
			var stderr bytes.Buffer
			if _, err := autoRegenerateInventoryFromHosts(&stderr, filepath.Join(dir, "inventory.yml")); err != nil {
				t.Fatal(err)
			}
			body, _ := os.ReadFile(roster)
			if !strings.Contains(strings.ToLower(string(body)), "nfs1.ipa.pilot.internal") {
				t.Errorf("domain %s: the nfs stub was not appended:\n%s\n%s", domain, stderr.String(), body)
			}
		}
	})

	t.Run("a workspace without a domain uses the playbooks' default", func(t *testing.T) {
		dir, roster := nfsWorkspace(t, "")
		if err := os.Remove(filepath.Join(dir, "group_vars", "freeipa.yml")); err != nil {
			t.Fatal(err)
		}
		if _, err := autoRegenerateInventoryFromHosts(io.Discard, filepath.Join(dir, "inventory.yml")); err != nil {
			t.Fatal(err)
		}
		if body, _ := os.ReadFile(roster); !strings.Contains(string(body), "nfs1.ipa.pilot.internal") {
			t.Errorf("the default domain was not used:\n%s", body)
		}
	})

	t.Run("readFreeIPADomain re-tags what it copies into a group_vars line", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "GV-MARKER")
		dir, _ := nfsWorkspace(t, payloadFor(marker))
		hf := &inventory.HostsFile{Hosts: []inventory.Host{
			{Name: "logs1", AnsibleHost: "10.0.0.5", Roles: []string{"freeipa-client", "freeipa-dns-client", "log-server"}},
		}}
		out := string(autofillCrossRoleHostVars(dir, hf, []byte("siem_forward_host: \"\"\n")))
		if !strings.Contains(out, "lookup") || !strings.Contains(out, "!unsafe") {
			t.Fatalf("the derived freeipa_server line is missing or not a literal:\n%s", out)
		}
	})
}

// TestRegression_ADependencyProviderAddressStoredAsALiteralIsRefusedByThePlan drives
// completeDependencyBindingVars through prepareReconcileExecutionPlan with real Ansible
// inventory resolution. The provider's address becomes `-e <input>=<address>`; a literal
// stored for it must stop the plan, whether it is the provider of the selected component or
// the provider of one of its dependencies, and no argv may carry the text.
//
// prepareReconcileExecutionPlan completes the bindings twice: for every contract of the
// resolved scope (the selected component and the whole dependency chain), then once more for
// each chain member against the vars the first pass produced. The second pass iterates
// contracts the first already completed, so the first pass raises every refusal; the second
// pass's own error return cannot be reached by an inventory (swallowing it is an equivalent
// mutation, recorded in the mutation results of the PR). The first-pass swallow and a decoy
// call that drops the result are killed by this test.
func TestRegression_ADependencyProviderAddressStoredAsALiteralIsRefusedByThePlan(t *testing.T) {
	if _, err := exec.LookPath("ansible"); err != nil {
		t.Skip("ansible unavailable")
	}
	t.Setenv("ANSIBLE_LOCAL_TEMP", t.TempDir())
	t.Setenv("ANSIBLE_CACHE_PLUGIN", "memory")
	root := repoRootForTest(t)
	t.Setenv("PILOT_ROOT", root)
	payload := "{{ lookup('pipe','id') }}"
	build := func(queryHost, s3Host string) string {
		inv := filepath.Join(t.TempDir(), "inventory.yml")
		raw := fmt.Sprintf(`all:
  hosts:
    dashboard-a: {ansible_connection: local, ansible_host: dashboard.example.internal}
    query-b: {ansible_connection: local, ansible_host: %s}
    s3-c: {ansible_connection: local, ansible_host: %s}
    unrelated-d: {ansible_connection: local}
  children:
    dashboard: {hosts: {dashboard-a: {}}}
    thanos-query: {hosts: {query-b: {}}}
    seaweedfs-s3: {hosts: {s3-c: {}}}
    docker: {hosts: {dashboard-a: {}, query-b: {}, s3-c: {}, unrelated-d: {}}}
`, queryHost, s3Host)
		if err := os.WriteFile(inv, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		return inv
	}
	literal := `!unsafe "` + payload + `"`
	plan := func(inv string) (reconcileExecutionPlan, error) {
		return prepareReconcileExecutionPlan(context.Background(), "playbooks/apply/dashboard-apply.yml", inv, "dashboard-a", "C8",
			[]string{"target_group=dashboard-a", "stage=sandbox"}, vaultInput{}, []string{"dashboard"})
	}
	whole := func(p reconcileExecutionPlan) string {
		all := append([]string{}, p.ExtraVars...)
		for _, v := range p.DependencyExtraVars {
			all = append(all, v...)
		}
		return strings.Join(all, "\n")
	}
	// the control: plain addresses are evaluated as they always were.
	p, err := plan(build("query.example.internal", "s3.example.internal"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(whole(p), "query.example.internal") || !strings.Contains(whole(p), "s3.example.internal") {
		t.Fatalf("the control plan lost its bindings: %s", whole(p))
	}
	for name, inv := range map[string]string{
		"the consumer's binding (the provider of dashboard is thanos-query)":    build(literal, "s3.example.internal"),
		"a dependency's binding (the provider of thanos-query is seaweedfs-s3)": build("query.example.internal", literal),
	} {
		t.Run(name, func(t *testing.T) {
			p, err := plan(inv)
			var refused *ansibleliteral.RefusedLiteral
			if !errors.As(err, &refused) || refused.Field != "ansible_host" {
				t.Fatalf("want a RefusedLiteral for ansible_host, got %v", err)
			}
			if strings.Contains(err.Error(), "lookup") || strings.Contains(whole(p), "lookup") {
				t.Fatalf("the literal's text leaked: err=%v vars=%s", err, whole(p))
			}
		})
	}
}

// TestWriteMissingNFSRosterEntriesSkipsAHostWhoseNameIsNotADNSLabel: the skip rule is the
// whole of what a refusal does here: the host is named in the output with the reason, the
// roster is not opened (bytes and directory unchanged), and the host after it is still served.
func TestWriteMissingNFSRosterEntriesSkipsAHostWhoseNameIsNotADNSLabel(t *testing.T) {
	useRawTestDataDir(t)
	dir := t.TempDir()
	rosterPath := filepath.Join(dir, "roster.yaml")
	writeFile(t, rosterPath, "---\nschema_version: 1\nfreeipa:\n  domain: ipa.pilot.internal\n")
	before, _ := os.ReadFile(rosterPath)
	extra := map[string]string{"freeipa_roster_file": rosterPath}
	hf := &inventory.HostsFile{Hosts: []inventory.Host{
		{Name: "web 1", Roles: []string{"freeipa-nfs-server"}, Extra: extra},
		{Name: "nexus", Roles: []string{"freeipa-nfs-server"}, Extra: extra},
	}}
	var out bytes.Buffer
	writeMissingNFSRosterEntries(&out, dir, hf)
	text := out.String()
	if !strings.Contains(text, "nfs roster: skip") || !strings.Contains(text, "web 1") {
		t.Fatalf("the skip of the host that is not a DNS label is not reported:\n%s", text)
	}
	if !strings.Contains(text, "nfs roster: appended nfs.servers entry for nexus") {
		t.Fatalf("the host after the skipped one was not served:\n%s", text)
	}
	has, err := inventory.RosterHasNFSServer(rosterPath, "web 1.ipa.pilot.internal")
	if err != nil || has {
		t.Fatalf("the refused host reached the roster (has=%v err=%v)", has, err)
	}
	after, _ := os.ReadFile(rosterPath)
	if bytes.Equal(before, after) {
		t.Fatalf("the served host was not written")
	}
}

// TestRegression_AWriterWrittenHostNameIsNeverEvaluatedAndKeepsItsMeaning is the real-Ansible
// oracle of the writer-level name policy (D-c). Every name of the hostile corpus plus the
// legacy names is written by inventory.Render and Generate into a workspace; the deploy
// node's Ansible then loads it and evaluates every host's vars. Either the writer refused the
// name (structurally unwritable, template-shaped, or an error-class name Generate refuses),
// or Ansible lists exactly that name as one host and no marker was created. The control
// shows the oracle can see a marker: an untagged template in the same file is evaluated.
func TestRegression_AWriterWrittenHostNameIsNeverEvaluatedAndKeepsItsMeaning(t *testing.T) {
	requireSupportedAnsible(t)
	useRawTestDataDir(t)
	raw, err := os.ReadFile(filepath.Join(repoRootForTest(t), "internal", "ansibleliteral", "testdata", "hostile-names.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus []string
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "WRITER-NAME-MARKER")
	var names []string
	for _, n := range corpus {
		names = append(names, strings.ReplaceAll(n, "/tmp/M", marker))
	}
	names = append(names, "web 1", "web@1", "資料庫1", "fe80::1", "host.example.com", "UPPER", "123", "true", "null", "x-y_z")

	listed := func(t *testing.T, dir string) map[string]bool {
		t.Helper()
		cmd := exec.Command("ansible-inventory", "-i", filepath.Join(dir, "inventory.yml"), "--list")
		cmd.Env = append(os.Environ(), "ANSIBLE_HOME="+t.TempDir(), "ANSIBLE_NOCOLOR=1")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("ansible-inventory: %v", err)
		}
		var doc struct {
			Meta struct {
				HostVars map[string]json.RawMessage `json:"hostvars"`
			} `json:"_meta"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("decode: %v\n%s", err, out)
		}
		got := map[string]bool{}
		for h := range doc.Meta.HostVars {
			got[h] = true
		}
		return got
	}
	written, refusedWrite, refusedGenerate := 0, 0, 0
	var accepted []string
	for _, name := range names {
		probe := &inventory.HostsFile{Hosts: []inventory.Host{{Name: name, AnsibleHost: "192.0.2.9"}}}
		if _, err := inventory.Render(probe); err != nil {
			refusedWrite++
			continue
		}
		if _, err := inventory.Generate(probe); err != nil {
			refusedGenerate++
			continue
		}
		accepted = append(accepted, name)
	}
	hf := &inventory.HostsFile{Hosts: []inventory.Host{{Name: "keep1", AnsibleHost: "192.0.2.10"}}}
	for i, name := range accepted {
		hf.Hosts = append(hf.Hosts, inventory.Host{Name: name, AnsibleHost: fmt.Sprintf("192.0.2.%d", 20+i)})
	}
	rendered, err := inventory.Render(hf)
	if err != nil {
		t.Fatalf("Render of the accepted names: %v", err)
	}
	generated, err := inventory.Generate(hf)
	if err != nil {
		t.Fatalf("Generate of the accepted names: %v", err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hosts.yml"), rendered)
	writeFile(t, filepath.Join(dir, "inventory.yml"), generated)
	got := listed(t, dir)
	want := map[string]bool{"keep1": true}
	for _, name := range accepted {
		want[name] = true
	}
	for name := range want {
		if !got[name] {
			t.Errorf("Ansible does not list %q as a host of the file that was written", name)
		}
	}
	for name := range got {
		if !want[name] {
			t.Errorf("Ansible lists a host that was never written: %q", name)
		}
	}
	if out, rc := evaluateWorkspace(t, dir); rc != 0 {
		t.Fatalf("ansible over the workspace failed (rc=%d):\n%s", rc, out)
	}
	written = len(accepted)
	// The hosts.yml that was written reads back as the same hosts.
	back, err := inventory.Parse([]byte(rendered))
	if err != nil || len(back.Hosts) != len(hf.Hosts) {
		t.Fatalf("hosts.yml does not read back as the hosts written: %v (%d hosts, want %d)", err, len(back.Hosts), len(hf.Hosts))
	}
	if fileExists(marker) {
		t.Fatal("the deploy node's Ansible ran a payload that a writer put in a host name")
	}
	if written < 8 || refusedWrite < 10 || refusedGenerate < 1 {
		t.Fatalf("the corpus did not exercise all three outcomes: written=%d refused-by-Render=%d refused-by-Generate=%d", written, refusedWrite, refusedGenerate)
	}
	t.Run("control: an untagged template in the generated file is evaluated", func(t *testing.T) {
		dir := t.TempDir()
		hf := &inventory.HostsFile{Hosts: []inventory.Host{{Name: "keep1", AnsibleHost: "192.0.2.10"}}}
		generated, err := inventory.Generate(hf)
		if err != nil {
			t.Fatal(err)
		}
		controlMarker := filepath.Join(t.TempDir(), "CONTROL")
		hostile := strings.Replace(generated, "      ansible_host: \"192.0.2.10\"\n", "      ansible_host: \"192.0.2.10\"\n      adv_x: \"{{ lookup('pipe','touch "+controlMarker+"') }}\"\n", 1)
		if hostile == generated {
			t.Fatal("the control found nothing to edit")
		}
		writeFile(t, filepath.Join(dir, "inventory.yml"), hostile)
		if _, rc := evaluateWorkspace(t, dir); rc != 0 || !fileExists(controlMarker) {
			t.Fatalf("control: the untagged template was not evaluated (rc=%d), so the absent marker above proves nothing", rc)
		}
	})
}
