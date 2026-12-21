package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/inventory"
)

// Isolated regressions for issue #633, review of d3557493, findings F2 and F4: a value a
// remote edit session stored as an `!unsafe` literal is data in hosts.yml and in the
// regenerated inventory, and stays data only while it stays in a place that keeps the tag.
// A reader that took it out and gave it to something that evaluates text (an `-e key=value`
// extra var, a roster that include_vars loads) washed the literal back into a template.
// Each sink gets four rows: a plain address is passed on; a literal that is not a template
// is passed on as text; a template-shaped literal is refused naming the host and the field;
// and the control that the value, written untagged, WOULD have been evaluated by the
// controller's Ansible (so a missing marker is the refusal's doing).

// washWorkspace is literalWorkspace plus an edit session of trust that makes app01 a
// log-server whose ansible_host is address, with the inventory regenerated.
func washWorkspace(t *testing.T, trust ansibleliteral.Trust, address string, extra ...editAction) string {
	t.Helper()
	useRawTestDataDir(t)
	dir := literalWorkspace(t)
	steps := []editAction{
		{Action: "enable_role", Host: "app01", Role: "log-server"},
		{Action: "set_host_field", Host: "app01", Field: "ansible_host", Value: address, Confirm: "yes"},
	}
	steps = append(steps, extra...)
	steps = append(steps, editAction{Action: "save_hosts"})
	if !scenarioApplies(dir, "wash-"+strings.ReplaceAll(t.Name(), "/", "-"), trust, steps) {
		t.Fatalf("the scenario that stores %q was not applied", address)
	}
	regenerateLiteralInventory(t, dir)
	return dir
}

// runExtraVar runs a playbook that templates {{ var }} with `-e arg`, as deploy hands an
// auto-detected host to ansible-playbook.
func runExtraVar(t *testing.T, arg string) {
	t.Helper()
	requireSupportedAnsible(t)
	pb := filepath.Join(t.TempDir(), "p.yml")
	if err := os.WriteFile(pb, []byte("- hosts: localhost\n  gather_facts: false\n  connection: local\n  tasks:\n    - ansible.builtin.debug:\n        msg: \"{{ siem_forward_host }}\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := exec.Command("ansible-playbook", pb, "-e", arg)
	c.Env = append(os.Environ(), "ANSIBLE_HOME="+t.TempDir(), "ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_NOCOLOR=1")
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	_ = c.Run()
}

func refusedLiteral(err error) *ansibleliteral.RefusedLiteral {
	var r *ansibleliteral.RefusedLiteral
	if errors.As(err, &r) {
		return r
	}
	return nil
}

var siemAutoVar = autoHostVar{Var: "siem_forward_host", Group: "log-server", Label: "log server"}

// TestRegression_ATemplateShapedLiteralAddressIsNotWashedIntoAnExtraVar (F2): the three places
// deploy turns a provider host's address into `-e siem_forward_host=<address>`.
func TestRegression_ATemplateShapedLiteralAddressIsNotWashedIntoAnExtraVar(t *testing.T) {
	requireSupportedAnsible(t)
	consumers := []string{"audit-log-forwarding"}
	resolve := func(t *testing.T, dir string) (string, bool, error) {
		t.Helper()
		snap, err := loadDeployInventorySnapshot(context.Background(), filepath.Join(dir, "inventory.yml"))
		if err != nil {
			t.Fatal(err)
		}
		return resolveGroupHost(snap, "log-server", "siem_forward_host", consumers)
	}

	t.Run("a template-shaped literal is refused by every path to an extra var", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "WASH-MARKER")
		dir := washWorkspace(t, ansibleliteral.Client, payloadFor(marker))
		snap, err := loadDeployInventorySnapshot(context.Background(), filepath.Join(dir, "inventory.yml"))
		if err != nil {
			t.Fatal(err)
		}
		host, ok, err := resolveGroupHost(snap, "log-server", "siem_forward_host", consumers)
		if r := refusedLiteral(err); r == nil || r.Owner != "app01" || r.Field != "ansible_host" || ok || host != "" {
			t.Fatalf("resolveGroupHost = (%q, %v, %v), want a *RefusedLiteral naming app01 and ansible_host", host, ok, err)
		}
		if strings.Contains(err.Error(), "lookup") {
			t.Errorf("the refusal repeats the text: %v", err)
		}
		// What the old code did next: hand the text to ansible-playbook as an extra var.
		if err == nil {
			runExtraVar(t, "siem_forward_host="+host)
		}
		// The single-component wizard.
		if vars, err := promptAutoHostVar(io.Discard, snap, dir, siemAutoVar, consumers); refusedLiteral(err) == nil || len(vars) != 0 {
			t.Errorf("promptAutoHostVar = (%v, %v), want a refusal and no extra var", vars, err)
		}
		// The site-wide wizard.
		if host, ok, err := siteAutoHostVarCandidate(snap, dir, siemAutoVar); refusedLiteral(err) == nil || ok || host != "" {
			t.Errorf("siteAutoHostVarCandidate = (%q, %v, %v), want a refusal", host, ok, err)
		}
		if fileExists(marker) {
			t.Fatal("the controller's Ansible evaluated the literal after it was handed on as an extra var")
		}
	})

	t.Run("control: the same text, untagged, is evaluated as an extra var", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "CONTROL-MARKER")
		runExtraVar(t, "siem_forward_host="+payloadFor(marker))
		if !fileExists(marker) {
			t.Fatal("control: Ansible did not evaluate the extra var, so the absent marker above proves nothing")
		}
	})

	t.Run("a plain address is passed on", func(t *testing.T) {
		dir := washWorkspace(t, ansibleliteral.Client, "192.0.2.77")
		host, ok, err := resolve(t, dir)
		if err != nil || !ok || host != "192.0.2.77" {
			t.Fatalf("resolveGroupHost = (%q, %v, %v), want 192.0.2.77", host, ok, err)
		}
	})

	t.Run("a literal that cannot be a template is passed on as text", func(t *testing.T) {
		dir := washWorkspace(t, ansibleliteral.Operator, "192.0.2.78")
		hosts := filepath.Join(dir, "hosts.yml")
		data, err := os.ReadFile(hosts)
		if err != nil {
			t.Fatal(err)
		}
		tagged := strings.Replace(string(data), `ansible_host: "192.0.2.78"`, `ansible_host: !unsafe "lb.example.test"`, 1)
		if tagged == string(data) {
			t.Fatal("the fixture edit found nothing to tag")
		}
		if err := os.WriteFile(hosts, []byte(tagged), 0o600); err != nil {
			t.Fatal(err)
		}
		regenerateLiteralInventory(t, dir)
		host, ok, err := resolve(t, dir)
		if err != nil || !ok || host != "lb.example.test" {
			t.Fatalf("resolveGroupHost = (%q, %v, %v), want the literal's text", host, ok, err)
		}
	})

	t.Run("the operator's own untagged template is passed on as it always was", func(t *testing.T) {
		dir := washWorkspace(t, ansibleliteral.Operator, "{{ vault_siem_host }}")
		host, ok, err := resolve(t, dir)
		if err != nil || !ok || host != "{{ vault_siem_host }}" {
			t.Fatalf("resolveGroupHost = (%q, %v, %v): an operator's untagged template is the operator's", host, ok, err)
		}
	})
}

// rosterWorkspace returns a workspace whose app01 is a freeipa-client with ansible_host
// address and an empty roster, and the roster's path.
func rosterWorkspace(t *testing.T, trust ansibleliteral.Trust, address string) (dir, roster string) {
	t.Helper()
	useRawTestDataDir(t)
	dir = literalWorkspace(t)
	if !scenarioApplies(dir, "wash-roster-"+strings.ReplaceAll(t.Name(), "/", "-"), trust, []editAction{
		{Action: "set_host_field", Host: "app01", Field: "ansible_host", Value: address, Confirm: "yes"},
		{Action: "enable_role", Host: "app01", Role: "freeipa-client"},
		{Action: "save_hosts"},
	}) {
		t.Fatalf("the scenario that stores %q was not applied", address)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".vault"), 0o700); err != nil {
		t.Fatal(err)
	}
	roster = filepath.Join(dir, ".vault", "ipa-identity.yaml")
	if err := os.WriteFile(roster, []byte("schema_version: 2\nfreeipa:\n  domain: example.test\nhosts: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, roster
}

// evaluateRoster loads the roster with include_vars and prints it as JSON, which is how
// every playbook that reads a roster makes Ansible template its values.
func evaluateRoster(t *testing.T, roster string) {
	t.Helper()
	requireSupportedAnsible(t)
	pb := filepath.Join(t.TempDir(), "r.yml")
	body := "- hosts: localhost\n  gather_facts: false\n  connection: local\n  tasks:\n    - ansible.builtin.include_vars:\n        file: " + roster + "\n        name: freeipa_roster\n    - ansible.builtin.debug:\n        msg: \"{{ freeipa_roster | to_json }}\"\n"
	if err := os.WriteFile(pb, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c := exec.Command("ansible-playbook", pb)
	c.Env = append(os.Environ(), "ANSIBLE_HOME="+t.TempDir(), "ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_NOCOLOR=1")
	_ = c.Run()
}

// TestRegression_ATemplateShapedLiteralAddressIsNotWashedIntoARoster (F4): the roster
// auto-fill copies a freeipa-client host's address into the roster, which include_vars loads.
func TestRegression_ATemplateShapedLiteralAddressIsNotWashedIntoARoster(t *testing.T) {
	requireSupportedAnsible(t)

	t.Run("a template-shaped literal is refused and the roster is not touched", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "ROSTER-MARKER")
		dir, roster := rosterWorkspace(t, ansibleliteral.Client, payloadFor(marker))
		before, _ := os.ReadFile(roster)
		added, err := inventory.AutoFillFreeIPAClientRosterHosts(dir, roster)
		if r := refusedLiteral(err); r == nil || r.Owner != "app01" || r.Field != "ansible_host" || len(added) != 0 {
			t.Fatalf("AutoFillFreeIPAClientRosterHosts = (%v, %v), want a *RefusedLiteral naming app01 and ansible_host", added, err)
		}
		if after, _ := os.ReadFile(roster); !bytes.Equal(before, after) {
			t.Fatalf("the roster changed:\n%s", after)
		}
		evaluateRoster(t, roster)
		if fileExists(marker) {
			t.Fatal("the controller's Ansible evaluated the literal after the roster auto-fill")
		}
		// The deploy wrapper does not wave the refusal through as "best effort".
		err = autoFillFreeIPAClientHostsIntoRoster(context.Background(), io.Discard, []contract.Contract{{Role: "freeipa-client"}},
			filepath.Join(dir, "inventory.yml"), []string{"freeipa_roster_file=" + roster}, vaultInput{})
		if refusedLiteral(err) == nil {
			t.Fatalf("autoFillFreeIPAClientHostsIntoRoster = %v, want the refusal returned", err)
		}
		if after, _ := os.ReadFile(roster); !bytes.Equal(before, after) {
			t.Fatalf("the roster changed through the deploy wrapper:\n%s", after)
		}
	})

	t.Run("control: the same address, untagged, is evaluated through the roster", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "CONTROL-MARKER")
		// The operator's own untagged value, which is the form a washed literal takes.
		dir, roster := rosterWorkspace(t, ansibleliteral.Operator, payloadFor(marker))
		added, err := inventory.AutoFillFreeIPAClientRosterHosts(dir, roster)
		if err != nil || len(added) != 1 {
			t.Fatalf("control: auto-fill = (%v, %v)", added, err)
		}
		evaluateRoster(t, roster)
		if !fileExists(marker) {
			t.Fatal("control: Ansible did not evaluate the roster value, so the absent marker above proves nothing")
		}
	})

	t.Run("a plain address is added", func(t *testing.T) {
		dir, roster := rosterWorkspace(t, ansibleliteral.Client, "192.0.2.90")
		added, err := inventory.AutoFillFreeIPAClientRosterHosts(dir, roster)
		if err != nil || len(added) != 1 {
			t.Fatalf("auto-fill = (%v, %v)", added, err)
		}
		if body, _ := os.ReadFile(roster); !strings.Contains(string(body), "192.0.2.90") {
			t.Fatalf("the address is not in the roster:\n%s", body)
		}
	})

	t.Run("a literal that cannot be a template is added as text", func(t *testing.T) {
		dir, roster := rosterWorkspace(t, ansibleliteral.Operator, "192.0.2.91")
		hosts := filepath.Join(dir, "hosts.yml")
		data, _ := os.ReadFile(hosts)
		tagged := strings.Replace(string(data), `ansible_host: "192.0.2.91"`, `ansible_host: !unsafe "ipa-client.example.test"`, 1)
		if tagged == string(data) {
			t.Fatal("the fixture edit found nothing to tag")
		}
		if err := os.WriteFile(hosts, []byte(tagged), 0o600); err != nil {
			t.Fatal(err)
		}
		added, err := inventory.AutoFillFreeIPAClientRosterHosts(dir, roster)
		if err != nil || len(added) != 1 {
			t.Fatalf("auto-fill = (%v, %v)", added, err)
		}
		if body, _ := os.ReadFile(roster); !strings.Contains(string(body), "ipa-client.example.test") {
			t.Fatalf("the literal's text is not in the roster:\n%s", body)
		}
	})
}

// TestRegression_ATaggedValueSharedByAMergeKeyIsNotEvaluatedAfterTheInventoryIsRegenerated
// (F1's residual in the review: `<<: *common` carried the value but not the tag): a hosts.yml
// whose hosts share an `!unsafe` value through an anchor is regenerated into an inventory
// the controller's Ansible loads; the marker must not appear. Control: the same file with
// the tags removed (what the old code wrote) does create it.
func TestRegression_ATaggedValueSharedByAMergeKeyIsNotEvaluatedAfterTheInventoryIsRegenerated(t *testing.T) {
	requireSupportedAnsible(t)
	build := func(t *testing.T, marker string, tagged bool) string {
		t.Helper()
		useRawTestDataDir(t)
		dir := literalWorkspace(t)
		tag := ""
		if tagged {
			tag = "!unsafe "
		}
		hosts := "x-common: &common\n  lit_extra2: " + tag + `"` + payloadFor(marker) + "\"\n" +
			"hosts:\n  web1:\n    <<: *common\n    ansible_connection: \"local\"\n    ansible_host: \"127.0.0.1\"\n    ansible_python_interpreter: \"/usr/bin/python3\"\n    ansible_user: \"ubuntu\"\n    roles: [dns]\n"
		writeFile(t, filepath.Join(dir, "hosts.yml"), hosts)
		regenerateLiteralInventory(t, dir)
		return dir
	}
	t.Run("tagged: the value stays data", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "MERGE-MARKER")
		dir := build(t, marker, true)
		evaluateWorkspace(t, dir)
		if fileExists(marker) {
			t.Fatal("a value shared through a merge key was evaluated by Ansible after Generate")
		}
	})
	t.Run("control: untagged, the same value is evaluated", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "MERGE-CONTROL")
		dir := build(t, marker, false)
		evaluateWorkspace(t, dir)
		if !fileExists(marker) {
			t.Fatal("control: the untagged value was not evaluated, so the absent marker above proves nothing")
		}
	})
}
