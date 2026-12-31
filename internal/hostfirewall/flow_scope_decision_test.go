package hostfirewall

// G-A1 (kjelly/pilot#660, merge-gate round 3): every flow of the table is either computed exactly
// or is a recorded decision. The first two rounds of the gate each found one derived allow
// broader than the real connection (the login-probe rule, then nine more), and each was the same
// class: a role x role rule written for a connection whose targets the inventory decides in a
// narrower way, or does not decide at all. This test keeps the class from coming back by
// requiring, for every flow, one of:
//
//   - the provider is exactly-one: the one host is the only possible target (an exact allow,
//     except where the consumer points an input outside the inventory, which is a documented
//     residue);
//   - the relation carries a `firewall` block (a condition, a selector scope, or scope operator);
//   - a roleScopeDecisions entry says why a plain role x role allow is the connection.
//
// And two structural rules that find the class in a contract nobody has thought about yet:
//
//   - a binding that carries a list of addresses (stringList / stringOrStringList: the consumer's
//     explicit targets) must be matched by a `when` on that input on the consumer's flows to that
//     provider, or a non-role scope;
//   - a consumer input named like a target selector (*_targets, *_target_group,
//     *_store_group) must be read by a firewall block of that consumer.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/contract"
)

// roleScopeDecisions are the flows that stay plain role x role although the provider has more than
// one host and the relation has no firewall block. The key is "<consumer>-><provider>.<endpoint>".
// It is a ratchet: an entry whose flow no longer exists or now carries a block fails, and so does
// an entry without a reason.
var roleScopeDecisions = map[string]string{
	"freeipa-nfs-client->freeipa-nfs-server.nfs":       "T3: the NFS clients are chosen by the roster (nfs_clients/hostgroups, freeipa-nfs-client-apply.yml), not by the inventory; with two or more NFS servers every server gets the allow. Follow-up item 4",
	"dns->freeipa-server-replica.dnsTcp":               "unbound forwards to, and probes, every DNS-providing member of the FreeIPA pool (dns-apply.yml, tasks/freeipa-dns-providers-live.yml); the provider side is gated by freeipa_setup_dns",
	"dns->freeipa-server-replica.dnsUdp":               "unbound forwards to, and probes, every DNS-providing member of the FreeIPA pool (dns-apply.yml, tasks/freeipa-dns-providers-live.yml); the provider side is gated by freeipa_setup_dns",
	"internal-endpoint->freeipa-server-replica.dnsTcp": "the FreeIPA server host's own resolver and live probe list every DNS-serving replica (tasks/freeipa-dns-client-resolver.yml); the provider side is gated by freeipa_setup_dns",
	"internal-endpoint->freeipa-server-replica.dnsUdp": "the FreeIPA server host's own resolver and live probe list every DNS-serving replica (tasks/freeipa-dns-client-resolver.yml); the provider side is gated by freeipa_setup_dns",
	"freeipa-server->freeipa-server-replica.ldaps":     "the one primary replicates with every replica (freeipa-server-replica-apply.yml)",
	"keycloak->pam-oidc-sshd.backchannelLogout":        "decided by the maintainer (PR #662, 2026-12-31); the merge gate asked for this derivation (1f963497). Known residue: the playbook installs keycloak-ssh-monitor without starting it, and the Keycloak client's Backchannel logout URL is set by hand.",
	"pilot-access-directory->pilot-access-gateway.ssh": "the Directory reaches every registered gateway by design (pilot-access-gateway-apply.yml registers each gateway with it)",
}

var targetSelectorName = regexp.MustCompile(`(_targets|_target_group|_store_group)$`)

// firewallReferences are the inputs a contract's firewall blocks read.
func firewallReferences(component contract.Contract) map[string]bool {
	refs := map[string]bool{}
	conditions := func(list []contract.FirewallCondition) {
		for _, condition := range list {
			refs[condition.Input] = true
		}
	}
	flow := func(firewall *contract.FlowFirewall) {
		if firewall == nil {
			return
		}
		if firewall.Input != "" {
			refs[firewall.Input] = true
		}
		if firewall.Scope == contract.FirewallScopeLoginProbeTargets {
			// the selector reads every login_probe_* input of the contract
			for _, groupVar := range component.GroupVars {
				if strings.HasPrefix(groupVar.Name, "login_probe_") {
					refs[groupVar.Name] = true
				}
			}
		}
		conditions(firewall.When)
	}
	for _, dependency := range component.Dependencies {
		flow(dependency.Firewall)
	}
	for _, connect := range component.Connects {
		flow(connect.Firewall)
	}
	for _, endpoint := range component.Endpoints {
		if endpoint.Firewall != nil {
			conditions(endpoint.Firewall.When)
		}
	}
	return refs
}

// scopeDecisionProblems is the whole check: what it returns is what the test fails on.
func scopeDecisionProblems(components []contract.Contract, register map[string]string) []string {
	byID := map[string]contract.Contract{}
	for _, component := range components {
		byID[component.ID] = component
	}
	var problems []string
	used := map[string]bool{}
	flowsByPair := map[[2]string][]contract.Flow{}
	for _, flow := range contract.Flows(components) {
		key := fmt.Sprintf("%s->%s.%s", flow.Consumer, flow.Provider, flow.Endpoint)
		flowsByPair[[2]string{flow.Consumer, flow.Provider}] = append(flowsByPair[[2]string{flow.Consumer, flow.Provider}], flow)
		decided, hasDecision := register[key]
		if flow.Firewall != nil {
			if hasDecision {
				problems = append(problems, fmt.Sprintf("roleScopeDecisions[%q] is stale: the relation now carries a firewall block", key))
			}
			continue
		}
		if byID[flow.Provider].HostCardinality == "exactly-one" {
			if hasDecision {
				problems = append(problems, fmt.Sprintf("roleScopeDecisions[%q] is stale: the provider is exactly-one, the allow is exact", key))
			}
			continue
		}
		if !hasDecision {
			problems = append(problems, fmt.Sprintf("%s: %s has hostCardinality %s and the relation has no firewall block, so a role x role allow opens every provider host; add a firewall block (condition, selector or scope operator) or record the decision in roleScopeDecisions with the reason",
				key, flow.Provider, byID[flow.Provider].HostCardinality))
			continue
		}
		used[key] = true
		if strings.TrimSpace(decided) == "" {
			problems = append(problems, fmt.Sprintf("roleScopeDecisions[%q] has no reason", key))
		}
	}
	for key := range register {
		if !used[key] && !strings.Contains(strings.Join(problems, "\n"), fmt.Sprintf("roleScopeDecisions[%q]", key)) {
			problems = append(problems, fmt.Sprintf("roleScopeDecisions[%q] is stale: no such flow without a firewall block", key))
		}
	}
	for _, consumer := range components {
		for _, binding := range consumer.Bindings {
			var input contract.GroupVar
			for _, groupVar := range consumer.GroupVars {
				if groupVar.Name == binding.Input {
					input = groupVar
				}
			}
			if input.Type != "stringList" && input.Type != "stringOrStringList" {
				continue
			}
			for _, flow := range flowsByPair[[2]string{consumer.ID, binding.From.Component}] {
				if flow.Firewall == nil {
					problems = append(problems, fmt.Sprintf("%s->%s.%s: binding input %s carries the consumer's explicit addresses, but the relation has no firewall block, so the allow ignores them", consumer.ID, flow.Provider, flow.Endpoint, binding.Input))
					continue
				}
				if flow.Firewall.EffectiveScope() == contract.FirewallScopeRole && !mentionsInput(flow.Firewall, binding.Input) {
					problems = append(problems, fmt.Sprintf("%s->%s.%s: binding input %s carries the consumer's explicit addresses, but the firewall block has no `when` on it", consumer.ID, flow.Provider, flow.Endpoint, binding.Input))
				}
			}
		}
		refs := firewallReferences(consumer)
		for _, groupVar := range consumer.GroupVars {
			if targetSelectorName.MatchString(groupVar.Name) && !refs[groupVar.Name] {
				problems = append(problems, fmt.Sprintf("component %s: input %s selects the consumer's targets but no firewall block of the contract reads it, so the derived allow ignores it", consumer.ID, groupVar.Name))
			}
		}
	}
	sort.Strings(problems)
	return problems
}

func mentionsInput(firewall *contract.FlowFirewall, input string) bool {
	for _, condition := range firewall.When {
		if condition.Input == input {
			return true
		}
	}
	return false
}

func TestRegression_EveryFlowHasAnExactScopeOrADecision(t *testing.T) {
	if problems := scopeDecisionProblems(loadComponents(t), roleScopeDecisions); len(problems) > 0 {
		t.Fatalf("%d flow(s) are neither exact nor a recorded decision:\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
}

// stripFirewall returns the catalog the way it was before the firewall blocks existed (the same
// effect as removing every `firewall:` key from contracts/).
func stripFirewall(components []contract.Contract) []contract.Contract {
	out := make([]contract.Contract, len(components))
	for i, component := range components {
		component.Dependencies = append([]contract.Dependency(nil), component.Dependencies...)
		for j := range component.Dependencies {
			component.Dependencies[j].Firewall = nil
		}
		component.Connects = append([]contract.Connect(nil), component.Connects...)
		for j := range component.Connects {
			component.Connects[j].Firewall = nil
		}
		component.Endpoints = append([]contract.Endpoint(nil), component.Endpoints...)
		for j := range component.Endpoints {
			component.Endpoints[j].Firewall = nil
		}
		out[i] = component
	}
	return out
}

// TestFlowScopeDecisionScanFires is the scan's negative control. On the real catalog with every
// firewall block removed it must name the flows and inputs the blocks exist for; each mutation of the
// register or of a block must fail it; the committed state passes.
func TestFlowScopeDecisionScanFires(t *testing.T) {
	components := loadComponents(t)
	if problems := scopeDecisionProblems(components, roleScopeDecisions); len(problems) != 0 {
		t.Fatalf("the committed state must pass: %v", problems)
	}
	t.Run("every firewall block removed", func(t *testing.T) {
		text := strings.Join(scopeDecisionProblems(stripFirewall(components), roleScopeDecisions), "\n")
		for _, want := range []string{
			"login-probe->freeipa-client.ssh",
			"pilot-access-gateway->pilot-access-target-policy.ssh",
			"prometheus->host-monitoring.metrics: binding input node_exporter_targets",
			"prometheus->dcgm-exporter.metrics: binding input dcgm_exporter_targets",
			"freeipa-dns-client->freeipa-server.dnsTcp: binding input freeipa_dns_client_servers",
			"input thanos_query_store_group selects the consumer's targets",
			"input login_probe_targets selects the consumer's targets",
			"input node_exporter_targets selects the consumer's targets",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("with every firewall block removed the scan does not name %q; it names:\n%s", want, text)
			}
		}
		// the register entries are now stale in the other direction only for flows that have blocks:
		// none of the register's flows has one, so none is reported stale
		if strings.Contains(text, "is stale") {
			t.Errorf("a register entry was reported stale although no flow it names has a block:\n%s", text)
		}
	})
	t.Run("a register entry removed", func(t *testing.T) {
		register := map[string]string{}
		for key, reason := range roleScopeDecisions {
			if key != "keycloak->pam-oidc-sshd.backchannelLogout" {
				register[key] = reason
			}
		}
		if text := strings.Join(scopeDecisionProblems(components, register), "\n"); !strings.Contains(text, "keycloak->pam-oidc-sshd.backchannelLogout") {
			t.Errorf("removing a register entry must fail the scan, got %q", text)
		}
	})
	t.Run("a stale register entry", func(t *testing.T) {
		register := map[string]string{"a->b.c": "no such flow", "login-probe->freeipa-client.ssh": "it has a block now"}
		for key, reason := range roleScopeDecisions {
			register[key] = reason
		}
		text := strings.Join(scopeDecisionProblems(components, register), "\n")
		for _, want := range []string{`roleScopeDecisions["a->b.c"] is stale`, `roleScopeDecisions["login-probe->freeipa-client.ssh"] is stale`} {
			if !strings.Contains(text, want) {
				t.Errorf("want %q in %q", want, text)
			}
		}
	})
	t.Run("an entry without a reason", func(t *testing.T) {
		register := map[string]string{}
		for key, reason := range roleScopeDecisions {
			register[key] = reason
		}
		register["keycloak->pam-oidc-sshd.backchannelLogout"] = "  "
		if text := strings.Join(scopeDecisionProblems(components, register), "\n"); !strings.Contains(text, "has no reason") {
			t.Errorf("an entry without a reason must fail, got %q", text)
		}
	})
	t.Run("the login-probe block removed", func(t *testing.T) {
		mutated := append([]contract.Contract(nil), components...)
		for i := range mutated {
			if mutated[i].ID == "login-probe" {
				mutated[i].Connects = append([]contract.Connect(nil), mutated[i].Connects...)
				mutated[i].Connects[0].Firewall = nil
			}
		}
		if text := strings.Join(scopeDecisionProblems(mutated, roleScopeDecisions), "\n"); !strings.Contains(text, "login-probe->freeipa-client.ssh") {
			t.Errorf("removing the login-probe firewall block must fail the scan, got %q", text)
		}
	})
	t.Run("a role block on a dependency with a list binding and no when", func(t *testing.T) {
		mutated := append([]contract.Contract(nil), components...)
		for i := range mutated {
			if mutated[i].ID == "prometheus" {
				mutated[i].Dependencies = append([]contract.Dependency(nil), mutated[i].Dependencies...)
				for j := range mutated[i].Dependencies {
					if mutated[i].Dependencies[j].Component == "host-monitoring" {
						mutated[i].Dependencies[j].Firewall = &contract.FlowFirewall{Scope: contract.FirewallScopeRole}
					}
				}
			}
		}
		if text := strings.Join(scopeDecisionProblems(mutated, roleScopeDecisions), "\n"); !strings.Contains(text, "the firewall block has no `when` on it") {
			t.Errorf("a role block that ignores the list input must fail the scan, got %q", text)
		}
	})
}
