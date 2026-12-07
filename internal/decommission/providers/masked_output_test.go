package providers

import (
	"context"
	"errors"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455, merge gate P2: the markers a decommission playbook prints are read from what Ansible
// DISPLAYS, and ansible-core 2.22 masks a vault value wherever it is printed, so a marker that is
// "absent" because it was masked read as "nothing to clean up" (a converged step that was never
// run). The captures are real runs on ansible-core 2.19.2 and 2.22.1 of a one-task playbook that
// prints the marker, with a vault whose one string is the synthetic value `true` (the markers) or
// `node1` / `client1` (a part of the host name); internal/ansible/testdata/masked-markers.

func execReplaying(t *testing.T, capture string) *fakeAnsibleExecutor {
	t.Helper()
	return &fakeAnsibleExecutor{fn: func([]string) (*ansible.Result, error) {
		return &ansible.Result{Stdout: markerCapture(t, capture)}, nil
	}}
}

func freeipaUninstallInspect(t *testing.T, stdout string) (bool, error) {
	t.Helper()
	p := NewFreeIPAClientProvider(FreeIPAClientProviderConfig{
		Executor:             &fakeAnsibleExecutor{fn: func([]string) (*ansible.Result, error) { return &ansible.Result{Stdout: stdout}, nil }},
		DecommissionPlaybook: "playbooks/decommission/freeipa-client-decommission.yml",
	})
	se, err := p.ExecutorForStep(Step{Action: ActionFreeIPAClientUninstall, TargetIdentity: "h1",
		Params: map[string]string{"retirement_fqdn": "h1.example.test", "inventory_alias": "h1", "retirement_stage": "sandbox"}})
	if err != nil {
		t.Fatal(err)
	}
	return se.Inspect(context.Background())
}

// IPA_CLIENT_ENROLLED=<placeholder> is an error: "converged" would complete the uninstall step
// without running it.
func TestFreeIPAClientUninstallInspectRefusesAMaskedEnrolledMarker(t *testing.T) {
	converged, err := freeipaUninstallInspect(t, markerCapture(t, "ipa-client-marker-a222-masked.txt"))
	if !errors.Is(err, ErrMaskedOutput) || converged {
		t.Fatalf("masked IPA_CLIENT_ENROLLED: (converged=%v, %v), want an ErrMaskedOutput error and not converged", converged, err)
	}
	// The 2.19 twin: enrolled, so not converged, no error.
	converged, err = freeipaUninstallInspect(t, markerCapture(t, "ipa-client-marker-a219.txt"))
	if err != nil || converged {
		t.Fatalf("IPA_CLIENT_ENROLLED=true: (converged=%v, %v), want (false, nil)", converged, err)
	}
	// An explicit false is converged, on 2.19 and on 2.22 whose vault holds a word the output does not print.
	for _, name := range []string{"ipa-client-marker-false-a219.txt", "ipa-client-marker-false-a222.txt"} {
		converged, err = freeipaUninstallInspect(t, markerCapture(t, name))
		if err != nil || !converged {
			t.Fatalf("%s: (converged=%v, %v), want (true, nil)", name, converged, err)
		}
	}
	// An absent marker in output that holds no placeholder keeps its meaning (the unchanged behaviour).
	for _, stdout := range []string{"", "PLAY RECAP ***\n"} {
		converged, err = freeipaUninstallInspect(t, stdout)
		if err != nil || !converged {
			t.Fatalf("no marker, not masked (%q): (converged=%v, %v), want (true, nil)", stdout, converged, err)
		}
	}
}

func TestWazuhAgentInspectRefusesAMaskedEnrolledMarker(t *testing.T) {
	inspect := func(stdout string) (Inspection, error) {
		p := NewWazuhAgentProvider(WazuhAgentProviderConfig{
			Executor:                  &fakeAnsibleExecutor{fn: func([]string) (*ansible.Result, error) { return &ansible.Result{Stdout: stdout}, nil }},
			AgentDecommissionPlaybook: "playbooks/decommission/wazuh-agent-decommission.yml",
		})
		return p.Inspect(context.Background(), InspectInput{HostName: "node1.example.test"})
	}
	if insp, err := inspect(markerCapture(t, "wazuh-marker-a222-masked.txt")); !errors.Is(err, ErrMaskedOutput) || insp.Found {
		t.Fatalf("masked WAZUH_AGENT_ENROLLED: (%+v, %v), want an ErrMaskedOutput error", insp, err)
	}
	if insp, err := inspect(markerCapture(t, "wazuh-marker-a219.txt")); err != nil || !insp.Found {
		t.Fatalf("WAZUH_AGENT_ENROLLED=true: (%+v, %v), want Found", insp, err)
	}
	if insp, err := inspect(""); err != nil || insp.Found {
		t.Fatalf("no marker, not masked: (%+v, %v), want (not found, nil)", insp, err)
	}
	// The uninstall step reads it through the same Inspect, so a masked marker is not "converged" there either.
	p := NewWazuhAgentProvider(WazuhAgentProviderConfig{Executor: execReplaying(t, "wazuh-marker-a222-masked.txt"), AgentDecommissionPlaybook: "x.yml"})
	se, err := p.ExecutorForStep(Step{Action: ActionWazuhAgentUninstall, TargetIdentity: "node1.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if converged, err := se.Inspect(context.Background()); !errors.Is(err, ErrMaskedOutput) || converged {
		t.Fatalf("uninstall step: (converged=%v, %v), want an ErrMaskedOutput error", converged, err)
	}
}

// The agent list: an entry that is not in the list because its name was masked is not an agent that
// is gone. Verify and the deregister step's Inspect must not report "no such agent registered".
func TestWazuhAgentListRefusesAMaskedName(t *testing.T) {
	const host = "node1.example.test"
	provider := func(capture string) *WazuhAgentProvider {
		return NewWazuhAgentProvider(WazuhAgentProviderConfig{Executor: execReplaying(t, capture), ManagerDeregisterPlaybook: "m.yml"})
	}
	masked := provider("wazuh-agent-list-a222-masked.txt")
	if id, found, err := masked.findAgentID(context.Background(), host); !errors.Is(err, ErrMaskedOutput) || found || id != "" {
		t.Fatalf("findAgentID(masked) = (%q, %v, %v), want an ErrMaskedOutput error", id, found, err)
	}
	if v, err := masked.Verify(context.Background(), VerifyInput{HostName: host}); !errors.Is(err, ErrMaskedOutput) || v != nil {
		t.Fatalf("Verify(masked) = (%v, %v), want an ErrMaskedOutput error and no verdict", v, err)
	}
	se, err := masked.ExecutorForStep(Step{Action: ActionWazuhAgentDeregister, TargetIdentity: host})
	if err != nil {
		t.Fatal(err)
	}
	if converged, err := se.Inspect(context.Background()); !errors.Is(err, ErrMaskedOutput) || converged {
		t.Fatalf("deregister Inspect(masked) = (converged=%v, %v), want an ErrMaskedOutput error", converged, err)
	}
	// The 2.19 twin finds the agent, and a host that is not in the list is still "not found", no error.
	clean := provider("wazuh-agent-list-a219.txt")
	if id, found, err := clean.findAgentID(context.Background(), host); err != nil || !found || id != "001" {
		t.Fatalf("findAgentID(2.19) = (%q, %v, %v), want (001, true, nil)", id, found, err)
	}
	if _, found, err := clean.findAgentID(context.Background(), "other.example.test"); err != nil || found {
		t.Fatalf("findAgentID(2.19, other host) = (%v, %v), want (false, nil)", found, err)
	}
}

// HOST_INSPECT[<fqdn>]: a vault value that is a part of the fqdn prints the marker and every name in
// its block as something that is not the fqdn: the block is "not there", and a rule that names the
// host is not seen. inspectionFor and rulesNamingHost must say so, not return an empty residue.
func TestInspectionForRefusesAMaskedHostInspectBlock(t *testing.T) {
	const fqdn = "client1.example.test"
	text, err := inspectionFor(markerCapture(t, "host-inspect-a222-masked.txt"), fqdn)
	if !errors.Is(err, ErrMaskedOutput) || text != "" {
		t.Fatalf("inspectionFor(masked) = (%q, %v), want an ErrMaskedOutput error", text, err)
	}
	// The 2.19 twin: both blocks are the host's, and the rule that names it is found.
	text, err = inspectionFor(markerCapture(t, "host-inspect-a219.txt"), fqdn)
	if err != nil {
		t.Fatal(err)
	}
	if rules := rulesNamingHost(text, fqdn); len(rules) != 1 || rules[0] != "allow_all" {
		t.Fatalf("rulesNamingHost(2.19) = %v, want [allow_all]", rules)
	}
	// A host that has no block in output that holds no placeholder keeps its answer: empty, no error.
	if text, err := inspectionFor(markerCapture(t, "host-inspect-a219.txt"), "other.example.test"); err != nil || text != "" {
		t.Fatalf("inspectionFor(2.19, another host) = (%q, %v), want (\"\", nil)", text, err)
	}
	// Output with no marker at all: unchanged when it holds no placeholder, an error when it does.
	if text, err := inspectionFor("plain text", fqdn); err != nil || text != "plain text" {
		t.Fatalf("inspectionFor(no marker) = (%q, %v), want the text unchanged", text, err)
	}
	if _, err := inspectionFor("HOST_INS"+ansible.MaskPlaceholder+" text", fqdn); !errors.Is(err, ErrMaskedOutput) {
		t.Fatalf("inspectionFor(no marker, masked): err = %v, want ErrMaskedOutput", err)
	}
}

// Through the provider: Verify of the host's residue is an error, not a pass.
func TestFreeIPAClientVerifyRefusesAMaskedHostInspect(t *testing.T) {
	p := NewFreeIPAClientProvider(FreeIPAClientProviderConfig{Executor: execReplaying(t, "host-inspect-a222-masked.txt"), IdentityApplyPlaybook: "playbooks/apply/freeipa-identity-apply.yml"})
	v, err := p.Verify(context.Background(), VerifyInput{FQDN: "client1.example.test", HostName: "client1"})
	if !errors.Is(err, ErrMaskedOutput) || v != nil {
		t.Fatalf("Verify with a masked HOST_INSPECT = (%v, %v), want an ErrMaskedOutput error and no verdict", v, err)
	}
}

// NFS_SERVER_DECOMMISSIONED=<placeholder> is not the marker: the server reads as still needing its
// cleanup (the direction a masked marker may fail: the playbook is idempotent), never as done.
func TestNFSServerInspectDoesNotReadAMaskedMarkerAsDecommissioned(t *testing.T) {
	inspect := func(capture string) Inspection {
		t.Helper()
		p := NewFreeIPANFSServerProvider(FreeIPANFSServerProviderConfig{Executor: execReplaying(t, capture), DecommissionPlaybook: "playbooks/decommission/freeipa-nfs-server-decommission.yml"})
		insp, err := p.Inspect(context.Background(), InspectInput{HostName: "node1"})
		if err != nil {
			t.Fatal(err)
		}
		return insp
	}
	if insp := inspect("nfs-marker-a219.txt"); insp.Found {
		t.Fatalf("NFS_SERVER_DECOMMISSIONED=true: %+v, want decommissioned (not Found)", insp)
	}
	if insp := inspect("nfs-marker-a222-masked.txt"); !insp.Found {
		t.Fatalf("NFS_SERVER_DECOMMISSIONED=<placeholder>: %+v, want still Found (needs its cleanup)", insp)
	}
}

// The gateway scope preflight wants an affirmative GATEWAY_SCOPE_READY=true for the target: a masked
// one is not affirmative.
func TestGatewayScopePreflightRefusesAMaskedObservation(t *testing.T) {
	const fqdn = "client1.example.test"
	preflight := func(capture string) error {
		p := NewFreeIPAClientProvider(FreeIPAClientProviderConfig{Executor: execReplaying(t, capture), IdentityApplyPlaybook: "playbooks/apply/freeipa-identity-apply.yml"})
		return p.gatewayScopePreflight(context.Background(), fqdn)
	}
	if err := preflight("gateway-scope-a219.txt"); err != nil {
		t.Fatalf("GATEWAY_SCOPE_READY=true: %v", err)
	}
	if err := preflight("gateway-scope-a222-masked.txt"); err == nil {
		t.Fatal("GATEWAY_SCOPE_READY=<placeholder> passed the gateway scope preflight")
	}
}
