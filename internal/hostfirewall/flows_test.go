package hostfirewall

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/contract"
)

var update = flag.Bool("update", false, "rewrite the committed host firewall flow table from the contracts")

func repoRoot(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test directory")
		}
		dir = parent
	}
}

func loadComponents(t testing.TB) []contract.Contract {
	t.Helper()
	loader, err := contract.NewLoader(repoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	return catalog.Components()
}

// TestFlowTableIsUpToDate is the golden test: the committed table is exactly what
// the contracts say. Change an endpoint, an audience, a port or a connection and
// it fails until `go test ./internal/hostfirewall -run TestFlowTableIsUpToDate
// -update` rewrites the file, so the firewall's idea of the fleet's traffic is
// reviewed in the same diff as the contract.
func TestFlowTableIsUpToDate(t *testing.T) {
	want, err := Build(loadComponents(t)).JSON()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(repoRoot(t), FlowFile)
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v (generate it with: go test ./internal/hostfirewall -run TestFlowTableIsUpToDate -update)", FlowFile, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s does not match the contracts; regenerate it with: go test ./internal/hostfirewall -run TestFlowTableIsUpToDate -update", FlowFile)
	}
}

// TestFlowTableChangesWhenAContractChanges is the golden test's own control: the
// table is a function of the contracts, so each edit that matters to the firewall
// changes it.
func TestFlowTableChangesWhenAContractChanges(t *testing.T) {
	baseline, err := Build(loadComponents(t)).JSON()
	if err != nil {
		t.Fatal(err)
	}
	edits := map[string]func(map[string]*contract.Contract){
		"a port": func(by map[string]*contract.Contract) { by["log-server"].Endpoints[0].Port++ },
		"an audience": func(by map[string]*contract.Contract) {
			by["dashboard"].Endpoints[0].Audience = contract.AudiencePeers
		},
		"a port variable": func(by map[string]*contract.Contract) { by["log-server"].Endpoints[0].PortVar = "" },
		"a connection": func(by map[string]*contract.Contract) {
			by["audit-log-forwarding"].Connects = nil
		},
		"a consumer role": func(by map[string]*contract.Contract) { by["restic-maintenance"].Role = "elsewhere" },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			components := loadComponents(t)
			by := make(map[string]*contract.Contract, len(components))
			for i := range components {
				by[components[i].ID] = &components[i]
			}
			edit(by)
			changed, err := Build(components).JSON()
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(baseline, changed) {
				t.Fatalf("editing %s left the flow table unchanged", name)
			}
		})
	}
}

func TestFlowTableShape(t *testing.T) {
	table := Build(loadComponents(t))
	if table.SchemaVersion != SchemaVersion || len(table.Endpoints) == 0 {
		t.Fatalf("table = %+v", table)
	}
	seen := map[string]bool{}
	for _, endpoint := range table.Endpoints {
		if !strings.HasPrefix(endpoint.ID, IDPrefix+endpoint.Provider+".") || seen[endpoint.ID] {
			t.Errorf("endpoint id %q is not unique auto-<provider>.<endpoint>", endpoint.ID)
		}
		seen[endpoint.ID] = true
		if endpoint.Audience == contract.AudienceLocal || endpoint.Audience == "" {
			t.Errorf("%s: a local endpoint is never in the table", endpoint.ID)
		}
		if (endpoint.Audience == contract.AudiencePeers || endpoint.Audience == contract.AudiencePeersAndUsers) && len(endpoint.Consumers) == 0 {
			t.Errorf("%s: a peers endpoint with no consumer opens for nobody", endpoint.ID)
		}
		if endpoint.Proto != "tcp" && endpoint.Proto != "udp" || endpoint.Port < 1 || endpoint.Port > 65535 {
			t.Errorf("%s: %s/%d", endpoint.ID, endpoint.Proto, endpoint.Port)
		}
	}
	// log-shipping's hosts are chosen when the site is applied: both groups, first with hosts.
	for _, endpoint := range table.Endpoints {
		if endpoint.ID != "auto-dashboard.loki" {
			continue
		}
		found := false
		for _, consumer := range endpoint.Consumers {
			if consumer.Component == "log-shipping" {
				found = consumer.FirstNonEmpty && strings.Join(consumer.Roles, ",") == "log-server,wazuh-manager"
			}
		}
		if !found {
			t.Errorf("loki consumers = %+v, want log-shipping on log-server then wazuh-manager", endpoint.Consumers)
		}
	}
	var decoded Table
	out, err := table.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Endpoints) != len(table.Endpoints) {
		t.Fatalf("round trip lost endpoints: %d != %d", len(decoded.Endpoints), len(table.Endpoints))
	}
}

// TestFlowTableCarriesTheConnectionsAPlaybookMakesNatively (kjelly/pilot#660, merge-gate P1): each
// connection below is made by an apply playbook (a native listener, an ssh hop) and is declared by a
// connects entry, so the table lists the consumer and the policy that holds only the management SSH
// rule does not cut it. One row per connection; the provider's role, port, protocol and audience are
// what the firewall opens.
func TestFlowTableCarriesTheConnectionsAPlaybookMakesNatively(t *testing.T) {
	table := Build(loadComponents(t))
	byID := map[string]Endpoint{}
	for _, endpoint := range table.Endpoints {
		byID[endpoint.ID] = endpoint
	}
	for _, want := range []struct {
		id, providerRole, audience, consumer, consumerRole string
		port                                               int
	}{
		// keycloak-ssh-monitor (0.0.0.0:7291, pam-oidc-sshd-apply.yml): Keycloak's backchannel logout calls it
		{"auto-pam-oidc-sshd.backchannelLogout", "linux-servers", "peers", "keycloak", "keycloak", 7291},
		// the Directory's ssh hop to the Gateway (pilot-access-directory-apply.yml ssh_config, port 22)
		{"auto-pilot-access-gateway.ssh", "pilot-access-gateway", "peers-and-users", "pilot-access-directory", "pilot-access-directory", 22},
		// login-probe's real ssh login to the freeipa-client hosts (login-probe-apply.yml, port 22)
		{"auto-freeipa-client.ssh", "freeipa-client", "peers-and-users", "login-probe", "login-probe", 22},
		// the Gateway's transport to the hosts that run pilot-access-target-policy (port 22)
		{"auto-pilot-access-target-policy.ssh", "pilot-access-target-policy", "peers-and-users", "pilot-access-gateway", "pilot-access-gateway", 22},
	} {
		endpoint, ok := byID[want.id]
		if !ok {
			t.Errorf("the flow table has no %s", want.id)
			continue
		}
		if endpoint.Proto != "tcp" || endpoint.Port != want.port || endpoint.Audience != want.audience || strings.Join(endpoint.ProviderRoles, ",") != want.providerRole {
			t.Errorf("%s = %s/%d audience %s provider roles %v, want tcp/%d audience %s role %s", want.id, endpoint.Proto, endpoint.Port, endpoint.Audience, endpoint.ProviderRoles, want.port, want.audience, want.providerRole)
		}
		found := false
		for _, consumer := range endpoint.Consumers {
			if consumer.Component == want.consumer {
				found = consumer.Via == "connect" && strings.Join(consumer.Roles, ",") == want.consumerRole
			}
		}
		if !found {
			t.Errorf("%s: consumers %+v, want %s (roles %s) via connect", want.id, endpoint.Consumers, want.consumer, want.consumerRole)
		}
	}
}

// TestFlowTableCarriesTheScopeAndConditionsOfTheNarrowedFlows (kjelly/pilot#660, merge-gate
// round 3): the flows the gate found broader than the real connection carry the narrowing in the
// table, and the two that cannot be derived say so.
func TestFlowTableCarriesTheScopeAndConditionsOfTheNarrowedFlows(t *testing.T) {
	table := Build(loadComponents(t))
	if table.SchemaVersion != 2 {
		t.Fatalf("schema_version = %d, want 2", table.SchemaVersion)
	}
	consumerOf := func(id, component string) (Endpoint, Consumer) {
		for _, endpoint := range table.Endpoints {
			if endpoint.ID != id {
				continue
			}
			for _, consumer := range endpoint.Consumers {
				if consumer.Component == component {
					return endpoint, consumer
				}
			}
		}
		t.Fatalf("no %s consumer %s in the table", id, component)
		return Endpoint{}, Consumer{}
	}
	if _, c := consumerOf("auto-freeipa-client.ssh", "login-probe"); c.Scope != "login-probe-targets" || c.Selector == nil || c.Selector.SSHPortUnset != 22 {
		t.Errorf("login-probe ssh consumer = %+v, want scope login-probe-targets with a selector whose unset port is 22", c)
	}
	if _, c := consumerOf("auto-pilot-access-target-policy.ssh", "pilot-access-gateway"); c.Scope != "operator" || strings.TrimSpace(c.Why) == "" {
		t.Errorf("gateway -> target-policy consumer = %+v, want scope operator with a reason", c)
	}
	if _, c := consumerOf("auto-pam-oidc-sshd.backchannelLogout", "keycloak"); c.Scope != "role" {
		t.Errorf("keycloak -> pam-oidc-sshd consumer = %+v, want the decided role x role allow (7291)", c)
	}
	if _, c := consumerOf("auto-prometheus.sidecar", "thanos-query"); c.Scope != "group-input" || c.Input != "thanos_query_store_group" || c.UnsetValue != "prometheus" {
		t.Errorf("thanos-query -> prometheus consumer = %+v, want a group-input scope on thanos_query_store_group defaulting to prometheus", c)
	}
	if e, _ := consumerOf("auto-log-server.relp", "audit-log-forwarding"); len(e.When) != 1 || e.When[0].Input != "siem_receiver_relp_enabled" || e.When[0].Value != true {
		t.Errorf("log-server relp endpoint when = %+v, want siem_receiver_relp_enabled equals true", e.When)
	}
	if _, c := consumerOf("auto-agent-controller.webhook", "alertmanager"); len(c.When) != 1 || c.When[0].Input != "alertmanager_forward_to_agent_controller" {
		t.Errorf("alertmanager -> agent-controller consumer when = %+v, want alertmanager_forward_to_agent_controller", c.When)
	}
	// freeipa-dns-client reaches the DNS endpoints only: the other freeipa-server endpoints are
	// not a connection it makes
	for _, endpoint := range table.Endpoints {
		if !strings.HasPrefix(endpoint.ID, "auto-freeipa-server.") {
			continue
		}
		for _, consumer := range endpoint.Consumers {
			if consumer.Component == "freeipa-dns-client" && endpoint.ID != "auto-freeipa-server.dnsTcp" && endpoint.ID != "auto-freeipa-server.dnsUdp" {
				t.Errorf("freeipa-dns-client is a consumer of %s, which it does not connect to", endpoint.ID)
			}
		}
	}
}
