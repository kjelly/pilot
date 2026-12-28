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
