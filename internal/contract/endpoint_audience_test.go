package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func portGroupVars(def any) []GroupVar {
	return []GroupVar{{Name: "svc_port", Type: "integer", Default: def}, {Name: "svc_name", Type: "string"}}
}

func TestValidateEndpointsAudiencePortVarAndConnects(t *testing.T) {
	cases := []struct {
		name      string
		endpoints []Endpoint
		vars      []GroupVar
		wantErr   string
	}{
		{name: "default audience", endpoints: []Endpoint{{Name: "a", Scheme: "http", Port: 80}}},
		{name: "every audience", endpoints: []Endpoint{
			{Name: "a", Scheme: "http", Port: 80, Audience: AudienceLocal},
			{Name: "b", Scheme: "http", Port: 81, Audience: AudiencePeers},
			{Name: "c", Scheme: "http", Port: 82, Audience: AudienceUsers},
			{Name: "d", Scheme: "http", Port: 83, Audience: AudiencePeersAndUsers},
		}},
		{name: "unknown audience", endpoints: []Endpoint{{Name: "a", Scheme: "http", Port: 80, Audience: "everyone"}}, wantErr: "audience must be one of"},
		{name: "port over 65535", endpoints: []Endpoint{{Name: "a", Scheme: "tcp", Port: 70000}}, wantErr: "port from 1 to 65535"},
		{name: "unix endpoint with audience", endpoints: []Endpoint{{Name: "s", Scheme: "unix", Path: "/run/x.sock", Audience: AudienceLocal}}, wantErr: "cannot set portVar or audience"},
		{name: "unix endpoint with portVar", endpoints: []Endpoint{{Name: "s", Scheme: "unix", Path: "/run/x.sock", PortVar: "svc_port"}}, vars: portGroupVars(80), wantErr: "cannot set portVar or audience"},
		{name: "portVar declared integer with matching default", endpoints: []Endpoint{{Name: "a", Scheme: "http", Port: 8090, PortVar: "svc_port"}}, vars: portGroupVars(8090)},
		{name: "portVar not declared", endpoints: []Endpoint{{Name: "a", Scheme: "http", Port: 8090, PortVar: "missing_port"}}, vars: portGroupVars(8090), wantErr: "not a declared groupVars name"},
		{name: "portVar not an integer", endpoints: []Endpoint{{Name: "a", Scheme: "http", Port: 8090, PortVar: "svc_name"}}, vars: portGroupVars(8090), wantErr: "must be an integer groupVar"},
		{name: "portVar default differs from the endpoint port", endpoints: []Endpoint{{Name: "a", Scheme: "http", Port: 8090, PortVar: "svc_port"}}, vars: portGroupVars(9000), wantErr: "must equal the endpoint port 8090"},
		{name: "portVar without a default", endpoints: []Endpoint{{Name: "a", Scheme: "http", Port: 8090, PortVar: "svc_port"}}, vars: portGroupVars(nil), wantErr: "must equal the endpoint port 8090"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateEndpoints(tc.endpoints, tc.vars)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("valid endpoints rejected: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestEndpointDefaultsAndProtocol(t *testing.T) {
	if got := (Endpoint{Scheme: "udp", Port: 53}).EffectiveAudience(); got != AudiencePeers {
		t.Fatalf("default audience = %q, want peers", got)
	}
	reached := map[string]bool{AudienceLocal: false, AudiencePeers: true, AudienceUsers: false, AudiencePeersAndUsers: true}
	for audience, want := range reached {
		if got := (Endpoint{Audience: audience}).ReachedByPeers(); got != want {
			t.Errorf("ReachedByPeers(%s) = %t, want %t", audience, got, want)
		}
	}
	for scheme, want := range map[string]string{"udp": "udp", "tcp": "tcp", "http": "tcp", "https": "tcp", "ldap": "tcp", "grpc": "tcp", "unix": ""} {
		if got := (Endpoint{Scheme: scheme}).Protocol(); got != want {
			t.Errorf("Protocol(%s) = %q, want %q", scheme, got, want)
		}
	}
}

func TestValidateConnects(t *testing.T) {
	cases := []struct {
		name    string
		connect []Connect
		wantErr string
	}{
		{name: "valid", connect: []Connect{{Component: "b", Endpoints: []string{"x", "y"}, Reason: "why"}, {Component: "c", Endpoints: []string{"z"}, Reason: "why"}}},
		{name: "none", connect: nil},
		{name: "no component", connect: []Connect{{Endpoints: []string{"x"}, Reason: "why"}}, wantErr: "component is required"},
		{name: "itself", connect: []Connect{{Component: "a", Endpoints: []string{"x"}, Reason: "why"}}, wantErr: "cannot connect to itself"},
		{name: "same component twice", connect: []Connect{{Component: "b", Endpoints: []string{"x"}, Reason: "why"}, {Component: "b", Endpoints: []string{"y"}, Reason: "why"}}, wantErr: "duplicate connects"},
		{name: "no reason", connect: []Connect{{Component: "b", Endpoints: []string{"x"}}}, wantErr: "requires a reason"},
		{name: "blank reason", connect: []Connect{{Component: "b", Endpoints: []string{"x"}, Reason: "  "}}, wantErr: "requires a reason"},
		{name: "no endpoints", connect: []Connect{{Component: "b", Reason: "why"}}, wantErr: "at least one endpoint"},
		{name: "empty endpoint name", connect: []Connect{{Component: "b", Endpoints: []string{""}, Reason: "why"}}, wantErr: "cannot be empty"},
		{name: "duplicate endpoint name", connect: []Connect{{Component: "b", Endpoints: []string{"x", "x"}, Reason: "why"}}, wantErr: "duplicate endpoints entry"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateConnects("a", tc.connect)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("valid connects rejected: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func flowCatalog() map[string]Contract {
	return map[string]Contract{
		"provider": {ID: "provider", Role: "provider", Endpoints: []Endpoint{
			{Name: "api", Scheme: "http", Port: 80},
			{Name: "ui", Scheme: "http", Port: 81, Audience: AudienceUsers},
			{Name: "admin", Scheme: "http", Port: 82, Audience: AudienceLocal},
			{Name: "mixed", Scheme: "http", Port: 83, Audience: AudiencePeersAndUsers},
			{Name: "sock", Scheme: "unix", Path: "/run/p.sock"},
		}},
		"client": {ID: "client", Role: "client",
			Dependencies: []Dependency{{Component: "provider", Relation: "providerEndpoint", Required: true}},
			Bindings:     []Binding{{Input: "host", From: BindingFrom{Component: "provider", Endpoint: "api"}}}},
	}
}

func catalogList(components map[string]Contract) []Contract {
	list := make([]Contract, 0, len(components))
	for _, component := range components {
		list = append(list, component)
	}
	return list
}

func TestFlowsSelectEndpointsOtherComponentsConnectTo(t *testing.T) {
	flows := Flows(catalogList(flowCatalog()))
	got := make([]string, 0, len(flows))
	for _, flow := range flows {
		got = append(got, flow.Consumer+"->"+flow.Provider+"."+flow.Endpoint+":"+flow.Via)
	}
	// An unfiltered dependency reaches api and mixed; ui (users), admin (local) and the socket have no flow.
	// The binding names api again and loses to the dependency.
	want := "client->provider.api:dependency,client->provider.mixed:dependency"
	if strings.Join(got, ",") != want {
		t.Fatalf("flows = %v, want %s", got, want)
	}
}

func TestFlowsExplicitFilterBindingAndConnectsAreTakenAsWritten(t *testing.T) {
	components := flowCatalog()
	client := components["client"]
	client.Dependencies = []Dependency{{Component: "provider", Relation: "providerEndpoint", Endpoints: []string{"mixed", "ui"}}}
	client.Bindings = []Binding{{Input: "host", From: BindingFrom{Component: "provider", Endpoint: "api"}}}
	components["client"] = client
	other := Contract{ID: "other", Role: "other", Connects: []Connect{{Component: "provider", Endpoints: []string{"api", "admin", "sock"}, Reason: "why"}}}
	components["other"] = other
	got := []string{}
	for _, flow := range Flows(catalogList(components)) {
		got = append(got, flow.Consumer+"->"+flow.Endpoint+":"+flow.Via)
	}
	// ui is users-only and admin local: a dependency filter or connects entry naming them yields no flow.
	want := "client->api:binding,other->api:connect,client->mixed:dependency"
	if strings.Join(got, ",") != want {
		t.Fatalf("flows = %v, want %s", got, want)
	}
}

func TestFlowsAreDeterministic(t *testing.T) {
	first := Flows(catalogList(flowCatalog()))
	for i := 0; i < 20; i++ {
		again := Flows(catalogList(flowCatalog()))
		if len(again) != len(first) {
			t.Fatalf("flow count changed: %d vs %d", len(again), len(first))
		}
		for j := range first {
			if first[j] != again[j] {
				t.Fatalf("flow %d changed between runs: %v vs %v", j, first[j], again[j])
			}
		}
	}
}

func TestValidateFlowEndpoints(t *testing.T) {
	withConnect := func(connect Connect) map[string]Contract {
		components := flowCatalog()
		components["other"] = Contract{ID: "other", Role: "other", Connects: []Connect{connect}}
		return components
	}
	cases := []struct {
		name       string
		components map[string]Contract
		wantErr    string
	}{
		{name: "dependency, binding and a users, local and socket endpoint", components: flowCatalog()},
		{name: "connects to a peers endpoint", components: withConnect(Connect{Component: "provider", Endpoints: []string{"api"}, Reason: "why"})},
		{name: "connects to a mixed endpoint", components: withConnect(Connect{Component: "provider", Endpoints: []string{"mixed"}, Reason: "why"})},
		{name: "connects to an unknown component", components: withConnect(Connect{Component: "ghost", Endpoints: []string{"api"}, Reason: "why"}), wantErr: "unknown component"},
		{name: "connects to an unknown endpoint", components: withConnect(Connect{Component: "provider", Endpoints: []string{"nope"}, Reason: "why"}), wantErr: "unknown network endpoint"},
		{name: "connects to a unix endpoint", components: withConnect(Connect{Component: "provider", Endpoints: []string{"sock"}, Reason: "why"}), wantErr: "unknown network endpoint"},
		{name: "connects to a local endpoint", components: withConnect(Connect{Component: "provider", Endpoints: []string{"admin"}, Reason: "why"}), wantErr: `audience "local" is not reached`},
		{name: "connects to a users endpoint", components: withConnect(Connect{Component: "provider", Endpoints: []string{"ui"}, Reason: "why"}), wantErr: `audience "users" is not reached`},
		{name: "peers endpoint nobody connects to", components: map[string]Contract{
			"provider": {ID: "provider", Role: "provider", Endpoints: []Endpoint{{Name: "orphan", Scheme: "tcp", Port: 9000}}},
		}, wantErr: "no dependency, binding or connects entry"},
		{name: "peers-and-users endpoint nobody connects to", components: map[string]Contract{
			"provider": {ID: "provider", Role: "provider", Endpoints: []Endpoint{{Name: "orphan", Scheme: "tcp", Port: 9000, Audience: AudiencePeersAndUsers}}},
		}, wantErr: "no dependency, binding or connects entry"},
		{name: "users and local endpoints need no consumer", components: map[string]Contract{
			"provider": {ID: "provider", Role: "provider", Endpoints: []Endpoint{
				{Name: "ui", Scheme: "tcp", Port: 9000, Audience: AudienceUsers},
				{Name: "admin", Scheme: "tcp", Port: 9001, Audience: AudienceLocal},
			}},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateFlowEndpoints(tc.components)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("valid catalog rejected: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestRolesOfFollowsTheSiteTargetGroupFallback(t *testing.T) {
	plain := RolesOf(Contract{ID: "dns", Role: "dns"})
	if len(plain.Groups) != 1 || plain.Groups[0] != "dns" || plain.FirstNonEmpty {
		t.Fatalf("RolesOf(dns) = %+v", plain)
	}
	shipping := RolesOf(Contract{ID: "log-shipping", Role: "log-server"})
	if len(shipping.Groups) != 2 || shipping.Groups[0] != "log-server" || shipping.Groups[1] != "wazuh-manager" || !shipping.FirstNonEmpty {
		t.Fatalf("RolesOf(log-shipping) = %+v", shipping)
	}
}

// The fallback table, the contract text and playbooks/site.yml state the same rule three times.
// A contract that gains a target group expression without a fallback, or whose text drifts from
// the table, makes the firewall compute the wrong consumer hosts.
func TestSiteTargetGroupFallbacksMatchTheContracts(t *testing.T) {
	loader, err := NewLoader(contractRepoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	contracts, err := loader.LoadDir(DefaultDirectory)
	if err != nil {
		t.Fatal(err)
	}
	for _, component := range contracts {
		expression := ""
		if component.Site.TargetGroupExpression != nil {
			expression = *component.Site.TargetGroupExpression
		}
		want, hasFallback := SiteTargetGroupExpression(component.ID)
		switch {
		case hasFallback && expression != want:
			t.Errorf("%s: site.targetGroupExpression = %q, the fallback table says %q", component.ID, expression, want)
		case !hasFallback && expression != "":
			t.Errorf("%s states site.targetGroupExpression %q but has no entry in siteTargetGroupFallbacks, so the host firewall would compute its hosts from role %q only", component.ID, expression, component.Role)
		}
	}
	for id := range siteTargetGroupFallbacks {
		found := false
		for _, component := range contracts {
			found = found || component.ID == id
		}
		if !found {
			t.Errorf("siteTargetGroupFallbacks names %s, which is not a contract", id)
		}
	}
}

// ValidateBundleReferences is the entry `pilot contract lint` and the repo-wide lint use: the flow
// rules must be part of it, not only a function a unit test calls.
func TestValidateBundleReferencesRunsTheFlowRules(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "apply.yml"), []byte("---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	build := func(provider Contract) Catalog {
		provider.Playbooks = Playbooks{Apply: "apply.yml"}
		catalog, err := NewCatalog([]Contract{provider})
		if err != nil {
			t.Fatal(err)
		}
		return catalog
	}
	orphan := Contract{ID: "provider", Role: "provider", Endpoints: []Endpoint{{Name: "orphan", Scheme: "tcp", Port: 9000}}}
	if err := ValidateBundleReferences(root, build(orphan)); err == nil || !strings.Contains(err.Error(), "no dependency, binding or connects entry") {
		t.Fatalf("a peers endpoint nobody connects to passed the bundle lint: %v", err)
	}
	orphan.Endpoints[0].Audience = AudienceLocal
	if err := ValidateBundleReferences(root, build(orphan)); err != nil {
		t.Fatalf("the same endpoint with audience local was refused: %v", err)
	}
}
