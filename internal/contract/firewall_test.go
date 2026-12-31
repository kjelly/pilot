package contract

import (
	"strings"
	"testing"
)

// The lint rules of the `firewall` block (kjelly/pilot#660, docs/verification/host-firewall.md
// section 1.8). Each rule has a case that fires and the nearest valid block that does not.

func firewallVars() []GroupVar {
	return []GroupVar{
		{Name: "enabled", Type: "boolean", Default: false},
		{Name: "enabled_nodefault", Type: "boolean"},
		{Name: "mode", Type: "string"},
		{Name: "mode_default", Type: "string", Default: "auto"},
		{Name: "targets", Type: "stringList"},
		{Name: "group", Type: "string"},
		{Name: "group_default", Type: "string", Default: "prometheus"},
		{Name: "secret_value", Type: "string", Secret: true},
		{Name: "count", Type: "integer", Default: 3},
		{Name: "blob", Type: "object"},
	}
}

func firewallContract(id string, edit func(*Contract)) Contract {
	c := Contract{ID: id, Role: id, GroupVars: firewallVars(),
		Dependencies: []Dependency{{Component: "provider", Relation: "providerEndpoint", Required: true}},
		Connects:     []Connect{{Component: "provider", Endpoints: []string{"api"}, Reason: "why"}},
		Endpoints:    []Endpoint{{Name: "api", Scheme: "tcp", Port: 80}},
	}
	edit(&c)
	return c
}

func TestValidateFirewallBlocks(t *testing.T) {
	cond := func(edit func(*FirewallCondition)) FirewallCondition {
		c := FirewallCondition{Input: "enabled", Operator: "equals", Value: true, UnsetWhen: "undefined"}
		edit(&c)
		return c
	}
	relation := func(fw *FlowFirewall) func(*Contract) {
		return func(c *Contract) { c.Connects[0].Firewall = fw }
	}
	when := func(conds ...FirewallCondition) *FlowFirewall { return &FlowFirewall{When: conds} }
	cases := []struct {
		name    string
		edit    func(*Contract)
		wantErr string
	}{
		{name: "a plain condition", edit: relation(when(cond(func(*FirewallCondition) {})))},
		{name: "scope role is the default", edit: relation(&FlowFirewall{Scope: "role"})},
		{name: "role with a why", edit: relation(&FlowFirewall{Why: "x"}), wantErr: "belong to the operator and group-input scopes"},
		{name: "role with an input", edit: relation(&FlowFirewall{Input: "group"}), wantErr: "belong to the operator and group-input scopes"},
		{name: "unknown scope", edit: relation(&FlowFirewall{Scope: "everyone"}), wantErr: "must be role, operator, group-input or login-probe-targets"},
		// operator
		{name: "operator with a why", edit: relation(&FlowFirewall{Scope: "operator", Why: "when this host is a transport target"})},
		{name: "operator without a why", edit: relation(&FlowFirewall{Scope: "operator"}), wantErr: "why of at most 200 characters on one line"},
		{name: "operator with a long why", edit: relation(&FlowFirewall{Scope: "operator", Why: strings.Repeat("x", 201)}), wantErr: "why of at most 200 characters on one line"},
		{name: "operator with a multi-line why", edit: relation(&FlowFirewall{Scope: "operator", Why: "a\nb"}), wantErr: "why of at most 200 characters on one line"},
		{name: "operator with an input", edit: relation(&FlowFirewall{Scope: "operator", Why: "x", Input: "group"}), wantErr: "derives nothing"},
		{name: "operator with a condition", edit: relation(&FlowFirewall{Scope: "operator", Why: "x", When: []FirewallCondition{cond(func(*FirewallCondition) {})}}), wantErr: "derives nothing"},
		// group-input
		{name: "group-input with a contract default", edit: relation(&FlowFirewall{Scope: "group-input", Input: "group_default", UnsetWhen: "undefined"})},
		{name: "group-input without a default and with unsetValue", edit: relation(&FlowFirewall{Scope: "group-input", Input: "group", UnsetWhen: "undefined", UnsetValue: "prometheus"})},
		{name: "group-input without a default and without unsetValue", edit: relation(&FlowFirewall{Scope: "group-input", Input: "group", UnsetWhen: "undefined"}), wantErr: "unsetValue (the group used when it is unset) is required"},
		{name: "group-input with a default and an unsetValue", edit: relation(&FlowFirewall{Scope: "group-input", Input: "group_default", UnsetWhen: "undefined", UnsetValue: "x"}), wantErr: "unsetValue is forbidden"},
		{name: "group-input on a list", edit: relation(&FlowFirewall{Scope: "group-input", Input: "targets", UnsetWhen: "undefined"}), wantErr: "non-secret string groupVar"},
		{name: "group-input on a secret", edit: relation(&FlowFirewall{Scope: "group-input", Input: "secret_value", UnsetWhen: "undefined", UnsetValue: "x"}), wantErr: "non-secret string groupVar"},
		{name: "group-input on an undeclared input", edit: relation(&FlowFirewall{Scope: "group-input", Input: "nope", UnsetWhen: "undefined", UnsetValue: "x"}), wantErr: "non-secret string groupVar"},
		{name: "group-input without unsetWhen", edit: relation(&FlowFirewall{Scope: "group-input", Input: "group_default"}), wantErr: "unsetWhen undefined or empty"},
		{name: "group-input with a why", edit: relation(&FlowFirewall{Scope: "group-input", Input: "group_default", UnsetWhen: "empty", Why: "x"}), wantErr: "why belongs to the operator scope"},
		// login-probe-targets is for one relation only
		{name: "login-probe-targets elsewhere", edit: relation(&FlowFirewall{Scope: "login-probe-targets"}), wantErr: "only for login-probe's connects entry"},
		// conditions
		{name: "an undeclared input", edit: relation(when(cond(func(c *FirewallCondition) { c.Input = "nope" }))), wantErr: "is not a groupVar of the declaring contract"},
		{name: "a secret input", edit: relation(when(cond(func(c *FirewallCondition) { c.Input = "secret_value"; c.Operator = "nonEmpty"; c.Value = nil }))), wantErr: "is secret"},
		{name: "an object input", edit: relation(when(cond(func(c *FirewallCondition) { c.Input = "blob" }))), wantErr: "has type object"},
		{name: "unsetWhen missing", edit: relation(when(cond(func(c *FirewallCondition) { c.UnsetWhen = "" }))), wantErr: "unsetWhen must be undefined"},
		{name: "unsetWhen unknown", edit: relation(when(cond(func(c *FirewallCondition) { c.UnsetWhen = "null" }))), wantErr: "unsetWhen must be undefined"},
		{name: "otherwise warn on a relation", edit: relation(when(cond(func(c *FirewallCondition) {
			c.Input = "targets"
			c.Operator = "empty"
			c.Value = nil
			c.UnsetWhen = "empty"
			c.Otherwise = "warn"
		})))},
		{name: "otherwise unknown", edit: relation(when(cond(func(c *FirewallCondition) { c.Otherwise = "shout" }))), wantErr: "otherwise must be silent or warn"},
		{name: "otherwise warn on an endpoint", edit: func(c *Contract) {
			c.Endpoints[0].Firewall = &EndpointFirewall{When: []FirewallCondition{cond(func(c *FirewallCondition) { c.Otherwise = "warn" })}}
		}, wantErr: "otherwise is only for relation conditions"},
		{name: "allowed on a boolean", edit: relation(when(cond(func(c *FirewallCondition) { c.Allowed = []string{"true"} }))), wantErr: "allowed is only for string inputs"},
		{name: "equals without a value", edit: relation(when(cond(func(c *FirewallCondition) { c.Value = nil }))), wantErr: "needs a value"},
		{name: "equals with a value of the wrong type", edit: relation(when(cond(func(c *FirewallCondition) { c.Value = "yes" }))), wantErr: "is not a boolean"},
		{name: "equals outside allowed", edit: relation(when(cond(func(c *FirewallCondition) {
			c.Input = "mode_default"
			c.Value = "ha"
			c.Allowed = []string{"auto", "single"}
		}))), wantErr: "is not one of allowed"},
		{name: "equals inside allowed", edit: relation(when(cond(func(c *FirewallCondition) {
			c.Input = "mode_default"
			c.Operator = "notEquals"
			c.Value = "single"
			c.Allowed = []string{"auto", "single"}
		})))},
		{name: "a defaulted input with an unsetValue", edit: relation(when(cond(func(c *FirewallCondition) { c.UnsetValue = false }))), wantErr: "has a contract default, so unsetValue is forbidden"},
		{name: "an undefaulted input with an unsetValue", edit: relation(when(cond(func(c *FirewallCondition) { c.Input = "enabled_nodefault"; c.UnsetValue = false })))},
		{name: "an undefaulted input without an unsetValue", edit: relation(when(cond(func(c *FirewallCondition) { c.Input = "enabled_nodefault" }))), wantErr: "has no contract default, so unsetValue"},
		{name: "empty on a boolean", edit: relation(when(cond(func(c *FirewallCondition) { c.Operator = "empty"; c.Value = nil }))), wantErr: "reads a string or stringList input"},
		{name: "empty with a value", edit: relation(when(cond(func(c *FirewallCondition) { c.Input = "targets"; c.Operator = "empty"; c.UnsetWhen = "empty" }))), wantErr: "takes neither value nor unsetValue"},
		{name: "nonEmpty on a string", edit: relation(when(cond(func(c *FirewallCondition) {
			c.Input = "mode"
			c.Operator = "nonEmpty"
			c.Value = nil
			c.UnsetWhen = "empty"
		})))},
		{name: "an unknown operator", edit: relation(when(cond(func(c *FirewallCondition) { c.Operator = "like" }))), wantErr: "must be equals, notEquals, empty or nonEmpty"},
		// where a block may sit
		{name: "a firewall on a non providerEndpoint dependency", edit: func(c *Contract) {
			c.Dependencies[0].Relation = "sameHosts"
			c.Dependencies[0].Firewall = when(cond(func(*FirewallCondition) {}))
		}, wantErr: "only a providerEndpoint dependency"},
		{name: "a firewall on a unix endpoint", edit: func(c *Contract) {
			c.Endpoints = []Endpoint{{Name: "sock", Scheme: "unix", Path: "/run/x.sock", Firewall: &EndpointFirewall{When: []FirewallCondition{cond(func(*FirewallCondition) {})}}}}
		}, wantErr: "a unix endpoint has no network listener"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateFirewall(firewallContract("consumer", tc.edit))
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("valid block rejected: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// Lint rule 10: one flow cannot be produced by two relations that both carry a block, because the
// helper could not tell which narrowing applies.
func TestValidateFlowEndpointsRefusesTwoFirewallBlocksForOneFlow(t *testing.T) {
	cond := []FirewallCondition{{Input: "enabled", Operator: "equals", Value: true, UnsetWhen: "undefined"}}
	catalog := func(dependency, connect *FlowFirewall) map[string]Contract {
		components := flowCatalog()
		client := components["client"]
		client.GroupVars = firewallVars()
		client.Dependencies = []Dependency{{Component: "provider", Relation: "providerEndpoint", Required: true, Firewall: dependency}}
		client.Connects = []Connect{{Component: "provider", Endpoints: []string{"api"}, Reason: "why", Firewall: connect}}
		components["client"] = client
		return components
	}
	if err := validateFlowEndpoints(catalog(&FlowFirewall{When: cond}, &FlowFirewall{When: cond})); err == nil ||
		!strings.Contains(err.Error(), "is produced by more than one relation with a firewall block") {
		t.Fatalf("two blocks for one flow: err = %v", err)
	}
	for name, components := range map[string]map[string]Contract{
		"one block": catalog(&FlowFirewall{When: cond}, nil),
		"no block":  catalog(nil, nil),
	} {
		if err := validateFlowEndpoints(components); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
