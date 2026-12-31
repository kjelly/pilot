package contract

import (
	"fmt"
	"sort"
)

// Flow kinds, in the order they win when one connection is expressed twice.
const (
	FlowViaDependency = "dependency"
	FlowViaBinding    = "binding"
	FlowViaConnect    = "connect"
)

// Flow is one directed connection: the consumer component connects to one
// endpoint of the provider component. It is the single definition of "which
// components talk to which endpoints", shared by the host firewall flow table
// (internal/hostfirewall) and the bundle lint below.
//
// A flow comes from a providerEndpoint dependency, a binding, or a connects
// entry. Dependencies and bindings are what `pilot deploy` already reads;
// connects is only read here.
type Flow struct {
	Consumer string
	Provider string
	Endpoint string
	Via      string
	// Firewall is the firewall block of whichever relation of the consumer produces this flow and
	// declares one (the bundle lint allows at most one); nil means scope role with no condition.
	Firewall *FlowFirewall
}

// ConsumerRoles names the inventory groups whose hosts run a component, and
// whether the groups are alternatives (the first one with hosts) rather than a
// union. A component runs on its role group; log-shipping is the one component
// whose target group is chosen when the site is applied.
type ConsumerRoles struct {
	Groups        []string
	FirstNonEmpty bool
}

// siteTargetGroupFallbacks holds the components whose hosts are not simply
// their role group. The expression is the one playbooks/site.yml implements and
// contracts/<id>.yaml states in site.targetGroupExpression;
// TestSiteTargetGroupFallbacksMatchTheContracts keeps the three in step.
var siteTargetGroupFallbacks = map[string]struct {
	Expression string
	Roles      ConsumerRoles
}{
	"log-shipping": {
		Expression: "log-server if present, otherwise wazuh-manager",
		Roles:      ConsumerRoles{Groups: []string{"log-server", "wazuh-manager"}, FirstNonEmpty: true},
	},
}

// SiteTargetGroupExpression returns the target group expression a fallback
// component must state in its contract, and whether the component has one.
func SiteTargetGroupExpression(id string) (string, bool) {
	fallback, ok := siteTargetGroupFallbacks[id]
	return fallback.Expression, ok
}

// RolesOf returns the groups whose hosts run the component.
func RolesOf(component Contract) ConsumerRoles {
	if fallback, ok := siteTargetGroupFallbacks[component.ID]; ok {
		return fallback.Roles
	}
	return ConsumerRoles{Groups: []string{component.Role}}
}

// Flows derives every flow of a catalog, sorted by (provider, endpoint,
// consumer). Only endpoints other components connect to count (audience peers
// or peers-and-users): a unix socket, a local-only listener or a users-only
// endpoint has no flow, whichever way it is named. That is also the selection
// internal/networkcheck probes. A dependency without an endpoints filter reaches
// all of them; a connects entry that names an endpoint nobody can reach is
// rejected by the bundle lint instead of being dropped here.
func Flows(components []Contract) []Flow {
	flows, _ := deriveFlows(components)
	return flows
}

type flowKey struct{ consumer, provider, endpoint string }

// deriveFlows is Flows plus, per flow, every firewall block of the relations that produce it (the
// bundle lint requires at most one, so Flow.Firewall is unambiguous).
func deriveFlows(components []Contract) ([]Flow, map[flowKey][]*FlowFirewall) {
	byID := make(map[string]Contract, len(components))
	for _, component := range components {
		byID[component.ID] = component
	}
	type key = flowKey
	best := make(map[key]string)
	blocks := make(map[key][]*FlowFirewall)
	add := func(consumer, provider, endpoint, via string, firewall *FlowFirewall) {
		k := key{consumer, provider, endpoint}
		if current, seen := best[k]; !seen || flowRank(via) < flowRank(current) {
			best[k] = via
		}
		if firewall != nil {
			blocks[k] = append(blocks[k], firewall)
		}
	}
	for _, consumer := range components {
		for _, dependency := range consumer.Dependencies {
			if dependency.Relation != "providerEndpoint" {
				continue
			}
			provider, ok := byID[dependency.Component]
			if !ok {
				continue
			}
			if len(dependency.Endpoints) > 0 {
				for _, name := range dependency.Endpoints {
					if endpoint, found := peerEndpoint(provider, name); found {
						add(consumer.ID, provider.ID, endpoint.Name, FlowViaDependency, dependency.Firewall)
					}
				}
				continue
			}
			for _, endpoint := range provider.Endpoints {
				if endpoint.Scheme != "unix" && endpoint.ReachedByPeers() {
					add(consumer.ID, provider.ID, endpoint.Name, FlowViaDependency, dependency.Firewall)
				}
			}
		}
		for _, binding := range consumer.Bindings {
			provider, ok := byID[binding.From.Component]
			if !ok {
				continue
			}
			if endpoint, found := peerEndpoint(provider, binding.From.Endpoint); found {
				add(consumer.ID, provider.ID, endpoint.Name, FlowViaBinding, nil)
			}
		}
		for _, connect := range consumer.Connects {
			provider, ok := byID[connect.Component]
			if !ok {
				continue
			}
			for _, name := range connect.Endpoints {
				if endpoint, found := peerEndpoint(provider, name); found {
					add(consumer.ID, provider.ID, endpoint.Name, FlowViaConnect, connect.Firewall)
				}
			}
		}
	}
	flows := make([]Flow, 0, len(best))
	for k, via := range best {
		flow := Flow{Consumer: k.consumer, Provider: k.provider, Endpoint: k.endpoint, Via: via}
		if len(blocks[k]) > 0 {
			flow.Firewall = blocks[k][0]
		}
		flows = append(flows, flow)
	}
	sort.Slice(flows, func(i, j int) bool {
		a, b := flows[i], flows[j]
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		if a.Endpoint != b.Endpoint {
			return a.Endpoint < b.Endpoint
		}
		return a.Consumer < b.Consumer
	})
	return flows, blocks
}

func flowRank(via string) int {
	switch via {
	case FlowViaDependency:
		return 0
	case FlowViaBinding:
		return 1
	}
	return 2
}

func networkEndpoint(provider Contract, name string) (Endpoint, bool) {
	for _, endpoint := range provider.Endpoints {
		if endpoint.Name == name && endpoint.Scheme != "unix" {
			return endpoint, true
		}
	}
	return Endpoint{}, false
}

// peerEndpoint is a network endpoint other components connect to.
func peerEndpoint(provider Contract, name string) (Endpoint, bool) {
	endpoint, found := networkEndpoint(provider, name)
	return endpoint, found && endpoint.ReachedByPeers()
}

// validateFlowEndpoints is the bundle-level rule set for flows:
//
//   - a connects entry names a component and endpoints that exist, and the
//     endpoints are ones other components can reach (not audience local or
//     users), since a connection declared to a port the firewall and the
//     preflight never open would be a promise nothing keeps;
//   - an endpoint declared for peers has at least one consumer, otherwise
//     nothing could ever be opened for it and it should say local or users.
//
// A dependency or binding that names a local or users endpoint is left alone:
// it describes a same-host consumer (keycloak reads its database through a
// loopback-published port) and simply yields no flow.
func validateFlowEndpoints(components map[string]Contract) error {
	ids := make([]string, 0, len(components))
	for id := range components {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	list := make([]Contract, 0, len(ids))
	for _, id := range ids {
		list = append(list, components[id])
	}
	for _, id := range ids {
		consumer := components[id]
		for _, connect := range consumer.Connects {
			provider, ok := components[connect.Component]
			if !ok {
				return fmt.Errorf("component %q connects to unknown component %q", consumer.ID, connect.Component)
			}
			for _, name := range connect.Endpoints {
				endpoint, found := networkEndpoint(provider, name)
				if !found {
					return fmt.Errorf("component %q connects to unknown network endpoint %s.%s", consumer.ID, connect.Component, name)
				}
				if !endpoint.ReachedByPeers() {
					return fmt.Errorf("component %q connects to %s.%s, whose audience %q is not reached by other components", consumer.ID, connect.Component, name, endpoint.EffectiveAudience())
				}
			}
		}
	}
	consumed := make(map[[2]string]bool)
	flows, blocks := deriveFlows(list)
	for _, flow := range flows {
		consumed[[2]string{flow.Provider, flow.Endpoint}] = true
		if n := len(blocks[flowKey{flow.Consumer, flow.Provider, flow.Endpoint}]); n > 1 {
			return fmt.Errorf("component %q: %s.%s is produced by more than one relation with a firewall block", flow.Consumer, flow.Provider, flow.Endpoint)
		}
	}
	for _, id := range ids {
		provider := components[id]
		for _, endpoint := range provider.Endpoints {
			if endpoint.Scheme == "unix" || !endpoint.ReachedByPeers() || consumed[[2]string{provider.ID, endpoint.Name}] {
				continue
			}
			return fmt.Errorf("component %q endpoint %s is declared for audience %q but no dependency, binding or connects entry names a component that connects to it; say audience: local (or users) or declare the consumer", provider.ID, endpoint.Name, endpoint.EffectiveAudience())
		}
	}
	return nil
}
