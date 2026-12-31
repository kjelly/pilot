package contract

import (
	"fmt"
	"strings"
)

// Scopes of a FlowFirewall: which hosts a derived allow is computed for
// (docs/verification/host-firewall.md section 1.8).
const (
	// FirewallScopeRole is the default: every host of the consuming role connects to every host of
	// the providing role.
	FirewallScopeRole = "role"
	// FirewallScopeOperator marks a connection the inventory cannot decide (FreeIPA state, a
	// hand-configured service): nothing is derived and the preview names the missing rule.
	FirewallScopeOperator = "operator"
	// FirewallScopeGroupInput selects the provider hosts by an inventory group named by a string
	// input of the consumer (thanos_query_store_group).
	FirewallScopeGroupInput = "group-input"
	// FirewallScopeLoginProbeTargets is login-probe's target set, computed from its inventory
	// inputs by the firewall helper the way login-probe-apply.yml does.
	FirewallScopeLoginProbeTargets = "login-probe-targets"
)

// Firewall condition "unset" modes: the playbook's default(x) (only an undefined variable is
// unset) or default(x, true) (an empty one is too).
const (
	FirewallUnsetUndefined = "undefined"
	FirewallUnsetEmpty     = "empty"
)

// FlowFirewall says how the host firewall derives the allows of one relation (a connects entry
// or a providerEndpoint dependency). The zero value is scope role with no condition.
type FlowFirewall struct {
	Scope      string              `yaml:"scope"`
	Why        string              `yaml:"why"`
	Input      string              `yaml:"input"`
	UnsetWhen  string              `yaml:"unsetWhen"`
	UnsetValue any                 `yaml:"unsetValue"`
	When       []FirewallCondition `yaml:"when"`
}

// EffectiveScope is the scope with the default applied.
func (f *FlowFirewall) EffectiveScope() string {
	if f == nil || f.Scope == "" {
		return FirewallScopeRole
	}
	return f.Scope
}

// FirewallCondition is one condition a flow needs before an allow is derived. Input is a groupVar
// of the contract that declares the block: the consumer's for a relation, the provider's for an
// endpoint.
type FirewallCondition struct {
	Input      string   `yaml:"input"`
	Operator   string   `yaml:"operator"`
	Value      any      `yaml:"value"`
	Allowed    []string `yaml:"allowed"`
	UnsetWhen  string   `yaml:"unsetWhen"`
	UnsetValue any      `yaml:"unsetValue"`
	Otherwise  string   `yaml:"otherwise"`
}

// EndpointFirewall holds the provider-side conditions of an endpoint.
type EndpointFirewall struct {
	When []FirewallCondition `yaml:"when"`
}

// firewallConditionTypes are the groupVar types a firewall condition can read.
var firewallConditionTypes = map[string]bool{"boolean": true, "string": true, "stringList": true, "integer": true}

// validateFirewall is the local rule set for every firewall block of a contract.
func validateFirewall(contract Contract) error {
	vars := make(map[string]GroupVar, len(contract.GroupVars))
	for _, groupVar := range contract.GroupVars {
		vars[groupVar.Name] = groupVar
	}
	for _, dependency := range contract.Dependencies {
		if dependency.Firewall == nil {
			continue
		}
		where := fmt.Sprintf("dependency %q firewall", dependency.Component)
		if dependency.Relation != "providerEndpoint" {
			return fmt.Errorf("%s: only a providerEndpoint dependency may carry a firewall block", where)
		}
		if err := validateFlowFirewall(where, contract.ID, dependency.Firewall, vars); err != nil {
			return err
		}
	}
	for _, connect := range contract.Connects {
		if connect.Firewall == nil {
			continue
		}
		where := fmt.Sprintf("connects %q firewall", connect.Component)
		if err := validateFlowFirewall(where, contract.ID, connect.Firewall, vars); err != nil {
			return err
		}
		if connect.Firewall.Scope == FirewallScopeLoginProbeTargets &&
			(contract.ID != "login-probe" || connect.Component != "freeipa-client" || len(connect.Endpoints) != 1 || connect.Endpoints[0] != "ssh") {
			return fmt.Errorf("%s: scope %s is only for login-probe's connects entry to freeipa-client with endpoints [ssh]", where, FirewallScopeLoginProbeTargets)
		}
	}
	for _, endpoint := range contract.Endpoints {
		if endpoint.Firewall == nil {
			continue
		}
		where := fmt.Sprintf("endpoint %q firewall", endpoint.Name)
		if endpoint.Scheme == "unix" {
			return fmt.Errorf("%s: a unix endpoint has no network listener to condition", where)
		}
		for index, condition := range endpoint.Firewall.When {
			if err := validateFirewallCondition(fmt.Sprintf("%s when[%d]", where, index), condition, vars, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateFlowFirewall(where, self string, firewall *FlowFirewall, vars map[string]GroupVar) error {
	switch firewall.Scope {
	case "", FirewallScopeRole:
		if firewall.Why != "" || firewall.Input != "" || firewall.UnsetWhen != "" || firewall.UnsetValue != nil {
			return fmt.Errorf("%s: why, input, unsetWhen and unsetValue belong to the operator and group-input scopes", where)
		}
	case FirewallScopeOperator:
		why := strings.TrimSpace(firewall.Why)
		if why == "" || len(firewall.Why) > 200 || strings.ContainsAny(firewall.Why, "\r\n") {
			return fmt.Errorf("%s: scope operator needs a why of at most 200 characters on one line (it is the text of the preview warning)", where)
		}
		if firewall.Input != "" || firewall.UnsetWhen != "" || firewall.UnsetValue != nil || len(firewall.When) > 0 {
			return fmt.Errorf("%s: scope operator derives nothing, so input, unsetWhen, unsetValue and when have no effect", where)
		}
	case FirewallScopeGroupInput:
		if firewall.Why != "" {
			return fmt.Errorf("%s: why belongs to the operator scope", where)
		}
		input, ok := vars[firewall.Input]
		if firewall.Input == "" || !ok || input.Type != "string" || input.Secret {
			return fmt.Errorf("%s: scope group-input needs input naming a non-secret string groupVar of %s", where, self)
		}
		switch firewall.UnsetWhen {
		case FirewallUnsetUndefined, FirewallUnsetEmpty:
		default:
			return fmt.Errorf("%s: scope group-input needs unsetWhen undefined or empty", where)
		}
		if input.Default == nil {
			if _, isString := firewall.UnsetValue.(string); !isString || firewall.UnsetValue == "" {
				return fmt.Errorf("%s: %s has no contract default, so unsetValue (the group used when it is unset) is required", where, input.Name)
			}
		} else if firewall.UnsetValue != nil {
			return fmt.Errorf("%s: %s has a contract default, so unsetValue is forbidden (the default is the unset value)", where, input.Name)
		}
	case FirewallScopeLoginProbeTargets:
		if firewall.Why != "" || firewall.Input != "" || firewall.UnsetWhen != "" || firewall.UnsetValue != nil || len(firewall.When) > 0 {
			return fmt.Errorf("%s: scope %s takes no other field", where, FirewallScopeLoginProbeTargets)
		}
	default:
		return fmt.Errorf("%s: scope %q must be role, operator, group-input or login-probe-targets", where, firewall.Scope)
	}
	for index, condition := range firewall.When {
		if err := validateFirewallCondition(fmt.Sprintf("%s when[%d]", where, index), condition, vars, true); err != nil {
			return err
		}
	}
	return nil
}

func validateFirewallCondition(where string, condition FirewallCondition, vars map[string]GroupVar, relation bool) error {
	input, ok := vars[condition.Input]
	if !ok {
		return fmt.Errorf("%s: input %q is not a groupVar of the declaring contract", where, condition.Input)
	}
	if input.Secret {
		return fmt.Errorf("%s: input %q is secret; a firewall condition never reads a secret", where, condition.Input)
	}
	if !firewallConditionTypes[input.Type] {
		return fmt.Errorf("%s: input %q has type %s; a condition reads a boolean, string, stringList or integer", where, condition.Input, input.Type)
	}
	switch condition.UnsetWhen {
	case FirewallUnsetUndefined, FirewallUnsetEmpty:
	default:
		return fmt.Errorf("%s: unsetWhen must be undefined (the playbook says default(x)) or empty (default(x, true))", where)
	}
	switch condition.Otherwise {
	case "", "silent":
	case "warn":
		if !relation {
			return fmt.Errorf("%s: otherwise is only for relation conditions", where)
		}
	default:
		return fmt.Errorf("%s: otherwise must be silent or warn", where)
	}
	if len(condition.Allowed) > 0 && input.Type != "string" {
		return fmt.Errorf("%s: allowed is only for string inputs", where)
	}
	switch condition.Operator {
	case "equals", "notEquals":
		if condition.Value == nil {
			return fmt.Errorf("%s: operator %s needs a value", where, condition.Operator)
		}
		if !firewallValueMatches(input.Type, condition.Value) {
			return fmt.Errorf("%s: value %v is not a %s, the type of %s", where, condition.Value, input.Type, condition.Input)
		}
		if len(condition.Allowed) > 0 && !containsString(condition.Allowed, condition.Value) {
			return fmt.Errorf("%s: value %v is not one of allowed %v", where, condition.Value, condition.Allowed)
		}
		if input.Default != nil {
			if condition.UnsetValue != nil {
				return fmt.Errorf("%s: %s has a contract default, so unsetValue is forbidden", where, condition.Input)
			}
		} else if condition.UnsetValue == nil || !firewallValueMatches(input.Type, condition.UnsetValue) {
			return fmt.Errorf("%s: %s has no contract default, so unsetValue (a %s) is required", where, condition.Input, input.Type)
		}
	case "empty", "nonEmpty":
		if input.Type != "string" && input.Type != "stringList" {
			return fmt.Errorf("%s: operator %s reads a string or stringList input", where, condition.Operator)
		}
		if condition.Value != nil || condition.UnsetValue != nil {
			return fmt.Errorf("%s: operator %s takes neither value nor unsetValue", where, condition.Operator)
		}
	default:
		return fmt.Errorf("%s: operator %q must be equals, notEquals, empty or nonEmpty", where, condition.Operator)
	}
	return nil
}

func firewallValueMatches(typ string, value any) bool {
	switch typ {
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "integer":
		_, ok := NormalizeInteger(value)
		return ok
	}
	return false
}

func containsString(list []string, value any) bool {
	text, ok := value.(string)
	if !ok {
		return false
	}
	for _, item := range list {
		if item == text {
			return true
		}
	}
	return false
}

// FirewallConditionUnset is the value a condition reads when its input is unset: the groupVar's
// contract default, else the condition's unsetValue, else nil (empty and nonEmpty look at the
// absence itself).
func FirewallConditionUnset(condition FirewallCondition, input GroupVar) any {
	if condition.Operator == "empty" || condition.Operator == "nonEmpty" {
		return nil
	}
	if input.Default != nil {
		return input.Default
	}
	return condition.UnsetValue
}
