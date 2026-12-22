package cmd

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansibleliteral"
)

// Class-level guards for issue #633 (spec 2026-10-30-pilot-mcp-remote-access-spec.md §16
// item 28). The isolated tests of edit_literal_ansible_test.go show that the values they
// write are data; these make sure the next action, the next parameter, the next writer and
// the next playbook that reads a file are classified before they ship.

// paramClass is what becomes of a string a remote client gives to an edit action.
type paramClass string

const (
	// classClientLiteral: free text that is stored in a file Ansible loads; the remote
	// policy stores it as an `!unsafe` literal when it could be a template. Every pair
	// needs a row in literalRows (TestRegression_RemoteEditStoresClientTextAsData).
	classClientLiteral paramClass = "client-literal"
	// classAllowlisted: the action's own validator refuses a template-shaped value, so
	// it is never stored. Every pair needs a row in refusalRows.
	classAllowlisted paramClass = "allowlisted"
	// classKeyPosition: names a host, a key or a file; it is a YAML key or part of a
	// path, not a value. A value tag cannot protect it, so it is held to a plain-name
	// allowlist by the action's validator and by the writer (ansibleliteral.CheckHostName
	// and friends); every pair needs a row in nameRows (edit_literal_names_test.go).
	classKeyPosition paramClass = "key-position"
	// classRemoteUnreachable: the action writes a file a remote session cannot write
	// (the .vault of the environment is mounted read-only, and a roster outside .vault/
	// is refused by errRosterOutsideEditScope).
	classRemoteUnreachable paramClass = "remote-unreachable"
	// classPilotOnly: stored in a file only pilot reads, or never stored.
	classPilotOnly paramClass = "pilot-only"
	// classUntrustedConsumer: stored in a file that a playbook parses with from_yaml,
	// where an `!unsafe` tag is not data but an error; it is never tagged, and every
	// consumer treats what it reads as untrusted text (TestRegression_FilesReadWithFromYAMLAreNeverTagged).
	classUntrustedConsumer paramClass = "untrusted-consumer"
)

// editSinks is where each action writes, which is what decides how its parameters are
// stored. Every action of editActionRegistry() is here.
var editSinks = map[string][]string{
	"hosts": {"create_host", "set_host_field", "enable_role", "disable_role", "delete_host", "add_extra_var", "edit_extra_var",
		"delete_extra_var", "add_annotation", "edit_annotation", "delete_annotation", "discard_hosts", "apply_role_preset",
		"copy_roles_from_host", "save_hosts"},
	"presets":   {"create_role_preset", "rename_role_preset", "delete_role_preset", "restore_role_presets"},
	"groupvars": {"set_group_var", "set_group_var_list", "restore_group_var_default", "backfill_group_vars", "save_group_vars", "discard_group_vars"},
	"labels":    {"set_prometheus_annotation_label", "delete_prometheus_annotation_label"},
	"vault":     {"configure_alertmanager_receiver", "add_vault_key", "set_vault_value", "delete_vault_key", "save_vault", "discard_vault"},
	"roster": {"create_user", "set_user_field", "set_user_password", "add_ssh_key", "delete_ssh_key", "create_group", "set_group_field",
		"set_group_members_users", "set_group_members_groups", "create_hostgroup", "set_hostgroup_field", "set_hostgroup_hostgroups",
		"create_hbac_rule", "set_hbac_groups", "set_hbac_users", "set_hbac_targets", "set_hbac_services", "set_hbac_disable_allow_all",
		"delete_hbac_rule", "restore_hbac_rule", "create_grant", "set_grant_subjects", "set_grant_targets", "set_grant_validity",
		"set_grant_justification", "set_grant_privilege", "set_grant_activation", "delete_grant", "activate_breakglass",
		"deactivate_breakglass", "create_sudo_command_group", "set_sudo_command_group_commands", "create_sudo_rule",
		"set_sudo_rule_groups", "set_sudo_rule_command_groups", "set_sudo_rule_commands", "set_sudo_rule_allow_mode",
		"create_password_policy", "set_password_policy_field", "delete_password_policy", "set_user_authentication_types",
		"create_credential_policy", "set_credential_policy_field", "delete_credential_policy"},
	"dns": {"create_dns_manifest", "create_dns_zone", "set_dns_zone_field", "create_dns_record", "set_dns_record_field",
		"set_dns_record_values", "set_dns_record_target_host"},
	"iep": {"create_internal_endpoint_manifest", "create_internal_endpoint", "set_internal_endpoint_state", "set_internal_endpoint_dns",
		"set_internal_endpoint_route_direct", "set_internal_endpoint_route_proxy", "set_internal_endpoint_tls_disabled",
		"set_internal_endpoint_tls_freeipa", "set_internal_endpoint_tls_sink"},
	"monitoring": {"bootstrap_snmp_baseline", "create_monitoring_target", "set_monitoring_target_address", "set_monitoring_target_profile",
		"set_monitoring_target_site", "set_monitoring_target_label", "enable_monitoring_target", "disable_monitoring_target",
		"delete_monitoring_target", "create_monitoring_profile", "set_monitoring_profile_job_name", "set_monitoring_profile_scheme",
		"set_monitoring_profile_metrics_path", "set_monitoring_profile_scrape_interval", "set_monitoring_profile_scrape_timeout",
		"set_monitoring_profile_auth_ref", "set_monitoring_profile_tls", "delete_monitoring_profile"},
}

// sinkParamClasses classifies each parameter of each sink. "*" is every parameter of the
// sink and is only for the classes that need no per-parameter proof.
var sinkParamClasses = map[string]map[string]paramClass{
	"hosts": {
		"host": classKeyPosition, "key": classKeyPosition, "preset": classKeyPosition, "source_host": classKeyPosition,
		"field": classAllowlisted, "role": classAllowlisted,
		"value": classClientLiteral, "value_env": classClientLiteral, "host_vars": classClientLiteral,
		"confirm": classPilotOnly,
	},
	"presets":    {"*": classPilotOnly},
	"groupvars":  {"file": classKeyPosition, "key": classKeyPosition, "value": classClientLiteral, "values": classClientLiteral},
	"labels":     {"key": classAllowlisted, "value": classAllowlisted},
	"vault":      {"*": classRemoteUnreachable},
	"roster":     {"*": classRemoteUnreachable},
	"monitoring": {"*": classUntrustedConsumer},
	"dns": {
		"domain": classClientLiteral, "realm": classClientLiteral, "server": classClientLiteral,
		"zone": classAllowlisted, "record_name": classAllowlisted, "record_type": classAllowlisted, "target_host": classAllowlisted,
		"values": classAllowlisted, "field": classAllowlisted, "value": classAllowlisted,
	},
	"iep": {
		"cert_file": classClientLiteral, "key_file": classClientLiteral, "key_owner": classClientLiteral, "key_group": classClientLiteral,
		"reload_unit": classClientLiteral, "upstream_sni": classClientLiteral,
		"fqdn": classAllowlisted, "zone": classAllowlisted, "target_host": classAllowlisted, "target_address": classAllowlisted,
		"proxy_host": classAllowlisted, "upstream_host": classAllowlisted, "upstream_address": classAllowlisted,
		"upstream_port": classAllowlisted, "upstream_scheme": classAllowlisted, "upstream_tls_verify": classAllowlisted,
		"dns_ttl": classAllowlisted, "tls_port": classAllowlisted, "key_mode": classAllowlisted, "value": classAllowlisted,
	},
}

type actionParams struct {
	name   string
	params []string
}

type classification struct {
	sinks   map[string][]string
	classes map[string]map[string]paramClass
}

func registryParams() []actionParams {
	var out []actionParams
	for _, def := range editActionRegistry() {
		params := append(append([]string{}, def.Spec.Required...), def.Spec.Optional...)
		out = append(out, actionParams{name: def.Spec.Name, params: params})
	}
	return out
}

// classify returns the class of (action, param), or "" when it has none.
func (c classification) classify(action, param string) (sink string, class paramClass) {
	for s, actions := range c.sinks {
		for _, a := range actions {
			if a == action {
				sink = s
			}
		}
	}
	if sink == "" {
		return "", ""
	}
	if cls, ok := c.classes[sink][param]; ok {
		return sink, cls
	}
	return sink, c.classes[sink]["*"]
}

// classificationProblems is what is wrong with the table for the given registry: an
// action with no sink, a parameter with no class, and every entry that names something
// the registry no longer has.
func classificationProblems(c classification, registry []actionParams) []string {
	var problems []string
	known, usedParams := map[string]bool{}, map[string]map[string]bool{}
	for _, a := range registry {
		known[a.name] = true
		sink, _ := c.classify(a.name, "")
		if sink == "" {
			problems = append(problems, fmt.Sprintf("action %q has no sink: classify what it writes", a.name))
			continue
		}
		if usedParams[sink] == nil {
			usedParams[sink] = map[string]bool{}
		}
		for _, p := range a.params {
			if _, class := c.classify(a.name, p); class == "" {
				problems = append(problems, fmt.Sprintf("parameter %q of %q (sink %s) has no class", p, a.name, sink))
			}
			usedParams[sink][p] = true
		}
	}
	for sink, actions := range c.sinks {
		for _, a := range actions {
			if !known[a] {
				problems = append(problems, fmt.Sprintf("sink %s lists %q, which is not an action", sink, a))
			}
		}
	}
	seen := map[string]string{}
	for sink, actions := range c.sinks {
		for _, a := range actions {
			if prev, dup := seen[a]; dup {
				problems = append(problems, fmt.Sprintf("action %q is in two sinks: %s and %s", a, prev, sink))
			}
			seen[a] = sink
		}
	}
	for sink, classes := range c.classes {
		if _, ok := c.sinks[sink]; !ok {
			problems = append(problems, fmt.Sprintf("classes for sink %q, which has no actions", sink))
			continue
		}
		for param := range classes {
			if param != "*" && !usedParams[sink][param] {
				problems = append(problems, fmt.Sprintf("sink %s classifies parameter %q, which none of its actions has", sink, param))
			}
		}
	}
	sort.Strings(problems)
	return problems
}

var editClassification = classification{sinks: editSinks, classes: sinkParamClasses}

// pairsOf returns "sink.param" for every classified pair of class, from the registry.
func pairsOf(c classification, registry []actionParams, class paramClass) map[string]bool {
	out := map[string]bool{}
	for _, a := range registry {
		for _, p := range a.params {
			if sink, got := c.classify(a.name, p); got == class {
				out[sink+"."+p] = true
			}
		}
	}
	return out
}

// TestRegression_EveryEditActionParameterIsClassified (G2): every parameter of every
// action the registry has is classified, by where the action writes and by what the
// parameter is; a new action or a new parameter fails here until someone says what
// becomes of the text a client gives it. The client-literal and allowlisted classes are
// not a label: each pair needs a row that shows it (the next two tests), so a parameter
// cannot be classified "allowlisted" on a hope.
func TestRegression_EveryEditActionParameterIsClassified(t *testing.T) {
	registry := registryParams()
	if len(registry) < 100 {
		t.Fatalf("only %d actions: the registry the table is checked against is not the real one", len(registry))
	}
	if problems := classificationProblems(editClassification, registry); len(problems) > 0 {
		t.Fatalf("the classification of the edit actions' parameters (edit_literal_guard_test.go) is out of date:\n  %s", strings.Join(problems, "\n  "))
	}

	covered := map[string]bool{}
	for _, row := range literalRows {
		for _, c := range row.covers {
			covered[c] = true
		}
	}
	for pair := range pairsOf(editClassification, registry, classClientLiteral) {
		if !covered[pair] {
			t.Errorf("%s is classified client-literal but no row of literalRows (edit_literal_ansible_test.go) shows the deploy node's Ansible not evaluating it", pair)
		}
	}
	refused := map[string]bool{}
	for _, row := range refusalRows {
		for _, c := range row.covers {
			refused[c] = true
		}
	}
	for pair := range pairsOf(editClassification, registry, classAllowlisted) {
		if !refused[pair] {
			t.Errorf("%s is classified allowlisted but no row of refusalRows shows its validator refusing a template", pair)
		}
	}
	// A row may not claim a pair the table does not have in that class.
	clits, allowed := pairsOf(editClassification, registry, classClientLiteral), pairsOf(editClassification, registry, classAllowlisted)
	for _, row := range literalRows {
		for _, c := range row.covers {
			if !clits[c] {
				t.Errorf("literalRows %q covers %s, which is not a client-literal pair", row.name, c)
			}
		}
	}
	for _, row := range refusalRows {
		for _, c := range row.covers {
			if !allowed[c] {
				t.Errorf("refusalRows %q covers %s, which is not an allowlisted pair", row.name, c)
			}
		}
	}
}

// TestClassificationCheckFires proves the table check above can fail: a fake registry
// with an action that has no sink, one parameter that has no class, and a stale entry of
// each kind.
// TestRegression_EveryKeyPositionParameterIsHeldToAPlainName (F1): each parameter classified
// key-position has a row that puts the review's payloads through it
// (TestRegression_ANameThatIsNotAPlainNameIsNeverWritten and the Ansible oracle), and each
// row's claim names a pair that is key-position in the table.
func TestRegression_EveryKeyPositionParameterIsHeldToAPlainName(t *testing.T) {
	registry := registryParams()
	want := pairsOf(editClassification, registry, classKeyPosition)
	if len(want) < 5 {
		t.Fatalf("only %d key-position pairs: %v", len(want), want)
	}
	covered := map[string]bool{}
	for _, row := range nameRows {
		for _, pair := range row.covers {
			if !want[pair] {
				t.Errorf("name row %q claims %s, which is not a key-position pair of the classification", row.name, pair)
			}
			covered[pair] = true
		}
	}
	for pair := range want {
		if !covered[pair] {
			t.Errorf("key-position pair %s has no row in nameRows: put a hostile name through it", pair)
		}
	}
}

func TestClassificationCheckFires(t *testing.T) {
	good := classification{
		sinks:   map[string][]string{"s": {"a"}},
		classes: map[string]map[string]paramClass{"s": {"p": classKeyPosition}},
	}
	registry := []actionParams{{name: "a", params: []string{"p"}}}
	if got := classificationProblems(good, registry); len(got) != 0 {
		t.Fatalf("a complete table reported problems: %v", got)
	}
	for name, tc := range map[string]struct {
		c        classification
		registry []actionParams
		want     string
	}{
		"an unclassified action":    {good, []actionParams{{name: "a", params: []string{"p"}}, {name: "b"}}, `action "b" has no sink`},
		"an unclassified parameter": {good, []actionParams{{name: "a", params: []string{"p", "q"}}}, `parameter "q" of "a"`},
		"a stale action":            {classification{sinks: map[string][]string{"s": {"a", "gone"}}, classes: good.classes}, registry, `"gone", which is not an action`},
		"a stale parameter":         {classification{sinks: good.sinks, classes: map[string]map[string]paramClass{"s": {"p": classKeyPosition, "old": classKeyPosition}}}, registry, `parameter "old"`},
		"a stale sink":              {classification{sinks: good.sinks, classes: map[string]map[string]paramClass{"s": {"p": classKeyPosition}, "t": {"x": classKeyPosition}}}, registry, `sink "t"`},
		"an action in two sinks":    {classification{sinks: map[string][]string{"s": {"a"}, "t": {"a"}}, classes: map[string]map[string]paramClass{"s": {"p": classKeyPosition}, "t": {"p": classKeyPosition}}}, registry, "in two sinks"},
	} {
		got := strings.Join(classificationProblems(tc.c, tc.registry), "\n")
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: problems %q do not mention %q", name, got, tc.want)
		}
	}
}

// refusalRow shows one allowlisted pair: the action refuses a template-shaped value (or
// writes nothing), and the same row with a legitimate value is written, so a refusal is
// not an action that never writes anything.
type refusalRow struct {
	name   string
	covers []string
	steps  func(v string) []editAction
	// legit is the value the row writes; where is the file that holds it.
	legit, where string
}

var refusalPayload = `{{ lookup('pipe','true') }}`

func dnsBaseSteps() []editAction {
	return []editAction{{Action: "create_dns_manifest", Domain: "example.test", Realm: "EXAMPLE.TEST", Server: "ipa1.example.test"}, {Action: "create_dns_zone", Zone: "example.test."}}
}

func iepBaseSteps() []editAction {
	return []editAction{{Action: "create_internal_endpoint_manifest"}, {Action: "create_internal_endpoint", FQDN: "a.svc.pilot.internal", Zone: "svc.pilot.internal.", TargetHost: "app01"}}
}

func proxySteps(f func(*editAction)) []editAction {
	step := editAction{Action: "set_internal_endpoint_route_proxy", FQDN: "a.svc.pilot.internal", ProxyHost: "lb01", UpstreamScheme: "http", UpstreamHost: "app01", UpstreamPort: "8080"}
	f(&step)
	return append(iepBaseSteps(), step)
}

var refusalRows = []refusalRow{
	{name: "hosts field", covers: []string{"hosts.field"}, legit: "ansible_user", where: "hosts.yml", steps: func(v string) []editAction {
		return []editAction{{Action: "set_host_field", Host: "web1", Field: v, Value: "marker-user"}, {Action: "save_hosts"}}
	}},
	{name: "hosts role", covers: []string{"hosts.role"}, legit: "ntp", where: "hosts.yml", steps: func(v string) []editAction {
		return []editAction{{Action: "enable_role", Host: "web1", Role: v}, {Action: "save_hosts"}}
	}},
	{name: "labels key and value", covers: []string{"labels.key", "labels.value"}, legit: "pilot_site", where: "group_vars/prometheus.yml", steps: func(v string) []editAction {
		return []editAction{{Action: "set_prometheus_annotation_label", Key: "site", Value: v}}
	}},
	{name: "dns zone", covers: []string{"dns.zone"}, legit: "extra.example.test.", where: "freeipa-dns.yaml", steps: func(v string) []editAction {
		return append(dnsBaseSteps()[:1], editAction{Action: "create_dns_zone", Zone: v})
	}},
	{name: "dns record_name", covers: []string{"dns.record_name"}, legit: "www", where: "freeipa-dns.yaml", steps: func(v string) []editAction {
		return append(dnsBaseSteps(), editAction{Action: "create_dns_record", Zone: "example.test.", RecordName: v, RecordType: "A", Values: []string{"192.0.2.10"}})
	}},
	{name: "dns record_type", covers: []string{"dns.record_type"}, legit: "AAAA", where: "freeipa-dns.yaml", steps: func(v string) []editAction {
		return append(dnsBaseSteps(), editAction{Action: "create_dns_record", Zone: "example.test.", RecordName: "www", RecordType: v, Values: []string{"2001:db8::1"}})
	}},
	{name: "dns record values", covers: []string{"dns.values"}, legit: "192.0.2.10", where: "freeipa-dns.yaml", steps: func(v string) []editAction {
		return append(dnsBaseSteps(), editAction{Action: "create_dns_record", Zone: "example.test.", RecordName: "www", RecordType: "A", Values: []string{v}})
	}},
	{name: "dns record target_host", covers: []string{"dns.target_host"}, legit: "app01", where: "freeipa-dns.yaml", steps: func(v string) []editAction {
		return append(dnsBaseSteps(), editAction{Action: "create_dns_record", Zone: "example.test.", RecordName: "www", RecordType: "A", TargetHost: v})
	}},
	{name: "dns zone field", covers: []string{"dns.field", "dns.value"}, legit: "authoritative", where: "freeipa-dns.yaml", steps: func(v string) []editAction {
		return append(dnsBaseSteps(), editAction{Action: "set_dns_zone_field", Zone: "example.test.", Field: "records_mode", Value: v})
	}},
	{name: "iep fqdn", covers: []string{"iep.fqdn"}, legit: "b.svc.pilot.internal", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return []editAction{{Action: "create_internal_endpoint_manifest"}, {Action: "create_internal_endpoint", FQDN: v, Zone: "svc.pilot.internal.", TargetHost: "app01"}}
	}},
	{name: "iep zone", covers: []string{"iep.zone"}, legit: "svc.pilot.internal.", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return []editAction{{Action: "create_internal_endpoint_manifest"}, {Action: "create_internal_endpoint", FQDN: "a.svc.pilot.internal", Zone: v, TargetHost: "app01"}}
	}},
	{name: "iep target_host", covers: []string{"iep.target_host"}, legit: "app01", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return []editAction{{Action: "create_internal_endpoint_manifest"}, {Action: "create_internal_endpoint", FQDN: "a.svc.pilot.internal", Zone: "svc.pilot.internal.", TargetHost: v}}
	}},
	{name: "iep target_address", covers: []string{"iep.target_address"}, legit: "192.0.2.50", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return append(iepBaseSteps(), editAction{Action: "set_internal_endpoint_route_direct", FQDN: "a.svc.pilot.internal", TargetAddress: v})
	}},
	{name: "iep proxy_host", covers: []string{"iep.proxy_host"}, legit: "lb01", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return proxySteps(func(s *editAction) { s.ProxyHost = v })
	}},
	{name: "iep upstream_host", covers: []string{"iep.upstream_host"}, legit: "app01", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return proxySteps(func(s *editAction) { s.UpstreamHost = v })
	}},
	{name: "iep upstream_address", covers: []string{"iep.upstream_address"}, legit: "192.0.2.60", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return proxySteps(func(s *editAction) { s.UpstreamHost, s.UpstreamAddress = "", v })
	}},
	{name: "iep upstream_port", covers: []string{"iep.upstream_port"}, legit: "8080", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return proxySteps(func(s *editAction) { s.UpstreamPort = v })
	}},
	{name: "iep upstream_scheme", covers: []string{"iep.upstream_scheme"}, legit: "https", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return proxySteps(func(s *editAction) { s.UpstreamScheme, s.UpstreamTLSVerify = v, "true" })
	}},
	{name: "iep upstream_tls_verify", covers: []string{"iep.upstream_tls_verify"}, legit: "true", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return proxySteps(func(s *editAction) { s.UpstreamScheme, s.UpstreamTLSVerify = "https", v })
	}},
	{name: "iep dns_ttl", covers: []string{"iep.dns_ttl"}, legit: "600", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return append(iepBaseSteps(), editAction{Action: "set_internal_endpoint_dns", FQDN: "a.svc.pilot.internal", Zone: "svc.pilot.internal.", DNSTTL: v})
	}},
	{name: "iep tls_port", covers: []string{"iep.tls_port"}, legit: "8443", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return append(iepBaseSteps(),
			editAction{Action: "set_internal_endpoint_dns", FQDN: "a.svc.pilot.internal", Zone: "svc.pilot.internal.", DNSTTL: "600"},
			editAction{Action: "set_internal_endpoint_tls_sink", FQDN: "a.svc.pilot.internal", CertFile: "/etc/pilot/tls/a.crt", KeyFile: "/etc/pilot/tls/a.key", KeyOwner: "nginx", KeyGroup: "nginx", KeyMode: "0640", ReloadUnit: "nginx.service"},
			editAction{Action: "set_internal_endpoint_tls_freeipa", FQDN: "a.svc.pilot.internal", TLSPort: v})
	}},
	{name: "iep key_mode", covers: []string{"iep.key_mode"}, legit: "0640", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return iepSinkSteps(editAction{CertFile: "/etc/pilot/tls/a.crt", KeyFile: "/etc/pilot/tls/a.key", KeyOwner: "nginx", KeyGroup: "nginx", KeyMode: v, ReloadUnit: "nginx.service"})
	}},
	{name: "iep state", covers: []string{"iep.value"}, legit: "present", where: "internal-endpoints.yaml", steps: func(v string) []editAction {
		return append(iepBaseSteps(), editAction{Action: "set_internal_endpoint_state", FQDN: "a.svc.pilot.internal", Value: v})
	}},
}

// TestRegression_AllowlistedEditParametersRefuseATemplate: for each allowlisted pair, the
// remote policy leaves no trace of a template-shaped value in any file of the workspace
// (the action refuses it, or the manifest's own validation drops it), and the same step
// with a legitimate value is written, which shows the row reaches the writer at all.
func TestRegression_AllowlistedEditParametersRefuseATemplate(t *testing.T) {
	for _, row := range refusalRows {
		t.Run(row.name, func(t *testing.T) {
			// Where the payload may not appear: anywhere in the workspace, tagged or not.
			dir, err := runLiteralScenario(t, ansibleliteral.Client, row.steps(refusalPayload))
			{
				for name, body := range readAllWorkspaceFiles(t, dir) {
					if strings.Contains(body, "lookup('pipe','true')") {
						t.Fatalf("a template-shaped value reached %s through %s (err %v):\n%s", name, row.name, err, body)
					}
				}
			}
			dir, err = runLiteralScenario(t, ansibleliteral.Client, row.steps(row.legit))
			if err != nil {
				t.Fatalf("the legitimate value %q was refused: %v (the row shows nothing if it never writes)", row.legit, err)
			}
			body := readAllWorkspaceFiles(t, dir)[row.where]
			if !strings.Contains(body, row.legit) {
				t.Fatalf("the legitimate value %q is not in %s: the row's scaffolding does not reach the writer:\n%s", row.legit, row.where, body)
			}
		})
	}
}

func readAllWorkspaceFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || strings.Contains(path, "/.pilot/") {
			return err
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rel, _ := filepath.Rel(dir, path)
		out[rel] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// ---- G1: the writers ---------------------------------------------------------------

// managedWriterPackages are the packages whose functions write the files an edit session
// manages.
var managedWriterPackages = []string{"cmd/pilot/cmd", "internal/inventory", "internal/groupvars"}

// writerKinds say why a function that writes a file may.
const (
	writerPolicy      = "policy"      // encodes client text through ansibleliteral (tag or not, by the session's trust)
	writerCopy        = "copy"        // copies bytes that were already in the workspace, or pilot's own examples and skeletons
	writerNoClient    = "no-client"   // writes only what pilot computes or what a validator restricts to a closed alphabet
	writerUnreachable = "unreachable" // a file a remote session cannot write (read-only .vault, rosters outside edit scope)
	writerNotManaged  = "not-managed" // not a file Ansible loads (audit artifacts, scratch, tool output)
)

// approvedWriters is every function of managedWriterPackages that creates, writes or
// renames a file, and what kind of writer it is. A new writer fails the test until it is
// here, which is when its author says what text can reach it.
var approvedWriters = map[string]string{
	"writeHostsFile":                        writerPolicy, // the choke point of hosts.yml: saveHostsWith applies the policy first
	"pushGroupVarsEditorScreen":             writerPolicy,
	"persistAutoHostVarToGroupVars":         writerPolicy, // derivedValuePolicy: never untags a value that was a literal
	"pushHostVarsEditorScreen":              writerPolicy,
	"autoRegenerateInventoryFromHosts":      writerPolicy, // Generate writes each slot's tag back
	"CreateMinimalDNSManifestWith":          writerPolicy,
	"writeDNSYAMLDoc":                       writerPolicy, // the manifest nodes were encoded by encodeManifestEntry
	"writeInternalEndpointYAMLDoc":          writerPolicy,
	"CreateMinimalInternalEndpointManifest": writerNoClient,
	"copyManagedFilesToTemp":                writerCopy,
	"restoreManagedFiles":                   writerCopy,
	"copyMissingGroupVars":                  writerCopy,
	"pushGroupVarsFilePicker":               writerCopy,
	"loadOrScaffoldHostVarsDoc":             writerNoClient,
	"writeMissingHostVarsSkeleton":          writerNoClient,
	"writeMissingVaultSkeleton":             writerUnreachable,
	"pushVaultOpen":                         writerUnreachable,
	"pushVaultEditorScreen":                 writerUnreachable,
	"saveAlertmanagerReceiver":              writerUnreachable,
	"simulateRosterWrite":                   writerUnreachable,
	"createLockedRoster":                    writerUnreachable,
	"writeSecretSourceFile":                 writerUnreachable,
	"saveRolePresets":                       writerNoClient, // role-presets.yml is read by pilot only (TestRegression_FilesReadWithFromYAMLAreNeverTagged)
	"savePrometheusAnnotationLabels":        writerNoClient, // label and source are validated against ^pilot_[a-z][a-z0-9_]*$ and the annotation key alphabet
	"autofillMinimalWorkspaceGroupVars":     writerNoClient,
	"prepareMinimalWorkspace":               writerNoClient,
	"writeTextFile":                         writerNotManaged,
	"applyHandler":                          writerNotManaged,
	"planHandler":                           writerNotManaged,
	"automationTraceSink.close":             writerNotManaged,
	"ensurePilotImage":                      writerNotManaged,
	"runSpec":                               writerNotManaged,
	"runSpecMigrate":                        writerNotManaged,
	"runVerifyOne":                          writerNotManaged,
	"runVtPlaybookJSON":                     writerNotManaged,
	"runVtPlaybookPlain":                    writerNotManaged,
	"runVtTopologyInventory":                writerNotManaged,
	"vtRunViaContainer":                     writerNotManaged,
}

// parseNonTestFiles parses every non-test .go file directly in dir, regardless of build
// tags and package name, which is the file set the deprecated parser.ParseDir returned
// with a "not a _test.go file" filter. Subdirectories are skipped.
func parseNonTestFiles(t *testing.T, fset *token.FileSet, dir string) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	return files
}

// fileWriters returns the functions of dir that call os.WriteFile, os.Create or os.Rename.
func fileWriters(t *testing.T, dir string, src map[string]string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	fset := token.NewFileSet()
	var files []*ast.File
	if src != nil {
		for name, text := range src {
			f, err := parser.ParseFile(fset, name, text, 0)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
	} else {
		files = parseNonTestFiles(t, fset, dir)
	}
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				switch rt := fd.Recv.List[0].Type.(type) {
				case *ast.StarExpr:
					if id, ok := rt.X.(*ast.Ident); ok {
						name = id.Name + "." + name
					}
				case *ast.Ident:
					name = rt.Name + "." + name
				}
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "os" && (sel.Sel.Name == "WriteFile" || sel.Sel.Name == "Create" || sel.Sel.Name == "Rename") {
						out[name] = true
					}
				}
				return true
			})
		}
	}
	return out
}

// quotingHelpers are the string rewrites that make a hand-rolled double-quoted YAML
// scalar: an escape of the double quote or of the backslash.
func handRolledQuoting(t *testing.T, fset *token.FileSet, f *ast.File) []string {
	t.Helper()
	var found []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || pkg.Name != "strings" || (sel.Sel.Name != "ReplaceAll" && sel.Sel.Name != "Replace" && sel.Sel.Name != "NewReplacer") {
			return true
		}
		for _, arg := range call.Args {
			lit, ok := arg.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			value, err := strconv.Unquote(lit.Value)
			if err == nil && (value == `"` || value == `\"` || value == `\\`) {
				found = append(found, fset.Position(call.Pos()).String())
			}
		}
		return true
	})
	return found
}

// TestRegression_ManagedFilesAreWrittenOnlyByClassifiedWriters (G1): in the packages that
// write the files an edit session manages, every function that writes a file is in
// approvedWriters with a reason, and none of them builds a double-quoted YAML scalar by
// hand (the encoder is internal/ansibleliteral, which is the one place that decides what
// a value is quoted as and whether it is a literal).
func TestRegression_ManagedFilesAreWrittenOnlyByClassifiedWriters(t *testing.T) {
	root := repoRootForTest(t)
	seen := map[string]bool{}
	for _, dir := range managedWriterPackages {
		for name := range fileWriters(t, filepath.Join(root, dir), nil) {
			seen[name] = true
			if _, ok := approvedWriters[name]; !ok {
				t.Errorf("%s: %s writes a file but is not in approvedWriters: say whether text from a client can reach it, and which writer policy covers it", dir, name)
			}
		}
		fset := token.NewFileSet()
		for _, f := range parseNonTestFiles(t, fset, filepath.Join(root, dir)) {
			for _, pos := range handRolledQuoting(t, fset, f) {
				t.Errorf("%s builds a quoted scalar by hand: use ansibleliteral.Scalar or LiteralNode", pos)
			}
		}
	}
	for name := range approvedWriters {
		if !seen[name] {
			t.Errorf("approvedWriters lists %s, which no longer writes a file", name)
		}
	}
	for _, name := range []string{"writeHostsFile", "pushGroupVarsEditorScreen", "pushHostVarsEditorScreen", "writeDNSYAMLDoc", "writeInternalEndpointYAMLDoc", "CreateMinimalDNSManifestWith"} {
		if approvedWriters[name] != writerPolicy {
			t.Errorf("%s is a writer of client text and must be of kind %q", name, writerPolicy)
		}
	}
}

func TestWriterGuardFires(t *testing.T) {
	src := map[string]string{"a.go": `package x
import "os"
func newWriter() { os.WriteFile("f", nil, 0o600) }
func (s *S) method() { os.Rename("a", "b") }
func pure() {}
`}
	got := fileWriters(t, "", src)
	if !got["newWriter"] || !got["S.method"] || got["pure"] {
		t.Fatalf("fileWriters = %v", got)
	}
	fset := token.NewFileSet()
	for text, want := range map[string]int{
		`package x
import "strings"
func q(s string) string { return "\"" + strings.ReplaceAll(s, "\"", "\\\"") + "\"" }`: 2,
		"package x\nimport \"strings\"\nfunc q(s string) string { return strings.ReplaceAll(s, `\\`, `\\\\`) }": 1,
		`package x
import "strings"
func q(s string) string { return strings.ReplaceAll(s, "a", "b") }`: 0,
	} {
		f, err := parser.ParseFile(fset, "q.go", text, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := handRolledQuoting(t, fset, f); len(got) != want {
			t.Errorf("%q: %d findings, want %d", text, len(got), want)
		}
	}
}

// ---- G4: what the playbooks read -----------------------------------------------------

var (
	fromYAMLRe    = regexp.MustCompile(`from_yaml`)
	includeFileRe = regexp.MustCompile(`(?s)include_vars:\s*\n\s*file:\s*"?\{\{\s*([a-z_]+)\s*\}\}"?`)
)

// fromYAMLReaders are the playbooks that parse a file's text with from_yaml, how many
// times, and what the text is. An `!unsafe` tag in such a file is a YAML error to
// from_yaml (it is not a document), so the files these read are never written tagged; and
// whatever they read is taken as untrusted text. A new reader of a file must be added.
var fromYAMLReaders = map[string]int{
	"apply/snmp-exporter-apply.yml":             2, // monitoring/snmp/catalog.yml (monitoring sink)
	"apply/pilot-access-gateway-apply.yml":      1, // the gateway's own config on the target host, not a workspace file
	"apply/prometheus-apply.yml":                2, // monitoring/targets.yml and monitoring/scrape-profiles.yml (monitoring sink)
	"decommission/login-probe-target-query.yml": 1, // login-probe's config on the target host
}

// includedVarsFiles are the variables whose value is the path of a file loaded with
// include_vars, which is how Ansible reads a manifest as data (and honors `!unsafe`).
var includedVarsFiles = map[string]string{
	"internal_endpoint_manifest_file": "internal-endpoints.yaml (iep sink: client-literal, tagged by the remote policy)",
	"freeipa_dns_manifest_file":       "freeipa-dns.yaml (dns sink: client-literal, tagged by the remote policy)",
	"freeipa_roster_file":             "the roster (roster sink: remote-unreachable)",
}

// TestRegression_FilesReadWithFromYAMLAreNeverTagged (G4): scans every playbook. A file
// parsed with from_yaml is classified untrusted-consumer and its writers never tag; a file
// loaded with include_vars is client-literal (manifests) or remote-unreachable (roster);
// pilot-only files are not read by any playbook at all. A new reader fails here.
func TestRegression_FilesReadWithFromYAMLAreNeverTagged(t *testing.T) {
	root := repoRootForTest(t)
	pbRoot := filepath.Join(root, "playbooks")
	fromYAML, included := map[string]int{}, map[string]bool{}
	var all strings.Builder
	err := filepath.Walk(pbRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || (!strings.HasSuffix(path, ".yml") && !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".j2")) {
			return err
		}
		rel, _ := filepath.Rel(pbRoot, path)
		if strings.HasPrefix(rel, "test/") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		all.Write(data)
		if n := len(fromYAMLRe.FindAll(data, -1)); n > 0 {
			fromYAML[filepath.ToSlash(rel)] = n
		}
		for _, m := range includeFileRe.FindAllStringSubmatch(string(data), -1) {
			included[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for rel, n := range fromYAML {
		if fromYAMLReaders[rel] != n {
			t.Errorf("%s parses text with from_yaml %d time(s), the table says %d: say which file it reads and make sure no writer tags that file (and that what it reads is treated as untrusted)", rel, n, fromYAMLReaders[rel])
		}
	}
	for rel := range fromYAMLReaders {
		if fromYAML[rel] == 0 {
			t.Errorf("fromYAMLReaders lists %s, which no longer uses from_yaml", rel)
		}
	}
	for variable := range included {
		if includedVarsFiles[variable] == "" {
			t.Errorf("a playbook loads {{ %s }} with include_vars, a file Ansible treats as trusted data: classify it in includedVarsFiles", variable)
		}
	}
	for variable := range includedVarsFiles {
		if !included[variable] {
			t.Errorf("includedVarsFiles lists %s, which no playbook loads with include_vars", variable)
		}
	}
	// The pilot-only files are read by pilot, never by Ansible.
	for _, name := range []string{"role-presets.yml", "role-presets"} {
		if strings.Contains(all.String(), name) {
			t.Errorf("a playbook mentions %s: it was classified pilot-only (the presets sink)", name)
		}
	}

	// No writer of the monitoring sink knows about tags: those files are never tagged.
	for _, file := range []string{"monitoring.go", "monitoring_target.go", "monitoring_validate.go", "edit_tui_monitoring.go", "edit_tui_snmp_catalog.go"} {
		data, err := os.ReadFile(filepath.Join(root, "cmd/pilot/cmd", file))
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range []string{"ansibleliteral", "literalPolicy", "saveHostsWith"} {
			if strings.Contains(string(data), word) {
				t.Errorf("%s uses %s: monitoring files are read with from_yaml and must never be written tagged", file, word)
			}
		}
	}
}
