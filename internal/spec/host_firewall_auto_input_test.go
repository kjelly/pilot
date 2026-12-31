package spec

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// The inventory data host-firewall-apply.yml hands pilot-host-firewall.py
// (docs/verification/host-firewall.md section 1.8, kjelly/pilot#660). The tests run
// the REAL always-tagged pre_tasks of the playbook, the real template and the real
// flow table with ansible-playbook against synthetic inventories, then feed the
// request to the real helper. Every gate has a case that fires and one that does not
// (AGENTS.md section 5.12).

const (
	hfwPlaybook  = "../../playbooks/apply/host-firewall-apply.yml"
	hfwFlowTable = "../../playbooks/apply/files/host-firewall-flows.json"
	hfwTemplate  = "../../playbooks/apply/templates/host-firewall-auto-input.json.j2"
	hfwHelper    = "../../playbooks/apply/files/pilot-host-firewall.py"
)

type hfwRun struct {
	Raw      string
	Failed   bool
	Requests map[string]map[string]any // host -> the request the playbook would send
	Probe    map[string]string         // host -> the probe task's output
}

type hfwOpts struct {
	Inventory map[string]any
	Limit     string
	ExtraVars []string
	FlowTable []byte // replaces the committed flow table when set
	CacheDir  string // a jsonfile fact cache directory, when set
	Probe     string // a template written to out/<host>.probe, evaluated after the pre_tasks
}

// hfwRunSlots bounds how many ansible-playbook processes these tests run at once. Most of
// the tests are t.Parallel and each run is seconds of CPU, so under load (a full package run
// next to other sessions) unbounded they starve each other past the per-run deadline. A run
// waits for a slot before its deadline starts, so queueing is never mistaken for a hang.
var hfwRunSlots = make(chan struct{}, 2)

// hfwAnsible runs ansible-playbook in dir with the extra environment and returns its combined
// output and exit error. A run that does not finish in three minutes (a worker that vanished
// while other sessions run Ansible on the same machine) fails the test, not the whole package
// at its deadline.
func hfwAnsible(t *testing.T, dir string, args, env []string) ([]byte, error) {
	t.Helper()
	hfwRunSlots <- struct{}{}
	defer func() { <-hfwRunSlots }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ansible-playbook", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("ansible-playbook did not finish in 3 minutes:\n%.2000s", out)
	}
	return out, err
}

func requireAnsibleForHostFirewall(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		if os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
			t.Fatalf("ansible-playbook not installed: %v (PILOT_REQUIRE_CONTAINER_TESTS=1)", err)
		}
		t.Skipf("ansible-playbook not installed: %v", err)
	}
}

// hfwInventory builds a yaml inventory of local hosts: groups maps a group to its
// hosts, hosts maps a host to its variables.
func hfwInventory(groups map[string][]string, hosts map[string]map[string]any, groupVars map[string]map[string]any) map[string]any {
	children := map[string]any{}
	for group, members := range groups {
		entries := map[string]any{}
		for _, host := range members {
			vars := map[string]any{}
			for k, v := range hosts[host] {
				vars[k] = v
			}
			entries[host] = vars
		}
		body := map[string]any{"hosts": entries}
		if vars := groupVars[group]; vars != nil {
			body["vars"] = vars
		}
		children[group] = body
	}
	return map[string]any{"all": map[string]any{"vars": localHostVars(), "children": children}}
}

func hfwRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// runHostFirewallPreTasks runs the playbook's pre_tasks (all of them are always-tagged)
// on every host of the inventory, one at a time like the real play, then writes the
// request each host would send.
func runHostFirewallPreTasks(t *testing.T, o hfwOpts) hfwRun {
	t.Helper()
	requireAnsibleForHostFirewall(t)
	dir := t.TempDir()
	for _, sub := range []string{"files", "templates", "out", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	table := o.FlowTable
	if table == nil {
		table = hfwRead(t, hfwFlowTable)
	}
	write := func(rel string, body []byte) {
		if err := os.WriteFile(filepath.Join(dir, rel), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("files/host-firewall-flows.json", table)
	write("templates/host-firewall-auto-input.json.j2", hfwRead(t, hfwTemplate))

	doc, _ := loadYAML(t, hfwPlaybook).([]any)
	play, _ := doc[0].(map[string]any)
	var pre []any
	for _, task := range play["pre_tasks"].([]any) {
		if name, _ := task.(map[string]any)["name"].(string); strings.Contains(name, "Ubuntu 24.04") {
			continue // the target OS gate needs gathered facts of a real host
		}
		pre = append(pre, task)
	}
	tasks := []any{map[string]any{
		"name": "write the request", "delegate_to": "localhost", "ansible.builtin.copy": map[string]any{
			"content": "{{ host_firewall_request | default({}) | to_json }}", "dest": filepath.Join(dir, "out", "{{ inventory_hostname }}.json"),
		}}}
	if o.Probe != "" {
		tasks = append(tasks, map[string]any{"name": "probe", "delegate_to": "localhost", "ansible.builtin.copy": map[string]any{
			"content": o.Probe, "dest": filepath.Join(dir, "out", "{{ inventory_hostname }}.probe")}})
	}
	harness := []any{map[string]any{
		"name": "host firewall pre_tasks", "hosts": "all", "become": false, "gather_facts": false, "serial": 1,
		"vars": play["vars"], "pre_tasks": pre, "tasks": tasks,
	}}
	rawPlay, err := yaml.Marshal(harness)
	if err != nil {
		t.Fatal(err)
	}
	write("play.yml", rawPlay)
	rawInv, err := yaml.Marshal(o.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	write("inv.yml", rawInv)

	args := []string{"-i", filepath.Join(dir, "inv.yml"), filepath.Join(dir, "play.yml")}
	if o.Limit != "" {
		args = append(args, "--limit", o.Limit)
	}
	for _, kv := range o.ExtraVars {
		args = append(args, "-e", kv)
	}
	env := []string{"ANSIBLE_LOCAL_TEMP=" + filepath.Join(dir, "tmp"), "ANSIBLE_REMOTE_TEMP=" + filepath.Join(dir, "tmp"),
		"ANSIBLE_HOME=" + filepath.Join(dir, "home"), "ANSIBLE_STDOUT_CALLBACK=default", "ANSIBLE_NOCOLOR=1", "ANSIBLE_FORCE_COLOR=0"}
	if o.CacheDir != "" {
		env = append(env, "ANSIBLE_CACHE_PLUGIN=jsonfile", "ANSIBLE_CACHE_PLUGIN_CONNECTION="+o.CacheDir, "ANSIBLE_GATHERING=smart")
	}
	out, runErr := hfwAnsible(t, dir, args, env)
	run := hfwRun{Raw: string(out), Failed: runErr != nil, Requests: map[string]map[string]any{}, Probe: map[string]string{}}
	entries, _ := os.ReadDir(filepath.Join(dir, "out"))
	for _, entry := range entries {
		raw := hfwRead(t, filepath.Join(dir, "out", entry.Name()))
		name := entry.Name()
		if strings.HasSuffix(name, ".probe") {
			run.Probe[strings.TrimSuffix(name, ".probe")] = string(raw)
			continue
		}
		var request map[string]any
		if err := json.Unmarshal(raw, &request); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		run.Requests[strings.TrimSuffix(name, ".json")] = request
	}
	return run
}

// hfwDerived is everything the helper's auto_derive returns for one host.
type hfwDerived struct {
	Rules         [][]any        `json:"rules"`
	Ports         map[string]any `json:"ports"`
	Warnings      []string       `json:"warnings"`
	OperatorNeeds [][]any        `json:"operator_needs"`
	Refused       string         `json:"refused"`
}

// hfwDeriveAll feeds a request's inventory data to the real helper and returns what it derives for
// a host whose addresses are local, or its refusal.
func hfwDeriveAll(t *testing.T, request map[string]any, local string) hfwDerived {
	t.Helper()
	script := `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location('hfw', sys.argv[1])
hfw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hfw)
request = json.load(sys.stdin)
try:
    rules, ports, warnings, needs = hfw.auto_derive(request['auto'], sys.argv[2].split(','))
    print(json.dumps({'rules': sorted(rules), 'ports': ports, 'warnings': warnings,
                      'operator_needs': [[n[0]['id'], n[2], str(n[3]), n[4]] for n in needs]}))
except hfw.Refused as error:
    print(json.dumps({'refused': str(error)}))
`
	cmd := exec.Command("python3", "-I", "-c", script, hfwHelper, local)
	raw, _ := json.Marshal(request)
	cmd.Stdin = strings.NewReader(string(raw))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, out)
	}
	var result hfwDerived
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatalf("helper output %q: %v", out, err)
	}
	return result
}

// hfwDerive is hfwDeriveAll without the warnings.
func hfwDerive(t *testing.T, request map[string]any, local string) (rules [][]any, ports map[string]any, refused string) {
	t.Helper()
	result := hfwDeriveAll(t, request, local)
	return result.Rules, result.Ports, result.Refused
}

// hfwFleet is a small fleet: a log server, a SeaweedFS gateway, two hosts that ship
// audit logs and back up, and one Wazuh manager. change may edit the hosts' variables and
// the groups before the inventory is built.
func hfwFleet(t *testing.T, change ...func(hosts map[string]map[string]any, groups map[string][]string)) hfwOpts {
	hosts := map[string]map[string]any{
		"hub":   {"ansible_host": "192.0.2.5"},
		"store": {"ansible_host": "192.0.2.6"},
		"a":     {"ansible_host": "10.0.1.10"},
		"b":     {"ansible_host": "10.0.1.11", "host_firewall_source_address": "10.0.1.99"},
		"wz":    {"ansible_host": "10.0.2.5"},
	}
	groups := map[string][]string{
		"log-server":           {"hub"},
		"seaweedfs-s3":         {"store"},
		"audit-log-forwarding": {"hub", "a", "b"},
		"restic-backup":        {"hub", "a", "b", "store"},
		"restic-maintainer":    {"a"},
		"wazuh-manager":        {"wz"},
		"host-firewall":        {"hub", "store", "a", "b", "wz"},
	}
	for _, edit := range change {
		edit(hosts, groups)
	}
	return hfwOpts{Inventory: hfwInventory(groups, hosts, nil), ExtraVars: []string{"host_firewall_policy_file=" + hfwPolicy(t)}}
}

// hfwSeedFactCache stores a gathered fact for every host of the inventory in the
// jsonfile fact cache, the way an earlier run on another day would have left it.
func hfwSeedFactCache(t *testing.T, inventory map[string]any, cacheDir string, facts map[string]any) {
	t.Helper()
	requireAnsibleForHostFirewall(t)
	dir := t.TempDir()
	rawPlay, err := yaml.Marshal([]any{map[string]any{"hosts": "all", "gather_facts": false, "tasks": []any{
		map[string]any{"ansible.builtin.set_fact": mergeFacts(facts, map[string]any{"cacheable": true})}}}})
	if err != nil {
		t.Fatal(err)
	}
	rawInv, err := yaml.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"seed.yml": rawPlay, "inv.yml": rawInv} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := hfwAnsible(t, dir, []string{"-i", filepath.Join(dir, "inv.yml"), filepath.Join(dir, "seed.yml")},
		[]string{"ANSIBLE_LOCAL_TEMP=" + filepath.Join(dir, "tmp"), "ANSIBLE_HOME=" + filepath.Join(dir, "home"),
			"ANSIBLE_CACHE_PLUGIN=jsonfile", "ANSIBLE_CACHE_PLUGIN_CONNECTION=" + cacheDir, "ANSIBLE_GATHERING=smart"})
	if err != nil {
		t.Fatalf("seeding the fact cache: %v\n%s", err, out)
	}
}

func mergeFacts(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

var hfwPolicyBody = "schema_version: 1\ndefault_inbound: deny\nendpoints:\n  m: {cidrs: [10.0.0.0/24]}\nservices:\n  ssh: {tcp: [22]}\nallow:\n  - {id: ssh, from: [m], to: [any], services: [ssh]}\n"

// hfwPolicy writes the policy file the playbook reads (one management SSH rule to any)
// into the test's temporary directory and returns its absolute path.
func hfwPolicy(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yml")
	if err := os.WriteFile(path, []byte(hfwPolicyBody), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func autoOf(t *testing.T, run hfwRun, host string) map[string]any {
	t.Helper()
	request, ok := run.Requests[host]
	if !ok {
		t.Fatalf("no request for %s; output:\n%s", host, run.Raw)
	}
	auto, _ := request["auto"].(map[string]any)
	if auto == nil {
		t.Fatalf("%s: request has no inventory data: %v", host, request)
	}
	return auto
}

func flowIDs(auto map[string]any, provided bool) []string {
	var ids []string
	for _, f := range auto["flows"].([]any) {
		flow := f.(map[string]any)
		if flow["provider"] == provided {
			ids = append(ids, flow["id"].(string))
		}
	}
	return ids
}

func providedIDs(auto map[string]any) []string { return flowIDs(auto, true) }
func selectedIDs(auto map[string]any) []string { return flowIDs(auto, false) }

func sourcesOf(rules [][]any, id string) []string {
	var out []string
	for _, rule := range rules {
		if rule[0] == id {
			out = append(out, rule[1].(string))
		}
	}
	return out
}

// TestRegression_HostFirewallAutoInputComesFromTheInventory: the data names the
// hosts of the roles that connect, their source addresses (host_firewall_source_address
// before ansible_host), and only the endpoints this host provides.
func TestRegression_HostFirewallAutoInputComesFromTheInventory(t *testing.T) {
	t.Parallel()
	run := runHostFirewallPreTasks(t, hfwFleet(t))
	if run.Failed {
		t.Fatalf("pre_tasks failed:\n%s", run.Raw)
	}
	hub := autoOf(t, run, "hub")
	if got := providedIDs(hub); !reflect.DeepEqual(got, []string{"auto-log-server.relp", "auto-log-server.syslog"}) {
		t.Errorf("hub provides %v, want the log server's two endpoints and nothing else", got)
	}
	// the flows whose targets a consumer's inventory inputs select (login-probe, thanos-query's store
	// group) are listed on every host, as not provided: the target set is whatever the consumer is
	// configured to connect to
	if got := selectedIDs(hub); !reflect.DeepEqual(got, []string{"auto-freeipa-client.ssh", "auto-prometheus.sidecar"}) {
		t.Errorf("hub lists the selector flows %v", got)
	}
	rules, _, refused := hfwDerive(t, run.Requests["hub"], "192.0.2.5")
	if refused != "" {
		t.Fatalf("the helper refused the data: %s", refused)
	}
	// hub itself is excluded, b is reached from its host_firewall_source_address, a from
	// ansible_host, and the Wazuh manager forwards its alerts to the log server too
	if got := sourcesOf(rules, "auto-log-server.syslog"); !reflect.DeepEqual(got, []string{"10.0.1.10/32", "10.0.1.99/32", "10.0.2.5/32"}) {
		t.Errorf("syslog sources = %v", got)
	}
	// a host that provides nothing any role connects to provides no flow
	if got := providedIDs(autoOf(t, run, "a")); len(got) != 0 {
		t.Errorf("a provides no endpoint but got flows %v", got)
	}
	// the maintainer connects to the gateway, and so do the backup hosts
	rules, _, _ = hfwDerive(t, run.Requests["store"], "192.0.2.6")
	if got := sourcesOf(rules, "auto-seaweedfs-s3.s3"); !reflect.DeepEqual(got, []string{"10.0.1.10/32", "10.0.1.99/32", "192.0.2.5/32"}) {
		t.Errorf("s3 sources = %v, want hub, a and b but not the gateway itself", got)
	}
}

// TestRegression_HostFirewallAutoInputDoesNotDependOnTheRunsLimit: --limit narrows
// which hosts are changed, never what a host's rules are made of.
func TestRegression_HostFirewallAutoInputDoesNotDependOnTheRunsLimit(t *testing.T) {
	t.Parallel()
	full := runHostFirewallPreTasks(t, hfwFleet(t))
	if full.Failed {
		t.Fatal(full.Raw)
	}
	for _, limit := range []string{"hub", "store", "a", "hub,a"} {
		t.Run(limit, func(t *testing.T) {
			o := hfwFleet(t)
			o.Limit = limit
			limited := runHostFirewallPreTasks(t, o)
			if limited.Failed {
				t.Fatal(limited.Raw)
			}
			if len(limited.Requests) == 0 {
				t.Fatal("the limit selected no host")
			}
			for host, request := range limited.Requests {
				if !reflect.DeepEqual(request, full.Requests[host]) {
					t.Errorf("%s: --limit %s changed its request\nlimited: %v\nfull:    %v", host, limit, request, full.Requests[host])
				}
			}
		})
	}
}

// TestRegression_HostFirewallAutoInputIgnoresGatheredFacts: a stale fact cache (the
// repo runs with gathering = smart and a one hour jsonfile cache) must not change
// the data. The control proves the poisoned facts ARE visible to the play.
func TestRegression_HostFirewallAutoInputIgnoresGatheredFacts(t *testing.T) {
	t.Parallel()
	baseline := runHostFirewallPreTasks(t, hfwFleet(t))
	cache := t.TempDir()
	o := hfwFleet(t)
	hfwSeedFactCache(t, o.Inventory, cache, map[string]any{
		"ansible_default_ipv4":       map[string]any{"address": "203.0.113.9"},
		"ansible_all_ipv4_addresses": []any{"203.0.113.9"},
		"ansible_hostname":           "stale",
	})
	o.CacheDir = cache
	o.Probe = "{{ hostvars['a'].ansible_default_ipv4.address | default('not-visible') }}"
	cached := runHostFirewallPreTasks(t, o)
	if cached.Failed {
		t.Fatal(cached.Raw)
	}
	if got := strings.TrimSpace(cached.Probe["a"]); got != "203.0.113.9" {
		t.Fatalf("control: the stale cached fact is not visible to the play (%q); this test would prove nothing", got)
	}
	if !reflect.DeepEqual(cached.Requests, baseline.Requests) {
		t.Errorf("a stale fact cache changed the requests\ncached:   %v\nbaseline: %v", cached.Requests, baseline.Requests)
	}
}

// nilPortVar marks a port variable the inventory sets to null.
type nilPortVar struct{}

// TestRegression_HostFirewallPortVariablesAreReadFromTheInventory: a port variable
// set for this host moves the flow; unset leaves the contract's port.
func TestRegression_HostFirewallPortVariablesAreReadFromTheInventory(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		hostVar any
		extra   []string
		want    any
	}{
		{name: "unset", want: nil},
		{name: "host variable", hostVar: 2514, want: float64(2514)},
		{name: "extra variable wins", hostVar: 2514, extra: []string{"siem_receiver_tcp_port=3514"}, want: "3514"},
		{name: "empty string is unset", hostVar: "", want: nil},
		{name: "null is unset", hostVar: nilPortVar{}, want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := hfwFleet(t, func(hosts map[string]map[string]any, _ map[string][]string) {
				if _, isNull := tc.hostVar.(nilPortVar); isNull {
					hosts["hub"]["siem_receiver_tcp_port"] = nil
				} else if tc.hostVar != nil {
					hosts["hub"]["siem_receiver_tcp_port"] = tc.hostVar
				}
			})
			o.ExtraVars = append(o.ExtraVars, tc.extra...)
			run := runHostFirewallPreTasks(t, o)
			if run.Failed {
				t.Fatal(run.Raw)
			}
			ports, _ := autoOf(t, run, "hub")["vars"].(map[string]any)
			got, set := ports["siem_receiver_tcp_port"]
			if tc.want == nil {
				// a variable the inventory defines is passed on raw (the helper decides what is unset);
				// one it does not define is not sent at all
				if tc.hostVar == nil && set {
					t.Fatalf("an undefined variable must not be sent, got %v", got)
				}
				if tc.hostVar == nil {
					return
				}
				_, derived, refused := hfwDerive(t, run.Requests["hub"], "192.0.2.5")
				if refused != "" || fmt.Sprint(derived["auto-log-server.syslog"]) != "[514]" {
					t.Fatalf("an empty or null variable is unset: refused=%q ports=%v", refused, derived)
				}
				return
			}
			if got != tc.want {
				t.Fatalf("siem_receiver_tcp_port = %#v, want %#v", got, tc.want)
			}
			_, derived, refused := hfwDerive(t, run.Requests["hub"], "192.0.2.5")
			if refused != "" {
				t.Fatal(refused)
			}
			if derived["auto-log-server.syslog"] == nil || fmt.Sprint(derived["auto-log-server.syslog"]) != "["+strings.TrimSuffix(fmt.Sprint(tc.want), ".0")+"]" {
				t.Errorf("the helper derived port %v, want %v", derived["auto-log-server.syslog"], tc.want)
			}
		})
	}
}

// TestRegression_HostFirewallRefusesAnUnusableSourceAddressBeforeAnyChange: the data
// reaches the helper as it is; a host nothing can be reached from is refused by name.
func TestRegression_HostFirewallRefusesAnUnusableSourceAddressBeforeAnyChange(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		vars  map[string]any
		wants string // "" = accepted
	}{
		{name: "an ip address", vars: map[string]any{"ansible_host": "10.0.1.10"}},
		{name: "a name", vars: map[string]any{"ansible_host": "a.example.invalid"}, wants: "host a has no usable source address"},
		{name: "no address at all", vars: map[string]any{}, wants: "host a has no usable source address"},
		{name: "a name overridden by the source address", vars: map[string]any{"ansible_host": "a.example.invalid", "host_firewall_source_address": "10.0.1.10"}},
		{name: "an ipv6 address", vars: map[string]any{"ansible_host": "2001:db8::1"}, wants: "host a has no usable source address"},
		{name: "loopback", vars: map[string]any{"ansible_host": "127.0.0.1"}, wants: "host a has no usable source address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := hfwFleet(t, func(hosts map[string]map[string]any, _ map[string][]string) { hosts["a"] = tc.vars })
			run := runHostFirewallPreTasks(t, o)
			if run.Failed {
				t.Fatal(run.Raw)
			}
			_, _, refused := hfwDerive(t, run.Requests["hub"], "192.0.2.5")
			if tc.wants == "" && refused != "" {
				t.Fatalf("accepted data was refused: %s", refused)
			}
			if tc.wants != "" && !strings.Contains(refused, tc.wants) {
				t.Fatalf("want a refusal containing %q, got %q", tc.wants, refused)
			}
		})
	}
}

// TestRegression_HostFirewallRequestSizeGate: a thousand-host inventory fits the one
// argument the plan travels in; a much larger one is refused with the numbers and
// nothing changed.
func TestRegression_HostFirewallRequestSizeGate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		hosts   int
		wantErr bool
	}{{"a thousand hosts fit", 1000, false}, {"four thousand hosts do not", 4000, true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			names := make([]string, tc.hosts)
			hosts := map[string]map[string]any{"hub": {"ansible_host": "192.0.2.5"}}
			for i := range names {
				names[i] = fmt.Sprintf("host-%04d", i)
				hosts[names[i]] = map[string]any{"ansible_host": fmt.Sprintf("10.%d.%d.%d", 10+i/60000, (i/250)%250, i%250+1)}
			}
			groups := map[string][]string{
				"log-server": {"hub"}, "audit-log-forwarding": append([]string{"hub"}, names...), "restic-backup": append([]string{"hub"}, names...),
				"host-firewall": {"hub"},
			}
			o := hfwOpts{Inventory: hfwInventory(groups, hosts, nil), Limit: "hub", ExtraVars: []string{"host_firewall_policy_file=" + hfwPolicy(t)}}
			run := runHostFirewallPreTasks(t, o)
			if tc.wantErr {
				if !run.Failed || !strings.Contains(run.Raw, "one command argument can carry") || !strings.Contains(run.Raw, "Nothing was changed") {
					t.Fatalf("want the size gate to fail, got failed=%v\n%.1500s", run.Failed, run.Raw)
				}
				if len(run.Requests) != 0 {
					t.Fatal("a refused request must not reach the host")
				}
				return
			}
			if run.Failed {
				t.Fatalf("a thousand hosts must fit:\n%.1500s", run.Raw)
			}
			request := run.Requests["hub"]
			raw, _ := json.Marshal(request)
			if encoded := base64.StdEncoding.EncodeToString(raw); len(encoded) >= 120000 {
				t.Fatalf("request is %d characters", len(encoded))
			}
			rules, _, refused := hfwDerive(t, request, "192.0.2.5")
			if refused != "" || len(rules) == 0 {
				t.Fatalf("helper: refused=%q rules=%d", refused, len(rules))
			}
		})
	}
}

// TestRegression_HostFirewallPolicyFileGates: the policy is required while present,
// before anything is read from the host.
func TestRegression_HostFirewallPolicyFileGates(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		extra []string
		want  string // "" = passes
	}{
		{"a policy file", []string{"host_firewall_policy_file=" + hfwPolicy(t)}, ""},
		{"no policy file", nil, "needs host_firewall_policy_file"},
		{"an empty policy file path", []string{"host_firewall_policy_file="}, "needs host_firewall_policy_file"},
		{"a relative path", []string{"host_firewall_policy_file=policy.yml"}, "needs host_firewall_policy_file"},
		{"a missing file", []string{"host_firewall_policy_file=/nonexistent/pilot-hfw-policy.yml"}, "does not exist or is empty on the controller"},
		{"removal needs no policy", []string{"host_firewall_state=absent"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := hfwFleet(t)
			o.Limit = "hub"
			o.ExtraVars = tc.extra
			run := runHostFirewallPreTasks(t, o)
			if tc.want == "" {
				if run.Failed {
					t.Fatalf("must pass:\n%.1500s", run.Raw)
				}
				if strings.Contains(strings.Join(tc.extra, " "), "absent") {
					if _, has := run.Requests["hub"]["auto"]; has {
						t.Error("a removal carries no inventory data")
					}
				}
				return
			}
			if !run.Failed || !strings.Contains(run.Raw, tc.want) {
				t.Fatalf("want a failure containing %q, got failed=%v\n%.1500s", tc.want, run.Failed, run.Raw)
			}
			if len(run.Requests) != 0 {
				t.Fatal("the gate must fail before any request is built")
			}
		})
	}
}

// TestRegression_HostFirewallFlowTableVersionGate: a table of another schema version
// is refused; the committed one passes.
func TestRegression_HostFirewallFlowTableVersionGate(t *testing.T) {
	t.Parallel()
	good := hfwRead(t, hfwFlowTable)
	for _, tc := range []struct {
		name  string
		table []byte
		fails bool
	}{
		{"the committed table", good, false},
		{"the previous schema version", []byte(strings.Replace(string(good), `"schema_version": 2`, `"schema_version": 1`, 1)), true},
		{"a later schema version", []byte(strings.Replace(string(good), `"schema_version": 2`, `"schema_version": 3`, 1)), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := hfwFleet(t)
			o.Limit = "hub"
			o.FlowTable = tc.table
			run := runHostFirewallPreTasks(t, o)
			if run.Failed != tc.fails {
				t.Fatalf("failed=%v, want %v\n%.1500s", run.Failed, tc.fails, run.Raw)
			}
			if tc.fails && !strings.Contains(run.Raw, "is not schema_version 2") {
				t.Errorf("the failure must say why:\n%.1500s", run.Raw)
			}
		})
	}
}

// TestRegression_HostFirewallOpensTheBackchannelLogoutPortOnlyToKeycloak (kjelly/pilot#660,
// merge gate P1): keycloak-ssh-monitor listens on 0.0.0.0:7291 and Keycloak calls it back, so a
// policy that holds nothing but the management SSH rule must still let the Keycloak host reach
// that port on a pam-oidc-sshd host, and nobody else. The contract (pam-oidc-sshd's endpoint,
// keycloak's connects entry) is the only place the connection is written.
func TestRegression_HostFirewallOpensTheBackchannelLogoutPortOnlyToKeycloak(t *testing.T) {
	t.Parallel()
	hosts := map[string]map[string]any{
		"kc":    {"ansible_host": "192.0.2.20"},
		"pam":   {"ansible_host": "10.0.3.5"},
		"third": {"ansible_host": "10.0.3.6"},
	}
	groups := map[string][]string{
		"keycloak":      {"kc"},
		"linux-servers": {"pam", "third"},
		"host-firewall": {"kc", "pam", "third"},
	}
	o := hfwOpts{
		Inventory: hfwInventory(groups, hosts, nil),
		ExtraVars: []string{"host_firewall_policy_file=" + hfwPolicy(t)}, // one management SSH rule, to: [any]
	}
	run := runHostFirewallPreTasks(t, o)
	if run.Failed {
		t.Fatalf("pre_tasks failed:\n%s", run.Raw)
	}
	const id = "auto-pam-oidc-sshd.backchannelLogout"
	rules, _, refused := hfwDerive(t, run.Requests["pam"], "10.0.3.5")
	if refused != "" {
		t.Fatalf("the helper refused the data: %s", refused)
	}
	if got := sourcesOf(rules, id); !reflect.DeepEqual(got, []string{"192.0.2.20/32"}) {
		t.Errorf("sources allowed to the monitor on pam = %v, want only the Keycloak host 192.0.2.20/32 (rules %v)", got, rules)
	}
	for _, rule := range rules {
		if rule[0] == id && (rule[3] != "tcp" || fmt.Sprint(rule[4]) != "7291") {
			t.Errorf("rule %v is not tcp/7291", rule)
		}
	}
	// the hosts that are not linux-servers provide nothing on that port
	for _, host := range []string{"kc"} {
		for _, flow := range autoOf(t, run, host)["flows"].([]any) {
			if flow.(map[string]any)["id"] == id {
				t.Errorf("%s is not a pam-oidc-sshd host but was handed the monitor's flow", host)
			}
		}
	}
	// and the whole run applies: the new derived rule is part of a policy the helper accepts
	fleet := hfwInventory(groups, hosts, map[string]map[string]any{"host-firewall": {"host_firewall_policy_file": hfwPolicy(t)}})
	applied := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: fleet})
	if applied.Failed {
		t.Fatalf("the apply failed:\n%s", applied.Output)
	}
	if got := applied.calls("apply"); !reflect.DeepEqual(got, []string{"kc", "pam", "third"}) {
		t.Errorf("apply was called on %v, want every host\n%s", got, applied.Output)
	}
}

// G-B2 (kjelly/pilot#660, merge-gate round 3, P2-B): an input the operator set explicitly but
// wrongly is refused by name before any change; it is never read as "unset" and replaced by the
// default (host_firewall_source_address: false falling back to ansible_host was the first case).
// The data goes through the real always-tagged pre_tasks and template, then the real helper. Each
// invalid value has a valid or unset counterpart in the same matrix that is accepted.
func TestRegression_HostFirewallExplicitInvalidInputsAreRefusedNotReplaced(t *testing.T) {
	t.Parallel()
	const syslogID = "auto-log-server.syslog"
	type result struct {
		refused string
		sources []string
	}
	derive := func(t *testing.T, edit func(hosts map[string]map[string]any), limit string, extra ...string) result {
		t.Helper()
		o := hfwFleet(t, func(hosts map[string]map[string]any, _ map[string][]string) { edit(hosts) })
		o.Limit = limit
		o.ExtraVars = append(o.ExtraVars, extra...)
		run := runHostFirewallPreTasks(t, o)
		if run.Failed {
			t.Fatalf("pre_tasks failed:\n%.2000s", run.Raw)
		}
		rules, _, refused := hfwDerive(t, run.Requests["hub"], "192.0.2.5")
		return result{refused: refused, sources: sourcesOf(rules, syslogID)}
	}
	// the override of a consumer host (a), whether or not the run's --limit includes it
	for _, limit := range []string{"hub", "all"} {
		for _, tc := range []struct {
			name    string
			value   any
			wants   string // refusal substring; "" = accepted
			sources []string
		}{
			{name: "an address", value: "10.0.1.55", sources: []string{"10.0.1.55/32", "10.0.1.99/32", "10.0.2.5/32"}},
			{name: "unset (null)", value: nil, sources: []string{"10.0.1.10/32", "10.0.1.99/32", "10.0.2.5/32"}},
			{name: "empty string is unset", value: "", sources: []string{"10.0.1.10/32", "10.0.1.99/32", "10.0.2.5/32"}},
			{name: "false", value: false, wants: "host a has no usable source address: host_firewall_source_address is bool False"},
			{name: "true", value: true, wants: "host_firewall_source_address is bool True"},
			{name: "zero", value: 0, wants: "host_firewall_source_address is int 0"},
			{name: "a list", value: []any{"10.0.1.55"}, wants: "host_firewall_source_address is list"},
			{name: "a padded address", value: " 10.0.1.55 ", wants: "host_firewall_source_address"},
			{name: "a name", value: "a.example.invalid", wants: "host_firewall_source_address"},
			{name: "an ipv6 address", value: "2001:db8::1", wants: "host_firewall_source_address"},
		} {
			t.Run(limit+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				got := derive(t, func(hosts map[string]map[string]any) { hosts["a"]["host_firewall_source_address"] = tc.value }, limit)
				if tc.wants != "" {
					if !strings.Contains(got.refused, tc.wants) {
						t.Fatalf("want a refusal containing %q, got %q (sources %v)", tc.wants, got.refused, got.sources)
					}
					return
				}
				if got.refused != "" {
					t.Fatalf("accepted value refused: %s", got.refused)
				}
				if !reflect.DeepEqual(got.sources, tc.sources) {
					t.Fatalf("sources %v, want %v", got.sources, tc.sources)
				}
			})
		}
	}
	// ansible_host is the fallback address; a wrong value there is refused too, never skipped
	for _, tc := range []struct {
		name  string
		value any
		wants string
	}{
		{"ansible_host false", false, "host a has no usable source address: ansible_host is bool False"},
		{"ansible_host zero", 0, "host a has no usable source address: ansible_host is int 0"},
		{"ansible_host a list", []any{"10.0.1.10"}, "ansible_host is list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := derive(t, func(hosts map[string]map[string]any) { hosts["a"]["ansible_host"] = tc.value }, "hub")
			if !strings.Contains(got.refused, tc.wants) {
				t.Fatalf("want a refusal containing %q, got %q", tc.wants, got.refused)
			}
		})
	}
	// condition and port inputs reach the helper as written and are refused when they are the wrong type
	for _, tc := range []struct {
		name  string
		host  string
		key   string
		value any
		wants string
	}{
		{"relp garbage", "hub", "siem_receiver_relp_enabled", "garbage", "siem_receiver_relp_enabled is"},
		{"relp two", "hub", "siem_receiver_relp_enabled", 2, "siem_receiver_relp_enabled is"},
		{"relp one is a boolean", "hub", "siem_receiver_relp_enabled", 1, ""},
		{"syslog port false", "hub", "siem_receiver_tcp_port", false, "siem_receiver_tcp_port is bool False, not an integer from 1 to 65535"},
		{"syslog port zero", "hub", "siem_receiver_tcp_port", 0, "siem_receiver_tcp_port is 0, not an integer from 1 to 65535"},
		{"syslog port padded", "hub", "siem_receiver_tcp_port", " 514 ", "siem_receiver_tcp_port is"},
		{"syslog port too big", "hub", "siem_receiver_tcp_port", 70000, "siem_receiver_tcp_port is 70000, not an integer from 1 to 65535"},
		{"relp true is accepted", "hub", "siem_receiver_relp_enabled", true, ""},
		{"relp text false is accepted", "hub", "siem_receiver_relp_enabled", "false", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := derive(t, func(hosts map[string]map[string]any) { hosts[tc.host][tc.key] = tc.value }, "hub")
			if tc.wants == "" && got.refused != "" {
				t.Fatalf("accepted value refused: %s", got.refused)
			}
			if tc.wants != "" && !strings.Contains(got.refused, tc.wants) {
				t.Fatalf("want a refusal containing %q, got %q", tc.wants, got.refused)
			}
		})
	}
	// -e values are strings; the request carries them exactly as written, and the helper's own
	// parsing decides (Python harness: rollback_seconds and allow_ufw refusals)
	t.Run("rollback_seconds and allow_ufw travel raw", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			extra []string
			key   string
			want  any
		}{
			{[]string{"host_firewall_rollback_seconds=abc"}, "rollback_seconds", "abc"},
			{[]string{`{"host_firewall_rollback_seconds": 0}`}, "rollback_seconds", float64(0)},
			{[]string{`{"host_firewall_rollback_seconds": false}`}, "rollback_seconds", false},
			{[]string{"host_firewall_allow_ufw=maybe"}, "allow_ufw", "maybe"},
			{[]string{`{"host_firewall_allow_ufw": 0}`}, "allow_ufw", float64(0)},
			{[]string{`{"host_firewall_rollback_seconds": 300, "host_firewall_allow_ufw": true}`}, "rollback_seconds", float64(300)},
		} {
			o := hfwFleet(t)
			o.Limit = "hub"
			o.ExtraVars = append(o.ExtraVars, tc.extra...)
			run := runHostFirewallPreTasks(t, o)
			if run.Failed {
				t.Fatalf("%v: pre_tasks failed:\n%.2000s", tc.extra, run.Raw)
			}
			if got := run.Requests["hub"][tc.key]; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%v: request %s = %#v, want %#v", tc.extra, tc.key, got, tc.want)
			}
		}
	})
}
