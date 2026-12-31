package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// G-A2 (kjelly/pilot#660, merge-gate round 3, P2-A): the host firewall derives "login-probe host ->
// target tcp/22" from the same inputs login-probe-apply.yml uses to pick its targets
// (login_probe_targets, login_probe_target_group, login_probe_exclude_targets, login_probe_ssh_port,
// freeipa_domain, each target host's login_probe_host). Two implementations of one selection drift,
// and a drift in the wide direction opens tcp/22 to a host nobody probes (the round 2 tree opened it
// to every FreeIPA client for a probe that names one).
//
// This test runs the real tasks of login-probe-apply.yml that decide the targets (the settings
// set_fact, the two entry gates and the target computation, found by name) on a synthetic
// inventory, runs the real host-firewall pre_tasks and template for every host, and the real helper
// on each request, and compares the two:
//
//	(i)   the set of hosts that get a rule from the probe host is a subset of the hosts the probe
//	      configures (never broader than the probe);
//	(ii)  where the probe maps every entry to exactly one inventory host, the two sets are equal and
//	      the ports are the probe's;
//	(iii) where they differ (an entry that maps to no host or to two, an input the probe refuses),
//	      a preview warning on the host says why;
//	(iv)  when the probe's own gates fail, nothing is derived and the warning says it;
//	(v)   every host of the fleet gets the same warnings (the selection is read on every host).

var hfwProbeTaskNames = []string{
	"Resolve login-probe settings without overriding inventory or extra vars",
	"Gate: explicit login_probe_targets entries are name=host[:port]",
	"Gate: auto-expanded target inventory names are lower case",
	"Compute the probe targets",
}

type probeCase struct {
	name string
	// probeVars are group variables of the probe host p1 (the login-probe group); extra are -e JSON
	probeVars map[string]any
	extra     map[string]any
	hostVars  map[string]map[string]any // per target host
	groups    map[string][]string       // extra groups (the default freeipa-client is web01, web02, web03)
	// wantSelected is the oracle, written down from the playbook's text: the inventory hosts the probe
	// connects to (empty with wantRefused when its gates fail)
	wantSelected []string
	wantPorts    map[string]int
	wantRefused  bool
	wantWarning  string // a substring every host's warnings must contain; "" means no warning
	// exact says the oracle's set must equal the derived set (every entry maps to exactly one host)
	exact bool
}

var hfwProbeCases = []probeCase{
	{name: "C1 default group, default port", wantSelected: []string{"web01", "web02", "web03"}, exact: true},
	{name: "C2 one explicit entry", probeVars: map[string]any{"login_probe_targets": []string{"web01=web01.ipa.pilot.internal"}},
		wantSelected: []string{"web01"}, exact: true},
	{name: "C3 explicit entry with its own port", probeVars: map[string]any{"login_probe_targets": []string{"web02=web02.ipa.pilot.internal:2222"}},
		wantSelected: []string{"web02"}, wantPorts: map[string]int{"web02": 2222}, exact: true},
	{name: "C4 a custom domain", probeVars: map[string]any{"freeipa_domain": "corp.example", "login_probe_targets": []string{"web03=web03.corp.example"}},
		wantSelected: []string{"web03"}, exact: true},
	{name: "C5 another group and port", probeVars: map[string]any{"login_probe_target_group": "linux", "login_probe_ssh_port": 2200},
		groups: map[string][]string{"linux": {"web03"}}, wantSelected: []string{"web03"}, wantPorts: map[string]int{"web03": 2200}, exact: true},
	{name: "C6 exclusions by name and by host", extra: map[string]any{"login_probe_exclude_targets": []string{"web01", "web02.ipa.pilot.internal"}},
		wantSelected: []string{"web03"}, exact: true},
	{name: "C7 an excluded explicit entry", probeVars: map[string]any{"login_probe_targets": []string{"a=web01.ipa.pilot.internal", "b=web02.ipa.pilot.internal"}},
		extra: map[string]any{"login_probe_exclude_targets": []string{"b"}}, wantSelected: []string{"web01"}, exact: true},
	{name: "C8 login_probe_host moves the FQDN", hostVars: map[string]map[string]any{"web01": {"login_probe_host": "front.example.net"}},
		probeVars: map[string]any{"login_probe_target_group": "freeipa-client"}, wantSelected: []string{"web01", "web02", "web03"}, exact: true},
	{name: "C9 an entry whose FQDN is no inventory host", probeVars: map[string]any{"login_probe_targets": []string{"ghost=ghost.ipa.pilot.internal"}},
		wantSelected: nil, wantWarning: "ghost=ghost.ipa.pilot.internal", exact: true},
	{name: "C10 one entry mapped and one not", probeVars: map[string]any{"login_probe_targets": []string{"web01=web01.ipa.pilot.internal", "ghost=ghost.ipa.pilot.internal"}},
		wantSelected: []string{"web01"}, wantWarning: "ghost=ghost.ipa.pilot.internal", exact: true},
	{name: "C11 an entry two hosts match", hostVars: map[string]map[string]any{"web01": {"login_probe_host": "shared.example.net"}, "web02": {"login_probe_host": "shared.example.net"}},
		probeVars: map[string]any{"login_probe_targets": []string{"s=shared.example.net"}}, wantSelected: []string{"web01", "web02"}, wantWarning: "more than one"},
	{name: "C12 an entry the probe refuses", probeVars: map[string]any{"login_probe_targets": []string{"Bad Entry"}}, wantRefused: true, wantWarning: "Bad Entry"},
	{name: "C15 an upper-case entry name the probe refuses", probeVars: map[string]any{"login_probe_targets": []string{"Web01=web01.ipa.pilot.internal"}}, wantRefused: true, wantWarning: "Web01=web01.ipa.pilot.internal"},
	{name: "C13 an upper-case inventory name the probe refuses", groups: map[string][]string{"freeipa-client": {"web01", "Web02"}}, wantRefused: true, wantWarning: "Web02"},
	{name: "C14 an IP literal is never an inventory host", probeVars: map[string]any{"login_probe_targets": []string{"x=203.0.113.9"}},
		wantSelected: nil, wantWarning: "x=203.0.113.9", exact: true},
}

func (c probeCase) inventory() map[string]any {
	groups := map[string][]string{
		"login-probe":    {"p1"},
		"freeipa-client": {"web01", "web02", "web03"},
		"host-firewall":  {"p1", "web01", "web02", "web03"},
	}
	for group, members := range c.groups {
		groups[group] = members
	}
	hosts := map[string]map[string]any{}
	for host, address := range map[string]string{"p1": "192.0.2.30", "web01": "10.0.1.1", "web02": "10.0.1.2", "web03": "10.0.1.3", "Web02": "10.0.1.4"} {
		hosts[host] = map[string]any{"ansible_host": address}
	}
	for host, vars := range c.hostVars {
		for k, v := range vars {
			hosts[host][k] = v
		}
	}
	for k, v := range c.probeVars {
		hosts["p1"][k] = v
	}
	// a host name that is only in an extra group still has to exist
	for _, members := range groups {
		for _, member := range members {
			if _, ok := hosts[member]; !ok {
				hosts[member] = map[string]any{"ansible_host": "10.9.9.9"}
			}
		}
	}
	return hfwInventory(groups, hosts, nil)
}

// probeSelection runs the real login-probe tasks on p1 and returns the target list it computes,
// or the name of the task that refused.
func probeSelection(t *testing.T, c probeCase) (targets []map[string]any, refused string) {
	t.Helper()
	requireAnsibleForHostFirewall(t)
	dir := t.TempDir()
	doc, _ := loadYAML(t, "../../playbooks/apply/login-probe-apply.yml").([]any)
	var picked []any
	var play map[string]any
	for _, p := range doc {
		play, _ = p.(map[string]any)
		for _, section := range []string{"pre_tasks", "tasks"} {
			tasks, _ := play[section].([]any)
			for _, task := range tasks {
				name, _ := task.(map[string]any)["name"].(string)
				for _, want := range hfwProbeTaskNames {
					if strings.HasPrefix(name, want) {
						picked = append(picked, task)
					}
				}
			}
		}
	}
	if len(picked) != len(hfwProbeTaskNames) {
		t.Fatalf("found %d of the %d login-probe tasks the selection runs: the task names changed", len(picked), len(hfwProbeTaskNames))
	}
	picked = append(picked, map[string]any{"name": "write the list", "delegate_to": "localhost", "ansible.builtin.copy": map[string]any{
		"content": "{{ login_probe_target_list | to_json }}", "dest": filepath.Join(dir, "list.json")}})
	harness := []any{map[string]any{"name": "probe selection", "hosts": "login-probe", "become": false, "gather_facts": false, "tasks": picked}}
	raw, err := yaml.Marshal(harness)
	if err != nil {
		t.Fatal(err)
	}
	inv, _ := yaml.Marshal(c.inventory())
	for name, body := range map[string][]byte{"play.yml": raw, "inv.yml": inv} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-i", filepath.Join(dir, "inv.yml"), filepath.Join(dir, "play.yml")}
	if len(c.extra) > 0 {
		extra, _ := json.Marshal(c.extra)
		args = append(args, "-e", string(extra))
	}
	out, runErr := hfwAnsible(t, dir, args, []string{"ANSIBLE_LOCAL_TEMP=" + filepath.Join(dir, "tmp"), "ANSIBLE_HOME=" + filepath.Join(dir, "home"),
		"ANSIBLE_NOCOLOR=1", "ANSIBLE_STDOUT_CALLBACK=default"})
	if runErr != nil {
		return nil, string(out)
	}
	body, err := os.ReadFile(filepath.Join(dir, "list.json"))
	if err != nil {
		t.Fatalf("the probe tasks wrote no list: %v\n%s", err, out)
	}
	if err := json.Unmarshal(body, &targets); err != nil {
		t.Fatal(err)
	}
	return targets, ""
}

func TestRegression_FirewallLoginProbeSelectionMatchesTheProbe(t *testing.T) {
	t.Parallel()
	for _, c := range hfwProbeCases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			targets, refused := probeSelection(t, c)
			if c.wantRefused != (refused != "") {
				t.Fatalf("the probe's own gates: refused=%v, the case expects %v\n%.1500s", refused != "", c.wantRefused, refused)
			}
			opts := hfwOpts{Inventory: c.inventory(), ExtraVars: []string{"host_firewall_policy_file=" + hfwPolicy(t)}}
			for k, v := range c.extra {
				raw, _ := json.Marshal(map[string]any{k: v})
				opts.ExtraVars = append(opts.ExtraVars, string(raw))
			}
			run := runHostFirewallPreTasks(t, opts)
			if run.Failed {
				t.Fatalf("host-firewall pre_tasks failed:\n%.2000s", run.Raw)
			}
			// the oracle: the probe's target list, resolved to inventory hosts through each host's FQDN
			fqdn := func(host string) string {
				if v, ok := c.hostVars[host]["login_probe_host"].(string); ok {
					return strings.ToLower(v)
				}
				domain := "ipa.pilot.internal"
				if d, ok := c.probeVars["freeipa_domain"].(string); ok {
					domain = strings.ToLower(d)
				}
				name := strings.ToLower(host)
				if strings.HasSuffix(name, "."+domain) {
					return name
				}
				return name + "." + domain
			}
			selectedByProbe := map[string]int{}
			for _, target := range targets {
				for host := range hfwProbeInventoryNames(c) {
					if fqdn(host) == target["host"] || (c.probeVars["login_probe_targets"] != nil && strings.EqualFold(host, fmt.Sprint(target["host"]))) {
						selectedByProbe[host] = int(target["port"].(float64))
					}
				}
			}
			var oracle []string
			for host := range selectedByProbe {
				oracle = append(oracle, host)
			}
			sort.Strings(oracle)
			if len(c.wantSelected) > 0 || c.exact {
				want := append([]string(nil), c.wantSelected...)
				sort.Strings(want)
				if !reflect.DeepEqual(oracle, want) && !c.wantRefused {
					t.Fatalf("the probe selects %v on this inventory, the case says %v (the oracle's own expectation is wrong)", oracle, want)
				}
			}
			derived := map[string]int{}
			var allWarnings [][]string
			inventory := hfwProbeInventoryNames(c)
			for host := range inventory {
				request, ok := run.Requests[host]
				if !ok {
					continue
				}
				result := hfwDeriveAll(t, request, hfwProbeAddress(c, host))
				if result.Refused != "" {
					t.Fatalf("host %s: the helper refused: %s", host, result.Refused)
				}
				for _, rule := range result.Rules {
					if rule[0] == "auto-freeipa-client.ssh" && rule[1] == "192.0.2.30/32" {
						derived[host] = int(rule[4].(float64))
					}
				}
				var mine []string
				for _, w := range result.Warnings {
					if strings.Contains(w, "login-probe host") {
						mine = append(mine, w)
					}
				}
				allWarnings = append(allWarnings, mine)
			}
			// (i) never broader than the probe, and the probe's port
			for host, port := range derived {
				want, ok := selectedByProbe[host]
				if !ok {
					t.Errorf("(i) %s gets tcp/%d from the probe host, but the probe does not connect to it (it connects to %v)", host, port, oracle)
				} else if want != port {
					t.Errorf("(i) %s gets tcp/%d from the probe host, the probe uses tcp/%d", host, port, want)
				}
			}
			// (iv) a probe that refuses derives nothing
			if c.wantRefused && len(derived) > 0 {
				t.Errorf("(iv) the probe refuses this inventory, yet %v get an allow", derived)
			}
			// (ii) where every entry maps to one host the sets are equal
			if c.exact {
				var got []string
				for host := range derived {
					got = append(got, host)
				}
				sort.Strings(got)
				if !reflect.DeepEqual(got, oracle) {
					t.Errorf("(ii) the firewall opens tcp/22 on %v, the probe connects to %v", got, oracle)
				}
			}
			// (iii) a difference is explained, (v) on every host
			differs := len(derived) != len(selectedByProbe)
			for _, warnings := range allWarnings {
				joined := strings.Join(warnings, "\n")
				if c.wantWarning != "" && !strings.Contains(joined, c.wantWarning) {
					t.Errorf("(v) a host's preview lacks the warning naming %q: %q", c.wantWarning, joined)
				}
				if c.wantWarning == "" && joined != "" {
					t.Errorf("(v) a probe that maps cleanly produced warnings: %q", joined)
				}
				if differs && joined == "" {
					t.Errorf("(iii) the firewall and the probe select different hosts and the preview says nothing")
				}
			}
		})
	}
}

// hfwProbeAddress is a host's connection address in the case's inventory.
func hfwProbeAddress(c probeCase, host string) string {
	hosts := c.inventory()["all"].(map[string]any)["children"].(map[string]any)
	for _, group := range hosts {
		if vars, ok := group.(map[string]any)["hosts"].(map[string]any)[host].(map[string]any); ok {
			if address, ok := vars["ansible_host"].(string); ok {
				return address
			}
		}
	}
	return ""
}

func hfwProbeInventoryNames(c probeCase) map[string]bool {
	names := map[string]bool{}
	for _, group := range c.inventory()["all"].(map[string]any)["children"].(map[string]any) {
		for host := range group.(map[string]any)["hosts"].(map[string]any) {
			names[host] = true
		}
	}
	return names
}
