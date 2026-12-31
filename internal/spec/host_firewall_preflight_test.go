package spec

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/execfile"
	"go.yaml.in/yaml/v3"
)

// Issue #660 criteria 5 and 8a: "refuse before any change". host-firewall changes one host at a
// time (serial: 1), so a check that only happens when a host's turn comes would apply the first
// hosts and refuse a later one. The playbook therefore has a first play that runs every
// read-only check (inputs, the inventory data, the helper's plan) on every targeted host before
// the second play changes the first host.
//
// These tests run the REAL playbook (both plays, the real template, the real flow table) with
// ansible-playbook on local hosts, and the REAL helper's `plan` behind a fake kernel (no root,
// no iptables, no sshd: ssh_session, the firewall table and the address list are fixed). Only
// what cannot happen without a machine is replaced, and the harness lists exactly what it
// replaced (hfwPreflightReplacements): become, the Ubuntu 24.04 gate, ownership of installed
// files, systemd, and the absolute paths the playbook installs into. `apply` and `confirm` of
// the fake helper only record that they were called, in order.
//
// Every refusal below has the same expectation: the run fails, and not one `apply` was called,
// on the host that would have been fine as well as on the one that refused.

// hfwPreflightReplacements is the complete list of what the harness changes in the playbook. A
// change to the playbook that this list does not describe fails the harness's own check.
var hfwPreflightReplacements = []string{
	"Disable the boot unit",
	"Enable the boot unit",
	"Forget the removed unit",
	"Gate: only Ubuntu 24.04 is supported",
	"Install the boot unit",
	"Install the helper",
}

const hfwFakeHelper = `#!/usr/bin/python3
import base64, importlib.util, json, os, sys

spec = importlib.util.spec_from_file_location('hfw', os.environ['HFW_REAL_HELPER'])
hfw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hfw)
out = os.environ['HFW_OUT']
action = sys.argv[1]


def record(host):
    with open(os.path.join(out, 'events.log'), 'a') as handle:
        handle.write('%s %s\n' % (action, host))


if action == 'plan':
    request = json.loads(base64.b64decode(sys.argv[2]))
    me = (request.get('auto') or {}).get('self', 'absent-host')
    record(me)
    refused = set(os.environ.get('HFW_NO_MANAGEMENT', '').split(','))
    client = '203.0.113.99' if me in refused else '10.0.0.7'
    hfw.ssh_session = lambda: (client, '192.0.2.5', 22, 1)
    hfw.filter_table = lambda: {}
    hfw.address_table = lambda: [('eth0', '192.0.2.5', False)]
    hfw.local_addresses = lambda: ['192.0.2.5']
    hfw.docker_bridges = lambda: []
    hfw.ufw_active = lambda: False
    hfw.confirmed = lambda: (None, None)
    hfw.converged = lambda ruleset, committed, table, change=None: False
    try:
        print(json.dumps(hfw.plan(request), sort_keys=True))
    except hfw.Refused as refusal:
        print('refused: %s' % refusal, file=sys.stderr)
        sys.exit(1)
elif action == 'apply':
    request = json.load(sys.stdin)
    me = request['auto']['self'] if request.get('auto') else 'absent-host'
    record(me)
    print(json.dumps({'changed': True, 'change_id': me}))
elif action == 'confirm':
    record(sys.stdin.read().strip())
    print(json.dumps({'confirmed': True}))
else:
    sys.exit('unexpected action %r' % action)
`

type hfwPlaybookRun struct {
	Output string
	Failed bool
	Events []string // "<action> <host>" in the order the fake helper was called
}

func (r hfwPlaybookRun) calls(action string) []string {
	var hosts []string
	for _, event := range r.Events {
		if name, host, ok := strings.Cut(event, " "); ok && name == action {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

type hfwPlaybookOpts struct {
	Inventory    map[string]any
	Args         []string
	NoManagement string // hosts whose SSH session the policy does not cover
	// NoAnyErrorsFatal removes any_errors_fatal from the first play: the defence in depth the
	// second play's own gate gives is then the only thing between a refusing host and an apply.
	NoAnyErrorsFatal bool
	// NoRecheck replaces the second play's "every host passed" gate with a no-op.
	NoRecheck bool
	// NoRecord replaces the first play's "record that this host passed" task with a no-op, so no
	// host has the record the second play's gate reads.
	NoRecord bool
}

// walkHfwTasks visits every task of a play, blocks included.
func walkHfwTasks(value any, visit func(task map[string]any)) {
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			walkHfwTasks(item, visit)
		}
	case map[string]any:
		if _, isTask := typed["name"]; isTask {
			visit(typed)
		}
		for _, key := range []string{"block", "rescue", "always"} {
			walkHfwTasks(typed[key], visit)
		}
	}
}

// hfwPreflightPlaybook returns the real playbook with the machine-only parts replaced, and the
// names of the tasks it replaced.
func hfwPreflightPlaybook(t *testing.T, dir string, o hfwPlaybookOpts) ([]byte, []string) {
	t.Helper()
	plays, _ := loadYAML(t, hfwPlaybook).([]any)
	if len(plays) != 2 {
		t.Fatalf("the playbook has %d plays, want the check play and the change play", len(plays))
	}
	var replaced []string
	for index, raw := range plays {
		play := raw.(map[string]any)
		play["become"] = false
		if index == 0 && o.NoAnyErrorsFatal {
			delete(play, "any_errors_fatal")
		}
		for _, section := range []string{"pre_tasks", "tasks"} {
			var kept []any
			for _, task := range play[section].([]any) {
				if name, _ := task.(map[string]any)["name"].(string); strings.Contains(name, "Ubuntu 24.04") {
					replaced = append(replaced, name)
					continue
				}
				if name, _ := task.(map[string]any)["name"].(string); o.NoRecord && strings.HasPrefix(name, "Record that this host passed") {
					replaced = append(replaced, name)
					task.(map[string]any)["ansible.builtin.debug"] = map[string]any{"msg": "record disabled"}
					delete(task.(map[string]any), "ansible.builtin.set_fact")
				}
				if name, _ := task.(map[string]any)["name"].(string); o.NoRecheck && strings.HasPrefix(name, "Gate: every targeted host passed") {
					replaced = append(replaced, name)
					task.(map[string]any)["ansible.builtin.debug"] = map[string]any{"msg": "recheck disabled"}
					delete(task.(map[string]any), "ansible.builtin.assert")
				}
				kept = append(kept, task)
			}
			play[section] = kept
			walkHfwTasks(play[section], func(task map[string]any) {
				name, _ := task["name"].(string)
				if _, isSystemd := task["ansible.builtin.systemd"]; isSystemd {
					delete(task, "ansible.builtin.systemd")
					task["ansible.builtin.debug"] = map[string]any{"msg": "systemd is not part of this test"}
					replaced = append(replaced, name)
				}
				if body, isCopy := task["ansible.builtin.copy"].(map[string]any); isCopy {
					delete(body, "owner")
					delete(body, "group")
					replaced = append(replaced, name)
				}
			})
		}
	}
	raw, err := yaml.Marshal(plays)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for from, to := range map[string]string{
		"/usr/local/sbin/pilot-host-firewall":             filepath.Join(dir, "sbin", "pilot-host-firewall"),
		"/etc/systemd/system/pilot-host-firewall.service": filepath.Join(dir, "systemd", "pilot-host-firewall.service"),
		"/var/lib/pilot/host-firewall":                    filepath.Join(dir, "state"),
	} {
		text = strings.ReplaceAll(text, from, to)
	}
	sort.Strings(replaced)
	return []byte(text), slices.Compact(replaced)
}

// runHostFirewallPlaybook runs the real playbook on the inventory, with the fake kernel.
func runHostFirewallPlaybook(t *testing.T, o hfwPlaybookOpts) hfwPlaybookRun {
	t.Helper()
	requireAnsibleForHostFirewall(t)
	dir := t.TempDir()
	for _, sub := range []string{"files", "templates", "out", "tmp", "sbin", "systemd", "state"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(rel string, body []byte, mode os.FileMode) {
		// execfile: the fake helper written here is executed, by tests that run in parallel (#546).
		if err := execfile.WriteFile(filepath.Join(dir, rel), body, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("files/host-firewall-flows.json", hfwRead(t, hfwFlowTable), 0o600)
	write("templates/host-firewall-auto-input.json.j2", hfwRead(t, hfwTemplate), 0o600)
	write("files/pilot-host-firewall.py", []byte(hfwFakeHelper), 0o755)
	play, replaced := hfwPreflightPlaybook(t, dir, o)
	// What the harness replaced is what this test says it replaced, and nothing else.
	want := slices.Clone(hfwPreflightReplacements)
	if o.NoRecheck {
		want = append(want, "Gate: every targeted host passed the read-only checks before the first change")
	}
	if o.NoRecord {
		want = append(want, "Record that this host passed every read-only check")
	}
	sort.Strings(want)
	if !reflect.DeepEqual(replaced, want) {
		t.Fatalf("the harness replaced %q, the test declares %q: the playbook changed under it", replaced, want)
	}
	write("play.yml", play, 0o600)
	inventory, err := yaml.Marshal(o.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	write("inv.yml", inventory, 0o600)

	args := append([]string{"-i", filepath.Join(dir, "inv.yml"), filepath.Join(dir, "play.yml")}, o.Args...)
	out, runErr := hfwAnsible(t, dir, args, []string{
		"ANSIBLE_LOCAL_TEMP=" + filepath.Join(dir, "tmp"), "ANSIBLE_REMOTE_TEMP=" + filepath.Join(dir, "tmp"),
		"ANSIBLE_HOME=" + filepath.Join(dir, "home"), "ANSIBLE_STDOUT_CALLBACK=default", "ANSIBLE_NOCOLOR=1", "ANSIBLE_FORCE_COLOR=0",
		"HFW_REAL_HELPER=" + filepath.Join(hfwRepoRoot(t), "playbooks", "apply", "files", "pilot-host-firewall.py"),
		"HFW_OUT=" + filepath.Join(dir, "out"), "HFW_NO_MANAGEMENT=" + o.NoManagement,
	})
	run := hfwPlaybookRun{Output: string(out), Failed: runErr != nil}
	if raw, err := os.ReadFile(filepath.Join(dir, "out", "events.log")); err == nil {
		run.Events = strings.Split(strings.TrimSpace(string(raw)), "\n")
	}
	return run
}

func hfwRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// hfwPreflightFleet: n1-hub serves syslog (log-server) to n2-a and n3-b (audit-log-forwarding
// connects to it); n3-b serves the S3 gateway (seaweedfs-s3) to n4-c (restic-backup connects to
// it). Every host is in host-firewall. Ansible runs the hosts of a group in name order, which
// the names follow, so a failure on n3-b or n4-c is a LATER host's. hosts maps a host to extra
// variables.
func hfwPreflightFleet(t *testing.T, change ...func(hosts map[string]map[string]any, groups map[string][]string)) map[string]any {
	t.Helper()
	policy := hfwPolicy(t)
	hosts := map[string]map[string]any{
		"n1-hub": {"ansible_host": "192.0.2.5"},
		"n2-a":   {"ansible_host": "10.0.1.10"},
		"n3-b":   {"ansible_host": "10.0.1.11"},
		"n4-c":   {"ansible_host": "10.0.1.12"},
	}
	groups := map[string][]string{
		"host-firewall":        {"n1-hub", "n2-a", "n3-b", "n4-c"},
		"log-server":           {"n1-hub"},
		"audit-log-forwarding": {"n2-a", "n3-b"},
		"seaweedfs-s3":         {"n3-b"},
		"restic-backup":        {"n4-c"},
	}
	for _, edit := range change {
		edit(hosts, groups)
	}
	return hfwInventory(groups, hosts, map[string]map[string]any{"host-firewall": {"host_firewall_policy_file": policy}})
}

func requireNoApply(t *testing.T, run hfwPlaybookRun, why string) {
	t.Helper()
	if !run.Failed {
		t.Fatalf("%s: the run succeeded\n%s", why, run.Output)
	}
	if applied := run.calls("apply"); len(applied) != 0 {
		t.Fatalf("%s: apply was called on %v although a host refused\nevents %v\n%s", why, applied, run.Events, run.Output)
	}
	if confirmed := run.calls("confirm"); len(confirmed) != 0 {
		t.Fatalf("%s: confirm was called on %v\n%s", why, confirmed, run.Output)
	}
}

func TestRegression_HostFirewallChecksEveryHostBeforeChangingTheFirst(t *testing.T) {
	t.Parallel()
	run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: hfwPreflightFleet(t)})
	if run.Failed {
		t.Fatalf("a fleet that is fine failed\n%s", run.Output)
	}
	if got, want := run.calls("apply"), []string{"n1-hub", "n2-a", "n3-b", "n4-c"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("apply order = %v, want %v (one host at a time, in inventory order)\n%s", got, want, run.Output)
	}
	if got, want := run.calls("confirm"), []string{"n1-hub", "n2-a", "n3-b", "n4-c"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("confirm order = %v, want %v", got, want)
	}
	// Every host was planned by the first play before the first host was changed.
	firstApply := slices.IndexFunc(run.Events, func(event string) bool { return strings.HasPrefix(event, "apply ") })
	planned := map[string]bool{}
	for _, event := range run.Events[:firstApply] {
		if host, ok := strings.CutPrefix(event, "plan "); ok {
			planned[host] = true
		}
	}
	for _, host := range []string{"n1-hub", "n2-a", "n3-b", "n4-c"} {
		if !planned[host] {
			t.Errorf("%s was not planned before the first apply: %v", host, run.Events[:firstApply+1])
		}
	}
}

func TestRegression_HostFirewallLaterHostRefusalAppliesNothing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		fleet        func(*testing.T) map[string]any
		noManagement string
		want         string
	}{
		"a later host serves a port that is not a port": {
			fleet: func(t *testing.T) map[string]any {
				return hfwPreflightFleet(t, func(hosts map[string]map[string]any, groups map[string][]string) {
					groups["log-server"] = []string{"n1-hub", "n3-b"}
					hosts["n3-b"]["siem_receiver_tcp_port"] = 70000
				})
			},
			want: "70000",
		},
		"a later host's clients have an unusable source address": {
			fleet: func(t *testing.T) map[string]any {
				return hfwPreflightFleet(t, func(hosts map[string]map[string]any, _ map[string][]string) {
					hosts["n4-c"]["host_firewall_source_address"] = "db.example.net"
				})
			},
			want: "host n4-c has no usable source address",
		},
		"a later host's policy would lock its SSH session out": {
			fleet:        func(t *testing.T) map[string]any { return hfwPreflightFleet(t) },
			noManagement: "n3-b",
			want:         "no rule explicitly allows the management SSH session",
		},
		"a later host names a policy file that does not exist": {
			fleet: func(t *testing.T) map[string]any {
				return hfwPreflightFleet(t, func(hosts map[string]map[string]any, _ map[string][]string) {
					hosts["n3-b"]["host_firewall_policy_file"] = "/nonexistent/host-firewall-policy.yml"
				})
			},
			want: "does not exist",
		},
		"a later host has no policy file at all": {
			fleet: func(t *testing.T) map[string]any {
				return hfwPreflightFleet(t, func(hosts map[string]map[string]any, _ map[string][]string) {
					hosts["n3-b"]["host_firewall_policy_file"] = ""
				})
			},
			want: "host_firewall_policy_file",
		},
		"a later host cannot be reached": {
			fleet: func(t *testing.T) map[string]any {
				return hfwPreflightFleet(t, func(hosts map[string]map[string]any, _ map[string][]string) {
					hosts["n3-b"]["ansible_connection"] = "ssh"
					hosts["n3-b"]["ansible_host"] = "127.0.0.1"
					hosts["n3-b"]["ansible_port"] = 1
					hosts["n3-b"]["ansible_ssh_common_args"] = "-o ConnectTimeout=2 -o BatchMode=yes"
				})
			},
			want: "UNREACHABLE",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: tc.fleet(t), NoManagement: tc.noManagement})
			requireNoApply(t, run, name)
			if !strings.Contains(run.Output, tc.want) {
				t.Errorf("the failure does not say %q:\n%s", tc.want, run.Output)
			}
		})
	}
}

// The first host refusing is the same: nothing is applied on the hosts after it either.
func TestRegression_HostFirewallFirstHostRefusalAppliesNothing(t *testing.T) {
	t.Parallel()
	run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: hfwPreflightFleet(t), NoManagement: "n1-hub"})
	requireNoApply(t, run, "the first host would lock its SSH session out")
}

// --limit picks the hosts that are checked and changed; it does not shrink what the allows are
// derived from, and a host outside it is neither checked nor changed.
func TestRegression_HostFirewallLimitChecksAndChangesOnlyItsHosts(t *testing.T) {
	t.Parallel()
	badPortOnB := func(t *testing.T) map[string]any {
		return hfwPreflightFleet(t, func(hosts map[string]map[string]any, groups map[string][]string) {
			groups["log-server"] = []string{"n1-hub", "n3-b"}
			hosts["n3-b"]["siem_receiver_tcp_port"] = 70000
		})
	}
	t.Run("a refusing host outside --limit is not checked and not changed", func(t *testing.T) {
		t.Parallel()
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: badPortOnB(t), Args: []string{"--limit", "n1-hub,n2-a,n4-c"}})
		if run.Failed {
			t.Fatalf("--limit n1-hub,n2-a,n4-c failed on a host outside the limit\n%s", run.Output)
		}
		if got, want := run.calls("apply"), []string{"n1-hub", "n2-a", "n4-c"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("apply = %v, want %v\n%s", got, want, run.Output)
		}
		if slices.Contains(run.calls("plan"), "n3-b") {
			t.Errorf("n3-b is outside --limit but was planned: %v", run.Events)
		}
	})
	t.Run("--limit does not shrink the data the allows come from", func(t *testing.T) {
		t.Parallel()
		// n4-c (outside --limit n3-b) has an unusable address and is a client of n3-b: n3-b still refuses.
		fleet := hfwPreflightFleet(t, func(hosts map[string]map[string]any, _ map[string][]string) {
			hosts["n4-c"]["host_firewall_source_address"] = "db.example.net"
		})
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: fleet, Args: []string{"--limit", "n3-b"}})
		requireNoApply(t, run, "--limit n3-b with a client of n3-b that has no usable address")
		if !strings.Contains(run.Output, "host n4-c has no usable source address") {
			t.Errorf("the refusal does not name host n4-c:\n%s", run.Output)
		}
	})
	t.Run("the host that refuses is the limit: nothing else is changed", func(t *testing.T) {
		t.Parallel()
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: badPortOnB(t), Args: []string{"--limit", "n3-b"}})
		requireNoApply(t, run, "--limit n3-b with a bad port")
	})
}

// --check previews: it plans every host (so a refusal shows up in a preview too) and applies
// nothing.
func TestRegression_HostFirewallCheckModeAppliesNothing(t *testing.T) {
	t.Parallel()
	t.Run("a fleet that is fine", func(t *testing.T) {
		t.Parallel()
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: hfwPreflightFleet(t), Args: []string{"--check"}})
		if run.Failed {
			t.Fatalf("--check failed\n%s", run.Output)
		}
		if got := run.calls("apply"); len(got) != 0 {
			t.Fatalf("--check applied on %v", got)
		}
		for _, host := range []string{"n1-hub", "n2-a", "n3-b", "n4-c"} {
			if !slices.Contains(run.calls("plan"), host) {
				t.Errorf("--check did not plan %s: %v", host, run.Events)
			}
		}
	})
	t.Run("a later host refuses", func(t *testing.T) {
		t.Parallel()
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: hfwPreflightFleet(t), NoManagement: "n3-b", Args: []string{"--check"}})
		requireNoApply(t, run, "--check with a later host that would lock its SSH session out")
	})
}

// The second play asks again whether every host passed: with any_errors_fatal gone from the
// first play a refusing host no longer stops the run, and that gate is all that keeps the
// earlier hosts from being changed. With the gate gone as well the earlier hosts ARE changed,
// which is what this test needs to be able to tell apart.
func TestRegression_HostFirewallSecondPlayChecksAgainThatEveryHostPassed(t *testing.T) {
	t.Parallel()
	fleet := func(t *testing.T) map[string]any { return hfwPreflightFleet(t) }
	t.Run("the gate holds when the first play does not stop the run", func(t *testing.T) {
		t.Parallel()
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: fleet(t), NoManagement: "n3-b", NoAnyErrorsFatal: true})
		requireNoApply(t, run, "no any_errors_fatal, the gate of the second play")
		if !strings.Contains(run.Output, "not every targeted host passed the read-only checks") {
			t.Errorf("the second play's gate did not fire:\n%s", run.Output)
		}
	})
	t.Run("any_errors_fatal alone is enough: the first play stops the run before the gate is reached", func(t *testing.T) {
		t.Parallel()
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: fleet(t), NoManagement: "n3-b", NoRecheck: true})
		requireNoApply(t, run, "any_errors_fatal without the second play's gate")
	})
	t.Run("without the gate the earlier hosts are changed", func(t *testing.T) {
		t.Parallel()
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: fleet(t), NoManagement: "n3-b", NoAnyErrorsFatal: true, NoRecheck: true})
		if applied := run.calls("apply"); !slices.Contains(applied, "n1-hub") {
			t.Fatalf("the control did not apply on hub: %v\n%s", run.Events, run.Output)
		}
	})
}

// A host that cannot be reached in the first play is not a failed task: without any_errors_fatal
// it only drops out of the play, and the hosts that could be reached pass. The second play's gate
// is linear (the host's own fact and two list lengths) and must still see that a targeted host did
// not pass, whichever host it is.
func TestRegression_HostFirewallSecondPlayGateSeesAnUnreachableHost(t *testing.T) {
	t.Parallel()
	unreachable := func(host string) map[string]any {
		return hfwPreflightFleet(t, func(hosts map[string]map[string]any, _ map[string][]string) {
			// The address other hosts reach it from stays what it was (it wins over ansible_host), so the
			// derived allows are unchanged and the only thing wrong with the host is that it cannot be reached.
			hosts[host]["host_firewall_source_address"] = hosts[host]["ansible_host"]
			hosts[host]["ansible_connection"] = "ssh"
			hosts[host]["ansible_host"] = "127.0.0.1"
			hosts[host]["ansible_port"] = 1
			hosts[host]["ansible_ssh_common_args"] = "-o ConnectTimeout=2 -o BatchMode=yes"
		})
	}
	for _, host := range []string{"n1-hub", "n3-b", "n4-c"} {
		t.Run(host+" cannot be reached and the first play does not stop the run", func(t *testing.T) {
			t.Parallel()
			run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: unreachable(host), NoAnyErrorsFatal: true})
			requireNoApply(t, run, host+" unreachable, no any_errors_fatal")
			if !strings.Contains(run.Output, "not every targeted host passed the read-only checks") {
				t.Errorf("the second play's gate did not fire:\n%s", run.Output)
			}
		})
	}
	t.Run("without the gate the reachable hosts are changed", func(t *testing.T) {
		t.Parallel()
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: unreachable("n3-b"), NoAnyErrorsFatal: true, NoRecheck: true})
		if applied := run.calls("apply"); !slices.Contains(applied, "n1-hub") {
			t.Fatalf("the control did not apply on hub: %v\n%s", run.Events, run.Output)
		}
	})
	t.Run("a host without the record of the first play is not changed", func(t *testing.T) {
		t.Parallel()
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: hfwPreflightFleet(t), NoRecord: true})
		requireNoApply(t, run, "no host recorded that it passed")
		if !strings.Contains(run.Output, "not every targeted host passed the read-only checks") {
			t.Errorf("the second play's gate did not fire:\n%s", run.Output)
		}
	})
	t.Run("--limit leaves an unreachable host outside it out of the gate", func(t *testing.T) {
		t.Parallel()
		run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: unreachable("n3-b"), NoAnyErrorsFatal: true,
			Args: []string{"--limit", "n1-hub,n2-a,n4-c"}})
		if run.Failed {
			t.Fatalf("the unreachable host is outside --limit but the run failed\n%s", run.Output)
		}
		if got, want := run.calls("apply"), []string{"n1-hub", "n2-a", "n4-c"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("apply = %v, want %v\n%s", got, want, run.Output)
		}
	})
}

// Issue #660 criterion 6: an endpoint people and components both connect to, that only the
// derived allows open, is said in the preview in words that cannot be read as "nobody can reach
// it", and it never fails or stops the run.
func TestRegression_HostFirewallPreviewSaysWhichEndpointsOnlyComponentsReach(t *testing.T) {
	t.Parallel()
	fleet := func(t *testing.T) map[string]any {
		return hfwPreflightFleet(t, func(_ map[string]map[string]any, groups map[string][]string) {
			groups["keycloak"] = []string{"n1-hub"}    // oidc: peers-and-users
			groups["linux-servers"] = []string{"n2-a"} // the component that connects to it
			groups["dashboard"] = []string{"n3-b"}     // grafana: users only
			groups["thanos-query"] = []string{"n4-c"}  // query: peers-and-users with a consumer (dashboard)
		})
	}
	for name, args := range map[string][]string{"a real run": nil, "--check": {"--check"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: fleet(t), Args: args})
			if run.Failed {
				t.Fatalf("a note or a warning failed the run\n%s", run.Output)
			}
			if args == nil && len(run.calls("apply")) != 4 {
				t.Fatalf("the run did not change every host: %v", run.Events)
			}
			for _, want := range []string{
				"auto-keycloak.oidc (tcp/8080): only components can reach it",
				"no operator rule allows users",
			} {
				if !strings.Contains(run.Output, want) {
					t.Errorf("the report does not say %q:\n%s", want, run.Output)
				}
			}
			// The users-only endpoint is the other kind: nobody can reach it, a warning.
			if !strings.Contains(run.Output, "auto-dashboard.grafana (tcp/3000) is for users, but no rule in the policy allows it") {
				t.Errorf("the users-only endpoint is not warned about:\n%s", run.Output)
			}
		})
	}
}

// G-op (kjelly/pilot#660, merge-gate round 3, P2-A2): the Gateway -> transport target SSH
// connection is operator policy, not derived: the transport target's sshd decides whether it is
// reachable from the gateway only through the operator's own scope (FreeIPA hostgroups), which the
// inventory does not carry. The preview of the target says which rule is missing, and goes quiet
// once the policy has a rule that allows the gateway; nothing is derived either way, and it never
// fails or stops the run.
func TestRegression_HostFirewallPreviewNamesTheOperatorRuleTheGatewayNeeds(t *testing.T) {
	t.Parallel()
	const flow = "auto-pilot-access-target-policy.ssh (tcp/22): pilot-access-gateway host n2-a (10.0.1.10) connects to this host"
	fleet := func(t *testing.T, policy string) map[string]any {
		inv := hfwPreflightFleet(t, func(_ map[string]map[string]any, groups map[string][]string) {
			groups["pilot-access-gateway"] = []string{"n2-a"}
			groups["pilot-access-target-policy"] = []string{"n1-hub"}
		})
		if policy != "" {
			path := filepath.Join(t.TempDir(), "policy.yml")
			if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
				t.Fatal(err)
			}
			inv["all"].(map[string]any)["children"].(map[string]any)["host-firewall"].(map[string]any)["vars"] = map[string]any{"host_firewall_policy_file": path}
		}
		return inv
	}
	policyWith := func(extra string) string {
		return hfwPolicyBody + extra
	}
	for _, tc := range []struct {
		name       string
		policy     string
		wantsAlert bool
	}{
		{"only the management rule: the preview names the missing rule", "", true},
		{"a rule for the gateway's address closes it", policyWith("  - {id: gw, from: [gw], to: [any], services: [ssh]}\n"), false},
		{"a rule for another address does not", policyWith("  - {id: gw, from: [gw], to: [any], services: [ssh]}\n"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := tc.policy
			if policy != "" {
				address := "10.0.1.10"
				if tc.wantsAlert {
					address = "10.0.1.77"
				}
				policy = strings.Replace(policy, "endpoints:\n", "endpoints:\n  gw: {hosts: ["+address+"]}\n", 1)
			}
			run := runHostFirewallPlaybook(t, hfwPlaybookOpts{Inventory: fleet(t, policy)})
			if run.Failed {
				t.Fatalf("an operator-policy note failed the run\n%s", run.Output)
			}
			if got := strings.Contains(run.Output, flow); got != tc.wantsAlert {
				t.Errorf("the preview names the gateway rule = %v, want %v\n%s", got, tc.wantsAlert, run.Output)
			}
			if tc.wantsAlert && !strings.Contains(run.Output, "no rule in the policy allows 10.0.1.10 on tcp/22") {
				t.Errorf("the warning does not say which rule is missing:\n%s", run.Output)
			}
		})
	}
}
