package networkcheck

import (
	"bytes"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

func TestResolvedInventoryHosts(t *testing.T) {
	inv, err := ParseInventoryList([]byte(`{
		"_meta": {"hostvars": {"vars-only": {}, "shared": {"ansible_host": "192.0.2.1"}}},
		"all": {"children": ["ungrouped", "web"]},
		"ungrouped": {"hosts": ["plain-host"]},
		"web": {"hosts": ["shared", "plain-host"]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Hosts(); !slices.Equal(got, []string{"plain-host", "shared", "vars-only"}) {
		t.Fatalf("Hosts()=%v, want unique group members and hostvars-only hosts", got)
	}
	if got := (ResolvedInventory{}).Hosts(); len(got) != 0 {
		t.Fatalf("empty inventory hosts=%v", got)
	}
}

func TestParseInventoryListNativeWithoutHostVars(t *testing.T) {
	bin, err := exec.LookPath("ansible-inventory")
	if err != nil {
		t.Skip("ansible-inventory unavailable")
	}
	t.Setenv("ANSIBLE_LOCAL_TEMP", t.TempDir())
	cmd := exec.CommandContext(t.Context(), bin, ansible.InventoryArgs("-i", "plain-host,", "--list")...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("ansible-inventory: %v: %s", err, stderr.String())
	}
	inv, err := ParseInventoryList(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Hosts(); !slices.Equal(got, []string{"plain-host"}) {
		t.Fatalf("native no-vars inventory hosts=%v; stdout=%s; stderr=%s", got, raw, stderr.String())
	}
}

func TestParseInventoryList_ExpandsChildGroupsAndHostVars(t *testing.T) {
	raw := []byte(`{
		"all": {"children": ["freeipa-client", "freeipa-server", "ungrouped"]},
		"freeipa-client": {"hosts": ["dt-port6000"]},
		"freeipa-server": {"hosts": ["freeipa1"]},
		"ungrouped": {},
		"_meta": {"hostvars": {
			"dt-port6000": {"ansible_host": "192.168.110.35"},
			"freeipa1": {"ansible_host": "10.1.58.11", "restic_s3_target_host": ""}
		}}
	}`)

	inv, err := ParseInventoryList(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.GroupHosts["all"]) != 2 {
		t.Fatalf("all group did not expand children: %v", inv.GroupHosts["all"])
	}
	if inv.HostAddr("dt-port6000") != "192.168.110.35" {
		t.Fatalf("HostAddr = %q", inv.HostAddr("dt-port6000"))
	}
	if inv.HostAddr("no-such-host") != "no-such-host" {
		t.Fatalf("HostAddr fallback broken: %q", inv.HostAddr("no-such-host"))
	}
	if _, ok := inv.HostVar("freeipa1", "restic_s3_target_host"); ok {
		t.Fatal("empty-string var must not resolve as set")
	}
	if _, ok := inv.HostVar("freeipa1", "does_not_exist"); ok {
		t.Fatal("unset var must not resolve as set")
	}
}

func TestParseInventoryList_RejectsGroupCycle(t *testing.T) {
	raw := []byte(`{
		"a": {"children": ["b"]},
		"b": {"children": ["a"]}
	}`)
	if _, err := ParseInventoryList(raw); err == nil {
		t.Fatal("group cycle accepted")
	}
}

func TestParseInventoryList_RejectsInvalidJSON(t *testing.T) {
	if _, err := ParseInventoryList([]byte("not json")); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

// GroupOrder keeps Ansible's groups[...] order (own hosts in inventory
// order, then child groups' hosts) while GroupHosts stays sorted, so a
// caller mirroring "the first N tier hosts" sees the order a playbook does.
// The JSON shape is ansible-inventory 2.19.2's --list output for a dns
// group listing zeta, alpha, mid and a child group with beta.
func TestParseInventoryList_GroupOrderFollowsAnsible(t *testing.T) {
	raw := []byte(`{
		"_meta": {"hostvars": {}},
		"all": {"children": ["ungrouped", "dns"]},
		"dns": {"children": ["dnsextra"], "hosts": ["zeta", "alpha", "mid"]},
		"dnsextra": {"hosts": ["beta", "alpha"]}
	}`)
	inv, err := ParseInventoryList(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(inv.OrderedGroupHosts("dns"), ","); got != "zeta,alpha,mid,beta" {
		t.Fatalf("OrderedGroupHosts(dns) = %s, want zeta,alpha,mid,beta", got)
	}
	if got := strings.Join(inv.GroupHosts["dns"], ","); got != "alpha,beta,mid,zeta" {
		t.Fatalf("GroupHosts[dns] = %s, want the sorted list", got)
	}
	legacy := ResolvedInventory{GroupHosts: map[string][]string{"dns": {"a", "b"}}}
	if got := strings.Join(legacy.OrderedGroupHosts("dns"), ","); got != "a,b" {
		t.Fatalf("OrderedGroupHosts without GroupOrder = %s, want the GroupHosts fallback", got)
	}
}

// A value a remote edit session stored as an `!unsafe` literal is printed by
// ansible-inventory as {"__ansible_unsafe": "<text>"}: the address and the variable are
// that text (issue #633), not "no address", which would send a diagnostic to the host's
// name instead of the address it was given.
func TestHostAddrAndHostVarReadAnUnsafeLiteral(t *testing.T) {
	ri := ResolvedInventory{HostVars: map[string]map[string]any{
		"h1": {"ansible_host": map[string]any{"__ansible_unsafe": "192.0.2.7"}, "site": map[string]any{"__ansible_unsafe": "{{ not_evaluated }}"}},
		"h2": {"ansible_host": map[string]any{"__ansible_unsafe": 7}, "other": map[string]any{"x": "y"}},
	}}
	if got := ri.HostAddr("h1"); got != "192.0.2.7" {
		t.Fatalf("HostAddr(h1) = %q, want the literal's text", got)
	}
	if v, ok := ri.HostVar("h1", "site"); !ok || v != "{{ not_evaluated }}" {
		t.Fatalf("HostVar(h1, site) = %q, %v", v, ok)
	}
	if got := ri.HostAddr("h2"); got != "h2" {
		t.Fatalf("a wrapper that does not hold text must not become an address; HostAddr(h2) = %q", got)
	}
	if _, ok := ri.HostVar("h2", "other"); ok {
		t.Fatal("an object that is not an unsafe wrapper must not be read as a string")
	}
}
