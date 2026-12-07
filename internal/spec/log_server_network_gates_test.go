package spec

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// netGateBase is a valid external receiver configuration on a host whose
// addresses are 10.9.0.5 and 127.0.0.1.
func netGateBase(state string) map[string]any {
	return map[string]any{
		"siem_network_syslog_enabled":         true,
		"siem_network_syslog_tcp_enabled":     true,
		"siem_network_syslog_udp_enabled":     false,
		"siem_network_syslog_tcp_port":        5514,
		"siem_network_syslog_udp_port":        5514,
		"siem_network_syslog_bind_address":    "10.9.0.5",
		"siem_network_syslog_allowed_senders": []any{"10.9.0.21", "10.9.0.20", "10.9.0.20"},
		"siem_receiver_relp_enabled":          false,
		"siem_receiver_tcp_port":              "514",
		"siem_network_state_file":             state,
		"ansible_os_family":                   "Debian",
	}
}

// runNetworkGates runs the pre-task gates of the external receiver (the
// tasks of tasks/log-server-network-inputs.yml) through Ansible and returns
// the facts they set, or the failing task and its message.
func runNetworkGates(t *testing.T, vars map[string]any) (map[string]any, string) {
	t.Helper()
	raw, err := os.ReadFile("../../playbooks/apply/tasks/log-server-network-inputs.yml")
	if err != nil {
		t.Fatal(err)
	}
	var gates []any
	if err := yaml.Unmarshal(raw, &gates); err != nil {
		t.Fatal(err)
	}
	tasks := []any{map[string]any{
		"name": "the host's addresses",
		"ansible.builtin.set_fact": map[string]any{
			"ansible_facts": "{{ ansible_facts | combine({'all_ipv4_addresses': ['10.9.0.5', '127.0.0.1']}) }}",
		},
	}}
	tasks = append(tasks, gates...)
	tasks = append(tasks, showTask([]string{
		"siem_network_on", "siem_network_tcp_on", "siem_network_udp_on", "siem_network_tcp_port_n",
		"siem_network_udp_port_n", "siem_network_bind", "siem_network_senders", "siem_network_recorded_sockets"}))
	return tryInventoryPlay(t, "log-server", vars, tasks, nil)
}

// TestRegression_LogServerNetworkGates runs the gates of the external
// receiver for a valid setting (they must pass and set the facts the drop-in
// renders from) and for each way an operator can get it wrong (each must stop
// the play on the named gate before anything is written). A disabled receiver
// is accepted whatever its other settings say, so that an old receiver can
// always be retired.
func TestRegression_LogServerNetworkGates(t *testing.T) {
	requireSiemReceiverTools(t)
	state := filepath.Join(t.TempDir(), "no-such-state.json")

	t.Run("valid", func(t *testing.T) {
		t.Parallel()
		got, failed := runNetworkGates(t, netGateBase(state))
		if failed != "" {
			t.Fatal(failed)
		}
		want := map[string]any{
			"siem_network_on": true, "siem_network_tcp_on": true, "siem_network_udp_on": false,
			"siem_network_tcp_port_n": float64(5514), "siem_network_udp_port_n": float64(0),
			"siem_network_bind": "10.9.0.5", "siem_network_senders": []any{"10.9.0.20", "10.9.0.21"},
			"siem_network_recorded_sockets": []any{},
		}
		for k, v := range want {
			if fmt.Sprint(got[k]) != fmt.Sprint(v) {
				t.Errorf("%s = %v, want %v", k, got[k], v)
			}
		}
	})

	t.Run("disabled accepts any other setting", func(t *testing.T) {
		t.Parallel()
		vars := netGateBase(state)
		vars["siem_network_syslog_enabled"] = false
		vars["siem_network_syslog_bind_address"] = "not an address"
		vars["siem_network_syslog_allowed_senders"] = "everyone"
		vars["siem_receiver_relp_enabled"] = true
		vars["ansible_os_family"] = "RedHat"
		got, failed := runNetworkGates(t, vars)
		if failed != "" {
			t.Fatal(failed)
		}
		if got["siem_network_on"] != false || got["siem_network_bind"] != "" {
			t.Errorf("a disabled receiver left facts behind: %v", got)
		}
	})

	cases := []struct {
		name string
		set  map[string]any
		gate string
	}{
		{"enabled is a word", map[string]any{"siem_network_syslog_enabled": "yes"}, "Gate: siem_network_syslog_enabled"},
		{"enabled is a number", map[string]any{"siem_network_syslog_enabled": 1}, "Gate: siem_network_syslog_enabled"},
		{"not a Debian host", map[string]any{"ansible_os_family": "RedHat"}, "Gate: the external syslog receiver needs Debian-family"},
		{"RELP is enabled", map[string]any{"siem_receiver_relp_enabled": true}, "Gate: the external syslog receiver is not combined with RELP"},
		{"no transport", map[string]any{"siem_network_syslog_tcp_enabled": false}, "Gate: the external syslog receiver has a transport"},
		{"transport is a word", map[string]any{"siem_network_syslog_udp_enabled": "maybe"}, "Gate: the external syslog receiver has a transport"},
		{"port 0", map[string]any{"siem_network_syslog_tcp_port": 0}, "Gate: external syslog ports"},
		{"port 65536", map[string]any{"siem_network_syslog_tcp_port": 65536}, "Gate: external syslog ports"},
		{"port with a leading zero", map[string]any{"siem_network_syslog_tcp_port": "05514"}, "Gate: external syslog ports"},
		{"port with a fraction", map[string]any{"siem_network_syslog_tcp_port": "5514.0"}, "Gate: external syslog ports"},
		{"negative port", map[string]any{"siem_network_syslog_tcp_port": -1}, "Gate: external syslog ports"},
		{"port is a word", map[string]any{"siem_network_syslog_tcp_port": "syslog"}, "Gate: external syslog ports"},
		{"tcp port is the SIEM port", map[string]any{"siem_network_syslog_tcp_port": 514}, "Gate: external syslog ports"},
		{"udp port out of range", map[string]any{"siem_network_syslog_udp_enabled": true, "siem_network_syslog_udp_port": 70000}, "Gate: external syslog ports"},
		{"bind is empty", map[string]any{"siem_network_syslog_bind_address": ""}, "Gate: external syslog bind address"},
		{"bind is every address", map[string]any{"siem_network_syslog_bind_address": "0.0.0.0"}, "Gate: external syslog bind address"},
		{"bind is loopback", map[string]any{"siem_network_syslog_bind_address": "127.0.0.1"}, "Gate: external syslog bind address"},
		{"bind is multicast", map[string]any{"siem_network_syslog_bind_address": "224.0.0.1"}, "Gate: external syslog bind address"},
		{"bind has a leading zero", map[string]any{"siem_network_syslog_bind_address": "10.9.0.05"}, "Gate: external syslog bind address"},
		{"bind has an octet over 255", map[string]any{"siem_network_syslog_bind_address": "10.9.0.256"}, "Gate: external syslog bind address"},
		{"bind is a name", map[string]any{"siem_network_syslog_bind_address": "syslog.example.com"}, "Gate: external syslog bind address"},
		{"bind is not this host's", map[string]any{"siem_network_syslog_bind_address": "10.9.0.99"}, "Gate: external syslog bind address"},
		{"no senders", map[string]any{"siem_network_syslog_allowed_senders": []any{}}, "Gate: external syslog allowed senders"},
		{"senders is a string", map[string]any{"siem_network_syslog_allowed_senders": "10.9.0.20"}, "Gate: external syslog allowed senders"},
		{"senders is a mapping", map[string]any{"siem_network_syslog_allowed_senders": map[string]any{"10.9.0.20": true}}, "Gate: external syslog allowed senders"},
		{"sender is a CIDR", map[string]any{"siem_network_syslog_allowed_senders": []any{"10.9.0.0/24"}}, "Gate: external syslog allowed senders"},
		{"sender is a name", map[string]any{"siem_network_syslog_allowed_senders": []any{"firewall.example.com"}}, "Gate: external syslog allowed senders"},
		{"sender is a wildcard", map[string]any{"siem_network_syslog_allowed_senders": []any{"*"}}, "Gate: external syslog allowed senders"},
		{"sender is loopback", map[string]any{"siem_network_syslog_allowed_senders": []any{"127.0.0.1"}}, "Gate: external syslog allowed senders"},
		{"sender is multicast", map[string]any{"siem_network_syslog_allowed_senders": []any{"239.1.1.1"}}, "Gate: external syslog allowed senders"},
		{"sender is a number", map[string]any{"siem_network_syslog_allowed_senders": []any{10}}, "Gate: external syslog allowed senders"},
		{"sender has a leading zero", map[string]any{"siem_network_syslog_allowed_senders": []any{"10.9.0.020"}}, "Gate: external syslog allowed senders"},
		{"sender has an octet over 255", map[string]any{"siem_network_syslog_allowed_senders": []any{"10.9.0.300"}}, "Gate: external syslog allowed senders"},
		{"one bad sender among good ones", map[string]any{"siem_network_syslog_allowed_senders": []any{"10.9.0.20", "10.9.0.0/24"}}, "Gate: external syslog allowed senders"},
		{"sender carries a rsyslog quote", map[string]any{"siem_network_syslog_allowed_senders": []any{`10.9.0.20" or "1`}}, "Gate: external syslog allowed senders"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vars := netGateBase(state)
			for k, v := range tc.set {
				vars[k] = v
			}
			_, failed := runNetworkGates(t, vars)
			if failed == "" {
				t.Fatalf("the gates accepted %v", tc.set)
			}
			if !strings.HasPrefix(failed, tc.gate) {
				t.Errorf("stopped at %q, want a failure of %q", failed, tc.gate)
			}
		})
	}

	// A port another process holds, and the receiver's own recorded socket.
	t.Run("a listener that is not the receiver's", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		busy := ln.Addr().(*net.TCPAddr).Port
		vars := netGateBase(state)
		vars["siem_network_syslog_tcp_port"] = busy
		_, failed := runNetworkGates(t, vars)
		if !strings.HasPrefix(failed, "Gate: the external syslog ports are free") {
			t.Errorf("a wildcard listener of another program on the port must stop the play at the port gate, got %q", failed)
		}
		free, _ := freePorts(t)
		vars["siem_network_syslog_tcp_port"] = free
		if _, failed := runNetworkGates(t, vars); failed != "" {
			t.Errorf("a free port was refused: %s", failed)
		}
	})
}

// TestRegression_LogServerNetworkPortsStayOutOfTheGlobalFirewall: the
// best-effort ufw/firewalld steps open the SIEM receiver's port to everyone.
// The external receiver binds one management address and is only for the
// senders in its allowlist, so its ports must never be added there — the
// network path to it is the operator's firewall's job (see the spec §9).
func TestRegression_LogServerNetworkPortsStayOutOfTheGlobalFirewall(t *testing.T) {
	raw, err := os.ReadFile("../../playbooks/apply/log-server-apply.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, step := range []string{"Step 6a: Best-effort firewall opening", "Step 6b: Best-effort firewall opening"} {
		start := strings.Index(text, `- name: "`+step)
		if start < 0 {
			t.Fatalf("%s not found", step)
		}
		rest := text[start+1:]
		end := strings.Index(rest, "\n        - name: ")
		if end < 0 {
			end = len(rest)
		}
		if body := rest[:end]; strings.Contains(body, "siem_network") {
			t.Errorf("%s mentions the external receiver:\n%s", step, body)
		}
	}
	if strings.Contains(text, "ufw allow {{ siem_network") || strings.Contains(text, "firewall-cmd --add-port={{ siem_network") {
		t.Error("the playbook opens an external receiver port in the host firewall")
	}
}
