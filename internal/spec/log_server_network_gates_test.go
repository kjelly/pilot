package spec

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/kjelly/pilot/internal/execfile"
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
		"siem_network_conf":                   "/etc/rsyslog.d/20-pilot-network-receiver.conf",
		"ansible_os_family":                   "Debian",
	}
}

// fakeSSDir writes an `ss` that lists tcp for -Hlntp and udp for -Hlnup, in
// ss's own format, and returns the directory to put first on PATH.
func fakeSSDir(t *testing.T, tcp, udp string) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in\n-Hlntp) cat \"" + filepath.Join(dir, "tcp") + "\" ;;\n-Hlnup) cat \"" +
		filepath.Join(dir, "udp") + "\" ;;\n*) exit 2 ;;\nesac\n"
	for name, content := range map[string]string{"ss": script, "tcp": tcp, "udp": udp} {
		mode := os.FileMode(0o644)
		if name == "ss" {
			mode = 0o755
		}
		if err := execfile.WriteFile(filepath.Join(dir, name), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// writeNetworkState writes an applied-state record that lists sockets, as
// `pilot-log-server-network-check record` would.
func writeNetworkState(t *testing.T, path string, sockets ...map[string]any) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"digest": "x", "sockets": sockets})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// runNetworkGates runs the pre-task gates of the external receiver (the
// tasks of tasks/log-server-network-inputs.yml) through Ansible and returns
// the facts they set, or the failing task and its message. The host's real
// `ss` answers the port gate.
func runNetworkGates(t *testing.T, vars map[string]any) (map[string]any, string) {
	return runNetworkGatesWithSS(t, vars, "")
}

// runNetworkGatesWithSS is runNetworkGates with the `ss` of ssDir (see
// fakeSSDir) first on PATH, so that the port gate sees listeners the test
// chooses, including ones held by a program called rsyslogd.
func runNetworkGatesWithSS(t *testing.T, vars map[string]any, ssDir string) (map[string]any, string) {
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
	play := map[string]any{
		"name": "gates", "hosts": "log-server", "gather_facts": false, "become": false,
		"vars": vars, "tasks": tasks,
	}
	if ssDir != "" {
		play["environment"] = map[string]any{"PATH": ssDir + ":" + os.Getenv("PATH")}
	}
	inv := map[string]any{"all": map[string]any{"children": map[string]any{
		"log-server": map[string]any{"hosts": map[string]any{"localhost": localHostVars()}},
	}}}
	return tryInventoryPlaysIn(t, inv, nil, []map[string]any{play})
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

// TestRegression_LogServerNetworkPortGate drives the port gate of the
// external receiver ("Gate: the external syslog ports are free") with a fake
// `ss`, for both transports. A socket on the receiver's port that is not
// this receiver's own is refused; so is one that rsyslogd holds at exactly the
// bind address when the applied-state record has no entry for it (that is
// what stops a hand-written rsyslog input being silently adopted, and a rerun
// after an apply killed before it recorded); rsyslogd's own recorded socket
// passes, so an idempotent rerun works. Each refusal must say what is true.
func TestRegression_LogServerNetworkPortGate(t *testing.T) {
	requireSiemReceiverTools(t)
	const bind = "10.9.0.5"
	rec := func(proto string) map[string]any {
		return map[string]any{"proto": proto, "address": bind, "port": 5514}
	}
	const (
		foreignMsg    = "A socket this role did not create"
		unrecordedMsg = "applied-state record"
	)
	cases := []struct {
		name       string
		tcp, udp   string
		udpOn      bool
		recorded   []map[string]any // nil = no record file
		wantFail   bool
		wantMsg    []string
		wantNotMsg []string
	}{
		{name: "nothing listens, tcp only", udpOn: false},
		{name: "nothing listens, tcp and udp", udpOn: true},
		{name: "udp port held by another program on a wildcard", udp: udpLine("0.0.0.0:5514", "dnsmasq"), udpOn: true,
			wantFail: true, wantMsg: []string{foreignMsg}, wantNotMsg: []string{unrecordedMsg}},
		{name: "udp port held by another program on a star wildcard", udp: udpLine("*:5514", "dnsmasq"), udpOn: true,
			wantFail: true, wantMsg: []string{foreignMsg}, wantNotMsg: []string{unrecordedMsg}},
		{name: "udp port held by another program on the bind address", udp: udpLine(bind+":5514", "chronyd"), udpOn: true,
			wantFail: true, wantMsg: []string{foreignMsg}, wantNotMsg: []string{unrecordedMsg}},
		{name: "udp port held, udp not wanted", udp: udpLine("0.0.0.0:5514", "dnsmasq"), udpOn: false},
		{name: "another udp port is busy", udp: udpLine(bind+":5999", "dnsmasq"), udpOn: true},
		{name: "the same udp port on another address", udp: udpLine("192.0.2.9:5514", "dnsmasq"), udpOn: true},
		{name: "tcp port held by another program", tcp: tcpLine("0.0.0.0:5514", "docker-proxy"), udpOn: false,
			wantFail: true, wantMsg: []string{foreignMsg}, wantNotMsg: []string{unrecordedMsg}},
		{name: "rsyslogd's own wildcard input on the port is not the receiver's", tcp: tcpLine("0.0.0.0:5514", "rsyslogd"), udpOn: false,
			recorded: []map[string]any{rec("tcp")},
			wantFail: true, wantMsg: []string{foreignMsg}, wantNotMsg: []string{unrecordedMsg}},
		{name: "rerun: rsyslogd holds the recorded tcp socket", tcp: tcpLine(bind+":5514", "rsyslogd"), udpOn: false,
			recorded: []map[string]any{rec("tcp")}},
		{name: "rerun: rsyslogd holds the recorded tcp and udp sockets", tcp: tcpLine(bind+":5514", "rsyslogd"),
			udp: udpLine(bind+":5514", "rsyslogd"), udpOn: true, recorded: []map[string]any{rec("tcp"), rec("udp")}},
		{name: "rsyslogd holds the tcp socket but the record is missing", tcp: tcpLine(bind+":5514", "rsyslogd"), udpOn: false,
			wantFail: true, wantMsg: []string{unrecordedMsg, "interrupted", "20-pilot-network-receiver.conf", "remove", "restart rsyslog"},
			wantNotMsg: []string{"Pick another port", foreignMsg}},
		{name: "rsyslogd holds the tcp socket but the record lists another port", tcp: tcpLine(bind+":5514", "rsyslogd"), udpOn: false,
			recorded:   []map[string]any{{"proto": "tcp", "address": bind, "port": 5516}},
			wantFail:   true,
			wantMsg:    []string{unrecordedMsg, "interrupted"},
			wantNotMsg: []string{"Pick another port", foreignMsg}},
		{name: "rsyslogd holds the udp socket but only tcp is recorded", tcp: tcpLine(bind+":5514", "rsyslogd"),
			udp: udpLine(bind+":5514", "rsyslogd"), udpOn: true, recorded: []map[string]any{rec("tcp")},
			wantFail: true, wantMsg: []string{unrecordedMsg, "interrupted"}, wantNotMsg: []string{"Pick another port", foreignMsg}},
		{name: "rsyslogd holds the udp socket, the record is empty", udp: udpLine(bind+":5514", "rsyslogd"), udpOn: true,
			recorded: []map[string]any{},
			wantFail: true, wantMsg: []string{unrecordedMsg, "interrupted"}, wantNotMsg: []string{"Pick another port", foreignMsg}},
		{name: "another program on tcp and an unrecorded udp socket: both are said", tcp: tcpLine("0.0.0.0:5514", "docker-proxy"),
			udp: udpLine(bind+":5514", "rsyslogd"), udpOn: true,
			wantFail: true, wantMsg: []string{foreignMsg, unrecordedMsg, "interrupted"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			state := filepath.Join(t.TempDir(), "network-syslog-state.json")
			if tc.recorded != nil {
				writeNetworkState(t, state, tc.recorded...)
			}
			vars := netGateBase(state)
			vars["siem_network_syslog_udp_enabled"] = tc.udpOn
			_, failed := runNetworkGatesWithSS(t, vars, fakeSSDir(t, tc.tcp, tc.udp))
			if !tc.wantFail {
				if failed != "" {
					t.Fatalf("the port gate refused a setting it must accept: %s", failed)
				}
				return
			}
			if !strings.HasPrefix(failed, "Gate: the external syslog ports are free") {
				t.Fatalf("stopped at %q, want a refusal of the port gate", failed)
			}
			for _, want := range tc.wantMsg {
				if !strings.Contains(failed, want) {
					t.Errorf("the message does not say %q:\n%s", want, failed)
				}
			}
			for _, not := range tc.wantNotMsg {
				if strings.Contains(failed, not) {
					t.Errorf("the message says %q, which is not what happened:\n%s", not, failed)
				}
			}
		})
	}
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
