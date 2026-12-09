package spec

import (
	"bytes"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// The external-device syslog receiver (docs/verification/log-server.md
// C14-C17, docs/superpowers/specs/2026-12-04-log-server-external-syslog-spec.md)
// is tested from two sides: the production drop-in, rendered by Ansible, runs
// in a real rsyslogd and the file system says where every message landed; and
// the check helper that the apply and the spec rows share runs against
// rendered drop-ins and a fake `ss`.

const (
	logServerNetworkRenderTask = "Step 3b: Render 20-pilot-network-receiver.conf (external-device syslog, networkReceiver ruleset)"
	logServerNetworkHelper     = "../../playbooks/files/pilot-log-server-network-check"
)

// networkSettings are the validated facts Step 3b renders from.
type networkSettings struct {
	bind    string
	tcpPort int // 0 = TCP off
	udpPort int // 0 = UDP off
	senders []string
}

// renderNetworkConf renders the production Step 3b through Ansible and
// returns the drop-in text. root is the siem_log_root of the render.
func renderNetworkConf(t *testing.T, root string, s networkSettings) string {
	t.Helper()
	ctl := t.TempDir()
	task := findNamedTask(t, loadFirstPlay(t, "log-server-apply.yml"), logServerNetworkRenderTask)
	args := task["ansible.builtin.copy"].(map[string]any)
	rendered := filepath.Join(ctl, "rendered.conf")
	args["dest"] = rendered
	for _, k := range []string{"owner", "group", "backup"} {
		delete(args, k)
	}
	senders := make([]any, 0, len(s.senders))
	for _, sender := range s.senders {
		senders = append(senders, sender)
	}
	vars := map[string]any{
		"siem_network_on":            true,
		"siem_network_tcp_on":        s.tcpPort != 0,
		"siem_network_udp_on":        s.udpPort != 0,
		"siem_network_tcp_port_n":    s.tcpPort,
		"siem_network_udp_port_n":    s.udpPort,
		"siem_network_bind":          s.bind,
		"siem_network_senders":       senders,
		"siem_log_root":              root,
		"siem_network_conf":          rendered,
		"siem_receiver_relp_enabled": false,
	}
	body, err := yaml.Marshal([]any{map[string]any{"hosts": "all", "gather_facts": false, "vars": vars, "tasks": []any{task}}})
	if err != nil {
		t.Fatal(err)
	}
	play := filepath.Join(ctl, "render.yml")
	if err := os.WriteFile(play, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(ctl, "ansible.cfg")
	if err := os.WriteFile(cfg, []byte("[defaults]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ansible-playbook", "-i", "localhost,", "-c", "local", play)
	cmd.Env = append(os.Environ(), "ANSIBLE_CONFIG="+cfg, "ANSIBLE_LOCAL_TEMP="+ctl)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("render the production external receiver drop-in: %v\n%s", err, out)
	}
	text, err := os.ReadFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// freePort returns a TCP and a UDP port that are free on 127.0.0.1.
func freePorts(t *testing.T) (int, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	return ln.Addr().(*net.TCPAddr).Port, pc.LocalAddr().(*net.UDPAddr).Port
}

// networkHarness is a real rsyslogd running the production external receiver
// drop-in under the current user. The landing root is nested so that
// anything the receiver could write above it stays inside base.
type networkHarness struct {
	base, root, conf string
	tcpPort, udpPort int
	bind             string
}

// startNetworkReceiver renders the drop-in with the given senders, lets
// mutate change the text, and starts rsyslogd on it. Both transports are on.
func startNetworkReceiver(t *testing.T, senders []string, mutate func(string) string) *networkHarness {
	t.Helper()
	base := t.TempDir()
	h := &networkHarness{base: base, root: filepath.Join(base, "jail", "m", "siem"), bind: "127.0.0.1"}
	h.tcpPort, h.udpPort = freePorts(t)
	if err := os.MkdirAll(h.root, 0o755); err != nil {
		t.Fatal(err)
	}
	ctl := filepath.Join(base, "ctl")
	if err := os.MkdirAll(ctl, 0o755); err != nil {
		t.Fatal(err)
	}
	text := renderNetworkConf(t, h.root, networkSettings{bind: h.bind, tcpPort: h.tcpPort, udpPort: h.udpPort, senders: senders})
	if mutate != nil {
		text = mutate(text)
	}
	// 10-siem-receiver.conf loads imtcp in production; rsyslogd also needs a
	// work directory it can write.
	conf := "global(workDirectory=\"" + ctl + "\")\nmodule(load=\"imtcp\")\n" + text
	h.conf = filepath.Join(ctl, "receiver.conf")
	if err := os.WriteFile(h.conf, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}

	bin, err := exec.LookPath("rsyslogd")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	daemon := filepath.Join(ctl, "rsyslogd")
	if err := os.WriteFile(daemon, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(daemon, "-N1", "-f", h.conf).CombinedOutput(); err != nil {
		t.Fatalf("rsyslogd -N1 rejects the rendered external receiver drop-in: %v\n%s", err, out)
	}
	logFile, err := os.Create(filepath.Join(ctl, "rsyslogd.stderr"))
	if err != nil {
		t.Fatal(err)
	}
	d := exec.Command(daemon, "-n", "-i", filepath.Join(ctl, "rsyslogd.pid"), "-f", h.conf)
	d.Stdout, d.Stderr = logFile, logFile
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = d.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = d.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = d.Process.Kill()
			<-exited
		}
		_ = logFile.Close()
	})
	deadline := time.Now().Add(15 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(h.bind, fmt.Sprint(h.tcpPort)), time.Second)
		if err == nil {
			_ = c.Close()
			return h
		}
		select {
		case <-exited:
			stderr, _ := os.ReadFile(logFile.Name())
			t.Fatalf("rsyslogd exited before listening:\n%s", stderr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("rsyslogd never listened on %s:%d", h.bind, h.tcpPort)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// sendTCP writes payload from the loopback address source on one connection.
func (h *networkHarness) sendTCP(t *testing.T, source, payload string) {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}, Timeout: 5 * time.Second}
	c, err := d.Dial("tcp", net.JoinHostPort(h.bind, fmt.Sprint(h.tcpPort)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// sendUDP writes one datagram from the loopback address source.
func (h *networkHarness) sendUDP(t *testing.T, source, payload string) {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(source)}, Timeout: 5 * time.Second}
	c, err := d.Dial("udp", net.JoinHostPort(h.bind, fmt.Sprint(h.udpPort)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// files lists every file under base except the control directory, relative to
// the landing root, with its lines.
func (h *networkHarness) files(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	err := filepath.WalkDir(h.base, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == filepath.Join(h.base, "ctl") {
				return filepath.SkipDir
			}
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(h.root, path)
		if err != nil {
			return err
		}
		var lines []string
		for _, line := range bytes.Split(raw, []byte("\n")) {
			if len(line) > 0 {
				lines = append(lines, string(line))
			}
		}
		out[rel] = lines
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// waitFor polls until every needle is in some landed line and returns the
// file (relative to the root) that holds each.
func (h *networkHarness) waitFor(t *testing.T, needles ...string) map[string]string {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		found := map[string]string{}
		for rel, lines := range h.files(t) {
			for _, line := range lines {
				for _, n := range needles {
					if strings.Contains(line, n) {
						found[n] = rel
					}
				}
			}
		}
		if len(found) == len(needles) {
			return found
		}
		if time.Now().After(deadline) {
			var files []string
			for rel := range h.files(t) {
				files = append(files, rel)
			}
			sort.Strings(files)
			t.Fatalf("messages never landed: want %v, found %v; files %v", needles, found, files)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// settle gives rsyslogd time to process what was sent before it, by sending a
// message from an allowed source and waiting for it.
func (h *networkHarness) settle(t *testing.T, allowed string) {
	t.Helper()
	marker := fmt.Sprintf("settle-%d-END", time.Now().UnixNano())
	h.sendTCP(t, allowed, "<14>1 - hostx app - - - "+marker+"\n")
	h.waitFor(t, marker)
	time.Sleep(500 * time.Millisecond)
}

// dropAllowlist removes the allowlist comparison from the rendered ruleset,
// which is the defect the sender tests must be able to see.
func dropAllowlist(t *testing.T) func(string) string {
	return func(text string) string {
		start := strings.Index(text, "    if (")
		end := strings.Index(text, "stop\n    }\n")
		if start < 0 || end < 0 || end < start {
			t.Fatalf("the rendered ruleset has no allowlist comparison to remove:\n%s", text)
		}
		return text[:start] + text[end+len("stop\n    }\n"):]
	}
}

// TestRegression_LogServerNetworkReceiverAcceptsOnlyAllowedSenders sends to a
// real rsyslogd running the production drop-in. A sender in the allowlist
// lands in net-<its address>/network.log over TCP and UDP; a sender that is
// not leaves nothing anywhere. The same frames against a drop-in with the
// allowlist removed must land, which proves the oracle sees the defect.
func TestRegression_LogServerNetworkReceiverAcceptsOnlyAllowedSenders(t *testing.T) {
	requireSiemReceiverTools(t)
	const allowed, denied = "127.0.0.2", "127.0.0.3"
	send := func(h *networkHarness, tag string) (string, string, string, string) {
		okTCP, okUDP := tag+"-ok-tcp-END", tag+"-ok-udp-END"
		badTCP, badUDP := tag+"-bad-tcp-END", tag+"-bad-udp-END"
		h.sendTCP(t, denied, "<14>1 - hostx app - - - "+badTCP+"\n")
		h.sendUDP(t, denied, "<14>1 - hostx app - - - "+badUDP)
		h.sendTCP(t, allowed, "<14>1 - hostx app - - - "+okTCP+"\n")
		h.sendUDP(t, allowed, "<14>1 - hostx app - - - "+okUDP)
		return okTCP, okUDP, badTCP, badUDP
	}

	t.Run("production drop-in", func(t *testing.T) {
		t.Parallel()
		h := startNetworkReceiver(t, []string{allowed}, nil)
		okTCP, okUDP, badTCP, badUDP := send(h, "prod")
		got := h.waitFor(t, okTCP, okUDP)
		for _, n := range []string{okTCP, okUDP} {
			if got[n] != "net-127.0.0.2/network.log" {
				t.Errorf("%s landed in %q, want net-127.0.0.2/network.log", n, got[n])
			}
		}
		// Device logs are not world-readable: the directory is 0750 and the file
		// 0640, whatever the host's umask or global create mode says.
		for path, want := range map[string]os.FileMode{
			filepath.Join(h.root, "net-127.0.0.2"):                0o750,
			filepath.Join(h.root, "net-127.0.0.2", "network.log"): 0o640,
		} {
			st, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := st.Mode().Perm(); got != want {
				t.Errorf("%s mode = %o, want %o", path, got, want)
			}
		}
		h.settle(t, allowed)
		for rel, lines := range h.files(t) {
			if strings.HasPrefix(rel, "net-127.0.0.3") {
				t.Errorf("a sender outside the allowlist created %s", rel)
			}
			for _, line := range lines {
				if strings.Contains(line, badTCP) || strings.Contains(line, badUDP) {
					t.Errorf("a message of a sender outside the allowlist landed in %s: %s", rel, line)
				}
			}
		}
	})

	t.Run("without the allowlist the same frames land", func(t *testing.T) {
		t.Parallel()
		h := startNetworkReceiver(t, []string{allowed}, dropAllowlist(t))
		okTCP, okUDP, badTCP, badUDP := send(h, "open")
		got := h.waitFor(t, okTCP, okUDP, badTCP, badUDP)
		if got[badTCP] != "net-127.0.0.3/network.log" || got[badUDP] != "net-127.0.0.3/network.log" {
			t.Errorf("the denied sender's frames landed in %q and %q, want net-127.0.0.3/network.log", got[badTCP], got[badUDP])
		}
	})
}

// TestRegression_LogServerNetworkReceiverTrustsOnlyTheSourceAddress sends
// from an allowed address messages that claim to be something else: another
// facility (local6 and authpriv are what the SIEM files are built from), a
// hostname that was an escape in #363, a Wazuh-looking line. Whatever they
// say, they land in the sender's own net-<address> file, and no audit.log,
// auth.log or other host's directory appears.
func TestRegression_LogServerNetworkReceiverTrustsOnlyTheSourceAddress(t *testing.T) {
	requireSiemReceiverTools(t)
	h := startNetworkReceiver(t, []string{"127.0.0.2"}, nil)
	frames := []struct{ frame, needle string }{
		{"<182>1 - .. pilot-t - - - local6-END\n", "local6-END"},
		{"<86>1 - ../../log pilot-t - - - authpriv-END\n", "authpriv-END"},
		{"<14>1 - a/../../x pilot-t - - - traverse-END\n", "traverse-END"},
		{"<14>1 - - - - - - dash-END\n", "dash-END"},
		{"<182>Jan  2 03:07:11 .. pilot-t: bare3164-END\n", "bare3164-END"},
		{"<14>1 - wazuh-manager wazuh - - - wazuh-alerts.log-END\n", "wazuh-alerts.log-END"},
		{"<13>not a syslog frame at all - nonstandard-END\n", "nonstandard-END"},
	}
	var needles []string
	for _, f := range frames {
		h.sendTCP(t, "127.0.0.2", f.frame)
		needles = append(needles, f.needle)
	}
	got := h.waitFor(t, needles...)
	for n, rel := range got {
		if rel != "net-127.0.0.2/network.log" {
			t.Errorf("%s landed in %q, want net-127.0.0.2/network.log", n, rel)
		}
	}
	h.settle(t, "127.0.0.2")
	for rel := range h.files(t) {
		if rel != "net-127.0.0.2/network.log" {
			t.Errorf("unexpected file %s: a received message may only create net-127.0.0.2/network.log", rel)
		}
	}
}

// TestRegression_LogServerNetworkReceiverKeepsOneLinePerMessage: the landed
// file holds one line per message however the sender framed it (newline,
// octet counting) and whatever the message contains.
func TestRegression_LogServerNetworkReceiverKeepsOneLinePerMessage(t *testing.T) {
	requireSiemReceiverTools(t)
	h := startNetworkReceiver(t, []string{"127.0.0.2"}, nil)
	octet := func(msg string) string { return fmt.Sprintf("%d %s", len(msg), msg) }
	// Two messages on one connection, one octet-counted message that holds a
	// line feed and a tab, and a message with a control character.
	h.sendTCP(t, "127.0.0.2", "<14>1 - h a - - - lf-one-END\n<14>1 - h a - - - lf-two-END\n")
	h.sendTCP(t, "127.0.0.2", octet("<14>1 - h a - - - octet-first\nsecond\tpart-END"))
	h.sendTCP(t, "127.0.0.2", "<14>1 - h a - - - ctrl\x01\x1b[31mred-END\n")
	got := h.waitFor(t, "lf-one-END", "lf-two-END", "part-END", "red-END")
	h.settle(t, "127.0.0.2")
	lines := h.files(t)[got["lf-one-END"]]
	var own []string
	for _, l := range lines {
		if !strings.Contains(l, "settle-") {
			own = append(own, l)
		}
	}
	if len(own) != 4 {
		t.Errorf("4 messages must be 4 lines, got %d:\n%s", len(own), strings.Join(own, "\n"))
	}
	for _, l := range own {
		if strings.ContainsAny(l, "\x01\x1b") {
			t.Errorf("a control character reached the landed file: %q", l)
		}
	}
}
