package spec

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The playbooks under playbooks/test/ that exercise the external-device
// syslog receiver on real nodes (log-server-network-syslog-chain.yml,
// log-server-network-syslog-lifecycle.yml) are checks, so a check that cannot
// fail is a defect in them. The shell they run says `set -eu`, and a negated
// command (`! ss ... | grep -q ...`) never stops a `set -e` shell: POSIX
// exempts a pipeline that begins with `!` from errexit, so a socket that must
// be gone was never tested (the lifecycle playbook had four of these).

var networkTestPlaybooks = []string{
	"../../playbooks/test/log-server-network-syslog-chain.yml",
	"../../playbooks/test/log-server-network-syslog-lifecycle.yml",
}

var (
	negatedCommandRe  = regexp.MustCompile(`(^|&&|\|\||;)\s*!\s+\S`)
	negatedConditions = regexp.MustCompile(`^\s*(if|elif|while|until)\s`)
)

// negatedCheckLines returns the lines of a shell script (or of a YAML file
// holding one) that run a negated command as a statement. A negation in the
// condition of an if or while is evaluated, so it is not one.
func negatedCheckLines(text string) []string {
	var found []string
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || negatedConditions.MatchString(line) {
			continue
		}
		if negatedCommandRe.MatchString(line) {
			found = append(found, trimmed)
		}
	}
	return found
}

// TestNegatedCheckLinesFire gives the detection both a script that must be
// flagged and ones that must not (§5.12).
func TestNegatedCheckLinesFire(t *testing.T) {
	t.Parallel()
	flagged := map[string]string{
		"a negated pipeline":           "set -eu\n  ! ss -Hlntp | grep -qE '5514 '\n",
		"a negated command":            "set -eu\n  ! ls -d /srv/siem/net-1.2.3.4 2>/dev/null\n",
		"a negation after &&":          "set -eu\n  true && ! grep -q x file\n",
		"a negation after a semicolon": "set -eu\n  echo a; ! grep -q x file\n",
		"the original lifecycle check": "          ! ss -Hlnup | grep -qE '[:.]5514 .*\"rsyslogd\"'\n",
	}
	for name, text := range flagged {
		if len(negatedCheckLines(text)) == 0 {
			t.Errorf("%s was not flagged:\n%s", name, text)
		}
	}
	clean := map[string]string{
		"an explicit if":              "if ss -Hlnup | grep -qE '5514 '; then\n  exit 1\nfi\n",
		"a negated condition":         "if ! grep -q x file; then\n  exit 1\nfi\n",
		"a negated while":             "while ! test -e f; do sleep 1; done\n",
		"test with a negation":        "test ! -e /etc/rsyslog.d/20-pilot-network-receiver.conf\n",
		"a bracket test":              "[ ! -f \"$file\" ] && exit 1\n",
		"a comment":                   "# ! ss | grep -q x never fails\n",
		"an exclamation in a message": "echo \"gone!\" >&2\n",
	}
	for name, text := range clean {
		if got := negatedCheckLines(text); len(got) != 0 {
			t.Errorf("%s was flagged: %v", name, got)
		}
	}
}

// TestRegression_LogServerNetworkTestPlaybooksHaveNoNegatedChecks keeps the
// test playbooks of the external receiver free of negated statements.
func TestRegression_LogServerNetworkTestPlaybooksHaveNoNegatedChecks(t *testing.T) {
	t.Parallel()
	for _, path := range networkTestPlaybooks {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range negatedCheckLines(string(raw)) {
			t.Errorf("%s runs a negated command that set -e does not stop on: %s (use `if ...; then exit 1; fi`)", filepath.Base(path), line)
		}
	}
}

// TestRegression_LogServerNetworkLifecycleChecksCanFail runs the "Check state"
// tasks of the lifecycle playbook, as written, through Ansible against a fake
// `ss` and the real helper: they pass for the state they describe and fail
// when a socket that must be gone is still held. With the original negated
// pipelines they passed in both.
func TestRegression_LogServerNetworkLifecycleChecksCanFail(t *testing.T) {
	requireSiemReceiverTools(t)
	raw, err := os.ReadFile("../../playbooks/test/log-server-network-syslog-lifecycle.yml")
	if err != nil {
		t.Fatal(err)
	}
	helper, err := filepath.Abs(logServerNetworkHelper)
	if err != nil {
		t.Fatal(err)
	}
	const (
		state1 = "Only TCP 5516 is held, by rsyslogd; the old TCP and UDP sockets are gone"
		state2 = "No socket, no drop-in, an empty record, the landed logs stay"
		bind   = "10.9.0.5"
	)
	var doc []any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	run := func(t *testing.T, taskName string, prepare func(c *netCheck, root string), tcp, udp string) string {
		c := newNetCheck(t)
		root := filepath.Join(c.dir, "siem")
		if err := os.MkdirAll(filepath.Join(root, "net-10.9.0.20"), 0o755); err != nil {
			t.Fatal(err)
		}
		prepare(c, root)
		c.setSockets(tcp, udp)
		task := findNamedTask(t, doc, taskName)
		shell := task["ansible.builtin.shell"].(map[string]any)
		// The task names the installed paths; the test points them at its own tree.
		cmd := strings.NewReplacer(
			"/usr/local/libexec/pilot-log-server-network-check", helper,
			"/var/lib/pilot/log-server/network-syslog-state.json", c.state,
			"/etc/rsyslog.d/20-pilot-network-receiver.conf", c.conf,
		).Replace(shell["cmd"].(string))
		_, failed := tryInventoryPlaysIn(t, map[string]any{"all": map[string]any{"children": map[string]any{
			"log-server": map[string]any{"hosts": map[string]any{"localhost": localHostVars()}},
		}}}, nil, []map[string]any{{
			"name": "check", "hosts": "log-server", "gather_facts": false, "become": false,
			"vars": map[string]any{"chain_address": bind, "siem_log_root": root},
			"environment": map[string]any{
				"PATH":                         filepath.Join(c.dir, "bin") + ":" + os.Getenv("PATH"),
				"PILOT_NETCHECK_NETWORK_CONF":  c.conf,
				"PILOT_NETCHECK_RECEIVER_CONF": c.legacy,
				"PILOT_NETCHECK_RSYSLOG_DIR":   c.rsyslogDir,
				"PILOT_NETCHECK_STATE":         c.state,
			},
			"tasks": []any{
				map[string]any{"name": "the check", "ansible.builtin.shell": map[string]any{"executable": shell["executable"], "cmd": cmd}},
				showTask([]string{"chain_address"}),
			},
		}})
		return failed
	}

	t.Run("state 1", func(t *testing.T) {
		t.Parallel()
		prepare := func(c *netCheck, root string) {
			c.write(c.conf, renderNetworkConf(t, root, networkSettings{bind: bind, tcpPort: 5516, senders: []string{"10.9.0.20"}}))
			c.setSockets(tcpLine(bind+":5516", "rsyslogd"), "")
			if code, _, errText := c.run("record"); code != 0 {
				t.Fatalf("record: %s", errText)
			}
		}
		own := tcpLine(bind+":5516", "rsyslogd")
		if failed := run(t, state1, prepare, own, ""); failed != "" {
			t.Errorf("the state the check describes was refused: %s", failed)
		}
		for name, sockets := range map[string][2]string{
			"the old TCP socket is still held":           {own + tcpLine(bind+":5514", "rsyslogd"), ""},
			"the old TCP socket is held by another proc": {own + tcpLine(bind+":5514", "docker-proxy"), ""},
			"the UDP socket is still held by rsyslogd":   {own, udpLine(bind+":5514", "rsyslogd")},
			"the new TCP socket is not held by rsyslogd": {tcpLine(bind+":5516", "docker-proxy"), ""},
		} {
			if failed := run(t, state1, prepare, sockets[0], sockets[1]); failed == "" {
				t.Errorf("%s, and the check passed", name)
			}
		}
	})

	t.Run("state 2", func(t *testing.T) {
		t.Parallel()
		prepare := func(c *netCheck, root string) {
			// The receiver was applied and then disabled: no drop-in, a record with no socket.
			c.write(c.conf, renderNetworkConf(t, root, networkSettings{bind: bind, tcpPort: 5516, senders: []string{"10.9.0.20"}}))
			if code, _, errText := c.run("record"); code != 0 {
				t.Fatalf("record: %s", errText)
			}
			if err := os.Remove(c.conf); err != nil {
				t.Fatal(err)
			}
			if code, _, errText := c.run("record"); code != 0 {
				t.Fatalf("record: %s", errText)
			}
		}
		siem := tcpLine("0.0.0.0:514", "rsyslogd")
		if failed := run(t, state2, prepare, siem, ""); failed != "" {
			t.Errorf("the state the check describes was refused: %s", failed)
		}
		for name, sockets := range map[string][2]string{
			"the old TCP socket on 5514 is held":   {siem + tcpLine(bind+":5514", "rsyslogd"), ""},
			"the old TCP socket on 5516 is held":   {siem + tcpLine(bind+":5516", "rsyslogd"), ""},
			"the UDP socket on 5514 is held":       {siem, udpLine(bind+":5514", "rsyslogd")},
			"the SIEM receiver itself is not held": {"", ""},
		} {
			if failed := run(t, state2, prepare, sockets[0], sockets[1]); failed == "" {
				t.Errorf("%s, and the check passed", name)
			}
		}
	})
}
