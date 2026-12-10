package spec

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/execfile"
)

// netCheck runs playbooks/files/pilot-log-server-network-check against a
// private directory tree and a fake `ss`.
type netCheck struct {
	t                 *testing.T
	dir, conf, legacy string
	rsyslogDir, state string
}

func newNetCheck(t *testing.T) *netCheck {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	dir := t.TempDir()
	c := &netCheck{t: t, dir: dir, rsyslogDir: filepath.Join(dir, "rsyslog.d")}
	if err := os.MkdirAll(c.rsyslogDir, 0o755); err != nil {
		t.Fatal(err)
	}
	c.conf = filepath.Join(c.rsyslogDir, "20-pilot-network-receiver.conf")
	c.legacy = filepath.Join(c.rsyslogDir, "10-siem-receiver.conf")
	c.state = filepath.Join(dir, "state", "network-syslog-state.json")
	c.write(c.legacy, "module(load=\"imtcp\")\ninput(type=\"imtcp\" port=\"514\" ruleset=\"siemReceiver\")\n")
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := "#!/bin/sh\ncase \"$1\" in\n-Hlntp) cat \"" + filepath.Join(dir, "ss-tcp") + "\" ;;\n-Hlnup) cat \"" + filepath.Join(dir, "ss-udp") + "\" ;;\n*) exit 2 ;;\nesac\n"
	if err := execfile.WriteFile(filepath.Join(bin, "ss"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	c.setSockets("", "")
	return c
}

func (c *netCheck) write(path, text string) {
	c.t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		c.t.Fatal(err)
	}
}

// setSockets sets what the fake ss lists, in ss's own format.
func (c *netCheck) setSockets(tcp, udp string) {
	c.t.Helper()
	c.write(filepath.Join(c.dir, "ss-tcp"), tcp)
	c.write(filepath.Join(c.dir, "ss-udp"), udp)
}

func tcpLine(addr, program string) string {
	return "LISTEN 0      25      " + addr + "      0.0.0.0:*    users:((\"" + program + "\",pid=7,fd=5))\n"
}

func udpLine(addr, program string) string {
	return "UNCONN 0      0      " + addr + "      0.0.0.0:*    users:((\"" + program + "\",pid=7,fd=6))\n"
}

// run returns the exit code, stdout and stderr of one helper call.
func (c *netCheck) run(args ...string) (int, string, string) {
	c.t.Helper()
	cmd := exec.Command("python3", append([]string{logServerNetworkHelper}, args...)...)
	cmd.Env = append(os.Environ(),
		"PATH="+filepath.Join(c.dir, "bin")+":"+os.Getenv("PATH"),
		"PILOT_NETCHECK_NETWORK_CONF="+c.conf,
		"PILOT_NETCHECK_RECEIVER_CONF="+c.legacy,
		"PILOT_NETCHECK_RSYSLOG_DIR="+c.rsyslogDir,
		"PILOT_NETCHECK_STATE="+c.state)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			c.t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return code, strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String())
}

func (c *netCheck) expect(want int, wantOut string, args ...string) {
	c.t.Helper()
	code, out, errText := c.run(args...)
	if code != want || out != wantOut {
		c.t.Errorf("%v: exit %d stdout %q (stderr %q), want exit %d stdout %q", args, code, out, errText, want, wantOut)
	}
	if want != 0 && errText == "" {
		c.t.Errorf("%v failed without a reason on stderr", args)
	}
	if strings.Contains(out, "\n") {
		c.t.Errorf("%v printed more than one line on stdout: %q", args, out)
	}
}

// TestRegression_LogServerNetworkCheckHelper runs the helper that the apply
// (restart decision, postcondition, applied-state record) and spec rows
// C14-C17 share, against drop-ins rendered by the production Step 3b and a
// fake ss. Every check has a case that must pass and a case that must fail.
func TestRegression_LogServerNetworkCheckHelper(t *testing.T) {
	requireSiemReceiverTools(t)
	root := "/srv/siem"
	both := renderNetworkConf(t, root, networkSettings{bind: "10.9.0.5", tcpPort: 5514, udpPort: 5515, senders: []string{"10.9.0.20", "10.9.0.21"}})
	tcpOnly := renderNetworkConf(t, root, networkSettings{bind: "10.9.0.5", tcpPort: 5514, senders: []string{"10.9.0.20"}})
	ownBoth := tcpLine("10.9.0.5:5514", "rsyslogd")
	ownUDP := udpLine("10.9.0.5:5515", "rsyslogd")

	t.Run("lifecycle: new, applied, changed, disabled", func(t *testing.T) {
		c := newNetCheck(t)
		// Disabled and never applied: nothing pending, nothing to verify.
		c.expect(0, "", "pending")
		c.expect(0, "ok", "verify")
		c.expect(0, "", "check", "state")
		c.expect(0, "", "check", "rulesets")

		// The drop-in was written and the apply died before it recorded it.
		c.write(c.conf, both)
		c.expect(0, "pending", "pending")
		c.expect(1, "", "check", "state")
		c.setSockets(ownBoth, ownUDP)
		c.expect(0, "ok", "verify")
		c.expect(0, "changed", "record")
		c.expect(0, "", "record") // a second record changes nothing
		c.expect(0, "", "pending")
		c.expect(0, "", "check", "state")

		// Someone edits the drop-in: rsyslog may not run what is on disk.
		c.write(c.conf, tcpOnly)
		c.expect(0, "pending", "pending")
		c.expect(1, "", "check", "state")
		// UDP is no longer wanted but rsyslogd still holds it: not ok.
		c.expect(0, "not-listening", "verify")
		c.setSockets(ownBoth, "")
		c.expect(0, "ok", "verify")
		c.expect(0, "changed", "record")
		c.expect(0, "", "check", "state")

		// Disabled: the drop-in goes away; the old socket must be gone too.
		if err := os.Remove(c.conf); err != nil {
			t.Fatal(err)
		}
		c.expect(0, "pending", "pending")
		c.expect(0, "not-listening", "verify") // rsyslogd still holds TCP
		c.expect(1, "", "check", "state")
		c.setSockets("", "")
		c.expect(0, "ok", "verify")
		c.expect(0, "changed", "record")
		c.expect(0, "", "pending")
		c.expect(0, "", "check", "state")
	})

	t.Run("a socket another process holds is not the receiver's", func(t *testing.T) {
		c := newNetCheck(t)
		c.write(c.conf, both)
		c.setSockets(tcpLine("10.9.0.5:5514", "docker-proxy"), ownUDP)
		c.expect(0, "not-listening", "verify")
		c.expect(1, "", "check", "tcp")
		c.expect(0, "", "check", "udp")
		c.setSockets(ownBoth, udpLine("10.9.0.5:5515", "docker-proxy"))
		c.expect(0, "", "check", "tcp")
		c.expect(1, "", "check", "udp")
		// A wildcard socket does not stand in for the bound address.
		c.setSockets(tcpLine("0.0.0.0:5514", "rsyslogd"), ownUDP)
		c.expect(1, "", "check", "tcp")
		c.setSockets(ownBoth, ownUDP)
		c.expect(0, "", "check", "tcp")
		c.expect(0, "", "check", "udp")
	})

	// C15/C16 also hold when a protocol is not configured: rsyslogd must not
	// still hold a socket of this receiver for it (a disabled UDP that kept
	// listening, a disabled receiver that kept its TCP socket).
	t.Run("a protocol that is no longer configured has no socket left", func(t *testing.T) {
		c := newNetCheck(t)
		// Applied with both transports, then UDP is switched off.
		c.write(c.conf, both)
		c.setSockets(ownBoth, ownUDP)
		c.expect(0, "changed", "record")
		c.write(c.conf, tcpOnly)
		// The record still lists the UDP socket and rsyslogd still holds it.
		c.expect(0, "", "check", "tcp")
		c.expect(1, "", "check", "udp")
		// The apply restarted rsyslog and recorded the new state: the socket is gone.
		c.setSockets(ownBoth, "")
		c.expect(0, "changed", "record")
		c.expect(0, "", "check", "udp")
		c.expect(0, "", "check", "tcp")
		// Something brings the socket back at the managed address: the record
		// no longer lists it, the bind address it keeps still tells whose it is.
		c.setSockets(ownBoth, ownUDP)
		c.expect(1, "", "check", "udp")
		c.expect(0, "", "check", "tcp")
		// Not this receiver's: another program, another address, a wildcard.
		for name, line := range map[string]string{
			"another program on the managed address": udpLine("10.9.0.5:5515", "docker-proxy"),
			"rsyslogd on another address":            udpLine("192.0.2.9:5000", "rsyslogd"),
			"rsyslogd on a wildcard":                 udpLine("0.0.0.0:5515", "rsyslogd"),
		} {
			c.setSockets(ownBoth, line)
			if code, out, errText := c.run("check", "udp"); code != 0 || out != "" {
				t.Errorf("%s: exit %d stdout %q stderr %q, want exit 0", name, code, out, errText)
			}
		}

		// Disabled: the drop-in goes away and so does the record's list, the
		// record keeps the address the receiver was bound to.
		if err := os.Remove(c.conf); err != nil {
			t.Fatal(err)
		}
		c.setSockets("", "")
		c.expect(0, "changed", "record")
		raw, err := os.ReadFile(c.state)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"bind": "10.9.0.5"`) || !strings.Contains(string(raw), `"sockets": []`) {
			t.Errorf("a disabled receiver's record must keep its bind address and list no socket:\n%s", raw)
		}
		c.expect(0, "", "check", "tcp")
		c.expect(0, "", "check", "udp")
		c.setSockets(ownBoth, "")
		c.expect(1, "", "check", "tcp")
		c.expect(0, "", "check", "udp")
		// The SIEM receiver's own wildcard socket is not the external receiver's.
		c.setSockets(tcpLine("0.0.0.0:514", "rsyslogd")+tcpLine("[::]:514", "rsyslogd"), "")
		c.expect(0, "", "check", "tcp")
		c.setSockets("", udpLine("10.9.0.5:5515", "rsyslogd"))
		c.expect(1, "", "check", "udp")
	})

	t.Run("a host that never had the receiver has no address to look at", func(t *testing.T) {
		c := newNetCheck(t)
		c.setSockets(tcpLine("10.9.0.5:5514", "rsyslogd"), udpLine("10.9.0.5:5515", "rsyslogd"))
		c.expect(0, "", "check", "tcp")
		c.expect(0, "", "check", "udp")
	})

	t.Run("rulesets", func(t *testing.T) {
		c := newNetCheck(t)
		c.write(c.conf, both)
		c.expect(0, "", "check", "rulesets")

		bad := map[string]string{
			"a second action forwards the message":          strings.Replace(both, "  stop\n}", "  action(type=\"omfwd\" target=\"10.0.0.9\" port=\"514\" protocol=\"tcp\")\n  stop\n}", 1),
			"the ruleset calls another one":                 strings.Replace(both, "  stop\n}", "  call siemReceiver\n  stop\n}", 1),
			"an input is bound to every address":            strings.Replace(both, `address="10.9.0.5" port="5514"`, `address="0.0.0.0" port="5514"`, 1),
			"an input has no address":                       strings.Replace(both, `address="10.9.0.5" port="5514" `, `port="5514" `, 1),
			"an input uses the SIEM ruleset":                strings.Replace(both, `port="5514" ruleset="networkReceiver"`, `port="5514" ruleset="siemReceiver"`, 1),
			"the ruleset does not start with the allowlist": strings.Replace(both, `if ($fromhost-ip != "10.9.0.20" and $fromhost-ip != "10.9.0.21") then {`, `if ($fromhost-ip == "10.9.0.99") then {`, 1),
			"imudp is not loaded":                           strings.Replace(both, `module(load="imudp")`, "", 1),
			// A drop that does not stop lets a sender that is not allowed reach the action.
			"the drop does not stop": regexp.MustCompile(`then \{\s*stop\s*\}`).ReplaceAllString(both,
				"then {\n        set $!dropped = \"1\"\n    }"),
			"the drop does something besides stopping": regexp.MustCompile(`then \{\s*stop\s*\}`).ReplaceAllString(both,
				"then {\n        set $!dropped = \"1\"\n        stop\n    }"),
			"the allowlist is joined with or":        strings.Replace(both, `"10.9.0.20" and $fromhost-ip`, `"10.9.0.20" or $fromhost-ip`, 1),
			"the allowlist is not an exact match":    strings.Replace(both, `$fromhost-ip != "10.9.0.21"`, `$fromhost-ip startswith "10.9.0"`, 1),
			"a statement follows the allowlist drop": strings.Replace(both, "    action(type=\"omfile\"", "    set $!seen = \"1\"\n    action(type=\"omfile\"", 1),
			"the ruleset has no final stop":          both[:strings.LastIndex(both, "    stop\n}")] + "}\n" + both[strings.LastIndex(both, "}\n")+2:],
		}
		for name, text := range bad {
			if text == both {
				t.Fatalf("%s: the mutation changed nothing", name)
			}
			c.write(c.conf, text)
			code, out, errText := c.run("check", "rulesets")
			if code != 1 || out != "" || errText == "" {
				t.Errorf("%s: exit %d stdout %q stderr %q, want exit 1 with a reason", name, code, out, errText)
			}
		}

		// The legacy receiver must not bind the network ruleset, and no other
		// file may reference it.
		c.write(c.conf, both)
		c.write(c.legacy, "input(type=\"imtcp\" port=\"514\" ruleset=\"networkReceiver\")\n")
		c.expect(1, "", "check", "rulesets")
		c.write(c.legacy, "module(load=\"imtcp\")\n")
		c.write(filepath.Join(c.rsyslogDir, "30-other.conf"), "input(type=\"imtcp\" port=\"6000\" ruleset=\"networkReceiver\")\n")
		c.expect(1, "", "check", "rulesets")
		// A commented-out mention is not a reference.
		c.write(filepath.Join(c.rsyslogDir, "30-other.conf"), "# ruleset networkReceiver was here\n")
		c.expect(0, "", "check", "rulesets")
	})

	t.Run("disabled with a stray reference", func(t *testing.T) {
		c := newNetCheck(t)
		c.write(filepath.Join(c.rsyslogDir, "30-other.conf"), "input(type=\"imtcp\" port=\"6000\" ruleset=\"networkReceiver\")\n")
		c.expect(1, "", "check", "state")
	})

	t.Run("a bad argument never prints on stdout", func(t *testing.T) {
		c := newNetCheck(t)
		c.expect(1, "")
		c.expect(1, "", "check")
		c.expect(1, "", "check", "nonsense")
	})
}
