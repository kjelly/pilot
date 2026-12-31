package spec

import (
	"os"
	"strings"
	"testing"
)

const (
	ntpClientSpecPath = "../../docs/verification/ntp-client.md"
	ntpClientDistro   = "pool ntp.ubuntu.com        iburst maxsources 4\nsourcedir /run/chrony-dhcp\n"
	// Lines captured with `chronyc -c -N sources` on vm-targets, 2026-12-28:
	// chrony 4.5 (Ubuntu 24.04) following a server, and the shape chrony prints
	// for a source that never answered.
	ntpClientFollowing = "^,*,%s,3,6,17,9,0.000019986,0.000151207,0.000262433"
	ntpClientSilent    = "^,?,%s,0,6,0,4294967295,0.000000000,0.000000000,0.000000000"
)

// ntpClientStoppedChronyc is what chronyc printed with no chronyd running
// (`chronyc -c -N sources -a`, chrony 4.5 and 4.8 unpacked from the Ubuntu
// packages and run on 2026-12-31 on a host without a daemon; `-c -N sources`
// without -a is the same): "506 Cannot talk to daemon" on STDOUT, nothing on
// stderr, exit status 1. It is not a source list, and the exit status is the
// only thing that tells it from one.
const ntpClientStoppedChronyc = "506 Cannot talk to daemon"

// ntpClientChronycShim answers `sources` for the configuration the fake daemon
// runs: the seeded "running" list until systemctl started or restarted it, the
// file after that. A server listed in NTP_SILENT never answers. A unit that is
// not active (or NTP_DEAD: a daemon that never answers) gets the captured 506
// line and status 1. NTP_NOISE puts a line that is not a source before the
// list, until the daemon was (re)started. A server listed in NTP_STALE is the one chronyd
// follows but that stopped answering (reach 360: the last digit, the last 3 polls, is 0).
const ntpClientChronycShim = `#!/bin/sh
if [ -n "$NTP_DEAD" ] || [ ! -e "$FAKE_SYSTEMCTL_DIR/chrony.service.active" ]; then
  echo "` + ntpClientStoppedChronyc + `"
  exit 1
fi
if grep -qE "^(re)?start chrony.service" "$FAKE_SYSTEMCTL_DIR/calls.log" 2>/dev/null; then
  names=$(sed -n 's/^server \([^ ]*\) .*/\1/p' "$NTP_CONF")
else
  names=$(cat "$NTP_RUNNING" 2>/dev/null)
  [ -n "$NTP_NOISE" ] && echo "Warning: this line is not a source"
fi
for n in $names; do
  case " $NTP_STALE " in
    *" $n "*) echo "^,*,$n,3,6,360,9,0.000019986,0.000151207,0.000262433"; continue ;;
  esac
  case " $NTP_SILENT " in
    *" $n "*) echo "^,?,$n,0,6,0,4294967295,0.000000000,0.000000000,0.000000000" ;;
    *) echo "^,*,$n,3,6,17,9,0.000019986,0.000151207,0.000262433" ;;
  esac
done
`

func TestRegression_NTPClientSpec(t *testing.T) {
	s, err := Parse(ntpClientSpecPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Rows) != 6 {
		t.Fatalf("rows=%d want 6", len(s.Rows))
	}
	for i, r := range s.Rows {
		if want := "C" + string(rune('1'+i)); r.ID != want {
			t.Errorf("row[%d] id=%q want %q", i, r.ID, want)
		}
		if r.Expected != "0" {
			t.Errorf("%s expected=%q: every row prints its own 0 or 1", r.ID, r.Expected)
		}
	}
	if fs := Lint(s); HasErrors(fs) {
		t.Errorf("lint:\n%s", joinFindings(fs))
	}
}

// ntpClientFakeInstall stands in for the package install on the temp root: a host without the
// package gets the distribution's configuration, the unit file and chronyd; one that has it is
// left alone.
const ntpClientFakeInstall = `r="$1"
if [ -e "$r/pkg" ]; then echo same; exit 0; fi
mkdir -p "$r/etc/chrony" "$r/usr/sbin" "$r/etc/systemd/system"
printf '%s' "$2" > "$r/etc/chrony/chrony.conf"
printf '[Service]\n' > "$r/etc/systemd/system/chrony.service"
: > "$r/usr/sbin/chronyd"
: > "$r/pkg"
echo installed`

// ntpClientTransform replaces each package install by a fake one that keeps the tags and the
// condition of the production task (a selection that skips or leaves out the install skips the
// fake too), and drops root ownership.
func ntpClientTransform(h *resticHarness) func(play map[string]any) {
	return func(play map[string]any) {
		var walk func(tasks []any) []any
		walk = func(tasks []any) []any {
			var kept []any
			for _, raw := range tasks {
				m := raw.(map[string]any)
				if name, _ := m["name"].(string); strings.Contains(name, "install chrony") {
					fake := map[string]any{
						"name": name + " (fake package)",
						"ansible.builtin.command": map[string]any{
							"argv": []any{"sh", "-c", ntpClientFakeInstall, "sh", h.root, ntpClientDistro},
						},
						"register":     "ntp_client_fake_install",
						"changed_when": "ntp_client_fake_install.stdout == 'installed'",
						"tags":         m["tags"],
					}
					if w, ok := m["when"]; ok {
						fake["when"] = w
					}
					kept = append(kept, fake)
					continue
				}
				for _, section := range []string{"block", "rescue"} {
					if nested, ok := m[section].([]any); ok {
						m[section] = walk(nested)
					}
				}
				for _, v := range m {
					if args, ok := v.(map[string]any); ok {
						delete(args, "owner")
						delete(args, "group")
					}
				}
				kept = append(kept, m)
			}
			return kept
		}
		play["tasks"] = walk(play["tasks"].([]any))
	}
}

func newNTPClientHarness(t *testing.T) *resticHarness {
	requireAnsible(t) // under CI a missing ansible-playbook fails the test instead of skipping it
	h := newResticHarness(t)
	h.write("shim/systemctl-bin/chronyc", ntpClientChronycShim, 0o755)
	h.write("etc/chrony/chrony.conf", ntpClientDistro, 0o644)
	h.write("usr/sbin/chronyd", "", 0o755)
	h.write("pkg", "", 0o644)
	h.write("running", "192.0.2.123\n", 0o644)
	h.seedUnit("chrony.service", "[Service]\n", true, true)
	return h
}

func ntpClientOpts(h *resticHarness, silent string, extra map[string]any) resticRunOpts {
	vars := map[string]any{
		"ansible_os_family":       "Debian",
		"ntp_client_conf_path":    h.p("etc/chrony/chrony.conf"),
		"ntp_client_chronyd_path": h.p("usr/sbin/chronyd"),
		"ntp_client_sync_retries": 1,
	}
	for k, v := range extra {
		vars[k] = v
	}
	return resticRunOpts{
		Playbook:  "ntp-client-apply.yml",
		Groups:    map[string][]string{"ntp-client": {"localhost"}, "ntp": {"time-1", "time-2"}},
		HostVars:  map[string]map[string]any{"time-1": {"ansible_host": "10.0.0.5"}},
		Extra:     vars,
		Transform: ntpClientTransform(h),
		Env: []string{
			"NTP_CONF=" + h.p("etc/chrony/chrony.conf"), "NTP_RUNNING=" + h.p("running"), "NTP_SILENT=" + silent,
		},
	}
}

func ntpClientServers(t *testing.T, h *resticHarness) string {
	t.Helper()
	conf, _ := h.read("etc/chrony/chrony.conf")
	var servers []string
	for _, l := range strings.Split(conf, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "server" {
			servers = append(servers, f[1])
		}
	}
	return strings.Join(servers, " ")
}

func TestRegression_NTPClientApply(t *testing.T) {
	t.Parallel()

	t.Run("follows the ntp group and a second apply changes nothing", func(t *testing.T) {
		t.Parallel()
		h := newNTPClientHarness(t)
		run := h.run(ntpClientOpts(h, "", nil))
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		// time-2 has no ansible_host: its inventory name is the address.
		if got := ntpClientServers(t, h); got != "10.0.0.5 time-2" {
			t.Fatalf("servers=%q", got)
		}
		if bak, _ := h.read("etc/chrony/chrony.conf.pre-ntp-client.bak"); bak != ntpClientDistro {
			t.Fatalf("the replaced configuration was not kept: %q", bak)
		}
		if n := len(h.callsMatching("restart", "chrony.service")); n != 1 {
			t.Fatalf("restarts=%d want 1: %v", n, h.calls())
		}
		again := h.run(ntpClientOpts(h, "", nil))
		if again.Failed() || again.anyChanged() {
			t.Fatalf("second apply: failed=%v changed=%v\n%s", again.Failed(), again.anyChanged(), again.Raw)
		}
	})

	t.Run("restarts a daemon that does not run the file", func(t *testing.T) {
		t.Parallel()
		h := newNTPClientHarness(t)
		if run := h.run(ntpClientOpts(h, "", nil)); run.Failed() {
			t.Fatal(run.failureMsg())
		}
		h.resetCalls() // the shim's daemon is back on the seeded source
		opts := ntpClientOpts(h, "", nil)
		opts.Tags = []string{"C4"}
		if run := h.run(opts); run.Failed() || len(h.callsMatching("restart", "chrony.service")) != 1 {
			t.Fatalf("failed=%v calls=%v", run.Failed(), h.calls())
		}
	})

	t.Run("a silent server puts the old configuration back and fails", func(t *testing.T) {
		t.Parallel()
		h := newNTPClientHarness(t)
		run := h.run(ntpClientOpts(h, "10.0.0.5 time-2", nil))
		if !run.Failed() || !strings.Contains(run.messages(), "is back and chrony was restarted with it") {
			t.Fatalf("failed=%v\n%s", run.Failed(), run.messages())
		}
		// chronyd answered here, so the report is about the server and does not blame the daemon
		if msg := run.messages(); !strings.Contains(msg, "Check that the server is running, that UDP 123 is open") ||
			strings.Contains(msg, "did not answer chronyc") || !strings.Contains(msg, "This run restarted chrony.service") {
			t.Fatalf("the report does not describe a server that did not answer:\n%s", msg)
		}
		if conf, _ := h.read("etc/chrony/chrony.conf"); conf != ntpClientDistro {
			t.Fatalf("the old configuration is not back: %q", conf)
		}
		if n := len(h.callsMatching("restart", "chrony.service")); n != 2 {
			t.Fatalf("restarts=%d want 2 (new, then old): %v", n, h.calls())
		}
	})

	t.Run("a failed restart also rolls back under --tags and says when that fails", func(t *testing.T) {
		t.Parallel()
		h := newNTPClientHarness(t)
		opts := ntpClientOpts(h, "", nil)
		opts.Tags = []string{"C3"}
		// Ansible starts, not restarts, a unit the failed restart left stopped.
		opts.Env = append(opts.Env, "FAKE_SYSTEMCTL_FAIL=restart:chrony.service,start:chrony.service")
		run := h.run(opts)
		if !run.Failed() || !strings.Contains(run.messages(), "FAILED; check chrony.service") {
			t.Fatalf("failed=%v\n%s", run.Failed(), run.messages())
		}
		// the wait never ran, so nothing was learned about the server and the report says nothing of it
		if msg := run.messages(); strings.Contains(msg, "UDP 123") || strings.Contains(msg, "did not answer chronyc") {
			t.Fatalf("the report blames a server or a daemon that was never asked:\n%s", msg)
		}
		if conf, _ := h.read("etc/chrony/chrony.conf"); conf != ntpClientDistro {
			t.Fatalf("the old configuration is not back: %q", conf)
		}
	})

	t.Run("a preview on a host without chrony ends without a failure", func(t *testing.T) {
		t.Parallel()
		h := newNTPClientHarness(t)
		ntpClientSeed(t, h, ntpClientNoChrony)
		opts := ntpClientOpts(h, "", nil)
		opts.Check = true
		if run := h.run(opts); run.Failed() || h.exists("etc/chrony/chrony.conf") || len(h.callsMatching("restart")) != 0 {
			t.Fatalf("failed=%v calls=%v", run.Failed(), h.calls())
		}
	})
}

// ntpClientVerbCalls counts the systemctl calls of one verb ("start", "restart") on the chrony
// unit; callsMatching would count "restart" calls as "start" ones.
func ntpClientVerbCalls(h *resticHarness, verb string) int {
	n := 0
	for _, c := range h.calls() {
		var words []string
		for _, w := range strings.Fields(c) {
			if !strings.HasPrefix(w, "-") {
				words = append(words, w)
			}
		}
		if len(words) >= 2 && words[0] == verb && words[1] == "chrony.service" {
			n++
		}
	}
	return n
}

// ntpClientStopped is a host that follows the ntp group, whose chronyd has stopped since: the
// configuration is the managed one, the unit is enabled and inactive, and chronyc prints the captured
// "506 Cannot talk to daemon" and exits 1.
func ntpClientStopped(t *testing.T) *resticHarness {
	t.Helper()
	h := newNTPClientHarness(t)
	if run := h.run(ntpClientOpts(h, "", nil)); run.Failed() {
		t.Fatalf("first apply: %s", run.failureMsg())
	}
	h.seedUnitFlags("chrony.service", true, false)
	h.resetCalls()
	return h
}

// chronyd that is not running, which chronyc answers with "506 Cannot talk to daemon" and status 1,
// used to break every apply that read that answer as a source list (a template error in the restart
// condition under --tags C3, --tags C4 and --check) or let the wait run against a daemon that was
// not there and blame the server.
func TestRegression_NTPClientApplyStoppedDaemon(t *testing.T) {
	t.Parallel()
	const reasonText = "chronyc did not list the sources (rc=1: " + ntpClientStoppedChronyc + ")"

	// A selected run that needs chronyd running brings it up once: the daemon reads the
	// configuration then, the wait passes, and nothing else is touched.
	for _, tags := range [][]string{{"C4"}, {"C3"}} {
		t.Run("--tags "+tags[0], func(t *testing.T) {
			t.Parallel()
			h := ntpClientStopped(t)
			opts := ntpClientOpts(h, "", nil)
			opts.Tags = tags
			run := h.run(opts)
			if run.Failed() {
				t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
			}
			// the restart task of a stopped unit is a start for systemd (the module starts what is not
			// running); either way chronyd is brought up exactly once
			if ntpClientVerbCalls(h, "start")+ntpClientVerbCalls(h, "restart") != 1 {
				t.Fatalf("want chronyd brought up exactly once: %v", h.calls())
			}
			if !h.flag("chrony.service", "active") {
				t.Fatal("chronyd is not running after the run")
			}
			if conf, _ := h.read("etc/chrony/chrony.conf"); !strings.Contains(conf, "server 10.0.0.5 ") {
				t.Fatalf("the configuration was touched: %q", conf)
			}
		})
	}

	t.Run("--check says what it would do and runs nothing", func(t *testing.T) {
		t.Parallel()
		h := ntpClientStopped(t)
		opts := ntpClientOpts(h, "", nil)
		opts.Check = true
		run := h.run(opts)
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		// C2 reports the start it would do; a restart on top of that would be a second prediction
		// for the same stopped daemon.
		if tk, _ := run.task("NTP client — enable and start chrony"); !tk.Changed {
			t.Fatalf("the preview does not say chronyd would be started: %+v", tk)
		}
		if tk, _ := run.task("NTP client — restart chrony when"); tk.Changed {
			t.Fatalf("the preview predicts a restart on top of the start: %+v", tk)
		}
		if n := len(h.callsMatching("start", "chrony.service")); n != 0 {
			t.Fatalf("a preview called systemctl: %v", h.calls())
		}
	})

	t.Run("--check --tags C4 predicts the restart and runs nothing", func(t *testing.T) {
		t.Parallel()
		h := ntpClientStopped(t)
		opts := ntpClientOpts(h, "", nil)
		opts.Check, opts.Tags = true, []string{"C4"}
		run := h.run(opts)
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		// C2 is not selected here, so nothing else would bring the daemon up.
		if tk, _ := run.task("NTP client — restart chrony when"); !tk.Changed {
			t.Fatalf("the preview does not predict the restart: %+v", tk)
		}
		if n := len(h.callsMatching("start", "chrony.service")); n != 0 || h.flag("chrony.service", "active") {
			t.Fatalf("a preview started chronyd: %v", h.calls())
		}
	})

	t.Run("a full run starts it once and the second run changes nothing", func(t *testing.T) {
		t.Parallel()
		h := ntpClientStopped(t)
		run := h.run(ntpClientOpts(h, "", nil))
		if run.Failed() {
			t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
		}
		if ntpClientVerbCalls(h, "start") != 1 || ntpClientVerbCalls(h, "restart") != 0 {
			t.Fatalf("want one start and no restart: %v", h.calls())
		}
		// no resetCalls: the fake daemon runs the file because a start is in the log
		again := h.run(ntpClientOpts(h, "", nil))
		if again.Failed() || again.anyChanged() || ntpClientVerbCalls(h, "start") != 1 || ntpClientVerbCalls(h, "restart") != 0 {
			t.Fatalf("second run: failed=%v changed=%v calls=%v\n%s", again.Failed(), again.anyChanged(), h.calls(), again.Raw)
		}
	})

	// chronyc answers with something that is not a source list although the unit is active: the
	// daemon is not trusted, and one restart puts it right.
	t.Run("output that is not a source list restarts the daemon once", func(t *testing.T) {
		t.Parallel()
		h := newNTPClientHarness(t)
		if run := h.run(ntpClientOpts(h, "", nil)); run.Failed() {
			t.Fatal(run.failureMsg())
		}
		h.resetCalls() // the daemon is back on its seeded source list, which already is the file
		if err := os.WriteFile(h.p("running"), []byte("10.0.0.5\ntime-2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		opts := ntpClientOpts(h, "", nil)
		opts.Env = append(opts.Env, "NTP_NOISE=1")
		run := h.run(opts)
		if run.Failed() || ntpClientVerbCalls(h, "restart") != 1 {
			t.Fatalf("failed=%v calls=%v\n%s", run.Failed(), h.calls(), run.Raw)
		}
		// the control: the same host without the noise is left alone
		h.resetCalls()
		if quiet := h.run(ntpClientOpts(h, "", nil)); quiet.Failed() || len(h.callsMatching("restart")) != 0 {
			t.Fatalf("a daemon that lists the sources was restarted: failed=%v calls=%v", quiet.Failed(), h.calls())
		}
	})

	// A chronyd that never answers: the run fails, and says so, not that the server is the problem.
	t.Run("a daemon that never answers is named in the failure", func(t *testing.T) {
		t.Parallel()
		h := ntpClientStopped(t)
		opts := ntpClientOpts(h, "", nil)
		opts.Env = append(opts.Env, "NTP_DEAD=1")
		run := h.run(opts)
		msg := run.messages()
		if !run.Failed() {
			t.Fatalf("a run against a daemon that never answered did not fail\n%s", run.Raw)
		}
		for _, want := range []string{"chronyd on this host did not answer chronyc", ntpClientStoppedChronyc, "This run restarted chrony.service", reasonText, "left as it is"} {
			if !strings.Contains(msg, want) {
				t.Errorf("the report does not say %q:\n%s", want, msg)
			}
		}
		if strings.Contains(msg, "UDP 123") {
			t.Errorf("the report blames the server although chronyd never answered:\n%s", msg)
		}
	})

	t.Run("a first apply against a daemon that never answers puts the file back and says so", func(t *testing.T) {
		t.Parallel()
		h := newNTPClientHarness(t)
		opts := ntpClientOpts(h, "", nil)
		opts.Env = append(opts.Env, "NTP_DEAD=1")
		run := h.run(opts)
		msg := run.messages()
		if !run.Failed() || !strings.Contains(msg, "chronyd on this host did not answer chronyc") || !strings.Contains(msg, "is back and chrony was restarted with it") || strings.Contains(msg, "UDP 123") {
			t.Fatalf("failed=%v\n%s", run.Failed(), msg)
		}
		if conf, _ := h.read("etc/chrony/chrony.conf"); conf != ntpClientDistro {
			t.Fatalf("the old configuration is not back: %q", conf)
		}
	})
}

// ntpClientLongName is a valid host name of exactly n characters.
func ntpClientLongName(n int) string {
	return strings.Repeat("a", n)
}

func TestRegression_NTPClientGates(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		groups  map[string][]string
		servers any
		refused string // "" means the gates pass
		want    string
	}{
		{"list", nil, []string{"ntp1.example.com", "fd00::5"}, "", "ntp1.example.com fd00::5"},
		{"string", nil, "10.0.0.6, 10.0.0.7", "", "10.0.0.6 10.0.0.7"},
		{"empty list falls back to the ntp group", nil, []string{}, "", "10.0.0.5 time-2"},
		{"loopback", nil, []string{"127.0.0.1"}, "Gate G3", ""},
		{"directive injection", nil, []string{"10.0.0.6 iburst\nallow all"}, "Gate G3", ""},
		{"duplicate", nil, []string{"ntp1", "NTP1"}, "Gate G3", ""},
		{"254 characters", nil, []string{ntpClientLongName(254)}, "Gate G3", ""},
		{"253 characters", nil, []string{ntpClientLongName(253)}, "", ntpClientLongName(253)},
		{"no ntp group and no servers", map[string][]string{"ntp-client": {"localhost"}}, nil, "Gate G3", ""},
		{"ntp server", map[string][]string{"ntp-client": {"localhost"}, "ntp": {"localhost"}}, nil, "Gate G1", ""},
		{"FreeIPA server", map[string][]string{"ntp-client": {"localhost"}, "freeipa-server": {"localhost"}}, []string{"ntp1"}, "Gate G1", ""},
		{"FreeIPA replica", map[string][]string{"ntp-client": {"localhost"}, "freeipa-server-replica": {"localhost"}}, []string{"ntp1"}, "Gate G1", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newNTPClientHarness(t)
			extra := map[string]any{}
			if c.servers != nil {
				extra["ntp_client_servers"] = c.servers
			}
			opts := ntpClientOpts(h, "", extra)
			if c.groups != nil {
				opts.Groups = c.groups
				opts.HostVars = nil
			}
			run := h.run(opts)
			if c.refused != "" {
				if !run.Failed() || !strings.HasPrefix(run.failureMsg(), c.refused) {
					t.Fatalf("want a refusal by %s, got failed=%v %s", c.refused, run.Failed(), run.failureMsg())
				}
				if conf, _ := h.read("etc/chrony/chrony.conf"); conf != ntpClientDistro {
					t.Fatal("a refused run changed chrony.conf")
				}
				return
			}
			if run.Failed() {
				t.Fatal(run.failureMsg())
			}
			if got := ntpClientServers(t, h); got != c.want {
				t.Fatalf("servers=%q want %q", got, c.want)
			}
		})
	}
}

// ntp_allow_networks replaced two hard-coded `allow` lines; the default must
// keep writing exactly those.
func TestRegression_NTPServerAllowNetworks(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		networks any
		want     string // the allow lines, or "" for a refusal
	}{
		{"default", nil, "allow 10.0.0.0/8\nallow 192.168.0.0/16\n"},
		{"empty", []string{}, "allow 10.0.0.0/8\nallow 192.168.0.0/16\n"},
		{"list", []string{"172.16.0.0/12", "fd00::/8"}, "allow 172.16.0.0/12\nallow fd00::/8\n"},
		{"string", "172.16.0.0/12 10.0.0.0/8", "allow 172.16.0.0/12\nallow 10.0.0.0/8\n"},
		{"everyone", []string{"0.0.0.0/0"}, ""},
		{"everyone in two halves", []string{"0.0.0.0/1", "128.0.0.0/1"}, ""},
		{"host bits set", []string{"10.1.2.3/8"}, ""},
		{"not a network", []string{"office"}, ""},
		{"bare address", []string{"10.1.2.3", "fd00::1"}, "allow 10.1.2.3\nallow fd00::1\n"},
		{"netmask", []string{"10.0.0.0/255.0.0.0"}, ""},
		{"hostmask", []string{"10.0.0.0/0.255.255.255"}, ""},
		{"zero-padded prefix", []string{"10.0.0.0/08"}, ""},
		{"upper-case IPv6", []string{"FD00::/8"}, ""},
		{"non-canonical bare IPv6", []string{"FD00::1"}, ""},
		{"zone id", []string{"fe80::1%eth0"}, ""},
		{"zone id on a network", []string{"fe80::%eth0/64"}, ""},
		{"zone id with a directive after a newline", []string{"::1%x\nallow all"}, ""},
		{"null item", []any{nil}, ""},
		{"nested list item", []any{[]string{"10.0.0.0/8"}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			extra := map[string]any{"infra_role": "ntp"}
			if c.networks != nil {
				extra["ntp_allow_networks"] = c.networks
			}
			run := h.run(resticRunOpts{
				Playbook: "core-infra-provider-apply.yml",
				Groups:   map[string][]string{"ntp": {"localhost"}},
				Extra:    extra,
				OnlyTasks: []string{
					"NTP — normalize ntp_allow_networks", "NTP — parse ntp_allow_networks",
					"Gate: ntp_allow_networks", "NTP — write chrony.conf",
				},
				Transform: func(play map[string]any) {
					for _, raw := range play["tasks"].([]any) {
						m := raw.(map[string]any)
						if m["name"] == "NTP — write chrony.conf" {
							args := m["ansible.builtin.copy"].(map[string]any)
							args["dest"] = h.p("etc/chrony.conf")
							delete(args, "owner")
							delete(args, "group")
							delete(m, "notify")
						}
					}
				},
			})
			if c.want == "" {
				if !run.Failed() || !strings.HasPrefix(run.failureMsg(), "Gate: ntp_allow_networks") || h.exists("etc/chrony.conf") {
					t.Fatalf("want a refusal before the write, got failed=%v %s", run.Failed(), run.failureMsg())
				}
				return
			}
			if run.Failed() {
				t.Fatalf("%s\n%s", run.failureMsg(), run.Raw)
			}
			conf, _ := h.read("etc/chrony.conf")
			if !strings.Contains(conf, "logdir /var/log/chrony\n"+c.want+"local stratum 3\n") {
				t.Fatalf("chrony.conf:\n%s", conf)
			}
		})
	}
}
