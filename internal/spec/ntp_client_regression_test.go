package spec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/execfile"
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

// ntpClientChronycShim answers `sources` for the configuration the fake daemon
// runs: the seeded "running" list until systemctl restarted it, the file after
// that. A server listed in NTP_SILENT never answers.
const ntpClientChronycShim = `#!/bin/sh
if grep -q "^restart chrony.service" "$FAKE_SYSTEMCTL_DIR/calls.log" 2>/dev/null; then
  names=$(sed -n 's/^server \([^ ]*\) .*/\1/p' "$NTP_CONF")
else
  names=$(cat "$NTP_RUNNING" 2>/dev/null)
fi
for n in $names; do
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

// The commands of C3, C4 and C5 run as written, against a temporary
// chrony.conf and a chronyc that prints captured lines.
func TestRegression_NTPClientRowsPassAndFail(t *testing.T) {
	t.Parallel()
	s, err := Parse(ntpClientSpecPath)
	if err != nil {
		t.Fatal(err)
	}
	managed := "# Managed by pilot: ntp-client (x)\nserver 10.0.0.5 iburst maxpoll 6\nrtcsync\n"
	line := func(format, name string) string { return strings.ReplaceAll(format, "%s", name) + "\n" }
	good := line(ntpClientFollowing, "10.0.0.5")
	for _, c := range []struct {
		name, row, conf, sources, want string
	}{
		{"managed", "C3", managed, good, "0"},
		{"distribution file", "C3", ntpClientDistro, good, "1"},
		{"pool added by hand", "C3", managed + "pool pool.ntp.org iburst\n", good, "1"},
		{"no file", "C3", "", good, "1"},
		{"daemon runs the file", "C4", managed, good, "0"},
		{"daemon runs an older file", "C4", managed, line(ntpClientFollowing, "192.0.2.1"), "1"},
		{"daemon has an extra source", "C4", managed, good + line(ntpClientSilent, "192.0.2.1"), "1"},
		{"no server and no daemon", "C4", "rtcsync\n", "", "1"},
		{"following", "C5", managed, good, "0"},
		{"never answered", "C5", managed, line(ntpClientSilent, "10.0.0.5"), "1"},
		{"selected, last three polls lost", "C5", managed, strings.Replace(good, ",17,", ",370,", 1), "1"},
		{"selected, one of the last three polls lost", "C5", managed, strings.Replace(good, ",17,", ",376,", 1), "0"},
		{"chronyc prints nothing", "C5", managed, "", "1"},
	} {
		t.Run(c.row+" "+c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			conf := filepath.Join(dir, "chrony.conf")
			if c.conf != "" {
				if err := os.WriteFile(conf, []byte(c.conf), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "sources"), []byte(c.sources), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := execfile.WriteFile(filepath.Join(dir, "chronyc"), []byte("#!/bin/sh\ncat "+dir+"/sources\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			var command string
			for _, r := range s.Rows {
				if r.ID == c.row {
					command = r.Command
				}
			}
			command = strings.ReplaceAll(command, "/etc/chrony/chrony.conf", conf)
			command = strings.ReplaceAll(command, "/etc/chrony.conf", conf)
			cmd := exec.Command("sh", "-c", command)
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.Output()
			if err != nil || strings.TrimSpace(string(out)) != c.want {
				t.Fatalf("printed %q (%v), want %s", out, err, c.want)
			}
		})
	}
}

// ntpClientTransform drops the package installs and root ownership.
func ntpClientTransform(play map[string]any) {
	var walk func(tasks []any) []any
	walk = func(tasks []any) []any {
		var kept []any
		for _, raw := range tasks {
			m := raw.(map[string]any)
			if name, _ := m["name"].(string); strings.Contains(name, "install chrony") {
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

func newNTPClientHarness(t *testing.T) *resticHarness {
	h := newResticHarness(t)
	h.write("shim/systemctl-bin/chronyc", ntpClientChronycShim, 0o755)
	h.write("etc/chrony/chrony.conf", ntpClientDistro, 0o644)
	h.write("running", "192.0.2.123\n", 0o644)
	h.seedUnit("chrony.service", "[Service]\n", true, true)
	return h
}

func ntpClientOpts(h *resticHarness, silent string, extra map[string]any) resticRunOpts {
	vars := map[string]any{
		"ansible_os_family":       "Debian",
		"ntp_client_conf_path":    h.p("etc/chrony/chrony.conf"),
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
		Transform: ntpClientTransform,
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
		if conf, _ := h.read("etc/chrony/chrony.conf"); conf != ntpClientDistro {
			t.Fatalf("the old configuration is not back: %q", conf)
		}
	})

	t.Run("a preview on a host without chrony ends without a failure", func(t *testing.T) {
		t.Parallel()
		h := newNTPClientHarness(t)
		if err := os.Remove(h.p("etc/chrony/chrony.conf")); err != nil {
			t.Fatal(err)
		}
		opts := ntpClientOpts(h, "", nil)
		opts.Check = true
		if run := h.run(opts); run.Failed() || h.exists("etc/chrony/chrony.conf") || len(h.callsMatching("restart")) != 0 {
			t.Fatalf("failed=%v calls=%v", run.Failed(), h.calls())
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
