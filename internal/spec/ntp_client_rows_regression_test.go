package spec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/execfile"
	"go.yaml.in/yaml/v3"
)

// requireAnsibleAdHoc is requireAnsible (the repo's helper: a missing ansible-playbook is a failure
// under PILOT_REQUIRE_CONTAINER_TESTS=1, which `make test-race` sets in CI, and a skip elsewhere)
// for a test that runs the `ansible` ad-hoc command, the way `pilot verify -i` runs a row.
func requireAnsibleAdHoc(t *testing.T) {
	t.Helper()
	requireAnsible(t)
	if _, err := exec.LookPath("ansible"); err != nil {
		if os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
}

// ntpClientRow returns the command of one row of the spec.
func ntpClientRow(t *testing.T, rows []Row, id string) string {
	t.Helper()
	for _, r := range rows {
		if r.ID == id {
			return r.Command
		}
	}
	t.Fatalf("no row %s", id)
	return ""
}

// ntpClientRowCase is one run of C3 or C5 against an inventory, a chrony.conf and a chronyc.
type ntpClientRowCase struct {
	name string
	row  string // C3 | C5
	// conf is the chrony.conf of the host ("" is no file); sources is what chronyc prints.
	conf, sources string
	// ntpHosts is the YAML of the hosts of the ntp group (the default is time-1 at 10.0.0.5 and
	// time-2 without an ansible_host); noNTP leaves the group out of the inventory.
	ntpHosts string
	noNTP    bool
	// vars is YAML put in the host vars of the client; @MARKER@ is a path no row may ever create.
	vars string
	// raw runs the command with `sh -c`, which is `pilot verify --local`: no inventory, no Jinja.
	raw  bool
	want string
}

const ntpClientRowManaged = "# Managed by pilot: ntp-client (x)\nserver 10.0.0.5 iburst maxpoll 6\nserver time-2 iburst maxpoll 6\nrtcsync\n"

// ntpClientRowRun runs the command of a row the way pilot verify does: `ansible <host> -i <inventory>
// -m shell -a <row>`, which makes Ansible render the Jinja of the row from the inventory before the
// shell sees it. It returns the status and stdout of the module, and the marker the case may not create.
func ntpClientRowRun(t *testing.T, command string, c ntpClientRowCase) (rc int, stdout, marker string) {
	t.Helper()
	// Not t.TempDir(): its name carries the test name, which may hold characters the shell reads.
	dir, err := os.MkdirTemp("", "ntp-row-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	marker = filepath.Join(dir, "MARKER")
	conf := filepath.Join(dir, "chrony.conf")
	if c.conf != "" {
		if err := os.WriteFile(conf, []byte(c.conf), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "sources"), []byte(c.sources), 0o600); err != nil {
		t.Fatal(err)
	}
	// chronyc prints the captured text; a 506 line is what a stopped daemon prints and it exits 1.
	chronyc := "#!/bin/sh\ncat " + dir + "/sources\ngrep -q '^506 ' " + dir + "/sources && exit 1\nexit 0\n"
	if err := execfile.WriteFile(filepath.Join(dir, "chronyc"), []byte(chronyc), 0o755); err != nil {
		t.Fatal(err)
	}
	command = strings.ReplaceAll(command, "/etc/chrony/chrony.conf", conf)
	command = strings.ReplaceAll(command, "/etc/chrony.conf", conf)
	path := dir + string(os.PathListSeparator) + os.Getenv("PATH")

	if c.raw {
		cmd := exec.Command("sh", "-c", command)
		cmd.Env = append(os.Environ(), "PATH="+path)
		out, err := cmd.Output()
		if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return rc, strings.TrimSpace(string(out)), marker
	}

	ntpHosts := c.ntpHosts
	if ntpHosts == "" {
		ntpHosts = "time-1: {ansible_host: 10.0.0.5}\ntime-2: {}"
	}
	indent := func(text string, n int) string {
		var b strings.Builder
		for _, l := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
			if l != "" {
				b.WriteString(strings.Repeat(" ", n) + l + "\n")
			}
		}
		return b.String()
	}
	var inv strings.Builder
	inv.WriteString("all:\n  children:\n")
	if !c.noNTP {
		inv.WriteString("    ntp:\n      hosts:\n" + indent(ntpHosts, 8))
	}
	inv.WriteString("    ntp-client:\n      hosts:\n        c1:\n")
	for k, v := range localHostVars() {
		fmt.Fprintf(&inv, "          %s: %s\n", k, v)
	}
	inv.WriteString(indent(strings.ReplaceAll(c.vars, "@MARKER@", marker), 10))
	if err := os.WriteFile(filepath.Join(dir, "inventory.yml"), []byte(inv.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ansible.cfg"), []byte("[defaults]\nhost_key_checking = False\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ansible", "c1", "-i", filepath.Join(dir, "inventory.yml"), "-m", "shell", "-a", command)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+path, "ANSIBLE_CONFIG="+filepath.Join(dir, "ansible.cfg"),
		"ANSIBLE_LOAD_CALLBACK_PLUGINS=1", "ANSIBLE_STDOUT_CALLBACK=json", "ANSIBLE_NOCOLOR=1",
		"ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_INVENTORY_UNPARSED_WARNING=False", "ANSIBLE_DEPRECATION_WARNINGS=False")
	out, err := cmd.Output()
	if _, isExit := err.(*exec.ExitError); err != nil && !isExit {
		t.Fatalf("ansible did not run: %v", err)
	}
	var doc struct {
		Plays []struct {
			Tasks []struct {
				Hosts map[string]struct {
					RC     *int   `json:"rc"`
					Stdout string `json:"stdout"`
					Failed bool   `json:"failed"`
					Msg    any    `json:"msg"`
				} `json:"hosts"`
			} `json:"tasks"`
		} `json:"plays"`
	}
	if jerr := json.Unmarshal(out, &doc); jerr != nil || len(doc.Plays) == 0 || len(doc.Plays[0].Tasks) == 0 {
		t.Fatalf("ansible printed no result (%v, %v):\n%s", err, jerr, out)
	}
	res, ok := doc.Plays[0].Tasks[0].Hosts["c1"]
	if !ok || res.RC == nil {
		t.Fatalf("no module result for c1 (err %v): %s", err, out)
	}
	return *res.RC, strings.TrimSpace(res.Stdout), marker
}

// C3 and C5 hold Jinja: the desired list is whatever the inventory says, so these rows run through
// real Ansible with an inventory, as `pilot verify -i` runs them. A row that never compared with the
// desired servers (the first version of both) passes every "wrong source" case below.
func TestRegression_NTPClientRowsPassAndFail(t *testing.T) {
	t.Parallel()
	requireAnsibleAdHoc(t)
	s, err := Parse(ntpClientSpecPath)
	if err != nil {
		t.Fatal(err)
	}
	line := func(format, name string) string { return strings.ReplaceAll(format, "%s", name) + "\n" }
	following := func(name string) string { return line(ntpClientFollowing, name) }
	conf := func(servers ...string) string {
		out := "# Managed by pilot: ntp-client (x)\n"
		for _, s := range servers {
			out += "server " + s + " iburst maxpoll 6\n"
		}
		return out + "rtcsync\n"
	}
	// The hostile values of ntp_client_servers: each is a way for a value of the inventory to become
	// shell code if the row put it into a command line unchecked.
	hostile := map[string]string{
		"single quote":    `ntp_client_servers: ["10.0.0.5'; touch @MARKER@; echo '"]`,
		"command subst":   `ntp_client_servers: ["$(touch @MARKER@)"]`,
		"backtick":        "ntp_client_servers: [\"`touch @MARKER@`\"]",
		"semicolon":       `ntp_client_servers: ["10.0.0.5;touch @MARKER@"]`,
		"newline":         `ntp_client_servers: ["10.0.0.5\ntouch @MARKER@"]`,
		"space":           `ntp_client_servers: ["10.0.0.5 10.0.0.6"]`,
		"unsafe template": `ntp_client_servers: [!unsafe "{{ lookup('pipe', 'touch @MARKER@') }}"]`,
		"unsafe quote":    `ntp_client_servers: [!unsafe "x'; touch @MARKER@; echo '"]`,
		"string":          `ntp_client_servers: "10.0.0.5, $(touch @MARKER@)"`,
	}
	cases := []ntpClientRowCase{
		// ── C3: the server lines are exactly the desired list ──
		{name: "derived from the ntp group", row: "C3", conf: ntpClientRowManaged, want: "0"},
		{name: "list override", row: "C3", conf: conf("ntp1.example.com", "fd00::5"), vars: `ntp_client_servers: [ntp1.example.com, "fd00::5"]`, want: "0"},
		{name: "string override", row: "C3", conf: conf("10.0.0.6", "10.0.0.7"), vars: `ntp_client_servers: "10.0.0.6, 10.0.0.7"`, want: "0"},
		{name: "empty override falls back to the group", row: "C3", conf: ntpClientRowManaged, vars: `ntp_client_servers: []`, want: "0"},
		{name: "empty string override falls back to the group", row: "C3", conf: ntpClientRowManaged, vars: `ntp_client_servers: ""`, want: "0"},
		{name: "order does not matter", row: "C3", conf: conf("time-2", "10.0.0.5"), want: "0"},
		{name: "wrong source reloaded", row: "C3", conf: conf("192.0.2.1"), want: "1"},
		{name: "override changed but not applied", row: "C3", conf: ntpClientRowManaged, vars: `ntp_client_servers: [10.0.0.9]`, want: "1"},
		{name: "group changed but not applied", row: "C3", conf: conf("10.0.0.5"), want: "1"},
		{name: "one of two servers", row: "C3", conf: conf("10.0.0.5"), want: "1"},
		{name: "an extra server", row: "C3", conf: conf("10.0.0.5", "time-2", "192.0.2.1"), want: "1"},
		{name: "no ntp group and no override", row: "C3", conf: conf("10.0.0.5"), noNTP: true, want: "1"},
		{name: "no ntp group, override applied", row: "C3", conf: conf("10.0.0.9"), noNTP: true, vars: `ntp_client_servers: [10.0.0.9]`, want: "0"},
		{name: "distribution file", row: "C3", conf: ntpClientDistro, want: "1"},
		{name: "pool added by hand", row: "C3", conf: ntpClientRowManaged + "pool pool.ntp.org iburst\n", want: "1"},
		{name: "not managed by pilot", row: "C3", conf: strings.Replace(ntpClientRowManaged, "# Managed by pilot: ntp-client", "# mine", 1), want: "1"},
		{name: "no file", row: "C3", conf: "", want: "1"},
		// ── C5: the followed source is one of the desired servers ──
		{name: "following a desired server", row: "C5", sources: following("10.0.0.5"), want: "0"},
		{name: "following the other desired server", row: "C5", sources: following("time-2"), want: "0"},
		{name: "following an override", row: "C5", sources: following("10.0.0.6"), vars: `ntp_client_servers: [10.0.0.6]`, want: "0"},
		{name: "following a server that is not desired", row: "C5", sources: following("192.0.2.1"), want: "1"},
		{name: "following the old group after an override", row: "C5", sources: following("10.0.0.5"), vars: `ntp_client_servers: [10.0.0.6]`, want: "1"},
		{name: "following a name that only contains a desired one", row: "C5", sources: following("10.0.0.50"), want: "1"},
		{name: "no ntp group and no override", row: "C5", sources: following("10.0.0.5"), noNTP: true, want: "1"},
		{name: "never answered", row: "C5", sources: line(ntpClientSilent, "10.0.0.5"), want: "1"},
		{name: "selected, last three polls lost", row: "C5", sources: strings.Replace(following("10.0.0.5"), ",17,", ",370,", 1), want: "1"},
		{name: "selected, one of the last three polls lost", row: "C5", sources: strings.Replace(following("10.0.0.5"), ",17,", ",376,", 1), want: "0"},
		{name: "chronyc prints nothing", row: "C5", sources: "", want: "1"},
		{name: "daemon stopped, captured 506 line", row: "C5", sources: ntpClientStoppedChronyc + "\n", want: "1"},
		// ── raw `sh -c`, pilot verify --local: nothing renders the Jinja, so the rows say so ──
		{name: "local C3 with a matching file", row: "C3", conf: ntpClientRowManaged, raw: true, want: "1"},
		{name: "local C5 following a server", row: "C5", sources: following("10.0.0.5"), raw: true, want: "1"},
	}
	for name, v := range hostile {
		for _, row := range []string{"C3", "C5"} {
			cases = append(cases, ntpClientRowCase{
				name: "hostile " + name, row: row, vars: v, want: "1",
				// everything else is right, so a row that ignored the bad value would print 0
				conf: conf("10.0.0.5"), sources: following("10.0.0.5"),
			})
		}
	}
	for _, c := range cases {
		t.Run(c.row+" "+c.name, func(t *testing.T) {
			t.Parallel()
			rc, out, marker := ntpClientRowRun(t, ntpClientRow(t, s.Rows, c.row), c)
			if _, err := os.Lstat(marker); err == nil {
				t.Fatalf("the row ran a value of the inventory as a command (rc=%d, stdout %q)", rc, out)
			}
			if rc != 0 || out != c.want {
				t.Fatalf("printed %q with rc=%d, want %s", out, rc, c.want)
			}
		})
	}
}

// The oracle of the hostile cases above: with the character check left out of the Jinja, the very
// same value does run as a command, so the cases that print 1 and create no file are the guard
// working and not a value that cannot reach the shell at all.
func TestRegression_NTPClientRowsOracleRunsHostileValueWithoutTheGuard(t *testing.T) {
	t.Parallel()
	requireAnsibleAdHoc(t)
	s, err := Parse(ntpClientSpecPath)
	if err != nil {
		t.Fatal(err)
	}
	guarded := regexp.MustCompile(`\{\{ servers \| join\(" "\) if servers \| reject\(.*?\) \| list \| length == 0 else "" \}\}`)
	for _, id := range []string{"C3", "C5"} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			row := ntpClientRow(t, s.Rows, id)
			if len(guarded.FindAllString(row, -1)) != 1 {
				t.Fatalf("%s: the guarded join is not in the row once", id)
			}
			unguarded := guarded.ReplaceAllString(row, `{{ servers | join(" ") }}`)
			// The shell code inside the row (case "$w" ...) still stops the unguarded value at the end,
			// but the assignment has run by then; that is the whole harm of the missing guard.
			c := ntpClientRowCase{
				row: id, conf: ntpClientRowManaged, sources: ntpClientFollowingLine("10.0.0.5"),
				vars: `ntp_client_servers: ["10.0.0.5'; touch @MARKER@; echo '"]`,
			}
			_, _, marker := ntpClientRowRun(t, unguarded, c)
			if _, err := os.Lstat(marker); err != nil {
				t.Fatalf("the unguarded row did not run the hostile value (%v): this test cannot tell a guard from a value that never arrives", err)
			}
			// and the real row, same inventory: 1 and no file (the cases above)
			_, out, marker := ntpClientRowRun(t, row, c)
			if _, err := os.Lstat(marker); err == nil || out != "1" {
				t.Fatalf("the real row printed %q and left the marker %v", out, err == nil)
			}
		})
	}
}

func ntpClientFollowingLine(name string) string {
	return strings.ReplaceAll(ntpClientFollowing, "%s", name) + "\n"
}

// C4 has no Jinja: it compares the file with the running daemon, and runs as written against a
// temporary chrony.conf and a chronyc that prints captured lines.
func TestRegression_NTPClientRowC4(t *testing.T) {
	t.Parallel()
	s, err := Parse(ntpClientSpecPath)
	if err != nil {
		t.Fatal(err)
	}
	c4 := ntpClientRow(t, s.Rows, "C4")
	if strings.Contains(c4, "{{") || strings.Contains(c4, "{%") {
		t.Fatal("C4 has Jinja: it is run raw here")
	}
	managed := "# Managed by pilot: ntp-client (x)\nserver 10.0.0.5 iburst maxpoll 6\nrtcsync\n"
	good := ntpClientFollowingLine("10.0.0.5")
	for _, c := range []struct{ name, conf, sources, want string }{
		{"daemon runs the file", managed, good, "0"},
		{"daemon runs an older file", managed, ntpClientFollowingLine("192.0.2.1"), "1"},
		{"daemon has an extra source", managed, good + strings.ReplaceAll(ntpClientSilent, "%s", "192.0.2.1") + "\n", "1"},
		{"no server and no daemon", "rtcsync\n", "", "1"},
		{"daemon stopped, captured 506 line", managed, ntpClientStoppedChronyc + "\n", "1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rc, out, _ := ntpClientRowRun(t, c4, ntpClientRowCase{conf: c.conf, sources: c.sources, raw: true})
			if rc != 0 || out != c.want {
				t.Fatalf("printed %q with rc=%d, want %s", out, rc, c.want)
			}
		})
	}
}

// ntpClientDesiredDrift is what ties the two places the desired server list is computed together:
// the apply playbook's `NTP client — resolve the servers` and the Jinja at the head of every row that
// compares with the list. It returns an error unless each such row (exactly C3 and C5) starts with
// the derivation of the playbook, character for character, and G3's character set, and then checks
// the list with that set before the shell sees it.
func ntpClientDesiredDrift(apply []byte, rows []Row) error {
	var plays []map[string]any
	if err := yaml.Unmarshal(apply, &plays); err != nil {
		return err
	}
	var tmpl, charset string
	for _, raw := range plays[0]["pre_tasks"].([]any) {
		task := raw.(map[string]any)
		switch task["name"] {
		case "NTP client — resolve the servers":
			tmpl = task["ansible.builtin.set_fact"].(map[string]any)["ntp_client_server_list"].(string)
		case "Gate G3: at least one usable NTP server":
			for _, cond := range task["ansible.builtin.assert"].(map[string]any)["that"].([]any) {
				if m := regexp.MustCompile(`reject\('match', '([^']+)'\)`).FindStringSubmatch(cond.(string)); m != nil {
					charset = m[1]
				}
			}
		}
	}
	derivation, ok := strings.CutSuffix(tmpl, " {{ servers }}")
	if !ok || charset == "" {
		return fmt.Errorf("apply: the derivation %q or G3's character set %q is not there", tmpl, charset)
	}
	want := "w='" + derivation + `{{ servers | join(" ") if servers | reject("match", "` + charset + `") | list | length == 0 else "" }}' sh -c 'case "$w" in "") echo 1; exit;; *[!A-Za-z0-9.:\ -]*) echo 1; exit;; esac; `
	var with []string
	for _, r := range rows {
		if strings.Contains(r.Command, "{{") || strings.Contains(r.Command, "{%") {
			with = append(with, r.ID)
			if !strings.HasPrefix(r.Command, want) {
				return fmt.Errorf("%s does not start with the derivation of the apply playbook and G3's check", r.ID)
			}
		}
	}
	if strings.Join(with, ",") != "C3,C5" {
		return fmt.Errorf("the rows with Jinja are %v, want C3,C5", with)
	}
	return nil
}

func TestRegression_NTPClientDesiredListHasOneDefinition(t *testing.T) {
	t.Parallel()
	apply, err := os.ReadFile("../../playbooks/apply/ntp-client-apply.yml")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(ntpClientSpecPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ntpClientDesiredDrift(apply, s.Rows); err != nil {
		t.Fatal(err)
	}
	rowsWith := func(f func(Row) Row) []Row {
		out := make([]Row, len(s.Rows))
		for i, r := range s.Rows {
			out[i] = f(r)
		}
		return out
	}
	only := func(id string, edit func(string) string) []Row {
		return rowsWith(func(r Row) Row {
			if r.ID == id {
				r.Command = edit(r.Command)
			}
			return r
		})
	}
	// Each mutation is a way the copies could drift apart; the check must see every one.
	for name, mutation := range map[string]struct {
		apply []byte
		rows  []Row
	}{
		"apply fallback": {[]byte(strings.Replace(string(apply), "default(h, true)", "default(h)", 1)), s.Rows},
		"apply group":    {[]byte(strings.Replace(string(apply), `groups.get("ntp", [])`, `groups.get("ntp-server", [])`, 1)), s.Rows},
		"apply charset":  {[]byte(strings.Replace(string(apply), "[A-Za-z0-9.:-]*", "[A-Za-z0-9.:_-]*", 1)), s.Rows},
		"apply split":    {[]byte(strings.Replace(string(apply), `split(" ")`, `split(",")`, 1)), s.Rows},
		"C5 group": {apply, only("C5", func(c string) string {
			return strings.Replace(c, `groups.get("ntp", [])`, `groups.get("ntp-server", [])`, 1)
		})},
		"C3 fallback": {apply, only("C3", func(c string) string { return strings.Replace(c, "default(h, true)", "default(h)", 1) })},
		"C3 no charset": {apply, only("C3", func(c string) string {
			return strings.Replace(c, ` if servers | reject("match", "^[A-Za-z0-9]([A-Za-z0-9.:-]*[A-Za-z0-9])?$") | list | length == 0 else ""`, "", 1)
		})},
		"C5 no case guard": {apply, only("C5", func(c string) string { return strings.Replace(c, `*[!A-Za-z0-9.:\ -]*) echo 1; exit;;`, `*) :;;`, 1) })},
		"C4 gets Jinja":    {apply, only("C4", func(c string) string { return "w='{{ x }}' " + c })},
		"C6 gets Jinja":    {apply, only("C6", func(c string) string { return "w='{%- set x = 1 -%}' " + c })},
		"C3 lost":          {apply, only("C3", func(c string) string { return "sh -c 'echo 0'" })},
	} {
		if err := ntpClientDesiredDrift(mutation.apply, mutation.rows); err == nil {
			t.Errorf("%s: the drift was not detected", name)
		}
	}
}
