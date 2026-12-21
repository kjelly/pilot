package spec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Behaviour of the callers of the pinned start-time helpers (kjelly/pilot#534; the lint is
// pinned_helper_callers_utc_regression_test.go). The helpers' digests are pinned (#502; only the delivery helper has a
// declared successor, #593, and its start-time read is unchanged) and read when
// rsyslog started from `systemctl show --timestamp=us -p ActiveEnterTimestamp --value rsyslog` and
// `date -d`, in whatever zone the caller runs in. Here the real pilot-siem-relp-check runs (its bytes
// unchanged, its one path constant moved under the host directory) behind the callers' production
// text, rendered from the real playbooks, against the fake systemctl of
// systemd_timestamp_utc_behavior_test.go with the host zone Asia/Taipei and a date(1) that reads a
// zone abbreviation from a US table (what uutils date does): before the fix the start time is read
// 14 h late and a config newer than rsyslog is judged current.

// relpCheckZoneConstant is the one path constant of the pinned helper that the tests move.
const relpCheckZoneConstant = "/etc/rsyslog.d/pilot-relp-"

// installRelpCheck puts pilot-siem-relp-check under <host>/libexec. "real" is a wrapper that records
// $TZ and the arguments and runs the pinned helper under python3 (the bytes of the repository file,
// with relpCheckZoneConstant moved under the host directory: the substitution is reversed to prove
// nothing else differs); "stub" records and exits with $TS_HELPER_RC (default 0).
func (h *tsHost) installRelpCheck(t *testing.T, mode string) {
	t.Helper()
	dir := filepath.Join(h.dir, "libexec")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	record := "#!/bin/sh\nprintf '%s\\t%s\\n' \"${TZ-unset}\" \"$*\" >> \"$TS_DIR/helper-calls\"\n"
	body := record + "exit \"${TS_HELPER_RC:-0}\"\n"
	if mode == "real" {
		raw, err := os.ReadFile(filepath.Join("..", "..", "playbooks", "files", "pilot-siem-relp-check"))
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(raw), relpCheckZoneConstant); n != 1 {
			t.Fatalf("the pinned helper has %d occurrences of %s, want 1 (the helper changed: update this test and the lint)", n, relpCheckZoneConstant)
		}
		moved := filepath.Join(h.dir, "etc", "rsyslog.d", "pilot-relp-")
		adapted := strings.Replace(string(raw), relpCheckZoneConstant, moved, 1)
		if strings.Replace(adapted, moved, relpCheckZoneConstant, 1) != string(raw) {
			t.Fatal("the adapted helper differs from the pinned bytes by more than the path constant")
		}
		copyPath := filepath.Join(dir, "relp-check.py")
		if err := os.WriteFile(copyPath, []byte(adapted), 0o644); err != nil {
			t.Fatal(err)
		}
		body = record + "exec python3 " + copyPath + " \"$@\"\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "pilot-siem-relp-check"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// inPlaceHelper is inPlace plus the helper's directory.
func (h *tsHost) inPlaceHelper(script string) string {
	return strings.ReplaceAll(h.inPlace(script), "/usr/local/libexec/", filepath.Join(h.dir, "libexec")+"/")
}

// writeProfile writes /etc/rsyslog.d/pilot-relp-<role>/profile.json (RELP disabled, the config file
// under the host's conf directory) with the given mtime, and the three PEM files the retire task
// removes.
func (h *tsHost) writeProfile(t *testing.T, role, conf string, mtime time.Time) {
	t.Helper()
	dir := filepath.Join(h.dir, "etc", "rsyslog.d", "pilot-relp-"+role)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"role": role, "enabled": false, "port": 6514, "config": filepath.Join(h.dir, "conf", conf)})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca", "cert", "key"} {
		if err := os.WriteFile(filepath.Join(dir, name+".pem"), []byte("# not a secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// helperCalls returns what the relp-check wrapper recorded: one {TZ, arguments} pair per call.
func (h *tsHost) helperCalls(t *testing.T) [][2]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(h.dir, "helper-calls"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var calls [][2]string
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		tz, args, _ := strings.Cut(line, "\t")
		calls = append(calls, [2]string{tz, args})
	}
	return calls
}

// tsCheckUnreadableSetup fails the test when the file of an unreadable-start-time case is not older
// than today's midnight in the zone and than every reading of a foreign stamp (see tsUnreadableFile).
func tsCheckUnreadableSetup(t *testing.T, zone string, mtime time.Time) {
	t.Helper()
	loc := mustZone(t, zone)
	y, m, d := time.Now().In(loc).Date()
	if midnight := time.Date(y, m, d, 0, 0, 0, 0, loc); !mtime.Before(midnight) {
		t.Fatalf("test setup: the file (%v) is not older than today's midnight in %s (%v)", mtime, zone, midnight)
	}
	if !mtime.Before(tsInstant.Add(-14 * time.Hour)) {
		t.Fatalf("test setup: the file (%v) is not older than every reading of a foreign stamp", mtime)
	}
}

// pinnedHelperModels are the systemd models the helper-backed cases run against. `reject` (systemd
// 239) is not among them: the pinned helper itself asks for --timestamp=us without a fallback, so on
// such a host it fails whatever the caller does (a limit of the pinned bytes, #502: relp-check has no successor).
func pinnedHelperModels(t *testing.T) []tsModel {
	t.Helper()
	return []tsModel{tsModelNamed(t, "honour"), tsModelNamed(t, "backport"), tsModelNamed(t, "ignore")}
}

func tsProbeNamed(t *testing.T, key string) tsProbe {
	t.Helper()
	for _, p := range tsProbes {
		if p.key == key {
			return p
		}
	}
	t.Fatalf("no probe %q", key)
	return tsProbe{}
}

// TestRegression_PinnedHelperProfileBranchReadsRsyslogStartUnderUTC is the profile.json branch of
// audit-log-forwarding Step 9a and log-server Step 6a: with an RELP profile on the host, the check is
// the pinned `pilot-siem-relp-check pending <role>`, run for real. It is asked the same questions as
// the other branch (TestRegression_SystemdStartTimeProbesReadUTCAndFailClosed): an hour and half a
// second either side, and every way the start time can be unreadable. A start time that cannot be
// read is `pending` (rsyslog is restarted) and exit 0, never "today's midnight" (`date -d ""`,
// which the helper would read) and never the helper's own exit 1.
func TestRegression_PinnedHelperProfileBranchReadsRsyslogStartUnderUTC(t *testing.T) {
	tools := tsRequireTools(t, "ansible-playbook", "python3", "sh", "date", "awk", "find", "stat")
	rendered := tsRender(t)
	dates := tsDates(t, tools)
	targets := []struct{ key, role, conf string }{
		{"audit9a", "sender", "99-siem-forward.conf"},
		{"log6a", "receiver", "10-siem-receiver.conf"},
	}
	ran := 0
	for _, target := range targets {
		p := tsProbeNamed(t, target.key)
		script, exe := rendered[p.key][0], rendered[p.key][1]
		t.Run(p.key, func(t *testing.T) {
			for _, model := range pinnedHelperModels(t) {
				for _, date := range dates {
					for _, z := range tsZones {
						for _, c := range tsCases() {
							if c.only != "" {
								continue
							}
							t.Run(model.name+"/"+date.name+"/"+z.dir+"/"+c.name, func(t *testing.T) {
								h := newTSHost(t, date, tools["date"])
								h.installRelpCheck(t, "real")
								mtime := c.file(model.started(tsInstant))
								if c.mode != "" {
									tsCheckUnreadableSetup(t, z.tz, mtime)
								}
								h.touch(t, p.file, mtime)
								h.writeProfile(t, target.role, target.conf, mtime)
								out, errOut, rc := tsRun(t, h.env(z.tz, model, c.mode, c.ss), exe, "-c", h.inPlaceHelper(script))
								if want := c.verdict(p); out != want || rc != 0 {
									t.Errorf("%s with an RELP profile printed %q (exit %d, stderr %q), want %q and exit 0", p.key, out, rc, errOut, want)
								}
							})
							ran++
						}
					}
				}
			}
		})
	}
	if ran < 100 {
		t.Errorf("the matrix ran %d cases, want at least 100", ran)
	}
}

// TestPinnedRelpCheckProfileBranchIsReached proves the matrix above exercises the helper: on a host
// with an RELP profile and a readable start time, the wrapper is called once with the pending mode
// and the role, under TZ=UTC; without a profile it is not called at all.
func TestPinnedRelpCheckProfileBranchIsReached(t *testing.T) {
	tools := tsRequireTools(t, "ansible-playbook", "python3", "sh", "date", "awk", "find", "stat")
	rendered := tsRender(t)
	for _, c := range []struct{ key, role, conf, args string }{
		{"audit9a", "sender", "99-siem-forward.conf", "pending sender"},
		{"log6a", "receiver", "10-siem-receiver.conf", "pending receiver"},
	} {
		p := tsProbeNamed(t, c.key)
		script, exe := rendered[p.key][0], rendered[p.key][1]
		model, zone := tsModelNamed(t, "honour"), "Asia/Taipei"
		for _, withProfile := range []bool{true, false} {
			h := newTSHost(t, tsDate{name: "date"}, tools["date"])
			h.installRelpCheck(t, "real")
			mtime := model.started(tsInstant).Add(-time.Hour)
			h.touch(t, p.file, mtime)
			if withProfile {
				h.writeProfile(t, c.role, c.conf, mtime)
			}
			if out, errOut, rc := tsRun(t, h.env(zone, model, "", ""), exe, "-c", h.inPlaceHelper(script)); out != "" || rc != 0 {
				t.Fatalf("%s printed %q (exit %d, stderr %q) for a config older than rsyslog's start", c.key, out, rc, errOut)
			}
			calls := h.helperCalls(t)
			switch {
			case withProfile && (len(calls) != 1 || calls[0] != [2]string{"UTC", c.args}):
				t.Errorf("%s with a profile: helper calls %v, want exactly [{UTC %s}]", c.key, calls, c.args)
			case !withProfile && len(calls) != 0:
				t.Errorf("%s without a profile called the helper: %v", c.key, calls)
			}
		}
	}
}

// TestPinnedRelpCheckHelperLimitsAreWhatTheCallersGuardAgainst records what the pinned helper does
// when it is not given a UTC start time, which is why its callers set TZ=UTC and refuse an unreadable
// start time themselves (the relp-check bytes cannot change: #502). If this test fails because the helper now
// does better, revisit pinned_helper_callers_utc_regression_test.go and the callers' pre-checks
// together with #502.
func TestPinnedRelpCheckHelperLimitsAreWhatTheCallersGuardAgainst(t *testing.T) {
	tools := tsRequireTools(t, "python3", "sh", "date")
	zoneTable := tsDate{name: "us-zone-table", wrapper: strings.Replace(tsZoneTableDate, "REAL_DATE", tools["date"], 1)}
	model := tsModelNamed(t, "honour")
	run := func(zone, mode string, file time.Time, viaEnv bool) string {
		t.Helper()
		h := newTSHost(t, zoneTable, tools["date"])
		h.installRelpCheck(t, "real")
		h.touch(t, "conf/99-siem-forward.conf", file)
		h.writeProfile(t, "sender", "99-siem-forward.conf", file)
		argv := []string{filepath.Join(h.dir, "libexec", "pilot-siem-relp-check"), "pending", "sender"}
		if viaEnv {
			argv = append([]string{"env", "TZ=UTC"}, argv...)
		}
		out, errOut, rc := tsRun(t, h.env(zone, model, mode, ""), argv[0], argv[1:]...)
		if rc != 0 {
			t.Fatalf("helper exit %d: %q %q", rc, out, errOut)
		}
		return out
	}
	newer := model.started(tsInstant).Add(time.Hour)
	if got := run("Asia/Taipei", "", newer, false); got != "" {
		t.Errorf("the pinned helper without TZ=UTC in Asia/Taipei printed %q: the defect of #534 is gone from the helper, revisit the callers", got)
	}
	if got := run("Asia/Taipei", "", newer, true); got != "pending" {
		t.Errorf("the pinned helper under TZ=UTC printed %q, want pending", got)
	}
	tsCheckUnreadableSetup(t, "Asia/Taipei", tsUnreadableFile())
	if got := run("Asia/Taipei", "never", tsUnreadableFile(), true); got != "" {
		t.Errorf("the pinned helper read an empty start time and printed %q: it no longer reads it as today's midnight, revisit the callers' pre-checks", got)
	}
}

// showTZ renders a TZ the harness reported: nil is "unset".
func showTZ(tz *string) string {
	if tz == nil {
		return "(unset)"
	}
	return *tz
}

// withEnv returns env with the named variable set (or removed, when value is nil).
func withEnv(env []string, name string, value *string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, name+"=") {
			out = append(out, kv)
		}
	}
	if value != nil {
		out = append(out, name+"="+*value)
	}
	return out
}

// TestRegression_LogServerStep7RunsTheReceiverCheckUnderUTC is log-server Step 7 with an RELP profile
// on the host: it runs `pilot-siem-relp-check receiver`, and that helper reads rsyslog's start time
// with whatever TZ it is given. A stub records the TZ and the arguments of each call (the real
// helper's `receiver` mode needs a live rsyslogd's /proc and TLS material).
func TestRegression_LogServerStep7RunsTheReceiverCheckUnderUTC(t *testing.T) {
	tools := tsRequireTools(t, "ansible-playbook", "sh", "date", "awk", "find", "stat")
	rendered := tsRender(t)
	p := tsProbeNamed(t, "log7")
	script, exe := rendered[p.key][0], rendered[p.key][1]
	one := func(tz, args string) [][2]string { return [][2]string{{tz, args}} }
	cases := []struct {
		name   string
		mode   string
		file   func(started time.Time) time.Time
		helper string // TS_HELPER_RC
		want   string
		calls  [][2]string
		sanity bool
	}{
		{name: "config older than the start, helper passes", file: func(s time.Time) time.Time { return s.Add(-time.Hour) }, want: "ok", calls: one("UTC", "receiver")},
		{name: "config older than the start, helper fails", file: func(s time.Time) time.Time { return s.Add(-time.Hour) }, helper: "1", want: "not-listening", calls: one("UTC", "receiver")},
		{name: "config newer than the start: no helper call", file: func(s time.Time) time.Time { return s.Add(time.Hour) }, want: "pending-restart"},
		{name: "start time unreadable (never active)", mode: "never", file: func(time.Time) time.Time { return tsUnreadableFile() }, want: "unknown", calls: one("UTC", "receiver"), sanity: true},
		{name: "start time unreadable (foreign zone)", mode: "foreign", file: func(time.Time) time.Time { return tsUnreadableFile() }, want: "unknown", calls: one("UTC", "receiver"), sanity: true},
	}
	for _, model := range []tsModel{tsModelNamed(t, "honour"), tsModelNamed(t, "ignore")} {
		for _, date := range tsDates(t, tools) {
			for _, z := range tsZones {
				for _, c := range cases {
					t.Run(model.name+"/"+date.name+"/"+z.dir+"/"+c.name, func(t *testing.T) {
						h := newTSHost(t, date, tools["date"])
						h.installRelpCheck(t, "stub")
						mtime := c.file(model.started(tsInstant))
						if c.sanity {
							tsCheckUnreadableSetup(t, z.tz, mtime)
						}
						h.touch(t, p.file, mtime)
						h.writeProfile(t, "receiver", "10-siem-receiver.conf", mtime)
						env := h.env(z.tz, model, c.mode, "")
						if c.helper != "" {
							env = append(env, "TS_HELPER_RC="+c.helper)
						}
						out, errOut, rc := tsRun(t, env, exe, "-c", h.inPlaceHelper(script))
						if out != c.want || rc != 0 {
							t.Errorf("Step 7 printed %q (exit %d, stderr %q), want %q and exit 0", out, rc, errOut, c.want)
						}
						got := h.helperCalls(t)
						if len(got) != len(c.calls) || (len(got) == 1 && got[0] != c.calls[0]) {
							t.Errorf("helper calls %v, want %v", got, c.calls)
						}
					})
				}
			}
		}
	}
}

// retireTasks loads tasks/rsyslog-relp-retire.yml with the helper's and the profile's directories
// moved under the host directory.
func retireTasks(t *testing.T, h *tsHost) []any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "playbooks", "apply", "tasks", "rsyslog-relp-retire.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(raw), "/usr/local/libexec/", filepath.Join(h.dir, "libexec")+"/")
	text = strings.ReplaceAll(text, "/etc/rsyslog.d/", filepath.Join(h.dir, "etc", "rsyslog.d")+"/")
	path := filepath.Join(h.dir, "retire.yml")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	tasks, ok := loadYAML(t, path).([]any)
	if !ok || len(tasks) == 0 {
		t.Fatal("tasks/rsyslog-relp-retire.yml is not a list of tasks")
	}
	return tasks
}

// retireProbe returns the shell text of the task that checks the start time is readable before the
// helper runs ("" when the file has no such task).
func retireProbe(tasks []any) string {
	for _, raw := range tasks {
		task, _ := raw.(map[string]any)
		switch shell := task["ansible.builtin.shell"].(type) {
		case string:
			return shell
		case map[string]any:
			cmd, _ := shell["cmd"].(string)
			return cmd
		}
	}
	return ""
}

// TestRegression_RsyslogRelpRetireReadsTheStartTimeUnderUTCAndFailsClosed is tasks/rsyslog-relp-retire.yml,
// which deletes the role's TLS key material once `pilot-siem-relp-check receiver|sender-config`
// shows that rsyslog runs the non-RELP config. The helper decides "rsyslog runs the current config"
// from the start time it reads: a wrong or empty reading (`date -d ""` is today's midnight) makes it
// say yes and the keys are removed while rsyslog still has the old config. So the task file first
// checks the start time is readable as a UTC stamp and fails otherwise, and runs the helper under
// TZ=UTC. The probe is run through the matrix of zones, dates and systemd models; the file is run
// by ansible-playbook for the sequencing (a failed task keeps the keys, the helper sees TZ=UTC).
func TestRegression_RsyslogRelpRetireReadsTheStartTimeUnderUTCAndFailsClosed(t *testing.T) {
	tools := tsRequireTools(t, "ansible-playbook", "python3", "sh", "date")
	modes := []struct {
		name, mode string
		readable   bool
	}{
		{"readable", "", true},
		{"never active: empty answer", "never", false},
		{"never active on systemd 249.11: n/a", "na", false},
		{"systemctl fails", "fail", false},
		{"a zone abbreviation instead of UTC", "foreign", false},
		{"a UTC suffix on something that is not a date", "garbage", false},
	}
	h0 := newTSHost(t, tsDate{name: "date"}, tools["date"])
	probe := retireProbe(retireTasks(t, h0))
	if probe == "" {
		t.Fatal("tasks/rsyslog-relp-retire.yml has no task that checks the rsyslog start time is readable before the helper runs")
	}
	for _, model := range tsModels {
		for _, date := range tsDates(t, tools) {
			for _, z := range tsZones {
				for _, m := range modes {
					t.Run(model.name+"/"+date.name+"/"+z.dir+"/"+m.name, func(t *testing.T) {
						h := newTSHost(t, date, tools["date"])
						out, errOut, rc := tsRun(t, h.env(z.tz, model, m.mode, ""), "/bin/sh", "-c", probe)
						if m.readable && rc != 0 {
							t.Errorf("the probe failed (exit %d, %q %q) for a readable UTC start time", rc, out, errOut)
						}
						if !m.readable && rc == 0 {
							t.Errorf("the probe passed (stdout %q) for an unreadable start time (%s)", out, m.name)
						}
					})
				}
			}
		}
	}

	// The task file itself, under ansible-playbook: Asia/Taipei and the date that reads CST as US Central.
	taipei := tsZones[0]
	zoneTable := tsDate{name: "us-zone-table", wrapper: strings.Replace(tsZoneTableDate, "REAL_DATE", tools["date"], 1)}
	honour := tsModelNamed(t, "honour")
	e2e := []struct {
		name, role, mode, helperRC string
		wantFailed, wantRemoved    bool
		wantCalls                  [][2]string
	}{
		{name: "receiver, readable", role: "receiver", wantRemoved: true, wantCalls: [][2]string{{"UTC", "receiver"}}},
		{name: "sender, readable", role: "sender", wantRemoved: true, wantCalls: [][2]string{{"UTC", "sender-config"}}},
		{name: "receiver, helper fails", role: "receiver", helperRC: "1", wantFailed: true, wantCalls: [][2]string{{"UTC", "receiver"}}},
		{name: "receiver, never active", role: "receiver", mode: "never", wantFailed: true},
		{name: "receiver, n/a", role: "receiver", mode: "na", wantFailed: true},
		{name: "receiver, systemctl fails", role: "receiver", mode: "fail", wantFailed: true},
		{name: "receiver, foreign zone", role: "receiver", mode: "foreign", wantFailed: true},
		{name: "sender, never active", role: "sender", mode: "never", wantFailed: true},
	}
	for _, c := range e2e {
		t.Run("ansible/"+c.name, func(t *testing.T) {
			h := newTSHost(t, zoneTable, tools["date"])
			h.installRelpCheck(t, "stub")
			mtime := honour.started(tsInstant).Add(-time.Hour)
			h.writeProfile(t, c.role, "99-siem-forward.conf", mtime)
			env := h.env(taipei.tz, honour, c.mode, "")
			if c.helperRC != "" {
				env = append(env, "TS_HELPER_RC="+c.helperRC)
			}
			for _, kv := range env {
				k, v, _ := strings.Cut(kv, "=")
				// ansible-core refuses a locale that is not UTF-8, so LC_ALL=C of the direct runs is not set here.
				if k != "LC_ALL" && os.Getenv(k) != v {
					t.Setenv(k, v)
				}
			}
			tasks := append(retireTasks(t, h), showTask([]string{"siem_tls_role"}))
			_, failed := tryInventoryPlay(t, "retire", map[string]any{"siem_tls_role": c.role}, tasks, nil)
			if (failed != "") != c.wantFailed {
				t.Errorf("failed task %q, want a failure: %v", failed, c.wantFailed)
			}
			for _, name := range []string{"ca", "cert", "key"} {
				_, err := os.Stat(filepath.Join(h.dir, "etc", "rsyslog.d", "pilot-relp-"+c.role, name+".pem"))
				if gone := os.IsNotExist(err); gone != c.wantRemoved {
					t.Errorf("%s.pem removed = %v, want %v", name, gone, c.wantRemoved)
				}
			}
			got := h.helperCalls(t)
			if len(got) != len(c.wantCalls) || (len(got) == 1 && got[0] != c.wantCalls[0]) {
				t.Errorf("helper calls %v, want %v", got, c.wantCalls)
			}
		})
	}
}

// pinnedQueueConfig is a forwarding fragment that passes the queue contract of pilot-siem-queue-check
// and the desired-transport check of the pinned helper for a sender with RELP disabled.
func pinnedQueueConfig() string {
	action := func(name string) string {
		return `action(name="` + name + `" type="omfwd" target="siem-log-server" port="6514" protocol="tcp" ` +
			`queue.type="LinkedList" queue.filename="` + name + `" queue.saveOnShutdown="on" queue.size="10000" ` +
			`queue.highWatermark="8000" queue.lowWatermark="2000" queue.maxDiskSpace="256m" queue.maxFileSize="1m" ` +
			`queue.discardSeverity="8" action.resumeRetryCount="-1" action.resumeInterval="1" ` +
			`action.resumeIntervalMax="10" ResendLastMSGOnReconnect="on" queue.spoolDirectory="/var/spool/rsyslog/pilot-siem")`
	}
	return "local6.* " + action("siem_audit") + "\nauth,authpriv.* " + action("siem_auth") + "\n"
}

// queueCheckHarness runs check() of pilot-siem-queue-check as far as the in-process call of the pinned
// helper's check_config (which reads rsyslog's start time through service_state), with the pinned
// helper's real bytes behind runpy, and prints what that call saw: the TZ it ran under, whether it
// refused, and the TZ afterwards. rsyslog_started() (kjelly/pilot#408) runs after check_config and
// would hide the verdict of check_config, so the harness stops right after it.
const queueCheckHarness = `import json, os, pathlib, runpy, sys
queue_path, helper_path, conf, directory = sys.argv[1:5]
q = runpy.run_path(queue_path)
real = runpy.run_path(helper_path)
profile = {'role': 'sender', 'enabled': False, 'port': 6514, 'config': conf, 'directory': pathlib.Path(directory)}
outcome = {}
class Stop(Exception):
    pass
def check_config(p):
    outcome['reached'] = True
    outcome['tz'] = os.environ.get('TZ')
    try:
        real['check_config'](p)
        outcome['check_config'] = 'ok'
    except Exception as e:
        outcome['check_config'] = type(e).__name__ + ': ' + str(e)
    raise Stop()
transport = dict(real)
transport['read_profile'] = lambda role: profile
transport['check_config'] = check_config
runpy.run_path = lambda path, *a, **k: transport
orig_is_dir = pathlib.Path.is_dir
pathlib.Path.is_dir = lambda self: str(self) == '/var/spool/rsyslog/pilot-siem' or orig_is_dir(self)
q['check'].__globals__['CONFIG'] = pathlib.Path(conf)
try:
    q['check'](['local6', 'auth'])
except Stop:
    pass
except Exception as e:
    outcome['early'] = type(e).__name__ + ': ' + str(e)
outcome['tz_after'] = os.environ.get('TZ')
print(json.dumps(outcome))
`

// TestRegression_SiemQueueCheckRunsThePinnedTransportCheckUnderUTCBehaviour is the behaviour of
// check() of pilot-siem-queue-check: its in-process call of the pinned helper's check_config must see
// a config newer than rsyslog's start as "not loaded" in every zone and with every date, run under
// TZ=UTC, and leave the caller's TZ as it was (set, or unset), also when check_config raises.
func TestRegression_SiemQueueCheckRunsThePinnedTransportCheckUnderUTCBehaviour(t *testing.T) {
	tools := tsRequireTools(t, "python3", "sh", "date")
	queue, err := filepath.Abs(filepath.Join("..", "..", "playbooks", "files", "pilot-siem-queue-check"))
	if err != nil {
		t.Fatal(err)
	}
	helper, err := filepath.Abs(filepath.Join("..", "..", "playbooks", "files", "pilot-siem-relp-check"))
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		Reached     bool    `json:"reached"`
		TZ          *string `json:"tz"`
		CheckConfig string  `json:"check_config"`
		TZAfter     *string `json:"tz_after"`
		Early       string  `json:"early"`
	}
	run := func(t *testing.T, h *tsHost, env []string, file time.Time) outcome {
		t.Helper()
		conf := filepath.Join(h.dir, "conf", "99-siem-forward.conf")
		if err := os.WriteFile(conf, []byte(pinnedQueueConfig()), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(conf, file, file); err != nil {
			t.Fatal(err)
		}
		h.writeProfile(t, "sender", "99-siem-forward.conf", file)
		out, errOut, rc := tsRun(t, env, tools["python3"], "-c", queueCheckHarness, queue, helper, conf, filepath.Join(h.dir, "etc", "rsyslog.d", "pilot-relp-sender"))
		if rc != 0 {
			t.Fatalf("harness exit %d: %s %s", rc, out, errOut)
		}
		var got outcome
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("harness output %q: %v", out, err)
		}
		if got.Early != "" || !got.Reached {
			t.Fatalf("check() stopped before the pinned check_config: %+v (the fixture config no longer satisfies the queue contract?)", got)
		}
		return got
	}
	const notLoaded = "ValueError: rsyslog has not loaded the current transport/TLS files"
	for _, model := range pinnedHelperModels(t) {
		for _, date := range tsDates(t, tools) {
			for _, z := range tsZones {
				for _, c := range []struct {
					name string
					file func(started time.Time) time.Time
					want string
				}{
					{"config an hour newer than the start", func(s time.Time) time.Time { return s.Add(time.Hour) }, notLoaded},
					{"config an hour older than the start", func(s time.Time) time.Time { return s.Add(-time.Hour) }, "ok"},
				} {
					t.Run(model.name+"/"+date.name+"/"+z.dir+"/"+c.name, func(t *testing.T) {
						h := newTSHost(t, date, tools["date"])
						got := run(t, h, h.env(z.tz, model, "", ""), c.file(model.started(tsInstant)))
						if got.CheckConfig != c.want {
							t.Errorf("check_config = %q, want %q", got.CheckConfig, c.want)
						}
						if got.TZ == nil || *got.TZ != "UTC" {
							t.Errorf("check_config ran under TZ=%s, want UTC", showTZ(got.TZ))
						}
						if got.TZAfter == nil || *got.TZAfter != z.tz {
							t.Errorf("TZ after check_config = %s, want the caller's %s", showTZ(got.TZAfter), z.tz)
						}
					})
				}
			}
		}
	}
	t.Run("a caller without TZ gets it back unset", func(t *testing.T) {
		h := newTSHost(t, tsDate{name: "date"}, tools["date"])
		model := tsModelNamed(t, "honour")
		env := withEnv(h.env("UTC", model, "", ""), "TZ", nil)
		got := run(t, h, env, model.started(tsInstant).Add(-time.Hour))
		if got.TZ == nil || *got.TZ != "UTC" || got.TZAfter != nil {
			t.Errorf("TZ during = %s, after = %s; want UTC during and unset after", showTZ(got.TZ), showTZ(got.TZAfter))
		}
	})
}
