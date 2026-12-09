package spec

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Behaviour of the probes that compare rsyslog's start time with a file's mtime (kjelly/pilot#408),
// run as production writes them: the real task text is read from the real playbook by task name
// (ansible renders the Jinja), and run by the interpreter the task names, /bin/sh, with the PATH
// of a directory of test doubles in front: systemctl, ss and, for the date cases, date.
//
// The probes must get UTC from TZ=UTC, not from --timestamp: upstream `systemctl show` applied
// --timestamp only from systemd 251 (a59e5c625d), so a fake that honoured the option on every
// version would have passed a probe that prints the local zone on a systemd that ignores it. The v249
// and v250 stable branches backported it in 249.11 and 250.4 (Ubuntu 22.04's 249.11 honours it,
// captured on a VM), but a probe must not depend on what a distribution backported. The fake
// systemctl therefore has four models (TS_MODEL), each crossed with the host's zone (TZ) and
// answering from the TZ it is run with:
//
//   - honour: systemd 251 and later. --timestamp=pretty|us|utc|us+utc|unix is applied. The text of
//     every style in every zone is a real capture (testdata/systemd-timestamp, systemd 259.9), and
//     TestSystemdFakeSystemctlMatchesTheCaptures proves the fake prints exactly those files.
//   - backport: systemd 249.11 and 250.4, where the option is applied but `unix` is still
//     "Invalid value: unix.". The text is a real capture on Ubuntu 22.04 (249.11-0ubuntu3.23,
//     testdata/systemd-timestamp/ubuntu-22.04-systemd-249.11), and
//     TestSystemdFakeSystemctlMatchesTheUbuntu2204Capture proves the fake prints exactly those
//     files. 250.4 is the same code by the source (not observed on a host).
//   - ignore: systemd 247, 248, 249.0-249.10 and 250.0-250.3. The option is accepted (unix is
//     not: "Invalid value: unix.") and ignored: whole seconds in the local zone, the default text.
//     A model from the upstream source; not observed on a host.
//   - reject: systemd 239 (EL8). Any --timestamp is "unrecognized option", exit 1. A model from the
//     upstream source and getopt's message; not observed on a host.
//
// A probe is run with
//
//   - the `date` on PATH (uutils on Ubuntu 25.10+, GNU on older hosts and in CI),
//   - a stand-in that reads a trailing zone abbreviation from a fixed US table before it hands the
//     text to the same date, which is what uutils does (CST = UTC-6 whatever TZ says), so the
//     failure is reproduced on a host whose date is GNU, and
//   - a second date, `gnudate`, when the host has one.
//
// Each probe is asked, in each of three zones: is the service older than the file (an hour, and
// half a second where the probe compares at that resolution), is it newer, and what does it say
// when it cannot read the start time at all: a unit that was never active (an empty line, exit 0, on
// systemd 259; `n/a`, exit 0, on 249.11), a systemctl that fails, a zone abbreviation instead of
// UTC, a UTC suffix on something that is not a date. The file in those cases is older than today's midnight and older than every reading a
// foreign stamp can get (min(now-48h, earliest misread-48h)): `date -d ""` is midnight today, and a
// foreign "... CST" read by date lands between the true instant and 14 h after it, so a probe that
// stopped checking for UTC would see a start time later than the file and say "current".

const tsFixtureDir = "testdata/systemd-timestamp"

// tsInstant is the instant every fixture describes: 2026-12-04 01:24:41.700638 UTC.
var tsInstant = time.Date(2026, 12, 4, 1, 24, 41, 700638000, time.UTC)

// tsZones are the zones the fixtures were captured in (directory names write `/` as `-`).
var tsZones = []struct{ tz, dir string }{
	{"Asia/Taipei", "Asia-Taipei"},
	{"UTC", "UTC"},
	{"America/Chicago", "America-Chicago"},
}

// tsModel is one systemd version family the fake systemctl follows.
type tsModel struct {
	name, model string
	// micro is true when the probe's first call (--timestamp=us) gets microseconds: only a systemd
	// that applies the option does.
	micro bool
}

var tsModels = []tsModel{
	{name: "systemd-251-and-later-honours-timestamp", model: "honour", micro: true},
	{name: "systemd-249.11-and-250.4-backport-honours-timestamp-but-not-unix", model: "backport", micro: true},
	{name: "systemd-247-248-249.0-249.10-250.0-250.3-ignores-timestamp", model: "ignore"},
	{name: "systemd-239-rejects-timestamp", model: "reject"},
}

// tsModelNamed returns the model with the given TS_MODEL value.
func tsModelNamed(t *testing.T, model string) tsModel {
	t.Helper()
	for _, m := range tsModels {
		if m.model == model {
			return m
		}
	}
	t.Fatalf("no systemd model %q", model)
	return tsModel{}
}

// started is the instant systemctl reports for a service that started at the given time.
func (m tsModel) started(at time.Time) time.Time {
	if m.micro {
		return at
	}
	return at.Truncate(time.Second)
}

// tsShowStampShell is the shell function every fake systemctl of this package uses for
// `systemctl show ... -p ActiveEnterTimestamp`. It reads TS_MODEL (honour, backport, ignore or
// reject), the TZ it is run with, TS_EPOCH and TS_MICRO (the start time), TS_REAL_DATE (the date it
// formats with) and, for a start time that cannot be read, TS_MODE (never: an empty line, as systemd
// 259 prints for a unit that was never active; na: `n/a`, as 249.11 prints) and TS_FIXTURES. A
// `-p MainPID` question is answered with TS_PID (default 4242), the way a running rsyslog is: the
// helpers that decide whether rsyslog is running ask for it before the start time (kjelly/pilot#534).
const tsShowStampShell = `ts_show_stamp() {
  for a in "$@"; do
    if [ "$a" = MainPID ]; then printf '%s\n' "${TS_PID:-4242}"; return 0; fi
  done
  style=; given=; prev=
  for a in "$@"; do
    case "$prev" in --timestamp) style=$a; given=1 ;; esac
    case "$a" in --timestamp=*) style=${a#--timestamp=}; given=1 ;; esac
    prev=$a
  done
  case "$TS_MODEL" in
    reject) if [ -n "$given" ]; then echo "systemctl: unrecognized option '--timestamp=$style'" >&2; return 1; fi ;;
    ignore) case "$style" in ''|pretty|us|utc|us+utc) style= ;; *) echo "Invalid value: $style." >&2; return 1 ;; esac ;;
    backport) case "$style" in ''|pretty|us|utc|us+utc) ;; *) echo "Invalid value: $style." >&2; return 1 ;; esac ;;
    honour) case "$style" in ''|pretty|us|utc|us+utc|unix) ;; *) echo "Invalid value: $style." >&2; return 1 ;; esac ;;
    *) echo "fake systemctl: TS_MODEL must be honour, backport, ignore or reject, not '$TS_MODEL'" >&2; return 9 ;;
  esac
  case "$TS_MODE" in
    never) cat "$TS_FIXTURES/never-active.stdout"; return 0 ;;
    na) cat "$TS_FIXTURES/ubuntu-22.04-systemd-249.11/never-active.stdout"; return 0 ;;
    fail) cat "$TS_FIXTURES/no-systemd-bus.stderr" >&2; return 1 ;;
    foreign) cat "$TS_FIXTURES/Asia-Taipei/us.stdout"; return 0 ;;
    garbage) printf 'Fri not-a-date UTC\n'; return 0 ;;
  esac
  case "$TZ" in
    UTC) abbr=UTC ;;
    Asia/Taipei|America/Chicago) abbr=CST ;;
    *) echo "fake systemctl: no zone abbreviation for TZ='$TZ'" >&2; return 9 ;;
  esac
  case "$style" in
    unix) printf '@%s\n' "$TS_EPOCH" ;;
    ''|pretty) TZ=$TZ "$TS_REAL_DATE" -d "@$TS_EPOCH" "+%a %Y-%m-%d %H:%M:%S $abbr" ;;
    us) TZ=$TZ "$TS_REAL_DATE" -d "@$TS_EPOCH" "+%a %Y-%m-%d %H:%M:%S.$TS_MICRO $abbr" ;;
    utc) TZ=UTC "$TS_REAL_DATE" -d "@$TS_EPOCH" '+%a %Y-%m-%d %H:%M:%S UTC' ;;
    us+utc) TZ=UTC "$TS_REAL_DATE" -d "@$TS_EPOCH" "+%a %Y-%m-%d %H:%M:%S.$TS_MICRO UTC" ;;
  esac
}
`

// tsFakeSystemctl answers `is-active` with $TS_ACTIVE (an exit status, default 0) and `show` through
// ts_show_stamp. Every call is appended to $TS_DIR/calls.
const tsFakeSystemctl = "#!/bin/sh\n" + tsShowStampShell + `printf '%s\n' "$*" >> "$TS_DIR/calls"
case "$1" in
  is-active) exit "${TS_ACTIVE:-0}" ;;
  show) shift; ts_show_stamp "$@" ;;
  *) echo "unexpected systemctl call: $*" >&2; exit 9 ;;
esac
`

// tsFakeSS is `ss -Hlntp "( sport = :514 )"` with rsyslogd listening (captured on Ubuntu 24.04, the
// same line TestRegression_LogServerReceiverProbes uses), or with nothing listening when TS_SS=none.
const tsFakeSS = `#!/bin/sh
[ "$TS_SS" = none ] && exit 0
printf '%s\n' 'LISTEN 0      25     0.0.0.0:514 0.0.0.0:* users:(("rsyslogd",pid=3844,fd=6))'
`

// tsZoneTableDate is a date(1) that reads a trailing zone abbreviation from a fixed table of US
// zones before it hands the text to the real date (REAL_DATE), as uutils date does.
const tsZoneTableDate = `#!/bin/sh
n=$#; want=
while [ "$n" -gt 0 ]; do
  a=$1; shift; n=$((n - 1))
  if [ -n "$want" ]; then
    want=
    case "$a" in
      *' UTC') a="${a% UTC} +0000" ;;
      *' GMT') a="${a% GMT} +0000" ;;
      *' EST') a="${a% EST} -0500" ;;
      *' EDT') a="${a% EDT} -0400" ;;
      *' CST') a="${a% CST} -0600" ;;
      *' CDT') a="${a% CDT} -0500" ;;
      *' MST') a="${a% MST} -0700" ;;
      *' MDT') a="${a% MDT} -0600" ;;
      *' PST') a="${a% PST} -0800" ;;
      *' PDT') a="${a% PDT} -0700" ;;
    esac
  fi
  if [ "$a" = -d ]; then want=1; fi
  set -- "$@" "$a"
done
exec REAL_DATE "$@"
`

// tsRequireTools fails under CI (or PILOT_REQUIRE_CONTAINER_TESTS=1) when a tool the matrix needs is
// missing, and skips elsewhere, so a missing tool is never a silent pass where the gate runs.
func tsRequireTools(t *testing.T, tools ...string) map[string]string {
	t.Helper()
	paths := map[string]string{}
	for _, tool := range tools {
		path, err := exec.LookPath(tool)
		if err != nil {
			if os.Getenv("CI") != "" || os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
				t.Fatalf("%s is required by this test under CI: %v", tool, err)
			}
			t.Skipf("%s not installed: %v", tool, err)
		}
		paths[tool] = path
	}
	return paths
}

// tsDate is one date(1) the probes run against.
type tsDate struct {
	name string
	// wrapper is the script put first on PATH as `date` ("" = the date on PATH).
	wrapper string
}

// tsDateKind names a date implementation from its --version text.
func tsDateKind(path string) string {
	out, _ := exec.Command(path, "--version").CombinedOutput()
	first, _, _ := strings.Cut(string(out), "\n")
	switch {
	case strings.Contains(first, "uutils"):
		return "uutils"
	case strings.Contains(first, "GNU"):
		return "gnu"
	}
	return "other"
}

// tsDates returns the date(1) flavors this host can run.
func tsDates(t *testing.T, tools map[string]string) []tsDate {
	t.Helper()
	real := tools["date"]
	kind := tsDateKind(real)
	dates := []tsDate{
		{name: "date=" + kind},
		{name: "us-zone-table-over-" + kind, wrapper: strings.Replace(tsZoneTableDate, "REAL_DATE", real, 1)},
	}
	if gnu, err := exec.LookPath("gnudate"); err == nil && gnu != real {
		dates = append(dates, tsDate{name: "date=" + tsDateKind(gnu) + "-gnudate", wrapper: "#!/bin/sh\nexec " + gnu + " \"$@\"\n"})
	}
	return dates
}

// tsHost is one scripted host: a directory with the doubles and the files the probes read.
type tsHost struct {
	dir, bin string
	// realDate is the date(1) the fake systemctl formats with.
	realDate string
}

func newTSHost(t *testing.T, date tsDate, realDate string) *tsHost {
	t.Helper()
	h := &tsHost{dir: t.TempDir(), realDate: realDate}
	h.bin = filepath.Join(h.dir, "bin")
	for _, d := range []string{h.bin, filepath.Join(h.dir, "conf"), filepath.Join(h.dir, "etc", "rsyslog.d", "pilot-wazuh")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	doubles := map[string]string{"systemctl": tsFakeSystemctl, "ss": tsFakeSS}
	if date.wrapper != "" {
		doubles["date"] = date.wrapper
	}
	for name, body := range doubles {
		if err := os.WriteFile(filepath.Join(h.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// touch writes a file under the host directory with the given mtime.
func (h *tsHost) touch(t *testing.T, rel string, mtime time.Time) {
	t.Helper()
	path := filepath.Join(h.dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# probe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

// env is the environment a probe runs in: the host's zone is TZ, so a probe that does not set
// TZ=UTC for systemctl is answered in that zone.
func (h *tsHost) env(zone string, model tsModel, mode, ss string) []string {
	fixtures, _ := filepath.Abs(tsFixtureDir)
	return append(os.Environ(),
		"PATH="+h.bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"TZ="+zone, "LC_ALL=C",
		"TS_DIR="+h.dir, "TS_FIXTURES="+fixtures, "TS_MODEL="+model.model, "TS_MODE="+mode, "TS_SS="+ss,
		"TS_EPOCH="+strconv.FormatInt(tsInstant.Unix(), 10), fmt.Sprintf("TS_MICRO=%06d", tsInstant.Nanosecond()/1000),
		"TS_REAL_DATE="+h.realDate)
}

// tsRun runs a command with env and returns its trimmed stdout, stderr and exit status.
func tsRun(t *testing.T, env []string, name string, args ...string) (stdout, stderr string, rc int) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("%s: %v", name, err)
		}
		rc = exit.ExitCode()
	}
	return strings.TrimSpace(out.String()), strings.TrimSpace(errb.String()), rc
}

// tsProbe is one probe of production, found by task name.
type tsProbe struct {
	key, playbook, task string
	// file is where the probe finds the file it compares with (relative to the host directory, after
	// the path substitutions below).
	file string
	// stale, fresh and unreadable are what the probe prints when the service started before the
	// file was written, after it, and when its start time cannot be read.
	stale, fresh, unreadable string
	// halfSecond is true where the probe compares at sub-second resolution.
	halfSecond bool
}

var tsProbes = []tsProbe{
	{key: "replica", playbook: "freeipa-server-replica-apply.yml", task: "FreeIPA replica — is rsyslog older than the hostname it was started under?",
		file: "etc/hostname", stale: "stale", fresh: "current", unreadable: "stale"},
	{key: "audit9a", playbook: "audit-log-forwarding-apply.yml", task: "Step 9a: Detect a forward config written after rsyslog started",
		file: "conf/99-siem-forward.conf", stale: "pending", fresh: "", unreadable: "pending", halfSecond: true},
	{key: "log6a", playbook: "log-server-apply.yml", task: "Step 6a: Check whether rsyslog started before the receiver config was last written",
		file: "conf/10-siem-receiver.conf", stale: "pending", fresh: "", unreadable: "pending", halfSecond: true},
	{key: "log7", playbook: "log-server-apply.yml", task: "Step 7: Check that rsyslog runs the receiver config and listens on its port",
		file: "conf/10-siem-receiver.conf", stale: "pending-restart", fresh: "ok", unreadable: "unknown", halfSecond: true},
	{key: "wazuh", playbook: "tasks/wazuh-alert-forward.yml", task: "Wazuh: detect pending reader/TLS/config reload",
		file: "etc/rsyslog.d/pilot-wazuh/profile.json", stale: "pending", fresh: "", unreadable: "pending", halfSecond: true},
}

// tsRender returns the probes' shell text, rendered by ansible, and the interpreter each task names.
func tsRender(t *testing.T) map[string][2]string {
	t.Helper()
	facts := map[string]any{}
	var names []string
	for _, p := range tsProbes {
		doc := loadYAML(t, filepath.Join("..", "..", "playbooks", "apply", p.playbook))
		task := findNamedTask(t, doc, p.task)
		var text, exe string
		switch shell := task["ansible.builtin.shell"].(type) {
		case string:
			text, exe = shell, "/bin/sh"
		case map[string]any:
			text, _ = shell["cmd"].(string)
			exe, _ = shell["executable"].(string)
			if exe == "" {
				exe = "/bin/sh"
			}
		}
		if strings.TrimSpace(text) == "" {
			t.Fatalf("task %q has no shell text", p.task)
		}
		facts["ts_"+p.key] = text
		facts["ts_exe_"+p.key] = exe
		names = append(names, "ts_"+p.key, "ts_exe_"+p.key)
	}
	got, failed := tryInventoryPlay(t, "tsprobe", map[string]any{
		"siem_forward_conf":      "/ts/conf/99-siem-forward.conf",
		"siem_receiver_conf":     "/ts/conf/10-siem-receiver.conf",
		"siem_receiver_tcp_port": 514,
	}, []any{
		map[string]any{"ansible.builtin.set_fact": facts},
		showTask(names),
	}, nil)
	if failed != "" {
		t.Fatal(failed)
	}
	out := map[string][2]string{}
	for _, p := range tsProbes {
		text, _ := got["ts_"+p.key].(string)
		exe, _ := got["ts_exe_"+p.key].(string)
		if text == "" || exe == "" {
			t.Fatalf("ansible rendered nothing for %s: %v", p.key, got)
		}
		out[p.key] = [2]string{text, exe}
	}
	return out
}

// inPlace moves the paths a probe reads under the host directory.
func (h *tsHost) inPlace(script string) string {
	script = strings.ReplaceAll(script, "/ts/conf", filepath.Join(h.dir, "conf"))
	script = strings.ReplaceAll(script, "/etc/rsyslog.d", filepath.Join(h.dir, "etc", "rsyslog.d"))
	return strings.ReplaceAll(script, "/etc/hostname", filepath.Join(h.dir, "etc", "hostname"))
}

// tsUnreadableFile is the mtime of the file in the cases where the start time cannot be read:
// min(now-48h, earliest misread-48h). It is older than today's midnight in every zone (`date -d ""`),
// and older than any instant a foreign "... CST" can be read as (the true instant at the earliest,
// 14 h later under uutils; 14 h earlier is allowed for), so a probe that no longer checks for UTC is
// told the service started after the file and says "current".
func tsUnreadableFile() time.Time {
	file := tsInstant.Add(-14*time.Hour - 48*time.Hour)
	if old := time.Now().Add(-48 * time.Hour); old.Before(file) {
		return old
	}
	return file
}

// tsCase is one situation of the matrix.
type tsCase struct {
	name string
	mode string
	// ss is "none" when nothing listens on the receiver port ("" = rsyslogd does).
	ss string
	// only restricts the case to one probe (by key).
	only string
	// file is the mtime of the file under test, given when the service started.
	file func(started time.Time) time.Time
	// verdict picks what the probe must print.
	verdict func(p tsProbe) string
	// halfSecond cases apply only to probes that compare at that resolution.
	halfSecond bool
}

func tsCases() []tsCase {
	stale := func(p tsProbe) string { return p.stale }
	fresh := func(p tsProbe) string { return p.fresh }
	unreadable := func(p tsProbe) string { return p.unreadable }
	// Step 7 still checks the listener when the start time is unreadable: no listener is
	// `not-listening`, a listener is `unknown`.
	noListener := func(p tsProbe) string { return "not-listening" }
	unreadableFile := func(time.Time) time.Time { return tsUnreadableFile() }
	return []tsCase{
		{name: "rsyslog started an hour before the file was written", file: func(s time.Time) time.Time { return s.Add(time.Hour) }, verdict: stale},
		{name: "rsyslog started an hour after the file was written", file: func(s time.Time) time.Time { return s.Add(-time.Hour) }, verdict: fresh},
		{name: "rsyslog started half a second before the file was written", file: func(s time.Time) time.Time { return s.Add(500 * time.Millisecond) }, verdict: stale, halfSecond: true},
		{name: "rsyslog started half a second after the file was written", file: func(s time.Time) time.Time { return s.Add(-500 * time.Millisecond) }, verdict: fresh, halfSecond: true},
		{name: "never active: empty answer, exit 0", mode: "never", file: unreadableFile, verdict: unreadable},
		{name: "never active on systemd 249.11: n/a, exit 0", mode: "na", file: unreadableFile, verdict: unreadable},
		{name: "systemctl fails, nothing on stdout", mode: "fail", file: unreadableFile, verdict: unreadable},
		{name: "a zone abbreviation instead of UTC", mode: "foreign", file: unreadableFile, verdict: unreadable},
		{name: "a UTC suffix on something that is not a date", mode: "garbage", file: unreadableFile, verdict: unreadable},
		{name: "never active and nothing listens", mode: "never", ss: "none", only: "log7", file: unreadableFile, verdict: noListener},
		{name: "never active (n/a) and nothing listens", mode: "na", ss: "none", only: "log7", file: unreadableFile, verdict: noListener},
		{name: "systemctl fails and nothing listens", mode: "fail", ss: "none", only: "log7", file: unreadableFile, verdict: noListener},
		{name: "a zone abbreviation and nothing listens", mode: "foreign", ss: "none", only: "log7", file: unreadableFile, verdict: noListener},
		{name: "a UTC suffix on something that is not a date and nothing listens", mode: "garbage", ss: "none", only: "log7", file: unreadableFile, verdict: noListener},
	}
}

// TestRegression_SystemdStartTimeProbesReadUTCAndFailClosed runs every probe of kjelly/pilot#408
// against the four systemd models, three zones and every date. Before the fix the stand-in date
// (and uutils date) is wrong by 50400 s under Asia/Taipei, so a service that started before the file
// looks current, and every unreadable start time is read as midnight today, so a file older than
// that looks current. A probe that gets UTC from --timestamp instead of TZ=UTC prints the local zone
// on a systemd that ignores the option (before 249.11 and 250.4 in the stable branches) and fails
// closed on every run there, and one that does not check for UTC at all reads a foreign stamp as a
// start time.
func TestRegression_SystemdStartTimeProbesReadUTCAndFailClosed(t *testing.T) {
	tools := tsRequireTools(t, "ansible-playbook", "python3", "sh", "date", "awk", "find", "stat")
	rendered := tsRender(t)
	dates := tsDates(t, tools)
	ran := 0
	for _, p := range tsProbes {
		script, exe := rendered[p.key][0], rendered[p.key][1]
		t.Run(p.key, func(t *testing.T) {
			for _, model := range tsModels {
				for _, date := range dates {
					for _, z := range tsZones {
						for _, c := range tsCases() {
							if (c.halfSecond && !p.halfSecond) || (c.only != "" && c.only != p.key) {
								continue
							}
							t.Run(model.name+"/"+date.name+"/"+z.dir+"/"+c.name, func(t *testing.T) {
								h := newTSHost(t, date, tools["date"])
								mtime := c.file(model.started(tsInstant))
								if c.mode != "" {
									y, m, d := time.Now().In(mustZone(t, z.tz)).Date()
									if midnight := time.Date(y, m, d, 0, 0, 0, 0, mustZone(t, z.tz)); !mtime.Before(midnight) {
										t.Fatalf("test setup: the file (%v) is not older than today's midnight in %s (%v)", mtime, z.tz, midnight)
									}
									if !mtime.Before(tsInstant.Add(-14 * time.Hour)) {
										t.Fatalf("test setup: the file (%v) is not older than every reading of a foreign stamp", mtime)
									}
								}
								h.touch(t, p.file, mtime)
								out, errOut, rc := tsRun(t, h.env(z.tz, model, c.mode, c.ss), exe, "-c", h.inPlace(script))
								want := c.verdict(p)
								if out != want || rc != 0 {
									t.Errorf("%s printed %q (exit %d, stderr %q), want %q and exit 0", p.key, out, rc, errOut, want)
								}
							})
							ran++
						}
					}
				}
			}
		})
	}
	if ran < 500 {
		t.Errorf("the matrix ran %d cases, want at least 500", ran)
	}
}

// TestSystemdUTCGuardIsExercised proves that the matrix would notice a probe that stopped checking
// for UTC (the finding of the review of kjelly/pilot#408): with the check swapped for a non-empty
// test, the foreign-zone case must produce a different answer from the fail-closed token, for every
// probe. Without this, the unreadable cases could all be answered by a failing `date` or an empty
// string and the check for UTC would be dead code.
func TestSystemdUTCGuardIsExercised(t *testing.T) {
	tools := tsRequireTools(t, "ansible-playbook", "sh", "date", "awk", "find", "stat")
	rendered := tsRender(t)
	const guard = `*' UTC')`
	dates := tsDates(t, tools)
	for _, p := range tsProbes {
		script, exe := rendered[p.key][0], rendered[p.key][1]
		if strings.Count(script, guard) != 1 {
			t.Fatalf("%s: want exactly one %s in the probe, found %d (the probe was reshaped: update this test)", p.key, guard, strings.Count(script, guard))
		}
		mutated := strings.Replace(script, guard, "?*)", 1)
		for _, z := range tsZones {
			for _, date := range dates {
				t.Run(p.key+"/"+z.dir+"/"+date.name, func(t *testing.T) {
					h := newTSHost(t, date, tools["date"])
					h.touch(t, p.file, tsUnreadableFile())
					env := h.env(z.tz, tsModels[0], "foreign", "")
					got, _, _ := tsRun(t, env, exe, "-c", h.inPlace(mutated))
					if got == p.unreadable {
						t.Errorf("%s: without the check for UTC the foreign stamp is still answered %q, the fail-closed token: the case does not exercise the check", p.key, got)
					}
					// And the real probe still refuses it.
					if got, _, _ := tsRun(t, env, exe, "-c", h.inPlace(script)); got != p.unreadable {
						t.Errorf("%s printed %q for the foreign stamp, want %q", p.key, got, p.unreadable)
					}
				})
			}
		}
	}
}

func mustZone(t *testing.T, tz string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(tz)
	if err != nil {
		if os.Getenv("CI") != "" || os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
			t.Fatalf("time zone %s: %v", tz, err)
		}
		t.Skipf("time zone %s not installed: %v", tz, err)
	}
	return loc
}

// TestSystemdFakeSystemctlMatchesTheCaptures ties the fake to what systemd 259.9 printed: under the
// honour model, every style in every zone is byte for byte the capture in testdata/systemd-timestamp;
// the ignore and reject models print the default capture, and refuse the options as the upstream
// source says they do (modelled, not observed).
func TestSystemdFakeSystemctlMatchesTheCaptures(t *testing.T) {
	tools := tsRequireTools(t, "sh", "date")
	read := func(rel string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(tsFixtureDir, rel))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(raw))
	}
	invalidUnix := strings.ReplaceAll(read("invalid-value.stderr"), "bogus", "unix")
	for _, z := range tsZones {
		h := newTSHost(t, tsDate{name: "date"}, tools["date"])
		call := func(model tsModel, args ...string) (string, string, int) {
			t.Helper()
			return tsRun(t, h.env(z.tz, model, "", ""), filepath.Join(h.bin, "systemctl"),
				append([]string{"show", "-p", "ActiveEnterTimestamp", "--value"}, append(args, "rsyslog")...)...)
		}
		honour, ignore, reject := tsModelNamed(t, "honour"), tsModelNamed(t, "ignore"), tsModelNamed(t, "reject")
		for _, style := range []string{"pretty", "us", "us+utc", "utc", "unix"} {
			if out, errOut, rc := call(honour, "--timestamp="+style); out != read(z.dir+"/"+style+".stdout") || rc != 0 {
				t.Errorf("honour %s TZ=%s: printed %q (exit %d, stderr %q), the capture is %q", style, z.tz, out, rc, errOut, read(z.dir+"/"+style+".stdout"))
			}
		}
		if out, _, rc := call(honour); out != read(z.dir+"/default.stdout") || rc != 0 {
			t.Errorf("honour without the option TZ=%s: printed %q, the capture is %q", z.tz, out, read(z.dir+"/default.stdout"))
		}
		if out, errOut, rc := call(honour, "--timestamp=bogus"); out != "" || errOut != read("invalid-value.stderr") || rc != 1 {
			t.Errorf("honour --timestamp=bogus: %q %q exit %d, the capture is %q", out, errOut, rc, read("invalid-value.stderr"))
		}
		for _, style := range []string{"pretty", "us", "us+utc", "utc"} {
			if out, _, rc := call(ignore, "--timestamp="+style); out != read(z.dir+"/default.stdout") || rc != 0 {
				t.Errorf("ignore %s TZ=%s: printed %q, the default capture is %q", style, z.tz, out, read(z.dir+"/default.stdout"))
			}
		}
		if out, errOut, rc := call(ignore, "--timestamp=unix"); out != "" || errOut != invalidUnix || rc != 1 {
			t.Errorf("ignore --timestamp=unix: %q %q exit %d, want %q and exit 1", out, errOut, rc, invalidUnix)
		}
		if out, _, rc := call(ignore); out != read(z.dir+"/default.stdout") || rc != 0 {
			t.Errorf("ignore without the option TZ=%s: printed %q", z.tz, out)
		}
		if out, errOut, rc := call(reject, "--timestamp=us"); out != "" || !strings.Contains(errOut, "unrecognized option") || rc != 1 {
			t.Errorf("reject --timestamp=us: %q %q exit %d, want an unrecognized option error and exit 1", out, errOut, rc)
		}
		if out, _, rc := call(reject); out != read(z.dir+"/default.stdout") || rc != 0 {
			t.Errorf("reject without the option TZ=%s: printed %q", z.tz, out)
		}
	}
}

// TestSystemdFakeSystemctlMatchesTheUbuntu2204Capture ties the backport model to what systemctl of
// Ubuntu 22.04 (systemd 249.11-0ubuntu3.23, GNU date 8.32, host zone Asia/Taipei, captured on a
// vm-target VM on 2026-12-07) printed: the files in testdata/systemd-timestamp/ubuntu-22.04-systemd-249.11.
// `--timestamp=us+utc` is applied there (`... UTC`), `--timestamp=us` and no option print the local
// zone, `unix` is "Invalid value: unix." with exit 1, TZ=UTC without the option prints whole seconds
// in UTC, and a unit that was never active prints `n/a` with exit 0. The text has the same shape as
// the 259.9 captures, so the honour model prints the same bytes for the styles both versions have.
func TestSystemdFakeSystemctlMatchesTheUbuntu2204Capture(t *testing.T) {
	tools := tsRequireTools(t, "sh", "date")
	const dir = "ubuntu-22.04-systemd-249.11"
	// 2026-12-07 10:03:03.865857 UTC, the instant of the capture.
	const epoch, micro = "1796637783", "865857"
	read := func(rel string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(tsFixtureDir, dir, rel))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(raw))
	}
	h := newTSHost(t, tsDate{name: "date"}, tools["date"])
	call := func(model tsModel, zone, mode string, args ...string) (string, string, int) {
		t.Helper()
		env := append(h.env(zone, model, mode, ""), "TS_EPOCH="+epoch, "TS_MICRO="+micro)
		return tsRun(t, env, filepath.Join(h.bin, "systemctl"),
			append([]string{"show", "-p", "ActiveEnterTimestamp", "--value"}, append(args, "rsyslog")...)...)
	}
	for _, name := range []string{"backport", "honour"} {
		model := tsModelNamed(t, name)
		for _, c := range []struct{ zone, rel, flag string }{
			{"Asia/Taipei", "Asia-Taipei/default.stdout", ""},
			{"Asia/Taipei", "Asia-Taipei/us.stdout", "--timestamp=us"},
			{"Asia/Taipei", "Asia-Taipei/us+utc.stdout", "--timestamp=us+utc"},
			{"UTC", "UTC/default.stdout", ""},
			{"UTC", "UTC/us.stdout", "--timestamp=us"},
		} {
			var args []string
			if c.flag != "" {
				args = []string{c.flag}
			}
			if out, errOut, rc := call(model, c.zone, "", args...); out != read(c.rel) || rc != 0 {
				t.Errorf("%s TZ=%s %q: printed %q (exit %d, stderr %q), the capture is %q", name, c.zone, c.flag, out, rc, errOut, read(c.rel))
			}
		}
	}
	if out, errOut, rc := call(tsModelNamed(t, "backport"), "Asia/Taipei", "", "--timestamp=unix"); out != "" || errOut != read("Asia-Taipei/unix.stderr") || rc != 1 {
		t.Errorf("backport --timestamp=unix: %q %q exit %d, the capture is %q and exit 1", out, errOut, rc, read("Asia-Taipei/unix.stderr"))
	}
	// A unit that was never active: `n/a`, exit 0, for every model (it is a mode of the unit, not of the version).
	if out, errOut, rc := call(tsModelNamed(t, "backport"), "Asia/Taipei", "na", "--timestamp=us"); out != read("never-active.stdout") || errOut != "" || rc != 0 {
		t.Errorf("backport never active: %q %q exit %d, the capture is %q and exit 0", out, errOut, rc, read("never-active.stdout"))
	}
}

// TestRegression_SiemQueueCheckReadsRsyslogStartInUTC runs the Python helper's start-time reader
// (pilot-siem-queue-check) through the same matrix: the true instant for every systemd model, zone
// and date, and a refusal (an exception, which the helper's main turns into exit 1 and a failed spec
// row) when the start time cannot be read as a UTC stamp.
func TestRegression_SiemQueueCheckReadsRsyslogStartInUTC(t *testing.T) {
	tools := tsRequireTools(t, "python3", "date")
	helper, err := filepath.Abs(filepath.Join("..", "..", "playbooks", "files", "pilot-siem-queue-check"))
	if err != nil {
		t.Fatal(err)
	}
	const code = `import runpy, sys
p = runpy.run_path(sys.argv[1])
try:
    print('OK %.6f' % p['rsyslog_started']())
except Exception as e:
    print('ERR ' + type(e).__name__)
`
	for _, model := range tsModels {
		for _, date := range tsDates(t, tools) {
			for _, z := range tsZones {
				for _, mode := range []string{"", "never", "na", "fail", "foreign", "garbage"} {
					name := "true instant"
					if mode != "" {
						name = "refused: " + mode
					}
					t.Run(model.name+"/"+date.name+"/"+z.dir+"/"+name, func(t *testing.T) {
						h := newTSHost(t, date, tools["date"])
						out, errOut, rc := tsRun(t, h.env(z.tz, model, mode, ""), tools["python3"], "-c", code, helper)
						if rc != 0 {
							t.Fatalf("python3 exit %d: %s %s", rc, out, errOut)
						}
						if mode == "" {
							if want := fmt.Sprintf("OK %.6f", float64(model.started(tsInstant).UnixMicro())/1e6); out != want {
								t.Errorf("rsyslog_started() = %q, want %q", out, want)
							}
							return
						}
						// A refusal is the helper's own: ValueError for a stamp that does not end in UTC, or
						// CalledProcessError (a SubprocessError, which its main turns into exit 1) for a failing
						// systemctl or date. A KeyError or NameError is a helper that does not have the function.
						if out != "ERR ValueError" && out != "ERR CalledProcessError" {
							t.Errorf("rsyslog_started() = %q for an unreadable start time (%s), want ERR ValueError or ERR CalledProcessError", out, mode)
						}
					})
				}
			}
		}
	}
}

// TestSiemQueueCheckUTCGuardIsExercised is TestSystemdUTCGuardIsExercised for the Python helper: with
// the check for the UTC suffix removed, a foreign "... CST" stamp is read as a start time.
func TestSiemQueueCheckUTCGuardIsExercised(t *testing.T) {
	tools := tsRequireTools(t, "python3", "date")
	helper := filepath.Join("..", "..", "playbooks", "files", "pilot-siem-queue-check")
	raw, err := os.ReadFile(helper)
	if err != nil {
		t.Fatal(err)
	}
	const guard = "if not stamp.endswith(' UTC'):"
	if strings.Count(string(raw), guard) != 1 {
		t.Fatalf("want exactly one %q in the helper, found %d (the helper was reshaped: update this test)", guard, strings.Count(string(raw), guard))
	}
	mutated := filepath.Join(t.TempDir(), "mutated-queue-check")
	if err := os.WriteFile(mutated, []byte(strings.Replace(string(raw), guard, "if not stamp:", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	const code = `import runpy, sys
p = runpy.run_path(sys.argv[1])
try:
    print('OK %.6f' % p['rsyslog_started']())
except Exception as e:
    print('ERR ' + type(e).__name__)
`
	h := newTSHost(t, tsDate{name: "date"}, tools["date"])
	out, _, _ := tsRun(t, h.env("Asia/Taipei", tsModels[0], "foreign", ""), tools["python3"], "-c", code, mutated)
	if !strings.HasPrefix(out, "OK ") {
		t.Errorf("without the check for UTC the foreign stamp is still refused (%q): the case does not exercise the check", out)
	}
}
