package spec

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/execfile"
)

// Behavior tests for the restic-backup.md rows that compare the declared timer
// intent (RESTIC_TIMER_ENABLED) with the real state: C5, C6, C8, C9.
//
// The defect these lock (merge gate on 7884feb6, class "a negative assertion is
// derived from a failed query"): C8/C9 mapped every non-zero rc of
// `systemctl is-enabled|is-active` to "not enabled/active" and then inverted it
// with `$((1 - t))` for an undeclared or false intent, so a systemctl that could
// not reach the bus made both rows print 0 (PASS) on a host whose old timer was
// still enabled. The invariant now: the row prints one integer, 0 = state read
// and equal to the intent, 1 = state read and different, 2 = anything else
// (query failed, value outside the whitelist, intent value that is not
// true/false). An unknown result never prints 0.
//
// The rows are the REAL rows parsed from the spec and executed by a real shell
// (dash and bash in POSIX mode: EL's /bin/sh is bash) with a systemctl shim that
// replays testdata/restic-timer-systemctl (real captures, see its README) and a
// restic shim. The env file path is the only substitution.

const (
	resticTimerFixtures = "testdata/restic-timer-systemctl"
	resticEnvPathInRow  = "/etc/pilot/restic-env"
)

// headRowC8 and headRowC9 are the rows as they were at 7884feb6, kept only so a
// test can show that this oracle sees the defect (the old rows print 0 for a
// failed query under a false intent).
const (
	headRowC8 = `sh -c '. /etc/pilot/restic-env; if systemctl is-enabled restic-backup.timer >/dev/null 2>&1; then t=0; else t=1; fi; if [ "${RESTIC_TIMER_ENABLED:-false}" = true ]; then echo $t; else echo $((1 - t)); fi'`
	headRowC9 = `sh -c '. /etc/pilot/restic-env; if systemctl is-active restic-backup.timer >/dev/null 2>&1; then t=0; else t=1; fi; if [ "${RESTIC_TIMER_ENABLED:-false}" = true ]; then echo $t; else echo $((1 - t)); fi'`
)

// replaySystemctl answers `systemctl show --property=<X> --value restic-backup.timer`
// from $REPLAY/<X>.{stdout,stderr,rc}, and `is-enabled`/`is-active` from
// $REPLAY/<verb>.* when those exist. Every other call is logged to
// $REPLAY/unexpected.log and fails with rc 98, so a row that calls something the
// fixtures do not cover is seen by the test.
const replaySystemctl = `#!/bin/sh
echo "$*" >> "$REPLAY/calls.log"
if [ "$1" = show ] && [ "$3" = --value ] && [ "$4" = restic-backup.timer ] && [ "$#" = 4 ]; then
  case "$2" in
    --property=UnitFileState|--property=LoadState|--property=ActiveState) p=${2#--property=} ;;
    *) echo "unexpected: $*" >> "$REPLAY/unexpected.log"; exit 98 ;;
  esac
elif [ "$#" = 2 ] && { [ "$1" = is-enabled ] || [ "$1" = is-active ]; } && [ "$2" = restic-backup.timer ] && [ -f "$REPLAY/$1.rc" ]; then
  p=$1
else
  echo "unexpected: $*" >> "$REPLAY/unexpected.log"
  exit 98
fi
cat "$REPLAY/$p.stderr" >&2
cat "$REPLAY/$p.stdout"
exit "$(cat "$REPLAY/$p.rc")"
`

// replayRestic stands in for restic in C5/C6. MODE file: ok | fail.
// snapshots prints one snapshot with a short_id (ok) or fails without output;
// check exits 0 (ok) or 1 (fail). Every call is logged.
const replayRestic = `#!/bin/sh
echo "$*" >> "$REPLAY/restic.calls"
mode=$(cat "$REPLAY/restic.mode")
case "$1" in
  snapshots)
    if [ "$mode" = ok ]; then echo '[{"short_id":"0123abcd"}]'; exit 0; fi
    echo "Fatal: unable to open repository (test shim)" >&2; exit 1 ;;
  check)
    if [ "$mode" = ok ]; then exit 0; fi
    exit 1 ;;
esac
exit 0
`

// plainTempDir is t.TempDir without the subtest name in the path: the env file
// path is substituted into the row unquoted, and a name with parentheses or
// spaces would be shell syntax.
func plainTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "restic-timer-row-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// timerRows returns the real Command of C5, C6, C8 and C9, each with the env file
// path that appears exactly once, as the spec's rows have it.
func timerRows(t *testing.T) map[string]string {
	t.Helper()
	s, err := Parse("../../docs/verification/restic-backup.md")
	if err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	rows := map[string]string{}
	for _, r := range s.Rows {
		switch r.ID {
		case "C5", "C6", "C8", "C9":
			rows[r.ID] = r.Command
		}
	}
	for _, id := range []string{"C5", "C6", "C8", "C9"} {
		if rows[id] == "" {
			t.Fatalf("row %s not found", id)
		}
		if n := strings.Count(rows[id], resticEnvPathInRow); n != 1 {
			t.Fatalf("%s must source %s exactly once (the test substitutes that path), found %d in %q", id, resticEnvPathInRow, n, rows[id])
		}
	}
	return rows
}

// timerShell is one shell the rows are run under.
type timerShell struct{ name, bin string }

func timerShells(t *testing.T) []timerShell {
	t.Helper()
	var out []timerShell
	for _, name := range []string{"dash", "bash"} {
		bin, err := exec.LookPath(name)
		if err != nil {
			if name == "dash" && os.Getenv("CI") == "" {
				t.Logf("dash not installed, running the rows under bash only")
				continue
			}
			t.Fatalf("%s is required: %v", name, err)
		}
		out = append(out, timerShell{name, bin})
	}
	return out
}

// shDir returns a directory whose `sh` is the given shell: bash invoked as `sh`
// runs in POSIX mode, which is what /bin/sh is on an EL host.
func (s timerShell) shDir(t *testing.T) string {
	t.Helper()
	dir := plainTempDir(t)
	if err := os.Symlink(s.bin, filepath.Join(dir, "sh")); err != nil {
		t.Fatal(err)
	}
	return dir
}

type timerRowRun struct {
	shell     timerShell
	row       string
	envFile   string   // replaces /etc/pilot/restic-env in the row
	fakeBin   string   // directory with the shims, first in PATH; "" for none
	pathExtra []string // PATH after the sh directory (default /usr/bin:/bin)
	env       []string // extra environment (the run starts from env -i)
}

type timerRowResult struct {
	stdout, stderr string
	rc             int
}

func runTimerRow(t *testing.T, r timerRowRun) timerRowResult {
	t.Helper()
	sh := r.shell.shDir(t)
	cmdText := strings.Replace(r.row, resticEnvPathInRow, r.envFile, 1)
	path := []string{sh}
	if r.fakeBin != "" {
		path = []string{r.fakeBin, sh}
	}
	if r.pathExtra == nil {
		path = append(path, "/usr/bin", "/bin")
	} else {
		path = append(path, r.pathExtra...)
	}
	// The outer shell is the shell under test too: the row is `sh -c '...'`.
	cmd := exec.Command(filepath.Join(sh, "sh"), "-c", cmdText)
	cmd.Env = append([]string{"PATH=" + strings.Join(path, string(os.PathListSeparator))}, r.env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	rc := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run row: %v", err)
		}
		rc = ee.ExitCode()
	}
	return timerRowResult{stdout: out.String(), stderr: errb.String(), rc: rc}
}

// integerOutput asserts the row printed exactly one of 0/1/2 and exited 0.
func integerOutput(t *testing.T, id string, res timerRowResult) string {
	t.Helper()
	got := strings.TrimSuffix(res.stdout, "\n")
	if res.rc != 0 || (got != "0" && got != "1" && got != "2") || strings.Count(res.stdout, "\n") != 1 {
		t.Fatalf("%s: stdout must be one integer 0/1/2 and rc 0, got stdout=%q stderr=%q rc=%d", id, res.stdout, res.stderr, res.rc)
	}
	return got
}

// replayDir builds a REPLAY directory: a real capture (fixture), or a synthetic
// state (props: UnitFileState/LoadState/ActiveState values, rc 0).
func replayDir(t *testing.T, fixture string, synthetic map[string]string) string {
	t.Helper()
	dir := plainTempDir(t)
	if fixture != "" {
		entries, err := os.ReadDir(filepath.Join(resticTimerFixtures, fixture))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".stdout") && !strings.HasSuffix(e.Name(), ".stderr") && !strings.HasSuffix(e.Name(), ".rc") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(resticTimerFixtures, fixture, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, e.Name()), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	for _, p := range []string{"UnitFileState", "LoadState", "ActiveState"} {
		v, ok := synthetic[p]
		if !ok {
			t.Fatalf("synthetic state lacks %s", p)
		}
		files := map[string]string{p + ".stdout": v + "\n", p + ".stderr": "", p + ".rc": "0"}
		// "<rc>:<stdout>" lets a synthetic state fail one query with a stdout that looks like a state.
		if i := strings.Index(v, ":rc="); i >= 0 {
			rc := v[i+len(":rc="):]
			files[p+".stdout"] = v[:i] + "\n"
			files[p+".stderr"] = "synthetic query failure\n"
			files[p+".rc"] = rc
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

func shimDir(t *testing.T) string {
	t.Helper()
	dir := plainTempDir(t)
	for name, body := range map[string]string{"systemctl": replaySystemctl, "restic": replayRestic} {
		if err := execfile.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// writeEnv writes an env file the way the apply does, with the intent line as
// given ("" = no RESTIC_TIMER_ENABLED line at all).
func writeEnv(t *testing.T, intentLine string) string {
	t.Helper()
	path := filepath.Join(plainTempDir(t), "restic-env")
	body := "export RESTIC_REPOSITORY=s3:https://s3.example.invalid/pilot-test\n" + intentLine
	if intentLine != "" && !strings.HasSuffix(intentLine, "\n") {
		body += "\n"
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type timerIntent struct {
	name string
	line string
	// w is the wanted state: 0 = enabled/active, 1 = not, 2 = the intent is not a valid boolean.
	w int
}

var timerIntents = []timerIntent{
	{"true", "export RESTIC_TIMER_ENABLED=true", 0},
	{"false", "export RESTIC_TIMER_ENABLED=false", 1},
	{"unset", "", 1},
	{"True", "export RESTIC_TIMER_ENABLED=True", 2},
	{"empty", "export RESTIC_TIMER_ENABLED=", 2},
	{"yes", "export RESTIC_TIMER_ENABLED=yes", 2},
}

// wantFromState folds the state (0 = is, 1 = is not, 2 = unknown) and the
// intent into the row's output.
func wantFromState(state int, in timerIntent) string {
	if state == 2 || in.w == 2 {
		return "2"
	}
	if state == in.w {
		return "0"
	}
	return "1"
}

type timerState struct {
	name      string
	fixture   string            // a real capture, or
	synthetic map[string]string // a synthetic state (marked in the name)
	c8, c9    int               // 0 = enabled/active, 1 = not, 2 = unknown
}

var timerStates = []timerState{
	// Real captures (testdata/restic-timer-systemctl).
	{name: "absent", fixture: "absent", c8: 1, c9: 1},
	{name: "enabled+active", fixture: "enabled-active", c8: 0, c9: 0},
	{name: "enabled+inactive", fixture: "enabled-inactive", c8: 0, c9: 1},
	{name: "disabled+inactive", fixture: "disabled-inactive", c8: 1, c9: 1},
	{name: "disabled+active", fixture: "disabled-active", c8: 1, c9: 0},
	{name: "masked", fixture: "masked", c8: 1, c9: 1},
	{name: "ghost (not-found, failed)", fixture: "ghost", c8: 1, c9: 1},
	{name: "unit file removed, no daemon-reload (UnitFileState bad)", fixture: "unit-removed-no-reload", c8: 2, c9: 0},
	{name: "enabled-runtime (outside the whitelist)", fixture: "enabled-runtime", c8: 2, c9: 0},
	{name: "query failure A (bus refused)", fixture: "query-failure-a", c8: 2, c9: 2},
	{name: "query failure B (no systemd runtime dir)", fixture: "query-failure-b", c8: 2, c9: 2},
	// Synthetic: no real capture exists for these values.
	{name: "synthetic ActiveState activating", synthetic: map[string]string{"UnitFileState": "enabled", "LoadState": "loaded", "ActiveState": "activating"}, c8: 0, c9: 2},
	{name: "synthetic ActiveState deactivating", synthetic: map[string]string{"UnitFileState": "enabled", "LoadState": "loaded", "ActiveState": "deactivating"}, c8: 0, c9: 2},
	{name: "synthetic ActiveState reloading", synthetic: map[string]string{"UnitFileState": "enabled", "LoadState": "loaded", "ActiveState": "reloading"}, c8: 0, c9: 2},
	{name: "synthetic UnitFileState static", synthetic: map[string]string{"UnitFileState": "static", "LoadState": "loaded", "ActiveState": "inactive"}, c8: 2, c9: 1},
	{name: "synthetic UnitFileState linked", synthetic: map[string]string{"UnitFileState": "linked", "LoadState": "loaded", "ActiveState": "inactive"}, c8: 2, c9: 1},
	{name: "synthetic UnitFileState transient", synthetic: map[string]string{"UnitFileState": "transient", "LoadState": "loaded", "ActiveState": "active"}, c8: 2, c9: 0},
	{name: "synthetic UnitFileState generated", synthetic: map[string]string{"UnitFileState": "generated", "LoadState": "loaded", "ActiveState": "active"}, c8: 2, c9: 0},
	// An empty UnitFileState with a loaded unit is not the "absent" shape: only
	// LoadState not-found says there is no unit.
	{name: "synthetic empty UnitFileState with LoadState loaded", synthetic: map[string]string{"UnitFileState": "", "LoadState": "loaded", "ActiveState": "active"}, c8: 2, c9: 0},
	{name: "synthetic empty UnitFileState with empty LoadState", synthetic: map[string]string{"UnitFileState": "", "LoadState": "", "ActiveState": "inactive"}, c8: 2, c9: 1},
	// A failed query whose stdout still looks like a state (is-enabled printed
	// `disabled` with rc 1 under the real capture's query failure B) is no state.
	{name: "synthetic rc 1 with a state-looking stdout (UnitFileState)", synthetic: map[string]string{"UnitFileState": "disabled:rc=1", "LoadState": "loaded", "ActiveState": "inactive"}, c8: 2, c9: 1},
	{name: "synthetic rc 1 with a state-looking stdout (ActiveState)", synthetic: map[string]string{"UnitFileState": "disabled", "LoadState": "loaded", "ActiveState": "inactive:rc=1"}, c8: 1, c9: 2},
	// The second query of C8 (LoadState) failing alone.
	{name: "synthetic LoadState query fails alone", synthetic: map[string]string{"UnitFileState": "", "LoadState": "not-found:rc=1", "ActiveState": "inactive"}, c8: 2, c9: 1},
}

// TestResticBackupTimerRows runs C8 and C9 over every state x intent and both
// shells, and asserts the single-integer contract.
func TestResticBackupTimerRows(t *testing.T) {
	t.Parallel()
	rows := timerRows(t)
	shims := shimDir(t)
	for _, sh := range timerShells(t) {
		for _, st := range timerStates {
			for _, in := range timerIntents {
				name := fmt.Sprintf("%s/%s/intent %s", sh.name, st.name, in.name)
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					replay := replayDir(t, st.fixture, st.synthetic)
					env := writeEnv(t, in.line)
					for _, c := range []struct {
						id    string
						state int
					}{{"C8", st.c8}, {"C9", st.c9}} {
						res := runTimerRow(t, timerRowRun{shell: sh, row: rows[c.id], envFile: env, fakeBin: shims, env: []string{"REPLAY=" + replay}})
						got := integerOutput(t, c.id, res)
						if want := wantFromState(c.state, in); got != want {
							t.Errorf("%s printed %s, want %s (state %d, intent %s)", c.id, got, want, c.state, in.name)
						}
						if _, err := os.Stat(filepath.Join(replay, "unexpected.log")); err == nil {
							b, _ := os.ReadFile(filepath.Join(replay, "unexpected.log"))
							t.Errorf("%s called systemctl in a way the fixtures do not cover: %s", c.id, b)
						}
					}
				})
			}
		}
	}
}

// The reviewer's scenario and its pairs: under a false/undeclared intent an
// absent unit is a PASS (0) and a failed query is NOT (2), so "everything FAILs"
// is not a fix, and the migration path (an old timer still enabled and active,
// intent undeclared) is a FAIL (1) in both rows.
func TestResticBackupTimerRowsDistinguishAbsenceFromFailure(t *testing.T) {
	t.Parallel()
	rows := timerRows(t)
	shims := shimDir(t)
	for _, sh := range timerShells(t) {
		for _, intent := range []string{"", "export RESTIC_TIMER_ENABLED=false"} {
			for _, c := range []struct {
				fixture string
				want    string
			}{
				{"absent", "0"},
				{"ghost", "0"},
				{"masked", "0"},
				{"query-failure-a", "2"},
				{"query-failure-b", "2"},
				{"enabled-active", "1"}, // the migration path
			} {
				for _, id := range []string{"C8", "C9"} {
					res := runTimerRow(t, timerRowRun{shell: sh, row: rows[id], envFile: writeEnv(t, intent), fakeBin: shims, env: []string{"REPLAY=" + replayDir(t, c.fixture, nil)}})
					if got := integerOutput(t, id, res); got != c.want {
						t.Errorf("%s/%s intent %q state %s: printed %s, want %s", sh.name, id, intent, c.fixture, got, c.want)
					}
				}
			}
		}
	}
}

// With no systemctl on PATH at all (rc 127 inside the command substitution) the
// rows must still print 2, never 0.
func TestResticBackupTimerRowsWithoutSystemctl(t *testing.T) {
	t.Parallel()
	rows := timerRows(t)
	for _, sh := range timerShells(t) {
		for _, in := range timerIntents {
			for _, id := range []string{"C8", "C9"} {
				res := runTimerRow(t, timerRowRun{shell: sh, row: rows[id], envFile: writeEnv(t, in.line), pathExtra: []string{}})
				if got := integerOutput(t, id, res); got != "2" {
					t.Errorf("%s/%s intent %s without systemctl: printed %s, want 2", sh.name, id, in.name, got)
				}
			}
		}
	}
}

// A missing env file is not a PASS either: the row prints nothing and exits
// non-zero (`.` of a missing file ends a non-interactive POSIX shell), which
// pilot verify reads as a failure.
func TestResticBackupTimerRowsWithoutEnvFile(t *testing.T) {
	t.Parallel()
	rows := timerRows(t)
	shims := shimDir(t)
	for _, sh := range timerShells(t) {
		for _, id := range []string{"C5", "C6", "C8", "C9"} {
			res := runTimerRow(t, timerRowRun{shell: sh, row: rows[id], envFile: filepath.Join(plainTempDir(t), "absent-env"), fakeBin: shims, env: []string{"REPLAY=" + replayDir(t, "enabled-active", nil)}})
			if res.stdout != "" || res.rc == 0 {
				t.Errorf("%s/%s with no env file: want empty stdout and a non-zero rc, got stdout=%q rc=%d", sh.name, id, res.stdout, res.rc)
			}
		}
	}
}

// The oracle must see the defect: the rows as of 7884feb6 print 0 for a failed
// query under a false/undeclared intent (the HEAD defect), and still FAIL it
// when the intent is true. The current rows print 2 in every one of those cases.
func TestResticBackupTimerOracleSeesTheHeadDefect(t *testing.T) {
	t.Parallel()
	rows := timerRows(t)
	shims := shimDir(t)
	for _, sh := range timerShells(t) {
		for _, c := range []struct{ id, head string }{{"C8", headRowC8}, {"C9", headRowC9}} {
			for _, in := range timerIntents[:3] {
				env := writeEnv(t, in.line)
				replay := replayDir(t, "query-failure-a", nil)
				old := integerOutput(t, c.id+" (7884feb6)", runTimerRow(t, timerRowRun{shell: sh, row: c.head, envFile: env, fakeBin: shims, env: []string{"REPLAY=" + replay}}))
				cur := integerOutput(t, c.id, runTimerRow(t, timerRowRun{shell: sh, row: rows[c.id], envFile: env, fakeBin: shims, env: []string{"REPLAY=" + replay}}))
				wantOld := "0"
				if in.name == "true" {
					wantOld = "1"
				}
				if old != wantOld {
					t.Errorf("%s/%s intent %s: the 7884feb6 row printed %s on a failed query, expected %s; the oracle no longer reproduces the defect", sh.name, c.id, in.name, old, wantOld)
				}
				if cur != "2" {
					t.Errorf("%s/%s intent %s: the current row printed %s on a failed query, want 2", sh.name, c.id, in.name, cur)
				}
			}
		}
	}
}

// C5 and C6 run restic only for a declared true; false (and unset) is "not
// applicable" and prints 0 without calling restic; any other intent value is 2
// and also does not call restic.
func TestResticBackupSnapshotRows(t *testing.T) {
	t.Parallel()
	rows := timerRows(t)
	shims := shimDir(t)
	for _, sh := range timerShells(t) {
		for _, in := range timerIntents {
			for _, id := range []string{"C5", "C6"} {
				for _, mode := range []string{"ok", "fail"} {
					t.Run(fmt.Sprintf("%s/%s/intent %s/restic %s", sh.name, id, in.name, mode), func(t *testing.T) {
						t.Parallel()
						replay := replayDir(t, "enabled-active", nil)
						if err := os.WriteFile(filepath.Join(replay, "restic.mode"), []byte(mode), 0o644); err != nil {
							t.Fatal(err)
						}
						res := runTimerRow(t, timerRowRun{shell: sh, row: rows[id], envFile: writeEnv(t, in.line), fakeBin: shims, env: []string{"REPLAY=" + replay}})
						got := integerOutput(t, id, res)
						calls, _ := os.ReadFile(filepath.Join(replay, "restic.calls"))
						var want string
						switch in.name {
						case "true":
							want = map[string]string{"ok": "0", "fail": "1"}[mode]
							wantCall := map[string]string{"C5": "snapshots --retry-lock 120s --json", "C6": "check --retry-lock 120s"}[id]
							if strings.TrimSpace(string(calls)) != wantCall {
								t.Errorf("%s must run `restic %s` exactly once, calls=%q", id, wantCall, calls)
							}
						case "false", "unset":
							want = "0"
						default:
							want = "2"
						}
						if got != want {
							t.Errorf("%s printed %s, want %s", id, got, want)
						}
						if in.name != "true" && len(calls) != 0 {
							t.Errorf("%s must not call restic for intent %s, calls=%q", id, in.name, calls)
						}
					})
				}
			}
		}
	}
}

// Integration: the env file the production apply writes, a timer the production
// apply leaves alone (legacy, enabled and active, intent undeclared), the shim
// systemctl of the apply harness (its `show --value` follows the same captures)
// and the real rows. This is the migration path the rows must FAIL, and the
// reviewer's failed-query case must not turn it into a PASS.
func TestResticBackupTimerRowsAfterTheProductionApply(t *testing.T) {
	t.Parallel()
	rows := timerRows(t)
	for _, sh := range timerShells(t) {
		t.Run(sh.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			h.seedUnit(resticTimerUnit, "[Unit]\nDescription=legacy v1.5 timer\n", true, true)
			if run := h.run(resticBackupOpts(nil)); run.Failed() {
				t.Fatalf("apply failed: %s\n%s", run.failureMsg(), run.Raw)
			}
			env := h.p("etc/pilot/restic-env")
			base := []string{"FAKE_SYSTEMCTL_DIR=" + h.state, "FAKE_UNIT_DIR=" + h.p("etc/systemd/system")}
			verify := func(extra ...string) (string, string) {
				var out [2]string
				for i, id := range []string{"C8", "C9"} {
					res := runTimerRow(t, timerRowRun{shell: sh, row: rows[id], envFile: env, fakeBin: h.bin, env: append(append([]string{}, base...), extra...)})
					out[i] = integerOutput(t, id, res)
				}
				return out[0], out[1]
			}
			if c8, c9 := verify(); c8 != "1" || c9 != "1" {
				t.Fatalf("legacy timer still enabled and active with the intent undeclared (the env file says false): C8=%s C9=%s, want 1/1", c8, c9)
			}
			if c8, c9 := verify("FAKE_SYSTEMCTL_SHOW_FAIL=1"); c8 != "2" || c9 != "2" {
				t.Fatalf("a failing systemctl show must give 2/2, got C8=%s C9=%s", c8, c9)
			}
			// Declare the intent explicitly: false removes the timer (0/0 once it is gone),
			// true keeps it (0/0 while it is enabled and active).
			if run := h.run(resticBackupOpts(map[string]any{"restic_backup_timer_enabled": false})); run.Failed() {
				t.Fatalf("apply false failed: %s", run.failureMsg())
			}
			if c8, c9 := verify(); c8 != "0" || c9 != "0" {
				t.Fatalf("after an explicit false: C8=%s C9=%s, want 0/0", c8, c9)
			}
			if c8, c9 := verify("FAKE_SYSTEMCTL_SHOW_FAIL=1"); c8 != "2" || c9 != "2" {
				t.Fatalf("a failing systemctl show after an explicit false must give 2/2, got C8=%s C9=%s", c8, c9)
			}
			if run := h.run(resticBackupOpts(map[string]any{"restic_backup_timer_enabled": true})); run.Failed() {
				t.Fatalf("apply true failed: %s", run.failureMsg())
			}
			if c8, c9 := verify(); c8 != "0" || c9 != "0" {
				t.Fatalf("after an explicit true: C8=%s C9=%s, want 0/0", c8, c9)
			}
			if c8, c9 := verify("FAKE_SYSTEMCTL_SHOW_FAIL=1"); c8 != "2" || c9 != "2" {
				t.Fatalf("a failing systemctl show after an explicit true must give 2/2, got C8=%s C9=%s", c8, c9)
			}
		})
	}
}
