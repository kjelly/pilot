package spec

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/kjelly/pilot/internal/execfile"
)

// Shared harness for the restic-backup / restic-maintenance behavior tests
// (issues #473, #360, #399).
//
// It runs the PRODUCTION playbooks through a real ansible-playbook on
// localhost with the real ansible.builtin.systemd module. Only the external
// commands are shims: a stateful fake systemctl and (optionally) a fake restic.
// Every path the playbooks write is redirected into a temp dir with -e, and
// the steps that install packages, edit /etc/hosts or reach a SeaweedFS host
// (Steps 1 and 2 of restic-backup-apply.yml) are dropped, so nothing touches
// the machine running the test. The block and its rescue, the pre_tasks gates
// and the read-only rollback probes are the production tasks, unmodified.

// fakeSystemctlShim is a small stateful systemctl. A unit "exists" when its
// unit file exists in FAKE_UNIT_DIR (which is where the playbooks render it);
// enabled/active are flag files in FAKE_SYSTEMCTL_DIR and every call is
// appended to calls.log. FAKE_SYSTEMCTL_FAIL="action:unit,..." makes that call
// fail; FAKE_SYSTEMCTL_SHOW_FAIL makes `show` fail (rc 1, stdout empty, one
// stderr line: the shape of the real native query failure in
// testdata/restic-timer-systemctl/query-failure-a, whose text it does not copy).
//
// Opt-in extensions (the decommission tests; every one is inert unless set, so
// the apply tests behave as before):
//   - <unit>.runtime in FAKE_SYSTEMCTL_DIR holds "<ActiveState> <SubState>" and
//     models a unit that is running in memory independently of its unit file:
//     `show` reports those states (LoadState=not-found when the unit file is
//     gone) and a successful `stop` removes the file.
//   - FAKE_SYSTEMCTL_STRICT_STOP=1: `stop` of a unit that is not loaded (no unit
//     file and no runtime state) fails like systemd does.
//   - FAKE_SYSTEMCTL_STOP_RESULT=failed: a successful `stop` of a unit that has
//     runtime state leaves it at "failed failed" instead of removing the state,
//     as real systemd does for a stopped oneshot that was killed.
//   - `reset-failed` (real captures, vm-target Ubuntu 24.04.4, systemd 255.4-1ubuntu8.16):
//     a unit whose runtime state is "failed ..." goes back to not-found/inactive
//     (the state file is removed), rc 0; any other loaded unit is unchanged, rc
//     0; with FAKE_SYSTEMCTL_STRICT_STOP=1 an unknown unit (no unit file, no
//     runtime state) fails with rc 1 and "Failed to reset failed state of unit
//     X: Unit X not loaded."
//   - FAKE_SYSTEMCTL_STOP_NOOP=<unit,...>: `stop` of that unit exits 0 but
//     changes nothing (a stop that did not actually stop it).
const fakeSystemctlShim = `#!/usr/bin/env python3
import os, pathlib, sys

state = pathlib.Path(os.environ["FAKE_SYSTEMCTL_DIR"])
unitdir = pathlib.Path(os.environ["FAKE_UNIT_DIR"])
args = sys.argv[1:]
with open(state / "calls.log", "a") as fh:
    fh.write(" ".join(args) + "\n")

props = [a.split("=", 1)[1] for a in args if a.startswith("--property=")]
pos = [a for a in args if not a.startswith("-")]
cmd = pos[0] if pos else ""
unit = pos[1] if len(pos) > 1 else ""
exists = bool(unit) and (unitdir / unit).exists()


def flag(kind):
    p = state / (unit + "." + kind)
    if not exists and p.exists():
        p.unlink()  # a dangling enablement of a removed unit file
    return p.exists()


def setflag(kind, on):
    p = state / (unit + "." + kind)
    if on:
        p.touch()
    elif p.exists():
        p.unlink()


for rule in filter(None, os.environ.get("FAKE_SYSTEMCTL_FAIL", "").split(",")):
    action, _, target = rule.partition(":")
    if action == cmd and target == unit:
        if cmd == "restart":
            setflag("active", False)  # a failed restart has already stopped the old process
        sys.stderr.write("injected failure for " + rule + "\n")
        sys.exit(1)

if cmd == "show":
    if os.environ.get("FAKE_SYSTEMCTL_SHOW_FAIL"):
        sys.stderr.write("systemctl show is broken in this test\n")
        sys.exit(1)
    active, enabled = flag("active"), flag("enabled")
    runtime = state / (unit + ".runtime")
    if exists:
        full = {
            "Id": unit, "LoadState": "loaded",
            "ActiveState": "active" if active else "inactive",
            "SubState": "waiting" if active else "dead",
            "UnitFileState": "enabled" if enabled else "disabled",
            "FragmentPath": str(unitdir / unit),
        }
    else:
        full = {"Id": unit, "LoadState": "not-found", "ActiveState": "inactive",
                "SubState": "dead", "UnitFileState": ""}
    if runtime.exists():
        full["ActiveState"], full["SubState"] = runtime.read_text().split()[:2]
    if "--value" in args:
        # Real captures (vm-target Ubuntu 24.04.4, systemd 255; identical on AlmaLinux
        # 9.8, systemd 252; testdata/restic-timer-systemctl): with --value every
        # requested property is printed as a bare value on its own line, an absent
        # unit's UnitFileState being one empty line, and the rc is 0 for any state.
        for key in props:
            print(full.get(key, ""))
        sys.exit(0)
    for key in (props or list(full)):
        print("%s=%s" % (key, full.get(key, "")))
    sys.exit(0)
if cmd == "is-enabled":
    if exists and flag("enabled"):
        print("enabled")
        sys.exit(0)
    print("disabled" if exists else "not-found")
    sys.exit(1)
if cmd == "is-active":
    if exists and flag("active"):
        print("active")
        sys.exit(0)
    print("inactive")
    sys.exit(3)
if cmd in ("enable", "start", "restart"):
    if not exists:
        sys.stderr.write("Unit file %s does not exist.\n" % unit)
        sys.exit(1)
    setflag("enabled" if cmd == "enable" else "active", True)
    sys.exit(0)
if cmd == "stop":
    runtime = state / (unit + ".runtime")
    if unit in os.environ.get("FAKE_SYSTEMCTL_STOP_NOOP", "").split(","):
        sys.exit(0)
    if os.environ.get("FAKE_SYSTEMCTL_STRICT_STOP") and not exists and not runtime.exists():
        # Real capture (vm-target, Ubuntu 24.04.4, systemd 255.4-1ubuntu8.16, 2026-12-04):
        # systemctl stop restic-maintenance.service on a unit that was never
        # installed prints this on stderr and exits 5.
        sys.stderr.write("Failed to stop %s: Unit %s not loaded.\n" % (unit, unit))
        sys.exit(5)
    if runtime.exists():
        result = os.environ.get("FAKE_SYSTEMCTL_STOP_RESULT")
        if result:
            runtime.write_text("%s %s\n" % (result, result))
        else:
            runtime.unlink()
    setflag("active", False)
    sys.exit(0)
if cmd == "reset-failed":
    runtime = state / (unit + ".runtime")
    if os.environ.get("FAKE_SYSTEMCTL_STRICT_STOP") and not exists and not runtime.exists():
        sys.stderr.write("Failed to reset failed state of unit %s: Unit %s not loaded.\n" % (unit, unit))
        sys.exit(1)
    if runtime.exists() and runtime.read_text().split()[0] == "failed":
        runtime.unlink()
    sys.exit(0)
if cmd == "disable":
    setflag("enabled", False)
    sys.exit(0)
if cmd == "list-unit-files":
    if exists:
        print("%s enabled" % unit)
    sys.exit(0)
sys.exit(0)  # daemon-reload, daemon-reexec, ...
`

// fakeHtpasswdShim stands in for htpasswd (host-monitoring Step 8): it prints
// "<user>:<bcrypt-looking hash>" for `-nbBC 10 <user> <password>`, and fails
// when FAKE_HTPASSWD_FAIL is set. The hash is a fixed marker so a test can look
// for it in the output.
const fakeHtpasswdShim = `#!/bin/sh
if [ -n "$FAKE_HTPASSWD_FAIL" ]; then
  echo "htpasswd: injected failure" >&2
  exit 1
fi
# args: -nbBC 10 <user> <password>
echo "$3:\$2y\$10\$SENTINEL-NEW-BCRYPT-HASH-0003"
`

// fakeResticShim answers every subcommand with FAKE_RESTIC_RC (default 0) and
// `[]` for `snapshots`. A non-zero code prints an error that is NOT the
// "no repository" message, so the backup script and Step 10a fail closed.
const fakeResticShim = `#!/bin/sh
rc="${FAKE_RESTIC_RC:-0}"
if [ "$rc" != 0 ]; then
  echo "Fatal: unable to open repository (test shim)" >&2
  exit "$rc"
fi
case "$1" in
  snapshots) echo '[]' ;;
esac
exit 0
`

type resticHarness struct {
	t       *testing.T
	root    string
	bin     string // fake systemctl
	fakeBin string // fake restic
	state   string // fake systemctl state
}

func newResticHarness(t *testing.T) *resticHarness {
	t.Helper()
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		t.Skipf("ansible-playbook not installed: %v", err)
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not installed: %v", err)
	}
	h := &resticHarness{t: t, root: t.TempDir()}
	h.bin = h.p("shim/systemctl-bin")
	h.fakeBin = h.p("shim/restic-bin")
	h.state = h.p("shim/state")
	for _, dir := range []string{h.bin, h.fakeBin, h.state, h.p("etc/pilot"), h.p("etc/systemd/system"), h.p("usr/local/bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.write("shim/systemctl-bin/systemctl", fakeSystemctlShim, 0o755)
	h.write("shim/restic-bin/restic", fakeResticShim, 0o755)
	h.write("shim/systemctl-bin/htpasswd", fakeHtpasswdShim, 0o755)
	return h
}

func (h *resticHarness) p(rel string) string { return filepath.Join(h.root, rel) }

func (h *resticHarness) write(rel, content string, mode os.FileMode) {
	h.t.Helper()
	path := h.p(rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := execfile.WriteFile(path, []byte(content), mode); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		h.t.Fatal(err)
	}
}

// read returns a file's content under the temp root and whether it exists.
func (h *resticHarness) read(rel string) (string, bool) {
	b, err := os.ReadFile(h.p(rel))
	if err != nil {
		return "", false
	}
	return string(b), true
}

func (h *resticHarness) exists(rel string) bool {
	_, err := os.Lstat(h.p(rel))
	return err == nil
}

// seedUnit puts a unit file in place and sets its fake enabled/active state.
func (h *resticHarness) seedUnit(name, content string, enabled, active bool) {
	h.t.Helper()
	h.write("etc/systemd/system/"+name, content, 0o644)
	for kind, on := range map[string]bool{"enabled": enabled, "active": active} {
		path := filepath.Join(h.state, name+"."+kind)
		if on {
			if err := os.WriteFile(path, nil, 0o644); err != nil {
				h.t.Fatal(err)
			}
		} else {
			_ = os.Remove(path)
		}
	}
}

// seedUnitFlags sets only the fake enabled/active state of a unit whose file is
// already in place.
func (h *resticHarness) seedUnitFlags(name string, enabled, active bool) {
	h.t.Helper()
	for kind, on := range map[string]bool{"enabled": enabled, "active": active} {
		path := filepath.Join(h.state, name+"."+kind)
		if on {
			if err := os.WriteFile(path, nil, 0o644); err != nil {
				h.t.Fatal(err)
			}
		} else {
			_ = os.Remove(path)
		}
	}
}

func (h *resticHarness) flag(unit, kind string) bool {
	_, err := os.Stat(filepath.Join(h.state, unit+"."+kind))
	return err == nil
}

// calls returns the systemctl invocations since the last resetCalls.
func (h *resticHarness) calls() []string {
	b, err := os.ReadFile(filepath.Join(h.state, "calls.log"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func (h *resticHarness) resetCalls() { _ = os.Remove(filepath.Join(h.state, "calls.log")) }

// callsMatching returns the systemctl calls that contain every substring.
func (h *resticHarness) callsMatching(subs ...string) []string {
	var out []string
	for _, c := range h.calls() {
		ok := true
		for _, s := range subs {
			if !strings.Contains(c, s) {
				ok = false
			}
		}
		if ok {
			out = append(out, c)
		}
	}
	return out
}

// paths redirects every path the restic playbooks write into the temp dir.
func (h *resticHarness) paths() map[string]any {
	return map[string]any{
		"restic_env_path":                      h.p("etc/pilot/restic-env"),
		"restic_script_path":                   h.p("usr/local/bin/pilot-restic-backup.sh"),
		"restic_service_unit_path":             h.p("etc/systemd/system/restic-backup.service"),
		"restic_timer_unit_path":               h.p("etc/systemd/system/restic-backup.timer"),
		"restic_maintenance_script_path":       h.p("usr/local/bin/pilot-restic-maintenance.sh"),
		"restic_maintenance_service_unit_path": h.p("etc/systemd/system/restic-maintenance.service"),
		"restic_maintenance_timer_unit_path":   h.p("etc/systemd/system/restic-maintenance.timer"),
	}
}

// resticBackupVars is the minimum a restic-backup apply needs: secrets and an
// external-looking repository, so neither the destination gate nor the
// seaweedfs auto-detect is involved.
func resticBackupVars() map[string]any {
	return map[string]any{
		"restic_aws_access_key_id":     "AKIATESTACCESSKEY",
		"restic_aws_secret_access_key": "test-secret-key",
		"restic_password":              "test-repo-password",
		"restic_repository":            "s3:https://s3.example.invalid/pilot-test",
	}
}

type resticRunOpts struct {
	Playbook string // restic-backup-apply.yml | restic-maintenance-apply.yml
	// PlaybookDir is the directory under playbooks/ the playbook is loaded from
	// (default "apply"); the decommission tests use "decommission".
	PlaybookDir string
	// Tags is passed to ansible-playbook as --tags.
	Tags     []string
	Host     string                    // inventory name of the host under test (default "localhost")
	Groups   map[string][]string       // inventory groups; the host under test is NOT added implicitly
	HostVars map[string]map[string]any // per inventory host (other hosts need no connection: they are not run)
	Extra    map[string]any            // extra vars (-e), over the redirected paths
	Env      []string                  // extra environment for ansible-playbook
	// SkipTags is passed to ansible-playbook as --skip-tags.
	SkipTags []string
	// ImportTags runs the play through an import_playbook with these tags (the shape of
	// site.yml) instead of directly.
	ImportTags []string
	// FactCacheDir turns on what the repo's Ansible config does in production:
	// gathering smart into a one-hour jsonfile fact cache in this directory. The
	// cached facts of a host are visible to the play even without fact gathering,
	// so a stale entry (seedFactCache) is what a deployed host's play would read.
	FactCacheDir string
	// GatherFacts keeps the play's fact gathering on under OnlyTasks (which turns it
	// off). With FactCacheDir it is what loads the cached facts into the play, the
	// way `gathering = smart` does in production.
	GatherFacts bool
	Check       bool // --check
	// FakeRestic puts the fake restic shim first in PATH. Leave false to use the
	// real restic (or none).
	FakeRestic bool
	// OnlyTasks, when set, runs just the production tasks (pre_tasks, tasks and
	// the tasks nested in blocks) whose names start with one of these prefixes,
	// in order, without fact gathering. pickTasks drops no_log from them, so use
	// it only with throwaway test values.
	OnlyTasks []string
	// KeepNoLog names (prefixes) of the picked tasks that keep no_log: true, for a
	// test that checks a task hides what it handles. Everything else picked still
	// loses it (see OnlyTasks).
	KeepNoLog []string
	// Transform, when set, rewrites the loaded production play before it runs:
	// the host-monitoring tests use it to drop the steps that install packages,
	// create users or download a release, and to remove the root ownership the
	// test cannot apply. Everything else stays the production tasks.
	Transform func(play map[string]any)
}

type resticTask struct {
	Name                     string
	Changed, Failed, Skipped bool
	Msg                      string
}

type resticRun struct {
	Tasks []resticTask
	Raw   string
	Err   error // non-nil when ansible-playbook exited non-zero
}

// Failed reports whether the play failed.
func (r resticRun) Failed() bool { return r.Err != nil }

// task returns the first task whose name starts with prefix.
func (r resticRun) task(prefix string) (resticTask, bool) {
	for _, tk := range r.Tasks {
		if strings.HasPrefix(tk.Name, prefix) {
			return tk, true
		}
	}
	return resticTask{}, false
}

// ran reports whether a task with the prefix ran (was not skipped).
func (r resticRun) ran(prefix string) bool {
	tk, ok := r.task(prefix)
	return ok && !tk.Skipped
}

// messages is every task message joined, for sentinel greps.
func (r resticRun) messages() string {
	var b strings.Builder
	for _, tk := range r.Tasks {
		b.WriteString(tk.Msg)
		b.WriteString("\n")
	}
	return b.String()
}

// anyChanged reports whether any task reported changed.
func (r resticRun) anyChanged() bool {
	for _, tk := range r.Tasks {
		if tk.Changed {
			return true
		}
	}
	return false
}

// failureMsg is the message of the first failed task that is not a rescue
// bookkeeping task.
func (r resticRun) failureMsg() string {
	for _, tk := range r.Tasks {
		if tk.Failed {
			return tk.Name + ": " + tk.Msg
		}
	}
	return ""
}

// run executes one ansible-playbook run of the (transformed) production play.
func (h *resticHarness) run(o resticRunOpts) resticRun {
	h.t.Helper()
	host := o.Host
	if host == "" {
		host = "localhost"
	}
	var play map[string]any
	if o.PlaybookDir == "" || o.PlaybookDir == "apply" {
		play = loadFirstPlay(h.t, o.Playbook)
	} else {
		play = loadFirstPlayIn(h.t, o.PlaybookDir, o.Playbook)
	}
	play["hosts"] = host
	play["become"] = false
	// Only restic-backup has top-level steps that install packages, edit
	// /etc/hosts or reach a SeaweedFS host; restic-maintenance's steps are all
	// inside its block and stay.
	var keep []any
	for _, task := range play["tasks"].([]any) {
		name, _ := task.(map[string]any)["name"].(string)
		if o.Playbook == "restic-backup-apply.yml" {
			drop := false
			for _, prefix := range []string{"Step 1:", "Step 1b:", "Step 2:", "Step 2b:"} {
				if strings.HasPrefix(name, prefix) {
					drop = true
				}
			}
			if drop {
				continue
			}
		}
		keep = append(keep, task)
	}
	play["tasks"] = keep
	absolutizeTaskIncludes(h.t, play)
	if o.Transform != nil {
		o.Transform(play)
	}
	if len(o.OnlyTasks) > 0 {
		picked := pickTasks(play, func(name string) bool {
			for _, prefix := range o.OnlyTasks {
				if strings.HasPrefix(name, prefix) {
					return true
				}
			}
			return false
		})
		for _, task := range picked {
			m, _ := task.(map[string]any)
			name, _ := m["name"].(string)
			for _, prefix := range o.KeepNoLog {
				if strings.HasPrefix(name, prefix) {
					m["no_log"] = true
				}
			}
		}
		delete(play, "pre_tasks")
		play["tasks"] = picked
		play["gather_facts"] = o.GatherFacts
	}

	hosts := map[string]map[string]any{host: localHostVars()}
	for name, vars := range o.HostVars {
		if hosts[name] == nil {
			hosts[name] = map[string]any{}
		}
		for k, v := range vars {
			hosts[name][k] = v
		}
	}
	children := map[string]any{}
	for group, members := range o.Groups {
		gh := map[string]any{}
		for _, m := range members {
			gh[m] = hosts[m]
			if hosts[m] == nil {
				hosts[m] = map[string]any{}
				gh[m] = hosts[m]
			}
		}
		children[group] = map[string]any{"hosts": gh}
	}
	// The host under test must be in the inventory even when no group lists it.
	if len(children) == 0 {
		children["ungrouped_test"] = map[string]any{"hosts": map[string]any{host: hosts[host]}}
	}
	inv := map[string]any{"all": map[string]any{"children": children}}

	extra := h.paths()
	for k, v := range o.Extra {
		extra[k] = v
	}

	dir := h.p(fmt.Sprintf("run-%d", len(h.runs())))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		h.t.Fatal(err)
	}
	writeYAML := func(name string, v any) string {
		body, err := yaml.Marshal(v)
		if err != nil {
			h.t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			h.t.Fatal(err)
		}
		return path
	}
	invPath := writeYAML("inventory.yml", inv)
	playPath := writeYAML("play.yml", []map[string]any{play})
	varsBody, err := json.Marshal(extra)
	if err != nil {
		h.t.Fatal(err)
	}
	varsPath := filepath.Join(dir, "vars.json")
	if err := os.WriteFile(varsPath, varsBody, 0o600); err != nil {
		h.t.Fatal(err)
	}

	entry := playPath
	if len(o.ImportTags) > 0 {
		entry = writeYAML("import.yml", []map[string]any{{"import_playbook": playPath, "tags": o.ImportTags}})
	}
	args := []string{"-i", invPath, entry, "-e", "@" + varsPath}
	if o.Check {
		args = append(args, "--check")
	}
	if len(o.Tags) > 0 {
		args = append(args, "--tags", strings.Join(o.Tags, ","))
	}
	if len(o.SkipTags) > 0 {
		args = append(args, "--skip-tags", strings.Join(o.SkipTags, ","))
	}
	cmd := exec.Command("ansible-playbook", args...)
	path := h.bin + string(os.PathListSeparator) + os.Getenv("PATH")
	if o.FakeRestic {
		path = h.fakeBin + string(os.PathListSeparator) + path
	}
	cmd.Env = append(os.Environ(),
		"ANSIBLE_STDOUT_CALLBACK=json", "ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCALHOST_WARNING=False",
		"ANSIBLE_INVENTORY_UNPARSED_WARNING=False",
		"PATH="+path,
		"FAKE_SYSTEMCTL_DIR="+h.state, "FAKE_UNIT_DIR="+h.p("etc/systemd/system"),
	)
	if o.FactCacheDir != "" {
		cmd.Env = append(cmd.Env, "ANSIBLE_GATHERING=smart", "ANSIBLE_CACHE_PLUGIN=jsonfile",
			"ANSIBLE_CACHE_PLUGIN_CONNECTION="+o.FactCacheDir, "ANSIBLE_CACHE_PLUGIN_TIMEOUT=3600")
	}
	cmd.Env = append(cmd.Env, o.Env...)
	out, runErr := cmd.Output()
	if _, isExit := runErr.(*exec.ExitError); runErr != nil && !isExit {
		h.t.Fatalf("ansible-playbook did not run: %v", runErr)
	}
	res := resticRun{Raw: string(out), Err: runErr}

	tasks, err := resticTasksFromCallback(out, host)
	if err != nil {
		h.t.Fatalf("parse JSON callback output (%v): %v\n%s", runErr, err, out)
	}
	res.Tasks = tasks
	return res
}

// callbackLoopItem is the part of one result of a looped task in the JSON callback that says
// how the item went: failed or skipped. It is the ONE place that reads those two states of a
// loop item (results[]); a test that needs to know whether an item was skipped or failed asks
// this type and never reads item.skipped or item.failed itself, because ansible-core 2.22 no
// longer prints either key on a loop item (they are Destination.NOT_CALLBACK in
// ansible/_internal/_task.py), which AGENTS.md section 4.5 point 22 describes.
type callbackLoopItem struct {
	// Failed and Skipped are pointers because the keys are not always there: ansible-core 2.19
	// prints "failed": true|false on a loop item that ran and "skipped": true on one that was
	// skipped; 2.22 prints neither, so a reader that asks for item.failed sees false for an item
	// that failed and one that asks for item.skipped sees false for an item that was skipped.
	Failed  *bool `json:"failed"`
	Skipped *bool `json:"skipped"`
	// Exception is what marks a failed item on every series: a failed item carries the key
	// ("(traceback unavailable)" for an assert, a traceback for a module) and an item that
	// did not fail does not (2.19.15, 2.22.0 and 2.22.1, the captures in
	// testdata/ansible-loop-items).
	Exception any `json:"exception"`
	// SkipReason and FalseCondition are what marks a skipped item on every series: an item a
	// `when` turned away carries both ("Conditional result was False" and the expression) and an
	// item that ran carries neither (2.19.2 and 2.22.1, debug-loop-skipped-* in the same
	// testdata directory).
	SkipReason     any `json:"skip_reason"`
	FalseCondition any `json:"false_condition"`
}

// failed reports whether the loop item failed: its own failed key when the series prints
// one, otherwise the exception it carries.
func (i callbackLoopItem) failed() bool {
	if i.Failed != nil {
		return *i.Failed
	}
	return i.Exception != nil
}

// skipped reports whether the loop item was skipped: its own skipped key when it is true,
// otherwise the skip reason or the false condition it carries.
func (i callbackLoopItem) skipped() bool {
	return (i.Skipped != nil && *i.Skipped) || i.SkipReason != nil || i.FalseCondition != nil
}

// callbackLoopItemOf reads one results[] entry that a test decoded as a generic map.
func callbackLoopItemOf(t *testing.T, entry any) callbackLoopItem {
	t.Helper()
	raw, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	var item callbackLoopItem
	if err := json.Unmarshal(raw, &item); err != nil {
		t.Fatalf("a loop item of the JSON callback is not an object: %v (%s)", err, raw)
	}
	return item
}

// resticCallbackItem is one result of a looped task in the JSON callback.
type resticCallbackItem struct {
	callbackLoopItem
	Msg callbackMsg `json:"msg"`
}

// resticTasksFromCallback reads the tasks of one host out of the JSON callback document. A
// looped task's message is the task's own ("One or more items failed" for a failed loop, on
// every series) followed by the message of each item that failed: the item carries the text
// of its fail_msg, which is what the gate tests assert on.
func resticTasksFromCallback(out []byte, host string) ([]resticTask, error) {
	var cb struct {
		Plays []struct {
			Tasks []struct {
				Task  struct{ Name string } `json:"task"`
				Hosts map[string]struct {
					Changed bool        `json:"changed"`
					Failed  bool        `json:"failed"`
					Skipped bool        `json:"skipped"`
					Msg     callbackMsg `json:"msg"`
					// A looped task reports its items here; a failed item carries the message.
					Results []resticCallbackItem `json:"results"`
				} `json:"hosts"`
			} `json:"tasks"`
		} `json:"plays"`
	}
	if err := json.Unmarshal(out, &cb); err != nil {
		return nil, err
	}
	var tasks []resticTask
	for _, p := range cb.Plays {
		for _, tk := range p.Tasks {
			r, ok := tk.Hosts[host]
			if !ok {
				continue
			}
			msg := string(r.Msg)
			for _, item := range r.Results {
				if item.failed() {
					msg += " " + string(item.Msg)
				}
			}
			tasks = append(tasks, resticTask{Name: tk.Task.Name, Changed: r.Changed, Failed: r.Failed, Skipped: r.Skipped, Msg: msg})
		}
	}
	return tasks, nil
}

// loadFirstPlayIn is loadFirstPlay for a playbook outside playbooks/apply.
func loadFirstPlayIn(t *testing.T, dir, playbook string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("../../playbooks", dir, playbook))
	if err != nil {
		t.Fatal(err)
	}
	var plays []map[string]any
	if err := yaml.Unmarshal(raw, &plays); err != nil {
		t.Fatal(err)
	}
	return plays[0]
}

// seedRuntime makes the fake systemctl report a unit as running in memory
// ("<ActiveState> <SubState>") independently of its unit file.
func (h *resticHarness) seedRuntime(unit, activeState, subState string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.state, unit+".runtime"), []byte(activeState+" "+subState+"\n"), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// runtimeState returns the unit's runtime state file content ("" when absent).
func (h *resticHarness) runtimeState(unit string) string {
	b, err := os.ReadFile(filepath.Join(h.state, unit+".runtime"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// runs lists the run directories so far (used to number them).
func (h *resticHarness) runs() []string {
	matches, _ := filepath.Glob(h.p("run-*"))
	return matches
}

// finalMsg is the message of the rescue's closing fail task, which says what
// was and was not rolled back.
func (r resticRun) finalMsg() string {
	if tk, ok := r.task("ROLLBACK — surface the original failure"); ok {
		return tk.Msg
	}
	return ""
}

// sourceEnv sources an env file the way the backup script does (`. file` in a
// POSIX shell) and returns the named variables. It runs with an empty
// environment so nothing leaks in, and fails the test if sourcing fails.
func (h *resticHarness) sourceEnv(rel string, names ...string) map[string]string {
	h.t.Helper()
	return h.sourceEnvWith("sh", rel, names...)
}

// sourceEnvWith is sourceEnv for a chosen shell.
func (h *resticHarness) sourceEnvWith(shell, rel string, names ...string) map[string]string {
	h.t.Helper()
	var script strings.Builder
	script.WriteString(". " + h.p(rel) + "\n")
	for _, n := range names {
		script.WriteString(`printf '%s\0' "$` + n + `"` + "\n")
	}
	out, err := exec.Command("env", "-i", "PATH=/usr/bin:/bin", shell, "-c", script.String()).Output()
	if err != nil {
		h.t.Fatalf("%s: sourcing %s failed: %v\n%s", shell, rel, err, out)
	}
	parts := strings.Split(string(out), "\x00")
	got := map[string]string{}
	for i, n := range names {
		if i < len(parts) {
			got[n] = parts[i]
		}
	}
	return got
}

// secretForms lists the forms in which a secret can reach the callback output
// of a run: its plain text and its base64. The base64 matters because the
// rollback probes slurp whole credential-bearing files, and a slurp result (and
// every loop item that carries it) holds the file as base64: a secret that is a
// substring of such a file shows up as the interior of the file's base64, whose
// alignment depends on the offset of the secret inside the file, so all three
// alignments (offset 0, 1 or 2 bytes into a 3-byte group) are listed. Only the
// base64 characters wholly determined by the secret are kept, so a needle never
// depends on the bytes around the secret. Pass a whole file's content as well to
// also cover its exact base64.
func secretForms(secret string) map[string]string {
	forms := map[string]string{"plain text": secret}
	for shift := 0; shift < 3; shift++ {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00", shift) + secret))
		from := (shift*8 + 5) / 6
		to := (shift + len(secret)) * 8 / 6
		if to-from < 12 {
			// A needle this short could match unrelated text; the callers' sentinels are longer.
			continue
		}
		forms[fmt.Sprintf("base64 at offset %d", shift)] = enc[from:to]
	}
	return forms
}

// assertNoSecretInOutput fails when any of the secrets appears in the run's
// whole callback output, in plain text or as base64 (see secretForms). The
// secrets are obviously synthetic sentinels a test planted in the files that
// exist before the run and in the configured inputs. It also fails when a
// secret is too short to be told apart from unrelated output, so a test cannot
// silently lose its base64 check.
func assertNoSecretInOutput(t *testing.T, run resticRun, what string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if len(secret) < 16 {
			t.Fatalf("test bug: the sentinel %q is too short (%d) for a reliable base64 check", secret, len(secret))
		}
		for form, needle := range secretForms(secret) {
			if strings.Contains(run.Raw, needle) {
				t.Errorf("%s: the callback output contains the sentinel %q as %s (a no_log is missing on a task that reads or writes it)", what, secret, form)
			}
		}
	}
}

// requireRestic returns the path of the real restic binary. Where it is missing
// the test is skipped, except under CI (GitHub Actions sets CI): there the
// workflow installs restic, so a missing binary is a broken job, and a silent
// skip would leave the #473 guarantee unchecked.
func requireRestic(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("restic")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("restic is required under CI (the Go test job installs it): %v", err)
		}
		t.Skipf("restic not installed: %v", err)
	}
	return path
}

// absolutizeTaskIncludes points every `include_tasks` of the play that names a
// shared task file (`tasks/<name>.yml`, relative to playbooks/apply/) at the
// real file. The harness writes the play into a temp dir, where that relative
// path does not exist; the shared file stays the production one.
func absolutizeTaskIncludes(t *testing.T, node any) {
	t.Helper()
	switch v := node.(type) {
	case []any:
		for _, item := range v {
			absolutizeTaskIncludes(t, item)
		}
	case map[string]any:
		for _, key := range []string{"ansible.builtin.include_tasks", "include_tasks"} {
			switch inc := v[key].(type) {
			case string:
				v[key] = absoluteSharedTask(t, inc)
			case map[string]any:
				if file, ok := inc["file"].(string); ok {
					inc["file"] = absoluteSharedTask(t, file)
				}
			}
		}
		for _, child := range v {
			absolutizeTaskIncludes(t, child)
		}
	}
}

func absoluteSharedTask(t *testing.T, file string) string {
	t.Helper()
	if !strings.HasPrefix(file, "tasks/") {
		return file
	}
	abs, err := filepath.Abs(filepath.Join("..", "..", "playbooks", "apply", file))
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// seedFactCache fills a jsonfile fact cache directory with one REAL gather of
// localhost (so the file has the format and key names this ansible-core writes),
// then overwrites the given facts in it. The play it seeds for must name the host
// "localhost". It returns nothing: the test reads the stale value back through the
// run itself and fails when the cache was not loaded.
func seedFactCache(t *testing.T, dir string, override map[string]any) {
	t.Helper()
	seed := filepath.Join(t.TempDir(), "seed.yml")
	if err := os.WriteFile(seed, []byte("- hosts: localhost\n  connection: local\n  gather_facts: true\n  tasks: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ansible-playbook", "-i", "localhost,", seed)
	cmd.Env = append(os.Environ(), "ANSIBLE_GATHERING=smart", "ANSIBLE_CACHE_PLUGIN=jsonfile",
		"ANSIBLE_CACHE_PLUGIN_CONNECTION="+dir, "ANSIBLE_CACHE_PLUGIN_TIMEOUT=3600", "ANSIBLE_LOCALHOST_WARNING=False")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("seeding the fact cache: %v\n%s", err, out)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(files) != 1 {
		t.Fatalf("want one cache file for localhost, got %v", files)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var envelope map[string]any
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("cache file %s: %v", files[0], err)
	}
	payload, ok := envelope["__payload__"].(string)
	if !ok {
		t.Fatalf("this ansible-core's jsonfile cache has no __payload__ envelope (keys %v); update seedFactCache", mapKeys(envelope))
	}
	var facts map[string]any
	if err := json.Unmarshal([]byte(payload), &facts); err != nil {
		t.Fatalf("cache payload: %v", err)
	}
	for k, v := range override {
		facts[k] = v
	}
	body, _ := json.Marshal(facts)
	envelope["__payload__"] = string(body)
	out, _ := json.Marshal(envelope)
	if err := os.WriteFile(files[0], out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
