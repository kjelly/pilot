package spec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/execfile"
)

// The apply of the external-device syslog receiver decides in three places
// whether rsyslog must restart and whether the applied-state record may be
// written (log-server-apply.yml Steps 3b, 6a, 7b). The helper that decides
// "pending" is tested on its own (log_server_network_check_helper_test.go);
// these tests run the production tasks themselves, extracted by name, through
// real Ansible with the real helper, a fake `ss` and a stateful fake
// `systemctl` (restic_apply_testlib_test.go), and read the outcome from the
// calls the fake systemctl saw and from the files on disk.

const (
	netApplyHelperTask  = "Install the external syslog receiver check helper"
	netApplyRemoveTask  = "Step 3b: Remove 20-pilot-network-receiver.conf (external-device syslog is off)"
	netApplyPendingTask = "Step 6a: Check whether rsyslog runs the external syslog receiver as it was last applied"
	netApplyRestartTask = "Step 6a: Restart rsyslog only if the receiver config, its SELinux port label or its log-root access changed"
	netApplyVerifyTask  = "Step 7b: Check the external syslog receiver sockets"
	netApplyAssertTask  = "Step 7b: rsyslog holds the external syslog receiver sockets as configured"
	netApplyRecordTask  = "Step 7b: Record what rsyslog was last applied with"
)

// netApplyOrder is the order the production block must run the tasks in:
// render or remove, the pending check, the restart, then verify, assert and
// record. The record must follow the verification: a record written before
// it would claim a state nobody checked.
var netApplyOrder = []string{
	netApplyHelperTask, logServerNetworkRenderTask, netApplyRemoveTask, netApplyPendingTask,
	netApplyRestartTask, netApplyVerifyTask, netApplyAssertTask, netApplyRecordTask,
}

// netApply is one host: the drop-in directory, the applied-state record, a
// fake ss and a fake systemctl with rsyslog running.
type netApply struct {
	*netCheck
	unitDir, sysState string
}

func newNetApply(t *testing.T) *netApply {
	t.Helper()
	requireSiemReceiverTools(t)
	a := &netApply{netCheck: newNetCheck(t)}
	a.unitDir = filepath.Join(a.dir, "units")
	a.sysState = filepath.Join(a.dir, "systemctl-state")
	for _, d := range []string{a.unitDir, a.sysState} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := execfile.WriteFile(filepath.Join(a.dir, "bin", "systemctl"), []byte(fakeSystemctlShim), 0o755); err != nil {
		t.Fatal(err)
	}
	// rsyslog is installed, enabled and running.
	a.write(filepath.Join(a.unitDir, "rsyslog"), "[Service]\n")
	a.write(filepath.Join(a.sysState, "rsyslog.enabled"), "")
	a.write(filepath.Join(a.sysState, "rsyslog.active"), "")
	return a
}

func (a *netApply) restarts() int {
	raw, _ := os.ReadFile(filepath.Join(a.sysState, "calls.log"))
	n := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "restart") {
			n++
		}
	}
	return n
}

func (a *netApply) exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (a *netApply) read(path string) string {
	raw, _ := os.ReadFile(path)
	return string(raw)
}

// seedApplied makes the host look as it is after a successful apply of s:
// the drop-in is on disk and the record agrees with it.
func (a *netApply) seedApplied(s networkSettings) {
	a.t.Helper()
	a.write(a.conf, renderNetworkConf(a.t, "/srv/siem", s))
	if code, _, errText := a.run("record"); code != 0 {
		a.t.Fatalf("record: exit %d %s", code, errText)
	}
}

// applySettings are the facts the pre-task gates would have set.
type applySettings struct {
	on bool
	networkSettings
}

// apply runs the production tasks of Steps 3b, 6a and 7b in order and returns
// the failed task ("" when the play went through). retries are shortened to
// one attempt: the until loop of Step 7b waits ten seconds for a socket that
// never comes.
func (a *netApply) apply(s applySettings) string {
	a.t.Helper()
	play := loadFirstPlay(a.t, "log-server-apply.yml")
	helperSrc, err := filepath.Abs(logServerNetworkHelper)
	if err != nil {
		a.t.Fatal(err)
	}
	var tasks []any
	for _, name := range netApplyOrder {
		task := findNamedTask(a.t, play, name)
		for _, k := range []string{"tags"} {
			delete(task, k)
		}
		for _, module := range []string{"ansible.builtin.copy", "ansible.builtin.file"} {
			if args, ok := task[module].(map[string]any); ok {
				delete(args, "owner")
				delete(args, "group")
				if name == netApplyHelperTask {
					args["src"] = helperSrc
				}
			}
		}
		if name == netApplyVerifyTask {
			task["retries"] = 1
			task["delay"] = 0
		}
		tasks = append(tasks, task)
	}
	tasks = append(tasks, showTask([]string{"siem_network_on"}))
	senders := make([]any, 0, len(s.senders))
	for _, sender := range s.senders {
		senders = append(senders, sender)
	}
	vars := map[string]any{
		"siem_network_on":            s.on,
		"siem_network_tcp_on":        s.tcpPort != 0,
		"siem_network_udp_on":        s.udpPort != 0,
		"siem_network_tcp_port_n":    s.tcpPort,
		"siem_network_udp_port_n":    s.udpPort,
		"siem_network_bind":          s.bind,
		"siem_network_senders":       senders,
		"siem_log_root":              "/srv/siem",
		"siem_network_conf":          a.conf,
		"siem_network_state_file":    a.state,
		"siem_network_check":         filepath.Join(a.dir, "installed-check"),
		"siem_receiver_relp_enabled": false,
	}
	env := map[string]any{
		"PATH":                         filepath.Join(a.dir, "bin") + ":" + os.Getenv("PATH"),
		"PILOT_NETCHECK_NETWORK_CONF":  a.conf,
		"PILOT_NETCHECK_RECEIVER_CONF": a.legacy,
		"PILOT_NETCHECK_RSYSLOG_DIR":   a.rsyslogDir,
		"PILOT_NETCHECK_STATE":         a.state,
		"FAKE_SYSTEMCTL_DIR":           a.sysState,
		"FAKE_UNIT_DIR":                a.unitDir,
	}
	inv := map[string]any{"all": map[string]any{"children": map[string]any{
		"log-server": map[string]any{"hosts": map[string]any{"localhost": localHostVars()}},
	}}}
	_, failed := tryInventoryPlaysIn(a.t, inv, nil, []map[string]any{{
		"name": "apply", "hosts": "log-server", "gather_facts": false, "become": false,
		"vars": vars, "environment": env, "tasks": tasks,
	}})
	return failed
}

// TestRegression_LogServerNetworkApplyOrder: the production block runs the
// render/remove, the pending check, the restart, and only then the
// verification, the assertion and the record. The behavioural tests below
// compose the same tasks in this order; they would prove nothing about a
// block that runs them in another.
func TestRegression_LogServerNetworkApplyOrder(t *testing.T) {
	play := loadFirstPlay(t, "log-server-apply.yml")
	var names []string
	for _, task := range play["tasks"].([]any) {
		if m, ok := task.(map[string]any); ok && m["rescue"] != nil {
			for _, x := range m["block"].([]any) {
				if n, _ := x.(map[string]any)["name"].(string); n != "" {
					names = append(names, n)
				}
			}
		}
	}
	last := -1
	for _, want := range netApplyOrder {
		at := -1
		for i, n := range names {
			if n == want {
				at = i
			}
		}
		if at < 0 {
			t.Fatalf("the block has no task %q", want)
		}
		// Render and remove are alternatives: either order is fine between them.
		if want == netApplyRemoveTask {
			if at < last-1 {
				t.Errorf("%q must follow the render", want)
			}
			continue
		}
		if at <= last {
			t.Errorf("%q must come after the task before it in %v", want, netApplyOrder)
		}
		last = at
	}
}

// TestRegression_LogServerNetworkRestartWiring runs Steps 3b/6a/7b for the
// situations in which rsyslog must, or must not, restart. Each of the three
// terms the restart condition has for this receiver (the drop-in changed in
// this run, the drop-in was removed in this run, the record disagrees with the
// files) has a case in which it is the only reason to restart, so deleting
// any one of them fails a case; and a case in which nothing changed must not
// restart.
func TestRegression_LogServerNetworkRestartWiring(t *testing.T) {
	requireSiemReceiverTools(t)
	bind := "10.9.0.5"
	newer := networkSettings{bind: bind, tcpPort: 5514, senders: []string{"10.9.0.20", "10.9.0.21"}}
	older := networkSettings{bind: bind, tcpPort: 5514, senders: []string{"10.9.0.20"}}
	ownTCP := tcpLine(bind+":5514", "rsyslogd")

	t.Run("fresh host: the drop-in is new, rsyslog restarts and the record is written", func(t *testing.T) {
		t.Parallel()
		a := newNetApply(t)
		a.setSockets(ownTCP, "")
		if failed := a.apply(applySettings{true, newer}); failed != "" {
			t.Fatal(failed)
		}
		if a.restarts() != 1 {
			t.Errorf("rsyslog restarted %d times, want 1", a.restarts())
		}
		if !strings.Contains(a.read(a.state), `"port": 5514`) {
			t.Errorf("the record was not written:\n%s", a.read(a.state))
		}
	})

	t.Run("nothing changed: the drop-in and the record agree, rsyslog is not restarted", func(t *testing.T) {
		t.Parallel()
		a := newNetApply(t)
		a.seedApplied(newer)
		a.setSockets(ownTCP, "")
		recorded := a.read(a.state)
		if failed := a.apply(applySettings{true, newer}); failed != "" {
			t.Fatal(failed)
		}
		if a.restarts() != 0 {
			t.Errorf("rsyslog restarted %d times for an unchanged receiver", a.restarts())
		}
		if a.read(a.state) != recorded {
			t.Errorf("an unchanged apply rewrote the record")
		}
	})

	t.Run("the drop-in changed in this run (its own record already matches the new content)", func(t *testing.T) {
		// A hand edit put an older drop-in on disk after a successful apply
		// recorded the new one: the render restores it, so the record agrees
		// with the files again, yet rsyslog may be running the edit.
		a := newNetApply(t)
		a.seedApplied(newer)
		a.write(a.conf, renderNetworkConf(t, "/srv/siem", older))
		a.setSockets(ownTCP, "")
		if failed := a.apply(applySettings{true, newer}); failed != "" {
			t.Fatal(failed)
		}
		if a.restarts() != 1 {
			t.Errorf("rsyslog restarted %d times after the render changed the drop-in, want 1", a.restarts())
		}
	})

	t.Run("the apply was interrupted: the drop-in is already on disk but not recorded", func(t *testing.T) {
		// The drop-in is current, so the render changes nothing; the record
		// is from before, so rsyslog may not run what is on disk.
		a := newNetApply(t)
		a.seedApplied(older)
		a.write(a.conf, renderNetworkConf(t, "/srv/siem", newer))
		a.setSockets(ownTCP, "")
		if code, out, _ := a.run("pending"); code != 0 || out != "pending" {
			t.Fatalf("the set-up is not an interrupted apply: pending = %q", out)
		}
		if failed := a.apply(applySettings{true, newer}); failed != "" {
			t.Fatal(failed)
		}
		if a.restarts() != 1 {
			t.Errorf("rsyslog restarted %d times for a drop-in the record does not match, want 1", a.restarts())
		}
		if code, out, _ := a.run("pending"); code != 0 || out != "" {
			t.Errorf("after the apply the record still disagrees with the files: %q", out)
		}
	})

	t.Run("the apply was interrupted before it ever recorded", func(t *testing.T) {
		t.Parallel()
		a := newNetApply(t)
		a.write(a.conf, renderNetworkConf(t, "/srv/siem", newer))
		a.setSockets(ownTCP, "")
		if failed := a.apply(applySettings{true, newer}); failed != "" {
			t.Fatal(failed)
		}
		if a.restarts() != 1 {
			t.Errorf("rsyslog restarted %d times for a drop-in that was never recorded, want 1", a.restarts())
		}
	})

	t.Run("disabled: the drop-in is removed, rsyslog restarts and the record lists no socket", func(t *testing.T) {
		t.Parallel()
		a := newNetApply(t)
		a.seedApplied(newer)
		a.setSockets("", "") // the restart released the socket
		if failed := a.apply(applySettings{on: false}); failed != "" {
			t.Fatal(failed)
		}
		if a.exists(a.conf) {
			t.Errorf("a disabled receiver left %s behind", a.conf)
		}
		if a.restarts() != 1 {
			t.Errorf("rsyslog restarted %d times for a removed drop-in, want 1", a.restarts())
		}
		if !strings.Contains(a.read(a.state), `"sockets": []`) {
			t.Errorf("the record still lists sockets:\n%s", a.read(a.state))
		}
	})

	t.Run("disabled: a drop-in made by hand while disabled is removed and rsyslog restarts", func(t *testing.T) {
		// The record says "disabled" and the files agree once the drop-in is
		// gone, so the removal is the only reason to restart.
		a := newNetApply(t)
		a.seedApplied(newer)
		if err := os.Remove(a.conf); err != nil {
			t.Fatal(err)
		}
		a.setSockets("", "")
		if code, _, errText := a.run("record"); code != 0 {
			t.Fatalf("record: %s", errText)
		}
		a.write(a.conf, renderNetworkConf(t, "/srv/siem", newer))
		if failed := a.apply(applySettings{on: false}); failed != "" {
			t.Fatal(failed)
		}
		if a.exists(a.conf) {
			t.Errorf("the drop-in made by hand was not removed")
		}
		if a.restarts() != 1 {
			t.Errorf("rsyslog restarted %d times after the drop-in was removed, want 1", a.restarts())
		}
	})

	t.Run("disabled and already clean: nothing to remove, no restart", func(t *testing.T) {
		t.Parallel()
		a := newNetApply(t)
		a.setSockets("", "")
		if failed := a.apply(applySettings{on: false}); failed != "" {
			t.Fatal(failed)
		}
		if a.restarts() != 0 {
			t.Errorf("rsyslog restarted %d times for a receiver that was never on", a.restarts())
		}
	})
}

// TestRegression_LogServerNetworkRecordFollowsVerification: the applied-state
// record is the only thing that lets a rerun accept a socket rsyslogd holds,
// so it is written only after rsyslogd is seen holding exactly the sockets of
// the drop-in. When it is not, the play stops at the assertion, the old record
// stays, and nothing records a state nobody checked.
func TestRegression_LogServerNetworkRecordFollowsVerification(t *testing.T) {
	requireSiemReceiverTools(t)
	bind := "10.9.0.5"
	s := networkSettings{bind: bind, tcpPort: 5514, udpPort: 5515, senders: []string{"10.9.0.20"}}

	t.Run("sockets held: the record is written", func(t *testing.T) {
		t.Parallel()
		a := newNetApply(t)
		a.setSockets(tcpLine(bind+":5514", "rsyslogd"), udpLine(bind+":5515", "rsyslogd"))
		if failed := a.apply(applySettings{true, s}); failed != "" {
			t.Fatal(failed)
		}
		if !a.exists(a.state) {
			t.Error("the record was not written after the sockets were verified")
		}
	})

	t.Run("a socket is not held: the play stops at the assertion and writes no record", func(t *testing.T) {
		t.Parallel()
		a := newNetApply(t)
		a.setSockets(tcpLine(bind+":5514", "rsyslogd"), "") // UDP is not held
		failed := a.apply(applySettings{true, s})
		if !strings.HasPrefix(failed, netApplyAssertTask) {
			t.Fatalf("stopped at %q, want %q", failed, netApplyAssertTask)
		}
		if a.exists(a.state) {
			t.Errorf("a record was written although the verification failed:\n%s", a.read(a.state))
		}
	})

	t.Run("a socket is held by another program: no record either", func(t *testing.T) {
		t.Parallel()
		a := newNetApply(t)
		a.setSockets(tcpLine(bind+":5514", "rsyslogd"), udpLine(bind+":5515", "docker-proxy"))
		if failed := a.apply(applySettings{true, s}); !strings.HasPrefix(failed, netApplyAssertTask) {
			t.Fatalf("stopped at %q, want %q", failed, netApplyAssertTask)
		}
		if a.exists(a.state) {
			t.Error("a record was written although another program holds the UDP socket")
		}
	})

	t.Run("disabled but rsyslogd still holds the socket: the old record stays", func(t *testing.T) {
		t.Parallel()
		a := newNetApply(t)
		a.seedApplied(s)
		before := a.read(a.state)
		a.setSockets(tcpLine(bind+":5514", "rsyslogd"), udpLine(bind+":5515", "rsyslogd"))
		failed := a.apply(applySettings{on: false})
		if !strings.HasPrefix(failed, netApplyAssertTask) {
			t.Fatalf("stopped at %q, want %q", failed, netApplyAssertTask)
		}
		if a.read(a.state) != before {
			t.Errorf("the record changed although the old sockets are still held")
		}
		if a.exists(a.conf) {
			t.Errorf("the drop-in of a disabled receiver is still there")
		}
	})
}
