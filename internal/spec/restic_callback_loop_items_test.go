package spec

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #455: the restic harness reads the message of a failed loop item out of the JSON
// callback, because a gate that loops over members (an assert with a per-item fail_msg) fails
// the task with the summary "One or more items failed" and puts its own text in the item.
// The reader asked each item for `failed: true`. ansible-core 2.22 does not print that key on
// a loop item (it is not exported to callbacks: _failed is Destination.NOT_CALLBACK in
// ansible/_internal/_task.py), so on 2.22 every failed gate showed only the summary and the
// tests that name the gate's text failed (TestRegression_ResticMaintenanceGates and
// TestRegression_ResticMaintenanceDecommissionVerifiesQuiescenceAfterStop, run 47390063511).
// The fixtures are real captures of testdata/ansible-loop-items (a two-item assert loop whose
// second item fails, and one whose items all pass) from ansible-core 2.19.15 and 2.22.1; the
// values in them are made up.

func loopItemFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "ansible-loop-items", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

const loopItemFailMsg = "bad: value must be non-negative"

func TestResticCallbackReadsAFailedLoopItemOnEverySeries(t *testing.T) {
	t.Parallel()
	for _, series := range []string{"2.19.15", "2.22.1"} {
		t.Run(series, func(t *testing.T) {
			t.Parallel()
			// The trigger: the second item failed. The task says only "One or more items failed";
			// the reader must add the failed item's own message, and only that item's.
			tasks, err := resticTasksFromCallback(loopItemFixture(t, "assert-loop-mixed-ansible-"+series+".json"), "localhost")
			if err != nil || len(tasks) != 1 {
				t.Fatalf("tasks = %+v, err = %v", tasks, err)
			}
			task := tasks[0]
			if !task.Failed {
				t.Fatalf("the looped gate failed and the task says so: %+v", task)
			}
			if !strings.Contains(task.Msg, "One or more items failed") || !strings.Contains(task.Msg, loopItemFailMsg) {
				t.Errorf("the task message must hold the summary and the failed item's message, got %q", task.Msg)
			}
			if strings.Contains(task.Msg, "All assertions passed") {
				t.Errorf("the passing item's message was read as a failure: %q", task.Msg)
			}

			// The pass: every item passed, so no item message is added to the task's own.
			tasks, err = resticTasksFromCallback(loopItemFixture(t, "assert-loop-pass-ansible-"+series+".json"), "localhost")
			if err != nil || len(tasks) != 1 {
				t.Fatalf("tasks = %+v, err = %v", tasks, err)
			}
			if tasks[0].Failed || tasks[0].Msg != "All items completed" {
				t.Errorf("a loop whose items all passed is %+v, want not failed with only the task's own message", tasks[0])
			}
		})
	}
}

// The same on whatever ansible-core is installed, so that a series pilot starts supporting later
// is read by the real thing and not only by captures: the gate loop of the fixtures run for real.
func TestResticCallbackReadsAFailedLoopItemFromTheInstalledAnsible(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		if os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" || os.Getenv("CI") != "" {
			t.Fatalf("ansible-playbook is required: %v", err)
		}
		t.Skipf("ansible-playbook not installed: %v", err)
	}
	run := func(t *testing.T, bad bool) resticTask {
		t.Helper()
		value := "1"
		if bad {
			value = "-1"
		}
		dir := t.TempDir()
		playbook := "- hosts: localhost\n  gather_facts: false\n  tasks:\n" +
			"    - name: gate loop\n      ansible.builtin.assert:\n        that:\n          - item.v >= 0\n" +
			"        fail_msg: \"{{ item.name }}: value must be non-negative\"\n" +
			"      loop:\n        - {name: ok, v: 1}\n        - {name: bad, v: " + value + "}\n" +
			"      loop_control:\n        label: \"{{ item.name }}\"\n"
		path := filepath.Join(dir, "play.yml")
		if err := os.WriteFile(path, []byte(playbook), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ansible-playbook", "-i", "localhost,", "-c", "local", path)
		cmd.Env = append(os.Environ(), "ANSIBLE_STDOUT_CALLBACK=json", "ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCALHOST_WARNING=False",
			"PYTHONWARNINGS=ignore")
		out, _ := cmd.Output() // a failed play exits non-zero; the document is on stdout either way
		tasks, err := resticTasksFromCallback(out, "localhost")
		if err != nil || len(tasks) != 1 {
			t.Fatalf("tasks = %+v, err = %v\n%s", tasks, err, out)
		}
		return tasks[0]
	}
	if got := run(t, true); !got.Failed || !strings.Contains(got.Msg, loopItemFailMsg) {
		t.Errorf("a failing gate loop read as %+v, want failed with %q in its message", got, loopItemFailMsg)
	}
	// Every item passed: the task's own message only, nothing from the items (the same text the
	// captures of both series carry).
	if got := run(t, false); got.Failed || got.Msg != "All items completed" {
		t.Errorf("a passing gate loop read as %+v, want not failed with only the task's own message", got)
	}
}
