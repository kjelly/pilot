package spec

import (
	"encoding/json"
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
//
// The same holds for the other state of a loop item, skipped: 2.19 prints `skipped: true` on an
// item a `when` turned away, 2.22 prints only its skip_reason and false_condition (the real
// captures debug-loop-skipped-ansible-2.19.2.json and -2.22.1.json), so a test that read
// item.skipped counted every skipped item as one that ran
// (TestRegression_BucketExistsTestMatchesWholeListingLines on 2.22.1). callbackLoopItem is the
// one reader of both states; the tests below pin it to the captures of both series.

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

// debugLoopSkipped reads the loop items of the capture of a debug task that loops over [keep, drop]
// with `when: item == 'keep'`: keep ran, drop was skipped.
func debugLoopSkipped(t *testing.T, series string) []callbackLoopItem {
	t.Helper()
	var cb struct {
		Plays []struct {
			Tasks []struct {
				Hosts map[string]struct {
					Results []struct {
						callbackLoopItem
						Item string `json:"item"`
					} `json:"results"`
				} `json:"hosts"`
			} `json:"tasks"`
		} `json:"plays"`
	}
	if err := json.Unmarshal(loopItemFixture(t, "debug-loop-skipped-ansible-"+series+".json"), &cb); err != nil {
		t.Fatal(err)
	}
	var items []callbackLoopItem
	for _, r := range cb.Plays[0].Tasks[0].Hosts["localhost"].Results {
		if r.Item != "keep" && r.Item != "drop" {
			t.Fatalf("unexpected item %q in the capture", r.Item)
		}
		items = append(items, r.callbackLoopItem)
	}
	return items
}

func TestCallbackLoopItemSkippedOnEverySeries(t *testing.T) {
	t.Parallel()
	for _, series := range []string{"2.19.2", "2.22.1"} {
		t.Run(series, func(t *testing.T) {
			t.Parallel()
			items := debugLoopSkipped(t, series)
			if len(items) != 2 {
				t.Fatalf("the capture has %d loop items, want 2", len(items))
			}
			// The pass: the item that ran is not skipped (and did not fail).
			if items[0].skipped() || items[0].failed() {
				t.Errorf("item keep ran, read as skipped=%v failed=%v: %+v", items[0].skipped(), items[0].failed(), items[0])
			}
			// The trigger: the item a `when` turned away is skipped, whatever keys the series prints.
			if !items[1].skipped() {
				t.Errorf("item drop was skipped by its when, read as not skipped: %+v", items[1])
			}
			if items[1].failed() {
				t.Errorf("a skipped item is not a failed one: %+v", items[1])
			}
		})
	}
	// What the capture of each series shows, so that the fixtures keep being the evidence for the
	// reason the reader exists: 2.19 prints skipped on the item, 2.22 does not.
	if got := debugLoopSkipped(t, "2.19.2")[1]; got.Skipped == nil || !*got.Skipped {
		t.Errorf("the 2.19.2 capture no longer prints skipped: true on a skipped item: %+v", got)
	}
	if got := debugLoopSkipped(t, "2.22.1")[1]; got.Skipped != nil {
		t.Errorf("the 2.22.1 capture prints skipped on a skipped item (%v); the reader's fallback is then not needed for it", *got.Skipped)
	}
}

func TestCallbackLoopItemOfReadsAGenericEntry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		entry   map[string]any
		skipped bool
		failed  bool
	}{
		{"2.19 skipped item", map[string]any{"skipped": true, "skip_reason": "Conditional result was False", "false_condition": "x"}, true, false},
		{"2.22 skipped item has no skipped key", map[string]any{"skip_reason": "Conditional result was False", "false_condition": "x"}, true, false},
		{"only a false condition", map[string]any{"false_condition": "x"}, true, false},
		{"only the skipped key", map[string]any{"skipped": true}, true, false},
		{"2.19 item that ran", map[string]any{"failed": false, "msg": "ok"}, false, false},
		{"2.22 item that ran", map[string]any{"msg": "ok"}, false, false},
		{"an explicit skipped false", map[string]any{"skipped": false}, false, false},
		{"2.19 failed item", map[string]any{"failed": true}, false, true},
		{"2.22 failed item has only the exception", map[string]any{"exception": "(traceback unavailable)"}, false, true},
	} {
		got := callbackLoopItemOf(t, tc.entry)
		if got.skipped() != tc.skipped || got.failed() != tc.failed {
			t.Errorf("%s: skipped=%v failed=%v, want skipped=%v failed=%v", tc.name, got.skipped(), got.failed(), tc.skipped, tc.failed)
		}
	}
}

// The same on whatever ansible-core is installed: the loop of the capture run for real.
func TestCallbackLoopItemSkippedFromTheInstalledAnsible(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		if os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" || os.Getenv("CI") != "" {
			t.Fatalf("ansible-playbook is required: %v", err)
		}
		t.Skipf("ansible-playbook not installed: %v", err)
	}
	path := filepath.Join(t.TempDir(), "play.yml")
	playbook := "- hosts: localhost\n  gather_facts: false\n  tasks:\n" +
		"    - name: probe loop\n      ansible.builtin.debug:\n        msg: \"hit {{ item }}\"\n" +
		"      loop: [keep, drop]\n      when: item == 'keep'\n"
	if err := os.WriteFile(path, []byte(playbook), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ansible-playbook", "-i", "localhost,", "-c", "local", path)
	cmd.Env = append(os.Environ(), "ANSIBLE_STDOUT_CALLBACK=json", "ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCALHOST_WARNING=False", "PYTHONWARNINGS=ignore")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ansible-playbook: %v\n%s", err, out)
	}
	var cb struct {
		Plays []struct {
			Tasks []struct {
				Hosts map[string]struct {
					Results []struct {
						callbackLoopItem
						Item string `json:"item"`
					} `json:"results"`
				} `json:"hosts"`
			} `json:"tasks"`
		} `json:"plays"`
	}
	if err := json.Unmarshal(out, &cb); err != nil {
		t.Fatalf("parse: %v\n%s", err, out)
	}
	got := map[string]bool{}
	for _, r := range cb.Plays[0].Tasks[0].Hosts["localhost"].Results {
		got[r.Item] = r.skipped()
	}
	if len(got) != 2 || got["keep"] || !got["drop"] {
		t.Errorf("skipped by item = %v, want keep not skipped and drop skipped", got)
	}
}
