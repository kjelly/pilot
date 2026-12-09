package spec

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The class (kjelly/pilot#522, SA class confirmed-state-not-rechecked-under-lock): a hotfix playbook
// observes in a read-only play, the operator confirms, and a later mutating play acts. If the mutating play
// reads a fact the read-only play recorded (the snapshot), it acts on what the host WAS, not on what the
// operator confirmed or what the host is NOW under the writer lock. The mutating plays must read the
// confirmed state (hotfix_confirmed) and the helper's own report, never the snapshot. The set of snapshot
// facts is derived from the read-only play itself (every fact it sets or registers), minus the few that are
// deliberately handed over, so a new snapshot fact is covered the day it is added.

// hotfixHandedOverFacts are the facts the read-only play records for the mutating play on purpose: which
// manager this run talks to, whether it is in apply mode, and the confirmed state itself.
var hotfixHandedOverFacts = map[string]bool{
	"hotfix_manager_host": true,
	"hotfix_apply_mode":   true,
	"hotfix_confirmed":    true,
}

type hotfixLintPlay struct {
	Name     string           `yaml:"name"`
	Serial   int              `yaml:"serial"`
	Vars     map[string]any   `yaml:"vars"`
	PreTasks []map[string]any `yaml:"pre_tasks"`
	Tasks    []map[string]any `yaml:"tasks"`
}

// hotfixLintTasks flattens block, rescue and always sections, so a snapshot read hidden in a rescue is found.
func hotfixLintTasks(tasks []map[string]any) []map[string]any {
	var out []map[string]any
	for _, task := range tasks {
		out = append(out, task)
		for _, section := range []string{"block", "rescue", "always"} {
			raw, _ := task[section].([]any)
			var inner []map[string]any
			for _, item := range raw {
				if m, ok := item.(map[string]any); ok {
					inner = append(inner, m)
				}
			}
			out = append(out, hotfixLintTasks(inner)...)
		}
	}
	return out
}

// hotfixSnapshotFacts is every fact a task list sets (set_fact keys) or registers, minus the handed-over ones.
func hotfixSnapshotFacts(tasks []map[string]any) []string {
	seen := map[string]bool{}
	for _, task := range hotfixLintTasks(tasks) {
		if name, ok := task["register"].(string); ok {
			seen[name] = true
		}
		for _, module := range []string{"set_fact", "ansible.builtin.set_fact"} {
			facts, _ := task[module].(map[string]any)
			for name := range facts {
				if name != "cacheable" {
					seen[name] = true
				}
			}
		}
	}
	var out []string
	for name := range seen {
		if !hotfixHandedOverFacts[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// hotfixIncludedFiles lists the task files a task list includes, relative to the playbook directory.
func hotfixIncludedFiles(tasks []map[string]any) []string {
	var files []string
	for _, task := range hotfixLintTasks(tasks) {
		for _, module := range []string{"include_tasks", "ansible.builtin.include_tasks", "import_tasks", "ansible.builtin.import_tasks"} {
			switch v := task[module].(type) {
			case string:
				files = append(files, v)
			case map[string]any:
				if f, ok := v["file"].(string); ok {
					files = append(files, f)
				}
			}
		}
	}
	return files
}

// hotfixSnapshotReads lints one playbook: the first play is the read-only observation, every later play is a
// mutating play. Each finding names the play (or included file) and the snapshot fact it reads. Comments are
// not part of the parsed YAML, so a comment that mentions a fact (the playbook explains why it never reads
// it) is not a read.
func hotfixSnapshotReads(playbook string, readFile func(string) (string, error)) ([]string, error) {
	findings, _, err := hotfixSnapshotReadsWith(playbook, readFile, hotfixLintConfig{})
	return findings, err
}

// hotfixLintConfig adapts the lint to a playbook whose shape differs from the skew hotfix. observeIndex is the
// index of the read-only observation play (plays before it are controller-only gates and are not linted; the
// default 0 is the skew shape). allowedReads names snapshot facts a mutating play may read, each with the
// reason that read is safe; a fact listed there that nothing reads any more is a stale entry and fails the
// test, so the table cannot outlive the code it excuses.
type hotfixLintConfig struct {
	observeIndex int
	allowedReads map[string]string
}

// hotfixSnapshotReadsWith is hotfixSnapshotReads with a config. It also returns the allowed facts that were
// actually read, so the caller can flag a stale allowlist entry.
func hotfixSnapshotReadsWith(playbook string, readFile func(string) (string, error), cfg hotfixLintConfig) ([]string, map[string]bool, error) {
	var plays []hotfixLintPlay
	if err := yaml.Unmarshal([]byte(playbook), &plays); err != nil {
		return nil, nil, err
	}
	if len(plays) < cfg.observeIndex+2 {
		return nil, nil, fmt.Errorf("a hotfix playbook has an observation play and at least one mutating play; found %d plays", len(plays))
	}
	obs := plays[cfg.observeIndex]
	observe := append(append([]map[string]any{}, obs.PreTasks...), obs.Tasks...)
	facts := hotfixSnapshotFacts(observe)
	if len(facts) == 0 {
		return nil, nil, fmt.Errorf("the observation play records no fact, so there is nothing to keep the mutating plays away from")
	}
	var patterns []*regexp.Regexp
	for _, fact := range facts {
		patterns = append(patterns, regexp.MustCompile(`\b`+regexp.QuoteMeta(fact)+`\b`))
	}
	allowedUsed := map[string]bool{}
	scan := func(where string, value any) []string {
		raw, err := yaml.Marshal(value)
		if err != nil {
			return []string{where + ": cannot read the tasks: " + err.Error()}
		}
		var found []string
		for i, pattern := range patterns {
			if pattern.Match(raw) {
				if _, ok := cfg.allowedReads[facts[i]]; ok {
					allowedUsed[facts[i]] = true
					continue
				}
				found = append(found, fmt.Sprintf("%s reads %s, a fact the read-only play recorded", where, facts[i]))
			}
		}
		return found
	}
	var findings []string
	for _, play := range plays[cfg.observeIndex+1:] {
		tasks := append(append([]map[string]any{}, play.PreTasks...), play.Tasks...)
		findings = append(findings, scan(fmt.Sprintf("play %q (vars)", play.Name), play.Vars)...)
		for _, task := range hotfixLintTasks(tasks) {
			name, _ := task["name"].(string)
			findings = append(findings, scan(fmt.Sprintf("play %q task %q", play.Name, name), task)...)
		}
		for _, file := range hotfixIncludedFiles(tasks) {
			text, err := readFile(file)
			if err != nil {
				return nil, nil, fmt.Errorf("play %q includes %s: %w", play.Name, file, err)
			}
			var included []map[string]any
			if err := yaml.Unmarshal([]byte(text), &included); err != nil {
				return nil, nil, fmt.Errorf("%s: %w", file, err)
			}
			for _, task := range hotfixLintTasks(included) {
				name, _ := task["name"].(string)
				findings = append(findings, scan(fmt.Sprintf("included file %s task %q", file, name), task)...)
			}
		}
	}
	sort.Strings(findings)
	return findings, allowedUsed, nil
}

// hotfixLintConfigs holds the playbooks that are not the skew shape. Keyed by file name.
//
// wazuh-manager-migrate-hotfix.yml: Play 0 is a controller-only input gate (no host is touched), Play A (index 1)
// is the read-only observation, Play B moves the stack. The decision to act is not taken from Play A's snapshot:
// apply mode compares Play A's observation with the version the operator confirmed
// (pilot_migrate_confirmed_version, the gate in Play A), and stop-source, run under Play B's writer claim, reads again
// before it changes anything what the operator confirmed (the native version, the three image identities, the host
// reader, the migrated-away marker) and the capacity, and refuses with "its state changed after the plan was shown"
// when it differs. The facts below are read by Play B only as inputs to those helper calls or to the result marker,
// never as the authority to proceed:
var hotfixLintConfigs = map[string]hotfixLintConfig{
	"wazuh-manager-migrate-hotfix.yml": {
		observeIndex: 1,
		allowedReads: map[string]string{
			"migrate_info":           "inputs to the helper calls (pull-images and stop-source both take migrate_info.images; stop-source compares them with the source it reads again under the writer claim, before it changes anything) and the facts the result marker prints",
			"migrate_source_hosts":   "the source /etc/hosts content read in Play A, used only to derive the SIEM alias pin written to the target (additive, target side, before the source is stopped); it never decides whether to stop the source",
			"migrate_target_address": "the target address (the inventory ansible_host when it is a numeric IPv4, else the gathered default address), used to address the send, the probe and the agent alias switch; it never decides whether to proceed, and a wrong address fails closed before cutover because the target host key is pinned from the target itself",
			"migrate_version":        "compared with the target version after the move, printed in the marker, and handed to stop-source as the confirmed version when pilot hotfix passed none (the vm-target chain); stop-source reads the native version again under the writer claim and refuses a different one before it changes anything",
		},
	},
}

// The playbooks the lint covers: every apply playbook of the hotfix family (observe, then change).
func hotfixFamilyPlaybooks(t *testing.T) []string {
	t.Helper()
	matches, err := filepath.Glob("../../playbooks/apply/*-hotfix.yml")
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Fatal("no *-hotfix.yml playbook found; the snapshot-read lint would check nothing")
	}
	return matches
}

// TestRegression_HotfixMutatingPlaysNeverReadTheObservationSnapshot locks the invariant on the real playbooks.
func TestRegression_HotfixMutatingPlaysNeverReadTheObservationSnapshot(t *testing.T) {
	for _, path := range hotfixFamilyPlaybooks(t) {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cfg := hotfixLintConfigs[filepath.Base(path)]
			findings, used, err := hotfixSnapshotReadsWith(string(data), func(file string) (string, error) {
				raw, err := os.ReadFile(filepath.Join(filepath.Dir(path), file))
				return string(raw), err
			}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, finding := range findings {
				t.Error(finding)
			}
			for fact := range cfg.allowedReads {
				if !used[fact] {
					t.Errorf("allowed read %s is not read by any mutating play any more; remove the stale entry", fact)
				}
			}
		})
	}
	// The lint must know the snapshot facts the skew hotfix is made of; if the derivation silently stopped
	// finding them (a renamed key in the YAML walk), the lint would pass on anything.
	data, err := os.ReadFile(hotfixPlaybookPath)
	if err != nil {
		t.Fatal(err)
	}
	var plays []hotfixLintPlay
	if err := yaml.Unmarshal(data, &plays); err != nil {
		t.Fatal(err)
	}
	derived := strings.Join(hotfixSnapshotFacts(append(append([]map[string]any{}, plays[0].PreTasks...), plays[0].Tasks...)), " ")
	for _, want := range []string{"hotfix_state", "hotfix_skewed", "hotfix_residue", "hotfix_actionable", "hotfix_inspected", "hotfix_manager_observed"} {
		if !strings.Contains(derived+" ", want+" ") {
			t.Errorf("the derived snapshot facts %q do not include %s", derived, want)
		}
	}
	for handed := range hotfixHandedOverFacts {
		if strings.Contains(" "+derived+" ", " "+handed+" ") {
			t.Errorf("%s is handed over on purpose and must not be in the snapshot set", handed)
		}
	}
}

// TestHotfixSnapshotReadLintFires gives the lint a passing and a triggering case for every way a mutating play
// can reach the snapshot: its own tasks, a block's rescue, an included task file, play vars, and a snapshot fact
// that did not exist when the lint was written.
func TestHotfixSnapshotReadLintFires(t *testing.T) {
	const observe = `
- name: observe
  hosts: all
  tasks:
    - name: record
      ansible.builtin.set_fact:
        hotfix_manager_host: m
        hotfix_apply_mode: true
        hotfix_state: {}
        hotfix_confirmed: {}
    - name: inspect
      ansible.builtin.command: true
      register: hotfix_inspected
    - name: a fact added later
      ansible.builtin.set_fact:
        hotfix_new_snapshot: 1
`
	play := func(tasks string) string {
		return observe + "- name: change\n  hosts: x\n  serial: 1\n  tasks:\n" + tasks
	}
	files := map[string]string{
		"tasks/clean.yml": "- name: use the confirmed state\n  ansible.builtin.debug:\n    msg: \"{{ hotfix_confirmed.registration }}\"\n",
		"tasks/leaky.yml": "- name: read the snapshot\n  ansible.builtin.debug:\n    msg: \"{{ hotfix_state.registration.id }}\"\n",
	}
	read := func(file string) (string, error) {
		if text, ok := files[file]; ok {
			return text, nil
		}
		return "", fmt.Errorf("no such file %s", file)
	}
	cases := []struct {
		name, tasks string
		vars        string
		want        string // empty: must pass
	}{
		{name: "reads only the confirmed state and the handed-over facts", tasks: `
    - name: act
      ansible.builtin.command: "echo {{ hotfix_confirmed.kind }} {{ hotfix_manager_host }}"
      when: hotfix_apply_mode | bool
`},
		{name: "a comment that explains the rule is not a read", tasks: `
    # never reads hotfix_state or hotfix_skewed
    - name: act
      ansible.builtin.command: "echo {{ hotfix_confirmed.kind }}"
`},
		{name: "a longer name is not the snapshot fact", tasks: `
    - name: act
      ansible.builtin.command: "echo {{ hotfix_state_of_the_world }}"
`},
		{name: "included file that reads only the confirmed state", tasks: `
    - name: act
      ansible.builtin.include_tasks:
        file: tasks/clean.yml
`},
		{name: "task condition reads the snapshot", want: "reads hotfix_state", tasks: `
    - name: act
      ansible.builtin.command: "true"
      when: hotfix_state.installed is defined
`},
		{name: "task command reads the snapshot", want: "reads hotfix_state", tasks: `
    - name: act
      ansible.builtin.command: "echo {{ hotfix_state.registration.id }}"
`},
		{name: "a register of the observation", want: "reads hotfix_inspected", tasks: `
    - name: act
      ansible.builtin.command: "echo {{ hotfix_inspected.stdout }}"
`},
		{name: "rescue reads the snapshot", want: "reads hotfix_state", tasks: `
    - name: step
      block:
        - name: act
          ansible.builtin.command: "true"
      rescue:
        - name: undo
          ansible.builtin.debug:
            msg: "{{ hotfix_state.installed }}"
`},
		{name: "nested block reads the snapshot", want: "reads hotfix_new_snapshot", tasks: `
    - name: outer
      block:
        - name: inner
          block:
            - name: act
              ansible.builtin.command: "echo {{ hotfix_new_snapshot }}"
`},
		{name: "included file reads the snapshot", want: "included file tasks/leaky.yml", tasks: `
    - name: act
      ansible.builtin.include_tasks:
        file: tasks/leaky.yml
        apply:
          tags: [always]
`},
		{name: "include given as a string reads the snapshot", want: "included file tasks/leaky.yml", tasks: `
    - name: act
      ansible.builtin.include_tasks: tasks/leaky.yml
`},
		{name: "include vars pass the snapshot", want: "reads hotfix_state", tasks: `
    - name: act
      ansible.builtin.include_tasks:
        file: tasks/clean.yml
      vars:
        subject: "{{ hotfix_state.registration }}"
`},
		{name: "a snapshot fact nobody listed", want: "reads hotfix_new_snapshot", tasks: `
    - name: act
      ansible.builtin.command: "echo {{ hotfix_new_snapshot }}"
`},
		{name: "play vars read the snapshot", want: "(vars) reads hotfix_state", tasks: `
    - name: act
      ansible.builtin.command: "true"
`, vars: "  vars:\n    subject: \"{{ hotfix_state }}\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := play(tc.tasks)
			if tc.vars != "" {
				text = strings.Replace(text, "  serial: 1\n", "  serial: 1\n"+tc.vars, 1)
			}
			findings, err := hotfixSnapshotReads(text, read)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(findings) != 0 {
					t.Fatalf("a play that reads only the confirmed state was flagged: %v", findings)
				}
				return
			}
			for _, finding := range findings {
				if strings.Contains(finding, tc.want) {
					return
				}
			}
			t.Fatalf("no finding contains %q; findings: %v", tc.want, findings)
		})
	}
	t.Run("a playbook with a single play is refused, not passed", func(t *testing.T) {
		if _, err := hotfixSnapshotReads(observe, read); err == nil {
			t.Fatal("a one-play playbook has no mutating play to lint and must not silently pass")
		}
	})
	t.Run("an observation that records nothing is refused, not passed", func(t *testing.T) {
		if _, err := hotfixSnapshotReads("- name: a\n  hosts: all\n  tasks: []\n- name: b\n  hosts: all\n  serial: 1\n  tasks: []\n", read); err == nil {
			t.Fatal("an observation play with no recorded fact makes every mutating play look clean")
		}
	})
}

// TestHotfixSnapshotReadConfigFires gives the per-playbook config its passing and triggering cases: a controller-only
// gate before the observation play is not linted, a listed read passes and is reported as used, an unlisted
// snapshot fact is still a finding, and an allowed read nothing makes is visible to the caller as unused.
func TestHotfixSnapshotReadConfigFires(t *testing.T) {
	const text = `
- name: gate
  hosts: localhost
  tasks:
    - name: check inputs
      ansible.builtin.assert:
        that: [ "hotfix_old is not defined" ]
- name: observe
  hosts: all
  tasks:
    - name: record
      ansible.builtin.set_fact:
        hotfix_old: 1
        hotfix_other: 2
- name: change
  hosts: all
  tasks:
    - name: act
      ansible.builtin.command: "echo {{ hotfix_old }}"
`
	read := func(string) (string, error) { return "", fmt.Errorf("no includes expected") }
	t.Run("default config takes the first play as the observation and fails on its emptiness", func(t *testing.T) {
		if _, _, err := hotfixSnapshotReadsWith(text, read, hotfixLintConfig{}); err == nil {
			t.Fatal("the controller-only gate records no fact; the default shape must refuse it")
		}
	})
	t.Run("without an allowance the read is a finding", func(t *testing.T) {
		findings, _, err := hotfixSnapshotReadsWith(text, read, hotfixLintConfig{observeIndex: 1})
		if err != nil || len(findings) != 1 || !strings.Contains(findings[0], "reads hotfix_old") {
			t.Fatalf("want one finding for hotfix_old, got %v (%v)", findings, err)
		}
	})
	t.Run("a listed read passes and is reported as used", func(t *testing.T) {
		cfg := hotfixLintConfig{observeIndex: 1, allowedReads: map[string]string{"hotfix_old": "an input"}}
		findings, used, err := hotfixSnapshotReadsWith(text, read, cfg)
		if err != nil || len(findings) != 0 || !used["hotfix_old"] {
			t.Fatalf("want no finding and hotfix_old used, got %v %v (%v)", findings, used, err)
		}
	})
	t.Run("an allowance nothing reads is reported as unused", func(t *testing.T) {
		cfg := hotfixLintConfig{observeIndex: 1, allowedReads: map[string]string{"hotfix_old": "an input", "hotfix_other": "stale"}}
		_, used, err := hotfixSnapshotReadsWith(text, read, cfg)
		if err != nil || used["hotfix_other"] || !used["hotfix_old"] {
			t.Fatalf("hotfix_other is not read and must be unused: %v (%v)", used, err)
		}
	})
	t.Run("an unlisted fact stays a finding when another is allowed", func(t *testing.T) {
		cfg := hotfixLintConfig{observeIndex: 1, allowedReads: map[string]string{"hotfix_other": "an input"}}
		findings, _, err := hotfixSnapshotReadsWith(text, read, cfg)
		if err != nil || len(findings) != 1 || !strings.Contains(findings[0], "reads hotfix_old") {
			t.Fatalf("hotfix_old must still be a finding: %v (%v)", findings, err)
		}
	})
}
