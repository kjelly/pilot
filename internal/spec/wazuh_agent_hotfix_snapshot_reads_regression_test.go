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
	var plays []hotfixLintPlay
	if err := yaml.Unmarshal([]byte(playbook), &plays); err != nil {
		return nil, err
	}
	if len(plays) < 2 {
		return nil, fmt.Errorf("a hotfix playbook has an observation play and at least one mutating play; found %d plays", len(plays))
	}
	observe := append(append([]map[string]any{}, plays[0].PreTasks...), plays[0].Tasks...)
	facts := hotfixSnapshotFacts(observe)
	if len(facts) == 0 {
		return nil, fmt.Errorf("the observation play records no fact, so there is nothing to keep the mutating plays away from")
	}
	var patterns []*regexp.Regexp
	for _, fact := range facts {
		patterns = append(patterns, regexp.MustCompile(`\b`+regexp.QuoteMeta(fact)+`\b`))
	}
	scan := func(where string, value any) []string {
		raw, err := yaml.Marshal(value)
		if err != nil {
			return []string{where + ": cannot read the tasks: " + err.Error()}
		}
		var found []string
		for i, pattern := range patterns {
			if pattern.Match(raw) {
				found = append(found, fmt.Sprintf("%s reads %s, a fact the read-only play recorded", where, facts[i]))
			}
		}
		return found
	}
	var findings []string
	for _, play := range plays[1:] {
		tasks := append(append([]map[string]any{}, play.PreTasks...), play.Tasks...)
		findings = append(findings, scan(fmt.Sprintf("play %q (vars)", play.Name), play.Vars)...)
		for _, task := range hotfixLintTasks(tasks) {
			name, _ := task["name"].(string)
			findings = append(findings, scan(fmt.Sprintf("play %q task %q", play.Name, name), task)...)
		}
		for _, file := range hotfixIncludedFiles(tasks) {
			text, err := readFile(file)
			if err != nil {
				return nil, fmt.Errorf("play %q includes %s: %w", play.Name, file, err)
			}
			var included []map[string]any
			if err := yaml.Unmarshal([]byte(text), &included); err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
			for _, task := range hotfixLintTasks(included) {
				name, _ := task["name"].(string)
				findings = append(findings, scan(fmt.Sprintf("included file %s task %q", file, name), task)...)
			}
		}
	}
	sort.Strings(findings)
	return findings, nil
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
			findings, err := hotfixSnapshotReads(string(data), func(file string) (string, error) {
				raw, err := os.ReadFile(filepath.Join(filepath.Dir(path), file))
				return string(raw), err
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, finding := range findings {
				t.Error(finding)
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
