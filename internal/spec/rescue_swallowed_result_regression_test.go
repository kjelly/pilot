package spec

import (
	"fmt"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// rescueSwallowedResultAllowlist is a ratchet: rescue tasks that swallow their own failure and keep no result,
// written before the rule existed (`<file>::<task name>` -> why it is left). They were not reviewed when the rule
// was added; an entry that stops matching must be removed, and a new rescue task may not be added here.
var rescueSwallowedResultAllowlist = map[string]string{
	"playbooks/apply/dcgm-exporter-apply.yml::ROLLBACK — remove the dcgm-exporter container":                      "pre-existing, not reviewed when the rule was added",
	"playbooks/apply/freeipa-nfs-server-apply.yml::Reload restored exports":                                       "pre-existing, not reviewed when the rule was added",
	"playbooks/apply/freeipa-realm-replacement-apply.yml::Realm replacement — restart restored SSSD when present": "pre-existing, not reviewed when the rule was added",
}

// TestRegression_RescueTasksThatCannotFailKeepTheirResult is a repo-wide lint over playbooks/** (class
// migration-recovery-acts-on-plan-not-durable-state, found in the wazuh-manager-migrate rescue). A rescue task that
// swallows its own failure (`failed_when: false`, `ignore_errors: true`) and does not `register` the result leaves
// every later task, and the message that tells the operator what state the host was left in, with nothing to read:
// the message can only say "done", whatever happened (AGENTS.md 4.5 point 7: a rollback with failed_when false must
// register its result and say truthfully whether it restored). A rescue task is judged by its return code, so it
// has to be kept.
func TestRegression_RescueTasksThatCannotFailKeepTheirResult(t *testing.T) {
	seen, rescueTasks := map[string]bool{}, 0
	for _, path := range playbookFiles(t) {
		rel := strings.TrimPrefix(path, "../../")
		problems, n := rescueSwallowedResults(loadYAML(t, path))
		rescueTasks += n
		for _, name := range problems {
			key := rel + "::" + name
			if _, ok := rescueSwallowedResultAllowlist[key]; ok {
				seen[key] = true
				continue
			}
			t.Errorf("%s: rescue task %q swallows its failure (failed_when: false or ignore_errors) and does not register its result; register it and judge the return code", rel, name)
		}
	}
	for key := range rescueSwallowedResultAllowlist {
		if !seen[key] {
			t.Errorf("rescueSwallowedResultAllowlist: %s no longer matches; remove it", key)
		}
	}
	if rescueTasks < 100 {
		t.Fatalf("found only %d rescue tasks; the detection is broken", rescueTasks)
	}
}

// rescueSwallowedResults returns the names of rescue tasks in a parsed document that swallow a failure and have no
// `register`, and how many rescue tasks it looked at.
func rescueSwallowedResults(doc any) (problems []string, tasks int) {
	var walk func(v any, inRescue bool)
	walk = func(v any, inRescue bool) {
		switch x := v.(type) {
		case []any:
			for _, item := range x {
				walk(item, inRescue)
			}
		case map[string]any:
			_, isBlock := x["block"]
			if inRescue && !isBlock {
				tasks++
				if swallowsFailure(x) {
					if _, kept := x["register"]; !kept {
						name, _ := x["name"].(string)
						if name == "" {
							name = "(unnamed)"
						}
						problems = append(problems, name)
					}
				}
			}
			for k, child := range x {
				walk(child, inRescue || k == "rescue")
			}
		}
	}
	walk(doc, false)
	return problems, tasks
}

func swallowsFailure(task map[string]any) bool {
	if v, ok := task["failed_when"]; ok && fmt.Sprint(v) == "false" {
		return true
	}
	switch strings.ToLower(fmt.Sprint(task["ignore_errors"])) {
	case "true", "yes":
		return true
	}
	return false
}

func TestRescueSwallowedResultLintFires(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want []string
	}{
		{"failed_when false without a register", `
- hosts: all
  tasks:
    - block:
        - name: mutate
          command: x
      rescue:
        - name: restore
          command: y
          failed_when: false
`, []string{"restore"}},
		{"ignore_errors without a register", `
- hosts: all
  tasks:
    - block:
        - name: mutate
          command: x
      rescue:
        - name: restore
          command: y
          ignore_errors: true
`, []string{"restore"}},
		{"the passing twin: a registered result", `
- hosts: all
  tasks:
    - block:
        - name: mutate
          command: x
      rescue:
        - name: restore
          command: y
          register: restored
          ignore_errors: true
        - name: also
          command: z
          register: again
          failed_when: false
`, nil},
		{"a task outside a rescue may swallow", `
- hosts: all
  tasks:
    - name: best effort
      command: y
      failed_when: false
`, nil},
		{"a nested block inside the rescue is looked into", `
- hosts: all
  tasks:
    - block:
        - name: mutate
          command: x
      rescue:
        - block:
            - name: nested
              command: y
              ignore_errors: true
`, []string{"nested"}},
		{"a block's always section is not a rescue", `
- hosts: all
  tasks:
    - block:
        - name: mutate
          command: x
      always:
        - name: cleanup
          command: y
          failed_when: false
`, nil},
	}
	for _, tc := range cases {
		var doc any
		if err := yaml.Unmarshal([]byte(tc.yaml), &doc); err != nil {
			t.Fatal(err)
		}
		got, _ := rescueSwallowedResults(doc)
		if strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("%s: flagged %v, want %v", tc.name, got, tc.want)
		}
	}
	// The real playbook this was written for passes without an allowlist entry.
	problems, _ := rescueSwallowedResults(loadYAML(t, migratePlaybookPath))
	if len(problems) != 0 {
		t.Errorf("the migration playbook's rescue swallows results it does not keep: %v", problems)
	}
}
