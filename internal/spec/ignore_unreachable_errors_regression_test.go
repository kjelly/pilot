package spec

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Class bookkeeping-failure-or-unreachable-changes-the-outcome-of-a-finished-step (PR #532). In a play with
// any_errors_fatal an unreachable host ends the play for every host and sends them all into the block's rescue, even
// when the task says `ignore_unreachable: true`: ansible-core 2.19, 2.20 and 2.22 count the unreachable host as a
// failure of the play unless the task also carries `ignore_errors: true`. The migration's journal clearing and key
// removal after the cutover had only the first, so a host that went away after the stack was moved sent a finished
// migration into the rescue. The literal matters: a templated `ignore_errors: "{{ true }}"` is read differently by
// 2.19.2 and 2.22.1.
//
// The rule: a task that tolerates an unreachable host (`ignore_unreachable` set to anything but a literal false)
// in a play or block with `any_errors_fatal: true`, or in a task file (which any play can include), must also carry a
// literal `ignore_errors: true`, its own or an enclosing block's or play's.

// ignoreUnreachableWithoutIgnoreErrors returns the names of the offending tasks of a playbook or task file.
func ignoreUnreachableWithoutIgnoreErrors(doc any) []string {
	var out []string
	var visit func(tasks any, fatal, ignoring bool)
	visit = func(tasks any, fatal, ignoring bool) {
		list, _ := tasks.([]any)
		for _, item := range list {
			task, ok := item.(map[string]any)
			if !ok {
				continue
			}
			f := fatal || task["any_errors_fatal"] == true
			i := ignoring || task["ignore_errors"] == true
			if v, has := task["ignore_unreachable"]; has && v != false && f && !i {
				name, _ := task["name"].(string)
				if name == "" {
					name = "(unnamed task)"
				}
				out = append(out, name)
			}
			for _, section := range []string{"block", "rescue", "always"} {
				visit(task[section], f, i)
			}
		}
	}
	list, _ := doc.([]any)
	isPlaybook := false
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			if _, has := m["hosts"]; has {
				isPlaybook = true
			}
		}
	}
	if !isPlaybook {
		// A task file: the including play is unknown, so it is read as one with any_errors_fatal.
		visit(doc, true, false)
		return out
	}
	for _, item := range list {
		play, ok := item.(map[string]any)
		if !ok {
			continue
		}
		fatal := play["any_errors_fatal"] == true
		ignoring := play["ignore_errors"] == true
		for _, section := range []string{"pre_tasks", "tasks", "post_tasks", "handlers"} {
			visit(play[section], fatal, ignoring)
		}
	}
	return out
}

func TestRegression_IgnoreUnreachableAlsoIgnoresErrors(t *testing.T) {
	var files []string
	err := filepath.WalkDir("../../playbooks", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	tolerant := 0
	for _, p := range files {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		rel := strings.TrimPrefix(filepath.ToSlash(p), "../../")
		var doc any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: parse: %v", rel, err)
		}
		tolerant += strings.Count(string(raw), "ignore_unreachable:")
		for _, name := range ignoreUnreachableWithoutIgnoreErrors(doc) {
			t.Errorf("%s: task %q has ignore_unreachable but no literal `ignore_errors: true`: in an any_errors_fatal play (or a task file "+
				"a play can include) an unreachable host still ends the play and sends every host into the rescue, so a bookkeeping step on a "+
				"finished change can undo or fail it. Add `ignore_errors: true` (a literal: a template is read differently by ansible-core 2.19 and 2.22) "+
				"and judge the registered result afterwards (PR #532)", rel, name)
		}
	}
	if tolerant == 0 {
		t.Fatal("the lint found no ignore_unreachable at all; it no longer reads the playbooks")
	}
}

// TestIgnoreUnreachableLintFires gives the lint the shapes it must flag and the ones it must let through.
func TestIgnoreUnreachableLintFires(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want []string
	}{
		{"AEF play, ignore_unreachable alone", `
- hosts: all
  any_errors_fatal: true
  tasks:
    - name: clear
      ansible.builtin.command: {argv: [true]}
      ignore_unreachable: true
`, []string{"clear"}},
		{"inside a block of an AEF play", `
- hosts: all
  any_errors_fatal: true
  tasks:
    - block:
        - name: nested
          ansible.builtin.command: {argv: [true]}
          ignore_unreachable: true
      always:
        - name: in always
          ansible.builtin.command: {argv: [true]}
          ignore_unreachable: true
`, []string{"nested", "in always"}},
		{"templated ignore_errors is not the literal", `
- hosts: all
  any_errors_fatal: true
  tasks:
    - name: templated
      ansible.builtin.command: {argv: [true]}
      ignore_unreachable: true
      ignore_errors: "{{ true }}"
`, []string{"templated"}},
		{"a block that is itself any_errors_fatal in a plain play", `
- hosts: all
  tasks:
    - any_errors_fatal: true
      block:
        - name: fatal block
          ansible.builtin.command: {argv: [true]}
          ignore_unreachable: true
`, []string{"fatal block"}},
		{"task file", `
- name: in a task file
  ansible.builtin.command: {argv: [true]}
  ignore_unreachable: true
`, []string{"in a task file"}},
		{"both literals pass", `
- hosts: all
  any_errors_fatal: true
  tasks:
    - name: ok
      ansible.builtin.command: {argv: [true]}
      ignore_unreachable: true
      ignore_errors: true
`, nil},
		{"an enclosing block's ignore_errors passes", `
- hosts: all
  any_errors_fatal: true
  tasks:
    - ignore_errors: true
      block:
        - name: covered
          ansible.builtin.command: {argv: [true]}
          ignore_unreachable: true
`, nil},
		{"a plain play is not any_errors_fatal", `
- hosts: all
  tasks:
    - name: tolerated
      ansible.builtin.command: {argv: [true]}
      ignore_unreachable: true
`, nil},
		{"literal false is not tolerance", `
- hosts: all
  any_errors_fatal: true
  tasks:
    - name: strict
      ansible.builtin.command: {argv: [true]}
      ignore_unreachable: false
`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var doc any
			if err := yaml.Unmarshal([]byte(tc.yaml), &doc); err != nil {
				t.Fatal(err)
			}
			got := ignoreUnreachableWithoutIgnoreErrors(doc)
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Errorf("flagged %v, want %v", got, tc.want)
			}
		})
	}
}
