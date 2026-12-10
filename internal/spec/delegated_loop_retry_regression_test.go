package spec

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// tolerantDelegatedLoopAllowlist lists the loops that run something on every
// client with delegate_to and swallow an unreachable client
// (`ignore_unreachable: true`) without a second attempt in the same apply.
// Keys are "<playbook>::<task name>"; a value is the reason and the Issue that
// tracks it, so the list only shrinks (a stale key fails the test).
//
// Why such a loop needs a second attempt (kjelly/pilot#470): a become timeout
// is an *unreachable* result in ansible-core 2.19, which `until`/`retries`
// never re-runs, so one slow `sudo` on one client ended the whole apply in
// "PARTIAL" and only a full re-apply cured it, although the FreeIPA writes
// before it had succeeded. The accepted shape is the one the sudo full refresh
// uses: the loop lives in a task file that a looped include_tasks runs once per
// round, and a later task of that file classifies each registered result and
// decides which clients get another attempt.
var tolerantDelegatedLoopAllowlist = map[string]string{
	"playbooks/apply/freeipa-identity-apply.yml::Invalidate and verify the named user's SSSD SSH keys": "kjelly/pilot#526: the SSH key cache invalidation is a durable per-(user, host) plan that is " +
		"re-driven by the next apply; it has the same single-attempt shape as the sudo refresh had, and is deliberately not changed by #470",
	// The two bookkeeping loops of `pilot hotfix wazuh-manager-migrate` run after the cutover (or in the always section) and are deliberately a
	// single attempt: the move is already finished (or already rolled back), a second attempt would act on a host whose state this run can no longer
	// vouch for, and a client that could not be reached is reported by the one PILOT_MIGRATE_CLEANUP line (key/claim/journal `left`), makes the run
	// fail at the end, and is cleaned by hand following docs/runbooks/hotfix-wazuh-manager-migrate.md 5.3/5.4. Tracked in PR #532 (kjelly/pilot).
	"playbooks/apply/wazuh-manager-migrate-hotfix.yml::Remove this run's temporary transfer key on both hosts": "kjelly/pilot#532: post-cutover bookkeeping, one attempt by design; " +
		"an unreachable host is reported as `left` in PILOT_MIGRATE_CLEANUP and the run fails, the cleanup is manual (runbook 5.4)",
	"playbooks/apply/wazuh-manager-migrate-hotfix.yml::Release the Wazuh writer on every host that this play claimed it on": "kjelly/pilot#532: the claim release is " +
		"decided once by the run_once executor and reported as `left` when it cannot be done; never retried by design (runbook 5.4)",
}

var issueRefRe = regexp.MustCompile(`#[0-9]+`)

// tolerantLoopSite is one task that loops over clients, delegates to the loop
// item and tolerates an unreachable client.
type tolerantLoopSite struct {
	name     string
	register string
}

// tolerantDelegatedLoops returns the tasks of doc that have a loop,
// `ignore_unreachable` (anything but a literal false) and a delegate_to that
// reads the loop variable.
func tolerantDelegatedLoops(doc any) []tolerantLoopSite {
	var out []tolerantLoopSite
	walkTaskMaps(doc, func(task map[string]any) {
		if v, ok := task["ignore_unreachable"]; !ok || v == false {
			return
		}
		looped := task["loop"] != nil
		for key := range task {
			if strings.HasPrefix(key, "with_") {
				looped = true
			}
		}
		if !looped {
			return
		}
		delegate, _ := task["delegate_to"].(string)
		loopVar := "item"
		if control, ok := task["loop_control"].(map[string]any); ok {
			if v, ok := control["loop_var"].(string); ok && v != "" {
				loopVar = v
			}
		}
		if !regexp.MustCompile(`\b` + regexp.QuoteMeta(loopVar) + `\b`).MatchString(delegate) {
			return
		}
		name, _ := task["name"].(string)
		register, _ := task["register"].(string)
		out = append(out, tolerantLoopSite{name: name, register: register})
	})
	return out
}

// loopedIncludedFiles returns the base names of the files that doc includes
// with an include_tasks that has a loop.
func loopedIncludedFiles(doc any) []string {
	var out []string
	walkTaskMaps(doc, func(task map[string]any) {
		looped := task["loop"] != nil
		for key := range task {
			if strings.HasPrefix(key, "with_") {
				looped = true
			}
		}
		if !looped {
			return
		}
		for _, key := range []string{"ansible.builtin.include_tasks", "include_tasks"} {
			switch inc := task[key].(type) {
			case string:
				out = append(out, path.Base(inc))
			case map[string]any:
				if file, ok := inc["file"].(string); ok {
					out = append(out, path.Base(file))
				}
			}
		}
	})
	return out
}

// retriedAcrossRounds says whether a tolerant loop in the file `rel` has the
// accepted shape: the file is a task file run by a looped include_tasks
// somewhere in the tree, and the text of the same file reads the site's
// registered `.results` (the planner that classifies them). It reads text, so
// it does not prove the planner retries anything; the behaviour of the one
// accepted shape is locked by TestRegression_IdentitySudoRefreshRetriesWithinTheApply.
func retriedAcrossRounds(rel, fileText string, site tolerantLoopSite, loopedIncludes map[string]bool) bool {
	if site.register == "" || !strings.Contains(filepath.ToSlash(rel), "/tasks/") {
		return false
	}
	if !loopedIncludes[path.Base(rel)] {
		return false
	}
	return regexp.MustCompile(`\b` + regexp.QuoteMeta(site.register) + `\.results\b`).MatchString(fileText)
}

// TestRegression_TolerantDelegatedLoopsAreRetriedAcrossRounds is a repo-wide
// lint over playbooks/**: a task that loops over clients with
// `delegate_to: <item>` and `ignore_unreachable: true` must live in a task
// file that a looped include_tasks runs once per round and whose later task
// reads the registered results, or be listed in
// tolerantDelegatedLoopAllowlist with the Issue that tracks it. This is the
// invariant of kjelly/pilot#470: a transient failure of one client must not
// end the apply as PARTIAL when another attempt would have succeeded.
func TestRegression_TolerantDelegatedLoopsAreRetriedAcrossRounds(t *testing.T) {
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
	type parsed struct {
		rel  string
		text string
		doc  any
	}
	var all []parsed
	loopedIncludes := map[string]bool{}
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
		all = append(all, parsed{rel, string(raw), doc})
		for _, f := range loopedIncludedFiles(doc) {
			loopedIncludes[f] = true
		}
	}
	seen := map[string]bool{}
	sites := 0
	for _, f := range all {
		for _, site := range tolerantDelegatedLoops(f.doc) {
			sites++
			key := f.rel + "::" + site.name
			if _, ok := tolerantDelegatedLoopAllowlist[key]; ok {
				seen[key] = true
				continue
			}
			if retriedAcrossRounds(f.rel, f.text, site, loopedIncludes) {
				continue
			}
			t.Errorf("%s: task %q loops over clients with delegate_to and ignore_unreachable, but one transient failure of a client "+
				"(a become timeout is an unreachable result, which until/retries never re-runs) ends the apply without another attempt. "+
				"Move it to a task file that a looped include_tasks runs once per round and classify its registered `.results` in a later "+
				"task of that file (playbooks/apply/tasks/freeipa-identity-sudo-refresh-round.yml), or list it in tolerantDelegatedLoopAllowlist with its Issue (kjelly/pilot#470)",
				f.rel, site.name)
		}
	}
	if sites == 0 {
		t.Fatal("the lint found no tolerant delegated loop at all; it no longer reads the playbooks")
	}
	for key, reason := range tolerantDelegatedLoopAllowlist {
		if !seen[key] {
			t.Errorf("tolerantDelegatedLoopAllowlist entry %q no longer matches a task — drop it", key)
		}
		if !issueRefRe.MatchString(reason) {
			t.Errorf("tolerantDelegatedLoopAllowlist entry %q needs the Issue that tracks it (#N) in its reason", key)
		}
	}
}

// TestTolerantDelegatedLoopLintFires gives the lint the cases it must flag and
// the ones it must let through, with the YAML spellings that occur in the repo.
func TestTolerantDelegatedLoopLintFires(t *testing.T) {
	const looped = `
- hosts: all
  tasks:
    - name: rounds
      ansible.builtin.include_tasks:
        file: tasks/round.yml
        apply: {tags: [x]}
      loop: "{{ range(1, 4) | list }}"
      loop_control: {loop_var: round}
`
	const roundFile = `
- name: attempt
  ansible.builtin.command: {argv: [true]}
  delegate_to: "{{ item.host }}"
  loop: "{{ plan.todo }}"
  register: attempts
  ignore_unreachable: true
- name: plan
  ansible.builtin.command:
    argv: [true]
    stdin: "{{ attempts.results | to_json }}"
`
	cases := []struct {
		name string
		file string // path the checked YAML is read from
		yaml string
		// includer is the YAML of the playbook that includes the checked file.
		includer string
		want     bool // true: the lint must flag it
	}{
		{"BASE shape: the loop is in the playbook", "playbooks/apply/a.yml", `
- hosts: all
  tasks:
    - name: refresh
      ansible.builtin.command: {argv: [true]}
      delegate_to: "{{ item }}"
      loop: "{{ clients }}"
      register: results
      ignore_unreachable: true
`, "", true},
		{"with_items spelling", "playbooks/apply/a.yml", `
- name: refresh
  ansible.builtin.command: {argv: [true]}
  delegate_to: "{{ item.host }}"
  with_items: "{{ clients }}"
  register: results
  ignore_unreachable: true
`, "", true},
		{"renamed loop variable", "playbooks/apply/a.yml", `
- name: refresh
  ansible.builtin.command: {argv: [true]}
  delegate_to: "{{ client }}"
  loop: "{{ clients }}"
  loop_control: {loop_var: client}
  ignore_unreachable: true
`, "", true},
		{"templated ignore_unreachable", "playbooks/apply/a.yml", `
- name: refresh
  ansible.builtin.command: {argv: [true]}
  delegate_to: "{{ item }}"
  loop: "{{ clients }}"
  ignore_unreachable: "{{ tolerate }}"
`, "", true},
		{"task file, but the include is not looped", "playbooks/apply/tasks/round.yml", roundFile, `
- hosts: all
  tasks:
    - ansible.builtin.include_tasks: tasks/round.yml
`, true},
		{"task file, looped include, nobody reads the results", "playbooks/apply/tasks/round.yml", `
- name: attempt
  ansible.builtin.command: {argv: [true]}
  delegate_to: "{{ item.host }}"
  loop: "{{ plan.todo }}"
  register: attempts
  ignore_unreachable: true
- name: plan
  ansible.builtin.command: {argv: [true]}
`, looped, true},
		{"task file, looped include, no register", "playbooks/apply/tasks/round.yml", `
- name: attempt
  ansible.builtin.command: {argv: [true]}
  delegate_to: "{{ item.host }}"
  loop: "{{ plan.todo }}"
  ignore_unreachable: true
- name: plan
  ansible.builtin.command: {argv: [true], stdin: "{{ attempts.results }}"}
`, looped, true},
		{"task file, looped include, results classified (the accepted shape)", "playbooks/apply/tasks/round.yml", roundFile, looped, false},
		{"no ignore_unreachable: an unreachable client fails the play", "playbooks/apply/a.yml", `
- name: refresh
  ansible.builtin.command: {argv: [true]}
  delegate_to: "{{ item }}"
  loop: "{{ clients }}"
`, "", false},
		{"ignore_unreachable false", "playbooks/apply/a.yml", `
- name: refresh
  ansible.builtin.command: {argv: [true]}
  delegate_to: "{{ item }}"
  loop: "{{ clients }}"
  ignore_unreachable: false
`, "", false},
		{"not a loop", "playbooks/apply/a.yml", `
- name: refresh
  ansible.builtin.command: {argv: [true]}
  delegate_to: "{{ the_client }}"
  ignore_unreachable: true
`, "", false},
		{"delegated to a fixed host", "playbooks/apply/a.yml", `
- name: refresh
  ansible.builtin.command: {argv: [true]}
  delegate_to: localhost
  loop: "{{ clients }}"
  ignore_unreachable: true
`, "", false},
		{"found inside a block and a rescue", "playbooks/apply/a.yml", `
- hosts: all
  tasks:
    - block:
        - name: in block
          ansible.builtin.command: {argv: [true]}
          delegate_to: "{{ item }}"
          loop: "{{ clients }}"
          ignore_unreachable: true
      rescue:
        - name: noop
          ansible.builtin.debug: {msg: x}
`, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var doc any
			if err := yaml.Unmarshal([]byte(tc.yaml), &doc); err != nil {
				t.Fatal(err)
			}
			included := map[string]bool{}
			if tc.includer != "" {
				var inc any
				if err := yaml.Unmarshal([]byte(tc.includer), &inc); err != nil {
					t.Fatal(err)
				}
				for _, f := range loopedIncludedFiles(inc) {
					included[f] = true
				}
			}
			flagged := false
			for _, site := range tolerantDelegatedLoops(doc) {
				if !retriedAcrossRounds(tc.file, tc.yaml, site, included) {
					flagged = true
				}
			}
			if flagged != tc.want {
				t.Fatalf("flagged=%v, want %v", flagged, tc.want)
			}
		})
	}
}
