package spec

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Issue #75 (class ipa-find-empty-result-misclassified). `ipa <x>-find` exits 1
// when nothing matches, with `Number of entries returned 0` on stdout and an
// empty stderr (FreeIPA 4.13.4, testdata/freeipa-ipa-cli/sudorule-find-no-rules
// and service-find-no-match), and it exits 1 for a missing Kerberos ticket too
// (no-kerberos-ticket, `ipa: ERROR` on stderr). A task with no failed_when
// therefore fails on an empty realm, which is the normal state of a fresh one
// (the drift probe's `List live sudo rule names` took `pilot access drift`,
// `pilot identity drift` and `pilot access health` down this way), and a task
// with `failed_when: false` or only `rc != 0` handled reads an error as "no
// rows". Every such task has to tell the two apart, the way
// freeipa-identity-apply.yml's decommission queries and `List disabled IPA
// users` do: fail on a non-zero rc unless the zero-match footer is there.
//
// The lint is deliberately textual: the task's failed_when must mention both
// `.rc` and the footer. Whether the expression is right (rc exactly 1, the
// footer on its own stdout line, `ipa: ERROR` on stderr failing, truncation
// failing) is proved by the behaviour tests that run the real task with a fake
// ipa answering real captures, for the drift probe
// (internal/accessgrants.TestRegression_IdentitySecretDriftProbeFindFailuresAreNotEmptyListings)
// and the identity queries (TestRegression_IdentityRuleReferenceQueriesStopOnErrors).

// ipaFindZeroResultAllowlist is a ratchet: every ipa find task under
// playbooks/** that does not classify a zero-match result, keyed by
// "<playbook>::<task name>" with the reason it is tolerated. An entry whose
// task now classifies the result, or no longer exists, fails the test, so
// entries can only be removed.
var ipaFindZeroResultAllowlist = map[string]string{
	"playbooks/apply/freeipa-dns-apply.yml::Discover current DNS zones (raw ipa CLI output)":                                                  "freeipa-dns: with DNS enabled a server always has its own zone, so zero zones is an error, not a normal state; the task fails on every non-zero rc (fail closed)",
	"playbooks/apply/freeipa-dns-apply.yml::Discover current DNS records for each manifest zone (raw ipa CLI output)":                         "freeipa-dns: failed_when: false by design (a zone that does not exist yet fails dnsrecord-find), so an error reads as an empty zone; tracked by kjelly/pilot#151 and by dnsQueryErrorsIgnored",
	"playbooks/apply/freeipa-identity-apply.yml::List existing IPA groups":                                                                    "the listing always includes the protected `admins` group, so it can never be empty; any non-zero rc fails (fail closed) and truncation fails",
	"playbooks/apply/freeipa-identity-apply.yml::List existing IPA users":                                                                     "the listing always includes the built-in `admin` user, so it can never be empty; any non-zero rc fails (fail closed) and truncation fails",
	"playbooks/apply/freeipa-identity-apply.yml::Query FreeIPA servers/replicas for the auth-ind guardrail (spec.md §11)":                     "the answering server lists itself, so the listing can never be empty; any non-zero rc fails (fail closed)",
	"playbooks/apply/pilot-access-directory-apply.yml::Step 9: probe hostgroup_find capability":                                               "follow-up kjelly/pilot#623 (unconfirmed on a real FreeIPA): a hostgroup-find that matches no hostgroup exits 1 and fails the apply at the rc gate that follows, although the reader can call hostgroup_find; the prefix match is empty on a realm without pilot-target hostgroups",
	"playbooks/apply/pilot-access-gateway-apply.yml::Step 3b: discover any pilot-target-<scope> hostgroups this host is wrongly a member of":  "follow-up kjelly/pilot#624: failed_when: false because zero matches is the common case, so an error (no ticket, server down) reads as 'no stale membership' and the scrub silently does nothing",
	"playbooks/apply/pilot-access-gateway-apply.yml::Step 3d: discover any pilot-gateway-<scope> hostgroups this host is wrongly a member of": "follow-up kjelly/pilot#624: same as Step 3b, for the pilot-gateway-<scope> hostgroups",
	"playbooks/check/freeipa-capability-probe.yml::List live sudo rules (raw attributes) for sudoNotBefore/After evidence":                    "failed_when: false by design: both an error and a realm without sudo rules map to the capability `unknown`, which is the correct answer for both",
}

// ipaFindSubcommand matches `ipa [global options] <something>-find` in a shell
// command text: `ipa help user-find` has `help` where the subcommand goes and is
// not a find.
var ipaFindSubcommand = regexp.MustCompile("(?:^|[\\s;&|(`{])ipa\\s+(?:-\\S+\\s+)*([a-z][a-z0-9]*(?:-[a-z0-9]+)*-find)(?:\\s|$)")

// ipaFindCommandModules are the modules that run a command line.
var ipaFindCommandModules = []string{
	"ansible.builtin.command", "command", "ansible.legacy.command",
	"ansible.builtin.shell", "shell", "ansible.legacy.shell",
	"ansible.builtin.raw", "raw",
}

// ipaFindOf returns the ipa find subcommand a task runs ("sudorule-find"), or
// "" when it runs none. It reads the free-form string, `cmd:` and `argv:`
// forms, also under `args:`.
func ipaFindOf(task map[string]any) string {
	var texts []string
	argvFind := func(argv []any) string {
		var words []string
		for _, w := range argv {
			words = append(words, fmt.Sprint(w))
		}
		for i, w := range words {
			if (w == "ipa" || strings.HasSuffix(w, "/ipa")) && i+1 < len(words) {
				j := i + 1
				for j < len(words) && strings.HasPrefix(words[j], "-") {
					j++
				}
				if j < len(words) && strings.HasSuffix(words[j], "-find") && !strings.ContainsAny(words[j], "{ ") {
					return words[j]
				}
			}
		}
		return ""
	}
	collect := func(v any) string {
		switch c := v.(type) {
		case string:
			texts = append(texts, c)
		case map[string]any:
			if cmd, ok := c["cmd"].(string); ok {
				texts = append(texts, cmd)
			}
			if argv, ok := c["argv"].([]any); ok {
				return argvFind(argv)
			}
		}
		return ""
	}
	for _, module := range ipaFindCommandModules {
		if v, ok := task[module]; ok {
			if f := collect(v); f != "" {
				return f
			}
		}
	}
	if args, ok := task["args"].(map[string]any); ok {
		if f := collect(args); f != "" {
			return f
		}
	}
	for _, text := range texts {
		if m := ipaFindSubcommand.FindStringSubmatch(text); m != nil {
			return m[1]
		}
	}
	return ""
}

// classifiesZeroMatches reports whether a task's failed_when is present, is not
// a literal false, and mentions both the exit code and the zero-match footer.
func classifiesZeroMatches(task map[string]any) bool {
	raw, ok := task["failed_when"]
	if !ok {
		return false
	}
	switch v := raw.(type) {
	case bool:
		if !v {
			return false
		}
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "false", "no", "0":
			return false
		}
	}
	text := fmt.Sprint(raw)
	return strings.Contains(text, ".rc") && strings.Contains(text, "Number of entries returned 0")
}

// ipaFindTasksWithoutZeroClassification returns the names of the tasks in a
// playbook or task file (blocks, rescue and always included) that run an ipa
// find without classifying a zero-match result.
func ipaFindTasksWithoutZeroClassification(doc any) []string {
	var names []string
	visit := func(task map[string]any, _ []string) {
		if ipaFindOf(task) == "" || classifiesZeroMatches(task) {
			return
		}
		name, _ := task["name"].(string)
		names = append(names, name)
	}
	items, _ := doc.([]any)
	for _, item := range items {
		play, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if _, isPlay := play["hosts"]; !isPlay {
			walkTaskTree([]any{play}, nil, visit)
			continue
		}
		for _, section := range []string{"pre_tasks", "tasks", "post_tasks", "handlers"} {
			walkTaskTree(play[section], nil, visit)
		}
	}
	return names
}

// ipaFindRatchetProblems compares the violations found with the allowlist: a
// violation that is not listed, a listed entry that no longer violates, and an
// entry without a reason are each a problem.
func ipaFindRatchetProblems(found []string, allow map[string]string) []string {
	var problems []string
	for _, key := range found {
		if _, ok := allow[key]; !ok {
			problems = append(problems, key+" runs an ipa find without classifying a zero-match result: fail on a non-zero rc unless `Number of entries returned 0` is on stdout (rc 1) and stderr has no `ipa: ERROR`, as the drift probe and the decommission queries do, or list it in ipaFindZeroResultAllowlist with the reason that is safe")
		}
	}
	for key, reason := range allow {
		if !slices.Contains(found, key) {
			problems = append(problems, "ipaFindZeroResultAllowlist lists "+key+", which no longer runs an ipa find without classifying a zero-match result (or no longer exists); remove it")
		}
		if strings.TrimSpace(reason) == "" {
			problems = append(problems, "ipaFindZeroResultAllowlist lists "+key+" without a reason")
		}
	}
	sort.Strings(problems)
	return problems
}

// TestRegression_IPAFindTasksClassifyZeroResults is a repo-wide lint over
// playbooks/**: every task that runs `ipa <x>-find` must have a failed_when
// that is not `false` and mentions both `.rc` and `Number of entries returned
// 0`, or be listed in ipaFindZeroResultAllowlist with its reason (issue #75).
// New find tasks anywhere then cannot repeat the defect (AGENTS.md section
// 5.10).
func TestRegression_IPAFindTasksClassifyZeroResults(t *testing.T) {
	var found []string
	for _, path := range playbookFiles(t) {
		rel := strings.TrimPrefix(path, "../../")
		for _, name := range ipaFindTasksWithoutZeroClassification(loadYAML(t, path)) {
			found = append(found, rel+"::"+name)
		}
	}
	for _, problem := range ipaFindRatchetProblems(found, ipaFindZeroResultAllowlist) {
		t.Error(problem)
	}
}

// TestIPAFindZeroResultLintFires gives the lint the YAML shapes it must flag and
// the ones it must pass (AGENTS.md section 5.12).
func TestIPAFindZeroResultLintFires(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       []string
	}{
		{"no failed_when", `
- name: q
  ansible.builtin.command:
    argv: [ipa, sudorule-find, --raw]
`, []string{"q"}},
		{"only rc handled", `
- name: q
  ansible.builtin.command:
    argv: [ipa, sudorule-find, --raw]
  failed_when: q_result.rc != 0
`, []string{"q"}},
		{"failed_when false", `
- name: q
  ansible.builtin.command:
    argv: [ipa, hostgroup-find, --raw]
  failed_when: false
`, []string{"q"}},
		{"failed_when the string false", `
- name: q
  ansible.builtin.command:
    argv: [ipa, hostgroup-find, --raw]
  failed_when: "false"
`, []string{"q"}},
		{"footer without the exit code", `
- name: q
  ansible.builtin.command:
    argv: [ipa, hbacrule-find, --raw]
  failed_when: "'Number of entries returned 0' not in q_result.stdout"
`, []string{"q"}},
		{"argv on several lines", `
- name: q
  ansible.builtin.command:
    argv:
      - ipa
      - hbacrule-find
      - --all
      - --sizelimit=0
`, []string{"q"}},
		{"argv under args", `
- name: q
  ansible.builtin.command:
  args:
    argv: [ipa, dnszone-find]
`, []string{"q"}},
		{"global option before the subcommand", `
- name: q
  ansible.builtin.command:
    argv: [ipa, -v, user-find, --pkey-only]
`, []string{"q"}},
		{"shell form with a pipe", `
- name: q
  ansible.builtin.shell: ipa group-find --pkey-only | grep -c 'Group name'
`, []string{"q"}},
		{"shell form in a script block", `
- name: q
  ansible.builtin.shell: |
    set -e
    if ipa service-find --man-by-hosts=h; then echo yes; fi
`, []string{"q"}},
		{"cmd form", `
- name: q
  ansible.builtin.command:
    cmd: ipa server-find --raw
`, []string{"q"}},
		{"inside block, rescue and always of a play", `
- hosts: all
  tasks:
    - block:
        - name: in block
          ansible.builtin.command: ipa user-find
      rescue:
        - name: in rescue
          ansible.builtin.command: ipa user-find
      always:
        - name: in always
          ansible.builtin.command: ipa user-find
`, []string{"in block", "in rescue", "in always"}},
		{"classified: rc and footer", `
- name: q
  ansible.builtin.command:
    argv: [ipa, sudorule-find, --raw]
  failed_when: >-
    (q.rc != 0 and 'Number of entries returned 0' not in (q.stdout | default('')))
    or 'Search result has been truncated' in (q.stderr | default(''))
`, nil},
		{"classified: failed_when as a list", `
- name: q
  ansible.builtin.command:
    argv: [ipa, service-find, "--man-by-hosts=h"]
  failed_when:
    - q.rc != 0
    - "'Number of entries returned 0' not in (q.stdout | default(''))"
`, nil},
		{"classified: the drift probe's expression", `
- name: q
  ansible.builtin.command:
    argv: [ipa, sudorule-find, --raw, --sizelimit=0, --timelimit=0]
  failed_when: >-
    (q.rc != 0
     and not (q.rc == 1
              and (q.stdout | default('')) is search('(?m)^Number of entries returned 0$')
              and not ((q.stderr | default('')) is search('(?m)^ipa: ERROR'))))
    or 'Search result has been truncated' in (q.stderr | default(''))
`, nil},
		{"a show is not a find", `
- name: q
  ansible.builtin.command:
    argv: [ipa, sudorule-show, rule]
  failed_when: false
`, nil},
		{"ipa help for a find is not a find", `
- name: q
  ansible.builtin.command: ipa help sudorule-find
`, nil},
		{"help in argv is not a find", `
- name: q
  ansible.builtin.command:
    argv: [ipa, help, sudorule-find]
`, nil},
		{"a find of another program is not ipa", `
- name: q
  ansible.builtin.command: git ls-find
`, nil},
		{"prose that names a find is not a command", `
- name: q
  ansible.builtin.debug:
    msg: ipa user-find exits 1 on zero matches
`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc any
			if err := yaml.Unmarshal([]byte(tc.yaml), &doc); err != nil {
				t.Fatal(err)
			}
			if got := ipaFindTasksWithoutZeroClassification(doc); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestIPAFindZeroResultRatchetFires checks the allowlist bookkeeping: a new
// violation, a stale entry and an entry without a reason each fail, and an
// exact match passes.
func TestIPAFindZeroResultRatchetFires(t *testing.T) {
	const key = "playbooks/apply/x.yml::q"
	for _, tc := range []struct {
		name  string
		found []string
		allow map[string]string
		want  int
	}{
		{"exact match", []string{key}, map[string]string{key: "a reason"}, 0},
		{"a new violation", []string{key}, nil, 1},
		{"a stale entry", nil, map[string]string{key: "a reason"}, 1},
		{"no reason", []string{key}, map[string]string{key: "  "}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ipaFindRatchetProblems(tc.found, tc.allow); len(got) != tc.want {
				t.Fatalf("got %d problems %v, want %d", len(got), got, tc.want)
			}
		})
	}
}
