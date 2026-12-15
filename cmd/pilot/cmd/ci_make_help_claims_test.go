// ci_make_help_claims_test.go keeps a Makefile help text from claiming more
// about CI than ci.yml does (kjelly/pilot#507). `make skill-test` said "CI
// runs this" while the skills job skips it for a change in the `docs`
// profile (ci.yml puts an `if:` on that step): the fact "which changes CI
// runs a target for" was written in ci.yml and again in the Makefile, and
// b8ab119e changed only ci.yml. The same copy had already drifted once
// (kjelly/pilot#452, the instruction files).
//
// The rule: a `##` help text may say "CI runs this/it" only when some ci.yml
// step runs `make <target>` and neither that step nor its job has an `if:`.
// Otherwise the help names the exception or points to the one place that
// lists the coverage (.agents/skills/_shared/local-validation.md).
package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// makeHelpLineRE is the line shape `make help` lists: its grep is
// `^[a-zA-Z_-]+:.*?## .*$`. A tab-indented recipe line or a `#` comment does
// not match, so neither is read as help text.
var makeHelpLineRE = regexp.MustCompile(`^([a-zA-Z_-]+):.*?## (.*)$`)

// ciRunsClaimRE is the unconditional claim a help text must not make about a
// target CI skips for some changes. "CI runs the whole suite" is not this
// claim: it does not say the target is covered by every change.
var ciRunsClaimRE = regexp.MustCompile(`(?i)\bCI runs (?:this|it)\b`)

// makeHelpCIClaims returns, for every Makefile target whose `##` help text
// says "CI runs this/it", the help text.
func makeHelpCIClaims(makefile string) map[string]string {
	claims := map[string]string{}
	for _, line := range strings.Split(makefile, "\n") {
		if m := makeHelpLineRE.FindStringSubmatch(line); m != nil && ciRunsClaimRE.MatchString(m[2]) {
			claims[m[1]] = m[2]
		}
	}
	return claims
}

// ciStepRunsMakeTarget reports whether a step's `run` script has a line that
// is a `make` command naming target as an argument (`make target`,
// `make VAR=x target`, `make "target"`). `make "$TARGET"` names no target.
func ciStepRunsMakeTarget(run, target string) bool {
	re := regexp.MustCompile(`(?m)^[ \t]*make(?:[ \t]+\S+)*?[ \t]+["']?` + regexp.QuoteMeta(target) + `["']?(?:[ \t]|$)`)
	return re.MatchString(run)
}

// checkMakeHelpCIClaims reports, one entry per target, every Makefile help
// text that says "CI runs this/it" without ci.yml backing it: no step runs
// `make <target>`, or every step that does (or its job) carries an `if:`,
// which makes CI skip the target for some change. A target run in two places
// is covered when at least one of them has no `if:` on the step or the job.
func checkMakeHelpCIClaims(makefile, ciYAML string) []string {
	claims := makeHelpCIClaims(makefile)
	if len(claims) == 0 {
		return nil
	}
	var wf struct {
		Jobs map[string]struct {
			If    yaml.Node `yaml:"if"`
			Steps []struct {
				Name string    `yaml:"name"`
				If   yaml.Node `yaml:"if"`
				Run  string    `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &wf); err != nil {
		return []string{"parse ci.yml: " + err.Error()}
	}
	targets := make([]string, 0, len(claims))
	for target := range claims {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	jobNames := make([]string, 0, len(wf.Jobs))
	for name := range wf.Jobs {
		jobNames = append(jobNames, name)
	}
	sort.Strings(jobNames)

	var problems []string
	for _, target := range targets {
		var conditions []string
		unconditional := false
		for _, jobName := range jobNames {
			job := wf.Jobs[jobName]
			for _, step := range job.Steps {
				if !ciStepRunsMakeTarget(step.Run, target) {
					continue
				}
				switch {
				// A push that reuses the run of the identical tree skips the job: that run ran this step on
				// exactly these files, so the tree was still validated by it (scripts/ci-validation-reuse.py).
				case job.If.Kind != 0 && job.If.Value != ciSkillsGuard:
					conditions = append(conditions, fmt.Sprintf("job %q has `if: %s`", jobName, job.If.Value))
				case step.If.Kind != 0:
					conditions = append(conditions, fmt.Sprintf("step %q of job %q has `if: %s`", step.Name, jobName, step.If.Value))
				default:
					unconditional = true
				}
			}
		}
		switch {
		case unconditional:
		case len(conditions) == 0:
			problems = append(problems, fmt.Sprintf(
				"Makefile target %s: its help says %q, but no ci.yml step runs `make %s`",
				target, claims[target], target))
		default:
			problems = append(problems, fmt.Sprintf(
				"Makefile target %s: its help says CI runs it, but CI skips it for some changes (%s); "+
					"name the exception or point to .agents/skills/_shared/local-validation.md instead of repeating the claim",
				target, strings.Join(conditions, "; ")))
		}
	}
	return problems
}

func TestCIMakeHelpDoesNotClaimMoreThanTheWorkflowRuns(t *testing.T) {
	mk, err := os.ReadFile(filepath.Join(repoRootForTest(t), "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	makefile := string(mk)
	if !slices.ContainsFunc(strings.Split(makefile, "\n"), makeHelpLineRE.MatchString) {
		t.Fatal("the Makefile has no `##` help line this check can read; update makeHelpLineRE")
	}
	for _, problem := range checkMakeHelpCIClaims(makefile, readCIYAML(t)) {
		t.Error(problem)
	}
}

func TestCIMakeHelpClaimsCheckCatchesDrift(t *testing.T) {
	const help = "skill-test:    ## Run the unit tests (.agents/skills/*/tests; CI runs this); SKILL_SUITES=\"a b\" runs only those\n" +
		"\t@true\n\n" +
		"skill-repo-lint: ## Run the repo-wide Go lints (the skills/docs CI profiles skip the Go shards; CI runs this)\n" +
		"\tgo test ./internal/spec\n"
	const noClaim = "skill-test:    ## Run the unit tests (.agents/skills/*/tests; CI coverage: .agents/skills/_shared/local-validation.md)\n" +
		"\t@true\n"
	ci := func(job, skillTestStep string) string {
		return "jobs:\n  skills:\n" + job + "    steps:\n" +
			"      - name: Agent skill unit tests (make skill-test)\n" + skillTestStep + "        run: make skill-test\n" +
			"      - name: Repo-wide lints (make skill-repo-lint)\n        run: make skill-repo-lint\n"
	}
	const stepIf = "        if: needs.changes.outputs.profile != 'docs'\n"
	const jobIf = "    if: needs.changes.outputs.profile != 'docs'\n"

	for _, tc := range []struct {
		name, makefile, ci string
		problems           int      // how many Makefile targets are reported
		want               []string // substrings the reported problems contain together
	}{
		{"claim, step and job unconditional", help, ci("", ""), 0, nil},
		{"claim, step has an if", help, ci("", stepIf), 1,
			[]string{"Makefile target skill-test: its help says CI runs it, but CI skips it for some changes (step \"Agent skill unit tests (make skill-test)\" of job \"skills\" has `if: needs.changes.outputs.profile != 'docs'`)"}},
		{"claim, job has an if", help, ci(jobIf, ""), 2,
			// the job holds both steps, so skill-repo-lint is skipped with it
			[]string{"Makefile target skill-repo-lint: its help says CI runs it, but CI skips it for some changes (job \"skills\" has",
				"Makefile target skill-test: its help says CI runs it, but CI skips it for some changes (job \"skills\" has"}},
		{"claim, no step runs the target", help, "jobs:\n  skills:\n    steps:\n      - run: make skill-repo-lint\n", 1,
			[]string{"Makefile target skill-test: its help says \"Run the unit tests (.agents/skills/*/tests; CI runs this)",
				"but no ci.yml step runs `make skill-test`"}},
		{"no claim, step has an if", noClaim, ci("", stepIf), 0, nil},
		{"no claim, job has an if", noClaim, ci(jobIf, ""), 0, nil},
		{"no claim, no step", noClaim, "jobs:\n  skills:\n    steps:\n      - run: true\n", 0, nil},
		{"claim is case-insensitive", strings.Replace(help, "CI runs this", "ci Runs It", 1), ci("", stepIf), 1,
			[]string{"Makefile target skill-test:"}},
		{"claim run in two jobs, one unconditional", help,
			"jobs:\n  full:\n    steps:\n      - run: make skill-test\n        if: github.ref == 'refs/heads/main'\n" +
				"  docs:\n    steps:\n      - run: make skill-test\n      - run: make skill-repo-lint\n", 0, nil},
		{"claim run in two jobs, both conditional", help,
			"jobs:\n  full:\n    steps:\n      - run: make skill-test\n        if: github.ref == 'refs/heads/main'\n" +
				"      - run: make skill-repo-lint\n  other:\n    if: false\n    steps:\n      - run: make skill-test\n", 1,
			[]string{"Makefile target skill-test:", "job \"other\" has `if: false`"}},
		{"a make argument and a later line count as running it", help,
			"jobs:\n  j:\n    steps:\n      - run: |\n          echo hi\n          make SKILL_SUITES=\"a\" skill-test\n          make -j2 skill-repo-lint\n", 0, nil},
		{"a longer or different target name is not the target", help,
			"jobs:\n  j:\n    steps:\n      - run: make skill-test-extra\n      - run: make skill-repo-lint\n      - run: echo make skill-test\n" +
				"      - run: make \"$TARGET\"\n", 1,
			[]string{"Makefile target skill-test: its help says", "but no ci.yml step runs `make skill-test`"}},
		{"only a help line is read", "# skill-test: ## CI runs this\n\tskill-test: ## CI runs this\nskill-test: ## no claim here, CI runs the whole suite\n", "jobs: {}\n", 0, nil},
		{"unparsable ci.yml", help, "jobs: [\n", 1, []string{"parse ci.yml:"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := checkMakeHelpCIClaims(tc.makefile, tc.ci)
			if len(got) != tc.problems {
				t.Fatalf("checkMakeHelpCIClaims() = %q, want %d problem(s)", got, tc.problems)
			}
			all := strings.Join(got, "\n")
			for _, want := range tc.want {
				if !strings.Contains(all, want) {
					t.Errorf("problems %q do not contain %q", got, want)
				}
			}
		})
	}
}

func TestCIMakeHelpClaimsAreFoundOnlyInHelpLines(t *testing.T) {
	got := makeHelpCIClaims("a: ## CI runs this\nb: ## CI runs it; also\nc: ## CI runs the whole suite\nd: ## CI runs items\n" +
		"e: ## ci RUNS THIS\n\tf: ## CI runs this\n# g: ## CI runs this\nh:\n\t@echo '## CI runs this'\n")
	want := map[string]string{"a": "CI runs this", "b": "CI runs it; also", "e": "ci RUNS THIS"}
	if len(got) != len(want) {
		t.Fatalf("makeHelpCIClaims() = %v, want %v", got, want)
	}
	for target, text := range want {
		if got[target] != text {
			t.Errorf("makeHelpCIClaims()[%q] = %q, want %q", target, got[target], text)
		}
	}
}

// TestCIMakeHelpClaimsAgainstTheRealWorkflow replays the two help texts that
// existed before kjelly/pilot#507 against today's ci.yml: the skill-test text
// (CI skips that step for a `docs` change) must be reported, the
// skill-repo-lint text (its step has no `if:`, and its text says which
// profiles skip the Go shards) must not.
func TestCIMakeHelpClaimsAgainstTheRealWorkflow(t *testing.T) {
	ci := readCIYAML(t)
	const skillTest = "skill-test:    ## Run the unit tests of every project-local agent skill (.agents/skills/*/tests; CI runs this); " +
		"SKILL_SUITES=\"a b\" on the command line runs only those suites\n"
	const skillRepoLint = "skill-repo-lint: ## Run the repo-wide Go lints that read .agents/.claude " +
		"(the skills/docs CI profiles skip the Go shards; CI runs this)\n"
	got := checkMakeHelpCIClaims(skillTest, ci)
	if len(got) != 1 || !strings.Contains(got[0], "Makefile target skill-test:") || !strings.Contains(got[0], "needs.changes.outputs.run_skill_tests == 'true'") {
		t.Errorf("the skill-test help from before #507 was not reported against ci.yml: %q", got)
	}
	if got := checkMakeHelpCIClaims(skillRepoLint, ci); len(got) != 0 {
		t.Errorf("the skill-repo-lint help was reported although its step has no if: %q", got)
	}
}
