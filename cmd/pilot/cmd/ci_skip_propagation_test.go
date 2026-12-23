// ci_skip_propagation_test.go keeps a job that sits downstream of a job that
// is skipped on some event from being skipped with it by accident.
//
// GitHub gives a job whose `if` has no status-check function (always(),
// failure(), cancelled()) an implicit success(), and a skipped job anywhere in
// the needs chain makes that false: the job is skipped. That is what a chain
// of jobs that all run or are all skipped together wants. It is wrong for a job
// that sits below a job which opted out with `!failure()`: the opted-out job
// runs although something above it was skipped, and the plain job below it is
// skipped anyway.
//
// That is how `ci-receipt` broke on pull requests (runs 48695354350 and
// 48701574470): test-ansible-22 and go-test-results-ansible-22 are skipped on
// pull requests by design, `image` survives that through `!failure() &&
// !cancelled()`, `ci-receipt` needs image and had no status function, so it was
// skipped, and ci-results (which requires a receipt on pull requests) failed
// with "ci-receipt: expected success, got skipped". Every job passed its own
// test; only the chain was wrong. AGENTS.md sections 5.7 and 5.12.
//
// The check simulates which jobs are enabled on each event that matters, so the
// rule is "a job that the event enables must not be skipped by an ancestor",
// not a textual match on one job name.
package cmd

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// ciSkipScenario is the part of the GitHub context that job `if`s of ci.yml
// read, for one event. needs.changes.outputs is fixed at a full validation
// (profile full, not evidence-only): in the other profiles the validation jobs
// and everything below them are skipped together on purpose (image, promote and
// ci-receipt included, and ci-results expects exactly that), so a skip below
// them is not a defect.
type ciSkipScenario struct {
	name string
	ctx  map[string]string
}

func ciSkipScenarios() []ciSkipScenario {
	mk := func(name, event, ref, headRepo, testsReused string) ciSkipScenario {
		refType := "branch"
		if strings.HasPrefix(ref, "refs/tags/") {
			refType = "tag"
		}
		return ciSkipScenario{name: name, ctx: map[string]string{
			"github.event_name": event,
			"github.ref":        ref,
			"github.ref_type":   refType,
			"github.repository": "kjelly/pilot",
			"github.event.pull_request.head.repo.full_name": headRepo,
			"needs.changes.outputs.profile":                 "full",
			"needs.changes.outputs.evidence_only":           "false",
			"needs.changes.outputs.tests_reused":            testsReused,
			"needs.changes.outputs.run_skill_tests":         "true",
			"needs.changes.outputs.reused_run_id":           "",
			"needs.changes.outputs.go_test_matrix":          "[]",
			"needs.changes.outputs.go_test_max_parallel":    "1",
		}}
	}
	return []ciSkipScenario{
		mk("pull_request from this repository", "pull_request", "refs/pull/1/merge", "kjelly/pilot", "false"),
		mk("pull_request from a fork", "pull_request", "refs/pull/1/merge", "someone/pilot", "false"),
		mk("push to main", "push", "refs/heads/main", "", "false"),
		mk("push to main that reuses its pull request's run", "push", "refs/heads/main", "", "true"),
		mk("push to another branch", "push", "refs/heads/feature", "", "false"),
		mk("push of a release tag", "push", "refs/tags/v1.2.3", "", "false"),
		mk("push of a release tag that reuses main's run", "push", "refs/tags/v1.2.3", "", "true"),
		mk("nightly run on main", "schedule", "refs/heads/main", "", "false"),
		mk("workflow_dispatch", "workflow_dispatch", "refs/heads/feature", "", "false"),
	}
}

// ciNeedsResult stands for needs.<job>.result: the simulation assumes every job
// that ran, ran successfully, so a comparison with it holds.
type ciNeedsResult struct{}

var ciNeedsResultPath = regexp.MustCompile(`^needs\.[A-Za-z0-9_-]+\.result$`)

// ciExprEval evaluates the `if` expressions of ci.yml: && || ! == != ( ),
// string literals, context paths and always()/success()/failure()/cancelled().
// Anything else is an error rather than a guess, so a new construct is noticed.
type ciExprEval struct {
	toks []string
	pos  int
	ctx  map[string]string
}

var ciExprToken = regexp.MustCompile(`\s*(&&|\|\||==|!=|!|\(|\)|,|'(?:[^']|'')*'|[A-Za-z0-9_.*-]+)`)

func ciEvalIf(expr string, ctx map[string]string) (bool, error) {
	expr = strings.TrimSpace(expr)
	expr = strings.TrimSuffix(strings.TrimPrefix(expr, "${{"), "}}")
	var toks []string
	rest := strings.TrimSpace(expr)
	for rest != "" {
		m := ciExprToken.FindStringSubmatchIndex(rest)
		if m == nil || m[0] != 0 {
			return false, fmt.Errorf("cannot tokenize %q at %q", expr, rest)
		}
		toks = append(toks, rest[m[2]:m[3]])
		rest = strings.TrimSpace(rest[m[1]:])
	}
	e := &ciExprEval{toks: toks, ctx: ctx}
	v, err := e.or()
	if err != nil {
		return false, fmt.Errorf("%q: %w", expr, err)
	}
	if e.pos != len(e.toks) {
		return false, fmt.Errorf("%q: unexpected %q", expr, e.toks[e.pos])
	}
	return ciTruthy(v), nil
}

func ciTruthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x != ""
	case ciNeedsResult:
		return true
	}
	return false
}

func (e *ciExprEval) peek() string {
	if e.pos < len(e.toks) {
		return e.toks[e.pos]
	}
	return ""
}

func (e *ciExprEval) or() (any, error) {
	l, err := e.and()
	if err != nil {
		return nil, err
	}
	for e.peek() == "||" {
		e.pos++
		r, err := e.and()
		if err != nil {
			return nil, err
		}
		l = ciTruthy(l) || ciTruthy(r)
	}
	return l, nil
}

func (e *ciExprEval) and() (any, error) {
	l, err := e.unary()
	if err != nil {
		return nil, err
	}
	for e.peek() == "&&" {
		e.pos++
		r, err := e.unary()
		if err != nil {
			return nil, err
		}
		l = ciTruthy(l) && ciTruthy(r)
	}
	return l, nil
}

func (e *ciExprEval) unary() (any, error) {
	if e.peek() == "!" {
		e.pos++
		v, err := e.unary()
		if err != nil {
			return nil, err
		}
		return !ciTruthy(v), nil
	}
	l, err := e.primary()
	if err != nil {
		return nil, err
	}
	if op := e.peek(); op == "==" || op == "!=" {
		e.pos++
		r, err := e.primary()
		if err != nil {
			return nil, err
		}
		_, ln := l.(ciNeedsResult)
		_, rn := r.(ciNeedsResult)
		if ln || rn {
			return true, nil
		}
		eq := strings.EqualFold(fmt.Sprint(l), fmt.Sprint(r))
		return eq == (op == "=="), nil
	}
	return l, nil
}

func (e *ciExprEval) primary() (any, error) {
	t := e.peek()
	if t == "" {
		return nil, fmt.Errorf("unexpected end")
	}
	e.pos++
	switch {
	case t == "(":
		v, err := e.or()
		if err != nil {
			return nil, err
		}
		if e.peek() != ")" {
			return nil, fmt.Errorf("missing )")
		}
		e.pos++
		return v, nil
	case strings.HasPrefix(t, "'"):
		return strings.ReplaceAll(t[1:len(t)-1], "''", "'"), nil
	case t == "true":
		return true, nil
	case t == "false":
		return false, nil
	}
	if e.peek() == "(" {
		e.pos++
		if e.peek() != ")" {
			return nil, fmt.Errorf("function %s with arguments is not modelled", t)
		}
		e.pos++
		switch t {
		case "always", "success":
			return true, nil
		case "failure", "cancelled":
			// The simulation asks which jobs a healthy run starts.
			return false, nil
		}
		return nil, fmt.Errorf("function %s() is not modelled", t)
	}
	if v, ok := e.ctx[t]; ok {
		return v, nil
	}
	if ciNeedsResultPath.MatchString(t) {
		return ciNeedsResult{}, nil
	}
	return nil, fmt.Errorf("context %q is not modelled; add it to ciSkipScenarios", t)
}

var ciStatusFunction = regexp.MustCompile(`\b(always|failure|cancelled)\s*\(`)

// ciSkipOutcome is one job's fate on one event.
type ciSkipOutcome struct {
	Enabled bool // its own `if` holds (a job without one is enabled)
	Ran     bool
	// Wrong names the skipped ancestors that skip an enabled job with no
	// status function.
	Wrong []string
}

// ciSimulateSkips runs the needs graph of ciYAML for one scenario: a job runs
// when its `if` holds and either it has a status function in its `if` (then
// skipped ancestors do not matter, and its needs.<job>.result terms read the
// simulated outcome of each direct need: success when it ran, skipped when it
// did not) or no job in its needs chain was skipped (GitHub's implicit
// success(), which looks at the whole chain: runs 48695354350 and 48701574470).
func ciSimulateSkips(ciYAML string, sc ciSkipScenario) (map[string]ciSkipOutcome, error) {
	var nw ciNeedsWorkflow
	if err := yaml.Unmarshal([]byte(ciYAML), &nw); err != nil {
		return nil, fmt.Errorf("parse ci.yml: %w", err)
	}
	out := map[string]ciSkipOutcome{}
	state := map[string]int{} // 1 visiting, 2 done
	ancestors := func(job string) (map[string]bool, error) {
		seen := map[string]bool{}
		var walk func(string) error
		walk = func(j string) error {
			for _, n := range ciNeedsList(nw.Jobs[j].Needs) {
				if _, ok := nw.Jobs[n]; !ok {
					return fmt.Errorf("job %s needs unknown job %q", j, n)
				}
				if n == job {
					return fmt.Errorf("job %s is its own ancestor", job)
				}
				if !seen[n] {
					seen[n] = true
					if err := walk(n); err != nil {
						return err
					}
				}
			}
			return nil
		}
		return seen, walk(job)
	}
	var visit func(string) error
	visit = func(name string) error {
		if state[name] == 2 {
			return nil
		}
		if state[name] == 1 {
			return fmt.Errorf("needs cycle at %s", name)
		}
		state[name] = 1
		for _, n := range ciNeedsList(nw.Jobs[name].Needs) {
			if _, ok := nw.Jobs[n]; !ok {
				return fmt.Errorf("job %s needs unknown job %q", name, n)
			}
			if err := visit(n); err != nil {
				return err
			}
		}
		job := nw.Jobs[name]
		o := ciSkipOutcome{Enabled: true}
		if strings.TrimSpace(job.If) != "" {
			// needs.<job>.result of a direct need is what the simulation decided for it: success when it
			// ran (a healthy run), skipped when it did not. A job that is skipped on an event (image on the
			// nightly run) therefore keeps a job that requires its success (promote) from running.
			ctx := maps.Clone(sc.ctx)
			for _, n := range ciNeedsList(job.Needs) {
				ctx["needs."+n+".result"] = map[bool]string{true: "success", false: "skipped"}[out[n].Ran]
			}
			en, err := ciEvalIf(job.If, ctx)
			if err != nil {
				return fmt.Errorf("job %s: %w", name, err)
			}
			o.Enabled = en
		}
		if o.Enabled {
			anc, err := ancestors(name)
			if err != nil {
				return err
			}
			var skipped []string
			for a := range anc {
				if !out[a].Ran {
					skipped = append(skipped, a)
				}
			}
			slices.Sort(skipped)
			switch {
			case ciStatusFunction.MatchString(job.If):
				o.Ran = true
			case len(skipped) == 0:
				o.Ran = true
			default:
				o.Wrong = skipped
			}
		}
		out[name] = o
		state[name] = 2
		return nil
	}
	var names []string
	for name := range nw.Jobs {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if err := visit(name); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// checkCISkippedAncestors reports each job that an event enables but that
// GitHub would skip because a job above it in the needs chain was skipped, or
// "" when there is none. A job that is not enabled on an event (its own `if`
// excludes it, as test-ansible-22 on pull requests, or promote anywhere but
// main) is skipped by design and is not reported, nor are the jobs below it.
func checkCISkippedAncestors(ciYAML string) string {
	var problems []string
	for _, sc := range ciSkipScenarios() {
		out, err := ciSimulateSkips(ciYAML, sc)
		if err != nil {
			return err.Error()
		}
		var names []string
		for name := range out {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if w := out[name].Wrong; len(w) > 0 {
				problems = append(problems, fmt.Sprintf("on %s, job %s is enabled but would be skipped because %s %s skipped: its `if` has no always()/failure()/cancelled(), so GitHub's implicit success() skips it with them; start the `if` with `!failure() && !cancelled() &&` and require the jobs it needs by result (AGENTS.md section 5.7)",
					sc.name, name, strings.Join(w, ", "), map[bool]string{true: "is", false: "are"}[len(w) == 1]))
			}
		}
	}
	return strings.Join(problems, "\n")
}

func TestCISkippedAncestorsDoNotSkipLaterJobs(t *testing.T) {
	if msg := checkCISkippedAncestors(readCIYAML(t)); msg != "" {
		t.Fatal(msg)
	}
}

// The simulation reproduces what GitHub did to the pull requests that failed,
// so a pass of the check above means something: on a pull request the 2.22
// lane is skipped and ci-receipt still runs, on main promote runs, and
// ci-results (always()) runs everywhere.
func TestCISkipSimulationMatchesTheKnownRuns(t *testing.T) {
	ci := readCIYAML(t)
	type want map[string]bool
	cases := map[string]want{
		"pull_request from this repository": {"test": true, "test-ansible-22": false, "go-test-results-ansible-22": false, "image": true, "ci-receipt": true, "promote": false, "go-weights-alert": false, "ci-results": true},
		"pull_request from a fork":          {"test": true, "test-ansible-22": false, "image": true, "ci-receipt": false, "promote": false, "go-weights-alert": false, "ci-results": true},
		// The stale-weights alert runs on main whatever happened to the jobs above it, in particular after the stale weights
		// that made go-test-results fail and image skip it: it is the run in which the alert matters (kjelly/pilot#553).
		"push to main": {"test": true, "skills": true, "test-ansible-22": false, "go-test-results-ansible-22": false, "image": true, "ci-receipt": false, "promote": true, "go-weights-alert": true, "ci-results": true},
		// The repository validation is the pull request run's; the image is still built and :latest moved.
		// It has no verified summary of its own to read, and the run it reused alerted for the tree already.
		"push to main that reuses its pull request's run": {"test": false, "go-test-results": false, "skills": false, "lint": false, "test-ansible-22": false, "image": true, "ci-receipt": false, "promote": true, "go-weights-alert": false, "ci-results": true},
		"push of a release tag":                           {"test": true, "test-ansible-22": true, "image": true, "ci-receipt": false, "promote": false, "go-weights-alert": false, "ci-results": true},
		// A release still waits for the 2.22 lane, not for a second run of the default series.
		"push of a release tag that reuses main's run": {"test": false, "skills": false, "test-ansible-22": true, "go-test-results-ansible-22": true, "image": true, "ci-receipt": false, "promote": false, "go-weights-alert": false, "ci-results": true},
		// The nightly run validates and runs the lane; it publishes nothing.
		// promote requires image's success; the simulation reads image as skipped here, not as a success.
		// The nightly run builds no image, so image is skipped and the alert (which needs it only to sit below it) still runs.
		"nightly run on main": {"test": true, "go-test-results": true, "test-ansible-22": true, "go-test-results-ansible-22": true, "image": false, "ci-receipt": false, "promote": false, "go-weights-alert": true, "ci-results": true},
		"workflow_dispatch":   {"test-ansible-22": true, "image": true, "ci-receipt": false, "promote": false, "go-weights-alert": false, "ci-results": true},
	}
	for _, sc := range ciSkipScenarios() {
		w, ok := cases[sc.name]
		if !ok {
			continue
		}
		out, err := ciSimulateSkips(ci, sc)
		if err != nil {
			t.Fatal(err)
		}
		for job, ran := range w {
			if out[job].Ran != ran {
				t.Errorf("%s: job %s ran=%v, want %v", sc.name, job, out[job].Ran, ran)
			}
		}
	}
}

// The check fires on the shape that broke ci-receipt and not on the shapes that
// are right (AGENTS.md section 5.12).
func TestCISkippedAncestorsCheckCatchesDrift(t *testing.T) {
	ci := readCIYAML(t)

	// The state of the branch before the fix: ci-receipt's `if` without a
	// status function.
	const fixed = `    if: >-
      !failure() && !cancelled() &&
      needs.image.result == 'success' &&
      github.event_name == 'pull_request' &&
      github.event.pull_request.head.repo.full_name == github.repository &&
      needs.changes.outputs.profile == 'full' &&
      needs.changes.outputs.evidence_only != 'true'
`
	const broken = "    if: github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && needs.changes.outputs.profile == 'full' && needs.changes.outputs.evidence_only != 'true'\n"
	if !strings.Contains(ci, fixed) {
		t.Fatal("ci.yml no longer contains ci-receipt's `if`; update this test")
	}

	const head = "jobs:\n  changes:\n    runs-on: ubuntu-latest\n  lane:\n    needs: changes\n    if: github.event_name != 'pull_request'\n    runs-on: ubuntu-latest\n"
	synth := func(rest string) string { return head + rest }
	const healed = "  mid:\n    needs: [changes, lane]\n    if: '!failure() && !cancelled()'\n    runs-on: ubuntu-latest\n"

	cases := []struct{ name, ci, want string }{
		{"current ci.yml", ci, ""},
		{"ci-receipt without a status function", strings.Replace(ci, fixed, broken, 1), "on pull_request from this repository, job ci-receipt is enabled but would be skipped because go-test-results-ansible-22, test-ansible-22 are skipped"},
		// promote as it was before the 2.22 lane left the push to main: GitHub would skip it with the lane.
		{"promote without a status function", strings.Replace(ci, "    if: >-\n      !failure() && !cancelled() && needs.image.result == 'success' &&\n      github.repository == 'kjelly/pilot' && github.ref == 'refs/heads/main'\n", "    if: github.repository == 'kjelly/pilot' && github.ref == 'refs/heads/main'\n", 1), "on push to main, job promote is enabled but would be skipped because go-test-results-ansible-22, test-ansible-22 are skipped"},
		// The alert opts out of the implicit success(): without always() it is skipped with the image that stale weights skip,
		// on exactly the run it exists for (the push to main whose go-test-results failed, and the nightly run, which builds no image).
		{"the alert without always()", strings.Replace(ci, "      always() && (github.event_name == 'push' || github.event_name == 'schedule') &&\n", "      (github.event_name == 'push' || github.event_name == 'schedule') &&\n", 1), "job go-weights-alert is enabled but would be skipped because"},
		{"a job below a healed job that has no status function", synth(healed + "  tail:\n    needs: mid\n    runs-on: ubuntu-latest\n"), "on pull_request from this repository, job tail is enabled but would be skipped because lane is skipped"},
		{"the same job on events that run the lane is fine", synth(healed + "  tail:\n    needs: mid\n    if: github.event_name == 'push'\n    runs-on: ubuntu-latest\n"), ""},
		{"a job below a healed job with its own status function", synth(healed + "  tail:\n    needs: mid\n    if: '!failure() && !cancelled() && needs.mid.result == ''success'''\n    runs-on: ubuntu-latest\n"), ""},
		{"always() counts", synth(healed + "  tail:\n    needs: mid\n    if: always()\n    runs-on: ubuntu-latest\n"), ""},
		{"success() does not count", synth(healed + "  tail:\n    needs: mid\n    if: success()\n    runs-on: ubuntu-latest\n"), "job tail is enabled but would be skipped"},
		{"a job skipped with its ancestor by the same condition", synth("  gate:\n    needs: lane\n    if: github.event_name != 'pull_request'\n    runs-on: ubuntu-latest\n"), ""},
		{"a job that is skipped with its ancestor because nothing healed the chain", synth("  gate:\n    needs: lane\n    runs-on: ubuntu-latest\n"), "job gate is enabled but would be skipped because lane is skipped"},
		{"a chain with nothing skippable", "jobs:\n  a:\n    runs-on: ubuntu-latest\n  b:\n    needs: a\n    runs-on: ubuntu-latest\n", ""},
		{"a context that is not modelled", synth("  gate:\n    needs: lane\n    if: github.actor == 'x'\n    runs-on: ubuntu-latest\n"), `context "github.actor" is not modelled`},
		{"an unknown needs name", synth("  gate:\n    needs: nope\n    runs-on: ubuntu-latest\n"), `needs unknown job "nope"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := checkCISkippedAncestors(tc.ci)
			if tc.want == "" && got != "" {
				t.Fatalf("want no error, got %q", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Fatalf("want error containing %q, got %q", tc.want, got)
			}
		})
	}
}

// ciEvalIf is the oracle of the check above, so it gets its own cases.
func TestCIEvalIfModel(t *testing.T) {
	ctx := ciSkipScenarios()[0].ctx
	for _, tc := range []struct {
		expr string
		want bool
	}{
		{"github.event_name == 'pull_request'", true},
		{"github.event_name != 'pull_request'", false},
		{"!failure() && !cancelled()", true},
		{"failure()", false},
		{"always()", true},
		{"github.event_name == 'push' || github.event_name == 'pull_request'", true},
		{"(github.event_name == 'pull_request' || false) && !(github.event_name == 'pull_request')", false},
		{"needs.image.result == 'success' && github.event_name == 'pull_request'", true},
		{"github.event_name == 'it''s'", false},
		{"github.repository == 'kjelly/pilot' && github.ref == 'refs/heads/main'", false},
	} {
		got, err := ciEvalIf(tc.expr, ctx)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v; want %v", tc.expr, got, err, tc.want)
		}
	}
	for _, bad := range []string{"hashFiles('x')", "github.nope == 'x'", "a &&", "(github.event_name == 'x'"} {
		if _, err := ciEvalIf(bad, ctx); err == nil {
			t.Errorf("%s: want an error", bad)
		}
	}
}
