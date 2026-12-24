// ci_needs_test.go covers the order of CI's jobs (.github/workflows/ci.yml).
//
// The image job publishes ghcr.io/kjelly/pilot-cli:sha-<short> on a main
// push, and the promote job moves :latest to it. Neither may happen while
// any validation job — Go tests, playbook lint, the root-only ownership
// tests, lint — is red or still running, so every one of them must be an
// ancestor of image. The image job's needs list was written by hand when the
// jobs were few; the root-tests job (PR #148) was added without it, and a
// push to main could then publish an image and move :latest while root-tests
// failed. A job added later would drift the same way.
package cmd

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The job conditions of ci.yml, written once for every test that reads them.
const (
	// ciFullGuard: the full profile, and no reuse of a validation of the same inputs (evidence_only).
	ciFullGuard = "needs.changes.outputs.profile == 'full' && needs.changes.outputs.evidence_only != 'true'"
	// ciTestsRunGuard: the repository validation jobs, which a push that reuses the pull request run of
	// the identical tree also skips (scripts/ci-validation-reuse.py, tests_reused).
	ciTestsRunGuard = ciFullGuard + " && needs.changes.outputs.tests_reused != 'true'"
	// ciSkillsGuard: the skills job runs for every profile, except such a push.
	ciSkillsGuard = "needs.changes.outputs.tests_reused != 'true'"
	// ciAnsible22Events: the runs on which the ansible-core 2.22 lane runs: the nightly run, a manual run
	// and a release tag, never a pull request or a push to main.
	ciAnsible22Events = "(github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' || (github.event_name == 'push' && github.ref_type == 'tag'))"
	// ciAnsible22Guard: the lane's condition. It does not read tests_reused: a release tag that reuses main's
	// run of its commit still runs the lane.
	ciAnsible22Guard = ciAnsible22Events + " && " + ciFullGuard
	// ciPromoteGuard: promote moves :latest only on main of kjelly/pilot after this run's image succeeded. The
	// status functions keep it from being skipped with the 2.22 lane, which a push to main does not run.
	ciPromoteGuard = "!failure() && !cancelled() && needs.image.result == 'success' && github.repository == 'kjelly/pilot' && github.ref == 'refs/heads/main'"
)

type ciNeedsWorkflow struct {
	Jobs map[string]struct {
		Needs           any
		If              string `yaml:"if"`
		ContinueOnError any    `yaml:"continue-on-error"`
	}
}

// ciNeedsList is a job's needs as a list: GitHub accepts a string or a list.
func ciNeedsList(needs any) []string {
	switch v := needs.(type) {
	case nil:
		return nil
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, n := range v {
			out = append(out, fmt.Sprint(n))
		}
		return out
	}
	return []string{fmt.Sprint(needs)}
}

// checkCIImageNeeds reports why a push to main can publish the image or move
// :latest before every validation job has passed, or "" when it cannot. The
// jobs are found by role, not by name: promote is the job that moves :latest
// (latestWriters), image the job it needs that builds the image
// (docker/build-push-action), and validation jobs are all the others — except
// those that run after image, which cannot be its dependencies.
func checkCIImageNeeds(ciYAML string) string {
	var wf ciImageWorkflow
	var nw ciNeedsWorkflow
	if err := yaml.Unmarshal([]byte(ciYAML), &wf); err != nil {
		return "parse ci.yml: " + err.Error()
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &nw); err != nil {
		return "parse ci.yml: " + err.Error()
	}
	writers, _ := latestWriters(wf)
	if len(writers) != 1 {
		return fmt.Sprintf("steps that move :latest: %v, want exactly 1", writers)
	}
	promote, _, _ := strings.Cut(writers[0], "/")

	// ancestors is every job name reachable through needs from job, job
	// excluded; an unknown name is an error, not a skipped edge.
	var unknown string
	ancestors := func(job string) map[string]bool {
		seen := map[string]bool{}
		var walk func(string)
		walk = func(j string) {
			for _, n := range ciNeedsList(nw.Jobs[j].Needs) {
				if _, ok := nw.Jobs[n]; !ok {
					unknown = fmt.Sprintf("job %s needs unknown job %q", j, n)
					continue
				}
				if !seen[n] {
					seen[n] = true
					walk(n)
				}
			}
		}
		walk(job)
		return seen
	}

	var builders []string
	promoteDeps := ancestors(promote)
	for name := range promoteDeps {
		for _, st := range wf.Jobs[name].Steps {
			if strings.HasPrefix(st.Uses, "docker/build-push-action@") {
				builders = append(builders, name)
				break
			}
		}
	}
	if unknown != "" {
		return unknown
	}
	if len(builders) != 1 {
		return fmt.Sprintf("job %s moves :latest but needs %v, which build the image: want exactly 1 (a docker/build-push-action job)", promote, builders)
	}
	image := builders[0]
	imageDeps := ancestors(image)
	if unknown != "" {
		return unknown
	}
	wantImageIf := "!failure() && !cancelled() && " + ciFullGuard +
		" && github.event_name != 'schedule'" +
		" && needs.changes.result == 'success'" +
		" && (needs.changes.outputs.tests_reused == 'true' || (needs.test.result == 'success'" +
		" && needs.go-test-results.result == 'success'" +
		" && needs.playbook-lint.result == 'success'" +
		" && needs.root-tests.result == 'success'" +
		" && needs.thanos-retention.result == 'success'" +
		" && needs.lint.result == 'success'" +
		" && needs.pilot-mcp-cross.result == 'success'" +
		" && needs.mcp-remote.result == 'success'" +
		" && needs.skills.result == 'success'))" +
		" && (!" + ciAnsible22Events + " || (needs.test-ansible-22.result == 'success' && needs.go-test-results-ansible-22.result == 'success'))"
	gotImageIf := strings.Join(strings.Fields(nw.Jobs[image].If), " ")
	if gotImageIf != wantImageIf {
		return fmt.Sprintf("image must run only after successful full validation (got %q, want %q)", gotImageIf, wantImageIf)
	}
	ansible22Jobs := map[string]bool{
		"test-ansible-22": true, "go-test-results-ansible-22": true,
	}
	conditional := map[string]bool{
		"test": true, "go-test-results": true, "playbook-lint": true,
		"root-tests": true, "thanos-retention": true,
		"lint": true, "pilot-mcp-cross": true, "mcp-remote": true,
	}

	var names []string
	for name := range nw.Jobs {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if name == image || name == promote || ancestors(name)[image] || ancestors(name)[promote] {
			continue
		}
		job := nw.Jobs[name]
		switch {
		case !imageDeps[name]:
			return fmt.Sprintf("%s does not (transitively) need %s", image, name)
		case ansible22Jobs[name] && job.If != ciAnsible22Guard:
			return fmt.Sprintf("validation job %s has if: %q, want the ansible-core 2.22 lane guard %q", name, job.If, ciAnsible22Guard)
		case conditional[name] && job.If != ciTestsRunGuard:
			return fmt.Sprintf("validation job %s has if: %q, want the full validation guard", name, job.If)
		case name == "skills" && job.If != ciSkillsGuard:
			return fmt.Sprintf("validation job %s has if: %q, want %q: it runs for every profile except a push that reuses the identical tree", name, job.If, ciSkillsGuard)
		case job.If != "" && ((!conditional[name] && !ansible22Jobs[name] && name != "skills") || !slices.Contains(ciNeedsList(job.Needs), "changes")):
			return fmt.Sprintf("validation job %s has if: %q; when it is skipped, the jobs that need it are skipped too, and when it is not run a failure does not stop %s", name, job.If, image)
		case job.ContinueOnError != nil && fmt.Sprint(job.ContinueOnError) != "false":
			return fmt.Sprintf("validation job %s has continue-on-error: %v, so %s runs when it fails", name, job.ContinueOnError, image)
		}
	}
	if unknown != "" {
		return unknown
	}
	return ""
}

func TestCIImageWaitsForEveryValidationJob(t *testing.T) {
	if msg := checkCIImageNeeds(readCIYAML(t)); msg != "" {
		t.Fatal(msg)
	}
}

// Each way the image job's needs can drift fires, and the layouts that are
// right do not (AGENTS.md §5.12).
func TestCIImageNeedsCheckCatchesDrift(t *testing.T) {
	ci := readCIYAML(t)
	edit := func(old, new string) string {
		t.Helper()
		if !strings.Contains(ci, old) {
			t.Fatalf("ci.yml no longer contains %q; update this test", old)
		}
		return strings.Replace(ci, old, new, 1)
	}
	const imageNeeds = "    needs: [changes, test, go-test-results, test-ansible-22, go-test-results-ansible-22, playbook-lint, root-tests, thanos-retention, lint, pilot-mcp-cross, mcp-remote, skills]\n"
	cases := []struct{ name, ci, want string }{
		{"current", ci, ""},
		{"transitive path through another job", strings.Replace(edit(imageNeeds, "    needs: [changes, test, go-test-results, test-ansible-22, go-test-results-ansible-22, playbook-lint, thanos-retention, lint, pilot-mcp-cross, mcp-remote, skills]\n"), "  lint:\n    needs: changes\n", "  lint:\n    needs: [changes, root-tests]\n", 1), ""},
		{"image needs one job as a string", strings.Replace(edit(imageNeeds, "    needs: lint\n"), "  lint:\n    needs: changes\n", "  lint:\n    needs: [changes, test, go-test-results, test-ansible-22, go-test-results-ansible-22, playbook-lint, root-tests, thanos-retention, pilot-mcp-cross, mcp-remote, skills]\n", 1), ""},
		{"promote lists image", edit("    needs: image\n", "    needs: [image]\n"), ""},
		// The state of main after PR #148 added root-tests.
		{"root-tests missing", edit(imageNeeds, "    needs: [changes, test, go-test-results, test-ansible-22, go-test-results-ansible-22, playbook-lint, thanos-retention, lint, pilot-mcp-cross, mcp-remote]\n"), "image does not (transitively) need root-tests"},
		{"test direct edge omitted but result gate still waits", edit(imageNeeds, "    needs: [changes, go-test-results, test-ansible-22, go-test-results-ansible-22, playbook-lint, root-tests, thanos-retention, lint, pilot-mcp-cross, mcp-remote, skills]\n"), ""},
		{"result gate missing", edit(imageNeeds, "    needs: [changes, test, test-ansible-22, go-test-results-ansible-22, playbook-lint, root-tests, thanos-retention, lint, pilot-mcp-cross, mcp-remote]\n"), "image does not (transitively) need go-test-results"},
		// The 2.22 lane (kjelly/pilot#455): its shards and its result gate are validation jobs like the default series'.
		{"lane result gate missing", edit(imageNeeds, "    needs: [changes, test, go-test-results, test-ansible-22, playbook-lint, root-tests, thanos-retention, lint, pilot-mcp-cross, mcp-remote, skills]\n"), "image does not (transitively) need go-test-results-ansible-22"},
		{"lane direct edge omitted but its result gate still waits", edit(imageNeeds, "    needs: [changes, test, go-test-results, go-test-results-ansible-22, playbook-lint, root-tests, thanos-retention, lint, pilot-mcp-cross, mcp-remote, skills]\n"), ""},
		{"lane and its result gate omitted", edit(imageNeeds, "    needs: [changes, test, go-test-results, playbook-lint, root-tests, thanos-retention, lint, pilot-mcp-cross, mcp-remote, skills]\n"), "image does not (transitively) need go-test-results-ansible-22"},
		{"lane with a condition of its own", strings.Replace(ci, "  test-ansible-22:\n    name: Go test, ansible-core 2.22 (${{ matrix.shard }})\n    needs: changes\n    if: "+ciAnsible22Guard+"\n", "  test-ansible-22:\n    name: Go test, ansible-core 2.22 (${{ matrix.shard }})\n    needs: changes\n    if: github.event_name == 'push'\n", 1), "validation job test-ansible-22 has if:"},
		{"the alert not below the image", strings.Replace(ci, "    needs: [go-test-results, image]\n", "    needs: [go-test-results]\n", 1), "image does not (transitively) need go-weights-alert"},
		{"a new job omitted", ci + "\n  docs:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo docs\n", "image does not (transitively) need docs"},
		{"a new job after image is not a dependency", ci + "\n  notify:\n    needs: promote\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo notify\n", ""},
		{"promote does not need image", edit("    needs: image\n", "    needs: test\n"), "want exactly 1"},
		{"unknown needs name", edit(imageNeeds, "    needs: [changes, test, go-test-results, test-ansible-22, go-test-results-ansible-22, playbook-lint, root-tests, thanos-retention, lint, pilot-mcp-cross, mcp-remote, roots-tests]\n"), `unknown job "roots-tests"`},
		{"validation job with if", strings.Replace(ci, "  root-tests:\n    needs: changes\n    if: "+ciTestsRunGuard+"\n", "  root-tests:\n    needs: changes\n    if: github.event_name == 'push'\n", 1), "validation job root-tests has if:"},
		{"validation job that keeps running on a reused push", strings.Replace(ci, "  root-tests:\n    needs: changes\n    if: "+ciTestsRunGuard+"\n", "  root-tests:\n    needs: changes\n    if: "+ciFullGuard+"\n", 1), "validation job root-tests has if:"},
		{"lane skipped when a tag reuses main", strings.Replace(ci, "    if: "+ciAnsible22Guard+"\n", "    if: "+ciAnsible22Guard+" && needs.changes.outputs.tests_reused != 'true'\n", 1), "validation job test-ansible-22 has if:"},
		{"lane back on every push to main", strings.Replace(ci, "    if: "+ciAnsible22Guard+"\n", "    if: github.event_name != 'pull_request' && "+ciFullGuard+"\n", 1), "validation job test-ansible-22 has if:"},
		{"skills job with another condition", edit("    if: "+ciSkillsGuard+"\n", "    if: needs.changes.outputs.profile == 'full'\n"), "validation job skills has if:"},
		{"image built on the nightly run", edit("      github.event_name != 'schedule' &&\n", ""), "image must run only after successful full validation"},
		{"image built on a failed validation of an unreused push", edit("(needs.changes.outputs.tests_reused == 'true' || (needs.test.result", "(needs.changes.outputs.tests_reused != 'false' || (needs.test.result"), "image must run only after successful full validation"},
		{"image on a release tag without the lane", edit("|| github.event_name == 'workflow_dispatch' || (github.event_name == 'push' && github.ref_type == 'tag')) || (needs.test-ansible-22", "|| github.event_name == 'workflow_dispatch') || (needs.test-ansible-22"), "image must run only after successful full validation"},
		{"validation job continue-on-error", strings.Replace(ci, "  root-tests:\n", "  root-tests:\n    continue-on-error: true\n", 1), "validation job root-tests has continue-on-error"},
		{"continue-on-error false", strings.Replace(ci, "  root-tests:\n", "  root-tests:\n    continue-on-error: false\n", 1), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := checkCIImageNeeds(tc.ci)
			if tc.want == "" && got != "" {
				t.Fatalf("want no error, got %q", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Fatalf("want error containing %q, got %q", tc.want, got)
			}
		})
	}
}
