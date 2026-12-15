package cmd

// The CI lanes of the supported ansible-core series (kjelly/pilot#455).
//
// internal/ansible.SupportedSeries is the single source of the series pilot supports. The default
// series is the one the delivery image pins, and job `test` runs the Go test matrix on it. Every
// other supported series needs a lane: a CI job that runs the same matrix on that series, with its
// own shard evidence and its own result gate. Without the lane a series is "supported" by a
// sentence in a list: 2.22 prints a placeholder for every vault value in what Ansible displays
// and a reader that does not refuse it only shows up in a run on that series. The pin checks
// (ansible_core_pin_consistency_test.go) hold each job to its series; these hold the lane itself:
// it exists, it runs the generated matrix on the nightly run, a manual run and a release tag, its evidence cannot
// be mistaken for `test`'s and a gate verifies exactly that evidence.

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// ansibleDefaultSeriesTestJob is the CI job that runs the Go test matrix on the default series.
const ansibleDefaultSeriesTestJob = "test"

type ansibleLaneStep struct {
	Name            string            `yaml:"name"`
	Run             string            `yaml:"run"`
	Uses            string            `yaml:"uses"`
	If              string            `yaml:"if"`
	Env             map[string]string `yaml:"env"`
	With            map[string]any    `yaml:"with"`
	ContinueOnError any               `yaml:"continue-on-error"`
}

type ansibleLaneJob struct {
	If              string `yaml:"if"`
	Needs           any    `yaml:"needs"`
	ContinueOnError any    `yaml:"continue-on-error"`
	Strategy        struct {
		Matrix yaml.Node `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []ansibleLaneStep `yaml:"steps"`
}

func (j ansibleLaneJob) step(name string) (ansibleLaneStep, bool) {
	for _, s := range j.Steps {
		if s.Name == name {
			return s, true
		}
	}
	return ansibleLaneStep{}, false
}

// laneArtifactMiddle matches what a lane puts between the artifact base and the attempt of its
// upload name: a word that does not start with a digit, so that the name can never be read as one
// of job `test`'s shard artifacts (scripts/ci-go-test-shards.py reads go-shard-<attempt>-<shard>).
var laneArtifactMiddle = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

var laneArtifactPrefixRE = regexp.MustCompile(`--artifact-prefix "([^"]*)"`)

const (
	laneGoTestStep   = "go test"
	laneUploadStep   = "Upload Go shard evidence"
	laneAttemptShard = "${{ github.run_attempt }}-${{ matrix.shard }}"
)

func ansibleLaneNeeds(needs any) []string {
	switch v := needs.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, n := range v {
			if s, ok := n.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// checkAnsibleSeriesLanes: every supported series other than the default has exactly one lane job
// in the policy, every declared lane is for such a series and exists, and each lane
//   - runs under the lane condition (ciAnsible22Guard) and the same generated matrix as job `test`, and runs
//     `make test-race` with the shard evidence environment,
//   - uploads its shard evidence under a name of its own (artifactBase + <word> + "-" + attempt +
//     "-" + shard, the word not starting with a digit), and
//   - has exactly one result job (it needs the lane and runs verify-run) that downloads exactly
//     those artifacts and verifies them with that name as the artifact prefix, under the same `if:`.
func checkAnsibleSeriesLanes(ciYAML, artifactBase string, policy ansibleSeriesPolicy) error {
	var wf struct {
		Jobs map[string]ansibleLaneJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &wf); err != nil {
		return fmt.Errorf("parse CI workflow: %w", err)
	}
	if err := policy.problem(); err != nil {
		return err
	}
	base, ok := wf.Jobs[ansibleDefaultSeriesTestJob]
	if !ok {
		return fmt.Errorf("ci.yml has no job %q: the lanes are held to it", ansibleDefaultSeriesTestJob)
	}
	for _, name := range slices.Sorted(maps.Keys(policy.Lanes)) {
		series := policy.Lanes[name]
		lane, ok := wf.Jobs[name]
		if !ok {
			return fmt.Errorf("ansibleSeriesLaneJobs declares %s the lane of series %s, but ci.yml has no such job", name, series)
		}
		// Job `test` runs on every full validation that does not reuse a run of the same tree; a lane runs on
		// the nightly run, a manual run and a release tag (a tag that reuses main's run of its commit included).
		if base.If != ciTestsRunGuard {
			return fmt.Errorf("job %s runs under `if: %s`, want `if: %s`", ansibleDefaultSeriesTestJob, base.If, ciTestsRunGuard)
		}
		if lane.If != ciAnsible22Guard {
			return fmt.Errorf("lane %s runs under `if: %s`, want `if: %s`: a lane runs on the nightly run, a manual run and a release tag", name, lane.If, ciAnsible22Guard)
		}
		if lane.Strategy.Matrix.Kind != yaml.ScalarNode || !strings.Contains(lane.Strategy.Matrix.Value, "go_test_matrix") || lane.Strategy.Matrix.Value != base.Strategy.Matrix.Value {
			return fmt.Errorf("lane %s does not run the generated Go test matrix job %s runs (strategy.matrix %q): every shard has to run on the series", name, ansibleDefaultSeriesTestJob, lane.Strategy.Matrix.Value)
		}
		if !ansibleToolchainPlainFalse(*laneYAMLNode(lane.ContinueOnError)) {
			return fmt.Errorf("lane %s sets continue-on-error: its failure must fail the workflow", name)
		}
		test, ok := lane.step(laneGoTestStep)
		if !ok || strings.TrimSpace(test.Run) != "make test-race" || test.Env["GO_TEST_JSON"] != "1" ||
			test.Env["PILOT_TEST_SHARD"] != "${{ matrix.group }}" || test.Env["CI_SHARD_INDEX"] != "${{ matrix.index }}" ||
			!strings.Contains(test.Env["GO_TEST_REPORT_DIR"], "${{ matrix.shard }}") {
			return fmt.Errorf("lane %s: the %q step must run `make test-race` with the shard evidence environment (GO_TEST_JSON, PILOT_TEST_SHARD, CI_SHARD_INDEX, GO_TEST_REPORT_DIR with the shard) as job %s does", name, laneGoTestStep, ansibleDefaultSeriesTestJob)
		}
		if !ansibleToolchainPlainFalse(*laneYAMLNode(test.ContinueOnError)) {
			return fmt.Errorf("lane %s: the %q step must not set continue-on-error", name, laneGoTestStep)
		}
		reportDir := test.Env["GO_TEST_REPORT_DIR"]
		upload, ok := lane.step(laneUploadStep)
		if !ok || !strings.HasPrefix(upload.Uses, "actions/upload-artifact@") || upload.If != "always()" {
			return fmt.Errorf("lane %s: the %q step must upload with actions/upload-artifact and `if: always()`, as job %s does", name, laneUploadStep, ansibleDefaultSeriesTestJob)
		}
		uploadName, _ := upload.With["name"].(string)
		middle, ok := strings.CutSuffix(strings.TrimPrefix(uploadName, artifactBase), "-"+laneAttemptShard)
		if !strings.HasPrefix(uploadName, artifactBase) || !ok || !laneArtifactMiddle.MatchString(middle) {
			return fmt.Errorf("lane %s uploads %q, want %s<word>-%s with a word that does not start with a digit: the name must not be readable as one of job %s's shard artifacts (%s<attempt>-<shard>)", name, uploadName, artifactBase, laneAttemptShard, ansibleDefaultSeriesTestJob, artifactBase)
		}
		if path, _ := upload.With["path"].(string); path != reportDir+"/" {
			return fmt.Errorf("lane %s uploads %q, but its go test step writes the evidence to %q", name, path, reportDir)
		}
		prefix := artifactBase + middle + "-"
		var results []string
		for other, job := range wf.Jobs {
			if other != name && slices.Contains(ansibleLaneNeeds(job.Needs), name) {
				for _, s := range job.Steps {
					if strings.Contains(s.Run, "verify-run") {
						results = append(results, other)
						break
					}
				}
			}
		}
		if len(results) != 1 {
			return fmt.Errorf("lane %s has %d result jobs %v (a job that needs it and runs verify-run), want exactly 1: without one nothing checks that every shard of the lane ran", name, len(results), results)
		}
		result := wf.Jobs[results[0]]
		if result.If != lane.If || !slices.Contains(ansibleLaneNeeds(result.Needs), "changes") {
			return fmt.Errorf("result job %s of lane %s must need changes and run under the lane's `if: %s`", results[0], name, lane.If)
		}
		if !ansibleToolchainPlainFalse(*laneYAMLNode(result.ContinueOnError)) {
			return fmt.Errorf("result job %s sets continue-on-error: its failure must fail the workflow", results[0])
		}
		downloads, verifies := 0, 0
		for _, s := range result.Steps {
			switch {
			case strings.HasPrefix(s.Uses, "actions/download-artifact@"):
				downloads++
				if want := prefix + "${{ github.run_attempt }}-*"; s.With["pattern"] != want {
					return fmt.Errorf("result job %s downloads %q, want the lane's artifacts of this attempt only: %q", results[0], s.With["pattern"], want)
				}
			case strings.Contains(s.Run, "verify-run"):
				verifies++
				m := laneArtifactPrefixRE.FindStringSubmatch(s.Run)
				if want := prefix + "${GITHUB_RUN_ATTEMPT}-"; m == nil || m[1] != want {
					return fmt.Errorf("result job %s runs verify-run with the artifact prefix %q, want %q (the lane's upload name): it would not find the lane's artifacts, or verify another lane's", results[0], laneAnyPrefix(m), want)
				}
				if s.If != "" {
					return fmt.Errorf("result job %s: the verify-run step has `if: %s`; it must always run", results[0], s.If)
				}
			}
		}
		if downloads != 1 || verifies != 1 {
			return fmt.Errorf("result job %s has %d download-artifact steps and %d verify-run steps, want 1 and 1", results[0], downloads, verifies)
		}
	}
	return nil
}

func laneAnyPrefix(m []string) string {
	if m == nil {
		return "(none)"
	}
	return m[1]
}

// laneYAMLNode turns a decoded `continue-on-error` value into the node form
// ansibleToolchainPlainFalse reads: absent, or a scalar of its own tag.
func laneYAMLNode(v any) *yaml.Node {
	switch x := v.(type) {
	case nil:
		return &yaml.Node{}
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: fmt.Sprint(x)}
	default:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fmt.Sprint(x)}
	}
}

func TestAnsibleSeriesLanes(t *testing.T) {
	policy := realAnsibleSeriesPolicy()
	if err := checkAnsibleSeriesLanes(readCIYAML(t), goShardArtifactBase(t), policy); err != nil {
		t.Fatal(err)
	}
	if len(policy.Lanes) == 0 {
		t.Fatal("no lane is declared: the supported series other than the default are not run")
	}
}

// checkAnsibleSeriesPolicy runs every check that ties ci.yml to the supported series: the pins
// (the image's, each job's), the lanes, and the assertion step of every job that installs a pin.
func checkAnsibleSeriesPolicy(t *testing.T, ci, image, makefile, artifactBase string, policy ansibleSeriesPolicy) error {
	t.Helper()
	if err := checkAnsibleCorePinsFor(image, ci, policy); err != nil {
		return err
	}
	if err := checkAnsibleSeriesLanes(ci, artifactBase, policy); err != nil {
		return err
	}
	return checkAnsibleToolchainAssertionRejectsOtherSeries(t, ci, makefile)
}

// TestAnsibleSeriesPolicyGuardCatchesDrift is the negative control of the series checks: each case
// breaks exactly one thing of the real ci.yml, the real image or the policy and names what it
// expects the checks to say. The real workflow and the policy with the lane declared must pass.
func TestAnsibleSeriesPolicyGuardCatchesDrift(t *testing.T) {
	in := readAnsibleToolchainInputs(t)
	base := goShardArtifactBase(t)
	const lane, laneResults = "test-ansible-22", "go-test-results-ansible-22"
	real := realAnsibleSeriesPolicy()
	withPolicy := func(mutate func(p *ansibleSeriesPolicy)) ansibleSeriesPolicy {
		p := ansibleSeriesPolicy{Default: real.Default, Supported: slices.Clone(real.Supported), Lanes: maps.Clone(real.Lanes)}
		mutate(&p)
		return p
	}
	inJob := func(job string, mutate func(region string) string) string {
		return mutateRealJob(t, in.ci, job, mutate)
	}
	replaceIn := func(job, old, replacement string) string {
		return inJob(job, func(r string) string { return mustReplaceOnce(t, r, old, replacement) })
	}
	const generatedMatrix = "matrix: ${{ fromJSON(needs.changes.outputs.go_test_matrix) }}"
	const assertCase = `*"[core 2.22."*) ;;`

	for _, tc := range []struct {
		name   string
		ci     string
		image  string // in.image when empty
		policy ansibleSeriesPolicy
		want   string // "" = every check passes
	}{
		{name: "the real workflow, image and policy", ci: in.ci, policy: real},

		// A supported series has a lane.
		{name: "a series is supported and has no lane", ci: in.ci, policy: withPolicy(func(p *ansibleSeriesPolicy) { p.Supported = append(p.Supported, "2.25") }),
			want: "series 2.25 is supported (internal/ansible.SupportedSeries) but no CI job is its lane"},
		{name: "two jobs are the lane of one series", ci: in.ci, policy: withPolicy(func(p *ansibleSeriesPolicy) { p.Lanes["test"] = "2.22" }),
			want: "series 2.22 has 2 lanes"},
		{name: "the lane job is gone", ci: inJob(lane, func(string) string { return "" }), policy: real,
			want: "declares test-ansible-22 the lane of series 2.22, but ci.yml has no such job"},
		{name: "a lane is declared for the default series", ci: in.ci, policy: withPolicy(func(p *ansibleSeriesPolicy) { p.Lanes[lane] = "2.19" }),
			want: "not a supported series other than the default"},
		{name: "a lane is declared for a series that is not supported", ci: in.ci, policy: withPolicy(func(p *ansibleSeriesPolicy) { p.Lanes[lane] = "2.21" }),
			want: "not a supported series other than the default"},

		// Pins.
		{name: "the image moves to the lane's series", ci: in.ci, image: mustReplaceOnce(t, in.image, "ansible-core==2.19.*", "ansible-core==2.22.*"), policy: real,
			want: "images/Dockerfile.pilot-cli pins ansible-core series 2.22, but internal/ansible.DefaultSeries is 2.19"},
		{name: "the lane pins the default series", ci: replaceIn(lane, "ansible-core==2.22.*", "ansible-core==2.19.*"), policy: real,
			want: `CI job test-ansible-22: ansible-core pin "==2.19.*" differs from "==2.22.*", the pin of the series it is the lane of`},
		{name: "the lane pins a series that is not supported", ci: replaceIn(lane, "ansible-core==2.22.*", "ansible-core==2.21.*"), policy: real,
			want: `CI job test-ansible-22: ansible-core pin "==2.21.*" differs from "==2.22.*"`},
		{name: "the lane pins a release, not a series", ci: replaceIn(lane, "ansible-core==2.22.*", "ansible-core==2.22.0"), policy: real,
			want: `CI job test-ansible-22: ansible-core pin "==2.22.0" differs from "==2.22.*"`},
		{name: "the lane's install is unpinned", ci: replaceIn(lane, `"ansible-core==2.22.*"`, "ansible-core"), policy: real,
			want: `CI job test-ansible-22: ansible-core pin "" differs from "==2.22.*"`},
		{name: "a job that is not the lane pins the lane's series", ci: replaceIn("playbook-lint", "ansible-core==2.19.*", "ansible-core==2.22.*"), policy: real,
			want: `CI job playbook-lint: ansible-core pin "==2.22.*" is the supported series 2.22, but playbook-lint is not its lane`},
		{name: "the default test job moves to the lane's series", ci: replaceIn("test", "ansible-core==2.19.*", "ansible-core==2.22.*"), policy: real,
			want: `CI job test: ansible-core pin "==2.22.*" is the supported series 2.22, but test is not its lane`},

		// The assertion step of the lane.
		{name: "the lane's assertion accepts the default series too", ci: replaceIn(lane, assertCase, `*"[core 2.22."*|*"[core 2.19."*) ;;`), policy: real,
			want: "the assertion step accepted a toolchain whose ansible is 2.19.15, outside the job's pinned series 2.22."},
		{name: "the lane's assertion asserts the default series", ci: replaceIn(lane, assertCase, `*"[core 2.19."*) ;;`), policy: real,
			want: "the assertion step rejected a toolchain whose tools are all at 2.22.15, which is on the job's pinned series 2.22."},
		{name: "the default job's assertion accepts the lane's series", ci: replaceIn("test", `*"[core 2.19."*) ;;`, `*"[core 2.19."*|*"[core 2.22."*) ;;`), policy: real,
			want: "the assertion step accepted a toolchain whose ansible is 2.22.0, outside the job's pinned series 2.19."},

		// The lane runs the whole matrix.
		{name: "the lane runs a matrix of its own", ci: replaceIn(lane, generatedMatrix, "matrix:\n        group: [spec]"), policy: real,
			want: "lane test-ansible-22 does not run the generated Go test matrix"},
		{name: "the lane runs under another condition", ci: replaceIn(lane, "    if: "+ciAnsible22Guard+"\n", "    if: github.event_name == 'push'\n"), policy: real,
			want: "lane test-ansible-22 runs under `if: github.event_name == 'push'`"},
		{name: "the lane skips a release tag that reuses main", ci: replaceIn(lane, "    if: "+ciAnsible22Guard+"\n", "    if: "+ciAnsible22Guard+" && needs.changes.outputs.tests_reused != 'true'\n"), policy: real,
			want: "lane test-ansible-22 runs under"},
		{name: "job test keeps running on a reused push", ci: replaceIn("test", "    if: "+ciTestsRunGuard+"\n", "    if: "+ciFullGuard+"\n"), policy: real,
			want: "job test runs under"},
		{name: "the lane's go test step is not the shard run", ci: replaceIn(lane, "        run: make test-race\n", "        run: go test ./...\n"), policy: real,
			want: `the "go test" step must run ` + "`make test-race`"},
		{name: "the lane's go test step lost the shard environment", ci: replaceIn(lane, "          CI_SHARD_INDEX: ${{ matrix.index }}\n", ""), policy: real,
			want: `the "go test" step must run ` + "`make test-race`"},
		{name: "the lane's go test failure is ignored", ci: replaceIn(lane, "        run: make test-race\n", "        run: make test-race\n        continue-on-error: true\n"), policy: real,
			want: `the "go test" step must not set continue-on-error`},
		{name: "the lane's job failure is ignored", ci: replaceIn(lane, "    timeout-minutes: 60\n", "    timeout-minutes: 60\n    continue-on-error: true\n"), policy: real,
			want: "lane test-ansible-22 sets continue-on-error"},

		// The lane's evidence cannot be mistaken for job `test`'s.
		{name: "the lane uploads under job test's name", ci: replaceIn(lane, "name: go-shard-ansible-22-${{ github.run_attempt }}-${{ matrix.shard }}", "name: go-shard-${{ github.run_attempt }}-${{ matrix.shard }}"), policy: real,
			want: "the name must not be readable as one of job test's shard artifacts"},
		{name: "the lane's word starts with a digit", ci: replaceIn(lane, "name: go-shard-ansible-22-${{ github.run_attempt }}-${{ matrix.shard }}", "name: go-shard-22-${{ github.run_attempt }}-${{ matrix.shard }}"), policy: real,
			want: "with a word that does not start with a digit"},
		{name: "the lane uploads a directory its test does not write", ci: replaceIn(lane, "path: .verification/go-shard-ansible-22-${{ matrix.shard }}/", "path: .verification/go-shard-${{ matrix.shard }}/"), policy: real,
			want: "but its go test step writes the evidence to"},
		{name: "the lane does not upload when the tests fail", ci: replaceIn(lane, "        if: always()\n        uses: actions/upload-artifact@v4", "        uses: actions/upload-artifact@v4"), policy: real,
			want: `the "Upload Go shard evidence" step must upload`},

		// The gate of the lane verifies the lane's evidence.
		{name: "the lane has no result job", ci: inJob(laneResults, func(string) string { return "" }), policy: real,
			want: "lane test-ansible-22 has 0 result jobs"},
		{name: "the result job verifies another prefix", ci: replaceIn(laneResults, `--artifact-prefix "go-shard-ansible-22-${GITHUB_RUN_ATTEMPT}-"`, `--artifact-prefix "go-shard-${GITHUB_RUN_ATTEMPT}-"`), policy: real,
			want: `runs verify-run with the artifact prefix "go-shard-${GITHUB_RUN_ATTEMPT}-", want "go-shard-ansible-22-${GITHUB_RUN_ATTEMPT}-"`},
		{name: "the result job has no prefix", ci: replaceIn(laneResults, ` --artifact-prefix "go-shard-ansible-22-${GITHUB_RUN_ATTEMPT}-"`, ""), policy: real,
			want: `runs verify-run with the artifact prefix "(none)"`},
		{name: "the result job downloads every attempt", ci: replaceIn(laneResults, "pattern: go-shard-ansible-22-${{ github.run_attempt }}-*", "pattern: go-shard-ansible-22-*"), policy: real,
			want: "want the lane's artifacts of this attempt only"},
		{name: "the result job downloads job test's artifacts", ci: replaceIn(laneResults, "pattern: go-shard-ansible-22-${{ github.run_attempt }}-*", "pattern: go-shard-${{ github.run_attempt }}-*"), policy: real,
			want: "want the lane's artifacts of this attempt only"},
		{name: "the result job does not wait for the lane", ci: replaceIn(laneResults, "needs: [changes, test-ansible-22]", "needs: [changes]"), policy: real,
			want: "lane test-ansible-22 has 0 result jobs"},
		{name: "the result job does not wait for changes", ci: replaceIn(laneResults, "needs: [changes, test-ansible-22]", "needs: [test-ansible-22]"), policy: real,
			want: "must need changes and run under the lane's"},
		{name: "the result job's verify step is conditional", ci: replaceIn(laneResults, "      - name: Verify actual Go execution (ansible-core 2.22)\n", "      - name: Verify actual Go execution (ansible-core 2.22)\n        if: always()\n"), policy: real,
			want: "the verify-run step has `if: always()`"},
		{name: "the result job's failure is ignored", ci: replaceIn(laneResults, "    timeout-minutes: 15\n", "    timeout-minutes: 15\n    continue-on-error: true\n"), policy: real,
			want: "result job go-test-results-ansible-22 sets continue-on-error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := in.image
			if tc.image != "" {
				image = tc.image
			}
			err := checkAnsibleSeriesPolicy(t, tc.ci, image, in.makefile, base, tc.policy)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("want every check to pass, got: %v", err)
			case tc.want != "" && err == nil:
				t.Fatalf("want an error containing %q, every check passed", tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Fatalf("want an error containing %q, got: %v", tc.want, err)
			}
		})
	}
}
