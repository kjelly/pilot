package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// The receipt and reuse jobs must observe the same frozen merge as validation.
// Default actions/checkout uses github.sha; explicit refs must preserve it.
func checkCIFrozenMergeCheckouts(ciYAML string) error {
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string
				With map[string]any
			}
		}
	}
	if err := yaml.Unmarshal([]byte(ciYAML), &wf); err != nil {
		return err
	}
	required := map[string]bool{"changes": false, "ci-receipt": false}
	for name, job := range wf.Jobs {
		for _, step := range job.Steps {
			if !strings.HasPrefix(step.Uses, "actions/checkout@") {
				continue
			}
			ref, explicit := step.With["ref"]
			if explicit && ref != "${{ github.sha }}" {
				return fmt.Errorf("%s checkout must use the frozen github.sha", name)
			}
			if _, needsHistory := required[name]; needsHistory {
				if !explicit || fmt.Sprint(step.With["fetch-depth"]) != "0" {
					return fmt.Errorf("%s checkout must explicitly pin github.sha and fetch full history", name)
				}
				required[name] = true
			}
		}
	}
	for _, name := range []string{"changes", "ci-receipt"} {
		if !required[name] {
			return fmt.Errorf("%s must check out the frozen merge", name)
		}
	}
	return nil
}

func TestCIFrozenMergeCheckouts(t *testing.T) {
	if err := checkCIFrozenMergeCheckouts(readCIYAML(t)); err != nil {
		t.Fatal(err)
	}
}

func TestCIFrozenMergeCheckoutCheckCatchesDrift(t *testing.T) {
	const checkout = "    steps:\n      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 0\n          ref: ${{ github.sha }}\n"
	for _, name := range []string{"changes", "ci-receipt"} {
		for _, mutation := range []struct{ name, body string }{
			{"raw head", strings.ReplaceAll(checkout, "${{ github.sha }}", "${{ github.event.pull_request.head.sha }}")},
			{"moving ref", strings.ReplaceAll(checkout, "${{ github.sha }}", "refs/pull/7/merge")},
			{"implicit ref", strings.ReplaceAll(checkout, "          ref: ${{ github.sha }}\n", "")},
			{"shallow", strings.ReplaceAll(checkout, "fetch-depth: 0", "fetch-depth: 1")},
			{"no checkout", "    steps: []\n"},
		} {
			t.Run(name+"/"+mutation.name, func(t *testing.T) {
				ci := "jobs:\n"
				for _, job := range []string{"changes", "ci-receipt"} {
					ci += "  " + job + ":\n"
					if job == name {
						ci += mutation.body
					} else {
						ci += checkout
					}
				}
				if err := checkCIFrozenMergeCheckouts(ci); err == nil || !strings.Contains(err.Error(), name) {
					t.Fatalf("got %v, want checkout rejection for %s", err, name)
				}
			})
		}
	}
}

func TestCIGoShardsCoverAllPackagesExactlyOnce(t *testing.T) {
	root := repoRootForTest(t)
	run := func(command string, args ...string) string {
		t.Helper()
		cmd := exec.Command(command, args...)
		cmd.Dir = root
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", command, args, err, out)
		}
		return string(out)
	}
	all := strings.Fields(run("go", "list", "-race", "./..."))
	var got []string
	for _, shard := range []string{"spec", "cmd", "rest"} {
		packages := strings.Fields(run("bash", "scripts/ci-go-test-packages.sh", shard))
		if len(packages) == 0 {
			t.Fatalf("empty shard %s", shard)
		}
		if shard != "rest" && len(packages) != 1 {
			t.Fatalf("%s: %v", shard, packages)
		}
		got = append(got, packages...)
	}
	slices.Sort(got)
	slices.Sort(all)
	if !slices.Equal(got, all) {
		t.Fatalf("shards %v != all packages %v", got, all)
	}
	var wf struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix      yaml.Node
				MaxParallel string `yaml:"max-parallel"`
			}
			Outputs map[string]string
			If      string
		}
	}
	if err := yaml.Unmarshal([]byte(readCIYAML(t)), &wf); err != nil {
		t.Fatal(err)
	}
	if wf.Jobs["test"].Strategy.Matrix.Value != "${{ fromJSON(needs.changes.outputs.go_test_matrix) }}" ||
		wf.Jobs["test"].Strategy.MaxParallel != "${{ fromJSON(needs.changes.outputs.go_test_max_parallel) }}" ||
		wf.Jobs["changes"].Outputs["go_test_matrix"] != "${{ steps.go_matrix.outputs.matrix }}" ||
		wf.Jobs["changes"].Outputs["go_test_max_parallel"] != "${{ steps.go_matrix.outputs.max_parallel }}" {
		t.Fatal("CI must consume the generated matrix and matching parallel limit")
	}
	var generated struct {
		Include []struct {
			Shard, Group string
			Index, Total int
		}
	}
	if err := json.Unmarshal([]byte(run("python3", "scripts/ci-go-test-shards.py", "matrix")), &generated); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	ids := map[string]bool{}
	for _, entry := range generated.Include {
		if ids[entry.Shard] || entry.Index != counts[entry.Group] || entry.Total < 1 {
			t.Fatalf("invalid matrix entry: %+v", entry)
		}
		counts[entry.Group]++
		ids[entry.Shard] = true
	}
	for _, entry := range generated.Include {
		if counts[entry.Group] != entry.Total {
			t.Fatalf("incomplete matrix group: %+v", entry)
		}
	}
	if len(counts) != 3 || counts["spec"] == 0 || counts["cmd"] == 0 || counts["rest"] != 1 {
		t.Fatalf("matrix lost a required group: %v", counts)
	}
	if wf.Jobs["test"].If != ciTestsRunGuard {
		t.Fatal("Go suite skip must depend only on evidence diff")
	}
}

func TestCIGoTestEnforcesContainerAndObserverTests(t *testing.T) {
	var wf struct {
		Jobs map[string]struct {
			Needs any
			If    string
			Steps []struct {
				Name string
				If   string
				Run  string
				Env  map[string]string
			}
		}
	}
	if err := yaml.Unmarshal([]byte(readCIYAML(t)), &wf); err != nil {
		t.Fatal(err)
	}
	job := wf.Jobs["test"]
	if job.If != ciTestsRunGuard || !slices.Contains(ciNeedsList(job.Needs), "changes") {
		t.Fatal("test job reuse must depend on candidate validation")
	}
	installedRequests, enforcedContainer, ranObserver := false, false, false
	for _, step := range job.Steps {
		if strings.Contains(step.Run, "pip install") && strings.Contains(step.Run, "requests") {
			installedRequests = true
		}
		if strings.TrimSpace(step.Run) == "make test-race" && step.Env["PILOT_REQUIRE_CONTAINER_TESTS"] == "1" {
			enforcedContainer = true
		}
		if strings.Contains(step.Run, "playbooks/check/files/test_identity_object_observer.py") && step.If == "matrix.group == 'rest'" {
			ranObserver = true
		}
	}
	if !installedRequests {
		t.Fatal("test job must install requests for container_host_alias/prometheus tests")
	}
	if !enforcedContainer {
		t.Fatal("test job must set PILOT_REQUIRE_CONTAINER_TESTS=1 on make test-race")
	}
	if !ranObserver {
		t.Fatal("test job must run test_identity_object_observer.py on matrix.group == 'rest'")
	}
	if !slices.Contains(ciNeedsList(wf.Jobs["image"].Needs), "go-test-results") {
		t.Fatal("image must wait for go-test-results")
	}
	if !slices.Contains(ciNeedsList(wf.Jobs["ci-receipt"].Needs), "image") {
		t.Fatal("receipt must wait for full image validation")
	}
}

// goShardArtifactBase reads ARTIFACT_BASE from scripts/ci-go-test-shards.py, the one
// place the artifact-name prefix is defined: the upload name, the download pattern and
// --artifact-prefix in ci.yml must all be written from it (AGENTS.md section 5.7).
func goShardArtifactBase(t *testing.T) string {
	t.Helper()
	const load = `import importlib.util, sys
spec = importlib.util.spec_from_file_location("go_shards", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
print(module.ARTIFACT_BASE)`
	// -B and PYTHONDONTWRITEBYTECODE: importing the script must not leave a __pycache__ in the checkout.
	reader := exec.Command("python3", "-B", "-c", load, filepath.Join(repoRootForTest(t), "scripts", "ci-go-test-shards.py"))
	reader.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	out, err := reader.Output()
	if err != nil {
		t.Fatalf("reading ARTIFACT_BASE: %v", err)
	}
	base := strings.TrimSpace(string(out))
	if !strings.HasSuffix(base, "-") || strings.ContainsAny(base, " ${}*") {
		t.Fatalf("ARTIFACT_BASE %q is not a plain name prefix ending in '-'", base)
	}
	return base
}

const (
	goShardVerifyStepName  = "Verify actual Go execution"
	goShardExplainStepName = "Explain a rejected Go shard set (diagnosis only)"
	goShardEnforceStepName = "Enforce fresh Go shard weights (main only)"
	// The stale-weights check (TESTING.md section 1.1): it only reads the summary verify-run wrote, fails the job when
	// a group ran with 15% or more of its measured time unweighted (kjelly/pilot#553 D4; it was a fifth), and runs on main only, on a push that ran the tests and on the nightly run (a pull request that
	// does not touch the Go tests cannot be asked to refresh weights).
	goShardEnforceRun    = `python3 scripts/ci-go-test-shards.py enforce-freshness .verification/go-shards-summary.json`
	goShardEnforceIf     = `(github.event_name == 'push' || github.event_name == 'schedule') && github.ref == 'refs/heads/main'`
	goShardSummaryUpload = `go-shards-summary-${{ github.run_attempt }}`
	// What the diagnostic step may run: it lists this run's artifacts into the runner
	// temp dir and prints a diagnosis. It never touches the downloaded evidence.
	goShardExplainList = `gh api --paginate --slurp "repos/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}/artifacts?per_page=100" > "${RUNNER_TEMP}/run-artifacts.json"`
	goShardExplainRun  = `python3 scripts/ci-go-test-shards.py explain-rerun --artifacts "${RUNNER_TEMP}/run-artifacts.json"`
	// The listing is the only network call of the step (AGENTS.md 5.8): coreutils timeout, so a
	// hang ends in the else branch's notice. A step-level timeout-minutes would instead add a
	// failed or cancelled step of its own.
	goShardExplainMaxBoundSeconds = 120
)

// goShardExplainBound captures the seconds in `if timeout <N> gh api ...; then`.
var goShardExplainBound = regexp.MustCompile(`(?m)^\s*if timeout ([0-9]+) ` + regexp.QuoteMeta(goShardExplainList) + `; then$`)

// goShardExplainBoundSeconds returns the pinned time bound of the explain step's listing.
func goShardExplainBoundSeconds(run string) (int, error) {
	found := goShardExplainBound.FindStringSubmatch(run)
	if found == nil {
		return 0, fmt.Errorf("the explain step must bound its artifact listing: `if timeout <N> %s; then` (a hung gh must end in the else notice, AGENTS.md 5.8)", goShardExplainList)
	}
	seconds, err := strconv.Atoi(found[1])
	if err != nil || seconds < 1 || seconds > goShardExplainMaxBoundSeconds {
		return 0, fmt.Errorf("the explain step's time bound must be 1..%d seconds, got %q", goShardExplainMaxBoundSeconds, found[1])
	}
	return seconds, nil
}

func checkCIGoShardEvidence(ci, artifactBase string) error {
	var wf struct {
		Jobs map[string]struct {
			Needs           any
			If              string
			ContinueOnError any `yaml:"continue-on-error"`
			Steps           []struct {
				Name            string
				Run             string
				Uses            string
				If              string
				Env             map[string]string
				With            map[string]any
				ContinueOnError any `yaml:"continue-on-error"`
			}
		}
	}
	if err := yaml.Unmarshal([]byte(ci), &wf); err != nil {
		return err
	}
	foundTest, foundUpload, foundRuntime := false, false, false
	for _, step := range wf.Jobs["test"].Steps {
		switch step.Name {
		case "go test":
			foundTest = step.Run == "make test-race" && step.Env["GO_TEST_JSON"] == "1" &&
				step.Env["PILOT_TEST_SHARD"] == "${{ matrix.group }}" &&
				step.Env["CI_SHARD_INDEX"] == "${{ matrix.index }}" &&
				step.Env["GO_TEST_REPORT_DIR"] == ".verification/go-shard-${{ matrix.shard }}" &&
				(step.ContinueOnError == nil || fmt.Sprint(step.ContinueOnError) == "false")
		case "Upload Go shard evidence":
			foundUpload = step.Uses == "actions/upload-artifact@v4" && step.If == "always()" &&
				step.With["name"] == artifactBase+"${{ github.run_attempt }}-${{ matrix.shard }}" &&
				step.With["path"] == ".verification/go-shard-${{ matrix.shard }}/" &&
				step.With["if-no-files-found"] == "error" && step.With["include-hidden-files"] == true &&
				fmt.Sprint(step.With["retention-days"]) == "7"
		case "Go CI evidence runtime tests":
			foundRuntime = step.If == "matrix.group == 'rest'" && step.Run == "make ci-go-runtime-test"
		}
	}
	if !foundTest || !foundUpload || !foundRuntime {
		return fmt.Errorf("Go shard evidence contract: test=%v upload=%v runtime=%v (the upload name is %q + run_attempt + shard)", foundTest, foundUpload, foundRuntime, artifactBase)
	}
	gate := wf.Jobs["go-test-results"]
	if gate.If != ciTestsRunGuard || !slices.Contains(ciNeedsList(gate.Needs), "test") || !slices.Contains(ciNeedsList(gate.Needs), "changes") {
		return fmt.Errorf("shard result gate must depend on the entire test matrix and changes for full validation")
	}
	if gate.ContinueOnError != nil && fmt.Sprint(gate.ContinueOnError) != "false" {
		return fmt.Errorf("shard result gate must not set continue-on-error: its failure blocks the image")
	}
	// The gate stays exactly as strict as it was: one attempt-scoped download, the whole
	// matrix, this attempt's prefix. Only a diagnostic step may follow a failure.
	wantVerify := `python3 scripts/ci-go-test-shards.py verify-run .verification/go-shards --artifact-prefix "` + artifactBase + `${GITHUB_RUN_ATTEMPT}-" --output .verification/go-shards-summary.json`
	verifyAt, explainAt, enforceAt, summaryUploadAt, downloads := -1, -1, -1, -1, 0
	for i, step := range gate.Steps {
		switch {
		case strings.Contains(step.Run, "enforce-freshness"):
			if enforceAt >= 0 {
				return fmt.Errorf("shard result gate has more than one enforce-freshness step")
			}
			enforceAt = i
			if step.Run != goShardEnforceRun {
				return fmt.Errorf("the enforce step must run exactly %q (it reads the summary and nothing else)", goShardEnforceRun)
			}
			if step.If != goShardEnforceIf {
				return fmt.Errorf("the enforce step must run only on main (push or nightly run): if: %q, got %q", goShardEnforceIf, step.If)
			}
			if step.ContinueOnError != nil && fmt.Sprint(step.ContinueOnError) != "false" {
				return fmt.Errorf("the enforce step must not set continue-on-error: a stale weights file must fail the main push")
			}
		case strings.Contains(step.Run, "ci-go-test-shards.py explain-rerun"):
			if explainAt >= 0 {
				return fmt.Errorf("shard result gate has more than one explain-rerun step")
			}
			explainAt = i
			if strings.Contains(step.Run, "verify-run") || strings.Contains(step.Run, ".verification") {
				return fmt.Errorf("the explain step must not call verify-run or read or write .verification (it is diagnosis only and cannot change the verdict)")
			}
			if step.If != "failure()" {
				return fmt.Errorf("the explain step must run only on failure(), got if: %q", step.If)
			}
			if len(step.Env) != 1 || step.Env["GH_TOKEN"] != "${{ github.token }}" {
				return fmt.Errorf("the explain step needs exactly GH_TOKEN: ${{ github.token }} in its env")
			}
			if !strings.Contains(step.Run, goShardExplainList) || !strings.Contains(step.Run, goShardExplainRun) {
				return fmt.Errorf("the explain step must list this run's artifacts into RUNNER_TEMP with gh api --paginate --slurp and pass that file to explain-rerun")
			}
			if _, err := goShardExplainBoundSeconds(step.Run); err != nil {
				return err
			}
		case strings.Contains(step.Run, "verify-run"):
			if step.Run != wantVerify || step.If != "" || (step.ContinueOnError != nil && fmt.Sprint(step.ContinueOnError) != "false") {
				return fmt.Errorf("verify step must run exactly %q with no if and no continue-on-error", wantVerify)
			}
			verifyAt = i
		case strings.HasPrefix(step.Uses, "actions/upload-artifact@") && step.With["name"] == goShardSummaryUpload:
			summaryUploadAt = i
		case strings.HasPrefix(step.Uses, "actions/download-artifact@"):
			downloads++
			if step.Uses != "actions/download-artifact@v4" || step.With["pattern"] != artifactBase+"${{ github.run_attempt }}-*" {
				return fmt.Errorf("the download must be attempt-scoped: pattern %q", artifactBase+"${{ github.run_attempt }}-*")
			}
		}
	}
	if downloads != 1 {
		return fmt.Errorf("shard result gate must have exactly one download-artifact step, got %d", downloads)
	}
	if verifyAt < 0 {
		return fmt.Errorf("verify step missing: want %q", wantVerify)
	}
	if explainAt < 0 {
		return fmt.Errorf("the explain-rerun diagnostic step is missing after the verify step")
	}
	if explainAt < verifyAt {
		return fmt.Errorf("the explain step must come after the verify step")
	}
	if summaryUploadAt < 0 {
		return fmt.Errorf("the go-shards-summary upload step is missing (the enforce step must come after it)")
	}
	if enforceAt < 0 {
		return fmt.Errorf("the enforce-freshness step is missing after the summary upload: want %q with if: %q", goShardEnforceRun, goShardEnforceIf)
	}
	if enforceAt < summaryUploadAt || enforceAt < verifyAt {
		return fmt.Errorf("the enforce step must come after the verify step and the summary upload (the summary is uploaded whether or not the weights are stale)")
	}
	if !slices.Contains(ciNeedsList(wf.Jobs["image"].Needs), "go-test-results") {
		return fmt.Errorf("image must wait for downloaded and independently verified shard events")
	}
	for _, step := range wf.Jobs["changes"].Steps {
		if strings.Contains(step.Run, "scripts/ci-go-test-shards.py matrix --github-output") {
			return nil
		}
	}
	return fmt.Errorf("missing matrix generator")
}

func TestCIGoShardEvidence(t *testing.T) {
	if err := checkCIGoShardEvidence(readCIYAML(t), goShardArtifactBase(t)); err != nil {
		t.Fatal(err)
	}
}

// ciStepBlock returns the byte range of the step that starts with "      - name: <name>".
func ciStepBlock(ci, name string) (int, int, bool) {
	head := "      - name: " + name + "\n"
	start := strings.Index(ci, head)
	if start < 0 {
		return 0, 0, false
	}
	end := start + len(head)
	for end < len(ci) {
		line, _, _ := strings.Cut(ci[end:], "\n")
		if strings.TrimSpace(line) != "" && len(line)-len(strings.TrimLeft(line, " ")) < 8 {
			break
		}
		end += len(line) + 1
	}
	return start, min(end, len(ci)), true
}

func TestCIGoShardEvidenceCatchesDrift(t *testing.T) {
	ci := readCIYAML(t)
	base := goShardArtifactBase(t)
	replace := func(old, replacement string) func(string) string {
		return func(ci string) string {
			if !strings.Contains(ci, old) {
				t.Fatalf("missing mutation anchor %q", old)
			}
			return strings.Replace(ci, old, replacement, 1)
		}
	}
	inStep := func(name string, edit func(string) string) func(string) string {
		return func(ci string) string {
			start, end, ok := ciStepBlock(ci, name)
			if !ok {
				t.Fatalf("missing step %q", name)
			}
			return ci[:start] + edit(ci[start:end]) + ci[end:]
		}
	}
	verifyHead := "      - name: " + goShardVerifyStepName + "\n"
	for _, mutation := range []struct {
		name   string
		mutate func(string) string
		want   string // part of the rejection (required), so a drift is not rejected by an unrelated check
	}{
		{"test json off", replace("GO_TEST_JSON: '1'", "GO_TEST_JSON: '0'"), "test=false upload=true runtime=true"},
		{"shared evidence name", replace("go-shard-${{ github.run_attempt }}-${{ matrix.shard }}", "shared-evidence"), "upload=false"},
		{"upload name without the attempt", replace(base+"${{ github.run_attempt }}-${{ matrix.shard }}", base+"${{ matrix.shard }}"), "upload=false"},
		{"missing files only warn", replace("if-no-files-found: error", "if-no-files-found: warn"), "test=true upload=false runtime=true"},
		{"runtime tests not run", replace("run: make ci-go-runtime-test", "run: true"), "test=true upload=true runtime=false"},
		{"shard index fixed", replace("CI_SHARD_INDEX: ${{ matrix.index }}", "CI_SHARD_INDEX: '0'"), "test=false upload=true runtime=true"},
		{"result gate misses the matrix", replace("needs: [changes, test]", "needs: changes"), "entire test matrix"},
		{"verify-run replaced", replace("scripts/ci-go-test-shards.py verify-run", "scripts/ci-go-test-shards.py summarize"), "verify step missing"},
		{"verify-run only echoed", replace("run: python3 scripts/ci-go-test-shards.py verify-run", "run: echo python3 scripts/ci-go-test-shards.py verify-run"), "verify step must run exactly"},
		{"verify prefix differs from the upload name", replace(`--artifact-prefix "go-shard-${GITHUB_RUN_ATTEMPT}-"`, `--artifact-prefix "go-shard-x-${GITHUB_RUN_ATTEMPT}-"`), "verify step must run exactly"},
		{"verify prefix without the attempt", replace(`--artifact-prefix "go-shard-${GITHUB_RUN_ATTEMPT}-"`, `--artifact-prefix "go-shard-"`), "verify step must run exactly"},
		{"verify may fail softly", replace(verifyHead, verifyHead+"        continue-on-error: true\n"), "verify step must run exactly"},
		{"verify becomes conditional", replace(verifyHead, verifyHead+"        if: always()\n"), "verify step must run exactly"},
		{"result gate may fail softly", replace("    name: Verify Go shard execution\n", "    name: Verify Go shard execution\n    continue-on-error: true\n"), "continue-on-error"},
		{"download pattern loosened", replace("pattern: go-shard-${{ github.run_attempt }}-*", "pattern: go-shard-*"), "attempt-scoped"},
		{"download pattern with another prefix", replace("pattern: go-shard-${{ github.run_attempt }}-*", "pattern: go-shard-x-${{ github.run_attempt }}-*"), "attempt-scoped"},
		{"a second download of every attempt", replace(verifyHead, "      - uses: actions/download-artifact@v4\n        with:\n          pattern: go-shard-*\n          path: .verification/go-shards\n"+verifyHead), "attempt-scoped"},
		{"a second attempt-scoped download", replace(verifyHead, "      - uses: actions/download-artifact@v4\n        with:\n          pattern: go-shard-${{ github.run_attempt }}-*\n          path: .verification/go-shards\n"+verifyHead), "exactly one download"},
		{"explain runs on success too", inStep(goShardExplainStepName, func(b string) string { return strings.Replace(b, "if: failure()", "if: always()", 1) }), "only on failure()"},
		{"explain has no condition", inStep(goShardExplainStepName, func(b string) string { return strings.Replace(b, "        if: failure()\n", "", 1) }), "only on failure()"},
		{"explain without the token", inStep(goShardExplainStepName, func(b string) string { return strings.Replace(b, "GH_TOKEN: ${{ github.token }}", "GH_TOKEN: ''", 1) }), "GH_TOKEN"},
		{"explain lists another way", inStep(goShardExplainStepName, func(b string) string { return strings.Replace(b, "gh api --paginate --slurp", "gh api", 1) }), "gh api --paginate --slurp"},
		{"explain writes into the downloaded evidence", inStep(goShardExplainStepName, func(b string) string {
			return strings.ReplaceAll(b, `${RUNNER_TEMP}/run-artifacts.json`, `.verification/go-shards/run-artifacts.json`)
		}), "must not call verify-run or read or write .verification"},
		{"explain calls verify-run", inStep(goShardExplainStepName, func(b string) string {
			return strings.Replace(b, "          if timeout 60 gh api", "          python3 scripts/ci-go-test-shards.py verify-run .verification/go-shards --output /dev/null || true\n          if timeout 60 gh api", 1)
		}), "must not call verify-run"},
		{"explain listing loses its time bound", inStep(goShardExplainStepName, func(b string) string { return strings.Replace(b, "if timeout 60 gh api", "if gh api", 1) }), "must bound its artifact listing"},
		{"explain time bound is minutes long", inStep(goShardExplainStepName, func(b string) string { return strings.Replace(b, "if timeout 60 gh api", "if timeout 900 gh api", 1) }), "time bound must be 1..120 seconds"},
		{"explain time bound is zero", inStep(goShardExplainStepName, func(b string) string { return strings.Replace(b, "if timeout 60 gh api", "if timeout 0 gh api", 1) }), "time bound must be 1..120 seconds"},
		{"explain step removed", func(ci string) string {
			start, end, ok := ciStepBlock(ci, goShardExplainStepName)
			if !ok {
				t.Fatal("missing explain step")
			}
			return ci[:start] + ci[end:]
		}, "diagnostic step is missing"},
		{"explain step moved before verify", func(ci string) string {
			start, end, ok := ciStepBlock(ci, goShardExplainStepName)
			if !ok {
				t.Fatal("missing explain step")
			}
			block, rest := ci[start:end], ci[:start]+ci[end:]
			return strings.Replace(rest, verifyHead, block+verifyHead, 1)
		}, "must come after the verify step"},
		{"enforce step removed", func(ci string) string {
			start, end, ok := ciStepBlock(ci, goShardEnforceStepName)
			if !ok {
				t.Fatal("missing enforce step")
			}
			return ci[:start] + ci[end:]
		}, "enforce-freshness step is missing"},
		{"enforce runs on pull requests too", inStep(goShardEnforceStepName, func(b string) string {
			return strings.Replace(b, "        if: "+goShardEnforceIf+"\n", "", 1)
		}), "only on main (push or nightly run)"},
		{"enforce runs on every ref of a push", inStep(goShardEnforceStepName, func(b string) string {
			return strings.Replace(b, " && github.ref == 'refs/heads/main'", "", 1)
		}), "only on main (push or nightly run)"},
		{"enforce runs on any event of main", inStep(goShardEnforceStepName, func(b string) string {
			return strings.Replace(b, "(github.event_name == 'push' || github.event_name == 'schedule') && ", "", 1)
		}), "only on main (push or nightly run)"},
		{"enforce no longer runs on the nightly run", inStep(goShardEnforceStepName, func(b string) string {
			return strings.Replace(b, "(github.event_name == 'push' || github.event_name == 'schedule')", "github.event_name == 'push'", 1)
		}), "only on main (push or nightly run)"},
		{"enforce runs even after a failure", inStep(goShardEnforceStepName, func(b string) string {
			return strings.Replace(b, "if: (github.event_name == 'push'", "if: always() && (github.event_name == 'push'", 1)
		}), "only on main (push or nightly run)"},
		{"enforce may fail softly", inStep(goShardEnforceStepName, func(b string) string {
			return strings.Replace(b, "        run: ", "        continue-on-error: true\n        run: ", 1)
		}), "must not set continue-on-error"},
		{"enforce failure swallowed", inStep(goShardEnforceStepName, func(b string) string {
			return strings.Replace(b, "freshness .verification/go-shards-summary.json", "freshness .verification/go-shards-summary.json || true", 1)
		}), "must run exactly"},
		{"enforce reads another file", inStep(goShardEnforceStepName, func(b string) string {
			return strings.Replace(b, ".verification/go-shards-summary.json", ".verification/other.json", 1)
		}), "must run exactly"},
		{"enforce only echoed", inStep(goShardEnforceStepName, func(b string) string {
			return strings.Replace(b, "run: python3", "run: echo python3", 1)
		}), "must run exactly"},
		{"a second enforce step", func(ci string) string {
			start, end, ok := ciStepBlock(ci, goShardEnforceStepName)
			if !ok {
				t.Fatal("missing enforce step")
			}
			return ci[:end] + ci[start:end] + ci[end:]
		}, "more than one enforce-freshness step"},
		{"enforce moved before the summary upload", func(ci string) string {
			start, end, ok := ciStepBlock(ci, goShardEnforceStepName)
			if !ok {
				t.Fatal("missing enforce step")
			}
			block, rest := ci[start:end], ci[:start]+ci[end:]
			return strings.Replace(rest, "      - uses: actions/upload-artifact@v4\n        with:\n          name: go-shards-summary-", block+"      - uses: actions/upload-artifact@v4\n        with:\n          name: go-shards-summary-", 1)
		}, "must come after the verify step and the summary upload"},
		{"enforce moved before the verification", func(ci string) string {
			start, end, ok := ciStepBlock(ci, goShardEnforceStepName)
			if !ok {
				t.Fatal("missing enforce step")
			}
			block, rest := ci[start:end], ci[:start]+ci[end:]
			return strings.Replace(rest, verifyHead, block+verifyHead, 1)
		}, "must come after the verify step and the summary upload"},
		{"summary upload removed", func(ci string) string {
			head := "      - uses: actions/upload-artifact@v4\n        with:\n          name: go-shards-summary-${{ github.run_attempt }}\n"
			start := strings.Index(ci, head)
			if start < 0 {
				t.Fatal("missing summary upload")
			}
			end := strings.Index(ci[start:], "          retention-days: 7\n")
			return ci[:start] + ci[start+end+len("          retention-days: 7\n"):]
		}, "summary upload step is missing"},
		{"enforce subcommand renamed away", replace("scripts/ci-go-test-shards.py enforce-freshness", "scripts/ci-go-test-shards.py matrix"), "enforce-freshness step is missing"},
		{"explain subcommand renamed away", replace("scripts/ci-go-test-shards.py explain-rerun --artifacts", "scripts/ci-go-test-shards.py matrix --artifacts"), "diagnostic step is missing"},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			if mutation.want == "" {
				t.Fatal("every drift row must name the reason it is rejected for")
			}
			mutated := mutation.mutate(ci)
			if mutated == ci {
				t.Fatal("the mutation changed nothing")
			}
			err := checkCIGoShardEvidence(mutated, base)
			if err == nil {
				t.Fatal("accepted drift")
			}
			if !strings.Contains(err.Error(), mutation.want) {
				t.Fatalf("rejected for another reason: %v (want it to mention %q)", err, mutation.want)
			}
		})
	}
	// The Python constant is the source: a ci.yml that no longer matches it is rejected.
	if err := checkCIGoShardEvidence(ci, strings.TrimSuffix(base, "-")+"s-"); err == nil || !strings.Contains(err.Error(), "upload=false") {
		t.Fatalf("a different ARTIFACT_BASE must be rejected for the upload name, got %v", err)
	}
}

// The enforce step's own text, run the way Actions runs it (`bash -e`), against summaries shaped like verify-run's:
// the wiring test above pins the text, this one shows that the pinned text really fails a main push on stale weights,
// names the group, passes at the boundary below the limit, and never turns an unusable summary into a pass.
// The summaries carry only what enforce-freshness reads; their producer is covered by the verify-run tests in
// scripts/tests/test_ci_go_test_shards.py.
func TestCIGoShardEnforceStepFailsOnStaleWeights(t *testing.T) {
	root := repoRootForTest(t)
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Name string
				Run  string
			}
		}
	}
	if err := yaml.Unmarshal([]byte(readCIYAML(t)), &wf); err != nil {
		t.Fatal(err)
	}
	var run string
	for _, step := range wf.Jobs["go-test-results"].Steps {
		if step.Name == goShardEnforceStepName {
			run = step.Run
		}
	}
	if run != goShardEnforceRun {
		t.Fatalf("the go-test-results enforce step runs %q, want %q", run, goShardEnforceRun)
	}
	group := func(top, unknown float64) map[string]any {
		return map[string]any{"top_level_seconds": top, "unknown_seconds": unknown}
	}
	summary := func(groups map[string]any) string {
		out, err := json.Marshal(map[string]any{"freshness": map[string]any{"groups": groups}})
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	for _, c := range []struct {
		name    string
		summary string
		code    int
		stdout  string // part of stdout (required when the step fails by staleness)
		stderr  string
	}{
		{"fresh weights", summary(map[string]any{"spec": group(1000, 0), "cmd": group(800, 5)}), 0, "", ""},
		{"just under the limit", summary(map[string]any{"spec": group(1000, 149.9)}), 0, "", ""},
		{"exactly at the limit", summary(map[string]any{"spec": group(1000, 150)}), 1, "::error title=Go shard weights are stale::", "spec 15.0%"},
		// What the old limit of 20% let through (a planned shard of up to 79% of the go test timeout in spec).
		{"between the old and the new limit", summary(map[string]any{"spec": group(1000, 175)}), 1, "::error title=Go shard weights are stale::", "spec 17.5%"},
		{"the stale group is named", summary(map[string]any{"spec": group(1000, 100), "cmd": group(1000, 640)}), 1, "cmd 64.0%", "make ci-go-weights-refresh"},
		{"both groups stale", summary(map[string]any{"spec": group(1000, 630), "cmd": group(1000, 610)}), 1, "spec 63.0%, cmd 61.0%", "TESTING.md section 1.1"},
		{"a single-shard group has no number", summary(map[string]any{}), 0, "", ""},
		{"no freshness data is not a pass", `{"samples": []}`, 2, "", "the summary has no weight freshness data"},
		{"unusable numbers are not a pass", summary(map[string]any{"spec": group(1000, -1)}), 2, "", "unusable weight freshness data for spec"},
		{"not json is not a pass", `not json`, 2, "", "Go CI evidence rejected:"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(root, "scripts", "ci-go-test-shards.py"), filepath.Join(dir, "scripts", "ci-go-test-shards.py")); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(dir, ".verification"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ".verification", "go-shards-summary.json"), []byte(c.summary), 0o644); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "-e", "-c", run)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
			var stdout, stderr strings.Builder
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			code := 0
			if err := cmd.Run(); err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				code = exit.ExitCode()
			}
			if code != c.code {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, c.code, stdout.String(), stderr.String())
			}
			if !strings.Contains(stdout.String(), c.stdout) || !strings.Contains(stderr.String(), c.stderr) {
				t.Fatalf("want stdout to mention %q and stderr %q\nstdout: %s\nstderr: %s", c.stdout, c.stderr, stdout.String(), stderr.String())
			}
			if c.code == 0 && (stdout.Len() != 0 || stderr.Len() != 0) {
				t.Fatalf("a passing check must be silent\nstdout: %s\nstderr: %s", stdout.String(), stderr.String())
			}
		})
	}
}

// The diagnostic step must never fail by itself or add a second "exit code"
// annotation: run its real script text with a fake gh and the real explain-rerun.
// The 60 s time bound of the real text is too slow for a unit test, so every
// scenario runs a COPY of the step text in which only that number is replaced by 1;
// the real text, with its bound, is pinned by TestCIGoShardEvidence. If the text has
// no bound at all the copy is the text unchanged, and the hung-gh scenario then ends
// at this test's own deadline instead of at the notice.
func TestCIGoShardExplainStepNeverFailsByItself(t *testing.T) {
	root := repoRootForTest(t)
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Run string
				Env map[string]string
			}
		}
	}
	if err := yaml.Unmarshal([]byte(readCIYAML(t)), &wf); err != nil {
		t.Fatal(err)
	}
	var run string
	var stepEnv map[string]string
	for _, step := range wf.Jobs["go-test-results"].Steps {
		if strings.Contains(step.Run, "ci-go-test-shards.py explain-rerun") {
			run, stepEnv = step.Run, step.Env
		}
	}
	if run == "" {
		t.Fatal("go-test-results has no explain-rerun step")
	}
	matrixOut, err := exec.Command("python3", filepath.Join(root, "scripts", "ci-go-test-shards.py"), "matrix").Output()
	if err != nil {
		t.Fatal(err)
	}
	var generated struct{ Include []struct{ Shard string } }
	if err := json.Unmarshal(matrixOut, &generated); err != nil || len(generated.Include) < 2 {
		t.Fatalf("matrix: %v %s", err, matrixOut)
	}
	var shards []string
	for _, entry := range generated.Include {
		shards = append(shards, entry.Shard)
	}
	listingOf := func(names ...string) string {
		var artifacts []map[string]any
		for _, name := range names {
			artifacts = append(artifacts, map[string]any{"name": name, "expired": false})
		}
		out, err := json.Marshal([]any{map[string]any{"total_count": len(names), "artifacts": artifacts}})
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	// "Re-run failed jobs" after the first shard failed: only it has an attempt-2 artifact.
	partial := []string{"go-shard-2-" + shards[0]}
	complete := []string{}
	for _, shard := range shards {
		if shard != shards[0] {
			partial = append(partial, "go-shard-1-"+shard)
		}
		complete = append(complete, "go-shard-2-"+shard)
	}
	stepRun := run
	if loc := goShardExplainBound.FindStringSubmatchIndex(run); loc != nil {
		stepRun = run[:loc[2]] + "1" + run[loc[3]:]
	}
	fakeBin := t.TempDir()
	// `exec sleep`: the timeout's TERM must reach the sleeper, not a bash that leaves it holding the pipes.
	if err := os.WriteFile(filepath.Join(fakeBin, "gh"), []byte(`#!/bin/bash
printf '%s\n' "$@" > "$GH_ARGS_FILE"
[ "$GH_TOKEN" = "token-sentinel" ] || { echo "gh: no token" >&2; exit 4; }
case "$GH_MODE" in
  fail) echo "gh: HTTP 502" >&2; exit 1 ;;
  hang) exec sleep 30 ;;
  garbage) echo "not json" ;;
  listing) printf '%s' "$GH_LISTING" ;;
esac
`), 0o755); err != nil {
		t.Fatal(err)
	}
	// A python3 that dies for a reason other than unusable input.
	brokenPython := t.TempDir()
	if err := os.WriteFile(filepath.Join(brokenPython, "python3"), []byte("#!/bin/bash\necho 'python3: out of memory' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name, mode, listing string
		unsetAttempt        bool
		brokenPython        bool
		wantOut             string // substring of stdout
		wantError           bool
		minElapsed          time.Duration // the hung gh must have been waited for, not skipped
	}{
		{name: "partial rerun", mode: "listing", listing: listingOf(partial...), wantError: true,
			wantOut: `::error title=Partial rerun::partial rerun: shards ` + strings.Join(shards[1:], ",") +
				` only have attempt 1 artifacts; use "Re-run all jobs" (gh run rerun 4242 without --failed) or push a new commit`},
		{name: "full rerun", mode: "listing", listing: listingOf(complete...), wantOut: "::notice::no partial rerun: every shard has an attempt 2 artifact"},
		{name: "listing fails", mode: "fail", wantOut: "::notice::could not list this run's artifacts (gh failed or did not answer in time)"},
		{name: "listing hangs", mode: "hang", wantOut: "::notice::could not list this run's artifacts (gh failed or did not answer in time)", minElapsed: 900 * time.Millisecond},
		{name: "listing is not JSON", mode: "garbage", wantOut: "::notice::could not explain the rejection: explain-rerun could not use its input"},
		{name: "empty listing", mode: "listing", listing: "", wantOut: "::notice::could not explain the rejection: explain-rerun could not use its input"},
		{name: "attempt unknown", mode: "listing", listing: listingOf(partial...), unsetAttempt: true, wantOut: "::notice::could not explain the rejection: explain-rerun could not use its input"},
		{name: "explanation itself fails", mode: "listing", listing: listingOf(partial...), brokenPython: true,
			wantOut: "::notice::could not explain the rejection: the explanation step itself failed with exit code 1"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			work, temp, argsFile := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "gh-args")
			// The step runs in a checkout, where the script is reached by its relative path.
			link := filepath.Join(work, "scripts/ci-go-test-shards.py")
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(root, "scripts", "ci-go-test-shards.py"), link); err != nil {
				t.Fatal(err)
			}
			script := filepath.Join(t.TempDir(), "step.sh")
			if err := os.WriteFile(script, []byte(stepRun), 0o600); err != nil {
				t.Fatal(err)
			}
			path := fakeBin + string(os.PathListSeparator) + os.Getenv("PATH")
			if scenario.brokenPython {
				path = brokenPython + string(os.PathListSeparator) + path
			}
			env := []string{"PATH=" + path, "HOME=" + t.TempDir(),
				"GITHUB_REPOSITORY=owner/repo", "GITHUB_RUN_ID=4242", "RUNNER_TEMP=" + temp,
				"GH_MODE=" + scenario.mode, "GH_LISTING=" + scenario.listing, "GH_ARGS_FILE=" + argsFile}
			if !scenario.unsetAttempt {
				env = append(env, "GITHUB_RUN_ATTEMPT=2")
			}
			for key, value := range stepEnv {
				if value != "${{ github.token }}" {
					t.Fatalf("env %s=%q: the test only resolves github.token", key, value)
				}
				env = append(env, key+"=token-sentinel")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "--noprofile", "--norc", "-e", "-o", "pipefail", script)
			cmd.Dir, cmd.Env, cmd.WaitDelay = work, env, 2*time.Second
			var stdout, stderr strings.Builder
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			started := time.Now()
			err := cmd.Run()
			elapsed := time.Since(started)
			if ctx.Err() != nil {
				t.Fatalf("the diagnostic step did not end within 15s: its artifact listing has no effective time bound\nstdout: %s\nstderr: %s", stdout.String(), stderr.String())
			}
			if err != nil {
				t.Fatalf("the diagnostic step failed by itself: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
			}
			if elapsed < scenario.minElapsed {
				t.Fatalf("the step ended after %v, before the %v the hung gh should have been given", elapsed, scenario.minElapsed)
			}
			if !strings.Contains(stdout.String(), scenario.wantOut) {
				t.Fatalf("stdout %q lacks %q", stdout.String(), scenario.wantOut)
			}
			if hasError := strings.Contains(stdout.String(), "::error"); hasError != scenario.wantError {
				t.Fatalf("error annotation present=%v, want %v: %q", hasError, scenario.wantError, stdout.String())
			}
			if strings.Count(stdout.String(), "\n") != 1 {
				t.Fatalf("the step must print exactly one annotation line, got %q", stdout.String())
			}
			args, err := os.ReadFile(argsFile)
			if err != nil || string(args) != "api\n--paginate\n--slurp\nrepos/owner/repo/actions/runs/4242/artifacts?per_page=100\n" {
				t.Fatalf("gh was called with %q (%v)", args, err)
			}
			if _, err := os.Stat(filepath.Join(work, ".verification")); !os.IsNotExist(err) {
				t.Fatalf("the diagnostic step must not write .verification (%v)", err)
			}
		})
	}
}
