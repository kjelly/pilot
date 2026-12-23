// ci_weights_alert_test.go covers the go-weights-alert job of ci.yml: the job that files the one Issue
// telling people the committed Go shard weights have gone stale (kjelly/pilot#553, D1; TESTING.md 1.1).
//
// It is the first job of this repository's workflows that may write an Issue, so what it may do and what
// it must not be able to do is locked here: only this job has `issues: write`, the workflow-level
// permissions stay read-only, the job sits below `image` and is in nobody's needs (a failed delivery
// never blocks the image or a required check), it runs whenever stale weights have just failed
// `go-test-results` (its `if` opts out of the implicit success()), and its step text really ends in the
// exit codes the job relies on (run with `bash -e` and a fake gh). What the script decides and writes is
// tested in scripts/tests/test_ci_go_test_shards.py.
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
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	ciWeightsAlertJob = "go-weights-alert"
	// ciWeightsAlertIf: the events and ref the alert is for, and the status function that keeps it from
	// being skipped with the skipped image (stale weights fail go-test-results, which skips image; the
	// nightly run builds no image) or with the 2.22 lane that a push to main does not run. The result of
	// go-test-results keeps it out of a run that reused its pull request's validation: no summary there.
	ciWeightsAlertIf = "always() && (github.event_name == 'push' || github.event_name == 'schedule') && " +
		"github.ref == 'refs/heads/main' && github.repository == 'kjelly/pilot' && needs.go-test-results.result != 'skipped'"
	ciWeightsAlertDownloadPath = ".verification/go-shards-summary"
	ciWeightsAlertStepName     = "Open or update the stale-weights Issue"
	ciWeightsAlertNoticeName   = "No verified shard summary to read"
)

type ciWeightsAlertStep struct {
	Name            string
	ID              string `yaml:"id"`
	Uses            string
	If              string `yaml:"if"`
	Run             string
	Env             map[string]string
	With            map[string]any
	ContinueOnError any `yaml:"continue-on-error"`
}

type ciWeightsAlertJobSpec struct {
	Name            string
	Needs           any
	If              string `yaml:"if"`
	RunsOn          string `yaml:"runs-on"`
	TimeoutMinutes  int    `yaml:"timeout-minutes"`
	ContinueOnError any    `yaml:"continue-on-error"`
	Permissions     any
	Concurrency     any
	Steps           []ciWeightsAlertStep
}

// ciPermissionMap is a permissions block as a map: a block that is a string (write-all, read-all) is not one.
func ciPermissionMap(value any) (map[string]string, bool) {
	raw, ok := value.(map[string]any)
	if value == nil {
		return nil, true
	}
	if !ok {
		return nil, false
	}
	out := map[string]string{}
	for key, v := range raw {
		out[key] = fmt.Sprint(v)
	}
	return out, true
}

func ciConcurrencyGroup(value any) string {
	if raw, ok := value.(map[string]any); ok {
		return fmt.Sprint(raw["group"])
	}
	return ""
}

// checkCIGoWeightsAlert returns what is wrong with the alert job or with who else may write Issues, or "".
func checkCIGoWeightsAlert(ci string) string {
	var wf struct {
		Permissions any
		Jobs        map[string]ciWeightsAlertJobSpec
	}
	if err := yaml.Unmarshal([]byte(ci), &wf); err != nil {
		return "parse ci.yml: " + err.Error()
	}
	if got, ok := ciPermissionMap(wf.Permissions); !ok || len(got) != 2 || got["contents"] != "read" || got["actions"] != "read" {
		return fmt.Sprintf("the workflow-level permissions must stay contents: read and actions: read, got %v", wf.Permissions)
	}
	job, ok := wf.Jobs[ciWeightsAlertJob]
	if !ok {
		return "job " + ciWeightsAlertJob + " is missing"
	}
	for name, other := range wf.Jobs {
		granted, mapped := ciPermissionMap(other.Permissions)
		if !mapped {
			return fmt.Sprintf("job %s has a permissions block that is not a list of permissions: %v", name, other.Permissions)
		}
		if _, writes := granted["issues"]; writes && name != ciWeightsAlertJob {
			return fmt.Sprintf("only %s may have an issues permission, but %s has one", ciWeightsAlertJob, name)
		}
		for _, need := range ciNeedsList(other.Needs) {
			if need == ciWeightsAlertJob {
				return fmt.Sprintf("job %s needs %s: no job may need the alert, or its failure would block it (image and ci-results above all)", name, ciWeightsAlertJob)
			}
		}
	}
	if granted, _ := ciPermissionMap(job.Permissions); len(granted) != 2 || granted["contents"] != "read" || granted["issues"] != "write" {
		return fmt.Sprintf("the job's permissions must be exactly contents: read and issues: write, got %v", job.Permissions)
	}
	needs := ciNeedsList(job.Needs)
	slices.Sort(needs)
	if !slices.Equal(needs, []string{"go-test-results", "image"}) {
		return fmt.Sprintf("the job's needs must be go-test-results and image (it reads the first's summary and sits below the second), got %v", needs)
	}
	if got := strings.Join(strings.Fields(job.If), " "); got != ciWeightsAlertIf {
		return fmt.Sprintf("the job's if: must be %q, got %q", ciWeightsAlertIf, got)
	}
	if job.RunsOn != "ubuntu-latest" || job.TimeoutMinutes != 10 {
		return fmt.Sprintf("the job must run on ubuntu-latest with timeout-minutes 10, got %q and %d", job.RunsOn, job.TimeoutMinutes)
	}
	if job.ContinueOnError != nil && fmt.Sprint(job.ContinueOnError) != "false" {
		return "the job must not set continue-on-error: a delivery that failed has to show"
	}
	concurrency, _ := job.Concurrency.(map[string]any)
	if fmt.Sprint(concurrency["group"]) != "ci-go-weights-alert" || fmt.Sprint(concurrency["cancel-in-progress"]) != "false" || fmt.Sprint(concurrency["queue"]) != "max" {
		return fmt.Sprintf("the job's concurrency must be group ci-go-weights-alert, cancel-in-progress false, queue max (a waiting alert is kept, as promote's), got %v", job.Concurrency)
	}
	for name, other := range wf.Jobs {
		if name != ciWeightsAlertJob && ciConcurrencyGroup(other.Concurrency) == "ci-go-weights-alert" {
			return fmt.Sprintf("job %s shares the concurrency group of the alert", name)
		}
	}
	if len(job.Steps) != 5 {
		return fmt.Sprintf("the job must have exactly 5 steps (checkout, python, download, alert, notice), got %d", len(job.Steps))
	}
	checkout, python, download, alert, notice := job.Steps[0], job.Steps[1], job.Steps[2], job.Steps[3], job.Steps[4]
	if checkout.Uses != "actions/checkout@v4" || fmt.Sprint(checkout.With["persist-credentials"]) != "false" || len(checkout.With) != 1 {
		return "the checkout step must be actions/checkout@v4 with persist-credentials: false"
	}
	if python.Uses != "actions/setup-python@v5" || fmt.Sprint(python.With["python-version"]) != "3.12" {
		return "the python step must be actions/setup-python@v5 with python-version 3.12"
	}
	if download.Uses != "actions/download-artifact@v4" || download.ID != "summary" || fmt.Sprint(download.ContinueOnError) != "true" ||
		download.With["name"] != goShardSummaryUpload || download.With["path"] != ciWeightsAlertDownloadPath || len(download.With) != 2 {
		return fmt.Sprintf("the download step must be actions/download-artifact@v4 with id summary, continue-on-error: true, name %q and path %q: the artifact is the summary go-test-results uploads, and without one there is a notice, not a failure",
			goShardSummaryUpload, ciWeightsAlertDownloadPath)
	}
	// The file name inside the artifact is the one verify-run writes: the alert reads the same file back.
	file := ""
	for _, step := range wf.Jobs["go-test-results"].Steps {
		if found := regexp.MustCompile(`verify-run .* --output \.verification/([A-Za-z0-9._-]+\.json)$`).FindStringSubmatch(step.Run); found != nil {
			file = found[1]
		}
	}
	wantRun := "python3 scripts/ci-go-test-shards.py alert-stale-weights " + ciWeightsAlertDownloadPath + "/" + file
	if file == "" || alert.Run != wantRun {
		return fmt.Sprintf("the alert step must run exactly %q (the summary verify-run wrote, which the download put under %s), got %q", wantRun, ciWeightsAlertDownloadPath, alert.Run)
	}
	if alert.Name != ciWeightsAlertStepName || alert.If != "steps.summary.outcome == 'success'" || len(alert.Env) != 1 || alert.Env["GH_TOKEN"] != "${{ github.token }}" ||
		(alert.ContinueOnError != nil && fmt.Sprint(alert.ContinueOnError) != "false") {
		return "the alert step must run only when the summary was downloaded, with GH_TOKEN: ${{ github.token }} as its only env and without continue-on-error"
	}
	if notice.Name != ciWeightsAlertNoticeName || notice.If != "steps.summary.outcome != 'success'" || !regexp.MustCompile(`^echo "::notice::[^"$`+"`"+`]*"$`).MatchString(strings.TrimSpace(notice.Run)) ||
		len(notice.Env) != 0 || (notice.ContinueOnError != nil && fmt.Sprint(notice.ContinueOnError) != "false") {
		return "the notice step must run only when there is no summary, and only echo a ::notice:: line"
	}
	return ""
}

func TestCIGoWeightsAlertJob(t *testing.T) {
	if problem := checkCIGoWeightsAlert(readCIYAML(t)); problem != "" {
		t.Fatal(problem)
	}
}

func TestCIGoWeightsAlertJobCatchesDrift(t *testing.T) {
	ci := readCIYAML(t)
	replace := func(old, replacement string) func(string) string {
		return func(ci string) string {
			if !strings.Contains(ci, old) {
				t.Fatalf("missing mutation anchor %q", old)
			}
			return strings.Replace(ci, old, replacement, 1)
		}
	}
	// The alert job's own text, from its header to the end of the file: the job is the last one, so an edit
	// of it cannot land on another job that happens to read the same.
	inJob := func(old, replacement string) func(string) string {
		return func(ci string) string {
			start := strings.Index(ci, "\n  "+ciWeightsAlertJob+":\n")
			if start < 0 {
				t.Fatal("missing the alert job")
			}
			job := ci[start:]
			if !strings.Contains(job, old) {
				t.Fatalf("missing mutation anchor %q in the alert job", old)
			}
			return ci[:start] + strings.Replace(job, old, replacement, 1)
		}
	}
	for _, mutation := range []struct {
		name   string
		mutate func(string) string
		want   string
	}{
		{"the current workflow is fine", func(ci string) string { return ci + "\n" }, ""},
		{"issues: write for the whole workflow", replace("permissions:\n  contents: read\n  actions: read\n", "permissions:\n  contents: read\n  actions: read\n  issues: write\n"), "workflow-level permissions"},
		{"write-all for the whole workflow", replace("permissions:\n  contents: read\n  actions: read\n", "permissions: write-all\n"), "workflow-level permissions"},
		{"another job may write Issues", replace("  lint:\n    needs: changes\n", "  lint:\n    needs: changes\n    permissions:\n      contents: read\n      issues: write\n"), "only go-weights-alert may have an issues permission, but lint has one"},
		{"another job may read Issues", replace("  lint:\n    needs: changes\n", "  lint:\n    needs: changes\n    permissions:\n      contents: read\n      issues: read\n"), "only go-weights-alert may have an issues permission"},
		{"another job has write-all", replace("  lint:\n    needs: changes\n", "  lint:\n    needs: changes\n    permissions: write-all\n"), "not a list of permissions"},
		{"the alert cannot write Issues", inJob("      contents: read\n      issues: write\n", "      contents: read\n"), "permissions must be exactly"},
		{"the alert reads Issues only", inJob("      issues: write\n", "      issues: read\n"), "permissions must be exactly"},
		{"the alert may push packages too", inJob("      issues: write\n", "      issues: write\n      packages: write\n"), "permissions must be exactly"},
		{"the alert may write contents", inJob("      contents: read\n      issues: write\n", "      contents: write\n      issues: write\n"), "permissions must be exactly"},
		{"the alert has no permissions of its own", inJob("    permissions:\n      contents: read\n      issues: write\n", ""), "permissions must be exactly"},
		{"the alert is not below image", inJob("    needs: [go-test-results, image]\n", "    needs: [go-test-results]\n"), "needs must be go-test-results and image"},
		{"the alert does not read the summary job", inJob("    needs: [go-test-results, image]\n", "    needs: [image]\n"), "needs must be go-test-results and image"},
		{"the alert waits for more", inJob("    needs: [go-test-results, image]\n", "    needs: [go-test-results, image, lint]\n"), "needs must be go-test-results and image"},
		{"the image waits for the alert", replace("lint, pilot-mcp-cross, mcp-remote, skills]\n    if: >-\n      !failure()", "lint, pilot-mcp-cross, mcp-remote, skills, go-weights-alert]\n    if: >-\n      !failure()"), "job image needs go-weights-alert"},
		{"a required check waits for the alert", replace("mcp-remote, skills, image, ci-receipt]", "mcp-remote, skills, image, ci-receipt, go-weights-alert]"), "job ci-results needs go-weights-alert"},
		{"no always()", inJob("      always() && (github.event_name", "      (github.event_name"), "if: must be"},
		{"also on pull requests", inJob("(github.event_name == 'push' || github.event_name == 'schedule')", "(github.event_name == 'push' || github.event_name == 'schedule' || github.event_name == 'pull_request')"), "if: must be"},
		{"no longer on the nightly run", inJob("(github.event_name == 'push' || github.event_name == 'schedule')", "github.event_name == 'push'"), "if: must be"},
		{"every branch", inJob("github.ref == 'refs/heads/main' && ", ""), "if: must be"},
		{"every repository", inJob("github.repository == 'kjelly/pilot' &&\n      needs.go-test-results.result != 'skipped'", "needs.go-test-results.result != 'skipped'"), "if: must be"},
		{"also without a summary job", inJob(" &&\n      needs.go-test-results.result != 'skipped'", ""), "if: must be"},
		{"a longer budget", inJob("timeout-minutes: 10", "timeout-minutes: 60"), "timeout-minutes 10"},
		{"a failed alert is hidden", inJob("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    continue-on-error: true\n"), "continue-on-error"},
		{"a later alert cancels a waiting one", inJob("cancel-in-progress: false", "cancel-in-progress: true"), "concurrency must be"},
		{"the queue is the default", inJob("      queue: max\n", ""), "concurrency must be"},
		{"another group", inJob("group: ci-go-weights-alert", "group: ghcr-pilot-cli-latest"), "concurrency must be"},
		{"promote shares the group", replace("      group: ghcr-pilot-cli-latest\n", "      group: ci-go-weights-alert\n"), "shares the concurrency group"},
		{"the checkout keeps the token", inJob("          persist-credentials: false\n", "          persist-credentials: true\n"), "persist-credentials: false"},
		{"another summary artifact", inJob("name: go-shards-summary-${{ github.run_attempt }}", "name: go-shards-summary"), "download step must be"},
		{"the download is a failure when the artifact is gone", inJob("        continue-on-error: true\n        uses: actions/download-artifact@v4", "        uses: actions/download-artifact@v4"), "download step must be"},
		{"the download goes somewhere else", inJob("path: .verification/go-shards-summary\n", "path: .verification/summary\n"), "download step must be"},
		{"the alert reads another file", inJob("go-shards-summary/go-shards-summary.json", "go-shards-summary/other.json"), "alert step must run exactly"},
		{"the alert only echoed", inJob("run: python3 scripts/ci-go-test-shards.py alert-stale-weights", "run: echo python3 scripts/ci-go-test-shards.py alert-stale-weights"), "alert step must run exactly"},
		{"the alert failure is swallowed", inJob("go-shards-summary/go-shards-summary.json\n", "go-shards-summary/go-shards-summary.json || true\n"), "alert step must run exactly"},
		{"the alert runs without a summary", inJob("        if: steps.summary.outcome == 'success'\n", ""), "alert step must run only when"},
		{"the alert may fail softly", inJob("        env:\n          GH_TOKEN: ${{ github.token }}\n", "        continue-on-error: true\n        env:\n          GH_TOKEN: ${{ github.token }}\n"), "alert step must run only when"},
		{"the alert has no token", inJob("          GH_TOKEN: ${{ github.token }}\n", "          GH_TOKEN: ''\n"), "alert step must run only when"},
		{"the alert has another secret", inJob("          GH_TOKEN: ${{ github.token }}\n", "          GH_TOKEN: ${{ github.token }}\n          OTHER: ${{ secrets.GITHUB_TOKEN }}\n"), "alert step must run only when"},
		{"the notice also runs with a summary", inJob("        if: steps.summary.outcome != 'success'\n", ""), "notice step must run only when"},
		{"the notice does something else", inJob(`run: echo "::notice::this run`, `run: gh issue create --title x --body y; echo "::notice::this run`), "notice step must run only when"},
		{"a step is added", inJob(ciWeightsAlertNoticeName+"\n", ciWeightsAlertNoticeName+"\n        run: echo x\n      - run: gh issue close 1\n      - name: after\n"), "exactly 5 steps"},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			mutated := mutation.mutate(ci)
			problem := checkCIGoWeightsAlert(mutated)
			if mutation.want == "" {
				if problem != "" {
					t.Fatalf("rejected: %s", problem)
				}
				return
			}
			if mutated == ci {
				t.Fatal("the mutation changed nothing")
			}
			if !strings.Contains(problem, mutation.want) {
				t.Fatalf("got %q, want a problem mentioning %q", problem, mutation.want)
			}
		})
	}
}

// The alert step's own text, run the way Actions runs it (`bash -e`) with a fake gh that keeps one Issue
// list: what a main run with a stale summary does, what a run with nothing to say does, and that a failed
// delivery and an unusable summary end the step with the exit codes the job relies on, never with a pass.
func TestCIGoWeightsAlertStepRuns(t *testing.T) {
	root := repoRootForTest(t)
	var wf struct {
		Jobs map[string]ciWeightsAlertJobSpec
	}
	if err := yaml.Unmarshal([]byte(readCIYAML(t)), &wf); err != nil {
		t.Fatal(err)
	}
	var alertRun, noticeRun string
	var alertEnv map[string]string
	for _, step := range wf.Jobs[ciWeightsAlertJob].Steps {
		switch step.Name {
		case ciWeightsAlertStepName:
			alertRun, alertEnv = step.Run, step.Env
		case ciWeightsAlertNoticeName:
			noticeRun = step.Run
		}
	}
	if alertRun == "" || noticeRun == "" {
		t.Fatal("the alert job lost its alert step or its notice step")
	}
	const revision = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	group := func(top, unknown float64) map[string]any {
		return map[string]any{"shards": 3, "tests": 100, "unknown_tests": 1, "top_level_seconds": top, "unknown_seconds": unknown,
			"unknown_percent": 100 * unknown / top, "heaviest_unknown": []any{map[string]any{"name": "TestSlow", "seconds": 130.0}}}
	}
	summary := func(spec map[string]any, planned int) string {
		identity := map[string]any{"run_id": "700", "run_attempt": "1", "revision": revision}
		out, err := json.Marshal(map[string]any{"schema_version": 1, "samples": []any{map[string]any{"group": "spec", "identity": identity}},
			"freshness": map[string]any{"groups": map[string]any{"spec": spec},
				"planned_budget": map[string]any{"spec": map[string]any{"shards": 3, "largest_shard_ms": planned}}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	// A fresh run, with its heaviest unweighted test under the limit: nothing to say.
	fresh := func() string {
		spec := group(1000, 10)
		spec["heaviest_unknown"] = []any{map[string]any{"name": "TestSlow", "seconds": 5.0}}
		return summary(spec, 1_000_000)
	}
	stale := summary(group(1000, 300), 1_000_000)
	fakeGh := `#!/usr/bin/env python3
import json, os, sys
state = os.environ["GH_STATE"]
args = sys.argv[1:]
with open(os.path.join(state, "calls.log"), "a") as log:
    log.write(json.dumps(args) + "\n")
if os.environ.get("GH_TOKEN") != "token-sentinel":
    sys.stderr.write("gh: no token\n")
    sys.exit(4)
path = os.path.join(state, "issues.json")
issues = json.load(open(path)) if os.path.exists(path) else []
endpoint = [a for a in args if a.startswith("repos/")][0]
if "/labels/" in endpoint:
    if os.environ.get("GH_MODE") == "label-missing":
        sys.stderr.write("gh: Not Found (HTTP 404)\n")
        sys.exit(1)
    print(json.dumps({"name": endpoint.rsplit("/", 1)[1]}))
elif "issues?" in endpoint:
    print(json.dumps([issues]))
elif "--method" in args and args[args.index("--method") + 1] == "POST":
    fields = [a.split("=", 1) for i, a in enumerate(args) if i and args[i - 1] == "-f"]
    number = 100 + len(issues)
    issue = {"number": number, "title": dict(fields)["title"], "body": dict(fields)["body"], "state": "open",
             "user": {"login": "github-actions[bot]"}, "labels": [{"name": v} for k, v in fields if k == "labels[]"],
             "html_url": "https://github.com/kjelly/pilot/issues/%d" % number}
    issues.append(issue)
    json.dump(issues, open(path, "w"))
    print(json.dumps(issue))
elif "--method" in args:
    number = int(endpoint.rsplit("/", 1)[1])
    body = [a.split("=", 1)[1] for i, a in enumerate(args) if i and args[i - 1] == "-f"][0]
    issue = next(i for i in issues if i["number"] == number)
    issue["body"] = body
    json.dump(issues, open(path, "w"))
    print(json.dumps(issue))
else:
    number = int(endpoint.rsplit("/", 1)[1])
    print(json.dumps(next(i for i in issues if i["number"] == number)))
`
	fakeBin, state := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(fakeBin, "gh"), []byte(fakeGh), 0o755); err != nil {
		t.Fatal(err)
	}
	// The step runs in a checkout: the script is reached by its relative path, and reads its Makefile from the
	// checkout it really lives in (the symlink is resolved).
	run := func(t *testing.T, text, summaryJSON string, mode string, env ...string) (int, string, string) {
		t.Helper()
		work := t.TempDir()
		if err := os.MkdirAll(filepath.Join(work, "scripts"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "scripts", "ci-go-test-shards.py"), filepath.Join(work, "scripts", "ci-go-test-shards.py")); err != nil {
			t.Fatal(err)
		}
		if summaryJSON != "" {
			dir := filepath.Join(work, ciWeightsAlertDownloadPath)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "go-shards-summary.json"), []byte(summaryJSON), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		script := filepath.Join(t.TempDir(), "step.sh")
		if err := os.WriteFile(script, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		environment := []string{"PATH=" + fakeBin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + t.TempDir(), "PYTHONDONTWRITEBYTECODE=1",
			"GITHUB_REPOSITORY=kjelly/pilot", "GITHUB_RUN_ID=700", "GITHUB_RUN_ATTEMPT=1", "GITHUB_SHA=" + revision, "GH_STATE=" + state, "GH_MODE=" + mode}
		for key, value := range alertEnv {
			if value != "${{ github.token }}" {
				t.Fatalf("env %s=%q: the test only resolves github.token", key, value)
			}
			environment = append(environment, key+"=token-sentinel")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", "--noprofile", "--norc", "-e", "-o", "pipefail", script)
		cmd.Dir, cmd.Env = work, append(environment, env...)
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
		return code, stdout.String(), stderr.String()
	}
	calls := func() string {
		log, err := os.ReadFile(filepath.Join(state, "calls.log"))
		if err != nil {
			return ""
		}
		return string(log)
	}
	reset := func() {
		for _, name := range []string{"calls.log", "issues.json"} {
			_ = os.Remove(filepath.Join(state, name))
		}
	}
	stored := func(t *testing.T) []map[string]any {
		t.Helper()
		var issues []map[string]any
		raw, err := os.ReadFile(filepath.Join(state, "issues.json"))
		if err != nil {
			return nil
		}
		if err := json.Unmarshal(raw, &issues); err != nil {
			t.Fatal(err)
		}
		return issues
	}

	t.Run("a run with nothing to say writes nothing and never calls gh", func(t *testing.T) {
		reset()
		code, out, errText := run(t, alertRun, fresh(), "ok")
		if code != 0 || !strings.HasPrefix(out, "::notice title=Go shard weights::no stale-weights condition holds") || errText != "" || calls() != "" {
			t.Fatalf("exit %d\nstdout: %s\nstderr: %s\ngh calls: %s", code, out, errText, calls())
		}
	})
	t.Run("a stale run files the Issue, and the next one updates it", func(t *testing.T) {
		reset()
		code, out, errText := run(t, alertRun, stale, "ok")
		if code != 0 || out != "alert-stale-weights: created https://github.com/kjelly/pilot/issues/100 and read it back\n" || errText != "" {
			t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out, errText)
		}
		issues := stored(t)
		if len(issues) != 1 || issues[0]["title"] != "CI: Go shard weights are stale or a planned shard is near the go test timeout" ||
			!strings.Contains(fmt.Sprint(issues[0]["labels"]), "tests-ci") || !strings.Contains(fmt.Sprint(issues[0]["labels"]), "P3") ||
			!strings.Contains(fmt.Sprint(issues[0]["body"]), "30.0% of the measured top-level test time (300 s of 1000 s)") ||
			strings.Contains(fmt.Sprint(issues[0]["body"]), "@") {
			t.Fatalf("the Issue is not what the run found: %v", issues)
		}
		more := strings.Replace(stale, `"unknown_seconds":300`, `"unknown_seconds":400`, 1)
		code, out, _ = run(t, alertRun, more, "ok")
		if code != 0 || out != "alert-stale-weights: updated https://github.com/kjelly/pilot/issues/100 and read it back\n" {
			t.Fatalf("exit %d\nstdout: %s", code, out)
		}
		issues = stored(t)
		if len(issues) != 1 || !strings.Contains(fmt.Sprint(issues[0]["body"]), "40.0% of the measured top-level test time (400 s of 1000 s)") {
			t.Fatalf("two runs must leave one Issue holding the later run's numbers: %v", issues)
		}
	})
	t.Run("a delivery that fails fails the step and is never reported as done", func(t *testing.T) {
		reset()
		code, out, errText := run(t, alertRun, stale, "label-missing")
		if code != 1 || !strings.HasPrefix(out, "::error title=Go shard weights alert not delivered::the stale-weights alert is NOT known to be delivered: ") ||
			strings.Contains(out+errText, "and read it back") || strings.Contains(calls(), "POST") {
			t.Fatalf("exit %d\nstdout: %s\nstderr: %s\ngh calls: %s", code, out, errText, calls())
		}
	})
	t.Run("a summary that cannot be used is exit 2, never a pass", func(t *testing.T) {
		for name, c := range map[string]struct {
			summary string
			env     []string
		}{
			"not json":              {"not json", nil},
			"no planned budget":     {strings.Replace(stale, `"planned_budget"`, `"planned"`, 1), nil},
			"another run's summary": {stale, []string{"GITHUB_RUN_ID=701"}},
			"another commit":        {stale, []string{"GITHUB_SHA=" + strings.Repeat("b", 40)}},
		} {
			reset()
			code, out, errText := run(t, alertRun, c.summary, "ok", c.env...)
			if code != 2 || out != "" || !strings.HasPrefix(errText, "alert-stale-weights: unusable input: ") || calls() != "" {
				t.Fatalf("%s: exit %d\nstdout: %s\nstderr: %s\ngh calls: %s", name, code, out, errText, calls())
			}
		}
	})
	t.Run("without a downloaded summary the notice step says so and passes", func(t *testing.T) {
		reset()
		code, out, errText := run(t, noticeRun, "", "ok")
		if code != 0 || !strings.HasPrefix(out, "::notice::this run has no verified Go shard summary") || errText != "" || calls() != "" {
			t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out, errText)
		}
	})
}
