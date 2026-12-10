package spec

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/kjelly/pilot/internal/execfile"
)

// Harness for the Indexer JVM heap tasks of wazuh-manager-apply.yml (Issue
// #505, spec C13). Every task a test runs is the production task, picked out
// of the real playbook by name and run by real ansible-playbook on localhost
// against a real docker-compose.yml. Only the host (temporary directory,
// injected facts) and, where a test says so, the Docker CLI are adapted.

const (
	// heapFixture is the upstream wazuh-docker v4.14.1 single-node compose
	// file with every password replaced by a fixed placeholder (see the
	// header of the file).
	heapFixture = "testdata/wazuh-indexer-heap/upstream-single-node-4.14.1.docker-compose.yml"
	// heapUpstreamLine is the Indexer JVM options line exactly as upstream
	// ships it (v4.14.1, v4.14.9 and v4.14.11 are identical here).
	heapUpstreamLine = `      - "OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g"`
)

// The production tasks of each phase, in the order they run. A phase is run
// in this order; a test that needs the tasks of an earlier phase lists them.
var (
	heapInputTasks = []string{
		"Resolve the optional Indexer heap setting (spec C13)",
		"Gate: wazuh_indexer_heap_mb is a whole number of MiB from 1024 to 31744 and a multiple of 16 (spec C13)",
		"Derive the Indexer JVM options from the validated heap (spec C13)",
		"Gate: the Indexer heap leaves headroom for the OS, the other services and the file cache (spec C13)",
		"Warn: the Indexer heap is more than half of the memory (spec C13)",
		"Resolve the Compose directory the Indexer heap tasks read (spec C13)",
	}
	heapReadTasks = []string{
		"Step 4c: Look for the active Compose file before reading the Indexer heap (spec C13)",
		"Step 4c: Read the active Compose file (spec C13)",
		"Step 4c: Read the effective Compose configuration (spec C13)",
		"Step 4c: Analyse the Indexer JVM options line (spec C13)",
		"Gate: the Compose file has exactly one Indexer JVM options line this role can rewrite (spec C13)",
		"Step 4d: Preview the Indexer heap change (check mode only; spec C13)",
	}
	heapWriteTasks = []string{
		"Step 7b: Render the Indexer JVM heap into the active Compose file (spec C13)",
		"Step 7c: Read back the effective Compose configuration (spec C13)",
		"Step 7c: Keep only the Indexer heap Compose resolves",
		"Step 7c: Gate: Compose resolves the rendered Indexer heap (spec C13)",
	}
	heapJVMTasks = []string{
		"Step 11b: Wait for the Indexer cluster to reach at least yellow (spec C13)",
		"Step 11c: Read the JVM the Indexer is running (spec C13)",
		"Step 11d: Gate: the Indexer JVM runs with the rendered heap, initial equal to maximum (spec C13)",
	}
	heapInputGate     = heapInputTasks[1]
	heapHeadroomGate  = heapInputTasks[3]
	heapHeadroomWarn  = heapInputTasks[4]
	heapLayoutGate    = heapReadTasks[4]
	heapPreviewTask   = heapReadTasks[5]
	heapRewriteTask   = heapWriteTasks[0]
	heapReadbackGate  = heapWriteTasks[3]
	heapSentinelTask  = "SENTINEL: every input gate passed"
	heapShowTaskName  = "show"
	heapDefaultMemMiB = 65536
)

// concat joins task-name lists without aliasing any of them.
func heapConcat(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// requireDockerCompose fails under CI and skips elsewhere when the Docker
// CLI with the Compose v2 plugin is missing: `docker compose config` needs no
// daemon, so the Go test job (a runner image with Docker) always has it.
func requireDockerCompose(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("docker")
	if err == nil {
		err = exec.Command(path, "compose", "version").Run()
	}
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker with the compose plugin is required under CI: %v", err)
		}
		t.Skipf("docker compose not available: %v", err)
	}
	return path
}

// heapFixtureText returns the upstream compose fixture.
func heapFixtureText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(heapFixture)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// heapVariant returns text with the one occurrence of old replaced by new,
// failing the test when old is not there exactly once.
func heapVariant(t *testing.T, text, old, replacement string) string {
	t.Helper()
	if n := strings.Count(text, old); n != 1 {
		t.Fatalf("expected exactly one %q in the fixture, found %d", old, n)
	}
	return strings.Replace(text, old, replacement, 1)
}

// heapCase is one run of production tasks.
type heapCase struct {
	// vars are inventory-style inputs, passed as typed JSON extra vars
	// (wazuh_indexer_heap_mb, ansible_memtotal_mb).
	vars map[string]any
	// playVars are extra play variables (a stand-in for a coordinator result).
	playVars map[string]any
	// compose is written to <dir>/docker-compose.yml when not empty.
	compose string
	// dir reuses a directory a previous run used (the compose file stays).
	dir string
	// tasks are the production task names to run, in order.
	tasks []string
	// sentinel appends a debug task that only runs when every task before it
	// passed; show appends the JSON object of this Jinja expression.
	sentinel bool
	show     string
	check    bool
	// fakeDocker is the body of a docker stand-in placed first on PATH
	// ("" keeps the real Docker). The stand-in appends its argv to the file
	// $HEAP_DOCKER_LOG before running the body.
	fakeDocker string
	// env adds environment variables for ansible-playbook.
	env []string
	// args adds ansible-playbook arguments; plainOutput keeps the default
	// callback instead of JSON.
	args        []string
	plainOutput bool
	// tweak may change a production task (after it was picked) by name.
	tweak func(name string, task map[string]any)
	// extraTasks are run after the production tasks.
	extraTasks []any
}

// heapOutcome is what a task reported.
type heapOutcome struct {
	Changed, Failed, Skipped bool
	Msg                      string
}

// heapResult is a finished run.
type heapResult struct {
	dir        string
	order      []string
	by         map[string]heapOutcome
	failedName string
	failedMsg  string
	show       map[string]any
	output     string
	dockerLog  []string
	// exitOK is ansible-playbook's exit status 0: every failure, if any, was
	// handled by a rescue.
	exitOK bool
}

// composePath is the file the tasks read and write.
func (r heapResult) composePath() string { return filepath.Join(r.dir, "docker-compose.yml") }

// ran reports whether the task was reached and not skipped.
func (r heapResult) ran(name string) bool {
	o, ok := r.by[name]
	return ok && !o.Skipped
}

// readCompose returns the compose file's bytes.
func (r heapResult) readCompose(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(r.composePath())
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// runHeap runs c and returns what happened. A failed task is a result, not a
// test failure; a harness problem is.
func runHeap(t *testing.T, c heapCase) heapResult {
	t.Helper()
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		t.Skipf("ansible-playbook not installed: %v", err)
	}
	dir := c.dir
	if dir == "" {
		dir = t.TempDir()
	}
	if c.compose != "" {
		if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(c.compose), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	work := t.TempDir()
	play := loadFirstPlay(t, "wazuh-manager-apply.yml")
	var tasks []any
	for _, name := range c.tasks {
		task := findNamedTask(t, play, name)
		if c.tweak != nil {
			c.tweak(name, task)
		}
		tasks = append(tasks, task)
	}
	if c.sentinel {
		tasks = append(tasks, map[string]any{"name": heapSentinelTask, "ansible.builtin.debug": map[string]any{"msg": "gates passed"}})
	}
	tasks = append(tasks, c.extraTasks...)
	if c.show != "" {
		tasks = append(tasks, map[string]any{"name": heapShowTaskName,
			"ansible.builtin.debug": map[string]any{"msg": "{{ " + c.show + " | to_json }}"}})
	}
	playVars := map[string]any{
		"wazuh_single_node_dir":     dir,
		"wazuh_compose_project":     "single-node",
		"wazuh_central_transaction": map[string]any{"skipped": true},
	}
	for k, v := range c.playVars {
		playVars[k] = v
	}
	body, err := yaml.Marshal([]any{map[string]any{"name": "heap", "hosts": "localhost", "gather_facts": false,
		"become": false, "vars": playVars, "tasks": tasks}})
	if err != nil {
		t.Fatal(err)
	}
	playbook := filepath.Join(work, "play.yml")
	if err := os.WriteFile(playbook, body, 0o600); err != nil {
		t.Fatal(err)
	}
	extra, err := json.Marshal(heapOrEmpty(c.vars))
	if err != nil {
		t.Fatal(err)
	}
	extraFile := filepath.Join(work, "vars.json")
	if err := os.WriteFile(extraFile, extra, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-i", "localhost,", "-c", "local", "-e", "ansible_python_interpreter=/usr/bin/python3", "-e", "@" + extraFile}
	if c.check {
		args = append(args, "--check")
	}
	args = append(args, c.args...)
	args = append(args, playbook)
	cmd := exec.Command("ansible-playbook", args...)
	env := append(os.Environ(), "ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_HOME="+filepath.Join(work, "home"))
	if !c.plainOutput {
		env = append(env, "ANSIBLE_STDOUT_CALLBACK=json")
	}
	dockerLog := filepath.Join(work, "docker.log")
	if c.fakeDocker != "" {
		bin := filepath.Join(work, "bin")
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HEAP_DOCKER_LOG\"\n" + c.fakeDocker + "\n"
		if err := execfile.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		env = append(env, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "HEAP_DOCKER_LOG="+dockerLog)
	}
	cmd.Env = append(env, c.env...)
	out, runErr := cmd.CombinedOutput()
	res := heapResult{dir: dir, by: map[string]heapOutcome{}, output: string(out), exitOK: runErr == nil}
	if raw, err := os.ReadFile(dockerLog); err == nil {
		res.dockerLog = strings.Split(strings.TrimSpace(string(raw)), "\n")
	}
	if c.plainOutput {
		return res
	}
	parseHeapCallback(t, &res, out, runErr)
	return res
}

// heapOrEmpty returns m, or an empty map for nil.
func heapOrEmpty(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

// parseHeapCallback fills res from the JSON callback output.
func parseHeapCallback(t *testing.T, res *heapResult, out []byte, runErr error) {
	t.Helper()
	// Warnings reach stderr, which CombinedOutput interleaves; the JSON
	// document starts at the first line that is exactly "{".
	text := string(out)
	start := strings.Index(text, "\n{\n")
	if strings.HasPrefix(text, "{\n") {
		start = 0
	} else if start >= 0 {
		start++
	}
	if start < 0 {
		t.Fatalf("no JSON callback document (%v):\n%s", runErr, text)
	}
	var cb struct {
		Plays []struct {
			Tasks []struct {
				Task  struct{ Name string } `json:"task"`
				Hosts map[string]struct {
					Changed bool        `json:"changed"`
					Failed  bool        `json:"failed"`
					Skipped bool        `json:"skipped"`
					Msg     callbackMsg `json:"msg"`
				} `json:"hosts"`
			} `json:"tasks"`
		} `json:"plays"`
	}
	dec := json.NewDecoder(strings.NewReader(text[start:]))
	if err := dec.Decode(&cb); err != nil {
		t.Fatalf("parse JSON callback output (%v): %v\n%s", runErr, err, text)
	}
	for _, p := range cb.Plays {
		for _, task := range p.Tasks {
			host := task.Hosts["localhost"]
			name := task.Task.Name
			res.order = append(res.order, name)
			res.by[name] = heapOutcome{Changed: host.Changed, Failed: host.Failed, Skipped: host.Skipped, Msg: string(host.Msg)}
			if host.Failed && res.failedName == "" {
				res.failedName, res.failedMsg = name, string(host.Msg)
			}
			if name == heapShowTaskName && !host.Failed {
				var got map[string]any
				if err := json.Unmarshal([]byte(host.Msg), &got); err != nil {
					t.Fatalf("decode %q: %v", host.Msg, err)
				}
				res.show = got
			}
		}
	}
	if runErr != nil && res.failedName == "" {
		t.Fatalf("ansible-playbook failed without a failed task: %v\n%s", runErr, text)
	}
}

// heapFixtureWithSecrets returns the fixture with every placeholder password
// replaced by a runtime-generated sentinel (never written to a committed
// file), and the sentinel.
func heapFixtureWithSecrets(t *testing.T) (string, string) {
	t.Helper()
	text := heapFixtureText(t)
	const placeholder = "placeholder-not-a-credential"
	if !strings.Contains(text, placeholder) {
		t.Fatal("the fixture has no placeholder password to replace")
	}
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "heap-sentinel-" + hex.EncodeToString(raw)
	return strings.ReplaceAll(text, placeholder, secret), secret
}
