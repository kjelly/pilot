package spec

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// kjelly/pilot#559: a central Wazuh transaction admits one built-in set of read-only readers of the Wazuh logs volume
// (the coordinator's KNOWN_OBSERVERS; today log-shipping's pilot-promtail), stops them before the stack and restarts the
// same containers afterwards.
//
// The registry is the second place that says what log-shipping runs: its name, image repository and the exact shape of the
// Wazuh logs mount are written once in log-shipping-apply.yml and once in the coordinator. AGENTS.md 5.7: a fact written in two
// places needs a consistency test that has been made to fail. And any NEW container that mounts the Wazuh logs must be
// registered, or the central transaction refuses it as an unowned reader (fail closed: never silently admitted, never silently
// left running over a restore): the repo-wide scan below is what makes the registration a CI failure instead of an operator
// surprise on the day of the upgrade.

const observerLogShippingApply = "playbooks/apply/log-shipping-apply.yml"

type knownObserver struct {
	Name       string `json:"name"`
	Repository string `json:"repository"`
	Exe        string `json:"exe"`
}

// observerFacts is what the coordinator source says about its registry, read from the syntax tree (nothing is imported or
// executed): the KNOWN_OBSERVERS literal, and how many string constants carry each registered value (one definition only).
type observerFacts struct {
	Registry []knownObserver `json:"registry"`
	Strings  map[string]int  `json:"strings"`
}

const observerFactsScript = `import ast, json, sys
tree = ast.parse(open(sys.argv[1]).read())
registry = None
for node in ast.walk(tree):
    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'KNOWN_OBSERVERS' for t in node.targets):
        registry = ast.literal_eval(node.value)
if registry is None:
    sys.exit('KNOWN_OBSERVERS is not assigned a literal in ' + sys.argv[1])
values = sorted({v for entry in registry for v in entry.values()})
strings = {v: 0 for v in values}
for node in ast.walk(tree):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        for v in values:
            if v in node.value:
                strings[v] += 1
print(json.dumps({'registry': [dict(entry) for entry in registry], 'strings': strings}))`

func readObserverFacts(t *testing.T) observerFacts {
	t.Helper()
	// A missing interpreter is a hard failure, not a skip: a skipped consistency test checks nothing.
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is required to read the coordinator's KNOWN_OBSERVERS: %v", err)
	}
	out, err := exec.Command(python, "-I", "-c", observerFactsScript, coordinatorSource).Output()
	if err != nil {
		t.Fatalf("reading KNOWN_OBSERVERS from %s: %v", coordinatorSource, err)
	}
	var facts observerFacts
	if err := json.Unmarshal(out, &facts); err != nil {
		t.Fatalf("unreadable coordinator facts %q: %v", out, err)
	}
	if len(facts.Registry) == 0 {
		t.Fatal("KNOWN_OBSERVERS is empty: the registry this test guards would pass vacuously")
	}
	return facts
}

// observerPlaybookFiles is every playbook and task file under playbooks/apply, by repo-relative path.
func observerPlaybookFiles(t *testing.T) map[string]string {
	t.Helper()
	root := filepath.Join("..", "..", "playbooks", "apply")
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || (!strings.HasSuffix(path, ".yml") && !strings.HasSuffix(path, ".yaml")) {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(filepath.Join("..", ".."), path)
		files[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 20 {
		t.Fatalf("found only %d playbook files under %s: the scan would pass vacuously", len(files), root)
	}
	return files
}

// A docker task is a mapping with the community.docker.docker_container module (or a command that starts a container).
type observerDockerTask struct {
	File, Task, Container string
	Module                map[string]any
	Text                  string
}

type observerScan struct {
	Containers []observerDockerTask
	Derived    map[string]bool // facts computed from the Wazuh container's /var/ossec/logs mount
}

const observerWazuhLogsDestination = "/var/ossec/logs"

var observerDockerModules = []string{"community.docker.docker_container", "docker_container", "ansible.builtin.docker_container"}
var observerCommandModules = []string{"ansible.builtin.command", "command", "ansible.builtin.shell", "shell", "ansible.builtin.raw", "raw"}
var observerDockerRun = regexp.MustCompile(`\bdocker\s+(?:container\s+)?(?:run|create)\b`)

func observerTaskText(task map[string]any) string {
	out, _ := yaml.Marshal(task)
	return string(out)
}

func observerScanPlaybooks(t *testing.T, files map[string]string) observerScan {
	t.Helper()
	result := observerScan{Derived: map[string]bool{}}
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var walk func(file string, node any)
	walk = func(file string, node any) {
		switch value := node.(type) {
		case []any:
			for _, child := range value {
				walk(file, child)
			}
		case map[string]any:
			text := observerTaskText(value)
			for _, key := range []string{"set_fact", "ansible.builtin.set_fact"} {
				if facts, ok := value[key].(map[string]any); ok && strings.Contains(text, observerWazuhLogsDestination) {
					for name := range facts {
						result.Derived[name] = true
					}
				}
			}
			label, _ := value["name"].(string)
			for _, key := range observerDockerModules {
				if module, ok := value[key].(map[string]any); ok {
					container, _ := module["name"].(string)
					result.Containers = append(result.Containers, observerDockerTask{File: file, Task: label, Container: container, Module: module, Text: text})
				}
			}
			for _, key := range observerCommandModules {
				if command := fmt.Sprint(value[key]); value[key] != nil && observerDockerRun.MatchString(command) {
					result.Containers = append(result.Containers, observerDockerTask{File: file, Task: label, Container: "(docker run in " + key + ")", Text: text})
				}
			}
			for _, child := range value {
				walk(file, child)
			}
		}
	}
	for _, path := range paths {
		var document any
		if err := yaml.Unmarshal([]byte(files[path]), &document); err != nil {
			t.Fatalf("%s is not parseable YAML: %v", path, err)
		}
		walk(path, document)
	}
	return result
}

func observerWordIn(text, word string) bool {
	return regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(word) + `([^A-Za-z0-9_]|$)`).MatchString(text)
}

// mountsWazuhLogs says how a docker task reaches the Wazuh logs, or "" when it does not: the literal Destination, a volume
// named for the Wazuh logs, or a fact derived from the Destination.
func (s observerScan) mountsWazuhLogs(task observerDockerTask) string {
	if strings.Contains(task.Text, observerWazuhLogsDestination) {
		return observerWazuhLogsDestination
	}
	if strings.Contains(task.Text, "wazuh_logs") {
		return "a wazuh_logs volume"
	}
	for fact := range s.Derived {
		if observerWordIn(task.Text, fact) {
			return fact
		}
	}
	return ""
}

// unregistered lists the containers that mount the Wazuh logs without being in the registry. A container whose name is not a
// literal cannot be matched to it and is a problem too.
func (s observerScan) unregistered(registry []knownObserver) []string {
	known := map[string]bool{}
	for _, observer := range registry {
		known[observer.Name] = true
	}
	var problems []string
	for _, task := range s.Containers {
		via := s.mountsWazuhLogs(task)
		if via == "" || known[task.Container] {
			continue
		}
		problems = append(problems, fmt.Sprintf("%s: task %q starts container %q that mounts the Wazuh logs (via %s) but is not in the coordinator's KNOWN_OBSERVERS",
			task.File, task.Task, task.Container, via))
	}
	return problems
}

var observerVolumeFor = regexp.MustCompile(`(\w+)\s*\+\s*':'\s*\+\s*(\w+)\s*\+\s*':ro'`)

// shape says why a registered observer's container in the playbooks is not the one the coordinator verifies, or nothing.
func (s observerScan) shape(observer knownObserver) []string {
	var tasks []observerDockerTask
	for _, task := range s.Containers {
		if task.Container == observer.Name {
			tasks = append(tasks, task)
		}
	}
	if len(tasks) != 1 {
		return []string{fmt.Sprintf("KNOWN_OBSERVERS lists %q but %d docker_container tasks in playbooks/apply create it (want exactly one)", observer.Name, len(tasks))}
	}
	task := tasks[0]
	var problems []string
	image, _ := task.Module["image"].(string)
	if image != observer.Repository && !strings.HasPrefix(image, observer.Repository+":") {
		problems = append(problems, fmt.Sprintf("%s runs image %q, not the registered repository %q", observer.Name, image, observer.Repository))
	}
	if privileged, present := task.Module["privileged"]; present && fmt.Sprint(privileged) != "false" {
		problems = append(problems, observer.Name+" is privileged; the coordinator refuses a privileged observer")
	}
	volumes := fmt.Sprint(task.Module["volumes"])
	if list, ok := task.Module["volumes"].([]any); ok {
		parts := make([]string, len(list))
		for i, entry := range list {
			parts[i] = fmt.Sprint(entry)
		}
		volumes = strings.Join(parts, " , ")
	}
	var logs []string
	for _, match := range observerVolumeFor.FindAllStringSubmatch(volumes, -1) {
		if match[1] == match[2] && s.Derived[match[1]] {
			logs = append(logs, match[1])
		}
	}
	if len(logs) != 1 {
		problems = append(problems, fmt.Sprintf("%s must mount the Wazuh logs exactly once as <fact> + ':' + <fact> + ':ro' (the same fact twice, read-only), found %d such mounts", observer.Name, len(logs)))
	}
	return problems
}

func (s observerScan) all(registry []knownObserver) []string {
	var problems []string
	for _, observer := range registry {
		problems = append(problems, s.shape(observer)...)
	}
	return append(problems, s.unregistered(registry)...)
}

// The registry and the playbook that creates the registered container agree, and there is one definition of each value.
func TestRegression_WazuhKnownObserversMatchLogShipping(t *testing.T) {
	facts := readObserverFacts(t)
	for _, observer := range facts.Registry {
		for _, value := range []string{observer.Name, observer.Repository, observer.Exe} {
			if facts.Strings[value] != 1 {
				t.Errorf("%q appears in %d string constants of the coordinator; the registry must be its one definition", value, facts.Strings[value])
			}
		}
	}
	files := observerPlaybookFiles(t)
	if _, ok := files[observerLogShippingApply]; !ok {
		t.Fatalf("%s is not among the scanned playbooks", observerLogShippingApply)
	}
	s := observerScanPlaybooks(t, files)
	if len(s.Derived) == 0 {
		t.Fatalf("no fact derived from the Wazuh container's %s mount was found: the scan would pass vacuously", observerWazuhLogsDestination)
	}
	if problems := s.all(facts.Registry); len(problems) != 0 {
		t.Fatalf("the coordinator's KNOWN_OBSERVERS and the playbooks disagree:\n  %s", strings.Join(problems, "\n  "))
	}
}

// Any container that mounts the Wazuh logs must be registered: today only log-shipping's.
func TestRegression_ContainersMountingWazuhLogsAreKnownObservers(t *testing.T) {
	facts := readObserverFacts(t)
	s := observerScanPlaybooks(t, observerPlaybookFiles(t))
	reaching := 0
	for _, task := range s.Containers {
		if s.mountsWazuhLogs(task) != "" {
			reaching++
		}
	}
	if reaching == 0 {
		t.Fatal("no docker task reaches the Wazuh logs: the scan would pass vacuously (log-shipping's pilot-promtail is expected)")
	}
	if problems := s.unregistered(facts.Registry); len(problems) != 0 {
		t.Fatalf("a container mounts the Wazuh logs without being registered, so a central Wazuh upgrade would refuse it as an unowned reader:\n  %s", strings.Join(problems, "\n  "))
	}
}

const observerUnrelatedReader = `- hosts: all
  tasks:
    - name: an unrelated container
      community.docker.docker_container:
        name: pilot-unrelated
        image: busybox
        volumes:
          - /var/lib/pilot/unrelated:/data
`

func TestWazuhKnownObserverParsersFire(t *testing.T) {
	facts := readObserverFacts(t)
	good := observerPlaybookFiles(t)
	original := good[observerLogShippingApply]
	edit := func(old, replacement string) map[string]string {
		if strings.Count(original, old) != 1 {
			t.Fatalf("log-shipping-apply.yml no longer has exactly one %q: update this test with the playbook", old)
		}
		files := map[string]string{}
		for path, text := range good {
			files[path] = text
		}
		files[observerLogShippingApply] = strings.Replace(original, old, replacement, 1)
		return files
	}
	extra := func(path, text string) map[string]string {
		files := map[string]string{}
		for path, text := range good {
			files[path] = text
		}
		files[path] = text
		return files
	}
	// The passing control first: the real playbooks, and an unrelated container beside them.
	if problems := observerScanPlaybooks(t, good).all(facts.Registry); len(problems) != 0 {
		t.Fatalf("the real playbooks must pass: %v", problems)
	}
	if problems := observerScanPlaybooks(t, extra("playbooks/apply/unrelated-apply.yml", observerUnrelatedReader)).all(facts.Registry); len(problems) != 0 {
		t.Fatalf("a container that does not mount the Wazuh logs must pass: %v", problems)
	}
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"the container is renamed", edit("            name: pilot-promtail\n            image:", "            name: pilot-promtail-renamed\n            image:"), "0 docker_container tasks"},
		{"the container is renamed and so is unregistered", edit("            name: pilot-promtail\n            image:", "            name: pilot-promtail-renamed\n            image:"), "pilot-promtail-renamed"},
		{"the image repository changes", edit("image: \"grafana/promtail:{{ promtail_version }}\"", "image: \"grafana/loki:{{ promtail_version }}\""), "not the registered repository"},
		{"the logs mount becomes read-write", edit("siem_log_root_wazuh_detected + ':' + siem_log_root_wazuh_detected + ':ro'", "siem_log_root_wazuh_detected + ':' + siem_log_root_wazuh_detected + ':rw'"), "exactly once"},
		{"the logs mount loses its read-only mode", edit("siem_log_root_wazuh_detected + ':' + siem_log_root_wazuh_detected + ':ro'", "siem_log_root_wazuh_detected + ':' + siem_log_root_wazuh_detected"), "exactly once"},
		{"the destination differs from the source", edit("siem_log_root_wazuh_detected + ':' + siem_log_root_wazuh_detected + ':ro'", "siem_log_root_wazuh_detected + ':/var/ossec/logs:ro'"), "exactly once"},
		{"the logs are mounted a second time", edit("if siem_log_root_wazuh_detected | trim | length > 0 else [])", "if siem_log_root_wazuh_detected | trim | length > 0 else []) + [siem_log_root_wazuh_detected + ':' + siem_log_root_wazuh_detected + ':ro']"), "found 2 such mounts"},
		{"the container becomes privileged", edit("            restart_policy: unless-stopped\n            # The Loki alias", "            restart_policy: unless-stopped\n            privileged: true\n            # The Loki alias"), "is privileged"},
		{"a new container mounts the logs through the derived fact", extra("playbooks/apply/other-apply.yml", strings.Replace(observerUnrelatedReader, "/var/lib/pilot/unrelated:/data", "\"{{ siem_log_root_wazuh_detected }}:/logs:ro\"", 1)), "pilot-unrelated"},
		{"a new container mounts the logs by their destination", extra("playbooks/apply/other-apply.yml", strings.Replace(observerUnrelatedReader, "/var/lib/pilot/unrelated:/data", "/var/ossec/logs:/logs:ro", 1)), "pilot-unrelated"},
		{"a new container mounts a wazuh_logs volume", extra("playbooks/apply/other-apply.yml", strings.Replace(observerUnrelatedReader, "/var/lib/pilot/unrelated:/data", "single-node_wazuh_logs:/logs:ro", 1)), "pilot-unrelated"},
		{"a container is started by docker run", extra("playbooks/apply/other-apply.yml", "- hosts: all\n  tasks:\n    - name: run a reader\n      ansible.builtin.command: docker run -d -v {{ siem_log_root_wazuh_detected }}:/logs:ro busybox\n"), "docker run in ansible.builtin.command"},
		{"a container name that is not a literal", extra("playbooks/apply/other-apply.yml", strings.Replace(strings.Replace(observerUnrelatedReader, "name: pilot-unrelated", "name: \"{{ reader_name }}\"", 1), "/var/lib/pilot/unrelated:/data", "\"{{ siem_log_root_wazuh_detected }}:/logs:ro\"", 1)), "reader_name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			problems := observerScanPlaybooks(t, c.files).all(facts.Registry)
			if !strings.Contains(strings.Join(problems, "\n"), c.want) {
				t.Fatalf("expected a problem mentioning %q, got %v", c.want, problems)
			}
		})
	}
}
