package spec

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Issue #475 (class `fixed-wait-shorter-than-the-budget-it-waits-for`): upstream's wazuh-agent.service has
// `TimeoutSec=45` for start and stop, so a start that takes longer ends with Result=timeout, the apply fails and its
// rollback leaves the agent disabled. The fix is one fixed drop-in (TimeoutStartSec=300, installed by the
// coordinator's `agent-start-budget-ensure` before anything can start the agent) and every client-side wait on the
// agent derived from the same number. Three things must stay true, repo-wide, for the next person who adds a place
// that starts the agent:
//
//	A. No `systemctl start|restart` of the agent in a helper script has a timeout that is a number: it is a name
//	   derived from the budget (TestRegression_WazuhAgentStartSitesUseTheDerivedWaits).
//	B. In every apply/decommission play, a budget task runs, under every tag and condition the site runs under, before
//	   each task that can start or restart the agent (TestRegression_WazuhAgentStartBudgetPrecedesEveryStartSite).
//	C. The number is written once and every copy of it, its derivations, the spec row that verifies it and the docs that
//	   quote it agree (TestRegression_WazuhAgentStartBudgetHasOneSource).
//
// Each check is a pure function over sources with a self-test that gives it passing and failing input in the real
// shapes (the BASE shapes are among the failing ones), so a guard that stops matching is itself a failing test.

const (
	startBudgetCoordinatorPath = "../../playbooks/apply/files/wazuh-transaction.py"
	startBudgetWhodataPath     = "../../playbooks/apply/files/audit-whodata.py"
	startBudgetRearmPath       = "../../playbooks/apply/tasks/audit-whodata-rearm.yml"
	startBudgetFixturePath     = "../../playbooks/test/fixtures/wazuh-fim-slow-start-fixture.yml"
	startBudgetPlaybookPath    = "../../playbooks/apply/wazuh-fim-apply.yml"
	startBudgetSelectionPath   = "testdata/wazuh_selection_backend.py"
	startBudgetSpecPath        = "../../docs/verification/wazuh-fim.md"
	startBudgetRunbookPath     = "../../docs/runbooks/wazuh-fim.md"
)

// ---------------------------------------------------------------------------------------------------------------
// A. systemctl start/restart sites in helper scripts
// ---------------------------------------------------------------------------------------------------------------

// pySite is one `['systemctl', <start|restart>, <unit>...]` argv in a Python source, with the call around it.
type pySite struct {
	def     string // Class.def the site is in
	line    int
	verb    string // the verb expression as written
	unit    string // the unit elements as written
	timeout string // the timeout argument as written ("" when there is none)
}

var (
	pySystemctlArgv = regexp.MustCompile(`\[\s*['"]systemctl['"]\s*,`)
	pyStartVerb     = regexp.MustCompile(`['"](start|restart|try-restart)['"]`)
	pyRestartVerb   = regexp.MustCompile(`['"](restart|try-restart)['"]`)
	pyDef           = regexp.MustCompile(`(?m)^([ \t]*)(?:async\s+)?def\s+(\w+)`)
	pyClass         = regexp.MustCompile(`(?m)^class\s+(\w+)`)
	pyKeywordArg    = regexp.MustCompile(`^\s*(\w+)\s*=\s*([^=].*)$`)
	pyNumberLiteral = regexp.MustCompile(`(?:^|[^\w.])\d+(?:\.\d+)?(?:[^\w.]|$)`)
	// Units a helper may start or restart with a plain number: they are not the agent. Anything else is the agent (or a
	// unit that cannot be shown not to be), and gets the derived waits.
	pyNonAgentUnit = regexp.MustCompile(`['"](?:auditd|sssd)['"]|self\.SOCKET`)
)

// pyMatchClose returns the index of the bracket that closes the one at src[open], skipping strings (including
// triple-quoted ones) and comments, or -1.
func pyMatchClose(src string, open int) int {
	closer := map[byte]byte{'(': ')', '[': ']', '{': '}'}
	stack := []byte{closer[src[open]]}
	for i := open + 1; i < len(src); i++ {
		c := src[i]
		switch c {
		case '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case '\'', '"':
			triple := strings.Repeat(string(c), 3)
			if strings.HasPrefix(src[i:], triple) {
				end := strings.Index(src[i+3:], triple)
				if end < 0 {
					return -1
				}
				i += 3 + end + 2
				continue
			}
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case '(', '[', '{':
			stack = append(stack, closer[c])
		case ')', ']', '}':
			if c != stack[len(stack)-1] {
				return -1
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i
			}
		}
	}
	return -1
}

// pySplitTop splits text at the commas that are outside brackets and strings.
func pySplitTop(text string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\'' || c == '"':
			for i++; i < len(text) && text[i] != c; i++ {
				if text[i] == '\\' {
					i++
				}
			}
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case c == ',' && depth == 0:
			parts = append(parts, text[start:i])
			start = i + 1
		}
	}
	return append(parts, text[start:])
}

// pyAgentStartSites finds every systemctl start/restart argv in src together with the call that runs it.
func pyAgentStartSites(src string) []pySite {
	var sites []pySite
	for _, loc := range pySystemctlArgv.FindAllStringIndex(src, -1) {
		open := loc[0]
		end := pyMatchClose(src, open)
		if end < 0 {
			continue
		}
		parts := pySplitTop(src[open+1 : end])
		if len(parts) < 3 || !pyStartVerb.MatchString(parts[1]) {
			continue
		}
		site := pySite{line: 1 + strings.Count(src[:open], "\n"), verb: strings.TrimSpace(parts[1]),
			unit: strings.TrimSpace(strings.Join(parts[2:], ","))}
		site.def = pyEnclosing(src[:open])
		// The call that carries the argv: the nearest unmatched "(" before the list.
		depth, callOpen := 0, -1
		for i := open - 1; i >= 0 && open-i < 200; i-- {
			if src[i] == ')' {
				depth++
			} else if src[i] == '(' {
				if depth == 0 {
					callOpen = i
					break
				}
				depth--
			}
		}
		if callOpen >= 0 {
			if callClose := pyMatchClose(src, callOpen); callClose > end {
				args := pySplitTop(src[callOpen+1 : callClose])
				argv := -1
				for i, a := range args {
					if pySystemctlArgv.MatchString(a) {
						argv = i
						break
					}
				}
				for i := argv + 1; argv >= 0 && i < len(args); i++ {
					if m := pyKeywordArg.FindStringSubmatch(args[i]); m != nil {
						if m[1] == "timeout" {
							site.timeout = strings.TrimSpace(m[2])
						}
					} else if i == argv+1 && !strings.HasPrefix(strings.TrimSpace(args[i]), "(") {
						site.timeout = strings.TrimSpace(args[i])
					}
				}
			}
		}
		sites = append(sites, site)
	}
	return sites
}

// pyEnclosing names the class and function a source offset is in: the nearest preceding def that is indented less
// than the line the offset is on (a nested helper defined above the site does not hide the method it belongs to).
func pyEnclosing(before string) string {
	line := before[strings.LastIndex(before, "\n")+1:]
	indent := len(line) - len(strings.TrimLeft(line, " \t"))
	def, class := "", ""
	all := pyDef.FindAllStringSubmatch(before, -1)
	for i := len(all) - 1; i >= 0; i-- {
		if len(all[i][1]) < indent {
			def = all[i][2]
			break
		}
	}
	if all := pyClass.FindAllStringSubmatch(before, -1); len(all) > 0 {
		class = all[len(all)-1][1]
	}
	if class == "" {
		return def
	}
	return class + "." + def
}

// pySiteProblems judges one site. A site of a unit that is shown not to be the agent is not judged; every other
// start or restart must wait for a name derived from the start budget and never for a number, because a number is
// exactly how a 90 or 120 second wait ended up shorter than a 300 second unit budget.
func pySiteProblems(src string, s pySite) []string {
	if pyNonAgentUnit.MatchString(s.unit) {
		return nil
	}
	where := fmt.Sprintf("%s (line %d, `systemctl %s %s`)", s.def, s.line, s.verb, s.unit)
	if s.timeout == "" {
		return []string{where + " has no explicit timeout; give it AGENT_START_WAIT or AGENT_RESTART_WAIT"}
	}
	var out []string
	if pyNumberLiteral.MatchString(s.timeout) {
		out = append(out, fmt.Sprintf("%s waits for a numeric timeout (%s); derive it from the start budget (AGENT_START_WAIT, AGENT_RESTART_WAIT, SERVICE_WAIT for a plain stop)", where, s.timeout))
	}
	usesStart := strings.Contains(s.timeout, "AGENT_START_WAIT") || strings.Contains(s.timeout, "start_wait")
	usesRestart := strings.Contains(s.timeout, "AGENT_RESTART_WAIT")
	switch {
	case pyRestartVerb.MatchString(s.verb) && !usesRestart:
		out = append(out, fmt.Sprintf("%s restarts the agent but its timeout (%s) is not AGENT_RESTART_WAIT (stop + start budget + margin)", where, s.timeout))
	case !pyRestartVerb.MatchString(s.verb) && !usesStart && !usesRestart:
		out = append(out, fmt.Sprintf("%s starts the agent but its timeout (%s) is not derived from AGENT_START_WAIT", where, s.timeout))
	}
	if strings.Contains(s.timeout, "start_wait") && !regexp.MustCompile(`start_wait\s*=\s*[^\n]*AGENT_START_WAIT`).MatchString(src) {
		out = append(out, where+" waits for start_wait, which is not assigned from AGENT_START_WAIT in this file")
	}
	for _, name := range []string{"AGENT_START_WAIT", "AGENT_RESTART_WAIT"} {
		if strings.Contains(s.timeout, name) && !regexp.MustCompile(`(?m)^`+name+`\s*=`).MatchString(src) {
			out = append(out, fmt.Sprintf("%s waits for %s, which this file does not define at module level", where, name))
		}
	}
	return out
}

// knownAgentStartSites pins where in the helpers the agent is started or restarted today: a new place appears in
// this list on purpose, with its timeout judged by pySiteProblems, and with the playbook side
// (TestRegression_WazuhAgentStartBudgetPrecedesEveryStartSite, agentStartingActions) updated to cover it.
var knownAgentStartSites = map[string]int{
	"playbooks/apply/files/audit-whodata.py::rearm":                       1,
	"playbooks/apply/files/wazuh-transaction.py::Agent.restore_service":   1,
	"playbooks/apply/files/wazuh-transaction.py::Agent.whodata_ensure":    1,
	"playbooks/apply/files/wazuh-transaction.py::ConfigSnapshots.restore": 2,
}

func TestRegression_WazuhAgentStartSitesUseTheDerivedWaits(t *testing.T) {
	seen := map[string]int{}
	var problems []string
	err := filepath.WalkDir("../../playbooks", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".py") || strings.Contains(path, "/test/") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), "../../")
		for _, site := range pyAgentStartSites(string(raw)) {
			if pyNonAgentUnit.MatchString(site.unit) {
				continue
			}
			seen[rel+"::"+site.def]++
			problems = append(problems, pySiteProblems(string(raw), site)...)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	if !equalCounts(seen, knownAgentStartSites) {
		t.Errorf("the places that start or restart the agent in helper scripts changed: found %v, pinned %v\n"+
			"a new place needs a timeout derived from the start budget, a budget task before it in every play that reaches it "+
			"(agentStartingActions / TestRegression_WazuhAgentStartBudgetPrecedesEveryStartSite), and an entry here", seen, knownAgentStartSites)
	}
}

func equalCounts(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestAgentStartSiteLintFires proves A: the BASE shapes (a literal 90 and 120, a positional literal) are found, the
// derived shapes pass, and a unit that is not the agent is left alone.
func TestAgentStartSiteLintFires(t *testing.T) {
	const defs = "AGENT_START_WAIT = 330\nAGENT_RESTART_WAIT = 375\nSERVICE_WAIT = 90\n"
	cases := []struct {
		name string
		src  string
		want string // a substring of what is reported; "" means nothing is reported
	}{
		{"BASE: a restart that waits 90", defs + "class A:\n    def f(self):\n        self.r.run(['systemctl', 'restart', unit], timeout=90)\n", "numeric timeout"},
		{"BASE: a start or stop with a literal 90 on the stop side", defs + "start_wait = AGENT_START_WAIT\nclass A:\n    def f(self):\n        self.r.run(['systemctl', 'start' if x['active'] else 'stop', unit],\n                   timeout=start_wait if x['active'] else 90)\n", "numeric timeout"},
		{"BASE: positional 120 in the whodata helper", defs + "def rearm():\n    restarted = run(['systemctl', 'restart', 'wazuh-agent'], 120)\n", "numeric timeout"},
		{"BASE: the literal in a restart of the named agent", defs + "def f():\n    self.r.run(['systemctl', 'restart', 'wazuh-agent'], timeout=120, operation='x')\n", "numeric timeout"},
		{"a restart with only the start wait", defs + "def f():\n    self.r.run(['systemctl', 'restart', 'wazuh-agent'], timeout=AGENT_START_WAIT)\n", "not AGENT_RESTART_WAIT"},
		{"a start with a made-up name", defs + "def f():\n    self.r.run(['systemctl', 'start', 'wazuh-agent'], timeout=LONG_ENOUGH)\n", "not derived from AGENT_START_WAIT"},
		{"no timeout at all", defs + "def f():\n    self.r.run(['systemctl', 'restart', 'wazuh-agent'])\n", "no explicit timeout"},
		{"start_wait that is not assigned from the budget", defs + "start_wait = 90_000\nclass A:\n    def f(self):\n        self.r.run(['systemctl', 'start', unit], timeout=start_wait)\n", "not assigned from AGENT_START_WAIT"},
		{"a name the file does not define", "def f():\n    self.r.run(['systemctl', 'restart', 'wazuh-agent'], timeout=AGENT_RESTART_WAIT)\n", "does not define at module level"},
		{"double quotes are read too", defs + "def f():\n    run([\"systemctl\", \"restart\", \"wazuh-agent\"], 120)\n", "numeric timeout"},

		{"derived restart", defs + "def f():\n    self.r.run(['systemctl', 'restart', 'wazuh-agent'], timeout=AGENT_RESTART_WAIT, operation='x')\n", ""},
		{"derived positional restart", defs + "def rearm():\n    restarted = run(['systemctl', 'restart', 'wazuh-agent'], AGENT_RESTART_WAIT)\n", ""},
		{"derived start, named stop", defs + "start_wait = AGENT_START_WAIT if resource == 'agent-service' else SERVICE_WAIT\nclass A:\n    def f(self):\n        self.r.run(['systemctl', 'start' if x['active'] else 'stop', unit],\n                   timeout=start_wait if x['active'] else SERVICE_WAIT)\n", ""},
		{"derived start of the named agent", defs + "def f():\n    self.r.run(['systemctl', 'start' if item['active'] else 'stop', 'wazuh-agent'],\n               timeout=AGENT_START_WAIT if item['active'] else SERVICE_WAIT)\n", ""},
		{"auditd keeps a plain number", defs + "def f():\n    self.r.run(['systemctl', 'restart', 'auditd'], timeout=60, operation='restart auditd')\n", ""},
		{"a socket unit keeps a plain number", defs + "def f():\n    self.r.run(['systemctl', 'start', self.SOCKET, self.SERVICE], timeout=110)\n", ""},
		{"sssd keeps its own deadline", defs + "def f():\n    started = run([\"systemctl\", \"start\", \"sssd\"], deadline, RECOVERY_FLOOR)\n", ""},
		{"a stop or a show is not a start", defs + "def f():\n    self.r.run(['systemctl', 'stop', 'wazuh-agent'], timeout=90)\n    self.r.run(['systemctl', 'show', 'wazuh-agent'], timeout=20)\n", ""},
		{"a comment with a number does not count", defs + "def f():\n    # waits 120 s\n    self.r.run(['systemctl', 'restart', 'wazuh-agent'], timeout=AGENT_RESTART_WAIT)\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, site := range pyAgentStartSites(c.src) {
				got = append(got, pySiteProblems(c.src, site)...)
			}
			switch {
			case c.want == "" && len(got) != 0:
				t.Fatalf("expected no problem, got %v", got)
			case c.want != "" && !strings.Contains(strings.Join(got, "\n"), c.want):
				t.Fatalf("expected a problem containing %q, got %v", c.want, got)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------
// B. a budget task before every task that can start the agent
// ---------------------------------------------------------------------------------------------------------------

// agentStartingActions are the coordinator actions that start or restart wazuh-agent.service (through
// ConfigSnapshots.restore, Agent.whodata_ensure and Agent.restore_service). It is a pinned table, not an inference:
// `restore` is also a method of Transaction, so a name-based call graph would over-reach. The coordinator side of it
// is verified by TestRegression_WazuhAgentStartBudgetHasOneSource (the callers of restore_service and the dispatch).
var agentStartingActions = []string{"agent-config-restore", "agent-whodata-ensure", "agent-recovery", "agent-restore", "agent-activate"}

var (
	budgetActionRe   = regexp.MustCompile(`(?:^|[^\w-])(?:` + strings.Join(agentStartingActions, "|") + `)(?:[^\w-]|$)`)
	budgetSystemctl  = regexp.MustCompile(`systemctl[\s\]]+(?:restart|start|try-restart)[\s\]]+wazuh-agent`)
	budgetRearm      = regexp.MustCompile(`audit-whodata\.py\s+rearm`)
	budgetSnapshot   = regexp.MustCompile(`agent-config-save[^\n]*agent-service`)
	budgetEnsure     = regexp.MustCompile(`(?:^|[^\w-])agent-start-budget-ensure(?:[^\w-]|$)`)
	budgetServiceMod = map[string]bool{"systemd": true, "ansible.builtin.systemd": true, "service": true, "ansible.builtin.service": true, "systemd_service": true, "ansible.builtin.systemd_service": true}
	budgetCommandMod = map[string]bool{"command": true, "ansible.builtin.command": true, "shell": true, "ansible.builtin.shell": true,
		"script": true, "ansible.builtin.script": true, "raw": true, "ansible.builtin.raw": true}
	budgetIncludeMod = map[string]bool{"include_tasks": true, "ansible.builtin.include_tasks": true, "import_tasks": true, "ansible.builtin.import_tasks": true}
	budgetKeywords   = map[string]bool{"name": true, "tags": true, "when": true, "register": true, "changed_when": true, "failed_when": true,
		"no_log": true, "vars": true, "become": true, "become_user": true, "environment": true, "check_mode": true, "diff": true,
		"block": true, "rescue": true, "always": true, "loop": true, "loop_control": true, "with_items": true, "notify": true,
		"delegate_to": true, "args": true, "retries": true, "until": true, "delay": true, "ignore_errors": true,
		"ignore_unreachable": true, "run_once": true, "any_errors_fatal": true, "timeout": true, "async": true, "poll": true,
		"throttle": true, "connection": true, "module_defaults": true, "listen": true, "delegate_facts": true, "collections": true}
)

// budgetEntry is one task, in execution order, with everything that decides whether it runs.
type budgetEntry struct {
	file, name string
	tags       []string // effective: the play's, the enclosing blocks', an include's (and its apply:), its own
	whens      []string // every condition it runs under
	chain      []int    // the enclosing blocks, outermost first (the section of the block is not part of it)
	rescue     bool     // in a rescue section: it runs only after a task of its block failed
	module     string
	text       string
	task       map[string]any
}

type budgetWalker struct {
	read     func(path string) ([]byte, bool)
	applyDir string
	entries  []budgetEntry
	nextID   int
	stack    []string
}

func budgetModule(task map[string]any) string {
	var keys []string
	for k := range task {
		if !budgetKeywords[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	return keys[0]
}

func budgetWhens(v any) []string {
	var out []string
	switch w := v.(type) {
	case string:
		out = append(out, strings.Join(strings.Fields(w), " "))
	case bool:
		out = append(out, strconv.FormatBool(w))
	case []any:
		for _, item := range w {
			out = append(out, budgetWhens(item)...)
		}
	}
	return out
}

func budgetTruthy(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		s := strings.ToLower(strings.TrimSpace(b))
		return s == "true" || s == "yes"
	}
	return false
}

func (w *budgetWalker) resolve(from, file string) (string, bool) {
	for _, candidate := range []string{filepath.Join(filepath.Dir(from), file), filepath.Join(w.applyDir, file), filepath.Join(w.applyDir, "tasks", file)} {
		if _, ok := w.read(candidate); ok {
			return candidate, true
		}
	}
	return "", false
}

func (w *budgetWalker) list(items any, file string, tags, whens []string, chain []int, rescue bool) {
	tasks, _ := items.([]any)
	for _, raw := range tasks {
		task, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		t := append(slices.Clone(tags), yamlTags(task)...)
		wh := append(slices.Clone(whens), budgetWhens(task["when"])...)
		if task["block"] != nil || task["rescue"] != nil || task["always"] != nil {
			w.nextID++
			c := append(slices.Clone(chain), w.nextID)
			w.list(task["block"], file, t, wh, c, rescue)
			w.list(task["rescue"], file, t, wh, c, true)
			w.list(task["always"], file, t, wh, c, rescue)
			continue
		}
		module := budgetModule(task)
		text := fmt.Sprint(task[module])
		for _, k := range []string{"args", "loop", "with_items"} {
			if task[k] != nil {
				text += " " + fmt.Sprint(task[k])
			}
		}
		name, _ := task["name"].(string)
		w.entries = append(w.entries, budgetEntry{file: file, name: name, tags: t, whens: wh, chain: chain, rescue: rescue, module: module, text: text, task: task})
		if !budgetIncludeMod[module] {
			continue
		}
		target, applyTags := "", []string(nil)
		switch v := task[module].(type) {
		case string:
			target = v
		case map[string]any:
			target, _ = v["file"].(string)
			if apply, ok := v["apply"].(map[string]any); ok {
				applyTags = yamlTags(apply)
			}
		}
		if target == "" || strings.Contains(target, "{{") || len(w.stack) > 6 {
			continue
		}
		path, ok := w.resolve(file, target)
		if !ok || slices.Contains(w.stack, path) {
			continue
		}
		raw, _ := w.read(path)
		var doc any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			continue
		}
		w.stack = append(w.stack, path)
		w.list(doc, path, append(slices.Clone(t), applyTags...), wh, chain, rescue)
		w.stack = w.stack[:len(w.stack)-1]
	}
}

// budgetPlays flattens each play of a playbook document into its tasks in the order Ansible runs them
// (pre_tasks, tasks, post_tasks; a block's body, then its rescue, then its always).
func budgetPlays(doc any, file, applyDir string, read func(string) ([]byte, bool)) [][]budgetEntry {
	var plays [][]budgetEntry
	items, _ := doc.([]any)
	for _, item := range items {
		play, ok := item.(map[string]any)
		if !ok || play["hosts"] == nil {
			continue
		}
		w := &budgetWalker{read: read, applyDir: applyDir}
		tags := yamlTags(play)
		wh := budgetWhens(play["when"])
		for _, section := range []string{"pre_tasks", "tasks", "post_tasks"} {
			w.list(play[section], file, tags, wh, nil, false)
		}
		plays = append(plays, w.entries)
	}
	return plays
}

// budgetKind says what an entry is to the budget: the task that installs it, a task that can start or restart the
// agent, or a snapshot of the agent's service state (what lets the rescue's rollback restart it).
func budgetKind(e budgetEntry) string {
	switch {
	case budgetIncludeMod[e.module]:
		return ""
	case budgetServiceMod[e.module]:
		args, _ := e.task[e.module].(map[string]any)
		state := fmt.Sprint(args["state"])
		if (state == "started" || state == "restarted" || strings.Contains(state, "{{")) && strings.Contains(e.text, "wazuh-agent") {
			return "start"
		}
		return ""
	case !budgetCommandMod[e.module]:
		// assert, debug, fail and set_fact name these actions in messages; they run nothing.
		return ""
	case budgetEnsure.MatchString(e.text):
		return "budget"
	case budgetSnapshot.MatchString(e.text):
		return "snapshot"
	case budgetActionRe.MatchString(e.text) || budgetRearm.MatchString(e.text) || budgetSystemctl.MatchString(e.text):
		return "start"
	}
	return ""
}

func budgetCovers(b, s budgetEntry) bool {
	if len(b.chain) > len(s.chain) || !slices.Equal(b.chain, s.chain[:len(b.chain)]) {
		return false
	}
	for _, when := range b.whens {
		if when != "not ansible_check_mode" && !slices.Contains(s.whens, when) {
			return false
		}
	}
	if s.rescue {
		// A rescue runs only after a task of its own block failed; what that task could start is judged as a site of
		// its own. The rescue still needs the budget to have run, under the same conditions, before it.
		return true
	}
	if slices.Contains(b.tags, "always") {
		return true
	}
	for _, tag := range s.tags {
		if !slices.Contains(b.tags, tag) {
			return false
		}
	}
	return true
}

// budgetTaskProblems judges the budget task itself: it must register, derive `changed` from the coordinator's JSON
// (the always-tag convergence lint refuses `true`, and a missing `changed_when` is always changed), never swallow an
// error, never be forced to run under --check, and run under the apply's writer owner.
func budgetTaskProblems(e budgetEntry) []string {
	var out []string
	where := e.file + " :: " + e.name
	if e.task["register"] == nil {
		out = append(out, where+" does not register its result")
	}
	changed := strings.TrimSpace(strings.ToLower(fmt.Sprint(e.task["changed_when"])))
	if changed == "<nil>" || changed == "true" || changed == "false" || !strings.Contains(changed, "changed") {
		out = append(out, where+" must take `changed` from the coordinator's JSON result (changed_when reading `.changed`)")
	}
	if budgetTruthy(e.task["ignore_errors"]) || e.task["failed_when"] != nil {
		out = append(out, where+" must not swallow a failure (ignore_errors, failed_when)")
	}
	if cm, ok := e.task["check_mode"]; ok && !budgetTruthy(cm) {
		out = append(out, where+" sets check_mode: false, which would run it under --check")
	}
	if !strings.Contains(e.text, "--owner") {
		out = append(out, where+" does not pass --owner: the coordinator action needs the apply's exact writer owner")
	}
	return out
}

// agentStartBudgetProblems returns one message per site that no earlier budget task covers, per budget task that is
// malformed, and per allowlist entry that did not match a site. allow keys are "<playbook>::<task name>".
func agentStartBudgetProblems(playbook string, plays [][]budgetEntry, allow map[string]string, hit map[string]bool) []string {
	var out []string
	for _, entries := range plays {
		for i, e := range entries {
			kind := budgetKind(e)
			if kind == "budget" {
				out = append(out, budgetTaskProblems(e)...)
				continue
			}
			if kind == "" {
				continue
			}
			key := playbook + "::" + e.name
			if _, ok := allow[key]; ok {
				hit[key] = true
				continue
			}
			covered := false
			for _, b := range entries[:i] {
				if budgetKind(b) == "budget" && budgetCovers(b, e) {
					covered = true
					break
				}
			}
			if !covered {
				out = append(out, fmt.Sprintf("%s :: %s (%s of the agent; tags %v; conditions %v) has no earlier wazuh-agent start budget task that runs under all of them: add one before it in the same or an enclosing block, with a tag set that contains this task's tags (or `always`) and no condition this task does not also carry", playbook, e.name, kind, e.tags, e.whens))
			}
		}
	}
	return out
}

// agentStartBudgetAllowlist lists, with a reason each, the plays that can restart the agent without installing the
// budget themselves. A ratchet: an entry that no longer matches a site fails the test.
var agentStartBudgetAllowlist = map[string]string{
	"playbooks/apply/audit-log-forwarding-apply.yml::Restart wazuh-agent once the audit endpoint is back and wait for the watches (bounded)": "kjelly/pilot#552: the who-data re-arm restarts the agent and waits AGENT_RESTART_WAIT for it, but it does not install the drop-in; the unit's start budget holds there only once wazuh-fim of this version has run on the host. In playbooks/site.yml audit-log-forwarding runs BEFORE wazuh-fim, so the first full-site deploy of a host that already has an agent still restarts it under upstream's 45 s at that step",
}

func readFileForBudget(path string) ([]byte, bool) {
	raw, err := os.ReadFile(path)
	return raw, err == nil
}

func TestRegression_WazuhAgentStartBudgetPrecedesEveryStartSite(t *testing.T) {
	hit := map[string]bool{}
	var problems []string
	sites := map[string][]string{}
	for _, root := range []string{"../../playbooks/apply", "../../playbooks/decommission"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || (!strings.HasSuffix(path, ".yml") && !strings.HasSuffix(path, ".yaml")) || strings.Contains(filepath.ToSlash(path), "/tasks/") || strings.Contains(filepath.ToSlash(path), "/files/") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var doc any
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				return nil
			}
			rel := strings.TrimPrefix(filepath.ToSlash(path), "../../")
			plays := budgetPlays(doc, path, "../../playbooks/apply", readFileForBudget)
			problems = append(problems, agentStartBudgetProblems(rel, plays, agentStartBudgetAllowlist, hit)...)
			for _, entries := range plays {
				for _, e := range entries {
					if kind := budgetKind(e); kind != "" {
						sites[rel] = append(sites[rel], kind+":"+e.name)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range problems {
		t.Error(p)
	}
	for key, reason := range agentStartBudgetAllowlist {
		if !hit[key] {
			t.Errorf("allowlist entry %q matches no site any more; remove it", key)
		}
		if !regexp.MustCompile(`^kjelly/pilot#\d+: `).MatchString(reason) {
			t.Errorf("allowlist entry %q needs the follow-up Issue it waits for (\"kjelly/pilot#NNN: ...\"), got %q", key, reason)
		}
	}
	// The detection is not vacuous: wazuh-fim-apply.yml has these, and every one was seen.
	fim := strings.Join(sites["playbooks/apply/wazuh-fim-apply.yml"], "\n")
	for _, want := range []string{
		"budget:Give wazuh-agent.service its start budget before the recovery path",
		"budget:Step 4: Give wazuh-agent.service its start budget",
		"start:Enter recovery for the exact durable agent owner", // wazuh-agent-recover.yml: the recovery path and the rescue
		"start:Restore cold agent state and verify previous availability and identity",
		"start:Restore prior agent service availability while retaining recovery authority", // wazuh-agent-transaction.yml: the upgrade's activation
		"snapshot:Snapshot agent-service before its selected mutation",
		"start:Step 10: Ensure wazuh-agent + auditd enabled+started",
		"start:Step 11: Restart wazuh-agent",
		"start:Step 11a: Ensure the who-data endpoint",
		"start:ROLLBACK — restore only this invocation's selected attempted ordinary",
	} {
		if !strings.Contains(fim, want) {
			t.Errorf("the budget scan did not see %q in wazuh-fim-apply.yml; saw:\n%s", want, fim)
		}
	}
	if len(sites["playbooks/apply/audit-log-forwarding-apply.yml"]) == 0 {
		t.Errorf("the budget scan did not see the who-data re-arm restart in audit-log-forwarding-apply.yml (reached through tasks/audit-whodata-rearm.yml)")
	}
}

// TestAgentStartBudgetGuardFires proves B on small plays: the passing shapes and each way a budget can fail to cover a
// site (none, too late, too few tags, a condition the site does not carry, a sibling block, a rescue before any budget,
// a site reached through an include) and each way the budget task itself can be wrong.
func TestAgentStartBudgetGuardFires(t *testing.T) {
	const budget = `- name: "Budget"
  ansible.builtin.script:
    cmd: files/wazuh-transaction.py agent-start-budget-ensure --owner {{ owner | quote }}
  register: b
  changed_when: (b.stdout | from_json).changed | default(false) | bool
%s`
	run := func(play string, files map[string]string) []string {
		read := func(path string) ([]byte, bool) {
			raw, ok := files[filepath.Base(path)]
			return []byte(raw), ok
		}
		var doc any
		if err := yaml.Unmarshal([]byte(play), &doc); err != nil {
			t.Fatalf("test input: %v", err)
		}
		return agentStartBudgetProblems("p.yml", budgetPlays(doc, "apply/p.yml", "apply", read), nil, map[string]bool{})
	}
	indent := func(s string) string {
		var lines []string
		for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
			lines = append(lines, "      "+l)
		}
		return strings.Join(lines, "\n")
	}
	play := func(tasks string) string {
		return "- hosts: all\n  tasks:\n" + tasks + "\n"
	}
	restart := func(tags string) string {
		return indent(fmt.Sprintf("- name: \"Restart\"\n  ansible.builtin.systemd:\n    name: wazuh-agent\n    state: restarted\n  tags: [%s]\n", tags))
	}
	budgetTask := func(extra string) string { return indent(fmt.Sprintf(budget, extra)) }

	pass := map[string]string{
		"budget before the restart, same tag":       play(budgetTask("  tags: [C3]\n") + "\n" + restart("C3")),
		"always covers any tag":                     play(budgetTask("  tags: [always]\n") + "\n" + restart("C1, C3")),
		"a check-mode condition covers everyone":    play(budgetTask("  when: not ansible_check_mode\n  tags: [C3]\n") + "\n" + restart("C3")),
		"a rescue after a block with the budget":    play("    - block:\n" + budgetTask("  tags: [C3]\n") + "\n" + restart("C3") + "\n      rescue:\n" + indent("- name: \"Roll back\"\n  ansible.builtin.command:\n    argv: [pilot-wazuh-transaction, agent-config-restore, --owner, x]\n  tags: [always]\n")),
		"a stop is not a start":                     play(indent("- name: \"Stop\"\n  ansible.builtin.systemd:\n    name: wazuh-agent\n    state: stopped\n  tags: [C3]\n")),
		"another service is not the agent":          play(indent("- name: \"Auditd\"\n  ansible.builtin.systemd:\n    name: auditd\n    state: restarted\n  tags: [C4]\n")),
		"the same condition on budget and site":     play(budgetTask("  when: recover | length > 0\n  tags: [always]\n") + "\n" + indent("- name: \"Recover\"\n  ansible.builtin.command:\n    argv: [pilot-wazuh-transaction, agent-recovery, --owner, x]\n  when: recover | length > 0\n  tags: [always]\n")),
		"agent-recovery-commit starts nothing":      play(indent("- name: \"Commit\"\n  ansible.builtin.command:\n    argv: [pilot-wazuh-transaction, agent-recovery-commit, --owner, x]\n  tags: [C1]\n")),
		"a snapshot of another resource is fine":    play(indent("- name: \"Snap\"\n  ansible.builtin.command:\n    argv: [pilot-wazuh-transaction, agent-config-save, --resource, config]\n  tags: [C5]\n")),
		"a loop over the agent and auditd, covered": play(budgetTask("  tags: [C3, C4]\n") + "\n" + indent("- name: \"Both\"\n  ansible.builtin.systemd:\n    name: \"{{ item }}\"\n    state: started\n  loop: [wazuh-agent, auditd]\n  tags: [C3, C4]\n")),
	}
	for name, doc := range pass {
		t.Run("passes: "+name, func(t *testing.T) {
			if got := run(doc, nil); len(got) != 0 {
				t.Fatalf("unexpected problems: %v", got)
			}
		})
	}

	fail := map[string]struct{ doc, want string }{
		"no budget at all (BASE)":                             {play(restart("C3")), "no earlier wazuh-agent start budget"},
		"the budget comes after":                              {play(restart("C3") + "\n" + budgetTask("  tags: [C3]\n")), "no earlier wazuh-agent start budget"},
		"the budget misses a tag":                             {play(budgetTask("  tags: [C3]\n") + "\n" + restart("C3, C11")), "no earlier wazuh-agent start budget"},
		"the budget has other tags":                           {play(budgetTask("  tags: [C1]\n") + "\n" + restart("C3")), "no earlier wazuh-agent start budget"},
		"a condition the site lacks":                          {play(budgetTask("  when: recover | length > 0\n  tags: [C3]\n") + "\n" + restart("C3")), "no earlier wazuh-agent start budget"},
		"the budget is in a sibling block":                    {play("    - block:\n" + budgetTask("  tags: [C3]\n") + "\n    - block:\n" + restart("C3")), "no earlier wazuh-agent start budget"},
		"a rescue with no budget before":                      {play("    - block:\n" + indent("- name: \"Do\"\n  ansible.builtin.debug:\n    msg: x\n") + "\n      rescue:\n" + indent("- name: \"Roll back\"\n  ansible.builtin.command:\n    argv: [pilot-wazuh-transaction, agent-config-restore, --owner, x]\n  tags: [always]\n")), "no earlier wazuh-agent start budget"},
		"a snapshot of the agent service":                     {play(indent("- name: \"Snap\"\n  ansible.builtin.command:\n    argv: [pilot-wazuh-transaction, agent-config-save, --resource, agent-service]\n  tags: [C3]\n")), "(snapshot of the agent"},
		"the rearm helper":                                    {play(indent("- name: \"Rearm\"\n  ansible.builtin.script:\n    cmd: files/audit-whodata.py rearm --expect-json x\n")), "(start of the agent"},
		"a systemctl command":                                 {play(indent("- name: \"Raw\"\n  ansible.builtin.command: systemctl restart wazuh-agent\n")), "(start of the agent"},
		"a site reached through an include before the budget": {play(indent("- name: \"Include\"\n  ansible.builtin.include_tasks:\n    file: inc.yml\n    apply:\n      tags: [C1]\n  tags: [C1]\n") + "\n" + budgetTask("  tags: [C1]\n")), "no earlier wazuh-agent start budget"},
		"the budget does not register":                        {play(indent("- name: \"Budget\"\n  ansible.builtin.script:\n    cmd: files/wazuh-transaction.py agent-start-budget-ensure --owner x\n  changed_when: (b.stdout | from_json).changed\n  tags: [C3]\n")), "does not register"},
		"the budget is always changed":                        {play(indent("- name: \"Budget\"\n  ansible.builtin.script:\n    cmd: files/wazuh-transaction.py agent-start-budget-ensure --owner x\n  register: b\n  changed_when: true\n  tags: [C3]\n")), "must take `changed` from the coordinator"},
		"the budget has no changed_when":                      {play(indent("- name: \"Budget\"\n  ansible.builtin.script:\n    cmd: files/wazuh-transaction.py agent-start-budget-ensure --owner x\n  register: b\n  tags: [C3]\n")), "must take `changed` from the coordinator"},
		"the budget swallows errors":                          {play(budgetTask("  ignore_errors: true\n  tags: [C3]\n")), "must not swallow"},
		"the budget is forced in check mode":                  {play(budgetTask("  check_mode: false\n  tags: [C3]\n")), "check_mode: false"},
		"the budget has no owner":                             {play(indent("- name: \"Budget\"\n  ansible.builtin.script:\n    cmd: files/wazuh-transaction.py agent-start-budget-ensure\n  register: b\n  changed_when: (b.stdout | from_json).changed | bool\n  tags: [C3]\n")), "does not pass --owner"},
	}
	files := map[string]string{"inc.yml": "- name: \"Activate\"\n  ansible.builtin.command:\n    argv: [pilot-wazuh-transaction, agent-activate, --owner, x]\n"}
	for name, c := range fail {
		t.Run("fires: "+name, func(t *testing.T) {
			got := run(c.doc, files)
			if len(got) == 0 {
				t.Fatalf("expected a problem containing %q, got none", c.want)
			}
			if !strings.Contains(strings.Join(got, "\n"), c.want) {
				t.Fatalf("expected a problem containing %q, got %v", c.want, got)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------
// C. one number, every copy and quotation of it equal
// ---------------------------------------------------------------------------------------------------------------

// systemdTimespan renders whole seconds the way `systemctl show` prints a TimeoutStartUSec of that length. Both forms
// have been captured natively (2026-12-08, Ubuntu 24.04 systemd 255 and AlmaLinux 9 systemd 252; testdata/native-captures/
// systemctl-show-wazuh-agent-timeouts.* and systemctl-show-wazuh-agent-failed-start.*): `45s` for upstream's default
// (no drop-in on both OSes; with an operator's override.conf on Ubuntu 24.04 only) and `5min` for pilot's 300 s.
// startBudgetProblems compares this rendering with those captures, so a new budget has to be captured natively before it
// can be committed.
func systemdTimespan(seconds int) (string, bool) {
	switch {
	case seconds < 60:
		return fmt.Sprintf("%ds", seconds), true
	case seconds%60 == 0 && seconds < 3600:
		return fmt.Sprintf("%dmin", seconds/60), true
	}
	return "", false
}

// startBudgetSources are the texts whose agreement is checked; the self-test edits copies of them.
type startBudgetSources struct {
	coordinator, whodata, rearm, spec, runbook, fixture, selection string
	captures                                                       []budgetCapture
}

// budgetCapture is a native `systemctl show wazuh-agent` capture and whether the pilot budget was in effect when it was taken.
type budgetCapture struct {
	name, text string
	budget     bool
}

func pyConstText(src, name string) (string, bool) {
	m := regexp.MustCompile(`(?m)^[ ]*` + regexp.QuoteMeta(name) + ` = (.+)$`).FindStringSubmatch(src)
	if m == nil {
		return "", false
	}
	return strings.TrimSpace(strings.SplitN(m[1], "  #", 2)[0]), true
}

// evalPySum evaluates `A + B + 30`-style constant expressions over the named integers.
func evalPySum(expr string, names map[string]int) (int, error) {
	total := 0
	for _, term := range strings.Split(expr, "+") {
		term = strings.TrimSpace(term)
		if n, err := strconv.Atoi(term); err == nil {
			total += n
		} else if v, ok := names[term]; ok {
			total += v
		} else {
			return 0, fmt.Errorf("cannot evaluate %q in %q", term, expr)
		}
	}
	return total, nil
}

func pyIntConsts(src string, names ...string) (map[string]int, []string) {
	out := map[string]int{}
	var problems []string
	for _, name := range names {
		text, ok := pyConstText(src, name)
		if !ok {
			problems = append(problems, "no constant "+name)
			continue
		}
		v, err := evalPySum(text, out)
		if err != nil {
			problems = append(problems, name+": "+err.Error())
			continue
		}
		out[name] = v
	}
	return out, problems
}

func settleWaitMentions(text string) []string {
	var out []string
	for _, m := range regexp.MustCompile("`SETTLE_WAIT`＝(?:[0-9＋預算]*＝)?(\\d+)").FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	return out
}

func sectionBetween(text, from, to string) string {
	start := strings.Index(text, from)
	if start < 0 {
		return ""
	}
	rest := text[start:]
	if end := strings.Index(rest[len(from):], to); end >= 0 {
		return rest[:len(from)+end]
	}
	return rest
}

// startBudgetProblems returns what disagrees. Every message names the two places that must agree.
func startBudgetProblems(s startBudgetSources) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }

	co, bad := pyIntConsts(s.coordinator, "AGENT_START_BUDGET", "AGENT_STOP_TIMEOUT", "AGENT_WAIT_MARGIN", "SERVICE_WAIT",
		"AGENT_START_WAIT", "AGENT_RESTART_WAIT", "SETTLE_WAIT")
	out = append(out, bad...)
	if len(bad) > 0 {
		return out
	}
	budget := co["AGENT_START_BUDGET"]
	if co["AGENT_START_WAIT"] != budget+co["AGENT_WAIT_MARGIN"] || co["AGENT_RESTART_WAIT"] != co["AGENT_STOP_TIMEOUT"]+budget+co["AGENT_WAIT_MARGIN"] {
		add("coordinator: AGENT_START_WAIT/AGENT_RESTART_WAIT are not budget + margin and stop + budget + margin")
	}
	if text, _ := pyConstText(s.coordinator, "AGENT_START_WAIT"); text != "AGENT_START_BUDGET + AGENT_WAIT_MARGIN" {
		add("coordinator: AGENT_START_WAIT must be written as AGENT_START_BUDGET + AGENT_WAIT_MARGIN, not %q", text)
	}
	if text, _ := pyConstText(s.coordinator, "AGENT_RESTART_WAIT"); text != "AGENT_STOP_TIMEOUT + AGENT_START_BUDGET + AGENT_WAIT_MARGIN" {
		add("coordinator: AGENT_RESTART_WAIT must be written as AGENT_STOP_TIMEOUT + AGENT_START_BUDGET + AGENT_WAIT_MARGIN, not %q", text)
	}
	if text, _ := pyConstText(s.coordinator, "SETTLE_WAIT"); text != "60 + AGENT_START_BUDGET + AGENT_STOP_TIMEOUT + 60" {
		add("coordinator: SETTLE_WAIT must be derived as 60 + AGENT_START_BUDGET + AGENT_STOP_TIMEOUT + 60, not %q", text)
	}
	if co["AGENT_STOP_TIMEOUT"] != 45 {
		add("coordinator: AGENT_STOP_TIMEOUT is upstream's TimeoutStopSec (45 s, native capture), not %d", co["AGENT_STOP_TIMEOUT"])
	}
	if budget <= co["AGENT_STOP_TIMEOUT"] {
		add("coordinator: AGENT_START_BUDGET (%d) must exceed upstream's 45 s or it fixes nothing", budget)
	}
	if text, _ := pyConstText(s.coordinator, "TEXT"); text != "'[Service]\\nTimeoutStartSec=' + str(AGENT_START_BUDGET) + '\\n'" {
		add("coordinator: AgentStartBudget.TEXT must be exactly [Service] and TimeoutStartSec=<AGENT_START_BUDGET> (nothing else, in particular no TimeoutStopSec), not %q", text)
	}
	const dropin = "/etc/systemd/system/wazuh-agent.service.d/10-pilot-start-timeout.conf"
	if text, _ := pyConstText(s.coordinator, "DROPIN"); text != "'"+dropin+"'" {
		add("coordinator: AgentStartBudget.DROPIN must be %s, not %s", dropin, text)
	}
	if !strings.Contains(s.coordinator, "'agent-start-budget-ensure'") {
		add("coordinator: the action agent-start-budget-ensure is not a choice of the command line")
	}
	if !strings.Contains(s.selection, "agent-start-budget-ensure") {
		add("testdata/wazuh_selection_backend.py does not implement agent-start-budget-ensure, so the selection harness cannot run the play")
	}

	// The coordinator side of agentStartingActions: restore_service is called by exactly these three actions' methods,
	// the dispatch maps them, and the rescue's restart needs an agent-service snapshot.
	for _, want := range []string{"'agent-recovery': agent.prepare_recovery", "'agent-restore': agent.restore_state", "'agent-activate': agent.activate",
		"elif args.action == 'agent-whodata-ensure':", "elif resource == 'agent-service' and before['active'] and restored:"} {
		if !strings.Contains(s.coordinator, want) {
			add("coordinator: %q is gone; agentStartingActions (the actions that can start the agent) was derived from it", want)
		}
	}
	var callers []string
	for _, loc := range regexp.MustCompile(`self\.restore_service\(`).FindAllStringIndex(s.coordinator, -1) {
		callers = append(callers, pyEnclosing(s.coordinator[:loc[0]]))
	}
	sort.Strings(callers)
	if got := strings.Join(callers, ","); got != "Agent.activate,Agent.prepare_recovery,Agent.restore_state" {
		add("coordinator: restore_service is now called from %s; update agentStartingActions", got)
	}

	// audit-whodata.py is copied to the host on its own, so it carries its own copy.
	wd, bad := pyIntConsts(s.whodata, "AGENT_START_BUDGET", "AGENT_STOP_TIMEOUT", "AGENT_WAIT_MARGIN", "AGENT_RESTART_WAIT")
	out = append(out, bad...)
	for _, name := range []string{"AGENT_START_BUDGET", "AGENT_STOP_TIMEOUT", "AGENT_WAIT_MARGIN", "AGENT_RESTART_WAIT"} {
		if v, ok := wd[name]; ok && v != co[name] {
			add("audit-whodata.py %s=%d but the coordinator's is %d", name, v, co[name])
		}
	}
	if text, _ := pyConstText(s.whodata, "AGENT_RESTART_WAIT"); text != "AGENT_STOP_TIMEOUT + AGENT_START_BUDGET + AGENT_WAIT_MARGIN" {
		add("audit-whodata.py: AGENT_RESTART_WAIT must be written as AGENT_STOP_TIMEOUT + AGENT_START_BUDGET + AGENT_WAIT_MARGIN, not %q", text)
	}

	// The re-arm task's timeout must outlast the helper's restart wait.
	if m := regexp.MustCompile(`timeout: "\{\{ \(audit_whodata_endpoint_timeout \| default\(30\) \| int\) \+ \(audit_whodata_watch_timeout \| default\(60\) \| int\) \+ (\d+) \}\}"`).FindStringSubmatch(s.rearm); m == nil {
		add("audit-whodata-rearm.yml: the helper task's timeout is no longer endpoint + watch + <margin>; update this check")
	} else if margin, _ := strconv.Atoi(m[1]); margin != co["AGENT_RESTART_WAIT"]+60 {
		add("audit-whodata-rearm.yml: the helper task's margin is %d but the helper's restart wait is %d (+60 s)", margin, co["AGENT_RESTART_WAIT"])
	}

	// The spec row, the spec and the runbook quote the same numbers.
	rendered, ok := systemdTimespan(budget)
	if !ok {
		add("no known systemd rendering for a budget of %d s; extend systemdTimespan and capture it natively", budget)
	}
	if !strings.Contains(s.spec, "grep -qx 'TimeoutStartUSec="+rendered+"'") {
		add("spec row C12 must compare the effective value with TimeoutStartUSec=%s (the rendering of %d s)", rendered, budget)
	}
	for _, c := range s.captures {
		want := "45s"
		if c.budget {
			want = rendered
		}
		var got []string
		for _, line := range strings.Split(c.text, "\n") {
			if v, ok := strings.CutPrefix(line, "TimeoutStartUSec="); ok {
				got = append(got, v)
			}
			// The drop-in sets only TimeoutStartSec, so a capture that reads TimeoutStopUSec (the no-drop-in captures do;
			// the captures with the drop-in loaded do not) must show upstream's stop timeout, which the coordinator's
			// AGENT_STOP_TIMEOUT and every derived wait assume.
			if v, ok := strings.CutPrefix(line, "TimeoutStopUSec="); ok && v != fmt.Sprintf("%ds", co["AGENT_STOP_TIMEOUT"]) {
				add("native capture %s prints TimeoutStopUSec=%s, but AGENT_STOP_TIMEOUT is %d s", c.name, v, co["AGENT_STOP_TIMEOUT"])
			}
		}
		if len(got) != 1 || got[0] != want {
			add("native capture %s must print exactly one TimeoutStartUSec=%s (budget in effect: %v), got %v; capture the new rendering natively before changing the budget", c.name, want, c.budget, got)
		}
	}
	section := sectionBetween(s.spec, "## 2. Checklist", "## 3. ")
	for label, doc := range map[string]string{"spec section 2": section, "runbook": s.runbook} {
		for _, want := range []string{fmt.Sprintf("TimeoutStartSec=%d", budget), dropin[strings.LastIndex(dropin, "/")+1:],
			fmt.Sprintf("%d 秒", co["AGENT_START_WAIT"]), fmt.Sprintf("%d 秒", co["AGENT_RESTART_WAIT"]), fmt.Sprintf("%d 秒", co["SETTLE_WAIT"])} {
			if !strings.Contains(doc, want) {
				add("%s does not state %q", label, want)
			}
		}
		for _, n := range settleWaitMentions(doc) {
			if n != strconv.Itoa(co["SETTLE_WAIT"]) {
				add("%s states SETTLE_WAIT＝%s but the coordinator derives %d", label, n, co["SETTLE_WAIT"])
			}
		}
	}

	// The test fixture: sorts after pilot's drop-in and any override.conf, and its default start delay is longer than
	// upstream's 45 s and shorter than the budget (so it separates "budget in force" from "not").
	if !strings.Contains(s.fixture, "/etc/systemd/system/wazuh-agent.service.d\n") && !strings.Contains(s.fixture, "slow_start_dropin_dir: /etc/systemd/system/wazuh-agent.service.d") {
		add("fixture: its drop-in directory is not the one pilot's drop-in is in")
	}
	if m := regexp.MustCompile(`slow_start_dropin: \S+/(\S+)\n`).FindStringSubmatch(s.fixture); m == nil {
		add("fixture: no slow_start_dropin")
	} else if m[1] <= "override.conf" || "override.conf" <= dropin[strings.LastIndex(dropin, "/")+1:] {
		add("fixture: %s must sort after override.conf, which sorts after pilot's drop-in, so it only adds delay and never decides the timeout", m[1])
	}
	if m := regexp.MustCompile(`slow_start_fail_dropin: \S+/(\S+)\n`).FindStringSubmatch(s.fixture); m == nil {
		add("fixture: no slow_start_fail_dropin")
	} else if m[1] <= "override.conf" || "override.conf" <= dropin[strings.LastIndex(dropin, "/")+1:] {
		add("fixture: %s must sort after override.conf, which sorts after pilot's drop-in, so it only fails the start and never decides the timeout", m[1])
	}
	if m := regexp.MustCompile(`(?m)^    slow_start_seconds: (\d+)$`).FindStringSubmatch(s.fixture); m == nil {
		add("fixture: no default slow_start_seconds")
	} else if n, _ := strconv.Atoi(m[1]); n <= co["AGENT_STOP_TIMEOUT"] || n >= budget {
		add("fixture: slow_start_seconds=%d must be longer than upstream's %d s and shorter than the budget %d s", n, co["AGENT_STOP_TIMEOUT"], budget)
	}
	return out
}

func readBudgetSources(t *testing.T) startBudgetSources {
	t.Helper()
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	var captures []budgetCapture
	for _, c := range []struct {
		name   string
		budget bool
	}{
		{"systemctl-show-wazuh-agent-timeouts.ubuntu2404.txt", false},
		{"systemctl-show-wazuh-agent-timeouts.almalinux9.txt", false},
		{"systemctl-show-wazuh-agent-timeouts.operator-override.ubuntu2404.txt", false},
		{"systemctl-show-wazuh-agent-timeouts.dropin.ubuntu2404.txt", true},
		{"systemctl-show-wazuh-agent-timeouts.dropin.almalinux9.txt", true},
		{"systemctl-show-wazuh-agent-failed-start.exit-code.ubuntu2404.txt", true},
		{"systemctl-show-wazuh-agent-failed-start.exit-code.almalinux9.txt", true},
		{"systemctl-show-wazuh-agent-failed-start.timeout.ubuntu2404.txt", true},
		{"systemctl-show-wazuh-agent-failed-start.timeout.almalinux9.txt", true},
	} {
		captures = append(captures, budgetCapture{c.name, read(filepath.Join("testdata", "native-captures", c.name)), c.budget})
	}
	return startBudgetSources{
		coordinator: read(startBudgetCoordinatorPath), whodata: read(startBudgetWhodataPath), rearm: read(startBudgetRearmPath),
		spec: read(startBudgetSpecPath), runbook: read(startBudgetRunbookPath), fixture: read(startBudgetFixturePath),
		selection: read(startBudgetSelectionPath), captures: captures,
	}
}

func TestRegression_WazuhAgentStartBudgetHasOneSource(t *testing.T) {
	for _, p := range startBudgetProblems(readBudgetSources(t)) {
		t.Error(p)
	}
	// The playbook installs it twice (explicit recovery path and the apply), both through the coordinator action.
	if raw, err := os.ReadFile(startBudgetPlaybookPath); err != nil {
		t.Fatal(err)
	} else if n := len(regexp.MustCompile(`agent-start-budget-ensure\n`).FindAllString(string(raw), -1)); n != 2 {
		t.Errorf("wazuh-fim-apply.yml runs agent-start-budget-ensure in %d tasks, want 2 (recovery path, apply)", n)
	}
}

// TestAgentStartBudgetConsistencyFires edits one fact at a time in the real sources and requires the check to name it.
func TestAgentStartBudgetConsistencyFires(t *testing.T) {
	base := readBudgetSources(t)
	if got := startBudgetProblems(base); len(got) != 0 {
		t.Fatalf("the real sources must be consistent before they are edited: %v", got)
	}
	replace := func(text, old, new string) string {
		if strings.Count(text, old) == 0 {
			t.Fatalf("test input: %q not found", old)
		}
		return strings.Replace(text, old, new, 1)
	}
	edits := []struct {
		name string
		edit func(s *startBudgetSources)
		want string
	}{
		{"the budget is lowered to upstream's value", func(s *startBudgetSources) {
			s.coordinator = replace(s.coordinator, "AGENT_START_BUDGET = 300", "AGENT_START_BUDGET = 45")
		}, "must exceed upstream"},
		{"the budget changes in the coordinator only", func(s *startBudgetSources) {
			s.coordinator = replace(s.coordinator, "AGENT_START_BUDGET = 300", "AGENT_START_BUDGET = 600")
		}, "audit-whodata.py AGENT_START_BUDGET=300 but the coordinator's is 600"},
		{"the budget changes in the helper only", func(s *startBudgetSources) {
			s.whodata = replace(s.whodata, "AGENT_START_BUDGET = 300", "AGENT_START_BUDGET = 400")
		}, "audit-whodata.py AGENT_START_BUDGET=400"},
		{"a derived wait becomes a literal", func(s *startBudgetSources) {
			s.coordinator = replace(s.coordinator, "AGENT_RESTART_WAIT = AGENT_STOP_TIMEOUT + AGENT_START_BUDGET + AGENT_WAIT_MARGIN", "AGENT_RESTART_WAIT = 120")
		}, "AGENT_RESTART_WAIT must be written as"},
		{"SETTLE_WAIT is a literal again", func(s *startBudgetSources) {
			s.coordinator = replace(s.coordinator, "SETTLE_WAIT = 60 + AGENT_START_BUDGET + AGENT_STOP_TIMEOUT + 60", "SETTLE_WAIT = 120")
		}, "SETTLE_WAIT must be derived"},
		{"the drop-in grows a TimeoutStopSec", func(s *startBudgetSources) {
			s.coordinator = replace(s.coordinator, "TEXT = '[Service]\\nTimeoutStartSec=' + str(AGENT_START_BUDGET) + '\\n'", "TEXT = '[Service]\\nTimeoutStartSec=' + str(AGENT_START_BUDGET) + '\\nTimeoutStopSec=300\\n'")
		}, "AgentStartBudget.TEXT must be exactly"},
		{"the drop-in is renamed to sort after override.conf", func(s *startBudgetSources) {
			s.coordinator = replace(s.coordinator, "wazuh-agent.service.d/10-pilot-start-timeout.conf'\n", "wazuh-agent.service.d/99-pilot-start-timeout.conf'\n")
		}, "AgentStartBudget.DROPIN must be"},
		{"the whodata restart margin is another number", func(s *startBudgetSources) {
			s.whodata = replace(s.whodata, "AGENT_WAIT_MARGIN = 30", "AGENT_WAIT_MARGIN = 10")
		}, "audit-whodata.py AGENT_WAIT_MARGIN=10"},
		{"the rearm task margin is the old one", func(s *startBudgetSources) {
			s.rearm = replace(s.rearm, "+ 435 }}", "+ 180 }}")
		}, "the helper task's margin is 180"},
		{"spec row C12 expects another rendering", func(s *startBudgetSources) {
			s.spec = replace(s.spec, "grep -qx 'TimeoutStartUSec=5min'", "grep -qx 'TimeoutStartUSec=45s'")
		}, "spec row C12 must compare"},
		{"the spec still says SETTLE_WAIT is 120", func(s *startBudgetSources) {
			s.spec = replace(s.spec, "`SETTLE_WAIT`＝465 秒；Issue #475", "`SETTLE_WAIT`＝120 秒；Issue #475")
		}, "spec section 2 states SETTLE_WAIT＝120"},
		{"the runbook forgets a number", func(s *startBudgetSources) {
			s.runbook = strings.ReplaceAll(s.runbook, "375 秒", "")
		}, "runbook does not state \"375 秒\""},
		{"the fixture default is longer than the budget", func(s *startBudgetSources) {
			s.fixture = replace(s.fixture, "slow_start_seconds: 150\n    slow_start_dropin_dir", "slow_start_seconds: 400\n    slow_start_dropin_dir")
		}, "slow_start_seconds=400"},
		{"the fixture drop-in sorts before the override", func(s *startBudgetSources) {
			s.fixture = replace(s.fixture, "zz-pilot-test-slow-start.conf\n", "20-pilot-test-slow-start.conf\n")
		}, "must sort after override.conf"},
		{"the fail drop-in sorts before the override", func(s *startBudgetSources) {
			s.fixture = replace(s.fixture, "zz-pilot-test-fail-start.conf\n", "20-pilot-test-fail-start.conf\n")
		}, "must sort after override.conf"},
		{"a native capture of the budget prints another rendering", func(s *startBudgetSources) {
			c := s.captures[3]
			c.text = replace(c.text, "TimeoutStartUSec=5min", "TimeoutStartUSec=10min")
			s.captures = append(append([]budgetCapture{}, s.captures[:3]...), append([]budgetCapture{c}, s.captures[4:]...)...)
		}, "native capture systemctl-show-wazuh-agent-timeouts.dropin.ubuntu2404.txt must print exactly one TimeoutStartUSec=5min"},
		{"a native capture's TimeoutStopUSec is not the stop timeout the waits assume", func(s *startBudgetSources) {
			c := s.captures[0]
			c.text = replace(c.text, "TimeoutStopUSec=45s", "TimeoutStopUSec=90s")
			s.captures = append([]budgetCapture{c}, s.captures[1:]...)
		}, "native capture systemctl-show-wazuh-agent-timeouts.ubuntu2404.txt prints TimeoutStopUSec=90s"},
		{"a native capture of upstream's default prints the budget", func(s *startBudgetSources) {
			c := s.captures[0]
			c.text = replace(c.text, "TimeoutStartUSec=45s", "TimeoutStartUSec=5min")
			s.captures = append([]budgetCapture{c}, s.captures[1:]...)
		}, "native capture systemctl-show-wazuh-agent-timeouts.ubuntu2404.txt must print exactly one TimeoutStartUSec=45s"},
		{"the budget changes without a new native capture", func(s *startBudgetSources) {
			s.coordinator = replace(s.coordinator, "AGENT_START_BUDGET = 300", "AGENT_START_BUDGET = 600")
			s.whodata = replace(s.whodata, "AGENT_START_BUDGET = 300", "AGENT_START_BUDGET = 600")
		}, "capture the new rendering natively"},
		{"the selection backend forgets the action", func(s *startBudgetSources) {
			s.selection = strings.ReplaceAll(s.selection, "agent-start-budget-ensure", "agent-something-else")
		}, "does not implement agent-start-budget-ensure"},
		{"a new caller of restore_service", func(s *startBudgetSources) {
			s.coordinator += "\nclass Agent2:\n    def other(self):\n        self.restore_service(item)\n"
		}, "restore_service is now called from"},
	}
	for _, e := range edits {
		t.Run(e.name, func(t *testing.T) {
			s := base
			e.edit(&s)
			got := strings.Join(startBudgetProblems(s), "\n")
			if !strings.Contains(got, e.want) {
				t.Fatalf("expected a problem containing %q, got:\n%s", e.want, got)
			}
		})
	}
}
