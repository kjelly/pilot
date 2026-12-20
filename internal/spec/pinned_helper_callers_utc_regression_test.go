package spec

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// kjelly/pilot#534 (same class as #408): three helpers read when rsyslog started by running
// `systemctl show --timestamp=us -p ActiveEnterTimestamp --value rsyslog` and handing the text to
// `date -d`. Without TZ=UTC the text ends in the local zone's abbreviation, which uutils date (the
// Ubuntu 25.10+ default) reads from its own table (CST is US Central, 14 h off in Asia/Taipei):
// the start time is read late, and a config that is newer than the running rsyslog is judged
// current, so rsyslog is not restarted. The helpers are
//
//	playbooks/files/pilot-siem-relp-check   (service_state: modes pending, receiver, sender, sender-config)
//	playbooks/files/pilot-wazuh-delivery    (check_local: mode local, which also runs the relp-check sender-config)
//	playbooks/files/pilot-wazuh-heartbeat   (inspect_reader: mode inspect-reader)
//
// and they are pinned by SHA-256 into the Wazuh version-transaction journal (kjelly/pilot#502,
// TestRegression_WazuhJournalPinnedHelpersKeepTheirBytes). pilot-siem-relp-check and
// pilot-wazuh-heartbeat cannot change at all; pilot-wazuh-delivery changes only together with a
// HELPER_SUCCESSORS entry of the coordinator (kjelly/pilot#593 added the first one, for its preview
// cleanup census, and did not touch check_local): the systemctl calls inside all three stay without
// TZ=UTC. They inherit the environment of whoever starts
// them, so the fix is in the callers: every invocation of one of them in a mode that reads the start
// time runs under TZ=UTC. This lint is that rule, repo-wide, for the callers it can see:
// playbooks/**, scripts/**, the markdown specs of docs/verification/ and the non-test Go code
// (systemdScanFiles, the scope of the #408 lint).
//
// What counts as TZ=UTC: for a shell command, `TZ=UTC` (quoted or not), alone or after `env`, among
// the assignments in front of the helper on the same command, inside `sh -c '...'` as well, and
// after `sudo` only through `env` (`sudo env TZ=UTC helper`: sudo's own environment handling is not
// something a spec row should depend on; `sudo TZ=UTC helper` is not recognised); for a YAML
// argument list, `env, TZ=UTC` in front of the program or an `environment:` of the task, a block or
// a play with `TZ: UTC`; for a Python argument list, `'env', 'TZ=UTC'` right in front of the program
// or `'TZ': 'UTC'`/`TZ='UTC'` inside the same call.
//
// What it reads: the program name `pilot-siem-relp-check`, `pilot-wazuh-delivery` or
// `pilot-wazuh-heartbeat` (with or without its /usr/local/libexec/ path) followed, on the same shell
// command or in the same argument list, by one of the helper's start-time modes
// (pinnedHelperTimestampModes). A mode that does not read the start time (`material`, `delivery`,
// `inject`, `runtime`, `preflight`, `preview-pin`, ...) is not a site. An argument list whose mode
// is a Jinja expression, and a Python mode built by string concatenation (`'" + role + "'`), may
// be any mode, so it is a site. What it does not see: a helper started through a variable, a
// program path assembled at run time, and a Python call that runs the helper in-process (runpy: see
// TestRegression_SiemQueueCheckRunsThePinnedTransportCheckUnderUTC) or through an environment built
// outside the call. The coordinator (wazuh-transaction.py) starts the helpers through Runner.run
// and has its own test (TestRegression_WazuhCoordinatorRunsPinnedHelpersUnderUTC).

// pinnedHelperTimestampModes lists, per helper, the modes that reach the start-time read.
var pinnedHelperTimestampModes = map[string][]string{
	"pilot-siem-relp-check": {"pending", "receiver", "sender", "sender-config"},
	"pilot-wazuh-delivery":  {"local"},
	"pilot-wazuh-heartbeat": {"inspect-reader"},
}

// pinnedHelperSite is one invocation of a pinned helper in a mode that reads the start time.
type pinnedHelperSite struct {
	loc, helper, mode string
	// utc is true when the invocation runs under TZ=UTC.
	utc bool
}

var (
	// pinnedHelperRe finds a program name: group 1 is the token with its path, group 2 the name.
	pinnedHelperRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])((?:/usr/local/libexec/|\.\./files/)?(pilot-siem-relp-check|pilot-wazuh-delivery|pilot-wazuh-heartbeat))(?:[^A-Za-z0-9_-]|$)`)
	// pinnedModeRe reads the word after the name: optional closing quote, separators and opening quote.
	pinnedModeRe = regexp.MustCompile(`^['"]?[ \t]*,?[ \t]*['"]?[ \t]*([A-Za-z][A-Za-z-]*)`)
	// pinnedConcatRe is a Python mode built by string concatenation: `check','" + role + "'`.
	pinnedConcatRe = regexp.MustCompile(`^'[ \t]*,[ \t]*'"[ \t]*\+[ \t]*[A-Za-z_]\w*[ \t]*\+`)
	// pinnedShCRe is the start of the command string of `sh -c '...'`.
	pinnedShCRe = regexp.MustCompile(`[ \t]-c[ \t]+['"]`)
	// pinnedPyEnvKwargRe is TZ set to UTC as an environment mapping entry or keyword argument inside
	// the call that starts the helper (env={..., 'TZ': 'UTC'} or env=dict(..., TZ='UTC')). The quoted
	// word 'TZ=UTC' is not accepted here: in front of some other program it proves nothing.
	pinnedPyEnvKwargRe = regexp.MustCompile("[\"'`]TZ[\"'`]\\s*:\\s*[\"'`]UTC[\"'`]|\\bTZ\\s*=\\s*[\"'`]UTC[\"'`]")
	// pinnedPyEnvPrefixRe is `'env', 'TZ=UTC',` right in front of a program in a Python list.
	pinnedPyEnvPrefixRe = regexp.MustCompile(`['"]env['"][ \t\r\n]*,[ \t\r\n]*['"]TZ=UTC['"][ \t\r\n]*,[ \t\r\n]*['"]?$`)
)

func pinnedIsTimestampMode(helper, word string) bool {
	for _, m := range pinnedHelperTimestampModes[helper] {
		if m == word {
			return true
		}
	}
	return false
}

// pinnedShellEnvUTC reports whether the shell command that starts at pos (the program of a helper)
// runs under TZ=UTC: between the start of the command and the program there are only `sudo` (with
// its options), `env` and variable assignments, one of them TZ=UTC, and with `sudo` in front the
// assignment comes after an `env`.
func pinnedShellEnvUTC(text string, pos int) bool {
	start := strings.LastIndexAny(text[:pos], "\n;|&(`{")
	pre := text[start+1 : pos]
	if locs := pinnedShCRe.FindAllStringIndex(pre, -1); len(locs) > 0 {
		pre = pre[locs[len(locs)-1][1]:]
	}
	sudo, envAfterSudo, found := false, false, false
	for _, w := range strings.Fields(pre) {
		switch {
		case w == "sudo":
			sudo = true
		case w == "env":
			if sudo {
				envAfterSudo = true
			}
		case strings.HasPrefix(w, "-"):
		case systemdTZUTCWord.MatchString(w):
			if !sudo || envAfterSudo {
				found = true
			}
		case systemdEnvAssignRe.MatchString(w):
		default:
			return false
		}
	}
	return found
}

// pinnedScanText returns the start-time invocations in one piece of text whose first line is line
// first of the file loc. envUTC is true when something around the text (a YAML task's
// `environment:`) sets TZ=UTC.
func pinnedScanText(loc string, first int, text string, envUTC bool) []pinnedHelperSite {
	text = systemdPrepare(text)
	var sites []pinnedHelperSite
	for _, m := range pinnedHelperRe.FindAllStringSubmatchIndex(text, -1) {
		pos, helper, end := m[2], text[m[4]:m[5]], m[5]
		rest := text[end:]
		mode := ""
		if mm := pinnedModeRe.FindStringSubmatch(rest); mm != nil && pinnedIsTimestampMode(helper, mm[1]) {
			mode = mm[1]
		} else if pinnedConcatRe.MatchString(rest) {
			mode = "<concatenated>"
		}
		if mode == "" {
			continue
		}
		utc := envUTC || pinnedShellEnvUTC(text, pos) || pinnedPyEnvPrefixRe.MatchString(text[:pos]) || pinnedPyEnvKwargRe.MatchString(systemdCallSpan(text, pos))
		sites = append(sites, pinnedHelperSite{
			loc: fmt.Sprintf("%s:%d", loc, first+strings.Count(text[:pos], "\n")), helper: helper, mode: mode, utc: utc,
		})
	}
	return sites
}

// pinnedScanYAML reads a YAML file by its decoded scalars (a folded or block scalar reads as one
// command) and by its sequences (an argument list). A task, block or play whose `environment:` sets
// TZ=UTC covers everything inside it. ok is false when the file is not YAML.
func pinnedScanYAML(loc string, raw []byte) ([]pinnedHelperSite, bool) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, false
	}
	var sites []pinnedHelperSite
	var walk func(n *yaml.Node, envUTC bool)
	walk = func(n *yaml.Node, envUTC bool) {
		envUTC = envUTC || systemdMappingEnvUTC(n)
		switch n.Kind {
		case yaml.ScalarNode:
			first := n.Line
			if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
				first++
			}
			sites = append(sites, pinnedScanText(loc, first, n.Value, envUTC)...)
		case yaml.SequenceNode:
			vals := make([]string, len(n.Content))
			for i, c := range n.Content {
				if c.Kind == yaml.ScalarNode {
					vals[i] = c.Value
				}
			}
			for i := 0; i+1 < len(vals); i++ {
				for helper, modes := range pinnedHelperTimestampModes {
					if vals[i] != helper && !strings.HasSuffix(vals[i], "/"+helper) {
						continue
					}
					next := vals[i+1]
					site := false
					switch {
					case strings.Contains(next, "{{"):
						// A mode chosen by a template may be any mode.
						site = true
					default:
						for _, m := range modes {
							site = site || next == m
						}
					}
					if site {
						sites = append(sites, pinnedHelperSite{
							loc: fmt.Sprintf("%s:%d", loc, n.Content[i].Line), helper: helper, mode: next,
							utc: envUTC || systemdArgvPrefixUTC(vals[:i]),
						})
					}
				}
			}
		}
		for _, c := range n.Content {
			walk(c, envUTC)
		}
	}
	walk(&doc, false)
	return sites, true
}

// pinnedScanFile scans one file: YAML by structure, everything else as text.
func pinnedScanFile(rel string, raw []byte) []pinnedHelperSite {
	if strings.HasSuffix(rel, ".yml") || strings.HasSuffix(rel, ".yaml") {
		if sites, ok := pinnedScanYAML(rel, raw); ok {
			return sites
		}
	}
	return pinnedScanText(rel, 1, string(raw), false)
}

// pinnedCallerSkip lists the files the generic scan does not read, each with the test that does.
var pinnedCallerSkip = map[string]string{
	"playbooks/apply/files/wazuh-transaction.py": "starts the helpers through Runner.run with a per-call env: TestRegression_WazuhCoordinatorRunsPinnedHelpersUnderUTC",
}

// pinnedCallerAllowlist is a ratchet: key "<file>::<number of violating invocations>".
const pinnedDeliveryReason = "pilot-wazuh-delivery runs pilot-siem-relp-check sender-config itself (check_local) and inherits its environment: it runs under the TZ=UTC that this lint demands of the callers of `pilot-wazuh-delivery local`; the helper's digest is pinned into the Wazuh transaction journal (kjelly/pilot#502) and changes only through a coordinator HELPER_SUCCESSORS entry (kjelly/pilot#593 added one for the preview cleanup census, not for check_local), so the call does not carry its own TZ=UTC (kjelly/pilot#534, the helper-side option stays out of scope)"

var pinnedCallerAllowlist = map[string]string{
	"playbooks/files/pilot-wazuh-delivery::1": pinnedDeliveryReason,
}

// pinnedCallerProblems compares the violating invocations per file with the allowlist.
func pinnedCallerProblems(violations map[string][]string, allow map[string]string) []string {
	var problems []string
	for file, locs := range violations {
		if len(locs) == 0 {
			continue
		}
		key := fmt.Sprintf("%s::%d", file, len(locs))
		if _, ok := allow[key]; !ok {
			problems = append(problems, fmt.Sprintf("%s: a pinned start-time helper (pilot-siem-relp-check pending|receiver|sender|sender-config, pilot-wazuh-delivery local, pilot-wazuh-heartbeat inspect-reader) is started without TZ=UTC; its `systemctl show` text then ends in the local zone's abbreviation, which uutils date reads from its own table, so a config newer than rsyslog can be judged current and rsyslog is not restarted. The helpers' bytes are pinned (kjelly/pilot#502): run them as `TZ=UTC helper ...` (`sudo env TZ=UTC helper ...` in a spec row, `env, TZ=UTC` in an argument list) and refuse a start time that is unreadable before the call (kjelly/pilot#534), or register %q with a reason", strings.Join(locs, ", "), key))
		}
	}
	for key := range allow {
		file, num, ok := strings.Cut(key, "::")
		n, err := strconv.Atoi(num)
		if !ok || err != nil || len(violations[file]) != n {
			problems = append(problems, fmt.Sprintf("allowlist entry %q is stale (the file now has %d such invocations): update or remove it", key, len(violations[file])))
		}
	}
	sort.Strings(problems)
	return problems
}

// TestRegression_PinnedStartTimeHelpersAreCalledUnderUTC is the repo-wide caller rule of
// kjelly/pilot#534.
func TestRegression_PinnedStartTimeHelpersAreCalledUnderUTC(t *testing.T) {
	files := systemdScanFiles(t, filepath.Join("..", ".."))
	violations := map[string][]string{}
	perFile := map[string]int{}
	compliant := 0
	for rel, raw := range files {
		if _, skip := pinnedCallerSkip[rel]; skip {
			continue
		}
		for _, s := range pinnedScanFile(rel, raw) {
			perFile[rel]++
			if s.utc {
				compliant++
				continue
			}
			violations[rel] = append(violations[rel], s.loc)
		}
	}
	for _, p := range pinnedCallerProblems(violations, pinnedCallerAllowlist) {
		t.Error(p)
	}
	// The scan must be seeing the invocations it exists for: the spec rows and the apply steps that
	// run the helpers, the retire task, the manual VM drivers, and the one helper-internal call.
	for rel, want := range map[string]int{
		"docs/verification/audit-log-forwarding.md":      1,
		"docs/verification/log-server.md":                1,
		"docs/verification/wazuh-manager.md":             1,
		"playbooks/apply/audit-log-forwarding-apply.yml": 1,
		"playbooks/apply/log-server-apply.yml":           2,
		"playbooks/apply/tasks/rsyslog-relp-retire.yml":  1,
		"playbooks/files/pilot-wazuh-delivery":           1,
		"scripts/siem-relp-lifecycle-test.py":            4,
		"scripts/siem-relp-restore-test.py":              2,
		"scripts/siem-relp-mtls-test.py":                 1,
	} {
		if perFile[rel] != want {
			t.Errorf("the scan found %d start-time helper invocations in %s, want %d: the scanner is broken or an invocation moved", perFile[rel], rel, want)
		}
	}
	if compliant < 12 {
		t.Errorf("only %d of the invocations run under TZ=UTC; the fixed callers are not being recognised", compliant)
	}
}

// TestPinnedHelperCallerLintFires is the negative control (AGENTS.md §5.12): what the lint reports
// and what it passes, on the spellings this repository uses, taken from the callers as they were
// before the fix (violations) and after (passes).
func TestPinnedHelperCallerLintFires(t *testing.T) {
	type tc struct {
		name string
		file string // the path decides how the text is read: .yml and .yaml by structure
		text string
		want int // violating invocations
		seen int // invocations that read the start time, violating or not
	}
	yamlShell := func(cmd string) string {
		return "- name: probe\n  ansible.builtin.shell:\n    executable: /bin/sh\n    cmd: |\n      true\n      " + cmd + "\n      true\n"
	}
	cases := []tc{
		// Violations.
		{"relp-check pending in a shell block (Step 9a before the fix)", "a.yml", yamlShell("/usr/local/libexec/pilot-siem-relp-check pending sender"), 1, 1},
		{"relp-check receiver after || (Step 7 before the fix)", "a.yml", yamlShell("/usr/local/libexec/pilot-siem-relp-check receiver || { echo not-listening; exit 0; }"), 1, 1},
		{"relp-check without its path", "a.yml", yamlShell("pilot-siem-relp-check sender"), 1, 1},
		{"single-line plain scalar", "a.yml", "- name: p\n  ansible.builtin.shell: /usr/local/libexec/pilot-siem-relp-check pending receiver\n", 1, 1},
		{"in a command substitution", "a.yml", yamlShell(`out=$(/usr/local/libexec/pilot-siem-relp-check sender-config)`), 1, 1},
		{"YAML argument list with a template mode (rsyslog-relp-retire before the fix)", "a.yml", "- ansible.builtin.command:\n    argv: [/usr/local/libexec/pilot-siem-relp-check, \"{{ 'receiver' if siem_tls_role == 'receiver' else 'sender-config' }}\"]\n", 1, 1},
		{"YAML argument list, flow, literal mode", "a.yml", "- ansible.builtin.command:\n    argv: [/usr/local/libexec/pilot-siem-relp-check, sender]\n", 1, 1},
		{"YAML argument list, block", "a.yml", "- ansible.builtin.command:\n    argv:\n      - /usr/local/libexec/pilot-siem-relp-check\n      - receiver\n", 1, 1},
		{"env of another zone", "a.yml", yamlShell("TZ=Asia/Taipei /usr/local/libexec/pilot-siem-relp-check pending sender"), 1, 1},
		{"TZ=UTC on an earlier command", "a.yml", yamlShell("TZ=UTC date; /usr/local/libexec/pilot-siem-relp-check pending sender"), 1, 1},
		{"exported earlier is not on the command", "a.yml", yamlShell("export TZ=UTC; /usr/local/libexec/pilot-siem-relp-check pending sender"), 1, 1},
		{"sudo TZ=UTC without env is not recognised", "a.yml", yamlShell("sudo TZ=UTC /usr/local/libexec/pilot-siem-relp-check sender"), 1, 1},
		{"YAML environment of another zone", "a.yml", "- name: p\n  environment:\n    TZ: Asia/Taipei\n  ansible.builtin.command:\n    argv: [/usr/local/libexec/pilot-siem-relp-check, sender]\n", 1, 1},
		{"YAML environment of a sibling task", "a.yml", "- name: a\n  environment:\n    TZ: UTC\n  ansible.builtin.command: true\n- name: b\n  ansible.builtin.command:\n    argv: [/usr/local/libexec/pilot-siem-relp-check, sender]\n", 1, 1},
		{"a Jinja block that hides the zone is not trusted", "a.yml", yamlShell("TZ={{ zone | default('UTC') }} /usr/local/libexec/pilot-siem-relp-check sender"), 1, 1},
		{"two invocations, one bad", "a.yml", yamlShell("TZ=UTC /usr/local/libexec/pilot-siem-relp-check pending sender\n      /usr/local/libexec/pilot-siem-relp-check receiver"), 1, 2},
		{"delivery local", "a.yml", yamlShell("/usr/local/libexec/pilot-wazuh-delivery local"), 1, 1},
		{"heartbeat inspect-reader", "a.yml", yamlShell("/usr/local/libexec/pilot-wazuh-heartbeat inspect-reader --cold"), 1, 1},
		{"spec row with sudo (audit-log-forwarding C22 before the fix)", "docs/verification/x.md", "| C22 | functional| x | 0 | sudo /usr/local/libexec/pilot-siem-relp-check sender; echo $? |\n", 1, 1},
		{"spec row sh -c (wazuh-manager C11 before the fix)", "docs/verification/x.md", "| C11 | forward | x | 0 | sh -c '/usr/local/libexec/pilot-wazuh-delivery local && echo 0 || echo 1' |\n", 1, 1},
		{"spec row with TZ in the wrong place", "docs/verification/x.md", "| C4 | config | x | 0 | sudo /usr/local/libexec/pilot-siem-relp-check receiver; TZ=UTC; echo $? |\n", 1, 1},
		{"python argument list (scripts/siem-relp-mtls-test.py before the fix)", "tool.py", "r=subprocess.run(['/usr/local/libexec/pilot-siem-relp-check','sender'],capture_output=True,text=True,timeout=20)\n", 1, 1},
		{"python argument list in a string (lifecycle driver before the fix)", "tool.py", "remote(host, \"import subprocess; subprocess.run(['/usr/local/libexec/pilot-siem-relp-check','sender'],check=True,timeout=35)\")\n", 1, 1},
		{"python mode built by concatenation (lifecycle driver before the fix)", "tool.py", "remote(host, \"import subprocess; subprocess.run(['/usr/local/libexec/pilot-siem-relp-check','\" + role + \"'],check=True,timeout=35)\")\n", 1, 1},
		{"python env of another zone", "tool.py", "subprocess.run(['/usr/local/libexec/pilot-siem-relp-check', 'sender'], env={'TZ': 'Asia/Taipei'})\n", 1, 1},
		{"python TZ=UTC in a different call", "tool.py", "subprocess.run(['date'], env={'TZ': 'UTC'})\nsubprocess.run(['/usr/local/libexec/pilot-siem-relp-check', 'sender'])\n", 1, 1},
		{"python env built outside the call", "tool.py", "env = {**os.environ, 'TZ': 'UTC'}\nsubprocess.run(['/usr/local/libexec/pilot-siem-relp-check', 'sender'], env=env)\n", 1, 1},
		{"python env in front of another program", "tool.py", "subprocess.run(['env', 'TZ=UTC', 'date', '/usr/local/libexec/pilot-siem-relp-check', 'sender'])\n", 1, 1},
		{"go exec.Command", "x.go", "exec.Command(\"/usr/local/libexec/pilot-siem-relp-check\", \"sender\").Run()\n", 1, 1},

		// Passes.
		{"TZ=UTC in front", "a.yml", yamlShell("TZ=UTC /usr/local/libexec/pilot-siem-relp-check pending sender"), 0, 1},
		{"TZ=\"UTC\"", "a.yml", yamlShell(`TZ="UTC" /usr/local/libexec/pilot-siem-relp-check sender`), 0, 1},
		{"env TZ=UTC", "a.yml", yamlShell("env TZ=UTC /usr/local/libexec/pilot-siem-relp-check sender"), 0, 1},
		{"TZ=UTC among other assignments", "a.yml", yamlShell("LC_ALL=C TZ=UTC /usr/local/libexec/pilot-siem-relp-check sender"), 0, 1},
		{"Step 7 after the fix", "a.yml", yamlShell("TZ=UTC /usr/local/libexec/pilot-siem-relp-check receiver || { echo not-listening; exit 0; }"), 0, 1},
		{"in a command substitution under TZ=UTC", "a.yml", yamlShell(`out=$(TZ=UTC /usr/local/libexec/pilot-siem-relp-check sender-config)`), 0, 1},
		{"single-line plain scalar under TZ=UTC", "a.yml", "- name: p\n  ansible.builtin.shell: TZ=UTC /usr/local/libexec/pilot-siem-relp-check pending receiver\n", 0, 1},
		{"YAML argument list with env TZ=UTC", "a.yml", "- ansible.builtin.command:\n    argv: [env, TZ=UTC, /usr/local/libexec/pilot-siem-relp-check, receiver]\n", 0, 1},
		{"YAML task environment", "a.yml", "- name: p\n  environment:\n    TZ: UTC\n  ansible.builtin.command:\n    argv: [/usr/local/libexec/pilot-siem-relp-check, sender]\n", 0, 1},
		{"YAML play environment covers its tasks", "a.yml", "- hosts: all\n  environment:\n    TZ: UTC\n  tasks:\n    - name: p\n      ansible.builtin.shell: /usr/local/libexec/pilot-siem-relp-check pending sender\n", 0, 1},
		{"material does not read the start time", "a.yml", "- ansible.builtin.command:\n    argv: [/usr/local/libexec/pilot-siem-relp-check, material, \"{{ siem_tls_role }}\"]\n", 0, 0},
		{"material in a shell command", "a.yml", yamlShell("/usr/local/libexec/pilot-siem-relp-check material sender"), 0, 0},
		{"delivery does not read the start time", "docs/verification/x.md", "| C1 | functional | x | 0 | sh -c '/usr/local/libexec/pilot-wazuh-delivery delivery && echo 0 || echo 1' |\n", 0, 0},
		{"heartbeat runtime and preflight do not", "a.yml", "- ansible.builtin.command:\n    argv: [/usr/local/libexec/pilot-wazuh-heartbeat, runtime, \"{{ t }}\"]\n- ansible.builtin.script: \"../files/pilot-wazuh-heartbeat preflight relp\"\n", 0, 0},
		{"preview-pin does not", "a.yml", yamlShell("../files/pilot-wazuh-delivery preview-pin '{}'"), 0, 0},
		{"a path is not an invocation", "a.yml", "- ansible.builtin.copy:\n    src: ../files/pilot-wazuh-delivery\n    dest: /usr/local/libexec/pilot-wazuh-delivery\n    mode: '0755'\n", 0, 0},
		{"a list of names is not an invocation", "a.yml", "- loop: [pilot-wazuh-heartbeat, pilot-wazuh-delivery, pilot-siem-relp-check]\n  ansible.builtin.stat: {path: x}\n", 0, 0},
		{"a tempfile prefix is not an invocation", "tool", "tempfile.TemporaryDirectory(prefix='pilot-wazuh-heartbeat-', dir='/etc/rsyslog.d')\n", 0, 0},
		{"a comment line", "a.yml", yamlShell("# /usr/local/libexec/pilot-siem-relp-check sender"), 0, 0},
		{"spec row with sudo env TZ=UTC", "docs/verification/x.md", "| C22 | functional| x | 0 | sudo env TZ=UTC /usr/local/libexec/pilot-siem-relp-check sender; echo $? |\n", 0, 1},
		{"spec row sh -c under TZ=UTC", "docs/verification/x.md", "| C11 | forward | x | 0 | sh -c 'TZ=UTC /usr/local/libexec/pilot-wazuh-delivery local && echo 0 || echo 1' |\n", 0, 1},
		{"python env prefix in the argument list", "tool.py", "r=subprocess.run(['env','TZ=UTC','/usr/local/libexec/pilot-siem-relp-check','sender'],capture_output=True,text=True,timeout=20)\n", 0, 1},
		{"python env prefix in a string", "tool.py", "remote(host, \"import subprocess; subprocess.run(['env','TZ=UTC','/usr/local/libexec/pilot-siem-relp-check','sender'],check=True,timeout=35)\")\n", 0, 1},
		{"python concatenated mode under env TZ=UTC", "tool.py", "remote(host, \"import subprocess; subprocess.run(['env','TZ=UTC','/usr/local/libexec/pilot-siem-relp-check','\" + role + \"'],check=True,timeout=35)\")\n", 0, 1},
		{"python env in the call", "tool.py", "subprocess.run(['/usr/local/libexec/pilot-siem-relp-check', 'sender'], env={**os.environ, 'TZ': 'UTC'})\n", 0, 1},
		{"python keyword TZ", "tool.py", "subprocess.run(['/usr/local/libexec/pilot-siem-relp-check', 'sender'], env=dict(os.environ, TZ='UTC'))\n", 0, 1},
		{"python in-process load is not an invocation", "tool", "transport = runpy.run_path('/usr/local/libexec/pilot-siem-relp-check')\n", 0, 0},
		{"go env prefix in the argument list", "x.go", "exec.Command(\"env\", \"TZ=UTC\", \"/usr/local/libexec/pilot-siem-relp-check\", \"sender\").Run()\n", 0, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sites := pinnedScanFile(c.file, []byte(c.text))
			bad := 0
			for _, s := range sites {
				if !s.utc {
					bad++
				}
			}
			if bad != c.want || len(sites) != c.seen {
				t.Errorf("found %d violating of %d invocations (%+v), want %d of %d\n%s", bad, len(sites), sites, c.want, c.seen, c.text)
			}
		})
	}

	// The ratchet: a new invocation fails, a registered one passes, a changed or stale entry fails.
	if p := pinnedCallerProblems(map[string][]string{"a.yml": {"a.yml:3"}}, nil); len(p) != 1 || !strings.Contains(p[0], "a.yml:3") {
		t.Errorf("a new violation went unnoticed: %v", p)
	}
	if p := pinnedCallerProblems(map[string][]string{"a.yml": {"a.yml:3"}}, map[string]string{"a.yml::1": "why"}); len(p) != 0 {
		t.Errorf("a registered file was flagged: %v", p)
	}
	if p := pinnedCallerProblems(map[string][]string{"a.yml": {"a.yml:3", "a.yml:9"}}, map[string]string{"a.yml::1": "why"}); len(p) != 2 {
		t.Errorf("a grown file must fail twice (the new count, the stale entry): %v", p)
	}
	if p := pinnedCallerProblems(map[string][]string{}, map[string]string{"a.yml::1": "why"}); len(p) != 1 || !strings.Contains(p[0], "stale") {
		t.Errorf("a stale entry went unnoticed: %v", p)
	}
}

// pinnedPySection returns the body of the Python function or method whose `def` line starts with
// header (the text after `def `): from its `def` line to the next `def` or `class` at the same or a
// lower indentation, or the end of the file.
func pinnedPySection(t *testing.T, src, header string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^([ \t]*)def ` + regexp.QuoteMeta(header))
	loc := re.FindStringSubmatchIndex(src)
	if loc == nil {
		t.Fatalf("no def %s in the source: the test is stale", header)
	}
	indent := src[loc[2]:loc[3]]
	next := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(indent) + `(?:def|class) `).FindStringIndex(src[loc[1]:])
	if next == nil {
		return src[loc[0]:]
	}
	return src[loc[0] : loc[1]+next[0]]
}

// TestRegression_SiemQueueCheckRunsThePinnedTransportCheckUnderUTC is the structural half of the
// guard on pilot-siem-queue-check, which loads pilot-siem-relp-check in-process (runpy) and calls
// its check_config, which runs the pinned service_state (`systemctl show ... ActiveEnterTimestamp`
// with whatever TZ the queue-check process has). The generic caller lint cannot see an in-process
// call, so the call must go through run_under_utc, and no other function of the loaded transport
// module may be used without being looked at. The behaviour half is
// TestRegression_SiemQueueCheckRunsThePinnedTransportCheckUnderUTCBehaviour.
func TestRegression_SiemQueueCheckRunsThePinnedTransportCheckUnderUTC(t *testing.T) {
	src := readRepoFile(t, "playbooks/files/pilot-siem-queue-check")
	body := pinnedPySection(t, src, "check(")
	if !strings.Contains(body, "run_under_utc(transport['check_config'], profile)") {
		t.Errorf("check() must call the pinned transport check as run_under_utc(transport['check_config'], profile) so that its systemctl reads the start time in UTC (kjelly/pilot#534)")
	}
	if strings.Contains(strings.Replace(body, "run_under_utc(transport['check_config'], profile)", "", 1), "transport['check_config']") {
		t.Errorf("check() uses transport['check_config'] outside run_under_utc: the pinned helper's start-time read runs in the local zone (kjelly/pilot#534)")
	}
	for _, m := range regexp.MustCompile(`transport\['(\w+)'\]`).FindAllStringSubmatch(body, -1) {
		if m[1] != "check_config" && m[1] != "read_profile" {
			t.Errorf("check() uses transport[%q] of the pinned helper: does it read the start time? run it under run_under_utc and register it here (kjelly/pilot#534)", m[1])
		}
	}
	helper := pinnedPySection(t, src, "run_under_utc(")
	for _, want := range []string{"os.environ['TZ'] = 'UTC'", "finally:"} {
		if !strings.Contains(helper, want) {
			t.Errorf("run_under_utc must contain %q: it sets TZ=UTC for the call and restores the old value", want)
		}
	}
}

// TestRegression_WazuhCoordinatorRunsPinnedHelpersUnderUTC is the structural half of the guard on
// the coordinator (playbooks/apply/files/wazuh-transaction.py), which starts the pinned helpers
// through Runner.run: Reader.observe (pilot-wazuh-heartbeat inspect-reader), Reader.local and
// ReplayReceipt.operation (pilot-wazuh-delivery local, which also runs the relp-check
// sender-config). Each passes env=PINNED_HELPER_ENV (TZ=UTC) for that call only: Runner.run does not
// change the environment of any other command. The behaviour half, over the real Runner.run and the
// real call sites, is in internal/spec/testdata/wazuh_reader_test.py.
func TestRegression_WazuhCoordinatorRunsPinnedHelpersUnderUTC(t *testing.T) {
	src := readRepoFile(t, "playbooks/apply/files/wazuh-transaction.py")
	if n := strings.Count(src, "env=PINNED_HELPER_ENV"); n != 3 {
		t.Errorf("the coordinator passes env=PINNED_HELPER_ENV %d times, want 3 (Reader.observe, Reader.local, ReplayReceipt.operation): a new place that starts a pinned helper needs it too, and this count (kjelly/pilot#534)", n)
	}
	if !regexp.MustCompile(`(?m)^PINNED_HELPER_ENV = \{'TZ': 'UTC'\}$`).MatchString(src) {
		t.Errorf("the coordinator must define PINNED_HELPER_ENV = {'TZ': 'UTC'}")
	}
	for _, c := range []struct{ header, name, call string }{
		{"observe(self, loaded=True)", "observe", "return self.r.json(argv, timeout=40, env=PINNED_HELPER_ENV,"},
		{"local(", "local", "self.r.run(argv,timeout=50,env=PINNED_HELPER_ENV,"},
	} {
		if body := pinnedPySection(t, src, c.header); !strings.Contains(body, c.call) {
			t.Errorf("Reader.%s must start the pinned helper with %q", c.name, c.call)
		}
	}
	operation := pinnedPySection(t, src, "operation(")
	if !strings.Contains(operation, "self.r.run(['/usr/local/libexec/pilot-wazuh-delivery', 'local'], timeout=50, env=PINNED_HELPER_ENV,") {
		t.Errorf("ReplayReceipt.operation must start `pilot-wazuh-delivery local` with env=PINNED_HELPER_ENV")
	}
	run := pinnedPySection(t, src, "run(self, argv, cwd")
	for _, want := range []string{"def run(self, argv, cwd=None, allowed=(0,), timeout=900, input=None, operation=None, env=None):", "{**os.environ, 'LC_ALL': 'C', **(env or {})}"} {
		if !strings.Contains(run, want) {
			t.Errorf("Runner.run must contain %q: the TZ is applied to the one call that asks for it, not to every command", want)
		}
	}
	// The coordinator names a pinned helper program with a start-time mode in no argument list this
	// test does not know (comment lines do not count).
	var code []string
	for _, line := range strings.Split(src, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			code = append(code, line)
		}
	}
	text := strings.Join(code, "\n")
	var execs int
	for _, m := range pinnedHelperRe.FindAllStringSubmatchIndex(text, -1) {
		rest := text[m[5]:]
		if mm := pinnedModeRe.FindStringSubmatch(rest); mm != nil && pinnedIsTimestampMode(text[m[4]:m[5]], mm[1]) {
			execs++
		}
	}
	// The two literal argument lists (Reader.local and ReplayReceipt.operation); observe builds its
	// argument list from a variable and `preview_argv`.
	if execs != 2 {
		t.Errorf("the coordinator has %d literal start-time helper invocations, want 2: a new one needs env=PINNED_HELPER_ENV and an entry in this test (kjelly/pilot#534)", execs)
	}
}
