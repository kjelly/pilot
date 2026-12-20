package spec

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// kjelly/pilot#408: `systemctl show -p ActiveEnterTimestamp --value` prints the time in the local
// zone and ends it with that zone's abbreviation ("... CST" under Asia/Taipei). The probes hand
// that text to `date -d`, and date reads an abbreviation from its own table, not from TZ: uutils
// date (the Ubuntu 25.10+ default) reads CST as US Central, 50400 s (14 h) off for Asia/Taipei,
// GNU date reads the abbreviations of the current TZ first and gets it right. A service that
// started 3 s ago was then "older" than a config written an hour ago and the reverse, depending on
// the zone and on which date was installed. The same probes also treated an empty answer (a unit
// that was never active, or a systemctl that failed inside `$(...)`) as success: `date -d ""` is
// midnight today with exit status 0, so any file older than today's midnight was judged current.
//
// The fix runs systemctl under TZ=UTC, which makes every systemd version print `... UTC`, and
// refuses a start time that does not end in UTC. It does not rely on `--timestamp`: upstream
// `systemctl show` applied that option only from systemd 251 (a59e5c625d); the v249 and v250
// stable branches backported it in 249.11 and 250.4, so Ubuntu 22.04's 249.11 honours it
// (captured on a VM: `--timestamp=us+utc` prints `... UTC`). 247, 248, 249.0-249.10 and
// 250.0-250.3 accept the option and ignore it (from the upstream source; not observed on a host),
// 239 rejects it, and `unix` exists only from 251 and carries whole seconds where the probes
// compare at 500 ms. TZ=UTC makes every version print UTC whatever a distribution backported, so
// the probes do not depend on any of that. This
// lint is the class: in playbooks/**, docs/verification/*.md, scripts/** and the non-test Go code, a
// `systemctl show` that names a realtime `...Timestamp` property (not the `...TimestampMonotonic`
// ones, which are plain integers) must run under TZ=UTC. Whatever `--timestamp` says does not count,
// alone or together with TZ=UTC. The lint reads only the systemctl side: that the probe refuses an
// answer that does not end in UTC, and what each probe prints then, is the behaviour tests'
// (systemd_timestamp_utc_behavior_test.go).
//
// What counts as TZ=UTC: for a shell command, `TZ=UTC` (quoted or not) among the variable
// assignments or `env` in front of `systemctl` on the same command (not an earlier `export`, not
// behind `sudo`); for an argument list, `'TZ': 'UTC'`, `TZ='UTC'` or an `env`-style `"TZ=UTC"`
// element inside the same call (or, with no call around it, the same list); for a YAML task, an
// `environment:` of the task, a block or a play with `TZ: UTC`, or `env, TZ=UTC` in front of
// `systemctl` in the argv list.
//
// What it reads: a shell command (`systemctl [options] show`, its words up to the first control
// operator outside quotes; YAML files by their decoded scalars, so folded and block scalars read
// as the shell sees them, Jinja blocks neutralised, whole-line comments dropped), a YAML list that
// is an argv (`[systemctl, show, ...]`), and a Python or Go argument list (`'systemctl', 'show',
// ...` up to the closing bracket). What it does not see: a property named by a variable (`-p "$p"`),
// `systemctl show` without -p whose whole output is parsed afterwards, a command assembled from
// pieces at run time, an environment set outside the call (a Go `cmd.Env`, a Python `env` variable
// built earlier: write the TZ into the call), `systemctl` reached through `sudo -u`/`env`
// argument lists that are not adjacent to `show`, and which of two `TZ=` assignments on the same
// command wins (the shell takes the last one; the lint only looks for TZ=UTC among them).

// systemdTimestampSite is one `systemctl show` command that names a realtime Timestamp property.
type systemdTimestampSite struct {
	loc   string
	props []string
	// utc is true when the command runs under TZ=UTC.
	utc bool
}

// compliant is true when the stamp is read in UTC.
func (s systemdTimestampSite) compliant() bool { return s.utc }

var (
	systemdJinjaRe    = regexp.MustCompile(`(?s)\{#.*?#\}|\{%.*?%\}|\{\{.*?\}\}`)
	systemdShellShow  = regexp.MustCompile(`\bsystemctl((?:[ \t]+-[^\s'"]+)*)[ \t]+show\b`)
	systemdArgvShow   = regexp.MustCompile("[\"'`]systemctl[\"'`][ \\t\\r\\n]*,(?:[ \\t\\r\\n]*[\"'`]-[^\"'`]*[\"'`][ \\t\\r\\n]*,)*[ \\t\\r\\n]*[\"'`]show[\"'`]")
	systemdTimestampP = regexp.MustCompile(`[A-Za-z]\w*Timestamp\b`)
	// systemdTZUTCWord is a shell word that sets TZ to UTC; systemdEnvAssignRe any assignment.
	systemdTZUTCWord   = regexp.MustCompile(`^TZ=(UTC|'UTC'|"UTC")$`)
	systemdEnvAssignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	// systemdArgvTZUTC is TZ set to UTC inside an argument list: a mapping entry ('TZ': 'UTC'), a
	// keyword or assignment (TZ='UTC') or an env-style element ("TZ=UTC").
	systemdArgvTZUTC = regexp.MustCompile("[\"'`]TZ[\"'`]\\s*:\\s*[\"'`]UTC[\"'`]|\\bTZ\\s*=\\s*[\"'`]UTC[\"'`]|[\"'`]TZ=UTC[\"'`]")
)

// systemdShellEnvUTC reports whether the command that starts at pos runs under TZ=UTC: between the
// previous command boundary and the command there are only `env` and variable assignments, and one
// of them is TZ=UTC.
func systemdShellEnvUTC(text string, pos int) bool {
	start := strings.LastIndexAny(text[:pos], "\n;|&(`{")
	found := false
	for _, w := range strings.Fields(text[start+1 : pos]) {
		switch {
		case systemdTZUTCWord.MatchString(w):
			found = true
		case w == "env" || systemdEnvAssignRe.MatchString(w):
		default:
			return false
		}
	}
	return found
}

// systemdCallSpan returns the text of the call that contains pos (its parentheses included), or,
// when no call encloses it, of the outermost list or mapping around it; "" when nothing does.
func systemdCallSpan(text string, pos int) string {
	open, depth := -1, 0
	for i := pos - 1; i >= 0; i-- {
		switch text[i] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			if depth > 0 {
				depth--
				continue
			}
			open = i
			if text[i] == '(' {
				i = -1
			}
		}
	}
	if open < 0 {
		return ""
	}
	depth = 0
	for i := open; i < len(text); i++ {
		switch c := text[i]; c {
		case '\'', '"', '`':
			for i++; i < len(text) && text[i] != c; i++ {
				if text[i] == '\\' && c != '`' {
					i++
				}
			}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return text[open : i+1]
			}
		}
	}
	return text[open:]
}

// systemdArgvEnvUTC reports whether the argument list that starts at pos runs under TZ=UTC: the
// call (or list) around it says so.
func systemdArgvEnvUTC(text string, pos int) bool {
	return systemdArgvTZUTC.MatchString(systemdCallSpan(text, pos))
}

// systemdPrepare neutralises what the shell would not read as part of a command: Jinja blocks ({{ }}
// becomes a harmless word, {% %} and {# #} vanish, line breaks kept) and whole-line comments.
func systemdPrepare(text string) string {
	text = systemdJinjaRe.ReplaceAllStringFunc(text, func(block string) string {
		keep := strings.Repeat("\n", strings.Count(block, "\n"))
		if strings.HasPrefix(block, "{{") {
			return "J" + keep
		}
		return keep
	})
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			lines[i] = ""
		}
	}
	return strings.Join(lines, "\n")
}

// systemdShellWords splits the shell command at the start of text into words, stopping at the first
// control operator outside quotes. A backslash-newline is a continuation.
func systemdShellWords(text string) []string {
	var words []string
	var cur strings.Builder
	has := false
	var quote byte
	flush := func() {
		if has {
			words = append(words, cur.String())
			cur.Reset()
			has = false
		}
	}
loop:
	for i := 0; i < len(text); i++ {
		c := text[i]
		if quote != 0 {
			switch {
			case c == quote:
				quote = 0
			case c == '\\' && quote == '"' && i+1 < len(text):
				i++
				cur.WriteByte(text[i])
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote, has = c, true
		case '\\':
			if i+1 < len(text) {
				i++
				if text[i] == '\n' {
					flush()
				} else {
					cur.WriteByte(text[i])
					has = true
				}
			}
		case ' ', '\t', '\r':
			flush()
		case '\n', ';', '|', '&', ')', '`', '>', '<':
			flush()
			break loop
		default:
			cur.WriteByte(c)
			has = true
		}
	}
	flush()
	return words
}

// systemdArgvLiterals reads the string literals of the argument list that continues at text (just
// after the "show" element) up to its closing bracket: Python '…' and "…", Go "…" and `…`, nested
// brackets skipped, comments to the end of the line skipped.
func systemdArgvLiterals(text string) []string {
	var lits []string
	depth := 0
	for i := 0; i < len(text); i++ {
		switch c := text[i]; c {
		case '\'', '"', '`':
			var b strings.Builder
			j := i + 1
			for ; j < len(text) && text[j] != c; j++ {
				if text[j] == '\\' && c != '`' && j+1 < len(text) {
					j++
				}
				b.WriteByte(text[j])
			}
			lits = append(lits, b.String())
			i = j
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return lits
			}
			depth--
		case '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case '/':
			if i+1 < len(text) && text[i+1] == '/' {
				for i < len(text) && text[i] != '\n' {
					i++
				}
			}
		}
	}
	return lits
}

// systemdSiteOf evaluates the words after `systemctl show`; utc is whether the command runs under
// TZ=UTC. Whatever `--timestamp` says is not read: it is not evidence of UTC on every systemd
// (not applied before 249.11/250.4 in the stable branches, 251 upstream).
func systemdSiteOf(loc string, words []string, utc bool) (systemdTimestampSite, bool) {
	site := systemdTimestampSite{loc: loc, utc: utc}
	for _, w := range words {
		site.props = append(site.props, systemdTimestampP.FindAllString(w, -1)...)
	}
	return site, len(site.props) > 0
}

// systemdScanText returns the realtime-Timestamp `systemctl show` commands in one piece of text whose
// first line is line first of the file loc: shell commands and, when argv is set, Python/Go argument
// lists. envUTC is true when something around the text (a YAML task's `environment:`) sets TZ=UTC.
func systemdScanText(loc string, first int, text string, argv, envUTC bool) []systemdTimestampSite {
	text = systemdPrepare(text)
	line := func(pos int) int { return first + strings.Count(text[:pos], "\n") }
	var sites []systemdTimestampSite
	for _, m := range systemdShellShow.FindAllStringIndex(text, -1) {
		if s, ok := systemdSiteOf(fmt.Sprintf("%s:%d", loc, line(m[0])), systemdShellWords(text[m[1]:]), envUTC || systemdShellEnvUTC(text, m[0])); ok {
			sites = append(sites, s)
		}
	}
	if argv {
		for _, m := range systemdArgvShow.FindAllStringIndex(text, -1) {
			if s, ok := systemdSiteOf(fmt.Sprintf("%s:%d", loc, line(m[0])), systemdArgvLiterals(text[m[1]:]), envUTC || systemdArgvEnvUTC(text, m[0])); ok {
				sites = append(sites, s)
			}
		}
	}
	return sites
}

// systemdMappingEnvUTC is true when the mapping has an `environment:` that sets TZ to UTC.
func systemdMappingEnvUTC(n *yaml.Node) bool {
	if n.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		env := n.Content[i+1]
		if n.Content[i].Value != "environment" || env.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(env.Content); j += 2 {
			if env.Content[j].Value == "TZ" && env.Content[j+1].Value == "UTC" {
				return true
			}
		}
	}
	return false
}

// systemdArgvPrefixUTC is true when the elements right before the program, up to the first one that is
// neither `env` nor an assignment, include TZ=UTC.
func systemdArgvPrefixUTC(before []string) bool {
	for i := len(before) - 1; i >= 0; i-- {
		switch {
		case systemdTZUTCWord.MatchString(before[i]):
			return true
		case before[i] == "env" || systemdEnvAssignRe.MatchString(before[i]):
		default:
			return false
		}
	}
	return false
}

// systemdScanYAML reads a YAML file by its decoded scalars (a folded or block scalar reads as one
// command) and by its sequences (an argv list). A task, block or play whose `environment:` sets
// TZ=UTC covers everything inside it. ok is false when the file is not YAML.
func systemdScanYAML(loc string, raw []byte) ([]systemdTimestampSite, bool) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, false
	}
	var sites []systemdTimestampSite
	var walk func(n *yaml.Node, envUTC bool)
	walk = func(n *yaml.Node, envUTC bool) {
		at := fmt.Sprintf("%s:%d", loc, n.Line)
		envUTC = envUTC || systemdMappingEnvUTC(n)
		switch n.Kind {
		case yaml.ScalarNode:
			// A block scalar's text starts on the line after its indicator.
			first := n.Line
			if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
				first++
			}
			sites = append(sites, systemdScanText(loc, first, n.Value, false, envUTC)...)
		case yaml.SequenceNode:
			var vals []string
			for _, c := range n.Content {
				if c.Kind != yaml.ScalarNode {
					vals = append(vals, "")
					continue
				}
				vals = append(vals, c.Value)
			}
			for i := 0; i+1 < len(vals); i++ {
				if vals[i] != "systemctl" {
					continue
				}
				j := i + 1
				for j < len(vals) && strings.HasPrefix(vals[j], "-") {
					j++
				}
				if j < len(vals) && vals[j] == "show" {
					if s, ok := systemdSiteOf(at, vals[j+1:], envUTC || systemdArgvPrefixUTC(vals[:i])); ok {
						sites = append(sites, s)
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

// systemdScanFile scans one file: YAML by structure, everything else as text.
func systemdScanFile(rel string, raw []byte) []systemdTimestampSite {
	if strings.HasSuffix(rel, ".yml") || strings.HasSuffix(rel, ".yaml") {
		if sites, ok := systemdScanYAML(rel, raw); ok {
			return sites
		}
	}
	return systemdScanText(rel, 1, string(raw), true, false)
}

// systemdScanRoots lists what the repo-wide test reads, relative to the repository root: every
// file under playbooks/ and scripts/, the markdown specs of docs/verification/, and the non-test Go
// files of cmd/ and internal/.
func systemdScanFiles(t *testing.T, root string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	add := func(rel string, want func(rel string) bool) {
		dir := filepath.Join(root, filepath.FromSlash(rel))
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			r, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			r = filepath.ToSlash(r)
			if !want(r) {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if bytes.IndexByte(raw, 0) >= 0 {
				return nil
			}
			files[r] = raw
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	all := func(string) bool { return true }
	add("playbooks", all)
	add("scripts", all)
	add("docs/verification", func(r string) bool { return strings.HasSuffix(r, ".md") && strings.Count(r, "/") == 2 })
	goCode := func(r string) bool { return strings.HasSuffix(r, ".go") && !strings.HasSuffix(r, "_test.go") }
	add("cmd", goCode)
	add("internal", goCode)
	return files
}

// systemdTimestampAllowlist is a ratchet: key "<file>::<number of violating commands>". The three
// helpers below are pinned by SHA-256 into the unfinished Wazuh version-transaction journal that an
// already-deployed pilot wrote (kjelly/pilot#502, TestRegression_WazuhJournalPinnedHelpersKeepTheirBytes):
// recovery refuses a journal whose pinned helper differs from the tracked source, so a one-byte
// change strands a held host, unless the coordinator declares the new digest the one successor of the
// old (HELPER_SUCCESSORS, kjelly/pilot#593: a single entry, for the preview cleanup census of
// pilot-wazuh-delivery, which did not touch the `systemctl show` of check_local). They keep the
// `--timestamp=us` they shipped with (no TZ=UTC) until someone gives that read a successor entry too;
// the same fix then applies to them. Until then
// their callers carry the fix (kjelly/pilot#534): every place that starts one of them in a mode that
// reads the start time runs it under TZ=UTC and refuses an unreadable start time itself, and
// TestRegression_PinnedStartTimeHelpersAreCalledUnderUTC
// (pinned_helper_callers_utc_regression_test.go) fails for a caller that does not. A new
// violating command, or a file whose count changes (up or down), fails: run systemctl under TZ=UTC,
// or fix the count here with a reason. Each of the three has one site.
const systemdPinnedReason = "pinned by SHA-256 into the Wazuh transaction journal (kjelly/pilot#502): a changed byte strands a held host; kjelly/pilot#534 runs every caller of it under TZ=UTC (TestRegression_PinnedStartTimeHelpersAreCalledUnderUTC) and the caller refuses an unreadable start time, so drop this entry together with a HELPER_SUCCESSORS entry that changes this read (kjelly/pilot#502, #593; kjelly/pilot#408 left it)"

var systemdTimestampAllowlist = map[string]string{
	"playbooks/files/pilot-siem-relp-check::1": systemdPinnedReason,
	"playbooks/files/pilot-wazuh-delivery::1":  systemdPinnedReason,
	"playbooks/files/pilot-wazuh-heartbeat::1": systemdPinnedReason,
}

// systemdTimestampProblems compares the violating commands per file with the allowlist.
func systemdTimestampProblems(violations map[string][]string, allow map[string]string) []string {
	var problems []string
	for file, locs := range violations {
		if len(locs) == 0 {
			continue
		}
		key := fmt.Sprintf("%s::%d", file, len(locs))
		if _, ok := allow[key]; !ok {
			problems = append(problems, fmt.Sprintf("%s: `systemctl show` reads a realtime time stamp without TZ=UTC; the default text ends in the local zone's abbreviation, which date(1) reads from its own table (uutils reads CST as US Central), and an empty answer is read as midnight today; run systemctl under TZ=UTC (--timestamp is not evidence: not every systemd applies it) and refuse anything that does not end in UTC (kjelly/pilot#408), or register %q with a reason", strings.Join(locs, ", "), key))
		}
	}
	for key := range allow {
		file, num, ok := strings.Cut(key, "::")
		n, err := strconv.Atoi(num)
		if !ok || err != nil || len(violations[file]) != n {
			problems = append(problems, fmt.Sprintf("allowlist entry %q is stale (the file now has %d such commands): update or remove it", key, len(violations[file])))
		}
	}
	sort.Strings(problems)
	return problems
}

// TestRegression_SystemdRealtimeTimestampsAreReadInUTC is the repo-wide rule of kjelly/pilot#408.
func TestRegression_SystemdRealtimeTimestampsAreReadInUTC(t *testing.T) {
	files := systemdScanFiles(t, filepath.Join("..", ".."))
	violations := map[string][]string{}
	compliant, total := 0, 0
	for rel, raw := range files {
		for _, s := range systemdScanFile(rel, raw) {
			total++
			if s.compliant() {
				compliant++
				continue
			}
			violations[rel] = append(violations[rel], s.loc)
		}
	}
	for _, p := range systemdTimestampProblems(violations, systemdTimestampAllowlist) {
		t.Error(p)
	}
	// The scan must be seeing the commands it exists for: the probes of the fix (shell in YAML, two
	// commands each, with --timestamp=us and without, and a Python argument list), and the three
	// pinned helpers.
	if total < 16 {
		t.Errorf("the scan found %d realtime-timestamp `systemctl show` commands, want at least 16 (twelve in the six playbook probes, one in queue-check and the three pinned helpers); the scanner is broken or the probes moved", total)
	}
	for rel, want := range map[string]int{
		"playbooks/apply/freeipa-server-replica-apply.yml": 2,
		"playbooks/apply/audit-log-forwarding-apply.yml":   2,
		"playbooks/apply/log-server-apply.yml":             4,
		"playbooks/apply/tasks/wazuh-alert-forward.yml":    2,
		"playbooks/apply/tasks/rsyslog-relp-retire.yml":    2,
		"playbooks/files/pilot-siem-queue-check":           1,
	} {
		sites := systemdScanFile(rel, files[rel])
		if len(sites) != want {
			t.Errorf("the scan found %d realtime-timestamp `systemctl show` commands in %s, want %d: the scanner is broken or the probe moved", len(sites), rel, want)
		}
		for _, s := range sites {
			if !s.compliant() {
				t.Errorf("%s is not read under TZ=UTC", s.loc)
			}
		}
	}
	if compliant < 13 {
		t.Errorf("only %d of the commands run under TZ=UTC; the fixed probes are not being recognised", compliant)
	}
}

// TestSystemdTimestampLintFires is the negative control (AGENTS.md §5.12): what the lint reports
// and what it passes, on every spelling of a `systemctl show` that this repository uses or could use.
func TestSystemdTimestampLintFires(t *testing.T) {
	type tc struct {
		name string
		file string // the path decides how the text is read: .yml and .yaml by structure
		text string
		want int // violating commands
		seen int // commands that name a realtime property, violating or not
	}
	// probe is the command with a prefix in front of systemctl and a flag after `show`.
	const probe = `started=$(date -d "$(%ssystemctl show %s-p ActiveEnterTimestamp --value rsyslog)" +%%s.%%N) || exit 1`
	shell := func(prefix, flag string) string {
		if flag != "" {
			flag += " "
		}
		return fmt.Sprintf(probe, prefix, flag)
	}
	yamlBlock := func(cmd string) string {
		return "- name: probe\n  ansible.builtin.shell:\n    executable: /bin/sh\n    cmd: |\n      true\n      " + cmd + "\n      true\n"
	}
	yamlFolded := func(prefix, flag string) string {
		return "- name: probe\n  ansible.builtin.shell:\n    cmd: >-\n      " + prefix + "systemctl show " + flag + "\n      -p ActiveEnterTimestamp\n      --value rsyslog\n"
	}
	// production is the shape of the fixed probes: two commands, the first with --timestamp=us.
	const production = "v=$(TZ=UTC systemctl show --timestamp=us -p ActiveEnterTimestamp --value rsyslog 2>/dev/null) ||\n" +
		"      v=$(TZ=UTC systemctl show -p ActiveEnterTimestamp --value rsyslog) || v=\n"
	cases := []tc{
		// Violations: every way of not running under TZ=UTC, including every way of asking for UTC
		// with --timestamp, which not every systemd applies (251 upstream; 249.11 and 250.4 in the stable branches).
		{"no flag, no TZ", "a.yml", yamlBlock(shell("", "")), 1, 1},
		{"us", "a.yml", yamlBlock(shell("", "--timestamp=us")), 1, 1},
		{"us+utc alone is ignored by systemd before 249.11/250.4", "a.yml", yamlBlock(shell("", "--timestamp=us+utc")), 1, 1},
		{"utc alone is ignored by systemd before 249.11/250.4", "a.yml", yamlBlock(shell("", "--timestamp=utc")), 1, 1},
		{"unix alone is rejected below 251", "a.yml", yamlBlock(shell("", "--timestamp=unix")), 1, 1},
		{"pretty", "a.yml", yamlBlock(shell("", "--timestamp=pretty")), 1, 1},
		{"us+utc with a separate value word", "a.yml", yamlBlock(shell("", "--timestamp us+utc")), 1, 1},
		{"only the flag, no value", "a.yml", yamlBlock(shell("", "--timestamp")), 1, 1},
		{"us in a folded scalar", "a.yml", yamlFolded("", "--timestamp=us"), 1, 1},
		{"us+utc in a folded scalar", "a.yml", yamlFolded("", "--timestamp=us+utc"), 1, 1},
		{"no flag in a folded scalar", "a.yml", yamlFolded("", ""), 1, 1},
		{"flag after the unit name", "a.yml", yamlBlock(`systemctl show rsyslog -p ActiveEnterTimestamp --value`), 1, 1},
		{"single-line plain scalar", "a.yml", "- name: p\n  ansible.builtin.shell: systemctl show -p ActiveEnterTimestamp --value rsyslog\n", 1, 1},
		{"single-line double-quoted scalar", "a.yml", "- name: p\n  ansible.builtin.command: \"systemctl show --timestamp=us+utc -p ActiveEnterTimestamp rsyslog\"\n", 1, 1},
		{"property list", "a.yml", yamlBlock(`systemctl show -p ActiveState,ActiveEnterTimestamp rsyslog`), 1, 1},
		{"long option spelling", "a.yml", yamlBlock(`systemctl show --property=ExecMainStartTimestamp rsyslog`), 1, 1},
		{"other Timestamp properties", "a.yml", yamlBlock(`systemctl show -p StateChangeTimestamp rsyslog`), 1, 1},
		{"options before show", "a.yml", yamlBlock(`systemctl --no-pager show -p ActiveEnterTimestamp rsyslog`), 1, 1},
		{"in a markdown spec row", "docs/verification/x.md", "| C1 | svc | x | 0 | `systemctl show -p ActiveEnterTimestamp --value rsyslog | head -1` |\n", 1, 1},
		{"another zone", "a.yml", yamlBlock(shell("TZ=Asia/Taipei ", "")), 1, 1},
		{"TZ=UTC on an earlier command", "a.yml", yamlBlock("TZ=UTC date; systemctl show -p ActiveEnterTimestamp rsyslog"), 1, 1},
		{"exported earlier is not on the command", "a.yml", yamlBlock("export TZ=UTC; systemctl show -p ActiveEnterTimestamp rsyslog"), 1, 1},
		{"TZ=UTC behind sudo is not recognised", "a.yml", yamlBlock("sudo TZ=UTC systemctl show -p ActiveEnterTimestamp rsyslog"), 1, 1},
		{"a Jinja block that hides the zone is not trusted", "a.yml", yamlBlock(`TZ={{ zone | default('UTC') }} systemctl show -p ActiveEnterTimestamp --value rsyslog`), 1, 1},
		{"two commands, one bad", "a.yml", yamlBlock(shell("TZ=UTC ", "--timestamp=us") + "\n      " + shell("", "--timestamp=us")), 1, 2},
		{"the fallback without TZ=UTC", "a.yml", yamlBlock("v=$(TZ=UTC systemctl show --timestamp=us -p ActiveEnterTimestamp rsyslog 2>/dev/null) ||\n      v=$(systemctl show -p ActiveEnterTimestamp rsyslog) || v="), 1, 2},
		{"YAML argv list, flow", "a.yml", "- ansible.builtin.command:\n    argv: [systemctl, show, --timestamp=us+utc, -p, ActiveEnterTimestamp, rsyslog]\n", 1, 1},
		{"YAML argv list, block", "a.yml", "- ansible.builtin.command:\n    argv:\n      - systemctl\n      - show\n      - -p\n      - ActiveEnterTimestamp\n      - rsyslog\n", 1, 1},
		{"YAML environment of another zone", "a.yml", "- name: p\n  environment:\n    TZ: Asia/Taipei\n  ansible.builtin.command:\n    argv: [systemctl, show, -p, ActiveEnterTimestamp, rsyslog]\n", 1, 1},
		{"YAML environment of a sibling task", "a.yml", "- name: a\n  environment:\n    TZ: UTC\n  ansible.builtin.command: true\n- name: b\n  ansible.builtin.command:\n    argv: [systemctl, show, -p, ActiveEnterTimestamp, rsyslog]\n", 1, 1},
		{"python argument list over several lines", "tool", "    stamp = output('systemctl', 'show', '--timestamp=us+utc', '-p',\n                   'ActiveEnterTimestamp', '--value', 'rsyslog')\n", 1, 1},
		{"python list without a flag", "tool", "subprocess.check_output(['systemctl', 'show', '-p', 'ActiveEnterTimestamp', '--value', 'rsyslog']).decode()\n", 1, 1},
		{"python double quotes, a comment inside", "tool", "run([\"systemctl\", \"show\",  # when it started\n     \"-p\", \"ActiveEnterTimestamp\"])\n", 1, 1},
		{"python unix", "tool", "run(['systemctl', 'show', '--timestamp=unix', '-p', 'ExecMainStartTimestamp'])\n", 1, 1},
		{"python another zone", "tool", "subprocess.check_output(['systemctl', 'show', '-p', 'ActiveEnterTimestamp'], env={'TZ': 'Asia/Taipei'})\n", 1, 1},
		{"python environment built outside the call", "tool", "env = {**os.environ, 'TZ': 'UTC'}\nsubprocess.check_output(['systemctl', 'show', '-p', 'ActiveEnterTimestamp'], env=env)\n", 1, 1},
		{"python TZ=UTC in a different call", "tool", "subprocess.run(['date'], env={'TZ': 'UTC'})\nsubprocess.check_output(['systemctl', 'show', '-p', 'ActiveEnterTimestamp'])\n", 1, 1},
		{"go exec.Command", "x.go", "out, err := exec.Command(\"systemctl\", \"show\", \"-p\", \"ActiveEnterTimestamp\", \"--value\", unit).Output()\n", 1, 1},
		{"go slice", "x.go", "args := []string{\"systemctl\", \"show\", \"--timestamp=us+utc\", \"-p\", \"ActiveEnterTimestamp\"}\n", 1, 1},
		{"go raw string", "x.go", "exec.Command(`systemctl`, `show`, `-p`, `ActiveEnterTimestamp`)\n", 1, 1},
		{"go cmd.Env outside the call", "x.go", "cmd := exec.Command(\"systemctl\", \"show\", \"-p\", \"ActiveEnterTimestamp\")\ncmd.Env = append(os.Environ(), \"TZ=UTC\")\n", 1, 1},
		{"shell script", "run.sh", "t=$(systemctl show -p ActiveEnterTimestamp --value rsyslog)\ndate -d \"$t\"\n", 1, 1},

		// Passes.
		{"TZ=UTC", "a.yml", yamlBlock(shell("TZ=UTC ", "")), 0, 1},
		{"TZ=UTC and --timestamp=us", "a.yml", yamlBlock(shell("TZ=UTC ", "--timestamp=us")), 0, 1},
		{"TZ=UTC and --timestamp=us+utc (the flag is not read)", "a.yml", yamlBlock(shell("TZ=UTC ", "--timestamp=us+utc")), 0, 1},
		{"TZ=\"UTC\"", "a.yml", yamlBlock(shell(`TZ="UTC" `, "")), 0, 1},
		{"TZ='UTC'", "a.yml", yamlBlock(shell(`TZ='UTC' `, "")), 0, 1},
		{"env TZ=UTC", "a.yml", yamlBlock(shell("env TZ=UTC ", "")), 0, 1},
		{"TZ=UTC among other assignments", "a.yml", yamlBlock(shell("LC_ALL=C TZ=UTC ", "")), 0, 1},
		{"TZ=UTC, folded", "a.yml", yamlFolded("TZ=UTC ", "--timestamp=us"), 0, 1},
		{"TZ=UTC, single-line", "a.yml", "- name: p\n  ansible.builtin.shell: TZ=UTC systemctl show -p ActiveEnterTimestamp --value rsyslog\n", 0, 1},
		{"TZ=UTC after the property", "a.yml", yamlBlock(`TZ=UTC systemctl show -p ActiveEnterTimestamp --timestamp=us --value rsyslog`), 0, 1},
		{"TZ=UTC with options before show", "a.yml", yamlBlock(`TZ=UTC systemctl --no-pager show -p ActiveEnterTimestamp rsyslog`), 0, 1},
		{"the fixed probes' two commands", "a.yml", yamlBlock(production), 0, 2},
		{"two commands in one scalar on one line", "a.yml", yamlBlock("v=$(TZ=UTC systemctl show -p ActiveEnterTimestamp rsyslog) || v=$(TZ=UTC systemctl show --timestamp=us -p ActiveEnterTimestamp rsyslog)"), 0, 2},
		{"monotonic properties are integers", "a.yml", yamlBlock(`systemctl show -p ActiveState -p ActiveEnterTimestampMonotonic sssd`), 0, 0},
		{"monotonic with a flag of its own", "a.yml", yamlBlock(`systemctl show --timestamp=us -p ExecMainStartTimestampMonotonic rsyslog`), 0, 0},
		{"a property that is not a timestamp", "a.yml", yamlBlock(`systemctl show -p MainPID --value rsyslog`), 0, 0},
		{"the property comes from a variable", "docs/verification/x.md", "    v=$(systemctl show -p \"$p\" --value --timestamp=unix \"$u\")\n    chk x.service ExecMainStartTimestamp /etc/x\n", 0, 0},
		{"systemctl is-active", "a.yml", yamlBlock(`systemctl is-active --quiet rsyslog`), 0, 0},
		{"a comment line", "a.yml", yamlBlock("# started=$(systemctl show -p ActiveEnterTimestamp --value rsyslog)"), 0, 0},
		{"a Jinja block in the command", "a.yml", yamlBlock(`TZ=UTC systemctl show -p ActiveEnterTimestamp --value {{ unit | quote }}`), 0, 1},
		{"YAML task environment", "a.yml", "- name: p\n  environment:\n    TZ: UTC\n  ansible.builtin.shell: systemctl show -p ActiveEnterTimestamp --value rsyslog\n", 0, 1},
		{"YAML play environment covers its tasks", "a.yml", "- hosts: all\n  environment:\n    PATH: /bin\n    TZ: UTC\n  tasks:\n    - name: p\n      ansible.builtin.shell: |\n        systemctl show -p ActiveEnterTimestamp --value rsyslog\n", 0, 1},
		{"YAML argv list with TZ=UTC under environment", "a.yml", "- environment: {TZ: UTC}\n  ansible.builtin.command:\n    argv: [systemctl, show, -p, ActiveEnterTimestamp, rsyslog]\n", 0, 1},
		{"YAML argv list with env TZ=UTC", "a.yml", "- ansible.builtin.command:\n    argv: [env, TZ=UTC, systemctl, show, -p, ActiveEnterTimestamp, rsyslog]\n", 0, 1},
		{"YAML argv list for another property", "a.yml", "- ansible.builtin.command:\n    argv: [systemctl, show, -p, MainPID, rsyslog]\n", 0, 0},
		{"python with env TZ UTC in the call", "tool", "stamp = subprocess.check_output(\n    ['systemctl', 'show', *options, '-p', 'ActiveEnterTimestamp', '--value', 'rsyslog'],\n    text=True, timeout=3, env={**os.environ, 'TZ': 'UTC'}).strip()\n", 0, 1},
		{"python keyword TZ", "tool", "run(['systemctl', 'show', '-p', 'ActiveEnterTimestamp'], env=dict(os.environ, TZ='UTC'))\n", 0, 1},
		{"python double quotes", "tool", "run([\"systemctl\", \"show\", \"-p\", \"ActiveEnterTimestamp\"], env={\"TZ\": \"UTC\"})\n", 0, 1},
		{"python env prefix in the argument list", "tool", "run(['env', 'TZ=UTC', 'systemctl', 'show', '-p', 'ExecMainStartTimestamp', 'x'])\n", 0, 1},
		{"python monotonic", "tool", "run(['systemctl', 'show', '-p', 'ActiveEnterTimestampMonotonic', 'sssd'])\n", 0, 0},
		{"python MainPID and a later call that names a timestamp elsewhere", "tool", "pid = out('systemctl', 'show', '-p', 'MainPID', '--value', 'rsyslog')\nlog('ActiveEnterTimestamp')\n", 0, 0},
		{"go with env TZ=UTC in the argument list", "x.go", "exec.Command(\"env\", \"TZ=UTC\", \"systemctl\", \"show\", \"-p\", \"ActiveEnterTimestamp\")\n", 0, 1},
		{"go slice with env", "x.go", "args := []string{\"env\", \"TZ=UTC\", \"systemctl\", \"show\", \"-p\", \"ActiveEnterTimestamp\"}\n", 0, 1},
		{"go comment", "x.go", "// exec.Command(\"systemctl\", \"show\", \"-p\", \"ActiveEnterTimestamp\")\n", 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sites := systemdScanFile(c.file, []byte(c.text))
			bad := 0
			for _, s := range sites {
				if !s.compliant() {
					bad++
				}
			}
			if bad != c.want || len(sites) != c.seen {
				t.Errorf("found %d violating of %d commands (%+v), want %d of %d\n%s", bad, len(sites), sites, c.want, c.seen, c.text)
			}
		})
	}

	// The ratchet: a new command fails, a registered one passes, a changed or stale entry fails.
	if p := systemdTimestampProblems(map[string][]string{"a.yml": {"a.yml:3"}}, nil); len(p) != 1 || !strings.Contains(p[0], "a.yml:3") {
		t.Errorf("a new violation went unnoticed: %v", p)
	}
	if p := systemdTimestampProblems(map[string][]string{"a.yml": {"a.yml:3", "a.yml:9"}}, map[string]string{"a.yml::2": "why"}); len(p) != 0 {
		t.Errorf("a registered file was flagged: %v", p)
	}
	if p := systemdTimestampProblems(map[string][]string{"a.yml": {"a.yml:3", "a.yml:9", "a.yml:12"}}, map[string]string{"a.yml::2": "why"}); len(p) != 2 {
		t.Errorf("a grown file must fail twice (the new count, the stale entry): %v", p)
	}
	if p := systemdTimestampProblems(map[string][]string{}, map[string]string{"a.yml::2": "why"}); len(p) != 1 || !strings.Contains(p[0], "stale") {
		t.Errorf("a stale entry went unnoticed: %v", p)
	}
}
