package spec

// Repo-wide guard for issue #491: a Python helper that ships under playbooks/ must not qualify a
// native build by listing the build. An exact build digest or distro build string in a table pins
// the helper to the builds that existed the day it was written, so a routine security update
// (Ubuntu 8.2312.0-3ubuntu9.2 -> 3ubuntu9.5, apparmor 4.0.1really4.0.1-0ubuntu0.24.04.7 -> .9) refuses
// every transaction until someone captures the new hash. wazuh-transaction.py carried exactly such
// tables (READER_ENGINES, ReaderPrestart.PINS); they are replaced by one mechanism that judges the
// package's own integrity and the build's behavior (PackageIntegrity, RsyslogBuild, RsyslogProbe).
//
// The guard reads the string literals of every Python source under playbooks/ (a .py file, or a
// file whose first line is a python shebang, like playbooks/files/pilot-wazuh-heartbeat) and
// refuses:
//
//   - a 64-digit hexadecimal run (a SHA-256 digest of one particular file or package),
//   - an exact distro build string: digit-ubuntu-digit (8.2312.0-3ubuntu9.2), digit-really-digit
//     (Ubuntu's epoch workaround, 4.0.1really4.0.1-0ubuntu0.24.04.9) and .el<digit> (an RPM
//     dist tag).
//
// Comments and prose docstrings are not code and are not read (pythonProseLines). A pattern that
// describes a family of builds (`8\.2312\.0-3ubuntu[0-9]+(?:\.[0-9]+)*`, a series, a version
// comparison) is not an exact build and is not refused. Something that has to name an exact
// digest or build goes in qualificationTableAllowlist with the reason it is not a qualification
// table; an entry that no longer matches anything fails, so the list cannot rot.
//
// Limits, deliberate and stated (a scanner, not a parser): a digest split across implicit
// string concatenation, built with `+`/join, or decoded from bytes is not seen; strings in .yml
// and templates are not scanned (the apply playbooks are covered by their own tests); the
// file-metadata digests PackageIntegrity compares are md5 (32 digits), which are package
// checksums read from the host at run time, never written in the source.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// qualificationTableAllowlist lists the literals that are allowed to carry an exact digest or build
// string, keyed by "<file under playbooks/>::<literal text>", with the reason each is not a
// qualification table of a native build. A new entry needs a reviewer to accept the reason, and the
// entry is deleted as soon as the literal goes away. Today the only entries are the two digests of
// HELPER_SUCCESSORS (kjelly/pilot#593, the mechanism of #502), see helperSuccessorsNotAQualificationTable.
var qualificationTableAllowlist = map[string]string{
	"apply/files/wazuh-transaction.py::87513f32efdbbde496c518ea34807814b7b5a418d1f800b6f83373c22030a4f0": helperSuccessorsNotAQualificationTable,
	"apply/files/wazuh-transaction.py::715c7702bfb89ba9f07f80571e666fd85fbc00491ca1418ac6eddfe918c6c3f7": helperSuccessorsNotAQualificationTable,
}

// helperSuccessorsNotAQualificationTable is why the two digests of HELPER_SUCCESSORS in wazuh-transaction.py are
// not a qualification table: they are not the digest of a native package or build that the host happens to have, they
// are the SHA-256 of one of this repository's own helper files (playbooks/files/pilot-wazuh-delivery) as a released
// pilot pinned it into a journal or replay receipt (#502), and the digest of the tracked file that stands for it, one
// to one. A routine security update of the host cannot make them wrong; changing the helper's bytes is what changes
// them, on purpose and together with the table. The coordinator reads them in one place (helper_pin_accepts), and
// wazuh_journal_pinned_helpers_regression_test.go keeps the table equal to the tracked files; this guard still
// refuses any other exact digest or build in a Python source, and an entry here that stops matching fails it.
const helperSuccessorsNotAQualificationTable = "the digest of the repository's own pilot-wazuh-delivery helper as a released pilot pinned it into the Wazuh transaction journal (kjelly/pilot#502) and of the tracked helper that replaces it, one to one (HELPER_SUCCESSORS, kjelly/pilot#593): a pin of one of our own files, not a qualification of a native build; judged only by helper_pin_accepts and kept equal to the tracked files by wazuh_journal_pinned_helpers_regression_test.go"

var (
	// A 64-digit hexadecimal run that is not part of a longer one (RE2 has no lookbehind).
	qualificationDigest = regexp.MustCompile(`(?i)(?:^|[^0-9a-f])[0-9a-f]{64}(?:[^0-9a-f]|$)`)
	// An exact distro build: Ubuntu/Debian revision, Ubuntu's `really` epoch workaround, RPM dist tag.
	qualificationBuild = regexp.MustCompile(`[0-9]ubuntu[0-9]|[0-9]really[0-9]|\.el[0-9]`)
)

// pyLiteral is one string literal of a Python source: the line it opens on and the text between
// its delimiters, escapes not processed. Prose is a docstring-like statement (documentation).
type pyLiteral struct {
	Line  int
	Text  string
	Prose bool
}

// pyStringLiterals lists the string literals of a Python source, skipping comments. It shares the
// tokenizing rules of pythonProseLines (prefixes, escapes, triple quotes, line continuation) and
// scanPyString, so the two scanners agree on what a string is.
func pyStringLiterals(raw []byte) []pyLiteral {
	src := strings.ReplaceAll(strings.TrimPrefix(string(raw), "\xef\xbb\xbf"), "\r\n", "\n")
	prose := pythonProseLines(raw)
	var out []pyLiteral
	line := 1
	for i := 0; i < len(src); {
		switch c := src[i]; {
		case c == '\n':
			line++
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case isPyWordByte(c) || c == '\'' || c == '"':
			start := i
			for i < len(src) && isPyWordByte(src[i]) {
				i++
			}
			if i == len(src) || (src[i] != '\'' && src[i] != '"') || !isPyStringPrefix(src[start:i]) {
				continue // a name or a number
			}
			opening, triple := line, isPyTripleQuote(src, i)
			quote := 1
			if triple {
				quote = 3
			}
			end, newlines, closed := scanPyString(src, i)
			body := src[i+quote : end]
			if closed {
				body = src[i+quote : end-quote]
			}
			out = append(out, pyLiteral{Line: opening, Text: body, Prose: triple && prose[opening]})
			i, line = end, line+newlines
		default:
			i++
		}
	}
	return out
}

// qualificationHit is one literal that names an exact build.
type qualificationHit struct {
	Line int
	Kind string
	Text string
}

// qualificationHits returns the literals of a Python source that name an exact build.
func qualificationHits(raw []byte) []qualificationHit {
	var hits []qualificationHit
	for _, literal := range pyStringLiterals(raw) {
		if literal.Prose {
			continue
		}
		switch {
		case qualificationDigest.MatchString(literal.Text):
			hits = append(hits, qualificationHit{literal.Line, "a 64-digit digest", literal.Text})
		case qualificationBuild.MatchString(literal.Text):
			hits = append(hits, qualificationHit{literal.Line, "an exact distro build string", literal.Text})
		}
	}
	return hits
}

// isPythonSource reports whether a file under playbooks/ is a Python source: a .py file, or a file
// with no extension whose first line is a python shebang (playbooks/files/pilot-*).
func isPythonSource(path string, raw []byte) bool {
	switch filepath.Ext(path) {
	case ".py":
		return true
	case "":
		first, _, _ := strings.Cut(string(raw), "\n")
		return strings.HasPrefix(first, "#!") && strings.Contains(first, "python")
	}
	return false
}

// qualificationProblems compares what the scan found with the allowlist, in both directions.
// found maps "<file>::<literal text>" to the finding's description.
func qualificationProblems(found map[string]string, allow map[string]string) []string {
	var problems []string
	for key, what := range found {
		if _, ok := allow[key]; !ok {
			problems = append(problems, what+" is not allowlisted")
		}
	}
	for key, reason := range allow {
		if strings.TrimSpace(reason) == "" {
			problems = append(problems, "allowlist entry "+key+" has no reason")
		}
		if _, ok := found[key]; !ok {
			problems = append(problems, "allowlist entry "+key+" no longer matches any literal; delete it")
		}
	}
	sort.Strings(problems)
	return problems
}

// scanQualificationTables scans every Python source under dir (relative paths are reported
// relative to dir). It returns the findings keyed for the allowlist and the files it read.
func scanQualificationTables(t *testing.T, dir string) (map[string]string, []string) {
	t.Helper()
	found := map[string]string{}
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if !isPythonSource(path, raw) {
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		rel = filepath.ToSlash(rel)
		files = append(files, rel)
		for _, hit := range qualificationHits(raw) {
			shown := hit.Text
			if len(shown) > 72 {
				shown = shown[:72] + "..."
			}
			found[rel+"::"+hit.Text] = rel + ":" + strconv.Itoa(hit.Line) + " names " + hit.Kind + " (" + shown + ")"
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	return found, files
}

// TestRegression_QualificationTablesCarryNoExactBuildIdentity is the guard. It fails on the tree
// before #491, where wazuh-transaction.py listed eight SHA-256 digests (READER_ENGINES and
// ReaderPrestart.PINS) and the build string 8.2312.0-3ubuntu9.2.
func TestRegression_QualificationTablesCarryNoExactBuildIdentity(t *testing.T) {
	found, files := scanQualificationTables(t, filepath.Join("..", "..", "playbooks"))
	// The scan must really have looked: the coordinator, an extensionless python helper, and a
	// healthy number of sources, or a wrong path would pass for the wrong reason.
	seen := map[string]bool{}
	for _, file := range files {
		seen[file] = true
	}
	for _, want := range []string{"apply/files/wazuh-transaction.py", "files/pilot-wazuh-heartbeat"} {
		if !seen[want] {
			t.Fatalf("the scan did not read %s; read %v", want, files)
		}
	}
	if len(files) < 10 {
		t.Fatalf("the scan read only %d Python sources under playbooks/: %v", len(files), files)
	}
	for _, problem := range qualificationProblems(found, qualificationTableAllowlist) {
		t.Error(problem + ": qualify a build by its package integrity and behavior (PackageIntegrity, RsyslogBuild, RsyslogProbe in wazuh-transaction.py), not by listing it; if a literal is not a qualification table, add it to qualificationTableAllowlist with the reason")
	}
}

// TestQualificationTableScanCases gives the scanner a pass case and a trigger case for every
// shape it must tell apart (AGENTS.md section 5.12): the old table shapes it must refuse, and the
// look-alikes it must leave alone.
func TestQualificationTableScanCases(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	upper := strings.ToUpper(digest)
	cases := []struct {
		name string
		src  string
		want []string // kinds, in order; nil when nothing is refused
	}{
		// What the old tables looked like.
		{"digest as a dict value", "READER_ENGINES = {'8.2312.0': {'sha256': '" + digest + "'}}\n", []string{"a 64-digit digest"}},
		{"digest as a dict key", "PINS = {'" + digest + "': 'rsyslog'}\n", []string{"a 64-digit digest"}},
		{"upper-case digest", "X = \"" + upper + "\"\n", []string{"a 64-digit digest"}},
		{"digest inside a longer literal", "X = 'sha256:" + digest + " rsyslogd'\n", []string{"a 64-digit digest"}},
		{"bytes and raw prefixes", "X = b'" + digest + "'\nY = rb\"" + digest + "\"\n", []string{"a 64-digit digest", "a 64-digit digest"}},
		{"digest in a triple-quoted value", "X = '''\n" + digest + "\n'''\n", []string{"a 64-digit digest"}},
		{"ubuntu build", "VERSION = '8.2312.0-3ubuntu9.2'\n", []string{"an exact distro build string"}},
		{"apparmor really epoch", "BUILD = '4.0.1really4.0.1-0ubuntu0.24.04.9'\n", []string{"an exact distro build string"}},
		{"rpm dist tag", "BUILD = '9.8.0-1.el9_4'\n", []string{"an exact distro build string"}},
		{"build on a later line of the file", "A = 1\n\nB = {\n    'v': '2.7.1-4ubuntu3',\n}\n", []string{"an exact distro build string"}},
		// What must stay allowed.
		{"series pattern", "REVISION = re.compile(r'8\\.2312\\.0-3ubuntu[0-9]+(?:\\.[0-9]+)*')\n", nil},
		{"series name", "SERIES = '8.2312.0'\n", nil},
		{"63 and 65 hex digits", "A = '" + digest[:63] + "'\nB = '" + digest + "a'\n", nil},
		{"md5 length digest", "A = '" + digest[:32] + "'\n", nil},
		{"word really", "MESSAGE = 'this is really a message'\n", nil},
		{"el without a dot or digit", "A = 'model'\nB = 'dev.elf'\nC = '.el'\n", nil},
		{"comment", "# 8.2312.0-3ubuntu9.2 " + digest + "\nA = 1\n", nil},
		{"prose docstring", "def f():\n    \"\"\"Built on 8.2312.0-3ubuntu9.2 (" + digest + ").\"\"\"\n", nil},
		{"module docstring", "\"\"\"\nThe captured build was 8.2312.0-3ubuntu9.2.\n\"\"\"\nA = 1\n", nil},
		{"a name that looks like a digest is not a literal", "A_" + digest + " = 1\n", nil},
		// A docstring-looking string that is data is still data.
		{"assigned triple-quoted string", "TEXT = \"\"\"\n8.2312.0-3ubuntu9.2\n\"\"\"\n", []string{"an exact distro build string"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, hit := range qualificationHits([]byte(tc.src)) {
				got = append(got, hit.Kind)
			}
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("source %q\n got %v\nwant %v", tc.src, got, tc.want)
			}
		})
	}
	// The line is the line the literal opens on.
	hits := qualificationHits([]byte("A = 1\n\nB = {\n    'v': '2.7.1-4ubuntu3',\n}\n"))
	if len(hits) != 1 || hits[0].Line != 4 {
		t.Fatalf("expected one hit on line 4, got %+v", hits)
	}
}

// TestQualificationTableScanReadsEveryKindOfPythonSource checks which files are Python.
func TestQualificationTableScanReadsEveryKindOfPythonSource(t *testing.T) {
	cases := []struct {
		path, src string
		want      bool
	}{
		{"apply/files/x.py", "print(1)\n", true},
		{"files/pilot-x", "#!/usr/bin/python3\nprint(1)\n", true},
		{"files/pilot-y", "#!/usr/bin/env python3\n", true},
		{"files/pilot-sh", "#!/bin/sh\necho 1\n", false},
		{"files/plain", "print(1)\n", false},
		{"apply/x.yml", "- name: x\n", false},
		{"apply/files/awk.awk", "#!/usr/bin/awk\n", false},
	}
	for _, tc := range cases {
		if got := isPythonSource(tc.path, []byte(tc.src)); got != tc.want {
			t.Errorf("isPythonSource(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// TestQualificationTableAllowlistProblemsFireBothWays proves the comparison reports a literal that
// is not listed, a listed literal that no longer exists, and an entry with no reason.
func TestQualificationTableAllowlistProblemsFireBothWays(t *testing.T) {
	found := map[string]string{"a.py::x": "a.py:1 names a 64-digit digest (x)"}
	if got := qualificationProblems(found, map[string]string{"a.py::x": "a documented constant"}); len(got) != 0 {
		t.Fatalf("agreeing found and allowlist reported %v", got)
	}
	if got := qualificationProblems(found, nil); len(got) != 1 || !strings.Contains(got[0], "is not allowlisted") {
		t.Fatalf("an unlisted literal must be reported, got %v", got)
	}
	got := qualificationProblems(map[string]string{}, map[string]string{"a.py::x": "reason"})
	if len(got) != 1 || !strings.Contains(got[0], "no longer matches any literal") {
		t.Fatalf("a stale allowlist entry must be reported, got %v", got)
	}
	got = qualificationProblems(found, map[string]string{"a.py::x": " "})
	if len(got) != 1 || !strings.Contains(got[0], "has no reason") {
		t.Fatalf("an allowlist entry without a reason must be reported, got %v", got)
	}
}

// TestQualificationTableScanFindsTheOldTables runs the whole scan, through the file walk, over a
// private copy of a tree that carries the shapes #491 removed: a coordinator with an exact-build
// table in a .py file, and a shebang helper with a pinned digest. Both must be named.
func TestQualificationTableScanFindsTheOldTables(t *testing.T) {
	root := t.TempDir()
	write := func(rel, text string) {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	digest := strings.Repeat("0f", 32)
	write("apply/files/coordinator.py", "READER_ENGINES = {'8.2312.0-3ubuntu9.2': {'sha256': '"+digest+"'}}\n")
	write("files/pilot-helper", "#!/usr/bin/python3\nPIN = '"+digest+"'\n")
	write("apply/files/clean.py", "REVISION = r'8\\.2312\\.0-3ubuntu[0-9]+'\n")
	write("apply/site.yml", "- debug: msg='8.2312.0-3ubuntu9.2'\n")
	found, files := scanQualificationTables(t, root)
	if len(files) != 3 {
		t.Fatalf("expected the two .py/shebang sources and the clean one, read %v", files)
	}
	var keys []string
	for key := range found {
		keys = append(keys, key[:strings.Index(key, "::")])
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "apply/files/coordinator.py,apply/files/coordinator.py,files/pilot-helper" {
		t.Fatalf("unexpected findings %v", found)
	}
	if problems := qualificationProblems(found, nil); len(problems) != 3 {
		t.Fatalf("the old table shapes must be reported, got %v", problems)
	}
}
