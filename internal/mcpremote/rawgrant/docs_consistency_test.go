package rawgrant

import (
	"encoding/json"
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

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/kjelly/pilot/internal/mcpwire"
)

// The spec and the runbook state the raw mode's constants, reason codes,
// event names, paths and limits in prose. They are a second place that says
// the same thing as this package (AGENTS.md section 5.7), so they are read
// here and compared with the code: a limit changed in one place and not the
// other fails this test, which is not allowed to skip when a file is missing.

const (
	specRelPath    = "docs/superpowers/specs/2026-10-30-pilot-mcp-remote-access-spec.md"
	runbookRelPath = "docs/runbooks/mcp-remote-access.md"
)

// repoRootFromPackage is the repository root, three levels above this
// package (internal/mcpremote/rawgrant).
func repoRootFromPackage(t testing.TB) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("the repository root is not three levels above the package: %v", err)
	}
	return root
}

var whitespace = regexp.MustCompile(`\s+`)

// readDoc returns a document with every run of whitespace collapsed to one
// space, so a phrase that the markdown source wraps across two lines still
// matches. A missing document fails the test.
func readDoc(t testing.TB, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRootFromPackage(t), rel))
	if err != nil {
		t.Fatalf("the document that states the raw mode is missing: %v", err)
	}
	return whitespace.ReplaceAllString(string(data), " ")
}

// readDocLines returns the document with its line structure, for the tables.
func readDocLines(t testing.TB, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRootFromPackage(t), rel))
	if err != nil {
		t.Fatalf("the document that states the raw mode is missing: %v", err)
	}
	return string(data)
}

// section returns the text from the first line that starts with start up to,
// not including, the first later line that starts with one of ends (or the
// end of the document).
func section(t testing.TB, doc, start string, ends ...string) string {
	t.Helper()
	lines := strings.Split(doc, "\n")
	from := -1
	for i, l := range lines {
		if strings.HasPrefix(l, start) {
			from = i + 1
			break
		}
	}
	if from < 0 {
		t.Fatalf("no section starts with %q", start)
	}
	to := len(lines)
	for i := from; i < len(lines); i++ {
		for _, e := range ends {
			if strings.HasPrefix(lines[i], e) {
				to = i
				break
			}
		}
		if to != len(lines) {
			break
		}
	}
	return strings.Join(lines[from:to], "\n")
}

// firstColumnCodes returns the backticked first-column words of the table
// rows in text whose word matches shape.
func firstColumnCodes(text string, shape *regexp.Regexp) []string {
	row := regexp.MustCompile("(?m)^\\| `([^`]+)` \\|")
	var out []string
	for _, m := range row.FindAllStringSubmatch(text, -1) {
		if shape.MatchString(m[1]) {
			out = append(out, m[1])
		}
	}
	sort.Strings(out)
	return out
}

var snakeCode = regexp.MustCompile(`^[a-z]+(_[a-z]+)+$`)

// keysMatching returns the first capture group of every match of pattern in
// text, sorted.
func keysMatching(text, pattern string) []string {
	var out []string
	for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	sort.Strings(out)
	return out
}

// numbersAfter returns every number captured by re in doc. At least one must
// exist, or the document has stopped stating the limit and the check would
// pass by saying nothing.
func numbersAfter(t testing.TB, docName, doc string, re *regexp.Regexp) []int {
	t.Helper()
	var out []int
	for _, m := range re.FindAllStringSubmatch(doc, -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("%s: %v", docName, err)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		t.Errorf("%s no longer states a limit that matches %s", docName, re)
	}
	return out
}

// TestDocsStateTheRawConstantsTheCodeEnforces locks the limits, names and
// paths in the spec and the runbook to the constants of this package.
func TestDocsStateTheRawConstantsTheCodeEnforces(t *testing.T) {
	spec := readDoc(t, specRelPath)
	runbook := readDoc(t, runbookRelPath)
	docs := map[string]string{"spec": spec, "runbook": runbook}

	t.Run("limits", func(t *testing.T) {
		limits := []struct {
			what string
			re   *regexp.Regexp
			want int
		}{
			{"the longest validity of a grant, in hours", regexp.MustCompile(`有效期上限 (\d+) 小時`), int(MaxWindow.Hours())},
			{"the window a grant may not exceed, in hours", regexp.MustCompile(`超過 (\d+) 小時`), int(MaxWindow.Hours())},
			{"the most hosts a grant names", regexp.MustCompile(`至多 (\d+) 台`), MaxHosts},
			{"the longest reason, in characters", regexp.MustCompile(`至多 (\d+) 個?字元`), MaxReasonRunes},
			{"the largest grant file, in KiB", regexp.MustCompile(`grant 檔至多 (\d+) KiB`), MaxGrantBytes >> 10},
			{"the longest command summary, in bytes", regexp.MustCompile(`(?:摘要上限|至多|超過) (\d+) 位元組`), MaxSummaryBytes},
		}
		for name, doc := range docs {
			for _, l := range limits {
				for _, got := range numbersAfter(t, name, doc, l.re) {
					if got != l.want {
						t.Errorf("%s states %s as %d, the code enforces %d", name, l.what, got, l.want)
					}
				}
			}
		}
		// The two constants are what the limits above are checked against;
		// they must be what the design says (spec D10, D11).
		if MaxWindow.Hours() != 12 || MaxSummaryBytes != 512 {
			t.Errorf("MaxWindow = %v, MaxSummaryBytes = %d: the design says 12 hours and 512 bytes, change spec D10 and D11 first", MaxWindow, MaxSummaryBytes)
		}
	})

	// The grant's fields are written in three places: the parser, the spec's
	// schema and the runbook's example that an approver copies. An optional
	// commit_sha lived in the first two and was never enforced; a field added
	// or dropped in one place and not the others fails here.
	t.Run("grant schema", func(t *testing.T) {
		want := slices.Clone(grantKeys)
		sort.Strings(want)
		specText := readDocLines(t, specRelPath)
		_, afterHeading, found := strings.Cut(specText, "**grant schema v1**")
		if !found {
			t.Fatal("the spec no longer has a **grant schema v1** block")
		}
		_, afterFence, found := strings.Cut(afterHeading, "```json\n")
		if !found {
			t.Fatal("the spec's grant schema has no json example")
		}
		example, _, _ := strings.Cut(afterFence, "```")
		runbookText := readDoc(t, runbookRelPath)
		jq := regexp.MustCompile(`'\{(schema:.*?)\}'`).FindStringSubmatch(runbookText)
		if jq == nil {
			t.Fatal("the runbook no longer shows the jq filter that writes a grant")
		}
		for name, got := range map[string][]string{
			"spec's schema example":   keysMatching(example, `"([a-z_]+)":`),
			"runbook's grant example": keysMatching(jq[1], `(?:^|[{,\s])([a-z_]+):`),
		} {
			if !slices.Equal(got, want) {
				t.Errorf("the %s has the fields %v, the parser accepts %v", name, got, want)
			}
		}
	})

	t.Run("timeouts", func(t *testing.T) {
		for name, doc := range map[string]struct {
			text    string
			phrases []string
		}{
			"spec":    {spec, []string{fmt.Sprintf("逾時 %d 秒", int(verifyTimeout.Seconds())), fmt.Sprintf("最多等執行中的呼叫 %d 秒", int(callEndWait.Seconds()))}},
			"runbook": {runbook, []string{fmt.Sprintf("逾時（%d 秒）", int(verifyTimeout.Seconds()))}},
		} {
			for _, p := range doc.phrases {
				if !strings.Contains(doc.text, p) {
					t.Errorf("%s no longer says %q, which is what the code does", name, p)
				}
			}
		}
	})

	t.Run("names and schemas", func(t *testing.T) {
		allowed := []string{Namespace, strings.TrimSuffix(Schema, "/v1"), strings.TrimSuffix(AuditSchema, "/v1")}
		token := regexp.MustCompile(`pilot-mcp-raw-[a-z0-9-]+`)
		for name, doc := range docs {
			for _, want := range []string{Namespace, Schema} {
				if !strings.Contains(doc, want) {
					t.Errorf("%s does not state %q", name, want)
				}
			}
			for _, m := range token.FindAllString(doc, -1) {
				if !slices.Contains(allowed, m) {
					t.Errorf("%s names %q, which is not the namespace %q or a schema of this package", name, m, Namespace)
				}
			}
		}
		if !strings.Contains(spec, AuditSchema) || !strings.Contains(runbook, AuditSchema) {
			t.Errorf("the spec and the runbook must both state the audit schema %q", AuditSchema)
		}
		// How an operator signs, and what allowed_signers must say, use the
		// same namespace as the verifier.
		for _, want := range []string{"-n " + Namespace, `namespaces="` + Namespace + `"`} {
			if !strings.Contains(runbook, want) {
				t.Errorf("the runbook does not contain %q", want)
			}
		}
	})

	t.Run("reason codes", func(t *testing.T) {
		want := append([]string(nil), Reasons...)
		sort.Strings(want)
		specText := readDocLines(t, specRelPath)
		runbookText := readDocLines(t, runbookRelPath)
		tables := map[string]string{
			"spec":    section(t, specText, "**原因碼**", "### "),
			"runbook": section(t, runbookText, "### 5.8 ", "### ", "## "),
		}
		for name, table := range tables {
			got := firstColumnCodes(table, snakeCode)
			if !slices.Equal(got, want) {
				t.Errorf("the %s lists reason codes %v, the code defines %v", name, got, want)
			}
		}
		// A code that is documented must also be the one the wire carries.
		for name, doc := range docs {
			if !strings.Contains(doc, mcpwire.CodeRawNotAuthorized) {
				t.Errorf("%s does not state the wire code %s", name, mcpwire.CodeRawNotAuthorized)
			}
		}
		if got := mcpwire.ExitCode(mcpwire.CodeRawNotAuthorized); got != 65 {
			t.Errorf("RAW_NOT_AUTHORIZED exits with %d, the spec table says 65", got)
		}
		row := regexp.MustCompile(`(?m)^\| 65 \|.*$`).FindString(specText)
		if !strings.Contains(row, mcpwire.CodeRawNotAuthorized) {
			t.Errorf("the spec's exit-code table does not list %s on the 65 row: %q", mcpwire.CodeRawNotAuthorized, row)
		}
	})

	t.Run("audit events", func(t *testing.T) {
		events := []string{EventSessionStart, EventSessionDenied, EventGrantClaimed, EventCallDenied, EventCallStart, EventCallEnd, EventSessionEnd}
		sorted := append([]string(nil), events...)
		sort.Strings(sorted)
		specText := readDocLines(t, specRelPath)
		table := section(t, specText, "### 8.3 ", "### ", "## ")
		got := firstColumnCodes(table, regexp.MustCompile(`^(session|call|grant)_[a-z]+$`))
		if !slices.Equal(got, sorted) {
			t.Errorf("the spec's event table lists %v, the code writes %v", got, sorted)
		}
		for _, e := range events {
			if !strings.Contains(runbook, "`"+e+"`") {
				t.Errorf("the runbook does not name the event %s", e)
			}
		}
		for _, v := range append(append([]string{}, endReasons...), OutcomeCompleted, OutcomeCommandNonzero, OutcomeUnreachable, OutcomeTimeout, OutcomeInterrupted, OutcomeUnknown,
			ErrKindRequestCancelled, ErrKindTimeout, ErrKindUnreachable, ErrKindRunError, ErrKindNoResult, ErrKindModuleFailed) {
			if !strings.Contains(spec, "`"+v+"`") {
				t.Errorf("the spec does not state the closed-set value %s", v)
			}
		}
		if name := fmt.Sprintf("%06d-%s.json", 1, EventSessionStart); !strings.Contains(spec, name) {
			t.Errorf("the spec does not show an event file name such as %s", name)
		}
		for name, doc := range docs {
			if !strings.Contains(doc, "<seq:06d>-<event>.json") {
				t.Errorf("%s does not state the event file name pattern <seq:06d>-<event>.json", name)
			}
			if !strings.Contains(doc, redactedMarker) {
				t.Errorf("%s does not state the redaction marker %s", name, redactedMarker)
			}
		}
	})

	t.Run("paths", func(t *testing.T) {
		l, err := NewLayout("/vault-root", "/data-root")
		if err != nil {
			t.Fatal(err)
		}
		rel := func(p, root string) string { return strings.TrimPrefix(p, root+"/") }
		vault := []string{
			rel(l.SignersPath(), "/vault-root"),
			rel(l.GrantPath("<id>"), "/vault-root"),
			rel(l.SigPath("<id>"), "/vault-root"),
		}
		data := []string{
			rel(l.ClaimPath("<grant-id>"), "/data-root"),
			rel(l.AuditDir("<session-id>"), "/data-root") + "/",
		}
		for name, doc := range docs {
			for _, p := range append(vault, data...) {
				if !strings.Contains(doc, p) {
					t.Errorf("%s does not state the path %s", name, p)
				}
			}
		}
		// Stating each path once is not enough: a second mention that was not
		// updated would send an operator to a directory that does not exist.
		// Every path-shaped word that names one of these places must carry the
		// directory the code uses.
		anchors := []struct{ keyword, anchor string }{
			{"claims", filepath.Dir(rel(l.ClaimPath("<grant-id>"), "/data-root"))},
			{"audit/raw", rel(l.AuditRoot(), "/data-root")},
			{"<id>.json", filepath.Dir(rel(l.GrantPath("<id>"), "/vault-root")) + "/"},
		}
		word := regexp.MustCompile(`[A-Za-z0-9_.<>$/-]+`)
		for name, doc := range docs {
			// The spec also describes the edit-session audit directory
			// (mcp/audit/), so only the runbook, which has no other audit
			// directory, can be held to the raw one for any mention of it.
			anchors := anchors
			if name == "runbook" {
				anchors = append(slices.Clone(anchors), struct{ keyword, anchor string }{"mcp/audit", rel(l.AuditRoot(), "/data-root")})
			}
			for _, w := range word.FindAllString(doc, -1) {
				if !strings.Contains(w, "/") {
					continue
				}
				for _, a := range anchors {
					if strings.Contains(w, a.keyword) && !strings.Contains(w, a.anchor) {
						t.Errorf("%s writes the path %q, which names %q but not the directory the code uses (%s)", name, w, a.keyword, a.anchor)
					}
				}
			}
		}
	})

	t.Run("modes", func(t *testing.T) {
		if !slices.Contains(mcpwire.Modes, mcpwire.ModeRaw) {
			t.Fatalf("the wire modes %v do not include raw", mcpwire.Modes)
		}
		list := strings.Join(mcpwire.Modes, "|")
		if !strings.Contains(spec, "--mode <"+list+">") {
			t.Errorf("the spec does not show --mode <%s>", list)
		}
		versionModes, err := json.Marshal(mcpwire.Modes)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(spec, `"modes":`+string(versionModes)) {
			t.Errorf("the spec's version output does not show \"modes\":%s", versionModes)
		}
	})
}

// TestDocsNameOnlyTestsThatExist checks the spec's raw test table (section
// 13.4): a test that is named there but was renamed or never written would
// leave a claim of coverage that nothing runs.
func TestDocsNameOnlyTestsThatExist(t *testing.T) {
	specText := readDocLines(t, specRelPath)
	table := section(t, specText, "### 13.4 ", "### ", "## ")
	named := regexp.MustCompile("`(Test[A-Za-z0-9_]+)`").FindAllStringSubmatch(table, -1)
	if len(named) < 50 {
		t.Fatalf("the spec's raw test table names only %d tests, it covers R01 to R14", len(named))
	}
	cases := regexp.MustCompile(`(?m)^\| R(\d\d) `).FindAllStringSubmatch(table, -1)
	// R01 to R13 are the raw tool; R14 is what edit mode stores (issue #633).
	if len(cases) != 14 {
		t.Errorf("the spec's raw test table has %d cases, want R01 to R14", len(cases))
	}

	root := repoRootFromPackage(t)
	declared := map[string]bool{}
	decl := regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)
	for _, top := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range decl.FindAllStringSubmatch(string(data), -1) {
				declared[m[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range named {
		if !declared[m[1]] {
			t.Errorf("the spec's raw test table names %s, which no _test.go file declares", m[1])
		}
	}
}

// TestDocsStateTheCommandContractAndTheSupportedSeries locks what the spec and
// the runbook tell an operator about how a raw command reaches Ansible (section
// 8.5 of the spec, 5.1 of the runbook) to what the code does: the literal
// argument, the one limit, the kinds it refuses, the host-side expansion that
// is still there, and the series it was verified on. A statement added to the
// code and not to the documents, a limit that changes in one place, or a series
// added to ansible.SupportedSeries and not stated, fails here (AGENTS.md
// section 5.7).
func TestDocsStateTheCommandContractAndTheSupportedSeries(t *testing.T) {
	specText := readDocLines(t, specRelPath)
	runbookText := readDocLines(t, runbookRelPath)
	sections := map[string]string{
		"the spec's section 8.5":    section(t, specText, "### 8.5 ", "### ", "## "),
		"the runbook's section 5.1": section(t, runbookText, "### 5.1 ", "### ", "## "),
	}
	var wantSeries []string
	for _, s := range ansible.SupportedSeries {
		wantSeries = append(wantSeries, "`"+s+"`")
	}
	series := "支援的 ansible-core series（`internal/ansible.SupportedSeries`）：" + strings.Join(wantSeries, "、")
	limit := regexp.MustCompile(`長度大於 (\d+) 位元組`)
	// The kinds the encoder refuses, as the documents spell them.
	var kinds []string
	for _, k := range diagnose.LiteralCommandKinds() {
		kinds = append(kinds, string(k))
	}
	// The kinds a tool call can be refused with. An empty command is answered
	// invalid_param by the tool before it reaches the gate (the handler is
	// tested in cmd/pilot/cmd, TestRawDocsSayWhereAnEmptyCommandIsRefused), and
	// "encoding" is the encoder refusing its own output, not a client's command:
	// neither is a command_refused the documents may list for the tool.
	var toolKinds []string
	for _, k := range diagnose.LiteralCommandKinds() {
		if k != diagnose.LiteralCommandEmpty && k != diagnose.LiteralCommandEncoding {
			toolKinds = append(toolKinds, string(k))
		}
	}
	slices.Sort(toolKinds)
	refusalList := regexp.MustCompile("command_refused: <([a-z0-9_|]+)>")
	for name, text := range sections {
		flat := whitespace.ReplaceAllString(text, " ")
		for _, code := range []string{ReasonCommandRefused, ReasonAnsibleUnsupported} {
			if !strings.Contains(flat, code) {
				t.Errorf("%s does not name the reason %s", name, code)
			}
		}
		if !strings.Contains(flat, series) {
			t.Errorf("%s does not state the supported series as %q", name, series)
		}
		// The command is data, through the one encoder, and the gate's field is
		// the only way out.
		for _, want := range []string{"LiteralCommandArgs", "__ansible_unsafe", "shlex.split", "`$NAME`", "`${NAME}`", "`~`", "`~user`", "`key=value`", "env -C", "NUL", "UTF-8"} {
			if !strings.Contains(flat, want) {
				t.Errorf("%s does not state %s", name, want)
			}
		}
		for _, got := range numbersAfter(t, name, flat, limit) {
			if got != diagnose.MaxLiteralCommandBytes {
				t.Errorf("%s states the longest command as %d bytes, the code enforces %d", name, got, diagnose.MaxLiteralCommandBytes)
			}
		}
		for _, k := range kinds {
			if k == string(diagnose.LiteralCommandEncoding) {
				continue // an internal failure of the encoder, not a refusal of the client
			}
			if !strings.Contains(flat, "`"+k+"`") && !strings.Contains(flat, "<"+k+"|") && !strings.Contains(flat, "|"+k+"|") && !strings.Contains(flat, "|"+k+">") {
				t.Errorf("%s does not name the refusal kind %s", name, k)
			}
		}
		// What a tool call is refused with is listed as the code lists it, without the
		// kinds that cannot reach a tool call.
		shown := refusalList.FindStringSubmatch(flat)
		if shown == nil {
			t.Errorf("%s does not show the refusal the tool gives, command_refused: <kind|kind|...>", name)
		} else if got := strings.Split(shown[1], "|"); !slices.Equal(slices.Sorted(slices.Values(got)), toolKinds) {
			t.Errorf("%s shows the refusal the tool gives with the kinds %v, the code refuses a tool call with %v", name, got, toolKinds)
		}
		if strings.Contains(flat, "<empty|") {
			t.Errorf("%s still lists empty among what the tool refuses with command_refused: an empty command is invalid_param before the gate", name)
		}
		// The deny-list is gone: no document may still say a command is refused for
		// holding template syntax.
		for _, stale := range []string{"TemplateSyntaxIn", "RefusedSyntax", "含範本語法的指令會被拒絕", "拒絕含範本語法"} {
			if strings.Contains(flat, stale) {
				t.Errorf("%s still describes the removed deny-list (%q)", name, stale)
			}
		}
	}
	// The wire code of both refusals is the one the documents already state.
	for _, rel := range []string{specRelPath, runbookRelPath} {
		doc := readDoc(t, rel)
		if !strings.Contains(doc, "ansible_unsupported") || !strings.Contains(doc, "command_refused") {
			t.Errorf("%s does not mention both reason codes", rel)
		}
	}
	// The local tool is not the controlled tool: the spec says the encoding is
	// not applied there (section 8.5, "範圍").
	if !strings.Contains(sections["the spec's section 8.5"], "--enable-diagnose-raw") {
		t.Error("the spec's section 8.5 does not say the local --enable-diagnose-raw path is outside the encoding")
	}
}
