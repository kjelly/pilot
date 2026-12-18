package spec

// Regression lock for issue #491 (follow-up kjelly/pilot#502, first successor entry kjelly/pilot#593): three helper
// files are pinned, by SHA-256, into the unfinished transaction journal that
// playbooks/apply/files/wazuh-transaction.py writes before it takes Wazuh down for a version change.
//
//   - playbooks/files/pilot-wazuh-heartbeat is pinned as the journal reader's `checker_sha256`
//     (item.reader.checker_sha256, and the same field of the LOCAL_REPLAY_ACK receipt);
//   - playbooks/files/pilot-wazuh-delivery and playbooks/files/pilot-siem-relp-check are pinned as
//     the journal reader's `request.tools` (item.reader.request.tools[<name>], and the `tools` of
//     the LOCAL_REPLAY_ACK receipt).
//
// Recovery asks helper_pin_accepts whether the tracked helper may stand for the digest the journal pinned and refuses
// ("reader inspection helper differs from tracked source", "reader proof tool differs from tracked source") when it
// may not. Before #593 that answer was an exact comparison, so a journal written by an already-deployed pilot was
// stranded by ANY byte change to one of these files, a reworded comment included. That is not hypothetical: a target
// run showed a v1 journal written by the base pilot that the candidate could not recover, because the candidate had
// reworded one comment of the heartbeat helper (c7ef3558 restored the base bytes).
//
// The files are shipped to every host and recovery reads them from there, so a byte-for-byte test of the tracked
// source is the only check that sees this before a transaction is stranded on a real host: no behavior test would
// notice a comment. #593 needed to change pilot-wazuh-delivery (its preview cleanup refused a host for the size of
// /proc), so the exact comparison now has one declared exception: the coordinator's HELPER_SUCCESSORS maps a digest
// that released pilots pinned to the ONE digest the helper has now. This test is the other half of that mechanism:
//
//   - every digest a released pilot ever pinned for a helper is listed below (Released, oldest first, ending with the
//     tracked source's digest);
//   - a released digest other than the tracked one needs exactly one HELPER_SUCCESSORS entry mapping it to the tracked
//     digest; without it the journals that pin it are stranded;
//   - the table may not hold a chain (a pin is replaced by the tracked digest itself, never by an intermediate one), an
//     entry for a digest nobody released, an entry for the tracked digest itself or an entry for a helper whose bytes
//     must not change at all (heartbeat and relp-check: their pins stay exact);
//   - the table is read from the coordinator's syntax tree, nothing is imported or executed.
//
// The pins below are deliberately literals: changing a helper has to touch this table, and the person who touches it
// reads the failure text first.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// wazuhJournalPinnedHelper is one helper file whose digest a deployed transaction journal pins.
type wazuhJournalPinnedHelper struct {
	// Path is the tracked source, relative to the repository root.
	Path string
	// Released lists, oldest first, every digest of this helper that a released pilot pinned into journals or
	// receipts. The last one is the digest of the tracked bytes.
	Released []string
	// Field names where the journal records the digest.
	Field string
	// MaySucceed says whether HELPER_SUCCESSORS may declare a successor for this helper. Only the delivery helper
	// may (kjelly/pilot#593): heartbeat and relp-check keep their bytes, their pins are compared exactly.
	MaySucceed bool
}

// wazuhJournalPinnedHelpers is the table of helper files whose digest a deployed transaction journal pins.
var wazuhJournalPinnedHelpers = []wazuhJournalPinnedHelper{
	{
		Path:     "playbooks/files/pilot-wazuh-heartbeat",
		Released: []string{"b6930f26a27582c39e58bb181b1d5e6e496de18af030176f57e7c505c4e386c9"},
		Field:    "reader.checker_sha256",
	},
	{
		Path: "playbooks/files/pilot-wazuh-delivery",
		Released: []string{
			// The helper as released before #593: its preview cleanup refused a host over 8192 processes, 8192
			// descriptors of one process or 65536 bytes of one command line.
			"87513f32efdbbde496c518ea34807814b7b5a418d1f800b6f83373c22030a4f0",
			// The helper with the streamed census (kjelly/pilot#593).
			"715c7702bfb89ba9f07f80571e666fd85fbc00491ca1418ac6eddfe918c6c3f7",
		},
		Field:      "reader.request.tools",
		MaySucceed: true,
	},
	{
		Path:     "playbooks/files/pilot-siem-relp-check",
		Released: []string{"c13c280d5ead4fb2b6c3b923b7c334981e4a85a9c95bd6efdccab4107af527ac"},
		Field:    "reader.request.tools",
	},
}

// wazuhHelperSuccessor is one row of the coordinator's HELPER_SUCCESSORS: the helper's file name, the digest an older
// journal may pin and the digest of the tracked helper that stands for it.
type wazuhHelperSuccessor struct {
	Name, Pinned, Successor string
}

// wazuhHelperSuccessorsScript reads HELPER_SUCCESSORS from the coordinator's syntax tree: the module-level assignment
// must be a literal (a table built at run time could not be checked), and a duplicated key, which a dict literal would
// silently collapse, is reported through the key count.
const wazuhHelperSuccessorsScript = `import ast, json, sys
tree = ast.parse(open(sys.argv[1]).read())
found = []
for node in tree.body:
    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'HELPER_SUCCESSORS' for t in node.targets):
        found.append(node)
if len(found) != 1:
    sys.exit('HELPER_SUCCESSORS must be assigned exactly once at module level in ' + sys.argv[1])
table = ast.literal_eval(found[0].value)
if not isinstance(table, dict) or len(found[0].value.keys) != len(table):
    sys.exit('HELPER_SUCCESSORS must be a dict literal without a repeated key')
rows = []
for key, value in table.items():
    if not (isinstance(key, tuple) and len(key) == 2 and all(isinstance(part, str) for part in key) and isinstance(value, str)):
        sys.exit('HELPER_SUCCESSORS rows are (helper name, pinned digest) -> successor digest, all strings')
    rows.append([key[0], key[1], value])
print(json.dumps(rows))`

// readWazuhHelperSuccessors returns the rows of HELPER_SUCCESSORS in the coordinator source at path.
func readWazuhHelperSuccessors(path string) ([]wazuhHelperSuccessor, error) {
	// A missing interpreter is a failure, not a skip: a skipped consistency test checks nothing.
	python, err := exec.LookPath("python3")
	if err != nil {
		return nil, fmt.Errorf("python3 is required to read the coordinator's HELPER_SUCCESSORS: %w", err)
	}
	out, err := exec.Command(python, "-I", "-c", wazuhHelperSuccessorsScript, path).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("reading HELPER_SUCCESSORS from %s: %v: %s", path, err, strings.TrimSpace(string(out)))
	}
	var rows [][]string
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, fmt.Errorf("unreadable HELPER_SUCCESSORS rows %q: %w", out, err)
	}
	var table []wazuhHelperSuccessor
	for _, row := range rows {
		if len(row) != 3 {
			return nil, fmt.Errorf("HELPER_SUCCESSORS row %v is not (name, pinned, successor)", row)
		}
		table = append(table, wazuhHelperSuccessor{row[0], row[1], row[2]})
	}
	return table, nil
}

// wazuhJournalPinExplanation is the text every failure carries, so a reader of a red CI run learns
// why a comment-only change is refused without opening this file.
const wazuhJournalPinExplanation = `An unfinished Wazuh version-transaction journal written by an already-deployed pilot pins this file by SHA-256 (journal field %s). Recovery accepts the pinned digest only when the tracked file has it or when HELPER_SUCCESSORS in playbooks/apply/files/wazuh-transaction.py declares the tracked digest as its successor (kjelly/pilot#502, #593), so changing even one comment byte of a file without a successor strands every such journal: the host stays held with Wazuh down and recovery has no working remedy. %s`

const wazuhJournalPinNoSuccessor = `This helper has no successor path: restore the original bytes.`

const wazuhJournalPinSuccessorSteps = `To change pilot-wazuh-delivery on purpose: append its new sha256 to Released in internal/spec/wazuh_journal_pinned_helpers_regression_test.go, add one HELPER_SUCCESSORS entry (helper name, each earlier released digest) -> the new digest in wazuh-transaction.py, and make no entry a chain; otherwise restore the original bytes.`

// wazuhJournalPinHint is the closing sentence of a failure, by whether the helper may have a successor.
func wazuhJournalPinHint(helper wazuhJournalPinnedHelper) string {
	if helper.MaySucceed {
		return wazuhJournalPinSuccessorSteps
	}
	return wazuhJournalPinNoSuccessor
}

func wazuhJournalPinMessage(helper wazuhJournalPinnedHelper, detail string) string {
	return fmt.Sprintf("%s %s %s", helper.Path, detail, fmt.Sprintf(wazuhJournalPinExplanation, helper.Field, wazuhJournalPinHint(helper)))
}

var wazuhDigestShape = regexp.MustCompile(`^[a-f0-9]{64}$`)

// wazuhJournalPinProblems compares every pinned helper under root (a repository root, or a copy of one) with the
// released digests and the successors table, and returns one message per defect: a file that is missing, a tracked
// digest nobody released, a released digest that the tracked bytes would strand, and every table row that is stale,
// wrong, chained or for a helper that may not have one. It takes the root and the table so the negative controls can
// run it on a modified copy and a synthetic table, and the repository is never touched.
func wazuhJournalPinProblems(root string, pinned []wazuhJournalPinnedHelper, table []wazuhHelperSuccessor) []string {
	var problems []string
	tracked := map[string]string{} // helper name -> tracked digest
	byName := map[string]wazuhJournalPinnedHelper{}
	for _, helper := range pinned {
		name := filepath.Base(helper.Path)
		byName[name] = helper
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(helper.Path)))
		if err != nil {
			problems = append(problems, wazuhJournalPinMessage(helper, fmt.Sprintf("cannot be read (%v): a journal that pins it can no longer be recovered.", err)))
			continue
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		tracked[name] = got
		released := false
		for _, digest := range helper.Released {
			if !wazuhDigestShape.MatchString(digest) {
				problems = append(problems, fmt.Sprintf("%s lists %q as a released digest, which is not 64 lowercase hex digits", helper.Path, digest))
			}
			if digest == got {
				released = true
			}
		}
		if !released {
			problems = append(problems, wazuhJournalPinMessage(helper, fmt.Sprintf("changed: sha256 is %s, no released journal pins it (released: %s; %d bytes now).",
				got, strings.Join(helper.Released, ", "), len(data))))
			continue
		}
		if helper.Released[len(helper.Released)-1] != got {
			problems = append(problems, fmt.Sprintf("%s: the tracked digest %s must be the LAST entry of Released (oldest first): %s", helper.Path, got, strings.Join(helper.Released, ", ")))
		}
		for _, digest := range helper.Released {
			if digest == got {
				continue
			}
			if !helper.MaySucceed {
				problems = append(problems, fmt.Sprintf("%s lists the released digest %s besides the tracked %s, but this helper may not have a successor: its pin is compared exactly", helper.Path, digest, got))
				continue
			}
			found := false
			for _, row := range table {
				if row.Name == name && row.Pinned == digest {
					found = true
					break
				}
			}
			if !found {
				problems = append(problems, wazuhJournalPinMessage(helper, fmt.Sprintf("changed: released digest %s has no HELPER_SUCCESSORS entry to the tracked %s, so journals that pin it are stranded.", digest, got)))
			}
		}
	}

	// The table itself: every row stands for a released digest of a helper that may have a successor and names the
	// tracked digest; no row is a chain, and no (helper, digest) is listed twice.
	seen := map[[2]string]bool{}
	successors := map[[2]string]bool{}
	for _, row := range table {
		successors[[2]string{row.Name, row.Successor}] = true
	}
	for _, row := range table {
		key := [2]string{row.Name, row.Pinned}
		label := fmt.Sprintf("HELPER_SUCCESSORS (%s, %s)", row.Name, row.Pinned)
		if seen[key] {
			problems = append(problems, label+" is listed twice")
		}
		seen[key] = true
		helper, ok := byName[row.Name]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("%s names a helper that no journal pins: nothing can read the entry", label))
			continue
		case !helper.MaySucceed:
			problems = append(problems, fmt.Sprintf("%s: %s may not have a successor: its pin is compared exactly and its bytes must not change", label, helper.Path))
			continue
		}
		if !wazuhDigestShape.MatchString(row.Pinned) || !wazuhDigestShape.MatchString(row.Successor) {
			problems = append(problems, label+" -> "+row.Successor+": both digests must be 64 lowercase hex digits")
		}
		inReleased := false
		for _, digest := range helper.Released {
			if digest == row.Pinned {
				inReleased = true
			}
		}
		switch {
		case !inReleased:
			problems = append(problems, label+" is not a released digest of "+helper.Path+": it accepts nothing a released pilot wrote (list it in Released or delete the entry)")
		case row.Pinned == tracked[row.Name]:
			problems = append(problems, label+" names the tracked digest itself: a stale entry, the pin is already accepted exactly (delete it)")
		case row.Successor != tracked[row.Name]:
			if got, present := tracked[row.Name]; present {
				problems = append(problems, wazuhJournalPinMessage(helper, fmt.Sprintf("changed: HELPER_SUCCESSORS maps released digest %s to %s, but the tracked file is %s, so journals that pin %s are stranded.", row.Pinned, row.Successor, got, row.Pinned)))
			}
		}
		if successors[[2]string{row.Name, row.Pinned}] {
			problems = append(problems, label+" is also the successor of another entry: a chain (a pin is replaced by the tracked digest, never by an intermediate one)")
		}
	}
	return problems
}

// readTrackedWazuhHelperSuccessors reads the table from the repository's coordinator.
func readTrackedWazuhHelperSuccessors(t *testing.T) []wazuhHelperSuccessor {
	t.Helper()
	table, err := readWazuhHelperSuccessors(filepath.Join("..", "..", "playbooks", "apply", "files", "wazuh-transaction.py"))
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// TestRegression_WazuhJournalPinnedHelpersKeepTheirBytes fails when one of the three helpers that a deployed
// transaction journal pins has a digest that no released pilot pinned, or when a digest a released pilot pinned would
// no longer be accepted by the tracked bytes.
func TestRegression_WazuhJournalPinnedHelpersKeepTheirBytes(t *testing.T) {
	for _, problem := range wazuhJournalPinProblems(filepath.Join("..", ".."), wazuhJournalPinnedHelpers, readTrackedWazuhHelperSuccessors(t)) {
		t.Error(problem)
	}
}

// TestRegression_WazuhJournalPinnedHelperTableMatchesTheCoordinator keeps the table honest from the
// other side: wazuh-transaction.py must still pin exactly these helpers (so the table cannot go
// stale when the pin moves), must judge a pin only through helper_pin_accepts with HELPER_SUCCESSORS as a literal,
// and the comment that points a maintainer at this test must still be there.
func TestRegression_WazuhJournalPinnedHelperTableMatchesTheCoordinator(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "playbooks", "apply", "files", "wazuh-transaction.py"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if !strings.Contains(src, "'checker_sha256'") {
		t.Errorf("wazuh-transaction.py no longer writes 'checker_sha256' into the journal: the heartbeat pin in this test is stale; update the table with the new pin (kjelly/pilot#502)")
	}
	if !strings.Contains(src, ".get('tools'") {
		t.Errorf("wazuh-transaction.py no longer reads the journal request 'tools': the delivery/relp pins in this test are stale; update the table with the new pin (kjelly/pilot#502)")
	}
	for _, helper := range wazuhJournalPinnedHelpers {
		name := filepath.Base(helper.Path)
		if !strings.Contains(src, "'"+name+"'") {
			t.Errorf("wazuh-transaction.py no longer names %q: the pin of %s in this test is stale", name, helper.Path)
		}
	}
	if !strings.Contains(src, "wazuh_journal_pinned_helpers_regression_test.go") {
		t.Errorf("wazuh-transaction.py lost the comment that points at wazuh_journal_pinned_helpers_regression_test.go next to the journal's helper pins")
	}
	if !strings.Contains(src, "def helper_pin_accepts(") {
		t.Errorf("wazuh-transaction.py no longer defines helper_pin_accepts: the single judgment of a helper pin is gone, and this test's successor model describes nothing")
	}
}

// TestRegression_WazuhJournalPinnedHelperGuardFires is the negative control (AGENTS.md §5.12): the
// comparison must pass on exact copies of the helpers and must fail, naming the file and the
// journal field, for the smallest edits that strand a journal. Each case works on a copy under
// t.TempDir(); the repository is not modified.
func TestRegression_WazuhJournalPinnedHelperGuardFires(t *testing.T) {
	root := filepath.Join("..", "..")
	table := readTrackedWazuhHelperSuccessors(t)
	copyHelpers := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		for _, helper := range wazuhJournalPinnedHelpers {
			data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(helper.Path)))
			if err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(dir, filepath.FromSlash(helper.Path))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dst, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	digestOf := func(t *testing.T, dir string, helper wazuhJournalPinnedHelper) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(helper.Path)))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	byPath := func(path string) wazuhJournalPinnedHelper {
		for _, helper := range wazuhJournalPinnedHelpers {
			if helper.Path == path {
				return helper
			}
		}
		t.Fatalf("no pinned helper %s", path)
		return wazuhJournalPinnedHelper{}
	}
	const delivery = "playbooks/files/pilot-wazuh-delivery"
	contains := func(problems []string, wants ...string) bool {
		for _, problem := range problems {
			ok := true
			for _, want := range wants {
				ok = ok && strings.Contains(problem, want)
			}
			if ok {
				return true
			}
		}
		return false
	}
	// editDelivery returns a copy whose delivery helper has different bytes, and that new digest.
	editDelivery := func(t *testing.T) (string, string) {
		t.Helper()
		dir := copyHelpers(t)
		path := filepath.Join(dir, filepath.FromSlash(delivery))
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '#'), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir, digestOf(t, dir, byPath(delivery))
	}

	t.Run("exact copies pass", func(t *testing.T) {
		if problems := wazuhJournalPinProblems(copyHelpers(t), wazuhJournalPinnedHelpers, table); len(problems) != 0 {
			t.Fatalf("an exact copy of the helpers must pass, got %v", problems)
		}
	})

	for _, helper := range wazuhJournalPinnedHelpers {
		helper := helper
		edits := map[string]func([]byte) []byte{
			// One extra comment byte at the end of the file: a Python comment, no behavior change.
			"one extra comment byte": func(b []byte) []byte { return append(b, '#') },
			// A reworded comment is one changed byte in the middle (what stranded the v1 journal).
			"one changed byte": func(b []byte) []byte {
				out := append([]byte(nil), b...)
				for i, c := range out {
					if c == 'a' {
						out[i] = 'b'
						return out
					}
				}
				t.Fatal("no byte to change")
				return nil
			},
			"line endings": func(b []byte) []byte {
				return []byte(strings.Replace(string(b), "\n", "\r\n", 1))
			},
			"trailing newline removed": func(b []byte) []byte { return b[:len(b)-1] },
		}
		for name, edit := range edits {
			name, edit := name, edit
			t.Run(helper.Path+" "+name, func(t *testing.T) {
				dir := copyHelpers(t)
				path := filepath.Join(dir, filepath.FromSlash(helper.Path))
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				changed := edit(data)
				if string(changed) == string(data) {
					t.Fatal("the edit did not change the file: the control proves nothing")
				}
				if err := os.WriteFile(path, changed, 0o644); err != nil {
					t.Fatal(err)
				}
				problems := wazuhJournalPinProblems(dir, wazuhJournalPinnedHelpers, table)
				if len(problems) == 0 {
					t.Fatalf("editing %s without a Released digest and a successor entry must fail", helper.Path)
				}
				if !helper.MaySucceed && len(problems) != 1 {
					t.Fatalf("want exactly one problem (only %s was edited, and it has no successor path), got %d: %v", helper.Path, len(problems), problems)
				}
				wants := []string{helper.Path, helper.Field, "kjelly/pilot#502", "strands every such journal"}
				if helper.MaySucceed {
					wants = append(wants, "HELPER_SUCCESSORS", "append its new sha256 to Released")
				} else {
					wants = append(wants, "restore the original bytes")
				}
				if !contains(problems, wants...) {
					t.Errorf("no failure message says %q:\n%s", wants, strings.Join(problems, "\n"))
				}
			})
		}
	}

	t.Run("a missing helper fails", func(t *testing.T) {
		dir := copyHelpers(t)
		gone := wazuhJournalPinnedHelpers[0]
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(gone.Path))); err != nil {
			t.Fatal(err)
		}
		problems := wazuhJournalPinProblems(dir, wazuhJournalPinnedHelpers, table)
		if len(problems) != 1 || !strings.Contains(problems[0], gone.Path) || !strings.Contains(problems[0], "cannot be read") {
			t.Fatalf("a deleted helper must be reported as unreadable, got %v", problems)
		}
	})

	// The successor mechanism, both ways. A legitimate change of the delivery helper needs its new digest in Released
	// and a successor row from EVERY earlier released digest; leave either out, point a row at the wrong digest, chain
	// the rows, or list a row nobody can read, and the guard must say so.
	pinnedWith := func(extra string) []wazuhJournalPinnedHelper {
		out := append([]wazuhJournalPinnedHelper(nil), wazuhJournalPinnedHelpers...)
		for i := range out {
			if out[i].Path == delivery {
				out[i].Released = append(append([]string(nil), out[i].Released...), extra)
			}
		}
		return out
	}
	rowsTo := func(target string) []wazuhHelperSuccessor {
		var rows []wazuhHelperSuccessor
		for _, digest := range byPath(delivery).Released {
			rows = append(rows, wazuhHelperSuccessor{"pilot-wazuh-delivery", digest, target})
		}
		return rows
	}

	t.Run("a deliberate delivery change with its Released digest and one row per earlier digest passes", func(t *testing.T) {
		dir, next := editDelivery(t)
		if problems := wazuhJournalPinProblems(dir, pinnedWith(next), rowsTo(next)); len(problems) != 0 {
			t.Fatalf("a legitimate successor change must pass, got %v", problems)
		}
	})
	t.Run("changed bytes without a table row strand the journals that pin the old digest", func(t *testing.T) {
		dir, next := editDelivery(t)
		problems := wazuhJournalPinProblems(dir, pinnedWith(next), nil)
		if !contains(problems, "no HELPER_SUCCESSORS entry", wazuhJournalPinnedHelpers[1].Released[0]) {
			t.Fatalf("a delivery change with no successor row must name the stranded digest, got %v", problems)
		}
	})
	t.Run("one row missing is enough to fail", func(t *testing.T) {
		dir, next := editDelivery(t)
		rows := rowsTo(next)
		problems := wazuhJournalPinProblems(dir, pinnedWith(next), rows[1:])
		if !contains(problems, "no HELPER_SUCCESSORS entry", rows[0].Pinned) {
			t.Fatalf("the earliest released digest has no row and must be named, got %v", problems)
		}
	})
	t.Run("a row that points at the wrong digest fails", func(t *testing.T) {
		dir, next := editDelivery(t)
		wrong := strings.Repeat("f", 64)
		problems := wazuhJournalPinProblems(dir, pinnedWith(next), rowsTo(wrong))
		if !contains(problems, "maps released digest", wrong, "but the tracked file is "+next) {
			t.Fatalf("a row that maps to a digest other than the tracked one must fail naming both, got %v", problems)
		}
	})
	t.Run("the delivery digest is changed and the table is not: the old row points at a file that is gone", func(t *testing.T) {
		dir, next := editDelivery(t)
		// The table still maps the old digest to the digest of the unedited file (the real one), and Released knows only it.
		problems := wazuhJournalPinProblems(dir, wazuhJournalPinnedHelpers, table)
		if !contains(problems, "changed: sha256 is "+next) {
			t.Fatalf("a tracked digest nobody released must fail, got %v", problems)
		}
	})
	t.Run("a chain fails", func(t *testing.T) {
		dir, next := editDelivery(t)
		released := byPath(delivery).Released
		middle := released[len(released)-1]
		// oldest -> middle and middle -> next: each earlier digest would need to hop twice.
		rows := []wazuhHelperSuccessor{
			{"pilot-wazuh-delivery", released[0], middle},
			{"pilot-wazuh-delivery", middle, next},
		}
		problems := wazuhJournalPinProblems(dir, pinnedWith(next), rows)
		if !contains(problems, "chain") || !contains(problems, "maps released digest", released[0]) {
			t.Fatalf("a chained table must fail as a chain and for the digest that hops twice, got %v", problems)
		}
	})
	t.Run("a row for a helper that must not change fails", func(t *testing.T) {
		rows := append(append([]wazuhHelperSuccessor(nil), table...),
			wazuhHelperSuccessor{"pilot-wazuh-heartbeat", wazuhJournalPinnedHelpers[0].Released[0], strings.Repeat("a", 64)})
		problems := wazuhJournalPinProblems(copyHelpers(t), wazuhJournalPinnedHelpers, rows)
		if !contains(problems, "pilot-wazuh-heartbeat", "may not have a successor") {
			t.Fatalf("heartbeat has no successor path, got %v", problems)
		}
	})
	t.Run("a row nobody released fails", func(t *testing.T) {
		rows := append(append([]wazuhHelperSuccessor(nil), table...),
			wazuhHelperSuccessor{"pilot-wazuh-delivery", strings.Repeat("c", 64), byPath(delivery).Released[1]})
		problems := wazuhJournalPinProblems(copyHelpers(t), wazuhJournalPinnedHelpers, rows)
		if !contains(problems, "is not a released digest") {
			t.Fatalf("a row for a digest no released pilot pinned accepts nothing and must fail, got %v", problems)
		}
	})
	t.Run("a stale row for the tracked digest fails", func(t *testing.T) {
		tracked := byPath(delivery).Released[1]
		rows := append(append([]wazuhHelperSuccessor(nil), table...), wazuhHelperSuccessor{"pilot-wazuh-delivery", tracked, tracked})
		problems := wazuhJournalPinProblems(copyHelpers(t), wazuhJournalPinnedHelpers, rows)
		if !contains(problems, "names the tracked digest itself") {
			t.Fatalf("a row for the tracked digest is stale and must fail, got %v", problems)
		}
	})
	t.Run("a row for a helper nobody pins fails", func(t *testing.T) {
		rows := append(append([]wazuhHelperSuccessor(nil), table...), wazuhHelperSuccessor{"pilot-other", strings.Repeat("a", 64), strings.Repeat("b", 64)})
		problems := wazuhJournalPinProblems(copyHelpers(t), wazuhJournalPinnedHelpers, rows)
		if !contains(problems, "names a helper that no journal pins") {
			t.Fatalf("a row for an unknown helper must fail, got %v", problems)
		}
	})
	t.Run("a heartbeat release without the exact pin fails", func(t *testing.T) {
		pinned := append([]wazuhJournalPinnedHelper(nil), wazuhJournalPinnedHelpers...)
		pinned[0].Released = []string{strings.Repeat("d", 64), pinned[0].Released[0]}
		problems := wazuhJournalPinProblems(copyHelpers(t), pinned, table)
		if !contains(problems, "may not have a successor", "compared exactly") {
			t.Fatalf("a second released heartbeat digest has no way to be accepted and must fail, got %v", problems)
		}
	})
}

// TestRegression_WazuhHelperSuccessorsAreReadFromALiteral keeps the reader honest: it must refuse a table it cannot read
// as a literal, a table assigned twice, a repeated key and a malformed row, each of which would let the checks above pass
// on a table other than the one the coordinator uses.
func TestRegression_WazuhHelperSuccessorsAreReadFromALiteral(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "coordinator.py")
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	good := "HELPER_SUCCESSORS = {('pilot-wazuh-delivery', '" + a + "'): '" + b + "'}\n"
	rows, err := readWazuhHelperSuccessors(write(t, good))
	if err != nil || len(rows) != 1 || rows[0] != (wazuhHelperSuccessor{"pilot-wazuh-delivery", a, b}) {
		t.Fatalf("a literal table must be read as written, got %v, %v", rows, err)
	}
	for name, body := range map[string]string{
		"absent":         "OTHER = {}\n",
		"computed":       "HELPER_SUCCESSORS = dict([(('pilot-wazuh-delivery', '" + a + "'), '" + b + "')])\n",
		"assigned twice": good + good,
		"repeated key":   "HELPER_SUCCESSORS = {('pilot-wazuh-delivery', '" + a + "'): '" + b + "', ('pilot-wazuh-delivery', '" + a + "'): '" + a + "'}\n",
		"not a pair":     "HELPER_SUCCESSORS = {'pilot-wazuh-delivery': '" + b + "'}\n",
		"not a string":   "HELPER_SUCCESSORS = {('pilot-wazuh-delivery', '" + a + "'): 7}\n",
		"a list":         "HELPER_SUCCESSORS = []\n",
	} {
		if _, err := readWazuhHelperSuccessors(write(t, body)); err == nil {
			t.Errorf("%s: the reader must refuse a table that is not one literal dict of string pairs", name)
		}
	}
}
