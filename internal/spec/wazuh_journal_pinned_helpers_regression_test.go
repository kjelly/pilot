package spec

// Regression lock for issue #491 (follow-up kjelly/pilot#502): three helper files are pinned, by
// SHA-256, into the unfinished transaction journal that playbooks/apply/files/wazuh-transaction.py
// writes before it takes Wazuh down for a version change.
//
//   - playbooks/files/pilot-wazuh-heartbeat is pinned as the journal reader's `checker_sha256`
//     (item.reader.checker_sha256, and the same field of the LOCAL_REPLAY_ACK receipt);
//   - playbooks/files/pilot-wazuh-delivery and playbooks/files/pilot-siem-relp-check are pinned as
//     the journal reader's `request.tools` (item.reader.request.tools[<name>], and the `tools` of
//     the LOCAL_REPLAY_ACK receipt).
//
// Recovery compares the pin with the tracked source's digest and refuses ("reader inspection
// helper differs from tracked source", "reader proof tool differs from tracked source") when they
// differ. So a journal written by an already-deployed pilot is stranded by ANY byte change to one
// of these files, a reworded comment included. That is not hypothetical: a target run showed a v1
// journal written by the base pilot that the candidate could not recover, because the candidate had
// reworded one comment of the heartbeat helper (c7ef3558 restored the base bytes).
//
// The files are shipped to every host and recovery reads them from there, so a byte-for-byte test
// of the tracked source is the only check that sees this before a transaction is stranded on a
// real host: no behavior test would notice a comment. The pin below is therefore deliberately a
// literal: changing a helper has to touch this table, and the person who touches it reads the
// failure text first. The design that removes the constraint (a recovery compatibility path that
// accepts the digests of the previously shipped helpers) is kjelly/pilot#502; until it exists the
// answer to a failure is to put the bytes back, not to update the pin.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// wazuhJournalPinnedHelper is one helper file whose bytes a deployed transaction journal pins.
type wazuhJournalPinnedHelper struct {
	// Path is the tracked source, relative to the repository root.
	Path string
	// SHA256 is the digest of the tracked bytes that the last released pilot wrote into journals.
	SHA256 string
	// Field names where the journal records the digest.
	Field string
}

// wazuhJournalPinnedHelpers is the table of files whose bytes must not change without a recovery
// compatibility path (kjelly/pilot#502).
var wazuhJournalPinnedHelpers = []wazuhJournalPinnedHelper{
	{
		Path:   "playbooks/files/pilot-wazuh-heartbeat",
		SHA256: "b6930f26a27582c39e58bb181b1d5e6e496de18af030176f57e7c505c4e386c9",
		Field:  "reader.checker_sha256",
	},
	{
		Path:   "playbooks/files/pilot-wazuh-delivery",
		SHA256: "87513f32efdbbde496c518ea34807814b7b5a418d1f800b6f83373c22030a4f0",
		Field:  "reader.request.tools",
	},
	{
		Path:   "playbooks/files/pilot-siem-relp-check",
		SHA256: "c13c280d5ead4fb2b6c3b923b7c334981e4a85a9c95bd6efdccab4107af527ac",
		Field:  "reader.request.tools",
	},
}

// wazuhJournalPinExplanation is the text every failure carries, so a reader of a red CI run learns
// why a comment-only change is refused without opening this file.
const wazuhJournalPinExplanation = `An unfinished Wazuh version-transaction journal written by an already-deployed pilot pins this file by SHA-256 (journal field %s). Recovery compares that pin with the tracked file and refuses ("reader inspection helper differs from tracked source" / "reader proof tool differs from tracked source") when they differ, so changing even one comment byte strands every such journal: the host stays held with Wazuh down and recovery has no working remedy. A change to this file must come with a recovery compatibility path that accepts the digest the previously released pilot pinned (see kjelly/pilot#502); only then update the pin in internal/spec/wazuh_journal_pinned_helpers_regression_test.go. Until that path exists, restore the original bytes.`

// wazuhJournalPinProblems compares every pinned helper under root (a repository root, or a copy of
// one) with the table and returns one message per file that differs, is missing or is not a regular
// file. It takes the root so the negative control can run it on a modified copy and the repository
// is never touched.
func wazuhJournalPinProblems(root string, pinned []wazuhJournalPinnedHelper) []string {
	var problems []string
	for _, helper := range pinned {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(helper.Path)))
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s cannot be read (%v): a journal that pins it can no longer be recovered. %s",
				helper.Path, err, fmt.Sprintf(wazuhJournalPinExplanation, helper.Field)))
			continue
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != helper.SHA256 {
			problems = append(problems, fmt.Sprintf("%s changed: sha256 is %s, the released journals pin %s (%d bytes now). %s",
				helper.Path, got, helper.SHA256, len(data), fmt.Sprintf(wazuhJournalPinExplanation, helper.Field)))
		}
	}
	return problems
}

// TestRegression_WazuhJournalPinnedHelpersKeepTheirBytes fails when one of the three helpers that a
// deployed transaction journal pins is not byte-identical to the released source.
func TestRegression_WazuhJournalPinnedHelpersKeepTheirBytes(t *testing.T) {
	for _, problem := range wazuhJournalPinProblems(filepath.Join("..", ".."), wazuhJournalPinnedHelpers) {
		t.Error(problem)
	}
}

// TestRegression_WazuhJournalPinnedHelperTableMatchesTheCoordinator keeps the table honest from the
// other side: wazuh-transaction.py must still pin exactly these helpers (so the table cannot go
// stale when the pin moves), and the comment that points a maintainer at this test must still be
// there.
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
}

// TestRegression_WazuhJournalPinnedHelperGuardFires is the negative control (AGENTS.md §5.12): the
// comparison must pass on exact copies of the helpers and must fail, naming the file and the
// journal field, for the smallest edits that strand a journal. Each case works on a copy under
// t.TempDir(); the repository is not modified.
func TestRegression_WazuhJournalPinnedHelperGuardFires(t *testing.T) {
	root := filepath.Join("..", "..")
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

	t.Run("exact copies pass", func(t *testing.T) {
		if problems := wazuhJournalPinProblems(copyHelpers(t), wazuhJournalPinnedHelpers); len(problems) != 0 {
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
				problems := wazuhJournalPinProblems(dir, wazuhJournalPinnedHelpers)
				if len(problems) != 1 {
					t.Fatalf("want exactly one problem (only %s was edited), got %d: %v", helper.Path, len(problems), problems)
				}
				for _, want := range []string{helper.Path, helper.Field, "kjelly/pilot#502", "strands every such journal", "restore the original bytes"} {
					if !strings.Contains(problems[0], want) {
						t.Errorf("the failure message does not say %q:\n%s", want, problems[0])
					}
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
		problems := wazuhJournalPinProblems(dir, wazuhJournalPinnedHelpers)
		if len(problems) != 1 || !strings.Contains(problems[0], gone.Path) || !strings.Contains(problems[0], "cannot be read") {
			t.Fatalf("a deleted helper must be reported as unreadable, got %v", problems)
		}
	})
}
