package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The longest a single raw command may run is stated in the spec and in the
// runbook; remoteDiagnoseStepTimeout is what the controlled tool enforces
// (AGENTS.md section 5.7: the same fact in two places needs a test). The
// limits that live in internal/mcpremote/rawgrant are checked there, in
// docs_consistency_test.go, which this one mirrors for the one value that
// belongs to this package.
func TestRawCommandLimitInDocsMatchesTheControlledTool(t *testing.T) {
	root := repoRootForTest(t)
	re := regexp.MustCompile(`單次(?:指令)?最多 (\d+) 秒`)
	want := int(remoteDiagnoseStepTimeout.Seconds())
	for _, rel := range []string{
		"docs/superpowers/specs/2026-10-30-pilot-mcp-remote-access-spec.md",
		"docs/runbooks/mcp-remote-access.md",
	} {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("the document that states the raw command limit is missing: %v", err)
		}
		text := strings.Join(strings.Fields(string(data)), " ")
		matches := re.FindAllStringSubmatch(text, -1)
		if len(matches) == 0 {
			t.Errorf("%s no longer states how long one raw command may run", rel)
		}
		for _, m := range matches {
			got, err := strconv.Atoi(m[1])
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("%s says one raw command may run %d seconds, remoteDiagnoseStepTimeout is %d", rel, got, want)
			}
		}
	}
}
