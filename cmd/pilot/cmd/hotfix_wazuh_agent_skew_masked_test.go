package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455 through the real entry: a run whose marker lines ansible-core 2.22 masked (a real
// capture: a host name and the manager version hold a vault value) is refused before anything is
// asked or changed, and says why. The same run without the placeholder goes through the plan.
func TestHotfixWazuhAgentSkewRefusesAMaskedObservation(t *testing.T) {
	masked, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "hotfix", "testdata", "ansible-2.22-masked-markers.txt"))
	if err != nil {
		t.Fatal(err)
	}
	h := newHotfixSkewHarness(t, string(masked), "", 0, 0)
	hotfixSkewPreviewOnlyFlag = true // no terminal: print the plan only (the harness restores the flag)
	out, runErr := h.run()
	if runErr == nil {
		t.Fatalf("a masked observation was accepted; output:\n%s", out)
	}
	if !strings.Contains(runErr.Error(), ansible.MaskPlaceholder) || !strings.Contains(runErr.Error(), "沒有變更任何東西") {
		t.Fatalf("the refusal does not say that it is the masking and that nothing was changed: %v", runErr)
	}
	if calls := h.calls(); len(calls) != 1 || !strings.Contains(calls[0], "pilot_hotfix_mode=observe") {
		t.Fatalf("ansible-playbook calls = %q, want only the read-only observe run", calls)
	}
	if strings.Contains(out, "h"+ansible.MaskPlaceholder) {
		t.Fatalf("the output names a host that holds the placeholder:\n%s", out)
	}
}
