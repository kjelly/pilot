package spec

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// The helper's lockout and removal rules (docs/verification/host-firewall.md §1.7).
func TestRegression_HostFirewallHelperBehavior(t *testing.T) {
	out, err := exec.Command("python3", "-I", "testdata/host_firewall_test.py").CombinedOutput()
	if err != nil {
		t.Fatalf("host firewall helper tests failed: %v\n%s", err, out)
	}
}

// A markdown-escaped pipe is not unescaped by the spec parser, so such a row
// lints clean and then runs a broken command.
func TestRegression_HostFirewallSpecRows(t *testing.T) {
	parsed, err := Parse("../../docs/verification/host-firewall.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Rows) != 6 {
		t.Fatalf("rows = %d, want 6", len(parsed.Rows))
	}
	for i, row := range parsed.Rows {
		if want := fmt.Sprintf("C%d", i+1); row.ID != want {
			t.Errorf("row %d id = %s, want %s", i, row.ID, want)
		}
		if row.Expected != "0" {
			t.Errorf("%s expected = %q, want 0", row.ID, row.Expected)
		}
		if strings.Contains(row.Command, `\|`) || !strings.HasSuffix(row.Command, "'") {
			t.Errorf("%s command was not parsed whole: %q", row.ID, row.Command)
		}
		if !NeedsBecome(row) {
			t.Errorf("%s must run as root", row.ID)
		}
	}
}
