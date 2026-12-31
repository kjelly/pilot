package approvalsig

import (
	"os/exec"
	"strings"
	"testing"
)

// pilot-approve and pilot-admin-intake link this package and must not carry
// the deploy engine, the inventory or secret-reading code with it
// (kjelly/pilot#706). The package may depend on the standard library and on
// golang.org/x/crypto (with the golang.org/x/sys it needs), nothing else.
func TestPackageDependenciesStayMinimal(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	deps := strings.Fields(string(out))
	if len(deps) < 2 {
		t.Fatalf("go list -deps returned %d non-standard packages; the check saw nothing", len(deps))
	}
	sawSelf := false
	for _, dep := range deps {
		switch {
		case dep == "github.com/kjelly/pilot/internal/approvalsig":
			sawSelf = true
		case strings.HasPrefix(dep, "golang.org/x/crypto/"), strings.HasPrefix(dep, "golang.org/x/sys/"):
		default:
			t.Errorf("approvalsig depends on %s", dep)
		}
	}
	if !sawSelf {
		t.Fatalf("go list -deps did not list the package itself: %v", deps)
	}
}
