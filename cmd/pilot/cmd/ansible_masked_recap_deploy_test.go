package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/delivery"
)

// Issue #455 through the deploy transaction: the second run of the idempotency check prints a real
// ansible-core recap (internal/ansible/testdata/masked-recap), and the step reads "changed=0" from it.
// With ansible-core 2.22 a vault value masks a count and a host name; the lines that still parse
// add up to 0, so the step used to pass a run that changed two tasks.
const idempotencyRecapScript = `#!/bin/sh
kind=apply
for a in "$@"; do [ "$a" = --check ] && kind=check; done
echo "run $kind" >> "$LOG"
if [ "$kind" = check ]; then
  printf 'PLAY RECAP *********\nipa-1 : ok=1 changed=0 unreachable=0 failed=0 skipped=0 rescued=0 ignored=0\n'
  exit 0
fi
n=$(cat "$COUNT" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$COUNT"
if [ "$n" = 1 ]; then
  printf 'PLAY RECAP *********\nipa-1 : ok=1 changed=2 unreachable=0 failed=0 skipped=0 rescued=0 ignored=0\n'
  exit 0
fi
cat "$SECOND_RECAP"
`

func TestDeployIdempotencyStepReadsTheRecapOnlyWhenItIsReal(t *testing.T) {
	recap := func(name string) string {
		return filepath.Join("..", "..", "..", "internal", "ansible", "testdata", "masked-recap", name)
	}
	run := func(t *testing.T, second string) (delivery.Result, error) {
		t.Helper()
		abs, err := filepath.Abs(recap(second))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(abs); err != nil {
			t.Fatal(err)
		}
		h := newDeployLockHarness(t)
		h.runner.Binary = writeScript(t, "ansible-playbook", idempotencyRecapScript)
		t.Setenv("SECOND_RECAP", abs)
		return h.run(identityPlaybookForTest, deploymentTransactionOptions{Idempotency: delivery.IdempotencyAlways})
	}

	t.Run("a real recap with no change passes", func(t *testing.T) {
		result, err := run(t, "a219-unchanged.txt")
		if err != nil || result.Outcome != delivery.OutcomeSuccess {
			t.Fatalf("outcome = %s, err = %v", result.Outcome, err)
		}
	})
	t.Run("a real recap with changes fails and counts them", func(t *testing.T) {
		_, err := run(t, "a219-changed.txt")
		if err == nil || !strings.Contains(err.Error(), "2 個變更") {
			t.Fatalf("err = %v, want the two changes of the second run", err)
		}
	})
	for _, name := range []string{"a222-changed-masked.txt", "a222-host-masked.txt", "a222-counts-masked.txt"} {
		t.Run("a masked recap is refused: "+name, func(t *testing.T) {
			result, err := run(t, name)
			if err == nil || result.Outcome == delivery.OutcomeSuccess {
				t.Fatalf("a masked recap passed the idempotency check: outcome = %s, err = %v", result.Outcome, err)
			}
			if !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "冪等性檢查無法確認 changed=0") {
				t.Fatalf("the refusal does not say that the recap is masked and the check inconclusive: %v", err)
			}
		})
	}
}

// checkAppliedHosts: a host that is missing from a masked recap may be missing because its line
// was masked. The refusal stands (a masked name is never an inventory host, and a line whose counts
// are masked does not parse) and says so, with what to do; an unmasked recap's messages are unchanged.
func TestCheckAppliedHostsSaysWhenTheRecapIsMasked(t *testing.T) {
	recap := func(name string) string {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "ansible", "testdata", "masked-recap", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// h2 is printed as h<placeholder>: it is not in the recap under its name.
	err := checkAppliedHosts(recap("a222-host-masked.txt"), []string{"h1", "h2"}, true)
	if err == nil || !strings.Contains(err.Error(), "h2") || !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "ansible-core 2.19") {
		t.Fatalf("err = %v, want the missing host h2, the placeholder and what to do", err)
	}
	// Every count masked: no line parses, and the message does not say the play matched no host.
	err = checkAppliedHosts(recap("a222-counts-masked.txt"), []string{"h1"}, false)
	if err == nil || !strings.Contains(err.Error(), ansible.MaskPlaceholder) {
		t.Fatalf("err = %v, want a refusal that names the placeholder", err)
	}
	// The same recaps without the placeholder: nothing is added, and a host that is there is found.
	if err := checkAppliedHosts(recap("a219-changed.txt"), []string{"h1", "h2"}, true); err != nil {
		t.Fatalf("unmasked recap: %v", err)
	}
	err = checkAppliedHosts(recap("a219-changed.txt"), []string{"h3"}, true)
	if err == nil || strings.Contains(err.Error(), ansible.MaskPlaceholder) {
		t.Fatalf("unmasked recap, missing host: err = %v, want the plain refusal", err)
	}
	// A host that is in a partly masked recap is still found (the other host's name is the masked one).
	if err := checkAppliedHosts(recap("a222-host-masked.txt"), []string{"h1"}, true); err != nil {
		t.Fatalf("h1 is in the recap: %v", err)
	}
}
