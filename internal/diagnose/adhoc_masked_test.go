package diagnose

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455: a diagnosis reads each step's stdout, rc and message out of the JSON callback, which
// ansible-core 2.22 masks where a value equals a vault value. The documents are real captures of
// `ansible h1 -m shell -a "sh -c 'exit 2'; echo $?"` with a vault-encrypted vars file whose value is the
// number 2 (internal/tools/testdata/ansible-masked): 2.19 prints the echoed 2, 2.22 the placeholder.

func maskedCallback(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "tools", "testdata", "ansible-masked", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDecodeAdHocResultRefusesAMaskedStep(t *testing.T) {
	_, err := DecodeAdHocResult(maskedCallback(t, "json-rc-echo-a222-masked.json"), "h1")
	if err == nil || !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "ansible-core 2.19") {
		t.Fatalf("err = %v, want a refusal that names the placeholder and says what to do: the step's stdout is not what the host printed", err)
	}
	// A document whose numbers are masked is not JSON; the refusal says why.
	_, err = DecodeAdHocResult(maskedCallback(t, "json-number-a222-masked.json"), "h1")
	if err == nil || !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "ansible-core 2.19") {
		t.Fatalf("err = %v, want the JSON failure to say that Ansible masked it", err)
	}
}

func TestDecodeAdHocResultReadsTheSameStepWhenNothingIsMasked(t *testing.T) {
	res, err := DecodeAdHocResult(maskedCallback(t, "json-rc-echo-a219.json"), "h1")
	if err != nil || res.Stdout != "2" || !res.RCKnown || res.RC != 0 {
		t.Fatalf("DecodeAdHocResult = (%+v, %v), want the echoed 2 and the command's rc 0", res, err)
	}
}

// A step that went wrong is a RunErr, which is not an observation of the host.
func TestRunStepsReportsAMaskedStepAsARunError(t *testing.T) {
	run := func(_ context.Context, _ []string, _ int) (string, int, error) {
		return maskedCallback(t, "json-rc-echo-a222-masked.json"), 0, nil
	}
	results := RunSteps(context.Background(), run, "inventory.yml", "h1", []Step{{ID: "rc", Module: "shell", Command: "sh -c 'exit 2'; echo $?"}}, 5*time.Second)
	if len(results) != 1 || results[0].Result.RunErr == nil || results[0].Result.HasCommandResult() {
		t.Fatalf("results = %+v, want a RunErr and no command result", results)
	}
}
