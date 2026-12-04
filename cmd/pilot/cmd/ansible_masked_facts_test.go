package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

// Issue #455: the host facts probe reads distro;version;cpu;ram;disk out of the JSON callback.
// The captures are real runs of hostFactsBaseProbe with a vault-encrypted vars file whose string is
// the machine's cpu count (internal/ansible/testdata/masked-markers): 2.19 prints the count, 2.22
// the placeholder, and a masked number does not parse, so the host has no facts (a probe that did not
// answer, which preflight takes as a warning, as it always has) instead of facts with a wrong number.
func TestHostFactsProbeOutputThatIsMaskedIsNotFacts(t *testing.T) {
	facts := func(name string) error {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "ansible", "testdata", "masked-markers", name))
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := extractAdHocStdout(string(data), "h1")
		if err != nil {
			t.Fatal(err)
		}
		_, err = parseHostFactsOutput(stdout)
		return err
	}
	if err := facts("host-facts-a219.json"); err != nil {
		t.Fatalf("the unmasked probe output: %v", err)
	}
	if err := facts("host-facts-a222-masked.json"); err == nil {
		t.Fatal("a probe output whose cpu count is the placeholder was read as facts")
	}
}
