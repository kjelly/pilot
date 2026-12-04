package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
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

// Issue #455, the second half: a vault value that is a field's name (`stdout`, `unreachable`,
// `failed`) makes ansible-core 2.22 print that key as the placeholder, and the decoder read the
// field it could not find as its zero value: an empty stdout (the probe's "unexpected facts probe
// output" blamed the host's output), a host that is not unreachable and a probe that did not fail.
// The captures are real runs on 2.19.15 and 2.22.x (internal/tools/testdata/ansible-masked).
func TestExtractAdHocStdoutRefusesAMaskedResultKey(t *testing.T) {
	read := func(name string) (string, error) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "internal", "tools", "testdata", "ansible-masked", name))
		if err != nil {
			t.Fatal(err)
		}
		return extractAdHocStdout(string(data), "h1")
	}
	for _, name := range []string{
		"json-key-stdout-a222-masked.json",
		"json-key-partial-a222-masked.json",
		"json-key-unreachable-a222-masked.json",
		"json-key-failed-a222-masked.json",
		"json-key-collision-a222-masked.json",
	} {
		out, err := read(name)
		if !errors.Is(err, ansible.ErrMaskedResultKey) || !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "h1") {
			t.Errorf("%s: (%q, %v), want the masked-field-name refusal for h1, which names the placeholder", name, out, err)
		}
	}
	// 2.19 prints every name: what the probe read before it still reads.
	if out, err := read("json-key-stdout-a219.json"); err != nil || out != "2" {
		t.Errorf("stdout twin: (%q, %v), want the host's stdout", out, err)
	}
	if _, err := read("json-key-unreachable-a219.json"); err == nil || !strings.Contains(err.Error(), "unreachable") || errors.Is(err, ansible.ErrMaskedResultKey) {
		t.Errorf("unreachable twin: %v, want the plain unreachable error", err)
	}
	if _, err := read("json-key-failed-a219.json"); err == nil || !strings.Contains(err.Error(), "facts probe failed") || errors.Is(err, ansible.ErrMaskedResultKey) {
		t.Errorf("failed twin: %v, want the plain probe failure", err)
	}
	// A masked date is not a masked field name: a vault value of 2 leaves the stdout readable.
	if out, err := read("json-timestamps-a222-masked.json"); err != nil || out != "0" {
		t.Errorf("masked dates: (%q, %v), want the real stdout", out, err)
	}
}
