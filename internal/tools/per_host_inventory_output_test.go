package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #455: verify reads a host's pilot_inputs from `ansible-inventory --host`, and ansible-core
// 2.22 masks a vault value in what Ansible displays. The start asks Ansible to write the document
// (ansible.InventoryArgs). The fake ansible-inventory below masks unless it is asked to, and the
// vault value is made up when the test runs.

func fakeHostInventory(t *testing.T, real, secret string, masksTheOutputChannelToo bool) {
	t.Helper()
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.json")
	maskedPath := filepath.Join(dir, "masked.json")
	if err := os.WriteFile(realPath, []byte(real), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(maskedPath, []byte(strings.ReplaceAll(real, secret, ansible.MaskPlaceholder)), 0o600); err != nil {
		t.Fatal(err)
	}
	channel := `cat "` + realPath + `"; exit 0`
	if masksTheOutputChannelToo {
		channel = `cat "` + maskedPath + `"; exit 0`
	}
	script := `#!/bin/sh
prev=
for arg in "$@"; do
  if [ "$prev" = "--output" ] && [ "$arg" = "/dev/stdout" ]; then
    ` + channel + `
  fi
  prev=$arg
done
cat "` + maskedPath + `"
`
	if err := os.WriteFile(filepath.Join(dir, "ansible-inventory"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func madeUpSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "s" + hex.EncodeToString(b)
}

func TestListAnsibleHostInputsReadsTheDocumentAnsibleWrites(t *testing.T) {
	secret := madeUpSecret(t)
	fakeHostInventory(t, `{"pilot_inputs":{"endpoint":"https://`+secret+`.example.test"}}`, secret, false)
	tool := &VerifySpecTool{Inventory: "inventory.yml"}
	inputs, err := tool.listAnsibleHostInputs(context.Background(), "host-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := inputs["endpoint"]; got != "https://"+secret+".example.test" {
		t.Fatalf("endpoint is not the vault-based value the inventory holds (contains the placeholder: %v)", ansible.Masked(got))
	}
}

// The second line: a document that holds the placeholder is refused, and nothing of it is echoed.
func TestListAnsibleHostInputsRefusesAMaskedDocument(t *testing.T) {
	secret := madeUpSecret(t)
	fakeHostInventory(t, `{"pilot_inputs":{"endpoint":"https://`+secret+`.example.test","other":"`+secret+`"}}`, secret, true)
	tool := &VerifySpecTool{Inventory: "inventory.yml"}
	inputs, err := tool.listAnsibleHostInputs(context.Background(), "host-a")
	if err == nil {
		t.Fatalf("a masked document was read as inputs %v", inputs)
	}
	if !strings.Contains(err.Error(), ansible.MaskPlaceholder) || !strings.Contains(err.Error(), "pilot_inputs") {
		t.Fatalf("the refusal does not name the masking and the inputs: %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("the refusal echoes a value of the document: %v", err)
	}
}
