package evidence

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Issue #455: every `ansible-inventory` pilot starts asks Ansible to write the document
// (`--output /dev/stdout`, ansible.InventoryArgs) rather than display it: ansible-core 2.22 masks
// what it displays. The controller image is pinned to a series that does not mask, so the channel
// changes nothing there today; it is asked for so that moving the pin does not change what the
// evidence record reads. The fake docker below prints the native listing only when the container's
// ansible-inventory is asked to write it, and a document that is not JSON (a masked number is
// printed unquoted) otherwise, so a start that forgets the channel fails PrepareInventory.
func TestPrepareInventoryAsksTheControllerToWriteTheListing(t *testing.T) {
	bin := t.TempDir()
	record := filepath.Join(bin, "record")
	listing := `{"_meta":{"hostvars":{"a":{"ansible_connection":"ssh"}}},"all":{"children":["ungrouped"]},"ungrouped":{"hosts":["a"]}}`
	script := `#!/bin/sh
printf '%s\n' "$*" >> "` + record + `"
prev=
for arg in "$@"; do
  if [ "$prev" = "--output" ] && [ "$arg" = "/dev/stdout" ]; then
    printf '%s' '` + listing + `'
    exit 0
  fi
  prev=$arg
done
printf '%s\n' '{"_meta":{"hostvars":{"a":{"ansible_port":$REDACTED$}}}}'
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	inputs := t.TempDir()
	inventory := filepath.Join(inputs, "inventory.yml")
	if err := os.WriteFile(inventory, []byte("all:\n  hosts:\n    a:\n      ansible_connection: ssh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Controller{root: inputs, binary: filepath.Join(inputs, "pilot"), moduleCache: inputs, image: "controller-image", files: map[string]string{}}
	t.Cleanup(c.Close)
	if err := c.PrepareInventory(inventory); err != nil {
		t.Fatalf("PrepareInventory: %v", err)
	}
	if got := c.groups.Groups["all"]; !slices.Equal(got, []string{"a"}) {
		t.Fatalf("groups[all] = %v, want [a]: the listing was not the one the controller wrote", got)
	}
	data, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], " inventory -i ") || !strings.HasSuffix(lines[0], " --list --output /dev/stdout") {
		t.Fatalf("docker starts = %q, want exactly one inventory start that ends with --list --output /dev/stdout", lines)
	}
}
