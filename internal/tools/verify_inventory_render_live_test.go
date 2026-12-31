package tools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/kjelly/pilot/internal/spec"
)

// A v1 row may hold Jinja: ntp-client.md C3 and C5 compare with the servers the inventory names, and
// the row says so by starting with `w='{%- set given = ntp_client_servers ... %}'`. What renders it is
// Ansible, from the inventory the run was given, when `pilot verify -i` hands the row to
// `ansible -m shell -a` (the per-host callback path and the one-line path both do). `--local` hands it
// to `sh -c`, where nothing renders it and the shell sees the template text. This locks the three paths
// with the real ansible on the machine: the row prints 0 only when it was rendered.
func TestLiveV1RowJinjaIsRenderedFromTheInventoryAndNotUnderLocal(t *testing.T) {
	requireLiveAnsible(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "group_vars"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "group_vars", "all.yml"), []byte("pilot_render_probe: from-the-inventory\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	inv := filepath.Join(dir, "inventory.ini")
	if err := os.WriteFile(inv, []byte("h1 ansible_connection=local ansible_python_interpreter="+python+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "ansible.cfg")
	if err := os.WriteFile(cfg, []byte("[defaults]\nhost_key_checking = False\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tool := &VerifySpecTool{
		Inventory: inv,
		Env:       []string{"ANSIBLE_CONFIG=" + cfg, "ANSIBLE_HOME=" + filepath.Join(dir, "home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(dir, "tmp")},
	}
	// The same shape as the rows: the value reaches the shell only through an environment prefix.
	row := spec.Row{
		ID:       "C1",
		Command:  `w='{{ pilot_render_probe | default("") }}' sh -c 'test "$w" = from-the-inventory && echo 0 || echo 1'`,
		Expected: "0",
	}
	ctx := context.Background()

	perHost := tool.runAnsiblePerHost(ctx, row, []string{"h1"}, 60, 1, nil)
	if len(perHost) != 1 || perHost[0].Status != "pass" {
		t.Errorf("per-host path: %+v, want the row rendered from the inventory and passed", perHost)
	}
	if oneLine := tool.runAnsibleAdHoc(ctx, row, "h1", 60); oneLine.Status != "pass" {
		t.Errorf("one-line path: %+v, want the row rendered from the inventory and passed", oneLine)
	}
	if probe := tool.Probe(ctx, row.Command, "0", "h1", 60); !probe.Pass {
		t.Errorf("--probe on an inventory: %+v, want the command rendered and passed", probe)
	}

	// No inventory, or --local: the same row is the template text to the shell.
	for name, local := range map[string]*VerifySpecTool{
		"--local":      {Inventory: inv, LocalOnly: true},
		"no inventory": {},
	} {
		if got := local.runLocal(ctx, row, 30, 1, nil); got.Status != "fail" {
			t.Errorf("%s: %+v, want the unrendered row to print 1 and fail", name, got)
		}
		if probe := local.Probe(ctx, row.Command, "0", "", 30); probe.Pass {
			t.Errorf("%s --probe: %+v, want the unrendered command to fail", name, probe)
		}
	}
}
