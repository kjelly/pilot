package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Spec §4.2 (MR-2): a config file the user names with --config must exist. A
// missing one is unreadable, not an empty config: reading it as "no remotes
// configured" would run `vm-target` on this host when the file named
// default_remote. Only `--remote ""` runs on this host without reading the
// file, and the implicit default file being absent is simply no config.

// missingConfigEnv points --config at a file that does not exist and returns
// it with the log of the fake ssh a remote command would run through.
func missingConfigEnv(t *testing.T) (missing, sshLog string) {
	t.Helper()
	resetVtRemote(t)
	savedCfg, savedData := cfgFile, dataDir
	t.Cleanup(func() { cfgFile, dataDir = savedCfg, savedData })
	dataDir = t.TempDir()
	sshLog = unreachableRemote(t)
	return filepath.Join(t.TempDir(), "missing.yaml"), sshLog
}

func wantUnreadableConfig(t *testing.T, missing, out string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "read the config file to resolve vm_target remotes") || !strings.Contains(err.Error(), missing) {
		t.Fatalf("err = %v, want the unreadable config file %s (output %q)", err, missing, out)
	}
	if strings.Contains(out, "no targets") || strings.Contains(err.Error(), "no remotes") || strings.Contains(err.Error(), "no such remote") {
		t.Fatalf("a missing --config was treated as an empty config: %q, %v", out, err)
	}
}

func TestVMTargetMissingExplicitConfigIsUnreadable(t *testing.T) {
	missing, sshLog := missingConfigEnv(t)

	// T1: a missing --config is an error, never this host.
	out, err := executeVT(t, "--config", missing, "vm-target", "list")
	wantUnreadableConfig(t, missing, out, err)
	if data, _ := os.ReadFile(sshLog); len(data) != 0 {
		t.Fatalf("ssh ran: %s", data)
	}

	// T5: naming a remote does not make the missing file an empty one.
	resetVtRemote(t)
	out, err = executeVT(t, "--config", missing, "vm-target", "list", "--remote", "lab")
	wantUnreadableConfig(t, missing, out, err)
	if data, _ := os.ReadFile(sshLog); len(data) != 0 {
		t.Fatalf("ssh ran: %s", data)
	}

	// T2: `--remote ""` picks this host without reading the file.
	for _, args := range [][]string{
		{"--config", missing, "vm-target", "list", "--remote", ""},
		{"--config", missing, "vm-target", "list", "--remote="},
	} {
		resetVtRemote(t)
		out, err := executeVT(t, args...)
		if err != nil || !strings.Contains(out, "no targets") {
			t.Fatalf("%q: %q, %v; want this host's (empty) list", args, out, err)
		}
	}
	if data, _ := os.ReadFile(sshLog); len(data) != 0 {
		t.Fatalf("ssh ran: %s", data)
	}
}

// T3: no --config and no default config file is no config: this host.
func TestVMTargetMissingDefaultConfigIsLocal(t *testing.T) {
	resetVtRemote(t)
	savedCfg, savedData := cfgFile, dataDir
	t.Cleanup(func() { cfgFile, dataDir = savedCfg, savedData })
	cfgFile, dataDir = "", t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out, err := executeVT(t, "vm-target", "list")
	if err != nil || !strings.Contains(out, "no targets") {
		t.Fatalf("list without any config file: %q, %v", out, err)
	}
}

// T6: run and verify parse their own flags (DisableFlagParsing): a missing
// --config in their arguments is read the same way, and it is consumed there,
// not forwarded to ansible-playbook or pilot verify.
func TestVMTargetRunAndVerifyReadAMissingConfigStrictly(t *testing.T) {
	missing, sshLog := missingConfigEnv(t)
	for _, args := range [][]string{
		{"vm-target", "verify", "--config", missing, "--name", "x", "docs/verification/dns.md"},
		{"vm-target", "verify", "docs/verification/dns.md", "--name", "x", "--config=" + missing},
		{"vm-target", "run", "--config", missing, "--name", "x", "playbooks/test/hello-localhost.yml"},
		{"vm-target", "run", "--name", "x", "playbooks/test/hello-localhost.yml", "--config=" + missing},
	} {
		t.Run(strings.Join(args[1:], " "), func(t *testing.T) {
			resetVtRemote(t)
			savedName := vtName
			t.Cleanup(func() { vtName = savedName })
			vtName = ""
			out, err := executeVT(t, args...)
			wantUnreadableConfig(t, missing, out, err)
			if data, _ := os.ReadFile(sshLog); len(data) != 0 {
				t.Fatalf("ssh ran: %s", data)
			}
		})
	}
}

// T7: a topology command reads the config before it does anything to a host.
func TestVMTargetTopologyUpReadsAMissingConfigStrictly(t *testing.T) {
	missing, sshLog := missingConfigEnv(t)
	topo := filepath.Join(t.TempDir(), "t.yaml")
	if err := os.WriteFile(topo, []byte("services: none\nnodes:\n  - name: dev-dns\n    base_image: /nonexistent/base.qcow2\n    groups: [dns]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	savedTopo, savedFresh := vtTopoSpecPath, vtTopoUpFresh
	t.Cleanup(func() { vtTopoSpecPath, vtTopoUpFresh = savedTopo, savedFresh })
	out, err := executeVT(t, "vm-target", "topology", "up", "--config", missing, "--topology", topo)
	wantUnreadableConfig(t, missing, out, err)
	if strings.Contains(out, "provisioning") {
		t.Fatalf("a node was provisioned: %q", out)
	}
	if data, _ := os.ReadFile(sshLog); len(data) != 0 {
		t.Fatalf("ssh ran: %s", data)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "vm-target-remote")); !os.IsNotExist(err) {
		t.Fatalf("a session tree was created: %v", err)
	}
}
