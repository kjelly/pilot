package cmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/config"
	"github.com/kjelly/pilot/internal/evidence"
	"github.com/kjelly/pilot/internal/vmremote"
	"github.com/kjelly/pilot/internal/vmtarget"
)

// resetVtRemote clears --remote between tests: cobra keeps a flag's value
// across Execute calls, and so does vtRemote (AGENTS.md §5.6).
func resetVtRemote(t *testing.T) {
	t.Helper()
	clear := func() {
		vtRemote = optionalString{}
		if f := vmTargetCmd.PersistentFlags().Lookup("remote"); f != nil {
			f.Changed = false
		}
	}
	clear()
	t.Cleanup(clear)
}

// remoteTestConfig writes a config file with one remote, "lab", and points
// --config at it; defaultRemote sets vm_target.default_remote.
func remoteTestConfig(t *testing.T, defaultRemote string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "vm_target:\n"
	if defaultRemote != "" {
		body += "  default_remote: " + defaultRemote + "\n"
	}
	body += "  remotes:\n    lab:\n      ssh_host: kvm-lab\n      name_prefix: tester\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	savedCfg, savedData := cfgFile, dataDir
	t.Cleanup(func() { cfgFile, dataDir = savedCfg, savedData })
	cfgFile = path
	dataDir = t.TempDir()
	unreachableRemote(t)
}

// unreachableRemote points the remote backend at an ssh that logs its
// arguments and fails as ssh does for a host it cannot resolve (exit 255,
// captured from OpenSSH); it returns the log.
func unreachableRemote(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "ssh.log")
	ssh := filepath.Join(dir, "ssh")
	if err := os.WriteFile(ssh, []byte("#!/bin/sh\necho \"$@\" >> "+log+"\necho 'ssh: Could not resolve hostname kvm-lab: Name or service not known' >&2\nexit 255\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	saved := vtRemoteSSH
	vtRemoteSSH = ssh
	t.Cleanup(func() { vtRemoteSSH = saved })
	return log
}

// wentToTheRemote asserts err is the fake unreachable remote's failure.
func wentToTheRemote(t *testing.T, err error, out string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "remote lab:") || !strings.Contains(err.Error(), "ssh failed (exit 255)") {
		t.Fatalf("err = %v, want the remote host's failure (output %q)", err, out)
	}
	if strings.Contains(out, "no targets") {
		t.Fatalf("the command listed this host's targets: %q", out)
	}
}

func executeVT(t *testing.T, args ...string) (string, error) {
	t.Helper()
	// Another test's `vm-target list --json` leaves the flag set.
	if f := vtListCmd.Flags().Lookup("json"); f != nil {
		_ = f.Value.Set("false")
		f.Changed = false
	}
	var out bytes.Buffer
	rootCmd.SetArgs(args)
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	t.Cleanup(func() { rootCmd.SetArgs(nil); rootCmd.SetOut(nil); rootCmd.SetErr(nil) })
	err := rootCmd.Execute()
	return out.String(), err
}

// TestVMTargetRemoteFlagSelectsTheRemote: --remote picks a configured
// remote wherever it sits on the command line, and a command meant for a
// remote host goes there (here an unreachable one), never to this host.
func TestVMTargetRemoteFlagSelectsTheRemote(t *testing.T) {
	for _, args := range [][]string{
		{"vm-target", "list", "--remote", "lab"},
		{"vm-target", "list", "--remote=lab"},
		{"vm-target", "--remote", "lab", "list"},
		{"--config", "", "vm-target", "--remote=lab", "list"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			resetVtRemote(t)
			remoteTestConfig(t, "")
			if args[0] == "--config" {
				args = slices.Clone(args)
				args[1] = cfgFile
			}
			out, err := executeVT(t, args...)
			wentToTheRemote(t, err, out)
		})
	}
}

// TestVMTargetRemoteDefaultAndExplicitLocal: default_remote applies when
// --remote is absent, and `--remote ""` explicitly picks this host.
func TestVMTargetRemoteDefaultAndExplicitLocal(t *testing.T) {
	resetVtRemote(t)
	remoteTestConfig(t, "lab")
	out, err := executeVT(t, "vm-target", "list")
	wentToTheRemote(t, err, out)
	resetVtRemote(t)
	out, err = executeVT(t, "vm-target", "list", "--remote", "")
	if err != nil || !strings.Contains(out, "no targets") {
		t.Fatalf(`--remote "" did not list this host: %q, %v`, out, err)
	}
}

// TestVMTargetWithoutRemotesIsUnchanged: with no vm_target section the
// commands run on this host as before.
func TestVMTargetWithoutRemotesIsUnchanged(t *testing.T) {
	resetVtRemote(t)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("hbac_services: [sshd]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	savedCfg, savedData := cfgFile, dataDir
	t.Cleanup(func() { cfgFile, dataDir = savedCfg, savedData })
	cfgFile, dataDir = path, t.TempDir()
	out, err := executeVT(t, "vm-target", "list")
	if err != nil || !strings.Contains(out, "no targets") {
		t.Fatalf("list without remotes: %q, %v", out, err)
	}
}

// TestVMTargetRemoteFailsClosed: an unknown remote, an invalid one, or a
// config file that cannot be read never falls back to this host.
func TestVMTargetRemoteFailsClosed(t *testing.T) {
	resetVtRemote(t)
	remoteTestConfig(t, "")
	if out, err := executeVT(t, "vm-target", "list", "--remote", "nope"); err == nil || !strings.Contains(err.Error(), `--remote "nope": no such remote`) || strings.Contains(out, "no targets") {
		t.Fatalf("unknown remote: %q, %v", out, err)
	}

	resetVtRemote(t)
	if err := os.WriteFile(cfgFile, []byte("vm_target:\n  default_remote: lab\n  remotes:\n    lab:\n      ssh_host: '-oProxyCommand=sh'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := executeVT(t, "vm-target", "list"); err == nil || !strings.Contains(err.Error(), "ssh_host") || strings.Contains(out, "no targets") {
		t.Fatalf("invalid remote: %q, %v", out, err)
	}

	resetVtRemote(t)
	if err := os.WriteFile(cfgFile, []byte("vm_target: [not, a, mapping\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := executeVT(t, "vm-target", "list"); err == nil || !strings.Contains(err.Error(), "read the config file to resolve vm_target remotes") || strings.Contains(out, "no targets") {
		t.Fatalf("unreadable config: %q, %v", out, err)
	}
	// An explicit local host does not need the config.
	resetVtRemote(t)
	if out, err := executeVT(t, "vm-target", "list", "--remote="); err != nil || !strings.Contains(out, "no targets") {
		t.Fatalf(`--remote= with an unreadable config: %q, %v`, out, err)
	}
}

// TestVMTargetRunAndVerifyTakeRemote: run and verify parse their own flags;
// --remote is taken from their arguments (both forms, either side of the
// playbook) and is never forwarded to ansible-playbook or pilot verify.
func TestVMTargetRunAndVerifyTakeRemote(t *testing.T) {
	for _, args := range [][]string{
		{"vm-target", "run", "--remote", "lab", "--name", "x", "playbooks/test/hello-localhost.yml"},
		{"vm-target", "run", "--name", "x", "playbooks/test/hello-localhost.yml", "--remote=lab"},
		{"vm-target", "--remote", "lab", "run", "--name", "x", "playbooks/test/hello-localhost.yml"},
		{"vm-target", "verify", "--remote", "lab", "--name", "x", "docs/verification/dns.md"},
		{"vm-target", "verify", "docs/verification/dns.md", "--name", "x", "--remote=lab"},
	} {
		t.Run(strings.Join(args[1:], " "), func(t *testing.T) {
			resetVtRemote(t)
			remoteTestConfig(t, "")
			savedName := vtName
			t.Cleanup(func() { vtName = savedName })
			vtName = ""
			out, err := executeVT(t, args...)
			wentToTheRemote(t, err, out)
		})
	}
}

func TestExtractRemoteFlag(t *testing.T) {
	for _, tc := range []struct {
		in        []string
		rest      []string
		value     string
		wantFound bool
	}{
		{in: []string{"pb.yml", "--remote", "lab", "-e", "x=1"}, rest: []string{"pb.yml", "-e", "x=1"}, value: "lab", wantFound: true},
		{in: []string{"--remote=lab", "pb.yml"}, rest: []string{"pb.yml"}, value: "lab", wantFound: true},
		{in: []string{"--remote=", "pb.yml"}, rest: []string{"pb.yml"}, value: "", wantFound: true},
		{in: []string{"--remote", "", "pb.yml"}, rest: []string{"pb.yml"}, value: "", wantFound: true},
		{in: []string{"pb.yml", "-e", "remote=lab"}, rest: []string{"pb.yml", "-e", "remote=lab"}},
		// After "--" the arguments belong to the child command.
		{in: []string{"pb.yml", "--", "--remote", "lab"}, rest: []string{"pb.yml", "--", "--remote", "lab"}},
		{in: []string{"--remote", "a", "--", "--remote=b"}, rest: []string{"--", "--remote=b"}, value: "a", wantFound: true},
		// A trailing --remote without a value is left for the child to
		// reject rather than silently meaning "this host".
		{in: []string{"pb.yml", "--remote"}, rest: []string{"pb.yml", "--remote"}},
	} {
		rest, v, found := extractRemoteFlag(slices.Clone(tc.in))
		if !slices.Equal(rest, tc.rest) || v != tc.value || found != tc.wantFound {
			t.Errorf("extractRemoteFlag(%q) = %q, %q, %v; want %q, %q, %v", tc.in, rest, v, found, tc.rest, tc.value, tc.wantFound)
		}
	}
}

// runWorker runs `vm-target worker` with request on stdin and returns its
// stdout and stderr separately.
func runWorker(t *testing.T, request string, args ...string) (string, string, error) {
	t.Helper()
	savedState, savedVM := vtWorkerStateDir, vtWorkerVMDir
	t.Cleanup(func() { vtWorkerStateDir, vtWorkerVMDir = savedState, savedVM })
	vtWorkerStateDir, vtWorkerVMDir = "", ""
	var stdout, stderr bytes.Buffer
	rootCmd.SetArgs(append([]string{"vm-target", "worker"}, args...))
	rootCmd.SetIn(strings.NewReader(request))
	rootCmd.SetOut(&stdout)
	rootCmd.SetErr(&stderr)
	t.Cleanup(func() { rootCmd.SetArgs(nil); rootCmd.SetIn(nil); rootCmd.SetOut(nil); rootCmd.SetErr(nil) })
	err := rootCmd.Execute()
	return stdout.String(), stderr.String(), err
}

// TestVMTargetWorkerAnswersOnStdout: the worker command serves one request
// with exactly one JSON line on stdout, from its own state dir and never
// from the remote user's config (a default_remote there must not matter).
func TestVMTargetWorkerAnswersOnStdout(t *testing.T) {
	resetVtRemote(t)
	remoteTestConfig(t, "lab")
	state := t.TempDir()
	stdout, _, err := runWorker(t, `{"v":1,"op":"list"}`, "--state-dir", state, "--vm-dir", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "{\"v\":1,\"ok\":true,\"error\":null}\n" {
		t.Fatalf("stdout = %q, want one empty-list response", stdout)
	}

	stdout, _, err = runWorker(t, `{"v":1,"op":"shell","name":"x"}`, "--state-dir", state, "--vm-dir", t.TempDir())
	if err != nil || !strings.Contains(stdout, `"kind":"invalid_request"`) || strings.Count(stdout, "\n") != 1 {
		t.Fatalf("unknown op: %q, %v", stdout, err)
	}

	stdout, _, err = runWorker(t, `{"v":1,"op":"list"}`, "--state-dir", "relative", "--vm-dir", "/x")
	if err != nil || !strings.Contains(stdout, `"kind":"failed"`) || !strings.Contains(stdout, "must be absolute paths") {
		t.Fatalf("relative state dir: %q, %v", stdout, err)
	}
}

// TestVMTargetWorkerIsHidden: the worker is run by pilot over ssh, not by
// hand, so it is not listed in the help.
func TestVMTargetWorkerIsHidden(t *testing.T) {
	if !vtWorkerCmd.Hidden {
		t.Fatal("vm-target worker must be hidden")
	}
}

// TestVMTargetEvidenceTargets: a remote target's evidence names the remote
// by its config id only and keeps the digest the remote host reported; a
// remote target without one is never hashed from a local file of the same
// path, while a local target still is.
func TestVMTargetEvidenceTargets(t *testing.T) {
	rb := &vmremote.Backend{Client: vmremote.NewClient(config.ResolvedRemote{ID: "lab", SSHHost: "kvm-lab", NamePrefix: "tester"})}
	tg := &vmtarget.Target{Name: "dev-dns", Hosts: []string{"dev-dns", "dns"}, IP: "192.168.122.2", BaseImage: "/remote/images/u.qcow2",
		BaseImageSHA256: strings.Repeat("c", 64), DomainUUID: "e3dec9be-6805-4caf-966a-911558d240c6"}
	et := vtEvidenceTarget(rb, tg)
	if et.Remote == nil || et.Remote.ID != "lab" || et.Remote.Domain != "tester-dev-dns" || et.Remote.DomainUUID != tg.DomainUUID || et.BaseImageSHA256 != tg.BaseImageSHA256 {
		t.Fatalf("remote evidence target = %+v (%+v)", et, et.Remote)
	}
	if strings.Contains(fmt.Sprintf("%+v %+v", et, *et.Remote), "kvm-lab") {
		t.Fatal("the evidence names the ssh alias")
	}
	if local := vtEvidenceTarget(&vmtarget.Manager{}, tg); local.Remote != nil {
		t.Fatalf("a local target got a remote part: %+v", local)
	}

	// A local file at the remote target's path must not be hashed.
	img := filepath.Join(t.TempDir(), "u.qcow2")
	if err := os.WriteFile(img, []byte("a local file"), 0o644); err != nil {
		t.Fatal(err)
	}
	targets := []evidence.Target{
		{Name: "remote", BaseImage: img, Remote: &evidence.RemoteTarget{ID: "lab"}},
		{Name: "local", BaseImage: img},
	}
	hashTargetImages(targets)
	if targets[0].BaseImageSHA256 != "" || !strings.Contains(targets[0].Note, "remote host did not report") {
		t.Fatalf("remote target = %+v", targets[0])
	}
	if len(targets[1].BaseImageSHA256) != 64 {
		t.Fatalf("local target = %+v", targets[1])
	}
}
