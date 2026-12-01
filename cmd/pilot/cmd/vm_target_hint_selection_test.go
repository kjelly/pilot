package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/config"
	"github.com/kjelly/pilot/internal/vmremote"
	"github.com/kjelly/pilot/internal/vmtarget"
)

// Every `pilot vm-target ...` hint repeats the host the user picked, so that
// running it as printed acts on the same host (spec §5.2). The three ways to
// pick: a remote by --remote, a remote by default_remote, and this host by an
// explicit --remote "" while a default_remote exists; with none of them the
// hint has no --remote at all.

// hintHost is one way a host is picked.
type hintHost struct {
	name string
	// args are the --remote arguments of the command; defaultRemote is the
	// config's default_remote.
	args          []string
	defaultRemote string
	// wantFlag is the text after the subcommand in a hint.
	wantFlag string
}

var hintHosts = []hintHost{
	{"remote by flag", []string{"--remote", "lab"}, "", " --remote lab"},
	{"remote by default_remote", nil, "lab", " --remote lab"},
	{"this host by an explicit empty --remote over a default_remote", []string{"--remote", ""}, "lab", ` --remote ""`},
	{"this host by default", nil, "", ""},
}

// hintRig is a remote "lab" simulated on this machine (see newE2ERemote) with
// the config's default_remote set as the mode needs.
func hintRig(t *testing.T, h hintHost) *e2eRemote {
	t.Helper()
	e := newE2ERemote(t)
	if h.defaultRemote != "" {
		data, err := os.ReadFile(cfgFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgFile, append([]byte("vm_target:\n  default_remote: "+h.defaultRemote+"\n"), bytes.TrimPrefix(data, []byte("vm_target:\n"))...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// TestVMTargetHintsRepeatTheSelectedHostFromTheCommandLine: the empty `list`
// and the next-step hints of `topology up` and a refused `topology inventory`,
// each through cobra, for every way to pick the host.
func TestVMTargetHintsRepeatTheSelectedHostFromTheCommandLine(t *testing.T) {
	for _, h := range hintHosts {
		t.Run(h.name, func(t *testing.T) {
			hintRig(t, h)
			vmArgs := func(sub ...string) []string {
				return append(append([]string{"vm-target"}, sub...), h.args...)
			}
			remote := strings.Contains(h.wantFlag, "lab")
			if !remote {
				// This host's own (empty) state.
				vtVMDirSaved := vtVMDir
				t.Cleanup(func() { vtVMDir = vtVMDirSaved })
				vtVMDir = filepath.Join(t.TempDir(), "vms")
			}

			out, err := executeVT(t, vmArgs("list")...)
			if err != nil {
				t.Fatalf("list: %v\n%s", err, out)
			}
			want := "(no targets — `pilot vm-target up" + h.wantFlag + "` to start one)"
			if !strings.Contains(out, want) {
				t.Errorf("an empty list does not say %q:\n%s", want, out)
			}

			if !remote {
				return // the topology hints below run on the remote rig
			}
			dir := t.TempDir()
			base := filepath.Join(dir, "base.qcow2")
			if err := os.WriteFile(base, []byte("fake-qcow2"), 0o644); err != nil {
				t.Fatal(err)
			}
			topo := filepath.Join(dir, "topo.yaml")
			if err := os.WriteFile(topo, []byte("services: none\nnodes:\n  - name: dev-dns\n    base_image: "+base+"\n    groups: [dns]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			savedTopo, savedFresh, savedTag := vtTopoSpecPath, vtTopoUpFresh, vtTopoTag
			t.Cleanup(func() { vtTopoSpecPath, vtTopoUpFresh, vtTopoTag = savedTopo, savedFresh, savedTag })
			out, err = executeVT(t, vmArgs("topology", "up", "--topology", topo, "--fresh")...)
			if err != nil {
				t.Fatalf("topology up: %v\n%s", err, out)
			}
			want = "`pilot vm-target topology inventory" + h.wantFlag + " --topology " + topo + "`"
			if !strings.Contains(out, want) {
				t.Errorf("topology up does not say %q:\n%s", want, out)
			}

			// A node that is not running: the refusal names the topology up
			// that fixes it, on the same host.
			virsh, err := os.ReadFile(os.Getenv("PILOT_VIRSH_BIN"))
			if err != nil {
				t.Fatal(err)
			}
			stopped := strings.Replace(string(virsh), "domstate) echo running ;;", "domstate) echo 'shut off' ;;", 1)
			if stopped == string(virsh) {
				t.Fatal("the virsh shim has no domstate line to change")
			}
			if err := os.WriteFile(os.Getenv("PILOT_VIRSH_BIN"), []byte(stopped), 0o755); err != nil {
				t.Fatal(err)
			}
			_, err = executeVT(t, vmArgs("topology", "inventory", "--topology", topo)...)
			want = "run `pilot vm-target topology up" + h.wantFlag + " --topology " + topo + "` first"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("a stopped node's refusal does not say %q: %v", want, err)
			}
		})
	}
}

// TestVMTargetEphemeralHintsRepeatTheSelectedHost: the teardown that
// --keep-on-failure leaves for the operator reaches the host the test ran on.
// A remote's hint without --remote deleted a local VM of the same name.
func TestVMTargetEphemeralHintsRepeatTheSelectedHost(t *testing.T) {
	lab := &vmremote.Backend{Client: vmremote.NewClient(config.ResolvedRemote{ID: "lab"})}
	for _, h := range hintHosts {
		t.Run(h.name, func(t *testing.T) {
			resetVtRemote(t)
			path := filepath.Join(t.TempDir(), "config.yaml")
			body := "vm_target:\n"
			if h.defaultRemote != "" {
				body += "  default_remote: " + h.defaultRemote + "\n"
			}
			body += "  remotes:\n    lab:\n      ssh_host: kvm-lab\n      name_prefix: tester\n"
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			saved := cfgFile
			t.Cleanup(func() { cfgFile = saved })
			cfgFile = path
			for i := 0; i+1 < len(h.args); i += 2 {
				if err := vtRemote.Set(h.args[i+1]); err != nil {
					t.Fatal(err)
				}
			}
			var backend vtBackend = (*vmtarget.Manager)(nil)
			if strings.Contains(h.wantFlag, "lab") {
				backend = lab
			}
			var got bytes.Buffer
			printEphemeralDebugHints(&got, "tmp/topology.yaml", vtRemoteFlagFor(backend))
			for _, sub := range []string{"status", "inventory", "down"} {
				want := "pilot vm-target topology " + sub + h.wantFlag + " --topology tmp/topology.yaml"
				if !strings.Contains(got.String(), want) {
					t.Errorf("debug hints lack %q:\n%s", want, got.String())
				}
			}
		})
	}
}
