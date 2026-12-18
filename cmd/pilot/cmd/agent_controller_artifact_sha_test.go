package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/delivery"
)

// kjelly/pilot#362 (remaining scope), review round 1 / F1: agent-controller
// required a static agent_controller_artifact_sha256 pin. The pilot-cli image's
// binary is built with the image's own git sha (-X main.commit=...), so no
// static pin survives an image upgrade, and once site.yml applies the role every
// routine site-wide deploy after an upgrade failed the play's always-tagged gate.
// detection-engine and login-probe resolve the pin from the <artifact>.sha256
// sidecar the image ships; this is the same for agent-controller, and an explicit
// pin is still compared strictly.
//
// These tests run the real pre_tasks (the artifact gates, in file order) under a
// real ansible-playbook against real files: a fake binary, and the sidecar
// scripts/build-agent-controller.sh writes (`sha256sum <binary> > <binary>.sha256`).

// acArtifactGateTasks returns the real pre_tasks of the play from the artifact
// path/secret gate to the version-output gate, in file order, minus the two
// tasks that need gathered facts (the dispatcher gate is pure but unrelated, the
// listen-address resolver reads ansible_default_ipv4). Everything between the
// first and the last is kept, so a task added there is run by these tests too.
func acArtifactGateTasks(t *testing.T) []any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRootForTest(t), "playbooks", "apply", "agent-controller-apply.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var plays []map[string]any
	if err := yaml.Unmarshal(raw, &plays); err != nil {
		t.Fatal(err)
	}
	if len(plays) != 1 {
		t.Fatalf("agent-controller-apply.yml has %d plays, want 1", len(plays))
	}
	pre, _ := plays[0]["pre_tasks"].([]any)
	first, last := -1, -1
	for i, task := range pre {
		name, _ := task.(map[string]any)["name"].(string)
		switch {
		case strings.HasPrefix(name, "Gate: artifact path"):
			first = i
		case strings.HasPrefix(name, "Gate: version output matches the binary contract"):
			last = i
		}
	}
	if first < 0 || last < first {
		t.Fatalf("the artifact gates moved: first=%d last=%d in %d pre_tasks", first, last, len(pre))
	}
	var tasks []any
	for _, task := range pre[first : last+1] {
		m := task.(map[string]any)
		name, _ := m["name"].(string)
		if strings.HasPrefix(name, "Gate: dispatcher.kind") || strings.HasPrefix(name, "Resolve agent_controller_listen_addr") {
			continue
		}
		tasks = append(tasks, m)
	}
	return tasks
}

// acGateRun is the outcome of one run of the artifact gates.
type acGateRun struct {
	out       string
	err       error
	effective string // agent_controller_artifact_sha256 after the gates, when they passed
}

type acGateCase struct {
	// sidecar is the content of <artifact>.sha256, or nil for no sidecar at all.
	sidecar *string
	// pin is agent_controller_artifact_sha256 as the inventory (play vars here,
	// which outrank nothing the real play declares for it) provides it; pinSet
	// false leaves the variable undefined, pinNull sets it to YAML null.
	pin     string
	pinSet  bool
	pinNull bool
	// args are extra ansible-playbook arguments (--tags ...).
	args []string
}

// acGateBinaryBody is the fake binary: it prints what `pilot-agent-controller
// version` prints, so the version gates pass and only the checksum logic decides.
const acGateBinaryBody = "#!/bin/sh\necho 'pilot-agent-controller 1.2.3 (abc1234)'\n"

// acGateBinarySHA is its SHA-256, the value a correct pin or sidecar carries.
func acGateBinarySHA() string {
	sum := sha256.Sum256([]byte(acGateBinaryBody))
	return hex.EncodeToString(sum[:])
}

// acRunArtifactGates runs the real artifact gates against a fake binary and
// returns the outcome.
func acRunArtifactGates(t *testing.T, ansible string, tc acGateCase) acGateRun {
	t.Helper()
	dir := t.TempDir()
	artifact := filepath.Join(dir, "pilot-agent-controller-linux-amd64")
	acWrite(t, artifact, acGateBinaryBody, 0o755)
	if tc.sidecar != nil {
		acWrite(t, artifact+".sha256", *tc.sidecar, 0o644)
	}
	vars := map[string]any{
		"stage":                           "sandbox",
		"agent_controller_artifact_path":  artifact,
		"agent_controller_webhook_secret": "synthetic-webhook-secret-for-tests",
	}
	switch {
	case tc.pinNull:
		vars["agent_controller_artifact_sha256"] = nil
	case tc.pinSet:
		vars["agent_controller_artifact_sha256"] = tc.pin
	}
	tasks := append([]any{}, acArtifactGateTasks(t)...)
	tasks = append(tasks, map[string]any{
		"name":                  "Show the SHA256 the gates settled on",
		"ansible.builtin.debug": map[string]any{"msg": "EFFECTIVE_SHA256={{ agent_controller_artifact_sha256 }}"},
		"tags":                  []any{"always"},
	})
	play := []any{map[string]any{
		"hosts": "localhost", "connection": "local", "gather_facts": false,
		"vars":  vars,
		"tasks": tasks,
	}}
	out, err := yaml.Marshal(play)
	if err != nil {
		t.Fatal(err)
	}
	playbook := filepath.Join(dir, "play.yml")
	acWrite(t, playbook, string(out), 0o600)
	cmd := exec.Command(ansible, append([]string{"-i", "localhost,", playbook}, tc.args...)...)
	cmd.Env = append(os.Environ(), "ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_RETRY_FILES_ENABLED=False", "ANSIBLE_HOME="+filepath.Join(dir, "home"))
	log, err := cmd.CombinedOutput()
	run := acGateRun{out: string(log), err: err}
	if err == nil {
		const marker = "EFFECTIVE_SHA256="
		if i := strings.Index(run.out, marker); i >= 0 {
			rest := run.out[i+len(marker):]
			if end := strings.IndexAny(rest, "\"\n"); end >= 0 {
				run.effective = rest[:end]
			}
		}
	}
	return run
}

func strPtr(s string) *string { return &s }

func TestAgentControllerArtifactSHAIsOptionalAndResolvedFromTheSidecar(t *testing.T) {
	ansible, err := exec.LookPath("ansible-playbook")
	if err != nil {
		if os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
			t.Fatalf("ansible-playbook not installed: %v (PILOT_REQUIRE_CONTAINER_TESTS=1)", err)
		}
		t.Skip("ansible-playbook not installed")
	}

	const other = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sha := acGateBinarySHA()
	if sha == other {
		t.Fatal("the fixture checksum collides with the other checksum")
	}
	// pass: the gates pass and settle on the binary's checksum. Otherwise they
	// fail with every string of wantInFailure in the output.
	type outcome struct {
		pass          bool
		wantInFailure []string
	}

	cases := []struct {
		name  string
		build func(sha string) acGateCase
		want  func(sha string) outcome
	}{
		{
			name: "no pin, sidecar in sha256sum format matches the binary: resolved from the sidecar",
			build: func(sha string) acGateCase {
				return acGateCase{sidecar: strPtr(sha + "  dist/pilot-agent-controller-linux-amd64\n")}
			},
			want: func(string) outcome { return outcome{pass: true} },
		},
		{
			name: "no pin, a bare checksum with a trailing newline is enough",
			build: func(sha string) acGateCase {
				return acGateCase{sidecar: strPtr(sha + "\n")}
			},
			want: func(string) outcome { return outcome{pass: true} },
		},
		{
			name: "pin set to an empty string behaves as no pin",
			build: func(sha string) acGateCase {
				return acGateCase{sidecar: strPtr(sha + "  x\n"), pinSet: true, pin: ""}
			},
			want: func(string) outcome { return outcome{pass: true} },
		},
		{
			name: "pin set to YAML null behaves as no pin",
			build: func(sha string) acGateCase {
				return acGateCase{sidecar: strPtr(sha + "  x\n"), pinNull: true}
			},
			want: func(string) outcome { return outcome{pass: true} },
		},
		{
			name: "explicit pin that matches passes with no sidecar at all",
			build: func(sha string) acGateCase {
				return acGateCase{pinSet: true, pin: sha}
			},
			want: func(string) outcome { return outcome{pass: true} },
		},
		{
			name: "explicit pin that matches wins over a sidecar that disagrees",
			build: func(sha string) acGateCase {
				return acGateCase{pinSet: true, pin: sha, sidecar: strPtr(other + "  x\n")}
			},
			want: func(string) outcome { return outcome{pass: true} },
		},
		{
			name:  "no pin and no sidecar fails and names the sidecar",
			build: func(string) acGateCase { return acGateCase{} },
			want: func(string) outcome {
				return outcome{wantInFailure: []string{"agent_controller_artifact_sha256 is not set", "pilot-agent-controller-linux-amd64.sha256", "does not exist"}}
			},
		},
		{
			name:  "no pin and an empty sidecar fails",
			build: func(string) acGateCase { return acGateCase{sidecar: strPtr("")} },
			want: func(string) outcome {
				return outcome{wantInFailure: []string{"agent_controller_artifact_sha256 is not set", "does not start with 64 lowercase hex digits"}}
			},
		},
		{
			name:  "no pin and a sidecar with 63 hex digits fails",
			build: func(sha string) acGateCase { return acGateCase{sidecar: strPtr(sha[:63] + "  x\n")} },
			want: func(string) outcome {
				return outcome{wantInFailure: []string{"does not start with 64 lowercase hex digits"}}
			},
		},
		{
			name:  "no pin and a sidecar with 65 hex digits fails (a 64-digit prefix is not enough)",
			build: func(sha string) acGateCase { return acGateCase{sidecar: strPtr(sha + "a  x\n")} },
			want: func(string) outcome {
				return outcome{wantInFailure: []string{"does not start with 64 lowercase hex digits"}}
			},
		},
		{
			name:  "no pin and an uppercase sidecar fails",
			build: func(sha string) acGateCase { return acGateCase{sidecar: strPtr(strings.ToUpper(sha) + "  x\n")} },
			want: func(string) outcome {
				return outcome{wantInFailure: []string{"does not start with 64 lowercase hex digits"}}
			},
		},
		{
			name:  "no pin and a sidecar that is not a checksum fails",
			build: func(string) acGateCase { return acGateCase{sidecar: strPtr("not a checksum\n")} },
			want: func(string) outcome {
				return outcome{wantInFailure: []string{"does not start with 64 lowercase hex digits"}}
			},
		},
		{
			name:  "a sidecar that disagrees with the binary fails and prints both checksums",
			build: func(string) acGateCase { return acGateCase{sidecar: strPtr(other + "  x\n")} },
			want: func(sha string) outcome {
				return outcome{wantInFailure: []string{"does not match agent_controller_artifact_sha256", sha, other}}
			},
		},
		{
			name: "an explicit pin that disagrees with the binary fails and prints both checksums, even with a matching sidecar",
			build: func(sha string) acGateCase {
				return acGateCase{pinSet: true, pin: other, sidecar: strPtr(sha + "  x\n")}
			},
			want: func(sha string) outcome {
				return outcome{wantInFailure: []string{"does not match agent_controller_artifact_sha256", sha, other}}
			},
		},
		{
			name: "an explicit pin that is not a checksum fails and is not silently replaced by a good sidecar",
			build: func(sha string) acGateCase {
				return acGateCase{pinSet: true, pin: "not-a-checksum", sidecar: strPtr(sha + "  x\n")}
			},
			want: func(string) outcome {
				return outcome{wantInFailure: []string{"agent_controller_artifact_sha256 is set to not-a-checksum", "not 64 lowercase hex digits"}}
			},
		},
		// Ansible lets a value passed with -e outrank a set_fact, so an empty pin
		// passed that way cannot be replaced by the sidecar. The gate must still
		// fail closed, and its message must say why.
		{
			name: "an empty pin passed with -e cannot be replaced by the sidecar: fails closed and says so",
			build: func(sha string) acGateCase {
				return acGateCase{sidecar: strPtr(sha + "  x\n"), args: []string{"-e", "agent_controller_artifact_sha256="}}
			},
			want: func(string) outcome {
				return outcome{wantInFailure: []string{"agent_controller_artifact_sha256 is not set", "-e"}}
			},
		},
		// The gates are always-tagged: any --tags selection still runs them.
		{
			name: "under --tags agent-controller-C2 a sidecar that disagrees still fails",
			build: func(string) acGateCase {
				return acGateCase{sidecar: strPtr(other + "  x\n"), args: []string{"--tags", "agent-controller-C2"}}
			},
			want: func(sha string) outcome {
				return outcome{wantInFailure: []string{"does not match agent_controller_artifact_sha256", sha, other}}
			},
		},
		{
			name: "under --tags agent-controller-C2 a good sidecar still resolves",
			build: func(sha string) acGateCase {
				return acGateCase{sidecar: strPtr(sha + "  x\n"), args: []string{"--tags", "agent-controller-C2"}}
			},
			want: func(string) outcome { return outcome{pass: true} },
		},
		{
			name: "under --tags agent-controller-C2 no pin and no sidecar still fails",
			build: func(string) acGateCase {
				return acGateCase{args: []string{"--tags", "agent-controller-C2"}}
			},
			want: func(string) outcome {
				return outcome{wantInFailure: []string{"agent_controller_artifact_sha256 is not set", "does not exist"}}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := acRunArtifactGates(t, ansible, tc.build(sha))
			want := tc.want(sha)
			if want.pass {
				if run.err != nil {
					t.Fatalf("the gates failed, want them to pass: %v\n%s", run.err, run.out)
				}
				if run.effective != sha {
					t.Errorf("the gates settled on SHA256 %q, want the binary's %q\n%s", run.effective, sha, run.out)
				}
				return
			}
			if run.err == nil {
				t.Fatalf("the gates passed, want a failure mentioning %q\n%s", want.wantInFailure, run.out)
			}
			for _, s := range want.wantInFailure {
				if !strings.Contains(run.out, s) {
					t.Errorf("the failure does not mention %q:\n%s", s, run.out)
				}
			}
		})
	}
}

// The deploy preflight (delivery.ValidateContractPreflight, which reads the
// contract's groupVars) must not ask for the pin any more, and must still refuse
// a pin that is not a checksum.
func TestAgentControllerArtifactSHAIsOptionalInThePreflight(t *testing.T) {
	root := repoRootForTest(t)
	catalog := loadCatalogAt(t, root)
	component, ok := catalog.Component("agent-controller")
	if !ok {
		t.Fatal("no agent-controller contract")
	}
	required := map[string]any{
		"agent_controller_artifact_path":  "dist/pilot-agent-controller-linux-amd64",
		"agent_controller_webhook_secret": "synthetic-webhook-secret-for-tests",
	}
	const good = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name    string
		extra   map[string]any
		wantErr string
	}{
		{name: "no pin at all", extra: nil},
		{name: "an empty pin", extra: map[string]any{"agent_controller_artifact_sha256": ""}},
		{name: "a 64-digit pin", extra: map[string]any{"agent_controller_artifact_sha256": good}},
		{name: "a pin that is not a checksum", extra: map[string]any{"agent_controller_artifact_sha256": "zz"}, wantErr: "agent_controller_artifact_sha256"},
		{name: "an uppercase pin", extra: map[string]any{"agent_controller_artifact_sha256": strings.ToUpper(good)}, wantErr: "agent_controller_artifact_sha256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inputs := map[string]any{}
			for k, v := range required {
				inputs[k] = v
			}
			for k, v := range tc.extra {
				inputs[k] = v
			}
			_, err := delivery.ValidateContractPreflight(delivery.PreflightRequest{
				Selected: []contract.Contract{component},
				Scope:    delivery.Scope{HostsByRole: map[string][]string{"agent-controller": {"a1"}}},
				Inputs:   map[string]map[string]any{"agent-controller": inputs},
			})
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("preflight refused: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("preflight accepted a pin it must refuse")
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("preflight refused for another reason: %v", err)
			}
		})
	}
}
