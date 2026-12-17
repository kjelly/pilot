package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/delivery"
	"github.com/kjelly/pilot/internal/spec"
	"github.com/kjelly/pilot/internal/store"
)

func TestExecuteRecordedDeploymentPersistsTransactionAfterAuthorization(t *testing.T) {
	testRecordedDeploymentRuntimeBaseline(t, "", "IN_SYNC")
}

func TestExecuteRecordedDeploymentPartialVerificationIsNotRuntimeBaseline(t *testing.T) {
	// Exercise the real planner, tag scope and SQLite evidence writer. C4
	// checks socket permissions and cannot establish a running daemon.
	testRecordedDeploymentRuntimeBaseline(t, "docker-C4", "UNKNOWN")
}

func testRecordedDeploymentRuntimeBaseline(t *testing.T, tags, wantVerdict string) {
	t.Helper()
	root := repoRootForTest(t)
	t.Chdir(root)
	// Named to avoid shadowing the package-level dataDir flag var — this
	// test sets THAT var directly below (see
	// pilot-cobra-pflag-changed-state-persists-test-hazard: an earlier
	// test's rootCmd.Execute() with --data-dir can leave it non-empty for
	// the rest of this test binary, and resolvePilotDataDir() checks it
	// before $PILOT_DATA_DIR).
	txnDataDir := t.TempDir()
	dataDir = txnDataDir
	t.Cleanup(func() { dataDir = "" })
	t.Setenv("PILOT_DATA_DIR", txnDataDir)
	origin := actionOrigin{Repository: "example/config", RunID: "123", Attempt: "2", Revision: strings.Repeat("a", 40), ImageID: "sha256:" + strings.Repeat("b", 64), Mode: "apply"}
	for key, value := range map[string]string{
		"GITHUB_REPOSITORY": origin.Repository, "GITHUB_RUN_ID": origin.RunID,
		"GITHUB_RUN_ATTEMPT": origin.Attempt, "GITHUB_SHA": origin.Revision,
		"PILOT_IMAGE_ID": origin.ImageID, "DEPLOY_MODE": origin.Mode,
	} {
		t.Setenv(key, value)
	}
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "ansible-inventory"), []byte("#!/bin/sh\nprintf '%s\\n' '{\"_meta\": {\"hostvars\": {\"host-a\": {}}}, \"docker\": {\"hosts\": [\"host-a\"]}}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ansibleFixture := `#!/bin/sh
case "$*" in
  *--list-hosts*) printf '%s\n' '  hosts (1):' '    host-a'; exit 0 ;;
  *dpkg-query*) out=1 ;;
  *'systemctl is-active'*) out=active ;;
  *'docker --version'*) out='Docker version 1.0' ;;
  *'stat -c'*) out='660 root docker /var/run/docker.sock' ;;
  *'docker run --rm'*) out='Hello from Docker' ;;
  *'docker ps -aq'*) out='' ;;
  *'docker network ls'*) out=bridge ;;
  *'docker compose version'*) out='Docker Compose version v2' ;;
  *'docker info'*) out=' Cgroup Driver: cgroupfs' ;;
  *) out=unknown ;;
esac
printf '{"plays":[{"tasks":[{"hosts":{"host-a":{"stdout":"%s","rc":0}}}]}]}\n' "$out"
`
	if err := os.WriteFile(filepath.Join(binDir, "ansible"), []byte(ansibleFixture), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	inv := filepath.Join(t.TempDir(), "inventory.yml")
	if err := os.WriteFile(inv, []byte("all:\n  hosts:\n    host-a: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := ansible.NewRunner()
	runner.Binary = writeExitFixture(t, 0)
	runner.Timeout = 5 * time.Second
	restore := stubDeploymentConfirm(t, false, true)
	defer restore()
	restorePrompt := stubDeploymentSkipPreflight(t)
	defer restorePrompt()
	stubDeploymentAvailabilityAllReachable(t)
	if err := executeRecordedDeployment(context.Background(), runner, &bytes.Buffer{}, "playbooks/apply/docker-apply.yml", inv, "", tags, []string{"stage=sandbox", "example=value"}, vaultInput{}, "sandbox", []string{"docker"}); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(filepath.Join(txnDataDir, "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	runs, err := s.ListRuns(store.RunFilter{Component: "docker"})
	if err != nil || len(runs) != 1 || runs[0].Outcome != "success" {
		t.Fatalf("runs=%+v err=%v", runs, err)
	}
	if runs[0].Stage != "sandbox" || len(runs[0].Hosts) != 1 || runs[0].Hosts[0] != "host-a" {
		t.Fatalf("run=%+v", runs[0])
	}
	encoded, err := json.Marshal(runs[0].Metadata)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("value")) {
		t.Fatalf("metadata leaked extra-var value: %s", encoded)
	}
	if runs[0].Metadata["source_revision"] == "" || runs[0].Metadata["artifact_sha256"] == nil {
		t.Fatalf("supply-chain metadata missing: %s", encoded)
	}
	run, rows, err := s.GetRun(runs[0].RunID)
	if err != nil {
		t.Fatal(err)
	}
	projection := projectOrigin(run, rows)
	if !projection.Known || projection.Actions == nil || *projection.Actions != origin || !reflect.DeepEqual(projection.ComponentTargets, map[string][]string{"docker": {"host-a"}}) {
		t.Fatalf("deployment provenance did not roundtrip: %+v", projection)
	}
	if len(rows) == 0 || projection.EvidenceRows != len(rows) {
		t.Fatalf("deployment verification evidence missing: %+v", projection)
	}
	if tags != "" && (len(rows) != 1 || rows[0].RowID != "C4" || rows[0].Verdict != "pass" || rows[0].ProbeStatus != "ok") {
		t.Fatalf("expected the real scoped planner/store to retain only passing C4: %+v", rows)
	}
	for _, running := range []bool{true, false} {
		live := diagnoseComponentOutput{Verdict: "healthy", RuntimeConfigured: true, RuntimeRunning: running, VerifySpec: "docs/verification/docker.md"}
		want := wantVerdict
		if !running {
			live.Verdict = "degraded"
			if want == "IN_SYNC" {
				want = "DRIFTED"
			}
		}
		drift := runtimeDrift(
			diagnoseMCPToolsOptions{WorkspaceDir: root, Environment: "sandbox", ConfigRevision: origin.Revision},
			diagnoseComponentInput{Host: "host-a", Component: "docker"}, live, run, rows,
		)
		if drift.Verdict != want {
			t.Errorf("running=%t: deployment verification rows should give %s: %+v", running, want, drift)
		}
	}
}

func TestScopeVerificationPlansUsesContractTraceability(t *testing.T) {
	root := repoRootForTest(t)
	loader, err := contract.NewLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	plans := []delivery.VerificationPlan{{
		Component: "docker",
		SpecPath:  "docs/verification/docker.md",
		Rows:      []spec.Row{{ID: "C1"}, {ID: "C2"}, {ID: "C3"}},
	}}
	scoped, err := scopeVerificationPlans(catalog, plans, "docker-C1")
	if err != nil {
		t.Fatal(err)
	}
	if len(scoped) != 1 || len(scoped[0].Rows) != 2 || scoped[0].Rows[0].ID != "C1" || scoped[0].Rows[1].ID != "C3" {
		t.Fatalf("scoped=%+v", scoped)
	}
	if _, err := scopeVerificationPlans(catalog, plans, "unknown-tag"); err == nil {
		t.Fatal("unknown tag unexpectedly broadened verification scope")
	}
}

func TestAutoDeployVerify_UsesOperatorTagsNotGeneratedApplyTags(t *testing.T) {
	root := repoRootForTest(t)
	loader, err := contract.NewLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}

	// A limited site deployment can add a provider component tag solely to
	// constrain Ansible's apply scope. That provider may not opt in to automatic
	// verification, so its generated tag must not be treated as a requested
	// verification-row selector.
	tagScopes := effectiveDeploymentTagScopes("playbooks/site.yml", "", []contract.Contract{{ID: "docker"}}, []contract.Contract{{ID: "docker"}, {ID: "thanos-query"}}, true)
	if tagScopes.Apply != "docker,thanos-query" || tagScopes.Verification != "" {
		t.Fatalf("effectiveDeploymentTagScopes() = %+v, want apply=docker,thanos-query verification empty", tagScopes)
	}
	if _, err := autoDeployVerify(root, catalog, []string{"docker"}, "inventory.yml", "", tagScopes.Verification, "sandbox", vaultInput{}, nil); err != nil {
		t.Fatalf("autoDeployVerify() with operator tags = %q: %v", tagScopes.Verification, err)
	}
	if _, err := autoDeployVerify(root, catalog, []string{"docker"}, "inventory.yml", "", tagScopes.Apply, "sandbox", vaultInput{}, nil); err == nil {
		t.Fatalf("autoDeployVerify() unexpectedly accepted generated apply tags %q", tagScopes.Apply)
	}
}
