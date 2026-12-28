package contract

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoaderLoadsFinalFixtureDirectoryInStableOrder(t *testing.T) {
	t.Parallel()

	loader, err := NewLoader(contractRepoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	contracts, err := loader.LoadDir(DefaultDirectory)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	got := make([]string, 0, len(contracts))
	for _, contract := range contracts {
		got = append(got, contract.ID)
	}
	want := []string{
		"agent-controller",
		"alertmanager", "audit-log-forwarding", "dashboard", "dcgm-exporter", "detection-engine", "dns", "docker",
		"freeipa-ca-trust",
		"freeipa-client", "freeipa-dns-client", "freeipa-dns", "freeipa-identity", "freeipa-nfs-client", "freeipa-nfs-server",
		"freeipa-realm-replacement", "freeipa-server-replica",
		"freeipa-server", "host-firewall", "host-monitoring", "internal-endpoint", "keycloak-db", "keycloak", "log-server",
		"log-shipping", "login-probe", "ntp-client", "ntp", "os-patch-sla", "pam-oidc-sshd", "pilot-access-directory", "pilot-access-gateway", "pilot-access-target-policy", "pilot-gateway-scope",
		"pilot-session-store",
		"prometheus", "restic-backup", "restic-maintenance", "reverse-proxy", "seaweedfs-s3", "snmp-exporter", "thanos-query",
		"wazuh-fim", "wazuh-manager",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("contract IDs = %v, want %v", got, want)
	}
}

func TestCatalogLooksUpComponentAndRole(t *testing.T) {
	t.Parallel()

	loader, err := NewLoader(contractRepoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	docker, ok := catalog.Component("docker")
	if !ok || docker.Role != "docker" {
		t.Fatalf("docker lookup = %#v, %t", docker, ok)
	}
	components := catalog.ComponentsForRole("log-server")
	if len(components) != 2 || components[0].ID != "log-server" || components[1].ID != "log-shipping" {
		t.Fatalf("ComponentsForRole(log-server) = %#v", components)
	}
	if _, ok := catalog.Component("missing"); ok {
		t.Fatal("missing component unexpectedly resolved")
	}
}

func TestReviewFixturesMirrorCanonicalContracts(t *testing.T) {
	t.Parallel()

	loader, err := NewLoader(contractRepoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := loader.LoadDir(DefaultDirectory)
	if err != nil {
		t.Fatal(err)
	}
	mirrors, err := loader.LoadDir("internal/contract/testdata/review-fixtures")
	if err != nil {
		t.Fatal(err)
	}
	canonicalByID := make(map[string]Contract, len(canonical))
	for _, component := range canonical {
		canonicalByID[component.ID] = component
	}
	for _, mirror := range mirrors {
		if !reflect.DeepEqual(canonicalByID[mirror.ID], mirror) {
			t.Fatalf("review fixture %s differs semantically from its canonical contract", mirror.ID)
		}
	}
}

func TestLoaderRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	fixture, err := os.ReadFile(filepath.Join(contractRepoRoot(t), "internal", "contract", "testdata", "review-fixtures", "docker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docker.yaml"), append(fixture, []byte("\nunknownField: true\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	loader, err := NewLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	_, err = loader.LoadFile("docker.yaml")
	if err == nil || !strings.Contains(err.Error(), "field unknownField not found") {
		t.Fatalf("LoadFile error = %v, want strict unknown-field error", err)
	}
}

func contractRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestLoaderRejectsPathOutsideRoot(t *testing.T) {
	t.Parallel()

	loader, err := NewLoader(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = loader.LoadFile("../outside.yaml")
	if err == nil || !strings.Contains(err.Error(), "escapes root") {
		t.Fatalf("LoadFile error = %v, want root escape rejection", err)
	}
}

func TestLoaderRequiresV2SpecsForAutoDeploy(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	fixture, err := os.ReadFile(filepath.Join(contractRepoRoot(t), "internal", "contract", "testdata", "review-fixtures", "docker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// -1 (not 1): the fixture now references docs/verification/docker.md
	// from BOTH specs[].path and diagnostics.verifySpec — both must move
	// to the synthetic spec.md this test writes, or the second
	// occurrence fails its own "must match a specs[].path" check.
	contractYAML := strings.ReplaceAll(string(fixture), "docs/verification/docker.md", "spec.md")
	contractYAML = strings.Replace(contractYAML, "autoDeploy: false", "autoDeploy: true", 1)
	if err := os.WriteFile(filepath.Join(root, "contract.yaml"), []byte(contractYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "spec.md"), []byte("# Verification Spec — v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loader, err := NewLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loader.LoadFile("contract.yaml"); err == nil || !strings.Contains(err.Error(), "requires Spec v2") {
		t.Fatalf("LoadFile error = %v, want v2 eligibility rejection", err)
	}

	v2 := "---\nschemaVersion: 2\ncompatibility: {minPilotVersion: \"0.9\"}\nintent: {summary: v2, source: test, maintainer: sre}\ntargets: {roles: [test]}\ninputs: []\ntraceability: {components: [test]}\ndefaults: {become: false, action: {mode: readOnly}}\n---\n# Verification Spec — v2\n\n## Checks\n```yaml\n- {id: C1, category: test, check: test, probe: 'true', expect: {exitCode: 0}}\n```\n"
	if err := os.WriteFile(filepath.Join(root, "spec.md"), []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.LoadFile("contract.yaml"); err != nil {
		t.Fatalf("LoadFile rejected Spec v2 autoDeploy contract: %v", err)
	}
}
