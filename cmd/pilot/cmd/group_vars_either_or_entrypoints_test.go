package cmd

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// Real entry points (the workspace completeness check and `pilot deploy`'s
// completeness gate) for the endpoint shapes where "the alias is a substring of
// the endpoint" and "the endpoint's host part is the alias" give different
// answers (kjelly/pilot#506). The mirror test in group_vars_either_or_mirror_test.go
// proves the function agrees with the playbook; these prove the two callers
// hand the function the right inputs and report what it says.

func TestCheckWorkspaceCompleteness_S3EndpointThatOnlyContainsTheAliasIsAnExternalEndpoint(t *testing.T) {
	for _, role := range []string{"prometheus", "thanos-query"} {
		t.Run(role, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "hosts.yml"), "hosts:\n  nexus:\n    ansible_host: 10.0.0.1\n    roles: ["+role+"]\n")
			writeFile(t, filepath.Join(dir, "group_vars", role+".yml"), `---
thanos_s3_target_host: ""
thanos_s3_endpoint: "thanos-s3-backend.example.net:443"
`)
			c := findCheck(t, checkWorkspaceCompleteness(dir), filepath.Join("group_vars", role+".yml"))
			if !c.OK {
				t.Fatalf("group_vars/%s.yml = %+v, want OK: %s's gate treats thanos-s3-backend.example.net:443 as an external endpoint, not the alias", role, c, role)
			}
		})
	}
}

// restic-backup-apply.yml decides "self-hosted" from the repository URL's host
// part (the resolver's `selfhosted`, kjelly/pilot#473 PR 2 merge-gate P2-D), so a
// repository that merely CONTAINS the alias in a longer host name is an external
// S3 and needs no target, while one whose host IS the alias still does. The
// substring test this replaces turned the first into a demand for a target (and,
// in the playbooks, into FATAL(restic_repository_unparsable)).
func TestCheckWorkspaceCompleteness_ResticRepositoryThatContainsTheAliasIsExternal(t *testing.T) {
	for _, tc := range []struct {
		name, repository string
		wantOK           bool
	}{
		{"a longer host name that contains the alias", "s3:https://s3-backup-server.example.net:8333/backups", true},
		{"a host that is the alias", "s3:https://s3-backup-server:8333/backups", false},
		{"the alias in another case", "s3:https://S3-Backup-Server:8333/backups", false},
		{"another host", "s3:https://s3.example.net/backups", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "hosts.yml"), "hosts:\n  nexus:\n    ansible_host: 10.0.0.1\n    roles: [restic-backup]\n")
			writeFile(t, filepath.Join(dir, "group_vars", "restic-backup.yml"), "---\nrestic_s3_target_host: \"\"\nrestic_repository: \""+tc.repository+"\"\n")
			c := findCheck(t, checkWorkspaceCompleteness(dir), filepath.Join("group_vars", "restic-backup.yml"))
			if c.OK != tc.wantOK {
				t.Fatalf("group_vars/restic-backup.yml = %+v, want OK=%v for %s", c, tc.wantOK, tc.repository)
			}
		})
	}
}

// An endpoint that is the alias, written in another case, is still the alias
// (the playbooks lower-case both sides), so it is not an override; with a
// seaweedfs-s3 host the deploy auto-derives the target, without it the check
// must complain.
func TestCheckWorkspaceCompleteness_S3EndpointAliasIsMatchedCaseInsensitively(t *testing.T) {
	const gv = "---\nthanos_s3_target_host: \"\"\nthanos_s3_endpoint: \"THANOS-S3-BACKEND:443\"\n"
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hosts.yml"), "hosts:\n  nexus:\n    ansible_host: 10.0.0.1\n    roles: [prometheus]\n")
	writeFile(t, filepath.Join(dir, "group_vars", "prometheus.yml"), gv)
	if c := findCheck(t, checkWorkspaceCompleteness(dir), filepath.Join("group_vars", "prometheus.yml")); c.OK {
		t.Fatalf("group_vars/prometheus.yml = %+v, want not-OK: THANOS-S3-BACKEND:443 is the alias and nothing supplies a target", c)
	}

	dir = t.TempDir()
	writeFile(t, filepath.Join(dir, "hosts.yml"), "hosts:\n  nexus:\n    ansible_host: 10.0.0.1\n    roles: [prometheus, seaweedfs-s3]\n")
	writeFile(t, filepath.Join(dir, "group_vars", "prometheus.yml"), gv)
	c := findCheck(t, checkWorkspaceCompleteness(dir), filepath.Join("group_vars", "prometheus.yml"))
	if !c.OK {
		t.Fatalf("group_vars/prometheus.yml = %+v, want OK: the seaweedfs-s3 host supplies the target for an endpoint that is the alias", c)
	}
}

func TestValidateDeploymentCompleteness_S3EndpointThatOnlyContainsTheAliasIsAnExternalEndpoint(t *testing.T) {
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yml")
	writeFile(t, inv, `---
all:
  hosts:
    nexus:
      ansible_host: 10.0.0.1
      thanos_s3_endpoint: thanos-s3-backend.example.net:443
  children:
    prometheus:
      hosts:
        nexus:
`)
	writeFile(t, filepath.Join(dir, "host_vars", "nexus.yml"), "---\nprometheus_site_label: site-nexus\n")
	writeFile(t, filepath.Join(dir, ".vault", "main.yaml"), completenessValidVault)

	got, err := validateDeploymentCompleteness(context.Background(), inv)
	if err != nil {
		t.Fatalf("validateDeploymentCompleteness() error = %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("validateDeploymentCompleteness() = %v, want no violations: prometheus-apply.yml's gate passes an endpoint that only contains the alias", got)
	}
}

func TestValidateDeploymentCompleteness_S3EndpointThatIsTheAliasStillNeedsATarget(t *testing.T) {
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yml")
	writeFile(t, inv, `---
all:
  hosts:
    nexus:
      ansible_host: 10.0.0.1
      thanos_s3_endpoint: THANOS-S3-BACKEND:443
  children:
    prometheus:
      hosts:
        nexus:
`)
	writeFile(t, filepath.Join(dir, "host_vars", "nexus.yml"), "---\nprometheus_site_label: site-nexus\n")
	writeFile(t, filepath.Join(dir, ".vault", "main.yaml"), completenessValidVault)

	got, err := validateDeploymentCompleteness(context.Background(), inv)
	if err != nil {
		t.Fatalf("validateDeploymentCompleteness() error = %v", err)
	}
	if len(got) != 1 || !strings.Contains(got[0].Detail, "thanos_s3_target_host") {
		t.Fatalf("validateDeploymentCompleteness() = %v, want one thanos_s3_target_host violation: THANOS-S3-BACKEND:443 is the alias", got)
	}
}
