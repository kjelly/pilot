package cmd

// apt-repository-tolerance.md has no apply playbook (see tagCheckExemptSpecs in tag_coverage_test.go).
func init() {
	registerTagExemptSpec("apt-repository-tolerance.md",
		"cross-cutting spec for the shared playbooks/apply/tasks/apt-*.yml framework (docs/superpowers/specs/2026-09-14-pilot-access-gateway-stateless-freeipa-portal-spec.md) — verified by this package's own static/regression Go tests (see the spec's Checks probes) plus each consuming playbook's own row tags (e.g. freeipa-client C1/C8), no single apply playbook of its own")
}
