package cmd

// core-infra.md has no apply playbook (see tagCheckExemptSpecs in tag_coverage_test.go).
func init() {
	registerTagExemptSpec("core-infra.md",
		"composite host-baseline spec: satisfied by dns/ntp/keycloak playbooks together, no single apply playbook")
}
