package cmd

// gateway-scope-retirement-server.md has no apply playbook (see tagCheckExemptSpecs in tag_coverage_test.go).
func init() {
	registerTagExemptSpec("gateway-scope-retirement-server.md",
		"cross-controller retirement fixture: effective live group/member and host-absence outcomes span gateway-scope publication and identity/decommission cleanup, with no separate apply playbook")
}
