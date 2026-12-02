package cmd

// gateway-scope-retirement-client.md has no apply playbook (see tagCheckExemptSpecs in tag_coverage_test.go).
func init() {
	registerTagExemptSpec("gateway-scope-retirement-client.md",
		"cross-controller retirement fixture: survivor sshd PAM and sudo are effective access outcomes after server-side cleanup, with no client mutation task of their own")
}
