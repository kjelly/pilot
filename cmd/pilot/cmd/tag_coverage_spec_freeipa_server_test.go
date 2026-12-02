package cmd

// The tag-coverage mapping of freeipa-server.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "freeipa-server.md", playbook: "freeipa-server-apply.yml",
		noRowTags: "installer-shaped playbook: one ipa-server-install task satisfies most rows; feature tags (freeipa-install/-service/-audit) instead"})
}
