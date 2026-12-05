package cmd

// The tag-coverage mapping of freeipa-realm-replacement.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "freeipa-realm-replacement.md", playbook: "freeipa-realm-replacement-apply.yml"})
}
