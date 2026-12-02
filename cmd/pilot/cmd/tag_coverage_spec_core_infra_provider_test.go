package cmd

// The tag-coverage mapping of core-infra-provider.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "core-infra-provider.md", playbook: "core-infra-provider-apply.yml",
		prefixes: []string{"ntp"}})
}
