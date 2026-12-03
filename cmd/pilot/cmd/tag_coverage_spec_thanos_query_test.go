package cmd

// The tag-coverage mapping of thanos-query.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "thanos-query.md", playbook: "thanos-query-apply.yml"})
}
