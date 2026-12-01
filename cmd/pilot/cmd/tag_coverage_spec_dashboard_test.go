package cmd

// The tag-coverage mapping of dashboard.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "dashboard.md", playbook: "dashboard-apply.yml"})
}
