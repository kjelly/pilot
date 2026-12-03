package cmd

// The tag-coverage mapping of alertmanager.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "alertmanager.md", playbook: "alertmanager-apply.yml"})
}
