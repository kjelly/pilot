package cmd

// The tag-coverage mapping of log-server.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "log-server.md", playbook: "log-server-apply.yml"})
}
