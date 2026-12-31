package cmd

// The tag-coverage mapping of ntp-client.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "ntp-client.md", playbook: "ntp-client-apply.yml"})
}
