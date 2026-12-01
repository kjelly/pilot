package cmd

// The tag-coverage mapping of log-shipping.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "log-shipping.md", playbook: "log-shipping-apply.yml"})
}
