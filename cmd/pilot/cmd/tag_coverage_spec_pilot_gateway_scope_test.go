package cmd

// The tag-coverage mapping of pilot-gateway-scope.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "pilot-gateway-scope.md", playbook: "gateway-scope-apply.yml"})
}
