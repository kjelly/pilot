package cmd

// The tag-coverage mapping of wazuh-fim.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "wazuh-fim.md", playbook: "wazuh-fim-apply.yml"})
}
