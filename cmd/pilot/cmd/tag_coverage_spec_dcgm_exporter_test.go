package cmd

// The tag-coverage mapping of dcgm-exporter.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "dcgm-exporter.md", playbook: "dcgm-exporter-apply.yml",
		exemptRows: map[string]string{
			"C8": "unauthenticated-request-rejected probe — verify-only outcome of the container running (C3) and the web-config.yml render (C9) actually being enforced",
		}})
}
