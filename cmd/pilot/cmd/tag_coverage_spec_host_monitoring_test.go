package cmd

// The tag-coverage mapping of host-monitoring.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "host-monitoring.md", playbook: "host-monitoring-apply.yml",
		exemptRows: map[string]string{
			"C8": "port-listening probe — verify-only outcome of the service actually running (C7)",
			"C9": "unauthenticated-request-rejected probe — verify-only outcome of the web-config.yml render (C10) actually being enforced by the running service (C7)",
		}})
}
