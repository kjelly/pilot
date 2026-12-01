package cmd

// The tag-coverage mapping of os-patch-sla.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "os-patch-sla.md", playbook: "os-patch-sla-apply.yml",
		noRowTags: "stage-gated patch pipeline: rows assert SLA policy outcomes, not per-task mutations"})
}
