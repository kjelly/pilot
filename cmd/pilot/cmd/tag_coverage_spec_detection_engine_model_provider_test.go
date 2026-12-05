package cmd

// The tag-coverage mapping of detection-engine-model-provider.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "detection-engine-model-provider.md", playbook: "detection-engine-apply.yml",
		noRowTags: "Stage B provider verification: M1 shares the same config-validate task as C3 (detection-engine-C3); M2-M5 are pure diagnostic CLI checks (provider probe/status field reads) with no dedicated mutating task to tag — spec §60"})
}
