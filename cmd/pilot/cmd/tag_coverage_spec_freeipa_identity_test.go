package cmd

// The tag-coverage mapping of freeipa-identity.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "freeipa-identity.md", playbook: "freeipa-identity-apply.yml",
		exemptRows: map[string]string{
			"C1": "legacy data-driven membership row predates row tags",
			"C2": "legacy data-driven revocation row predates row tags",
			"C3": "legacy HBAC category row predates row tags",
			"C4": "legacy HBAC membership row predates row tags",
			"C5": "legacy sudo category row predates row tags",
			"C6": "legacy sudo membership row predates row tags",
			"C7": "legacy hostgroup attribute row predates row tags",
			"C8": "legacy user attribute row predates row tags",
		}})
}
