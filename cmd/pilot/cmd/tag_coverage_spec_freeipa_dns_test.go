package cmd

// The tag-coverage mapping of freeipa-dns.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "freeipa-dns.md", playbook: "freeipa-dns-apply.yml",
		exemptRows: map[string]string{
			"C12": "idempotent-rerun is a multi-run property, not a single tagged task — same reasoning as freeipa-identity.md's own §7 dynamic SOPs",
		}})
}
