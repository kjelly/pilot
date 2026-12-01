package cmd

// The tag-coverage mapping of reverse-proxy.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "reverse-proxy.md", playbook: "reverse-proxy-apply.yml",
		exemptRows: map[string]string{
			"C3": "nginx -t is an effective outcome of C1/C2's valid base install, not a separate mutation",
			"C6": "idempotent-rerun is a multi-run property, not a single tagged task — evidenced by vm-target topology test, same reasoning as freeipa-ca-trust.md's own C6",
		}})
}
