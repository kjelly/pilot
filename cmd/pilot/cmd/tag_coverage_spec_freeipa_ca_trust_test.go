package cmd

// The tag-coverage mapping of freeipa-ca-trust.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "freeipa-ca-trust.md", playbook: "freeipa-ca-trust-apply.yml",
		exemptRows: map[string]string{
			"C1": "self-signed/root property observed on the same CA file C2 installs — no separate mutation",
			"C3": "effective Debian/Ubuntu trust-store behavior derived from C2's install",
			"C4": "effective RedHat-family trust-store behavior derived from C2's install",
			"C5": "same installed state as C2, independent of FreeIPA (AAA) enrollment",
			"C6": "idempotent-rerun is a multi-run property, not a single tagged task — evidenced by vm-target topology test, same reasoning as freeipa-dns.md's own C12",
		}})
}
