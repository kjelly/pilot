package cmd

// The tag-coverage mapping of freeipa-dns-client.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "freeipa-dns-client.md", playbook: "freeipa-dns-client-apply.yml",
		exemptRows: map[string]string{
			"C2": "resolver-managing service health (Debian systemd-resolved / EL NetworkManager already active) is a precondition this playbook consumes, not a service it starts/stops itself — verify-only",
		}})
}
