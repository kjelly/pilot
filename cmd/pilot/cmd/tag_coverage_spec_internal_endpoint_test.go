package cmd

// The tag-coverage mapping of internal-endpoint.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "internal-endpoint.md", playbook: "internal-endpoint-apply.yml",
		exemptRows: map[string]string{
			"C1":  "pure Go manifest-validator behavior — no Ansible task",
			"C2":  "pure Go manifest-validator behavior — no Ansible task",
			"C3":  "pure Go manifest-validator behavior — no Ansible task",
			"C11": "certificate-owner derivation is a Go-side computation consumed by the C13 service-principal task, not a separate mutation",
			"C14": "cert SAN is a property of the C15 certmonger request, not a separate mutation",
			"C16": "architectural invariant of C15 — certmonger runs on the owner host and never distributes the private key",
			"C17": "end-to-end effective behavior of the C27 nginx render task",
			"C18": "end-to-end effective behavior of the C27 nginx render task",
			"C19": "end-to-end effective behavior of the C4 direct-route DNS write plus C15's certificate",
			"C20": "client-usage convention check (fqdn:port), not a separate mutation",
			"C25": "same DNS-write task as C4 — this row asserts the record still matches after an inventory_host IP change, not a distinct mutation (see contracts/internal-endpoint.yaml's derived exemption)",
			"C26": "idempotent-rerun is a multi-run property, not a single tagged task — evidenced by vm-target topology test, same reasoning as freeipa-dns.md's own C12",
			"C28": "effective TLS behavior (proxy_ssl_verify on) of the same C27 nginx render task",
			"C29": "effective TLS behavior (proxy_ssl_verify off) of the same C27 nginx render task",
			"C30": "pure Go manifest-validator behavior — no Ansible task",
			"C31": "effective behavior proving the C27 nginx render task did not silently downgrade to plaintext",
			"C32": "effective proxy_ssl_name behavior of the same C27 nginx render task",
		}})
}
