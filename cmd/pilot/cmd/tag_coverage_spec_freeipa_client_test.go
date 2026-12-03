package cmd

// The tag-coverage mapping of freeipa-client.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "freeipa-client.md", playbook: "freeipa-client-apply.yml",
		exemptRows: map[string]string{
			"C4":  "host keytab is produced by ipa-client-install (C1..C3) — no separate mutation task",
			"C5":  "SSSD account resolution is wired by ipa-client-install — same as C4",
			"C6":  "sssd.conf access_provider=ipa is written by ipa-client-install — same as C4",
			"C10": "kernel auditing probe (auditctl -s) — verify-only outcome of the audit tasks",
			"C15": "PAM account probe of the pilot-pwexpired fixture — verify-only outcome of the C13/C14 ipa_access_order write and SSSD restart",
			"C16": "PAM account probe of the pilot-pwvalid fixture — verify-only outcome of C13/C14",
			"C17": "PAM account probe of the pilot-nopw fixture — verify-only outcome of C13/C14",
			"C18": "sshd UsePAM yes is the OS default, not written by this playbook — verify-only",
		}})
}
