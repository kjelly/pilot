package cmd

// The tag-coverage mapping of wazuh-manager.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "wazuh-manager.md", playbook: "wazuh-manager-apply.yml",
		exemptRows: map[string]string{
			"C7": "in-effect ossec.conf probe — asserts the /wazuh-config-mount injection (C4..C6 compose tasks) actually took",
			"C8": "disk headroom guard (≥ 5GB free) — verify-only capacity check",
			"C9": "wazuh-logtest rule-engine probe — verify-only functional check",
		}})
}
