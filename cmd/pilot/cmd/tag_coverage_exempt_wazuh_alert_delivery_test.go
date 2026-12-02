package cmd

// wazuh-alert-delivery.md has no apply playbook (see tagCheckExemptSpecs in tag_coverage_test.go).
func init() {
	registerTagExemptSpec("wazuh-alert-delivery.md",
		"controller-orchestrated real-alert cross-check spanning manager and log-server; its fixture lives in playbooks/test/fixtures and consumes a unique receiver challenge")
}
