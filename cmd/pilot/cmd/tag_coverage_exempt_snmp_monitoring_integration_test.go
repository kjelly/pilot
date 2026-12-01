package cmd

// snmp-monitoring-integration.md has no apply playbook (see tagCheckExemptSpecs in tag_coverage_test.go).
func init() {
	registerTagExemptSpec("snmp-monitoring-integration.md",
		"cross-cutting spec spanning internal/monitoring, internal/detection, internal/agentcontroller, internal/repair, internal/diagnose — verified by each package's own Go tests (see the spec's Checks probes), no single apply playbook")
}
