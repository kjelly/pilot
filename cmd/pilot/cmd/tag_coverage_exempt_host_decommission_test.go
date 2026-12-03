package cmd

// host-decommission.md has no apply playbook (see tagCheckExemptSpecs in tag_coverage_test.go).
func init() {
	registerTagExemptSpec("host-decommission.md",
		"cross-cutting spec spanning internal/decommission, cmd/pilot/cmd (CLI+TUI), internal/store — verified by each package's own Go tests (see the spec's Checks probes); live-provider cleanup reuses freeipa-client/freeipa-identity/internal-endpoint/wazuh-fim's own apply playbooks rather than owning a decommission-specific one")
}
