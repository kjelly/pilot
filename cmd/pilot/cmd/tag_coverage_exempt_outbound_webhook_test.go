package cmd

// outbound-webhook.md has no apply playbook (see tagCheckExemptSpecs in tag_coverage_test.go).
func init() {
	registerTagExemptSpec("outbound-webhook.md",
		"Go CLI + SQLite durable outbox + HTTP dispatcher feature (docs/tmp/now/spec.md), not a system-service playbook — verified by internal/outbound, internal/contract, internal/store, and cmd/pilot/cmd's own Go tests (see the spec's Checks probes), no apply playbook of its own")
}
