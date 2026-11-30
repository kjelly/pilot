package cmd

// The tag-coverage mapping of snmp-exporter.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "snmp-exporter.md", playbook: "snmp-exporter-apply.yml",
		exemptRows: map[string]string{
			"C11": "idempotent-reapply probe — verify-only outcome of the real second-apply changed=0 evidence recorded in the spec, not a single tagged task",
			"C12": "prod version-policy scenario probe — verify-only outcome of the pre_tasks assert gate (Go-level: no dedicated apply task, checked via --check with prod/exception scenarios in the spec's actual-run evidence)",
		}})
}
