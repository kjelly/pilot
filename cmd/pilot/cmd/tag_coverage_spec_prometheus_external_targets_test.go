package cmd

// The tag-coverage mapping of prometheus-external-targets.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "prometheus-external-targets.md", playbook: "prometheus-apply.yml",
		prefixes: []string{"ext-target"},
		exemptRows: map[string]string{
			"C4": "Prometheus targets-API visibility is a verify-only outcome of the ext-target-C3 scrape-config render actually being loaded",
			"C5": "successful scrape (up==1) is a verify-only outcome of the ext-target-C3 job reaching a real reachable target",
			"C6": "promtool check config is a post-apply, read-only pilot verify check (spec.md §22 correction) — no apply-time task invokes promtool",
			"C7": "directory permission is a property of the ext-target-C1 directory-creation task's explicit mode: 0755",
			"C8": "no-plaintext-password is an architectural invariant of the scrape-job compiler always emitting password_file, never password — no dedicated task",
		}})
}
