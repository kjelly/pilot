package cmd

// The tag-coverage mapping of prometheus-host-metadata.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "prometheus-host-metadata.md", playbook: "prometheus-apply.yml",
		prefixes: []string{"host-meta"},
		exemptRows: map[string]string{
			"C6":  "up{job=\"node\",pilot_project=...}==1 probe — verify-only outcome of the host-meta-C2 labels being rendered and the node job actually scraping",
			"C7":  "real node_uname_info carrying promoted labels — verify-only TSDB outcome of the host-meta-C2/C3 render, no dedicated apply task",
			"C8":  "no pilot_note series in TSDB — verify-only outcome of host-meta-C4 (unmapped annotation never rendered)",
			"C10": "promtool check config is a post-apply, read-only pilot verify check — no apply-time task invokes promtool (same as prometheus-external-targets.md C6)",
		}})
}
