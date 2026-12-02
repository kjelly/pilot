package cmd

// The tag-coverage mapping of wazuh-fim-agent-skew-hotfix.md (see specTagMap in tag_coverage_test.go).
func init() {
	// Internal entry playbook (AGENTS.md §4.0): called only by `pilot hotfix wazuh-agent-skew`.
	// It is not a *-apply.yml, so the "every apply playbook needs a spec" sweep of
	// TestSpecPlaybookTagAlignment never lists it; the mapping keeps its row tags and its
	// spec rows aligned both ways.
	registerSpecTag(specTagMapping{spec: "wazuh-fim-agent-skew-hotfix.md", playbook: "wazuh-fim-agent-skew-hotfix.yml"})
}
