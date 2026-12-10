package cmd

// The tag-coverage mapping of wazuh-manager-migrate-hotfix.md (see specTagMap in tag_coverage_test.go).
func init() {
	// Internal entry playbook (AGENTS.md §4.0): called only by `pilot hotfix wazuh-manager-migrate`.
	// It is not a *-apply.yml, so the "every apply playbook needs a spec" sweep of
	// TestSpecPlaybookTagAlignment never lists it; the mapping keeps its row tags and its
	// spec rows aligned both ways.
	registerSpecTag(specTagMapping{spec: "wazuh-manager-migrate-hotfix.md", playbook: "wazuh-manager-migrate-hotfix.yml"})
}
