package cmd

// sso-composition-example.md has no apply playbook (see tagCheckExemptSpecs in tag_coverage_test.go).
func init() {
	registerTagExemptSpec("sso-composition-example.md",
		"documentation example of the spec-supplier pattern, never applied")
}
