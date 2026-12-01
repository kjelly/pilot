package cmd

// hello-localhost.md has no apply playbook (see tagCheckExemptSpecs in tag_coverage_test.go).
func init() {
	registerTagExemptSpec("hello-localhost.md",
		"smoke-test spec; its playbook lives in playbooks/test/")
}
