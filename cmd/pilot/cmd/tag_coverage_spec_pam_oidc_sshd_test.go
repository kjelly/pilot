package cmd

// The tag-coverage mapping of pam-oidc-sshd.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "pam-oidc-sshd.md", playbook: "pam-oidc-sshd-apply.yml"})
}
