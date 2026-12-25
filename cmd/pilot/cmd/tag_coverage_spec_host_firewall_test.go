package cmd

// The tag-coverage mapping of host-firewall.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "host-firewall.md", playbook: "host-firewall-apply.yml",
		noRowTags: "one all-or-nothing firewall transaction: selecting single rows would skip the lockout checks"})
}
