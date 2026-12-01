package cmd

// The tag-coverage mapping of freeipa-nfs-server.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "freeipa-nfs-server.md", playbook: "freeipa-nfs-server-apply.yml"})
}
