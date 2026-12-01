package cmd

// The tag-coverage mapping of freeipa-nfs-client.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "freeipa-nfs-client.md", playbook: "freeipa-nfs-client-apply.yml",
		exemptRows: map[string]string{
			"C6": "verify-only invariant proving the client playbook never writes NFS mounts to /etc/fstab",
		}})
}
