package cmd

// The tag-coverage mapping of docker.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "docker.md", playbook: "docker-apply.yml", prefixes: []string{"docker"},
		exemptRows: map[string]string{
			"C3": "docker --version probe — side effect of the engine install (docker-C1)",
			"C5": "hello-world pull+run probe — verify-only whole-chain check",
			"C6": "default networks (bridge/host/none) are created by the engine itself (docker-C1)",
			"C7": "compose v2 plugin version probe — installed by the same package set (docker-C1)",
			"C8": "cgroup driver probe — property of the engine install (docker-C1)",
		}})
}
