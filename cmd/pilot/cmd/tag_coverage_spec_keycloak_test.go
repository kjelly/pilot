package cmd

// The tag-coverage mapping of keycloak.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "keycloak.md", playbook: "keycloak-apply.yml", prefixes: []string{"keycloak"}})
}
