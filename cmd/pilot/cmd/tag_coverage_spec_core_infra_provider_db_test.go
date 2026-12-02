package cmd

// The tag-coverage mapping of core-infra-provider-db.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "core-infra-provider-db.md", playbook: "keycloak-db-apply.yml",
		prefixes: []string{"db"},
		exemptRows: map[string]string{
			"C4":  "keycloak database is created by the postgres container's POSTGRES_DB env on first boot (the docker_container task, tagged db-C1..db-C3) — no separate mutation task",
			"C5":  "keycloak role is created by POSTGRES_USER on first boot — same task as C4",
			"C6":  "database ownership follows POSTGRES_DB+POSTGRES_USER on first boot — same task as C4",
			"C11": "capacity guard (DB size < 10 GiB) — verify-only",
		}})
}
