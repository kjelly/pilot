package cmd

// The tag-coverage mapping of freeipa-server-replica.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "freeipa-server-replica.md", playbook: "freeipa-server-replica-apply.yml",
		noRowTags: "two-stage promote playbook: stage tags R1 (client install) / R2 (replica promote) / R3 (Day-2 DNS reconciliation); the spec's own §7 table documents the row→stage mapping",
		stageTags: map[string]string{
			"R1": "stage 1: hostname/hosts pin + ipa-client-install",
			"R2": "stage 2: ipa-replica-install + service bring-up",
			"R3": "stage 3: Day-2 DNS role reconciliation (spec §10.1) on an already-promoted replica",
		}})
}
