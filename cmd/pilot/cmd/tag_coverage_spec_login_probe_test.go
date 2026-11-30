package cmd

// The tag-coverage mapping of login-probe.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "login-probe.md", playbook: "login-probe-apply.yml",
		exemptRows: map[string]string{
			"C13": "failure-stage scenario probe (account/auth/transport/stall/stale drills) — verify-only outcome of the login-probe topology drills recorded in docs/evidence/login-probe, not a single tagged task; the host-side probe only confirms every stage series is published",
			"C14": "idempotent-reapply probe — verify-only outcome of the real second-apply changed=0 evidence recorded in the spec, not a single tagged task",
		}})
}
