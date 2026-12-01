package cmd

// The tag-coverage mapping of restic-backup.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "restic-backup.md", playbook: "restic-backup-apply.yml",
		exemptRows: map[string]string{
			"C4": "repository connectivity probe — v1.4 deliberately stopped triggering a synchronous first backup during apply (avoids apply-time lock contention across hosts sharing one repository); satisfied by the timer's own randomized-delay schedule, not an apply task",
			"C5": "at-least-one-snapshot probe — same v1.4 deferred-snapshot design as C4; expected to fail until the timer's next scheduled window, not an apply bug",
			"C6": "restic check integrity probe — verify-only outcome of a snapshot existing (C5), which itself only arrives via the timer's own schedule under the v1.4 deferred-snapshot design",
		}})
}
