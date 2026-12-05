package cmd

// The tag-coverage mapping of restic-maintenance.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "restic-maintenance.md", playbook: "restic-maintenance-apply.yml",
		exemptRows: map[string]string{
			"C9":  "dry-run probe of the maintenance script against the real repository — external-behavior check of the credentials, the --host names and the command syntax, not the outcome of any single apply task",
			"C10": "the restic-backup env file exists — guaranteed by the apply pre_tasks assert (and by the restic-backup apply that precedes this one), not by a tagged task",
		}})
}
