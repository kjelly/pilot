package cmd

// The tag-coverage mapping of pilot-access-directory.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "pilot-access-directory.md", playbook: "pilot-access-directory-apply.yml",
		exemptRows: map[string]string{
			"AD01": "config KnownFields(true) rejection is loader-logic proven by cmd/pilot-access-directory's own Go test, not a playbook task",
			"AD17": "no local DB/state under /var/lib/pilot-access-directory is a structural absence (no task ever writes there) — nothing to tag",
			"AD27": "stage/prod confirmation is a pre_tasks assert evaluated before any tagged task runs, not itself a tagged task",
			"AD28": "idempotent second-apply changed=0 is a multi-run property recorded in an evidence doc, not a single tagged task — same reasoning as pilot-access-gateway.md's own AG30",
			"AD30": "fresh vm-target topology E2E is a multi-host, multi-run property recorded in an evidence doc, not a single tagged task",
			"AD31": "the Directory recording badge is TestDirectoryResolve_CarriesRecordingOverride and TestDirectoryHostLabel_RecordingBadge, not a playbook task",
		}})
}
