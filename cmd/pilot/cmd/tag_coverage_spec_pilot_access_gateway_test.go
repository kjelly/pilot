package cmd

// The tag-coverage mapping of pilot-access-gateway.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "pilot-access-gateway.md", playbook: "pilot-access-gateway-apply.yml",
		exemptRows: map[string]string{
			"AG19": "no local DB/state under /var/lib/pilot is a structural absence (no task ever writes there) — nothing to tag",
			"AG30": "idempotent second-apply changed=0 is a multi-run property recorded in the Phase 7 evidence doc, not a single tagged task — same reasoning as freeipa-dns.md's own C12",
			"AG83": "recording precedence is the pure resolver's TestResolveRecordingMode, not a playbook task",
			"AG84": "unknown/invalid/reserved host policy denial is TestConnectAuthorize_RecordingPolicyDenies, not a playbook task",
			"AG85": "terminal mode without a session store is TestConnectAuthorize_TerminalWithoutStoreDenied, not a playbook task",
			"AG86": "metadata responses carrying no store coordinates or token is TestConnectAuthorize_MetadataCarriesNoIngestCredential, not a playbook task",
			"AG87": "ingest token claims binding and per-mint jti is TestConnectAuthorize_MintsBoundIngestToken, not a playbook task",
			"AG88": "fresh host policy on every authorize is TestConnectAuthorize_FreshPolicyEachRequest, not a playbook task",
			"AG89": "the interactive Portal taking the recorded path is TestConnectToHost_TerminalModeUsesRecordedPath, not a playbook task",
			"AG90": "no ssh before a successful session-store start is TestPortalTargetSession_StoreStartFailureNoSSH, not a playbook task",
			"AG91": "no local recording file is TestPortalTargetSession_NoLocalRecordingFile, not a playbook task",
			"AG92": "an idle healthy fail_closed session surviving is TestRecorderFailClosedIdleSessionSurvives, not a playbook task",
			"AG93": "the pre-connect recording notice is TestPortalTargetSession_RecordingNotice, not a playbook task",
			"AG95": "per-host userclass-unreadable denial (Phase 0 branch R) is TestConnectAuthorize_UserClassUnreadableDenies, not a playbook task",
			"AG96": "the recording show report is TestAccessRecordingShow_*, a read-only CLI, not a playbook task",
		}})
}
