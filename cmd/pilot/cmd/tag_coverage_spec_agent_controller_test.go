package cmd

// The tag-coverage mapping of agent-controller.md (see specTagMap in tag_coverage_test.go).
func init() {
	registerSpecTag(specTagMapping{spec: "agent-controller.md", playbook: "agent-controller-apply.yml",
		prefixes: []string{"agent-controller"},
		exemptRows: map[string]string{
			"C3":  "HMAC signature verification is a Go-code-level guarantee (internal/agentcontroller/http.go's verifySignature) — no apply task implements the auth check itself, only provisions the shared secret",
			"C7":  "replay/escalation dedup SCENARIO evidence comes from the disposable-lane topology test, not a single already-applied host — this row is verifyOnly",
			"C8":  "the observe-only MCP capability boundary is proven by pilot's own MCP test suite plus the disposable-lane evidence — this row is verifyOnly",
			"C9":  "valid-diagnosis-persists SCENARIO evidence requires submitting a signed webhook and inspecting the resulting row — this row is verifyOnly",
			"C10": "malformed-output-never-persists is a Go-code-level guarantee (internal/agentcontroller/model.go's DiagnosisResult.Validate, queue.go's dispatchOne) — no apply task implements it",
			"C11": "restart-preserves-state SCENARIO evidence comes from the disposable-lane topology test — this row is verifyOnly",
			"C13": "idempotent-reapply changed=0 is proven by `pilot vm-target test`'s own apply-twice comparison — this row is verifyOnly",
		}})
}
