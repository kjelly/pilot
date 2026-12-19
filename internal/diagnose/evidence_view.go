package diagnose

import (
	"encoding/json"
	"strings"
)

// EvidenceKind says how a step's output is shown in evidence.
type EvidenceKind string

// The step outputs that are not shown raw.
const (
	// EvidenceDockerInspect: the raw `docker inspect` document holds more than
	// the diagnosis reports (Config.Env above all), so evidence carries the
	// ContainerSection projection instead.
	EvidenceDockerInspect EvidenceKind = "docker-inspect"
	// EvidenceDockerLogs: evidence carries the bounded, redacted lines the
	// diagnosis kept, not whatever Docker printed.
	EvidenceDockerLogs EvidenceKind = "docker-logs"
)

// EvidenceView returns the result of r as it may appear in evidence: the MCP
// response's steps[] and the persisted audit record both build their step
// entries from it (cmd stepEvidenceList and stepAuditList), so a raw docker
// inspect document or an unbounded log is in neither. Every other step is
// returned unchanged. The conclusion of a step is not decided here; the
// parsers are the same ones the diagnosis uses, so the evidence shows exactly
// what the conclusion was drawn from.
func EvidenceView(r StepResult) AdHocResult {
	res := r.Result
	switch r.Step.Evidence {
	case EvidenceDockerInspect:
		trimmed := strings.TrimSpace(res.Stdout)
		if trimmed == "" || trimmed == "[]" {
			return res // a refusal: nothing but what the daemon said
		}
		obs := ParseDockerInspect(r.Step.Subject, res)
		if !obs.Present {
			res.Stdout = "[docker inspect output withheld by pilot: not parsed into a container state]"
			return res
		}
		projection, err := json.Marshal(obs.Section)
		if err != nil {
			res.Stdout = "[docker inspect output withheld by pilot: projection failed]"
			return res
		}
		res.Stdout = string(projection)
	case EvidenceDockerLogs:
		if res.RC != 0 || res.RunErr != nil || res.Unreachable || !res.HasCommandResult() {
			return res // docker's own error text, not container output
		}
		lines, _, _ := mergeLogStreams(res.Stdout, res.Stderr)
		if len(lines) > LogTailLines {
			lines = lines[len(lines)-LogTailLines:]
		}
		res.Stdout, res.Stderr = strings.Join(lines, "\n"), ""
	}
	return res
}
