package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/delivery"
	"github.com/kjelly/pilot/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// These are operator-supplied provenance hints, never authorization or attestation.
type actionOrigin struct {
	Repository string `json:"repository"`
	RunID      string `json:"run_id"`
	Attempt    string `json:"attempt"`
	Revision   string `json:"config_revision"`
	ImageID    string `json:"image_id"`
	Mode       string `json:"mode"`
}

var (
	actionRepo     = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_-]{0,38}/[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,99}$`)
	actionID       = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	actionRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)
	actionImage    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func (a *actionOrigin) valid() bool {
	return actionRepo.MatchString(a.Repository) && actionID.MatchString(a.RunID) && actionID.MatchString(a.Attempt) && actionRevision.MatchString(a.Revision) && actionImage.MatchString(a.ImageID) && (a.Mode == "apply" || a.Mode == "preview")
}

func actionsOrigin(get func(string) string) *actionOrigin {
	a := &actionOrigin{Repository: get("GITHUB_REPOSITORY"), RunID: get("GITHUB_RUN_ID"), Attempt: get("GITHUB_RUN_ATTEMPT"), Revision: get("GITHUB_SHA"), ImageID: get("PILOT_IMAGE_ID"), Mode: get("DEPLOY_MODE")}
	if !a.valid() {
		return nil
	}
	return a
}

func storedOrigin(run store.DeliveryRun) *actionOrigin {
	b, err := json.Marshal(run.Metadata["github_actions"])
	var a actionOrigin
	if err != nil || json.Unmarshal(b, &a) != nil || !a.valid() {
		return nil
	}
	return &a
}

type runOriginOutput struct {
	PilotRun         string              `json:"pilot_run_id"`
	Stage            string              `json:"stage"`
	Outcome          string              `json:"outcome"`
	Finished         string              `json:"finished_at,omitempty"`
	Hosts            []string            `json:"hosts"`
	Components       []string            `json:"components"`
	Actions          *actionOrigin       `json:"actions,omitempty"`
	Known            bool                `json:"provenance_known"`
	EvidenceRows     int                 `json:"evidence_rows"`
	ComponentTargets map[string][]string `json:"component_targets,omitempty"`
}

type driftOutput struct {
	Scope      string           `json:"scope"`
	Verdict    string           `json:"verdict"`
	Reason     string           `json:"reason"`
	Revision   string           `json:"workspace_revision,omitempty"`
	Baseline   *runOriginOutput `json:"delivery,omitempty"`
	Runtime    string           `json:"runtime,omitempty"`
	EvidenceID string           `json:"evidence_id,omitempty"`
	ObservedAt string           `json:"observed_at"`
}

func projectOrigin(run store.DeliveryRun, rows []store.RunEvidence) runOriginOutput {
	a := storedOrigin(run)
	var targets map[string][]string
	if b, err := json.Marshal(run.Metadata["component_targets"]); err == nil {
		if json.Unmarshal(b, &targets) != nil {
			targets = nil
		}
	}
	return runOriginOutput{
		PilotRun: run.RunID, Stage: run.Stage, Outcome: run.Outcome, Finished: run.FinishedAt,
		Hosts: run.Hosts, Components: run.Components, ComponentTargets: targets,
		Actions: a, Known: a != nil, EvidenceRows: len(rows),
	}
}

// The comparison covers runtime availability only. A revision difference alone
// cannot identify which component changed or whether the checkout is newer.
func runtimeDrift(opts diagnoseMCPToolsOptions, in diagnoseComponentInput, live diagnoseComponentOutput, run store.DeliveryRun, rows []store.RunEvidence) driftOutput {
	out := driftOutput{Scope: "component_runtime", Verdict: "UNKNOWN", Reason: "missing_baseline", Revision: opts.ConfigRevision, Runtime: live.Verdict, EvidenceID: live.EvidenceID, ObservedAt: time.Now().UTC().Format(time.RFC3339)}
	if opts.Environment == "" || run.Stage != opts.Environment || !slices.Contains(run.Hosts, in.Host) || !slices.Contains(run.Components, in.Component) {
		return out
	}
	p := projectOrigin(run, rows)
	out.Baseline = &p
	if !p.Known || p.Actions.Mode != "apply" || run.FinishedAt == "" || !slices.Contains(p.ComponentTargets[in.Component], in.Host) {
		return out
	}
	if run.Outcome == "failed" || run.Outcome == "rollback_failed" {
		out.Verdict = "DEPLOY_FAILED"
		out.Reason = "run_failed"
		return out
	}
	if run.Outcome != "success" || live.VerifySpec == "" {
		return out
	}
	if !completeRuntimeBaseline(opts, in, live.VerifySpec, rows) {
		out.Reason = "incomplete_verification"
		return out
	}
	if opts.ConfigRevision == "" {
		return out
	}
	if opts.ConfigRevision != p.Actions.Revision {
		out.Reason = "config_revision_differs"
		return out
	}
	if !live.RuntimeConfigured || (live.Verdict != "healthy" && live.Verdict != "degraded") {
		out.Reason = "missing_live_evidence"
		return out
	}
	if !live.RuntimeRunning {
		out.Verdict = "DRIFTED"
		out.Reason = "runtime_not_running"
	} else {
		out.Verdict = "IN_SYNC"
		out.Reason = "runtime_running"
	}
	return out
}

// Tag-scoped verification can succeed without checking runtime availability.
// Require the full canonical component/spec row set for this host before using
// that deployment as a baseline, even when the live runtime is stopped.
func completeRuntimeBaseline(opts diagnoseMCPToolsOptions, in diagnoseComponentInput, verifySpec string, rows []store.RunEvidence) bool {
	root := diagnoseWorkspaceRoot(opts)
	loader, err := contract.NewLoader(root)
	if err != nil {
		return false
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		return false
	}
	plans, err := delivery.PlanVerification(root, catalog, []string{in.Component})
	if err != nil {
		return false
	}
	pending := make(map[string]bool)
	for _, plan := range plans {
		if filepath.Clean(plan.SpecPath) == verifySpec {
			for _, row := range plan.Rows {
				pending[row.ID] = true
			}
		}
	}
	if len(pending) == 0 {
		return false
	}
	for _, row := range rows {
		// Auto-verify stores the path relative to the deployment checkout or
		// prefixed with its absolute root. Match the complete contract path.
		spec := filepath.Clean(row.SpecPath)
		if row.Host != in.Host || (spec != verifySpec && (!filepath.IsAbs(spec) || !strings.HasSuffix(spec, "/"+verifySpec))) {
			continue
		}
		if row.Verdict != "pass" || row.ProbeStatus != "ok" {
			return false
		}
		delete(pending, row.RowID)
	}
	return len(pending) == 0
}

func registerDeliveryInsights(server *mcp.Server, opts diagnoseMCPToolsOptions) {
	addRecoveredTool(server, &mcp.Tool{Name: "pilot_delivery_provenance", Description: "Look up the deployment stage, scope, recorded GitHub Actions run and evidence count by Pilot run ID. Older runs can lack origin metadata."},
		func(_ context.Context, _ *mcp.CallToolRequest, in deliveryRunGetInput) (*mcp.CallToolResult, runOriginOutput, error) {
			if in.RunID == "" {
				return nil, runOriginOutput{}, fmt.Errorf("run_id required")
			}
			st, err := openSpecStore()
			if err != nil {
				return nil, runOriginOutput{}, err
			}
			defer st.Close()
			run, rows, err := st.GetRun(in.RunID)
			if err != nil || (opts.Environment != "" && run.Stage != opts.Environment) {
				return nil, runOriginOutput{}, fmt.Errorf("run unavailable in this environment")
			}
			return nil, projectOrigin(run, rows), nil
		})
	addRecoveredTool(server, &mcp.Tool{Name: "pilot_diagnose_drift", Description: "Compare component runtime availability to the latest scoped verified deployment and workspace revision. Does not assert file-level configuration equality."},
		func(ctx context.Context, req *mcp.CallToolRequest, in diagnoseComponentInput) (*mcp.CallToolResult, driftOutput, error) {
			ctx = withDeployAnsibleRuntime(ctx, scopedDiagnoseAnsibleRuntime(opts.AnsibleRuntime))
			inv, err := resolveDiagnoseInventoryReadOnly(ctx, opts)
			if err != nil {
				return nil, driftOutput{}, err
			}
			loader, err := contract.NewLoader(diagnoseWorkspaceRoot(opts))
			if err != nil {
				return nil, driftOutput{}, err
			}
			catalog, err := loader.LoadDefaultCatalog()
			if err != nil {
				return nil, driftOutput{}, err
			}
			comp, ok := catalog.Component(in.Component)
			if !ok || (comp.Role != "all" && !slices.Contains(inv.GroupHosts[comp.Role], in.Host)) {
				return toolErrorResult(mcpToolError{Code: mcpErrInvalidParam, Message: "expected an assigned component on one inventory host"}), driftOutput{}, nil
			}
			local := opts
			local.resolvedInventory = &inv
			res, live, err := diagnoseComponentHandler(local)(ctx, req, in)
			if err != nil || res != nil && res.IsError {
				return res, driftOutput{}, err
			}
			st, err := openSpecStore()
			if err != nil {
				return nil, driftOutput{}, err
			}
			defer st.Close()
			runs, err := st.ListRuns(store.RunFilter{Host: in.Host, Component: in.Component, Limit: 50})
			if err != nil {
				return nil, driftOutput{}, err
			}
			var run store.DeliveryRun
			var rows []store.RunEvidence
			for _, candidate := range runs {
				if candidate.Stage != opts.Environment {
					continue
				}
				if a := storedOrigin(candidate); a != nil && a.Mode == "preview" {
					continue
				}
				run, rows, err = st.GetRun(candidate.RunID)
				if err != nil {
					return nil, driftOutput{}, err
				}
				break
			}
			return nil, runtimeDrift(opts, in, live, run, rows), nil
		})
}
