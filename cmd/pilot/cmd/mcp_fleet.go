package cmd

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/kjelly/pilot/internal/diagnose"
	"github.com/kjelly/pilot/internal/networkcheck"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type overviewInput struct {
	Group string `json:"group,omitempty" jsonschema:"optional exact inventory group"`
}
type overviewOutput struct {
	Environment   string         `json:"environment,omitempty"`
	Revision      string         `json:"config_revision,omitempty"`
	ObservedAt    string         `json:"observed_at"`
	Hosts         []string       `json:"hosts"`
	GroupCounts   map[string]int `json:"group_counts"`
	Total         int            `json:"total"`
	UnknownHealth int            `json:"unknown_health"`
}

func inventoryOverview(inv networkcheck.ResolvedInventory, opts diagnoseMCPToolsOptions, group string) (overviewOutput, error) {
	hosts := slices.Sorted(maps.Keys(inv.HostVars))
	if group != "" {
		members, ok := inv.GroupHosts[group]
		if !ok {
			return overviewOutput{}, fmt.Errorf("unknown inventory group")
		}
		hosts = slices.Clone(members)
		slices.Sort(hosts)
		hosts = slices.Compact(hosts)
	}
	scope := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		scope[h] = true
	}
	out := overviewOutput{Environment: opts.Environment, Revision: opts.ConfigRevision, ObservedAt: time.Now().UTC().Format(time.RFC3339), Hosts: hosts, Total: len(hosts), UnknownHealth: len(hosts), GroupCounts: map[string]int{}}
	for g, members := range inv.GroupHosts {
		for _, h := range members {
			if scope[h] {
				out.GroupCounts[g]++
			}
		}
	}
	return out, nil
}

type fleetInput struct {
	Hosts []string `json:"hosts" jsonschema:"one to eight distinct exact inventory names obtained from pilot_environment_overview"`
}
type fleetRow struct {
	Host       string `json:"host"`
	Verdict    string `json:"verdict"`
	EvidenceID string `json:"evidence_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
}
type fleetOutput struct {
	Environment string         `json:"environment,omitempty"`
	ObservedAt  string         `json:"observed_at"`
	Results     []fleetRow     `json:"results"`
	Counts      map[string]int `json:"counts"`
}

func fleetCheck(ctx context.Context, inv networkcheck.ResolvedInventory, hosts []string, probe func(context.Context, string) (diagnoseHostHealthOutput, error)) (fleetOutput, error) {
	if len(hosts) == 0 || len(hosts) > 8 {
		return fleetOutput{}, fmt.Errorf("expected 1 to 8 hosts")
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		if h == "" || seen[h] || diagnose.ValidateHost(inv, h) != nil {
			return fleetOutput{}, fmt.Errorf("expected distinct exact inventory hosts")
		}
		seen[h] = true
	}
	out := fleetOutput{ObservedAt: time.Now().UTC().Format(time.RFC3339), Counts: map[string]int{}}
	// Serialize host probes: the per-host runner already issues several Ansible calls.
	for _, h := range hosts {
		row := fleetRow{Host: h, Verdict: "unknown"}
		if ctx.Err() != nil {
			row.Reason = "budget_exhausted"
		} else {
			health, err := probe(ctx, h)
			row.EvidenceID = health.EvidenceID
			switch {
			case ctx.Err() != nil:
				row.Reason = "budget_exhausted"
			case err != nil:
				row.Reason = "probe_failed"
			case slices.Contains([]string{"healthy", "degraded", "unreachable"}, health.Verdict):
				row.Verdict = health.Verdict
			default:
				row.Reason = "insufficient_evidence"
			}
		}
		out.Counts[row.Verdict]++
		out.Results = append(out.Results, row)
	}
	return out, nil
}

func registerFleetTools(server *mcp.Server, opts diagnoseMCPToolsOptions) {
	addRecoveredTool(server, &mcp.Tool{Name: "pilot_environment_overview", Description: "Inventory hosts and group counts in this workspace. No live probes. Health is unknown until checked with pilot_diagnose_fleet_health."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in overviewInput) (*mcp.CallToolResult, overviewOutput, error) {
			ctx = withDeployAnsibleRuntime(ctx, scopedDiagnoseAnsibleRuntime(opts.AnsibleRuntime))
			inv, err := resolveDiagnoseInventoryReadOnly(ctx, opts)
			if err != nil {
				return nil, overviewOutput{}, err
			}
			out, err := inventoryOverview(inv, opts, in.Group)
			return nil, out, err
		})
	addRecoveredTool(server, &mcp.Tool{Name: "pilot_diagnose_fleet_health", Description: "Check up to eight exact inventory hosts sequentially within 90 seconds. Returns per-host verdict and evidence ID, preserving partial results."},
		func(ctx context.Context, req *mcp.CallToolRequest, in fleetInput) (*mcp.CallToolResult, fleetOutput, error) {
			ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			ctx = withDeployAnsibleRuntime(ctx, scopedDiagnoseAnsibleRuntime(opts.AnsibleRuntime))
			inv, err := resolveDiagnoseInventoryReadOnly(ctx, opts)
			if err != nil {
				return nil, fleetOutput{}, err
			}
			local := opts
			local.resolvedInventory = &inv
			handler := diagnoseHostHealthHandler(local)
			out, err := fleetCheck(ctx, inv, in.Hosts, func(ctx context.Context, h string) (diagnoseHostHealthOutput, error) {
				res, health, err := handler(ctx, req, diagnoseHostHealthInput{Host: h})
				if res != nil && res.IsError {
					return health, fmt.Errorf("host probe failed")
				}
				return health, err
			})
			out.Environment = opts.Environment
			return nil, out, err
		})
}
