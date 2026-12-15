package cmd

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/delivery"
	"github.com/kjelly/pilot/internal/networkcheck"
	"github.com/kjelly/pilot/internal/store"
)

func TestMCPInventoryOverviewAndFleet(t *testing.T) {
	inv := networkcheck.ResolvedInventory{HostVars: map[string]map[string]any{"a": {}, "b": {}, "c": {}}, GroupHosts: map[string][]string{"web": {"b", "a"}, "other": {"b", "c"}}}
	out, err := inventoryOverview(inv, diagnoseMCPToolsOptions{Environment: "prod"}, "web")
	if err != nil || out.Total != 2 || out.UnknownHealth != 2 || out.GroupCounts["other"] != 1 || !slices.Equal(out.Hosts, []string{"a", "b"}) {
		t.Fatalf("%+v %v", out, err)
	}
	if _, err := inventoryOverview(inv, diagnoseMCPToolsOptions{}, "*"); err == nil {
		t.Fatal("wildcard group accepted")
	}
	var calls int
	probe := func(_ context.Context, h string) (diagnoseHostHealthOutput, error) {
		calls++
		if h == "b" {
			return diagnoseHostHealthOutput{}, errors.New("unavailable")
		}
		return diagnoseHostHealthOutput{Verdict: "healthy", diagnoseAuditStatus: diagnoseAuditStatus{EvidenceID: "proof"}}, nil
	}
	for _, bad := range [][]string{nil, {"a", "*"}, {"a", "a"}, make([]string, 9)} {
		if _, err := fleetCheck(t.Context(), inv, bad, probe); err == nil || calls != 0 {
			t.Fatal("invalid batch reached host runner")
		}
	}
	result, err := fleetCheck(t.Context(), inv, []string{"a", "b", "c"}, probe)
	if err != nil || calls != 3 || result.Counts["healthy"] != 2 || result.Counts["unknown"] != 1 || result.Results[2].EvidenceID != "proof" {
		t.Fatalf("%+v %v", result, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result, err = fleetCheck(ctx, inv, out.Hosts, probe)
	if err != nil || calls != 3 || result.Counts["unknown"] != 2 {
		t.Fatal("cancelled probe executed")
	}
}

func TestMCPInventoryOverviewAndFleetWithoutHostVars(t *testing.T) {
	// Synthetic no-vars listing shaped like the native inline-host output.
	inv, err := networkcheck.ParseInventoryList([]byte(`{
		"_meta": {"hostvars": {}},
		"all": {"children": ["ungrouped"]},
		"ungrouped": {"hosts": ["plain-host"]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("overview", func(t *testing.T) {
		for _, group := range []string{"", "all", "ungrouped"} {
			out, err := inventoryOverview(inv, diagnoseMCPToolsOptions{}, group)
			if err != nil || !slices.Equal(out.Hosts, []string{"plain-host"}) || out.Total != 1 || out.UnknownHealth != 1 || out.GroupCounts["all"] != 1 || out.GroupCounts["ungrouped"] != 1 {
				t.Fatalf("group %q: overview=%+v err=%v", group, out, err)
			}
		}
	})
	t.Run("fleet", func(t *testing.T) {
		var probed []string
		probe := func(_ context.Context, host string) (diagnoseHostHealthOutput, error) {
			probed = append(probed, host)
			return diagnoseHostHealthOutput{Verdict: "healthy", diagnoseAuditStatus: diagnoseAuditStatus{EvidenceID: "plain-proof"}}, nil
		}
		for _, host := range []string{"all", "ungrouped", "*", "plain-*", "plain-host,other", "plain-host:other", "missing"} {
			if _, err := fleetCheck(t.Context(), inv, []string{host}, probe); err == nil || len(probed) != 0 {
				t.Fatalf("invalid selector %q reached probe: %v, %v", host, probed, err)
			}
		}
		out, err := fleetCheck(t.Context(), inv, []string{"plain-host"}, probe)
		if err != nil || !slices.Equal(probed, []string{"plain-host"}) || out.Counts["healthy"] != 1 || len(out.Results) != 1 || out.Results[0].EvidenceID != "plain-proof" {
			t.Fatalf("fleet=%+v probed=%v err=%v", out, probed, err)
		}
	})
}

func TestMCPFleetRejectsAmbiguousInventoryNames(t *testing.T) {
	inv := networkcheck.ResolvedInventory{GroupHosts: map[string][]string{
		"all": {"all", "web", "other", "plain-*", "2001:db8::1"},
		"web": {"web", "other"},
	}}
	var probed []string
	probe := func(_ context.Context, host string) (diagnoseHostHealthOutput, error) {
		probed = append(probed, host)
		return diagnoseHostHealthOutput{Verdict: "healthy"}, nil
	}
	for _, host := range []string{"all", "web", "plain-*"} {
		if _, err := fleetCheck(t.Context(), inv, []string{host}, probe); err == nil || len(probed) != 0 {
			t.Fatalf("ambiguous inventory name %q reached probe: %v, %v", host, probed, err)
		}
	}
	if _, err := fleetCheck(t.Context(), inv, []string{"2001:db8::1"}, probe); err != nil || !slices.Equal(probed, []string{"2001:db8::1"}) {
		t.Fatalf("exact IPv6 host rejected: probed=%v err=%v", probed, err)
	}
}

func TestMCPActionsOriginAndDrift(t *testing.T) {
	env := map[string]string{"GITHUB_REPOSITORY": "example/config", "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_SHA": strings.Repeat("a", 40), "PILOT_IMAGE_ID": "sha256:" + strings.Repeat("b", 64), "DEPLOY_MODE": "apply"}
	get := func(k string) string { return env[k] }
	a := actionsOrigin(get)
	if a == nil {
		t.Fatal("valid action rejected")
	}
	env["GITHUB_RUN_ID"] = "unexpected text"
	if actionsOrigin(get) != nil {
		t.Fatal("malformed origin accepted")
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "runs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	w, err := store.StartRun(ctx, db, store.RunStarted{
		RunID: "receipt", Stage: "prod", Hosts: []string{"a"}, Components: []string{"docker"}, Component: "docker",
		Metadata: map[string]any{"github_actions": a, "component_targets": map[string][]string{"docker": {"a"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	const spec = "docs/verification/docker.md"
	root := repoRootForTest(t)
	loader, err := contract.NewLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	plans, err := delivery.PlanVerification(root, catalog, []string{"docker"})
	if err != nil {
		t.Fatal(err)
	}
	var evidence []store.VerifyEvidence
	for _, plan := range plans {
		for _, row := range plan.Rows {
			evidence = append(evidence, store.VerifyEvidence{SpecPath: plan.SpecPath, Host: "a", Attempt: 1, OperationID: "obs-" + row.ID, RowID: row.ID, Command: row.Command, Expected: row.Expected, ProbeStatus: "ok", Verdict: "pass"})
		}
	}
	if len(evidence) < 2 {
		t.Fatal("expected multi-row full verification evidence")
	}
	if err := w.AppendEvidence(ctx, evidence); err != nil {
		t.Fatal(err)
	}
	if err := w.Finish(ctx, store.RunFinished{Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	r, rows, err := db.GetRun("receipt")
	if err != nil {
		t.Fatal(err)
	}
	if p := projectOrigin(r, rows); !p.Known || *p.Actions != *a || p.EvidenceRows != len(evidence) {
		t.Fatalf("lost origin %+v", p)
	}
	opts := diagnoseMCPToolsOptions{WorkspaceDir: root, Environment: "prod", ConfigRevision: a.Revision}
	in := diagnoseComponentInput{Host: "a", Component: "docker"}
	live := diagnoseComponentOutput{Verdict: "healthy", RuntimeConfigured: true, RuntimeRunning: true, VerifySpec: spec}
	check := func(want string) {
		t.Helper()
		if got := runtimeDrift(opts, in, live, r, rows); got.Verdict != want {
			t.Fatalf("want %s got %+v", want, got)
		}
	}
	check("IN_SYNC")
	complete := slices.Clone(rows)
	rows = rows[:1]
	check("UNKNOWN")
	// A count match made of repeated rows is still incomplete coverage.
	rows = make([]store.RunEvidence, len(complete))
	for i := range rows {
		rows[i] = complete[0]
	}
	check("UNKNOWN")
	rows = slices.Clone(complete)
	rows[0].Verdict = "skip"
	check("UNKNOWN")
	rows[0].Verdict = "fail"
	check("UNKNOWN")
	rows[0].Verdict = "pass"
	rows[0].ProbeStatus = "error"
	check("UNKNOWN")
	rows[0].ProbeStatus = "ok"
	check("IN_SYNC")
	workspace := opts.WorkspaceDir
	opts.WorkspaceDir = t.TempDir()
	check("UNKNOWN")
	opts.WorkspaceDir = workspace
	rows[0].SpecPath = "/pilot/" + spec
	check("IN_SYNC")
	rows[0].SpecPath = "/pilot/other/docker.md"
	check("UNKNOWN")
	rows[0].SpecPath = "other/" + spec
	check("UNKNOWN")
	rows[0].SpecPath = "/pilot/prefix-" + spec
	check("UNKNOWN")
	rows[0].SpecPath = "/pilot/docs/verification/docker.md.bak"
	check("UNKNOWN")
	rows[0].SpecPath = spec
	targets := r.Metadata["component_targets"]
	delete(r.Metadata, "component_targets")
	check("UNKNOWN")
	r.Metadata["component_targets"] = targets
	live.RuntimeRunning = false
	live.Verdict = "degraded"
	check("DRIFTED")
	live.Verdict = "insufficient_evidence"
	check("UNKNOWN")
	live.Verdict = "healthy"
	live.RuntimeRunning = true
	opts.Environment = "staging"
	check("UNKNOWN")
	opts.Environment = "prod"
	opts.ConfigRevision = strings.Repeat("c", 40)
	check("UNKNOWN")
	opts.ConfigRevision = a.Revision
	r.Outcome = "failed"
	check("DEPLOY_FAILED")
	r.Outcome = "success"
	rows[0].Host = "other"
	check("UNKNOWN")
	rows[0].Host = "a"
	a.Mode = "preview"
	r.Metadata["github_actions"] = a
	check("UNKNOWN")
	r.Metadata = nil
	check("UNKNOWN")
}
