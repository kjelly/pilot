package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dcgmLikeDiagnostics() (Diagnostics, []Endpoint, []Spec, []GroupVar) {
	return Diagnostics{
			Runtime:     DiagnosticsRuntime{Kind: "docker", Name: "pilot-dcgm-exporter"},
			Logs:        DiagnosticsLogs{Source: "docker", Lookback: "30m"},
			Listen:      DiagnosticsListen{Endpoint: "metrics", PortVar: "dcgm_exporter_port"},
			Accelerator: DiagnosticsAccelerator{Kind: "nvidia"},
			VerifySpec:  "docs/verification/dcgm-exporter.md",
		},
		[]Endpoint{{Name: "metrics", Scheme: "http", Port: 9400}},
		[]Spec{{Path: "docs/verification/dcgm-exporter.md"}},
		[]GroupVar{{Name: "dcgm_exporter_port", Type: "integer", Default: 9400}}
}

func TestValidateDiagnostics_NewFields(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(d *Diagnostics, e *[]Endpoint, g *[]GroupVar)
		wantErr string // "" = valid
	}{
		{"the dcgm block is valid", func(*Diagnostics, *[]Endpoint, *[]GroupVar) {}, ""},
		{"no listen and no accelerator is valid", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) {
			d.Listen, d.Accelerator = DiagnosticsListen{}, DiagnosticsAccelerator{}
		}, ""},

		{"listen without a portVar", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Listen.PortVar = "" }, "needs both endpoint and portVar"},
		{"listen without an endpoint", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Listen.Endpoint = "" }, "needs both endpoint and portVar"},
		{"listen endpoint that does not exist", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Listen.Endpoint = "nope" }, "does not match any endpoints[].name"},
		{"listen endpoint without a port", func(_ *Diagnostics, e *[]Endpoint, _ *[]GroupVar) { (*e)[0].Port = 0 }, "not a network endpoint with a port"},
		{"portVar that is not declared", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Listen.PortVar = "other_port" }, "not a declared groupVars name"},
		{"portVar that is not an integer", func(_ *Diagnostics, _ *[]Endpoint, g *[]GroupVar) { (*g)[0].Type = "string" }, "must be an integer groupVar"},
		{"portVar default that is not the endpoint port", func(_ *Diagnostics, _ *[]Endpoint, g *[]GroupVar) { (*g)[0].Default = 9401 }, "must equal endpoint"},
		{"portVar without a default", func(_ *Diagnostics, _ *[]Endpoint, g *[]GroupVar) { (*g)[0].Default = nil }, "must equal endpoint"},
		{"portVar default as a decimal string is the same integer", func(_ *Diagnostics, _ *[]Endpoint, g *[]GroupVar) { (*g)[0].Default = "9400" }, ""},
		{"portVar default as a whole float is the same integer", func(_ *Diagnostics, _ *[]Endpoint, g *[]GroupVar) { (*g)[0].Default = float64(9400) }, ""},

		{"accelerator kind that is not known", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Accelerator.Kind = "amd" }, "diagnostics.accelerator.kind must be one of"},

		{"lookback that is not a duration", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Logs.Lookback = "half an hour" }, "is not a Go duration"},
		{"lookback of zero", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Logs.Lookback = "0s" }, "must be longer than 0"},
		{"negative lookback", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Logs.Lookback = "-5m" }, "must be longer than 0"},
		{"lookback over a day", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Logs.Lookback = "25h" }, "at most 24h0m0s"},
		{"lookback of exactly a day", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Logs.Lookback = "24h" }, ""},
		{"lookback without a source", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Logs.Source = "" }, "needs diagnostics.logs.source"},
		{"logs source that is not known", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Logs.Source = "file" }, "must be docker or systemd"},

		{"docker name with a space", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Runtime.Name = "pilot dcgm" }, "must match"},
		{"docker name with a shell metacharacter", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Runtime.Name = "pilot;reboot" }, "must match"},
		{"docker name that starts like an option", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Runtime.Name = "--help" }, "must match"},
		{"docker name with a slash", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Runtime.Name = "../x" }, "must match"},
		{"docker name with a Jinja delimiter", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Runtime.Name = "{{x}}" }, "must match"},
		{"docker name with dots and underscores is valid", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) { d.Runtime.Name = "pilot_dcgm.exporter-1" }, ""},
		{"a systemd unit name is not held to the docker rule", func(d *Diagnostics, _ *[]Endpoint, _ *[]GroupVar) {
			d.Runtime = DiagnosticsRuntime{Kind: "systemd", Name: "docker.service"}
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, e, s, g := dcgmLikeDiagnostics()
			tc.mutate(&d, &e, &g)
			err := validateDiagnostics(d, e, s, g)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("valid block rejected: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

// A diagnostics block that names logs, readiness or a verify spec but no
// runtime used to be skipped by the linter and refused by the handler while
// the coverage count counted it. They now share Configured, and the linter
// asks for the runtime.
func TestDiagnosticsConfigured(t *testing.T) {
	for name, tc := range map[string]struct {
		d    Diagnostics
		want bool
	}{
		"empty":            {Diagnostics{}, false},
		"runtime":          {Diagnostics{Runtime: DiagnosticsRuntime{Kind: "docker", Name: "x"}}, true},
		"runtime none":     {Diagnostics{Runtime: DiagnosticsRuntime{Kind: "none"}}, true},
		"readiness only":   {Diagnostics{Readiness: DiagnosticsReadiness{Endpoint: "api"}}, true},
		"logs only":        {Diagnostics{Logs: DiagnosticsLogs{Source: "docker"}}, true},
		"listen endpoint":  {Diagnostics{Listen: DiagnosticsListen{Endpoint: "metrics"}}, true},
		"listen port var":  {Diagnostics{Listen: DiagnosticsListen{PortVar: "p"}}, true},
		"accelerator only": {Diagnostics{Accelerator: DiagnosticsAccelerator{Kind: "nvidia"}}, true},
		"verifySpec only":  {Diagnostics{VerifySpec: "docs/verification/x.md"}, true},
		"artifacts only":   {Diagnostics{Artifacts: []DiagnosticArtifact{{Path: "/etc/x"}}}, true},
		"lookback alone":   {Diagnostics{Logs: DiagnosticsLogs{Lookback: "30m"}}, false},
	} {
		if got := tc.d.Configured(); got != tc.want {
			t.Errorf("%s: Configured() = %v, want %v", name, got, tc.want)
		}
	}
	for name, d := range map[string]Diagnostics{
		"listen without a runtime":      {Listen: DiagnosticsListen{Endpoint: "metrics", PortVar: "p"}},
		"accelerator without a runtime": {Accelerator: DiagnosticsAccelerator{Kind: "nvidia"}},
		"verifySpec without a runtime":  {VerifySpec: "docs/verification/x.md"},
	} {
		err := validateDiagnostics(d, []Endpoint{{Name: "metrics", Port: 1}}, []Spec{{Path: "docs/verification/x.md"}}, []GroupVar{{Name: "p", Type: "integer", Default: 1}})
		if err == nil || !strings.Contains(err.Error(), "diagnostics.runtime.kind must be") {
			t.Errorf("%s: error = %v, want the runtime requirement", name, err)
		}
	}
}

// The diagnostics block carries no command: an unknown key (a smuggled
// `command`) is rejected by the strict decoder, for the new blocks too.
func TestLoaderRejectsAnUnknownKeyInTheNewDiagnosticsBlocks(t *testing.T) {
	t.Parallel()
	fixture, err := os.ReadFile(filepath.Join(contractRepoRoot(t), "internal", "contract", "testdata", "review-fixtures", "docker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fixture), "verifySpec:") {
		t.Fatal("the review fixture has no diagnostics.verifySpec to anchor the mutation on")
	}
	for name, extra := range map[string]string{
		"accelerator.command": "\n  accelerator: {kind: nvidia, command: \"rm -rf /\"}",
		"listen.command":      "\n  listen: {endpoint: metrics, portVar: p, command: \"id\"}",
		"logs.command":        "\n  logs: {source: docker, command: \"id\"}",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			mutated := strings.Replace(string(fixture), "  verifySpec:", extra[1:]+"\n  verifySpec:", 1)
			if err := os.WriteFile(filepath.Join(root, "docker.yaml"), []byte(mutated), 0o600); err != nil {
				t.Fatal(err)
			}
			loader, err := NewLoader(root)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := loader.LoadFile("docker.yaml"); err == nil || !strings.Contains(err.Error(), "field command not found") {
				t.Fatalf("LoadFile error = %v, want an unknown-field rejection", err)
			}
		})
	}
}
