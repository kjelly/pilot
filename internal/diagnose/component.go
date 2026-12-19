package diagnose

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/networkcheck"
)

// DependencyEndpointCheck is one TCP-reachability probe for a
// providerEndpoint dependency the caller has already resolved from the
// target host's OWN configured hostvar (e.g. alertmanager_target_host) —
// never a caller-supplied host/port (Agent Monitoring Phase 2 §2: "no
// composite accepts... arbitrary host:port").
type DependencyEndpointCheck struct {
	Component string
	Host      string
	Port      int
}

// ComponentSpec is everything one pilot_diagnose_component run needs to know,
// resolved from the component's contracts/*.yaml `diagnostics` block and the
// target host's own inventory values. Nothing in it comes from the MCP
// caller, and nothing in a Step is built from anything else: that is what
// keeps every command a fixed, read-only literal with a few validated
// values (a container name the contract linter restricted, an integer port).
type ComponentSpec struct {
	RuntimeKind  string // docker | systemd | none | ""
	RuntimeName  string
	ReadinessURL string
	LogsSource   string // docker | systemd | ""
	LogsLookback time.Duration
	// Listen is nil unless the contract declares diagnostics.listen.
	Listen *ListenSpec
	// Accelerator is "" unless the contract declares diagnostics.accelerator.
	Accelerator string
	// StepTimeout is the per-step budget the caller runs the steps with; the
	// inner time limit of a step that can hang is derived from it.
	StepTimeout time.Duration
}

// NewComponentSpec resolves comp's diagnostics for one host. hostVars is that
// host's resolved inventory variables (resolved.HostVars[host]).
func NewComponentSpec(comp contract.Contract, hostVars map[string]any, stepTimeout time.Duration) ComponentSpec {
	d := comp.Diagnostics
	spec := ComponentSpec{
		RuntimeKind: d.Runtime.Kind, RuntimeName: d.Runtime.Name,
		LogsSource: d.Logs.Source, Accelerator: d.Accelerator.Kind, StepTimeout: stepTimeout,
	}
	if d.Logs.Lookback != "" {
		if lookback, err := time.ParseDuration(d.Logs.Lookback); err == nil && lookback > 0 {
			spec.LogsLookback = lookback
		}
	}
	if d.Readiness.Endpoint != "" {
		for _, e := range comp.Endpoints {
			if e.Name == d.Readiness.Endpoint {
				spec.ReadinessURL = fmt.Sprintf("%s://127.0.0.1:%d%s", e.Scheme, e.Port, d.Readiness.Path)
			}
		}
	}
	if d.Listen.Endpoint != "" {
		listen := ResolveListenPort(comp, hostVars)
		spec.Listen = &listen
	}
	return spec
}

// logLookback is the log window: the contract's, or DefaultLogLookback.
func (s ComponentSpec) logLookback() time.Duration {
	if s.LogsLookback > 0 {
		return s.LogsLookback
	}
	return DefaultLogLookback
}

// jinjaDelimiters are the three openers of Jinja syntax. Ansible templates an
// ad-hoc `-a` string before it runs, so a command that holds one is evaluated
// instead of run (or fails to finalize); no Step command may contain one
// (TestNoDiagnoseStepCommandHoldsAJinjaDelimiter).
var jinjaDelimiters = []string{"{{", "{%", "{#"}

func containsJinja(s string) bool {
	for _, d := range jinjaDelimiters {
		if strings.Contains(s, d) {
			return true
		}
	}
	return false
}

// ComponentSteps returns the fixed, read-only ad-hoc commands of the first
// phase of pilot_diagnose_component (Agent Monitoring Phase 2 §4), built
// entirely from a component's own contracts/*.yaml `diagnostics` block plus
// its resolved dependency bindings and the host's own inventory values —
// there is no `command:`/`shell:` field anywhere in that source data, so this
// function can never be handed an arbitrary command to run.
//
// The docker log read is a second phase (ComponentLogsStep): its window
// depends on what the first phase found. RunComponentSteps runs both.
func ComponentSteps(spec ComponentSpec, dependencyChecks []DependencyEndpointCheck) []Step {
	var steps []Step
	if rs := RuntimeStateStep(spec.RuntimeKind, spec.RuntimeName); rs != nil {
		steps = append(steps, *rs)
	}

	if spec.ReadinessURL != "" {
		steps = append(steps, Step{ID: "readiness", Description: "readiness endpoint status", Module: "command",
			Command: curlQueryCommand(spec.ReadinessURL, nil)})
	}

	if spec.LogsSource == "systemd" {
		steps = append(steps, Step{ID: "recent-errors", Description: "bounded recent journal tail", Module: "command",
			Command: fmt.Sprintf("journalctl -u %s --no-pager -n 30", spec.RuntimeName)})
	}

	for i, dep := range dependencyChecks {
		steps = append(steps, Step{
			ID:          fmt.Sprintf("dependency-%d", i),
			Description: fmt.Sprintf("TCP reachability to dependency %s (%s:%d)", dep.Component, dep.Host, dep.Port),
			Module:      "shell",
			// exec 3<>/dev/tcp/... (open, don't read) rather than
			// `cat < /dev/tcp/...` — a plain read blocks waiting for the
			// SERVER to send data first, which no HTTP-like server ever
			// does before it sees a request; that produced a false
			// "unreachable" on every real HTTP endpoint (confirmed
			// against a live container 2026-09-01), timing out instead
			// of confirming the TCP handshake it actually needs to check.
			Command: fmt.Sprintf("timeout 2 bash -c 'exec 3<>/dev/tcp/%s/%d' 2>/dev/null && echo reachable || echo unreachable", dep.Host, dep.Port),
		})
	}

	steps = append(steps, AcceleratorSteps(spec.Accelerator, spec.StepTimeout)...)
	if spec.Listen != nil && spec.Listen.Port > 0 {
		steps = append(steps, ListenStep(spec.Listen.Port))
	}
	return steps
}

// RunComponentSteps runs both phases of a component diagnosis against host,
// each step as its own ad-hoc call, and returns every result in order.
func RunComponentSteps(ctx context.Context, run AdHocRunner, inventory, host string, spec ComponentSpec, dependencyChecks []DependencyEndpointCheck, perStepTimeout time.Duration) []StepResult {
	spec.StepTimeout = perStepTimeout
	results := RunSteps(ctx, run, inventory, host, ComponentSteps(spec, dependencyChecks), perStepTimeout)
	if step, ok := ComponentLogsStep(spec, results); ok {
		results = append(results, RunSteps(ctx, run, inventory, host, []Step{step}, perStepTimeout)...)
	}
	return results
}

// RuntimeStateStep builds the single "is this runtime up" ad-hoc step
// for a docker/systemd runtime, or nil for any other kind (including
// "none" or unrecognized). Extracted out of ComponentSteps so Agent
// Monitoring Phase 5's dependency preflight (internal/repair) can run
// this SAME check against a DEPENDENCY's own runtime — e.g. "is the
// same-host docker.service healthy" ahead of a canonical_apply reapply
// — not just a component's own runtime the way pilot_diagnose_component
// uses it. Read its result with ObserveRuntime.
func RuntimeStateStep(runtimeKind, runtimeName string) *Step {
	switch runtimeKind {
	case "docker":
		step := DockerInspectStep(runtimeName)
		return &step
	case "systemd":
		return &Step{ID: "runtime-state", Description: "systemd unit active state", Module: "command",
			Command: fmt.Sprintf("systemctl is-active %s", runtimeName)}
	default:
		return nil
	}
}

// ResolveDependencyChecks resolves component's declared `bindings` on
// host into concrete TCP-reachability checks — extracted from
// `pilot_diagnose_component`'s own inline resolution (originally only in
// cmd/pilot/cmd) so Agent Monitoring Phase 5's dependency preflight
// (internal/repair) can reuse the EXACT SAME resolution instead of a
// second, potentially-drifting copy: for each binding, find the
// provider's own declared endpoint by name, then read the resolved
// value the CURRENT host actually has for that binding's input hostvar
// — never a caller-supplied host/port (same "no arbitrary host:port"
// rule every other diagnostic composite follows). A binding with no
// endpoint match or no resolved hostvar value is silently skipped, not
// an error — an optional/unconfigured dependency is a valid state.
func ResolveDependencyChecks(catalog contract.Catalog, resolved networkcheck.ResolvedInventory, host string, comp contract.Contract) []DependencyEndpointCheck {
	var depChecks []DependencyEndpointCheck
	hostVars := resolved.HostVars[host]
	for _, binding := range comp.Bindings {
		depComp, ok := catalog.Component(binding.From.Component)
		if !ok {
			continue
		}
		var depEndpoint contract.Endpoint
		found := false
		for _, e := range depComp.Endpoints {
			if e.Name == binding.From.Endpoint {
				depEndpoint = e
				found = true
			}
		}
		if !found {
			continue
		}
		hostValue, hasHostValue := hostVars[binding.Input]
		hostStr, isStr := hostValue.(string)
		if !hasHostValue || !isStr || hostStr == "" {
			continue
		}
		depChecks = append(depChecks, DependencyEndpointCheck{Component: binding.From.Component, Host: hostStr, Port: depEndpoint.Port})
	}
	return depChecks
}

// DependencyEndpointResult pairs one DependencyEndpointCheck with its
// observed outcome.
type DependencyEndpointResult struct {
	Component string
	Host      string
	Port      int
	Reachable bool
}

// ComponentOutput is pilot_diagnose_component's synthesized result.
//
// Container, Accelerator, Listen and Logs are the per-part diagnosis: each is
// nil when the contract does not declare that part, and each carries its own
// closed status, so a part that could not be observed is "unknown" while the
// others are reported as they are. The flat Runtime*/Readiness*/RecentErrorLines
// fields are the older summary, derived from the same observations.
type ComponentOutput struct {
	RuntimeConfigured   bool
	RuntimePresent      bool
	RuntimeRunning      bool
	ReadinessConfigured bool
	ReadinessHTTPStatus int
	ReadinessOK         bool
	RecentErrorLines    []string
	DependencyResults   []DependencyEndpointResult
	Container           *ContainerSection
	Accelerator         *AcceleratorSection
	Listen              *ListenSection
	Logs                *LogsSection
	VerifySpec          string
	Verdict             string // healthy | degraded | unreachable | insufficient_evidence
	// Steps are the step results as run. A caller that puts them in evidence
	// goes through EvidenceView so a step's raw output is never shown whole.
	Steps []StepResult
}

// BuildComponentOutput synthesizes ComponentOutput from the results of
// RunComponentSteps (or of ComponentSteps plus ComponentLogsStep run in any
// order: results are matched by step id). A step that could not be run only
// makes its own part unknown; the verdict is "unreachable" only when no step
// reached the host at all.
func BuildComponentOutput(spec ComponentSpec, verifySpec string, dependencyChecks []DependencyEndpointCheck, results []StepResult) ComponentOutput {
	out := ComponentOutput{VerifySpec: verifySpec, Steps: results}

	find := func(id string) (StepResult, bool) {
		for _, r := range results {
			if r.Step.ID == id {
				return r, true
			}
		}
		return StepResult{}, false
	}
	ok := func(r StepResult) bool { return r.Result.HasCommandResult() }

	var container *ContainerObservation
	out.RuntimeConfigured = spec.RuntimeKind == "docker" || spec.RuntimeKind == "systemd"
	runtimeKnown := false
	if out.RuntimeConfigured {
		switch spec.RuntimeKind {
		case "docker":
			obs := ParseDockerInspect(spec.RuntimeName, resultOf(results, "runtime-state"))
			container = &obs
			section := obs.Section
			out.Container = &section
			runtimeKnown = obs.Present || section.Status == StatusAbsent
			out.RuntimePresent = obs.Present
			out.RuntimeRunning = section.Status == StatusOK
		case "systemd":
			if r, found := find("runtime-state"); found && ok(r) {
				if obs := ObserveRuntime("systemd", spec.RuntimeName, r.Result); obs.State != RuntimeUnknown {
					runtimeKnown = true
					out.RuntimePresent = true // a systemd unit always "exists" enough to query is-active
					out.RuntimeRunning = obs.State == RuntimeRunning
				}
			}
		}
	}

	if r, found := find("readiness"); found && ok(r) {
		out.ReadinessConfigured = true
		if _, status, split := SplitHTTPStatus(r.Result.Stdout); split {
			out.ReadinessHTTPStatus = status
			out.ReadinessOK = r.Result.CommandSucceeded() && status >= 200 && status < 300
		}
	}

	switch spec.LogsSource {
	case "docker":
		if out.Container != nil {
			logs := ParseDockerLogs(spec, *out.Container, resultOf(results, "recent-errors"))
			if out.Container.Status == StatusAbsent {
				logs.Status, logs.Reason, logs.StepIDs = StatusNotApplicable, "the container does not exist, so it has no log to read", nil
			}
			out.Logs = &logs
			out.RecentErrorLines = logs.Lines
		}
	case "systemd":
		if r, found := find("recent-errors"); found && ok(r) {
			out.RecentErrorLines = truncateLines(nonEmptyLines(r.Result.Stdout), 30)
		}
	}

	for i, dep := range dependencyChecks {
		res := DependencyEndpointResult{Component: dep.Component, Host: dep.Host, Port: dep.Port}
		if r, found := find(fmt.Sprintf("dependency-%d", i)); found && ok(r) {
			res.Reachable = r.Result.CommandSucceeded() && strings.TrimSpace(r.Result.Stdout) == "reachable"
		}
		out.DependencyResults = append(out.DependencyResults, res)
	}

	if spec.Accelerator != "" {
		section := ObserveAccelerator(spec.Accelerator, resultOf(results, "accelerator-driver"), resultOf(results, "accelerator-smi"))
		out.Accelerator = &section
	}
	if spec.Listen != nil {
		section := ObserveListen(*spec.Listen, resultOf(results, "listen-socket"), container)
		out.Listen = &section
	}

	out.Verdict = classifyComponentHealth(out, runtimeKnown)
	if out.RuntimeConfigured && unavailableStepReason(results, "runtime-state") != "" {
		out.Verdict = "insufficient_evidence"
	}
	for _, r := range results {
		if !r.Result.HasCommandResult() {
			out.Verdict = "insufficient_evidence"
			break
		}
	}
	for _, section := range out.sections() {
		if section.unobserved() {
			out.Verdict = "insufficient_evidence"
		}
	}
	if len(results) > 0 && allUnreachable(results) {
		out.Verdict = "unreachable"
	}
	return out
}

// sections lists the status-carrying parts that were diagnosed.
func (o ComponentOutput) sections() []Section {
	var out []Section
	if o.Container != nil {
		out = append(out, o.Container.Section)
	}
	if o.Logs != nil {
		out = append(out, o.Logs.Section)
	}
	if o.Accelerator != nil {
		// The overall status already weighs the driver against the tool: a
		// driver that is definitely not loaded explains a missing nvidia-smi.
		out = append(out, o.Accelerator.Section)
	}
	if o.Listen != nil {
		out = append(out, o.Listen.Section)
		if o.Listen.HostSocket.Status == StatusNotListening {
			// Whether the missing socket matters depends on the mapping.
			out = append(out, o.Listen.DockerMapping.Section)
		}
	}
	return out
}

func allUnreachable(results []StepResult) bool {
	for _, r := range results {
		if !r.Result.Unreachable {
			return false
		}
	}
	return true
}

func classifyComponentHealth(out ComponentOutput, runtimeKnown bool) string {
	// A runtime that doesn't exist at all (docker container never
	// created/removed) is confident evidence of "down", not a gap in
	// evidence — but only when the runtime was actually observed.
	degraded := out.RuntimeConfigured && runtimeKnown && !out.RuntimePresent
	if out.RuntimeConfigured && runtimeKnown && out.RuntimePresent && !out.RuntimeRunning {
		degraded = true
	}
	if out.ReadinessConfigured && !out.ReadinessOK {
		degraded = true
	}
	for _, dep := range out.DependencyResults {
		if !dep.Reachable {
			degraded = true
		}
	}
	if out.Accelerator != nil && out.Accelerator.definiteNegative() {
		degraded = true
	}
	if out.Listen != nil && out.Listen.degrades() {
		degraded = true
	}
	if degraded {
		return "degraded"
	}
	return "healthy"
}

// degrades reports whether the listen part is affirmative evidence of a
// problem. A host with no socket on the port is one only when docker does not
// publish the port either: with the userland proxy disabled a healthy
// published port has no host socket, so the two are reported side by side and
// the absence of a socket alone does not make the component degraded.
func (l ListenSection) degrades() bool {
	if l.HostSocket.Status != StatusNotListening {
		return false
	}
	switch l.DockerMapping.Status {
	case StatusOK:
		return false
	case StatusNotApplicable:
		return true
	}
	return l.DockerMapping.definiteNegative()
}
