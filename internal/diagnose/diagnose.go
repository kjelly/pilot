// Package diagnose runs fixed, read-only Ansible ad-hoc commands against a
// single real inventory host to answer "why isn't X working there" —
// starting with sudo and DNS resolution. Every command a check runs is a
// code-defined literal mirroring a docs/verification/*.md Checklist row
// (never a client-suppliable module/args pair), so the blast radius of
// exposing this over MCP is bounded to a small, auditable allow-list
// instead of "run anything as root on any host."
//
// Some of those commands do carry text a client chose (a LogQL or PromQL
// query, a search term, the command of the raw tool). That text is data, never
// something the deploy node's Ansible may read as a template, as key=value
// options or as a JSON object of module arguments (issue #633): RunSteps hands
// Ansible only what StepModuleArgs makes of a Step, in which every string is
// marked __ansible_unsafe, and the production runner refuses an -a that is not
// such a value. The encoding relies on how ansible-core treats that marker (an
// internal serialization format, not a public API), so it is only known to hold
// on the series in internal/ansible.SupportedSeries. It covers the steps that
// RunSteps sends; it does not cover what edit mode stores in a workspace for
// Ansible to template later.
package diagnose

import (
	"context"
	"errors"
	"strconv"
	"time"
)

// Step is one ad-hoc command. Command is either copied verbatim from a
// docs/verification/*.md Checklist row (ID cites that row) or is a
// %s-templated variant of one, with the %s already substituted by input that
// was validated, or that was only checked for what a literal argument can
// carry (CheckClientText), before the Step is constructed. A Step may carry
// text a client sent (a LogQL query, a raw command), so nothing about a Step is
// trusted by the deploy node: RunSteps gives Ansible the argument
// StepModuleArgs makes of it, in which every string is data (marked
// __ansible_unsafe), never the text of Command itself. Module is "command" for
// every templated Step, so the managed host execs an argument vector directly
// with no shell-metacharacter interpretation.
type Step struct {
	ID          string
	Description string
	Module      string
	// Command is the command text, split by the command module on the managed
	// host like Python's shlex.split. When Argv is set it is only its display
	// (ArgvText), and is not what runs.
	Command string
	// Argv, when set (use ArgvStep), is the exact argument vector the command
	// module execs: no splitting, no expansion of $NAME or a leading ~ on the
	// host. Module must be "command".
	Argv []string
	// Evidence says how the step's output may appear in evidence (the MCP
	// response's steps[] and the persisted audit record). The zero value is
	// the raw output; a step whose raw output holds more than its diagnosis
	// reports (docker inspect carries Config.Env) names a projection, applied
	// by EvidenceView.
	Evidence EvidenceKind
	// Subject names what an Evidence projection is about (the container).
	Subject string
}

// StepResult pairs a Step with what actually happened when it ran.
type StepResult struct {
	Step       Step
	Result     AdHocResult
	Host       string
	StartedAt  time.Time
	FinishedAt time.Time
}

type stepObserverContextKey struct{}

// WithStepObserver attaches a per-invocation evidence observer. The observer
// receives executed results without changing command selection or result order;
// callers must synchronize it if they run multiple RunSteps calls concurrently.
func WithStepObserver(ctx context.Context, observer func([]StepResult)) context.Context {
	return context.WithValue(ctx, stepObserverContextKey{}, observer)
}

// AdHocRunner runs one `ansible <args...>` invocation and returns its raw
// stdout (an ansible.posix.json callback document — the caller is
// responsible for having set ANSIBLE_STDOUT_CALLBACK=ansible.posix.json in
// its own environment, see the production adapter in
// cmd/pilot/cmd/mcp_diagnose_tools.go), the ansible process's exit code,
// and any error starting/running the process itself. A clean nonzero exit
// from the *remote* command (e.g. `systemctl is-active sssd` when the
// service is down) is not a RunErr — see AdHocResult.RC — only a failure
// to run ansible at all (binary missing, context cancelled) is.
type AdHocRunner func(ctx context.Context, args []string, timeoutSeconds int) (rawJSON string, exitCode int, err error)

// RunSteps runs every step against host as its own independent ad-hoc call
// — never chained into a single script — so one step's timeout, nonzero
// rc, or unreachable status can never blank or suppress any other step's
// result. This is deliberate: if sssd is down (one step's expected,
// informative failure), we still want to know whether the nsswitch/sudo
// rule steps would *also* fail. Steps run serially; diagnose calls are
// low-QPS by nature, and deployAnsibleCommand's shared ControlMaster
// already keeps repeat connections to the same host cheap; a bounded
// concurrent pool is a documented follow-up, not needed for this
// increment. Returns one StepResult per input step, in the same order.
func RunSteps(ctx context.Context, run AdHocRunner, inventory, host string, steps []Step, perStepTimeout time.Duration) []StepResult {
	results := make([]StepResult, len(steps))
	for i, step := range steps {
		// Bound Ansible's own SSH connection setup as well as the runner's
		// outer context. Without -T, a TCP black hole can leave an ssh child
		// alive after cancellation and make an MCP diagnose request appear to
		// hang instead of returning evidence.
		startedAt := time.Now().UTC()
		// The one place a Step becomes the argument of ansible -a. A step that
		// cannot be carried as data never reaches the runner.
		moduleArgs, encodeErr := StepModuleArgs(step)
		if encodeErr != nil {
			results[i] = StepResult{Step: step, Result: AdHocResult{RunErr: encodeErr}, Host: host, StartedAt: startedAt, FinishedAt: time.Now().UTC()}
			continue
		}
		args := []string{host, "-i", inventory, "-T", strconv.Itoa(int(perStepTimeout.Seconds())), "-m", step.Module, "-a", moduleArgs}
		rawJSON, _, err := run(ctx, args, int(perStepTimeout.Seconds()))
		// A timed-out runner may still have produced a complete callback. Keep
		// those facts alongside its failure instead of replacing them with zeroes.
		result, decodeErr := DecodeAdHocResult(rawJSON, host)
		if err != nil {
			result.RunErr = err
		} else if decodeErr != nil {
			result.RunErr = decodeErr
		}

		results[i] = StepResult{Step: step, Result: result, Host: host, StartedAt: startedAt, FinishedAt: time.Now().UTC()}
	}
	if observer, ok := ctx.Value(stepObserverContextKey{}).(func([]StepResult)); ok {
		observer(results)
	}
	return results
}

// ArgvStep is a step that runs argv exactly, through the command module, with
// nothing split or expanded on the managed host. Its Command is the display of
// argv (ArgvText), which is what an audit record shows.
func ArgvStep(id, description string, argv ...string) Step {
	return Step{ID: id, Description: description, Module: "command", Command: ArgvText(argv), Argv: argv}
}

// PrecheckSteps says whether every step could be carried to Ansible as data
// (StepModuleArgs), before a handler does anything with them: the refusal is a
// *LiteralCommandError whose Field is field (a fixed word of the handler) and
// whose text never holds any of the step. RunSteps checks again; this is for a
// handler that wants to answer invalid_param instead of a run error.
func PrecheckSteps(field string, steps []Step) error {
	for _, step := range steps {
		if _, err := StepModuleArgs(step); err != nil {
			var refusal *LiteralCommandError
			if errors.As(err, &refusal) {
				return &LiteralCommandError{Kind: refusal.Kind, Field: field}
			}
			return &LiteralCommandError{Kind: LiteralCommandEncoding, Field: field}
		}
	}
	return nil
}
