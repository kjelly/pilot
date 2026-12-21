// edit_agent_session.go is pilot edit automation's session boundary,
// isolated from CLI package globals (contrast runAutomatedEditWorkflow
// before this file existed, which read the editDir global directly
// inside the function that built the router/driver). A future caller —
// an MCP server (docs/superpowers/specs/2026-08-04-pilot-edit-mcp-semantic-tui-design.md),
// or a test — can build an editAgentSession against any workspace
// directory the same way --dir drives editDir for the CLI today,
// without needing a *cobra.Command or any other CLI-only value.
package cmd

import (
	"io"
	"time"

	"github.com/kjelly/pilot/internal/ansibleliteral"
)

// editAgentSessionOptions configures the automationDriver behind an
// editAgentSession, without exposing automationDriver's CLI-flag-shaped
// fields (trace file, TREC marker fd, presentation pacing) to a caller
// that only needs a subset — e.g. a future MCP caller building one with
// just a Recorder.
type editAgentSessionOptions struct {
	Out               io.Writer
	Presentation      bool
	Trace             func(automationTraceEvent)
	Marker            io.Writer
	PausePresentation func(time.Duration)
	Recorder          AuditRecorder
	// PlanSource is the real workspace when the session runs on a plan's
	// scratch copy of it (planEditScenario), "" otherwise.
	PlanSource string
	// Transaction is set by applyEditScenario: the session rolls back on
	// failure, so it must not write a roster its rollback cannot restore
	// (editWriteScope).
	Transaction bool
	// BeforeStep runs before each step, as Trace runs after it.
	BeforeStep func()
	// LiteralTrust is who the session writes for (edit_literal.go): the zero
	// value is Operator, a remote MCP session sets Client.
	LiteralTrust ansibleliteral.Trust
}

// editAgentSession is a single pilot-edit automation run against dir.
// runAutomatedEditWorkflow reads the editDir CLI global exactly once —
// at its call to newEditAgentSession — and nowhere else; every method
// here takes dir as a plain value instead.
type editAgentSession struct {
	dir    string
	router editRouterModel
	driver automationDriver
}

func newEditAgentSession(dir string, opts editAgentSessionOptions) *editAgentSession {
	router := newEditRouterModel(dir)
	router.planSource = opts.PlanSource
	router.transaction = opts.Transaction
	router.literalTrust = opts.LiteralTrust
	return &editAgentSession{
		dir:    dir,
		router: router,
		driver: automationDriver{
			trace:             opts.Trace,
			presentation:      opts.Presentation,
			out:               opts.Out,
			dir:               dir,
			marker:            opts.Marker,
			pausePresentation: opts.PausePresentation,
			recorder:          opts.Recorder,
			beforeStep:        opts.BeforeStep,
		},
	}
}

// View is the session's current router frame — read before Run to show
// the starting screen (the presentation preamble
// runAutomatedEditWorkflow already printed before this file existed) or
// after a failed Run to inspect where the router stopped.
func (s *editAgentSession) View() string { return viewContent(s.router.View()) }

// editRunResult is what a session's Run reports besides its error.
type editRunResult struct {
	// Warnings are the rosters a vault save left for the operator to
	// update by hand, as text without any password, and, under a plan, the
	// steps it did not take because they act outside the workspace's files
	// (editRouterModel.planSkipped). Every front-end reports them: --actions
	// on stderr, a plan or apply in its result.
	Warnings []string
}

// Run drives scenario's steps against the session's router, exactly as
// calling automationDriver.run directly would — this indirection exists
// solely so a caller never needs to know automationDriver exists. The
// result comes back with an error too: it covers the steps before the
// failing one, which --actions keeps.
func (s *editAgentSession) Run(scenario editScenario) (editRunResult, error) {
	if s.router.err != nil {
		return editRunResult{}, s.router.err
	}
	if err := validateEditScenario(scenario); err != nil {
		return editRunResult{}, err
	}
	if err := validateInventorySecretStorage(s.dir); err != nil {
		return editRunResult{}, err
	}
	err := s.driver.run(&s.router, scenario)
	warnings := append([]string(nil), s.router.rosterSyncWarnings...)
	warnings = append(warnings, s.router.planWarnings...)
	return editRunResult{Warnings: append(warnings, s.router.literalWarningTexts()...)}, err
}
