// mcp.go implements `pilot mcp serve`: a stdio MCP server exposing
// pilot edit's semantic actions to external coding agents, per
// docs/superpowers/specs/2026-08-04-pilot-edit-mcp-semantic-tui-design.md.
// See mcp_edit_tools.go for the tool set: capabilities/inspect/plan are
// always registered; pilot_edit_apply is registered only when
// --allow-write is set. See mcp_diagnose_tools.go for pilot_diagnose_*, a
// separate, live-host-reaching tool family registered only when
// --enable-diagnose is set, plus pilot_diagnose_run — a caller-supplied,
// not-a-fixed-allow-list command runner gated by its own, independent
// --enable-diagnose-raw flag.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/diagnose"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
)

var (
	mcpDir        string
	mcpTransport  string
	mcpAuditDir   string
	mcpAllowWrite bool

	mcpEnableDiagnose       bool
	mcpEnableDiagnoseActive bool
	mcpEnableDiagnoseRaw    bool
	mcpDiagnoseInventory    string
	mcpDiagnoseStepTimeout  time.Duration

	mcpDiagnoseFreeIPAPrincipal string
	mcpDiagnoseFreeIPAKeytab    string

	mcpEnableRepair bool
)

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Model Context Protocol server for pilot edit",
}

var mcpServeCmd = &cobra.Command{
	Use:   "serve",
	Short: "Serve pilot edit's semantic actions over MCP",
	Long: `pilot mcp serve exposes pilot edit's semantic edit actions to external
coding agents over the Model Context Protocol. Without --allow-write it only
registers read-only tools (capabilities/inspect/plan) — no tool call can
write to the workspace. --allow-write additionally registers pilot_edit_apply,
which applies a previously-created plan under a mutation lock with automatic
rollback on failure.`,
	RunE: runMCPServe,
}

func init() {
	mcpServeCmd.Flags().StringVar(&mcpDir, "dir", ".", "workspace root this MCP server exposes (the only directory it may read or write)")
	mcpServeCmd.Flags().StringVar(&mcpTransport, "transport", "stdio", "MCP transport; only \"stdio\" is supported")
	mcpServeCmd.Flags().StringVar(&mcpAuditDir, "audit-dir", "", "directory for plan/apply audit artifacts (default <dir>/.pilot/audit/edit)")
	mcpServeCmd.Flags().BoolVar(&mcpAllowWrite, "allow-write", false, "register mutation tools (not yet implemented)")
	mcpServeCmd.Flags().BoolVar(&mcpEnableDiagnose, "enable-diagnose", false, "register live-host diagnostic tools (pilot_diagnose_sudo/pilot_diagnose_dns) that run a fixed, read-only ansible ad-hoc allow-list against --diagnose-inventory; independent of --allow-write (live-host reach is a different risk axis than local-file mutation)")
	mcpServeCmd.Flags().BoolVar(&mcpEnableDiagnoseActive, "enable-diagnose-active", false, "register bounded active monitoring probes; targets and credentials are resolved from the workspace, never from tool input")
	mcpServeCmd.Flags().BoolVar(&mcpEnableDiagnoseRaw, "enable-diagnose-raw", false, "register pilot_diagnose_run, which runs a caller-supplied command (ansible's command module, no shell) against --diagnose-inventory — NOT a fixed allow-list; independent of --enable-diagnose")
	mcpServeCmd.Flags().StringVar(&mcpDiagnoseInventory, "diagnose-inventory", "", "ansible inventory path pilot_diagnose_* tools may target; defaults to <dir>/inventory.yml when --enable-diagnose or --enable-diagnose-raw is set and this is left empty")
	mcpServeCmd.Flags().DurationVar(&mcpDiagnoseStepTimeout, "diagnose-step-timeout", 20*time.Second, "per ad-hoc step timeout for pilot_diagnose_* tools")
	mcpServeCmd.Flags().StringVar(&mcpDiagnoseFreeIPAPrincipal, "diagnose-freeipa-principal", "", "read-only FreeIPA principal (name[/host]@REALM, never admin) pilot_diagnose_dns_architecture uses to read FreeIPA's DNS configuration; requires --diagnose-freeipa-keytab. Without it that tool reports auth_required for those facts")
	mcpServeCmd.Flags().StringVar(&mcpDiagnoseFreeIPAKeytab, "diagnose-freeipa-keytab", "", "absolute path, on the FreeIPA servers, of the keytab for --diagnose-freeipa-principal; it must be readable by the inventory's ansible_user there")
	mcpServeCmd.Flags().BoolVar(&mcpEnableRepair, "enable-repair", false, "register the repair tool family (pilot_repair_capabilities/pilot_repair_plan/pilot_repair_apply) — a distinct, R1-only, human-approved-by-the-caller live remediation capability against --diagnose-inventory; independent of --enable-diagnose/--enable-diagnose-raw/--allow-write. The Agent Runtime must never receive a session with this flag set — only the Agent Controller or a trusted operator should")

	mcpCmd.AddCommand(mcpServeCmd)
	rootCmd.AddCommand(mcpCmd)
}

func runMCPServe(cmd *cobra.Command, args []string) error {
	if mcpTransport != "stdio" {
		return fmt.Errorf("unsupported --transport %q: only \"stdio\" is implemented", mcpTransport)
	}
	opts := mcpServeOptions{
		Dir:                  mcpDir,
		AuditDir:             mcpAuditDir,
		AllowWrite:           mcpAllowWrite,
		EnableDiagnose:       mcpEnableDiagnose,
		EnableDiagnoseActive: mcpEnableDiagnoseActive,
		EnableDiagnoseRaw:    mcpEnableDiagnoseRaw,
		EnableRepair:         mcpEnableRepair,
		DiagnoseInventory:    mcpDiagnoseInventory,
		DiagnoseStepTimeout:  mcpDiagnoseStepTimeout,
		FreeIPAReader:        diagnoseFreeIPAReader{Principal: mcpDiagnoseFreeIPAPrincipal, Keytab: mcpDiagnoseFreeIPAKeytab},
	}
	// StdioTransport owns stdout exclusively from here on: nothing in
	// this command path writes to cmd.OutOrStdout() after this call, so
	// stdout only ever carries the transport's own newline-delimited
	// JSON-RPC (spec's "MCP stdout 不得包含 TUI 輸出" invariant).
	return serveMCP(cmd.Context(), opts, &mcp.StdioTransport{})
}

// mcpServeOptions is everything `pilot mcp serve` reads from its flags,
// so `pilot mcp remote` can start the same server with fixed options.
type mcpServeOptions struct {
	Environment, ConfigRevision string
	Dir                         string
	AuditDir                    string
	AllowWrite                  bool
	EnableDiagnose              bool
	EnableDiagnoseActive        bool
	EnableDiagnoseRaw           bool
	EnableRepair                bool
	DiagnoseInventory           string
	DiagnoseStepTimeout         time.Duration
	FreeIPAReader               diagnoseFreeIPAReader
	// RawGate is the deploy node's raw gate of a raw pilot-mcp session. With
	// it, pilot_diagnose_run is the controlled tool: every call is
	// re-authorized and recorded by the gate before the command runs
	// (mcp_diagnose_raw_remote.go). Without it, EnableDiagnoseRaw registers
	// the local tool `pilot mcp serve --enable-diagnose-raw` has always had.
	RawGate diagnoseRawGate
	// RequireRawGate is set by every remote session: raw tools without a
	// gate are an error there, never the ungated local tool.
	RequireRawGate bool
	// RawAnsibleVersion returns the first line `ansible --version` prints on
	// this node; the local pilot_diagnose_run asks it at start (nil is
	// rawAnsibleVersion, the real ansible). A test sets it.
	RawAnsibleVersion func(ctx context.Context) (string, error)
	// AdHocRunner is nil in production (every tool then runs the real ansible
	// through realDiagnoseAdHocRunner); only a test injects one, to see every
	// `ansible` ad-hoc call the server's tools make.
	AdHocRunner diagnose.AdHocRunner
	// LiteralTrust is who the edit sessions write for: the zero value is
	// Operator (local `pilot mcp serve`, which writes the operator's values as
	// it always did); remoteServeOptions sets Client, which stores a changed
	// value that Ansible could treat as a template as an `!unsafe` literal
	// (edit_literal.go, issue #633).
	LiteralTrust ansibleliteral.Trust
}

// checkRawAnsibleSeries refuses to enable the local pilot_diagnose_run on an
// ansible-core that is not one of ansible.SupportedSeries, or whose version
// cannot be read: the same decision rawgrant.Gate makes for a remote raw
// session. The observe tools have no such restriction.
func checkRawAnsibleSeries(opts mcpServeOptions) error {
	version := opts.RawAnsibleVersion
	if version == nil {
		version = rawAnsibleVersion
	}
	line, err := version(context.Background())
	if err != nil {
		return fmt.Errorf("refusing to enable pilot_diagnose_run: the ansible-core version of this deploy node could not be read: %w", err)
	}
	series, ok := ansible.SeriesOfVersionLine(line)
	switch {
	case !ok:
		return fmt.Errorf("refusing to enable pilot_diagnose_run: ansible --version did not report an ansible-core version (first line %q)", line)
	case !ansible.SeriesSupported(series):
		return fmt.Errorf("refusing to enable pilot_diagnose_run: ansible-core %s is not a series raw supports (supported: %s)", series, strings.Join(ansible.SupportedSeries, ", "))
	}
	return nil
}

// serveMCP builds the MCP server for opts and serves it on transport
// until the client disconnects or ctx is cancelled.
func serveMCP(ctx context.Context, opts mcpServeOptions, transport mcp.Transport) error {
	server, err := newMCPServer(opts)
	if err != nil {
		return err
	}
	return server.Run(ctx, transport)
}

// newMCPServer registers the tool families opts enables, exactly as
// `pilot mcp serve` always has.
func newMCPServer(opts mcpServeOptions) (*mcp.Server, error) {
	// Canonicalize once, at startup — no tool call takes a workspace path
	// argument, so nothing after this point can redirect either root.
	canonicalDir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return nil, fmt.Errorf("resolve --dir: %w", err)
	}
	auditDir := opts.AuditDir
	if auditDir == "" {
		auditDir = filepath.Join(canonicalDir, ".pilot", "audit", "edit")
	}
	canonicalAuditDir, err := filepath.Abs(auditDir)
	if err != nil {
		return nil, fmt.Errorf("resolve --audit-dir: %w", err)
	}

	// A typed nil pointer in the interface is no gate.
	if rawGateIsNil(opts.RawGate) {
		opts.RawGate = nil
	}
	// A remote session never serves the ungated pilot_diagnose_run: the
	// refusal comes before anything is registered.
	if opts.EnableDiagnoseRaw && opts.RequireRawGate && opts.RawGate == nil {
		return nil, errors.New("raw diagnose tools are enabled but there is no raw gate: refusing to serve pilot_diagnose_run ungated")
	}

	// The local pilot_diagnose_run hands Ansible the command as a literal module
	// argument, which was verified for ansible.SupportedSeries only (a remote
	// raw session asks the same question of the gate): another series, or an
	// answer that cannot be read, refuses to enable it, before anything is
	// registered.
	if opts.EnableDiagnoseRaw && opts.RawGate == nil {
		if err := checkRawAnsibleSeries(opts); err != nil {
			return nil, err
		}
	}

	server := mcp.NewServer(&mcp.Implementation{Name: "pilot-edit", Version: rootCmd.Version}, nil)
	registerEditTools(server, editMCPToolsOptions{
		Dir:          canonicalDir,
		AuditDir:     canonicalAuditDir,
		WriteEnabled: opts.AllowWrite,
		LiteralTrust: opts.LiteralTrust,
	})

	if err := validateFreeIPAReader(opts.FreeIPAReader); err != nil {
		return nil, err
	}

	if opts.EnableDiagnose || opts.EnableDiagnoseRaw || opts.EnableRepair || opts.EnableDiagnoseActive {
		// Same directory as --dir in every real deployment (hosts.yml and
		// inventory.yml are sibling files there) — default to it so a
		// flag-value-swallowing typo like `--diagnose-inventory --dir
		// /path` can't silently point diagnostics at a bogus path (it now
		// falls back to a sane default instead of an empty string).
		diagnoseInventoryPath := opts.DiagnoseInventory
		if diagnoseInventoryPath == "" {
			diagnoseInventoryPath = filepath.Join(canonicalDir, "inventory.yml")
		}
		canonicalDiagnoseInventory, err := filepath.Abs(diagnoseInventoryPath)
		if err != nil {
			return nil, fmt.Errorf("resolve --diagnose-inventory: %w", err)
		}
		runtime, err := prepareDeployAnsibleRuntime(resolvePilotDataDir())
		if err != nil {
			return nil, fmt.Errorf("prepare ansible runtime for --enable-diagnose/--enable-diagnose-raw/--enable-repair: %w", err)
		}
		diagnoseOpts := diagnoseMCPToolsOptions{
			Environment: opts.Environment, ConfigRevision: opts.ConfigRevision,
			WorkspaceDir:   canonicalDir,
			Inventory:      canonicalDiagnoseInventory,
			AuditDir:       canonicalAuditDir,
			StepTimeout:    opts.DiagnoseStepTimeout,
			AnsibleRuntime: runtime,
			FreeIPAReader:  opts.FreeIPAReader,
			AdHocRunner:    opts.AdHocRunner,
		}
		if opts.EnableDiagnose {
			registerDiagnoseTools(server, diagnoseOpts)
		}
		if opts.EnableDiagnoseActive {
			registerActiveDiagnoseTools(server, diagnoseOpts)
		}
		if opts.EnableDiagnoseRaw {
			if opts.RawGate != nil {
				registerDiagnoseRunToolGated(server, diagnoseOpts, opts.RawGate)
			} else {
				registerDiagnoseRunTool(server, diagnoseOpts)
			}
		}
		if opts.EnableRepair {
			// A SEPARATE tool family and options struct from diagnose's
			// own (see mcp_repair_tools.go) even though it shares the
			// same inventory/runtime — an Agent Runtime session started
			// with --enable-diagnose alone must never gain repair
			// capability just because the two happen to read the same
			// inventory path.
			registerRepairTools(server, repairMCPToolsOptions{
				Inventory:      canonicalDiagnoseInventory,
				AuditDir:       canonicalAuditDir,
				StepTimeout:    opts.DiagnoseStepTimeout,
				AnsibleRuntime: runtime,
				AdHocRunner:    opts.AdHocRunner,
			})
		}
	}
	return server, nil
}
