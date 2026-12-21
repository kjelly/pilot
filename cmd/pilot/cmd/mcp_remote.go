// mcp_remote.go implements `pilot mcp remote`, which runs inside the
// pilot-cli container that pilot-mcp starts with one `docker run` over SSH
// (docs/superpowers/specs/2026-10-30-pilot-mcp-remote-access-spec.md §7).
// The session logic lives in internal/mcpremote; this file wires the flags
// and injects the two pieces that live in this package: inventory
// generation and the MCP server itself.
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/mcpremote"
	"github.com/kjelly/pilot/internal/mcpwire"
	"github.com/spf13/cobra"
)

var (
	mcpRemoteProtocol    string
	mcpRemoteMode        string
	mcpRemoteEnv         string
	mcpRemoteVaultDir    string
	mcpRemoteTmpDir      string
	mcpRemotePilotRoot   string
	mcpRemoteConfigLink  string
	mcpRemoteMaxDuration time.Duration
	mcpRemoteRawGrant    string
)

// mcpRemoteError is how every `pilot mcp remote` failure leaves the
// process: cmd/pilot/main.go prints Error() — exactly the
// `pilot-mcp-remote: <CODE>: <message>` line pilot-mcp parses — and exits
// with the code's exit status.
type mcpRemoteError struct {
	code string
	msg  string
}

func (e *mcpRemoteError) Error() string {
	return strings.TrimSuffix(mcpwire.ErrorLine(e.code, e.msg), "\n")
}

func (e *mcpRemoteError) ExitCode() int { return mcpwire.ExitCode(e.code) }

func mcpRemoteFail(err error) error {
	if err == nil {
		return nil
	}
	var e *mcpremote.Error
	if errors.As(err, &e) {
		return &mcpRemoteError{code: e.Code, msg: e.Err.Error()}
	}
	return &mcpRemoteError{code: mcpwire.CodeRuntimeError, msg: err.Error()}
}

func mcpRemoteUsage(format string, args ...any) error {
	return &mcpRemoteError{code: mcpwire.CodeCommandInvalid, msg: fmt.Sprintf(format, args...)}
}

var mcpRemoteCmd = &cobra.Command{
	Use:   "remote",
	Short: "Serve one pilot-mcp session inside the pilot-cli container (started by pilot-mcp over SSH)",
	Long: `pilot mcp remote runs inside the pilot-cli container that pilot-mcp starts
with one docker run over SSH. It is not meant to be run by hand: pilot-mcp
builds the docker run command, sends the configuration snapshot on stdin and
then speaks MCP over the same connection.`,
	SilenceErrors: true,
	SilenceUsage:  true,
}

var mcpRemoteVersionCmd = &cobra.Command{
	Use:           "version",
	Short:         "Print the protocol and the pilot binary's SHA-256 as JSON",
	Args:          mcpRemoteNoArgs,
	SilenceErrors: true,
	SilenceUsage:  true,
	RunE: func(cmd *cobra.Command, args []string) error {
		sum, err := mcpremote.BinarySHA256()
		if err != nil {
			return mcpRemoteFail(err)
		}
		data, err := json.Marshal(mcpwire.Version{Protocol: mcpwire.Protocol, PilotBinarySHA256: sum, Modes: mcpwire.Modes})
		if err != nil {
			return mcpRemoteFail(err)
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return mcpRemoteFail(err)
	},
}

var mcpRemoteSessionCmd = &cobra.Command{
	Use:   "session",
	Short: "Read the snapshot from stdin, then serve MCP on the rest of the connection",
	Long: `Read the snapshot from stdin, then serve MCP on the rest of the connection.
Started by pilot-mcp, not by hand.

--mode observe and --mode edit need nothing else. --mode raw serves the
controlled pilot_diagnose_run tool, which runs a caller-supplied command on one
granted inventory host as the Ansible account (with become, when the inventory
sets it) and can change that host. It starts only when this deploy node verifies
the signed grant named by --raw-grant (a one-use, time-limited file under the
environment's .vault/mcp-raw/); once the session is claimed the grant is used
up, whatever happens next. Every call re-verifies the grant and is audited under the
environment's .pilot-data/mcp/audit/raw/ before it runs.

The controlled tool hands the command to Ansible as data, so nothing in it is
evaluated on this deploy node (Jinja, key=value options and a JSON object are
not interpreted; the managed host's command module still expands $NAME,
${NAME}, a leading ~ and a leading ~user). It refuses (command_refused, nothing
is run) only a command that cannot be carried that way: over 16384 bytes, a NUL
byte or not UTF-8. An empty command is invalid_param before the gate (nothing is
run, nothing is recorded). A raw session starts only when this node's ansible-core is a
supported series (ansible_unsupported otherwise; the grant is not used up).
See spec section 8.5.`,
	Args:          mcpRemoteNoArgs,
	SilenceErrors: true,
	SilenceUsage:  true,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := mcpRemoteConfig(cmd)
		if err != nil {
			return err
		}
		return mcpRemoteFail(mcpremote.RunSession(cmd.Context(), cfg))
	},
}

var mcpRemoteChangesCmd = &cobra.Command{
	Use:           "changes <session-id>",
	Short:         "Write an ended edit session's changes as a tar to stdout",
	SilenceErrors: true,
	SilenceUsage:  true,
	Args: func(cmd *cobra.Command, args []string) error {
		if len(args) != 1 || !mcpwire.ValidSessionID(args[0]) {
			return mcpRemoteUsage("changes takes exactly one session id (32 lowercase hex characters)")
		}
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := mcpRemoteConfig(cmd)
		if err != nil {
			return err
		}
		return mcpRemoteFail(mcpremote.RunChanges(cfg, args[0]))
	},
}

func mcpRemoteNoArgs(cmd *cobra.Command, args []string) error {
	if len(args) != 0 {
		return mcpRemoteUsage("%s takes no arguments", cmd.Name())
	}
	return nil
}

// mcpRemoteConfig validates the flags and builds the session config. The
// container paths default to the mcpwire constants; the overrides exist
// only so tests can run without Docker.
func mcpRemoteConfig(cmd *cobra.Command) (*mcpremote.Config, error) {
	if mcpRemoteProtocol != mcpwire.ProtocolFlag {
		return nil, &mcpRemoteError{code: mcpwire.CodeProtocolUnsupported, msg: fmt.Sprintf("--protocol %q is not supported (want %s)", mcpRemoteProtocol, mcpwire.ProtocolFlag)}
	}
	if !mcpwire.ValidEnv(mcpRemoteEnv) {
		return nil, mcpRemoteUsage("--env must be one of %s", strings.Join(mcpwire.Envs, ", "))
	}
	if cmd.Name() == "session" {
		if !mcpwire.ValidMode(mcpRemoteMode) {
			return nil, mcpRemoteUsage("--mode must be one of %s", strings.Join(mcpwire.Modes, ", "))
		}
		// A grant is a raw session's authorization and nothing else's: a
		// raw session without one has nothing to start on, and any other
		// session handed one would carry on without using it.
		switch {
		case mcpRemoteMode == mcpwire.ModeRaw && mcpRemoteRawGrant == "":
			return nil, mcpRemoteUsage("--mode %s needs --raw-grant <id>", mcpwire.ModeRaw)
		case mcpRemoteMode == mcpwire.ModeRaw && !mcpwire.ValidGrantID(mcpRemoteRawGrant):
			return nil, mcpRemoteUsage("--raw-grant must be 32 lowercase hexadecimal characters")
		case mcpRemoteMode != mcpwire.ModeRaw && mcpRemoteRawGrant != "":
			return nil, mcpRemoteUsage("--raw-grant is only valid with --mode %s", mcpwire.ModeRaw)
		}
	}
	// The vault and data directories are made absolute once, here, before
	// --pilot-root may change the working directory: the raw gate reads the
	// grant under one and writes its claim and trail under the other, and
	// both must mean the same directory for the whole session.
	vaultDir, err := filepath.Abs(mcpRemoteVaultDir)
	if err != nil {
		return nil, mcpRemoteFail(fmt.Errorf("--vault-dir: %w", err))
	}
	if dataDir == "" {
		dataDir = mcpwire.ContainerDataDir
	}
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, mcpRemoteFail(fmt.Errorf("--data-dir: %w", err))
	}
	dataDir = absData
	if cmd.Flags().Changed("pilot-root") {
		// The container's working directory is already /pilot; tests point
		// both the cwd (copyMissingGroupVars reads ./group_vars) and
		// PILOT_ROOT at a repository checkout instead.
		if err := os.Chdir(mcpRemotePilotRoot); err != nil {
			return nil, mcpRemoteFail(fmt.Errorf("--pilot-root: %w", err))
		}
		if err := os.Setenv("PILOT_ROOT", mcpRemotePilotRoot); err != nil {
			return nil, mcpRemoteFail(err)
		}
	}
	return &mcpremote.Config{
		Mode:               mcpRemoteMode,
		Env:                mcpRemoteEnv,
		VaultDir:           vaultDir,
		DataDir:            dataDir,
		TmpDir:             mcpRemoteTmpDir,
		PilotRoot:          mcpRemotePilotRoot,
		ConfigLink:         mcpRemoteConfigLink,
		MaxSessionDuration: mcpRemoteMaxDuration,
		Stdin:              cmd.InOrStdin(),
		Stdout:             cmd.OutOrStdout(),
		Stderr:             cmd.ErrOrStderr(),
		GenerateInventory:  mcpRemoteGenerateInventory,
		Serve:              mcpRemoteServe,
		RawGrant:           mcpRemoteRawGrant,
		NewHostResolver:    newRawInventoryResolver,
		AnsibleVersion:     rawAnsibleVersion,
	}, nil
}

func mcpRemoteGenerateInventory(configDir string, stderr io.Writer) error {
	_, err := autoRegenerateInventoryFromHosts(stderr, filepath.Join(configDir, "inventory.yml"))
	return err
}

// remoteServeOptions is the only place a remote session's MCP flags are
// decided: --enable-diagnose always, --allow-write in edit mode, and in raw
// mode pilot_diagnose_run behind the session's gate and nothing else. Raw
// never enables workspace writes, active probes or repair (spec §8), and a
// remote session never serves pilot_diagnose_run without a gate:
// RequireRawGate turns a missing one into a failure to start.
func remoteServeOptions(o mcpremote.ServeOptions) mcpServeOptions {
	opts := mcpServeOptions{
		Environment: o.Environment, ConfigRevision: o.ConfigRevision,
		Dir:                 o.Dir,
		AuditDir:            o.AuditDir,
		AllowWrite:          o.AllowWrite && o.Mode != mcpwire.ModeRaw,
		LiteralTrust:        ansibleliteral.Client,
		EnableDiagnose:      true,
		EnableDiagnoseRaw:   o.Mode == mcpwire.ModeRaw,
		RequireRawGate:      true,
		DiagnoseInventory:   o.DiagnoseInventory,
		DiagnoseStepTimeout: remoteDiagnoseStepTimeout,
	}
	if o.Raw != nil {
		// Assigned only when there is a gate: a nil *rawgrant.Gate in the
		// interface would not be nil.
		opts.RawGate = o.Raw
	}
	return opts
}

func mcpRemoteServe(ctx context.Context, o mcpremote.ServeOptions) error {
	return serveMCP(ctx, remoteServeOptions(o), o.Transport)
}

func init() {
	for _, c := range []*cobra.Command{mcpRemoteSessionCmd, mcpRemoteChangesCmd} {
		c.Flags().StringVar(&mcpRemoteProtocol, "protocol", "", "wire protocol version; must be "+mcpwire.ProtocolFlag)
		c.Flags().StringVar(&mcpRemoteEnv, "env", "", "environment: "+strings.Join(mcpwire.Envs, ", "))
		c.Flags().StringVar(&mcpRemoteVaultDir, "vault-dir", mcpwire.ContainerVaultDir, "read-only .vault of --env (test override)")
		c.Flags().StringVar(&mcpRemoteTmpDir, "tmp-dir", mcpwire.ContainerTmpDir, "directory for observe sessions (test override)")
		c.Flags().StringVar(&mcpRemotePilotRoot, "pilot-root", mcpwire.ContainerPilotRoot, "directory holding contracts/ and group_vars/ (test override; also becomes the working directory)")
		c.Flags().StringVar(&mcpRemoteConfigLink, "config-link", mcpwire.ContainerConfigLink, `symlink pointed at the session workspace; "" serves the work directory directly (test override)`)
	}
	mcpRemoteSessionCmd.Flags().StringVar(&mcpRemoteMode, "mode", "", "one of "+strings.Join(mcpwire.Modes, ", ")+"; raw serves a tool that can change a managed host and needs --raw-grant")
	mcpRemoteSessionCmd.Flags().StringVar(&mcpRemoteRawGrant, "raw-grant", "", "id of the signed grant to claim: required with --mode raw and refused with any other mode; raw runs caller-supplied commands that can change a managed host, and a grant starts one session only (claiming it uses it up)")
	mcpRemoteSessionCmd.Flags().DurationVar(&mcpRemoteMaxDuration, "max-session-duration", 12*time.Hour, "end the session after this long")
	for _, c := range []*cobra.Command{mcpRemoteCmd, mcpRemoteVersionCmd, mcpRemoteSessionCmd, mcpRemoteChangesCmd} {
		c.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return mcpRemoteUsage("%v", err) })
	}
	mcpRemoteCmd.AddCommand(mcpRemoteVersionCmd, mcpRemoteSessionCmd, mcpRemoteChangesCmd)
	mcpCmd.AddCommand(mcpRemoteCmd)
}
