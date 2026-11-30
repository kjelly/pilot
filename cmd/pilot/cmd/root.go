package cmd

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/kjelly/pilot/internal/config"
	"github.com/kjelly/pilot/internal/logx"
)

var (
	cfgFile           string
	dataDir           string
	servicesDir       string
	servicesAdoptFrom string
	logLevel          string // --log-level (persistent); default from $PILOT_LOG_LEVEL or "warn"
)

var rootCmd = &cobra.Command{
	Use:   "pilot",
	Short: "Spec-driven Ansible deployment tool",
	Long: `pilot solves correct software delivery with a spec → verify → apply
loop, disposable test environments, and TUI wizards. It focuses on three
problems:

  1. Deriving correct playbooks from specs: verification specs
     (docs/verification/*.md) are the source of truth — "pilot spec --lint"
     gates them, apply playbooks are written against them, and
     "pilot verify" checks every row.
  2. Fast spec-conformance validation with docker/VM: "pilot vm-target" /
     "pilot docker-target" spin up disposable environments; "vm-target test"
     runs syntax → apply → verify → idempotency in one go.
  3. Fast, convenient deployment and day-2 reconciliation into the architecture
     the user wants: inventories and group_vars are built with the interactive
     "pilot edit" / "pilot inventory generate" wizards, "pilot deploy" walks
     component, stage, preview, and confirmation, and "pilot reconcile" applies
     contract-backed declarative service configuration.`,
	Version: "0.2.0",
	// cmd/pilot/main.go prints a returned error exactly once; cobra must
	// not print it a second time as "Error: ...".
	SilenceErrors: true,
	// PersistentPreRun installs the diagnostic logger before any command
	// runs, so every `slog.Warn/Debug/...` call is leveled and formatted
	// consistently. User-facing UX output is unaffected (it never goes
	// through slog). The default level is WARN, overridable via --log-level
	// or $PILOT_LOG_LEVEL; $PILOT_LOG_FORMAT=json switches to JSON output.
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		// Cobra has parsed the flags and validated the arguments by the
		// time this hook runs, so a mistake on the command line still gets
		// the usage text. An error the command itself returns (a failed
		// preflight, a missing file) is not a usage problem.
		cmd.SilenceUsage = true
		lvl := logLevel
		if lvl == "" {
			lvl = os.Getenv("PILOT_LOG_LEVEL")
		}
		logx.Init(lvl, os.Getenv("PILOT_LOG_FORMAT"), os.Stderr)
	},
}

func Execute() error {
	return rootCmd.Execute()
}

// ExitCoder lets a RunE error carry a specific process exit code instead of
// the default 1 every other error maps to (see cmd/pilot/main.go). Most
// commands never need this — only ones with a documented multi-code exit
// contract, like `pilot network-check`'s 0/1/2 (see network_check.go).
type ExitCoder interface {
	error
	ExitCode() int
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default ~/.config/pilot/config.yaml)")
	rootCmd.PersistentFlags().StringVar(&dataDir, "data-dir", "", "data directory for the history db and target state")
	rootCmd.PersistentFlags().StringVar(&servicesDir, "services-dir", "", "shared host-services discovery directory (also $PILOT_SERVICES_DIR)")
	rootCmd.PersistentFlags().StringVar(&servicesAdoptFrom, "services-adopt-from", "", "adopt host services in place from a legacy pilot data directory")
	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", "", "diagnostic log level: debug|info|warn|error (default warn; also $PILOT_LOG_LEVEL)")

	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(doctorCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("pilot %s\n", rootCmd.Version)
	},
}

// loadConfigStrict reads the config file and returns its error instead of
// falling back to the defaults: a caller whose decision the file changes
// (vm-target's remote host) must not guess what an unreadable file said.
// A file named with --config must exist: a missing one is an error, not an
// empty config (config.LoadFile). Without --config the default location is
// read, and a missing default file is no config at all (config.Load).
// The data dir is not resolved here; use loadConfig for that.
func loadConfigStrict() (*config.Config, error) {
	if cfgFile != "" {
		return config.LoadFile(cfgFile)
	}
	return config.Load("")
}

// loadConfig reads the config file and sets cfg.DataDir by the one
// precedence every command uses: --data-dir, then $PILOT_DATA_DIR, then the
// config file's data_dir, then ~/.local/share/pilot.
func loadConfig() *config.Config {
	cfg, err := config.Load(cfgFile)
	if err != nil {
		slog.Warn("failed to load config; using defaults", "err", err)
		cfg = config.Default()
	}
	if dataDir != "" {
		cfg.DataDir = dataDir
	} else if dir := os.Getenv("PILOT_DATA_DIR"); dir != "" {
		cfg.DataDir = dir
	}
	return cfg
}
