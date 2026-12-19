package mcpremote

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
	"github.com/kjelly/pilot/internal/mcpwire"
	"github.com/kjelly/pilot/internal/statefile"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Session states recorded for edit sessions.
const (
	stateServing = "serving"
	stateEnded   = "ended"
)

// SessionState is an edit session's session.json.
type SessionState struct {
	ID                string            `json:"id"`
	Mode              string            `json:"mode"`
	Env               string            `json:"env"`
	State             string            `json:"state"`
	CreatedAt         time.Time         `json:"created_at"`
	EndedAt           time.Time         `json:"ended_at,omitempty"`
	Source            mcpwire.Source    `json:"source"`
	ClientUser        string            `json:"client_user"`
	ContentDigest     string            `json:"content_digest"`
	SourceFiles       map[string]string `json:"source_files"`
	Baseline          map[string]string `json:"baseline"`
	PilotBinarySHA256 string            `json:"pilot_binary_sha256"`
}

func sessionStore(dir string) (*statefile.Store[SessionState], error) {
	return statefile.New[SessionState](dir, "session.json", 1, "mcp session")
}

func loadSession(dir string) (SessionState, bool, error) {
	store, err := sessionStore(dir)
	if err != nil {
		return SessionState{}, false, err
	}
	states, err := store.Load()
	if err != nil {
		return SessionState{}, false, err
	}
	if len(states) != 1 {
		return SessionState{}, false, nil
	}
	return states[0], true, nil
}

func saveSession(dir string, st SessionState) error {
	store, err := sessionStore(dir)
	if err != nil {
		return err
	}
	return store.Save([]SessionState{st})
}

// RunSession is `pilot mcp remote session`: read and validate the
// snapshot, build the workspace, print the ready line, then serve MCP on
// the rest of stdin/stdout until the client disconnects.
func RunSession(ctx context.Context, cfg *Config) error {
	if !mcpwire.ValidMode(cfg.Mode) {
		return errorf(mcpwire.CodeCommandInvalid, "invalid --mode %q", cfg.Mode)
	}
	if !mcpwire.ValidEnv(cfg.Env) {
		return errorf(mcpwire.CodeCommandInvalid, "invalid --env %q", cfg.Env)
	}
	// A grant belongs to a raw session and to nothing else: pilot mcp remote
	// repeats the check the flags already made, so that no other caller of
	// RunSession can hand a grant to a session that will not use it, or start
	// a raw session without one.
	if cfg.Mode == mcpwire.ModeRaw {
		if !mcpwire.ValidGrantID(cfg.RawGrant) {
			return errorf(mcpwire.CodeCommandInvalid, "--mode raw needs --raw-grant <id> (32 lowercase hexadecimal characters)")
		}
		if cfg.NewHostResolver == nil {
			return errorf(mcpwire.CodeRuntimeError, "raw mode is not configured: no inventory resolver")
		}
		if cfg.AnsibleVersion == nil {
			return errorf(mcpwire.CodeRuntimeError, "raw mode is not configured: no ansible version probe")
		}
	} else if cfg.RawGrant != "" {
		return errorf(mcpwire.CodeCommandInvalid, "--raw-grant is only valid with --mode %s", mcpwire.ModeRaw)
	}
	id, err := newSessionID()
	if err != nil {
		return errorf(mcpwire.CodeRuntimeError, "session id: %v", err)
	}
	parent := cfg.TmpDir
	if cfg.Mode == mcpwire.ModeEdit {
		parent = cfg.sessionsRoot()
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return errorf(mcpwire.CodeRuntimeError, "create %s: %v", parent, err)
	}
	dir := filepath.Join(parent, id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return errorf(mcpwire.CodeRuntimeError, "create session directory: %v", err)
	}
	lock, err := tryLock(filepath.Join(dir, ".lock"))
	if err != nil || lock == nil {
		os.RemoveAll(dir)
		if err == nil {
			err = errors.New("another process holds its lock")
		}
		return errorf(mcpwire.CodeRuntimeError, "lock session directory: %v", err)
	}
	defer lock.Close()
	if cfg.Mode == mcpwire.ModeEdit {
		CollectEditSessions(cfg)
	}

	ready := false
	defer func() {
		if !ready {
			os.RemoveAll(dir)
		}
	}()

	br := bufio.NewReaderSize(cfg.Stdin, 64<<10)
	source := filepath.Join(dir, "source")
	manifest, err := ReadSnapshot(br, source, cfg.Env)
	if err != nil {
		return err
	}
	paths := make([]string, 0, len(manifest.Files))
	sourceFiles := make(map[string]string, len(manifest.Files))
	for _, f := range manifest.Files {
		paths = append(paths, f.Path)
		sourceFiles[f.Path] = f.SHA256
	}
	sort.Strings(paths)
	if err := checkSnapshotContent(cfg, source, cfg.Env, paths); err != nil {
		return err
	}

	work := filepath.Join(dir, "work")
	configDir, err := buildWorkspace(cfg, source, work)
	if err != nil {
		return err
	}
	if err := cfg.GenerateInventory(configDir, cfg.Stderr); err != nil {
		return errorf(mcpwire.CodeWorkspaceInvalid, "generate inventory: %v", err)
	}

	binarySum, err := BinarySHA256()
	if err != nil {
		return errorf(mcpwire.CodeRuntimeError, "hash pilot binary: %v", err)
	}
	state := SessionState{
		ID: id, Mode: cfg.Mode, Env: cfg.Env, State: stateServing, CreatedAt: cfg.now().UTC(),
		Source: manifest.Source, ClientUser: manifest.ClientUser, ContentDigest: manifest.ContentDigest,
		SourceFiles: sourceFiles, PilotBinarySHA256: binarySum,
	}
	if cfg.Mode == mcpwire.ModeEdit {
		baseline, err := hashTree(work)
		if err != nil {
			return errorf(mcpwire.CodeRuntimeError, "record baseline: %v", err)
		}
		state.Baseline = baseline
		if err := saveSession(dir, state); err != nil {
			return errorf(mcpwire.CodeRuntimeError, "save session: %v", err)
		}
	}

	// Everything that can still fail at startup happens before the ready
	// line, so the client sees a startup failure, not a session that ends.
	if err := os.MkdirAll(cfg.auditDir(), 0o700); err != nil {
		return errorf(mcpwire.CodeRuntimeError, "create audit directory: %v", err)
	}

	// A raw session is authorized here, after the snapshot (the grant names
	// its digest) and before the ready line: the grant is verified, the
	// start recorded and the grant claimed, or the session does not exist and
	// the client never sees a ready line. Verification reads only files on
	// the deploy node and the inventory generated from the snapshot, never
	// anything the client sent besides the snapshot the grant must match.
	var gate *rawgrant.Gate
	if cfg.Mode == mcpwire.ModeRaw {
		if gate, err = startRawGate(ctx, cfg, id, manifest, binarySum, filepath.Join(configDir, "inventory.yml")); err != nil {
			return err
		}
	}
	endGate := func(why string) {
		if gate == nil {
			return
		}
		if err := gate.End(why); err != nil {
			fmt.Fprintf(cfg.Stderr, "pilot mcp remote: session %s: the audit trail is incomplete: %v\n", id, err)
		}
	}

	hello := mcpwire.Ready{
		Protocol: mcpwire.Protocol, SessionID: id, Mode: cfg.Mode, Env: cfg.Env,
		CommitSHA: manifest.Source.CommitSHA, ContentDigest: manifest.ContentDigest,
		Files: len(manifest.Files), PilotBinarySHA256: binarySum,
	}
	if gate != nil {
		hello.RawGrant, hello.RawNotAfter = gate.GrantID(), gate.NotAfter().UTC().Format(time.RFC3339)
	}
	line, err := mcpwire.FormatReady(hello)
	if err != nil {
		endGate("error")
		return errorf(mcpwire.CodeRuntimeError, "ready line: %v", err)
	}
	if _, err := io.WriteString(cfg.Stdout, line); err != nil {
		endGate("error")
		return errorf(mcpwire.CodeRuntimeError, "write ready line: %v", err)
	}
	ready = true
	if gate != nil {
		fmt.Fprintf(cfg.Stderr, "pilot mcp remote: session %s ready (%s, %s, commit %s, grant %s until %s)\n", id, cfg.Mode, cfg.Env, manifest.Source.CommitSHA, hello.RawGrant, hello.RawNotAfter)
	} else {
		fmt.Fprintf(cfg.Stderr, "pilot mcp remote: session %s ready (%s, %s, commit %s)\n", id, cfg.Mode, cfg.Env, manifest.Source.CommitSHA)
	}

	serveCtx := ctx
	if cfg.MaxSessionDuration > 0 {
		var cancel context.CancelFunc
		serveCtx, cancel = context.WithTimeout(ctx, cfg.MaxSessionDuration)
		defer cancel()
	}
	if gate != nil {
		// A raw session ends when its grant does, whatever the maximum
		// session duration is.
		var cancel context.CancelFunc
		serveCtx, cancel = context.WithDeadline(serveCtx, gate.NotAfter())
		defer cancel()
	}
	serveErr := cfg.Serve(serveCtx, ServeOptions{
		Environment: cfg.Env, ConfigRevision: manifest.Source.CommitSHA,
		Dir:               configDir,
		AuditDir:          cfg.auditDir(),
		DiagnoseInventory: filepath.Join(configDir, "inventory.yml"),
		AllowWrite:        cfg.Mode == mcpwire.ModeEdit,
		Mode:              cfg.Mode,
		Raw:               gate,
		Transport:         &mcp.IOTransport{Reader: io.NopCloser(br), Writer: nopWriteCloser{cfg.Stdout}},
	})
	endGate(rawEndReason(ctx, serveErr))
	finishSession(cfg, dir, state)
	if serveErr != nil && !errors.Is(serveErr, io.EOF) && !errors.Is(serveErr, context.Canceled) {
		if errors.Is(serveErr, context.DeadlineExceeded) {
			fmt.Fprintf(cfg.Stderr, "pilot mcp remote: session %s reached --max-session-duration\n", id)
			return nil
		}
		return errorf(mcpwire.CodeRuntimeError, "serve: %v", serveErr)
	}
	return nil
}

// startRawGate verifies and claims the session's grant (rawgrant.Start) and
// maps a refusal to the wire error a client reads as "the deploy node did not
// authorize this": RAW_NOT_AUTHORIZED with the reason code first. A failure to
// record the trail or to claim is not a refusal of the grant, but the session
// does not start either.
func startRawGate(ctx context.Context, cfg *Config, id string, manifest *mcpwire.Manifest, binarySum, inventory string) (*rawgrant.Gate, error) {
	hosts, err := cfg.NewHostResolver(inventory)
	if err != nil {
		return nil, errorf(mcpwire.CodeRuntimeError, "raw session not started: inventory resolver: %v", err)
	}
	gate, err := rawgrant.Start(ctx, rawgrant.Config{
		Env: cfg.Env, SessionID: id, GrantID: cfg.RawGrant,
		ContentDigest: manifest.ContentDigest, CommitSHA: manifest.Source.CommitSHA,
		PilotBinarySHA256: binarySum, ClientUser: manifest.ClientUser,
		VaultDir: cfg.VaultDir, DataDir: cfg.DataDir, Hosts: hosts, AnsibleVersion: cfg.AnsibleVersion, Now: cfg.Now,
	})
	if err == nil {
		return gate, nil
	}
	var deny *rawgrant.DenyError
	if errors.As(err, &deny) {
		msg := deny.Error()
		if deny.AuditErr != nil {
			msg += " (the refusal could not be recorded: " + deny.AuditErr.Error() + ")"
		}
		return nil, errorf(mcpwire.CodeRawNotAuthorized, "%s", msg)
	}
	return nil, errorf(mcpwire.CodeRuntimeError, "raw session not started: %v", err)
}

// rawEndReason is why a raw session's trail says it ended: the agent
// disconnected, the session ran out of time (the maximum duration or the
// grant's end), this process was told to stop, or the server failed.
func rawEndReason(parent context.Context, serveErr error) string {
	switch {
	case serveErr == nil, errors.Is(serveErr, io.EOF):
		return "client_disconnect"
	case errors.Is(serveErr, context.DeadlineExceeded):
		return "max_duration"
	case errors.Is(serveErr, context.Canceled):
		if parent.Err() != nil {
			return "shutdown"
		}
		return "client_disconnect"
	default:
		return "error"
	}
}

// checkSnapshotContent runs the checks on a snapshot's files once they are
// on disk (§6.2): every host's env, the path scope and the secret policy.
// `changes` runs the same checks on the next snapshot (computeChanges).
func checkSnapshotContent(cfg *Config, root, env string, paths []string) error {
	if err := CheckHostsEnv(root, env); err != nil {
		return err
	}
	if err := CheckPathScope(root, paths); err != nil {
		return err
	}
	return CheckSecretPolicy(cfg.PilotRoot, root)
}

// finishSession removes an observe session, and an edit session with
// nothing to export; an edit session with changes is kept as ended.
func finishSession(cfg *Config, dir string, state SessionState) {
	if cfg.Mode != mcpwire.ModeEdit {
		os.RemoveAll(dir)
		return
	}
	if err := endEditSession(cfg, dir, state); err != nil {
		slog.Warn("mcp remote: finish edit session", "session", state.ID, "err", err)
	}
}

// endEditSession deletes dir when the work tree has no change against the
// baseline; otherwise it records the session as ended. A session whose
// changes cannot be computed or exported is kept as ended too, so
// `changes` reports why instead of the edit vanishing or the session
// staying in serving.
func endEditSession(cfg *Config, dir string, state SessionState) error {
	changes, _, err := computeChanges(cfg, dir, state)
	switch {
	case err == nil && len(changes) == 0:
		return os.RemoveAll(dir)
	case err != nil && CodeOf(err) != mcpwire.CodeChangesetInvalid:
		slog.Warn("mcp remote: compute edit session changes", "session", state.ID, "err", err)
	}
	state.State = stateEnded
	state.EndedAt = cfg.now().UTC()
	return saveSession(dir, state)
}
