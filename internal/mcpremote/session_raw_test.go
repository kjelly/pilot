package mcpremote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant/rawgranttest"
	"github.com/kjelly/pilot/internal/mcpwire"
)

// These tests are the wiring of the raw gate into RunSession: when the grant
// is verified and claimed relative to the ready line, what a refusal leaves
// behind, how the session ends in the trail. The verification itself (every
// way a grant can be unfit) is rawgrant's.

// rawHosts is the inventory a raw session's gate asks about hosts.
type rawHosts struct {
	mu    sync.Mutex
	hosts map[string]rawgrant.HostInfo
}

func (h *rawHosts) ResolveHost(_ context.Context, host string) (rawgrant.HostInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	info, ok := h.hosts[host]
	if !ok {
		return rawgrant.HostInfo{}, rawgrant.ErrHostNotInInventory
	}
	return info, nil
}

// hookWriter calls onWrite before the first write reaches the buffer: the
// moment the client could first see the ready line.
type hookWriter struct {
	inner   io.Writer
	once    sync.Once
	onWrite func()
}

func (w *hookWriter) Write(p []byte) (int, error) {
	w.once.Do(w.onWrite)
	return w.inner.Write(p)
}

// rawRig is a deploy node for raw session tests: one vault and data dir that
// successive sessions share, an approver, and a snapshot of one prod host.
type rawRig struct {
	t *testing.T
	// env is the environment of the session and of the snapshot it is given
	// (prod unless a test says otherwise).
	env      string
	vault    string
	data     string
	approver rawgranttest.Approver
	files    map[string]string
	digest   string
	hosts    *rawHosts
	// ansible is what the deploy node's `ansible --version` probe answers.
	ansible func(context.Context) (string, error)
}

func newRawRig(t *testing.T) *rawRig { return newRawRigFor(t, "prod") }

// newRawRigFor is a deploy node whose sessions and snapshot are for env.
func newRawRigFor(t *testing.T, env string) *rawRig {
	t.Helper()
	rawgranttest.SSHKeygen(t)
	files := sessionFiles(env)
	r := &rawRig{
		t: t, env: env, vault: t.TempDir(), data: t.TempDir(), approver: rawgranttest.NewApprover(t), files: files,
		digest: manifestFor(env, files).ContentDigest,
		hosts:  &rawHosts{hosts: map[string]rawgrant.HostInfo{"web-1": {ResolvedAddr: "192.0.2.10", RemoteUser: "ops", Become: true}}},
		ansible: func(context.Context) (string, error) {
			return "ansible [core " + ansible.DefaultSeries + ".0]", nil
		},
	}
	r.approver.InstallSigners(t, r.vault)
	return r
}

// grant signs and installs a grant for prod, host web-1 and the rig's
// snapshot, changed by spec, and returns its id.
func (r *rawRig) grant(spec rawgranttest.GrantSpec) string {
	r.t.Helper()
	if spec.Env == "" {
		spec.Env = r.env
	}
	if spec.Hosts == nil {
		spec.Hosts = []string{"web-1"}
	}
	if spec.ContentDigest == "" {
		spec.ContentDigest = r.digest
	}
	return r.approver.InstallGrant(r.t, r.vault, spec).ID
}

// session is a fresh raw session on the rig's deploy node for grant id.
func (r *rawRig) session(id string) *fakeSession {
	r.t.Helper()
	fs := newFakeSession(r.t, mcpwire.ModeRaw, r.env, nil)
	fs.cfg.VaultDir, fs.cfg.DataDir = r.vault, r.data
	fs.cfg.RawGrant = id
	fs.cfg.NewHostResolver = func(string) (rawgrant.HostResolver, error) { return r.hosts, nil }
	fs.cfg.AnsibleVersion = r.ansible
	fs.cfg.Stdin = bytes.NewReader(snapshot(r.t, r.env, r.files))
	return fs
}

func (r *rawRig) claim(id string) string {
	return filepath.Join(r.data, "mcp", "raw-claims", id+".json")
}

// trails returns every session's audit events, keyed by session id.
func (r *rawRig) trails() map[string][]rawgrant.Event {
	r.t.Helper()
	root := filepath.Join(r.data, "mcp", "audit", "raw")
	dirs, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[string][]rawgrant.Event{}
	for _, d := range dirs {
		files, err := os.ReadDir(filepath.Join(root, d.Name()))
		if err != nil {
			r.t.Fatal(err)
		}
		for _, f := range files {
			data, err := os.ReadFile(filepath.Join(root, d.Name(), f.Name()))
			if err != nil {
				r.t.Fatal(err)
			}
			var ev rawgrant.Event
			if err := json.Unmarshal(data, &ev); err != nil {
				r.t.Fatalf("%s: %v", f.Name(), err)
			}
			out[d.Name()] = append(out[d.Name()], ev)
		}
	}
	return out
}

func eventNamesOf(events []rawgrant.Event) []string {
	var names []string
	for _, e := range events {
		names = append(names, e.Event)
	}
	return names
}

// The client must not see a ready line before the deploy node has verified
// the grant, recorded session_start, claimed the grant and recorded
// grant_claimed: a ready line is the promise that the session is authorized.
func TestRunSessionRawSendsReadyOnlyAfterTheGrantIsClaimed(t *testing.T) {
	r := newRawRig(t)
	notAfter := time.Now().Add(time.Hour).Truncate(time.Second)
	id := r.grant(rawgranttest.GrantSpec{NotAfter: notAfter})
	fs := r.session(id)
	var atReady []string
	var claimed bool
	fs.cfg.Stdout = &hookWriter{inner: &fs.stdout, onWrite: func() {
		_, err := os.Stat(r.claim(id))
		claimed = err == nil
		for _, events := range r.trails() {
			atReady = eventNamesOf(events)
		}
	}}

	if err := RunSession(context.Background(), fs.cfg); err != nil {
		t.Fatalf("RunSession: %v\nstderr: %s", err, fs.stderr.String())
	}
	if !claimed || !slices.Equal(atReady, []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed}) {
		t.Fatalf("when the ready line was written the claim existed = %v and the trail was %v", claimed, atReady)
	}
	line, _, _ := strings.Cut(fs.stdout.String(), "\n")
	ready, err := mcpwire.ParseReady(line)
	if err != nil {
		t.Fatal(err)
	}
	if ready.Mode != mcpwire.ModeRaw || ready.RawGrant != id || ready.RawNotAfter != notAfter.UTC().Format(time.RFC3339) || ready.ContentDigest != r.digest {
		t.Fatalf("ready = %+v", ready)
	}
	if fs.served.Mode != mcpwire.ModeRaw || fs.served.Raw == nil || fs.served.AllowWrite {
		t.Fatalf("served = mode %q, gate %v, AllowWrite %v", fs.served.Mode, fs.served.Raw != nil, fs.served.AllowWrite)
	}
	trail := r.trails()[ready.SessionID]
	if got, want := eventNamesOf(trail), []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventSessionEnd}; !slices.Equal(got, want) {
		t.Fatalf("trail = %v, want %v", got, want)
	}
	if end := trail[len(trail)-1]; end.Reason != "client_disconnect" {
		t.Fatalf("session_end = %+v", end)
	}
	if start := trail[0]; start.ContentDigest != r.digest || start.CommitSHA != "0123456789abcdef0123456789abcdef01234567" || start.PilotBinarySHA256 == "" || start.Client.User != "tester" {
		t.Fatalf("session_start = %+v", start)
	}
	if entries, _ := os.ReadDir(fs.cfg.TmpDir); len(entries) != 0 {
		t.Fatalf("a raw session left %d entries in its tmp dir", len(entries))
	}
}

// The session's server must stop when the grant ends, whatever the maximum
// session duration is.
func TestRunSessionRawServesUnderTheGrantsDeadline(t *testing.T) {
	r := newRawRig(t)
	notAfter := time.Now().Add(20 * time.Minute).Truncate(time.Second)
	id := r.grant(rawgranttest.GrantSpec{NotAfter: notAfter})
	fs := r.session(id)
	fs.cfg.MaxSessionDuration = 12 * time.Hour
	var deadline time.Time
	var hasDeadline bool
	serve := fs.cfg.Serve
	fs.cfg.Serve = func(ctx context.Context, opts ServeOptions) error {
		deadline, hasDeadline = ctx.Deadline()
		return serve(ctx, opts)
	}
	if err := RunSession(context.Background(), fs.cfg); err != nil {
		t.Fatal(err)
	}
	if !hasDeadline || !deadline.Equal(notAfter) {
		t.Fatalf("serve deadline = %v (set %v), want the grant's not_after %v", deadline, hasDeadline, notAfter)
	}
}

// One grant, one session: the second session on the same grant is refused
// whatever happened to the first.
func TestRunSessionRawGrantIsUsedUpByTheFirstSession(t *testing.T) {
	r := newRawRig(t)
	id := r.grant(rawgranttest.GrantSpec{})
	first := r.session(id)
	if err := RunSession(context.Background(), first.cfg); err != nil {
		t.Fatalf("first: %v", err)
	}
	firstID := mustReadyID(t, first.stdout.String())

	second := r.session(id)
	err := RunSession(context.Background(), second.cfg)
	if CodeOf(err) != mcpwire.CodeRawNotAuthorized || !strings.Contains(err.Error(), rawgrant.ReasonAlreadyUsed) || !strings.Contains(err.Error(), firstID) {
		t.Fatalf("second session: %v, want RAW_NOT_AUTHORIZED %s naming session %s", err, rawgrant.ReasonAlreadyUsed, firstID)
	}
	if second.stdout.Len() != 0 || second.served.Transport != nil {
		t.Fatalf("the refused session wrote %q or served MCP", second.stdout.String())
	}
	// A new grant is a new session.
	third := r.session(r.grant(rawgranttest.GrantSpec{}))
	if err := RunSession(context.Background(), third.cfg); err != nil {
		t.Fatalf("a new grant: %v", err)
	}
}

// Every refusal is RAW_NOT_AUTHORIZED with the reason code first, sends no
// ready line, serves nothing, claims nothing, leaves no workspace and is
// recorded as session_denied. The control row proves the rig is not what
// refuses.
func TestRunSessionRawRefusalsSendNoReadyAndClaimNothing(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(r *rawRig) string // returns the grant id to ask for
		reason string
	}{
		{"the control", func(r *rawRig) string { return r.grant(rawgranttest.GrantSpec{}) }, ""},
		{"no grant is installed", func(r *rawRig) string { return rawgranttest.NewID(r.t) }, rawgrant.ReasonGrantNotFound},
		{"the grant is for another environment", func(r *rawRig) string { return r.grant(rawgranttest.GrantSpec{Env: "staging"}) }, rawgrant.ReasonEnvMismatch},
		{"the grant is for another snapshot", func(r *rawRig) string {
			return r.grant(rawgranttest.GrantSpec{ContentDigest: strings.Repeat("f", 64)})
		}, rawgrant.ReasonDigestMismatch},
		{"the grant has expired", func(r *rawRig) string {
			return r.grant(rawgranttest.GrantSpec{NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})
		}, rawgrant.ReasonExpired},
		{"the grant is not valid yet", func(r *rawRig) string {
			return r.grant(rawgranttest.GrantSpec{NotBefore: time.Now().Add(time.Hour), NotAfter: time.Now().Add(2 * time.Hour)})
		}, rawgrant.ReasonNotYetValid},
		{"the grant is for a host that is not in the inventory", func(r *rawRig) string {
			return r.grant(rawgranttest.GrantSpec{Hosts: []string{"web-1", "ghost-1"}})
		}, rawgrant.ReasonHostNotInInventory},
		{"the grant is for a host that is not reached over ssh", func(r *rawRig) string {
			r.hosts.hosts["web-1"] = rawgrant.HostInfo{Connection: "local"}
			return r.grant(rawgranttest.GrantSpec{})
		}, rawgrant.ReasonConnectionNotSSH},
		{"the deploy node runs an ansible-core series that is not supported", func(r *rawRig) string {
			r.ansible = func(context.Context) (string, error) { return "ansible [core 2.9.27]", nil }
			return r.grant(rawgranttest.GrantSpec{})
		}, rawgrant.ReasonAnsibleUnsupported},
		{"the deploy node's ansible version cannot be read", func(r *rawRig) string {
			r.ansible = func(context.Context) (string, error) { return "", errors.New("exec: ansible: not found") }
			return r.grant(rawgranttest.GrantSpec{})
		}, rawgrant.ReasonAnsibleUnsupported},
		{"the grant was signed by a key nobody approved", func(r *rawRig) string {
			stranger := rawgranttest.Approver{Key: rawgranttest.NewSigner(r.t, "stranger"), Principal: r.approver.Principal}
			return stranger.InstallGrant(r.t, r.vault, rawgranttest.GrantSpec{Env: "prod", Hosts: []string{"web-1"}, ContentDigest: r.digest}).ID
		}, rawgrant.ReasonSignatureInvalid},
		{"the deploy node has no allowed_signers", func(r *rawRig) string {
			id := r.grant(rawgranttest.GrantSpec{})
			os.Remove(rawgranttest.SignersPath(r.vault))
			return id
		}, rawgrant.ReasonNotConfigured},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRawRig(t)
			id := tc.setup(r)
			fs := r.session(id)
			err := RunSession(context.Background(), fs.cfg)
			trails := r.trails()
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("RunSession: %v", err)
				}
				return
			}
			if CodeOf(err) != mcpwire.CodeRawNotAuthorized {
				t.Fatalf("err = %v, want RAW_NOT_AUTHORIZED", err)
			}
			var e *Error
			if !errors.As(err, &e) || !strings.HasPrefix(e.Err.Error(), tc.reason) {
				t.Fatalf("message %q does not start with the reason %s", err, tc.reason)
			}
			if fs.stdout.Len() != 0 || fs.served.Transport != nil {
				t.Fatalf("a refused raw session wrote %q or served MCP", fs.stdout.String())
			}
			if _, err := os.Stat(r.claim(id)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused session left a claim: %v", err)
			}
			if entries, _ := os.ReadDir(fs.cfg.TmpDir); len(entries) != 0 {
				t.Fatalf("a refused session left %d entries", len(entries))
			}
			if len(trails) != 1 {
				t.Fatalf("%d audit directories", len(trails))
			}
			for _, events := range trails {
				if got := eventNamesOf(events); !slices.Equal(got, []string{rawgrant.EventSessionDenied}) || events[0].Reason != tc.reason {
					t.Fatalf("trail = %v (%+v), want one session_denied for %s", got, events, tc.reason)
				}
			}
		})
	}
}

// The grant and the mode go together: a raw session needs a grant id, and
// no other session takes one. Nothing is read or created before this check.
func TestRunSessionRawFlagAndModeMustAgree(t *testing.T) {
	r := newRawRig(t)
	id := r.grant(rawgranttest.GrantSpec{})

	noGrant := r.session("")
	if err := RunSession(context.Background(), noGrant.cfg); CodeOf(err) != mcpwire.CodeCommandInvalid {
		t.Fatalf("raw without a grant: %v", err)
	}
	badID := r.session("../" + strings.Repeat("a", 29))
	if err := RunSession(context.Background(), badID.cfg); CodeOf(err) != mcpwire.CodeCommandInvalid {
		t.Fatalf("raw with a path as the grant: %v", err)
	}
	noResolver := r.session(id)
	noResolver.cfg.NewHostResolver = nil
	if err := RunSession(context.Background(), noResolver.cfg); CodeOf(err) != mcpwire.CodeRuntimeError {
		t.Fatalf("raw without an inventory resolver: %v", err)
	}
	// A session that cannot tell which ansible-core it runs does not start:
	// the guard that keeps a command from being evaluated is only known to
	// hold on the supported series.
	noProbe := r.session(id)
	noProbe.cfg.AnsibleVersion = nil
	if err := RunSession(context.Background(), noProbe.cfg); CodeOf(err) != mcpwire.CodeRuntimeError || !strings.Contains(err.Error(), "ansible version") {
		t.Fatalf("raw without an ansible version probe: %v", err)
	}
	for _, mode := range []string{mcpwire.ModeObserve, mcpwire.ModeEdit} {
		other := r.session(id)
		other.cfg.Mode = mode
		if err := RunSession(context.Background(), other.cfg); CodeOf(err) != mcpwire.CodeCommandInvalid {
			t.Fatalf("%s with a grant: %v", mode, err)
		}
	}
	if entries, _ := os.ReadDir(r.data); len(entries) != 0 {
		t.Fatalf("refused requests created %v under the data dir", entries)
	}
	// The control: the same grant starts a raw session.
	ok := r.session(id)
	if err := RunSession(context.Background(), ok.cfg); err != nil {
		t.Fatalf("the grant itself is fine: %v", err)
	}
}

// Observe and edit sessions are not touched by raw mode: no gate, no grant
// files, no raw trail.
func TestRunSessionOtherModesServeWithoutAGate(t *testing.T) {
	for _, mode := range []string{mcpwire.ModeObserve, mcpwire.ModeEdit} {
		fs := newFakeSession(t, mode, "prod", nil)
		fs.cfg.Stdin = bytes.NewReader(snapshot(t, "prod", sessionFiles("prod")))
		if err := RunSession(context.Background(), fs.cfg); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if fs.served.Raw != nil || fs.served.Mode != mode {
			t.Fatalf("%s served mode %q with a gate %v", mode, fs.served.Mode, fs.served.Raw != nil)
		}
		line, _, _ := strings.Cut(fs.stdout.String(), "\n")
		ready, err := mcpwire.ParseReady(line)
		if err != nil || ready.RawGrant != "" || ready.RawNotAfter != "" {
			t.Fatalf("%s ready = %+v, %v", mode, ready, err)
		}
		if _, err := os.Stat(filepath.Join(fs.cfg.DataDir, "mcp", "audit", "raw")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s created a raw trail: %v", mode, err)
		}
	}
}

// When the deploy node cannot record session_start, the session does not
// claim the grant and does not become ready: a session that cannot be
// audited does not exist.
func TestRunSessionRawWithoutATrailNeitherClaimsNorStarts(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	r := newRawRig(t)
	id := r.grant(rawgranttest.GrantSpec{})
	root := filepath.Join(r.data, "mcp", "audit", "raw")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o500); err != nil { // sessions cannot create their directory
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o700) })

	fs := r.session(id)
	err := RunSession(context.Background(), fs.cfg)
	if err == nil || CodeOf(err) == mcpwire.CodeRawNotAuthorized {
		t.Fatalf("err = %v, want a runtime failure (the grant was not refused)", err)
	}
	if fs.stdout.Len() != 0 || fs.served.Transport != nil {
		t.Fatalf("a session without a trail wrote %q or served MCP", fs.stdout.String())
	}
	if _, err := os.Stat(r.claim(id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a session without a trail claimed the grant: %v", err)
	}

	// The control: with the directory writable the same grant starts.
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	ok := r.session(id)
	if err := RunSession(context.Background(), ok.cfg); err != nil {
		t.Fatalf("with a writable trail: %v", err)
	}
}

func TestRawEndReason(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		name     string
		parent   context.Context
		serveErr error
		want     string
	}{
		{"the agent closed the connection", context.Background(), nil, "client_disconnect"},
		{"end of input", context.Background(), io.EOF, "client_disconnect"},
		{"the session ran out of time", context.Background(), context.DeadlineExceeded, "max_duration"},
		{"this process was told to stop", cancelled, context.Canceled, "shutdown"},
		{"cancelled without the process being stopped", context.Background(), context.Canceled, "client_disconnect"},
		{"the server failed", context.Background(), errors.New("boom"), "error"},
	}
	for _, tc := range cases {
		if got := rawEndReason(tc.parent, tc.serveErr); got != tc.want {
			t.Errorf("%s: rawEndReason = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Raw mode is available in sandbox, staging and prod under the same signed,
// single-use grant rules, and the environment is what binds a grant to its
// session (issue #633): for every pair (the grant's environment, the
// session's environment) only the diagonal serves; every other pair is
// refused as RAW_NOT_AUTHORIZED env_mismatch before anything is sent, served
// or claimed, and the grant is still there for the session it was meant for.
// Everything is temporary and generated for the test: no real environment,
// vault or key is read.
func TestRunSessionRawEnvironmentMatrix(t *testing.T) {
	envs := []string{"sandbox", "staging", "prod"}
	for _, grantEnv := range envs {
		for _, sessionEnv := range envs {
			t.Run("grant_"+grantEnv+"/session_"+sessionEnv, func(t *testing.T) {
				r := newRawRigFor(t, sessionEnv)
				id := r.grant(rawgranttest.GrantSpec{Env: grantEnv})
				fs := r.session(id)
				err := RunSession(context.Background(), fs.cfg)
				if grantEnv == sessionEnv {
					if err != nil {
						t.Fatalf("a %s grant for a %s session: %v\nstderr: %s", grantEnv, sessionEnv, err, fs.stderr.String())
					}
					ready := mustReadyID(t, fs.stdout.String())
					if fs.served.Mode != mcpwire.ModeRaw || fs.served.Raw == nil || fs.served.AllowWrite {
						t.Fatalf("served = mode %q, gate %v, AllowWrite %v", fs.served.Mode, fs.served.Raw != nil, fs.served.AllowWrite)
					}
					trail := r.trails()[ready]
					if len(trail) == 0 || trail[0].Env != sessionEnv {
						t.Fatalf("the trail does not record the environment %s: %+v", sessionEnv, trail)
					}
					return
				}
				if CodeOf(err) != mcpwire.CodeRawNotAuthorized {
					t.Fatalf("err = %v, want RAW_NOT_AUTHORIZED", err)
				}
				var e *Error
				if !errors.As(err, &e) || !strings.HasPrefix(e.Err.Error(), rawgrant.ReasonEnvMismatch) {
					t.Fatalf("message %q does not start with %s", err, rawgrant.ReasonEnvMismatch)
				}
				if fs.stdout.Len() != 0 || fs.served.Transport != nil {
					t.Fatalf("a refused raw session wrote %q or served MCP", fs.stdout.String())
				}
				if _, err := os.Stat(r.claim(id)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a refused session left a claim: %v", err)
				}
				for _, events := range r.trails() {
					if got := eventNamesOf(events); !slices.Equal(got, []string{rawgrant.EventSessionDenied}) {
						t.Fatalf("trail = %v, want one session_denied", got)
					}
				}
			})
		}
	}
}

// A grant that is signed for prod is not a key to staging or sandbox, and the
// other way around, including when both environments' snapshots have the same
// content: the snapshot digest does not stand in for the environment.
func TestRunSessionRawGrantOfOneEnvironmentNeverServesAnother(t *testing.T) {
	for _, pair := range [][2]string{{"prod", "sandbox"}, {"sandbox", "prod"}, {"prod", "staging"}, {"staging", "prod"}} {
		grantEnv, sessionEnv := pair[0], pair[1]
		r := newRawRigFor(t, sessionEnv)
		id := r.grant(rawgranttest.GrantSpec{Env: grantEnv, ContentDigest: r.digest})
		fs := r.session(id)
		err := RunSession(context.Background(), fs.cfg)
		if CodeOf(err) != mcpwire.CodeRawNotAuthorized || !strings.Contains(err.Error(), rawgrant.ReasonEnvMismatch) {
			t.Errorf("a %s grant for a %s session: %v", grantEnv, sessionEnv, err)
		}
	}
}
