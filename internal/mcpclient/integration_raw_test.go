package mcpclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant/rawgranttest"
	"github.com/kjelly/pilot/internal/mcpwire"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// These tests run a raw session the way an operator would: the approver signs
// a grant for the snapshot Doctor reports, the grant is installed under the
// deploy node's .vault, and pilot-mcp connects with --raw-grant to a real sshd
// whose "docker" execs the real pilot binary. The managed host is that same
// sshd, so pilot_diagnose_run runs a real Ansible command module over real ssh.

// rawHostsYML is a prod hosts.yml whose hosts are the test sshd itself, each
// under its own inventory name.
func (n *deployNode) rawHostsYML(extra string, names ...string) string {
	return n.rawHostsYMLFor("prod", extra, names...)
}

// rawHostsYMLFor is rawHostsYML for hosts of environment env.
func (n *deployNode) rawHostsYMLFor(env, extra string, names ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "vars:\n  ansible_ssh_private_key_file: %q\n", n.clientKey)
	b.WriteString("  ansible_ssh_common_args: \"-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes\"\n")
	b.WriteString("  ansible_ssh_pipelining: \"true\"\n  ansible_ssh_transfer_method: piped\nhosts:\n")
	for _, name := range names {
		fmt.Fprintf(&b, "  %s:\n    ansible_host: \"127.0.0.1\"\n    ansible_port: \"%d\"\n    ansible_user: %s\n    roles: [docker]\n    env: %s\n%s", name, n.sshPort, n.user, env, extra)
	}
	return b.String()
}

func (n *deployNode) vault(env string) string { return filepath.Join(n.envRoot, env, ".vault") }

func (n *deployNode) dataDir(env string) string { return filepath.Join(n.envRoot, env, ".pilot-data") }

// writableVault lets the test install grants into env's .vault, which the
// node otherwise makes read-only.
func (n *deployNode) writableVault(t *testing.T, env string) {
	t.Helper()
	if err := os.Chmod(n.vault(env), 0o700); err != nil {
		t.Fatal(err)
	}
}

func requireAnsible(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"ansible", "ansible-inventory", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("PILOT_REQUIRE_SSHD_TESTS") == "1" {
				t.Fatalf("%s is required for the raw-mode tests: %v", tool, err)
			}
			t.Skipf("%s is not installed", tool)
		}
	}
}

// rawIT is a deploy node with a raw profile, the content digest of its
// snapshot and an approver whose key the node trusts.
type rawIT struct {
	t *testing.T
	// env is the environment of the session (prod unless rawOpt says so).
	env     string
	node    *deployNode
	repo    string
	profile Profile
	ap      rawgranttest.Approver
	digest  string
	commit  string
}

type rawOpt struct {
	// env is the session's environment; "" is prod.
	env         string
	hostsExtra  string
	hosts       []string
	noSigners   bool
	extraSource map[string]string
}

func newRawIT(t *testing.T, opt rawOpt) *rawIT {
	t.Helper()
	requireAnsible(t)
	allowLocalRepos(t)
	node := startDeployNode(t, false)
	hosts := opt.hosts
	if hosts == nil {
		hosts = []string{"web-1", "web-2"}
	}
	env := opt.env
	if env == "" {
		env = "prod"
	}
	files := map[string]string{env + "/hosts.yml": node.rawHostsYMLFor(env, opt.hostsExtra, hosts...)}
	for k, v := range opt.extraSource {
		files[k] = v
	}
	r := &rawIT{t: t, env: env, node: node, repo: itRepo(t, files), ap: rawgranttest.NewApprover(t)}
	r.profile = node.profileFor(r.repo, env, mcpwire.ModeRaw, env)
	node.writableVault(t, env)
	if !opt.noSigners {
		r.ap.InstallSigners(t, node.vault(env))
	}
	// What an operator does first: ask the deploy node's image which snapshot
	// the grant has to pin.
	rep := Doctor(context.Background(), &Options{ProfileName: "raw-doctor", Profile: r.profile, Stderr: io.Discard,
		CacheDir: t.TempDir(), StatePath: filepath.Join(t.TempDir(), "s.jsonl"), ClientVersion: "it"})
	if !rep.OK() || rep.ContentDigest == "" || rep.CommitSHA == "" {
		data, _ := json.MarshalIndent(rep, "", "  ")
		t.Fatalf("doctor of the raw profile:\n%s", data)
	}
	r.digest, r.commit = rep.ContentDigest, rep.CommitSHA
	return r
}

// grant signs and installs a grant for prod and web-1 over the doctor's
// snapshot, changed by spec, in env's vault.
func (r *rawIT) grant(spec rawgranttest.GrantSpec) string {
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
	return r.ap.InstallGrant(r.t, r.node.vault(r.env), spec).ID
}

func (r *rawIT) auditRoot() string {
	return filepath.Join(r.node.dataDir(r.env), "mcp", "audit", "raw")
}

func (r *rawIT) claim(id string) string {
	return filepath.Join(r.node.dataDir(r.env), "mcp", "raw-claims", id+".json")
}

// trails reads every session's trail on the deploy node, in file order.
func (r *rawIT) trails() map[string][]rawgrant.Event {
	r.t.Helper()
	dirs, err := os.ReadDir(r.auditRoot())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[string][]rawgrant.Event{}
	for _, d := range dirs {
		out[d.Name()] = r.trail(d.Name())
	}
	return out
}

func (r *rawIT) trail(session string) []rawgrant.Event {
	r.t.Helper()
	files, err := os.ReadDir(filepath.Join(r.auditRoot(), session))
	if err != nil {
		r.t.Fatal(err)
	}
	var events []rawgrant.Event
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(r.auditRoot(), session, f.Name()))
		if err != nil {
			r.t.Fatal(err)
		}
		var ev rawgrant.Event
		if err := json.Unmarshal(data, &ev); err != nil {
			r.t.Fatalf("%s: %v", f.Name(), err)
		}
		events = append(events, ev)
	}
	return events
}

func eventNames(events []rawgrant.Event) []string {
	var names []string
	for _, e := range events {
		names = append(names, e.Event)
	}
	return names
}

// soleTrail is the trail of the only session the node has seen.
func (r *rawIT) soleTrail() (string, []rawgrant.Event) {
	r.t.Helper()
	trails := r.trails()
	if len(trails) != 1 {
		r.t.Fatalf("%d session trails, want 1", len(trails))
	}
	for id, events := range trails {
		return id, events
	}
	return "", nil
}

// refused connects with grant and returns the error pilot-mcp ends with; the
// agent's stdout must stay empty.
func (r *rawIT) refused(grant string) (*Error, string) {
	r.t.Helper()
	var stdout, stderr bytes.Buffer
	o := &Options{ProfileName: "raw", Profile: r.profile, RawGrant: grant, Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr,
		CacheDir: r.t.TempDir(), StatePath: filepath.Join(r.t.TempDir(), "s.jsonl"), ClientVersion: "it", ClientUser: "tester"}
	err := Connect(context.Background(), o)
	var e *Error
	if !errors.As(err, &e) {
		r.t.Fatalf("Connect = %v, want an *Error\nstderr: %s", err, stderr.String())
	}
	if stdout.Len() != 0 {
		r.t.Fatalf("agent stdout = %q, want nothing from a refused session", stdout.String())
	}
	return e, stderr.String()
}

func (r *rawIT) wantNotAuthorized(grant, reason string) {
	r.t.Helper()
	e, stderr := r.refused(grant)
	if e.Code != CodeRemoteRejected || e.RemoteCode != mcpwire.CodeRawNotAuthorized || e.ExitCode() != 6 || !strings.Contains(e.Msg, reason) {
		r.t.Fatalf("err = %#v, want REMOTE_REJECTED / RAW_NOT_AUTHORIZED / exit 6 naming %s\nstderr: %s", e, reason, stderr)
	}
}

// runTool calls pilot_diagnose_run.
func runTool(t *testing.T, s *mcp.ClientSession, host, command string) *mcp.CallToolResult {
	t.Helper()
	return callTool(t, s, mcpwire.DiagnoseRunTool, map[string]any{"host": host, "command": command})
}

// randomSentinel is a value that exists only in this process and in what the
// test makes of it.
func randomSentinel(t *testing.T, prefix string) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return prefix + "-" + hex.EncodeToString(b)
}

// A raw session end to end: the approver's grant lets the agent run commands
// on the granted host over real ssh, every call is in the deploy node's trail
// from before it ran to after it ended, a host outside the grant is refused
// and recorded, and nothing a command printed is written on the deploy node.
func TestIntegrationRawAuthorizedSession(t *testing.T) {
	r := newRawIT(t, rawOpt{})
	sentinel := randomSentinel(t, "printed")
	script := filepath.Join(t.TempDir(), "print.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho "+sentinel+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(time.Hour).Truncate(time.Second)
	id := r.grant(rawgranttest.GrantSpec{NotAfter: notAfter})

	ls := connectLiveGrant(t, r.profile, "prod-raw", id)
	names := toolNames(t, ls.mcp)
	if err := mcpwire.CheckTools(mcpwire.ModeRaw, names); err != nil {
		t.Fatal(err)
	}
	for name := range names {
		if strings.HasPrefix(name, "pilot_repair_") || name == "pilot_edit_apply" || name == "pilot_diagnose_snmp_probe" {
			t.Fatalf("a raw session lists %s", name)
		}
	}

	whoami := runTool(t, ls.mcp, "web-1", "id -un")
	if whoami.IsError {
		t.Fatalf("id -un: %s\nremote stderr: %s", resultText(whoami), ls.stderr.String())
	}
	out := structured(t, whoami)
	if out["stdout"] != r.node.user || out["rc"] != float64(0) || out["rc_known"] != true || out["outcome"] != "completed" ||
		out["configured_remote_user"] != r.node.user || out["audit_status"] != "persisted" || out["raw_call_id"] == "" {
		t.Fatalf("id -un response = %v", out)
	}
	if _, has := out["audit_directory"]; has {
		t.Fatalf("response names an audit directory: %v", out)
	}

	failed := structured(t, runTool(t, ls.mcp, "web-1", "false"))
	if failed["rc"] != float64(1) || failed["rc_known"] != true || failed["audit_status"] != "persisted" {
		t.Fatalf("false response = %v", failed)
	}

	printed := runTool(t, ls.mcp, "web-1", script)
	if printed.IsError || structured(t, printed)["stdout"] != sentinel {
		t.Fatalf("the agent did not get the command's output: %s", resultText(printed))
	}

	denied := runTool(t, ls.mcp, "web-2", "id -un")
	if !denied.IsError || !strings.Contains(resultText(denied), "raw_not_authorized") || !strings.Contains(resultText(denied), rawgrant.ReasonHostNotGranted) {
		t.Fatalf("a host outside the grant: %s", resultText(denied))
	}
	ls.end(t)

	sid, events := r.soleTrail()
	want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed,
		rawgrant.EventCallStart, rawgrant.EventCallEnd, rawgrant.EventCallStart, rawgrant.EventCallEnd, rawgrant.EventCallStart, rawgrant.EventCallEnd,
		rawgrant.EventCallDenied, rawgrant.EventSessionEnd}
	if got := eventNames(events); !slices.Equal(got, want) {
		t.Fatalf("trail = %v, want %v", got, want)
	}
	start := events[0]
	if start.SessionID != sid || start.Grant.ID != id || start.ContentDigest != r.digest || start.CommitSHA != r.commit || start.Client.User != "tester" || start.Client.Verified {
		t.Fatalf("session_start = %+v", start)
	}
	if end := events[len(events)-1]; end.Reason != "client_disconnect" {
		t.Fatalf("session_end = %+v", end)
	}
	if d := events[8]; d.Reason != rawgrant.ReasonHostNotGranted || d.Target == nil || d.Target.Host != "web-2" {
		t.Fatalf("call_denied = %+v", d)
	}
	results := []string{rawgrant.OutcomeCompleted, rawgrant.OutcomeCommandNonzero, rawgrant.OutcomeCompleted}
	for i, idx := range []int{3, 5, 7} {
		res := events[idx].Result
		if res == nil || res.Outcome != results[i] || events[idx].CallID != events[idx-1].CallID || events[idx-1].Target == nil || events[idx-1].Target.Host != "web-1" {
			t.Fatalf("call %d: start %+v end %+v", i, events[idx-1], events[idx])
		}
	}
	if res := events[7].Result; res.StdoutBytes != len(sentinel) || res.RC != 0 || !res.RCKnown {
		t.Fatalf("the script's call_end = %+v", res)
	}
	claim, err := os.ReadFile(r.claim(id))
	if err != nil || !strings.Contains(string(claim), sid) {
		t.Fatalf("claim = %q, %v: it must name the session %s", claim, err, sid)
	}

	// What the commands printed is the agent's alone: nothing on the deploy
	// node (the trail, the claim, ansible.log, docker's log, sshd's log) has it.
	assertMarkerAbsent(t, r.node, sentinel)
}

// One grant is one session: after the first session ended, the second is
// refused, says so with the first session's id, and runs nothing.
func TestIntegrationRawGrantIsUsedUpByTheFirstSession(t *testing.T) {
	r := newRawIT(t, rawOpt{})
	id := r.grant(rawgranttest.GrantSpec{})
	ls := connectLiveGrant(t, r.profile, "prod-raw", id)
	if res := runTool(t, ls.mcp, "web-1", "id -un"); res.IsError {
		t.Fatalf("first session: %s", resultText(res))
	}
	ls.end(t)
	firstID, first := r.soleTrail()
	claimBefore, err := os.ReadFile(r.claim(id))
	if err != nil {
		t.Fatal(err)
	}

	e, stderr := r.refused(id)
	if e.Code != CodeRemoteRejected || e.RemoteCode != mcpwire.CodeRawNotAuthorized || e.ExitCode() != 6 ||
		!strings.Contains(e.Msg, rawgrant.ReasonAlreadyUsed) || !strings.Contains(e.Msg, firstID) {
		t.Fatalf("err = %#v\nstderr: %s", e, stderr)
	}
	trails := r.trails()
	if len(trails) != 2 {
		t.Fatalf("%d trails, want the first session's and the refused one's", len(trails))
	}
	for sid, events := range trails {
		if sid == firstID {
			if !slices.Equal(eventNames(events), eventNames(first)) {
				t.Fatalf("the first session's trail changed: %v", eventNames(events))
			}
			continue
		}
		// The claim is the last thing a start does, so the refusal follows
		// session_start; there is no grant_claimed and no call.
		if got := eventNames(events); !slices.Equal(got, []string{rawgrant.EventSessionStart, rawgrant.EventSessionDenied}) || events[1].Reason != rawgrant.ReasonAlreadyUsed {
			t.Fatalf("the second session's trail = %v (%+v)", got, events)
		}
	}
	if claimAfter, _ := os.ReadFile(r.claim(id)); !bytes.Equal(claimBefore, claimAfter) {
		t.Fatal("the refused session changed the claim")
	}
}

// Every way a grant can be unfit is refused before the agent sees anything:
// no ready line, no tools, no claim, one session_denied with the reason. The
// control row proves the setup is not what refuses.
func TestIntegrationRawRefusalsSendNothingAndClaimNothing(t *testing.T) {
	cases := []struct {
		name   string
		opt    rawOpt
		setup  func(r *rawIT) string // returns the grant id the client asks for
		reason string
	}{
		{"the control", rawOpt{}, func(r *rawIT) string { return r.grant(rawgranttest.GrantSpec{}) }, ""},
		{"the client asks for a grant nobody installed", rawOpt{}, func(r *rawIT) string { return rawgranttest.NewID(r.t) }, rawgrant.ReasonGrantNotFound},
		{"the deploy node has no raw mode configured", rawOpt{noSigners: true}, func(r *rawIT) string { return rawgranttest.NewID(r.t) }, rawgrant.ReasonNotConfigured},
		{"the grant has no signature", rawOpt{}, func(r *rawIT) string {
			id := r.grant(rawgranttest.GrantSpec{})
			if err := os.Remove(rawgranttest.SigPath(r.node.vault("prod"), id)); err != nil {
				r.t.Fatal(err)
			}
			return id
		}, rawgrant.ReasonGrantNotFound},
		{"the grant was signed by a key the node does not trust", rawOpt{}, func(r *rawIT) string {
			stranger := rawgranttest.Approver{Key: rawgranttest.NewSigner(r.t, "stranger"), Principal: r.ap.Principal}
			return stranger.InstallGrant(r.t, r.node.vault("prod"), rawgranttest.GrantSpec{Env: "prod", Hosts: []string{"web-1"}, ContentDigest: r.digest}).ID
		}, rawgrant.ReasonSignatureInvalid},
		{"the grant names another host than the one that was signed", rawOpt{}, func(r *rawIT) string {
			id := r.grant(rawgranttest.GrantSpec{})
			p := rawgranttest.GrantPath(r.node.vault("prod"), id)
			data, _ := os.ReadFile(p)
			if err := os.WriteFile(p, bytes.Replace(data, []byte(`"web-1"`), []byte(`"web-2"`), 1), 0o644); err != nil {
				r.t.Fatal(err)
			}
			return id
		}, rawgrant.ReasonSignatureInvalid},
		{"the grant has expired", rawOpt{}, func(r *rawIT) string {
			return r.grant(rawgranttest.GrantSpec{NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})
		}, rawgrant.ReasonExpired},
		{"the grant is not valid yet", rawOpt{}, func(r *rawIT) string {
			return r.grant(rawgranttest.GrantSpec{NotBefore: time.Now().Add(time.Hour), NotAfter: time.Now().Add(2 * time.Hour)})
		}, rawgrant.ReasonNotYetValid},
		{"the grant is for another environment", rawOpt{}, func(r *rawIT) string { return r.grant(rawgranttest.GrantSpec{Env: "staging"}) }, rawgrant.ReasonEnvMismatch},
		{"the grant is installed in another environment's vault only", rawOpt{}, func(r *rawIT) string {
			r.node.writableVault(r.t, "staging")
			r.ap.InstallSigners(r.t, r.node.vault("staging"))
			return r.ap.InstallGrant(r.t, r.node.vault("staging"), rawgranttest.GrantSpec{Env: "staging", Hosts: []string{"web-1"}, ContentDigest: r.digest}).ID
		}, rawgrant.ReasonGrantNotFound},
		{"the grant is for another snapshot", rawOpt{}, func(r *rawIT) string {
			return r.grant(rawgranttest.GrantSpec{ContentDigest: strings.Repeat("f", 64)})
		}, rawgrant.ReasonDigestMismatch},
		{"the grant names a host that is not in the inventory", rawOpt{}, func(r *rawIT) string {
			return r.grant(rawgranttest.GrantSpec{Hosts: []string{"web-1", "ghost-1"}})
		}, rawgrant.ReasonHostNotInInventory},
		{"the granted host is reached with the local connection", rawOpt{hostsExtra: "    ansible_connection: local\n"}, func(r *rawIT) string {
			return r.grant(rawgranttest.GrantSpec{})
		}, rawgrant.ReasonConnectionNotSSH},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRawIT(t, tc.opt)
			id := tc.setup(r)
			if tc.reason == "" {
				ls := connectLiveGrant(t, r.profile, "prod-raw", id)
				ls.end(t)
				return
			}
			r.wantNotAuthorized(id, tc.reason)
			if _, err := os.Stat(r.claim(id)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused session left a claim: %v", err)
			}
			trails := r.trails()
			if len(trails) != 1 {
				t.Fatalf("%d trails, want exactly the refusal's", len(trails))
			}
			for _, events := range trails {
				if got := eventNames(events); !slices.Equal(got, []string{rawgrant.EventSessionDenied}) || events[0].Reason != tc.reason || events[0].Grant.ID != id {
					t.Fatalf("trail = %v (%+v), want one session_denied for %s", got, events, tc.reason)
				}
			}
			if entries, _ := os.ReadDir(filepath.Join(r.node.dataDir("prod"), "mcp", "sessions")); len(entries) != 0 {
				t.Fatalf("a refused session left %d workspaces", len(entries))
			}
		})
	}
}

// What a call may do is decided again for every call, from the deploy node as
// it is then: a grant that is removed or altered while the session runs stops
// the next call, and the refusal is recorded.
func TestIntegrationRawEveryCallIsCheckedAgainstTheGrantOnDisk(t *testing.T) {
	r := newRawIT(t, rawOpt{})
	id := r.grant(rawgranttest.GrantSpec{})
	ls := connectLiveGrant(t, r.profile, "prod-raw", id)
	if res := runTool(t, ls.mcp, "web-1", "id -un"); res.IsError {
		t.Fatalf("before the grant is removed: %s", resultText(res))
	}
	marker := filepath.Join(t.TempDir(), "ran-after-removal")
	rawgranttest.Remove(t, r.node.vault("prod"), id)
	for i := 0; i < 2; i++ {
		res := runTool(t, ls.mcp, "web-1", "touch "+marker)
		if !res.IsError || !strings.Contains(resultText(res), rawgrant.ReasonGrantNotFound) {
			t.Fatalf("call %d after the grant was removed: %s", i, resultText(res))
		}
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused command ran: %v", err)
	}
	ls.end(t)
	_, events := r.soleTrail()
	want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventCallStart, rawgrant.EventCallEnd,
		rawgrant.EventCallDenied, rawgrant.EventCallDenied, rawgrant.EventSessionEnd}
	if got := eventNames(events); !slices.Equal(got, want) {
		t.Fatalf("trail = %v, want %v", got, want)
	}
	if events[4].Reason != rawgrant.ReasonGrantNotFound || events[5].Reason != rawgrant.ReasonGrantNotFound {
		t.Fatalf("call_denied = %+v / %+v", events[4], events[5])
	}
}

// A raw session ends when its grant does: the agent loses the connection, and
// the trail says the time ran out.
func TestIntegrationRawSessionEndsWhenTheGrantEnds(t *testing.T) {
	r := newRawIT(t, rawOpt{})
	id := r.grant(rawgranttest.GrantSpec{NotAfter: time.Now().Add(25 * time.Second)})
	ls := connectLiveGrant(t, r.profile, "prod-raw", id)
	if res := runTool(t, ls.mcp, "web-1", "id -un"); res.IsError {
		t.Fatalf("within the grant: %s", resultText(res))
	}
	select {
	case err := <-ls.done:
		t.Logf("Connect returned: %v", err)
	case <-time.After(60 * time.Second):
		t.Fatal("the session outlived its grant")
	}
	_, events := r.soleTrail()
	last := events[len(events)-1]
	if last.Event != rawgrant.EventSessionEnd || last.Reason != "max_duration" {
		t.Fatalf("trail = %v, last %+v", eventNames(events), last)
	}
	if res, err := ls.mcp.CallTool(context.Background(), &mcp.CallToolParams{Name: mcpwire.DiagnoseRunTool, Arguments: map[string]any{"host": "web-1", "command": "id -un"}}); err == nil && !res.IsError {
		t.Fatalf("a call after the grant ended ran: %s", resultText(res))
	}
}

// A call whose start cannot be recorded does not run: a command with no trail
// is worse than one that did not run.
func TestIntegrationRawCallWithoutARecordedStartIsNotRun(t *testing.T) {
	r := newRawIT(t, rawOpt{})
	id := r.grant(rawgranttest.GrantSpec{})
	ls := connectLiveGrant(t, r.profile, "prod-raw", id)
	sid, _ := r.soleTrail()
	dir := filepath.Join(r.auditRoot(), sid)
	marker := filepath.Join(t.TempDir(), "ran")

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	res := runTool(t, ls.mcp, "web-1", "touch "+marker)
	if !res.IsError || !strings.Contains(resultText(res), "recording_failed") {
		t.Fatalf("with an unwritable trail: %s", resultText(res))
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the command ran although its start could not be recorded: %v", err)
	}

	// The control: with the trail writable again the same call runs.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if res := runTool(t, ls.mcp, "web-1", "touch "+marker); res.IsError {
		t.Fatalf("with a writable trail: %s", resultText(res))
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the control call did not run: %v", err)
	}
	ls.end(t)
}

// A remote that is killed in the middle of a call leaves a trail that says
// exactly that: the call started and never ended, the session never ended, and
// the grant is not reusable.
func TestIntegrationRawKilledRemoteLeavesAnOpenCallAndAUsedGrant(t *testing.T) {
	r := newRawIT(t, rawOpt{})
	id := r.grant(rawgranttest.GrantSpec{})
	ls := connectLiveGrant(t, r.profile, "prod-raw", id)
	data, err := os.ReadFile(r.node.pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil {
		t.Fatal(err)
	}

	called := make(chan struct{})
	go func() {
		defer close(called)
		_, _ = ls.mcp.CallTool(context.Background(), &mcp.CallToolParams{Name: mcpwire.DiagnoseRunTool, Arguments: map[string]any{"host": "web-1", "command": "sleep 8"}})
	}()
	sid := ""
	deadline := time.Now().Add(60 * time.Second)
	for {
		for s, events := range r.trails() {
			if slices.Contains(eventNames(events), rawgrant.EventCallStart) {
				sid = s
			}
		}
		if sid != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("call_start was never recorded")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	select {
	case <-called:
	case <-time.After(60 * time.Second):
		t.Fatal("the call did not return after the remote was killed")
	}
	select {
	case err := <-ls.done:
		t.Logf("Connect returned: %v", err)
	case <-time.After(60 * time.Second):
		t.Fatal("Connect did not return after the remote was killed")
	}

	if got, want := eventNames(r.trail(sid)), []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventCallStart}; !slices.Equal(got, want) {
		t.Fatalf("trail after SIGKILL = %v, want %v: no call_end, no session_end", got, want)
	}
	if _, err := os.Stat(r.claim(id)); err != nil {
		t.Fatalf("the claim is gone: %v", err)
	}
	e, _ := r.refused(id)
	if e.RemoteCode != mcpwire.CodeRawNotAuthorized || !strings.Contains(e.Msg, rawgrant.ReasonAlreadyUsed) || !strings.Contains(e.Msg, sid) {
		t.Fatalf("reusing the grant of a killed session: %#v", e)
	}
}

// A health check is not a session: doctor in raw mode starts no session,
// claims nothing and creates no trail, and observe and edit keep their six
// steps.
func TestIntegrationRawDoctorSpendsNoGrant(t *testing.T) {
	r := newRawIT(t, rawOpt{})
	id := r.grant(rawgranttest.GrantSpec{})
	before := len(r.node.dockerInvocations(t))
	rep := Doctor(context.Background(), &Options{ProfileName: "raw-doctor", Profile: r.profile, Stderr: io.Discard,
		CacheDir: t.TempDir(), StatePath: filepath.Join(t.TempDir(), "s.jsonl"), ClientVersion: "it"})
	if !rep.OK() {
		data, _ := json.MarshalIndent(rep, "", "  ")
		t.Fatalf("doctor:\n%s", data)
	}
	var ids []string
	for _, c := range rep.Checks {
		ids = append(ids, c.ID)
	}
	if got := strings.Join(ids, ","); got != "profile,git,snapshot,remote-version,raw-mode" {
		t.Fatalf("steps = %s", got)
	}
	invocations := r.node.dockerInvocations(t)[before:]
	if len(invocations) != 1 || !strings.Contains(strings.Join(invocations[0], " "), "remote version") || strings.Contains(strings.Join(invocations[0], " "), "session") {
		t.Fatalf("doctor ran %v on the deploy node, want only `remote version`", invocations)
	}
	if _, err := os.Stat(r.claim(id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("doctor claimed the grant: %v", err)
	}
	if trails := r.trails(); len(trails) != 0 {
		t.Fatalf("doctor created trails: %v", trails)
	}
	// The grant was not spent: the same one starts a session.
	connectLiveGrant(t, r.profile, "prod-raw", id).end(t)
}

func TestIntegrationDoctorObserveAndEditKeepTheirSixSteps(t *testing.T) {
	allowLocalRepos(t)
	node := startDeployNode(t, false)
	for _, mode := range []string{mcpwire.ModeObserve, mcpwire.ModeEdit} {
		p := node.profileFor(itRepo(t, nil), "prod", mode, "prod")
		rep := Doctor(context.Background(), &Options{ProfileName: "d", Profile: p, Stderr: io.Discard,
			CacheDir: t.TempDir(), StatePath: filepath.Join(t.TempDir(), "s.jsonl"), ClientVersion: "it"})
		if !rep.OK() {
			data, _ := json.MarshalIndent(rep, "", "  ")
			t.Fatalf("doctor %s:\n%s", mode, data)
		}
		var ids []string
		for _, c := range rep.Checks {
			ids = append(ids, c.ID)
		}
		if got := strings.Join(ids, ","); got != "profile,git,snapshot,remote-version,session,mcp-tools" {
			t.Fatalf("%s steps = %s", mode, got)
		}
	}
}

// pilot_diagnose_run belongs to raw sessions and to nothing else, whatever is
// installed on the deploy node: an observe or edit session next to a valid
// grant has no such tool and cannot call it.
func TestIntegrationRawToolIsNotInObserveOrEditSessions(t *testing.T) {
	r := newRawIT(t, rawOpt{})
	r.grant(rawgranttest.GrantSpec{})
	for _, mode := range []string{mcpwire.ModeObserve, mcpwire.ModeEdit} {
		t.Run(mode, func(t *testing.T) {
			p := r.node.profileFor(r.repo, "prod", mode, "prod")
			ls := connectLive(t, p, "prod-"+mode)
			names := toolNames(t, ls.mcp)
			if err := mcpwire.CheckTools(mode, names); err != nil {
				t.Fatal(err)
			}
			if names[mcpwire.DiagnoseRunTool] {
				t.Fatalf("%s session lists %s", mode, mcpwire.DiagnoseRunTool)
			}
			res, err := ls.mcp.CallTool(context.Background(), &mcp.CallToolParams{Name: mcpwire.DiagnoseRunTool, Arguments: map[string]any{"host": "web-1", "command": "id -un"}})
			if err == nil && !res.IsError {
				t.Fatalf("%s session ran %s: %s", mode, mcpwire.DiagnoseRunTool, resultText(res))
			}
			ls.end(t)
		})
	}
	if trails := r.trails(); len(trails) != 0 {
		t.Fatalf("observe and edit sessions created raw trails: %v", trails)
	}
}

// An image from before raw mode rejects --raw-grant; pilot-mcp tells the user
// to run doctor, which reports the modes the image serves. The same words are
// not added to a refusal that is about the grant.
func TestIntegrationRawOldImageGetsTheDoctorHint(t *testing.T) {
	r := newRawIT(t, rawOpt{})
	id := r.grant(rawgranttest.GrantSpec{})
	oldImage := filepath.Join(filepath.Dir(r.node.envRoot), "old-image")
	if err := os.WriteFile(oldImage, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e, stderr := r.refused(id)
	if e.Code != CodeRemoteRejected || e.RemoteCode != mcpwire.CodeCommandInvalid || !strings.Contains(e.Msg, "doctor") {
		t.Fatalf("old image: %#v\nstderr: %s", e, stderr)
	}
	if _, err := os.Stat(r.claim(id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an image that does not know raw mode claimed a grant: %v", err)
	}
	// Control: without the old image the same grant is accepted.
	if err := os.Remove(oldImage); err != nil {
		t.Fatal(err)
	}
	connectLiveGrant(t, r.profile, "prod-raw", id).end(t)
}

// ---- the real image (spec §13.3), for the vm-target run ------------------

// TestE2ERawSessionOnTheRealImage runs a raw session on the disposable deploy
// node of the other E2E tests: the grant is signed here and installed on the
// node as its administrator (root-owned, readable by the image's capability-less
// container), and the commands run against the managed VM itself. It covers
// the three ends a command can have (exit 0, exit non-zero, out of time), the
// trail on the node, and that the grant cannot be used twice.
func TestE2ERawSessionOnTheRealImage(t *testing.T) {
	e := loadE2E(t)
	allowLocalRepos(t)
	repo := e.repo(t)
	p := e.profile(repo, mcpwire.ModeRaw)

	rep := Doctor(context.Background(), &Options{ProfileName: "e2e-raw", Profile: p, Stderr: io.Discard,
		CacheDir: t.TempDir(), StatePath: filepath.Join(t.TempDir(), "s.jsonl"), ClientVersion: "e2e"})
	if data, _ := json.MarshalIndent(rep, "", "  "); !rep.OK() || rep.ContentDigest == "" {
		t.Fatalf("doctor raw:\n%s", data)
	} else {
		t.Logf("doctor raw:\n%s", data)
	}

	ap := rawgranttest.NewApprover(t)
	stage := t.TempDir()
	ap.InstallSigners(t, stage)
	grant := ap.InstallGrant(t, stage, rawgranttest.GrantSpec{Env: "prod", Hosts: []string{"mcp-vm"}, ContentDigest: rep.ContentDigest})
	rawDir := e.envRoot + "/prod/.vault/mcp-raw"
	e.admin(t, "rm -rf "+rawDir+" && install -d -m 0755 "+rawDir+" "+rawDir+"/grants")
	install := func(src, dst string) {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		e.admin(t, "printf %s '"+base64.StdEncoding.EncodeToString(data)+"' | base64 -d > "+dst+" && chmod 0644 "+dst+" && chown root:root "+dst)
	}
	install(rawgranttest.SignersPath(stage), rawDir+"/allowed_signers")
	install(rawgranttest.GrantPath(stage, grant.ID), rawDir+"/grants/"+grant.ID+".json")
	install(rawgranttest.SigPath(stage, grant.ID), rawDir+"/grants/"+grant.ID+".json.sig")
	t.Cleanup(func() { e.admin(t, "rm -rf "+rawDir) })

	ls := connectLiveGrant(t, p, "e2e-raw", grant.ID)
	if err := mcpwire.CheckTools(mcpwire.ModeRaw, toolNames(t, ls.mcp)); err != nil {
		t.Fatal(err)
	}
	who := structured(t, runTool(t, ls.mcp, "mcp-vm", "id -un"))
	if who["stdout"] != e.managedUser || who["outcome"] != "completed" || who["configured_remote_user"] != e.managedUser {
		t.Fatalf("id -un = %v", who)
	}
	nonzero := structured(t, runTool(t, ls.mcp, "mcp-vm", "false"))
	if nonzero["rc"] != float64(1) || nonzero["rc_known"] != true {
		t.Fatalf("false = %v", nonzero)
	}
	slow := structured(t, runTool(t, ls.mcp, "mcp-vm", "sleep 60"))
	if slow["rc_known"] == true {
		t.Fatalf("sleep 60 = %v, want a step that ran out of time and has no exit status", slow)
	}
	// The command is passed to Ansible as data, so text that Ansible would
	// evaluate on the deploy node runs as it was written: echo prints it. The
	// arithmetic is a harmless probe; 42 would mean the deploy node evaluated it.
	templated := runTool(t, ls.mcp, "mcp-vm", "echo {{ 6 * 7 }}")
	if templated.IsError {
		t.Fatalf("a command with Jinja syntax: %s", resultText(templated))
	}
	if got := structured(t, templated); got["outcome"] != "completed" || got["stdout"] != "{{ 6 * 7 }}" {
		t.Fatalf("echo {{ 6 * 7 }} = %v, want its own text and not 42", got)
	}
	outside := runTool(t, ls.mcp, "mcp-vm-not-granted", "id -un")
	if !outside.IsError {
		t.Fatalf("a host outside the grant: %s", resultText(outside))
	}
	// What cannot be carried as a literal argument is refused before it starts.
	for name, command := range map[string]string{"a NUL byte": "echo a\x00b", "too long": strings.Repeat("a", 16385)} {
		refused := runTool(t, ls.mcp, "mcp-vm", command)
		if !refused.IsError || !strings.Contains(resultText(refused), rawgrant.ReasonCommandRefused) {
			t.Fatalf("%s: %s", name, resultText(refused))
		}
	}
	ls.end(t)
	e.waitNoContainer(t, 30*time.Second)

	sid := sessionIDFrom(t, ls.stderr.String())
	trailDir := e.envRoot + "/prod/.pilot-data/mcp/audit/raw/" + sid
	names := strings.Fields(e.admin(t, "ls "+trailDir))
	var kinds []string
	for _, n := range names {
		kinds = append(kinds, strings.TrimSuffix(strings.SplitN(n, "-", 2)[1], ".json"))
	}
	want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed,
		rawgrant.EventCallStart, rawgrant.EventCallEnd, rawgrant.EventCallStart, rawgrant.EventCallEnd, rawgrant.EventCallStart, rawgrant.EventCallEnd,
		rawgrant.EventCallStart, rawgrant.EventCallEnd,
		rawgrant.EventCallDenied, rawgrant.EventCallDenied, rawgrant.EventCallDenied, rawgrant.EventSessionEnd}
	if !slices.Equal(kinds, want) {
		t.Fatalf("trail on the node = %v, want %v", kinds, want)
	}
	var timeoutEnd rawgrant.Event
	if err := json.Unmarshal([]byte(e.admin(t, "cat "+trailDir+"/"+names[7])), &timeoutEnd); err != nil {
		t.Fatal(err)
	}
	if timeoutEnd.Result == nil || timeoutEnd.Result.Outcome != rawgrant.OutcomeTimeout {
		t.Fatalf("the sleep's call_end = %+v", timeoutEnd)
	}

	// One grant, one session.
	var stdout bytes.Buffer
	o := &Options{ProfileName: "e2e-raw", Profile: p, RawGrant: grant.ID, Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: io.Discard,
		CacheDir: t.TempDir(), StatePath: filepath.Join(t.TempDir(), "s.jsonl"), ClientVersion: "e2e"}
	err := Connect(context.Background(), o)
	var ce *Error
	if !errors.As(err, &ce) || ce.RemoteCode != mcpwire.CodeRawNotAuthorized || !strings.Contains(ce.Msg, rawgrant.ReasonAlreadyUsed) || stdout.Len() != 0 {
		t.Fatalf("reusing the grant: %v (stdout %q)", err, stdout.String())
	}
}

// Raw mode serves staging and sandbox exactly as it serves prod (issue #633):
// the same signed, single-use grant, the same trail, real ssh to the granted
// host. The command is the client's text and comes back as such: Jinja in it
// is not evaluated.
func TestIntegrationRawAuthorizedSessionInEveryEnvironment(t *testing.T) {
	for _, env := range []string{"sandbox", "staging", "prod"} {
		t.Run(env, func(t *testing.T) {
			r := newRawIT(t, rawOpt{env: env})
			id := r.grant(rawgranttest.GrantSpec{})
			ls := connectLiveGrant(t, r.profile, env+"-raw", id)
			if err := mcpwire.CheckTools(mcpwire.ModeRaw, toolNames(t, ls.mcp)); err != nil {
				t.Fatal(err)
			}
			whoami := runTool(t, ls.mcp, "web-1", "id -un")
			if whoami.IsError || structured(t, whoami)["stdout"] != r.node.user {
				t.Fatalf("id -un in %s: %s\nremote stderr: %s", env, resultText(whoami), ls.stderr.String())
			}
			// Jinja arrives as text, not as the value of an expression.
			literal := structured(t, runTool(t, ls.mcp, "web-1", "echo {{ 6 * 7 }}"))
			if literal["stdout"] != "{{ 6 * 7 }}" {
				t.Fatalf("echo {{ 6 * 7 }} printed %q, want the command's own words", literal["stdout"])
			}
			ls.end(t)
			_, events := r.soleTrail()
			if len(events) == 0 || events[0].Env != env || events[0].Event != rawgrant.EventSessionStart {
				t.Fatalf("the trail does not record the %s session: %+v", env, events)
			}
			if _, err := os.Stat(r.claim(id)); err != nil {
				t.Fatalf("the %s grant has no claim: %v", env, err)
			}
		})
	}
}

// A grant of one environment never serves another, in either direction, and
// a refusal leaves no claim and one session_denied. The grants are installed
// in the vault of the environment the session runs in (the only one the
// session reads), so the environment field is what stops them.
func TestIntegrationRawGrantOfAnotherEnvironmentIsRefused(t *testing.T) {
	for _, pair := range [][2]string{{"prod", "sandbox"}, {"sandbox", "prod"}, {"staging", "prod"}, {"prod", "staging"}} {
		grantEnv, sessionEnv := pair[0], pair[1]
		t.Run("a_"+grantEnv+"_grant_in_a_"+sessionEnv+"_session", func(t *testing.T) {
			r := newRawIT(t, rawOpt{env: sessionEnv})
			id := r.grant(rawgranttest.GrantSpec{Env: grantEnv})
			r.wantNotAuthorized(id, rawgrant.ReasonEnvMismatch)
			if _, err := os.Stat(r.claim(id)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused session left a claim: %v", err)
			}
			for _, events := range r.trails() {
				if got := eventNames(events); !slices.Equal(got, []string{rawgrant.EventSessionDenied}) || events[0].Reason != rawgrant.ReasonEnvMismatch {
					t.Fatalf("trail = %v (%+v), want one session_denied for %s", got, events, rawgrant.ReasonEnvMismatch)
				}
			}
		})
	}
}
