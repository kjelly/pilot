package cmd

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
	"github.com/kjelly/pilot/internal/mcpremote"
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant"
	"github.com/kjelly/pilot/internal/mcpremote/rawgrant/rawgranttest"
	"github.com/kjelly/pilot/internal/mcpwire"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestRemoteServeOptionsMatchTheWireToolLists is the AGENTS.md §5.7
// consistency check between remoteServeOptions (which flags a remote
// session gets) and mcpwire's tool lists (what pilot-mcp doctor asserts):
// both modes are built through the real newMCPServer and listed.
func TestRemoteServeOptionsMatchTheWireToolLists(t *testing.T) {
	prev := dataDir
	dataDir = t.TempDir()
	t.Cleanup(func() { dataDir = prev })

	for _, mode := range mcpwire.Modes {
		dir := t.TempDir()
		so := mcpremote.ServeOptions{
			Dir: dir, AuditDir: t.TempDir(), DiagnoseInventory: filepath.Join(dir, "inventory.yml"),
			Mode: mode, AllowWrite: mode == mcpwire.ModeEdit,
		}
		if mode == mcpwire.ModeRaw {
			so.Raw = newRawCmdRig(t).gate
		}
		names := serveMCPToolNames(t, remoteServeOptions(so))
		if err := mcpwire.CheckTools(mode, names); err != nil {
			t.Fatal(err)
		}
		// The lists are exact for the one tool raw adds: no mode but raw has
		// it, and raw has nothing the observe session lacks besides it.
		if names[mcpwire.DiagnoseRunTool] != (mode == mcpwire.ModeRaw) {
			t.Fatalf("%s: pilot_diagnose_run listed = %v", mode, names[mcpwire.DiagnoseRunTool])
		}
	}
	observe := mcpremote.ServeOptions{Mode: mcpwire.ModeObserve, Dir: t.TempDir(), AuditDir: t.TempDir(), DiagnoseInventory: "unused"}
	observeNames := serveMCPToolNames(t, remoteServeOptions(observe))
	raw := mcpremote.ServeOptions{Mode: mcpwire.ModeRaw, Dir: t.TempDir(), AuditDir: t.TempDir(), DiagnoseInventory: "unused", Raw: newRawCmdRig(t).gate}
	rawNames := serveMCPToolNames(t, remoteServeOptions(raw))
	delete(rawNames, mcpwire.DiagnoseRunTool)
	if len(rawNames) != len(observeNames) {
		t.Fatalf("raw tools minus pilot_diagnose_run = %v, observe tools = %v: raw must add only that tool", rawNames, observeNames)
	}
	for name := range observeNames {
		if !rawNames[name] {
			t.Fatalf("raw lacks the observe tool %s", name)
		}
	}
}

func TestRemoteServeOptionsNeverEnableActiveRepairOrWritesInRaw(t *testing.T) {
	gate := newRawCmdRig(t).gate
	for _, mode := range mcpwire.Modes {
		for _, allowWrite := range []bool{false, true} {
			if mode == mcpwire.ModeObserve && allowWrite {
				continue
			}
			o := remoteServeOptions(mcpremote.ServeOptions{Mode: mode, AllowWrite: allowWrite, Raw: rawGateFor(mode, gate)})
			wantWrite := allowWrite && mode != mcpwire.ModeRaw
			wantRaw := mode == mcpwire.ModeRaw
			if o.EnableDiagnoseRaw != wantRaw || o.EnableDiagnoseActive || o.EnableRepair || !o.EnableDiagnose || o.AllowWrite != wantWrite || !o.RequireRawGate {
				t.Fatalf("remoteServeOptions(%s, write %v) = %+v", mode, allowWrite, o)
			}
			if (o.RawGate != nil) != wantRaw {
				t.Fatalf("remoteServeOptions(%s): gate set = %v", mode, o.RawGate != nil)
			}
		}
	}
}

func rawGateFor(mode string, gate *rawgrant.Gate) *rawgrant.Gate {
	if mode == mcpwire.ModeRaw {
		return gate
	}
	return nil
}

// remoteTestSnapshot frames files as the snapshot pilot-mcp sends.
func remoteTestSnapshot(t *testing.T, env string, files map[string]string) []byte {
	t.Helper()
	m := mcpwire.Manifest{Protocol: mcpwire.Protocol, Env: env, ClientVersion: "test",
		Source: mcpwire.Source{URL: "https://example.invalid/org/config", Ref: "main", CommitSHA: strings.Repeat("ab", 20), Subdir: "."}}
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		m.Files = append(m.Files, mcpwire.FileEntry{Path: p, Size: int64(len(files[p])), SHA256: mcpwire.SHA256Hex([]byte(files[p]))})
	}
	digest, err := mcpwire.ContentDigest(m.Files)
	if err != nil {
		t.Fatal(err)
	}
	m.ContentDigest = digest
	mdata, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	write := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	write(mcpwire.ManifestName, mdata)
	for _, p := range paths {
		write(p, []byte(files[p]))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return append([]byte(mcpwire.SnapshotHeader(int64(buf.Len()))), buf.Bytes()...)
}

const remoteTestHosts = "vars:\n  ansible_ssh_private_key_file: \"/pilot/config/.vault/id_ed25519\"\nhosts:\n  web-1:\n    ansible_host: \"192.0.2.10\"\n    roles: [docker]\n    env: prod\n"

type remoteProc struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr *bytes.Buffer
	data   string
}

// startRemote runs the real `pilot mcp remote session` binary the way the
// container would, with the container paths pointed at temp directories.
func startRemote(t *testing.T, mode, env string) *remoteProc {
	t.Helper()
	binary := buildPilotBinary(t)
	vault := t.TempDir()
	data := t.TempDir()
	cmd := exec.Command(binary, "--data-dir", data, "mcp", "remote", "session",
		"--protocol", mcpwire.ProtocolFlag, "--mode", mode, "--env", env,
		"--vault-dir", vault, "--tmp-dir", t.TempDir(), "--pilot-root", repoRootForTest(t), "--config-link", "")
	cmd.Env = hostToolEnv()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	p := &remoteProc{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout), stderr: &bytes.Buffer{}, data: data}
	cmd.Stderr = p.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		_ = cmd.Process.Kill()
		cmd.Wait() //nolint:errcheck
	})
	return p
}

type pipeReadCloser struct{ *bufio.Reader }

func (pipeReadCloser) Close() error { return nil }

func TestMCPRemoteSessionServesTheRealMCPServerAfterTheSnapshot(t *testing.T) {
	for _, mode := range []string{mcpwire.ModeObserve, mcpwire.ModeEdit} {
		t.Run(mode, func(t *testing.T) {
			p := startRemote(t, mode, "prod")
			snap := remoteTestSnapshot(t, "prod", map[string]string{"hosts.yml": remoteTestHosts, "group_vars/all.yml": "a: 1\n"})
			if _, err := p.stdin.Write(snap); err != nil {
				t.Fatal(err)
			}
			line, err := p.stdout.ReadString('\n')
			if err != nil {
				t.Fatalf("read ready line: %v\nstderr: %s", err, p.stderr.String())
			}
			ready, err := mcpwire.ParseReady(line)
			if err != nil || ready.Mode != mode || ready.Env != "prod" {
				t.Fatalf("ready = %+v, %v (line %q)", ready, err, line)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			client := mcp.NewClient(&mcp.Implementation{Name: "remote-test", Version: "1"}, nil)
			session, err := client.Connect(ctx, &mcp.IOTransport{Reader: pipeReadCloser{p.stdout}, Writer: p.stdin}, nil)
			if err != nil {
				t.Fatalf("connect: %v\nstderr: %s", err, p.stderr.String())
			}
			result, err := session.ListTools(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			names := map[string]bool{}
			for _, tool := range result.Tools {
				names[tool.Name] = true
			}
			if err := mcpwire.CheckTools(mode, names); err != nil {
				t.Fatal(err)
			}
			session.Close() //nolint:errcheck
			if err := p.cmd.Wait(); err != nil {
				t.Fatalf("remote exit: %v\nstderr: %s", err, p.stderr.String())
			}
			if _, err := os.Stat(filepath.Join(p.data, "mcp", "audit")); err != nil {
				t.Fatalf("audit dir under the data dir: %v", err)
			}
		})
	}
}

func TestMCPRemoteFailuresPrintOneCodeLineAndExitWithItsCode(t *testing.T) {
	binary := buildPilotBinary(t)
	cases := []struct {
		name  string
		args  []string
		stdin []byte
		code  string
		exit  int
	}{
		{"unsupported protocol", []string{"session", "--protocol", "v9", "--mode", "observe", "--env", "prod"}, nil, mcpwire.CodeProtocolUnsupported, 64},
		{"unknown flag", []string{"session", "--enable-repair"}, nil, mcpwire.CodeCommandInvalid, 64},
		{"bad env", []string{"session", "--protocol", "v1", "--mode", "observe", "--env", "production"}, nil, mcpwire.CodeCommandInvalid, 64},
		{"env mismatch", []string{"session", "--protocol", "v1", "--mode", "observe", "--env", "staging"},
			remoteTestSnapshot(t, "prod", map[string]string{"hosts.yml": remoteTestHosts}), mcpwire.CodeEnvMismatch, 65},
		{"changes bad id", []string{"changes", "--protocol", "v1", "--env", "prod", "nope"}, nil, mcpwire.CodeCommandInvalid, 64},
		{"raw without a grant", []string{"session", "--protocol", "v1", "--mode", "raw", "--env", "prod"}, nil, mcpwire.CodeCommandInvalid, 64},
		{"a grant that is not an id", []string{"session", "--protocol", "v1", "--mode", "raw", "--env", "prod", "--raw-grant", "../" + strings.Repeat("a", 29)}, nil, mcpwire.CodeCommandInvalid, 64},
		{"a grant in observe mode", []string{"session", "--protocol", "v1", "--mode", "observe", "--env", "prod", "--raw-grant", strings.Repeat("a", 32)}, nil, mcpwire.CodeCommandInvalid, 64},
		{"a grant in edit mode", []string{"session", "--protocol", "v1", "--mode", "edit", "--env", "prod", "--raw-grant", strings.Repeat("a", 32)}, nil, mcpwire.CodeCommandInvalid, 64},
		{"a mode that does not exist", []string{"session", "--protocol", "v1", "--mode", "root", "--env", "prod"}, nil, mcpwire.CodeCommandInvalid, 64},
		{"raw with a grant the deploy node does not have", []string{"session", "--protocol", "v1", "--mode", "raw", "--env", "prod", "--raw-grant", strings.Repeat("a", 32)},
			remoteTestSnapshot(t, "prod", map[string]string{"hosts.yml": remoteTestHosts}), mcpwire.CodeRawNotAuthorized, 65},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--data-dir", t.TempDir(), "mcp", "remote"}, tc.args...)
			if tc.args[0] == "session" && tc.code != mcpwire.CodeCommandInvalid {
				args = append(args, "--tmp-dir", t.TempDir(), "--pilot-root", repoRootForTest(t), "--config-link", "", "--vault-dir", t.TempDir())
			}
			cmd := exec.Command(binary, args...)
			cmd.Env = hostToolEnv()
			cmd.Stdin = bytes.NewReader(tc.stdin)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != tc.exit {
				t.Fatalf("exit = %v, want %d\nstderr: %s", err, tc.exit, stderr.String())
			}
			code, _, ok := mcpwire.ParseErrorLine(stderr.String())
			if !ok || code != tc.code {
				t.Fatalf("error line code = %q (%v), want %s\nstderr: %s", code, ok, tc.code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want nothing on failure", stdout.String())
			}
		})
	}
}

// The mode error names every mode the image serves, raw included.
func TestMCPRemoteUnknownModeListsTheModes(t *testing.T) {
	binary := buildPilotBinary(t)
	cmd := exec.Command(binary, "--data-dir", t.TempDir(), "mcp", "remote", "session", "--protocol", "v1", "--mode", "root", "--env", "prod")
	cmd.Env = hostToolEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	_ = cmd.Run()
	_, msg, ok := mcpwire.ParseErrorLine(stderr.String())
	if !ok {
		t.Fatalf("no error line: %q", stderr.String())
	}
	for _, mode := range mcpwire.Modes {
		if !strings.Contains(msg, mode) {
			t.Fatalf("the --mode error %q does not name %s", msg, mode)
		}
	}
}

// pilot mcp remote version tells pilot-mcp which modes this image serves.
func TestMCPRemoteVersionListsTheModes(t *testing.T) {
	binary := buildPilotBinary(t)
	cmd := exec.Command(binary, "--data-dir", t.TempDir(), "mcp", "remote", "version")
	cmd.Env = hostToolEnv()
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var v mcpwire.Version
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("%q: %v", out, err)
	}
	if v.Protocol != mcpwire.Protocol || !slices.Equal(v.Modes, mcpwire.Modes) || v.PilotBinarySHA256 == "" {
		t.Fatalf("version = %+v, want modes %v", v, mcpwire.Modes)
	}
}

// remoteTestDigest is the content digest of the snapshot remoteTestSnapshot
// frames for files.
func remoteTestDigest(t *testing.T, files map[string]string) string {
	t.Helper()
	var entries []mcpwire.FileEntry
	for p, c := range files {
		entries = append(entries, mcpwire.FileEntry{Path: p, Size: int64(len(c)), SHA256: mcpwire.SHA256Hex([]byte(c))})
	}
	digest, err := mcpwire.ContentDigest(entries)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// startRemoteRaw runs the real binary in raw mode on a deploy node whose
// vault and data directories are the given ones.
func startRemoteRaw(t *testing.T, vault, data, grant string) *remoteProc {
	t.Helper()
	binary := buildPilotBinary(t)
	cmd := exec.Command(binary, "--data-dir", data, "mcp", "remote", "session",
		"--protocol", mcpwire.ProtocolFlag, "--mode", mcpwire.ModeRaw, "--env", "prod", "--raw-grant", grant,
		"--vault-dir", vault, "--tmp-dir", t.TempDir(), "--pilot-root", repoRootForTest(t), "--config-link", "")
	cmd.Env = hostToolEnv()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	p := &remoteProc{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout), stderr: &bytes.Buffer{}, data: data}
	cmd.Stderr = p.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		_ = cmd.Process.Kill()
		cmd.Wait() //nolint:errcheck
	})
	return p
}

// A raw session over the real binary: the ready line carries the grant and its
// end, the tool list is observe's plus pilot_diagnose_run, a host outside the
// grant is refused and recorded, ending the session writes session_end, and
// the grant cannot start a second session.
func TestMCPRemoteRawSessionOverTheRealBinary(t *testing.T) {
	requireRealAnsible(t)
	rawgranttest.SSHKeygen(t)
	files := map[string]string{
		"hosts.yml":          remoteTestHosts + "  web-2:\n    ansible_host: \"192.0.2.11\"\n    roles: [docker]\n    env: prod\n",
		"group_vars/all.yml": "a: 1\n",
	}
	vault, data := t.TempDir(), t.TempDir()
	ap := rawgranttest.NewApprover(t)
	ap.InstallSigners(t, vault)
	notAfter := time.Now().Add(time.Hour).Truncate(time.Second)
	grant := ap.InstallGrant(t, vault, rawgranttest.GrantSpec{Env: "prod", Hosts: []string{"web-1"}, ContentDigest: remoteTestDigest(t, files), NotAfter: notAfter}).ID

	p := startRemoteRaw(t, vault, data, grant)
	if _, err := p.stdin.Write(remoteTestSnapshot(t, "prod", files)); err != nil {
		t.Fatal(err)
	}
	line, err := p.stdout.ReadString('\n')
	if err != nil {
		t.Fatalf("read ready line: %v\nstderr: %s", err, p.stderr.String())
	}
	ready, err := mcpwire.ParseReady(line)
	if err != nil || ready.Mode != mcpwire.ModeRaw || ready.RawGrant != grant || ready.RawNotAfter != notAfter.UTC().Format(time.RFC3339) {
		t.Fatalf("ready = %+v, %v (line %q)", ready, err, line)
	}
	if _, err := os.Stat(filepath.Join(data, "mcp", "raw-claims", grant+".json")); err != nil {
		t.Fatalf("the ready line was sent but the grant is not claimed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "remote-raw-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.IOTransport{Reader: pipeReadCloser{p.stdout}, Writer: p.stdin}, nil)
	if err != nil {
		t.Fatalf("connect: %v\nstderr: %s", err, p.stderr.String())
	}
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range tools.Tools {
		names[tool.Name] = true
	}
	if err := mcpwire.CheckTools(mcpwire.ModeRaw, names); err != nil {
		t.Fatal(err)
	}

	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "pilot_diagnose_run", Arguments: map[string]any{"host": "web-2", "command": "id"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, mcpErrRawNotAuthorized) || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, rawgrant.ReasonHostNotGranted) {
		t.Fatalf("a host outside the grant: %+v", res)
	}
	// A granted host, a command that cannot be carried as a literal module
	// argument (it holds a NUL byte): the real process refuses it (no ssh is
	// attempted, no host is reached). A command that holds Jinja is not refused
	// any more, and is not sent here: it would reach ssh.
	res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "pilot_diagnose_run", Arguments: map[string]any{"host": "web-1", "command": "echo a\x00b"}})
	if err != nil {
		t.Fatal(err)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; !res.IsError || !strings.Contains(text, mcpErrRawNotAuthorized) || !strings.Contains(text, rawgrant.ReasonCommandRefused+": nul") {
		t.Fatalf("a command with a NUL byte on a granted host: %+v", res)
	}
	session.Close() //nolint:errcheck
	if err := p.cmd.Wait(); err != nil {
		t.Fatalf("remote exit: %v\nstderr: %s", err, p.stderr.String())
	}

	trail := filepath.Join(data, "mcp", "audit", "raw", ready.SessionID)
	entries, err := os.ReadDir(trail)
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	for _, e := range entries {
		events = append(events, strings.TrimSuffix(strings.SplitN(e.Name(), "-", 2)[1], ".json"))
	}
	if want := []string{rawgrant.EventSessionStart, rawgrant.EventGrantClaimed, rawgrant.EventCallDenied, rawgrant.EventCallDenied, rawgrant.EventSessionEnd}; !slices.Equal(events, want) {
		t.Fatalf("trail = %v, want %v", events, want)
	}
	for i, wantReason := range map[int]string{2: rawgrant.ReasonHostNotGranted, 3: rawgrant.ReasonCommandRefused} {
		data, err := os.ReadFile(filepath.Join(trail, entries[i].Name()))
		if err != nil {
			t.Fatal(err)
		}
		var ev rawgrant.Event
		if err := json.Unmarshal(data, &ev); err != nil || ev.Reason != wantReason {
			t.Fatalf("%s: reason = %q (%v), want %s", entries[i].Name(), ev.Reason, err, wantReason)
		}
	}

	// One grant, one session.
	again := startRemoteRaw(t, vault, data, grant)
	if _, err := again.stdin.Write(remoteTestSnapshot(t, "prod", files)); err != nil {
		t.Fatal(err)
	}
	if err := again.cmd.Wait(); err == nil {
		t.Fatal("a second session on the same grant exited 0")
	} else if exit := new(exec.ExitError); !errors.As(err, &exit) || exit.ExitCode() != 65 {
		t.Fatalf("second session: %v", err)
	}
	if code, msg, ok := mcpwire.ParseErrorLine(again.stderr.String()); !ok || code != mcpwire.CodeRawNotAuthorized || !strings.HasPrefix(msg, rawgrant.ReasonAlreadyUsed) {
		t.Fatalf("second session error line: %q", again.stderr.String())
	}
	if extra, _ := os.ReadDir(filepath.Join(data, "mcp", "audit", "raw")); len(extra) != 2 {
		t.Fatalf("%d session trails, want the first session and the refused one", len(extra))
	}
}

// A raw session on an ansible-core that raw does not support does not start:
// over the real binary, the error line is RAW_NOT_AUTHORIZED with the reason
// code first, no ready line is sent, the grant is not claimed, and the trail
// says session_denied. The `ansible` on PATH is a stand-in that reports a
// series outside ansible.SupportedSeries; the check happens before anything
// else runs, so no real ansible is needed.
func TestMCPRemoteRawSessionOnAnUnsupportedAnsibleDoesNotStart(t *testing.T) {
	rawgranttest.SSHKeygen(t)
	files := map[string]string{"hosts.yml": remoteTestHosts, "group_vars/all.yml": "a: 1\n"}
	vault, data := t.TempDir(), t.TempDir()
	ap := rawgranttest.NewApprover(t)
	ap.InstallSigners(t, vault)
	grant := ap.InstallGrant(t, vault, rawgranttest.GrantSpec{Env: "prod", Hosts: []string{"web-1"}, ContentDigest: remoteTestDigest(t, files), NotAfter: time.Now().Add(time.Hour)}).ID
	if ansible.SeriesSupported("2.9") {
		t.Fatal("2.9 is supported now: pick another series for this test")
	}
	fakeAnsibleOnPath(t, "printf 'ansible [core 2.9.27]\\n'\n")

	p := startRemoteRaw(t, vault, data, grant)
	if _, err := p.stdin.Write(remoteTestSnapshot(t, "prod", files)); err != nil {
		t.Fatal(err)
	}
	// A session that does start would sit waiting for MCP bytes: bound the wait
	// so that failure is a failed test, not a hung one.
	waited := make(chan error, 1)
	go func() { waited <- p.cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-waited:
	case <-time.After(60 * time.Second):
		_ = p.cmd.Process.Kill()
		t.Fatalf("the session did not end: it started on an ansible-core that raw does not support\nstderr: %s", p.stderr.String())
	}
	if waitErr == nil {
		t.Fatal("a session on an unsupported ansible-core exited 0")
	} else if exit := new(exec.ExitError); !errors.As(waitErr, &exit) || exit.ExitCode() != 65 {
		t.Fatalf("exit: %v\nstderr: %s", waitErr, p.stderr.String())
	}
	if code, msg, ok := mcpwire.ParseErrorLine(p.stderr.String()); !ok || code != mcpwire.CodeRawNotAuthorized || !strings.HasPrefix(msg, rawgrant.ReasonAnsibleUnsupported) {
		t.Fatalf("error line: %q", p.stderr.String())
	}
	if rest, _ := io.ReadAll(p.stdout); len(rest) != 0 {
		t.Fatalf("a refused session wrote %q to stdout", rest)
	}
	if _, err := os.Stat(filepath.Join(data, "mcp", "raw-claims", grant+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused session claimed the grant: %v", err)
	}
	dirs, err := os.ReadDir(filepath.Join(data, "mcp", "audit", "raw"))
	if err != nil || len(dirs) != 1 {
		t.Fatalf("audit directories = %v, %v", dirs, err)
	}
	entries, err := os.ReadDir(filepath.Join(data, "mcp", "audit", "raw", dirs[0].Name()))
	if err != nil || len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), "-"+rawgrant.EventSessionDenied+".json") {
		t.Fatalf("trail = %v, %v, want one session_denied", entries, err)
	}
}
