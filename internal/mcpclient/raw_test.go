package mcpclient

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/mcpwire"
)

// rawGrantID is a well-formed grant id; nothing in these tests reads a grant,
// they only check what the client sends and accepts.
var rawGrantID = strings.Repeat("0a", 16)

// rawOptions is connectOptions for a raw profile, with a counter on the fake
// ssh so a test can say how many times the deploy node was reached.
func rawOptions(t *testing.T, scenario, grant string) (*Options, *bytes.Buffer, string, string) {
	t.Helper()
	o, stdout, _, log := connectOptions(t, scenario, mcpwire.ModeRaw)
	o.RawGrant = grant
	count := filepath.Join(t.TempDir(), "ssh-count")
	t.Setenv("PILOT_MCP_FAKE_SSH_COUNT", count)
	t.Setenv("PILOT_MCP_FAKE_RAW_GRANT", grant)
	return o, stdout, log, count
}

func sshInvocations(t *testing.T, count string) []string {
	t.Helper()
	data, err := os.ReadFile(count)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestConnectRawSendsTheGrantIDAndAcceptsTheMatchingReady(t *testing.T) {
	o, stdout, log, count := rawOptions(t, "echo", rawGrantID)
	if err := Connect(context.Background(), o); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if !strings.HasPrefix(stdout.String(), "early\n") {
		t.Fatalf("agent stdout = %q", stdout.String())
	}
	argv, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	remote := string(argv[strings.LastIndex(string(argv), "\n")+1:])
	if !strings.Contains(remote, "'--mode' 'raw' '--env' 'prod' '--raw-grant' '"+rawGrantID+"'") {
		t.Fatalf("remote command = %s", remote)
	}
	if n := len(sshInvocations(t, count)); n != 1 {
		t.Fatalf("ssh ran %d times", n)
	}
	records, err := ReadRecords(o.StatePath, o.ProfileName)
	if err != nil || len(records) != 1 || records[0].Mode != mcpwire.ModeRaw || records[0].RawGrant != rawGrantID {
		t.Fatalf("records = %+v, %v", records, err)
	}
}

// A refusal that needs no deploy node never reaches one: no Git, no snapshot,
// no ssh. The cases are the two ways a raw request can be malformed on the
// client, plus the two other modes, which must not be handed a grant.
func TestConnectRawFlagAndProfileModeMustAgreeBeforeAnyWork(t *testing.T) {
	cases := []struct {
		name, mode, grant string
	}{
		{"raw profile without a grant", mcpwire.ModeRaw, ""},
		{"raw profile with a short id", mcpwire.ModeRaw, "abc"},
		{"raw profile with an upper case id", mcpwire.ModeRaw, strings.ToUpper(rawGrantID)},
		{"raw profile with a path as the id", mcpwire.ModeRaw, "../" + strings.Repeat("0", 29)},
		{"observe profile with a grant", mcpwire.ModeObserve, rawGrantID},
		{"edit profile with a grant", mcpwire.ModeEdit, rawGrantID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o, _, _, _ := connectOptions(t, "echo", tc.mode)
			o.RawGrant = tc.grant
			count := filepath.Join(t.TempDir(), "ssh-count")
			t.Setenv("PILOT_MCP_FAKE_SSH_COUNT", count)
			err := Connect(context.Background(), o)
			e, ok := err.(*Error)
			if !ok || e.Code != CodeProfileInvalid || e.ExitCode() != 2 {
				t.Fatalf("err = %#v", err)
			}
			if n := len(sshInvocations(t, count)); n != 0 {
				t.Fatalf("ssh ran %d times for a request the client refuses", n)
			}
			if entries, _ := os.ReadDir(o.CacheDir); len(entries) != 0 {
				t.Fatalf("the Git cache was touched: %v", entries)
			}
		})
	}
}

func TestConnectRefusesAReadyThatNamesAnotherGrantOrMode(t *testing.T) {
	other := strings.Repeat("f1", 16)
	t.Run("raw session on another grant", func(t *testing.T) {
		o, stdout, _, _ := rawOptions(t, "echo", rawGrantID)
		t.Setenv("PILOT_MCP_FAKE_RAW_GRANT", other)
		err := Connect(context.Background(), o)
		if e, ok := err.(*Error); !ok || e.Code != CodeRemoteRejected || !strings.Contains(e.Msg, other) {
			t.Fatalf("err = %#v", err)
		}
		if stdout.Len() != 0 {
			t.Fatalf("agent stdout = %q", stdout.String())
		}
	})
	t.Run("raw session that reports no grant", func(t *testing.T) {
		o, _, _, _ := rawOptions(t, "echo", rawGrantID)
		t.Setenv("PILOT_MCP_FAKE_RAW_GRANT", "")
		if err := Connect(context.Background(), o); !hasCode(err, CodeRemoteRejected) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("observe session that reports a grant", func(t *testing.T) {
		o, _, _, _ := connectOptions(t, "echo", mcpwire.ModeObserve)
		t.Setenv("PILOT_MCP_FAKE_RAW_GRANT", rawGrantID)
		if err := Connect(context.Background(), o); !hasCode(err, CodeRemoteRejected) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("raw profile served an observe session", func(t *testing.T) {
		o, _, _, _ := rawOptions(t, "echo", rawGrantID)
		t.Setenv("PILOT_MCP_FAKE_MODE", mcpwire.ModeObserve)
		if err := Connect(context.Background(), o); !hasCode(err, CodeRemoteRejected) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestConnectRawRefusalKeepsTheRemoteCodeAndPointsAtDoctorForOldImages(t *testing.T) {
	o, stdout, _, _ := rawOptions(t, "raw-denied", rawGrantID)
	err := Connect(context.Background(), o)
	e, ok := err.(*Error)
	if !ok || e.Code != CodeRemoteRejected || e.RemoteCode != mcpwire.CodeRawNotAuthorized || e.ExitCode() != 6 {
		t.Fatalf("err = %#v", err)
	}
	if !strings.Contains(e.Error(), "grant_already_used") {
		t.Fatalf("the reason did not reach the user: %v", e)
	}
	if strings.Contains(e.Msg, "doctor") {
		t.Fatalf("a grant refusal got the old-image hint: %s", e.Msg)
	}
	if stdout.Len() != 0 {
		t.Fatalf("agent stdout = %q", stdout.String())
	}

	// An image from before raw mode rejects the unknown flag.
	o, _, _, _ = rawOptions(t, "old-image", rawGrantID)
	err = Connect(context.Background(), o)
	e, ok = err.(*Error)
	if !ok || e.Code != CodeRemoteRejected || e.RemoteCode != mcpwire.CodeCommandInvalid || !strings.Contains(e.Msg, "doctor") {
		t.Fatalf("old image: %#v", err)
	}
	// The hint is for raw only: an observe session that gets the same line
	// is not told its image lacks raw mode.
	o, _, _, _ = connectOptions(t, "old-image", mcpwire.ModeObserve)
	err = Connect(context.Background(), o)
	if e, ok = err.(*Error); !ok || strings.Contains(e.Msg, "doctor") {
		t.Fatalf("observe: %#v", err)
	}
}

// startup.go retries only the Git read, before any ssh exists. A raw grant is
// used up by the first session that reaches the deploy node, so a client that
// ran a second ssh (a retry after an ambiguous failure) could never succeed
// and would turn one failed connect into two grants' worth of confusion. Each
// way a raw startup can fail after ssh started is one ssh, once.
func TestRawStartupNeverRunsSSHTwice(t *testing.T) {
	for _, scenario := range []string{"exit255", "raw-denied", "old-image", "panic", "noise", "echo"} {
		t.Run(scenario, func(t *testing.T) {
			o, _, _, count := rawOptions(t, scenario, rawGrantID)
			_ = Connect(context.Background(), o)
			if got := sshInvocations(t, count); len(got) != 1 {
				t.Fatalf("ssh ran %d times: %v", len(got), got)
			}
		})
	}
}

func TestDoctorRawStartsNoSessionAndChecksTheImageModes(t *testing.T) {
	o, _, _, count := rawOptions(t, "version-modes", "")
	rep := Doctor(context.Background(), o)
	var ids []string
	statuses := map[string]string{}
	for _, c := range rep.Checks {
		ids = append(ids, c.ID)
		statuses[c.ID] = c.Status
	}
	if got := strings.Join(ids, ","); got != "profile,git,snapshot,remote-version,raw-mode" {
		t.Fatalf("steps = %s", got)
	}
	for id, s := range statuses {
		if s != "pass" {
			t.Errorf("%s = %s: %+v", id, s, rep.Checks)
		}
	}
	if !rep.OK() {
		t.Fatalf("report not OK: %+v", rep.Checks)
	}
	// The snapshot step names the digest a grant has to pin.
	if rep.ContentDigest == "" {
		t.Fatal("no content digest in the report")
	}
	for _, c := range rep.Checks {
		if c.ID == "snapshot" && !strings.Contains(c.Detail, rep.ContentDigest) {
			t.Fatalf("snapshot detail %q does not show content_digest %s", c.Detail, rep.ContentDigest)
		}
	}
	// One ssh, and it was `remote version`: no session was started, so no
	// grant was claimed and no tools were listed.
	got := sshInvocations(t, count)
	if len(got) != 1 || !strings.Contains(got[0], "remote' 'version") || strings.Contains(got[0], "session") {
		t.Fatalf("ssh invocations: %v", got)
	}
}

func TestDoctorRawFailsForAnImageThatDoesNotReportRawMode(t *testing.T) {
	o, _, _, count := rawOptions(t, "version", "")
	rep := Doctor(context.Background(), o)
	if rep.OK() {
		t.Fatalf("an image with no modes passed: %+v", rep.Checks)
	}
	last := rep.Checks[len(rep.Checks)-1]
	if last.ID != "raw-mode" || last.Status != "fail" || last.ReasonCode != CodeRemoteRejected || !strings.Contains(last.Detail, "does not serve raw") {
		t.Fatalf("last check = %+v", last)
	}
	if n := len(sshInvocations(t, count)); n != 1 {
		t.Fatalf("ssh ran %d times", n)
	}

	// An image that reports modes, but not raw, fails the same way.
	o, _, _, _ = rawOptions(t, "version", "")
	t.Setenv("PILOT_MCP_FAKE_SSH", "version-no-raw")
	rep = Doctor(context.Background(), o)
	if rep.OK() {
		t.Fatalf("an image without raw passed: %+v", rep.Checks)
	}
}

// Observe and edit keep exactly the six steps of spec §5.5, with no raw step.
func TestDoctorObserveAndEditKeepTheirSixSteps(t *testing.T) {
	for _, mode := range []string{mcpwire.ModeObserve, mcpwire.ModeEdit} {
		t.Run(mode, func(t *testing.T) {
			o, _, _, _ := connectOptions(t, "version-modes", mode)
			rep := Doctor(context.Background(), o)
			var ids []string
			for _, c := range rep.Checks {
				ids = append(ids, c.ID)
				if c.ID == "snapshot" && strings.Contains(c.Detail, "content_digest") {
					t.Errorf("%s snapshot detail changed: %q", mode, c.Detail)
				}
			}
			if got := strings.Join(ids, ","); got != "profile,git,snapshot,remote-version,session,mcp-tools" {
				t.Fatalf("steps = %s", got)
			}
		})
	}
}
