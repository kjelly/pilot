package mcpclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartupHistorySafeAndScoped(t *testing.T) {
	state := filepath.Join(t.TempDir(), "sessions.jsonl")
	for _, p := range []string{"prod", "staging"} {
		o := &Options{StatePath: state, ProfileName: p, Image: "invalid image private-marker"}
		if err := Connect(t.Context(), o); err == nil {
			t.Fatal("invalid image accepted")
		}
	}
	rows, err := StartupHistory(state, "staging")
	if err != nil || len(rows) != 1 || rows[0].Stage != "image" || rows[0].Reason != CodeProfileInvalid || rows[0].Result != "failed" {
		t.Fatalf("history %+v %v", rows, err)
	}
	b, err := os.ReadFile(startupPath(state))
	if err != nil || strings.Contains(string(b), "private-marker") {
		t.Fatal("unsafe trace or missing file")
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed attempt became an edit session")
	}
}
func TestStartupRetryBounded(t *testing.T) {
	for _, tc := range []struct {
		code   string
		cancel bool
		want   int
	}{{CodeGitFailed, false, 2}, {CodeGitAuthRequired, false, 1}, {CodeGitFailed, true, 1}} {
		ctx, cancel := context.WithCancel(t.Context())
		var s Startup
		calls := 0
		_, err := s.resolve(ctx, func(context.Context) (string, error) {
			calls++
			if tc.cancel {
				cancel()
			}
			return "", &Error{Code: tc.code, Msg: "connection reset by peer"}
		})
		cancel()
		if err == nil || calls != tc.want || s.Retries != tc.want-1 {
			t.Fatalf("retry %+v calls=%d err=%v", tc, calls, err)
		}
	}
}
