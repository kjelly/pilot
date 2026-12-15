package mcpclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Startup describes transport startup only. MCP initialization belongs to the client.
type Startup struct {
	Time      time.Time        `json:"time"`
	Profile   string           `json:"profile"`
	Stage     string           `json:"stage"`
	Result    string           `json:"result"`
	Reason    string           `json:"reason,omitempty"`
	Elapsed   map[string]int64 `json:"elapsed_ms"`
	Retries   int              `json:"retries"`
	SessionID string           `json:"session_id,omitempty"`
	since     time.Time
}

func (s *Startup) step(stage string) {
	now := time.Now()
	if s.Stage != "" {
		s.Elapsed[s.Stage] += now.Sub(s.since).Milliseconds()
	}
	s.Stage, s.since = stage, now
}

func startupPath(state string) string { return filepath.Join(filepath.Dir(state), "startup.jsonl") }

// RecordProfileFailure records only a validated profile name and the failure
// stage. Parser errors may contain sensitive input and are never serialized.
func RecordProfileFailure(profile string, started time.Time) error {
	state, err := DefaultStatePath()
	if err != nil {
		return err
	}
	if !profileNamePattern.MatchString(profile) {
		profile = ""
	}
	return appendJSONLine(startupPath(state), Startup{
		Time: started.UTC(), Profile: profile, Stage: "profile", Result: "failed", Reason: CodeProfileInvalid,
		Elapsed: map[string]int64{"profile": time.Since(started).Milliseconds()},
	})
}

func (s *Startup) finish(ctx context.Context, state string, err error) error {
	s.step(s.Stage)
	s.Result = "remote_ready"
	if err != nil {
		s.Result = "failed"
		s.Reason = "STARTUP_FAILED"
		if e, ok := errors.AsType[*Error](err); ok {
			s.Reason = e.Code
		}
		if ctx.Err() != nil {
			s.Reason = "CANCELLED"
		}
	}
	if state == "" {
		return nil
	}
	return appendJSONLine(startupPath(state), s)
}

// StartupHistory reads the last 50 matching attempts without exposing raw error messages.
func StartupHistory(state, profile string) ([]Startup, error) {
	out := []Startup{}
	f, err := os.Open(startupPath(state))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var s Startup
		if json.Unmarshal(sc.Bytes(), &s) != nil || s.Result == "" || (profile != "" && profile != s.Profile) {
			continue
		}
		if len(out) == 50 {
			out = out[1:]
		}
		out = append(out, s)
	}
	return out, sc.Err()
}

// Only repeat a transient Git read before any SSH process or MCP request exists.
func (s *Startup) resolve(ctx context.Context, resolve func(context.Context) (string, error)) (string, error) {
	rev, err := resolve(ctx)
	e, ok := errors.AsType[*Error](err)
	if !ok || e.Code != CodeGitFailed {
		return rev, err
	}
	msg := strings.ToLower(e.Msg)
	if !strings.Contains(msg, "connection reset by peer") && !strings.Contains(msg, "temporary failure in name resolution") {
		return rev, err
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-time.After(250 * time.Millisecond):
		s.Retries++
		return resolve(ctx)
	}
}
