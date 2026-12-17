package mcpclient

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
			diagnostic := "connection reset by peer"
			if tc.code == CodeGitAuthRequired {
				diagnostic += "\nPermission denied (publickey)."
			}
			return "", classifyGitError([]string{"ls-remote"}, diagnostic, errors.New("exit status 128"))
		})
		cancel()
		if err == nil || calls != tc.want || s.Retries != tc.want-1 {
			t.Fatalf("retry %+v calls=%d err=%v", tc, calls, err)
		}
	}
}

// Run native Git with an SSH replacement that only prints synthetic diagnostics.
// Git adds its own generic repository-access footer; no connection is attempted.
func TestStartupNativeGitRetryClassification(t *testing.T) {
	const reset = "kex_exchange_identification: read: Connection reset by peer"
	const dns = "ssh: Could not resolve hostname git.example.invalid: Temporary failure in name resolution"
	for _, tc := range []struct {
		name       string
		diagnostic string
		code       string
		cancel     bool
		calls      int
	}{
		{"reset remains bounded", reset, CodeGitFailed, false, 2},
		{"DNS remains bounded", dns, CodeGitFailed, false, 2},
		{"reset after warning", "warning: synthetic SSH diagnostic\n" + reset, CodeGitFailed, false, 2},
		{"DNS after warning", "warning: synthetic SSH diagnostic\n" + dns, CodeGitFailed, false, 2},
		{"permission denial", "git@git.example.invalid: Permission denied (publickey).", CodeGitAuthRequired, false, 1},
		{"auth precedes reset", "Permission denied (publickey).\n" + reset, CodeGitAuthRequired, false, 1},
		{"auth follows reset", reset + "\nAuthentication failed", CodeGitAuthRequired, false, 1},
		{"host key overrides DNS", dns + "\nHost key verification failed.", CodeGitAuthRequired, false, 1},
		{"username required", "could not read username\n" + reset, CodeGitAuthRequired, false, 1},
		{"prompt disabled", "terminal prompts disabled\n" + dns, CodeGitAuthRequired, false, 1},
		{"generic footer fallback", "synthetic SSH failure", CodeGitAuthRequired, false, 1},
		{"cancelled reset", reset, CodeGitFailed, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helper := filepath.Join(t.TempDir(), "ssh-fixture")
			if err := os.WriteFile(helper, []byte("#!/bin/sh\nprintf '%s\\n' \"$PILOT_TEST_GIT_SSH_DIAGNOSTIC\" >&2\nexit 255\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GIT_SSH_COMMAND", "'"+strings.ReplaceAll(helper, "'", "'\\''")+"'")
			t.Setenv("GIT_SSH_VARIANT", "ssh")
			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
			t.Setenv("GIT_ALLOW_PROTOCOL", "ssh")
			t.Setenv("LC_ALL", "C")
			t.Setenv("PILOT_TEST_GIT_SSH_DIAGNOSTIC", tc.diagnostic)
			const url = "ssh://git.example.invalid/org/config.git"
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			args := []string{"ls-remote", url, "refs/heads/main"}
			cmd := exec.CommandContext(ctx, "git", args...)
			cmd.Dir = t.TempDir()
			cmd.Env = gitEnv()
			out, gitErr := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(gitErr, &exit) || exit.ExitCode() != 128 {
				t.Fatalf("native git exit = %v, output = %q", gitErr, out)
			}
			if !strings.Contains(string(out), "fatal: Could not read from remote repository.") {
				t.Fatalf("native git did not append the repository-access footer: %q", out)
			}
			classified := classifyGitError(args, string(out), gitErr)
			if !hasCode(classified, tc.code) {
				t.Errorf("classification = %v, want %s", classified, tc.code)
			}
			e, ok := errors.AsType[*Error](classified)
			if !ok || e.Msg != "git ls-remote: "+strings.Split(tc.diagnostic, "\n")[0] {
				t.Errorf("diagnostic must remain the first line only: %v", classified)
			}
			repo, err := openGitCache(ctx, t.TempDir(), url, 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			var startup Startup
			calls := 0
			_, err = startup.resolve(ctx, func(ctx context.Context) (string, error) {
				calls++
				rev, err := repo.resolve(ctx, "main")
				if tc.cancel {
					cancel()
				}
				return rev, err
			})
			if err == nil || calls != tc.calls || startup.Retries != tc.calls-1 {
				t.Fatalf("calls=%d retries=%d err=%v; want calls=%d retries=%d", calls, startup.Retries, err, tc.calls, tc.calls-1)
			}
			if tc.cancel {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled resolve = %v, want context.Canceled", err)
				}
			} else if !hasCode(err, tc.code) {
				t.Fatalf("resolve = %v, want %s", err, tc.code)
			}
		})
	}
}
