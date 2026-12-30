//go:build !windows

package main

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/kjelly/pilot/internal/approvalsig"
	"golang.org/x/crypto/ssh/agent"
)

// TestMain doubles as the real program, so a test can run it as a process
// with a real terminal, a real agent socket and a real signal.
func TestMain(m *testing.M) {
	if os.Getenv("PILOT_APPROVE_CHILD") == "1" {
		main()
	}
	os.Exit(m.Run())
}

// child prepares the program as a process that talks to ag over a socket.
func child(t *testing.T, ag agent.Agent, args ...string) (*exec.Cmd, *strings.Builder) {
	t.Helper()
	// Not t.TempDir(): a socket path is limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "pa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent")
	if ag != nil {
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { _ = agent.ServeAgent(ag, c) }()
			}
		}()
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = []string{"PILOT_APPROVE_CHILD=1", "SSH_AUTH_SOCK=" + sock, "TZ=Asia/Taipei"}
	cmd.Dir = dir
	var out strings.Builder
	cmd.Stdout = &out
	return cmd, &out
}

func exitCode(err error) int {
	if e, ok := errors.AsType[*exec.ExitError](err); ok {
		return e.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

// runOnTerminal runs cmd with stdin and stderr on a terminal, types answer at
// the confirmation prompt and returns the exit code and what was displayed.
func runOnTerminal(t *testing.T, cmd *exec.Cmd, answer string) (int, string) {
	t.Helper()
	ptmx, tty, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	cmd.Stdin, cmd.Stderr = tty, tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true} // Ctrl-C reaches the child
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	tty.Close()
	timer := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()
	var screen strings.Builder
	buf := make([]byte, 4096)
	typed := false
	for {
		n, err := ptmx.Read(buf)
		screen.Write(buf[:n])
		if !typed && strings.Contains(screen.String(), "anything else to cancel: ") {
			typed = true
			if _, err := io.WriteString(ptmx, answer); err != nil {
				t.Fatal(err)
			}
		}
		if err != nil {
			break // the child closed the terminal
		}
	}
	return exitCode(cmd.Wait()), screen.String()
}

func TestProcessOnATerminal(t *testing.T) {
	for name, c := range map[string]struct {
		answer string
		code   int
	}{
		"confirmed":   {"yes\n", exitOK},
		"declined":    {"n\n", exitCancelled},
		"interrupted": {"\x03", exitCancelled},
		"end of file": {"\x04", exitCancelled},
	} {
		t.Run(name, func(t *testing.T) {
			ag := newTestAgent(t, "ed25519")
			cmd, out := child(t, ag, oneTime("--expires-in", "1h")...)
			code, screen := runOnTerminal(t, cmd, c.answer)
			if code != c.code {
				t.Fatalf("exit %d, want %d\n%s", code, c.code, screen)
			}
			if c.code != exitOK {
				if out.String() != "" || ag.signs.Load() != 0 {
					t.Fatalf("stdout %q, %d signatures", out, ag.signs.Load())
				}
				return
			}
			token := oneLine(t, result{code, out.String(), screen})
			v, err := approvalsig.VerifyApproval(token)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(screen, v.ID) || strings.Contains(screen, token) {
				t.Errorf("screen:\n%s", screen)
			}
			if d := time.Until(v.Expires); d < 55*time.Minute || d > time.Hour {
				t.Errorf("expires in %v", d)
			}
			if !strings.Contains(screen, "+08:00 CST") {
				t.Errorf("no local time of the process's zone on the screen:\n%s", screen)
			}
		})
	}
}

func TestProcessWithoutATerminal(t *testing.T) {
	ag := newTestAgent(t, "ed25519")
	cmd, out := child(t, ag, oneTime("--expires-in", "1h")...)
	cmd.Stdin = strings.NewReader("yes\n")
	if code := exitCode(cmd.Run()); code != exitInvalid || out.String() != "" || ag.signs.Load() != 0 {
		t.Fatalf("exit %d, stdout %q, %d signatures", code, out, ag.signs.Load())
	}
}

func TestProcessAgentUnreachable(t *testing.T) {
	for name, env := range map[string]string{"nothing listens": "", "not set": "SSH_AUTH_SOCK="} {
		t.Run(name, func(t *testing.T) {
			cmd, out := child(t, nil, oneTime("--expires-in", "1h", "--yes")...)
			if env != "" {
				cmd.Env = append(cmd.Env, env)
			}
			var stderr strings.Builder
			cmd.Stderr = &stderr
			if code := exitCode(cmd.Run()); code != exitKey || out.String() != "" || !strings.Contains(stderr.String(), "cannot reach the SSH agent") {
				t.Fatalf("exit %d, stdout %q\n%s", code, out, stderr.String())
			}
		})
	}
}
