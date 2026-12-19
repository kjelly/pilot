//go:build unix

package rawgrant

import (
	"os/exec"
	"syscall"
)

// isolate puts the command in its own process group and makes cancellation
// kill the whole group, so a verifier that was started and then hung (or
// started a helper) leaves nothing behind.
func isolate(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
