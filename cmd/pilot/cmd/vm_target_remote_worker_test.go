package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/kjelly/pilot/internal/vmtarget"
)

// testAsPilotEnv, set to "1" in the environment of a child process, makes
// this test binary behave as the pilot binary: TestMain runs the real root
// command with the process arguments and exits (runAsPilotIfRequested).
const testAsPilotEnv = "PILOT_CMD_TEST_AS_PILOT"

// runAsPilotIfRequested turns this test binary into the vm-target worker the
// remote end-to-end tests upload (vm_target_remote_e2e_test.go). The worker
// is a separate process, so the in-process seam a CLI test sets
// (vtManagerHostSeams) cannot reach it; setting it here, in the worker's own
// process, is the only way to run the real `vm-target worker` command on a
// machine without a libvirt QEMU service account (CI runners have none).
//
// Only the POSIX-ACL grant for that account is replaced, by a no-op: the
// cobra command, the JSON protocol, the upload with its digest check and the
// shimmed virsh/qemu-img/ssh stay real. Production code is not involved:
// the seam is the one the local CLI tests already use.
//
// It returns immediately unless testAsPilotEnv is "1"; otherwise it never
// returns.
func runAsPilotIfRequested() {
	if os.Getenv(testAsPilotEnv) != "1" {
		return
	}
	vtManagerHostSeams = &vmtarget.HostSeams{
		GrantQEMUOverlayAccess: func(context.Context, string) error { return nil },
	}
	rootCmd.SetArgs(os.Args[1:])
	if err := Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code := 1
		var withCode ExitCoder
		if errors.As(err, &withCode) {
			code = withCode.ExitCode()
		}
		os.Exit(code)
	}
	os.Exit(0)
}
