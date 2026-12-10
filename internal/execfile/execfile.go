// Package execfile writes a file that a test is about to execute, without the
// "text file busy" race (ETXTBSY; kjelly/pilot#546).
//
// The race. Linux refuses execve of a file that any process still has open for
// writing. os.WriteFile opens the file with O_CLOEXEC, so no program started
// afterwards inherits the descriptor, but a fork that happens between the open
// and the close in the same Go process copies the descriptor into the child,
// and the child keeps it until its own execve closes it (golang/go#22315).
// While that child exists, the file the test wrote is "open for writing" in
// the child, and a test that executes it right after the write fails with
// "fork/exec <path>: text file busy". Any other goroutine of the same process
// that starts a program makes this happen: a parallel test, a background
// reader, a helper that shells out. It is a rare, load-dependent flake, so a
// green run proves nothing.
//
// Writing to a temporary file and renaming it over the target does not help
// (the descriptor of the temporary file is the one the child inherits, and
// the inode is the same), and retrying the exec only hides the race and
// depends on how long the other child lives. What does work is to keep every
// fork out of the window: syscall.ForkLock is the RWMutex that os/exec holds
// for writing while it forks, so holding it for reading across the open, the
// write and the close means no fork can run while the descriptor exists.
//
// Use WriteFile for every file a test, or a test support package, writes and
// later executes: a fake binary on PATH, a daemon copy, a script handed to
// sh -c or to ansible-playbook. A file that is only read (configuration, a
// directory) does not need it. The repository-wide guard in this package's
// tests (TestRegression_ParallelTestsWriteExecutablesForkSafely) fails a
// test that writes an executable file with os.WriteFile from a parallel test
// instead.
//
// Rules for callers:
//
//   - Never start a program (exec.Command(...).Run, Start, Output) between
//     the write and a call to WriteFile; WriteFile only writes. It cannot be
//     nested inside itself or inside any code that forks, because the fork
//     waits for the read lock to be released and the goroutine holding it
//     would wait for the fork.
//   - This package is for tests and test support. No pilot binary imports it,
//     and nothing in production code should: pilot's own writes of files it
//     executes go through the code that owns them.
//
// The lock covers forks in this process only. A different process (another
// package's test binary run in parallel by go test) has its own descriptors
// and cannot inherit this one.
package execfile

import (
	"io/fs"
	"os"
	"syscall"
)

// WriteFile has the semantics of os.WriteFile: it creates name if it does not
// exist (with permission perm before umask), truncates it if it does, writes
// data and closes it, returning the first error. Unlike os.WriteFile it holds
// syscall.ForkLock for reading until the file is closed, so no fork in this
// process can copy the write descriptor into a child. When it returns nil the
// file is closed and a following exec of name cannot fail with ETXTBSY
// because of a sibling goroutine's fork.
//
// The bytes of a file that is still being executed by another process cannot
// be replaced, as with os.WriteFile (the open fails with ETXTBSY); WriteFile
// does not retry.
func WriteFile(name string, data []byte, perm fs.FileMode) error {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(name, data, perm)
}
