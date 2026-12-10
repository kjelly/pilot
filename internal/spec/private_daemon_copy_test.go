package spec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/kjelly/pilot/internal/execfile"
	"github.com/kjelly/pilot/internal/execfile/execfiletest"
)

// privateDaemonCopy copies the installed program name (found on PATH) byte for byte to dir/name,
// executable, and returns the path of the copy. A test that starts rsyslogd runs the copy instead of
// the installed binary so that the host's path-attached AppArmor profile does not apply (the Wazuh
// native harness and the log-server receiver tests all do this). It is the one place that writes the
// copy: the write goes through execfile.WriteFile because the copy is executed right after, and a
// fork by another parallel test in between the open and the close of a plain os.WriteFile made the
// exec fail with "fork/exec <dir>/rsyslogd: text file busy" (kjelly/pilot#546).
//
// A missing program fails the test: callers that can run on a machine without it skip first
// (requireSiemReceiverTools).
func privateDaemonCopy(t *testing.T, name, dir string) string {
	t.Helper()
	installed, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(installed)
	if err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(dir, name)
	if err := execfile.WriteFile(private, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	return private
}

// TestRegression_PrivateDaemonCopyIsRaceFreeUnderAForkStorm is the regression of kjelly/pilot#546 at
// the helper the two flaky tests share: parallel subtests copy the daemon and run the copy at once,
// the way startSiemReceiver and startNetworkReceiver do, while a fork storm stands in for every other
// parallel test of the package that starts a command. With a plain os.WriteFile in privateDaemonCopy
// the run fails with "text file busy" within the first dozens of copies; with execfile.WriteFile it
// never does. The program is rsyslogd when it is installed (the real case) and true(1) otherwise: the
// race does not depend on which binary is copied. Each copy is removed once it has run, so the disk
// in use stays at one copy per writer, not at all 1000.
func TestRegression_PrivateDaemonCopyIsRaceFreeUnderAForkStorm(t *testing.T) {
	program, args := "rsyslogd", []string{"-v"}
	if _, err := exec.LookPath(program); err != nil {
		program, args = "true", nil
	}
	if _, err := exec.LookPath(program); err != nil {
		t.Skipf("neither rsyslogd nor true is installed: %v", err)
	}
	execfiletest.ForkStorm(t, 8)

	const writers, copiesEach = 4, 250
	var busy, ran atomic.Int64
	t.Run("copies", func(t *testing.T) {
		for w := 0; w < writers; w++ {
			t.Run(fmt.Sprintf("writer-%d", w), func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				for i := 0; i < copiesEach; i++ {
					// A fresh name per copy: the daemon the tests start is a new file too.
					sub := filepath.Join(dir, fmt.Sprint(i))
					if err := os.Mkdir(sub, 0o755); err != nil {
						t.Fatal(err)
					}
					copyOf := privateDaemonCopy(t, program, sub)
					err := exec.Command(copyOf, args...).Run()
					// Drop the copy as soon as it has run: kept until the subtest ends,
					// 1000 copies of rsyslogd (about 820 KB each) fill a small tmpfs.
					// The peak is one copy per writer.
					if rmErr := os.RemoveAll(sub); rmErr != nil {
						t.Fatal(rmErr)
					}
					ran.Add(1)
					switch {
					case err == nil:
					case execfiletest.IsBusy(err):
						busy.Add(1)
					default:
						t.Fatalf("run %s: %v", copyOf, err)
					}
				}
			})
		}
	})
	if got, want := ran.Load(), int64(writers*copiesEach); got != want {
		t.Fatalf("ran %d of %d copies", got, want)
	}
	if busy.Load() != 0 {
		t.Fatalf("%d of %d runs of the private copy of %s failed with text file busy: a fork copied the write descriptor", busy.Load(), ran.Load(), program)
	}
}
