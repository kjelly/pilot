//go:build unix

package execfile_test

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/execfile"
	"github.com/kjelly/pilot/internal/execfile/execfiletest"
)

const (
	// stormForkers is the number of goroutines that keep forking, the stand-in
	// for the parallel tests of a package that start their own commands.
	stormForkers = 8
	// stormWriters is the number of goroutines that write a script and run it
	// straight away, the shape of every fake binary a test installs.
	stormWriters = 4
	// stormIterations is how many scripts the helper must write and run
	// without one ETXTBSY. At the rate the unguarded write fails (about one in
	// eight on the machine this was measured on) a helper that does not work
	// and still passes this many runs is not a realistic outcome.
	stormIterations = 1500
	// controlDeadline bounds the unguarded control run. If it has seen no
	// ETXTBSY by then, the kernel semantics this package exists for changed
	// and the test has lost the power to say anything.
	controlDeadline = 20 * time.Second
)

var script = []byte("#!/bin/sh\nexit 0\n")

type writeFunc func(name string, data []byte, perm fs.FileMode) error

// hammer writes a script with write and executes it, from stormWriters
// goroutines at once, while a fork storm runs. It stops after minIterations
// scripts and at least one ETXTBSY (stopOnBusy: the control only needs one),
// or at the deadline. It returns how many runs hit ETXTBSY and how many
// scripts it ran; any other failure fails the test.
func hammer(t *testing.T, write writeFunc, minIterations int, needBusy bool, deadline time.Duration) (busy, runs int64) {
	t.Helper()
	dir := t.TempDir()
	stop := execfiletest.ForkStorm(t, stormForkers)
	defer stop()

	var nBusy, nRuns atomic.Int64
	end := time.Now().Add(deadline)
	var wg sync.WaitGroup
	for w := 0; w < stormWriters; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ; i++ {
				if time.Now().After(end) {
					return
				}
				if nRuns.Load() >= int64(minIterations) && (!needBusy || nBusy.Load() > 0) {
					return
				}
				path := filepath.Join(dir, "w"+strconv.Itoa(w)+"-"+strconv.Itoa(i))
				if err := write(path, script, 0o755); err != nil {
					t.Errorf("write %s: %v", path, err)
					return
				}
				err := exec.Command(path).Run()
				nRuns.Add(1)
				switch {
				case err == nil:
				case execfiletest.IsBusy(err):
					nBusy.Add(1)
				default:
					t.Errorf("run %s: %v", path, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	return nBusy.Load(), nRuns.Load()
}

// TestRegression_WriteFileKeepsForksOutOfTheWriteWindow is the regression of
// kjelly/pilot#546: fork/exec <file>: text file busy.
//
// The control writes with os.WriteFile and must hit ETXTBSY: that is the
// negative control, evidence that this harness reproduces the race on the
// kernel it runs on. execfile.WriteFile, under the same load and for at least
// as many scripts as the control needed, must hit it zero times.
func TestRegression_WriteFileKeepsForksOutOfTheWriteWindow(t *testing.T) {
	// Not parallel: the fork storm must be the only load this test measures.
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("the race needs a fork and a write on different threads: GOMAXPROCS is 1")
	}
	busy, runs := hammer(t, os.WriteFile, stormIterations/10, true, controlDeadline)
	t.Logf("control os.WriteFile: ETXTBSY %d of %d runs", busy, runs)
	if busy == 0 {
		t.Fatalf("os.WriteFile saw no ETXTBSY in %d runs: the control lost its power, so a zero below would prove nothing", runs)
	}

	iterations := stormIterations
	if int(runs) > iterations {
		iterations = int(runs)
	}
	busy, runs = hammer(t, execfile.WriteFile, iterations, false, controlDeadline)
	t.Logf("execfile.WriteFile: ETXTBSY %d of %d runs", busy, runs)
	if runs < int64(iterations) {
		t.Fatalf("execfile.WriteFile ran only %d of %d scripts before the deadline", runs, iterations)
	}
	if busy != 0 {
		t.Fatalf("execfile.WriteFile saw ETXTBSY %d times in %d runs: a fork still copied the write descriptor", busy, runs)
	}
}

// TestWriteFileHasOsWriteFileSemantics pins what callers rely on when they
// swap os.WriteFile for execfile.WriteFile: the same file, the same mode, the
// same truncation, the same errors, and no lock left behind.
func TestWriteFileHasOsWriteFileSemantics(t *testing.T) {
	both := func(t *testing.T, apply func(write writeFunc, dir string) error) (stdErr, helperErr error, stdDir, helperDir string) {
		t.Helper()
		stdDir, helperDir = t.TempDir(), t.TempDir()
		stdErr = apply(os.WriteFile, stdDir)
		helperErr = apply(execfile.WriteFile, helperDir)
		// The helper must never leave ForkLock held, on success or on error.
		if !syscall.ForkLock.TryLock() {
			t.Fatal("execfile.WriteFile returned with syscall.ForkLock still read-locked")
		}
		syscall.ForkLock.Unlock()
		return stdErr, helperErr, stdDir, helperDir
	}
	read := func(t *testing.T, dir, name string) ([]byte, fs.FileMode) {
		t.Helper()
		p := filepath.Join(dir, name)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return b, fi.Mode()
	}

	t.Run("creates the file with the permission", func(t *testing.T) {
		stdErr, helperErr, stdDir, helperDir := both(t, func(write writeFunc, dir string) error {
			return write(filepath.Join(dir, "f"), script, 0o750)
		})
		if stdErr != nil || helperErr != nil {
			t.Fatalf("os.WriteFile: %v, execfile.WriteFile: %v", stdErr, helperErr)
		}
		wantBytes, wantMode := read(t, stdDir, "f")
		gotBytes, gotMode := read(t, helperDir, "f")
		if string(gotBytes) != string(script) || string(gotBytes) != string(wantBytes) {
			t.Fatalf("content %q, want %q", gotBytes, wantBytes)
		}
		if gotMode != wantMode {
			t.Fatalf("mode %v, os.WriteFile gives %v", gotMode, wantMode)
		}
		// Executable for its owner under any sane umask: the property the
		// callers need.
		if gotMode&0o100 == 0 {
			t.Fatalf("mode %v is not executable", gotMode)
		}
	})

	t.Run("truncates and keeps the mode of an existing file", func(t *testing.T) {
		stdErr, helperErr, stdDir, helperDir := both(t, func(write writeFunc, dir string) error {
			p := filepath.Join(dir, "f")
			if err := os.WriteFile(p, []byte("a much longer previous content\n"), 0o600); err != nil {
				return err
			}
			return write(p, []byte("short\n"), 0o755)
		})
		if stdErr != nil || helperErr != nil {
			t.Fatalf("os.WriteFile: %v, execfile.WriteFile: %v", stdErr, helperErr)
		}
		wantBytes, wantMode := read(t, stdDir, "f")
		gotBytes, gotMode := read(t, helperDir, "f")
		if string(gotBytes) != "short\n" || string(gotBytes) != string(wantBytes) {
			t.Fatalf("content %q, want %q (not truncated?)", gotBytes, wantBytes)
		}
		if gotMode != wantMode {
			t.Fatalf("mode %v, os.WriteFile gives %v", gotMode, wantMode)
		}
	})

	t.Run("a missing directory is the same error", func(t *testing.T) {
		stdErr, helperErr, _, _ := both(t, func(write writeFunc, dir string) error {
			return write(filepath.Join(dir, "no", "such", "dir", "f"), script, 0o755)
		})
		if stdErr == nil || helperErr == nil {
			t.Fatalf("os.WriteFile: %v, execfile.WriteFile: %v; both must fail", stdErr, helperErr)
		}
		var pe *fs.PathError
		if !errors.As(helperErr, &pe) || !errors.Is(helperErr, fs.ErrNotExist) || pe.Op != "open" {
			t.Fatalf("execfile.WriteFile error = %#v, want the *fs.PathError of an open that found no directory", helperErr)
		}
	})

	t.Run("an empty write leaves an empty file", func(t *testing.T) {
		stdErr, helperErr, stdDir, helperDir := both(t, func(write writeFunc, dir string) error {
			return write(filepath.Join(dir, "f"), nil, 0o644)
		})
		if stdErr != nil || helperErr != nil {
			t.Fatalf("os.WriteFile: %v, execfile.WriteFile: %v", stdErr, helperErr)
		}
		wantBytes, _ := read(t, stdDir, "f")
		gotBytes, _ := read(t, helperDir, "f")
		if len(gotBytes) != 0 || len(wantBytes) != 0 {
			t.Fatalf("content %q / %q, want empty", gotBytes, wantBytes)
		}
	})
}
