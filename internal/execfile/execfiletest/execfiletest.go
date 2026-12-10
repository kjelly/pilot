// Package execfiletest is the fork storm shared by the tests of
// internal/execfile and of the packages that write executables with it
// (kjelly/pilot#546). Test support only: nothing in a binary imports it.
package execfiletest

import (
	"errors"
	"os/exec"
	"sync"
	"syscall"
	"testing"
)

// IsBusy reports whether err is the kernel's refusal to execute a file that
// some process still has open for writing: ETXTBSY, "text file busy".
func IsBusy(err error) bool { return errors.Is(err, syscall.ETXTBSY) }

// ForkStorm starts workers goroutines that fork and exec a trivial program in
// a loop, the way a parallel test starting its own commands does. While it
// runs, every write of an executable file in this process that is not guarded
// by syscall.ForkLock races with a fork. The storm stops when the returned
// function is called; the function is also registered with t.Cleanup and is
// safe to call twice. The test is skipped when the system has no true(1).
func ForkStorm(t testing.TB, workers int) (stop func()) {
	t.Helper()
	prog, err := exec.LookPath("true")
	if err != nil {
		t.Skipf("no true(1) to fork: %v", err)
	}
	quit := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-quit:
					return
				default:
				}
				_ = exec.Command(prog).Run()
			}
		}()
	}
	var once sync.Once
	stop = func() {
		once.Do(func() {
			close(quit)
			wg.Wait()
		})
	}
	t.Cleanup(stop)
	return stop
}
