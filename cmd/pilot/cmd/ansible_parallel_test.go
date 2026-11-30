package cmd

import (
	"runtime"
	"sync"
	"testing"
)

// ansibleParallelLimit bounds concurrent ansible-playbook subprocesses to at
// most the host CPU count (and at most GOMAXPROCS), preventing CPU oversubscription
// even when -parallel is raised.
func ansibleParallelLimit() int {
	n := min(runtime.GOMAXPROCS(0), runtime.NumCPU())
	if n < 1 {
		return 1
	}
	return n
}

var ansibleSem = make(chan struct{}, ansibleParallelLimit())

// acquireAnsibleSlot reserves one CPU-bounded slot for running an
// ansible-playbook subprocess and returns an idempotent release function.
func acquireAnsibleSlot(t *testing.T) func() {
	t.Helper()
	ansibleSem <- struct{}{}
	var once sync.Once
	release := func() {
		once.Do(func() {
			<-ansibleSem
		})
	}
	t.Cleanup(release)
	return release
}

func TestAnsibleParallelLimitDoesNotExceedCPUCount(t *testing.T) {
	t.Parallel()
	limit := ansibleParallelLimit()
	if limit < 1 || limit > runtime.NumCPU() {
		t.Fatalf("ansibleParallelLimit() = %d, want in [1, %d]", limit, runtime.NumCPU())
	}
}
