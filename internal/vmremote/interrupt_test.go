package vmremote

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/vmtarget"
)

// guardSeams is the guard of this process with its signal handling replaced:
// Notify hands the test the channel a real signal would arrive on, Stop and
// the final raise are recorded. No test sends a signal to the go test
// process or its group.
type guardSeams struct {
	mu                sync.Mutex
	ch                chan<- os.Signal
	notifies, stops   int
	raised            chan os.Signal
	atRaise           func() // runs when the guard would end pilot
	stopsAtFirstRaise int
}

// armGuard turns the guard on for sigs with the seams above, and restores
// everything when the test ends.
func armGuard(t *testing.T, sigs ...os.Signal) *guardSeams {
	t.Helper()
	s := &guardSeams{raised: make(chan os.Signal, 4)}
	oldN, oldS, oldR := notifySignals, stopSignals, raiseSignal
	notifySignals = func(c chan<- os.Signal, _ ...os.Signal) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.notifies++
		s.ch = c
	}
	stopSignals = func(chan<- os.Signal) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stops++
	}
	raiseSignal = func(sig os.Signal) {
		s.mu.Lock()
		s.stopsAtFirstRaise = s.stops
		s.mu.Unlock()
		if s.atRaise != nil {
			s.atRaise()
		}
		s.raised <- sig
	}
	resetGuard := func() {
		guard.mu.Lock()
		defer guard.mu.Unlock()
		if guard.quit != nil && guard.ch != nil {
			close(guard.quit)
		}
		guard.sigs, guard.live, guard.ch, guard.quit, guard.interrupted = nil, nil, nil, nil, nil
	}
	resetGuard()
	t.Cleanup(func() {
		resetGuard()
		notifySignals, stopSignals, raiseSignal = oldN, oldS, oldR
	})
	HandleInterrupts(sigs)
	return s
}

// trigger delivers sig to the guard the way the signal package would.
func (s *guardSeams) trigger(t *testing.T, sig os.Signal) {
	t.Helper()
	s.mu.Lock()
	ch := s.ch
	s.mu.Unlock()
	if ch == nil {
		t.Fatal("the guard catches no signal: no request is in flight")
	}
	ch <- sig
}

func (s *guardSeams) counts() (notifies, stops int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.notifies, s.stops
}

// gone reports whether pid no longer runs (or is a zombie waiting for its
// parent's Wait).
func gone(pid int) bool {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	// "pid (comm) S ..."; comm may contain spaces and parentheses.
	i := strings.LastIndexByte(string(raw), ')')
	return i >= 0 && len(raw) > i+2 && raw[i+2] == 'Z'
}

func waitGone(t *testing.T, what string, pid int, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !gone(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("%s (pid %d) is still alive %s after the interrupt", what, pid, within)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func activePids(t *testing.T, gate string) []int {
	t.Helper()
	entries, _ := os.ReadDir(filepath.Join(gate, "active"))
	var pids []int
	for _, e := range entries {
		n, err := strconv.Atoi(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		pids = append(pids, n)
	}
	return pids
}

func sshRequests(t *testing.T, log string) int {
	t.Helper()
	n := 0
	for _, l := range lines(t, log) {
		if strings.HasPrefix(l, "cmd ") && strings.Contains(l, "vm-target worker") {
			n++
		}
	}
	return n
}

// TestInterruptEndsEveryRequestInFlight: two requests in flight and one
// waiting for a slot (max_parallel 2) when a signal arrives. By the time the
// guard would end pilot both ssh process groups are gone, each in-flight
// request says what is unknown and the exact command that cleans up (never
// the exec argv or stdin), the catching had stopped, and the waiting
// request starts no ssh.
func TestInterruptEndsEveryRequestInFlight(t *testing.T) {
	e := newRemoteEnv(t, "gate")
	gate := t.TempDir()
	if err := os.Mkdir(filepath.Join(gate, "active"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMREMOTE_TEST_GATE", gate)
	if err := e.client.EnsureWorker(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.WriteFile(filepath.Join(gate, "release"), nil, 0o600) })
	s := armGuard(t, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	const argvSentinel, stdinSentinel = "ARGV-SENTINEL-4412", "STDIN-SENTINEL-9071"
	type outcome struct {
		op  string
		err error
	}
	results := make(chan outcome, 3)
	do := func(op, name string, args any) {
		_, err := e.client.Do(context.Background(), op, name, args)
		results <- outcome{op, err}
	}
	go do(OpUp, "tester-x1", UpArgs{BaseImage: "ubuntu-24.04"})
	go do(OpExec, "tester-x2", ExecArgs{Argv: []string{"kinit", argvSentinel}, Stdin: []byte(stdinSentinel)})
	deadline := time.Now().Add(30 * time.Second)
	for len(activePids(t, gate)) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("the two requests never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	pids := activePids(t, gate)
	if len(e.client.sem) != cap(e.client.sem) {
		t.Fatalf("%d of %d slots held with two requests in flight", len(e.client.sem), cap(e.client.sem))
	}
	go do(OpSnapshot, "tester-x3", TagArgs{Tag: "t1"})
	time.Sleep(300 * time.Millisecond) // it waits for a slot: nothing may start for it
	if n, _ := s.counts(); n != 1 {
		t.Fatalf("Notify called %d times with two requests in flight, want once (one channel shared by every request)", n)
	}
	sent := sshRequests(t, e.sshLog)

	var stderrAtRaise string
	var deadAtRaise []bool
	var returnedAtRaise int
	s.atRaise = func() {
		// Nothing may return to its caller before pilot is ended: a caller
		// that gets the error could exit with an error status first.
		time.Sleep(200 * time.Millisecond)
		returnedAtRaise = len(results)
		stderrAtRaise = e.stderr.String()
		for _, pid := range pids {
			ok := false
			for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
				if ok = gone(pid); ok {
					break
				}
			}
			deadAtRaise = append(deadAtRaise, ok)
		}
	}
	s.trigger(t, syscall.SIGINT)
	select {
	case sig := <-s.raised:
		if sig != syscall.SIGINT {
			t.Fatalf("pilot would be ended with %v, want the signal that arrived", sig)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the guard never ended pilot")
	}
	if returnedAtRaise != 0 {
		t.Errorf("%d requests returned before the guard ended pilot", returnedAtRaise)
	}
	for i, ok := range deadAtRaise {
		if !ok {
			t.Errorf("ssh pid %d was still alive when the guard ended pilot", pids[i])
		}
	}
	if _, stops := s.counts(); stops != 1 || s.stopsAtFirstRaise != 1 {
		t.Errorf("Stop called %d times (%d before ending pilot), want once and before: the re-raise must not be caught by the guard", stops, s.stopsAtFirstRaise)
	}
	for _, want := range []string{
		"remote lab: up of x1 interrupted by SIGINT; the result is unknown; this host kept its session: `pilot vm-target down --remote lab --name x1`",
		"remote lab: exec in x2 interrupted by SIGINT; the guest command may still run until it ends",
	} {
		if !strings.Contains(stderrAtRaise, want) {
			t.Errorf("stderr at the time of the re-raise lacks %q:\n%s", want, stderrAtRaise)
		}
	}
	for _, secret := range []string{argvSentinel, stdinSentinel} {
		if strings.Contains(e.stderr.String(), secret) {
			t.Errorf("the guidance carries the exec argv or stdin (%q): %s", secret, e.stderr.String())
		}
	}

	got := map[string]error{}
	for i := 0; i < 3; i++ {
		select {
		case r := <-results:
			got[r.op] = r.err
		case <-time.After(30 * time.Second):
			t.Fatal("a request never returned")
		}
	}
	for _, op := range []string{OpUp, OpExec} {
		var te *TransportError
		if !errors.As(got[op], &te) || !strings.Contains(te.Error(), "interrupted by SIGINT") || te.NotSent {
			t.Errorf("%s in flight: %v, want a transport error naming the interrupt", op, got[op])
		}
	}
	var te *TransportError
	if !errors.As(got[OpUp], &te) || !te.Unknown() {
		t.Errorf("an interrupted up must be of unknown result: %v", got[OpUp])
	}
	if !errors.As(got[OpSnapshot], &te) || !te.NotSent || te.Unknown() || !strings.Contains(te.Error(), "not sent: pilot was interrupted by SIGINT") {
		t.Errorf("the request that was waiting for a slot: %v, want a not-sent transport error that is not of unknown result", got[OpSnapshot])
	}
	if after := sshRequests(t, e.sshLog); after != sent {
		t.Errorf("%d ssh runs after the interrupt, were %d: a request started an ssh after the signal", after, sent)
	}
	if _, err := e.client.Do(context.Background(), OpList, "", nil); err == nil || !strings.Contains(err.Error(), "not sent") {
		t.Errorf("a request after the interrupt: %v, want not sent", err)
	}
	if after := sshRequests(t, e.sshLog); after != sent {
		t.Errorf("a request started an ssh after the interrupt (%d runs, were %d)", after, sent)
	}
}

// TestInterruptCatchesSignalsOnlyWhileARequestRuns: the signals are caught
// from the first request's start to the last one's end and not otherwise;
// a Client with no HandleInterrupts never catches them.
func TestInterruptCatchesSignalsOnlyWhileARequestRuns(t *testing.T) {
	t.Run("armed", func(t *testing.T) {
		e := newRemoteEnv(t, "serve")
		s := armGuard(t, syscall.SIGINT)
		for i := 1; i <= 2; i++ {
			if _, err := e.client.Do(context.Background(), OpList, "", nil); err != nil {
				t.Fatal(err)
			}
			// EnsureWorker's runs and the request itself: each stretch
			// of requests in flight is one Notify and one Stop.
			n, stops := s.counts()
			if n != stops || n < i {
				t.Fatalf("after %d lists: Notify %d, Stop %d: every Notify needs its Stop once the last request ended", i, n, stops)
			}
		}
	})
	t.Run("not armed", func(t *testing.T) {
		e := newRemoteEnv(t, "serve")
		s := armGuard(t)
		if _, err := e.client.Do(context.Background(), OpList, "", nil); err != nil {
			t.Fatal(err)
		}
		if n, stops := s.counts(); n != 0 || stops != 0 {
			t.Fatalf("Notify %d, Stop %d without HandleInterrupts: the local host's behaviour must not change", n, stops)
		}
	})
}

// TestInterruptDuringSetupSaysNothingChanged: the worker preparation (upload)
// is a request too.
func TestInterruptDuringSetupSaysNothingChanged(t *testing.T) {
	got := interruptGuidance("lab", "tester", runInfo{}, syscall.SIGTERM)
	if !strings.Contains(got, "interrupted by SIGTERM while preparing the worker") || !strings.Contains(got, "no VM was changed") {
		t.Fatalf("guidance = %q", got)
	}
}

// TestInterruptGuidanceByOperation: the recovery line of each operation.
func TestInterruptGuidanceByOperation(t *testing.T) {
	for _, tc := range []struct {
		info runInfo
		want []string
	}{
		{runInfo{op: OpDown, name: "tester-a"}, []string{"down of a interrupted by SIGHUP", "re-run `pilot vm-target down --remote lab --name a`"}},
		{runInfo{op: OpSnapshot, name: "tester-a", tag: "s1"}, []string{"snapshot of a interrupted", "run `pilot vm-target list --remote lab`"}},
		{runInfo{op: OpReset, name: "tester-a"}, []string{"run `pilot vm-target list --remote lab`"}},
		{runInfo{op: OpResizeDisk, name: "tester-a"}, []string{"run `pilot vm-target list --remote lab`"}},
		{runInfo{op: OpRollback, name: "tester-a", tag: "s1"}, []string{"run `pilot vm-target list --remote lab`", "`pilot vm-target rollback --remote lab --name a --tag s1`"}},
		{runInfo{op: OpGet, name: "tester-a"}, []string{"nothing was changed"}},
	} {
		got := interruptGuidance("lab", "tester", tc.info, syscall.SIGHUP)
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q lacks %q", tc.info.op, got, w)
			}
		}
	}
	// A tag that is not safe to repeat in a command is left out.
	got := interruptGuidance("lab", "tester", runInfo{op: OpRollback, name: "tester-a", tag: "a b;rm"}, syscall.SIGINT)
	if strings.Contains(got, "--tag") || strings.Contains(got, "rm") {
		t.Errorf("an unsafe tag reached the guidance: %q", got)
	}
}

// TestStartupSignalsLeaveIgnoredSignalsAlone: a signal ignored at start
// (nohup) is not caught.
func TestStartupSignalsLeaveIgnoredSignalsAlone(t *testing.T) {
	old := signalIgnored
	oldSigs := startupSigs
	t.Cleanup(func() { signalIgnored, startupOnce, startupSigs = old, sync.Once{}, oldSigs })
	signalIgnored = func(sig os.Signal) bool { return sig == syscall.SIGHUP }
	startupOnce, startupSigs = sync.Once{}, nil
	got := StartupSignals()
	if len(got) != 2 || got[0] != syscall.SIGINT || got[1] != syscall.SIGTERM {
		t.Fatalf("StartupSignals with SIGHUP ignored = %v, want SIGINT and SIGTERM", got)
	}
	signalIgnored = func(os.Signal) bool { return false } // computed once
	if again := StartupSignals(); len(again) != 2 {
		t.Fatalf("StartupSignals changed its answer: %v", again)
	}
}

// TestClassifyInterruptedIsATransportError: an interrupt is never a worker's
// answer. It must not become a RemoteError or a not_found, or the session
// removal rule (only after the worker says the name is absent, spec §5.2)
// would drop the one way back to a target that may exist.
func TestClassifyInterruptedIsATransportError(t *testing.T) {
	c := &Client{Remote: remoteConfig("/x")}
	for _, op := range []string{OpUp, OpDown, OpGet} {
		_, err := c.classify(op, runResult{interrupted: syscall.SIGTERM})
		var te *TransportError
		var re *RemoteError
		if !errors.As(err, &te) || errors.As(err, &re) || errors.Is(err, vmtarget.ErrNotFound) || !strings.Contains(err.Error(), "interrupted by SIGTERM") {
			t.Fatalf("%s interrupted: %v", op, err)
		}
		if te.NotSent || te.Unknown() != mutatingOps[op] {
			t.Errorf("%s interrupted: NotSent=%t Unknown=%t", op, te.NotSent, te.Unknown())
		}
	}
	_, err := c.classify(OpUp, runResult{notSent: &errNotSent{sig: syscall.SIGINT}})
	var te *TransportError
	if !errors.As(err, &te) || !te.NotSent || te.Unknown() {
		t.Fatalf("not sent: %v", err)
	}
}
