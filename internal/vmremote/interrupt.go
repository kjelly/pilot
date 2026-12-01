//go:build unix

package vmremote

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kjelly/pilot/internal/childproc"
)

// Every ssh of a Client runs through childproc.Isolate: in a session of its
// own, so the terminal's Ctrl-C and hangup never reach it, and nothing ends
// it when pilot dies of a signal (real OpenSSH ignores SIGPIPE, so it lives
// until the remote command ends: a guest command, or an `up`). childproc
// states the price: only a caller that ends the child itself on those signals
// may use Isolate. This is that caller (spec §4.4, §5.2).
//
// While at least one request is in flight, and only then, the guard catches
// SIGINT, SIGTERM and SIGHUP (those that were not ignored when pilot
// started). On the first one it SIGKILLs the process group of every request
// in flight, synchronously, stops catching, prints one recovery line per
// request, and ends pilot with the same signal, so the exit status is the
// one a local Ctrl-C gives. Nothing else happens: no rollback, no teardown,
// no further request (a request that has not started its ssh is not sent).
// With no request in flight no signal is caught: a SIGTERM during
// ansible-playbook ends pilot as it always did.

// Test seams. Only tests replace them.
var (
	notifySignals = signal.Notify
	stopSignals   = signal.Stop
	signalIgnored = signal.Ignored
	// raiseSignal ends pilot with sig once the guard has done its work.
	raiseSignal = func(sig os.Signal) {
		if s, ok := sig.(syscall.Signal); ok {
			_ = syscall.Kill(os.Getpid(), s)
			// The signal is delivered asynchronously: when it is fatal pilot
			// ends here. Only if it is not (something else took it) does
			// the interrupted request go on to fail with its error.
			time.Sleep(time.Second)
		}
	}
)

var (
	startupOnce sync.Once
	startupSigs []os.Signal
)

// StartupSignals are those of SIGINT, SIGTERM and SIGHUP that were not
// ignored when this is first called (call it once at start, before anything
// catches a signal): a signal ignored at start (nohup, a background job of a
// non-interactive shell) stays ignored.
func StartupSignals() []os.Signal {
	startupOnce.Do(func() {
		for _, s := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
			if !signalIgnored(s) {
				startupSigs = append(startupSigs, s)
			}
		}
	})
	return append([]os.Signal(nil), startupSigs...)
}

// HandleInterrupts turns the guard on for every Client of this process: from
// now on a request in flight is ended when one of sigs arrives (see above).
// A caller that never calls it (this host's vm-target) catches no signal.
func HandleInterrupts(sigs []os.Signal) {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	guard.sigs = append([]os.Signal(nil), sigs...)
}

// runInfo names one ssh run for the recovery line printed when it is
// interrupted. name is a remote domain name; tag is a snapshot tag.
type runInfo struct {
	op, name, tag string
}

// inflight is one request whose ssh runs.
type inflight struct {
	c    *Client
	info runInfo
	cmd  *exec.Cmd
	sig  os.Signal // the signal the guard ended it with
	// handled is closed once the guard has finished with the signal (it has
	// ended pilot, or tried to): the request must not return before, or
	// pilot could exit with an error status first.
	handled <-chan struct{}
}

// interruptGuard is the process-wide registry of requests in flight: one
// Notify channel serves every Client.
type interruptGuard struct {
	mu          sync.Mutex
	sigs        []os.Signal
	live        map[*inflight]struct{}
	ch          chan os.Signal // non-nil while signals are caught
	quit        chan struct{}
	interrupted os.Signal
	handled     chan struct{} // closed after the first signal was handled
}

var guard = &interruptGuard{}

// errNotSent: a signal ended pilot's requests before this one started.
// handled is closed when the guard is done with the signal: until then
// pilot is about to be ended with it, so the request must not return.
type errNotSent struct {
	sig     os.Signal
	handled <-chan struct{}
}

func (e *errNotSent) Error() string {
	return "not sent: pilot was interrupted by " + signalName(e.sig)
}

// start starts cmd (already isolated) and registers it. The registry lock is
// held across Start, as sshdial does: a signal that arrives meanwhile finds
// the process once it is registered, so a kill cannot miss it. After the
// first signal nothing starts.
func (g *interruptGuard) start(c *Client, info runInfo, cmd *exec.Cmd) (*inflight, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.interrupted != nil {
		return nil, &errNotSent{sig: g.interrupted, handled: g.handled}
	}
	enabled := len(g.sigs) > 0
	if enabled && len(g.live) == 0 {
		g.notify()
	}
	if err := cmd.Start(); err != nil {
		g.maybeStop()
		return nil, err
	}
	in := &inflight{c: c, info: info, cmd: cmd}
	if enabled {
		if g.live == nil {
			g.live = map[*inflight]struct{}{}
		}
		g.live[in] = struct{}{}
	}
	return in, nil
}

// end deregisters in after its Wait returned and reports the signal that
// ended it, if any, with the channel that closes when the guard is done with
// that signal. The last request to end stops the catching.
func (g *interruptGuard) end(in *inflight) (os.Signal, <-chan struct{}) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.live, in)
	g.maybeStop()
	return in.sig, in.handled
}

// notify starts catching the signals. g.mu is held.
func (g *interruptGuard) notify() {
	if g.ch != nil || len(g.sigs) == 0 {
		return
	}
	ch, quit := make(chan os.Signal, 4), make(chan struct{})
	g.ch, g.quit = ch, quit
	notifySignals(ch, g.sigs...)
	go g.loop(ch, quit)
}

// maybeStop stops catching when no request is in flight. g.mu is held.
func (g *interruptGuard) maybeStop() {
	if g.ch == nil || len(g.live) > 0 || g.interrupted != nil {
		return
	}
	stopSignals(g.ch)
	close(g.quit)
	g.ch = nil
}

// loop waits for the first signal on ch. A signal that arrived just before
// the catching stopped is still taken: it was caught, so it would otherwise
// be lost.
func (g *interruptGuard) loop(ch chan os.Signal, quit chan struct{}) {
	select {
	case sig := <-ch:
		g.handle(ch, sig)
	case <-quit:
		select {
		case sig := <-ch:
			g.handle(ch, sig)
		default:
		}
	}
}

// handle is the order that matters: kill first, synchronously (a context
// cancel is asynchronous, and ending pilot could win); stop catching before
// anything that may block or raise, so a second signal has its default
// action and the re-raise is not caught by us; then the guidance; then end
// pilot with the same signal.
func (g *interruptGuard) handle(ch chan os.Signal, sig os.Signal) {
	g.mu.Lock()
	if g.interrupted == nil {
		g.interrupted = sig
		g.handled = make(chan struct{})
	}
	done := g.handled
	killed := make([]*inflight, 0, len(g.live))
	for in := range g.live {
		in.sig, in.handled = sig, done
		_ = childproc.KillGroup(in.cmd)
		killed = append(killed, in)
	}
	// ch is stopped already when this is a signal taken from the buffer of a
	// finished session; the current session, if any, ends here too.
	if g.ch != nil {
		stopSignals(g.ch)
		close(g.quit)
		g.ch = nil
	}
	g.mu.Unlock()

	sort.Slice(killed, func(i, j int) bool { return killed[i].info.name < killed[j].info.name })
	for _, in := range killed {
		fmt.Fprintln(in.c.errOut(), interruptGuidance(in.c.Remote.ID, in.c.Remote.NamePrefix, in.info, sig))
	}
	raiseSignal(sig)
	g.mu.Lock()
	defer g.mu.Unlock()
	select {
	case <-done:
	default:
		close(done)
	}
}

// errOut is where the client's user-facing text goes.
func (c *Client) errOut() io.Writer {
	if c.Stderr != nil {
		return c.Stderr
	}
	return os.Stderr
}

// safeTag: a snapshot tag that can be repeated in a command as it is.
var safeTag = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// interruptGuidance is the line printed for one request that was in flight
// when sig arrived: what is unknown and the command that finds out or cleans
// up. It never carries an exec argv, stdin or output.
func interruptGuidance(remote, prefix string, info runInfo, sig os.Signal) string {
	name := strings.TrimPrefix(info.name, prefix+"-")
	by := signalName(sig)
	list := fmt.Sprintf("`pilot vm-target list --remote %s`", remote)
	switch info.op {
	case OpUp:
		return fmt.Sprintf("remote %s: up of %s interrupted by %s; the result is unknown; this host kept its session: `pilot vm-target down --remote %s --name %s` removes both the remote target and the session",
			remote, name, by, remote, name)
	case OpDown:
		return fmt.Sprintf("remote %s: down of %s interrupted by %s; the result is unknown: re-run `pilot vm-target down --remote %s --name %s`",
			remote, name, by, remote, name)
	case OpRollback:
		retry := ""
		if safeTag.MatchString(info.tag) {
			retry = fmt.Sprintf(", and to retry run `pilot vm-target rollback --remote %s --name %s --tag %s`", remote, name, info.tag)
		}
		return fmt.Sprintf("remote %s: rollback of %s interrupted by %s; the result is unknown: run %s%s", remote, name, by, list, retry)
	case OpSnapshot, OpReset, OpResizeDisk:
		return fmt.Sprintf("remote %s: %s of %s interrupted by %s; the result is unknown: run %s", remote, info.op, name, by, list)
	case OpExec:
		return fmt.Sprintf("remote %s: exec in %s interrupted by %s; the guest command may still run until it ends", remote, name, by)
	case "":
		return fmt.Sprintf("remote %s: interrupted by %s while preparing the worker on the remote host; no VM was changed", remote, by)
	}
	return fmt.Sprintf("remote %s: %s interrupted by %s; nothing was changed", remote, info.op, by)
}

// signalName is the usual name of sig.
func signalName(sig os.Signal) string {
	switch sig {
	case syscall.SIGINT:
		return "SIGINT"
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGHUP:
		return "SIGHUP"
	}
	return sig.String()
}
