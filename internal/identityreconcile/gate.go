package identityreconcile

import (
	"context"
	"fmt"
	"sync"

	"github.com/kjelly/pilot/internal/identitylock"
)

// Gate is the engine's WriteGate (freeiparpc.Config.WriteGate): a write may leave
// only while the run still holds the FreeIPA server's lock and has observed the
// result of the authorization cache entry on that locked host (spec §7.1, §2 I2).
// The lock is asked with Held.Active, through Held.Check, never with Lost: Lost
// stays open after Release, and a gate that only looked at it would let a write
// through after the lock was given back.
//
// It is made by whoever builds the client and handed to Execute, which opens it
// when the entry has been observed and checks it itself before every write too, so
// that a client built with another gate does not take the requirement away.
//
// A gate also carries the write methods of the one writer it belongs to: the
// transport's allowlist (freeiparpc) is the set of every command any writer of
// this package may send, and a mixed run has two writers, so each engine's gate
// refuses a write that is the other's (NewUsersGroupsGate, NewHBACGate). A gate
// with no methods refuses every write.
type Gate struct {
	mu       sync.Mutex
	engine   string
	methods  map[string]bool
	observed string // inventory host whose entry result was observed; "" before
}

// usersGroupsWriteMethods are the write commands of Execute (the users and groups
// writer): what commandFor sends, no more (TestGateMethodSetsAreWhatTheEnginesSend).
var usersGroupsWriteMethods = []string{
	"user_add", "user_mod", "user_del", "user_enable", "user_disable", "passwd",
	"group_add", "group_mod", "group_del", "group_add_member", "group_remove_member",
}

// hbacWriteMethods are the write commands of ExecuteHBAC (the HBAC writer, the
// allow_all lockdown and its rollback included): what hbacCommandFor and the
// lockdown send, no more.
var hbacWriteMethods = []string{
	"hbacsvc_add", "hbacrule_add", "hbacrule_mod", "hbacrule_del",
	"hbacrule_add_host", "hbacrule_remove_host", "hbacrule_add_user", "hbacrule_remove_user",
	"hbacrule_add_service", "hbacrule_remove_service", "hbacrule_enable", "hbacrule_disable",
}

func newGate(engine string, methods []string) *Gate {
	g := &Gate{engine: engine, methods: make(map[string]bool, len(methods))}
	for _, m := range methods {
		g.methods[m] = true
	}
	return g
}

// NewUsersGroupsGate returns the gate of the users and groups writer: it refuses
// every write until the entry's result for the run's locked host has been
// observed, and every write that is not one of that writer's methods.
func NewUsersGroupsGate() *Gate { return newGate("users and groups", usersGroupsWriteMethods) }

// NewHBACGate is NewUsersGroupsGate for the HBAC writer.
func NewHBACGate() *Gate { return newGate("HBAC", hbacWriteMethods) }

// Check is the freeiparpc.Config.WriteGate function.
func (g *Gate) Check(ctx context.Context, method string) error {
	if !g.methods[method] {
		return fmt.Errorf("%s: not a write of the %s writer: this gate is for that writer's own commands only", method, g.engine)
	}
	held := identitylock.HeldFrom(ctx)
	if held == nil {
		return fmt.Errorf("%s: no lock in the context: a write runs under the run's lock only: %w", method, identitylock.ErrNoLock)
	}
	if err := held.Check(); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	g.mu.Lock()
	observed := g.observed
	g.mu.Unlock()
	if observed == "" {
		return fmt.Errorf("%s: the authorization cache entry has not been observed on %s: no write before the obligation is recorded", method, held.Host)
	}
	if observed != held.Host {
		return fmt.Errorf("%s: the entry was observed on %s, the lock is held on %s", method, observed, held.Host)
	}
	return nil
}

// open records that the entry's result for held's host was observed.
func (g *Gate) open(held *identitylock.Held) {
	g.mu.Lock()
	g.observed = held.Host
	g.mu.Unlock()
}

// close makes the gate refuse again: a new run starts with it shut.
func (g *Gate) close() {
	g.mu.Lock()
	g.observed = ""
	g.mu.Unlock()
}
