package identityreconcile

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/freeiparpc"
)

// Each writer of a mixed run has a gate with its own write methods (gate.go): the users and groups writer
// cannot send an HBAC command and the HBAC writer cannot send a users or groups one, whatever its caller
// builds. The transport's allowlist (freeiparpc) is the union, and its own pin tests count it.

// usersGroupsSent and hbacSent are the commands each writer's operation kinds are turned into.
func usersGroupsSent(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, kind := range Kinds {
		cmd, err := commandFor(Operation{ID: kind, Kind: kind, Object: "x", Members: []string{"m"}}, "a-password")
		if err != nil {
			t.Fatalf("commandFor(%s): %v", kind, err)
		}
		seen[cmd.Method] = true
	}
	return sortedSet(seen)
}

func hbacSent(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, kind := range HBACKinds {
		op := Operation{ID: kind, Kind: kind, Object: "x", Members: []string{"m"},
			Fields: map[string]Change{hbacFieldHostCategory: {To: "all"}, hbacFieldServiceCategory: {To: ""}}}
		if kind == KindHBACAllowAllDisable {
			// The lockdown sends it as the disable of a rule (hbac_lockdown.go), and its rollback as hbacrule_enable.
			op.Kind = KindHBACRuleDisable
		}
		cmd, err := hbacCommandFor(op)
		if err != nil {
			t.Fatalf("hbacCommandFor(%s): %v", kind, err)
		}
		seen[cmd.Method] = true
	}
	return sortedSet(seen)
}

func sortedSet(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The method sets are what the engines send: a kind that is turned into a command outside its set is a write
// its gate would refuse, and a method in the set that nothing sends widens the gate for nothing.
func TestGateMethodSetsAreWhatTheEnginesSend(t *testing.T) {
	if got, want := usersGroupsSent(t), sortedCopy(usersGroupsWriteMethods); !slices.Equal(got, want) {
		t.Errorf("the users and groups kinds send %v, the gate's set is %v", got, want)
	}
	if got, want := hbacSent(t), sortedCopy(hbacWriteMethods); !slices.Equal(got, want) {
		t.Errorf("the HBAC kinds send %v, the gate's set is %v", got, want)
	}
	for _, m := range usersGroupsWriteMethods {
		if slices.Contains(hbacWriteMethods, m) || strings.HasPrefix(m, "hbac") {
			t.Errorf("%s is in both writers' sets", m)
		}
	}
	// The union is the transport's whole write allowlist (23, pinned in freeiparpc's
	// TestWriteGateRefusesEveryWriteMethodAndBatchWithZeroRequests): a write added to one side only is a decision.
	if n := len(usersGroupsWriteMethods) + len(hbacWriteMethods); n != 23 {
		t.Errorf("the two sets hold %d write methods, the transport's allowlist 23", n)
	}
	// The lockdown's rollback is an HBAC write and goes through the HBAC gate.
	if !slices.Contains(hbacWriteMethods, "hbacrule_enable") {
		t.Error("the lockdown's rollback method is not in the HBAC set")
	}
}

// Asked about a write that is the other writer's, an open gate refuses and says why; its own writes pass.
func TestGateRefusesTheOtherWritersMethods(t *testing.T) {
	ug := newRunEnv(t, rosterWith("  - {name: ua}\n", ""))
	hb := newHBACEnv(t, hbacRosterDoc, nil)
	ug.gate.open(ug.held)
	hb.gate.open(hb.held)
	for _, tc := range []struct {
		name         string
		gate         *Gate
		ctx          context.Context
		own, foreign []string
	}{
		{"users and groups", ug.gate, ug.ctx, usersGroupsWriteMethods, hbacWriteMethods},
		{"HBAC", hb.gate, hb.ctx, hbacWriteMethods, usersGroupsWriteMethods},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, m := range tc.own {
				if err := tc.gate.Check(tc.ctx, m); err != nil {
					t.Errorf("an open gate refused its own %s: %v", m, err)
				}
			}
			for _, m := range tc.foreign {
				err := tc.gate.Check(tc.ctx, m)
				if err == nil || !strings.Contains(err.Error(), "not a write of the "+tc.name) {
					t.Errorf("an open %s gate was asked about %s: %v", tc.name, m, err)
				}
			}
			for _, m := range []string{"ping", "user_find", "hbacrule_find", "not_a_command", ""} {
				if err := tc.gate.Check(tc.ctx, m); err == nil {
					t.Errorf("the gate let %q through: it is not a write of this writer", m)
				}
			}
		})
	}
	// A gate made with no methods refuses everything.
	if err := newGate("none", nil).Check(ug.ctx, "user_add"); err == nil {
		t.Error("a gate without methods let a write through")
	}
}

// The client of one writer asked to send the other's command: the refusal is the client's
// (*freeiparpc.ErrWriteRefused), and the server model got no command at all.
func TestAClientOfOneWriterSendsNoCommandOfTheOther(t *testing.T) {
	ug := newRunEnv(t, rosterWith("  - {name: ua}\n", ""))
	ug.gate.open(ug.held)
	for _, m := range hbacWriteMethods {
		_, err := ug.f.Call(ug.ctx, freeiparpc.Command{Method: m, Args: []any{"x"}})
		var refused *freeiparpc.ErrWriteRefused
		if !errors.As(err, &refused) || refused.Method != m {
			t.Errorf("users and groups client, %s: %v, want a refusal naming the method", m, err)
		}
	}
	if w := ug.f.writes(); len(w) != 0 {
		t.Errorf("the users and groups server model got %v, want no command", w)
	}

	hb := newHBACEnv(t, hbacRosterDoc, nil)
	hb.gate.open(hb.held)
	for _, m := range usersGroupsWriteMethods {
		_, err := hb.f.Call(hb.ctx, freeiparpc.Command{Method: m, Args: []any{"x"}})
		var refused *freeiparpc.ErrWriteRefused
		if !errors.As(err, &refused) || refused.Method != m {
			t.Errorf("HBAC client, %s: %v, want a refusal naming the method", m, err)
		}
	}
	if w := hb.f.writes(); len(w) != 0 {
		t.Errorf("the HBAC server model got %v, want no command", w)
	}
}
