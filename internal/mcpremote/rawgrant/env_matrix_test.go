package rawgrant

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// Raw mode is available in every environment (sandbox, staging, prod) under
// the same signed, single-use grant rules; the environment is what binds a
// grant to its session (issue #633). Every pair (the grant's environment, the
// session's environment) is exercised against both the grant check and the
// session start: the diagonal is the only success, and every other pair is
// refused with env_mismatch, leaves no claim and records one session_denied.
// Nothing here touches a real environment: the vault, the data directory and
// the inventory are temporary and the signer is generated for the test.

var matrixEnvs = []string{"sandbox", "staging", "prod"}

func TestGrantCheckEnvironmentMatrix(t *testing.T) {
	at, err := time.Parse(timeLayout, "2026-12-19T00:30:00Z")
	if err != nil {
		t.Fatal(err)
	}
	for _, grantEnv := range matrixEnvs {
		g, err := ParseGrant(grantJSON(t, func(m map[string]any) { m["env"] = grantEnv }))
		if err != nil {
			t.Fatalf("a %s grant does not parse: %v", grantEnv, err)
		}
		for _, sessionEnv := range matrixEnvs {
			err := g.Check(testGrantID, sessionEnv, testDigest, at)
			if grantEnv == sessionEnv {
				if err != nil {
					t.Errorf("a %s grant for a %s session: %v", grantEnv, sessionEnv, err)
				}
				continue
			}
			if got := ReasonOf(err); got != ReasonEnvMismatch {
				t.Errorf("a %s grant for a %s session: Check = %v, want %s", grantEnv, sessionEnv, err, ReasonEnvMismatch)
			}
		}
	}
	// An environment that is not one of the three is not a grant's.
	if _, err := ParseGrant(grantJSON(t, func(m map[string]any) { m["env"] = "production" })); err == nil {
		t.Error("a grant for an environment that does not exist parsed")
	}
}

func TestRawStartEnvironmentMatrix(t *testing.T) {
	for _, grantEnv := range matrixEnvs {
		for _, sessionEnv := range matrixEnvs {
			t.Run("grant_"+grantEnv+"/session_"+sessionEnv, func(t *testing.T) {
				r := newRig(t)
				r.grant["env"] = grantEnv
				r.resign()
				cfg := r.config(sessionA)
				cfg.Env = sessionEnv
				g, err := Start(context.Background(), cfg)
				events := eventsOf(t, r.auditDir(sessionA))
				if grantEnv == sessionEnv {
					if err != nil {
						t.Fatalf("Start: %v", err)
					}
					defer endGate(t, g, "shutdown")
					if events[0].Env != sessionEnv || !hasEvent(events, EventGrantClaimed) || hasEvent(events, EventSessionDenied) {
						t.Fatalf("events = %v, env %q", eventNames(events), events[0].Env)
					}
					if _, err := os.Stat(r.claimFile()); err != nil {
						t.Fatalf("the session has no claim: %v", err)
					}
					return
				}
				if g != nil {
					endGate(t, g, "shutdown")
					t.Fatal("Start succeeded for a grant of another environment")
				}
				d := denyOf(t, err, ReasonEnvMismatch)
				if d.AuditErr != nil {
					t.Fatalf("the refusal was not recorded: %v", d.AuditErr)
				}
				if strings.Join(eventNames(events), ",") != EventSessionDenied || events[0].Reason != ReasonEnvMismatch {
					t.Fatalf("events = %v", eventNames(events))
				}
				if _, err := os.Stat(r.claimFile()); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a refused session left a claim: %v", err)
				}
				// The grant is still usable by the session it was meant for.
				cfg.Env = grantEnv
				cfg.SessionID = "22222222222222222222222222222222"
				g2, err := Start(context.Background(), cfg)
				if err != nil {
					t.Fatalf("the refused attempt burned the grant: %v", err)
				}
				endGate(t, g2, "shutdown")
			})
		}
	}
}
