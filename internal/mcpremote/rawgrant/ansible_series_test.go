package rawgrant

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansible"
)

// The refusal list in command.go was checked against the supported ansible-core
// series only, so a session on any other series does not start (spec D12): it
// is refused, recorded as session_denied, and its grant is not used up.

// unsupportedSeries returns series that are not supported today. The list is
// computed so that adding a series to ansible.SupportedSeries cannot turn this
// test into one that proves nothing: it must still find some.
func unsupportedSeries(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, s := range []string{"2.9", "2.14", "2.16", "2.17", "2.18", "2.20", "2.21", "2.23", "2.30", "3.0"} {
		if !ansible.SeriesSupported(s) {
			out = append(out, s)
		}
	}
	if len(out) < 5 {
		t.Fatalf("only %d series are unsupported (%v): extend the candidates", len(out), out)
	}
	return out
}

func startWithAnsible(r *rig, session string, probe func(context.Context) (string, error)) (*Gate, error) {
	cfg := r.config(session)
	cfg.AnsibleVersion = probe
	return Start(context.Background(), cfg)
}

func TestRawStartRequiresASupportedAnsibleSeries(t *testing.T) {
	// Every supported series starts, whatever follows the series in the line.
	for _, series := range ansible.SupportedSeries {
		for _, version := range []string{series + ".0", series + ".12", series + ".0rc1"} {
			t.Run("supported/"+version, func(t *testing.T) {
				r := newRig(t)
				g, err := startWithAnsible(r, sessionA, ansibleReports(version))
				if err != nil {
					t.Fatalf("Start on ansible-core %s: %v", version, err)
				}
				t.Cleanup(func() { _ = g.End("shutdown") })
			})
		}
	}

	refused := []struct {
		name  string
		probe func(context.Context) (string, error)
	}{
		{"a probe that fails", func(context.Context) (string, error) {
			return "", errors.New("exec: \"ansible\": executable file not found in $PATH")
		}},
		{"a line that names no version", func(context.Context) (string, error) { return "ansible: command not found", nil }},
		{"an empty line", func(context.Context) (string, error) { return "", nil }},
		{"ansible-core named but no version", func(context.Context) (string, error) { return "ansible [core]", nil }},
		{"a version with no patch level", func(context.Context) (string, error) { return "ansible [core 2.19]", nil }},
	}
	for _, series := range unsupportedSeries(t) {
		refused = append(refused, struct {
			name  string
			probe func(context.Context) (string, error)
		}{"series " + series, ansibleReports(series + ".1")})
	}
	for _, tc := range refused {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			r := newRig(t)
			g, err := startWithAnsible(r, sessionA, tc.probe)
			if g != nil {
				_ = g.End("shutdown")
				t.Fatal("a gate started on an ansible-core that raw does not support")
			}
			d := denyOf(t, err, ReasonAnsibleUnsupported)
			if d.Detail == "" {
				t.Error("the refusal does not say what was found")
			}
			events := eventsOf(t, r.auditDir(sessionA))
			if got := eventNames(events); !slices.Equal(got, []string{EventSessionDenied}) || events[0].Reason != ReasonAnsibleUnsupported {
				t.Fatalf("trail = %v (%+v), want one session_denied for %s", got, events, ReasonAnsibleUnsupported)
			}
			if events[0].Grant.ID != testGrantID || events[0].Grant.Principal == "" {
				t.Errorf("the denial does not say which grant it is for: %+v", events[0].Grant)
			}
			// The grant was not claimed: it still starts a session on a
			// supported deploy node.
			if _, err := os.Stat(r.claimFile()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused session left a claim: %v", err)
			}
			g, err = startWithAnsible(r, sessionB, supportedAnsible)
			if err != nil {
				t.Fatalf("the grant could not start a session after the refusal: %v", err)
			}
			endGate(t, g, "shutdown")
		})
	}
}

// What is judged first: a grant that is not good is refused for the grant, and
// the deploy node is never asked about ansible; and ansible is judged before
// the inventory, so nothing is run through an unsupported ansible-core to
// resolve a host.
func TestRawStartAnsibleSeriesIsCheckedAfterTheGrantAndBeforeTheInventory(t *testing.T) {
	t.Run("a bad grant is refused as a bad grant", func(t *testing.T) {
		r := newRig(t)
		r.clk.set(time.Date(2026, 12, 19, 1, 30, 0, 0, time.UTC)) // after not_after
		asked := 0
		_, err := startWithAnsible(r, sessionA, func(context.Context) (string, error) {
			asked++
			return "ansible [core 2.9.0]", nil
		})
		wantDeny(t, err, ReasonExpired)
		if asked != 0 {
			t.Fatalf("ansible was asked about %d times for a grant that is refused anyway", asked)
		}
	})
	t.Run("an unsupported ansible is refused before any host is resolved", func(t *testing.T) {
		r := newRig(t)
		_, err := startWithAnsible(r, sessionA, ansibleReports("2.9.0"))
		wantDeny(t, err, ReasonAnsibleUnsupported)
		if r.inv.calls != 0 {
			t.Fatalf("the inventory was asked %d times on an ansible-core that is not supported", r.inv.calls)
		}
	})
	t.Run("control: a supported ansible reaches the inventory", func(t *testing.T) {
		r := newRig(t)
		g, err := startWithAnsible(r, sessionA, supportedAnsible)
		if err != nil || r.inv.calls == 0 {
			t.Fatalf("Start = %v, inventory asked %d times", err, r.inv.calls)
		}
		endGate(t, g, "shutdown")
	})
	t.Run("an unsupported ansible is refused even when a host is also unusable", func(t *testing.T) {
		r := newRig(t)
		r.inv.remove("web-1")
		_, err := startWithAnsible(r, sessionA, ansibleReports("2.9.0"))
		wantDeny(t, err, ReasonAnsibleUnsupported)
	})
}

// A gate with no way to ask which ansible it runs on does not start: leaving
// the check out is not a way to a session.
func TestRawStartWithoutAnAnsibleProbeDoesNotStart(t *testing.T) {
	r := newRig(t)
	cfg := r.config(sessionA)
	cfg.AnsibleVersion = nil
	g, err := Start(context.Background(), cfg)
	if g != nil || err == nil || ReasonOf(err) != "" {
		t.Fatalf("Start = %v, %v, want a failure that is not a grant refusal", g, err)
	}
	if names := auditNames(t, r.auditDir(sessionA)); len(names) != 0 {
		t.Fatalf("a gate that never started wrote %v", names)
	}
	if _, err := os.Stat(r.claimFile()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a gate that never started claimed the grant: %v", err)
	}
}
