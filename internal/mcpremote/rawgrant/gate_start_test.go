package rawgrant

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRawStartClaimsTheGrantAndRecordsTheSession(t *testing.T) {
	r := newRig(t)
	g := r.mustStart(sessionA)

	want := r.grant["not_after"].(string)
	if got := g.NotAfter().UTC().Format(timeLayout); got != want {
		t.Fatalf("NotAfter = %s, want %s", got, want)
	}
	if g.GrantID() != testGrantID {
		t.Fatalf("GrantID = %s", g.GrantID())
	}
	events := eventsOf(t, r.auditDir(sessionA))
	if strings.Join(eventNames(events), ",") != "session_start,grant_claimed" {
		t.Fatalf("events = %v", eventNames(events))
	}
	ev := events[0]
	if ev.Schema != AuditSchema || ev.Seq != 1 || ev.SessionID != sessionA || ev.Env != "prod" ||
		ev.CommitSHA != strings.Repeat("c", 40) || ev.ContentDigest != testDigest || ev.PilotBinarySHA256 != strings.Repeat("d", 64) {
		t.Fatalf("session_start = %+v", ev)
	}
	if ev.Client.User != "bob" || ev.Client.Verified {
		t.Fatalf("the client is not an identity: %+v", ev.Client)
	}
	gr := ev.Grant
	if gr.ID != testGrantID || gr.SHA256 != sha256Hex(r.signed) || gr.SigSHA256 != sha256Hex(r.sig) || gr.Principal != principalAlice ||
		gr.NotAfter != want || gr.SignerType != "ED25519" || !strings.HasPrefix(gr.SignerFP, "SHA256:") ||
		gr.AllowedSignersSHA256 == "" {
		t.Fatalf("grant ref = %+v", gr)
	}
	if _, err := time.Parse(time.RFC3339Nano, ev.Time); err != nil {
		t.Fatalf("time %q: %v", ev.Time, err)
	}
	claim, err := (newLayoutT(t, r.vault, r.data)).readClaim(testGrantID)
	if err != nil || claim.SessionID != sessionA || claim.GrantSHA256 != sha256Hex(r.signed) || claim.SigSHA256 != sha256Hex(r.sig) {
		t.Fatalf("claim = %+v, %v", claim, err)
	}
	// Every file the gate wrote is private.
	for _, name := range auditNames(t, r.auditDir(sessionA)) {
		if info, err := os.Stat(filepath.Join(r.auditDir(sessionA), name)); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, info, err)
		}
	}
	if err := g.End("client_disconnect"); err != nil {
		t.Fatal(err)
	}
	events = eventsOf(t, r.auditDir(sessionA))
	if last := lastEvent(t, events); last.Event != EventSessionEnd || last.Reason != "client_disconnect" || last.Seq != 3 {
		t.Fatalf("session_end = %+v", last)
	}
}

// Every way a grant can be unfit stops the session before it exists: no
// session_start, no claim, no grant_claimed; one session_denied with the
// reason. The control row proves the rig itself is not what refuses.
func TestRawStartDenials(t *testing.T) {
	missingKeygen := filepath.Join(t.TempDir(), "ssh-keygen")
	hang := fakeKeygen(t, "sleep 120")
	cases := []struct {
		name   string
		setup  func(r *rig, cfg *Config)
		reason string
	}{
		{"the control", func(r *rig, cfg *Config) {}, ""},
		{"mcp-raw is not installed", func(r *rig, cfg *Config) { os.RemoveAll(filepath.Join(r.vault, "mcp-raw")) }, ReasonNotConfigured},
		{"allowed_signers is missing", func(r *rig, cfg *Config) { os.Remove(filepath.Join(r.vault, "mcp-raw/allowed_signers")) }, ReasonNotConfigured},
		{"allowed_signers is empty", func(r *rig, cfg *Config) { r.writeFile("mcp-raw/allowed_signers", nil) }, ReasonNotConfigured},
		{"the grant is missing", func(r *rig, cfg *Config) { os.Remove(filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json")) }, ReasonGrantNotFound},
		{"the signature is missing", func(r *rig, cfg *Config) {
			os.Remove(filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json.sig"))
		}, ReasonGrantNotFound},
		{"the signing key is not listed", func(r *rig, cfg *Config) {
			r.writeFile("mcp-raw/allowed_signers", []byte(newSigner(t, "stranger").signersLine(principalAlice)))
		}, ReasonSignatureInvalid},
		{"a wildcard principal in allowed_signers", func(r *rig, cfg *Config) {
			r.writeFile("mcp-raw/allowed_signers", []byte("* namespaces=\""+Namespace+"\" "+r.key.pub+"\n"))
		}, ReasonPrincipalNotListed},
		{"the grant names a principal the key is not listed for", func(r *rig, cfg *Config) {
			r.grant["principal"] = "mallory@example.invalid"
			r.resign()
		}, ReasonPrincipalNotListed},
		{"signed in another namespace", func(r *rig, cfg *Config) {
			data, _ := os.ReadFile(filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json"))
			r.install(data, r.key.sign(t, "file", data))
		}, ReasonSignatureInvalid},
		{"the signer may only sign in another namespace", func(r *rig, cfg *Config) {
			r.writeFile("mcp-raw/allowed_signers", []byte(principalAlice+" namespaces=\"other-ns\" "+r.key.pub+"\n"))
		}, ReasonSignatureInvalid},
		{"the grant was changed after it was signed", func(r *rig, cfg *Config) {
			r.install(append(append([]byte{}, r.signed...), '\n'), r.sig)
		}, ReasonSignatureInvalid},
		{"the grant adds a host after it was signed", func(r *rig, cfg *Config) {
			r.install([]byte(strings.Replace(string(r.signed), `"web-2"`, `"db-1"`, 1)), r.sig)
		}, ReasonSignatureInvalid},
		{"the grant is installed under another id", func(r *rig, cfg *Config) {
			r.grant["id"] = strings.Repeat("a", 32)
			r.resign()
		}, ReasonGrantInvalid},
		{"the grant is not a grant", func(r *rig, cfg *Config) {
			data := []byte(`{"hello":"world"}`)
			r.install(data, r.key.sign(t, Namespace, data))
		}, ReasonGrantInvalid},
		{"ssh-keygen is not installed", func(r *rig, cfg *Config) { cfg.Verifier = &Verifier{Binary: missingKeygen} }, ReasonVerifierUnavailable},
		{"ssh-keygen hangs", func(r *rig, cfg *Config) { cfg.Verifier = &Verifier{Binary: hang, Timeout: 300 * time.Millisecond} }, ReasonVerifierUnavailable},
		{"the grant is not valid yet", func(r *rig, cfg *Config) { r.clk.set(time.Date(2026, 12, 18, 23, 59, 59, 0, time.UTC)) }, ReasonNotYetValid},
		{"the grant has expired", func(r *rig, cfg *Config) { r.clk.set(time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)) }, ReasonExpired},
		{"the window is longer than twelve hours", func(r *rig, cfg *Config) {
			r.grant["not_after"] = "2026-12-19T12:00:01Z"
			r.resign()
		}, ReasonWindowTooLong},
		{"the grant is for another environment", func(r *rig, cfg *Config) { cfg.Env = "staging" }, ReasonEnvMismatch},
		{"the grant is for another snapshot", func(r *rig, cfg *Config) { cfg.ContentDigest = strings.Repeat("f", 64) }, ReasonDigestMismatch},
		{"a granted host is not in the inventory", func(r *rig, cfg *Config) { r.inv.remove("web-2") }, ReasonHostNotInInventory},
		{"a granted host is reached with the local connection", func(r *rig, cfg *Config) { r.inv.set("web-2", HostInfo{Connection: "local"}) }, ReasonConnectionNotSSH},
		{"a granted host is reached through docker", func(r *rig, cfg *Config) { r.inv.set("web-1", HostInfo{Connection: "docker"}) }, ReasonConnectionNotSSH},
		{"a granted host's connection is a template", func(r *rig, cfg *Config) {
			r.inv.set("web-2", HostInfo{Connection: "{{ lookup('env', 'CONN') }}"})
		}, ReasonConnectionNotSSH},
		{"a granted host's connection is the local module", func(r *rig, cfg *Config) { r.inv.set("web-2", HostInfo{Connection: "ansible.builtin.local"}) }, ReasonConnectionNotSSH},
		{"a granted host's connection is ssh in another case", func(r *rig, cfg *Config) { r.inv.set("web-2", HostInfo{Connection: "SSH"}) }, ReasonConnectionNotSSH},
		{"the grant file is a symlink", func(r *rig, cfg *Config) {
			p := filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json")
			copyTo := filepath.Join(t.TempDir(), "g.json")
			mustWriteFile(r.t, copyTo, r.signed, 0o644)
			os.Remove(p)
			mustSymlink(r.t, copyTo, p)
		}, ReasonGrantInvalid},
		{"the grant file may be written by others", func(r *rig, cfg *Config) {
			mustChmod(r.t, filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json"), 0o666)
		}, ReasonGrantInvalid},
		{"the grant is for a host with a pattern", func(r *rig, cfg *Config) {
			r.grant["hosts"] = []string{"web*"}
			r.resign()
		}, ReasonGrantInvalid},
		// A signed grant that carries commit_sha: the signature is good, the
		// digest is the session's, and the commit is even the session's own.
		// It is refused anyway, because nothing would ever have enforced it.
		{"the grant carries a commit_sha", func(r *rig, cfg *Config) {
			r.grant["commit_sha"] = cfg.CommitSHA
			r.resign()
		}, ReasonGrantInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			cfg := r.config(sessionA)
			tc.setup(r, &cfg)
			g, err := Start(context.Background(), cfg)
			events := eventsOf(t, r.auditDir(sessionA))
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("Start: %v", err)
				}
				defer endGate(t, g, "shutdown")
				if !hasEvent(events, EventSessionStart) || !hasEvent(events, EventGrantClaimed) || hasEvent(events, EventSessionDenied) {
					t.Fatalf("events = %v", eventNames(events))
				}
				return
			}
			if g != nil {
				endGate(t, g, "shutdown")
				t.Fatalf("Start succeeded; want %s", tc.reason)
			}
			d := denyOf(t, err, tc.reason)
			if d.AuditErr != nil {
				t.Fatalf("the refusal was not recorded: %v", d.AuditErr)
			}
			if strings.Join(eventNames(events), ",") != EventSessionDenied {
				t.Fatalf("events = %v, want only session_denied", eventNames(events))
			}
			if ev := events[0]; ev.Reason != tc.reason || ev.Detail == "" || ev.Grant.ID != testGrantID {
				t.Fatalf("session_denied = %+v", ev)
			}
			if _, err := os.Stat(r.claimFile()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused session left a claim: %v", err)
			}
		})
	}
}

// A grant is one session: a second session, at once or after the first has
// ended, is refused, and the first claim is the one that stays.
func TestRawGrantReuseAcrossSessionsIsRefused(t *testing.T) {
	r := newRig(t)
	first := r.mustStart(sessionA)
	claimBefore, _ := os.ReadFile(r.claimFile())

	_, err := r.start(sessionB)
	d := denyOf(t, err, ReasonAlreadyUsed)
	if !strings.Contains(d.Detail, sessionA) {
		t.Errorf("the refusal does not say who holds the grant: %q", d.Detail)
	}
	if err := first.End("client_disconnect"); err != nil {
		t.Fatal(err)
	}
	// After the first session ended and went away, the grant is still used up.
	_, err = r.start(sessionC)
	wantDeny(t, err, ReasonAlreadyUsed)
	if after, _ := os.ReadFile(r.claimFile()); string(after) != string(claimBefore) {
		t.Fatalf("the claim changed: %q -> %q", claimBefore, after)
	}
	for _, session := range []string{sessionB, sessionC} {
		events := eventsOf(t, r.auditDir(session))
		if strings.Join(eventNames(events), ",") != "session_start,session_denied" || events[1].Reason != ReasonAlreadyUsed {
			t.Fatalf("%s events = %v", session, eventNames(events))
		}
		if hasEvent(events, EventGrantClaimed) {
			t.Fatal("the refused session recorded a claim")
		}
	}
	// The first session's trail is whole and its last event is its own end.
	if got := eventNames(eventsOf(t, r.auditDir(sessionA))); strings.Join(got, ",") != "session_start,grant_claimed,session_end" {
		t.Fatalf("first session events = %v", got)
	}
}

func TestRawGrantRacingSessionsHaveOneWinner(t *testing.T) {
	r := newRig(t)
	const racers = 12
	var wins, used atomic.Int32
	var wg sync.WaitGroup
	gates := make(chan *Gate, racers)
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		session := fmt.Sprintf("%032x", i+1)
		go func() {
			defer wg.Done()
			<-start
			g, err := r.start(session)
			switch {
			case err == nil:
				wins.Add(1)
				gates <- g
			case ReasonOf(err) == ReasonAlreadyUsed:
				used.Add(1)
			default:
				t.Errorf("Start: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	close(gates)
	for g := range gates {
		endGate(t, g, "shutdown")
	}
	if wins.Load() != 1 || used.Load() != racers-1 {
		t.Fatalf("%d sessions started, %d refused as used; want 1 and %d", wins.Load(), used.Load(), racers-1)
	}
	claimed := 0
	entries, _ := os.ReadDir(filepath.Join(r.data, "mcp", "audit", "raw"))
	for _, e := range entries {
		if hasEvent(eventsOf(t, filepath.Join(r.data, "mcp", "audit", "raw", e.Name())), EventGrantClaimed) {
			claimed++
		}
	}
	if claimed != 1 {
		t.Fatalf("%d sessions recorded grant_claimed", claimed)
	}
}

func TestRawStartRefusesWhatItCannotRecord(t *testing.T) {
	t.Run("the audit directory cannot be made", func(t *testing.T) {
		r := newRig(t)
		if err := os.WriteFile(filepath.Join(r.data, "mcp"), []byte("in the way"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := r.start(sessionA)
		var ae *AuditError
		if !errors.As(err, &ae) {
			t.Fatalf("Start = %v", err)
		}
		if _, err := os.Stat(r.claimFile()); err == nil {
			t.Fatal("a session that could not be recorded claimed the grant")
		}
	})
	t.Run("session_start cannot be written", func(t *testing.T) {
		r := newRig(t)
		cfg := r.config(sessionA)
		inner, err := NewDirAuditWriter(newLayoutT(t, r.vault, r.data), sessionA)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Audit = &failingAudit{inner: inner, fail: failOn(EventSessionStart)}
		g, err := Start(context.Background(), cfg)
		var ae *AuditError
		if g != nil || !errors.As(err, &ae) || ae.Event != EventSessionStart {
			t.Fatalf("Start = %v, %v", g, err)
		}
		if _, err := os.Stat(r.claimFile()); err == nil {
			t.Fatal("a session whose start could not be recorded claimed the grant")
		}
		// The grant is still good for a session that can be recorded.
		r.mustStart(sessionB)
	})
	t.Run("grant_claimed cannot be written", func(t *testing.T) {
		r := newRig(t)
		cfg := r.config(sessionA)
		inner, err := NewDirAuditWriter(newLayoutT(t, r.vault, r.data), sessionA)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Audit = &failingAudit{inner: inner, fail: failOn(EventGrantClaimed)}
		g, err := Start(context.Background(), cfg)
		var ae *AuditError
		if g != nil || !errors.As(err, &ae) || ae.Event != EventGrantClaimed {
			t.Fatalf("Start = %v, %v", g, err)
		}
		// The claim was made before the record failed, and nothing undoes it.
		wantDeny(t, func() error { _, err := r.start(sessionB); return err }(), ReasonAlreadyUsed)
	})
	t.Run("the same session id twice", func(t *testing.T) {
		r := newRig(t)
		r.mustStart(sessionA)
		_, err := r.start(sessionA)
		var ae *AuditError
		if !errors.As(err, &ae) {
			t.Fatalf("a second Start with the same session id = %v", err)
		}
	})
	t.Run("the denial itself cannot be written", func(t *testing.T) {
		r := newRig(t)
		os.Remove(filepath.Join(r.vault, "mcp-raw/allowed_signers"))
		cfg := r.config(sessionA)
		inner, err := NewDirAuditWriter(newLayoutT(t, r.vault, r.data), sessionA)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Audit = &failingAudit{inner: inner, fail: failOn(EventSessionDenied)}
		_, err = Start(context.Background(), cfg)
		d := denyOf(t, err, ReasonNotConfigured)
		var ae *AuditError
		if !errors.As(d.AuditErr, &ae) {
			t.Fatalf("the failed record is not on the refusal: %v", d.AuditErr)
		}
	})
}

func TestRawStartChecksItsOwnConfiguration(t *testing.T) {
	r := newRig(t)
	cases := map[string]func(c *Config){
		"a relative vault":    func(c *Config) { c.VaultDir = "vault" },
		"a relative data dir": func(c *Config) { c.DataDir = "data" },
		"a bad session id":    func(c *Config) { c.SessionID = "short" },
		"a bad environment":   func(c *Config) { c.Env = "qa" },
		"no inventory":        func(c *Config) { c.Hosts = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := r.config(sessionA)
			mutate(&cfg)
			if g, err := Start(context.Background(), cfg); err == nil {
				endGate(t, g, "error")
				t.Fatal("Start accepted it")
			}
		})
	}
	cfg := r.config(sessionA)
	cfg.GrantID = "../x"
	_, err := Start(context.Background(), cfg)
	wantDeny(t, err, ReasonGrantInvalid)
	if entries, _ := os.ReadDir(r.data); len(entries) != 0 {
		t.Fatalf("a refused configuration wrote under the data dir: %v", entries)
	}
}

// The signature is checked against the bytes the grant was parsed from, not
// against a second read of the file: a swap in between cannot make a verified
// grant and a parsed grant differ.
func TestRawVerificationUsesTheBytesThatWereParsed(t *testing.T) {
	r := newRig(t)
	grantPath := filepath.Join(r.vault, "mcp-raw/grants", testGrantID+".json")
	evil := r.signed
	// The verifier, while it runs, replaces the grant on disk with one naming db-1.
	swapped := []byte(strings.Replace(string(r.signed), `"web-2"`, `"db-1"`, 1))
	swapFile := filepath.Join(t.TempDir(), "swapped.json")
	if err := os.WriteFile(swapFile, swapped, 0o644); err != nil {
		t.Fatal(err)
	}
	script := `cp ` + swapFile + ` ` + grantPath + `
case "$*" in
  *find-principals*) echo ` + principalAlice + `;;
  *) echo 'Good "pilot-mcp-raw-grant" signature for ` + principalAlice + ` with ED25519 key SHA256:fake';;
esac`
	cfg := r.config(sessionA)
	cfg.Verifier = &Verifier{Binary: fakeKeygen(t, script)}
	g, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer endGate(t, g, "shutdown")
	if on, _ := os.ReadFile(grantPath); string(on) == string(evil) {
		t.Fatal("the fake verifier did not swap the grant")
	}
	// The session started with the bytes it parsed (web-1, web-2). The claim
	// holds their hash, not the swapped file's.
	claim, err := newLayoutT(t, r.vault, r.data).readClaim(testGrantID)
	if err != nil || claim.GrantSHA256 != sha256Hex(evil) {
		t.Fatalf("claim = %+v, %v", claim, err)
	}
	// The swapped file is a different grant than the one that was claimed, so
	// the next call is refused even though this verifier says yes to anything.
	_, err = g.Authorize(context.Background(), "db-1")
	wantDeny(t, err, ReasonClaimMismatch)
}

// The reason codes are a contract (wire errors, tool errors, runbooks, the
// trail): each is unique, snake_case and listed, and the set the design
// names is the set there is.
func TestReasonCodesAreTheDocumentedSet(t *testing.T) {
	want := []string{
		"raw_not_configured", "grant_not_found", "grant_invalid", "signature_invalid", "principal_not_listed",
		"grant_not_yet_valid", "grant_expired", "grant_window_too_long", "env_mismatch", "content_digest_mismatch",
		"host_not_in_inventory", "grant_already_used", "claim_mismatch", "host_not_granted", "connection_not_ssh",
		"verifier_unavailable", "claim_failed", "command_refused", "ansible_unsupported",
	}
	if len(Reasons) != len(want) {
		t.Fatalf("Reasons = %v", Reasons)
	}
	seen := map[string]bool{}
	for _, r := range Reasons {
		if seen[r] || !regexp.MustCompile(`^[a-z]+(_[a-z]+)*$`).MatchString(r) {
			t.Errorf("reason %q is duplicated or not snake_case", r)
		}
		seen[r] = true
	}
	for _, w := range want {
		if !seen[w] {
			t.Errorf("reason %q is missing", w)
		}
	}
}

func TestRawStartRefusesWhenTheClaimCannotBeMade(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	r := newRig(t)
	claims := newLayoutT(t, r.vault, r.data).ClaimsDir()
	if err := os.MkdirAll(filepath.Dir(claims), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(claims, 0o500); err != nil {
		t.Fatal(err)
	}
	g, err := r.start(sessionA)
	if g != nil || err == nil || ReasonOf(err) != "" || errors.Is(err, ErrAlreadyClaimed) {
		t.Fatalf("Start = %v, %v", g, err)
	}
	events := eventsOf(t, r.auditDir(sessionA))
	if strings.Join(eventNames(events), ",") != "session_start,session_denied" || events[1].Reason != ReasonClaimFailed {
		t.Fatalf("events = %v", eventNames(events))
	}
	if hasEvent(events, EventGrantClaimed) {
		t.Fatal("grant_claimed was recorded without a claim")
	}
	// Once the directory can be written the grant is still unused.
	if err := os.Chmod(claims, 0o700); err != nil {
		t.Fatal(err)
	}
	r.mustStart(sessionB)
}
