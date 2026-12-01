package vmremote

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/vmtarget"
)

// The controller's premise (a down that succeeded or a not_found means libvirt
// positively confirmed the domain is gone) is guaranteed by the worker's
// Manager, not here: internal/vmtarget TestDownRefusesWithoutConfirmedAbsence,
// TestDownOfAConfirmedAbsentDomainIsIdempotent and
// TestFailedUpKeepsTheRecordWhenTeardownIsUnconfirmed, the worker mapping
// (TestServeDoesNotReadAnUnknownDomainAsAbsent) and the cmd end to end
// TestRemoteDownDoesNotDropTheSessionWhenLibvirtCannotBeAsked. This rule did
// not change in MG3; its input did.
//
// The class these tests lock (INV-R, third occurrence after F1 of 3e86d686
// and C1 of 55359bd5): the controller must not infer the remote state from
// the error class of a mutating operation. The session of a target (its
// controller key and pinned known_hosts) is the only way to reach or clean it,
// so it is removed only after the worker says the target is absent (a down
// that succeeded, or not_found), and a failure to re-read the host key after
// an operation neither masks that operation's result nor blocks down.

// TestBackendUpHostKeyReadFailureKeepsTheSession (MR-1): the worker's Up made
// the target (it is in the worker's state) and the host key read that follows
// failed. The worker answers failed, but the VM exists: the session that
// reaches it must stay, nothing is torn down by the controller, and the
// error says how to remove it.
func TestBackendUpHostKeyReadFailureKeepsTheSession(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	b, facts := newBackend(t, e)
	const name = "dev-hostkey-unreadable"
	_, err := b.Up(context.Background(), vmtarget.Options{Name: name, BaseImage: "u", Hosts: []string{"dns"}})
	var re *RemoteError
	if !errors.As(err, &re) {
		t.Fatalf("err = %v, want the worker's failure", err)
	}
	if want := "`pilot vm-target down --remote lab --name " + name + "`"; !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want the cleanup hint %s", err, want)
	}
	calls := lines(t, e.workerLog)
	upAt, getAt := -1, -1
	for i, c := range calls {
		switch {
		case strings.HasPrefix(c, "up tester-"+name+" "):
			upAt = i
		case c == "get tester-"+name:
			getAt = i
		case strings.HasPrefix(c, "down "):
			t.Fatalf("the controller sent %q for a target that exists: %q", c, calls)
		}
	}
	if upAt < 0 || getAt < upAt {
		t.Fatalf("worker calls = %q, want the up and then the confirming get", calls)
	}
	s, _ := NewSession(b.DataDir, "lab", name)
	if _, err := os.Stat(s.KeyPath()); err != nil {
		t.Fatalf("the controller key of a live target was removed: %v", err)
	}
	if len(facts.calls) != 0 {
		t.Fatalf("cached facts were dropped by an up that did not report a target: %v", facts.calls)
	}
}

// TestBackendUpConfirmsAbsenceBeforeRemovingASession: the matrix of what the
// confirming get can say. Only the worker's not_found (and no keep-on-failure)
// removes the session this call created.
func TestBackendUpConfirmsAbsenceBeforeRemovingASession(t *testing.T) {
	for _, c := range []struct {
		name        string
		keep        bool
		wantSession bool
		wantGet     bool
	}{
		{"dev-absent-up-fails", false, false, true},        // get: not_found
		{"dev-kept-up-fails", true, true, false},           // the caller asked to keep it
		{"dev-live-hostkey-unreadable", false, true, true}, // get fails: unknown
		{"dev-live-up-exists", false, true, true},          // get answers: it exists
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newRemoteEnv(t, "serve")
			b, _ := newBackend(t, e)
			_, err := b.Up(context.Background(), vmtarget.Options{Name: c.name, BaseImage: "u", KeepOnFailure: c.keep})
			var re *RemoteError
			if !errors.As(err, &re) {
				t.Fatalf("err = %v", err)
			}
			s, _ := NewSession(b.DataDir, "lab", c.name)
			if _, statErr := os.Stat(s.Dir); (statErr == nil) != c.wantSession {
				t.Fatalf("session present = %v, want %v", statErr == nil, c.wantSession)
			}
			gotGet := slices.Contains(lines(t, e.workerLog), "get tester-"+c.name)
			if gotGet != c.wantGet {
				t.Fatalf("confirming get sent = %v, want %v (calls %q)", gotGet, c.wantGet, lines(t, e.workerLog))
			}
			hinted := strings.Contains(err.Error(), "pilot vm-target down --remote lab --name "+c.name)
			if hinted != c.wantSession {
				t.Fatalf("down hint present = %v, want %v: %v", hinted, c.wantSession, err)
			}
		})
	}
}

// TestBackendDownRemovesATargetWhoseHostKeyCannotBeRead (SA-1): a running
// target whose guest host key cannot be read (kept by --keep-on-failure when
// the guest's ssh never came up) answers get with a failure. Down must not
// ask get: it sends down, removes the session and drops the cached facts of
// the target's names, which it finds in the worker's state listing.
func TestBackendDownRemovesATargetWhoseHostKeyCannotBeRead(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	t.Setenv("VMREMOTE_TEST_LIST_EXTRA", "tester-dev-hostkey-unreadable")
	b, facts := newBackend(t, e)
	const name = "dev-hostkey-unreadable"
	s, _ := NewSession(b.DataDir, "lab", name)
	if _, err := s.EnsureKey(context.Background(), "pilot-remote-lab"); err != nil {
		t.Fatal(err)
	}
	if err := b.Down(context.Background(), name); err != nil {
		t.Fatalf("down: %v", err)
	}
	calls := lines(t, e.workerLog)
	if want := []string{"list", "down tester-" + name}; !slices.Equal(calls, want) {
		t.Fatalf("worker calls = %q, want %q (down must not read the guest)", calls, want)
	}
	if _, err := os.Stat(s.Dir); !os.IsNotExist(err) {
		t.Fatalf("the session survived down: %v", err)
	}
	if len(facts.calls) != 1 || strings.Join(facts.calls[0], ",") != name+",dns" {
		t.Fatalf("fact drops = %v, want the name and its alias", facts.calls)
	}
}

// TestBackendDownOfATargetTheRemoteLacksStillCleans: not_found from the worker
// is an explicit absence: the session of that name goes too.
func TestBackendDownOfATargetTheRemoteLacksStillCleans(t *testing.T) {
	e := newRemoteEnv(t, "serve")
	b, _ := newBackend(t, e)
	s, _ := NewSession(b.DataDir, "lab", "gone-missing")
	if _, err := s.EnsureKey(context.Background(), "pilot-remote-lab"); err != nil {
		t.Fatal(err)
	}
	if err := b.Down(context.Background(), "gone-missing"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.Dir); !os.IsNotExist(err) {
		t.Fatalf("the session of an absent target survived down: %v", err)
	}
}

// TestBackendDownKeepsTheSessionWhenTheWorkersDownDoesNotSucceed (N-1): the
// session is the only way to reach or clean the target, and it goes only
// after the worker's down succeeded or answered not_found. A down that the
// worker ran and reported as failed, and one whose worker died without a
// response (the result is unknown), both return the error, leave the whole
// session (controller key, public key, pinned known_hosts) and drop no cached
// facts (spec 5.2: facts are cleared after a successful down).
func TestBackendDownKeepsTheSessionWhenTheWorkersDownDoesNotSucceed(t *testing.T) {
	for _, c := range []struct {
		name  string
		check func(t *testing.T, err error)
	}{
		{"dev-down-fails", func(t *testing.T, err error) {
			var re *RemoteError
			if !errors.As(err, &re) || re.Kind != KindFailed || re.Op != OpDown || errors.Is(err, vmtarget.ErrNotFound) {
				t.Fatalf("err = %v, want the worker's failed answer to down", err)
			}
		}},
		{"dev-down-unknown", func(t *testing.T, err error) {
			// MG3: libvirt could not be asked, so the Manager did not remove the
			// target. That is a failed down (never not_found): the session stays.
			var re *RemoteError
			if !errors.As(err, &re) || re.Kind != KindFailed || re.Op != OpDown || errors.Is(err, vmtarget.ErrNotFound) || !strings.Contains(err.Error(), "could not confirm") {
				t.Fatalf("err = %v, want the worker's failed answer to down", err)
			}
		}},
		{"dev-down-crashes", func(t *testing.T, err error) {
			var te *TransportError
			if !errors.As(err, &te) || te.Op != OpDown {
				t.Fatalf("err = %v, want a transport failure of down", err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newRemoteEnv(t, "serve")
			t.Setenv("VMREMOTE_TEST_LIST_EXTRA", "tester-"+c.name)
			b, facts := newBackend(t, e)
			s, _ := NewSession(b.DataDir, "lab", c.name)
			if _, err := s.EnsureKey(context.Background(), "pilot-remote-lab"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(s.KnownHostsPath(), []byte("pilot-lab-tester-"+c.name+" "+guestHostKey+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			err := b.Down(context.Background(), c.name)
			if err == nil {
				t.Fatal("Down returned nil although the worker's down did not succeed")
			}
			c.check(t, err)
			if want := []string{"list", "down tester-" + c.name}; !slices.Equal(lines(t, e.workerLog), want) {
				t.Fatalf("worker calls = %q, want %q", lines(t, e.workerLog), want)
			}
			for _, f := range []string{s.KeyPath(), s.KeyPath() + ".pub", s.KnownHostsPath()} {
				if _, statErr := os.Stat(f); statErr != nil {
					t.Fatalf("a failed down removed %s of a target that may still exist: %v", f, statErr)
				}
			}
			if len(facts.calls) != 0 {
				t.Fatalf("cached facts were dropped by a down that did not succeed: %v", facts.calls)
			}
		})
	}
}

// TestSessionEnsureKeyRemovesOnlyWhatItCreated: a failed EnsureKey leaves no
// directory it created, and never removes a session that was already there.
func TestSessionEnsureKeyRemovesOnlyWhatItCreated(t *testing.T) {
	broken := writeKeygen(t, "echo boom >&2; exit 1")
	t.Setenv("PILOT_SSH_KEYGEN_BIN", broken)

	fresh, _ := NewSession(t.TempDir(), "lab", "fresh")
	if _, err := fresh.EnsureKey(context.Background(), "c"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(fresh.Dir); !os.IsNotExist(err) {
		t.Fatalf("a directory EnsureKey created survived its failure: %v", err)
	}

	existing, _ := NewSession(t.TempDir(), "lab", "existing")
	if err := os.MkdirAll(existing.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existing.KnownHostsPath(), []byte("pinned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := existing.EnsureKey(context.Background(), "c"); err == nil {
		t.Fatal("want the keygen failure")
	}
	if got, err := os.ReadFile(existing.KnownHostsPath()); err != nil || string(got) != "pinned\n" {
		t.Fatalf("a session that was already there lost its known_hosts: %q, %v", got, err)
	}
}

func writeKeygen(t *testing.T, body string) string {
	t.Helper()
	p := t.TempDir() + "/ssh-keygen"
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// removeSites parses the Go source of one file of this package and returns
// where a session is removed: every call of removeOrWarn or of a Remove with
// no argument (Session.Remove; os.Remove and sshcontrol.Remove take one),
// named "<enclosing function>" or "<enclosing function>: <what is wrong>".
func removeSites(t *testing.T, filename string, src any) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filename, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		// Down removes the session only after the worker's down and the
		// error check of its answer: the end of the if that holds both.
		downEnd := token.NoPos
		if fn.Name.Name == "Down" {
			downEnd = checkedDownEnd(fn.Body)
		}
		// Every enclosing if-condition of a call, innermost last.
		var walk func(n ast.Node, conds []ast.Expr)
		walk = func(n ast.Node, conds []ast.Expr) {
			ast.Inspect(n, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.IfStmt:
					if x.Init != nil {
						walk(x.Init, conds)
					}
					walk(x.Body, append(slices.Clone(conds), x.Cond))
					if x.Else != nil {
						walk(x.Else, conds)
					}
					return false
				case *ast.CallExpr:
					sel, ok := x.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if sel.Sel.Name != "removeOrWarn" && (sel.Sel.Name != "Remove" || len(x.Args) != 0) {
						return true
					}
					site := fn.Name.Name
					if !mentions(conds, "confirmedAbsent") && fn.Name.Name == "afterFailedUp" {
						site += ": not guarded by confirmedAbsent"
					}
					if !mentions(conds, "KeepOnFailure") && fn.Name.Name == "afterFailedUp" {
						site += ": not guarded by KeepOnFailure"
					}
					if fn.Name.Name == "Down" && (downEnd == token.NoPos || x.Pos() < downEnd) {
						site += ": not after the worker's down and its error check"
					}
					out = append(out, site)
				}
				return true
			})
		}
		walk(fn.Body, nil)
	}
	return out
}

// checkedDownEnd returns the end of the statement in body that sends OpDown
// and returns unless the answer is not_found (an if whose init calls Do with
// OpDown, whose condition names ErrNotFound and whose body returns), or
// token.NoPos when there is none: a down whose result is ignored or checked
// in another way does not license a removal.
func checkedDownEnd(body *ast.BlockStmt) token.Pos {
	end := token.NoPos
	ast.Inspect(body, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok || ifs.Init == nil || end != token.NoPos {
			return true
		}
		sendsDown, returns := false, false
		ast.Inspect(ifs.Init, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Do" {
					for _, a := range call.Args {
						if id, ok := a.(*ast.Ident); ok && id.Name == "OpDown" {
							sendsDown = true
						}
					}
				}
			}
			return true
		})
		ast.Inspect(ifs.Body, func(n ast.Node) bool {
			if _, ok := n.(*ast.ReturnStmt); ok {
				returns = true
			}
			return true
		})
		if sendsDown && returns && mentions([]ast.Expr{ifs.Cond}, "ErrNotFound") {
			end = ifs.End()
		}
		return true
	})
	return end
}

// mentions reports whether any of the conditions names ident.
func mentions(conds []ast.Expr, ident string) bool {
	found := false
	for _, c := range conds {
		ast.Inspect(c, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				found = found || x.Name == ident
			case *ast.SelectorExpr:
				found = found || x.Sel.Name == ident
			}
			return true
		})
	}
	return found
}

// removeSiteAllowlist is where a Session may be removed, and why each is
// safe: Down after the worker's down succeeded or answered not_found;
// afterFailedUp (checked to be guarded) after the worker's confirming not_found
// without keep-on-failure; EnsureKey for the directory it created itself in a
// call that has sent nothing remotely; and the two definitions.
var removeSiteAllowlist = []string{"Down", "afterFailedUp", "EnsureKey", "removeOrWarn"}

// TestSessionsAreRemovedOnlyAfterTheWorkerSaysTheTargetIsAbsent (class lint,
// INV-R): the session is the only way to reach or clean a remote target, so
// no function of this package may remove it except the ones above. Backend.Up
// in particular has no remove call of its own: a RemoteError of its up does
// not say the target is absent.
func TestSessionsAreRemovedOnlyAfterTheWorkerSaysTheTargetIsAbsent(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		for _, site := range removeSites(t, name, nil) {
			seen[site]++
			if !slices.Contains(removeSiteAllowlist, site) {
				t.Errorf("%s removes a session in %s: only %v may, after the worker says the target is absent", name, site, removeSiteAllowlist)
			}
		}
	}
	// The guard must still be exercised, or the allowlist is stale.
	for _, want := range []string{"Down", "afterFailedUp", "EnsureKey", "removeOrWarn"} {
		if seen[want] == 0 {
			t.Errorf("no session removal found in %s: update removeSiteAllowlist", want)
		}
	}
}

// TestSessionRemoveLintCatchesAnInferredRemoval is the negative control of
// the lint above: the old shape of Backend.Up (remove on a RemoteError),
// removing the confirmation, and a new remover are each reported.
func TestSessionRemoveLintCatchesAnInferredRemoval(t *testing.T) {
	data, err := os.ReadFile("backend.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	const downCall = "\tif _, err := b.Client.Do(ctx, OpDown, b.Domain(name), nil); err != nil && !errors.Is(err, vmtarget.ErrNotFound) {\n\t\treturn err\n\t}\n"
	const downOrder = "not after the worker's down and its error check"
	for _, tc := range []struct {
		name, from, to, want string
		// also is a second edit: the mutation that moves a statement is two.
		also [2]string
	}{
		{
			name: "remove in Up's RemoteError branch",
			from: "return nil, b.afterFailedUp(ctx, s, opt, err)",
			to:   "s.removeOrWarn(opt.Name)\n\t\t\treturn nil, b.afterFailedUp(ctx, s, opt, err)",
			want: "Up",
		},
		{
			name: "the confirmation dropped",
			from: "if !opt.KeepOnFailure && b.confirmedAbsent(ctx, opt.Name) {",
			to:   "if !opt.KeepOnFailure {",
			want: "afterFailedUp: not guarded by confirmedAbsent",
		},
		{
			name: "keep-on-failure ignored",
			from: "if !opt.KeepOnFailure && b.confirmedAbsent(ctx, opt.Name) {",
			to:   "if b.confirmedAbsent(ctx, opt.Name) {",
			want: "afterFailedUp: not guarded by KeepOnFailure",
		},
		{
			name: "remove in Get",
			from: "resp, err := b.Client.Do(ctx, OpGet, b.Domain(name), nil)\n\tif errors.Is(err, vmtarget.ErrNotFound) {",
			to:   "resp, err := b.Client.Do(ctx, OpGet, b.Domain(name), nil)\n\tif errors.Is(err, vmtarget.ErrNotFound) {\n\t\tif s, serr := b.session(name); serr == nil {\n\t\t\t_ = s.Remove()\n\t\t}",
			want: "Get",
		},
		{
			// N-1: the session removed first, the worker's down sent after.
			name: "Down removes the session before sending the worker's down",
			from: downCall,
			to:   "",
			also: [2]string{"\tif controlDir != \"\" {\n\t\tif err := sshcontrol.Remove(controlDir)", downCall + "\tif controlDir != \"\" {\n\t\tif err := sshcontrol.Remove(controlDir)"},
			want: "Down: " + downOrder,
		},
		{
			// N-1: the worker's down sent first but its failure ignored.
			name: "Down removes the session although the worker's down failed",
			from: downCall,
			to:   "\t_, _ = b.Client.Do(ctx, OpDown, b.Domain(name), nil)\n",
			want: "Down: " + downOrder,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(src, tc.from) != 1 {
				t.Fatalf("the mutation anchor %q is not in backend.go once; update the control", tc.from)
			}
			mutated := strings.Replace(src, tc.from, tc.to, 1)
			if tc.also[0] != "" {
				if strings.Count(mutated, tc.also[0]) != 1 {
					t.Fatalf("the second mutation anchor %q is not in backend.go once; update the control", tc.also[0])
				}
				mutated = strings.Replace(mutated, tc.also[0], tc.also[1], 1)
			}
			got := removeSites(t, "backend.go", mutated)
			if !slices.Contains(got, tc.want) {
				t.Fatalf("removal sites after the mutation = %q, want %q reported", got, tc.want)
			}
			if slices.Contains(removeSiteAllowlist, tc.want) {
				t.Fatalf("%q is allowlisted; the lint would not fail on it", tc.want)
			}
		})
	}
	// The real file is clean.
	for _, site := range removeSites(t, "backend.go", src) {
		if !slices.Contains(removeSiteAllowlist, site) {
			t.Errorf("backend.go: %s", site)
		}
	}
}
