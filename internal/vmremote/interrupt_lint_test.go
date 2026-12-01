package vmremote

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// guardViolations returns what in the given sources (file name -> text) lets
// an ssh outlive pilot's signals (AGENTS.md §5.10): every request's ssh runs
// through childproc.Isolate, which hides the terminal's signals from it, so
// the interrupt guard must be able to reach every one. The rules:
//
//   - exec.Command/exec.CommandContext only in (*Client).run, which is the
//     one place an ssh starts, and in (*Session).EnsureKey (ssh-keygen);
//   - Start, Run, Output and CombinedOutput of a command only in
//     (*interruptGuard).start (Start) and EnsureKey: run goes through the
//     guard;
//   - run calls childproc.Isolate before guard.start;
//   - guard.start takes the registry lock, checks the interrupted flag, and
//     only then calls cmd.Start, with no Unlock before it;
//   - handle kills with childproc.KillGroup (never Process.Kill/Signal, never
//     a context cancel: that is asynchronous and ending pilot could win), and
//     does it before it stops catching, which comes before the guidance and
//     the re-raise;
//   - nowhere a Process.Kill or Process.Signal.
func guardViolations(t *testing.T, sources map[string]string) []string {
	t.Helper()
	var problems []string
	var sawRun, sawStart, sawHandle bool
	fset := token.NewFileSet()
	var names []string
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	recvName := func(fd *ast.FuncDecl) string {
		if fd.Recv == nil || len(fd.Recv.List) == 0 {
			return ""
		}
		typ := fd.Recv.List[0].Type
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = star.X
		}
		if id, ok := typ.(*ast.Ident); ok {
			return id.Name
		}
		return ""
	}
	for _, name := range names {
		file, err := parser.ParseFile(fset, name, sources[name], 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			who := recvName(fd) + "." + fd.Name.Name
			isRun := who == "Client.run"
			isEnsureKey := who == "Session.EnsureKey"
			isStart := who == "interruptGuard.start"
			isHandle := who == "interruptGuard.handle"
			sawRun, sawStart, sawHandle = sawRun || isRun, sawStart || isStart, sawHandle || isHandle

			var isolateAt, guardStartAt, startAt, lockAt, interruptedAt, killAt, stopAt, printAt, raiseAt, unlockAt token.Pos
			first := func(p *token.Pos, at token.Pos) {
				if *p == token.NoPos || at < *p {
					*p = at
				}
			}
			deferred := map[*ast.CallExpr]bool{}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if d, ok := n.(*ast.DeferStmt); ok {
					deferred[d.Call] = true
				}
				if sel, ok := n.(*ast.SelectorExpr); ok && isStart && sel.Sel.Name == "interrupted" {
					first(&interruptedAt, sel.Pos())
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				where := fmt.Sprintf("%s:%d (%s)", name, fset.Position(call.Pos()).Line, who)
				if id, ok := call.Fun.(*ast.Ident); ok {
					switch id.Name {
					case "stopSignals":
						first(&stopAt, call.Pos())
					case "raiseSignal":
						first(&raiseAt, call.Pos())
					}
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg := ""
				if id, ok := sel.X.(*ast.Ident); ok {
					pkg = id.Name
				}
				switch {
				case pkg == "exec" && (sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext"):
					if !isRun && !isEnsureKey {
						problems = append(problems, where+": exec."+sel.Sel.Name+" outside (*Client).run: an ssh started here is not covered by the interrupt guard")
					}
				case pkg == "childproc" && sel.Sel.Name == "Isolate":
					first(&isolateAt, call.Pos())
				case pkg == "childproc" && sel.Sel.Name == "KillGroup":
					first(&killAt, call.Pos())
				case pkg == "guard" && sel.Sel.Name == "start":
					first(&guardStartAt, call.Pos())
				case pkg == "fmt" && sel.Sel.Name == "Fprintln":
					first(&printAt, call.Pos())
				}
				switch sel.Sel.Name {
				case "Start", "Run", "Output", "CombinedOutput":
					switch {
					case isStart && sel.Sel.Name == "Start":
						first(&startAt, call.Pos())
					case isEnsureKey:
					default:
						problems = append(problems, where+": ."+sel.Sel.Name+"() outside (*interruptGuard).start: this command bypasses the interrupt guard")
					}
				case "Lock":
					if isStart {
						first(&lockAt, call.Pos())
					}
				case "Unlock":
					if isStart && !deferred[call] {
						first(&unlockAt, call.Pos())
					}
				case "Kill", "Signal":
					if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "Process" {
						problems = append(problems, where+": ."+sel.Sel.Name+" on a Process signals one process, not ssh's group: use childproc.KillGroup")
					}
				case "Cancel", "cancel":
					if isHandle {
						problems = append(problems, where+": a context cancel in the guard is asynchronous: kill with childproc.KillGroup")
					}
				}
				return true
			})
			if isHandle {
				for _, call := range []struct {
					at   token.Pos
					what string
				}{{killAt, "childproc.KillGroup"}, {stopAt, "stopSignals"}, {printAt, "fmt.Fprintln"}, {raiseAt, "raiseSignal"}} {
					if call.at == token.NoPos {
						problems = append(problems, name+": handle does not call "+call.what)
					}
				}
				if killAt != token.NoPos && stopAt != token.NoPos && killAt > stopAt {
					problems = append(problems, name+": handle must kill the process groups (childproc.KillGroup) before it stops catching signals")
				}
				if stopAt != token.NoPos && printAt != token.NoPos && stopAt > printAt {
					problems = append(problems, name+": handle must stop catching signals before it writes (a blocked pipe must not leave a second signal caught)")
				}
				if printAt != token.NoPos && raiseAt != token.NoPos && printAt > raiseAt {
					problems = append(problems, name+": handle must write the guidance before it ends pilot")
				}
				if stopAt != token.NoPos && raiseAt != token.NoPos && stopAt > raiseAt {
					problems = append(problems, name+": handle must stop catching signals before it re-raises the signal (or the guard catches its own re-raise)")
				}
			}
			if isRun {
				if isolateAt == token.NoPos {
					problems = append(problems, name+": (*Client).run does not call childproc.Isolate")
				}
				if guardStartAt == token.NoPos {
					problems = append(problems, name+": (*Client).run does not start its ssh through guard.start")
				}
				if isolateAt != token.NoPos && guardStartAt != token.NoPos && isolateAt > guardStartAt {
					problems = append(problems, name+": (*Client).run must call childproc.Isolate before guard.start")
				}
			}
			if isStart {
				switch {
				case startAt == token.NoPos:
					problems = append(problems, name+": (*interruptGuard).start does not call cmd.Start")
				case lockAt == token.NoPos || lockAt > startAt:
					problems = append(problems, name+": cmd.Start must be called with the registry lock held")
				case interruptedAt == token.NoPos || interruptedAt > startAt:
					problems = append(problems, name+": cmd.Start must come after the check of the interrupted flag: nothing starts after a signal")
				case unlockAt != token.NoPos && unlockAt < startAt:
					problems = append(problems, name+": the registry lock must stay held across cmd.Start (a kill must not miss a just-started process)")
				}
			}
		}
	}
	for what, saw := range map[string]bool{"(*Client).run": sawRun, "(*interruptGuard).start": sawStart, "(*interruptGuard).handle": sawHandle} {
		if !saw {
			problems = append(problems, what+" not found: the one place that starts or ends an ssh was renamed or removed")
		}
	}
	sort.Strings(problems)
	return problems
}

// mutated is a copy of the sources with some text replaced.
type mutated map[string]string

// with returns a copy with old (exactly once in file) replaced by repl.
func (m mutated) with(t *testing.T, file, old, repl string) mutated {
	t.Helper()
	src, ok := m[file]
	if !ok || strings.Count(src, old) != 1 {
		t.Fatalf("the anchor %q is not exactly once in %s", old, file)
	}
	out := mutated{}
	for k, v := range m {
		out[k] = v
	}
	out[file] = strings.Replace(src, old, repl, 1)
	return out
}

func vmremoteSources(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sources[f] = string(data)
	}
	if len(sources) == 0 {
		t.Fatal("no source files found")
	}
	return sources
}

// TestRegression_SSHEndsWithPilotOnSignals: every ssh of a Client is started
// by the one function the interrupt guard covers, and the guard ends it in
// the order that cannot lose it (see guardViolations).
func TestRegression_SSHEndsWithPilotOnSignals(t *testing.T) {
	sources := vmremoteSources(t)
	if problems := guardViolations(t, sources); len(problems) != 0 {
		t.Fatalf("vmremote starts or ends ssh outside the interrupt guard:\n%s", strings.Join(problems, "\n"))
	}

	// The lint must fail on each violation it is for: every mutation of the
	// real source below has to be reported, or the check above proves nothing.
	mutate := func(file, old, repl string) mutated {
		t.Helper()
		return mutated(sources).with(t, file, old, repl)
	}
	for name, tc := range map[string]struct {
		sources mutated
		want    string
	}{
		"another ssh started in setup": {
			mutate("upload.go", "res := c.run(ctx, runInfo{}, stdin, 1<<20, script)", "_ = exec.Command(\"ssh\").Run()\n\tres := c.run(ctx, runInfo{}, stdin, 1<<20, script)"),
			"exec.Command outside (*Client).run",
		},
		"run starts ssh itself": {
			mutate("client.go", "in, err := guard.start(c, info, cmd)", "err := cmd.Start()\n\tvar in *inflight\n\t_, _ = guard.start(c, info, cmd)"),
			"outside (*interruptGuard).start",
		},
		"run without the guard": {
			mutate("client.go", "in, err := guard.start(c, info, cmd)", "var in *inflight\n\terr := cmd.Start()"),
			"does not start its ssh through guard.start",
		},
		"run without Isolate": {
			mutate("client.go", "\tchildproc.Isolate(cmd)\n", ""),
			"does not call childproc.Isolate",
		},
		"Isolate after the guard": {
			mutate("client.go", "\tchildproc.Isolate(cmd)\n\tcmd.Stdin = stdin\n", "\tcmd.Stdin = stdin\n").with(t, "client.go", "in, err := guard.start(c, info, cmd)", "in, err := guard.start(c, info, cmd)\n\tchildproc.Isolate(cmd)"),
			"must call childproc.Isolate before guard.start",
		},
		"Start without the lock": {
			mutate("interrupt.go", "func (g *interruptGuard) start(c *Client, info runInfo, cmd *exec.Cmd) (*inflight, error) {\n\tg.mu.Lock()\n\tdefer g.mu.Unlock()\n", "func (g *interruptGuard) start(c *Client, info runInfo, cmd *exec.Cmd) (*inflight, error) {\n"),
			"cmd.Start must be called with the registry lock held",
		},
		"Start before the interrupted check": {
			mutate("interrupt.go", "\tif g.interrupted != nil {\n\t\treturn nil, &errNotSent{sig: g.interrupted, handled: g.handled}\n\t}\n\tenabled := len(g.sigs) > 0\n\tif enabled && len(g.live) == 0 {\n\t\tg.notify()\n\t}\n\tif err := cmd.Start(); err != nil {",
				"\tif err := cmd.Start(); err != nil {\n\t\treturn nil, err\n\t}\n\tif g.interrupted != nil {\n\t\treturn nil, &errNotSent{sig: g.interrupted, handled: g.handled}\n\t}\n\tenabled := len(g.sigs) > 0\n\tif enabled && len(g.live) == 0 {\n\t\tg.notify()\n\t}\n\tif err := error(nil); err != nil {"),
			"cmd.Start must come after the check of the interrupted flag",
		},
		"lock released before Start": {
			mutate("interrupt.go", "\tif err := cmd.Start(); err != nil {\n\t\tg.maybeStop()", "\tg.mu.Unlock()\n\tif err := cmd.Start(); err != nil {\n\t\tg.mu.Lock()\n\t\tg.maybeStop()"),
			"the registry lock must stay held across cmd.Start",
		},
		"a kill of the one process": {
			mutate("interrupt.go", "_ = childproc.KillGroup(in.cmd)", "_ = in.cmd.Process.Kill()"),
			"use childproc.KillGroup",
		},
		"a context cancel instead of the group kill": {
			mutate("interrupt.go", "\t\t_ = childproc.KillGroup(in.cmd)\n", "\t\tin.c.Cancel()\n"),
			"a context cancel in the guard is asynchronous",
		},
		"stop before the kill": {
			mutate("interrupt.go", "\tfor in := range g.live {\n\t\tin.sig, in.handled = sig, done\n\t\t_ = childproc.KillGroup(in.cmd)\n\t\tkilled = append(killed, in)\n\t}\n\t// ch is stopped already when this is a signal taken from the buffer of a\n\t// finished session; the current session, if any, ends here too.\n\tif g.ch != nil {\n\t\tstopSignals(g.ch)\n\t\tclose(g.quit)\n\t\tg.ch = nil\n\t}\n",
				"\tif g.ch != nil {\n\t\tstopSignals(g.ch)\n\t\tclose(g.quit)\n\t\tg.ch = nil\n\t}\n\tfor in := range g.live {\n\t\tin.sig, in.handled = sig, done\n\t\t_ = childproc.KillGroup(in.cmd)\n\t\tkilled = append(killed, in)\n\t}\n"),
			"before it stops catching signals",
		},
		"no stop before the re-raise": {
			mutate("interrupt.go", "\tif g.ch != nil {\n\t\tstopSignals(g.ch)\n\t\tclose(g.quit)\n\t\tg.ch = nil\n\t}\n\tg.mu.Unlock()", "\tg.mu.Unlock()"),
			"handle does not call stopSignals",
		},
		"the re-raise before the guidance": {
			mutate("interrupt.go", "\tfor _, in := range killed {\n\t\tfmt.Fprintln(in.c.errOut(), interruptGuidance(in.c.Remote.ID, in.c.Remote.NamePrefix, in.info, sig))\n\t}\n\traiseSignal(sig)", "\traiseSignal(sig)\n\tfor _, in := range killed {\n\t\tfmt.Fprintln(in.c.errOut(), interruptGuidance(in.c.Remote.ID, in.c.Remote.NamePrefix, in.info, sig))\n\t}"),
			"handle must write the guidance before it ends pilot",
		},
	} {
		t.Run(name, func(t *testing.T) {
			problems := guardViolations(t, tc.sources)
			if len(problems) == 0 {
				t.Fatal("the lint reported nothing for the mutated source")
			}
			if !strings.Contains(strings.Join(problems, "\n"), tc.want) {
				t.Fatalf("problems = %v, want one containing %q", problems, tc.want)
			}
		})
	}
}
