package diagnose

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The ansible argument of a diagnose Step is Step.Command, and `ansible -a`
// reads it on the deploy node with grammars of its own (key=value options, a
// JSON object, Jinja, escapes): text a remote client chose must never be that
// argument as the client wrote it (issue #633). A tool handler that gives it
// to a Step reaches Ansible with the client's text; the controlled raw tool
// gives it rawgrant.Call.ModuleArgs, which is LiteralCommandArgs of the text,
// and the guard below fails on anything else.
//
// What it reads: the non-test Go files of cmd/pilot/cmd. A tool handler is a
// function that takes a *mcp.CallToolRequest; its other parameters (except the
// context) are what the client sent. For each handler, the guard follows the
// client's input through plain assignments (`c := in.Command`, ranges, var
// declarations; every call is taken to pass its arguments on, except a call of
// a method named BeginCall, the gate, whose result is not the text), and into
// same-package functions that put one of their parameters into a Step command.
// It fails when a Step's Command (a keyed or positional literal, or an
// assignment to the Command field of a variable that holds a Step) reads any of
// it. It reads names, not types.
//
// What it covers is only that: the direct flow of a handler's client input,
// in cmd/pilot/cmd, into diagnose.Step.Command (a Step literal, keyed or
// positional; an element of a []diagnose.Step literal whose own type is left
// out; or an assignment to the Command field of a variable that holds a Step).
// What it does not cover, and no one should read it as covering:
//
//   - a Step that a generator in internal/diagnose builds from the client's
//     input (the observe tools' logs and metrics paths are such generators;
//     jinja_guard_test.go reads the generators for Jinja in what they build, which
//     is a different question; spec section 16 lists the observe tools' query
//     parameters as a separate matter);
//   - a handler that gives a runner an argument without going through a Step;
//   - any other package.
//
// The controlled raw tool is covered by behavior as well:
// TestRawRunPassesTheLiteralArgumentToTheRunner (cmd/pilot/cmd) shows what its
// runner is actually handed.
//
// This file uses nothing but the standard library so it can be dropped into a
// copy of an older tree to show it fails there.

var literalGuardDirs = []string{"cmd/pilot/cmd"}

// literalGuardAllowlist lists the handlers that give a Step the client's text on
// purpose, by "<file>::<top-level function>", each with its reason. A
// ratchet: an entry that no longer matches a violation fails the test.
var literalGuardAllowlist = map[string]string{
	"cmd/pilot/cmd/mcp_diagnose_tools.go::diagnoseRunHandler": "the local tool (--enable-diagnose-raw) is outside issue #633; handled separately by the maintainers",
}

type literalGuardFn struct {
	name   string // the top-level function
	file   string
	ft     *ast.FuncType
	params []string // every named parameter, in order
	body   *ast.BlockStmt
}

type literalGuardTree struct {
	fset  *token.FileSet
	funcs []literalGuardFn
	files map[string]*ast.File
}

func parseLiteralGuardSources(t *testing.T, sources map[string]string) *literalGuardTree {
	t.Helper()
	tree := &literalGuardTree{fset: token.NewFileSet(), files: map[string]*ast.File{}}
	var names []string
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		file, err := parser.ParseFile(tree.fset, name, sources[name], 0)
		if err != nil {
			t.Fatal(err)
		}
		tree.files[name] = file
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			tree.funcs = append(tree.funcs, literalGuardFn{name: fd.Name.Name, file: name, ft: fd.Type, params: paramNames(fd.Type), body: fd.Body})
		}
	}
	return tree
}

func readLiteralGuardTree(t *testing.T, root string) *literalGuardTree {
	t.Helper()
	sources := map[string]string{}
	for _, dir := range literalGuardDirs {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(root, dir, name))
			if err != nil {
				t.Fatal(err)
			}
			sources[dir+"/"+name] = string(data)
		}
	}
	return parseLiteralGuardSources(t, sources)
}

// paramNames lists the named parameters of a function type, in order.
func paramNames(ft *ast.FuncType) []string {
	var out []string
	if ft == nil || ft.Params == nil {
		return out
	}
	for _, f := range ft.Params.List {
		if len(f.Names) == 0 {
			out = append(out, "_")
			continue
		}
		for _, n := range f.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

func isMCPRequestType(e ast.Expr) bool {
	star, ok := e.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	x, ok := sel.X.(*ast.Ident)
	return ok && x.Name == "mcp" && sel.Sel.Name == "CallToolRequest"
}

func isContextType(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	x, ok := sel.X.(*ast.Ident)
	return ok && x.Name == "context" && sel.Sel.Name == "Context"
}

// handlerInputs returns what the client sent, as the names of a tool handler's
// parameters, and false when ft is not a tool handler.
func handlerInputs(ft *ast.FuncType) ([]string, bool) {
	if ft == nil || ft.Params == nil {
		return nil, false
	}
	isHandler := false
	for _, f := range ft.Params.List {
		if isMCPRequestType(f.Type) {
			isHandler = true
		}
	}
	if !isHandler {
		return nil, false
	}
	var inputs []string
	for _, f := range ft.Params.List {
		if isMCPRequestType(f.Type) || isContextType(f.Type) {
			continue
		}
		for _, n := range f.Names {
			if n.Name != "_" {
				inputs = append(inputs, n.Name)
			}
		}
	}
	return inputs, true
}

// reads reports whether expr mentions a tainted name. A selector is read
// through its operand only (the field name is not a variable).
func reads(expr ast.Node, tainted map[string]bool) string {
	found := ""
	ast.Inspect(expr, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if r := reads(x.X, tainted); r != "" {
				found = r
			}
			return false
		case *ast.KeyValueExpr:
			if r := reads(x.Value, tainted); r != "" {
				found = r
			}
			return false
		case *ast.Ident:
			if tainted[x.Name] {
				found = x.Name
			}
		}
		return true
	})
	return found
}

// isGateCall is a call of a method named BeginCall: the raw gate. What it
// returns is a call that was authorized, not the client's text; the text it
// hands out is ModuleArgs, the literal argument.
func isGateCall(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "BeginCall"
}

func baseIdent(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return baseIdent(x.X)
	case *ast.IndexExpr:
		return baseIdent(x.X)
	case *ast.StarExpr:
		return baseIdent(x.X)
	}
	return ""
}

// propagate grows tainted with every name that is assigned a value read from a
// tainted name in body, until nothing changes.
func propagate(body ast.Node, tainted map[string]bool) {
	for changed := true; changed; {
		changed = false
		mark := func(name string) {
			if name != "" && name != "_" && !tainted[name] {
				tainted[name] = true
				changed = true
			}
		}
		ast.Inspect(body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				taintedRHS := false
				for _, r := range x.Rhs {
					if !isGateCall(r) && reads(r, tainted) != "" {
						taintedRHS = true
					}
				}
				if len(x.Lhs) == len(x.Rhs) {
					for i, l := range x.Lhs {
						if !isGateCall(x.Rhs[i]) && reads(x.Rhs[i], tainted) != "" {
							mark(baseIdent(l))
						}
					}
				} else if taintedRHS {
					for _, l := range x.Lhs {
						mark(baseIdent(l))
					}
				}
			case *ast.ValueSpec:
				for i, v := range x.Values {
					if isGateCall(v) || reads(v, tainted) == "" {
						continue
					}
					if len(x.Values) == len(x.Names) {
						mark(x.Names[i].Name)
					} else {
						for _, n := range x.Names {
							mark(n.Name)
						}
					}
				}
			case *ast.RangeStmt:
				if reads(x.X, tainted) != "" {
					if k, ok := x.Key.(*ast.Ident); ok {
						mark(k.Name)
					}
					if v, ok := x.Value.(*ast.Ident); ok {
						mark(v.Name)
					}
				}
			}
			return true
		})
	}
}

// stepLiterals returns every composite literal in body that is a Step: written
// as a Step, or an element of a slice or array of Steps whose type is left out
// (`[]diagnose.Step{{ID: "x"}}`).
func stepLiterals(body ast.Node) []*ast.CompositeLit {
	var out []*ast.CompositeLit
	ast.Inspect(body, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if isDiagnoseStepType(cl.Type) {
			out = append(out, cl)
			return true
		}
		if arr, ok := cl.Type.(*ast.ArrayType); ok && isDiagnoseStepType(arr.Elt) {
			for _, elt := range cl.Elts {
				if el, ok := elt.(*ast.CompositeLit); ok && el.Type == nil {
					out = append(out, el)
				}
			}
		}
		return true
	})
	return out
}

// stepCommandUses returns, for each Step in body, what its Command reads from
// tainted: "line N: name" per finding.
func stepCommandUses(fset *token.FileSet, body ast.Node, tainted map[string]bool) []string {
	var out []string
	stepVars := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, r := range x.Rhs {
				lit := r
				if u, ok := r.(*ast.UnaryExpr); ok && u.Op == token.AND {
					lit = u.X
				}
				if cl, ok := lit.(*ast.CompositeLit); ok && isDiagnoseStepType(cl.Type) && i < len(x.Lhs) {
					if name := baseIdent(x.Lhs[i]); name != "" {
						stepVars[name] = true
					}
				}
			}
		case *ast.ValueSpec:
			if isDiagnoseStepType(x.Type) {
				for _, n := range x.Names {
					stepVars[n.Name] = true
				}
			}
		}
		return true
	})
	for _, x := range stepLiterals(body) {
		for i, elt := range x.Elts {
			var value ast.Expr
			switch e := elt.(type) {
			case *ast.KeyValueExpr:
				if k, ok := e.Key.(*ast.Ident); ok && k.Name == "Command" {
					value = e.Value
				}
			default:
				if i == 3 { // ID, Description, Module, Command
					value = elt
				}
			}
			if value != nil {
				if name := reads(value, tainted); name != "" {
					out = append(out, "line "+strconv.Itoa(fset.Position(x.Pos()).Line)+": Command reads "+name)
				}
			}
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, l := range x.Lhs {
				sel, ok := l.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Command" || !stepVars[baseIdent(sel.X)] {
					continue
				}
				rhs := x.Rhs[min(i, len(x.Rhs)-1)]
				if name := reads(rhs, tainted); name != "" && !isGateCall(rhs) {
					out = append(out, "line "+strconv.Itoa(fset.Position(x.Pos()).Line)+": Command is assigned from "+name)
				}
			}
		}
		return true
	})
	return out
}

// literalViolations returns "<file>::<function>: <finding>" for every place in
// tree where a tool handler's input reaches a Step command, and the number of
// Step literals and handlers it read.
func literalViolations(tree *literalGuardTree) (violations []string, steps, handlers int) {
	// Functions that put one of their parameters into a Step command: calling one
	// with the client's text is the same as building the Step there.
	sinks := map[string]map[int]bool{}
	for _, fn := range tree.funcs {
		for i, p := range fn.params {
			if p == "_" {
				continue
			}
			tainted := map[string]bool{p: true}
			propagate(fn.body, tainted)
			if len(stepCommandUses(tree.fset, fn.body, tainted)) > 0 {
				if sinks[fn.name] == nil {
					sinks[fn.name] = map[int]bool{}
				}
				sinks[fn.name][i] = true
			}
		}
	}
	for _, fn := range tree.funcs {
		steps += len(stepLiterals(fn.body))
		// The function itself and every function literal in it can be a handler.
		var candidates []struct {
			ft   *ast.FuncType
			body *ast.BlockStmt
		}
		candidates = append(candidates, struct {
			ft   *ast.FuncType
			body *ast.BlockStmt
		}{fn.ft, fn.body})
		ast.Inspect(fn.body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				candidates = append(candidates, struct {
					ft   *ast.FuncType
					body *ast.BlockStmt
				}{lit.Type, lit.Body})
			}
			return true
		})
		for _, c := range candidates {
			inputs, ok := handlerInputs(c.ft)
			if !ok {
				continue
			}
			handlers++
			tainted := map[string]bool{}
			for _, in := range inputs {
				tainted[in] = true
			}
			propagate(c.body, tainted)
			for _, finding := range stepCommandUses(tree.fset, c.body, tainted) {
				violations = append(violations, fn.file+"::"+fn.name+": "+finding)
			}
			ast.Inspect(c.body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok || sinks[id.Name] == nil {
					return true
				}
				for i, arg := range call.Args {
					if sinks[id.Name][i] {
						if name := reads(arg, tainted); name != "" {
							violations = append(violations, fn.file+"::"+fn.name+": line "+strconv.Itoa(tree.fset.Position(call.Pos()).Line)+": "+name+" is passed to "+id.Name+", which puts that argument in a Step command")
						}
					}
				}
				return true
			})
		}
	}
	sort.Strings(violations)
	return violations, steps, handlers
}

// literalGuardCheck applies the allowlist to violations: findings that are not
// listed, and listed entries that no longer find anything.
func literalGuardCheck(violations []string, allowlist map[string]string) (unlisted, stale []string) {
	used := map[string]bool{}
	for _, v := range violations {
		key, _, _ := strings.Cut(v, ": ")
		if _, ok := allowlist[key]; ok {
			used[key] = true
			continue
		}
		unlisted = append(unlisted, v)
	}
	for key := range allowlist {
		if !used[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	return unlisted, stale
}

func TestRegression_NoClientTextReachesADiagnoseStepCommand(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skipf("not run from a source tree: %v", err)
	}
	tree := readLiteralGuardTree(t, root)
	violations, steps, handlers := literalViolations(tree)
	// A guard that reads nothing proves nothing.
	if steps < 3 || handlers < 20 {
		t.Fatalf("the guard read %d Step literals and %d tool handlers; its reading of the tree is broken", steps, handlers)
	}
	unlisted, stale := literalGuardCheck(violations, literalGuardAllowlist)
	if len(unlisted) > 0 {
		t.Errorf("a tool handler gives a diagnose Step command the client's own text. `ansible -a` reads that text on the deploy node with grammars of its own, so a command from a client must go through rawgrant.Call.ModuleArgs (diagnose.LiteralCommandArgs):\n  %s", strings.Join(unlisted, "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("literalGuardAllowlist has entries that no longer match anything (remove them): %s", strings.Join(stale, ", "))
	}
}

func TestLiteralGuardFiresOnWhatItMustCatch(t *testing.T) {
	const handler = `package p
import (
	"context"
	"strings"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/kjelly/pilot/internal/diagnose"
)
`
	cases := []struct {
		name      string
		src       string
		violation bool
	}{
		{"the input's field in a keyed literal", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := diagnose.Step{ID: "run", Module: "command", Command: in.Command}
	_ = s
	return
} }`, true},
		{"the input after TrimSpace", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := diagnose.Step{Command: strings.TrimSpace(in.Command)}
	_ = s
	return
} }`, true},
		{"the input after Sprintf", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := diagnose.Step{Command: fmt.Sprintf("x %s", in.Command)}
	_ = s
	return
} }`, true},
		{"the input through a local variable", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	c1 := in.Command
	c2 := c1 + " --x"
	s := diagnose.Step{Command: c2}
	_ = s
	return
} }`, true},
		{"the input through a var declaration", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	var c1 = in.Command
	s := diagnose.Step{Command: c1}
	_ = s
	return
} }`, true},
		{"a positional literal", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := diagnose.Step{"run", "d", "command", in.Command}
	_ = s
	return
} }`, true},
		{"an assignment to the Command field of a Step", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	var s diagnose.Step
	s.Command = in.Command
	return
} }`, true},
		{"a handler that is a declared function", `
func Handle(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := diagnose.Step{Command: in.Command}
	_ = s
	return
}`, true},
		{"the input handed to a function that builds the Step", `
func build(c string) diagnose.Step { return diagnose.Step{Command: c} }
func Handle(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := build(in.Command)
	_ = s
	return
}`, true},
		{"the input handed to a builder through a variable", `
func build(host, c string) diagnose.Step { return diagnose.Step{Command: "x " + c} }
func Handle(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	c1 := in.Command
	s := build("h", c1)
	_ = s
	return
}`, true},

		{"the gate's argument (the one allowed form)", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	call, err := gate.BeginCall(ctx, CallRequest{Host: in.Host, Command: in.Command})
	_ = err
	s := diagnose.Step{Command: call.ModuleArgs}
	_ = s
	return
} }`, false},
		{"a constant command in a handler", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := diagnose.Step{Command: "id -un"}
	_ = s
	_ = in.Host
	return
} }`, false},
		{"the input in a field that is not the command", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := diagnose.Step{ID: in.Host, Description: in.Command, Command: "id -un"}
	_ = s
	return
} }`, false},
		{"the input in an output, not a Step", `
func H() any { return func(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	out := Output{Command: in.Command}
	_ = out
	return
} }`, false},
		{"a Step built by a function that is not a handler from its own values", `
func gen(container string) diagnose.Step { return diagnose.Step{Command: "docker inspect " + container} }
func notAHandler(in X) diagnose.Step { return diagnose.Step{Command: in.Command} }
func Handle(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := gen("fixed")
	_ = s
	return
}`, false},
		{"a handler argument that reaches a builder's other parameter", `
func build(host, c string) diagnose.Step { return diagnose.Step{Command: c} }
func Handle(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := build(in.Host, "id")
	_ = s
	return
}`, false},
		{"the context and the request are not input", `
func Handle(ctx context.Context, req *mcp.CallToolRequest, in X) (a, b, c any) {
	s := diagnose.Step{Command: fmt.Sprint(ctx, req)}
	_ = s
	return
}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseLiteralGuardSources(t, map[string]string{"p/h.go": handler + tc.src})
			violations, _, handlers := literalViolations(tree)
			if handlers == 0 {
				t.Fatalf("the source holds a handler and the guard found none")
			}
			if got := len(violations) > 0; got != tc.violation {
				t.Fatalf("violations = %v, want a violation: %v", violations, tc.violation)
			}
		})
	}
}

func TestLiteralGuardAllowlistIsARatchet(t *testing.T) {
	violations := []string{"a.go::H: line 3: Command reads in", "b.go::G: line 9: Command reads in"}
	unlisted, stale := literalGuardCheck(violations, map[string]string{"a.go::H": "reason"})
	if len(unlisted) != 1 || !strings.HasPrefix(unlisted[0], "b.go::G") || len(stale) != 0 {
		t.Fatalf("unlisted = %v, stale = %v", unlisted, stale)
	}
	unlisted, stale = literalGuardCheck(nil, map[string]string{"a.go::H": "reason"})
	if len(unlisted) != 0 || len(stale) != 1 || stale[0] != "a.go::H" {
		t.Fatalf("a listed handler that no longer violates must be reported: unlisted = %v, stale = %v", unlisted, stale)
	}
}
