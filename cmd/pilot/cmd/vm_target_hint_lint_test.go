package cmd

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// hintSlot: after `pilot vm-target [topology] <subcommand>` the format has the
// %s that vtRemoteFlagFor fills.
var hintSlot = regexp.MustCompile("pilot vm-target (?:topology )?[a-z][a-z-]*%s")

// hintViolations returns what in the given vm_target*.go sources (file name ->
// text) prints a `pilot vm-target ...` command without repeating the host the
// command ran on (spec §5.2; AGENTS.md §5.10). A hint that does not repeat
// `--remote` acts on this host (or on default_remote) when it is run as
// printed: the second time a remote command's follow-up silently ran against
// the wrong host. The rules:
//
//   - a string literal with `pilot vm-target ` is a hint unless it is cobra's
//     help text (a Short/Long/Example/Use field), a const (the wire markers)
//     or a comment;
//   - a hint is an argument of a fmt call, with the %s slot right after the
//     subcommand, and the call also passes vtRemoteFlagFor(...) or the
//     remoteFlag parameter that holds its result;
//   - every call of printEphemeralDebugHints passes vtRemoteFlagFor(...).
func hintViolations(t *testing.T, sources map[string]string) []string {
	t.Helper()
	var problems []string
	fset := token.NewFileSet()
	var names []string
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	passesFlag := func(call *ast.CallExpr, allowParam bool) bool {
		found := false
		for _, arg := range call.Args {
			ast.Inspect(arg, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "vtRemoteFlagFor" {
						found = true
					}
				case *ast.Ident:
					if allowParam && x.Name == "remoteFlag" {
						found = true
					}
				}
				return true
			})
		}
		return found
	}
	for _, name := range names {
		file, err := parser.ParseFile(fset, name, sources[name], 0)
		if err != nil {
			t.Fatal(err)
		}
		var stack []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			switch x := n.(type) {
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "printEphemeralDebugHints" && !passesFlag(x, false) {
					problems = append(problems, fmt.Sprintf("%s:%d: printEphemeralDebugHints without vtRemoteFlagFor(...): its teardown hint would act on the wrong host", name, fset.Position(x.Pos()).Line))
				}
			case *ast.BasicLit:
				if x.Kind != token.STRING {
					return true
				}
				text, err := strconv.Unquote(x.Value)
				if err != nil || !strings.Contains(text, "pilot vm-target ") {
					return true
				}
				// Not a hint: help text and consts.
				for i := len(stack) - 2; i >= 0; i-- {
					switch p := stack[i].(type) {
					case *ast.KeyValueExpr:
						if id, ok := p.Key.(*ast.Ident); ok && (id.Name == "Short" || id.Name == "Long" || id.Name == "Example" || id.Name == "Use") {
							return true
						}
					case *ast.GenDecl:
						if p.Tok == token.CONST {
							return true
						}
					}
				}
				where := fmt.Sprintf("%s:%d", name, fset.Position(x.Pos()).Line)
				var call *ast.CallExpr
				if len(stack) >= 2 {
					call, _ = stack[len(stack)-2].(*ast.CallExpr)
				}
				sel, isFmt := ast.Expr(nil), false
				if call != nil {
					sel = call.Fun
					if s, ok := sel.(*ast.SelectorExpr); ok {
						if id, ok := s.X.(*ast.Ident); ok && id.Name == "fmt" {
							isFmt = true
						}
					}
				}
				switch {
				case !isFmt:
					problems = append(problems, where+": a `pilot vm-target` command in a string that is not a fmt format: it cannot repeat --remote through vtRemoteFlagFor")
				case !hintSlot.MatchString(text):
					problems = append(problems, where+": a `pilot vm-target` hint with no %s right after the subcommand for vtRemoteFlagFor(...)")
				case !passesFlag(call, true):
					problems = append(problems, where+": a `pilot vm-target` hint that does not pass vtRemoteFlagFor(...): run as printed it acts on the wrong host")
				}
			}
			return true
		})
	}
	return problems
}

func vmTargetCmdSources(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("vm_target*.go")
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
	if len(sources) < 3 {
		t.Fatalf("only %d vm_target source files found", len(sources))
	}
	return sources
}

// TestRegression_VMTargetHintsRepeatTheSelectedHost: every `pilot vm-target`
// hint goes through vtRemoteFlagFor, and the lint fails for the ways one can
// bypass it.
func TestRegression_VMTargetHintsRepeatTheSelectedHost(t *testing.T) {
	sources := vmTargetCmdSources(t)
	if problems := hintViolations(t, sources); len(problems) != 0 {
		t.Fatalf("hints that do not repeat the selected host:\n%s", strings.Join(problems, "\n"))
	}
	// The sources do contain hints (a lint that sees none proves nothing).
	hints := 0
	for _, src := range sources {
		hints += strings.Count(src, "vtRemoteFlagFor(")
	}
	if hints < 6 {
		t.Fatalf("only %d vtRemoteFlagFor uses in the vm_target sources: the lint is not looking at the hints", hints)
	}

	mutate := func(file, old, repl string) map[string]string {
		t.Helper()
		src, ok := sources[file]
		if !ok || strings.Count(src, old) < 1 {
			t.Fatalf("the anchor %q is not in %s", old, file)
		}
		out := map[string]string{}
		for k, v := range sources {
			out[k] = v
		}
		out[file] = strings.ReplaceAll(src, old, repl)
		return out
	}
	for name, tc := range map[string]struct {
		sources map[string]string
		want    string
	}{
		"a bare hint": {
			mutate("vm_target.go", `"(no targets — `+"`pilot vm-target up%s`"+` to start one)\n", vtRemoteFlagFor(m))`, `"(no targets — `+"`pilot vm-target up`"+` to start one)\n")`),
			"with no %s right after the subcommand",
		},
		"a hint whose flag is dropped": {
			mutate("vm_target_topology.go", `"\ninventory : `+"`pilot vm-target topology inventory%s --topology %s`"+`\n", vtRemoteFlagFor(m), vtTopoSpecPath)`, `"\ninventory : `+"`pilot vm-target topology inventory%s --topology %s`"+`\n", "", vtTopoSpecPath)`),
			"does not pass vtRemoteFlagFor",
		},
		"a hint in a plain string": {
			mutate("vm_target.go", "func runVtList(cmd *cobra.Command, args []string) error {\n", "func runVtList(cmd *cobra.Command, args []string) error {\n\t_ = errors.New(\"run `pilot vm-target down --name x` first\")\n"),
			"not a fmt format",
		},
		"the debug hints called without the flag": {
			mutate("vm_target_topology.go", "printEphemeralDebugHints(errOut, vtTopoSpecPath, vtRemoteFlagFor(m))\n\t\t\treturn fmt.Errorf(\"ephemeral topology provisioning failed", "printEphemeralDebugHints(errOut, vtTopoSpecPath, \"\")\n\t\t\treturn fmt.Errorf(\"ephemeral topology provisioning failed"),
			"printEphemeralDebugHints without vtRemoteFlagFor",
		},
	} {
		t.Run(name, func(t *testing.T) {
			problems := hintViolations(t, tc.sources)
			if len(problems) == 0 {
				t.Fatal("the lint reported nothing for the mutated source")
			}
			if !strings.Contains(strings.Join(problems, "\n"), tc.want) {
				t.Fatalf("problems = %v, want one containing %q", problems, tc.want)
			}
		})
	}
}
