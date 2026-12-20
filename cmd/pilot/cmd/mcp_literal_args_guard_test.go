package cmd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The production runner of every MCP ad-hoc step refuses an -a that is not a
// literal module argument (issue #633). This test reads the source and keeps
// the chain whole: realDiagnoseAdHocRunner wraps execDiagnoseAdHoc with
// requireLiteralModuleArgs, which calls checkLiteralModuleArgs, which reads
// the value with diagnose.DecodeLiteralModuleArgs. execDiagnoseAdHoc, the
// runner without the check, is used by nothing in production code except that
// wrapper (tests use it as the control that shows what Ansible does with a
// verbatim argument).

func parseNonTestCmdFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*ast.File{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = f
	}
	return out
}

func funcNamed(files map[string]*ast.File, name string) *ast.FuncDecl {
	for _, f := range files {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == name {
				return fn
			}
		}
	}
	return nil
}

func callsFunc(fn *ast.FuncDecl, name string) bool {
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			switch f := c.Fun.(type) {
			case *ast.Ident:
				found = found || f.Name == name
			case *ast.SelectorExpr:
				found = found || f.Sel.Name == name
			}
		}
		return true
	})
	return found
}

func TestRegression_ProductionAdHocRunnerRefusesAnythingButALiteralArgument(t *testing.T) {
	files := parseNonTestCmdFiles(t)
	chain := []struct{ caller, callee string }{
		{"realDiagnoseAdHocRunner", "execDiagnoseAdHoc"},
		{"realDiagnoseAdHocRunner", "requireLiteralModuleArgs"},
		{"requireLiteralModuleArgs", "checkLiteralModuleArgs"},
		{"checkLiteralModuleArgs", "DecodeLiteralModuleArgs"},
	}
	for _, link := range chain {
		fn := funcNamed(files, link.caller)
		if fn == nil {
			t.Fatalf("%s not found", link.caller)
		}
		if !callsFunc(fn, link.callee) {
			t.Errorf("%s no longer calls %s: the production runner can hand Ansible an argument that is not literal", link.caller, link.callee)
		}
	}
	// execDiagnoseAdHoc is not used by anything else in production code.
	for name, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "realDiagnoseAdHocRunner" || fn.Name.Name == "execDiagnoseAdHoc" {
				continue
			}
			if callsFunc(fn, "execDiagnoseAdHoc") {
				t.Errorf("%s: %s uses execDiagnoseAdHoc, the runner without the literal-argument check", name, fn.Name.Name)
			}
		}
	}
}

// The check itself: the cases it exists for.
func TestCheckLiteralModuleArgsAcceptsOnlyOneLiteralArgument(t *testing.T) {
	lit := `{"_raw_params":{"__ansible_unsafe":"echo hi"}}`
	okCases := [][]string{
		{"web1", "-i", "inv", "-m", "command", "-a", lit},
		{"web1", "-i", "inv", "-T", "5", "-m", "shell", "-a", lit, "--one-line"},
	}
	for _, args := range okCases {
		if err := checkLiteralModuleArgs(args); err != nil {
			t.Errorf("%q refused: %v", args, err)
		}
	}
	bad := map[string][]string{
		"a verbatim template":           {"web1", "-m", "command", "-a", "echo {{ 1 + 1 }}"},
		"JSON that is not the shape":    {"web1", "-m", "command", "-a", `{"_raw_params":"echo hi"}`},
		"no -a":                         {"web1", "-m", "command"},
		"two -a":                        {"web1", "-m", "command", "-a", lit, "-a", lit},
		"a module that reads templates": {"web1", "-m", "template", "-a", lit},
		"no -m":                         {"web1", "-a", lit},
	}
	for name, args := range bad {
		if err := checkLiteralModuleArgs(args); err == nil {
			t.Errorf("%s: %q was accepted", name, args)
		}
	}
}
