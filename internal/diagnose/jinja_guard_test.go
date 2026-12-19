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

// Ansible templates every ad-hoc `-a` string before it runs. A diagnose Step
// whose command holds a Jinja opener ("{{", "{%", "{#") is therefore never
// run as written: the task fails at "Finalization of task args" with no
// command result at all (kjelly/pilot#632: `docker inspect -f '{{.State.Status}}'`
// in RuntimeStateStep). This guard is repo-wide for every Step the repo builds:
// it derives the Step composite literals from the syntax tree instead of
// listing generators, so a generator added later is covered when it is added.
//
// What it reads: the non-test Go files of the packages that build diagnose
// Steps. For each composite literal of type Step / diagnose.Step it takes the
// enclosing function, the same-package functions that function calls
// (transitively), and the package-level constants and variables any of them
// names, and fails on a string literal holding a Jinja opener. It reads text:
// a command assembled at run time from a value that contains an opener is not
// seen here (the dynamic sweep in TestNoGeneratedDiagnoseStepHoldsAJinjaDelimiter
// runs the real generators over the real contracts for that).
//
// This file uses nothing but the standard library so it can be dropped into a
// copy of an older tree to show it fails there.

var jinjaOpeners = []string{"{{", "{%", "{#"}

var jinjaGuardPackages = []string{"internal/diagnose", "internal/repair", "cmd/pilot/cmd"}

type jinjaPkg struct {
	dir     string
	funcs   map[string]*ast.FuncDecl
	values  map[string][]ast.Expr // package-level const/var name -> initializers
	fset    *token.FileSet
	fileOf  map[*ast.FuncDecl]string
	steps   []jinjaStepSite
	methods map[string][]*ast.FuncDecl
}

type jinjaStepSite struct {
	fn   *ast.FuncDecl
	file string
	line int
}

func parseJinjaGuardPackage(t *testing.T, root, dir string, extra map[string]string) *jinjaPkg {
	t.Helper()
	p := &jinjaPkg{dir: dir, funcs: map[string]*ast.FuncDecl{}, values: map[string][]ast.Expr{}, fset: token.NewFileSet(),
		fileOf: map[*ast.FuncDecl]string{}, methods: map[string][]*ast.FuncDecl{}}
	sources := map[string]string{} // path -> content ("" = read from disk)
	entries, err := os.ReadDir(filepath.Join(root, dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		sources[filepath.Join(root, dir, name)] = ""
	}
	for path, content := range extra {
		sources[path] = content
	}
	var paths []string
	for path := range sources {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		var src any
		if sources[path] != "" {
			src = sources[path]
		}
		file, err := parser.ParseFile(p.fset, path, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					p.funcs[d.Name.Name] = d
				} else {
					p.methods[d.Name.Name] = append(p.methods[d.Name.Name], d)
				}
				p.fileOf[d] = path
				if d.Body == nil {
					continue
				}
				ast.Inspect(d.Body, func(n ast.Node) bool {
					if lit, ok := n.(*ast.CompositeLit); ok && isDiagnoseStepType(lit.Type) {
						p.steps = append(p.steps, jinjaStepSite{fn: d, file: path, line: p.fset.Position(lit.Pos()).Line})
					}
					return true
				})
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if vs, ok := spec.(*ast.ValueSpec); ok {
						for _, name := range vs.Names {
							p.values[name.Name] = append(p.values[name.Name], vs.Values...)
						}
					}
				}
			}
		}
	}
	return p
}

func isDiagnoseStepType(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name == "Step"
	case *ast.SelectorExpr:
		x, ok := e.X.(*ast.Ident)
		return ok && x.Name == "diagnose" && e.Sel.Name == "Step"
	}
	return false
}

// stringsReachable returns every string literal in fn, in the same-package
// functions it calls (transitively) and in the package-level values it names.
func (p *jinjaPkg) stringsReachable(fn *ast.FuncDecl) []string {
	var out []string
	seenFuncs := map[*ast.FuncDecl]bool{}
	seenValues := map[string]bool{}
	var visit func(root ast.Node)
	visit = func(root ast.Node) {
		ast.Inspect(root, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					if s, err := strconv.Unquote(x.Value); err == nil {
						out = append(out, s)
					}
				}
			case *ast.CallExpr:
				var name string
				switch f := x.Fun.(type) {
				case *ast.Ident:
					name = f.Name
				case *ast.SelectorExpr:
					if recv, ok := f.X.(*ast.Ident); ok && recv.Name == "diagnose" {
						name = f.Sel.Name
					}
				}
				if callee := p.funcs[name]; callee != nil && !seenFuncs[callee] && callee.Body != nil {
					seenFuncs[callee] = true
					visit(callee.Body)
				}
			case *ast.Ident:
				if values := p.values[x.Name]; len(values) > 0 && !seenValues[x.Name] {
					seenValues[x.Name] = true
					for _, v := range values {
						visit(v)
					}
				}
			}
			return true
		})
	}
	seenFuncs[fn] = true
	visit(fn.Body)
	return out
}

// jinjaViolations returns "file:line (func): literal" for every Step
// composite literal whose reachable strings hold a Jinja opener.
func jinjaViolations(t *testing.T, root string, dirs []string, extra map[string]map[string]string) []string {
	t.Helper()
	var out []string
	for _, dir := range dirs {
		p := parseJinjaGuardPackage(t, root, dir, extra[dir])
		reported := map[*ast.FuncDecl]bool{}
		for _, site := range p.steps {
			if reported[site.fn] {
				continue
			}
			for _, s := range p.stringsReachable(site.fn) {
				for _, opener := range jinjaOpeners {
					if strings.Contains(s, opener) {
						reported[site.fn] = true
						rel, _ := filepath.Rel(root, site.file)
						out = append(out, rel+":"+strconv.Itoa(site.line)+" ("+site.fn.Name.Name+"): "+strconv.Quote(s))
						break
					}
				}
				if reported[site.fn] {
					break
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestNoDiagnoseStepCommandHoldsAJinjaDelimiter(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skipf("not run from a source tree: %v", err)
	}
	if bad := jinjaViolations(t, root, jinjaGuardPackages, nil); len(bad) > 0 {
		t.Fatalf("a diagnose Step is built from text holding a Jinja delimiter; Ansible would template it instead of running it:\n  %s", strings.Join(bad, "\n  "))
	}
}

func TestJinjaGuardCountsTheSteps(t *testing.T) {
	// A guard that finds nothing proves nothing: the packages it reads hold
	// plenty of Step literals.
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skipf("not run from a source tree: %v", err)
	}
	total := 0
	for _, dir := range jinjaGuardPackages {
		total += len(parseJinjaGuardPackage(t, root, dir, nil).steps)
	}
	if total < 25 {
		t.Fatalf("the guard found only %d Step literals; its reading of the tree is broken", total)
	}
}

func TestJinjaGuardFiresOnWhatItMustCatch(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test\n")
	cases := map[string]struct {
		src       string
		violation bool
	}{
		"the original defect: a template format in the command": {`package p
type Step struct{ Command string }
func f(n string) *Step { return &Step{Command: "docker inspect -f '{{.State.Status}}' " + n + " 2>/dev/null || echo absent"} }`, true},
		"through fmt.Sprintf": {`package p
type Step struct{ Command string }
func f(n string) Step { return Step{Command: sprintf("x {{ %s }}", n)} }
func sprintf(string, ...any) string { return "" }`, true},
		"a statement opener": {`package p
type Step struct{ Command string }
func f() Step { return Step{Command: "{% if x %}"} }`, true},
		"a comment opener": {`package p
type Step struct{ Command string }
func f() Step { return Step{Command: "echo {# x #}"} }`, true},
		"in a package-level constant the step reads": {`package p
type Step struct{ Command string }
const tmpl = "docker inspect {{.Id}}"
func f() Step { return Step{Command: tmpl} }`, true},
		"in a helper the generator calls": {`package p
type Step struct{ Command string }
func f() Step { return Step{Command: g()} }
func g() string { return "x {{ y }}" }`, true},
		"through a helper two calls away": {`package p
type Step struct{ Command string }
func f() Step { return Step{Command: g()} }
func g() string { return h() }
func h() string { return "{{ y }}" }`, true},
		"diagnose.Step in another package": {`package p
import "example.test/diagnose"
func f() diagnose.Step { return diagnose.Step{Command: "echo {{ x }}"} }`, true},
		"a clean command": {`package p
type Step struct{ Command string }
func f(n string) Step { return Step{Command: "docker inspect --type container " + n} }`, false},
		"braces that are not an opener": {`package p
type Step struct{ Command string }
func f() Step { return Step{Command: "awk '{print $1}'"} }`, false},
		"a Jinja opener in a function that builds no Step": {`package p
type Step struct{ Command string }
func f() string { return "{{ not a step }}" }
func g() Step { return Step{Command: "true"} }`, false},
	}
	i := 0
	for name, tc := range cases {
		i++
		dir := "pkg" + strconv.Itoa(i)
		write(dir+"/x.go", tc.src)
		got := jinjaViolations(t, root, []string{dir}, nil)
		if (len(got) > 0) != tc.violation {
			t.Errorf("%s: violations = %v, want violation=%v", name, got, tc.violation)
		}
	}
}
