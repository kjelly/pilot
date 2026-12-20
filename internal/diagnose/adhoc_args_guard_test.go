package diagnose

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The deploy node's Ansible reads the value given for -a before a managed
// host does (issue #633): Jinja in it is evaluated on the deploy node, a JSON
// object is read as module arguments and key=value words as options. Text a
// client sent must never be that value. StepModuleArgs is the one encoder
// (RunSteps applies it to every Step); this lint keeps a second way of
// starting an ad-hoc Ansible from appearing without someone looking at it.
//
// A syntax-tree lint over the non-test Go of cmd/ and internal/: every
// argument list that holds both "-m" and "-a" must take the value after "-a"
// from StepModuleArgs, or be a site this file lists with the reason its value
// is not a client's text. The list is a ratchet: an entry whose site no longer
// exists, or no longer has an unencoded -a, fails, and a new site fails until
// it is encoded or listed.

// adHocSite is one place that builds an ansible ad-hoc argument list with -m
// and -a, found in the source.
type adHocSite struct {
	file    string // slash path relative to the repository root
	fn      string // enclosing function ("" outside a function)
	encoded bool   // the -a value is StepModuleArgs' result
}

func (s adHocSite) key() string { return s.file + "::" + s.fn }

// unencodedAdHocSites lists the sites whose -a value is not built by
// StepModuleArgs, each with why it carries no client text. A client's text
// reaching one of them is a new finding, not an entry in this list.
var unencodedAdHocSites = map[string]string{
	"cmd/pilot/cmd/deploy_facts.go::probeHostFacts":                          "the command is a constant (hostFactsProbeCommand) plus disk paths from the contract catalog, not text of a client",
	"cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go::hotfixManagerObserveEnv": "a constant read-only command (hotfixManagerVersionCommand) run by the operator's own `pilot hotfix`",
	"internal/sandbox/ssh.go::runAnsibleAdHoc":                               "the sandbox runner of `pilot vm-target`/docker-target for operator-authored playbook modules; no MCP tool reaches it",
	"internal/networkcheck/probe.go::Probe":                                  "runs pilot's own probe script (-m script) with a base64 argument built by networkcheck; the script path is pilot's",
	"internal/tools/per_host_verify.go::invokeAnsibleJSON":                   "the command is a row of the spec the operator verifies (`pilot verify`), a document in the repository; not an MCP input",
	"internal/tools/verify_spec.go::runAnsibleAdHoc":                         "the command is a row of the spec the operator verifies (`pilot verify`), a document in the repository; not an MCP input",
	"internal/tools/verify_spec.go::Probe":                                   "`pilot verify --probe <cmd>` on the operator's command line; not an MCP input",
	"internal/tools/verify_spec.go::warmConnection":                          "a constant `true` connectivity probe (-m raw)",
}

func repoRootFromHere(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skipf("not run from a source tree: %v", err)
	}
	return root
}

func isStringLit(e ast.Expr, want string) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	v, err := strconv.Unquote(lit.Value)
	return err == nil && v == want
}

func isCallTo(e ast.Expr, name string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name == name
	case *ast.SelectorExpr:
		return f.Sel.Name == name
	}
	return false
}

// encodedNames is the identifiers a function assigns from StepModuleArgs.
func encodedNames(body ast.Node) map[string]bool {
	names := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, rhs := range assign.Rhs {
			if !isCallTo(rhs, "StepModuleArgs") {
				continue
			}
			for _, lhs := range assign.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
					names[id.Name] = true
				}
			}
		}
		return true
	})
	return names
}

// adHocSitesIn finds every expression list in a file that holds "-m" and "-a"
// as string literals, and reports whether the element after "-a" is encoded.
func adHocSitesIn(fset *token.FileSet, file *ast.File, rel string) []adHocSite {
	var sites []adHocSite
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		name := ""
		var root ast.Node = decl
		if ok {
			name = fn.Name.Name
			root = fn
		}
		names := encodedNames(root)
		check := func(elems []ast.Expr) {
			hasM, a := false, -1
			for i, e := range elems {
				if isStringLit(e, "-m") {
					hasM = true
				}
				if isStringLit(e, "-a") {
					a = i
				}
			}
			if !hasM || a < 0 {
				return
			}
			site := adHocSite{file: rel, fn: name}
			if a+1 < len(elems) {
				v := elems[a+1]
				switch x := v.(type) {
				case *ast.Ident:
					site.encoded = names[x.Name]
				default:
					site.encoded = isCallTo(v, "StepModuleArgs")
				}
			}
			sites = append(sites, site)
		}
		ast.Inspect(root, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				check(x.Elts)
			case *ast.CallExpr:
				check(x.Args)
			}
			return true
		})
	}
	return sites
}

func goSourcesUnder(t *testing.T, root string, dirs ...string) []string {
	t.Helper()
	var files []string
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "tmp" || d.Name() == "testdata" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(files)
	return files
}

// adHocLintProblems compares what the scan found with the ratchet list.
func adHocLintProblems(found []adHocSite, allowed map[string]string) []string {
	var problems []string
	unencoded := map[string]bool{}
	for _, s := range found {
		if s.encoded {
			continue
		}
		unencoded[s.key()] = true
		if _, ok := allowed[s.key()]; !ok {
			problems = append(problems, s.key()+": starts an ansible ad-hoc run whose -a is not StepModuleArgs' result; encode it, or list it with the reason it holds no client text")
		}
	}
	for key, reason := range allowed {
		if strings.TrimSpace(reason) == "" {
			problems = append(problems, key+": listed without a reason")
		}
		if !unencoded[key] {
			problems = append(problems, key+": listed, but no unencoded ad-hoc -a is built there any more (remove the entry)")
		}
	}
	sort.Strings(problems)
	return problems
}

func TestRegression_EveryAnsibleAdHocArgumentIsBuiltByStepModuleArgs(t *testing.T) {
	root := repoRootFromHere(t)
	var found []adHocSite
	encoded := 0
	for _, path := range goSourcesUnder(t, root, "cmd", "internal") {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		rel, _ := filepath.Rel(root, path)
		for _, s := range adHocSitesIn(fset, file, filepath.ToSlash(rel)) {
			found = append(found, s)
			if s.encoded {
				encoded++
			}
		}
	}
	for _, p := range adHocLintProblems(found, unencodedAdHocSites) {
		t.Error(p)
	}
	if len(found) < 8 || encoded < 1 {
		t.Errorf("the scan found %d ad-hoc sites (%d encoded): it is not reading the source", len(found), encoded)
	}
}

func TestAdHocArgumentLintFires(t *testing.T) {
	scan := func(src string) []adHocSite {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "x.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		return adHocSitesIn(fset, file, "x.go")
	}
	cases := []struct {
		name    string
		src     string
		sites   int
		encoded bool
	}{
		{"the value is a client's text", `package x
func run(host, text string) { _ = []string{host, "-m", "shell", "-a", text} }`, 1, false},
		{"the value is a string built with +", `package x
func run(host, text string) { _ = []string{host, "-m", "shell", "-a", "echo " + text} }`, 1, false},
		{"the value is StepModuleArgs' result", `package x
func run(host string, s Step) { a, _ := StepModuleArgs(s); _ = []string{host, "-m", "command", "-a", a} }`, 1, true},
		{"the value is a direct StepModuleArgs call", `package x
func run(host string, s Step) { _ = append([]string{}, "-m", "command", "-a", diagnose.StepModuleArgs(s)) }`, 1, true},
		{"the value is an identifier assigned from something else", `package x
func run(host string, s Step) { a, _ := other(s); _ = []string{host, "-m", "command", "-a", a} }`, 1, false},
		{"an argument list with -a but no -m is not an ad-hoc run", `package x
func run() { _ = []string{"docker", "ps", "-a"} }`, 0, false},
		{"a list that ends with -a", `package x
func run() { _ = []string{"h", "-m", "shell", "-a"} }`, 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sites := scan(tc.src)
			if len(sites) != tc.sites {
				t.Fatalf("found %d sites, want %d", len(sites), tc.sites)
			}
			if tc.sites > 0 && sites[0].encoded != tc.encoded {
				t.Fatalf("encoded = %v, want %v", sites[0].encoded, tc.encoded)
			}
			problems := adHocLintProblems(sites, nil)
			if tc.sites > 0 && !tc.encoded && len(problems) == 0 {
				t.Fatal("an unencoded site was not reported")
			}
			if (tc.sites == 0 || tc.encoded) && len(problems) != 0 {
				t.Fatalf("a site that is fine was reported: %v", problems)
			}
		})
	}
	// The ratchet: a listed site must still exist, and needs a reason.
	listed := map[string]string{"x.go::run": "why"}
	if p := adHocLintProblems(nil, listed); len(p) != 1 || !strings.Contains(p[0], "remove the entry") {
		t.Fatalf("a stale entry was not reported: %v", p)
	}
	sites := []adHocSite{{file: "x.go", fn: "run"}}
	if p := adHocLintProblems(sites, listed); len(p) != 0 {
		t.Fatalf("a listed site was reported: %v", p)
	}
	if p := adHocLintProblems(sites, map[string]string{"x.go::run": " "}); len(p) != 1 || !strings.Contains(p[0], "without a reason") {
		t.Fatalf("an entry without a reason was not reported: %v", p)
	}
	encodedSite := []adHocSite{{file: "x.go", fn: "run", encoded: true}}
	if p := adHocLintProblems(encodedSite, listed); len(p) != 1 {
		t.Fatalf("an entry whose site is now encoded was not reported: %v", p)
	}
}

// RunSteps is where the -a value is made; its call is the one the lint
// accepts, and nothing else in the package may hand Ansible a Step's Command.
func TestRunStepsEncodesBeforeItStartsAnything(t *testing.T) {
	root := repoRootFromHere(t)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filepath.Join(root, "internal", "diagnose", "diagnose.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var run *ast.FuncDecl
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "RunSteps" {
			run = fn
		}
	}
	if run == nil {
		t.Fatal("RunSteps not found")
	}
	encodes, calls := token.NoPos, token.NoPos
	ast.Inspect(run, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if isCallTo(c, "StepModuleArgs") && encodes == token.NoPos {
				encodes = c.Pos()
			}
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "run" && calls == token.NoPos {
				calls = c.Pos()
			}
		}
		return true
	})
	if encodes == token.NoPos || calls == token.NoPos || encodes > calls {
		t.Fatalf("RunSteps must call StepModuleArgs before it calls the runner (encode at %v, run at %v)", encodes, calls)
	}
}
