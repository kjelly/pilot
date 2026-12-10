package execfile_test

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The recurrence guard of kjelly/pilot#546 (class just-written-executable-races-fork; AGENTS.md
// section 5.10 and 5.12): a test that writes a file it will execute, in a package whose tests run in
// parallel, must write it with execfile.WriteFile.
//
// Why. os.WriteFile holds a write descriptor from the open to the close. A fork in the same process
// in that window (any other parallel test that starts a command) copies the descriptor into the
// child, and until that child's execve the file counts as "open for writing": executing it fails
// with ETXTBSY ("fork/exec <path>: text file busy"). It is a load-dependent flake: it hit two
// log-server tests that copy rsyslogd into a private directory, and the other writers of fake
// binaries on the same package had the same exposure. See the package documentation of execfile.
//
// What it finds. In every *_test.go file of the module and in every non-test file of a test support
// package (a package whose name ends in "test": rosteroracletest, fakeipatest, ...):
//   - os.WriteFile / ioutil.WriteFile with a permission that has an execute bit, or that is not a
//     constant (a caller may pass 0o755; the helper cannot know),
//   - os.OpenFile with such a permission and a flag that is not read-only,
//   - os.Chmod with such a mode (the "write, then chmod +x" spelling: the write itself used a
//     non-executable mode, the file is still an executable the test writes unguarded).
//
// A site is reported when it can run in parallel with a fork of the same process:
//   - it is lexically inside a parallel test or a parallel subtest (a function whose body calls
//     <x>.Parallel()), or
//   - its function is reachable, by name within the package directory, from a parallel test or
//     subtest (every identifier and method name that matches a function of the package counts as a
//     reference, so a helper passed as a value is followed too), or
//   - it is in a test support package: those exist to be called from the tests of other packages,
//     which this by-name walk cannot see, so every function in them counts as parallel.
//
// A reported site is fixed by execfile.WriteFile(name, data, perm) (the Chmod spelling becomes one
// WriteFile with the executable mode), or is listed in parallelExecWriteAllowlist with a real
// reason (a Chmod of a directory, a permission that is never an executable file). The allowlist is
// a ratchet: an entry whose count no longer matches fails, so a site that was fixed or moved takes
// its entry with it.
//
// It over-reports where unrelated functions share a name (two types with a method write: a call of
// one makes both reachable); the site is then fixed all the same, execfile.WriteFile has the
// semantics of os.WriteFile, or listed with its reason.
//
// What it does not see (a heuristic, not a proof):
//   - a write in a sequential test that races a fork made by a goroutine the same test started (the
//     fork storm of the execfile regression is exactly that);
//   - the callee of a method value or function variable whose name is not a function of the package,
//     calls across package directories (a helper in package A called from a parallel test of package
//     B; the test support packages above are the exception, treated as parallel), and a closure
//     defined in a sequential parent and called from a parallel child;
//   - writers that are not os.WriteFile/OpenFile/Chmod: an io.Copy into a file opened another way,
//     a cp or install run by a shell, a Python harness's own copy of a binary;
//   - a mode held in a package-level constant (it reads as non-constant and is reported, which is
//     the safe side: the fix is to pass it to execfile.WriteFile);
//   - a program that gets executed by a different test than the one that wrote it.
//
// Executables are not banned repo-wide: about 250 WriteFile and 50 Chmod sites exist, nearly all in
// tests that run alone in their package or that run the file much later through ansible-playbook.

// execWriteSite is one unguarded write of a file that may be executed.
type execWriteSite struct {
	File string // slash path from the module root
	Func string // the enclosing top-level function (a method by its bare name)
	Line int
	Call string // "os.WriteFile", "os.Chmod", ...
	Perm string // the permission argument as written
	// Why says what makes the site parallel: "parallel body", "called from a parallel test"
	// or "test support package".
	Why string
	// Chain is how a parallel body reaches the function, outermost first, when Why is "called
	// from a parallel test".
	Chain []string
}

func (s execWriteSite) String() string {
	why := s.Why
	if len(s.Chain) > 0 {
		why += ": " + strings.Join(s.Chain, " -> ")
	}
	return fmt.Sprintf("%s:%d %s in %s (perm %s; %s)", s.File, s.Line, s.Call, s.Func, s.Perm, why)
}

// allowedExecWrite is one reasoned exception: Count is how many sites the function has, so a new
// unguarded write in a function that already has an entry is not hidden by it.
type allowedExecWrite struct {
	Count  int
	Reason string
}

// parallelExecWriteAllowlist is keyed "<file>::<function>". Every entry is a site that the
// heuristic reports and that is not a file this process executes.
var parallelExecWriteAllowlist = map[string]allowedExecWrite{
	"cmd/pilot/cmd/audit_forward_step5_chain_test.go::TestAuditLogForwardingStep5cKeepsModeOwnerAndGroup": {Count: 1,
		Reason: "chmods the logrotate policy file to each mode under test; it is data read by the playbook, never executed"},
	"cmd/pilot/cmd/detection_engine_service_state_test.go::run": {Count: 1,
		Reason: "re-applies the requested mode after the umask trimmed it; the content was just written by execfile.WriteFile and no new descriptor is open"},
	"internal/spec/container_host_alias_runtime_regression_test.go::mkdir": {Count: 1,
		Reason: "chmod 0o777 of a directory the containers write into; a directory cannot be execve'd"},
	"internal/spec/restic_apply_testlib_test.go::write": {Count: 1,
		Reason: "re-applies the requested mode after the umask trimmed it; the content was just written by execfile.WriteFile and no new descriptor is open"},
	"internal/spec/siem_shared_inputs_regression_test.go::TestRegression_LogServerRefusesASharedSiemLogRoot": {Count: 2,
		Reason: "chmods two directories (the log root candidates) to 0o755 and 0o700; a directory cannot be execve'd"},
	"internal/spec/sshd_config_write_behavior_test.go::TestRegression_SshdSnapshotCleanupFailsAfterTheReload": {Count: 3,
		Reason: "chmods the directory that holds the snapshot to 0o555 and back to 0o755 so that unlinking fails and then works; a directory cannot be execve'd"},
}

// permNeedsGuard reports whether a permission argument can make an executable file: its constant
// value has an execute bit, or it is not a constant the guard can evaluate.
func permNeedsGuard(e ast.Expr) bool {
	v, ok := evalMode(e)
	if !ok {
		return true
	}
	return v&0o111 != 0
}

// evalMode evaluates a permission expression: an integer literal, os.ModePerm, a conversion to a
// file mode or integer type, a parenthesis, or | & &^ of those.
func evalMode(e ast.Expr) (uint64, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.INT {
			return 0, false
		}
		c := constant.MakeFromLiteral(v.Value, token.INT, 0)
		n, ok := constant.Uint64Val(c)
		return n, ok
	case *ast.ParenExpr:
		return evalMode(v.X)
	case *ast.SelectorExpr:
		if v.Sel.Name == "ModePerm" {
			return 0o777, true
		}
	case *ast.CallExpr:
		if len(v.Args) != 1 {
			return 0, false
		}
		switch fn := v.Fun.(type) {
		case *ast.SelectorExpr:
			if fn.Sel.Name == "FileMode" {
				return evalMode(v.Args[0])
			}
		case *ast.Ident:
			switch fn.Name {
			case "FileMode", "uint32", "uint", "int", "uint64":
				return evalMode(v.Args[0])
			}
		}
	case *ast.BinaryExpr:
		x, okx := evalMode(v.X)
		y, oky := evalMode(v.Y)
		if !okx || !oky {
			return 0, false
		}
		switch v.Op {
		case token.OR:
			return x | y, true
		case token.AND:
			return x & y, true
		case token.AND_NOT:
			return x &^ y, true
		}
	}
	return 0, false
}

// callsParallel reports whether a function body calls <x>.Parallel() itself (not in a nested
// function literal: that one is its own subtest).
func callsParallel(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if ce, ok := n.(*ast.CallExpr); ok && len(ce.Args) == 0 {
			if sel, ok := ce.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Parallel" {
				found = true
			}
		}
		return !found
	})
	return found
}

type fnSite struct {
	site   execWriteSite
	lexPar bool
}

type fnInfo struct {
	name    string
	support bool
	refs    map[string]bool // every package-function name this function mentions
	parRefs map[string]bool // the names it mentions from a parallel body
	sites   []fnSite
}

// findParallelExecWrites is the guard's scan over the given sources (slash path from the module root
// to file text): *_test.go files, and the non-test files of test support packages. Files in the same
// directory are one package for the by-name call walk.
func findParallelExecWrites(sources map[string]string) ([]execWriteSite, error) {
	byDir := map[string][]string{}
	for p := range sources {
		dir := path.Dir(p)
		byDir[dir] = append(byDir[dir], p)
	}
	var out []execWriteSite
	for _, dir := range sortedKeys(byDir) {
		paths := byDir[dir]
		sort.Strings(paths)
		fset := token.NewFileSet()
		var funcs []*fnInfo
		for _, p := range paths {
			f, err := parser.ParseFile(fset, p, sources[p], parser.SkipObjectResolution)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", p, err)
			}
			isTest := strings.HasSuffix(p, "_test.go")
			support := !isTest && strings.HasSuffix(f.Name.Name, "test")
			if !isTest && !support {
				continue
			}
			imports := map[string]bool{} // local names of os, io/ioutil and the other imports
			osNames := map[string]bool{}
			for _, imp := range f.Imports {
				ipath := strings.Trim(imp.Path.Value, `"`)
				name := path.Base(ipath)
				if imp.Name != nil {
					name = imp.Name.Name
				}
				imports[name] = true
				if ipath == "os" || ipath == "io/ioutil" {
					osNames[name] = true
				}
			}
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				info := &fnInfo{name: fd.Name.Name, support: support, refs: map[string]bool{}, parRefs: map[string]bool{}}
				var walk func(n ast.Node, par bool)
				walk = func(n ast.Node, par bool) {
					ast.Inspect(n, func(m ast.Node) bool {
						switch v := m.(type) {
						case *ast.FuncLit:
							walk(v.Body, par || callsParallel(v.Body))
							return false
						case *ast.SelectorExpr:
							if id, ok := v.X.(*ast.Ident); ok && imports[id.Name] {
								return false // a package-qualified name: os.WriteFile is not a function of this package
							}
							info.refs[v.Sel.Name] = true
							if par {
								info.parRefs[v.Sel.Name] = true
							}
						case *ast.Ident:
							info.refs[v.Name] = true
							if par {
								info.parRefs[v.Name] = true
							}
						case *ast.CallExpr:
							if s, ok := execWriteOf(fset, p, fd.Name.Name, v, osNames); ok {
								info.sites = append(info.sites, fnSite{site: s, lexPar: par})
							}
						}
						return true
					})
				}
				walk(fd.Body, callsParallel(fd.Body))
				funcs = append(funcs, info)
			}
		}

		// Every function reachable by name from a parallel body is parallel.
		byName := map[string][]*fnInfo{}
		for _, fi := range funcs {
			byName[fi.name] = append(byName[fi.name], fi)
		}
		reachable := map[string]bool{}
		via := map[string]string{} // a reachable function -> the function that first referred to it
		var queue []string
		enqueue := func(name, from string) {
			if reachable[name] || len(byName[name]) == 0 {
				return
			}
			reachable[name] = true
			via[name] = from
			queue = append(queue, name)
		}
		for _, fi := range funcs {
			for _, ref := range sortedKeys(fi.parRefs) {
				enqueue(ref, fi.name)
			}
		}
		for len(queue) > 0 {
			name := queue[0]
			queue = queue[1:]
			for _, fi := range byName[name] {
				for _, ref := range sortedKeys(fi.refs) {
					enqueue(ref, name)
				}
			}
		}
		chainOf := func(name string) []string {
			chain := []string{name}
			for seen := map[string]bool{name: true}; ; {
				from, ok := via[chain[0]]
				if !ok || seen[from] {
					return chain
				}
				seen[from] = true
				chain = append([]string{from}, chain...)
			}
		}
		for _, fi := range funcs {
			for _, fsite := range fi.sites {
				s := fsite.site
				switch {
				case fi.support:
					s.Why = "test support package"
				case fsite.lexPar:
					s.Why = "parallel body"
				case reachable[fi.name]:
					s.Why = "called from a parallel test"
					s.Chain = chainOf(fi.name)
				default:
					continue
				}
				out = append(out, s)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// execWriteOf returns the site if call is an unguarded write of a possibly executable file.
func execWriteOf(fset *token.FileSet, file, fn string, call *ast.CallExpr, osNames map[string]bool) (execWriteSite, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return execWriteSite{}, false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || !osNames[id.Name] {
		return execWriteSite{}, false
	}
	var perm ast.Expr
	switch {
	case sel.Sel.Name == "WriteFile" && len(call.Args) == 3:
		perm = call.Args[2]
	case sel.Sel.Name == "OpenFile" && len(call.Args) == 3:
		if fl := types.ExprString(call.Args[1]); fl == "os.O_RDONLY" || fl == "0" {
			return execWriteSite{}, false
		}
		perm = call.Args[2]
	case sel.Sel.Name == "Chmod" && len(call.Args) == 2:
		perm = call.Args[1]
	default:
		return execWriteSite{}, false
	}
	if !permNeedsGuard(perm) {
		return execWriteSite{}, false
	}
	return execWriteSite{
		File: file,
		Func: fn,
		Line: fset.Position(call.Pos()).Line,
		Call: id.Name + "." + sel.Sel.Name,
		Perm: types.ExprString(perm),
	}, true
}

// execWriteProblems compares the reported sites with the allowlist and returns what to fix, sorted.
func execWriteProblems(sites []execWriteSite, allow map[string]allowedExecWrite) []string {
	var problems []string
	byKey := map[string][]execWriteSite{}
	for _, s := range sites {
		k := s.File + "::" + s.Func
		byKey[k] = append(byKey[k], s)
	}
	for _, k := range sortedKeys(byKey) {
		got := byKey[k]
		a, ok := allow[k]
		switch {
		case !ok:
			for _, s := range got {
				problems = append(problems, s.String()+": write it with execfile.WriteFile (a fork in this process between the open and the close makes the exec fail with ETXTBSY, kjelly/pilot#546)")
			}
		case a.Count != len(got):
			problems = append(problems, fmt.Sprintf("%s: the allowlist says %d unguarded site(s), there are %d: update the entry or use execfile.WriteFile", k, a.Count, len(got)))
		}
	}
	for _, k := range sortedKeys(allow) {
		a := allow[k]
		if strings.TrimSpace(a.Reason) == "" {
			problems = append(problems, k+": an allowlist entry needs a reason")
		}
		if _, ok := byKey[k]; !ok {
			problems = append(problems, k+": stale allowlist entry, the function has no unguarded executable write any more: remove it")
		}
	}
	sort.Strings(problems)
	return problems
}

// moduleSourcesForExecGuard reads the test files and the test support packages of the module. The
// scratch modules under tmp/ and testdata directories are not part of it.
func moduleSourcesForExecGuard(t *testing.T) map[string]string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "go.mod")); err != nil || !strings.HasPrefix(string(data), "module github.com/kjelly/pilot") {
		t.Fatalf("%s is not the module root: %v", root, err)
	}
	sources := map[string]string{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch name := d.Name(); {
			case p == root:
			case name == "testdata", name == "tmp", name == "node_modules", name == "vendor", strings.HasPrefix(name, "."):
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasSuffix(rel, "_test.go") {
			sources[rel] = string(data)
			return nil
		}
		// A non-test file counts only when its package is a test support package: the package
		// clause is enough to tell.
		f, err := parser.ParseFile(token.NewFileSet(), rel, data, parser.PackageClauseOnly)
		if err == nil && strings.HasSuffix(f.Name.Name, "test") {
			sources[rel] = string(data)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) < 500 {
		t.Fatalf("read only %d source files: the walk lost the module", len(sources))
	}
	return sources
}

func TestRegression_ParallelTestsWriteExecutablesForkSafely(t *testing.T) {
	sites, err := findParallelExecWrites(moduleSourcesForExecGuard(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range execWriteProblems(sites, parallelExecWriteAllowlist) {
		t.Error(p)
	}
}

// TestParallelExecWriteLintFires is the self-test of the guard (AGENTS.md section 5.12): every
// shape it must report, and every shape it must let through, as real Go source.
func TestParallelExecWriteLintFires(t *testing.T) {
	const header = "package p\n\nimport (\n\t\"os\"\n\t\"testing\"\n\n\t\"example.test/execfile\"\n)\n\nvar _ = execfile.WriteFile\nvar _ testing.T\nvar _ = os.Args\n"
	cases := []struct {
		name  string
		files map[string]string
		want  []string // "<func>:<call>:<why>" of every reported site
	}{
		{
			name: "a parallel subtest writes an executable",
			files: map[string]string{"x/a_test.go": header + `
func TestA(t *testing.T) {
	t.Run("one", func(t *testing.T) {
		t.Parallel()
		os.WriteFile("f", nil, 0o755)
	})
}`},
			want: []string{"TestA:os.WriteFile:parallel body"},
		},
		{
			name: "a top-level parallel test writes an executable",
			files: map[string]string{"x/a_test.go": header + `
func TestA(t *testing.T) {
	t.Parallel()
	os.WriteFile("f", nil, 0755)
}`},
			want: []string{"TestA:os.WriteFile:parallel body"},
		},
		{
			name: "a helper called from a parallel subtest writes an executable",
			files: map[string]string{"x/a_test.go": header + `
func writeShim(dir string) { os.WriteFile(dir+"/sh", nil, 0o700) }
func TestA(t *testing.T) {
	t.Run("one", func(t *testing.T) {
		t.Parallel()
		writeShim(t.TempDir())
	})
}`},
			want: []string{"writeShim:os.WriteFile:called from a parallel test"},
		},
		{
			name: "a helper two calls away, in another file, and passed as a value",
			files: map[string]string{
				"x/a_test.go": header + `
func TestA(t *testing.T) {
	t.Parallel()
	use(inner)
}`,
				"x/b_test.go": `package p

import "os"

func use(f func(string)) { f("d") }
func inner(dir string)   { deep(dir) }
func deep(dir string)    { os.OpenFile(dir, os.O_WRONLY|os.O_CREATE, 0o750) }
`},
			want: []string{"deep:os.OpenFile:called from a parallel test"},
		},
		{
			name: "chmod +x after a plain write",
			files: map[string]string{"x/a_test.go": header + `
func TestA(t *testing.T) {
	t.Parallel()
	os.WriteFile("f", nil, 0o644)
	os.Chmod("f", 0o755)
}`},
			want: []string{"TestA:os.Chmod:parallel body"},
		},
		{
			name: "a permission the guard cannot evaluate",
			files: map[string]string{"x/a_test.go": header + `
func write(name string, mode os.FileMode) { os.WriteFile(name, nil, mode) }
func TestA(t *testing.T) {
	t.Parallel()
	write("f", 0o644)
}`},
			want: []string{"write:os.WriteFile:called from a parallel test"},
		},
		{
			name: "a mode built from constants with an execute bit",
			files: map[string]string{"x/a_test.go": header + `
func TestA(t *testing.T) {
	t.Parallel()
	os.WriteFile("f", nil, os.FileMode(0o600|0o100))
	os.WriteFile("g", nil, os.ModePerm)
}`},
			want: []string{"TestA:os.WriteFile:parallel body", "TestA:os.WriteFile:parallel body"},
		},
		{
			name: "a method with the name of a called helper",
			files: map[string]string{"x/a_test.go": header + `
type harness struct{}

func (h *harness) install(dir string) { os.WriteFile(dir+"/bin", nil, 0o755) }
func TestA(t *testing.T) {
	t.Parallel()
	h := &harness{}
	h.install(t.TempDir())
}`},
			want: []string{"install:os.WriteFile:called from a parallel test"},
		},
		{
			name: "a test support package is parallel by definition",
			files: map[string]string{"x/xtest/support.go": `package xtest

import "os"

func Install(dir string) { os.WriteFile(dir+"/bin", nil, 0o755) }
`},
			want: []string{"Install:os.WriteFile:test support package"},
		},
		{
			name: "a sequential test, a sequential helper and a non-executable mode pass",
			files: map[string]string{"x/a_test.go": header + `
func writeShim(dir string) { os.WriteFile(dir+"/sh", nil, 0o755) }
func TestSequential(t *testing.T) {
	writeShim(t.TempDir())
	os.WriteFile("f", nil, 0o755)
	t.Run("one", func(t *testing.T) { os.Chmod("f", 0o755) })
}
func TestParallel(t *testing.T) {
	t.Parallel()
	os.WriteFile("f", nil, 0o644)
	os.WriteFile("g", nil, 0o600)
	os.Chmod("g", 0o400)
	os.OpenFile("h", os.O_RDONLY, 0)
	os.WriteFile("i", nil, os.FileMode(0o644))
}`},
		},
		{
			name: "execfile.WriteFile passes, in a parallel test and in a support package",
			files: map[string]string{
				"x/a_test.go": header + `
func TestA(t *testing.T) {
	t.Parallel()
	execfile.WriteFile("f", nil, 0o755)
}`,
				"x/xtest/support.go": `package xtest

import "example.test/execfile"

func Install(dir string) { execfile.WriteFile(dir+"/bin", nil, 0o755) }
`},
		},
		{
			name: "os.WriteFile of another package that shadows nothing in a non-support non-test file is not scanned",
			files: map[string]string{"x/prod_test_helper.go": `package x

import "os"

func Install(dir string) { os.WriteFile(dir+"/bin", nil, 0o755) }
`},
		},
		{
			name: "a package-qualified call is not a reference to a function of the package",
			files: map[string]string{"x/a_test.go": header + `
func WriteFile(dir string) { os.WriteFile(dir, nil, 0o755) }
func TestA(t *testing.T) {
	t.Parallel()
	os.WriteFile("g", nil, 0o644)
}`},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sites, err := findParallelExecWrites(c.files)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, s := range sites {
				got = append(got, s.Func+":"+s.Call+":"+s.Why)
			}
			sort.Strings(got)
			want := append([]string(nil), c.want...)
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("reported\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
			}
		})
	}
}

// TestParallelExecWriteAllowlistChecks is the self-test of the ratchet.
func TestParallelExecWriteAllowlistChecks(t *testing.T) {
	site := execWriteSite{File: "x/a_test.go", Func: "writeShim", Line: 3, Call: "os.WriteFile", Perm: "0o755", Why: "called from a parallel test"}
	two := []execWriteSite{site, site}

	if got := execWriteProblems(nil, nil); len(got) != 0 {
		t.Fatalf("nothing reported and nothing allowed must pass, got %v", got)
	}
	got := execWriteProblems([]execWriteSite{site}, nil)
	if len(got) != 1 || !strings.Contains(got[0], "execfile.WriteFile") || !strings.Contains(got[0], "x/a_test.go:3") {
		t.Fatalf("an unlisted site must be reported with the fix, got %v", got)
	}
	ok := map[string]allowedExecWrite{"x/a_test.go::writeShim": {Count: 1, Reason: "a directory"}}
	if got := execWriteProblems([]execWriteSite{site}, ok); len(got) != 0 {
		t.Fatalf("a listed site must pass, got %v", got)
	}
	if got := execWriteProblems(two, ok); len(got) != 1 || !strings.Contains(got[0], "says 1") {
		t.Fatalf("a second site in a listed function must be reported, got %v", got)
	}
	stale := map[string]allowedExecWrite{"x/a_test.go::gone": {Count: 1, Reason: "a directory"}}
	if got := execWriteProblems(nil, stale); len(got) != 1 || !strings.Contains(got[0], "stale allowlist entry") {
		t.Fatalf("an entry with no site must be reported as stale, got %v", got)
	}
	noReason := map[string]allowedExecWrite{"x/a_test.go::writeShim": {Count: 1}}
	if got := execWriteProblems([]execWriteSite{site}, noReason); len(got) != 1 || !strings.Contains(got[0], "needs a reason") {
		t.Fatalf("an entry without a reason must be reported, got %v", got)
	}
}
