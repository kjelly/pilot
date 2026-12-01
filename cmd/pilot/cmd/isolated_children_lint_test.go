package cmd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// A child started in a session of its own (childproc.Isolate, or a Setsid
// SysProcAttr) does not get the terminal's SIGINT or SIGHUP and is not
// ended when pilot dies of a signal. childproc.Isolate says so: only a caller
// that ends the child itself on those signals may use it. Each place that
// starts such a child therefore names what ends the child when pilot is
// interrupted, and the lint fails for a place that is not listed here (a new
// caller has to decide) and for an entry that no longer exists (AGENTS.md
// §5.10; the third time one of these was found missing was
// vmremote.Client.run, which had no such guarantee).
//
// proof is text that must appear in the named file: the code that provides
// the guarantee, so an entry cannot outlive the thing it relies on.
type isolatedChildGuarantee struct {
	why   string
	proof []proofText
}

type proofText struct{ file, text string }

var isolatedChildUsers = map[string]isolatedChildGuarantee{
	"internal/childproc/childproc.go::Isolate": {
		why: "the definition: every caller below is its own decision",
	},
	"cmd/pilot/cmd/deploy.go::deployAnsibleCommand": {
		why: "isolates only under withIsolatedChildren, which only golangSignalContext sets: the context ends on SIGINT, SIGTERM and SIGHUP (the Go engine preview)",
		proof: []proofText{
			{"cmd/pilot/cmd/reconcile_golang.go", "signal.NotifyContext(withIsolatedChildren("},
		},
	},
	"internal/sshdial/sshdial.go::Dialer.start": {
		why: "the callers' signal-aware context (the Go engine preview) or the lock's stdin-EOF liveness; Dialer.Close kills every registered ssh",
		proof: []proofText{
			{"cmd/pilot/cmd/reconcile_golang.go", "signal.NotifyContext("},
			{"internal/sshdial/lock.go", "stdin"},
		},
	},
	"internal/inventory/roster_vault.go::ViewVaultFileAmbient": {
		why: "called only from the Go engine preview, whose context is signal-aware",
		proof: []proofText{
			{"cmd/pilot/cmd/reconcile_golang.go", "ViewVaultFileAmbient("},
		},
	},
	"internal/vmremote/client.go::Client.run": {
		why: "the in-flight interrupt guard (vmremote.HandleInterrupts, called for every remote backend): kills the ssh groups, then ends pilot with the same signal",
		proof: []proofText{
			{"cmd/pilot/cmd/vm_target_remote.go", "vmremote.HandleInterrupts("},
			{"internal/vmremote/interrupt.go", "childproc.KillGroup(in.cmd)"},
		},
	},
	"internal/mcpclient/sys_unix.go::isolate": {
		why: "only pilot-mcp starts these children, and its context ends on SIGINT and SIGTERM",
		proof: []proofText{
			{"cmd/pilot-mcp/main.go", "signal.NotifyContext("},
		},
	},
}

// isolatedChildSites returns "path::function" for every non-test Go file in
// sources (path -> text) that calls childproc.Isolate or sets Setsid in a
// SysProcAttr.
func isolatedChildSites(t *testing.T, sources map[string]string) []string {
	t.Helper()
	var sites []string
	fset := token.NewFileSet()
	for path, src := range sources {
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				typ := fd.Recv.List[0].Type
				if star, ok := typ.(*ast.StarExpr); ok {
					typ = star.X
				}
				if id, ok := typ.(*ast.Ident); ok {
					name = id.Name + "." + name
				}
			}
			found := false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Isolate" {
						if id, ok := sel.X.(*ast.Ident); ok && id.Name == "childproc" {
							found = true
						}
					}
				case *ast.KeyValueExpr:
					if id, ok := x.Key.(*ast.Ident); ok && id.Name == "Setsid" {
						found = true
					}
				}
				return true
			})
			if found {
				sites = append(sites, path+"::"+name)
			}
		}
	}
	sort.Strings(sites)
	return sites
}

// isolatedChildProblems compares the sites found with the table.
func isolatedChildProblems(sites []string, table map[string]isolatedChildGuarantee) []string {
	var problems []string
	seen := map[string]bool{}
	for _, s := range sites {
		seen[s] = true
		if _, ok := table[s]; !ok {
			problems = append(problems, s+": starts a child in a session of its own, but no guarantee is listed for it: say what ends the child when pilot is interrupted (isolatedChildUsers)")
		}
	}
	for s := range table {
		if !seen[s] {
			problems = append(problems, s+": listed in isolatedChildUsers but no longer starts an isolated child: remove the entry")
		}
	}
	sort.Strings(problems)
	return problems
}

func repoGoSources(t *testing.T) map[string]string {
	t.Helper()
	root := repoRootForPTYTest(t)
	sources := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			// Scratch copies (.pr-ready, tmp, .verification) are not the
			// product; a nested module is not part of this one.
			if rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "tmp" || d.Name() == "vendor" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sources[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sources
}

// TestRegression_IsolatedChildrenEndWhenPilotIsInterrupted: every place that
// starts a child in a session of its own has a listed way to end it on a
// signal, and each listed way is still there.
func TestRegression_IsolatedChildrenEndWhenPilotIsInterrupted(t *testing.T) {
	sources := repoGoSources(t)
	sites := isolatedChildSites(t, sources)
	if problems := isolatedChildProblems(sites, isolatedChildUsers); len(problems) != 0 {
		t.Fatalf("isolated children without a survival guarantee:\n%s", strings.Join(problems, "\n"))
	}
	for site, g := range isolatedChildUsers {
		if g.why == "" {
			t.Errorf("%s: the guarantee has no description", site)
		}
		for _, p := range g.proof {
			src, ok := sources[p.file]
			if !ok {
				t.Errorf("%s: the proof file %s does not exist", site, p.file)
			} else if !strings.Contains(src, p.text) {
				t.Errorf("%s: %s no longer contains %q, which is what ends the child on a signal", site, p.file, p.text)
			}
		}
	}

	// The lint must fail for what it is for.
	t.Run("a new isolated child", func(t *testing.T) {
		mutated := map[string]string{}
		for k, v := range sources {
			mutated[k] = v
		}
		mutated["cmd/pilot/cmd/newthing.go"] = "package cmd\nimport (\"os/exec\"\n\"github.com/kjelly/pilot/internal/childproc\")\nfunc startIt(c *exec.Cmd) { childproc.Isolate(c) }\n"
		mutated["internal/other/other.go"] = "package other\nimport (\"os/exec\"\n\"syscall\")\nfunc startThat(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }\n"
		problems := strings.Join(isolatedChildProblems(isolatedChildSites(t, mutated), isolatedChildUsers), "\n")
		for _, want := range []string{"cmd/pilot/cmd/newthing.go::startIt: starts a child", "internal/other/other.go::startThat: starts a child"} {
			if !strings.Contains(problems, want) {
				t.Errorf("not reported: %s\n%s", want, problems)
			}
		}
	})
	t.Run("an entry that went away", func(t *testing.T) {
		mutated := map[string]string{}
		for k, v := range sources {
			mutated[k] = v
		}
		mutated["internal/vmremote/client.go"] = strings.Replace(mutated["internal/vmremote/client.go"], "childproc.Isolate(cmd)", "", 1)
		problems := strings.Join(isolatedChildProblems(isolatedChildSites(t, mutated), isolatedChildUsers), "\n")
		if !strings.Contains(problems, "internal/vmremote/client.go::Client.run: listed in isolatedChildUsers but no longer starts an isolated child") {
			t.Errorf("a stale entry is not reported:\n%s", problems)
		}
	})
}
