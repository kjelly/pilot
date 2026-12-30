package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// platforms is what the program is built for. `make pilot-approve-cross`
// builds all of them.
var platforms = []string{"linux", "darwin", "windows"}

// The approver's program carries no deploy engine, no inventory or secret
// reading code and no network client or server (kjelly/pilot#706). The net
// package itself is linked: golang.org/x/crypto/ssh, which approvalsig signs
// with, imports it. TestSourceOpensOnlyTheAgentSocket covers its use here.
func TestDependenciesStayMinimal(t *testing.T) {
	const module = "github.com/kjelly/pilot/"
	allowed := []string{
		module + "cmd/pilot-approve", module + "internal/approvalsig",
		"github.com/spf13/cobra", "github.com/spf13/pflag", "github.com/inconshreveable/mousetrap", "golang.org/x/term",
	}
	forbiddenStd := []string{"net/http", "net/rpc", "net/smtp", "net/textproto", "net/mail", "crypto/tls", "log/syslog", "os/exec", "plugin"}
	for _, goos := range platforms {
		t.Run(goos, func(t *testing.T) {
			cmd := exec.Command("go", "list", "-deps", "-f", "{{if .Standard}}std {{end}}{{.ImportPath}}", ".")
			cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list -deps: %v", err)
			}
			deps := strings.Split(strings.TrimSpace(string(out)), "\n")
			if !slices.Contains(deps, module+"internal/approvalsig") || !slices.Contains(deps, "std net") {
				t.Fatalf("go list -deps did not list what must be there; the check saw nothing: %v", deps)
			}
			for _, dep := range deps {
				if std, ok := strings.CutPrefix(dep, "std "); ok {
					if slices.Contains(forbiddenStd, std) {
						t.Errorf("depends on %s", std)
					}
					continue
				}
				if !slices.Contains(allowed, dep) && !strings.HasPrefix(dep, "golang.org/x/crypto/") && !strings.HasPrefix(dep, "golang.org/x/sys/") {
					t.Errorf("depends on %s", dep)
				}
			}
		})
	}
}

// sourceProblems reports uses of net, of the ssh package's connections and of
// functions that read files. The two connections of the program are a dial of
// the "unix" network and the Windows pipe.
func sourceProblems(f *ast.File) []string {
	var problems []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, isCall := n.(*ast.CallExpr)
		if isCall {
			if name := selector(call.Fun); name == "net.DialTimeout" && len(call.Args) > 0 {
				if lit, ok := call.Args[0].(*ast.BasicLit); !ok || lit.Value != `"unix"` {
					problems = append(problems, "net.DialTimeout of something other than a constant \"unix\"")
				}
			}
		}
		switch name := selector(n); {
		case strings.HasPrefix(name, "net.") && name != "net.DialTimeout",
			slices.Contains([]string{"ssh.Dial", "ssh.NewClient", "ssh.NewClientConn", "ssh.NewServerConn"}, name),
			strings.HasPrefix(name, "ssh.ParsePrivateKey"), strings.HasPrefix(name, "ssh.ParseRawPrivateKey"),
			slices.Contains([]string{"os.Open", "os.ReadFile", "os.ReadDir", "os.OpenRoot", "os.DirFS"}, name):
			problems = append(problems, name)
		}
		return true
	})
	return problems
}

func selector(n ast.Node) string {
	if s, ok := n.(*ast.SelectorExpr); ok {
		if x, ok := s.X.(*ast.Ident); ok {
			return x.Name + "." + s.Sel.Name
		}
	}
	return ""
}

func TestSourceOpensOnlyTheAgentSocket(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, p := range sourceProblems(f) {
			t.Errorf("%s: %s", name, p)
		}
	}
	if checked < 5 {
		t.Fatalf("checked %d files", checked)
	}
}

func TestSourceCheckFires(t *testing.T) {
	for src, want := range map[string]int{
		`net.DialTimeout("unix", s, 0)`: 0, `os.Getenv("X")`: 0,
		`net.DialTimeout("tcp", s, 0)`: 1, `net.DialTimeout(n, s, 0)`: 1, `net.Dial("unix", s)`: 1, `net.Listen("tcp", s)`: 1,
		`ssh.Dial("tcp", s, nil)`: 1, `os.ReadFile(s)`: 1, `ssh.ParsePrivateKey(b)`: 1,
	} {
		f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nfunc f() { "+src+" }", 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := sourceProblems(f); len(got) != want {
			t.Errorf("%s: %v", src, got)
		}
	}
}
