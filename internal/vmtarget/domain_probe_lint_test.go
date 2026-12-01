package vmtarget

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

// The class behind merge gate P2 MG3 is "an answer libvirt did not give is
// read as an answer": virsh calls that ask whether a domain exists
// (`domuuid`, `dominfo`, `list`) were made in several places, each turning a
// failed call into "not there". After the fix only two functions ask: the
// three-outcome lookupDomain, and serviceDomainPresent, which proves identity
// from two lists and is already fail-closed. This lint keeps a third one from
// appearing.

// domainProbeSubcommands are the virsh subcommands that answer "does this
// domain exist".
var domainProbeSubcommands = map[string]bool{"domuuid": true, "dominfo": true, "list": true}

// domainProbeFuncs are the functions allowed to run them, with the reason.
var domainProbeFuncs = map[string]string{
	"lookupDomain":         "the three-outcome lookup (UUID, confirmed absent, ErrDomainUnknown) every other caller goes through",
	"serviceDomainPresent": "service consumer ownership: proves the UUID and the name from two successful lists, and any failure is an error (fail-closed)",
}

// domainProbeCalls returns "file: func calls virsh <sub>" for every call of
// m.virsh / m.virshWithTimeout with one of the probe subcommands in the Go
// sources it is given (file name to source), outside the allowed functions.
func domainProbeCalls(t *testing.T, files map[string]string) []string {
	t.Helper()
	var found []string
	fset := token.NewFileSet()
	for name, src := range files {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "virsh" && sel.Sel.Name != "virshWithTimeout") {
					return true
				}
				for _, arg := range call.Args {
					lit, ok := arg.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					sub, err := strconv.Unquote(lit.Value)
					if err != nil {
						continue
					}
					// The first string argument is the subcommand.
					if domainProbeSubcommands[sub] {
						if _, allowed := domainProbeFuncs[fn.Name.Name]; !allowed {
							found = append(found, name+": "+fn.Name.Name+" runs virsh "+sub)
						}
					}
					break
				}
				return true
			})
		}
	}
	sort.Strings(found)
	return found
}

// TestDomainProbesGoThroughOneLookup (L1): in the non-test sources of this
// package, only lookupDomain and serviceDomainPresent run `virsh domuuid`,
// `dominfo` or `list`.
func TestDomainProbesGoThroughOneLookup(t *testing.T) {
	files := map[string]string{}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(".", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = string(data)
	}
	if found := domainProbeCalls(t, files); len(found) != 0 {
		t.Fatalf("virsh is asked whether a domain exists outside lookupDomain/serviceDomainPresent (a failed call must not read as \"not there\"; use lookupDomain):\n%s", strings.Join(found, "\n"))
	}
	// The allowed functions are real: a rename must not leave the lint passing
	// on an empty allowlist.
	for fn := range domainProbeFuncs {
		seen := false
		for _, src := range files {
			if strings.Contains(src, "func (m *Manager) "+fn+"(") {
				seen = true
			}
		}
		if !seen {
			t.Errorf("allowed function %s does not exist", fn)
		}
	}
}

// TestDomainProbeLintCatchesTheOldCode (L1 negative control): the lint flags
// the code this round removed, copied from a22d22b6 — the UUID read that
// turned every failure into "" (identity.go) and Up's `dominfo` check
// (vmtarget.go) — and lets the allowed functions through.
func TestDomainProbeLintCatchesTheOldCode(t *testing.T) {
	old := `package vmtarget

func (m *Manager) domainUUID(ctx context.Context, name string) string {
	res, err := m.virsh(ctx, "domuuid", name)
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	return res.Stdout
}

func (m *Manager) Up(ctx context.Context) error {
	if info, derr := m.virsh(ctx, "dominfo", "x"); derr == nil && info.ExitCode == 0 {
		return nil
	}
	_, _ = m.virshWithTimeout(ctx, 0, "list", "--all", "--name")
	return nil
}
`
	got := domainProbeCalls(t, map[string]string{"old.go": old})
	want := []string{"old.go: Up runs virsh dominfo", "old.go: Up runs virsh list", "old.go: domainUUID runs virsh domuuid"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("the lint found %q, want %q", got, want)
	}
	allowed := `package vmtarget

func (m *Manager) lookupDomain(ctx context.Context) {
	_, _ = m.virsh(ctx, "domuuid", "x")
	_, _ = m.virsh(ctx, "list", "--all", "--name")
}

func (m *Manager) serviceDomainPresent(ctx context.Context) {
	_, _ = m.virsh(ctx, "list", "--all", "--uuid")
	_, _ = m.virsh(ctx, "domuuid", "x")
}

func (m *Manager) elsewhere(ctx context.Context) {
	_, _ = m.virsh(ctx, "domstate", "x")
}
`
	if got := domainProbeCalls(t, map[string]string{"ok.go": allowed}); len(got) != 0 {
		t.Fatalf("the lint flagged allowed code: %q", got)
	}
}
