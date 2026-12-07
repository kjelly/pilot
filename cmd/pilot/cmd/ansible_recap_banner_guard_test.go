package cmd

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Issue #455 (class masked-output-read-as-value; AGENTS.md section 5.10): a reader of the PLAY RECAP
// that decides on "the banner is not there" must first ask whether the banner itself was masked.
// ansible-core 2.22 replaces every substring of what it displays that equals a vault value, so a
// vault value `PLAY` prints the banner as `<placeholder> RECAP ***` and the literal anchor is gone:
// the readers that searched for it were fixed one by one (the value, the key, now the banner), and
// each time the next reader took the absence for an answer. The choke point is
// ansible.RecapMasked (LocateRecap asks it); this guard requires every function that spells the
// banner, in the Go code of the module outside internal/ansible, to call one of them, or to be listed
// in recapBannerNotAReader with the reason it does not read a recap. Where it looks: the tracked
// non-test Go files (git ls-files, not a directory walk: an untracked scratch copy of the module
// must not be scanned), every string literal that holds the words, in a function or in a
// package-level declaration (a pattern a function then uses). What it does not see: a reader whose
// anchor is built at run time, or that matches the recap by its host lines alone (recapRE of
// internal/accessgrants reads `host : ok=` rows and is classified in the displayed-output guard).

const recapBannerWords = "PLAY RECAP"

// recapBannerNotAReader lists what spells the banner and reads nothing from a recap: the message
// of an error, help text, a record's column title. Each entry is "<path>::<function>" and has the
// reason; an entry whose function is gone, no longer spells the banner or now calls the choke point
// is reported, so the list cannot go stale.
var recapBannerNotAReader = map[string]string{
	"cmd/pilot/cmd/vm_target.go::vtTestCmd":                                       "help text of `vm-target test`: it says that L6 checks changed=0; nothing is read",
	"cmd/pilot/cmd/vm_target_topology.go::vtTopologyTestCmd":                      "help text of `vm-target topology test`: it says that the evidence record holds every step's recap; nothing is read",
	"cmd/pilot/cmd/vm_target.go::errNoPlayRecap":                                  "the text of the error idempotencyChangedCount returns when there is no recap; the decision is made there, after LocateRecap",
	"cmd/pilot/cmd/deploy_dependency_plan.go::checkAppliedHosts":                  "the text of its refusals; the recap is read by playRecapHosts, which asks ansible.RecapMasked before it answers \"no recap\" (TestCheckAppliedHostsRefusesAMaskedBanner)",
	"internal/evidence/record.go::(*Record).Markdown":                             "writes the column title of the evidence record's table from the counts ParseRecap already read (a masked recap never gets here)",
	"cmd/pilot/cmd/hotfix_wazuh_manager_upgrade.go::runHotfixWazuhManagerUpgrade": "the text of the idempotency step's refusals; the recap is read by hotfixManagerRunPlaybook (playRecapHosts, RecapMasked) and hotfixManagerRecapChanged (LocateRecap), which ask the choke point (TestHotfixMgrUpRunPlaybookRefusesAMaskedRecap, TestHotfixManagerRecapChangedRefusesAMaskedRecap)",
	"internal/repair/reapply_plan.go::runPreview":                                 "the text of the unsupported-preview reason; the decision is made by previewSkippedCount and hasRecapLine, which ask the choke point",
}

// recapChokePoint is every call that counts as asking whether the recap is masked.
var recapChokePoint = map[string]bool{"RecapMasked": true, "LocateRecap": true}

func trackedGoFiles(t *testing.T) map[string]string {
	t.Helper()
	root := moduleRoot(t)
	cmd := exec.Command("git", "ls-files", "-z", "--", "*.go")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	files := map[string]string{}
	for _, rel := range strings.Split(string(out), "\x00") {
		if rel == "" || strings.HasSuffix(rel, "_test.go") || strings.HasPrefix(rel, "internal/ansible/") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			if os.IsNotExist(err) {
				continue // tracked and deleted in the working tree
			}
			t.Fatal(err)
		}
		files[filepath.ToSlash(rel)] = string(data)
	}
	return files
}

// recapBannerProblems reports every function (or package-level declaration) of sources that spells
// the banner and does not call the choke point, and every allowlist entry that is stale.
func recapBannerProblems(t *testing.T, sources map[string]string, allow map[string]string) []string {
	t.Helper()
	fset := token.NewFileSet()
	spells := map[string]bool{}
	asks := map[string]bool{}
	paths := make([]string, 0, len(sources))
	for p := range sources {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		file, err := parser.ParseFile(fset, p, sources[p], 0)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for _, decl := range file.Decls {
			key := p + "::"
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				key = funcKey(p, d)
			case *ast.GenDecl:
				names := []string{}
				for _, spec := range d.Specs {
					if vs, ok := spec.(*ast.ValueSpec); ok {
						for _, n := range vs.Names {
							names = append(names, n.Name)
						}
					}
				}
				key += strings.Join(names, ",")
			default:
				continue
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						if v, err := strconv.Unquote(x.Value); err == nil && strings.Contains(v, recapBannerWords) {
							spells[key] = true
						}
					}
				case *ast.CallExpr:
					switch f := x.Fun.(type) {
					case *ast.SelectorExpr:
						if recapChokePoint[f.Sel.Name] {
							asks[key] = true
						}
					case *ast.Ident:
						if recapChokePoint[f.Name] {
							asks[key] = true
						}
					}
				}
				return true
			})
		}
	}
	var problems []string
	keys := make([]string, 0, len(spells))
	for k := range spells {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		_, listed := allow[key]
		switch {
		case asks[key] && listed:
			problems = append(problems, fmt.Sprintf("%s is in recapBannerNotAReader and also asks the choke point: remove the entry", key))
		case !asks[key] && !listed:
			problems = append(problems, fmt.Sprintf("%s spells the PLAY RECAP banner and does not call ansible.RecapMasked or ansible.LocateRecap: a vault value that is a word of the banner (`PLAY`) prints it as `<placeholder> RECAP ***`, so the anchor it searches for is not in the output, and \"no banner\" is not an answer. Locate the recap with ansible.LocateRecap, or ask ansible.RecapMasked before the banner is looked for (issue #455); or, if it reads nothing from a recap, list it in recapBannerNotAReader with the reason", key))
		}
	}
	listedKeys := make([]string, 0, len(allow))
	for k := range allow {
		listedKeys = append(listedKeys, k)
	}
	sort.Strings(listedKeys)
	for _, key := range listedKeys {
		if !spells[key] {
			problems = append(problems, fmt.Sprintf("the recapBannerNotAReader entry %s is stale: the function is gone or no longer spells the PLAY RECAP banner; remove it", key))
		}
		if strings.TrimSpace(allow[key]) == "" {
			problems = append(problems, fmt.Sprintf("the recapBannerNotAReader entry %s has no reason", key))
		}
	}
	return problems
}

func TestRegression_RecapBannerIsLocatedOnlyByTheChokePoint(t *testing.T) {
	sources := trackedGoFiles(t)
	if len(sources) < 200 {
		t.Fatalf("the scan found %d tracked Go files: it is not finding them", len(sources))
	}
	for _, rel := range []string{"internal/repair/reapply_preview_ansible.go", "cmd/pilot/cmd/deploy_dependency_plan.go", "internal/evidence/recap.go"} {
		if _, ok := sources[rel]; !ok {
			t.Fatalf("%s is not among the scanned files", rel)
		}
	}
	for _, p := range recapBannerProblems(t, sources, recapBannerNotAReader) {
		t.Error(p)
	}
}

// The guard has to fire on what it exists for (AGENTS.md section 5.12), next to what must pass.
func TestRecapBannerGuardFiresOnWhatItMustCatch(t *testing.T) {
	const f = "pkg/file.go::"
	scan := func(src string, allow map[string]string) []string {
		t.Helper()
		return recapBannerProblems(t, map[string]string{"pkg/file.go": "package pkg\n" + src}, allow)
	}
	mustMention := func(got []string, want string) {
		t.Helper()
		for _, p := range got {
			if strings.Contains(p, want) {
				return
			}
		}
		t.Fatalf("no problem mentions %q: %q", want, got)
	}
	t.Run("a bare Index of the banner", func(t *testing.T) {
		mustMention(scan("func read(s string) int { return strings.Index(s, \"PLAY RECAP\") }\n", nil), f+"read spells the PLAY RECAP banner")
	})
	t.Run("a method", func(t *testing.T) {
		mustMention(scan("func (r *R) read(s string) bool { return strings.Contains(s, \"PLAY RECAP\") }\n", nil), f+"(*R).read")
	})
	t.Run("a package-level pattern", func(t *testing.T) {
		mustMention(scan("var recapRe = regexp.MustCompile(`PLAY RECAP`)\n", nil), f+"recapRe")
	})
	t.Run("a function that asks the choke point passes", func(t *testing.T) {
		for _, call := range []string{"ansible.RecapMasked(s)", "ansible.LocateRecap(s)"} {
			src := "func read(s string) int {\n\t_ = " + call + "\n\treturn strings.Index(s, \"PLAY RECAP\")\n}\n"
			if got := scan(src, nil); len(got) != 0 {
				t.Errorf("%s: reported %q", call, got)
			}
		}
	})
	t.Run("a comment that names the banner is not a spelling", func(t *testing.T) {
		if got := scan("// reads the PLAY RECAP\nfunc read(s string) int { return len(s) } // PLAY RECAP\n", nil); len(got) != 0 {
			t.Errorf("reported %q", got)
		}
	})
	t.Run("a listed function passes, a stale or a reasonless entry does not", func(t *testing.T) {
		src := "func help() string { return \"checks the PLAY RECAP\" }\n"
		if got := scan(src, map[string]string{f + "help": "help text"}); len(got) != 0 {
			t.Errorf("a listed function was reported: %q", got)
		}
		mustMention(scan("func help() string { return \"x\" }\n", map[string]string{f + "help": "help text"}), "is stale")
		mustMention(scan(src, map[string]string{f + "help": " "}), "has no reason")
		withCheck := "func help(s string) string { _ = ansible.RecapMasked(s); return \"the PLAY RECAP\" }\n"
		mustMention(scan(withCheck, map[string]string{f + "help": "help text"}), "also asks the choke point")
	})
}
