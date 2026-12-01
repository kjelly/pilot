package cmd

// TestSpecTagMappingRegistryIsOneFilePerSpec keeps the registry layout of
// tag_coverage_test.go (kjelly/pilot#348, class registry-hotspot): one
// tag_coverage_spec_<spec>_test.go per mapping and one
// tag_coverage_exempt_<spec>_test.go per exempt spec, registered from init().
//
// Why a guard: nine merged PRs edited the one file that held both tables and
// four of them overlapped, so every new spec added a conflict. The split only
// stays split if nothing grows the central file again, and if a per-spec file
// cannot drift from the spec it names. The layout rules, each shown to fire by
// TestTagRegistryProblemsFireOnABrokenLayout:
//
//   - a registration lives in the file named after its spec;
//   - a file registers exactly one spec, and a spec is registered once;
//   - a tag_coverage_spec_*/exempt_* file on disk registers something;
//   - tag_coverage_test.go holds no entry: no specTagMapping literal, no
//     element in either table, no register call;
//   - nothing bypasses the register functions (specTagMap and
//     tagCheckExemptSpecs hold exactly what was registered).
//
// Deleting a per-spec file needs no rule of its own: the spec is then neither
// in specTagMap nor in tagCheckExemptSpecs and TestSpecPlaybookTagAlignment
// fails with "neither in specTagMap nor tagCheckExemptSpecs".

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const (
	specTagFilePrefix   = "tag_coverage_spec_"
	tagExemptFilePrefix = "tag_coverage_exempt_"
)

// registryFileName is the file a spec's registration must live in.
func registryFileName(prefix, specName string) string {
	return prefix + strings.ReplaceAll(strings.TrimSuffix(specName, ".md"), "-", "_") + "_test.go"
}

// registryKindProblems checks one table's registrations against the files on disk.
func registryKindProblems(kind, prefix string, registrations []tagRegistration, onDisk []string) []string {
	var problems []string
	perFile := map[string][]string{}
	perSpec := map[string][]string{}
	for _, r := range registrations {
		perFile[r.file] = append(perFile[r.file], r.spec)
		perSpec[r.spec] = append(perSpec[r.spec], r.file)
		if want := registryFileName(prefix, r.spec); r.file != want {
			problems = append(problems, kind+" "+r.spec+" is registered from "+r.file+"; it belongs in "+want)
		}
	}
	for file, specs := range perFile {
		if len(specs) > 1 {
			problems = append(problems, file+" registers "+strings.Join(specs, ", ")+": one "+kind+" per file")
		}
	}
	for specName, files := range perSpec {
		if len(files) > 1 {
			problems = append(problems, kind+" "+specName+" is registered more than once (from "+strings.Join(files, ", ")+")")
		}
	}
	for _, file := range onDisk {
		if _, ok := perFile[file]; !ok {
			problems = append(problems, file+" is named like a "+kind+" file but registers nothing")
		}
	}
	sort.Strings(problems)
	return problems
}

// centralRegistryResidue lists what tag_coverage_test.go holds that belongs in a per-spec file.
func centralRegistryResidue(file *ast.File) []string {
	var residue []string
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			if id, ok := node.Type.(*ast.Ident); ok && id.Name == "specTagMapping" {
				residue = append(residue, "a specTagMapping literal")
			}
		case *ast.ValueSpec:
			for i, name := range node.Names {
				if name.Name != "specTagMap" && name.Name != "tagCheckExemptSpecs" {
					continue
				}
				if i < len(node.Values) {
					if lit, ok := node.Values[i].(*ast.CompositeLit); ok && len(lit.Elts) > 0 {
						residue = append(residue, name.Name+" is declared with "+strconv.Itoa(len(lit.Elts))+" elements")
					}
				}
			}
		case *ast.CallExpr:
			if id, ok := node.Fun.(*ast.Ident); ok && (id.Name == "registerSpecTag" || id.Name == "registerTagExemptSpec") {
				residue = append(residue, "a call of "+id.Name)
			}
		}
		return true
	})
	return residue
}

// tagRegistryProblems is the whole check, as a function of what it observes.
func tagRegistryProblems(mapRegs, exemptRegs []tagRegistration, mapOnDisk, exemptOnDisk []string, residue []string,
	mapEntries, exemptEntries int) []string {
	problems := registryKindProblems("mapping", specTagFilePrefix, mapRegs, mapOnDisk)
	problems = append(problems, registryKindProblems("exempt spec", tagExemptFilePrefix, exemptRegs, exemptOnDisk)...)
	for _, r := range residue {
		problems = append(problems, "tag_coverage_test.go holds "+r+": register it from its own file")
	}
	if mapEntries != len(mapRegs) {
		problems = append(problems, "specTagMap holds "+strconv.Itoa(mapEntries)+" entries but "+strconv.Itoa(len(mapRegs))+" went through registerSpecTag")
	}
	if exemptEntries != len(exemptRegs) {
		problems = append(problems, "tagCheckExemptSpecs holds "+strconv.Itoa(exemptEntries)+" entries but "+strconv.Itoa(len(exemptRegs))+" went through registerTagExemptSpec")
	}
	return problems
}

func globBase(t *testing.T, pattern string) []string {
	t.Helper()
	paths, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(paths))
	for i, p := range paths {
		names[i] = filepath.Base(p)
	}
	return names
}

func TestSpecTagMappingRegistryIsOneFilePerSpec(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "tag_coverage_test.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(specTagRegistrations) < 40 || len(tagExemptRegistrations) < 5 {
		t.Fatalf("only %d mappings and %d exempt specs are registered: the per-spec files are not being compiled in",
			len(specTagRegistrations), len(tagExemptRegistrations))
	}
	problems := tagRegistryProblems(specTagRegistrations, tagExemptRegistrations,
		globBase(t, specTagFilePrefix+"*_test.go"), globBase(t, tagExemptFilePrefix+"*_test.go"),
		centralRegistryResidue(file), len(specTagMap), len(tagCheckExemptSpecs))
	for _, p := range problems {
		t.Error(p)
	}
}

// TestTagRegistryProblemsFireOnABrokenLayout: the rules above are not vacuous. Each
// case breaks exactly one of them (the first case is the healthy layout).
func TestTagRegistryProblemsFireOnABrokenLayout(t *testing.T) {
	good := []tagRegistration{{"tag_coverage_spec_a_b_test.go", "a-b.md"}, {"tag_coverage_spec_c_test.go", "c.md"}}
	goodDisk := []string{"tag_coverage_spec_a_b_test.go", "tag_coverage_spec_c_test.go"}
	cases := []struct {
		name    string
		regs    []tagRegistration
		disk    []string
		residue []string
		entries int
		want    string // a substring of a reported problem; "" = none
	}{
		{"a healthy layout", good, goodDisk, nil, 2, ""},
		{"a registration in a file that is not named after the spec",
			[]tagRegistration{{"tag_coverage_spec_other_test.go", "a-b.md"}}, []string{"tag_coverage_spec_other_test.go"}, nil, 1,
			"a-b.md is registered from tag_coverage_spec_other_test.go; it belongs in tag_coverage_spec_a_b_test.go"},
		{"two specs in one file",
			[]tagRegistration{{"tag_coverage_spec_a_b_test.go", "a-b.md"}, {"tag_coverage_spec_a_b_test.go", "c.md"}}, goodDisk[:1], nil, 2,
			"registers a-b.md, c.md: one mapping per file"},
		{"the same spec in two files",
			[]tagRegistration{{"tag_coverage_spec_a_b_test.go", "a-b.md"}, {"tag_coverage_spec_a_b_copy_test.go", "a-b.md"}},
			[]string{"tag_coverage_spec_a_b_test.go", "tag_coverage_spec_a_b_copy_test.go"}, nil, 2,
			"mapping a-b.md is registered more than once"},
		{"a file on disk that registers nothing", good, append([]string{"tag_coverage_spec_d_test.go"}, goodDisk...), nil, 2,
			"tag_coverage_spec_d_test.go is named like a mapping file but registers nothing"},
		{"an entry left in the central file", good, goodDisk, []string{"a specTagMapping literal"}, 2,
			"tag_coverage_test.go holds a specTagMapping literal"},
		{"an entry appended without the register function", good, goodDisk, nil, 3,
			"specTagMap holds 3 entries but 2 went through registerSpecTag"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := tagRegistryProblems(c.regs, nil, c.disk, nil, c.residue, c.entries, 0)
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("a healthy layout was reported: %v", got)
				}
				return
			}
			for _, p := range got {
				if strings.Contains(p, c.want) {
					return
				}
			}
			t.Fatalf("expected a problem containing %q, got %v", c.want, got)
		})
	}
}

// TestCentralRegistryResidueFindsWhatBelongsElsewhere runs the AST check on
// real Go source: the three ways an entry can be left in the central file
// are found, and the healthy shape (empty declarations, the helpers) is not.
func TestCentralRegistryResidueFindsWhatBelongsElsewhere(t *testing.T) {
	parse := func(src string) *ast.File {
		f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package cmd\n"+src, 0)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	healthy := "var specTagMap []specTagMapping\nvar tagCheckExemptSpecs = map[string]string{}\n" +
		"func registerSpecTag(m specTagMapping) { specTagMap = append(specTagMap, m) }\n"
	if got := centralRegistryResidue(parse(healthy)); len(got) != 0 {
		t.Fatalf("the healthy shape was reported: %v", got)
	}
	for name, src := range map[string]string{
		"an element in specTagMap": "var specTagMap = []specTagMapping{{spec: \"a.md\"}}\n",
		"a filled exempt table":    "var tagCheckExemptSpecs = map[string]string{\"a.md\": \"why\"}\n",
		"a literal in a function":  "func f() { _ = specTagMapping{} }\n",
		"a register call":          "func init() { registerTagExemptSpec(\"a.md\", \"why\") }\n",
	} {
		if got := centralRegistryResidue(parse(src)); len(got) == 0 {
			t.Errorf("%s was not found in %q", name, src)
		}
	}
}
