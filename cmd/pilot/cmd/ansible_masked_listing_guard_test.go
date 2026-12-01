package cmd

import (
	"fmt"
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

// The recurrence guard of issue #456 (class masked-output-read-as-value; AGENTS.md section 5.10).
//
// ansible-core 2.22 and later print a placeholder for every vault-decrypted value in what
// `ansible-inventory --list` prints, in whole or in part, in keys as well as values. A command that
// reads a value, a host name or a variable name out of such a listing and acts on it (a password it
// sends, an address it connects to, a host it locks) acts on the placeholder. Issues #322, #397 and
// #398 will read more values out of the run's listing, so the next reader is a matter of time. This
// guard sees four things in the Go code of cmd/ and internal/ and refuses an unclassified one:
//
//  1. every place that starts `ansible-inventory` (a string literal "ansible-inventory", and the
//     evidence controller's containerized alias): it must be in ansibleInventoryStarts with a class
//     and a reason, and a `checked` one must call the identifiers that make its reads safe;
//  2. every function of cmd/pilot/cmd that reads a host's variables straight off a listing (a
//     `.HostVars` or `.Hostvars` field): it must be in rawHostVarsReaders with a class and a reason,
//     and the functions that decide a credential, a connection or a lock target
//     (mustReadHostVarsThroughTheAccessor) must call hostVarsOf instead and read no field;
//  3. the two places that decide from variable NAMES (hostVarsOf for a host entry,
//     targetGroupFromExtraVars for the extra vars) must both ask maskedVariableName, the one
//     predicate (mustAskTheMaskedNamePredicate);
//  4. every function that reads the STRUCTURE of a listing itself, with a `json:"_meta"` or
//     `json:"hostvars"` tag, a ["_meta"] or ["hostvars"] index or a comparison with "_meta"
//     (inventoryStructureReaders): the one parser (parseDeployInventorySnapshot) must ask
//     listingStructureError, so that a container Ansible masked is not read as an empty one, and a
//     reader that decodes `_meta` on its own, as loadEffectiveTargetGroup did, is unclassified.
//
// What it does not see: a reader that decodes the listing's JSON itself into another type and never
// names `HostVars`; a tool started through a name built at run time; `ansible --list-hosts` (not
// masked); `ansible-config`, `ansible-vault view` and `decrypt --output -` (not masked); and
// whether a reader's own use of a value is right, which is the reader's test (the classified
// separate-defect readers below are not changed by this fix and are tracked in #455). A new
// consumer of a snapshot's HostVars through a helper that is not in the tables is caught only where
// the helper reads the field.

type listingClass string

const (
	// listingChecked: decides a credential, a connection or a target; its reads are guarded.
	listingChecked listingClass = "checked"
	// listingStructural: reads which hosts and groups exist or a value no decision rests on.
	listingStructural listingClass = "structural"
	// listingSeparate: reads a value Ansible 2.22 masks and acts on it; not changed by #456 and
	// tracked as a separate defect (#455 to-do 3, the decision whether 2.22 is supported at all).
	listingSeparate listingClass = "separate-defect"
	// listingBuilder: builds the snapshot from the listing, or reads it for a decision as the one
	// accessor.
	listingBuilder listingClass = "builder"
	// listingOther: a field that is called HostVars and is not a listing's.
	listingOther listingClass = "other-type"
)

type listingSite struct {
	class  listingClass
	reason string
	// calls are identifiers the function must call: the checks that make a `checked` site safe.
	calls []string
}

// ansibleInventoryStarts is every function that starts ansible-inventory. Keys are
// "<path from the module root>::<function>".
var ansibleInventoryStarts = map[string]listingSite{
	"cmd/pilot/cmd/deploy.go::loadDeployInventorySnapshotWithArgs": {class: listingChecked,
		reason: "the one loader of a snapshot (the preflight, the lock and the run's variables all come through it): a listing that does not parse is read by parseDeployInventorySnapshot, whose failures name the masking (listingParseError)",
		calls:  []string{"parseDeployInventorySnapshot"}},
	"cmd/pilot/cmd/identity_lock_effective.go::loadEffectiveTargetGroup": {class: listingChecked,
		reason: "the extra-vars-only listing that decides which group the playbook runs on: it is read by the one parser (parseDeployInventorySnapshot: a document that does not parse names the masking, and a masked structure is refused), and a target_group value or a variable name that holds the placeholder is refused (targetGroupFromExtraVars, which asks maskedVariableName)",
		calls:  []string{"parseDeployInventorySnapshot", "targetGroupFromExtraVars"}},
	"cmd/pilot/cmd/deploy.go::resolveInventoryVariables": {class: listingSeparate,
		reason: "the deploy preflight reads contract input values and host variables from the listing under the run's -e and vault, and checks a masked value as if it were the input. It is more than display: completeDependencyBindingVars (deploy_dependency_plan.go, reached from deploy.go through this function) picks the dependency provider host's ansible_host out of the listing and passes it as `-e <binding input>=<address>` to the apply playbook, so a masked address goes into a playbook run, and it falls back to the inventory NAME when that host's hostvars key is masked, so a wrong address does too. NOT fixed here: Issue #456 scopes itself to the Go engine's password and the identity lock, and whether ansible-core 2.22 is supported at all is a person's decision (#455 to-do 3)"},
	"cmd/pilot/cmd/network_check.go::resolveNetworkCheckInventory": {class: listingSeparate,
		reason: "`pilot network-check` plans probes from the addresses and groups of a listing made without the run's -e; a masked address makes a probe fail, never a write (#455)"},
	"internal/tools/per_host_verify.go::(*VerifySpecTool).runAnsibleInventoryHost": {class: listingSeparate,
		reason: "verify reads a host's pilot_inputs strings from `--host` and runs probes with them; a masked input is a wrong probe value, not a credential sent anywhere (#455: verify's own parsing of masked output)"},
	"internal/evidence/controller.go::(*Controller).PrepareInventory": {class: listingStructural,
		reason: "runs in the pinned controller container (its own ansible-core) and reads which groups each host belongs to, for the evidence record; no value of the listing is used"},
}

// rawHostVarsReaders is every function of cmd/pilot/cmd that reads a host's variables off a listing
// with a `.HostVars` or `.Hostvars` field, other than the ones that must use hostVarsOf.
var rawHostVarsReaders = map[string]listingSite{
	"cmd/pilot/cmd/deploy.go::parseDeployInventorySnapshot": {class: listingBuilder,
		reason: "builds the snapshot; its parse failures name the masking (listingParseError) and a listing whose structure Ansible masked is refused (listingStructureError)", calls: []string{"listingParseError", "listingStructureError"}},
	"cmd/pilot/cmd/ansible_masked_listing.go::(deployInventorySnapshot).hostVarsOf": {class: listingBuilder,
		reason: "the accessor itself: the one place a snapshot's host entry is read for a decision, refusing a host whose entry Ansible masked"},
	"cmd/pilot/cmd/deploy.go::resolveInventoryVariables": {class: listingSeparate, reason: "see ansibleInventoryStarts (#455)"},
	"cmd/pilot/cmd/deploy.go::parseGroupHostFromInventoryList": {class: listingSeparate,
		reason: "the deploy wizard reads the ansible_host of a group's first host to offer as a default the operator confirms; a masked address is a bad default, not a write (#455)"},
	"cmd/pilot/cmd/deploy.go::fqdnForGroupHost": {class: listingSeparate,
		reason: "the deploy wizard reads freeipa_domain to offer a default the operator confirms (#455)"},
	"cmd/pilot/cmd/deploy_completeness.go::validateDeploymentCompletenessSnapshot": {class: listingStructural,
		reason: "checks that the keys a role needs are present in the host's entry; a masked value is present"},
	"cmd/pilot/cmd/deploy_completeness.go::ensureFreeIPARostersCurrentSnapshot": {class: listingStructural,
		reason: "checks the roster schema of the hosts' roster files; the file path is read, not a credential"},
	"cmd/pilot/cmd/deploy_roster_references.go::precheckRosterReferences": {class: listingSeparate,
		reason: "the deploy preflight judges which roster references the run would render from the run's variables; under 2.22 it judges against masked values (#455 to-do 3)"},
	"cmd/pilot/cmd/gateway_scope.go::resolveGatewayScopeHosts": {class: listingSeparate,
		reason: "pilot gateway-scope maps inventory aliases to ipa_client_fqdn read from a listing made without the run's -e, and publishes the result as a FreeIPA hostgroup; a mapping whose hostvars key is masked is ignored, so an alias is judged by its own name (traced, not executed). Not fixed here, it is not the Go engine's password or the identity lock (#455)"},
	"cmd/pilot/cmd/identity_lock_effective.go::loadEffectiveTargetGroup": {class: listingChecked,
		reason: "reads the one host `localhost` of the extra-vars-only listing from the snapshot of the one parser; the target group goes through targetGroupFromExtraVars, which refuses a masked value and a masked variable name", calls: []string{"parseDeployInventorySnapshot", "targetGroupFromExtraVars"}},
	"cmd/pilot/cmd/mcp_diagnose_evidence.go::collectDiagnoseIdentities": {class: listingSeparate,
		reason: "the diagnose tools read ansible_become from a network-check listing to describe a run, not to act (#455)"},
	"cmd/pilot/cmd/mcp_diagnose_tools.go::diagnoseLoginHandler": {class: listingSeparate,
		reason: "the diagnose tools find the roster file path in a network-check listing to describe a run (#455)"},
	"cmd/pilot/cmd/edit_actions_registry.go::validateHostVarsMap": {class: listingOther,
		reason: "not a listing: HostVars here is the field of an edit-scenario step"},
	"cmd/pilot/cmd/edit_automation_driver.go::(*automationDriver).resolveRoleChangeFollowUp": {class: listingOther,
		reason: "not a listing: HostVars here is the field of an edit-scenario step"},
}

// inventoryStructureReaders is every function of cmd/ and internal/ that reads the structure of a
// listing (`_meta`, `hostvars`) itself instead of through the snapshot the one parser builds. A
// reader that does it on its own skips a key it does not find, which in a listing whose key Ansible
// masked reads the container as empty (issue #456): the one parser refuses such a listing
// (listingStructureError), and these are the places that do not go through it.
var inventoryStructureReaders = map[string]listingSite{
	"cmd/pilot/cmd/ansible_masked_listing.go::listingStructureError": {class: listingBuilder,
		reason: "the predicate itself: the one place the structure of a masked listing is asked for"},
	"cmd/pilot/cmd/deploy.go::parseDeployInventorySnapshot": {class: listingChecked,
		reason: "the one parser: it asks listingStructureError before it decodes `_meta`, so a masked structure is refused and not read as empty", calls: []string{"listingStructureError"}},
	"cmd/pilot/cmd/deploy.go::parseGroupHostFromInventoryList": {class: listingSeparate,
		reason: "the deploy wizard decodes `_meta` itself to offer the ansible_host of a group's first host as a default the operator confirms; with `_meta` masked the default is empty, not a write (#455)"},
	"cmd/pilot/cmd/deploy.go::fqdnForGroupHost": {class: listingSeparate,
		reason: "the deploy wizard decodes `_meta` itself to offer a freeipa_domain default the operator confirms (#455)"},
	"cmd/pilot/cmd/deploy.go::resolveInventoryVariables": {class: listingSeparate,
		reason: "decodes `_meta` itself (the deploy preflight's variables); see ansibleInventoryStarts (#455)"},
	"internal/networkcheck/inventory.go::ParseInventoryList": {class: listingSeparate,
		reason: "`pilot network-check` decodes `_meta` itself and plans probes from it; a masked structure reads as no hosts or no addresses, a probe that fails, never a write (#455)"},
	"internal/evidence/controller.go::(*Controller).PrepareInventory": {class: listingStructural,
		reason: "runs in the pinned controller container (its own ansible-core) and reads which groups each host belongs to for the evidence record; no value of the listing is used"},
}

// knownGroupNameGaps are the places that decide from a group NAME of a listing that may hold the
// placeholder. A masked group name is not a refusal (listingStructureError): the groups are walked
// whatever they are called. The one decision that rests on a name is not changed by #456.
var knownGroupNameGaps = map[string]listingSite{
	"cmd/pilot/cmd/reconcile_golang.go::golangPreviewStage": {class: listingSeparate,
		reason: "reads whether the host is in the groups `prod` and `staging` to check --stage; with a group name masked (a vault value that is a part of `prod`) the host is read as in no such group, so the check is looser than Ansible's. Not changed here: the entry playbook (freeipa-identity-auth-cache.yml, the pre_tasks stage gate) blocks with Ansible's own group_names before any write (#455 tracks it; a masked `hosts` or `children` key is already refused by listingStructureError)"},
}

// mustReadHostVarsThroughTheAccessor are the functions that decide a credential, a connection or a
// lock target from a listing. They call hostVarsOf, which refuses a host whose entry Ansible
// masked, and they read no `.HostVars` field themselves (a field read is a way around it).
var mustReadHostVarsThroughTheAccessor = map[string]string{
	"cmd/pilot/cmd/identity_lock.go::identityLockTarget":    "the host the identity lock goes to and the settings it connects with",
	"cmd/pilot/cmd/reconcile_golang.go::golangPreflightFor": "the Go engine's roster path and ssh target for the host",
	"cmd/pilot/cmd/reconcile_golang.go::golangRunVars":      "the variables a password reference is resolved against",
}

// mustAskTheMaskedNamePredicate are the functions that decide from variable NAMES that a listing
// can be read: the host entry of a snapshot and the extra vars of the target-group listing. Both
// call maskedVariableName, the one predicate (a second copy of the loop is how they drift).
var mustAskTheMaskedNamePredicate = map[string]string{
	"cmd/pilot/cmd/ansible_masked_listing.go::(deployInventorySnapshot).hostVarsOf": "the variables of a host entry",
	"cmd/pilot/cmd/identity_lock_effective.go::targetGroupFromExtraVars":            "the extra vars that say which group the play runs on",
}

type listingScan struct {
	starts map[string]bool            // functions with an ansible-inventory start
	raw    map[string]bool            // functions of cmd/pilot/cmd with a .HostVars / .Hostvars field read
	meta   map[string]bool            // functions and types that read the structure (_meta, hostvars) of a listing themselves
	calls  map[string]map[string]bool // function -> identifiers it calls
}

// funcKey names a declaration the way the tables do: path::name, with a method as (*T).name or
// (T).name.
func funcKey(path string, fn *ast.FuncDecl) string {
	name := fn.Name.Name
	if fn.Recv != nil && len(fn.Recv.List) == 1 {
		switch t := fn.Recv.List[0].Type.(type) {
		case *ast.StarExpr:
			if id, ok := t.X.(*ast.Ident); ok {
				name = "(*" + id.Name + ")." + name
			}
		case *ast.Ident:
			name = "(" + t.Name + ")." + name
		}
	}
	return path + "::" + name
}

// isStructureWord reports whether lit is the string literal "_meta" or "hostvars".
func isStructureWord(lit *ast.BasicLit) bool {
	if lit.Kind != token.STRING {
		return false
	}
	value, err := strconv.Unquote(lit.Value)
	return err == nil && (value == "_meta" || value == "hostvars")
}

// readsListingStructure reports whether lit is a struct tag that decodes `_meta` or `hostvars`
// (json:"_meta", json:"hostvars", with or without options).
func readsListingStructure(lit *ast.BasicLit) bool {
	if lit.Kind != token.STRING {
		return false
	}
	value, err := strconv.Unquote(lit.Value)
	if err != nil {
		return false
	}
	for _, word := range []string{"_meta", "hostvars"} {
		if strings.Contains(value, `json:"`+word+`"`) || strings.Contains(value, `json:"`+word+`,`) {
			return true
		}
	}
	return false
}

// scanListingReaders parses sources (path from the module root -> Go source) and reports the
// functions that start ansible-inventory, that read a HostVars field (cmd/pilot/cmd only), and
// what each function calls.
func scanListingReaders(t *testing.T, sources map[string]string) listingScan {
	t.Helper()
	scan := listingScan{starts: map[string]bool{}, raw: map[string]bool{}, meta: map[string]bool{}, calls: map[string]map[string]bool{}}
	fset := token.NewFileSet()
	for path, src := range sources {
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		inCmd := strings.HasPrefix(path, "cmd/pilot/cmd/")
		for _, decl := range file.Decls {
			if gen, ok := decl.(*ast.GenDecl); ok {
				// A struct type declared at package level: its tags are the decode of a listing too.
				for _, spec := range gen.Specs {
					if ts, ok := spec.(*ast.TypeSpec); ok {
						ast.Inspect(ts.Type, func(n ast.Node) bool {
							if lit, ok := n.(*ast.BasicLit); ok && readsListingStructure(lit) {
								scan.meta[path+"::type "+ts.Name.Name] = true
							}
							return true
						})
					}
				}
				continue
			}
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			key := funcKey(path, fn)
			scan.calls[key] = map[string]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						if value, err := strconv.Unquote(x.Value); err == nil && value == "ansible-inventory" {
							scan.starts[key] = true
						}
					}
					if readsListingStructure(x) {
						scan.meta[key] = true
					}
				case *ast.IndexExpr:
					if lit, ok := x.Index.(*ast.BasicLit); ok && isStructureWord(lit) {
						scan.meta[key] = true
					}
				case *ast.BinaryExpr:
					if x.Op == token.EQL {
						for _, side := range []ast.Expr{x.X, x.Y} {
							if lit, ok := side.(*ast.BasicLit); ok && isStructureWord(lit) {
								scan.meta[key] = true
							}
						}
					}
				case *ast.SelectorExpr:
					if inCmd && (x.Sel.Name == "HostVars" || x.Sel.Name == "Hostvars") {
						scan.raw[key] = true
					}
				case *ast.CallExpr:
					switch f := x.Fun.(type) {
					case *ast.Ident:
						scan.calls[key][f.Name] = true
					case *ast.SelectorExpr:
						scan.calls[key][f.Sel.Name] = true
						// The evidence controller starts ansible-inventory in its container under
						// the tool name "inventory": c.execute("inventory", ...).
						if f.Sel.Name == "execute" && strings.HasPrefix(path, "internal/evidence/") && len(x.Args) > 0 {
							if lit, ok := x.Args[0].(*ast.BasicLit); ok && lit.Value == `"inventory"` {
								scan.starts[key] = true
							}
						}
					}
				}
				return true
			})
		}
	}
	return scan
}

// listingProblems is what the guard reports for a scan against the tables.
func listingProblems(scan listingScan, starts, raw, structure map[string]listingSite, accessor, nameChecked map[string]string) []string {
	var problems []string
	check := func(what string, found map[string]bool, table map[string]listingSite) {
		for key := range found {
			if _, ok := table[key]; !ok {
				problems = append(problems, fmt.Sprintf("%s %s is not classified: add it to the table with a class and a reason (#455 if it is a separate defect), or read the listing through the masking checks", what, key))
			}
		}
		for key, site := range table {
			if !found[key] {
				problems = append(problems, fmt.Sprintf("the table entry %s is stale: %s no longer does that", key, what))
			}
			if strings.TrimSpace(site.reason) == "" || site.class == "" {
				problems = append(problems, fmt.Sprintf("the table entry %s has no class or no reason", key))
			}
			if site.class == listingSeparate && !strings.Contains(site.reason, "#455") {
				problems = append(problems, fmt.Sprintf("the separate-defect entry %s does not name #455", key))
			}
			for _, call := range site.calls {
				if !scan.calls[key][call] {
					problems = append(problems, fmt.Sprintf("%s is classified %s but does not call %s, the check that makes it safe", key, site.class, call))
				}
			}
		}
	}
	check("the ansible-inventory start in", scan.starts, starts)
	check("the raw read of a listing's HostVars in", scan.raw, raw)
	check("the read of a listing's structure (_meta, hostvars) in", scan.meta, structure)
	for key, why := range accessor {
		if _, ok := scan.calls[key]; !ok {
			problems = append(problems, fmt.Sprintf("%s (%s) is not found: the accessor table is stale", key, why))
			continue
		}
		if !scan.calls[key]["hostVarsOf"] {
			problems = append(problems, fmt.Sprintf("%s (%s) must read the host's variables through hostVarsOf, which refuses a host whose entry Ansible masked, and it does not call it", key, why))
		}
		if scan.raw[key] {
			problems = append(problems, fmt.Sprintf("%s (%s) reads a HostVars field itself: that is a way around hostVarsOf", key, why))
		}
	}
	for key, why := range nameChecked {
		if _, ok := scan.calls[key]; !ok {
			problems = append(problems, fmt.Sprintf("%s (%s) is not found: the masked-name table is stale", key, why))
		} else if !scan.calls[key]["maskedVariableName"] {
			problems = append(problems, fmt.Sprintf("%s (%s) must ask maskedVariableName, the one predicate for a masked variable name, and it does not", key, why))
		}
	}
	sort.Strings(problems)
	return problems
}

// moduleRoot is the repository root, three directories above this package (cmd/pilot/cmd).
func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "go.mod")); err != nil || !strings.HasPrefix(string(data), "module github.com/kjelly/pilot") {
		t.Fatalf("%s is not the module root: %v", root, err)
	}
	return root
}

// moduleSources reads every non-test Go file under cmd/ and internal/.
func moduleSources(t *testing.T) map[string]string {
	t.Helper()
	root := moduleRoot(t)
	sources := map[string]string{}
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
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
			rel, _ := filepath.Rel(root, path)
			sources[filepath.ToSlash(rel)] = string(data)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return sources
}

// TestRegression_ListingReadersAreClassifiedAgainstMasking is the guard: no new start of
// ansible-inventory and no new raw read of a listing's host variables lands without a class and a
// reason, a classified entry that is gone is reported, and the functions that decide a credential,
// a connection or a lock target read through the accessor that refuses a masked host entry.
func TestRegression_ListingReadersAreClassifiedAgainstMasking(t *testing.T) {
	scan := scanListingReaders(t, moduleSources(t))
	if len(scan.starts) < 4 || len(scan.raw) < 5 || len(scan.meta) < 5 {
		t.Fatalf("the scan found %d starts, %d raw readers and %d structure readers: it is not finding them (found %v, %v and %v)", len(scan.starts), len(scan.raw), len(scan.meta), scan.starts, scan.raw, scan.meta)
	}
	for _, p := range listingProblems(scan, ansibleInventoryStarts, rawHostVarsReaders, inventoryStructureReaders, mustReadHostVarsThroughTheAccessor, mustAskTheMaskedNamePredicate) {
		t.Error(p)
	}
	for key, site := range knownGroupNameGaps {
		if _, ok := scan.calls[key]; !ok {
			t.Errorf("the group-name entry %s is stale: the function is gone", key)
		}
		if site.class != listingSeparate || !strings.Contains(site.reason, "#455") {
			t.Errorf("the group-name entry %s must be a separate defect that names #455", key)
		}
	}
}

// The guard would be vacuous if it could not fail: each way a reader can slip past it, on small
// sources, is reported, and the ordinary reader that is in the table is not.
func TestRegression_ListingReaderGuardFiresOnWhatItMustCatch(t *testing.T) {
	starts := map[string]listingSite{"cmd/pilot/cmd/a.go::known": {class: listingStructural, reason: "reads the group list"}}
	none := map[string]listingSite{}
	good := map[string]string{
		"cmd/pilot/cmd/a.go": `package cmd
func known() { deployAnsibleCommand(ctx, "ansible-inventory", "-i", inv, "--list") }
`,
	}
	problems := func(sources map[string]string, starts, raw map[string]listingSite, accessor map[string]string) []string {
		return listingProblems(scanListingReaders(t, sources), starts, raw, none, accessor, nil)
	}
	has := func(ps []string, want string) bool {
		for _, p := range ps {
			if strings.Contains(p, want) {
				return true
			}
		}
		return false
	}
	if ps := problems(good, starts, none, nil); len(ps) != 0 {
		t.Fatalf("the classified start is reported: %v", ps)
	}
	t.Run("a new deployAnsibleCommand start", func(t *testing.T) {
		src := map[string]string{"cmd/pilot/cmd/a.go": good["cmd/pilot/cmd/a.go"] + `
func newReader() { c := deployAnsibleCommand(ctx, "ansible-inventory", "-i", inv, "--list", "-e", "@vault"); _ = c }
`}
		if ps := problems(src, starts, none, nil); !has(ps, "cmd/pilot/cmd/a.go::newReader is not classified") {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("a new exec.Command start in another package", func(t *testing.T) {
		src := map[string]string{"cmd/pilot/cmd/a.go": good["cmd/pilot/cmd/a.go"], "internal/x/y.go": `package x
func list() { exec.CommandContext(ctx, "ansible-inventory", "-i", inv, "--host", h) }
`}
		if ps := problems(src, starts, none, nil); !has(ps, "internal/x/y.go::list is not classified") {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("the evidence controller's containerized alias", func(t *testing.T) {
		src := map[string]string{"internal/evidence/c.go": `package evidence
func (c *Controller) listInventory() { c.execute("inventory", args, &out, &errOut) }
`}
		if ps := problems(src, none, none, nil); !has(ps, "internal/evidence/c.go::(*Controller).listInventory is not classified") {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("a stale entry", func(t *testing.T) {
		src := map[string]string{"cmd/pilot/cmd/a.go": "package cmd\nfunc known() {}\n"}
		if ps := problems(src, starts, none, nil); !has(ps, "the table entry cmd/pilot/cmd/a.go::known is stale") {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("an entry with no reason, and a separate defect that does not name the follow-up", func(t *testing.T) {
		src := map[string]string{"cmd/pilot/cmd/a.go": good["cmd/pilot/cmd/a.go"]}
		if ps := problems(src, map[string]listingSite{"cmd/pilot/cmd/a.go::known": {class: listingStructural}}, none, nil); !has(ps, "has no class or no reason") {
			t.Fatalf("problems = %v", ps)
		}
		if ps := problems(src, map[string]listingSite{"cmd/pilot/cmd/a.go::known": {class: listingSeparate, reason: "reads a value"}}, none, nil); !has(ps, "does not name #455") {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("a checked site that does not call its check", func(t *testing.T) {
		checked := map[string]listingSite{"cmd/pilot/cmd/a.go::known": {class: listingChecked, reason: "r", calls: []string{"listingParseError"}}}
		if ps := problems(good, checked, none, nil); !has(ps, "does not call listingParseError") {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("a new raw read of a host's variables", func(t *testing.T) {
		src := map[string]string{"cmd/pilot/cmd/b.go": `package cmd
func decide(snapshot deployInventorySnapshot, host string) { _ = snapshot.HostVars[host]["ansible_host"] }
`}
		if ps := problems(src, none, none, nil); !has(ps, "cmd/pilot/cmd/b.go::decide is not classified") {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("a function that must use the accessor reads the field", func(t *testing.T) {
		src := map[string]string{"cmd/pilot/cmd/b.go": `package cmd
func decide(snapshot deployInventorySnapshot, host string) { _ = snapshot.HostVars[host] }
`}
		accessor := map[string]string{"cmd/pilot/cmd/b.go::decide": "decides a target"}
		ps := problems(src, none, map[string]listingSite{"cmd/pilot/cmd/b.go::decide": {class: listingStructural, reason: "r"}}, accessor)
		if !has(ps, "must read the host's variables through hostVarsOf") || !has(ps, "reads a HostVars field itself") {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("a function that reads through the accessor and no field is clean", func(t *testing.T) {
		src := map[string]string{"cmd/pilot/cmd/b.go": `package cmd
func decide(snapshot deployInventorySnapshot, host string) { vars, _, _ := snapshot.hostVarsOf(host); _ = vars }
`}
		if ps := problems(src, none, none, map[string]string{"cmd/pilot/cmd/b.go::decide": "decides a target"}); len(ps) != 0 {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("a function that decides from variable names and does not ask the one predicate", func(t *testing.T) {
		src := map[string]string{"cmd/pilot/cmd/c.go": `package cmd
func group(vars map[string]any) { for name := range vars { _ = strings.Contains(name, "x") } }
func fine(vars map[string]any) bool { return maskedVariableName(vars) }
`}
		table := map[string]string{"cmd/pilot/cmd/c.go::group": "the extra vars", "cmd/pilot/cmd/c.go::fine": "a host entry", "cmd/pilot/cmd/c.go::gone": "removed"}
		ps := listingProblems(scanListingReaders(t, src), none, none, none, nil, table)
		if !has(ps, "c.go::group (the extra vars) must ask maskedVariableName") || !has(ps, "c.go::gone (removed) is not found") || has(ps, "c.go::fine") {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("a HostVars field outside cmd/pilot/cmd is another type's", func(t *testing.T) {
		src := map[string]string{"internal/networkcheck/n.go": `package networkcheck
func use(r ResolvedInventory) { _ = r.HostVars }
`}
		if ps := problems(src, none, none, nil); len(ps) != 0 {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("the one parser that does not ask the structure predicate", func(t *testing.T) {
		src := map[string]string{"cmd/pilot/cmd/d.go": `package cmd
func parseDeployInventorySnapshot(out string) {
	var raw map[string]json.RawMessage
	_ = json.Unmarshal([]byte(out), &raw)
	var meta struct {
		HostVars map[string]map[string]any ` + "`json:\"hostvars\"`" + `
	}
	_ = json.Unmarshal(raw["_meta"], &meta)
}
`}
		structure := map[string]listingSite{"cmd/pilot/cmd/d.go::parseDeployInventorySnapshot": {class: listingChecked, reason: "r", calls: []string{"listingStructureError"}}}
		if ps := listingProblems(scanListingReaders(t, src), none, none, structure, nil, nil); !has(ps, "d.go::parseDeployInventorySnapshot is classified checked but does not call listingStructureError") {
			t.Fatalf("problems = %v", ps)
		}
		fixed := map[string]string{"cmd/pilot/cmd/d.go": strings.Replace(src["cmd/pilot/cmd/d.go"], "var raw map", "_ = listingStructureError(nil, out)\n\tvar raw map", 1)}
		if ps := listingProblems(scanListingReaders(t, fixed), none, none, structure, nil, nil); len(ps) != 0 {
			t.Fatalf("the parser that asks the predicate is reported: %v", ps)
		}
	})
	t.Run("a new reader that decodes _meta itself is unclassified, in each of the ways to read it", func(t *testing.T) {
		for name, body := range map[string]string{
			"a json tag":       "var m struct {\n\t\tH map[string]any `json:\"_meta\"`\n\t}\n\t_ = m",
			"a hostvars tag":   "var m struct {\n\t\tH map[string]any `json:\"hostvars,omitempty\"`\n\t}\n\t_ = m",
			"an index":         "_ = raw[\"_meta\"]",
			"a hostvars index": "_ = meta[\"hostvars\"]",
			"a skip":           "if group == \"_meta\" {\n\t\tcontinue\n\t}",
		} {
			src := map[string]string{"cmd/pilot/cmd/e.go": "package cmd\nfunc loadEffectiveTargetGroup() {\n\t" + body + "\n}\n"}
			if ps := listingProblems(scanListingReaders(t, src), none, none, none, nil, nil); !has(ps, "e.go::loadEffectiveTargetGroup is not classified") {
				t.Errorf("%s: problems = %v", name, ps)
			}
		}
	})
	t.Run("a package-level type that decodes the structure is unclassified, and a stale structure entry is reported", func(t *testing.T) {
		src := map[string]string{"internal/x/t.go": "package x\ntype listing struct {\n\tMeta struct{} `json:\"_meta\"`\n}\n"}
		if ps := listingProblems(scanListingReaders(t, src), none, none, none, nil, nil); !has(ps, "internal/x/t.go::type listing is not classified") {
			t.Fatalf("problems = %v", ps)
		}
		stale := map[string]listingSite{"internal/x/t.go::gone": {class: listingStructural, reason: "r"}}
		if ps := listingProblems(scanListingReaders(t, map[string]string{"internal/x/t.go": "package x\nfunc gone() {}\n"}), none, none, stale, nil, nil); !has(ps, "the table entry internal/x/t.go::gone is stale") {
			t.Fatalf("problems = %v", ps)
		}
	})
}
