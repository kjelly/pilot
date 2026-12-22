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

// The recurrence guard of issues #456 and #455 (class masked-output-read-as-value; AGENTS.md
// section 5.10).
//
// ansible-core 2.22 and later print a placeholder for every vault-decrypted value in what
// `ansible-inventory --list` DISPLAYS, in whole or in part, in keys as well as values. A command that
// reads a value, a host name or a variable name out of such a listing and acts on it (a password it
// sends, an address it connects to, a host it locks) acts on the placeholder. What Ansible WRITES
// with `--output` is not masked, so every start of `ansible-inventory` asks for it through the one
// helper (ansible.InventoryArgs: `--output /dev/stdout`), and the refusals below (listingParseError,
// listingStructureError, hostVarsOf, maskedVariableName) stay as the second line, for an Ansible
// that masks that channel too. Issues #322, #397 and #398 will read more values out of the run's
// listing, so the next reader is a matter of time. This guard sees four things in the Go code of cmd/
// and internal/ and refuses an unclassified one:
//
//  1. every place that starts `ansible-inventory` (a string literal "ansible-inventory", and the
//     evidence controller's containerized alias): it must be in ansibleInventoryStarts with a class
//     and a reason, a `checked` one must call the identifiers that make its reads safe, and EVERY
//     start, classified or not, must pass the arguments of the command through
//     ansible.InventoryArgs (listingProblems: a start that spells the arguments itself reads what
//     Ansible displays, which 2.22 masks);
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
// names `HostVars`; a tool started through a name built at run time; `ansible --list-hosts` (masked on
// 2.22.1, but its one caller carries no vault value and hostVarsOf refuses a masked host name,
// kjelly/pilot#520); `ansible-config`, `ansible-vault view` and `decrypt --output -` (not masked); and
// whether a reader's own use of a value is right, which is the reader's test. A new consumer of a
// snapshot's HostVars through a helper that is not in the tables is caught only where the helper
// reads the field. A start whose arguments come from InventoryArgs but whose Stdout is a regular
// file would truncate it (Ansible opens --output with "wb"); the helper's doc says so, nothing here
// checks it. The counterpart for what Ansible DISPLAYS and is not an `ansible-inventory` listing (a
// PLAY RECAP, the JSON and one-line callbacks, the markers a playbook prints) is
// ansible_masked_output_guard_test.go.

type listingClass string

const (
	// listingChecked: decides a credential, a connection or a target; its reads are guarded.
	listingChecked listingClass = "checked"
	// listingStructural: reads which hosts and groups exist or a value no decision rests on.
	listingStructural listingClass = "structural"
	// listingUnmasked: reads a value that Ansible 2.22 masks in what it displays, from a listing
	// that came through ansible.InventoryArgs (the document Ansible writes with --output), which is
	// not masked: the value is the real one (issue #455; before it these were separate defects).
	listingUnmasked listingClass = "unmasked-channel"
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
	"cmd/pilot/cmd/deploy.go::resolveInventoryVariables": {class: listingUnmasked,
		reason: "the deploy preflight reads contract input values and host variables from the listing under the run's -e and vault. It is more than display: completeDependencyBindingVars (deploy_dependency_plan.go, reached from deploy.go through this function) picks the dependency provider host's ansible_host out of the listing and passes it as `-e <binding input>=<address>` to the apply playbook, so a masked address would go into a playbook run. The listing is the one Ansible writes (ansible.InventoryArgs), so the address is the real one under ansible-core 2.22 (issue #455)",
		calls:  []string{"InventoryArgs"}},
	"cmd/pilot/cmd/network_check.go::resolveNetworkCheckInventory": {class: listingUnmasked,
		reason: "`pilot network-check` plans probes from the addresses and groups of a listing made without the run's -e; the listing is the one Ansible writes (ansible.InventoryArgs), so a probe connects to the real address under ansible-core 2.22 (issue #455)",
		calls:  []string{"InventoryArgs"}},
	"internal/tools/per_host_verify.go::(*VerifySpecTool).runAnsibleInventoryHost": {class: listingUnmasked,
		reason: "verify reads a host's pilot_inputs strings from `--host` and runs probes with them; the document is the one Ansible writes (ansible.InventoryArgs), so a probe runs with the real input under ansible-core 2.22, and listAnsibleHostInputs refuses a document that holds the placeholder anyway (issue #455)",
		calls:  []string{"InventoryArgs"}},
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
	"cmd/pilot/cmd/deploy.go::resolveInventoryVariables": {class: listingUnmasked, reason: "see ansibleInventoryStarts (issue #455)"},
	"cmd/pilot/cmd/deploy.go::parseGroupHostFromInventoryList": {class: listingUnmasked,
		reason: "the deploy wizard reads the ansible_host of a group's first host from the snapshot's listing (the one Ansible writes) to offer as a default the operator confirms (issue #455)"},
	"cmd/pilot/cmd/deploy.go::fqdnForGroupHost": {class: listingUnmasked,
		reason: "the deploy wizard reads freeipa_domain from the snapshot's listing (the one Ansible writes) to offer a default the operator confirms (issue #455)"},
	"cmd/pilot/cmd/deploy_completeness.go::validateDeploymentCompletenessSnapshot": {class: listingStructural,
		reason: "checks that the keys a role needs are present in the host's entry; a masked value is present"},
	"cmd/pilot/cmd/deploy_completeness.go::ensureFreeIPARostersCurrentSnapshot": {class: listingStructural,
		reason: "checks the roster schema of the hosts' roster files; the file path is read, not a credential"},
	"cmd/pilot/cmd/deploy_roster_references.go::precheckRosterReferences": {class: listingUnmasked,
		reason: "the deploy preflight judges which roster references the run would render from the run's variables, read from the snapshot's listing (the one Ansible writes), so it judges against the real values under ansible-core 2.22 (issue #455)"},
	"cmd/pilot/cmd/gateway_scope.go::resolveGatewayScopeHosts": {class: listingUnmasked,
		reason: "pilot gateway-scope maps inventory aliases to ipa_client_fqdn read from the snapshot's listing (the one Ansible writes) and publishes the result as a FreeIPA hostgroup; the hostvars keys and values are the real ones under ansible-core 2.22 (issue #455)"},
	"cmd/pilot/cmd/identity_lock_effective.go::loadEffectiveTargetGroup": {class: listingChecked,
		reason: "reads the one host `localhost` of the extra-vars-only listing from the snapshot of the one parser; the target group goes through targetGroupFromExtraVars, which refuses a masked value and a masked variable name", calls: []string{"parseDeployInventorySnapshot", "targetGroupFromExtraVars"}},
	"cmd/pilot/cmd/mcp_diagnose_evidence.go::collectDiagnoseIdentities": {class: listingUnmasked,
		reason: "the diagnose tools read ansible_become from a network-check listing (the one Ansible writes) to describe a run, not to act (issue #455)"},
	"cmd/pilot/cmd/mcp_diagnose_raw_remote.go::(*rawInventoryResolver).ResolveHost": {class: listingUnmasked,
		reason: "the raw gate asks, for every call, how the inventory reaches the host: whether it is exactly one inventory host (diagnose.ValidateHost), its ansible_connection, ansible_user, ansible_become and address, from the listing resolveNetworkCheckInventory has Ansible write (ansible.InventoryArgs), so the values are the real ones under ansible-core 2.22 (issue #455). It decides, and it fails closed: the gate accepts a connection that is unset or exactly ssh, so a value that is set, empty, not a string or holds a placeholder (an Ansible that masked that channel too) reads as not ssh and the call is refused; ansible_user, ansible_become and the address are only reported back to the agent and recorded"},
	"cmd/pilot/cmd/mcp_diagnose_tools.go::diagnoseLoginHandler": {class: listingUnmasked,
		reason: "the diagnose tools find the roster file path in a network-check listing (the one Ansible writes) to describe a run (issue #455)"},
	"cmd/pilot/cmd/mcp_diagnose_composite_tools.go::diagnoseComponentHandler": {class: listingUnmasked,
		reason: "pilot_diagnose_component hands the host's variables to diagnose.NewComponentSpec, which reads one value from them to act on: the component's listen port (dcgm_exporter_port), which goes into the `ss` probe the diagnosis runs on the host. The listing is the one resolveNetworkCheckInventory has Ansible write (ansible.InventoryArgs, `--output /dev/stdout`), so the port is the real one under ansible-core 2.22 (issue #455). A value that holds the placeholder anyway (an Ansible that masks that channel too), a template or anything that is not a TCP port leaves the port unresolved: the listen section is `unknown`, its reason names the cause without echoing the value, and no `ss` step is built (TestDiagnoseComponentHandler_DCGMListen, internal/diagnose TestResolveListenPort)"},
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
	"cmd/pilot/cmd/deploy.go::parseGroupHostFromInventoryList": {class: listingUnmasked,
		reason: "the deploy wizard decodes `_meta` itself, from the snapshot's listing (the one Ansible writes), to offer the ansible_host of a group's first host as a default the operator confirms (issue #455)"},
	"cmd/pilot/cmd/deploy.go::fqdnForGroupHost": {class: listingUnmasked,
		reason: "the deploy wizard decodes `_meta` itself, from the snapshot's listing (the one Ansible writes), to offer a freeipa_domain default the operator confirms (issue #455)"},
	"cmd/pilot/cmd/deploy.go::resolveInventoryVariables": {class: listingUnmasked,
		reason: "decodes `_meta` itself (the deploy preflight's variables) from the listing it started with ansible.InventoryArgs; see ansibleInventoryStarts (issue #455)"},
	"internal/networkcheck/inventory.go::ParseInventoryList": {class: listingUnmasked,
		reason: "`pilot network-check` decodes `_meta` itself and plans probes from it, from the listing resolveNetworkCheckInventory started with ansible.InventoryArgs: its hosts and addresses are the real ones under ansible-core 2.22 (issue #455)"},
	"internal/evidence/controller.go::(*Controller).PrepareInventory": {class: listingStructural,
		reason: "runs in the pinned controller container (its own ansible-core) and reads which groups each host belongs to for the evidence record; no value of the listing is used"},
}

// knownGroupNameGaps are the places that decide from a group NAME of a listing. A masked group
// name is not a refusal (listingStructureError): the groups are walked whatever they are called, so
// the decision rests on the listing being the real one, which is what ansible.InventoryArgs gives
// (issue #455). Were a later Ansible to mask that channel too, the one decision that rests on a name
// would read a masked name as no group; the entry playbook's own stage gate (below) is what blocks
// before any write then.
var knownGroupNameGaps = map[string]listingSite{
	"cmd/pilot/cmd/reconcile_golang.go::golangPreviewStage": {class: listingUnmasked,
		reason: "reads whether the host is in the groups `prod` and `staging` to check --stage, from the snapshot's listing (the one Ansible writes), so the group names are the real ones under ansible-core 2.22 (issue #455). If a later Ansible masked that channel too, a group name that holds a vault value would read as no such group and the check would be looser than Ansible's; the entry playbook (freeipa-identity-auth-cache.yml, the pre_tasks stage gate) blocks with Ansible's own group_names before any write, and a masked `hosts` or `children` key is already refused by listingStructureError"},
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
	// startLits counts the places in a function that name the tool it starts ("ansible-inventory",
	// or the controller's "inventory" alias), and startGood those whose arguments are the result of
	// ansible.InventoryArgs (the call itself, or a variable that only that call or an append to it
	// ever assigned). A function with fewer good ones than names starts ansible-inventory with
	// arguments of its own, and reads the listing Ansible displays (issue #455).
	startLits map[string]int
	startGood map[string]int
}

// inventoryArgsCall reports whether e is a call of InventoryArgs, qualified (ansible.InventoryArgs)
// or not.
func inventoryArgsCall(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name == "InventoryArgs"
	case *ast.SelectorExpr:
		return f.Sel.Name == "InventoryArgs"
	}
	return false
}

// inventoryArgsVars are the variables of a function body that hold the result of InventoryArgs and
// nothing else: assigned from the call (`args := ansible.InventoryArgs(...)`) and, besides that,
// only appended to (`args = append(args, ...)`). Any other assignment to the name takes it out.
func inventoryArgsVars(body *ast.BlockStmt) map[string]bool {
	good, poisoned := map[string]bool{}, map[string]bool{}
	note := func(name string, rhs ast.Expr) {
		if inventoryArgsCall(rhs) {
			good[name] = true
			return
		}
		if call, ok := rhs.(*ast.CallExpr); ok {
			if f, ok := call.Fun.(*ast.Ident); ok && f.Name == "append" && len(call.Args) > 0 {
				if first, ok := call.Args[0].(*ast.Ident); ok && first.Name == name {
					return
				}
			}
		}
		poisoned[name] = true
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) == len(x.Rhs) {
				for i, lhs := range x.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						note(id.Name, x.Rhs[i])
					}
				}
			} else {
				for _, lhs := range x.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						poisoned[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			for i, name := range x.Names {
				if i < len(x.Values) {
					note(name.Name, x.Values[i])
				}
			}
		}
		return true
	})
	for name := range poisoned {
		delete(good, name)
	}
	return good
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
	scan := listingScan{starts: map[string]bool{}, raw: map[string]bool{}, meta: map[string]bool{}, calls: map[string]map[string]bool{}, startLits: map[string]int{}, startGood: map[string]int{}}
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
			helperVars := inventoryArgsVars(fn.Body)
			// goodArgs reports whether the argument after position i of call is the result of InventoryArgs.
			goodArgs := func(call *ast.CallExpr, i int) bool {
				if i+1 >= len(call.Args) {
					return false
				}
				switch a := call.Args[i+1].(type) {
				case *ast.CallExpr:
					return inventoryArgsCall(a)
				case *ast.Ident:
					return helperVars[a.Name]
				}
				return false
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						if value, err := strconv.Unquote(x.Value); err == nil && value == "ansible-inventory" {
							scan.starts[key] = true
							scan.startLits[key]++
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
					for i, arg := range x.Args {
						if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
							if value, err := strconv.Unquote(lit.Value); err == nil && value == "ansible-inventory" && goodArgs(x, i) {
								scan.startGood[key]++
							}
						}
					}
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
								scan.startLits[key]++
								if goodArgs(x, 0) {
									scan.startGood[key]++
								}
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
				problems = append(problems, fmt.Sprintf("%s %s is not classified: add it to the table with a class and a reason, start ansible-inventory through ansible.InventoryArgs and read the listing through the masking checks", what, key))
			}
		}
		for key, site := range table {
			if !found[key] {
				problems = append(problems, fmt.Sprintf("the table entry %s is stale: %s no longer does that", key, what))
			}
			if strings.TrimSpace(site.reason) == "" || site.class == "" {
				problems = append(problems, fmt.Sprintf("the table entry %s has no class or no reason", key))
			}
			if site.class == listingUnmasked && !strings.Contains(site.reason, "#455") {
				problems = append(problems, fmt.Sprintf("the unmasked-channel entry %s does not name issue #455, which says why the listing it reads is the real one", key))
			}
			for _, call := range site.calls {
				if !scan.calls[key][call] {
					problems = append(problems, fmt.Sprintf("%s is classified %s but does not call %s, the check that makes it safe", key, site.class, call))
				}
			}
		}
	}
	check("the ansible-inventory start in", scan.starts, starts)
	for key := range scan.starts {
		if scan.startGood[key] < scan.startLits[key] {
			problems = append(problems, fmt.Sprintf("%s starts ansible-inventory with arguments of its own: pass them through ansible.InventoryArgs, which has Ansible write the listing (--output) instead of displaying it, because ansible-core 2.22 masks what it displays and a reader of that listing acts on the placeholder (issue #455)", key))
		}
	}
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
		if site.class != listingUnmasked || !strings.Contains(site.reason, "#455") {
			t.Errorf("the group-name entry %s must be an unmasked-channel reader that names #455", key)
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
func known() { deployAnsibleCommand(ctx, "ansible-inventory", ansible.InventoryArgs("-i", inv, "--list")...) }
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
	t.Run("an entry with no reason, and an unmasked-channel reader that does not name the issue", func(t *testing.T) {
		src := map[string]string{"cmd/pilot/cmd/a.go": good["cmd/pilot/cmd/a.go"]}
		if ps := problems(src, map[string]listingSite{"cmd/pilot/cmd/a.go::known": {class: listingStructural}}, none, nil); !has(ps, "has no class or no reason") {
			t.Fatalf("problems = %v", ps)
		}
		if ps := problems(src, map[string]listingSite{"cmd/pilot/cmd/a.go::known": {class: listingUnmasked, reason: "reads a value"}}, none, nil); !has(ps, "does not name issue #455") {
			t.Fatalf("problems = %v", ps)
		}
	})
	t.Run("a checked site that does not call its check", func(t *testing.T) {
		checked := map[string]listingSite{"cmd/pilot/cmd/a.go::known": {class: listingChecked, reason: "r", calls: []string{"listingParseError"}}}
		if ps := problems(good, checked, none, nil); !has(ps, "does not call listingParseError") {
			t.Fatalf("problems = %v", ps)
		}
	})
	// Issue #455: every start passes its arguments through ansible.InventoryArgs (`--output
	// /dev/stdout`). The classified, otherwise clean starts below differ from the good one in that
	// alone, so what fires is the helper requirement and nothing else.
	t.Run("a classified start that execs ansible-inventory --list directly", func(t *testing.T) {
		for name, body := range map[string]string{
			"deployAnsibleCommand":     `deployAnsibleCommand(ctx, "ansible-inventory", "-i", inv, "--list")`,
			"exec.CommandContext":      `exec.CommandContext(ctx, "ansible-inventory", "-i", inv, "--list", "-e", "@vault")`,
			"exec.Command":             `exec.Command("ansible-inventory", "--host", host)`,
			"arguments from a slice":   `deployAnsibleCommand(ctx, "ansible-inventory", args...)`,
			"the helper's own spelled": `deployAnsibleCommand(ctx, "ansible-inventory", append(args, "--output", "/dev/stdout")...)`,
		} {
			src := map[string]string{"cmd/pilot/cmd/a.go": "package cmd\nfunc known() { " + body + " }\n"}
			if ps := problems(src, starts, none, nil); !has(ps, "cmd/pilot/cmd/a.go::known starts ansible-inventory with arguments of its own") {
				t.Errorf("%s: problems = %v", name, ps)
			}
		}
	})
	t.Run("the helper is called for something else, or its result is replaced", func(t *testing.T) {
		for name, body := range map[string]string{
			"another command is the start": `_ = ansible.InventoryArgs("-i", inv)
	deployAnsibleCommand(ctx, "ansible-inventory", "-i", inv, "--list")`,
			"the variable is reassigned": `args := ansible.InventoryArgs("-i", inv, "--list")
	args = []string{"-i", inv, "--list"}
	deployAnsibleCommand(ctx, "ansible-inventory", args...)`,
			"a second start next to a good one": `deployAnsibleCommand(ctx, "ansible-inventory", ansible.InventoryArgs("-i", inv, "--list")...)
	deployAnsibleCommand(ctx, "ansible-inventory", "-i", inv, "--host", "h")`,
			"another variable": `args := ansible.InventoryArgs("-i", inv, "--list")
	other := []string{"-i", inv}
	deployAnsibleCommand(ctx, "ansible-inventory", other...)
	_ = args`,
		} {
			src := map[string]string{"cmd/pilot/cmd/a.go": "package cmd\nfunc known() {\n\t" + body + "\n}\n"}
			if ps := problems(src, starts, none, nil); !has(ps, "cmd/pilot/cmd/a.go::known starts ansible-inventory with arguments of its own") {
				t.Errorf("%s: problems = %v", name, ps)
			}
		}
	})
	t.Run("the evidence controller's start without the helper", func(t *testing.T) {
		evidence := map[string]listingSite{"internal/evidence/c.go::(*Controller).list": {class: listingStructural, reason: "r"}}
		src := map[string]string{"internal/evidence/c.go": "package evidence\nfunc (c *Controller) list() { c.execute(\"inventory\", []string{\"-i\", c.inventory, \"--list\"}, &out, &errOut) }\n"}
		if ps := problems(src, evidence, none, nil); !has(ps, "internal/evidence/c.go::(*Controller).list starts ansible-inventory with arguments of its own") {
			t.Fatalf("problems = %v", ps)
		}
		fixed := map[string]string{"internal/evidence/c.go": "package evidence\nfunc (c *Controller) list() { c.execute(\"inventory\", ansible.InventoryArgs(\"-i\", c.inventory, \"--list\"), &out, &errOut) }\n"}
		if ps := problems(fixed, evidence, none, nil); len(ps) != 0 {
			t.Fatalf("the controller start through the helper is reported: %v", ps)
		}
	})
	t.Run("a start through the helper is clean in each way the repository writes it", func(t *testing.T) {
		for name, body := range map[string]string{
			"spread":                `deployAnsibleCommand(ctx, "ansible-inventory", ansible.InventoryArgs(args...)...)`,
			"spread of an append":   `deployAnsibleCommand(ctx, "ansible-inventory", ansible.InventoryArgs(append([]string{"-i", inv, "--list"}, extra...)...)...)`,
			"a variable":            "args := ansible.InventoryArgs(\"-i\", inv, \"--list\")\n\tdeployAnsibleCommand(ctx, \"ansible-inventory\", args...)",
			"a variable and append": "args := ansible.InventoryArgs(\"-i\", inv, \"--list\")\n\targs = append(args, \"-e\", \"@vault\")\n\texec.CommandContext(ctx, \"ansible-inventory\", args...)",
			"unqualified":           `deployAnsibleCommand(ctx, "ansible-inventory", InventoryArgs(args...)...)`,
		} {
			src := map[string]string{"cmd/pilot/cmd/a.go": "package cmd\nfunc known() {\n\t" + body + "\n}\n"}
			if ps := problems(src, starts, none, nil); len(ps) != 0 {
				t.Errorf("%s: problems = %v", name, ps)
			}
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
