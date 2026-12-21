package cmd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// G5 (issue #633, review of d3557493, findings F2/F4: the same class, §5.10): a value a
// remote edit session stored as an `!unsafe` literal is data in the file, and a reader that
// takes it out of the model (inventory.Parse, Host.AnsibleHost and friends) or out of
// `ansible-inventory --list` ({"__ansible_unsafe": ...}) and hands it to a place that
// evaluates text or writes it back without the tag washes it into a template. Every
// function of cmd/ and internal/ that reads one of those values is classified here, by what
// becomes of the value; a new reader fails the test until its author says, and a function
// that is classified "evaluated-sink" must call the one choke point of
// internal/ansibleliteral (ForEvaluation, VarForEvaluation or one of Host's *ForEvaluation).

type readerClass string

const (
	// rcEvaluatedSink: the value reaches something Ansible evaluates (an -e extra var, a
	// roster loaded with include_vars): it is taken through the choke point, which refuses
	// a template-shaped literal.
	rcEvaluatedSink readerClass = "evaluated-sink"
	// rcReLiteral: the value is copied into another file by a writer that keeps the tag
	// (a template-shaped copy is a literal whatever the trust of the session).
	rcReLiteral readerClass = "re-literal"
	// rcEditSession: an edit session changes the value in the model; it is written by
	// saveHostsWith, which applies the trust policy to what changed.
	rcEditSession readerClass = "edit-session"
	// rcModel: defines, parses or serializes the model itself, with its tag bits.
	rcModel readerClass = "model"
	// rcChokePoint: the helper everything else goes through.
	rcChokePoint readerClass = "choke-point"
	// rcFailClosed: a literal reads as unset or unusable (a type assertion to string, an
	// allowlist, a validator); nothing of it propagates.
	rcFailClosed readerClass = "fail-closed"
	// rcDisplay: shown to a person or a client, never handed on.
	rcDisplay readerClass = "display"
	// rcDial: an address or user a network or ssh client connects to; Ansible does not
	// template it.
	rcDial readerClass = "dial"
	// rcPath: a file path pilot opens.
	rcPath readerClass = "path"
	// rcLint: compared or validated, never handed on.
	rcLint readerClass = "lint"
	// rcSnapshot: copied into plan data pilot persists; it is not evaluated.
	rcSnapshot readerClass = "snapshot"
	// rcNamesOnly: reads host names, roles or keys, not a value.
	rcNamesOnly readerClass = "names-only"
	// rcNotAValue: the string is a variable NAME pilot itself sets, or a field label.
	rcNotAValue readerClass = "not-a-value"
)

type hostValueReader struct {
	class readerClass
	note  string
}

// hostValueReaders is "<file>::<function>" for every function of cmd/ and internal/ that
// reads one of the host values a literal can be stored in.
var hostValueReaders = map[string]hostValueReader{
	"cmd/pilot/cmd/deploy.go::autoFillFreeIPAClientHostsIntoRoster":                         {rcPath, ""},
	"cmd/pilot/cmd/deploy.go::autoFillFreeIPARosterFile":                                    {rcFailClosed, "reads a roster PATH with .(string): a wrapped literal is not a string and reads as unset, so it is never put into the -e freeipa_roster_file it emits"},
	"cmd/pilot/cmd/deploy.go::fqdnForGroupHost":                                             {rcEvaluatedSink, "the freeipa_domain it appends goes into an -e value: VarForEvaluation, and a refused domain keeps the plain address"},
	"cmd/pilot/cmd/deploy.go::parseGroupHostFromInventoryList":                              {rcEvaluatedSink, "the address becomes -e <var>=<host>: VarForEvaluation (F2)"},
	"cmd/pilot/cmd/deploy.go::resolveRosterAutoFillValue":                                   {rcFailClosed, "same .(string) read as autoFillFreeIPARosterFile"},
	"cmd/pilot/cmd/deploy.go::rosterCandidatePath":                                          {rcFailClosed, "same .(string) read as autoFillFreeIPARosterFile"},
	"cmd/pilot/cmd/deploy_completeness.go::ensureFreeIPARostersCurrentSnapshot":             {rcPath, ""},
	"cmd/pilot/cmd/deploy_completeness.go::validateDeploymentCompletenessSnapshot":          {rcLint, ""},
	"cmd/pilot/cmd/deploy_completeness.go::warnFreeIPARosterAdminDrift":                     {rcPath, ""},
	"cmd/pilot/cmd/deploy_dependency_plan.go::completeDependencyBindingVars":                {rcEvaluatedSink, "the provider address becomes -e <input>=<address>: VarForEvaluation (F2)"},
	"cmd/pilot/cmd/deploy_roster_references.go::precheckRosterReferences":                   {rcLint, ""},
	"cmd/pilot/cmd/deploy_topology_graph.go::expandIfSimplifiedHosts":                       {rcModel, ""},
	"cmd/pilot/cmd/edit.go::hostSummary":                                                    {rcDisplay, ""},
	"cmd/pilot/cmd/edit_actions_registry.go::editActionRegistry":                            {rcNotAValue, ""},
	"cmd/pilot/cmd/edit_automation_driver.go::automationDriver.setHostField":                {rcNotAValue, ""},
	"cmd/pilot/cmd/edit_literal.go::saveHostsWith":                                          {rcModel, ""},
	"cmd/pilot/cmd/edit_tui.go::autofixNFSRosterEntry":                                      {rcPath, ""},
	"cmd/pilot/cmd/edit_tui.go::hostMenuItems":                                              {rcDisplay, ""},
	"cmd/pilot/cmd/edit_tui.go::pushAddExtraVar":                                            {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui.go::pushAddExtraVarValue":                                       {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui.go::pushEditExtraVarValue":                                      {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui.go::pushExtraVarActionMenu":                                     {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui.go::pushExtraVarsMenu":                                          {rcDisplay, ""},
	"cmd/pilot/cmd/edit_tui.go::pushLoadOrInitHosts":                                        {rcModel, ""},
	"cmd/pilot/cmd/edit_tui.go::pushNFSRoleBootstrap":                                       {rcPath, ""},
	"cmd/pilot/cmd/edit_tui_dns.go::loadDNSHostvars":                                        {rcLint, ""},
	"cmd/pilot/cmd/edit_tui_dns.go::loadHostsFileForDNS":                                    {rcLint, ""},
	"cmd/pilot/cmd/edit_tui_freeipa_client.go::pushAnsibleHostFieldEdit":                    {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui_freeipa_client.go::pushFreeipaClientDNSReplaceConfirm":          {rcEditSession, ""},
	"cmd/pilot/cmd/edit_tui_groupvars.go::resolveSingleRoleHost":                            {rcReLiteral, "the address is copied into a group_vars line by autofillCrossRoleHostVars with derivedValuePolicy (a template-shaped copy is a literal)"},
	"cmd/pilot/cmd/edit_tui_groupvars.go::resolveSingleRoleHostEntry":                       {rcReLiteral, "see resolveSingleRoleHost"},
	"cmd/pilot/cmd/edit_tui_groupvars.go::tryLoadHostsFile":                                 {rcReLiteral, "loads the hosts file for resolveSingleRoleHost"},
	"cmd/pilot/cmd/edit_tui_hostvars.go::missingHostVarsKeys":                               {rcLint, ""},
	"cmd/pilot/cmd/edit_tui_internal_endpoints.go::loadIEPHostvars":                         {rcLint, ""},
	"cmd/pilot/cmd/edit_tui_roster_hosts.go::rosterHostChoices":                             {rcNamesOnly, ""},
	"cmd/pilot/cmd/edit_tui_vault.go::backfillVaultSkeletonKeys":                            {rcNamesOnly, ""},
	"cmd/pilot/cmd/edit_tui_vault_roster_sync.go::referencedRosterFiles":                    {rcPath, ""},
	"cmd/pilot/cmd/edit_workspace_plan.go::collectWorkspaceValidation":                      {rcLint, ""},
	"cmd/pilot/cmd/host_decommission.go::buildHostDecommissionProviders":                    {rcFailClosed, "ipa_client_fqdn is checked by providers.CanonicalFreeIPAFQDN (a template cannot pass) before any use"},
	"cmd/pilot/cmd/host_decommission_stage.go::loadHostDecommissionStageScope":              {rcNamesOnly, ""},
	"cmd/pilot/cmd/inventory.go::autoRegenerateInventoryFromHosts":                          {rcModel, ""},
	"cmd/pilot/cmd/inventory.go::writeMissingNFSRosterEntries":                              {rcPath, ""},
	"cmd/pilot/cmd/mcp_diagnose_evidence.go::collectDiagnoseIdentities":                     {rcDisplay, ""},
	"cmd/pilot/cmd/mcp_diagnose_raw_remote.go::rawInventoryResolver.ResolveHost":            {rcDial, ""},
	"cmd/pilot/cmd/mcp_diagnose_raw_remote.go::rawStringVar":                                {rcDial, ""},
	"cmd/pilot/cmd/mcp_diagnose_tools.go::discoverRosterFilePath":                           {rcFailClosed, ".(string) read: a wrapped literal reads as no roster, and rosterTemplateLiteralNote says why"},
	"cmd/pilot/cmd/mcp_diagnose_tools.go::rosterTemplateLiteralNote":                        {rcDisplay, ""},
	"cmd/pilot/cmd/mcp_edit_resources.go::buildInspectDNSZones":                             {rcDisplay, ""},
	"cmd/pilot/cmd/mcp_edit_resources.go::buildInspectHosts":                                {rcDisplay, ""},
	"cmd/pilot/cmd/mcp_edit_resources.go::buildInspectInternalEndpoints":                    {rcDisplay, ""},
	"cmd/pilot/cmd/minimal_workspace.go::prepareMinimalWorkspace":                           {rcModel, ""},
	"cmd/pilot/cmd/prometheus_annotation_labels.go::workspaceAnnotationKeys":                {rcNamesOnly, ""},
	"cmd/pilot/cmd/reconcile_golang.go::golangPreflightFor":                                 {rcFailClosed, ".(string) read: a wrapped literal reads as unset, with MissingNote in the message"},
	"cmd/pilot/cmd/reconcile_golang.go::inventoryCurrentWithHosts":                          {rcModel, ""},
	"cmd/pilot/cmd/workspace_completeness.go::checkInternalEndpointCompleteness":            {rcLint, ""},
	"cmd/pilot/cmd/workspace_completeness.go::checkRosterCompleteness":                      {rcPath, ""},
	"cmd/pilot/cmd/workspace_completeness.go::checkWorkspaceCompleteness":                   {rcLint, ""},
	"internal/accessgrants/drift.go::DriftProbe":                                            {rcNotAValue, ""},
	"internal/availability/probe.go::ResolveEndpoint":                                       {rcDial, ""},
	"internal/availability/probe.go::ResolveRuntimeHost":                                    {rcDial, ""},
	"internal/configpolicy/secrets.go::Policy.SensitiveKey":                                 {rcNotAValue, ""},
	"internal/decommission/execute.go::collectVerifications":                                {rcSnapshot, "see planFQDN"},
	"internal/decommission/finalizer.go::loadHostsFile":                                     {rcModel, ""},
	"internal/decommission/identity.go::bindPreviousRetirement":                             {rcFailClosed, "ipa_client_fqdn is checked by providers.CanonicalFreeIPAFQDN"},
	"internal/decommission/identity.go::planFQDN":                                           {rcSnapshot, "plan data carries no tag bits; the identity is the inventory name (a plain name, CheckNames) and the address only a last-resort fallback for an empty name"},
	"internal/decommission/identity.go::retainPlanFQDN":                                     {rcSnapshot, "see planFQDN"},
	"internal/decommission/planner.go::PlanHost":                                            {rcSnapshot, ""},
	"internal/decommission/planner.go::canonicalHostSnapshot":                               {rcSnapshot, ""},
	"internal/decommission/planner.go::canonicalInventoryHash":                              {rcSnapshot, ""},
	"internal/decommission/planner.go::providerFQDN":                                        {rcEvaluatedSink, "the host NAME is the identity; the address is only a fallback for an empty name and goes through AnsibleHostForEvaluation"},
	"internal/decommission/planner.go::snapshotHost":                                        {rcSnapshot, ""},
	"internal/decommission/references.go::discoverRosterFileFromHosts":                      {rcPath, ""},
	"internal/decommission/references.go::rosterPathFor":                                    {rcPath, ""},
	"internal/decommission/store.go::EncodePlanJSON":                                        {rcSnapshot, ""},
	"internal/delivery/preflight.go::validateInputType":                                     {rcLint, ""},
	"internal/diagnose/ansible_noise.go::AnsibleAutomationUsers":                            {rcDisplay, ""},
	"internal/diagnose/dns_architecture.go::buildProviderPool":                              {rcDisplay, ""},
	"internal/diagnose/dns_architecture.go::buildResolver":                                  {rcDisplay, ""},
	"internal/diagnose/dns_architecture.go::tierAddr":                                       {rcDisplay, ""},
	"internal/evidence/controller.go::Controller.PrepareInventory":                          {rcFailClosed, "a strict allowlist of each var: a wrapped literal is not the string it needs and the inventory is unsupported"},
	"internal/freeipa/capabilities.go::ProbeCapabilities":                                   {rcNotAValue, ""},
	"internal/freeipa/probe.go::runEverAppliedProbe":                                        {rcNotAValue, ""},
	"internal/inventory/freeipa_dns_manifest.go::resolveRecordValues":                       {rcLint, ""},
	"internal/inventory/freeipa_dns_validate.go::checkDNSTargetResolution":                  {rcLint, ""},
	"internal/inventory/internal_endpoint_manifest.go::resolveTargetLike":                   {rcLint, ""},
	"internal/inventory/inventory.go::Generate":                                             {rcModel, ""},
	"internal/inventory/inventory.go::Lint":                                                 {rcLint, ""},
	"internal/inventory/inventory.go::Parse":                                                {rcModel, ""},
	"internal/inventory/inventory.go::deriveFreeIPAReplicaRosterSource":                     {rcModel, ""},
	"internal/inventory/literal.go::CheckNames":                                             {rcModel, ""},
	"internal/inventory/literal.go::Host.AnsibleHostForEvaluation":                          {rcChokePoint, ""},
	"internal/inventory/literal.go::Host.AnsibleUserForEvaluation":                          {rcChokePoint, ""},
	"internal/inventory/literal.go::Host.ExtraForEvaluation":                                {rcChokePoint, ""},
	"internal/inventory/literal.go::Host.SSHKeyFileForEvaluation":                           {rcChokePoint, ""},
	"internal/inventory/literal.go::HostsFile.slots":                                        {rcModel, ""},
	"internal/inventory/render.go::Render":                                                  {rcModel, ""},
	"internal/inventory/roster_freeipa_client_autofill.go::missingFreeIPAClientRosterHosts": {rcEvaluatedSink, "the address becomes a roster ip_address that include_vars evaluates: AnsibleHostForEvaluation (F4)"},
	"internal/inventory/ssh_recording.go::lintSSHRecording":                                 {rcLint, ""},
	"internal/mcpremote/validate.go::CheckHostsEnv":                                         {rcNamesOnly, ""},
	"internal/networkcheck/inventory.go::ResolvedInventory.HostAddr":                        {rcDial, ""},
	"internal/networkcheck/inventory.go::ResolvedInventory.HostVar":                         {rcDial, ""},
	"internal/outbound/projection.go::buildInventoryHosts":                                  {rcDisplay, ""},
	"internal/outbound/projection_roster.go::ResolveRosterSource":                           {rcFailClosed, ".(string) read of a roster path"},
	"internal/sshdial/hostvars.go::TargetFromHostVars":                                      {rcDial, ""},
}

// evaluationHelpers are the names whose call makes a function an honest evaluated-sink.
var evaluationHelpers = map[string]bool{
	"ForEvaluation": true, "VarForEvaluation": true, "AnsibleHostForEvaluation": true,
	"AnsibleUserForEvaluation": true, "SSHKeyFileForEvaluation": true, "ExtraForEvaluation": true,
}

var (
	readerFields = map[string]bool{"AnsibleHost": true, "AnsibleUser": true, "SSHKeyFile": true, "Extra": true,
		"AnsibleHostForEvaluation": true, "AnsibleUserForEvaluation": true, "SSHKeyFileForEvaluation": true, "ExtraForEvaluation": true}
	readerLiteralHelpers = map[string]bool{"StringVar": true, "PlainValue": true, "Unwrap": true, "VarForEvaluation": true,
		"ForEvaluation": true, "IsTemplateLiteral": true, "MissingNote": true}
	readerKeyNames = map[string]bool{"ansible_host": true, "ansible_user": true, "ansible_ssh_private_key_file": true, "freeipa_roster_file": true}
)

// hostValueReadersIn returns, for every function of the given sources (name -> text) or of
// the cmd/ and internal/ trees under root when src is nil, the set of triggers it contains.
func hostValueReadersIn(t *testing.T, root string, src map[string]string) map[string]map[string]bool {
	t.Helper()
	out := map[string]map[string]bool{}
	scan := func(rel string, f *ast.File) {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				switch rt := fd.Recv.List[0].Type.(type) {
				case *ast.StarExpr:
					if id, ok := rt.X.(*ast.Ident); ok {
						name = id.Name + "." + name
					}
				case *ast.Ident:
					name = rt.Name + "." + name
				}
			}
			hits := map[string]bool{}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if readerFields[x.Sel.Name] {
						hits["."+x.Sel.Name] = true
					}
					if id, ok := x.X.(*ast.Ident); ok {
						if id.Name == "inventory" && x.Sel.Name == "Parse" {
							hits["inventory.Parse"] = true
						}
						if id.Name == "ansibleliteral" && readerLiteralHelpers[x.Sel.Name] {
							hits["ansibleliteral."+x.Sel.Name] = true
						}
					}
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "Parse" && strings.HasPrefix(rel, "internal/inventory/") {
						hits["Parse"] = true
					}
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						for k := range readerKeyNames {
							if x.Value == `"`+k+`"` {
								hits[`"`+k+`"`] = true
							}
						}
					}
				}
				return true
			})
			if len(hits) > 0 {
				out[rel+"::"+name] = hits
			}
		}
	}
	fset := token.NewFileSet()
	if src != nil {
		for name, text := range src {
			f, err := parser.ParseFile(fset, name, text, 0)
			if err != nil {
				t.Fatal(err)
			}
			scan(name, f)
		}
		return out
	}
	for _, d := range []string{"cmd", "internal"} {
		err := filepath.Walk(filepath.Join(root, d), func(p string, fi os.FileInfo, err error) error {
			if err != nil || fi.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/ansibleliteral/") {
				return nil // the choke point itself
			}
			f, perr := parser.ParseFile(fset, p, nil, 0)
			if perr != nil {
				return perr
			}
			scan(rel, f)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// readerProblems is what is wrong with the table for the readers found.
func readerProblems(table map[string]hostValueReader, found map[string]map[string]bool) []string {
	var problems []string
	for key, hits := range found {
		entry, ok := table[key]
		if !ok {
			var hs []string
			for h := range hits {
				hs = append(hs, h)
			}
			sort.Strings(hs)
			problems = append(problems, key+" reads a host value ("+strings.Join(hs, " ")+") and is not classified: say what becomes of the value (hostValueReaders)")
			continue
		}
		if entry.class == rcEvaluatedSink || entry.class == rcChokePoint {
			calls := false
			for h := range hits {
				if evaluationHelpers[strings.TrimPrefix(strings.TrimPrefix(h, "ansibleliteral."), ".")] {
					calls = true
				}
			}
			if !calls {
				problems = append(problems, key+" is classified "+string(entry.class)+" but does not call the evaluation choke point (ForEvaluation, VarForEvaluation, Host.*ForEvaluation)")
			}
		}
		if entry.class == rcEvaluatedSink && entry.note == "" {
			problems = append(problems, key+" is an evaluated-sink without a note saying what it hands on")
		}
	}
	for key := range table {
		if _, ok := found[key]; !ok {
			problems = append(problems, key+" is in hostValueReaders but no longer reads a host value: remove the entry")
		}
	}
	sort.Strings(problems)
	return problems
}

// TestRegression_EveryReaderOfAHostValueIsClassified (G5): see the top of this file.
func TestRegression_EveryReaderOfAHostValueIsClassified(t *testing.T) {
	found := hostValueReadersIn(t, repoRootForTest(t), nil)
	if len(found) < 80 {
		t.Fatalf("only %d readers found: the scan does not see the real tree", len(found))
	}
	if problems := readerProblems(hostValueReaders, found); len(problems) > 0 {
		t.Fatalf("the classification of the readers of host values (host_value_readers_guard_test.go) is out of date:\n  %s", strings.Join(problems, "\n  "))
	}
	classes := map[readerClass]int{}
	for _, e := range hostValueReaders {
		classes[e.class]++
	}
	for _, c := range []readerClass{rcEvaluatedSink, rcReLiteral, rcFailClosed, rcDial, rcDisplay} {
		if classes[c] == 0 {
			t.Errorf("no reader is classified %s: the table is not describing the tree", c)
		}
	}
}

func TestHostValueReaderGuardFires(t *testing.T) {
	src := map[string]string{
		"cmd/x/new.go": `package x
import "github.com/kjelly/pilot/internal/inventory"
func brandNew(h inventory.Host) string { return h.AnsibleHost }
func viaList(v map[string]any) any { return v["ansible_host"] }
func parses(b []byte) { inventory.Parse(b) }
func washes(h inventory.Host) string { return h.AnsibleUser }
func clean() {}
`,
	}
	found := hostValueReadersIn(t, "", src)
	for _, want := range []string{"cmd/x/new.go::brandNew", "cmd/x/new.go::viaList", "cmd/x/new.go::parses", "cmd/x/new.go::washes"} {
		if found[want] == nil {
			t.Fatalf("the scan did not find %s: %v", want, found)
		}
	}
	if found["cmd/x/new.go::clean"] != nil {
		t.Fatal("the scan flagged a function that reads nothing")
	}
	table := map[string]hostValueReader{
		"cmd/x/new.go::brandNew": {rcDisplay, ""},
		"cmd/x/new.go::viaList":  {rcEvaluatedSink, "claims to be an evaluated sink"},
		"cmd/x/new.go::parses":   {rcModel, ""},
		"cmd/x/gone.go::removed": {rcDisplay, ""},
	}
	problems := strings.Join(readerProblems(table, found), "\n")
	for _, want := range []string{
		"cmd/x/new.go::washes reads a host value",            // unclassified
		"cmd/x/new.go::viaList is classified evaluated-sink", // claims the choke point and does not call it
		"cmd/x/gone.go::removed is in hostValueReaders",      // stale
	} {
		if !strings.Contains(problems, want) {
			t.Errorf("the guard did not report %q:\n%s", want, problems)
		}
	}
	if strings.Contains(problems, "brandNew") || strings.Contains(problems, "parses") {
		t.Errorf("the guard reported a correctly classified reader:\n%s", problems)
	}
	// An evaluated-sink that does call the helper, with a note, is fine.
	good := map[string]map[string]bool{"cmd/x/ok.go::f": {"ansibleliteral.VarForEvaluation": true}}
	if p := readerProblems(map[string]hostValueReader{"cmd/x/ok.go::f": {rcEvaluatedSink, "hands the address to -e"}}, good); len(p) != 0 {
		t.Errorf("a correct evaluated-sink was reported: %v", p)
	}
}
