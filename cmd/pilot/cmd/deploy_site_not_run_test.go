package cmd

// Issue #367: a site-wide `pilot deploy` silently skipped an inventory-assigned
// host role that playbooks/site.yml does not import (agent-controller and
// pilot-access-target-policy when the Issue was filed; agent-controller has
// been imported since the remaining scope of #362, see
// site_yml_agent_controller_test.go). The skip is right (9550b38a); what was missing
// is any word about it. These tests drive the real contracts/ catalog, the
// real playbooks/site.yml and the real cobra entry, with a fake
// ansible-inventory/ansible that answers from a group table and a fake
// ansible-playbook that records its argv.
//
//	T1  siteRolesNotRun on the real catalog (pure)
//	T2  --limit scope: the operator's, not the dependency-expanded one
//	T3  the selection, tags and --limit argv are unchanged by the assignments
//	T4  `pilot deploy` through cobra prints the list, records it, changes nothing else
//	T5  the list has one source: siteYMLStandaloneComponents and the real validators

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/inventory"
	"github.com/kjelly/pilot/internal/store"
)

const siteNotRunHeading = "下列 inventory 已指定的主機角色不在 playbooks/site.yml 裡"

func notRunByComponent(list []siteRoleNotRun) map[string]siteRoleNotRun {
	out := make(map[string]siteRoleNotRun, len(list))
	for _, entry := range list {
		out[entry.Component] = entry
	}
	return out
}

func notRunComponents(list []siteRoleNotRun) []string {
	ids := make([]string, 0, len(list))
	for _, entry := range list {
		ids = append(ids, entry.Component)
	}
	return ids
}

func hostSet(hosts ...string) map[string]bool {
	set := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		set[host] = true
	}
	return set
}

// ---- T1: the pure function on the real catalog -----------------------------

func TestSiteRolesNotRun_RealCatalog(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)
	imported, err := siteYMLImportedPlaybooks()
	if err != nil {
		t.Fatal(err)
	}
	// The two components of the Issue are pinned as "not imported" here, so
	// this test keeps describing them although agent-controller has joined
	// site.yml (#362); TestSiteRolesNotRun_HasOneSource is what follows the
	// real file.
	imported = maps.Clone(imported)
	for _, id := range []string{"agent-controller", "pilot-access-target-policy"} {
		component, ok := catalog.Component(id)
		if !ok {
			t.Fatalf("contract %q missing", id)
		}
		delete(imported, component.Playbooks.Apply)
	}
	everyone := hostSet("h1", "h2", "h3", "ipa1")
	// "all" is in the table on purpose: every host is in the pseudo-role, and
	// freeipa-ca-trust (role all, not in site.yml) must still never be listed.
	assigned := map[string][]string{
		"all":                        {"h1", "h2", "h3", "ipa1"},
		"freeipa-server":             {"ipa1"},
		"pilot-access-target-policy": {"h1"},
		"agent-controller":           {"h2"},
	}

	t.Run("assigned hosts are listed with the command that applies them", func(t *testing.T) {
		got := siteRolesNotRun(catalog, imported, assigned, everyone)
		want := []siteRoleNotRun{
			{Component: "agent-controller", Role: "agent-controller", Hosts: []string{"h2"}, Apply: "pilot deploy --component agent-controller --show-experimental"},
			{Component: "pilot-access-target-policy", Role: "pilot-access-target-policy", Hosts: []string{"h1"}, Apply: "pilot deploy --component pilot-access-target-policy"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("siteRolesNotRun =\n  %+v\nwant\n  %+v", got, want)
		}
	})

	t.Run("a role no host has is not listed", func(t *testing.T) {
		got := siteRolesNotRun(catalog, imported, map[string][]string{
			"all":            {"h1", "h2", "h3", "ipa1"},
			"freeipa-server": {"ipa1"},
			"reverse-proxy":  {"h1"},
		}, everyone)
		if len(got) != 0 {
			t.Fatalf("nothing is assigned, but siteRolesNotRun = %+v", got)
		}
	})

	t.Run("only hosts in scope are listed", func(t *testing.T) {
		got := siteRolesNotRun(catalog, imported, assigned, hostSet("h1"))
		if ids := notRunComponents(got); !slices.Equal(ids, []string{"pilot-access-target-policy"}) {
			t.Fatalf("scope {h1}: listed %v, want only pilot-access-target-policy (agent-controller is on h2)", ids)
		}
		if got := siteRolesNotRun(catalog, imported, assigned, hostSet("h3")); len(got) != 0 {
			t.Fatalf("scope {h3} holds no assigned host, but listed %+v", got)
		}
	})

	t.Run("hosts are deduplicated and sorted", func(t *testing.T) {
		got := siteRolesNotRun(catalog, imported, map[string][]string{
			"pilot-access-target-policy": {"h3", "h1", "h3", "h2"},
		}, everyone)
		if len(got) != 1 || !slices.Equal(got[0].Hosts, []string{"h1", "h2", "h3"}) {
			t.Fatalf("hosts = %+v, want [h1 h2 h3]", got)
		}
	})

	t.Run("freeipa-ca-trust has role all and is never listed", func(t *testing.T) {
		component, ok := catalog.Component("freeipa-ca-trust")
		if !ok || component.Role != "all" || imported[component.Playbooks.Apply] {
			t.Fatalf("premise: freeipa-ca-trust must be a role-all component site.yml does not import (found=%v role=%q)", ok, component.Role)
		}
		for _, limit := range []map[string]bool{everyone, hostSet("h1")} {
			if _, listed := notRunByComponent(siteRolesNotRun(catalog, imported, assigned, limit))["freeipa-ca-trust"]; listed {
				t.Fatalf("freeipa-ca-trust listed for scope %v although its role is the all pseudo-role", limit)
			}
		}
	})

	t.Run("a role site.yml runs for the host keeps its day-2 reconcilers off the list", func(t *testing.T) {
		got := siteRolesNotRun(catalog, imported, map[string][]string{
			"all":            {"ipa1"},
			"freeipa-server": {"ipa1"},
		}, hostSet("ipa1"))
		listed := notRunByComponent(got)
		for _, id := range []string{"freeipa-identity", "freeipa-dns", "internal-endpoint"} {
			component, _ := catalog.Component(id)
			if component.Role != "freeipa-server" || imported[component.Playbooks.Apply] {
				t.Fatalf("premise: %s must share role freeipa-server and stay out of site.yml", id)
			}
			if _, ok := listed[id]; ok {
				t.Errorf("%s listed for freeipa-server@ipa1: site.yml does run freeipa-server there, so this is not an assigned role the run skipped", id)
			}
		}
		if len(got) != 0 {
			t.Errorf("a plain FreeIPA primary has nothing site.yml skips, but listed %v", notRunComponents(got))
		}
	})

	t.Run("roles of their own that site.yml does not run are listed with pilot reconcile", func(t *testing.T) {
		got := notRunByComponent(siteRolesNotRun(catalog, imported, map[string][]string{
			"freeipa-realm-replacement": {"h3"},
			"pilot-gateway-scope":       {"h3"},
		}, everyone))
		for id, command := range map[string]string{
			"freeipa-realm-replacement": "pilot reconcile --component freeipa-realm-replacement",
			"pilot-gateway-scope":       "pilot reconcile --component pilot-gateway-scope",
		} {
			if got[id].Apply != command || !slices.Equal(got[id].Hosts, []string{"h3"}) {
				t.Errorf("%s = %+v, want hosts [h3] and %q", id, got[id], command)
			}
		}
	})

	t.Run("a component the import list lacks is listed", func(t *testing.T) {
		component, ok := catalog.Component("reverse-proxy")
		if !ok || !imported[component.Playbooks.Apply] {
			t.Fatalf("premise: reverse-proxy must be imported by the real site.yml")
		}
		groups := map[string][]string{"all": {"h1"}, "reverse-proxy": {"h1"}}
		if got := siteRolesNotRun(catalog, imported, groups, everyone); len(got) != 0 {
			t.Fatalf("with the real imports reverse-proxy runs, but listed %v", notRunComponents(got))
		}
		without := make(map[string]bool, len(imported))
		for playbook := range imported {
			without[playbook] = playbook != component.Playbooks.Apply
		}
		got := siteRolesNotRun(catalog, without, groups, everyone)
		want := []siteRoleNotRun{{Component: "reverse-proxy", Role: "reverse-proxy", Hosts: []string{"h1"}, Apply: "pilot deploy --component reverse-proxy"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("with reverse-proxy's import removed: %+v, want %+v (Site.Include does not exempt an unimported component)", got, want)
		}
	})
}

// ---- T2: --limit scope ------------------------------------------------------

// siteNotRunProviderHostComponent is the unrun component T2 puts on the
// provider host: agent-controller, the Issue's case, while site.yml does not
// import it. Now that it does (#362), pilot-gateway-scope, a CLI backend with
// a role of its own that never joins site.yml, keeps the two-hop shape.
func siteNotRunProviderHostComponent(t *testing.T, catalog contract.Catalog) string {
	t.Helper()
	roleLevel := siteNotRunRoleLevelStandalone(t, catalog)
	for _, id := range []string{"agent-controller", "pilot-gateway-scope"} {
		if slices.Contains(roleLevel, id) {
			return id
		}
	}
	t.Fatalf("no role-level standalone component to put on the provider host: %v", roleLevel)
	return ""
}

// siteNotRunTwoHopInventory: c1 is a freeipa-client (its required provider,
// freeipa-server, lives on ipa1, so a --limit c1 deploy pulls ipa1 in by
// dependency, as day2RolesInventory's c1 does) and also carries
// pilot-access-target-policy; ipa1 carries providerComponent's role.
func siteNotRunTwoHopInventory(t *testing.T, catalog contract.Catalog) (groups map[string][]string, providerComponent string) {
	t.Helper()
	providerComponent = siteNotRunProviderHostComponent(t, catalog)
	component, _ := catalog.Component(providerComponent)
	return map[string][]string{
		"freeipa-server":             {"ipa1"},
		"freeipa-client":             {"c1"},
		"pilot-access-target-policy": {"c1"},
		component.Role:               {"ipa1"},
	}, providerComponent
}

func TestSiteRolesNotRun_LimitIsTheOperatorsNotTheDependencyExpandedScope(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)
	twoHop, provider := siteNotRunTwoHopInventory(t, catalog)
	installFakeInventoryTools(t, twoHop)
	ctx := context.Background()

	report := func(limit string) map[string]siteRoleNotRun {
		t.Helper()
		list, err := siteRolesNotRunInScope(ctx, catalog, "inventory.yml", limit)
		if err != nil {
			t.Fatalf("siteRolesNotRunInScope(limit=%q): %v", limit, err)
		}
		return notRunByComponent(list)
	}

	t.Run("--limit c1 expands to ipa1 but reports only c1", func(t *testing.T) {
		scenario := runDay2Scenario(t, catalog, "c1")
		if !scenario.expanded || !slices.Contains(scenario.hosts, "ipa1") {
			t.Fatalf("premise: --limit c1 must pull the provider host ipa1 in by dependency; hosts=%v expanded=%v", scenario.hosts, scenario.expanded)
		}
		got := report("c1")
		if len(got) != 1 || !slices.Equal(got["pilot-access-target-policy"].Hosts, []string{"c1"}) {
			t.Fatalf("--limit c1: reported %+v, want only pilot-access-target-policy@c1: ipa1 is in the run only because freeipa-client needs it, the operator did not scope it", got)
		}
	})

	t.Run("--limit ipa1 reports only ipa1", func(t *testing.T) {
		scenario := runDay2Scenario(t, catalog, "ipa1")
		if slices.Contains(scenario.hosts, "c1") {
			t.Fatalf("premise: --limit ipa1 stays on ipa1, hosts=%v", scenario.hosts)
		}
		got := report("ipa1")
		if len(got) != 1 || !slices.Equal(got[provider].Hosts, []string{"ipa1"}) {
			t.Fatalf("--limit ipa1: reported %+v, want only %s@ipa1", got, provider)
		}
	})

	t.Run("no --limit reports both", func(t *testing.T) {
		got := report("")
		if len(got) != 2 || !slices.Equal(got["pilot-access-target-policy"].Hosts, []string{"c1"}) || !slices.Equal(got[provider].Hosts, []string{"ipa1"}) {
			t.Fatalf("no limit: reported %+v, want pilot-access-target-policy@c1 and %s@ipa1", got, provider)
		}
	})

	t.Run("a limit holding neither host reports nothing", func(t *testing.T) {
		installFakeInventoryTools(t, map[string][]string{
			"freeipa-server":             {"ipa1"},
			"freeipa-client":             {"c1"},
			"pilot-access-target-policy": {"c1"},
			"reverse-proxy":              {"r1"},
		})
		if got := report("r1"); len(got) != 0 {
			t.Fatalf("--limit r1: reported %+v, want nothing", got)
		}
	})
}

// ---- T3: the selection does not change --------------------------------------

// siteSelection is everything a site-wide, --limit-ed run hands to Ansible
// from the selection code, or why it could not: what the report must never
// move.
type siteSelection struct {
	components  map[string][]string // componentsForPlaybook by --tags
	err         string
	applied     []string
	selected    []string
	hosts       []string
	expanded    bool
	limit       string
	applyTags   string
	verifyTags  string
	resolvedErr string
}

func selectionOf(t *testing.T, catalog contract.Catalog, limit string) siteSelection {
	t.Helper()
	ctx := context.Background()
	out := siteSelection{components: map[string][]string{}}
	for _, tags := range []string{"", "freeipa", "reverse-proxy"} {
		list, err := componentsForPlaybook(ctx, catalog, "playbooks/site.yml", "inventory.yml", limit, tags, nil)
		if err != nil {
			out.components[tags] = []string{"error: " + err.Error()}
			continue
		}
		out.components[tags] = list
	}
	components, err := componentsForPlaybook(ctx, catalog, "playbooks/site.yml", "inventory.yml", limit, "", nil)
	if err != nil {
		out.err = err.Error()
		return out
	}
	applied, selected, _, hosts, expanded, err := resolveDeploymentScope(ctx, catalog, components, "inventory.yml", limit, nil, true)
	if err != nil {
		out.resolvedErr = err.Error()
		return out
	}
	tagScopes := effectiveDeploymentTagScopes("playbooks/site.yml", "", applied, selected, expanded)
	out.applied, out.selected, out.hosts, out.expanded = contractIDs(applied), contractIDs(selected), hosts, expanded
	out.limit = effectiveDeploymentLimit("playbooks/site.yml", limit, hosts, hosts, expanded)
	out.applyTags, out.verifyTags = tagScopes.Apply, tagScopes.Verification
	return out
}

// The assignments add no component, host, tag or --limit to what a site-wide
// run selects, with and without a --limit, including a host that carries only
// a role site.yml does not run.
func TestSiteRolesNotRun_SelectionIsUnchangedByTheAssignments(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)

	base := func() map[string][]string {
		groups := day2RolesInventory()
		groups["reverse-proxy"] = []string{"r1"}
		return groups
	}
	// "misc" is no contract role: h9 exists in the inventory either way.
	baseline := base()
	baseline["misc"] = []string{"h9"}

	// The components site.yml does not run, among the ones this test assigns:
	// pilot-access-target-policy and pilot-gateway-scope (agent-controller
	// while it is not imported, which it is not any more since #362).
	roleLevel := siteNotRunRoleLevelStandalone(t, catalog)
	var unrunIDs []string
	withUnrun, hostOnlyUnrun := base(), base()
	for _, id := range []string{"agent-controller", "pilot-access-target-policy", "pilot-gateway-scope"} {
		if !slices.Contains(roleLevel, id) {
			continue
		}
		component, _ := catalog.Component(id)
		unrunIDs = append(unrunIDs, id)
		withUnrun[component.Role] = []string{"ipa1"}
		if id == "pilot-access-target-policy" {
			withUnrun[component.Role] = []string{"c1", "r1"}
		}
		hostOnlyUnrun[component.Role] = []string{"h9"}
	}
	if len(unrunIDs) < 2 {
		t.Fatalf("this test needs at least two role-level standalone components to assign, got %v", unrunIDs)
	}

	limits := []string{"", "c1", "ipa1", "ipa2", "r1", "h9", "c1,ipa1", "all"}

	for _, variant := range []struct {
		name   string
		groups map[string][]string
	}{
		{"unrun roles on hosts that also run imported roles", withUnrun},
		{"a host that carries only unrun roles", hostOnlyUnrun},
	} {
		for _, limit := range limits {
			t.Run(fmt.Sprintf("%s/limit=%q", variant.name, limit), func(t *testing.T) {
				installFakeInventoryTools(t, baseline)
				want := selectionOf(t, catalog, limit)
				installFakeInventoryTools(t, variant.groups)
				got := selectionOf(t, catalog, limit)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("assigning roles site.yml does not run changed what a site-wide run selects:\n with    %+v\n without %+v", got, want)
				}
				for _, id := range unrunIDs {
					for _, ids := range [][]string{got.applied, got.selected, got.components[""], got.components["freeipa"]} {
						if slices.Contains(ids, id) {
							t.Errorf("%s was selected although site.yml has no play for it: %v", id, ids)
						}
					}
				}
			})
		}
	}

	// Non-vacuity: the comparison above is over real selections.
	installFakeInventoryTools(t, baseline)
	if got := selectionOf(t, catalog, "c1"); !slices.Contains(got.applied, "freeipa-client") || !got.expanded || got.applyTags == "" {
		t.Fatalf("the baseline --limit c1 selection is empty or unexpanded, the comparison would be vacuous: %+v", got)
	}
}

// ---- T4: the real entry -----------------------------------------------------

// siteNotRunRoleLevelStandalone is what a site-wide run can list for hosts that
// carry roles: the role-level subset of siteYMLStandaloneComponents (the
// standalone components whose role no imported component has). Deriving the
// CLI tests' expectation from it means importing agent-controller (#362) moved
// that component out of the expectation instead of breaking the test.
// pilot-access-target-policy has to stay in it, or the derivation proved
// nothing.
func siteNotRunRoleLevelStandalone(t *testing.T, catalog contract.Catalog) []string {
	t.Helper()
	imported, err := siteYMLImportedPlaybooks()
	if err != nil {
		t.Fatal(err)
	}
	importedRoles := map[string]bool{}
	for _, component := range catalog.Components() {
		if imported[component.Playbooks.Apply] {
			importedRoles[component.Role] = true
		}
	}
	var ids []string
	for id := range siteYMLStandaloneComponents {
		component, ok := catalog.Component(id)
		if !ok {
			t.Fatalf("siteYMLStandaloneComponents lists %q, which is not a contract", id)
		}
		if !importedRoles[component.Role] {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if !slices.Contains(ids, "pilot-access-target-policy") {
		t.Fatalf("pilot-access-target-policy must be a role-level standalone component, got %v", ids)
	}
	return ids
}

type siteCLIRun struct {
	out       string
	err       error
	playbooks []string // ansible-playbook argv lines, the workspace replaced by <ws>
	env       *siteNotRunEnv
}

type siteNotRunEnv struct {
	ws, inv, argsLog string
}

// newSiteNotRunEnv wires PILOT_ROOT to the repository (real catalog, real
// site.yml), a fake ansible-inventory/ansible answering from groups, a fake
// ansible-playbook that records its argv and prints a PLAY RECAP, a private
// data dir, and a workspace whose .vault/main.yaml holds a generated
// placeholder for every key the roles of vaultFor need (the same file for the
// assigned and the unassigned run, so the vault -e argument does not differ).
func newSiteNotRunEnv(t *testing.T, groups, vaultFor map[string][]string) *siteNotRunEnv {
	t.Helper()
	t.Setenv("PILOT_ROOT", repoRootForTest(t))
	installFakeInventoryTools(t, groups)

	ws := t.TempDir()
	inv := filepath.Join(ws, "inventory.yml")
	if err := os.WriteFile(inv, []byte("all:\n  hosts: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var roles []string
	for role, hosts := range vaultFor {
		if len(hosts) > 0 {
			roles = append(roles, role)
		}
	}
	sort.Strings(roles)
	var vault strings.Builder
	placeholder := lintRunSentinel(t)
	for _, key := range inventory.ExpectedVaultKeysForRoles(roles) {
		vault.WriteString(key + ": " + placeholder + "\n")
	}
	if vault.Len() > 0 {
		if err := os.MkdirAll(filepath.Join(ws, ".vault"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, ".vault", "main.yaml"), []byte(vault.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	argsLog := filepath.Join(t.TempDir(), "calls")
	bin := t.TempDir()
	script, err := os.ReadFile(writeArgsFixture(t, argsLog))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "ansible-playbook"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	t.Setenv("PILOT_DATA_DIR", t.TempDir())
	oldData := dataDir
	dataDir = ""
	t.Cleanup(func() { dataDir = oldData })
	stubDeploymentAvailabilityAllReachable(t)
	return &siteNotRunEnv{ws: ws, inv: inv, argsLog: argsLog}
}

// siteCLI runs `pilot deploy --dir <ws> --stage sandbox <args>` (no
// --component: the site-wide route) through the registered cobra command.
func siteCLI(t *testing.T, groups, vaultFor map[string][]string, args ...string) siteCLIRun {
	t.Helper()
	env := newSiteNotRunEnv(t, groups, vaultFor)
	out, err := executeSelectedDeployCLI(t, append([]string{"--dir", env.ws, "--stage", "sandbox"}, args...)...)
	run := siteCLIRun{out: out, err: err, env: env}
	if data, readErr := os.ReadFile(env.argsLog); readErr == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if line != "" {
				run.playbooks = append(run.playbooks, strings.ReplaceAll(line, env.ws, "<ws>"))
			}
		}
	}
	return run
}

// notRunBlocks returns every printed block as its lines (the indented lines
// after the heading), so a test can tell what the block itself lists from
// what the rest of the output (the topology graph, the plan) mentions.
func notRunBlocks(out string) [][]string {
	var blocks [][]string
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		if !strings.Contains(lines[i], siteNotRunHeading) {
			continue
		}
		var block []string
		for i+1 < len(lines) && strings.HasPrefix(lines[i+1], "  ") {
			i++
			block = append(block, lines[i])
		}
		blocks = append(blocks, block)
	}
	return blocks
}

// siteNotRunCLIInventory: h1 runs reverse-proxy (an imported component with no
// dependencies and no required inputs) and carries pilot-access-target-policy,
// h2 carries only roles site.yml does not run. agent-controller would join h2
// while it was a role-level standalone component (it is not since #362).
// expected is what the report must list: component -> hosts.
func siteNotRunCLIInventory(t *testing.T, catalog contract.Catalog) (groups map[string][]string, expected map[string][]string) {
	t.Helper()
	derived := siteNotRunRoleLevelStandalone(t, catalog)
	groups = map[string][]string{"reverse-proxy": {"h1"}, "pilot-access-target-policy": {"h1", "h2"}}
	expected = map[string][]string{"pilot-access-target-policy": {"h1", "h2"}}
	if slices.Contains(derived, "agent-controller") {
		groups["agent-controller"] = []string{"h2"}
		expected["agent-controller"] = []string{"h2"}
	}
	return groups, expected
}

// withoutAssignments is groups with every unrunRoles host moved to a role that
// is no contract's: the hosts exist either way, only the assignment is missing.
func withoutAssignments(groups map[string][]string, unrunRoles ...string) map[string][]string {
	out := map[string][]string{"misc": {}}
	for role, hosts := range groups {
		if slices.Contains(unrunRoles, role) {
			out["misc"] = append(out["misc"], hosts...)
			continue
		}
		out[role] = hosts
	}
	return out
}

func expectedBlockLines(catalog contract.Catalog, expected map[string][]string, limitHosts map[string]bool) []string {
	var ids []string
	for id := range expected {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var lines []string
	for _, id := range ids {
		var hosts []string
		for _, host := range expected[id] {
			if limitHosts == nil || limitHosts[host] {
				hosts = append(hosts, host)
			}
		}
		if len(hosts) == 0 {
			continue
		}
		component, _ := catalog.Component(id)
		lines = append(lines,
			fmt.Sprintf("  - 主機 %s：角色 %s（元件 %s）", strings.Join(hosts, ", "), component.Role, id),
			"      要套用請另外執行："+standaloneApplyCommand(catalog, id))
	}
	return lines
}

func TestDeploySiteWideListsRolesSiteYMLDoesNotRun_CLI(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)
	groups, expected := siteNotRunCLIInventory(t, catalog)
	unrunRoles := []string{"pilot-access-target-policy", "agent-controller"}
	baseline := withoutAssignments(groups, unrunRoles...)

	cases := []struct {
		name  string
		limit string
		// hosts the printed list may name for this --limit; nil = every host
		scope map[string]bool
		// h2 carries only roles site.yml does not run: a site-wide run limited
		// to it has nothing to apply and stops before its run starts, with or
		// without the assignments.
		runStarts bool
	}{
		{"no limit", "", nil, true},
		{"limit on the host that runs an imported role too", "h1", hostSet("h1"), true},
		{"limit on the host that carries only unrun roles", "h2", hostSet("h2"), false},
	}
	for _, tc := range cases {
		t.Run("--preview-only/"+tc.name, func(t *testing.T) {
			args := []string{"--preview-only"}
			if tc.limit != "" {
				args = append(args, "--limit", tc.limit)
			}
			var with, without siteCLIRun
			t.Run("assigned", func(t *testing.T) { with = siteCLI(t, groups, groups, args...) })
			t.Run("unassigned", func(t *testing.T) { without = siteCLI(t, baseline, groups, args...) })

			// The run itself is the same: exit status, error and every
			// ansible-playbook argv (workspace path aside).
			if (with.err == nil) != (without.err == nil) || (with.err != nil && with.err.Error() != without.err.Error()) {
				t.Fatalf("the assignments changed the result of the run:\n assigned   err=%v\n unassigned err=%v\n--- assigned output ---\n%s", with.err, without.err, with.out)
			}
			if !reflect.DeepEqual(with.playbooks, without.playbooks) {
				t.Fatalf("the assignments changed the ansible-playbook argv:\n assigned   %q\n unassigned %q", with.playbooks, without.playbooks)
			}
			if tc.runStarts == (with.err != nil) {
				t.Fatalf("run started = %v, err = %v: the scenario is not the one the case describes\n%s", tc.runStarts, with.err, with.out)
			}

			want := expectedBlockLines(catalog, expected, tc.scope)
			wantBlocks := 2 // at plan time and again next to the result
			if len(want) == 0 {
				wantBlocks = 0
			}
			blocks := notRunBlocks(with.out)
			if len(blocks) != wantBlocks {
				t.Fatalf("printed %d block(s), want %d\n%s", len(blocks), wantBlocks, with.out)
			}
			for _, block := range blocks {
				if !reflect.DeepEqual(block, want) {
					t.Fatalf("block =\n%s\nwant\n%s", strings.Join(block, "\n"), strings.Join(want, "\n"))
				}
			}
			if got := notRunBlocks(without.out); len(got) != 0 {
				t.Fatalf("the unassigned inventory printed a block: %v", got)
			}

			first := strings.Index(with.out, siteNotRunHeading)
			last := strings.LastIndex(with.out, siteNotRunHeading)
			runStart := strings.Index(with.out, "deployment run:")
			done := strings.Index(with.out, "✅ --preview-only")
			if tc.runStarts {
				if runStart < 0 || done < 0 {
					t.Fatalf("the preview did not reach a run and its ✅ line (err=%v)\n%s", with.err, with.out)
				}
				if first >= runStart || runStart >= last || last >= done {
					t.Fatalf("the block must be printed before the run starts (%d < %d) and again before the ✅ line (%d < %d)\n%s", first, runStart, last, done, with.out)
				}
			} else if runStart >= 0 || done >= 0 || first == last {
				t.Fatalf("a run that stops before it starts must still print the block twice, around its own error (first=%d last=%d run=%d done=%d)\n%s", first, last, runStart, done, with.out)
			}
		})
	}

	// A --limit that excludes every host carrying an unrun role: no block,
	// and the run is what it is without the assignments.
	t.Run("--preview-only/the limit excludes every unrun host", func(t *testing.T) {
		groups := map[string][]string{"reverse-proxy": {"r1"}, "pilot-access-target-policy": {"h2"}}
		baseline := withoutAssignments(groups, "pilot-access-target-policy")
		var with, without siteCLIRun
		t.Run("assigned", func(t *testing.T) { with = siteCLI(t, groups, groups, "--preview-only", "--limit", "r1") })
		t.Run("unassigned", func(t *testing.T) { without = siteCLI(t, baseline, groups, "--preview-only", "--limit", "r1") })
		if with.err != nil || without.err != nil {
			t.Fatalf("the preview of r1 failed: assigned=%v unassigned=%v\n%s", with.err, without.err, with.out)
		}
		if !strings.Contains(with.out, "✅ --preview-only") || len(with.playbooks) == 0 {
			t.Fatalf("the preview did not run\n%s", with.out)
		}
		if blocks := notRunBlocks(with.out); len(blocks) != 0 {
			t.Fatalf("--limit r1 excludes h2, but a block was printed: %v", blocks)
		}
		if !reflect.DeepEqual(with.playbooks, without.playbooks) {
			t.Fatalf("argv differs: %q vs %q", with.playbooks, without.playbooks)
		}
	})
}

func readRunsCLI(t *testing.T, args ...string) string {
	t.Helper()
	defer func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		// pflag keeps a flag's value and Changed state across Execute calls.
		if flag := runsLastSuccessCmd.Flags().Lookup("host"); flag != nil {
			_ = flag.Value.Set("")
			flag.Changed = false
		}
		runsHost = ""
	}()
	var out bytes.Buffer
	rootCmd.SetArgs(append([]string{"runs"}, args...))
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	if err := rootCmd.Execute(); err != nil {
		return out.String() + "\nerror: " + err.Error()
	}
	return out.String()
}

// A --force run records what it left out in the run's metadata and nowhere
// else: Components and Hosts stay what was applied, so `pilot runs
// last-success --host <host>` does not claim a delivery that never happened
// to a host that only carries unrun roles (AGENTS.md section 5.8).
func TestDeploySiteWideRecordsRolesSiteYMLDoesNotRun_CLI(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)
	groups, expected := siteNotRunCLIInventory(t, catalog)

	run := siteCLI(t, groups, groups, "--force")
	if run.err != nil {
		t.Fatalf("pilot deploy --force: %v\n%s", run.err, run.out)
	}
	if blocks := notRunBlocks(run.out); len(blocks) != 2 {
		t.Fatalf("printed %d block(s), want 2\n%s", len(blocks), run.out)
	}

	st, err := openSpecStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close() //nolint:errcheck
	runs, err := st.ListRuns(store.RunFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var site *store.DeliveryRun
	for i := range runs {
		if runs[i].Playbook == "playbooks/site.yml" {
			site = &runs[i]
		}
	}
	if site == nil {
		t.Fatalf("no recorded run of playbooks/site.yml among %d run(s)", len(runs))
	}
	if site.Outcome != "success" {
		t.Fatalf("the run ended %q, want success\n%s", site.Outcome, run.out)
	}

	var wantEntries []string
	for id, hosts := range expected {
		component, _ := catalog.Component(id)
		for _, host := range hosts {
			wantEntries = append(wantEntries, host+":"+component.Role+":"+id)
		}
	}
	sort.Strings(wantEntries)
	raw, ok := site.Metadata["site_roles_not_run"].([]any)
	if !ok {
		t.Fatalf("metadata has no site_roles_not_run list: %v", site.Metadata)
	}
	var gotEntries []string
	for _, entry := range raw {
		gotEntries = append(gotEntries, fmt.Sprint(entry))
	}
	if !slices.Equal(gotEntries, wantEntries) {
		t.Fatalf("site_roles_not_run = %v, want %v", gotEntries, wantEntries)
	}
	if _, present := site.Metadata["site_roles_not_run_error"]; present {
		t.Fatalf("metadata carries site_roles_not_run_error: %v", site.Metadata)
	}

	// What was applied is unchanged.
	for id := range expected {
		if slices.Contains(site.Components, id) || site.Component == id {
			t.Errorf("run record lists %s as deployed: component=%q components=%v", id, site.Component, site.Components)
		}
	}
	if !slices.Contains(site.Components, "reverse-proxy") {
		t.Errorf("the run applied nothing, so the checks below prove nothing: components=%v", site.Components)
	}
	if slices.Contains(site.Hosts, "h2") || !slices.Contains(site.Hosts, "h1") {
		t.Errorf("run hosts = %v, want h1 (reverse-proxy) and not h2 (only unrun roles)", site.Hosts)
	}
	if last, err := st.LastSuccessWith("h1", store.LastSuccessOptions{}); err != nil || last.RunID != site.RunID {
		t.Errorf("last-success h1 = %q, %v; want the site run %s", last.RunID, err, site.RunID)
	}
	if last, err := st.LastSuccessWith("h2", store.LastSuccessOptions{}); err == nil {
		t.Errorf("last-success h2 = %q: h2 carries only roles site.yml does not run and was never deployed", last.RunID)
	}

	// The CLI the operator reads it with.
	if out := readRunsCLI(t, "show", site.RunID); !strings.Contains(out, "site_roles_not_run") || !strings.Contains(out, wantEntries[0]) {
		t.Errorf("pilot runs show does not show the list:\n%s", out)
	}
	if out := readRunsCLI(t, "last-success", "--host", "h2"); !strings.Contains(out, "no successful delivery recorded for host") {
		t.Errorf("pilot runs last-success --host h2 = %q, want nothing recorded", out)
	}
}

// The list is advisory: when it cannot be computed the run prints one warning
// line at each point, records the reason, and goes on exactly as it would
// have, with its own error.
func TestDeploySiteWideReportFailureDoesNotStopTheRun_CLI(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)
	groups, _ := siteNotRunCLIInventory(t, catalog)

	env := newSiteNotRunEnv(t, groups, groups)
	// ansible --list-hosts is what the report and the selection both ask
	// first; failing it fails the report and, right after, the run itself.
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ansible"), []byte("#!/bin/sh\necho 'ERROR! simulated' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	out, err := executeSelectedDeployCLI(t, "--dir", env.ws, "--stage", "sandbox", "--preview-only")
	if err == nil || !strings.Contains(err.Error(), "resolve opt-in role assignment for site-wide deployment") {
		t.Fatalf("err = %v, want the run's own selection error\n%s", err, out)
	}
	if n := strings.Count(out, "無法列出 site.yml 不會執行的主機角色"); n != 2 {
		t.Fatalf("printed the warning %d time(s), want 2 (before the run and next to its result)\n%s", n, out)
	}
	if blocks := notRunBlocks(out); len(blocks) != 0 {
		t.Fatalf("a block was printed although the list could not be computed: %v", blocks)
	}
}

// Metadata contract of addSiteRolesNotRunMetadata on its own: only
// playbooks/site.yml runs that carry a report get keys, an error is recorded
// as site_roles_not_run_error and bounded to one line.
func TestAddSiteRolesNotRunMetadata(t *testing.T) {
	roles := []siteRoleNotRun{
		{Component: "pilot-access-target-policy", Role: "pilot-access-target-policy", Hosts: []string{"h2", "h1"}},
		{Component: "agent-controller", Role: "agent-controller", Hosts: []string{"h2"}},
	}
	meta := func(ctx context.Context, playbook string) map[string]any {
		m := map[string]any{}
		addSiteRolesNotRunMetadata(ctx, playbook, m)
		return m
	}
	withRoles := withSiteRolesNotRun(context.Background(), siteRolesNotRunReport{Roles: roles})
	got := meta(withRoles, "playbooks/site.yml")
	if want := []string{"h1:pilot-access-target-policy:pilot-access-target-policy", "h2:agent-controller:agent-controller", "h2:pilot-access-target-policy:pilot-access-target-policy"}; !reflect.DeepEqual(got["site_roles_not_run"], want) {
		t.Errorf("site_roles_not_run = %v, want %v (one entry per host, sorted)", got["site_roles_not_run"], want)
	}
	if got := meta(withRoles, "playbooks/apply/docker-apply.yml"); len(got) != 0 {
		t.Errorf("a dependency run's metadata got keys: %v", got)
	}
	if got := meta(context.Background(), "playbooks/site.yml"); len(got) != 0 {
		t.Errorf("a run with no report got keys: %v", got)
	}
	if got := meta(withSiteRolesNotRun(context.Background(), siteRolesNotRunReport{}), "playbooks/site.yml"); len(got) != 0 {
		t.Errorf("an empty report got keys: %v (omitted when empty)", got)
	}
	long := strings.Repeat("é", 400) + "\nsecond line"
	got = meta(withSiteRolesNotRun(context.Background(), siteRolesNotRunReport{Err: fmt.Errorf("%s", long)}), "playbooks/site.yml")
	text, _ := got["site_roles_not_run_error"].(string)
	if text == "" || strings.Contains(text, "second line") || len(text) > 310 || !utf8Valid(text) {
		t.Errorf("site_roles_not_run_error = %q, want one bounded valid line", text)
	}
	if _, present := got["site_roles_not_run"]; present {
		t.Errorf("an error report must not also carry roles: %v", got)
	}
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "\uFFFD") == s }

// ---- T5: one source ----------------------------------------------------------

// The list the run prints comes from the same facts siteYMLStandaloneComponents
// records (issue #362): the runtime candidates (a contract whose role is not
// "all" and whose apply playbook the real site.yml does not import) are exactly
// its keys, the role-level ones among them are exactly what siteRolesNotRun
// lists when every role has a host, and the command printed for each is
// accepted by the real validator of the pilot command it names.
func TestSiteRolesNotRun_HasOneSource(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)
	imported, err := siteYMLImportedPlaybooks()
	if err != nil {
		t.Fatal(err)
	}

	var candidates []string
	groups := map[string][]string{}
	everyone := hostSet("h1")
	for _, component := range catalog.Components() {
		groups[component.Role] = []string{"h1"}
		if component.Role != "all" && !imported[component.Playbooks.Apply] {
			candidates = append(candidates, component.ID)
		}
	}
	sort.Strings(candidates)
	var recorded []string
	for id := range siteYMLStandaloneComponents {
		recorded = append(recorded, id)
	}
	sort.Strings(recorded)
	if !slices.Equal(candidates, recorded) {
		t.Fatalf("components the real site.yml does not run (role != all) = %v, siteYMLStandaloneComponents = %v: the two sources of issue #367 disagree", candidates, recorded)
	}

	listed := notRunComponents(siteRolesNotRun(catalog, imported, groups, everyone))
	roleLevel := siteNotRunRoleLevelStandalone(t, catalog)
	if !slices.Equal(listed, roleLevel) {
		t.Fatalf("siteRolesNotRun lists %v for an inventory with a host in every role, the role-level standalone components are %v", listed, roleLevel)
	}
	if len(listed) == len(recorded) {
		t.Fatalf("every standalone component is listed: the role-level rule filtered nothing (freeipa-server's reconcilers must stay off the list): %v", listed)
	}

	oldExperimental := deployShowExperimental
	t.Cleanup(func() { deployShowExperimental = oldExperimental })
	for _, id := range recorded {
		component, _ := catalog.Component(id)
		command := standaloneApplyCommand(catalog, id)
		fields := strings.Fields(command)
		if len(fields) < 4 || fields[0] != "pilot" || fields[2] != "--component" {
			t.Errorf("%s: standaloneApplyCommand = %q, want `pilot deploy|reconcile --component <id>`", id, command)
			continue
		}
		deployShowExperimental = slices.Contains(fields[4:], "--show-experimental")
		for _, extra := range fields[4:] {
			if extra != "--show-experimental" {
				t.Errorf("%s: unexpected word %q in %q", id, extra, command)
			}
		}
		switch fields[1] {
		case "deploy":
			if deployShowExperimental != component.Experimental {
				t.Errorf("%s: experimental=%v but %q says --show-experimental=%v", id, component.Experimental, command, deployShowExperimental)
			}
			entries, err := selectDeployComponents(catalog, []string{fields[3]}, "apply")
			if err != nil {
				t.Errorf("%s: `%s` is refused by pilot deploy: %v", id, command, err)
			} else if len(entries) != 1 || entries[0].Playbook != component.Playbooks.Apply {
				t.Errorf("%s: `%s` selects %+v, want the entry for %s", id, command, entries, component.Playbooks.Apply)
			}
		case "reconcile":
			// pilot reconcile has no --show-experimental flag.
			deployShowExperimental = false
			entries := workflowCatalogEntries(catalog, true)
			indexes, err := reconcileComponentIndexes(entries, []string{fields[3]})
			if err != nil || len(indexes) != 1 {
				t.Errorf("%s: `%s` is refused by pilot reconcile: %v (indexes %v)", id, command, err, indexes)
			} else if entries[indexes[0]].Playbook != component.Playbooks.Apply {
				t.Errorf("%s: `%s` selects %s, want %s", id, command, entries[indexes[0]].Playbook, component.Playbooks.Apply)
			}
		default:
			t.Errorf("%s: standaloneApplyCommand = %q names neither pilot deploy nor pilot reconcile", id, command)
		}
	}
}
