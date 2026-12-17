package cmd

// Issue #362, remaining scope: agent-controller is a host-assigned role that
// playbooks/site.yml did not import, so a site-wide `pilot deploy` dropped it
// for every host the inventory assigned it to and still exited 0 (the same
// defect freeipa-server-replica and freeipa-dns-client had; see
// site_yml_day2_roles_test.go). It meets the four points of AGENTS.md section
// 4.3.1 and is imported after log-shipping, tagged [observability,
// agent-controller].
//
// The decision these tests pin (D1, decided with the Issue): the contract stays
// `experimental: true`, and "the inventory assigns the role to a host" is the
// operator's explicit approval, so a site-wide deploy without --show-experimental
// applies it; only the single-component path
// (`pilot deploy --component agent-controller`) keeps the experimental gate.
// deploy.go's selection code is unchanged, so every selection below also holds
// for a role the code has never heard of: what is new is the import and the
// contract's site.tags, which these tests drive through the real catalog, the
// real playbooks/site.yml, the real cobra entry and, for what Ansible itself
// decides (which tasks a tag selects, which hosts a play runs on), the real
// ansible-playbook.
//
//	A1  assigned: a site-wide run selects agent-controller (limit, tags)
//	A2  nothing assigned: selection and ansible-playbook argv are what they were
//	A3  --limit: only the framed host; a host pulled in by dependency is not selected
//	A4  the run applies it and no longer lists it as a role site.yml does not run
//	A5  D1: experimental does not gate the site-wide route, it gates --component
//	A6  real ansible-playbook: the tags select the play's own tasks

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/contract"
	"github.com/kjelly/pilot/internal/store"
)

const agentControllerPlayName = "Apply agent-controller (Phase 1 observe-only incident controller)"

// agentControllerSiteInventory is docs/topologies/site-agent-controller-
// topology.yaml: a1 carries host-monitoring and agent-controller (the textfile
// collector directory the play's gate needs), b1 only host-monitoring.
func agentControllerSiteInventory() map[string][]string {
	return map[string][]string{
		"host-monitoring":  {"a1", "b1"},
		"agent-controller": {"a1"},
	}
}

// agentControllerExpandingInventory makes a --limit run dependency-expanded
// (freeipa-client on the framed host needs the freeipa-server on ipa1), so
// pilot hands component IDs to ansible as --tags. agent-controller is on the
// framed host a1.
func agentControllerExpandingInventory() map[string][]string {
	return map[string][]string{
		"freeipa-server":   {"ipa1"},
		"freeipa-client":   {"a1"},
		"host-monitoring":  {"a1"},
		"agent-controller": {"a1"},
	}
}

// agentControllerProviderHostInventory carries agent-controller on the
// provider host: --limit c1 pulls ipa1 in because freeipa-client needs the
// primary, while nobody scoped ipa1 and agent-controller is not selected.
func agentControllerProviderHostInventory() map[string][]string {
	return map[string][]string{
		"freeipa-server":   {"ipa1"},
		"freeipa-client":   {"c1"},
		"host-monitoring":  {"c1", "ipa1"},
		"agent-controller": {"ipa1"},
	}
}

// A1: the inventory assigns the role to a1, and a site-wide deploy must select
// the component, with and without --limit, and follow its contract site.tags
// (`--tags observability` records and verifies it, as it does the other
// observability components; an unrelated tag still leaves it out). On the base
// commit playbooks/site.yml has no play for it, so componentsForPlaybook drops it.
func TestSiteYMLAgentControllerSelectedWhenAssigned(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)
	installFakeInventoryTools(t, agentControllerSiteInventory())

	component, ok := catalog.Component("agent-controller")
	if !ok || component.Site.Include || !component.Site.OptIn {
		t.Fatalf("premise: agent-controller must stay an opt-in component selected by host assignment only (found=%v include=%v optIn=%v)", ok, component.Site.Include, component.Site.OptIn)
	}

	selected := func(limit, tags string) []string {
		t.Helper()
		got, err := componentsForPlaybook(context.Background(), catalog, "playbooks/site.yml", "inventory.yml", limit, tags, nil)
		if err != nil {
			t.Fatalf("componentsForPlaybook(limit=%q, tags=%q): %v", limit, tags, err)
		}
		return got
	}

	for _, tc := range []struct {
		limit, tags string
		want        bool
	}{
		{"", "", true},
		{"a1", "", true},
		{"a1,b1", "", true},
		{"b1", "", false},
		{"", "agent-controller", true},
		{"", "observability", true},
		{"", "host-monitoring", false},
		{"", "freeipa", false},
	} {
		got := selected(tc.limit, tc.tags)
		if has := slices.Contains(got, "agent-controller"); has != tc.want {
			t.Errorf("--limit %q --tags %q: agent-controller selected = %v, want %v (%v)", tc.limit, tc.tags, has, tc.want, got)
		}
	}
	// Selection is additive: host-monitoring on the same host and the always-on
	// components are still there.
	got := selected("", "")
	for _, id := range append([]string{"host-monitoring"}, siteWideIncludedComponentIDs(t, catalog)...) {
		if !slices.Contains(got, id) {
			t.Errorf("site-wide deploy lost %s: %v", id, got)
		}
	}
}

// A2: no host has the role. Selection, tags, --limit and the ansible-playbook
// argv must be exactly what they were before the import. "Before" is rebuilt,
// not assumed: the same repository with the import line and the contract's
// site.tags taken back out, so the comparison is between two real roots.
func TestSiteYMLAgentControllerUnassignedChangesNothing(t *testing.T) {
	loadRealCatalogForSiteTests(t) // PILOT_ROOT for the helpers below; each subtest picks its own root
	before := repoRootWithoutAgentControllerImport(t)
	// The two roots differ exactly where the change is: the real one imports
	// agent-controller, the rebuilt "before" does not.
	realSite, err := os.ReadFile(filepath.Join(repoRootForTest(t), "playbooks", "site.yml"))
	if err != nil {
		t.Fatal(err)
	}
	beforeSite, err := os.ReadFile(filepath.Join(before, "playbooks", "site.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(realSite), "apply/agent-controller-apply.yml") {
		t.Fatal("premise: the real playbooks/site.yml must import agent-controller")
	}
	if strings.Contains(string(beforeSite), "apply/agent-controller-apply.yml") {
		t.Fatal("premise: the rebuilt \"before\" site.yml must not import agent-controller")
	}

	groups := day2RolesInventory()
	groups["reverse-proxy"] = []string{"r1"}
	if _, assigned := groups["agent-controller"]; assigned {
		t.Fatal("premise: this inventory must not assign agent-controller")
	}

	selectionAt := func(t *testing.T, root string, limit string) siteSelection {
		t.Helper()
		t.Setenv("PILOT_ROOT", root)
		cat := loadCatalogAt(t, root)
		installFakeInventoryTools(t, groups)
		out := selectionOf(t, cat, limit)
		// observability is the new tag of site.tags: with nothing assigned it
		// must still select nothing of agent-controller.
		list, err := componentsForPlaybook(context.Background(), cat, "playbooks/site.yml", "inventory.yml", limit, "observability", nil)
		if err != nil {
			out.components["observability"] = []string{"error: " + err.Error()}
		} else {
			out.components["observability"] = list
		}
		return out
	}

	for _, limit := range []string{"", "c1", "ipa1", "ipa2", "r1", "all"} {
		t.Run("selection/limit="+limit, func(t *testing.T) {
			want := selectionAt(t, before, limit)
			got := selectionAt(t, repoRootForTest(t), limit)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("importing agent-controller changed what a site-wide run selects with no host assigned:\n after  %+v\n before %+v", got, want)
			}
			for _, ids := range [][]string{got.applied, got.selected, got.components[""], got.components["observability"]} {
				if slices.Contains(ids, "agent-controller") {
					t.Errorf("agent-controller selected with no host assigned: %v", ids)
				}
			}
			// Non-vacuity: the comparison is over real selections.
			if limit == "c1" && (!slices.Contains(got.applied, "freeipa-client") || got.applyTags == "") {
				t.Fatalf("the --limit c1 selection is empty, the comparison would be vacuous: %+v", got)
			}
		})
	}

	// The same through the real cobra entry: every ansible-playbook argv and the
	// result of the run, workspace and repository paths aside.
	cliGroups := map[string][]string{"reverse-proxy": {"h1"}, "host-monitoring": {"h1"}}
	for _, mode := range [][]string{{"--preview-only"}, {"--preview-only", "--limit", "h1"}} {
		t.Run("argv/"+strings.Join(mode, " "), func(t *testing.T) {
			run := func(root string) siteCLIRun {
				env := newSiteNotRunEnv(t, cliGroups, cliGroups)
				t.Setenv("PILOT_ROOT", root)
				out, err := executeSelectedDeployCLI(t, append([]string{"--dir", env.ws, "--stage", "sandbox"}, mode...)...)
				result := siteCLIRun{out: out, err: err, env: env}
				if data, readErr := os.ReadFile(env.argsLog); readErr == nil {
					for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
						if line != "" {
							result.playbooks = append(result.playbooks, strings.NewReplacer(env.ws, "<ws>", root, "<root>").Replace(line))
						}
					}
				}
				return result
			}
			want := run(before)
			got := run(repoRootForTest(t))
			if (got.err == nil) != (want.err == nil) || (got.err != nil && got.err.Error() != want.err.Error()) {
				t.Fatalf("importing agent-controller changed the result of the run:\n after  err=%v\n before err=%v\n%s", got.err, want.err, got.out)
			}
			if len(got.playbooks) == 0 {
				t.Fatalf("the preview ran no ansible-playbook, the comparison would be vacuous\n%s", got.out)
			}
			if !reflect.DeepEqual(got.playbooks, want.playbooks) {
				t.Fatalf("importing agent-controller changed the ansible-playbook argv with no host assigned:\n after  %q\n before %q", got.playbooks, want.playbooks)
			}
		})
	}
}

// A3: --limit. a1 carries the role, b1 does not. Framing b1 must not select
// agent-controller, and real Ansible must run its play on no host; framing a1
// selects it and the play runs on a1 only. A host the run pulls in only because
// a provider lives there (ipa1: freeipa-client's primary) is not an assigned
// host: agent-controller is not selected and none of its row-tagged tasks, the
// ones that change the host, is selected either. Its always-tagged gates still
// run on that host, as detection-engine's do (documented in the runbook).
func TestSiteYMLAgentControllerPartialLimit(t *testing.T) {
	root, catalog := loadRealCatalogForSiteTests(t)

	t.Run("the host without the role is framed", func(t *testing.T) {
		installFakeInventoryTools(t, agentControllerSiteInventory())
		got := runDay2Scenario(t, catalog, "b1")
		if want := []string{"host-monitoring"}; !slices.Equal(got.applied, want) {
			t.Errorf("applied = %v, want %v", got.applied, want)
		}
		if slices.Contains(got.selected, "agent-controller") || slices.Contains(strings.Split(got.applyTags, ","), "agent-controller") {
			t.Errorf("--limit b1 selected agent-controller: selected=%v apply tags=%q", got.selected, got.applyTags)
		}
		requireAnsiblePlaybookForSiteTests(t, root)
		_, play := listingPlay(t, listSiteHosts(t, root, agentControllerSiteInventory(), got.applyTags, got.limit), agentControllerPlayName)
		if hosts := listingHosts(play); len(hosts) != 0 {
			t.Errorf("ansible runs the agent-controller play on %v for --limit %s, want no host", hosts, got.limit)
		}
	})

	t.Run("the host with the role is framed", func(t *testing.T) {
		installFakeInventoryTools(t, agentControllerSiteInventory())
		got := runDay2Scenario(t, catalog, "a1")
		if want := []string{"agent-controller", "host-monitoring"}; !slices.Equal(got.applied, want) {
			t.Errorf("applied = %v, want %v", got.applied, want)
		}
		requireAnsiblePlaybookForSiteTests(t, root)
		_, play := listingPlay(t, listSiteHosts(t, root, agentControllerSiteInventory(), got.applyTags, got.limit), agentControllerPlayName)
		if hosts := listingHosts(play); !slices.Equal(hosts, []string{"a1"}) {
			t.Errorf("ansible runs the agent-controller play on %v for --limit %s, want [a1]", hosts, got.limit)
		}
	})

	t.Run("the role's host is only pulled in by a dependency", func(t *testing.T) {
		groups := agentControllerProviderHostInventory()
		installFakeInventoryTools(t, groups)
		got := runDay2Scenario(t, catalog, "c1")
		if !got.expanded || !slices.Contains(got.hosts, "ipa1") {
			t.Fatalf("premise: --limit c1 must pull the provider host ipa1 in by dependency; hosts=%v expanded=%v", got.hosts, got.expanded)
		}
		for name, ids := range map[string][]string{"applied": got.applied, "selected": got.selected, "apply tags": strings.Split(got.applyTags, ",")} {
			if slices.Contains(ids, "agent-controller") {
				t.Errorf("%s contains agent-controller although the operator framed c1 and ipa1 is only there for freeipa-server: %v", name, ids)
			}
		}
		requireAnsiblePlaybookForSiteTests(t, root)
		// The always-tagged gates run on ipa1: the play's hosts pattern meets the
		// widened --limit there.
		_, hostsPlay := listingPlay(t, listSiteHosts(t, root, groups, got.applyTags, got.limit), agentControllerPlayName)
		if hosts := listingHosts(hostsPlay); !slices.Equal(hosts, []string{"ipa1"}) {
			t.Errorf("ansible runs the agent-controller play on %v for --limit %s, want [ipa1] (the host pulled in by dependency)", hosts, got.limit)
		}
		_, tasks := listingPlay(t, listSiteTasks(t, root, groups, got.applyTags, got.limit), agentControllerPlayName)
		listed := listingTasks(tasks)
		if len(listed) < 10 {
			t.Fatalf("the agent-controller play lists %d task(s) for --tags %s: the gates it keeps under every tag selection are gone, or the listing was not parsed:\n%s", len(listed), got.applyTags, strings.Join(tasks, "\n"))
		}
		for _, task := range listed {
			if !slices.Contains(task.tags, "always") {
				t.Errorf("--tags %s selects the agent-controller task %q (tags %v) on a host the run only pulled in: only its always-tagged gates may run there", got.applyTags, task.name, task.tags)
			}
		}
	})
}

// A4: once site.yml imports it, an assigned host is not a role the run skips:
// siteRolesNotRun (issue #367) no longer lists it, through the real catalog and
// the real import list, and the run records it as deployed.
func TestSiteYMLAgentControllerIsNotListedAsUnrun(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)
	groups := map[string][]string{
		"agent-controller":           {"a1"},
		"host-monitoring":            {"a1"},
		"pilot-access-target-policy": {"p1"},
	}
	installFakeInventoryTools(t, groups)

	for _, limit := range []string{"", "a1", "p1"} {
		list, err := siteRolesNotRunInScope(context.Background(), catalog, "inventory.yml", limit)
		if err != nil {
			t.Fatalf("siteRolesNotRunInScope(limit=%q): %v", limit, err)
		}
		listed := notRunByComponent(list)
		if _, bad := listed["agent-controller"]; bad {
			t.Errorf("--limit %q: agent-controller is listed as a role site.yml does not run: %+v", limit, list)
		}
		if limit != "a1" {
			if _, ok := listed["pilot-access-target-policy"]; !ok {
				t.Errorf("--limit %q: the role site.yml still does not run (pilot-access-target-policy) is no longer listed: %+v", limit, list)
			}
		}
	}

	// Non-vacuity: with the import taken out, the same inventory lists it with
	// the command that applies it.
	imported, err := siteYMLImportedPlaybooks()
	if err != nil {
		t.Fatal(err)
	}
	component, _ := catalog.Component("agent-controller")
	if !imported[component.Playbooks.Apply] {
		t.Fatalf("premise: playbooks/site.yml must import %s", component.Playbooks.Apply)
	}
	without := map[string]bool{}
	for playbook := range imported {
		without[playbook] = playbook != component.Playbooks.Apply
	}
	got := siteRolesNotRun(catalog, without, groups, hostSet("a1", "p1"))
	if entry, ok := notRunByComponent(got)["agent-controller"]; !ok || entry.Apply != "pilot deploy --component agent-controller --show-experimental" {
		t.Fatalf("with the import removed agent-controller must be listed with its single-component command: %+v", got)
	}
}

// A5 (D1): the experimental gate belongs to the single-component route.
//
//   - a site-wide `pilot deploy` with no --show-experimental applies an assigned
//     agent-controller: the run's own record lists it, no block lists it as
//     skipped, and a1 (not b1 only) is a host of the run;
//   - `pilot deploy --component agent-controller` without the flag is still
//     refused (deploy_components_test.go: TestDeployComponentsRejectBeforeSideEffects
//     runs it before any side effect), and accepted with the flag.
func TestDeploySiteWideAppliesAnAssignedExperimentalComponent_CLI(t *testing.T) {
	_, catalog := loadRealCatalogForSiteTests(t)
	component, _ := catalog.Component("agent-controller")
	if !component.Experimental {
		t.Fatal("premise: agent-controller must stay experimental (D1: the gate is the --component route's, not the site-wide route's)")
	}

	oldShow := deployShowExperimental
	t.Cleanup(func() { deployShowExperimental = oldShow })
	deployShowExperimental = false

	t.Run("site-wide without --show-experimental", func(t *testing.T) {
		groups := agentControllerSiteInventory()
		run := siteCLIWithHostVars(t, groups, groups, agentControllerInputs(t), "--force")
		if run.err != nil {
			t.Fatalf("pilot deploy --force: %v\n%s", run.err, run.out)
		}
		if blocks := notRunBlocks(run.out); len(blocks) != 0 {
			t.Fatalf("the run lists a role site.yml does not run although only imported roles are assigned: %v", blocks)
		}
		site := lastSiteRun(t)
		for _, id := range []string{"agent-controller", "host-monitoring"} {
			if !slices.Contains(site.Components, id) {
				t.Errorf("the run record lacks %s: components=%v\n%s", id, site.Components, run.out)
			}
		}
		for _, host := range []string{"a1", "b1"} {
			if !slices.Contains(site.Hosts, host) {
				t.Errorf("the run record lacks host %s: hosts=%v", host, site.Hosts)
			}
		}
		if _, listed := site.Metadata["site_roles_not_run"]; listed {
			t.Errorf("the run records site_roles_not_run = %v", site.Metadata["site_roles_not_run"])
		}
		applied := slices.ContainsFunc(run.playbooks, func(argv string) bool { return strings.HasPrefix(argv, "playbooks/site.yml ") })
		if !applied {
			t.Errorf("the run never applied playbooks/site.yml: %q", run.playbooks)
		}
		for _, argv := range run.playbooks {
			if strings.Contains(argv, "--show-experimental") {
				t.Errorf("--show-experimental leaked into an ansible-playbook argv: %s", argv)
			}
		}
	})

	t.Run("--component without --show-experimental is refused, with it accepted", func(t *testing.T) {
		deployShowExperimental = false
		if _, err := selectDeployComponents(catalog, []string{"agent-controller"}, "apply"); err == nil || !strings.Contains(err.Error(), "not an available deploy component") {
			t.Fatalf("without --show-experimental the single-component route must refuse agent-controller, got %v", err)
		}
		deployShowExperimental = true
		entries, err := selectDeployComponents(catalog, []string{"agent-controller"}, "apply")
		if err != nil {
			t.Fatalf("with --show-experimental the single-component route must accept agent-controller: %v", err)
		}
		if len(entries) != 1 || entries[0].Key != "agent-controller" {
			t.Fatalf("selected %+v, want the agent-controller catalog entry", entries)
		}
	})
}

// A6: real ansible-playbook decides which tasks a tag selects. With a1 carrying
// the role and being a freeipa-client (so the run is dependency-expanded and
// pilot hands the component IDs to ansible as --tags), the tags pilot computes
// must select agent-controller's own tasks, including the Step 3-6 row
// (agent-controller-C4, the binary replacement and its backup); `--tags
// observability` (the contract's site.tags) and a full run must too.
// Selecting by the name of a task would be wrong: detection-engine has a task
// named like agent-controller's Step 6, so the oracle is the play and the
// row tag. With the import missing (the base) the play is not listed at all.
func TestSiteYMLAgentControllerTagsSelectItsTasksInAnsible(t *testing.T) {
	root, catalog := loadRealCatalogForSiteTests(t)
	requireAnsiblePlaybookForSiteTests(t, root)
	groups := agentControllerExpandingInventory()
	installFakeInventoryTools(t, groups)

	onClient := runDay2Scenario(t, catalog, "a1")
	if !onClient.expanded {
		t.Fatalf("premise: --limit a1 must be dependency-expanded so pilot passes component IDs as --tags: %+v", onClient)
	}
	if !slices.Contains(strings.Split(onClient.applyTags, ","), "agent-controller") {
		t.Fatalf("pilot's apply tags %q do not carry the component ID of agent-controller", onClient.applyTags)
	}

	check := func(t *testing.T, label, tags, limit string) {
		t.Helper()
		header, body := listingPlay(t, listSiteTasks(t, root, groups, tags, limit), agentControllerPlayName)
		if !strings.Contains(header, "agent-controller") {
			t.Errorf("%s: unexpected play header %q", label, header)
		}
		tasks := listingTasks(body)
		rowTagged := 0
		for _, task := range tasks {
			if slices.Contains(task.tags, "agent-controller-C4") {
				rowTagged++
			}
		}
		if rowTagged == 0 {
			t.Errorf("%s: --tags %q --limit %q: ansible lists no agent-controller-C4 task in the agent-controller play (%d task(s) listed):\n%s", label, tags, limit, len(tasks), strings.Join(body, "\n"))
		}
	}
	check(t, "pilot's own tags for --limit a1", onClient.applyTags, onClient.limit)
	check(t, "the contract's site.tags", "observability", "all")
	check(t, "the component ID", "agent-controller", "all")
	check(t, "a full site-wide run", "", "all")

	// It does not leak into other components' selections: host-monitoring alone
	// (b1-only runs) lists only the always-tagged gates of the agent-controller
	// play and none of its tasks that change a host.
	_, body := listingPlay(t, listSiteTasks(t, root, groups, "host-monitoring", "all"), agentControllerPlayName)
	for _, task := range listingTasks(body) {
		if !slices.Contains(task.tags, "always") {
			t.Errorf("--tags host-monitoring selects the agent-controller task %q (tags %v)", task.name, task.tags)
		}
	}
}

// ---- helpers ---------------------------------------------------------------

// agentControllerInputs are the inputs the contract preflight requires of
// agent-controller and host-monitoring, as `ansible-inventory --list` reports
// them for the hosts that carry them. agent_controller_artifact_sha256 is left
// out on purpose: it is optional (the play reads the packaged sidecar, #362), so
// the CLI run below is also the proof that `pilot deploy`'s preflight no longer
// asks for it. The secrets are random per run and never leave the test (nothing
// here writes them to a file in the repository).
func agentControllerInputs(t *testing.T) map[string]map[string]any {
	t.Helper()
	return map[string]map[string]any{
		"a1": {
			"agent_controller_artifact_path":    "dist/pilot-agent-controller-linux-amd64",
			"agent_controller_webhook_secret":   lintRunSentinel(t),
			"node_exporter_basic_auth_password": lintRunSentinel(t),
		},
		"b1": {"node_exporter_basic_auth_password": lintRunSentinel(t)},
	}
}

// siteCLIWithHostVars is siteCLI whose fake ansible-inventory also reports
// hostVars (installFakeInventoryToolsWithHostVars): `pilot deploy` through the
// real cobra command, no --component, with the inputs the preflight requires.
func siteCLIWithHostVars(t *testing.T, groups, vaultFor map[string][]string, hostVars map[string]map[string]any, args ...string) siteCLIRun {
	t.Helper()
	env := newSiteNotRunEnv(t, groups, vaultFor)
	installFakeInventoryToolsWithHostVars(t, groups, hostVars)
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

type listedTask struct {
	name string
	tags []string
}

var listingTagsRe = regexp.MustCompile(`^\s+(.*?)\s+TAGS: \[(.*)\]\s*$`)

// listingPlay returns the header and the lines of the play called name in an
// `ansible-playbook --list-tasks` or `--list-hosts` listing, up to the next
// play. A listing without that play fails the test: that is how a site.yml
// without the import looks to Ansible.
func listingPlay(t *testing.T, listing, name string) (header string, body []string) {
	t.Helper()
	lines := strings.Split(listing, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "  play #") || !strings.Contains(line, name) {
			continue
		}
		for _, next := range lines[i+1:] {
			if strings.HasPrefix(next, "  play #") {
				break
			}
			body = append(body, next)
		}
		return line, body
	}
	t.Fatalf("ansible lists no play %q in playbooks/site.yml for these tags and limit (the play is not imported, or no tag selects it):\n%s", name, listing)
	return "", nil
}

// listingTasks parses the task lines of a --list-tasks play body.
func listingTasks(body []string) []listedTask {
	var out []listedTask
	for _, line := range body {
		m := listingTagsRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		var tags []string
		for _, tag := range strings.Split(m[2], ",") {
			if tag = strings.TrimSpace(tag); tag != "" {
				tags = append(tags, tag)
			}
		}
		sort.Strings(tags)
		out = append(out, listedTask{name: m[1], tags: tags})
	}
	return out
}

// listingHosts parses the host lines of a --list-hosts play body.
func listingHosts(body []string) []string {
	var hosts []string
	in := false
	for _, line := range body {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "hosts ("):
			in = true
		case in && trimmed != "":
			hosts = append(hosts, trimmed)
		}
	}
	sort.Strings(hosts)
	return hosts
}

// loadCatalogAt loads the contract catalog of the repository rooted at root.
func loadCatalogAt(t *testing.T, root string) contract.Catalog {
	t.Helper()
	loader, err := contract.NewLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

const (
	agentControllerImportBlock = "- import_playbook: apply/agent-controller-apply.yml\n  tags: [observability, agent-controller]\n"
	agentControllerSiteTags    = "tags: [observability, agent-controller]"
)

// repoRootWithoutAgentControllerImport builds a repository root that is the
// real one except that contracts/agent-controller.yaml has `site.tags: []` and
// playbooks/site.yml has no agent-controller import: the state before this
// change. Everything else is a symlink to the real tree, so a comparison
// between the two roots can only differ through those two edits. Both edits
// must really happen: a tree that lacks the import or the site.tags (the base)
// fails the premise instead of comparing two identical roots.
func repoRootWithoutAgentControllerImport(t *testing.T) string {
	t.Helper()
	real := repoRootForTest(t)
	alt := t.TempDir()

	entries, err := os.ReadDir(real)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		switch entry.Name() {
		case ".git", "contracts", "playbooks":
			continue
		}
		if err := os.Symlink(filepath.Join(real, entry.Name()), filepath.Join(alt, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}

	// contracts/: a copy with agent-controller's site.tags taken back to [].
	if err := os.MkdirAll(filepath.Join(alt, "contracts"), 0o755); err != nil {
		t.Fatal(err)
	}
	contracts, err := os.ReadDir(filepath.Join(real, "contracts"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range contracts {
		data, err := os.ReadFile(filepath.Join(real, "contracts", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if entry.Name() == "agent-controller.yaml" {
			if n := strings.Count(string(data), agentControllerSiteTags); n != 1 {
				t.Fatalf("premise: contracts/agent-controller.yaml has %d occurrence(s) of %q, want 1", n, agentControllerSiteTags)
			}
			data = []byte(strings.Replace(string(data), agentControllerSiteTags, "tags: []", 1))
			if strings.Contains(string(data), agentControllerSiteTags) {
				t.Fatal("the stripped contract still carries the agent-controller site.tags")
			}
		}
		if err := os.WriteFile(filepath.Join(alt, "contracts", entry.Name()), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// playbooks/: everything linked, site.yml without the import.
	if err := os.MkdirAll(filepath.Join(alt, "playbooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	playbooks, err := os.ReadDir(filepath.Join(real, "playbooks"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range playbooks {
		if entry.Name() == "site.yml" {
			continue
		}
		if err := os.Symlink(filepath.Join(real, "playbooks", entry.Name()), filepath.Join(alt, "playbooks", entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	site, err := os.ReadFile(filepath.Join(real, "playbooks", "site.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(site), agentControllerImportBlock); n != 1 {
		t.Fatalf("premise: playbooks/site.yml has %d occurrence(s) of the agent-controller import block, want 1", n)
	}
	stripped := strings.Replace(string(site), agentControllerImportBlock, "", 1)
	if strings.Contains(stripped, "apply/agent-controller-apply.yml") {
		t.Fatal("the stripped site.yml still imports agent-controller")
	}
	if err := os.WriteFile(filepath.Join(alt, "playbooks", "site.yml"), []byte(stripped), 0o644); err != nil {
		t.Fatal(err)
	}
	return alt
}

// lastSiteRun returns the recorded delivery run of playbooks/site.yml.
func lastSiteRun(t *testing.T) store.DeliveryRun {
	t.Helper()
	st, err := openSpecStore()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	runs, err := st.ListRuns(store.RunFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range runs {
		if runs[i].Playbook == "playbooks/site.yml" {
			return runs[i]
		}
	}
	t.Fatalf("no recorded run of playbooks/site.yml among %d run(s)", len(runs))
	return store.DeliveryRun{}
}
