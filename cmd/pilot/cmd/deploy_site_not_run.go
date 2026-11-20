package cmd

// deploy_site_not_run.go answers issue #367: a site-wide `pilot deploy`
// (playbooks/site.yml) silently skips an inventory-assigned host role whose
// apply playbook site.yml does not import. The skip itself is right
// (componentsForPlaybook and optInRolesAssignedInScope refuse to list a
// component Ansible has no play for, 9550b38a, so the run is never recorded
// as having deployed it); what was missing is any word to the operator that
// "this host was assigned a role and this run did not apply it".
//
// Nothing here changes what a deploy selects, which tags or --limit it hands
// to Ansible, or its exit code. It reads the same primitives the selection
// reads (the contract catalog, siteYMLImportedPlaybooks, the inventory groups,
// the --limit scope) in a sibling function, and only reports (AGENTS.md
// section 5.5: the selection functions stay untouched; section 5.8: the
// delivery record keeps listing only what was applied).

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/kjelly/pilot/internal/contract"
)

// siteRoleNotRun is one component whose host role the inventory assigned to
// hosts in scope but that playbooks/site.yml does not run.
type siteRoleNotRun struct {
	// Component is the contract ID; Role is the inventory group that
	// assigns it.
	Component, Role string
	// Hosts are the in-scope hosts of the Role group, sorted.
	Hosts []string
	// Apply is the pilot command that does apply the component, from
	// standaloneApplyCommand; "" when the deploy catalog has no entry for it.
	Apply string
}

// siteRolesNotRun lists the components a site-wide run leaves out for the
// hosts in inScope. A component is listed when all of these hold:
//
//   - its role is not the "all" pseudo-role (every host is in it, so it is
//     not an operator assigning a host; freeipa-ca-trust);
//   - its apply playbook is not in imported (playbooks/site.yml has no play
//     for it);
//   - no imported component has the same role. A role that site.yml does run
//     for a host (freeipa-server) already applies that host; the day-2
//     reconcilers that share it (freeipa-identity, freeipa-dns,
//     internal-endpoint) are not "an assigned role the run skipped", they are
//     manifest-driven work that has no host assignment of its own;
//   - groups[role] has a host in inScope.
//
// Site.Include is ignored on purpose: a Site.Include component that
// site.yml fails to import is exactly as unrun as an opt-in one. The result
// is sorted by component ID. It is pure: the caller resolves groups, scope
// and imported.
func siteRolesNotRun(catalog contract.Catalog, imported map[string]bool, groups map[string][]string, inScope map[string]bool) []siteRoleNotRun {
	importedRoles := make(map[string]bool)
	for _, component := range catalog.Components() {
		if imported[component.Playbooks.Apply] {
			importedRoles[component.Role] = true
		}
	}
	var notRun []siteRoleNotRun
	for _, component := range catalog.Components() {
		if component.Role == "all" || imported[component.Playbooks.Apply] || importedRoles[component.Role] {
			continue
		}
		seen := make(map[string]bool)
		var hosts []string
		for _, host := range groups[component.Role] {
			if inScope[host] && !seen[host] {
				seen[host] = true
				hosts = append(hosts, host)
			}
		}
		if len(hosts) == 0 {
			continue
		}
		sort.Strings(hosts)
		notRun = append(notRun, siteRoleNotRun{
			Component: component.ID,
			Role:      component.Role,
			Hosts:     hosts,
			Apply:     standaloneApplyCommand(catalog, component.ID),
		})
	}
	sort.Slice(notRun, func(i, j int) bool { return notRun[i].Component < notRun[j].Component })
	return notRun
}

// siteRolesNotRunInScope is siteRolesNotRun over the live inventory. The
// scope is the operator's own --limit, never the dependency-expanded one a
// run widens it to (resolveDeploymentScope): a host that is only in the run
// because a provider it needs lives there is not a host the operator asked
// about, and listing its roles would report work nobody scoped.
func siteRolesNotRunInScope(ctx context.Context, catalog contract.Catalog, inv, limit string) ([]siteRoleNotRun, error) {
	groups, err := resolveInventoryGroups(ctx, inv)
	if err != nil {
		return nil, err
	}
	scopeHosts, err := resolvePatternHosts(ctx, inv, "all", limit)
	if err != nil {
		return nil, err
	}
	inScope := make(map[string]bool, len(scopeHosts))
	for _, host := range scopeHosts {
		inScope[host] = true
	}
	imported, err := siteYMLImportedPlaybooks()
	if err != nil {
		return nil, fmt.Errorf("resolve playbooks/site.yml's own import list: %w", err)
	}
	return siteRolesNotRun(catalog, imported, groups, inScope), nil
}

// standaloneApplyCommand is the existing pilot command that applies id on its
// own, derived from deployCatalog and the contract (no separate table to
// drift, AGENTS.md section 5.7):
//
//   - an entry deploy lists (catalogEntryInWorkflow(entry, false)) is
//     `pilot deploy --component <id>`, with --show-experimental when the
//     contract is experimental (delivery.PlanComponents refuses it without
//     the flag, agent-controller);
//   - a day-2 reconciler deploy hides is `pilot reconcile --component <key>`
//     (reconcileComponentIndexes matches the catalog Key; pilot reconcile has
//     no --show-experimental, workflowCatalogEntries would hide an
//     experimental reconciler from it, and no such entry exists today).
//
// It returns "" when the deploy catalog has no entry for id.
func standaloneApplyCommand(catalog contract.Catalog, id string) string {
	component, known := catalog.Component(id)
	for _, entry := range deployCatalog {
		listed := false
		for _, entryID := range entryComponentIDs(entry) {
			if entryID == id {
				listed = true
			}
		}
		if !listed {
			continue
		}
		if catalogEntryInWorkflow(entry, false) {
			command := "pilot deploy --component " + id
			if known && component.Experimental {
				command += " --show-experimental"
			}
			return command
		}
		if entry.Reconcile {
			return "pilot reconcile --component " + entry.Key
		}
	}
	return ""
}

// siteRolesNotRunReport is what runSiteDeploy computed once for the run: the
// roles, or why they could not be computed. It travels to the delivery
// record through ctx, like mixedIdentityRunFrom and identityLockWaitFrom.
type siteRolesNotRunReport struct {
	Roles []siteRoleNotRun
	Err   error
}

type siteRolesNotRunKey struct{}

func withSiteRolesNotRun(ctx context.Context, report siteRolesNotRunReport) context.Context {
	return context.WithValue(ctx, siteRolesNotRunKey{}, report)
}

func siteRolesNotRunFrom(ctx context.Context) (siteRolesNotRunReport, bool) {
	report, ok := ctx.Value(siteRolesNotRunKey{}).(siteRolesNotRunReport)
	return report, ok
}

// computeSiteRolesNotRun builds the report for a site-wide run over inv and
// the operator's limit. A failure is data, not an error: the report is
// advisory and must never stop or change a deploy.
func computeSiteRolesNotRun(ctx context.Context, inv, limit string) siteRolesNotRunReport {
	root, err := resolveContractRoot("")
	if err != nil {
		return siteRolesNotRunReport{Err: err}
	}
	loader, err := contract.NewLoader(root)
	if err != nil {
		return siteRolesNotRunReport{Err: err}
	}
	catalog, err := loader.LoadDefaultCatalog()
	if err != nil {
		return siteRolesNotRunReport{Err: fmt.Errorf("load contract catalog: %w", err)}
	}
	roles, err := siteRolesNotRunInScope(ctx, catalog, inv, limit)
	return siteRolesNotRunReport{Roles: roles, Err: err}
}

// printSiteRolesNotRun writes the report through the CLI writer: the
// operator needs it to understand the run, so it is user UX, not a log
// (AGENTS.md section 5.4). Nothing is printed when no assigned role is left
// out; a failed computation is one warning line.
func printSiteRolesNotRun(out io.Writer, report siteRolesNotRunReport) {
	if report.Err != nil {
		fmt.Fprintf(out, "⚠️  無法列出 site.yml 不會執行的主機角色（不影響這次部署）：%s\n", firstLineBounded(report.Err.Error(), 300))
		return
	}
	if len(report.Roles) == 0 {
		return
	}
	fmt.Fprintln(out, "⚠️  下列 inventory 已指定的主機角色不在 playbooks/site.yml 裡，這次全站部署不會套用它們，也不會把它們記成已部署：")
	for _, role := range report.Roles {
		fmt.Fprintf(out, "  - 主機 %s：角色 %s（元件 %s）\n", strings.Join(role.Hosts, ", "), role.Role, role.Component)
		if role.Apply != "" {
			fmt.Fprintf(out, "      要套用請另外執行：%s\n", role.Apply)
		} else {
			fmt.Fprintln(out, "      要套用：deploy 精靈沒有這個元件的項目，請依 DELIVERY.md 直接執行它的 apply playbook")
		}
	}
	fmt.Fprintln(out)
}

// siteRolesNotRunMetadata renders roles into the delivery run's
// non-sensitive metadata as "<host>:<role>:<component>", sorted, one entry
// per host (the same shape as deferredHostsMetadata).
func siteRolesNotRunMetadata(roles []siteRoleNotRun) []string {
	var entries []string
	for _, role := range roles {
		for _, host := range role.Hosts {
			entries = append(entries, host+":"+role.Role+":"+role.Component)
		}
	}
	sort.Strings(entries)
	return entries
}

// addSiteRolesNotRunMetadata puts the report on a site.yml run's metadata:
// site_roles_not_run when roles were left out, site_roles_not_run_error when
// they could not be computed. Only the metadata map changes. The run's
// Components and Hosts stay what was applied (AGENTS.md section 5.8): an
// unrun role in them would make `pilot runs last-success --host <host>`
// claim a deployment that never happened.
func addSiteRolesNotRunMetadata(ctx context.Context, playbook string, metadata map[string]any) {
	if playbook != "playbooks/site.yml" {
		return
	}
	report, ok := siteRolesNotRunFrom(ctx)
	if !ok {
		return
	}
	if report.Err != nil {
		metadata["site_roles_not_run_error"] = firstLineBounded(report.Err.Error(), 300)
		return
	}
	if entries := siteRolesNotRunMetadata(report.Roles); len(entries) > 0 {
		metadata["site_roles_not_run"] = entries
	}
}

// firstLineBounded keeps the first line of s, cut to at most limit bytes (on
// a rune boundary): an ansible stderr must not fill a run record.
func firstLineBounded(s string, limit int) string {
	s = firstLine(s)
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
