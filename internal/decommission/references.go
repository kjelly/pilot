package decommission

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/kjelly/pilot/internal/inventory"
)

// ScanReferences discovers and classifies every workspace reference to host
// before any mutation (spec.md §12, INV-6). It is best-effort for optional
// manifests: an absent roster/freeipa-dns.yaml/internal-endpoints.yaml is
// not an error, since spec.md §12 only requires inspecting them "if
// present". It never opens a connection to a live system — every input here
// is a workspace file already on disk (INV-2's "plan before mutation" and
// the read-only contract in planner.go's Plan depend on that).
//
// Path convention: freeipa-dns.yaml and internal-endpoints.yaml live at
// <workspaceDir>/freeipa-dns.yaml and <workspaceDir>/internal-endpoints.yaml
// — the fixed, non-configurable convention already used throughout
// cmd/pilot/cmd (edit_tui_dns.go, edit_tui_internal_endpoints.go,
// internal_endpoint_cli.go, deploy.go's autoFillWorkspaceManifestFile — see
// `grep -rn "freeipa-dns.yaml\|internal-endpoints.yaml" cmd/pilot/cmd/`).
// The canonical FreeIPA roster has no such fixed workspace-root path; it is
// a per-host inventory variable (host.Extra["freeipa_roster_file"], see
// internal/inventory/inventory.go's hostNeedsFreeIPARoster/Lint), resolved
// relative to workspaceDir when not absolute.
func ScanReferences(workspaceDir string, hosts []inventory.Host, host inventory.Host) ([]Reference, []Warning) {
	var refs []Reference
	var warnings []Warning

	hv, hvWarning := scanHostVars(workspaceDir, host.Name)
	if hv != nil {
		refs = append(refs, *hv)
	}
	if hvWarning != nil {
		warnings = append(warnings, *hvWarning)
	}

	rosterRefs, rosterWarnings := scanFreeIPARoster(workspaceDir, hosts, host)
	refs = append(refs, rosterRefs...)
	warnings = append(warnings, rosterWarnings...)

	refs = append(refs, scanDNSManifest(workspaceDir, host.Name)...)
	refs = append(refs, scanInternalEndpoints(workspaceDir, host.Name)...)

	// Historical evidence (Pilot's own delivery/verify evidence store,
	// internal/store) is deliberately never scanned here: spec.md §5.4/§19
	// classify historical records as never-an-active-reference, so simply
	// not inspecting internal/store at all already satisfies "historical
	// evidence not treated as active reference" (spec.md §33) — there is
	// no code path here that could mistakenly surface one.

	return refs, warnings
}

// scanHostVars finds the host's host_vars file. A host whose name is not one file
// name (a path separator, `.`, `..`, a line break) has no host_vars file pilot
// could have written; that is reported as a warning rather than skipped in
// silence, so a decommission does not look clean about a file it never looked
// for. A name that is merely not a plain name (`fe80::1`, `web 1`) is one file
// name and is scanned like any other.
func scanHostVars(workspaceDir, hostName string) (*Reference, *Warning) {
	file, nameErr := inventory.HostVarsFileName(hostName)
	if nameErr != nil {
		return nil, &Warning{Code: "host_vars_unscannable", Detail: "the host name is not a single file name, so no host_vars file for it was looked for: " + nameErr.Error()}
	}
	rel := filepath.Join("host_vars", file)
	path := filepath.Join(workspaceDir, rel)
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, &Warning{Code: "host_vars_unscannable", Detail: "could not look for " + rel + ": " + err.Error()}
	}
	return &Reference{
		Source:         "host_vars",
		Kind:           "host_vars_file",
		Identity:       rel,
		Classification: classifyOwnership(OwnershipCanonicalRosterExact, true),
		Detail:         "host-owned file, exclusively about this host — archived/removed at finalization",
	}, nil
}

// rosterPathFor resolves the workspace's canonical FreeIPA roster path.
// host's own inventory variable wins when set; otherwise this falls back
// to whichever OTHER host in the workspace declares one (sorted by name,
// first match) — the same "look at whatever any host already carries"
// convention checkRosterCompleteness/discoverRosterFilePath/
// autoFillFreeIPARosterFile (cmd/pilot/cmd) already use, since the
// canonical roster is a workspace-wide file, not a per-host one: only the
// FreeIPA server (or an nfs-server/nfs-client host) conventionally
// declares freeipa_roster_file, while an ordinary freeipa-client host —
// the overwhelmingly common decommission target — normally does not. Bug
// found live via a real vm-target `pilot host decommission apply` run
// (2026-09-11): without this fallback, a plain client host's roster
// references were silently never scanned (ScanReferences) and its central
// roster-absent/host-del step was a silent no-op (freeipaRosterAbsentStep
// short-circuits on an empty roster path) — the plan looked clean but the
// FreeIPA host object and roster entry were never actually removed, and
// `apply` deadlocked forever at "active_residue" with no way to progress.
// Returns "" when NO host in the workspace declares one (most workspaces
// without any FreeIPA integration — see inventory.hostNeedsFreeIPARoster).
// RosterPathFor is rosterPathFor's exported form — used by cmd/pilot/cmd
// to resolve the SAME roster path Plan/CheckFreshness derive internally,
// so CLI wiring that constructs a live provider (e.g.
// providers.NewFreeIPAClientProvider's ExtraArgs) can pass
// "-e freeipa_roster_file=<path>" pointing at exactly the file Plan's
// RosterPath/step Params referenced (spec.md §16.4) — never a
// independently-guessed path.
//
// The path becomes `-e freeipa_roster_file=<path>` of the playbooks a decommission
// runs, an extra var Ansible evaluates, so it is read through
// Host.ExtraForEvaluation: a value stored as an `!unsafe` literal that looks like
// a template is a *ansibleliteral.RefusedLiteral naming the host and the key, never
// handed on (issue #633).
func RosterPathFor(workspaceDir string, hosts []inventory.Host, host inventory.Host) (string, error) {
	return rosterPathFor(workspaceDir, hosts, host)
}

func rosterPathFor(workspaceDir string, hosts []inventory.Host, host inventory.Host) (string, error) {
	p, err := host.ExtraForEvaluation("freeipa_roster_file")
	if err != nil {
		return "", err
	}
	p = strings.TrimSpace(p)
	if p == "" {
		if p, err = discoverRosterFileFromHosts(hosts); err != nil {
			return "", err
		}
	}
	if p == "" {
		return "", nil
	}
	if filepath.IsAbs(p) {
		return p, nil
	}
	return filepath.Join(workspaceDir, p), nil
}

// discoverRosterFileFromHosts finds the first (sorted by name, for
// determinism) freeipa_roster_file value declared by any host in hosts —
// mirrors cmd/pilot/cmd's discoverRosterFilePath, operating on
// inventory.Host.Extra instead of an already-resolved ansible hostvars map. The
// first host that declares a value decides, and a value that is a template-shaped
// `!unsafe` literal is refused (the same choke point as rosterPathFor), never
// skipped in favour of the next host: skipping would put a different roster than
// the operator's into the playbook run.
func discoverRosterFileFromHosts(hosts []inventory.Host) (string, error) {
	sorted := append([]inventory.Host(nil), hosts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, h := range sorted {
		if h.Extra["freeipa_roster_file"] == "" {
			continue
		}
		p, err := h.ExtraForEvaluation("freeipa_roster_file")
		if err != nil {
			return "", err
		}
		if p = strings.TrimSpace(p); p != "" {
			return p, nil
		}
	}
	return "", nil
}

func scanFreeIPARoster(workspaceDir string, hosts []inventory.Host, host inventory.Host) ([]Reference, []Warning) {
	path, err := rosterPathFor(workspaceDir, hosts, host)
	if err != nil {
		return nil, []Warning{{Code: "roster_path_refused", Detail: "the FreeIPA roster was not scanned: " + err.Error()}}
	}
	if path == "" {
		return nil, nil
	}
	if _, err := os.Stat(path); err != nil {
		return nil, nil // best-effort: absent roster is not an error
	}
	root, err := inventory.ReadRosterAsMapFile(path)
	if err != nil {
		if err == inventory.ErrRosterEncrypted {
			return nil, []Warning{{
				Code:   "roster_encrypted",
				Detail: "FreeIPA roster " + path + " is ansible-vault encrypted — cannot scan it for references without a vault password; treat as unresolved",
			}}
		}
		return nil, []Warning{{Code: "roster_unreadable", Detail: "could not scan FreeIPA roster " + path + " for references: " + err.Error()}}
	}

	var refs []Reference

	// Canonical top-level host declaration.
	for _, raw := range asAnyList(root["hosts"]) {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if stringFieldGeneric(m, "name") == host.Name || stringFieldGeneric(m, "fqdn") == host.Name {
			refs = append(refs, Reference{
				Source: "freeipa-roster", Kind: "canonical_host_declaration",
				Identity:       path,
				Classification: classifyOwnership(OwnershipCanonicalRosterExact, true),
				Detail:         "canonical roster host entry — completes to state: absent",
			})
		}
	}

	refs = append(refs, scanRosterGroupList(root, "hostgroups", "hostgroup_membership", host.Name)...)
	refs = append(refs, scanRosterGroupList(root, "netgroups", "netgroup_membership", host.Name)...)
	refs = append(refs, scanRosterRuleList(root, "hbac", "hbac_rule", host.Name)...)
	refs = append(refs, scanRosterRuleList(root, "sudo", "sudo_rule", host.Name)...)

	return refs, nil
}

// scanRosterGroupList scans root[listKey][] entries (hostgroups/netgroups
// shape: {name, membership: {hosts: [...]}}) for exact membership of
// hostName -> AUTO_REMOVE. An entry whose name merely CONTAINS hostName as
// a substring, without exact membership, is surfaced as FOREIGN_UNKNOWN —
// never silently dropped, never auto-deleted (spec.md §5.6/HD28).
func scanRosterGroupList(root map[string]any, listKey, kind, hostName string) []Reference {
	var refs []Reference
	for _, raw := range asAnyList(root[listKey]) {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name := stringFieldGeneric(m, "name")
		membership, _ := m["membership"].(map[string]any)
		exact := false
		for _, h := range asAnyList(membership["hosts"]) {
			if hs, ok := h.(string); ok && hs == hostName {
				exact = true
				break
			}
		}
		if exact {
			refs = append(refs, Reference{
				Source: "freeipa-roster", Kind: kind, Identity: name,
				Classification: classifyOwnership(OwnershipCanonicalRosterExact, true),
				Detail:         "exact roster membership match",
			})
			continue
		}
		if name != hostName && strings.Contains(name, hostName) {
			refs = append(refs, Reference{
				Source: "freeipa-roster", Kind: kind, Identity: name,
				Classification: classifyOwnership(OwnershipUnknown, false),
				Detail:         "name contains the host name as a substring only — not ownership evidence, left untouched",
			})
		}
	}
	return refs
}

// scanRosterRuleList scans root[sectionKey].rules[] (hbac/sudo shape:
// {name, targets: {hosts: [...]}}) for exact direct-host targets.
func scanRosterRuleList(root map[string]any, sectionKey, kind, hostName string) []Reference {
	section, _ := root[sectionKey].(map[string]any)
	var refs []Reference
	for _, raw := range asAnyList(section["rules"]) {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name := stringFieldGeneric(m, "name")
		targets, _ := m["targets"].(map[string]any)
		for _, h := range asAnyList(targets["hosts"]) {
			if hs, ok := h.(string); ok && hs == hostName {
				refs = append(refs, Reference{
					Source: "freeipa-roster", Kind: kind, Identity: name,
					Classification: classifyOwnership(OwnershipCanonicalRosterExact, true),
					Detail:         "exact direct host target",
				})
				break
			}
		}
	}
	return refs
}

func scanDNSManifest(workspaceDir, hostName string) []Reference {
	path := filepath.Join(workspaceDir, "freeipa-dns.yaml")
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	root, err := inventory.LoadDNSManifest(path)
	if err != nil {
		return nil
	}
	dns, _ := root["dns"].(map[string]any)
	var refs []Reference
	for _, rawZone := range asAnyList(dns["zones"]) {
		zone, ok := rawZone.(map[string]any)
		if !ok {
			continue
		}
		zoneName := stringFieldGeneric(zone, "name")
		for _, rawRecord := range asAnyList(zone["records"]) {
			record, ok := rawRecord.(map[string]any)
			if !ok {
				continue
			}
			target, _ := record["target"].(map[string]any)
			if stringFieldGeneric(target, "inventory_host") != hostName {
				continue
			}
			refs = append(refs, Reference{
				Source: "freeipa-dns.yaml", Kind: "dns_record",
				Identity:       zoneName + "/" + stringFieldGeneric(record, "name") + " " + stringFieldGeneric(record, "type"),
				Classification: classifyOwnership(OwnershipComponentManaged, true),
				Detail:         "record's target.inventory_host is the retiring host — Pilot-managed, surgical exact-value deletion only (INV-14)",
			})
		}
	}
	return refs
}

func scanInternalEndpoints(workspaceDir, hostName string) []Reference {
	path := filepath.Join(workspaceDir, "internal-endpoints.yaml")
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	root, err := inventory.LoadInternalEndpointManifest(path)
	if err != nil {
		return nil
	}
	var refs []Reference
	for _, rawEndpoint := range asAnyList(root["endpoints"]) {
		endpoint, ok := rawEndpoint.(map[string]any)
		if !ok {
			continue
		}
		fqdn := stringFieldGeneric(endpoint, "fqdn")
		route, _ := endpoint["route"].(map[string]any)

		if target, ok := route["target"].(map[string]any); ok && stringFieldGeneric(target, "inventory_host") == hostName {
			refs = append(refs, Reference{
				Source: "internal-endpoints.yaml", Kind: "endpoint_target",
				Identity:       fqdn,
				Classification: RequiresReplacement,
				Detail:         "endpoint route.target.inventory_host is the retiring host — must be removed or repointed before decommission can proceed",
			})
		}
		if proxy, ok := route["proxy"].(map[string]any); ok && stringFieldGeneric(proxy, "inventory_host") == hostName {
			refs = append(refs, Reference{
				Source: "internal-endpoints.yaml", Kind: "endpoint_proxy",
				Identity:       fqdn,
				Classification: RequiresReplacement,
				Detail:         "endpoint route.proxy.inventory_host is the retiring host — must be removed or repointed before decommission can proceed",
			})
		}
	}
	return refs
}

func asAnyList(v any) []any {
	list, _ := v.([]any)
	return list
}

func stringFieldGeneric(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}
