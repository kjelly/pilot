// roster_freeipa_client_autofill.go auto-fills the roster's hosts: list
// with hosts.yml hosts that carry the freeipa-client role but have no
// roster host entry at all — the exact gap that makes hostgroup/HBAC/
// sudo membership referencing them fail closed for the outbound webhook
// projection (internal/outbound/projection.go's namespaceHostRefs
// referential-integrity check) even though the host is genuinely
// enrolled. Mirrors AppendMissingNFSServerStub's "derive from inventory,
// append only if missing, never touch existing content" convention:
// purely additive and idempotent, so it needs no confirmation prompt —
// same reasoning as ensureRosterSchemaCurrentBanner
// (cmd/pilot/cmd/edit_tui_roster.go)'s auto-migration.
package inventory

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// AutoFillFreeIPAClientRosterHosts appends a roster hosts: entry (FQDN +
// ansible_host as ip_address) for every hosts.yml host tagged
// freeipa-client that has no roster host entry yet, in ANY state — a
// host an operator already decommissioned via SetRosterHostAbsent is
// never resurrected, since its state: absent entry already counts as
// "has an entry." Returns the FQDNs it appended, sorted; nil, nil if
// there was nothing to do (no hosts.yml, no qualifying host, or every
// qualifying host already has an entry). dir is the workspace directory
// (hosts.yml, and group_vars/freeipa.yml as the domain fallback); path
// is the roster file.
func AutoFillFreeIPAClientRosterHosts(dir, path string) ([]string, error) {
	// A first look without the lock, so a roster that already lists every
	// host — the common case on every deploy — neither gets lock files nor
	// fails over one another user left; the same look decides under the
	// lock, held to the last append so a host another writer adds meanwhile
	// is not appended twice.
	missing, err := missingFreeIPAClientRosterHosts(dir, path)
	if err != nil || len(missing) == 0 {
		return nil, err
	}
	lk, err := lockRosterFile(path)
	if err != nil {
		return nil, err
	}
	defer lk.release() //nolint:errcheck
	if missing, err = missingFreeIPAClientRosterHosts(dir, lk.target); err != nil {
		return nil, err
	}
	var added []string
	for _, host := range missing {
		if err := appendTopLevelRosterEntryLocked(lk, "hosts", host); err != nil {
			return added, err
		}
		added = append(added, host.Name)
	}
	sort.Strings(added)
	return added, nil
}

// missingFreeIPAClientRosterHosts is the hosts: entries
// AutoFillFreeIPAClientRosterHosts would append to the roster at path.
func missingFreeIPAClientRosterHosts(dir, path string) ([]rosterHostStub, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, err
	}

	domain, _ := RosterDomain(path)
	if strings.TrimSpace(domain) == "" {
		// group_vars/freeipa.yml is another file than the roster this writes
		// into: a freeipa_domain that is a template shaped literal (or not a DNS
		// name) is refused, because the roster host name built from it is loaded
		// with include_vars and evaluated (issue #633). A domain that is simply not
		// there is "no domain": a host whose name is not already an FQDN is skipped.
		var domainErr error
		domain, domainErr = FreeIPADomain(dir)
		if domainErr != nil && !errors.Is(domainErr, ErrFreeIPADomainMissing) && !os.IsNotExist(domainErr) {
			return nil, domainErr
		}
	}
	domain = strings.TrimSpace(domain)

	existing := map[string]bool{}
	for _, raw := range listField(root, "hosts") {
		if name := stringField(asMap(raw), "name"); name != "" {
			existing[strings.ToLower(name)] = true
		}
	}

	data, err := os.ReadFile(filepath.Join(dir, "hosts.yml"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	hf, err := Parse(data)
	if err != nil {
		return nil, err
	}

	var missing []rosterHostStub
	for _, h := range hf.Hosts {
		if !hasRoleTag(h.Roles, "freeipa-client") {
			continue
		}
		fqdn := h.Name
		if !ValidRosterHostFQDN(fqdn) {
			if domain == "" {
				continue
			}
			var fqdnErr error
			if fqdn, fqdnErr = RosterHostFQDN(h.Name, domain); fqdnErr != nil {
				return nil, fmt.Errorf("host %q: %w", h.Name, fqdnErr)
			}
		}
		// FQDNs are case-insensitive (and this roster's own convention is
		// lowercase, e.g. dt-port6000.linker.internal) — lowercasing here
		// is what stops hosts.yml's literal key casing (LKVS-B200-U05)
		// from creating a second roster host entry for the same machine
		// that a differently-cased existing entry already covers.
		fqdn = strings.ToLower(fqdn)
		if existing[fqdn] {
			continue
		}
		// The address is written into a roster that include_vars loads, where an
		// untagged `{{ ... }}` is evaluated: a literal that looks like a template is
		// refused (naming the host), never copied into the roster as plain text.
		address, err := h.AnsibleHostForEvaluation()
		if err != nil {
			return nil, err
		}
		ip := strings.TrimSpace(address)
		if ip == "" {
			continue
		}
		existing[fqdn] = true
		missing = append(missing, rosterHostStub{Name: fqdn, State: "present", IPAddress: ip})
	}
	return missing, nil
}

func hasRoleTag(roles []string, want string) bool {
	for _, r := range roles {
		if r == want {
			return true
		}
	}
	return false
}
