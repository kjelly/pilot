package inventory

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"go.yaml.in/yaml/v3"
)

// ErrRosterEncrypted is returned by the roster helpers below when the file
// at the given path is an ansible-vault-encrypted blob rather than plain
// YAML. Callers should treat this as "cannot verify" — not as a missing-nfs
// violation and not as license to rewrite the file — since Go has no vault
// password to look inside it here; the roster may well already be correct.
var ErrRosterEncrypted = errors.New("inventory: roster file is ansible-vault encrypted, cannot inspect without a vault password")

// rosterHead is a read-only partial decode of just the fields the nfs:
// auto-completion needs — never remarshaled as a whole, so it can't lose or
// reorder any of the roster's other content (users/groups/hbac/sudo/...).
type rosterHead struct {
	FreeIPA struct {
		Domain string `yaml:"domain"`
	} `yaml:"freeipa"`
	NFS struct {
		Servers []struct {
			ServicePrincipal struct {
				Principal string `yaml:"principal"`
			} `yaml:"service_principal"`
		} `yaml:"servers"`
	} `yaml:"nfs"`
}

// freeIPAGroupVarsFile is the workspace file FreeIPADomain and FreeIPAServerFQDN
// read, named in a refusal.
const freeIPAGroupVarsFile = "group_vars/freeipa.yml"

// ErrFreeIPADomainMissing is returned by FreeIPADomain when group_vars/freeipa.yml
// has no (non-blank) freeipa_domain.
var ErrFreeIPADomainMissing = errors.New("freeipa_domain is missing from group_vars/freeipa.yml")

// ErrInvalidFreeIPAValue is the refusal of a freeipa_domain or freeipa_server_fqdn
// that is not a DNS name: a name pilot would build a roster host or a service
// principal from has to be one (ansibleliteral.CanonicalDomain), so text that is
// not -- a template, a quote, a space -- is never put into a file Ansible loads.
// It never carries the text.
var ErrInvalidFreeIPAValue = errors.New("inventory: a FreeIPA name in group_vars/freeipa.yml is not a DNS name")

// freeIPAGroupVarString reads key of group_vars/freeipa.yml as a string with its
// tag: yaml.Unmarshal into a map would strip `!unsafe`, and the text of a value a
// remote edit session stored as a literal (a template shaped freeipa_domain) would
// then be built into a roster host name that include_vars evaluates (issue #633).
// ok=false when the key is absent or not a string.
func freeIPAGroupVarString(workspaceDir, key string) (text string, literal, ok bool, err error) {
	data, err := os.ReadFile(filepath.Join(workspaceDir, "group_vars", "freeipa.yml"))
	if err != nil {
		return "", false, false, err
	}
	doc, err := parseYAMLDocument(data)
	if err != nil {
		return "", false, false, fmt.Errorf("parse FreeIPA group vars: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", false, false, nil
	}
	node, _ := mappingValue(doc.Content[0], key)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false, false, nil
	}
	if ansibleliteral.IsTagged(node) {
		return node.Value, true, true, nil
	}
	if node.ShortTag() != "!!str" {
		return "", false, false, nil
	}
	return node.Value, false, true, nil
}

// freeIPAName is the checked text of a FreeIPA name: refused when it is stored as
// a template shaped `!unsafe` literal (ansibleliteral.RefusedLiteral naming the
// file and the key), refused when it is not a DNS name (ErrInvalidFreeIPAValue,
// the one definition of ansibleliteral.CanonicalDomain/CanonicalFQDN), and the
// trimmed text otherwise.
func freeIPAName(key, text string, literal bool, fqdn bool) (string, error) {
	text, err := ansibleliteral.ForEvaluation(freeIPAGroupVarsFile, key, strings.TrimSpace(text), literal)
	if err != nil {
		return "", err
	}
	check := ansibleliteral.CanonicalDomain
	if fqdn {
		check = ansibleliteral.CanonicalFQDN
	}
	if _, err := check(text); err != nil {
		return "", fmt.Errorf("%w: %s %s (the text is not repeated)", ErrInvalidFreeIPAValue, freeIPAGroupVarsFile, key)
	}
	return text, nil
}

// FreeIPADomain reads the deployment domain from group_vars/freeipa.yml.
// The domain is inventory configuration, not roster data; keeping this
// lookup here lets controller-side helpers derive FQDNs without duplicating
// the value in .vault/ipa-identity.yaml.
//
// The domain becomes part of a roster host name and an nfs service principal
// that include_vars evaluates, so it is read with its tag and held to the one
// definition of a DNS name: a freeipa_domain stored as a template shaped `!unsafe`
// literal is a *ansibleliteral.RefusedLiteral, and any other text that is not a DNS
// name is ErrInvalidFreeIPAValue (issue #633, review of b640cd2c).
func FreeIPADomain(workspaceDir string) (string, error) {
	text, literal, ok, err := freeIPAGroupVarString(workspaceDir, "freeipa_domain")
	if err != nil {
		return "", err
	}
	if !ok || strings.TrimSpace(text) == "" {
		return "", ErrFreeIPADomainMissing
	}
	return freeIPAName("freeipa_domain", text, literal, false)
}

// FreeIPAServerFQDN reads the deployment's FreeIPA server FQDN from
// group_vars/freeipa.yml, matching the same default the apply playbooks
// use ("{{ freeipa_server_fqdn | default('ipa1.' ~ ipa_domain) }}" in
// playbooks/apply/freeipa-{server,client,dns}-apply.yml) so the edit
// wizard never asks the user to hand-copy a value pilot can derive itself.
// Read with its tag and checked like FreeIPADomain.
func FreeIPAServerFQDN(workspaceDir string) (string, error) {
	text, literal, ok, err := freeIPAGroupVarString(workspaceDir, "freeipa_server_fqdn")
	if err != nil {
		return "", err
	}
	if ok && strings.TrimSpace(text) != "" {
		return freeIPAName("freeipa_server_fqdn", text, literal, true)
	}
	domain, err := FreeIPADomain(workspaceDir)
	if err != nil {
		return "", err
	}
	return "ipa1." + domain, nil
}

func readRosterHead(path string) (rosterHead, error) {
	data, err := readSecretSourceFile(path)
	if err != nil {
		return rosterHead{}, err
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "$ANSIBLE_VAULT") {
		return rosterHead{}, ErrRosterEncrypted
	}
	var head rosterHead
	if err := yaml.Unmarshal(data, &head); err != nil {
		return rosterHead{}, fmt.Errorf("parse roster %s: %w", path, err)
	}
	return head, nil
}

// RosterDomain returns the roster's freeipa.domain field.
func RosterDomain(path string) (string, error) {
	head, err := readRosterHead(path)
	if err != nil {
		return "", err
	}
	return head.FreeIPA.Domain, nil
}

// RosterHostFQDN derives the NFS service principal FQDN pilot assumes for a
// host: <inventory hostname>.<roster's freeipa.domain>. This matches every
// case seen in this codebase's fixtures but is an assumption — if a host's
// real ansible_fqdn differs, an auto-generated stub needs manual correction.
//
// It is also the second line of defence of every writer that puts the result
// into a roster (a roster is loaded with include_vars, where Ansible evaluates a
// template): the result must be a canonical DNS name
// (ansibleliteral.CanonicalFQDN, the definition a decommission holds an FQDN to),
// so a domain or a host name that carries a template, a quote or a space is an
// error, never a roster entry. The text is not repeated.
func RosterHostFQDN(hostName, domain string) (string, error) {
	domain = strings.TrimSpace(domain)
	fqdn := hostName + "." + domain
	_, domainErr := ansibleliteral.CanonicalDomain(domain)
	if _, err := ansibleliteral.CanonicalFQDN(fqdn); err != nil || domainErr != nil {
		return "", fmt.Errorf("%w: the host name and the FreeIPA domain do not make a DNS name for a roster host (the text is not repeated)", ErrInvalidFreeIPAValue)
	}
	return fqdn, nil
}

// RosterHasNFSServer reports whether the roster at path already has an
// nfs.servers entry whose service_principal.principal matches "nfs/<fqdn>".
func RosterHasNFSServer(path, fqdn string) (bool, error) {
	head, err := readRosterHead(path)
	if err != nil {
		return false, err
	}
	want := "nfs/" + fqdn
	for _, s := range head.NFS.Servers {
		if s.ServicePrincipal.Principal == want {
			return true, nil
		}
	}
	return false, nil
}

// nfsServerStub mirrors playbooks/apply/freeipa-identity.roster.example.yaml's
// nfs.servers[] entry shape (field order matches the example exactly).
// shares is intentionally left empty — actual NFS share definitions
// (paths/ACLs) are genuine site-specific content, explicitly out of scope
// for auto-generation; this stub only supplies what
// freeipa-nfs-server-apply.yml's gate needs to stop crashing on an
// undefined nfs: key.
type nfsServerStub struct {
	Host             string              `yaml:"host"`
	State            string              `yaml:"state"`
	ServicePrincipal nfsServicePrincipal `yaml:"service_principal"`
	Shares           []map[string]any    `yaml:"shares"`
}

type nfsServicePrincipal struct {
	Ensure    bool   `yaml:"ensure"`
	Principal string `yaml:"principal"`
	Keytab    string `yaml:"keytab"`
}

// AppendMissingNFSServerStub appends a minimal, fully-derived nfs.servers
// entry for hostName to the roster at path if one matching its principal
// isn't already present. It never touches or reorders any existing content
// — appended=false, nil means the roster already had a matching entry.
// ErrRosterEncrypted is returned unchanged (via RosterHasNFSServer)
// when the file can't be inspected at all, so callers can tell "nothing to
// do" apart from "couldn't check."
func AppendMissingNFSServerStub(path, hostName, domain string) (appended bool, err error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return false, fmt.Errorf("FreeIPA domain is required from group_vars/freeipa.yml")
	}
	fqdn, err := RosterHostFQDN(hostName, domain)
	if err != nil {
		return false, err
	}
	// A first look without the lock, so a roster that already has the
	// entry gets no lock files; the same check decides under the lock.
	has, err := RosterHasNFSServer(path, fqdn)
	if err != nil || has {
		return false, err
	}
	lk, err := lockRosterFile(path)
	if err != nil {
		return false, err
	}
	defer lk.release() //nolint:errcheck
	if has, err := RosterHasNFSServer(lk.target, fqdn); err != nil || has {
		return false, err
	}

	data, err := readSecretSourceFile(lk.target)
	if err != nil {
		return false, err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return false, fmt.Errorf("parse roster %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return false, fmt.Errorf("roster %s: expected a top-level YAML mapping", path)
	}
	top := root.Content[0]

	nfsNode := mappingChild(top, "nfs", yaml.MappingNode, "!!map")
	serversNode := mappingChild(nfsNode, "servers", yaml.SequenceNode, "!!seq")

	stub := nfsServerStub{
		Host:  fqdn,
		State: "present",
		ServicePrincipal: nfsServicePrincipal{
			Ensure:    true,
			Principal: "nfs/" + fqdn,
			Keytab:    "/etc/krb5.keytab",
		},
		Shares: []map[string]any{},
	}
	var entryNode yaml.Node
	if err := entryNode.Encode(stub); err != nil {
		return false, fmt.Errorf("encode nfs server stub: %w", err)
	}
	entryNode.HeadComment = "auto-generated from inventory hostname + roster domain — adjust if this host's real FQDN differs"
	serversNode.Content = append(serversNode.Content, &entryNode)

	rendered, err := yaml.Marshal(&root)
	if err != nil {
		return false, fmt.Errorf("render roster %s: %w", path, err)
	}
	if err := writeLockedRoster(lk, rendered); err != nil {
		return false, fmt.Errorf("write roster %s: %w", path, err)
	}
	return true, nil
}

// mappingChild finds mapNode's child value for key, creating it (and the
// key, as an empty node of the given kind/tag) if absent. Used to
// locate-or-create nfs: (a mapping) and nfs.servers: (a sequence) without
// disturbing any other key already present.
func mappingChild(mapNode *yaml.Node, key string, kind yaml.Kind, tag string) *yaml.Node {
	for i := 0; i+1 < len(mapNode.Content); i += 2 {
		if mapNode.Content[i].Value == key {
			return mapNode.Content[i+1]
		}
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	valNode := &yaml.Node{Kind: kind, Tag: tag}
	mapNode.Content = append(mapNode.Content, keyNode, valNode)
	return valNode
}

// findMappingChild is mappingChild's read-only sibling: it never creates a
// missing key, since replaceTopLevelRosterEntry treats "nothing to replace"
// as an error, not something to scaffold. mapNode may be nil (e.g. a
// roster that has never had an "hbac"/"sudo"/"nfs" section at all) — the
// roster_remove.go cascade walkers chain this off other findMappingChild
// calls that can themselves return nil, so this must not panic on that.
func findMappingChild(mapNode *yaml.Node, key string) *yaml.Node {
	if mapNode == nil {
		return nil
	}
	for i := 0; i+1 < len(mapNode.Content); i += 2 {
		if mapNode.Content[i].Value == key {
			return mapNode.Content[i+1]
		}
	}
	return nil
}

// readRosterAsMap reads and generically decodes the roster at path — the
// same read-only, cannot-lose-content posture as readRosterHead/
// ValidateRosterFile, just decoded as a plain map instead of a fixed
// struct or yaml.Node tree, for the append-simulation helpers below.
func readRosterAsMap(path string) (map[string]any, error) {
	data, err := readSecretSourceFile(path)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "$ANSIBLE_VAULT") {
		return nil, ErrRosterEncrypted
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse roster %s: %w", path, err)
	}
	return root, nil
}

// ReadRosterAsMapFile reads and generically decodes the roster at path as
// a plain map — the exported counterpart of readRosterAsMap, for callers
// outside this package (internal/accessgrants' Explain needs the raw root
// to pass to more than one of this package's Explain* functions without
// re-reading the file for each).
func ReadRosterAsMapFile(path string) (map[string]any, error) {
	return readRosterAsMap(path)
}

// RosterUserNames returns every user name in the roster at path, in file
// order — for display only (see ValidateRosterFile for real validation).
func RosterUserNames(path string) ([]string, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, err
	}
	return namesOf(listField(root, "users")), nil
}

// RosterGroupNames returns every group name in the roster at path, in file
// order — for display only.
func RosterGroupNames(path string) ([]string, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, err
	}
	return namesOf(listField(root, "groups")), nil
}

// RosterHostgroupNames returns every canonical hostgroup name in file order.
func RosterHostgroupNames(path string) ([]string, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, err
	}
	return namesOf(listField(root, "hostgroups")), nil
}

// RosterHostgroup returns one canonical hostgroup entry.
func RosterHostgroup(path, name string) (map[string]any, bool, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, false, err
	}
	entries := listField(root, "hostgroups")
	idx, _ := findNamedEntry(entries, name)
	if idx < 0 {
		return nil, false, nil
	}
	return asMap(entries[idx]), true, nil
}

// RosterGrantNames returns every grants[] entry name in file order (v3.0
// Core Access Governance spec.md §17).
func RosterGrantNames(path string) ([]string, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, err
	}
	return namesOf(listField(root, "grants")), nil
}

// RosterGrant returns one grants[] entry, exactly as readRosterAsMap
// already decodes it (the shape roster_grants.go's checkGrants reads).
// found=false when no such grant exists.
func RosterGrant(path, name string) (fields map[string]any, found bool, err error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, false, err
	}
	grants := listField(root, "grants")
	idx, _ := findNamedEntry(grants, name)
	if idx < 0 {
		return nil, false, nil
	}
	return asMap(grants[idx]), true, nil
}

// RosterCredentialPolicy returns one credential_policies[] entry, exactly
// as readRosterAsMap already decodes it. found=false when no such policy
// exists — v3.2 §11's `RosterGrant` counterpart.
func RosterCredentialPolicy(path, name string) (fields map[string]any, found bool, err error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, false, err
	}
	policies := listField(root, "credential_policies")
	idx, _ := findNamedEntry(policies, name)
	if idx < 0 {
		return nil, false, nil
	}
	return asMap(policies[idx]), true, nil
}

// SimulateAddRosterGrant reports what validating the roster at path would
// say if grant were appended to grants[], without writing anything.
// Callers should only call AppendRosterGrant once this reports no
// violations.
func SimulateAddRosterGrant(path string, grant map[string]any) ([]RosterViolation, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, err
	}
	root["grants"] = append(listField(root, "grants"), grant)
	return ValidateRoster(root), nil
}

// AppendRosterGrant appends grant — already fully constructed by the
// caller, since grants[]'s shape is too kind-conditional (temporary_grant/
// sudo_grant/breakglass each require different fields — see
// roster_grants.go) for a single minimal stub the way
// AppendRosterUser/Group/Hostgroup use — to the roster's grants[] list via
// yaml.Node surgery, the same technique appendTopLevelRosterEntry's other
// callers use: only this one node is added, nothing else in the file is
// disturbed. Callers should run SimulateAddRosterGrant first and only call
// this once it reports no violations — this function does not validate
// anything itself.
func AppendRosterGrant(path string, grant map[string]any) error {
	return appendTopLevelRosterEntry(path, "grants", grant)
}

// SimulateSetRosterGrant reports what validating the roster at path would
// say if the grants[] entry named name were replaced with updated,
// without writing anything.
func SimulateSetRosterGrant(path, name string, updated map[string]any) ([]RosterViolation, bool, error) {
	return simulateSetRosterNested(path, "grants", name, updated, "grant")
}

// SetRosterGrant replaces the named grants[] entry with updated —
// deleting a grant is SetRosterGrant with updated["state"] = "absent"
// (grants are declarative and soft-deleted via state, like hosts/hbac
// rules/sudo rules elsewhere in this schema — there is no separate
// "physical removal" primitive). Callers should run SimulateSetRosterGrant
// first and only call this once it reports no violations — this function
// does not validate anything itself, and errors rather than guessing if
// name doesn't exist or is ambiguous.
func SetRosterGrant(path, name string, updated map[string]any) error {
	return replaceTopLevelRosterEntry(path, "grants", name, updated)
}

// RosterHBACRuleNames returns canonical HBAC rule names in file order.
func RosterHBACRuleNames(path string) ([]string, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, err
	}
	return namesOf(listField(mapField(root, "hbac"), "rules")), nil
}

// RosterHBACRule returns one canonical HBAC rule entry.
func RosterHBACRule(path, name string) (map[string]any, bool, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, false, err
	}
	entries := listField(mapField(root, "hbac"), "rules")
	idx, _ := findNamedEntry(entries, name)
	if idx < 0 {
		return nil, false, nil
	}
	return asMap(entries[idx]), true, nil
}

func RosterHBACDisableAllowAll(path string) (bool, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return false, err
	}
	return boolFieldDefault(mapField(root, "hbac"), "disable_allow_all", false), nil
}

func SetRosterHBACDisableAllowAll(path string, value bool) error {
	lk, err := lockRosterFile(path)
	if err != nil {
		return err
	}
	defer lk.release() //nolint:errcheck
	data, err := readSecretSourceFile(lk.target)
	if err != nil {
		return err
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "$ANSIBLE_VAULT") {
		return ErrRosterEncrypted
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("roster %s: expected a top-level YAML mapping", path)
	}
	hbac := mappingChild(root.Content[0], "hbac", yaml.MappingNode, "!!map")
	key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "disable_allow_all"}
	val := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: fmt.Sprintf("%t", value)}
	for i := 0; i+1 < len(hbac.Content); i += 2 {
		if hbac.Content[i].Value == "disable_allow_all" {
			hbac.Content[i+1] = val
			goto render
		}
	}
	hbac.Content = append(hbac.Content, key, val)
render:
	rendered, err := yaml.Marshal(&root)
	if err != nil {
		return err
	}
	return writeLockedRoster(lk, rendered)
}

func SimulateSetRosterHostgroup(path, name string, updated map[string]any) ([]RosterViolation, bool, error) {
	return simulateSetRosterNested(path, "hostgroups", name, updated, "hostgroup")
}

func SimulateSetRosterHBACRule(path, name string, updated map[string]any) ([]RosterViolation, bool, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, false, err
	}
	hbac := mapField(root, "hbac")
	rules := listField(hbac, "rules")
	idx, ambiguous := findNamedEntry(rules, name)
	if ambiguous {
		return nil, true, fmt.Errorf("roster %s: HBAC rule %q is ambiguous", path, name)
	}
	if idx < 0 {
		return nil, false, nil
	}
	rules[idx] = updated
	hbac["rules"] = rules
	root["hbac"] = hbac
	return ValidateRoster(root), true, nil
}

func AppendRosterHostgroup(path, name string) error {
	return appendTopLevelRosterEntry(path, "hostgroups", map[string]any{
		"name": name, "state": "present", "description": name,
		"membership": map[string]any{"authoritative": true, "hosts": []string{}, "hostgroups": []string{}},
	})
}

// AppendRosterNFSClient appends one nfs_clients[] entry (see
// playbooks/apply/freeipa-nfs-client-apply.yml's roster-driven targeting) to
// the roster at path, creating the top-level nfs_clients list if the roster
// has never had one before. entry is typically {"hostgroup": <name>,
// "state": "present"}, optionally with "packages"/"automount"/
// "verification_mounts" — see freeipa-config.md §14.3.
func AppendRosterNFSClient(path string, entry map[string]any) error {
	return appendTopLevelRosterEntry(path, "nfs_clients", entry)
}

func AppendRosterHBACRule(path string, rule map[string]any) error {
	lk, err := lockRosterFile(path)
	if err != nil {
		return err
	}
	defer lk.release() //nolint:errcheck
	data, err := readSecretSourceFile(lk.target)
	if err != nil {
		return err
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "$ANSIBLE_VAULT") {
		return ErrRosterEncrypted
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("parse roster %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("roster %s: expected a top-level YAML mapping", path)
	}
	top := root.Content[0]
	hbac := mappingChild(top, "hbac", yaml.MappingNode, "!!map")
	rules := mappingChild(hbac, "rules", yaml.SequenceNode, "!!seq")
	var node yaml.Node
	if err := node.Encode(rule); err != nil {
		return err
	}
	rules.Content = append(rules.Content, &node)
	rendered, err := yaml.Marshal(&root)
	if err != nil {
		return err
	}
	return writeLockedRoster(lk, rendered)
}

func SimulateAddRosterHBACRule(path string, rule map[string]any) ([]RosterViolation, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, err
	}
	hbac := mapField(root, "hbac")
	if hbac == nil {
		// mapField returns nil, not an empty map, when "hbac" is absent
		// (e.g. a roster that has never had an HBAC rule before) —
		// assigning into a nil map panics, so it must be initialized
		// before the "rules" write below.
		hbac = map[string]any{}
	}
	hbac["rules"] = append(listField(hbac, "rules"), rule)
	root["hbac"] = hbac
	return ValidateRoster(root), nil
}

func SetRosterHostgroup(path, name string, updated map[string]any) error {
	return replaceTopLevelRosterEntry(path, "hostgroups", name, updated)
}

func SetRosterHBACRule(path, name string, updated map[string]any) error {
	lk, err := lockRosterFile(path)
	if err != nil {
		return err
	}
	defer lk.release() //nolint:errcheck
	data, err := readSecretSourceFile(lk.target)
	if err != nil {
		return err
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "$ANSIBLE_VAULT") {
		return ErrRosterEncrypted
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("roster %s: expected a top-level YAML mapping", path)
	}
	top := root.Content[0]
	hbac := findMappingChild(top, "hbac")
	if hbac == nil {
		return fmt.Errorf("roster %s: no hbac map", path)
	}
	rules := findMappingChild(hbac, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return fmt.Errorf("roster %s: no hbac.rules list", path)
	}
	idx := -1
	for i, item := range rules.Content {
		var m map[string]any
		if err := item.Decode(&m); err != nil {
			return err
		}
		if stringField(m, "name") == name {
			if idx >= 0 {
				return fmt.Errorf("roster %s: HBAC rule %q is ambiguous", path, name)
			}
			idx = i
		}
	}
	if idx < 0 {
		return fmt.Errorf("roster %s: no HBAC rule named %q", path, name)
	}
	var node yaml.Node
	if err := node.Encode(updated); err != nil {
		return err
	}
	rules.Content[idx] = &node
	rendered, err := yaml.Marshal(&root)
	if err != nil {
		return err
	}
	return writeLockedRoster(lk, rendered)
}

func simulateSetRosterNested(path, listKey, name string, updated map[string]any, kind string) ([]RosterViolation, bool, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, false, err
	}
	entries := listField(root, listKey)
	idx, ambiguous := findNamedEntry(entries, name)
	if ambiguous {
		return nil, true, fmt.Errorf("roster %s: %s %q is ambiguous", path, kind, name)
	}
	if idx < 0 {
		return nil, false, nil
	}
	entries[idx] = updated
	root[listKey] = entries
	return ValidateRoster(root), true, nil
}

// findNamedEntry returns the index of the entry named name within list (a
// users[]/groups[]-shaped []any of map[string]any decodes), or -1 if none
// match. ambiguous is true when more than one entry already shares the
// name — a pre-existing corruption ValidateRoster's "unique user/group
// names" rule would already flag; the write path (SimulateSetRosterUser/
// Group, SetRosterUser/Group) treats this as its own error rather than
// guessing which entry was meant. The read path (RosterUser/RosterGroup
// below) is display-only, so it just takes the first match.
func findNamedEntry(list []any, name string) (idx int, ambiguous bool) {
	idx = -1
	for i, raw := range list {
		if stringField(asMap(raw), "name") == name {
			if idx >= 0 {
				return idx, true
			}
			idx = i
		}
	}
	return idx, false
}

// RosterUser returns the named user's full field map, exactly as
// readRosterAsMap already decodes it (matching the shape
// roster_validate.go's checkUsers reads: name/state/first/last/
// display_name/email/uid/gid/login_shell/home_directory/password/
// ssh_keys/enabled). found=false when no such user exists.
func RosterUser(path, name string) (fields map[string]any, found bool, err error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, false, err
	}
	users := listField(root, "users")
	idx, _ := findNamedEntry(users, name)
	if idx < 0 {
		return nil, false, nil
	}
	return asMap(users[idx]), true, nil
}

// RosterGroup is RosterUser's group counterpart.
func RosterGroup(path, name string) (fields map[string]any, found bool, err error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, false, err
	}
	groups := listField(root, "groups")
	idx, _ := findNamedEntry(groups, name)
	if idx < 0 {
		return nil, false, nil
	}
	return asMap(groups[idx]), true, nil
}

// SimulateAddRosterUser reports what ValidateRoster would say about the
// roster at path if name were added as a minimal user stub (name + state:
// present only, matching AppendRosterUser exactly) — without writing
// anything. Callers should only call AppendRosterUser once this returns no
// violations, so a roster never gets a mutation that would fail
// freeipa-identity-apply.yml's real gates.
func SimulateAddRosterUser(path, name string) ([]RosterViolation, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, err
	}
	root["users"] = append(listField(root, "users"), map[string]any{"name": name, "state": "present", "enabled": true})
	return ValidateRoster(root), nil
}

// SimulateAddRosterGroup is SimulateAddRosterUser's group counterpart —
// see AppendRosterGroup for the stub shape this mirrors.
func SimulateAddRosterGroup(path, name, category string) ([]RosterViolation, error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, err
	}
	root["groups"] = append(listField(root, "groups"), map[string]any{"name": name, "state": "present", "category": category})
	return ValidateRoster(root), nil
}

// SimulateSetRosterUser reports what ValidateRoster would say about the
// roster at path if the named user's entry were replaced by updated —
// without writing anything. found=false means no such user exists. err is
// non-nil (not a violation) when name is ambiguous — more than one user
// already shares it, a pre-existing corruption this refuses to guess
// through rather than silently picking one. Callers should only call
// SetRosterUser once this returns no violations.
func SimulateSetRosterUser(path, name string, updated map[string]any) (violations []RosterViolation, found bool, err error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, false, err
	}
	users := listField(root, "users")
	idx, ambiguous := findNamedEntry(users, name)
	if ambiguous {
		return nil, true, fmt.Errorf("roster %s: name %q is ambiguous (more than one user already has it); fix the duplicate by hand first", path, name)
	}
	if idx < 0 {
		return nil, false, nil
	}
	users[idx] = updated
	root["users"] = users
	return ValidateRoster(root), true, nil
}

// SimulateSetRosterGroup is SimulateSetRosterUser's group counterpart.
func SimulateSetRosterGroup(path, name string, updated map[string]any) (violations []RosterViolation, found bool, err error) {
	root, err := readRosterAsMap(path)
	if err != nil {
		return nil, false, err
	}
	groups := listField(root, "groups")
	idx, ambiguous := findNamedEntry(groups, name)
	if ambiguous {
		return nil, true, fmt.Errorf("roster %s: name %q is ambiguous (more than one group already has it); fix the duplicate by hand first", path, name)
	}
	if idx < 0 {
		return nil, false, nil
	}
	groups[idx] = updated
	root["groups"] = groups
	return ValidateRoster(root), true, nil
}

// rosterUserStub is the minimal, valid shape AppendRosterUser writes —
// every other user field (email/ssh_keys/password/...) is optional per
// the roster schema and left for the operator to fill in by hand
// afterward; see freeipa-identity.roster.example.yaml for the full shape.
// Enabled is written explicitly (mirroring the HBAC/sudo rule stubs) rather
// than left absent: freeipa-identity-apply.yml defaults a missing `enabled`
// to true, but the roster manager's own detail screen displayed the field
// as "false" when absent — a brand-new user showed as disabled in the
// editor while reconcile actually left them enabled (confirmed live against
// a real FreeIPA server: kinit succeeded). Writing it explicitly keeps the
// persisted value and the editor's display in agreement.
type rosterUserStub struct {
	Name    string `yaml:"name"`
	State   string `yaml:"state"`
	Enabled bool   `yaml:"enabled"`
}

// rosterGroupStub is AppendRosterGroup's minimal, valid shape — category
// is required (it drives the name-prefix gate), everything else optional.
type rosterGroupStub struct {
	Name     string `yaml:"name"`
	State    string `yaml:"state"`
	Category string `yaml:"category"`
}

// AppendRosterUser appends a minimal user stub to the roster's top-level
// users: list, preserving all other content exactly (yaml.Node surgery,
// same technique as AppendMissingNFSServerStub — never a full-struct
// remarshal, so nothing else in the file is disturbed). Callers should run
// SimulateAddRosterUser first and only call this once it reports no
// violations — this function does not validate anything itself.
func AppendRosterUser(path, name string) error {
	return appendTopLevelRosterEntry(path, "users", rosterUserStub{Name: name, State: "present", Enabled: true})
}

// AppendRosterGroup is AppendRosterUser's group counterpart. See
// SimulateAddRosterGroup.
func AppendRosterGroup(path, name, category string) error {
	return appendTopLevelRosterEntry(path, "groups", rosterGroupStub{Name: name, State: "present", Category: category})
}

// rosterHostStub is AppendRosterHost's minimal, valid shape — name and
// ip_address are the only fields checkHosts requires (roster_validate.go).
type rosterHostStub struct {
	Name      string `yaml:"name"`
	State     string `yaml:"state"`
	IPAddress string `yaml:"ip_address"`
}

// AppendRosterHost appends a minimal host stub to the roster's top-level
// hosts: list, preserving all other content exactly. See AppendRosterUser's
// doc comment for the general contract; name must be FQDN-shaped and
// ipAddress IPv4-shaped or checkHosts will reject it.
func AppendRosterHost(path, name, ipAddress string) error {
	return appendTopLevelRosterEntry(path, "hosts", rosterHostStub{Name: name, State: "present", IPAddress: ipAddress})
}

func appendTopLevelRosterEntry(path, listKey string, stub any) error {
	lk, err := lockRosterFile(path)
	if err != nil {
		return err
	}
	defer lk.release() //nolint:errcheck
	return appendTopLevelRosterEntryLocked(lk, listKey, stub)
}

// appendTopLevelRosterEntryLocked is appendTopLevelRosterEntry for a caller
// that already holds the roster's lock because it read what it appends
// against (AutoFillFreeIPAClientRosterHosts).
func appendTopLevelRosterEntryLocked(lk *rosterLock, listKey string, stub any) error {
	path := lk.path
	data, err := readSecretSourceFile(lk.target)
	if err != nil {
		return err
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "$ANSIBLE_VAULT") {
		return ErrRosterEncrypted
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("parse roster %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("roster %s: expected a top-level YAML mapping", path)
	}
	top := root.Content[0]
	listNode := mappingChild(top, listKey, yaml.SequenceNode, "!!seq")

	var entryNode yaml.Node
	if err := entryNode.Encode(stub); err != nil {
		return fmt.Errorf("encode roster %s entry: %w", listKey, err)
	}
	listNode.Content = append(listNode.Content, &entryNode)

	rendered, err := yaml.Marshal(&root)
	if err != nil {
		return fmt.Errorf("render roster %s: %w", path, err)
	}
	if err := writeLockedRoster(lk, rendered); err != nil {
		return fmt.Errorf("write roster %s: %w", path, err)
	}
	return nil
}

// SetRosterUser replaces the named user's entry in the roster at path with
// updated, via yaml.Node surgery — same technique as
// AppendMissingNFSServerStub/appendTopLevelRosterEntry, "replace at index"
// instead of "append": every other line in the file (formatting, comments,
// other users/groups/hbac/sudo/nfs/...) survives untouched. Two trade-offs
// specific to replacing an existing entry that appending never had: yaml.v3
// sorts map keys on Encode, so updated's fields render in alphabetical
// order regardless of how the original entry was ordered — deterministic,
// just visually different, not a bug; and any inline comment or anchor
// that lived on specifically this entry is lost (append only ever adds a
// brand-new node, so it never had anything to lose). Callers should run
// SimulateSetRosterUser first and only call this once it reports no
// violations — this function does not validate anything itself, and
// errors rather than guessing if name doesn't exist or is ambiguous.
func SetRosterUser(path, name string, updated map[string]any) error {
	return replaceTopLevelRosterEntry(path, "users", name, updated)
}

// SetRosterGroup is SetRosterUser's group counterpart.
func SetRosterGroup(path, name string, updated map[string]any) error {
	return replaceTopLevelRosterEntry(path, "groups", name, updated)
}

func replaceTopLevelRosterEntry(path, listKey, name string, updated map[string]any) error {
	lk, err := lockRosterFile(path)
	if err != nil {
		return err
	}
	defer lk.release() //nolint:errcheck
	return replaceTopLevelRosterEntryLocked(lk, listKey, name, updated)
}

// replaceTopLevelRosterEntryLocked is replaceTopLevelRosterEntry for a
// caller that already holds the roster's lock because it read the entry
// it replaces (SetRosterHostAbsent, the review marks).
func replaceTopLevelRosterEntryLocked(lk *rosterLock, listKey, name string, updated map[string]any) error {
	path := lk.path
	data, err := readSecretSourceFile(lk.target)
	if err != nil {
		return err
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "$ANSIBLE_VAULT") {
		return ErrRosterEncrypted
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("parse roster %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("roster %s: expected a top-level YAML mapping", path)
	}
	top := root.Content[0]

	listNode := findMappingChild(top, listKey)
	if listNode == nil || listNode.Kind != yaml.SequenceNode {
		return fmt.Errorf("roster %s: no %s entry named %q (no %s: list)", path, listKey, name, listKey)
	}

	idx := -1
	for i, item := range listNode.Content {
		var m map[string]any
		if err := item.Decode(&m); err != nil {
			return fmt.Errorf("decode roster %s %s entry %d: %w", path, listKey, i, err)
		}
		if stringField(m, "name") != name {
			continue
		}
		if idx >= 0 {
			return fmt.Errorf("roster %s: name %q is ambiguous (more than one %s entry already has it); fix the duplicate by hand first", path, name, listKey)
		}
		idx = i
	}
	if idx < 0 {
		return fmt.Errorf("roster %s: no %s entry named %q", path, listKey, name)
	}

	var entryNode yaml.Node
	if err := entryNode.Encode(updated); err != nil {
		return fmt.Errorf("encode roster %s entry: %w", listKey, err)
	}
	listNode.Content[idx] = &entryNode

	rendered, err := yaml.Marshal(&root)
	if err != nil {
		return fmt.Errorf("render roster %s: %w", path, err)
	}
	if err := writeLockedRoster(lk, rendered); err != nil {
		return fmt.Errorf("write roster %s: %w", path, err)
	}
	return nil
}
