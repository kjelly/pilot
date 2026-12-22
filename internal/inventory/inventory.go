package inventory

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"go.yaml.in/yaml/v3"
)

// DeploymentAvailability is a host's deployment-reachability policy: whether
// pilot-managed deploy/reconcile must block when the host is transport-
// unreachable (required) or may defer it and continue (optional). It has no
// bearing on VM power management — pilot never starts, stops, or observes
// hypervisor power state.
type DeploymentAvailability string

const (
	// DeploymentAvailabilityRequired blocks deployment before mutation when
	// the host is transport-unreachable.
	DeploymentAvailabilityRequired DeploymentAvailability = "required"
	// DeploymentAvailabilityOptional lets deployment defer the host and
	// continue when it is transport-unreachable.
	DeploymentAvailabilityOptional DeploymentAvailability = "optional"
)

// Host is one machine from the source file, after normalizing its
// YAML mapping into typed fields plus a passthrough Extra bag.
type Host struct {
	Name                   string
	AnsibleHost            string
	AnsibleUser            string
	SSHKeyFile             string
	Roles                  []string
	Env                    string
	DeploymentAvailability DeploymentAvailability
	// SSHRecording is the host's SSH terminal recording policy; "" means
	// inherit the gateway default (per-host recording spec §3/§5).
	SSHRecording SSHRecording
	Extra        map[string]string // preserved as strings for stable, quoted YAML output
	// Annotations is descriptive, non-secret host metadata (location,
	// project, owner, ...) — a completely separate namespace from Extra.
	// It carries no deployment semantics and MUST NOT influence role
	// membership, host selection, or access control (spec.md §3.2); it
	// only reaches generated inventory as `pilot_annotations` and,
	// post-enrollment, FreeIPA `userClass`/`nshostlocation` (spec.md §6-8).
	Annotations map[string]string
	// Literal records which of the host's string values are stored as `!unsafe`
	// literals (data Ansible never evaluates as a template). The keys are the
	// source-file field names ("ansible_host", "ansible_user",
	// "ansible_ssh_private_key_file", "env", "deployment_availability",
	// "ssh_recording"), "extra:<key>" and "annotation:<key>". Parse fills it
	// from the file, Render and Generate write it back, and nothing but
	// ApplyLiteralPolicy changes what it holds when a value changes
	// (internal/ansibleliteral, issue #633).
	Literal map[string]bool
}

// EffectiveDeploymentAvailability returns h's deployment availability
// policy, defaulting to required when the field was left empty — an
// inventory that predates this field, or a host that never set it,
// must keep failing on unreachable exactly as before this feature existed.
func (h Host) EffectiveDeploymentAvailability() DeploymentAvailability {
	return h.DeploymentAvailability.Effective()
}

// Effective returns d's effective policy, defaulting to required when d is
// empty. Unlike Host.EffectiveDeploymentAvailability, this works on a bare
// value — e.g. one resolved from raw `ansible-inventory --list` hostvars
// rather than a parsed Host — so callers outside the simplified hosts.yml
// path (spec §7.6) get the same default-required semantics.
func (d DeploymentAvailability) Effective() DeploymentAvailability {
	if d == "" {
		return DeploymentAvailabilityRequired
	}
	return d
}

// Valid reports whether d is a recognized policy value: empty (meaning the
// default, required) or one of the named constants. Any other value is a
// validation error wherever it is encountered, whether from hosts.yml lint
// or from a runtime inventory hostvar that bypassed it (spec §7.6).
func (d DeploymentAvailability) Valid() bool {
	switch d {
	case "", DeploymentAvailabilityRequired, DeploymentAvailabilityOptional:
		return true
	default:
		return false
	}
}

// HostsFile is the parsed simple source file: `vars:` (fleet-wide
// connection defaults, same semantics as inventory `all.vars`) plus
// `hosts:` (one entry per machine).
type HostsFile struct {
	Vars  map[string]string
	Hosts []Host
	// VarsLiteral records which Vars values are stored as `!unsafe` literals
	// (see Host.Literal).
	VarsLiteral map[string]bool
}

// rawHostsFile mirrors the YAML shape before typed extraction —
// map[string]interface{} because a host entry mixes known scalar
// fields with an open-ended set of passthrough vars.
type rawHostsFile struct {
	Vars  map[string]string                 `yaml:"vars"`
	Hosts map[string]map[string]interface{} `yaml:"hosts"`
}

// Parse reads the simple `host → roles` source format described in
// hosts.example.yml.
func Parse(data []byte) (*HostsFile, error) {
	var raw rawHostsFile
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("inventory: parse source file: %w", err)
	}
	hf := &HostsFile{Vars: raw.Vars}
	varsLiteral, hostsLiteral, err := literalBits(data)
	if err != nil {
		return nil, fmt.Errorf("inventory: parse source file: %w", err)
	}
	hf.VarsLiteral = varsLiteral
	names := make([]string, 0, len(raw.Hosts))
	for name := range raw.Hosts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fields := raw.Hosts[name]
		h := Host{Name: name, Extra: map[string]string{}, Annotations: map[string]string{}, Literal: hostsLiteral[name]}
		for k, v := range fields {
			switch k {
			case "ansible_host":
				h.AnsibleHost = fmt.Sprint(v)
			case "ansible_user":
				h.AnsibleUser = fmt.Sprint(v)
			case "ansible_ssh_private_key_file":
				h.SSHKeyFile = fmt.Sprint(v)
			case "env":
				h.Env = fmt.Sprint(v)
			case "deployment_availability":
				h.DeploymentAvailability = DeploymentAvailability(fmt.Sprint(v))
			case "ssh_recording":
				// Reserved policy field (per-host recording spec §5): never
				// part of Extra. A non-string YAML value (bool/int/null) is
				// kept as its printed form so Lint rejects it with a clear
				// message instead of Parse aborting `pilot edit`.
				h.SSHRecording = SSHRecording(fmt.Sprint(v))
			case "roles":
				list, ok := v.([]interface{})
				if !ok {
					return nil, fmt.Errorf("inventory: host %q: `roles` must be a list", name)
				}
				for _, r := range list {
					h.Roles = append(h.Roles, fmt.Sprint(r))
				}
			case "annotations":
				// `annotations` is a reserved, strictly-typed structured field
				// (spec.md §29.3) — it MUST NOT fall into Extra like an
				// ordinary unknown key, and MUST NOT accept anything but a
				// flat string-valued mapping (spec.md §4.3): no implicit
				// fmt.Sprint() coercion of ints/bools/lists/nested maps,
				// which would break the deterministic round-trip human
				// metadata needs (true -> "true", 0012 -> "12", ...).
				raw, ok := v.(map[string]interface{})
				if !ok {
					return nil, fmt.Errorf("inventory: host %q: `annotations` must be a mapping of key: value strings", name)
				}
				annotations := make(map[string]string, len(raw))
				for ak, av := range raw {
					s, ok := av.(string)
					if !ok {
						return nil, fmt.Errorf("inventory: host %q: annotation %q value must be a string, got %T", name, ak, av)
					}
					annotations[ak] = s
				}
				h.Annotations = annotations
			default:
				h.Extra[k] = fmt.Sprint(v)
			}
		}
		hf.Hosts = append(hf.Hosts, h)
	}
	return hf, nil
}

// Issue is one Lint finding. Severity "error" blocks Generate;
// "warning" does not.
type Issue struct {
	Host     string
	Severity string // "error" | "warning"
	Message  string
}

func (i Issue) String() string {
	if i.Host == "" {
		return fmt.Sprintf("[%s] %s", i.Severity, i.Message)
	}
	return fmt.Sprintf("[%s] host %q: %s", i.Severity, i.Host, i.Message)
}

// Lint validates the source file against the role/env catalog.
// Rejecting unknown roles here — rather than letting them through to
// a group Ansible has never heard of — is what replaces the old
// grep-for-<FILL-ME>-at-preflight-time safety net with a check that
// runs before anything is ever rendered.
func Lint(hf *HostsFile) []Issue {
	var issues []Issue
	if hf == nil {
		return issues
	}
	validRoles := validRoleNames()
	validEnvs := validEnvNames()
	derivedRoster := deriveFreeIPAReplicaRoster(hf.Hosts)
	seen := map[string]bool{}
	for _, h := range hf.Hosts {
		if seen[h.Name] {
			issues = append(issues, Issue{h.Name, "error", "duplicate host name"})
		}
		seen[h.Name] = true

		if level, msg := ansibleliteral.HostNameFinding(h.Name); level != ansibleliteral.LevelOK {
			issues = append(issues, Issue{h.Name, string(level), msg})
		}

		if h.AnsibleHost == "" {
			issues = append(issues, Issue{h.Name, "error", "ansible_host is empty"})
		} else if strings.Contains(h.AnsibleHost, "<FILL-ME>") {
			issues = append(issues, Issue{h.Name, "error", "ansible_host still has a <FILL-ME> placeholder"})
		}

		if len(h.Roles) == 0 {
			issues = append(issues, Issue{h.Name, "warning", "no roles assigned — this host won't be targeted by any playbook"})
		}
		roleSeen := map[string]bool{}
		for _, r := range h.Roles {
			if !validRoles[r] {
				issues = append(issues, Issue{h.Name, "error", fmt.Sprintf("unknown role %q (see `pilot inventory roles`)", r)})
				continue
			}
			if roleSeen[r] {
				issues = append(issues, Issue{h.Name, "warning", fmt.Sprintf("role %q listed more than once", r)})
			}
			roleSeen[r] = true
		}
		if hostNeedsFreeIPARoster(h.Roles) {
			rosterPath := strings.TrimSpace(h.Extra["freeipa_roster_file"])
			if rosterPath == "" {
				rosterPath = derivedRoster[h.Name]
			}
			if rosterPath == "" {
				issues = append(issues, Issue{h.Name, "error", "roles " + strings.Join(h.Roles, ", ") + " require freeipa_roster_file pointing to the canonical FreeIPA roster"})
			} else if strings.Contains(rosterPath, "<FILL-ME>") {
				issues = append(issues, Issue{h.Name, "error", "freeipa_roster_file still has a <FILL-ME> placeholder"})
			}
		}

		if h.Env != "" && !validEnvs[h.Env] {
			issues = append(issues, Issue{h.Name, "error", fmt.Sprintf("unknown env %q (must be one of prod|staging|sandbox, or omitted)", h.Env)})
		}

		if !h.DeploymentAvailability.Valid() {
			issues = append(issues, Issue{h.Name, "error", fmt.Sprintf("unknown deployment_availability %q (must be required|optional, or omitted)", h.DeploymentAvailability)})
		}

		for _, err := range ValidateAnnotations(h.Annotations) {
			issues = append(issues, Issue{h.Name, "error", err.Error()})
		}

		issues = append(issues, lintSSHRecording(h)...)
	}
	return issues
}

func hostNeedsFreeIPARoster(roles []string) bool {
	for _, role := range roles {
		switch role {
		case "freeipa-server", "freeipa-server-replica", "freeipa-nfs-server":
			return true
		}
	}
	return false
}

func hasRole(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// deriveFreeIPAReplicaRoster returns, for every freeipa-server-replica host
// that has no explicit freeipa_roster_file of its own, the value already set
// on this hosts.yml's freeipa-server host. A replica and its primary must
// always point at the identical canonical roster for multi-master
// replication to make sense — there is no legitimate case where they
// differ — so requiring the operator to hand-copy the same path onto every
// replica host (and keep it in sync if it ever changes) is pure duplication
// risk, not a safety boundary the way an unset freeipa-server value is.
// Picks the first freeipa-server host in sorted name order for determinism
// if more than one somehow carries a value.
func deriveFreeIPAReplicaRoster(hosts []Host) map[string]string {
	roster, _ := deriveFreeIPAReplicaRosterSource(hosts)
	return roster
}

// derivedRosterIsLiteral reports whether the freeipa_roster_file value
// deriveFreeIPAReplicaRoster copies onto the replicas is a `!unsafe` literal on
// the host it was copied from: a copy of a literal is a literal.
func derivedRosterIsLiteral(hosts []Host) bool {
	_, literal := deriveFreeIPAReplicaRosterSource(hosts)
	return literal
}

func deriveFreeIPAReplicaRosterSource(hosts []Host) (map[string]string, bool) {
	var primaryRoster string
	var primaryLiteral bool
	names := make([]string, 0, len(hosts))
	byName := make(map[string]Host, len(hosts))
	for _, h := range hosts {
		names = append(names, h.Name)
		byName[h.Name] = h
	}
	sort.Strings(names)
	for _, name := range names {
		h := byName[name]
		if !hasRole(h.Roles, "freeipa-server") {
			continue
		}
		if v := strings.TrimSpace(h.Extra["freeipa_roster_file"]); v != "" && !strings.Contains(v, "<FILL-ME>") {
			primaryRoster = v
			primaryLiteral = h.Literal[extraKey("freeipa_roster_file")]
			break
		}
	}
	if primaryRoster == "" {
		return nil, false
	}

	derived := map[string]string{}
	for _, h := range hosts {
		if !hasRole(h.Roles, "freeipa-server-replica") {
			continue
		}
		if strings.TrimSpace(h.Extra["freeipa_roster_file"]) != "" {
			continue
		}
		derived[h.Name] = primaryRoster
	}
	return derived, primaryLiteral
}

// HasErrors reports whether any issue is severity "error".
func HasErrors(issues []Issue) bool {
	for _, i := range issues {
		if i.Severity == "error" {
			return true
		}
	}
	return false
}

// Generate expands the source file into the full nested Ansible
// inventory YAML. It refuses to render over lint errors — same
// "reject rather than silently drop" stance as
// internal/spec.GenerateInventory — so a bad source file fails at
// generate time, not at ansible-playbook run time.
func Generate(hf *HostsFile) (string, error) {
	if hf == nil {
		return "", fmt.Errorf("inventory: nil source file")
	}
	if err := CheckNames(hf); err != nil {
		return "", err
	}
	if issues := Lint(hf); HasErrors(issues) {
		var b strings.Builder
		b.WriteString("inventory: refusing to generate, fix these first:\n")
		for _, i := range issues {
			if i.Severity == "error" {
				fmt.Fprintf(&b, "  - %s\n", i)
			}
		}
		return "", fmt.Errorf("%s", b.String())
	}

	derivedRoster := deriveFreeIPAReplicaRoster(hf.Hosts)
	derivedRosterLiteral := derivedRosterIsLiteral(hf.Hosts)

	byRole := map[string][]string{}
	byEnv := map[string][]string{}
	for _, h := range hf.Hosts {
		for _, r := range h.Roles {
			byRole[r] = append(byRole[r], h.Name)
		}
		if h.Env != "" {
			byEnv[h.Env] = append(byEnv[h.Env], h.Name)
		}
	}
	for _, list := range byRole {
		sort.Strings(list)
	}
	for _, list := range byEnv {
		sort.Strings(list)
	}

	var sb strings.Builder
	sb.WriteString("---\n")
	sb.WriteString("all:\n")

	sb.WriteString("  hosts:\n")
	for _, h := range hf.Hosts {
		fmt.Fprintf(&sb, "    %s:\n", nameKey(ansibleliteral.KindHostName, h.Name))
		if h.AnsibleHost != "" {
			fmt.Fprintf(&sb, "      ansible_host: %s\n", h.scalar(keyAnsibleHost, h.AnsibleHost))
		}
		if h.AnsibleUser != "" {
			fmt.Fprintf(&sb, "      ansible_user: %s\n", h.scalar(keyAnsibleUser, h.AnsibleUser))
		}
		if h.SSHKeyFile != "" {
			fmt.Fprintf(&sb, "      ansible_ssh_private_key_file: %s\n", h.scalar(keySSHKeyFile, h.SSHKeyFile))
		}
		if h.DeploymentAvailability != "" {
			fmt.Fprintf(&sb, "      deployment_availability: %s\n", h.scalar(keyDeploymentAvailability, string(h.DeploymentAvailability)))
		}
		// Always quoted: Ansible parses inventory as YAML 1.1, where a bare
		// `off` would become boolean false (per-host recording spec §5).
		if h.SSHRecording != "" {
			fmt.Fprintf(&sb, "      pilot_ssh_recording: %s\n", h.scalar(keySSHRecording, string(h.SSHRecording)))
		}
		extraKeys := make([]string, 0, len(h.Extra))
		for k := range h.Extra {
			extraKeys = append(extraKeys, k)
		}
		sort.Strings(extraKeys)
		for _, k := range extraKeys {
			fmt.Fprintf(&sb, "      %s: %s\n", nameKey(ansibleliteral.KindVarKey, k), h.scalar(extraKey(k), h.Extra[k]))
		}
		if v, ok := derivedRoster[h.Name]; ok {
			fmt.Fprintf(&sb, "      freeipa_roster_file: %s\n", ansibleliteral.Scalar(v, derivedRosterLiteral))
		}
		// Annotations project into their own namespaced host var
		// (spec.md §6.1/§6.2) rather than flattening into top-level
		// Ansible host vars like Extra does — mixing the two namespaces
		// is exactly what this feature exists to avoid. An empty map
		// renders nothing at all (spec.md §6.3), not `pilot_annotations: {}`.
		if len(h.Annotations) > 0 {
			sb.WriteString("      pilot_annotations:\n")
			for _, k := range sortedKeys(h.Annotations) {
				fmt.Fprintf(&sb, "        %s: %s\n", nameKey(ansibleliteral.KindVarKey, k), h.scalar(annotationKey(k), h.Annotations[k]))
			}
		}
	}

	if len(hf.Vars) > 0 {
		sb.WriteString("  vars:\n")
		varKeys := make([]string, 0, len(hf.Vars))
		for k := range hf.Vars {
			varKeys = append(varKeys, k)
		}
		sort.Strings(varKeys)
		for _, k := range varKeys {
			fmt.Fprintf(&sb, "    %s: %s\n", nameKey(ansibleliteral.KindVarKey, k), ansibleliteral.Scalar(hf.Vars[k], hf.VarsLiteral[k]))
		}
	}

	sb.WriteString("  children:\n")
	for _, name := range topLevelOrder {
		if children := aggregateChildren(name); children != nil {
			fmt.Fprintf(&sb, "    %s:\n", name)
			sb.WriteString("      children:\n")
			for _, c := range children {
				writeGroupHosts(&sb, c, byRole[c], 4, name == "infra-provider")
			}
			continue
		}
		writeGroupHosts(&sb, name, byRole[name], 2, false)
	}
	for _, name := range envOrder {
		writeGroupHosts(&sb, name, byEnv[name], 2, false)
	}

	return sb.String(), nil
}

// writeGroupHosts renders one group entry at the given indent depth
// (in 2-space units). omitHosts renders a bare child reference (used
// inside infra-provider, whose children are already rendered as
// their own top-level groups — Ansible merges membership from there).
func writeGroupHosts(sb *strings.Builder, name string, hosts []string, indent int, omitHosts bool) {
	pad := strings.Repeat("  ", indent)
	if omitHosts {
		fmt.Fprintf(sb, "%s%s:\n", pad, name)
		return
	}
	fmt.Fprintf(sb, "%s%s:\n", pad, name)
	if len(hosts) == 0 {
		fmt.Fprintf(sb, "%s  hosts: {}\n", pad)
		return
	}
	fmt.Fprintf(sb, "%s  hosts:\n", pad)
	for _, h := range hosts {
		fmt.Fprintf(sb, "%s    %s:\n", pad, nameKey(ansibleliteral.KindHostName, h))
	}
}
