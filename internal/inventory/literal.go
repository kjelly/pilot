package inventory

import (
	"fmt"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"go.yaml.in/yaml/v3"
)

// Keys of Host.Literal for the typed fields of a host entry; free-form keys
// are "extra:<key>" and "annotation:<key>" (extraKey, annotationKey).
const (
	keyAnsibleHost            = "ansible_host"
	keyAnsibleUser            = "ansible_user"
	keySSHKeyFile             = "ansible_ssh_private_key_file"
	keyEnv                    = "env"
	keyDeploymentAvailability = "deployment_availability"
	keySSHRecording           = "ssh_recording"
)

func extraKey(k string) string      { return "extra:" + k }
func annotationKey(k string) string { return "annotation:" + k }

// scalar is the YAML text of value for the host's slot key: a quoted string, as
// a `!unsafe` literal when the host stores that slot as one. It is the only way
// Render and Generate write a host's value.
func (h Host) scalar(key, value string) string {
	return ansibleliteral.Scalar(value, h.Literal[key])
}

// literalBits reads which string values of a hosts.yml are tagged `!unsafe`:
// the fleet vars by name and each host's slots by Host.Literal key. Parse reads
// values through the ordinary decoder, which drops the tag, so the tag is read
// from the YAML node tree. The tree is read the way the decoder reads it: an
// alias and a `<<` merge key give a host the values (and the tags) of the
// mapping they name, and an explicit key wins over a merged one, so a tagged
// value that reaches a host through `<<: *common` is still a literal when Render
// and Generate write it out as that host's own (issue #633, review of
// d3557493: the tag used to be lost on that path).
func literalBits(data []byte) (vars map[string]bool, hosts map[string]map[string]bool, err error) {
	doc, err := parseYAMLDocument(data)
	if err != nil {
		return nil, nil, err
	}
	hosts = map[string]map[string]bool{}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, hosts, nil
	}
	top := doc.Content[0]
	if m, _ := mappingValue(top, "vars"); m != nil && m.Kind == yaml.MappingNode {
		for _, name := range mappingKeys(m) {
			if v, _ := mappingValue(m, name); ansibleliteral.IsTagged(v) {
				if vars == nil {
					vars = map[string]bool{}
				}
				vars[name] = true
			}
		}
	}
	if m, _ := mappingValue(top, "hosts"); m != nil && m.Kind == yaml.MappingNode {
		for _, name := range mappingKeys(m) {
			fields, _ := mappingValue(m, name)
			if bits := hostLiteralBits(fields); len(bits) > 0 {
				hosts[name] = bits
			}
		}
	}
	return vars, hosts, nil
}

// mappingKeys is every key of mapping as the YAML decoder sees them: its own
// keys and the keys of every mapping merged in with `<<` (through aliases and
// sequences of them), each once. The value of a key is mappingValue's.
func mappingKeys(mapping *yaml.Node) []string {
	var out []string
	seen := map[string]bool{}
	visited := map[*yaml.Node]bool{}
	var walk func(m *yaml.Node)
	walk = func(m *yaml.Node) {
		m = resolveAlias(m)
		if m == nil || m.Kind != yaml.MappingNode || visited[m] {
			return
		}
		visited[m] = true
		for i := 0; i+1 < len(m.Content); i += 2 {
			key := m.Content[i]
			if key.ShortTag() == "!!merge" {
				sources := []*yaml.Node{resolveAlias(m.Content[i+1])}
				if sources[0] != nil && sources[0].Kind == yaml.SequenceNode {
					sources = sources[0].Content
				}
				for _, source := range sources {
					walk(source)
				}
				continue
			}
			if !seen[key.Value] {
				seen[key.Value] = true
				out = append(out, key.Value)
			}
		}
	}
	walk(mapping)
	return out
}

func hostLiteralBits(fields *yaml.Node) map[string]bool {
	if fields == nil || fields.Kind != yaml.MappingNode {
		return nil
	}
	var bits map[string]bool
	set := func(key string) {
		if bits == nil {
			bits = map[string]bool{}
		}
		bits[key] = true
	}
	for _, name := range mappingKeys(fields) {
		v, _ := mappingValue(fields, name)
		switch name {
		case "roles":
			// A role name is checked against the catalog (Lint), never a
			// free-text value; a tag on one is not carried.
		case "annotations":
			if v == nil || v.Kind != yaml.MappingNode {
				continue
			}
			for _, key := range mappingKeys(v) {
				if av, _ := mappingValue(v, key); ansibleliteral.IsTagged(av) {
					set(annotationKey(key))
				}
			}
		case keyAnsibleHost, keyAnsibleUser, keySSHKeyFile, keyEnv, keyDeploymentAvailability, keySSHRecording:
			if ansibleliteral.IsTagged(v) {
				set(name)
			}
		default:
			if ansibleliteral.IsTagged(v) {
				set(extraKey(name))
			}
		}
	}
	return bits
}

// literalSlot is one string value of a hosts file: whose it is ("" for the
// fleet vars), the Literal key, a label for a warning, and the value.
type literalSlot struct {
	host, key, label, value string
}

func (hf *HostsFile) slots() []literalSlot {
	var out []literalSlot
	for _, k := range sortedKeys(hf.Vars) {
		out = append(out, literalSlot{"", k, "vars " + k, hf.Vars[k]})
	}
	for _, h := range hf.Hosts {
		add := func(key, field, value string) {
			if value != "" {
				out = append(out, literalSlot{h.Name, key, fmt.Sprintf("host %s %s", h.Name, field), value})
			}
		}
		add(keyAnsibleHost, "ansible_host", h.AnsibleHost)
		add(keyAnsibleUser, "ansible_user", h.AnsibleUser)
		add(keySSHKeyFile, "ansible_ssh_private_key_file", h.SSHKeyFile)
		add(keyEnv, "env", h.Env)
		add(keyDeploymentAvailability, "deployment_availability", string(h.DeploymentAvailability))
		add(keySSHRecording, "ssh_recording", string(h.SSHRecording))
		for _, k := range sortedKeys(h.Extra) {
			add(extraKey(k), k, h.Extra[k])
		}
		for _, k := range sortedKeys(h.Annotations) {
			add(annotationKey(k), "annotation "+k, h.Annotations[k])
		}
	}
	return out
}

func (hf *HostsFile) setLiteral(host, key string, literal bool) {
	if host == "" {
		if literal {
			if hf.VarsLiteral == nil {
				hf.VarsLiteral = map[string]bool{}
			}
			hf.VarsLiteral[key] = true
		} else {
			delete(hf.VarsLiteral, key)
		}
		return
	}
	for i := range hf.Hosts {
		if hf.Hosts[i].Name != host {
			continue
		}
		// Copy the map: hosts can share one by value.
		lit := make(map[string]bool, len(hf.Hosts[i].Literal)+1)
		for k, v := range hf.Hosts[i].Literal {
			lit[k] = v
		}
		if literal {
			lit[key] = true
		} else {
			delete(lit, key)
		}
		hf.Hosts[i].Literal = lit
		return
	}
}

// ApplyLiteralPolicy sets every value's literal bit of hf before it is written:
// a value equal to the one in baseline (the file as it is on disk now, nil when
// there is none) keeps the baseline's state; a value that changed is a literal
// when policy's trust is Client and Ansible could treat it as a template
// (ansibleliteral.Decide). Parse carries the tags of the loaded file in the
// bits, so a value this session did not touch is written back as it was, in
// every mode.
func ApplyLiteralPolicy(hf, baseline *HostsFile, policy ansibleliteral.Policy) {
	if hf == nil {
		return
	}
	old := map[[2]string]literalSlot{}
	oldLit := map[[2]string]bool{}
	if baseline != nil {
		for _, s := range baseline.slots() {
			k := [2]string{s.host, s.key}
			old[k] = s
			if s.host == "" {
				oldLit[k] = baseline.VarsLiteral[s.key]
			} else {
				for _, bh := range baseline.Hosts {
					if bh.Name == s.host {
						oldLit[k] = bh.Literal[s.key]
					}
				}
			}
		}
	}
	for _, s := range hf.slots() {
		k := [2]string{s.host, s.key}
		prev, had := old[k]
		hf.setLiteral(s.host, s.key, policy.Decide(s.label, s.value, had, prev.value, oldLit[k]))
	}
}

// AnsibleHostForEvaluation is the host's ansible_host for a sink Ansible
// evaluates (an `-e key=value`, a roster, a file written without the tag): the
// text, or a *ansibleliteral.RefusedLiteral when it is stored as an `!unsafe`
// literal that looks like a template.
func (h Host) AnsibleHostForEvaluation() (string, error) {
	return ansibleliteral.ForEvaluation(h.Name, keyAnsibleHost, h.AnsibleHost, h.Literal[keyAnsibleHost])
}

// AnsibleUserForEvaluation is AnsibleHostForEvaluation for ansible_user.
func (h Host) AnsibleUserForEvaluation() (string, error) {
	return ansibleliteral.ForEvaluation(h.Name, keyAnsibleUser, h.AnsibleUser, h.Literal[keyAnsibleUser])
}

// SSHKeyFileForEvaluation is AnsibleHostForEvaluation for
// ansible_ssh_private_key_file.
func (h Host) SSHKeyFileForEvaluation() (string, error) {
	return ansibleliteral.ForEvaluation(h.Name, keySSHKeyFile, h.SSHKeyFile, h.Literal[keySSHKeyFile])
}

// ExtraForEvaluation is AnsibleHostForEvaluation for the extra var key.
func (h Host) ExtraForEvaluation(key string) (string, error) {
	return ansibleliteral.ForEvaluation(h.Name, key, h.Extra[key], h.Literal[extraKey(key)])
}

// reservedExtraKeys are the keys Parse reads into a typed field of a host, never
// into Extra, so an Extra entry with one of these names is a second, competing
// definition of the same key in the written file.
var reservedExtraKeys = map[string]bool{
	keyAnsibleHost: true, keyAnsibleUser: true, keySSHKeyFile: true, keyEnv: true,
	keyDeploymentAvailability: true, keySSHRecording: true, "roles": true, "annotations": true,
}

// ErrUnsafeName is the refusal of a hosts file whose names cannot be written as
// YAML keys at all (a line break, a control character, a template, an empty or
// over-long name). It never repeats the text.
var ErrUnsafeName = fmt.Errorf("inventory: refusing to write a name that cannot be written as a YAML key")

// CheckNames is the one check of every name Render and Generate write as a YAML
// key or a list item: the host names, the fleet var keys, each host's extra var
// and annotation keys and its role names. It is the WRITER layer of the name
// policy (see ansibleliteral/names.go): it refuses only what no encoding can make
// safe (ansibleliteral.CheckStructure), because a name an existing hosts.yml
// already holds -- `fe80::1`, `web 1`, `web@1`, `資料庫1` -- must stay writable,
// deployable and decommissionable; the strict allowlist applies to NEW names at
// the action, prompt and MCP entry points. A name that passes is written through
// nameKey, which quotes it unless it is a plain scalar, so the rest of the text
// can never become structure of the file. The error names the kind and the
// host's position, not the text.
func CheckNames(hf *HostsFile) error {
	if hf == nil {
		return nil
	}
	for _, k := range sortedKeys(hf.Vars) {
		if err := ansibleliteral.CheckStructure(ansibleliteral.KindVarKey, k); err != nil {
			return fmt.Errorf("%w: a fleet var key: %v", ErrUnsafeName, err)
		}
	}
	for i, h := range hf.Hosts {
		where := fmt.Sprintf("host #%d", i+1)
		if err := ansibleliteral.CheckStructure(ansibleliteral.KindHostName, h.Name); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrUnsafeName, where, err)
		}
		for _, k := range sortedKeys(h.Extra) {
			err := ansibleliteral.CheckStructure(ansibleliteral.KindVarKey, k)
			if err == nil && reservedExtraKeys[k] {
				err = &ansibleliteral.NameError{Kind: "reserved variable key"}
			}
			if err != nil {
				return fmt.Errorf("%w: %s: an extra var key: %v", ErrUnsafeName, where, err)
			}
		}
		for _, k := range sortedKeys(h.Annotations) {
			if err := ansibleliteral.CheckStructure(ansibleliteral.KindVarKey, k); err != nil {
				return fmt.Errorf("%w: %s: an annotation key: %v", ErrUnsafeName, where, err)
			}
		}
		for _, r := range h.Roles {
			if err := ansibleliteral.CheckStructure(ansibleliteral.KindRoleName, r); err != nil {
				return fmt.Errorf("%w: %s: %v", ErrUnsafeName, where, err)
			}
		}
	}
	return nil
}

// nameKey is a name as the text of a key or list item of a file Render or
// Generate writes: the encoding of ansibleliteral.EncodeKey, which CheckNames
// has already shown cannot fail. The fallback is a quoted string, never bare
// text.
func nameKey(kind ansibleliteral.NameKind, name string) string {
	if out, err := ansibleliteral.EncodeKey(kind, name); err == nil {
		return out
	}
	return ansibleliteral.Scalar(name, false)
}

// HostVarsFileName is the one way a host's host_vars file name is built: the
// name (checked first, so it can be neither a path nor a comment-ending line
// break in a generated skeleton) plus ".yml". A name that is not a plain name
// but is one file name (`fe80::1`, `web 1`, `資料庫1`) is a valid host_vars file
// name: only a path separator, `.`, `..` or text CheckStructure refuses is not.
func HostVarsFileName(hostName string) (string, error) {
	if err := ansibleliteral.CheckPathComponent(ansibleliteral.KindFileName, hostName); err != nil {
		return "", fmt.Errorf("host_vars: %w", err)
	}
	return hostName + ".yml", nil
}
