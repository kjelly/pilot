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
// from the YAML node tree.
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
	for i := 0; i+1 < len(top.Content); i += 2 {
		switch top.Content[i].Value {
		case "vars":
			m := resolveAlias(top.Content[i+1])
			if m == nil || m.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(m.Content); j += 2 {
				if ansibleliteral.IsTagged(resolveAlias(m.Content[j+1])) {
					if vars == nil {
						vars = map[string]bool{}
					}
					vars[m.Content[j].Value] = true
				}
			}
		case "hosts":
			m := resolveAlias(top.Content[i+1])
			if m == nil || m.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(m.Content); j += 2 {
				bits := hostLiteralBits(resolveAlias(m.Content[j+1]))
				if len(bits) > 0 {
					hosts[m.Content[j].Value] = bits
				}
			}
		}
	}
	return vars, hosts, nil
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
	for i := 0; i+1 < len(fields.Content); i += 2 {
		name := fields.Content[i].Value
		v := resolveAlias(fields.Content[i+1])
		switch name {
		case "roles":
			// A role name is checked against the catalog (Lint), never a
			// free-text value; a tag on one is not carried.
		case "annotations":
			if v == nil || v.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(v.Content); j += 2 {
				if ansibleliteral.IsTagged(resolveAlias(v.Content[j+1])) {
					set(annotationKey(v.Content[j].Value))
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
