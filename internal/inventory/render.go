package inventory

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kjelly/pilot/internal/ansibleliteral"
)

// Render serializes hf back into the simple "host → roles" source
// format Parse reads (see hosts.example.yml) — the inverse of Parse,
// used by `pilot edit` to save a session's changes. Validation of the
// catalog is Lint's job, not Render's, so a draft with lint errors (e.g. a
// still-empty ansible_host) can still be saved and edited further; the one
// thing Render does refuse is a name that cannot be written as a YAML key at all
// (CheckNames: a line break, a control character, a template); every other name
// is written through nameKey, quoted when it is not a plain scalar, so the rest
// of the text can never become structure of the file.
//
// Render does not preserve comments — any hand-written commentary in
// the original file (like hosts.example.yml's onboarding banner) is
// lost once a file has been round-tripped through an editing session.
func Render(hf *HostsFile) (string, error) {
	if hf == nil {
		return "", fmt.Errorf("inventory: nil source file")
	}
	if err := CheckNames(hf); err != nil {
		return "", err
	}

	var sb strings.Builder
	if len(hf.Vars) > 0 {
		sb.WriteString("vars:\n")
		for _, k := range sortedKeys(hf.Vars) {
			fmt.Fprintf(&sb, "  %s: %s\n", nameKey(ansibleliteral.KindVarKey, k), ansibleliteral.Scalar(hf.Vars[k], hf.VarsLiteral[k]))
		}
		sb.WriteString("\n")
	}

	sb.WriteString("hosts:\n")
	names := make([]string, len(hf.Hosts))
	byName := make(map[string]Host, len(hf.Hosts))
	for i, h := range hf.Hosts {
		names[i] = h.Name
		byName[h.Name] = h
	}
	sort.Strings(names)

	for _, name := range names {
		h := byName[name]
		fmt.Fprintf(&sb, "  %s:\n", nameKey(ansibleliteral.KindHostName, h.Name))
		if h.AnsibleHost != "" {
			fmt.Fprintf(&sb, "    ansible_host: %s\n", h.scalar(keyAnsibleHost, h.AnsibleHost))
		}
		if h.AnsibleUser != "" {
			fmt.Fprintf(&sb, "    ansible_user: %s\n", h.scalar(keyAnsibleUser, h.AnsibleUser))
		}
		if h.SSHKeyFile != "" {
			fmt.Fprintf(&sb, "    ansible_ssh_private_key_file: %s\n", h.scalar(keySSHKeyFile, h.SSHKeyFile))
		}
		if h.DeploymentAvailability != "" {
			fmt.Fprintf(&sb, "    deployment_availability: %s\n", h.scalar(keyDeploymentAvailability, string(h.DeploymentAvailability)))
		}
		if h.SSHRecording != "" {
			fmt.Fprintf(&sb, "    ssh_recording: %s\n", h.scalar(keySSHRecording, string(h.SSHRecording)))
		}
		for _, k := range sortedKeys(h.Extra) {
			fmt.Fprintf(&sb, "    %s: %s\n", nameKey(ansibleliteral.KindVarKey, k), h.scalar(extraKey(k), h.Extra[k]))
		}
		if len(h.Annotations) > 0 {
			sb.WriteString("    annotations:\n")
			for _, k := range sortedKeys(h.Annotations) {
				fmt.Fprintf(&sb, "      %s: %s\n", nameKey(ansibleliteral.KindVarKey, k), h.scalar(annotationKey(k), h.Annotations[k]))
			}
		}
		if len(h.Roles) > 0 {
			roles := make([]string, len(h.Roles))
			for i, r := range h.Roles {
				roles[i] = nameKey(ansibleliteral.KindRoleName, r)
			}
			fmt.Fprintf(&sb, "    roles: [%s]\n", strings.Join(roles, ", "))
		} else {
			sb.WriteString("    roles: []\n")
		}
		if h.Env != "" {
			fmt.Fprintf(&sb, "    env: %s\n", h.scalar(keyEnv, h.Env))
		}
	}

	return sb.String(), nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
