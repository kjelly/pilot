package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"github.com/kjelly/pilot/internal/inventory"
	"github.com/kjelly/pilot/internal/mcpremote"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"
)

// Isolated regression tests for issue #633 (spec 2026-10-30-pilot-mcp-remote-access-spec.md
// §16 item 28): what a remote MCP edit session writes into the files Ansible loads is
// data, never a template the deploy node evaluates. They run the real Ansible of whichever
// supported series is first on PATH (CI runs both) over a local-connection inventory
// under temporary directories; no managed host is touched.
//
// What a payload does when the controller evaluates it is to create a marker file
// (`lookup("pipe","touch <marker>")` runs on the controller). Every claim "the marker is
// absent" is paired with two controls on the same row, so an absent marker means
// something and not "this Ansible evaluates nothing":
//
//	(a) the same scenario written by an operator session (local policy): marker present;
//	(b) the remote session's files with the tag stripped: marker present.

// literalWorkspace seeds a workspace with a host that Ansible reaches over the local
// connection, a group_vars file that host loads, and two more hosts the manifests point at.
func literalWorkspace(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hosts.yml"), `hosts:
  app01:
    ansible_host: "192.0.2.81"
    ansible_user: "ubuntu"
    roles: []
  lb01:
    ansible_host: "192.0.2.82"
    ansible_user: "ubuntu"
    roles: [reverse-proxy]
  web1:
    ansible_connection: "local"
    ansible_host: "127.0.0.1"
    ansible_python_interpreter: "/usr/bin/python3"
    ansible_user: "ubuntu"
    lit_extra2: "plain"
    annotations:
      site: "plain"
    roles: [dns]
`)
	if err := os.MkdirAll(filepath.Join(dir, "group_vars"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "group_vars", "dns.yml"), "lit_scalar: \"plain\"\nlit_list: [\"a\", \"b\"]\nother: \"x\"\n")
	return dir
}

// literalRow is one client-literal parameter of the edit actions: a scenario that writes
// payload through it, and the file the payload lands in. refused is non-empty when the
// action's own validation refuses a payload of that shape, which is the reason it is
// allowed to write nothing.
type literalRow struct {
	name  string
	file  string
	steps func(payload string) []editAction
	// covers names the (sink, parameter) pairs of the classification table
	// (edit_literal_guard_test.go) this row proves are stored as data.
	covers []string
	// env makes the payload reach the action through value_env instead of value.
	env string
	// shape wraps the payload into the form the action's validator accepts, when it has
	// one (an absolute path, a unit name): the validator is the allowlist of the
	// action, and a value it lets through is still a client's text.
	shape func(payload string) string
}

var literalRows = []literalRow{
	{name: "set_host_field ansible_host", covers: []string{"hosts.value"}, file: "hosts.yml", steps: func(p string) []editAction {
		return []editAction{{Action: "set_host_field", Host: "app01", Field: "ansible_host", Value: p, Confirm: "yes"}, {Action: "save_hosts"}}
	}},
	{name: "set_host_field ansible_user", covers: []string{"hosts.value"}, file: "hosts.yml", steps: func(p string) []editAction {
		return []editAction{{Action: "set_host_field", Host: "web1", Field: "ansible_user", Value: p}, {Action: "save_hosts"}}
	}},
	{name: "set_host_field ssh_key_file", covers: []string{"hosts.value"}, file: "hosts.yml", steps: func(p string) []editAction {
		return []editAction{{Action: "set_host_field", Host: "web1", Field: "ssh_key_file", Value: p}, {Action: "save_hosts"}}
	}},
	{name: "add_extra_var", covers: []string{"hosts.value"}, file: "hosts.yml", steps: func(p string) []editAction {
		return []editAction{{Action: "add_extra_var", Host: "web1", Key: "lit_extra", Value: p}, {Action: "save_hosts"}}
	}},
	{name: "edit_extra_var", covers: []string{"hosts.value"}, file: "hosts.yml", steps: func(p string) []editAction {
		return []editAction{{Action: "edit_extra_var", Host: "web1", Key: "lit_extra2", Value: p}, {Action: "save_hosts"}}
	}},
	{name: "add_extra_var value_env", covers: []string{"hosts.value_env"}, file: "hosts.yml", env: "PILOT_LITERAL_TEST_VALUE", steps: func(p string) []editAction {
		return []editAction{{Action: "add_extra_var", Host: "web1", Key: "lit_extra", ValueEnv: "PILOT_LITERAL_TEST_VALUE"}, {Action: "save_hosts"}}
	}},
	{name: "create_dns_manifest domain", covers: []string{"dns.domain"}, file: "freeipa-dns.yaml", steps: func(p string) []editAction {
		return []editAction{{Action: "create_dns_manifest", Domain: p, Realm: "EXAMPLE.TEST", Server: "ipa1.example.test"}}
	}},
	{name: "create_dns_manifest realm", covers: []string{"dns.realm"}, file: "freeipa-dns.yaml", steps: func(p string) []editAction {
		return []editAction{{Action: "create_dns_manifest", Domain: "example.test", Realm: p, Server: "ipa1.example.test"}}
	}},
	{name: "create_dns_manifest server", covers: []string{"dns.server"}, file: "freeipa-dns.yaml", steps: func(p string) []editAction {
		return []editAction{{Action: "create_dns_manifest", Domain: "example.test", Realm: "EXAMPLE.TEST", Server: p}}
	}},
	{name: "add_annotation", covers: []string{"hosts.value"}, file: "hosts.yml", steps: func(p string) []editAction {
		return []editAction{{Action: "add_annotation", Host: "web1", Key: "owner", Value: p}, {Action: "save_hosts"}}
	}},
	{name: "edit_annotation", covers: []string{"hosts.value"}, file: "hosts.yml", steps: func(p string) []editAction {
		return []editAction{{Action: "edit_annotation", Host: "web1", Key: "site", Value: p}, {Action: "save_hosts"}}
	}},
	{name: "set_group_var", covers: []string{"groupvars.value"}, file: "group_vars/dns.yml", steps: func(p string) []editAction {
		return []editAction{{Action: "set_group_var", File: "dns.yml", Key: "lit_scalar", Value: p}, {Action: "save_group_vars", File: "dns.yml"}}
	}},
	{name: "set_group_var_list", covers: []string{"groupvars.values"}, file: "group_vars/dns.yml", steps: func(p string) []editAction {
		return []editAction{{Action: "set_group_var_list", File: "dns.yml", Key: "lit_list", Values: []string{"a", p}}, {Action: "save_group_vars", File: "dns.yml"}}
	}},
	{name: "enable_role host_vars", covers: []string{"hosts.host_vars"}, file: "host_vars/web1.yml", steps: func(p string) []editAction {
		return []editAction{{Action: "enable_role", Host: "web1", Role: "prometheus", HostVars: map[string]string{"prometheus_site_label": p}}, {Action: "save_hosts"}}
	}},
	{name: "set_internal_endpoint_tls_sink cert_file", covers: []string{"iep.cert_file"}, file: "internal-endpoints.yaml", shape: func(p string) string { return "/etc/" + p }, steps: func(p string) []editAction {
		return iepSinkSteps(editAction{CertFile: p, KeyFile: "/etc/pilot/tls/a.key", KeyOwner: "nginx", KeyGroup: "nginx", KeyMode: "0640", ReloadUnit: "nginx.service"})
	}},
	{name: "set_internal_endpoint_tls_sink key_file", covers: []string{"iep.key_file"}, file: "internal-endpoints.yaml", shape: func(p string) string { return "/etc/" + p }, steps: func(p string) []editAction {
		return iepSinkSteps(editAction{CertFile: "/etc/pilot/tls/a.crt", KeyFile: p, KeyOwner: "nginx", KeyGroup: "nginx", KeyMode: "0640", ReloadUnit: "nginx.service"})
	}},
	{name: "set_internal_endpoint_tls_sink key_owner", covers: []string{"iep.key_owner"}, file: "internal-endpoints.yaml", steps: func(p string) []editAction {
		return iepSinkSteps(editAction{CertFile: "/etc/pilot/tls/a.crt", KeyFile: "/etc/pilot/tls/a.key", KeyOwner: p, KeyGroup: "nginx", KeyMode: "0640", ReloadUnit: "nginx.service"})
	}},
	{name: "set_internal_endpoint_tls_sink key_group", covers: []string{"iep.key_group"}, file: "internal-endpoints.yaml", steps: func(p string) []editAction {
		return iepSinkSteps(editAction{CertFile: "/etc/pilot/tls/a.crt", KeyFile: "/etc/pilot/tls/a.key", KeyOwner: "nginx", KeyGroup: p, KeyMode: "0640", ReloadUnit: "nginx.service"})
	}},
	{name: "set_internal_endpoint_tls_sink reload_unit", covers: []string{"iep.reload_unit"}, file: "internal-endpoints.yaml", shape: func(p string) string { return p + ".service" }, steps: func(p string) []editAction {
		return iepSinkSteps(editAction{CertFile: "/etc/pilot/tls/a.crt", KeyFile: "/etc/pilot/tls/a.key", KeyOwner: "nginx", KeyGroup: "nginx", KeyMode: "0640", ReloadUnit: p})
	}},
	{name: "set_internal_endpoint_route_proxy upstream_sni", covers: []string{"iep.upstream_sni"}, file: "internal-endpoints.yaml", steps: func(p string) []editAction {
		return []editAction{
			{Action: "create_internal_endpoint_manifest"},
			{Action: "create_internal_endpoint", FQDN: "proxy.svc.pilot.internal", Zone: "svc.pilot.internal.", TargetHost: "app01"},
			{Action: "set_internal_endpoint_route_proxy", FQDN: "proxy.svc.pilot.internal", ProxyHost: "lb01", UpstreamScheme: "https", UpstreamHost: "app01", UpstreamPort: "8443", UpstreamTLSVerify: "true", UpstreamSNI: p},
		}
	}},
}

func (r literalRow) payload(p string) string {
	if r.shape != nil {
		return r.shape(p)
	}
	return p
}

func iepSinkSteps(sink editAction) []editAction {
	sink.Action, sink.FQDN = "set_internal_endpoint_tls_sink", "direct.svc.pilot.internal"
	return []editAction{
		{Action: "create_internal_endpoint_manifest"},
		{Action: "create_internal_endpoint", FQDN: "direct.svc.pilot.internal", Zone: "svc.pilot.internal.", TargetHost: "app01"},
		sink,
	}
}

func payloadFor(marker string) string { return `{{ lookup('pipe','touch ` + marker + `') }}` }

// runLiteralScenario applies steps to a fresh workspace with trust, and regenerates the
// inventory the way a session's next call would.
func runLiteralScenario(t *testing.T, trust ansibleliteral.Trust, steps []editAction) (dir string, err error) {
	t.Helper()
	useRawTestDataDir(t)
	dir = literalWorkspace(t)
	res, err := applyEditScenario(dir, "literal-"+strings.ReplaceAll(t.Name(), "/", "-"), editScenario{Version: 1, Steps: steps}, editAgentSessionOptions{LiteralTrust: trust})
	if err == nil && res != nil && res.RolledBack {
		err = fmt.Errorf("the scenario was rolled back: %w", res.ScenarioErr)
	}
	if err == nil {
		regenerateLiteralInventory(t, dir)
	}
	return dir, err
}

func regenerateLiteralInventory(t *testing.T, dir string) {
	t.Helper()
	if _, err := autoRegenerateInventoryFromHosts(os.Stderr, filepath.Join(dir, "inventory.yml")); err != nil {
		t.Fatalf("regenerate inventory: %v", err)
	}
}

var unsafeTagRe = regexp.MustCompile(`!unsafe `)

// stripTags is what the files would hold if the policy had written the same values
// untagged: control (b).
func stripTags(t *testing.T, dir string) {
	t.Helper()
	for _, rel := range []string{"hosts.yml", "group_vars/dns.yml", "host_vars/web1.yml", "internal-endpoints.yaml", "freeipa-dns.yaml"} {
		path := filepath.Join(dir, rel)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if err := os.WriteFile(path, unsafeTagRe.ReplaceAll(data, nil), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	regenerateLiteralInventory(t, dir)
}

// evaluateWorkspace makes Ansible template every variable the workspace holds: the host's
// own variables over the local connection (the connection plugin templates ansible_user
// and the key file), and each manifest through include_vars. It returns the combined
// output and the exit code.
func evaluateWorkspace(t *testing.T, dir string) (string, int) {
	t.Helper()
	requireSupportedAnsible(t)
	requireDiagnoseTool(t, "ansible-playbook")
	var plays strings.Builder
	plays.WriteString(`- hosts: localhost
  gather_facts: false
  connection: local
  tasks:
    - ansible.builtin.debug:
        msg: "{{ hostvars[item] | to_json }}"
      loop: "{{ groups['all'] }}"
`)
	for _, m := range []string{"internal-endpoints.yaml", "freeipa-dns.yaml"} {
		if _, err := os.Stat(filepath.Join(dir, m)); err == nil {
			fmt.Fprintf(&plays, `- hosts: localhost
  gather_facts: false
  connection: local
  tasks:
    - ansible.builtin.include_vars:
        file: %s
        name: manifest
    - ansible.builtin.debug:
        msg: "{{ manifest | to_json }}"
`, filepath.Join(dir, m))
		}
	}
	pb := filepath.Join(dir, "evaluate.yml")
	if err := os.WriteFile(pb, []byte(plays.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ansible-playbook", "-i", filepath.Join(dir, "inventory.yml"), pb)
	cmd.Dir = dir
	cfg := filepath.Join(t.TempDir(), "ansible.cfg")
	if err := os.WriteFile(cfg, []byte("[defaults]\nhost_key_checking = False\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd.Env = append(os.Environ(), "ANSIBLE_HOME="+t.TempDir(), "ANSIBLE_LOCALHOST_WARNING=False", "ANSIBLE_NOCOLOR=1",
		"ANSIBLE_CONFIG="+cfg, "ANSIBLE_RETRY_FILES_ENABLED=False")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	rc := 0
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			rc = exit.ExitCode()
		} else {
			t.Fatalf("ansible-playbook: %v", err)
		}
	}
	return out.String(), rc
}

// scalarsOf returns every scalar of a YAML file with its tag.
func scalarsOf(t *testing.T, data []byte) []*yaml.Node {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("not YAML: %v\n%s", err, data)
	}
	var out []*yaml.Node
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n == nil {
			return
		}
		if n.Kind == yaml.ScalarNode {
			out = append(out, n)
		}
		for _, c := range n.Content {
			walk(c)
		}
		walk(n.Alias)
	}
	walk(&doc)
	return out
}

// payloadIsALiteralIn reports whether file holds payload as an `!unsafe` scalar.
func payloadIsALiteralIn(t *testing.T, dir, file, payload string) (found, literal bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	for _, n := range scalarsOf(t, data) {
		if n.Value == payload {
			found = true
			literal = ansibleliteral.IsTagged(n)
		}
	}
	return found, literal
}

// TestRegression_RemoteEditStoresClientTextAsData (T1) is the isolated regression of
// §16 item 28: for every client-literal parameter of the edit actions, a template
// the remote session writes is a literal in the file, and the deploy node's Ansible does
// not evaluate it; the same scenario by the operator's own session is evaluated (control
// a), and so is the very same file with its tags stripped (control b).
func TestRegression_RemoteEditStoresClientTextAsData(t *testing.T) {
	requireSupportedAnsible(t)
	for _, row := range literalRows {
		t.Run(row.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "evaluated-on-the-controller")
			payload := row.payload(payloadFor(marker))
			if row.env != "" {
				t.Setenv(row.env, payload)
			}

			remote, err := runLiteralScenario(t, ansibleliteral.Client, row.steps(payload))
			if err != nil {
				t.Fatalf("the remote session could not write the value (if the action validates it, move the row to the allowlisted class of TestRegression_EveryEditActionParameterIsClassified): %v", err)
			}
			found, literal := payloadIsALiteralIn(t, remote, row.file, payload)
			if !found || !literal {
				data, _ := os.ReadFile(filepath.Join(remote, row.file))
				t.Fatalf("%s: payload found=%v literal=%v; the file holds:\n%s", row.file, found, literal, data)
			}
			out, rc := evaluateWorkspace(t, remote)
			if rc != 0 {
				t.Fatalf("ansible-playbook over the remote session's files exited %d (an inventory Ansible cannot load proves nothing):\n%s", rc, out)
			}
			if !strings.Contains(out, marker) {
				t.Fatalf("the payload did not reach Ansible as data (its text is not in the output):\n%s", out)
			}
			if fileExists(marker) {
				t.Fatalf("the deploy node evaluated a value a remote session wrote through %s:\n%s", row.name, out)
			}

			// Control (a): the operator's own session writes the template as it always did,
			// and Ansible evaluates it.
			os.Remove(marker)
			operator, err := runLiteralScenario(t, ansibleliteral.Operator, row.steps(payload))
			if err != nil {
				t.Fatal(err)
			}
			if _, lit := payloadIsALiteralIn(t, operator, row.file, payload); lit {
				t.Fatalf("an operator session tagged its own value in %s", row.file)
			}
			evaluateWorkspace(t, operator)
			if !fileExists(marker) {
				t.Fatalf("control (a): Ansible did not evaluate the operator's value through %s: the test above proves nothing for this row", row.name)
			}

			// Control (b): the remote session's files with the tags removed.
			os.Remove(marker)
			stripTags(t, remote)
			evaluateWorkspace(t, remote)
			if !fileExists(marker) {
				t.Fatalf("control (b): Ansible did not evaluate the same files without the tag: the tag is not what stopped it for %s", row.name)
			}
		})
	}
}

// TestRegression_EveryTemplateShapeIsStoredAsData runs the other payload shapes, which a
// `{{`-only check would let through, through the rows that cover each kind of file:
// block and comment delimiters, the `#jinja2:` header (which Ansible reads as template
// overrides), and quotes, backslashes and non-ASCII text. A line break or a tab cannot be
// the payload of this test: the text input every edit value goes through turns them into
// a space before any writer sees them; the writers' own encoding of both is covered by
// the unit tests of the three writers.
func TestRegression_EveryTemplateShapeIsStoredAsData(t *testing.T) {
	requireSupportedAnsible(t)
	shapes := []struct {
		name  string
		build func(marker string) string
		// tagOnly: Ansible runs no code for this shape in a one-line value (the header
		// is read for template files, and its options need a line break the text input
		// cannot carry), so there is nothing for the controls to show; the shape is
		// still template-capable to Ansible (is_possibly_template), so it must be stored
		// as data.
		tagOnly bool
	}{
		{"block", func(m string) string { return `{% if lookup('pipe','touch ` + m + `') %}x{% endif %}` }, false},
		{"comment then expression", func(m string) string { return `{# note #}{{ lookup('pipe','touch ` + m + `') }}` }, false},
		{"jinja2 header", func(m string) string {
			return "#jinja2:lstrip_blocks: True " + `{{ lookup('pipe','touch ` + m + `') }}`
		}, true},
		{"hostile quoting", func(m string) string {
			return `"\ {{ lookup('pipe','touch ` + m + `') }} \t é日本'`
		}, false},
	}
	byName := map[string]literalRow{}
	for _, row := range literalRows {
		byName[row.name] = row
	}
	for _, shape := range shapes {
		for _, rowName := range []string{"set_host_field ansible_user", "set_group_var", "set_group_var_list", "edit_extra_var", "set_internal_endpoint_tls_sink cert_file"} {
			row := byName[rowName]
			t.Run(shape.name+"/"+rowName, func(t *testing.T) {
				marker := filepath.Join(t.TempDir(), "evaluated-on-the-controller")
				payload := row.payload(shape.build(marker))
				remote, err := runLiteralScenario(t, ansibleliteral.Client, row.steps(payload))
				if err != nil {
					t.Fatalf("the remote session could not write the value: %v", err)
				}
				if found, literal := payloadIsALiteralIn(t, remote, row.file, payload); !found || !literal {
					t.Fatalf("payload found=%v literal=%v", found, literal)
				}
				out, rc := evaluateWorkspace(t, remote)
				if rc != 0 {
					t.Fatalf("exit %d:\n%s", rc, out)
				}
				if fileExists(marker) {
					t.Fatalf("the deploy node evaluated the %s shape:\n%s", shape.name, out)
				}
				if shape.tagOnly {
					return
				}
				os.Remove(marker)
				stripTags(t, remote)
				evaluateWorkspace(t, remote)
				if !fileExists(marker) {
					t.Fatalf("control: Ansible did not evaluate the %s shape without the tag, so the test proves nothing for it", shape.name)
				}
			})
		}
	}
}

// readWorkspaceFiles returns the bytes of every file the edit session manages that the
// scenarios of this file write.
func readWorkspaceFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, rel := range []string{"hosts.yml", "inventory.yml", "group_vars/dns.yml", "host_vars/web1.yml", "internal-endpoints.yaml", "freeipa-dns.yaml"} {
		if data, err := os.ReadFile(filepath.Join(dir, rel)); err == nil {
			out[rel] = strings.ReplaceAll(string(data), dir, "<dir>")
		}
	}
	return out
}

// TestRegression_LegitimateValuesAreWrittenIdenticallyByBothPolicies (T2): the rows that
// are not templates (an address, a user, a path, a boolean, a number, a list, text in
// another script) are written the same bytes by the remote and the local policy, carry no
// tag, and the regenerated inventory has none either, so a remote session is not a
// different tool for the values people actually write.
func TestRegression_LegitimateValuesAreWrittenIdenticallyByBothPolicies(t *testing.T) {
	requireSupportedAnsible(t)
	requireDiagnoseTool(t, "ansible-inventory")
	values := []string{"10.1.2.3", "~/.ssh/id_ed25519", "true", "300", "Düsseldorf 日本", "it's fine", `back\slash "quoted"`}
	ran := 0
	defer func() {
		if ran < 40 {
			t.Errorf("only %d (row, value) pairs were written by both policies: a row whose action refuses every legitimate value is not covered by this test", ran)
		}
	}()
	for _, row := range literalRows {
		for _, value := range values {
			if row.shape != nil || row.file == "freeipa-dns.yaml" {
				continue // the validator of that action decides its legitimate shapes; see the row's own tests
			}
			t.Run(row.name+"/"+value, func(t *testing.T) {
				if row.env != "" {
					t.Setenv(row.env, value)
				}
				remote, err := runLiteralScenario(t, ansibleliteral.Client, row.steps(value))
				if err != nil {
					t.Skipf("the action's validation refuses %q: %v", value, err)
				}
				ran++
				local, err := runLiteralScenario(t, ansibleliteral.Operator, row.steps(value))
				if err != nil {
					t.Fatal(err)
				}
				got, want := readWorkspaceFiles(t, remote), readWorkspaceFiles(t, local)
				if len(got) != len(want) {
					t.Fatalf("the two policies wrote different files: %v vs %v", keysOf(got), keysOf(want))
				}
				for name, body := range want {
					if got[name] != body {
						t.Fatalf("%s differs between the remote and the local policy:\n--- remote\n%s\n--- local\n%s", name, got[name], body)
					}
					if strings.Contains(body, "!unsafe") {
						t.Fatalf("%s carries a tag for a legitimate value %q:\n%s", name, value, body)
					}
				}
				out, rc := inventoryListing(t, remote)
				if rc != 0 || strings.Contains(out, ansibleliteral.UnsafeKey) {
					t.Fatalf("ansible-inventory exit %d, unsafe wrapper present=%v:\n%s", rc, strings.Contains(out, ansibleliteral.UnsafeKey), out)
				}
			})
		}
	}
}

func keysOf(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func inventoryListing(t *testing.T, dir string) (string, int) {
	t.Helper()
	cmd := exec.Command("ansible-inventory", "-i", filepath.Join(dir, "inventory.yml"), "--list", "--output", "/dev/stdout")
	cmd.Env = append(os.Environ(), "ANSIBLE_HOME="+t.TempDir(), "ANSIBLE_NOCOLOR=1")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	rc := 0
	if err := cmd.Run(); err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		rc = exit.ExitCode()
	}
	return out.String(), rc
}

func applyIn(t *testing.T, dir string, trust ansibleliteral.Trust, steps []editAction) {
	t.Helper()
	res, err := applyEditScenario(dir, "literal-more-"+strings.ReplaceAll(t.Name(), "/", "-"), editScenario{Version: 1, Steps: steps}, editAgentSessionOptions{LiteralTrust: trust})
	if err != nil || (res != nil && res.RolledBack) {
		var scenarioErr error
		if res != nil {
			scenarioErr = res.ScenarioErr
		}
		t.Fatalf("apply: err=%v rolled back=%v scenario error=%v", err, res != nil && res.RolledBack, scenarioErr)
	}
}

// TestRegression_ATagSurvivesLaterEditsAndOnlyAnEditOfThatValueClearsIt (T3): a value a
// remote session stored as data stays data through every later edit of other values by
// either policy (the operator's session reads the tag, writes it back, and the next
// regenerated inventory carries it); an operator who edits that very value writes what
// they typed, untagged, as an operator's text always was; writing a value that is
// already there changes no byte.
func TestRegression_ATagSurvivesLaterEditsAndOnlyAnEditOfThatValueClearsIt(t *testing.T) {
	useRawTestDataDir(t)
	dir := literalWorkspace(t)
	payload := `{{ lookup('pipe','touch /nonexistent/never') }}`

	applyIn(t, dir, ansibleliteral.Client, []editAction{
		{Action: "edit_extra_var", Host: "web1", Key: "lit_extra2", Value: payload},
		{Action: "set_host_field", Host: "web1", Field: "ansible_user", Value: payload},
		{Action: "save_hosts"},
		{Action: "set_group_var", File: "dns.yml", Key: "lit_scalar", Value: payload},
		{Action: "set_group_var_list", File: "dns.yml", Key: "lit_list", Values: []string{"a", payload}},
		{Action: "save_group_vars", File: "dns.yml"},
	})
	tagged := func(file string) bool { _, lit := payloadIsALiteralIn(t, dir, file, payload); return lit }
	if !tagged("hosts.yml") || !tagged("group_vars/dns.yml") {
		t.Fatalf("the remote session did not store the payload as a literal:\n%v", readWorkspaceFiles(t, dir))
	}

	// An operator edit of other values in the same files, then a remote one.
	for _, trust := range []ansibleliteral.Trust{ansibleliteral.Operator, ansibleliteral.Client} {
		applyIn(t, dir, trust, []editAction{
			{Action: "set_host_field", Host: "app01", Field: "ansible_user", Value: "deploy"},
			{Action: "save_hosts"},
			{Action: "set_group_var", File: "dns.yml", Key: "other", Value: "1.1.1.1"},
			{Action: "save_group_vars", File: "dns.yml"},
		})
		data, _ := os.ReadFile(filepath.Join(dir, "hosts.yml"))
		if n := strings.Count(string(data), "!unsafe"); n != 2 {
			t.Fatalf("after an edit by %v of other values the hosts file holds %d tags, want 2:\n%s", trust, n, data)
		}
		gv, _ := os.ReadFile(filepath.Join(dir, "group_vars", "dns.yml"))
		if n := strings.Count(string(gv), "!unsafe"); n != 2 {
			t.Fatalf("after an edit by %v of other values the group vars hold %d tags, want 2:\n%s", trust, n, gv)
		}
	}

	// A write of the value that is already there changes nothing.
	before := readWorkspaceFiles(t, dir)
	applyIn(t, dir, ansibleliteral.Operator, []editAction{
		{Action: "edit_extra_var", Host: "web1", Key: "lit_extra2", Value: payload},
		{Action: "save_hosts"},
		{Action: "set_group_var", File: "dns.yml", Key: "lit_scalar", Value: payload},
		{Action: "save_group_vars", File: "dns.yml"},
	})
	for name, body := range readWorkspaceFiles(t, dir) {
		if name != "inventory.yml" && body != before[name] {
			t.Fatalf("writing the value a file already holds changed %s:\n--- before\n%s\n--- after\n%s", name, before[name], body)
		}
	}

	// The operator edits the value itself: it is theirs, untagged.
	typed := `{{ operator_var }}`
	applyIn(t, dir, ansibleliteral.Operator, []editAction{
		{Action: "edit_extra_var", Host: "web1", Key: "lit_extra2", Value: typed},
		{Action: "save_hosts"},
		{Action: "set_group_var", File: "dns.yml", Key: "lit_scalar", Value: typed},
		{Action: "save_group_vars", File: "dns.yml"},
	})
	for _, file := range []string{"hosts.yml", "group_vars/dns.yml"} {
		found, lit := payloadIsALiteralIn(t, dir, file, typed)
		if !found || lit {
			t.Fatalf("%s: operator value found=%v literal=%v, want found and untagged", file, found, lit)
		}
	}
	// The other tagged value is still tagged: the list item and the user.
	if !tagged("hosts.yml") || !tagged("group_vars/dns.yml") {
		t.Fatalf("editing one value cleared the tag of another:\n%v", readWorkspaceFiles(t, dir))
	}
}

// applyThroughTools plans and applies steps through the two MCP tool handlers, with the
// trust a real session of that kind gets, and returns the warnings both reported.
func applyThroughTools(t *testing.T, dir string, trust ansibleliteral.Trust, steps []editAction) (planWarn, applyWarn []string) {
	t.Helper()
	opts := editMCPToolsOptions{Dir: dir, AuditDir: t.TempDir(), WriteEnabled: true, LiteralTrust: trust}
	rev, err := computeWorkspaceRevision(dir)
	if err != nil {
		t.Fatal(err)
	}
	res, plan, err := planHandler(opts)(context.Background(), &mcp.CallToolRequest{}, planInput{BaseRevision: rev, Scenario: editScenario{Version: 1, Steps: steps}})
	if err != nil || res != nil {
		t.Fatalf("plan: err=%v result=%+v", err, res)
	}
	res, applied, err := applyHandler(opts)(context.Background(), &mcp.CallToolRequest{}, applyInput{PlanID: plan.PlanID, ExpectedRevision: rev})
	if err != nil || res != nil {
		t.Fatalf("apply: err=%v result=%+v", err, res)
	}
	return plan.Validation.Warnings, applied.Validation.Warnings
}

// TestRegression_ARemoteEditIsDataToTheNextDiagnoseCall (T4): in one server, a remote
// session applies an edit and the very next pilot_diagnose_* call regenerates the
// inventory from it and runs Ansible over it. The marker stays absent; with the operator's
// trust the same two calls evaluate it (control), so the absence is the policy's doing.
// The plan and the apply both say which value became a literal.
func TestRegression_ARemoteEditIsDataToTheNextDiagnoseCall(t *testing.T) {
	requireSupportedAnsible(t)
	run := func(t *testing.T, trust ansibleliteral.Trust) (marker string, planWarn, applyWarn []string, diagnoseText string) {
		useRawTestDataDir(t)
		t.Setenv("PILOT_ROOT", repoRootForTest(t))
		dir := literalWorkspace(t)
		marker = filepath.Join(t.TempDir(), "evaluated-on-the-controller")
		payload := payloadFor(marker)
		planWarn, applyWarn = applyThroughTools(t, dir, trust, []editAction{
			// The interpreter is the variable every supported series templates when the
			// module runs (ansible_user is not templated by an ad-hoc call on 2.22).
			{Action: "edit_extra_var", Host: "web1", Key: "ansible_python_interpreter", Value: payload},
			{Action: "save_hosts"},
		})
		server, err := newMCPServer(mcpServeOptions{Dir: dir, AuditDir: t.TempDir(), DiagnoseInventory: filepath.Join(dir, "inventory.yml"), EnableDiagnose: true, DiagnoseStepTimeout: 20 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		session := connectDiagnoseTestServer(t, server)
		res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "pilot_diagnose_sudo", Arguments: map[string]any{"host": "web1", "user": "nobody"}})
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(res)
		return marker, planWarn, applyWarn, string(data)
	}

	t.Run("the remote policy", func(t *testing.T) {
		marker, planWarn, applyWarn, text := run(t, remoteServeOptions(mcpremote.ServeOptions{Dir: t.TempDir()}).LiteralTrust)
		if fileExists(marker) {
			t.Fatalf("the diagnose call after a remote edit evaluated the client's value:\n%s", text)
		}
		for _, w := range [][]string{planWarn, applyWarn} {
			if len(w) == 0 || !strings.Contains(strings.Join(w, "\n"), "!unsafe") || !strings.Contains(strings.Join(w, "\n"), "hosts.yml") {
				t.Fatalf("a warning must say that a value was stored as a literal, and where; got %q", w)
			}
		}
	})
	t.Run("control: the operator policy", func(t *testing.T) {
		marker, planWarn, applyWarn, text := run(t, ansibleliteral.Operator)
		if !fileExists(marker) {
			t.Fatalf("control: the diagnose call did not evaluate the operator's value, so the remote result above proves nothing:\n%s", text)
		}
		if strings.Contains(strings.Join(append(planWarn, applyWarn...), "\n"), "!unsafe") {
			t.Fatalf("an operator edit warned about a literal: %q %q", planWarn, applyWarn)
		}
	})
}

// TestRemoteSessionEditToolsCarryTheClientTrustToTheWriters (T5): the trust is decided
// in one place, remoteServeOptions, and it reaches the writers through the registered
// tools of a real server; a local `pilot mcp serve --allow-write` server does not have
// it. The tools a remote edit session lists are pinned by the remote tool-list golden tests
// (mcp_literal_args_test.go), and this change adds none.
func TestRemoteSessionEditToolsCarryTheClientTrustToTheWriters(t *testing.T) {
	useRawTestDataDir(t)
	call := func(t *testing.T, opts mcpServeOptions, dir string) string {
		t.Helper()
		server, err := newMCPServer(opts)
		if err != nil {
			t.Fatal(err)
		}
		session := connectDiagnoseTestServer(t, server)
		rev, err := computeWorkspaceRevision(dir)
		if err != nil {
			t.Fatal(err)
		}
		scenario := editScenario{Version: 1, Steps: []editAction{
			{Action: "edit_extra_var", Host: "web1", Key: "lit_extra2", Value: "{{ from_the_client }}"},
			{Action: "save_hosts"},
		}}
		structured := func(res *mcp.CallToolResult, err error) map[string]any {
			t.Helper()
			if err != nil || res.IsError {
				t.Fatalf("tool call: err=%v result=%+v", err, res)
			}
			data, _ := json.Marshal(res.StructuredContent)
			var out map[string]any
			_ = json.Unmarshal(data, &out)
			return out
		}
		plan := structured(session.CallTool(context.Background(), &mcp.CallToolParams{Name: "pilot_edit_plan", Arguments: map[string]any{"base_revision": rev, "scenario": scenario}}))
		structured(session.CallTool(context.Background(), &mcp.CallToolParams{Name: "pilot_edit_apply", Arguments: map[string]any{"plan_id": plan["plan_id"], "expected_revision": rev}}))
		data, err := os.ReadFile(filepath.Join(dir, "hosts.yml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	remoteDir := literalWorkspace(t)
	remote := remoteServeOptions(mcpremote.ServeOptions{Mode: "edit", AllowWrite: true, Dir: remoteDir, AuditDir: t.TempDir(), DiagnoseInventory: filepath.Join(remoteDir, "inventory.yml")})
	if got := call(t, remote, remoteDir); !strings.Contains(got, `lit_extra2: !unsafe "{{ from_the_client }}"`) {
		t.Fatalf("a remote edit session stored the client's template as a template:\n%s", got)
	}
	localDir := literalWorkspace(t)
	if got := call(t, mcpServeOptions{Dir: localDir, AuditDir: t.TempDir(), AllowWrite: true}, localDir); !strings.Contains(got, `lit_extra2: "{{ from_the_client }}"`) || strings.Contains(got, "!unsafe") {
		t.Fatalf("a local server tagged the operator's own value:\n%s", got)
	}
}

// A host's address that is stored as a literal (the remote session wrote a template-shaped
// one) is copied into a group_vars line when a role needs it; the copy is a literal too,
// whatever trust the session has, so a literal in one file is never turned back into a
// template by being copied into another. A legitimate address is copied as it always was.
func TestAutofillCopiesATemplateShapedAddressAsALiteral(t *testing.T) {
	data := []byte("---\n# freeipa_server_ip: \"192.0.2.10\"\nfreeipa_domain: ipa.pilot.internal\n")
	hostile := autofillCrossRoleHostVars(t.TempDir(), &inventory.HostsFile{Hosts: []inventory.Host{
		{Name: "ipa-1", AnsibleHost: "{{ lookup('pipe','id') }}", Roles: []string{"freeipa-server"}},
	}}, data)
	if !strings.Contains(string(hostile), `freeipa_server_ip: !unsafe "{{ lookup('pipe','id') }}"`) {
		t.Fatalf("the copy of a template-shaped address is not a literal:\n%s", hostile)
	}
	legit := autofillCrossRoleHostVars(t.TempDir(), &inventory.HostsFile{Hosts: []inventory.Host{
		{Name: "ipa-1", AnsibleHost: "10.0.0.5", Roles: []string{"freeipa-server"}},
	}}, data)
	if !strings.Contains(string(legit), "freeipa_server_ip: 10.0.0.5") || strings.Contains(string(legit), "!unsafe") {
		t.Fatalf("a legitimate address must be copied as it always was:\n%s", legit)
	}
}
