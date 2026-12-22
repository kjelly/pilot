package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"go.yaml.in/yaml/v3"
)

const hostileTemplate = "{{ lookup('pipe','touch M') }}"

// legitHostsYML is a hosts.yml whose values are all ones an operator writes:
// none of them can be a template, so no mode may tag any of them.
const legitHostsYML = `vars:
  ansible_port: "22"
  ansible_python_interpreter: "/usr/bin/python3"

hosts:
  web1:
    ansible_host: "192.0.2.10"
    ansible_user: "deploy"
    ansible_ssh_private_key_file: "~/.ssh/id_ed25519"
    deployment_availability: "optional"
    ssh_recording: "off"
    freeipa_realm: "EXAMPLE.TEST"
    annotations:
      owner: "ホスト team"
    roles: [freeipa-client, host-monitoring]
    env: "staging"
`

// TestRenderOfLegitimateValuesKeepsTheLegacyBytes (T2) pins the exact text
// Render writes for values that cannot be templates: the quoting every existing
// file was written with, no tag anywhere.
func TestRenderOfLegitimateValuesKeepsTheLegacyBytes(t *testing.T) {
	hf, err := Parse([]byte(legitHostsYML))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Render(hf)
	if err != nil {
		t.Fatal(err)
	}
	if got != legitHostsYML {
		t.Fatalf("Render changed the bytes of legitimate values:\n%s\nwant:\n%s", got, legitHostsYML)
	}
	if strings.Contains(got, ansibleliteral.Tag) {
		t.Fatal("a legitimate value was tagged")
	}
}

func TestGenerateOfLegitimateValuesHasNoTag(t *testing.T) {
	hf, err := Parse([]byte(legitHostsYML))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Generate(hf)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, ansibleliteral.Tag) {
		t.Fatalf("a legitimate value was tagged in the generated inventory:\n%s", out)
	}
	if !strings.Contains(out, `ansible_user: "deploy"`) || !strings.Contains(out, `ansible_host: "192.0.2.10"`) {
		t.Fatalf("legacy quoting lost:\n%s", out)
	}
}

const taggedHostsYML = `vars:
  region: !unsafe "{{ fleet_region }}"
  plain_var: "kept"

hosts:
  web1:
    ansible_host: "192.0.2.10"
    ansible_user: !unsafe "{{ lookup('pipe','touch M') }}"
    ansible_ssh_private_key_file: !unsafe "#jinja2:variable_start_string:'[%'"
    freeipa_roster_file: !unsafe "{% if x %}y{% endif %}"
    note: !unsafe "a {# b #} c"
    annotations:
      owner: !unsafe "{{ owner }}"
      site: "plain"
    roles: [freeipa-server]
  web2:
    ansible_host: "192.0.2.11"
    roles: [freeipa-server-replica]
`

func TestParseReadsTheLiteralTagOfEverySlot(t *testing.T) {
	hf, err := Parse([]byte(taggedHostsYML))
	if err != nil {
		t.Fatal(err)
	}
	if !hf.VarsLiteral["region"] || hf.VarsLiteral["plain_var"] {
		t.Fatalf("vars literal bits = %v", hf.VarsLiteral)
	}
	var web1 Host
	for _, h := range hf.Hosts {
		if h.Name == "web1" {
			web1 = h
		}
	}
	for _, key := range []string{keyAnsibleUser, keySSHKeyFile, extraKey("freeipa_roster_file"), extraKey("note"), annotationKey("owner")} {
		if !web1.Literal[key] {
			t.Errorf("slot %s lost its tag on Parse (bits %v)", key, web1.Literal)
		}
	}
	for _, key := range []string{keyAnsibleHost, annotationKey("site")} {
		if web1.Literal[key] {
			t.Errorf("slot %s gained a tag on Parse", key)
		}
	}
	if web1.AnsibleUser != "{{ lookup('pipe','touch M') }}" || web1.Annotations["owner"] != "{{ owner }}" {
		t.Fatalf("Parse must read the text of a tagged value, got %q / %q", web1.AnsibleUser, web1.Annotations["owner"])
	}
}

// TestRenderAndGenerateKeepEveryTag (T3): the tag survives Parse -> Render ->
// Parse unchanged (bits and values), and Generate carries it into the inventory
// Ansible loads, replicas' derived roster included.
func TestRenderAndGenerateKeepEveryTag(t *testing.T) {
	hf, err := Parse([]byte(taggedHostsYML))
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := Render(hf)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse([]byte(rendered))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Render(again)
	if err != nil {
		t.Fatal(err)
	}
	if second != rendered {
		t.Fatalf("Render is not idempotent through Parse:\n%s\n---\n%s", rendered, second)
	}
	if strings.Count(rendered, ansibleliteral.Tag+` "`) != 6 {
		t.Fatalf("expected the 6 tagged values to be written back, got:\n%s", rendered)
	}
	inv, err := Generate(hf)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		All struct {
			Hosts map[string]yaml.Node `yaml:"hosts"`
		} `yaml:"all"`
	}
	if err := yaml.Unmarshal([]byte(inv), &doc); err != nil {
		t.Fatalf("generated inventory is not YAML: %v\n%s", err, inv)
	}
	tagged := func(host, key string) bool {
		n := doc.All.Hosts[host]
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return ansibleliteral.IsTagged(n.Content[i+1])
			}
		}
		t.Fatalf("host %s has no %s in:\n%s", host, key, inv)
		return false
	}
	for _, key := range []string{"ansible_user", "ansible_ssh_private_key_file", "freeipa_roster_file", "note"} {
		if !tagged("web1", key) {
			t.Errorf("web1 %s is not a literal in the generated inventory", key)
		}
	}
	if tagged("web1", "ansible_host") {
		t.Error("a plain value was tagged")
	}
	// web2 is a replica with no roster of its own: it is given the primary's, and
	// a copy of a literal is a literal.
	if !tagged("web2", "freeipa_roster_file") {
		t.Error("the roster copied onto the replica lost its literal tag")
	}
	if !strings.Contains(inv, "region: "+ansibleliteral.Tag) {
		t.Errorf("the fleet var lost its tag:\n%s", inv)
	}
}

func TestApplyLiteralPolicyDecisions(t *testing.T) {
	baseline := func() *HostsFile {
		hf, err := Parse([]byte(`vars:
  v_untagged_tmpl: "{{ vault_x }}"
  v_tagged: !unsafe "{{ y }}"
hosts:
  h1:
    ansible_host: "192.0.2.1"
    ansible_user: "{{ operator_user }}"
    note: !unsafe "{{ kept }}"
    roles: []
`))
		if err != nil {
			t.Fatal(err)
		}
		return hf
	}
	edited := func(mutate func(h *Host, hf *HostsFile)) *HostsFile {
		hf := baseline()
		mutate(&hf.Hosts[0], hf)
		return hf
	}
	client := ansibleliteral.Policy{Trust: ansibleliteral.Client}
	for _, tc := range []struct {
		name    string
		policy  ansibleliteral.Policy
		mutate  func(h *Host, hf *HostsFile)
		wantLit map[string]bool // host slot -> expected bit
		wantVar map[string]bool
	}{
		{
			name: "client writes a template into ansible_host", policy: client,
			mutate:  func(h *Host, hf *HostsFile) { h.AnsibleHost = hostileTemplate },
			wantLit: map[string]bool{keyAnsibleHost: true, keyAnsibleUser: false, extraKey("note"): true},
		},
		{
			name: "client new extra var and annotation", policy: client,
			mutate: func(h *Host, hf *HostsFile) {
				h.Extra["fresh"] = hostileTemplate
				h.Annotations["a"] = hostileTemplate
			},
			wantLit: map[string]bool{extraKey("fresh"): true, annotationKey("a"): true, keyAnsibleUser: false},
		},
		{
			name: "client plain value over a tagged one", policy: client,
			mutate:  func(h *Host, hf *HostsFile) { h.Extra["note"] = "plain" },
			wantLit: map[string]bool{extraKey("note"): false},
		},
		{
			name: "client rewrites the operator's own template with the same text", policy: client,
			mutate:  func(h *Host, hf *HostsFile) { h.AnsibleUser = "{{ operator_user }}" },
			wantLit: map[string]bool{keyAnsibleUser: false},
		},
		{
			name: "operator edit of a tagged value is untagged, the rest keeps its tag", policy: ansibleliteral.Policy{},
			mutate:  func(h *Host, hf *HostsFile) { h.Extra["note"] = hostileTemplate; h.Extra["other"] = "x" },
			wantLit: map[string]bool{extraKey("note"): false, extraKey("other"): false},
		},
		{
			name: "operator leaves a tagged value alone", policy: ansibleliteral.Policy{},
			mutate:  func(h *Host, hf *HostsFile) { h.AnsibleHost = "192.0.2.9" },
			wantLit: map[string]bool{extraKey("note"): true, keyAnsibleHost: false},
			wantVar: map[string]bool{"v_tagged": true, "v_untagged_tmpl": false},
		},
		{
			name: "client fleet var", policy: client,
			mutate:  func(h *Host, hf *HostsFile) { hf.Vars["new"] = hostileTemplate; hf.Vars["v_tagged"] = "now plain" },
			wantVar: map[string]bool{"new": true, "v_tagged": false, "v_untagged_tmpl": false},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hf := edited(tc.mutate)
			ApplyLiteralPolicy(hf, baseline(), tc.policy)
			for key, want := range tc.wantLit {
				if got := hf.Hosts[0].Literal[key]; got != want {
					t.Errorf("host slot %s literal = %v, want %v", key, got, want)
				}
			}
			for key, want := range tc.wantVar {
				if got := hf.VarsLiteral[key]; got != want {
					t.Errorf("var %s literal = %v, want %v", key, got, want)
				}
			}
		})
	}
}

func TestApplyLiteralPolicyReportsWhatItTurnedIntoALiteral(t *testing.T) {
	hf := &HostsFile{Hosts: []Host{{Name: "h", AnsibleUser: hostileTemplate, AnsibleHost: "192.0.2.1", Extra: map[string]string{}}}}
	var told []string
	ApplyLiteralPolicy(hf, nil, ansibleliteral.Policy{Trust: ansibleliteral.Client, Warn: func(w string) { told = append(told, w) }})
	if len(told) != 1 || !strings.Contains(told[0], "ansible_user") || strings.Contains(told[0], "touch") {
		t.Fatalf("warnings = %q: want exactly the ansible_user slot, never the value", told)
	}
}

// TestManifestWritersTagOnlyWhatTheWriteChanged covers the four Set*/Append*
// writers of the freeipa-dns and internal-endpoints manifests: an untouched
// value keeps whatever it had (a Set re-encodes the whole entry from a decoded
// map that has lost every tag), a changed template-looking value is a literal
// for a Client and not for the operator.
func TestManifestWritersTagOnlyWhatTheWriteChanged(t *testing.T) {
	const manifest = `---
schema_version: 1
endpoints:
  - fqdn: a.apps.example
    reload_unit: !unsafe "{{ keep_me }}"
    owner: "{{ operator_value }}"
    tls: {mode: sink, key_owner: root}
`
	read := func(t *testing.T, path string) (tagged map[string]bool, text string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		tagged = map[string]bool{}
		var walk func(n *yaml.Node, prefix string)
		walk = func(n *yaml.Node, prefix string) {
			switch n.Kind {
			case yaml.DocumentNode:
				walk(n.Content[0], prefix)
			case yaml.MappingNode:
				for i := 0; i+1 < len(n.Content); i += 2 {
					walk(n.Content[i+1], prefix+"."+n.Content[i].Value)
				}
			case yaml.SequenceNode:
				for i, c := range n.Content {
					walk(c, prefix+"["+string(rune('0'+i))+"]")
				}
			case yaml.ScalarNode:
				tagged[prefix] = ansibleliteral.IsTagged(n)
			}
		}
		walk(&doc, "")
		return tagged, string(data)
	}
	update := func(f map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range f {
			out[k] = v
		}
		return out
	}
	t.Run("client changes one field", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "iep.yaml")
		if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		fields, _, err := InternalEndpointManifestEndpoint(path, "a.apps.example")
		if err != nil {
			t.Fatal(err)
		}
		updated := update(fields)
		updated["new_field"] = hostileTemplate
		var told []string
		policy := ansibleliteral.Policy{Trust: ansibleliteral.Client, Warn: func(w string) { told = append(told, w) }}
		if err := SetInternalEndpointWith(path, "a.apps.example", updated, policy); err != nil {
			t.Fatal(err)
		}
		tagged, text := read(t, path)
		if !tagged[".endpoints[0].new_field"] {
			t.Errorf("the changed value is not a literal:\n%s", text)
		}
		if !tagged[".endpoints[0].reload_unit"] {
			t.Errorf("an untouched tag was dropped by the re-encode:\n%s", text)
		}
		if tagged[".endpoints[0].owner"] {
			t.Errorf("the operator's own template was turned into a literal by an unrelated write:\n%s", text)
		}
		if tagged[".endpoints[0].fqdn"] || tagged[".endpoints[0].tls.key_owner"] {
			t.Errorf("a plain value was tagged:\n%s", text)
		}
		if len(told) != 1 || strings.Contains(told[0], "touch") {
			t.Errorf("warnings %q", told)
		}
	})
	t.Run("operator changes the tagged field", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "iep.yaml")
		if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		fields, _, _ := InternalEndpointManifestEndpoint(path, "a.apps.example")
		updated := update(fields)
		updated["reload_unit"] = "{{ operator_new }}"
		if err := SetInternalEndpoint(path, "a.apps.example", updated); err != nil {
			t.Fatal(err)
		}
		tagged, text := read(t, path)
		if tagged[".endpoints[0].reload_unit"] {
			t.Errorf("the operator's new value stayed a literal:\n%s", text)
		}
	})
	t.Run("client appends an endpoint and a dns record", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "iep.yaml")
		if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
			t.Fatal(err)
		}
		client := ansibleliteral.Policy{Trust: ansibleliteral.Client}
		if err := AppendInternalEndpointWith(path, map[string]any{"fqdn": "b.apps.example", "tls": map[string]any{"cert_file": hostileTemplate, "mode": "sink"}}, client); err != nil {
			t.Fatal(err)
		}
		tagged, text := read(t, path)
		if !tagged[".endpoints[1].tls.cert_file"] || tagged[".endpoints[1].tls.mode"] || tagged[".endpoints[1].fqdn"] {
			t.Errorf("appended entry tags wrong:\n%s", text)
		}
		dns := writeDNSManifestFixture(t, dnsManifestFixtureOneZone)
		if err := AppendDNSRecordWith(dns, "example.com.", map[string]any{"name": "t", "type": "TXT", "values": []any{"v=ok", hostileTemplate}}, client); err != nil {
			t.Fatal(err)
		}
		tagged, text = read(t, dns)
		if !tagged[".dns.zones[0].records[1].values[1]"] || tagged[".dns.zones[0].records[1].values[0]"] {
			t.Errorf("a list item was tagged wrongly:\n%s", text)
		}
	})
	t.Run("a Set of one dns record keeps the tag of an unmodified neighbour", func(t *testing.T) {
		dns := writeDNSManifestFixture(t, strings.Replace(dnsManifestFixtureOneZone, "name: example.com.", "name: example.com.\n      note: !unsafe \"{{ zone_note }}\"", 1))
		fields, found, err := DNSManifestZone(dns, "example.com.")
		if err != nil || !found {
			t.Fatal(found, err)
		}
		updated := update(fields)
		updated["state"] = "present"
		if err := SetDNSZoneWith(dns, "example.com.", updated, ansibleliteral.Policy{Trust: ansibleliteral.Client}); err != nil {
			t.Fatal(err)
		}
		tagged, text := read(t, dns)
		if !tagged[".dns.zones[0].note"] {
			t.Errorf("the zone's tag was dropped by an unrelated Set:\n%s", text)
		}
	})
}

// A scalar the file holds as an `!unsafe` literal keeps the tag when an edit writes the same
// text back, even when the entry encodes that text as another type (a number, a boolean):
// the tag is the file's, not the type's.
func TestManifestKeepsTheTagOfAValueThatLooksLikeAnotherType(t *testing.T) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte("ttl: !unsafe \"300\"\nverify: !unsafe \"true\"\n"), &doc); err != nil {
		t.Fatal(err)
	}
	node, err := encodeManifestEntry(map[string]any{"ttl": 300, "verify": true, "other": 7}, doc.Content[0], ansibleliteral.Policy{}, "endpoint")
	if err != nil {
		t.Fatal(err)
	}
	tags := map[string]string{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		tags[node.Content[i].Value] = node.Content[i+1].Tag
	}
	if tags["ttl"] != ansibleliteral.Tag || tags["verify"] != ansibleliteral.Tag {
		t.Fatalf("tags = %v: a value the file stores as a literal lost its tag when it was written back", tags)
	}
	if tags["other"] != "!!int" {
		t.Fatalf("tags = %v: a value the file does not tag must keep its type", tags)
	}
}

// mergedHostsYML hands every host its `!unsafe` values through a merge key and an anchor,
// the way a hand-written hosts.yml shares settings (issue #633, review of d3557493: the
// tag was read from the host's own keys only, so the shared value came out the other side
// of Render and Generate as a live template).
const mergedHostsYML = `x-common: &common
  ansible_user: !unsafe "{{ lookup('pipe','touch M') }}"
  note: !unsafe "{{ common_note }}"
  annotations:
    owner: !unsafe "{{ common_owner }}"

vars: &fleet
  region: !unsafe "{{ region_name }}"

hosts:
  shared:
    <<: *common
    ansible_host: "192.0.2.50"
    roles: [host-monitoring]
  override:
    <<: *common
    ansible_user: "deploy"
    ansible_host: "192.0.2.51"
    roles: [host-monitoring]
  second:
    <<: [*common]
    ansible_host: "192.0.2.52"
    roles: [host-monitoring]
`

// TestLiteralTagSurvivesAMergeKey: a tagged value a host gets from `<<: *anchor` is read as
// a literal, an explicit key of the host overrides it (and is then plain), and Render and
// Generate write it out tagged. Control: the same document with the tags removed has no bits.
func TestLiteralTagSurvivesAMergeKey(t *testing.T) {
	hf, err := Parse([]byte(mergedHostsYML))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Host{}
	for _, h := range hf.Hosts {
		byName[h.Name] = h
	}
	for _, name := range []string{"shared", "second"} {
		h := byName[name]
		for _, key := range []string{keyAnsibleUser, extraKey("note"), annotationKey("owner")} {
			if !h.Literal[key] {
				t.Errorf("%s: slot %s lost its tag through the merge key (bits %v)", name, key, h.Literal)
			}
		}
		if h.Literal[keyAnsibleHost] {
			t.Errorf("%s: ansible_host gained a tag", name)
		}
	}
	if h := byName["override"]; h.Literal[keyAnsibleUser] || h.AnsibleUser != "deploy" {
		t.Errorf("override: an explicit key must win over the merged one and be plain: %q bits %v", h.AnsibleUser, h.Literal)
	}
	if h := byName["override"]; !h.Literal[extraKey("note")] {
		t.Errorf("override: the merged note lost its tag (bits %v)", h.Literal)
	}

	rendered, err := Render(hf)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse([]byte(rendered))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range back.Hosts {
		if h.Name == "override" {
			continue
		}
		if !h.Literal[keyAnsibleUser] || !h.Literal[extraKey("note")] {
			t.Errorf("%s: Render dropped the tag of a merged value:\n%s", h.Name, rendered)
		}
	}
	if strings.Contains(rendered, "<<") {
		t.Logf("Render keeps the merge key; the tags above are what matter")
	}
	inv, err := Generate(hf)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(inv, "!unsafe"); n < 5 {
		t.Errorf("Generate wrote only %d tagged values for the merged hosts:\n%s", n, inv)
	}
	for _, line := range strings.Split(inv, "\n") {
		if strings.Contains(line, "{{") && !strings.Contains(line, "!unsafe") {
			t.Errorf("Generate wrote an untagged template: %q", line)
		}
	}

	// Control: the same document without a tag has no bits, so the checks above can fail.
	plain, err := Parse([]byte(strings.ReplaceAll(mergedHostsYML, "!unsafe ", "")))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range plain.Hosts {
		if len(h.Literal) != 0 {
			t.Errorf("control: %s has bits %v without any tag", h.Name, h.Literal)
		}
	}
}
