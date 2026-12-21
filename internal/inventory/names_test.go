package inventory

import (
	"encoding/json"
	"errors"
	"math/rand"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansibleliteral"
	"go.yaml.in/yaml/v3"
)

// hostileNames is the corpus shared with internal/ansibleliteral: every text that
// could end a YAML key or a list item, start a comment or a template, or escape a
// directory.
func hostileNames(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile("../ansibleliteral/testdata/hostile-names.json")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	if err := json.Unmarshal(data, &names); err != nil {
		t.Fatal(err)
	}
	if len(names) < 50 {
		t.Fatalf("the hostile-name corpus has only %d entries", len(names))
	}
	return names
}

// nameSlots is every place a name is written as a YAML key or a list item by
// Render and Generate: each builds a HostsFile with the hostile text in that slot
// and nothing else wrong, so a refusal is the slot's own.
var nameSlots = []struct {
	slot  string
	build func(name string) *HostsFile
}{
	{"host name", func(n string) *HostsFile {
		return &HostsFile{Hosts: []Host{{Name: n, AnsibleHost: "192.0.2.1", Roles: []string{"dns"}}}}
	}},
	{"second host name", func(n string) *HostsFile {
		return &HostsFile{Hosts: []Host{{Name: "ok1", AnsibleHost: "192.0.2.1"}, {Name: n, AnsibleHost: "192.0.2.2"}}}
	}},
	{"fleet var key", func(n string) *HostsFile {
		return &HostsFile{Vars: map[string]string{n: "v"}, Hosts: []Host{{Name: "ok1", AnsibleHost: "192.0.2.1"}}}
	}},
	{"extra var key", func(n string) *HostsFile {
		return &HostsFile{Hosts: []Host{{Name: "ok1", AnsibleHost: "192.0.2.1", Extra: map[string]string{n: "v"}}}}
	}},
	{"annotation key", func(n string) *HostsFile {
		return &HostsFile{Hosts: []Host{{Name: "ok1", AnsibleHost: "192.0.2.1", Annotations: map[string]string{n: "v"}}}}
	}},
	{"role name", func(n string) *HostsFile {
		return &HostsFile{Hosts: []Host{{Name: "ok1", AnsibleHost: "192.0.2.1", Roles: []string{n}}}}
	}},
}

// unwritable is what the writer layer refuses: the text no encoding can write into a
// key, a list item or a comment (ansibleliteral.CheckStructure).
func unwritable(name string) bool {
	return ansibleliteral.CheckStructure(ansibleliteral.KindHostName, name) != nil
}

// TestRenderAndGenerateRefuseAnUnwritableName (F1, writer layer): a name no encoding can
// write (a line break, a control character, a template, an empty or over-long name) is
// refused by Render and Generate in every slot, writes nothing, names the slot kind and
// does not repeat the text. Every other name of the hostile corpus is written, quoted
// where it is not a plain scalar (TestRenderThenParseKeepsTheStructure).
func TestRenderAndGenerateRefuseAnUnwritableName(t *testing.T) {
	refusedSome := false
	for _, slot := range nameSlots {
		for _, name := range hostileNames(t) {
			if !unwritable(name) {
				continue
			}
			refusedSome = true
			hf := slot.build(name)
			for what, write := range map[string]func(*HostsFile) (string, error){"Render": Render, "Generate": Generate} {
				out, err := write(hf)
				if err == nil || out != "" {
					t.Errorf("%s: %s of %q wrote %q, err=%v", slot.slot, what, name, out, err)
					continue
				}
				if !errors.Is(err, ErrUnsafeName) {
					t.Errorf("%s: %s of %q: %v is not ErrUnsafeName", slot.slot, what, name, err)
				}
				if len(name) >= 4 && strings.Contains(err.Error(), name) {
					t.Errorf("%s: the refusal of %q repeats it: %v", slot.slot, name, err)
				}
			}
		}
	}
	if !refusedSome {
		t.Fatal("the corpus has no unwritable name")
	}
}

// legacyHostNames are names base wrote and Ansible loads: they must still be written
// (quoted where they are not plain scalars), generated, and read back as given.
var legacyHostNames = []string{"fe80::1", "web@1", "web 1", "資料庫1", "host-1_a.example.com", "10.0.0.1", "1web"}

func TestRenderAndGenerateWriteALegacyHostName(t *testing.T) {
	for _, name := range legacyHostNames {
		hf := &HostsFile{Hosts: []Host{{Name: name, AnsibleHost: "192.0.2.1", Roles: []string{"dns"}, Extra: map[string]string{"k": "v"}}}}
		rendered, err := Render(hf)
		if err != nil {
			t.Fatalf("Render refused the legacy name %q: %v", name, err)
		}
		back, err := Parse([]byte(rendered))
		if err != nil || len(back.Hosts) != 1 || back.Hosts[0].Name != name || back.Hosts[0].Extra["k"] != "v" {
			t.Fatalf("%q: Render then Parse = %+v, %v\n%s", name, back, err, rendered)
		}
		generated, err := Generate(hf)
		if err != nil {
			t.Fatalf("Generate refused the legacy name %q: %v", name, err)
		}
		var doc struct {
			All struct {
				Hosts    map[string]map[string]any `yaml:"hosts"`
				Children map[string]struct {
					Hosts map[string]any `yaml:"hosts"`
				} `yaml:"children"`
			} `yaml:"all"`
		}
		if err := yaml.Unmarshal([]byte(generated), &doc); err != nil {
			t.Fatalf("%q: Generate wrote YAML that does not parse: %v\n%s", name, err, generated)
		}
		if _, ok := doc.All.Hosts[name]; !ok || len(doc.All.Hosts) != 1 {
			t.Errorf("%q: all.hosts = %v", name, doc.All.Hosts)
		}
		if _, ok := doc.All.Children["dns"].Hosts[name]; !ok {
			t.Errorf("%q: not a member of dns: %v", name, doc.All.Children["dns"])
		}
	}
	// The plain names are byte for byte what they always were.
	rendered, _ := Render(&HostsFile{Hosts: []Host{{Name: "web-1.example.com", AnsibleHost: "192.0.2.1"}}})
	if !strings.Contains(rendered, "\n  web-1.example.com:\n") {
		t.Errorf("a plain name is not written bare:\n%s", rendered)
	}
}

// A name Ansible does not read as the host name pilot has (a glob, a range, host:port) is a
// lint error, so Generate refuses it with the fix hint and Render keeps the draft; a name
// that is merely not plain is a warning that does not block anything.
func TestLintAndTheWritersAgreeAboutHostNames(t *testing.T) {
	cases := []struct {
		name  string
		level string
	}{
		{"web1", ""}, {"web-1.example.com", ""}, {"fe80::1", "warning"}, {"web@1", "warning"}, {"web 1", "warning"}, {"資料庫1", "warning"},
		{"*.example.com", "error"}, {"web?", "error"}, {"web[1:3]", "error"}, {"web[1]", "error"}, {"host:22", "error"},
	}
	for _, tc := range cases {
		hf := &HostsFile{Hosts: []Host{{Name: tc.name, AnsibleHost: "192.0.2.1", Roles: []string{"dns"}}}}
		var got string
		for _, issue := range Lint(hf) {
			if issue.Severity != "" && strings.Contains(issue.Message, "host name") {
				got = issue.Severity
				if !strings.Contains(issue.Message, "rename") && !strings.Contains(issue.Message, "prefer a plain name") {
					t.Errorf("%q: the lint message has no fix hint: %s", tc.name, issue.Message)
				}
			}
		}
		if got != tc.level {
			t.Errorf("Lint(%q) host-name severity = %q, want %q", tc.name, got, tc.level)
		}
		if _, err := Render(hf); err != nil {
			t.Errorf("Render(%q) refused a draft: %v", tc.name, err)
		}
		_, err := Generate(hf)
		if (err != nil) != (tc.level == "error") {
			t.Errorf("Generate(%q): err=%v, want a refusal exactly when lint says error", tc.name, err)
		}
	}
}

// A legitimate name is written exactly as it always was, in every slot.
func TestRenderAndGenerateWriteALegitimateNameUnchanged(t *testing.T) {
	hf := &HostsFile{
		Vars: map[string]string{"ansible_port": "22"},
		Hosts: []Host{{
			Name: "web-1.example.com", AnsibleHost: "192.0.2.10", Roles: []string{"dns", "freeipa-client"},
			Extra:       map[string]string{"ansible_python_interpreter": "/usr/bin/python3", "freeipa_realm": "EXAMPLE.TEST", "a-b.c": "x"},
			Annotations: map[string]string{"owner": "team"},
		}},
	}
	rendered, err := Render(hf)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"  web-1.example.com:\n", "    ansible_python_interpreter: \"/usr/bin/python3\"\n", "    a-b.c: \"x\"\n", "    roles: [dns, freeipa-client]\n", "      owner: \"team\"\n"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("Render lost %q:\n%s", want, rendered)
		}
	}
	back, err := Parse([]byte(rendered))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Hosts[0].Extra, hf.Hosts[0].Extra) || back.Hosts[0].Name != hf.Hosts[0].Name {
		t.Fatalf("Render then Parse changed the host: %+v", back.Hosts[0])
	}
}

// The reserved keys Parse reads into a typed field are refused as extra keys:
// writing one would be a second, competing definition of the same key.
func TestRenderRefusesAnExtraKeyThatIsATypedField(t *testing.T) {
	for _, key := range []string{"ansible_host", "ansible_user", "ansible_ssh_private_key_file", "env", "deployment_availability", "ssh_recording", "roles", "annotations"} {
		hf := &HostsFile{Hosts: []Host{{Name: "ok1", AnsibleHost: "192.0.2.1", Extra: map[string]string{key: "v"}}}}
		if _, err := Render(hf); !errors.Is(err, ErrUnsafeName) {
			t.Errorf("Render accepted the extra key %q: %v", key, err)
		}
	}
}

// TestRenderThenParseKeepsTheStructure is the property the writer exists for: for
// ANY names the writer accepts, what a YAML loader reads back is exactly what was
// written (the same keys in the same places, nothing more), and for any it refuses
// nothing is written. The names are the hostile corpus plus random strings over the
// characters that matter to YAML. The structure is read with a generic decoder so a
// key position that became structure shows up as an extra or a missing key.
func TestRenderThenParseKeepsTheStructure(t *testing.T) {
	rng := rand.New(rand.NewSource(633))
	alphabet := []rune("ab_-. :#\"'{}[],|>*&!%@`\\/\n\t?-<=~0é")
	random := func() string {
		n := 1 + rng.Intn(14)
		out := make([]rune, n)
		for i := range out {
			out[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(out)
	}
	candidates := hostileNames(t)
	for i := 0; i < 3000; i++ {
		candidates = append(candidates, random())
	}
	keys := func(m map[string]any) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	accepted, refused := 0, 0
	for _, name := range candidates {
		hf := &HostsFile{
			Vars: map[string]string{name: "fleet"},
			Hosts: []Host{{
				Name: name, AnsibleHost: "192.0.2.1", Roles: []string{"dns"},
				Extra: map[string]string{name: "extra"}, Annotations: map[string]string{name: "ann"},
			}},
		}
		rendered, err := Render(hf)
		if err != nil {
			refused++
			if rendered != "" || !unwritable(name) && !reservedExtraKeys[name] {
				t.Fatalf("%q: Render refused a writable name (%v) or wrote text", name, err)
			}
			continue
		}
		accepted++
		if unwritable(name) {
			t.Fatalf("%q: Render wrote a name CheckStructure refuses", name)
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil {
			t.Fatalf("%q: Render wrote YAML that does not parse: %v\n%s", name, err, rendered)
		}
		vars, _ := doc["vars"].(map[string]any)
		hosts, _ := doc["hosts"].(map[string]any)
		if !reflect.DeepEqual(keys(doc), []string{"hosts", "vars"}) || !reflect.DeepEqual(keys(vars), []string{name}) || vars[name] != "fleet" || !reflect.DeepEqual(keys(hosts), []string{name}) {
			t.Fatalf("%q: Render changed the top-level structure:\n%s", name, rendered)
		}
		host, _ := hosts[name].(map[string]any)
		ann, _ := host["annotations"].(map[string]any)
		wantKeys := []string{"annotations", "ansible_host", name, "roles"}
		sort.Strings(wantKeys)
		if !reflect.DeepEqual(keys(host), wantKeys) {
			t.Fatalf("%q: Render changed the host's keys %v:\n%s", name, keys(host), rendered)
		}
		if !reflect.DeepEqual(keys(ann), []string{name}) || ann[name] != "ann" || host[name] != "extra" {
			t.Fatalf("%q: Render changed the host's values:\n%s", name, rendered)
		}
		if roles, _ := host["roles"].([]any); len(roles) != 1 || roles[0] != "dns" {
			t.Fatalf("%q: Render changed the roles: %v\n%s", name, host["roles"], rendered)
		}
		// Parse reads the same file back when the name is also a valid annotation key; the
		// annotation contract is Parse's own (annotations.go), not the writer's.
		if back, perr := Parse([]byte(rendered)); perr == nil {
			if len(back.Hosts) != 1 || back.Hosts[0].Name != name || back.Vars[name] != "fleet" || back.Hosts[0].Extra[name] != "extra" || !reflect.DeepEqual(back.Hosts[0].Roles, []string{"dns"}) {
				t.Fatalf("%q: Render then Parse changed the structure:\n%s\n%+v", name, rendered, back)
			}
		}
	}
	if accepted < 100 || refused == 0 {
		t.Fatalf("the property test needs both outcomes: accepted=%d refused=%d", accepted, refused)
	}
}

// Generate writes a host's name twice (under all.hosts and in each group it is a
// member of) and an extra key once; the written file has exactly the hosts that
// were given.
func TestGenerateKeepsTheStructureOfALegitimateFile(t *testing.T) {
	hf := &HostsFile{Hosts: []Host{
		{Name: "web1", AnsibleHost: "192.0.2.1", Roles: []string{"dns"}, Extra: map[string]string{"k": "v"}},
		{Name: "web2.example.com", AnsibleHost: "192.0.2.2", Roles: []string{"dns", "ntp"}},
	}}
	out, err := Generate(hf)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		All struct {
			Hosts    map[string]map[string]any `yaml:"hosts"`
			Children map[string]struct {
				Hosts map[string]any `yaml:"hosts"`
			} `yaml:"children"`
		} `yaml:"all"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for h := range doc.All.Hosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	if !reflect.DeepEqual(hosts, []string{"web1", "web2.example.com"}) {
		t.Fatalf("hosts = %v", hosts)
	}
	if doc.All.Hosts["web1"]["k"] != "v" {
		t.Fatalf("extra var lost: %v", doc.All.Hosts["web1"])
	}
	if _, ok := doc.All.Children["dns"].Hosts["web2.example.com"]; !ok {
		t.Fatalf("group membership lost:\n%s", out)
	}
	_ = ansibleliteral.Tag
}

func TestHostVarsFileNameAndSkeletonRefuseAnUnwritableName(t *testing.T) {
	if f, err := HostVarsFileName("web1"); err != nil || f != "web1.yml" {
		t.Fatalf("HostVarsFileName(web1) = %q, %v", f, err)
	}
	// A legacy name is one file name: it is written, not refused (a decommission has to
	// be able to find and remove its host_vars file).
	for _, name := range legacyHostNames {
		if f, err := HostVarsFileName(name); err != nil || f != name+".yml" {
			t.Errorf("HostVarsFileName(%q) = %q, %v", name, f, err)
		}
		if rendered, ok := GenerateHostVarsSkeleton(Host{Name: name, Roles: []string{"prometheus"}}); !ok || !strings.Contains(rendered, "prometheus_site_label") {
			t.Errorf("GenerateHostVarsSkeleton refused the legacy name %q", name)
		}
	}
	// What is not one file name, or would end the comment line the name is written in.
	for _, name := range append(hostileNames(t), ".", "..", "a/b", `a\b`, "../x", "/etc", "a\u2028b", "a\u0085b") {
		bad := unwritable(name) || name == "." || name == ".." || strings.ContainsAny(name, `/\`)
		f, err := HostVarsFileName(name)
		rendered, ok := GenerateHostVarsSkeleton(Host{Name: name, Roles: []string{"prometheus"}})
		if bad && (err == nil || ok || rendered != "") {
			t.Errorf("HostVarsFileName(%q) = %q, %v; skeleton ok=%v: want a refusal", name, f, err, ok)
		}
		if !bad && (err != nil || !ok) {
			t.Errorf("HostVarsFileName(%q) refused a name that is one file name: %v", name, err)
		}
		if err == nil && strings.ContainsAny(f, "/\n\r") {
			t.Errorf("HostVarsFileName(%q) = %q is not one file name", name, f)
		}
	}
}
