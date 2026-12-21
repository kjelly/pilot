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

// TestRenderAndGenerateRefuseANameThatIsNotAPlainKey (F1, writer layer): whatever
// the caller validated or forgot to, Render and Generate write nothing for a name
// that could end its key. The refusal is the sentinel, names the slot kind and
// does not repeat the text.
func TestRenderAndGenerateRefuseANameThatIsNotAPlainKey(t *testing.T) {
	for _, slot := range nameSlots {
		for _, name := range hostileNames(t) {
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
// ANY names the writer accepts, what Parse reads back is exactly what was written,
// and for any it refuses nothing is written. The names are the hostile corpus plus
// random strings over the characters that matter to YAML.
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
			if rendered != "" {
				t.Fatalf("%q: Render refused but wrote text", name)
			}
			continue
		}
		accepted++
		back, perr := Parse([]byte(rendered))
		if perr != nil {
			t.Fatalf("%q: Render wrote a file Parse cannot read: %v\n%s", name, perr, rendered)
		}
		if len(back.Hosts) != 1 || back.Hosts[0].Name != name || back.Vars[name] != "fleet" ||
			back.Hosts[0].Extra[name] != "extra" || back.Hosts[0].Annotations[name] != "ann" || len(back.Hosts[0].Extra) != 1 ||
			len(back.Hosts[0].Annotations) != 1 || len(back.Vars) != 1 || !reflect.DeepEqual(back.Hosts[0].Roles, []string{"dns"}) {
			t.Fatalf("%q: Render then Parse changed the structure:\n%s\n%+v", name, rendered, back)
		}
	}
	if accepted == 0 || refused == 0 {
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

func TestHostVarsFileNameAndSkeletonRefuseAHostileName(t *testing.T) {
	if f, err := HostVarsFileName("web1"); err != nil || f != "web1.yml" {
		t.Fatalf("HostVarsFileName(web1) = %q, %v", f, err)
	}
	for _, name := range hostileNames(t) {
		if f, err := HostVarsFileName(name); err == nil {
			t.Errorf("HostVarsFileName(%q) = %q, want a refusal", name, f)
		}
		if rendered, ok := GenerateHostVarsSkeleton(Host{Name: name, Roles: []string{"prometheus"}}); ok || rendered != "" {
			t.Errorf("GenerateHostVarsSkeleton wrote a skeleton for %q", name)
		}
	}
	if _, ok := GenerateHostVarsSkeleton(Host{Name: "web1", Roles: []string{"prometheus"}}); !ok {
		t.Error("GenerateHostVarsSkeleton refused a legitimate host")
	}
}
