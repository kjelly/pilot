package cmd

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/ansible"
)

// Issue #456, the structure half (class: a masked structure read as absent; the second of the class
// after a masked variable NAME read as unset). ansible-core 2.22 masks a vault value wherever it
// occurs in the printed document, so a vault value that is, or is a part of, a word the document is
// built of (meta, _meta, _, hostvars, vars, host, hosts, children) masks that word, and a reader that
// skips the key it does not find reads the container as empty. The captures are real ansible-core
// 2.22.0 listings (see reconcile_golang_masked_output_test.go for the commands); the oracle of every
// refusal row is the error: it wraps errAnsibleMasked, says what is missing, and says nothing of the
// document, whose masked keys and values are what Ansible hid.

// refusalLeaks is what a refusal of a masked listing must not hold: a word of the capture (a host,
// an address, a variable, a path) or the masked text itself. The cause sentence says the placeholder
// by name and is taken out first.
func refusalLeaks(err error) []string {
	text := strings.ReplaceAll(err.Error(), ansible.MaskedCause, "")
	var leaks []string
	for _, word := range []string{"ipa-1", "192.0.2.10", "ansible_host", "ansible_user", "freeipa_roster_file", ".vault", "structural_word", "inventory_legacy", ansible.MaskPlaceholder} {
		if strings.Contains(text, word) {
			leaks = append(leaks, word)
		}
	}
	return leaks
}

func TestListingStructureOfMaskedOutputIsRefused(t *testing.T) {
	for _, tc := range []struct {
		capture string
		masked  string // what the value masked, for the row's name
		want    string // the element the refusal names
	}{
		{"struct-meta-masked-list.stdout", `value "meta": _meta prints as _<mask>`, "no `_meta` entry"},
		{"struct-underscore-meta-masked-list.stdout", `value "_meta": _meta prints as <mask>`, "no `_meta` entry"},
		{"struct-underscore-masked-list.stdout", `value "_": _meta prints as <mask>meta`, "no `_meta` entry"},
		{"struct-hostvars-masked-list.stdout", `value "hostvars": hostvars prints as <mask>`, "no `hostvars` entry"},
		{"struct-vars-masked-list.stdout", `value "vars": hostvars prints as host<mask>`, "no `hostvars` entry"},
		{"struct-host-masked-list.stdout", `value "host": hostvars prints as <mask>vars`, "no `hostvars` entry"},
		{"struct-hosts-masked-list.stdout", `value "hosts": the hosts of a group print as <mask>`, "other than `hosts` and `children`"},
		{"struct-children-masked-list.stdout", `value "children": the children of all print as <mask>`, "other than `hosts` and `children`"},
	} {
		t.Run(tc.masked, func(t *testing.T) {
			snapshot, err := parseDeployInventorySnapshot(readMaskedFixture(t, tc.capture))
			if err == nil {
				t.Fatalf("a listing whose structure Ansible masked was read: groups %v, host variables of %d hosts", snapshot.Groups, len(snapshot.HostVars))
			}
			if !errors.Is(err, errAnsibleMasked) || !strings.Contains(err.Error(), "2.22") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal that names the masking and says %q", err, tc.want)
			}
			if leaks := refusalLeaks(err); len(leaks) != 0 {
				t.Fatalf("the refusal holds text of the document %q: %v", leaks, err)
			}
		})
	}
}

// What must keep being read: a masked listing whose structure is whole, a masked group name (the
// groups are walked whatever they are called), and a listing with no placeholder at all, whatever it
// lacks, exactly as before (the predicate is for a masked listing only).
func TestListingStructureOfMaskedOutputThatIsWholeIsRead(t *testing.T) {
	t.Run("only group names are masked: all and server", func(t *testing.T) {
		snapshot, err := parseDeployInventorySnapshot(readMaskedFixture(t, "groupname-masked-list.stdout"))
		if err != nil {
			t.Fatalf("a listing with a masked group name was refused: %v", err)
		}
		if got := snapshot.HostVars["ipa-1"]["ansible_host"]; got != "192.0.2.10" {
			t.Fatalf("the host entry was not read: %v", snapshot.HostVars)
		}
		if !snapshot.namesHost("ipa-1") {
			t.Fatalf("the group of ipa-1 was not read: %v", snapshot.Groups)
		}
		if _, _, err := snapshot.hostVarsOf("ipa-1"); err != nil {
			t.Fatalf("a host whose entry is whole was refused: %v", err)
		}
	})
	t.Run("only the group name ungrouped is masked, in the extra-vars listing", func(t *testing.T) {
		snapshot, err := parseDeployInventorySnapshot(readMaskedFixture(t, "extra-vars-groupname-masked-list.stdout"))
		if err != nil {
			t.Fatalf("a listing with a masked group name was refused: %v", err)
		}
		if !snapshot.namesHost("localhost") {
			t.Fatalf("the group of localhost was not read: %v", snapshot.Groups)
		}
	})
	t.Run("the captures whose structure is whole", func(t *testing.T) {
		for _, name := range []string{"run-vars-list.stdout", "varless-host-list.stdout", "name-masked-list.stdout", "host-masked-list.stdout", "host-key-masked-list.stdout", "extra-vars-list.stdout", "extra-vars-name-masked-list.stdout"} {
			if _, err := parseDeployInventorySnapshot(readMaskedFixture(t, name)); err != nil {
				t.Errorf("%s was refused: %v", name, err)
			}
		}
	})
	// The listing with no placeholder: the structure is not asked for. Each of these is what the
	// reader accepted before (a missing _meta or hostvars is an empty map; a group with another key
	// is read for its hosts and children).
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"no _meta", `{"all": {"children": ["web"]}, "web": {"hosts": ["web-1"]}}`},
		{"_meta with no hostvars", `{"_meta": {"profile": "inventory_legacy"}, "web": {"hosts": ["web-1"]}}`},
		{"a group with a key of its own", `{"_meta": {"hostvars": {}}, "web": {"hosts": ["web-1"], "vars": {"a": 1}}}`},
	} {
		t.Run("no placeholder: "+tc.name, func(t *testing.T) {
			snapshot, err := parseDeployInventorySnapshot(tc.raw)
			if err != nil {
				t.Fatalf("a listing with no placeholder was refused: %v", err)
			}
			if !snapshot.namesHost("web-1") {
				t.Fatalf("groups = %v", snapshot.Groups)
			}
		})
	}
}

// listingStructureError on small documents, one defect at a time: each is refused only when the
// document holds the placeholder, and the refusal never carries the document.
func TestListingStructureErrorOneDefectAtATime(t *testing.T) {
	const placeholder = ansible.MaskPlaceholder
	whole := `{"_meta": {"hostvars": {"h": {"v": "` + placeholder + `"}}, "profile": "p"}, "g": {"hosts": ["h"], "children": ["c"]}, "c": {"hosts": ["h"]}}`
	for _, tc := range []struct {
		name string
		raw  string
		want string // empty: accepted
	}{
		{"whole", whole, ""},
		{"hostvars empty", `{"_meta": {"hostvars": {}, "profile": "` + placeholder + `"}}`, ""},
		{"a group name that is masked", `{"_meta": {"hostvars": {}}, "g` + placeholder + `": {"hosts": ["h"]}}`, ""},
		{"no groups", `{"_meta": {"hostvars": {"h": {"v": "` + placeholder + `"}}}}`, ""},
		{"_meta is null", `{"_meta": null, "g": {"hosts": ["h"]}, "n": "` + placeholder + `"}`, "not an object"},
		{"_meta is a list", `{"_meta": [], "g": {"hosts": ["h"]}, "n": "` + placeholder + `"}`, "not an object"},
		{"_meta is a string", `{"_meta": "` + placeholder + `", "g": {"hosts": ["h"]}}`, "not an object"},
		{"hostvars is null", `{"_meta": {"hostvars": null}, "g": {"hosts": ["h"]}, "n": "` + placeholder + `"}`, "`hostvars` entry of the listing is not an object"},
		{"hostvars is a list", `{"_meta": {"hostvars": []}, "g": {"hosts": ["h"]}, "n": "` + placeholder + `"}`, "`hostvars` entry of the listing is not an object"},
		{"a host entry is not an object", `{"_meta": {"hostvars": {"h": "` + placeholder + `"}}, "g": {"hosts": ["h"]}}`, "entry of `hostvars` is not an object"},
		{"a host entry is null", `{"_meta": {"hostvars": {"h": null}}, "g": {"hosts": ["h"]}, "n": "` + placeholder + `"}`, "entry of `hostvars` is not an object"},
		{"a group is a list", `{"_meta": {"hostvars": {}}, "g": ["h"], "n": "` + placeholder + `"}`, "a group of the listing is not an object"},
		{"a group is a string", `{"_meta": {"hostvars": {}}, "g": "` + placeholder + `"}`, "a group of the listing is not an object"},
		{"a group key is masked", `{"_meta": {"hostvars": {}}, "g": {"` + placeholder + `": ["h"]}}`, "other than `hosts` and `children`"},
		{"a group has vars", `{"_meta": {"hostvars": {"h": {"v": "` + placeholder + `"}}}, "g": {"hosts": ["h"], "vars": {}}}`, "other than `hosts` and `children`"},
		{"hosts is null", `{"_meta": {"hostvars": {"h": {"v": "` + placeholder + `"}}}, "g": {"hosts": null}}`, "not a list of names"},
		{"hosts is a string", `{"_meta": {"hostvars": {"h": {"v": "` + placeholder + `"}}}, "g": {"hosts": "h"}}`, "not a list of names"},
		{"children is a list of lists", `{"_meta": {"hostvars": {"h": {"v": "` + placeholder + `"}}}, "g": {"children": [["c"]]}}`, "not a list of names"},
		// The same defects with no placeholder anywhere: the predicate is not asked.
		{"unmasked: no _meta", `{"g": {"hosts": ["h"]}}`, ""},
		{"unmasked: _meta is null", `{"_meta": null}`, ""},
		{"unmasked: a group with vars", `{"_meta": {"hostvars": {}}, "g": {"hosts": ["h"], "vars": {}}}`, ""},
		{"unmasked: hosts is a string", `{"_meta": {"hostvars": {}}, "g": {"hosts": "h"}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var top map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.raw), &top); err != nil {
				t.Fatal(err)
			}
			err := listingStructureError(top, tc.raw)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted, want a refusal that says %q", tc.want)
			}
			if !errors.Is(err, errAnsibleMasked) || !strings.Contains(err.Error(), "2.22") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one that names the masking and says %q", err, tc.want)
			}
			if text := strings.ReplaceAll(err.Error(), ansible.MaskedCause, ""); strings.Contains(text, placeholder) || strings.Contains(text, `"g"`) {
				t.Fatalf("the refusal holds text of the document: %v", err)
			}
		})
	}
}

// The group errors of a masked listing do not echo a group name (it may be a masked one); the group
// error of a listing with no placeholder still names the group.
func TestGroupErrorsOfAMaskedListingDoNotEchoAName(t *testing.T) {
	// "a" and "b" are both children of each other: a real cycle, so Ansible itself would refuse it,
	// and the placeholder in a value makes the listing a masked one.
	cyclic := `{"_meta": {"hostvars": {"h": {"v": "` + ansible.MaskPlaceholder + `"}}}, "a": {"children": ["b"]}, "b": {"children": ["a"]}}`
	_, err := parseDeployInventorySnapshot(cyclic)
	if err == nil || !errors.Is(err, errAnsibleMasked) || strings.Contains(strings.ReplaceAll(err.Error(), ansible.MaskedCause, ""), `"a"`) {
		t.Fatalf("a cycle in a masked listing: %v", err)
	}
	_, err = parseDeployInventorySnapshot(strings.ReplaceAll(cyclic, ansible.MaskPlaceholder, "x"))
	if err == nil || errors.Is(err, errAnsibleMasked) || !strings.Contains(err.Error(), "cycle at") {
		t.Fatalf("a cycle in a listing with no placeholder keeps its own error: %v", err)
	}
}
