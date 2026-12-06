package spec

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Jinja's unique, sort and groupby compare strings case-insensitively unless told
// otherwise, but Ansible's selectattr('x', 'equalto', ...), `==`, `in` and
// intersect are case-sensitive. A set collapsed with the default and then looked up
// with equality silently loses every member that differs only in case: two S3
// prefixes (Data and data), two access key ids, two inventory host names (#473 PR 2,
// merge-gate round 5, P2-2; the first round-5 reproduction lost one of two
// repositories and its `restic init`).
//
// The rule (AGENTS.md section 4.5 point 20): every `unique` and `groupby` in
// playbooks/** states `case_sensitive=` (an explicit false is accepted: it is a
// decision, not a default). `sort` is not collapsing (it only orders) and is not
// checked; the identity-collapsing places in the restic/seaweedfs playbooks state it
// on `sort` as well so their order matches Go's byte order.
//
// The scan walks the PARSED YAML (every string value and key), never re-serialized
// text (the round-4 lesson: yaml.Marshal re-quotes a one-line scalar and doubles
// its quotes), so a multi-line, folded, literal or quoted expression is read the
// same way.

var collapsingFilterRe = regexp.MustCompile(`\|\s*(unique|groupby)\b`)

type collapseSite struct {
	filter   string
	snippet  string
	explicit bool // carries case_sensitive=
}

// collapsingFilterSites returns every `| unique` / `| groupby` in a Jinja string,
// with whether its arguments carry case_sensitive=.
func collapsingFilterSites(text string) []collapseSite {
	var sites []collapseSite
	for _, loc := range collapsingFilterRe.FindAllStringSubmatchIndex(text, -1) {
		name := text[loc[2]:loc[3]]
		end := loc[1]
		args := ""
		rest := strings.TrimLeft(text[end:], " \t\r\n")
		if strings.HasPrefix(rest, "(") {
			args = parenBody(rest)
		}
		snippet := text[loc[0]:end]
		if args != "" || strings.HasPrefix(rest, "(") {
			snippet += "(" + args + ")"
		}
		sites = append(sites, collapseSite{filter: name, snippet: snippet, explicit: regexp.MustCompile(`\bcase_sensitive\s*=`).MatchString(args)})
	}
	return sites
}

// parenBody returns what is between the "(" that starts s and its matching ")",
// skipping quoted strings and nested parentheses ("" when unbalanced).
func parenBody(s string) string {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			switch c {
			case '\\':
				i++
			case quote:
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[1:i]
			}
		}
	}
	return ""
}

// yamlStrings appends every string value and key of a parsed YAML node.
func yamlStrings(node any, out *[]string) {
	switch v := node.(type) {
	case string:
		*out = append(*out, v)
	case []any:
		for _, item := range v {
			yamlStrings(item, out)
		}
	case map[string]any:
		for k, val := range v {
			*out = append(*out, k)
			yamlStrings(val, out)
		}
	}
}

// collapsingFileSites parses one YAML file (every document) and returns its sites.
func collapsingFileSites(raw []byte) ([]collapseSite, bool) {
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	var sites []collapseSite
	parsed := false
	for {
		var doc any
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false // a template that is not YAML is not scanned
		}
		parsed = true
		var leaves []string
		yamlStrings(doc, &leaves)
		for _, leaf := range leaves {
			sites = append(sites, collapsingFilterSites(leaf)...)
		}
	}
	return sites, parsed
}

// collapsingFilterAllowlist is a ratchet of the unique/groupby that were already in
// playbooks/** before this rule and are NOT part of the restic/seaweedfs identity
// work: key "<file>::<number of sites without case_sensitive=>". Most are
// `unique | length` uniqueness gates over names or lowercase hashes, where a
// case-insensitive collapse changes nothing a caller depends on. A new site, or a
// file whose count changes (up or down), fails: state case_sensitive= on the new
// site, or fix the count here with a reason.
// collapsingBaseReason is why every entry below is accepted as it is.
const collapsingBaseReason = "base 既有，非本 PR；約三分之一是 unique|length 唯一性 gate，其餘是主機、名稱、命令或雜湊清單的去重，沒有逐一審查它們對大小寫的依賴（remaining risk，見 AGENTS.md §4.5 第 20 點）"

var collapsingFilterAllowlist = map[string]string{
	"playbooks/apply/dns-apply.yml::1":                         collapsingBaseReason,
	"playbooks/apply/freeipa-identity-apply.yml::9":            collapsingBaseReason,
	"playbooks/apply/freeipa-realm-replacement-apply.yml::1":   collapsingBaseReason,
	"playbooks/apply/freeipa-server-replica-apply.yml::1":      collapsingBaseReason,
	"playbooks/apply/pilot-access-gateway-apply.yml::2":        collapsingBaseReason,
	"playbooks/apply/prometheus-apply.yml::5":                  collapsingBaseReason,
	"playbooks/apply/snmp-exporter-apply.yml::1":               collapsingBaseReason,
	"playbooks/apply/tasks/freeipa-client-host-dns.yml::6":     collapsingBaseReason,
	"playbooks/apply/tasks/freeipa-dns-client-resolver.yml::1": collapsingBaseReason,
	"playbooks/apply/tasks/freeipa-dns-providers-live.yml::1":  collapsingBaseReason,
	"playbooks/apply/tasks/freeipa-server-pool.yml::2":         collapsingBaseReason,
	"playbooks/apply/tasks/freeipa-ssh-cache-preflight.yml::2": collapsingBaseReason,
	"playbooks/apply/wazuh-fim-apply.yml::7":                   collapsingBaseReason,
	"playbooks/preflight.yml::1":                               collapsingBaseReason,
}

func collapsingFilterProblems(counts map[string]int, allow map[string]string) []string {
	var problems []string
	for file, n := range counts {
		if n == 0 {
			continue
		}
		key := fmt.Sprintf("%s::%d", file, n)
		if _, ok := allow[key]; !ok {
			problems = append(problems, fmt.Sprintf("%s has %d unique/groupby without case_sensitive=: state case_sensitive=true (identity) or false (a deliberate case-insensitive collapse), or register %q with a reason", file, n, key))
		}
	}
	for key := range allow {
		file, num, ok := strings.Cut(key, "::")
		n, err := strconv.Atoi(num)
		if !ok || err != nil || counts[file] != n {
			problems = append(problems, fmt.Sprintf("allowlist entry %q is stale (the file now has %d such sites): update or remove it", key, counts[file]))
		}
	}
	sort.Strings(problems)
	return problems
}

func TestRegression_CollapsingFiltersStateCaseSensitivity(t *testing.T) {
	counts := map[string]int{}
	explicit, files := 0, 0
	root := "../../playbooks"
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || (!strings.HasSuffix(path, ".yml") && !strings.HasSuffix(path, ".yaml")) {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sites, parsed := collapsingFileSites(raw)
		if !parsed {
			return nil
		}
		files++
		rel := filepath.ToSlash(strings.TrimPrefix(path, "../../"))
		for _, s := range sites {
			if s.explicit {
				explicit++
			} else {
				counts[rel]++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range collapsingFilterProblems(counts, collapsingFilterAllowlist) {
		t.Error(p)
	}
	// The scan reads what it exists for: the restic resolver states it explicitly
	// (a walk that finds nothing passes).
	if files < 50 || explicit < 15 {
		t.Errorf("the scan looks at too little: %d files, %d explicit sites", files, explicit)
	}
	raw, err := os.ReadFile(filepath.Join(root, "apply/tasks/restic-repositories.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if sites, _ := collapsingFileSites(raw); len(sites) < 6 {
		t.Errorf("the resolver has %d unique/groupby sites; the scan no longer reads them", len(sites))
	}
}

// The negative control, through the real parse and the real YAML spellings: each way
// to write a collapsing filter without stating case_sensitive= is found however the
// task is spelled, and the legitimate ones are not flagged.
func TestCollapsingFilterLintFires(t *testing.T) {
	bad := []struct{ name, expr string }{
		{"bare unique", "{{ x | unique }}"},
		{"unique with empty parentheses", "{{ x | unique() }}"},
		{"unique then sort", "{{ x | unique | sort | list }}"},
		{"unique with an attribute only", "{{ x | unique(attribute='a') }}"},
		{"bare groupby", "{{ x | groupby('1') | list }}"},
		{"groupby with a nested call", "{{ x | groupby(f('a')) }}"},
		{"unique inside a for", "{% for i in x | unique %}{{ i }}{% endfor %}"},
		{"unique on the next line", "{{ x\n   | unique\n   | list }}"},
		{"a case_sensitive that is only in another filter", "{{ x | unique | map('join', case_sensitive=true) | list }}"},
	}
	good := []struct{ name, expr string }{
		{"unique, explicit true", "{{ x | unique(case_sensitive=true) }}"},
		{"unique, explicit false", "{{ x | unique(case_sensitive=false) }}"},
		{"unique with an attribute and the flag", "{{ x | unique(attribute='a', case_sensitive=true) }}"},
		{"groupby, explicit", "{{ x | groupby('1', case_sensitive=true) }}"},
		{"groupby with a nested call and the flag", "{{ x | groupby(f('a'), case_sensitive=true) }}"},
		{"arguments on several lines", "{{ x | unique(\n   case_sensitive=true) | sort(case_sensitive=true) }}"},
		{"a word that only starts like it", "{{ x | uniqueness | unique_id }}"},
		{"sort alone is not a collapse", "{{ x | sort }}"},
		{"no filter at all", "{{ x }}"},
	}
	// A multi-line expression is read as a string (it cannot be indented into every
	// one-line spelling); the single-line ones also go through each YAML spelling.
	for _, tc := range append(append([]struct{ name, expr string }{}, bad...), good...) {
		if !strings.Contains(tc.expr, "\n") {
			continue
		}
		unstated := 0
		for _, s := range collapsingFilterSites(tc.expr) {
			if !s.explicit {
				unstated++
			}
		}
		wantBad := strings.Contains(tc.name, "next line")
		if (unstated > 0) != wantBad {
			t.Errorf("%s: unstated=%d, want flagged=%v", tc.name, unstated, wantBad)
		}
	}
	for spellName, spelling := range s3Spellings() {
		for _, tc := range bad {
			if strings.Contains(tc.expr, "\n") {
				continue
			}
			sites, ok := collapsingFileSites([]byte(spelling(tc.expr)))
			if !ok {
				t.Fatalf("%s written %s is not YAML", tc.name, spellName)
			}
			unstated := 0
			for _, s := range sites {
				if !s.explicit {
					unstated++
				}
			}
			if unstated == 0 {
				t.Errorf("%s, written %s, went unnoticed (%+v)", tc.name, spellName, sites)
			}
		}
		for _, tc := range good {
			if strings.Contains(tc.expr, "\n") {
				continue
			}
			sites, _ := collapsingFileSites([]byte(spelling(tc.expr)))
			for _, s := range sites {
				if !s.explicit {
					t.Errorf("%s, written %s, was flagged: %+v", tc.name, spellName, s)
				}
			}
		}
	}
	// The ratchet: a new site fails, a stale or changed entry fails, a live one passes.
	if p := collapsingFilterProblems(map[string]int{"a.yml": 2}, nil); len(p) != 1 || !strings.Contains(p[0], "a.yml has 2") {
		t.Errorf("a new site went unnoticed: %v", p)
	}
	if p := collapsingFilterProblems(map[string]int{"a.yml": 2}, map[string]string{"a.yml::2": "why"}); len(p) != 0 {
		t.Errorf("a registered file was flagged: %v", p)
	}
	if p := collapsingFilterProblems(map[string]int{"a.yml": 3}, map[string]string{"a.yml::2": "why"}); len(p) != 2 {
		t.Errorf("a grown file must fail (new count and stale entry): %v", p)
	}
	if p := collapsingFilterProblems(map[string]int{}, map[string]string{"a.yml::2": "why"}); len(p) != 1 || !strings.Contains(p[0], "stale") {
		t.Errorf("a stale entry went unnoticed: %v", p)
	}
}
