package spec

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// G-B1 (kjelly/pilot#660, merge-gate round 3, P2-B): the request the playbook hands the host
// firewall helper carries every inventory value RAW. The template and the playbook once ran
// `host_firewall_source_address | default('', true) or ansible_host`, `| int` and `| bool` over
// inventory values, and each of those turns an explicit but invalid value (false, 0, [], a number
// where a string belongs) into "unset" before the helper can refuse it: a source host with
// host_firewall_source_address: 0 was silently reached from ansible_host. The helper owns what is
// unset and what is invalid (pilot-host-firewall.py is_unset / strict_int / strict_bool); the
// template and the request task only test that a key is defined.
//
// The scan reads every `{{ }}` / `{% %}` expression of the template and of the two request tasks
// of the playbook; an expression that reads an inventory value (hostvars[...], mine[...],
// vars.get(...), host_firewall_rollback_seconds, host_firewall_allow_ufw,
// host_firewall_source_address) may test it (`is defined`, `is string`, `is not none`, `!= ''`,
// `and`) but not coerce it: a default, bool, int, float, string, lower, upper or trim filter applied
// to it, or the `or` operator in the same expression, is a hit.

const (
	hfwTemplateFile = "../../playbooks/apply/templates/host-firewall-auto-input.json.j2"
	hfwPlaybookFile = "../../playbooks/apply/host-firewall-apply.yml"
)

var (
	hfwExprSpan = regexp.MustCompile(`(?s)\{\{.*?\}\}|\{%.*?%\}`)
	hfwComment  = regexp.MustCompile(`(?s)\{#.*?#\}`)
	// an inventory read: another host's variables, this host's, or a variable the playbook gets from
	// the inventory
	hfwInventoryRead = regexp.MustCompile(`hostvars\[[^\]]*\](?:\s*\.\w+|\[[^\]]*\])*|\bmine\[[^\]]*\]|\bvars\.get\([^)]*\)|\bhost_firewall_(?:rollback_seconds|allow_ufw|source_address)\b`)
	hfwCoerce        = regexp.MustCompile(`^\s*\|\s*(default|bool|int|float|string|lower|upper|trim)\b`)
	hfwOrOperator    = regexp.MustCompile(`\bor\b`)
	hfwQuoted        = regexp.MustCompile(`'[^']*'|"[^"]*"`)
)

// hfwRawHit is one coercion of an inventory value.
type hfwRawHit struct {
	Line int
	Text string
}

// hfwRawInputHits scans the expressions of text (line numbers start at firstLine).
func hfwRawInputHits(text string, firstLine int) []hfwRawHit {
	blank := func(m string) string { return regexp.MustCompile(`[^\n]`).ReplaceAllString(m, " ") }
	text = hfwComment.ReplaceAllStringFunc(text, blank)
	var hits []hfwRawHit
	seen := map[int]bool{}
	add := func(offset int, what string) {
		line := firstLine + strings.Count(text[:offset], "\n")
		if !seen[line] {
			seen[line] = true
			hits = append(hits, hfwRawHit{line, what})
		}
	}
	for _, span := range hfwExprSpan.FindAllStringIndex(text, -1) {
		expr := text[span[0]:span[1]]
		reads := hfwInventoryRead.FindAllStringIndex(expr, -1)
		if len(reads) == 0 {
			continue
		}
		for _, read := range reads {
			// the filters that follow the read, closing parentheses allowed between: (x | default('')) too
			rest := strings.TrimLeft(expr[read[1]:], " )")
			if hfwCoerce.MatchString(rest) {
				add(span[0]+read[0], strings.TrimSpace(expr[read[0]:read[1]])+" "+strings.SplitN(strings.TrimSpace(rest), "(", 2)[0])
			}
		}
		if loc := hfwOrOperator.FindStringIndex(hfwQuoted.ReplaceAllString(expr, "''")); loc != nil {
			add(span[0]+strings.Index(expr, " or "), "the or operator over an inventory value")
		}
	}
	return hits
}

// hfwTaskBlock returns the lines of the playbook task named name (from its `- name:` line to the
// next task at the same indent) and the 1-based number of its first line.
func hfwTaskBlock(t *testing.T, playbook, name string) (string, int) {
	t.Helper()
	lines := strings.Split(playbook, "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "- name:") && strings.Contains(line, name) {
			indent := len(line) - len(strings.TrimLeft(line, " "))
			end := len(lines)
			for j := i + 1; j < len(lines); j++ {
				if strings.HasPrefix(lines[j], strings.Repeat(" ", indent)+"- name:") {
					end = j
					break
				}
			}
			return strings.Join(lines[i:end], "\n"), i + 1
		}
	}
	t.Fatalf("no task named %q in host-firewall-apply.yml", name)
	return "", 0
}

func hfwRawScanOfWorkingTree(t *testing.T) []string {
	t.Helper()
	var found []string
	template, err := os.ReadFile(hfwTemplateFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, hit := range hfwRawInputHits(string(template), 1) {
		found = append(found, fmt.Sprintf("host-firewall-auto-input.json.j2:%d: %s", hit.Line, hit.Text))
	}
	playbook, err := os.ReadFile(hfwPlaybookFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Derive the inventory data for the allows pilot computes", "Build the request"} {
		block, first := hfwTaskBlock(t, string(playbook), name)
		for _, hit := range hfwRawInputHits(block, first) {
			found = append(found, fmt.Sprintf("host-firewall-apply.yml:%d: %s", hit.Line, hit.Text))
		}
	}
	return found
}

func TestRegression_HostFirewallRequestPassesInventoryValuesRaw(t *testing.T) {
	t.Parallel()
	if hits := hfwRawScanOfWorkingTree(t); len(hits) > 0 {
		t.Fatalf("an inventory value is coerced before the helper can refuse it:\n  %s\n"+
			"pass it on raw and let pilot-host-firewall.py (is_unset, strict_int, strict_bool) decide", strings.Join(hits, "\n  "))
	}
}

// TestHostFirewallRawInputScanFires gives the scan its fire and pass cases, and shows that it names
// exactly the three lines the pre-round-3 text coerced.
func TestHostFirewallRawInputScanFires(t *testing.T) {
	t.Parallel()
	fire := map[string]string{
		"default over a host variable":         `{%- set a = hostvars[name].host_firewall_source_address | default('') -%}`,
		"default true over a host variable":    `{{ hostvars[h].login_probe_host | default(fqdn, true) }}`,
		"the or operator":                      `{%- set a = hostvars[x].p or hostvars[x].q -%}`,
		"or over a parenthesised default":      `{{ (hostvars[n].host_firewall_source_address | default('', true)) or (hostvars[n].ansible_host | default('', true)) }}`,
		"int over the rollback input":          `{{ {'rollback_seconds': host_firewall_rollback_seconds | int} }}`,
		"bool over the ufw input":              `{{ {'allow_ufw': host_firewall_allow_ufw | bool} }}`,
		"string over self variables":           `{%- set a = mine[endpoint.port_var] | string -%}`,
		"lower over a get":                     `{{ vars.get(endpoint.port_var) | lower }}`,
		"trim over the source address":         `{{ host_firewall_source_address | trim }}`,
		"default after an index on a new line": "{{ hostvars[name]\n   .ansible_host | default('') }}",
	}
	for name, text := range fire {
		if hits := hfwRawInputHits(text, 1); len(hits) == 0 {
			t.Errorf("fire case %q was not flagged: %s", name, text)
		}
	}
	pass := map[string]string{
		"is defined":                     `{%- if key not in given and hostvars[name][key] is defined -%}`,
		"is string and != ''":            `{%- set g = raw if (raw is string and (raw != '' or c.unset_when == 'undefined')) else c.unset_value -%}`,
		"is not none and and":            `{%- if vars.get(var) is not none and vars.get(var) != '' -%}`,
		"a filter on a table value":      `{{ consumer.first_non_empty | default(false) }}`,
		"a plain read":                   `{%- set raw = hostvars[p][c.input] if hostvars[p][c.input] is defined else none -%}`,
		"or over locals":                 `{%- if provider or selected -%}`,
		"sort over a group list":         `{%- for p in groups.get(role, []) | sort -%}`,
		"the word default in a comment":  `{# hostvars[x].y | default('') or hostvars[x].z #}`,
		"the word or in a string":        `{{ 'host_firewall_source_address is unset or empty' }}`,
		"b64encode of the policy":        `{{ lookup('ansible.builtin.file', host_firewall_policy_file) | b64encode }}`,
		"the request carries them raw":   `'rollback_seconds': host_firewall_rollback_seconds,`,
		"to_json over the whole request": `{{ {'self': inventory_hostname, 'vars': selfvars} | to_json }}`,
	}
	for name, text := range pass {
		if hits := hfwRawInputHits(text, 1); len(hits) != 0 {
			t.Errorf("pass case %q was flagged: %v: %s", name, hits, text)
		}
	}
}

// TestHostFirewallRawInputScanFindsTheCoercionsOfTheRoundThreeTree runs the scan on the files as they
// were at c3ab19af (the merge gate's round 3): the template's source address line and the two request
// lines, and nothing else.
func TestHostFirewallRawInputScanFindsTheCoercionsOfTheRoundThreeTree(t *testing.T) {
	t.Parallel()
	template := "{%- set _ = hosts.append([name, (hostvars[name].host_firewall_source_address | default('', true)) or (hostvars[name].ansible_host | default('', true))]) -%}\n" +
		"{%- if vars.get(endpoint.port_var) is not none and vars.get(endpoint.port_var) != '' -%}\n" +
		"{%- if endpoint.port_var | default('') != '' -%}\n" +
		"{%- set _ = consumers.append({'roles': consumer.roles, 'first_non_empty': consumer.first_non_empty | default(false)}) -%}\n"
	request := "          {{ {'state': host_firewall_state,\n" +
		"              'rollback_seconds': host_firewall_rollback_seconds | int,\n" +
		"              'allow_ufw': host_firewall_allow_ufw | bool,\n" +
		"              'policy_b64': (lookup('ansible.builtin.file', host_firewall_policy_file) | b64encode)\n" +
		"                            if host_firewall_state == 'present' else ''}\n" +
		"             | combine({'auto': host_firewall_auto} if host_firewall_state == 'present' else {}) }}\n"
	var lines []int
	for _, hit := range hfwRawInputHits(template, 47) {
		lines = append(lines, hit.Line)
	}
	for _, hit := range hfwRawInputHits(request, 114) {
		lines = append(lines, hit.Line)
	}
	sort.Ints(lines)
	if fmt.Sprint(lines) != "[47 115 116]" {
		t.Fatalf("the scan flags lines %v of the round 3 text, want exactly [47 115 116]", lines)
	}
}
