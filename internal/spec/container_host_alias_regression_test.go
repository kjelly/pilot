package spec

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestRegression_ContainersSeeTheHostAliasPins is a repo-wide lint over
// playbooks/**. An apply playbook that pins an alias to a target host in the
// HOST's /etc/hosts (the "pilot_alias -> IP" idiom behind
// tasks/resolve-hosts-alias-target.yml) makes the alias resolve for host
// processes only. A container on a user-defined bridge (every pilot-managed
// container is on one, e.g. pilot-metrics) resolves names through Docker's
// embedded DNS at 127.0.0.11, which never reads the host's /etc/hosts and
// forwards the rest to the host's resolv.conf nameservers; a container on the
// default bridge or with no network gets a generated /etc/hosts of its own.
// Either way the alias is unknown inside the container unless the container
// is created with `etc_hosts`. Issue #506: pilot-prometheus
// (alertmanager-backend), the Thanos Sidecar, Store and Compactor
// (thanos-s3-backend) and pilot-promtail (pilot-loki-backend) all dialled a
// pinned alias, and each one failed with "no such host" as soon as the host's
// resolv.conf listed real nameservers. A host whose resolver is the
// systemd-resolved stub (127.0.0.53) hides it, because Docker then falls back
// to a default resolver chain that happens to answer, so the stock Ubuntu
// image the repo is usually tested on passes.
//
// The lint is a text/structure check of one file at a time, in four steps:
//
//  1. Pins: every `lineinfile` on /etc/hosts that is not state=absent and
//     whose address column is not loopback (keycloak's 127.0.0.1 pin exists
//     for host-side curl, spec C9) yields the alias name(s) in its remaining
//     columns, as a variable name ({{ x_alias }}) or a literal.
//  2. Alias-bearing names: the alias variable plus, transitively, every
//     set_fact key / play var whose value mentions one of them
//     (thanos_s3_endpoint is built from thanos_s3_alias, loki_endpoint from
//     loki_alias).
//  3. Alias-bearing files: every `copy` task whose content mentions such a
//     name, by its dest (objstore.yml, prometheus.yml, promtail-config.yml).
//  4. Containers: a docker_container (not network_mode: host) whose
//     arguments mention such a name, or that bind-mounts such a file or its
//     directory, consumes the alias and must set `etc_hosts` to something
//     built from it and `comparisons: {etc_hosts: strict}` (without strict
//     the default allow_more_present never removes a mapping, so switching
//     the endpoint away from the alias leaves the old entry in the
//     container).
//
// It reads text: aliases built by templates under playbooks/**/templates,
// `blockinfile` pins, and a pin in a task file consumed by a container in a
// different file are not seen (the floor counts below catch the walker
// breaking, not every missed shape). The runtime harness
// TestRegression_ContainerHostAlias* is the effective-state oracle.
func TestRegression_ContainersSeeTheHostAliasPins(t *testing.T) {
	pins, consumers := 0, 0
	for _, path := range playbookFiles(t) {
		problems, p, c := containerHostAliasGaps(loadYAML(t, path))
		pins += p
		consumers += c
		for _, problem := range problems {
			t.Errorf("%s: %s", strings.TrimPrefix(path, "../../"), problem)
		}
	}
	// playbooks/apply has about ten alias pins and five (container, alias)
	// consumers; fewer means the detection broke, not that the repo got safer.
	if pins < 6 {
		t.Fatalf("found only %d non-loopback /etc/hosts alias pins; the detection is broken", pins)
	}
	if consumers < 5 {
		t.Fatalf("found only %d containers consuming a pinned alias; the detection is broken", consumers)
	}
}

func TestContainerHostAliasLintCases(t *testing.T) {
	const pinS3 = `
- hosts: all
  tasks:
    - name: pin
      ansible.builtin.lineinfile:
        path: /etc/hosts
        line: "{{ hosts_alias_resolved_ip }}\t{{ s3_alias }}"
        state: present
`
	// withFile renders objstore.yml from the endpoint, which is built from the
	// alias, then runs a container mounting it with the given extra args.
	withContainer := func(extra string) string {
		return pinS3 + `
    - ansible.builtin.set_fact:
        s3_endpoint: "{{ s3_endpoint | default(s3_alias ~ ':' ~ s3_port) }}"
    - ansible.builtin.set_fact:
        s3_alias_etc_hosts: "{{ {s3_alias: hosts_alias_resolved_ip} if s3_pinned else {} }}"
        unrelated_etc_hosts: "{{ {'other': '10.0.0.1'} }}"
    - name: render
      ansible.builtin.copy:
        dest: "{{ cfg_dir }}/objstore.yml"
        content: |
          endpoint: "{{ s3_endpoint }}"
    - name: run
      community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: pilot-metrics}]
        volumes:
          - "{{ cfg_dir }}/objstore.yml:/etc/thanos/objstore.yml:ro"
` + extra
	}
	cases := []struct {
		name  string
		yaml  string
		want  int // problems
		pins  int
		cons  int
		match string // substring expected in the first problem
	}{
		{"no etc_hosts on a container mounting an alias-bearing file", withContainer(""), 1, 1, 1, "consumes alias s3_alias"},
		{"etc_hosts from the alias-derived fact, strict", withContainer(`
        etc_hosts: "{{ s3_alias_etc_hosts }}"
        comparisons: {etc_hosts: strict}
`), 0, 1, 1, ""},
		{"etc_hosts spelled directly from the alias, strict", withContainer(`
        etc_hosts: {"{{ s3_alias }}": "{{ hosts_alias_resolved_ip }}"}
        comparisons: {etc_hosts: strict}
`), 0, 1, 1, ""},
		{"etc_hosts built from something unrelated to the alias", withContainer(`
        etc_hosts: "{{ unrelated_etc_hosts }}"
        comparisons: {etc_hosts: strict}
`), 1, 1, 1, "does not map it"},
		{"etc_hosts without strict never removes a mapping", withContainer(`
        etc_hosts: "{{ s3_alias_etc_hosts }}"
`), 1, 1, 1, "comparisons"},
		{"etc_hosts with the default comparison spelled out is still not strict", withContainer(`
        etc_hosts: "{{ s3_alias_etc_hosts }}"
        comparisons: {etc_hosts: allow_more_present}
`), 1, 1, 1, "comparisons"},
		{"network_mode host shares the host resolver", pinS3 + `
    - ansible.builtin.copy:
        dest: "{{ cfg_dir }}/c.yml"
        content: "{{ s3_alias }}"
    - community.docker.docker_container:
        name: c1
        image: x
        network_mode: host
        volumes: ["{{ cfg_dir }}/c.yml:/c.yml"]
`, 0, 1, 0, ""},
		{"container that mounts only unrelated files", pinS3 + `
    - ansible.builtin.copy:
        dest: "{{ cfg_dir }}/c.yml"
        content: "{{ s3_alias }}"
    - community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: n}]
        volumes: ["{{ data_dir }}:/data"]
`, 0, 1, 0, ""},
		{"container naming the alias on its command line", pinS3 + `
    - community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: n}]
        command: "--push-to={{ s3_alias }}:8333"
`, 1, 1, 1, "consumes alias s3_alias"},
		{"container reading the endpoint derived from the alias", pinS3 + `
    - ansible.builtin.set_fact:
        s3_endpoint: "{{ s3_alias ~ ':8333' }}"
    - community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: n}]
        env:
          ENDPOINT: "{{ s3_endpoint }}"
`, 1, 1, 1, "consumes alias s3_alias"},
		{"directory bind mount of an alias-bearing file", pinS3 + `
    - ansible.builtin.copy:
        dest: "{{ cfg_dir }}/objstore.yml"
        content: "{{ s3_alias }}"
    - community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: n}]
        volumes: ["{{ cfg_dir }}:/etc/thanos:ro"]
`, 1, 1, 1, "consumes alias s3_alias"},
		{"container on no named network at all (default bridge)", pinS3 + `
    - ansible.builtin.copy:
        dest: "{{ cfg_dir }}/c.yml"
        content: "{{ s3_alias }}"
    - community.docker.docker_container:
        name: c1
        image: x
        volumes: ["{{ cfg_dir }}/c.yml:/c.yml"]
`, 1, 1, 1, "consumes alias s3_alias"},
		{"loopback pin is a host-side convenience, not a container dependency", `
- hosts: all
  tasks:
    - ansible.builtin.lineinfile:
        path: /etc/hosts
        line: "127.0.0.1 {{ issuer_hostname }}"
    - ansible.builtin.copy:
        dest: "{{ cfg_dir }}/c.yml"
        content: "{{ issuer_hostname }}"
    - community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: n}]
        volumes: ["{{ cfg_dir }}/c.yml:/c.yml"]
`, 0, 0, 0, ""},
		{"removing a legacy pin is not a pin", `
- hosts: all
  tasks:
    - ansible.builtin.lineinfile:
        path: /etc/hosts
        regexp: '\s{{ legacy_alias }}$'
        state: absent
    - ansible.builtin.copy:
        dest: "{{ cfg_dir }}/c.yml"
        content: "{{ legacy_alias }}"
    - community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: n}]
        volumes: ["{{ cfg_dir }}/c.yml:/c.yml"]
`, 0, 0, 0, ""},
		{"a pin in a block and a container in a rescue are both walked", `
- hosts: all
  tasks:
    - block:
        - ansible.builtin.lineinfile:
            path: /etc/hosts
            line: "{{ ip }}\t{{ s3_alias }}"
        - community.docker.docker_container:
            name: c1
            image: x
            networks: [{name: n}]
            command: "{{ s3_alias }}"
      rescue:
        - community.docker.docker_container:
            name: c2
            image: x
            networks: [{name: n}]
            command: "{{ s3_alias }}"
`, 2, 1, 2, "consumes alias s3_alias"},
		{"literal alias in the pin and in the container", `
- hosts: all
  tasks:
    - ansible.builtin.lineinfile:
        path: /etc/hosts
        line: "10.0.0.5 backend.internal"
    - community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: n}]
        command: "--url=http://backend.internal:80"
`, 1, 1, 1, "consumes alias backend.internal"},
		{"a hyphenated literal alias is not matched inside a longer name", `
- hosts: all
  tasks:
    - ansible.builtin.lineinfile:
        path: /etc/hosts
        line: "10.0.0.5 backend"
    - community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: n}]
        command: "--url=http://backend-other:80"
`, 0, 1, 0, ""},
		{"a pin whose alias column is a complex expression cannot be followed to a container", `
- hosts: all
  tasks:
    - ansible.builtin.lineinfile:
        path: /etc/hosts
        line: "{{ ip }}\t{{ prefix ~ suffix }}"
    - community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: n}]
`, 1, 0, 0, "cannot find the alias"},
		{"a host-identity pin with an expression column in a file without containers", `
- hosts: all
  tasks:
    - ansible.builtin.lineinfile:
        path: /etc/hosts
        line: "{{ ip }} {{ fqdn }} {{ fqdn.split('.')[0] }}"
`, 0, 0, 0, ""},
		{"play vars derive an alias-bearing name too", `
- hosts: all
  vars:
    s3_endpoint: "{{ s3_alias }}:8333"
  tasks:
    - ansible.builtin.lineinfile:
        path: /etc/hosts
        line: "{{ ip }}\t{{ s3_alias }}"
    - community.docker.docker_container:
        name: c1
        image: x
        networks: [{name: n}]
        command: "--endpoint={{ s3_endpoint }}"
`, 1, 1, 1, "consumes alias s3_alias"},
		{"an absent container is not run", pinS3 + `
    - community.docker.docker_container:
        name: c1
        image: x
        state: absent
        command: "{{ s3_alias }}"
`, 0, 1, 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var doc any
			if err := yaml.Unmarshal([]byte(tc.yaml), &doc); err != nil {
				t.Fatal(err)
			}
			got, pins, cons := containerHostAliasGaps(doc)
			if len(got) != tc.want || pins != tc.pins || cons != tc.cons {
				t.Fatalf("got %d problems %v, %d pins, %d consumers; want %d problems, %d pins, %d consumers", len(got), got, pins, cons, tc.want, tc.pins, tc.cons)
			}
			if tc.match != "" && !strings.Contains(got[0], tc.match) {
				t.Fatalf("first problem %q does not mention %q", got[0], tc.match)
			}
		})
	}
}

// containerHostAliasGaps returns one message per docker_container in doc that
// consumes an alias pinned in the host /etc/hosts without mapping it into the
// container, the number of non-loopback alias pins, and the number of
// (container, alias) consumptions found. See
// TestRegression_ContainersSeeTheHostAliasPins.
func containerHostAliasGaps(doc any) ([]string, int, int) {
	lists := runOrderTaskLists(doc)

	type def struct{ name, text string }
	var defs []def
	if items, ok := doc.([]any); ok {
		for _, item := range items {
			play, _ := item.(map[string]any)
			if vars, ok := play["vars"].(map[string]any); ok {
				for k, v := range vars {
					defs = append(defs, def{k, yamlText(v)})
				}
			}
		}
	}

	var problems []string
	var unparsed []string
	aliases := map[string]bool{}
	pins := 0
	type file struct{ dest, content string }
	var files []file
	for _, list := range lists {
		for _, ct := range list {
			task := ct.task
			if m := aliasTaskArgs(task, "ansible.builtin.set_fact", "set_fact"); m != nil {
				for k, v := range m {
					if k != "cacheable" {
						defs = append(defs, def{k, yamlText(v)})
					}
				}
			}
			if m := aliasTaskArgs(task, "ansible.builtin.lineinfile", "lineinfile"); m != nil {
				path, _ := m["path"].(string)
				state, _ := m["state"].(string)
				line, _ := m["line"].(string)
				if strings.TrimSpace(path) == "/etc/hosts" && state != "absent" && line != "" {
					names, loopback, ok := hostsPinAliases(line)
					switch {
					case loopback:
					case !ok:
						unparsed = append(unparsed, strings.TrimSpace(line))
					default:
						pins++
						for _, n := range names {
							aliases[n] = true
						}
					}
				}
			}
			if m := aliasTaskArgs(task, "ansible.builtin.copy", "copy"); m != nil {
				dest, _ := m["dest"].(string)
				if content, ok := m["content"]; ok && dest != "" {
					files = append(files, file{dest, yamlText(content)})
				}
			}
		}
	}
	// A pin whose alias column is an expression (the FreeIPA host-identity
	// pins: FQDN plus its short name) cannot be followed to a container. It
	// only matters in a file that also runs containers.
	runsContainers := false
	for _, list := range lists {
		for _, ct := range list {
			runsContainers = runsContainers || dockerContainerArgs(ct.task) != nil
		}
	}
	if runsContainers {
		for _, line := range unparsed {
			problems = append(problems, fmt.Sprintf("/etc/hosts pin %q: cannot find the alias column; spell the alias as a plain {{ variable }} or a literal so the container check can follow it", line))
		}
	}
	if len(aliases) == 0 {
		return problems, pins, 0
	}

	bearing := map[string]map[string]bool{}
	for a := range aliases {
		set := map[string]bool{a: true}
		for changed := true; changed; {
			changed = false
			for _, d := range defs {
				if set[d.name] {
					continue
				}
				for n := range set {
					if mentionsName(d.text, n) {
						set[d.name] = true
						changed = true
						break
					}
				}
			}
		}
		bearing[a] = set
	}
	mentionsAny := func(text string, set map[string]bool) string {
		var hit []string
		for n := range set {
			if mentionsName(text, n) {
				hit = append(hit, n)
			}
		}
		sort.Strings(hit)
		if len(hit) == 0 {
			return ""
		}
		return hit[0]
	}

	consumed := 0
	sortedAliases := make([]string, 0, len(aliases))
	for a := range aliases {
		sortedAliases = append(sortedAliases, a)
	}
	sort.Strings(sortedAliases)
	for _, list := range lists {
		for _, ct := range list {
			args := dockerContainerArgs(ct.task)
			if args == nil {
				continue
			}
			if state, _ := args["state"].(string); state == "absent" {
				continue
			}
			if mode, _ := args["network_mode"].(string); mode == "host" {
				continue
			}
			rest := map[string]any{}
			for k, v := range args {
				switch k {
				case "etc_hosts", "comparisons", "name", "image":
				default:
					rest[k] = v
				}
			}
			argsText := yamlText(rest)
			volumesText := yamlText(args["volumes"])
			name := fmt.Sprint(args["name"])
			for _, a := range sortedAliases {
				via := ""
				if hit := mentionsAny(argsText, bearing[a]); hit != "" {
					via = "its arguments mention " + hit
				}
				if via == "" {
					for _, f := range files {
						if hit := mentionsAny(f.content, bearing[a]); hit != "" && mountsFile(volumesText, f.dest) {
							via = fmt.Sprintf("it mounts %s, rendered from %s", f.dest, hit)
							break
						}
					}
				}
				if via == "" {
					continue
				}
				consumed++
				etc, has := args["etc_hosts"]
				if !has || mentionsAny(yamlText(etc), bearing[a]) == "" {
					problems = append(problems, fmt.Sprintf(
						"container %s consumes alias %s (%s) but its etc_hosts does not map it: the alias is pinned only in the host's /etc/hosts, which Docker's embedded DNS does not read, so it fails to resolve inside the container whenever the host resolv.conf lists real nameservers (issue #506); set etc_hosts from the alias and its resolved target",
						name, a, via))
					continue
				}
				cmp, _ := args["comparisons"].(map[string]any)
				if fmt.Sprint(cmp["etc_hosts"]) != "strict" {
					problems = append(problems, fmt.Sprintf(
						"container %s maps alias %s in etc_hosts but its comparisons do not set etc_hosts: strict; the default allow_more_present never recreates the container to remove a mapping, so switching the endpoint away from the alias leaves the old entry behind",
						name, a))
				}
			}
		}
	}
	return problems, pins, consumed
}

// aliasTaskArgs returns the mapping value of the first of keys present in
// task, nil when none is a mapping.
func aliasTaskArgs(task map[string]any, keys ...string) map[string]any {
	for _, key := range keys {
		if m, ok := task[key].(map[string]any); ok {
			return m
		}
	}
	return nil
}

// yamlText renders any YAML value as text for substring searches.
func yamlText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	b, err := yaml.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

var (
	hostsPinFieldRe = regexp.MustCompile(`\{\{.*?\}\}|\S+`)
	jinjaVarOnlyRe  = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$`)
)

// hostsPinAliases splits an /etc/hosts line into its alias columns: the
// variable name of a plain {{ variable }} column, the text of a literal one.
// loopback is true when the address column is a loopback address; ok is false
// when an alias column is anything else (a Jinja expression).
func hostsPinAliases(line string) (names []string, loopback, ok bool) {
	fields := hostsPinFieldRe.FindAllString(line, -1)
	if len(fields) < 2 {
		return nil, false, false
	}
	addr := fields[0]
	if strings.HasPrefix(addr, "127.") || addr == "::1" || addr == "localhost" {
		return nil, true, true
	}
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "#") {
			break
		}
		if m := jinjaVarOnlyRe.FindStringSubmatch(f); m != nil {
			names = append(names, m[1])
		} else if strings.Contains(f, "{{") || strings.Contains(f, "{%") {
			return nil, false, false
		} else {
			names = append(names, f)
		}
	}
	return names, false, len(names) > 0
}

// mentionsName reports whether text mentions name as a whole identifier or
// host name: not as part of a longer one (s3_alias_mode is not s3_alias,
// backend-other is not backend).
func mentionsName(text, name string) bool {
	re := regexp.MustCompile(`(^|[^A-Za-z0-9_.-])` + regexp.QuoteMeta(name) + `($|[^A-Za-z0-9_.-]|\.($|[^A-Za-z0-9_-]))`)
	return re.MatchString(text)
}

var jinjaVarsRe = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}`)

// mountsFile reports whether a docker_container volumes list mounts the file
// rendered to dest, as that file or as the directory holding it. dest is
// compared as text: `{{ cfg_dir }}/objstore.yml` is mounted by a volume that
// mentions cfg_dir and objstore.yml, or mounts `{{ cfg_dir }}` itself.
func mountsFile(volumes, dest string) bool {
	if strings.TrimSpace(volumes) == "" {
		return false
	}
	if strings.Contains(volumes, dest) {
		return true
	}
	slash := strings.LastIndex(dest, "/")
	if slash < 0 {
		return false
	}
	dir, base := dest[:slash], dest[slash+1:]
	var dirNames []string
	for _, m := range jinjaVarsRe.FindAllStringSubmatch(dir, -1) {
		dirNames = append(dirNames, m[1])
	}
	if len(dirNames) == 0 {
		return strings.Contains(volumes, dir+":") || (strings.Contains(volumes, dir) && strings.Contains(volumes, base))
	}
	for _, n := range dirNames {
		if mentionsName(volumes, n) && strings.Contains(volumes, base) {
			return true
		}
		// The directory itself: "{{ cfg_dir }}:/etc/x" or cfg_dir ~ ':/etc/x'.
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(n) + `\s*(\}\}|~\s*['"])\s*:`).MatchString(volumes) {
			return true
		}
	}
	return false
}
