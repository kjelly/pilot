package hostfirewall

import (
	"strings"
	"testing"

	"github.com/kjelly/pilot/internal/contract"
)

// The scans in coverage_test.go are only worth anything if they fire. Each is run
// here against real playbook YAML shapes, with a case that must be reported and one
// that must pass (AGENTS.md section 5.12).

func svc(id, role, playbook string, endpoints []contract.Endpoint, edit ...func(*contract.Contract)) contract.Contract {
	c := contract.Contract{ID: id, Role: role, Playbooks: contract.Playbooks{Apply: playbook}, Endpoints: endpoints}
	for _, e := range edit {
		e(&c)
	}
	return c
}

func containsAll(t *testing.T, problems []string, want ...string) {
	t.Helper()
	joined := strings.Join(problems, "\n")
	for _, w := range want {
		if !strings.Contains(joined, w) {
			t.Errorf("want a problem containing %q, got:\n%s", w, joined)
		}
	}
}

func TestPublishedPortScanFires(t *testing.T) {
	const file = "playbooks/apply/web-apply.yml"
	endpoints := []contract.Endpoint{
		{Name: "http", Scheme: "http", Port: 8080, PortVar: "web_port", Audience: "peers"},
		{Name: "dns", Scheme: "udp", Port: 5353, Audience: "users"},
	}
	components := []contract.Contract{svc("web", "web", file, endpoints)}
	run := func(ports string, allow map[string]string) []string {
		yml := "- hosts: web\n  tasks:\n    - name: container\n      community.docker.docker_container:\n        name: web\n        ports:\n" + ports
		return publishedPortProblems(t, map[string]string{file: yml}, components, allow)
	}
	for name, ports := range map[string]string{
		"a literal":                     "          - '8080:80'\n",
		"bound to loopback":             "          - '127.0.0.1:8080:80'\n",
		"a udp port":                    "          - '5353:53/udp'\n",
		"the portVar":                   "          - '{{ web_port }}:80'\n",
		"the portVar with a default":    "          - \"{{ web_port | default(8080) }}:80\"\n",
		"a bound address and a portVar": "          - '{{ web_listen | default(\"0.0.0.0\") }}:{{ web_port }}:80'\n",
	} {
		t.Run("passes: "+name, func(t *testing.T) {
			if problems := run(ports, nil); len(problems) > 0 {
				t.Fatalf("must pass, got %v", problems)
			}
		})
	}
	for name, tc := range map[string]struct{ ports, want string }{
		"an undeclared port":                    {"          - '9090:80'\n", "no endpoint of web declares"},
		"tcp where udp is declared":             {"          - '5353:53'\n", "tcp/5353"},
		"udp where tcp is declared":             {"          - '8080:80/udp'\n", "udp/8080"},
		"a variable nobody can resolve":         {"          - '{{ mystery_port }}:80'\n", "neither a number nor a variable"},
		"a variable the contract does not name": {"          - '{{ other_port | default(8080) }}:80'\n", "has no portVar other_port"},
	} {
		t.Run("fires: "+name, func(t *testing.T) {
			containsAll(t, run(tc.ports, nil), tc.want)
		})
	}
	t.Run("a play variable the file defines resolves", func(t *testing.T) {
		yml := "- hosts: web\n  vars:\n    query_port: 5353\n  tasks:\n    - community.docker.docker_container:\n        ports:\n          - '{{ query_port }}:53/udp'\n"
		if problems := publishedPortProblems(t, map[string]string{file: yml}, components, nil); len(problems) > 0 {
			t.Fatalf("a literal the playbook defines is a port: %v", problems)
		}
	})
	t.Run("a task file's port belongs to the playbook that includes it", func(t *testing.T) {
		files := map[string]string{
			file:                            "- hosts: web\n  tasks:\n    - ansible.builtin.include_tasks: tasks/run.yml\n",
			"playbooks/apply/tasks/run.yml": "- community.docker.docker_container:\n    ports:\n      - '7777:80'\n",
		}
		containsAll(t, publishedPortProblems(t, files, components, nil), "tasks/run.yml publishes tcp/7777")
		files["playbooks/apply/tasks/run.yml"] = "- community.docker.docker_container:\n    ports:\n      - '8080:80'\n"
		if problems := publishedPortProblems(t, files, components, nil); len(problems) > 0 {
			t.Fatalf("%v", problems)
		}
	})
	t.Run("the allowlist silences exactly its entry", func(t *testing.T) {
		allow := map[string]string{file + " 9090:80": "reason"}
		if problems := run("          - '9090:80'\n", allow); len(problems) > 0 {
			t.Fatalf("%v", problems)
		}
		containsAll(t, run("          - '9091:80'\n", allow), "tcp/9091")
	})
	t.Run("a playbook with no owner is still scanned", func(t *testing.T) {
		yml := "- community.docker.docker_container:\n    ports:\n      - '8080:80'\n"
		containsAll(t, publishedPortProblems(t, map[string]string{"playbooks/apply/orphan-apply.yml": yml}, components, nil), "no endpoint of  declares")
	})
}

func TestGroupReadScanFires(t *testing.T) {
	const web = "playbooks/apply/web-apply.yml"
	const db = "playbooks/apply/db-apply.yml"
	components := []contract.Contract{
		svc("web", "web", web, nil),
		svc("db", "db", db, nil, func(c *contract.Contract) { c.GroupVars = []contract.GroupVar{{Name: "db_group", Default: "backup"}} }),
		svc("cache", "cache", "playbooks/apply/cache-apply.yml", nil),
		svc("backup", "backup", "playbooks/apply/backup-apply.yml", nil),
		svc("trust", "all", "playbooks/apply/trust-apply.yml", nil),
	}
	reads := func(expr string) string {
		return "- hosts: web\n  tasks:\n    - name: use\n      ansible.builtin.debug:\n        msg: \"" + strings.ReplaceAll(expr, `"`, `\"`) + "\"\n"
	}
	with := func(edit func(*contract.Contract)) []contract.Contract {
		out := append([]contract.Contract(nil), components...)
		edit(&out[0])
		return out
	}
	problems := func(comps []contract.Contract, files map[string]string, allow map[string]string) []string {
		return groupReferenceProblems(t, files, comps, allow)
	}
	for name, tc := range map[string]struct {
		comps []contract.Contract
		expr  string
	}{
		"its own role":         {components, "{{ groups['web'] }}"},
		"an environment group": {components, "{{ groups['prod'] }}"},
		"the pseudo group all": {components, "{{ groups['all'] }}"},
		"a providerEndpoint dependency's role": {with(func(c *contract.Contract) {
			c.Dependencies = []contract.Dependency{{Component: "db", Relation: "providerEndpoint"}}
		}), "{{ groups['db'] }}"},
		"a binding's role": {with(func(c *contract.Contract) {
			c.Bindings = []contract.Binding{{From: contract.BindingFrom{Component: "db", Endpoint: "x"}}}
		}), "{{ groups.get('db', []) }}"},
		"a connects entry's role": {with(func(c *contract.Contract) {
			c.Connects = []contract.Connect{{Component: "db", Endpoints: []string{"x"}, Reason: "r"}}
		}), "{{ groups['db'] }}"},
	} {
		t.Run("passes: "+name, func(t *testing.T) {
			if got := problems(tc.comps, map[string]string{web: reads(tc.expr)}, nil); len(got) > 0 {
				t.Fatalf("must pass, got %v", got)
			}
		})
	}
	for name, tc := range map[string]struct{ expr, want string }{
		"another role, subscript form": {"{{ groups['db'] }}", "reads group db"},
		"another role, get form":       {"{{ groups.get('cache', []) }}", "reads group cache"},
		"in a when condition":          {"{{ 'x' if groups['db'] | length > 0 else 'y' }}", "reads group db"},
	} {
		t.Run("fires: "+name, func(t *testing.T) {
			containsAll(t, problems(components, map[string]string{web: reads(tc.expr)}, nil), tc.want)
		})
	}
	// A sameHosts or planOnly dependency says where a component is placed or in what order it is
	// applied, never that it connects: a playbook that reads the group of such a provider (login-probe
	// reading freeipa-client, freeipa-ca-trust reading freeipa-server) is reading hosts the contract
	// does not say it connects to.
	for _, relation := range []string{"sameHosts", "planOnly"} {
		t.Run("fires: a "+relation+" dependency does not declare a connection", func(t *testing.T) {
			comps := with(func(c *contract.Contract) {
				c.Dependencies = []contract.Dependency{{Component: "db", Relation: relation}}
			})
			containsAll(t, problems(comps, map[string]string{web: reads("{{ groups['db'] }}")}, nil), "reads group db")
		})
	}
	for name, tc := range map[string]struct{ expr, want string }{
		"a double quoted name": {`{{ groups["db"] }}`, "reads group db"},
	} {
		t.Run("fires: "+name, func(t *testing.T) {
			containsAll(t, problems(components, map[string]string{web: reads(tc.expr)}, nil), tc.want)
		})
	}
	t.Run("a group named by a variable with a literal default is resolved", func(t *testing.T) {
		yml := "- hosts: web\n  vars:\n    peer_group: \"{{ peer_group | default('cache') }}\"\n  tasks:\n    - ansible.builtin.debug:\n        msg: \"{{ groups[peer_group] }}\"\n"
		containsAll(t, problems(components, map[string]string{web: yml}, nil), "reads group cache")
	})
	t.Run("a group named by a contract group variable is resolved", func(t *testing.T) {
		yml := "- hosts: db\n  tasks:\n    - ansible.builtin.debug:\n        msg: \"{{ groups.get(db_group, []) }}\"\n"
		containsAll(t, problems(components, map[string]string{db: yml}, nil), "reads group backup")
	})
	t.Run("a group named by a variable nobody defaults is reported", func(t *testing.T) {
		yml := "- hosts: web\n  tasks:\n    - ansible.builtin.debug:\n        msg: \"{{ groups[unknown_group] }}\"\n"
		containsAll(t, problems(components, map[string]string{web: yml}, nil), "variable unknown_group")
		if got := problems(components, map[string]string{web: yml}, map[string]string{web + " variable:unknown_group": "reason"}); len(got) > 0 {
			t.Fatalf("an allowed variable is silent: %v", got)
		}
	})
	t.Run("the allowlist silences exactly its entry", func(t *testing.T) {
		files := map[string]string{web: reads("{{ groups['db'] }} {{ groups['cache'] }}")}
		got := problems(components, files, map[string]string{web + " db": "reason"})
		if len(got) != 1 || !strings.Contains(got[0], "group cache") {
			t.Fatalf("only cache must remain: %v", got)
		}
	})
	t.Run("every playbook that includes a task file must declare what it reads", func(t *testing.T) {
		files := map[string]string{
			web:                                "- hosts: web\n  tasks:\n    - ansible.builtin.include_tasks: tasks/shared.yml\n",
			db:                                 "- hosts: db\n  tasks:\n    - ansible.builtin.include_tasks:\n        file: tasks/shared.yml\n",
			"playbooks/apply/tasks/shared.yml": "- ansible.builtin.debug:\n    msg: \"{{ groups['cache'] }}\"\n",
		}
		got := problems(with(func(c *contract.Contract) {
			c.Connects = []contract.Connect{{Component: "cache", Endpoints: []string{"x"}, Reason: "r"}}
		}), files, nil)
		if len(got) != 1 || !strings.Contains(got[0], "tasks/shared.yml reads group cache") || !strings.Contains(got[0], "contract of db") {
			t.Fatalf("db declares nothing, web does: %v", got)
		}
	})
	t.Run("a task file named only in a comment is not included", func(t *testing.T) {
		files := map[string]string{
			web:                                "# see tasks/shared.yml\n- hosts: web\n  tasks: []\n",
			"playbooks/apply/tasks/shared.yml": "- ansible.builtin.debug:\n    msg: \"{{ groups['cache'] }}\"\n",
		}
		if got := problems(components, files, nil); len(got) > 0 {
			t.Fatalf("a comment is not an include: %v", got)
		}
	})
	t.Run("a task file included by a task file belongs to the playbook", func(t *testing.T) {
		files := map[string]string{
			web:                               "- hosts: web\n  tasks:\n    - ansible.builtin.include_tasks: tasks/outer.yml\n",
			"playbooks/apply/tasks/outer.yml": "- ansible.builtin.include_tasks: tasks/inner.yml\n",
			"playbooks/apply/tasks/inner.yml": "- ansible.builtin.debug:\n    msg: \"{{ groups['cache'] }}\"\n",
		}
		containsAll(t, problems(components, files, nil), "tasks/inner.yml reads group cache")
	})
	// freeipa-dns-client-resolver.yml reaches dns-tier-endpoints.yml with `file: dns-tier-endpoints.yml`
	// (a bare name, resolved from the including task file's own directory), so internal-endpoint's
	// read of groups['dns'] was unchecked until the scan learned that form.
	t.Run("a bare file name included from a task file belongs to the playbook", func(t *testing.T) {
		files := map[string]string{
			web:                               "- hosts: web\n  tasks:\n    - ansible.builtin.include_tasks: tasks/outer.yml\n",
			"playbooks/apply/tasks/outer.yml": "- ansible.builtin.include_tasks:\n    file: inner.yml\n    apply:\n      tags: [always]\n",
			"playbooks/apply/tasks/inner.yml": "- ansible.builtin.debug:\n    msg: \"{{ groups['cache'] }}\"\n",
		}
		containsAll(t, problems(components, files, nil), "tasks/inner.yml reads group cache", "contract of web")
		// the same file, declared: the bare include does not hide it and does not invent a problem
		declared := with(func(c *contract.Contract) {
			c.Connects = []contract.Connect{{Component: "cache", Endpoints: []string{"x"}, Reason: "r"}}
		})
		if got := problems(declared, files, nil); len(got) > 0 {
			t.Fatalf("a declared connection through a bare include must pass: %v", got)
		}
	})
	t.Run("a bare name only counts as a whole string value in the same directory", func(t *testing.T) {
		for name, files := range map[string]map[string]string{
			"a longer text that mentions the file": {
				web:                               "- hosts: web\n  tasks:\n    - ansible.builtin.include_tasks: tasks/outer.yml\n",
				"playbooks/apply/tasks/outer.yml": "- ansible.builtin.debug:\n    msg: \"call inner.yml later\"\n",
				"playbooks/apply/tasks/inner.yml": "- ansible.builtin.debug:\n    msg: \"{{ groups['cache'] }}\"\n",
			},
			"a comment": {
				web:                               "- hosts: web\n  tasks:\n    - ansible.builtin.include_tasks: tasks/outer.yml\n",
				"playbooks/apply/tasks/outer.yml": "# includes inner.yml\n- ansible.builtin.debug:\n    msg: x\n",
				"playbooks/apply/tasks/inner.yml": "- ansible.builtin.debug:\n    msg: \"{{ groups['cache'] }}\"\n",
			},
			"the same name in another directory": {
				web:                                     "- hosts: web\n  tasks:\n    - ansible.builtin.include_tasks: tasks/outer.yml\n",
				"playbooks/apply/tasks/outer.yml":       "- ansible.builtin.include_tasks:\n    file: inner.yml\n",
				"playbooks/apply/other/tasks/inner.yml": "- ansible.builtin.debug:\n    msg: \"{{ groups['cache'] }}\"\n",
			},
		} {
			if got := problems(components, files, nil); len(got) > 0 {
				t.Errorf("%s: must not count as an include, got %v", name, got)
			}
		}
	})
}

func TestPortVariableScanFires(t *testing.T) {
	const file = "playbooks/apply/web-apply.yml"
	endpoints := []contract.Endpoint{{Name: "http", Scheme: "http", Port: 8080, PortVar: "web_port"}}
	components := []contract.Contract{svc("web", "web", file, endpoints)}
	run := func(yml string, allow map[string]string) []string {
		return portVariableProblems(t, map[string]string{file: yml}, components, allow)
	}
	for name, yml := range map[string]string{
		"a numeric default":       "- vars:\n    web_port: \"{{ web_port | default(8080) }}\"\n",
		"a quoted default":        "- vars:\n    web_port: \"{{ web_port | default('8080') }}\"\n",
		"a default with true":     "- vars:\n    web_port: \"{{ web_port | default('8080', true) }}\"\n",
		"a literal play variable": "- vars:\n    web_port: 8080\n",
	} {
		t.Run("passes: "+name, func(t *testing.T) {
			if got := run(yml, nil); len(got) > 0 {
				t.Fatalf("must pass, got %v", got)
			}
		})
	}
	t.Run("fires: a different default", func(t *testing.T) {
		containsAll(t, run("- vars:\n    web_port: \"{{ web_port | default(9090) }}\"\n", nil), "contract port 8080", "to 9090")
	})
	t.Run("fires: a different literal", func(t *testing.T) {
		containsAll(t, run("- vars:\n    web_port: 9090\n", nil), "to 9090")
	})
	t.Run("fires: no default anywhere", func(t *testing.T) {
		containsAll(t, run("- vars:\n    other: 1\n", nil), "no playbook of the component gives web_port a default")
	})
	t.Run("fires: one agreeing and one disagreeing default", func(t *testing.T) {
		containsAll(t, run("- vars:\n    a: \"{{ web_port | default(8080) }}\"\n    b: \"{{ web_port | default(8081) }}\"\n", nil), "to 8081")
	})
	t.Run("the allowlist silences exactly its entry", func(t *testing.T) {
		if got := run("- vars:\n    other: 1\n", map[string]string{"web http": "reason"}); len(got) > 0 {
			t.Fatalf("%v", got)
		}
		if got := run("- vars:\n    other: 1\n", map[string]string{"web other": "reason"}); len(got) == 0 {
			t.Fatal("an entry for another endpoint must not silence this one")
		}
	})
	t.Run("a default in another component's playbook does not count", func(t *testing.T) {
		files := map[string]string{file: "- vars:\n    other: 1\n", "playbooks/apply/other-apply.yml": "- vars:\n    web_port: \"{{ web_port | default(8080) }}\"\n"}
		comps := append([]contract.Contract{}, components...)
		comps = append(comps, svc("other", "other", "playbooks/apply/other-apply.yml", nil))
		containsAll(t, portVariableProblems(t, files, comps, nil), "no playbook of the component gives web_port a default")
	})
}

func TestAllowlistRatchetCountsOnlyLiveEntries(t *testing.T) {
	// An entry whose problem no longer exists is reported by the repo test; here the
	// scan itself must not report a problem the entry silences when the scan is run
	// without the allowlist, or the ratchet could never tell the two apart.
	const file = "playbooks/apply/web-apply.yml"
	components := []contract.Contract{svc("web", "web", file, nil)}
	files := map[string]string{file: "- hosts: web\n  tasks:\n    - ansible.builtin.debug:\n        msg: \"{{ groups['db'] }}\"\n"}
	components = append(components, svc("db", "db", "playbooks/apply/db-apply.yml", nil))
	without := groupReferenceProblems(t, files, components, map[string]string{})
	with := groupReferenceProblems(t, files, components, map[string]string{file + " db": "reason"})
	if len(without) != 1 || len(with) != 0 {
		t.Fatalf("without=%v with=%v", without, with)
	}
}
