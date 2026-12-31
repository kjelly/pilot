package hostfirewall

// Repo-wide guards for the flow table (kjelly/pilot#660). The firewall opens what
// the contracts declare, so the contracts have to be complete. Scans read
// playbooks/apply and the contracts and fail when a playbook does something the
// contracts do not say:
//
//   - published container ports: every docker_container port is a declared
//     endpoint of the component whose playbook publishes it, with the same port
//     and protocol, and a port that comes from a variable is that endpoint's
//     portVar or a literal the playbook itself defines;
//   - native listeners (listeners_test.go): every listener an apply playbook, task
//     file or template writes for a daemon it installs (config keys, command line
//     flags, nginx, rsyslog inputs, systemd sockets, sshd) is a declared endpoint of
//     the component that owns the file, with the same protocol, and a port from an
//     input of the component is that endpoint's portVar;
//   - cross-role group references: a playbook that reads another role's group
//     (groups['x'], groups.get('x'), or a variable naming a group) is a consumer
//     of that role, so the contract says it connects to it: a providerEndpoint
//     dependency, a binding or a connects entry (a sameHosts or planOnly dependency
//     is placement, not a connection, and does not count);
//   - port variables: an endpoint's portVar default, the contract's port and the
//     playbook's own `default(N)` are one number.
//
// What none of them can see: a connection built from a URL variable (loki_url,
// an S3 endpoint the operator typed), a callback configured by hand on the provider
// (Keycloak's Backchannel logout URL, an Alertmanager receiver), a peer a playbook looks
// up at run time (a host name an inventory variable or a DNS answer picks), a value an
// `-e` override moves (kc_monitor_port, login_probe_ssh_port), a daemon the playbook
// installs natively whose port lives in its package (rsyslog 514, node_exporter 9100,
// unbound 53, chrony 123, sshd 22), a listener written in a script or data file under
// playbooks/apply/files, and the ports of upstream tarballs a playbook unpacks (the Wazuh
// compose file; only the three ports the migration helper names are cross-checked). Those are
// declared by hand and reviewed with the contract; docs/runbooks/host-firewall.md lists the
// same limits for operators.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/kjelly/pilot/internal/contract"
)

// ---- reading the playbooks ------------------------------------------------

// playbookFiles reads every .yml and .yaml under playbooks/apply (task files
// included) keyed by the slash path relative to the repo root.
func playbookFiles(t testing.TB, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	base := filepath.Join(root, "playbooks", "apply")
	err := filepath.WalkDir(base, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || (!strings.HasSuffix(path, ".yml") && !strings.HasSuffix(path, ".yaml")) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = string(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// walkValues calls visit for every mapping key/value pair and every scalar string
// of a decoded YAML document.
func walkPairs(node any, visit func(key string, value any)) {
	switch typed := node.(type) {
	case map[string]any:
		for key, value := range typed {
			visit(key, value)
			walkPairs(value, visit)
		}
	case []any:
		for _, item := range typed {
			walkPairs(item, visit)
		}
	}
}

func walkStrings(node any, visit func(string)) {
	switch typed := node.(type) {
	case string:
		visit(typed)
	case map[string]any:
		for _, value := range typed {
			walkStrings(value, visit)
		}
	case []any:
		for _, item := range typed {
			walkStrings(item, visit)
		}
	}
}

func decode(t testing.TB, file, text string) any {
	t.Helper()
	var doc any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	return doc
}

// includesTaskFile reports whether a string value of file includes the task file other.
// Ansible resolves an include three ways, and all three are real here: a path through
// the playbook's tasks directory (`tasks/x.yml`, `{{ playbook_dir }}/tasks/x.yml`), and a
// bare file name that a task file includes from its own directory (`file: x.yml` inside
// tasks/y.yml, which is how freeipa-dns-client-resolver.yml reaches dns-tier-endpoints.yml).
// The bare form counts only for a whole string value naming a file of the same directory:
// a word that merely appears in some text does not.
func includesTaskFile(file, other, value string) bool {
	if other == file || !strings.Contains(other, "/tasks/") {
		return false
	}
	base := filepath.Base(other)
	if value == "tasks/"+base || strings.HasSuffix(value, "/tasks/"+base) {
		return true
	}
	return value == base && filepath.Dir(file) == filepath.Dir(other)
}

// ownersOf maps a playbook (and every task file it includes, however deeply) to the
// components whose apply playbook it is. An include is a task whose file is the task
// file's path; a name in a comment does not count.
func ownersOf(t testing.TB, components []contract.Contract, files map[string]string) map[string][]contract.Contract {
	t.Helper()
	owners := map[string][]contract.Contract{}
	for _, component := range components {
		if component.Playbooks.Apply != "" {
			owners[component.Playbooks.Apply] = append(owners[component.Playbooks.Apply], component)
		}
	}
	includes := map[string][]string{} // file -> task files it includes
	for file, text := range files {
		walkStrings(decode(t, file, text), func(value string) {
			for other := range files {
				if includesTaskFile(file, other, value) {
					includes[file] = append(includes[file], other)
				}
			}
		})
	}
	for changed := true; changed; {
		changed = false
		for file, included := range includes {
			for _, task := range included {
				for _, owner := range owners[file] {
					known := false
					for _, have := range owners[task] {
						known = known || have.ID == owner.ID
					}
					if !known {
						owners[task] = append(owners[task], owner)
						changed = true
					}
				}
			}
		}
	}
	return owners
}

// ---- published container ports ---------------------------------------------

type publishedPort struct {
	File, Spec string
	Port       int
	Variable   string // the variable the host port came from, "" for a literal
	Proto      string
	Resolved   bool
}

var (
	templateToken   = regexp.MustCompile(`\{\{.*?\}\}`)
	templateVarRe   = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\|\s*default\(\s*['"]?(\d+)['"]?\s*(?:,\s*(?:true|false)\s*)?\))?\s*\}\}$`)
	defaultNumber   = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\|\s*default\(\s*['"]?(\d+)['"]?\s*(?:,\s*(?:true|false)\s*)?\)\s*\}\}`)
	dockerModules   = []string{"community.docker.docker_container", "docker_container", "ansible.builtin.docker_container"}
	groupLiteral    = regexp.MustCompile(`groups\s*(?:\[\s*['"]([A-Za-z0-9_.-]+)['"]\s*\]|\.get\(\s*['"]([A-Za-z0-9_.-]+)['"])`)
	groupVariable   = regexp.MustCompile(`groups\s*(?:\[\s*([A-Za-z_][A-Za-z0-9_]*)\s*\]|\.get\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*[,)])`)
	allDigitsString = regexp.MustCompile(`^[0-9]+$`)
	variableString  = regexp.MustCompile(`^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\|\s*default\(\s*['"]([A-Za-z0-9_.-]+)['"]\s*\)\s*\}\}$`)
)

func atoi(text string) int {
	n, _ := strconv.Atoi(text)
	return n
}

// fileNumbers collects every variable the file itself gives a number: `name: 8095`,
// `name: "8095"` (a numeric string is a number to Ansible's `| int` and to every port
// reader) and `name: "{{ name | default(8095) }}"`.
func fileNumbers(doc any) map[string]int {
	numbers := map[string]int{}
	walkPairs(doc, func(key string, value any) {
		switch typed := value.(type) {
		case int:
			numbers[key] = typed
		case string:
			if allDigitsString.MatchString(strings.TrimSpace(typed)) { // `kc_monitor_port: "7291"`
				numbers[key] = atoi(strings.TrimSpace(typed))
			} else if m := templateVarRe.FindStringSubmatch(strings.TrimSpace(typed)); m != nil && m[1] == key && m[2] != "" {
				n, _ := strconv.Atoi(m[2])
				numbers[key] = n
			}
		}
	})
	return numbers
}

// publishedPorts lists every port a docker_container task of the file publishes.
// A host port that is a variable is resolved through the file's own numbers, then
// through the portVar of a contract endpoint.
func publishedPorts(t testing.TB, file string, doc any, components []contract.Contract) []publishedPort {
	t.Helper()
	numbers := fileNumbers(doc)
	portVars := map[string]int{}
	for _, component := range components {
		for _, endpoint := range component.Endpoints {
			if endpoint.PortVar != "" {
				portVars[endpoint.PortVar] = endpoint.Port
			}
		}
	}
	var found []publishedPort
	walkPairs(doc, func(key string, value any) {
		module := false
		for _, name := range dockerModules {
			module = module || key == name
		}
		body, _ := value.(map[string]any)
		if !module || body == nil {
			return
		}
		for _, field := range []string{"ports", "published_ports"} {
			list, _ := body[field].([]any)
			for _, item := range list {
				spec := fmt.Sprint(item)
				found = append(found, parsePublished(file, spec, numbers, portVars))
			}
		}
	})
	sort.Slice(found, func(i, j int) bool { return found[i].Spec < found[j].Spec })
	return found
}

func parsePublished(file, spec string, numbers, portVars map[string]int) publishedPort {
	published := publishedPort{File: file, Spec: spec, Proto: "tcp"}
	body := spec
	if i := strings.LastIndex(body, "/"); i >= 0 && !strings.Contains(body[i:], "}") {
		published.Proto = strings.ToLower(body[i+1:])
		body = body[:i]
	}
	// {{ x }} may hold a colon; swap each template for a placeholder before splitting.
	var templates []string
	masked := templateToken.ReplaceAllStringFunc(body, func(match string) string {
		templates = append(templates, match)
		return fmt.Sprintf("\x00%d\x00", len(templates)-1)
	})
	parts := strings.Split(masked, ":")
	if len(parts) < 2 {
		return published
	}
	hostToken := parts[len(parts)-2]
	if strings.HasPrefix(hostToken, "\x00") {
		index, _ := strconv.Atoi(strings.Trim(hostToken, "\x00"))
		hostToken = templates[index]
	}
	if n, err := strconv.Atoi(strings.TrimSpace(hostToken)); err == nil {
		published.Port, published.Resolved = n, true
		return published
	}
	m := templateVarRe.FindStringSubmatch(strings.TrimSpace(hostToken))
	if m == nil {
		return published
	}
	published.Variable = m[1]
	if n, ok := numbers[m[1]]; ok {
		published.Port, published.Resolved = n, true
	} else if n, ok := portVars[m[1]]; ok {
		published.Port, published.Resolved = n, true
	} else if m[2] != "" {
		published.Port, published.Resolved = atoi(m[2]), true // the default written right in the port
	}
	return published
}

// publishedPortProblems is the scan: every published port is a declared endpoint of
// the component that owns the playbook.
func publishedPortProblems(t testing.TB, files map[string]string, components []contract.Contract, allow map[string]string) []string {
	t.Helper()
	owners := ownersOf(t, components, files)
	var problems []string
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, file := range names {
		doc := decode(t, file, files[file])
		for _, port := range publishedPorts(t, file, doc, components) {
			key := file + " " + port.Spec
			if _, ok := allow[key]; ok {
				continue
			}
			if !port.Resolved {
				problems = append(problems, fmt.Sprintf("%s publishes %q: the host port is %s, which is neither a number nor a variable the file or a contract endpoint (portVar) gives one", file, port.Spec, port.Variable))
				continue
			}
			declared := false
			var ids []string
			for _, owner := range owners[file] {
				ids = append(ids, owner.ID)
				for _, endpoint := range owner.Endpoints {
					if endpoint.Scheme != "unix" && endpoint.Port == port.Port && endpoint.Protocol() == port.Proto {
						declared = true
						if port.Variable != "" && endpoint.PortVar != port.Variable && fileNumbers(doc)[port.Variable] == 0 {
							problems = append(problems, fmt.Sprintf("%s publishes %q from variable %s, but endpoint %s.%s has no portVar %s", file, port.Spec, port.Variable, owner.ID, endpoint.Name, port.Variable))
						}
					}
				}
			}
			if !declared {
				problems = append(problems, fmt.Sprintf("%s publishes %s/%d (%q) which no endpoint of %s declares; add it to contracts/<id>.yaml endpoints with audience local, peers or users", file, port.Proto, port.Port, port.Spec, strings.Join(ids, ", ")))
			}
		}
	}
	return problems
}

// ---- cross-role group references -------------------------------------------

type groupReference struct {
	File, Role string
}

// groupReferences lists the groups a file reads: literal names and variables that
// default to a literal (in the file, or as a contract group variable).
func groupReferences(t testing.TB, file string, doc any, owners []contract.Contract) []groupReference {
	t.Helper()
	defaults := map[string]string{}
	walkPairs(doc, func(key string, value any) {
		switch typed := value.(type) {
		case string:
			if m := variableString.FindStringSubmatch(strings.TrimSpace(typed)); m != nil && m[1] == key {
				defaults[key] = m[2]
			}
		}
	})
	for _, owner := range owners {
		for _, groupVar := range owner.GroupVars {
			if text, ok := groupVar.Default.(string); ok && text != "" {
				if _, seen := defaults[groupVar.Name]; !seen {
					defaults[groupVar.Name] = text
				}
			}
		}
	}
	seen := map[string]bool{}
	var refs []groupReference
	add := func(role string) {
		if !seen[role] {
			seen[role] = true
			refs = append(refs, groupReference{File: file, Role: role})
		}
	}
	walkStrings(doc, func(text string) {
		for _, m := range groupLiteral.FindAllStringSubmatch(text, -1) {
			add(m[1] + m[2])
		}
		for _, m := range groupVariable.FindAllStringSubmatch(text, -1) {
			name := m[1] + m[2]
			if role, ok := defaults[name]; ok {
				add(role)
			} else {
				add("variable:" + name)
			}
		}
	})
	sort.Slice(refs, func(i, j int) bool { return refs[i].Role < refs[j].Role })
	return refs
}

// coveredRoles are the roles a component's contract says it connects to over the
// network: its own, and those of the providers it reaches through a providerEndpoint
// dependency, a binding or a connects entry. A sameHosts or planOnly dependency says
// where the component is placed or in what order it is applied, never that it opens a
// connection, so it does not cover a read of that role's group (a playbook that reads
// the group of a sameHosts provider connects to those hosts for nothing the contract
// states).
func coveredRoles(owner contract.Contract, byID map[string]contract.Contract) map[string]bool {
	roles := map[string]bool{owner.Role: true}
	for _, dependency := range owner.Dependencies {
		if dependency.Relation != "providerEndpoint" {
			continue
		}
		if provider, ok := byID[dependency.Component]; ok {
			roles[provider.Role] = true
		}
	}
	for _, binding := range owner.Bindings {
		if provider, ok := byID[binding.From.Component]; ok {
			roles[provider.Role] = true
		}
	}
	for _, connect := range owner.Connects {
		if provider, ok := byID[connect.Component]; ok {
			roles[provider.Role] = true
		}
	}
	return roles
}

// groupReferenceProblems is the scan: a playbook that reads the group of another
// inventory role is a consumer of it, and the contract has to say so.
func groupReferenceProblems(t testing.TB, files map[string]string, components []contract.Contract, allow map[string]string) []string {
	t.Helper()
	byID := map[string]contract.Contract{}
	inventoryRoles := map[string]bool{}
	for _, component := range components {
		byID[component.ID] = component
		if component.Role != "all" { // the pseudo role every host is in, not a group of hosts that serve something
			inventoryRoles[component.Role] = true
		}
	}
	owners := ownersOf(t, components, files)
	var problems []string
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, file := range names {
		if len(owners[file]) == 0 {
			continue
		}
		doc := decode(t, file, files[file])
		for _, ref := range groupReferences(t, file, doc, owners[file]) {
			if strings.HasPrefix(ref.Role, "variable:") {
				if _, ok := allow[file+" "+ref.Role]; !ok {
					problems = append(problems, fmt.Sprintf("%s reads the group named by variable %s, which has no literal default the scan can read; resolve it or list it with a reason", file, strings.TrimPrefix(ref.Role, "variable:")))
				}
				continue
			}
			if !inventoryRoles[ref.Role] {
				continue // an environment group (prod, staging) or a pseudo group, not an inventory role
			}
			if _, ok := allow[file+" "+ref.Role]; ok {
				continue
			}
			// A task file is read by every playbook that includes it: each one must say so.
			var missing []string
			for _, owner := range owners[file] {
				if !coveredRoles(owner, byID)[ref.Role] {
					missing = append(missing, owner.ID)
				}
			}
			if len(missing) > 0 {
				sort.Strings(missing)
				problems = append(problems, fmt.Sprintf("%s reads group %s, but the contract of %s does not depend on, bind to or connect to a component with role %s; declare it (dependencies, bindings or connects) or list the file and role with a reason", file, ref.Role, strings.Join(missing, ", "), ref.Role))
			}
		}
	}
	return problems
}

// ---- port variables --------------------------------------------------------

// portVariableProblems: an endpoint's portVar default is its port (the contract
// validator checks that), and every `default(N)` a playbook gives the variable is
// that port too, with at least one default to compare against.
func portVariableProblems(t testing.TB, files map[string]string, components []contract.Contract, allow map[string]string) []string {
	t.Helper()
	owners := ownersOf(t, components, files)
	var problems []string
	for _, component := range components {
		for _, endpoint := range component.Endpoints {
			if endpoint.PortVar == "" {
				continue
			}
			defaults := map[int][]string{}
			for file, text := range files {
				owned := false
				for _, owner := range owners[file] {
					owned = owned || owner.ID == component.ID
				}
				if !owned {
					continue
				}
				for _, m := range defaultNumber.FindAllStringSubmatch(text, -1) {
					if m[1] == endpoint.PortVar {
						n, _ := strconv.Atoi(m[2])
						defaults[n] = append(defaults[n], file)
					}
				}
				for variable, n := range fileNumbers(decode(t, file, text)) {
					if variable == endpoint.PortVar {
						defaults[n] = append(defaults[n], file)
					}
				}
			}
			key := component.ID + " " + endpoint.Name
			if _, ok := allow[key]; ok {
				continue
			}
			if len(defaults) == 0 {
				problems = append(problems, fmt.Sprintf("%s endpoint %s: no playbook of the component gives %s a default, so the contract port %d cannot be checked; add `default(%d)` where the playbook reads it or list the endpoint with a reason", component.ID, endpoint.Name, endpoint.PortVar, endpoint.Port, endpoint.Port))
			}
			for n, where := range defaults {
				if n != endpoint.Port {
					problems = append(problems, fmt.Sprintf("%s endpoint %s: contract port %d but %v default %s to %d", component.ID, endpoint.Name, endpoint.Port, where, endpoint.PortVar, n))
				}
			}
		}
	}
	sort.Strings(problems)
	return problems
}

// ---- the repo guards ---------------------------------------------------------

// publishedPortAllowlist lists a published port the contracts deliberately do not
// declare. Empty: every published port is an endpoint.
var publishedPortAllowlist = map[string]string{}

// groupReferenceAllowlist lists a playbook's read of another role's group that is
// not a network connection of the component, with the reason. A new entry needs the
// same review as a new endpoint.
var groupReferenceAllowlist = map[string]string{
	"playbooks/apply/audit-log-forwarding-apply.yml wazuh-manager": "The forward target falls back to the wazuh-manager host only when the log-server group is empty. " +
		"The wazuh-manager contract declares no TCP syslog listener (its 514/udp is local-only: the pipeline is outbound), so nothing in the contracts says a receiver exists there; " +
		"a fleet shaped that way opens the port in the operator policy. Follow-up: decide whether that shape is still supported.",
	"playbooks/apply/freeipa-ca-trust-apply.yml freeipa-server": "Only names the CA source host, a planOnly dependency (ordering, not a connection): the CA certificate is read from that host by a delegate_to task that runs on the controller's connection " +
		"(tasks/freeipa-ca-trust.yml) and copied to the target from there; the target never connects to the FreeIPA server for it.",
	"playbooks/apply/freeipa-identity-apply.yml freeipa-client":                    "Ansible connects from the controller to the clients (delegate_to) to refresh their SSSD caches; there is no host-to-host connection to open.",
	"playbooks/apply/freeipa-identity-apply.yml freeipa-server-replica":            "Same: the controller reaches the replicas to refresh caches; no host-to-host connection.",
	"playbooks/apply/tasks/freeipa-ssh-cache-preflight.yml freeipa-client":         "Reads the clients to decide which of them the controller must reach; no host-to-host connection.",
	"playbooks/apply/tasks/freeipa-ssh-cache-preflight.yml freeipa-server-replica": "Same: replicas are listed for the controller's own connections.",
	"playbooks/apply/login-probe-apply.yml prometheus":                             "Reads the Prometheus hosts' settings and delegates from the controller to install an alert rule file there; the hosts do not connect to each other for it.",
	"playbooks/apply/tasks/dns-tier-endpoints.yml dns": "internal-endpoint-apply.yml applies the FreeIPA DNS resolver baseline (tasks/freeipa-dns-client-resolver.yml, which includes this file by its bare name) to EVERY managed host, " +
		"and the resolver sends a host's queries to the dns tier first, falling back to FreeIPA, whenever the inventory has a dns group. The consumers are therefore all hosts, which a role-based connects cannot name " +
		"(role all is not a flow source by design). freeipa-dns-client's dependency on dns covers the hosts that opt in to the resolver role; any other host's queries to the tier are an operator policy rule " +
		"(docs/verification/host-firewall.md section 1.8, not covered).",
	"playbooks/apply/prometheus-apply.yml login-probe":            "login-probe publishes its metrics through node_exporter's textfile collector on the same hosts; the scrape is host-monitoring's metrics endpoint, which prometheus already depends on.",
	"playbooks/apply/restic-backup-apply.yml restic-maintainer":   "Reads the maintainer group only to warn that a repository has none; no connection between backup members and the maintainer.",
	"playbooks/apply/tasks/restic-repositories.yml restic-backup": "seaweedfs-s3 reads the backup members' repository settings to create identities and buckets; the connection itself (members to the gateway) is restic-backup's binding to seaweedfs-s3.s3.",
}

// portVariableAllowlist lists a port variable the playbooks never give a default.
var portVariableAllowlist = map[string]string{}

func TestRegression_EveryPublishedContainerPortIsADeclaredEndpoint(t *testing.T) {
	components := loadComponents(t)
	problems := publishedPortProblems(t, playbookFiles(t, repoRoot(t)), components, publishedPortAllowlist)
	if len(problems) > 0 {
		t.Fatalf("%d published container port(s) the contracts do not declare:\n%s", len(problems), strings.Join(problems, "\n"))
	}
}

func TestRegression_EveryCrossRoleGroupReadIsAContractConnection(t *testing.T) {
	components := loadComponents(t)
	problems := groupReferenceProblems(t, playbookFiles(t, repoRoot(t)), components, groupReferenceAllowlist)
	if len(problems) > 0 {
		t.Fatalf("%d cross-role group read(s) the contracts do not declare:\n%s", len(problems), strings.Join(problems, "\n"))
	}
}

func TestRegression_PortVariablesAgreeWithTheirPlaybooks(t *testing.T) {
	components := loadComponents(t)
	problems := portVariableProblems(t, playbookFiles(t, repoRoot(t)), components, portVariableAllowlist)
	if len(problems) > 0 {
		t.Fatalf("%d port variable(s) out of step:\n%s", len(problems), strings.Join(problems, "\n"))
	}
}

// The allowlists are ratchets: an entry the scan no longer needs fails, so none
// outlives its reason.
func TestRegression_CoverageAllowlistsHoldOnlyLiveEntries(t *testing.T) {
	components := loadComponents(t)
	files := playbookFiles(t, repoRoot(t))
	for name, list := range map[string]struct {
		allow map[string]string
		scan  func(map[string]string) []string
	}{
		"published ports":  {publishedPortAllowlist, func(a map[string]string) []string { return publishedPortProblems(t, files, components, a) }},
		"group references": {groupReferenceAllowlist, func(a map[string]string) []string { return groupReferenceProblems(t, files, components, a) }},
		"port variables":   {portVariableAllowlist, func(a map[string]string) []string { return portVariableProblems(t, files, components, a) }},
	} {
		without := list.scan(map[string]string{})
		for key, reason := range list.allow {
			if strings.TrimSpace(reason) == "" {
				t.Errorf("%s allowlist entry %q has no reason", name, key)
			}
			needed := false
			for _, problem := range without {
				needed = needed || strings.Contains(problem, strings.Fields(key)[0]) && strings.Contains(problem, strings.TrimPrefix(strings.TrimPrefix(key, strings.Fields(key)[0]+" "), "variable:"))
			}
			if !needed {
				t.Errorf("%s allowlist entry %q is not needed any more; remove it", name, key)
			}
		}
	}
}

// ---- cross-check with the Wazuh migration helper -----------------------------

var serverPorts = regexp.MustCompile(`(?m)^SERVER_PORTS\s*=\s*\(([^)]*)\)`)

// The Wazuh stack is an upstream compose file the playbook rewrites, so its
// published ports are not in any docker_container task. The migration helper names
// the manager's three server ports; they must be declared on the wazuh-manager
// contract, whatever the audience.
func TestRegression_WazuhServerPortsAreDeclared(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "playbooks", "apply", "files", "wazuh-manager-migrate.py"))
	if err != nil {
		t.Fatal(err)
	}
	m := serverPorts.FindSubmatch(raw)
	if m == nil {
		t.Fatal("wazuh-manager-migrate.py no longer has a SERVER_PORTS tuple; update this cross-check")
	}
	var declared []int
	for _, component := range loadComponents(t) {
		if component.ID == "wazuh-manager" {
			for _, endpoint := range component.Endpoints {
				declared = append(declared, endpoint.Port)
			}
		}
	}
	for _, field := range strings.Split(string(m[1]), ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		port, err := strconv.Atoi(field)
		if err != nil {
			t.Fatalf("SERVER_PORTS entry %q: %v", field, err)
		}
		found := false
		for _, d := range declared {
			found = found || d == port
		}
		if !found {
			t.Errorf("wazuh-manager-migrate.py SERVER_PORTS names %d, which no wazuh-manager endpoint declares (declared: %v)", port, declared)
		}
	}
}

// TestRegression_FlowTableRolesAreInventoryRoles: a provider or consumer role that no
// contract has as its role would never match a host.
func TestRegression_FlowTableRolesAreInventoryRoles(t *testing.T) {
	components := loadComponents(t)
	roles := map[string]bool{}
	for _, component := range components {
		roles[component.Role] = true
	}
	for _, endpoint := range Build(components).Endpoints {
		for _, role := range endpoint.ProviderRoles {
			if !roles[role] {
				t.Errorf("%s: provider role %q is no contract's role", endpoint.ID, role)
			}
		}
		for _, consumer := range endpoint.Consumers {
			for _, role := range consumer.Roles {
				if !roles[role] {
					t.Errorf("%s: consumer %s role %q is no contract's role", endpoint.ID, consumer.Component, role)
				}
			}
		}
	}
}
