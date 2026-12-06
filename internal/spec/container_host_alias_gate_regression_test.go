package spec

import (
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Tests of the decisions behind the container alias mapping (issue #506) that
// need Ansible but no container: they extract the real tasks and evaluate
// them with the real ansible-playbook, all the cases of one test in a single
// run (each case is a block whose rescue reports the failure).
//
//   - Alias mode: an endpoint is "the alias" exactly when its host part IS the
//     alias. The previous predicate, `thanos_s3_alias in thanos_s3_endpoint`,
//     is a substring test: an endpoint such as
//     thanos-s3-backend.example.net:443 contains the default alias, so the
//     gate demanded a target host for an endpoint no /etc/hosts pin or
//     container mapping could ever be needed for.
//   - Prometheus and thanos-query each carry their own copy of the S3
//     predicate (they are separate playbooks run on separate hosts); the two
//     must stay the same text (AGENTS.md section 5.7).
//   - A container mapping is a Docker ExtraHosts entry, which only accepts an
//     address: the resolved target must be an IP literal before a container is
//     created from it.

type aliasModeSite struct {
	src, modeFact, aliasVar, endpointVar string
	// taskVar marks a shared task file whose copy of the predicate is a task-level
	// var (modeFact) of one task, not a set_fact of a play: the S3 consumer scan of
	// seaweedfs-s3-apply.yml asks the same question about every consumer host
	// (issue #473 review, internal/spec/seaweedfs_s3_consumers_registry_test.go).
	taskVar bool
}

// The first two entries are the S3 sites the gate and bucket tests index with
// [:2]; new copies go after them.
var aliasModeSites = []aliasModeSite{
	{src: aliasLabPlaybooks + "/prometheus-apply.yml", modeFact: "thanos_s3_alias_mode", aliasVar: "thanos_s3_alias", endpointVar: "thanos_s3_endpoint"},
	{src: aliasLabPlaybooks + "/thanos-query-apply.yml", modeFact: "thanos_s3_alias_mode", aliasVar: "thanos_s3_alias", endpointVar: "thanos_s3_endpoint"},
	{src: aliasLabPlaybooks + "/log-shipping-apply.yml", modeFact: "loki_alias_mode", aliasVar: "loki_alias", endpointVar: "loki_endpoint"},
	{src: aliasLabPlaybooks + "/tasks/seaweedfs-s3-consumers.yml", modeFact: "_alias_mode", aliasVar: "_alias", endpointVar: "_endpoint", taskVar: true},
}

// aliasModeTasks returns the tasks that set the site's alias-mode fact. For a
// taskVar site it builds one set_fact from the predicate text of the real task's
// var, so the test evaluates the production expression with the site's own
// variable names set as facts.
func aliasModeTasks(t *testing.T, site aliasModeSite) []any {
	t.Helper()
	if !site.taskVar {
		tasks := findLabTasks(t, site.src, func(task map[string]any) bool { return setsFact(task, site.modeFact) })
		if len(tasks) != 1 {
			t.Fatalf("%s: want exactly one task setting %s, found %d", site.src, site.modeFact, len(tasks))
		}
		return tasks
	}
	list, _ := loadYAML(t, site.src).([]any)
	var found []any
	for _, item := range list {
		task, _ := item.(map[string]any)
		vars, _ := task["vars"].(map[string]any)
		if expr, ok := vars[site.modeFact]; ok {
			found = append(found, map[string]any{"ansible.builtin.set_fact": map[string]any{site.modeFact: expr}})
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: want exactly one task with the var %s, found %d", site.src, site.modeFact, len(found))
	}
	return found
}

// findLabTasks returns the tasks of the first play's pre_tasks and tasks
// (blocks flattened) for which match is true, as fresh copies.
func findLabTasks(t *testing.T, src string, match func(map[string]any) bool) []any {
	t.Helper()
	plays, _ := loadYAML(t, src).([]any)
	play, _ := plays[0].(map[string]any)
	var found []any
	var walk func(list any)
	walk = func(list any) {
		items, _ := list.([]any)
		for _, item := range items {
			task, _ := item.(map[string]any)
			if task == nil {
				continue
			}
			if block, ok := task["block"]; ok {
				walk(block)
				continue
			}
			if match(task) {
				found = append(found, task)
			}
		}
	}
	walk(play["pre_tasks"])
	walk(play["tasks"])
	return found
}

func aliasTaskNamed(prefix string) func(map[string]any) bool {
	return func(task map[string]any) bool {
		name, _ := task["name"].(string)
		return strings.HasPrefix(name, prefix)
	}
}

func setsFact(task map[string]any, name string) bool {
	m := aliasTaskArgs(task, "ansible.builtin.set_fact", "set_fact")
	_, ok := m[name]
	return ok
}

func requireAnsible(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		if os.Getenv("PILOT_REQUIRE_CONTAINER_TESTS") == "1" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
}

type aliasCaseResult struct {
	ok  bool
	out string // the case's message
}

var aliasCaseRe = regexp.MustCompile(`CASE (\d+) (OK|FAILED)(?:\s*[:=]\s*([^"\n]*))?`)

// runAliasCases runs tasks once per case: the case's vars are set as facts,
// then tasks run, then a verdict is printed; a failing task is rescued and
// reported as the case's failure. report is an optional message template
// evaluated after the tasks and printed after OK.
func runAliasCases(t *testing.T, tasks []any, cases []map[string]any, report string) []aliasCaseResult {
	t.Helper()
	var all []any
	for i, vars := range cases {
		okMsg := fmt.Sprintf("CASE %d OK", i)
		if report != "" {
			okMsg += "=" + report
		}
		var block []any
		block = append(block, map[string]any{"ansible.builtin.set_fact": vars})
		block = append(block, tasks...)
		block = append(block, map[string]any{"ansible.builtin.debug": map[string]any{"msg": okMsg}})
		all = append(all, map[string]any{
			"block": block,
			"rescue": []any{map[string]any{"ansible.builtin.debug": map[string]any{
				"msg": fmt.Sprintf("CASE %d FAILED: {{ ansible_failed_result.msg | default('') | replace('\"', \"'\") | replace('\\n', ' ') }}", i),
			}}},
		})
	}
	dir := t.TempDir()
	raw, err := yaml.Marshal([]any{map[string]any{"hosts": "all", "connection": "local", "gather_facts": false, "tasks": all}})
	if err != nil {
		t.Fatal(err)
	}
	pb := filepath.Join(dir, "play.yml")
	if err := os.WriteFile(pb, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANSIBLE_LOCAL_TEMP", filepath.Join(dir, "tmp"))
	t.Setenv("ANSIBLE_REMOTE_TEMP", filepath.Join(dir, "rtmp"))
	out, err := exec.Command("ansible-playbook", "-i", "localhost,", pb).CombinedOutput()
	if err != nil {
		t.Fatalf("ansible-playbook: %v\n%s", err, out)
	}
	results := make([]aliasCaseResult, len(cases))
	for _, m := range aliasCaseRe.FindAllStringSubmatch(string(out), -1) {
		var i int
		_, _ = fmt.Sscanf(m[1], "%d", &i)
		if i < len(results) {
			results[i] = aliasCaseResult{ok: m[2] == "OK", out: strings.TrimSpace(m[3])}
		}
	}
	return results
}

func TestRegression_AliasModeFollowsTheEndpointHost(t *testing.T) {
	requireAnsible(t)
	for _, site := range aliasModeSites {
		t.Run(filepath.Base(site.src), func(t *testing.T) {
			tasks := aliasModeTasks(t, site)
			const alias = "backend-x"
			cases := []struct {
				endpoint string
				want     bool
			}{
				{alias + ":8333", true},
				{alias, true},
				{strings.ToUpper(alias) + ":8333", true},
				{alias + ".example.net:443", false}, // contains the alias, is not the alias
				{"x-" + alias + ":80", false},
				{"s3.example.net:443", false},
				{"10.1.2.3:8333", false},
				{"[::1]:8333", false},
			}
			var vars []map[string]any
			for _, tc := range cases {
				vars = append(vars, map[string]any{site.aliasVar: alias, site.endpointVar: tc.endpoint})
			}
			results := runAliasCases(t, tasks, vars, "MODE={{ "+site.modeFact+" | bool }}")
			for i, tc := range cases {
				if !results[i].ok {
					t.Errorf("endpoint %q: the task failed: %s", tc.endpoint, results[i].out)
					continue
				}
				got := results[i].out == "MODE=True"
				if !got && results[i].out != "MODE=False" {
					t.Errorf("endpoint %q: no verdict: %q", tc.endpoint, results[i].out)
				}
				if got != tc.want {
					t.Errorf("%s with alias %q and endpoint %q = %v, want %v", site.modeFact, alias, tc.endpoint, got, tc.want)
				}
			}
		})
	}
}

// aliasModeText is the alias-mode predicate of a site with its two variable
// names replaced by placeholders, so the copies in different playbooks can be
// compared as text.
func aliasModeText(t *testing.T, site aliasModeSite) string {
	t.Helper()
	tasks := aliasModeTasks(t, site)
	m := aliasTaskArgs(tasks[0].(map[string]any), "ansible.builtin.set_fact", "set_fact")
	text := strings.Join(strings.Fields(yamlText(m[site.modeFact])), " ")
	text = strings.ReplaceAll(text, site.endpointVar, "<endpoint>")
	return strings.ReplaceAll(text, site.aliasVar, "<alias>")
}

// TestRegression_S3AliasModeIsOneDefinition keeps the copies of the alias-mode
// predicate the same (the S3 one in prometheus and thanos-query, and the Loki
// one in log-shipping, which differs only in its variable names), and keeps the
// gate and the bucket step reading the fact instead of the substring test.
func TestRegression_S3AliasModeIsOneDefinition(t *testing.T) {
	var texts []string
	for _, site := range aliasModeSites {
		texts = append(texts, aliasModeText(t, site))
	}
	for _, site := range aliasModeSites[:2] {
		raw, err := os.ReadFile(site.src)
		if err != nil {
			t.Fatal(err)
		}
		if re := regexp.MustCompile(`thanos_s3_alias\s+(not\s+)?in\s+thanos_s3_endpoint`); re.Match(raw) {
			t.Errorf("%s still tests whether the alias is a substring of the endpoint; read %s", site.src, site.modeFact)
		}
		for _, prefix := range []string{"Gate: S3 destination must be resolvable", "Step: Ensure Thanos S3 bucket exists"} {
			hits := findNamedTasks(t, site.src, prefix)
			if len(hits) != 1 {
				t.Fatalf("%s: want one task named %q, found %d", site.src, prefix, len(hits))
			}
			if !strings.Contains(yamlText(hits[0]), site.modeFact) {
				t.Errorf("%s: %q does not read %s", site.src, prefix, site.modeFact)
			}
		}
	}
	if !strings.Contains(texts[0], "<endpoint>") || !strings.Contains(texts[0], "<alias>") {
		t.Fatalf("the normalised predicate lost its variables, the comparison proves nothing: %s", texts[0])
	}
	for i := 1; i < len(texts); i++ {
		if texts[i] != texts[0] {
			t.Errorf("the alias-mode definitions differ:\n%s: %s\n%s: %s",
				aliasModeSites[0].src, texts[0], aliasModeSites[i].src, texts[i])
		}
	}
}

// findNamedTasks returns the tasks and blocks (not flattened) of the first
// play whose name starts with prefix.
func findNamedTasks(t *testing.T, src, prefix string) []map[string]any {
	t.Helper()
	plays, _ := loadYAML(t, src).([]any)
	play, _ := plays[0].(map[string]any)
	var hits []map[string]any
	var walk func(any)
	walk = func(list any) {
		items, _ := list.([]any)
		for _, item := range items {
			task, _ := item.(map[string]any)
			if task == nil {
				continue
			}
			if name, _ := task["name"].(string); strings.HasPrefix(name, prefix) {
				hits = append(hits, task)
			}
			walk(task["block"])
		}
	}
	walk(play["pre_tasks"])
	walk(play["tasks"])
	return hits
}

// TestRegression_S3DestinationGateFollowsTheAliasMode evaluates each
// playbook's own gate with the alias-mode fact in front of it.
func TestRegression_S3DestinationGateFollowsTheAliasMode(t *testing.T) {
	requireAnsible(t)
	for _, site := range aliasModeSites[:2] {
		t.Run(filepath.Base(site.src), func(t *testing.T) {
			gates := findLabTasks(t, site.src, aliasTaskNamed("Gate: S3 destination must be resolvable"))
			if len(gates) != 1 {
				t.Fatalf("%s: want one S3 destination gate, found %d", site.src, len(gates))
			}
			// The mode fact is defined next to it in the fixed playbooks; the
			// unmodified ones have none, and the gate carries the test inline.
			mode := findLabTasks(t, site.src, func(task map[string]any) bool { return setsFact(task, site.modeFact) })
			tasks := append(append([]any{}, mode...), gates...)
			const alias = "thanos-s3-backend"
			cases := []struct {
				name, endpoint, target string
				pass                   bool
			}{
				{"alias endpoint with no target host", alias + ":8333", "", false},
				{"alias endpoint with a target host", alias + ":8333", "10.0.0.5", true},
				{"endpoint that only contains the alias, no target host", alias + ".example.net:443", "", true},
				{"external endpoint, no target host", "s3.example.net:443", "", true},
			}
			var vars []map[string]any
			for _, tc := range cases {
				vars = append(vars, map[string]any{site.aliasVar: alias, site.endpointVar: tc.endpoint, "thanos_s3_target_host": tc.target})
			}
			results := runAliasCases(t, tasks, vars, "")
			for i, tc := range cases {
				switch {
				case tc.pass && !results[i].ok:
					t.Errorf("%s: the gate refused a destination that needs no mapping: %s", tc.name, results[i].out)
				case !tc.pass && (results[i].ok || !strings.Contains(results[i].out, "thanos_s3_target_host is empty")):
					t.Errorf("%s: the gate must refuse it with its own message (ok=%v): %s", tc.name, results[i].ok, results[i].out)
				}
			}
		})
	}
}

// containerAliasIPCases is the table both the real-Ansible gate test and the
// regex differential test read.
//
// Loopback is accepted on purpose: the repo's own single-VM runs set
// thanos_s3_target_host / alertmanager_target_host to 127.0.0.1 (the
// docs/evidence/prometheus records, docs/runbooks/snmp-monitoring-registry.md),
// and a pin to the host's own loopback is the same thing the host resolver
// already answered before this change. A container whose alias points at its
// own loopback is caught where it can be seen, by the rows that ask the
// container's peer: prometheus C25 (Alertmanager received the Watchdog) and
// thanos-query C14 (the Compactor reached the bucket). The unspecified address
// is refused: it is never a destination.
var containerAliasIPCases = []struct {
	ip   string
	pass bool
}{
	{"10.1.2.3", true},
	{"172.19.0.1", true},
	{"255.255.255.255", true},
	{"127.0.0.1", true}, // loopback: accepted, see above
	{"127.1.2.3", true},
	{"::1", true},
	{"2001:db8::5", true},
	{"2001:db8::1", true},
	{"2001:DB8::1", true},
	{"fe80::1", true},
	{"1:2:3:4:5:6:7:8", true},
	{"1:2:3:4:5:6:7::", true},
	{"::2", true},
	{"1::", true},
	{"host.example.net", false},
	{"", false},
	{"10.1.2", false},
	{"10.1.2.3.4", false},
	{"300.1.1.1", false},
	{"01.2.3.4", false},
	{"10.1.2.3 evil", false},
	{" 10.1.2.3", false},
	{"10.1.2.3 ", false},
	{"10.1.2.3\n", false}, // a trailing newline: `$` alone would let it through
	{"::1\n", false},
	{"0.0.0.0", false}, // unspecified
	{"::", false},
	{"0:0:0:0:0:0:0:0", false},
	{"::0", false},
	{"0::", false},
	{"1:2:3", false}, // two colons, but neither eight groups nor a `::`
	{":::", false},
	{"1:::2", false},
	{"1::2::3", false},
	{"12345::1", false},
	{"1:2:3:4:5:6:7:8:9", false},
	{"1:2:3:4:5:6:7:", false},
	{":1:2:3:4:5:6:7", false},
	{"1:2:3:4:5:6:7::8", false}, // `::` standing for no group at all
	{"fe80::1%eth0", false},
	{"::ffff:1.2.3.4", false}, // IPv4-embedded notation is not accepted
}

// TestRegression_ContainerAliasTargetMustBeAnIPLiteral evaluates the assert
// every playbook runs on the address it is about to hand a container as an
// ExtraHosts entry.
func TestRegression_ContainerAliasTargetMustBeAnIPLiteral(t *testing.T) {
	requireAnsible(t)
	want := map[string]int{
		aliasLabPlaybooks + "/prometheus-apply.yml":   2, // S3 and Alertmanager
		aliasLabPlaybooks + "/thanos-query-apply.yml": 1,
		aliasLabPlaybooks + "/log-shipping-apply.yml": 1,
	}
	cases := containerAliasIPCases
	for src, n := range want {
		t.Run(filepath.Base(src), func(t *testing.T) {
			asserts := findLabTasks(t, src, func(task map[string]any) bool {
				return aliasTaskArgs(task, "ansible.builtin.assert", "assert") != nil && strings.Contains(yamlText(task), "hosts_alias_resolved_ip")
			})
			if len(asserts) != n {
				t.Fatalf("%s: want %d asserts on hosts_alias_resolved_ip, found %d", src, n, len(asserts))
			}
			for _, a := range asserts {
				task := a.(map[string]any)
				name := fmt.Sprint(task["name"])
				// Run the check itself: its own gating condition is the
				// caller's business, and tags are irrelevant here.
				delete(task, "when")
				delete(task, "tags")
				var vars []map[string]any
				for _, tc := range cases {
					vars = append(vars, map[string]any{
						"hosts_alias_resolved_ip": tc.ip,
						"thanos_s3_alias":         "a", "alertmanager_alias": "a", "loki_alias": "a",
						"thanos_s3_target_host": "h", "alertmanager_target_host": "h", "loki_effective_target_host": "h",
					})
				}
				results := runAliasCases(t, []any{task}, vars, "")
				for i, tc := range cases {
					switch {
					case tc.pass && !results[i].ok:
						t.Errorf("%s: %q must be accepted: %s", name, tc.ip, results[i].out)
					case !tc.pass && results[i].ok:
						t.Errorf("%s: %q must be refused, the assert passed", name, tc.ip)
					case !tc.pass && !strings.Contains(results[i].out, "IP"):
						t.Errorf("%s: the refusal of %q does not say what is wrong: %s", name, tc.ip, results[i].out)
					}
				}
			}
		})
	}
}

// containerAliasAsserts returns every assert on hosts_alias_resolved_ip in the
// three playbooks, labelled by file and task name.
func containerAliasAsserts(t *testing.T) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, src := range []string{
		aliasLabPlaybooks + "/prometheus-apply.yml",
		aliasLabPlaybooks + "/thanos-query-apply.yml",
		aliasLabPlaybooks + "/log-shipping-apply.yml",
	} {
		for _, a := range findLabTasks(t, src, func(task map[string]any) bool {
			return aliasTaskArgs(task, "ansible.builtin.assert", "assert") != nil && strings.Contains(yamlText(task), "hosts_alias_resolved_ip")
		}) {
			task := a.(map[string]any)
			out[filepath.Base(src)+": "+fmt.Sprint(task["name"])] = task
		}
	}
	return out
}

// TestRegression_ContainerAliasTargetGateIsOneDefinition keeps the four copies
// of the IP-literal check (prometheus has two, thanos-query and log-shipping one
// each) the same text, so a fix to one cannot leave another accepting what the
// others refuse (AGENTS.md section 5.7).
func TestRegression_ContainerAliasTargetGateIsOneDefinition(t *testing.T) {
	asserts := containerAliasAsserts(t)
	if len(asserts) != 4 {
		t.Fatalf("want 4 IP-literal asserts, found %d", len(asserts))
	}
	canon := func(task map[string]any) string {
		that := yamlText(aliasTaskArgs(task, "ansible.builtin.assert", "assert")["that"])
		vars, _ := task["vars"].(map[string]any)
		return that + "\n--vars--\n" + yamlText(vars)
	}
	var firstName, first string
	for name, task := range asserts {
		if first == "" {
			firstName, first = name, canon(task)
			if !strings.Contains(first, "container_alias_ip") {
				t.Fatalf("%s: the check does not read container_alias_ip:\n%s", name, first)
			}
			continue
		}
		if got := canon(task); got != first {
			t.Errorf("%s differs from %s:\n%s\n--- vs ---\n%s", name, firstName, got, first)
		}
	}
}

// TestRegression_ContainerAliasIPRegexesAgreeWithTheStandardLibrary checks the
// two address patterns of the gate against net.ParseIP on generated strings,
// without Ansible: the real-Ansible table above fixes the verdicts the gate must
// give, this one keeps the IPv6 pattern from drifting on shapes nobody listed.
// (The patterns use no look-around, so Go's RE2 reads them as Python does.)
func TestRegression_ContainerAliasIPRegexesAgreeWithTheStandardLibrary(t *testing.T) {
	asserts := containerAliasAsserts(t)
	var text string
	for _, task := range asserts {
		text = yamlText(aliasTaskArgs(task, "ansible.builtin.assert", "assert")["that"])
		break
	}
	re := regexp.MustCompile(`regex\('([^']*)'\)`)
	var patterns []*regexp.Regexp
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		patterns = append(patterns, regexp.MustCompile(m[1]))
	}
	if len(patterns) != 4 {
		t.Fatalf("want the 4 `regex(...)` patterns of the gate (charset, IPv4, IPv6, unspecified), found %d in:\n%s", len(patterns), text)
	}
	v4, v6 := patterns[1], patterns[2]
	rng := rand.New(rand.NewSource(506))
	hexDigits := "0123456789abcdefABCDEF"
	group := func() string {
		n := rng.Intn(6) // 0..5 digits: empty and over-long groups on purpose
		b := make([]byte, n)
		for i := range b {
			b[i] = hexDigits[rng.Intn(len(hexDigits))]
		}
		return string(b)
	}
	seen := 0
	for i := 0; i < 200000; i++ {
		n := rng.Intn(11)
		parts := make([]string, n)
		for j := range parts {
			parts[j] = group()
		}
		s := strings.Join(parts, ":")
		if i%7 == 0 {
			s = strings.ReplaceAll(s, ":", "::") // make `::` common
		}
		want := strings.Contains(s, ":") && net.ParseIP(s) != nil
		if got := v6.MatchString(s); got != want {
			t.Fatalf("IPv6 pattern says %v for %q, net.ParseIP says %v", got, s, want)
		}
		if want {
			seen++
		}
	}
	if seen < 1000 {
		t.Fatalf("the generator produced only %d valid IPv6 strings; the comparison proves nothing", seen)
	}
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{"1.2.3.4", true}, {"255.255.255.255", true}, {"0.0.0.0", true}, {"256.1.1.1", false},
		{"1.2.3", false}, {"1.2.3.4.5", false}, {"01.2.3.4", false}, {"1.2.3.04", false}, {"a.b.c.d", false}, {"", false},
	} {
		if got := v4.MatchString(tc.s); got != tc.want {
			t.Errorf("IPv4 pattern says %v for %q, want %v", got, tc.s, tc.want)
		}
		if tc.want != (net.ParseIP(tc.s) != nil) {
			t.Errorf("the table says %v for %q, net.ParseIP disagrees", tc.want, tc.s)
		}
	}
}
