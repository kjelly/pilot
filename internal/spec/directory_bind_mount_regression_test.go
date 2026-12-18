package spec

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// kjelly/pilot#611, AGENTS.md 4.5 point 13 and 5.10. tasks/container-file-mount-drift.yml compares
// what a running container sees with the host for every SINGLE-FILE bind mount; it skips
// directories, because a file renamed into a mounted directory is visible at once. "Visible" is
// not "used": a program that reads a file only when it starts (Thanos reads ca_file once; Grafana
// reads its provisioning files when it boots) keeps the old content until something restarts it,
// and nothing here does. #611 shipped a CA directory mount whose comment said it avoided the
// inode problem, and a CA rotation then restarted nobody.
//
// So every read-only DIRECTORY bind mount in playbooks/apply/** must say how a change of its
// content reaches the program, in readOnlyDirMountAllowlist below, and the entry is deleted when
// the mount is. The classification is the one TestRegression_FileMountedContainersRestartOnStaleMounts
// uses: a container path with a file extension is a file mount (checked there), anything else is a
// directory.

// grafanaFollowUpIssue is the issue for Grafana's provisioning directories. Whether Grafana
// re-reads them on its own, or only when it starts, has not been measured: the restart
// condition there is only the render task's `is changed`, which is the same shape as the gap
// the s3-ca entries above close. The issue asks for the measurement and for the fix or the
// corrected reason.
const grafanaFollowUpIssue = 631

type dirMountAllowance struct {
	count    int      // how many containers of that file mount it (every one is covered by the entry)
	how      string   // what makes a change of the directory's content take effect
	tests    []string // tests in this package that prove `how` (each must exist)
	followUp bool     // the content is NOT picked up today; issue is the tracking issue
	issue    int
}

var readOnlyDirMountAllowlist = map[string]dirMountAllowance{
	"playbooks/apply/prometheus-apply.yml::/etc/thanos/s3-ca": {
		count: 1,
		how: "Thanos reads the CA once, at start. The CA's sha256 is the first line of objstore.yml, a single-file mount " +
			"that container-file-mount-drift.yml covers, so a rotated CA gives objstore.yml new content and the Sidecar restarts",
		tests: []string{
			"TestRegression_ThanosObjstoreFingerprintFollowsTheCA",
			"TestRegression_ThanosObjstoreCARotationChangesObjstoreOnAHostWithBothRoles",
			"TestRegression_ThanosCARotationRestartsTheContainerAfterASkippedRun",
		},
	},
	"playbooks/apply/thanos-query-apply.yml::/etc/thanos/s3-ca": {
		count: 2,
		how: "same as prometheus-apply.yml: the Store and the Compactor mount the same objstore.yml, which carries the CA's " +
			"sha256; a host that runs both roles is covered because the drift check compares the container's file with the host's, " +
			"not this run's render result",
		tests: []string{
			"TestRegression_ThanosObjstoreFingerprintFollowsTheCA",
			"TestRegression_ThanosObjstoreCARotationChangesObjstoreOnAHostWithBothRoles",
			"TestRegression_ThanosCARotationRestartsTheContainerAfterASkippedRun",
		},
	},
	"playbooks/apply/dashboard-apply.yml::/etc/grafana/provisioning": {
		count:    1,
		how:      "NOT verified: Grafana may read its provisioning files only when it boots, and the restart condition is only the render task's `is changed` (follow-up issue)",
		followUp: true, issue: grafanaFollowUpIssue,
	},
	"playbooks/apply/dashboard-apply.yml::/etc/grafana/dashboards-json": {
		count:    1,
		how:      "NOT verified: dashboard JSON may be polled by the provisioner (updateIntervalSeconds) while the provider definitions that point at it are read at boot (follow-up issue)",
		followUp: true, issue: grafanaFollowUpIssue,
	},
	"playbooks/apply/prometheus-apply.yml::prometheus_targets_container_dir": {
		count: 1,
		how:   "file_sd re-reads the target files when they change (and every refresh_interval); no restart is needed",
	},
	"playbooks/apply/prometheus-apply.yml::monitoring_secrets_container_dir": {
		count: 1,
		how:   "basic_auth password_file is read by Prometheus when it uses the credential, not only at start; no restart is needed",
	},
	"playbooks/apply/log-shipping-apply.yml::siem_log_root_effective": {
		count: 1,
		how:   "log data that Promtail tails continuously, not configuration read at start",
	},
	"playbooks/apply/log-shipping-apply.yml::siem_log_root_wazuh_detected": {
		count: 1,
		how:   "log data that Promtail tails continuously, not configuration read at start",
	},
}

var (
	// A literal fragment of a Jinja volumes expression that ends in :ro. The container path is the
	// text after the last ":/" up to ":ro"; a bare ':ro' means the container path is a variable.
	dirMountLiteral = regexp.MustCompile(`(['"])([^'"]*?):ro['"]`)
	// `<variable> ~ ':ro'` or `<variable> + ':ro'`: the container path comes from a variable.
	dirMountVariable = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*[~+]\s*['"]:ro['"]`)
	// A volumes list item / literal: <source>:<container path>:ro.
	dirMountItem = regexp.MustCompile(`:(/[^:'"\s]*):ro$`)
)

// readOnlyDirMounts returns the container-side identifier of every read-only directory bind mount
// of one docker_container task: the container path when it is written out, the variable that holds
// it when it is not. A container path or variable that names a file is left to the single-file lint.
func readOnlyDirMounts(args map[string]any) []string {
	var out []string
	add := func(dest string) {
		if dest == "" || singleFileMount.MatchString(":"+dest+":ro\"") || regexp.MustCompile(`_(path|file)$`).MatchString(dest) {
			return
		}
		out = append(out, dest)
	}
	switch v := args["volumes"].(type) {
	case []any:
		for _, item := range v {
			s, _ := item.(string)
			if m := dirMountItem.FindStringSubmatch(strings.TrimSpace(s)); m != nil {
				add(m[1])
				continue
			}
			if strings.HasSuffix(strings.TrimSpace(s), ":ro") {
				out = append(out, "UNPARSED:"+s) // a read-only mount this lint cannot read: make it readable
			}
		}
	case string:
		for _, m := range dirMountLiteral.FindAllStringSubmatch(v, -1) {
			if dest := dirMountItem.FindStringSubmatch(m[2] + ":ro"); dest != nil {
				add(dest[1])
			}
		}
		for _, m := range dirMountVariable.FindAllStringSubmatch(v, -1) {
			add(m[1])
		}
	}
	return out
}

// readOnlyDirMountSites counts read-only directory mounts per "<file>::<container path or variable>".
func readOnlyDirMountSites(doc any, file string) map[string]int {
	sites := map[string]int{}
	collect := func(list any) {
		walkTaskTree(list, nil, func(task map[string]any, _ []string) {
			args := dockerContainerArgs(task)
			if args == nil {
				return
			}
			if state, _ := args["state"].(string); state == "absent" || state == "stopped" {
				return
			}
			for _, dest := range readOnlyDirMounts(args) {
				sites[file+"::"+dest]++
			}
		})
	}
	plays, _ := doc.([]any)
	if len(plays) > 0 {
		if first, ok := plays[0].(map[string]any); ok {
			if _, isPlay := first["hosts"]; !isPlay {
				collect(plays) // a task file
			}
		}
	}
	for _, p := range plays {
		play, _ := p.(map[string]any)
		if _, ok := play["hosts"]; !ok {
			continue
		}
		for _, section := range []string{"pre_tasks", "tasks", "post_tasks", "handlers"} {
			collect(play[section])
		}
	}
	return sites
}

// dirMountProblems compares the sites found with the allowlist. Every site must be registered
// with the right count, every entry must still be in use, say how the content takes effect, and
// point at tests that exist.
func dirMountProblems(found map[string]int, allow map[string]dirMountAllowance, testNames map[string]bool) []string {
	var problems []string
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		entry, ok := allow[k]
		switch {
		case strings.Contains(k, "UNPARSED:"):
			problems = append(problems, fmt.Sprintf("%s: a read-only bind mount this lint cannot read; write it as <source>:<container path>:ro", k))
		case !ok:
			problems = append(problems, fmt.Sprintf("%s: read-only DIRECTORY bind mount with no entry in readOnlyDirMountAllowlist. "+
				"container-file-mount-drift.yml skips directories, so say what makes a change of its content take effect "+
				"(a program that reads the file only at start needs a restart: put a fingerprint of the content in a single-file mount)", k))
		case entry.count != found[k]:
			problems = append(problems, fmt.Sprintf("%s: %d such mounts, the entry covers %d", k, found[k], entry.count))
		}
	}
	names := make([]string, 0, len(allow))
	for k := range allow {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		entry := allow[k]
		if found[k] == 0 {
			problems = append(problems, fmt.Sprintf("%s: stale allowlist entry (no such mount any more); delete it", k))
		}
		if strings.TrimSpace(entry.how) == "" {
			problems = append(problems, fmt.Sprintf("%s: entry does not say how the content takes effect", k))
		}
		if !entry.followUp && len(entry.tests) == 0 && !strings.Contains(entry.how, "no restart is needed") && !strings.Contains(entry.how, "not configuration") {
			problems = append(problems, fmt.Sprintf("%s: entry names neither a test that proves it nor a reason no restart is needed", k))
		}
		if entry.followUp && entry.issue <= 0 {
			problems = append(problems, fmt.Sprintf("%s: a follow-up entry needs its tracking issue number", k))
		}
		for _, name := range entry.tests {
			if !testNames[name] {
				problems = append(problems, fmt.Sprintf("%s: names test %s, which does not exist", k, name))
			}
		}
	}
	return problems
}

// specTestNames lists the Test functions of this package.
func specTestNames(t *testing.T) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^func (Test\w+)\(`)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
			names[m[1]] = true
		}
	}
	return names
}

func TestRegression_DirectoryBindMountsDeclareHowTheirContentRestarts(t *testing.T) {
	found := map[string]int{}
	for _, path := range playbookFiles(t) {
		rel := strings.TrimPrefix(path, "../../")
		if !strings.HasPrefix(rel, "playbooks/apply/") {
			continue
		}
		for k, n := range readOnlyDirMountSites(loadYAML(t, path), rel) {
			found[k] += n
		}
	}
	// playbooks/apply has about ten read-only directory mounts; none found means the detection broke.
	if len(found) < 6 {
		t.Fatalf("found only %d read-only directory bind mounts (%v); the detection is broken", len(found), found)
	}
	for _, p := range dirMountProblems(found, readOnlyDirMountAllowlist, specTestNames(t)) {
		t.Error(p)
	}
}

// The lint has to fire on the shape that shipped in #611 and let the shapes it is not about through.
func TestDirectoryBindMountLintFires(t *testing.T) {
	const file = "playbooks/apply/x.yml"
	sites := func(yamlText string) map[string]int {
		var doc any
		if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
			t.Fatal(err)
		}
		return readOnlyDirMountSites(doc, file)
	}
	for _, tc := range []struct {
		name string
		yaml string
		want map[string]int
	}{
		{"a read-only directory in a volumes list (the #611 shape)", `
- hosts: all
  tasks:
    - community.docker.docker_container:
        name: thanos
        volumes:
          - "{{ cfg }}/objstore.yml:/etc/thanos/objstore.yml:ro"
          - "{{ cfg }}/s3-ca:/etc/thanos/s3-ca:ro"
          - "{{ data }}:/var/lib/thanos"
`, map[string]int{file + "::/etc/thanos/s3-ca": 1}},
		{"two containers mounting the same directory", `
- hosts: all
  tasks:
    - block:
        - community.docker.docker_container:
            name: a
            volumes: ["/h/ca:/etc/ca:ro"]
        - community.docker.docker_container:
            name: b
            volumes: ["/h/ca:/etc/ca:ro"]
`, map[string]int{file + "::/etc/ca": 2}},
		{"a directory inside a Jinja volumes expression, container path written out", `
- hosts: all
  tasks:
    - community.docker.docker_container:
        name: prom
        volumes: >-
          {{ [ cfg ~ '/prometheus.yml:/etc/prometheus/prometheus.yml:ro', data ~ ':/prometheus' ]
             + ([ cfg ~ '/rules:/etc/prometheus/rules:ro'] if rules else []) }}
`, map[string]int{file + "::/etc/prometheus/rules": 1}},
		{"a directory whose container path is a variable", `
- hosts: all
  tasks:
    - community.docker.docker_container:
        name: prom
        volumes: >-
          {{ [ cfg ~ '/p.yml:/etc/p.yml:ro' ]
             + ([targets_host_dir ~ ':' ~ targets_container_dir ~ ':ro'] if targets else []) }}
`, map[string]int{file + "::targets_container_dir": 1}},
		{"single files are the other lint's business", `
- hosts: all
  tasks:
    - community.docker.docker_container:
        name: prom
        volumes:
          - "{{ cfg }}/prometheus.yml:/etc/prometheus/prometheus.yml:ro"
          - "{{ cfg }}/auth:/etc/auth.d/password:rw"
`, map[string]int{}},
		{"a file whose container path is a variable named ..._path", `
- hosts: all
  tasks:
    - community.docker.docker_container:
        name: prom
        volumes: >-
          {{ ([pw_host_path ~ ':' ~ pw_container_path ~ ':ro'] if pw else []) }}
`, map[string]int{}},
		{"read-write directories are data, not configuration", `
- hosts: all
  tasks:
    - community.docker.docker_container:
        name: x
        volumes: ["/data:/var/lib/x", "/logs:/var/log/x:rw"]
`, map[string]int{}},
		{"a read-only mount the lint cannot read is reported, not skipped", `
- hosts: all
  tasks:
    - community.docker.docker_container:
        name: x
        volumes: ["weird-without-a-container-path:ro"]
`, map[string]int{file + "::UNPARSED:weird-without-a-container-path:ro": 1}},
		{"a removed container is not a mount", `
- hosts: all
  tasks:
    - community.docker.docker_container:
        name: x
        state: absent
        volumes: ["/h/ca:/etc/ca:ro"]
`, map[string]int{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := sites(tc.yaml)
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("found %v, want %v", got, tc.want)
			}
		})
	}
}

// The allowlist is a ratchet: unregistered mounts, a wrong count, an entry whose mount is gone, an
// entry without a reason and one that cites a test that does not exist all fail.
func TestDirectoryBindMountAllowlistChecksFire(t *testing.T) {
	tests := map[string]bool{"TestReal": true}
	ok := dirMountAllowance{count: 1, how: "restarts", tests: []string{"TestReal"}}
	for _, tc := range []struct {
		name  string
		found map[string]int
		allow map[string]dirMountAllowance
		want  string // substring of the one expected problem; "" = clean
	}{
		{"registered", map[string]int{"f::/a": 1}, map[string]dirMountAllowance{"f::/a": ok}, ""},
		{"not registered", map[string]int{"f::/a": 1}, nil, "no entry in readOnlyDirMountAllowlist"},
		{"wrong count", map[string]int{"f::/a": 2}, map[string]dirMountAllowance{"f::/a": ok}, "the entry covers 1"},
		{"stale entry", nil, map[string]dirMountAllowance{"f::/a": ok}, "stale allowlist entry"},
		{"no reason", map[string]int{"f::/a": 1}, map[string]dirMountAllowance{"f::/a": {count: 1, tests: []string{"TestReal"}}}, "does not say how"},
		{"no proof", map[string]int{"f::/a": 1}, map[string]dirMountAllowance{"f::/a": {count: 1, how: "magic"}}, "names neither a test"},
		{"test that does not exist", map[string]int{"f::/a": 1}, map[string]dirMountAllowance{"f::/a": {count: 1, how: "x", tests: []string{"TestGone"}}}, "which does not exist"},
		{"follow-up needs no test", map[string]int{"f::/a": 1}, map[string]dirMountAllowance{"f::/a": {count: 1, how: "boot only", followUp: true, issue: 1}}, ""},
		{"follow-up without an issue", map[string]int{"f::/a": 1}, map[string]dirMountAllowance{"f::/a": {count: 1, how: "boot only", followUp: true}}, "needs its tracking issue number"},
		{"unparsed mount", map[string]int{"f::UNPARSED:x:ro": 1}, map[string]dirMountAllowance{"f::UNPARSED:x:ro": ok}, "cannot read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			problems := dirMountProblems(tc.found, tc.allow, tests)
			joined := strings.Join(problems, "\n")
			switch {
			case tc.want == "" && len(problems) != 0:
				t.Fatalf("unexpected problems: %s", joined)
			case tc.want != "" && !strings.Contains(joined, tc.want):
				t.Fatalf("want a problem containing %q, got %q", tc.want, joined)
			}
		})
	}
}
