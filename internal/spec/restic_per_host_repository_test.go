package spec

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/kjelly/pilot/internal/execfile"
)

// Issue #473, PR 2: a restic repository per host. Which hosts share a
// repository, and the checks on that layout, come from ONE shared task file
// (playbooks/apply/tasks/restic-repositories.yml) used by restic-backup,
// restic-maintenance and seaweedfs-s3. These tests run the production tasks with
// real ansible-playbook; every gate has a case that must fire and a case that
// must not (AGENTS.md section 5.12).

// randHex returns a per-run random value for a password, key or secret. Nothing
// secret-looking is written into the repository: the values live in this
// process and in the harness's temp dir only.
func randHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// setHostVars sets inventory variables on one host of a harness run.
func setHostVars(o *resticRunOpts, host string, kv map[string]any) {
	if o.HostVars == nil {
		o.HostVars = map[string]map[string]any{}
	}
	if o.HostVars[host] == nil {
		o.HostVars[host] = map[string]any{}
	}
	for k, v := range kv {
		o.HostVars[host][k] = v
	}
}

// TestRegression_ResticRepositoryLayoutGates drives the shared gates through the
// maintenance playbook (they run before anything is installed).
func TestRegression_ResticRepositoryLayoutGates(t *testing.T) {
	t.Parallel()
	pwA, pwB := randHex(t), randHex(t)
	keyA, keyB := randHex(t), randHex(t)
	secA, secB := randHex(t), randHex(t)

	type member = map[string]any
	for _, tc := range []struct {
		name      string
		local, b  member
		wantFail  string // "" = the apply must succeed
		wantNamed string // a host the message must name
	}{
		// ---- the gates must fire ----
		{"G3: restic_repository and a prefix together", member{"restic_repository": "s3:http://s3-backup-server:8333/bkt/x", "restic_s3_prefix": "p"}, member{},
			"FATAL(restic_repository_ambiguous)", "localhost"},
		{"G3: a self-hosted repository that is only a host and port", member{"restic_repository": "s3:http://s3-backup-server:8333"}, member{},
			"FATAL(restic_repository_unparsable)", "localhost"},
		{"G3: a self-hosted repository with an empty bucket", member{"restic_repository": "s3:http://s3-backup-server:8333/"}, member{},
			"FATAL(restic_repository_unparsable)", "localhost"},
		{"G3: a prefix with a parent segment", member{"restic_s3_prefix": "a/../b"}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a prefix that is a single dot", member{"restic_s3_prefix": "."}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a prefix that is two dots", member{"restic_s3_prefix": ".."}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a prefix with a space", member{"restic_s3_prefix": "a b"}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a prefix with a wildcard", member{"restic_s3_prefix": "a*"}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a prefix ending in a wildcard segment", member{"restic_s3_prefix": "a/*"}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a prefix with a leading slash", member{"restic_s3_prefix": "/a"}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a prefix with a trailing slash", member{"restic_s3_prefix": "a/"}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a prefix with an empty segment", member{"restic_s3_prefix": "a//b"}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a prefix segment that starts with a dot", member{"restic_s3_prefix": ".hidden"}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a prefix with a backslash", member{"restic_s3_prefix": `a\b`}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a bucket with upper case and an underscore", member{"restic_s3_bucket": "Bad_Bucket"}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G3: a bucket that is too short", member{"restic_s3_bucket": "ab"}, member{}, "FATAL(restic_repository_unsafe)", "localhost"},
		{"G2: a bucket-root repository next to a prefixed one", member{}, member{"restic_s3_prefix": "x"}, "FATAL(restic_repository_layout)", "localhost"},
		{"G2: a prefix inside another prefix", member{"restic_s3_prefix": "a"}, member{"restic_s3_prefix": "a/b"}, "FATAL(restic_repository_layout)", "localhost"},
		{"G2: an explicit repository inside another's prefix", member{"restic_s3_prefix": "a"},
			member{"restic_repository": "s3:http://s3-backup-server:8333/pilot-restic-backup/a/inner"}, "FATAL(restic_repository_layout)", "localhost"},
		{"G1: one repository, two passwords", member{"restic_s3_prefix": "shared", "restic_password": pwA}, member{"restic_s3_prefix": "shared", "restic_password": pwB},
			"FATAL(restic_password_mismatch)", "host-b"},
		{"G4: one access key, two secrets", member{"restic_s3_prefix": "a", "restic_aws_access_key_id": keyA, "restic_aws_secret_access_key": secA},
			member{"restic_s3_prefix": "b", "restic_aws_access_key_id": keyA, "restic_aws_secret_access_key": secB}, "FATAL(restic_s3_key_mismatch)", "host-b"},

		// ---- the gates must NOT fire ----
		{"sibling prefixes that share a leading string (a and ab)", member{"restic_s3_prefix": "a"}, member{"restic_s3_prefix": "ab"}, "", ""},
		{"two buckets, each at its root", member{"restic_s3_bucket": "bucket-one"}, member{"restic_s3_bucket": "bucket-two"}, "", ""},
		{"the default repository on both hosts (shared, one password)", member{}, member{}, "", ""},
		{"a shared repository with the same password and the same key", member{"restic_s3_prefix": "shared", "restic_password": pwA, "restic_aws_access_key_id": keyA, "restic_aws_secret_access_key": secA},
			member{"restic_s3_prefix": "shared", "restic_password": pwA, "restic_aws_access_key_id": keyA, "restic_aws_secret_access_key": secA}, "", ""},
		{"different repositories with different passwords and keys", member{"restic_s3_prefix": "a", "restic_password": pwA, "restic_aws_access_key_id": keyA, "restic_aws_secret_access_key": secA},
			member{"restic_s3_prefix": "b", "restic_password": pwB, "restic_aws_access_key_id": keyB, "restic_aws_secret_access_key": secB}, "", ""},
		{"one key and secret over different repositories (a warning elsewhere, not a failure)", member{"restic_s3_prefix": "a", "restic_aws_access_key_id": keyA, "restic_aws_secret_access_key": secA},
			member{"restic_s3_prefix": "b", "restic_aws_access_key_id": keyA, "restic_aws_secret_access_key": secA}, "", ""},
		{"an external S3 next to a prefixed self-hosted repository", member{"restic_s3_prefix": "a"}, member{"restic_repository": "s3:https://s3.example.invalid/ext-bucket/anything"}, "", ""},
		{"the same bucket root on two different S3 servers", member{"restic_s3_target_host": "10.0.0.1"}, member{"restic_s3_target_host": "10.0.0.2"}, "", ""},
		{"a root and a prefix on two different S3 servers", member{"restic_s3_target_host": "10.0.0.1"}, member{"restic_s3_target_host": "10.0.0.2", "restic_s3_prefix": "x"}, "", ""},
		{"a nested prefix segment with dots, dashes and underscores", member{"restic_s3_prefix": "tenant_1/host-a.example"}, member{"restic_s3_bucket": "other-bucket"}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newResticHarness(t)
			opts := resticMaintenanceOpts(h)
			setHostVars(&opts, "localhost", tc.local)
			setHostVars(&opts, "host-b", tc.b)
			run := h.run(opts)

			if tc.wantFail == "" {
				if run.Failed() {
					t.Fatalf("this layout is valid, the apply must not fail: %s\n%s", run.failureMsg(), run.Raw)
				}
				return
			}
			if !run.Failed() || !strings.Contains(run.failureMsg(), tc.wantFail) {
				t.Fatalf("want a failure containing %q, got failed=%v %q", tc.wantFail, run.Failed(), run.failureMsg())
			}
			if !strings.Contains(run.failureMsg(), tc.wantNamed) {
				t.Errorf("the message must name %q: %s", tc.wantNamed, run.failureMsg())
			}
			if h.exists("usr/local/bin/pilot-restic-maintenance.sh") || h.flag("restic-maintenance.timer", "enabled") {
				t.Fatal("a gate must fail before anything is installed")
			}
			// A gate names hosts and never repeats a password, key or secret.
			for _, secret := range []string{pwA, pwB, keyA, keyB, secA, secB} {
				if strings.Contains(run.Raw, secret) {
					t.Fatalf("a gate's output must not contain a password, key or secret value:\n%s", run.Raw)
				}
			}
		})
	}
}

// resticCoverageGroup and resticCoverage are the play-level facts
// restic-backup-apply.yml derives from the shared computation, printed as JSON by
// an extra debug task.
type resticCoverageGroup struct {
	RepoKey    string   `json:"repo_key"`
	Selfhosted bool     `json:"selfhosted"`
	Bucket     string   `json:"bucket"`
	InitHost   string   `json:"init_host"`
	Hosts      []string `json:"hosts"`
}

type resticCoverage struct {
	Repository string                `json:"repository"`
	Buckets    []string              `json:"buckets"`
	Groups     []resticCoverageGroup `json:"groups"`
}

// coverage runs the production tasks that decide which repositories one
// restic-backup run covers (and therefore which buckets it creates and which
// repositories it initializes), over a play of every member host.
func coverage(t *testing.T, mutate func(o *resticRunOpts), playHosts string) resticCoverage {
	t.Helper()
	h := newResticHarness(t)
	opts := resticMaintenanceOpts(h)
	opts.Playbook = "restic-backup-apply.yml"
	opts.Groups = map[string][]string{"restic-backup": {"localhost", "host-b", "host-c"}}
	opts.HostVars = map[string]map[string]any{
		"host-b": {"ansible_connection": "local", "ansible_python_interpreter": "/usr/bin/python3"},
		"host-c": {"ansible_connection": "local", "ansible_python_interpreter": "/usr/bin/python3"},
	}
	if mutate != nil {
		mutate(&opts)
	}
	opts.OnlyTasks = []string{
		"Resolve every member's repository location", "Resolve the effective repository",
		"Reset the repositories this run covers", "Resolve the repositories and buckets this run covers",
		"Resolve the self-hosted buckets this run covers", "ZZ probe",
	}
	opts.Transform = func(play map[string]any) {
		play["hosts"] = playHosts
		tasks := play["tasks"].([]any)
		play["tasks"] = append(tasks, map[string]any{
			"name":                  "ZZ probe the coverage facts",
			"ansible.builtin.debug": map[string]any{"msg": "COVERAGE={{ {'repository': restic_repository_effective, 'buckets': restic_play_buckets, 'groups': restic_play_repo_groups} | to_json }}"},
		})
	}
	run := h.run(opts)
	if run.Failed() {
		t.Fatalf("coverage tasks failed: %s\n%s", run.failureMsg(), run.Raw)
	}
	task, ok := run.task("ZZ probe")
	if !ok {
		t.Fatalf("probe did not run:\n%s", run.Raw)
	}
	_, after, found := strings.Cut(task.Msg, "COVERAGE=")
	if !found {
		t.Fatalf("no coverage in %q", task.Msg)
	}
	var probe resticCoverage
	if err := json.Unmarshal([]byte(after), &probe); err != nil {
		t.Fatalf("parse coverage %q: %v", after, err)
	}
	return probe
}

// Each repository is created and initialized once, by one of ITS OWN members:
// the members of a shared repository are one group, a member with its own prefix
// is another, and the buckets are the union of the self-hosted ones.
func TestRegression_ResticBackupCoversEachRepositoryOnce(t *testing.T) {
	t.Parallel()
	p := coverage(t, func(o *resticRunOpts) {
		setHostVars(o, "localhost", map[string]any{"restic_s3_prefix": "shared"})
		setHostVars(o, "host-b", map[string]any{"restic_s3_prefix": "shared"})
		setHostVars(o, "host-c", map[string]any{"restic_s3_prefix": "own", "restic_s3_bucket": "second-bucket"})
	}, "restic-backup")
	if len(p.Groups) != 2 {
		t.Fatalf("want two repositories (shared by localhost+host-b, and host-c's own), got %+v", p.Groups)
	}
	var shared, own *resticCoverageGroup
	for i := range p.Groups {
		g := &p.Groups[i]
		if len(g.Hosts) == 2 {
			shared = g
		} else {
			own = g
		}
	}
	if shared == nil || own == nil {
		t.Fatalf("one two-member repository and one single-member repository expected: %+v", p.Groups)
	}
	if strings.Join(shared.Hosts, ",") != "host-b,localhost" || shared.InitHost != "host-b" {
		t.Errorf("a shared repository is initialized once, by its first member in the play: %+v", shared)
	}
	if strings.Join(own.Hosts, ",") != "host-c" || own.InitHost != "host-c" || own.Bucket != "second-bucket" {
		t.Errorf("a member with its own repository initializes it itself: %+v", own)
	}
	if strings.Join(p.Buckets, ",") != "pilot-restic-backup,second-bucket" {
		t.Errorf("the buckets to create are the union of the self-hosted ones, sorted: %v", p.Buckets)
	}
	if !strings.HasSuffix(p.Repository, "/pilot-restic-backup/shared") {
		t.Errorf("this host's repository carries its prefix: %q", p.Repository)
	}
}

// A repository is initialized from a member that is IN THIS RUN: a --limit to one
// host neither creates nor initializes the repositories of the hosts it leaves out.
func TestRegression_ResticBackupLimitCoversOnlyItsOwnRepositories(t *testing.T) {
	t.Parallel()
	p := coverage(t, func(o *resticRunOpts) {
		setHostVars(o, "localhost", map[string]any{"restic_s3_prefix": "one"})
		setHostVars(o, "host-b", map[string]any{"restic_s3_prefix": "two", "restic_s3_bucket": "other-bucket"})
		setHostVars(o, "host-c", map[string]any{"restic_s3_prefix": "one"})
	}, "localhost")
	if len(p.Groups) != 1 || strings.Join(p.Groups[0].Hosts, ",") != "localhost" || p.Groups[0].InitHost != "localhost" {
		t.Fatalf("a run limited to localhost covers localhost's repository only, initialized from localhost: %+v", p.Groups)
	}
	if strings.Join(p.Buckets, ",") != "pilot-restic-backup" {
		t.Errorf("a bucket only another host needs is not created by this run: %v", p.Buckets)
	}
}

// Without any per-host setting every member is one repository: the previous
// behavior (one bucket, one init) is what the new play-level computation yields.
func TestRegression_ResticBackupDefaultIsOneSharedRepository(t *testing.T) {
	t.Parallel()
	p := coverage(t, nil, "restic-backup")
	if len(p.Groups) != 1 || len(p.Groups[0].Hosts) != 3 || p.Groups[0].InitHost != "host-b" {
		t.Fatalf("no per-host setting: one shared repository of all three members, initialized once: %+v", p.Groups)
	}
	if strings.Join(p.Buckets, ",") != "pilot-restic-backup" {
		t.Errorf("one bucket: %v", p.Buckets)
	}
	if p.Repository != "s3:http://s3-backup-server:8333/pilot-restic-backup" {
		t.Errorf("the default repository string must not change: %q", p.Repository)
	}
}

// evalWhen evaluates an expression for each item with real ansible and reports
// which items it is true for. The expression is the production task's own `when`.
func evalWhen(t *testing.T, expr string, vars map[string]any, items []string) map[string]bool {
	t.Helper()
	dir := t.TempDir()
	vb, _ := json.Marshal(vars)
	varsPath := filepath.Join(dir, "vars.json")
	if err := os.WriteFile(varsPath, vb, 0o600); err != nil {
		t.Fatal(err)
	}
	itemsJSON, _ := json.Marshal(items)
	playPath := filepath.Join(dir, "play.yml")
	exprJSON, _ := json.Marshal(expr)
	play := "- hosts: localhost\n  gather_facts: false\n  connection: local\n  tasks:\n" +
		"    - name: probe\n      ansible.builtin.debug:\n        msg: \"hit {{ item }}\"\n" +
		"      loop: " + string(itemsJSON) + "\n      when: " + string(exprJSON) + "\n"
	if err := os.WriteFile(playPath, []byte(play), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ansible-playbook", "-i", "localhost,", playPath, "-e", "@"+varsPath)
	cmd.Env = append(os.Environ(), "ANSIBLE_STDOUT_CALLBACK=json", "ANSIBLE_NOCOLOR=1", "ANSIBLE_LOCALHOST_WARNING=False")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ansible-playbook: %v\n%s", err, out)
	}
	var cb struct {
		Plays []struct {
			Tasks []struct {
				Hosts map[string]struct {
					Results []struct {
						callbackLoopItem
						Item string `json:"item"`
					} `json:"results"`
				} `json:"hosts"`
			} `json:"tasks"`
		} `json:"plays"`
	}
	if err := json.Unmarshal(out, &cb); err != nil {
		t.Fatalf("parse: %v\n%s", err, out)
	}
	got := map[string]bool{}
	for _, p := range cb.Plays {
		for _, task := range p.Tasks {
			for _, r := range task.Hosts["localhost"].Results {
				got[r.Item] = !r.skipped()
			}
		}
	}
	return got
}

// productionTaskWhen returns the `when` of the production task with this name, as one
// expression (a list of conditions is joined with and, which is what ansible does).
func productionTaskWhen(t *testing.T, playbook, name string, index int) string {
	t.Helper()
	play := loadFirstPlay(t, playbook)
	var found []any
	for _, task := range pickTasks(play, func(n string) bool { return n == name }) {
		m := task.(map[string]any)
		switch w := m["when"].(type) {
		case string:
			found = append(found, w)
		case []any:
			if index < 0 || index >= len(w) {
				t.Fatalf("%s: %s has %d conditions, want index %d", playbook, name, len(w), index)
			}
			found = append(found, w[index])
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: want exactly one task %q with a when, got %d", playbook, name, len(found))
	}
	return strings.TrimSpace(found[0].(string))
}

// The bucket-exists test reads `s3.bucket.list`. The old test was a substring
// match, so bucket "abc" listed made bucket "ab" look created. The fixture is a
// real capture (see testdata/seaweedfs-bucket-list/README.md): the production
// expressions must say "create" for a missing bucket, also one that is only a
// prefix, a suffix or a dotted look-alike of a listed one, and "skip" for each
// listed bucket.
func TestRegression_BucketExistsTestMatchesWholeListingLines(t *testing.T) {
	t.Parallel()
	listing, err := os.ReadFile("testdata/seaweedfs-bucket-list/s3-bucket-list-4.37.stdout")
	if err != nil {
		t.Fatal(err)
	}
	items := []string{
		// listed in the capture
		"abc", "host.with.dots", "pilot-restic-backup",
		// not listed, but look like a listed one to a substring or an unescaped regex
		"ab", "bc", "pilot", "restic-backup", "hostXwithXdots", "host.with", "dots", "pilot-restic-backup-2",
	}
	wantCreate := map[string]bool{"abc": false, "host.with.dots": false, "pilot-restic-backup": false}

	for _, tc := range []struct {
		name, playbook, task string
		index                int
		listVar              string
	}{
		{"restic-backup Step 2b", "restic-backup-apply.yml", "Step 2b: create destination bucket if missing", -1, "restic_seaweedfs_bucket_list"},
		{"seaweedfs-s3 extra buckets", "seaweedfs-s3-apply.yml", "SeaweedFS — create extra S3 buckets (idempotent)", 1, "seaweedfs_bucket_list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			expr := productionTaskWhen(t, tc.playbook, tc.task, tc.index)
			vars := map[string]any{tc.listVar: map[string]any{"stdout": string(listing)}}
			// The production expression is per item: evaluate it for every candidate.
			got := evalWhen(t, expr, vars, items)
			for _, it := range items {
				want := true
				if v, listed := wantCreate[it]; listed {
					want = v
				}
				if got[it] != want {
					t.Errorf("%s: create(%q)=%v, want %v (the listing has abc, host.with.dots and pilot-restic-backup)", tc.name, it, got[it], want)
				}
			}
		})
	}
}

// C13 (restic-backup.md): the credential of a host with its own prefix must be
// refused on a path next to that prefix. The row reads the real restic output;
// the fixture is a real capture of the refusal. The row is verify-only, so this
// test runs its command text against a fake restic that answers like the real
// one in each situation.
func TestRegression_ResticBackupIsolationRowC13(t *testing.T) {
	t.Parallel()
	s, err := Parse("../../docs/verification/restic-backup.md")
	if err != nil {
		t.Fatal(err)
	}
	var command string
	for _, row := range s.Rows {
		if row.ID == "C13" {
			command = row.Command
		}
	}
	if command == "" {
		t.Fatal("C13 not found")
	}
	denied, err := os.ReadFile("testdata/restic-s3-isolation/neighbour-prefix-denied.stderr")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(denied), "Access Denied") {
		t.Fatalf("the real capture no longer contains Access Denied: %q", denied)
	}

	for _, tc := range []struct {
		name       string
		repository string
		restic     string // fake restic body (the arguments are $@)
		want       string
		called     bool // the row must ask restic about the sibling probe path
	}{
		{"a prefixed repository whose probe path is refused", "s3:http://s3-backup-server:8333/bkt/host-a",
			"cat >&2 <<'EOF'\n" + string(denied) + "EOF\nexit 1", "0", true},
		{"a prefixed repository whose probe path is readable: the identity is too wide", "s3:http://s3-backup-server:8333/bkt/host-a",
			"echo 'ID  Time  Host'; exit 0", "1", true},
		{"a prefixed repository whose probe path simply does not exist: not proof of isolation", "s3:http://s3-backup-server:8333/bkt/host-a",
			"echo 'Fatal: unable to open config file: Stat: The specified key does not exist.' >&2; echo 'Is there a repository at the following location?' >&2; exit 1", "1", true},
		{"a nested prefix is also a prefixed repository", "s3:http://s3-backup-server:8333/bkt/tenant/host-a",
			"cat >&2 <<'EOF'\n" + string(denied) + "EOF\nexit 1", "0", true},
		{"a bucket-root repository is not applicable", "s3:http://s3-backup-server:8333/bkt",
			"echo 'restic must not be called' >&2; exit 9", "0", false},
		{"an external S3 is not applicable", "s3:https://s3.example.invalid/bkt/prefix",
			"echo 'restic must not be called' >&2; exit 9", "0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			envPath := filepath.Join(dir, "restic-env")
			if err := os.WriteFile(envPath, []byte("export RESTIC_REPOSITORY='"+tc.repository+"'\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(dir, "bin")
			if err := os.MkdirAll(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			// The fake restic records the repository it was asked for, then answers.
			shim := "#!/bin/sh\necho \"$@\" >> '" + filepath.Join(dir, "restic.args") + "'\n" + tc.restic + "\n"
			if err := execfile.WriteFile(filepath.Join(bin, "restic"), []byte(shim), 0o755); err != nil {
				t.Fatal(err)
			}
			cmdText := strings.ReplaceAll(command, "/etc/pilot/restic-env", envPath)
			cmd := exec.Command("sh", "-c", cmdText)
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, runErr := cmd.Output()
			if runErr != nil {
				t.Fatalf("the row command failed to run: %v\n%s", runErr, out)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Fatalf("C13 printed %q, want %q", got, tc.want)
			}
			args, _ := os.ReadFile(filepath.Join(dir, "restic.args"))
			if tc.called && !strings.Contains(string(args), tc.repository+"-isolation-probe") {
				t.Errorf("the probe must ask for the sibling path %q, restic got %q", tc.repository+"-isolation-probe", args)
			}
			if !tc.called && len(args) > 0 {
				t.Errorf("a repository the row does not apply to must not reach restic, got %q", args)
			}
		})
	}
}

// AGENTS.md section 5.7: which hosts share a repository is ONE computation. The
// three playbooks include the shared task file and none of them keeps its own copy
// of the location logic, so they cannot disagree about it.
func TestRegression_ResticRepositoryLocationHasOneSource(t *testing.T) {
	t.Parallel()
	const shared = "file: tasks/restic-repositories.yml"
	for _, playbook := range []string{"restic-backup-apply.yml", "restic-maintenance-apply.yml", "seaweedfs-s3-apply.yml"} {
		body := mustReadResticFile(t, "../../playbooks/apply/"+playbook)
		if !strings.Contains(body, shared) {
			t.Errorf("%s must take the members' repository locations from the shared task file (%s)", playbook, shared)
		}
	}
	// What the second and third copies of the logic looked like before the
	// shared file: the maintainer's own repository key and the S3 host's own
	// reading of each member's restic_repository.
	for _, tc := range []struct{ playbook, banned string }{
		{"restic-maintenance-apply.yml", "restic_member_repo_keys"},
		{"restic-maintenance-apply.yml", "hostvars[item].restic_repository"},
		{"seaweedfs-s3-apply.yml", "hostvars[item].restic_repository"},
		{"seaweedfs-s3-apply.yml", "restic_s3_bucket | default"},
	} {
		for _, line := range strings.Split(mustReadResticFile(t, "../../playbooks/apply/"+tc.playbook), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if strings.Contains(line, tc.banned) {
				t.Errorf("%s computes a member's repository itself (%q): use restic_repo_members from the shared file: %s", tc.playbook, tc.banned, strings.TrimSpace(line))
			}
		}
	}
	// The shared file resets its accumulators first (AGENTS.md section 4.5 point 2:
	// a host in several groups includes it more than once in one site.yml run).
	shared2 := mustReadResticFile(t, "../../playbooks/apply/tasks/restic-repositories.yml")
	first := strings.Index(shared2, "restic_repo_members: []")
	loop := strings.Index(shared2, "restic_repo_members + [")
	if first < 0 || loop < 0 || first > loop {
		t.Error("the shared task file must reset restic_repo_members before it accumulates into it")
	}
}

// A fact outlives its play. restic-backup-apply.yml used to store the location it
// derived as restic_repository, the operator's own input; the next plays of a
// site.yml run (restic-maintenance, seaweedfs-s3) read hostvars[...].restic_repository
// as the explicit input and saw every member as having set both it and
// restic_s3_prefix (FATAL(restic_repository_ambiguous)). Each playbook's own tests
// ran it alone, so only a --check run of site.yml against fresh hosts found it.
// This test runs the three production plays' shared computation in ONE
// ansible-playbook run, in site.yml order, for a member that only sets a prefix.
func TestRegression_ResticSiteRunKeepsRepositoryAnInputNotADerivedFact(t *testing.T) {
	requireAnsiblePlaybook(t)
	const includeBackup = "Resolve every member's repository location and check the layout"
	picks := []struct {
		playbook string
		keep     func(name string) bool
	}{
		{"restic-backup-apply.yml", func(n string) bool {
			return n == includeBackup || n == "Resolve the effective repository from the shared computation"
		}},
		{"seaweedfs-s3-apply.yml", func(n string) bool { return n == "Resolve which restic-backup members use this S3 server" }},
		{"restic-maintenance-apply.yml", func(n string) bool { return n == includeBackup }},
	}
	var plays []map[string]any
	for _, pick := range picks {
		raw, err := os.ReadFile("../../playbooks/apply/" + pick.playbook)
		if err != nil {
			t.Fatal(err)
		}
		var file []map[string]any
		if err := yaml.Unmarshal(raw, &file); err != nil {
			t.Fatal(err)
		}
		tasks := pickTasks(file[0], pick.keep)
		if len(tasks) == 0 {
			t.Fatalf("%s: none of the shared-computation tasks was found; the test lost track of the production task names", pick.playbook)
		}
		absolutizeTaskIncludes(t, tasks)
		vars, _ := file[0]["vars"].(map[string]any)
		plays = append(plays, map[string]any{
			"name": pick.playbook, "hosts": "restic-backup", "gather_facts": false, "become": false,
			"vars": vars, "tasks": tasks,
		})
	}
	last := plays[len(plays)-1]
	last["tasks"] = append(last["tasks"].([]any), showTask([]string{"restic_repo_members"}))

	inv := map[string]any{"all": map[string]any{"children": map[string]any{
		"restic-backup": map[string]any{"hosts": map[string]any{"localhost": localHostVars()}},
	}}}
	groupVars := map[string]map[string]any{"restic-backup": {
		"restic_s3_prefix": "solo", "restic_password": randHex(t),
		"restic_aws_access_key_id": "AK" + randHex(t), "restic_aws_secret_access_key": randHex(t),
	}}
	got, failed := tryInventoryPlaysIn(t, inv, groupVars, plays)
	if failed != "" {
		t.Fatalf("a member that only sets restic_s3_prefix must pass every play of one site.yml run: %s", failed)
	}
	if !strings.Contains(string(mustJSON(t, got["restic_repo_members"])), "/pilot-restic-backup/solo") {
		t.Errorf("the repository must still be the prefixed one: %v", got["restic_repo_members"])
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// D7 (one maintainer per REPOSITORY, not per inventory): two repositories with a
// maintainer each pass the gate, and each maintainer prunes only the members of
// its own repository. The same two maintainers on ONE repository are refused.
// (A gate that counted the whole restic-maintainer group, `length == 1`, would
// refuse the first case; the existing tests only had one maintainer in the
// inventory or two on the same repository, so it went unnoticed.)
func TestRegression_ResticMaintenanceOneMaintainerPerRepository(t *testing.T) {
	t.Parallel()
	groups := func() map[string][]string {
		return map[string][]string{
			"restic-backup":     {"localhost", "alpha-2", "maint-b", "beta-2"},
			"restic-maintainer": {"localhost", "maint-b"},
		}
	}
	// Repository "a": localhost + alpha-2, repository "b": maint-b + beta-2.
	prefixes := map[string]string{"localhost": "a", "alpha-2": "a", "maint-b": "b", "beta-2": "b"}
	opts := func(h *resticHarness, host string, prefix map[string]string) resticRunOpts {
		o := resticMaintenanceOpts(h)
		o.Host = host
		o.Groups = groups()
		o.HostVars = map[string]map[string]any{}
		for member, p := range prefix {
			setHostVars(&o, member, map[string]any{"restic_s3_prefix": p})
		}
		return o
	}

	t.Run("two repositories, one maintainer each: both pass, each prunes only its own", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			maintainer, own string
			foreign         []string
		}{
			{"localhost", "alpha-2", []string{"maint-b", "beta-2"}},
			{"maint-b", "beta-2", []string{"localhost", "alpha-2"}},
		} {
			h := newResticHarness(t)
			run := h.run(opts(h, tc.maintainer, prefixes))
			if run.Failed() {
				t.Fatalf("%s: one maintainer per repository must pass the gate: %s\n%s", tc.maintainer, run.failureMsg(), run.Raw)
			}
			if strings.Contains(run.messages(), "restic_multiple_maintainers") {
				t.Fatalf("%s: the gate reported two maintainers although they are in different repositories", tc.maintainer)
			}
			script, ok := h.read("usr/local/bin/pilot-restic-maintenance.sh")
			if !ok {
				t.Fatalf("%s: the maintenance script was not rendered", tc.maintainer)
			}
			for _, want := range []string{"--host " + tc.maintainer + " ", "--host " + tc.own + " "} {
				if !strings.Contains(script, want) {
					t.Errorf("%s must prune %q:\n%s", tc.maintainer, want, script)
				}
			}
			for _, other := range tc.foreign {
				if strings.Contains(script, "--host "+other+" ") {
					t.Errorf("%s must not prune %s, a member of the other repository:\n%s", tc.maintainer, other, script)
				}
			}
			if n := strings.Count(script, "restic prune"); n != 1 {
				t.Errorf("%s: one prune of its own repository, got %d:\n%s", tc.maintainer, n, script)
			}
		}
	})

	t.Run("the same two maintainers on one repository are refused", func(t *testing.T) {
		t.Parallel()
		same := map[string]string{"localhost": "shared", "alpha-2": "shared", "maint-b": "shared", "beta-2": "shared"}
		h := newResticHarness(t)
		run := h.run(opts(h, "localhost", same))
		if !run.Failed() || !strings.Contains(run.failureMsg(), "FATAL(restic_multiple_maintainers)") {
			t.Fatalf("two maintainers of one repository: want FATAL(restic_multiple_maintainers), failed=%v %q", run.Failed(), run.failureMsg())
		}
		if h.exists("usr/local/bin/pilot-restic-maintenance.sh") {
			t.Fatal("the gate must fail before the script is rendered")
		}
	})
}

// D3 per repository: the "no maintainer" warning names the repositories that run a
// backup timer and have no maintainer, not "the inventory has no maintainer". One
// repository with a maintainer must not silence the warning for another that has
// none, and must not be named in it.
func TestRegression_ResticNoMaintainerWarningIsPerRepository(t *testing.T) {
	t.Parallel()
	const warnTask = "Warn: backups are scheduled but no restic-maintainer host will apply retention"
	run := func(t *testing.T, maintainers []string) resticRun {
		t.Helper()
		h := newResticHarness(t)
		o := resticBackupOpts(nil)
		delete(o.Extra, "restic_repository") // an explicit repository would make every host one repository
		o.Extra["restic_s3_target_host"] = "10.0.0.1"
		o.Groups = map[string][]string{
			"restic-backup":     {"localhost", "beta-2", "alpha-1", "alpha-m"},
			"restic-maintainer": maintainers,
		}
		o.HostVars = map[string]map[string]any{}
		for _, m := range []struct {
			host, prefix string
			timer        bool
		}{{"localhost", "b", true}, {"beta-2", "b", false}, {"alpha-1", "a", true}, {"alpha-m", "a", false}} {
			v := map[string]any{"restic_s3_prefix": m.prefix}
			if m.timer {
				v["restic_backup_timer_enabled"] = true
			}
			setHostVars(&o, m.host, v)
		}
		r := h.run(o)
		if r.Failed() {
			t.Fatalf("apply failed: %s\n%s", r.failureMsg(), r.Raw)
		}
		return r
	}

	t.Run("repository a is maintained, repository b is not: the warning names b only", func(t *testing.T) {
		t.Parallel()
		r := run(t, []string{"alpha-m"})
		tk, ok := r.task(warnTask)
		if !ok || tk.Skipped || !strings.Contains(tk.Msg, "WARN(restic_no_maintainer)") {
			t.Fatalf("repository b runs a timer without a maintainer: want the warning, got ok=%v skipped=%v %q", ok, tk.Skipped, tk.Msg)
		}
		for _, want := range []string{"beta-2", "localhost"} {
			if !strings.Contains(tk.Msg, want) {
				t.Errorf("the warning must name %s (repository b): %s", want, tk.Msg)
			}
		}
		for _, notWant := range []string{"alpha-1", "alpha-m"} {
			if strings.Contains(tk.Msg, notWant) {
				t.Errorf("the warning must not name %s (repository a has a maintainer): %s", notWant, tk.Msg)
			}
		}
	})

	t.Run("both repositories are maintained: no warning", func(t *testing.T) {
		t.Parallel()
		r := run(t, []string{"alpha-m", "beta-2"})
		if tk, ok := r.task(warnTask); ok && !tk.Skipped {
			t.Fatalf("every repository has a maintainer, but the warning ran: %s", tk.Msg)
		}
	})
}
