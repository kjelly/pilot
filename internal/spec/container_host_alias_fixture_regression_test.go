package spec

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The VM chain of kjelly/pilot#506 (playbooks/test/container-host-alias-chain.yml)
// starts with playbooks/test/fixtures/container-host-alias-fixtures.yml, which
// turns /etc/resolv.conf from the systemd-resolved stub symlink into a regular
// file that lists the real upstream nameservers. That is the host state in which
// Docker's embedded DNS cannot see an alias pinned only in the host /etc/hosts,
// so a fixture that quietly did nothing (or wrote through the symlink, or wrote
// a one-line file with a literal backslash-n in it) would make the whole VM run
// pass for the wrong reason. These tests run the real fixture, with real
// ansible-playbook, against scratch files through its two path variables.

const aliasFixturePath = "../../playbooks/test/fixtures/container-host-alias-fixtures.yml"

// systemd-resolved's /run/systemd/resolve/resolv.conf as it is written on a host
// that learned one upstream (comments, a nameserver line, a search line); and the
// stub /etc/resolv.conf points at (127.0.0.53 only).
const (
	aliasFixtureUpstream = "# This is /run/systemd/resolve/resolv.conf managed by man:systemd-resolved(8).\n" +
		"# Do not edit.\n\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch example.test\n"
	aliasFixtureStub = "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n" +
		"nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch example.test\n"
	aliasFixtureWant = "nameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch example.test\n"
)

var aliasFixtureRecapRe = regexp.MustCompile(`(?m)^localhost\s*:\s*ok=\d+\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)`)

type aliasFixtureRun struct {
	out                       string
	changed, failed, exitCode int
}

func runAliasFixture(t *testing.T, resolv, upstream string, check bool) aliasFixtureRun {
	t.Helper()
	// A hosts file in which this node's own name already resolves, so the runs
	// that are about resolv.conf never touch (or depend on) the real /etc/hosts.
	hosts := aliasScratchHosts(t, "127.0.0.1 localhost\n127.0.1.1 "+aliasNodeName(t)+"\n")
	return runAliasFixtureHosts(t, resolv, upstream, hosts, aliasResolveFrom(hosts), check)
}

// runAliasFixtureHosts runs the fixture against scratch files. resolveArgv is the
// command the fixture uses to ask whether the node's own name resolves (the real
// default is `getent hosts`, which cannot be pointed at a scratch file).
func runAliasFixtureHosts(t *testing.T, resolv, upstream, hosts string, resolveArgv []string, check bool) aliasFixtureRun {
	t.Helper()
	argv, err := json.Marshal(map[string]any{"container_alias_fixture_resolve_argv": resolveArgv})
	if err != nil {
		t.Fatal(err)
	}
	return runFixturePlay(t, aliasFixturePath, []string{
		"-e", "container_alias_fixture_resolv_path=" + resolv,
		"-e", "container_alias_fixture_upstream_path=" + upstream,
		"-e", "container_alias_fixture_hosts_path=" + hosts,
		"-e", string(argv)}, check)
}

// aliasNodeName is what the fixture's `hostname` task reads on this machine.
func aliasNodeName(t *testing.T) string {
	t.Helper()
	name, err := os.Hostname()
	if err != nil || name == "" {
		t.Skipf("no host name to resolve: %v", err)
	}
	return name
}

func aliasScratchHosts(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// aliasResolveFrom is a stand-in for `getent hosts <name>` that answers from a
// scratch hosts file: rc 0 when some line lists the name as a whole word.
func aliasResolveFrom(hosts string) []string {
	return []string{"sh", "-c", `grep -qE "(^|[[:space:]])$1([[:space:]]|\$)" '` + hosts + `'`, "fake-getent"}
}

// runFixturePlay runs one fixture playbook against localhost (connection local,
// no become) with real ansible-playbook and returns its PLAY RECAP row.
func runFixturePlay(t *testing.T, playbook string, extra []string, check bool) aliasFixtureRun {
	t.Helper()
	dir := t.TempDir()
	args := append([]string{"-i", "localhost,", "-c", "local", playbook,
		"-e", "target_group=all", "-e", "ansible_become=false"}, extra...)
	if check {
		args = append(args, "--check")
	}
	cmd := exec.Command("ansible-playbook", args...)
	cmd.Env = append(os.Environ(),
		"ANSIBLE_LOCAL_TEMP="+filepath.Join(dir, "tmp"),
		"ANSIBLE_REMOTE_TEMP="+filepath.Join(dir, "rtmp"),
		"ANSIBLE_HOME="+filepath.Join(dir, "home"))
	out, err := cmd.CombinedOutput()
	run := aliasFixtureRun{out: string(out)}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			run.exitCode = ee.ExitCode()
		} else {
			t.Fatal(err)
		}
	}
	m := aliasFixtureRecapRe.FindStringSubmatch(run.out)
	if m == nil {
		t.Fatalf("no PLAY RECAP row in:\n%s", run.out)
	}
	run.changed, _ = strconv.Atoi(m[1])
	run.failed, _ = strconv.Atoi(m[3])
	return run
}

func aliasFixtureScratch(t *testing.T, upstream *string) (resolv, stub, up string) {
	t.Helper()
	dir := t.TempDir()
	stub = filepath.Join(dir, "stub-resolv.conf")
	resolv = filepath.Join(dir, "resolv.conf")
	up = filepath.Join(dir, "upstream-resolv.conf")
	if err := os.WriteFile(stub, []byte(aliasFixtureStub), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("stub-resolv.conf", resolv); err != nil {
		t.Fatal(err)
	}
	if upstream != nil {
		if err := os.WriteFile(up, []byte(*upstream), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return resolv, stub, up
}

func requireRegularFile(t *testing.T, path, want string) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() {
		t.Fatalf("%s is %v, want a regular file", path, fi.Mode())
	}
	if perm := fi.Mode().Perm(); perm != 0o644 {
		t.Errorf("%s mode is %v, want 0644", path, perm)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("%s = %q, want %q (the upstream nameserver and search lines, one per line, nothing else)", path, got, want)
	}
}

func requireStillTheStubSymlink(t *testing.T, resolv, stub string) {
	t.Helper()
	fi, err := os.Lstat(resolv)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("%s is %v, want it left as the stub symlink", resolv, fi.Mode())
	}
	if got, _ := os.ReadFile(stub); string(got) != aliasFixtureStub {
		t.Fatalf("the stub file systemd-resolved owns was rewritten: %q", got)
	}
}

func TestRegression_ContainerHostAliasFixtureReplacesOnlyTheStubSymlink(t *testing.T) {
	requireAnsible(t)

	t.Run("a symlinked resolv.conf becomes a regular file naming the upstreams, and a second run changes nothing", func(t *testing.T) {
		up := aliasFixtureUpstream
		resolv, stub, upstream := aliasFixtureScratch(t, &up)

		first := runAliasFixture(t, resolv, upstream, false)
		if first.exitCode != 0 || first.failed != 0 || first.changed != 1 {
			t.Fatalf("first run: exit=%d failed=%d changed=%d, want 0/0/1:\n%s", first.exitCode, first.failed, first.changed, first.out)
		}
		requireRegularFile(t, resolv, aliasFixtureWant)
		// The stub file behind the old symlink must be exactly what it was:
		// writing through the link would corrupt systemd-resolved's own file.
		if got, _ := os.ReadFile(stub); string(got) != aliasFixtureStub {
			t.Fatalf("the stub file systemd-resolved owns was rewritten through the symlink: %q", got)
		}

		second := runAliasFixture(t, resolv, upstream, false)
		if second.exitCode != 0 || second.failed != 0 || second.changed != 0 {
			t.Fatalf("second run: exit=%d failed=%d changed=%d, want 0/0/0 (idempotent):\n%s", second.exitCode, second.failed, second.changed, second.out)
		}
		requireRegularFile(t, resolv, aliasFixtureWant)
	})

	t.Run("a resolv.conf that is already a regular file is left alone, even with no upstream list at all", func(t *testing.T) {
		dir := t.TempDir()
		resolv := filepath.Join(dir, "resolv.conf")
		const own = "nameserver 198.51.100.7\n"
		if err := os.WriteFile(resolv, []byte(own), 0o640); err != nil {
			t.Fatal(err)
		}
		before, _ := os.Stat(resolv)

		run := runAliasFixture(t, resolv, filepath.Join(dir, "does-not-exist"), false)
		if run.exitCode != 0 || run.failed != 0 || run.changed != 0 {
			t.Fatalf("exit=%d failed=%d changed=%d, want 0/0/0 on a host whose resolv.conf is not a symlink:\n%s", run.exitCode, run.failed, run.changed, run.out)
		}
		after, _ := os.Stat(resolv)
		if got, _ := os.ReadFile(resolv); string(got) != own || after.Mode().Perm() != 0o640 || !after.ModTime().Equal(before.ModTime()) {
			t.Fatalf("a regular resolv.conf was touched: content %q mode %v", got, after.Mode().Perm())
		}
	})

	t.Run("an upstream list with no real nameserver stops the fixture before it changes anything", func(t *testing.T) {
		for name, content := range map[string]*string{
			"missing":    nil,
			"empty":      aliasFixtureText(""),
			"stub only":  aliasFixtureText(aliasFixtureStub),
			"no address": aliasFixtureText("# nothing learned yet\nsearch example.test\n"),
		} {
			t.Run(name, func(t *testing.T) {
				resolv, stub, upstream := aliasFixtureScratch(t, content)
				run := runAliasFixture(t, resolv, upstream, false)
				if run.exitCode == 0 || run.failed == 0 || run.changed != 0 {
					t.Fatalf("exit=%d failed=%d changed=%d, want the run to fail with nothing changed:\n%s", run.exitCode, run.failed, run.changed, run.out)
				}
				requireStillTheStubSymlink(t, resolv, stub)
			})
		}
	})

	t.Run("--check previews the change on a symlink and does not crash or write", func(t *testing.T) {
		up := aliasFixtureUpstream
		resolv, stub, upstream := aliasFixtureScratch(t, &up)
		run := runAliasFixture(t, resolv, upstream, true)
		if run.exitCode != 0 || run.failed != 0 || run.changed != 1 {
			t.Fatalf("--check on a symlink: exit=%d failed=%d changed=%d, want 0/0/1:\n%s", run.exitCode, run.failed, run.changed, run.out)
		}
		requireStillTheStubSymlink(t, resolv, stub)

		regular := filepath.Join(t.TempDir(), "resolv.conf")
		if err := os.WriteFile(regular, []byte(aliasFixtureWant), 0o644); err != nil {
			t.Fatal(err)
		}
		if run := runAliasFixture(t, regular, upstream, true); run.exitCode != 0 || run.changed != 0 {
			t.Fatalf("--check on a regular file: exit=%d changed=%d, want 0/0:\n%s", run.exitCode, run.changed, run.out)
		}
	})
}

// The chain only means something on a host where a container's DNS query goes
// to a resolver that does NOT answer from the host /etc/hosts. A fixture that
// skipped every step because resolv.conf was never the stub symlink, and then
// reported success, would let the chain run on a host that hides the defect.
func TestRegression_ContainerHostAliasFixtureChecksItsOwnPremise(t *testing.T) {
	requireAnsible(t)
	const premise = "premise of this chain is not met"

	writeResolv := func(t *testing.T, content string) (resolv, missingUpstream string) {
		t.Helper()
		dir := t.TempDir()
		resolv = filepath.Join(dir, "resolv.conf")
		if err := os.WriteFile(resolv, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return resolv, filepath.Join(dir, "no-upstream")
	}

	t.Run("a resolv.conf that is not the stub symlink but still lists 127.0.0.53 fails the run, unchanged", func(t *testing.T) {
		for name, content := range map[string]string{
			"only the stub":           "nameserver 127.0.0.53\noptions edns0 trust-ad\n",
			"the stub and a real one": "nameserver 192.0.2.53\nnameserver 127.0.0.53\n",
		} {
			t.Run(name, func(t *testing.T) {
				resolv, upstream := writeResolv(t, content)
				for _, check := range []bool{false, true} {
					run := runAliasFixture(t, resolv, upstream, check)
					if run.exitCode == 0 || run.failed == 0 || !strings.Contains(run.out, premise) {
						t.Fatalf("check=%v: exit=%d failed=%d, want a failure that says the %q:\n%s", check, run.exitCode, run.failed, premise, run.out)
					}
					if got, _ := os.ReadFile(resolv); string(got) != content {
						t.Fatalf("check=%v: the fixture rewrote a regular resolv.conf: %q", check, got)
					}
				}
			})
		}
	})

	t.Run("a resolv.conf with no nameserver line, or none at all, fails the run", func(t *testing.T) {
		resolv, upstream := writeResolv(t, "# nothing learned\nsearch example.test\n")
		if run := runAliasFixture(t, resolv, upstream, false); run.exitCode == 0 || !strings.Contains(run.out, premise) {
			t.Fatalf("no nameserver line: exit=%d, want the premise failure:\n%s", run.exitCode, run.out)
		}
		missing := filepath.Join(t.TempDir(), "resolv.conf")
		if run := runAliasFixture(t, missing, upstream, false); run.exitCode == 0 || !strings.Contains(run.out, premise) {
			t.Fatalf("no resolv.conf: exit=%d, want the premise failure:\n%s", run.exitCode, run.out)
		}
	})

	t.Run("a symlinked resolv.conf passes once converted, and a preview says what it will hold", func(t *testing.T) {
		up := aliasFixtureUpstream
		resolv, stub, upstream := aliasFixtureScratch(t, &up)

		preview := runAliasFixture(t, resolv, upstream, true)
		if preview.exitCode != 0 || preview.failed != 0 || !strings.Contains(preview.out, "Preview:") {
			t.Fatalf("--check on the symlink: exit=%d failed=%d, want a pass with the preview note:\n%s", preview.exitCode, preview.failed, preview.out)
		}
		requireStillTheStubSymlink(t, resolv, stub)

		for i := 0; i < 2; i++ {
			run := runAliasFixture(t, resolv, upstream, false)
			if run.exitCode != 0 || run.failed != 0 || strings.Contains(run.out, premise) {
				t.Fatalf("run %d: exit=%d failed=%d, want the converted file to meet the premise:\n%s", i+1, run.exitCode, run.failed, run.out)
			}
		}
		requireRegularFile(t, resolv, aliasFixtureWant)
		// A preview of an already converted host is checked for real.
		if run := runAliasFixture(t, resolv, upstream, true); run.exitCode != 0 || run.changed != 0 {
			t.Fatalf("--check on the converted file: exit=%d changed=%d, want 0/0:\n%s", run.exitCode, run.changed, run.out)
		}
	})
}

// With the stub gone, nothing synthesises the node's own name any more: on a
// stock Ubuntu cloud image /etc/hosts holds only localhost lines and the upstream
// DNS does not know the node, so `hostname --fqdn` fails ("Temporary failure in
// name resolution") in audit-log-forwarding's Step 6a. The fixture keeps the name
// resolvable the way a host that lists nameservers directly does, with one line
// in /etc/hosts, and nothing else there is touched.
func TestRegression_ContainerHostAliasFixtureKeepsTheNodeNameResolvable(t *testing.T) {
	requireAnsible(t)
	name := aliasNodeName(t)
	line := "127.0.1.1 " + name + "\n"
	// Lines the fixture must never touch: the aliases other roles pin, another
	// 127.0.1.1 name, and a longer name that merely starts with this node's.
	const others = "127.0.0.1 localhost\n" +
		"::1 ip6-localhost ip6-loopback\n" +
		"192.0.2.10 thanos-s3-backend\n" +
		"192.0.2.10 alertmanager-backend\n" +
		"192.0.2.10 loki-backend\n" +
		"127.0.1.1 some-other-name\n"
	longer := "127.0.1.1 " + name + "-old\n"

	readHosts := func(t *testing.T, path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	t.Run("a name nothing resolves gets one 127.0.1.1 line, once, and no other line changes", func(t *testing.T) {
		up := aliasFixtureUpstream
		resolv, _, upstream := aliasFixtureScratch(t, &up)
		before := others + longer
		hosts := aliasScratchHosts(t, before)
		resolve := aliasResolveFrom(hosts)

		first := runAliasFixtureHosts(t, resolv, upstream, hosts, resolve, false)
		if first.exitCode != 0 || first.failed != 0 || first.changed != 2 {
			t.Fatalf("first run: exit=%d failed=%d changed=%d, want 0/0/2 (the symlink and the hosts line):\n%s", first.exitCode, first.failed, first.changed, first.out)
		}
		if got := readHosts(t, hosts); got != before+line {
			t.Fatalf("hosts = %q, want the original lines unchanged and exactly %q appended", got, line)
		}
		for _, check := range []bool{false, true} {
			again := runAliasFixtureHosts(t, resolv, upstream, hosts, resolve, check)
			if again.exitCode != 0 || again.failed != 0 || again.changed != 0 {
				t.Fatalf("check=%v: exit=%d failed=%d changed=%d, want 0/0/0 once the name resolves:\n%s", check, again.exitCode, again.failed, again.changed, again.out)
			}
		}
		if got := readHosts(t, hosts); got != before+line {
			t.Fatalf("hosts changed on the later runs: %q", got)
		}
	})

	t.Run("a name that already resolves, by any line, is left alone", func(t *testing.T) {
		up := aliasFixtureUpstream
		resolv, _, upstream := aliasFixtureScratch(t, &up)
		before := others + "192.0.2.77 " + name + " " + name + ".example.test\n"
		hosts := aliasScratchHosts(t, before)

		run := runAliasFixtureHosts(t, resolv, upstream, hosts, aliasResolveFrom(hosts), false)
		if run.exitCode != 0 || run.failed != 0 || run.changed != 1 {
			t.Fatalf("exit=%d failed=%d changed=%d, want 0/0/1 (only the symlink):\n%s", run.exitCode, run.failed, run.changed, run.out)
		}
		if got := readHosts(t, hosts); got != before {
			t.Fatalf("hosts was edited although the name resolves: %q", got)
		}
	})

	t.Run("--check previews the line and writes nothing, on a symlink and on a regular resolv.conf", func(t *testing.T) {
		up := aliasFixtureUpstream
		hosts := aliasScratchHosts(t, others)
		resolve := aliasResolveFrom(hosts)

		resolv, stub, upstream := aliasFixtureScratch(t, &up)
		run := runAliasFixtureHosts(t, resolv, upstream, hosts, resolve, true)
		if run.exitCode != 0 || run.failed != 0 {
			t.Fatalf("--check on the symlink: exit=%d failed=%d:\n%s", run.exitCode, run.failed, run.out)
		}
		requireStillTheStubSymlink(t, resolv, stub)

		regular, noUpstream := writeScratchResolv(t, "nameserver 198.51.100.7\n")
		run = runAliasFixtureHosts(t, regular, noUpstream, hosts, resolve, true)
		if run.exitCode != 0 || run.failed != 0 || run.changed != 1 {
			t.Fatalf("--check on a regular resolv.conf: exit=%d failed=%d changed=%d, want 0/0/1 (the pending line counts toward the premise):\n%s", run.exitCode, run.failed, run.changed, run.out)
		}
		if got := readHosts(t, hosts); got != others {
			t.Fatalf("--check wrote to hosts: %q", got)
		}
	})

	t.Run("when the name still does not resolve after the line, the premise assertion fails and says why", func(t *testing.T) {
		regular, noUpstream := writeScratchResolv(t, "nameserver 198.51.100.7\n")
		hosts := aliasScratchHosts(t, others)
		never := []string{"false"} // a resolver that answers nothing, whatever /etc/hosts says

		run := runAliasFixtureHosts(t, regular, noUpstream, hosts, never, false)
		if run.exitCode == 0 || run.failed == 0 ||
			!strings.Contains(run.out, "premise of this chain is not met") || !strings.Contains(run.out, "hostname --fqdn") {
			t.Fatalf("exit=%d failed=%d, want the premise failure that names `hostname --fqdn`:\n%s", run.exitCode, run.failed, run.out)
		}
		// Under --check, with the line not yet in hosts, the same state is a
		// prediction (the line would be written), so it is not a premise failure.
		fresh := aliasScratchHosts(t, others)
		if run := runAliasFixtureHosts(t, regular, noUpstream, fresh, never, true); run.exitCode != 0 || run.failed != 0 {
			t.Fatalf("--check: exit=%d failed=%d, want a pass on the prediction:\n%s", run.exitCode, run.failed, run.out)
		}
	})
}

func writeScratchResolv(t *testing.T, content string) (resolv, missingUpstream string) {
	t.Helper()
	dir := t.TempDir()
	resolv = filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(resolv, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return resolv, filepath.Join(dir, "no-upstream")
}

// The fixture is only useful on a disposable target and only through its two path
// variables: it must not be able to reach a deploy gate or a secret.
func TestRegression_ContainerHostAliasFixtureIsAPlainTestFixture(t *testing.T) {
	raw, err := os.ReadFile(aliasFixturePath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"container_alias_fixture_resolv_path: /etc/resolv.conf",
		"container_alias_fixture_upstream_path: /run/systemd/resolve/resolv.conf",
		// A real run reads and edits the real /etc/hosts and asks the real resolver;
		// the overrides exist for the tests only.
		"container_alias_fixture_hosts_path: /etc/hosts",
		"container_alias_fixture_resolve_argv: [getent, hosts]",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("fixture must contain %q", want)
		}
	}
	// Every stat and the copy must be told not to follow the link: a stat that
	// follows reads the stub, and a copy that follows writes through to it.
	tasks := findLabTasks(t, aliasFixturePath, func(task map[string]any) bool {
		return aliasTaskArgs(task, "ansible.builtin.stat", "stat") != nil || aliasTaskArgs(task, "ansible.builtin.copy", "copy") != nil
	})
	if len(tasks) != 3 {
		t.Errorf("fixture has %d stat/copy tasks, want 3 (the state before, the copy, the state after)", len(tasks))
	}
	for _, task := range tasks {
		args := aliasTaskArgs(task.(map[string]any), "ansible.builtin.stat", "stat")
		if args == nil {
			args = aliasTaskArgs(task.(map[string]any), "ansible.builtin.copy", "copy")
		}
		if args["follow"] != false {
			t.Errorf("task %q must set `follow: false` (got %v): a symlink must be inspected and replaced, not followed", task.(map[string]any)["name"], args["follow"])
		}
	}
	if bytes.Contains(raw, []byte("password")) || bytes.Contains(raw, []byte("vault")) {
		t.Error("the fixture must not carry or read a secret")
	}
}

func aliasFixtureText(s string) *string { return &s }
