package spec

import (
	"bytes"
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
	dir := t.TempDir()
	args := []string{"-i", "localhost,", "-c", "local", aliasFixturePath,
		"-e", "ansible_become=false",
		"-e", "container_alias_fixture_resolv_path=" + resolv,
		"-e", "container_alias_fixture_upstream_path=" + upstream}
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
		"follow: false", // the stat and the copy must not follow the symlink
	} {
		if !strings.Contains(text, want) {
			t.Errorf("fixture must contain %q", want)
		}
	}
	if n := strings.Count(text, "follow: false"); n != 2 {
		t.Errorf("fixture has %d `follow: false` (the stat and the copy); a copy that follows the link writes through it", n)
	}
	if bytes.Contains(raw, []byte("password")) || bytes.Contains(raw, []byte("vault")) {
		t.Error("the fixture must not carry or read a secret")
	}
}

func aliasFixtureText(s string) *string { return &s }
