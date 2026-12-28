// ansible_collections_installer_script_test.go runs scripts/install-ansible-collections.sh.
//
// Most of the tests put stand-ins for ansible-galaxy, timeout and sleep first on PATH (the
// script has no other test hook): the stand-in ansible-galaxy writes the collection trees an
// attempt is told to write, or fails, and records how it was called, so what the script does
// around the install is observable: how many attempts, which pauses, which time limit, which
// environment, what it makes of an install that says it succeeded. The last test runs the real
// ansible-galaxy and git on local repositories, because only the real tool can say what an
// offline install does with a dependency that is not in the lock.
//
// The lock variants are the ones ansible_collections_installer_test.go checks the repository
// policy with, so the installer's validation and the policy are held to the same list.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kjelly/pilot/internal/execfile"
)

// installerStandIns are the programs a test can replace by putting a script of that name first on PATH.
const (
	standInGalaxy  = "ansible-galaxy"
	standInTimeout = "timeout"
	standInSleep   = "sleep"
)

// standInGalaxyScript installs what the plan says. Line N of galaxy.plan is the action of the Nth
// call (the last line repeats): ok | fail:<rc> | partial:<rc> | nothing | wrong-version | missing |
// extra | no-manifest | wrong-name | stray-file. The collections an `ok` installs are the lines of
// the `collections` file ("<name> <release>"). The call is recorded in galaxy.<N>.env (argv and the
// environment that matters) and galaxy.<N>.requirements.
const standInGalaxyScript = `#!/bin/sh
state=$STANDIN_STATE
n=$(cat "$state/galaxy.count" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$state/galaxy.count"
{
  printf 'argv=%s\n' "$*"
  printf 'ANSIBLE_HOME=%s\n' "${ANSIBLE_HOME-<unset>}"
  printf 'ANSIBLE_COLLECTIONS_PATH=%s\n' "${ANSIBLE_COLLECTIONS_PATH-<unset>}"
  printf 'GIT_TERMINAL_PROMPT=%s\n' "${GIT_TERMINAL_PROMPT-<unset>}"
} > "$state/galaxy.$n.env"
req=
dest=
while [ $# -gt 0 ]; do
  case $1 in
    -r) req=$2; shift ;;
    -p) dest=$2; shift ;;
  esac
  shift
done
[ -n "$req" ] && cp "$req" "$state/galaxy.$n.requirements"
action=$(sed -n "${n}p" "$state/galaxy.plan")
[ -n "$action" ] || action=$(tail -n 1 "$state/galaxy.plan")
put() { # put <collection> <release> [<the name MANIFEST.json says>]
  ns=${1%%.*}; name=${1#*.}
  said=${3:-$1}; sns=${said%%.*}; sname=${said#*.}
  mkdir -p "$dest/ansible_collections/$ns/$name"
  printf '{"collection_info": {"namespace": "%s", "name": "%s", "version": "%s"}}\n' "$sns" "$sname" "$2" > "$dest/ansible_collections/$ns/$name/MANIFEST.json"
}
total=$(wc -l < "$state/collections")
total=$((total + 0))
i=0
case $action in
  fail:*) exit "${action#fail:}" ;;
  nothing) exit 0 ;;
  stray-file) mkdir -p "$dest/ansible_collections"; echo x > "$dest/ansible_collections/stray.txt" ;;
esac
while read -r fqcn release; do
  i=$((i + 1))
  case $action in
    partial:*) put "$fqcn" "$release"; exit "${action#partial:}" ;;
    wrong-version) if [ $i -eq 1 ]; then put "$fqcn" 0.0.0; else put "$fqcn" "$release"; fi ;;
    missing) if [ $i -lt "$total" ]; then put "$fqcn" "$release"; fi ;;
    no-manifest) if [ $i -eq 1 ]; then mkdir -p "$dest/ansible_collections/${fqcn%%.*}/${fqcn#*.}"; echo x > "$dest/ansible_collections/${fqcn%%.*}/${fqcn#*.}/README"; else put "$fqcn" "$release"; fi ;;
    wrong-name) if [ $i -eq 1 ]; then put "$fqcn" "$release" other.name; else put "$fqcn" "$release"; fi ;;
    *) put "$fqcn" "$release" ;;
  esac
done < "$state/collections"
[ "$action" = extra ] && put rogue.extra 1.0.0
exit 0
`

// standInTimeoutScript records its arguments in timeout.calls. Line N of timeout.plan is the action
// of the Nth call: 124 or 137 end the call with that status without running the command (a time
// limit that was hit), anything else runs the command like the real timeout does when it is in time.
const standInTimeoutScript = `#!/bin/sh
state=$STANDIN_STATE
echo "$*" >> "$state/timeout.calls"
n=$(wc -l < "$state/timeout.calls")
n=$((n + 0))
action=$(sed -n "${n}p" "$state/timeout.plan" 2>/dev/null)
case $action in 124|137) exit "$action" ;; esac
while [ $# -gt 0 ]; do
  case $1 in --*) shift ;; *) break ;; esac
done
shift
exec "$@"
`

// standInSleepScript returns at once, and fails from the sixth call on: a script that keeps retrying
// without a bound ends with an error instead of spinning until the test's time limit.
const standInSleepScript = `#!/bin/sh
echo "$*" >> "$STANDIN_STATE/sleep.calls"
[ "$(wc -l < "$STANDIN_STATE/sleep.calls")" -le 5 ] || exit 99
`

// installerHarness is one run of the installer in its own directory.
type installerHarness struct {
	t     *testing.T
	root  string // the repository
	dir   string // the working directory of the script
	bin   string // the stand-ins, first on PATH
	state string // what the stand-ins read and record
	tmp   string // the script's TMPDIR: empty again when the script is done
	home  string
	lock  string
	// callerEnv is added to the script's environment on top of the clean base one.
	callerEnv []string
}

// newInstallerHarness writes the lock text and the stand-ins named. The `collections` file the
// stand-in ansible-galaxy installs from is read off the lock text, name and release of every line
// that has four fields.
func newInstallerHarness(t *testing.T, lockText string, standIns ...string) *installerHarness {
	t.Helper()
	dir := t.TempDir()
	h := &installerHarness{
		t:     t,
		root:  repoRootForTest(t),
		dir:   dir,
		bin:   filepath.Join(dir, "bin"),
		state: filepath.Join(dir, "state"),
		tmp:   filepath.Join(dir, "tmp"),
		home:  filepath.Join(dir, "home"),
		lock:  filepath.Join(dir, "ansible-collections.lock"),
	}
	for _, d := range []string{h.bin, h.state, h.tmp, h.home} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(h.lock, []byte(lockText), 0o644); err != nil {
		t.Fatal(err)
	}
	var collections strings.Builder
	for line := range strings.SplitSeq(lockText, "\n") {
		if f := strings.Fields(line); len(f) == 4 && !strings.HasPrefix(f[0], "#") {
			collections.WriteString(f[0] + " " + f[1] + "\n")
		}
	}
	h.writeState("collections", collections.String())
	h.writeState("galaxy.plan", "ok\n")
	for _, name := range standIns {
		body := map[string]string{standInGalaxy: standInGalaxyScript, standInTimeout: standInTimeoutScript, standInSleep: standInSleepScript}[name]
		if body == "" {
			t.Fatalf("no stand-in named %q", name)
		}
		// execfile: the stand-ins are executables written next to other tests that start processes.
		if err := execfile.WriteFile(filepath.Join(h.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *installerHarness) writeState(name, content string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.state, name), []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// galaxyPlan sets the action of each call of the stand-in ansible-galaxy.
func (h *installerHarness) galaxyPlan(actions ...string) {
	h.writeState("galaxy.plan", strings.Join(actions, "\n")+"\n")
}

// timeoutPlan sets the action of each call of the stand-in timeout.
func (h *installerHarness) timeoutPlan(actions ...string) {
	h.writeState("timeout.plan", strings.Join(actions, "\n")+"\n")
}

func (h *installerHarness) readState(name string) string {
	h.t.Helper()
	raw, err := os.ReadFile(filepath.Join(h.state, name))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return string(raw)
}

func (h *installerHarness) calls(name string) []string {
	h.t.Helper()
	text := strings.TrimRight(h.readState(name), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func (h *installerHarness) galaxyCalls() int {
	n, _ := strconv.Atoi(strings.TrimSpace(h.readState("galaxy.count")))
	return n
}

// galaxyEnv returns what the Nth call of the stand-in ansible-galaxy saw.
func (h *installerHarness) galaxyEnv(n int) map[string]string {
	h.t.Helper()
	env := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSpace(h.readState(fmt.Sprintf("galaxy.%d.env", n))), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			env[k] = v
		}
	}
	if len(env) == 0 {
		h.t.Fatalf("call %d of ansible-galaxy was not recorded", n)
	}
	return env
}

type installerResult struct {
	exit int
	out  string
}

// run runs the installer. With no arguments it is given the harness's lock and a destination under
// the harness's directory.
func (h *installerHarness) run(args ...string) installerResult {
	h.t.Helper()
	if args == nil {
		args = []string{h.lock, h.dest()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(h.root, filepath.FromSlash(collectionsInstallerPath)), args...)
	cmd.Dir = h.dir
	cmd.Env = append([]string{
		"PATH=" + h.bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + h.home,
		"TMPDIR=" + h.tmp,
		"LC_ALL=C.UTF-8",
		"STANDIN_STATE=" + h.state,
	}, h.callerEnv...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		h.t.Fatalf("the installer did not finish in 40 s (a retry loop without a bound?):\n%s", out)
	}
	res := installerResult{out: string(out)}
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		res.exit = exitErr.ExitCode()
	case err != nil:
		h.t.Fatalf("run the installer: %v\n%s", err, out)
	}
	return res
}

func (h *installerHarness) dest() string { return filepath.Join(h.dir, "dest") }

// assertCleanedUp: whatever the script made in its TMPDIR is gone, whether it succeeded or not.
func (h *installerHarness) assertCleanedUp() {
	h.t.Helper()
	entries, err := os.ReadDir(h.tmp)
	if err != nil {
		h.t.Fatal(err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		h.t.Fatalf("the installer left %v in its TMPDIR", names)
	}
}

// installedCollections lists <namespace>.<name> of every directory two levels under
// <dest>/ansible_collections.
func installedCollections(t *testing.T, dest string) []string {
	t.Helper()
	var got []string
	namespaces, err := os.ReadDir(filepath.Join(dest, "ansible_collections"))
	if err != nil {
		return nil
	}
	for _, ns := range namespaces {
		names, err := os.ReadDir(filepath.Join(dest, "ansible_collections", ns.Name()))
		if err != nil {
			continue
		}
		for _, name := range names {
			got = append(got, ns.Name()+"."+name.Name())
		}
	}
	slices.Sort(got)
	return got
}

// The calls the script makes, as the stand-ins record them.
const (
	wantTimeoutLimit = "--kill-after=30s 180s"
)

func TestInstallerInstallsOnTheFirstAttempt(t *testing.T) {
	h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
	res := h.run()
	if res.exit != 0 {
		t.Fatalf("exit %d:\n%s", res.exit, res.out)
	}
	if h.galaxyCalls() != 1 || len(h.calls("sleep.calls")) != 0 {
		t.Fatalf("galaxy calls %d, sleeps %q: want 1 call and no pause", h.galaxyCalls(), h.calls("sleep.calls"))
	}
	want := []string{"ansible.posix", "community.docker", "community.general", "community.library_inventory_filtering_v1", "community.postgresql"}
	if got := installedCollections(t, h.dest()); !slices.Equal(got, want) {
		t.Fatalf("installed %v, want %v", got, want)
	}
	if !strings.Contains(res.out, "installed and verified 5 collection(s)") {
		t.Fatalf("the success line is missing:\n%s", res.out)
	}
	h.assertCleanedUp()
}

// TestInstallerRetriesWithBackoff: two failures then a success is exit 0 after three calls and two
// pauses, 15 s and then 45 s.
func TestInstallerRetriesWithBackoff(t *testing.T) {
	h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
	h.galaxyPlan("fail:1", "fail:4", "ok")
	res := h.run()
	if res.exit != 0 {
		t.Fatalf("exit %d:\n%s", res.exit, res.out)
	}
	if h.galaxyCalls() != 3 {
		t.Fatalf("ansible-galaxy was called %d times, want 3", h.galaxyCalls())
	}
	if got := h.calls("sleep.calls"); !slices.Equal(got, []string{"15", "45"}) {
		t.Fatalf("pauses %q, want 15 and 45", got)
	}
	if got := installedCollections(t, h.dest()); len(got) != 5 {
		t.Fatalf("installed %v, want the five collections of the lock", got)
	}
	h.assertCleanedUp()
}

// TestInstallerGivesUpAfterThreeAttempts: a failing install is tried three times, paused for twice,
// never after the last, and the final message says how many attempts and the last status.
func TestInstallerGivesUpAfterThreeAttempts(t *testing.T) {
	h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
	h.galaxyPlan("fail:3", "fail:5", "fail:7")
	res := h.run()
	if res.exit != 1 {
		t.Fatalf("exit %d, want 1:\n%s", res.exit, res.out)
	}
	if h.galaxyCalls() != 3 {
		t.Fatalf("ansible-galaxy was called %d times, want exactly 3", h.galaxyCalls())
	}
	if got := h.calls("sleep.calls"); !slices.Equal(got, []string{"15", "45"}) {
		t.Fatalf("pauses %q, want 15 and 45 (and none after the last attempt)", got)
	}
	for _, want := range []string{"3 attempts", "status 7"} {
		if !strings.Contains(res.out, want) {
			t.Fatalf("the final message does not say %q:\n%s", want, res.out)
		}
	}
	h.assertCleanedUp()
}

// TestInstallerDoesNotAcceptAPartialTreeFromAnAttempt: an attempt that died after installing one
// collection leaves a tree that is not the lock's; a later attempt that exits 0 without
// completing it fails the check, and one that completes it passes.
func TestInstallerDoesNotAcceptAPartialTreeFromAnAttempt(t *testing.T) {
	t.Run("a later attempt that does nothing", func(t *testing.T) {
		h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
		h.galaxyPlan("partial:1", "nothing", "nothing")
		res := h.run()
		if res.exit != 1 || h.galaxyCalls() != 3 {
			t.Fatalf("exit %d after %d calls, want exit 1 after 3:\n%s", res.exit, h.galaxyCalls(), res.out)
		}
		if !strings.Contains(res.out, "community.docker is not installed") {
			t.Fatalf("the check does not name what is missing:\n%s", res.out)
		}
		h.assertCleanedUp()
	})
	t.Run("a later attempt that completes it", func(t *testing.T) {
		h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
		h.galaxyPlan("partial:1", "ok")
		res := h.run()
		if res.exit != 0 || h.galaxyCalls() != 2 {
			t.Fatalf("exit %d after %d calls, want exit 0 after 2:\n%s", res.exit, h.galaxyCalls(), res.out)
		}
		if got := installedCollections(t, h.dest()); len(got) != 5 {
			t.Fatalf("installed %v, want the five collections of the lock", got)
		}
	})
}

// TestInstallerChecksWhatIsInstalledNotTheExitStatus: ansible-galaxy that exits 0 and leaves
// something other than the lock's set (a version, a missing collection, an extra one, a tree
// with no manifest, a manifest of another collection, nothing at all, a stray file) is a failed
// attempt, retried, and the failure says what differs.
func TestInstallerChecksWhatIsInstalledNotTheExitStatus(t *testing.T) {
	for _, tc := range []struct{ action, want string }{
		{"wrong-version", "ansible.posix is installed at 0.0.0, the lock says 2.2.2"},
		{"missing", "community.library_inventory_filtering_v1 is not installed"},
		{"extra", "rogue.extra 1.0.0 is installed but not in the lock"},
		{"no-manifest", "has no readable MANIFEST.json"},
		{"wrong-name", "holds other.name, not ansible.posix"},
		{"nothing", "ansible_collections does not exist"},
		{"stray-file", "unexpected entry"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
			h.galaxyPlan(tc.action)
			res := h.run()
			if res.exit != 1 {
				t.Fatalf("exit %d, want 1 (ansible-galaxy said 0 but the tree is not the lock's):\n%s", res.exit, res.out)
			}
			if h.galaxyCalls() != 3 {
				t.Fatalf("ansible-galaxy was called %d times, want 3: a tree that fails the check is a failed attempt", h.galaxyCalls())
			}
			if !strings.Contains(res.out, tc.want) {
				t.Fatalf("the output does not say %q:\n%s", tc.want, res.out)
			}
			h.assertCleanedUp()
		})
	}
	t.Run("control: the set is the lock's", func(t *testing.T) {
		h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
		h.galaxyPlan("ok")
		if res := h.run(); res.exit != 0 {
			t.Fatalf("exit %d:\n%s", res.exit, res.out)
		}
	})
}

// TestInstallerRetriesATimedOutAttempt: a status 124 (timeout) or 137 (killed after the grace period)
// is a failed attempt like any other.
func TestInstallerRetriesATimedOutAttempt(t *testing.T) {
	t.Run("two time limits then success", func(t *testing.T) {
		h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
		h.timeoutPlan("124", "137", "run")
		res := h.run()
		if res.exit != 0 {
			t.Fatalf("exit %d:\n%s", res.exit, res.out)
		}
		if h.galaxyCalls() != 1 || len(h.calls("timeout.calls")) != 3 {
			t.Fatalf("galaxy calls %d, timeout calls %d: want ansible-galaxy to run once, in the third call of timeout", h.galaxyCalls(), len(h.calls("timeout.calls")))
		}
		if got := h.calls("sleep.calls"); !slices.Equal(got, []string{"15", "45"}) {
			t.Fatalf("pauses %q, want 15 and 45", got)
		}
		if !strings.Contains(res.out, "did not finish within 180s (status 124)") {
			t.Fatalf("a time limit is not reported as one:\n%s", res.out)
		}
	})
	t.Run("every attempt hits the limit", func(t *testing.T) {
		h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
		h.timeoutPlan("124", "124", "124")
		res := h.run()
		if res.exit != 1 || len(h.calls("timeout.calls")) != 3 || h.galaxyCalls() != 0 {
			t.Fatalf("exit %d, timeout calls %d, galaxy calls %d, want exit 1 after 3 calls of timeout:\n%s", res.exit, len(h.calls("timeout.calls")), h.galaxyCalls(), res.out)
		}
		if !strings.Contains(res.out, "3 attempts") || !strings.Contains(res.out, "status 124") {
			t.Fatalf("the final message does not say the attempts and the status:\n%s", res.out)
		}
		h.assertCleanedUp()
	})
}

// TestInstallerCallIsOfflineBoundedAndIsolated: every attempt runs
// `timeout --kill-after=30s 180s ansible-galaxy collection install --offline -r <requirements> -p <dest>`,
// never with --no-deps, with its own empty ANSIBLE_HOME, with ANSIBLE_COLLECTIONS_PATH naming the
// destination only (with ansible-core alone, a collection that happens to be installed elsewhere
// cannot satisfy a dependency the lock leaves out; the community `ansible` package's own
// site-packages collections can, see the script's header), and with git told not to prompt,
// whatever the caller's environment says.
func TestInstallerCallIsOfflineBoundedAndIsolated(t *testing.T) {
	h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
	h.callerEnv = []string{"ANSIBLE_HOME=/caller/ansible-home", "ANSIBLE_COLLECTIONS_PATH=/caller/collections:/usr/share/ansible/collections", "GIT_TERMINAL_PROMPT=1"}
	h.galaxyPlan("fail:1", "fail:1", "ok")
	res := h.run()
	if res.exit != 0 {
		t.Fatalf("exit %d:\n%s", res.exit, res.out)
	}
	dest := h.dest()
	homes := map[string]bool{}
	for n := 1; n <= 3; n++ {
		env := h.galaxyEnv(n)
		argv := env["argv"]
		for _, banned := range []string{"--no-deps", "--force", "--ignore-certs", "--server", "-s "} {
			if strings.Contains(argv, banned) {
				t.Fatalf("call %d of ansible-galaxy has %q: %s", n, banned, argv)
			}
		}
		m := regexp.MustCompile(`^collection install --offline -r (\S+) -p (\S+)$`).FindStringSubmatch(argv)
		if m == nil {
			t.Fatalf("call %d of ansible-galaxy: %q, want `collection install --offline -r <requirements> -p <dest>`", n, argv)
		}
		if m[2] != dest {
			t.Fatalf("call %d installs into %q, want %q", n, m[2], dest)
		}
		if !strings.HasPrefix(m[1], h.tmp+string(os.PathSeparator)) {
			t.Fatalf("call %d reads its requirements from %q, want a file under the script's TMPDIR %s", n, m[1], h.tmp)
		}
		if got := h.calls("timeout.calls")[n-1]; got != wantTimeoutLimit+" ansible-galaxy "+argv {
			t.Fatalf("call %d: timeout was called as %q, want %q", n, got, wantTimeoutLimit+" ansible-galaxy "+argv)
		}
		if env["ANSIBLE_COLLECTIONS_PATH"] != dest {
			t.Fatalf("call %d: ANSIBLE_COLLECTIONS_PATH=%q, want only the destination %q", n, env["ANSIBLE_COLLECTIONS_PATH"], dest)
		}
		if env["GIT_TERMINAL_PROMPT"] != "0" {
			t.Fatalf("call %d: GIT_TERMINAL_PROMPT=%q, want 0", n, env["GIT_TERMINAL_PROMPT"])
		}
		home := env["ANSIBLE_HOME"]
		if !strings.HasPrefix(home, h.tmp+string(os.PathSeparator)) || home == "/caller/ansible-home" {
			t.Fatalf("call %d: ANSIBLE_HOME=%q, want a directory the script made under its TMPDIR", n, home)
		}
		if homes[home] {
			t.Fatalf("call %d reuses ANSIBLE_HOME %q: every attempt has its own, so what one attempt left cannot help the next", n, home)
		}
		homes[home] = true
	}
	// The requirements are git requirements pinned to the lock's commits, and nothing else.
	req := h.readState("galaxy.3.requirements")
	for _, want := range []string{
		"  - name: \"https://github.com/ansible-collections/ansible.posix.git\"\n    type: git\n    version: \"e98d9a0756458be1ac710988498000973889075c\"\n",
		"  - name: \"https://github.com/ansible-collections/community.general.git\"\n    type: git\n    version: \"cc761228a823927e5e9e85a6d8b0683aa0269ddd\"\n",
	} {
		if !strings.Contains(req, want) {
			t.Fatalf("the requirements file lacks\n%s\nit is:\n%s", want, req)
		}
	}
	if n := strings.Count(req, "type: git"); n != 5 || strings.Count(req, "type: galaxy") != 0 || strings.Count(req, "- name:") != 5 {
		t.Fatalf("the requirements file has %d git entries, want the lock's 5 and no Galaxy one:\n%s", n, req)
	}
	h.assertCleanedUp()
}

// TestInstallerMakesTheDestinationAbsoluteOnce: a relative destination means the directory under the
// caller's working directory for ansible-galaxy, for the isolation and for the check alike.
func TestInstallerMakesTheDestinationAbsoluteOnce(t *testing.T) {
	h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
	res := h.run(h.lock, filepath.Join("rel", "dest"))
	if res.exit != 0 {
		t.Fatalf("exit %d:\n%s", res.exit, res.out)
	}
	want := filepath.Join(h.dir, "rel", "dest")
	env := h.galaxyEnv(1)
	if !strings.HasSuffix(env["argv"], " -p "+want) || env["ANSIBLE_COLLECTIONS_PATH"] != want {
		t.Fatalf("ansible-galaxy saw %v, want the destination %s in both", env, want)
	}
	if got := installedCollections(t, want); len(got) != 5 {
		t.Fatalf("installed %v under %s, want the five collections of the lock", got, want)
	}
}

// TestInstallerRefusesABadLockBeforeInstalling: the lock variants of ansible_collections_installer_test.go
// that the installer must refuse end with status 2 before ansible-galaxy, timeout or sleep is called
// once and before anything is created; the others get as far as ansible-galaxy.
func TestInstallerRefusesABadLockBeforeInstalling(t *testing.T) {
	for _, v := range lockVariants(t) {
		t.Run(v.name, func(t *testing.T) {
			h := newInstallerHarness(t, v.text, standInGalaxy, standInTimeout, standInSleep)
			h.galaxyPlan("fail:9")
			res := h.run()
			if v.scriptRejects {
				if res.exit != 2 {
					t.Fatalf("exit %d, want 2 (an invalid lock):\n%s", res.exit, res.out)
				}
				if h.galaxyCalls() != 0 || len(h.calls("timeout.calls")) != 0 || len(h.calls("sleep.calls")) != 0 {
					t.Fatalf("an invalid lock reached the install: %d galaxy calls, %d timeout calls, %d pauses", h.galaxyCalls(), len(h.calls("timeout.calls")), len(h.calls("sleep.calls")))
				}
				if _, err := os.Stat(h.dest()); err == nil {
					t.Fatal("the destination was created for an invalid lock")
				}
				h.assertCleanedUp()
				return
			}
			if res.exit != 1 || h.galaxyCalls() != 3 {
				t.Fatalf("exit %d after %d calls, want the lock accepted: exit 1 after 3 failing attempts:\n%s", res.exit, h.galaxyCalls(), res.out)
			}
		})
	}
}

func TestInstallerRefusesBadArguments(t *testing.T) {
	h := newInstallerHarness(t, goodLockText, standInGalaxy, standInTimeout, standInSleep)
	missing := filepath.Join(h.dir, "no-such.lock")
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no arguments", []string{}, "usage"},
		{"one argument", []string{h.lock}, "usage"},
		{"three arguments", []string{h.lock, h.dest(), "extra"}, "usage"},
		{"an empty lock path", []string{"", h.dest()}, "must not be empty"},
		{"an empty destination", []string{h.lock, ""}, "must not be empty"},
		{"a lock that does not exist", []string{missing, h.dest()}, "is not a readable file"},
		{"a lock that is a directory", []string{h.dir, h.dest()}, "is not a readable file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := h.run(tc.args...)
			if res.exit != 2 || !strings.Contains(res.out, tc.want) {
				t.Fatalf("exit %d, want 2 and %q:\n%s", res.exit, tc.want, res.out)
			}
			if h.galaxyCalls() != 0 {
				t.Fatal("ansible-galaxy was called")
			}
		})
	}
}

// TestInstallerAcceptsTheRealLock: the lock of this repository is read by the installer as the
// repository policy reads it: it installs, and verifies, exactly the collections the lock lists.
func TestInstallerAcceptsTheRealLock(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRootForTest(t), filepath.FromSlash(collectionsLockPath)))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := parseCollectionsLock(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	h := newInstallerHarness(t, string(raw), standInGalaxy, standInTimeout, standInSleep)
	res := h.run()
	if res.exit != 0 {
		t.Fatalf("exit %d:\n%s", res.exit, res.out)
	}
	req := h.readState("galaxy.1.requirements")
	for _, c := range entries {
		if !strings.Contains(req, "  - name: \""+c.URL+"\"\n    type: git\n    version: \""+c.Commit+"\"\n") {
			t.Errorf("the requirements file has no git entry for %s at %s:\n%s", c.FQCN, c.Commit, req)
		}
	}
	if got := installedCollections(t, h.dest()); len(got) != len(entries) {
		t.Fatalf("installed %v, want the %d collections of the lock", got, len(entries))
	}
}

// ---------------------------------------------------------------------------
// The real ansible-galaxy.
// ---------------------------------------------------------------------------

// requireInstallerTool finds a program the real-tool tests need: skipped when it is missing on a
// developer machine, a failure under CI, where the Go test job installs it, so this test cannot rot
// into a silent skip.
func requireInstallerTool(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s is required under CI (the Go test job installs it): %v", name, err)
		}
		t.Skipf("%s is not installed: %v", name, err)
	}
	return p
}

// gitRepoCollection makes a git repository of a collection testns.<name> at release 1.0.0 that
// depends on the testns collections in deps, and returns its file:// URL and commit.
func gitRepoCollection(t *testing.T, base, name string, deps ...string) (url, commit string) {
	t.Helper()
	dir := filepath.Join(base, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	galaxyYML := "namespace: testns\nname: " + name + "\nversion: 1.0.0\nreadme: README.md\nauthors:\n  - test\n"
	if len(deps) > 0 {
		galaxyYML += "dependencies:\n"
		for _, d := range deps {
			galaxyYML += "  testns." + d + ": '*'\n"
		}
	}
	for file, content := range map[string]string{"galaxy.yml": galaxyYML, "README.md": name + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + base, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "release 1.0.0")
	return "file://" + dir, git("rev-parse", "HEAD")
}

// TestInstallerWithTheRealAnsibleGalaxy installs local git repositories with the real ansible-galaxy
// and git: a set that is closed under dependencies installs; a collection whose dependency is not in
// the lock fails, and the failure names the dependency; a dependency that exists only in the default
// collections path of the user does not count; and a release that differs from what the commit's
// galaxy.yml says is caught by the check.
func TestInstallerWithTheRealAnsibleGalaxy(t *testing.T) {
	galaxy := requireInstallerTool(t, "ansible-galaxy")
	requireInstallerTool(t, "git")
	requireInstallerTool(t, "python3")
	requireInstallerTool(t, "timeout")

	repos := filepath.Join(t.TempDir(), "repos")
	alphaURL, alphaCommit := gitRepoCollection(t, repos, "alpha")
	betaURL, betaCommit := gitRepoCollection(t, repos, "beta", "alpha")
	lockLine := func(name, release, url, commit string) string {
		return "testns." + name + " " + release + " " + url + " " + commit + "\n"
	}
	alpha, beta := lockLine("alpha", "1.0.0", alphaURL, alphaCommit), lockLine("beta", "1.0.0", betaURL, betaCommit)

	// run runs the installer for real: only sleep is a stand-in, so a failing install does not wait a minute.
	run := func(t *testing.T, lock string, env ...string) (*installerHarness, installerResult) {
		h := newInstallerHarness(t, lock, standInSleep)
		h.callerEnv = env
		return h, h.run()
	}

	t.Run("a set closed under dependencies", func(t *testing.T) {
		h, res := run(t, beta+alpha)
		if res.exit != 0 {
			t.Fatalf("exit %d:\n%s", res.exit, res.out)
		}
		if got := installedCollections(t, h.dest()); !slices.Equal(got, []string{"testns.alpha", "testns.beta"}) {
			t.Fatalf("installed %v", got)
		}
		h.assertCleanedUp()
	})

	t.Run("a dependency that is not in the lock", func(t *testing.T) {
		h, res := run(t, beta)
		if res.exit != 1 || !strings.Contains(res.out, "testns.alpha") || !strings.Contains(res.out, "3 attempts") {
			t.Fatalf("exit %d, want 1 after 3 attempts with the missing dependency testns.alpha named:\n%s", res.exit, res.out)
		}
		if got := h.calls("sleep.calls"); !slices.Equal(got, []string{"15", "45"}) {
			t.Fatalf("pauses %q, want 15 and 45", got)
		}
		h.assertCleanedUp()
	})

	t.Run("a dependency that is only in the default collections path", func(t *testing.T) {
		defaults := filepath.Join(t.TempDir(), "home")
		defaultPath := filepath.Join(defaults, ".ansible", "collections")
		// alpha is installed where `ansible-galaxy` looks without being told anything: HOME/.ansible/collections.
		alphaReq := filepath.Join(t.TempDir(), "alpha.yml")
		if err := os.WriteFile(alphaReq, []byte("collections:\n  - name: \""+alphaURL+"\"\n    type: git\n    version: \""+alphaCommit+"\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		callerEnv := []string{"HOME=" + defaults, "ANSIBLE_HOME=" + filepath.Join(defaults, ".ansible"), "ANSIBLE_COLLECTIONS_PATH=" + defaultPath}
		install := func(req, dest string) ([]byte, error) {
			cmd := exec.Command(galaxy, "collection", "install", "--offline", "-r", req, "-p", dest)
			cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C.UTF-8", "GIT_TERMINAL_PROMPT=0"}, callerEnv...)
			return cmd.CombinedOutput()
		}
		if out, err := install(alphaReq, defaultPath); err != nil {
			t.Fatalf("install alpha into the default path: %v\n%s", err, out)
		}
		// The premise: a plain offline install of beta alone finds that alpha, so without the installer's
		// isolation the lock below would install beta and leave alpha out of the destination.
		betaReq := filepath.Join(t.TempDir(), "beta.yml")
		if err := os.WriteFile(betaReq, []byte("collections:\n  - name: \""+betaURL+"\"\n    type: git\n    version: \""+betaCommit+"\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		plain := filepath.Join(t.TempDir(), "plain")
		if out, err := install(betaReq, plain); err != nil {
			t.Fatalf("this ansible-galaxy no longer lets another collections path satisfy a dependency (%v), so this test no longer shows what the isolation prevents: review it\n%s", err, out)
		}
		if got := installedCollections(t, plain); !slices.Equal(got, []string{"testns.beta"}) {
			t.Fatalf("the plain install left %v, want testns.beta alone (alpha satisfied from the default path)", got)
		}

		h, res := run(t, beta, callerEnv...)
		if res.exit != 1 || !strings.Contains(res.out, "testns.alpha") {
			t.Fatalf("exit %d, want 1 with testns.alpha named: the dependency in the default path must not count:\n%s", res.exit, res.out)
		}
		if got := installedCollections(t, h.dest()); len(got) != 0 {
			t.Fatalf("installed %v from a lock whose dependency is missing", got)
		}
	})

	t.Run("a release that differs from the commit", func(t *testing.T) {
		_, res := run(t, lockLine("alpha", "2.0.0", alphaURL, alphaCommit))
		if res.exit != 1 || !strings.Contains(res.out, "testns.alpha is installed at 1.0.0, the lock says 2.0.0") {
			t.Fatalf("exit %d, want 1 naming both releases:\n%s", res.exit, res.out)
		}
	})

	t.Run("a commit that does not exist", func(t *testing.T) {
		_, res := run(t, lockLine("alpha", "1.0.0", alphaURL, strings.Repeat("0", 40)))
		if res.exit != 1 || !strings.Contains(res.out, "3 attempts") {
			t.Fatalf("exit %d, want 1 after 3 attempts:\n%s", res.exit, res.out)
		}
	})
}
