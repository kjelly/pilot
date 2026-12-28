// ansible_collections_installer_test.go holds CI, the delivery image and the
// detection-engine rollback workflow to one source of Ansible collections.
//
// Every job of ci.yml and the delivery image used to install collections by bare
// name (`ansible-galaxy collection install ansible.posix community.docker ...`)
// from galaxy.ansible.com. The versions floated, and when the service answered
// 503 for hours (kjelly/pilot#457) every job that installs collections failed at
// once; retrying or caching cannot fix an outage, only a different source can.
// The collections are now immutable git commits recorded once, in
// images/ansible-collections.lock, installed by one script,
// scripts/install-ansible-collections.sh, without a request to Galaxy.
//
// What is held here:
//
//   - the lock file: every line a full 40-character commit of a repository under
//     https://github.com/ansible-collections/, every collection once, the
//     collections the playbooks need present (checkCollectionsLock);
//   - nothing installs collections another way: no `ansible-galaxy ... install`
//     anywhere in .github, images, scripts or the Makefile except the installer
//     itself and one exempted offline install of a checksum-pinned tarball
//     (checkNoGalaxyInstalls);
//   - every CI job that installs ansible-core, and the rollback workflow, calls the
//     installer exactly once with that lock, and the jobs install into the
//     delivery image's path (checkCICollectionInstalls, checkWorkflowCollectionInstalls);
//   - the image build copies that lock and that script and runs the copy
//     (imageCollectionsInstallDest);
//   - the installer script is executable and calls ansible-galaxy once, offline.
//
// What the installer does when it runs (retries, the time limit, the check of
// the installed tree, the isolation from other collection paths) is held by
// ansible_collections_installer_script_test.go.
package cmd

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	// collectionsLockPath is the one file that names a collection version.
	collectionsLockPath = "images/ansible-collections.lock"
	// collectionsInstallerPath is the one script that installs collections.
	collectionsInstallerPath = "scripts/install-ansible-collections.sh"
	collectionsInstallerName = "install-ansible-collections.sh"
	collectionsLockName      = "ansible-collections.lock"
	pilotCLIDockerfilePath   = "images/Dockerfile.pilot-cli"
)

// requiredLockCollections are the collections the playbooks of this repository
// use directly: ansible.posix (the JSON stdout callback pilot's per-host verify
// reads, among others), community.docker, community.postgresql and
// community.general (nmcli, seport, sefcontext, ...). The lock lists more: the
// dependencies of these, which the offline installer needs to find in it.
var requiredLockCollections = []string{"ansible.posix", "community.docker", "community.postgresql", "community.general"}

// ---------------------------------------------------------------------------
// The lock file.
// ---------------------------------------------------------------------------

type lockedCollection struct {
	Line                       int
	FQCN, Release, URL, Commit string
}

var (
	lockFQCNRE    = regexp.MustCompile(`^[a-z0-9_]+\.[a-z0-9_]+$`)
	lockReleaseRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?$`)
	lockCommitRE  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// The repository policy for a lock entry's URL: the public repositories of the
	// ansible-collections organisation, over https. The installer itself accepts any
	// https:// or file:// URL (its own tests install from local repositories), so this
	// is what keeps a lock that someone edits to another source out of the repository.
	lockURLRE = regexp.MustCompile(`^https://github\.com/ansible-collections/[A-Za-z0-9._-]+(?:\.git)?$`)
)

// parseCollectionsLock reads a lock like the installer does: blank lines and lines
// whose first field starts with # are skipped, fields are separated by spaces and
// tabs only (a carriage return stays in the field and fails its shape), every other
// line is four fields. It reports the first line that is not valid.
func parseCollectionsLock(text string) ([]lockedCollection, error) {
	var out []lockedCollection
	seen := map[string]int{}
	for i, line := range strings.Split(text, "\n") {
		n := i + 1
		fields := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' })
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) != 4 {
			return nil, fmt.Errorf("%s:%d: want 4 fields <collection> <release> <git URL> <commit>, found %d", collectionsLockPath, n, len(fields))
		}
		c := lockedCollection{Line: n, FQCN: fields[0], Release: fields[1], URL: fields[2], Commit: fields[3]}
		switch {
		case !lockFQCNRE.MatchString(c.FQCN):
			return nil, fmt.Errorf("%s:%d: %q is not a <namespace>.<name> collection name", collectionsLockPath, n, c.FQCN)
		case !lockReleaseRE.MatchString(c.Release):
			return nil, fmt.Errorf("%s:%d: %s: %q is not a release number such as 1.2.3", collectionsLockPath, n, c.FQCN, c.Release)
		case !lockURLRE.MatchString(c.URL):
			return nil, fmt.Errorf("%s:%d: %s: the URL %q is not a repository under https://github.com/ansible-collections/", collectionsLockPath, n, c.FQCN, c.URL)
		case !lockCommitRE.MatchString(c.Commit):
			return nil, fmt.Errorf("%s:%d: %s: the commit %q is not a full 40-character lowercase hex commit: a tag, a branch or a short hash is not immutable", collectionsLockPath, n, c.FQCN, c.Commit)
		}
		if first, dup := seen[c.FQCN]; dup {
			return nil, fmt.Errorf("%s:%d: %s is already on line %d", collectionsLockPath, n, c.FQCN, first)
		}
		seen[c.FQCN] = n
		out = append(out, c)
	}
	return out, nil
}

// checkCollectionsLock holds the lock file to the repository policy.
func checkCollectionsLock(text string) error {
	entries, err := parseCollectionsLock(text)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return fmt.Errorf("%s lists no collection", collectionsLockPath)
	}
	have := map[string]bool{}
	for _, c := range entries {
		have[c.FQCN] = true
	}
	for _, want := range requiredLockCollections {
		if !have[want] {
			return fmt.Errorf("%s does not list %s, which the playbooks use (and CI and the image would no longer install it)", collectionsLockPath, want)
		}
	}
	return nil
}

// The lock variants below drive two tests: the repository policy above and the installer's
// own validation (ansible_collections_installer_script_test.go). A variant says what each must do,
// so the two readings of the lock cannot drift apart unnoticed: a variant the installer
// accepts but the policy refuses is a policy rule (host, organisation, required collections),
// a variant both refuse is a shape rule that has to be the same on both sides.
type lockVariant struct {
	name string
	text string
	// scriptRejects: the installer refuses the lock with exit status 2 before it calls
	// ansible-galaxy once. When false it gets as far as calling ansible-galaxy.
	scriptRejects bool
	// policyError is "" when the repository policy accepts the lock, otherwise a substring
	// of the error it gives.
	policyError string
}

const (
	lockLinePosix    = "ansible.posix                              2.2.2  https://github.com/ansible-collections/ansible.posix.git                          e98d9a0756458be1ac710988498000973889075c\n"
	lockLineDocker   = "community.docker                           5.4.2  https://github.com/ansible-collections/community.docker.git                       ade613b433b4511d918141ad926b88b5c623a207\n"
	lockLinePostgres = "community.postgresql                       5.1.5  https://github.com/ansible-collections/community.postgresql.git                   b71ac53bb95a8d04686c103b02be80b358e6fd9b\n"
	lockLineGeneral  = "community.general                          14.1.0 https://github.com/ansible-collections/community.general.git                      cc761228a823927e5e9e85a6d8b0683aa0269ddd\n"
	lockLineFilter   = "community.library_inventory_filtering_v1   1.1.5  https://github.com/ansible-collections/community.library_inventory_filtering.git  5f70dd8678885157cb186e8b64382a30cab3e12f\n"
	goodLockText     = "# comment\n\n" + lockLinePosix + lockLineDocker + lockLinePostgres + lockLineGeneral + "  # an indented comment\n" + lockLineFilter
)

func lockVariants(t *testing.T) []lockVariant {
	t.Helper()
	// with mutates the good lock once: the mutation must have something to change.
	with := func(old, new string) string { return mustReplaceOnce(t, goodLockText, old, new) }
	const posixCommit = "e98d9a0756458be1ac710988498000973889075c"
	const posixURL = "https://github.com/ansible-collections/ansible.posix.git"
	posixLine := func(release, url, commit string) string {
		return "ansible.posix " + release + " " + url + " " + commit + "\n"
	}
	only := func(line string) string {
		return line + lockLineDocker + lockLinePostgres + lockLineGeneral + lockLineFilter
	}
	return []lockVariant{
		{name: "the real shape", text: goodLockText},
		{name: "no newline at the end", text: strings.TrimSuffix(goodLockText, "\n")},
		{name: "tabs between fields", text: strings.ReplaceAll(goodLockText, "  ", "\t")},
		{name: "a pre-release number", text: only(posixLine("2.2.2-rc.1", posixURL, posixCommit))},
		{name: "a URL without .git", text: only(posixLine("2.2.2", "https://github.com/ansible-collections/ansible.posix", posixCommit))},

		{name: "a tag instead of a commit", text: with(posixCommit, "2.2.2"), scriptRejects: true, policyError: "not a full 40-character"},
		{name: "a v-prefixed tag", text: with(posixCommit, "v2.2.2"), scriptRejects: true, policyError: "not a full 40-character"},
		{name: "a branch instead of a commit", text: with(posixCommit, "main"), scriptRejects: true, policyError: "not a full 40-character"},
		{name: "a short commit", text: with(posixCommit, posixCommit[:7]), scriptRejects: true, policyError: "not a full 40-character"},
		{name: "a 39-character commit", text: with(posixCommit, posixCommit[:39]), scriptRejects: true, policyError: "not a full 40-character"},
		{name: "a 41-character commit", text: with(posixCommit, posixCommit+"0"), scriptRejects: true, policyError: "not a full 40-character"},
		{name: "an upper-case commit", text: with(posixCommit, strings.ToUpper(posixCommit)), scriptRejects: true, policyError: "not a full 40-character"},
		{name: "a commit with a non-hex character", text: with(posixCommit, "g"+posixCommit[1:]), scriptRejects: true, policyError: "not a full 40-character"},
		{name: "an http URL", text: with("https://github.com/ansible-collections/ansible.posix.git", "http://github.com/ansible-collections/ansible.posix.git"), scriptRejects: true, policyError: "not a repository under https://github.com/ansible-collections/"},
		{name: "an ssh URL", text: with("https://github.com/ansible-collections/ansible.posix.git", "git@github.com:ansible-collections/ansible.posix.git"), scriptRejects: true, policyError: "not a repository under https://github.com/ansible-collections/"},
		{name: "a git:// URL", text: with("https://github.com/ansible-collections/ansible.posix.git", "git://github.com/ansible-collections/ansible.posix.git"), scriptRejects: true, policyError: "not a repository under https://github.com/ansible-collections/"},
		{name: "a URL that is an option of git", text: with("https://github.com/ansible-collections/ansible.posix.git", "--upload-pack=touch"), scriptRejects: true, policyError: "not a repository under https://github.com/ansible-collections/"},
		{name: "another host", text: with("https://github.com/ansible-collections/ansible.posix.git", "https://gitlab.com/ansible-collections/ansible.posix.git"), policyError: "not a repository under https://github.com/ansible-collections/"},
		{name: "another organisation", text: with("https://github.com/ansible-collections/ansible.posix.git", "https://github.com/someone/ansible.posix.git"), policyError: "not a repository under https://github.com/ansible-collections/"},
		{name: "a look-alike host", text: with("https://github.com/ansible-collections/ansible.posix.git", "https://github.com.evil.example/ansible-collections/ansible.posix.git"), policyError: "not a repository under https://github.com/ansible-collections/"},
		{name: "a file URL", text: with("https://github.com/ansible-collections/ansible.posix.git", "file:///srv/git/ansible.posix.git"), policyError: "not a repository under https://github.com/ansible-collections/"},
		{name: "a name without a namespace", text: with("ansible.posix  ", "posix          "), scriptRejects: true, policyError: "not a <namespace>.<name> collection name"},
		{name: "an upper-case name", text: with("ansible.posix  ", "Ansible.posix  "), scriptRejects: true, policyError: "not a <namespace>.<name> collection name"},
		{name: "a name with three parts", text: with("ansible.posix  ", "a.ansible.posix"), scriptRejects: true, policyError: "not a <namespace>.<name> collection name"},
		{name: "a release that is not a number", text: with(" 2.2.2  ", " v2.2.2 "), scriptRejects: true, policyError: "not a release number"},
		{name: "a release with two parts", text: with(" 2.2.2  ", " 2.2    "), scriptRejects: true, policyError: "not a release number"},
		{name: "three fields", text: with(" 2.2.2  ", "  "), scriptRejects: true, policyError: "want 4 fields"},
		{name: "five fields", text: with(posixCommit+"\n", posixCommit+" extra\n"), scriptRejects: true, policyError: "want 4 fields"},
		{name: "a comment after a line", text: with(posixCommit+"\n", posixCommit+" # 2.2.2\n"), scriptRejects: true, policyError: "want 4 fields"},
		{name: "a collection twice", text: goodLockText + posixLine("2.2.2", posixURL, posixCommit), scriptRejects: true, policyError: "is already on line"},
		{name: "windows line endings on a line", text: with(posixCommit+"\n", posixCommit+"\r\n"), scriptRejects: true, policyError: "not a full 40-character"},
		{name: "windows line endings throughout", text: strings.ReplaceAll(goodLockText, "\n", "\r\n"), scriptRejects: true, policyError: "want 4 fields"},
		{name: "an empty lock", text: "", scriptRejects: true, policyError: "lists no collection"},
		{name: "only comments", text: "# nothing\n\n   \n\t# nothing\n", scriptRejects: true, policyError: "lists no collection"},
		{name: "a bad line after good ones", text: goodLockText + "community.extra 1.0.0 https://github.com/ansible-collections/community.extra.git main\n", scriptRejects: true, policyError: "not a full 40-character"},
		{name: "a required collection is missing", text: with(lockLinePostgres, ""), policyError: "does not list community.postgresql"},
		{name: "only the dependency is listed", text: lockLineFilter, policyError: "does not list ansible.posix"},
	}
}

func TestAnsibleCollectionsLockIsImmutableAndComplete(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRootForTest(t), filepath.FromSlash(collectionsLockPath)))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCollectionsLock(string(raw)); err != nil {
		t.Fatal(err)
	}
}

// TestAnsibleCollectionsLockGuardCatchesDrift is the negative control of the lock check: every
// way of writing the lock that is mutable or from another source fails and says why, and the
// shapes that are fine pass.
func TestAnsibleCollectionsLockGuardCatchesDrift(t *testing.T) {
	for _, v := range lockVariants(t) {
		t.Run(v.name, func(t *testing.T) {
			err := checkCollectionsLock(v.text)
			switch {
			case v.policyError == "" && err != nil:
				t.Fatalf("want the lock accepted, got: %v", err)
			case v.policyError != "" && err == nil:
				t.Fatalf("want an error containing %q, the lock was accepted", v.policyError)
			case v.policyError != "" && !strings.Contains(err.Error(), v.policyError):
				t.Fatalf("want an error containing %q, got: %v", v.policyError, err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Calls of the installer.
// ---------------------------------------------------------------------------

// collectionsInstall is one call of the collections installer.
type collectionsInstall struct {
	Program string   // the script as it is written in the call
	Args    []string // what follows it
}

// collectionInstallerCalls returns every simple command in the script that runs the installer
// (a script named install-ansible-collections.sh, wherever it is, run directly or by bash or
// sh, behind variable assignments, sudo and the like): a `chmod` of it, an `echo` or a mention
// in a comment is not a call. shellCommands and commandWords are the package's readers of shell
// text (ci_impact_narrow_readers_test.go).
func collectionInstallerCalls(content string) []collectionsInstall {
	var calls []collectionsInstall
	for _, cmd := range shellCommands(content) {
		words := commandWords(cmd)
		if len(words) == 0 {
			continue
		}
		if i := interpreterScript(words); i > 0 {
			words = words[i:]
		}
		if path.Base(words[0]) == collectionsInstallerName {
			calls = append(calls, collectionsInstall{Program: words[0], Args: words[1:]})
		}
	}
	return calls
}

func TestCollectionInstallerCallParsing(t *testing.T) {
	const call = "scripts/install-ansible-collections.sh images/ansible-collections.lock /usr/share/ansible/collections"
	for _, tc := range []struct {
		name, script string
		want         []collectionsInstall
	}{
		{"a plain call", call, []collectionsInstall{{collectionsInstallerPath, []string{collectionsLockPath, "/usr/share/ansible/collections"}}}},
		{"with sudo and bash", "sudo -E bash " + call, []collectionsInstall{{collectionsInstallerPath, []string{collectionsLockPath, "/usr/share/ansible/collections"}}}},
		{"with an assignment", "CI=1 " + call, []collectionsInstall{{collectionsInstallerPath, []string{collectionsLockPath, "/usr/share/ansible/collections"}}}},
		{"after && and in a list", "true && " + call + " || exit 1", []collectionsInstall{{collectionsInstallerPath, []string{collectionsLockPath, "/usr/share/ansible/collections"}}}},
		{"quoted arguments", `scripts/install-ansible-collections.sh "images/ansible-collections.lock" '/usr/share/ansible/collections'`, []collectionsInstall{{collectionsInstallerPath, []string{collectionsLockPath, "/usr/share/ansible/collections"}}}},
		{"continued lines", "scripts/install-ansible-collections.sh \\\n  images/ansible-collections.lock \\\n  /usr/share/ansible/collections", []collectionsInstall{{collectionsInstallerPath, []string{collectionsLockPath, "/usr/share/ansible/collections"}}}},
		{"an absolute path as in the image", "/tmp/c/install-ansible-collections.sh /tmp/c/ansible-collections.lock /dest", []collectionsInstall{{"/tmp/c/install-ansible-collections.sh", []string{"/tmp/c/ansible-collections.lock", "/dest"}}}},
		{"no arguments", "scripts/install-ansible-collections.sh", []collectionsInstall{{collectionsInstallerPath, []string{}}}},
		{"two calls", call + "\n" + call, []collectionsInstall{{collectionsInstallerPath, []string{collectionsLockPath, "/usr/share/ansible/collections"}}, {collectionsInstallerPath, []string{collectionsLockPath, "/usr/share/ansible/collections"}}}},
		{"a comment is not a call", "# " + call + "\nmake build", nil},
		{"chmod is not a call", "chmod +x scripts/install-ansible-collections.sh", nil},
		{"echo is not a call", "echo scripts/install-ansible-collections.sh", nil},
		{"another script is not a call", "scripts/install-other.sh a b", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := collectionInstallerCalls(tc.script)
			if len(got) != len(tc.want) {
				t.Fatalf("collectionInstallerCalls = %+v, want %+v", got, tc.want)
			}
			for i := range got {
				if got[i].Program != tc.want[i].Program || !slices.Equal(got[i].Args, tc.want[i].Args) {
					t.Fatalf("call %d = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// checkJobCollectionInstall holds one CI job to the rule: exactly one call of the installer, on
// the lock, into the delivery image's path. The path matters: the image installs into the
// system-wide directory because pilot gives every run its own ANSIBLE_HOME, which hides
// ~/.ansible/collections, so the Go tests that go through that runtime (the identity
// reconcile tests, TestDiagnoseRunWire_*) find collections only there.
func checkJobCollectionInstall(job string, calls []collectionsInstall, imageDest string) error {
	if len(calls) != 1 {
		return fmt.Errorf("CI job %s: found %d calls of %s, want exactly 1: the job's collections are the ones in %s, installed by the script the image build runs, without a request to galaxy.ansible.com (kjelly/pilot#457)",
			job, len(calls), collectionsInstallerPath, collectionsLockPath)
	}
	call := calls[0]
	if len(call.Args) != 2 {
		return fmt.Errorf("CI job %s: the installer is called with %d argument(s) %q, want <lock file> <destination directory>", job, len(call.Args), call.Args)
	}
	if call.Program != collectionsInstallerPath {
		return fmt.Errorf("CI job %s: calls %q, want %s", job, call.Program, collectionsInstallerPath)
	}
	if call.Args[0] != collectionsLockPath {
		return fmt.Errorf("CI job %s: installs from %q, want %s: the lock file is the one place that names a collection version", job, call.Args[0], collectionsLockPath)
	}
	if call.Args[1] != imageDest {
		return fmt.Errorf("CI job %s installs collections into %q, the delivery image into %q: pilot gives every run its own ANSIBLE_HOME, "+
			"which hides the default home path, so the Go tests that go through that runtime would not find the collections", job, call.Args[1], imageDest)
	}
	return nil
}

// workflowAnsibleToolchains returns, for every job of a workflow that installs ansible-core or
// calls the installer, what it installs; the jobs named in required are listed even when they
// install nothing.
func workflowAnsibleToolchains(workflowYAML string, required ...string) (map[string]ciAnsibleToolchain, error) {
	jobs, err := parseAnsibleToolchainJobs(workflowYAML)
	if err != nil {
		return nil, err
	}
	out := map[string]ciAnsibleToolchain{}
	for _, name := range required {
		out[name] = ciAnsibleToolchain{}
	}
	for name, job := range jobs {
		var toolchain ciAnsibleToolchain
		for _, step := range job.Steps {
			toolchain.core = append(toolchain.core, ansibleCoreRequirements(step.Run)...)
			toolchain.installs = append(toolchain.installs, collectionInstallerCalls(step.Run)...)
		}
		_, isRequired := out[name]
		if isRequired || len(toolchain.core) > 0 || len(toolchain.installs) > 0 {
			out[name] = toolchain
		}
	}
	return out, nil
}

// checkCICollectionInstalls: the delivery image installs its collections with the installer and
// the lock, and every job of ci.yml that installs ansible-core (job playbook-lint and job test
// even when they install nothing) does the same, into the image's path.
func checkCICollectionInstalls(image, ciYAML string) error {
	imageDest, err := imageCollectionsInstallDest(image)
	if err != nil {
		return err
	}
	jobs, err := ciAnsibleToolchains(ciYAML)
	if err != nil {
		return err
	}
	for _, name := range sortedCIAnsibleJobs(jobs) {
		if err := checkJobCollectionInstall(name, jobs[name].installs, imageDest); err != nil {
			return err
		}
	}
	return nil
}

// checkWorkflowCollectionInstalls: every job of another workflow that installs ansible-core
// (the detection-engine rollback workflow installs it for the ansible.posix.json callback)
// calls the installer once on the lock. Its destination is its own.
func checkWorkflowCollectionInstalls(file, workflowYAML string) error {
	jobs, err := workflowAnsibleToolchains(workflowYAML)
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(jobs)) {
		calls := jobs[name].installs
		if len(jobs[name].core) == 0 && len(calls) == 0 {
			continue
		}
		if len(calls) != 1 {
			return fmt.Errorf("%s job %s installs ansible-core and has %d calls of %s, want exactly 1 on %s", file, name, len(calls), collectionsInstallerPath, collectionsLockPath)
		}
		call := calls[0]
		switch {
		case len(call.Args) != 2 || call.Args[1] == "":
			return fmt.Errorf("%s job %s: the installer is called with %q, want <lock file> <destination directory>", file, name, call.Args)
		case call.Program != collectionsInstallerPath:
			return fmt.Errorf("%s job %s: calls %q, want %s", file, name, call.Program, collectionsInstallerPath)
		case call.Args[0] != collectionsLockPath:
			return fmt.Errorf("%s job %s: installs from %q, want %s", file, name, call.Args[0], collectionsLockPath)
		}
	}
	return nil
}

// imageCollectionsInstallDest checks how images/Dockerfile.pilot-cli installs collections and
// returns the directory it installs them into. The image copies the lock and the installer from
// the build context into a directory of its own and runs the copy on the copied lock, in a RUN of
// its own after the one that installs ansible-core (the installer needs ansible-galaxy), so the
// image gets the file CI gets, not a second list.
func imageCollectionsInstallDest(dockerfile string) (string, error) {
	type copyInstruction struct {
		line    int
		flags   []string
		sources []string
		dest    string
	}
	var (
		copies  []copyInstruction
		calls   []collectionsInstall
		callRun = -1
		coreRun = -1
		callHas []string
	)
	for i, line := range strings.Split(joinShellContinuations(dockerfile), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "COPY", "ADD":
			var flags, args []string
			for _, f := range fields[1:] {
				if strings.HasPrefix(f, "--") {
					flags = append(flags, f)
				} else {
					args = append(args, f)
				}
			}
			if len(args) < 2 {
				continue
			}
			sources := args[:len(args)-1]
			if slices.Contains(sources, collectionsLockPath) || slices.Contains(sources, collectionsInstallerPath) {
				copies = append(copies, copyInstruction{line: i, flags: flags, sources: sources, dest: args[len(args)-1]})
			}
		case "RUN":
			body := strings.TrimPrefix(strings.TrimSpace(line), fields[0])
			if len(ansibleCoreRequirements(line)) > 0 {
				coreRun = i
			}
			for _, c := range collectionInstallerCalls(body) {
				calls = append(calls, c)
				callRun = i
				callHas = ansibleCoreRequirements(line)
			}
		}
	}
	if len(calls) != 1 {
		return "", fmt.Errorf("%s: found %d calls of %s, want exactly 1: the image installs the collections the lock names with the installer CI uses, not by name from galaxy.ansible.com (kjelly/pilot#457)", pilotCLIDockerfilePath, len(calls), collectionsInstallerName)
	}
	if len(copies) != 1 {
		return "", fmt.Errorf("%s: found %d COPY instructions of %s or %s, want exactly 1 that copies both into one directory", pilotCLIDockerfilePath, len(copies), collectionsLockPath, collectionsInstallerPath)
	}
	cp := copies[0]
	if len(cp.flags) > 0 {
		return "", fmt.Errorf("%s: the COPY of the lock and the installer has options %q: they have to come from the build context, the same files CI uses", pilotCLIDockerfilePath, cp.flags)
	}
	if len(cp.sources) != 2 || !slices.Contains(cp.sources, collectionsLockPath) || !slices.Contains(cp.sources, collectionsInstallerPath) {
		return "", fmt.Errorf("%s: the COPY copies %q, want exactly %s and %s", pilotCLIDockerfilePath, cp.sources, collectionsLockPath, collectionsInstallerPath)
	}
	if !strings.HasPrefix(cp.dest, "/") || !strings.HasSuffix(cp.dest, "/") {
		return "", fmt.Errorf("%s: the COPY of the lock and the installer goes to %q, want an absolute directory ending in /", pilotCLIDockerfilePath, cp.dest)
	}
	call := calls[0]
	if call.Program != cp.dest+collectionsInstallerName {
		return "", fmt.Errorf("%s: runs %q, want the copy of the installer, %s", pilotCLIDockerfilePath, call.Program, cp.dest+collectionsInstallerName)
	}
	if len(call.Args) != 2 {
		return "", fmt.Errorf("%s: the installer is called with %d argument(s) %q, want <lock file> <destination directory>", pilotCLIDockerfilePath, len(call.Args), call.Args)
	}
	if call.Args[0] != cp.dest+collectionsLockName {
		return "", fmt.Errorf("%s: the installer reads %q, want the copied lock, %s", pilotCLIDockerfilePath, call.Args[0], cp.dest+collectionsLockName)
	}
	if !strings.HasPrefix(call.Args[1], "/") {
		return "", fmt.Errorf("%s: the installer installs into %q, want an absolute path", pilotCLIDockerfilePath, call.Args[1])
	}
	if cp.line > callRun {
		return "", fmt.Errorf("%s: the COPY of the lock and the installer comes after the RUN that uses them", pilotCLIDockerfilePath)
	}
	if len(callHas) > 0 {
		return "", fmt.Errorf("%s: the collections are installed in the RUN that installs ansible-core: keep them in a RUN of their own after it, so changing the lock does not reinstall ansible-core", pilotCLIDockerfilePath)
	}
	if coreRun < 0 || coreRun > callRun {
		return "", fmt.Errorf("%s: the installer runs before ansible-core is installed, and it needs ansible-galaxy", pilotCLIDockerfilePath)
	}
	return call.Args[1], nil
}

func TestAnsibleCollectionsAreInstalledFromTheLockEverywhere(t *testing.T) {
	root := repoRootForTest(t)
	image := readPilotCLIDockerfile(t)
	if err := checkCICollectionInstalls(image, readCIYAML(t)); err != nil {
		t.Fatal(err)
	}
	workflows, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.y*ml"))
	if err != nil || len(workflows) == 0 {
		t.Fatalf("no workflow found: %v", err)
	}
	for _, file := range workflows {
		base := filepath.Base(file)
		if base == "ci.yml" {
			continue // held above, with the image's path
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkWorkflowCollectionInstalls(".github/workflows/"+base, string(raw)); err != nil {
			t.Error(err)
		}
	}
	// The rollback workflow is the other place that installs ansible-core: it has to be among the
	// workflows checked above, or the loop would pass for the wrong reason.
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "detection-engine-rollback.yml"))
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := workflowAnsibleToolchains(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, job := range jobs {
		found = found || len(job.core) > 0 && len(job.installs) == 1
	}
	if !found {
		t.Fatal("detection-engine-rollback.yml: expected a job that installs ansible-core and calls the collections installer")
	}
}

// TestAnsibleCollectionsInstallGuardCatchesDrift is the negative control of the install checks,
// run on the real ci.yml, the real Dockerfile and the real rollback workflow: each case breaks
// one thing and names it, and the cases that must pass show what is allowed.
func TestAnsibleCollectionsInstallGuardCatchesDrift(t *testing.T) {
	ci, image := readCIYAML(t), readPilotCLIDockerfile(t)
	rollbackRaw, err := os.ReadFile(filepath.Join(repoRootForTest(t), ".github", "workflows", "detection-engine-rollback.yml"))
	if err != nil {
		t.Fatal(err)
	}
	rollback := string(rollbackRaw)
	const ciCall = "scripts/install-ansible-collections.sh images/ansible-collections.lock /usr/share/ansible/collections"
	const rollbackCall = "scripts/install-ansible-collections.sh images/ansible-collections.lock .verification/collections"
	const imageCopy = "COPY images/ansible-collections.lock scripts/install-ansible-collections.sh /tmp/ansible-collections/"
	const imageRun = "RUN /tmp/ansible-collections/install-ansible-collections.sh \\\n        /tmp/ansible-collections/ansible-collections.lock \\\n        /usr/share/ansible/collections"
	const imageRunFull = imageRun + " \\\n    && rm -rf /tmp/ansible-collections"

	// In every job of the real ci.yml that installs collections, break the call.
	for _, job := range []string{"playbook-lint", "test", "test-ansible-22", "mcp-remote"} {
		for _, tc := range []struct {
			name   string
			mutate func(region string) string
			want   string
		}{
			{"the call is gone", func(r string) string { return mustReplaceOnce(t, r, ciCall, "true") }, "found 0 calls of " + collectionsInstallerPath},
			{"another lock", func(r string) string {
				return mustReplaceOnce(t, r, ciCall, "scripts/install-ansible-collections.sh images/ansible-collections.lock.new /usr/share/ansible/collections")
			}, "installs from"},
			{"another path", func(r string) string {
				return mustReplaceOnce(t, r, ciCall, "scripts/install-ansible-collections.sh images/ansible-collections.lock ~/.ansible/collections")
			}, "installs collections into"},
			{"no destination", func(r string) string {
				return mustReplaceOnce(t, r, ciCall, "scripts/install-ansible-collections.sh images/ansible-collections.lock")
			}, "the installer is called with 1 argument(s)"},
			{"a second call", func(r string) string { return mustReplaceOnce(t, r, ciCall, ciCall+"\n          "+ciCall) }, "found 2 calls"},
			{"another script", func(r string) string {
				return mustReplaceOnce(t, r, ciCall, "scripts/install-collections.sh images/ansible-collections.lock /usr/share/ansible/collections")
			}, "found 0 calls"},
		} {
			t.Run(job+"/"+tc.name, func(t *testing.T) {
				mutated := mutateRealJob(t, ci, job, tc.mutate)
				err := checkCICollectionInstalls(image, mutated)
				if err == nil || !strings.Contains(err.Error(), "CI job "+job) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("want an error for CI job %s containing %q, got: %v", job, tc.want, err)
				}
			})
		}
	}

	for _, tc := range []struct {
		name  string
		ci    string
		image string
		want  string // "" = must pass
	}{
		{name: "the real files", ci: ci, image: image},
		{name: "playbook-lint is gone", ci: mustReplaceOnce(t, ci, "\n  playbook-lint:\n", "\n  playbook-lint-renamed:\n"), image: image, want: "CI job playbook-lint: found 0 calls"},
		{name: "the image copies another lock", ci: ci, image: mustReplaceOnce(t, image, imageCopy, "COPY images/ansible-collections.lock.old scripts/install-ansible-collections.sh /tmp/ansible-collections/"), want: "COPY copies"},
		{name: "the image does not copy the installer", ci: ci, image: mustReplaceOnce(t, image, imageCopy, "COPY images/ansible-collections.lock /tmp/ansible-collections/"), want: "the COPY copies"},
		{name: "the image copies from another stage", ci: ci, image: mustReplaceOnce(t, image, imageCopy, "COPY --from=builder images/ansible-collections.lock scripts/install-ansible-collections.sh /tmp/ansible-collections/"), want: "has options"},
		{name: "the image copies to a file", ci: ci, image: mustReplaceOnce(t, image, imageCopy, "COPY images/ansible-collections.lock scripts/install-ansible-collections.sh /tmp/ansible-collections"), want: "want an absolute directory ending in /"},
		{name: "the image runs the installer from the build context", ci: ci, image: mustReplaceOnce(t, image, imageRun, "RUN scripts/install-ansible-collections.sh \\\n        /tmp/ansible-collections/ansible-collections.lock \\\n        /usr/share/ansible/collections"), want: "want the copy of the installer"},
		{name: "the image reads the lock from the build context", ci: ci, image: mustReplaceOnce(t, image, imageRun, "RUN /tmp/ansible-collections/install-ansible-collections.sh \\\n        images/ansible-collections.lock \\\n        /usr/share/ansible/collections"), want: "want the copied lock"},
		{name: "the image installs into a relative path", ci: ci, image: mustReplaceOnce(t, image, imageRun, "RUN /tmp/ansible-collections/install-ansible-collections.sh \\\n        /tmp/ansible-collections/ansible-collections.lock \\\n        collections"), want: "want an absolute path"},
		{name: "the image has no destination", ci: ci, image: mustReplaceOnce(t, image, imageRun, "RUN /tmp/ansible-collections/install-ansible-collections.sh /tmp/ansible-collections/ansible-collections.lock"), want: "the installer is called with 1 argument(s)"},
		{name: "the image installs by name again", ci: ci, image: mustReplaceOnce(t, image, imageRun, "RUN ansible-galaxy collection install ansible.posix"), want: "found 0 calls"},
		{name: "the image calls the installer twice", ci: ci, image: mustReplaceOnce(t, image, imageRun, imageRun+"\nRUN /tmp/ansible-collections/install-ansible-collections.sh /tmp/ansible-collections/ansible-collections.lock /opt/other"), want: "found 2 calls"},
		{name: "the image copies after it installs", ci: ci, image: mustReplaceOnce(t, mustReplaceOnce(t, image, imageCopy+"\n", ""), imageRunFull, imageRunFull+"\n"+imageCopy), want: "comes after the RUN that uses them"},
		{name: "the image installs the collections in the RUN of ansible-core", ci: ci, image: mustReplaceOnce(t, image, "        psycopg2-binary\n", "        psycopg2-binary \\\n    && /tmp/ansible-collections/install-ansible-collections.sh /tmp/ansible-collections/ansible-collections.lock /usr/share/ansible/collections\n"), want: "found 2 calls"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkCICollectionInstalls(tc.image, tc.ci)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("want every check to pass, got: %v", err)
			case tc.want != "" && err == nil:
				t.Fatalf("want an error containing %q, every check passed", tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Fatalf("want an error containing %q, got: %v", tc.want, err)
			}
		})
	}

	t.Run("the rollback workflow", func(t *testing.T) {
		if err := checkWorkflowCollectionInstalls("rollback", rollback); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ name, from, to, want string }{
			{"the call is gone", rollbackCall, "true", "has 0 calls"},
			{"another lock", rollbackCall, "scripts/install-ansible-collections.sh images/other.lock .verification/collections", "installs from"},
			{"no destination", rollbackCall, "scripts/install-ansible-collections.sh images/ansible-collections.lock", "the installer is called with"},
			{"by name again", rollbackCall, "ansible-galaxy collection install ansible.posix -p .verification/collections", "has 0 calls"},
			{"a second call", rollbackCall, rollbackCall + "\n          " + rollbackCall, "has 2 calls"},
		} {
			err := checkWorkflowCollectionInstalls("rollback", mustReplaceOnce(t, rollback, tc.from, tc.to))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: want an error containing %q, got: %v", tc.name, tc.want, err)
			}
		}
	})
}

// ---------------------------------------------------------------------------
// Nothing else installs collections.
// ---------------------------------------------------------------------------

// galaxyProgramRE finds the program name ansible-galaxy wherever a shell can run it from: after
// white space, a path (`/opt/pipx/bin/ansible-galaxy`), a quote (`bash -c 'ansible-galaxy ...'`,
// `"ansible-galaxy" ...`), a `(` or a backtick. Only a character that could be part of another
// program name before it (`my-ansible-galaxy`) disqualifies; galaxyInstallCommands does the same
// for the characters after it (`ansible-galaxy-docs`). The submatch is the program name's own
// position.
var galaxyProgramRE = regexp.MustCompile("(?:^|[^A-Za-z0-9_-])[\"']?(ansible-galaxy)")

// galaxyInstallCommands returns every ansible-galaxy command in the file's non-comment lines that
// installs collections, from the program name to the next shell operator (`;`, `&`, `|` or the end
// of the line), quotes removed and white space collapsed, so a closing quote or parenthesis of an
// enclosing `bash -c '...'` or `$(...)` is not part of it and an exact command can be compared.
//
// A command installs collections when the word `install` follows the program name before any word
// `role`: whatever options, and whatever values of those options, come between (`-vvv`,
// `--server URL`, `collection`). That is a class, not a list of spellings: a pattern that wants
// white space before the program name, or only options between it and `collection install`,
// misses `sudo bash -c 'ansible-galaxy collection install x.y'`, an absolute path to the
// program and a quoted program name. `ansible-galaxy role install` and
// `ansible-galaxy collection list` do not install collections.
//
// Not seen: a program name that is built at run time ($GALAXY collection install,
// python -m ansible.cli.galaxy) and a command that is split over lines without a backslash.
func galaxyInstallCommands(content string) []string {
	text := joinShellContinuations(content)
	var cmds []string
	for _, loc := range galaxyProgramRE.FindAllStringSubmatchIndex(text, -1) {
		start := loc[2]
		tail := text[start:]
		// The name ends at white space, a comma (exec form) or the end, after an optional closing quote.
		if after := strings.TrimPrefix(strings.TrimPrefix(tail[len("ansible-galaxy"):], `"`), "'"); after != "" && !strings.ContainsRune(" \t,", rune(after[0])) {
			continue
		}
		if i := strings.IndexAny(tail, ";&|\n"); i >= 0 {
			tail = tail[:i]
		}
		// A comma separates the words of a Dockerfile's exec form: RUN ["ansible-galaxy", "collection", ...].
		words := strings.Fields(strings.NewReplacer("'", "", "\"", "", ",", " ").Replace(tail))
		for _, w := range words[1:] {
			if w == "role" {
				break
			}
			if w == "install" {
				cmds = append(cmds, strings.TrimRight(strings.Join(words, " "), ")`]"))
				break
			}
		}
	}
	return cmds
}

type galaxyInstallExemption struct {
	command string // the exact command (white space collapsed) that is allowed in the file
	reason  string
}

// galaxyInstallExemptions are the files that may run `ansible-galaxy collection install` although
// they are not the installer. A stale entry (the file is gone, or no longer runs exactly that
// command) fails the check.
var galaxyInstallExemptions = map[string]galaxyInstallExemption{
	"images/evidence-controller/Dockerfile": {
		command: "ansible-galaxy collection install --offline --no-deps -p /opt/pilot-controller/collections /opt/pilot-controller/ansible-posix.tar.gz",
		reason: "an offline install of one tarball that the Dockerfile ADDs with --checksum=sha256:..., so the content is pinned and the install contacts no server; " +
			"the ADD itself still downloads the tarball from galaxy.ansible.com, a separate defect that this change does not claim to fix; it is tracked on kjelly/pilot#457",
	},
}

// checkNoGalaxyInstalls holds the files (path relative to the repository root, content) to the rule
// that collections are installed only by the installer: any other `ansible-galaxy collection
// install` fails, unless exempted with its exact command.
func checkNoGalaxyInstalls(files map[string]string, exemptions map[string]galaxyInstallExemption) error {
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if name == collectionsInstallerPath {
			continue // the installer is the one place; checkInstallerScript holds its call
		}
		for _, cmd := range galaxyInstallCommands(files[name]) {
			if ex, ok := exemptions[name]; ok && cmd == ex.command {
				continue
			}
			return fmt.Errorf("%s runs `%s`: install collections with %s from %s. A bare ansible-galaxy install resolves names from galaxy.ansible.com, where versions float and an outage fails the job (kjelly/pilot#457)",
				name, cmd, collectionsInstallerPath, collectionsLockPath)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(exemptions)) {
		content, ok := files[name]
		if !ok {
			return fmt.Errorf("galaxyInstallExemptions lists %s, which is not in the files scanned (.github, images, scripts, Makefile): remove the entry", name)
		}
		if !slices.Contains(galaxyInstallCommands(content), exemptions[name].command) {
			return fmt.Errorf("galaxyInstallExemptions lists %s for `%s`, which the file no longer runs: remove the entry", name, exemptions[name].command)
		}
	}
	return nil
}

// checkInstallerScript holds the installer itself: it calls ansible-galaxy to install collections
// once, offline, and does not skip the dependency check.
func checkInstallerScript(script string) error {
	cmds := galaxyInstallCommands(script)
	if len(cmds) != 1 {
		return fmt.Errorf("%s runs %d ansible-galaxy install commands %q, want exactly 1 (the one every attempt repeats)", collectionsInstallerPath, len(cmds), cmds)
	}
	words := strings.Fields(cmds[0])
	if !slices.Contains(words, "--offline") {
		return fmt.Errorf("%s runs `%s` without --offline: the install must not contact a Galaxy server", collectionsInstallerPath, cmds[0])
	}
	if slices.Contains(words, "--no-deps") {
		return fmt.Errorf("%s runs `%s` with --no-deps: offline, a dependency that is missing from the lock must fail the install and be named, not be skipped", collectionsInstallerPath, cmds[0])
	}
	return nil
}

// collectionScanFiles reads the files checkNoGalaxyInstalls looks at: the Makefile and every file
// under .github, images and scripts (not Python caches). Keys are slash paths relative to root.
func collectionScanFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	add := func(rel string) {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		files[rel] = string(raw)
	}
	add("Makefile")
	for _, dir := range []string{".github", "images", "scripts"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			if d.Type().IsRegular() {
				add(filepath.ToSlash(rel))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func TestNoAnsibleGalaxyInstallOutsideTheInstaller(t *testing.T) {
	root := repoRootForTest(t)
	files := collectionScanFiles(t, root)
	for _, must := range []string{"Makefile", ".github/workflows/ci.yml", ".github/workflows/detection-engine-rollback.yml", pilotCLIDockerfilePath, "images/evidence-controller/Dockerfile", collectionsInstallerPath} {
		if _, ok := files[must]; !ok {
			t.Fatalf("the scan does not cover %s", must)
		}
	}
	if err := checkNoGalaxyInstalls(files, galaxyInstallExemptions); err != nil {
		t.Fatal(err)
	}
	if err := checkInstallerScript(files[collectionsInstallerPath]); err != nil {
		t.Fatal(err)
	}
	for name, ex := range galaxyInstallExemptions {
		if strings.TrimSpace(ex.reason) == "" {
			t.Errorf("the exemption for %s has no reason", name)
		}
	}
}

func TestNoAnsibleGalaxyInstallGuardCatchesDrift(t *testing.T) {
	const (
		byName    = "ansible-galaxy collection install ansible.posix community.docker"
		exemptCmd = "ansible-galaxy collection install --offline --no-deps -p /opt/c /opt/c/ansible-posix.tar.gz"
	)
	exempt := map[string]galaxyInstallExemption{"images/evidence-controller/Dockerfile": {command: exemptCmd, reason: "x"}}
	workflow := func(run string) string {
		return "jobs:\n  a:\n    steps:\n      - run: |\n          " + strings.ReplaceAll(run, "\n", "\n          ") + "\n"
	}
	for _, tc := range []struct {
		name   string
		files  map[string]string
		exempt bool   // the evidence-controller exemption is in force
		want   string // "" = passes
	}{
		{name: "nothing installs", files: map[string]string{"Makefile": "build:\n\tgo build ./...\n"}},
		{name: "the installer is the one place", files: map[string]string{collectionsInstallerPath: "ansible-galaxy collection install --offline -r x -p y\n"}},
		{name: "comments do not install", files: map[string]string{".github/workflows/ci.yml": workflow("# " + byName + "\nmake build"), pilotCLIDockerfilePath: "# RUN " + byName + "\n"}},
		{name: "a role install is not a collection install", files: map[string]string{"scripts/x.sh": "ansible-galaxy role install geerlingguy.docker\n"}},
		{name: "collection list is not an install", files: map[string]string{".github/workflows/ci.yml": workflow("ansible-galaxy collection list"), pilotCLIDockerfilePath: "RUN ansible-galaxy collection list\n"}},
		{name: "collection verify, download and build are not an install", files: map[string]string{"scripts/x.sh": "ansible-galaxy collection verify x.y\nansible-galaxy collection download x.y\nansible-galaxy collection build\n"}},
		{name: "another program whose name ends in ansible-galaxy", files: map[string]string{"scripts/x.sh": "my-ansible-galaxy collection install x.y\n"}},
		{name: "another program whose name starts with ansible-galaxy", files: map[string]string{"scripts/x.sh": "ansible-galaxy-docs collection install x.y\n"}},
		{name: "a role install inside bash -c is not a collection install", files: map[string]string{".github/workflows/ci.yml": workflow("sudo bash -c 'ansible-galaxy role install geerlingguy.docker'")}},
		{name: "a command that only mentions the program", files: map[string]string{"scripts/x.sh": "which ansible-galaxy && pip install ansible-core\n"}},
		{name: "the word install after another command", files: map[string]string{"scripts/x.sh": "ansible-galaxy collection list\npip install x\n"}},
		{name: "the word install after a shell operator", files: map[string]string{"scripts/x.sh": "ansible-galaxy collection list && pip install x\n"}},
		{name: "the exempt command", files: map[string]string{"images/evidence-controller/Dockerfile": "RUN " + exemptCmd + "\nRUN true\n"}, exempt: true},
		{name: "the exempt command inside bash -c: the closing quote is not part of it", files: map[string]string{"images/evidence-controller/Dockerfile": "RUN bash -c '" + exemptCmd + "'\n"}, exempt: true},
		{name: "the exempt command inside a double-quoted bash -c", files: map[string]string{"images/evidence-controller/Dockerfile": "RUN bash -c \"" + exemptCmd + "\"\n"}, exempt: true},
		{name: "the exempt command in the exec form", files: map[string]string{"images/evidence-controller/Dockerfile": `RUN ["ansible-galaxy", "collection", "install", "--offline", "--no-deps", "-p", "/opt/c", "/opt/c/ansible-posix.tar.gz"]` + "\n"}, exempt: true},
		{name: "the exempt command in a command substitution", files: map[string]string{"images/evidence-controller/Dockerfile": "RUN x=$(" + exemptCmd + ")\n"}, exempt: true},
		{name: "the exempt command split over lines", files: map[string]string{"images/evidence-controller/Dockerfile": "RUN ansible-galaxy collection install --offline --no-deps \\\n    -p /opt/c \\\n    /opt/c/ansible-posix.tar.gz\n"}, exempt: true},
		{name: "the exempt command in another file is not exempt", files: map[string]string{"images/other/Dockerfile": "RUN " + exemptCmd + "\n"}, exempt: true, want: "images/other/Dockerfile runs"},

		// A command that wraps or spells the program differently is the same install. These are
		// the shapes the first version of this guard missed, in ci.yml and in the Dockerfile.
		{name: "ci.yml: a quoted bash -c", files: map[string]string{".github/workflows/ci.yml": workflow("sudo bash -c 'ansible-galaxy collection install x.y'")}, want: ".github/workflows/ci.yml runs `ansible-galaxy collection install x.y`"},
		{name: "ci.yml: a double-quoted bash -c", files: map[string]string{".github/workflows/ci.yml": workflow(`sudo bash -c "ansible-galaxy collection install x.y"`)}, want: ".github/workflows/ci.yml runs `ansible-galaxy collection install x.y`"},
		{name: "ci.yml: an absolute path", files: map[string]string{".github/workflows/ci.yml": workflow("/opt/pipx/bin/ansible-galaxy collection install x.y")}, want: ".github/workflows/ci.yml runs"},
		{name: "ci.yml: a quoted program name", files: map[string]string{".github/workflows/ci.yml": workflow(`"ansible-galaxy" collection install x.y`)}, want: ".github/workflows/ci.yml runs `ansible-galaxy collection install x.y`"},
		{name: "ci.yml: a single-quoted path", files: map[string]string{".github/workflows/ci.yml": workflow(`'/usr/local/bin/ansible-galaxy' collection install x.y`)}, want: ".github/workflows/ci.yml runs"},
		{name: "ci.yml: in a command substitution", files: map[string]string{".github/workflows/ci.yml": workflow("out=$(ansible-galaxy collection install x.y)")}, want: ".github/workflows/ci.yml runs `ansible-galaxy collection install x.y`"},
		{name: "ci.yml: in backticks", files: map[string]string{".github/workflows/ci.yml": workflow("out=`ansible-galaxy collection install x.y`")}, want: ".github/workflows/ci.yml runs `ansible-galaxy collection install x.y`"},
		{name: "ci.yml: an option with a separate value before the subcommand", files: map[string]string{".github/workflows/ci.yml": workflow("ansible-galaxy --server https://galaxy.example.org collection install x.y")}, want: ".github/workflows/ci.yml runs"},
		{name: "ci.yml: options and values before install", files: map[string]string{".github/workflows/ci.yml": workflow("ansible-galaxy -vvv -c collection --timeout 5 install x.y")}, want: ".github/workflows/ci.yml runs"},
		{name: "ci.yml: after xargs", files: map[string]string{".github/workflows/ci.yml": workflow("echo x.y | xargs ansible-galaxy collection install")}, want: ".github/workflows/ci.yml runs `ansible-galaxy collection install`"},
		{name: "a Dockerfile: a quoted bash -c", files: map[string]string{pilotCLIDockerfilePath: "RUN bash -c 'ansible-galaxy collection install x.y'\n"}, want: pilotCLIDockerfilePath + " runs `ansible-galaxy collection install x.y`"},
		{name: "a Dockerfile: a double-quoted bash -c after &&", files: map[string]string{pilotCLIDockerfilePath: "RUN uv pip install x \\\n    && bash -c \"ansible-galaxy collection install x.y\"\n"}, want: pilotCLIDockerfilePath + " runs `ansible-galaxy collection install x.y`"},
		{name: "a Dockerfile: an absolute path", files: map[string]string{pilotCLIDockerfilePath: "RUN /usr/local/bin/ansible-galaxy collection install x.y\n"}, want: pilotCLIDockerfilePath + " runs"},
		{name: "a Dockerfile: a quoted program name", files: map[string]string{pilotCLIDockerfilePath: "RUN \"ansible-galaxy\" collection install x.y\n"}, want: pilotCLIDockerfilePath + " runs"},
		{name: "a Dockerfile: the exec form", files: map[string]string{pilotCLIDockerfilePath: `RUN ["ansible-galaxy", "collection", "install", "x.y"]` + "\n"}, want: pilotCLIDockerfilePath + " runs `ansible-galaxy collection install x.y`"},
		{name: "a Dockerfile: the exec form of a role install is not an install of collections", files: map[string]string{pilotCLIDockerfilePath: `RUN ["ansible-galaxy", "role", "install", "x.y"]` + "\n"}},
		{name: "a workflow installs by name", files: map[string]string{".github/workflows/ci.yml": workflow(byName)}, want: ".github/workflows/ci.yml runs `" + byName},
		{name: "a workflow with -p", files: map[string]string{".github/workflows/x.yml": workflow("ansible-galaxy collection install -p /usr/share/ansible/collections ansible.posix")}, want: ".github/workflows/x.yml runs"},
		{name: "options before the subcommand", files: map[string]string{"scripts/x.sh": "ansible-galaxy -vvv collection install ansible.posix\n"}, want: "scripts/x.sh runs"},
		{name: "extra spaces", files: map[string]string{"scripts/x.sh": "ansible-galaxy   collection   install ansible.posix\n"}, want: "scripts/x.sh runs"},
		{name: "the bare install of a requirements file", files: map[string]string{"scripts/x.sh": "ansible-galaxy install -r requirements.yml\n"}, want: "scripts/x.sh runs"},
		{name: "a Dockerfile installs by name", files: map[string]string{pilotCLIDockerfilePath: "RUN uv pip install x \\\n    && ansible-galaxy collection install \\\n        ansible.posix\n"}, want: pilotCLIDockerfilePath + " runs"},
		{name: "the Makefile installs", files: map[string]string{"Makefile": "deps:\n\tansible-galaxy collection install ansible.posix\n"}, want: "Makefile runs"},
		{name: "a script installs after &&", files: map[string]string{"scripts/y.sh": "cd x && ansible-galaxy collection install ansible.posix\n"}, want: "scripts/y.sh runs"},
		{name: "another Dockerfile under images", files: map[string]string{"images/other/Dockerfile": "RUN ansible-galaxy collection install ansible.posix\n"}, want: "images/other/Dockerfile runs"},
		{name: "the exempt file installs by name", files: map[string]string{"images/evidence-controller/Dockerfile": "RUN " + exemptCmd + "\nRUN " + byName + "\n"}, exempt: true, want: "images/evidence-controller/Dockerfile runs"},
		{name: "the exempt file adds a quoted by-name install", files: map[string]string{"images/evidence-controller/Dockerfile": "RUN " + exemptCmd + "\nRUN bash -c 'ansible-galaxy collection install ansible.posix'\n"}, exempt: true, want: "images/evidence-controller/Dockerfile runs `ansible-galaxy collection install ansible.posix`"},
		{name: "the exempt command with another option inside bash -c", files: map[string]string{"images/evidence-controller/Dockerfile": "RUN bash -c 'ansible-galaxy collection install --offline -p /opt/c /opt/c/ansible-posix.tar.gz'\n"}, exempt: true, want: "images/evidence-controller/Dockerfile runs"},
		{name: "the exempt file changes its command", files: map[string]string{"images/evidence-controller/Dockerfile": "RUN ansible-galaxy collection install --offline -p /opt/c /opt/c/ansible-posix.tar.gz\n"}, exempt: true, want: "images/evidence-controller/Dockerfile runs"},
		{name: "the exemption is stale: the file is gone", files: map[string]string{"Makefile": ""}, exempt: true, want: "not in the files scanned"},
		{name: "the exemption is stale: the command is gone", files: map[string]string{"images/evidence-controller/Dockerfile": "RUN true\n"}, exempt: true, want: "no longer runs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var exemptions map[string]galaxyInstallExemption
			if tc.exempt {
				exemptions = exempt
			}
			err := checkNoGalaxyInstalls(tc.files, exemptions)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("want the files accepted, got: %v", err)
			case tc.want != "" && err == nil:
				t.Fatalf("want an error containing %q, the files were accepted", tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Fatalf("want an error containing %q, got: %v", tc.want, err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// The installer's worst case fits the job that runs it.
// ---------------------------------------------------------------------------

// installerBudgetMargin is what a job needs besides the installer's worst case, at most: setting up
// Python and `pip install` of ansible-core (about a minute, measured), and in playbook-lint, the
// smallest budget that calls the installer, the lint run that follows (about two minutes).
const installerBudgetMargin = 3 * time.Minute

// githubDefaultJobMinutes is GitHub's limit for a job that sets no timeout-minutes.
const githubDefaultJobMinutes = 360

var (
	installerMaxAttemptsRE = regexp.MustCompile(`(?m)^readonly MAX_ATTEMPTS=(\d+)$`)
	installerSecondsRE     = func(name string) *regexp.Regexp {
		return regexp.MustCompile(`(?m)^readonly ` + name + `=(\d+)s$`)
	}
	installerBackoffRE = regexp.MustCompile(`(?m)^readonly -a BACKOFF=\(([0-9 ]*)\)$`)
)

// installerWorstCase reads the installer's constants and returns the longest it can run when every
// attempt hits its time limit and has to be killed: MAX_ATTEMPTS times (ATTEMPT_TIMEOUT +
// KILL_AFTER), plus the pauses between the attempts.
func installerWorstCase(script string) (time.Duration, error) {
	m := installerMaxAttemptsRE.FindStringSubmatch(script)
	if m == nil {
		return 0, fmt.Errorf("%s has no line `readonly MAX_ATTEMPTS=<n>`", collectionsInstallerPath)
	}
	attempts, _ := strconv.Atoi(m[1])
	var seconds [2]int
	for i, name := range []string{"ATTEMPT_TIMEOUT", "KILL_AFTER"} {
		m := installerSecondsRE(name).FindStringSubmatch(script)
		if m == nil {
			return 0, fmt.Errorf("%s has no line `readonly %s=<n>s`", collectionsInstallerPath, name)
		}
		seconds[i], _ = strconv.Atoi(m[1])
	}
	m = installerBackoffRE.FindStringSubmatch(script)
	if m == nil {
		return 0, fmt.Errorf("%s has no line `readonly -a BACKOFF=(<seconds> ...)`", collectionsInstallerPath)
	}
	backoff := strings.Fields(m[1])
	if attempts < 1 || len(backoff) < attempts-1 {
		return 0, fmt.Errorf("%s: MAX_ATTEMPTS=%d needs %d pauses in BACKOFF, found %d", collectionsInstallerPath, attempts, max(attempts-1, 0), len(backoff))
	}
	total := time.Duration(attempts) * time.Duration(seconds[0]+seconds[1]) * time.Second
	for _, b := range backoff[:attempts-1] {
		n, _ := strconv.Atoi(b)
		total += time.Duration(n) * time.Second
	}
	return total, nil
}

// checkInstallerFitsJobBudgets holds every job of the given workflows (file name to content) that
// calls the installer to a timeout-minutes that covers the installer's worst case plus the margin:
// a job whose budget ends first is cancelled without a message that names the installer. It
// returns the jobs it checked ("<file>/<job>").
func checkInstallerFitsJobBudgets(script string, workflows map[string]string) ([]string, error) {
	worst, err := installerWorstCase(script)
	if err != nil {
		return nil, err
	}
	var checked []string
	for _, file := range slices.Sorted(maps.Keys(workflows)) {
		jobs, err := parseAnsibleToolchainJobs(workflows[file])
		if err != nil {
			return nil, err
		}
		for _, name := range slices.Sorted(maps.Keys(jobs)) {
			calls := 0
			for _, step := range jobs[name].Steps {
				calls += len(collectionInstallerCalls(step.Run))
			}
			if calls == 0 {
				continue
			}
			budget := time.Duration(jobs[name].TimeoutMinutes) * time.Minute
			if jobs[name].TimeoutMinutes == 0 {
				budget = githubDefaultJobMinutes * time.Minute
			}
			checked = append(checked, file+"/"+name)
			if worst+installerBudgetMargin > budget {
				return checked, fmt.Errorf("%s job %s has timeout-minutes %d, but %s can run for %s when every attempt times out and has to be killed (and %s more for the rest of the job): raise the job's timeout-minutes or shorten MAX_ATTEMPTS, ATTEMPT_TIMEOUT, KILL_AFTER or BACKOFF in the script, or the job is cancelled with no message that names the installer",
					file, name, int(budget/time.Minute), collectionsInstallerPath, worst, installerBudgetMargin)
			}
		}
	}
	return checked, nil
}

func TestInstallerWorstCaseFitsEveryJobBudget(t *testing.T) {
	root := repoRootForTest(t)
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(collectionsInstallerPath)))
	if err != nil {
		t.Fatal(err)
	}
	workflows := map[string]string{}
	for _, name := range []string{"ci.yml", "detection-engine-rollback.yml"} {
		b, err := os.ReadFile(filepath.Join(root, ".github", "workflows", name))
		if err != nil {
			t.Fatal(err)
		}
		workflows[name] = string(b)
	}
	checked, err := checkInstallerFitsJobBudgets(string(raw), workflows)
	if err != nil {
		t.Fatal(err)
	}
	// The jobs that call the installer are the ones the other checks of this file name: if a job
	// is missing here, the budget check passed for the wrong reason.
	for _, want := range []string{"ci.yml/test", "ci.yml/test-ansible-22", "ci.yml/playbook-lint", "ci.yml/mcp-remote", "detection-engine-rollback.yml/isolated-vm"} {
		if !slices.Contains(checked, want) {
			t.Errorf("the budget check did not look at %s (looked at %v)", want, checked)
		}
	}
	// The numbers, so that a change of the script's constants shows in a review of this file too.
	worst, err := installerWorstCase(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	if want := 3*(180+30)*time.Second + (15+45)*time.Second; worst != want {
		t.Errorf("the installer's worst case is %s, this test expects %s: update the expectation and the AGENTS.md v1.118 row together with the constants", worst, want)
	}
}

func TestInstallerBudgetCheckCatchesDrift(t *testing.T) {
	root := repoRootForTest(t)
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(collectionsInstallerPath)))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	job := func(minutes string, run string) string {
		return "jobs:\n  j:\n    " + minutes + "\n    steps:\n      - run: " + run + "\n"
	}
	const call = "scripts/install-ansible-collections.sh images/ansible-collections.lock /d"
	for _, tc := range []struct {
		name, script string
		workflows    map[string]string
		want         string // "" = accepted
	}{
		{"the real script and a roomy budget", script, map[string]string{"a.yml": job("timeout-minutes: 60", call)}, ""},
		{"the smallest job of the repository: 14.5 of its 15 minutes", script, map[string]string{"a.yml": job("timeout-minutes: 15", call)}, ""}, // 11.5 + 3 <= 15
		{"a 14 minute job is short of 14.5", script, map[string]string{"a.yml": job("timeout-minutes: 14", call)}, "timeout-minutes 14"},
		{"the smallest job of the repository, with a longer time limit", mustReplaceOnce(t, script, "readonly ATTEMPT_TIMEOUT=180s", "readonly ATTEMPT_TIMEOUT=240s"), map[string]string{"a.yml": job("timeout-minutes: 15", call)}, "timeout-minutes 15"},
		{"more attempts", mustReplaceOnce(t, script, "readonly MAX_ATTEMPTS=3", "readonly MAX_ATTEMPTS=4"), map[string]string{"a.yml": job("timeout-minutes: 15", call)}, "BACKOFF"},
		{"more attempts and the pauses to match", mustReplaceOnce(t, mustReplaceOnce(t, script, "readonly MAX_ATTEMPTS=3", "readonly MAX_ATTEMPTS=4"), "(15 45)", "(15 45 60)"), map[string]string{"a.yml": job("timeout-minutes: 15", call)}, "timeout-minutes 15"},
		{"longer pauses", mustReplaceOnce(t, script, "(15 45)", "(15 245)"), map[string]string{"a.yml": job("timeout-minutes: 15", call)}, "timeout-minutes 15"},
		{"a longer kill-after", mustReplaceOnce(t, script, "readonly KILL_AFTER=30s", "readonly KILL_AFTER=90s"), map[string]string{"a.yml": job("timeout-minutes: 15", call)}, "timeout-minutes 15"},
		{"a job without a timeout is GitHub's six hours", script, map[string]string{"a.yml": job("name: x", call)}, ""},
		{"a job that does not call the installer is not held to it", script, map[string]string{"a.yml": job("timeout-minutes: 5", "make build")}, ""},
		{"the second workflow is checked too", script, map[string]string{"a.yml": job("timeout-minutes: 60", call), "b.yml": job("timeout-minutes: 10", call)}, "b.yml job j"},
		{"a constant that cannot be read", mustReplaceOnce(t, script, "readonly KILL_AFTER=30s", "KILL_AFTER=30s"), map[string]string{"a.yml": job("timeout-minutes: 60", call)}, "readonly KILL_AFTER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := checkInstallerFitsJobBudgets(tc.script, tc.workflows)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("want the budget accepted, got: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("want an error containing %q, got: %v", tc.want, err)
			}
		})
	}
}

// TestNoAnsibleGalaxyInstallGuardCatchesWrappedInstallsInTheRealFiles puts the spellings the first
// version of the guard missed into the real ci.yml and the real Dockerfile, one at a time, over
// the real scan of the repository: the real files pass untouched, and each spelling fails and is
// named.
func TestNoAnsibleGalaxyInstallGuardCatchesWrappedInstallsInTheRealFiles(t *testing.T) {
	files := collectionScanFiles(t, repoRootForTest(t))
	if err := checkNoGalaxyInstalls(files, galaxyInstallExemptions); err != nil {
		t.Fatalf("the control (the real files) is not accepted: %v", err)
	}
	const ciCall = "scripts/install-ansible-collections.sh images/ansible-collections.lock /usr/share/ansible/collections"
	const ciPath = ".github/workflows/ci.yml"
	if !strings.Contains(files[ciPath], ciCall) {
		t.Fatalf("%s has no installer call to replace: the control would not test anything", ciPath)
	}
	for _, tc := range []struct{ name, install string }{
		{"a quoted bash -c under sudo", "sudo bash -c 'ansible-galaxy collection install -p /usr/share/ansible/collections ansible.posix'"},
		{"a double-quoted bash -c", `bash -c "ansible-galaxy collection install ansible.posix"`},
		{"an absolute path", "/opt/pipx/bin/ansible-galaxy collection install ansible.posix"},
		{"a quoted program name", `"ansible-galaxy" collection install ansible.posix`},
		{"an option with a separate value", "ansible-galaxy --server https://galaxy.example.org collection install ansible.posix"},
	} {
		t.Run("ci.yml/"+tc.name, func(t *testing.T) {
			mutated := maps.Clone(files)
			mutated[ciPath] = strings.Replace(files[ciPath], ciCall, tc.install, 1)
			if err := checkNoGalaxyInstalls(mutated, galaxyInstallExemptions); err == nil || !strings.Contains(err.Error(), ciPath+" runs `") {
				t.Fatalf("want an error naming %s, got: %v", ciPath, err)
			}
		})
		t.Run("Dockerfile/"+tc.name, func(t *testing.T) {
			mutated := maps.Clone(files)
			mutated[pilotCLIDockerfilePath] = files[pilotCLIDockerfilePath] + "\nRUN " + tc.install + "\n"
			if err := checkNoGalaxyInstalls(mutated, galaxyInstallExemptions); err == nil || !strings.Contains(err.Error(), pilotCLIDockerfilePath+" runs `") {
				t.Fatalf("want an error naming %s, got: %v", pilotCLIDockerfilePath, err)
			}
		})
	}
}

func TestInstallerScriptGuardCatchesDrift(t *testing.T) {
	root := repoRootForTest(t)
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(collectionsInstallerPath)))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	const call = "ansible-galaxy collection install --offline -r \"$requirements\" -p \"$dest\""
	for _, tc := range []struct {
		name, script, want string
	}{
		{"the real script", script, ""},
		{"without --offline", mustReplaceOnce(t, script, call, "ansible-galaxy collection install -r \"$requirements\" -p \"$dest\""), "without --offline"},
		{"with --no-deps", mustReplaceOnce(t, script, call, call+" --no-deps"), "with --no-deps"},
		{"a second install", script + "\n" + call + "\n", "runs 2 ansible-galaxy install commands"},
		{"no install", mustReplaceOnce(t, script, call, "true"), "runs 0 ansible-galaxy install commands"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkInstallerScript(tc.script)
			switch {
			case tc.want == "" && err != nil:
				t.Fatal(err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("want an error containing %q, got: %v", tc.want, err)
			}
		})
	}
}

func TestAnsibleCollectionsInstallerIsExecutable(t *testing.T) {
	info, err := os.Stat(filepath.Join(repoRootForTest(t), filepath.FromSlash(collectionsInstallerPath)))
	if err != nil {
		t.Fatal(err)
	}
	// CI calls the script by its path, and the image build runs the copy COPY makes of it, which keeps the mode.
	if info.Mode()&0o111 != 0o111 {
		t.Fatalf("%s has mode %v, want it executable (git update-index --chmod=+x)", collectionsInstallerPath, info.Mode())
	}
}
