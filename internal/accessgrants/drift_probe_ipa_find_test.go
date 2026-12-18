package accessgrants

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Issue #75 (class ipa-find-empty-result-misclassified): the drift probe lists
// the live rule names with `ipa hbacrule-find --raw` and `ipa sudorule-find
// --raw`. FreeIPA 4.13.4 exits 1, with `Number of entries returned 0` on
// stdout and nothing on stderr, when nothing matches, and a realm without sudo
// rules is the normal state of a fresh one. The tasks had no failed_when, so
// the rc 1 failed the whole probe: `pilot access drift`, `pilot identity drift`
// and `pilot access health` (status unknown) got nothing from a healthy realm.
// The same exit code also means every other error (no Kerberos ticket, rc 1
// with `ipa: ERROR` on stderr), and a listing cut short by the size limit is
// rc 0 with a stderr warning, so the fix has to separate "no matches" from all
// of those.
//
// These tests run the production probe with real ansible-playbook (see
// drift_probe_real_ansible_test.go) and an `ipa` that answers only the exact
// argument list of each find and fails any other call, and they assert the
// parsed LiveState, the drift report and the health report, not the
// playbook's text. Every answer is a real FreeIPA 4.13.4 capture owned by
// internal/spec (testdata/freeipa-ipa-cli) or internal/identityreconcile
// (testdata/hbacrule-find-all-raw.txt), never output written here; the error
// matrix only recombines the exit code, stdout and stderr of those captures.
// `make identity-secret-test` runs every TestRegression_IdentitySecretDriftProbe*
// with PILOT_REQUIRE_CONTAINER_TESTS=1, so a missing ansible fails.

const (
	// ipaCLIFixtureDir holds <name>.{rc,stdout,stderr} captures of the ipa CLI.
	ipaCLIFixtureDir = "../spec/testdata/freeipa-ipa-cli"
	// hbacListingCapture is a real `ipa hbacrule-find --all --raw` listing of
	// four rules (FreeIPA 4.13.4). The probe runs without --all, but the
	// `cn:` lines it parses are in both; only the listing shape is used.
	hbacListingCapture = "../identityreconcile/testdata/hbacrule-find-all-raw.txt"

	// The exact argument lists of the two find tasks; the fake ipa answers
	// nothing else.
	driftHBACFindArgs = "hbacrule-find --raw --sizelimit=0 --timelimit=0"
	driftSudoFindArgs = "sudorule-find --raw --sizelimit=0 --timelimit=0"

	driftHBACFindTask = "List live HBAC rule names"
	driftSudoFindTask = "List live sudo rule names"

	zeroMatchMarker = "Number of entries returned 0"
)

// hbacListingNames are the four rule names in hbacListingCapture.
var hbacListingNames = []string{"allow_all", "allow_systemd-user", "p26-admin", "p26-ssh"}

// ipaAnswer is what the fake ipa prints and returns for one call.
type ipaAnswer struct {
	stdout, stderr string
	rc             int
}

// readIPAAnswer loads <name>.{rc,stdout,stderr} from the capture directory and
// FAILS when a file is missing: the cases that need a capture this repository
// does not have yet must not pass or skip without it (AGENTS.md section 5.6).
func readIPAAnswer(t *testing.T, name, howToCapture string) ipaAnswer {
	t.Helper()
	read := func(ext string) string {
		path := filepath.Join(ipaCLIFixtureDir, name+"."+ext)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("missing real FreeIPA capture %s: %v\nCapture it on a real FreeIPA 4.13.4 server and commit %s.{rc,stdout,stderr} (AGENTS.md section 5.6, never hand-written): %s",
				path, err, filepath.Join(ipaCLIFixtureDir, name), howToCapture)
		}
		return string(raw)
	}
	var rc int
	if _, err := fmt.Sscanf(strings.TrimSpace(read("rc")), "%d", &rc); err != nil {
		t.Fatalf("capture %s.rc is not an exit code: %v", name, err)
	}
	return ipaAnswer{stdout: read("stdout"), stderr: read("stderr"), rc: rc}
}

// readHBACListing is the successful non-empty HBAC listing: the real capture,
// exit 0 and no stderr, as every find with matches exits (compare
// sudorule-find-some and hbacrule-find-truncated).
func readHBACListing(t *testing.T) ipaAnswer {
	t.Helper()
	raw, err := os.ReadFile(hbacListingCapture)
	if err != nil {
		t.Fatal(err)
	}
	return ipaAnswer{stdout: string(raw)}
}

// listedNames reads the `cn:` values of a --raw listing the way a person
// would, independently of the playbook's regex.
func listedNames(listing string) []string {
	var names []string
	for _, line := range strings.Split(listing, "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "cn:" {
			names = append(names, fields[1])
		}
	}
	return names
}

// fakeIPA replaces the probe workspace's `ipa` with a dispatcher that answers
// a call only when its argument list (joined by spaces) is a key of answers,
// and fails every other call loudly (exit 99), so the probe cannot pass
// because an unexpected call happened to exit 0. It returns the calls so far.
func (e realProbeEnv) fakeIPA(t *testing.T, answers map[string]ipaAnswer) (calls func() []string) {
	t.Helper()
	dir := filepath.Join(e.dir, "fake-ipa")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var tsv strings.Builder
	i := 0
	for args, a := range answers {
		answerDir := filepath.Join(dir, fmt.Sprintf("answer-%d", i))
		i++
		if err := os.Mkdir(answerDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{"stdout": a.stdout, "stderr": a.stderr, "rc": fmt.Sprintf("%d\n", a.rc)} {
			if err := os.WriteFile(filepath.Join(answerDir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		fmt.Fprintf(&tsv, "%s\t%s\n", args, answerDir)
	}
	if err := os.WriteFile(filepath.Join(dir, "answers.tsv"), []byte(tsv.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
args="$*"
printf '%s\n' "$args" >> "` + dir + `/calls.log"
f=$(ARGS="$args" awk -F'\t' '$1==ENVIRON["ARGS"]{print $2; exit}' "` + dir + `/answers.tsv")
if [ -z "$f" ]; then echo "fake ipa: unexpected call: $args" >&2; exit 99; fi
cat "$f/stdout"; cat "$f/stderr" >&2; exit "$(cat "$f/rc")"
`
	if err := os.WriteFile(filepath.Join(e.dir, "bin", "ipa"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return func() []string {
		raw, err := os.ReadFile(filepath.Join(dir, "calls.log"))
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSpace(string(raw)), "\n")
	}
}

// newFindProbeEnv is a real probe workspace with a usable vault password and
// the dispatching fake ipa, and the options to run the probe in it.
func newFindProbeEnv(t *testing.T, answers map[string]ipaAnswer) (realProbeEnv, DriftProbeOptions, func() []string) {
	t.Helper()
	requireRealAnsible(t)
	env := newRealProbeEnv(t, "", "")
	calls := env.fakeIPA(t, answers)
	vars := env.vault(t, "main.yaml", "ipa_admin_password: Vault-Passing-Pw-31\n")
	return env, env.opts(t, vars, ""), calls
}

// assertOnlyFindCalls proves the probe asked FreeIPA for the two listings and
// nothing else: the desired-name loops are empty here.
func assertOnlyFindCalls(t *testing.T, calls []string) {
	t.Helper()
	if len(calls) == 0 {
		t.Fatal("the probe never called ipa")
	}
	for _, c := range calls {
		if c != driftHBACFindArgs && c != driftSudoFindArgs {
			t.Errorf("the probe made an unexpected ipa call %q", c)
		}
	}
	for _, want := range []string{driftHBACFindArgs, driftSudoFindArgs} {
		if !slices.Contains(calls, want) {
			t.Errorf("the probe never ran `ipa %s`; calls: %v", want, calls)
		}
	}
}

// requireProbeSucceeds runs the three entry points (`identity drift`, `access
// drift`, `access health`) on a realm the probe must be able to read and checks
// what each reports.
func requireProbeSucceeds(t *testing.T, opts DriftProbeOptions) LiveState {
	t.Helper()
	live, err := DriftProbe(context.Background(), opts)
	if err != nil {
		t.Fatalf("DriftProbe failed on a listing it must accept: %v", err)
	}
	report, err := DriftOnce(context.Background(), opts)
	if err != nil {
		t.Fatalf("DriftOnce failed on a listing it must accept: %v", err)
	}
	if !report.Empty() {
		t.Errorf("a realm with no pilot-managed rules reported drift: %+v", report.Items)
	}
	health, err := EvaluateHealth(context.Background(), HealthOptions{DriftProbeOptions: opts})
	if err != nil {
		t.Fatalf("EvaluateHealth: %v", err)
	}
	if health.Status == HealthUnknown || !health.FreeIPAReachable || health.ProbeError != "" {
		t.Errorf("health = %+v; want a reachable, known status", health)
	}
	return live
}

// TestRegression_IdentitySecretDriftProbeAcceptsAnEmptySudoListing is the
// issue #75 case: a realm with no sudo rules (the real capture, exit 1 and the
// zero marker on stdout) must give an empty list, not a failed probe. The HBAC
// listing is the real four-rule capture, so the same run also proves a
// non-empty HBAC listing keeps listing its names (the should-pass side).
func TestRegression_IdentitySecretDriftProbeAcceptsAnEmptySudoListing(t *testing.T) {
	noSudoRules := readIPAAnswer(t, "sudorule-find-no-rules", "")
	if noSudoRules.rc != 1 || !strings.Contains(noSudoRules.stdout, zeroMatchMarker) || noSudoRules.stderr != "" {
		t.Fatalf("the sudorule-find-no-rules capture is not the empty-realm shape: %+v", noSudoRules)
	}
	_, opts, calls := newFindProbeEnv(t, map[string]ipaAnswer{
		driftHBACFindArgs: readHBACListing(t),
		driftSudoFindArgs: noSudoRules,
	})

	live := requireProbeSucceeds(t, opts)
	if live.LiveSudoNames == nil || len(live.LiveSudoNames) != 0 {
		t.Errorf("LiveSudoNames = %#v, want an empty, non-null list", live.LiveSudoNames)
	}
	if !slices.Equal(live.LiveHBACNames, hbacListingNames) {
		t.Errorf("LiveHBACNames = %v, want %v", live.LiveHBACNames, hbacListingNames)
	}
	assertOnlyFindCalls(t, calls())
}

// ipaFindFailureCases are the answers a find task must NOT read as "no
// matches". They recombine the exit code, stdout and stderr of real captures:
// only the zero-match footer is shared by every find subcommand, so the
// sudorule capture stands in for either task's stdout, and the truncation
// warning is the same text for every find (identity-apply's sudo query is
// tested with the hbacrule capture the same way).
func ipaFindFailureCases(t *testing.T) []struct {
	name   string
	answer ipaAnswer
} {
	t.Helper()
	noRules := readIPAAnswer(t, "sudorule-find-no-rules", "")
	noTicket := readIPAAnswer(t, "no-kerberos-ticket", "")
	truncated := readIPAAnswer(t, "hbacrule-find-truncated", "")
	if !strings.Contains(noRules.stdout, zeroMatchMarker) || !strings.HasPrefix(noTicket.stderr, "ipa: ERROR") ||
		truncated.rc != 0 || !strings.Contains(truncated.stderr, "Search result has been truncated") {
		t.Fatal("a real capture no longer has the shape the failure matrix recombines")
	}
	return []struct {
		name   string
		answer ipaAnswer
	}{
		{"a no Kerberos ticket (real capture: rc 1, ipa: ERROR on stderr)", noTicket},
		{"b zero-match footer on stdout but rc 2", ipaAnswer{stdout: noRules.stdout, rc: 2}},
		{"c rc 1 with the footer only on stderr", ipaAnswer{stderr: noRules.stdout, rc: 1}},
		{"d truncated listing (real capture: rc 0, warning on stderr)", truncated},
		{"e zero-match footer and rc 1 but ipa: ERROR on stderr", ipaAnswer{stdout: noRules.stdout, stderr: noTicket.stderr, rc: 1}},
		{"f rc 1 with the footer text in the middle of a stdout line, not on its own line", ipaAnswer{stdout: "note: " + zeroMatchMarker + " in a message\n", rc: 1}},
	}
}

// TestRegression_IdentitySecretDriftProbeFindFailuresAreNotEmptyListings is
// the should-trigger side of the same fix, for BOTH find tasks (the HBAC one
// had the identical defect): whichever of the six answers above either task
// gets, the probe fails and names that task (`identity drift` and `access drift`
// both stop there) and `access health` is unknown instead of reporting an
// empty realm. The other task
// always answers a normal listing, so only the one under test can fail the
// run.
func TestRegression_IdentitySecretDriftProbeFindFailuresAreNotEmptyListings(t *testing.T) {
	requireRealAnsible(t)
	noSudoRules := readIPAAnswer(t, "sudorule-find-no-rules", "")
	for _, task := range []struct{ name, args, otherArgs string }{
		{driftHBACFindTask, driftHBACFindArgs, driftSudoFindArgs},
		{driftSudoFindTask, driftSudoFindArgs, driftHBACFindArgs},
	} {
		for _, tc := range ipaFindFailureCases(t) {
			t.Run(task.name+"/"+tc.name, func(t *testing.T) {
				other := readHBACListing(t)
				if task.otherArgs == driftSudoFindArgs {
					other = noSudoRules // a normal, empty, successful sudo answer
				}
				_, opts, calls := newFindProbeEnv(t, map[string]ipaAnswer{task.args: tc.answer, task.otherArgs: other})

				_, probeErr := DriftProbe(context.Background(), opts)
				if probeErr == nil {
					t.Fatalf("the probe read %q as a usable listing", tc.name)
				}
				t.Logf("probe error: %v", probeErr)
				if !strings.Contains(probeErr.Error(), task.name) {
					t.Errorf("the probe error does not name the failing task %q: %v", task.name, probeErr)
				}
				health, err := EvaluateHealth(context.Background(), HealthOptions{DriftProbeOptions: opts})
				if err != nil {
					t.Fatalf("a failed probe is status unknown, not an error: %v", err)
				}
				if health.Status != HealthUnknown || health.FreeIPAReachable || !strings.Contains(health.ProbeError, task.name) {
					t.Errorf("health = %+v; want unknown, unreachable, naming %q", health, task.name)
				}
				// The failure must come from the answer under test, not from a
				// call the fake did not expect.
				made := calls()
				if !slices.Contains(made, task.args) {
					t.Errorf("the probe never ran `ipa %s`; calls: %v", task.args, made)
				}
				for _, c := range made {
					if c != driftHBACFindArgs && c != driftSudoFindArgs {
						t.Errorf("unexpected ipa call %q", c)
					}
				}
			})
		}
	}
}

// TestRegression_IdentitySecretDriftProbeAcceptsAnEmptyHBACListing covers an
// empty HBAC listing with the real capture
// testdata/freeipa-ipa-cli/hbacrule-find-no-rules.{rc,stdout,stderr}
// (FreeIPA 4.13.4 on AlmaLinux 9.8, `ipa hbacrule-find --raw --sizelimit=0
// --timelimit=0 <a criteria string no rule contains>`; the probe passes no
// criteria, but the zero-match answer has the same shape). The test FAILS, it
// does not skip, if the capture is missing (AGENTS.md section 5.6).
func TestRegression_IdentitySecretDriftProbeAcceptsAnEmptyHBACListing(t *testing.T) {
	noHBACRules := readIPAAnswer(t, "hbacrule-find-no-rules",
		"run an `ipa hbacrule-find` that matches nothing (e.g. `ipa hbacrule-find <criteria no rule contains>`; exit 1 expected) and save its stdout, stderr and exit code")
	if noHBACRules.rc != 1 || !strings.Contains(noHBACRules.stdout, zeroMatchMarker) || noHBACRules.stderr != "" {
		t.Fatalf("hbacrule-find-no-rules is not a zero-match capture (want rc 1, the %q footer on stdout, empty stderr): %+v", zeroMatchMarker, noHBACRules)
	}
	noSudoRules := readIPAAnswer(t, "sudorule-find-no-rules", "")
	_, opts, calls := newFindProbeEnv(t, map[string]ipaAnswer{
		driftHBACFindArgs: noHBACRules,
		driftSudoFindArgs: noSudoRules,
	})

	live := requireProbeSucceeds(t, opts)
	if live.LiveHBACNames == nil || len(live.LiveHBACNames) != 0 || live.LiveSudoNames == nil || len(live.LiveSudoNames) != 0 {
		t.Errorf("an empty realm gave LiveHBACNames = %#v, LiveSudoNames = %#v; want two empty, non-null lists", live.LiveHBACNames, live.LiveSudoNames)
	}
	assertOnlyFindCalls(t, calls())
}

// TestRegression_IdentitySecretDriftProbeListsANonEmptySudoRawListing covers a
// non-empty `ipa sudorule-find --raw` listing: the sudo names must still be
// listed after the fix. The only other sudo listing in the repository is the
// non-raw one (`Rule name:` lines), which the probe's `cn:` parse would not
// read, so the capture is testdata/freeipa-ipa-cli/
// sudorule-find-raw-some.{rc,stdout,stderr} (FreeIPA 4.13.4 on AlmaLinux 9.8,
// `ipa sudorule-find --raw --sizelimit=0 --timelimit=0` on a realm with one
// sudo rule). The test FAILS, it does not skip, if the capture is missing.
func TestRegression_IdentitySecretDriftProbeListsANonEmptySudoRawListing(t *testing.T) {
	someSudoRules := readIPAAnswer(t, "sudorule-find-raw-some",
		"run `ipa sudorule-find --raw --sizelimit=0 --timelimit=0` on a realm with at least one sudo rule (exit 0 expected) and save its stdout, stderr and exit code")
	want := listedNames(someSudoRules.stdout)
	if someSudoRules.rc != 0 || someSudoRules.stderr != "" || len(want) == 0 {
		t.Fatalf("sudorule-find-raw-some is not a non-empty --raw listing (want rc 0, empty stderr, `cn:` lines): %+v", someSudoRules)
	}
	_, opts, calls := newFindProbeEnv(t, map[string]ipaAnswer{
		driftHBACFindArgs: readHBACListing(t),
		driftSudoFindArgs: someSudoRules,
	})

	live, err := DriftProbe(context.Background(), opts)
	if err != nil {
		t.Fatalf("DriftProbe failed on a non-empty sudo listing: %v", err)
	}
	if !slices.Equal(live.LiveSudoNames, want) {
		t.Errorf("LiveSudoNames = %v, want the capture's %v", live.LiveSudoNames, want)
	}
	if !slices.Equal(live.LiveHBACNames, hbacListingNames) {
		t.Errorf("LiveHBACNames = %v, want %v", live.LiveHBACNames, hbacListingNames)
	}
	assertOnlyFindCalls(t, calls())
}
