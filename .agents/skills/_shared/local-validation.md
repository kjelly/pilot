# Local validation and role startup

Applies to issue-to-pr, pr-ready and pr-review-merge. Use this reference from the
verified workflow snapshot, preserving the checkout, role and evidence contracts.

## Check runtime readiness before expensive work

After landing in the verified checkout, run the snapshot's
`.agents/skills/_shared/scripts/role_preflight.py` with `--snapshot`, `--repo`,
`--platform codex|claude|agy` and `--workflow issue-to-pr|pr-ready|pr-review-merge`.
It checks the whole required role set, including drift and missing definitions,
and warns about Codex symlink installation hazards. It never repairs configuration automatically.
For pr-review-merge add `--dependency` only when overlap needs the dependency role.

`LAUNCH_REQUIRED` is a static result, not proof of runtime readiness. Before
implementation or expensive tests, use the host's real subagent tool to launch
each required role in a fresh read-only context with a bounded acknowledgement
task. Apply the existing snapshot binding statement on DRIFT. Record the session,
logical role, actual agent, role hash, model/effort and success/failure in the
item checkpoint. Existing successful launches in the same session with the same
role hash and configuration can satisfy this check; do not add duplicate probes.
Recheck after configuration changes or in a new session. Reuse successful probes
for actual bounded analysis when the runtime supports a fresh task context.

If startup fails, inspect the concrete runtime error once and follow the existing
platform dispatch contract. Do not report file validation as a successful launch,
silently substitute a role, or repeatedly run tests hoping startup will recover.
This reference does not replace the dispatch compatibility rules.

## Select local tests once per candidate

Use the snapshot's `.agents/skills/_shared/scripts/local_test_plan.py --repo DIR
--base BASE_SHA --head HEAD_SHA` on the committed candidate. It reports changed
Go packages and their transitive importers, including test imports; go.mod/go.sum
changes expand scope to all packages. Workflow/build/skill changes also select
the command package's repository consistency tests. Every non-empty change adds
`make skill-test` (once, as the receipt: below), narrowed to the suites the change can reach; a
path no suite is known to read selects every suite, so a Go-only, playbook-only or docs-only
change plans the plain `make skill-test` too.
Test-only Go changes select their own package without expanding to importers.

The large `cmd/pilot/cmd` and `internal/spec` packages require explicit
`--regression PACKAGE=REGEX` selectors. `NEEDS_SELECTION` means the plan is
incomplete, not permission to omit that package. Select the changed tests and
tests of the affected behavior; include shared invariants and real runtime
controls where relevant. CI/workflow edits normally include `TestCI` checks
and `TestAnsible` when toolchain installation or job boundaries change;
role changes include `TestAgentSkill`. Document why the selected tests cover the
diff. The planner is advisory: generated files, non-Go dependencies, deleted
packages and dynamic runtime dependencies still need human/Reviewer assessment.
Add their checks explicitly to the plan and acceptance evidence.

### Tests that read a changed file (kjelly/pilot#348)

The plan also prints `reader_scan`: the Go tests that read a changed file. A `*_test.go` file that names a changed path as one
literal, as the components of a `filepath.Join` (with `..` steps, or `testdata/...` from the test's own directory), or by a
basename no other tracked file has (`match: basename`, the weakest form) is a reader. The plan lists each reader with its
package and tests, adds the package of every reader to the plan, and for a package whose `--regression` regex does not run one
of its reader tests it is `NEEDS_SELECTION`, with the missed tests in `uncovered_readers` and every reader test in
`reader_tests`; a regex that runs them is `PLANNED`. A hit in a package-level table or in a helper maps to every Test function of
its file, because the scan cannot tell which of them reads it. A changed file under a package's `testdata` directory selects
that package (`go list` ignores the directory). The regex is judged as `go test -run` reads it: split at `/` and `|` outside
brackets and parentheses, the first element of each alternative searched in the test's name.

The scan is text search, never complete: `reader_scan.complete` is always `false` and `reader_scan.limits` says what it cannot
see (a path computed at run time, joined from variables or built with `+`; a reader in a helper file outside `*_test.go`; a
`Glob`, `WalkDir` or `ReadDir` pattern; the tests of a merge train's integrated result). A test that names the changed file's
parent directory and calls one of those functions is a `possible_walkers` entry: advice for the reviewer, never a reason for
`NEEDS_SELECTION`. `reader_scan.unmatched` lists the changed paths no reader names. GitHub CI's full suite remains the
authority; the scan only keeps the local run from choosing a regex that skips the one test that anchors on the change.

`--live-base REF` also scans the tests of REF (main, or the train's base) and lists, as `base_readers_not_in_head`, the reader
tests REF has and HEAD has not: a test main added, or edited to read a changed file, after the branch forked. They run in CI on
the integrated HEAD; to run them locally the base must be integrated first. They never change the plan's status.

Do not run entire cmd/spec packages merely because one regression lives there.
Full normal/race suites belong to CI unless explicitly requested or CI is
unavailable. Record an explicit reason for any local expansion. Reviewers audit
the plan and receipts and independently run counterexamples or missing checks;
unchanged source, environment and test-contract receipts need not be repeated
just to create a new copy. Existing gate rules decide whether receipts can be
reused across evidence-only changes. Startup acknowledgements are not independent
code reviews, and source changes still invalidate affected checks.

## While the Coder works, and the one receipt (kjelly/pilot#432, kjelly/pilot#430)

While the Coder works it runs the tests of what it changed (the selected Go tests; for a
skill, that skill's `tests/` or the changed test modules). The plan's `make skill-test` runs
once per candidate HEAD, as the `run_check.py` receipt on the committed HEAD (Root's, or the
Coder's when it takes the receipt; never both). Root takes the receipt unless the dispatch
envelope tells the Coder to; the Coder's envelope carries the validation item "the tests of
what it changed; not the planned `make skill-test` (Root runs that once, as the receipt)".

The plan narrows `make skill-test` to the suites the change can reach and prints the reason
for each (`skill_suites` in its JSON: which changed path reaches which suite, through which
import, load or read), as `make skill-test SKILL_SUITES="a b"`. Run the planned command
exactly: a narrower command is not the receipt. A path no suite is known to read (anywhere in the repository: a Go-only,
playbook-only or docs-only change has one, and so plans the plain `make skill-test`, where the plan
before the selection planned none for it), a deleted, renamed or type-changed path, a path that is not canonical, and
any error while deriving the suites, select all of them (the plain `make skill-test`); only an
empty diff plans no skill command. CI's own trigger list (`scripts/ci-impact.py`), which skips the suites for such a change, is not consulted. Keep
the plan JSON next to the receipt, for the reviewers. Each suite's last test module (`test_zzz_suite_reads_<suite>.py`) checks
that every tracked file or directory the suite's own run read is a source the derivation names (a read from a test
body, `setUp` or `setUpClass` included); it does not see descendant processes, existence probes, branches that
did not run or data beyond that run. CI's `Skill and repository contracts`
job runs the full `make skill-test` when a changed path is one a skill suite can read, and skips it otherwise: the step
is gated on `run_skill_tests`, which `scripts/ci-impact.py` sets to true for every non-PR run, a fork, an unreadable
context, an empty diff and any changed path in its derived trigger list (what `skill_suites.py` derives that a suite
imports, loads or reads, checked by `scripts/tests/test_ci_impact.py`); a change that touches none of them (a Go-only or
playbook-only change, for example) skips it. Ready requires the job's result. The two suites that read the whole tracked tree
through `git` (every symlink and every `go:embed`: `issue-to-pr`'s `test_repo_symlinks` and `test_repo_manifest_declarations`) are not a
path a list can name, so the job runs them through `make skill-test` or, when skipped, through `make skill-tree-test`.
`scripts/tests/test_ci_impact.py` classifies every other test that reads the tree the same way. A CI failure in a suite the
plan left out is a defect of the selection: repair the selection and the suite, and never
list it as an `unrelated_failing_checks` entry. `pr-review-merge` ignores the selection: it
runs the full suite on its own candidate. This section governs the Coder and the receipt of
`issue-to-pr` and `pr-ready`; the `make skill-test` that `pr-review-merge` runs (its
SKILL.md) is a separate gate on a separate candidate, and this section does not change it.
