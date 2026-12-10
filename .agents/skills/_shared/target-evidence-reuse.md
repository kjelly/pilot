# Target evidence after integrating the base branch

This rule applies to every PR in this repository, through `issue-to-pr`, `pr-ready`
and `pr-review-merge`. It is a conditional reuse of a **target-run record**, not a
waiver for merging main. The manifest on the current base must declare
`required_evidence[].kind: target-run`; untyped required records, including CI or
coverage URLs, retain the existing strict comparison.

The default remains exact candidate/HEAD equality or an evidence-only delta. More
ways keep the record after an advanced base is merged into the candidate branch, or
when the candidate already contains the base:

- **Declared non-execution import (no attestation).** When every file main brought
  in is one the base manifest declares a target run never reads, the gate keeps the
  record by itself (see "Declared non-execution imports" below).
- **Reviewed import.** Otherwise a fresh independent reviewer may add `target_reuse`
  to the required target record. `issue-to-pr` puts it on the
`repo_required_evidence[]` entry; the other workflows put it inside
`target_validation`. The original tested revision and artifact are retained.
- **A candidate that already contains the base.** The reviewed `target_reuse` also covers
  a later edit of audited non-execution files when main never advanced past the candidate
  (see "A candidate that already contains the base" below), and it survives the merge
  train's own import of main (see "Chained reuse across the merge train's import").

```json
{
  "head_sha": "<current full HEAD SHA>",
  "base_sha": "<current full base SHA>",
  "reviewer_confirmed": true,
  "dependency_review": "Explain the target entry points, complete execution/dependency closure, and why every imported base change outside it cannot affect this run.",
  "execution_paths": ["playbooks/apply/example.yml", "internal/example/runtime.go", "go.mod", "go.sum"],
  "non_execution_changes": [
    {"path": "docs/verification/example.md", "reason": "Only the latest evidence link changed; commands, expected values, target and variable contract are unchanged."}
  ]
}
```

The paths above are illustrative, not a complete dependency list. The reviewer
must inventory **both** candidate and HEAD: entry points, all relevant shared Go
code, initialization, parser/inventory/runner code, Ansible includes/templates,
fixtures, spec commands and expectations, locks and other execution inputs. New
files in a compiled package or include directory must not be omitted. If the
closure cannot be established, keep WAITING and obtain a new target run.

The shared verifier checks:

1. The reviewer attestation has `reviewer_confirmed: true`, a `dependency_review` of
   at least 60 characters (after trimming), and names the current full HEAD and base
   SHAs. The candidate and current base are ancestors of HEAD. The candidate either forked
   from an advanced base (a common fork predating both) or already contains the base (see
   "A candidate that already contains the base" below); a candidate that is itself on the
   base is refused. The remote verifier resolves the live base
   branch too; stale PR `baseRefOid` metadata is not accepted as proof of the current
   base. The Ready and merge gates (`pr-ready`, `pr-review-merge`) use the **integrated
   base**: the newest base commit HEAD contains (merge base of HEAD and the live tip), since
   the merge train integrates the live tip before merging (kjelly/pilot#307); at the train's
   final gate HEAD contains the live tip, so the two coincide. They read the manifest at the
   live tip. `issue-to-pr` keeps the live base, which HEAD must contain. The local verifier also refuses a candidate and base with more than one merge
   base (criss-cross merges); GitHub's compare API reports a single merge base, so the
   remote verifier cannot see that case and the rejection is enforced locally only.
2. `execution_paths` lists unique exact regular files, including dependencies.
   Every scoped file has identical Git blob **and mode** at candidate and HEAD.
   A changed, added, deleted, renamed or symlinked scoped input requires a new run.
3. Complete Git trees are compared. Every other changed path must be either an
   evidence-only path, an individually audited non-execution edit, or a pure base
   import: candidate equals the common fork and HEAD equals the current base.
   Runtime blends/conflict resolutions and local runtime edits fail this proof.
4. Non-execution audits name exact paths with specific explanations (30+ characters).
   Eligible files are Markdown under `docs/` or `.agents/`, Go/Python test files,
   CI workflow YAML and `Makefile`. Eligibility alone grants no exemption. A spec
   command/Expected/target/variable change is execution-affecting. For CI/Makefile,
   the reviewer must prove the changed commands were outside the recorded target
   invocation. Symlinks and submodules cannot be waived as text edits.
5. The base manifest still requires the original committed artifact. Missing,
   stale or incomplete proof fails closed. Truncated GitHub trees/comparisons are
   not accepted.

Git proves content identity and import provenance, not the semantic completeness
of `execution_paths` or the truth of a non-execution explanation. Those require
an independent substantive review of this HEAD/base. A short list containing only
PR-changed files is not sufficient dependency analysis.

`Context.accepts()` is unchanged: review judgments, disputed claims, local check
receipts and CI do not use the reviewed exception. The one exception for reviews is
the declared non-execution import below (`Context.accepts_review`, used by
`pr-ready`'s gate for `independent_review` only). The final merge review
must still match current HEAD/base, and current-HEAD CI must pass. An actual-run
record is not a current-HEAD CI receipt. Do not change its tested SHA to HEAD.

The shared local implementation lives in `issue-to-pr/scripts/repo_evidence.py`.
The remote verifier in `pr-review-merge/scripts/review_gate.py` supplies complete
GitHub trees to the same algorithm; `pr-ready` calls that same read-only target
validator before Ready, and checks it again immediately before mutation.

## A candidate that already contains the base

A PR that merged main before it froze its candidate has no advanced base to import
afterwards, and the reviewed reuse refused it for that ("a base that never advanced past
the candidate's fork"), although the later edit was a `*_test.go` file: the pilot binary
is built without test files and no target input reads one (the repository has no
`go:embed` of or in a test file and no `go:generate`). The reviewed reuse
(`Context._verify_target_trees`, through the `allow_contained` parameter of
`Context._base_fork`) now accepts that topology. Only that proof does: the attestation-free
path and the review reuse (`Context._non_execution_import`) stay strict and refuse it with
`target reuse requires a candidate branch and an advanced base: the candidate already
contains the base`.

When the fork of the candidate and the base is the base itself nothing is imported, so
every path changed from the candidate to HEAD must be evidence-only or have an entry in
`non_execution_changes`. Each entry must pass check 4 above and, strictly more than in an
advanced-base reuse:

1. the BASE manifest declares the path non-execution (`non_execution_paths`, outside
   `non_execution_exclude` and every `required_paths`): an audited `Makefile` or a spec
   under `docs/verification/**` is refused;
2. it is a regular file before and after: a symlink, a submodule or a mode change to a
   symlink is refused;
3. nothing a machine record recorded can reach it: not a closure file, not a search
   pattern, not an unresolved or external reference (the closure-reach test of the
   declared non-execution import, applied to a complete closure too).

The scoped execution inputs stay byte- and mode-identical (check 2), so renaming an
execution input into a test file name is a deleted input. Each refusal names its case:
`the candidate already contains the base; every later change must be an audited
non-execution edit: <path>` (no audit entry), `... <path> is not a declared non-execution
path`, `... <path> is reachable from the recorded closure (<how>)`; a symlink keeps check
4's reason. A candidate that is itself on the base and a history with more than one merge
base stay refused, each with the old sentence and its own detail (`...: the candidate is on
the base`, `...: no single merge base joins the candidate and the base (a criss-cross
history)`; GitHub's compare API reports one merge base, so the criss-cross refusal is
enforced locally only, as before). The accepted proof is reported under `delta_accepted`
with `method: reviewed-non-execution-edit`. It grants nothing the rule above did not: the
execution inputs are byte- and mode-identical, and every other change is evidence-only or
an audited edit of a path the base manifest says no target run reads.

## Chained reuse across the merge train's import

A reviewed `target_reuse` names the HEAD it was reviewed at. The merge train's integration
of main moves HEAD (a merge commit whose changes all equal main's), so a reuse that names
the old HEAD stopped covering it, and `merge_train.finish` returned the PR to Draft after a
pure non-execution import, the very import the attestation-free path keeps.

When `target_reuse.head_sha` is an earlier HEAD H1 of the branch (a strict ancestor of the
current HEAD) the gate chains two proofs it accepts on their own: (1) the reuse holds at H1,
that is with H1 as HEAD and the base H1 contains (`Context.with_head`; `base_sha` names that
base), and (2) every change from H1 to HEAD is evidence-only or a pure import from the base of
declared non-execution files no recorded input can reach (a symlink is judged by where it points, as
under "Symlinks" below), with HEAD carrying every change the base made
(`Context._non_execution_import`, including "Base changes HEAD must carry" below).
A PR-side commit after H1 needs its own audit and attestation; a runtime file imported since
H1 needs a new run. The candidate's execution inputs are checked once more, byte- and
mode-identical at HEAD. A reviewed HEAD that is not an ancestor of HEAD is refused. When the
chain fails the refusal keeps the original reason and appends `chained reuse: <why>`. The
`delta_accepted` entry keeps the method of the reuse at H1 (`reviewed-non-execution-edit` or
`reviewed-base-integration`) and adds `chained_from` (H1) and `imported_since` (the non-evidence
files since H1). The evidence schema is unchanged and existing records stay valid.

`pr-review-merge`'s prediction before the queue (`train_import_invalidates_record`) is the
same verdict: a saved record, with or without `target_reuse`, plus a base import of a file
that is neither evidence-only nor declared non-execution is a Draft decided now, and a pure
non-execution import is none. The prediction reads names only, so a symlink at a declared path whose
target is outside the declared paths passes it and is Drafted by the train after the integration
("Symlinks" below).

## Declared non-execution imports

The base manifest may declare, at top level, `non_execution_paths` (globs of files a
target run never reads) and `non_execution_exclude` (globs that never count, even
when a `non_execution_paths` glob matches). A path matching a `required_paths` glob of
any required record is never non-execution either. This repository declares agent
skills (`.agents/**`) and the `.claude/skills/**` symlinks into them, top-level and `docs/`
Markdown except specs (`docs/verification/**`), Go test files, `internal/spec/testdata/**` and
`.github/**`: the pilot binary is built without `*_test.go`, and no playbook, spec, contract or
inventory reads the others. `internal/spec/testdata/**` holds the captures the `internal/spec`
Go tests read and the Python harness tests those Go tests launch (CI runs them as native-tool
tests); nothing outside `internal/spec/*_test.go` reads it (no `go:embed`, no non-test code,
no Makefile target, no playbook; only comments mention it). It is declared one directory, not
as `internal/**/testdata/**`: `internal/factcache/factcachetest` is a non-test package that
`go:embed`s its own `testdata/`, so a wider glob would declare a build input non-execution.
The glob concerns files imported from the base, not the PR's own edits of them. A record whose
closure names a file there still needs a new run for it, because the closure-reach test applies
to every declared non-execution path.
The manifest is read from the base branch, so a glob added to it takes effect for a PR only
after it is merged.

For a `kind: target-run` record, with no `target_reuse` at all, the gate accepts the
original candidate when:

1. the candidate and the current base are ancestors of HEAD, from a single common fork
   that predates both (the same topology as check 1 above);
2. every path changed from the candidate to HEAD is evidence-only, or a pure base
   import (candidate equals the fork, HEAD equals the current base) of a regular file
   that is a declared non-execution path, or of a symlink that meets the rule under
   "Symlinks" below. A PR-side edit (of a symlink too), a merged blend of both sides,
   a regular file that becomes a symlink or the reverse, or a submodule is not;
3. for a machine record, the record itself still holds (candidate commit/tree, clean,
   successful, `resolution_version: 10`, frozen, recorded blobs and search membership),
   and nothing in its closure can reach an imported path: not a closure file, not a
   search pattern, not the `from` of an unresolved entry, and not an unresolved or
   external reference read as a suffix glob (a Jinja expression becomes `*`; labels,
   absolute paths and references that are only a variable name match nothing). The
   closure may have unresolved or external inputs: the question is only whether an
   imported file can be an input, and the same record is accepted at its exact
   candidate. A hand-written record has no closure to consult and relies on the
   declaration.

### Symlinks (kjelly/pilot#373)

`.claude/skills/<name>` is a symlink to `../../.agents/skills/<name>`, so every new skill
brings one in. A symlink is judged by where it points, never by its own path alone: a link
at a declared path can name a playbook. A pure base import of a symlink is accepted when
all of these hold, on the tree of every side that has the link (the tested candidate and
HEAD; a link HEAD deletes is judged as the candidate had it):

1. the link's own path is a declared non-execution path;
2. its target is read from Git (the link's blob, checked against the id the tree names;
   never from a filesystem and never through the contents API, which follows a link to a
   file) and is a plain relative path: UTF-8, at most 4096 bytes, no control character or
   backslash, not absolute, no empty or `.` segment (`//`, `a/./b`, a trailing `/`);
3. the target, resolved lexically from the link's directory, does not leave the repository
   (`..` above the root is refused, however the rest would resolve) and is not the root;
4. nothing on the way, and not the target itself, is another symlink or a submodule (no
   chains), every directory on the way exists in the tree, and case must match;
5. it names a regular file, or a directory whose every file is regular, and every such file
   is itself a declared non-execution path (an exclude or a `required_paths` glob still
   wins: a link to `playbooks/` or to an excluded directory is a base import that needs a
   new run);
6. every path a reader sees through a directory link (`<link>/<relative path>`) is declared
   too, and for a machine record the closure cannot reach it (a search pattern or an
   unresolved reference that names `.claude/skills/x/SKILL.md` reads through the link).

An edit of the link on the PR side, a regular file that becomes a link (or a link that
becomes a regular file) and a submodule always need a new run. Reasons name the link and the
file it resolves to, and never repeat a target that is not a plain path. The prediction the
review gate makes before the queue (`train_import_invalidates_record`) reads names only, so
once a glob such as `.claude/skills/**` is declared it cannot see a link; a bad link is
refused by the train after the integration (step 5 of the merge train), by one more
integration and CI run, never merged. A blob GitHub cannot serve is a GitHub failure, which
waits and never Drafts. A skill snapshot taken before this rule still refuses every symlink
at step 5 ("must be a regular file") while the newer manifest lets the prediction pass:
refresh the snapshot.

`pr-ready`'s gate applies the same proof to `independent_review`: the PR's own content
is byte-identical to what was reviewed. HEAD must also carry the base's side (see "Base changes
HEAD must carry" below). Local check receipts never use it: an imported
Go test must run against the PR's code, so receipts are rerun for the packages the
import touches, and current-HEAD CI is required as before. Accepted imports are
reported under `delta_accepted` with `method: non-execution-base-import`.

## Machine-generated records

When the committed artifact has the `pilot-evidence-record` marker, all three
workflows read its JSON directly. The reviewer omits `execution_paths`; supplied
paths cannot narrow the machine closure. The gate binds candidate commit/tree,
clean status, successful outcome and every recorded mode/blob to the candidate,
then compares those files with HEAD. Search patterns also bind membership, so a
new include glob match, copied directory member or earlier search-path match
requires a new run even when all old files are unchanged.

Malformed records and older machine records without `closure.patterns`,
`closure.resolution_version: 10`, or `closure.frozen: true` fail closed. Unresolved
references and external inputs fail the reviewed path closed unless the record's
manifest item declares `rerun_paths` (see "Reviewed imports outside an incomplete
closure" below). Run again with resolved inputs
instead of overriding the machine result with a manual list. Legacy hand-written
records retain the full manual dependency review above. The independent reviewer
still confirms the current HEAD/base and audits non-execution changes; runtime
changes outside the closure must pass the pure-base-import proof. A changed spec
in the closure cannot be waived as prose. New records keep LATEST outside specs,
so retests do not change their blobs.

Resolver version 10 additionally refuses backslash-bearing key=value payloads (the
Ansible escape grammar is not evaluated); JSON/YAML mappings use their parser.
Version 9 and older records are not eligible for automatic reuse.

Resolver version 10 proves the task dispatch subset only for direct copy with
proved literal argument mappings and debug with a literal scalar `msg` (optional
literal integer verbosity). Templates, implicit/free-form expressions, other
actions and unproved metadata remain unresolved even when known source files
are hashed. Default ambient records retain unresolved plugin/collection/Python discovery;
exact-candidate evidence remains usable. The opt-in `--evidence-controller=pinned`
profile builds the committed digest-pinned recipe, resolves its immutable image ID,
and actually routes all L1/L3/L4/L6 Ansible subprocesses and the whole L5 pilot child
through that image. Fresh private HOME/tmp, read-only mounts, fixed config and a
scrubbed environment isolate each subprocess. The fixed image account and supported host UID/GID1000 avoid host NSS database mounts; actual NSS and non-connecting OpenSSH probes must succeed. Native pre/post probes must agree on
effective origins, config and search paths. The shared local/remote gate validates
the typed profile hashes against candidate closure blobs, image/binary/inventory
identities, native probe fingerprint, all required routed stages and successful
recorded verdicts. A selection flag or boolean alone never clears ambient refusal.

Eligible controlled records also bind the actual static pilot binary BuildInfo to
Go1.26.8/linux/amd64/v1/CGO=0, -trimpath and -buildvcs=false and the pinned OCI toolchain. Offline readonly module
verification and complete `go list` output must match actual binary dependency
versions/sums. The actual ELF must have no interpreter, dynamic segment or dynamic section; CGO=0 alone does not exclude native loader dependencies. A reproducible pinned-Go rebuild must match the entire actual executed binary SHA-256; source/settings/module identity alone cannot certify a stale executable. The controller/v3 proof includes that rebuilt identity and source graph fingerprint. Scope includes transitive repository package sources, package source
membership (all direct names), ignored Go/native-source bytes (including build-tag activation), embed subtrees, go.mod/go.sum and workspace/vendor absence. Replacements,
workspace/cgo/custom build contexts and partial listings remain unresolved.
Candidate-selected assembly and system objects are unsupported, with no accepted
partial Go proof. Verified module assembly is admitted only after the profile's
native audit proves every raw `#` is a whole-line literal basename include,
without package/CWD, renamed HFiles or generated-header shadows. Module HFiles,
SysoFiles, other preprocessor syntax and a non-closed pinned SDK header tree
remain unresolved. Standard-library assembly stays within the pinned SDK trust
boundary. Resolver 9 records omitted consumed assembly headers and cannot be reused. A new
unimported package remains outside the execution graph. Initial eligibility is
limited to V1 verification and proved pilot-rendered SSH inventory; actual matched
host/group/ancestor vars candidates and missing memberships are tracked.

The zero-unresolved/external gate stays mandatory. Synthetic typed proof fixtures
exercise adapter mechanics only; real OCI constructor/source-graph tests and actual
generated target records separately demonstrate the supported positive path.

The profile pins the complete ansible.posix collection bytes. Native callback
origin/manifest hashes and a real JSON callback command execution must agree
before/after the chain. Whole L5 exports bounded compact NDJSON frames through
captured stderr before container removal; raw frames participate in redaction and
sanitized typed rows persist in the record. The shared gate requires complete
row diagnostics, successful probe/rc/status, summary counts and every selected
host at an exact host/group limit. Missing export, malformed frames or partial
rows cannot be replaced by an aggregate PASS. Decoded V1 command expressions or argument escapes
that can perform controller-side Jinja lookups retain unresolved markers.

## Reviewed imports outside an incomplete closure

A machine record from the default (ambient) controller never has a complete closure:
resolver version 10 proves only literal `copy` and `debug.msg`, so templates, facts,
assertions, includes and every Jinja or `when:` expression stay unresolved, and a vault
is always external. `--evidence-controller=pinned` clears only the ambient entries. For
such a record the reviewed path above would never apply, and every base integration
that brought in runtime files would need a new run.

When the record's `kind: target-run` manifest item declares `rerun_paths`, the reviewed
path accepts a machine record whose closure has unresolved or external inputs. The
machine closure still supplies `execution_paths`, the controller proof is not required
(it answers whether the closure is complete, which this path does not rely on), and
`target_reuse` adds one list:

```json
"unrelated_runtime_changes": [
  {"path": "playbooks/apply/other-component-apply.yml",
   "reason": "Another component's playbook: no include, lookup, template or spec of this run names it."}
]
```

Every changed path from the candidate to HEAD must then be evidence-only, an audited
non-execution edit (check 4 above), or a pure base import, and each pure base import
must pass, in this order:

1. nothing in the closure can reach it (the same closure-reach test as the declared
   non-execution import): a recorded input cannot be explained away;
2. it is a regular file, or a symlink that meets the rule under "Symlinks" above (a link
   to a path outside `non_execution_paths` is refused here too);
3. it is a declared non-execution path (no entry needed), or
4. it matches no `rerun_paths` glob: those always need a new run, whatever the
   explanation. This repository lists the compiled pilot sources (`cmd/**`,
   `internal/**`, every non-test `.go`, `go.mod`/`go.sum`/`go.work*`), since a default
   record has no Go closure, plus `images/**`, `contracts/**`, `group_vars/**`,
   `host_vars/**`, `ansible.cfg`, `requirements.yml` and the shared playbook
   `tasks/`, `templates/` and `files/` directories, which dynamic includes and
   lookups reach;
5. it has an `unrelated_runtime_changes` entry (exact path, 30+ character reason).

An entry must name a changed path, once, outside `execution_paths` and the audited
edits. Entries on a hand-written record, or on a machine record with a complete closure,
are refused: those already accept pure base imports outside their scope. Without
`rerun_paths` on the item, an incomplete closure fails closed as before. Accepted
reviews are reported with `closure_complete: false` and the entries.

What remains the reviewer's judgment: that an imported runtime file outside the closure
is not named by a reference the resolver could not read (a variable path, a computed
include). A file the closure names, or a path in `rerun_paths`, is never left to it.

## Base changes HEAD must carry

The pure-import proofs above compare the reviewed (or tested) tree R with HEAD, so they see only
the paths where the two differ. A merge that keeps the PR's bytes of a file the base changed since
the fork (the `ours` merge strategy, a conflict resolved with the PR's side, a deletion the base made
undone) leaves R and HEAD equal at that path: nothing differs, and the merge silently reverts the
base while the review is taken to cover it. `Context._dropped_base_change` closes that. With F the
fork of R and the base B (the merge base of HEAD and the live tip, or the live tip itself outside
the merge train), every path outside the evidence-only globs with B[p] != F[p] needs HEAD[p] == B[p]
and R[p] in {F[p], B[p]}; otherwise the proof fails with `base change not carried into HEAD: <path>`.

It applies to every review reuse, in both modes of `Context._non_execution_import` (a pure import of
any file for the merge gate, a declared non-execution file for `pr-ready`), and before the
evidence-only shortcut of those two (`Context._review_shortcut`: an evidence-only delta, an empty one
included, holds the reviewed bytes, which says nothing about what main added since). The same check
inside the target no-attestation path (`accepts_target` with no `target_reuse`) only runs when a
non-evidence file was imported; the evidence-only shortcut stays, and so does
`_verify_target_trees`: both prove that HEAD holds the bytes the target run tested (in the
attested path every path where R equals HEAD is the tested content, and every path where they
differ is checked), so a revert of the base cannot make a record cover a HEAD it does not. The
revert itself is a review question, and the review gates refuse it.

## Merge train

After `pr-review-merge` queues a PR, its merge train may push one commit that merges the live
base tip into the PR (clean merge, every changed file equal to the base). For the target record
that commit is an ordinary pure base import: the rules above decide whether the record still
covers the new HEAD (a reviewed `target_reuse` takes part through the chained reuse above), and
if not the train returns the PR to Draft for `pr-ready`. The independent
review carries across it as a pure import of any files (`Context.accepts_pure_import`), and only
when HEAD carries the base's changes too; check receipts never do. The train works only on a HEAD
the gate decided on or that it pushed itself. Details: `pr-review-merge/references/merge-train.md`.
