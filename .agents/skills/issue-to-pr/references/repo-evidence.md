# Repository evidence rules

Some facts about "valid evidence" belong to the repository, not to these skills: which files are evidence rather than behaviour, and which evidence every change must carry (for example a real-VM run mandated by `AGENTS.md`). The skills provide the mechanism; the repository declares the content in `.github/pr-evidence.json`.

## The manifest

```json
{
  "schema_version": 1,
  "evidence_only_paths": ["qa/evidence/**"],
  "required_evidence": [
    {"id": "e2e-run", "source": "CONTRIBUTING.md#verification",
     "artifact_glob": "qa/evidence/**/*.md",
     "description": "Fresh-VM run of the changed playbooks: base fails, candidate passes."}
  ]
}
```

- **Read from the base branch** (`origin/<base>`), never from the PR head. A change cannot grant itself an exemption. If the manifest is itself part of the change, it takes effect only after it is merged.
- `evidence_only_paths`: globs (`*`, `**`, `?`) for files that hold evidence only. Default is none, meaning strict SHA binding. A glob that would cover all code of a language or all build files (`**`, `**/*.go`, `*`) is rejected. Only list paths no test, build step or runtime reads. If a test reads `AGENTS.md` or a docs file, that file is behaviour, not evidence.
- `required_evidence[].artifact_glob`: where the committed artifact for that item must live. These paths are also treated as evidence-only.
- `non_execution_paths` / `non_execution_exclude` (optional): globs of files a target run never reads, and globs that never count as such. `non_execution_paths` takes the same whole-tree check as `evidence_only_paths`; a path matching an exclude or any `required_paths` glob is never non-execution. Used only for `kind: target-run` records and, in `pr-ready`, for the independent review; never for check receipts. A symlink (for example `.claude/skills/<name>`) counts as a pure base import only when its own path is declared and its target, read from Git, is a relative path that stays in the repository and resolves, through no other symlink, to files that are all declared too (`.agents/skills/_shared/target-evidence-reuse.md`, "Symlinks"); the gate reads where a link points, so declaring the link's path alone does not let a link to `playbooks/` through.
- `required_evidence[].rerun_paths` (optional, `kind: target-run` only): base imports matching these always need a new run; declaring it lets a machine record whose closure has unresolved or external inputs use the reviewed `target_reuse` path.
- `required_evidence[].required_paths` (optional): repository-relative globs whose change always needs that evidence. When the change (from the merge base with the base branch to HEAD, both names of a rename) touches one, `not-applicable` is refused and only a `pass` entry satisfies the gate. A broad glob only makes the rule stricter, so the whole-tree check above does not apply. pr-review-merge refuses `not-needed` for the same paths, so an Issue PR does not reach Ready only to wait at the merge gate.
- Check the manifest the way the gate sees it: `python3 "$SNAP/.agents/skills/issue-to-pr/scripts/repo_evidence.py" --worktree "$REPO_ROOT" --base-ref origin/main`.

## Evidence-only delta

A check receipt, an independent review, or a required-evidence run taken at commit `R` is still accepted for HEAD when `R` is an ancestor of HEAD and **every file changed between `R` and HEAD matches** `evidence_only_paths`. The gate computes this itself with `git diff`; no agent attestation is involved. Accepted deltas are listed in the gate output under `repo_evidence.delta_accepted`. The top-level `evidence.head_sha` must still equal HEAD, and the remote branch must still equal the validated HEAD.

The Root Agent still reads the evidence commit. The rule saves a 30-minute rerun when only a run record was added; it does not make the record honest.

## Required evidence entries

For every `required_evidence` id (and any extra requirement you list from `AGENTS.md`), add to the evidence JSON:

```json
"repo_required_evidence": [
  {"id": "e2e-run", "status": "pass", "head_sha": "<commit the run used>",
   "artifact": "qa/evidence/foo/2026-10-28-ab12cd3.md",
   "summary": "Staging deploy of the candidate: base fails the smoke suite, candidate passes."},
  {"id": "other-id", "status": "not-applicable",
   "reason": "Docs-only change; no runtime behaviour touched.", "reviewer_confirmed": true}
]
```

The gate requires one entry per declared id, `status` `pass` or `not-applicable`; for `pass`: `head_sha` covers HEAD (same commit or evidence-only delta), a `summary` of what was observed, and where the evidence lives:

- a repository-relative `artifact` that is **committed at HEAD** (and inside `artifact_glob` when the manifest declares one), or
- an `https://` `url`, only when the manifest item declares no `artifact_glob`: for evidence kept outside the repository such as a CI run, a test-management record or a wiki page. `not-applicable` needs a specific reason (30+ chars) and `reviewer_confirmed: true`, and is refused when the change touches the item's `required_paths`.

## No manifest

The gate cannot check what it was not told, and prints a warning (`repo_evidence.warnings`). Before the first worker is dispatched, read `AGENTS.md`, `CONTRIBUTING`, the PR template and CI config; write mandated tests, live runs, docs and changelog into the checkpoint as acceptance items, and tell the user the material requirements. Proceed under existing authorization; only clarify genuinely unresolved intent, target or destructive boundaries. Add what applies to `repo_required_evidence`. Do not infer an `evidence_only_paths` list yourself; leave it empty unless declared by the base manifest.

## Order of work

Long checks are expensive, and any commit invalidates SHA-bound receipts unless the delta is evidence-only. Work in this order:

1. Freeze code/tests as a clean candidate commit. Obtain an independent preliminary code review that identifies unresolved findings and required target runs. This is not final PASS while mandatory evidence is missing.
2. Gather repository-required evidence (live runs and relevant failure paths) against that exact candidate.
3. Have the independent Reviewer inspect the candidate-bound artifacts and full diff, then issue final PASS only when all required verification is complete and blockers are resolved.
4. Commit sanitized evidence separately. Sanitized means `.agents/skills/_shared/committed-secrets.md`: pilot's redaction does not cover the hand-written sections, encrypted vault values or derived values. A record being evidence-only for repo publication does not automatically make its delta accepted by the Python gate: without base-manifest allowances, checks/review remain strictly SHA-bound and must cover the new HEAD. Never let the PR declare its own exemption.
5. Run long receipts (`run_check.py`) on the final HEAD, or reuse candidate receipts only when the gate accepts the evidence-only delta. Refresh the final review on the actual HEAD when required; do not claim the earlier PASS covers an unaccepted delta.
6. Run the gate.

If a live run or review changes executable content, go back to step 1; affected later artifacts are stale. An accepted evidence-only delta needs content inspection, not another VM run with identical execution inputs.

## Examples for other kinds of repositories

The mechanism is the same everywhere; only the manifest differs. `evidence_only_paths` and `artifact_glob` can be any layout, and both are optional.

| Repository | Manifest |
|---|---|
| Python library; coverage and compatibility report kept in CI | `{"schema_version":1,"required_evidence":[{"id":"compat-matrix","source":"CONTRIBUTING.md#testing"}]}`, entry gives the CI run as `url` |
| Web app; Playwright run on staging, report committed | `{"schema_version":1,"evidence_only_paths":["test-reports/**"],"required_evidence":[{"id":"staging-e2e","source":"docs/release.md","artifact_glob":"test-reports/staging/**"}]}` |
| Infrastructure repo; apply on a throwaway environment | `{"schema_version":1,"evidence_only_paths":["runs/**"],"required_evidence":[{"id":"plan-apply","source":"RUNBOOK.md","artifact_glob":"runs/**/*.md"}]}` |
| Repo with no extra mandates | no manifest: record the gate warning and inspect AGENTS.md/CONTRIBUTING; proceed within existing authorization |

## Ownership

| Belongs to the skills | Belongs to the repository |
|---|---|
| Manifest schema, validation, base-branch loading | `evidence_only_paths` and `required_evidence` content |
| Delta calculation, evidence entry checks | What a live run is and how to perform it (runbook, `AGENTS.md`, or a repo skill) |
| Ordering guidance, dispatching a worker for the run | Where artifacts live and what they must contain |

## Base integration and target-run records

A base requirement may opt in with `kind: target-run`. Only that kind may use
`target_reuse` on a `repo_required_evidence[]` entry after integrating an advanced
base. Follow the shared target evidence rule at `$SNAP/.agents/skills/_shared/target-evidence-reuse.md` (the verified snapshot)
for the exact schema, dependency review, provenance proof and failure conditions.
Without `target_reuse`, a target record is also kept when the base brought in only
the manifest's top-level `non_execution_paths` (minus `non_execution_exclude` and
every `required_paths`) that a machine record's closure cannot reach. An item's
`rerun_paths` opts machine records with unresolved or external inputs into the
reviewed path (`unrelated_runtime_changes`). A `target_reuse` also covers a candidate that
already contains the base (main never advanced past it) plus audited non-execution edits
(`method: reviewed-non-execution-edit`; each path must be declared non-execution on the base
manifest, a regular file and out of the closure's reach), and a reuse reviewed at an earlier
HEAD survives the merge train's pure non-execution import (chained reuse); see the shared
rule. General check receipts, review judgments and disputed claims in this gate continue to
use the strict `Context.accepts()` rule.
