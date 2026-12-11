# issue-to-pr — Cross-platform GitHub Issue → PR Skill (Draft first, Ready only when mergeable)

Use the same [Agent Skills](https://agentskills.io/) workflow with **Codex CLI**, **Claude Code**, and **Antigravity CLI (`agy`) / App / IDE**. By default, fixes exactly one selected Issue per invocation after checking out its dedicated branch and opens **one PR per Issue** after independent review and local checks. The PR is a **Draft** until everything is done and CI is green on its exact HEAD; only then is it marked **Ready for Review** (meaning: quality is already mergeable, nothing left to do). **Does not auto-merge**.

## Requirements

- Bash on Linux/macOS/WSL, `python3` **3.10+**, `git`, GitHub CLI `gh` (`gh auth login`).
- GitHub repository write permission and ability to push dedicated branches.
- Native subagent feature must be available/enabled for true independent SA, Coder, Reviewer roles; the repository layout does not enable unsupported features.
- For automated PR creation, `origin` must point to the **same GitHub `OWNER/REPO`** being targeted. The deterministic helper intentionally rejects fork-only remotes; adapt manually for forks after reviewing the trust boundary.

## Repository-local layout (no installer)

This skill is repository-local to pilot; nothing installs it elsewhere. The canonical copy is `.agents/skills/issue-to-pr/` (Codex and agy read it directly). Claude Code reads the same files through the `.claude/skills/issue-to-pr` and `.claude/agents/issue-*.md` symlinks; Codex reads the role definitions as byte copies in `.codex/agents/issue-*.toml`. `cmd/pilot/cmd/agent_skill_consistency_test.go` keeps the three platform copies of each role, the `.codex/agents` copies and the `.claude` symlinks in step, and `make skill-test` runs `tests/`. Model pins live only in the role definitions; the orchestrator keeps the invoking session's model.

| Platform | Skill | Native subagents |
| --- | --- | --- |
| Codex | `.agents/skills/issue-to-pr` | `.codex/agents/issue-{sa,coder,reviewer}.toml` (copies) |
| Claude Code | `.claude/skills/issue-to-pr` (symlink) | `.claude/agents/issue-{sa,coder,reviewer}.md` (symlinks) |
| agy CLI / App / IDE | `.agents/skills/issue-to-pr` | `platforms/agy/agents/` (copy into `.agents/agents/` if agy is used here, and list `/.agents/agents/` in `$(git rev-parse --git-path info/exclude)`: the checkout contract explains why) |

## Invoke

```text
# Codex CLI
$issue-to-pr 修正 OWNER/REPO#43，完成驗證後建立 PR（草稿；全部做完且 CI 全綠才轉 Ready）
$issue-to-pr 處理 https://github.com/OWNER/REPO/issues/123

# Claude Code and agy CLI
/issue-to-pr 修正 OWNER/REPO#123，建立一個 PR（草稿 → 全部完成才 Ready）
```

Supply one full URL or qualified `OWNER/REPO#N` ID. For multiple/all targets, ask the user to choose one; do not queue the rest. **An empty `Issues:` list is not treated as permission to process all open Issues.**

## Execution protocol

1. Follow the checkout contract (`.agents/skills/_shared/single-item-checkout.md`, a repo-root path; Claude Code reaches this skill through the `.claude/skills/issue-to-pr` symlink, where a relative `../_shared` link does not resolve). First the snapshot: the skill scripts below run from it, not from the checked-out branch.
2. `claim.py` takes a per-Issue claim before any work so a second session or clone cannot start the same Issue; `repo_evidence.py` loads the repository's rules.
3. Land the Issue's dedicated branch by its exact verified SHA with `checkout_preflight.py` (never by branch name, no per-Issue worktrees); only then does SA analyze.
4. SA independently analyzes root cause, acceptance criteria, dependencies and impacted areas, and for a bug Issue runs the similar-defect scan (`references/similar-defect-scan.md`: repository-wide and execution-family search, every hit classified, related open Issues joined only as `Refs`), and checks each claim in the Issue (symptom, stated cause, proposed fix, stated acceptance criteria): Issue claims are hypotheses, not a specification. A claim that does not hold is not implemented: after the independent reviewer agrees without seeing SA's conclusion, Root answers it on the Issue with evidence and records it in `disputed_issue_claims` (see `references/issue-claims.md`). Root checks this Issue’s dependencies without starting another item; retain one writer. Coder fixes real root cause, adds regression tests and commits.
5. `repo_evidence.py` loads the repository's `.github/pr-evidence.json` from the base branch (evidence-only paths and mandated evidence such as a live run); the gate then accepts receipts across an evidence-only commit and requires `repo_required_evidence`. See `references/repo-evidence.md`.
6. `run_check.py` records clean-HEAD, SHA-bound test/lint/static-check receipts in a state folder *outside the checkout*. For a skill change the Coder runs that skill's tests while it works; the planned `make skill-test` (the suites the change can reach, with the reason for each, or every suite when a changed path is unknown, deleted or renamed; CI runs the full `make skill-test` when a changed path is one a skill suite can read, and skips it otherwise) runs once, as the receipt on the committed HEAD (`.agents/skills/_shared/local-validation.md`).
7. Fresh independent `issue-reviewer` reviews the committed HEAD. P0–P2 findings require changes and repeat verification; one Coder dispatch carries every blocker, with any other request known for the Issue.
8. `issue_gate.py` enforces the local pre-PR gate and duplicate-PR lookup; it also scans **every commit** of the branch (`base..HEAD`, evidence-only paths included, commit messages too) for secrets with the shared `_shared/scripts/secret_scan.py` and refuses on any finding, with no override (a commit that scrubs the value does not clear it; the user decides). With disputed claims it also reads the Issue's comments to confirm each one was answered. `create_pr.py` repeats the gate, pushes to the verified remote, verifies remote SHA, and opens a **Draft PR by default**, closing the Issue (`Fixes #N`) only when `issue_resolution` is `fixes`; a `partial` resolution uses `Refs #N`. The first push stays after the gate (a branch with no PR gets no automatic CI; kjelly/pilot#433).
9. `pr_ci.py` inspects GitHub checks of the Draft PR for the exact head SHA. Pending CI does not mean success. A branch without required checks (`gh pr checks --required` exits 1 with nothing on stdout and exactly `no required checks reported on the '<branch>' branch` on stderr) counts as zero required checks; valid JSON on stdout is always read, and any other failure is `CI_UNKNOWN`. If CI fails, repair on the same branch: push the scanned commit, repeat test/review while its CI runs and re-check CI on it; never open a second PR. Finish every other follow-up (final independent review of the whole head diff, accurate PR body, evidence/doc follow-ups) while it is still a Draft. Keep the Issue claim (`claim.py renew`) the whole time.
   `mark_ready.py` converts Draft → Ready **only** when the PR is an open Draft of the validated branch at the validated HEAD, the pre-PR gate still passes, CI is `CI_PASSED` on that HEAD, there are no merge conflicts, no review thread is unresolved and no review requests changes, and `--confirm-complete` attests that nothing else is left. **Ready means merge-quality; a PR with anything outstanding stays Draft.** It then signs the Ready PR for `pr-review-merge` and `scripts/pr_loop.py`, which act only on a PR that carries the Ready signal (the `pr-ready-verified` label plus a marker comment bound to the verified HEAD and to the one Ready transition it verified, written by the account running the tools): the label must already exist in the repository (a maintainer creates it once; nothing here creates labels) and is checked, with a stale one removed from the Draft and the Draft's Ready/Draft transitions recorded, before `gh pr ready`; the signal is written after the after-check and read back before `READY_FOR_REVIEW` is reported. A signal that cannot be confirmed, a PR that went through Draft and Ready again before it was written (nothing is signed), or a PR that is already Ready without a valid one, is `READY_UNVERIFIED` (exit 2): the recovery is a person converting the PR to Draft and running `mark_ready.py` again. The full rules, and how a person signs a PR by hand, are in pr-ready's README ("Ready signal").
10. Umbrella mode (`references/workflow.md`, Umbrella mode): `umbrella.py resolve` checks whether the Issue is an umbrella that `issue-batch-planner` filed, or one of its sub-issues. If so, the umbrella and its open sub-issues are the one item: one group claim (`claim.py acquire --member`), one branch, one PR that closes each fixed sub-issue with its own `Fixes` and closes the umbrella only when every sub-issue is fixed. The gate checks the `umbrella` evidence field fail closed against GitHub. An ordinary GitHub parent is not umbrella mode.
11. An Issue whose claims are all refuted is reported `INVALID`, and one that needs the reporter's evidence or a person's decision `NEEDS_DECISION`; both get a reply on the Issue and no PR, and the Issue is left open for a person. If blocked before PR creation, no PR is created. If CI or review is unresolved, the PR stays Draft and is reported `DRAFT_CI_BLOCKED` / `DRAFT_PENDING` with evidence. No auto-merge, no branch-protection bypass.

## Quality helper CLI

The agent should choose *real* repo-specific commands, never invent them. `$SNAP` is the verified snapshot the checkout contract takes (scripts run from there, not from the checked-out branch). Example below is illustrative for a Go repository:

```bash
STATE="$HOME/.cache/issue-to-pr/OWNER/REPO/123"
mkdir -p "$STATE"

# run after git commit and verify git status is clean:
python3 "$SNAP/.agents/skills/issue-to-pr/scripts/run_check.py" --worktree "$REPO_ROOT" --name regression \
  --out "$STATE/regression.json" -- go test ./...
python3 "$SNAP/.agents/skills/issue-to-pr/scripts/run_check.py" --worktree "$REPO_ROOT" --name lint \
  --out "$STATE/lint.json" -- golangci-lint run

# Root Agent collects test receipts + Reviewer evidence into $STATE/evidence.json
python3 "$SNAP/.agents/skills/issue-to-pr/scripts/issue_gate.py" --repo OWNER/REPO --issue 123 \
  --worktree "$REPO_ROOT" --evidence "$STATE/evidence.json"
# add --secret-file FILE (outside the repository, one value per line) to also search for known values;
# create_pr.py and mark_ready.py take the same option

# After gate passes: create the PR as a DRAFT (the default)
python3 "$SNAP/.agents/skills/issue-to-pr/scripts/create_pr.py" --repo OWNER/REPO --issue 123 \
  --worktree "$REPO_ROOT" --evidence "$STATE/evidence.json" \
  --title "fix: correct issue 123 root cause" --body-file "$STATE/pr_body.md"

# After PR creation; use the returned PR number and current SHA:
python3 "$SNAP/.agents/skills/issue-to-pr/scripts/pr_ci.py" --repo OWNER/REPO --pr 99 --head-sha FULL_SHA --watch --timeout 900

# Only when CI is green on that SHA and ALL other follow-up work is finished:
python3 "$SNAP/.agents/skills/issue-to-pr/scripts/mark_ready.py" --repo OWNER/REPO --issue 123 --pr 99 \
  --worktree "$REPO_ROOT" --evidence "$STATE/evidence.json" --confirm-complete
```

If the user **explicitly** asks for a Ready PR from the start, `create_pr.py --ready` is available; it is never used by default. Such a PR never had a Draft -> Ready transition, so it carries no Ready signal and `pr-review-merge` and `scripts/pr_loop.py` ignore it by design; convert it to Draft and run `mark_ready.py` to have it processed. The `create_pr.py` helper protects its own side effects, but is not a fully automatic coding engine; it is invoked by a native agent after genuinely completing code changes and review.

Evidence JSON and Check schema: [references/evidence-contract.md](references/evidence-contract.md). Full orchestration: [references/workflow.md](references/workflow.md). Quality gates: [references/quality-gate.md](references/quality-gate.md).

## Self-tests and current limits

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile scripts/*.py
```

Tests use local temporary Git repositories and mock GitHub CLI responses. They do **not** verify your real GitHub credentials, CLI version, repository-specific tests, provider sandbox policy, or live PR creation. The gate mechanically checks evidence **shape and commit binding**, not whether a language model's semantic claims are true. Subagents and the Root must be genuinely independent and inspect evidence, not simply fill in JSON fields.

## References

- [Codex skills](https://learn.chatgpt.com/docs/build-skills), [Codex subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents)
- [Claude Code skills](https://code.claude.com/docs/en/skills), [Claude Code subagents](https://code.claude.com/docs/en/sub-agents)
- [Antigravity skills](https://antigravity.google/docs/skills), [Antigravity subagents](https://antigravity.google/docs/subagents)
- [GitHub CLI](https://cli.github.com/manual/)

## License

Apache License 2.0. See [LICENSE](LICENSE).
