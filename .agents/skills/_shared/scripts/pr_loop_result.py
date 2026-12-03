#!/usr/bin/env python3
"""Publish a single completion result for an optional pr-loop task (scripts/pr_loop.py)."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any


SHA = re.compile(r"[0-9a-fA-F]{40}")
OUTCOMES = {
    "draft": {"READY", "DRAFT-BLOCKED", "WAIT-INTERRUPTED", "ERROR"},
    "ready": {"DRAFT", "ENQUEUED", "MERGED", "WAITING", "SKIP", "ERROR"},
}
TASK_KEYS = {"version", "repo", "pr", "phase", "nonce", "start_head"}
# A task lives at <checkout>/TASK_DIR/<nonce>/task.json; its result is written beside it. scripts/pr_loop.py
# imports TASK_DIR, so the directory is named here once.
TASK_DIR = ".pr-loop"
NONCE = re.compile(r"[0-9a-f]{32}")
# Read-only compatibility with a driver written before TASK_DIR existed; nothing in Pilot writes this layout.
# Remove it when no driver does.
LEGACY_TASK_DIR, LEGACY_TASK_PREFIX = ".tmux-ai-pr", "tmux-ai-pr-"
LAYOUT = f"expected the absolute path of <checkout>/{TASK_DIR}/<nonce>/task.json"
# A `WAITING` result may carry `draft_evidence`: the absolute path of the review evidence the guarded actor was given, for a
# Draft the Ready skill confirmed and could not execute (the approval of the agent's own sandbox refused the actor). The
# runner (scripts/pr_loop.py) then runs the actor itself (`--execute --draft-only`) on the content of that file, given on
# the actor's standard input; the actor judges the live gate again and converts to Draft only when it still says DRAFT,
# and writes nothing for any other decision. The path is data, never a command: this is its only shape check.
EVIDENCE_PATH_MAX = 1024


def valid_evidence_path(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= EVIDENCE_PATH_MAX and value.isprintable() and os.path.isabs(value)


def load_task(path: Path, repo: str, pr: int, phase: str) -> dict[str, Any]:
    """Bind the task to the invocation before a gate may change remote state."""
    if not path.is_absolute() or path.name != "task.json":
        raise ValueError(LAYOUT)
    neutral = path.parent.parent.name == TASK_DIR and NONCE.fullmatch(path.parent.name) is not None
    legacy = path.parent.parent.name == LEGACY_TASK_DIR and path.parent.name.startswith(LEGACY_TASK_PREFIX)
    if not neutral and not legacy:
        raise ValueError(LAYOUT)
    with path.open("rb") as source:
        data = source.read(4097)
    if len(data) > 4096:
        raise ValueError("pr-loop task is too large")
    task = json.loads(data)
    if not isinstance(task, dict) or task.keys() != TASK_KEYS or \
       type(task["version"]) is not int or task["version"] != 1 or \
       not isinstance(task["repo"], str) or task["repo"].casefold() != repo.casefold() or \
       type(task["pr"]) is not int or task["pr"] != pr or pr <= 0 or \
       task["phase"] != phase or phase not in OUTCOMES or \
       not isinstance(task["nonce"], str) or not NONCE.fullmatch(task["nonce"]) or \
       not isinstance(task["start_head"], str) or not SHA.fullmatch(task["start_head"]):
        raise ValueError("pr-loop task does not match this PR invocation")
    if neutral and task["nonce"] != path.parent.name:
        raise ValueError("pr-loop task nonce does not match its directory")
    return task


def write_result(path: Path, task: dict[str, Any], *, outcome: str, head: str,
                 reason: str, wait_kind: str = "", person_handoff: bool = False, draft_evidence: str = "") -> None:
    if outcome not in OUTCOMES[task["phase"]] or not SHA.fullmatch(head):
        raise ValueError("invalid pr-loop result outcome or HEAD")
    if draft_evidence and (outcome != "WAITING" or not valid_evidence_path(draft_evidence)):
        raise ValueError("invalid pr-loop Draft evidence: only a WAITING result carries the absolute path of the evidence file")
    if wait_kind not in ("", "person", "transient") or \
       (outcome != "WAITING" and (wait_kind or person_handoff)) or \
       (person_handoff and wait_kind != "person"):
        raise ValueError("invalid pr-loop waiting hand-off")
    clean = " ".join("".join(char if char.isprintable() else " " for char in reason).split())
    record = {**task, "head_sha": head.lower(), "outcome": outcome, "reason": clean[:600],
              "wait_kind": wait_kind, "person_handoff": person_handoff}
    if draft_evidence:  # absent otherwise: a result without it is byte for byte what it always was
        record["draft_evidence"] = draft_evidence
    data = json.dumps(record, ensure_ascii=False) + "\n"
    target = path.with_name("result.json")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent) as temporary:
        temporary.write(data)
        temporary.flush()
        try:
            # An existing result belongs to an already finished invocation.
            os.link(temporary.name, target)
        except FileExistsError:
            if target.read_text(encoding="utf-8") != data:
                raise ValueError("this pr-loop task already has a different result") from None


def publish_gate_result(path: Path, task: dict[str, Any], result: dict[str, Any]) -> None:
    """Normalize the existing gate/actor report without changing its exit or mutation."""
    gate = result.get("gate") or {}
    outcome = result.get("status") or result.get("outcome")
    if task["phase"] == "ready" and outcome == "DRAFT-BLOCKED":
        outcome = "DRAFT"
    if outcome not in OUTCOMES[task["phase"]]:
        return  # CI progress and dry-run output are not completion results.
    reasons = result.get("errors") or gate.get("reasons") or []
    reason = result.get("error") or (str(reasons[0]) if reasons else result.get("message") or outcome)
    head = result.get("head_sha") or gate.get("head_sha") or task["start_head"]
    try:
        write_result(path, task, outcome=outcome, head=head, reason=reason,
                     wait_kind=(result.get("wait_kind") or "") if outcome == "WAITING" else "",
                     person_handoff=outcome == "WAITING" and gate.get("person_handoff") is True)
    except (OSError, TypeError, ValueError) as exc:
        print(f"pr-loop result could not be published: {exc}", file=sys.stderr)


# ---- the issue phase (scripts/pr_loop.py --issue): the same task and result hand-off, for a run of `issue-to-pr` ----------------
#
# The runner starts the Issue skill with a task and reads one result. Nothing in the task names a PR: the Issue may produce one,
# or none. The outcomes are the skill's own report statuses, in three groups the runner treats alike (this module is their one
# definition, for the writer, the runner and the skill's documentation): HANDOFF (a PR exists, the runner drives it to merge by
# what GitHub says of it), SKIP (no PR to drive; the batch goes on) and STOP (the batch stops, the windows stay). The PR-phase
# names above (OUTCOMES, TASK_KEYS, load_task, write_result) are not touched: a task of one phase is refused by the loader of the
# other, because their key sets differ.
ISSUE_PHASE = "issue"
ISSUE_HANDOFF = frozenset({"READY_FOR_REVIEW", "READY_UNVERIFIED", "DRAFT_PR_CREATED", "DRAFT_CI_BLOCKED", "DRAFT_PENDING"})
ISSUE_SKIP = frozenset({"INVALID", "NEEDS_DECISION", "EXISTING_PR", "EXISTING_WORK", "CLOSED"})
ISSUE_STOP = frozenset({"BLOCKED"})
ISSUE_OUTCOMES = ISSUE_HANDOFF | ISSUE_SKIP | ISSUE_STOP
# Every phase's outcomes, by phase name (OUTCOMES stays the two PR phases').
PHASE_OUTCOMES = {**OUTCOMES, ISSUE_PHASE: ISSUE_OUTCOMES}
# The outcomes that may carry a PR: a handoff must; EXISTING_PR names the PR that already covers the Issue (reported, never
# driven) and BLOCKED the PR it was working on. The others (INVALID, NEEDS_DECISION, EXISTING_WORK, CLOSED) must not.
ISSUE_PR_OUTCOMES = ISSUE_HANDOFF | {"EXISTING_PR", "BLOCKED"}
ISSUE_TASK_KEYS = {"version", "repo", "issue", "phase", "nonce", "base_branch", "base_sha"}
ISSUE_RESULT_KEYS = ISSUE_TASK_KEYS | {"outcome", "reason", "pr", "head_sha", "umbrella", "members"}
# An umbrella (issue-batch-planner) names at most this many open sub-issues (umbrella.py refuses more).
ISSUE_MEMBERS_MAX = 4
BRANCH_MAX = 255
REASON_MAX = 600
FILE_MAX = 4096
LOWER_SHA = re.compile(r"[0-9a-f]{40}")
# What a default branch must say to be able to run the Issue phase: the runner reads it in this module and in the Issue skill's
# SKILL.md on the tip of the default branch of origin (`.agents/skills/issue-to-pr/SKILL.md` names it in its `--pr-loop-task`
# item) and refuses a tip that lacks either, so a skill that cannot report is not started.
ISSUE_PHASE_MARKER = "pr-loop-issue-phase-v1"


def issue_group(outcome: str) -> str:
    """`handoff`, `skip` or `stop`: what the runner does with a result of this outcome."""
    for name, outcomes in (("handoff", ISSUE_HANDOFF), ("skip", ISSUE_SKIP), ("stop", ISSUE_STOP)):
        if outcome in outcomes:
            return name
    raise ValueError(f"unknown Issue outcome {outcome!r}")


def valid_issue_task(task: Any) -> bool:
    """Whether `task` is the task of an Issue run, as the runner writes it (the shape only; the loader binds it to an
    invocation)."""
    return isinstance(task, dict) and task.keys() == ISSUE_TASK_KEYS and \
        type(task["version"]) is int and task["version"] == 1 and \
        isinstance(task["repo"], str) and \
        type(task["issue"]) is int and task["issue"] > 0 and \
        task["phase"] == ISSUE_PHASE and \
        isinstance(task["nonce"], str) and NONCE.fullmatch(task["nonce"]) is not None and \
        isinstance(task["base_branch"], str) and 0 < len(task["base_branch"]) <= BRANCH_MAX and task["base_branch"].isprintable() and \
        isinstance(task["base_sha"], str) and SHA.fullmatch(task["base_sha"]) is not None


def load_issue_task(path: Path, repo: str, issue: int) -> dict[str, Any]:
    """Bind the task to the invocation before the skill changes anything: the layout the runner writes, the repository and
    the Issue the skill was asked for. The layout rules are `load_task`'s, minus the legacy directory no Issue run ever used
    (tests/test_pr_loop_result.py keeps the two in step)."""
    if not path.is_absolute() or path.name != "task.json" or path.parent.parent.name != TASK_DIR or \
       NONCE.fullmatch(path.parent.name) is None:
        raise ValueError(LAYOUT)
    with path.open("rb") as source:
        data = source.read(FILE_MAX + 1)
    if len(data) > FILE_MAX:
        raise ValueError("pr-loop task is too large")
    task = json.loads(data)
    if not valid_issue_task(task) or task["repo"].casefold() != repo.casefold() or \
       type(issue) is not int or issue <= 0 or task["issue"] != issue:
        raise ValueError("pr-loop task does not match this Issue invocation")
    if task["nonce"] != path.parent.name:
        raise ValueError("pr-loop task nonce does not match its directory")
    return task


def issue_result_problem(record: Any) -> str | None:
    """Why `record` is not a valid result of an Issue run (None when it is). The ONE definition of a valid result: the writer
    checks the record it is about to publish with it and the runner checks the record it read with it, so the two cannot
    disagree. It judges the record alone; that the record repeats the task it answers is the reader's check."""
    if not isinstance(record, dict) or record.keys() != ISSUE_RESULT_KEYS:
        return "the result does not have exactly the documented keys"
    if not valid_issue_task({key: record[key] for key in ISSUE_TASK_KEYS}):
        return "the result does not repeat a valid task"
    outcome, reason, pr, head = record["outcome"], record["reason"], record["pr"], record["head_sha"]
    umbrella, members = record["umbrella"], record["members"]
    if not isinstance(outcome, str) or outcome not in ISSUE_OUTCOMES:
        return "the outcome is not one of an Issue run's"
    if not isinstance(reason, str) or len(reason) > REASON_MAX or (reason and not reason.isprintable()):
        return "the reason is not one printable line of at most 600 characters"
    if (pr is None) != (head is None):
        return "pr and head_sha go together"
    if pr is None:
        if outcome in ISSUE_HANDOFF:
            return f"{outcome} needs the PR it handed over (pr and head_sha)"
    else:
        if type(pr) is not int or pr <= 0:
            return "pr is not a positive integer"
        if not isinstance(head, str) or LOWER_SHA.fullmatch(head) is None:
            return "head_sha is not a full lowercase SHA"
        if outcome not in ISSUE_PR_OUTCOMES:
            return f"{outcome} must not carry a PR"
    if umbrella is None:
        return "members are only for an umbrella" if members != [] else None
    if type(umbrella) is not int or umbrella <= 0:
        return "umbrella is not a positive integer"
    if not isinstance(members, list) or not 1 <= len(members) <= ISSUE_MEMBERS_MAX or \
       any(type(member) is not int or member <= 0 for member in members) or members != sorted(set(members)):
        return f"an umbrella names 1 to {ISSUE_MEMBERS_MAX} distinct sub-issues, in ascending order"
    if umbrella in members:
        return "the umbrella is not one of its own sub-issues"
    if record["issue"] != umbrella and record["issue"] not in members:
        return "the Issue is neither the umbrella nor one of its sub-issues"
    return None


def write_issue_result(path: Path, task: dict[str, Any], *, outcome: str, reason: str, pr: int | None = None,
                       head: str | None = None, umbrella: int | None = None, members: Any = ()) -> None:
    """Publish the one result of an Issue run, beside its task: complete or absent, written once (an identical republish is
    accepted, a different one refused). `pr` and `head` (verified against GitHub) only for an outcome that may carry a PR."""
    clean = " ".join("".join(char if char.isprintable() else " " for char in reason).split())[:REASON_MAX]
    record = {**task, "outcome": outcome, "reason": clean, "pr": pr,
              "head_sha": head.lower() if isinstance(head, str) else head, "umbrella": umbrella,
              "members": sorted(set(members)) if all(type(member) is int for member in members) else list(members)}
    problem = issue_result_problem(record)
    if problem:
        raise ValueError(f"invalid pr-loop Issue result: {problem}")
    data = json.dumps(record, ensure_ascii=False) + "\n"
    if len(data.encode("utf-8")) > FILE_MAX:
        raise ValueError("invalid pr-loop Issue result: it is larger than the runner reads")
    target = path.with_name("result.json")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent) as temporary:
        temporary.write(data)
        temporary.flush()
        try:
            os.link(temporary.name, target)  # an existing result belongs to an already finished invocation
        except FileExistsError:
            if target.read_text(encoding="utf-8") != data:
                raise ValueError("this pr-loop task already has a different result") from None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", type=Path, required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", type=int,
                        help="the PR of the task (phases draft and ready); in the issue phase, the PR the Issue produced, "
                             "with --head")
    parser.add_argument("--phase", choices=(*OUTCOMES, ISSUE_PHASE), required=True)
    parser.add_argument("--head", help="Current PR HEAD verified against GitHub")
    parser.add_argument("--outcome")
    parser.add_argument("--reason")
    parser.add_argument("--wait-kind", choices=("person", "transient"), default="")
    parser.add_argument("--person-handoff", action="store_true")
    parser.add_argument("--draft-evidence", default="", metavar="FILE",
                        help="with --outcome WAITING: the absolute path of the evidence file for a Draft you confirmed and "
                             "could not execute; the runner runs the guarded actor on it")
    parser.add_argument("--issue", type=int, help="with --phase issue: the Issue of the task")
    parser.add_argument("--check", action="store_true",
                        help="with --phase issue: only bind the task to this invocation (the Issue skill does it before it claims "
                             "anything): exit 0 when it is this repository's task for this Issue, 2 when it is not; nothing is "
                             "published, so --outcome and --reason are not given")
    parser.add_argument("--umbrella", type=int,
                        help="with --phase issue, in umbrella mode: the umbrella that was handled (the Issue is it or one of "
                             "its --member)")
    parser.add_argument("--member", type=int, action="append", default=[],
                        help="with --umbrella: an open sub-issue of the umbrella that was handled (repeat, at most "
                             f"{ISSUE_MEMBERS_MAX})")
    args = parser.parse_args()
    try:
        if args.check and args.phase != ISSUE_PHASE:
            raise ValueError("--check is for --phase issue (the draft and ready gates bind their own task)")
        if not args.check and (args.outcome is None or args.reason is None):
            parser.error("the following arguments are required: --outcome, --reason")
        if args.phase == ISSUE_PHASE:
            if args.issue is None:
                raise ValueError("--phase issue needs --issue (the Issue of the task)")
            if args.check:
                if args.outcome is not None or args.reason is not None or args.pr is not None or args.head is not None or \
                   args.umbrella is not None or args.member:
                    raise ValueError("--check publishes nothing: it takes no --outcome, --reason, --pr, --head, --umbrella "
                                     "or --member")
                load_issue_task(args.task, args.repo, args.issue)
                return 0
            if args.wait_kind or args.person_handoff or args.draft_evidence:
                raise ValueError("--wait-kind, --person-handoff and --draft-evidence are for the draft and ready phases")
            if (args.pr is None) != (args.head is None):
                raise ValueError("--pr and --head go together (the PR the Issue produced, and its HEAD)")
            task = load_issue_task(args.task, args.repo, args.issue)
            write_issue_result(args.task, task, outcome=args.outcome, reason=args.reason, pr=args.pr, head=args.head,
                               umbrella=args.umbrella, members=args.member)
            return 0
        if args.pr is None or args.head is None:
            parser.error("the following arguments are required: --pr, --head")
        if args.issue is not None or args.umbrella is not None or args.member:
            raise ValueError("--issue, --umbrella and --member are for --phase issue")
        task = load_task(args.task, args.repo, args.pr, args.phase)
        write_result(args.task, task, outcome=args.outcome, head=args.head, reason=args.reason,
                     wait_kind=args.wait_kind, person_handoff=args.person_handoff,
                     draft_evidence=args.draft_evidence)
        return 0
    except (OSError, ValueError) as exc:
        parser.exit(2, f"pr-loop result: {exc}\n")


if __name__ == "__main__":
    sys.exit(main())
