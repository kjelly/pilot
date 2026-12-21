#!/usr/bin/env python3
"""Run Pilot's Issue, Draft and Ready skills in order using managed tmux panes.

The agents start in YOUR checkout, not in a clone of their own: the root of the git work tree the runner is started
in, or the directory named by --checkout. Start the agents there once yourself, so that they already trust it: the
runner cannot answer a trust dialog. The checkout must be clean and its origin must be --repo, or the runner refuses
before it reads GitHub. It must be on the default branch of origin, at origin's tip or strictly behind it, or on
another branch, which the runner then leaves: it switches the checkout to origin's default branch (only an existing
local branch that no other work tree holds) and says how to go back, and never switches it back. At startup only, a
default branch strictly behind is fast-forwarded to exactly the tip origin reported: one `git fetch` of that commit,
one local `git fetch .` that moves the branch to it (git refuses anything but a fast-forward) and one `git switch`
(or, on the default branch itself, one `git merge --ff-only`), with hooks and automatic maintenance off; a checkout
that is ahead, diverged, detached, without a commit, a partial clone, or whose update would touch a submodule or an
ignored file is refused instead. A run given Issues does the same fast-forward again before every Issue after the first
(below). Apart from those a run never deletes, resets, cleans or stashes anything in it, and the branch it leaves keeps its
commits; the task files it writes stay under the checkout's task directory (ignored by git), and the agent windows it started
stay open when it stops: `--clean` lists them, and closes them on request (below).

The agents run as windows (one per agent, named `<PR>-<phase>`) of ONE tmux session of the runner's own, never of one of
yours: `pilot-pr-<directory name>-<8 hex>`, where the directory name is the checkout's, cut down to letters, digits, `_`
and `-`, and the hex is a hash of its full path, so that the name is the same on every run in this checkout and differs
between checkouts. The first agent creates the session, every later one adds a window to it; the runner announces the
name once and you watch from another terminal, read-only, with `tmux attach -r -t <session>`. The runner never kills
or renames a window or a session. It adds a window to the session named for the checkout when that exists (also one an
earlier run left), and a run closes only the panes it started or adopted in this process (`--reuse-idle-agents`, below),
one pane at a time, after checking that
each is still that pane on the same tmux server: pane IDs are only unique within one server, and a tmux server exits
with its last session, so a later server can give the same ID to another pane. The dead windows of an earlier run
stay where they are until `--clean --yes` closes them. The session ends with its last window, and a client attached to
it is detached then (tmux's default).

`--clean` is for what a stopped or interrupted run left. It lists the panes that are provably the runner's (all of: the
session named for the checkout, a window named `<PR>-draft`, `<PR>-ready` or `<N>-issue`, started in the checkout itself with
the command `exec <absolute path>`), each dead, idle or busy, and the task directories; a pane that is not provably the
runner's (another session, another window, a split of yours) is listed only when the next run would refuse because of
it, and is left alone. It changes nothing, reads no GitHub and starts no agent. `--clean --yes` takes the checkout's
lock and closes the dead and idle panes, one at a time with `kill-pane`, each after checking it again on the same tmux
server (a pane started again, put in copy mode or given another foreground command since it was judged is left open, and
so is an idle pane whose screen is another one than the screen it was judged idle on: it started working);
it never closes the pane the command itself runs in, and `--include-busy` closes busy ones too (the agent's
work is lost). `--remove-task-dirs` removes the task directories of finished runs, and only when no pane of the runner
is left. It never touches the git checkout: uncommitted work is reported, and stays.

`--reuse-idle-agents` is for the next run after a stop (it is off by default, goes with a run and not with `--clean`, and
without it everything above is as it was: a live agent pane in the checkout refuses the run). Where a run would refuse
because of the agents an earlier run left, it uses them: when it reaches a PR of the batch whose window `<PR>-<phase>` is
still open, it pastes the next task into that agent instead of starting a new one, and says `adopted from an earlier run`.
A pane is adopted only when ALL of these hold: it is provably the runner's (the five conditions of `--clean`) and was
started with exactly the agent this run would start for that phase (`exec <that agent's absolute path>`, not any other
path); its PR is in the batch; no other live pane has that window name; it is not the pane the command itself runs in; and
it is idle by the strict read of `--clean` (its screen at the input prompt and unchanged over two reads at least a second
apart), at startup and again right before the task is pasted, where the dead flag, copy mode, foreground command and
process that read rested on must still be the pane's, and the screen it rested on must still be the pane's screen, byte
for byte: the first proof is made before the task directory is written (a refusal leaves nothing behind), and the check
that comes with the paste is made after it (a refusal there leaves that task directory, which no agent has seen). Any other live pane in the checkout (a pane of a PR that is not in
the batch, a busy agent, a shell, a split of yours) still refuses the run, before anything is written, and the refusal
says why it cannot be reused. Every dispatch still writes a new task directory with a new nonce, after the checkout is
verified. A pane that was adopted is closed like one the run started; one that was kept for a PR the run never reaches
stays open, and `--clean` closes it. An adopted agent keeps what its earlier run left in it, which the runner cannot read
from a pane: its conversation (possibly of an older HEAD), mode, model, background tasks, text you typed in it without
sending, and the environment it was started with (an old `SSH_AUTH_SOCK`, for instance).

The runner dispatches the Ready skill (pr-review-merge) only for a PR that carries a valid Ready signal at its
current HEAD and for its latest Ready transition (`ready_signal.assess`): proof that pr-ready (or issue-to-pr's mark_ready.py) verified and signed it. A
Ready PR without one is `unverified` and is never acted on; the runner carries a signal across nothing (neither a
base import nor an evidence-only commit; the merge-train integration commit is the train's business) and writes
nothing to GitHub.

The one thing the runner writes to GitHub is a Draft, through the Ready skill's guarded actor (apply_decision.py --execute,
never `gh` directly) and only when that actor's own live gate says DRAFT: for a Ready PR that GitHub reports as conflicting
with its base, and for a Ready agent that confirmed a Draft and could not run the actor (it publishes `draft_evidence`, the
path of the evidence it gave the actor, in its WAITING result). The actor is always run with `--draft-only`: it writes to
the PR only when its own live gate decides DRAFT, and for any other decision (a merge, an enqueue, a hand-off) it writes
nothing. `--no-auto-draft` turns both off.

A Draft agent's result is written once, so a `DRAFT-BLOCKED` it reports cannot be taken back when the agent then recovers
(a check that timed out on the CI runner and is re-run, with a gate waiting to mark the PR Ready once it passes). The runner
reads only GitHub for that: after the report it keeps waiting while a check of the PR's HEAD is running (or was less than
`--blocked-quiet` seconds ago), up to the phase timeout, and goes on when the PR turns Ready with a valid signal, in the
merge train or merged; when nothing runs for `--blocked-quiet` seconds, the agent has exited or GitHub cannot be read, it
stops on the agent's report as before. `--no-blocked-wait` stops at once. It writes nothing to GitHub either way.

A GitHub read that fails is retried by the kind of the failure, and only the read is repeated: nothing is sent to an agent and
nothing is written until GitHub has answered again. A read that did not reach GitHub (no connection, a 5xx answer, a `gh` that
timed out) is retried for as long as the phase lasts, `--poll-interval` apart at first and twice as long each time, up to 60
seconds: an outage does not end a run whose agents are still working. A read GitHub refused (HTTP 401, 403 or 404) is not
retried. Any other failure is retried twice, as before.

While it waits for an agent, the runner reads the agent's screen once per poll and says, once each, what an operator would
want to know: that the agent shows a numbered choice (it asks something, and the runner never answers), and that it has sat at
its input prompt with an unchanged screen for 600 seconds (a task that never reached it looks like that, and so does an agent
waiting for its own background work). It only says so: it types nothing into the pane and keeps waiting to the timeout.

A run is given PR numbers, or Issues (`--issue N`, repeated; the two do not mix). For an Issue the runner starts its skill
(issue-to-pr, `--issue-command`, in a window `<N>-issue`) with a task and waits for the one result the skill publishes
(`--issue-timeout`), and the PR the skill hands over (if it does) is driven to merge exactly as a PR given on the command
line is; only then does the next Issue start, from origin's tip, which the runner fast-forwards the checkout to first. The
skill's outcomes are three kinds: a handed-over PR (READY_FOR_REVIEW, READY_UNVERIFIED, DRAFT_PR_CREATED, DRAFT_CI_BLOCKED,
DRAFT_PENDING) is checked against this run (this repository's, not a fork, on the branch the task started from, a branch
named `issue/<N>-`, at the reported HEAD, in this checkout, containing the commit the Issue started from) and then driven; an
outcome with nothing to drive (INVALID, NEEDS_DECISION, EXISTING_PR, EXISTING_WORK, CLOSED) is recorded and the batch goes
on; BLOCKED, a timeout, an agent that exits, a result that is not this task's or not valid, or a PR that is not the Issue's
stops the batch, with the windows open. An Issue that an umbrella handled for an earlier one is reported as covered. Every
Issue gets a line in the summary, which a stop prints too. The default branch of origin must carry the Issue phase
(`pr_loop_result.py`) and the skill's support for it (`.agents/skills/issue-to-pr/SKILL.md`), or the runner refuses to start.
"""
from __future__ import annotations

import argparse
import errno
import fcntl
import fnmatch
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit


sys.dont_write_bytecode = True
SKILLS = Path(__file__).resolve().parents[1] / ".agents/skills"
sys.path[:0] = [str(SKILLS / skill / "scripts") for skill in ("pr-review-merge", "_shared")]
import bounded_run  # the one way this runner starts a command (tests/test_bounded_run_lint.py)
from checkout_preflight import (HEX, GitError, check_checked_out_elsewhere, check_dirty, check_ignored_collisions,
                                check_in_progress)
from gh_runtime import GitHubError, Repo, issue_comments, pr_checks, pr_view, timeline_events, viewer_login
from list_ready import QUEUE_LABEL
from needs_person import LABEL as PERSON_LABEL, latest_marker
from pr_loop_result import (ISSUE_PHASE, ISSUE_PHASE_MARKER, NONCE, OUTCOMES, PHASE_OUTCOMES, SHA, TASK_DIR, issue_group,
                            issue_result_problem, valid_evidence_path)
import ready_signal  # only LABEL, assess and SignalError: this runner reads the signal, it never writes one


# A phase must be read this many times in a row before the runner acts on it, and a failed GitHub read is
# retried up to READ_ATTEMPTS times in a row: one lagging or failing read must not dispatch an agent or stop
# the run. Module constants, not flags.
STABLE_POLLS = 2
READ_ATTEMPTS = 3
# A failed GitHub read is one of three kinds (`read_failure`), told by what `gh` printed. The texts are those of gh 2.104.0,
# captured 2026-12-21 (tests/test_pr_loop.py::ReadFailureTests holds the captures):
#   refused    GitHub answered and said no: `gh: Not Found (HTTP 404)`, `gh: Bad credentials (HTTP 401)`,
#              `HTTP 401: Bad credentials (https://api.github.com/graphql)`. Waiting does not change the answer: not retried.
#   transient  GitHub was not reached, or did not answer in time: `error connecting to <host>`, `... dial tcp <addr>: connect:
#              connection refused`, a `gh` that outlived its limit (`timed out after N seconds`, bounded_run.Timeout) and a
#              5xx answer (`HTTP 502`: NOT captured, it is read by analogy with the 4xx forms above). Retried for as long as
#              the phase lasts, RETRY_CAP seconds apart at most: an outage must not end a run whose agents are still working.
#   other      anything else (a response that cannot be parsed, a PR number GitHub does not know): READ_ATTEMPTS in a row.
# Module constants, not flags.
REFUSED = re.compile(r"\bHTTP 40[134]\b")
TRANSIENT = re.compile(r"\btimed out after [0-9.]+ seconds|\berror connecting to |\bdial tcp |\bHTTP 5[0-9]{2}\b")
RETRY_CAP = 60
# How long the agent of a dispatch may sit at its input prompt, its screen unchanged, before the runner says so (once per
# spell; it says so and keeps waiting, it never types into the pane and never stops because of it). Module constant.
IDLE_NOTICE = 600
# What `--phase-timeout` defaults to, in seconds: the wait per phase. Four hours, because a Draft phase that fixes a review
# finding, runs the checks and waits for CI took about two and a half hours in a real run, and 7200 seconds gave up on an agent
# that was still working.
PHASE_TIMEOUT = 14400
# What `--blocked-quiet` defaults to, in seconds: how long a PR may show no sign of recovery (no check of its HEAD running,
# still a Draft) after its Draft agent reported DRAFT-BLOCKED before the run stops on that report. Fifteen minutes, because
# between two attempts at a failed check (an agent re-runs it, sees it fail, runs it again) and between the last check
# going green and the gate marking the PR Ready, nothing is running on GitHub for a few minutes.
BLOCKED_QUIET = 900
# What `--issue-timeout` defaults to, in seconds: the wait for ONE Issue agent's result. Twelve hours, because a run of
# issue-to-pr covers the analysis, the fix, the independent review, the repository's own evidence runs (target runs included)
# and CI before it reports, so it takes longer than any phase of a PR.
ISSUE_TIMEOUT = 43200

# What `--checkout` defaults to, in the words of its help text and of `.agents/skills/_shared/pr-loop.md`.
CHECKOUT_DEFAULT = "the root of the git work tree that contains the current directory"
LOCK_NAME = "pilot-pr-loop.lock"
PANE_SESSION_PREFIX = "pilot-pr-"
# The longest directory name kept in a session name, and how many times starting an agent follows a session that
# somebody else created or killed meanwhile before it gives up. Module constants, not flags.
SESSION_LABEL_MAX = 24
CREATE_ROUNDS = 3
# What tmux prints for a new pane (`-P -F`): the pane ID, and the PID and start time of the tmux server that made it. A
# pane ID is only unique within one server; the pair identifies the server. And what the runner reads of a pane in ONE
# call, the server's identity beside the pane's fields.
PANE_FORMAT = "#{pane_id}|#{pid}|#{start_time}"
READ_FORMAT = "#{pane_dead}|#{pane_in_mode}|#{pane_current_command}|#{pane_pid}|#{pid}|#{start_time}"
# The only git subcommands that change the checkout (the startup fast-forward and switch to origin's default branch), and
# how long each may run, in seconds. Every command this runner starts runs through `bounded_run.run` (see its docstring):
# one that outlives its limit gets SIGTERM to its whole process group and, KILL_AFTER seconds later, SIGKILL to whatever is
# still in that group (also when the command itself has already gone). What is then still in its pipes is read for at most
# DRAIN seconds and the pipes are closed, so that nothing the command started, in or out of its group, can hold the runner;
# POLL is the length of one wait for its output, after which a command that has exited is judged by its exit code. These
# three are what `run` and `git_change` pass, read at each call. Module constants.
GIT_CHANGES = {"fetch": 600, "merge": 120, "switch": 120}
KILL_AFTER = 30
DRAIN = 5
POLL = 1
# The guarded actor of the Ready skill, which the runner runs itself, and only for a Draft (see `Batch.draft_conflict` and
# `Batch.draft_pending`), and how long one run of it may take (it holds the repository's mutation lock and reads the PR back up
# to six times, five seconds apart, after each write), in seconds; and the most the runner reads of an evidence file an agent
# named, in bytes. Module constants.
ACTOR = SKILLS / "pr-review-merge" / "scripts" / "apply_decision.py"
ACTOR_TIMEOUT = 600
EVIDENCE_LIMIT = 1 << 20


class Stop(RuntimeError):
    pass


class DraftPending(Stop):
    """A Ready-phase `WAITING` result that carries `draft_evidence`: the agent confirmed a Draft and could not run the guarded
    actor (the approval of its own sandbox refused it). `evidence` is the path it named and `head` the HEAD it judged. A Stop,
    so that a caller that does not handle it stops with the same words as for any other `WAITING` result."""

    def __init__(self, message, evidence, head):
        super().__init__(message)
        self.evidence, self.head = evidence, head


class Blocked(Stop):
    """A Draft-phase `DRAFT-BLOCKED` result at the PR's current HEAD: the agent could not finish and said why (`reason`).
    A Stop, so that a caller that does not handle it stops with the same words as for any other result; `Batch.run_pr` waits
    a while for the PR to recover (`Batch.blocked_wait`) unless `--no-blocked-wait` says not to."""

    def __init__(self, message, head, reason):
        super().__init__(message)
        self.head, self.reason = head, reason


class Watch:
    """What `Batch.watch` remembers of one agent between two polls, so that each thing is told once: `asking` (the numbered
    choice was told), and the screen the agent was last seen at its prompt on, since when, and whether that was told."""
    __slots__ = ("asking", "screen", "since", "idle")

    def __init__(self):
        self.asking, self.screen, self.since, self.idle = False, None, None, False


class Foreground(NamedTuple):
    """What `look` reads of a pane besides its screen, for a pane that `Agent.glance` reads instead of a listing row."""
    in_mode: bool
    command: str


class Dispatch:
    """One task given to one agent, from the moment it is submitted until the run hands over from that phase or the runner
    takes the PR back (`Batch.run_pr`). What belongs to a dispatch lives here and nowhere else, so that it ends with it: the
    task (`task_path`, `task`), how many polls found the agent gone (`exited`), the state of `Batch.blocked_wait`
    (`idle_since`: when the checks were first seen idle, None while one runs; `said`: the last thing told, so a change is
    told once) and what `Batch.watch` told of the agent's screen (`watch`)."""
    __slots__ = ("role", "agent", "task_path", "task", "exited", "idle_since", "said", "watch")

    def __init__(self, role, agent, task_path, task):
        self.role, self.agent, self.task_path, self.task = role, agent, task_path, task
        self.exited, self.idle_since, self.said, self.watch = 0, None, None, Watch()


class ForwardInterrupted(KeyboardInterrupt):
    """Ctrl-C while the startup fast-forward was under way, or after it began: `text` says what to check."""

    def __init__(self, text):
        super().__init__(text)
        self.text = text


def tell(message):
    print(message, flush=True)


def run(args, *, cwd=None, data=None, env=None, timeout=120):
    """One command, whatever it exits with: its status is the caller's to judge, also when something it started still
    holds its output (a command that exited is not waited for beyond DRAIN). One that outlives `timeout` is ended with
    its whole process group (SIGTERM, then SIGKILL after KILL_AFTER) and is a Stop."""
    try:
        return bounded_run.run(args, limit=timeout, cwd=cwd, env=env, input=data, kill_after=KILL_AFTER, drain=DRAIN,
                               poll=POLL)
    except bounded_run.Timeout:
        raise Stop(f"{' '.join(args[:2])} timed out after {timeout} seconds") from None


def command(*args, cwd=None, data=None):
    proc = run(args, cwd=cwd, data=data)
    if proc.returncode != 0:
        raise Stop(f"{' '.join(args[:2])} failed ({proc.returncode}): {proc.stderr.strip()[:500]}")
    return proc.stdout


def git_change(cwd, sub, *args):
    """The ONLY git call of this runner that changes the checkout: `sub` is `fetch`, `merge` or `switch` (anything else is a
    Stop), run with hooks and automatic maintenance off, no credential prompt, no lazy fetch and one locale, in a
    process group of its own so that the terminal's Ctrl-C does not reach it half way. The result is the caller's to
    judge. The call has ONE deadline, GIT_CHANGES[sub] seconds from its start, and returns or raises within that plus
    KILL_AFTER and DRAIN (and one POLL), whatever git's descendants do with SIGTERM or with git's pipes: at the deadline
    `bounded_run` ends the group and the call raises a Stop. A git that exits is judged by its exit code and its output
    alone: what it left behind is not waited for beyond DRAIN and not signalled (it may be a daemon git started on
    purpose; every caller reads the state with git itself afterwards). A `merge` or `switch` that was interrupted is
    still waited for (it is short, and must finish or fail whole), but only until that same deadline, and the interrupt
    is raised afterwards, in place of the timeout Stop; a `fetch` that was interrupted is ended (SIGTERM, then SIGKILL)
    at once, and a second interrupt ends it with SIGKILL at once (`bounded_run.run`'s `on_interrupt`).
    tests/test_pr_loop.py::ImportsTests lists the call sites and the flags each must carry."""
    if sub not in GIT_CHANGES:
        raise Stop(f"git {sub} is not a command this runner changes a checkout with")
    argv = ["git", "-c", "core.hooksPath=/dev/null", "-c", "maintenance.auto=false", sub, *args]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1", LC_ALL="C")
    try:
        return bounded_run.run(argv, limit=GIT_CHANGES[sub], cwd=cwd, env=env, kill_after=KILL_AFTER, drain=DRAIN,
                               poll=POLL, on_interrupt="end" if sub == "fetch" else "finish")
    except bounded_run.Timeout:
        raise Stop(f"git {sub} timed out after {GIT_CHANGES[sub]} seconds") from None


def git(cwd, *args, ok=(0,), env=None):
    """One READ-ONLY git call in `cwd`: no opportunistic index refresh, no credential prompt, one locale. A status
    outside `ok` is a Stop (`ok=None`: the caller judges the result). Every git call of this runner that only reads goes
    through here, the two that change the checkout through `git_change`, and tests/test_pr_loop.py::ImportsTests lists
    the subcommands each may name."""
    proc = run(["git", *args], cwd=cwd, env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0",
                                                  LC_ALL="C", **(env or {})))
    if ok is not None and proc.returncode not in ok:
        raise Stop(f"git {args[0]} failed ({proc.returncode}): {proc.stderr.strip()[:500]}")
    return proc


def read_failure(exc):
    """`refused`, `transient` or `other`: the kind of a failed GitHub read, from the text of its GitHubError (the constants
    above say which texts, and where they were captured). A refusal is looked for first: `HTTP 401` in a line that also
    names a host is a refusal, not a connection failure."""
    text = str(exc)
    if REFUSED.search(text):
        return "refused"
    return "transient" if TRANSIENT.search(text) else "other"


def state_of(view):
    if view.get("state") == "MERGED":
        return "merged"
    if view.get("state") != "OPEN":
        raise Stop(f"PR #{view['number']} is not open or merged")
    if view.get("isDraft") is True:
        return "draft"
    if view.get("isDraft") is not False:
        raise Stop(f"PR #{view['number']} has no Draft state")
    return "queued" if has_label(view, QUEUE_LABEL) else "ready"


def has_label(view, label):
    labels = view.get("labels")
    if not isinstance(labels, list) or any(not isinstance(entry, dict) for entry in labels):
        raise Stop(f"PR #{view['number']} returned invalid labels")
    return any(entry.get("name") == label for entry in labels)


def head_of(view):
    head = view.get("headRefOid")
    if not isinstance(head, str) or not SHA.fullmatch(head):
        raise Stop(f"PR #{view['number']} has no valid HEAD SHA")
    return head.lower()


def signal_phase(repo, number, view, account):
    """(phase, detail) of a PR `state_of` calls `ready`: `ready` only when its Ready signal is valid at this very
    HEAD, otherwise `unverified` with the reason. Strict: a signal that names an earlier HEAD does not count here,
    whatever changed since. The PR's timeline is read only when it carries the label; `account` is a callable that
    returns the login `gh` runs as (the signal is trusted only when that account wrote it)."""
    if not has_label(view, ready_signal.LABEL):
        return "unverified", f"the PR does not carry the {ready_signal.LABEL} label"
    head = head_of(view)
    try:
        found = ready_signal.assess(head, view["labels"], timeline_events(repo, number), account())
    except ready_signal.SignalError as exc:
        return "unverified", f"the signal cannot be read: {exc}"
    if found.valid and found.marker_head == head:
        return "ready", ""
    return "unverified", f"{found.state}: {found.reason}"


def phase_of(repo, number, view, account):
    """(phase, detail) of one PR view: `state_of`, with a Ready PR sorted into `ready` or `unverified`."""
    phase = state_of(view)
    if phase == "ready":
        return signal_phase(repo, number, view, account)
    return phase, ""


def observe(repo, number, account=None):
    """One observation of the PR: `(view, phase, detail)`. `account` returns the login `gh` runs as (a Batch passes a
    callable that reads it once); without one it is read on demand. A PR waiting for a person stops the run."""
    account = account or (lambda: viewer_login(repo))
    view = pr_view(repo, number)
    phase, detail = phase_of(repo, number, view, account)
    if phase == "ready" and has_label(view, PERSON_LABEL):
        head = head_of(view)
        marker = latest_marker(issue_comments(repo, number), account())
        if marker and marker["head"] == head:
            fresh = pr_view(repo, number)
            if state_of(fresh) == "ready" and has_label(fresh, PERSON_LABEL) and head_of(fresh) == head:
                raise Stop(f"PR #{number} needs a person at HEAD {head[:12]}; see the PR conversation")
            view = fresh
            phase, detail = phase_of(repo, number, fresh, account)
    return view, phase, detail


def repo_identity(repo):
    """`host/owner/name` of the repository the runner drives (the host defaults to github.com)."""
    return f"{repo.host or 'github.com'}/{repo.owner}/{repo.name}"


def check_pr_url(view, repo):
    """The PR a view describes must be this repository's pull request, on its host, by its number: the URL is read
    before every dispatch, whatever the checkout is."""
    url = urlsplit(view.get("url", ""))
    host = repo.host or "github.com"
    path = f"/{repo.owner}/{repo.name}"
    if url.scheme != "https" or url.netloc.casefold() != host.casefold() or \
       url.path.casefold() != f"{path}/pull/{view['number']}".casefold() or url.query or url.fragment:
        raise Stop("GitHub returned an unexpected PR URL")


def resolve_checkout(repo, directory=None):
    """The checkout, resolved once to one absolute path: the root of the work tree of the current directory, or
    `directory`, which must be that root itself (the agents start in it, literally)."""
    if directory is None:
        done = git(os.getcwd(), "rev-parse", "--show-toplevel", ok=None)
        if done.returncode != 0:
            raise Stop("the current directory is not inside a git work tree; start the runner in a checkout of "
                       f"{repo_identity(repo)} or pass --checkout DIR")
        return Path(done.stdout.strip()).resolve()
    given = Path(directory).expanduser()
    if not given.is_dir():
        raise Stop(f"--checkout {directory} is not a directory")
    done = git(given, "rev-parse", "--show-toplevel", ok=None)
    if done.returncode != 0:
        raise Stop(f"--checkout {directory} is not a git work tree")
    top = Path(done.stdout.strip()).resolve()
    if top != given.resolve():
        raise Stop(f"--checkout {directory} is not the root of its git work tree {top}; pass {top}")
    return top


_NAME = r"[A-Za-z0-9_.-]+"
_PATH = re.compile(rf"/(?P<owner>{_NAME})/(?P<name>{_NAME}?)(?:\.git)?/?")
_SCP = re.compile(rf"(?:[^@/:\s]+@)?(?P<host>[A-Za-z0-9.-]+):(?P<owner>{_NAME})/(?P<name>{_NAME}?)(?:\.git)?/?")
_HOST = re.compile(r"[A-Za-z0-9.-]+")


def origin_repo(url):
    """`(host, owner, name)` of a remote URL in one of the forms GitHub hands out (`https://[user@]host[:port]/o/n`,
    `ssh://[user@]host[:port]/o/n`, `[user@]host:o/n`, each with an optional `.git` and trailing `/`), else None. The
    userinfo, which may be a token, is never returned; neither is anything that is not a plain host or name."""
    if "://" in url:
        try:
            parts = urlsplit(url)
            host, _ = parts.hostname, parts.port
        except ValueError:
            return None
        if parts.scheme not in ("https", "ssh") or parts.query or parts.fragment or not host or \
           not _HOST.fullmatch(host):
            return None
        found = _PATH.fullmatch(parts.path)
        return (host, found["owner"], found["name"]) if found else None
    found = _SCP.fullmatch(url)
    return (found["host"].lower(), found["owner"], found["name"]) if found else None


def redact(text, urls):
    """`text` without any of the configured remote URLs and without the userinfo of any URL: a token may sit in a
    remote's URL, and git can quote a URL back."""
    for url in sorted(filter(None, urls), key=len, reverse=True):
        text = text.replace(url, "<origin>")
    return re.sub(r"(?<=://)[^/@\s]+@", "<redacted>@", text)


def lock_checkout(top, path):
    """Take the checkout's lock, for the life of the process: the descriptor of an exclusive `flock` on `path`, which
    is never deleted (the kernel drops the lock when the runner dies, however it dies) and is not inherited by the
    commands the runner starts. Anything but \"somebody else holds it\" is a refusal too: an unknown lock is no lock."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise Stop(f"cannot lock the checkout {top} ({path}): {exc.strerror or exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Stop(f"cannot lock the checkout {top} ({path}): not a regular file")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
            raise Stop(f"another pr_loop runner is using the checkout {top} (lock {path}); "
                       "wait for it to finish or stop it") from None
        raise Stop(f"cannot lock the checkout {top} ({path}): {exc.strerror or exc}") from exc
    except Stop:
        os.close(fd)
        raise
    return fd


def git_path(top, name):
    """Where git keeps `name` of the work tree at `top` (`git rev-parse --git-path`), as an absolute path."""
    raw = git(top, "rev-parse", "--git-path", name).stdout.strip()
    return Path(raw) if os.path.isabs(raw) else top / raw


def session_name(path):
    """The tmux session of the runner in the checkout at `path` (absolute and resolved: `resolve_checkout`):
    `pilot-pr-<label>-<8 hex>`. The label is the directory name cut down to what tmux keeps as typed and can target
    (letters, digits, `_` and `-`: a `:` in a name makes the session impossible to address, a `.` breaks some target
    forms such as `has-session -t =a.b`, a tab is refused) and the hex is a hash of the whole path, so the name is
    stable per checkout and two checkouts with the same directory name under different parents do not share a session."""
    label = re.sub(r"[^A-Za-z0-9_-]+", "-", Path(path).name).strip("-")[:SESSION_LABEL_MAX].rstrip("-") or "checkout"
    return f"{PANE_SESSION_PREFIX}{label}-{hashlib.sha256(os.fsencode(str(path))).hexdigest()[:8]}"


def no_tmux_server(stderr):
    """Whether what tmux said is that no server is running: the socket is left behind (`no server running on ...`) or there
    is none (`error connecting to ... (No such file or directory)`)."""
    return "no server running" in stderr or re.search(r"error connecting to .* \(No such file or directory\)",
                                                      stderr) is not None


# What `list-panes -a -F` prints for each pane, `|` between fields: the ones of a fixed shape first (the pane's and its window's
# ID, whether it is dead or in a mode, its process, and the PID and start time of the tmux server that answers), then the free
# text of the operator's world, each value in tmux's `q:` quoting (a backslash before every character that is special to a
# shell, and in tmux 3.8 before a newline too), so that no value ends its field or its row early. `pane_start_path` and
# `pane_start_command` are what the pane was started with, which a dead pane keeps (it has no current path; tmux 3.8 gives it
# no process, tmux 3.4 the one it had).
LIST_TEXT = ("socket_path", "session_name", "window_name", "pane_start_path", "pane_start_command", "pane_current_path",
             "pane_current_command")
LIST_FORMAT = "|".join(("#{pane_id}", "#{window_id}", "#{pane_dead}", "#{pane_in_mode}", "#{pane_pid}", "#{pid}",
                        "#{start_time}", *(f"#{{q:{name}}}" for name in LIST_TEXT)))
_SHAPES = (re.compile(r"%[0-9]+"), re.compile(r"@[0-9]+"), re.compile(r"[01]"), re.compile(r"[01]"), re.compile(r"[0-9]*"),
           re.compile(r"[0-9]+"), re.compile(r"[0-9]+"))
# The windows the runner names for its agents: `<PR>-draft`, `<PR>-ready` and (Issue mode) `<N>-issue`.
AGENT_WINDOW = re.compile(r"[1-9][0-9]*-(?:draft|ready|issue)")


class Pane(NamedTuple):
    """One pane of the tmux server, as `list-panes -a` shows it (LIST_FORMAT), the free text unquoted. A pane of a grouped
    session is shown once for every session of the group."""
    pane: str
    window_id: str
    dead: bool
    in_mode: bool
    pid: str  # the pane's process; empty for a dead pane in tmux 3.8, the process it had in tmux 3.4
    server: tuple  # (PID, start time) of the tmux server that listed it: a pane ID means this pane only on that server
    socket: str
    session: str
    window: str
    start_path: str
    start_command: str
    path: str  # where the pane is now; empty for a dead pane
    command: str  # what runs in its foreground


def unquote(text):
    """`text` without the backslashes of tmux's `q:` quoting: a backslash makes the character after it a plain one."""
    return re.sub(r"\\(.)", r"\1", text, flags=re.DOTALL)


_ROW_START = re.compile(r"%[0-9]+\|@[0-9]+\|[01]\|[01]\|[0-9]*\|[0-9]+\|[0-9]+\|")


def split_listing(text):
    """The rows of a `list-panes` listing, each a list of fields, still quoted: a backslash makes the next character, a
    newline too, part of its field (tmux 3.8 puts one before a newline in a value); a `|` that is not quoted ends a field; a
    newline that is not quoted ends a row when what follows is the start of a row or the end of the text, and is otherwise part
    of the field (tmux 3.4 does not quote a newline in a value: a directory name may hold one). None when the text ends inside
    a row or inside a quoting: it cannot be read."""
    rows, row, field, at = [], [], [], 0
    while at < len(text):
        char = text[at]
        at += 1
        if char == "\\":
            if at == len(text):
                return None
            field += [char, text[at]]
            at += 1
        elif char == "|":
            row.append("".join(field))
            field = []
        elif char == "\n" and (at == len(text) or _ROW_START.match(text, at)):
            row.append("".join(field))
            rows.append(row)
            row, field = [], []
        else:
            field.append(char)
    return rows if not row and not field else None


def read_pane(fields):
    """The Pane of one row of `split_listing`; a row of another shape is a Stop."""
    if len(fields) != len(_SHAPES) + len(LIST_TEXT) or not all(shape.fullmatch(value) for shape, value in zip(_SHAPES, fields)):
        raise Stop("tmux list-panes returned a line that cannot be read")
    pane, window_id, dead, in_mode, pid, server_pid, start = fields[:7]
    socket, session, window, start_path, start_command, path, command = (unquote(field) for field in fields[7:])
    return Pane(pane, window_id, dead == "1", in_mode == "1", pid, (server_pid, start), socket, session, window, start_path,
                start_command, path, command)


def list_panes():
    """`(panes, said)`: every pane of the tmux server, in the order tmux lists them, and the text tmux printed when no
    server is running (`said`, with no panes). Any other failure, and a listing that cannot be read, is a Stop."""
    done = run(["tmux", "list-panes", "-a", "-F", LIST_FORMAT])
    if done.returncode != 0:
        if no_tmux_server(done.stderr):
            return [], done.stderr.strip()  # no tmux server, so no pane
        raise Stop(f"tmux list-panes failed ({done.returncode}): {done.stderr.strip()[:500]}")
    rows = split_listing(done.stdout)
    if rows is None:
        raise Stop("tmux list-panes returned a line that cannot be read")
    return [read_pane(row) for row in rows], ""


def distinct(panes, session):
    """One row for every pane: tmux repeats the panes of a session in each session grouped with it. The row of `session`
    wins, otherwise the first one does."""
    kept = {}
    for pane in panes:
        have = kept.get(pane.pane)
        if have is None or (pane.session == session and have.session != session):
            kept[pane.pane] = pane
    return list(kept.values())


# How tmux 3.8 writes the characters it escapes in a command it shows between double quotes (vis(3), C style): `\\`, `\"`, `\$`,
# the control characters with a name, and the others as three octal digits.
_VIS = {"\\": "\\", '"': '"', "$": "$", "n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "v": "\v", "f": "\f"}


def started_with(shown):
    """The absolute path in `exec <path>` when that is the start command of a pane as tmux shows it, else None. tmux shows the
    command it was given between double quotes when it holds a space (tmux 3.8), with the escapes of `_VIS`, or as it was given;
    the runner's own command is `exec ` and the path quoted for a shell (`shlex.quote`), and nothing else is read as it: the text
    must be exactly that, so a command that adds a word, a `;` or a second space is not the runner's."""
    if len(shown) >= 2 and shown[0] == shown[-1] == '"':
        shown = re.sub(r"\\(?:([\\\"$ntrabvf])|([0-7]{3}))", lambda found: _VIS[found[1]] if found[1] else chr(int(found[2], 8)),
                       shown[1:-1])
    try:
        words = shlex.split(shown)
    except ValueError:
        return None
    if len(words) == 2 and words[0] == "exec" and os.path.isabs(words[1]) and shown == "exec " + shlex.quote(words[1]):
        return words[1]
    return None


def agent_role(window):
    """`(number, phase)` of a window named for an agent (AGENT_WINDOW), else None: `(PR number, "draft")` for `<PR>-draft`,
    `(PR number, "ready")` for `<PR>-ready`, and `(Issue number, ISSUE_PHASE)` for the `<N>-issue` window of an Issue run (the
    number is an Issue's there, not a PR's). The one place that reads such a name."""
    if AGENT_WINDOW.fullmatch(window) is None:
        return None
    number, phase = window.split("-")
    return int(number), phase


def agent_path(executable):
    """The absolute path an agent is started with (`exec <path>`), or None when `executable` is not found. The one place that
    says it: `Agent` starts that path, and `--reuse-idle-agents` adopts only a pane that was started with exactly it."""
    found = shutil.which(executable)
    return os.path.abspath(found) if found else None


def runners_own(pane, top, session):
    """Whether `pane` is one this runner started for the checkout `top`: all of them on one row of the listing. Its session
    is exactly `session`, its window is named `<PR>-draft`, `<PR>-ready` or `<N>-issue` (`agent_role`), it was started in `top`
    itself (not below it, not a sibling whose name starts the same: the real paths are equal), and with the command `exec
    <absolute path>`, which is how the runner starts every agent and not how a pane you open is started. The tmux server comes
    from the same row."""
    return pane.session == session and agent_role(pane.window) is not None and \
        bool(pane.start_path) and os.path.realpath(pane.start_path) == os.path.realpath(top) and \
        started_with(pane.start_command) is not None


def blocking_panes(top, panes=None):
    """The panes that make the next run refuse to start in `top`, one for each: a live pane in a session whose name starts
    with `pilot-pr-` whose directory is `top` or below it. Whoever started it: the lock died with the run that did, the pane
    did not. `panes` are the rows of a listing already read; otherwise the server is asked. Dead panes, and panes elsewhere
    or in other sessions, are not the runner's business."""
    panes = list_panes()[0] if panes is None else panes
    inside, found = os.path.realpath(top), {}
    for pane in panes:
        where = os.path.realpath(pane.path) if pane.path else None
        if not pane.dead and pane.session.startswith(PANE_SESSION_PREFIX) and where and \
           (where == inside or where.startswith(inside + os.sep)):
            found.setdefault(pane.pane, pane)
    return list(found.values())


def pane_refusal(pane, top, why=""):
    """The refusal for the live pane `pane` in the checkout `top`. `why` (only with `--reuse-idle-agents`, which tries to use
    such a pane first) is why it cannot be reused; without it this is the text of every run that does not ask for reuse."""
    return (f"agent pane {pane.pane} (session {printable(pane.session)}) is still running in {top}"
            + (f" and cannot be reused: {why}" if why else "")
            + "; inspect and close it before starting the runner again "
              "(python3 scripts/pr_loop.py --clean lists what an earlier run left)")


def check_panes(top):
    """A pane an earlier run kept (`pilot-pr-*`, still alive) in the checkout is a second user of it: the next run refuses,
    and says that `--clean` lists it."""
    blocking = blocking_panes(top)
    if blocking:
        raise Stop(pane_refusal(blocking[0], top))


def printable(text):
    return "".join(char if char.isprintable() else "?" for char in text)


def write_task(top, build):
    """Make the task file of a new nonce in the task directory of the checkout `top`, holding `build(nonce)` (a task is
    created once and never rewritten), and return `(path, task)`. The one place that writes a task."""
    nonce = uuid.uuid4().hex
    base = top / TASK_DIR
    base.mkdir(mode=0o700, exist_ok=True)
    directory = base / nonce
    directory.mkdir(mode=0o700)
    task = build(nonce)
    path = directory / "task.json"
    with path.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(task))
    return path, task


class Checkout:
    """The operator's own checkout, inspected once at startup and verified again before every dispatch. Everything
    here READS it, except three things: the lock file in its git directory; only when git does not ignore the task and
    evidence directories yet, two lines appended to its git exclude file; and, only when the checkout is strictly
    behind origin's tip or on another branch, the fast-forward and switch to exactly that tip: the objects and the remote-tracking ref
    `git fetch` writes, the default branch that `git merge --ff-only` (on it) or a local `git fetch .` (from another
    branch) moves, and the index, work tree and HEAD that the merge or `git switch` change; a run given Issues does that
    fast-forward again between two Issues (`refresh`). `dry_run` inspects without any of them (and without tmux); a refusal is
    a Stop. `reuse` (a `Reuse`, only with `--reuse-idle-agents`) makes the first step, the look at the panes an earlier run
    left, `reserve_panes` instead of `check_panes`: the panes it accepts are kept in `reserved` for the dispatch to adopt."""

    def __init__(self, repo, directory=None, *, dry_run=False, reuse=None, issue_mode=False):
        self.repo, self.dry_run, self.lock_fd, self.would_add = repo, dry_run, None, []
        self.reuse, self.reserved = reuse, {}
        # Issue mode (`--issue`): the tip must also carry what the Issue phase needs (`check_issue_support`), and the checkout is
        # fast-forwarded again between two Issues (`refresh`; `refreshed` lists each of those: `(from, to)`).
        self.issue_mode, self.refreshed = issue_mode, []
        # What the fast-forward is doing or did: `forwarding` is set before the fetch starts, `forwarded` when the merge
        # has landed on the tip, `would_forward` is what a dry run found: `(local, tip, whether the tip is in the checkout)`.
        self.forwarding = self.forwarded = self.would_forward = None
        # The switch to origin's default branch, when the checkout was on another one: `switching` is `(x, b)`, set before
        # the first write; `switched` is `(x, X)` once HEAD is on `b`; `would_switch` is `(x, X, b)` in a dry run.
        self.switching = self.switched = self.would_switch = None
        self.path = resolve_checkout(repo, directory)
        self.session = session_name(self.path)
        self.lock_path = self.git_path(LOCK_NAME)
        if not dry_run:
            self.lock_fd = lock_checkout(self.path, self.lock_path)
        try:
            self.inspect()
        except BaseException as exc:
            self.release()  # a refusal does not keep the lock
            if isinstance(exc, KeyboardInterrupt) and not isinstance(exc, ForwardInterrupted) and self.switching:
                other, branch = self.switching
                raise ForwardInterrupted(f"Interrupted while switching {self.path} from {printable(other)} to {branch}; "
                                         "check it with git status before the next run.") from None
            if isinstance(exc, KeyboardInterrupt) and not isinstance(exc, ForwardInterrupted) and self.forwarding:
                branch, local, tip = self.forwarding
                raise ForwardInterrupted(f"Interrupted while fast-forwarding {branch} in {self.path} (from {local[:12]} "
                                         f"to {tip[:12]}); check it with git status before the next run.") from None
            raise

    def release(self):
        """Give the lock back (the lock file stays): only a refusal needs it, a run keeps the lock until it ends."""
        if self.lock_fd is not None:
            os.close(self.lock_fd)
            self.lock_fd = None

    def inspect(self):
        if not self.dry_run:  # (a dry run reads no tmux, and `--reuse-idle-agents` has no effect on it)
            if self.reuse is None:
                check_panes(self.path)
            else:
                self.reserved = reserve_panes(self.path, self.session, self.reuse)
        self.check_origin()
        self.check_operation()
        self.check_clean()
        branch, tip = self.origin_head()
        ref, sha = self.current()
        if ref is None:
            raise Stop(f"checkout {self.path} has a detached HEAD at {(sha or '')[:12]}; check out {branch}, "
                       "the default branch of origin")
        if ref != f"refs/heads/{branch}":
            self.switch_to_default(branch, tip, ref, sha)
        else:
            self.check_tip(branch, tip)
        self.branch, self.head = ref, tip if self.forwarded else sha
        if self.switched:
            self.branch, self.head = f"refs/heads/{branch}", tip
        self.ignore_task_files()  # last: it judges the .gitignore of the tree the agents will see

    def git_path(self, name):
        return git_path(self.path, name)

    def config_values(self, key):
        done = git(self.path, "config", "--get-all", "-z", key, ok=(0, 1))
        return done.stdout.split("\0")[:-1]

    def check_origin(self):
        """origin is the repository the runner drives: one URL (git fetches from the first and pushes to all of them), and
        every push URL too. Only the host, owner and name are ever quoted, never a URL."""
        identity = repo_identity(self.repo)
        wanted = tuple(part.casefold() for part in identity.split("/"))
        urls = self.config_values("remote.origin.url")
        if not urls:
            raise Stop(f"checkout {self.path} has no origin remote")
        if len(urls) > 1:
            raise Stop(f"origin of {self.path} has {len(urls)} URLs; the runner needs exactly one, of {identity}")
        for fetch, values in ((True, urls), (False, self.config_values("remote.origin.pushurl"))):
            for value in values:
                found = origin_repo(value)
                if found is None:
                    raise Stop(f"origin of {self.path} is not a URL of {identity}" if fetch else
                               f"a push URL of origin of {self.path} is not a URL of {identity}")
                if tuple(part.casefold() for part in found) != wanted:
                    raise Stop(f"origin of {self.path} {'is' if fetch else 'pushes to'} {'/'.join(found)}, "
                               f"not {identity}")

    def check_operation(self, suffix=""):
        try:
            busy = check_in_progress(self.path)
        except GitError as exc:
            raise Stop(str(exc)) from exc
        if busy:
            raise Stop(f"a git operation is in progress in {self.path} ({', '.join(busy[0]['paths'])}); "
                       f"finish or abort it{suffix}")

    def check_clean(self, suffix=""):
        try:
            dirty = check_dirty(self.path)
        except GitError as exc:
            raise Stop(str(exc)) from exc
        if dirty:
            names = [re.sub(r"^[ MADRCUT?!]{2} ", "", entry) for entry in dirty[0]["paths"][:3]]
            raise Stop(f"checkout {self.path} has uncommitted changes or untracked files ({dirty[0]['count']} paths, "
                       f"e.g. {printable(', '.join(names))}); commit or remove them; the runner never stashes or "
                       f"discards work{suffix}")

    def current(self):
        """`(HEAD's branch ref or None when detached, HEAD's commit or None when unborn)`."""
        ref = git(self.path, "symbolic-ref", "--quiet", "HEAD", ok=(0, 1)).stdout.strip() or None
        sha = git(self.path, "rev-parse", "--verify", "--quiet", "HEAD^{commit}", ok=(0, 1)).stdout.strip() or None
        return ref, sha

    def origin_head(self):
        """`(default branch, tip)` of origin, as origin says it NOW. `refs/remotes/origin/HEAD` is a cache that
        `git init` plus `git remote add` never sets and a rename leaves wrong."""
        done = git(self.path, "ls-remote", "--symref", "origin", "HEAD", ok=None)
        if done.returncode != 0:
            urls = self.config_values("remote.origin.url") + self.config_values("remote.origin.pushurl")
            raise Stop(f"cannot read the default branch of origin for {self.path}: git ls-remote failed "
                       f"({done.returncode}): {redact(done.stderr.strip(), urls)[:300]}")
        lines = done.stdout.splitlines()
        refused = Stop("origin did not report its default branch (git ls-remote --symref origin HEAD)")
        if len(lines) != 2:
            raise refused
        branch, tip = re.fullmatch(r"ref: refs/heads/([^\t]+)\tHEAD", lines[0]), re.fullmatch(rf"({HEX.pattern})\tHEAD", lines[1])
        if not branch or not tip or git(self.path, "check-ref-format", f"refs/heads/{branch[1]}",
                                        ok=(0, 1)).returncode != 0:
            raise refused
        return branch[1], tip[1]

    def relation(self, local, tip):
        """How the local branch (at `local`) stands to origin's `tip`: `ahead` (the tip is an ancestor of it), `behind`
        (it is an ancestor of the tip), `diverged`, or None when the tip is not in the checkout (or not with all its
        history): then nothing can be said without fetching it. Read-only, and it never fetches (no lazy fetch)."""
        quiet = {"GIT_NO_LAZY_FETCH": "1"}
        if git(self.path, "cat-file", "-e", f"{tip}^{{commit}}", ok=(0, 1, 128), env=quiet).returncode != 0:
            return None
        found = git(self.path, "merge-base", "--is-ancestor", tip, local, ok=(0, 1, 128), env=quiet).returncode
        if found == 0:
            return "ahead"
        if found != 1:
            return None
        found = git(self.path, "merge-base", "--is-ancestor", local, tip, ok=(0, 1, 128), env=quiet).returncode
        return "behind" if found == 0 else "diverged" if found == 1 else None

    def check_tip(self, branch, tip):
        """The skills run from this checkout, so it must be origin's default branch AT origin's tip, or strictly behind it:
        then (a real run) it is fast-forwarded to that tip, see `forward`. Ahead, diverged and without a commit are
        refused. In a run given PR numbers it is checked at startup only: the merge train moves origin during a batch, and that
        must not refuse the next PR, nor update the checkout between two of them. A run given Issues asks again between two of
        them (`refresh`), because the next Issue starts from what the last one merged."""
        local = git(self.path, "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}^{{commit}}",
                    ok=(0, 1)).stdout.strip()
        if local == tip:
            self.check_helpers(branch, tip)
            return
        if not local:
            raise Stop(f"local {branch} has no commit but origin's {branch} is at {tip[:12]}; run git pull --ff-only in "
                       f"{self.path} and start the runner again")
        relation = self.relation(local, tip)
        self.refuse_unless_behind(branch, local, tip, relation)
        if self.partial_clone():
            raise self.partial_refusal(branch, local, tip)
        if not self.dry_run:
            self.forward(branch, local, tip)
        else:
            if relation == "behind":
                self.check_forward(branch, local, tip)
            self.would_forward = (local, tip, relation == "behind")

    def partial_refusal(self, branch, local, tip):
        return Stop(f"local {branch} is at {local[:12]} but origin's {branch} is at {tip[:12]}; {self.path} is a partial "
                    f"clone, which the runner does not fast-forward: run git pull --ff-only in {self.path} and start "
                    "the runner again")

    def refuse_unless_behind(self, branch, local, tip, relation, left=""):
        """Refuse a local branch that is ahead of origin's tip or has diverged from it; `left` says where the checkout is."""
        if relation == "ahead":
            raise Stop(f"local {branch} at {local[:12]} has commits that origin's {branch} ({tip[:12]}) does not "
                       f"have; the skills must come from origin's default branch{left}")
        if relation == "diverged":
            raise Stop(f"local {branch} at {local[:12]} and origin's {branch} at {tip[:12]} have diverged (each has "
                       "commits the other does not have); the runner only fast-forwards: put "
                       f"{branch} at origin's tip yourself and start the runner again{left}")

    def partial_clone(self):
        """Whether the checkout is a partial clone: its missing objects would be fetched by git on its own."""
        promisor = git(self.path, "config", "--type=bool", "--get-all", "-z", "remote.origin.promisor", ok=(0, 1))
        configured = git(self.path, "config", "--get-all", "-z", "extensions.partialclone", ok=(0, 1))
        return "true" in promisor.stdout.split("\0") or configured.returncode == 0

    def check_helpers(self, branch, tip):
        """Both helpers are run from this checkout by the skills it hosts: a default branch that predates either would
        leave the agent unable to report or to sign, and the run would wait for its phase timeout. Judged on the tip
        itself, which is what the checkout is (or is about to be) at."""
        for helper in ("pr_loop_result.py", "ready_signal.py"):
            where = f".agents/skills/_shared/scripts/{helper}"
            if git(self.path, "cat-file", "-e", f"{tip}:{where}", ok=(0, 128), env={"GIT_NO_LAZY_FETCH": "1"}).returncode != 0:
                raise Stop(f"origin's default branch {branch} at {tip[:12]} lacks {where}; "
                           "the skills it hosts could not report or sign")
        if self.issue_mode:
            self.check_issue_support(branch, tip)

    def check_issue_support(self, branch, tip):
        """Issue mode only: the tip must say that it can run the Issue phase, in the two files the phase needs (each carries
        `ISSUE_PHASE_MARKER`): the result helper, which the Issue skill publishes through, and the Issue skill's own SKILL.md,
        which is where it learns of `--pr-loop-task`. A default branch that predates either would start an agent that cannot
        report, and the run would wait for `--issue-timeout`. Read on the tip itself, like the two helpers."""
        for where, what in ((".agents/skills/_shared/scripts/pr_loop_result.py", "the issue phase of the result helper"),
                            (".agents/skills/issue-to-pr/SKILL.md", "the Issue skill's support for --pr-loop-task")):
            found = git(self.path, "cat-file", "-p", f"{tip}:{where}", ok=(0, 128), env={"GIT_NO_LAZY_FETCH": "1"})
            if found.returncode != 0 or ISSUE_PHASE_MARKER not in found.stdout:
                raise Stop(f"origin's default branch {branch} at {tip[:12]} lacks {what} ({where} does not say "
                           f"{ISSUE_PHASE_MARKER}); an Issue agent could not report, or the runner could not read it")

    def check_forward(self, branch, base, tip, doing=None):
        """What must hold before the work tree at commit `base` becomes `tip`'s (which is in the checkout): the two helpers
        are on the tip, it does not move a submodule (the runner does not update submodules), and it does not overwrite,
        delete or write into an ignored path (git does that without a word, even into an ignored nested repository).
        `doing` says what is about to happen, in the words of the refusal."""
        doing = doing or f"fast-forwarding {branch} to {tip[:12]}"
        self.check_helpers(branch, tip)
        moved = git(self.path, "diff-tree", "-r", "-z", "--raw", "--no-renames", base, tip,
                    env={"GIT_NO_LAZY_FETCH": "1"}).stdout.split("\0")[:-1]
        for header, name in zip(moved[::2], moved[1::2]):
            if "160000" in (mode.lstrip(":") for mode in header.split(" ")[:2]):
                raise Stop(f"origin's {branch} at {tip[:12]} moves the submodule {printable(name)}; the runner does not "
                           f"update submodules: run git pull --ff-only and git submodule update in {self.path} and start "
                           "the runner again")
        try:
            found = check_ignored_collisions(self.path, tip)
        except GitError as exc:
            raise Stop(str(exc)) from exc
        paths = sorted({path for problem in found for path in problem["paths"]})
        if found:
            count = sum(problem["count"] for problem in found)
            raise Stop(f"{doing} would overwrite, delete or write into ignored paths in "
                       f"{self.path} ({count} paths, e.g. {printable(', '.join(paths[:3]))}); move them out of the way "
                       "and start the runner again; the runner never deletes them")

    def remote_urls(self):
        """Every URL configured for origin: what git may quote back, and so what is taken out of what it says."""
        return self.config_values("remote.origin.url") + self.config_values("remote.origin.pushurl")

    def fetch_tip(self, branch, tip):
        """Fetch exactly `tip` from origin, by its SHA, into the remote-tracking ref (as `git pull` would; never by name, so
        that origin moving on cannot change what lands). Nothing else is written: no tag, no FETCH_HEAD, no pruning."""
        urls = self.remote_urls()
        done = git_change(self.path, "fetch", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance",
                          "--no-prune", "--no-write-fetch-head", "--atomic", "origin",
                          f"+{tip}:refs/remotes/origin/{branch}")
        if done.returncode != 0:
            raise Stop(f"cannot fetch origin's {branch} at {tip[:12]} into {self.path}: git fetch failed "
                       f"({done.returncode}): {redact(done.stderr.strip(), urls)[:300]}; {branch} was not changed")

    def forward(self, branch, local, tip):
        """Fast-forward the branch to exactly `tip`, the commit origin reported a moment ago: fetch that commit (by its
        SHA, into the remote-tracking ref, as `git pull` would; never by name, so that origin moving on cannot change
        what lands), check everything that can be checked before anything is written to the work tree, then
        `git merge --ff-only` that SHA. A failure leaves the branch where it was, and says so, or says what git changed."""
        self.forwarding = (branch, local, tip)  # from here on, an interrupt may have left something half way
        self.fetch_tip(branch, tip)
        relation = self.relation(local, tip)
        if relation is None:
            raise Stop(f"cannot read origin's {branch} at {tip[:12]} in {self.path} after fetching it; {branch} was "
                       "not changed")
        self.refuse_unless_behind(branch, local, tip, relation)
        self.check_forward(branch, local, tip)
        urls = self.remote_urls()
        done = git_change(self.path, "merge", "--ff-only", "--no-squash", "--no-overwrite-ignore", "--no-autostash",
                          "-q", tip)
        said = f"git merge --ff-only {tip[:12]} " + (f"failed ({done.returncode}): {redact(done.stderr.strip(), urls)[:300]}"
                                                     if done.returncode != 0 else "reported success but did not leave "
                                                     f"{branch} at {tip[:12]}, clean, with no git operation in progress")
        if done.returncode == 0 and self.landed(branch, tip):
            self.forwarded = (local, tip)
            self.say_forwarded(branch, local, tip)
            return
        raise Stop(f"{said}; {self.state_after(branch, local)}")

    def other_worktrees(self):
        """`(path, prunable, bare)` of every work tree of the repository but this one, from `git worktree list --porcelain`."""
        here, found, entry = os.path.realpath(self.path), [], None
        for line in git(self.path, "worktree", "list", "--porcelain").stdout.splitlines() + [""]:
            if line.startswith("worktree "):
                entry = [line[len("worktree "):], False, False]
            elif entry and line.startswith("prunable"):
                entry[1] = True
            elif entry and line == "bare":
                entry[2] = True
            elif not line and entry:
                if os.path.realpath(entry[0]) != here:
                    found.append(tuple(entry))
                entry = None
        return found

    def check_worktrees(self, other, branch):
        """The default branch is not checked out in another work tree (also one that is prunable), and no other work tree is
        in the middle of a git operation (a rebase holds its branch without showing it): `git fetch .` refuses the one, and
        the other is not something the runner may move a branch under."""
        try:
            held = check_checked_out_elsewhere(self.path, branch)
        except GitError as exc:
            raise Stop(str(exc)) from exc
        if held:
            raise Stop(f"checkout {self.path} is on {printable(other)}, and {branch}, the default branch of origin, is "
                       f"checked out in another work tree ({printable(held[0]['paths'][0])}); the runner does not switch to "
                       "it: start the runner in that work tree, or check out another branch there, and start the runner "
                       "again")
        for where, prunable, bare in self.other_worktrees():
            if prunable or bare:
                continue
            try:
                busy = check_in_progress(Path(where))
            except GitError as exc:
                raise Stop(str(exc)) from exc
            if busy:
                raise Stop(f"checkout {self.path} is on {printable(other)}, and the work tree {printable(where)} has a git "
                           f"operation in progress ({', '.join(busy[0]['paths'])}); the runner does not move or switch to "
                           f"{branch} while it may hold it: finish or abort it and start the runner again")

    @staticmethod
    def way_back(path, other):
        """The command that puts the checkout back on the branch it was on."""
        return f"git -C {shlex.quote(str(path))} switch {shlex.quote(printable(other))}"

    def switch_to_default(self, branch, tip, ref, sha):
        """The checkout is clean and on another branch `other` (at `sha`): put it on origin's default branch `branch`, at
        `tip`. Everything that can refuse is read before the first write: `branch` exists locally and is not held by another
        work tree, it is at the tip or strictly behind it, the tip has the helpers, moves no submodule and writes into no
        ignored path. Then (a real run) the tip is fetched, `branch` is moved to it by a local, unforced `git fetch .` (git
        itself checks the fast-forward and refuses a branch another work tree holds), and `git switch` makes the one tree
        update. `other` and its commits are never touched, and the checkout is not switched back at the end."""
        other, label = ref.removeprefix("refs/heads/"), printable(ref.removeprefix("refs/heads/"))
        if sha is None:
            raise Stop(f"checkout {self.path} is on {label}, which has no commit; check out {branch}, the default branch "
                       "of origin")
        local = git(self.path, "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}^{{commit}}",
                    ok=(0, 1)).stdout.strip()
        if not local:
            raise Stop(f"checkout {self.path} is on {label}, and it has no local {branch}, the default branch of origin; "
                       "the runner switches only to an existing local branch: create it at origin's tip yourself and "
                       "start the runner again")
        self.check_worktrees(other, branch)
        relation = "equal" if local == tip else self.relation(local, tip)
        self.refuse_unless_behind(branch, local, tip, relation, f"; the checkout was left on {label}")
        if self.partial_clone():
            if relation == "equal":
                raise Stop(f"checkout {self.path} is on {label}; {self.path} is a partial clone, which the runner does not "
                           f"switch: check out {branch}, the default branch of origin, yourself and start the runner again")
            raise self.partial_refusal(branch, local, tip)
        doing = f"switching {self.path} to {branch} at {tip[:12]}"
        if self.dry_run:
            known = relation in ("equal", "behind")
            if known:
                self.check_forward(branch, sha, tip, doing)
            self.would_switch = (other, sha, branch)
            if relation != "equal":
                self.would_forward = (local, tip, known)
            return
        self.switching = (other, branch)  # from here on, an interrupt may have left something half way
        if relation != "equal":
            self.fetch_tip(branch, tip)
            relation = self.relation(local, tip)
            if relation is None:
                raise Stop(f"cannot read origin's {branch} at {tip[:12]} in {self.path} after fetching it; {branch} was "
                           "not changed")
            self.refuse_unless_behind(branch, local, tip, relation, f"; the checkout was left on {label}")
        self.check_forward(branch, sha, tip, doing)
        urls = self.remote_urls()
        if local != tip:
            done = git_change(self.path, "fetch", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance",
                              "--no-prune", "--no-write-fetch-head", "--atomic", ".", f"{tip}:refs/heads/{branch}")
            if done.returncode != 0:
                raise Stop(f"cannot move {branch} to {tip[:12]} in {self.path}: git fetch . failed ({done.returncode}): "
                           f"{redact(done.stderr.strip(), urls)[:300]}; {branch} was not changed; "
                           f"{self.state_on(ref, sha, other)}")
            if git(self.path, "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}^{{commit}}",
                   ok=(0, 1)).stdout.strip() != tip:
                raise Stop(f"git fetch . reported success but {branch} is not at {tip[:12]} in {self.path}; "
                           f"{self.state_on(ref, sha, other)}")
            self.forwarded = (local, tip)
            self.say_forwarded(branch, local, tip)
        done = git_change(self.path, "switch", "--no-guess", "--no-recurse-submodules", "--no-overwrite-ignore", "-q",
                          "--", branch)
        moved = f"; {branch} was fast-forwarded to {tip[:12]}" * (local != tip)
        if done.returncode != 0 or not self.landed_switch(branch, tip, other, sha):
            said = (f"failed ({done.returncode}): {redact(done.stderr.strip(), urls)[:300]}" if done.returncode != 0 else
                    f"reported success but did not leave the checkout on {branch} at {tip[:12]}, clean, with no git "
                    "operation in progress")
            raise Stop(f"git switch to {branch} {said}; {self.state_on(ref, sha, other, moved)}")
        self.switched = (other, sha)
        self.say_switched(self.path, other, sha, branch)

    def landed_switch(self, branch, tip, other, sha):
        """The checkout is on the default branch at the tip, clean, with no git operation in progress, and the branch it
        left is where it was."""
        if not self.landed(branch, tip):
            return False
        return git(self.path, "rev-parse", "--verify", "--quiet", f"refs/heads/{other}^{{commit}}",
                   ok=(0, 1)).stdout.strip() == sha

    def state_on(self, ref, sha, other, moved=""):
        """Where a failed switch left the checkout, from git itself: still on `other` at `sha` and clean (what a refusal
        before the tree update leaves), or somewhere else."""
        now_ref, now_sha = self.current()
        try:
            dirty = bool(check_dirty(self.path))
        except GitError:
            dirty = True
        if (now_ref, now_sha) == (ref, sha) and not dirty:
            return f"the checkout is still on {printable(other)} at {sha[:12]} and clean{moved}"
        now = "a detached HEAD" if now_ref is None else printable(now_ref.removeprefix("refs/heads/"))
        return (f"the checkout is now on {now} at {(now_sha or '')[:12]}{' with uncommitted changes' if dirty else ''}: "
                "inspect it before starting the runner again")

    def landed(self, branch, tip):
        """The checkout is on the branch at the tip, clean, with no git operation in progress."""
        try:
            self.check_operation()
            self.check_clean()
        except Stop:
            return False
        return self.current() == (f"refs/heads/{branch}", tip)

    def state_after(self, branch, local):
        """Where a merge that did not land left the checkout, from git itself."""
        ref, sha = self.current()
        try:
            dirty = bool(check_dirty(self.path))
        except GitError:
            dirty = True
        if ref == f"refs/heads/{branch}" and sha == local and not dirty:
            return f"{branch} is still at {local[:12]} and clean"
        now = "a detached HEAD" if ref is None else ref.removeprefix("refs/heads/")
        return (f"the checkout is now on {now} at {(sha or '')[:12]}{' with uncommitted changes' if dirty else ''}: "
                "inspect it before starting the runner again")

    @staticmethod
    def say_forwarded(branch, local, tip):
        tell(f"Fast-forwarded {branch} from {local[:12]} to {tip[:12]}, origin's tip")

    @classmethod
    def say_switched(cls, path, other, sha, branch):
        tell(f"Switched {path} from {printable(other)} (at {sha[:12]}) to {branch}; to go back: {cls.way_back(path, other)}")

    def ignores(self, probe):
        return git(self.path, "check-ignore", "-q", "--", probe, ok=(0, 1)).returncode == 0

    def ignore_task_files(self):
        """The task and evidence directories must not count as uncommitted work: append them to the git exclude file
        when git does not ignore them yet (\"missing\" is judged by git, so an unanchored line of the operator's own
        counts), then ask git again, since a tracked .gitignore overrides the exclude file. Never removes a line."""
        # `git check-ignore -q` with several paths succeeds when ANY is ignored: ask for each path itself.
        probes = ((".pr-ready/probe", "/.pr-ready/"), (f"{TASK_DIR}/{'0' * 32}/task.json", f"/{TASK_DIR}/"))
        self.exclude = self.git_path("info/exclude")
        self.would_add = [line for probe, line in probes if not self.ignores(probe)]
        if self.dry_run or not self.would_add:
            return
        self.exclude.parent.mkdir(parents=True, exist_ok=True)
        existing = self.exclude.read_bytes() if self.exclude.exists() else b""
        with self.exclude.open("a", encoding="utf-8") as stream:
            stream.write("\n" * bool(existing and not existing.endswith(b"\n")) + "".join(f"{line}\n" for line in self.would_add))
        tell(f"Added {', '.join(self.would_add)} to {self.exclude}")
        if not all(self.ignores(probe) for probe, _ in probes):
            raise Stop(f"{self.path} does not ignore {TASK_DIR}/ and .pr-ready/ even after they were added to "
                       f"{self.exclude}: a tracked .gitignore overrides it, so the task files would count as "
                       "uncommitted work")
        self.would_add = []

    def announce(self):
        branch = self.branch.removeprefix("refs/heads/")
        tell(f"Checkout: {self.path} ({printable(branch)} at {self.head[:12]})")
        if self.dry_run:
            unchecked = ""
            if self.would_forward:
                local, tip, known = self.would_forward
                target = self.would_switch[2] if self.would_switch else branch
                tell(f"would fetch origin's {target} at {tip[:12]} and fast-forward {target} from {local[:12]} to it")
                if not known:
                    helpers = "the two helpers" + (" and the Issue phase's support" if self.issue_mode else "")
                    unchecked = (f"; whether origin's {target} at {tip[:12]} is a fast-forward of {target}, has "
                                 f"{helpers}{', moves no submodule' * bool(self.would_switch)} and leaves ignored files "
                                 f"alone, because {tip[:12]} is not in the checkout and a dry run does not fetch it")
            if self.would_switch:
                other, sha, target = self.would_switch
                tell(f"would switch {self.path} from {printable(other)} (at {sha[:12]}) to {target}")
            if self.would_add:
                tell(f"would add {', '.join(self.would_add)} to {self.exclude}")
            tell(f"would start the agents in tmux session {self.session}")
            tell(f"not checked in a dry run: whether another runner holds {self.lock_path}; whether an agent pane "
                 f"kept from an earlier run is still open in {self.path}{unchecked}")
        else:
            tell(f"Agents run as windows of tmux session {self.session}; watch them read-only with: "
                 f"tmux attach -r -t {self.session}")

    def verify(self):
        """Before every dispatch: back on the branch and commit the run started on (the default branch at the tip after the
        startup fast-forward or switch, when there was one), clean, no git operation in progress. The tip of origin is
        not read again, the checkout is not fast-forwarded again and not switched back: origin moves while a batch runs,
        and a skill that leaves another branch stops the run. (`refresh`, which an Issue run calls between two Issues, is the
        one thing that moves the checkout again, and it begins with this.)"""
        suffix = "; nothing was dispatched"
        self.check_operation(suffix)
        ref, sha = self.current()
        if ref != self.branch or sha != self.head:
            now = "detached" if ref is None else ref.removeprefix("refs/heads/")
            raise Stop(f"checkout {self.path} is no longer on {self.branch.removeprefix('refs/heads/')} at "
                       f"{self.head[:12]} (now {now} at {(sha or '')[:12]}): a skill did not restore it or something "
                       f"else changed it{suffix}")
        self.check_clean(suffix)

    def task(self, repo, number, phase, head):
        return write_task(self.path, lambda nonce: dict(version=1, repo=f"{repo.owner}/{repo.name}", pr=number, phase=phase,
                                                        nonce=nonce, start_head=head))

    def issue_task(self, repo, issue):
        """The task of an Issue run (`pr_loop_result.ISSUE_TASK_KEYS`): the repository, the Issue, and the branch and commit
        the checkout is on, which the Issue's PR must have started from (`Batch.check_issue_pr`). Nothing of the Issue's text
        is in it."""
        return write_task(self.path, lambda nonce: dict(version=1, repo=f"{repo.owner}/{repo.name}", issue=issue,
                                                        phase=ISSUE_PHASE, nonce=nonce,
                                                        base_branch=self.branch.removeprefix("refs/heads/"),
                                                        base_sha=self.head))

    def refresh(self):
        """Issue mode, between two Issues: put the checkout at origin's tip again, with the startup fast-forward's own checks and
        refusals (`check_tip`: fetch of exactly the tip by its SHA, `git merge --ff-only`, nothing but a checkout strictly
        behind the tip is moved, the two helpers and the Issue phase's support on the tip, no submodule, no ignored path), after
        `verify` (back on the branch and commit the run is at, clean, nothing in progress). The merge train moved origin since
        the last Issue, and the next one must start from what it merged: the task records this commit, and the skills the agents
        run come from this tree. A refusal, or a default branch that origin now calls something else, is a Stop."""
        self.verify()
        branch, tip = self.origin_head()
        if f"refs/heads/{branch}" != self.branch:
            raise Stop(f"origin's default branch is now {printable(branch)}, not {self.branch.removeprefix('refs/heads/')}, "
                       f"which this run's checkout {self.path} is on; start the runner again")
        startup, self.forwarded, self.forwarding = self.forwarded, None, None
        try:
            self.check_tip(branch, tip)
        except KeyboardInterrupt as exc:
            if isinstance(exc, ForwardInterrupted) or not self.forwarding:
                raise
            was, local, target = self.forwarding
            raise ForwardInterrupted(f"Interrupted while fast-forwarding {was} in {self.path} (from {local[:12]} to "
                                     f"{target[:12]}); check it with git status before the next run. The task files under "
                                     f"{self.path / TASK_DIR} and any agent window still open in tmux session {self.session} "
                                     "were kept.") from None
        else:
            if self.forwarded:
                self.refreshed.append(self.forwarded)
            self.head = tip
        finally:
            self.forwarded = startup

    def contains(self, sha, of=None):
        """Whether the commit `sha` is in the history of the commit `of` (default: the one the checkout is at, `self.head`).
        False also when the checkout does not have `sha` (yet): it is never fetched."""
        done = git(self.path, "merge-base", "--is-ancestor", sha, of or self.head, ok=(0, 1, 128),
                   env={"GIT_NO_LAZY_FETCH": "1"})
        return done.returncode == 0

    def local_branch(self, name):
        """The commit the local branch `name` is at in this checkout, or None when there is no such branch (or `name` is not a
        valid branch name: it comes from GitHub, and is judged by git before it is used)."""
        if git(self.path, "check-ref-format", f"refs/heads/{name}", ok=(0, 1)).returncode != 0:
            return None
        return git(self.path, "rev-parse", "--verify", "--quiet", f"refs/heads/{name}", ok=(0, 1)).stdout.strip() or None

    def finish(self):
        """The run is over: say what it left where. It deletes nothing; the lock goes with the process."""
        branch = self.branch.removeprefix("refs/heads/")
        changed = f"Nothing in {self.path} was deleted or reset."
        if self.switched:
            other, sha = self.switched
            moved = f" and fast-forwarded {branch} from {self.forwarded[0][:12]} to {self.forwarded[1][:12]}" \
                if self.forwarded else ""
            changed = (f"The runner switched {self.path} from {printable(other)} (at {sha[:12]}) to {branch}{moved} at the "
                       f"start; to go back: {self.way_back(self.path, other)}; nothing else in it was deleted or reset.")
        elif self.forwarded:
            changed = (f"The runner changed {self.path} only by fast-forwarding {branch} from "
                       f"{self.forwarded[0][:12]} to {self.forwarded[1][:12]} at the start; nothing else in it was deleted "
                       "or reset.")
        between = (f" Between Issues it fast-forwarded {branch} {len(self.refreshed)} time(s), from "
                   f"{self.refreshed[0][0][:12]} to {self.refreshed[-1][1][:12]}.") if self.refreshed else ""
        tell(f"Kept: the task files under {self.path / TASK_DIR} and any agent window still open in tmux session "
             f"{self.session}; close the agents still running in {self.path} before the next run. {changed}{between}")


PROMPT = re.compile(r"^(?:[›❯](?:\s.*)?|>)$")
CHOICE = re.compile(r"^[›❯>]\s*\d+[.)]\s")
BUSY = re.compile(r"(?:esc|ctrl\+c) to interrupt(?:\))?$", re.IGNORECASE)
# `--clean` is stricter than BUSY, which wants the words at the end of a line: they are busy wherever they stand.
INTERRUPT = re.compile(r"to interrupt", re.IGNORECASE)
SHELLS = {"bash", "sh", "zsh", "fish", "dash", "ksh", "nu"}
SCREEN_LINES = 16


def screen_state(screen, *, strict=False):
    """What the last SCREEN_LINES non-blank lines of an agent's screen say: `working` (they end in `esc to interrupt`; with
    `strict`, they say `to interrupt` anywhere), `asking` (a numbered choice), `prompt` (the input prompt is among the
    last six) or `unknown`. The one place that reads a screen: `wait_for_prompt` waits for `prompt`, `--clean` also
    reads the other three."""
    recent = [line.strip() for line in screen.splitlines() if line.strip()][-SCREEN_LINES:]
    if any(BUSY.search(line) or (strict and INTERRUPT.search(line)) for line in recent):
        return "working"
    if any(CHOICE.match(line) for line in recent):
        return "asking"
    return "prompt" if any(PROMPT.fullmatch(line) for line in recent[-6:]) else "unknown"


def probe_pane(pane, server):
    """`(state, fields)` of the pane `pane` of the tmux server `server` (PID and start time): the one place that reads a
    pane in ONE `display-message` that also prints the identity of the tmux server answering. A pane ID is only unique
    within one tmux server, and a server exits with its last session: a later server can give the same ID to another
    pane (the replacement of an agent, or yours). `state` is `ours` (`fields` are the pane's dead and in-mode flags, its
    foreground command and its process: empty for a dead pane in tmux 3.8, the PID of the pane, never of the server),
    `other server` (the server answering is not `server`), `gone` (that server has no such pane) or `no server`. Output
    that cannot be read, or any other failure of tmux, is a Stop. The commands that follow act on the pane by its ID:
    the milliseconds between this read and them are not covered."""
    done = run(["tmux", "display-message", "-p", "-t", pane, READ_FORMAT])
    if done.returncode != 0:
        if no_tmux_server(done.stderr):
            return "no server", None
        raise Stop(f"tmux display-message failed ({done.returncode}): {done.stderr.strip()[:500]}")
    parts = done.stdout.strip().split("|")
    if len(parts) != 6 or not (re.fullmatch(r"[0-9]*", parts[3]) and parts[4].isdigit() and parts[5].isdigit()):
        raise Stop(f"tmux could not read pane {pane}")
    if tuple(parts[4:]) != tuple(server):
        return "other server", None
    if parts[:4] == ["", "", "", ""]:
        return "gone", None  # tmux answers a pane it does not have with empty fields and exit status 0
    if parts[0] not in ("0", "1") or parts[1] not in ("0", "1"):
        raise Stop(f"tmux could not read pane {pane}")
    return "ours", (parts[0] == "1", parts[1] == "1", parts[2].lstrip("-"), parts[3])


class Judged(NamedTuple):
    """What a caller decided to act on a pane on (`gate_pane`'s `expect`): `fields`, the dead flag, copy mode, foreground command
    and process of `probe_pane`, and `screen`, the exact text of `capture_pane` the decision rested on, or None when it did not rest
    on the screen (a dead pane; a busy pane closed because of `--include-busy`)."""
    fields: tuple
    screen: str | None = None


def gate_pane(pane, server, expect=None):
    """The read that gates an act on `pane` (`close_pane`'s `kill-pane`, `Agent.submit`'s `load-buffer`): `ours` when the pane is
    still a pane of `server` and, with `expect` (a `Judged`), is what it says, else why not: `gone`, `no server`, `other server`
    (`probe_pane`'s answers) or `changed`. THE one place `expect` is compared: a caller that compared in a read of its own would
    leave a gap between that read and this one, and one that compared only `fields` would act on a pane whose screen shows that
    it started working (the PID, the foreground command and the copy mode of an agent do not change when it does). With
    `expect.screen` the pane is captured first, in the form `read_states` read it with, and then probed; the screen must be the
    same text, byte for byte (not merely a screen that still looks like a prompt: `❯ typed text` is not what was judged). Without
    `expect` nothing is captured: the tmux call is `display-message` alone. Only tmux commands follow this gate (the caller's
    `kill-pane`, or `load-buffer` and `paste-buffer`): the milliseconds from the capture to them are not covered."""
    seen = capture_pane(pane) if expect is not None and expect.screen is not None else None
    state, fields = probe_pane(pane, server)
    if state != "ours":
        return state
    if expect is not None and (fields != expect.fields or (expect.screen is not None and seen != expect.screen)):
        return "changed"
    return "ours"


def close_pane(pane, server, expect=None):
    """Close `pane`, and only the pane (`kill-pane` on its ID; never its window or its session, so that a pane you split off
    in the window survives), and only after `gate_pane` found it is still a pane of `server`. With `expect` (a `Judged`: the
    `fields`, and for an idle pane the screen, a caller decided to close it on), the read that gates the `kill-pane` must show
    exactly those: this is the only read right before the kill, so it is the one that has to agree with the decision, and a
    caller that compared in a read of its own would leave a gap between the two reads. A pane that was judged idle on its screen
    and shows another one now (it started working) is not closed: busy panes are closed only with `--include-busy`. Returns
    `ours` when it was closed, which is what a pane that vanished meanwhile counts as, else why it was not: `gone` (already
    closed), `no server` (the server is gone, which closes everything), `other server` (a server that did not make this pane:
    the ID may belong to another pane) or `changed` (it is not what `expect` says any more), and `kill-pane` is not sent. Any
    other failure is a Stop. Without `expect` (the agent of a run is closed whatever its state) any pane of `server` is
    closed and its screen is not read. The gate and the `kill-pane` are tmux commands (the runner never sends `if-shell`, which
    could make them one): the milliseconds from the capture to the kill are not covered."""
    state = gate_pane(pane, server, expect)
    if state != "ours":
        return state
    done = run(["tmux", "kill-pane", "-t", pane])
    if done.returncode != 0 and (done.returncode, done.stderr.strip()) != (1, f"can't find pane: {pane}") and \
       not (done.returncode == 1 and no_tmux_server(done.stderr)):
        raise Stop(f"tmux kill-pane failed ({done.returncode}): {done.stderr.strip()[:500]}")
    return state


class Agent:
    def __init__(self, executable, checkout, number, phase, *, adopt=None):
        """The agent of PR `number` in `phase`: a new window of the runner's session, in the checkout, started with `exec` and the
        absolute path of `executable`. With `adopt`, the listing row (`Pane`) of an agent pane an earlier run left that
        `--reuse-idle-agents` proved the runner's and idle (`Batch.adopt`), nothing is started: the agent takes that pane and the
        tmux server that listed it, and `status`, `wait_for_prompt`, `submit` and `close` act on it as on a pane it started."""
        self.session, self.window = checkout.session, f"{number}-{phase}"
        if adopt is not None:
            self.pane, self.server = adopt.pane, adopt.server
            tell(f"PR #{number} {phase} agent: {self.pane} in window {self.window} of tmux session {self.session} "
                 "(adopted from an earlier run)")
            command("tmux", "set-option", "-w", "-t", self.pane, "remain-on-exit", "on")
            return
        path = agent_path(executable)
        if not path:
            raise Stop(f"agent executable not found: {executable}")
        made = re.fullmatch(r"(%\d+)\|(\d+)\|(\d+)", self.start(checkout.path, "exec " + shlex.quote(path)))
        if not made:
            raise Stop("tmux did not return a pane ID")
        # The pane, and the tmux server that made it: a pane ID means this pane only on that server.
        self.pane, self.server = made[1], (made[2], made[3])
        tell(f"{'Issue' if phase == ISSUE_PHASE else 'PR'} #{number} {phase} agent: {self.pane} in window {self.window} of "
             f"tmux session {self.session}")
        command("tmux", "set-option", "-w", "-t", self.pane, "remain-on-exit", "on")

    def start(self, directory, shell_command):
        """The pane of the new agent: the first one creates the runner's session, every later one adds a window to it.
        Somebody else may create the session between the two calls, or kill it (the operator may; tmux then makes it
        again): each answer is compared exactly, a `duplicate session` turns into a new window, a missing session into
        a new session, and anything else is a Stop. Every target is exact (`=S:`): an inexact `S:` falls back to a
        session whose name merely starts with S."""
        where, environment = ["-c", str(directory), "-P", "-F", PANE_FORMAT], None
        for _ in range(CREATE_ROUNDS):
            done = run(["tmux", "new-session", "-d", "-s", self.session, "-n", self.window, *where, "--", shell_command])
            if done.returncode == 0:
                return done.stdout.strip()
            if (done.returncode, done.stderr.strip()) != (1, f"duplicate session: {self.session}"):
                raise Stop(f"tmux new-session failed ({done.returncode}): {done.stderr.strip()[:500]}")
            environment = self.environment() if environment is None else environment
            done = run(["tmux", "new-window", "-d", "-t", f"={self.session}:", "-n", self.window, *where,
                        *environment, "--", shell_command])
            if done.returncode == 0:
                return done.stdout.strip()
            if (done.returncode, done.stderr.strip()) != (1, f"can't find session: {self.session}"):
                raise Stop(f"tmux new-window failed ({done.returncode}): {done.stderr.strip()[:500]}")
        raise Stop(f"tmux session {self.session} kept appearing and disappearing while an agent was started; "
                   "nothing was dispatched")

    @staticmethod
    def environment():
        """What a new window of an existing session must be given: a window takes the SESSION's value of each name in
        tmux's `update-environment` list (an earlier run's, or the last client's: the operator signs commits through
        SSH_AUTH_SOCK), a new session takes the runner's. `-e NAME=VALUE` for each variable the runner has itself that
        the list names, so that every agent sees the runner's environment; a name the runner does not have is not passed.
        An entry of the list is a glob pattern, as tmux matches it (`FOO_*` copies `FOO_X`; a plain name matches itself)."""
        entries = command("tmux", "show-options", "-gv", "update-environment").splitlines()
        names = {}
        for entry in entries:
            names.update((name, None) for name in sorted(os.environ) if fnmatch.fnmatchcase(name, entry))
        return [arg for name in names for arg in ("-e", f"{name}={os.environ[name]}")]

    def probe(self):
        """`(state, fields)` of this agent's pane, as `probe_pane` reads it against the tmux server that made it."""
        return probe_pane(self.pane, self.server)

    def lost(self):
        """The Stop for a pane that is not the pane this agent was started in: it is gone, or the tmux server it was started on is,
        or the pane was replaced. Nothing is ever done to the pane that now has the ID."""
        return Stop(f"agent pane {self.pane} (window {self.window} of tmux session {self.session}) is not the pane "
                    "this agent was started in: the tmux server it was started on or the pane itself is gone or was "
                    "replaced; nothing was done to it")

    def fields(self):
        """The `fields` of `probe_pane` for this agent's pane: `(dead, in_mode, foreground command, the pane's process)`. A pane
        that is gone, or a tmux server that is not the one the agent was started on, is the Stop of `lost`."""
        state, fields = self.probe()
        if state != "ours":
            raise self.lost()
        return fields

    def status(self):
        """`(dead, in_mode, foreground command)` of the pane (not its process: `fields` has that too), or the Stop of `fields`."""
        return self.fields()[:3]

    def wait_for_prompt(self, timeout, *, allow_exit=False):
        end = time.monotonic() + timeout
        seen = None  # what the screen said the last time it was read
        while time.monotonic() < end:
            dead, in_mode, process = self.status()
            if dead:
                if allow_exit:
                    return False
                raise Stop(f"agent exited during startup in {self.pane}")
            if process and process not in SHELLS and not in_mode:
                seen = screen_state(command("tmux", "capture-pane", "-p", "-J", "-t", self.pane))
                if seen == "prompt":
                    return True
            time.sleep(0.25)
        # A numbered choice is a dialog of the agent's own (trust this folder, update now, approve a command): the runner
        # never answers one, and saying which it was saves the operator a look at a pane that "did not return".
        asking = "; its screen shows a numbered choice, which the runner does not answer" if seen == "asking" else ""
        raise Stop(f"agent did not return to its input prompt in {self.pane}; inspect window {self.window} of tmux "
                   f"session {self.session}{asking}")

    def glance(self, foreground):
        """`(state, screen)` of a live agent's pane for `Batch.watch`, `foreground` being the command `status` just read in it:
        `prompt` when `look` (the strict read `--clean` and reuse share: `to interrupt` anywhere is working) finds nothing
        busy on the screen, else its reason (`asking`, `working`, `unknown: ...`), and the text that was read; `(None, None)`
        when the pane or its tmux server is gone. Read-only: one `capture-pane`, nothing is sent to the pane."""
        screen = capture_pane(self.pane)
        if screen is None:
            return None, None
        busy = look(Foreground(False, foreground), screen)
        return ("prompt" if busy is None else busy.reason), screen

    def submit(self, text, expect=None):
        """Paste `text` into the pane and press Enter. The pane is read first (`gate_pane`): still this pane on the same tmux
        server, before anything is loaded or pasted. With `expect` (a `Judged`: what the first paste into an adopted pane rests on,
        `Batch.prove_idle`), that read must show exactly those `fields` and the screen that decision was made on: it is the only
        read right before the `load-buffer`, so it is the one that has to agree with the decision (as `close_pane`'s does for the
        kill), and a pane that changed since (put in copy mode, started again, given another foreground command, or started
        working: its screen is another one) gets nothing. Without `expect` nothing is captured. From the capture to the paste there
        are tmux commands only (the runner never sends `if-shell`): the milliseconds between them are not covered."""
        state = gate_pane(self.pane, self.server, expect)
        if state == "changed":
            raise Stop(f"agent pane {self.pane} (window {self.window} of tmux session {self.session}) is not what it was when "
                       "it was judged idle: it changed right before the task was to be pasted; nothing was sent to it")
        if state != "ours":
            raise self.lost()
        buffer = "pilot-pr-" + uuid.uuid4().hex
        command("tmux", "load-buffer", "-b", buffer, "-", data=text)
        try:
            command("tmux", "paste-buffer", "-p", "-d", "-b", buffer, "-t", self.pane)
        except Stop:
            try:
                command("tmux", "delete-buffer", "-b", buffer)
            except Stop:
                pass
            raise
        time.sleep(0.25)
        dead, in_mode, foreground = self.status()
        if dead or in_mode or not foreground or foreground in SHELLS:
            raise Stop(f"pane {self.pane} changed while pasting; inspect before resuming")
        command("tmux", "send-keys", "-t", self.pane, "Enter")

    def close(self):
        """Close the agent's pane, and only its pane, and only when it is still this agent's pane on the tmux server that made
        it (`close_pane`). A pane that is already gone, a tmux server that is gone (you killed the session, and no other
        session kept the server alive) and a server that is not the one that made the pane are all closed, which is what this
        asks for, and `kill-pane` is not sent. Any other failure is a Stop."""
        close_pane(self.pane, self.server)


def check_result(path, task, head):
    result = path.with_name("result.json")
    if not result.exists():
        return
    with result.open("rb") as stream:
        data = stream.read(4097)
    if len(data) > 4096:
        raise Stop("skill result exceeded the size limit")
    report = json.loads(data)
    if not isinstance(report, dict) or any(report.get(key) != value for key, value in task.items()):
        raise Stop("skill result does not belong to this dispatch")
    judged, outcome, reason = report.get("head_sha"), report.get("outcome"), report.get("reason")
    evidence = report.get("draft_evidence")
    if not isinstance(judged, str) or not SHA.fullmatch(judged) or \
       not isinstance(outcome, str) or outcome not in OUTCOMES[task["phase"]] or \
       not isinstance(reason, str) or (reason and not reason.isprintable()) or \
       (evidence is not None and (outcome != "WAITING" or not valid_evidence_path(evidence))):
        raise Stop("invalid skill result")
    if judged.lower() == head and outcome not in ("READY", "DRAFT", "ENQUEUED", "MERGED"):
        kind = report.get("wait_kind")
        detail = f" ({kind})" if kind in ("person", "transient") else ""
        message = f"PR #{task['pr']} {outcome}{detail} at {head[:12]}: {reason}"
        if evidence is not None:
            raise DraftPending(message, evidence, head)
        if outcome == "DRAFT-BLOCKED":
            raise Blocked(message, head, reason)
        raise Stop(message)


def check_issue_result(path, task):
    """The result an Issue agent published beside its task: None while there is none, the report (a dict) when it is a valid
    one for this task, else a Stop. What a valid result is lives in `pr_loop_result.issue_result_problem`, the function the
    skill's helper checks it with before it publishes, so the two cannot disagree. A result of another dispatch (another
    repository, Issue or nonce, or a PR phase's: its keys are another set) is refused as it is by `check_result`."""
    result = path.with_name("result.json")
    if not result.exists():
        return None
    with result.open("rb") as stream:
        data = stream.read(READ_LIMIT)
    if len(data) > READ_LIMIT - 1:
        raise Stop("skill result exceeded the size limit")
    try:
        report = json.loads(data)
    except ValueError:
        raise Stop("skill result is not valid JSON") from None
    if not isinstance(report, dict) or any(report.get(key) != value for key, value in task.items()):
        raise Stop("skill result does not belong to this dispatch")
    problem = issue_result_problem(report)
    if problem:
        raise Stop(f"invalid skill result: {printable(problem)[:200]}")
    return report


# ---- `--clean`: what a stopped or interrupted run left -----------------------------------------------------------------

# How long the screen of a pane must stay as it is before the pane counts as idle (seconds), and how much of it a listing
# shows. Module constants, not flags.
SETTLE = 1.0
SHOWN_LINES, SHOWN_WIDTH = 3, 120
TASK_FILES = ("task.json", "result.json")
READ_LIMIT = 4097  # a task or a result is at most 4096 bytes (pr_loop_result.py); one more byte tells that it is longer


class State(NamedTuple):
    """What a pane of the runner's is: `dead`, `idle` or `busy`, the reason, and the last read of its screen."""
    kind: str
    reason: str
    screen: str


class TaskDir(NamedTuple):
    """One directory of the task directory that holds an entry named like a nonce: what it says, how old it is, what the
    skill answered, why it must not be removed (None when it may be) and the names of what it holds."""
    nonce: str
    subject: str
    age: float
    result: str
    problem: str
    names: tuple


def header_line(top, session, socket):
    """The first line of the listing, with the tmux socket the panes were listed on (None when no server runs)."""
    return f"Residue of earlier runs in {top} (tmux session {session}" + (f" on {printable(socket)}" if socket else "") + "):"


def pane_line(pane, state, verdict, why, ends=""):
    """The line of a pane of the runner's: `verdict` is `would close`, `closed` or `left open`, `why` the reason, `ends` what
    closing it ends beyond the pane."""
    what = "dead" if state.kind == "dead" else f"alive, {state.kind} ({state.reason})"
    return (f"pane {pane.pane} window {printable(pane.window)}: {what}, {printable(pane.command) or '-'}; {verdict}: {why}"
            + (f"; closing it ends {ends}" if ends else ""))


def foreign_line(pane):
    """The line of a pane that is not provably the runner's and blocks the next run: it is left alone."""
    return (f"not the runner's: pane {pane.pane} (session {printable(pane.session)}, window {printable(pane.window)}) in "
            f"{printable(pane.path)}: left alone; the next run refuses because of it")


def task_line(task, verdict, why):
    """The line of a task directory: `verdict` is `would remove`, `removed` or `kept`."""
    return f"task {task.nonce}: {task.subject}, {age_text(task.age)} old, result {task.result}; {verdict}: {why}"


def summary_line(acting, closed, removed, refused):
    """The last line: what was (or would be) closed and removed, and whether the next run would start (`refused` says what
    would still stop it)."""
    done = f"closed {closed} panes and removed {removed} task directories" if acting else \
        f"would close {closed} panes and remove {removed} task directories"
    return f"{done}; " + (f"the next run would still be refused ({', '.join(refused)})" if refused else
                          "the next run would start")


def age_text(seconds):
    """`45s`, `12m`, `3h 20m` or `2d 4h`: how long ago something was."""
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h {seconds % 3600 // 60}m"
    return f"{seconds // 86400}d {seconds % 86400 // 3600}h"


def excerpt(screen):
    """The last SHOWN_LINES non-blank lines of a screen, printable, each cut to SHOWN_WIDTH characters and shown after `  | `.
    They are whatever the agent displayed: they are not checked for anything but control characters."""
    lines = [line.strip() for line in screen.splitlines() if line.strip()][-SHOWN_LINES:]
    return [f"  | {printable(line)[:SHOWN_WIDTH]}" for line in lines]


def capture_pane(pane):
    """The screen of `pane` as text, or None when the pane (or the tmux server) is gone. Any other failure is a Stop."""
    done = run(["tmux", "capture-pane", "-p", "-J", "-t", pane])
    if done.returncode != 0:
        if no_tmux_server(done.stderr) or done.stderr.strip() == f"can't find pane: {pane}":
            return None
        raise Stop(f"tmux capture-pane failed ({done.returncode}): {done.stderr.strip()[:500]}")
    return done.stdout


def tmux_client():
    """`(pane, server PID or None)` of the pane this command runs in, from $TMUX_PANE and $TMUX (`socket,PID,index`), or None
    when it does not run in tmux."""
    pane, raw = os.environ.get("TMUX_PANE"), os.environ.get("TMUX")
    if not pane:
        return None
    parts = raw.rsplit(",", 2) if raw else []
    return pane, (parts[1] if len(parts) == 3 and re.fullmatch(r"[0-9]+", parts[1]) else None)


def ancestors():
    """The PIDs of this process and of every process above it, from /proc; None when /proc cannot be read (then nothing can be
    said about which process runs below which)."""
    found, pid = set(), os.getpid()
    while pid > 0 and pid not in found:
        found.add(pid)
        try:
            with open(f"/proc/{pid}/stat", "rb") as stream:
                pid = int(stream.read().rsplit(b")", 1)[1].split()[1])  # the field after the state: the parent
        except (OSError, IndexError, ValueError):
            return None
    return found


class Ancestry:
    """The PIDs of this process and of every process above it, read from /proc on first use and then kept (`ancestors`)."""

    def __init__(self):
        self.read, self.pids = False, None

    def get(self):
        if not self.read:
            self.read, self.pids = True, ancestors()
        return self.pids


def holds_the_command(pane, ancestry):
    """Why this command must not close, or paste into, `pane`, or None: it runs in it (its $TMUX_PANE, on the same tmux server),
    one of its processes is above this one, or that cannot be told (an alive pane whose process is unknown, /proc unreadable).
    `ancestry` is an `Ancestry`. `--clean` and `--reuse-idle-agents` both ask this."""
    mine = tmux_client()
    if mine and mine[0] == pane.pane and mine[1] in (None, pane.server[0]):
        return "the command runs in this pane"
    if pane.dead:
        return None
    if not pane.pid:
        return "its process is unknown, so it cannot be told whether the command runs in it"
    above = ancestry.get()
    if above is None:
        return "/proc cannot be read, so it cannot be told whether the command runs in it"
    return "the command runs below this pane's process" if int(pane.pid) in above else None


def look(pane, screen):
    """The State of an alive pane from ONE read of its screen (None: it could not be read): busy with the reason, or None
    when it may be idle, which takes a second read."""
    text = screen or ""
    if pane.in_mode:
        return State("busy", "copy-mode", text)
    if not pane.command or pane.command.lstrip("-") in SHELLS:
        return State("busy", "unknown: no agent in the foreground", text)
    if screen is None:
        return State("busy", "unknown: its screen could not be read", text)
    seen = screen_state(screen, strict=True)
    if seen == "unknown":
        return State("busy", "unknown: no input prompt on the screen", text)
    return None if seen == "prompt" else State("busy", seen, text)


def read_states(ours):
    """`{pane ID: State}` of the panes of the runner's. A dead pane is dead. An alive one is read; one that is at its
    prompt is read again SETTLE seconds after the last first read, and is idle only when the second read is the first:
    an agent that is working changes its screen (a spinner, an elapsed time). The ONE definition of idle, strict: `--clean` and
    `--reuse-idle-agents` both read it (the runner's own wait for a prompt, `wait_for_prompt`, is lenient and is not it)."""
    states, first = {}, {}
    for pane in ours:
        if pane.dead:
            states[pane.pane] = State("dead", "", capture_pane(pane.pane) or "")  # what it showed last, for the listing
            continue
        first[pane.pane] = capture_pane(pane.pane)
        states[pane.pane] = look(pane, first[pane.pane])
    maybe = [pane for pane in ours if states[pane.pane] is None]
    if maybe:
        time.sleep(max(0.0, SETTLE))
    for pane in maybe:
        again = capture_pane(pane.pane)
        states[pane.pane] = State("idle", "at its prompt", again) if again == first[pane.pane] else \
            State("busy", "the screen is still changing", again or "")
    return states


def listed_identity(pane):
    """What makes a pane the pane that was listed, besides its server and ID: its session, window (ID and name), start
    directory and start command. `--clean` and `--reuse-idle-agents` both compare it, in `still_listed`."""
    return pane.session, pane.window_id, pane.window, pane.start_path, pane.start_command


def still_listed(now, listed, top, session):
    """Whether `now`, the row of the pane `listed` read again, is still that pane and still provably the runner's: the same
    identity, and `runners_own` of the checkout `top` and its `session`."""
    return listed_identity(now) == listed_identity(listed) and runners_own(now, top, session)


def decided(pane):
    """The `fields` `probe_pane` returns for `pane`, from a row of the listing: the first part of what a caller that decided on that
    row passes as `expect` (`Judged(fields, screen)`: `close_pane`, `Agent.submit`), so that the read that comes with the act must
    show the same. The screen the decision rested on, when it did, is the caller's to add."""
    return pane.dead, pane.in_mode, pane.command.lstrip("-"), pane.pid


def reread(listed, session):
    """`(panes, now, gone)`: the listing of the tmux server as it is NOW, and the row of the pane `listed` in it (one row for each
    pane, that of `session` first: `distinct`). `gone` is None when there is such a row, else why there is not: `no server` (none
    runs), `other server` (the one that answers is not the one that listed the pane, and the ID may be another pane's there) or
    `gone` (no such pane)."""
    panes, said = list_panes()
    if said:
        return panes, None, "no server"
    if panes and panes[0].server != listed.server:
        return panes, None, "other server"
    now = next((pane for pane in distinct(panes, session) if pane.pane == listed.pane), None)
    return panes, now, None if now else "gone"


def lock_state(path):
    """None when nobody holds the checkout's lock `path`, else what the probe found. The probe is a shared, non-blocking
    `flock` on a read-only descriptor that does not create the file: a missing file is a lock nobody holds."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"cannot be probed ({exc.strerror or exc})"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return "cannot be probed (not a regular file)"
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError as exc:
        return "held by a running runner" if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN) else \
            f"cannot be probed ({exc.strerror or exc})"
    finally:
        os.close(fd)
    return None


def worktree_notes(top):
    """What in the checkout the next run refuses, as lines (read-only: nothing of the checkout is changed): uncommitted work
    or a git operation in progress. A state that cannot be read is said too."""
    try:
        busy, dirty = check_in_progress(top), check_dirty(top)
    except GitError as exc:
        return [f"the state of the checkout cannot be read ({printable(str(exc))}): left alone"]
    notes = []
    if busy:
        notes.append(f"a git operation is in progress in the checkout ({', '.join(busy[0]['paths'])}): left alone; the next "
                     "run refuses until you finish or abort it")
    if dirty:
        names = [re.sub(r"^[ MADRCUT?!]{2} ", "", entry) for entry in dirty[0]["paths"][:3]]
        notes.append(f"the checkout has uncommitted changes or untracked files ({dirty[0]['count']} paths, e.g. "
                     f"{printable(', '.join(names))}): left alone; the next run refuses until you commit or remove them")
    return notes


def read_small(dir_fd, name):
    """`(bytes, mtime)` of the regular file `name` of the directory `dir_fd`, at most READ_LIMIT bytes, never through a
    symlink. A file that is not there is a FileNotFoundError, anything else that is wrong an OSError."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        return os.read(fd, READ_LIMIT), info.st_mtime
    finally:
        os.close(fd)


def task_subject(task):
    """What a task names, as the listing of `--clean` says it: `PR #N <phase>` for a task of a PR phase, `Issue #N issue` for
    one of the Issue phase; None for anything else (a task of no phase this runner writes)."""
    phase = task.get("phase")
    if phase == ISSUE_PHASE and type(task.get("issue")) is int:
        return f"Issue #{task['issue']} {phase}"
    if isinstance(phase, str) and phase in OUTCOMES and type(task.get("pr")) is int:
        return f"PR #{task['pr']} {phase}"
    return None


def read_task_directory(fd, nonce):
    """The TaskDir of the directory `nonce`, opened as `fd` (read through descriptors: nothing here follows a symlink). `problem`
    is why it must not be removed, the first of: it is not the user's, `task.json` is missing, unreadable or another task's,
    it holds anything but `task.json` and `result.json`, one of those two is not a regular file."""
    info, problems = os.fstat(fd), []
    names = tuple(sorted(os.listdir(fd)))
    if info.st_uid != os.getuid():
        problems.append("it is not owned by this user")
    task, stamp, subject = None, info.st_mtime, ""
    try:
        data, stamp = read_small(fd, "task.json")
        task = json.loads(data) if len(data) < READ_LIMIT else None
        named = task_subject(task) if isinstance(task, dict) and task.get("nonce") == nonce else None
        if named is None:
            subject = "task.json is not this directory's task"
            problems.append("its task.json is not this directory's task")
        else:
            subject = named
    except FileNotFoundError:
        subject = "no task.json"
        problems.append("it has no task.json")
    except (OSError, ValueError) as exc:
        subject = "task.json unreadable"
        problems.append(f"its task.json cannot be read ({getattr(exc, 'strerror', None) or exc})")
    result = "none"
    try:
        data, _ = read_small(fd, "result.json")
        report = json.loads(data) if len(data) < READ_LIMIT else None
        outcome = report.get("outcome") if isinstance(report, dict) else None
        phase = task.get("phase") if isinstance(task, dict) else None
        result = outcome if isinstance(phase, str) and outcome in PHASE_OUTCOMES.get(phase, ()) else "unreadable"
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        result = "unreadable"
    others = [name for name in names if name not in TASK_FILES]
    if others:
        problems.append(f"it holds other files ({printable(', '.join(others[:3]))})")
    problems += [f"{name} is not a regular file" for name in names
                 if name in TASK_FILES and not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)]
    return TaskDir(nonce, subject, time.time() - stamp, result, problems[0] if problems else None, names)


def remove_task_directory(base_fd, nonce):
    """Remove the directory `nonce` of the task directory `base_fd` and what it holds, which is only `task.json` and
    `result.json`: each is unlinked through the descriptor of the directory and the empty directory is removed, never a
    tree. It is read again first. This is the ONE place that deletes anything (tests/test_pr_loop.py::ImportsTests). Returns
    None when it was removed, else why it was not."""
    try:
        fd = os.open(nonce, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=base_fd)
    except OSError as exc:
        return f"it cannot be opened as a directory ({exc.strerror or exc})"
    try:
        found = read_task_directory(fd, nonce)
        if found.problem:
            return found.problem
        for name in reversed(TASK_FILES):  # the result first: an interrupted removal leaves a directory that is still a task
            if name in found.names:
                os.unlink(name, dir_fd=fd)
    except OSError as exc:
        return f"it could not be removed ({exc.strerror or exc})"
    finally:
        os.close(fd)
    try:
        os.rmdir(nonce, dir_fd=base_fd)
    except OSError as exc:
        return f"its files were removed but the directory could not be ({exc.strerror or exc})"
    return None


class Clean:
    """`--clean`: what earlier runs left in the checkout, listed, and with `--yes` closed and removed as far as it is provably
    the runner's own. The checkout is resolved and its lock found (`git rev-parse --git-path`) and that is all this reads of
    git, apart from the state it reports; it never builds a `Checkout`, which would refuse on the very panes this is for and
    could fast-forward or switch the checkout. Without `yes` it changes nothing (tmux is asked `list-panes` and
    `capture-pane` only, GitHub not at all) and every line says what the same command with `--yes` would do; with it the
    checkout's lock is held for the whole run, so that no runner starts or runs meanwhile."""

    def __init__(self, repo, args):
        self.args, self.acting = args, bool(args.yes)
        self.top = resolve_checkout(repo, args.checkout)
        self.session = session_name(self.top)
        self.lock_path = git_path(self.top, LOCK_NAME)
        self.held, self.worktree = None, []  # what `notes` found: the lock's state, and what is in the checkout's way
        self.ancestry = Ancestry()  # what `holds_the_command` reads of /proc, once

    def run(self):
        """The whole command: the lock first when acting, then the report."""
        if not self.acting:
            return self.report()
        fd = lock_checkout(self.top, self.lock_path)
        try:
            return self.report()
        finally:
            os.close(fd)

    def report(self):
        """Read the tmux server and the task directory, say what is there, do what `--yes` asks, and say what is left."""
        panes, said = list_panes()
        tell(header_line(self.top, self.session, panes[0].socket if panes else None))
        if said:
            tell(printable(said))
        for note in self.notes():
            tell(note)
        ours = [pane for pane in distinct(panes, self.session) if runners_own(pane, self.top, self.session)]
        states = read_states(ours)
        closed = self.close_panes(ours, states, panes)
        listed = {pane.pane for pane in ours}
        for pane in blocking_panes(self.top, panes):
            if pane.pane not in listed:
                tell(foreign_line(pane))
        keeping, blocking = self.left(ours, closed, panes)
        removed = self.task_directories(keeping)
        tell(summary_line(self.acting, len(closed), removed, self.refused(blocking)))
        return 0

    def notes(self):
        """The lines about the checkout's lock (a preview only: an acting run holds it) and about its state."""
        self.held = None if self.acting else lock_state(self.lock_path)
        self.worktree = worktree_notes(self.top)
        return ([f"lock {self.lock_path}: {self.held}; --clean --yes would be refused"] if self.held else []) + self.worktree

    # ---- the panes -----------------------------------------------------------------------------------------------
    def plan(self, pane, state):
        """`(close, why)`: whether the pane is to be closed, and the reason either way."""
        refusal = holds_the_command(pane, self.ancestry)
        if refusal:
            return False, refusal
        if state.kind == "dead":
            return True, "it is dead"
        if state.kind == "idle":
            return True, "it is idle"
        if self.args.include_busy:
            return True, "it is busy, and --include-busy was given"
        return False, "it is busy; busy panes are closed only with --include-busy"

    def ends(self, pane, panes):
        """What closing `pane` ends beyond the pane, in words: its window when it is the window's last pane, then its session
        when it is the session's last, and the sessions grouped with it, which go with it. Empty when it ends only the pane."""
        if [other for other in distinct(panes, self.session) if other.window_id == pane.window_id and other.pane != pane.pane]:
            return ""
        what = f"window {printable(pane.window)}"
        if [other for other in panes if other.session == pane.session and other.pane != pane.pane]:
            return what
        grouped = sorted({other.session for other in panes if other.pane == pane.pane} - {pane.session})
        sessions = f"session {printable(pane.session)}" + \
            (f" and the sessions grouped with it ({', '.join(map(printable, grouped))})" if grouped else "")
        return f"{what} and {sessions}; an attached client is detached"

    def close_panes(self, ours, states, panes):
        """Say what is to be done with each pane of the runner's and, when acting, do it, one pane at a time. The IDs of the
        panes that are (would be) closed."""
        closed = []
        for pane in ours:
            state = states[pane.pane]
            closing, why = self.plan(pane, state)
            ends = ""
            if not closing:
                verdict = "left open"
            elif self.acting:
                verdict, why, ends, state = self.close(pane, state)
            else:
                verdict, ends = "would close", self.ends(pane, panes)
            if verdict in ("closed", "would close"):
                closed.append(pane.pane)
            tell(pane_line(pane, state, verdict, why, ends))
            for line in excerpt(state.screen):
                tell(line)
        return closed

    def close(self, listed, state):
        """Close the pane `listed`, after checking it again right before: the same tmux server, still a pane of the runner's
        with what it was listed with (not renamed, not started again: its process is the same, and a dead pane has not come
        alive), not the pane the command runs in, and read again: it must still be dead, or idle, or busy with
        `--include-busy`. That second reading is what the decision rests on, and `close_pane` is told it (`expect`, a `Judged`):
        the read that comes with `kill-pane` must show the same dead flag, copy mode, foreground command and process, and, for a
        pane judged idle (not when `--include-busy` was given: that closes a busy pane too, so no screen is part of the decision),
        the same screen, byte for byte, or the pane is `left open` (a pane started again, put in copy mode or given another
        foreground command since is not the pane that was judged, and one that started working shows another screen: busy panes
        are closed only with `--include-busy`). `(verdict, why, what closing it ended, the State)`: `closed` or `left open`."""
        panes, now, gone = reread(listed, self.session)
        if gone == "no server":
            return "closed", "it was already gone: no tmux server runs any more", "", state
        if gone == "other server":
            return "left open", "another tmux server answers now, and the pane ID may belong to another pane", "", state
        if gone:
            return "closed", "it was already gone", "", state
        if not still_listed(now, listed, self.top, self.session):
            return "left open", "it is not the pane that was listed any more", "", state
        if listed.dead and not now.dead:
            return "left open", "it was dead when it was listed and runs again", "", state
        if not listed.dead and not now.dead and now.pid != listed.pid:
            return "left open", "it was started again since it was listed", "", state
        if now.dead:
            state = State("dead", "", state.screen)
        else:
            screen = capture_pane(now.pane)
            gone = probe_pane(now.pane, listed.server)[0] if screen is None else "ours"
            if gone != "ours":
                return self.outcome(gone, "", "", state)  # it went while it was being read
            # Idle again only if it was idle when listed and has not changed since: a pane that was not at rest then is not
            # shown to be at rest by a second read that may follow the first at once (and is not reported as idle).
            state = look(now, screen) or (State("idle", "at its prompt", screen)
                                          if state.kind == "idle" and screen == state.screen else
                                          State("busy", "the screen is still changing", screen or ""))
        closing, why = self.plan(now, state)
        if not closing:
            return "left open", why, "", state
        # What the pane was judged on: an idle one on its screen, which the read that comes with `kill-pane` must show again (a pane
        # that started working meanwhile is busy, and busy panes are closed only with `--include-busy`, which judges on no screen).
        judged = Judged(decided(now), state.screen if state.kind == "idle" and not self.args.include_busy else None)
        return self.outcome(close_pane(now.pane, listed.server, judged), why, self.ends(now, panes), state)

    @staticmethod
    def outcome(done, why, ends, state):
        """`(verdict, why, ends, state)` for what `close_pane` answered: `ours` is closed, a pane or a server that is gone counts as
        closed, a server that is another one and a pane that changed after it was judged leave it open (`state` stays what was
        decided on; `left` reads the server again, so that the pane still blocks the next run)."""
        if done == "other server":
            return "left open", "another tmux server answers now, and the pane ID may belong to another pane", "", state
        if done == "changed":
            return "left open", "it changed right before it was to be closed", "", state
        return "closed", why if done == "ours" else "it was already gone", ends, state

    def left(self, ours, closed, panes):
        """`(keeping, blocking)`: the IDs of the panes that are still there once the panes to be closed are, in the order of their
        IDs. `keeping` are those that must keep a task directory in place, an agent that may still write there: live panes of the
        runner's, and panes in its way. `blocking` are the panes in the way of the next run. (When acting the server is read again:
        this is what is there now.)"""
        if self.acting:
            panes = list_panes()[0]
            ours = [pane for pane in distinct(panes, self.session) if runners_own(pane, self.top, self.session)]
            closed = []
        blocking = {pane.pane for pane in blocking_panes(self.top, panes) if pane.pane not in closed}
        alive = {pane.pane for pane in ours if not pane.dead and pane.pane not in closed}
        order = lambda found: sorted(found, key=lambda name: int(name[1:]))
        return order(alive | blocking), order(blocking)

    def refused(self, blocking):
        """What would still make the next run refuse: panes, uncommitted work, a git operation in progress."""
        return [*blocking, *("a git operation in progress" if note.startswith("a git operation") else
                         "uncommitted work" if note.startswith("the checkout has") else "the state of the checkout"
                         for note in self.worktree)]

    # ---- the task directories ------------------------------------------------------------------------------------
    def keep_reason(self, task, left):
        """Why the task directory must stay, or None when it may be removed (it is only removed with `--remove-task-dirs`)."""
        if task.problem:
            return task.problem
        if not self.args.remove_task_dirs:
            return "task directories are removed only with --remove-task-dirs"
        if self.held:
            return f"the checkout's lock is not free: {self.held}"
        if left:
            return f"a pane of the runner is left ({', '.join(left)}) and its agent may still write there"
        return None

    def task_directories(self, left):
        """List the task directories, oldest first, and when acting with `--remove-task-dirs` remove the ones that may be. How
        many are (would be) removed."""
        where = self.top / TASK_DIR
        try:
            base = os.open(where, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return 0
        except OSError as exc:
            tell(f"task directory {where}: {exc.strerror or exc}: left alone; nothing in it is listed or removed")
            return 0
        removed = 0
        try:
            found = []
            for nonce in sorted(name for name in os.listdir(base) if NONCE.fullmatch(name)):
                try:
                    fd = os.open(nonce, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=base)
                except OSError as exc:
                    found.append(TaskDir(nonce, "not a directory", 0.0, "none", f"it is not a real directory "
                                         f"({exc.strerror or exc})", ()))
                    continue
                try:
                    found.append(read_task_directory(fd, nonce))
                finally:
                    os.close(fd)
            for task in sorted(found, key=lambda entry: (-entry.age, entry.nonce)):
                why = self.keep_reason(task, left)
                if why is None and self.acting:
                    why = remove_task_directory(base, task.nonce)
                verdict = "kept" if why else "removed" if self.acting else "would remove"
                removed += verdict != "kept"
                tell(task_line(task, verdict, why or "no pane of the runner is left and it holds only its task and result"))
        finally:
            os.close(base)
        return removed


def conflicting(view):
    """GitHub says the PR cannot be merged into its base as it stands."""
    return view.get("mergeable") == "CONFLICTING" or view.get("mergeStateStatus") == "DIRTY"


def read_evidence(path):
    """The evidence file an agent named, as the JSON object it holds, read once through one descriptor: a regular file that
    is not a symlink, owned by the user the runner runs as, at most EVIDENCE_LIMIT bytes. A Stop says what is wrong. The
    guarded actor judges its content again; this only decides whether the runner may hand it over."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise Stop(f"cannot open {printable(path)}: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > EVIDENCE_LIMIT:
            raise Stop(f"{printable(path)} is not a regular file of yours of at most {EVIDENCE_LIMIT} bytes")
        data = os.read(fd, EVIDENCE_LIMIT + 1)
    finally:
        os.close(fd)
    try:
        evidence = json.loads(data)
    except ValueError:
        raise Stop(f"{printable(path)} is not JSON") from None
    if not isinstance(evidence, dict):
        raise Stop(f"{printable(path)} is not a JSON object")
    return evidence


def run_actor(repo, number, evidence, directory):
    """One `apply_decision.py --execute --draft-only` of the Ready skill on `evidence` (a dict), with the checkout `directory`
    as its worktree, and the report it prints. The evidence goes in on the actor's standard input (`--evidence /dev/stdin`,
    which the actor reads once): no file is made and none is left, and what the actor judges is exactly what the runner read.
    The actor judges the live gate again and, because of `--draft-only`, writes to the PR only when that gate decides DRAFT: a
    gate that decides anything else (a MERGE included: no queue label) writes nothing and is reported as a dry run is
    (`DRY_RUN_MERGE`, or `WAITING`). It reads the PR back before it reports a Draft. A run that prints no report is an ERROR
    report."""
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    env.update(PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
    done = run([sys.executable, "-s", "-B", str(ACTOR), "--repo", repo.raw, "--pr", str(number), "--evidence", "/dev/stdin",
                "--worktree", str(directory), "--execute", "--draft-only"], cwd=directory, env=env, data=json.dumps(evidence),
               timeout=ACTOR_TIMEOUT)
    try:
        report = json.loads(done.stdout)
    except ValueError:
        report = None
    if not isinstance(report, dict) or not isinstance(report.get("outcome"), str):
        return {"outcome": "ERROR", "error": f"the actor exited {done.returncode} without a report: "
                                             f"{done.stderr.strip()[:300]}"}
    return report


def actor_said(report):
    """What the actor's report says, in one line: its outcome and its error, or the first reason of its gate."""
    gate = report.get("gate") if isinstance(report.get("gate"), dict) else {}
    reasons = gate.get("reasons") if isinstance(gate.get("reasons"), list) else []
    text = report.get("error") or (reasons[0] if reasons else "")
    return f"{report['outcome']}: {printable(str(text))[:300]}"


class IssueOutcome(NamedTuple):
    """What one Issue came to: its line in the summary, the HEAD of the PR that was merged (the HEAD of the view in which GitHub
    said MERGED; None only when the Issue handed over no PR, never for a merged PR whose HEAD is unknown), and the umbrella
    the skill handled with its sub-issues (None and an empty list outside umbrella mode)."""
    line: str
    merged_head: object
    umbrella: object
    members: list


# What the summary of an Issue run says of an Issue (`Batch.say_summary`), one function for each way it can end, so that the
# lines are written once and `.agents/skills/_shared/pr-loop.md` can be held to them.
NOT_STARTED = "not started"


def merged_line(pr):
    return f"PR #{pr} merged"


def skipped_line(outcome, reason, pr=None):
    return f"skipped {outcome}: {printable(reason)}" + (f"; PR #{pr} is not driven" if pr else "")


def covered_line(umbrella):
    return f"covered by umbrella #{umbrella}"


def stopped_line(reason):
    return f"stopped: {reason}"


# ---- `--reuse-idle-agents`: the agents an earlier run left ---------------------------------------------------------------

class Reuse(NamedTuple):
    """What `--reuse-idle-agents` adopts a pane against: the numbers of the PRs of the batch, and the absolute path of the agent
    each phase starts (`agent_path`: None when that executable is not found)."""
    prs: tuple
    paths: dict


def unfit(row, panes, top, session, reuse):
    """Why the live pane `row` (a row of `panes`, a listing of the server) cannot be reused by this run, or None when it can: it
    is provably the runner's (`runners_own`, the proof `--clean` closes on); it was started with exactly `exec <the absolute path
    of the agent this run starts for its phase>` (`runners_own` accepts any absolute path, this is stricter, never weaker); its
    PR is in the batch; and it is the only live pane with that window name that passes all of this. Idleness is not judged here
    (`read_states`), and neither is whether the command runs in the pane (`holds_the_command`)."""
    if not runners_own(row, top, session):
        return "it is not provably the runner's"
    number, phase = agent_role(row.window)
    if phase == ISSUE_PHASE:
        return f"it is the Issue agent of Issue #{number}, and --reuse-idle-agents reuses only draft and ready agents"
    wanted = reuse.paths.get(phase)
    if wanted is None:
        return f"the {phase} agent of this run cannot be found, so it cannot be told whether the pane runs it"
    started = started_with(row.start_command)
    if started != wanted:
        return f"it was started with {printable(started)}, not with {printable(wanted)}, the {phase} agent of this run"
    if number not in reuse.prs:
        return f"PR #{number} is not in this batch"
    same = [other for other in distinct(panes, session)
            if not other.dead and other.window == row.window and runners_own(other, top, session)
            and started_with(other.start_command) == wanted]
    if len(same) > 1:
        return f"{len(same)} live panes ({', '.join(other.pane for other in same)}) are named {printable(row.window)} and started " \
               "with that agent, and it cannot be told which one is the agent"
    return None


def reserve_panes(top, session, reuse):
    """What `Checkout` does with `--reuse-idle-agents`, in the place and at the time `check_panes` runs and instead of it: one
    look at the server, then every pane that makes the run refuse (`blocking_panes`, so that every user agrees on what is in the
    way) must be one this run can reuse (`unfit`, not the pane the command runs in, and idle by the strict read, `read_states`,
    for all of them together). `{window: row}` of the panes the dispatch may adopt, which may be none; a pane that cannot be
    reused refuses the run with the text `check_panes` gives and why, before anything is written. Nothing is sent to a pane."""
    panes, _ = list_panes()
    blocking = blocking_panes(top, panes)
    if not blocking:
        return {}
    rows = {pane.pane: pane for pane in distinct(panes, session)}
    ancestry, candidates = Ancestry(), []
    for found in blocking:
        row = rows[found.pane]
        why = unfit(row, panes, top, session, reuse) or holds_the_command(row, ancestry)
        if why:
            raise Stop(pane_refusal(row, top, why))
        candidates.append(row)
    states = read_states(candidates)
    for row in candidates:
        if states[row.pane].kind != "idle":
            raise Stop(pane_refusal(row, top, f"it is {states[row.pane].kind} ({states[row.pane].reason})"))
    return {row.window: row for row in candidates}


def relist(row, top, session, reuse):
    """The pane `row`, which `reserve_panes` reserved, as the server lists it NOW, for the dispatch that is about to use it. None
    when it is gone (no server runs, another one answers, no such pane: a pane ID means a pane only on the server that listed
    it) or dead. The fresh row when it is still that pane (the same identity and process, `still_listed`) and still fit
    (`unfit`). A Stop when it is alive but is not: a pane that changed is not the pane that was judged, and nothing is sent to it."""
    panes, now, gone = reread(row, session)
    if gone or now.dead:
        return None
    where = f"agent pane {row.pane} (window {printable(row.window)} of tmux session {printable(session)})"
    if not still_listed(now, row, top, session) or now.pid != row.pid:
        raise Stop(f"{where} is not the pane that was reserved for this run any more: its window, start directory, start "
                   "command or process changed; nothing was sent to it")
    why = unfit(now, panes, top, session, reuse)
    if why:
        raise Stop(f"{where} cannot be reused any more: {why}; nothing was sent to it")
    return now


class Batch:
    def __init__(self, repo, args):
        self.repo, self.args = repo, args
        self.checkout = None
        self.login = None
        # Agents the runner is done with (merged PRs, agents that exited and were replaced), still open: they are
        # closed once the next agent exists, or when the run ends, so the session lives from the first dispatch to the
        # end of the batch instead of being torn down and made again between two PRs.
        self.finished = []
        # With `--reuse-idle-agents`: what a pane is adopted against, and the agents adopted that have not been given a task yet,
        # each with the row it was reserved as (`adopt`, `prove_idle`).
        self.reuse, self.unproven = None, {}
        # Issue mode: the line of the summary for each Issue, in the order they were given (`run_issues`).
        self.status = {}

    @property
    def issues(self):
        """The Issues of an Issue run, as given (`--issue`); empty in a run given PR numbers."""
        return list(getattr(self.args, "issue", None) or [])

    def checkout_options(self):
        """What a `Checkout` is told beyond the usual: that the run is given Issues, and so needs more of the default branch."""
        return {"issue_mode": True} if self.issues else {}

    def account(self):
        """The login `gh` runs as: asked once per Batch, a login does not change while the runner works."""
        if self.login is None:
            self.login = viewer_login(self.repo)
        return self.login

    def run(self):
        if self.args.dry_run:
            return self.dry_run()
        if self.args.reuse_idle_agents and self.issues:
            raise Stop("--reuse-idle-agents does not go with --issue: an Issue run starts its own agents")
        if self.args.reuse_idle_agents:
            self.reuse = Reuse(tuple(self.args.pr), {phase: agent_path(getattr(self.args, phase + "_agent"))
                                                      for phase in ("draft", "ready")})
        # The checkout is inspected before the first PR is read and before an agent is started: a refusal costs nothing.
        self.checkout = Checkout(self.repo, self.args.checkout, reuse=self.reuse, **self.checkout_options())
        self.checkout.announce()
        interrupted = False
        try:
            if self.issues:
                self.run_issues()
            else:
                for number in self.args.pr:
                    self.drive(number)
        except KeyboardInterrupt:
            interrupted = True  # main says what was kept
            raise
        finally:
            self.release_finished()
            if not interrupted:
                self.checkout.finish()
            self.say_summary()

    def close_finished(self):
        """Close the agents the runner is done with, each one once, in the order they finished. A failure is a Stop;
        the agents after it stay in `finished` for `release_finished`."""
        while self.finished:
            self.finished.pop(0).close()

    def release_finished(self):
        """The end of the run, however it ends: close what is left of `finished`, best effort. A pane that cannot be
        closed is said and never raised: this runs in a `finally`, and must not hide the Stop or the interrupt."""
        while self.finished:
            agent = self.finished.pop(0)
            try:
                agent.close()
            except (Stop, OSError, subprocess.SubprocessError) as exc:
                tell(f"could not close the agent pane {agent.pane}: {exc}")

    def adopt(self, number, phase):
        """The agent of PR `number` in `phase` that the startup reserved for this run (`reserve_panes`), as an adopted `Agent`, or
        None when there is none, or it is gone or dead by now (a new agent is started, as without the option; a dead pane stays
        where it is, and so does a reserved pane this is never asked for: the run closes only what it started or adopted and
        used). The pane is listed again first (`relist`): it must still be that pane on that server and still fit, or the run
        stops with nothing sent to it. Its screen is not read here: `prove_idle` does that right before the first task."""
        row = self.checkout.reserved.pop(f"{number}-{phase}", None)
        if row is None or relist(row, self.checkout.path, self.checkout.session, self.reuse) is None:
            return None
        agent = Agent(getattr(self.args, phase + "_agent"), self.checkout, number, phase, adopt=row)
        self.unproven[agent] = row
        return agent

    def prove_idle(self, agent):
        """What the first task pasted into the adopted `agent` rests on, a `Judged`: the `fields` of the pane listed again (`relist`) and
        the screen the strict read of `--clean` (`read_states`: not the lenient one `wait_for_prompt` waits with) found it idle on,
        the second of its two captures. Run after the confirming read of GitHub and before the task directory is written, so that a
        refusal here leaves nothing behind. `Agent.submit` is given it as `expect`: the read that comes with the paste, which is after
        the task directory is written, has to show the same fields and the same screen (a refusal there leaves that task directory:
        nobody has seen its nonce; `--clean --remove-task-dirs` removes it)."""
        row = self.unproven.pop(agent)
        now = relist(row, self.checkout.path, self.checkout.session, self.reuse)
        where = f"agent pane {agent.pane} (window {agent.window} of tmux session {agent.session})"
        if now is None:
            raise Stop(f"{where} is gone or dead; nothing was sent to it")
        state = read_states([now])[now.pane]
        if state.kind != "idle":
            raise Stop(f"{where} is not idle: it is {state.kind} ({state.reason}); nothing was sent to it")
        return Judged(decided(now), state.screen)

    def dry_run(self):
        """The PR phases, then the same inspection of the checkout the real run starts with, read-only: no lock, no
        tmux, nothing written. A refusal is reported after the phases, so that one run shows both."""
        refusal, checkout = None, None
        try:
            checkout = Checkout(self.repo, self.args.checkout, dry_run=True, **self.checkout_options())
        except Stop as exc:
            refusal = exc
        if self.issues:
            self.dry_issues()
        for number in self.args.pr:
            self.drive(number)
        if refusal is not None:
            raise refusal
        checkout.announce()

    def drive(self, number):
        try:
            return self.run_pr(number)
        except (Stop, GitHubError, OSError, ValueError, subprocess.SubprocessError) as exc:
            raise Stop(f"PR #{number}: {exc}") from exc

    def draft_conflict(self, number):
        """A Ready PR that GitHub reports as conflicting with its base needs no review to be sent back: the Ready skill's gate
        decides DRAFT before it looks at any evidence (`review_gate.train_alignment`), so dispatching the agent only costs a
        round, and, where the approval of the agent's sandbox refuses the actor, ends in a stop. The runner runs the guarded
        actor itself. True when the PR is a Draft now; False (the PR changed, a fresh read says otherwise, the actor does not
        decide DRAFT) and the Ready agent is dispatched as it always was."""
        view, phase, _ = self.read(number)
        if phase != "ready" or not conflicting(view):
            return False
        head = head_of(view)
        tell(f"PR #{number}: Ready, and GitHub reports a merge conflict with {printable(str(view.get('baseRefName', 'its base')))}; "
             "the runner converts it to Draft with the guarded actor, for pr-ready to integrate the base")
        report = run_actor(self.repo, number, {
            "observed_head": head, "observed_base": view.get("baseRefOid"),
            "summary": "Operational base-alignment gate only: GitHub reports a merge conflict; scripts/pr_loop.py found no "
                       "review to save and ran none."}, self.checkout.path)
        if report["outcome"] == "DRAFT-BLOCKED":
            tell(f"PR #{number}: converted to Draft by the guarded actor")
            return True
        tell(f"PR #{number}: the guarded actor did not convert it to Draft ({actor_said(report)}); dispatching the Ready agent")
        return False

    def draft_pending(self, number, pending):
        """The Ready agent confirmed a Draft and could not run the guarded actor (`DraftPending`). The runner runs it on a
        copy of the evidence the agent named: the actor judges the live gate again, so a PR that is no longer the one the agent
        judged is left as it is. Returns when the PR is a Draft or has moved on; a Stop, in the words of the agent's result and
        of the actor's report, when the actor does not convert it. The caller has dropped the dispatch by then, so a PR that
        has moved on is read like one the run has not seen: a Draft gets the Draft agent, a Ready PR at a new HEAD with a valid
        signal gets a Ready agent for that HEAD (counted by `--max-actions`), one without a valid signal is a Stop, and the
        merge train and a merge are what they always were."""
        view, phase, _ = self.read(number)
        if phase != "ready" or head_of(view) != pending.head:
            tell(f"PR #{number}: the PR is {phase} or has a new HEAD since the agent judged it; the runner does not run the actor")
            return
        self.checkout.verify()
        try:
            evidence = read_evidence(pending.evidence)
        except Stop as exc:
            raise Stop(f"{pending}; the runner cannot use the evidence the agent named: {exc}") from None
        tell(f"PR #{number}: running the guarded actor on the evidence the agent named, for the Draft it confirmed")
        report = run_actor(self.repo, number, evidence, self.checkout.path)
        if report["outcome"] != "DRAFT-BLOCKED":
            raise Stop(f"{pending}; the runner ran the guarded actor on the agent's evidence and it reported {actor_said(report)}")
        tell(f"PR #{number}: converted to Draft by the guarded actor")

    def github(self, number, what, read, deadline=None):
        """The answer of `read()`, one GitHub read, or the GitHubError it ends on with why the retrying ended (`.gave_up`).
        THE one retry rule of the runner (`read` and `checks_running` both go through here), by the kind of the failure
        (`read_failure`): a refusal (HTTP 401, 403, 404) is not retried; a transient failure (GitHub not reached, a 5xx, a
        `gh` that timed out) is retried until `deadline` (the phase's, so that an outage does not end a run whose agents are
        still working; `--phase-timeout` from the first failure when the caller has none), waiting `--poll-interval` at
        first and twice as long each time, up to RETRY_CAP seconds (or `--poll-interval`, when that is longer); anything else
        is retried READ_ATTEMPTS times in a row, `--poll-interval` apart, as it always was. Only the read is repeated:
        nothing is sent to an agent and nothing is written meanwhile, and the caller acts on the fresh answer alone."""
        others, wait, cap = 0, self.args.poll_interval, max(RETRY_CAP, self.args.poll_interval)
        while True:
            try:
                return read()
            except GitHubError as exc:
                kind = read_failure(exc)
                if kind == "refused":
                    exc.gave_up = "GitHub refused it, which a retry does not change"
                    raise
                if kind == "transient":
                    if deadline is None:
                        deadline = time.monotonic() + self.args.phase_timeout
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        exc.gave_up = "GitHub could not be reached until the phase's time ran out"
                        raise
                    pause = min(wait, remaining)
                    tell(f"PR #{number}: {what} failed, GitHub was not reached; reading again in {pause:g} seconds: {exc}")
                    time.sleep(pause)
                    wait = min(wait * 2, cap)
                    continue
                others += 1
                if others == READ_ATTEMPTS:
                    exc.gave_up = f"{READ_ATTEMPTS} consecutive times"
                    raise
                tell(f"PR #{number}: {what} failed ({others}/{READ_ATTEMPTS}): {exc}")
                time.sleep(self.args.poll_interval)

    def checks_running(self, number, deadline=None):
        """True when a check of the PR's HEAD is queued or running (`gh pr checks` bucket `pending`), False when none is, None
        when GitHub cannot be read (the reads are retried like `read`: `github`)."""
        try:
            return self.github(number, "GitHub read of the checks",
                               lambda: any(check.get("bucket") == "pending" for check in pr_checks(self.repo, number)), deadline)
        except GitHubError as exc:
            tell(f"PR #{number}: cannot read the PR's checks ({exc})")
            return None

    def blocked_wait(self, number, blocked, dispatch, deadline=None):
        """The Draft agent reported `DRAFT-BLOCKED` at the PR's current HEAD (`Blocked`), and the PR may still recover without
        it: the agent can be re-running a check that timed out (an infrastructure failure, not the PR's), with a gate waiting
        to mark the PR Ready once it passes, and a result is written once and cannot say so. A PR whose HEAD has a check
        running, or that was seen running one less than `--blocked-quiet` seconds ago, is waited for, up to the phase timeout
        like any Draft; the caller then reads the next state of the PR as always, and a PR that turns Ready with a valid signal
        is dispatched. When nothing runs for `--blocked-quiet` seconds, or GitHub cannot be read, this raises `blocked` itself:
        the run stops on the agent's report, as it did before. The state it keeps (when the checks were first seen idle, and the
        last thing said) lives on the `dispatch`: every Draft dispatch starts its own quiet window and tells its own news."""
        running = self.checks_running(number, deadline)
        if running is None:
            raise blocked
        now = time.monotonic()
        if running:
            dispatch.idle_since = None
        elif dispatch.idle_since is None:
            dispatch.idle_since = now
        if dispatch.said != running:
            dispatch.said = running
            tell(f"PR #{number}: the Draft agent reported DRAFT-BLOCKED ({blocked.reason}); "
                 + ("a check of this HEAD is still running, so the runner waits for the PR to become Ready with a valid signal"
                    if running else f"no check of this HEAD is running, so the runner waits up to {self.args.blocked_quiet:g} "
                                    "seconds for something to change")
                 + " (--no-blocked-wait stops at once)")
        if dispatch.idle_since is not None and now - dispatch.idle_since >= self.args.blocked_quiet:
            tell(f"PR #{number}: nothing changed in {self.args.blocked_quiet:g} seconds; stopping on the Draft agent's report")
            raise blocked

    def read(self, number, deadline=None):
        """One observation of the PR, `(view, phase, detail)`. A failed GitHub read is retried by its kind (`github`: until
        `deadline` when GitHub was not reached); a Stop (a PR that cannot be driven) is a verdict, never retried."""
        try:
            return self.github(number, "GitHub read", lambda: observe(self.repo, number, self.account), deadline)
        except GitHubError as exc:
            if exc.gave_up.endswith("consecutive times"):
                raise Stop(f"GitHub read failed {exc.gave_up}; no command sent: {exc}") from exc
            raise Stop(f"GitHub read failed ({exc.gave_up}); no command sent: {exc}") from exc

    def watch(self, subject, agent, foreground, watch, waiting):
        """Say, once each, what the screen of a working `agent` shows that an operator would want to know and the runner
        cannot act on: a numbered choice (the agent asks something: an approval, a trust or an update dialog), and an agent
        that has sat at its input prompt with the same screen for IDLE_NOTICE seconds while the runner still waits for it
        (`waiting` says for what). The second is what a task that never reached the agent looks like (the paste went into a
        dialog), and also what an agent that waits for its own background work looks like, which the screen cannot tell
        apart: so the runner says it and keeps waiting, to the timeout the caller has. It types nothing into the pane, and
        a pane that is gone, dead or in copy mode is the caller's to judge. An agent that works again is watched afresh."""
        state, screen = agent.glance(foreground)
        where = f"{agent.pane} (window {agent.window} of tmux session {agent.session})"
        if state == "asking":
            if not watch.asking:
                watch.asking = True
                tell(f"{subject}: the agent in {where} shows a numbered choice and may be waiting for an answer; the runner "
                     "does not answer it")
            watch.screen = watch.since = None
            return
        watch.asking = False
        if state != "prompt":
            watch.screen, watch.since, watch.idle = None, None, False
            return
        now = time.monotonic()
        if screen != watch.screen:
            watch.screen, watch.since, watch.idle = screen, now, False
        elif not watch.idle and now - watch.since >= IDLE_NOTICE:
            watch.idle = True
            tell(f"{subject}: the agent in {where} has been at its input prompt, its screen unchanged, for {IDLE_NOTICE} "
                 f"seconds while the runner waits for {waiting}; look at it if it lost its task or waits for you (the runner "
                 "keeps waiting)")

    def run_pr(self, number):
        """Drive one PR to merge. Returns the view GitHub answered in the observation that said MERGED (None for `--dry-run`,
        which drives nothing), so that a caller that needs the merged HEAD takes it from that answer and never reads the PR
        again afterwards."""
        agents = {}
        active = None  # the `Dispatch` under way, or None: everything that belongs to one dispatch lives on it
        current = None  # the phase the run is occupied with: the one `active` is working on, or the merge train
        candidate, seen = None, 0
        actions = 0  # run-wide on purpose, like `agents`: `--max-actions` counts per PR, and an idle agent is reused
        deadline = time.monotonic() + self.args.phase_timeout
        while True:
            stuck = None  # the DRAFT-BLOCKED report this poll is waiting past, if it is
            view, phase, detail = self.read(number, deadline)
            if active is None and current != "queued":
                # With no dispatch running no phase is occupied (the merge train is the one phase that has no agent). A PR
                # the runner took back from an agent (`draft_pending`, `draft_conflict`) is then read like a new one: its
                # next phase is believed over STABLE_POLLS reads and dispatched, not mistaken for the one that was left.
                current = None
            if self.args.dry_run:
                note = " (conflicts with its base: a run converts it to Draft first)" \
                    if phase == "ready" and self.args.auto_draft and conflicting(view) else ""
                tell(f"PR #{number}: {phase}" + (f" ({detail})" if phase == "unverified" else "") + note)
                return
            # What a timeout says about a PR that was Ready without a signal when it ran out (the signal's author may be
            # another account than this runner's: the reason is in `detail`).
            unsigned = f" (Ready without a valid {ready_signal.LABEL} signal: {detail})" if phase == "unverified" else ""
            if phase == "unverified" and current == "draft":
                # The Draft agent is still working: the gate marks the PR Ready BEFORE it verifies and signs it, and a
                # blocker it reports afterwards leaves the PR Ready without a signal. Keep reading the Draft phase,
                # so that the result it publishes (DRAFT-BLOCKED) is the one the run stops on.
                phase = "draft"
            if phase == current:
                candidate, seen = None, 0
                if active is not None and phase != "queued":
                    try:
                        check_result(active.task_path, active.task, head_of(view))
                    except Blocked as blocked:
                        if not self.args.blocked_wait:
                            raise
                        stuck = blocked
                        self.blocked_wait(number, blocked, active, deadline)
                    except DraftPending as pending:
                        if not self.args.auto_draft:
                            raise
                        role, agent = active.role, active.agent
                        tell(f"PR #{number}: the {role} agent confirmed a Draft it could not execute; waiting for it in "
                             f"{agent.pane} to return to its prompt, then the runner runs the guarded actor")
                        if not agent.wait_for_prompt(self.args.phase_timeout, allow_exit=True):
                            self.finished.append(agents.pop(role))
                        active = None
                        self.draft_pending(number, pending)
                        deadline = time.monotonic() + self.args.phase_timeout
                        continue
                    dead, in_mode, foreground = active.agent.status()
                    active.exited = active.exited + 1 if dead or foreground in SHELLS else 0
                    if active.exited >= 2:
                        if stuck is not None:
                            raise stuck  # nobody is left to mark the PR Ready: stop on what the agent reported
                        raise Stop(f"{phase} agent exited before GitHub confirmed a state change{unsigned}")
                    if not active.exited and not in_mode:
                        self.watch(f"PR #{number}", active.agent, foreground, active.watch, f"GitHub to show the PR past {phase}")
            else:
                seen = seen + 1 if phase == candidate else 1
                candidate = phase
            if phase != current and seen >= STABLE_POLLS:
                candidate, seen = None, 0
                if current == "queued" and phase in ("ready", "unverified"):
                    raise Stop("left the merge train while still Ready; inspect the PR conversation")
                if phase != "queued" and active is not None:
                    role, agent = active.role, active.agent
                    tell(f"PR #{number}: waiting for the {role} agent in {agent.pane} to return to its prompt")
                    if not agent.wait_for_prompt(self.args.phase_timeout, allow_exit=True):
                        self.finished.append(agents.pop(role))
                    # The agent publishes its result before it returns to its prompt, and GitHub may already show
                    # the next phase (a gate can mark the PR Ready and then report a blocker): read the result
                    # against a fresh HEAD before another role starts or the PR is reported done.
                    try:
                        check_result(active.task_path, active.task, head_of(self.read(number)[0]))
                    except Blocked as blocked:
                        # The PR recovered after the agent's report: GitHub shows it Ready with a valid signal at this HEAD
                        # (`observe` read it), in the merge train or merged, and the guarded gate, not the agent's report,
                        # is what says so.
                        if not (self.args.blocked_wait and phase in ("ready", "queued", "merged")):
                            raise
                        tell(f"PR #{number}: the Draft agent reported DRAFT-BLOCKED ({blocked.reason}) at {blocked.head[:12]}, "
                             f"but GitHub now shows the PR {phase}"
                             + (" with a valid Ready signal" if phase == "ready" else "") + "; the runner goes on")
                    active = None
                if phase == "unverified":
                    raise Stop(f"PR #{number} is Ready without a valid {ready_signal.LABEL} signal at HEAD "
                               f"{head_of(view)[:12]}: {detail}; nothing is dispatched for it: convert it to Draft and "
                               "run pr-ready on it, then start the runner again")
                if phase == "merged":
                    self.finished.extend(agents.values())
                    tell(f"PR #{number}: merged")
                    return view
                deadline = time.monotonic() + self.args.phase_timeout
                current = phase
                if phase == "queued":
                    tell(f"PR #{number}: waiting for merge train")
                else:
                    if actions >= self.args.max_actions:
                        raise Stop("maximum agent dispatches reached")
                    check_pr_url(view, self.repo)
                    self.checkout.verify()
                    if phase == "ready" and self.args.auto_draft and conflicting(view) and self.draft_conflict(number):
                        deadline = time.monotonic() + self.args.phase_timeout
                        continue
                    agent, replaced = agents.get(phase), None
                    if agent is not None and agent.status()[0]:
                        agent, replaced = None, agent
                    if agent is None:
                        if self.args.reuse_idle_agents:
                            agent = self.adopt(number, phase)
                        if agent is None:
                            agent = Agent(getattr(self.args, phase + "_agent"), self.checkout, number, phase)
                        agents[phase] = agent
                        # The new agent comes first: closing the dead one (or a merged PR's) while it was the last window
                        # would end the session and detach whoever watches it.
                        if replaced is not None:
                            self.finished.append(replaced)
                        self.close_finished()
                    agent.wait_for_prompt(self.args.startup_timeout)
                    # An approval prompt at startup can take long enough for GitHub to change.
                    view, now, _ = self.read(number)
                    if now != phase:
                        raise Stop("GitHub state changed before dispatch; retry against the current PR")
                    # The first task of an adopted agent: it must be idle by the strict read before a task directory exists.
                    expect = self.prove_idle(agent) if agent in self.unproven else None
                    task_path, task = self.checkout.task(self.repo, number, phase, head_of(view))
                    prompt = getattr(self.args, phase + "_command").replace("{pr}", str(number))
                    actions += 1
                    agent.submit(prompt + " --pr-loop-task=" + json.dumps(str(task_path), ensure_ascii=False), expect)
                    active = Dispatch(phase, agent, task_path, task)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if stuck is not None:
                    raise Stop(f"timed out in {phase}{unsigned}, waiting past the Draft agent's report: {stuck}")
                raise Stop(f"timed out in {phase}{unsigned}")
            time.sleep(min(self.args.poll_interval, remaining))

    # ---- Issue mode (`--issue N ...`): each Issue is run by its skill, and the PR it hands over is driven to merge ------------
    #
    # One Issue at a time: its agent (`<N>-issue`, the Issue skill) is given a task and publishes one result; a result that
    # hands over a PR is checked against what this run did (`check_issue_pr`) and then driven by `run_pr` from what GitHub says
    # of the PR, until it is merged (the PR's merged HEAD is the one in the view `run_pr` returns, never read again); only then
    # does the next Issue start, from origin's tip (`Checkout.refresh`).
    # `pr_loop_result.issue_group` says what each outcome means: `handoff` goes on to the PR, `skip` is recorded and the batch
    # goes on, `stop` (BLOCKED) stops it, with the windows open.

    def dry_issues(self):
        """What a run would do for each Issue, one line each. Nothing is started, read or written."""
        for number in self.issues:
            command = printable(self.args.issue_command.replace("{issue}", str(number)))
            tell(f"Issue #{number}: would run {command} in window {number}-{ISSUE_PHASE} (up to {self.args.issue_timeout:g} s), "
                 "then drive its PR to merge")
        if len(self.issues) > 1:
            tell("before every Issue after the first, the checkout's default branch is fast-forwarded to origin's tip")

    def say_summary(self):
        """Issue mode: one line for each Issue, however the run ended."""
        if self.status:
            tell("Issues:")
            for number, line in self.status.items():
                tell(f"  Issue #{number}: {line}")

    def run_issues(self):
        """Every Issue, in order, one after the other: the first from where the checkout is, each of the others after the
        checkout is at origin's tip again (and, when the Issue before was merged, after that tip contains the PR). An Issue
        that an umbrella handled for an earlier one (the skill's result names the umbrella and its sub-issues) is reported as
        covered and is not run. The first Stop ends the run; `status` says what became of each Issue."""
        issues = self.issues
        self.status = {number: NOT_STARTED for number in issues}
        covered, began, merged = {}, False, None
        for number in issues:
            if number in covered:
                self.status[number] = covered_line(covered[number])
                tell(f"Issue #{number}: {self.status[number]}")
                continue
            try:
                outcome = self.drive_issue(number, refresh=began, merged=merged)
            except BaseException as exc:
                self.status[number] = "interrupted" if isinstance(exc, KeyboardInterrupt) else \
                    stopped_line(str(exc).removeprefix(f"Issue #{number}: "))
                raise
            began, merged = True, outcome.merged_head
            self.status[number] = outcome.line
            if outcome.umbrella is not None:
                covered.update({other: outcome.umbrella for other in [outcome.umbrella, *outcome.members] if other != number})

    def drive_issue(self, number, *, refresh, merged):
        try:
            if refresh:
                self.refresh_checkout(merged)
            return self.run_issue(number)
        except (Stop, GitHubError, OSError, ValueError, subprocess.SubprocessError) as exc:
            raise Stop(f"Issue #{number}: {exc}") from exc

    def refresh_checkout(self, merged):
        """Before an Issue that is not the first: the checkout at origin's tip again. When the Issue before was merged (`merged`
        is the HEAD of the view in which GitHub said the PR was MERGED), the tip must also contain that HEAD; `merged` is None
        only when the Issue before handed over no PR (it was skipped), never for a PR that was merged with an unknown HEAD.
        GitHub may say `merged` a moment before `git ls-remote` shows the merge, so the tip is read again, up to
        READ_ATTEMPTS times, `--poll-interval` apart, before the run stops.
        The merge train merges with merge commits, which is what makes the HEAD part of the tip."""
        for attempt in range(1, READ_ATTEMPTS + 1):
            self.checkout.refresh()
            if merged is None or self.checkout.contains(merged):
                return
            said = (f"origin's default branch is at {self.checkout.head[:12]}, which does not contain {merged[:12]}, the HEAD of "
                    "the PR that was just merged")
            if attempt == READ_ATTEMPTS:
                raise Stop(f"{said}, after {READ_ATTEMPTS} reads; nothing was dispatched")
            tell(f"{said} ({attempt}/{READ_ATTEMPTS}); reading it again")
            time.sleep(self.args.poll_interval)

    def run_issue(self, number):
        """One Issue: its agent, its result, and the PR it handed over driven to merge. The IssueOutcome; a Stop (the
        result is BLOCKED or not what it must be, the PR is not the one this run's agent made, the agent exited or ran out
        of time, or the PR does not get merged) leaves the agent's window open."""
        args = self.args
        self.checkout.verify()
        agent = Agent(args.issue_agent, self.checkout, number, ISSUE_PHASE)
        # The new agent comes first, as in `run_pr`; then what is done with is closed, so that two agents never write in the
        # checkout together (the Issue agent of an earlier Issue, the PR agents of its merged PR).
        self.close_finished()
        agent.wait_for_prompt(args.startup_timeout)
        task_path, task = self.checkout.issue_task(self.repo, number)
        agent.submit(args.issue_command.replace("{issue}", str(number)) + " --pr-loop-task="
                     + json.dumps(str(task_path), ensure_ascii=False))
        result = self.wait_for_issue_result(number, agent, task_path, task)
        outcome, pr, reason = result["outcome"], result["pr"], printable(result["reason"])
        umbrella, members = result["umbrella"], result["members"]
        group = issue_group(outcome)
        if group == "stop":
            raise Stop(f"the Issue agent reported {outcome}" + (f" (PR #{pr})" if pr else "") + f": {reason}")
        if group == "skip":
            self.finished.append(agent)
            line = skipped_line(outcome, reason, pr)
            tell(f"Issue #{number}: {line}")
            return IssueOutcome(line, None, umbrella, members)
        self.check_issue_pr(number, task, result)
        if outcome == "READY_FOR_REVIEW":
            self.wait_for_signal(pr)
        tell(f"Issue #{number}: {outcome} ({reason}); driving PR #{pr} to merge")
        self.finished.append(agent)
        # The HEAD the PR was merged at is taken from the view in which GitHub said MERGED, not from a later read (which can
        # fail): the next Issue's checkout must contain it. A view without a valid HEAD is a Stop: the next Issue is not started.
        merged = head_of(self.drive(pr))
        return IssueOutcome(merged_line(pr), merged, umbrella, members)

    def wait_for_issue_result(self, number, agent, task_path, task):
        """The agent's result, once it is published and the agent has returned to its prompt (or exited). What counts is the
        result file: an agent at its prompt without one is not finished (it is asked something, or it works in a way the screen
        does not show), and the wait for it ends only at `--issue-timeout`; an agent that has exited (its pane is dead, or a shell
        runs in it) on two reads in a row without a result is a Stop."""
        args = self.args
        deadline = time.monotonic() + args.issue_timeout
        exited, watch = 0, Watch()
        while True:
            result = check_issue_result(task_path, task)
            if result is not None:
                break
            dead, in_mode, foreground = agent.status()
            exited = exited + 1 if dead or foreground in SHELLS else 0
            if exited >= 2:
                raise Stop("the Issue agent exited before publishing a result")
            if not exited and not in_mode:
                self.watch(f"Issue #{number}", agent, foreground, watch, "the result it has not published")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Stop(f"timed out after {args.issue_timeout:g} seconds waiting for the Issue agent's result")
            time.sleep(min(args.poll_interval, remaining))
        tell(f"Issue #{number}: the agent published {result['outcome']}; waiting for it in {agent.pane} to return to its prompt")
        agent.wait_for_prompt(args.phase_timeout, allow_exit=True)
        return result

    def check_issue_pr(self, number, task, result):
        """The PR an Issue agent handed over must be the one this run's Issue produced, in this checkout, before `run_pr` acts
        on it. Each of these is a Stop, and nothing is dispatched: the PR is this repository's pull request (not another host
        or repository, not a fork); it targets the branch the Issue task started from; its branch is named for the Issue
        (`issue/<N>-`, or the umbrella's number when the skill handled an umbrella); it is at the HEAD the agent reported; the
        checkout has that branch at that very commit; and the commit the checkout started the Issue from is in its history."""
        pr, head = result["pr"], result["head_sha"]
        view = self.read(pr)[0]
        check_pr_url(view, self.repo)
        if view.get("isCrossRepository") is not False:
            raise Stop(f"PR #{pr} is not from a branch of {repo_identity(self.repo)}; nothing was dispatched for it")
        if view.get("baseRefName") != task["base_branch"]:
            raise Stop(f"PR #{pr} targets {printable(str(view.get('baseRefName')))}, not {task['base_branch']}, the branch this "
                       "Issue started from; nothing was dispatched for it")
        name, prefix = view.get("headRefName"), f"issue/{result['umbrella'] or number}-"
        if not isinstance(name, str) or not name.startswith(prefix):
            raise Stop(f"PR #{pr} is from the branch {printable(str(name))}, which is not named {prefix}...; the Issue agent's "
                       "PR is not one this run made for this Issue; nothing was dispatched for it")
        if head_of(view) != head:
            raise Stop(f"PR #{pr} is at HEAD {head_of(view)[:12]}, not at {head[:12]}, where the Issue agent reported it; "
                       "nothing was dispatched for it")
        local = self.checkout.local_branch(name)
        if local != head:
            raise Stop(f"the branch {printable(name)} is " + (f"at {local[:12]}" if local else "not") + f" in {self.checkout.path}"
                       f", not at {head[:12]}: the PR was not made in this run's checkout; nothing was dispatched for it")
        if not self.checkout.contains(task["base_sha"], head):
            raise Stop(f"PR #{pr}'s HEAD {head[:12]} does not contain {task['base_sha'][:12]}, the commit the Issue started "
                       "from; nothing was dispatched for it")

    def wait_for_signal(self, pr):
        """The Issue agent reported READY_FOR_REVIEW: it wrote the Ready signal (a comment, then a label) a moment ago, and GitHub
        may not show it yet. Read the PR again, up to READ_ATTEMPTS times, `--poll-interval` apart, until it is not `unverified`
        before `run_pr` judges it: `run_pr` stops on a Ready PR without a valid signal, and does so for good."""
        for attempt in range(1, READ_ATTEMPTS + 1):
            _, phase, detail = self.read(pr)
            if phase != "unverified" or attempt == READ_ATTEMPTS:
                return
            tell(f"PR #{pr}: GitHub does not show a valid Ready signal yet ({detail}); reading it again "
                 f"({attempt}/{READ_ATTEMPTS})")
            time.sleep(self.args.poll_interval)


def seconds(value):
    duration = float(value)
    if not math.isfinite(duration) or duration <= 0:
        raise argparse.ArgumentTypeError("expected positive seconds")
    return duration


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pr", metavar="PR", type=int, nargs="*")
    parser.add_argument("--issue", metavar="N", type=int, action="append",
                        help="an Issue to run with its skill (issue-to-pr) and whose PR to drive to merge, one after the other "
                             "(repeat it; instead of PR numbers, not with them): the next Issue starts when the PR of this one "
                             "is merged (or the Issue ended with no PR), from origin's tip")
    parser.add_argument("--repo", default="kjelly/pilot", help="GitHub repository (default: kjelly/pilot)")
    parser.add_argument("--draft-agent", default="claude")
    parser.add_argument("--ready-agent", default="codex")
    parser.add_argument("--draft-command", default="/pr-ready {pr}")
    parser.add_argument("--ready-command", default="$pr-review-merge {pr}")
    parser.add_argument("--issue-agent", default="claude", help="the agent that runs an Issue (default: claude)")
    parser.add_argument("--issue-command", default="/issue-to-pr {issue}",
                        help="the prompt of an Issue's agent, which must contain {issue} (default: /issue-to-pr {issue})")
    parser.add_argument("--issue-timeout", type=seconds, default=ISSUE_TIMEOUT,
                        help=f"seconds waiting for an Issue agent's result (default: {ISSUE_TIMEOUT})")
    parser.add_argument("--phase-timeout", type=seconds, default=PHASE_TIMEOUT,
                        help=f"seconds waiting per phase (default: {PHASE_TIMEOUT})")
    parser.add_argument("--startup-timeout", type=seconds, default=60, help="seconds waiting for a newly started agent's prompt (default: 60)")
    parser.add_argument("--poll-interval", type=seconds, default=10, help="seconds between GitHub reads (default: 10)")
    parser.add_argument("--max-actions", type=int, default=20, help="maximum dispatches per PR (default: 20)")
    parser.add_argument("--no-auto-draft", dest="auto_draft", action="store_false",
                        help="do not run the Ready skill's guarded actor yourself to convert a Ready PR to Draft: neither one "
                             "GitHub reports as conflicting with its base, nor one whose agent confirmed a Draft and could "
                             "not execute it (the default does both; the actor runs with --draft-only, so it never merges or queues)")
    parser.add_argument("--no-blocked-wait", dest="blocked_wait", action="store_false",
                        help="stop at once when the Draft agent reports DRAFT-BLOCKED (the default waits while a check of "
                             "the PR's HEAD is running, or was less than --blocked-quiet seconds ago, for the PR to become "
                             "Ready with a valid signal: a check that timed out and was re-run, say)")
    parser.add_argument("--blocked-quiet", type=seconds, default=BLOCKED_QUIET,
                        help=f"seconds a PR whose Draft agent reported DRAFT-BLOCKED may show no sign of recovery (no check "
                             f"of its HEAD running, still a Draft) before the run stops on that report (default: {BLOCKED_QUIET})")
    parser.add_argument("--checkout", metavar="DIR",
                        help="the checkout the agents start in: the ROOT of a git work tree that is clean, on origin's "
                             "default branch at or strictly behind origin's tip (the runner fast-forwards it), or on a "
                             "branch of it (the runner switches to origin's default branch and fast-forwards it to "
                             f"origin's tip), whose origin is --repo (default: {CHECKOUT_DEFAULT})")
    parser.add_argument("--dry-run", action="store_true", help="show current PR states and whether the checkout would be "
                                                              "accepted, without starting agents or writing anything")
    parser.add_argument("--reuse-idle-agents", action="store_true",
                        help="use the idle agents an earlier run left instead of refusing to start because of them: a pane of "
                             "the runner's own (the --clean proof) in a window <PR>-<phase> of a PR in the batch, started with "
                             "exactly this run's agent for that phase and idle (by --clean's strict read, also right before "
                             "the task is pasted, when its screen must also be the screen it was judged idle on), is given "
                             "the next task; any other live pane in the checkout still refuses "
                             "the run, and a pane that is not used stays open (--clean closes it); not with --issue (an Issue "
                             "run starts its own agents), not with --clean, and no effect with --dry-run")
    parser.add_argument("--clean", action="store_true",
                        help="list what earlier runs left in the checkout: the agent panes that are provably this runner's "
                             "(dead, idle or busy), the task directories, and the panes that would stop the next run; it "
                             "changes nothing, reads no GitHub and takes no PR numbers")
    parser.add_argument("--yes", action="store_true",
                        help="with --clean: close the dead and idle panes of the runner's, one at a time (the checkout's "
                             "lock is held meanwhile)")
    parser.add_argument("--include-busy", action="store_true",
                        help="with --clean: close busy panes too; the agent's work in them is lost (needs --yes to act)")
    parser.add_argument("--remove-task-dirs", action="store_true",
                        help="with --clean: remove the task directories of finished runs, when no pane of the runner is left "
                             "(needs --yes to act)")
    args = parser.parse_args()
    if args.clean:
        if args.pr or args.dry_run:
            parser.error("--clean takes no PR numbers and no --dry-run: without --yes it only lists")
        if args.issue:
            parser.error("--clean takes no --issue: it lists what a run left, whichever Issues or PRs it was given")
        if args.reuse_idle_agents:
            parser.error("--reuse-idle-agents goes with a run, not with --clean: --clean closes what an earlier run left, "
                         "--reuse-idle-agents uses it")
    else:
        if args.issue and args.pr:
            parser.error("PR numbers and --issue go in separate runs")
        if args.issue and args.reuse_idle_agents:
            parser.error("--reuse-idle-agents does not go with --issue: an Issue run starts its own agents and does not adopt the "
                         "ones an earlier run left (reusing them in the Issue phase is not built)")
        if not args.pr and not args.issue:
            parser.error("the following arguments are required: PR")
        if args.yes or args.include_busy or args.remove_task_dirs:
            parser.error("--yes, --include-busy and --remove-task-dirs go with --clean")
        if any(n <= 0 for n in args.pr) or len(set(args.pr)) != len(args.pr) or args.max_actions <= 0:
            parser.error("PR numbers must be positive and unique, and --max-actions must be positive")
        if any(n <= 0 for n in args.issue or ()) or len(set(args.issue or ())) != len(args.issue or ()):
            parser.error("--issue numbers must be positive and unique")
        if any(not template.strip() or not template.isprintable()
               for template in (args.draft_command, args.ready_command, args.issue_command)):
            parser.error("agent commands must be nonempty single lines")
        if "{issue}" not in args.issue_command:
            parser.error("--issue-command must contain {issue}, where the Issue number goes")
    os.environ.setdefault("GH_PROMPT_DISABLED", "1")
    batch = None
    try:
        if args.clean:
            return Clean(Repo.parse(args.repo), args).run()
        batch = Batch(Repo.parse(args.repo), args)
        batch.run()
        return 0
    except KeyboardInterrupt as exc:
        if isinstance(exc, ForwardInterrupted):
            print(exc.text, file=sys.stderr)
        elif batch and batch.checkout:
            back = ""
            if batch.checkout.switched:
                other, sha = batch.checkout.switched
                back = (f" The checkout was switched from {printable(other)} (at {sha[:12]}) to "
                        f"{batch.checkout.branch.removeprefix('refs/heads/')} at the start; to go back: "
                        f"{batch.checkout.way_back(batch.checkout.path, other)}.")
            print(f"Interrupted; any agent window still open in tmux session {batch.checkout.session} and the task "
                  f"files under {batch.checkout.path / TASK_DIR}/ were kept.{back}", file=sys.stderr)
        elif args.clean:
            print("Interrupted; the lines above say what was closed or removed so far.", file=sys.stderr)
        else:
            print("Interrupted; nothing was written.", file=sys.stderr)
        return 130
    except (Stop, GitHubError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"pr-loop: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
