# Process a batch of pull requests

Run the standalone PR loop in the checkout the agents should work in:

```bash
python3 scripts/pr_loop.py 371 372 --repo kjelly/pilot
```

It takes PR numbers, as here, or Issues (`--issue 371 --issue 372`, see "Issues" below), not both.
The agents start in that checkout of yours, not in a clone the runner makes.
`--checkout DIR` names it and defaults to the root of the git work tree that
contains the current directory; `DIR` must be the root of its work tree, not a
subdirectory. The runner refuses to start, with `pr-loop: <reason>` on stderr and
exit status 1, before it reads a pull request or starts an agent (a dry run
reports it after the PR states, below), unless: `origin` has exactly one URL,
and that URL and every push URL name the `--repo` repository; no git operation
is in progress; nothing is uncommitted or untracked and not ignored; HEAD is on a
branch: the default branch that `origin` itself reports
(`git ls-remote --symref origin HEAD`), or another clean branch that the runner
leaves for it (the paragraph after the next); the default branch is at the tip of
`origin`'s or strictly behind it (the next paragraph); and the tip has the two
helpers named below. It also refuses while another runner holds the checkout's
lock (the file `git rev-parse --git-path pilot-pr-loop.lock` names) and while a
live agent pane of an earlier run is still in the checkout (see below), unless
`--reuse-idle-agents` (the last section) can use that pane.

A checkout that is strictly behind the tip of `origin` is fast-forwarded by the
runner, at startup only when the run is given PR numbers (never again while a batch
of PRs runs, when the merge train moves `origin`; a run given Issues does it again
before every Issue after the first, see "Issues" below). It fetches exactly the commit `origin` reported, by its SHA, into
`refs/remotes/origin/<branch>` as `git pull` does (no tags, no submodules, no
pruning, no automatic maintenance, no `FETCH_HEAD`), so a push to `origin` a
moment later cannot change what lands; then it runs `git merge --ff-only` of that
SHA, with hooks and automatic maintenance switched off, and prints
`Fast-forwarded <branch> from <L12> to <T12>, origin's tip`. The branch's reflog and
`ORIG_HEAD` name the commit it was at. Before anything reaches the work tree it
checks that the local branch is an ancestor of the tip, that the tip has the two
helpers, that it does not move a submodule, and that it would not overwrite, delete
or write into an ignored path (git does that without a word, also inside an ignored
nested repository). It refuses, and leaves the branch at its old commit and the
work tree as it was, when any of these fails, when the checkout is ahead of the tip,
has diverged from it or has no commit yet, is a partial clone, or when the fetch or
the merge fails (the message then says where git left the checkout). Run
`git pull --ff-only` yourself, or move the branch to the tip, for the refusals that
say so.

A clean checkout on another branch `<x>` is switched to the default branch `<b>`,
at startup only, and is not switched back when the run ends. `<x>` and its commits
are not touched, whether it tracks something or has commits `origin` does not have.
The runner switches only to an existing local `<b>`; if `<b>` is strictly behind the
tip, it is first moved to it by `git fetch . <tip>:refs/heads/<b>` (local, never
forced: git itself checks the fast-forward and refuses a branch that another work
tree holds), and then `git switch --no-guess --no-recurse-submodules
--no-overwrite-ignore -- <b>` makes the one tree update, with hooks and automatic
maintenance switched off. Every check that reads the tip's tree (the two helpers, no
moved submodule between `<x>` and the tip, no ignored path overwritten) runs before
any ref of yours is written. It prints, in this order, `Fast-forwarded <b> from <L12>
to <T12>, origin's tip` when `<b>` moved, and `Switched <path> from <x> (at <X12>) to
<b>; to go back: git -C <path> switch <x>`; the end of the run repeats the way back.
It refuses, with the checkout left on `<x>`, when there is no local `<b>` (it is
never created), when another work tree has `<b>` checked out (also a prunable one),
when another work tree is in the middle of a git operation, when `<b>` is ahead of
the tip or has diverged from it, when HEAD is detached or `<x>` has no commit, and
for the partial clone, submodule, helper and ignored-path cases above. A failed
`git switch` after `<b>` moved leaves the checkout on `<x>` and says that `<b>` was
fast-forwarded.

The runner uses the Python 3 standard library. Install `git`, authenticated
`gh`, `tmux`, and the coding agents, with `claude` and `codex` as defaults.
The target repository's default branch must contain Pilot's PR skills, the
result helper (`.agents/skills/_shared/scripts/pr_loop_result.py`) and the Ready
signal module (`.agents/skills/_shared/scripts/ready_signal.py`); the runner checks
both and refuses a default branch that lacks either. A run given Issues also needs
the Issue phase in that helper and in the Issue skill (see "Issues" below). The
merge train consumer must be running.

The runner starts agents automatically in the checkout, which it has verified to
be on the default branch of `origin` at its tip (fast-forwarded to it, when it was
behind). An agent process is reused for its role while the same PR moves between
Draft and Ready (and, with `--reuse-idle-agents`, across runs: the last section). Before every dispatch it checks that the checkout is back on the
branch and commit it started on, clean, with no git operation in progress, and
otherwise stops without dispatching. A gate that reports a blocker, a current-HEAD
`needs-person` hand-off, a Ready PR without a valid signal (below), or a timeout
stops the batch and keeps the agent windows open for inspection. The runner prints
where the task files are when it stops.

The agents run as windows of one tmux session that belongs to the checkout, never
in one of your own sessions. Its name is `pilot-pr-<directory name>-<8 hex>`: the
checkout's directory name with every run of characters other than letters,
digits, `_` and `-` replaced by `-`, leading and trailing `-` removed, cut to at
most 24 characters (`checkout` when nothing is left), then the first 8 hex
digits of the SHA-256 of the checkout's full path. The name is the same on every run in that checkout and
differs between checkouts, also between two with the same directory name. Each
agent has one window, named `<PR>-<phase>` (for example `371-draft`), or `<N>-issue` for
the agent of Issue N. At the start the runner prints `Agents run as windows of tmux session <session>; watch
them read-only with: tmux attach -r -t <session>`, and for each agent `PR #N
<phase> agent: %<id> in window <PR>-<phase> of tmux session <session>`; a dry
run prints `would start the agents in tmux session <session>` and calls no tmux.

The first agent creates the session and every later agent adds a window to it.
Agents the runner is done with (those of a merged PR, or one that exited and was
replaced) are closed only after the next agent has been started, and the last
ones when the run ends, so the session lasts for the whole batch. It ends with its
last window, and a client attached to it is then detached (tmux's default). Watch
from another terminal with `tmux attach -r -t <session>`, which is read-only.
Inside tmux that command fails (`sessions should be nested with care`): use
`tmux switch-client -t <session>` or `prefix s` instead. These are not read-only:
what you type in an agent's window reaches the agent, so look and do not type.
Agents run with the environment of the tmux server, except that every agent gets
the runner's own value of each variable that tmux's `update-environment` list
(`tmux show-options -gv update-environment`) names, as tmux matches it: an entry
may be a glob pattern such as `FOO_*`, and `SSH_AUTH_SOCK` and `DISPLAY` are in
the default list. So the agents use the runner's agent socket and not one left by
an earlier run or by the last client to attach. An agent that `--reuse-idle-agents`
adopts is the one exception: it keeps the environment of the process an earlier run
started, and nothing a later run does changes that (the last section). Those values are socket paths and
display names, not secrets, and they appear for a moment in the arguments of the
tmux command: do not add a name that carries a secret, or a pattern that matches
one, to `update-environment`. The session handling was verified on tmux 3.8 only.

Apart from the fast-forward at startup (and, in a run given Issues, the ones between
Issues), a run never deletes, resets, cleans or stashes anything in the checkout, and it deletes no task file (only `--clean
--remove-task-dirs --yes`, below, removes task directories). It never kills or
renames a window or a session. It adds a window to the session named for the
checkout when that exists, also one an earlier run left, and a run closes only
panes it started or adopted in this run (`--reuse-idle-agents`, the last section),
one pane at a time (`kill-pane`, so a pane you split off in an agent's window
survives), after checking that each is still that pane on the same tmux server: pane IDs are only unique within one server, which
exits with its last session, so a later server can give the same ID to another
pane. The dead windows of an earlier run stay where they are until `--clean
--yes` closes them. A stop keeps the agent windows open. Close one by hand with
`tmux kill-pane -t %N` (`%N` is the pane ID the runner printed), or the whole
session with `tmux kill-session -t =<session>` when nothing in it still runs; the
`=` is required, because without it tmux may pick another session whose name
starts the same; or let `--clean` do it (the last section). A live pane in the
checkout in any session whose name starts with `pilot-pr-` refuses the next run
with `pr-loop: agent pane %N (session <session>) is still running in <checkout>;
inspect and close it before starting the runner again (python3 scripts/pr_loop.py
--clean lists what an earlier run left)`, and so does a window you open in the
runner's session with its working directory in the checkout (with
`--reuse-idle-agents` the refusal is that line with `and cannot be reused: <reason>`
after the checkout's path, and only for a pane that cannot be reused). Dead panes do not:
after a stop that left only dead windows, the next run adds new windows to the
same session. An agent that was interrupted may leave the checkout with
uncommitted work, which the next run refuses until you have put it right, or on a
clean PR branch, which the next run leaves for the default branch (the branch and
its commits stay). Nothing else may use the checkout while the runner runs: the
agents switch it to PR branches, and your own agent sessions in that directory
are not protected by the lock. A second runner on the same checkout refuses. For a
long-lived setup, use a dedicated checkout that you trust once: a second clone,
or a linked worktree when your primary checkout is not on the default branch. The
runner no longer creates or uses the clones under
`$XDG_STATE_HOME/pilot/pr-loop/batch-*` (by default
`~/.local/state/pilot/pr-loop/batch-*`); delete old ones by hand.

Use `--draft-agent` and `--ready-agent` to choose executable paths. The prompts
default to `/pr-ready {pr}` and `$pr-review-merge {pr}`; you can set them with
`--draft-command` and `--ready-command`. Quote them in the shell to preserve the
native skill syntax. Add `--dry-run` to see PR states before starting any agent:
it prints `PR #N: <phase>` for each PR, then inspects the checkout the same way,
read-only (no lock, no write, no tmux), and prints `Checkout: <path> (<branch> at
<sha12>)` and the session name above, or `pr-loop: <reason>` and exit status 1 for
a refused checkout. For a checkout behind `origin` it fetches nothing and writes
nothing, and prints `would fetch origin's <branch> at <T12> and fast-forward
<branch> from <L12> to it`; for a checkout on another branch it prints `Checkout:
<path> (<x> at <X12>)` and `would switch <path> from <x> (at <X12>) to <b>`,
switching nothing; when that commit is already in the checkout it also runs the
checks above on it, and otherwise says that it did not check them (without the
commit a dry run cannot tell that the checkout has diverged from it; the real run
fetches it and says so). It does not check whether another runner holds the lock
or whether a pane from an earlier run is still open, and only a real run notices a
tracked `.gitignore` that overrides the exclude lines below. The phase timeout
defaults to 14400 seconds (4 hours): a Draft phase that fixes a review finding, runs
the checks and waits for CI can take more than two hours.

Each dispatch writes `<checkout>/.pr-loop/<nonce>/task.json` and pastes
`--pr-loop-task=<path>` after the prompt; the skill writes `result.json` beside
it. The runner keeps `/.pr-loop/` and `/.pr-ready/` out of `git status`: for a
path that git does not already ignore, it appends the line to the checkout's git
exclude file (found with `git rev-parse --git-path info/exclude`) and prints
`Added ... to <file>`, and it refuses to start when git still does not ignore
them.

Both agents must already trust the checkout: start each of them there once
yourself and answer its trust dialog. The runner stops at a trust dialog only
when its options are numbered; claude's are not, so it takes the selected option
for the input prompt, pastes its command and presses Enter in the same second,
and nobody can answer in time. In a directory an agent does not trust, `claude`
exits at once (its default answer is "No, exit") and the runner stops with an
`agent exited` message that does not mention trust; `codex` loses the command,
may record the directory as trusted, and the runner then waits silently until
`--phase-timeout` (14400 seconds by default).

The runner dispatches the Ready phase only for a PR that carries a valid Ready
signal at its current HEAD: the label `pr-ready-verified` and a comment that starts with
the producer's heading and ends with a marker line for that HEAD and for the PR's latest Ready transition, which `pr-ready` (or issue-to-pr's `mark_ready.py`)
writes after it verified the Draft and made it Ready. The signal counts only when
the account `gh` runs as wrote it, so the runner and the skills must run as the
same GitHub account, and the label must exist in the repository (a one-time
maintainer action; nothing here creates labels). A Ready PR without a valid
signal is `unverified`, for example because it was made Ready by hand or by a
script that skipped the gate, was created Ready, was pushed to after it was
signed, went through Draft and Ready again after it was signed, or was signed by
another account. The runner reads
the phase twice like any other, dispatches nothing for it, writes nothing to
GitHub and stops with `PR #N is Ready without a valid pr-ready-verified signal at
HEAD <h12>: <reason>; ...`; `--dry-run` prints `PR #N: unverified (<reason>)`.
Unlike the `pr-review-merge` actor, the runner does not carry a signal across any
change, a base import or an evidence-only commit included. While the Draft agent
is still working, a Ready PR that is not signed yet counts as the Draft phase,
because the gate marks the PR Ready before it verifies and signs it: a blocker
it reports afterwards stops the run instead of sending the Ready agent in. A
signal that never becomes valid (for example one written by another account)
ends that phase with `timed out in draft (Ready
without a valid pr-ready-verified signal: <reason>)`. To have an unverified PR processed, convert it to
Draft and run pr-ready on it, then start the runner again (a person can also sign
it by hand, see the "Ready signal" section of
[`.agents/skills/pr-ready/README.md`](../pr-ready/README.md)).

The one thing the runner writes to GitHub is a Draft, through the Ready skill's
guarded actor (`.agents/skills/pr-review-merge/scripts/apply_decision.py --execute
--draft-only`, never `gh` directly), in two cases, and only when the actor's own live
gate says `DRAFT`:

- **A Ready PR that GitHub reports as conflicting with its base** (`mergeable:
  CONFLICTING` or `mergeStateStatus: DIRTY`, read again right before). The gate
  decides `DRAFT` for a conflict before it reads any review evidence, so the runner
  runs the actor with evidence it builds itself and gives it on the actor's standard
  input (the observed HEAD and Base and a line saying no review was run; no file is
  made) instead of dispatching a Ready agent to find that out. When the actor does not answer `DRAFT-BLOCKED` the Ready agent is
  dispatched as before.
- **A Ready agent that confirmed a Draft and could not run the actor**: the approval
  of the agent's own sandbox refused the call (nothing was commented or converted).
  The agent then publishes `WAITING` with `draft_evidence`, the absolute path of the
  evidence file it gave the actor (`pr_loop_result.py --draft-evidence`, only with
  `--outcome WAITING`). Once the agent is back at its prompt the runner re-reads the PR
  (it must still be Ready with a valid signal at the HEAD the agent judged),
  checks the checkout as before a dispatch, reads the file through one descriptor
  (a regular file, not a symlink, owned by you, at most 1 MiB, a JSON object) and runs
  the actor with that content on its standard input (`--evidence /dev/stdin`, so no
  file is made and the actor judges exactly what the runner read), the checkout as
  `--worktree`. Any other answer than `DRAFT-BLOCKED` stops the run, in
  the words of the agent's result and of the actor's report.
- **When the PR has moved on after one of these two hand-offs** (the actor was not run
  because the PR is no longer Ready at the HEAD the agent judged, or it converted the
  PR and the PR is already Ready again): the run holds no dispatch then, so it reads the
  PR as it would when it starts. A Draft gets the Draft agent. A Ready PR at a new HEAD
  with a valid signal gets a Ready agent for that HEAD, bound to the HEAD read when the
  phase was believed and counted by `--max-actions` (the stop `maximum agent dispatches
  reached` when the budget is used up); one Ready without a valid signal is the
  existing stop, and the merge train and a merge are what they always were. The run does
  not wait out `--phase-timeout` on the phase it left. If GitHub's reads lag and still
  show the old HEAD Ready, the Ready agent is dispatched for it and the run ends in the
  usual retryable stop (`GitHub state changed before dispatch`) when the read changes;
  nothing is written for that.

The actor judges the live gate again, posts the reasons before it converts, reads the
PR back and takes the Ready signal off, as it does when an agent runs it. The runner
passes `--draft-only`, so the actor writes to the PR only when its own live gate
decides `DRAFT`: when that gate decides anything else (a `MERGE`, because a re-run check
turned green or the agent's evidence is PASS-shaped, included) it writes nothing at all
(no queue label, no `needs-person` comment or label) and reports what a dry run reports
(`DRY_RUN_MERGE`, or `WAITING`), which the runner treats as "not converted". The
runner never merges or enqueues. This moves the Draft conversion of these two
cases from the agent's approval to your own process: `--no-auto-draft` switches both
off, and the runner then stops on such a PR as before. `--dry-run` says `a run converts
it to Draft first` for a conflicting Ready PR.

**A `DRAFT-BLOCKED` the Draft agent may recover from.** A Draft agent's result is written
once and cannot be taken back, so an agent that reports `DRAFT-BLOCKED` and then recovers
would leave the run stopped on a PR that is about to be Ready. The case that happened
(kjelly/pilot#388): a required check timed out on the CI runner, the agent re-ran only
that job (twice), and a gate waited to mark the PR Ready once it passed; the run had
already stopped on the report, and a person started it again. After such a report the
runner therefore reads only GitHub:

- It keeps waiting while a check of the PR's HEAD is queued or running (`gh pr checks`,
  bucket `pending`), or was less than `--blocked-quiet` seconds ago (default 900:
  between two attempts at a check, and between the last check going green and the gate
  marking the PR Ready, nothing runs for a few minutes). The window belongs to one Draft
  dispatch: a later Draft round (the PR went Ready and came back) starts its own, and
  tells its own news. A check that never ends is
  bounded by the phase timeout, and the stop says what the agent had reported
  (`timed out in draft, waiting past the Draft agent's report: ...`).
- When the PR turns Ready with a valid signal at its HEAD (or is in the merge train, or
  merged), the run goes on from there and dispatches the Ready agent as for any Ready
  PR. The signal the guarded gate wrote says the PR is ready, not the agent's earlier
  report. A PR that is Ready without a valid signal is not a recovery.
- When nothing runs for `--blocked-quiet` seconds, the agent has exited, or the checks
  cannot be read (retried like any GitHub read), the run stops on the agent's report in
  the agent's words, as before. The cost is that a PR that really is blocked (it needs a
  person, say) stops the run up to `--blocked-quiet` seconds later than it did.

`--no-blocked-wait` stops at once, as before. The runner writes nothing to GitHub for
this and does not re-run, cancel or judge a check: whether a failed check is the PR's own
is for the agent, which re-runs it (the Ready signal it ends with is bound to the HEAD
and verified by the gate).

The runner acts on a state only after reading it twice in a row, and retries a
failed GitHub read, so one lagging or failing read neither dispatches an agent
nor ends the run. How long it retries depends on what `gh` said (the texts are
those of gh 2.104.0):

- **GitHub was not reached**: no connection (`error connecting to <host>`, `dial
  tcp ...: connection refused`), a `gh` call that outlived its limit, or a 5xx
  answer (`HTTP 502`; this form was not captured, it is read by analogy with the
  4xx ones). The read is repeated for as long as the phase lasts
  (`--phase-timeout`, or what is left of it), `--poll-interval` seconds apart at
  first and twice as long each time, up to 60 seconds (or `--poll-interval`, when
  that is longer); the wait starts again at `--poll-interval` after a read that
  worked. Each retry prints `PR #N: GitHub read failed, GitHub was not reached;
  reading again in <s> seconds: <error>`. An outage therefore does not end a run
  whose agents are still working. When the phase's time runs out first, the run
  stops with `GitHub read failed (GitHub could not be reached until the phase's
  time ran out); no command sent: <error>`.
- **GitHub refused the read**: HTTP 401, 403 or 404 (`gh: Bad credentials (HTTP
  401)`, `gh: Not Found (HTTP 404)`). It is not retried: the run stops at once
  with `GitHub read failed (GitHub refused it, which a retry does not change); no
  command sent: <error>`. A rate limit that GitHub answers with 403 is such a
  stop.
- **Anything else** (a response that cannot be parsed, a PR number GitHub does
  not know): retried twice, `--poll-interval` apart, and then `GitHub read failed
  3 consecutive times; no command sent: <error>`, as before.

Only the read is repeated. Nothing is sent to an agent and nothing is written
while GitHub cannot be read, and what the runner does next rests on the answer it
gets then, never on one from before the outage. The reads of the PR's checks
after a `DRAFT-BLOCKED` report follow the same rule.

**What the runner says about an agent it waits for.** Once per poll, while a
Draft, Ready or Issue agent has a task, the runner reads that agent's screen (one
`capture-pane`, with the strict read of `--clean`, below) and prints, once each:

- `<PR #N|Issue #N>: the agent in %<id> (window <w> of tmux session <s>) shows a
  numbered choice and may be waiting for an answer; the runner does not answer
  it`: the agent asks something (an approval, a trust or an update dialog). It is
  said again only after the choice went away and another one came.
- `... has been at its input prompt, its screen unchanged, for 600 seconds while
  the runner waits for <what>; look at it if it lost its task or waits for you
  (the runner keeps waiting)`: a task that never reached the agent looks like
  this (the paste went into a dialog), and so does an agent that waits for its
  own background work, which a screen cannot tell apart. It is said once per
  spell: an agent that worked in between is timed afresh.

These lines are all it does: it types nothing into the pane, sends no reminder,
and waits to the same timeout as before. A pane in copy mode is not read. An
agent that never reaches its prompt at startup because it shows a numbered choice
stops the run as before, and the stop now ends in `; its screen shows a numbered
choice, which the runner does not answer`. The screens are told by their text, as
for `--clean`: the tests use synthetic screens, and an agent whose dialog is not
a numbered list is not recognised as asking.

An agent that is still working when
GitHub shows the next phase is given the phase timeout to return to its prompt;
a PR can therefore take up to about twice `--phase-timeout` in one phase. Every
exhausted wait stops the runner without sending a command and keeps the
agent windows open. The runner reads the finished agent's result before it
moves on, and stops on a blocker even when GitHub already shows the next phase.

## Issues: `--issue N`

```bash
python3 scripts/pr_loop.py --issue 371 --issue 372 --repo kjelly/pilot
```

A run is given PR numbers or Issues, never both (`PR numbers and --issue go in
separate runs`). `--issue` is repeated, each number positive and listed once, and
`--clean` takes none. For each Issue, in the order given, the runner starts the
Issue skill (`issue-to-pr`), waits for the one result it publishes, drives the PR the
skill hands over to merge exactly as it drives a PR given on the command line, and
only then starts the next Issue. Nothing runs in parallel in one checkout: run
another runner in another checkout for that (the Issue claim of `issue-to-pr` keeps
two of them off the same Issue).

- `--issue-agent` (default `claude`) and `--issue-command` (default `/issue-to-pr
  {issue}`; one printable line that holds `{issue}`) choose the agent and its prompt.
  The only thing put into the prompt is the Issue's number, as an integer, and
  `--pr-loop-task=<path>` after it; no text of an Issue reaches a command line.
- `--issue-timeout` (default 43200 seconds, 12 hours) is how long the runner waits for
  one Issue agent's result: the skill analyses, fixes, has the change reviewed, runs
  the repository's evidence runs and waits for CI before it reports. The PR phases
  that follow use `--phase-timeout` as before.
- The agent runs in a window `<N>-issue`; the runner prints `Issue #N issue agent:
  %<id> in window <N>-issue of tmux session <session>`. The checkout is verified as
  before every dispatch, and the agent of an Issue (or of a merged PR) is closed once
  the next agent exists and before that one is given its task, so two agents never
  write in the checkout together.
- The task is `<checkout>/.pr-loop/<nonce>/task.json` with the repository, the Issue,
  the nonce, `base_branch` (the default branch the checkout is on) and `base_sha` (the
  commit it is at). The skill binds it first
  (`pr_loop_result.py --check ... --phase issue --issue N`) and publishes one
  `result.json` beside it, last, with `pr_loop_result.py --phase issue`: its outcome
  (the statuses of the skill's report), a reason, the PR it hands over with that PR's
  HEAD, and, when it handled an umbrella, the umbrella and its sub-issues. The helper
  is the one definition of a valid result, and the runner checks what it reads with it.

**Finished** is the result file, and then the agent back at its prompt or gone. A
result published while the agent is still writing its report is waited for (up to
`--phase-timeout`). An agent at its prompt with no result is not finished: it may be
asking something or working in a way its screen does not show, and the wait for it
ends at `--issue-timeout`. An agent that has exited (its pane is dead, or a shell
runs in it) on two reads in a row without a result is a stop, `the Issue agent
exited before publishing a result`; one that exits after publishing is fine.

**The outcomes** fall into three groups, defined once in `pr_loop_result.py`:

- Hand a PR over: `READY_FOR_REVIEW`, `READY_UNVERIFIED`, `DRAFT_PR_CREATED`,
  `DRAFT_CI_BLOCKED`, `DRAFT_PENDING`. The result names the PR and its HEAD, and the
  runner checks them (next paragraph) and then runs `run_pr` on that PR, which goes by
  what GitHub shows of it: a Draft gets the Draft agent, a signed Ready PR the Ready
  agent, an unsigned Ready PR (`READY_UNVERIFIED`) stops it, as for any PR. After
  `READY_FOR_REVIEW` the runner reads the PR up to 3 times, `--poll-interval` apart, while
  GitHub still shows the signal the skill just wrote as not valid yet.
- No PR to drive: `INVALID`, `NEEDS_DECISION`, `EXISTING_WORK`, `CLOSED`, `EXISTING_PR`.
  The runner records it (with the skill's reason, and the PR `EXISTING_PR` names, which
  it never drives) and goes on with the next Issue.
- Stop: `BLOCKED`. The batch stops with the Issue agent's window open.

**The PR is checked before anything is dispatched for it.** Each of these is a stop
that names the Issue and the reason, with the agent's window kept: the PR URL is this
repository's pull request on its host; the PR is not from a fork; its base is
`base_branch` of the task; its branch is named `issue/<N>-...` (`issue/<U>-...` when
the skill handled umbrella U); GitHub shows it at the HEAD the skill reported; the
checkout has that branch (a name git accepts) at that commit; and `base_sha` is in the
history of that commit. A result that is not this task's (another repository, Issue,
nonce or phase), not valid, not JSON or larger than 4096 bytes is a stop too, with the
same words as for a PR phase's result. The branch name is the one `issue-to-pr` gives
a branch (`issue/N-short-slug`): a PR from a branch of another name is refused.

**Between two Issues** the runner fast-forwards the checkout's default branch to
origin's tip again, with the startup's own fetch, `git merge --ff-only` and refusals
(after verifying that the checkout is back on the branch and commit the run is at,
clean, with nothing in progress, and that origin still calls the same branch the
default), so that the task of the next Issue records, and the skills it runs come
from, what the merge train merged. It prints `Fast-forwarded <branch> from <L12> to
<T12>, origin's tip` when it moved. After a merged PR the tip must also contain that PR's
final HEAD (the merge train merges with merge commits); GitHub may say merged a moment
before origin shows it, so the runner reads the tip again up to 3 times, `--poll-interval`
apart, and then stops before starting the next Issue. That HEAD is taken from the
response in which GitHub showed the PR merged and is not read again afterwards, so a
GitHub read failure after the merge does not skip the check. A tip that no longer
carries the Issue phase is refused like at startup.

**Umbrellas.** When the skill handled an umbrella (`issue-batch-planner`'s umbrella
and its open sub-issues are one work item), its result names the umbrella and each
sub-issue. Every later Issue of the batch that is the umbrella or one of them is
reported as covered and not run.

**The summary** is printed when the run ends, and also when it stops or is interrupted,
one line for each Issue:

```text
Issues:
  Issue #<N>: PR #<P> merged
  Issue #<N>: skipped <OUTCOME>: <reason>
  Issue #<N>: covered by umbrella #<U>
  Issue #<N>: stopped: <reason>
  Issue #<N>: not started
```

The exit status is 0 when every Issue was merged, skipped or covered, and 1 with
`pr-loop: Issue #N: <reason>` on stderr at the first stop. `--dry-run` reads nothing from
GitHub and starts nothing: for each Issue it prints `Issue #<N>: would run <command> in
window <N>-issue (up to <T> s), then drive its PR to merge`, with more than one Issue
`before every Issue after the first, the checkout's default branch is fast-forwarded to
origin's tip`, and then inspects the checkout as above, refusing what a run refuses.

A run given Issues refuses to start, before it reads GitHub or starts an agent, when
the tip of origin's default branch does not carry the Issue phase: its
`pr_loop_result.py` and the Issue skill's `SKILL.md` (which says so in the item about
`--pr-loop-task`) must both say `pr-loop-issue-phase-v1`. A change that adds the Issue
phase has to be merged before the first real batch of Issues, since the skills run from
the checkout of origin's default branch.

`--clean` knows the new windows and tasks: a window `<N>-issue` is the runner's like the
others, and a task directory of an Issue is listed as `Issue #<n> issue`, with the
outcome of its result, and removed under the same rules.

Limits (kjelly/pilot#487):

- The integration with `--reuse-idle-agents` (#461) is not done: `--issue` together with
  `--reuse-idle-agents` is an error (status 2). The `<N>-issue` windows are started and
  closed as described here, and what #461 does with idle agents is not applied to them. A
  run given PR numbers with `--reuse-idle-agents` that finds a `<N>-issue` pane an Issue
  run left refuses, saying it is an Issue agent: only draft and ready agents are reused.
- The agent of an Issue whose PR was handed over is closed once the next agent exists or
  the run ends, like the agents of a merged PR, also when the run stops on that PR. The
  agent of a stop on the Issue itself (`BLOCKED`, a timeout, a result that is invalid or
  not this task's, a PR that is not the Issue's) stays open.
- Only a branch named `issue/<N>-...` is accepted, and only a merge commit puts a merged
  PR's HEAD in origin's tip; a PR merged some other way, by hand with a squash say, stops
  the run before the next Issue, with the reason.
- The runner checks what GitHub, git and the skill's result say; it does not check that
  the skill did good work. Everything the PR phases check stays with those phases.

## `--clean`: list and close what an earlier run left

A run that stops (a blocker, a timeout, a `WAITING` result, Ctrl-C) keeps its
agent windows and its task directories, and the next run refuses to start while a
live agent pane of the earlier one is in the checkout (unless it is started with
`--reuse-idle-agents`, the last section). `--clean` lists that residue and, when
told to, closes the part that is provably this runner's own: the agents start
again with none of the context they had. It is not `git clean`: it never touches
the git checkout.

```bash
python3 scripts/pr_loop.py --clean                         # list, change nothing
python3 scripts/pr_loop.py --clean --yes                   # close the dead and idle panes
python3 scripts/pr_loop.py --clean --yes --include-busy    # and the busy ones
python3 scripts/pr_loop.py --clean --yes --remove-task-dirs
```

`--clean` takes `--checkout DIR` and `--repo` like a run (`--repo` only names the
repository in the message for a directory that is not a git work tree; the
checkout's `origin` is not read), and no PR numbers. Without `--yes` it changes
nothing and exits 0: it reads no GitHub (no `gh` call), and asks tmux only
`list-panes` and `capture-pane`. It reads the checkout's lock with a shared,
non-blocking `flock` on a read-only descriptor, which never creates the lock
file, and reports a lock another runner holds. `--include-busy` and
`--remove-task-dirs` without `--yes` are still a listing: every line says what the
same command with `--yes` would do (`would close`, `would remove`). `--yes`,
`--include-busy` and `--remove-task-dirs` without `--clean` are errors, and so is
`--dry-run` with `--clean`. `--yes` is the confirmation: nothing asks again.

With `--yes` it takes the checkout's lock for the whole run, so that no runner
starts or runs meanwhile, and it refuses with `pr-loop: another pr_loop runner is
using the checkout ...` and exit status 1 when another runner holds it. It never
builds the checkout the way a run does (that refuses on exactly the panes this is
for, and may fast-forward or switch the checkout). It closes one pane at a time,
each with `kill-pane` on its ID and never a window or a session, and says
`closed`, `left open` or `removed` where a listing says `would`.

### Which panes are the runner's

A pane is listed as the runner's only when ALL of these hold on one row of
`tmux list-panes -a`:

1. its session is exactly the one named for the checkout (not one whose name
   starts with it, and not the grouped twin of it that has no windows of its own);
2. its window is named `<PR>-draft`, `<PR>-ready` or `<N>-issue`;
3. it was started in the checkout itself: the real paths are equal (a
   subdirectory, or a sibling whose name starts the same, does not count);
4. its start command is `exec <absolute path>`, which is how the runner starts
   every agent and not how a window or a split you open is started;
5. the tmux server is the one that listed it: its PID and start time come from
   the same row, and are checked again right before the pane is closed.

Anything else that would stop the next run (the `-eink` twin of the session, a
session of the older `pilot-pr-<PR>-<phase>-<hex>` names, a checkout that was
moved, a window you renamed, a window or a split you opened) is listed as `not
the runner's` and left alone. Close it yourself with `tmux kill-pane -t %N`.

### Dead, idle, busy

A dead pane (`remain-on-exit` kept it after its agent exited) is closed with
`--yes`. An alive pane is **idle** only when ALL of these hold: its foreground
command is not a shell and not empty; it is not in copy mode; the agent's input
prompt is among the last six of the last 16 non-blank lines of its screen, with
no numbered choice and no `to interrupt` anywhere in those 16 (the runner's own
wait for a prompt looks for `esc to interrupt` only at the end of a line); and
two reads of its screen, at least a second apart, are the same. Anything else
is **busy** and the line says why (`copy-mode`, `unknown: ...`, `asking`,
`working`, `the screen is still changing`). Busy panes are closed only with
`--include-busy`, because that discards the agent's work.

What it cannot know: it reads the screen's text, and agents differ. An agent that
shows no `to interrupt` and prints nothing for a second while it works would be
read as idle. Read the listing before you pass `--yes`; the screen lines in it
(the last three non-blank lines of each pane, cut to 120 characters) are whatever
the agent displayed, so do not paste a listing into GitHub or a chat.

### Closing, one pane at a time

Right before each pane is closed it is listed and read again: it must still be on
the same tmux server and still satisfy the five conditions with the same session,
window, start directory and start command; its process must be the one that was
listed (a pane started again with `respawn-pane` is not closed), and a pane that
was dead must not have come alive; it is read again and must still be dead, idle,
or busy with `--include-busy`. The last read is the one that is sent with
`kill-pane`: it shows the pane's dead flag, copy mode, foreground command and
process, and they must be the ones the decision to close it rested on. For a pane
judged idle the decision rested on its screen as well: the same read captures the
screen again first, and it must be the same text, byte for byte, as the screen the
pane was judged idle on (not merely a screen that still looks like a prompt: text
typed at the prompt is a different screen). An agent that starts working keeps its
process, its foreground command and its mode, so only the screen shows it; busy
panes are closed only with `--include-busy`, and with that flag no screen is part
of the decision (a busy pane is closed whatever it shows). A pane that was started
again (a new process), put in copy mode, given another foreground command or, if it
was idle, shows another screen in the meantime is `left open: it changed right
before it was to be closed`, is not counted as closed, and still keeps the next run
from starting. `can't find pane` and a server that is gone count as closed; a pane ID
that another tmux server answers for is left open. It never closes the pane the
command runs in (`$TMUX_PANE` on the same server) nor a pane whose process is
above the command's own (read from `/proc`; where it cannot be read, only dead
panes are closed).

The listing says what goes with a pane: the window when it is the window's last
pane; the session when it is the session's last pane, which detaches a client
attached to it; and every session grouped with that one, which has no windows of
its own and ends with it. The last pane of a session that has a grouped twin is
closed with `--yes`, with that said on its line.

### Task directories

Every directory named like a nonce (32 hex digits) under the checkout's task
directory is listed, oldest first, with what it names (its PR and phase, or `Issue
#<n> issue` for a run given Issues), its age (the time of its `task.json`) and the
result the skill published (`none` when there is none).
Task directories are evidence of what was dispatched and are kept unless
`--remove-task-dirs` is given with `--yes`. A directory is then removed only when
ALL of these hold: the lock is held by this run; after the pane step no live pane
of the runner's and no pane in the way is left (otherwise none is removed, and
the line says which pane); it is a real directory owned by you, reached without
following a symlink; its `task.json` parses and names the directory's own nonce;
and it holds nothing but `task.json` and `result.json`. The removal is the
unlinking of those two files and one `rmdir`, never a recursive delete. A stray
file (a `tmp*` left by an interrupted write of the result), any other name, the
evidence under `.pr-ready/`, and an older layout's directories are reported or
ignored and never removed.

### What it prints

The first line names the checkout, the session and the tmux socket. Next come
a line about the checkout's lock, when another runner holds it, and about
uncommitted work or a git operation in progress in the checkout (reported, never
touched); then a line for each pane of the runner's, with the last lines of its
screen after `  | `, a line for each pane in the way, a line for each task
directory, and a summary. With no tmux server running it prints tmux's own line
instead of panes. Exit status 0 for a finished listing or run (a pane left open
by a rule is not an error), 1 with `pr-loop: <reason>` on stderr when it cannot
go on (a held lock, a tmux failure, a listing it cannot read), 2 for a wrong
command line.

```text
Residue of earlier runs in <checkout> (tmux session <session> on <socket>):
pane %N window <PR>-<phase>: dead, <command>; would close: it is dead
pane %N window <PR>-<phase>: alive, idle (at its prompt), <command>; would close: it is idle
pane %N window <PR>-<phase>: alive, busy (<reason>), <command>; left open: it is busy; busy panes are closed only with --include-busy
pane %N window <PR>-<phase>: alive, idle (at its prompt), <command>; closed: it is idle; closing it ends window <PR>-<phase> and session <session>; an attached client is detached
not the runner's: pane %N (session <session>, window <window>) in <path>: left alone; the next run refuses because of it
task <nonce>: PR #<n> <phase>, <age> old, result <OUTCOME>; would remove: no pane of the runner is left and it holds only its task and result
task <nonce>: PR #<n> <phase>, <age> old, result <OUTCOME>; kept: task directories are removed only with --remove-task-dirs
would close <k> panes and remove <m> task directories; the next run would start
would close <k> panes and remove <m> task directories; the next run would still be refused (%N)
closed <k> panes and removed <m> task directories; the next run would start
```

The summary's last clause is about panes, uncommitted work and a git operation in
progress only: the next run can still refuse for another reason, such as an
`origin` that is not `--repo`. A second `--clean --yes` finds nothing more to do.

### Limits

`--clean` was verified on tmux 3.8 and on tmux 3.4. It closes a live pane only
where it can read `/proc` (Linux); elsewhere it closes dead panes. The read that
is sent with `kill-pane` (for an idle pane, its capture of the screen and then its
`display-message`) and the `kill-pane` itself are tmux commands, one after the
other (the runner never sends `if-shell`, which could make them one): what happens
to the pane in the milliseconds from the capture to the `kill-pane` is not covered,
so a pane that is started again, put in copy mode or started working in that gap
is still closed. tmux 3.4
records a `$` in a directory differently from 3.8, so a checkout whose path holds
one is not recognised there (its panes are listed as not the runner's), and it
does not quote a newline in a directory name, so a name made to look like a row
of the listing is read as one (3.8 quotes it). The start command of a split of
yours is told from the runner's by its text (`exec <absolute path>`), so a split
you started with exactly that command is taken for the runner's, and is closed
unless it is busy.

## `--reuse-idle-agents`: use the idle agents an earlier run left

`--clean` gets the next run going by closing what the stopped one left, and the
agents then start again with none of the context they had. `--reuse-idle-agents`
is the other way on: the run pastes its next task into the idle agent that is
still there.

```bash
python3 scripts/pr_loop.py 371 372 --repo kjelly/pilot --reuse-idle-agents
```

It is off by default, and without it nothing in this section happens: a live
agent pane in the checkout refuses the run, exactly as above, and no pane is
adopted. It goes with a run: `--clean --reuse-idle-agents` is an error (status 2), and so is
`--issue --reuse-idle-agents` (an Issue run does not reuse agents), and with `--dry-run` it has no effect (a dry run reads no tmux).

### What is adopted, and on what conditions

At startup, in the step where a run looks for the panes of an earlier run (before
it reads the origin, takes the checkout to the tip or starts anything), every live
pane that would refuse the run is looked at, and each of them must be reusable. A
pane is reusable only when ALL of these hold:

1. it is provably the runner's: the five conditions of `--clean` above, decided by
   the same function (`runners_own`) that decides what `--clean` lists as the
   runner's, so that the two cannot disagree;
2. it was started with exactly `exec <absolute path>` of the agent this run starts
   for that phase (`--draft-agent` for `<PR>-draft`, `--ready-agent` for
   `<PR>-ready`, found on `PATH` the way the run itself would start it). `--clean`
   accepts any absolute path; reuse does not: a pane started with another agent is
   not adopted, however much the rest says the runner's;
3. its PR is one of the PR numbers of this batch;
4. it is the only live pane with that window name that passes 1 and 2: two windows
   `7-draft` started with the agent are not reused, because it cannot be told which
   one is the agent (a dead pane of that name does not count);
5. it is not the pane the command itself runs in, and no process of it is above the
   command (read from `/proc`; where that cannot be read, or the pane's process is
   unknown, it cannot be told and the pane is refused);
6. it is idle by the strict read of `--clean` (Dead, idle, busy above): its
   foreground command is not a shell, it is not in copy mode, its screen shows the
   input prompt with no numbered choice and no `to interrupt` anywhere in the last
   16 non-blank lines, and two reads of the screen at least a second apart are the same. This
   is not the runner's own wait for a prompt, which looks for `esc to interrupt`
   only at the end of a line: a screen with the prompt and `Working (12s • esc to
   interrupt) · 3 background tasks` is a prompt to that wait and `working` to this.

Any other live pane in the checkout still refuses the run, before anything is
written, with the line of the refusal above and the reason: a pane of a PR that is
not in the batch, a busy agent, a shell, a window or a split you opened, a pane of
another session. The refusal names the first pane that cannot be reused and says
why, then points at `--clean`:

```text
pr-loop: agent pane %N (session <session>) is still running in <checkout> and cannot be reused: <reason>; inspect and close it before starting the runner again (python3 scripts/pr_loop.py --clean lists what an earlier run left)
```

The reasons are `it is not provably the runner's`, `it was started with <path>, not
with <path>, the <phase> agent of this run`, `the <phase> agent of this run cannot
be found, so it cannot be told whether the pane runs it`, `PR #N is not in this
batch`, `N live panes (...) are named <window> and started with that agent, and it
cannot be told which one is the agent`, `the command runs in this pane` or `the
command runs below this pane's process`, and `it is busy (<reason>)` with the reason `--clean` gives for a
busy pane (`working`, `asking`, `copy-mode`, `the screen is still changing`,
`unknown: ...`). Nothing is sent to any pane at this step: tmux is asked for the
listing and for the screens, and nothing else.

### At dispatch

The reserved panes are not used until the run reaches their PR and phase, in the
order of the batch: a pane left for a PR late in the list does not refuse an
earlier one. When the run needs the agent of a role (`<PR>-<phase>`) and no agent
of this run has that role, it adopts the reserved pane of that window, after the
checkout has been verified as before every dispatch:

- the panes are listed again, and the pane must still be that pane on the same tmux
  server (its ID alone is not enough: a server that exited and started again may
  give the same ID to another pane), with the same session, window, start
  directory, start command and process, and still pass 1 to 4 above. If it is gone
  or dead by now, the run starts a new agent for the role, as it always did (a
  dead pane stays where it is). If it is alive and changed, or no longer reusable,
  the run stops with nothing sent to it;
- it prints `PR #N <phase> agent: %<id> in window <PR>-<phase> of tmux session
  <session> (adopted from an earlier run)` in place of the line of a started agent,
  and sets `remain-on-exit` on the pane again, as for a started one;
- it waits for the prompt as for any agent and reads GitHub again, as before every
  dispatch, and then, before anything is written for the task, it lists the pane
  again and reads it by the strict read (6 above) once more: a pane that was idle
  at startup and is working now stops the run, with no task directory left behind;
- every dispatch writes a new task directory with a new nonce (`Checkout.verify()`
  has run first), so that the `result.json` of the earlier dispatch cannot answer
  this one;
- the paste itself is gated by the read that comes with it (the same one a started
  agent gets before its task, which for an agent the run started captures no
  screen): for the first task of an adopted agent that read must show the dead flag,
  copy mode, foreground command and process the idle decision rested on, and the
  same screen, byte for byte (it captures the screen first and then reads the
  fields), or nothing is loaded or pasted and the run stops. A pane that was put in
  copy mode, started again with `respawn-pane`, given another foreground command or
  started working (its process and foreground command do not change when it does;
  its screen does) between the decision and the paste gets nothing. This gate comes
  after the task directory is written, so a pane that fails it leaves that task
  directory behind (new nonce, no agent has seen it; `--clean --remove-task-dirs`
  removes it); the proof before it is what leaves nothing behind.

The later dispatches to that agent in the run (the PR going back to the same
phase) use the ordinary path. An adopted agent that was used goes to the end of its
PR or to its replacement like one the run started, and is closed like one: with
`kill-pane` on its ID, after the same check of the server, the pane only, so a
split you made in its window survives.

### What stays open

A reserved pane the run never asks for (its PR merged before it reached that role,
its role is never needed, or the run stops before its PR) is never closed by the
run. It stays open, and the next run without the flag refuses because of it, until
`--clean --yes` closes it or a run with the flag adopts it.

### Limits

- What an adopted agent keeps cannot be read from a pane, and is not covered: its
  conversation (which may be of an older HEAD of the PR: the Draft and Ready skills
  read GitHub again on every start, but the model keeps what it concluded), its
  mode (plan, accept edits), its model, its background tasks, and text you typed in
  its input without sending it (the strict read takes any text after the prompt
  for a placeholder).
- An adopted agent keeps the environment of the process an earlier run started,
  `SSH_AUTH_SOCK` included: the runner passes its own values only to a window it
  starts (above), so an agent started with an agent socket that is gone still has
  that old path. Close it with `--clean` instead when that matters.
- The read that comes with the paste (a capture of the screen and a
  `display-message`) and the paste are tmux commands, one after the other (the
  runner never sends `if-shell`, which could make them one): what happens to the
  pane in the milliseconds from the capture to the paste is not covered.
- The first paste into an agent the run itself started (not adopted) waits for the
  prompt with the lenient read and is not gated on a screen; neither is the `Enter`
  that follows any paste.
- The screens are told by their text, as for `--clean`; the tests use synthetic
  screens and no real `claude` or `codex` screen. An agent that shows no
  `to interrupt` and prints nothing for a second while it works would be read as
  idle.
- A pane that you started by hand with exactly `exec <agent path>` in a window
  named `<PR>-<phase>` in the checkout cannot be told from the runner's (as for
  `--clean`), and is adopted when it is idle.
- Panes of PRs that are not in the batch still refuse the run (it does not know
  what they were doing), and so does any pane that is not provably the runner's.
- `--reuse-idle-agents` was verified on tmux 3.8 only. tmux 3.4 shows a `$` in the
  agent's path differently in a pane's start command (as captured for `--clean`),
  so on 3.4 a pane started with such a path would not match the path of this run
  and would be refused, not adopted.
