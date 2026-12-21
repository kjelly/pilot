"""scripts/pr_loop.py `--issue`: a run given Issues (kjelly/pilot#487).

The runner starts the Issue skill (issue-to-pr) for each Issue, waits for the one result it publishes, drives the PR it hands
over to merge with `run_pr`, and only then starts the next Issue, from origin's tip. These tests drive the real
`Batch` and the real `Checkout` on real git (FakeEnv: a real clone of a real bare repository), the real `Agent` on the fake
tmux, and the real `observe` through the fake `gh`; time is a fake clock. What the Issue agent publishes goes through the real
result helper (`pr_loop_result.py --phase issue`), as the skill's does. The commits an Issue agent leaves behind (the branch, the
merge the train would land) are made with real git; the screens, pane states and PR views are SYNTHETIC (pr_loop_fakes.py).

Each new decision has a case that must pass beside the case that must stop it (AGENTS.md section 5.12): a classification, a
completion signal, a provenance condition and the refresh each fail a test when they are taken out (the negative controls are in
the change's commit message).
"""
import contextlib
import io
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT / "scripts"))
import pr_loop
import pr_loop_result as plr
import ready_signal as rs
from pr_loop_fakes import (HELPER_PATHS, ISSUE_SKILL_PATH, RESULT_CLI, FakeEnv, FakeTime, pr_view_json, ready_view,
                           signal_world)

EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
SCRIPT = ROOT / "scripts" / "pr_loop.py"
BUSY = "working (3s • esc to interrupt)"


class Flow(SimpleNamespace):
    """What an Issue agent's work leaves behind: `sha`, a commit on the local branch `branch` of the checkout (not checked out),
    PR number `number` for Issue `issue`; and `merge`, the commit the merge train would land for it, already among origin's
    objects but not yet on its `main`."""


class IssueCase(unittest.TestCase):
    """A `Batch` over Issues in one process: real Checkout, real Agent, fake tmux and gh, a fake clock."""

    def setUp(self):
        self.env = FakeEnv(self)
        self.clock = FakeTime(limit=100000)
        self.told = []
        for target, value in (("time", self.clock), ("tell", self.told.append)):
            patcher = patch.object(pr_loop, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    # ---- running ------------------------------------------------------------------------------------------------------
    def args(self, **overrides):
        values = dict(pr=[], issue=[11], dry_run=False, checkout=str(self.env.checkout), phase_timeout=100, startup_timeout=60,
                      max_actions=20, poll_interval=10, ready_agent="codex", draft_agent="claude", issue_agent="claude",
                      auto_draft=True, blocked_wait=False, blocked_quiet=60, ready_command="$pr-review-merge {pr}",
                      draft_command="/pr-ready {pr}", issue_command="/issue-to-pr {issue}", issue_timeout=1000,
                      reuse_idle_agents=False)
        values.update(overrides)
        return SimpleNamespace(**values)

    def batch(self, **overrides):
        batch = pr_loop.Batch(pr_loop.Repo.parse("acme/demo"), self.args(**overrides))
        self.addCleanup(lambda: batch.checkout and batch.checkout.release())
        return batch

    def run_batch(self, **overrides):
        batch = self.batch(**overrides)
        batch.run()
        return batch

    def stops(self, pattern, **overrides):
        with self.assertRaisesRegex(pr_loop.Stop, pattern) as caught:
            self.run_batch(**overrides)
        return str(caught.exception)

    def summary(self):
        """The lines of the summary the run printed, `Issue #N: ...` each (empty when it printed none)."""
        if "Issues:" not in self.told:
            return []
        return [line.strip() for line in self.told[self.told.index("Issues:") + 1:]]

    # ---- the facts an Issue agent leaves in the checkout --------------------------------------------------------------
    def git(self, *args):
        return self.env.git(*args, cwd=self.env.checkout)

    def flow(self, *, issue=11, number=7, branch=None, orphan=False, local=True):
        """A commit made the way an Issue agent's work is: on the tip the run started from (or on nothing, `orphan`), on a local
        branch of the checkout that is not checked out; and the merge commit the train would land, pushed to origin's objects
        but not to `main`."""
        branch = branch or f"issue/{issue}-fix"
        tip = self.env.remote_head
        if orphan:
            sha = self.git("commit-tree", EMPTY_TREE, "-m", "unrelated work")
        else:
            sha = self.git("commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "issue work")
        if local:
            self.git("branch", local if isinstance(local, str) else branch, sha)
        merge = self.git("commit-tree", f"{sha}^{{tree}}", "-p", tip, "-p", sha, "-m", "Merge PR")
        self.git("push", "-q", str(self.env.remote), f"{merge}:refs/heads/staged-merge")
        return Flow(issue=issue, number=number, branch=branch, sha=sha, merge=merge, tip=tip)

    def view(self, phase, flow, **fields):
        """The `gh pr view` document of the PR of `flow`, with the fields the provenance check reads."""
        if phase == "signed":
            view = ready_view(signal_world(flow.sha))
        else:
            view = pr_view_json(phase, number=flow.number, head=flow.sha)
        view.update(headRefName=flow.branch, baseRefName="main", isCrossRepository=False)
        view.update(fields)
        return view

    def issue_agent(self, pane, flow, outcome="READY_FOR_REVIEW", *, phase="signed", reason="synthetic", result=None, **view):
        """Script the Issue agent: on Enter it makes the PR what GitHub shows (`phase`: `signed` Ready, `ready` without the signal
        or `draft`) and publishes `outcome` through the real helper, naming the PR of `flow` (`result` adds or replaces fields)."""
        events = signal_world(flow.sha).s["events"] if phase == "signed" else []
        fields = {"outcome": outcome, "reason": reason, "pr": flow.number, "head": flow.sha}
        fields.update(result or {})
        self.env.set_pane(pane, enter=[{"gh": {"set_view": self.view(phase, flow, **view), "set_timeline": events},
                                        "result": fields}])

    def no_pr(self, pane, outcome, reason="synthetic", **result):
        """Script an Issue agent that publishes an outcome with no PR."""
        self.env.set_pane(pane, enter=[{"result": dict({"outcome": outcome, "reason": reason}, **result)}])

    def ready_agent(self, pane, flow):
        """Script the Ready agent: it enqueues the PR, which is then merged: origin's `main` is the merge commit."""
        queued, merged = pr_view_json("queued", head=flow.sha), pr_view_json("merged", head=flow.sha)
        self.env.set_pane(pane, enter=[{"gh": {"set_seq": [{"view": view} for view in (queued, queued, queued, merged)]},
                                        "remote_main": flow.merge,
                                        "result": {"outcome": "ENQUEUED", "reason": "queued for the train"}}])

    def draft_agent(self, pane, flow):
        """Script the Draft agent: the gate marks the PR Ready and signs it."""
        events = signal_world(flow.sha).s["events"]
        self.env.set_pane(pane, enter=[{"gh": {"set_view": self.view("signed", flow), "set_timeline": events},
                                        "result": {"outcome": "READY", "reason": "gate passed"}}])

    # ---- what happened ------------------------------------------------------------------------------------------------
    def calls(self):
        return [call["argv"] for call in self.env.tmux()["log"]]

    def windows(self):
        return [made["window"] for made in self.env.created()]

    def pastes(self):
        """`(prompt, task path)` of every text pasted into an agent, in order."""
        found = []
        for call in self.env.tmux()["log"]:
            if call["argv"][0] == "load-buffer":
                prompt, marker, rest = call["stdin"].partition(" --pr-loop-task=")
                self.assertEqual(" --pr-loop-task=", marker, call["stdin"])
                found.append((prompt, Path(json.JSONDecoder().raw_decode(rest)[0])))
        return found

    def task_of(self, path):
        return json.loads(Path(path).read_text())

    def kills(self):
        return self.env.tmux_calls("kill-pane")


# ---- the command line ------------------------------------------------------------------------------------------------------

class CommandLineTests(unittest.TestCase):
    """`--issue N` (repeatable) instead of PR numbers, the flags of its agent, and every refusal of a mixed or bad invocation."""

    def run_main(self, *argv):
        """`(exit status, stderr, the arguments the Batch got or None)` of `main()` for this command line, with a Batch that
        starts nothing."""
        seen = []

        class Capture:
            def __init__(self, repo, args):
                seen.append(args)

            def run(self):
                return None
        err = io.StringIO()
        with patch.object(sys, "argv", ["pr_loop.py", *argv]), patch.object(pr_loop, "Batch", Capture), \
             contextlib.redirect_stderr(err):
            try:
                status = pr_loop.main()
            except SystemExit as exc:
                status = exc.code
        return status, err.getvalue(), (seen[0] if seen else None)

    def refused(self, *argv):
        status, err, seen = self.run_main(*argv)
        self.assertEqual((2, None), (status, seen), err)
        return err

    def test_issues_are_repeated_in_order_and_the_agent_flags_have_their_defaults(self):
        status, err, args = self.run_main("--issue", "11", "--issue", "12", "--repo", "acme/demo")
        self.assertEqual((0, ""), (status, err))
        self.assertEqual(([11, 12], [], "claude", "/issue-to-pr {issue}", 43200), (
            args.issue, args.pr, args.issue_agent, args.issue_command, args.issue_timeout))
        self.assertEqual(43200, pr_loop.ISSUE_TIMEOUT)

    def test_the_agent_command_and_timeout_can_be_chosen(self):
        _, _, args = self.run_main("--issue", "11", "--issue-agent", "/opt/agent", "--issue-command", "/work {issue} now",
                                   "--issue-timeout", "90")
        self.assertEqual(("/opt/agent", "/work {issue} now", 90.0), (args.issue_agent, args.issue_command, args.issue_timeout))

    def test_pr_numbers_and_issues_do_not_mix(self):
        self.assertIn("PR numbers and --issue go in separate runs", self.refused("7", "--issue", "11"))
        self.assertIn("PR numbers and --issue go in separate runs", self.refused("--issue", "11", "7", "8"))

    def test_the_pr_mode_is_as_it_was_and_still_has_no_issues(self):
        status, err, args = self.run_main("7", "8", "--repo", "acme/demo")
        self.assertEqual((0, "", [7, 8], None), (status, err, args.pr, args.issue))
        self.assertIn("the following arguments are required: PR", self.refused())
        self.assertIn("PR numbers must be positive and unique, and --max-actions must be positive", self.refused("7", "7"))
        self.assertIn("PR numbers must be positive and unique, and --max-actions must be positive", self.refused("0"))

    def test_an_issue_number_must_be_a_positive_unique_integer(self):
        for argv in (("--issue", "0"), ("--issue", "-3"), ("--issue", "11", "--issue", "11")):
            with self.subTest(argv=argv):
                self.assertIn("--issue numbers must be positive and unique", self.refused(*argv))
        self.assertIn("invalid int value: 'abc'", self.refused("--issue", "abc"))
        self.assertIn("invalid int value", self.refused("--issue", "1.5"))

    def test_the_issue_command_must_be_one_printable_line_with_the_issue_in_it(self):
        self.assertIn("--issue-command must contain {issue}", self.refused("--issue", "11", "--issue-command", "/issue-to-pr"))
        self.assertIn("--issue-command must contain {issue}", self.refused("--issue", "11", "--issue-command", "/x {pr}"))
        for command in ("", "   ", "/x {issue}\n/y", "/x\t{issue}"):
            with self.subTest(command=command):
                self.assertIn("agent commands must be nonempty single lines",
                              self.refused("--issue", "11", "--issue-command", command))
        for flag in ("--draft-command", "--ready-command"):
            self.assertIn("agent commands must be nonempty single lines", self.refused("--issue", "11", flag, ""))
        self.assertEqual(0, self.run_main("--issue", "11", "--issue-command", "/x {issue} {issue}")[0],
                         "control: a command that holds {issue} twice is fine")

    def test_the_issue_timeout_must_be_positive_seconds(self):
        for value in ("0", "-1", "nan", "inf", "x"):
            with self.subTest(value=value):
                self.assertIn("--issue-timeout", self.refused("--issue", "11", "--issue-timeout", value))

    def test_clean_takes_no_issues_and_still_says_what_it_said_about_prs(self):
        self.assertIn("--clean takes no --issue", self.refused("--clean", "--issue", "11"))
        self.assertIn("--clean takes no PR numbers and no --dry-run: without --yes it only lists",
                      self.refused("--clean", "7"))

    def test_the_reuse_of_idle_agents_does_not_go_with_issues_and_does_with_prs(self):
        for argv in (("--issue", "11", "--reuse-idle-agents"), ("--reuse-idle-agents", "--issue", "11", "--issue", "12")):
            with self.subTest(argv=argv):
                err = self.refused(*argv)
                self.assertIn("--reuse-idle-agents does not go with --issue", err)
                self.assertIn("does not adopt the ones an earlier run left", err)
        status, err, args = self.run_main("7", "--reuse-idle-agents")  # the control: the flag is fine in a PR run
        self.assertEqual((0, "", True), (status, err, args.reuse_idle_agents))

    def test_clean_takes_neither_issues_nor_the_reuse_of_agents_and_says_which(self):
        self.assertIn("--clean takes no --issue", self.refused("--clean", "--issue", "11"))
        self.assertIn("--reuse-idle-agents goes with a run, not with --clean", self.refused("--clean", "--reuse-idle-agents"))
        err = self.refused("--clean", "--issue", "11", "--reuse-idle-agents")
        self.assertIn("--clean takes no --issue", err, "the first wrong thing is the one said")

    def test_a_batch_given_issues_and_the_reuse_of_agents_stops_before_anything_is_read_or_written(self):
        # The command line refuses the pair; a Batch built some other way must not adopt in an Issue run either.
        batch = pr_loop.Batch(pr_loop.Repo.parse("acme/demo"),
                              SimpleNamespace(pr=[], issue=[11], dry_run=False, reuse_idle_agents=True))
        with self.assertRaisesRegex(pr_loop.Stop, "--reuse-idle-agents does not go with --issue"):
            batch.run()
        self.assertIsNone(batch.checkout, "refused before the checkout was inspected")

    def test_help_names_the_new_flags(self):
        done = subprocess.run([sys.executable, "-B", str(SCRIPT), "--help"], capture_output=True, text=True, timeout=60)
        text = " ".join(done.stdout.split())
        for phrase in ("--issue N", "--issue-agent ISSUE_AGENT", "--issue-command ISSUE_COMMAND", "--issue-timeout ISSUE_TIMEOUT",
                       "(default: /issue-to-pr {issue})", "(default: 43200)"):
            self.assertIn(phrase, text)

    def test_the_issue_never_reaches_the_command_except_as_an_integer(self):
        # `--issue` is an int, so no text of an Issue (or of the command line) is in the paste: the one place a number goes is
        # `str(int)` into the template
        self.assertIn("invalid int value", self.refused("--issue", "11; touch /tmp/x"))
        self.assertIn("invalid int value", self.refused("--issue", "$(id)"))


# ---- the checkout: refresh, contains, local_branch and what the task records ----------------------------------------------

class CheckoutCase(unittest.TestCase):
    repo = pr_loop.Repo.parse("acme/demo")

    def setUp(self):
        self.env = FakeEnv(self)
        self.told = []
        patcher = patch.object(pr_loop, "tell", self.told.append)
        patcher.start()
        self.addCleanup(patcher.stop)

    def checkout(self, **options):
        checkout = pr_loop.Checkout(self.repo, str(self.env.checkout), **options)
        self.addCleanup(checkout.release)
        return checkout

    def git(self, *args):
        return self.env.git(*args, cwd=self.env.checkout)


class IssueTaskTests(CheckoutCase):
    def test_the_task_names_the_repository_the_issue_and_where_the_checkout_is_and_nothing_else(self):
        checkout = self.checkout(issue_mode=True)
        path, task = checkout.issue_task(self.repo, 11)
        self.assertEqual({"version": 1, "repo": "acme/demo", "issue": 11, "phase": "issue", "nonce": path.parent.name,
                          "base_branch": "main", "base_sha": self.env.remote_head}, task)
        self.assertEqual(task, json.loads(path.read_text()))
        self.assertEqual(plr.ISSUE_TASK_KEYS, set(task))
        self.assertTrue(plr.valid_issue_task(task))
        self.assertEqual(plr.load_issue_task(path, "acme/demo", 11), task, "the helper binds the task the runner wrote")
        self.assertEqual(checkout.path / ".pr-loop", path.parent.parent)

    def test_each_task_is_a_directory_of_its_own_and_the_pr_task_is_as_it_was(self):
        checkout = self.checkout(issue_mode=True)
        first, _ = checkout.issue_task(self.repo, 11)
        second, _ = checkout.issue_task(self.repo, 11)
        self.assertNotEqual(first, second)
        path, task = checkout.task(self.repo, 7, "ready", "a" * 40)
        self.assertEqual({"version", "repo", "pr", "phase", "nonce", "start_head"}, set(task), "the PR task keeps its keys")
        self.assertEqual(list(task), ["version", "repo", "pr", "phase", "nonce", "start_head"], "and their order")

    def test_the_task_records_the_commit_the_checkout_is_at_after_a_refresh(self):
        checkout = self.checkout(issue_mode=True)
        old = self.env.remote_head
        new = self.env.advance_remote()
        checkout.refresh()
        _, task = checkout.issue_task(self.repo, 12)
        self.assertEqual((new, "main"), (task["base_sha"], task["base_branch"]))
        self.assertNotEqual(old, task["base_sha"])


class RefreshTests(CheckoutCase):
    """`Checkout.refresh`: between two Issues, the startup fast-forward again, with its own refusals."""

    def test_a_checkout_behind_origin_is_fast_forwarded_to_exactly_the_tip_origin_reports(self):
        checkout = self.checkout(issue_mode=True)
        old = checkout.head
        new = self.env.advance_remote()
        checkout.refresh()
        self.assertEqual((new, new), (checkout.head, self.git("rev-parse", "HEAD")))
        self.assertEqual("main", self.git("symbolic-ref", "--short", "HEAD"))
        self.assertEqual("", self.git("status", "--porcelain=v1", "--untracked-files=all"))
        self.assertIn(f"Fast-forwarded main from {old[:12]} to {new[:12]}, origin's tip", self.told)
        self.assertEqual([(old, new)], checkout.refreshed)
        self.assertIsNone(checkout.forwarded, "the startup's own record is what it was")

    def test_a_checkout_at_the_tip_is_left_alone_and_says_nothing(self):
        checkout = self.checkout(issue_mode=True)
        before = len(self.told)
        checkout.refresh()
        self.assertEqual((self.env.remote_head, [], before), (checkout.head, checkout.refreshed, len(self.told)))

    def test_the_startup_fast_forward_stays_recorded_beside_the_refreshes(self):
        first = self.env.advance_remote("one.txt")
        checkout = self.checkout(issue_mode=True)
        self.assertEqual((first, True), (checkout.head, checkout.forwarded is not None))
        started = checkout.forwarded
        second = self.env.advance_remote("two.txt")
        checkout.refresh()
        self.assertEqual((started, [(first, second)]), (checkout.forwarded, checkout.refreshed))
        checkout.finish()
        kept = [line for line in self.told if line.startswith("Kept:")]
        self.assertEqual(1, len(kept))
        self.assertIn("only by fast-forwarding main from", kept[0])
        self.assertIn(f"Between Issues it fast-forwarded main 1 time(s), from {first[:12]} to {second[:12]}.", kept[0])

    def test_a_refresh_that_changed_nothing_adds_nothing_to_what_the_end_of_the_run_says(self):
        checkout = self.checkout(issue_mode=True)
        checkout.refresh()
        checkout.finish()
        self.assertNotIn("Between Issues", " ".join(self.told))

    def test_a_checkout_that_is_ahead_or_has_diverged_is_refused_as_at_startup(self):
        checkout = self.checkout(issue_mode=True)
        (self.env.checkout / "mine.txt").write_text("x\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "mine")
        # no longer where the run put it: `verify` says so first, whatever origin did
        with self.assertRaisesRegex(pr_loop.Stop, "is no longer on main at"):
            checkout.refresh()
        # a checkout that was at the tip and whose branch the *run* moved is not the case: build the cases `check_tip` judges
        self.git("reset", "-q", "--hard", checkout.head)
        local = self.git("rev-parse", "HEAD")
        self.env.advance_remote()
        self.git("fetch", "-q", "origin")
        self.git("commit", "-q", "--allow-empty", "-m", "mine again")
        checkout.head = self.git("rev-parse", "HEAD")  # the run is at what it has: now the branch has what origin lacks
        with self.assertRaisesRegex(pr_loop.Stop, r"have diverged \(each has commits the other does not have\)"):
            checkout.refresh()
        self.assertEqual(local, self.git("rev-parse", "HEAD~1"), "and nothing was moved")

    def test_a_dirty_checkout_or_one_off_its_branch_is_a_stop_that_dispatches_nothing(self):
        checkout = self.checkout(issue_mode=True)
        (self.env.checkout / "stray.txt").write_text("x")
        with self.assertRaisesRegex(pr_loop.Stop, r"uncommitted changes or untracked files \(1 paths, e\.g\. stray\.txt\)"):
            checkout.refresh()
        (self.env.checkout / "stray.txt").unlink()
        self.git("switch", "-q", "-c", "other")
        with self.assertRaisesRegex(pr_loop.Stop, r"is no longer on main at .* \(now other at "):
            checkout.refresh()
        self.assertEqual([], checkout.refreshed)

    def test_a_default_branch_that_origin_now_calls_something_else_is_a_stop(self):
        checkout = self.checkout(issue_mode=True)
        self.env.git("symbolic-ref", "HEAD", "refs/heads/trunk", cwd=self.env.remote)
        self.env.git("branch", "trunk", "main", cwd=self.env.remote)
        with self.assertRaisesRegex(pr_loop.Stop, r"origin's default branch is now trunk, not main"):
            checkout.refresh()

    def test_a_tip_that_lost_what_the_issue_phase_needs_is_refused_before_anything_is_moved(self):
        checkout = self.checkout(issue_mode=True)
        old = checkout.head
        work = self.env.root / "work"
        text = (work / ISSUE_SKILL_PATH).read_text()
        (work / ISSUE_SKILL_PATH).write_text(text.replace(plr.ISSUE_PHASE_MARKER, "an-old-marker"))
        self.env.git("add", "-A", cwd=work)
        self.env.git("commit", "-q", "-m", "an older skill", cwd=work)
        self.env.git("push", "-q", str(self.env.remote), "main", cwd=work)
        with self.assertRaisesRegex(pr_loop.Stop, r"lacks the Issue skill's support for --pr-loop-task"):
            checkout.refresh()
        self.assertEqual((old, old), (checkout.head, self.git("rev-parse", "HEAD")), "the checkout was not moved")

    def test_an_interrupt_while_it_is_fast_forwarding_says_what_to_check(self):
        checkout = self.checkout(issue_mode=True)
        self.env.advance_remote()

        def interrupted(*args, **kwargs):
            raise KeyboardInterrupt
        with patch.object(pr_loop, "git_change", interrupted):
            with self.assertRaises(pr_loop.ForwardInterrupted) as caught:
                checkout.refresh()
        text = caught.exception.text
        self.assertIn("Interrupted while fast-forwarding main in", text)
        self.assertIn("check it with git status before the next run", text)
        self.assertIn(checkout.session, text)

    def test_an_interrupt_before_anything_was_written_is_just_an_interrupt(self):
        checkout = self.checkout(issue_mode=True)
        with patch.object(checkout, "origin_head", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt) as caught:
                checkout.refresh()
        self.assertNotIsInstance(caught.exception, pr_loop.ForwardInterrupted)

    def test_it_is_for_an_issue_run_only_in_what_it_requires_of_the_tip(self):
        # the same remote, a tip without the Issue phase: a PR run accepts it, an Issue run refuses it
        self.env.make_remote({HELPER_PATHS[0]: "x = 1\n", HELPER_PATHS[1]: "y = 2\n"})
        self.env.make_checkout()
        self.checkout().release()
        with self.assertRaisesRegex(pr_loop.Stop, r"lacks the issue phase of the result helper"):
            self.checkout(issue_mode=True)


class ContainsAndLocalBranchTests(CheckoutCase):
    def test_contains_is_ancestry_of_what_the_checkout_has(self):
        checkout = self.checkout(issue_mode=True)
        tip = checkout.head
        child = self.git("commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "child")
        orphan = self.git("commit-tree", EMPTY_TREE, "-m", "orphan")
        self.assertTrue(checkout.contains(tip, child))
        self.assertTrue(checkout.contains(tip, tip), "a commit is in its own history")
        self.assertFalse(checkout.contains(child, tip))
        self.assertFalse(checkout.contains(orphan, child))
        self.assertFalse(checkout.contains("1" * 40, child), "a commit the checkout does not have is not contained")
        self.assertTrue(checkout.contains(tip), "by default, of what the run is at")

    def test_local_branch_is_where_the_branch_is_and_refuses_a_name_git_would_not(self):
        checkout = self.checkout(issue_mode=True)
        tip = checkout.head
        child = self.git("commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "child")
        self.git("branch", "issue/11-fix", child)
        self.assertEqual(child, checkout.local_branch("issue/11-fix"))
        self.assertEqual(tip, checkout.local_branch("main"))
        for name in ("issue/12-fix", "", "issue/11-fix/", "a..b", "x y", "issue/11-fix^", "@{-1}", "-x", "a~1", "a:b"):
            with self.subTest(name=name):
                self.assertIsNone(checkout.local_branch(name))
        self.git("tag", "issue-11-tag", child)
        self.assertIsNone(checkout.local_branch("issue-11-tag"), "a tag of that name is not a branch")


# ---- the capability of the default branch ----------------------------------------------------------------------------------

class ProgramCase(unittest.TestCase):
    """One real `python3 scripts/pr_loop.py` process per run; time is real (small intervals), everything else fake."""

    def setUp(self):
        self.env = FakeEnv(self)

    def run_program(self, *extra, cwd=None):
        argv = [sys.executable, "-B", str(SCRIPT), "--repo", "acme/demo", "--poll-interval", "0.01", "--startup-timeout", "2",
                "--blocked-quiet", "0.05", *extra]
        return subprocess.run(argv, capture_output=True, text=True, timeout=120, cwd=cwd or self.env.checkout)


class CapabilityTests(ProgramCase):
    """An Issue run refuses a default branch that cannot run the Issue phase, before it reads GitHub or starts an agent; a run
    given PRs does not ask."""

    def remote_with(self, *, helper=True, skill=True, marker=plr.ISSUE_PHASE_MARKER):
        files = {HELPER_PATHS[0]: RESULT_CLI.read_text() if helper else RESULT_CLI.read_text().replace(plr.ISSUE_PHASE_MARKER, "x"),
                 HELPER_PATHS[1]: (ROOT / HELPER_PATHS[1]).read_text()}
        if skill is not None:
            files[ISSUE_SKILL_PATH] = f"# the skill\n{marker}\n" if skill else "# the skill\nno such marker\n"
        self.env.make_remote(files)
        self.env.make_checkout()

    def refused(self, *argv):
        proc = self.run_program(*argv)
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        # (a dry run reports what it would do for each Issue before it reports the refusal of the checkout, as it does for PRs)
        self.assertEqual(any(arg == "--dry-run" for arg in argv), proc.stdout.startswith("Issue #11: would run"), proc.stdout)
        self.assertEqual(([], []), (self.env.gh_calls(), [call for call in self.env.tmux_calls() if call[0] != "list-panes"]),
                         "refused before GitHub was read or an agent started")
        return proc.stderr

    def test_a_tip_with_both_is_accepted_by_an_issue_run(self):
        self.remote_with()
        proc = self.run_program("--issue", "11", "--dry-run")
        self.assertEqual((0, ""), (proc.returncode, proc.stderr))
        self.assertIn("Checkout:", proc.stdout)

    def test_a_result_helper_without_the_issue_phase_is_refused_and_so_is_a_dry_run(self):
        self.remote_with(helper=False)
        for argv in (("--issue", "11"), ("--issue", "11", "--dry-run")):
            with self.subTest(argv=argv):
                self.assertRegex(self.refused(*argv), r"^pr-loop: origin's default branch main at \w{12} lacks the issue phase "
                                                      r"of the result helper \(\.agents/skills/_shared/scripts/pr_loop_result\.py "
                                                      rf"does not say {plr.ISSUE_PHASE_MARKER}\); an Issue agent could not report, "
                                                      r"or the runner could not read it\n$")

    def test_a_skill_that_does_not_say_it_supports_the_task_is_refused(self):
        self.remote_with(skill=False)
        self.assertRegex(self.refused("--issue", "11"), r"lacks the Issue skill's support for --pr-loop-task "
                                                        r"\(\.agents/skills/issue-to-pr/SKILL\.md does not say "
                                                        rf"{plr.ISSUE_PHASE_MARKER}\)")

    def test_a_default_branch_without_the_skill_at_all_is_refused(self):
        self.remote_with(skill=None)
        self.assertRegex(self.refused("--issue", "11"), r"lacks the Issue skill's support for --pr-loop-task")

    def test_a_run_given_prs_does_not_ask_for_the_issue_phase_at_all(self):
        for kwargs in (dict(helper=False), dict(skill=False), dict(skill=None)):
            with self.subTest(kwargs=kwargs):
                self.remote_with(**kwargs)
                self.env.reset_tmux()
                proc = self.run_program("7", "--dry-run")
                self.assertEqual((0, ""), (proc.returncode, proc.stderr))
                self.assertIn("Checkout:", proc.stdout)


# ---- the result of an Issue agent -----------------------------------------------------------------------------------------

class ResultTests(IssueCase):
    """What the runner does with the one result a skill publishes: a result of this task is read, any other is a Stop that names
    the Issue and the reason, and the agent's window stays open."""

    def stops_on(self, result, pattern):
        """The run stops with a message that starts `Issue #11: `, names the reason, and leaves the agent's window open."""
        self.no_pr("%1", "INVALID", **result)
        message = self.stops(pattern)
        self.assertTrue(message.startswith("Issue #11: "), message)
        self.assertEqual([], self.kills(), "a stop closes no pane")
        self.assertEqual({pr_loop.session_name(self.env.checkout): ["11-issue"]}, self.env.live())
        self.assertEqual(["Issue #11: stopped: " + message.removeprefix("Issue #11: ")], self.summary())
        return message

    def test_a_valid_result_of_this_task_is_accepted_and_recorded(self):
        self.no_pr("%1", "INVALID", reason="every claim was refuted")
        self.run_batch()
        self.assertEqual(["Issue #11: skipped INVALID: every claim was refuted"], self.summary())
        self.assertEqual([0], [done["rc"] for done in self.env.tmux()["cli"]])

    def test_a_result_of_another_dispatch_is_refused(self):
        for case, tamper in (("another nonce", {"nonce": "f" * 32}), ("another Issue", {"issue": 12}),
                             ("another repository", {"repo": "acme/other"}), ("another phase", {"phase": "ready"}),
                             ("another base commit", {"base_sha": "e" * 40}), ("another base branch", {"base_branch": "trunk"})):
            with self.subTest(case=case):
                self.setUp()
                self.stops_on({"tamper": {"set": tamper}}, "skill result does not belong to this dispatch")

    def test_a_result_of_a_pr_phase_is_refused_as_not_this_dispatchs(self):
        pr_phase = {"set": {"phase": "ready", "pr": 7, "start_head": "a" * 40, "head_sha": "a" * 40, "wait_kind": "",
                            "person_handoff": False, "outcome": "ENQUEUED"},
                    "drop": ["issue", "base_branch", "base_sha", "umbrella", "members"]}
        self.stops_on({"tamper": pr_phase}, "skill result does not belong to this dispatch")

    def test_a_result_that_is_not_valid_is_refused_with_the_reason(self):
        for case, tamper, reason in (
                ("an extra key", {"set": {"extra": 1}}, "the result does not have exactly the documented keys"),
                ("a missing key", {"drop": ["members"]}, "the result does not have exactly the documented keys"),
                ("an outcome of a PR phase", {"set": {"outcome": "ENQUEUED"}}, "the outcome is not one of an Issue run's"),
                ("a handoff without its PR", {"set": {"outcome": "READY_FOR_REVIEW"}}, "READY_FOR_REVIEW needs the PR it handed"),
                ("a PR the outcome must not carry", {"set": {"pr": 7, "head_sha": "a" * 40}}, "INVALID must not carry a PR"),
                ("a head that is not a SHA", {"set": {"pr": 7, "head_sha": "abc", "outcome": "BLOCKED"}},
                 "head_sha is not a full lowercase SHA"),
                ("a reason that is not a line", {"set": {"reason": "two\nlines"}}, "the reason is not one printable line"),
                ("members without an umbrella", {"set": {"members": [12]}}, "members are only for an umbrella")):
            with self.subTest(case=case):
                self.setUp()
                self.stops_on({"tamper": tamper}, "invalid skill result: " + re.escape(reason))

    def test_a_result_that_is_not_json_or_is_too_large_is_refused(self):
        self.stops_on({"raw": "this is not json"}, "skill result is not valid JSON")
        self.setUp()
        self.stops_on({"raw": json.dumps({"pad": "x" * 5000})}, "skill result exceeded the size limit")
        self.setUp()
        self.stops_on({"raw": "[]"}, "skill result does not belong to this dispatch")

    def test_the_stop_is_at_the_first_such_result_and_no_next_issue_is_started(self):
        self.no_pr("%1", "INVALID", tamper={"set": {"issue": 12}})
        message = self.stops("does not belong", issue=[11, 12])
        self.assertTrue(message.startswith("Issue #11: "))
        self.assertEqual(["11-issue"], self.windows(), "no second agent")
        self.assertEqual(["Issue #11: stopped: skill result does not belong to this dispatch", "Issue #12: not started"],
                         self.summary())


class OutcomeTests(IssueCase):
    """What each outcome of the Issue skill makes the runner do: the group it is in (`pr_loop_result.issue_group`) decides."""

    def test_every_outcome_has_a_case_below(self):
        self.assertEqual(plr.ISSUE_OUTCOMES, set(self.HANDOFF) | set(self.SKIP) | set(self.STOP),
                         "a new outcome is not a new behaviour until it has a case here")

    # the GitHub state a handoff outcome is reported with, and what the runner starts for it
    HANDOFF = {"READY_FOR_REVIEW": ("signed", ["11-issue", "7-ready"]),
               "DRAFT_PR_CREATED": ("draft", ["11-issue", "7-draft", "7-ready"]),
               "DRAFT_CI_BLOCKED": ("draft", ["11-issue", "7-draft", "7-ready"]),
               "DRAFT_PENDING": ("draft", ["11-issue", "7-draft", "7-ready"]),
               "READY_UNVERIFIED": ("ready", ["11-issue"])}
    SKIP = {"INVALID": None, "NEEDS_DECISION": None, "EXISTING_WORK": None, "CLOSED": None, "EXISTING_PR": 9}
    STOP = {"BLOCKED": None}

    def test_a_handed_over_pr_is_driven_by_what_github_says_of_it(self):
        for outcome, (phase, windows) in self.HANDOFF.items():
            with self.subTest(outcome=outcome):
                self.setUp()
                self.env.reset_tmux()
                flow = self.flow()
                self.issue_agent("%1", flow, outcome, phase=phase)
                if phase == "draft":
                    self.draft_agent("%2", flow)
                    self.ready_agent("%3", flow)
                else:
                    self.ready_agent("%2", flow)
                if outcome == "READY_UNVERIFIED":
                    self.assertRegex(self.stops(r"PR #7 is Ready without a valid pr-ready-verified signal"),
                                     r"^Issue #11: PR #7: ")
                else:
                    self.run_batch()
                    self.assertEqual(["Issue #11: PR #7 merged"], self.summary())
                    self.assertEqual({}, self.env.live(), "all of it is closed when it is over")
                self.assertEqual(windows, self.windows())

    def test_an_issue_with_no_pr_to_drive_is_recorded_and_the_batch_goes_on(self):
        for outcome, pr in self.SKIP.items():
            with self.subTest(outcome=outcome):
                self.setUp()
                self.env.reset_tmux()
                result = {"reason": f"why {outcome}"}
                if pr:
                    result.update(pr=pr, head="c" * 40)
                self.no_pr("%1", outcome, **result)
                self.no_pr("%2", "INVALID", reason="and then the next")
                self.run_batch(issue=[11, 12])
                carried = f"; PR #{pr} is not driven" if pr else ""
                self.assertEqual([f"Issue #11: skipped {outcome}: why {outcome}{carried}",
                                  "Issue #12: skipped INVALID: and then the next"], self.summary())
                self.assertEqual(["11-issue", "12-issue"], self.windows(), "the next Issue was started")
                self.assertEqual([], [call for call in self.env.gh_calls() if call[:2] == ["pr", "view"]],
                                 "no PR was read, a reported one included: it is never driven")
                self.assertEqual({}, self.env.live())

    def test_blocked_stops_the_batch_names_the_issue_and_keeps_the_window(self):
        self.no_pr("%1", "BLOCKED", reason="the claim was lost")
        message = self.stops("the Issue agent reported BLOCKED: the claim was lost", issue=[11, 12])
        self.assertEqual("Issue #11: the Issue agent reported BLOCKED: the claim was lost", message)
        self.assertEqual(["11-issue"], self.windows(), "the next Issue was not started")
        self.assertEqual([], self.kills(), "and the window is kept")
        self.assertEqual({pr_loop.session_name(self.env.checkout): ["11-issue"]}, self.env.live())
        self.assertEqual(["Issue #11: stopped: the Issue agent reported BLOCKED: the claim was lost", "Issue #12: not started"],
                         self.summary())

    def test_blocked_with_a_pr_names_it_and_still_drives_nothing(self):
        flow = self.flow()
        self.issue_agent("%1", flow, "BLOCKED", reason="review would not converge")
        message = self.stops(r"the Issue agent reported BLOCKED \(PR #7\): review would not converge")
        self.assertEqual(["11-issue"], self.windows())
        self.assertEqual([], self.kills())
        self.assertTrue(message.startswith("Issue #11: "))

    def test_what_is_skipped_never_carries_a_pr_to_drive_even_when_it_is_named(self):
        # EXISTING_PR may name the PR that covers the Issue: reported, never driven (no provenance check, no dispatch)
        self.no_pr("%1", "EXISTING_PR", reason="an open PR covers it", pr=9, head="c" * 40)
        self.run_batch()
        self.assertEqual(["11-issue"], self.windows())
        self.assertEqual(["Issue #11: skipped EXISTING_PR: an open PR covers it; PR #9 is not driven"], self.summary())


class StopsNameTheIssueTests(IssueCase):
    """Whatever goes wrong inside an Issue is a Stop that starts with the Issue, and the run says what became of each."""

    def test_an_os_error_a_github_error_and_a_value_error_are_stops_that_name_the_issue(self):
        for error in (OSError("disk gone"), pr_loop.GitHubError("rate limited"), ValueError("not a number")):
            with self.subTest(error=type(error).__name__):
                self.setUp()
                with patch.object(pr_loop.Batch, "run_issue", side_effect=error):
                    message = self.stops(re.escape(str(error)), issue=[11, 12])
                self.assertEqual(f"Issue #11: {error}", message)
                self.assertEqual([f"Issue #11: stopped: {error}", "Issue #12: not started"], self.summary())

    def test_a_stop_inside_the_pr_phases_names_both_the_issue_and_the_pr(self):
        flow = self.flow()
        self.issue_agent("%1", flow, "DRAFT_PR_CREATED", phase="draft")
        message = self.stops("timed out in draft", phase_timeout=30)
        self.assertEqual("Issue #11: PR #7: timed out in draft", message)
        self.assertEqual(["Issue #11: stopped: PR #7: timed out in draft"], self.summary())


class HandoffGraceTests(IssueCase):
    """READ_FOR_REVIEW is reported a moment after the skill wrote the Ready signal; GitHub may not show it yet."""

    def scenario(self, unsigned_reads):
        flow = self.flow()
        signed = self.view("signed", flow)
        unsigned = self.view("ready", flow)
        events = signal_world(flow.sha).s["events"]
        # what the Issue agent's Enter sets is a Ready PR whose label is not there yet: it appears after `unsigned_reads` reads
        steps = [{"view": unsigned}] * unsigned_reads + [{"view": signed}]
        self.env.set_pane("%1", enter=[{"gh": {"set_seq": steps, "set_timeline": events},
                                        "result": {"outcome": "READY_FOR_REVIEW", "reason": "signed", "pr": 7, "head": flow.sha}}])
        self.ready_agent("%2", flow)
        return flow

    def pr_views(self):
        return [call for call in self.env.gh_calls() if call[:2] == ["pr", "view"]]

    def test_a_signal_that_shows_within_the_reads_is_waited_for(self):
        # reads: the provenance check (1), then the grace reads; the signal shows at the third of them
        self.scenario(unsigned_reads=3)
        self.run_batch()
        self.assertEqual(["Issue #11: PR #7 merged"], self.summary())
        self.assertEqual(["11-issue", "7-ready"], self.windows())
        self.assertEqual(2, len([line for line in self.told if "GitHub does not show a valid Ready signal yet" in line]))

    def test_a_signal_that_does_not_show_leaves_the_judgement_to_run_pr_after_the_bounded_reads(self):
        self.scenario(unsigned_reads=1000)
        message = self.stops(r"PR #7 is Ready without a valid pr-ready-verified signal")
        self.assertTrue(message.startswith("Issue #11: PR #7: "))
        self.assertEqual(["11-issue"], self.windows(), "nothing was dispatched for it")
        # the provenance read, READ_ATTEMPTS grace reads, and run_pr's two reads of an `unverified` PR: no more
        self.assertEqual(1 + pr_loop.READ_ATTEMPTS + pr_loop.STABLE_POLLS, len(self.pr_views()))

    def test_the_grace_is_for_a_ready_report_only(self):
        flow = self.flow()
        self.issue_agent("%1", flow, "DRAFT_PR_CREATED", phase="draft")
        self.draft_agent("%2", flow)
        self.ready_agent("%3", flow)
        self.run_batch()
        self.assertEqual([], [line for line in self.told if "does not show a valid Ready signal" in line])


# ---- completion --------------------------------------------------------------------------------------------------------

class CompletionTests(IssueCase):
    """What ends the wait for an Issue agent: the result file, and then the agent's return to its prompt (or its exit). An agent
    idle at its prompt without a result is not finished."""

    def test_a_result_published_while_the_agent_is_still_busy_hands_nothing_over_before_it_is_back_at_its_prompt(self):
        flow = self.flow()
        self.issue_agent("%1", flow)
        self.ready_agent("%2", flow)
        # the screens, one per read: the prompt at startup, then the agent is still writing its report, then it is back
        self.env.set_pane("%1", screens=["❯", BUSY, BUSY, BUSY, "❯"])
        self.run_batch()
        calls = self.calls()
        enter = next(i for i, call in enumerate(calls) if call[:1] == ["send-keys"] and call[-1] == "Enter")
        started = next(i for i, call in enumerate(calls) if call[:1] == ["new-window"])
        reads = [call for call in calls[enter:started] if call[0] == "capture-pane"]
        self.assertEqual(4, len(reads), "the agent was read until it showed its prompt, and only then was the PR handed on")
        self.assertEqual(["Issue #11: PR #7 merged"], self.summary())

    def test_an_agent_idle_at_its_prompt_with_no_result_is_not_finished_and_the_wait_ends_at_the_issue_timeout(self):
        start = self.clock.now
        message = self.stops(r"timed out after 300 seconds waiting for the Issue agent's result", issue_timeout=300)
        self.assertTrue(message.startswith("Issue #11: "))
        self.assertGreaterEqual(self.clock.now - start, 300)
        self.assertGreaterEqual(len(self.clock.sleeps), 29, "it polled for the whole time, at the poll interval")
        self.assertEqual(["11-issue"], self.windows())
        self.assertEqual([], self.kills())
        self.assertEqual(["Issue #11: stopped: timed out after 300 seconds waiting for the Issue agent's result"],
                         self.summary())

    def test_an_idle_issue_agent_is_said_once_and_the_wait_still_ends_at_the_issue_timeout(self):
        # SYNTHETIC screen: the prompt, unchanged, and no result. The runner says so after IDLE_NOTICE seconds and keeps waiting.
        self.stops(r"timed out after 900 seconds waiting for the Issue agent's result", issue_timeout=900)
        said = [line for line in self.told if "input prompt" in line]
        self.assertEqual(1, len(said), said)
        self.assertRegex(said[0], r"^Issue #11: the agent in %1 \(window 11-issue of tmux session \S+\) has been at its input "
                                  r"prompt, its screen unchanged, for 600 seconds while the runner waits for the result it has "
                                  r"not published; look at it if it lost its task or waits for you \(the runner keeps waiting\)$")
        sent = [call[0] for call in self.calls() if call[0] in ("load-buffer", "paste-buffer", "send-keys")]
        self.assertEqual(["load-buffer", "paste-buffer", "send-keys"], sent, "nothing but the task and its Enter reached the pane")

    def test_an_issue_agent_idle_for_less_than_the_notice_time_is_not_mentioned(self):
        self.stops(r"timed out after 300 seconds waiting for the Issue agent's result", issue_timeout=300)
        self.assertEqual([], [line for line in self.told if "input prompt" in line])

    def test_an_issue_agent_that_asks_is_said_once(self):
        self.env.set_pane("%1", screens=["❯", "synthetic: approve?\n❯ 1. Yes\n  2. No"])
        self.stops(r"timed out after 300 seconds waiting for the Issue agent's result", issue_timeout=300)
        said = [line for line in self.told if "numbered choice" in line]
        self.assertEqual(1, len(said), said)
        self.assertTrue(said[0].startswith("Issue #11: the agent in %1 (window 11-issue of tmux session "))

    def test_an_agent_that_exited_without_a_result_stops_the_run_after_two_reads_in_a_row(self):
        for status in ("1|0|claude", "0|0|bash"):
            with self.subTest(status=status):
                self.setUp()
                self.env.reset_tmux()
                # the reads of the pane: startup, the two of `submit`, then one per poll
                self.env.set_pane("%1", status=["0|0|claude"] * 3 + [status])
                start = self.clock.now
                message = self.stops("the Issue agent exited before publishing a result")
                self.assertEqual("Issue #11: the Issue agent exited before publishing a result", message)
                self.assertLess(self.clock.now - start, 100, "it did not wait for the timeout")
                self.assertEqual([], self.kills())
                self.assertEqual(["Issue #11: stopped: the Issue agent exited before publishing a result"], self.summary())

    def test_one_read_of_an_agent_that_is_gone_is_not_an_exit(self):
        # dead on one read, alive on the next, and so on: never two in a row, so the stop is the timeout and not an exit
        self.env.set_pane("%1", status=["0|0|claude"] * 3 + ["1|0|claude", "0|0|claude"] * 40 + ["0|0|claude"])
        message = self.stops(r"timed out after 100 seconds", issue_timeout=100)
        self.assertNotIn("exited", message)

    def test_an_agent_that_exits_after_publishing_its_result_is_accepted(self):
        flow = self.flow()
        self.issue_agent("%1", flow)
        self.ready_agent("%2", flow)
        enter = self.env.tmux()["panes"]["%1"]["enter"]
        enter[0]["status"] = ["1|0|claude"]  # the pane is dead from the moment it published
        self.env.set_pane("%1", enter=enter)
        self.run_batch()
        self.assertEqual(["Issue #11: PR #7 merged"], self.summary())
        self.assertIn(["kill-pane", "-t", "%1"], self.kills(), "its (dead) window is closed like any finished agent's")

    def test_an_exit_after_an_invalid_result_is_still_a_stop_on_the_result(self):
        self.no_pr("%1", "INVALID", tamper={"set": {"extra": 1}})
        enter = self.env.tmux()["panes"]["%1"]["enter"]
        enter[0]["status"] = ["1|0|claude"]
        self.env.set_pane("%1", enter=enter)
        self.stops("invalid skill result")

    def test_the_wait_for_the_prompt_after_a_result_is_bounded_by_the_phase_timeout(self):
        self.no_pr("%1", "INVALID")
        self.env.set_pane("%1", screens=["❯"] + [BUSY])
        message = self.stops("agent did not return to its input prompt in %1", phase_timeout=5)
        self.assertTrue(message.startswith("Issue #11: "))
        self.assertEqual([], self.kills())


# ---- provenance --------------------------------------------------------------------------------------------------------

class ProvenanceTests(IssueCase):
    """The PR an Issue agent hands over is acted on only when it is the one this run's Issue produced, in this checkout. Each
    condition is dropped alone: the run stops, nothing is dispatched for the PR, and the agent's window stays."""

    def refused(self, flow, pattern, *, view=None, report_head=None, umbrella=None, members=()):
        result = {}
        if report_head:
            result["head"] = report_head
        if umbrella:
            result.update(umbrella=umbrella, members=list(members))
        self.issue_agent("%1", flow, result=result, **(view or {}))
        self.ready_agent("%2", flow)
        message = self.stops(pattern)
        self.assertTrue(message.startswith("Issue #11: "), message)
        self.assertEqual(["11-issue"], self.windows(), "no agent was started for the PR")
        self.assertEqual([], self.kills(), "and the Issue agent's window stays")
        self.assertEqual({pr_loop.session_name(self.env.checkout): ["11-issue"]}, self.env.live())
        self.assertEqual([], [call for call in self.calls() if call[0] == "load-buffer"][1:], "nothing was pasted for the PR")
        self.assertEqual(["Issue #11: stopped: " + message.removeprefix("Issue #11: ")], self.summary())
        return message

    def test_the_pr_of_this_run_is_driven(self):
        # the control: every condition holds
        flow = self.flow()
        self.issue_agent("%1", flow)
        self.ready_agent("%2", flow)
        self.run_batch()
        self.assertEqual(["Issue #11: PR #7 merged"], self.summary())
        self.assertEqual(["11-issue", "7-ready"], self.windows())

    def test_a_pr_url_that_is_not_this_repositorys_is_refused(self):
        self.refused(self.flow(), "GitHub returned an unexpected PR URL", view=dict(url="https://example.com/acme/demo/pull/7"))
        self.setUp()
        self.refused(self.flow(), "GitHub returned an unexpected PR URL", view=dict(url="https://github.com/acme/other/pull/7"))

    def test_a_pr_from_a_fork_is_refused(self):
        self.refused(self.flow(), r"PR #7 is not from a branch of github\.com/acme/demo", view=dict(isCrossRepository=True))
        self.setUp()
        self.refused(self.flow(), "is not from a branch of", view=dict(isCrossRepository=None))  # absent counts as unknown

    def test_a_pr_to_another_base_than_the_task_started_from_is_refused(self):
        self.refused(self.flow(), r"PR #7 targets develop, not main, the branch this Issue started from",
                     view=dict(baseRefName="develop"))

    def test_a_branch_not_named_for_the_issue_is_refused(self):
        for name in ("feature/x", "issue/12-fix", "issue/111-fix", "fix/11-x", "issue/11", "ISSUE/11-fix", "issue/1-fix"):
            with self.subTest(branch=name):
                self.setUp()
                flow = self.flow(branch=name)
                self.refused(flow, r"PR #7 is from the branch .*, which is not named issue/11-\.\.\.")

    def test_a_branch_named_for_the_issue_is_what_a_pr_has_whatever_follows_the_number(self):
        for name in ("issue/11-x", "issue/11-fix-the-thing", "issue/11-a/b", "issue/11-修正"):
            with self.subTest(branch=name):
                self.setUp()
                self.env.reset_tmux()
                flow = self.flow(branch=name)
                self.issue_agent("%1", flow)
                self.ready_agent("%2", flow)
                self.run_batch()
                self.assertEqual(["Issue #11: PR #7 merged"], self.summary())

    def test_an_umbrella_names_the_branch_after_the_umbrella_not_the_issue(self):
        flow = self.flow(branch="issue/10-11-12-fix")
        self.issue_agent("%1", flow, result=dict(umbrella=10, members=[11, 12]))
        self.ready_agent("%2", flow)
        self.run_batch()
        self.assertEqual(["Issue #11: PR #7 merged"], self.summary())
        # the same branch is wrong for a result that names no umbrella (it must then start with `issue/11-`), and an umbrella
        # result with the Issue's own prefix is wrong
        self.setUp()
        self.refused(self.flow(branch="issue/10-11-12-fix"), r"is not named issue/11-\.\.\.")
        self.setUp()
        self.refused(self.flow(branch="issue/11-fix"), r"is not named issue/10-\.\.\.", umbrella=10, members=[11, 12])

    def test_a_pr_at_another_head_than_the_agent_reported_is_refused(self):
        flow = self.flow()
        self.refused(flow, r"PR #7 is at HEAD \w{12}, not at \w{12}, where the Issue agent reported it",
                     report_head="b" * 40)
        self.setUp()
        flow = self.flow()
        self.refused(flow, "is at HEAD", view=dict(headRefOid="c" * 40))

    def test_a_branch_that_is_not_in_this_checkout_or_is_somewhere_else_is_refused(self):
        self.refused(self.flow(local=False), r"the branch issue/11-fix is not in .*, not at \w{12}: the PR was not made in this "
                                             "run's checkout")
        self.setUp()
        flow = self.flow()
        self.git("branch", "-f", flow.branch, self.env.remote_head)  # the branch is there, at another commit
        self.refused(flow, rf"the branch issue/11-fix is at {flow.tip[:12]} in .*, not at {flow.sha[:12]}")

    def test_a_commit_that_does_not_come_from_where_the_issue_started_is_refused(self):
        flow = self.flow(orphan=True)
        self.refused(flow, rf"PR #7's HEAD {flow.sha[:12]} does not contain {flow.tip[:12]}, the commit the Issue started from")

    def test_a_pr_that_is_closed_is_a_stop_of_its_own(self):
        flow = self.flow()
        self.issue_agent("%1", flow)
        enter = self.env.tmux()["panes"]["%1"]["enter"]
        enter[0]["gh"]["set_view"] = dict(pr_view_json("closed", head=flow.sha), headRefName=flow.branch, baseRefName="main",
                                          isCrossRepository=False)
        self.env.set_pane("%1", enter=enter)
        self.stops(r"PR #7 is not open or merged")
        self.assertEqual(["11-issue"], self.windows())


# ---- order and refresh ------------------------------------------------------------------------------------------------

class OrderTests(IssueCase):
    """Each Issue is driven to its merge before the next starts, and the next starts from origin's tip."""

    def two_issues(self, **overrides):
        flow = self.flow()
        self.issue_agent("%1", flow)
        self.ready_agent("%2", flow)
        self.no_pr("%3", "INVALID", reason="refuted")
        batch = self.run_batch(issue=[11, 12], **overrides)
        return flow, batch

    def test_the_second_issue_starts_after_the_first_was_merged_and_from_origins_new_tip(self):
        flow, batch = self.two_issues()
        self.assertEqual(["11-issue", "7-ready", "12-issue"], self.windows())
        (_, first), (_, ready), (_, second) = self.pastes()
        self.assertEqual(flow.tip, self.task_of(first)["base_sha"], "the first Issue started from where the checkout was")
        self.assertEqual(flow.merge, self.task_of(second)["base_sha"],
                         "the second one starts from what the merge train made of the first")
        self.assertNotEqual(self.task_of(first)["base_sha"], self.task_of(second)["base_sha"])
        self.assertEqual(flow.merge, self.git("rev-parse", "HEAD"), "the checkout is at origin's tip")
        self.assertIn(f"Fast-forwarded main from {flow.tip[:12]} to {flow.merge[:12]}, origin's tip", self.told)
        self.assertEqual(["Issue #11: PR #7 merged", "Issue #12: skipped INVALID: refuted"], self.summary())
        self.assertEqual("main", self.git("symbolic-ref", "--short", "HEAD"))

    def test_the_agents_of_a_finished_issue_are_closed_before_the_next_agent_is_given_its_task(self):
        # one writer in the checkout: the Issue agent is closed once the PR's agent exists and before that one is pasted to, and
        # the PR's agent once the next Issue's agent exists and before that one is pasted to
        self.two_issues()
        calls = self.calls()
        exists = [i for i, call in enumerate(calls) if call[0] == "set-option"]  # made right after each agent's pane is
        kills = {call[2]: i for i, call in enumerate(calls) if call[0] == "kill-pane"}
        pastes = [i for i, call in enumerate(calls) if call[0] == "paste-buffer"]
        self.assertEqual((3, 3), (len(exists), len(pastes)))
        self.assertTrue(exists[1] < kills["%1"] < pastes[1], "the Issue agent: after the Ready agent exists, before it is pasted to")
        self.assertTrue(exists[2] < kills["%2"] < pastes[2], "the Ready agent: after the next Issue agent exists, before it is "
                                                              "pasted to")
        self.assertLess(kills["%2"], kills["%3"], "and the last agent is closed when the run ends")

    def test_a_pr_whose_merge_is_not_in_origins_tip_yet_is_waited_for_a_few_reads_and_then_stops(self):
        flow = self.flow()
        self.issue_agent("%1", flow)
        self.ready_agent("%2", flow)
        enter = self.env.tmux()["panes"]["%2"]["enter"]
        del enter[0]["remote_main"]  # GitHub says merged; origin's `main` does not show it
        self.env.set_pane("%2", enter=enter)
        self.no_pr("%3", "INVALID")
        message = self.stops(r"does not contain %s, the HEAD of the PR that was just merged, after 3 reads; nothing was "
                             "dispatched" % flow.sha[:12], issue=[11, 12])
        self.assertTrue(message.startswith("Issue #12: "), "the stop is before the second Issue")
        self.assertEqual(["11-issue", "7-ready"], self.windows(), "the second Issue was not started")
        self.assertEqual(["Issue #11: PR #7 merged", "Issue #12: stopped: " + message.removeprefix("Issue #12: ")],
                         self.summary())
        self.assertEqual(2, len([line for line in self.told if "reading it again" in line]), "it read again, two times")

    # The merged HEAD is the one in the view in which GitHub said MERGED; it is never read again, because a read that fails
    # after the merge must not decide that the next Issue may start from a tip that lacks the merged PR (kjelly/pilot#490).
    def merged_then_github_fails(self, *, origin_shows_the_merge):
        """Issue 11's PR is merged (and origin's `main` shows the merge or not), and from the moment `run_pr` returns every read
        of the PR fails. Returns `(flow, reads)`, `reads` being the PR reads there were when `PR #7: merged` was printed;
        the run is not started."""
        flow = self.flow()
        self.issue_agent("%1", flow)
        self.ready_agent("%2", flow)
        if not origin_shows_the_merge:
            enter = self.env.tmux()["panes"]["%2"]["enter"]
            del enter[0]["remote_main"]  # GitHub says merged; origin's `main` does not show it
            self.env.set_pane("%2", enter=enter)
        self.no_pr("%3", "INVALID")
        reads = []
        printed = self.told.append

        def tell(line):
            if line == "PR #7: merged":
                reads.append(self.pr_reads())
            printed(line)
        real_drive = pr_loop.Batch.drive

        def drive(batch, number):
            merged = real_drive(batch, number)  # its value is returned unchanged
            self.env.update_gh(seq=[{"exit": 1, "stderr": "HTTP 502: injected"}])
            return merged
        for target, name, value in ((pr_loop, "tell", tell), (pr_loop.Batch, "drive", drive)):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        return flow, reads

    def pr_reads(self):
        return len([call for call in self.env.gh_calls() if call[:2] == ["pr", "view"]])

    def test_a_failed_read_after_the_merge_cannot_skip_the_check_that_origin_has_it(self):
        flow, reads = self.merged_then_github_fails(origin_shows_the_merge=False)
        message = self.stops(r"^Issue #12: origin's default branch is at %s, which does not contain %s, the HEAD of the PR that "
                             "was just merged, after 3 reads; nothing was dispatched$" % (flow.tip[:12], flow.sha[:12]),
                             issue=[11, 12])
        self.assertEqual(["11-issue", "7-ready"], self.windows(), "the second Issue was not dispatched")
        self.assertEqual(2, len(self.pastes()))
        self.assertEqual(["Issue #11: PR #7 merged", "Issue #12: stopped: " + message.removeprefix("Issue #12: ")],
                         self.summary())
        self.assertEqual(1, len(reads), "the merge was reported once")
        self.assertEqual(reads[0], self.pr_reads(), "and the PR was not read after it, so no failed read could matter")
        self.assertEqual(2, len([line for line in self.told if "reading it again" in line]))
        self.assertEqual([], [line for line in self.told if "could not be read" in line])
        self.assertEqual(flow.tip, self.git("rev-parse", "HEAD"), "the checkout stayed where it was")

    def test_the_same_run_with_origin_showing_the_merge_goes_on_with_no_read_after_it(self):
        flow, reads = self.merged_then_github_fails(origin_shows_the_merge=True)
        self.run_batch(issue=[11, 12])
        self.assertEqual(["11-issue", "7-ready", "12-issue"], self.windows())
        self.assertEqual(flow.merge, self.task_of(self.pastes()[-1][1])["base_sha"])
        self.assertEqual(["Issue #11: PR #7 merged", "Issue #12: skipped INVALID: synthetic"], self.summary())
        self.assertEqual(1, len(reads))
        self.assertEqual(reads[0], self.pr_reads(), "no read of the PR after the merge was reported")
        self.assertEqual([], [line for line in self.told if "reading it again" in line or "could not be read" in line])

    def test_run_pr_returns_the_view_in_which_github_said_merged_and_nothing_for_a_dry_run(self):
        # the contract `run_issue` relies on: the merged HEAD comes out of the observation that said MERGED
        merged = pr_view_json("merged", head=self.env.remote_head)
        self.env.update_gh(view=merged)
        returned = self.batch().run_pr(7)
        self.assertEqual(merged, returned)
        self.assertEqual("PR #7: merged", self.told[-1])
        self.told.clear()
        self.assertIsNone(self.batch(dry_run=True).run_pr(7), "a dry run drives nothing and has no merged view")
        self.assertEqual(["PR #7: merged"], self.told)

    def test_a_merge_that_shows_up_in_origin_a_read_later_is_waited_for(self):
        flow = self.flow()
        self.issue_agent("%1", flow)
        self.ready_agent("%2", flow)
        enter = self.env.tmux()["panes"]["%2"]["enter"]
        del enter[0]["remote_main"]  # origin does not show the merge yet when the PR is merged
        self.env.set_pane("%2", enter=enter)
        self.no_pr("%3", "INVALID")
        real_sleep = self.clock.sleep

        def sleeping(seconds):
            real_sleep(seconds)
            if any("reading it again" in line for line in self.told):  # origin shows the merge from the next read on
                self.env.git("update-ref", "refs/heads/main", flow.merge, cwd=self.env.remote)
        with patch.object(self.clock, "sleep", sleeping):
            self.run_batch(issue=[11, 12])
        self.assertEqual(["Issue #11: PR #7 merged", "Issue #12: skipped INVALID: synthetic"], self.summary())
        self.assertEqual(1, len([line for line in self.told if "reading it again" in line]))
        self.assertEqual(flow.merge, self.task_of(self.pastes()[-1][1])["base_sha"])

    def test_after_an_issue_with_no_pr_the_next_one_starts_from_the_tip_too_and_nothing_is_waited_for(self):
        self.no_pr("%1", "INVALID", reason="refuted")
        self.no_pr("%2", "INVALID", reason="refuted too")
        moved, started = [], self.env.remote_head
        real_refresh = pr_loop.Checkout.refresh

        def after_somebody_elses_merge(checkout):
            moved.append(self.env.advance_remote("meanwhile.txt"))
            return real_refresh(checkout)
        with patch.object(pr_loop.Checkout, "refresh", after_somebody_elses_merge):
            self.run_batch(issue=[11, 12])
        (_, first), (_, second) = self.pastes()
        self.assertEqual((started, moved[0]), (self.task_of(first)["base_sha"], self.task_of(second)["base_sha"]))
        self.assertEqual([], [line for line in self.told if "reading it again" in line])

    def test_the_first_issue_is_not_refreshed_by_the_batch_the_startup_already_did(self):
        self.no_pr("%1", "INVALID")
        with patch.object(pr_loop.Checkout, "refresh", side_effect=AssertionError("refreshed before the first Issue")):
            self.run_batch()

    def test_a_stop_in_the_first_issue_never_refreshes_and_never_starts_the_second(self):
        self.no_pr("%1", "BLOCKED")
        with patch.object(pr_loop.Checkout, "refresh", side_effect=AssertionError("refreshed")):
            self.stops("BLOCKED", issue=[11, 12])

    def test_the_issue_agent_the_pr_agents_and_the_next_issue_agent_are_one_session(self):
        flow, _ = self.two_issues()
        self.assertEqual(["new-session", "new-window", "new-window"], [made["kind"] for made in self.env.created()])
        self.assertEqual({pr_loop.session_name(self.env.checkout)}, {made["session"] for made in self.env.created()})


class UmbrellaTests(IssueCase):
    """An Issue that an umbrella handled for an earlier one is covered, not run."""

    def test_the_issues_an_umbrella_handled_are_covered_and_only_the_others_run(self):
        flow = self.flow(issue=10, branch="issue/10-11-12-fix")
        self.issue_agent("%1", flow, result=dict(umbrella=10, members=[11, 12]))
        self.ready_agent("%2", flow)
        self.no_pr("%3", "INVALID", reason="refuted")
        self.run_batch(issue=[10, 11, 12, 13])
        self.assertEqual(["10-issue", "7-ready", "13-issue"], self.windows(), "11 and 12 were not run")
        self.assertEqual(["Issue #10: PR #7 merged", "Issue #11: covered by umbrella #10", "Issue #12: covered by umbrella #10",
                          "Issue #13: skipped INVALID: refuted"], self.summary())
        self.assertIn("Issue #11: covered by umbrella #10", self.told)

    def test_a_sub_issue_that_is_named_first_covers_its_umbrella_and_its_siblings(self):
        flow = self.flow(issue=11, branch="issue/10-11-12-fix")
        self.issue_agent("%1", flow, result=dict(umbrella=10, members=[11, 12]))
        self.ready_agent("%2", flow)
        self.run_batch(issue=[11, 10, 12])
        self.assertEqual(["11-issue", "7-ready"], self.windows())
        self.assertEqual(["Issue #11: PR #7 merged", "Issue #10: covered by umbrella #10", "Issue #12: covered by umbrella #10"],
                         self.summary())

    def test_without_an_umbrella_in_the_result_every_issue_is_run(self):
        # the control: the same batch, a result that names no umbrella
        self.no_pr("%1", "INVALID", reason="one")
        self.no_pr("%2", "INVALID", reason="two")
        self.no_pr("%3", "INVALID", reason="three")
        self.run_batch(issue=[10, 11, 12])
        self.assertEqual(["10-issue", "11-issue", "12-issue"], self.windows())

    def test_only_the_issues_the_umbrella_names_are_covered(self):
        self.no_pr("%1", "INVALID", reason="one", umbrella=10, members=[11])
        self.no_pr("%2", "INVALID", reason="other")
        self.run_batch(issue=[10, 11, 12])
        self.assertEqual(["10-issue", "12-issue"], self.windows())
        self.assertEqual(["Issue #10: skipped INVALID: one", "Issue #11: covered by umbrella #10",
                          "Issue #12: skipped INVALID: other"], self.summary())

    def test_an_issue_covered_after_a_merge_does_not_lose_the_check_that_the_merge_is_in_the_tip(self):
        flow = self.flow(issue=10, branch="issue/10-11-fix")
        self.issue_agent("%1", flow, result=dict(umbrella=10, members=[11]))
        self.ready_agent("%2", flow)
        self.no_pr("%3", "INVALID")
        self.run_batch(issue=[10, 11, 12])
        self.assertEqual(flow.merge, self.task_of(self.pastes()[-1][1])["base_sha"], "12 starts from the merge of 10's PR")


class SummaryTests(IssueCase):
    def test_every_issue_has_one_line_and_a_stop_prints_it_too(self):
        self.no_pr("%1", "INVALID", reason="refuted")
        self.no_pr("%2", "BLOCKED", reason="stuck")
        self.stops("stuck", issue=[11, 12, 13])
        self.assertEqual(["Issue #11: skipped INVALID: refuted", "Issue #12: stopped: the Issue agent reported BLOCKED: stuck",
                          "Issue #13: not started"], self.summary())
        self.assertEqual("Issues:", self.told[-4])

    def test_the_summary_is_printed_after_the_kept_line_and_last(self):
        self.no_pr("%1", "INVALID", reason="refuted")
        self.run_batch()
        self.assertTrue(self.told[-3].startswith("Kept:"), self.told[-3:])
        self.assertEqual(["Issues:", "  Issue #11: skipped INVALID: refuted"], self.told[-2:])

    def test_a_reason_is_printed_through_printable(self):
        self.no_pr("%1", "NEEDS_DECISION", reason="needs the reporter’s evidence")
        self.run_batch()
        self.assertEqual(["Issue #11: skipped NEEDS_DECISION: needs the reporter’s evidence"], self.summary())

    def test_a_pr_run_prints_no_summary_and_has_no_issues(self):
        batch = pr_loop.Batch(pr_loop.Repo.parse("acme/demo"), SimpleNamespace(pr=[7]))  # (a PR run's arguments have no `issue`)
        self.assertEqual(([], {}, {}), (batch.issues, batch.status, batch.checkout_options()))
        batch.say_summary()
        self.assertEqual([], self.told)
        issue_batch = pr_loop.Batch(pr_loop.Repo.parse("acme/demo"), SimpleNamespace(pr=[], issue=[11]))
        self.assertEqual(([11], {"issue_mode": True}), (issue_batch.issues, issue_batch.checkout_options()))

    def test_ctrl_c_prints_the_summary_and_marks_the_issue_interrupted(self):
        self.no_pr("%1", "INVALID")
        with patch.object(pr_loop.Checkout, "refresh", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_batch(issue=[11, 12])
        self.assertEqual(["Issue #11: skipped INVALID: synthetic", "Issue #12: interrupted"], self.summary())


# ---- the dry run --------------------------------------------------------------------------------------------------------

class DryRunTests(ProgramCase):
    def test_a_dry_run_says_what_it_would_do_for_each_issue_and_starts_nothing(self):
        before = (self.env.tmux()["log"], self.env.state_home.exists())
        proc = self.run_program("--issue", "11", "--issue", "12", "--dry-run", "--issue-timeout", "600")
        top = self.env.checkout
        self.assertEqual((0, ""), (proc.returncode, proc.stderr))
        lines = proc.stdout.splitlines()
        self.assertEqual(["Issue #11: would run /issue-to-pr 11 in window 11-issue (up to 600 s), then drive its PR to merge",
                          "Issue #12: would run /issue-to-pr 12 in window 12-issue (up to 600 s), then drive its PR to merge",
                          "before every Issue after the first, the checkout's default branch is fast-forwarded to origin's tip",
                          f"Checkout: {top} (main at {self.env.remote_head[:12]})"], lines[:4])
        self.assertEqual(([], []), (self.env.gh_calls(), [call for call in self.env.tmux_calls()]), "no GitHub, no tmux")
        self.assertFalse((top / ".pr-loop").exists(), "no task was written")
        self.assertFalse((top / ".git/pilot-pr-loop.lock").exists(), "and no lock was taken")
        self.assertEqual(before, (self.env.tmux()["log"], self.env.state_home.exists()))

    def test_a_single_issue_does_not_mention_the_refresh_and_a_command_is_shown_as_it_will_be_run(self):
        proc = self.run_program("--issue", "11", "--dry-run", "--issue-command", "/work {issue} please")
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertIn("Issue #11: would run /work 11 please in window 11-issue (up to 43200 s), then drive its PR to merge",
                      proc.stdout)
        self.assertNotIn("before every Issue after the first", proc.stdout)

    def test_a_dry_run_in_a_checkout_behind_origin_says_it_did_not_check_the_issue_phases_support_either(self):
        old = self.env.remote_head
        new = self.env.advance_remote()
        issues = self.run_program("--issue", "11", "--dry-run")
        prs = self.run_program("7", "--dry-run")
        self.assertEqual((0, 0), (issues.returncode, prs.returncode), issues.stderr + prs.stderr)
        for proc, helpers in ((issues, "the two helpers and the Issue phase's support"), (prs, "the two helpers")):
            self.assertIn(f"would fetch origin's main at {new[:12]} and fast-forward main from {old[:12]} to it", proc.stdout)
            self.assertIn(f"whether origin's main at {new[:12]} is a fast-forward of main, has {helpers} and leaves ignored files "
                          f"alone, because {new[:12]} is not in the checkout and a dry run does not fetch it", proc.stdout)
        self.assertNotIn("Issue phase's support", prs.stdout, "a run given PRs says what it always said")

    def test_a_dry_run_refuses_what_the_real_run_refuses_for_the_same_reason(self):
        (self.env.checkout / "stray.txt").write_text("x")
        dry = self.run_program("--issue", "11", "--dry-run")
        real = self.run_program("--issue", "11")
        self.assertEqual(1, dry.returncode)
        self.assertEqual((1, dry.stderr), (real.returncode, real.stderr))
        self.assertIn("Issue #11: would run", dry.stdout, "the Issues are reported before the refusal, as the PRs are")
        self.assertIn("uncommitted changes or untracked files", dry.stderr)


# ---- --clean -----------------------------------------------------------------------------------------------------------

class CleanTests(ProgramCase):
    def issue_task(self, nonce="a" * 32, issue=11, result=None):
        """A task directory of an Issue run as the runner leaves it (its `task.json` and, with `result`, what the helper
        publishes)."""
        directory = self.env.checkout / ".pr-loop" / nonce
        directory.mkdir(parents=True, mode=0o700)
        task = dict(version=1, repo="acme/demo", issue=issue, phase="issue", nonce=nonce, base_branch="main",
                    base_sha=self.env.remote_head)
        (directory / "task.json").write_text(json.dumps(task))
        if result:
            plr.write_issue_result(directory / "task.json", task, **result)
        return directory

    def test_a_window_named_for_an_issue_is_the_runners_and_nothing_that_only_looks_like_one_is(self):
        top = self.env.checkout
        session = pr_loop.session_name(top)
        command = "exec /usr/bin/claude"
        pane = pr_loop.Pane("%3", "@1", False, False, "4242", ("4007", "1"), "/s", session, "11-issue", str(top), command, str(top),
                            "claude")
        self.assertTrue(pr_loop.runners_own(pane, top, session))
        for window in ("1-issue", "371-issue", "99999-issue", "7-draft", "7-ready"):
            self.assertTrue(pr_loop.runners_own(pane._replace(window=window), top, session), window)
        for window in ("0-issue", "07-issue", "5-issuex", "5-issues", "issue", "-issue", "5-ISSUE", "5-issue ", " 5-issue",
                       "x5-issue", "5-issue\n", "5-issue-2", "a-issue", "1.5-issue", "7-merge"):
            with self.subTest(window=window):
                self.assertFalse(pr_loop.runners_own(pane._replace(window=window), top, session))

    def test_a_task_directory_of_an_issue_is_listed_with_its_subject_and_result(self):
        self.issue_task(result=dict(outcome="BLOCKED", reason="stuck"))
        proc = self.run_program("--clean")
        self.assertEqual((0, ""), (proc.returncode, proc.stderr))
        line = next(line for line in proc.stdout.splitlines() if line.startswith("task "))
        self.assertRegex(line, r"^task a{32}: Issue #11 issue, \d+s old, result BLOCKED; kept: task directories are removed only "
                               r"with --remove-task-dirs$")
        proc = self.run_program("--clean", "--remove-task-dirs")
        self.assertRegex(proc.stdout, r"task a{32}: Issue #11 issue, \d+s old, result BLOCKED; would remove: ")

    def test_a_task_directory_of_an_issue_is_removed_like_any_other_when_asked(self):
        directory = self.issue_task(result=dict(outcome="INVALID", reason="refuted"))
        proc = self.run_program("--clean", "--yes", "--remove-task-dirs")
        self.assertEqual((0, ""), (proc.returncode, proc.stderr))
        self.assertRegex(proc.stdout, r"task a{32}: Issue #11 issue, .* result INVALID; removed: ")
        self.assertFalse(directory.exists())

    def test_an_issue_task_with_a_result_of_a_pr_phase_is_reported_as_unreadable(self):
        directory = self.issue_task()
        (directory / "result.json").write_text(json.dumps({"outcome": "ENQUEUED"}))  # a PR phase's word
        proc = self.run_program("--clean")
        self.assertRegex(proc.stdout, r"Issue #11 issue, .* result unreadable;")
        self.assertTrue(directory.exists(), "a listing removes nothing")

    def test_a_task_that_is_not_a_task_of_either_kind_is_still_kept(self):
        directory = self.env.checkout / ".pr-loop" / ("b" * 32)
        directory.mkdir(parents=True, mode=0o700)
        for case, task in (("an issue task with a string issue", {"phase": "issue", "issue": "11", "nonce": "b" * 32}),
                           ("a phase of neither kind", {"phase": "review", "pr": 7, "nonce": "b" * 32}),
                           ("a PR task with an issue number", {"phase": "ready", "issue": 11, "nonce": "b" * 32}),
                           ("another nonce", {"phase": "issue", "issue": 11, "nonce": "c" * 32}),
                           ("a phase that cannot be a key", {"phase": ["issue"], "issue": 11, "nonce": "b" * 32})):
            with self.subTest(case=case):
                (directory / "task.json").write_text(json.dumps(task))
                proc = self.run_program("--clean", "--yes", "--remove-task-dirs")
                self.assertEqual(0, proc.returncode, proc.stderr)
                self.assertRegex(proc.stdout, r"task b{32}: task\.json is not this directory's task, .*; kept: ")
                self.assertTrue(directory.exists())

    def test_the_two_kinds_of_task_directory_are_listed_each_by_its_own_subject(self):
        self.issue_task()
        pr_directory = self.env.checkout / ".pr-loop" / ("c" * 32)
        pr_directory.mkdir(mode=0o700)
        (pr_directory / "task.json").write_text(json.dumps(dict(version=1, repo="acme/demo", pr=7, phase="ready", nonce="c" * 32,
                                                                start_head="a" * 40)))
        proc = self.run_program("--clean")
        subjects = sorted(re.findall(r"^task \w{32}: (.*?), \d", proc.stdout, re.M))
        self.assertEqual(["Issue #11 issue", "PR #7 ready"], subjects)


# ---- one real run, end to end ------------------------------------------------------------------------------------------

class WholeRunTests(ProgramCase):
    """`python3 scripts/pr_loop.py --issue 11 --issue 12` as a process, against the fake `gh` and `tmux` and real git: the
    first Issue's PR is merged, the second Issue ends with no PR, and the order, the output, the exit status and the windows
    are what the design says."""

    def setUp(self):
        super().setUp()
        self.checkout = self.env.checkout
        tip = self.env.remote_head
        self.git = lambda *args: self.env.git(*args, cwd=self.checkout)
        self.sha = self.git("commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "issue work")
        self.git("branch", "issue/11-fix", self.sha)
        self.merge = self.git("commit-tree", f"{self.sha}^{{tree}}", "-p", tip, "-p", self.sha, "-m", "Merge PR")
        self.git("push", "-q", str(self.env.remote), f"{self.merge}:refs/heads/staged-merge")
        self.tip = tip
        world = signal_world(self.sha)
        self.signed = dict(ready_view(world), headRefName="issue/11-fix", baseRefName="main", isCrossRepository=False)
        self.events = world.s["events"]

    def hand_over(self, pane="%1"):
        self.env.set_pane(pane, enter=[{"gh": {"set_view": self.signed, "set_timeline": self.events},
                                        "result": {"outcome": "READY_FOR_REVIEW", "reason": "signed", "pr": 7, "head": self.sha}}])

    def merge_agent(self, pane="%2"):
        queued, merged = pr_view_json("queued", head=self.sha), pr_view_json("merged", head=self.sha)
        self.env.set_pane(pane, enter=[{"gh": {"set_seq": [{"view": v} for v in (queued, queued, queued, merged)]},
                                        "remote_main": self.merge,
                                        "result": {"outcome": "ENQUEUED", "reason": "queued for the train"}}])

    def pastes(self):
        found = []
        for call in self.env.tmux()["log"]:
            if call["argv"][0] == "load-buffer":
                prompt, _, rest = call["stdin"].partition(" --pr-loop-task=")
                found.append((prompt, Path(json.JSONDecoder().raw_decode(rest)[0])))
        return found

    def test_the_first_issue_is_merged_and_the_second_is_skipped(self):
        self.hand_over()
        self.merge_agent()
        self.env.set_pane("%3", enter=[{"result": {"outcome": "INVALID", "reason": "the claim does not hold"}}])
        proc = self.run_program("--issue", "11", "--issue", "12")
        self.assertEqual((0, ""), (proc.returncode, proc.stderr), proc.stdout)
        lines = proc.stdout.splitlines()
        session = pr_loop.session_name(self.checkout)
        # the order, as the windows were made
        self.assertEqual(["new-session", "new-window", "new-window"], [made["kind"] for made in self.env.created()])
        self.assertEqual(["11-issue", "7-ready", "12-issue"], [made["window"] for made in self.env.created()])
        self.assertIn(f"Issue #11 issue agent: %1 in window 11-issue of tmux session {session}", lines)
        self.assertIn(f"PR #7 ready agent: %2 in window 7-ready of tmux session {session}", lines)
        self.assertIn(f"Issue #12 issue agent: %3 in window 12-issue of tmux session {session}", lines)
        self.assertIn("PR #7: merged", lines)
        self.assertIn(f"Fast-forwarded main from {self.tip[:12]} to {self.merge[:12]}, origin's tip", lines)
        self.assertLess(lines.index("PR #7: merged"), lines.index(f"Fast-forwarded main from {self.tip[:12]} to "
                                                                   f"{self.merge[:12]}, origin's tip"))
        self.assertLess(lines.index(f"Issue #12 issue agent: %3 in window 12-issue of tmux session {session}"),
                        lines.index("Issues:"))
        # the summary, last
        self.assertEqual(["Issues:", "  Issue #11: PR #7 merged", "  Issue #12: skipped INVALID: the claim does not hold"],
                         lines[-3:])
        # what the agents were told, and the tasks
        prompts = self.pastes()
        self.assertEqual(["/issue-to-pr 11", "$pr-review-merge 7", "/issue-to-pr 12"], [prompt for prompt, _ in prompts])
        first, second = (json.loads(task.read_text()) for _, task in (prompts[0], prompts[2]))
        self.assertEqual((self.tip, self.merge), (first["base_sha"], second["base_sha"]))
        self.assertEqual((11, 12, "issue", "issue"), (first["issue"], second["issue"], first["phase"], second["phase"]))
        self.assertEqual([0, 0, 0], [done["rc"] for done in self.env.tmux()["cli"]], "the real helper accepted all three")
        # GitHub was only read, and the checkout is at the merge, clean, on main
        kinds = {tuple(call[:2]) for call in self.env.gh_calls()}
        self.assertLessEqual(kinds, {("pr", "view"), ("api", "user"), ("api", "repos/acme/demo/issues/7/timeline?per_page=100")}
                             | {tuple(call[:2]) for call in self.env.gh_calls() if call[0] == "api"}, kinds)
        self.assertEqual(self.merge, self.git("rev-parse", "HEAD"))
        self.assertEqual("", self.git("status", "--porcelain=v1", "--untracked-files=all"))
        self.assertEqual({}, self.env.live(), "every window was closed: the run ended well")
        self.assertTrue(any(line.startswith("Kept:") and "Between Issues it fast-forwarded main 1 time(s)" in line for line in lines))

    def test_a_read_that_fails_after_the_merge_does_not_let_the_next_issue_start_from_a_tip_without_it(self):
        # kjelly/pilot#490: GitHub says merged, origin's `main` does not show it yet, and every read after that fails
        self.hand_over()
        queued, merged = pr_view_json("queued", head=self.sha), pr_view_json("merged", head=self.sha)
        sequence = [{"view": v} for v in (queued, queued, queued, merged, merged, merged)] + [{"exit": 1, "stderr": "HTTP 502"}]
        self.env.set_pane("%2", enter=[{"gh": {"set_seq": sequence},
                                        "result": {"outcome": "ENQUEUED", "reason": "queued for the train"}}])  # no `remote_main`
        self.env.set_pane("%3", enter=[{"result": {"outcome": "INVALID", "reason": "the claim does not hold"}}])
        proc = self.run_program("--issue", "11", "--issue", "12")
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        self.assertEqual(f"pr-loop: Issue #12: origin's default branch is at {self.tip[:12]}, which does not contain "
                         f"{self.sha[:12]}, the HEAD of the PR that was just merged, after 3 reads; nothing was dispatched\n",
                         proc.stderr, "exactly: a different number of reads before the merge makes this test fail, not pass")
        self.assertEqual(["11-issue", "7-ready"], [made["window"] for made in self.env.created()])
        self.assertEqual("PR #7: merged", [line for line in proc.stdout.splitlines() if line.startswith("PR #7: merged")][0])
        self.assertEqual(["Issues:", "  Issue #11: PR #7 merged", "  Issue #12: stopped: origin's default branch is at "
                          f"{self.tip[:12]}, which does not contain {self.sha[:12]}, the HEAD of the PR that was just merged, "
                          "after 3 reads; nothing was dispatched"], proc.stdout.splitlines()[-3:])
        self.assertNotIn("could not be read", proc.stdout)
        self.assertEqual(self.tip, self.git("rev-parse", "HEAD"))

    def test_blocked_stops_the_run_with_exit_1_and_keeps_the_window(self):
        self.env.set_pane("%1", enter=[{"result": {"outcome": "BLOCKED", "reason": "the claim was lost"}}])
        proc = self.run_program("--issue", "11", "--issue", "12")
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        self.assertEqual("pr-loop: Issue #11: the Issue agent reported BLOCKED: the claim was lost\n", proc.stderr)
        self.assertEqual(["Issues:", "  Issue #11: stopped: the Issue agent reported BLOCKED: the claim was lost",
                          "  Issue #12: not started"], proc.stdout.splitlines()[-3:])
        self.assertEqual([], self.env.tmux_calls("kill-pane"), "the window is kept")
        self.assertEqual({pr_loop.session_name(self.checkout): ["11-issue"]}, self.env.live())
        self.assertEqual(["11-issue"], [made["window"] for made in self.env.created()], "and the second Issue was not started")

    def test_a_pr_that_is_not_this_runs_stops_the_run_before_anything_is_dispatched_for_it(self):
        self.signed["headRefName"] = "somebody-elses-branch"
        self.hand_over()
        proc = self.run_program("--issue", "11")
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        self.assertRegex(proc.stderr, r"^pr-loop: Issue #11: PR #7 is from the branch somebody-elses-branch, which is not named "
                                      r"issue/11-\.\.\.; ")
        self.assertEqual(["11-issue"], [made["window"] for made in self.env.created()])
        self.assertEqual([], self.env.tmux_calls("kill-pane"))

    def test_a_draft_pr_goes_through_the_draft_and_ready_agents_to_merge(self):
        self.env.set_pane("%1", enter=[{"gh": {"set_view": dict(pr_view_json("draft", head=self.sha), headRefName="issue/11-fix",
                                                                baseRefName="main", isCrossRepository=False)},
                                        "result": {"outcome": "DRAFT_PR_CREATED", "reason": "CI is running", "pr": 7,
                                                   "head": self.sha}}])
        self.env.set_pane("%2", enter=[{"gh": {"set_view": self.signed, "set_timeline": self.events},
                                        "result": {"outcome": "READY", "reason": "gate passed"}}])
        self.merge_agent("%3")
        proc = self.run_program("--issue", "11")
        self.assertEqual((0, ""), (proc.returncode, proc.stderr), proc.stdout)
        self.assertEqual(["11-issue", "7-draft", "7-ready"], [made["window"] for made in self.env.created()])
        self.assertEqual(["Issues:", "  Issue #11: PR #7 merged"], proc.stdout.splitlines()[-2:])

    def test_a_ready_pr_without_the_signal_stops_in_the_runners_own_words(self):
        view = dict(pr_view_json("ready", head=self.sha), headRefName="issue/11-fix", baseRefName="main", isCrossRepository=False)
        self.env.set_pane("%1", enter=[{"gh": {"set_view": view}, "result": {"outcome": "READY_UNVERIFIED", "reason": "no signal",
                                                                              "pr": 7, "head": self.sha}}])
        proc = self.run_program("--issue", "11", "--phase-timeout", "5")
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        self.assertRegex(proc.stderr, rf"^pr-loop: Issue #11: PR #7: PR #7 is Ready without a valid {rs.LABEL} signal at HEAD "
                                      rf"{self.sha[:12]}: ")
        self.assertEqual(["11-issue"], [made["window"] for made in self.env.created()])

    def test_the_agent_that_exits_without_a_result_stops_the_run(self):
        self.env.set_pane("%1", status=["0|0|claude"] * 3 + ["1|0|claude"])
        proc = self.run_program("--issue", "11", "--issue-timeout", "30")
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        self.assertEqual("pr-loop: Issue #11: the Issue agent exited before publishing a result\n", proc.stderr)
        self.assertEqual([], self.env.tmux_calls("kill-pane"))

    def test_the_wait_for_a_result_ends_at_the_issue_timeout_in_a_real_process(self):
        proc = self.run_program("--issue", "11", "--issue-timeout", "0.4")
        self.assertEqual(1, proc.returncode, proc.stdout + proc.stderr)
        self.assertEqual("pr-loop: Issue #11: timed out after 0.4 seconds waiting for the Issue agent's result\n", proc.stderr)
        self.assertEqual({pr_loop.session_name(self.checkout): ["11-issue"]}, self.env.live())


# ---- the document ---------------------------------------------------------------------------------------------------------

class IssueDocumentationTests(unittest.TestCase):
    """What `.agents/skills/_shared/pr-loop.md` and the runner's docstring say of Issue mode is what the runner does: the lines
    it prints are read from the code (with a placeholder for what varies), the groups of outcomes from the helper, the defaults
    from the constants. The pins that were about PR runs only (`DocumentationTests` in test_pr_loop.py) say so."""
    DOC = ROOT / ".agents" / "skills" / "_shared" / "pr-loop.md"

    @staticmethod
    def flat(text):
        return " ".join(text.split())

    @classmethod
    def doc(cls):
        return cls.flat(cls.DOC.read_text())

    @staticmethod
    def printed():
        """What an Issue run prints that the document quotes, as the code prints it, with placeholders: the line of each
        Issue of a dry run and the one about the refresh, the line of an Issue's agent, and the summary."""
        told = []
        with patch.object(pr_loop, "tell", told.append):
            batch = pr_loop.Batch(pr_loop.Repo.parse("acme/demo"),
                                  SimpleNamespace(issue=[7, 8], issue_command="<command>", issue_timeout=654321.0))
            batch.dry_issues()
            wait = subprocess.CompletedProcess([], 0, "%12|4207|1700000091\n", "")
            with patch.object(pr_loop, "run", return_value=wait), patch.object(pr_loop, "command", return_value=""), \
                 patch.object(pr_loop.shutil, "which", return_value="/x/bin/claude"):
                pr_loop.Agent("claude", SimpleNamespace(path=Path("/x/checkout"), session="<session>"), 7, "issue")
            batch.status = {"<N>": pr_loop.merged_line("<P>")}
            batch.say_summary()
            batch.status = {"<N>": pr_loop.skipped_line("<OUTCOME>", "<reason>")}
            batch.say_summary()
            batch.status = {"<N>": pr_loop.covered_line("<U>")}
            batch.say_summary()
            batch.status = {"<N>": pr_loop.stopped_line("<reason>")}
            batch.say_summary()
            batch.status = {"<N>": pr_loop.NOT_STARTED}
            batch.say_summary()
        dry = told[0].replace("#7", "#<N>").replace("7-issue", "<N>-issue").replace("654321", "<T>")
        agent = told[3].replace("#7", "#N").replace("%12", "%<id>").replace("7-issue", "<N>-issue")
        return [dry, told[2], agent, "Issues:", *dict.fromkeys(line.strip() for line in told[4:] if line != "Issues:")]

    def test_the_document_quotes_what_an_issue_run_prints(self):
        lines = self.printed()
        self.assertEqual(["Issue #<N>: would run <command> in window <N>-issue (up to <T> s), then drive its PR to merge",
                          "before every Issue after the first, the checkout's default branch is fast-forwarded to origin's tip",
                          "Issue #N issue agent: %<id> in window <N>-issue of tmux session <session>", "Issues:",
                          "Issue #<N>: PR #<P> merged", "Issue #<N>: skipped <OUTCOME>: <reason>",
                          "Issue #<N>: covered by umbrella #<U>", "Issue #<N>: stopped: <reason>", "Issue #<N>: not started"],
                         lines, "what the code prints, with placeholders")
        doc = self.doc()
        self.assertEqual([], [f"does not say {line!r}" for line in lines if line not in doc])

    def test_the_check_notices_a_line_the_runner_does_not_print_that_way(self):
        doc = self.doc()
        for line in self.printed():
            with self.subTest(line=line):
                self.assertNotIn(line, doc.replace(line, "..."))
        self.assertNotIn("Issue #<N>: would run <command> in window <N>-issue (up to <T> seconds)", doc)

    def test_the_document_has_the_three_groups_of_outcomes_the_helper_defines(self):
        found = re.search(r"\*\*The outcomes\*\* fall into three groups.*?(?=\*\*The PR is checked)", self.DOC.read_text(), re.S)
        self.assertTrue(found, "the paragraph about the outcomes was not found: the check scanned nothing")
        groups = {}
        for chunk in re.split(r"\n- ", found[0])[1:]:
            lead = chunk.split(":")[0]
            groups[lead] = set(re.findall(r"`([A-Z][A-Z_]{3,})`", chunk))
        self.assertEqual({"Hand a PR over": plr.ISSUE_HANDOFF, "No PR to drive": plr.ISSUE_SKIP, "Stop": plr.ISSUE_STOP}, groups)

    def test_the_document_has_the_flags_their_defaults_and_the_marker(self):
        doc = self.doc()
        for phrase in ("`--issue-agent` (default `claude`)", "`--issue-command` (default `/issue-to-pr {issue}`",
                       f"`--issue-timeout` (default {pr_loop.ISSUE_TIMEOUT} seconds, 12 hours)",
                       "PR numbers and --issue go in separate runs", "--clean` takes none", plr.ISSUE_PHASE_MARKER,
                       "the next Issue", "covered", "<N>-issue", "`Issue #<n> issue`", ".pr-loop/<nonce>/task.json",
                       "`base_branch`", "`base_sha`", "`issue/<N>-...`", "(`issue/<U>-...` when", "up to 3 times",
                       "exited before publishing a result", "kjelly/pilot#487", "`--reuse-idle-agents` (#461)"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, doc)
        self.assertEqual(12 * 3600, pr_loop.ISSUE_TIMEOUT)

    def test_the_document_names_every_outcome_and_the_checks_made_of_the_pr(self):
        doc = self.doc()
        for outcome in sorted(plr.ISSUE_OUTCOMES):
            self.assertIn(f"`{outcome}`", doc)
        for check in ("is this repository's pull request on its host", "is not from a fork", "its base is `base_branch`",
                      "at the HEAD the skill reported", "`base_sha` is in the history of that commit"):
            with self.subTest(check=check):
                self.assertIn(check, doc)

    def test_the_runners_docstring_names_the_phase_its_outcomes_and_its_stops(self):
        doc = self.flat(pr_loop.__doc__)
        for outcome in sorted(plr.ISSUE_OUTCOMES):
            self.assertIn(outcome, doc)
        for phrase in ("`--issue N`", "`--issue-command`", "`--issue-timeout`", "`<N>-issue`", "line in the summary",
                       "`issue/<N>-`", "the runner refuses to start"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, doc)

    def test_the_help_of_the_issue_flags_says_their_defaults(self):
        done = subprocess.run([sys.executable, "-B", str(SCRIPT), "--help"], capture_output=True, text=True, timeout=60)
        text = self.flat(done.stdout)
        self.assertIn(f"seconds waiting for an Issue agent's result (default: {pr_loop.ISSUE_TIMEOUT})", text)
        self.assertIn("(default: /issue-to-pr {issue})", text)
        self.assertIn("(default: claude)", text)

    def test_the_document_says_the_merged_head_is_not_read_again_after_the_merge(self):
        # what the runner does (`Batch.run_issue` takes the HEAD from the view `run_pr` returns; see OrderTests) is what the
        # document promises
        doc = self.doc()
        for phrase in ("the tip must also contain that PR's final HEAD",
                       "That HEAD is taken from the response in which GitHub showed the PR merged and is not read again "
                       "afterwards, so a GitHub read failure after the merge does not skip the check."):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, doc)
        self.assertNotIn("could not be read", doc, "the runner no longer prints a line about an unreadable merged HEAD")

    def test_the_document_still_says_what_a_pr_run_does_at_startup(self):
        # the pins of DocumentationTests (test_pr_loop.py) name the PR run's words; the Issue run's differ in one place
        self.assertIn("at startup only when the run is given PR numbers", self.doc())
        self.assertIn("before every Issue after the first", self.doc())


if __name__ == "__main__":
    unittest.main()
