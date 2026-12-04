"""What the issue-to-pr skill tells an agent that a driver started (`--pr-loop-task`, kjelly/pilot#487) is what the shared result
helper accepts and what `scripts/pr_loop.py --issue` reads.

SKILL.md, references/workflow.md and `_shared/scripts/pr_loop_result.py` each say which statuses a run ends in and how they are
published: the skill is an instruction to an agent, the helper is the one definition of a valid result, and a status that the
skill reports but the helper does not know, or the other way round, would stop a batch the moment it is published. The statuses
are not copied here: they are read from the helper, and the commands the skill shows are RUN, as written, against a task of the
shape the runner writes.
"""
from __future__ import annotations

import importlib.util
import json
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
HELPER = SKILL.parent / "_shared" / "scripts" / "pr_loop_result.py"
spec = importlib.util.spec_from_file_location("pr_loop_result_for_the_skill_tests", HELPER)
plr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plr)

SKILL_MD = (SKILL / "SKILL.md").read_text(encoding="utf-8")
WORKFLOW_MD = (SKILL / "references" / "workflow.md").read_text(encoding="utf-8")
REPO = "acme/demo"
NONCE = "3" * 32
BASE = "d" * 40
HEAD = "b" * 40


def tokens(text: str) -> set[str]:
    """The statuses (backticked, upper case) a text names."""
    return set(re.findall(r"`([A-Z][A-Z_]{3,})`", text))


def report_list(text: str) -> str:
    """The status list of section 5: from `report:` to `PR URL if present`."""
    found = re.search(r"For \*\*the selected Issue\*\*, report: (.*?), PR URL if present", text, re.S)
    assert found, "SKILL.md no longer has the status list of section 5: the check scanned nothing"
    return found[1]


def driver_item(text: str) -> str:
    """The `Driven by ...` bullet of section 0, whole (to the next top-level bullet)."""
    found = re.search(r"^- \*\*Driven by `scripts/pr_loop\.py --issue N`\*\*.*?(?=^- Use `gh auth status`)", text, re.S | re.M)
    assert found, "SKILL.md has no driver item: the check scanned nothing"
    return found[0]


def group_bullets(item: str) -> dict[str, str]:
    """The three indented bullets of the item, by their lead words."""
    found = {}
    for lead in ("Hand a PR over", "No PR to drive", "Stop the batch"):
        match = re.search(rf"^  - {lead}[^\n]*", item, re.M)
        assert match, f"the item has no bullet that starts {lead!r}"
        found[lead] = match[0]
    return found


class StatusListTests(unittest.TestCase):
    def test_the_status_list_of_section_5_is_the_outcome_set_of_the_issue_phase(self):
        self.assertEqual(plr.ISSUE_OUTCOMES, tokens(report_list(SKILL_MD)))

    def test_the_check_notices_a_status_that_is_missing_or_that_the_helper_does_not_know(self):
        listed = report_list(SKILL_MD)
        self.assertEqual(plr.ISSUE_OUTCOMES, tokens(listed), "control: the list as it is")
        for outcome in sorted(plr.ISSUE_OUTCOMES):
            with self.subTest(removed=outcome):
                self.assertNotEqual(plr.ISSUE_OUTCOMES, tokens(listed.replace(f"`{outcome}`", "")))
        self.assertNotEqual(plr.ISSUE_OUTCOMES, tokens(listed + " / `MERGED`"))

    def test_the_closed_status_says_what_it_means(self):
        self.assertIn("`CLOSED` (the Issue was already closed when this invocation began", SKILL_MD)

    def test_the_state_machine_of_the_workflow_names_every_status_without_a_pr(self):
        found = re.search(r"\\-> (EXISTING_PR[^\n(]*)\(no PR;", WORKFLOW_MD)
        self.assertTrue(found, "the line of the state machine that names the statuses without a PR was not found")
        self.assertEqual(plr.ISSUE_SKIP, set(re.findall(r"[A-Z][A-Z_]+", found[1])))


class DriverItemTests(unittest.TestCase):
    def test_the_item_says_it_is_for_this_phase_and_carries_the_marker_the_runner_reads_in_it(self):
        item = driver_item(SKILL_MD)
        self.assertIn(plr.ISSUE_PHASE_MARKER, item)
        self.assertEqual(1, SKILL_MD.count(plr.ISSUE_PHASE_MARKER), "said once, where the runner looks for it")
        self.assertIn("--pr-loop-task=/absolute/path/task.json", item)

    def test_the_three_groups_of_the_item_are_the_three_groups_of_the_helper(self):
        bullets = group_bullets(driver_item(SKILL_MD))
        self.assertEqual(plr.ISSUE_HANDOFF, tokens(bullets["Hand a PR over"]))
        self.assertEqual(plr.ISSUE_SKIP, tokens(bullets["No PR to drive"]))
        self.assertEqual(plr.ISSUE_STOP, tokens(bullets["Stop the batch"]))

    def test_the_item_says_which_groups_carry_a_pr_as_the_helper_requires_it(self):
        bullets = group_bullets(driver_item(SKILL_MD))
        self.assertIn("(`--pr` and `--head` required)", bullets["Hand a PR over"])
        self.assertIn("(no `--pr`;", bullets["No PR to drive"])
        self.assertIn("`EXISTING_PR` (which may carry `--pr`/`--head`", bullets["No PR to drive"])
        self.assertIn("`BLOCKED` (may carry `--pr`/`--head`", bullets["Stop the batch"])
        self.assertEqual(plr.ISSUE_HANDOFF | {"EXISTING_PR", "BLOCKED"}, plr.ISSUE_PR_OUTCOMES, "the helper agrees")

    def test_every_early_exit_the_item_lists_is_a_status_the_helper_knows(self):
        found = re.search(r"from every early exit too \((.*?)\):", driver_item(SKILL_MD), re.S)
        self.assertTrue(found, "the list of early exits was not found")
        listed = tokens(found[1]) - {"CONFLICT"}
        self.assertEqual({"EXISTING_WORK", "EXISTING_PR", "CLOSED", "BLOCKED"}, listed)
        self.assertTrue(listed <= plr.ISSUE_OUTCOMES)

    def test_the_workflow_section_names_only_statuses_the_helper_knows_and_says_the_marker(self):
        found = re.search(r"^## Driven by a runner\n(.*?)^## ", WORKFLOW_MD, re.S | re.M)
        self.assertTrue(found, "references/workflow.md has no section about a runner")
        section = found[1]
        self.assertIn(plr.ISSUE_PHASE_MARKER, section)
        self.assertTrue(tokens(section) - {"CONFLICT"} <= plr.ISSUE_OUTCOMES, tokens(section) - plr.ISSUE_OUTCOMES)
        for outcome in ("NEEDS_DECISION", "EXISTING_WORK", "BLOCKED"):
            self.assertIn(outcome, tokens(section))


class CommandsTests(unittest.TestCase):
    """The commands the item shows are run as they are written (with the placeholders filled in): what the skill tells an agent to
    run is accepted by the helper, and what the skill says the helper refuses it refuses."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="issue-to-pr-task-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        item = driver_item(SKILL_MD)
        commands = re.findall(r'`(python3 -B "\$SNAP/\.agents/skills/_shared/scripts/pr_loop_result\.py"[^`]*)`', item)
        self.assertEqual(2, len(commands), "the item shows the check and the publish command")
        self.check_command, self.publish_command = commands

    def task(self, nonce=NONCE, issue=11):
        directory = self.root / ".pr-loop" / nonce
        directory.mkdir(parents=True)
        path = directory / "task.json"
        path.write_text(json.dumps(dict(version=1, repo=REPO, issue=issue, phase="issue", nonce=nonce, base_branch="main",
                                        base_sha=BASE)))
        return path

    def argv(self, command, path, *, issue=11, status=None, extra=()):
        text = command.replace('"$SNAP/.agents/skills/_shared/scripts/pr_loop_result.py"', str(HELPER))
        text = text.replace("<path>", str(path)).replace("OWNER/REPO", REPO).replace("--issue N", f"--issue {issue}")
        if status:
            text = text.replace("STATUS", status).replace("<one line>", "synthetic")
        argv = shlex.split(text)
        assert argv[:2] == ["python3", "-B"], argv
        return [sys.executable, "-B", *argv[2:], *extra]

    def run_command(self, argv):
        return subprocess.run(argv, capture_output=True, text=True, timeout=30)

    def test_the_check_command_binds_the_task_the_runner_wrote_and_refuses_another_issue_or_place(self):
        path = self.task()
        done = self.run_command(self.argv(self.check_command, path))
        self.assertEqual((0, "", ""), (done.returncode, done.stdout, done.stderr))
        self.assertFalse(path.with_name("result.json").exists(), "it publishes nothing")
        other = self.run_command(self.argv(self.check_command, path, issue=12))
        self.assertEqual(2, other.returncode)
        self.assertIn("does not match this Issue invocation", other.stderr)
        elsewhere = self.root / "elsewhere" / "task.json"
        elsewhere.parent.mkdir()
        elsewhere.write_text(path.read_text())
        self.assertEqual(2, self.run_command(self.argv(self.check_command, elsewhere)).returncode)

    def test_the_publish_command_publishes_every_status_in_the_shape_the_item_gives_it(self):
        bullets = group_bullets(driver_item(SKILL_MD))
        for number, outcome in enumerate(sorted(plr.ISSUE_OUTCOMES)):
            with self.subTest(outcome=outcome):
                path = self.task(nonce=f"{number:02d}" * 16)
                carries = outcome in tokens(bullets["Hand a PR over"])
                extra = ("--pr", "7", "--head", HEAD.upper()) if carries else ()
                done = self.run_command(self.argv(self.publish_command, path, status=outcome, extra=extra))
                self.assertEqual((0, ""), (done.returncode, done.stderr))
                result = json.loads(path.with_name("result.json").read_text())
                self.assertIsNone(plr.issue_result_problem(result))
                self.assertEqual((outcome, 7 if carries else None, HEAD if carries else None),
                                 (result["outcome"], result["pr"], result["head_sha"]))

    def test_what_the_item_says_the_helper_refuses_it_refuses(self):
        for number, (case, status, extra) in enumerate((("a handoff without its PR", "READY_FOR_REVIEW", ()),
                                                        ("a PR on a status with none to drive", "INVALID", ("--pr", "7", "--head", HEAD)),
                                                        ("a PR without its head", "EXISTING_PR", ("--pr", "7")),
                                                        ("a status of a PR phase", "ENQUEUED", ()))):
            with self.subTest(case=case):
                path = self.task(nonce=f"{number:02d}" * 16)
                done = self.run_command(self.argv(self.publish_command, path, status=status, extra=extra))
                self.assertEqual(2, done.returncode, done.stderr)
                self.assertFalse(path.with_name("result.json").exists())

    def test_the_umbrella_flags_the_item_names_publish_an_umbrella_result(self):
        item = driver_item(SKILL_MD)
        for flag in ("--umbrella U", "--member C"):
            self.assertIn(flag, item)
        path = self.task(issue=11)
        done = self.run_command(self.argv(self.publish_command, path, status="INVALID",
                                          extra=("--umbrella", "10", "--member", "11", "--member", "12")))
        self.assertEqual(0, done.returncode, done.stderr)
        result = json.loads(path.with_name("result.json").read_text())
        self.assertEqual((10, [11, 12]), (result["umbrella"], result["members"]))
        self.assertIsNone(plr.issue_result_problem(result))


if __name__ == "__main__":
    unittest.main()
