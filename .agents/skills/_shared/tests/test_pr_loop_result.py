"""pr_loop_result.py: the pr-loop task is bound before a gate runs, and one immutable result is published.

Every validation test asserts the reject REASON, not only that something failed, and each gate is
paired with the case that must pass: a validator that rejects everything, or accepts everything, fails
one of the two. The scripts pr_gate.py and apply_decision.py are tested end to end with a fake gh in
their own skills (`--pr-loop-task`); this file is the contract of the shared module itself. The Issue phase
(scripts/pr_loop.py `--issue`, the issue-to-pr skill) is the last part: its task, its one definition of a valid result, the
three groups its outcomes fall into, and the command line the skill publishes through.
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "pr_loop_result.py"
spec = importlib.util.spec_from_file_location("pr_loop_result", SCRIPT)
plr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plr)

HEAD = "a" * 40
START = "c" * 40
NONCE = "1" * 32
REPO = "acme/demo"
# The messages are spelled out on purpose: they are what the skills and the runner show.
LAYOUT = "expected the absolute path of <checkout>/.pr-loop/<nonce>/task.json"
MISMATCH = "pr-loop task does not match this PR invocation"
NONCE_DIR = "pr-loop task nonce does not match its directory"
TOO_LARGE = "pr-loop task is too large"
BAD_RESULT = "invalid pr-loop result outcome or HEAD"
BAD_WAIT = "invalid pr-loop waiting hand-off"
BAD_EVIDENCE = "invalid pr-loop Draft evidence: only a WAITING result carries the absolute path of the evidence file"
DIFFERENT = "this pr-loop task already has a different result"
RESULT_KEYS = {"version", "repo", "pr", "phase", "nonce", "start_head",
               "head_sha", "outcome", "reason", "wait_kind", "person_handoff"}
ISSUE_MISMATCH = "pr-loop task does not match this Issue invocation"
ISSUE_RESULT_KEYS = {"version", "repo", "issue", "phase", "nonce", "base_branch", "base_sha",
                     "outcome", "reason", "pr", "head_sha", "umbrella", "members"}
BASE = "d" * 40


def task_body(**overrides):
    body = dict(version=1, repo=REPO, pr=42, phase="ready", nonce=NONCE, start_head=START)
    body.update(overrides)
    return body


def issue_body(**overrides):
    body = dict(version=1, repo=REPO, issue=11, phase="issue", nonce=NONCE, base_branch="main", base_sha=BASE)
    body.update(overrides)
    return body


class TaskCase(unittest.TestCase):
    """A scratch directory laid out as scripts/pr_loop.py lays out a task: <dir>/.pr-loop/<nonce>/task.json,
    the directory named after the task's own nonce (unless a test names another parent)."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="plr-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def task_file(self, body=None, *, parent=None, name="task.json", raw=None):
        if parent is None:
            named = (body or {}).get("nonce")
            parent = ".pr-loop/" + (named if isinstance(named, str) and re.fullmatch("[0-9a-f]{32}", named) else NONCE)
        path = self.root / parent / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(raw if raw is not None else json.dumps(task_body() if body is None else body))
        return path

    def result_of(self, path):
        return json.loads(path.with_name("result.json").read_text())

    def result_exists(self, path):
        return path.with_name("result.json").exists()


class LoadTaskTests(TaskCase):
    def load(self, path, repo=REPO, pr=42, phase="ready"):
        return plr.load_task(path, repo, pr, phase)

    def test_a_valid_task_is_returned_unchanged(self):
        body = task_body()
        self.assertEqual(body, self.load(self.task_file(body)))
        draft = task_body(phase="draft", pr=7)
        self.assertEqual(draft, self.load(self.task_file(draft), pr=7, phase="draft"))

    def test_the_repository_is_compared_case_insensitively(self):
        path = self.task_file(task_body(repo="Acme/Demo"))
        self.assertEqual("Acme/Demo", self.load(path, repo="acme/DEMO")["repo"])

    def test_an_uppercase_start_head_is_a_valid_sha(self):
        self.assertEqual("A" * 40, self.load(self.task_file(task_body(start_head="A" * 40)))["start_head"])

    def assert_mismatch(self, body, *, repo=REPO, pr=42, phase="ready", raw=None):
        path = self.task_file(body, raw=raw)
        with self.assertRaises(ValueError) as caught:
            self.load(path, repo=repo, pr=pr, phase=phase)
        self.assertEqual(MISMATCH, str(caught.exception))

    def test_a_task_for_another_repository_pr_or_phase_is_refused(self):
        self.assert_mismatch(task_body(), repo="acme/other")
        self.assert_mismatch(task_body(), repo="other/demo")
        self.assert_mismatch(task_body(), pr=43)
        self.assert_mismatch(task_body(), phase="draft")
        self.assert_mismatch(task_body(phase="draft"), phase="ready")
        self.assert_mismatch(task_body(repo="acme/other"))
        self.assert_mismatch(task_body(pr=43))

    def test_a_phase_that_is_neither_draft_nor_ready_is_refused_even_when_both_sides_say_it(self):
        self.assert_mismatch(task_body(phase="review"), phase="review")

    def test_the_nonce_is_exactly_32_lowercase_hex_characters(self):
        for nonce in ("1" * 31, "1" * 33, "", "A" * 32, "g" * 32, "1" * 31 + "-", 123, None, ["1" * 32]):
            with self.subTest(nonce=nonce):
                self.assert_mismatch(task_body(nonce=nonce))
        self.assertEqual("0123456789abcdef" * 2,
                         self.load(self.task_file(task_body(nonce="0123456789abcdef" * 2)))["nonce"])

    def test_start_head_must_be_a_full_sha(self):
        for head in ("c" * 39, "c" * 41, "g" * 40, "", 1, None):
            with self.subTest(start_head=head):
                self.assert_mismatch(task_body(start_head=head))

    def test_version_and_pr_must_be_real_integers(self):
        for version in (2, 0, "1", True, 1.0, None):
            with self.subTest(version=version):
                self.assert_mismatch(task_body(version=version))
        for pr in ("42", True, 42.0, None):
            with self.subTest(pr=pr):
                self.assert_mismatch(task_body(pr=pr))
        # True == 1 in Python: a boolean pr must not satisfy --pr 1.
        self.assert_mismatch(task_body(pr=True), pr=1)
        self.assert_mismatch(task_body(pr=0), pr=0)
        self.assert_mismatch(task_body(pr=-3), pr=-3)

    def test_repo_must_be_a_string(self):
        self.assert_mismatch(task_body(repo=None))
        self.assert_mismatch(task_body(repo=["acme/demo"]))

    def test_every_key_is_required_and_no_other_key_is_allowed(self):
        for key in sorted(plr.TASK_KEYS):
            with self.subTest(missing=key):
                body = task_body()
                del body[key]
                self.assert_mismatch(body)
        for extra in ({"extra": 1}, {"head_sha": HEAD}, {"outcome": "READY"}):
            with self.subTest(extra=sorted(extra)):
                self.assert_mismatch(task_body(**extra))

    def test_a_task_that_is_not_a_json_object_is_refused(self):
        for raw in ("[]", "null", '"task"', "42"):
            with self.subTest(raw=raw):
                self.assert_mismatch(None, raw=raw)

    def test_malformed_json_and_a_missing_file_fail_without_a_result(self):
        path = self.task_file(raw="{not json")
        with self.assertRaises(ValueError):
            self.load(path)
        missing = self.root / ".pr-loop" / ("3" * 32) / "task.json"
        with self.assertRaises(OSError):
            self.load(missing)
        self.assertFalse(self.result_exists(path))

    def test_the_size_limit_is_4096_bytes(self):
        base = json.dumps(task_body())
        exactly = self.task_file(raw=base + " " * (4096 - len(base)))
        self.assertEqual(4096, exactly.stat().st_size)
        self.assertEqual(NONCE, self.load(exactly)["nonce"])
        over = self.task_file(raw=base + " " * (4097 - len(base)), parent=".pr-loop/" + "2" * 32)
        self.assertEqual(4097, over.stat().st_size)
        with self.assertRaises(ValueError) as caught:
            self.load(over)
        self.assertEqual(TOO_LARGE, str(caught.exception))

    NEUTRAL = ".pr-loop/" + NONCE
    # Every refused layout: the body at the path is VALID for this invocation, so the refusal is for the layout.
    REFUSED_LAYOUTS = {
        "result.json instead of task.json": dict(parent=NEUTRAL, name="result.json"),
        "another file name": dict(parent=NEUTRAL, name="task.json.bak"),
        "a 31 character nonce directory": dict(parent=".pr-loop/" + "1" * 31),
        "a 33 character nonce directory": dict(parent=".pr-loop/" + "1" * 33),
        "an uppercase nonce directory": dict(parent=".pr-loop/" + "A" * 32),
        "a non hex nonce directory": dict(parent=".pr-loop/" + "g" * 32),
        "a legacy-style name under the new directory": dict(parent=".pr-loop/tmux-ai-pr-x"),
        "a hex name without the legacy prefix under the legacy directory": dict(parent=".tmux-ai-pr/" + NONCE),
        "the new directory name without its leading dot": dict(parent="pr-loop/" + NONCE),
        "a directory name that only starts like the new one": dict(parent=".pr-loop-x/" + NONCE),
        "a directory name that only ends like the new one": dict(parent="x.pr-loop/" + NONCE),
        "no nonce directory": dict(parent=".pr-loop"),
        "a nonce directory too deep": dict(parent=".pr-loop/" + NONCE + "/sub"),
        "legacy parent without the prefix": dict(parent=".tmux-ai-pr/other-fixture"),
        "legacy prefix without the dash": dict(parent=".tmux-ai-pr/tmux-ai-prfixture"),
        "legacy directory with another name": dict(parent="tmux-ai-pr/tmux-ai-pr-fixture"),
        "legacy directory name plus a letter": dict(parent=".tmux-ai-prs/tmux-ai-pr-fixture"),
        "legacy name without any directory above it": dict(parent="tmux-ai-pr-fixture"),
    }

    def test_the_path_must_be_the_absolute_task_json_of_a_task_directory(self):
        for case, layout in self.REFUSED_LAYOUTS.items():
            with self.subTest(case=case):
                path = self.task_file(**layout)
                with self.assertRaises(ValueError) as caught:
                    self.load(path)
                self.assertEqual(LAYOUT, str(caught.exception))

    def test_the_layout_is_judged_before_the_file_is_read(self):
        # No file exists at any refused path: reading first would raise OSError, not the layout error.
        for case, layout in self.REFUSED_LAYOUTS.items():
            with self.subTest(case=case):
                path = self.root / layout["parent"] / layout.get("name", "task.json")
                self.assertFalse(path.exists())
                with self.assertRaises(ValueError) as caught:
                    self.load(path)
                self.assertEqual(LAYOUT, str(caught.exception))
        # Control: an accepted layout whose file is missing gets as far as reading it.
        for parent in (self.NEUTRAL, ".tmux-ai-pr/tmux-ai-pr-123456"):
            with self.subTest(accepted=parent):
                with self.assertRaises(FileNotFoundError):
                    self.load(self.root / parent / "task.json")

    def test_a_refused_layout_is_not_read_even_when_the_file_is_oversized_or_malformed(self):
        for raw in ("x" * 5000, "{not json"):
            with self.subTest(size=len(raw)):
                path = self.task_file(raw=raw, parent=".pr-loop-x/" + NONCE)
                with self.assertRaises(ValueError) as caught:
                    self.load(path)
                self.assertEqual(LAYOUT, str(caught.exception))

    def test_a_relative_path_is_refused_before_the_file_is_read(self):
        relative = Path(".pr-loop") / NONCE / "task.json"
        self.assertFalse(relative.is_absolute())
        previous = os.getcwd()
        self.addCleanup(os.chdir, previous)
        self.task_file()
        os.chdir(self.root)  # the file IS there relative to the working directory
        self.assertTrue(relative.exists())
        with self.assertRaises(ValueError) as caught:
            self.load(relative)
        self.assertEqual(LAYOUT, str(caught.exception))
        # Control: the same file by its absolute path is accepted.
        self.assertEqual(NONCE, self.load(self.root / relative)["nonce"])

    def test_the_task_directory_name_is_the_tasks_nonce(self):
        other = "2" * 32
        path = self.task_file(task_body(nonce=other), parent=self.NEUTRAL)  # valid body, wrong directory
        with self.assertRaises(ValueError) as caught:
            self.load(path)
        self.assertEqual(NONCE_DIR, str(caught.exception))
        # Control: the same body in the directory named after its nonce is accepted.
        self.assertEqual(other, self.load(self.task_file(task_body(nonce=other)))["nonce"])

    def test_the_content_is_judged_before_the_nonce_directory(self):
        # A body that is wrong in two ways reports the content error, as before the directory rule existed.
        path = self.task_file(task_body(nonce="2" * 31), parent=self.NEUTRAL)
        with self.assertRaises(ValueError) as caught:
            self.load(path)
        self.assertEqual(MISMATCH, str(caught.exception))

    def test_a_legacy_task_is_still_accepted_read_only(self):
        # A driver written before .pr-loop existed puts the task under .tmux-ai-pr/tmux-ai-pr-<anything>/;
        # that directory name carries no nonce, so none is compared with it.
        for parent in (".tmux-ai-pr/tmux-ai-pr-123456", ".tmux-ai-pr/tmux-ai-pr-" + NONCE,
                       ".tmux-ai-pr/tmux-ai-pr-" + "2" * 32):
            with self.subTest(parent=parent):
                path = self.task_file(parent=parent)
                self.assertEqual(task_body(), self.load(path))
        # The legacy layout is judged by the same content rules.
        bad = self.task_file(task_body(pr=43), parent=".tmux-ai-pr/tmux-ai-pr-bad")
        with self.assertRaises(ValueError) as caught:
            self.load(bad)
        self.assertEqual(MISMATCH, str(caught.exception))

    def test_a_result_is_written_beside_a_legacy_task_too(self):
        path = self.task_file(parent=".tmux-ai-pr/tmux-ai-pr-123456")
        plr.write_result(path, self.load(path), outcome="ENQUEUED", head=HEAD, reason="queued")
        self.assertEqual("ENQUEUED", self.result_of(path)["outcome"])

    def test_the_layout_constants_are_the_ones_the_runner_writes(self):
        self.assertEqual((".pr-loop", ".tmux-ai-pr", "tmux-ai-pr-"),
                         (plr.TASK_DIR, plr.LEGACY_TASK_DIR, plr.LEGACY_TASK_PREFIX))
        self.assertEqual(LAYOUT, plr.LAYOUT)


class WriteResultTests(TaskCase):
    def setUp(self):
        super().setUp()
        self.path = self.task_file()
        self.task = plr.load_task(self.path, REPO, 42, "ready")

    def write(self, task=None, **kwargs):
        args = dict(outcome="ENQUEUED", head=HEAD, reason="queued")
        args.update(kwargs)
        plr.write_result(self.path, task or self.task, **args)

    def assert_refused(self, message, **kwargs):
        before = sorted(p.name for p in self.path.parent.iterdir())
        with self.assertRaises(ValueError) as caught:
            self.write(**kwargs)
        self.assertEqual(message, str(caught.exception))
        self.assertFalse(self.result_exists(self.path), "a refused result must leave no file behind")
        self.assertEqual(before, sorted(p.name for p in self.path.parent.iterdir()))

    def test_the_result_has_exactly_the_documented_keys_and_a_lowercase_head(self):
        self.write(head="A" * 40, reason="queued")
        result = self.result_of(self.path)
        self.assertEqual(RESULT_KEYS, set(result))
        self.assertEqual(
            dict(self.task, head_sha="a" * 40, outcome="ENQUEUED", reason="queued", wait_kind="", person_handoff=False),
            result)
        raw = self.path.with_name("result.json").read_text()
        self.assertTrue(raw.endswith("}\n") and raw.count("\n") == 1, "one JSON line")
        self.assertEqual(["result.json", "task.json"], sorted(p.name for p in self.path.parent.iterdir()),
                         "no temporary file is left next to the task")

    def test_draft_evidence_is_an_extra_key_of_a_waiting_result_only(self):
        # The one key a result gains: absent otherwise (the test above pins the exact keys), so a result without it is
        # byte for byte what it always was, and the runner reads it as a Draft the agent could not execute.
        self.write(outcome="WAITING", reason="the actor was refused", wait_kind="person", draft_evidence="/tmp/state/review.json")
        result = self.result_of(self.path)
        self.assertEqual(RESULT_KEYS | {"draft_evidence"}, set(result))
        self.assertEqual("/tmp/state/review.json", result["draft_evidence"])
        self.assertEqual(("WAITING", "person", False), (result["outcome"], result["wait_kind"], result["person_handoff"]))

    def test_draft_evidence_that_the_runner_could_not_read_is_refused_before_anything_is_written(self):
        for name, kwargs in (("a relative path", dict(outcome="WAITING", draft_evidence="state/review.json")),
                             ("a path with a newline", dict(outcome="WAITING", draft_evidence="/tmp/a\nb")),
                             ("a path of 1025 characters", dict(outcome="WAITING", draft_evidence="/" + "x" * 1024)),
                             ("a Ready outcome that is not waiting", dict(outcome="ERROR", draft_evidence="/tmp/review.json")),
                             ("a Draft", dict(outcome="DRAFT", draft_evidence="/tmp/review.json")),
                             ("a merge", dict(outcome="ENQUEUED", draft_evidence="/tmp/review.json"))):
            with self.subTest(name):
                self.assert_refused(BAD_EVIDENCE, **kwargs)
        # Controls: the longest accepted path, and an empty value (which is no evidence at all).
        self.write(outcome="WAITING", draft_evidence="/" + "x" * 1023)
        self.assertEqual("/" + "x" * 1023, self.result_of(self.path)["draft_evidence"])
        self.path.with_name("result.json").unlink()
        self.write(outcome="WAITING", draft_evidence="")
        self.assertNotIn("draft_evidence", self.result_of(self.path))

    def test_a_result_of_4096_bytes_still_fits_the_longest_evidence_path_and_reason(self):
        self.write(outcome="WAITING", reason="é" * 600, draft_evidence="/" + "é" * 1023)
        self.assertLessEqual(len(self.path.with_name("result.json").read_bytes()), 4096,
                             "the runner reads at most 4096 bytes of a result")

    def test_an_outcome_of_the_other_phase_is_refused(self):
        for outcome in ("READY", "WAIT-INTERRUPTED", "DRAFT-BLOCKED"):  # draft-phase (or gate) words
            with self.subTest(phase="ready", outcome=outcome):
                self.assert_refused(BAD_RESULT, outcome=outcome)
        draft_path = self.task_file(task_body(phase="draft", nonce="2" * 32))
        draft = plr.load_task(draft_path, REPO, 42, "draft")
        for outcome in ("DRAFT", "ENQUEUED", "MERGED", "WAITING", "SKIP", "WAITING-CI", "GATE-PASS", "DRY_RUN_MERGE"):
            with self.subTest(phase="draft", outcome=outcome):
                with self.assertRaises(ValueError) as caught:
                    plr.write_result(draft_path, draft, outcome=outcome, head=HEAD, reason="r")
                self.assertEqual(BAD_RESULT, str(caught.exception))
                self.assertFalse(self.result_exists(draft_path))
        for outcome in sorted(plr.OUTCOMES["draft"]):
            with self.subTest(phase="draft accepted", outcome=outcome):
                plr.write_result(draft_path, draft, outcome=outcome, head=HEAD, reason="r")
                draft_path.with_name("result.json").unlink()

    def test_every_outcome_of_the_phase_is_accepted(self):
        for outcome in sorted(plr.OUTCOMES["ready"]):
            with self.subTest(outcome=outcome):
                self.write(outcome=outcome)
                self.assertEqual(outcome, self.result_of(self.path)["outcome"])
                self.path.with_name("result.json").unlink()

    def test_a_head_that_is_not_a_full_sha_is_refused(self):
        for head in ("a" * 39, "a" * 41, "g" * 40, "", "a" * 40 + "\n", HEAD + " "):
            with self.subTest(head=head):
                self.assert_refused(BAD_RESULT, head=head)

    def test_wait_kind_and_person_handoff_only_belong_to_a_waiting_outcome(self):
        for kind in ("person", "transient"):
            with self.subTest(outcome="ENQUEUED", wait_kind=kind):
                self.assert_refused(BAD_WAIT, outcome="ENQUEUED", wait_kind=kind)
        for outcome in ("DRAFT", "MERGED", "SKIP", "ERROR"):
            with self.subTest(outcome=outcome, person_handoff=True):
                self.assert_refused(BAD_WAIT, outcome=outcome, person_handoff=True)
        self.assert_refused(BAD_WAIT, outcome="ENQUEUED", wait_kind="person", person_handoff=True)

    def test_a_person_handoff_needs_the_person_wait_kind(self):
        self.assert_refused(BAD_WAIT, outcome="WAITING", wait_kind="transient", person_handoff=True)
        self.assert_refused(BAD_WAIT, outcome="WAITING", wait_kind="", person_handoff=True)

    def test_an_unknown_wait_kind_is_refused(self):
        for kind in ("later", "PERSON", "Transient", " person", None):
            with self.subTest(wait_kind=kind):
                self.assert_refused(BAD_WAIT, outcome="WAITING", wait_kind=kind)

    def test_the_valid_waiting_combinations_are_accepted(self):
        for kind, handoff in (("transient", False), ("person", False), ("person", True), ("", False)):
            with self.subTest(wait_kind=kind, person_handoff=handoff):
                self.write(outcome="WAITING", wait_kind=kind, person_handoff=handoff)
                result = self.result_of(self.path)
                self.assertEqual((kind, handoff), (result["wait_kind"], result["person_handoff"]))
                self.path.with_name("result.json").unlink()

    def test_the_reason_is_one_clean_line_clipped_to_600_characters(self):
        self.write(reason="line one\nline two\t\x00tab\x1b[31m  red\r\n")
        self.assertEqual("line one line two tab [31m red", self.result_of(self.path)["reason"])
        self.path.with_name("result.json").unlink()
        self.write(reason="x" * 700)
        self.assertEqual("x" * 600, self.result_of(self.path)["reason"])
        self.path.with_name("result.json").unlink()
        self.write(reason="y" * 600)
        self.assertEqual("y" * 600, self.result_of(self.path)["reason"])
        self.path.with_name("result.json").unlink()
        # Whitespace is collapsed BEFORE the clip, so it does not eat into the 600 characters.
        self.write(reason=("z \n" * 400))
        reason = self.result_of(self.path)["reason"]
        self.assertEqual(600, len(reason))
        self.assertNotIn("\n", reason)
        self.assertNotIn("  ", reason)

    def test_a_different_second_result_is_refused_and_the_first_stays_byte_identical(self):
        self.write(outcome="ENQUEUED", reason="first")
        first = self.path.with_name("result.json").read_bytes()
        for second in (dict(outcome="ERROR", reason="first"),
                       dict(outcome="ENQUEUED", reason="second"),
                       dict(outcome="ENQUEUED", reason="first", head="b" * 40),
                       dict(outcome="WAITING", reason="first", wait_kind="person")):
            with self.subTest(second=second):
                with self.assertRaises(ValueError) as caught:
                    self.write(**second)
                self.assertEqual(DIFFERENT, str(caught.exception))
                self.assertEqual(first, self.path.with_name("result.json").read_bytes())
        self.assertEqual(["result.json", "task.json"], sorted(p.name for p in self.path.parent.iterdir()))

    def test_an_identical_republish_is_accepted_and_changes_nothing(self):
        self.write(outcome="ENQUEUED", reason="first")
        target = self.path.with_name("result.json")
        first, inode = target.read_bytes(), target.stat().st_ino
        self.write(outcome="ENQUEUED", reason="first")
        self.write(outcome="ENQUEUED", reason="first", head=HEAD.upper())  # same result once normalized
        self.assertEqual((first, inode), (target.read_bytes(), target.stat().st_ino))

    def test_the_result_is_published_atomically_complete_or_absent(self):
        # os.link of a finished temporary file: there is no moment at which result.json is partial.
        target = self.path.with_name("result.json")
        seen = []
        real_link = os.link

        def watching_link(source, dest, *args, **kwargs):
            seen.append(Path(source).read_text())
            self.assertFalse(Path(dest).exists())
            return real_link(source, dest, *args, **kwargs)

        os.link, previous = watching_link, os.link
        try:
            self.write(reason="complete")
        finally:
            os.link = previous
        self.assertEqual([target.read_text()], seen, "the temporary file was fully written before it was linked")


class PublishGateResultTests(TaskCase):
    """The existing gate/actor report, normalized: every status of both phases."""

    def publish(self, phase, result, *, start_head=START):
        self.runs = getattr(self, "runs", 0) + 1  # a fresh task directory per call: no result is shared
        nonce = format(self.runs, "032x")  # the directory is named after the nonce
        path = self.task_file(task_body(phase=phase, start_head=start_head, nonce=nonce))
        task = plr.load_task(path, REPO, 42, phase)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            plr.publish_gate_result(path, task, result)
        return path, stderr.getvalue()

    def assert_published(self, phase, result, expected, **kwargs):
        path, stderr = self.publish(phase, result, **kwargs)
        self.assertEqual("", stderr)
        published = self.result_of(path)
        self.assertEqual(RESULT_KEYS, set(published))
        for key, value in expected.items():
            self.assertEqual(value, published[key], key)
        return published

    def assert_silent_no_result(self, phase, result):
        path, stderr = self.publish(phase, result)
        self.assertFalse(self.result_exists(path), result)
        self.assertEqual("", stderr, "progress is not a failed publish: nothing is reported")

    def test_draft_phase_gate_statuses(self):
        cases = [
            ({"status": "READY", "head_sha": HEAD}, dict(outcome="READY", reason="READY")),
            ({"status": "DRAFT-BLOCKED", "head_sha": HEAD, "errors": ["go test failed", "second"]},
             dict(outcome="DRAFT-BLOCKED", reason="go test failed")),
            ({"status": "WAIT-INTERRUPTED", "head_sha": HEAD, "errors": ["Explicit wait timeout reached"]},
             dict(outcome="WAIT-INTERRUPTED", reason="Explicit wait timeout reached")),
            ({"status": "ERROR", "head_sha": HEAD, "error": "boom", "errors": ["ignored"]},
             dict(outcome="ERROR", reason="boom")),
        ]
        for report, expected in cases:
            with self.subTest(status=report["status"]):
                self.assert_published("draft", report, dict(expected, head_sha=HEAD, phase="draft",
                                                            wait_kind="", person_handoff=False))

    def test_ready_phase_actor_outcomes(self):
        gate = {"head_sha": HEAD, "reasons": ["a reason"]}
        cases = [
            ({"outcome": "DRAFT-BLOCKED", "gate": gate}, dict(outcome="DRAFT", reason="a reason")),
            ({"outcome": "ENQUEUED", "gate": {"head_sha": HEAD}}, dict(outcome="ENQUEUED", reason="ENQUEUED")),
            ({"outcome": "MERGED", "head_sha": HEAD, "message": "merged by the train"},
             dict(outcome="MERGED", reason="merged by the train")),
            ({"outcome": "SKIP", "gate": {"head_sha": HEAD, "reasons": ["PR is not an open non-draft PR"]}},
             dict(outcome="SKIP", reason="PR is not an open non-draft PR")),
            ({"outcome": "ERROR", "error_kind": "GitHubError", "error": "PR state changed", "gate": gate},
             dict(outcome="ERROR", reason="PR state changed")),
        ]
        for report, expected in cases:
            with self.subTest(outcome=report["outcome"]):
                self.assert_published("ready", report, dict(expected, head_sha=HEAD, phase="ready",
                                                            wait_kind="", person_handoff=False))

    def test_ready_phase_draft_blocked_is_published_as_draft_only_in_the_ready_phase(self):
        report = {"outcome": "DRAFT-BLOCKED", "gate": {"head_sha": HEAD, "reasons": ["blocker"]}}
        self.assert_published("ready", report, dict(outcome="DRAFT"))
        # In the draft phase DRAFT-BLOCKED is already the pr-ready word and is kept as it is.
        self.assert_published("draft", {"status": "DRAFT-BLOCKED", "head_sha": HEAD, "errors": ["blocker"]},
                              dict(outcome="DRAFT-BLOCKED"))
        # The gate word `status` DRAFT is not a draft-phase completion.
        self.assert_silent_no_result("draft", {"outcome": "DRAFT", "gate": {"head_sha": HEAD}})

    def test_a_waiting_that_resolves_by_itself_is_transient_without_a_handoff(self):
        self.assert_published("ready", {"outcome": "WAITING", "wait_kind": "transient",
                                        "gate": {"head_sha": HEAD, "person_handoff": False,
                                                 "reasons": ["checks pending"]}},
                              dict(outcome="WAITING", wait_kind="transient", person_handoff=False,
                                   reason="checks pending", head_sha=HEAD))

    def test_a_waiting_for_a_person_carries_the_handoff(self):
        published = self.assert_published(
            "ready", {"outcome": "WAITING", "wait_kind": "person",
                      "gate": {"head_sha": HEAD, "person_handoff": True,
                               "reasons": ["GitHub reviewDecision is CHANGES_REQUESTED"]}},
            dict(outcome="WAITING", wait_kind="person", person_handoff=True, head_sha=HEAD,
                 reason="GitHub reviewDecision is CHANGES_REQUESTED"))
        self.assertIs(True, published["person_handoff"])

    def test_a_person_wait_without_the_gate_handoff_is_not_a_handoff(self):
        # wait_kind person alone is the merge train's catch-all, not a hand-off (apply_decision.py).
        for gate in ({"head_sha": HEAD}, {"head_sha": HEAD, "person_handoff": False},
                     {"head_sha": HEAD, "person_handoff": "true"}, {"head_sha": HEAD, "person_handoff": 1}):
            with self.subTest(gate=gate):
                self.assert_published("ready", {"outcome": "WAITING", "wait_kind": "person", "gate": gate},
                                      dict(wait_kind="person", person_handoff=False))

    def test_wait_fields_of_a_non_waiting_outcome_are_not_published(self):
        report = {"outcome": "ENQUEUED", "wait_kind": "person",
                  "gate": {"head_sha": HEAD, "person_handoff": True}}
        self.assert_published("ready", report, dict(outcome="ENQUEUED", wait_kind="", person_handoff=False))

    def test_a_handoff_the_task_cannot_express_is_reported_on_stderr_and_publishes_nothing(self):
        report = {"outcome": "WAITING", "wait_kind": "transient", "gate": {"head_sha": HEAD, "person_handoff": True}}
        path, stderr = self.publish("ready", report)
        self.assertFalse(self.result_exists(path))
        self.assertEqual(f"pr-loop result could not be published: {BAD_WAIT}\n", stderr)

    def test_progress_and_dry_run_reports_are_not_results_in_either_phase(self):
        for phase in ("draft", "ready"):
            for report in ({"status": "WAITING-CI", "head_sha": HEAD, "pending_checks": ["go test"]},
                           {"status": "GATE-PASS", "head_sha": HEAD},
                           {"outcome": "DRY_RUN_MERGE", "gate": {"head_sha": HEAD}},
                           {"outcome": "DRY_RUN_DRAFT", "gate": {"head_sha": HEAD}},
                           {"outcome": "WAITING-CI"}, {}, {"status": None}, {"status": "unknown"}):
                with self.subTest(phase=phase, report=report):
                    self.assert_silent_no_result(phase, report)

    def test_a_word_of_the_other_phase_is_not_a_result(self):
        for report in ({"status": "READY", "head_sha": HEAD}, {"status": "WAIT-INTERRUPTED", "head_sha": HEAD},
                       {"outcome": "WAIT-INTERRUPTED", "gate": {"head_sha": HEAD}}):
            with self.subTest(phase="ready", report=report):
                self.assert_silent_no_result("ready", report)
        for report in ({"outcome": "ENQUEUED", "gate": {"head_sha": HEAD}}, {"outcome": "MERGED", "head_sha": HEAD},
                       {"outcome": "SKIP", "gate": {"head_sha": HEAD}}, {"outcome": "WAITING", "gate": {}}):
            with self.subTest(phase="draft", report=report):
                self.assert_silent_no_result("draft", report)

    def test_the_result_carries_the_judged_head_not_the_head_the_task_started_with(self):
        # The PR was repaired after the driver took the task: the gate judged a newer HEAD than start_head.
        self.assertNotEqual(START, HEAD)
        reports = {
            "pr_gate top-level head_sha (draft)": ("draft", {"status": "READY", "head_sha": HEAD}),
            "actor gate head_sha (ready)": ("ready", {"outcome": "ENQUEUED", "gate": {"head_sha": HEAD}}),
            "actor top-level head_sha (ready)": ("ready", {"outcome": "MERGED", "head_sha": HEAD}),
        }
        for case, (phase, report) in reports.items():
            with self.subTest(case=case):
                published = self.assert_published(phase, report, dict(head_sha=HEAD, start_head=START))
                self.assertNotEqual(published["start_head"], published["head_sha"])

    def test_an_invalid_judged_head_is_reported_and_never_replaced_by_start_head(self):
        path, stderr = self.publish("ready", {"outcome": "ENQUEUED", "gate": {"head_sha": "not-a-sha"}})
        self.assertFalse(self.result_exists(path))
        self.assertEqual(f"pr-loop result could not be published: {BAD_RESULT}\n", stderr)

    def test_a_second_different_report_is_reported_and_the_first_result_stays(self):
        path, stderr = self.publish("draft", {"status": "DRAFT-BLOCKED", "head_sha": HEAD, "errors": ["first"]})
        self.assertEqual("", stderr)
        first = path.with_name("result.json").read_bytes()
        task = plr.load_task(path, REPO, 42, "draft")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            plr.publish_gate_result(path, task, {"status": "READY", "head_sha": HEAD})
        self.assertEqual(f"pr-loop result could not be published: {DIFFERENT}\n", stderr.getvalue())
        self.assertEqual(first, path.with_name("result.json").read_bytes())

    def test_an_identical_report_published_twice_is_silent(self):
        report = {"status": "DRAFT-BLOCKED", "head_sha": HEAD, "errors": ["same"]}
        path, _ = self.publish("draft", report)
        task = plr.load_task(path, REPO, 42, "draft")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            plr.publish_gate_result(path, task, report)
        self.assertEqual("", stderr.getvalue())


class CommandLineTests(TaskCase):
    def run_cli(self, path, *extra, repo=REPO, pr="42", phase="ready", head=HEAD, outcome="ERROR", reason="because"):
        args = [sys.executable, "-B", str(SCRIPT), "--task", str(path), "--repo", repo, "--pr", pr,
                "--phase", phase, "--head", head, "--outcome", outcome, "--reason", reason, *extra]
        return subprocess.run(args, capture_output=True, text=True, timeout=30,
                              env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))

    def setUp(self):
        super().setUp()
        self.path = self.task_file()

    def test_a_valid_invocation_publishes_the_result(self):
        proc = self.run_cli(self.path, outcome="WAITING", reason="needs a decision", head="B" * 40,
                            *("--wait-kind", "person", "--person-handoff"))
        self.assertEqual((0, "", ""), (proc.returncode, proc.stdout, proc.stderr))
        self.assertEqual(dict(task_body(), head_sha="b" * 40, outcome="WAITING", reason="needs a decision",
                              wait_kind="person", person_handoff=True), self.result_of(self.path))

    def test_draft_evidence_goes_through_the_command_line_for_a_waiting_result_only(self):
        proc = self.run_cli(self.path, "--draft-evidence", "/tmp/state/review.json", outcome="WAITING",
                            reason="the actor was refused", head="b" * 40)
        self.assertEqual((0, "", ""), (proc.returncode, proc.stdout, proc.stderr))
        self.assertEqual(dict(task_body(), head_sha="b" * 40, outcome="WAITING", reason="the actor was refused", wait_kind="",
                              person_handoff=False, draft_evidence="/tmp/state/review.json"), self.result_of(self.path))
        other = self.task_file(task_body(nonce="4" * 32))
        for evidence, outcome in (("/tmp/state/review.json", "ERROR"), ("review.json", "WAITING")):
            with self.subTest(evidence=evidence, outcome=outcome):
                proc = self.run_cli(other, "--draft-evidence", evidence, outcome=outcome)
                self.assertEqual(2, proc.returncode)
                self.assertEqual(f"pr-loop result: {BAD_EVIDENCE}\n", proc.stderr)
                self.assertFalse(self.result_exists(other))

    def test_the_draft_phase_vocabulary(self):
        path = self.task_file(task_body(phase="draft", nonce="2" * 32))
        proc = self.run_cli(path, phase="draft", outcome="DRAFT-BLOCKED", reason="blocked early")
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertEqual("DRAFT-BLOCKED", self.result_of(path)["outcome"])
        other = self.run_cli(path, phase="draft", outcome="ENQUEUED")
        self.assertEqual(2, other.returncode)
        self.assertIn(BAD_RESULT, other.stderr)

    def test_a_task_that_does_not_match_is_refused_with_exit_2_and_no_result(self):
        cases = {
            "repo": dict(repo="acme/other"),
            "pr": dict(pr="43"),
            "phase": dict(phase="draft"),
        }
        for case, kwargs in cases.items():
            with self.subTest(case=case):
                proc = self.run_cli(self.path, **kwargs)
                self.assertEqual(2, proc.returncode)
                self.assertEqual(f"pr-loop result: {MISMATCH}\n", proc.stderr)
                self.assertEqual("", proc.stdout)
                self.assertFalse(self.result_exists(self.path))

    def test_a_task_in_the_wrong_place_is_refused(self):
        wrong = self.task_file(parent="elsewhere/" + NONCE)
        proc = self.run_cli(wrong)
        self.assertEqual(2, proc.returncode)
        self.assertEqual(f"pr-loop result: {LAYOUT}\n", proc.stderr)
        self.assertFalse(self.result_exists(wrong))

    def test_a_missing_task_file_is_exit_2(self):
        gone = self.root / ".pr-loop" / ("3" * 32) / "task.json"
        proc = self.run_cli(gone)
        self.assertEqual(2, proc.returncode)
        self.assertIn("pr-loop result:", proc.stderr)
        self.assertIn("No such file", proc.stderr)

    def test_an_outcome_hand_off_or_head_the_task_cannot_carry_is_refused(self):
        for kwargs, message in (
                (dict(outcome="READY"), BAD_RESULT),
                (dict(head="abc"), BAD_RESULT),
                (dict(outcome="ENQUEUED", extra=("--wait-kind", "transient")), BAD_WAIT),
                (dict(outcome="WAITING", extra=("--wait-kind", "transient", "--person-handoff")), BAD_WAIT),
                (dict(outcome="WAITING", extra=("--person-handoff",)), BAD_WAIT)):
            with self.subTest(kwargs=kwargs):
                extra = kwargs.pop("extra", ())
                proc = self.run_cli(self.path, *extra, **kwargs)
                self.assertEqual(2, proc.returncode)
                self.assertEqual(f"pr-loop result: {message}\n", proc.stderr)
                self.assertFalse(self.result_exists(self.path))

    def test_an_unknown_phase_or_wait_kind_is_an_argument_error(self):
        for extra, kwargs, needle in (((), dict(phase="review"), "--phase"),
                                      (("--wait-kind", "later"), dict(outcome="WAITING"), "--wait-kind")):
            with self.subTest(needle=needle):
                proc = self.run_cli(self.path, *extra, **kwargs)
                self.assertEqual(2, proc.returncode)
                self.assertIn("invalid choice", proc.stderr)
                self.assertIn(needle, proc.stderr)
                self.assertFalse(self.result_exists(self.path))

    def test_the_same_result_again_succeeds_and_a_different_one_is_refused(self):
        self.assertEqual(0, self.run_cli(self.path, outcome="ERROR", reason="first").returncode)
        target = self.path.with_name("result.json")
        first = target.read_bytes()
        again = self.run_cli(self.path, outcome="ERROR", reason="first")
        self.assertEqual((0, ""), (again.returncode, again.stderr))
        self.assertEqual(first, target.read_bytes())
        for kwargs in (dict(outcome="SKIP", reason="first"), dict(outcome="ERROR", reason="second"),
                       dict(outcome="ERROR", reason="first", head="b" * 40)):
            with self.subTest(kwargs=kwargs):
                different = self.run_cli(self.path, **kwargs)
                self.assertEqual(2, different.returncode)
                self.assertEqual(f"pr-loop result: {DIFFERENT}\n", different.stderr)
                self.assertEqual(first, target.read_bytes())


# ---- the Issue phase ---------------------------------------------------------------------------------------------------------

class LoadIssueTaskTests(TaskCase):
    def load(self, path, repo=REPO, issue=11):
        return plr.load_issue_task(path, repo, issue)

    def assert_mismatch(self, body, *, repo=REPO, issue=11, raw=None):
        path = self.task_file(body, raw=raw)
        with self.assertRaises(ValueError) as caught:
            self.load(path, repo=repo, issue=issue)
        self.assertEqual(ISSUE_MISMATCH, str(caught.exception))

    def test_a_valid_task_is_returned_unchanged(self):
        body = issue_body()
        self.assertEqual(body, self.load(self.task_file(body)))

    def test_the_repository_is_compared_case_insensitively(self):
        self.assertEqual("Acme/Demo", self.load(self.task_file(issue_body(repo="Acme/Demo")), repo="acme/DEMO")["repo"])

    def test_a_task_for_another_repository_or_issue_is_refused(self):
        self.assert_mismatch(issue_body(), repo="acme/other")
        self.assert_mismatch(issue_body(), issue=12)
        self.assert_mismatch(issue_body(repo="acme/other"))
        self.assert_mismatch(issue_body(issue=12))

    def test_the_phase_must_be_issue(self):
        for phase in ("draft", "ready", "review", "", None):
            with self.subTest(phase=phase):
                self.assert_mismatch(issue_body(phase=phase))

    def test_the_nonce_is_exactly_32_lowercase_hex_characters(self):
        for nonce in ("1" * 31, "1" * 33, "", "A" * 32, "g" * 32, 123, None):
            with self.subTest(nonce=nonce):
                self.assert_mismatch(issue_body(nonce=nonce))

    def test_base_sha_must_be_a_full_sha_and_base_branch_a_printable_name(self):
        for base_sha in ("d" * 39, "d" * 41, "g" * 40, "", 1, None):
            with self.subTest(base_sha=base_sha):
                self.assert_mismatch(issue_body(base_sha=base_sha))
        for branch in ("", "x" * 256, "line\nbreak", 1, None, ["main"]):
            with self.subTest(base_branch=branch):
                self.assert_mismatch(issue_body(base_branch=branch))
        self.assertEqual("x" * 255, self.load(self.task_file(issue_body(base_branch="x" * 255)))["base_branch"])

    def test_version_and_issue_must_be_real_integers(self):
        for version in (2, 0, "1", True, 1.0, None):
            with self.subTest(version=version):
                self.assert_mismatch(issue_body(version=version))
        for issue in ("11", True, 11.0, None, 0, -3):
            with self.subTest(issue=issue):
                self.assert_mismatch(issue_body(issue=issue), issue=issue if isinstance(issue, int) else 11)
        self.assert_mismatch(issue_body(issue=True), issue=1)  # True == 1

    def test_every_key_is_required_and_no_other_key_is_allowed(self):
        for key in sorted(plr.ISSUE_TASK_KEYS):
            with self.subTest(missing=key):
                body = issue_body()
                del body[key]
                self.assert_mismatch(body)
        self.assert_mismatch(issue_body(extra=1))

    def test_a_task_that_is_not_a_json_object_is_refused(self):
        for raw in ("[]", "42", "null", '"issue"'):
            with self.subTest(raw=raw):
                self.assert_mismatch(None, raw=raw)

    def test_malformed_json_is_an_error_and_the_size_limit_is_4096_bytes(self):
        with self.assertRaises(ValueError):
            self.load(self.task_file(raw="{not json"))
        exact = json.dumps(issue_body(base_branch="x" * 200))
        padded = exact + " " * (4096 - len(exact))
        self.assertEqual(4096, len(padded.encode()))
        self.assertEqual("x" * 200, self.load(self.task_file(raw=padded))["base_branch"])
        with self.assertRaises(ValueError) as caught:
            self.load(self.task_file(raw=padded + " "))
        self.assertEqual(TOO_LARGE, str(caught.exception))

    def test_the_nonce_is_the_name_of_the_tasks_directory(self):
        path = self.task_file(issue_body(), parent=".pr-loop/" + "2" * 32)
        with self.assertRaises(ValueError) as caught:
            self.load(path)
        self.assertEqual(NONCE_DIR, str(caught.exception))

    def test_a_task_of_the_other_phase_is_refused_by_each_loader_and_neither_loader_accepts_the_others(self):
        # (the keys of the two phases' tasks are different sets, so a task is one or the other)
        pr_task, issue_task = task_body(), issue_body()
        self.assertTrue(plr.ISSUE_TASK_KEYS.isdisjoint({"pr", "start_head"}))
        with self.assertRaises(ValueError) as caught:
            plr.load_issue_task(self.task_file(pr_task), REPO, 42)
        self.assertEqual(ISSUE_MISMATCH, str(caught.exception))
        for phase in ("ready", "draft", "issue"):
            with self.subTest(phase=phase):
                with self.assertRaises(ValueError) as caught:
                    plr.load_task(self.task_file(issue_task), REPO, 11, phase)
                self.assertEqual(MISMATCH, str(caught.exception))
        # the controls: each loader accepts its own
        self.assertEqual(pr_task, plr.load_task(self.task_file(pr_task), REPO, 42, "ready"))
        self.assertEqual(issue_task, self.load(self.task_file(issue_task)))

    def test_both_loaders_judge_the_layout_alike_apart_from_the_legacy_directory(self):
        # (`n` is each loader's own nonce, so that the two tasks of one case are two files)
        cases = (("neutral", lambda n: f".pr-loop/{n}", "task.json", True),
                 ("another file name", lambda n: f".pr-loop/{n}", "task2.json", False),
                 ("another parent", lambda n: f"elsewhere/{n}", "task.json", False),
                 ("a directory that is no nonce", lambda n: f".pr-loop/zz{n}", "task.json", False),
                 ("a nonce of capitals", lambda n: f".pr-loop/{n.upper()}", "task.json", False),
                 ("nested too deep", lambda n: f".pr-loop/x/{n}", "task.json", False))
        for case, parent, name, fine in cases:
            with self.subTest(case=case):
                pr_nonce, issue_nonce = "a" * 32, "b" * 32
                pr_path = self.task_file(task_body(nonce=pr_nonce), parent=parent(pr_nonce), name=name)
                issue_path = self.task_file(issue_body(nonce=issue_nonce), parent=parent(issue_nonce), name=name)
                outcomes = []
                for load in (lambda: plr.load_task(pr_path, REPO, 42, "ready"), lambda: plr.load_issue_task(issue_path, REPO, 11)):
                    try:
                        load()
                        outcomes.append("accepted")
                    except ValueError as exc:
                        outcomes.append("refused" if str(exc) == LAYOUT else str(exc))
                self.assertEqual(["accepted"] * 2 if fine else ["refused"] * 2, outcomes)

    def test_the_legacy_directory_is_read_only_compatibility_of_the_pr_phases_alone(self):
        legacy = ".tmux-ai-pr/tmux-ai-pr-" + NONCE
        self.assertEqual(task_body()["pr"], plr.load_task(self.task_file(task_body(), parent=legacy), REPO, 42, "ready")["pr"])
        with self.assertRaises(ValueError) as caught:
            plr.load_issue_task(self.task_file(issue_body(), parent=legacy, name="task.json"), REPO, 11)
        self.assertEqual(LAYOUT, str(caught.exception))

    def test_a_relative_path_is_refused_before_it_is_read(self):
        with self.assertRaises(ValueError) as caught:
            plr.load_issue_task(Path(".pr-loop") / NONCE / "task.json", REPO, 11)
        self.assertEqual(LAYOUT, str(caught.exception))


class IssueOutcomeGroupsTests(unittest.TestCase):
    """The three groups are the one definition of what the runner does with an outcome (scripts/pr_loop.py `run_issue`)."""

    def test_the_groups_partition_the_outcomes_exactly(self):
        handoff, skip, stop = plr.ISSUE_HANDOFF, plr.ISSUE_SKIP, plr.ISSUE_STOP
        self.assertEqual([set(), set(), set()], [handoff & skip, handoff & stop, skip & stop], "no outcome is in two groups")
        self.assertEqual(plr.ISSUE_OUTCOMES, handoff | skip | stop, "and no outcome is in none")
        self.assertEqual(len(handoff) + len(skip) + len(stop), len(plr.ISSUE_OUTCOMES))
        self.assertTrue(handoff and skip and stop, "no group is empty")

    def test_the_groups_are_the_ones_the_design_names(self):
        self.assertEqual({"READY_FOR_REVIEW", "READY_UNVERIFIED", "DRAFT_PR_CREATED", "DRAFT_CI_BLOCKED", "DRAFT_PENDING"},
                         plr.ISSUE_HANDOFF)
        self.assertEqual({"INVALID", "NEEDS_DECISION", "EXISTING_PR", "EXISTING_WORK", "CLOSED"}, plr.ISSUE_SKIP)
        self.assertEqual({"BLOCKED"}, plr.ISSUE_STOP)

    def test_issue_group_names_each_outcomes_group_and_refuses_what_is_in_none(self):
        for outcome in plr.ISSUE_OUTCOMES:
            with self.subTest(outcome=outcome):
                expected = "handoff" if outcome in plr.ISSUE_HANDOFF else "skip" if outcome in plr.ISSUE_SKIP else "stop"
                self.assertEqual(expected, plr.issue_group(outcome))
        for outcome in ("READY", "DRAFT-BLOCKED", "ENQUEUED", "", "ready_for_review", "ERROR", "WAITING"):
            with self.subTest(outcome=outcome):
                with self.assertRaises(ValueError):
                    plr.issue_group(outcome)

    def test_the_pr_phases_vocabulary_is_untouched_and_phase_outcomes_adds_the_issue_phase(self):
        self.assertEqual({"draft", "ready"}, set(plr.OUTCOMES))
        self.assertEqual({"draft", "ready", "issue"}, set(plr.PHASE_OUTCOMES))
        self.assertEqual(plr.ISSUE_OUTCOMES, plr.PHASE_OUTCOMES["issue"])
        self.assertTrue(set(plr.OUTCOMES["draft"] | plr.OUTCOMES["ready"]).isdisjoint(plr.ISSUE_OUTCOMES),
                        "a word of one phase is never a result of the other")


class WriteIssueResultTests(TaskCase):
    def setUp(self):
        super().setUp()
        self.task = issue_body()
        self.path = self.task_file(self.task)

    def write(self, outcome="INVALID", reason="every claim was refuted", **fields):
        plr.write_issue_result(self.path, self.task, outcome=outcome, reason=reason, **fields)
        return self.result_of(self.path)

    def refused(self, outcome="INVALID", reason="why", **fields):
        with self.assertRaises(ValueError) as caught:
            plr.write_issue_result(self.path, self.task, outcome=outcome, reason=reason, **fields)
        self.assertFalse(self.result_exists(self.path), "nothing was published")
        return str(caught.exception)

    def test_the_result_has_exactly_the_documented_keys_and_a_lowercase_head(self):
        result = self.write("DRAFT_PR_CREATED", "CI is running", pr=7, head="A" * 40)
        self.assertEqual(ISSUE_RESULT_KEYS, set(result))
        self.assertEqual(plr.ISSUE_RESULT_KEYS, set(result))
        self.assertEqual(dict(self.task, outcome="DRAFT_PR_CREATED", reason="CI is running", pr=7, head_sha="a" * 40,
                              umbrella=None, members=[]), result)

    def test_a_result_with_no_pr_carries_null_for_the_pr_and_for_the_umbrella(self):
        result = self.write("INVALID", "refuted")
        self.assertEqual((None, None, None, []), (result["pr"], result["head_sha"], result["umbrella"], result["members"]))

    def test_every_outcome_is_accepted_in_its_own_shape(self):
        for outcome in sorted(plr.ISSUE_OUTCOMES):
            with self.subTest(outcome=outcome):
                self.setUp()
                with_pr = outcome in plr.ISSUE_HANDOFF
                result = self.write(outcome, "synthetic", **(dict(pr=7, head="b" * 40) if with_pr else {}))
                self.assertEqual(outcome, result["outcome"])

    def test_an_outcome_of_no_group_is_refused(self):
        for outcome in ("READY", "DRAFT-BLOCKED", "ENQUEUED", "ready_for_review", "", "ERROR"):
            with self.subTest(outcome=outcome):
                self.assertIn("not one of an Issue run's", self.refused(outcome))

    def test_a_handoff_must_carry_its_pr_and_head(self):
        for outcome in sorted(plr.ISSUE_HANDOFF):
            with self.subTest(outcome=outcome):
                self.assertIn(f"{outcome} needs the PR it handed over", self.refused(outcome))

    def test_an_outcome_with_no_pr_to_drive_must_not_carry_one(self):
        for outcome in ("INVALID", "NEEDS_DECISION", "EXISTING_WORK", "CLOSED"):
            with self.subTest(outcome=outcome):
                self.assertIn(f"{outcome} must not carry a PR", self.refused(outcome, pr=7, head="b" * 40))

    def test_existing_pr_and_blocked_may_carry_a_pr_and_need_none(self):
        for outcome in ("EXISTING_PR", "BLOCKED"):
            with self.subTest(outcome=outcome):
                self.setUp()
                self.assertEqual(7, self.write(outcome, "synthetic", pr=7, head="b" * 40)["pr"])
                self.setUp()
                self.assertIsNone(self.write(outcome, "synthetic")["pr"])

    def test_pr_and_head_go_together_and_are_a_positive_integer_and_a_full_sha(self):
        self.assertIn("pr and head_sha go together", self.refused("EXISTING_PR", pr=7))
        self.assertIn("pr and head_sha go together", self.refused("EXISTING_PR", head="b" * 40))
        for pr in (0, -1, "7", True, 7.0):
            with self.subTest(pr=pr):
                self.assertIn("pr is not a positive integer", self.refused("EXISTING_PR", pr=pr, head="b" * 40))
        for head in ("b" * 39, "b" * 41, "g" * 40, "", "abc"):
            with self.subTest(head=head):
                self.assertIn("head_sha is not a full lowercase SHA", self.refused("EXISTING_PR", pr=7, head=head))

    def test_an_umbrella_names_one_to_four_distinct_sub_issues_and_the_issue_is_one_of_them_or_the_umbrella(self):
        result = self.write("DRAFT_PR_CREATED", "x", pr=7, head="b" * 40, umbrella=10, members=[12, 11])
        self.assertEqual((10, [11, 12]), (result["umbrella"], result["members"]), "sorted")
        self.setUp()
        self.assertEqual([11], self.write(umbrella=10, members=[11, 11])["members"], "a repeated member is one member")
        for case, fields, expected in (
                ("no members", dict(umbrella=10), "an umbrella names 1 to 4 distinct sub-issues"),
                ("five", dict(umbrella=10, members=[11, 12, 13, 14, 15]), "an umbrella names 1 to 4 distinct sub-issues"),
                ("not integers", dict(umbrella=10, members=[11, "12"]), "an umbrella names 1 to 4 distinct sub-issues"),
                ("a bool", dict(umbrella=10, members=[True]), "an umbrella names 1 to 4 distinct sub-issues"),
                ("members without an umbrella", dict(members=[11]), "members are only for an umbrella"),
                ("an umbrella that is a member", dict(umbrella=11, members=[11, 12]), "the umbrella is not one of its own"),
                ("a zero umbrella", dict(umbrella=0, members=[11]), "umbrella is not a positive integer"),
                ("neither the umbrella nor a member", dict(umbrella=20, members=[21]),
                 "the Issue is neither the umbrella nor one of its sub-issues")):
            with self.subTest(case=case):
                self.setUp()
                self.assertIn(expected, self.refused(**fields))

    def test_the_issue_may_be_the_umbrella_itself(self):
        task = issue_body(issue=10, nonce="5" * 32)
        path = self.task_file(task)
        plr.write_issue_result(path, task, outcome="INVALID", reason="x", umbrella=10, members=[11, 12])
        self.assertEqual((10, [11, 12]), (self.result_of(path)["umbrella"], self.result_of(path)["members"]))

    def test_the_reason_is_one_clean_line_clipped_to_600_characters(self):
        result = self.write(reason="first\nsecond\tthird\x07  fourth " + "z" * 700)
        self.assertEqual("first second third fourth " + "z" * (600 - len("first second third fourth ")), result["reason"])
        self.assertEqual(600, len(result["reason"]))

    def test_a_result_that_is_larger_than_the_runner_reads_is_refused(self):
        # (a task that is itself nearly 4096 bytes: the result repeats it and adds to it)
        task = issue_body(repo="o" * 3500, nonce="6" * 32)
        path = self.task_file(task, parent=".pr-loop/" + "6" * 32)
        with self.assertRaises(ValueError) as caught:
            plr.write_issue_result(path, task, outcome="INVALID", reason="x" * 600)
        self.assertIn("larger than the runner reads", str(caught.exception))
        self.assertFalse(self.result_exists(path))
        plr.write_issue_result(path, task, outcome="INVALID", reason="x")  # the control: the same task, a shorter reason
        self.assertLessEqual(len(path.with_name("result.json").read_bytes()), 4096)

    def test_every_result_the_writer_publishes_is_valid_by_the_readers_check_and_a_damaged_one_is_not(self):
        published = self.write("DRAFT_PR_CREATED", "x", pr=7, head="b" * 40, umbrella=10, members=[11, 12])
        self.assertIsNone(plr.issue_result_problem(published))
        for case, change, expected in (
                ("an extra key", dict(extra=1), "exactly the documented keys"),
                ("an unknown outcome", dict(outcome="MERGED"), "not one of an Issue run's"),
                ("a PR phase's outcome", dict(outcome="ENQUEUED"), "not one of an Issue run's"),
                ("an uppercase head", dict(head_sha="B" * 40), "head_sha is not a full lowercase SHA"),
                ("a head without a pr", dict(pr=None), "pr and head_sha go together"),
                ("a reason with a newline", dict(reason="a\nb"), "one printable line"),
                ("a long reason", dict(reason="x" * 601), "one printable line"),
                ("unsorted members", dict(members=[12, 11]), "an umbrella names 1 to 4"),
                ("a task that is not one", dict(base_sha="x"), "does not repeat a valid task"),
                ("a bool pr", dict(pr=True), "pr is not a positive integer")):
            with self.subTest(case=case):
                self.assertIn(expected, plr.issue_result_problem(dict(published, **change)))
        missing = dict(published)
        del missing["members"]
        self.assertIn("exactly the documented keys", plr.issue_result_problem(missing))
        for not_a_dict in (None, [], "x", 3):
            self.assertIn("exactly the documented keys", plr.issue_result_problem(not_a_dict))

    def test_a_different_second_result_is_refused_and_an_identical_republish_is_accepted_like_a_pr_result(self):
        self.write("INVALID", "first")
        target = self.path.with_name("result.json")
        first = target.read_bytes()
        self.write("INVALID", "first")  # identical: accepted, nothing changes
        self.assertEqual(first, target.read_bytes())
        for fields in (dict(outcome="INVALID", reason="second"), dict(outcome="NEEDS_DECISION", reason="first")):
            with self.subTest(fields=fields):
                with self.assertRaises(ValueError) as caught:
                    plr.write_issue_result(self.path, self.task, **fields)
                self.assertEqual(DIFFERENT, str(caught.exception))
                self.assertEqual(first, target.read_bytes())
        # the PR-phase writer has the same rule (the two copies of the publish step are kept in step by this test)
        pr_path = self.task_file(task_body(), parent=".pr-loop/" + "7" * 32)
        plr.write_result(pr_path, task_body(nonce="7" * 32), outcome="ERROR", head=HEAD, reason="first")
        with self.assertRaises(ValueError) as caught:
            plr.write_result(pr_path, task_body(nonce="7" * 32), outcome="ERROR", head=HEAD, reason="second")
        self.assertEqual(DIFFERENT, str(caught.exception))

    def test_the_result_is_published_atomically_complete_or_absent(self):
        seen = []
        real_link = os.link

        def spying(source, destination, *args, **kwargs):
            seen.append(Path(source).read_text())  # complete before it appears under its name
            return real_link(source, destination, *args, **kwargs)
        with unittest.mock.patch.object(plr.os, "link", spying):
            self.write("INVALID", "x")
        self.assertEqual(1, len(seen))
        self.assertEqual(self.result_of(self.path), json.loads(seen[0]))
        self.assertEqual([], [name for name in os.listdir(self.path.parent) if name not in ("task.json", "result.json")],
                         "no temporary file is left")


class IssueCommandLineTests(TaskCase):
    def run_cli(self, path, *extra, repo=REPO, issue="11", outcome="INVALID", reason="refuted", phase="issue"):
        args = [sys.executable, "-B", str(SCRIPT), "--task", str(path), "--repo", repo, "--phase", phase,
                "--outcome", outcome, "--reason", reason]
        if issue is not None:
            args += ["--issue", issue]
        return subprocess.run(args + list(extra), capture_output=True, text=True, timeout=30,
                              env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))

    def setUp(self):
        super().setUp()
        self.path = self.task_file(issue_body())

    def test_a_valid_invocation_publishes_the_result(self):
        proc = self.run_cli(self.path)
        self.assertEqual((0, "", ""), (proc.returncode, proc.stdout, proc.stderr))
        self.assertEqual(dict(issue_body(), outcome="INVALID", reason="refuted", pr=None, head_sha=None, umbrella=None,
                              members=[]), self.result_of(self.path))

    def test_a_handoff_carries_its_pr_and_head_and_an_umbrella_its_members(self):
        proc = self.run_cli(self.path, "--pr", "7", "--head", "B" * 40, "--umbrella", "10", "--member", "12", "--member", "11",
                            outcome="READY_FOR_REVIEW", reason="signed")
        self.assertEqual((0, ""), (proc.returncode, proc.stderr))
        result = self.result_of(self.path)
        self.assertEqual((7, "b" * 40, 10, [11, 12]), (result["pr"], result["head_sha"], result["umbrella"], result["members"]))

    def test_what_the_task_or_the_result_cannot_carry_is_refused_with_exit_2_and_no_result(self):
        for kwargs, extra, message in (
                (dict(repo="acme/other"), (), ISSUE_MISMATCH),
                (dict(issue="12"), (), ISSUE_MISMATCH),
                (dict(outcome="READY_FOR_REVIEW"), (), "invalid pr-loop Issue result: READY_FOR_REVIEW needs the PR it handed over"),
                (dict(outcome="ENQUEUED"), (), "invalid pr-loop Issue result: the outcome is not one of an Issue run's"),
                (dict(), ("--pr", "7", "--head", "b" * 40), "invalid pr-loop Issue result: INVALID must not carry a PR"),
                (dict(), ("--pr", "7"), "--pr and --head go together"),
                (dict(), ("--head", "b" * 40), "--pr and --head go together"),
                (dict(), ("--member", "12"), "invalid pr-loop Issue result: members are only for an umbrella"),
                (dict(issue=None), (), "--phase issue needs --issue"),
                (dict(), ("--wait-kind", "person"), "--wait-kind, --person-handoff and --draft-evidence are for the draft and "
                                                     "ready phases"),
                (dict(), ("--draft-evidence", "/tmp/x.json"), "--wait-kind, --person-handoff and --draft-evidence are for the "
                                                               "draft and ready phases")):
            with self.subTest(kwargs=kwargs, extra=extra):
                proc = self.run_cli(self.path, *extra, **kwargs)
                self.assertEqual(2, proc.returncode, proc.stderr)
                self.assertIn(f"pr-loop result: {message}", proc.stderr)
                self.assertEqual("", proc.stdout)
                self.assertFalse(self.result_exists(self.path))

    def test_a_pr_phase_task_is_refused_by_the_issue_phase_and_the_other_way_round(self):
        pr_path = self.task_file(task_body(), parent=".pr-loop/" + "8" * 32)
        proc = self.run_cli(pr_path, issue="42")
        self.assertEqual((2, f"pr-loop result: {ISSUE_MISMATCH}\n"), (proc.returncode, proc.stderr))
        self.assertFalse(self.result_exists(pr_path))
        other = subprocess.run([sys.executable, "-B", str(SCRIPT), "--task", str(self.path), "--repo", REPO, "--pr", "11",
                                "--phase", "ready", "--head", HEAD, "--outcome", "ERROR", "--reason", "x", "--issue", "11"],
                               capture_output=True, text=True, timeout=30)
        self.assertEqual((2, "pr-loop result: --issue, --umbrella and --member are for --phase issue\n"),
                         (other.returncode, other.stderr))
        mismatched = subprocess.run([sys.executable, "-B", str(SCRIPT), "--task", str(self.path), "--repo", REPO, "--pr", "11",
                                     "--phase", "ready", "--head", HEAD, "--outcome", "ERROR", "--reason", "x"],
                                    capture_output=True, text=True, timeout=30)
        self.assertEqual((2, f"pr-loop result: {MISMATCH}\n"), (mismatched.returncode, mismatched.stderr))
        self.assertFalse(self.result_exists(self.path))

    def test_the_pr_phases_still_need_their_pr_and_head(self):
        proc = subprocess.run([sys.executable, "-B", str(SCRIPT), "--task", str(self.path), "--repo", REPO, "--phase", "ready",
                               "--outcome", "ERROR", "--reason", "x"], capture_output=True, text=True, timeout=30)
        self.assertEqual(2, proc.returncode)
        self.assertIn("the following arguments are required: --pr, --head", proc.stderr)

    def test_the_issue_phase_is_a_phase_choice_and_an_unknown_one_still_is_not(self):
        self.assertEqual(2, self.run_cli(self.path, phase="review").returncode)

    def test_the_same_result_again_succeeds_and_a_different_one_is_refused(self):
        self.assertEqual(0, self.run_cli(self.path, reason="first").returncode)
        first = self.path.with_name("result.json").read_bytes()
        self.assertEqual(0, self.run_cli(self.path, reason="first").returncode)
        different = self.run_cli(self.path, reason="second")
        self.assertEqual((2, f"pr-loop result: {DIFFERENT}\n"), (different.returncode, different.stderr))
        self.assertEqual(first, self.path.with_name("result.json").read_bytes())


class IssuePhaseMarkerTests(unittest.TestCase):
    def test_the_marker_is_named_once_here_and_is_a_plain_token(self):
        self.assertRegex(plr.ISSUE_PHASE_MARKER, r"^[a-z0-9-]+$")
        self.assertEqual(1, SCRIPT.read_text().count(plr.ISSUE_PHASE_MARKER), "the helper says it once, where it is defined")


if __name__ == "__main__":
    unittest.main()
