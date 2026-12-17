"""Impact selection over real Git merges, and fail-closed job result checks."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "ci-impact.py"
spec = importlib.util.spec_from_file_location("impact", SCRIPT)
impact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(impact)


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = {**os.environ, "GIT_AUTHOR_NAME": "CI test", "GIT_COMMITTER_NAME": "CI test",
                    "GIT_AUTHOR_EMAIL": "test@example.org", "GIT_COMMITTER_EMAIL": "test@example.org"}
        self.git("init", "-q")
        self.write("runtime.go")
        self.write(".agents/skills/a/SKILL.md")
        self.write("docs/superpowers/plans/design.md")
        self.write("scripts/pr_loop.py")
        self.write("scripts/other.py")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, env=self.env,
                                       stderr=subprocess.DEVNULL).decode().strip()

    def write(self, path, body="original"):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(body)

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture", "--allow-empty")
        return self.git("rev-parse", "HEAD")

    def cli(self, *args, env=None):
        return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=self.root,
                              env={**self.env, **(env or {})}, capture_output=True, text=True, timeout=30)

    def context(self):
        head = self.git("rev-parse", "HEAD")
        self.git("checkout", "--detach", self.base)
        self.git("merge", "--no-ff", "-qm", "frozen merge", head)
        merge = self.git("rev-parse", "HEAD")
        event = {"pull_request": {"number": 1,
                 "head": {"sha": head, "repo": {"full_name": "acme/pilot"}},
                 "base": {"sha": self.base, "repo": {"full_name": "acme/pilot"}}}}
        event_path = self.root / ".git/event.json"
        event_path.write_text(json.dumps(event))
        return {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(event_path),
                "GITHUB_REPOSITORY": "acme/pilot", "GITHUB_SHA": merge}, event

    def outputs_of(self, change):
        """The CLI's key=value outputs for `change` applied to the base commit, over a real merge."""
        self.git("checkout", "-q", "--detach", self.base)
        self.git("reset", "-q", "--hard")
        change()
        self.commit()
        env, _ = self.context()
        result = self.cli(env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        outputs = {}
        for line in result.stdout.splitlines():
            key, sep, value = line.partition("=")
            self.assertEqual(sep, "=", result.stdout)
            outputs[key] = value
        self.assertIn("profile", outputs, result.stdout)
        self.assertIn("run_skill_tests", outputs, result.stdout)
        return outputs

    def profile_of(self, change):
        """The CLI's profile for `change` applied to the base commit, over a real merge."""
        return self.outputs_of(change)["profile"]

    def test_skill_change_and_design_document_select_skills(self):
        self.write(".agents/skills/a/script.py", "print('test')")
        self.write("docs/superpowers/plans/design.md", "updated")
        self.commit()
        env, _ = self.context()
        summary = self.root / ".git/summary.md"
        result = self.cli(env={**env, "GITHUB_STEP_SUMMARY": str(summary)})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "profile=skills\nrun_skill_tests=true\n")
        self.assertIn("**skills**", summary.read_text())

    def test_pr_loop_runner_alone_or_with_skill_or_design_document_selects_skills(self):
        # The runner is read only by the skills job's tests. A design document next to it
        # must not downgrade the result to docs: skill-test still has to run.
        cases = {
            "runner alone": lambda: self.write("scripts/pr_loop.py", "changed"),
            "runner and a skill file": lambda: (self.write("scripts/pr_loop.py", "changed"),
                                                self.write(".agents/skills/a/script.py", "x")),
            "runner and a design document": lambda: (self.write("scripts/pr_loop.py", "changed"),
                                                     self.write("docs/superpowers/plans/design.md", "updated")),
        }
        for name, change in cases.items():
            with self.subTest(name):
                self.assertEqual(self.profile_of(change), "skills")

    def test_runner_next_to_any_other_input_is_full(self):
        others = {
            "README.md": lambda: self.write("README.md", "docs"),
            "Go source": lambda: self.write("runtime.go", "changed"),
            "Go test": lambda: self.write("cmd/pilot/cmd/x_test.go", "package cmd"),
            "this script": lambda: self.write("scripts/ci-impact.py", "changed"),
            "another script": lambda: self.write("scripts/other.py", "changed"),
            "script test": lambda: self.write("scripts/tests/x.py", "changed"),
            "workflow": lambda: self.write(".github/workflows/ci.yml", "changed"),
            "Makefile": lambda: self.write("Makefile", "changed"),
        }
        for name, other in others.items():
            with self.subTest(name):
                self.assertEqual(self.profile_of(lambda: (self.write("scripts/pr_loop.py", "changed"), other())), "full")

    def test_only_the_exact_runner_path_is_a_skills_path(self):
        # A prefix match would turn scripts/pr_loop.py/x.go (a Go package directory) into a
        # skipped change.
        lookalikes = ["scripts/pr_loop.py.bak", "scripts/pr_loop.pyc", "scripts/pr_loop.py/x",
                      "scripts/pr_loop.py/x.go", "scripts/pr_loop.py~", "scripts/pr_loop.py/",
                      "scripts/pr_loop", "scripts/pr_loop_result.py", "x/scripts/pr_loop.py",
                      "Scripts/pr_loop.py", "scripts/Pr_loop.py", "./scripts/pr_loop.py",
                      "scripts//pr_loop.py", "/scripts/pr_loop.py", "scripts/../scripts/pr_loop.py",
                      " scripts/pr_loop.py", "scripts/pr_loop.py\n", "scripts", "scripts/", ""]
        self.assertEqual(impact.path_kind("scripts/pr_loop.py"), "skills")
        for path in lookalikes:
            with self.subTest(path=path):
                self.assertEqual(impact.path_kind(path), "full")
                self.assertEqual(impact.classify([".agents/skills/a/SKILL.md", path]), "full")
                self.assertEqual(impact.classify(["scripts/pr_loop.py", path]), "full")

    def test_the_declared_constants_are_what_path_kind_uses(self):
        # cmd/pilot/cmd reads these constants, so path_kind must not carry a list of its own.
        for prefix in impact.SKILL_PREFIXES:
            self.assertEqual(impact.path_kind(prefix + "x/y"), "skills", prefix)
        for name in impact.SKILL_FILES:
            self.assertEqual(impact.path_kind(name), "skills", name)
        for prefix in impact.DOC_PREFIXES:
            self.assertEqual(impact.path_kind(prefix + "x.md"), "docs", prefix)
            self.assertEqual(impact.path_kind(prefix + "x.yaml"), "full", prefix)
        self.assertEqual(impact.SKILL_FILES, frozenset({"scripts/pr_loop.py"}))
        self.assertEqual(impact.path_kind("README.md"), "full")

    def test_removing_the_runner_is_a_skills_change(self):
        self.assertEqual(self.profile_of(lambda: self.git("rm", "-q", "scripts/pr_loop.py")), "skills")

    def test_mode_only_change_of_the_runner_is_a_skills_change(self):
        # Only the mode differs: the content is the fixture's, and commit() stages the real file mode.
        self.assertEqual(self.profile_of(lambda: os.chmod(self.root / "scripts/pr_loop.py", 0o755)), "skills")

    def test_moving_the_runner_is_judged_by_both_paths(self):
        # The selection lists the removed and the added path (--no-renames).
        moves = {
            "next to it": ("scripts/pr_loop2.py", "full"),
            "beside another script": ("scripts/other2.py", "full"),
            "into skills": (".agents/skills/_shared/scripts/pr_loop.py", "skills"),
        }
        for name, (target, want) in moves.items():
            with self.subTest(name):
                def move(target=target):
                    (self.root / target).parent.mkdir(parents=True, exist_ok=True)
                    self.git("mv", "scripts/pr_loop.py", target)
                self.assertEqual(self.profile_of(move), want)

    def test_runtime_file_moved_onto_the_runner_path_is_full(self):
        self.assertEqual(self.profile_of(lambda: self.git("mv", "-f", "runtime.go", "scripts/pr_loop.py")), "full")

    def test_runner_replaced_by_a_directory_is_full(self):
        def replace():
            self.git("rm", "-q", "scripts/pr_loop.py")
            self.write("scripts/pr_loop.py/x.go", "package x")
        self.assertEqual(self.profile_of(replace), "full")

    def test_design_docs_select_docs(self):
        self.write("docs/superpowers/plans/design.md", "updated")
        self.commit()
        env, _ = self.context()
        self.assertEqual(self.cli(env=env).stdout, "profile=docs\nrun_skill_tests=false\n")

    def test_skill_test_trigger_selection(self):
        for path, want_profile, want_skill in (
            ("runtime.go", "full", "false"),
            ("internal/spec/x_test.go", "full", "false"),
            ("docs/evidence/x/y.md", "docs", "false"),
            (".agents/skills/a/SKILL.md", "skills", "true"),
            (".claude/skills/a/SKILL.md", "skills", "true"),
            ("scripts/pr_loop.py", "skills", "true"),
            ("Makefile", "full", "true"),
            (".github/workflows/ci.yml", "full", "true"),
            ("scripts/ci-impact.py", "full", "true"),
            ("AGENTS.md", "full", "true"),
            ("CLAUDE.md", "full", "true"),
            # Read by a skill suite (derived: see SkillTestTriggerTests).
            (".github/pr-evidence.json", "full", "true"),
            (".github/secret-scan.json", "full", "true"),
            (".codex/agents/pr-reviewer.toml", "full", "true"),
            ("images/evidence-controller/launch.py", "full", "true"),
            ("internal/freeiparpc/testdata/user-show.json", "full", "true"),
            ("scripts/ci-validation-reuse.py", "full", "true"),
            ("README.md", "full", "true"),
            ("go.mod", "full", "true"),
            # Not read by any suite: a glob is one level deep, a file entry is exact.
            ("scripts/sub/x.py", "full", "false"),
            ("scripts/x.sh", "full", "false"),
            ("internal/freeiparpc/testdata/x.status", "full", "false"),
            ("internal/freeiparpc/client.go", "full", "false"),
            ("images/evidence-controller/new.txt", "full", "false"),
            ("go.sum", "full", "false"),
            ("playbooks/apply/x.yml", "full", "false"),
        ):
            with self.subTest(path=path):
                out = self.outputs_of(lambda p=path: self.write(p, "changed"))
                self.assertEqual(out["profile"], want_profile)
                self.assertEqual(out["run_skill_tests"], want_skill)

    def test_runtime_moved_into_allowlist_still_selects_full(self):
        self.git("mv", "runtime.go", ".agents/skills/a/runtime.go")
        self.commit()
        env, _ = self.context()
        self.assertEqual(self.cli(env=env).stdout, "profile=full\nrun_skill_tests=true\n")

    def test_deleted_skill_is_classified_and_odd_filename_is_not_split(self):
        self.git("rm", ".agents/skills/a/SKILL.md")
        self.write(".agents/skills/a/space and\nnewline.md")
        self.commit()
        env, _ = self.context()
        self.assertEqual(self.cli(env=env).stdout, "profile=skills\nrun_skill_tests=true\n")

    def test_fork_non_pr_bad_event_missing_history_and_wrong_checkout_run_full(self):
        self.write(".agents/skills/a/script.py")
        self.commit()
        env, event = self.context()
        for override in ({"GITHUB_EVENT_NAME": "push"}, {"GITHUB_EVENT_NAME": "workflow_dispatch"},
                         {"GITHUB_SHA": "0" * 40}, {"GITHUB_EVENT_PATH": "/does/not/exist"}):
            with self.subTest(override=override):
                self.assertEqual(self.cli(env={**env, **override}).stdout, "profile=full\nrun_skill_tests=true\n")
        event["pull_request"]["head"]["repo"]["full_name"] = "fork/pilot"
        Path(env["GITHUB_EVENT_PATH"]).write_text(json.dumps(event))
        self.assertEqual(self.cli(env=env).stdout, "profile=full\nrun_skill_tests=true\n")
        Path(env["GITHUB_EVENT_PATH"]).write_text("not JSON")
        self.assertEqual(self.cli(env=env).stdout, "profile=full\nrun_skill_tests=true\n")

    def test_empty_change_is_full(self):
        self.commit()
        env, _ = self.context()
        self.assertEqual(self.cli(env=env).stdout, "profile=full\nrun_skill_tests=true\n")

    def test_mixed_shared_and_unknown_paths_are_full(self):
        paths = ["go.mod", "go.sum", "Makefile", ".github/workflows/ci.yml", "scripts/ci-impact.py",
                 "internal/spec/example_test.go", "cmd/pilot/cmd/example_test.go",
                 "playbooks/apply/wazuh-manager-apply.yml", "playbooks/apply/tasks/shared.yml",
                 "docs/verification/wazuh-fim.md", "docs/runbooks/example.md", "README.md",
                 "group_vars/example.yml", "contracts/example.yml", "new-folder/input",
                 ".agents/config.toml", ".claude/settings.json", "docs/superpowers/plans/input.yaml"]
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(impact.classify([".agents/skills/a/SKILL.md", path]), "full")

    def test_base_advance_uses_actual_tested_parent_not_stale_event_base(self):
        # The actual tested base has advanced. Compare the tested merge against
        # its first parent rather than assuming the PR event describes that base.
        self.write("runtime.go", "new base")
        actual_base = self.commit()
        self.git("checkout", "--detach", self.base)
        self.write(".agents/skills/a/SKILL.md", "changed skill")
        head = self.commit()
        self.git("checkout", "--detach", actual_base)
        self.git("merge", "--no-ff", "-qm", "merge", head)
        merge = self.git("rev-parse", "HEAD")
        event = {"pull_request": {"number": 1,
                 "head": {"sha": head, "repo": {"full_name": "acme/pilot"}},
                 "base": {"sha": self.base, "repo": {"full_name": "acme/pilot"}}}}
        path = self.root / ".git/event.json"
        path.write_text(json.dumps(event))
        env = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(path),
               "GITHUB_REPOSITORY": "acme/pilot", "GITHUB_SHA": merge}
        self.assertEqual(self.cli(env=env).stdout, "profile=skills\nrun_skill_tests=true\n")


def _load(name, path):
    found = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(found)
    found.loader.exec_module(module)
    return module


REPO = SCRIPT.parents[1]
# The hand-written list this check replaced: the paths the first version of needs_skill_tests knew.
FIRST_TRIGGER_PREFIXES = (".agents/", ".claude/")
FIRST_TRIGGER_FILES = frozenset({"scripts/pr_loop.py", "Makefile", ".github/workflows/ci.yml",
                                 "scripts/ci-impact.py", "AGENTS.md", "CLAUDE.md"})
# Paths a skill suite reads that the first list did not name (each is a tracked file).
MISSED_BY_THE_FIRST_LIST = (".github/pr-evidence.json", ".github/secret-scan.json", ".codex/agents/pr-reviewer.toml",
                            "images/evidence-controller/launch.py", "internal/freeiparpc/testdata/user-show.json",
                            "scripts/ci-validation-reuse.py", "README.md", "go.mod")
# A derived "file" source that names a tracked DIRECTORY: the derivation cannot say which files below it are read, so each
# one needs a reason here (and must still be a derived source, or the entry is stale).
DIRECTORY_SOURCES = {
    "scripts": "a sys.path entry of test_pr_loop.py: only scripts/pr_loop.py is imported, and it is a trigger file",
}


def trigger_gaps(derived, tracked, needs=None):
    """What `derive` says some suite reads that `needs_skill_tests` would not run the suites for.

    derived: the result of skill_suites.derive. tracked: the tracked paths. Every derived file is checked by its name;
    every derived glob against each tracked path it matches; a source naming a tracked directory is a gap unless every
    tracked file below it runs the suites or DIRECTORY_SOURCES gives a reason; a failed derivation is a gap. Returns
    sorted "path (suite: why)" strings."""
    needs = needs or impact.needs_skill_tests
    tracked = list(tracked)
    gaps = []
    for suite, info in sorted(derived.items()):
        if "error" in info:
            gaps.append(f"{suite}: the derivation failed ({info['error']}), so what it reads is not known")
            continue
        for source, why in sorted(info["files"].items()):
            below = [path for path in tracked if path.startswith(source + "/")]
            if below:
                if source not in DIRECTORY_SOURCES and not all(needs([path]) for path in below):
                    gaps.append(f"{source} (a directory read by {suite}: {why}; some files below it do not run the "
                                "suites: give it a reason in DIRECTORY_SOURCES)")
            elif not needs([source]):
                gaps.append(f"{source} ({suite}: {why})")
        for pattern, why in sorted(info["globs"].items()):
            for path in tracked:
                if _SUITES.matches(pattern, path) and not needs([path]):
                    gaps.append(f"{path} ({suite}: {pattern}, {why})")
    return sorted(set(gaps))


def stale_directory_reasons(derived, tracked):
    """DIRECTORY_SOURCES entries that no suite reads as a directory any more, or whose files all run the suites anyway."""
    read = {source for info in derived.values() for source in info.get("files", {})}
    return sorted(f"DIRECTORY_SOURCES names {name}: no suite reads it as a directory any more, or every file below it "
                  "already runs the suites; remove it" for name in DIRECTORY_SOURCES
                  if name not in read or all(impact.needs_skill_tests([path]) for path in tracked
                                              if path.startswith(name + "/")))


_SUITES = _load("skill_suites", REPO / ".agents/skills/_shared/scripts/skill_suites.py")


class SkillTestTriggerTests(unittest.TestCase):
    """The trigger list of needs_skill_tests must cover everything the skill suites can read (AGENTS.md section 5.7).

    The `skills` job's `make skill-test` step is skipped when no changed path is in the list, so a path a suite reads
    that is missing from it lets a PR go green and fail on main. The list is checked against the repository's own
    derivation of what the suites read (`skill_suites.derive`: pure `ast` analysis, no process, no network)."""

    @classmethod
    def setUpClass(cls):
        done = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"], capture_output=True, check=True, timeout=60)
        cls.tracked = [name.decode() for name in done.stdout.split(b"\0") if name]
        cls.derived = _SUITES.derive(str(REPO))

    def patched(self, prefixes=None, files=None, globs=None):
        stack = [mock.patch.object(impact, "SKILL_TEST_TRIGGER_PREFIXES",
                                   impact.SKILL_TEST_TRIGGER_PREFIXES if prefixes is None else prefixes),
                 mock.patch.object(impact, "SKILL_TEST_TRIGGER_FILES",
                                   impact.SKILL_TEST_TRIGGER_FILES if files is None else files),
                 mock.patch.object(impact, "SKILL_TEST_TRIGGER_GLOBS",
                                   impact.SKILL_TEST_TRIGGER_GLOBS if globs is None else globs)]
        for each in stack:
            each.start()
            self.addCleanup(each.stop)

    def test_every_path_a_suite_reads_runs_the_suites(self):
        self.assertEqual([], trigger_gaps(self.derived, self.tracked))
        self.assertEqual([], stale_directory_reasons(self.derived, self.tracked))

    def test_the_derivation_found_something_to_check(self):
        # A derivation that returned nothing would make the check above pass for the wrong reason.
        self.assertGreaterEqual(len(self.derived), 6, sorted(self.derived))
        sources = [s for info in self.derived.values() for key in ("files", "globs") for s in info.get(key, {})]
        self.assertGreater(len(sources), 150)
        for expected in (".github/pr-evidence.json", "internal/freeiparpc/testdata/*.json", "scripts/*.py", ".codex/**"):
            self.assertIn(expected, sources)

    def test_every_secret_scan_exemption_names_a_path_that_runs_the_suites(self):
        # test_secret_scan reads every file an exemption names to check the exemption is still needed. The derivation
        # reports that read as wide (the paths come from the JSON), so the data is read here.
        allowed = json.loads((REPO / ".github/secret-scan.json").read_text())["allow"]
        self.assertTrue(allowed)
        for entry in allowed:
            with self.subTest(path=entry["path_glob"]):
                self.assertIn(entry["path_glob"], self.tracked)
                self.assertTrue(impact.needs_skill_tests([entry["path_glob"]]))

    def test_the_check_reports_a_derived_file_the_list_lacks(self):
        self.patched(files=impact.SKILL_TEST_TRIGGER_FILES - {".github/pr-evidence.json"})
        gaps = trigger_gaps(self.derived, self.tracked)
        self.assertEqual({".github/pr-evidence.json"}, {g.split(" (")[0] for g in gaps}, gaps)
        self.assertEqual(2, len(gaps), "both suites that read it are reported")

    def test_the_check_reports_a_derived_glob_and_prefix_the_list_lacks(self):
        self.patched(prefixes=(".agents/", ".claude/"),
                     globs=(("scripts/", ".py"),))
        gaps = trigger_gaps(self.derived, self.tracked)
        self.assertTrue(gaps)
        self.assertTrue(all(g.startswith((".codex/", "internal/freeiparpc/testdata/")) for g in gaps), gaps)
        self.assertTrue(any(g.startswith(".codex/agents/") for g in gaps))
        self.assertTrue(any(g.startswith("internal/freeiparpc/testdata/user-show.json") for g in gaps))

    def test_the_check_reports_a_made_up_source_exactly(self):
        fake = {"fake": {"files": {"scripts/new/thing.sh": "read_text at t.py:1", "README.md": "read"},
                         "globs": {"zzz/*.txt": "glob at t.py:2", "scripts/*.py": "glob"}}}
        tracked = ["zzz/a.txt", "zzz/b.md", "zzz/sub/c.txt", "scripts/x.py", "scripts/new/thing.sh"]
        self.assertEqual(["scripts/new/thing.sh (fake: read_text at t.py:1)", "zzz/a.txt (fake: zzz/*.txt, glob at t.py:2)"],
                         trigger_gaps(fake, tracked))

    def test_the_check_reports_a_failed_derivation_and_an_unexplained_directory(self):
        failed = {"s": {"error": "boom"}}
        self.assertEqual(["s: the derivation failed (boom), so what it reads is not known"], trigger_gaps(failed, []))
        directory = {"s": {"files": {"internal": "process argument"}, "globs": {}}}
        gaps = trigger_gaps(directory, ["internal/x.go"])
        self.assertEqual(1, len([g for g in gaps if g.startswith("internal (a directory read by s")]))
        # a directory whose files all run the suites needs no reason; the explained one (scripts) is not reported
        self.assertEqual([], trigger_gaps({"s": {"files": {".agents": "cwd", "scripts": "sys.path"}, "globs": {}}},
                                          [".agents/x", "scripts/x.sh"]))

    def test_a_stale_directory_reason_is_reported(self):
        self.assertEqual(1, len(stale_directory_reasons({"s": {"files": {}, "globs": {}}}, ["scripts/pr_loop.py"])))
        self.assertEqual(1, len(stale_directory_reasons({"s": {"files": {"scripts": "x"}, "globs": {}}},
                                                        ["scripts/pr_loop.py"])), "every file below it runs the suites")
        self.assertEqual([], stale_directory_reasons({"s": {"files": {"scripts": "x"}, "globs": {}}},
                                                     ["scripts/pr_loop.py", "scripts/x.sh"]))

    def test_the_first_hand_written_list_fails_the_check(self):
        self.patched(prefixes=FIRST_TRIGGER_PREFIXES, files=FIRST_TRIGGER_FILES, globs=())
        gaps = trigger_gaps(self.derived, self.tracked)
        named = {g.split(" (")[0] for g in gaps}
        self.assertEqual([], [p for p in MISSED_BY_THE_FIRST_LIST if p not in named])
        self.assertGreater(len(gaps), 100, "the paths the first list missed (about 300 tracked paths)")
        for path in MISSED_BY_THE_FIRST_LIST:
            self.assertIn(path, self.tracked)
            self.assertFalse(impact.needs_skill_tests([path]), path)


# ---- whole-tree readers: what no changed-path list can name -------------------------------------------------------------
#
# A suite that reads the tracked tree through `git` (every symlink, every `go:embed`) is affected by a change to ANY file, so
# `needs_skill_tests` cannot be made to cover it: it sees neither a file mode nor the lines of a Go file. The skills job runs
# these suites through discovery or the `make skill-tree-test` fallback, and every `git reads the state of` source the derivation
# reports must be classified here, so a third reader cannot be added without a decision.
TREE_STEP_RUN = "make skill-tree-test"
SKILLS_DIR = ".agents/skills/"
# Sources the fallback step runs. The Makefile target is checked against exactly this set.
COVERED_BY_THE_TREE_STEP = {
    ".agents/skills/issue-to-pr/tests/test_repo_symlinks.py":
        "every tracked symlink, against the manifest (the finding this step exists for: a link at a path no list names)",
    ".agents/skills/issue-to-pr/tests/test_repo_manifest_declarations.py":
        "every non-test Go file's go:embed, against the manifest's non_execution_paths",
}
# Sources judged not to need it, each with the reason (read the code again before changing one).
JUDGED_TREE_READERS = {
    ".agents/skills/_shared/tests/test_pr_loop.py":
        "pointer_problems checks the links of README.md's pr-loop section against `git ls-files`; the section's only link is "
        ".agents/skills/_shared/pr-loop.md, and README.md and everything under .agents/ are trigger paths",
    ".agents/skills/_shared/tests/test_secret_scan.py":
        "stale_entries reads the files .github/secret-scan.json's literal path_globs name (each a trigger path, "
        "test_every_secret_scan_exemption_names_a_path_that_runs_the_suites) and SelfScan lists only .agents/skills",
    ".agents/skills/_shared/tests/test_skill_suites.py":
        "tracked_files() only classifies which files the suite's own recorded run read as tracked; what is read is decided "
        "by the code under .agents/, a trigger path, not by the rest of the tree",
}
WIDE_GIT_READ = re.compile(r"^git reads the state of .+ at (?P<file>.+):\d+$")


def tree_reader_sources(derived):
    """The test files the derivation reports as reading the state of a tracked tree through git (without a line number)."""
    found = {}
    for suite, info in derived.items():
        for entry in info.get("wide", []):
            match = WIDE_GIT_READ.match(entry)
            if match:
                found.setdefault(match["file"], suite)
    return found


def tree_reader_problems(derived, covered, judged, step_modules):
    """What is wrong with the classification of the whole-tree readers; [] when every source is in exactly one registry,
    no registry entry is stale, and the Makefile target runs exactly the covered modules."""
    sources = tree_reader_sources(derived)
    problems = []
    for source, suite in sorted(sources.items()):
        if source not in covered and source not in judged:
            problems.append(f"{source} ({suite}) reads the tracked tree through git: classify it, either run it in the "
                            "fallback skill-tree-test step (COVERED_BY_THE_TREE_STEP) or judge it with a reason "
                            "(JUDGED_TREE_READERS)")
    for registry, name in ((covered, "COVERED_BY_THE_TREE_STEP"), (judged, "JUDGED_TREE_READERS")):
        problems += [f"{name} lists {source}, which the derivation no longer reports as a tree reader: remove it"
                     for source in sorted(registry) if source not in sources]
    problems += [f"{source} is in both registries" for source in sorted(set(covered) & set(judged))]
    want = set()
    for source in covered:
        match = re.fullmatch(re.escape(SKILLS_DIR) + r"issue-to-pr/tests/(test_\w+)\.py", source)
        if not match:
            problems.append(f"{source}: the skill-tree-test target runs the issue-to-pr suite only")
        else:
            want.add("tests." + match[1])
    if set(step_modules) != want:
        problems.append(f"the skill-tree-test target runs {sorted(step_modules)}, but COVERED_BY_THE_TREE_STEP names {sorted(want)}")
    return problems


def make_target_modules(makefile, target):
    """The `tests.<module>` arguments of the `python3 -m unittest` line in a Makefile target's recipe."""
    block = re.search(rf"^{re.escape(target)}:[^\n]*\n((?:\t[^\n]*\n)+)", makefile, re.M)
    if not block:
        raise AssertionError(f"no Makefile target {target}")
    modules = re.findall(r"python3 -m unittest((?: tests\.\w+)+)\s*$", block[1], re.M)
    if len(modules) != 1:
        raise AssertionError(f"target {target} has no single `python3 -m unittest tests.<module> ...` line")
    return modules[0].split()


SKILLS_JOB_IF = "    if: needs.changes.outputs.tests_reused != 'true'"


def fallback_skills_step(ci_text, run):
    """The `run` of the skills job's step whose run is `run`, only with the expected fallback guard.
    Read by lines (the `changes` job has no PyYAML): jobs are two-space keys, steps start with `      - `."""
    lines = ci_text.splitlines()
    start = next((i for i, line in enumerate(lines) if line == "  skills:"), None)
    if start is None:
        raise AssertionError("ci.yml has no skills job")
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"  \S", lines[i])), len(lines))
    job = lines[start + 1:end]
    # The one job condition allowed: a push that reuses the run of the identical tree, which ran this step on
    # exactly these files (scripts/ci-validation-reuse.py). Any other condition can skip a changed tree.
    if any(line.startswith("    if:") and line != SKILLS_JOB_IF for line in job):
        raise AssertionError("the skills job has an `if:`")
    steps, current = [], None
    for line in job:
        if line.startswith("      - "):
            current = [line]
            steps.append(current)
        elif current is not None:
            current.append(line)
    matching = [step for step in steps if any(line == f"        run: {run}" for line in step)]
    if len(matching) != 1:
        raise AssertionError(f"the skills job has {len(matching)} steps that run {run!r}")
    guards = [line for line in matching[0] if re.match(r"(      - |        )if:", line)]
    if guards != ["        if: needs.changes.outputs.run_skill_tests != 'true'"]:
        raise AssertionError(f"the step that runs {run!r} has an `if:` mismatch")
    if any(re.match(r"(      - |        )continue-on-error:", line) for line in matching[0]):
        raise AssertionError(f"the step that runs {run!r} has `continue-on-error`")
    return run


class WholeTreeInvariantsTests(unittest.TestCase):
    """The suites that read the whole tracked tree are not behind `run_skill_tests` (PR 574 review: a tracked symlink at a path
    no trigger names got profile=full and run_skill_tests=false, and the symlink invariant never ran)."""

    TREE_PATHS = (".agents", ".claude", ".codex", ".github", "Makefile", "scripts", "internal/factcache")
    PROBE_LINK = "docs/review574-selector-probe.svg"
    PROBE_GO = "internal/spec/review574_embed_probe.go"
    PROBE_DATA = "internal/spec/testdata/review574-probe.txt"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
                   "GIT_AUTHOR_NAME": "CI test", "GIT_COMMITTER_NAME": "CI test",
                   "GIT_AUTHOR_EMAIL": "test@example.org", "GIT_COMMITTER_EMAIL": "test@example.org"}
        listed = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z", "--", *cls.TREE_PATHS], capture_output=True,
                                check=True, env=cls.env, timeout=60).stdout.split(b"\0")
        for raw in listed:
            if not raw:
                continue
            name = raw.decode()
            src, dst = REPO / name, cls.root / name
            if not (src.exists() or src.is_symlink()):
                continue  # tracked but deleted in this working tree
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_symlink():
                os.symlink(os.readlink(src), dst)
            else:
                shutil.copy2(src, dst)
        cls.git("init", "-q")
        cls.git("add", "-A")
        cls.git("-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", "scratch")
        cls.base = cls.git("rev-parse", "HEAD").strip()

    @classmethod
    def git(cls, *args):
        return subprocess.run(["git", *args], cwd=cls.root, env=cls.env, capture_output=True, text=True, check=True,
                              timeout=60).stdout

    def setUp(self):
        self.git("reset", "-q", "--hard", self.base)  # a test commits its probe: back to the untouched tree
        self.git("clean", "-fdq")

    def commit(self):
        self.git("add", "-A")
        self.git("-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", "probe")

    def step(self):
        """The command CI runs when skill discovery is skipped, taken from the scratch copy's own ci.yml."""
        run = fallback_skills_step((self.root / ".github/workflows/ci.yml").read_text(), TREE_STEP_RUN)
        return run.split()

    def run_step(self):
        return subprocess.run(self.step(), cwd=self.root, env={**self.env, "PYTHONDONTWRITEBYTECODE": "1"},
                              capture_output=True, text=True, timeout=300)

    def test_the_fallback_step_passes_on_the_untouched_tree(self):
        done = self.run_step()
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertIn("Ran ", done.stderr, "the step ran no test")

    def test_a_tracked_symlink_no_trigger_names_skips_skill_test_and_fails_the_step(self):
        link = self.root / self.PROBE_LINK
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink("../.agents/skills/issue-to-pr/SKILL.md", link)
        self.commit()
        self.assertEqual("120000", self.git("ls-tree", "HEAD", "--", self.PROBE_LINK).split()[0])
        # the finding: the selection skips the suites although the tree has changed under them
        self.assertEqual("full", impact.classify([self.PROBE_LINK]))
        self.assertFalse(impact.needs_skill_tests([self.PROBE_LINK]))
        done = self.run_step()
        self.assertNotEqual(0, done.returncode, "a symlink nothing declares must fail the fallback step")
        self.assertIn(self.PROBE_LINK, done.stdout + done.stderr)

    def test_a_go_embed_of_a_declared_non_execution_path_skips_skill_test_and_fails_the_step(self):
        go = self.root / self.PROBE_GO
        go.parent.mkdir(parents=True, exist_ok=True)
        go.write_text('package spec\n\nimport _ "embed"\n\n//go:embed testdata/review574-probe.txt\nvar probe string\n')
        data = self.root / self.PROBE_DATA
        data.parent.mkdir(parents=True, exist_ok=True)
        data.write_text("probe\n")
        self.commit()
        paths = [self.PROBE_GO, self.PROBE_DATA]
        self.assertEqual("full", impact.classify(paths))
        self.assertFalse(impact.needs_skill_tests(paths))
        done = self.run_step()
        self.assertNotEqual(0, done.returncode, "a build input declared non-execution must fail the step")
        self.assertIn(self.PROBE_DATA, done.stdout + done.stderr)

    def test_the_probes_are_what_the_selection_would_run_for_when_they_are_triggers(self):
        # control: the same symlink under a trigger prefix is selected, so the probe above is skipped only for its path
        self.assertTrue(impact.needs_skill_tests([".agents/skills/x/probe.svg"]))
        self.assertFalse(impact.needs_skill_tests([self.PROBE_LINK]))

    def test_the_step_finder_rejects_a_wrong_guard_or_missing_step(self):
        ci = (self.root / ".github/workflows/ci.yml").read_text()
        self.assertEqual(TREE_STEP_RUN, fallback_skills_step(ci, TREE_STEP_RUN))
        step = f"        run: {TREE_STEP_RUN}\n"
        for name, text, want in (
                ("no guard", ci.replace("        if: needs.changes.outputs.run_skill_tests != 'true'\n", "", 1), "mismatch"),
                ("a step if", ci.replace(step, "        if: needs.changes.outputs.run_skill_tests == 'true'\n" + step, 1), "has an `if:`"),
                ("an if before the name", ci.replace("      - name: Whole-tree invariants", "      - if: false\n        name: Whole-tree invariants", 1), "has an `if:`"),
                ("continue-on-error", ci.replace(step, step + "        continue-on-error: true\n", 1), "continue-on-error"),
                ("the step removed", ci.replace(step, "        run: true\n", 1), "0 steps"),
                ("a job if", ci.replace("  skills:\n    name:", "  skills:\n    if: false\n    name:", 1), "the skills job has an `if:`")):
            with self.subTest(name):
                with self.assertRaises(AssertionError) as raised:
                    fallback_skills_step(text, TREE_STEP_RUN)
                self.assertIn(want, str(raised.exception))


class TreeReaderClassificationTests(unittest.TestCase):
    """Every source the derivation reports as reading the tracked tree through git is classified, and the Makefile target
    runs what the classification says it runs."""

    @classmethod
    def setUpClass(cls):
        cls.derived = _SUITES.derive(str(REPO))
        cls.makefile = (REPO / "Makefile").read_text()

    def problems(self, derived=None, covered=None, judged=None, modules=None):
        return tree_reader_problems(
            self.derived if derived is None else derived,
            COVERED_BY_THE_TREE_STEP if covered is None else covered,
            JUDGED_TREE_READERS if judged is None else judged,
            make_target_modules(self.makefile, "skill-tree-test") if modules is None else modules)

    def test_every_tree_reader_is_classified(self):
        self.assertEqual([], self.problems())

    def test_the_derivation_reports_the_readers_this_classification_is_about(self):
        # A derivation that reported none would pass the check above for the wrong reason.
        self.assertEqual(set(COVERED_BY_THE_TREE_STEP) | set(JUDGED_TREE_READERS), set(tree_reader_sources(self.derived)))
        for source in (*COVERED_BY_THE_TREE_STEP, *JUDGED_TREE_READERS):
            self.assertTrue((REPO / source).is_file(), source)

    def test_a_new_unclassified_reader_is_reported(self):
        derived = copy.deepcopy(self.derived)
        derived["new-skill"] = {"wide": ["git reads the state of . at .agents/skills/new-skill/tests/test_tree.py:12"]}
        problems = self.problems(derived=derived)
        self.assertEqual(1, len(problems), problems)
        self.assertIn(".agents/skills/new-skill/tests/test_tree.py (new-skill)", problems[0])
        self.assertIn("classify it", problems[0])
        # a line number does not change the key, so moving the read around does not churn the registry
        derived["new-skill"]["wide"] = ["git reads the state of . at .agents/skills/new-skill/tests/test_tree.py:99"]
        self.assertEqual(1, len(self.problems(derived=derived)))

    def test_a_stale_entry_is_reported_in_either_registry(self):
        gone = ".agents/skills/gone/tests/test_gone.py"
        stale_covered = self.problems(covered={**COVERED_BY_THE_TREE_STEP, gone: "x"})
        self.assertTrue(any(f"COVERED_BY_THE_TREE_STEP lists {gone}" in p for p in stale_covered), stale_covered)
        stale_judged = self.problems(judged={**JUDGED_TREE_READERS, gone: "x"})
        self.assertEqual(1, len(stale_judged), stale_judged)
        self.assertIn(f"JUDGED_TREE_READERS lists {gone}", stale_judged[0])

    def test_a_reader_in_both_registries_is_reported(self):
        both = ".agents/skills/_shared/tests/test_pr_loop.py"
        problems = self.problems(covered={**COVERED_BY_THE_TREE_STEP, both: "x"})
        self.assertTrue(any(p == f"{both} is in both registries" for p in problems), problems)

    def test_the_makefile_target_runs_exactly_the_covered_modules(self):
        self.assertEqual(["tests.test_repo_manifest_declarations", "tests.test_repo_symlinks"],
                         sorted(make_target_modules(self.makefile, "skill-tree-test")))
        mismatches = (["tests.test_repo_symlinks"],
                      ["tests.test_repo_symlinks", "tests.test_repo_manifest_declarations", "tests.test_other"], [])
        for modules in mismatches:
            with self.subTest(modules=modules):
                problems = self.problems(modules=modules)
                self.assertEqual(1, len(problems), problems)
                self.assertIn("the skill-tree-test target runs", problems[0])

    def test_the_make_target_parser_rejects_what_it_cannot_read(self):
        text = "a:\n\tpython3 -m unittest tests.x tests.y\nb:\n\ttrue\n"
        self.assertEqual(["tests.x", "tests.y"], make_target_modules(text, "a"))
        for target in ("b", "missing"):
            with self.assertRaises(AssertionError):
                make_target_modules(text, target)


# The repository validation jobs a push skips when it reuses the run of the identical tree.
REUSED_BY_A_PUSH = {"test", "go-test-results", "playbook-lint", "root-tests", "thanos-retention",
                    "lint", "pilot-mcp-cross", "mcp-remote", "skills"}


class ResultTests(unittest.TestCase):
    def results(self, profile="full", evidence="false", receipt=True, ansible_22=True,
                reused="false", image=True):
        full = profile == "full" and evidence == "false"
        out = {}
        for name in impact.RESULT_JOBS:
            if name == "changes":
                res = "success"
            elif reused == "true" and name in REUSED_BY_A_PUSH:
                res = "skipped"
            elif name == "skills":
                res = "success"
            elif name in impact.ANSIBLE_22_JOBS:
                res = "success" if full and ansible_22 else "skipped"
            elif name == "image":
                res = "success" if full and image else "skipped"
            elif name == "ci-receipt":
                res = "success" if full and receipt and reused == "false" else "skipped"
            else:
                res = "success" if full else "skipped"
            out[name] = {"result": res}
        return out

    def test_reusable_jobs_are_the_repository_validation_jobs(self):
        self.assertEqual(impact.REUSABLE_JOBS, REUSED_BY_A_PUSH)

    def test_full_narrow_and_reused_results(self):
        for profile in ("full", "skills", "docs"):
            for evidence in ("true", "false"):
                for receipt in (True, False):
                    for ansible_22 in (True, False):
                        for image in (True, False):
                            impact.check_results(
                                self.results(profile, evidence, receipt, ansible_22, image=image),
                                profile, evidence, receipt, ansible_22, "false", image,
                            )

    def test_the_push_plans(self):
        # (event, ansible_22, image): a push to main, a release tag, a nightly run.
        for name, ansible_22, image in (("main", False, True), ("tag", True, True), ("schedule", True, False)):
            for reused in ("true", "false"):
                if name == "schedule" and reused == "true":
                    continue
                with self.subTest(event=name, reused=reused):
                    good = self.results(receipt=False, ansible_22=ansible_22, reused=reused, image=image)
                    impact.check_results(good, "full", "false", False, ansible_22, reused, image)
                    for job in impact.RESULT_JOBS:
                        for result in {"success", "failure", "cancelled", "skipped"} - {good[job]["result"]}:
                            bad = copy.deepcopy(good)
                            bad[job]["result"] = result
                            with self.assertRaises(ValueError):
                                impact.check_results(bad, "full", "false", False, ansible_22, reused, image)

    def test_a_reused_push_still_requires_the_image_and_the_release_lane(self):
        good = self.results(receipt=False, ansible_22=True, reused="true")
        self.assertEqual(good["image"]["result"], "success")
        self.assertEqual(good["test-ansible-22"]["result"], "success")
        self.assertEqual(good["test"]["result"], "skipped")
        for job in ("image", "test-ansible-22", "go-test-results-ansible-22"):
            bad = copy.deepcopy(good)
            bad[job]["result"] = "skipped"
            with self.assertRaises(ValueError):
                impact.check_results(bad, "full", "false", False, True, "true", True)

    def test_only_a_full_push_validation_can_reuse_the_tests(self):
        for profile, evidence, receipt in (("skills", "false", False), ("full", "true", False), ("full", "false", True)):
            with self.subTest(profile=profile, evidence=evidence, receipt=receipt), self.assertRaises(ValueError):
                impact.check_results(self.results(profile, evidence, receipt, reused="true"),
                                     profile, evidence, receipt, True, "true", True)

    def test_every_unexpected_failure_cancellation_or_skip_blocks(self):
        for profile in ("full", "skills", "docs"):
            for ansible_22 in (True, False):
                for name in impact.RESULT_JOBS:
                    good = self.results(profile, ansible_22=ansible_22)
                    expected = good[name]["result"]
                    for result in {"success", "failure", "cancelled", "skipped", "pending"} - {expected}:
                        with self.subTest(profile=profile, ansible_22=ansible_22, name=name, result=result), self.assertRaises(ValueError):
                            bad = copy.deepcopy(good)
                            bad[name]["result"] = result
                            impact.check_results(bad, profile, "false", True, ansible_22)

    def test_missing_outputs_or_result_jobs_block(self):
        for profile, evidence, reused in (("", "false", "false"), ("typo", "false", "false"), ("full", "", "false"),
                                          ("full", "false", ""), ("full", "false", "yes")):
            with self.assertRaises(ValueError):
                impact.check_results(self.results(), profile, evidence, True, True, reused)
        for name in impact.RESULT_JOBS:
            bad = self.results()
            del bad[name]
            with self.assertRaises(ValueError):
                impact.check_results(bad, "full", "false", True, True)
        with self.assertRaises(ValueError):
            impact.check_results({**self.results(), "unknown": {"result": "success"}}, "full", "false", True, True)

    def gate_env(self, **overrides):
        return {**os.environ, "CI_PROFILE": "full", "EVIDENCE_ONLY": "false", "TESTS_REUSED": "false",
                "RECEIPT_REQUIRED": "true", "ANSIBLE_22_REQUIRED": "true", "IMAGE_REQUIRED": "true", **overrides}

    def test_cli_gate_rejects_failed_and_malformed_results(self):
        env = self.gate_env(CI_PROFILE="skills", ANSIBLE_22_REQUIRED="false")
        for needs, rc in ((self.results("skills", ansible_22=False), 0), (self.results(), 1), ({}, 1), (None, 1)):
            run = subprocess.run([sys.executable, str(SCRIPT), "--check-results"],
                                 env={**env, "NEEDS_JSON": json.dumps(needs)}, capture_output=True, timeout=10)
            self.assertEqual(run.returncode, rc, run.stderr)

    def test_cli_gate_reads_a_reused_push(self):
        needs = self.results(receipt=False, ansible_22=False, reused="true")
        for reused, rc in (("true", 0), ("false", 1)):
            env = self.gate_env(TESTS_REUSED=reused, RECEIPT_REQUIRED="false", ANSIBLE_22_REQUIRED="false",
                                NEEDS_JSON=json.dumps(needs))
            run = subprocess.run([sys.executable, str(SCRIPT), "--check-results"], env=env, capture_output=True, timeout=10)
            self.assertEqual(run.returncode, rc, run.stderr)

    def test_cli_gate_reads_an_unset_tests_reused_as_false(self):
        # A changes job that failed sets no outputs; the gate must still fail on the results, not on the input.
        env = self.gate_env(TESTS_REUSED="", NEEDS_JSON=json.dumps(self.results()))
        run = subprocess.run([sys.executable, str(SCRIPT), "--check-results"], env=env, capture_output=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_cli_gate_rejects_missing_or_invalid_requirements(self):
        for key in ("RECEIPT_REQUIRED", "ANSIBLE_22_REQUIRED", "IMAGE_REQUIRED"):
            for value in ("", "unknown"):
                env = self.gate_env(**{key: value, "NEEDS_JSON": json.dumps(self.results())})
                result = subprocess.run([sys.executable, str(SCRIPT), "--check-results"],
                                        env=env, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
        env = self.gate_env(NEEDS_JSON=json.dumps(self.results()))
        del env["TESTS_REUSED"]
        self.assertEqual(subprocess.run([sys.executable, str(SCRIPT), "--check-results"], env=env,
                                        capture_output=True, timeout=10).returncode, 1)


if __name__ == "__main__":
    unittest.main()
