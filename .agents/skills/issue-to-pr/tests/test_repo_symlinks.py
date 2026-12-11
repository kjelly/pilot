"""This repository's own symlinks against its own manifest (kjelly/pilot#373).

Every new skill brings a `.claude/skills/<name>` symlink into the tree. The gates keep a PR's target record across a
pure base import of such a link only when the base manifest declares the link's path AND the link resolves into declared
paths. Both are properties of THIS repository's tree and manifest, so they are checked here, with the production
classifier (`Context._link_problem`) on the real tree at HEAD, instead of being left to the first skill PR after the
manifest drifts: a symlink at a declared path must classify as accepted, and a symlink the manifest does not declare must
be on the list below with the decision that left it undeclared.

The tree is read through `git` (the tracked tree at HEAD, which is what a gate reads) run from this directory, the manifest
from this checkout. Neither hands the repository root to a process, because that would make this suite's derivation claim every
path of the repository (`_shared` is the one suite allowed to, and its tests assert that nobody else does):
`.github/pr-evidence.json` is a named source of the suite (a manifest change selects it), while the tree is read by `git` the
way the gates read it, which the derivation cannot name, so a link added in a change that touches nothing else this suite
reads is still checked: the `skills` job of CI runs this module and `test_repo_manifest_declarations` for EVERY change, with no
condition, as `make skill-tree-test` (the changed-path selection that can skip `make skill-test` cannot see a file mode).
`scripts/tests/test_ci_impact.py` runs that step on a scratch repository with a tracked symlink the selection does not name.

Where it runs: in every CI profile (the `docs` profile included) through `make skill-tree-test`, and in `make skill-test`.
What it does not cover is the local plan: `skill_suites.py` derives
only `_shared` for a change that adds a skill and its link, so run `make skill-tree-test` before pushing a new link. The Go
`TestAgentSkill*` layout test also always runs and pins every `.claude/skills/<name>` link (it must point at its skill). A bad
link that slips through only makes other PRs rerun their target validation (fail-safe).
"""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
MANIFEST = REPO / ".github" / "pr-evidence.json"
sys.path.insert(0, str(HERE.parent / "scripts"))
import repo_evidence as re_  # noqa: E402

# Symlinks the manifest does not declare, each a decision and not an oversight. A link that matches none of these must be
# declared in `non_execution_paths` (and then resolve into declared paths) before it can be merged; an entry that matches
# nothing any more must be removed.
UNDECLARED = {
    ".claude/agents/*.md": "Claude role definitions are symlinks into .agents/skills/<skill>/platforms/claude/agents/. "
                           "Declaring `.claude/agents/**` is the repository's decision, tracked by kjelly/pilot#306, "
                           "not made by kjelly/pilot#373 (the classifier is generic: declaring them is one glob).",
    ".codex/agents/*.toml": "Codex role definitions, likewise symlinks (kjelly/pilot#306).",
}


def git_available():
    if not shutil.which("git"):
        return False
    return subprocess.run(["git", "rev-parse", "--git-dir"], capture_output=True, cwd=HERE).returncode == 0


@unittest.skipUnless(git_available(), "needs a git checkout of the repository (a git-less export has no tree to read)")
class RepositorySymlinkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST.read_text())
        cls.head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
                                  cwd=HERE).stdout.strip()
        cls.ctx = re_.Context(HERE, cls.head, cls.manifest, [], [])
        cls.tree = cls.ctx.tree_entries(cls.head)
        cls.links = sorted(path for path, (mode, _) in cls.tree.items() if mode == re_.LINK)

    def test_the_manifest_is_valid_and_the_tree_has_the_links_this_test_is_about(self):
        self.assertEqual([], re_.validate_manifest(self.manifest))
        self.assertGreaterEqual(len([p for p in self.links if p.startswith(".claude/skills/")]), 13)
        self.assertEqual([], [p for p, (mode, _) in self.tree.items() if mode == "160000"],
                         "a submodule is never a declared import: this repository has none")

    def test_every_symlink_at_a_declared_path_resolves_into_declared_paths(self):
        declared = [path for path in self.links if self.ctx.non_execution_path(path)]
        self.assertTrue(declared, "the manifest declares no symlink at all")
        for path in declared:
            with self.subTest(path=path):
                problem, reached = self.ctx._link_problem(self.head, self.tree, path)
                self.assertIsNone(problem)
                self.assertTrue(reached)

    def test_every_other_symlink_is_a_recorded_decision(self):
        """`.claude/skills/**` dropped from the manifest makes this name the skill links: a new skill's symlink would
        then send every PR that has a target record back to Draft."""
        undeclared = [path for path in self.links if not self.ctx.non_execution_path(path)]
        stray = [path for path in undeclared if not any(re_.glob_regex(g).match(path) for g in UNDECLARED)]
        self.assertEqual([], stray, "symlinks the manifest does not declare and nothing here explains: declare them in "
                                    ".github/pr-evidence.json `non_execution_paths`, or record the decision in UNDECLARED")
        unused = [g for g in UNDECLARED if not any(re_.glob_regex(g).match(path) for path in undeclared)]
        self.assertEqual([], unused, "UNDECLARED entries that no undeclared symlink matches: remove them")

    def test_the_skill_symlinks_are_the_declared_ones(self):
        skills = [path for path in self.links if path.startswith(".claude/skills/")]
        self.assertEqual([], [path for path in skills if not self.ctx.non_execution_path(path)])


if __name__ == "__main__":
    unittest.main()
