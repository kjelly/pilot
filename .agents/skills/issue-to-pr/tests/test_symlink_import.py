"""A pure base import of a symlink keeps the target record when its target stays in declared paths (kjelly/pilot#373).

`.claude/skills/<name>` is a symlink to `../../.agents/skills/<name>`: every new skill brought in by the base used to
send a PR that has a target-run record back to Draft, because a symlink could never be a declared non-execution
import. The rule now judges WHERE THE LINK POINTS (read from Git, resolved lexically on the tree, no filesystem):
accepted only when the link's own path is declared, its target is a plain relative path that stays in the repository and
names, through no other symlink or submodule, a regular file or a directory of regular files, and every file it
resolves to (and every path a reader sees through the link) is itself a declared non-execution path. An edit of the
link on the PR side still needs a new run.

Real Git, built at the object level in bare repositories (`link_fixture.py`): a link may hold any bytes. Every case of
`link_fixture.MATRIX` is run through every local verifier path, and each refusal asserts its OWN reason text: several
guards overlap with others, so a refusal for some other reason cannot stand in for the guard under test. The real
`.claude/skills/*` link blobs of kjelly/pilot are a recorded capture (fixtures/skill_links.json). pr-review-merge's
`test_symlink_import.py` runs the same matrix through the remote verifier and the train's prediction.
"""
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import repo_evidence as re_  # noqa: E402
import link_fixture as lf  # noqa: E402
from link_fixture import Link, Scenario  # noqa: E402


class MatrixTests(unittest.TestCase):
    def test_every_case_on_every_local_verifier(self):
        for case in lf.MATRIX:
            for kind in case.records:
                with self.subTest(case=case.name, record=kind):
                    sc = case.build(self)
                    case.record(sc, kind)
                    verdicts = lf.local_verdicts(re_, sc)
                    self.assertEqual({"target/local", "target/integrated", "review/local", "review/integrated",
                                      "check_required"} | ({"target/reviewed"} if kind == "machine" else set()),
                                     set(verdicts))
                    for verifier, (ok, text) in verdicts.items():
                        if case.accepted_by(verifier):
                            self.assertTrue(ok, f"{verifier} refused a good import: {text}")
                        else:
                            self.assertFalse(ok, f"{verifier} accepted: expected {case.expected(verifier)!r}")
                            self.assertIn(case.expected(verifier), text, verifier)

    def test_an_accepted_import_is_reported_as_a_declared_non_execution_import(self):
        case = lf.MATRIX[0]
        sc = case.build(self)
        sc.machine_record()
        ctx = re_.Context.load(sc.path, sc.head, lf.REMOTE)
        self.assertTrue(ctx.accepts_target(sc.candidate, "actual-run", None, lf.ART, lf.RID))
        accepted = ctx.report()["delta_accepted"][-1]
        self.assertEqual("non-execution-base-import", accepted["method"])
        self.assertEqual(sorted(case.main), accepted["changed"])
        self.assertEqual(sc.base, accepted["base"])

    def test_the_merge_gates_review_reuse_ignores_links_by_design(self):
        """`accepts_pure_import` (kjelly/pilot#307) takes any pure import: it judges the PR's own bytes, not the
        import, and CI on HEAD covers the integration. The link rule must not leak into it."""
        for case in lf.MATRIX:
            with self.subTest(case=case.name):
                sc = case.build(self)
                sc.hand_record()
                ctx = re_.Context.load(sc.path, sc.head, lf.REMOTE, integrated_base=True)
                self.assertEqual(case.post is None, ctx.accepts_pure_import(sc.candidate, "review"),
                                 ctx.review_stale_reason(sc.candidate))

    def test_the_matrix_exercises_every_named_reason(self):
        """A reason nobody asserts is a guard nobody proved: every refusal `_link_problem` and `_file_type_problem`
        can give appears in the matrix."""
        said = "\n".join(case.reason for case in lf.MATRIX)
        for reason in ("is not a plain relative path", "is absolute", "leaves the repository", "is itself a symlink",
                       "passes through a symlink", "is a submodule", "does not exist in the tree",
                       "directory holds a symlink or submodule", "resolves outside non_execution_paths",
                       "reaches a path outside non_execution_paths", "changes a regular file into a symlink or back",
                       "is the repository root", "must be a regular file", "reachable from the recorded closure",
                       "is not a declared non-execution path"):
            self.assertIn(reason, said)


class ChainedSymlinkImportTests(unittest.TestCase):
    """The reviewed reuse CHAINS across the merge train's integration (kjelly/pilot#348 B): it holds at its own HEAD
    (H1) and every change since is a pure import of declared non-execution files. That import proof is
    `_non_execution_import`, so a symlink is judged by where it points exactly as on the attestation-free path: a
    chain that judged it by a regular-file check would Draft a PR (a good link) that the attestation-free path keeps,
    or keep one (a link to a playbook) that it refuses. Every matrix case a chain can express is run through both."""

    def test_every_case_is_judged_in_the_chain_as_without_the_attestation(self):
        cases = lf.chainable(lf.MATRIX)
        self.assertGreater(len(cases), 40)
        for case in cases:
            with self.subTest(case=case.name):
                sc = case.build_chain(self)
                case.record(sc, "machine")
                lf.assert_chain_agrees(self, sc, case, lf.chain_verdicts(re_, sc))

    def test_an_accepted_chain_is_reported_with_the_imported_link(self):
        case = lf.MATRIX[0]
        sc = case.build_chain(self)
        case.record(sc, "machine")
        ctx = re_.Context.load(sc.path, sc.head, lf.REMOTE, integrated_base=True)
        self.assertTrue(ctx.accepts_target(sc.candidate, "actual-run", sc.reuse(), lf.ART, lf.RID))
        accepted = ctx.report()["delta_accepted"][-1]
        self.assertEqual("reviewed-base-integration", accepted["method"])
        self.assertEqual(sc.reviewed_head, accepted["chained_from"])
        self.assertEqual(sorted(case.main), accepted["imported_since"])


class LinkTargetTests(unittest.TestCase):
    """The link's bytes come from Git, are checked against the id the tree names, and a link that cannot be read is
    refused, never guessed."""

    def scenario(self, **kw):
        sc = Scenario(self, lf.LINKED, main={".claude/skills/a2": Link("../../.agents/skills/a")}, **kw)
        sc.machine_record()
        return sc

    def test_the_target_is_the_links_own_blob_and_is_not_followed(self):
        sc = self.scenario()
        ctx = re_.Context.load(sc.path, sc.head, lf.REMOTE)
        oid = ctx.tree_entries(sc.head)[".claude/skills/a2"][1]
        self.assertEqual(b"../../.agents/skills/a", ctx.link_target(sc.head, ".claude/skills/a2", oid))
        # `.claude/skills/a` points at a directory that holds SKILL.md: following it would not give these bytes.
        self.assertNotEqual(ctx.read_file(sc.head, ".agents/skills/a/SKILL.md"),
                            ctx.link_target(sc.head, ".claude/skills/a", ctx.tree_entries(sc.head)[".claude/skills/a"][1]))

    def test_bytes_that_do_not_hash_to_the_trees_id_are_not_the_target(self):
        sc = self.scenario()
        ctx = re_.Context.load(sc.path, sc.head, lf.REMOTE)
        other = ctx.tree_entries(sc.head)[".claude/skills/a"][1]
        self.assertIsNone(ctx.link_target(sc.head, ".claude/skills/a2", "0" * 40))
        self.assertIsNone(ctx.link_target(sc.head, "no/such/link", other))

    def test_a_link_that_cannot_be_read_is_refused(self):
        class Unreadable(re_.Context):
            def link_target(self, revision, path, oid):
                return None
        sc = self.scenario()
        ctx = Unreadable.load(sc.path, sc.head, lf.REMOTE)
        self.assertFalse(ctx.accepts_target(sc.candidate, "actual-run", None, lf.ART, lf.RID))
        self.assertIn("symlink target cannot be read: .claude/skills/a2", ctx.target_stale_reason(sc.candidate))

    def test_a_reason_never_repeats_a_target_that_is_not_a_plain_path(self):
        """The train posts these reasons as PR comments: a target with a newline or markup stays out of them."""
        evil = "../../.agents/skills/a\n```\n@someone [x](http://example.invalid)\n"
        sc = Scenario(self, lf.LINKED, main={".claude/skills/b": Link(evil)})
        sc.machine_record()
        verdicts = lf.local_verdicts(re_, sc)
        for verifier, (ok, text) in verdicts.items():
            self.assertFalse(ok, verifier)
            self.assertNotIn("someone", text, verifier)
            self.assertNotIn("example.invalid", text, verifier)
            self.assertNotIn("```", text, verifier)


class BlobIdTests(unittest.TestCase):
    def test_the_blob_id_is_gits_for_any_bytes(self):
        """`git hash-object` is the oracle: the id a tree names is the SHA-1 of `blob <len>\\0<bytes>`."""
        for data in (b"", b"../../.agents/skills/a", b"a\n", b"\0\xff\xfe", b"x" * 5000, "中文".encode()):
            with self.subTest(size=len(data)):
                git = subprocess.run(["git", "hash-object", "--stdin"], input=data, capture_output=True, check=True,
                                     cwd=tempfile.gettempdir())  # it reads no repository: keep it out of this one
                self.assertEqual(git.stdout.decode().strip(), re_.git_blob_oid(data))
        self.assertEqual(hashlib.sha1(b"blob 3\0abc").hexdigest(), re_.git_blob_oid(b"abc"))

    def test_the_recorded_real_link_blobs_hash_to_their_ids(self):
        links = lf.skill_links()
        self.assertEqual(13, len(links))
        for link in links:
            with self.subTest(path=link["path"]):
                self.assertEqual("120000", link["mode"])
                self.assertEqual(link["oid"], re_.git_blob_oid(link["target"].encode()))


class RealSkillLinksTests(unittest.TestCase):
    """The 13 real `.claude/skills/*` links of kjelly/pilot (recorded `git ls-tree`/`git cat-file`), each beside the
    skill it names: the shape every new skill brings."""

    def imports(self):
        links = lf.skill_links()
        main = {}
        for link in links:
            name = link["path"].rsplit("/", 1)[1]
            main[f".agents/skills/{name}/SKILL.md"] = f"{name}\n"
            main[link["path"]] = Link(link["target"])
        return links, main

    def test_the_fixture_reproduces_the_real_blobs(self):
        links, main = self.imports()
        sc = Scenario(self, lf.LINKED, main=main)
        tree = sc.repo.tree(sc.base)
        for link in links:
            self.assertEqual(("120000", link["oid"]), tree[link["path"]], link["path"])

    def test_all_of_them_are_kept_once_the_glob_is_declared_and_none_before(self):
        links, main = self.imports()
        for manifest, accept in ((lf.LINKED, True), (lf.BASE_MANIFEST, False)):
            with self.subTest(declared=accept):
                sc = Scenario(self, manifest, main=main)
                sc.machine_record()
                for verifier, (ok, text) in lf.local_verdicts(re_, sc).items():
                    self.assertEqual(accept, ok, f"{verifier}: {text}")
                    if not accept:
                        # The reviewed reuse of an incomplete closure words the same refusal its own way.
                        said = lf.INCOMPLETE + "base import outside the closure must be a regular file: " \
                            if verifier == "target/reviewed" else lf.UNDECLARED
                        self.assertIn(said + ".claude/skills/", text, verifier)

    def test_each_real_link_classifies_on_its_own(self):
        links, main = self.imports()
        sc = Scenario(self, lf.LINKED, main=main)
        ctx = re_.Context.load(sc.path, sc.head, lf.REMOTE)
        tree = ctx.tree_entries(sc.head)
        for link in links:
            with self.subTest(path=link["path"]):
                problem, reached = ctx._link_problem(sc.head, tree, link["path"])
                self.assertIsNone(problem)
                self.assertEqual([link["path"] + "/SKILL.md"], reached)


if __name__ == "__main__":
    unittest.main()
