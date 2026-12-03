"""The remote gate and the train's prediction on a symlink import (kjelly/pilot#373).

The same `link_fixture.MATRIX` that issue-to-pr's `test_symlink_import.py` runs through every local verifier is run
here through the REMOTE verifier too (`RemoteContext` via `check_target_validation`, which is what the merge gate, the
train's step 5 and pr-ready's target check run) and the train's prediction (`train_import_invalidates_record`), over
the same real bare Git repository. The verifiers' verdicts must agree: a remote verifier that reads a link differently
from the local one is a gate that passes in one place and Drafts in another. The prediction is only checked one way, and
only for a symlink import: it may be optimistic about a link but is never stricter than the gate on it (it is not a general
guarantee: a path changed byte-identically by the PR and by main is flagged by the prediction and accepted by the gate).

The remote client answers GitHub's reads from Git AS GITHUB ANSWERS THEM. In particular its `file_at` FOLLOWS a symlink
to a file and refuses a link to a directory, as the contents API does (real captures: fixtures/github_api.json,
`contents.symlink_to_file` and `contents.symlink_to_directory`, replayed in test_gh_reads.py): a remote verifier that
read a link through `file_at` would see the linked file's bytes, not the link's, and the matrix would catch it.
"""
import importlib.util
import posixpath
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'scripts'))
import review_gate  # noqa: E402
from gh_runtime import GitHubError, Repo  # noqa: E402

FIXTURE = HERE.parents[1] / 'issue-to-pr' / 'tests' / 'link_fixture.py'
_spec = importlib.util.spec_from_file_location('link_fixture', FIXTURE)
lf = importlib.util.module_from_spec(_spec)
sys.modules['link_fixture'] = lf
_spec.loader.exec_module(lf)

REPO = Repo.parse('acme/demo')
re_ = review_gate.repo_evidence
REGULAR = ('100644', '100755')


class GitHubLikeClient:
    """RemoteContext's GitHub reads, answered by the scenario's real repository. `calls` records them."""

    def __init__(self, scenario):
        self.sc, self.repo, self.calls = scenario, scenario.repo, []

    def branch_head(self, repo, name):
        self.calls.append(('branch_head', name))
        return self.repo.text('rev-parse', 'refs/heads/' + name)

    def merge_base(self, repo, a, b):
        self.calls.append(('merge_base', a, b))
        return self.repo.text('merge-base', a, b)

    def compare(self, repo, base, head):
        self.calls.append(('compare', base, head))
        mb = self.repo.text('merge-base', base, head)
        out = self.repo.git('diff', '--name-only', '--no-renames', '-z', mb, head).decode()
        return {'files': [p for p in out.split('\0') if p], 'merge_base': mb, 'ancestor': mb == base, 'status': 'ahead'}

    def tree_entries(self, repo, revision):
        self.calls.append(('tree_entries', revision))
        return self.repo.tree(revision)

    def commit_tree(self, repo, revision):
        self.calls.append(('commit_tree', revision))
        return self.repo.text('rev-parse', revision + '^{tree}')

    def file_at(self, repo, path, ref):
        """The contents API: a file's bytes, None for no such path; a link to a file answers with the LINKED file's
        bytes, a link to a directory is `type: symlink`, which `gh_runtime.file_at` refuses."""
        self.calls.append(('file_at', path, ref))
        tree = self.repo.tree(ref)
        entry = tree.get(path)
        if entry is None:
            return None
        if entry[0] == '120000':
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), self.repo.git('cat-file', 'blob', entry[1]).decode()))
            if tree.get(target, ('',))[0] not in REGULAR:
                raise GitHubError(f'{path} at {ref[:12]} is not a regular file at that path')
            entry = tree[target]
        return self.repo.git('cat-file', 'blob', entry[1])

    def blob(self, repo, oid):
        self.calls.append(('blob', oid))
        try:
            return self.repo.git('cat-file', 'blob', oid)
        except AssertionError:
            return None


def remote_verdicts(sc, client=None):
    """{verifier: (accepted, reason text)} of the remote verifier, and the (gaps, infra) it reported."""
    client = client or GitHubLikeClient(sc)
    out = {}
    variants = [('remote/target', sc.target_validation())]
    if sc.machine:
        variants.append(('remote/reviewed', dict(sc.target_validation(), target_reuse=sc.reuse())))
    for name, tv in variants:
        infra = []
        gaps, _ = review_gate.check_target_validation(client, REPO, sc.head, sc.base, {'target_validation': tv},
                                                      base_name='main', integrated_base=True, infra=infra)
        out[name] = (not gaps and not infra, '; '.join(gaps + infra))
    return out


class MatrixTests(unittest.TestCase):
    LOCAL = ('target/local', 'target/integrated', 'check_required')

    def test_every_verifier_agrees_on_every_case_and_the_prediction_is_never_stricter_on_a_link(self):
        for case in lf.MATRIX:
            for kind in case.records:
                with self.subTest(case=case.name, record=kind):
                    sc = case.build(self)
                    case.record(sc, kind)
                    verdicts = {k: v for k, v in lf.local_verdicts(re_, sc).items() if k in self.LOCAL + ('target/reviewed',)}
                    verdicts.update(remote_verdicts(sc))
                    self.assertIn('remote/target', verdicts)
                    for verifier, (ok, text) in verdicts.items():
                        if case.accept:
                            self.assertTrue(ok, f'{verifier} refused a good import: {text}')
                        else:
                            self.assertFalse(ok, f'{verifier} accepted: expected {case.expected(verifier)!r}')
                            expected = case.reviewed if verifier in ('target/reviewed', 'remote/reviewed') else case.reason
                            self.assertIn(expected, text, verifier)
                    self.assertEqual(1, len({ok for ok, _ in verdicts.values()}), verdicts)
                    # `train_import_invalidates_record` is only a prediction, and every case here is a symlink import:
                    # the train re-decides after it integrates, so the prediction may be optimistic (a bad link at a
                    # declared path passes it and is Drafted at step 5) but is never stricter than the gate on a link.
                    # Not a general guarantee: see the module docstring.
                    predicted = review_gate.train_import_invalidates_record(sc.manifest, sc.target_validation(),
                                                                            sc.base_import())
                    if predicted['files']:
                        self.assertFalse(verdicts['remote/target'][0],
                                         f'predicted a Draft for {predicted}, but the gate accepts it')

    def test_the_prediction_follows_the_manifest_glob(self):
        """Before `.claude/skills/**` is declared the whole skill import is predicted to Draft the PR; after it, not."""
        main = {**lf.SKILL_X, '.claude/skills/x': lf.Link(lf.SKILL_LINK)}
        sc = lf.Scenario(self, lf.BASE_MANIFEST, main=main)
        sc.hand_record()
        before = review_gate.train_import_invalidates_record(lf.BASE_MANIFEST, sc.target_validation(), sc.base_import())
        self.assertEqual(['.claude/skills/x'], before['files'])
        after = review_gate.train_import_invalidates_record(lf.LINKED, sc.target_validation(), sc.base_import())
        self.assertEqual({'files': [], 'rerun': []}, after)

    def test_the_prediction_is_optimistic_for_a_bad_link_which_the_gate_still_refuses(self):
        sc = lf.Scenario(self, lf.LINKED, main={'.claude/skills/evil': lf.Link('../../playbooks/apply')})
        sc.hand_record()
        predicted = review_gate.train_import_invalidates_record(lf.LINKED, sc.target_validation(), sc.base_import())
        self.assertEqual({'files': [], 'rerun': []}, predicted, 'it reads names, never a link')
        ok, text = remote_verdicts(sc)['remote/target']
        self.assertFalse(ok)
        self.assertIn('symlink target resolves outside non_execution_paths: .claude/skills/evil -> playbooks/apply/x.yml', text)


def chained_remote_verdicts(sc):
    """The remote verifier on a lf.ChainedScenario: {verifier: (accepted, reason text)} of the attestation-free target
    record and of the reviewed reuse that names H1, over the same GitHub-like client."""
    out = {}
    for name, tv in (('remote/free', sc.target_validation()),
                     ('remote/chained', dict(sc.target_validation(), target_reuse=sc.reuse()))):
        infra = []
        gaps, _ = review_gate.check_target_validation(GitHubLikeClient(sc), REPO, sc.head, sc.base, {'target_validation': tv},
                                                      base_name='main', integrated_base=True, infra=infra)
        out[name] = (not gaps and not infra, '; '.join(gaps + infra))
    return out


class ChainedSymlinkImportTests(unittest.TestCase):
    """kjelly/pilot#348 B with #373 through the REMOTE verifier (what the merge gate and the train's step 5 run): a
    reviewed reuse chains across the train's integration by the same import proof as the attestation-free path, so a
    symlink import is judged by where it points in both (a chain that checked for a regular file would Draft a good
    `.claude/skills/<name>` link, or keep a link to a playbook). `GitHubLikeClient` serves the link's own blob as
    GitHub does."""

    def test_every_case_is_judged_in_the_chain_as_without_the_attestation(self):
        cases = lf.chainable(lf.MATRIX)
        self.assertGreater(len(cases), 40)
        for case in cases:
            with self.subTest(case=case.name):
                sc = case.build_chain(self)
                case.record(sc, 'machine')
                lf.assert_chain_agrees(self, sc, case, chained_remote_verdicts(sc))

    def test_the_chain_of_a_good_link_never_reads_it_by_path(self):
        case = lf.MATRIX[0]
        sc = case.build_chain(self)
        case.record(sc, 'machine')
        client = GitHubLikeClient(sc)
        gaps, _ = review_gate.check_target_validation(client, REPO, sc.head, sc.base, {'target_validation': dict(
            sc.target_validation(), target_reuse=sc.reuse())}, base_name='main', integrated_base=True, infra=[])
        self.assertEqual([], gaps)
        self.assertIn(('blob', sc.repo.tree(sc.head)['.claude/skills/x'][1]), client.calls)
        self.assertEqual([], [c for c in client.calls if c[0] == 'file_at' and c[1].startswith('.claude/')])


class RemoteReadTests(unittest.TestCase):
    """What the remote verifier reads, and what its failures mean."""

    def scenario(self, **kw):
        sc = lf.Scenario(self, lf.LINKED, main={'.claude/skills/a2': lf.Link('../../.agents/skills/a')}, **kw)
        sc.hand_record()
        return sc

    def test_a_link_is_read_by_its_blob_id_and_never_by_path(self):
        sc = self.scenario()
        client = GitHubLikeClient(sc)
        self.assertTrue(remote_verdicts(sc, client)['remote/target'][0])
        oid = sc.repo.tree(sc.head)['.claude/skills/a2'][1]
        self.assertIn(('blob', oid), client.calls)
        self.assertEqual([], [c for c in client.calls if c[0] == 'file_at' and c[1].startswith('.claude/')])

    def test_the_fake_follows_links_like_the_contents_api_does(self):
        """The precondition of the matrix above: through `file_at` a link reads as the linked file (or fails)."""
        sc = lf.Scenario(self, lf.LINKED, main={'.claude/skills/f.md': lf.Link('../../.agents/skills/a/SKILL.md'),
                                                '.claude/skills/d': lf.Link('../../.agents/skills/a')})
        client = GitHubLikeClient(sc)
        followed = client.file_at(REPO, '.claude/skills/f.md', sc.head)
        self.assertEqual(b'a\n', followed)
        self.assertNotEqual(b'../../.agents/skills/a/SKILL.md', followed)
        with self.assertRaisesRegex(GitHubError, 'not a regular file'):
            client.file_at(REPO, '.claude/skills/d', sc.head)

    def test_a_blob_github_cannot_serve_is_an_outage_not_a_defect(self):
        """The tree names the blob, so GitHub failing, lacking it or answering other bytes says nothing about the PR:
        the merge train waits (`infra`), it never Drafts."""
        class Outage(GitHubLikeClient):
            def __init__(self, sc, answer):
                super().__init__(sc)
                self.answer = answer

            def blob(self, repo, oid):
                self.calls.append(('blob', oid))
                if isinstance(self.answer, Exception):
                    raise self.answer
                return self.answer

        answers = {'HTTP 502': GitHubError('gh api blob failed (1): HTTP 502'), 'a 404': None, 'other bytes': b'../../.agents/skills/b'}
        for name, answer in answers.items():
            with self.subTest(name):
                sc = self.scenario()
                infra = []
                tv = sc.target_validation()
                gaps, _ = review_gate.check_target_validation(Outage(sc, answer), REPO, sc.head, sc.base,
                                                              {'target_validation': tv}, base_name='main',
                                                              integrated_base=True, infra=infra)
                self.assertEqual([], gaps)
                self.assertEqual(1, len(infra), infra)
                self.assertIn('cannot verify that the run at', infra[0])
                # Without the out-parameter (the merge gate's own use) the same message is a gap, as for any read failure.
                gaps, _ = review_gate.check_target_validation(Outage(sc, answer), REPO, sc.head, sc.base,
                                                              {'target_validation': tv}, base_name='main',
                                                              integrated_base=True)
                self.assertEqual(1, len(gaps))

    def test_a_real_refusal_is_a_gap_not_an_outage(self):
        sc = lf.Scenario(self, lf.LINKED, main={'.claude/skills/evil': lf.Link('../../playbooks/apply')})
        sc.hand_record()
        infra = []
        gaps, _ = review_gate.check_target_validation(GitHubLikeClient(sc), REPO, sc.head, sc.base,
                                                      {'target_validation': sc.target_validation()}, base_name='main',
                                                      integrated_base=True, infra=infra)
        self.assertEqual([], infra)
        self.assertEqual(1, len(gaps))

    def test_pr_readys_gate_hands_the_gh_runtime_module_to_the_verifier(self):
        """pr-ready passes the `gh_runtime` MODULE as the client: `RemoteContext.link_target` calls `client.blob`."""
        import gh_runtime
        self.assertTrue(callable(getattr(gh_runtime, 'blob', None)))
        sc = self.scenario()
        ctx = review_gate.RemoteContext(gh_runtime, REPO, sc.head, lf.LINKED, sc.base, 'main', integrated_base=True)
        seen = []
        original = gh_runtime.blob
        gh_runtime.blob = lambda repo, oid: seen.append(oid) or sc.repo.git('cat-file', 'blob', oid)
        try:
            oid = sc.repo.tree(sc.head)['.claude/skills/a2'][1]
            self.assertEqual(b'../../.agents/skills/a', ctx.link_target(sc.head, '.claude/skills/a2', oid))
        finally:
            gh_runtime.blob = original
        self.assertEqual([oid], seen)


if __name__ == '__main__':
    unittest.main()
