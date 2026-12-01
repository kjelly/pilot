"""The real `gh_runtime` read wrappers fed with answers recorded from real `gh` (AGENTS.md section 5.6).

`bounded_run.run` (what `run_gh` starts `gh` through since kjelly/pilot#427) is replaced by a replay of
fixtures/github_api.json (`pr_checks`, `issue_comments`, `user`, `labels`, `timeline`), so `run_gh` and the wrappers run
unchanged, and a `gh` that must never run is first on PATH meanwhile: a replay that stops intercepting reaches it and
fails the test, instead of calling the real `gh`. The train's and the gate's tests use fake clients,
and the integration tests' fake gh executable is only as truthful as this replay: a PR with no check at all
is answered by real gh with rc 1, empty stdout and a stderr line (never `[]`), which the adapter must read
as "no checks" while every other empty answer stays a GitHubError.
"""
import contextlib
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'scripts'))
import gh_runtime  # noqa: E402
import needs_person  # noqa: E402
from gh_runtime import GitHubError, Repo  # noqa: E402
from review_gate import repo_evidence  # noqa: E402  (issue-to-pr's, loaded by path: the one blob-id function)

git_blob_oid = repo_evidence.git_blob_oid

REPO = Repo.parse('kjelly/pilot')
API = json.loads((HERE / 'fixtures' / 'github_api.json').read_text())


@contextlib.contextmanager
def no_real_gh():
    """A `gh` that must never run, first on PATH: it records that it ran and exits 97. Leaving the block fails when it ran."""
    with tempfile.TemporaryDirectory(prefix='gh-guard-') as tmp:
        ran, guard = Path(tmp) / 'ran', Path(tmp) / 'gh'
        guard.write_text(f'#!/bin/sh\necho "$@" >> {ran}\nexit 97\n')
        guard.chmod(0o755)
        try:
            with mock.patch.dict(os.environ, {'PATH': f'{tmp}{os.pathsep}{os.environ["PATH"]}'}):
                yield
        finally:
            if ran.exists():
                raise AssertionError(f'the real gh ran ({ran.read_text().strip()}): the test replaced the wrong seam')


@contextlib.contextmanager
def replay(capture):
    """A `bounded_run.run` that answers with a recorded gh result (yields the mock, for its call arguments)."""
    def run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, capture['rc'], capture['stdout'], capture['stderr'])
    with no_real_gh(), mock.patch.object(gh_runtime.bounded_run, 'run', side_effect=run) as seam:
        yield seam


class SeamGuardTests(unittest.TestCase):
    def test_a_replay_that_stops_intercepting_is_caught_instead_of_calling_the_real_gh(self):
        with self.assertRaisesRegex(AssertionError, 'the real gh ran'), no_real_gh():
            gh_runtime.run_gh(['pr', 'view', '1'], check=False)  # nothing replaces bounded_run.run: the guard is what runs

    def test_the_replay_answers_without_starting_anything(self):
        with replay(API['user']['ok']) as run:
            self.assertEqual(API['user']['ok']['stdout'], gh_runtime.run_gh(['api', 'user']).stdout)
        self.assertEqual(['gh', 'api', 'user'], run.call_args.args[0])


class ChecksReplay(unittest.TestCase):
    def checks(self, capture):
        with replay(capture) as run:
            result = gh_runtime.pr_checks(REPO, 106)
        run.assert_called_once()
        return result

    def test_the_recorded_zero_check_answers_are_no_checks(self):
        # All three recorded forms are the same answer: rc 1, empty stdout, one stderr line.
        for key in ('zero_checks', 'zero_checks_required', 'zero_checks_plain'):
            with self.subTest(key):
                capture = API['pr_checks'][key]
                self.assertEqual((1, ''), (capture['rc'], capture['stdout']))
                self.assertEqual(API['pr_checks']['zero_checks']['stderr'], capture['stderr'])
                self.assertEqual([], self.checks(capture))

    def test_the_recorded_answer_with_checks_is_the_list(self):
        result = self.checks(API['pr_checks']['with_checks'])
        self.assertEqual(3, len(result))
        self.assertEqual({'name', 'state', 'bucket', 'link', 'workflow'}, set(result[0]))

    def test_the_recorded_failures_are_github_errors_not_an_empty_ci(self):
        for key in ('auth_failure', 'no_such_pr', 'network_failure'):
            with self.subTest(key):
                capture = API['pr_checks'][key]
                self.assertEqual(1, capture['rc'])
                self.assertEqual('', capture['stdout'])
                with self.assertRaises(GitHubError):
                    self.checks(capture)

    def test_only_the_exact_recorded_answer_is_no_checks(self):
        zero = API['pr_checks']['zero_checks']
        line = zero['stderr']
        cases = {
            'an extra stderr line': dict(zero, stderr=line + 'HTTP 502: Bad Gateway\n'),
            'a line before it': dict(zero, stderr='warning: something\n' + line),
            'upper case': dict(zero, stderr=line.upper()),
            'rc 0': dict(zero, rc=0),
            'rc 2': dict(zero, rc=2),
            'rc 4': dict(zero, rc=4),
            'junk stdout': dict(zero, stdout='not json'),
            'a stdout that is no list': dict(zero, stdout='{}'),
            'the --required wording': dict(zero, stderr="no required checks reported on the "
                                                        "'fix/freeipa-identity-passwd-failures' branch\n"),
            'no branch name': dict(zero, stderr="no checks reported on the '' branch\n"),
            'nothing on stderr': dict(zero, stderr=''),
            'a longer sentence': dict(zero, stderr=line.rstrip('\n') + ' yet\n'),
        }
        for label, capture in cases.items():
            with self.subTest(label):
                with self.assertRaises(GitHubError):
                    self.checks(capture)

    def test_the_branch_name_does_not_matter(self):
        zero = API['pr_checks']['zero_checks']
        for branch in ('main', 'feat/with spaces and \'quotes', 'x'):
            with self.subTest(branch):
                self.assertEqual([], self.checks(dict(zero, stderr=f"no checks reported on the '{branch}' branch\n")))
        # The line without its newline (a gh that stops adding it) is the same answer.
        self.assertEqual([], self.checks(dict(zero, stderr=zero['stderr'].rstrip('\n'))))


class CommentsReplay(unittest.TestCase):
    def test_a_pr_without_comments_is_an_empty_list(self):
        capture = API['issue_comments']['no_comments']
        self.assertEqual('[[]]', capture['stdout'])
        with replay(capture):
            self.assertEqual([], gh_runtime.issue_comments(REPO, 1))

    def test_pages_are_flattened_oldest_first(self):
        capture = API['issue_comments']['paged']
        pages = json.loads(capture['stdout'])
        self.assertEqual(2, len(pages), 'the capture is a real two-page answer')
        with replay(capture):
            comments = gh_runtime.issue_comments(REPO, 389)
        self.assertEqual([c['body'] for page in pages for c in page], [c['body'] for c in comments])
        self.assertEqual(3, len(comments))
        self.assertTrue(all(c['login'] == pages[0][0]['user']['login'] for c in comments))
        dates = [c['created_at'] for page in pages for c in page]
        self.assertEqual(sorted(dates), dates)

    def test_the_marker_is_found_in_the_replayed_list_only_for_its_author(self):
        with replay(API['issue_comments']['paged']):
            comments = gh_runtime.issue_comments(REPO, 389)
        author = comments[0]['login']
        self.assertIsNone(needs_person.latest_marker(comments, author), 'real review comments carry no marker')
        marker = needs_person.comment_text({'head_sha': 'a' * 40, 'base_sha': 'b' * 40, 'live_base_sha': 'c' * 40,
                                            'reasons': ['waiting for a person']})
        marked = comments + [{'login': author, 'body': marker}]
        found = needs_person.latest_marker(marked, author)
        self.assertEqual(('a' * 40, 'c' * 40), (found['head'], found['live_base']))
        self.assertIsNone(needs_person.latest_marker(marked, 'someone-else'))
        # The newest marker wins, whatever sits after it.
        newer = marked + [{'login': author, 'body': 'no marker here'}]
        self.assertEqual(found, needs_person.latest_marker(newer, author))

    def test_a_failed_api_call_is_an_error(self):
        # A real 401 (any recorded failure of a gh api call) raises through run_gh's own rc check.
        capture = copy.deepcopy(API['user']['auth_failure'])
        with replay(capture), self.assertRaises(GitHubError):
            gh_runtime.issue_comments(REPO, 389)


class ViewerReplay(unittest.TestCase):
    def test_the_login_is_read_from_the_recorded_user(self):
        capture = API['user']['ok']
        with replay(capture):
            login = gh_runtime.viewer_login(REPO)
        self.assertEqual(json.loads(capture['stdout'])['login'], login)
        self.assertEqual({'login', 'id', 'type', 'site_admin'}, set(json.loads(capture['stdout'])))

    def test_an_authentication_failure_is_an_error_not_a_login(self):
        capture = API['user']['auth_failure']
        self.assertEqual(1, capture['rc'])
        self.assertIn('Bad credentials', capture['stderr'])
        with replay(capture), self.assertRaises(GitHubError):
            gh_runtime.viewer_login(REPO)

    def test_a_user_answer_without_a_login_is_an_error(self):
        capture = dict(API['user']['ok'], stdout='{"id":1,"type":"User"}\n')
        with replay(capture), self.assertRaises(GitHubError):
            gh_runtime.viewer_login(REPO)


def argv_of(run):
    return run.call_args.args[0]


class LabelReplay(unittest.TestCase):
    """`label_exists` against the recorded 200 and 404 of `gh api repos/.../labels/<name>`."""
    LABEL = 'pr-ready-verified'

    def exists(self, capture, label=None):
        with replay(capture) as run:
            return gh_runtime.label_exists(REPO, label or self.LABEL), run

    def test_the_recorded_label_is_found(self):
        capture = API['labels']['exists']
        self.assertEqual((0, ''), (capture['rc'], capture['stderr']))
        found, run = self.exists(capture)
        self.assertIs(True, found)
        self.assertEqual(['gh', 'api', 'repos/kjelly/pilot/labels/pr-ready-verified'], argv_of(run))
        self.assertEqual(self.LABEL, json.loads(capture['stdout'])['name'])

    def test_the_recorded_404_is_a_missing_label_not_an_error(self):
        capture = API['labels']['missing']
        self.assertEqual((1, 'gh: Not Found (HTTP 404)\n'), (capture['rc'], capture['stderr']))
        found, _ = self.exists(capture, 'this-label-does-not-exist-421')
        self.assertIs(False, found)

    def test_only_the_exact_recorded_404_is_a_missing_label(self):
        missing = API['labels']['missing']
        cases = {
            'an extra stderr line': dict(missing, stderr=missing['stderr'] + 'HTTP 502: Bad Gateway\n'),
            'rc 2': dict(missing, rc=2),
            'another status in the body': dict(missing, stdout=missing['stdout'].replace('404', '403')),
            'another message in the body': dict(missing, stdout=missing['stdout'].replace('Not Found', 'Nope')),
            'a body that is no JSON': dict(missing, stdout='Not Found'),
            'an empty body': dict(missing, stdout=''),
            'a transport failure': dict(missing, stdout='', stderr='gh: HTTP 502: Bad Gateway\n'),
            'a rate limit': dict(missing, stderr='gh: API rate limit exceeded (HTTP 403)\n'),
            'the recorded authentication failure': API['user']['auth_failure'],
        }
        for name, capture in cases.items():
            with self.subTest(name), self.assertRaises(GitHubError):
                self.exists(capture, 'this-label-does-not-exist-421')

    def test_an_answer_that_is_not_that_label_is_an_error(self):
        exists = API['labels']['exists']
        cases = {
            'another label': exists['stdout'].replace('"name":"pr-ready-verified"', '"name":"pr-ready-verified-2"'),
            'another case': exists['stdout'].replace('"name":"pr-ready-verified"', '"name":"PR-Ready-Verified"'),
            'no JSON': 'ok',
            'a list': '[]',
            'an object without a name': '{"id":1}',
        }
        for name, stdout in cases.items():
            with self.subTest(name), self.assertRaises(GitHubError):
                self.exists(dict(exists, stdout=stdout))

    def test_the_label_name_is_quoted_into_the_endpoint(self):
        _, run = self.exists(dict(API['labels']['exists'], stdout='{"name":"a b/c"}'), 'a b/c')
        self.assertEqual('repos/kjelly/pilot/labels/a%20b%2Fc', argv_of(run)[-1])

    def test_a_host_repository_is_queried_on_its_host(self):
        with replay(API['labels']['exists']) as run:
            gh_runtime.label_exists(Repo.parse('ghe.example.com/o/r'), self.LABEL)
        self.assertEqual(['gh', 'api', '--hostname', 'ghe.example.com', 'repos/o/r/labels/pr-ready-verified'],
                         argv_of(run))


class TimelineReplay(unittest.TestCase):
    """`timeline_events` against the recorded five-page timeline of the merged kjelly/pilot#419."""
    capture = API['timeline']['pr_419_paged']

    def events(self, capture):
        with replay(capture) as run:
            return gh_runtime.timeline_events(REPO, 419), run

    def test_the_pages_are_flattened_in_order(self):
        pages = json.loads(self.capture['stdout'])
        self.assertEqual(5, len(pages), 'the capture is a real multi-page answer')
        self.assertTrue(any(page == [] for page in pages), 'an empty page is part of the real answer')
        events, run = self.events(self.capture)
        self.assertEqual([event for page in pages for event in page], events)
        self.assertEqual(['ready_for_review', 'commented', 'convert_to_draft', 'commented', 'ready_for_review',
                          'labeled', 'commented', 'unlabeled'], [event['event'] for event in events])
        self.assertEqual(['gh', 'api', '--paginate', '--slurp', 'repos/kjelly/pilot/issues/419/timeline?per_page=100'],
                         argv_of(run))

    def test_a_pr_without_events_is_an_empty_list(self):
        self.assertEqual([], self.events(dict(self.capture, stdout='[[]]'))[0])
        self.assertEqual([], self.events(dict(self.capture, stdout='[]'))[0])

    def test_a_failed_call_is_an_error(self):
        with self.assertRaises(GitHubError):
            self.events(API['user']['auth_failure'])

    def test_anything_that_is_not_a_list_of_pages_of_events_is_an_error(self):
        for name, stdout in {'an object': '{}', 'a page that is no list': '[{"event":"labeled"}]',
                             'an entry that is no object': '[["labeled"]]', 'null': 'null', 'no JSON': 'x',
                             'a null entry': '[[null]]'}.items():
            with self.subTest(name), self.assertRaises(GitHubError):
                self.events(dict(self.capture, stdout=stdout))

    def test_a_host_repository_is_queried_on_its_host(self):
        with replay(self.capture) as run:
            gh_runtime.timeline_events(Repo.parse('ghe.example.com/o/r'), 5)
        self.assertEqual(['gh', 'api', '--hostname', 'ghe.example.com', '--paginate', '--slurp',
                          'repos/o/r/issues/5/timeline?per_page=100'], argv_of(run))


class BlobReplay(unittest.TestCase):
    """`blob` and the contents API against the recorded answers for the symlinks of kjelly/pilot at f9479024
    (kjelly/pilot#373): only the git blobs API returns a link's own bytes, which are its target."""
    LINK = API['git_blobs']['symlink']
    OID = LINK['oid']

    def blob(self, capture, oid=None):
        with replay(capture) as run:
            return gh_runtime.blob(REPO, oid or self.OID), run

    def test_the_recorded_symlink_blob_is_its_target_and_hashes_to_its_id(self):
        self.assertEqual((0, ''), (self.LINK['rc'], self.LINK['stderr']))
        data, run = self.blob(self.LINK)
        self.assertEqual(b'../../.agents/skills/delivery-test', data)
        self.assertEqual(self.OID, git_blob_oid(data))
        self.assertEqual(['gh', *self.LINK['args']], argv_of(run))
        self.assertEqual(f'repos/kjelly/pilot/git/blobs/{self.OID}', argv_of(run)[-1])

    def test_the_recorded_404_is_a_missing_blob_not_an_error(self):
        missing = API['git_blobs']['missing']
        self.assertEqual((1, 'gh: Not Found (HTTP 404)\n'), (missing['rc'], missing['stderr']))
        self.assertIsNone(self.blob(missing, missing['oid'])[0])

    def test_only_the_exact_recorded_404_is_a_missing_blob(self):
        missing = API['git_blobs']['missing']
        cases = {
            'an extra stderr line': dict(missing, stderr=missing['stderr'] + 'HTTP 502: Bad Gateway\n'),
            'rc 2': dict(missing, rc=2),
            'another status in the body': dict(missing, stdout=missing['stdout'].replace('404', '403')),
            'a body that is no JSON': dict(missing, stdout='Not Found'),
            'a transport failure': dict(missing, stdout='', stderr='gh: HTTP 502: Bad Gateway\n'),
            'a rate limit': dict(missing, stderr='gh: API rate limit exceeded (HTTP 403)\n'),
            'the recorded authentication failure': API['user']['auth_failure'],
        }
        for name, capture in cases.items():
            with self.subTest(name), self.assertRaises(GitHubError):
                self.blob(capture, missing['oid'])

    def test_an_answer_that_is_not_that_blobs_bytes_is_an_error(self):
        link = json.loads(self.LINK['stdout'])
        cases = {
            'another object': dict(link, sha='2' * 40),
            'no sha': {k: v for k, v in link.items() if k != 'sha'},
            'another encoding': dict(link, encoding='utf-8'),
            'no content (too large)': dict(link, content=None),
            'a list': [link],
        }
        for name, body in cases.items():
            with self.subTest(name), self.assertRaises(GitHubError):
                self.blob(dict(self.LINK, stdout=json.dumps(body)))
        for name, stdout in {'no JSON': 'x', 'null': 'null'}.items():
            with self.subTest(name), self.assertRaises(GitHubError):
                self.blob(dict(self.LINK, stdout=stdout))

    def test_a_blob_id_that_is_not_a_full_lowercase_id_is_refused_before_any_call(self):
        for oid in ('main', 'A' * 40, self.OID[:12], '', self.OID + '/../x'):
            with self.subTest(oid=oid), no_real_gh(), self.assertRaises(ValueError):
                gh_runtime.blob(REPO, oid)

    def test_a_host_repository_is_queried_on_its_host(self):
        with replay(self.LINK) as run:
            gh_runtime.blob(Repo.parse('ghe.example.com/o/r'), self.OID)
        self.assertEqual(['gh', 'api', '--hostname', 'ghe.example.com', f'repos/o/r/git/blobs/{self.OID}'], argv_of(run))

    def test_the_contents_api_follows_a_link_to_a_file_so_it_cannot_read_a_links_own_bytes(self):
        """Why `blob` exists: the recorded answer for a symlink to a file is `type: file`, the LINKED file's bytes and
        size, under the link's path, with the id of the link's blob. `file_at` returns bytes that are not the link."""
        capture = API['contents']['symlink_to_file']
        body = json.loads(capture['stdout'])
        self.assertEqual(('file', capture['path']), (body['type'], body['path']))
        with replay(capture):
            data = gh_runtime.file_at(REPO, capture['path'], capture['ref'])
        self.assertEqual(body['size'], len(data))
        self.assertTrue(data.startswith(b'---\nname: issue-sa\n'), 'the answer is the linked file')
        self.assertNotEqual(body['sha'], git_blob_oid(data), 'it does not hash to the link blob it names')

    def test_the_contents_api_does_not_return_a_links_target_for_a_link_to_a_directory(self):
        capture = API['contents']['symlink_to_directory']
        body = json.loads(capture['stdout'])
        self.assertEqual(('symlink', '../../.agents/skills/delivery-test'), (body['type'], body['target']))
        with replay(capture), self.assertRaisesRegex(GitHubError, 'not a regular file'):
            gh_runtime.file_at(REPO, capture['path'], capture['ref'])


if __name__ == '__main__':
    unittest.main()
