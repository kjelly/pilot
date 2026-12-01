"""Merge train (kjelly/pilot#307): queue order, integration, CI wait and the outcomes.

Real Git: a bare `origin`, a developer clone that makes the commits, and the consumer's own bare
clone. The fake GitHub client reads PR HEAD, base tip, ancestry, file lists and trees from `origin`
(as GitHub would), so the review-coverage and alignment checks run for real against the merge commit
the train pushes. Only CI, labels, comments, Draft and merge are simulated.
"""
import ast
import contextlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
# The shared model of a PR's Ready-signal state (timeline, label, viewer), behind the fake's reads and label writes.
# Appended: _shared/tests has a test_secret_scan of its own, which must not shadow this directory's under discovery.
sys.path.append(str(Path(__file__).resolve().parents[2] / '_shared' / 'tests'))
import merge_train  # noqa: E402
import ready_signal_world as rw  # noqa: E402
import review_gate  # noqa: E402
from gh_runtime import CompareLimitError, GitHubError, Repo  # noqa: E402
from scan_stub import CleanScan  # noqa: E402
from test_gate import sample  # noqa: E402

# The real scanner, taken before the module-wide clean-scan stub starts (setUpModule below).
REAL_CHECK_SECRETS = review_gate.check_secrets
setUpModule, tearDownModule = CleanScan.up, CleanScan.down

REPO = Repo.parse('acme/demo')
# A base manifest that requires an actual-run record for playbook changes (and declares evidence-only paths).
MANIFEST = json.dumps({'schema_version': 1, 'evidence_only_paths': ['docs/evidence/**'],
                       'required_evidence': [{'id': 'actual-run', 'kind': 'target-run',
                                              'source': 'AGENTS.md section 1.4',
                                              'artifact_glob': 'docs/evidence/**/*.md',
                                              'required_paths': ['playbooks/**']}]})
NOT_NEEDED = {'decision': 'not-needed', 'reason': 'The PR changes only pkg/, which no playbook or contract reads.'}
PASS = {'name': 'go test', 'bucket': 'pass', 'state': 'SUCCESS'}
PENDING = {'name': 'go test', 'bucket': 'pending', 'state': 'IN_PROGRESS'}
FAIL = {'name': 'go test', 'bucket': 'fail', 'state': 'FAILURE', 'link': 'https://ci.example/1'}


def git(path, *args):
    return subprocess.run(['git', '-C', str(path), *args], capture_output=True, text=True, check=True).stdout.strip()


class FakeGitHub:
    """GitHub as the train sees it, backed by the bare `origin` repository."""

    def __init__(self, origin):
        self.origin = origin
        self.prs = {}          # number -> {'branch', 'state', 'isDraft', 'base', 'base_name', 'cross', 'mergeable'}
        self.labels = {}       # number -> time the queue label was added
        self.checks = {}       # number -> list of check lists, one per poll (the last repeats)
        self.comments = []
        self.writes = []
        self.on_checks = None  # callback(number, poll) to move things between polls
        self.polls = {}
        self.merge_confirms = True
        self.merge_unconfirmed = set()   # PR numbers whose merge GitHub accepts but never shows (merge_confirms, per PR)
        self.failing = {}      # method name -> exception raised by it (an outage of that one call)
        self.fail_from = {}    # method name -> first call (1-based) that fails; absent: every call
        self.counts = {}
        self.calls = []        # every call that went through outage(), in order (a census of one run)
        # GitHub's reads lag its writes: after the write named here, the next N reads of what it changed
        # still show the old state. 'label_view' (pr_view's labels after a label change), 'listing' (the
        # issues listing after a label is added), 'merged' (pr_view's state after a merge), 'draft'
        # (pr_view's isDraft after mark_draft). A huge N is a read that never catches up.
        self.lag = {}
        self.stale = {}        # lag kind -> reads still stale
        self.label_before = {}  # number -> whether the label was on before the last label change
        self.listing_stale = {}  # number -> issues-listing reads that still leave the PR out
        self.pull_ref = {}     # number -> commit refs/pull/<n>/head shows (GitHub lags the branch)
        self.manifest = None   # text of .github/pr-evidence.json at every revision, or None (absent)
        self.serve_files = False   # True: file_at answers every other path from `origin` too (a target record's artifact)
        self.rules = []
        # The Ready signal (the shared ready_signal_world model) of the PRs a test signs: number -> World. The
        # train never reads it; the fake answers the reads anyway so that a train that did read it is seen in `calls`.
        self.signals = {}
        self.failing_labels = {}   # label name -> exception raised by a write of that label (queue label writes: none)

    def outage(self, name):
        self.calls.append(name)
        self.counts[name] = self.counts.get(name, 0) + 1
        if name in self.failing and self.counts[name] >= self.fail_from.get(name, 1):
            raise self.failing[name]

    # GitHub reads
    def head(self, number):
        return git(self.origin, 'rev-parse', 'refs/heads/' + self.prs[number]['branch'])

    def lagging(self, kind):
        """True (and one stale read used up) while a read of `kind` still shows the state before its write."""
        if self.stale.get(kind, 0) > 0:
            self.stale[kind] -= 1
            return True
        return False

    def pr_view(self, repo, number):
        self.outage('pr_view')
        pr = self.prs[number]
        head = self.head(number)
        git(self.origin, 'update-ref', f'refs/pull/{number}/head', self.pull_ref.get(number, head))
        labelled = number in self.labels
        if self.lagging('label_view'):
            labelled = self.label_before.get(number, labelled)
        state, draft = pr['state'], pr['isDraft']
        if state == 'MERGED' and self.lagging('merged'):
            state = 'OPEN'
        if draft and self.lagging('draft'):
            draft = False
        signal_labels = self.signals[number].view_labels() if number in self.signals else []
        return {'number': number, 'url': f'https://github.com/acme/demo/pull/{number}', 'state': state,
                'isDraft': draft, 'headRefOid': head, 'headRefName': pr['branch'],
                'isCrossRepository': pr.get('cross', False), 'baseRefOid': pr['base'],
                'baseRefName': pr.get('base_name', 'main'),
                'mergeable': pr.get('mergeable', 'MERGEABLE'),
                'mergeStateStatus': pr.get('merge_state') or (
                    'DIRTY' if pr.get('mergeable') == 'CONFLICTING' else 'CLEAN'),
                'reviewDecision': pr.get('review', ''), 'autoMergeRequest': None,
                'labels': ([{'name': 'merge-queue'}] if labelled else []) + signal_labels}

    def branch_head(self, repo, name):
        self.outage('branch_head')
        return git(self.origin, 'rev-parse', 'refs/heads/' + name)

    def is_ancestor(self, repo, base, head):
        self.outage('is_ancestor')
        return subprocess.run(['git', '-C', str(self.origin), 'merge-base', '--is-ancestor', base, head]).returncode == 0

    def merge_base(self, repo, a, b):
        self.outage('merge_base')
        return git(self.origin, 'merge-base', a, b)

    def compare(self, repo, base, head):
        self.outage('compare')
        mb = git(self.origin, 'merge-base', base, head)
        files = [f for f in git(self.origin, 'diff', '--name-only', '--no-renames', mb, head).split('\n') if f]
        return {'files': files, 'merge_base': mb, 'ancestor': mb == base, 'status': 'ahead'}

    def tree_entries(self, repo, revision):
        self.outage('tree_entries')
        out = {}
        for line in git(self.origin, 'ls-tree', '-r', '--full-tree', revision).split('\n'):
            if line:
                meta, path = line.split('\t', 1)
                mode, _, oid = meta.split()
                out[path] = (mode, oid)
        return out

    def file_at(self, repo, path, ref):
        self.outage('file_at')
        if path == '.github/pr-evidence.json' and self.manifest is not None:
            return self.manifest.encode()
        if self.serve_files:
            done = subprocess.run(['git', '-C', str(self.origin), 'cat-file', 'blob', f'{ref}:{path}'], capture_output=True)
            return done.stdout if done.returncode == 0 else None   # a regular file, as the contents API answers
        return None  # no .github/pr-evidence.json (the default): no target record is required

    def blob(self, repo, oid):
        """A Git blob by its id (the git blobs API); a symlink's blob is its target. None: GitHub does not have it."""
        self.outage('blob')
        done = subprocess.run(['git', '-C', str(self.origin), 'cat-file', 'blob', oid], capture_output=True)
        return done.stdout if done.returncode == 0 else None

    def commit_tree(self, repo, revision):
        self.outage('commit_tree')
        return git(self.origin, 'rev-parse', revision + '^{tree}')

    def pr_checks(self, repo, number):
        self.outage('pr_checks')
        poll = self.polls.get(number, 0)
        self.polls[number] = poll + 1
        if self.on_checks:
            self.on_checks(number, poll)
        seq = self.checks.get(number, [[PASS]])
        return seq[min(poll, len(seq) - 1)]

    def unresolved_threads(self, repo, number):
        self.outage('unresolved_threads')
        return 0

    def branch_rules(self, repo, branch):
        self.outage('branch_rules')
        return self.rules

    def signal(self, number=42):
        """The Ready-signal state of PR `number` (a ready_signal_world.World; the PR's HEAD is the one it was
        created with, which only `assess` callers that pass their own head care about)."""
        if number not in self.signals:
            self.signals[number] = rw.World(viewer='prm-bot', number=number)
        return self.signals[number]

    def viewer_login(self, repo):
        self.outage('viewer_login')
        return self.signal().s['viewer']

    def timeline_events(self, repo, number):
        self.outage('timeline_events')
        return self.signal(number).timeline()

    # queue
    def labeled_open_prs(self, repo, label):
        self.outage('labeled_open_prs')
        listed = []
        for n in self.labels:
            if self.prs[n]['state'] != 'OPEN':
                continue
            if self.listing_stale.get(n, 0) > 0:
                self.listing_stale[n] -= 1
                continue
            listed.append(n)
        return listed

    def label_added_at(self, repo, number, label):
        self.outage('label_added_at')
        return self.labels.get(number)

    # writes
    def edit_label(self, repo, number, label, *, add):
        self.outage('edit_label')
        if label == rw.LABEL:
            # The Ready signal's label lives in the shared model (it is an event on the PR's timeline); the
            # queue label's bookkeeping below is not touched.
            self.writes.append(('ready-label+' if add else 'ready-label-', number))
            if label in self.failing_labels:
                raise self.failing_labels[label]
            self.signal(number).label(None, add=add, name=label)
            return
        self.writes.append(('label+' if add else 'label-', number))
        self.label_before[number] = number in self.labels
        self.stale['label_view'] = self.lag.get('label_view', 0)
        if add:
            self.labels[number] = '2026-11-06T00:00:00Z'
            self.listing_stale[number] = self.lag.get('listing', 0)
        else:
            self.labels.pop(number, None)

    def post_comment(self, repo, number, body):
        self.outage('post_comment')
        self.writes.append(('comment', number))
        self.comments.append((number, body))

    def mark_draft(self, repo, number):
        self.outage('mark_draft')
        self.writes.append(('draft', number))
        self.prs[number]['isDraft'] = True
        self.stale['draft'] = self.lag.get('draft', 0)

    def merge_pr(self, repo, number, head):
        self.outage('merge_pr')
        self.writes.append(('merge', number, head))
        if self.head(number) != head:
            raise GitHubError('Head branch was modified')
        if self.merge_confirms and number not in self.merge_unconfirmed:
            self.prs[number]['state'] = 'MERGED'
            self.stale['merged'] = self.lag.get('merged', 0)


class TrainHarness(unittest.TestCase):
    """A repository with one open PR (#42: a feature branch forked from main), a consumer clone, a fake
    GitHub, and the helpers the tests share. It has no tests of its own."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='merge-train-')
        self.addCleanup(tmp.cleanup)
        self.t = Path(tmp.name)
        state = self.t / 'state'
        patcher = mock.patch.dict(os.environ, {'PRM_STATE_DIR': str(state), 'GIT_AUTHOR_NAME': 't',
                                               'GIT_AUTHOR_EMAIL': 't@example.org', 'GIT_COMMITTER_NAME': 't',
                                               'GIT_COMMITTER_EMAIL': 't@example.org'})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.origin = self.t / 'origin.git'
        subprocess.run(['git', 'init', '-q', '--bare', '-b', 'main', str(self.origin)], check=True)
        self.dev = self.t / 'dev'
        subprocess.run(['git', 'clone', '-q', str(self.origin), str(self.dev)], check=True,
                       capture_output=True)
        git(self.dev, 'config', 'user.email', 't@example.org')
        git(self.dev, 'config', 'user.name', 't')
        self.write('README.md', 'base\n')
        self.write('pkg/a.go', 'package a\n')
        self.fork = self.commit('fork', push='main')
        git(self.dev, 'switch', '-q', '-c', 'feature')
        self.write('pkg/a.go', 'package a // PR change\n')
        self.reviewed = self.commit('PR change', push='feature')
        self.consumer = self.t / 'train.git'
        subprocess.run(['git', 'clone', '-q', '--bare', str(self.origin), str(self.consumer)], check=True,
                       capture_output=True)
        self.gh = FakeGitHub(self.origin)
        self.gh.prs[42] = {'branch': 'feature', 'state': 'OPEN', 'isDraft': False, 'base': self.fork}

    # helpers
    def write(self, path, text):
        f = self.dev / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        git(self.dev, 'add', path)

    def commit(self, message, push=None):
        git(self.dev, 'commit', '-q', '-m', message)
        sha = git(self.dev, 'rev-parse', 'HEAD')
        if push:
            git(self.dev, 'push', '-q', 'origin', f'HEAD:refs/heads/{push}')
        return sha

    def advance_main(self, path='docs/x.md', text='main moved\n'):
        current = git(self.dev, 'branch', '--show-current')
        git(self.dev, 'fetch', '-q', 'origin')
        git(self.dev, 'switch', '-q', '--detach', 'origin/main')
        self.write(path, text)
        sha = self.commit('advance main ' + path, push='main')
        git(self.dev, 'switch', '-q', current)
        return sha

    def evidence(self, head=None):
        e = sample()
        e.update(repo='acme/demo', pr=42, head_sha=head or self.reviewed, base_sha=self.fork)
        e['tests'][0]['sha'] = head or self.reviewed
        return e

    def queue(self, number=42, head=None, gate_head=None, **evidence_changes):
        """Enqueue as `apply_decision` does: the evidence names `head`; the gate decided MERGE for
        `gate_head` (the same commit unless the review covers a later HEAD by a pure import)."""
        gate = {'decision': 'MERGE', 'head_sha': gate_head or head or self.reviewed, 'base_sha': self.fork,
                'live_base_sha': self.gh.branch_head(REPO, 'main')}
        return merge_train.enqueue(REPO, number, dict(self.evidence(head), **evidence_changes), gate, client=self.gh)

    def second_pr(self, number=43, start=None):
        """A second healthy PR (adds pkg/c.go on a branch from the fork, or from `start`), enqueued after #42."""
        branch = 'other' if number == 43 else f'other{number}'
        self.gh.prs[number] = {'branch': branch, 'state': 'OPEN', 'isDraft': False, 'base': self.fork}
        git(self.dev, 'switch', '-q', '-c', branch, start or self.fork)
        self.write(f'pkg/c{number}.go', 'package c\n')
        head = self.commit(f'PR {number}', push=branch)
        git(self.dev, 'switch', '-q', 'feature')
        gate = {'decision': 'MERGE', 'head_sha': head, 'base_sha': self.fork,
                'live_base_sha': self.gh.branch_head(REPO, 'main')}
        merge_train.enqueue(REPO, number, dict(self.evidence(head), pr=number), gate, client=self.gh)
        return head

    def sign(self, head=None, number=42, **kw):
        """Draft -> Ready, then a complete Ready signal for `head` (the PR's reviewed HEAD by default), written by the
        account the fake's viewer is, as a producer leaves a PR. Returns the signal's ready_signal_world.World."""
        world = self.gh.signal(number)
        world.ready()
        world.signal(head or self.reviewed, **kw)
        return world

    def lock_hook(self, action):
        """A mutation lock that runs `action` as it is first taken: the moment between a check made before
        the lock and the guarded write, when someone else may act."""
        calls = []

        @contextlib.contextmanager
        def lock(repo):
            if not calls:
                calls.append(1)
                action()
            yield
        return lock

    def train(self, **kw):
        clock = {'t': 0.0}

        def sleep(seconds):
            clock['t'] += max(seconds, 1)
        kw.setdefault('poll', 1)
        kw.setdefault('registration_grace', 0)
        return merge_train.Train(REPO, self.consumer, client=self.gh, sleep=sleep,
                                 monotonic=lambda: clock['t'], **kw)



class TrainTests(TrainHarness):
    def test_enqueue_saves_the_evidence_before_labelling_and_refuses_other_decisions(self):
        out = self.queue()
        self.assertEqual('ENQUEUED', out['outcome'])
        self.assertEqual([('label+', 42), ('comment', 42)], self.gh.writes)
        saved = merge_train.load_entry(REPO, 42)
        self.assertEqual(self.reviewed, saved['reviewed_head'])
        self.assertEqual(self.evidence(), saved['evidence'])
        self.assertEqual(0o600, merge_train.entry_path(REPO, 42).stat().st_mode & 0o777)
        with self.assertRaises(ValueError):
            merge_train.enqueue(REPO, 42, self.evidence(), {'decision': 'DRAFT', 'head_sha': self.reviewed},
                                client=self.gh)

    def test_aligned_pr_waits_for_ci_and_merges_without_a_push(self):
        self.queue()
        self.gh.checks[42] = [[PENDING], [PENDING], [PASS]]
        out = self.train().run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        self.assertEqual(self.reviewed, self.gh.head(42))
        self.assertIn(('merge', 42, self.reviewed), self.gh.writes)
        self.assertIsNone(merge_train.load_entry(REPO, 42))

    def test_behind_pr_gets_the_live_base_merged_in_and_the_review_still_covers_it(self):
        self.queue()
        live = self.advance_main()
        train = self.train()
        out = train.run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        head = self.gh.head(42)
        self.assertNotEqual(self.reviewed, head)
        self.assertEqual(f'{self.reviewed} {live}', git(self.origin, 'log', '-1', '--format=%P', head))
        self.assertIn(('merge', 42, head), self.gh.writes)
        # The pushed commit is a pure import: the PR's file kept its reviewed bytes, main's file came in.
        self.assertEqual('package a // PR change', git(self.origin, 'show', f'{head}:pkg/a.go'))
        self.assertEqual('main moved', git(self.origin, 'show', f'{head}:docs/x.md'))
        reuse, why = review_gate.review_covers(self.gh, REPO, self.reviewed, head, live, 'main')
        self.assertEqual('pure-base-import', reuse['method'], why)
        self.assertEqual(['docs/x.md'], reuse['changed'])

    def test_overlap_and_conflict_return_the_pr_to_draft_without_a_push(self):
        for case in ('overlap', 'conflict'):
            with self.subTest(case=case):
                self.setUp()
                self.queue()
                if case == 'overlap':
                    self.advance_main('pkg/a.go', 'package a // main change\n')
                else:
                    self.advance_main()
                    self.gh.prs[42]['mergeable'] = 'CONFLICTING'
                out = self.train().run()
                self.assertEqual(['DRAFTED'], [r['outcome'] for r in out['results']], out)
                self.assertEqual(self.reviewed, self.gh.head(42), 'nothing was pushed')
                # Draft first, then the label: a PR that was not converted keeps its place in the queue.
                self.assertEqual(['comment', 'draft', 'label-'], [w[0] for w in self.gh.writes[2:]])
                body = self.gh.comments[-1][1]
                self.assertIn('Draft required', body)
                self.assertIn('pr-ready', body)
                self.assertIn('both sides changed pkg/a.go' if case == 'overlap' else 'merge conflict', body)
                self.assertIsNone(merge_train.load_entry(REPO, 42))

    def test_a_merge_that_is_not_a_pure_import_is_never_pushed(self):
        # GitHub's file lists miss the overlap: both sides edit pkg/long.go far apart, so Git merges it
        # cleanly. The train's own per-file check against the base still refuses the push.
        lines = [f'line {i}' for i in range(30)]
        self.advance_main('pkg/long.go', '\n'.join(lines) + '\n')
        git(self.dev, 'fetch', '-q', 'origin')
        git(self.dev, 'merge', '-q', '--no-edit', 'origin/main')
        self.write('pkg/long.go', '\n'.join(['PR first line'] + lines[1:]) + '\n')
        self.reviewed = self.commit('PR edits the first line', push='feature')
        self.queue()
        self.advance_main('pkg/long.go', '\n'.join(lines[:-1] + ['main last line']) + '\n')
        real = self.gh.compare
        self.gh.compare = lambda repo, base, head: dict(
            real(repo, base, head), files=[f for f in real(repo, base, head)['files'] if f != 'pkg/long.go'])
        out = self.train().run()
        self.assertEqual('DRAFTED', out['results'][0]['outcome'], out)
        self.assertIn('changes pkg/long.go differently from main', self.gh.comments[-1][1])
        self.assertEqual(self.reviewed, self.gh.head(42), 'nothing was pushed')

    def test_failed_ci_on_the_integrated_head_drafts(self):
        self.queue()
        self.advance_main()
        self.gh.checks[42] = [[FAIL]]
        out = self.train().run()
        self.assertEqual(['DRAFTED'], [r['outcome'] for r in out['results']], out)
        self.assertIn('go test is fail', self.gh.comments[-1][1])
        self.assertFalse(any(w[0] == 'merge' for w in self.gh.writes))

    def test_ci_timeout_and_unknown_mergeability_keep_the_pr_queued(self):
        self.queue()
        self.gh.checks[42] = [[PENDING]]
        out = self.train(ci_timeout=5).run()
        self.assertEqual(['WAITING'], [r['outcome'] for r in out['results']])
        self.assertIn(42, self.gh.labels)
        self.assertIsNotNone(merge_train.load_entry(REPO, 42))
        self.advance_main()
        self.gh.prs[42]['mergeable'] = 'UNKNOWN'
        out = self.train(max_align=2).run()
        self.assertEqual('WAITING', out['results'][0]['outcome'])
        self.assertIn("'UNKNOWN'", out['results'][0]['reason'])
        self.assertIn(42, self.gh.labels)

    def test_base_moving_during_ci_is_integrated_again_up_to_the_limit(self):
        self.queue()
        moves = []

        def move(number, poll):
            if poll == 0:
                moves.append(self.advance_main(f'docs/m{len(moves)}.md'))
        self.gh.on_checks = move
        self.gh.checks[42] = [[PENDING], [PASS]]
        out = self.train().run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        head = self.gh.head(42)
        self.assertEqual(moves[0], git(self.origin, 'log', '-1', '--format=%P', head).split()[1])
        # A base that never stops moving exhausts the integrations and keeps the PR enqueued.
        self.setUp()
        self.queue()
        self.gh.on_checks = lambda number, poll: self.advance_main(f'docs/n{poll}.md')
        self.gh.checks[42] = [[PENDING]]
        out = self.train(max_align=2).run()
        self.assertEqual('WAITING', out['results'][0]['outcome'], out)
        self.assertIn('moved 2 times', out['results'][0]['reason'])
        self.assertIn(42, self.gh.labels)

    def test_head_changed_outside_the_train_or_stale_review_leaves_the_queue(self):
        self.queue()

        def push(number, poll):
            if poll == 0:
                self.write('pkg/b.go', 'package b\n')
                self.commit('PR change after the review', push='feature')
        self.gh.on_checks = push
        self.gh.checks[42] = [[PENDING], [PASS]]
        out = self.train().run()
        self.assertEqual('DEQUEUED', out['results'][0]['outcome'], out)
        self.assertIn('HEAD changed outside the merge train', out['results'][0]['reason'])
        self.assertNotIn(42, self.gh.labels)
        # The gate decided MERGE for a HEAD the evidence does not name (a review covers it only by a pure
        # import): after the train integrates main, the delta since the review still holds a PR-side
        # change, which is not a base import.
        self.setUp()
        self.write('pkg/b.go', 'package b\n')
        later = self.commit('PR change after the review', push='feature')
        self.queue(head=self.reviewed, gate_head=later)
        self.advance_main()
        out = self.train().run()
        self.assertEqual('DEQUEUED', out['results'][0]['outcome'], out)
        self.assertIn('no longer covers', out['results'][0]['reason'])
        self.assertIn('neither evidence-only nor a pure base import: pkg/b.go', out['results'][0]['reason'])
        self.assertFalse(any(w[0] == 'merge' for w in self.gh.writes))

    def test_target_record_that_stops_covering_head_drafts(self):
        self.queue()
        self.advance_main()
        with mock.patch.object(review_gate, 'check_target_validation',
                               return_value=(['the run at cccc does not cover HEAD (rerun_paths: internal/x.go)'], {})):
            out = self.train().run()
        self.assertEqual('DRAFTED', out['results'][0]['outcome'], out)
        self.assertIn('target record no longer covers HEAD', self.gh.comments[-1][1])

    def test_entries_the_train_cannot_handle_leave_the_queue(self):
        # No saved evidence on this host.
        self.gh.labels[42] = '2026-11-06T00:00:00Z'
        out = self.train().run()
        self.assertEqual('DEQUEUED', out['results'][0]['outcome'])
        self.assertIn('no saved review evidence', out['results'][0]['reason'])
        # A fork PR.
        self.queue()
        self.gh.prs[42]['cross'] = True
        out = self.train().run()
        self.assertEqual('DEQUEUED', out['results'][0]['outcome'])
        self.assertIn('only to branches of this repository', out['results'][0]['reason'])
        # A Draft leaves silently.
        self.gh.prs[42]['cross'] = False
        self.queue()
        self.gh.prs[42]['isDraft'] = True
        before = len(self.gh.comments)
        out = self.train().run()
        self.assertEqual('DEQUEUED', out['results'][0]['outcome'])
        self.assertEqual(before, len(self.gh.comments))

    def test_unconfirmed_merge_is_an_error_and_stops_the_run(self):
        self.queue()
        self.gh.merge_confirms = False
        out = self.train().run()
        self.assertEqual('ERROR', out['results'][0]['outcome'])
        self.assertIn('not confirmed MERGED', out['results'][0]['reason'])
        # Only a verified MERGED forgets the PR: an unconfirmed merge stays enqueued, and counted.
        self.assertEqual(1, merge_train.load_entry(REPO, 42)['errors'])
        self.assertIn(42, self.gh.labels)

    def test_queue_order_is_the_label_time_and_a_stop_keeps_the_rest_queued(self):
        self.gh.prs[43] = {'branch': 'other', 'state': 'OPEN', 'isDraft': False, 'base': self.fork}
        git(self.dev, 'switch', '-q', '-c', 'other', self.fork)
        self.write('pkg/c.go', 'package c\n')
        other = self.commit('other PR', push='other')
        self.queue(42)
        merge_train.enqueue(REPO, 43, dict(self.evidence(other), pr=43),
                            {'decision': 'MERGE', 'head_sha': other, 'base_sha': self.fork,
                             'live_base_sha': self.fork}, client=self.gh)
        self.gh.labels.update({42: '2026-11-06T02:00:00Z', 43: '2026-11-06T01:00:00Z'})
        self.assertEqual([43, 42], self.train().order())
        self.gh.checks[43] = [[PENDING]]
        out = self.train(ci_timeout=3).run()
        self.assertEqual([(43, 'WAITING')], [(r['pr'], r['outcome']) for r in out['results']])
        self.assertIn(42, self.gh.labels)

    def test_a_single_item_run_handles_only_the_selected_pr_at_the_head(self):
        self.gh.prs[43] = {'branch': 'other', 'state': 'OPEN', 'isDraft': False, 'base': self.fork}
        git(self.dev, 'switch', '-q', '-c', 'other', self.fork)
        self.write('pkg/c.go', 'package c\n')
        other = self.commit('other PR', push='other')
        self.queue(42)
        merge_train.enqueue(REPO, 43, dict(self.evidence(other), pr=43),
                            {'decision': 'MERGE', 'head_sha': other, 'base_sha': self.fork,
                             'live_base_sha': self.fork}, client=self.gh)
        self.gh.labels.update({42: '2026-11-06T02:00:00Z', 43: '2026-11-06T01:00:00Z'})
        out = self.train().run(only=42)
        self.assertEqual(('NOT_AT_HEAD', [43, 42], []), (out['status'], out['queue'], out['results']))
        self.assertFalse(any(w[0] in ('merge', 'draft') for w in self.gh.writes))
        out = self.train().run(only=43)
        self.assertEqual([(43, 'MERGED')], [(r['pr'], r['outcome']) for r in out['results']])
        self.assertEqual('OPEN', self.gh.prs[42]['state'], 'the other PR is left to the timer')

    def test_one_consumer_per_repository(self):
        with merge_train.consumer_lock(REPO) as first:
            self.assertTrue(first)
            with merge_train.consumer_lock(REPO) as second:
                self.assertFalse(second)
        with merge_train.consumer_lock(REPO) as again:
            self.assertTrue(again)


class DeliveryTests(TrainHarness):
    """Helpers for the tests below that act as other people on the PR branch."""

    def push_to_pr(self, path='pkg/b.go', text='package b\n'):
        """Someone pushes a commit to the PR branch (the developer clone sits on `feature`)."""
        self.write(path, text)
        return self.commit('push to the PR branch', push='feature')

    def merge_main_keeping_ours(self, conflict_file=None):
        """The author merges main into the PR branch and keeps the PR's side of what main changed."""
        git(self.dev, 'fetch', '-q', 'origin')
        if conflict_file:
            merge = subprocess.run(['git', '-C', str(self.dev), 'merge', '--no-edit', 'origin/main'],
                                   capture_output=True, text=True)
            self.assertNotEqual(0, merge.returncode, 'the merge was supposed to conflict')
            git(self.dev, 'checkout', '--ours', conflict_file)
            git(self.dev, 'add', conflict_file)
            git(self.dev, 'commit', '-q', '--no-edit')
        else:
            git(self.dev, 'merge', '-q', '-s', 'ours', '--no-edit', 'origin/main')
        git(self.dev, 'push', '-q', 'origin', 'HEAD:refs/heads/feature')
        return git(self.dev, 'rev-parse', 'HEAD')

    def merge_main(self):
        """The author merges main into the PR branch the ordinary way."""
        git(self.dev, 'fetch', '-q', 'origin')
        git(self.dev, 'merge', '-q', '--no-edit', 'origin/main')
        git(self.dev, 'push', '-q', 'origin', 'HEAD:refs/heads/feature')
        return git(self.dev, 'rev-parse', 'HEAD')

    def pushes(self, train):
        """Record every `git push` the train runs (and still run it)."""
        seen, real = [], train.git

        def git_spy(*args, **kw):
            if args and args[0] == 'push':
                seen.append(args)
            return real(*args, **kw)
        train.git = git_spy
        return seen

    def merges(self):
        return [w for w in self.gh.writes if w[0] == 'merge']

    def quiet_after_enqueue(self):
        """Nothing was written to the PR after the enqueue's label and comment."""
        return self.gh.writes[2:] == [] and len(self.gh.comments) == 1

    # kjelly/pilot#373: a PR whose target record the train must keep while main brings skills (and their symlinks) in
    RECORD = 'docs/evidence/feature/run.md'
    SKILL_MANIFEST = json.dumps({
        'schema_version': 1, 'evidence_only_paths': ['docs/evidence/**'],
        'non_execution_paths': ['.agents/**', '.claude/skills/**'],
        'required_evidence': [{'id': 'actual-run', 'kind': 'target-run', 'source': 'AGENTS.md section 1.4',
                               'artifact_glob': 'docs/evidence/**/*.md', 'required_paths': ['playbooks/**']}]})

    def pr_with_a_target_record(self, manifest=None):
        """The PR touches a playbook and carries the actual-run record (an evidence-only commit on the tested one), so
        the record is what the train has to keep when main brings files in. Returns the evidence for `queue`."""
        self.write('playbooks/x.yml', '- hosts: all\n')
        tested = self.commit('touch a playbook', push='feature')
        self.write(self.RECORD, f'Tested {tested}\n')
        self.reviewed = self.commit('evidence record', push='feature')
        self.gh.manifest = manifest or self.SKILL_MANIFEST
        self.gh.serve_files = True
        return {'target_validation': {'decision': 'required', 'tested_revision': tested, 'artifact': self.RECORD,
                                      'reason': 'Native target chain passed on the candidate; the record is committed.'}}

    def advance_main_with_a_skill(self, name='x', target=None):
        """Main gains a skill and its `.claude/skills/<name>` symlink in one commit (the shape of every new skill)."""
        current = git(self.dev, 'branch', '--show-current')
        git(self.dev, 'fetch', '-q', 'origin')
        git(self.dev, 'switch', '-q', '--detach', 'origin/main')
        self.write(f'.agents/skills/{name}/SKILL.md', f'{name}\n')
        link = self.dev / '.claude' / 'skills' / name
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target or f'../../.agents/skills/{name}', link)
        git(self.dev, 'add', f'.claude/skills/{name}')
        sha = self.commit(f'a skill and its link: {name}', push='main')
        git(self.dev, 'switch', '-q', current)
        return sha


class BindingTests(DeliveryTests):
    """The train acts only on a HEAD the gate decided on or the train built (kjelly/pilot#307)."""

    def test_a_merge_that_keeps_the_pr_side_is_refused_by_the_gate_and_never_merged(self):
        cases = (('merge -s ours', None, 'docs/x.md'), ('conflict resolved with --ours', 'pkg/a.go', 'pkg/a.go'))
        for name, conflict, dropped in cases:
            for manifest in (None, MANIFEST):
                with self.subTest(case=name, manifest=bool(manifest)):
                    self.setUp()
                    self.gh.manifest = manifest
                    self.queue()                                  # reviewed and gated at the PR's first commit
                    if conflict:
                        self.advance_main('pkg/a.go', 'package a // main change\n')
                    live = self.advance_main('docs/x.md')
                    head = self.merge_main_keeping_ours(conflict)
                    self.assertEqual(self.reviewed, git(self.origin, 'rev-parse', head + '^1'))
                    self.assertEqual(live, git(self.origin, 'rev-parse', head + '^2'))
                    # The gate (the same call the Ready gate and the final gate make): main's change is gone.
                    reuse, why = review_gate.review_covers(self.gh, REPO, self.reviewed, head, live, 'main')
                    self.assertIsNone(reuse)
                    self.assertIn('base change not carried into HEAD: ' + dropped, why)
                    gate = review_gate.evaluate(REPO, 42, self.evidence(), client=self.gh, worktree=self.consumer)
                    self.assertEqual('WAITING', gate['decision'], gate['reasons'])
                    self.assertIn('base change not carried into HEAD: ' + dropped, ' '.join(gate['reasons']))
                    self.assertEqual('person', gate['wait_kind'])
                    # The train: that HEAD was never gated for the merge, so it leaves the queue and nothing is pushed.
                    train = self.train()
                    pushes = self.pushes(train)
                    out = train.run()
                    self.assertEqual('DEQUEUED', out['results'][0]['outcome'], out)
                    self.assertIn('HEAD changed since it was enqueued', out['results'][0]['reason'])
                    self.assertEqual((head, [], []), (self.gh.head(42), pushes, self.merges()))

    def test_a_saved_review_that_does_not_cover_the_enqueued_head_is_not_merged_either(self):
        # Defense in depth: even when the entry names the keep-ours HEAD (a gate that predates the base-side
        # check passed it), the train's own check of the saved review refuses the merge.
        for manifest in (None, MANIFEST):
            with self.subTest(manifest=bool(manifest)):
                self.setUp()
                self.gh.manifest = manifest
                self.queue()
                self.advance_main('pkg/a.go', 'package a // main change\n')
                self.advance_main('docs/x.md')
                head = self.merge_main_keeping_ours('pkg/a.go')
                self.queue(gate_head=head)             # the entry is replaced; the PR graph is kept
                out = self.train().run()
                self.assertEqual('DEQUEUED', out['results'][0]['outcome'], out)
                self.assertIn('no longer covers HEAD', out['results'][0]['reason'])
                self.assertIn('base change not carried into HEAD: pkg/a.go', out['results'][0]['reason'])
                self.assertEqual([], self.merges())

    def test_a_push_after_the_enqueue_leaves_the_queue_with_nothing_pushed(self):
        self.queue()
        self.advance_main()
        external = self.push_to_pr()
        train = self.train()
        pushes = self.pushes(train)
        out = train.run()
        self.assertEqual('DEQUEUED', out['results'][0]['outcome'], out)
        self.assertIn('HEAD changed since it was enqueued; run `pr-review-merge` again', out['results'][0]['reason'])
        self.assertEqual((external, [], []), (self.gh.head(42), pushes, self.merges()))
        self.assertNotIn(42, self.gh.labels)
        self.assertIsNone(merge_train.load_entry(REPO, 42))
        self.assertEqual('Merge train: left the queue', self.gh.comments[-1][1].splitlines()[0][3:])

    def test_the_head_is_checked_again_when_the_final_gate_runs(self):
        # A push lands while CI runs on an aligned PR: wait_ci notices; one that lands after wait_ci
        # settled (before finish) is caught by finish's own check.
        self.queue()
        original = merge_train.Train.wait_ci

        def settle_then_push(train, *args):
            state = original(train, *args)
            self.push_to_pr()
            return state
        with mock.patch.object(merge_train.Train, 'wait_ci', settle_then_push):
            out = self.train().run()
        self.assertEqual('DEQUEUED', out['results'][0]['outcome'], out)
        self.assertIn('HEAD changed since it was enqueued', out['results'][0]['reason'])
        self.assertEqual([], self.merges())

    def test_commits_the_train_pushes_are_recorded_before_and_accepted_after(self):
        self.queue()
        self.advance_main()
        seen = []
        self.gh.on_checks = lambda number, poll: seen.append(merge_train.load_entry(REPO, 42)['train_commits'])
        out = self.train().run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        self.assertEqual([self.gh.head(42)], seen[0])
        self.assertNotEqual(self.reviewed, seen[0][0])

    def test_a_crash_between_the_record_and_the_push_leaves_a_harmless_entry(self):
        self.queue()
        self.advance_main()
        train = self.train()
        real = train.git

        def refuse_push(*args, **kw):
            if args[0] == 'push':
                raise merge_train.TrainError('git push failed (1): remote: permission denied')
            return real(*args, **kw)
        train.git = refuse_push
        out = train.run()
        # A push that failed and did not land is the host's or the remote's failure, never the PR's: the
        # run stops (INFRA), nothing is counted, and the commit stays recorded (it may have landed; a
        # commit that never does is harmless in the list).
        self.assertEqual(('INFRA', 'TrainError'), (out['status'], out['error_kind']), out)
        self.assertEqual(42, out['pr'])
        entry = merge_train.load_entry(REPO, 42)
        self.assertEqual(1, len(entry['train_commits']))
        self.assertEqual(0, entry['errors'])
        self.assertEqual(self.reviewed, self.gh.head(42))
        self.assertIn(42, self.gh.labels)

    def test_enqueue_records_both_heads_and_the_comment_names_the_reviewed_one(self):
        later = self.push_to_pr()
        self.queue(head=self.reviewed, gate_head=later)
        saved = merge_train.load_entry(REPO, 42)
        self.assertEqual((self.reviewed, later, []), (saved['reviewed_head'], saved['enqueued_head'], saved['train_commits']))
        body = self.gh.comments[-1][1]
        self.assertIn(f'Reviewed HEAD: `{self.reviewed}`', body)
        self.assertIn(f'HEAD when enqueued: `{later}`', body)
        self.setUp()
        self.queue()
        body = self.gh.comments[-1][1]
        self.assertIn(f'Reviewed HEAD: `{self.reviewed}`', body)
        self.assertNotIn('HEAD when enqueued', body)

    def test_enqueue_needs_evidence_that_names_a_reviewed_head_and_old_entries_are_not_trusted(self):
        gate = {'decision': 'MERGE', 'head_sha': self.reviewed, 'base_sha': self.fork, 'live_base_sha': self.fork}
        for bad in ({'head_sha': 'abc'}, {'head_sha': None}):
            with self.assertRaises(ValueError):
                merge_train.enqueue(REPO, 42, dict(self.evidence(), **bad), gate, client=self.gh)
        self.queue()
        path = merge_train.entry_path(REPO, 42)
        entry = json.loads(path.read_text())
        for field in ('enqueued_head', 'train_commits', 'entry_id'):
            broken = {k: v for k, v in entry.items() if k != field}
            path.write_text(json.dumps(broken))
            self.assertIsNone(merge_train.load_entry(REPO, 42), field)
        path.write_text(json.dumps(dict(entry, train_commits=['not-a-sha'])))
        self.assertIsNone(merge_train.load_entry(REPO, 42))
        for bad_id in ('', 'abc', 42, 'g' * 32):
            path.write_text(json.dumps(dict(entry, entry_id=bad_id)))
            self.assertIsNone(merge_train.load_entry(REPO, 42), bad_id)


class FetchTests(DeliveryTests):
    """Every processing attempt fetches the PR head and the base, aligned PRs included."""

    def clone_without_the_pr(self):
        """The consumer's clone as it was before the PR branch existed (main only)."""
        stale = self.t / 'stale.git'
        subprocess.run(['git', 'clone', '-q', '--bare', '--no-local', '--single-branch', '-b', 'main', str(self.origin), str(stale)],
                       check=True, capture_output=True)
        missing = subprocess.run(['git', '-C', str(stale), 'cat-file', '-e', self.reviewed + '^{commit}'], capture_output=True)
        self.assertNotEqual(0, missing.returncode, 'the stale clone must not hold the PR commit')
        return stale

    def test_an_aligned_pr_merges_with_a_clone_that_never_saw_its_branch_under_the_real_secret_scan(self):
        stale = self.clone_without_the_pr()
        self.queue()
        train = self.train()
        train.worktree = stale
        self.assertIsNot(review_gate.check_secrets, REAL_CHECK_SECRETS, 'the module stub is expected to be active')
        with mock.patch.object(review_gate, 'check_secrets', REAL_CHECK_SECRETS):
            out = train.run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        self.assertEqual(self.reviewed, git(stale, 'rev-parse', f'refs/merge-train/pr/42'))

    def test_a_behind_pr_still_merges_with_that_clone(self):
        stale = self.clone_without_the_pr()
        self.queue()
        self.advance_main()
        train = self.train()
        train.worktree = stale
        with mock.patch.object(review_gate, 'check_secrets', REAL_CHECK_SECRETS):
            out = train.run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)

    def test_a_pull_ref_that_lags_the_pr_head_waits_and_then_merges(self):
        self.queue()
        self.gh.pull_ref[42] = self.fork          # GitHub has not moved refs/pull/42/head yet
        out = self.train().run()
        self.assertEqual('WAITING', out['results'][0]['outcome'], out)
        self.assertIn('has not updated refs/pull/42/head', out['results'][0]['reason'])
        self.assertEqual([], self.merges())
        self.assertIn(42, self.gh.labels)
        del self.gh.pull_ref[42]
        out = self.train().run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)


class LabelTests(DeliveryTests):
    """Removing the merge-queue label withdraws a PR at every step: nothing is written to it."""

    def assertWithdrawn(self, out, number=42):
        result = next(r for r in out['results'] if r['pr'] == number)
        self.assertEqual('DEQUEUED', result['outcome'], out)
        self.assertIn('label was removed', result['reason'])
        self.assertIsNone(merge_train.load_entry(REPO, number))
        self.assertEqual([], [m for m in self.merges() if m[1] == number])
        self.assertEqual([], [w for w in self.gh.writes if w[1] == number and w[0] in ('draft', 'label-')])
        self.assertEqual(1, len([c for c in self.gh.comments if c[0] == number]), 'only the enqueue comment')

    def test_label_removed_while_ci_runs_cancels_the_merge(self):
        self.queue()
        self.gh.checks[42] = [[PENDING], [PENDING], [PASS]]
        self.gh.on_checks = lambda number, poll: self.gh.labels.pop(42, None) if poll == 1 else None
        out = self.train().run()
        self.assertWithdrawn(out)
        self.assertEqual(2, self.gh.polls[42], 'CI polling stops at the poll after the label went')

    def test_label_removed_from_a_later_pr_while_an_earlier_one_is_processed(self):
        self.queue()
        self.second_pr(43)
        self.gh.labels[43] = '2026-11-06T01:00:00Z'
        self.gh.labels[42] = '2026-11-06T00:00:00Z'
        self.gh.checks[42] = [[PENDING], [PASS]]
        self.gh.on_checks = lambda number, poll: self.gh.labels.pop(43, None) if number == 42 else None
        out = self.train().run()
        self.assertEqual([(42, 'MERGED'), (43, 'DEQUEUED')], [(r['pr'], r['outcome']) for r in out['results']])
        self.assertWithdrawn(out, 43)
        self.assertEqual('OPEN', self.gh.prs[43]['state'])

    def test_label_removed_between_the_final_check_and_the_merge(self):
        self.queue()
        out = self.train(mutation_lock=self.lock_hook(lambda: self.gh.labels.pop(42))).run()
        self.assertWithdrawn(out)

    def test_label_removed_between_the_check_and_the_push(self):
        self.queue()
        self.advance_main()
        train = self.train(mutation_lock=self.lock_hook(lambda: self.gh.labels.pop(42)))
        pushes = self.pushes(train)
        out = train.run()
        self.assertWithdrawn(out)
        self.assertEqual(([], self.reviewed), (pushes, self.gh.head(42)))

    def test_a_view_without_labels_is_a_failure_not_a_withdrawal(self):
        self.queue()
        real = self.gh.pr_view
        self.gh.pr_view = lambda repo, number: {k: v for k, v in real(repo, number).items() if k != 'labels'}
        out = self.train().run()
        # Not a withdrawal (that would drop the entry), and not the PR's fault either: the run stops.
        self.assertEqual(('INFRA', 'GitHubError', []), (out['status'], out['error_kind'], out['results']), out)
        self.assertIn("did not report the PR's labels", out['error'])
        saved = merge_train.load_entry(REPO, 42)
        self.assertEqual(0, saved['errors'])
        self.assertIn(42, self.gh.labels)
        self.assertEqual([('label+', 42), ('comment', 42)], self.gh.writes)


class LockedRecheckTests(DeliveryTests):
    """What changes between the checks made before the lock and the write under it is checked again."""

    def test_the_merge_is_not_made_when_the_pr_changed_before_the_lock(self):
        changes = {
            'the PR was made a Draft': lambda: self.gh.prs[42].update(isDraft=True),
            'the base moved': lambda: self.advance_main(),
            'the PR branch moved': lambda: self.push_to_pr(),
        }
        for name, change in changes.items():
            with self.subTest(change=name):
                self.setUp()
                self.queue()
                out = self.train(mutation_lock=self.lock_hook(change)).run()
                self.assertEqual('WAITING', out['results'][0]['outcome'], out)
                self.assertIn('changed immediately before the merge', out['results'][0]['reason'])
                self.assertEqual([], self.merges())
                self.assertIn(42, self.gh.labels, 'it stays enqueued')

    def test_the_push_is_not_made_when_the_pr_changed_before_the_lock(self):
        self.queue()
        self.advance_main()
        train = self.train(mutation_lock=self.lock_hook(lambda: self.advance_main('docs/y.md')))
        pushes = self.pushes(train)
        out = train.run()
        # The base moved after the merge was built: that attempt pushed nothing; the next one integrated both.
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        self.assertEqual(1, len(pushes))
        head = self.gh.head(42)
        self.assertEqual('main moved', git(self.origin, 'show', f'{head}:docs/x.md'))
        self.assertEqual('main moved', git(self.origin, 'show', f'{head}:docs/y.md'))
        self.assertEqual(self.reviewed, git(self.origin, 'rev-parse', head + '^1'))

    def test_the_push_is_not_made_when_the_pr_branch_or_draft_state_changed_before_the_lock(self):
        for name, change, reason in (
                ('draft', lambda: self.gh.prs[42].update(isDraft=True), None),
                ('branch', lambda: self.push_to_pr(), 'HEAD changed since it was enqueued')):
            with self.subTest(change=name):
                self.setUp()
                self.queue()
                self.advance_main()
                train = self.train(mutation_lock=self.lock_hook(change))
                pushes = self.pushes(train)
                out = train.run()
                self.assertEqual('DEQUEUED', out['results'][0]['outcome'], out)
                self.assertEqual([], pushes)
                self.assertEqual([], self.merges())
                if reason:
                    self.assertIn(reason, out['results'][0]['reason'])

    def test_the_push_is_never_forced_when_the_pr_branch_moves_after_the_recheck(self):
        self.queue()
        self.advance_main()
        train = self.train()
        real = train.git
        pushes, moved = [], []

        def push_after_someone_else(*args, **kw):
            if args[0] == 'push':
                pushes.append(args)
                moved.append(self.push_to_pr('pkg/concurrent.go', 'package concurrent\n'))
            return real(*args, **kw)
        train.git = push_after_someone_else
        out = train.run()
        self.assertEqual(1, len(pushes))
        self.assertNotIn('--force', pushes[0])
        self.assertNotIn('-f', pushes[0])
        self.assertFalse(any(arg.startswith('+') for arg in pushes[0]), pushes[0])
        self.assertEqual(moved[0], self.gh.head(42), 'the concurrent commit stays on the PR branch')
        self.assertEqual([], self.merges())
        self.assertEqual('DEQUEUED', out['results'][0]['outcome'], out)
        self.assertIn('HEAD changed since it was enqueued', out['results'][0]['reason'])


class OutageTests(DeliveryTests):
    """A GitHub failure says nothing about the review or the target record: the PR stays enqueued."""

    def assertStaysEnqueued(self, out, *, why):
        self.assertEqual(['WAITING'], [r['outcome'] for r in out['results']], out)
        self.assertIn(why, out['results'][0]['reason'])
        self.assertIn(42, self.gh.labels)
        self.assertIsNotNone(merge_train.load_entry(REPO, 42), 'the saved evidence is kept')
        self.assertEqual([('label+', 42), ('comment', 42)], self.gh.writes[:2])
        self.assertEqual([], [w for w in self.gh.writes[2:] if w[0] != 'push'])
        self.assertEqual(1, len(self.gh.comments), 'no comment beyond the enqueue one')
        self.assertFalse(self.gh.prs[42]['isDraft'])

    def test_an_outage_while_checking_that_the_review_covers_head(self):
        for call in ('file_at', 'tree_entries', 'compare'):
            with self.subTest(call=call):
                self.setUp()
                self.gh.manifest = MANIFEST
                self.queue(target_validation=NOT_NEEDED)
                self.advance_main()                    # the train integrates it: the review is reused by delta
                self.gh.on_checks = lambda number, poll: self.gh.failing.update(
                    {call: GitHubError(f'gh api {call} failed (1): HTTP 502')})
                self.assertStaysEnqueued(self.train().run(), why='HTTP 502')

    def test_an_outage_while_reading_the_target_record_requirements(self):
        for call, nth in (('file_at', 1), ('compare', 1)):
            with self.subTest(call=call):
                self.setUp()
                self.gh.manifest = MANIFEST
                self.queue(target_validation=NOT_NEEDED)     # same HEAD: nothing is read for the review
                self.gh.on_checks = lambda number, poll: self.gh.failing.update(
                    {call: GitHubError(f'gh api {call} failed (1): HTTP 502')})
                self.assertStaysEnqueued(self.train().run(), why='HTTP 502')

    def test_a_real_gap_in_the_target_record_still_drafts_and_a_healthy_one_merges(self):
        # The PR touches playbooks/, which the manifest requires an actual-run record for: not-needed is wrong.
        self.write('playbooks/x.yml', '- hosts: all\n')
        head = self.commit('touch a playbook', push='feature')
        self.reviewed = head
        self.gh.manifest = MANIFEST
        self.queue(target_validation=NOT_NEEDED)
        out = self.train().run()
        self.assertEqual('DRAFTED', out['results'][0]['outcome'], out)
        self.assertIn('not-needed, but the PR changes playbooks/x.yml', self.gh.comments[-1][1])
        self.setUp()
        self.gh.manifest = MANIFEST
        self.queue(target_validation=NOT_NEEDED)
        out = self.train().run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)

    def test_an_outage_in_the_final_gate_waits(self):
        self.queue()
        self.gh.on_checks = lambda number, poll: self.gh.failing.update(
            {'unresolved_threads': GitHubError('graphql failed (1): HTTP 502')})
        self.assertStaysEnqueued(self.train().run(), why='Cannot verify review threads')

    def test_a_secret_scan_that_could_not_run_waits(self):
        self.queue()
        unavailable = ([], ['Secret scan unavailable: the head revision does not resolve to a commit in this clone'],
                       {'status': 'ERROR'})
        with mock.patch.object(review_gate, 'check_secrets', return_value=unavailable):
            out = self.train().run()
        self.assertStaysEnqueued(out, why='Secret scan unavailable')

    def test_check_target_validation_keeps_failures_to_read_apart_from_gaps(self):
        evidence = self.evidence()
        for target_validation, call, where in (
                (NOT_NEEDED, 'file_at', 'manifest'), (NOT_NEEDED, 'compare', 'changed files')):
            with self.subTest(call=call):
                self.setUp()
                self.gh.manifest = MANIFEST
                self.gh.failing[call] = GitHubError('HTTP 502')
                infra = []
                gaps, _ = review_gate.check_target_validation(
                    self.gh, REPO, self.reviewed, self.fork, dict(evidence, target_validation=target_validation),
                    infra=infra)
                self.assertEqual(([], 1), (gaps, len(infra)), (gaps, infra))
                self.assertIn('HTTP 502', infra[0])
                # Without the out-parameter every message is a gap, as before.
                gaps, _ = review_gate.check_target_validation(
                    self.gh, REPO, self.reviewed, self.fork, dict(evidence, target_validation=target_validation))
                self.assertEqual(1, len(gaps))
        # A manifest that does not parse is the base branch's state, not a defect of the PR's record.
        self.gh.failing.clear()
        self.gh.manifest = '{not json'
        infra = []
        self.assertEqual(([], 1), (review_gate.check_target_validation(
            self.gh, REPO, self.reviewed, self.fork, evidence, infra=infra)[0], len(infra)))
        # A real gap stays a gap.
        self.gh.manifest = MANIFEST
        infra = []
        gaps, _ = review_gate.check_target_validation(self.gh, REPO, self.reviewed, self.fork, evidence, infra=infra)
        self.assertEqual(([], 1), ([], len(gaps)))
        self.assertIn('target_validation is missing or not an object', gaps[0])

    def test_an_unreadable_record_beside_a_real_gap_still_waits(self):
        # The comparison failed AND another gap was found: the gap may be an artefact of the failure, so
        # the train does not Draft the PR for it.
        self.queue()
        with mock.patch.object(review_gate, 'check_target_validation') as check:
            def both(*args, infra=None, **kwargs):
                infra.append('cannot verify that the run at cccccccccccc covers HEAD: HTTP 502')
                return ['artifact docs/evidence/x.md is not committed at HEAD'], {}
            check.side_effect = both
            out = self.train().run()
        self.assertEqual('WAITING', out['results'][0]['outcome'], out)
        self.assertIn('HTTP 502', out['results'][0]['reason'])
        self.assertEqual([], [w for w in self.gh.writes[2:]])

    def test_review_covers_raises_on_an_outage_and_returns_a_verdict_otherwise(self):
        self.gh.manifest = MANIFEST
        live = self.advance_main()
        integrated = self.merge_main()
        for call in ('file_at', 'tree_entries', 'compare'):
            with self.subTest(call=call):
                self.gh.failing = {call: GitHubError('HTTP 502')}
                with self.assertRaises(GitHubError):
                    review_gate.review_covers(self.gh, REPO, self.reviewed, integrated, live, 'main')
        self.gh.failing = {}
        reuse, why = review_gate.review_covers(self.gh, REPO, self.reviewed, integrated, live, 'main')
        self.assertEqual('pure-base-import', reuse['method'], why)
        # A PR-side commit after the integration is a verdict about the review, not an error.
        later = self.push_to_pr()
        reuse, why = review_gate.review_covers(self.gh, REPO, self.reviewed, later, live, 'main')
        self.assertIsNone(reuse)
        self.assertIn('neither evidence-only nor a pure base import: pkg/b.go', why)
        # A base manifest that does not parse is not a verdict about the review either.
        self.gh.manifest = '{not json'
        with self.assertRaises(GitHubError):
            review_gate.review_covers(self.gh, REPO, self.reviewed, later, live, 'main')


class SymlinkImportTests(DeliveryTests):
    """kjelly/pilot#373: a skill and its `.claude/skills/<name>` symlink come in with main. The base manifest declares
    `.claude/skills/**`, and the train keeps the PR's target record when the link points into declared paths; a link
    that points at a playbook still sends it to Draft; GitHub failing to serve the link's blob makes it wait."""

    assertStaysEnqueued = OutageTests.assertStaysEnqueued

    def test_a_skill_and_its_symlink_brought_in_by_main_keep_the_target_record(self):
        evidence = self.pr_with_a_target_record()
        self.queue(**evidence)
        self.advance_main_with_a_skill()
        out = self.train().run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        self.assertEqual([], [w for w in self.gh.writes if w[0] == 'draft'])
        self.assertIn('blob', self.gh.calls, 'the link was read, not assumed')
        merged = git(self.origin, 'rev-parse', 'refs/heads/feature')
        self.assertEqual('120000', git(self.origin, 'ls-tree', merged, '.claude/skills/x').split()[0])

    def test_a_link_that_points_at_a_playbook_still_sends_the_pr_to_draft(self):
        evidence = self.pr_with_a_target_record()
        self.queue(**evidence)
        self.advance_main_with_a_skill('evil', target='../../playbooks/x.yml')
        out = self.train().run()
        self.assertEqual(['DRAFTED'], [r['outcome'] for r in out['results']], out)
        self.assertIn('target record no longer covers HEAD', self.gh.comments[-1][1])
        self.assertIn('symlink target resolves outside non_execution_paths: .claude/skills/evil -> playbooks/x.yml',
                      self.gh.comments[-1][1])
        self.assertEqual([], [w for w in self.gh.writes if w[0] == 'merge'])

    def test_until_the_glob_is_declared_the_same_import_still_drafts(self):
        """The manifest is the base's: a change that declares `.claude/skills/**` takes effect once it is merged."""
        manifest = json.loads(self.SKILL_MANIFEST)
        manifest['non_execution_paths'] = ['.agents/**']
        self.queue(**self.pr_with_a_target_record(json.dumps(manifest)))
        self.advance_main_with_a_skill()
        out = self.train().run()
        self.assertEqual(['DRAFTED'], [r['outcome'] for r in out['results']], out)
        self.assertIn('base import is not a declared non-execution path: .claude/skills/x', self.gh.comments[-1][1])

    def test_a_blob_github_cannot_serve_waits_and_the_next_run_merges(self):
        """The tree names the link's blob, so an outage or a blob GitHub lacks says nothing about the PR."""
        for name, failure in (('an outage', GitHubError('gh api blob failed (1): HTTP 502')), ('a missing blob', None)):
            with self.subTest(name):
                self.setUp()
                self.queue(**self.pr_with_a_target_record())
                self.advance_main_with_a_skill()
                if failure is None:
                    self.gh.blob = lambda repo, oid: None
                else:
                    self.gh.failing['blob'] = failure
                out = self.train().run()
                self.assertStaysEnqueued(out, why='cannot check the target record right now')
                self.assertEqual(0, merge_train.load_entry(REPO, 42)['errors'])
                self.gh.failing.clear()
                self.gh.__dict__.pop('blob', None)
                out = self.train().run()
                self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)


class HeadOfLineTests(DeliveryTests):
    """A PR that needs a person leaves the queue with the reasons; only transient states stop the run."""

    PERSON = {
        'changes requested': (lambda t: t.gh.prs[42].update(review='CHANGES_REQUESTED'), {}, 'CHANGES_REQUESTED'),
        'approval required': (lambda t: t.gh.prs[42].update(review='REVIEW_REQUIRED'), {}, 'Human approval required'),
        'approval rule': (lambda t: (setattr(t.gh, 'rules', [{'type': 'pull_request',
                                                              'parameters': {'required_approving_review_count': 1}}]),
                                     t.gh.prs[43].update(review='APPROVED')), {}, 'require reviewer approval'),
        'failing check the reviewer confirmed unrelated': (
            lambda t: t.gh.checks.update({42: [[FAIL]]}),
            {'unrelated_failing_checks': [{'name': 'go test', 'reviewer_confirmed': True,
                                           'reason': 'The same timeout fails on main at the base SHA, run 123456789'}]},
            'unrelated to this PR'),
        'disputed finding': (
            lambda t: None,
            {'verdict': 'BLOCK', 'findings': [{'severity': 'P2', 'path': 'pkg/a.go', 'line': 1, 'blocking': True,
                                               'reason': 'Rescue skips rollback', 'recommendation': 'Tag it always',
                                               'disputed_reply_url': 'https://github.com/acme/demo/pull/42#issuecomment-1'}]},
            'without new evidence'),
        'merge state that is not clean for another reason': (
            lambda t: t.gh.prs[42].update(merge_state='BLOCKED'), {}, "Merge state is not CLEAN: 'BLOCKED'"),
        'an unrecognised review decision': (
            lambda t: t.gh.prs[42].update(review='SOMETHING_NEW'), {}, 'Unrecognized GitHub reviewDecision'),
    }

    def test_a_pr_that_needs_a_person_leaves_the_queue_and_the_run_goes_on(self):
        for name, (arrange, changes, reason) in self.PERSON.items():
            with self.subTest(case=name):
                self.setUp()
                self.queue(**changes)
                self.second_pr(43)
                self.gh.labels.update({42: '2026-11-06T00:00:00Z', 43: '2026-11-06T01:00:00Z'})
                arrange(self)
                out = self.train().run()
                self.assertEqual([(42, 'DEQUEUED'), (43, 'MERGED')], [(r['pr'], r['outcome']) for r in out['results']], out)
                self.assertIn(reason, out['results'][0]['reason'])
                self.assertIn(reason, [c for c in self.gh.comments if c[0] == 42][-1][1])
                self.assertIn('pr-review-merge', [c for c in self.gh.comments if c[0] == 42][-1][1])
                self.assertNotIn(42, self.gh.labels)
                self.assertIsNone(merge_train.load_entry(REPO, 42))
                self.assertFalse(self.gh.prs[42]['isDraft'], 'the PR stays Ready')
                self.assertEqual('MERGED', self.gh.prs[43]['state'])

    def test_a_comparison_github_cut_needs_a_person(self):
        self.queue()
        live = self.advance_main()
        self.second_pr(43, start=live)           # already contains main: no comparison needed
        self.gh.labels.update({42: '2026-11-06T00:00:00Z', 43: '2026-11-06T01:00:00Z'})
        self.gh.failing['compare'] = CompareLimitError('GitHub lists at most 300 changed files')
        out = self.train().run()
        self.assertEqual([(42, 'DEQUEUED'), (43, 'MERGED')], [(r['pr'], r['outcome']) for r in out['results']], out)
        self.assertIn('300 changed files', out['results'][0]['reason'])
        self.assertIn('integrate the base', [c for c in self.gh.comments if c[0] == 42][-1][1])
        self.assertFalse(self.gh.prs[42]['isDraft'])
        self.assertEqual([], [m for m in self.merges() if m[1] == 42])

    def assertTransient(self, out):
        self.assertEqual([(42, 'WAITING')], [(r['pr'], r['outcome']) for r in out['results']], out)
        self.assertIn(42, self.gh.labels)
        self.assertIn(43, self.gh.labels, 'the PR behind it was not touched')
        self.assertIsNotNone(merge_train.load_entry(REPO, 42))
        self.assertEqual([], [c for c in self.gh.comments if c[0] == 42][1:])
        self.assertEqual([], self.merges())

    def arrange_two(self):
        self.queue()
        self.second_pr(43)
        self.gh.labels.update({42: '2026-11-06T00:00:00Z', 43: '2026-11-06T01:00:00Z'})

    def test_transient_states_keep_the_pr_enqueued_and_stop_the_run(self):
        def pending():
            self.gh.checks[42] = [[PENDING]]
            return {'ci_timeout': 5}

        def merge_state_unknown():
            self.gh.prs[42]['merge_state'] = 'UNKNOWN'
            return {}

        def mergeability_not_computed():
            self.advance_main()
            self.gh.prs[42]['mergeable'] = 'UNKNOWN'
            return {'max_align': 2}

        def api_error():
            self.gh.on_checks = lambda number, poll: self.gh.failing.update(
                {'unresolved_threads': GitHubError('HTTP 502')}) if number == 42 else None
            return {}

        def base_keeps_moving():
            self.gh.on_checks = lambda number, poll: self.advance_main(f'docs/n{poll}.md') if number == 42 else None
            self.gh.checks[42] = [[PENDING]]
            return {'max_align': 2}

        for name, arrange in (('CI pending', pending), ('merge state not computed', merge_state_unknown),
                              ('mergeability not computed', mergeability_not_computed),
                              ('API error', api_error), ('base keeps moving', base_keeps_moving)):
            with self.subTest(case=name):
                self.setUp()
                self.arrange_two()
                kw = arrange()
                self.assertTransient(self.train(**kw).run())

    def test_a_secret_scan_that_could_not_run_stops_the_run_without_dequeueing(self):
        self.arrange_two()
        unavailable = ([], ['Secret scan unavailable: pass --worktree'], {'status': 'NOT_RUN'})
        with mock.patch.object(review_gate, 'check_secrets', return_value=unavailable):
            self.assertTransient(self.train().run())

    def test_errors_are_counted_and_the_third_in_a_row_leaves_the_queue(self):
        self.arrange_two()
        self.gh.merge_unconfirmed.add(42)       # GitHub accepts the merge, and the PR never shows it
        for attempt in (1, 2):
            out = self.train().run()
            self.assertEqual([(42, 'ERROR')], [(r['pr'], r['outcome']) for r in out['results']], out)
            self.assertEqual(attempt, merge_train.load_entry(REPO, 42)['errors'])
        out = self.train().run()
        self.assertEqual([(42, 'DEQUEUED'), (43, 'MERGED')], [(r['pr'], r['outcome']) for r in out['results']], out)
        self.assertIn('3 runs in a row', out['results'][0]['reason'])
        self.assertIn('not confirmed MERGED', [c for c in self.gh.comments if c[0] == 42][-1][1])
        self.assertNotIn(42, self.gh.labels)
        self.assertFalse(self.gh.prs[42]['isDraft'])

    def test_a_run_that_is_not_an_error_resets_the_count(self):
        self.arrange_two()
        self.gh.merge_unconfirmed.add(42)
        self.assertEqual('ERROR', self.train().run()['results'][0]['outcome'])
        self.assertEqual('ERROR', self.train().run()['results'][0]['outcome'])
        self.assertEqual(2, merge_train.load_entry(REPO, 42)['errors'])
        self.gh.checks[42] = [[PENDING]]
        self.assertEqual('WAITING', self.train(ci_timeout=5).run()['results'][0]['outcome'])
        self.assertEqual(0, merge_train.load_entry(REPO, 42)['errors'])
        self.gh.checks[42] = [[PASS]]
        self.assertEqual('ERROR', self.train().run()['results'][0]['outcome'])
        self.assertEqual('ERROR', self.train().run()['results'][0]['outcome'])
        self.assertIsNotNone(merge_train.load_entry(REPO, 42), 'two in a row after the reset: still enqueued')
        self.assertIn(42, self.gh.labels)

    def test_a_failing_dequeue_does_not_hide_the_error(self):
        self.queue()
        self.gh.merge_unconfirmed.add(42)
        entry = merge_train.load_entry(REPO, 42)
        merge_train.save_entry(REPO, 42, dict(entry, errors=2))
        self.gh.post_comment = lambda repo, number, body: (_ for _ in ()).throw(GitHubError('comment denied'))
        out = self.train().run()
        self.assertEqual('ERROR', out['results'][0]['outcome'], out)
        self.assertEqual(3, merge_train.load_entry(REPO, 42)['errors'])
        self.assertIn(42, self.gh.labels)


WITH_CHECKS = {'passed': 1, 'failed': 0, 'pending': 0, 'skipped': 0}
NO_CHECKS_AT_ALL = {'passed': 0, 'failed': 0, 'pending': 0, 'skipped': 0}
NO_CI_RATIONALE = 'This repository has no configured CI jobs; the unit test receipt is in the review evidence.'


class ZeroChecksTests(TrainHarness):
    """GitHub reports no check for HEAD (kjelly/pilot#389): real gh answers that with rc 1 and a stderr
    line, which the adapter reads as an empty CI. For a PR enqueued with checks that is CI that has not
    started on HEAD (the train just pushed it, or Actions is late), never a missing CI: the gate would
    dequeue it for that. Only a PR enqueued with no checks at all, with the rationale, goes on to the gate."""

    def queue_with(self, checks, **evidence_changes):
        gate = {'decision': 'MERGE', 'head_sha': self.reviewed, 'base_sha': self.fork,
                'live_base_sha': self.gh.branch_head(REPO, 'main')}
        if checks is not None:
            gate['checks'] = checks
        return merge_train.enqueue(REPO, 42, dict(self.evidence(), **evidence_changes), gate, client=self.gh)

    def assertStillQueued(self, number=42):
        """Enqueued with its saved review, and the train wrote nothing about it but the enqueue's own comment."""
        self.assertIn(number, self.gh.labels)
        self.assertIsNotNone(merge_train.load_entry(REPO, number))
        self.assertEqual([], [w for w in self.gh.writes if w[0] in ('merge', 'draft', 'label-')], self.gh.writes)
        self.assertEqual(1, len([c for c in self.gh.comments if c[0] == number]), self.gh.comments)

    def run_waiting(self, **kw):
        out = self.train(registration_grace=300, **kw).run()
        self.assertEqual('DONE', out['status'], out)
        self.assertEqual([(42, 'WAITING')], [(r['pr'], r['outcome']) for r in out['results']], out)
        return out['results'][0]

    def test_enqueue_records_how_many_checks_the_gate_saw(self):
        for checks, expected in ((WITH_CHECKS, 1), (NO_CHECKS_AT_ALL, 0),
                                 ({'passed': 2, 'failed': 0, 'pending': 0, 'skipped': 1}, 3),
                                 (None, None), ({'passed': 'many'}, None), ({}, None), ([], None)):
            with self.subTest(checks=checks):
                self.setUp()
                self.queue_with(checks)
                self.assertEqual(expected, merge_train.load_entry(REPO, 42)['checks_at_enqueue'])

    def test_zero_checks_after_the_grace_keep_a_pr_enqueued_with_checks_queued(self):
        # Behind main: the train pushes the merge of the live base, and GitHub shows no check for the new HEAD.
        self.queue_with(WITH_CHECKS)
        self.advance_main()
        self.second_pr()
        self.gh.checks[42] = [[]]
        reason = self.run_waiting()
        self.assertIn('no checks', reason['reason'])
        self.assertIn('CI has not started', reason['reason'])
        self.assertStillQueued()
        self.assertIsNotNone(merge_train.load_entry(REPO, 43), 'the PR behind it was not touched')
        self.assertIn(43, self.gh.labels)

    def test_an_aligned_pr_is_kept_too(self):
        self.queue_with(WITH_CHECKS)
        self.gh.checks[42] = [[]]
        self.run_waiting()
        self.assertStillQueued()

    def test_an_entry_saved_before_the_count_existed_counts_as_expecting_ci(self):
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        entry = merge_train.load_entry(REPO, 42)
        del entry['checks_at_enqueue']
        merge_train.save_entry(REPO, 42, entry)
        self.gh.checks[42] = [[]]
        self.run_waiting()
        self.assertStillQueued()
        # An enqueue that recorded nothing (the gate result had no counts) is the same.
        self.setUp()
        self.queue_with(None, no_ci_rationale=NO_CI_RATIONALE)
        self.gh.checks[42] = [[]]
        self.run_waiting()
        self.assertStillQueued()

    def test_zero_checks_inside_the_grace_are_pending_and_a_late_check_is_the_ci(self):
        self.queue_with(WITH_CHECKS)
        self.gh.checks[42] = [[], [], [PENDING], [PASS]]
        out = self.train(registration_grace=300).run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        self.assertGreaterEqual(self.gh.polls[42], 4, 'the late check was waited for')
        self.assertIn(('merge', 42, self.reviewed), self.gh.writes)

    def test_a_pr_enqueued_with_no_checks_and_the_rationale_goes_on_to_the_gate(self):
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        self.gh.checks[42] = [[]]
        out = self.train(registration_grace=300).run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        self.assertIn(('merge', 42, self.reviewed), self.gh.writes)
        self.assertGreaterEqual(self.gh.polls[42], 2, 'the grace was waited out first')

    def test_enqueue_records_the_live_base_the_no_ci_decision_was_made_on(self):
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        entry = merge_train.load_entry(REPO, 42)
        self.assertEqual(self.gh.branch_head(REPO, 'main'), entry['base_at_enqueue'])
        # A gate result without a live base records None, which the train reads as "the base moved".
        self.setUp()
        gate = {'decision': 'MERGE', 'head_sha': self.reviewed, 'base_sha': self.fork,
                'checks': NO_CHECKS_AT_ALL}
        merge_train.enqueue(REPO, 42, dict(self.evidence(), no_ci_rationale=NO_CI_RATIONALE), gate, client=self.gh)
        self.assertIsNone(merge_train.load_entry(REPO, 42)['base_at_enqueue'])

    def assertWaitsForChecksOnTheNewHead(self, reason):
        self.assertIn('no-CI decision', reason['reason'])
        self.assertIn('waits for checks on this HEAD', reason['reason'])
        self.assertStillQueued()

    def test_a_zero_check_pr_waits_when_main_adds_a_workflow_and_the_train_integrates_it(self):
        # kjelly/pilot#389 round 3: queued with no checks and the rationale, then main gains a workflow
        # that applies to the PR. The integrated HEAD has no checks past the grace: it must not merge.
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        self.advance_main('.github/workflows/ci.yml', 'name: CI\non: [pull_request]\njobs: {}\n')
        self.gh.checks[42] = [[]]
        entry_before = merge_train.load_entry(REPO, 42)
        reason = self.run_waiting()
        self.assertWaitsForChecksOnTheNewHead(reason)
        head = self.gh.head(42)
        self.assertNotEqual(self.reviewed, head, 'the train integrated the base first')
        self.assertIn('.github/workflows/ci.yml', git(self.origin, 'ls-tree', '-r', '--name-only', head))
        entry = merge_train.load_entry(REPO, 42)
        self.assertEqual(0, entry['errors'], 'nothing is counted')
        self.assertEqual(entry_before['entry_id'], entry['entry_id'])
        self.assertEqual([head], entry['train_commits'][-1:])
        self.assertFalse(any(w[0] in ('merge', 'draft', 'label-') for w in self.gh.writes), self.gh.writes)

    def test_a_zero_check_pr_waits_when_the_base_moved_without_a_workflow_too(self):
        # The train cannot tell what a moved base changed about CI: the rule is the HEAD and base decided on.
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        self.advance_main()
        self.gh.checks[42] = [[]]
        self.assertWaitsForChecksOnTheNewHead(self.run_waiting())

    def test_each_half_of_the_zero_check_condition_is_enough_to_wait(self):
        # Isolated: the base alone (HEAD is the enqueued HEAD, the live tip differs from the recorded one),
        # then the HEAD alone (same live tip, HEAD is a commit the train pushed, not the enqueued one).
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        entry = merge_train.load_entry(REPO, 42)
        entry['base_at_enqueue'] = self.reviewed
        merge_train.save_entry(REPO, 42, entry)
        self.gh.checks[42] = [[]]
        self.assertWaitsForChecksOnTheNewHead(self.run_waiting())
        self.setUp()
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        entry = merge_train.load_entry(REPO, 42)
        entry['enqueued_head'], entry['train_commits'] = self.fork, [self.reviewed]
        merge_train.save_entry(REPO, 42, entry)
        self.gh.checks[42] = [[]]
        self.assertWaitsForChecksOnTheNewHead(self.run_waiting())

    def test_a_zero_check_entry_without_the_recorded_base_counts_as_moved(self):
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        entry = merge_train.load_entry(REPO, 42)
        del entry['base_at_enqueue']
        merge_train.save_entry(REPO, 42, entry)
        self.gh.checks[42] = [[]]
        self.assertWaitsForChecksOnTheNewHead(self.run_waiting())

    def test_a_zero_check_pr_still_on_its_head_and_base_goes_on_to_the_gate(self):
        # The workflow-free positive case: nothing moved since the no-CI decision, the gate reads the tree
        # (no workflow) and merges.
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        self.gh.checks[42] = [[]]
        out = self.train(registration_grace=300).run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        self.assertIn('tree_entries', self.gh.calls, 'the gate read the HEAD tree')

    def test_a_workflow_in_the_tree_stops_the_merge_even_when_nothing_moved(self):
        # The tree already has a workflow (the gate saw checks==0 for another reason): the gate refuses the
        # rationale, the PR leaves the queue with the reason and is never merged.
        self.advance_main('.github/workflows/ci.yml', 'name: CI\non: [pull_request]\njobs: {}\n')
        git(self.dev, 'fetch', '-q', 'origin')
        git(self.dev, 'merge', '-q', '--no-edit', 'origin/main')
        self.reviewed = git(self.dev, 'rev-parse', 'HEAD')
        git(self.dev, 'push', '-q', 'origin', 'HEAD:refs/heads/feature')
        self.gh.prs[42]['base'] = self.gh.branch_head(REPO, 'main')
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        self.gh.checks[42] = [[]]
        out = self.train(registration_grace=300).run()
        self.assertEqual(['DONE'], [out['status']], out)
        self.assertFalse(any(w[0] == 'merge' for w in self.gh.writes), self.gh.writes)
        self.assertIn('GitHub Actions workflows', ' '.join(out['results'][0].get('reasons', [])), out)

    def test_the_bounced_counterexample_with_the_real_adapter_never_merges(self):
        # The round-3 counterexample (kjelly/pilot#389), replayed: the gate decides MERGE with zero checks
        # read through gh_runtime.pr_checks over the recorded capture, the PR is enqueued from that gate
        # result, main adds a workflow, and the train runs over the same capture.
        import gh_runtime
        from test_gh_reads import API
        zero = API['pr_checks']['zero_checks']
        run = lambda *a, **kw: subprocess.CompletedProcess(['gh'], zero['rc'], zero['stdout'], zero['stderr'])
        self.gh.pr_checks = lambda repo, number: gh_runtime.pr_checks(repo, number)
        evidence = dict(self.evidence(), no_ci_rationale=NO_CI_RATIONALE)
        with mock.patch.object(gh_runtime, 'run_gh', side_effect=run):
            gate = review_gate.evaluate(REPO, 42, evidence, client=self.gh)
        self.assertEqual('MERGE', gate['decision'], gate)
        self.assertEqual(0, sum(gate['checks'].values()), gate)
        merge_train.enqueue(REPO, 42, evidence, gate, client=self.gh)
        self.advance_main('.github/workflows/ci.yml',
                          'name: CI\non: [push, pull_request]\njobs:\n  tests:\n    runs-on: ubuntu-latest\n'
                          '    steps:\n      - run: exit 1\n')
        with mock.patch.object(gh_runtime, 'run_gh', side_effect=run):
            out = self.train(registration_grace=300).run()
        self.assertEqual([(42, 'WAITING')], [(r['pr'], r['outcome']) for r in out['results']], out)
        self.assertFalse(any(w[0] == 'merge' for w in self.gh.writes), self.gh.writes)
        self.assertStillQueued()

    def test_a_pr_enqueued_with_no_checks_and_no_rationale_is_the_gates_decision(self):
        self.queue_with(NO_CHECKS_AT_ALL)
        self.gh.checks[42] = [[]]
        out = self.train(registration_grace=300).run()
        self.assertEqual(1, len(out['results']), out)
        self.assertNotEqual('MERGED', out['results'][0]['outcome'])
        self.assertFalse(any(w[0] == 'merge' for w in self.gh.writes))

    def test_the_real_gh_answer_for_no_checks_goes_through_the_adapter_and_the_train(self):
        # No fake in between: the train's client reads checks with gh_runtime.pr_checks over the recorded
        # capture. A failure capture instead of the zero capture is an infrastructure failure (#310).
        import gh_runtime
        from test_gh_reads import API

        def run_gh_with(capture):
            return mock.patch.object(gh_runtime, 'run_gh', lambda args, input_text=None, check=True:
                                     subprocess.CompletedProcess(['gh', *args], capture['rc'], capture['stdout'],
                                                                 capture['stderr']))
        self.gh.pr_checks = lambda repo, number: gh_runtime.pr_checks(repo, number)
        self.queue_with(WITH_CHECKS)
        with run_gh_with(API['pr_checks']['zero_checks']):
            self.run_waiting()
        self.assertStillQueued()
        self.setUp()
        self.gh.pr_checks = lambda repo, number: gh_runtime.pr_checks(repo, number)
        self.queue_with(NO_CHECKS_AT_ALL, no_ci_rationale=NO_CI_RATIONALE)
        with run_gh_with(API['pr_checks']['zero_checks']):
            out = self.train(registration_grace=300).run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        for key in ('auth_failure', 'no_such_pr', 'network_failure'):
            with self.subTest(key):
                self.setUp()
                self.gh.pr_checks = lambda repo, number: gh_runtime.pr_checks(repo, number)
                self.queue_with(WITH_CHECKS)
                with run_gh_with(API['pr_checks'][key]):
                    out = self.train(registration_grace=300).run()
                self.assertEqual(('INFRA', 'GitHubError', []), (out['status'], out['error_kind'], out['results']), out)
                self.assertStillQueued()


class ReadySignalTests(DeliveryTests):
    """The train needs no Ready signal, and takes the label off a PR it returns to Draft (the actor refuses a PR
    without a valid signal BEFORE it queues it; see test_ready_signal_gate.py)."""

    def overlap(self):
        """Queue the PR, then let main change the file the PR changed: the train returns the PR to Draft."""
        self.queue()
        self.advance_main('pkg/a.go', 'package a // main change\n')

    def labels(self):
        return [label['name'] for label in self.gh.pr_view(REPO, 42)['labels']]

    def read_the_signal(self):
        return [call for call in self.gh.calls if call in ('timeline_events', 'viewer_login')]

    def test_an_integrated_head_merges_with_the_marker_at_the_enqueued_head(self):
        world = self.sign()
        self.queue()
        live = self.advance_main()
        out = self.train().run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        head = self.gh.head(42)
        self.assertEqual(f'{self.reviewed} {live}', git(self.origin, 'log', '-1', '--format=%P', head), 'the train pushed it')
        # The precondition that makes this a test: the signal names the enqueued HEAD, not the one that merged.
        shown = review_gate.ready_signal.assess(head, world.view_labels(), world.s['events'], 'prm-bot')
        self.assertEqual(('stale', self.reviewed), (shown.state, shown.marker_head))
        self.assertEqual([], self.read_the_signal(), 'the train never reads the signal')

    def test_a_pr_queued_without_any_signal_is_merged_unchanged(self):
        # Queued by an actor that predates the signal, or by hand: the train trusts its saved entry.
        self.queue()
        self.assertEqual({}, self.gh.signals)
        out = self.train().run()
        self.assertEqual(['MERGED'], [r['outcome'] for r in out['results']], out)
        self.assertEqual([], self.read_the_signal())

    def test_a_draft_takes_the_ready_label_off_after_the_draft_is_confirmed(self):
        self.sign()
        self.overlap()
        train = self.train()
        out = train.run()
        self.assertEqual(['DRAFTED'], [r['outcome'] for r in out['results']], out)
        # Draft first, then the queue label, then the signal's label: nothing goes before the Draft stands.
        self.assertEqual(['comment', 'draft', 'label-', 'ready-label-'], [w[0] for w in self.gh.writes[2:]])
        self.assertNotIn(rw.LABEL, self.labels())
        self.assertIsNone(merge_train.load_entry(REPO, 42))
        self.assertEqual([], self.read_the_signal())

    def test_a_draft_that_is_never_shown_keeps_the_label(self):
        self.sign()
        self.overlap()
        self.gh.lag['draft'] = 10 ** 6
        out = self.train().run()
        self.assertEqual(['ERROR'], [r['outcome'] for r in out['results']], out)
        self.assertEqual('draft-unconfirmed', out['results'][0]['kind'])
        self.assertEqual(['comment', 'draft'], [w[0] for w in self.gh.writes[2:]], 'no label is touched')
        self.assertIn(rw.LABEL, self.labels())

    def test_a_label_that_cannot_be_removed_is_logged_and_changes_nothing_else(self):
        self.sign()
        self.overlap()
        self.gh.failing_labels[rw.LABEL] = GitHubError('gh pr edit failed (1): HTTP 502')
        train = self.train()
        out = train.run()
        self.assertEqual(('DONE', ['DRAFTED']), (out['status'], [r['outcome'] for r in out['results']]), out)
        self.assertEqual(['comment', 'draft', 'label-', 'ready-label-'], [w[0] for w in self.gh.writes[2:]])
        self.assertIsNone(merge_train.load_entry(REPO, 42), 'the entry is dropped before the label is touched')
        self.assertTrue([line for line in train.log if 'could not be removed' in line and 'HTTP 502' in line], train.log)
        self.assertEqual(3, self.gh.counts['edit_label'], 'the enqueue, the queue label, and ONE attempt at the signal label')

    def test_a_draft_of_a_pr_without_the_label_writes_nothing_more(self):
        # The control of the three tests above (it is what test_overlap_and_conflict... asserts for every PR).
        self.overlap()
        out = self.train().run()
        self.assertEqual(['DRAFTED'], [r['outcome'] for r in out['results']], out)
        self.assertEqual(['comment', 'draft', 'label-'], [w[0] for w in self.gh.writes[2:]])


class NoSignalRequirementTests(unittest.TestCase):
    """Structure: the train and the gate it calls on its own commits name no Ready signal."""

    SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'

    def test_merge_train_never_references_the_ready_signal(self):
        source = (self.SCRIPTS / 'merge_train.py').read_text()
        tree = ast.parse(source)
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        names |= {alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom)) for alias in node.names}
        names |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertEqual(set(), {'ready_signal', 'ready_signal_gate'} & names)
        self.assertNotIn('ready_signal', source, 'not even in a comment or a string: the train needs no signal')

    def test_only_the_actor_and_the_cli_ask_for_the_signal(self):
        # Every place in review_gate.py that touches the signal module: `evaluate` and what it calls must not be one.
        tree = ast.parse((self.SCRIPTS / 'review_gate.py').read_text())
        users = set()
        for function in (node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)):
            for node in ast.walk(function):
                if isinstance(node, ast.Name) and node.id in ('ready_signal', 'ready_signal_gate'):
                    users.add(function.name)
        self.assertEqual({'ready_signal_gate', 'main'}, users)

    def test_the_gate_the_train_calls_names_no_signal(self):
        # The same property as a behaviour: evaluate answers for a PR nobody signed (test_ready_signal_gate.py
        # asserts it reads neither the account nor a timeline).
        import inspect
        for function in (review_gate.evaluate, review_gate._evaluate, review_gate.review_covers):
            self.assertNotIn('ready_signal', inspect.getsource(function))


if __name__ == '__main__':
    unittest.main()
