"""kjelly/pilot#579: the progress-based health wait that wazuh-transaction.py and wazuh-manager-migrate.py share.

One rule, written once as a block that is byte-identical in the two helpers (each helper is delivered to the host on its own, so
there is no module to import): a wait for a stack that is coming back up extends its deadline only while the indexer's
`_cluster/health` shows shard progress, fails after HEALTH_STALL_SECONDS without progress, ends at HEALTH_CEILING_SECONDS in all,
and "ready" means at least yellow.

This file proves the rule on both copies of the block, proves the copies are one, and guards the two helpers (and every other
Python helper and playbook under playbooks/) against a second, hand-rolled health wait. What it does not prove: how a real
recovering indexer behaves. Every `_cluster/health` body here is the documented shape of the OpenSearch cluster health API, not a
capture from a target; the clock is simulated (only the wait's own sleep advances it, and a probe or sample may declare a cost).
"""
import ast
from fractions import Fraction
import importlib.util
import json
import math
import re
import time
import unittest
from unittest import mock
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[3]
FILES = REPO / 'playbooks/apply/files'
COORDINATOR = FILES / 'wazuh-transaction.py'
MIGRATE = FILES / 'wazuh-manager-migrate.py'
BEGIN = '# --- BEGIN shared health wait (kjelly/pilot#579)'
END = '# --- END shared health wait'
# Everything the block defines at the top level, and nothing else (a name added to it has to be added here, on purpose).
BLOCK_NAMES = ['HEALTH_CEILING_SECONDS', 'HEALTH_STALL_SECONDS', 'HEALTH_POLL_SECONDS', 'HEALTH_STATUSES',
               'HEALTH_READY_STATUSES', 'HEALTH_COUNTS', 'shard_state', 'HealthProgress', 'wait_with_progress']


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


coordinator = load('wazuh_transaction_for_health_wait', COORDINATOR)
migrate = load('wazuh_manager_migrate_for_health_wait', MIGRATE)
MODULES = (('wazuh-transaction.py', coordinator), ('wazuh-manager-migrate.py', migrate))


RUNAWAY_SECONDS = 100000  # a wait still going after this many simulated seconds never ends: fail it, do not hang the harness


class SimClock:
    """What a helper sees as its `time`: a clock only the wait's own sleep (and a declared cost) advances. Exact arithmetic."""
    def __init__(self):
        self.now = Fraction(0)
        self.sleeps = []

    def monotonic(self):
        return self.now

    def time(self):
        return float(self.now)

    def sleep(self, seconds):
        self.sleeps.append((self.now, seconds))
        self.now += Fraction(seconds)
        if self.now > RUNAWAY_SECONDS:
            raise AssertionError('the wait was still going after %d simulated seconds: it has no end' % RUNAWAY_SECONDS)

    def __getattr__(self, name):
        return getattr(time, name)


def body(status='red', percent=29.4, initializing=0, relocating=0, unassigned=24, **extra):
    """`GET /_cluster/health` as the OpenSearch cluster health documentation shows it: DOCUMENTED SHAPE, NOT A TARGET CAPTURE."""
    value = {'cluster_name': 'wazuh-cluster', 'status': status, 'timed_out': False, 'number_of_nodes': 1,
             'number_of_data_nodes': 1, 'discovered_master': True, 'active_primary_shards': 11, 'active_shards': 11,
             'relocating_shards': relocating, 'initializing_shards': initializing, 'unassigned_shards': unassigned,
             'delayed_unassigned_shards': 0, 'number_of_pending_tasks': 0, 'number_of_in_flight_fetch': 0,
             'task_max_waiting_in_queue_millis': 0, 'active_shards_percent_as_number': percent}
    value.update(extra)
    return json.dumps(value)


def run(module, ok_at=None, answer=None, probe_cost=0, sample_cost=0, label='test wait'):
    """Run module.wait_with_progress on a simulated clock.

    The probe passes from `ok_at` seconds on (never when None). `answer(t)` is what the sample's `GET _cluster/health` returns at
    simulated time t: a (HTTP status, body) pair, an exception to raise, or None for a sample that returns None itself.
    Returns (clock, probe start times, sample start times, the Refused or None).
    """
    clock = SimClock()
    probes, samples = [], []

    def probe():
        begun = clock.now
        probes.append(begun)
        clock.now += probe_cost
        if ok_at is None or begun < ok_at:
            raise module.Refused('probe says no')

    def sample():
        begun = clock.now
        samples.append(begun)
        clock.now += sample_cost
        said = answer(begun) if answer is not None else None
        if isinstance(said, BaseException):
            raise said
        return module.shard_state(*said) if said is not None else None
    with mock.patch.object(module, 'time', clock):
        try:
            module.wait_with_progress(label, probe, sample)
            failure = None
        except module.Refused as exc:
            failure = exc
    return clock, probes, samples, failure


def red(unassigned=24, **kwargs):
    return 200, body('red', 29.4, 0, 0, unassigned, **kwargs)


class ShardStateTests(unittest.TestCase):
    """shard_state reads one thing and nothing else, and says None to anything that is not the documented 200."""

    def test_the_documented_shape_is_read_for_every_status_and_nothing_else_of_the_body_is(self):
        for name, module in MODULES:
            for status in ('green', 'yellow', 'red'):
                with self.subTest(name, status=status):
                    self.assertEqual(module.shard_state(200, body(status, 87.5, 1, 2, 3)), (status, 87.5, 1, 2, 3))
            self.assertEqual(module.shard_state(200, body('green', 100, 0, 0, 0)), ('green', 100, 0, 0, 0), name + ': an integer percent')
            self.assertEqual(module.shard_state(200, body('yellow', 0.0, 0, 0, 5)), ('yellow', 0.0, 0, 0, 5), name + ': the lower bound')
            leaked = module.shard_state(200, body('yellow', 50.0, 0, 0, 3, cluster_name='secret-sentinel', other={'x': 'secret-sentinel'}))
            self.assertNotIn('secret-sentinel', repr(leaked), name + ': no other field is read')

    def test_anything_but_a_200_with_the_documented_fields_is_none_and_never_an_exception(self):
        good = json.loads(body('yellow', 50.0, 0, 0, 3))

        def without(key):
            return {k: v for k, v in good.items() if k != key}
        cases = {
            'a 408': (408, body('yellow')), 'a 503': (503, 'OpenSearch Security not initialized.'), 'a 404': (404, body('yellow')),
            'status 0': (0, body('yellow')), 'a string 200': ('200', body('yellow')), 'None': (None, body('yellow')),
            'True': (True, body('yellow')),
            'not JSON': (200, '<html>'), 'an empty body': (200, ''), 'None body': (200, None), 'bytes': (200, b'{}'),
            'an array': (200, '[1, 2]'), 'a string': (200, '"red"'), 'a number': (200, '7'), 'null': (200, 'null'),
            'deeply nested': (200, '[' * 100000),
            'a bool count': (200, body(unassigned=True)), 'a float count': (200, body(unassigned=3.0)),
            'a string count': (200, body(unassigned='3')), 'a negative count': (200, body(initializing=-1)),
            'a null count': (200, body(relocating=None)),
            'a percent over 100': (200, body(percent=100.01)), 'a negative percent': (200, body(percent=-0.1)),
            'a NaN percent': (200, '{"status": "red", "initializing_shards": 0, "relocating_shards": 0, "unassigned_shards": 0, '
                                   '"active_shards_percent_as_number": NaN}'),
            'an infinite percent': (200, '{"status": "red", "initializing_shards": 0, "relocating_shards": 0, "unassigned_shards": 0, '
                                         '"active_shards_percent_as_number": Infinity}'),
            'a bool percent': (200, body(percent=True)), 'a string percent': (200, body(percent='50')),
            'a status outside the three': (200, body('purple')), 'an upper-case status': (200, body('RED')),
            'a list status': (200, json.dumps(dict(good, status=['red']))),
            'a null status': (200, json.dumps(dict(good, status=None))), 'a status that carries text': (200, body('red"}{ secret')),
        }
        for key in ('status', 'initializing_shards', 'relocating_shards', 'unassigned_shards', 'active_shards_percent_as_number'):
            cases['a missing ' + key] = (200, json.dumps(without(key)))
        for name, module in MODULES:
            for what, args in cases.items():
                with self.subTest(name + ': ' + what):
                    self.assertIsNone(module.shard_state(*args))
        for value in (math.nan, math.inf):  # a Python float is not what json.loads gives, but the range check must hold for it too
            for name, module in MODULES:
                with mock.patch.object(module.json, 'loads', return_value=dict(good, active_shards_percent_as_number=value)):
                    self.assertIsNone(module.shard_state(200, '{}'), name)


class HealthProgressTests(unittest.TestCase):
    def feed(self, module, samples):
        progress = module.HealthProgress(Fraction(0))
        verdicts = []
        for at, state in enumerate(samples, start=1):
            verdicts.append(progress.observe(state, Fraction(at)))
        return progress, verdicts

    def test_progress_is_judged_against_the_best_so_far_and_the_first_sample_is_only_the_baseline(self):
        for name, module in MODULES:
            with self.subTest(name):
                S = lambda percent, i, r, u: ('red', percent, i, r, u)
                # baseline, then each count falling, then the percent rising: progress; a repeat is not.
                _, verdicts = self.feed(module, [S(50, 2, 3, 40), S(50, 2, 3, 40), S(50, 1, 3, 40), S(50, 1, 2, 40), S(50, 1, 2, 39),
                                                 S(51, 1, 2, 39), S(51, 1, 2, 39)])
                self.assertEqual(verdicts, [False, False, True, True, True, True, False])
                # 5, 6, 5, 6 is not progress: 6 is above the best, and 5 is not below it.
                _, verdicts = self.feed(module, [S(50, 0, 0, 5), S(50, 0, 0, 6), S(50, 0, 0, 5), S(50, 0, 0, 6), S(50, 0, 0, 5)])
                self.assertEqual(verdicts, [False, False, False, False, False])
                # the other way round: the first sample is the worst one, so the first improvement counts, once.
                _, verdicts = self.feed(module, [S(50, 0, 0, 6), S(50, 0, 0, 5), S(50, 0, 0, 6), S(50, 0, 0, 5), S(50, 0, 0, 6)])
                self.assertEqual(verdicts, [False, True, False, False, False])
                # the percent oscillating below its best is not progress either.
                _, verdicts = self.feed(module, [S(99.5, 0, 0, 5), S(99.0, 0, 0, 5), S(99.5, 0, 0, 5), S(99.0, 0, 0, 5)])
                self.assertEqual(verdicts, [False, False, False, False])
                # more unassigned shards with a higher percent is progress by the percent.
                _, verdicts = self.feed(module, [S(50, 0, 0, 5), S(60, 0, 0, 6)])
                self.assertEqual(verdicts, [False, True])

    def test_an_unreadable_sample_is_nothing_at_all_it_neither_progresses_nor_moves_the_baseline(self):
        for name, module in MODULES:
            with self.subTest(name):
                progress, verdicts = self.feed(module, [None, ('red', 50, 0, 0, 5), None, ('red', 50, 0, 0, 5), None, ('red', 50, 0, 0, 4)])
                self.assertEqual(verdicts, [False, False, False, False, False, True])
                self.assertEqual(progress.progressed, 6, 'only the sample that was below the best moved the stall clock')
                self.assertEqual(progress.last, ('red', 50, 0, 0, 4))

    def test_the_deadline_is_the_earlier_of_the_stall_window_and_the_ceiling_and_the_ceiling_wins_a_tie(self):
        for name, module in MODULES:
            with self.subTest(name):
                progress = module.HealthProgress(Fraction(100))
                self.assertEqual(progress.deadline(), (100 + 1200, 'stalled'))
                progress.progressed = Fraction(100 + 2000)
                self.assertEqual(progress.deadline(), (100 + 3200, 'stalled'))
                progress.progressed = Fraction(100 + 2400)  # the stall window would end exactly at the ceiling
                self.assertEqual(progress.deadline(), (100 + 3600, 'ceiling'))
                progress.progressed = Fraction(100 + 3500)
                self.assertEqual(progress.deadline(), (100 + 3600, 'ceiling'))

    def test_describe_is_words_and_integers_only(self):
        for name, module in MODULES:
            with self.subTest(name):
                progress = module.HealthProgress(0)
                self.assertEqual(progress.describe(), 'shards unknown')
                progress.observe(('yellow', 87.25, 1, 2, 3), 1)
                self.assertEqual(progress.describe(), 'shards yellow 87.2% init=1 reloc=2 unassigned=3')
                progress.observe(('green', 100, 0, 0, 0), 2)
                self.assertEqual(progress.describe(), 'shards green 100.0% init=0 reloc=0 unassigned=0')


def both(test):
    """Run a test body once per copy of the shared block (`module` is the helper's module), each as its own subtest."""
    def wrapper(self):
        for name, module in MODULES:
            with self.subTest(name):
                test(self, module)
    wrapper.__name__ = test.__name__
    wrapper.__doc__ = test.__doc__
    return wrapper


class HealthWaitTests(unittest.TestCase):
    """wait_with_progress on both copies of the block: each case has a passing side and a triggering side."""

    @both
    def test_a_probe_that_passes_at_once_makes_no_sample_and_one_that_passes_later_makes_one_per_failure(self, module):
        clock, probes, samples, failure = run(module, ok_at=0, answer=lambda t: red())
        self.assertIsNone(failure)
        self.assertEqual((probes, samples, clock.now), ([0], [], 0), 'a healthy stack is not sampled')
        clock, probes, samples, failure = run(module, ok_at=12, answer=lambda t: red())
        self.assertIsNone(failure)
        self.assertEqual(probes, [0, 5, 10, 15])
        self.assertEqual(samples, [0, 5, 10], 'one sample per failed probe and none after the pass')

    @both
    def test_a_probe_that_fails_for_any_reason_but_a_refusal_is_never_waited_out_and_never_sampled(self, module):
        for failure in (OSError('boom'), KeyError('boom'), ValueError('boom')):
            clock = SimClock()
            samples = []

            def probe(failure=failure):
                raise failure

            with mock.patch.object(module, 'time', clock), self.assertRaises(type(failure)) as caught:
                module.wait_with_progress('test wait', probe, lambda: samples.append(1))
            self.assertIs(caught.exception, failure)
            self.assertEqual((clock.now, samples), (0, []), 'it did not sleep, sample and try again')

    @both
    def test_a_sample_that_is_refused_is_no_progress_and_one_that_is_a_bug_surfaces(self, module):
        clock, probes, samples, failure = run(module, answer=lambda t: module.Refused('operation failed: curl rc=7'))
        self.assertEqual(str(failure), 'test wait timed out after 1200 seconds (stalled); shards unknown; last probe: probe says no')
        self.assertEqual(probes[-1], 1200)
        with self.assertRaises(KeyError):
            run(module, answer=lambda t: KeyError('a bug in the sampler is not a stalled cluster'))

    @both
    def test_a_wait_without_progress_ends_exactly_where_the_former_fixed_wait_did_and_a_slow_start_inside_it_passes(self, module):
        clock, probes, samples, failure = run(module, answer=lambda t: red())
        self.assertEqual((probes[0], probes[-1], clock.now), (0, 1200, 1200), 'the last probe starts at the deadline')
        self.assertEqual(probes[1] - probes[0], 5)
        self.assertEqual(str(failure), 'test wait timed out after 1200 seconds (stalled); '
                                       'shards red 29.4% init=0 reloc=0 unassigned=24; last probe: probe says no')
        for seconds in (430, 700, 1100, 1200):
            clock, probes, samples, failure = run(module, ok_at=seconds, answer=lambda t: red())
            self.assertIsNone(failure, seconds)
            self.assertEqual(clock.now, seconds)
        clock, probes, samples, failure = run(module, ok_at=1205, answer=lambda t: red())
        self.assertIsNotNone(failure, 'one poll past the window, with no progress, is a failure (the former behavior)')

    @both
    def test_a_cluster_that_keeps_assigning_shards_is_waited_for_until_it_is_healthy(self, module):
        def going_down(t):
            return red(100 - int(t // 300))
        clock, probes, samples, failure = run(module, ok_at=2000, answer=going_down)
        self.assertIsNone(failure)
        self.assertEqual(clock.now, 2000, 'twice the former budget, and it passed')
        clock, probes, samples, failure = run(module, ok_at=3000, answer=lambda t: red(100 - int(min(t, 1500) // 300)))
        self.assertIn('after 2700 seconds (stalled)', str(failure), 'progress stopped at 1500: one stall window from there')
        self.assertEqual(probes[-1], 2700)
        self.assertIn('unassigned=95', str(failure))

    @both
    def test_no_progress_for_a_stall_window_fails_even_after_progress_and_the_clock_starts_again_at_each_progress(self, module):
        def stepwise(t):  # progress at 1000 and at 2000, then none
            return red(100 - int(min(t, 2000) // 1000))
        clock, probes, samples, failure = run(module, answer=stepwise)
        self.assertIn('after 3200 seconds (stalled)', str(failure), 'one stall window from the last progress at 2000, not from the start')
        self.assertEqual(clock.now, 3200)
        self.assertIn('unassigned=98', str(failure))
        # The control: the same cluster that turns healthy while its stall window is still open passes.
        clock, probes, samples, failure = run(module, ok_at=3150, answer=stepwise)
        self.assertIsNone(failure)

    @both
    def test_progress_that_never_ends_stops_at_the_ceiling_and_a_cluster_that_turns_healthy_just_before_it_passes(self, module):
        clock, probes, samples, failure = run(module, answer=lambda t: red(10 ** 9 - int(t // 60)))
        self.assertTrue(str(failure).startswith('test wait timed out after 3600 seconds (ceiling); shards red 29.4% init=0 reloc=0'),
                        str(failure))
        self.assertEqual((probes[-1], clock.now), (3600, 3600))
        clock, probes, samples, failure = run(module, ok_at=3500, answer=lambda t: red(10 ** 9 - int(t // 60)))
        self.assertIsNone(failure)
        self.assertEqual(clock.now, 3500)

    @both
    def test_a_count_that_goes_up_and_down_is_not_progress(self, module):
        clock, probes, samples, failure = run(module, answer=lambda t: red(5 + int(t // 5) % 2))
        self.assertIn('after 1200 seconds (stalled)', str(failure), '5, 6, 5, 6 never beats the best of 5')
        clock, probes, samples, failure = run(module, answer=lambda t: red(6 - int(t // 5) % 2))
        self.assertIn('after 1205 seconds (stalled)', str(failure), 'the first 6 to 5 is one progress; then nothing')
        clock, probes, samples, failure = run(module, answer=lambda t: (200, body('red', 99.5 if int(t // 5) % 2 == 0 else 99.0, 0, 0, 5)))
        self.assertIn('after 1200 seconds (stalled)', str(failure), 'the percent below its best is not progress')

    @both
    def test_a_sample_that_says_nothing_usable_is_never_progress_and_nothing_it_says_reaches_the_message(self, module):
        # The baseline is readable at t=0; afterwards the sample is one of the unusable ones, each of which would be progress
        # (unassigned 0) if it were believed.
        later = {
            'a 503': lambda: (503, body('red', 100.0, 0, 0, 0)), 'a 408': lambda: (408, body('yellow', 100.0, 0, 0, 0)),
            'not JSON': lambda: (200, 'unassigned_shards: 0'), 'a bool count': lambda: (200, body(unassigned=True)),
            'a negative count': lambda: (200, body(unassigned=-1)), 'a NaN percent': lambda: (200, body(percent=float('nan'))),
            'a status with injected text': lambda: (200, body('red"}{ secret-sentinel', 100.0, 0, 0, 0)),
            'a refused curl': None,  # the sample raises the Refused a failed curl raises
        }
        for what, read in later.items():
            with self.subTest(what):
                def answer(t, read=read):
                    if t == 0:
                        return 200, body('red', 50.0, 0, 0, 24, cluster_name='secret-sentinel')
                    if what == 'a refused curl':
                        return module.Refused('operation failed: curl rc=7')
                    return read()
                clock, probes, samples, failure = run(module, answer=answer)
                self.assertTrue(str(failure).startswith('test wait timed out after 1200 seconds (stalled); '
                                                        'shards red 50.0% init=0 reloc=0 unassigned=24; last probe: '), str(failure))
                self.assertNotIn('secret-sentinel', str(failure))

    @both
    def test_the_sleep_never_passes_the_deadline_and_a_wait_ends_within_one_probe_and_one_sample_of_it(self, module):
        # A probe that takes 1 s and a sample 1 s with a poll of 5 s: an iteration is 7 s and 1200 is not a multiple of 7,
        # so the last sleep has to be cut to land on the deadline.
        clock, probes, samples, failure = run(module, answer=lambda t: red(), probe_cost=1, sample_cost=1)
        self.assertEqual(probes[-1], 1200, 'the last probe starts at the deadline, not after it')
        self.assertTrue(all(begun + seconds <= 1200 for begun, seconds in clock.sleeps), clock.sleeps[-3:])
        self.assertTrue(any(seconds < module.HEALTH_POLL_SECONDS for _, seconds in clock.sleeps), 'the last sleep was cut short')
        self.assertEqual(clock.now, 1200 + 1 + 1, 'it gave up when its last probe and sample ended')
        self.assertIn('after 1202 seconds (stalled)', str(failure))

    @both
    def test_the_message_is_one_text_of_words_and_integers_that_typed_error_keeps_whole(self, module):
        clock, probes, samples, failure = run(module, answer=lambda t: (200, body('yellow', 99.94, 1234567890, 2, 3)), label='central health wait')
        text = str(failure)
        self.assertEqual(text, 'central health wait timed out after 1200 seconds (stalled); '
                               'shards yellow 99.9% init=1234567890 reloc=2 unassigned=3; last probe: probe says no')
        self.assertRegex(text, r'^[ !#-\[\]-z|~]*$')
        self.assertEqual(module.typed_error('refused', text)['error'], text, 'typed_error does not alter or cut it')
        self.assertLessEqual(len(text), 300)

    @both
    def test_nothing_but_the_five_fields_can_reach_a_message(self, module):
        shape = re.compile(r'^shards (unknown|(green|yellow|red) [0-9]{1,3}\.[0-9]% init=[0-9]+ reloc=[0-9]+ unassigned=[0-9]+)$')
        for sample in (None, ('red', 50.0, 1, 2, 3), ('green', 100, 0, 0, 0)):
            progress = module.HealthProgress(0)
            progress.observe(sample, 1)
            self.assertRegex(progress.describe(), shape)
        # the one text that comes from outside the block is the probe's reason, which is a Refused's fixed text
        clock, probes, samples, failure = run(module, answer=lambda t: (200, body('red', 50.0, 0, 0, 3, cluster_name='LEAK')))
        self.assertNotIn('LEAK', str(failure))


# ---- the two copies are one --------------------------------------------------------------------------------------------------


def block_lines(text):
    lines = text.splitlines()
    begins = [i for i, line in enumerate(lines) if line.startswith(BEGIN)]
    ends = [i for i, line in enumerate(lines) if line.startswith(END)]
    if len(begins) != 1 or len(ends) != 1 or begins[0] >= ends[0]:
        raise AssertionError('the shared block must be marked by exactly one BEGIN line followed by exactly one END line')
    return begins[0] + 1, ends[0] + 1  # 1-based inclusive line numbers


def top_level(text):
    """{name: (node, inside the block)} for every top-level definition or assignment of a file."""
    first, last = block_lines(text)
    found = {}
    for node in ast.parse(text).body:
        names = []
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [target.id for target in node.targets if isinstance(target, ast.Name)]
        for name in names:
            found.setdefault(name, []).append((node, first <= node.lineno <= last))
    return found


def shared_block_differences(first_text, second_text):
    """What differs between the two copies of the block (empty when they are one): the text, the syntax tree, the set of names,
    and any second definition of a block name outside the block."""
    problems = []
    first_lines, second_lines = first_text.splitlines(), second_text.splitlines()
    a, b = block_lines(first_text), block_lines(second_text)
    if first_lines[a[0] - 1:a[1]] != second_lines[b[0] - 1:b[1]]:
        problems.append('the text of the block differs')
    first_nodes, second_nodes = top_level(first_text), top_level(second_text)
    for label, nodes in (('first', first_nodes), ('second', second_nodes)):
        inside = sorted(name for name, found in nodes.items() if any(flag for _, flag in found))
        if inside != sorted(BLOCK_NAMES):
            problems.append(label + ' block defines ' + str(inside) + ', not ' + str(sorted(BLOCK_NAMES)))
        for name in BLOCK_NAMES:
            found = nodes.get(name, [])
            if len(found) != 1:
                problems.append(label + ': ' + name + ' is defined ' + str(len(found)) + ' times (a second definition is a second rule)')
    for name in BLOCK_NAMES:
        one, two = first_nodes.get(name), second_nodes.get(name)
        if one and two and ast.dump(one[0][0]) != ast.dump(two[0][0]):
            problems.append('the syntax tree of ' + name + ' differs')
    return problems


class SharedBlockTests(unittest.TestCase):
    """AGENTS.md 5.7: one fact written in two files needs a test that fails when the copies drift, and that has been made to."""

    def texts(self):
        return COORDINATOR.read_text(), MIGRATE.read_text()

    def test_the_two_copies_of_the_block_are_the_same_text_and_the_same_syntax_tree(self):
        first, second = self.texts()
        self.assertEqual(shared_block_differences(first, second), [])

    def test_the_comparison_fires_on_every_kind_of_drift_it_exists_to_catch(self):
        first, second = self.texts()

        def mutated(text, old, new):
            self.assertEqual(text.count(old), 1, old)
            return text.replace(old, new)
        cases = {
            'a constant edited in one copy': (first, mutated(second, 'HEALTH_STALL_SECONDS = 1200', 'HEALTH_STALL_SECONDS = 600')),
            'the ceiling edited in the other copy': (mutated(first, 'HEALTH_CEILING_SECONDS = 3600', 'HEALTH_CEILING_SECONDS = 7200'), second),
            'a statement removed from the wait': (first, mutated(second, '            progress.observe(state, now)\n', '')),
            'a comparison flipped in the tracker': (mutated(first, 'measure[0] > self.best[0]', 'measure[0] >= self.best[0]'), second),
            'the baseline rule dropped': (first, mutated(second, '        if self.best is None:\n            self.best = measure\n            return False\n', '')),
            'a comment edited only': (mutated(first, 'Change both or neither.', 'Change both, or neither.'), second),
            'a status added to ready': (first, mutated(second, "HEALTH_READY_STATUSES = ('yellow', 'green')", "HEALTH_READY_STATUSES = ('red', 'yellow', 'green')")),
            'the block markers removed': (first, second.replace(END, '# END')),
        }
        for what, (one, two) in cases.items():
            with self.subTest(what):
                try:
                    problems = shared_block_differences(one, two)
                except AssertionError as exc:
                    problems = [str(exc)]
                self.assertTrue(problems, 'the comparison missed: ' + what)
        # A second definition of a block name outside the block (a private copy that shadows the shared rule).
        for name, extra in (('a second stall constant', '\nHEALTH_STALL_SECONDS = 300\n'),
                            ('a second wait function', '\ndef wait_with_progress(label, probe, sample):\n    return probe()\n')):
            with self.subTest(name):
                self.assertTrue(shared_block_differences(first + extra, second))
        # The twin: an unchanged pair is clean (the comparison is not simply always failing).
        self.assertEqual(shared_block_differences(first, first), [])
        self.assertEqual(shared_block_differences(second, second), [])

    def test_the_old_per_helper_numbers_are_gone_from_both_files(self):
        for path in (COORDINATOR, MIGRATE):
            text = path.read_text()
            for old in ('CENTRAL_HEALTH_WAIT_SECONDS', 'CENTRAL_HEALTH_POLL_SECONDS', 'RESUME_WAIT'):
                self.assertNotIn(old, text, path.name)


# ---- no second, hand-rolled health wait --------------------------------------------------------------------------------------

HEALTH_READERS = {'health', 'indexer_state', 'indexer_ready'}


def functions(tree, prefix=''):
    """(qualified name, node) of every function and method, nested ones included."""
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield prefix + node.name, node
            yield from functions(node, prefix + node.name + '.')
        elif isinstance(node, ast.ClassDef):
            yield from functions(node, prefix + node.name + '.')


def reads_health(node):
    for part in ast.walk(node):
        if isinstance(part, ast.Constant) and isinstance(part.value, str) and '_cluster/health' in part.value:
            return True
        if isinstance(part, ast.Call):
            target = part.func
            name = target.attr if isinstance(target, ast.Attribute) else target.id if isinstance(target, ast.Name) else ''
            if name in HEALTH_READERS:
                return True
    return False


def polls(node):
    for part in ast.walk(node):
        if isinstance(part, ast.While):
            return True
        if isinstance(part, ast.Call) and isinstance(part.func, ast.Attribute) and part.func.attr == 'sleep':
            return True
        if isinstance(part, ast.BinOp) and isinstance(part.op, ast.Add):
            for side in (part.left, part.right):
                if (isinstance(side, ast.Call) and isinstance(side.func, ast.Attribute)
                        and side.func.attr in ('monotonic', 'time') and isinstance(side.func.value, ast.Name) and side.func.value.id == 'time'):
                    return True
    return False


def hand_rolled_health_waits(text):
    """Qualified names of the functions OUTSIDE the shared block that read cluster health and also poll (a loop, a sleep, or a
    deadline computed from the clock): a health wait of their own, which the shared one exists to be the only one of."""
    tree = ast.parse(text)
    try:
        first, last = block_lines(text)
    except AssertionError:
        first = last = -1
    found = []
    for name, node in functions(tree):
        if first <= node.lineno <= last:
            continue
        if reads_health(node) and polls(node):
            found.append(name)
    return found


def python_files():
    for path in sorted((REPO / 'playbooks').rglob('*')):
        if not path.is_file() or '__pycache__' in path.parts:
            continue
        if path.suffix == '.py':
            yield path
        elif not path.suffix:
            try:
                first = path.read_text().splitlines()[0]
            except (UnicodeDecodeError, IndexError):
                continue
            if first.startswith('#!') and 'python' in first:
                yield path


# A task that retries a `_cluster/health` command with a fixed `retries` and `delay` is the same class in YAML form. It is not
# this change's to fix (the apply playbook's Step 11b waits 60 x 10 s for at least yellow after a recreate); it is registered so a
# NEW one fails and this one cannot be forgotten, and the entry goes away the day it stops being one.
YAML_FIXED_HEALTH_WAITS = {
    'wazuh-manager-apply.yml::Step 11b: Wait for the Indexer cluster to reach at least yellow (spec C13)':
        'a fixed 60 x 10 s retry for yellow after the Indexer is recreated: the same class as #576 and #579, in a playbook task; '
        'separate defect, follow-up Issue to be filed (not fixed by #579)',
}


def yaml_tasks(node):
    if isinstance(node, dict):
        if 'name' in node and any(key in node for key in ('command', 'shell', 'ansible.builtin.command', 'ansible.builtin.shell', 'uri', 'ansible.builtin.uri')):
            yield node
        for value in node.values():
            yield from yaml_tasks(value)
    elif isinstance(node, list):
        for value in node:
            yield from yaml_tasks(value)


def strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from strings(key)
            yield from strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value)


def fixed_yaml_health_waits(text, name):
    """'<file>::<task name>' of every task that polls `_cluster/health` with `until` (retries and delay)."""
    found = []
    for task in yaml_tasks(yaml.safe_load(text)):
        if 'until' in task and any('_cluster/health' in value for value in strings(task)):
            found.append(name + '::' + str(task['name']))
    return found


class HealthWaitGuardTests(unittest.TestCase):
    """A second health wait is how #576 came back as #579: every wait for a stack to come up is the shared one."""

    def test_every_wait_passes_a_fixed_label_and_the_callers_are_exactly_the_reviewed_ones(self):
        expected = {'wazuh-transaction.py': {'Central.wait'}, 'wazuh-manager-migrate.py': {'Host.wait_indexer', 'Host.wait_manager'}}
        for path in (COORDINATOR, MIGRATE):
            tree = ast.parse(path.read_text())
            callers = set()
            literal = re.compile(r'^[a-z][a-z ]*$')  # a lower-case phrase, so the refusal text stays typed-clean
            for name, node in functions(tree):
                for call in ast.walk(node):
                    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == 'wait_with_progress'):
                        continue
                    callers.add(name.split('.probe')[0] if '.probe' in name else name)
                    label = call.args[0]
                    if isinstance(label, ast.Name):
                        # the function takes the label from its caller (Host.wait_indexer): every caller of it passes a literal
                        self.assertEqual((label.id, name), ('label', 'Host.wait_indexer'), path.name + ': an unreviewed variable label')
                    else:
                        self.assertTrue(isinstance(label, ast.Constant) and isinstance(label.value, str), path.name + ': the label is a fixed literal')
                        self.assertRegex(label.value, literal, path.name)
            self.assertEqual(callers, expected[path.name], path.name + ': a new caller of the shared wait has to be reviewed')
            forwarded = [call for _, node in functions(tree) for call in ast.walk(node)
                         if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == 'wait_indexer']
            self.assertEqual(bool(forwarded), path is MIGRATE, path.name)
            for call in forwarded:
                self.assertTrue(isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str), 'wait_indexer gets a literal label')
                self.assertRegex(call.args[0].value, literal)

    def test_no_function_outside_the_shared_block_reads_cluster_health_and_polls(self):
        for path in python_files():
            with self.subTest(str(path.relative_to(REPO))):
                self.assertEqual(hand_rolled_health_waits(path.read_text()), [], 'a health wait of its own')
        # The scan is not vacuous: it sees both helpers and the functions that read health but do not poll.
        for path in (COORDINATOR, MIGRATE):
            tree = ast.parse(path.read_text())
            self.assertTrue([name for name, node in functions(tree) if reads_health(node)], path.name)

    def test_the_guard_fires_on_the_shapes_that_were_removed_and_passes_the_ones_that_replace_them(self):
        old_central = '''
class Central:
    def wait(self, release, images):
        until = time.monotonic() + 1200
        while True:
            try:
                self.health(release, images)
                return
            except Refused as probe:
                if until - time.monotonic() <= 0:
                    raise Refused('timed out')
                time.sleep(5)
'''
        old_migrate = '''
class Host:
    def wait_indexer(self, seconds=600):
        deadline = time.time() + seconds
        while True:
            try:
                code, _ = self.indexer_get('/_cluster/health')
                if code == 200:
                    return
            except Refused:
                pass
            if time.time() >= deadline:
                raise Refused('the indexer did not become ready')
            time.sleep(5)
'''
        sleeping_loop = '''
def settle(host):
    for _ in range(60):
        host.indexer_ready()
        time.sleep(10)
'''
        clock_deadline = '''
def settle(host):
    deadline = time.monotonic() + 900
    host.indexer_state()
    return deadline
'''
        for what, text in {'the old Central.wait': old_central, 'the old wait_indexer': old_migrate, 'a sleeping retry': sleeping_loop,
                           'a deadline from the clock': clock_deadline}.items():
            with self.subTest(what):
                self.assertTrue(hand_rolled_health_waits(text), what)
        passing = {
            'the shared wait': 'class Central:\n    def wait(self, release, images):\n        def probe():\n            self.health(release, images)\n'
                               '        wait_with_progress("central health wait", probe, self.shard_sample)\n',
            'a read with no polling': 'class Host:\n    def indexer_state(self):\n        code, body = self.indexer_get("/_cluster/health")\n'
                                      '        return shard_state(code, body)\n',
            'a poll that is not about health': 'class Central:\n    def canary(self):\n        until = time.monotonic() + 120\n'
                                               '        while True:\n            self.indexer(["/wazuh-alerts-*/_search"])\n'
                                               '            if time.monotonic() >= until:\n                raise Refused("x")\n            time.sleep(3)\n',
            'a one-shot check': 'class Host:\n    def indexer_ready(self):\n        return self.indexer_state()\n',
        }
        for what, text in passing.items():
            with self.subTest(what):
                self.assertEqual(hand_rolled_health_waits(text), [], what)
        # Inside the block the shared wait itself polls; it is the one that is allowed to.
        block = COORDINATOR.read_text()
        self.assertEqual(hand_rolled_health_waits(block), [])
        first, last = block_lines(block)
        names_in_block = [name for name, node in functions(ast.parse(block)) if first <= node.lineno <= last]
        self.assertIn('wait_with_progress', names_in_block)
        self.assertTrue(polls(next(node for name, node in functions(ast.parse(block)) if name == 'wait_with_progress')),
                        'the block is excluded because it polls, not because it cannot')

    def test_the_canary_is_not_a_health_wait_and_keeps_its_own_120_second_bound(self):
        # Owner decision (kjelly/pilot#579): Central.canary waits for ONE indexed document, not for shards, and stays at 120 s.
        tree = ast.parse(COORDINATOR.read_text())
        canary = next(node for name, node in functions(tree) if name == 'Central.canary')
        self.assertFalse(reads_health(canary))
        self.assertTrue(polls(canary))
        self.assertIn('time.monotonic() + 120', ast.unparse(canary))
        self.assertIn('within 120 seconds', ast.unparse(canary))

    def test_a_fixed_retry_of_cluster_health_in_a_playbook_is_registered_and_a_new_one_fails(self):
        found = []
        for path in sorted((REPO / 'playbooks').rglob('*.yml')):
            found += fixed_yaml_health_waits(path.read_text(), path.name)
        self.assertEqual(sorted(found), sorted(YAML_FIXED_HEALTH_WAITS),
                         'a task that retries _cluster/health a fixed number of times is a health wait of its own; an entry that no longer '
                         'matches a task must be removed')
        # trigger and pass cases for the scan itself
        waiting = ('- name: wait\n  ansible.builtin.command:\n    argv: [curl, "https://x:9200/_cluster/health"]\n'
                   '  until: result.rc == 0\n  retries: 5\n  delay: 10\n')
        reading = '- name: read\n  ansible.builtin.command:\n    argv: [curl, "https://x:9200/_cluster/health"]\n'
        other = '- name: wait for something else\n  ansible.builtin.command:\n    argv: [true]\n  until: result.rc == 0\n  retries: 5\n'
        self.assertEqual(fixed_yaml_health_waits(waiting, 'f.yml'), ['f.yml::wait'])
        self.assertEqual(fixed_yaml_health_waits(reading, 'f.yml'), [])
        self.assertEqual(fixed_yaml_health_waits(other, 'f.yml'), [])


if __name__ == '__main__':
    unittest.main()
