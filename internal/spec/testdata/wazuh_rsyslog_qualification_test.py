"""Qualification of the native rsyslog by package integrity and behavior (issue 491, strategy B).

Everything here runs the production judges: PackageIntegrity, RsyslogBuild, RsyslogProbe and
Reader.qualify. The facts they judge come from native captures (Ubuntu 24.04, rsyslog 8.2312.0
builds -3ubuntu9, 9.2 and 9.5, and Adiscon 8.2610.0, in internal/spec/testdata/native-captures);
nothing is a hand-written substitute for a captured answer. The one hand model is the live daemon
(Host): systemd-run, systemctl and a private rsyslogd over a real directory, real sockets and a
redirected /proc, so the probe's driver (sweep, start, stop, teardown) can be exercised without a
VM. It certifies the driver's bookkeeping and crash safety, not rsyslog: the behavior of the real
builds is what the captured observations in R3 judge, and target evidence still requires a run on
a real host.
"""
import contextlib
import copy
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
import yaml
import wazuh_models
import wazuh_reader_model as native_model
import wazuh_rsyslog_captures as captures
import wazuh_transaction_test as existing

w = existing.w
ENGINE, IMFILE = w.RsyslogBuild.EXE, w.RsyslogBuild.IMFILE
# The genuine entry points, taken before any Host replaces them (a Host's stat family must not chain to another's).
REAL = types.SimpleNamespace(stat=os.stat, lstat=os.lstat, fstat=os.fstat, open=os.open)
UBUNTU = captures.UBUNTU
NINE_TWO = UBUNTU[1]


class Interrupted(BaseException):
    """What a KeyboardInterrupt or SystemExit looks like to the probe's cleanup."""


class Commands:
    """The runner the coordinator runs its commands through. Every command must be answered by a model
    (an undeclared one fails the test, which is how "no side-effecting command ran" is proven) and an
    exit status outside ``allowed`` is refused exactly like Runner.run does."""

    def __init__(self, *answers):
        self.answers, self.argv = answers, []

    def run(self, argv, allowed=(0,), **kwargs):
        argv = [str(value) for value in argv]
        self.argv.append(argv)
        for answer in self.answers:
            done = answer(argv)
            if done is not None:
                if done.returncode not in allowed:
                    raise w.Refused('operation failed: ' + str(kwargs.get('operation') or argv[0]) + ' rc=' + str(done.returncode))
                return done
        raise AssertionError('undeclared native call ' + repr(argv))

    def first(self, verb):
        return next((index for index, argv in enumerate(self.argv) if argv[0] == verb), None)


def read_only(argv, engine=None):
    """Whether argv is one of the questions qualification may ask: package state and the version banner."""
    if argv[0] in ('dpkg-query', 'dpkg-divert'):
        return True
    if argv[0] == 'dpkg':
        return argv[1] == '--verify'
    return engine is not None and argv == [str(engine.engine), '-v']


class Case(unittest.TestCase):
    def temp(self):
        return Path(self.enterContext(tempfile.TemporaryDirectory()))

    @contextlib.contextmanager
    def umask(self, value):
        """The process umask for the block: what a coordinator started by systemd, a shell or a cron job inherits differs."""
        previous = os.umask(value)
        try:
            yield
        finally:
            os.umask(previous)

    def model(self, build=NINE_TWO, observe=True):
        engine = native_model.Rsyslog(self.temp(), build).enter(self, observe=observe)
        return engine, Commands(engine.run)

    def reader(self, *answers):
        runner = Commands(*answers)
        return w.Reader(types.SimpleNamespace(r=runner)), runner

    @staticmethod
    def baseline(**changes):
        return dict({'profile': {'transport': 'tcp'}, 'action': {}, 'pid': 0}, **changes)

    def refused(self, pattern, call, *args):
        with self.assertRaisesRegex(w.Refused, pattern):
            call(*args)

    def unblocked(self, call, fifos, what, grace=3.0):
        """``call()``'s result (or its exception), taken on a thread so that a call blocked on a FIFO fails the test.

        A blocked open of a FIFO waits for a writer: after ``grace`` seconds this is that writer (a regression then
        fails instead of hanging the suite until the Go timeout), and the test fails.
        """
        outcome = []

        def run():
            try:
                outcome.append((False, call()))
            except BaseException as exc:
                outcome.append((True, exc))
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(grace)
        if thread.is_alive():
            for fifo in fifos:
                with contextlib.suppress(OSError):
                    os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            thread.join(grace)
            self.fail(what + ' blocked on a FIFO')
        failed, value = outcome[0]
        if failed:
            raise value
        return value


# ----------------------------------------------------------------------------------------------
# R1: which builds are qualified
# ----------------------------------------------------------------------------------------------
class SeriesGateTests(Case):
    def test_the_qualified_ubuntu_builds_pass_and_ask_only_read_only_questions(self):
        for build in UBUNTU:
            with self.subTest(build=build):
                engine, runner = self.model(build)
                w.RsyslogBuild(runner).static()
                self.assertTrue(runner.argv)
                self.assertTrue(all(read_only(argv, engine) for argv in runner.argv), runner.argv)
                self.assertEqual(engine.probes, 0, 'the static check never starts the behavior probe')

    def test_revision_matrix_with_the_refusal_each_row_must_give(self):
        series = 'reader rsyslog series or Ubuntu revision has not been qualified'
        for version, expected in (
                ('8.2312.0-3ubuntu9', None), ('8.2312.0-3ubuntu9.2', None), ('8.2312.0-3ubuntu9.5', None),
                ('8.2312.0-3ubuntu9.10', None), ('8.2312.0-3ubuntu10', None), ('8.2312.0-3ubuntu9.5.1', None),
                ('8.2312.0-3ubuntu9.2+local1', series), ('8.2312.0-3ubuntu9.2~ppa1', series),
                ('8.2312.0-3ubuntu9.2build1', series), ('8.2312.0-3', series), ('8.2312.0-3ubuntu', series),
                ('8.2312.0-0adiscon1noble1', series), ('8.2610.0-0adiscon1noble1', series),
                ('8.2512.0-1ubuntu1', series), ('8.2312.1-3ubuntu9', series), ('9.2312.0-3ubuntu9', series),
                ('1:8.2312.0-3ubuntu9', series)):
            with self.subTest(version=version):
                engine, runner = self.model()
                engine.version = version
                if expected is None:
                    w.RsyslogBuild(runner).static()
                else:
                    self.refused(expected, w.RsyslogBuild(runner).static)
                self.assertTrue(all(read_only(argv, engine) for argv in runner.argv),
                                'a refusal happens before any command that changes the host')
                self.assertEqual(engine.probes, 0)

    def test_the_real_adiscon_build_is_refused_by_the_series_gate(self):
        engine, runner = self.model(captures.ADISCON)
        self.refused('series or Ubuntu revision has not been qualified', w.RsyslogBuild(runner).static)
        self.assertTrue(all(read_only(argv, engine) for argv in runner.argv))
        self.assertEqual(engine.probes, 0)

    def test_package_state_matrix(self):
        facts = captures.build_facts(captures.qualification(NINE_TWO))
        judge = w.RsyslogBuild.judge
        judge(facts)
        held = captures.mutated(facts, lambda value: value['integrity']['packages']['rsyslog'].update(status='hi '))
        judge(held)  # installed and held: the hold the runbook asks for during a transaction
        for status in ('rc ', 'iU ', 'iF ', 'un ', 'ii'):
            with self.subTest(status=status):
                self.refused('not cleanly installed', judge, captures.mutated(
                    facts, lambda value: value['integrity']['packages']['rsyslog'].update(status=status)))
        self.refused('not cleanly installed', judge, captures.mutated(
            facts, lambda value: value['integrity']['packages'].pop('rsyslog')))
        for arch in ('arm64', 'all', 'i386'):
            with self.subTest(arch=arch):
                self.refused('architecture is not qualified', judge, captures.mutated(
                    facts, lambda value: value['integrity']['packages']['rsyslog'].update(arch=arch)))

    def test_the_banner_names_the_series_as_a_whole_token(self):
        facts = captures.build_facts(captures.qualification(NINE_TWO))
        self.assertRegex(facts['banner'], r'^rsyslogd\s+8\.2312\.0\s')
        for banner in ('rsyslogd  8.2610.0 (aka 2026.01.12) compiled with:', 'rsyslogd 18.2312.0 (aka x)',
                       'rsyslogd 8.2312.01 (aka x)', 'not rsyslogd 8.2312.0 (aka x)', ''):
            with self.subTest(banner=banner):
                self.refused('native software identity differs from qualification', w.RsyslogBuild.judge,
                             captures.mutated(facts, lambda value: value.update(banner=banner)))

    def test_queue_engine_and_transport_are_refused_before_the_build_is_looked_at(self):
        for baseline in (self.baseline(profile={'transport': 'relp'}), self.baseline(action={'queue.diskqueuetype': 'disk'}),
                         self.baseline(action={'queue.diskqueuetype': ''})):
            with self.subTest(baseline=baseline):
                reader, runner = self.reader()
                self.refused('queue engine has not been qualified', reader.qualify, baseline, 'disabled', True)
                self.assertEqual(runner.argv, [], 'no command ran for a transport or queue engine that is never qualified')

    def test_only_disabled_with_retained_data_and_enabled_have_an_identity(self):
        engine, runner = self.model()
        reader = w.Reader(types.SimpleNamespace(r=runner))
        self.refused('unknown reader baseline mode', reader.qualify, self.baseline(), 'never', True)
        self.assertEqual(runner.argv, [])


# ----------------------------------------------------------------------------------------------
# R2: package integrity of every governed file
# ----------------------------------------------------------------------------------------------
GOVERNED = {'rsyslog build': w.RsyslogBuild.GOVERNED, 'prestart members': w.ReaderPrestart.GOVERNED}


def real_verify(name):
    return wazuh_models.capture(name).splitlines()


def verify_case(prefix):
    cases = json.loads(wazuh_models.capture('dpkg-verify.cases.ubuntu2404.json'))['cases']
    return next(case for case in cases if case['case'].startswith(prefix))['results'][0]['stdout'].splitlines()


class IntegrityJudgeTests(Case):
    def facts(self, governed, build=NINE_TWO):
        return captures.integrity_facts(captures.qualification(build), governed)

    def test_every_captured_ubuntu_build_is_intact_for_both_governed_sets(self):
        for build in UBUNTU:
            for name, governed in GOVERNED.items():
                with self.subTest(build=build, governed=name):
                    w.PackageIntegrity.judge(self.facts(governed, build), governed)

    def test_the_governed_sets_are_what_the_captures_measured(self):
        q = captures.qualification(NINE_TWO)
        self.assertLessEqual(set(w.RsyslogBuild.GOVERNED) | set(w.ReaderPrestart.GOVERNED), set(q['integrity']))
        # the modules omfwd(tcp)/imfile load are the ones the capture mapped into the private rsyslogd
        mapped = set(q['probe']['maps_rsyslog_so_after_connect'])
        self.assertLessEqual(mapped, set(w.RsyslogBuild.MODULES))
        self.assertLessEqual(w.RsyslogProbe.REQUIRED, mapped)

    def test_one_fact_at_a_time_each_with_its_own_refusal(self):
        diverted = wazuh_models.capture('dpkg-query-S.diverted-by-third-party.ubuntu2404.rc0.txt')
        truename = wazuh_models.capture('dpkg-divert-truename.diverted-by-third-party.ubuntu2404.rc0.txt').strip()
        real_path = '/usr/sbin/rsyslogd'
        for name, governed in GOVERNED.items():
            for path, package in governed.items():
                other = 'dash' if package != 'dash' else 'apparmor'
                table = (
                    ('no owning package', lambda f: f['owners'].update({path: []}), 'not owned by an installed package'),
                    ('owned by another package', lambda f: f['owners'].update({path: [other + ': ' + path + '\n']}),
                     'owned by an unexpected package'),
                    ('also owned by another package', lambda f: f['owners'].update({path: [package + ', ' + other + ': ' + path + '\n']}),
                     'owned by an unexpected package'),
                    ('diversion line', lambda f: f['owners'].update({path: [diverted.replace(real_path, path)]}),
                     'diverted by another package'),
                    ('diverted truename', lambda f: f['truename'].update({path: truename.replace(real_path, path)}),
                     'diverted by another package'),
                    ('missing', lambda f: f['nodes'].update({path: None}), 'missing or has an unsafe type'),
                    ('symlink', lambda f: f['nodes'][path].update(regular=False), 'missing or has an unsafe type'),
                    ('other owner', lambda f: f['nodes'][path].update(uid=1000), 'missing or has an unsafe type'),
                    ('group writable', lambda f: f['nodes'][path].update(mode=0o775), 'missing or has an unsafe type'),
                    ('world writable', lambda f: f['nodes'][path].update(mode=0o757), 'missing or has an unsafe type'),
                    ('extra hard link', lambda f: f['nodes'][path].update(nlink=2), 'missing or has an unsafe type'),
                    ('no package checksum', lambda f: f['md5'][path].update(expected=None), 'has no package checksum'),
                    ('checksum differs', lambda f: f['md5'][path].update(actual='0' * 32), 'does not match its package checksum'),
                    ('unreadable', lambda f: f['md5'][path].update(actual=None), 'does not match its package checksum'),
                )
                for label, change, expected in table:
                    with self.subTest(governed=name, path=path, fact=label):
                        self.refused(expected, w.PackageIntegrity.judge,
                                     captures.mutated(self.facts(governed), change), governed)

    def test_package_state_is_judged_for_each_owning_package(self):
        for name, governed in GOVERNED.items():
            facts = self.facts(governed)
            for package in sorted(set(governed.values())):
                with self.subTest(governed=name, package=package):
                    self.refused('not cleanly installed', w.PackageIntegrity.judge, captures.mutated(
                        facts, lambda f: f['packages'][package].update(status='rc ')), governed)

    def test_real_dpkg_verify_output_refuses_exactly_the_governed_files(self):
        # The rows are the real texts dpkg --verify printed on Ubuntu 24.04 (dpkg 1.22.6); the verdict is
        # per governed set: a changed file is refused only for the set that governs it.
        rows = (
            ('clean', real_verify('dpkg-verify.clean.ubuntu2404.rc0.txt'), False, False),
            ('engine edited', real_verify('dpkg-verify.modified-nonconffile.ubuntu2404.rc0.txt'), True, False),
            ('engine replaced by a symlink to a modified copy', real_verify('dpkg-verify.symlink-to-modified-copy.ubuntu2404.rc0.txt'), True, False),
            ('engine replaced by a symlink to an identical copy', real_verify('dpkg-verify.symlink-to-identical-copy.ubuntu2404.rc0.txt'), True, False),
            ('usrmerge spelling of apparmor_parser', real_verify('dpkg-verify.usrmerge-alias.ubuntu2404.rc0.txt'), False, True),
            ('parser.conf edited', real_verify('dpkg-verify.modified-conffile.ubuntu2404.rc0.txt'), False, True),
            ('parser.conf missing', real_verify('dpkg-verify.missing-conffile.ubuntu2404.rc0.txt'), False, True),
            ('reload-apparmor-profile missing', real_verify('dpkg-verify.missing-nonconffile.ubuntu2404.rc0.txt'), False, True),
            ('imfile.so edited, same size', verify_case('modified-nonconffile-same-size'), True, False),
            ('dash edited', verify_case('modified-nonconffile (dash)'), False, True),
            ('reload-apparmor-profile edited', verify_case('modified-nonconffile (reload-apparmor-profile)'), False, True),
            # an operator-editable conffile of the same package that no transaction depends on
            ('rsyslogd AppArmor profile edited', verify_case('modified-conffile (rsyslogd AppArmor profile'), False, False),
            ('/etc/rsyslog.conf edited', ['??5?????? c /etc/rsyslog.conf'], False, False),
        )
        for label, lines, build_refused, prestart_refused in rows:
            for name, governed, refused in (('rsyslog build', w.RsyslogBuild.GOVERNED, build_refused),
                                            ('prestart members', w.ReaderPrestart.GOVERNED, prestart_refused)):
                with self.subTest(case=label, governed=name):
                    facts = captures.mutated(self.facts(governed), lambda f: f.update(verify=lines))
                    if refused:
                        self.refused('verification reports a governed file as changed', w.PackageIntegrity.judge, facts, governed)
                    else:
                        w.PackageIntegrity.judge(facts, governed)

    def test_verify_output_that_is_not_understood_is_refused(self):
        for line in ('dpkg: warning: cannot read /var/lib/dpkg/info/rsyslog.md5sums', 'missing', '??5?????? /', 'garbage'):
            with self.subTest(line=line):
                facts = captures.mutated(self.facts(w.RsyslogBuild.GOVERNED), lambda f: f.update(verify=[line]))
                self.refused('verification output is not understood', w.PackageIntegrity.judge, facts, w.RsyslogBuild.GOVERNED)

    def test_what_dpkg_verify_cannot_see_is_judged_from_the_file_itself(self):
        # Native captures: mode-only, owner-only and extra-hard-link changes print nothing under dpkg --verify,
        # so the refusal below comes from the file's own metadata, not from the verify text.
        for prefix, change in (('mode-only', lambda f: f['nodes'][ENGINE].update(mode=0o777)),
                               ('owner-only', lambda f: f['nodes'][ENGINE].update(uid=65534)),
                               ('extra-hard-link', lambda f: f['nodes'][ENGINE].update(nlink=2))):
            with self.subTest(case=prefix):
                self.assertEqual(verify_case(prefix), [], 'dpkg --verify printed nothing for this change')
                self.refused('missing or has an unsafe type', w.PackageIntegrity.judge,
                             captures.mutated(self.facts(w.RsyslogBuild.GOVERNED), change), w.RsyslogBuild.GOVERNED)

    def test_the_documented_limit_a_file_edited_together_with_its_checksum_list(self):
        # dpkg --verify is silent when the file and the md5sums list were edited together, and so is the
        # static judge: package evidence cannot prove this. The behavior probe is what bounds it.
        self.assertEqual(verify_case('file-and-md5sums-both-edited'), [])
        facts = captures.mutated(self.facts(w.RsyslogBuild.GOVERNED),
                                 lambda f: f['md5'][ENGINE].update(actual='1' * 32, expected='1' * 32))
        w.PackageIntegrity.judge(facts, w.RsyslogBuild.GOVERNED)

    def test_usrmerge_spellings(self):
        spellings = w.PackageIntegrity.spellings
        self.assertEqual(spellings('/usr/sbin/apparmor_parser'), ['/usr/sbin/apparmor_parser', '/sbin/apparmor_parser'])
        self.assertEqual(spellings('/usr/bin/dash'), ['/usr/bin/dash', '/bin/dash'])
        self.assertEqual(spellings('/etc/apparmor/parser.conf'), ['/etc/apparmor/parser.conf'])
        self.assertEqual(w.PackageIntegrity.merged('/sbin/apparmor_parser'), '/usr/sbin/apparmor_parser')
        self.assertEqual(w.PackageIntegrity.merged('/usr/sbin/aa-status'), '/usr/sbin/aa-status')
        # the real answers: dpkg lists apparmor_parser as /sbin/apparmor_parser, so only the second spelling is owned
        row = captures.qualification(NINE_TWO)['integrity']['/usr/sbin/apparmor_parser']['dpkg_query_S']
        self.assertEqual({name: item['rc'] for name, item in row.items()}, {'/usr/sbin/apparmor_parser': 1, '/sbin/apparmor_parser': 0})
        facts = self.facts(w.ReaderPrestart.GOVERNED)
        self.assertEqual(len(facts['owners']['/usr/sbin/apparmor_parser']), 1)
        w.PackageIntegrity.judge(facts, w.ReaderPrestart.GOVERNED)


class IntegrityCollectorTests(Case):
    """The collector over real private files: the checksum is computed from the file, independent of dpkg --verify."""

    def test_collector_asks_dpkg_each_question_once_per_governed_path(self):
        engine, runner = self.model()
        w.RsyslogBuild(runner).static()
        asked = [argv for argv in runner.argv if argv[0] != str(engine.engine)]
        for path in w.RsyslogBuild.GOVERNED:
            for spelling in w.PackageIntegrity.spellings(path):
                self.assertEqual(asked.count(['dpkg-query', '-S', spelling]), 1, spelling)
            self.assertEqual(asked.count(['dpkg-divert', '--truename', path]), 1, path)
        self.assertEqual(asked.count(['dpkg', '--verify', 'rsyslog']), 1)
        self.assertEqual(len([argv for argv in asked if argv[:2] == ['dpkg-query', '-W']]), 1, asked)

    def test_a_governed_file_edited_in_place_is_refused_even_when_dpkg_verify_is_silent(self):
        for path in w.RsyslogBuild.GOVERNED:
            with self.subTest(path=path):
                engine, runner = self.model()
                engine.private[path].write_bytes(b'edited in place')
                self.assertEqual(engine.verify, '', 'the modeled dpkg --verify is the captured clean one: silent')
                self.refused('does not match its package checksum', w.RsyslogBuild(runner).static)

    def test_checksum_list_missing_is_refused_not_skipped(self):
        engine, runner = self.model()
        (engine.info / 'rsyslog.md5sums').unlink()
        self.refused('has no package checksum', w.RsyslogBuild(runner).static)

    def test_file_node_faults_are_refused(self):
        for label, change, expected in (
                ('missing', lambda engine, path: engine.private[path].unlink(), 'missing or has an unsafe type'),
                ('group writable', lambda engine, path: engine.private[path].chmod(0o664), 'missing or has an unsafe type'),
                ('hard link', lambda engine, path: os.link(engine.private[path], engine.private[path].with_name('alias')),
                 'missing or has an unsafe type'),
                ('symlink', lambda engine, path: (engine.private[path].rename(engine.private[path].with_name('real')),
                                                  engine.private[path].symlink_to('real')), 'symlink')):
            for path in w.RsyslogBuild.GOVERNED:
                with self.subTest(fault=label, path=path):
                    engine, runner = self.model()
                    change(engine, path)
                    self.refused(expected, w.RsyslogBuild(runner).static)

    def test_a_file_owned_by_someone_else_is_refused(self):
        engine, runner = self.model()
        with mock.patch.object(w.PackageIntegrity, 'ROOT_UID', os.geteuid() + 1):
            self.refused('missing or has an unsafe type', w.RsyslogBuild(runner).static)

    def test_ownership_and_diversion_answers_are_used(self):
        engine, runner = self.model()
        engine.owners[ENGINE] = wazuh_models.capture('dpkg-query-S.diverted-by-third-party.ubuntu2404.rc0.txt')
        self.refused('diverted by another package', w.RsyslogBuild(runner).static)
        engine, runner = self.model()
        engine.truename[ENGINE] = ENGINE + '.distrib'
        self.refused('diverted by another package', w.RsyslogBuild(runner).static)

    def test_a_held_package_is_installed(self):
        engine, runner = self.model()
        raw = engine.q['packages']['rsyslog']['raw']
        self.assertIn('ii ', raw)
        engine.q['packages']['rsyslog']['raw'] = raw.replace('ii ', 'hi ')
        w.RsyslogBuild(runner).static()

    # --- a build is not executed before its package evidence is accepted (verify, then execute) ---------
    def executed(self, engine, runner):
        return [argv for argv in runner.argv if argv == [str(engine.engine), '-v']]

    def test_nothing_of_the_build_is_executed_before_its_package_evidence_is_accepted(self):
        def package_state(engine, status):
            engine.q['packages']['rsyslog']['raw'] = engine.q['packages']['rsyslog']['raw'].replace('ii ', status)
        faults = (
            ('rsyslogd edited in place', lambda engine: engine.engine.write_bytes(b'edited'), 'does not match its package checksum'),
            ('imfile.so edited in place', lambda engine: engine.module.write_bytes(b'edited'), 'does not match its package checksum'),
            ('rsyslogd group writable', lambda engine: engine.engine.chmod(0o775), 'missing or has an unsafe type'),
            ('rsyslogd replaced by a symlink', lambda engine: (engine.engine.rename(engine.engine.with_name('real')),
                                                             engine.engine.symlink_to('real')), 'symlink'),
            ('rsyslogd diverted by another package', lambda engine: engine.truename.update({ENGINE: ENGINE + '.distrib'}),
             'diverted by another package'),
            ('dpkg --verify reports rsyslogd', lambda engine: setattr(engine, 'verify', '??5?????? ' + ENGINE + '\n'),
             'reports a governed file as changed'),
            ('checksum list gone', lambda engine: (engine.info / 'rsyslog.md5sums').unlink(), 'has no package checksum'),
            ('revision not qualified', lambda engine: setattr(engine, 'version', '8.2610.0-0adiscon1noble1'),
             'series or Ubuntu revision has not been qualified'),
            ('package half configured', lambda engine: package_state(engine, 'iF '), 'not cleanly installed'),
        )
        for label, change, expected in faults:
            with self.subTest(fault=label):
                engine, runner = self.model()
                change(engine)
                self.refused(expected, w.RsyslogBuild(runner).static)
                self.assertTrue(runner.argv, 'the package questions were asked')
                self.assertEqual(self.executed(engine, runner), [], 'rsyslogd -v ran although the package evidence was refused')

    def test_the_banner_is_asked_last_and_once_and_is_still_judged(self):
        engine, runner = self.model()
        w.RsyslogBuild(runner).static()
        self.assertEqual(self.executed(engine, runner), [[str(engine.engine), '-v']])
        self.assertEqual(runner.argv[-1], [str(engine.engine), '-v'], 'every dpkg question comes before the execution')
        engine, runner = self.model()
        engine.banner = 'rsyslogd  8.2610.0 (aka 2026.01.12) compiled with:\n'
        self.refused('native software identity differs from qualification', w.RsyslogBuild(runner).static)
        self.assertEqual(runner.argv[-1], [str(engine.engine), '-v'], 'a banner fault is found after the evidence passed')
        engine, runner = self.model()
        engine.banner = ''
        self.refused('native software identity differs from qualification', w.RsyslogBuild(runner).static)

    # --- a conffile's package checksum is its Conffiles line, not an md5sums line (finding F1) ----------
    PARSER = '/etc/apparmor/parser.conf'
    CONFFILES = ['dpkg-query', '-W', '-f=${Conffiles}\n', 'apparmor']

    def prestart(self, build=NINE_TWO):
        engine = native_model.Rsyslog(self.temp(), build, prestart=True).enter(self)
        return engine, Commands(engine.run)

    def test_the_captured_database_keeps_the_conffile_checksum_only_in_the_conffiles_field(self):
        capture = captures.conffiles()
        stock = hashlib.md5(capture['parser_conf']['content'].encode(), usedforsecurity=False).hexdigest()
        self.assertEqual(stock, capture['parser_conf']['md5'])
        self.assertEqual(sorted(capture['builds']), sorted(UBUNTU))
        for build, record in capture['builds'].items():
            with self.subTest(build=build):
                self.assertFalse(record['parser_conf_in_apparmor_md5sums'])
                self.assertTrue(record['parser_conf_in_apparmor_conffiles_list'])
                self.assertNotIn('parser.conf', record['md5sums_files']['apparmor'])
                self.assertNotIn('etc/', record['md5sums_files']['apparmor'], 'no conffile is an md5sums member of apparmor')
                text = record['conffiles']['apparmor']['stdout']
                self.assertIn(' ' + self.PARSER + ' ' + stock + '\n', text, 'one leading space, path, md5')
                self.assertTrue(all(line.startswith(' ') and len(line.split()) == 2 for line in text.splitlines()))
                self.assertEqual(record['conffiles']['apparmor']['argv'], self.CONFFILES[:2] + [self.CONFFILES[2]] + ['apparmor'])
                self.assertEqual(record['conffiles']['dash']['stdout'], '\n', 'a package without conffiles answers an empty field')
                self.assertEqual({row['rc'] for row in record['conffiles'].values()}, {0})
                real = captures.qualification(build)['integrity'][self.PARSER]
                self.assertEqual((real['expected_md5'], real['expected_from']), (stock, 'dpkg-status-Conffiles:' + self.PARSER))

    def test_the_model_serves_parser_conf_only_through_conffiles_exactly_as_captured(self):
        for build in UBUNTU:
            with self.subTest(build=build):
                engine, runner = self.prestart(build)
                self.assertFalse(any(self.PARSER.lstrip('/') in path.read_text() for path in engine.info.glob('*.md5sums')))
                self.assertEqual(engine.conffiles('apparmor'), captures.conffiles()['builds'][build]['conffiles']['apparmor']['stdout'],
                                 'the real stock bytes make the captured line current: it is served verbatim')
                table = w.PackageIntegrity(runner).checksums({self.PARSER: 'apparmor'})
                self.assertEqual(table, {self.PARSER: captures.conffiles()['parser_conf']['md5']})

    def test_prestart_members_pass_and_only_the_conffile_package_is_asked_for_conffiles(self):
        for build in UBUNTU:
            with self.subTest(build=build):
                engine, runner = self.prestart(build)
                w.PackageIntegrity(runner).check(w.ReaderPrestart.GOVERNED)
                asked = [argv for argv in runner.argv if len(argv) > 2 and '${Conffiles}' in argv[2]]
                self.assertEqual(asked, [self.CONFFILES], 'Conffiles is asked once, for the one package that owns an /etc governed file')
                self.assertEqual(len([argv for argv in runner.argv if argv[:2] == ['dpkg-query', '-W'] and '${Conffiles}' not in argv[2]]), 3,
                                 'package state for rsyslog, dash and apparmor')

    def test_a_governed_set_without_an_etc_file_never_asks_for_conffiles(self):
        engine, runner = self.model()
        w.RsyslogBuild(runner).static()
        self.assertFalse([argv for argv in runner.argv if len(argv) > 2 and '${Conffiles}' in argv[2]])

    def test_conffile_checksum_triggers(self):
        capture = captures.conffiles()
        stock = capture['parser_conf']['md5']
        steps = {step['step'].split(':')[0]: step for step in capture['obsolete']['steps']}
        line = lambda text: next(item for item in text.splitlines() if item.endswith(' obsolete'))
        obsolete = line(steps['and the Conffiles field still lists it as obsolete']['stdout'])
        self.assertRegex(obsolete, r'^ /etc/pilot-probe/b\.conf [0-9a-f]{32} obsolete$')
        flagged = capture['flag_lines']['packagekit']['stdout'].splitlines()[0]
        self.assertEqual(flagged, ' /etc/dbus-1/system.d/org.freedesktop.PackageKit.conf newconffile remove-on-upgrade')

        def replaced(new):
            def change(engine):
                text = engine.conffiles_capture['apparmor']['stdout']
                engine.conffiles_capture['apparmor']['stdout'] = re.sub(r'^ ' + re.escape(self.PARSER) + r' [0-9a-f]{32}$', new, text, flags=re.M)
                self.assertNotEqual(engine.conffiles_capture['apparmor']['stdout'], text)
            return change

        def edited(engine):
            engine.private[self.PARSER].write_bytes(engine.private[self.PARSER].read_bytes() + b'# edited locally\n')
        no_line = lambda engine: engine.conffiles_capture['apparmor'].update(stdout=''.join(
            item for item in engine.conffiles_capture['apparmor']['stdout'].splitlines(keepends=True) if self.PARSER not in item))
        cases = (
            # the file is not what dpkg recorded: dpkg --verify is the modeled clean capture, the Conffiles md5 refuses it
            ('conffile edited in place', edited, 'does not match its package checksum'),
            # a package database that records another md5 for the file (the model serves the md5 it is told the package ships)
            ('Conffiles records another md5', lambda engine: engine.conffile_md5.update({self.PARSER: '0' * 32}),
             'does not match its package checksum'),
            ('no Conffiles line for the file', no_line, 'has no package checksum'),
            ('package unknown to dpkg-query', lambda engine: engine.conffiles_capture.pop('apparmor'), 'has no package checksum'),
            # real dpkg lines with a third token: the file is intact, md5 equal, and still no checksum of the installed package
            ('obsolete line, file intact', replaced(' ' + self.PARSER + ' ' + stock + obsolete[obsolete.index(' obsolete'):]), 'has no package checksum'),
            ('newconffile remove-on-upgrade line', replaced(' ' + self.PARSER + flagged[flagged.index(' newconffile'):]), 'has no package checksum'),
        )
        for label, change, expected in cases:
            with self.subTest(case=label):
                engine, runner = self.prestart()
                w.PackageIntegrity(runner).check(w.ReaderPrestart.GOVERNED)  # the same model passes unmodified
                engine, runner = self.prestart()
                change(engine)
                self.refused(expected, w.PackageIntegrity(runner).check, w.ReaderPrestart.GOVERNED)

    def test_an_obsolete_conffile_is_what_dpkg_cannot_see(self):
        # The real dpkg answers recorded for a conffile put back to the md5 its OBSOLETE line records: owned, not diverted,
        # dpkg --verify silent. Only the third token tells it is no longer part of the installed package.
        steps = {step['step']: step for step in captures.conffiles()['obsolete']['steps']}
        silent = steps['the file is put back to the md5 the obsolete line records: dpkg --verify is silent']
        self.assertEqual((silent['rc'], silent['stdout']), (0, ''))
        self.assertEqual(steps['and it is still owned']['stdout'], 'pilot-probe: /etc/pilot-probe/b.conf\n')
        self.assertIn(captures.conffiles()['obsolete']['reverted_md5'] + ' obsolete', steps['and the Conffiles field still lists it as obsolete']['stdout'])
        engine, runner = self.prestart()
        stock = captures.conffiles()['parser_conf']['md5']
        text = engine.conffiles_capture['apparmor']['stdout']
        engine.conffiles_capture['apparmor']['stdout'] = text.replace(' ' + self.PARSER + ' ' + stock + '\n', ' ' + self.PARSER + ' ' + stock + ' obsolete\n')
        self.assertEqual(engine.verify, '', 'dpkg --verify is silent for this file, as captured')
        self.refused('has no package checksum', w.PackageIntegrity(runner).check, w.ReaderPrestart.GOVERNED)
        self.assertEqual(w.PackageIntegrity(runner).checksums({self.PARSER: 'apparmor'}), {self.PARSER: None})


# ----------------------------------------------------------------------------------------------
# R3: the behavior probe's judgement
# ----------------------------------------------------------------------------------------------
class ProbeJudgeTests(Case):
    def observation(self, build=NINE_TWO):
        return captures.probe_observation(captures.qualification(build))

    def test_the_three_qualified_builds_replay_and_pass(self):
        for build in UBUNTU:
            with self.subTest(build=build):
                w.RsyslogProbe.judge(self.observation(build))

    def test_the_adiscon_8_2610_build_is_refused_on_its_cursor_schema(self):
        # Native capture of 8.2610.0: the cursor JSON carries extra keys NativeCursor refuses, and the queue
        # family is .da-engine + .segq/ (no .qi, no .0000000N).
        obs = self.observation(captures.ADISCON)
        self.assertTrue(obs['cursor']['error'], 'NativeCursor.json refused the real 8.2610 cursor text')
        self.refused('cursor is not the qualified native format', w.RsyslogProbe.judge, obs)
        self.assertTrue(any('segq' in name or 'da-engine' in name for name in obs['queue']['stopped']))
        queue_only = captures.mutated(self.observation(), lambda o: o['queue'].update(stopped=obs['queue']['stopped']))
        self.refused('queue is not the qualified classic file family', w.RsyslogProbe.judge, queue_only)

    def test_the_saveonshutdown_off_negative_control_is_refused(self):
        # The control breaks the persistence the oracle relies on; the oracle must see it fail.
        bundle = captures.controls()['negative_control_oracle']['probe']
        obs = captures.observation_of(bundle)
        self.refused('queue is not the qualified classic file family', w.RsyslogProbe.judge, obs)
        # and with the queue family restored, the very same run still fails its exactly-once oracle
        restored = captures.mutated(obs, lambda o: o['queue'].update(stopped=self.observation()['queue']['stopped']))
        self.refused('did not replay each queued message exactly once', w.RsyslogProbe.judge, restored)

    def test_one_observation_at_a_time_each_with_its_own_refusal(self):
        good = self.observation()
        nonce = good['nonces'][0]
        modules = sorted(w.RsyslogProbe.REQUIRED)
        table = (
            ('schema', lambda o: o.update(schema=2), 'observations are malformed'),
            ('config_rc not an int', lambda o: o.update(config_rc='0'), 'observations are malformed'),
            ('no residue block', lambda o: o.pop('residue'), 'observations are malformed'),
            ('no config residue item', lambda o: o['residue'].pop('config'), 'observations are malformed'),
            ('no directory residue item', lambda o: o['residue'].pop('directory'), 'observations are malformed'),
            ('no units residue item', lambda o: o['residue'].pop('units'), 'observations are malformed'),
            ('one start only', lambda o: o['starts'].pop(), 'observations are malformed'),
            ('config rejected', lambda o: o.update(config_rc=1), 'configuration was rejected'),
            ('other executable', lambda o: o['starts'][0].update(exe='/usr/local/sbin/rsyslogd'), 'unexpected executable'),
            ('not enforced', lambda o: o['starts'][1].update(mac='rsyslogd (complain)'), 'unexpected executable'),
            ('unconfined', lambda o: o['starts'][1].update(mac='unconfined'), 'unexpected executable'),
            ('foreign module', lambda o: o['starts'][1]['modules'].append('/tmp/omfoo.so'), 'modules other than'),
            ('unchecked rsyslog module', lambda o: o['starts'][0]['modules'].append(w.RsyslogBuild.DIRECTORY + 'ommysql.so'),
             'modules other than'),
            ('required module not loaded', lambda o: o['starts'][1].update(modules=modules[1:]), 'modules other than'),
            ('cursor never reached the end', lambda o: o['cursor'].update(reached=False), 'never reached a complete end position'),
            ('cursor not at the end', lambda o: o['cursor'].update(eof=False), 'cursor is not the qualified native format'),
            ('cursor refused by NativeCursor', lambda o: o['cursor'].update(error='unsupported native cursor schema/types'),
             'cursor is not the qualified native format'),
            ('no cursor value', lambda o: o['cursor'].update(value=None), 'cursor is not the qualified native format'),
            ('no cursor file', lambda o: o['cursor'].update(names=[]), 'cursor name is not the qualified native identifier'),
            ('two cursor files', lambda o: o['cursor']['names'].append('imfile-state:1:00'), 'cursor name'),
            ('other cursor name', lambda o: o['cursor'].update(names=['imfile-state:1:00']), 'cursor name'),
            ('queue is one file', lambda o: o['queue']['stopped'].pop('wazuh_alerts.00000001'), 'classic file family'),
            ('no .qi', lambda o: o['queue']['stopped'].pop('wazuh_alerts.qi'), 'classic file family'),
            ('.da-engine present', lambda o: o['queue']['stopped'].update({'wazuh_alerts.da-engine': {'kind': 'file', 'head': ''}}),
             'classic file family'),
            ('.segq directory', lambda o: o['queue']['stopped'].update({'wazuh_alerts.segq': {'kind': 'dir', 'head': ''}}),
             'classic file family'),
            ('queue file is a directory', lambda o: o['queue']['stopped']['wazuh_alerts.00000001'].update(kind='dir'),
             'classic file family'),
            ('wrong .qi header', lambda o: o['queue']['stopped']['wazuh_alerts.qi'].update(head='<OPB:1:qqueue:2:'),
             'classic file family'),
            ('cursor moved across the restart', lambda o: o['cursor']['digests'].update(drained='0' * 64), 'changed its cursor'),
            ('nonce not delivered', lambda o: o['received'].update({nonce: 0}), 'exactly once'),
            ('nonce delivered twice', lambda o: o['received'].update({nonce: 2}), 'exactly once'),
            ('unexpected nonce', lambda o: o['received'].update(extra=1), 'exactly once'),
            ('nonce missing from the table', lambda o: o['received'].pop(nonce), 'exactly once'),
            ('extra lines', lambda o: o.update(received_lines=o['received_lines'] + 1), 'exactly once'),
            ('queue not drained', lambda o: o['queue']['drained'].update({'wazuh_alerts.qi': {'kind': 'file', 'head': ''}}),
             'left queue files'),
            ('directory left behind', lambda o: o['residue'].update(directory=True), 'residue could not be removed'),
            ('configuration directory left behind', lambda o: o['residue'].update(config=True), 'residue could not be removed'),
            ('unit left behind', lambda o: o['residue'].update(units='pilot-wazuh-probe-x-1.service loaded active'),
             'residue could not be removed'),
        )
        for label, change, expected in table:
            with self.subTest(observation=label):
                self.refused(expected, w.RsyslogProbe.judge, captures.mutated(good, change))

    def test_the_capture_adapter_is_faithful_to_the_capture(self):
        q = captures.qualification(NINE_TWO)
        obs = captures.probe_observation(q)
        self.assertEqual(len(obs['nonces']), q['probe']['replay']['nonces'])
        self.assertEqual(set(obs['received'].values()), {1})
        self.assertEqual(obs['cursor']['digests']['stopped'], obs['cursor']['digests']['drained'])
        self.assertEqual(obs['cursor']['names'], [obs['cursor']['expected']])
        self.assertEqual(sorted(obs['queue']['stopped']), ['wazuh_alerts.00000001', 'wazuh_alerts.qi'])
        self.assertEqual(obs['queue']['drained'], {})


# ----------------------------------------------------------------------------------------------
# R6: the probe runs the production reader's configuration
# ----------------------------------------------------------------------------------------------
PAIR = re.compile(r'([A-Za-z.]+)="([^"]*)"')


def block(text, call):
    start = text.index(call + '(')
    return PAIR.findall(text[start:text.index(')', start)])


@functools.lru_cache(maxsize=None)
def production(transport='tcp', engine='auto'):
    """The reader configuration the real task renders: the production copy task, run by real Ansible with only
    its destination moved into a temporary directory (and the root owner dropped, which this user cannot set)."""
    tasks = yaml.safe_load((existing.REPO / 'playbooks/apply/tasks/wazuh-alert-forward.yml').read_text())
    task = copy.deepcopy(next(item for item in tasks if item.get('name', '').startswith('Wazuh: render the isolated imfile reader')))
    with tempfile.TemporaryDirectory(prefix='wazuh-forward-render-') as temporary:
        root = Path(temporary)
        arguments = task['ansible.builtin.copy']
        arguments.update(dest=str(root / 'rendered.conf'), mode='0600')
        arguments.pop('owner'), arguments.pop('group')
        play = root / 'play.yml'
        play.write_text(yaml.safe_dump([{
            'hosts': 'localhost', 'connection': 'local', 'gather_facts': False,
            'vars': {'siem_forwarding_enabled': True, 'siem_forward_transport': transport, 'siem_forward_queue_engine': engine,
                     'siem_forward_port': 514, 'siem_relp_port': 2514, 'siem_relp_server_name': 'receiver.example.test',
                     'wazuh_logs_source': '/source'},
            'tasks': [task]}], sort_keys=False))
        run = subprocess.run(['ansible-playbook', '-i', 'localhost,', str(play)], cwd=existing.REPO, capture_output=True,
                             text=True, timeout=150,
                             env=dict(os.environ, ANSIBLE_CONFIG=str(existing.REPO / 'ansible.cfg'), ANSIBLE_CACHE_PLUGIN='memory',
                                      ANSIBLE_LOCAL_TEMP=str(root / 'local'), ANSIBLE_REMOTE_TEMP=str(root / 'remote'),
                                      ANSIBLE_NOCOLOR='1', PYTHONDONTWRITEBYTECODE='1'))
        if run.returncode != 0:
            raise AssertionError('the production reader task did not render: ' + run.stdout + run.stderr)
        return (root / 'rendered.conf').read_text()


def drift(reference, probe, reference_directory, probe_directory):
    """What differs between two renderings of the reader configuration, with each side's own private
    values (spool directory, target and port, the watched file) put aside."""
    def normal(text, directory):
        action = [(name, value) for name, value in block(text, 'action') if name not in ('target', 'port')]
        entry = [(name, value) for name, value in block(text, 'input') if name != 'File']
        module = [(name, value) for name, value in block(text, 'module') if name != 'statefile.directory']
        action = [(name, 'SPOOL' if value == directory else value) for name, value in action]
        return {'module': module, 'action': action, 'input': entry,
                'ruleset': re.findall(r'ruleset\(name="([^"]+)"\)', text), 'stop': bool(re.search(r'^\s*stop\s*$', text, re.M)),
                'file': dict(block(text, 'input')).get('File', '').rsplit('/alerts/', 1)[-1],
                'state': dict(block(text, 'module')).get('statefile.directory', '').rsplit('/', 1)[-1]}
    left, right = normal(reference, reference_directory), normal(probe, probe_directory)
    return ['%s: %s != %s' % (key, left[key], right[key]) for key in left if left[key] != right[key]]


class ProbeConfigMatchesProductionTests(Case):
    DIRECTORY = '/var/spool/rsyslog/pilot-wazuh-probe-0123abcd'

    def rendered(self):
        return w.RsyslogProbe.config(self.DIRECTORY, 40001)

    def test_the_probe_configuration_is_the_production_reader_with_private_paths(self):
        reference = production('tcp', 'auto')
        self.assertEqual(drift(reference, self.rendered(), '/var/spool/rsyslog/pilot-wazuh', self.DIRECTORY), [])
        self.assertIn('queue.spoolDirectory="' + self.DIRECTORY + '"', self.rendered())
        self.assertNotIn('/var/spool/rsyslog/pilot-wazuh"', self.rendered())

    def test_the_probe_configuration_is_the_one_proven_on_the_captured_builds(self):
        for build in UBUNTU:
            captured = captures.qualification(build)['probe']['method']['conf']
            directory = re.search(r'\$WorkDirectory (\S+)', captured).group(1)
            port = int(re.search(r'port="(\d+)"', captured).group(1))
            with self.subTest(build=build):
                produced = w.RsyslogProbe.config(directory, port)
                for call in ('module', 'action', 'input'):
                    self.assertEqual(block(produced, call), block(captured, call), call)
                self.assertEqual([line for line in produced.splitlines() if line.startswith('$')],
                                 [line for line in captured.splitlines() if line.startswith('$')])

    def test_the_probe_unit_has_the_properties_the_probe_was_proven_with(self):
        description = captures.qualification(NINE_TWO)['probe']['method']['description']
        self.assertEqual(tuple(re.findall(r'-p ([A-Za-z]+=[A-Za-z0-9-]+)', description)), w.RsyslogProbe.PROPERTIES)
        self.assertIn('RuntimeMaxSec=300', w.RsyslogProbe.PROPERTIES)

    def test_drift_on_either_side_is_detected(self):
        reference = production('tcp', 'auto')
        production_text = lambda old, new: reference.replace(old, new)
        for label, text in (
                ('a production queue attribute changed', production_text('queue.size="10000"', 'queue.size="20000"')),
                ('a production attribute added', production_text('queue.saveOnShutdown="on"', 'queue.saveOnShutdown="on" queue.dequeueBatchSize="1"')),
                ('a production input attribute changed', production_text('freshStartTail="off"', 'freshStartTail="on"')),
                ('production ruleset renamed', production_text('pilotWazuhForward', 'otherRuleset')),
                ('production action no longer ends the ruleset', production_text('  stop\n', ''))):
            with self.subTest(side='production', drift=label):
                self.assertNotEqual(drift(text, self.rendered(), '/var/spool/rsyslog/pilot-wazuh', self.DIRECTORY), [])
        for label, patched in (
                ('probe queue attribute changed', mock.patch.object(w.RsyslogProbe, 'ACTION', tuple(
                    (name, 'off' if name == 'queue.saveOnShutdown' else value) for name, value in w.RsyslogProbe.ACTION))),
                ('probe action attribute dropped', mock.patch.object(w.RsyslogProbe, 'ACTION', tuple(
                    item for item in w.RsyslogProbe.ACTION if item[0] != 'ResendLastMSGOnReconnect'))),
                ('probe input attribute changed', mock.patch.object(w.ReaderInputProfile, 'INPUT', tuple(
                    (name, 'info2' if name == 'Severity' else value) for name, value in w.ReaderInputProfile.INPUT)))):
            with self.subTest(side='probe', drift=label), patched:
                self.assertNotEqual(drift(production('tcp', 'auto'), self.rendered(), '/var/spool/rsyslog/pilot-wazuh', self.DIRECTORY), [])

    def test_the_input_attributes_are_the_ones_the_reader_profile_qualifies(self):
        # ReaderInputProfile.qualify judges the observed input against input_attrs; the probe uses the same table.
        expected = w.ReaderInputProfile.input_attrs('/source/alerts/alerts.json')
        entry = dict(block(production('tcp', 'auto'), 'input'))
        self.assertEqual({name.lower(): value for name, value in entry.items()}, expected)
        self.assertEqual({name.lower(): value for name, value in w.ReaderInputProfile.INPUT},
                         {name: value for name, value in expected.items() if name not in ('type', 'file')})


# ----------------------------------------------------------------------------------------------
# R4 and R8: the probe driver against a modeled host
# ----------------------------------------------------------------------------------------------
class Host:
    """systemd-run, systemctl and the private rsyslogd the probe starts, over a real directory, real
    sockets and a redirected /proc. The daemon's observable behavior follows the captures (the cursor
    file text and name, the .qi + .0000000N queue family saved at SIGTERM, a replay of the saved queue
    after the restart, the queue files removed once drained). Knobs make it misbehave, including what the
    unprivileged account the daemon drops to can do to the files the probe reads as root (cursor_hostile,
    state_link, queue_hostile: a symlink to a file outside the spool, a FIFO, a directory, an oversize file)
    and a systemctl that fails (fail_stop, fail_reset, fail_listing).

    Ownership is modeled, not performed: the tests do not run as root, so chown is recorded per inode and
    the stat family reports the recorded owner (the account the daemon drops to is a uid that is nobody the
    tests run as; what root creates belongs to the effective user, which stands for root). The syslog account
    owns the spool and whatever it is given or makes; the daemon can write only where that account is the
    owner. Everything the coordinator does as root is observable through ``watch`` (Watch below)."""
    MODULES = tuple(w.RsyslogBuild.DIRECTORY + name for name in ('imfile.so', 'lmnet.so', 'lmnetstrms.so', 'lmtcpclt.so'))
    SYSLOG = types.SimpleNamespace(pw_uid=4242, gr_gid=4243)

    def __init__(self, case, root, canonical=True):
        self.root = root
        self.spool, self.proc, self.outside = root / 'spool', root / 'proc', root / 'outside'
        self.config_root = root / 'etc-rsyslog.d'
        self.spool.mkdir(mode=0o700)
        self.config_root.mkdir(mode=0o755)
        self.proc.mkdir()
        self.outside.mkdir()
        self.listings, self.released = 0, []
        self.units, self.starts, self.chowns, self.knobs, self.occupied = {}, [], [], {}, []
        self.owners, self.reads, self.phase, self.modeling, self.watch, self.pending_dir_fd, self.moved = {}, [], 0, 0, None, None, 0
        self.sources, self.handed = [], None
        self.pid = 4000
        self.real, self.pinned = REAL, []
        for patched in (
                mock.patch.object(w.RsyslogProbe, 'ROOT', self.spool), mock.patch.object(w.RsyslogProbe, 'PROC', self.proc),
                # create=True: the same harness runs against the code before the configuration moved out of the spool
                mock.patch.object(w.RsyslogProbe, 'CONFIG_ROOT', self.config_root, create=True),
                mock.patch.object(w.RsyslogProbe, 'CONFIG_ANCHOR', root, create=True),
                mock.patch.object(w.RsyslogProbe, 'POLL', 0.01), mock.patch.object(w.RsyslogProbe, 'SETTLE', 0.0),
                mock.patch.object(w.RsyslogProbe, 'DUPLICATES', 0.3), mock.patch.object(w.RsyslogProbe, 'CURSOR_DEADLINE', 1.0),
                mock.patch.object(w.RsyslogProbe, 'DELIVERY_DEADLINE', 2.0), mock.patch.object(w.RsyslogProbe, 'START_DEADLINE', 0.5),
                mock.patch.object(w.pwd, 'getpwnam', return_value=self.SYSLOG), mock.patch.object(w.grp, 'getgrnam', return_value=self.SYSLOG),
                mock.patch.object(w.os, 'stat', self.stat), mock.patch.object(w.os, 'lstat', self.lstat),
                mock.patch.object(w.os, 'fstat', self.fstat), mock.patch.object(w.os, 'open', self.open),
                mock.patch.object(w.os, 'chown', self.chown), mock.patch.object(w.os, 'fchown', self.fchown)):
            case.enterContext(patched)
        if canonical:
            case.enterContext(mock.patch.object(w, 'canonical', lambda value: Path(value)))
        # /var/spool/rsyslog belongs to the account the daemon drops to: it can rename or replace any name in it
        self.own(self.real.lstat(self.spool), self.SYSLOG.pw_uid, self.SYSLOG.gr_gid, named=(str(self.spool), None))
        self.decoys = self.make_decoys()
        case.addCleanup(self.close)

    def close(self):
        for unit in list(self.units):
            self.stop_unit(unit)
        for server in self.occupied:
            server.close()
        for fd in self.pinned:
            os.close(fd)

    # --- ownership: what chown does and what the stat family reports ---------------------------
    def overlay(self, info):
        owner = self.owners.get((info.st_dev, info.st_ino))
        if owner is None:
            return info
        kind, (visible, hidden) = info.__reduce__()
        values = list(visible)
        values[4], values[5] = owner
        return kind(values, hidden)

    def step(self, event, path, **options):
        if self.watch is not None:
            self.watch.wrapped(event, path, **options)

    def stat(self, path, *, dir_fd=None, follow_symlinks=True):
        self.step('stat', path, dir_fd=dir_fd, follows=follow_symlinks)
        return self.overlay(self.real.stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks))

    def lstat(self, path, *, dir_fd=None):
        self.step('stat', path, dir_fd=dir_fd, follows=False)
        return self.overlay(self.real.lstat(path, dir_fd=dir_fd))

    def fstat(self, fd):
        self.step('stat', fd)
        return self.overlay(self.real.fstat(fd))

    def open(self, path, flags, mode=0o777, *, dir_fd=None):
        self.pending_dir_fd = dir_fd
        try:
            return self.real.open(path, flags, mode, dir_fd=dir_fd)
        finally:
            self.pending_dir_fd = None

    def chown(self, path, uid, gid, *, dir_fd=None, follow_symlinks=True):
        self.step('os.chown', path, dir_fd=dir_fd, follows=follow_symlinks, write=True, owner=(uid, gid))
        info = self.real.stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        self.record_owner(info, uid, gid, path, dir_fd)

    def fchown(self, fd, uid, gid):
        self.step('os.chown', fd, write=True, owner=(uid, gid))
        info = self.real.fstat(fd)
        where = Path(os.readlink('/proc/self/fd/%d' % fd))
        if (stat.S_ISDIR(info.st_mode) and where.name.startswith(w.RsyslogProbe.PREFIX)
                and os.path.realpath(where.parent) == os.path.realpath(self.spool)):
            self.handed = self.tree_modes(where)  # what the private directory held, as it was when it was given away
        self.record_owner(info, uid, gid, fd, None)

    def tree_modes(self, directory):
        """{name relative to ``directory``: (reported owner, permission bits)} for it and everything below it."""
        rows = {}
        for path in (directory, *sorted(directory.rglob('*'))):
            info = self.overlay(self.real.lstat(path))
            rows[str(path.relative_to(directory))] = (info.st_uid, stat.S_IMODE(info.st_mode))
        return rows

    def record_owner(self, info, uid, gid, path, dir_fd):
        self.own(info, uid, gid, path if isinstance(path, int) else None, None if isinstance(path, int) else (path, dir_fd))
        where = os.readlink('/proc/self/fd/%d' % path) if isinstance(path, int) else os.path.join(
            os.readlink('/proc/self/fd/%d' % dir_fd) if dir_fd is not None else os.getcwd(), os.fsdecode(path))
        self.chowns.append((Path(where), uid, gid))

    def own(self, info, uid, gid, fd=None, named=None):
        """Record the owner of an inode and keep the inode allocated until the host is closed: a deleted object's
        number must not be reused by a new one, which would inherit the recorded owner."""
        self.owners[(info.st_dev, info.st_ino)] = (uid, gid)
        if fd is not None:
            self.pinned.append(os.dup(fd))
        else:
            path, dir_fd = named
            self.pinned.append(self.real.open(path, os.O_PATH, dir_fd=dir_fd))

    def owner_of(self, path):
        """The uid the stat family reports for ``path`` (symlinks followed): the syslog account's, or the effective user's."""
        return self.stat(path).st_uid

    def syslog_owns(self, path):
        try:
            return self.owner_of(path) == self.SYSLOG.pw_uid
        except OSError:
            return False

    def make_decoys(self):
        """Objects outside the spool that only root could change: what a replaced name is made to point at.

        victim: a file with a known content, mode 0600. tree: a probe-shaped directory. emptydir: an empty
        directory, mode 0700, owned by what the stat family reports as root, the one thing a pinned probe directory
        check cannot tell from the real one by its owner, mode or content."""
        victim = self.outside / 'victim'
        victim.write_bytes(b'root only: ' + os.urandom(8).hex().encode())
        victim.chmod(0o600)
        tree = self.outside / 'tree'
        (tree / 'state').mkdir(parents=True)
        (tree / 'src/alerts').mkdir(parents=True)
        (tree / 'src/alerts/alerts.json').write_bytes(b'decoy source\n')
        (tree / ('sentinel-' + os.urandom(4).hex())).write_bytes(b'decoy')
        empty = self.outside / 'emptydir'
        empty.mkdir(mode=0o700)
        empty.chmod(0o700)
        return types.SimpleNamespace(victim=victim, tree=tree, empty=empty)

    def snapshot(self):
        """What the decoys are: every name below outside with its type, mode, size, content digest and reported owner."""
        rows = {}
        for path in sorted([self.outside, *self.outside.rglob('*')]):
            info = self.stat(path, follow_symlinks=False)
            digest = hashlib.sha256(path.read_bytes()).hexdigest() if stat.S_ISREG(info.st_mode) else ''
            rows[str(path.relative_to(self.outside))] = (stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode), info.st_size,
                                                         digest, info.st_uid, info.st_gid)
        return rows

    # --- the runner interface -------------------------------------------------------------
    def __call__(self, argv):
        self.modeling += 1
        try:
            return self.answer(argv)
        finally:
            self.modeling -= 1

    def read_config(self, config):
        """What rsyslogd reads when it is given -f: the file the name leads to, links followed, recorded."""
        if self.watch is not None:
            self.watch.configuration(config)
        text = Path(config).read_text()
        self.reads.append((str(config), text))
        return text

    def answer(self, argv):
        done = lambda code=0, text='': subprocess.CompletedProcess(argv, code, text, '')
        if '-N1' in argv and Path(argv[0]).name != 'systemd-run':
            text = self.read_config(argv[argv.index('-f') + 1])
            if self.knobs.get('occupy_port'):
                server = socket.socket()
                server.bind(('127.0.0.1', int(re.search(r'port="(\d+)"', text).group(1))))
                server.listen(1)
                self.occupied.append(server)
            return done(self.knobs.get('config_rc', 0))
        if argv[0] == 'systemd-run':
            result = self.run_unit(argv, done)
            self.phase += 1
            return result
        if argv[0] != 'systemctl':
            return None
        if argv[1] == 'list-units':
            self.listings += 1
            if self.knobs.get('fail_listing') == self.listings:
                return done(1)
            return done(0, ''.join('%s.service loaded %s running Transient\n' % (name, 'active' if state['active'] else 'activating')
                                   for name, state in sorted(self.units.items())
                                   if re.fullmatch(argv[-1].replace('*', '.*'), name + '.service')))
        unit = argv[2].removesuffix('.service')
        if argv[1] == 'stop' and unit.rsplit('-', 1)[1] in self.knobs.get('fail_stop', ()):
            return done(1)
        if argv[1] == 'reset-failed' and unit.rsplit('-', 1)[1] in self.knobs.get('fail_reset', ()):
            return done(4)  # outside what the probe accepts: Commands refuses it as Runner.run does
        if argv[1] == 'show':
            state = self.units.get(unit)
            running = bool(state and state['active'])
            return done(0, 'ActiveState=%s\nMainPID=%d\n' % ('active' if running else 'inactive', state['pid'] if running else 0))
        if argv[1] in ('stop', 'reset-failed'):
            if unit not in self.units:
                return done(5)
            if argv[1] == 'stop':
                self.stop_unit(unit)
                self.phase += 1
            return done(0)
        return None

    def run_unit(self, argv, done):
        unit = argv[argv.index('--unit') + 1]
        command = argv[argv.index(str(ENGINE)):]
        config = Path(command[command.index('-f') + 1])
        self.starts.append({'unit': unit, 'argv': command, 'systemd_run': argv, 'config': '',
                            'properties': [argv[index + 1] for index, value in enumerate(argv) if value == '-p']})
        if self.knobs.get('interrupt_start') == len(self.starts):
            raise Interrupted()
        if self.knobs.get('fail_start') == len(self.starts):
            return done(1)
        self.start_unit(unit, config)
        self.starts[-1]['config'] = self.reads[-1][1]
        return done()

    # --- the daemon -----------------------------------------------------------------------
    def start_unit(self, unit, config):
        text = self.read_config(config)
        self.pid += 1
        state = {'pid': self.pid, 'active': not self.knobs.get('never_active'), 'directory': None, 'port': 0,
                 'stop': threading.Event(), 'thread': None, 'messages': [], 'replay': False, 'config': text}
        self.units[unit] = state
        try:
            directory = Path(re.search(r'^\$WorkDirectory (\S+)$', text, re.M).group(1))
            source = Path(re.search(r'\bFile="([^"]+)"', text).group(1))
            state.update(directory=directory, port=int(re.search(r'port="(\d+)"', text).group(1)))
            # the daemon runs as the syslog account: it can work only in a directory that account owns
            if not self.syslog_owns(directory):
                raise OSError('the work directory is not writable by the account the daemon dropped to')
            if not state['active']:
                return
            if (directory / 'wazuh_alerts.qi').exists():
                self.make_proc(state['pid'])
                state['replay'] = True
                state['messages'] = self.saved(directory)
                state['thread'] = threading.Thread(target=self.deliver, args=(state,), daemon=True)
                state['thread'].start()
                return
            info = source.stat()
            data = source.read_bytes()
            self.sources.append({'ino': info.st_ino, 'size': len(data), 'head': data[:512]})
        except (AttributeError, OSError):
            state['active'] = False  # the daemon exited at startup
            return
        self.make_proc(state['pid'])
        state['messages'] = data.decode().splitlines()
        if not self.knobs.get('no_cursor'):
            offset = self.knobs.get('cursor_offset', len(data))
            name = 'imfile-state:%d:%s' % (info.st_ino, w.imfile_id(data[:512]))
            cursor = directory / 'state' / name
            cursor.write_text('{ "filename": %s, "prev_was_nl": 0, "curr_offs": %d, "strt_offs": %d }' % (
                json.dumps(str(source)).replace('/', '\\/'), offset, offset))
            cursor.chmod(0o600)
            when, kind = self.knobs.get('cursor_hostile', (None, None))
            if when == 'start':
                self.hostile(cursor, kind)
            if self.knobs.get('state_link'):
                moved = self.outside / 'state'
                (directory / 'state').rename(moved)
                (directory / 'state').symlink_to(moved)

    def hostile(self, path, kind):
        """What the account the daemon drops to can make of a name in its own directory, which the probe reads as root.

        A symlink points at a copy outside the spool that holds exactly what the probe expects to find, so
        a reader that follows it would be satisfied."""
        data = path.read_bytes() if path.exists() else b''
        path.unlink(missing_ok=True)
        if kind == 'symlink':
            target = self.outside / ('copy-of-' + path.name)
            target.write_bytes(data)
            path.symlink_to(target)
        elif kind == 'fifo':
            os.mkfifo(path)
        elif kind == 'directory':
            path.mkdir()
        elif kind == 'oversize':
            path.write_bytes(data + b' ' * (w.NativeCursor.LIMIT + 1))
        elif kind == 'deep':  # under the size limit, deeper than the JSON parser's recursion allows
            path.write_bytes(b'[' * 100000)
        elif kind == 'deepobject':
            path.write_bytes(b'{"a":' * 100000)
        else:
            raise AssertionError(kind)

    def assault(self, path, kind, directory=False, aim=None):
        """The syslog account replaces the name ``path`` (which it controls: the directory holding it is the
        spool or belongs to that account) with a link to something outside, a FIFO, or an object of its own.

        What was there is moved aside under another name (root's non-empty directory cannot be deleted by that
        account, only renamed). ``aim`` names the decoy a link points at; by default a directory name points at
        the probe-shaped tree and a file name at the victim."""
        path = Path(path)
        if path.is_symlink() or path.exists():
            self.moved += 1
            directory = directory or (path.is_dir() and not path.is_symlink())
            path.rename(path.with_name('moved-%d' % self.moved))
        if kind == 'link':
            path.symlink_to(aim or (self.decoys.tree if directory else self.decoys.victim))
        elif kind == 'fifo':
            os.mkfifo(path)
        elif kind == 'own':
            if directory:
                path.mkdir()
                (path / 'attacker').write_bytes(b'the syslog account was here')
            else:
                path.write_bytes(self.attacker_text)
            self.own(self.real.lstat(path), self.SYSLOG.pw_uid, self.SYSLOG.gr_gid, named=(str(path), None))
        else:
            raise AssertionError(kind)

    attacker_text = b'# an attacker configuration\nmodule(load="omprog")\n'

    @contextlib.contextmanager
    def watchdog(self, grace=3.0):
        """A reader that opens a FIFO without O_NONBLOCK waits for a writer for ever, and a writer for a reader. After
        ``grace`` seconds be the other end, so that a regression fails the test it breaks instead of hanging the suite,
        and say so: the probe must never have been waiting on a FIFO at all (a correct read returns at once)."""
        done, seen = threading.Event(), {}
        main = threading.main_thread().native_id

        def waiting():  # the coordinator's thread sits in the kernel's FIFO open (Linux: wchan wait_for_partner)
            try:
                return Path('/proc/self/task/%d/wchan' % main).read_text() == 'wait_for_partner'
            except OSError:
                return False

        def release():
            since = None
            while not done.is_set():
                try:
                    now = time.monotonic()
                    since = (since or now) if waiting() else None
                    for path in self.spool.rglob('*'):
                        if not stat.S_ISFIFO(path.lstat().st_mode):
                            continue
                        if now - seen.setdefault(path, now) > grace:
                            with contextlib.suppress(OSError):  # ENXIO: nobody waits for a writer here
                                os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))  # a blocked reader gets its writer
                                self.released.append(path.name)
                                continue
                        if since is not None and now - since > grace:
                            with contextlib.suppress(OSError):
                                os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK))  # a blocked writer gets its reader
                                self.released.append(path.name)
                except OSError:
                    pass
                time.sleep(0.02)
        thread = threading.Thread(target=release, daemon=True)
        thread.start()
        try:
            yield
        finally:
            done.set()
            thread.join(5)
        self.released_check()

    def released_check(self):
        if self.released:
            raise AssertionError('the probe was blocked reading a FIFO: ' + repr(self.released))

    def make_proc(self, pid):
        folder = self.proc / str(pid)
        (folder / 'attr').mkdir(parents=True)
        os.symlink(self.knobs.get('exe', str(ENGINE)), folder / 'exe')
        (folder / 'attr/current').write_text(self.knobs.get('mac', 'rsyslogd (enforce)') + '\n')
        rows = ['7f0000000000-7f0000001000 r-xp 00000000 fd:01 6446 /usr/lib/x86_64-linux-gnu/libc.so.6']
        rows += ['7f0000010000-7f0000011000 r-xp 00000000 fd:01 6447 ' + name for name in self.knobs.get('modules', self.MODULES)]
        (folder / 'maps').write_text('\n'.join(rows) + '\n')

    @staticmethod
    def saved(directory):
        # the daemon reads its own queue file: a file that is not a regular one is a daemon that cannot start, not one that waits
        fd = os.open(directory / 'wazuh_alerts.00000001', os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise OSError('the saved queue is not a regular file')
            text = stream.read().decode()
        return [text[match.end():match.end() + int(match.group(1))] for match in re.finditer(r'\+pszRawMsg:1:(\d+):', text)]

    def deliver(self, state):
        if self.knobs.get('no_delivery'):
            return
        connection, deadline = None, time.monotonic() + 10
        while connection is None and not state['stop'].is_set() and time.monotonic() < deadline:
            try:
                connection = socket.create_connection(('127.0.0.1', state['port']), timeout=1)
            except OSError:
                time.sleep(0.02)
        if connection is None:
            return
        with connection:
            for message in state['messages']:
                for _ in range(2 if self.knobs.get('duplicate') else 1):
                    connection.sendall((message + '\n').encode())
            if self.knobs.get('flood'):  # more bytes than a correct daemon has to send
                with contextlib.suppress(OSError):  # the receiver closes the connection once it has had enough
                    connection.sendall(b'z' * (w.RsyslogProbe.RECEIVED_LIMIT + 1))
            sprawl = []
            try:
                for _ in range(w.RsyslogProbe.CONNECTIONS if self.knobs.get('sprawl') else 0):  # one more than the receiver allows
                    sprawl.append(socket.create_connection(('127.0.0.1', state['port']), timeout=1))
            except OSError:
                pass
            state['stop'].wait(10)
            for extra in sprawl:
                extra.close()

    def stop_unit(self, unit):
        state = self.units.pop(unit)
        state['stop'].set()
        if state['thread']:
            state['thread'].join(5)
        directory = state['directory']
        if state['active'] and directory is not None and directory.exists():
            when, kind = self.knobs.get('cursor_hostile', (None, None))
            if when == 'stop' and not state['replay']:
                for cursor in (directory / 'state').iterdir():
                    self.hostile(cursor, kind)
            if state['replay']:
                if not self.knobs.get('keep_queue'):
                    for path in directory.glob('wazuh_alerts*'):
                        path.unlink()
            elif self.knobs.get('queue', 'classic') == 'classic':
                (directory / 'wazuh_alerts.qi').write_text('<OPB:1:qqueue:1:\n+iQueueSize:2:1:6:\n')
                (directory / 'wazuh_alerts.00000001').write_text('<Obj:1:msg:1:\n' + ''.join(
                    '+pszRawMsg:1:%d:%s:\n' % (len(message), message) for message in state['messages']))
                if self.knobs.get('queue_hostile'):
                    self.hostile(directory / 'wazuh_alerts.qi', self.knobs['queue_hostile'])
            elif self.knobs.get('queue') == 'newer':
                (directory / 'wazuh_alerts.da-engine').write_text('')
                (directory / 'wazuh_alerts.segq').mkdir(exist_ok=True)
        shutil.rmtree(self.proc / str(state['pid']), ignore_errors=True)

    def work_dir(self):
        """The private directory of the unit that is running (the one the daemon account owns)."""
        return next(state['directory'] for state in self.units.values() if state['directory'] is not None)

    def seed_stale(self, name, active=True, count=1):
        """What a coordinator killed in the middle of a probe leaves: the spool directory, the configuration
        directory and a unit that is still up."""
        directory = self.spool / name
        (directory / 'state').mkdir(parents=True)
        (self.config_root / name).mkdir()
        (self.config_root / name / 'probe.conf').write_text('# stale\n')
        for number in range(1, count + 1):
            self.units['%s-%d' % (name, number)] = {'pid': number, 'active': active, 'directory': directory, 'port': 0,
                                                    'stop': threading.Event(), 'thread': None, 'messages': [], 'replay': False,
                                                    'config': ''}
        return directory


# ----------------------------------------------------------------------------------------------
# R9: what the coordinator does as root where the account the daemon drops to controls the names (finding F6)
# ----------------------------------------------------------------------------------------------
_WATCHES = []


def _audit(name, args):
    if _WATCHES:
        _WATCHES[-1].event(name, args)


sys.addaudithook(_audit)  # an audit hook cannot be removed: it does nothing unless a Watch is active


class Watch:
    """Every filesystem step the production module takes as root, seen just before it happens, and the account that
    controls names acting first.

    A step is a call of the production module (found on the stack, standard library frames skipped) on the main
    thread: the audit events open, os.mkdir, os.chmod, os.listdir, os.scandir, os.remove, os.rmdir, os.rename and
    shutil.rmtree (the audit hook sees them before they run), and the stat family and chown the Host models. Each
    step is described by what it resolves (the directory descriptor or path it names, the leaf, whether the leaf is
    followed), by its role (the object of the probe it concerns, the random names normalized) and by whether the
    directory holding the name is one the syslog account controls: only then can the name be replaced before the
    step. ``attack`` is one such replacement, made at the first step with the given key (phase, event, role); every
    step is checked against what only root may touch (the decoys under outside/) in the state the attack left."""
    EVENTS = frozenset(('open', 'os.mkdir', 'os.chmod', 'os.listdir', 'os.scandir', 'os.remove', 'os.rmdir', 'os.rename',
                        'shutil.rmtree'))
    WRITING = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    ID = re.compile(re.escape(w.RsyslogProbe.PREFIX) + '[0-9a-f]{8}')
    CURSOR = re.compile(r'imfile-state:\d+:[0-9a-f]+')

    def __init__(self, host, attack=None, config=False, after_start=None):
        self.host, self.attack, self.attack_config, self.after_start = host, attack, config, after_start
        self.steps, self.violations, self.configs, self.fired = [], [], [], None
        self.main, self.busy = threading.get_ident(), False
        self.roots = {label: os.path.realpath(path) for label, path in (
            ('spool', host.spool), ('config', host.config_root), ('outside', host.outside), ('proc', host.proc))}

    def __enter__(self):
        _WATCHES.append(self)
        self.host.watch = self
        return self

    def __exit__(self, *exc):
        _WATCHES.remove(self)
        self.host.watch = None

    # --- seeing the steps ---------------------------------------------------------------------
    def event(self, name, args):
        if name not in self.EVENTS:
            return
        dir_fd = lambda value: None if value in (None, -1) else value
        if name == 'open':
            path, _, flags = args
            if isinstance(flags, int):
                self.step(name, path, dir_fd=None if isinstance(path, int) else self.host.pending_dir_fd,
                          follows=not flags & os.O_NOFOLLOW, write=bool(flags & self.WRITING),
                          directory=bool(flags & os.O_DIRECTORY))
        elif name == 'os.mkdir':
            self.step(name, args[0], dir_fd=dir_fd(args[2]), follows=False, write=True)
        elif name == 'os.chmod':
            self.step(name, args[0], dir_fd=dir_fd(args[2]), write=True)
        elif name in ('os.listdir', 'os.scandir'):
            if args[0] is not None:
                self.step(name, args[0])
        elif name == 'os.remove' or name == 'os.rmdir':
            self.step(name, args[0], dir_fd=dir_fd(args[1]), follows=False, write=True)
        elif name == 'os.rename':
            self.step(name, args[0], dir_fd=dir_fd(args[2]), follows=False, write=True)
        else:
            self.step(name, args[0], dir_fd=dir_fd(args[1]), follows=False, write=True)  # shutil.rmtree: (path, dir_fd)

    def wrapped(self, name, path, **options):
        self.step(name, path, **options)

    def production(self):
        frame = sys._getframe()
        while frame is not None:
            scope = frame.f_globals
            if scope is w.__dict__:
                return frame
            if (frame.f_code in SKIPPED or scope.get('__name__') == 'wazuh_hermetic'
                    or scope.get('__name__', '').partition('.')[0] in sys.stdlib_module_names):
                frame = frame.f_back
                continue
            return None
        return None

    def step(self, name, path, dir_fd=None, follows=True, write=False, owner=None, directory=False):
        if threading.get_ident() != self.main or self.busy or self.host.modeling:
            return
        frame = self.production()
        if frame is None:
            return
        self.busy = True
        try:
            self.record(name, path, dir_fd, follows, write, owner, directory, frame)
        finally:
            self.busy = False

    def fd_path(self, fd):
        try:
            return os.readlink('/proc/self/fd/%d' % fd).removesuffix(' (deleted)')
        except OSError:
            return '<descriptor %d is closed>' % fd

    def locate(self, path, dir_fd):
        """(directory, leaf, target, anchored): what a name leads to, a descriptor being the anchor it is resolved from."""
        if isinstance(path, int):
            return None, None, self.fd_path(path), True
        text = os.fsdecode(path)
        if dir_fd is not None and not text.startswith('/'):
            parent = self.fd_path(dir_fd)
            return parent, text, parent + '/' + text, True
        parent, leaf = os.path.split(text)
        parent = os.path.realpath(parent or '.')
        return parent, leaf, os.path.join(parent, leaf), False

    def role(self, target):
        for label in ('spool', 'config', 'outside', 'proc'):
            root = self.roots[label]
            if target == root or target.startswith(root + '/'):
                rest = target[len(root):]
                rest = re.sub(r'moved-\d+', 'moved-<n>', self.CURSOR.sub('imfile-state:<cursor>', self.ID.sub('<id>', rest)))
                return label + (re.sub(r'\d+', 'N', rest) if label == 'proc' else rest)
        return 'other:' + re.sub(r'\d+', 'N', target)

    def record(self, name, path, dir_fd, follows, write, owner, directory, frame):
        host = self.host
        parent, leaf, target, anchored = self.locate(path, dir_fd)
        step = {'index': len(self.steps), 'phase': host.phase, 'event': name, 'parent': parent, 'name': leaf, 'target': target,
                'follows': follows, 'write': write, 'owner': owner, 'anchored': anchored, 'role': self.role(target),
                'directory': directory or name in ('os.mkdir', 'os.rmdir', 'os.listdir', 'os.scandir'),
                'function': frame.f_code.co_name, 'controlled': leaf is not None and host.syslog_owns(parent)}
        step['key'] = (step['phase'], name, step['role'])
        if self.after_start is not None and host.phase >= 1:
            act, self.after_start = self.after_start, None
            act()
        if self.attack is not None and self.fired is None and step['key'] == self.attack['key']:
            self.fired = step['index'] if step['controlled'] else 'immune'
            if step['controlled']:
                self.replace(step)
        self.check(step)
        self.steps.append(step)

    def replace(self, step):
        """The syslog account swaps the name this step is about, just before the step runs."""
        self.host.assault(Path(step['parent']) / step['name'], self.attack['kind'], directory=step['directory'],
                          aim=self.attack.get('aim'))

    def inside(self, path):
        outside = self.roots['outside']
        return path is not None and (path == outside or path.startswith(outside + '/'))

    def check(self, step):
        """No step of the coordinator may resolve into what only root could change, in the state the attack left."""
        reached = [place for place in (step['parent'], step['target']) if self.inside(place)]
        if step['follows'] and step['name'] is not None and self.inside(os.path.realpath(step['target'])):
            reached.append(os.path.realpath(step['target']))
        if reached:
            self.violations.append('%s %s reached %s' % (step['event'], step['target'], sorted(set(reached))))

    def configuration(self, config):
        """The root rsyslogd is about to read ``config`` (it follows links, as the daemon does)."""
        if threading.get_ident() != self.main:
            return
        self.busy = True
        try:
            controlled = [str(ancestor) for ancestor in Path(config).parents if str(ancestor) != '/' and self.host.syslog_owns(ancestor)]
            # who can change what root reads is decided by the owner and the permission bits of the file and its directory
            # as well as by where they are: they are measured at the read, whatever the umask the coordinator was started with
            file, folder = (self.host.overlay(self.host.real.stat(place)) for place in (config, Path(config).parent))
            entry = {'config': str(config), 'controlled': controlled,
                     'file': (file.st_uid, stat.S_IMODE(file.st_mode)), 'directory': (folder.st_uid, stat.S_IMODE(folder.st_mode))}
            self.configs.append(entry)
            if controlled:
                self.violations.append('the root rsyslogd reads %s through %s, which the syslog account controls' % (config, controlled))
            elif entry['file'][0] != os.geteuid() or entry['directory'][0] != os.geteuid():
                self.violations.append('the root rsyslogd reads %s, owned by %s in a directory owned by %s: not root' % (
                    config, entry['file'][0], entry['directory'][0]))
            for label in ('file', 'directory'):
                if entry[label][1] & 0o022:
                    self.violations.append('the root rsyslogd reads %s, whose %s is writable by group or others (%o)' % (
                        config, label, entry[label][1]))
            if self.attack_config and controlled:
                self.host.assault(Path(config), 'own')
            if self.inside(os.path.realpath(config)):
                self.violations.append('the root rsyslogd reads %s, which leads into what only root could change' % config)
        finally:
            self.busy = False

    # --- what the test asks of what it saw -----------------------------------------------------
    def attackable(self):
        """The distinct keys of the steps whose name the syslog account could replace, in the order they first occur."""
        seen = []
        for step in self.steps:
            if step['controlled'] and step['key'] not in seen:
                seen.append(step['key'])
        return seen

    def of(self, role=None, event=None):
        return [step for step in self.steps if (role is None or step['role'] == role) and (event is None or step['event'] == event)]


# What a step is made of in the harness's own code, not the coordinator's: the Host's wrappers and this watch.
SKIPPED = frozenset(function.__code__ for function in (
    _audit, Host.step, Host.stat, Host.lstat, Host.fstat, Host.open, Host.chown, Host.fchown,
    Watch.event, Watch.wrapped, Watch.step, Watch.production))


class ProbeDriverTests(Case):
    def host(self, canonical=True):
        host = Host(self, self.temp(), canonical=canonical)
        return host, Commands(host)

    def run_probe(self, runner):
        return w.RsyslogProbe(runner).run()

    def test_a_correct_daemon_passes_and_nothing_outlives_the_probe(self):
        host, runner = self.host()
        self.run_probe(runner)
        self.assertEqual(os.listdir(host.spool), [])
        self.assertEqual(host.units, {})
        self.assertEqual(len(host.starts), 2)
        for start in host.starts:
            self.assertTrue(start['unit'].startswith(w.RsyslogProbe.PREFIX), start['unit'])
            self.assertEqual(start['properties'], list(w.RsyslogProbe.PROPERTIES))
            self.assertIn('--collect', start['systemd_run'])
            self.assertEqual(start['argv'][:3], [str(ENGINE), '-n', '-f'])
            self.assertEqual(start['argv'][-1], '-iNONE')
        names = {start['unit'].rsplit('-', 1)[0] for start in host.starts}
        self.assertEqual(len(names), 1, 'both runs use the one private directory name')
        self.assertEqual(sorted(start['unit'].rsplit('-', 1)[1] for start in host.starts), ['1', '2'])

    def test_the_configuration_is_checked_before_anything_is_started_and_the_port_is_free(self):
        host, runner = self.host()
        self.run_probe(runner)
        check = next(index for index, argv in enumerate(runner.argv) if '-N1' in argv)
        self.assertLess(check, runner.first('systemd-run'))
        self.assertEqual(runner.argv[check][:2], [str(ENGINE), '-N1'])
        config = Path(host.starts[0]['argv'][3])
        self.assertEqual(config.name, 'probe.conf')
        self.assertEqual(config.parent.parent, host.config_root, 'the root rsyslogd reads a file in the directory root controls')
        given = {Path(argv[argv.index('-f') + 1]) for argv in runner.argv if '-f' in argv}
        self.assertEqual(given, {config}, 'the check and both runs are given the one file')
        # the spool directory is the one the configuration names; it is not where the configuration is read from
        directory = re.search(r'^\$WorkDirectory (\S+)$', host.starts[0]['config'], re.M).group(1)
        self.assertEqual(Path(directory).parent, host.spool)
        self.assertEqual(Path(directory).name, config.parent.name, 'one probe name in both roots')
        # the file each unit was started with is the probe configuration of the production reader
        for start in host.starts:
            self.assertEqual(drift(production('tcp', 'auto'), start['config'], '/var/spool/rsyslog/pilot-wazuh', directory), [])

    def test_the_private_tree_belongs_to_the_account_the_daemon_drops_to(self):
        host, runner = self.host()
        self.run_probe(runner)
        syslog = (host.SYSLOG.pw_uid, host.SYSLOG.gr_gid)
        named = {path.name: (uid, gid) for path, uid, gid in host.chowns}
        self.assertEqual(sorted(name for name in named if not name.startswith(w.RsyslogProbe.PREFIX)), ['state'])
        self.assertEqual(named['state'], syslog)
        self.assertEqual([(path.parent, owner) for path, *owner in host.chowns if path.name.startswith(w.RsyslogProbe.PREFIX)],
                         [(host.spool, list(syslog))], 'the private directory is given to the account, once')
        # what root made and the account only reads (src, alerts, alerts.json, the configuration) is never given away
        self.assertEqual(len(host.chowns), 2)

    def test_a_leftover_from_a_killed_controller_is_swept_before_anything_else(self):
        host, runner = self.host()
        stale = host.seed_stale('pilot-wazuh-probe-deadbeef')
        # a coordinator killed between creating the configuration and creating the spool directory leaves one root only
        (host.config_root / 'pilot-wazuh-probe-0badf00d').mkdir()
        (host.config_root / 'pilot-wazuh-probe-0badf00d/probe.conf').write_text('# stale\n')
        production_spool = host.spool / 'pilot-wazuh'
        (production_spool / 'state').mkdir(parents=True)
        (production_spool / 'wazuh_alerts.00000001').write_text('CURRENT retained queue')
        unrelated = host.spool / 'other-service'
        unrelated.mkdir()
        (host.config_root / '31-pilot-wazuh.conf').write_text('the production reader')
        (host.config_root / 'pilot-wazuh').mkdir()
        (host.config_root / 'pilot-wazuh/profile.json').write_text('{}')
        self.run_probe(runner)
        self.assertFalse(stale.exists())
        self.assertEqual(sorted(os.listdir(host.spool)), ['other-service', 'pilot-wazuh'])
        self.assertEqual(sorted(os.listdir(host.config_root)), ['31-pilot-wazuh.conf', 'pilot-wazuh'],
                         'the leftovers of both roots are swept, nothing else in the configuration directory is touched')
        self.assertEqual((host.config_root / '31-pilot-wazuh.conf').read_text(), 'the production reader')
        self.assertEqual((production_spool / 'wazuh_alerts.00000001').read_text(), 'CURRENT retained queue')
        stops = [argv[2] for argv in runner.argv if argv[:2] == ['systemctl', 'stop']]
        self.assertEqual(stops[0], 'pilot-wazuh-probe-deadbeef-1.service', 'the stale unit is stopped first')
        self.assertLess(runner.argv.index(['systemctl', 'stop', stops[0]]), runner.first('systemd-run'))
        self.assertNotIn('pilot-wazuh-probe-deadbeef-1', host.units)

    def test_foreign_residue_in_the_spool_is_refused_and_not_followed(self):
        host, runner = self.host()
        outside = self.temp() / 'outside'
        outside.mkdir()
        (outside / 'keep').write_text('not the probe')
        (host.spool / 'pilot-wazuh-probe-link').symlink_to(outside)
        self.refused('foreign residue in the spool', self.run_probe, runner)
        self.assertEqual((outside / 'keep').read_text(), 'not the probe')
        self.assertEqual(host.starts, [])
        (host.spool / 'pilot-wazuh-probe-link').unlink()
        (host.spool / 'pilot-wazuh-probe-file').write_text('a file, not a directory')
        self.refused('foreign residue in the spool', self.run_probe, runner)
        self.assertEqual(host.starts, [])

    def test_foreign_residue_in_the_configuration_directory_is_refused_and_not_followed(self):
        host, runner = self.host()
        outside = host.decoys.tree
        before = host.snapshot()
        # a link, a file, and a directory that the syslog account owns: none is a leftover of the probe
        (host.config_root / 'pilot-wazuh-probe-link').symlink_to(outside)
        self.refused('foreign residue in the spool or the configuration directory', self.run_probe, runner)
        (host.config_root / 'pilot-wazuh-probe-link').unlink()
        (host.config_root / 'pilot-wazuh-probe-file').write_text('a file, not a directory')
        self.refused('foreign residue in the spool or the configuration directory', self.run_probe, runner)
        (host.config_root / 'pilot-wazuh-probe-file').unlink()
        theirs = host.config_root / 'pilot-wazuh-probe-theirs'
        theirs.mkdir()
        host.own(host.real.lstat(theirs), host.SYSLOG.pw_uid, host.SYSLOG.gr_gid, named=(str(theirs), None))
        self.refused('foreign residue in the spool or the configuration directory', self.run_probe, runner)
        self.assertTrue(theirs.is_dir(), 'a directory root did not create is not removed')
        self.assertEqual((host.starts, host.snapshot()), ([], before))

    def test_a_spool_that_cannot_be_listed_is_a_typed_refusal(self):
        host, runner = self.host()
        shutil.rmtree(host.spool)
        self.refused('spool is not available', self.run_probe, runner)
        self.assertEqual(host.starts, [])

    def test_a_missing_syslog_account_is_refused_before_any_effect(self):
        host, runner = self.host()
        with mock.patch.object(w.pwd, 'getpwnam', side_effect=KeyError('syslog')):
            self.refused('needs the syslog account', self.run_probe, runner)
        self.assertEqual((host.starts, os.listdir(host.spool), runner.argv), ([], [], []))

    def test_a_failure_in_the_middle_tears_everything_down_and_names_the_original_refusal(self):
        for knob, expected in (('fail_start', 'operation failed: reader behavior probe start'),):
            for nth in (1, 2):
                with self.subTest(failed_start=nth):
                    host, runner = self.host()
                    host.knobs[knob] = nth
                    self.refused(expected, self.run_probe, runner)
                    self.assertEqual(os.listdir(host.spool), [])
                    self.assertEqual(host.units, {})
                    stopped = {argv[2].removesuffix('.service') for argv in runner.argv if argv[:2] == ['systemctl', 'stop']}
                    self.assertEqual(len(stopped), 2, 'both unit names are stopped, started or not')

    def test_an_interrupt_still_runs_the_teardown_and_propagates(self):
        for nth in (1, 2):
            with self.subTest(interrupted_start=nth):
                host, runner = self.host()
                host.knobs['interrupt_start'] = nth
                with self.assertRaises(Interrupted):
                    self.run_probe(runner)
                self.assertEqual(os.listdir(host.spool), [])
                self.assertEqual(host.units, {})

    def test_a_daemon_that_never_becomes_active_is_refused_and_cleaned(self):
        host, runner = self.host()
        host.knobs['never_active'] = True
        self.refused('did not start', self.run_probe, runner)
        self.assertEqual((os.listdir(host.spool), host.units), ([], {}))

    def test_a_port_that_is_not_free_is_refused_before_the_first_start(self):
        host, runner = self.host()
        host.knobs['occupy_port'] = True
        self.refused('port is not free', self.run_probe, runner)
        self.assertEqual(host.starts, [])
        self.assertEqual(os.listdir(host.spool), [])

    def test_each_misbehavior_of_the_daemon_is_refused_with_its_reason(self):
        for label, knobs, expected in (
                ('configuration rejected', {'config_rc': 1}, 'configuration was rejected'),
                ('replays twice', {'duplicate': True}, 'exactly once'),
                ('never delivers', {'no_delivery': True}, 'exactly once'),
                ('queue not saved', {'queue': 'none'}, 'classic file family'),
                ('a newer queue engine', {'queue': 'newer'}, 'classic file family'),
                ('queue left after the replay', {'keep_queue': True}, 'left queue files'),
                ('floods the receiver', {'flood': True}, 'receiver got more than the probe sent'),
                ('opens more connections than a daemon needs', {'sprawl': True}, 'receiver got more than the probe sent'),
                ('cursor stops short of the end', {'cursor_offset': 100}, 'never reached a complete end position'),
                ('no cursor is written', {'no_cursor': True}, 'never reached a complete end position'),
                ('another executable', {'exe': '/usr/local/sbin/rsyslogd'}, 'unexpected executable'),
                ('no AppArmor profile', {'mac': 'unconfined'}, 'unexpected executable'),
                ('an unchecked module loaded', {'modules': [*Host.MODULES, w.RsyslogBuild.DIRECTORY + 'omfile.so']}, 'modules other than'),
                ('a required module missing', {'modules': Host.MODULES[:-1]}, 'modules other than')):
            with self.subTest(misbehavior=label):
                host, runner = self.host()
                host.knobs.update(knobs)
                self.refused(expected, self.run_probe, runner)
                self.assertEqual((os.listdir(host.spool), host.units), ([], {}), 'a refused probe leaves nothing behind')

    def test_a_daemon_that_corrupts_its_cursor_is_refused(self):
        host, runner = self.host()
        original = host.start_unit

        def start(unit, config):
            original(unit, config)
            if not host.units[unit]['replay']:
                cursor = next((host.units[unit]['directory'] / 'state').iterdir())
                # the keys the captured 8.2610.0 cursor carries and NativeCursor does not know
                cursor.write_text(cursor.read_text().rstrip(' }') + ', "inode_gen": 1, "line_number": 6 }')
        with mock.patch.object(host, 'start_unit', start):
            self.refused('cursor is not the qualified native format', self.run_probe, runner)

    # --- the probe reads, as root, names the unprivileged daemon account made (finding F3) ---------------
    NATIVE = 'cursor is not the qualified native format'
    NEVER = 'never reached a complete end position'

    def test_a_cursor_nested_too_deeply_to_parse_is_a_typed_refusal_not_a_traceback(self):
        # F8: the content, not only the type and the size, of what the daemon account wrote is hostile input. A cursor
        # of '[' * 100000 (a tenth of NativeCursor.LIMIT) is a RecursionError, which is not a ValueError.
        cases = (('start', 'deep', self.NEVER), ('stop', 'deep', self.NATIVE),
                 ('start', 'deepobject', self.NEVER), ('stop', 'deepobject', self.NATIVE))
        for when, kind, expected in cases:
            with self.subTest(when=when, kind=kind):
                host, runner = self.host()
                host.knobs['cursor_hostile'] = (when, kind)
                self.refused(expected, self.run_probe, runner)  # a Refused of the judge, not a RecursionError
                self.assertEqual((os.listdir(host.spool), os.listdir(host.config_root), host.units), ([], [], {}),
                                 'a refused probe leaves nothing behind')

    def test_a_directory_with_more_names_than_the_sweep_lists_is_foreign_residue_not_an_unavailable_spool(self):
        for label, root in (('spool', 'spool'), ('configuration directory', 'config_root')):
            with self.subTest(root=label):
                host, runner = self.host()
                for number in range(4097):
                    (getattr(host, root) / ('other-%d' % number)).touch()
                self.refused('found foreign residue in the spool or the configuration directory', self.run_probe, runner)
                self.assertEqual(host.starts, [])

    def test_a_cursor_the_daemon_account_replaced_is_never_read_through(self):
        cases = (
            # while the daemon is up the cursor is the link: the input is never seen to reach the end
            ('start', 'symlink', self.NEVER), ('start', 'fifo', self.NEVER), ('start', 'directory', self.NEVER),
            # the cursor reached the end and is replaced before the coordinator reads it back at the stop
            ('stop', 'symlink', self.NATIVE), ('stop', 'fifo', self.NATIVE), ('stop', 'directory', self.NATIVE),
            ('stop', 'oversize', self.NATIVE), ('start', 'oversize', self.NATIVE))
        for when, kind, expected in cases:
            with self.subTest(when=when, kind=kind):
                host, runner = self.host()
                host.knobs['cursor_hostile'] = (when, kind)
                with host.watchdog():
                    self.refused(expected, self.run_probe, runner)
                self.assertEqual((os.listdir(host.spool), host.units), ([], {}), 'a refused probe leaves nothing behind')

    def test_a_state_directory_that_became_a_link_is_not_entered(self):
        host, runner = self.host()
        host.knobs['state_link'] = True
        self.refused(self.NEVER, self.run_probe, runner)
        self.assertEqual((os.listdir(host.spool), host.units), ([], {}))
        self.assertTrue((host.outside / 'state').is_dir(), 'what the link pointed at is not removed by the probe cleanup')

    def test_a_queue_file_that_is_not_a_regular_file_is_refused(self):
        for kind in ('symlink', 'fifo'):
            with self.subTest(kind=kind):
                host, runner = self.host()
                host.knobs['queue_hostile'] = kind
                with host.watchdog():
                    self.refused('queue is not the qualified classic file family', self.run_probe, runner)
                self.assertEqual((os.listdir(host.spool), host.units), ([], {}))

    def swap_queue_file_before_it_is_read(self, name):
        """The first read of the queue file ``name`` finds a link: it was a regular file when the type was judged."""
        host, runner = self.host()
        original, swapped = w.RsyslogProbe.read_owned, []

        def read_owned(anchor, parts, limit):
            if parts == (name,) and not swapped:
                path = Path(os.readlink('/proc/self/fd/%d' % anchor)) / name
                swapped.append(path)
                host.hostile(path, 'symlink')  # a copy outside with the very same bytes: reading through it would satisfy
            return original(anchor, parts, limit)
        with mock.patch.object(w.RsyslogProbe, 'read_owned', staticmethod(read_owned)):
            self.refused('queue is not the qualified classic file family', self.run_probe, runner)
        self.assertEqual(len(swapped), 1, 'the race was staged')
        self.assertEqual((os.listdir(host.spool), os.listdir(host.config_root), host.units), ([], [], {}))

    def test_a_queue_head_swapped_for_a_link_after_the_type_check_is_not_read_through(self):
        self.swap_queue_file_before_it_is_read('wazuh_alerts.qi')

    def test_a_numbered_queue_member_swapped_after_the_type_check_is_not_read_through(self):
        # The member's content is not judged, but a member that is no longer a regular file is: the replay below would
        # otherwise run from a file the daemon account could have pointed anywhere (F3i).
        self.swap_queue_file_before_it_is_read('wazuh_alerts.00000001')

    # --- teardown tries every step (finding F5, AGENTS.md section 5.14) ---------------------------------
    def stale(self, **knobs):
        host, runner = self.host()
        host.knobs.update(knobs)
        name = w.RsyslogProbe.PREFIX + 'cafe0001'
        directory = host.seed_stale(name, count=2)
        return host, runner, directory, [name + '-1', name + '-2']

    def stops(self, runner, verb='stop'):
        return [argv[2] for argv in runner.argv if argv[:2] == ['systemctl', verb]]

    def test_a_first_stop_that_fails_does_not_leave_the_second_unit_or_the_directory(self):
        host, runner, directory, units = self.stale(fail_stop={'1'})
        self.refused('reader behavior probe residue could not be removed',
                     w.RsyslogProbe(runner).teardown, directory, units)
        self.assertEqual(self.stops(runner), units, 'every unit was stopped although the first stop failed')
        self.assertEqual(self.stops(runner, 'reset-failed'), units)
        self.assertEqual((directory.exists(), (host.config_root / directory.name).exists()), (False, False))
        self.assertEqual(list(host.units), [units[0]], 'only the unit whose stop failed is left, and it is not hidden')
        self.assertEqual(runner.argv[-1][:3], ['systemctl', 'list-units', '--all'], 'the leftovers were listed last')
        # the next admission removes what a failed teardown could not
        host.knobs.clear()
        self.run_probe(runner)
        self.assertEqual((os.listdir(host.spool), os.listdir(host.config_root), host.units), ([], [], {}))

    def test_a_second_stop_that_fails_still_removes_the_directory(self):
        host, runner, directory, units = self.stale(fail_stop={'2'})
        self.refused('residue could not be removed', w.RsyslogProbe(runner).teardown, directory, units)
        self.assertEqual(self.stops(runner), units)
        self.assertEqual((directory.exists(), (host.config_root / directory.name).exists()), (False, False))
        self.assertEqual(list(host.units), [units[1]])

    def test_a_directory_that_cannot_be_removed_does_not_skip_the_units_or_the_listing(self):
        host, runner, directory, units = self.stale()
        real = w.RsyslogProbe.purge

        def purge(parent, name, *args, **kwargs):
            if os.readlink('/proc/self/fd/%d' % parent) == str(host.spool):
                raise PermissionError(13, 'Permission denied', name)
            return real(parent, name, *args, **kwargs)
        with mock.patch.object(w.RsyslogProbe, 'purge', staticmethod(purge)):
            self.refused('residue could not be removed', w.RsyslogProbe(runner).teardown, directory, units)
        self.assertEqual(self.stops(runner), units)
        self.assertEqual(self.stops(runner, 'reset-failed'), units)
        self.assertEqual(host.units, {}, 'the units were stopped before the directory was tried')
        self.assertTrue(directory.exists())
        self.assertFalse((host.config_root / directory.name).exists(), 'the other root is still tried')
        self.assertEqual(runner.argv[-1][:3], ['systemctl', 'list-units', '--all'])

    def test_a_reset_that_fails_still_removes_the_directory_and_lists_the_leftovers(self):
        host, runner, directory, units = self.stale(fail_reset={'1'})
        self.refused('residue could not be removed', w.RsyslogProbe(runner).teardown, directory, units)
        self.assertEqual(self.stops(runner), units)
        self.assertEqual(self.stops(runner, 'reset-failed'), units, 'every unit was reset although the first reset failed')
        self.assertEqual((host.units, directory.exists(), (host.config_root / directory.name).exists()), ({}, False, False),
                         'both units were stopped and both directories removed')
        self.assertEqual(runner.argv[-1][:3], ['systemctl', 'list-units', '--all'], 'the leftovers were listed last')

    def test_a_probe_whose_reset_fails_is_refused_after_everything_else_was_done(self):
        host, runner = self.host()
        host.knobs['fail_reset'] = {'1'}
        self.refused('residue could not be removed', self.run_probe, runner)
        resets = self.stops(runner, 'reset-failed')
        self.assertEqual([unit.removesuffix('.service').rsplit('-', 1)[1] for unit in resets], ['1', '2'])
        self.assertEqual((os.listdir(host.spool), os.listdir(host.config_root), host.units), ([], [], {}))
        self.assertEqual(runner.argv[-1][:3], ['systemctl', 'list-units', '--all'])

    def test_a_configuration_directory_that_is_still_there_is_reported_and_judged(self):
        host, runner, directory, units = self.stale()
        real = w.RsyslogProbe.purge

        def purge(parent, name, *args, **kwargs):
            if os.readlink('/proc/self/fd/%d' % parent) == str(host.config_root):
                return None  # says it is done; the directory is still there
            return real(parent, name, *args, **kwargs)
        with mock.patch.object(w.RsyslogProbe, 'purge', staticmethod(purge)):
            report = w.RsyslogProbe(runner).teardown(directory, units)
        self.assertEqual(report, {'directory': False, 'config': True, 'units': ''})
        good = captures.probe_observation(captures.qualification(NINE_TWO))
        self.refused('residue could not be removed', w.RsyslogProbe.judge, captures.mutated(good, lambda obs: obs['residue'].update(report)))

    def test_a_listing_that_fails_is_a_refusal_not_an_empty_report(self):
        host, runner, directory, units = self.stale(fail_listing=1)
        self.refused('residue could not be removed', w.RsyslogProbe(runner).teardown, directory, units)
        self.assertEqual((host.units, directory.exists(), (host.config_root / directory.name).exists()), ({}, False, False),
                         'everything else was done')

    def test_teardown_is_idempotent_and_reports_a_clean_host(self):
        host, runner, directory, units = self.stale()
        probe = w.RsyslogProbe(runner)
        clean = {'directory': False, 'config': False, 'units': ''}
        self.assertEqual(probe.teardown(directory, units), clean)
        self.assertEqual(probe.teardown(directory, units), clean, 'already gone is success: units rc 5, both directories missing')
        self.assertEqual(self.stops(runner), units * 2)

    def test_a_teardown_that_fails_after_a_passing_probe_is_refused(self):
        host, runner = self.host()
        host.knobs['fail_listing'] = 2  # the sweep lists first; the teardown after the second run lists second
        self.refused('residue could not be removed', self.run_probe, runner)
        self.assertEqual((os.listdir(host.spool), host.units), ([], {}), 'the cleanup itself was done')

    def test_the_refusal_that_ended_a_probe_survives_a_failing_cleanup(self):
        host, runner = self.host()
        host.knobs['fail_stop'] = {'1'}
        self.refused('operation failed: reader behavior probe stop', self.run_probe, runner)
        stopped = self.stops(runner)
        self.assertEqual(len(set(stopped)), 2, 'both units were stopped by the cleanup although the first stop failed')
        self.assertEqual((os.listdir(host.spool), os.listdir(host.config_root)), ([], []), 'both private directories are gone')
        self.assertEqual(len(host.units), 1, 'one unit would not stop; it is still named, so the next sweep removes it')
        host.knobs.clear()
        self.run_probe(runner)
        self.assertEqual((os.listdir(host.spool), os.listdir(host.config_root), host.units), ([], [], {}))


class Scope:
    """What Host asks of a test case, over an ExitStack: many hosts in one test, each undone when its run ends."""

    def __init__(self, stack):
        self.stack = stack

    def enterContext(self, manager):
        return self.stack.enter_context(manager)

    def addCleanup(self, function, *args, **kwargs):
        self.stack.callback(function, *args, **kwargs)


# What in RsyslogProbe resolves a name instead of using a descriptor (T5). Path methods that touch the filesystem,
# the builtin open, shutil, and the os functions that take a path: chown and chmod never (fchown and fchmod take
# the descriptor), the others only below a directory descriptor (dir_fd=), listing only a descriptor, open only below
# one or the two pinned roots. /proc belongs to the kernel, not to the syslog account: process() reads it by path.
PATH_METHODS = frozenset((
    'exists', 'is_dir', 'is_file', 'is_symlink', 'is_mount', 'read_text', 'read_bytes', 'write_text', 'write_bytes', 'mkdir',
    'iterdir', 'glob', 'rglob', 'unlink', 'rmdir', 'rename', 'chmod', 'lchmod', 'symlink_to', 'hardlink_to', 'touch', 'resolve',
    'lstat', 'stat', 'readlink', 'open', 'samefile', 'owner', 'group', 'expanduser', 'absolute'))
OS_BY_NAME = frozenset((
    'chown', 'lchown', 'chmod', 'mkdir', 'makedirs', 'unlink', 'remove', 'rmdir', 'removedirs', 'rename', 'replace', 'symlink',
    'link', 'listdir', 'scandir', 'stat', 'lstat', 'open', 'readlink', 'truncate', 'utime', 'mkfifo', 'mknod', 'walk', 'access',
    'chdir', 'chroot', 'statvfs'))
PINNED_ROOTS = frozenset(('canonical(cls.ROOT)', 'cls.CONFIG_ANCHOR'))
UNANCHORED_EXEMPT = frozenset(('process',))


def unanchored(source, scope='RsyslogProbe', exempt=UNANCHORED_EXEMPT):
    """The calls in class ``scope`` of ``source`` that resolve a name the syslog account may control: (rule, line, text).

    Also returns the names of the methods inspected and the number of os calls judged, so the caller can see the
    lint looked at something."""
    import ast
    tree = ast.parse(source)
    klass = next(node for node in ast.walk(tree) if isinstance(node, ast.ClassDef) and node.name == scope)
    found, methods, judged = [], [], [0]

    def visit(node, method):
        for child in ast.iter_child_nodes(node):
            current = method
            if isinstance(child, ast.FunctionDef) and node is klass:
                current = child.name
                methods.append(current)
            if current in exempt:
                continue
            if isinstance(child, ast.Call):
                judge(child)
            visit(child, current)

    def judge(call):
        function, keywords = call.func, {keyword.arg for keyword in call.keywords}
        text = ast.unparse(call)[:100]
        if isinstance(function, ast.Name) and function.id == 'open':
            found.append(('builtin open', call.lineno, text))
        elif isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name) and function.value.id == 'shutil':
            found.append(('shutil', call.lineno, text))
        elif isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name) and function.value.id == 'os':
            name = function.attr
            if name not in OS_BY_NAME:
                return
            judged[0] += 1
            first = ast.unparse(call.args[0]) if call.args else ''
            if name in ('scandir', 'listdir'):
                good = bool(call.args) and isinstance(call.args[0], ast.Name)
            elif name == 'open':
                good = 'dir_fd' in keywords or first in PINNED_ROOTS
            else:
                good = 'dir_fd' in keywords and name not in ('chown', 'lchown', 'chmod', 'makedirs', 'removedirs', 'walk')
            if not good:
                found.append(('os.' + name, call.lineno, text))
        elif isinstance(function, ast.Attribute) and function.attr in PATH_METHODS:
            found.append(('path.' + function.attr, call.lineno, text))
    visit(klass, None)
    return found, methods, judged[0]


# The base code (e57b142d) of RsyslogProbe.exercise, sweep and teardown, as they were: the lint must find the F6 defects in it.
BASE_PROBE = '''
class RsyslogProbe:
    def sweep(self):
        try:
            names = sorted(os.listdir(self.ROOT))
        except OSError as exc:
            raise Refused('x') from exc
        for name in names:
            if name.startswith(self.PREFIX):
                path = self.ROOT / name
                if path.is_symlink() or not path.is_dir():
                    raise Refused('x')
                shutil.rmtree(path)

    def teardown(self, directory, units):
        def remove():
            try:
                shutil.rmtree(directory, ignore_errors=False)
            except FileNotFoundError:
                pass
        return {'directory': Path(directory).exists()}

    def exercise(self, obs, directory, units, port, owner, group):
        directory.mkdir(mode=0o700)
        os.chown(directory, owner.pw_uid, group.gr_gid)
        os.chmod(directory, 0o700)
        for folder, mode, uid, gid in (('state', 0o700, owner.pw_uid, group.gr_gid), ('src', 0o755, 0, 0)):
            (directory / folder).mkdir(mode=mode)
            os.chown(directory / folder, uid, gid)
            os.chmod(directory / folder, mode)
        source = directory / 'src/alerts/alerts.json'
        source.write_bytes(b'')
        os.chmod(source, 0o644)
        config = directory / 'probe.conf'
        config.write_text(self.config(directory, port))
        os.chmod(config, 0o644)
        obs['expected'] = (source.stat().st_ino, source.read_bytes()[:512])
'''


class ProbePrivilegeBoundaryTests(Case):
    """Finding F6, class privilege-boundary: the coordinator is root, /var/spool/rsyslog and the probe's directory belong to
    the account the private rsyslogd drops to, and that account can rename, replace or delete any name in a directory it
    owns at any time. Whatever it does there, no step root takes may reach outside the probe's own objects, the root
    rsyslogd may read only what the coordinator wrote, and the coordinator may not hang. Every test runs the production
    probe against the modeled host (Host, with virtual ownership) and sees the coordinator's steps through Watch."""
    D = 'spool/<id>'
    CONFIG = 'config/<id>'
    REFUSALS = ('reader behavior probe private directory changed before it was handed over',)

    @contextlib.contextmanager
    def world(self, **knobs):
        with contextlib.ExitStack() as stack:
            host = Host(Scope(stack), Path(stack.enter_context(tempfile.TemporaryDirectory())))
            host.knobs.update(knobs)
            yield host, Commands(host)

    @staticmethod
    def outcome(runner):
        try:
            w.RsyslogProbe(runner).run()
        except w.Refused as exc:
            return str(exc)
        return 'pass'

    def watched(self, host, runner, **options):
        watch = Watch(host, **options)
        with watch, host.watchdog():
            outcome = self.outcome(runner)
        return watch, outcome

    def swept(self, host, runner):
        """The next admission: what the run left behind is removed, or refused as foreign without being followed."""
        roots = w.RsyslogProbe.pin_roots()
        try:
            try:
                w.RsyslogProbe(runner).sweep(roots)
            except w.Refused as exc:
                self.assertIn('foreign residue', str(exc))
                planted = [name for name in os.listdir(host.spool)
                           if name.startswith(w.RsyslogProbe.PREFIX)
                           and ((host.spool / name).is_symlink() or not (host.spool / name).is_dir())]
                self.assertTrue(planted, 'only a name the account planted is foreign')
                for name in planted:
                    (host.spool / name).unlink()
                w.RsyslogProbe(runner).sweep(roots)
        finally:
            roots.close()
        self.assertEqual([name for root in (host.spool, host.config_root) for name in os.listdir(root)
                          if name.startswith(w.RsyslogProbe.PREFIX)], [])
        self.assertEqual(host.units, {})

    # --- T1: whatever the account swaps, root reaches nothing outside -------------------------------------
    def attacked(self, key, kind, aim=None):
        with self.world() as (host, runner):
            before = host.snapshot()
            watch, outcome = self.watched(host, runner, attack={'key': key, 'kind': kind, 'aim': aim})
            self.assertIsInstance(watch.fired, int, 'the name was replaced (the step has a name the account controls)')
            self.assertEqual(watch.violations, [], 'no root step resolved into what only root could change')
            self.assertEqual(host.snapshot(), before, 'what only root could change is unchanged: bytes, modes, owners, names')
            self.assertEqual([path for path, *_ in host.chowns if watch.inside(str(path))], [], 'nothing outside was given away')
            self.assertEqual(host.released, [], 'nothing waited on a FIFO')
            self.assertTrue(outcome == 'pass' or outcome.startswith('reader behavior probe '), outcome)
            self.swept(host, runner)
            return watch, outcome

    def clean_run(self):
        """The steps of a run in which the account does nothing, and the keys of those it could replace the name of."""
        with self.world() as (host, runner):
            clean = Watch(host)
            with clean, host.watchdog():
                self.assertEqual(self.outcome(runner), 'pass')
        self.assertEqual(clean.violations, [])
        return clean.attackable()

    def attack_every_step_of(self, phase):
        keys = [key for key in self.clean_run() if key[0] == phase]
        self.assertTrue(keys, 'a phase with names the account controls')
        for key in keys:
            # before the hand-over the name could still be made the account's own object; after it, only links and FIFOs differ
            for kind in (('link', 'fifo', 'own') if phase == 0 else ('link', 'fifo')):
                with self.subTest(key=key, kind=kind):
                    self.attacked(key, kind)
        return len(keys)

    def test_the_attacked_steps_cover_the_whole_probe(self):
        keys = self.clean_run()
        self.assertGreaterEqual(len(keys), 20, 'the clean run names enough steps in directories the account controls: ' + repr(keys))
        self.assertEqual({key[0] for key in keys}, {0, 1, 2, 3, 4}, 'the steps cover the build, both runs, the reads and the removal')
        self.assertEqual({key[1] for key in keys}, {'os.mkdir', 'open', 'stat', 'os.remove', 'os.rmdir'})

    def test_whatever_the_daemon_account_swaps_no_root_step_reaches_outside_while_the_directory_is_built(self):
        self.assertGreaterEqual(self.attack_every_step_of(0), 2)

    def test_whatever_the_daemon_account_swaps_no_root_step_reaches_outside_while_the_first_daemon_runs(self):
        self.assertGreaterEqual(self.attack_every_step_of(1), 2)

    def test_whatever_the_daemon_account_swaps_no_root_step_reaches_outside_while_the_stopped_daemons_files_are_read(self):
        self.assertGreaterEqual(self.attack_every_step_of(2), 6)

    def test_whatever_the_daemon_account_swaps_no_root_step_reaches_outside_while_the_second_daemon_runs(self):
        self.assertGreaterEqual(self.attack_every_step_of(3), 2)

    def test_whatever_the_daemon_account_swaps_no_root_step_reaches_outside_while_the_probe_is_removed(self):
        self.assertGreaterEqual(self.attack_every_step_of(4), 10)

    # --- T2: the root rsyslogd reads only what the coordinator wrote ------------------------------------------
    def test_the_root_daemon_reads_only_the_configuration_the_coordinator_wrote(self):
        # Under the umask the process was started with, with none at all, and with the strictest: the coordinator's own
        # explicit modes (not the umask) decide who can change the file the root rsyslogd reads (F9).
        for umask in (None, 0o000, 0o077):
            with self.subTest(umask=umask), contextlib.ExitStack() as stack:
                if umask is not None:
                    stack.enter_context(self.umask(umask))
                host, runner = stack.enter_context(self.world())
                watch = Watch(host, config=True)  # the account replaces the file it is given before every read, where it can
                with watch, host.watchdog():
                    self.assertEqual(self.outcome(runner), 'pass')
                self.assertEqual(watch.violations, [])
                config = Path(host.starts[0]['argv'][3])
                self.assertEqual(config.parent.parent, host.config_root)
                given = {Path(argv[argv.index('-f') + 1]) for argv in runner.argv if '-f' in argv}
                self.assertEqual(given, {config}, 'the check and both runs are given the one file')
                self.assertEqual([entry['controlled'] for entry in watch.configs], [[]] * 3,
                                 'no directory above what the daemon reads belongs to the syslog account: -N1 and both starts')
                self.assertEqual(len(watch.configs), 3)
                for entry in watch.configs:  # root's, and neither the file nor its directory is writable by group or others
                    for label in ('file', 'directory'):
                        self.assertEqual(entry[label][0], os.geteuid(), '%s of %s is root\'s' % (label, entry['config']))
                        self.assertEqual(entry[label][1] & 0o022, 0, '%s of %s: mode %o' % (label, entry['config'], entry[label][1]))
                port = re.search(r'port="(\d+)"', host.reads[0][1]).group(1)
                expected = w.RsyslogProbe.config(host.spool / config.parent.name, int(port))
                self.assertEqual(host.reads, [(str(config), expected)] * 3, 'every read is the text the coordinator generated')
                self.assertNotIn('omprog', ''.join(text for _, text in host.reads))

    def test_a_configuration_whose_file_or_directory_others_can_write_is_a_violation(self):
        # the oracle of T2 sees the modes: a file or a directory root owns but group or others can write is the same defect
        for label, mode, target in (('file', 0o666, 'probe.conf'), ('file', 0o664, 'probe.conf'), ('file', 0o646, 'probe.conf'),
                                    ('directory', 0o777, ''), ('directory', 0o775, ''), ('directory', 0o757, '')):
            with self.subTest(**{label: oct(mode)}), self.world() as (host, runner):
                directory = host.config_root / 'pilot-wazuh-probe-0badc0de'
                directory.mkdir()
                directory.chmod(0o755)
                (directory / 'probe.conf').write_text('# generated\n')
                (directory / 'probe.conf').chmod(0o644)
                (directory / target).chmod(mode)
                watch = Watch(host)
                with watch:
                    host.read_config(directory / 'probe.conf')
                self.assertEqual(len(watch.violations), 1, watch.violations)
                self.assertIn('writable by group or others', watch.violations[0])
                self.assertIn(label, watch.violations[0])
        with self.world() as (host, runner):  # the control: the modes the coordinator gives
            directory = host.config_root / 'pilot-wazuh-probe-0badc0de'
            directory.mkdir()
            directory.chmod(0o755)
            (directory / 'probe.conf').write_text('# generated\n')
            (directory / 'probe.conf').chmod(0o644)
            watch = Watch(host)
            with watch:
                host.read_config(directory / 'probe.conf')
            self.assertEqual(watch.violations, [])

    def test_what_root_creates_in_the_spool_is_writable_by_root_alone_until_it_is_given_away(self):
        # the private directory is 0700 when it is handed over, and the source and the directories above it are not writable
        # by group or others, whatever the umask: the account cannot put anything into what root is building (F9)
        for umask in (None, 0o000, 0o077):
            with self.subTest(umask=umask), contextlib.ExitStack() as stack:
                if umask is not None:
                    stack.enter_context(self.umask(umask))
                host, runner = stack.enter_context(self.world())
                self.assertEqual(self.outcome(runner), 'pass')
                handed = host.handed
                self.assertIsNotNone(handed, 'the private directory was given away')
                self.assertEqual(sorted(handed), ['.', 'src', 'src/alerts', 'src/alerts/alerts.json', 'state'])
                self.assertEqual(handed['.'], (os.geteuid(), 0o700), 'root alone can enter the directory until it is given away')
                self.assertEqual(handed['state'][1], 0o700)
                self.assertEqual(handed['src/alerts/alerts.json'], (os.geteuid(), 0o644))
                for name in ('src', 'src/alerts', 'src/alerts/alerts.json'):
                    self.assertEqual(handed[name][0], os.geteuid(), name + ' is root\'s')
                for name, (_, mode) in handed.items():
                    self.assertEqual(mode & 0o022, 0, '%s is writable by group or others (%o)' % (name, mode))

    def test_a_configuration_read_through_a_name_the_account_controls_is_a_violation(self):
        # the oracle of T2 and T1 sees the base layout: the file below a directory the account owns is read as root
        with self.world() as (host, runner):
            directory = host.spool / 'pilot-wazuh-probe-0badc0de'
            directory.mkdir()
            host.own(host.real.lstat(directory), host.SYSLOG.pw_uid, host.SYSLOG.gr_gid, named=(str(directory), None))
            directory.chmod(0o755)
            (directory / 'probe.conf').write_text('# generated\n')
            (directory / 'probe.conf').chmod(0o644)
            watch = Watch(host, config=True)
            with watch:
                host.read_config(directory / 'probe.conf')
            self.assertEqual(len(watch.violations), 1)
            self.assertEqual(host.reads[-1][1].count('attacker'), 1, 'and the account got to replace it')

    # --- T3: every write in the spool precedes the hand-over ---------------------------------------------------
    def test_every_root_write_in_the_spool_precedes_its_handover_to_the_daemon_account(self):
        with self.world() as (host, runner):
            watch = Watch(host)
            with watch:
                self.assertEqual(self.outcome(runner), 'pass')
        writes = [step for step in watch.steps if step['write'] and step['role'].partition('/')[0] in ('spool', 'config')]
        gives = [step for step in watch.of(event='os.chown')]
        self.assertEqual([step['role'] for step in gives], [self.D + '/state', self.D],
                         'root gives away the state directory and then the directory itself: nothing else')
        handover = next(index for index, step in enumerate(writes) if step['event'] == 'os.chown' and step['role'] == self.D)
        for step in writes[:handover + 1]:
            self.assertTrue(step['anchored'], 'a write below a descriptor, never a name resolved again: %(event)s %(target)s' % step)
            self.assertTrue(step['role'].startswith((self.D, self.CONFIG)), 'root writes only its own objects: ' + step['role'])
            self.assertEqual(step['phase'], 0, 'before anything runs')
        after = writes[handover + 1:]
        self.assertTrue(after, 'the teardown removes what was made')
        self.assertEqual({step['event'] for step in after} - {'os.remove', 'os.rmdir'}, set(),
                         'after the hand-over root writes nothing: it removes')
        self.assertTrue(all(step['anchored'] for step in after))

    # --- T4: the source is measured when it is written and never opened again ---------------------------------
    def test_the_source_is_measured_when_written_and_never_reopened(self):
        with self.world() as (host, runner):
            watch = Watch(host)
            with watch:
                obs = w.RsyslogProbe(runner).observe()
            source = [step for step in watch.steps if step['role'].endswith('/src/alerts/alerts.json') and step['event'] != 'os.remove']
            self.assertEqual([(step['event'], step['phase'], step['write']) for step in source if step['name'] is not None],
                             [('open', 0, True)], 'the source is opened by name once, to be created: never read, never stat')
            self.assertEqual({step['phase'] for step in source}, {0}, 'nothing touches the source, by name or descriptor, once the daemon runs')
            seen = host.sources[0]
            self.assertEqual(obs['cursor']['expected'], 'imfile-state:%d:%s' % (seen['ino'], w.imfile_id(seen['head'])),
                             'the identifier is the one of the file the daemon read')
            self.assertTrue(obs['cursor']['eof'])

    def swap_source_after_the_first_start(self, host, kind):
        def act():
            directory = host.work_dir()
            host.assault(directory / 'src', 'own', directory=True)
            (directory / 'src/alerts').mkdir()
            leaf = directory / 'src/alerts/alerts.json'
            if kind == 'fifo':
                os.mkfifo(leaf)
            else:
                leaf.write_bytes(b'not what the daemon read\n' * 7)
        return act

    def test_a_source_the_account_replaced_after_the_start_neither_blocks_nor_changes_the_verdict(self):
        for kind in ('fifo', 'other file'):
            with self.subTest(replaced_by=kind), self.world() as (host, runner):
                watch = Watch(host, after_start=self.swap_source_after_the_first_start(host, kind))
                with watch, host.watchdog():
                    obs = w.RsyslogProbe(runner).observe()
                self.assertIsNone(watch.after_start, 'the replacement was made')
                seen = host.sources[0]
                self.assertEqual(obs['cursor']['expected'], 'imfile-state:%d:%s' % (seen['ino'], w.imfile_id(seen['head'])))
                w.RsyslogProbe.judge(obs)
                self.assertEqual(watch.violations, [])
                self.assertEqual(host.released, [])

    # --- T6: a directory replaced before it is pinned is refused ------------------------------------------------
    def test_a_private_directory_replaced_before_it_is_pinned_is_refused(self):
        key = (0, 'open', self.D)
        for kind, aim in (('link', 'empty'), ('link', 'tree'), ('fifo', None), ('own', None)):
            with self.subTest(replaced_by=kind, pointing_at=aim), self.world() as (host, runner):
                before = host.snapshot()
                target = getattr(host.decoys, aim) if aim else None
                watch, outcome = self.watched(host, runner, attack={'key': key, 'kind': kind, 'aim': target})
                self.assertIsInstance(watch.fired, int, 'the directory was replaced between its creation and its pinning')
                self.assertEqual(outcome, self.REFUSALS[0])
                self.assertEqual(host.snapshot(), before, 'the empty root-owned directory outside, the very thing the checks of a pinned directory cannot tell apart, is untouched')
                self.assertEqual((host.chowns, host.starts), ([], []), 'nothing was given away and nothing was started')
                self.assertEqual({step['event'] for step in watch.steps[watch.fired + 1:] if step['write']} - {'os.remove', 'os.rmdir'},
                                 set(), 'root wrote nothing into what it found: it only removed what the name led to')
                self.assertEqual(watch.violations, [])
                self.swept(host, runner)

    # --- T7: a configuration directory others can write is refused before any effect ------------------------
    def refused_before_any_effect(self, host, runner):
        self.refused('configuration directory is not root controlled', self.outcome_raising, runner)
        self.assertEqual((runner.argv, host.starts, os.listdir(host.spool)), ([], [], []), 'no command, no daemon, no directory')

    @staticmethod
    def outcome_raising(runner):
        w.RsyslogProbe(runner).run()

    def test_a_configuration_root_others_can_write_is_refused_before_any_effect(self):
        with self.world() as (host, runner):
            host.config_root.chmod(0o777)
            self.refused_before_any_effect(host, runner)
            host.config_root.chmod(0o755)
            host.own(host.real.lstat(host.config_root), host.SYSLOG.pw_uid, host.SYSLOG.gr_gid, named=(str(host.config_root), None))
            self.refused_before_any_effect(host, runner)
        with self.world() as (host, runner):
            host.root.chmod(0o777)  # the anchor the walk starts from is judged too
            self.refused_before_any_effect(host, runner)
        with self.world() as (host, runner):
            shutil.rmtree(host.config_root)
            self.refused_before_any_effect(host, runner)
        with self.world() as (host, runner):
            shutil.rmtree(host.config_root)
            host.config_root.symlink_to(host.decoys.tree)
            self.refused_before_any_effect(host, runner)

    def test_a_harness_that_leaves_the_configuration_root_unpatched_never_reaches_the_real_one(self):
        # wazuh_hermetic.sandbox redirects it (the tripwire cannot see the descriptor-relative creation that follows)
        spool = self.temp()
        runner = Commands()
        with (mock.patch.object(w.RsyslogProbe, 'ROOT', spool), mock.patch.object(w, 'canonical', lambda value: Path(value)),
              mock.patch.object(w.pwd, 'getpwnam', return_value=Host.SYSLOG), mock.patch.object(w.grp, 'getgrnam', return_value=Host.SYSLOG)):
            self.refused('configuration directory is not root controlled', w.RsyslogProbe(runner).run)
        self.assertEqual((runner.argv, os.listdir(spool)), ([], []))
        self.assertNotEqual(Path(w.RsyslogProbe.CONFIG_ROOT), Path('/etc/rsyslog.d'))
        self.assertFalse(Path(w.RsyslogProbe.CONFIG_ROOT).exists(), 'nothing was created in the redirected root either')

    def test_an_ancestor_of_the_configuration_root_others_can_write_is_refused(self):
        for label, change, accepted in (
                ('group writable', lambda host, top, mid: top.chmod(0o775), False),
                ('world writable', lambda host, top, mid: top.chmod(0o777), False),
                ('sticky and world writable, the next name root\'s', lambda host, top, mid: top.chmod(0o1777), True),
                ('sticky, but the next name is the account\'s', lambda host, top, mid: (
                    top.chmod(0o1777), host.own(host.real.lstat(mid), host.SYSLOG.pw_uid, host.SYSLOG.gr_gid, named=(str(mid), None))), False),
                ('owned by the account', lambda host, top, mid: host.own(
                    host.real.lstat(top), host.SYSLOG.pw_uid, host.SYSLOG.gr_gid, named=(str(top), None)), False),
                ('a link', lambda host, top, mid: (shutil.rmtree(top), top.symlink_to(host.decoys.tree)), False)):
            with self.subTest(ancestor=label), self.world() as (host, runner):
                top = host.root / 'top'
                mid = top / 'mid'
                (mid / 'rsyslog.d').mkdir(parents=True, mode=0o755)
                top.chmod(0o755)
                mid.chmod(0o755)
                with mock.patch.object(w.RsyslogProbe, 'CONFIG_ROOT', mid / 'rsyslog.d'):
                    change(host, top, mid)
                    if accepted:
                        self.assertEqual(self.outcome(runner), 'pass')
                    else:
                        self.refused_before_any_effect(host, runner)

    # --- T8: the remover never follows and never blocks -----------------------------------------------------------
    def removal_tree(self):
        root = self.temp()
        outside = root / 'outside'
        (outside / 'sub').mkdir(parents=True)
        (outside / 'sub/keep').write_bytes(b'only root may change this')
        parent = root / 'parent'
        (parent / 'tree/state').mkdir(parents=True)
        (parent / 'tree/state/cursor').write_bytes(b'x')
        return root, outside, parent

    @staticmethod
    def purge(parent, name):
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            return w.RsyslogProbe.purge(fd, name)
        finally:
            os.close(fd)

    def test_the_remover_takes_a_tree_with_links_and_fifos_and_follows_none(self):
        root, outside, parent = self.removal_tree()
        (parent / 'tree/link').symlink_to(outside / 'sub')
        (parent / 'tree/state/linkfile').symlink_to(outside / 'sub/keep')
        os.mkfifo(parent / 'tree/fifo')
        (parent / 'tree/empty').mkdir()
        self.purge(parent, 'tree')
        self.assertEqual(os.listdir(parent), [])
        self.assertEqual((outside / 'sub/keep').read_bytes(), b'only root may change this')
        self.assertIsNone(self.purge(parent, 'tree'), 'already gone is success')
        for name in ('', '.', '..', 'a/b'):
            with self.subTest(name=name), self.assertRaises(OSError):
                self.purge(parent, name)

    def race_before_the_directory_is_opened(self, make):
        """The tree's name is replaced between the unlink that said "a directory" and the open of it; returns the flags of every open."""
        root, outside, parent = self.removal_tree()
        flags, swapped = [], []

        def open_(path, mode, *args, **kwargs):
            if kwargs.get('dir_fd') is not None:
                flags.append(mode)
            if path == 'tree' and not swapped:
                swapped.append(True)
                os.rename(parent / 'tree', parent / 'tree-aside')
                make(parent / 'tree', outside / 'sub')
            return REAL.open(path, mode, *args, **kwargs)
        with mock.patch.object(w.os, 'open', open_):
            with self.assertRaises(OSError):
                self.unblocked(lambda: self.purge(parent, 'tree'), [parent / 'tree'], 'the remover')
        self.assertTrue(swapped)
        self.assertEqual((outside / 'sub/keep').read_bytes(), b'only root may change this', 'what the replacement led to is untouched')
        self.assertTrue((parent / 'tree-aside/state/cursor').exists())
        return flags

    def test_the_remover_never_follows_or_blocks(self):
        for label, make in (('a link to a directory outside', lambda path, outside: path.symlink_to(outside)),
                            ('a FIFO', lambda path, outside: os.mkfifo(path))):
            with self.subTest(replaced_by=label):
                flags = self.race_before_the_directory_is_opened(make)
                required = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_DIRECTORY
                self.assertTrue(flags and all(value & required == required for value in flags),
                                'every directory it enters is opened O_NOFOLLOW|O_NONBLOCK|O_DIRECTORY: ' + repr(flags))

    def test_the_remover_is_bounded(self):
        root, outside, parent = self.removal_tree()
        for count in range(5):
            (parent / 'tree' / ('file-%d' % count)).write_bytes(b'x')
        with mock.patch.object(w.RsyslogProbe, 'ENTRIES', 4), self.assertRaisesRegex(OSError, 'bound'):
            self.purge(parent, 'tree')
        self.assertEqual(len(os.listdir(parent / 'tree')), 6, 'a directory beyond the bound is left, not partly removed')
        with mock.patch.object(w.RsyslogProbe, 'BUDGET', 4), self.assertRaisesRegex(OSError, 'bound'):
            self.purge(parent, 'tree')
        deep = parent / 'deep'
        deep.mkdir()
        chain = deep
        for level in range(w.RsyslogProbe.DEPTH + 2):
            chain = chain / ('level-%d' % level)
            chain.mkdir()
        with self.assertRaisesRegex(OSError, 'deeper'):
            self.purge(parent, 'deep')
        self.assertTrue(deep.exists())
        self.purge(parent, 'tree')
        self.assertFalse((parent / 'tree').exists(), 'within the bound the same tree is removed')

    # --- T5: the probe resolves no name the account controls, for good ---------------------------------------------
    def test_the_probe_resolves_no_name_the_daemon_account_controls(self):
        source = (existing.REPO / 'playbooks/apply/files/wazuh-transaction.py').read_text()
        found, methods, judged = unanchored(source)
        self.assertEqual(found, [], 'RsyslogProbe resolves a name below a directory the daemon account controls')
        self.assertTrue({'purge', 'make_tree', 'write_config', 'sweep', 'teardown', 'read_owned', 'pin_roots', 'pin_config_root',
                         'exercise', 'observe', 'read_cursor', 'read_queue', 'wait_for_cursor', 'listing'} <= set(methods), methods)
        self.assertGreaterEqual(judged, 20, 'the lint looked at the probe\'s calls')
        # the one exemption is /proc (the kernel's, not the account's), and it hides nothing else
        hidden, _, _ = unanchored(source, exempt=())
        self.assertEqual(sorted(rule for rule, *_ in hidden), ['os.readlink', 'path.read_text', 'path.read_text'])

    def test_the_lint_finds_what_the_base_probe_did(self):
        found, methods, judged = unanchored(BASE_PROBE)
        rules = {rule for rule, *_ in found}
        self.assertLessEqual({'os.chown', 'os.chmod', 'os.listdir', 'shutil', 'path.mkdir', 'path.write_bytes', 'path.write_text',
                              'path.read_bytes', 'path.stat', 'path.exists', 'path.is_dir', 'path.is_symlink'}, rules)
        self.assertGreaterEqual(len(found), 18)
        good = 'class RsyslogProbe:\n  def f(self, fd):\n    os.mkdir("a", 0o700, dir_fd=fd)\n    os.fchown(fd, 1, 1)\n    os.scandir(fd)\n'
        self.assertEqual(unanchored(good)[0], [])
        for bad in ('os.mkdir("a", 0o700)', 'os.chown("a", 1, 1, dir_fd=fd)', 'os.scandir("a")', 'os.open("a", 0)',
                    'os.unlink("a")', 'Path("a").write_bytes(b"")', 'shutil.rmtree(fd)', 'open("a")', 'os.stat("a")'):
            with self.subTest(bad=bad):
                self.assertEqual(len(unanchored('class RsyslogProbe:\n  def f(self, fd):\n    ' + bad + '\n')[0]), 1)
        for fine in ('os.open(canonical(cls.ROOT), flags)', 'os.open(cls.CONFIG_ANCHOR, flags)', 'os.open("a", 0, dir_fd=fd)'):
            with self.subTest(fine=fine):
                self.assertEqual(unanchored('class RsyslogProbe:\n  def f(self, fd):\n    ' + fine + '\n')[0], [])

    # --- P4-c: nothing the probe opens stays open --------------------------------------------------------------------
    def held(self, host):
        roots = [os.path.realpath(path) for path in (host.spool, host.config_root, host.outside)]
        mine = set(host.pinned)
        found = []
        for name in os.listdir('/proc/self/fd'):
            if int(name) in mine:
                continue
            try:
                target = os.readlink('/proc/self/fd/' + name)
            except OSError:
                continue
            if any(target == root or target.startswith(root + '/') for root in roots):
                found.append(target)
        return found

    def test_no_descriptor_into_the_probes_roots_outlives_the_probe(self):
        cases = (('passes', {}, 'pass'), ('cursor stops short', {'cursor_offset': 100}, 'never reached'),
                 ('the second start fails', {'fail_start': 2}, 'operation failed'), ('configuration rejected', {'config_rc': 1}, 'rejected'),
                 ('queue replaced by a link', {'queue_hostile': 'symlink'}, 'classic file family'),
                 ('a FIFO cursor', {'cursor_hostile': ('start', 'fifo')}, 'never reached'),
                 ('the port is taken', {'occupy_port': True}, 'port is not free'))
        for label, knobs, expected in cases:
            with self.subTest(case=label), self.world(**knobs) as (host, runner):
                before = self.held(host)
                with host.watchdog():
                    self.assertIn(expected, self.outcome(runner))
                self.assertEqual(self.held(host), before)
        with self.world() as (host, runner):
            host.knobs['interrupt_start'] = 1
            with self.assertRaises(Interrupted):
                w.RsyslogProbe(runner).run()
            self.assertEqual(self.held(host), [])
        for label, change in (('no spool', lambda host: shutil.rmtree(host.spool)),
                              ('a configuration directory others write', lambda host: host.config_root.chmod(0o777))):
            with self.subTest(case=label), self.world() as (host, runner):
                change(host)
                with self.assertRaises(w.Refused):
                    w.RsyslogProbe(runner).run()
                self.assertEqual(self.held(host), [])


class OwnedReadTests(Case):
    """RsyslogProbe.read_owned: the bounded, link-free read below a pinned directory of a name the unprivileged daemon account controls."""

    def tree(self):
        root = self.temp()
        (root / 'dir/state').mkdir(parents=True)
        (root / 'outside/state').mkdir(parents=True)
        (root / 'outside/secret').write_bytes(b'root only')
        (root / 'outside/state/cursor').write_bytes(b'root only')
        return root

    def anchored(self, path, parts, limit):
        """read_owned below a descriptor of ``path`` (the descriptor is the caller's and is closed here)."""
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            return w.RsyslogProbe.read_owned(fd, parts, limit)
        finally:
            os.close(fd)

    def test_a_regular_file_is_read_up_to_the_limit_and_no_further(self):
        root = self.tree()
        (root / 'dir/state/cursor').write_bytes(b'0123456789')
        read = self.anchored
        self.assertEqual(read(root / 'dir', ('state', 'cursor'), 4), b'0123')
        self.assertEqual(read(root / 'dir', ('state', 'cursor'), 10), b'0123456789')
        self.assertEqual(read(root / 'dir', ('state', 'cursor'), 100), b'0123456789')
        (root / 'dir/head').write_bytes(b'<OPB:1:qqueue:1:\n+more')
        self.assertEqual(read(root / 'dir', ('head',), 16), b'<OPB:1:qqueue:1:')

    def test_a_link_is_not_followed_at_any_component(self):
        root = self.tree()
        read = self.anchored
        (root / 'dir/state/link').symlink_to(root / 'outside/secret')
        (root / 'dir/linkdir').symlink_to(root / 'outside/state')
        (root / 'dir/head').symlink_to(root / 'outside/secret')
        self.assertIsNone(read(root / 'dir', ('state', 'link'), 100), 'the last component')
        self.assertIsNone(read(root / 'dir', ('linkdir', 'cursor'), 100), 'a directory in the middle')
        self.assertIsNone(read(root / 'dir', ('head',), 16), 'a file next to the directory')
        (root / 'dir/state/cursor').write_bytes(b'ok')
        self.assertEqual(read(root / 'dir', ('state', 'cursor'), 100), b'ok', 'the same directory without the links')

    def test_what_is_not_a_regular_file_is_nothing_and_never_blocks(self):
        root = self.tree()
        read = self.anchored
        os.mkfifo(root / 'dir/state/fifo')
        (root / 'dir/state/folder').mkdir()
        result = []
        thread = threading.Thread(target=lambda: result.append(read(root / 'dir', ('state', 'fifo'), 100)), daemon=True)
        thread.start()
        thread.join(5)
        if thread.is_alive():  # be the writer a blocking open waits for, so a regression fails instead of hanging
            os.close(os.open(root / 'dir/state/fifo', os.O_WRONLY | os.O_NONBLOCK))
            thread.join(5)
            self.fail('the FIFO blocked the read')
        self.assertEqual(result, [None])
        self.assertIsNone(read(root / 'dir', ('state', 'folder'), 100))
        self.assertIsNone(read(root / 'dir', ('state', 'absent'), 100))
        self.assertIsNone(read('/dev', ('null',), 100), 'a device is not a regular file')

    def test_the_anchor_stays_open_and_belongs_to_the_caller(self):
        root = self.tree()
        (root / 'dir/state/cursor').write_bytes(b'ok')
        fd = os.open(root / 'dir', os.O_RDONLY | os.O_DIRECTORY)
        try:
            self.assertEqual(w.RsyslogProbe.read_owned(fd, ('state', 'cursor'), 100), b'ok')
            self.assertIsNone(w.RsyslogProbe.read_owned(fd, ('state', 'absent'), 100))
            self.assertEqual(w.RsyslogProbe.read_owned(fd, ('state', 'cursor'), 100), b'ok', 'still usable after both')
        finally:
            os.close(fd)

    def descriptors(self):
        return {int(name) for name in os.listdir('/proc/self/fd')}

    def test_owned_reads_release_every_descriptor(self):
        # Every outcome of a read, repeated, leaves the set of open descriptors as it was (F3m, F3n): a leak per read
        # would, in a coordinator that lives for a whole transaction, be a file descriptor limit.
        root = self.tree()
        (root / 'dir/state/cursor').write_bytes(b'0123456789')
        (root / 'dir/head').write_bytes(b'x' * 100)
        (root / 'dir/state/link').symlink_to(root / 'outside/secret')
        (root / 'dir/linkdir').symlink_to(root / 'outside/state')
        os.mkfifo(root / 'dir/state/fifo')
        (root / 'dir/state/folder').mkdir()
        cases = (('within the limit', ('state', 'cursor'), 100), ('over the limit', ('state', 'cursor'), 4),
                 ('a short head', ('head',), 16), ('a link at the end', ('state', 'link'), 100),
                 ('a link in the middle', ('linkdir', 'cursor'), 100), ('a FIFO', ('state', 'fifo'), 100),
                 ('a directory', ('state', 'folder'), 100), ('a missing component', ('state', 'absent'), 100),
                 ('a missing directory', ('absent', 'cursor'), 100))
        anchor = os.open(root / 'dir', os.O_RDONLY | os.O_DIRECTORY)
        try:
            before = self.descriptors()
            for label, parts, limit in cases:
                for _ in range(50):
                    self.unblocked(lambda: w.RsyslogProbe.read_owned(anchor, parts, limit), [root / 'dir/state/fifo'], label)
                self.assertEqual(self.descriptors(), before, label)
            for _ in range(50):
                w.RsyslogProbe.read_owned(anchor, parts, limit)
                self.anchored('/dev', ('null',), 100)
            self.assertEqual(self.descriptors(), before, 'a device')
        finally:
            os.close(anchor)


class CursorContentTests(Case):
    """Finding F8: what the daemon account wrote into the cursor file is parsed as root, so its content is hostile input too."""
    SIZE = 100

    def state(self, content):
        root = self.temp()
        (root / 'state').mkdir()
        (root / 'state/imfile-state:1:0123456789abcdef').write_bytes(content)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        return fd

    def waited(self, fd):
        with mock.patch.object(w.RsyslogProbe, 'CURSOR_DEADLINE', 0.3), mock.patch.object(w.RsyslogProbe, 'POLL', 0.01):
            return w.RsyslogProbe(None).wait_for_cursor(fd, {'size': self.SIZE})

    def test_a_cursor_in_the_native_format_is_read_and_waited_for(self):
        good = ('{ "filename": "/x", "prev_was_nl": 0, "curr_offs": %d, "strt_offs": %d }' % (self.SIZE, self.SIZE)).encode()
        fd = self.state(good)
        result = w.RsyslogProbe.read_cursor(fd, {'size': self.SIZE})
        self.assertEqual((result['error'], result['eof'], result['names']), ('', True, ['imfile-state:1:0123456789abcdef']))
        self.assertTrue(self.waited(fd))

    def test_content_that_is_not_json_is_not_a_cursor(self):
        for content in (b'', b'[', b'not json', b'\xff\xfe', b'[' * 10):
            with self.subTest(content=content[:12]):
                fd = self.state(content)
                result = w.RsyslogProbe.read_cursor(fd, {'size': self.SIZE})
                self.assertEqual((result['error'], result['value'], result['eof']), ('incoherent native cursor JSON', None, False))
                self.assertFalse(self.waited(fd))

    def test_content_nested_deeper_than_the_parser_allows_is_not_a_cursor_either(self):
        for label, content in (('array', b'[' * 100000), ('object', b'{"a":' * 100000)):
            with self.subTest(nesting=label):
                self.assertLess(len(content), w.NativeCursor.LIMIT, 'under the size bound: it is the content that is hostile')
                fd = self.state(content)
                result = w.RsyslogProbe.read_cursor(fd, {'size': self.SIZE})  # RecursionError without the handling
                self.assertEqual((result['error'], result['value'], result['eof']), ('incoherent native cursor JSON', None, False))
                self.assertEqual(result['sha256'], hashlib.sha256(content).hexdigest(), 'the bytes that were read are recorded')
                self.assertFalse(self.waited(fd))  # RecursionError without the handling


class ProbeReceiverTests(Case):
    """Finding F7, class unbounded-input: the probe's receiver listens on a local port any user can find and the syslog account
    is a legitimate client of it. Everything below drives the production ``receive()`` over real loopback sockets."""

    def setUp(self):
        self.nonces = [os.urandom(8).hex() for _ in range(w.RsyslogProbe.LINES)]
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            self.port = probe.getsockname()[1]

    def line(self, nonce):
        """What the omfwd action sends for one of the probe's messages: the RFC 5424 header and the WIDTH-byte JSON."""
        head = '{"probe":"pilot-wazuh-probe","nonce":"%s","pad":"' % nonce
        return ('<14>1 2026-12-03T00:00:00.000000+00:00 manager rsyslogd - - - ' + head
                + 'x' * (w.RsyslogProbe.WIDTH - len(head) - 3) + '"}\n').encode()

    def receive(self, observe, nonces=None):
        return w.RsyslogProbe(None).receive(self.port, self.nonces if nonces is None else nonces, observe)

    def connect(self):
        connection = socket.create_connection(('127.0.0.1', self.port), timeout=5)
        self.addCleanup(connection.close)
        return connection

    @staticmethod
    def until(counts, done, what, limit=10.0):
        """Poll ``counts()`` until ``done(counts)``: delivery is asynchronous."""
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            seen = counts()
            if done(seen):
                return seen
            time.sleep(0.01)
        raise AssertionError('the receiver never saw ' + what)

    def ended_by_the_receiver(self, connection):
        """The receiver closed this connection (it sets its excess flag before it does)."""
        connection.settimeout(5)
        try:
            while connection.recv(65536):
                pass
        except socket.timeout:
            self.fail('the receiver kept the connection open')
        except OSError:
            pass  # reset: closed with unread data

    def everything(self, seen):
        return all(count >= 1 for count in seen[0].values())

    # --- what a correct daemon sends is received, counted and returned, as before ---------------------
    def test_one_connection_with_each_nonce_once_is_counted_and_returned(self):
        def observe(counts):
            connection = self.connect()
            for nonce in self.nonces:
                connection.sendall(self.line(nonce))
            self.until(counts, self.everything, 'every nonce')
        counts, lines = self.receive(observe)
        self.assertEqual((counts, lines), ({nonce: 1 for nonce in self.nonces}, len(self.nonces)))

    def test_a_duplicate_is_counted_so_that_the_judge_can_refuse_it(self):
        def observe(counts):
            connection = self.connect()
            for nonce in (*self.nonces, self.nonces[0]):
                connection.sendall(self.line(nonce))
            self.until(counts, lambda seen: seen[1] == len(self.nonces) + 1, 'the duplicate')
        counts, lines = self.receive(observe)
        self.assertEqual(counts, {**{nonce: 1 for nonce in self.nonces}, self.nonces[0]: 2})
        self.assertEqual(lines, len(self.nonces) + 1)
        with self.assertRaisesRegex(w.Refused, 'did not replay each queued message exactly once'):
            w.RsyslogProbe.judge(self.observation(counts, lines))

    def observation(self, counts, lines):
        """The captured observation of a passing probe, with what this receiver counted in place of what was captured."""
        return captures.mutated(captures.probe_observation(captures.qualification(NINE_TWO)), lambda obs: obs.update(
            nonces=list(counts), received=counts, received_lines=lines))

    def test_as_many_connections_as_the_receiver_allows_are_served(self):
        def observe(counts):
            for nonce in self.nonces[:w.RsyslogProbe.CONNECTIONS]:
                self.connect().sendall(self.line(nonce))
            self.until(counts, lambda seen: seen[1] == w.RsyslogProbe.CONNECTIONS, 'every connection')
        counts, lines = self.receive(observe)
        self.assertEqual(lines, w.RsyslogProbe.CONNECTIONS)
        self.assertEqual(sum(counts.values()), w.RsyslogProbe.CONNECTIONS)

    # --- the byte bound ----------------------------------------------------------------------------------
    def test_the_bound_is_derived_from_the_traffic_it_has_to_carry(self):
        probe = w.RsyslogProbe
        traffic = probe.LINES * (probe.WIDTH + 100)  # the lines of a run with the header the production template adds
        self.assertGreater(probe.RECEIVED_LIMIT, traffic * 4, 'headroom for a daemon that replays more than once')
        self.assertLess(probe.RECEIVED_LIMIT, 1 << 20, 'a bound, not a gigabyte')
        self.assertEqual(probe.RECEIVED_LIMIT, probe.COPIES * probe.LINES * (probe.WIDTH + probe.FRAME))
        self.assertLessEqual(2, probe.CONNECTIONS)
        self.assertLessEqual(probe.CONNECTIONS, 8)

    def sent(self, size, nonce):
        """``size`` bytes ending in ``nonce`` and a newline: the nonce is counted when all of it has arrived."""
        return b'y' * (size - len(nonce) - 1) + nonce.encode() + b'\n'

    def test_what_fits_in_the_bound_exactly_is_received(self):
        def observe(counts):
            self.connect().sendall(self.sent(w.RsyslogProbe.RECEIVED_LIMIT, self.nonces[0]))
            self.until(counts, lambda seen: seen[0][self.nonces[0]] == 1, 'the last byte')
        counts, lines = self.receive(observe)
        self.assertEqual((counts[self.nonces[0]], lines), (1, 1))

    def test_one_byte_more_than_the_bound_ends_the_probe(self):
        def observe(counts):
            self.connect().sendall(self.sent(w.RsyslogProbe.RECEIVED_LIMIT + 1, self.nonces[0]))
            self.until(counts, lambda seen: False, 'what the receiver refuses')
        with self.assertRaisesRegex(w.Refused, '^reader behavior probe receiver got more than the probe sent$'):
            self.receive(observe)

    def test_the_refusal_comes_from_the_last_count_too_when_nobody_polls(self):
        def observe(counts):
            connection = self.connect()
            with contextlib.suppress(OSError):
                connection.sendall(self.sent(w.RsyslogProbe.RECEIVED_LIMIT + 1, self.nonces[0]))
            self.ended_by_the_receiver(connection)
        with self.assertRaisesRegex(w.Refused, '^reader behavior probe receiver got more than the probe sent$'):
            self.receive(observe)

    def test_a_stream_far_larger_than_the_probe_sent_is_refused_without_being_kept(self):
        flood = b'z' * (8 << 20)

        def observe(counts):
            connection = self.connect()
            with contextlib.suppress(OSError):  # the receiver closes the connection as soon as it has had enough
                connection.sendall(flood)
            self.until(counts, lambda seen: False, 'what the receiver refuses')
        started = time.monotonic()
        with self.assertRaisesRegex(w.Refused, 'receiver got more than the probe sent'):
            self.receive(observe)
        self.assertLess(time.monotonic() - started, 5, 'the probe ends at once, not after the stream')

    def test_the_stream_of_several_connections_counts_against_one_bound(self):
        part = w.RsyslogProbe.RECEIVED_LIMIT // w.RsyslogProbe.CONNECTIONS + 1

        def observe(counts):
            for number in range(w.RsyslogProbe.CONNECTIONS):
                with contextlib.suppress(OSError):
                    self.connect().sendall(b'q' * part)
            self.until(counts, lambda seen: False, 'what the receiver refuses')
        with self.assertRaisesRegex(w.Refused, 'receiver got more than the probe sent'):
            self.receive(observe)

    # --- the connection bound ----------------------------------------------------------------------------
    def test_a_connection_more_than_the_receiver_allows_ends_the_probe(self):
        def observe(counts):
            for _ in range(w.RsyslogProbe.CONNECTIONS):
                self.connect()
            extra = self.connect()
            self.ended_by_the_receiver(extra)
        with self.assertRaisesRegex(w.Refused, '^reader behavior probe receiver got more than the probe sent$'):
            self.receive(observe)

    def test_connections_that_come_and_go_are_bounded_too(self):
        def observe(counts):
            for _ in range(w.RsyslogProbe.CONNECTIONS * 3):
                with contextlib.suppress(OSError):
                    self.connect().close()
            self.until(counts, lambda seen: False, 'what the receiver refuses')
        with self.assertRaisesRegex(w.Refused, 'receiver got more than the probe sent'):
            self.receive(observe)

    # --- nothing is left behind ------------------------------------------------------------------------------
    @contextlib.contextmanager
    def tracked_sockets(self):
        """The listener and every connection the receiver accepts, kept alive by the test: a socket nobody closed would
        otherwise be closed by the garbage collector when ``receive()`` returns, and the test could not tell."""
        listeners, accepted = [], []

        class Tracked(socket.socket):
            def listen(self, *arguments):
                listeners.append(self)
                return super().listen(*arguments)

            def accept(self):
                connection, address = super().accept()
                accepted.append(connection)
                return connection, address
        with mock.patch.object(socket, 'socket', Tracked):
            yield listeners, accepted

    def assert_closed(self, before, connections=(), sockets=None):
        left = [thread for thread in threading.enumerate() if thread not in before and thread.is_alive()]
        self.assertEqual(left, [], 'the receiver\'s threads are gone when receive() has returned')
        if sockets is not None:
            listeners, accepted = sockets
            self.assertEqual(len(listeners), 1, 'the receiver listened once')
            self.assertEqual([each.fileno() for each in (*listeners, *accepted)], [-1] * (1 + len(accepted)),
                             'the listener and every accepted connection were closed by the receiver itself')
        with socket.socket() as again:  # the listener is closed: its port can be bound again at once
            again.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            again.bind(('127.0.0.1', self.port))
        for connection in connections:
            connection.settimeout(2)
            try:
                self.assertEqual(connection.recv(1), b'', 'the receiver closed the connection')
            except OSError:
                pass  # reset: closed all the same

    def test_every_thread_and_socket_is_closed_however_receive_ends(self):
        clients = []

        def serving(counts):
            connection = self.connect()
            clients.append(connection)
            connection.sendall(self.line(self.nonces[0]))
            self.until(counts, lambda seen: seen[1] == 1, 'the line')

        def flooding(counts):
            connection = self.connect()
            clients.append(connection)
            with contextlib.suppress(OSError):
                connection.sendall(b'z' * (w.RsyslogProbe.RECEIVED_LIMIT + 1))
            self.ended_by_the_receiver(connection)

        def sprawling(counts):
            clients.extend(self.connect() for _ in range(w.RsyslogProbe.CONNECTIONS + 1))
            self.ended_by_the_receiver(clients[-1])

        def interrupted(counts):
            clients.append(self.connect())
            clients[-1].sendall(self.line(self.nonces[0]))
            self.until(counts, lambda seen: seen[1] == 1, 'the line')  # the receiver has accepted the connection
            raise Interrupted()
        for label, observe, expected in (('delivered', serving, None), ('flooded', flooding, w.Refused),
                                         ('too many connections', sprawling, w.Refused), ('interrupted', interrupted, Interrupted)):
            with self.subTest(ending=label), self.tracked_sockets() as sockets:
                clients.clear()
                before = set(threading.enumerate())
                if expected is None:
                    self.receive(observe)
                else:
                    with self.assertRaises(expected):
                        self.receive(observe)
                self.assert_closed(before, clients, sockets)
                self.assertGreaterEqual(len(sockets[1]), 1, 'the receiver accepted a connection')

    def test_a_port_that_cannot_be_listened_on_is_a_typed_refusal_and_closes_what_it_opened(self):
        with socket.socket() as taken:
            taken.bind(('127.0.0.1', 0))
            taken.listen(1)
            port = taken.getsockname()[1]
            before = set(threading.enumerate())
            with self.assertRaisesRegex(w.Refused, 'could not listen on its private port'):
                w.RsyslogProbe(None).receive(port, self.nonces, lambda counts: None)
        self.assertEqual([thread for thread in threading.enumerate() if thread not in before], [])

    # --- the count is recomputed only when something arrived ---------------------------------------------------
    def test_the_count_is_recomputed_only_when_data_arrived(self):
        class Counted(list):
            iterations = 0

            def __iter__(self):
                type(self).iterations += 1
                return super().__iter__()
        nonces = Counted(self.nonces)

        def observe(counts):
            for _ in range(200):
                counts()  # nothing has arrived: one answer, however often it is asked for
            self.assertLessEqual(Counted.iterations, 1, 'no data: no recount')
            connection = self.connect()
            connection.sendall(self.line(self.nonces[0]))
            self.until(counts, lambda seen: seen[1] == 1, 'the line')
            settled = Counted.iterations
            for _ in range(200):
                counts()
            self.assertEqual(Counted.iterations, settled, 'the same data: the same answer, not decoded again')
            connection.sendall(self.line(self.nonces[1]))
            self.until(counts, lambda seen: seen[1] == 2, 'the second line')
            self.assertGreater(Counted.iterations, settled, 'new data is counted')
        counts, lines = self.receive(observe, nonces)
        self.assertEqual((counts[self.nonces[0]], counts[self.nonces[1]], lines), (1, 1, 2))
        self.assertLessEqual(Counted.iterations, 8, 'a recount per arrival, not one per poll')


class QualifyTests(Case):
    """Reader.qualify: static checks always, the probe only at a real (non-preview) admission."""

    def admission(self, **options):
        engine, _ = self.model(observe=False)
        host = Host(self, self.temp(), canonical=False)
        reader, runner = self.reader(engine.run, host)
        return engine, host, reader, runner

    def test_real_admission_runs_the_static_checks_then_the_probe_and_leaves_nothing(self):
        engine, host, reader, runner = self.admission()
        identity = reader.qualify(self.baseline(), 'disabled', admission=True)
        self.assertEqual(len(host.starts), 2)
        self.assertEqual(os.listdir(host.spool), [])
        self.assertEqual(host.units, {})
        last_static = max(index for index, argv in enumerate(runner.argv) if argv[0].startswith('dpkg'))
        self.assertLess(last_static, runner.first('systemd-run'), 'the probe is the last thing admission does')
        self.assertEqual((identity['schema'], identity['series']), (2, '8.2312.0'))

    def test_preview_runs_only_the_static_checks(self):
        engine, host, reader, runner = self.admission()
        previewed = reader.qualify(self.baseline(), 'disabled', admission=True, preview=True)
        self.assertEqual(host.starts, [])
        self.assertTrue(all(read_only(argv, engine) for argv in runner.argv), runner.argv)
        self.assertEqual(os.listdir(host.spool), [])
        engine, host, reader, runner = self.admission()
        self.assertEqual(reader.qualify(self.baseline(), 'disabled', admission=True), previewed,
                         'preview and real admission measure the same identity')

    def test_preview_and_real_admission_give_the_same_static_verdict(self):
        for label, change, expected in (
                ('series', lambda engine: setattr(engine, 'version', '8.2610.0-0adiscon1noble1'), 'series or Ubuntu revision'),
                ('edited module', lambda engine: engine.module.write_bytes(b'edited'), 'does not match its package checksum'),
                ('verify reports a change', lambda engine: setattr(engine, 'verify', '??5?????? ' + ENGINE + '\n'), 'reports a governed file as changed'),
                ('diverted', lambda engine: engine.owners.update({ENGINE: wazuh_models.capture('dpkg-query-S.diverted-by-third-party.ubuntu2404.rc0.txt')}),
                 'diverted by another package')):
            for preview in (True, False):
                with self.subTest(fault=label, preview=preview):
                    engine, host, reader, runner = self.admission()
                    change(engine)
                    self.refused(expected, reader.qualify, self.baseline(), 'disabled', True, preview)
                    self.assertEqual(host.starts, [], 'a refused static check never starts the probe')

    def test_a_probe_refusal_stops_admission_with_the_probe_reason(self):
        engine, host, reader, runner = self.admission()
        host.knobs['queue'] = 'newer'
        self.refused('classic file family', reader.qualify, self.baseline(), 'disabled', True)
        self.assertEqual((os.listdir(host.spool), host.units), ([], {}))

    def test_a_boundary_asks_for_the_identity_only(self):
        engine, host, reader, runner = self.admission()
        reader.qualify(self.baseline(), 'disabled', admission=True)
        runner.argv.clear()
        reader.qualify(self.baseline(), 'disabled')
        self.assertEqual([argv[:2] for argv in runner.argv], [['dpkg-query', '-W']], runner.argv)
        self.assertEqual(host.starts[2:], [])

    def test_an_enabled_reader_is_compared_with_the_live_imfile_mapping(self):
        engine, host, reader, runner = self.admission()
        proc = self.temp() / 'proc'
        (proc / '42').mkdir(parents=True)
        reader.PROC = proc
        (proc / '42/maps').write_text(engine.maps(imfile=True))
        reader.qualify(self.baseline(pid=42), 'enabled', admission=True, preview=True)
        (proc / '42/maps').write_text(engine.maps(imfile=False))
        self.refused('loaded imfile module differs from qualified on-disk identity', reader.qualify,
                     self.baseline(pid=42), 'enabled', True, True)
        (proc / '42/maps').write_text(engine.maps(imfile=True, inode=999999999))
        self.refused('loaded imfile module differs from qualified on-disk identity', reader.qualify,
                     self.baseline(pid=42), 'enabled', True, True)


# ----------------------------------------------------------------------------------------------
# R5: a build change after admission
# ----------------------------------------------------------------------------------------------
class BoundaryIdentityTests(Case):
    @staticmethod
    def v1(identity):
        """The record the previous coordinator wrote for the same build (READER_ENGINES' value plus the engine digest)."""
        return {'version': '8.2312.0', 'package': identity['package'], 'imfile_sha256': identity['imfile_sha256'],
                'engine': 'classic-linked-list', 'transport': 'tcp', 'sha256': identity['sha256']}

    def identity(self, engine, runner):
        return w.RsyslogBuild(runner).identity()

    def test_the_identity_records_what_was_measured(self):
        engine, runner = self.model()
        identity = self.identity(engine, runner)
        self.assertEqual({key: identity[key] for key in ('schema', 'series', 'engine', 'transport')},
                         {'schema': 2, 'series': '8.2312.0', 'engine': 'classic-linked-list', 'transport': 'tcp'})
        self.assertEqual(identity['package'], engine.version)
        self.assertEqual(identity['sha256'], w.digest(engine.engine))
        self.assertEqual(identity['imfile_sha256'], w.digest(engine.module))
        self.assertEqual(sorted(identity['modules']), sorted(Path(path).name for path in w.RsyslogBuild.MODULES if path != IMFILE))

    def test_a_security_update_after_admission_is_not_the_admitted_build(self):
        for label, change in (
                ('the engine binary', lambda engine: engine.engine.write_bytes(b'rsyslogd of a security update')),
                ('imfile.so', lambda engine: engine.module.write_bytes(b'imfile of a security update')),
                ('another module', lambda engine: engine.private[w.RsyslogBuild.DIRECTORY + 'lmnet.so'].write_bytes(b'lmnet of an update')),
                ('the package version only', lambda engine: setattr(engine, 'version', '8.2312.0-3ubuntu9.6'))):
            with self.subTest(changed=label):
                engine, runner = self.model()
                recorded = self.identity(engine, runner)
                self.assertTrue(w.RsyslogBuild.same(recorded, self.identity(engine, runner)))
                change(engine)
                self.assertFalse(w.RsyslogBuild.same(recorded, self.identity(engine, runner)))

    def test_a_journal_from_the_previous_coordinator_is_compared_on_its_own_fields(self):
        engine, runner = self.model()
        recorded = self.v1(self.identity(engine, runner))
        self.assertTrue(w.RsyslogBuild.same(recorded, self.identity(engine, runner)), 'an unchanged host still recovers')
        for label, change in (
                ('engine', lambda engine: engine.engine.write_bytes(b'changed')),
                ('imfile.so', lambda engine: engine.module.write_bytes(b'changed')),
                ('package', lambda engine: setattr(engine, 'version', '8.2312.0-3ubuntu9.6'))):
            with self.subTest(changed=label):
                engine, runner = self.model()
                recorded = self.v1(self.identity(engine, runner))
                change(engine)
                self.assertFalse(w.RsyslogBuild.same(recorded, self.identity(engine, runner)), 'a changed build is refused')
        for key in ('version', 'package', 'imfile_sha256', 'engine', 'transport', 'sha256'):
            with self.subTest(tampered=key):
                engine, runner = self.model()
                observed = self.identity(engine, runner)
                self.assertFalse(w.RsyslogBuild.same(dict(self.v1(observed), **{key: 'other'}), observed))
                self.assertFalse(w.RsyslogBuild.same({name: value for name, value in self.v1(observed).items() if name != key}, observed))

    def test_a_modules_change_is_visible_only_to_the_new_identity(self):
        # The v1 record never covered the other modules; the schema 2 record does.
        engine, runner = self.model()
        v1, v2 = self.v1(self.identity(engine, runner)), self.identity(engine, runner)
        engine.private[w.RsyslogBuild.DIRECTORY + 'lmtcpclt.so'].write_bytes(b'changed')
        observed = self.identity(engine, runner)
        self.assertTrue(w.RsyslogBuild.same(v1, observed))
        self.assertFalse(w.RsyslogBuild.same(v2, observed))

    def test_a_missing_package_or_file_is_refused_when_the_identity_is_measured(self):
        engine, runner = self.model()
        engine.private[IMFILE].unlink()
        self.refused('missing or has an unsafe type', w.RsyslogBuild(runner).identity)


if __name__ == '__main__':
    import wazuh_shard
    wazuh_shard.run_tests()
