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
import copy
import functools
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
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
    after the restart, the queue files removed once drained). Knobs make it misbehave."""
    MODULES = tuple(w.RsyslogBuild.DIRECTORY + name for name in ('imfile.so', 'lmnet.so', 'lmnetstrms.so', 'lmtcpclt.so'))

    def __init__(self, case, root, canonical=True):
        self.spool, self.proc = root / 'spool', root / 'proc'
        self.spool.mkdir(mode=0o700)
        self.proc.mkdir()
        self.units, self.starts, self.chowns, self.knobs, self.occupied = {}, [], [], {}, []
        self.pid = 4000
        account = types.SimpleNamespace(pw_uid=os.geteuid(), gr_gid=os.getegid())
        for patched in (
                mock.patch.object(w.RsyslogProbe, 'ROOT', self.spool), mock.patch.object(w.RsyslogProbe, 'PROC', self.proc),
                mock.patch.object(w.RsyslogProbe, 'POLL', 0.01), mock.patch.object(w.RsyslogProbe, 'SETTLE', 0.0),
                mock.patch.object(w.RsyslogProbe, 'DUPLICATES', 0.3), mock.patch.object(w.RsyslogProbe, 'CURSOR_DEADLINE', 1.0),
                mock.patch.object(w.RsyslogProbe, 'DELIVERY_DEADLINE', 2.0), mock.patch.object(w.RsyslogProbe, 'START_DEADLINE', 0.5),
                mock.patch.object(w.pwd, 'getpwnam', return_value=account), mock.patch.object(w.grp, 'getgrnam', return_value=account),
                mock.patch.object(w.os, 'chown', side_effect=lambda path, uid, gid: self.chowns.append((Path(path), uid, gid)))):
            case.enterContext(patched)
        if canonical:
            case.enterContext(mock.patch.object(w, 'canonical', lambda value: Path(value)))
        case.addCleanup(self.close)

    def close(self):
        for unit in list(self.units):
            self.stop_unit(unit)
        for server in self.occupied:
            server.close()

    # --- the runner interface -------------------------------------------------------------
    def __call__(self, argv):
        done = lambda code=0, text='': subprocess.CompletedProcess(argv, code, text, '')
        if '-N1' in argv and Path(argv[0]).name != 'systemd-run':
            if self.knobs.get('occupy_port'):
                server = socket.socket()
                server.bind(('127.0.0.1', int(re.search(r'port="(\d+)"', Path(argv[argv.index('-f') + 1]).read_text()).group(1))))
                server.listen(1)
                self.occupied.append(server)
            return done(self.knobs.get('config_rc', 0))
        if argv[0] == 'systemd-run':
            return self.run_unit(argv, done)
        if argv[0] != 'systemctl':
            return None
        if argv[1] == 'list-units':
            return done(0, ''.join('%s.service loaded %s running Transient\n' % (name, 'active' if state['active'] else 'activating')
                                   for name, state in sorted(self.units.items())
                                   if re.fullmatch(argv[-1].replace('*', '.*'), name + '.service')))
        unit = argv[2].removesuffix('.service')
        if argv[1] == 'show':
            state = self.units.get(unit)
            running = bool(state and state['active'])
            return done(0, 'ActiveState=%s\nMainPID=%d\n' % ('active' if running else 'inactive', state['pid'] if running else 0))
        if argv[1] in ('stop', 'reset-failed'):
            if unit not in self.units:
                return done(5)
            if argv[1] == 'stop':
                self.stop_unit(unit)
            return done(0)
        return None

    def run_unit(self, argv, done):
        unit = argv[argv.index('--unit') + 1]
        command = argv[argv.index(str(ENGINE)):]
        config = Path(command[command.index('-f') + 1])
        self.starts.append({'unit': unit, 'argv': command, 'systemd_run': argv, 'config': config.read_text(),
                            'properties': [argv[index + 1] for index, value in enumerate(argv) if value == '-p']})
        if self.knobs.get('interrupt_start') == len(self.starts):
            raise Interrupted()
        if self.knobs.get('fail_start') == len(self.starts):
            return done(1)
        self.start_unit(unit, config)
        return done()

    # --- the daemon -----------------------------------------------------------------------
    def start_unit(self, unit, config):
        text = config.read_text()
        directory = Path(re.search(r'^\$WorkDirectory (\S+)$', text, re.M).group(1))
        self.pid += 1
        state = {'pid': self.pid, 'active': not self.knobs.get('never_active'), 'directory': directory,
                 'port': int(re.search(r'port="(\d+)"', text).group(1)), 'stop': threading.Event(), 'thread': None,
                 'messages': [], 'replay': False, 'config': text}
        self.units[unit] = state
        if not state['active']:
            return
        self.make_proc(state['pid'])
        if (directory / 'wazuh_alerts.qi').exists():
            state['replay'] = True
            state['messages'] = self.saved(directory)
            state['thread'] = threading.Thread(target=self.deliver, args=(state,), daemon=True)
            state['thread'].start()
            return
        source = directory / 'src/alerts/alerts.json'
        data = source.read_bytes()
        state['messages'] = data.decode().splitlines()
        if not self.knobs.get('no_cursor'):
            offset = self.knobs.get('cursor_offset', len(data))
            name = 'imfile-state:%d:%s' % (source.stat().st_ino, w.imfile_id(data[:512]))
            cursor = directory / 'state' / name
            cursor.write_text('{ "filename": %s, "prev_was_nl": 0, "curr_offs": %d, "strt_offs": %d }' % (
                json.dumps(str(source)).replace('/', '\\/'), offset, offset))
            cursor.chmod(0o600)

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
        text = (directory / 'wazuh_alerts.00000001').read_text()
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
            state['stop'].wait(10)

    def stop_unit(self, unit):
        state = self.units.pop(unit)
        state['stop'].set()
        if state['thread']:
            state['thread'].join(5)
        directory = state['directory']
        if state['active'] and directory.exists():
            if state['replay']:
                if not self.knobs.get('keep_queue'):
                    for path in directory.glob('wazuh_alerts*'):
                        path.unlink()
            elif self.knobs.get('queue', 'classic') == 'classic':
                (directory / 'wazuh_alerts.qi').write_text('<OPB:1:qqueue:1:\n+iQueueSize:2:1:6:\n')
                (directory / 'wazuh_alerts.00000001').write_text('<Obj:1:msg:1:\n' + ''.join(
                    '+pszRawMsg:1:%d:%s:\n' % (len(message), message) for message in state['messages']))
            elif self.knobs.get('queue') == 'newer':
                (directory / 'wazuh_alerts.da-engine').write_text('')
                (directory / 'wazuh_alerts.segq').mkdir(exist_ok=True)
        shutil.rmtree(self.proc / str(state['pid']), ignore_errors=True)

    def seed_stale(self, name, active=True):
        """What a coordinator killed in the middle of a probe leaves: the directory and a unit that is still up."""
        directory = self.spool / name
        (directory / 'state').mkdir(parents=True)
        (directory / 'probe.conf').write_text('# stale\n')
        self.units[name + '-1'] = {'pid': 1, 'active': active, 'directory': directory, 'port': 0, 'stop': threading.Event(),
                                   'thread': None, 'messages': [], 'replay': False, 'config': ''}
        return directory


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
        started = host.starts[0]
        directory = str(Path(started['argv'][3]).parent)
        self.assertEqual(Path(started['argv'][3]).name, 'probe.conf')
        self.assertEqual(directory, str(host.starts[1]['argv'][3].rsplit('/', 1)[0]), 'both runs use the one private directory')
        # the file each unit was started with is the probe configuration of the production reader
        for start in host.starts:
            self.assertEqual(drift(production('tcp', 'auto'), start['config'], '/var/spool/rsyslog/pilot-wazuh', directory), [])

    def test_the_private_tree_belongs_to_the_account_the_daemon_drops_to(self):
        host, runner = self.host()
        self.run_probe(runner)
        owners = {path.name: (uid, gid) for path, uid, gid in host.chowns}
        syslog = (os.geteuid(), os.getegid())
        self.assertEqual(owners['state'], syslog)
        self.assertEqual(owners['src'], (0, 0))
        self.assertEqual(owners['alerts'], (0, 0))
        self.assertEqual([uid for path, uid, gid in host.chowns if path.name.startswith(w.RsyslogProbe.PREFIX)], [syslog[0]])

    def test_a_leftover_from_a_killed_controller_is_swept_before_anything_else(self):
        host, runner = self.host()
        stale = host.seed_stale('pilot-wazuh-probe-deadbeef')
        production_spool = host.spool / 'pilot-wazuh'
        (production_spool / 'state').mkdir(parents=True)
        (production_spool / 'wazuh_alerts.00000001').write_text('CURRENT retained queue')
        unrelated = host.spool / 'other-service'
        unrelated.mkdir()
        self.run_probe(runner)
        self.assertFalse(stale.exists())
        self.assertEqual(sorted(os.listdir(host.spool)), ['other-service', 'pilot-wazuh'])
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
    unittest.main()
