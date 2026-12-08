"""Unit controls for playbooks/apply/files/wazuh-agent-hotfix.py (agent version-skew hotfix).

The native tool outputs below are real captures, not guesses (AGENTS.md section 5.6):
  * dpkg-query installed / never-known / known-but-not-installed: Ubuntu 26.04 on the
    developer host, 2026-11-13 (`dpkg-query -W -f='${Status}\\t${Version}\\t${Architecture}'`).
  * the rpm "package wazuh-agent is not installed" answer: the native capture recorded in
    wazuh-transaction.py's Agent.installed() (2026-11-03).
Every refusal case has a passing twin: a control that only ever sees the refusing input
proves nothing about the matcher.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
import unittest.mock

REPO = Path(__file__).resolve().parents[3]
FILES = REPO / 'playbooks/apply/files'
spec = importlib.util.spec_from_file_location('wazuh_agent_hotfix', FILES / 'wazuh-agent-hotfix.py')
hotfix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hotfix)

PREF_OWNED = ('Package: wazuh-agent\nPin: version 4.14.9-1\nPin-Priority: 1000\n\n'
              'Package: wazuh-agent\nPin: version *\nPin-Priority: -1\n')
OWNER = 'a1' * 16
OTHER = 'b2' * 16
KEY_SECRET = 'c0ffee' * 10
CLIENT_KEYS = '003 agent-new.example.org any ' + KEY_SECRET + '\n'


def confirm(kind='skewed', installed='4.14.9-1', registration='none', manager='4.14.1'):
    """What the operator confirmed, as the helper's command line carries it (see Confirmed)."""
    return hotfix.Confirmed(manager, kind, installed, registration.lower())


def confirmed_of(state, manager='4.14.1'):
    """The confirmation a plan made from exactly this inspection would carry."""
    return confirm(hotfix.kind_of(state), state['installed'], hotfix.registration_token(state['registration']), manager)


RESIDUE = confirm(kind='residue', installed='')


class Result:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


class Crash(Exception):
    """A simulated kill of the helper between two effects (not something the helper can catch)."""


class Faults:
    """Counts every effect the removal has on the host and crashes before the crash_at-th one."""
    def __init__(self, crash_at=0):
        self.crash_at, self.count, self.crashed_on = crash_at, 0, None

    def tick(self, what):
        self.count += 1
        if self.count == self.crash_at:
            self.crashed_on = what
            raise Crash(what)


def is_mutation(argv):
    return (argv[0] in ('apt-get', 'dnf') or argv[0] == str(hotfix.AUDIT_LEGACY_RESTART)
            or argv[:2] in (['apt-mark', 'unhold'], ['systemctl', 'stop'], ['systemctl', 'disable'], ['systemctl', 'restart']))


class FakeRunner:
    """Answers the native probes from a table and records every other argv in order.

    A purge or removal really changes what the probes answer afterwards (the package is gone, and
    with it the audit plugin's config), so a rerun on the same fake sees what a rerun on a host would.
    fail_on lists argv prefixes that fail like a native tool that returned non-zero; faults crashes the
    helper before one chosen effect.
    """
    def __init__(self, dpkg=None, rpm=None, held=(), unit=('inactive', 'disabled'), listener=False, stuck_listener=False,
                 no_ss=False, fail_on=(), faults=None, keeps_plugin_config=False):
        self.dpkg, self.rpm, self.held, self.unit = dpkg, rpm, list(held), list(unit)
        self.listener, self.stuck_listener = listener, stuck_listener
        self.no_ss, self.fail_on, self.faults = no_ss, [list(prefix) for prefix in fail_on], faults or Faults()
        self.keeps_plugin_config = keeps_plugin_config
        self.calls = []
        self.at_purge = []

    def run(self, argv, allowed=(0,), timeout=120, operation=None):
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        tool = argv[0]
        if tool == 'ss' and self.no_ss:
            raise hotfix.Refused('operation unavailable or timed out: ' + (operation or tool))
        if is_mutation(argv):
            self.faults.tick(argv)
            if any(argv[:len(prefix)] == prefix for prefix in self.fail_on):
                raise hotfix.Refused('operation failed: ' + (operation or tool) + ' rc=1')
        if tool == 'dpkg-query':
            return self.dpkg
        if tool == 'rpm':
            return self.rpm
        if tool == 'apt-mark' and argv[1] == 'showhold':
            return Result(stdout=''.join(name + '\n' for name in self.held))
        if tool == 'systemctl' and argv[1] == 'is-active':
            return Result(returncode=0 if self.unit[0] == 'active' else 3, stdout=self.unit[0] + '\n')
        if tool == 'systemctl' and argv[1] == 'is-enabled':
            return Result(returncode=0 if self.unit[1].startswith('enabled') else 1, stdout=self.unit[1] + '\n')
        if tool == 'ss' and argv[1:] == ['-xl']:
            # real `ss -xl` shape, AlmaLinux 9.8, with the endpoint a stale audisp-af_unix still listens on
            line = 'u_str LISTEN 0      1                  /var/ossec/queue/sockets/audit 41824             * 0\n'
            return Result(stdout='Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port\n'
                          'u_str LISTEN 0      4096               /run/systemd/private 12 * 0\n' + (line if self.listener else ''))
        if argv == [str(hotfix.AUDIT_LEGACY_RESTART)] or argv == ['systemctl', 'restart', 'auditd']:
            if not self.stuck_listener:
                self.listener = False
            return Result()
        if tool in ('apt-get', 'dnf'):
            # at the moment of the purge: what is still left that a rerun would have to finish?
            self.at_purge.append({'pref': hotfix.PREF.exists(), 'keys': hotfix.CLIENT_KEYS.exists(), 'held': list(self.held),
                                  'owned_lock': hotfix.BEGIN in (hotfix.LOCKS.read_text() if hotfix.LOCKS.exists() else '')})
            # the package and its conffile (the audit plugin config) go; the plugin process auditd started stays
            if tool == 'apt-get':
                self.dpkg = ABSENT_DEB
            else:
                self.rpm = ABSENT_RPM
            if not self.keeps_plugin_config:
                hotfix.AUDIT_PLUGIN.unlink(missing_ok=True)
        if tool == 'systemctl' and argv[1] == 'stop':
            self.unit[0] = 'inactive'
        if tool == 'systemctl' and argv[1] == 'disable':
            self.unit[1] = 'disabled'
        if tool == 'apt-mark' and argv[1] == 'unhold':
            self.held = []
        return Result()

    def mutations(self):
        return [call for call in self.calls if is_mutation(call)]


def installed_deb(version='4.14.9-1', status='install ok installed'):
    return Result(stdout=status + '\t' + version + '\tamd64')


ABSENT_DEB = Result(returncode=1, stderr='dpkg-query: no packages found matching wazuh-agent\n')
KNOWN_NOT_INSTALLED_DEB = Result(stdout='unknown ok not-installed\t\t')
ABSENT_RPM = Result(returncode=1, stdout='package wazuh-agent is not installed\n')


class HotfixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='pilot-agent-hotfix-')
        base = Path(self.tmp.name)
        self.saved = {name: getattr(hotfix, name) for name in ('ROOT', 'PREF', 'LOCKS', 'CLIENT_KEYS', 'AUDIT_PLUGIN', 'AUDIT_RETIRE_WAIT', 'AUDIT_LEGACY_RESTART')}
        hotfix.AUDIT_PLUGIN = base / 'af_wazuh.conf'
        hotfix.AUDIT_RETIRE_WAIT = 3
        hotfix.AUDIT_LEGACY_RESTART = base / 'legacy-restart'
        hotfix.AUDIT_LEGACY_RESTART.write_text('#!/bin/sh\n')
        self.saved_sleep = hotfix.Host.sleep
        hotfix.Host.sleep = staticmethod(lambda seconds: None)
        hotfix.ROOT = base / 'backups'
        hotfix.PREF = base / 'pilot-wazuh-agent'
        hotfix.LOCKS = base / 'versionlock.list'
        hotfix.CLIENT_KEYS = base / 'client.keys'
        # The files are owned by the test user, not root: the production uid check is root-only.
        self.uid = os.geteuid()
        self.read_policy = hotfix.Host.read_policy_file
        hotfix.Host.read_policy_file = staticmethod(self.read_policy_as_current_user)

    def tearDown(self):
        for name, value in self.saved.items():
            setattr(hotfix, name, value)
        hotfix.Host.read_policy_file = self.read_policy
        hotfix.Host.sleep = self.saved_sleep
        self.tmp.cleanup()

    @staticmethod
    def read_policy_as_current_user(path):
        if path.is_symlink():
            raise hotfix.Refused('package policy path is a symlink')
        return path.read_text() if path.exists() else None

    def claim(self, owner=OWNER, component='agent'):
        """The writer claim wazuh-transaction.py writer-claim leaves (same file, same keys)."""
        hotfix.ROOT.mkdir(parents=True, exist_ok=True)
        (hotfix.ROOT / 'writer-active.json').write_text(json.dumps({'owner': owner, 'component': component, 'mode': 'apply'}))

    def deb(self, **kwargs):
        return hotfix.Host('Debian', FakeRunner(**kwargs))

    def skewed(self):
        """The confirmed state of the skewed fixture host: 4.14.9-1 under a 4.14.1 manager, enrolled when client.keys is there."""
        keys = hotfix.CLIENT_KEYS.exists() and hotfix.CLIENT_KEYS.read_text().strip()
        return confirm(registration='003:agent-new.example.org' if keys else 'none')

    def replan(self, family, runner):
        """A rerun begins with a fresh read-only plan of what is there, and confirms exactly that."""
        host = hotfix.Host(family, runner)
        return host, confirmed_of(host.inspect('4.14.1', OWNER))

    def rpm_host(self, **kwargs):
        return hotfix.Host('RedHat', FakeRunner(**kwargs))

    # -- the one comparison -----------------------------------------------------

    def test_only_a_strictly_newer_agent_is_skewed(self):
        for installed, manager, skewed in (
                ('4.14.9-1', '4.14.1', True), ('4.14.10-1', '4.14.9', True), ('4.15.0-1', '4.14.9', True),
                ('5.0.0-1', '4.14.9', True), ('4.14.1-1', '4.14.1', False), ('4.14.1-2', '4.14.1', False),
                ('4.14.0-1', '4.14.1', False), ('4.13.9-1', '4.14.1', False), ('4.9.2-1', '4.14.1', False)):
            with self.subTest(installed=installed, manager=manager):
                state = self.deb(dpkg=installed_deb(installed)).inspect(manager)
                self.assertIs(state['skewed'], skewed)

    def test_numeric_not_lexical_comparison(self):
        # '4.14.10' < '4.14.9' lexically; the hotfix must not remove a 4.14.9 agent from a 4.14.10 manager
        self.assertFalse(self.deb(dpkg=installed_deb('4.14.9-1')).inspect('4.14.10')['skewed'])
        self.assertTrue(self.deb(dpkg=installed_deb('4.14.10-1')).inspect('4.14.9')['skewed'])

    def test_not_installed_is_never_skewed_whatever_the_manager(self):
        for dpkg in (ABSENT_DEB, KNOWN_NOT_INSTALLED_DEB):
            with self.subTest(dpkg=dpkg.stdout or dpkg.stderr):
                state = self.deb(dpkg=dpkg).inspect('')
                self.assertEqual((state['installed'], state['skewed']), ('', False))
        self.assertEqual(self.rpm_host(rpm=ABSENT_RPM).inspect('4.14.1')['installed'], '')

    def test_an_installed_agent_without_a_manager_version_is_refused(self):
        with self.assertRaises(hotfix.Refused):
            self.deb(dpkg=installed_deb()).inspect('')

    def test_unparseable_or_unsupported_versions_are_refused(self):
        for version in ('4.14', '4.14.9~rc1-1', 'banana-1', '04.14.9-1'):
            with self.subTest(agent=version), self.assertRaises(hotfix.Refused):
                self.deb(dpkg=installed_deb(version)).inspect('4.14.1')
        for manager in ('4.13.1', '5.0.0', 'v4.14.1', '4.14'):
            with self.subTest(manager=manager), self.assertRaises(hotfix.Refused):
                self.deb(dpkg=installed_deb('4.14.9-1')).inspect(manager)

    def test_unknown_package_state_is_refused_not_guessed(self):
        for dpkg in (installed_deb(status='deinstall ok config-files'),
                     Result(stdout='install ok installed\t4.14.9-1\tarm64'),
                     Result(stdout='garbage'),
                     Result(returncode=1, stderr='dpkg-query: error: some other failure\n'),
                     Result(returncode=1, stdout='x', stderr='dpkg-query: no packages found matching wazuh-agent\n')):
            with self.subTest(dpkg=dpkg.stdout or dpkg.stderr), self.assertRaises(hotfix.Refused):
                self.deb(dpkg=dpkg).inspect('4.14.1')

    def test_a_hold_status_is_still_an_installed_agent(self):
        state = self.deb(dpkg=installed_deb(status='hold ok installed'), held=['wazuh-agent']).inspect('4.14.1')
        self.assertTrue(state['skewed'])
        self.assertTrue(state['policy']['held'])

    # -- fail closed before any change -----------------------------------------------

    def test_an_active_wazuh_writer_or_journal_refuses_the_host(self):
        for marker in hotfix.WRITER_MARKERS:
            with self.subTest(marker=marker):
                hotfix.ROOT.mkdir(parents=True, exist_ok=True)
                (hotfix.ROOT / marker).write_text('{}')
                with self.assertRaises(hotfix.Refused):
                    self.deb(dpkg=installed_deb()).inspect('4.14.1')
                (hotfix.ROOT / marker).unlink()
        # twin: with no marker the same host is judged
        self.assertTrue(self.deb(dpkg=installed_deb()).inspect('4.14.1')['skewed'])

    def test_a_mutation_runs_only_under_its_own_writer_claim(self):
        for action in ('quiesce', 'remove'):
            hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
            with self.subTest(action=action, case='no owner named'):
                self.claim()
                host = self.deb(dpkg=installed_deb())
                with self.assertRaisesRegex(hotfix.Refused, 'requires the owner'):
                    getattr(host, action)('4.14.1', '', self.skewed())
                self.assertEqual(host.r.mutations(), [])
            with self.subTest(action=action, case='no writer marker at all'):
                (hotfix.ROOT / 'writer-active.json').unlink()
                host = self.deb(dpkg=installed_deb())
                with self.assertRaisesRegex(hotfix.Refused, 'does not hold the Wazuh writer claim'):
                    getattr(host, action)('4.14.1', OWNER, self.skewed())
                self.assertEqual(host.r.mutations(), [])
            with self.subTest(action=action, case="another writer's marker"):
                self.claim(owner=OTHER)
                host = self.deb(dpkg=installed_deb())
                with self.assertRaisesRegex(hotfix.Refused, 'writer or unfinished transaction is active'):
                    getattr(host, action)('4.14.1', OWNER, self.skewed())
                self.assertEqual(host.r.mutations(), [])
            with self.subTest(action=action, case='a central claim with our owner id'):
                self.claim(component='central')
                with self.assertRaisesRegex(hotfix.Refused, 'writer or unfinished transaction is active'):
                    getattr(self.deb(dpkg=installed_deb()), action)('4.14.1', OWNER, self.skewed())
            with self.subTest(action=action, case='an unfinished journal next to our claim'):
                self.claim()
                (hotfix.ROOT / 'agent-active.json').write_text('{}')
                with self.assertRaisesRegex(hotfix.Refused, 'agent-active.json'):
                    getattr(self.deb(dpkg=installed_deb()), action)('4.14.1', OWNER, self.skewed())
                (hotfix.ROOT / 'agent-active.json').unlink()
            with self.subTest(action=action, case='twin: our own claim is accepted'):
                self.claim()
                self.assertTrue(getattr(self.deb(dpkg=installed_deb()), action)('4.14.1', OWNER, self.skewed())['changed'] in (True, False))
        # a read-only inspection accepts no writer at all, not even a claim of ours
        with self.assertRaises(hotfix.Refused):
            self.deb(dpkg=installed_deb()).inspect('4.14.1')

    def test_foreign_preference_content_refuses(self):
        hotfix.PREF.write_text('Package: wazuh-agent\nPin: version 4.14.9-1\nPin-Priority: 990\n')
        with self.assertRaises(hotfix.Refused):
            self.deb(dpkg=installed_deb()).inspect('4.14.1')
        hotfix.PREF.write_text(PREF_OWNED)
        self.assertTrue(self.deb(dpkg=installed_deb()).inspect('4.14.1')['policy']['owned'])

    def test_versionlock_block_ownership(self):
        owned = 'wazuh-agent-0:4.14.9-1.x86_64\n'
        rpm = Result(stdout='4.14.9-1\tx86_64')
        hotfix.LOCKS.write_text('foo-0:1.0-1.x86_64\n' + hotfix.BEGIN + owned + hotfix.END)
        state = self.rpm_host(rpm=rpm).inspect('4.14.1')
        self.assertTrue(state['policy']['owned'])
        self.assertFalse(state['policy']['foreign_overlap'])
        for text in (hotfix.BEGIN + 'wazuh-agent-0:4.14.9-1.noarch\n' + hotfix.END,
                     hotfix.BEGIN + owned,                                         # END missing
                     hotfix.BEGIN + owned + hotfix.END + hotfix.BEGIN + owned + hotfix.END):
            with self.subTest(text=text), self.assertRaises(hotfix.Refused):
                hotfix.LOCKS.write_text(text)
                self.rpm_host(rpm=rpm).inspect('4.14.1')

    def test_a_foreign_rule_naming_the_agent_refuses_only_a_skewed_host(self):
        hotfix.LOCKS.write_text('wazuh-agent-0:4.14.9-1.x86_64\n')
        with self.assertRaises(hotfix.Refused):
            self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64')).inspect('4.14.1')
        # a compatible host with the same foreign rule is none of this hotfix's business
        self.assertFalse(self.rpm_host(rpm=Result(stdout='4.14.1-1\tx86_64')).inspect('4.14.1')['skewed'])

    # -- enrollment ------------------------------------------------------------------

    def test_registration_reports_id_and_name_and_never_the_key(self):
        hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
        state = self.deb(dpkg=installed_deb()).inspect('4.14.1')
        self.assertEqual(state['registration'], {'id': '003', 'name': 'agent-new.example.org'})
        self.assertNotIn(KEY_SECRET, json.dumps(state))

    def test_a_malformed_client_keys_refuses_a_skewed_host_only(self):
        for text in ('003 only-two-fields\n', 'xx1 name any key\n', '003 a any k\n004 b any k\n'):
            hotfix.CLIENT_KEYS.write_text(text)
            with self.subTest(text=text), self.assertRaises(hotfix.Refused):
                self.deb(dpkg=installed_deb()).inspect('4.14.1')
            # twin: the same file on a compatible host is ignored, so one odd host cannot stop the run
            state = self.deb(dpkg=installed_deb('4.14.1-1')).inspect('4.14.1')
            self.assertFalse(state['skewed'])
            self.assertIsNone(state['registration'])

    def test_no_enrollment_is_none(self):
        self.assertIsNone(self.deb(dpkg=installed_deb()).inspect('4.14.1')['registration'])
        hotfix.CLIENT_KEYS.write_text('')
        self.assertIsNone(self.deb(dpkg=installed_deb()).inspect('4.14.1')['registration'])

    # -- mutation --------------------------------------------------------------------

    def test_a_compatible_host_is_never_changed(self):
        for action in ('quiesce', 'remove'):
            with self.subTest(action=action):
                self.claim()
                host = self.deb(dpkg=installed_deb('4.14.1-1'))
                hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
                with self.assertRaisesRegex(hotfix.Refused, 'agent state changed since it was confirmed'):
                    getattr(host, action)('4.14.1', OWNER, self.skewed())
                self.assertEqual(host.r.mutations(), [])
                self.assertTrue(hotfix.CLIENT_KEYS.exists())

    def test_debian_removal_order_and_scope(self):
        self.claim()
        hotfix.PREF.write_text(PREF_OWNED)
        hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
        host = self.deb(dpkg=installed_deb(status='hold ok installed'), held=['wazuh-agent'], unit=['active', 'enabled'])
        self.assertTrue(host.quiesce('4.14.1', OWNER, self.skewed())['changed'])
        self.assertEqual(host.r.unit, ['inactive', 'disabled'])
        self.assertTrue(hotfix.CLIENT_KEYS.exists(), 'quiesce must delete nothing')
        self.assertTrue(host.remove('4.14.1', OWNER, self.skewed())['changed'])
        mutations = host.r.mutations()
        # unhold first (apt refuses to remove a held package), then purge, never plain remove
        unhold = mutations.index(['apt-mark', 'unhold', 'wazuh-agent'])
        purge = next(i for i, call in enumerate(mutations) if call[:2] == ['apt-get', 'purge'])
        self.assertLess(unhold, purge)
        self.assertEqual(mutations[purge][-1], 'wazuh-agent')
        self.assertIn('DPkg::Lock::Timeout=300', mutations[purge])
        self.assertFalse(any(call[:2] == ['apt-get', 'remove'] for call in mutations))
        self.assertFalse(hotfix.PREF.exists())
        self.assertFalse(hotfix.CLIENT_KEYS.exists())

    def test_the_purge_is_the_last_step_that_can_strand_a_host(self):
        # By the time the package is purged everything else a rerun could not see any more is already
        # gone: the hold or versionlock block, the apt preference and client.keys. What is left after
        # the purge is only the audit plugin, which a rerun still finds (see residue below).
        self.claim()
        hotfix.PREF.write_text(PREF_OWNED)
        hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
        deb = self.deb(dpkg=installed_deb(status='hold ok installed'), held=['wazuh-agent'])
        deb.remove('4.14.1', OWNER, self.skewed())
        self.assertEqual(deb.r.at_purge, [{'pref': False, 'keys': False, 'held': [], 'owned_lock': False}])
        hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
        hotfix.LOCKS.write_text('foo-0:1.0-1.x86_64\n' + hotfix.BEGIN + 'wazuh-agent-0:4.14.9-1.x86_64\n' + hotfix.END)
        rpm = self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64'))
        rpm.remove('4.14.1', OWNER, self.skewed())
        self.assertEqual(rpm.r.at_purge, [{'pref': False, 'keys': False, 'held': [], 'owned_lock': False}])
        self.assertEqual(hotfix.LOCKS.read_text(), 'foo-0:1.0-1.x86_64\n')

    def build(self, family, listener, faults=None, **runner):
        """A skewed host in the shape the fixture makes: held, pilot policy, enrolled, plugin config and listener."""
        self.claim()
        hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
        if listener:
            hotfix.AUDIT_PLUGIN.write_text('active = yes\n')
        if family == 'Debian':
            hotfix.PREF.write_text(PREF_OWNED)
            return self.deb(dpkg=installed_deb(status='hold ok installed'), held=['wazuh-agent'], listener=listener,
                            faults=faults, **runner)
        hotfix.LOCKS.write_text('foo-0:1.0-1.x86_64\n' + hotfix.BEGIN + 'wazuh-agent-0:4.14.9-1.x86_64\n' + hotfix.END)
        return self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64'), listener=listener, faults=faults, **runner)

    def reset(self):
        for path in (hotfix.PREF, hotfix.LOCKS, hotfix.CLIENT_KEYS, hotfix.AUDIT_PLUGIN):
            path.unlink(missing_ok=True)

    def release(self):
        """No writer claim: what a read-only inspect (the observation) runs under."""
        (hotfix.ROOT / 'writer-active.json').unlink(missing_ok=True)

    def act(self, host, action):
        """Run one helper action the way the playbook does: inspect read-only, the others under our own claim."""
        if action == 'inspect':
            self.release()
            return host.inspect('4.14.1')
        self.claim()
        return getattr(host, action)('4.14.1', OWNER, self.skewed())

    def test_a_crash_between_any_two_effects_leaves_a_host_the_rerun_selects_and_finishes(self):
        # The resume claim, proved for every point at once: kill the helper before each of its effects
        # in turn (policy release, client.keys, the purge, the auditd restart), then rerun on what that
        # left. Every time the host must still be selected (skewed while the package is installed,
        # residue once only the audit plugin is left) and the rerun must reach the verified end state.
        for family in ('Debian', 'RedHat'):
            for listener in (True, False):
                points = 0
                for crash_at in range(1, 20):
                    with self.subTest(family=family, listener=listener, crash_at=crash_at):
                        self.reset()
                        faults = Faults(crash_at)
                        host = self.build(family, listener, faults=faults)
                        real_unlink, real_write = os.unlink, hotfix.Host.atomic_write

                        def unlink(path, *a, **k):
                            if str(path) in (str(hotfix.PREF), str(hotfix.CLIENT_KEYS)):
                                faults.tick(('unlink', str(path)))
                            return real_unlink(path, *a, **k)

                        def write(path, text):
                            faults.tick(('atomic_write', str(path)))
                            return real_write(path, text)

                        with unittest.mock.patch.object(hotfix.os, 'unlink', unlink), \
                                unittest.mock.patch.object(hotfix.Host, 'atomic_write', staticmethod(write)):
                            try:
                                host.remove('4.14.1', OWNER, self.skewed())
                                crashed = False
                            except Crash:
                                crashed = True
                        if not crashed:
                            break
                        points += 1
                        purged = host.r.dpkg is ABSENT_DEB or host.r.rpm is ABSENT_RPM
                        # the rerun sees only what is on the host: a fresh helper, the same fake host
                        again = hotfix.Host(family, host.r)
                        host.r.faults = Faults()
                        state = again.inspect('4.14.1', OWNER)
                        if not purged:
                            self.assertTrue(state['skewed'], 'a crash before the purge must leave the package installed and skewed')
                            self.assertFalse(state['residue'])
                        else:
                            self.assertTrue(state['residue'] and not state['skewed'], 'after the purge only the audit plugin may be left')
                            self.assertEqual(state['audit_orphaned'], listener)
                        if state['skewed'] or state['residue']:
                            again.remove('4.14.1', OWNER, confirmed_of(state))
                        self.assertEqual(again.verify(), {'removed': True})
                        self.assertFalse(host.r.listener)
                # Debian: unhold, preference, keys, purge (+ restart); RedHat: versionlock, keys, dnf (+ restart)
                self.assertEqual(points, {'Debian': 4, 'RedHat': 3}[family] + (1 if listener else 0),
                                 'the sweep must reach every effect of the removal')

    def test_a_removal_that_purges_first_would_strand_the_host(self):
        # The control for the sweep above, on the order this change replaced: purge first, then the policy
        # release and client.keys. Run the same crash (after the purge, before client.keys) against it:
        # no package, no orphaned plugin, only a stale client.keys left, which a rerun never selects.
        self.claim()
        hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
        host = self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64'))
        host.purge_package()
        again = hotfix.Host('RedHat', host.r)
        state = again.inspect('4.14.1', OWNER)
        self.assertFalse(state['skewed'] or state['residue'], 'nothing selects a host that has no package and no orphaned plugin')
        self.assertTrue(state['enrolled'], 'yet its client.keys is still there: this is the stranded host')
        with self.assertRaisesRegex(hotfix.Refused, 'changed since it was confirmed'):
            again.remove('4.14.1', OWNER, self.skewed())
        with self.assertRaisesRegex(hotfix.Refused, 'client.keys'):
            again.verify()

    def test_a_purge_that_fails_leaves_the_package_installed_and_a_rerun_finishes(self):
        for family, tool in (('Debian', 'apt-get'), ('RedHat', 'dnf')):
            with self.subTest(family=family):
                self.reset()
                host = self.build(family, True, fail_on=[[tool]])
                with self.assertRaisesRegex(hotfix.Refused, 'purge|remove the agent package'):
                    host.remove('4.14.1', OWNER, self.skewed())
                state = hotfix.Host(family, host.r).inspect('4.14.1', OWNER)
                self.assertTrue(state['skewed'] and state['installed'])
                self.assertIsNone(state['registration'], 'client.keys went before the purge, the manager was already told')
                host.r.fail_on = []
                again, confirmed = self.replan(family, host.r)
                again.remove('4.14.1', OWNER, confirmed)
                self.assertEqual(hotfix.Host(family, host.r).verify(), {'removed': True})

    def test_redhat_removal_keeps_foreign_versionlock_rules(self):
        self.claim()
        hotfix.LOCKS.write_text('foo-0:1.0-1.x86_64\n' + hotfix.BEGIN + 'wazuh-agent-0:4.14.9-1.x86_64\n' + hotfix.END + 'bar-0:2-1.x86_64\n')
        host = self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64'))
        self.assertTrue(host.remove('4.14.1', OWNER, self.skewed())['changed'])
        self.assertEqual(hotfix.LOCKS.read_text(), 'foo-0:1.0-1.x86_64\nbar-0:2-1.x86_64\n')
        self.assertEqual(host.r.mutations(), [['dnf', 'remove', '-y', 'wazuh-agent']])

    # -- residue: the only post-purge state a removal can strand ---------------------------

    def test_residue_is_no_package_and_an_orphaned_plugin_and_nothing_else(self):
        for name, host, prepare, residue in (
                ('no package, orphaned plugin', self.deb(dpkg=ABSENT_DEB, listener=True), lambda: None, True),
                ('known-not-installed record, orphaned plugin', self.deb(dpkg=KNOWN_NOT_INSTALLED_DEB, listener=True), lambda: None, True),
                ('rpm: no package, orphaned plugin', self.rpm_host(rpm=ABSENT_RPM, listener=True), lambda: None, True),
                ('no package, no listener', self.deb(dpkg=ABSENT_DEB), lambda: None, False),
                ('no package, listener but the plugin config is back (someone owns it)', self.deb(dpkg=ABSENT_DEB, listener=True),
                 lambda: hotfix.AUDIT_PLUGIN.write_text('active = yes\n'), False),
                ('no package, stale client.keys only', self.deb(dpkg=ABSENT_DEB), lambda: hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS), False),
                ('no package, pilot preference only', self.deb(dpkg=ABSENT_DEB), lambda: hotfix.PREF.write_text(PREF_OWNED), False),
                ('installed and compatible, listener', self.deb(dpkg=installed_deb('4.14.1-1'), listener=True), lambda: None, False),
                ('installed and skewed, listener', self.deb(dpkg=installed_deb(), listener=True), lambda: None, False)):
            with self.subTest(name):
                self.reset()
                prepare()
                state = host.inspect('4.14.1')
                self.assertIs(state['residue'], residue)
                self.assertFalse(state['residue'] and state['skewed'], 'residue never means newer than the manager')

    def test_a_residue_host_is_actionable_and_only_its_audit_plugin_is_retired(self):
        self.claim()
        host = self.rpm_host(rpm=ABSENT_RPM, listener=True)
        self.assertEqual(host.remove('4.14.1', OWNER, RESIDUE),
                         {'changed': True, 'kind': 'residue', 'installed': '', 'manager': '4.14.1', 'registration': None})
        self.assertFalse(host.r.listener)
        self.assertEqual(host.r.mutations(), [[str(hotfix.AUDIT_LEGACY_RESTART)]])
        self.assertEqual(host.verify(), {'removed': True})
        # quiesce has nothing to stop on a host with no package, and says so
        self.assertEqual(self.rpm_host(rpm=ABSENT_RPM, listener=True).quiesce('4.14.1', OWNER, RESIDUE),
                         {'changed': False, 'kind': 'residue', 'installed': '', 'manager': '4.14.1', 'registration': None})
        # and with nothing at all left the rerun is refused, not a silent no-op that hides a wrong target
        with self.assertRaisesRegex(hotfix.Refused, 'agent state changed since it was confirmed'):
            self.rpm_host(rpm=ABSENT_RPM).remove('4.14.1', OWNER, RESIDUE)

    def test_a_host_that_merely_lacks_the_package_is_never_touched(self):
        # stale client.keys / a pilot policy file without a package and without an orphaned plugin is not a
        # state this hotfix produces any more, and a host that never had the agent must not be changed
        for action in ('quiesce', 'remove'):
            with self.subTest(action=action):
                self.reset()
                self.claim()
                hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
                hotfix.PREF.write_text(PREF_OWNED)
                host = self.deb(dpkg=ABSENT_DEB)
                with self.assertRaisesRegex(hotfix.Refused, 'agent state changed since it was confirmed'):
                    getattr(host, action)('4.14.1', OWNER, self.skewed())
                self.assertEqual(host.r.mutations(), [])
                self.assertTrue(hotfix.CLIENT_KEYS.exists() and hotfix.PREF.exists())

    def test_a_residue_host_keeps_what_is_not_the_audit_plugin(self):
        # the residue branch retires the plugin only; a stale client.keys on such a host is reported by
        # verify (a named refusal), not silently deleted by a branch that was selected for another reason
        self.claim()
        hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
        host = self.deb(dpkg=ABSENT_DEB, listener=True)
        host.remove('4.14.1', OWNER, RESIDUE)
        self.assertTrue(hotfix.CLIENT_KEYS.exists())
        with self.assertRaisesRegex(hotfix.Refused, 'client.keys'):
            host.verify()

    def test_a_failed_retirement_after_the_purge_leaves_residue_and_the_rerun_finishes(self):
        for family in ('Debian', 'RedHat'):
            for name, runner in (('listener survives the restart', dict(stuck_listener=True)),
                                 ('the restart itself fails', dict(fail_on=[['systemctl', 'restart', 'auditd'] if family == 'Debian' else [str(hotfix.AUDIT_LEGACY_RESTART)]]))):
                with self.subTest(family=family, failure=name):
                    self.reset()
                    host = self.build(family, True, **runner)
                    with self.assertRaises(hotfix.Refused):
                        host.remove('4.14.1', OWNER, self.skewed())
                    # the package is gone, the policy and keys are gone, the plugin is not
                    self.assertFalse(hotfix.CLIENT_KEYS.exists() or hotfix.PREF.exists())
                    self.assertFalse(hotfix.LOCKS.exists() and hotfix.BEGIN in hotfix.LOCKS.read_text())
                    state = hotfix.Host(family, host.r).inspect('4.14.1', OWNER)
                    self.assertEqual((state['installed'], state['skewed'], state['residue']), ('', False, True))
                    host.r.stuck_listener, host.r.fail_on = False, []
                    again, confirmed = self.replan(family, host.r)
                    again.remove('4.14.1', OWNER, confirmed)
                    self.assertEqual(hotfix.Host(family, host.r).verify(), {'removed': True})

    # -- the audit plugin the RPM removal leaves running (EL) ---------------------------

    def restarts(self, host):
        return [call for call in host.r.calls if call == [str(hotfix.AUDIT_LEGACY_RESTART)] or call == ['systemctl', 'restart', 'auditd']]

    def test_redhat_removal_restarts_auditd_through_its_legacy_action(self):
        self.claim()
        host = self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64'), listener=True)
        self.assertTrue(host.remove('4.14.1', OWNER, self.skewed())['changed'])
        # EL refuses `systemctl restart auditd` (RefuseManualStop): the package's own legacy action is used
        self.assertEqual(self.restarts(host), [[str(hotfix.AUDIT_LEGACY_RESTART)]])
        self.assertFalse(host.r.listener)
        # never the lighter ways that real hosts showed leave the plugin dispatcher unrecoverable
        self.assertFalse([c for c in host.r.calls if c[:2] == ['systemctl', 'kill']])
        order = [c[0] + ' ' + c[1] if len(c) > 1 else c[0] for c in host.r.calls if c[0] == 'dnf' or c[0] == str(hotfix.AUDIT_LEGACY_RESTART)]
        self.assertEqual(order, ['dnf remove', str(hotfix.AUDIT_LEGACY_RESTART)], 'the restart comes after the package is gone')

    def test_debian_removal_restarts_auditd_with_systemctl(self):
        self.claim()
        host = self.deb(dpkg=installed_deb(), listener=True)
        host.remove('4.14.1', OWNER, self.skewed())
        self.assertEqual(self.restarts(host), [['systemctl', 'restart', 'auditd']])
        self.assertFalse(host.r.listener)

    def test_auditd_is_left_alone_when_nothing_is_orphaned(self):
        self.claim()
        cases = {
            'config still present (someone owns it)': (dict(listener=True, keeps_plugin_config=True), lambda: hotfix.AUDIT_PLUGIN.write_text('active = yes\n')),
            'no listener': (dict(listener=False), lambda: None),
        }
        for name, (kwargs, prepare) in cases.items():
            with self.subTest(name):
                if hotfix.AUDIT_PLUGIN.exists():
                    hotfix.AUDIT_PLUGIN.unlink()
                prepare()
                host = self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64'), **kwargs)
                host.remove('4.14.1', OWNER, self.skewed())
                self.assertEqual(self.restarts(host), [])

    def test_a_missing_legacy_action_refuses_a_skewed_host_before_anything_changes(self):
        # EL needs auditd's legacy restart action after the purge. Found out only then, it would strand
        # the host with no package; inspect refuses while the package is still installed.
        hotfix.AUDIT_LEGACY_RESTART.unlink()
        for action in ('inspect', 'quiesce', 'remove'):
            with self.subTest(action=action):
                host = self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64'), listener=True)
                with self.assertRaisesRegex(hotfix.Refused, 'no supported way to restart auditd'):
                    self.act(host, action)
                self.assertEqual(host.r.mutations(), [])

    def test_the_restart_capability_is_only_demanded_where_it_can_matter(self):
        hotfix.AUDIT_LEGACY_RESTART.unlink()
        # twins of the refusal above: a compatible EL host, a Debian host (systemctl restart, not the legacy
        # action) and a skewed EL host that does have the action are all judged normally
        self.assertFalse(self.rpm_host(rpm=Result(stdout='4.14.1-1\tx86_64')).inspect('4.14.1')['skewed'])
        self.assertTrue(self.deb(dpkg=installed_deb()).inspect('4.14.1')['skewed'])
        hotfix.AUDIT_LEGACY_RESTART.write_text('#!/bin/sh\n')
        self.assertTrue(self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64')).inspect('4.14.1')['skewed'])

    def test_a_residue_host_without_the_legacy_action_is_refused_when_it_would_need_it(self):
        # nothing is left to strand once the package is gone, so the refusal comes at the retirement and is typed
        self.claim()
        hotfix.AUDIT_LEGACY_RESTART.unlink()
        host = self.rpm_host(rpm=ABSENT_RPM, listener=True)
        with self.assertRaisesRegex(hotfix.Refused, 'no supported way to restart auditd'):
            host.remove('4.14.1', OWNER, RESIDUE)
        self.assertEqual(host.r.mutations(), [])

    def test_a_missing_ss_refuses_a_skewed_host_before_anything_changes(self):
        # ss is what tells the removal whether the audit plugin was orphaned; a purge done on a host where it
        # does not run could not finish the job
        hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
        for family in ('Debian', 'RedHat'):
            for action in ('inspect', 'quiesce', 'remove'):
                with self.subTest(family=family, action=action):
                    host = (self.deb(dpkg=installed_deb(), no_ss=True) if family == 'Debian'
                            else self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64'), no_ss=True))
                    with self.assertRaisesRegex(hotfix.Refused, 'ss -xl'):
                        self.act(host, action)
                    self.assertEqual(host.r.mutations(), [])
                    self.assertTrue(hotfix.CLIENT_KEYS.exists())
        # twin: the same hosts with a working ss are judged
        self.assertTrue(self.act(self.deb(dpkg=installed_deb()), 'inspect')['skewed'])
        self.assertTrue(self.act(self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64')), 'inspect')['skewed'])

    def test_a_listener_that_survives_the_restart_refuses(self):
        self.claim()
        host = self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64'), listener=True, stuck_listener=True)
        with self.assertRaisesRegex(hotfix.Refused, 'still present after restarting auditd'):
            host.remove('4.14.1', OWNER, self.skewed())

    def test_verify_fails_while_the_endpoint_listener_remains(self):
        with self.assertRaisesRegex(hotfix.Refused, 'who-data endpoint'):
            self.rpm_host(rpm=ABSENT_RPM, listener=True).verify()
        self.assertEqual(self.rpm_host(rpm=ABSENT_RPM).verify(), {'removed': True})

    def test_verify_demands_the_whole_end_state(self):
        clean = self.deb(dpkg=ABSENT_DEB)
        self.assertEqual(clean.verify(), {'removed': True})
        for name, host, prepare in (
                ('still installed', self.deb(dpkg=installed_deb()), lambda: None),
                ('preference left', self.deb(dpkg=ABSENT_DEB), lambda: hotfix.PREF.write_text(PREF_OWNED)),
                ('hold left', self.deb(dpkg=ABSENT_DEB, held=['wazuh-agent']), lambda: None),
                ('client.keys left', self.deb(dpkg=ABSENT_DEB), lambda: hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)),
                ('unit enabled', self.deb(dpkg=ABSENT_DEB, unit=['inactive', 'enabled']), lambda: None),
                ('unit active', self.deb(dpkg=ABSENT_DEB, unit=['active', 'disabled']), lambda: None)):
            with self.subTest(name):
                for path in (hotfix.PREF, hotfix.CLIENT_KEYS):
                    if path.exists():
                        path.unlink()
                prepare()
                with self.assertRaises(hotfix.Refused):
                    host.verify()

    # -- the confirmed state: what is read NOW, under the claim, must still be what was confirmed ----------

    def skewed_host(self, keys=CLIENT_KEYS, family='Debian', **runner):
        """A skewed host (4.14.9-1 under a 4.14.1 manager) with the given client.keys, under our own writer claim."""
        self.reset()
        self.claim()
        if keys is not None:
            hotfix.CLIENT_KEYS.write_text(keys)
        if family == 'Debian':
            return self.deb(dpkg=installed_deb(), **runner)
        return self.rpm_host(rpm=Result(stdout='4.14.9-1\tx86_64'), **runner)

    def untouched(self, host, *, keys=True):
        self.assertEqual(host.r.mutations(), [], 'a refused mutation must not have run any effect')
        self.assertEqual(hotfix.CLIENT_KEYS.exists(), keys)

    def test_a_confirmation_that_no_longer_holds_refuses_before_any_effect(self):
        # Every field of the confirmation, moved one at a time. quiesce and remove are the two mutating actions;
        # each refusal is typed, names the field and never a value, and leaves the host exactly as it was.
        other_key = '009 agent-new.example.org any ' + KEY_SECRET + '\n'
        renamed = '003 somebody-else.example.org any ' + KEY_SECRET + '\n'
        cases = (
            # (name, client.keys now, confirmed, text)
            ('the manager was upgraded', CLIENT_KEYS, confirm(registration='003:agent-new.example.org', manager='4.14.11'), 'manager release changed since it was confirmed'),
            ('confirmed as residue, a package is installed now', CLIENT_KEYS, confirm(kind='residue', installed='', registration='none'), 'agent state changed since it was confirmed \\(kind\\)'),
            ('another version is installed now', CLIENT_KEYS, confirm(installed='4.14.10-1', registration='003:agent-new.example.org'), 'agent state changed since it was confirmed \\(installed version\\)'),
            ('same name, a new ID', other_key, confirm(registration='003:agent-new.example.org'), 'agent state changed since it was confirmed \\(enrollment\\)'),
            ('same ID, another name', renamed, confirm(registration='003:agent-new.example.org'), 'agent state changed since it was confirmed \\(enrollment\\)'),
            ('no enrollment was confirmed, client.keys has one now', CLIENT_KEYS, confirm(registration='none'), 'agent state changed since it was confirmed \\(enrollment\\)'),
            ('an enrollment was confirmed, client.keys has none now', None, confirm(registration='003:agent-new.example.org'), 'agent state changed since it was confirmed \\(enrollment\\)'),
        )
        for action in ('quiesce', 'remove'):
            for name, keys, confirmed, text in cases:
                with self.subTest(action=action, case=name):
                    host = self.skewed_host(keys)
                    with self.assertRaisesRegex(hotfix.Refused, text):
                        getattr(host, action)('4.14.1', OWNER, confirmed)
                    self.untouched(host, keys=keys is not None)

    def test_the_confirmation_that_holds_is_accepted_whatever_the_spelling_of_the_name(self):
        # twin of the refusals: the same host with a confirmation that is true of it runs, and the name of the
        # enrollment compares case-insensitively (hostnames do not distinguish case)
        for registration in ('003:agent-new.example.org', '003:AGENT-NEW.Example.ORG'):
            for action in ('quiesce', 'remove'):
                with self.subTest(action=action, registration=registration):
                    host = self.skewed_host()
                    result = getattr(host, action)('4.14.1', OWNER, hotfix.Confirmed('4.14.1', 'skewed', '4.14.9-1', registration.lower()))
                    self.assertEqual(result['kind'], 'skewed')
                    self.assertEqual(result['registration'], {'id': '003', 'name': 'agent-new.example.org'})
        # and a host with no enrollment, confirmed as having none
        host = self.skewed_host(keys=None)
        self.assertEqual(host.remove('4.14.1', OWNER, confirm())['registration'], None)

    def test_a_residue_host_that_became_skewed_is_refused_and_the_reverse(self):
        # the playbook's observation said residue; by the time the writer is claimed a package is back (or the other
        # way round: it was skewed, something purged it). Neither is changed by a confirmation that is no longer true.
        host = self.skewed_host(keys=None)
        with self.assertRaisesRegex(hotfix.Refused, 'agent state changed since it was confirmed'):
            host.remove('4.14.1', OWNER, RESIDUE)
        self.untouched(host, keys=False)
        gone = self.skewed_host(keys=None)
        gone.r.dpkg, gone.r.listener = ABSENT_DEB, True
        with self.assertRaisesRegex(hotfix.Refused, 'agent state changed since it was confirmed'):
            gone.remove('4.14.1', OWNER, confirm())
        self.untouched(gone, keys=False)
        # twin: the host that really is residue is cleaned under the residue confirmation
        self.assertTrue(gone.remove('4.14.1', OWNER, RESIDUE)['changed'])

    def test_a_manager_that_moved_is_refused_even_when_the_agent_is_still_newer(self):
        # 4.14.9 agent under a 4.14.1 manager was confirmed; the manager is 4.14.5 now, the agent is STILL newer, but
        # the confirmation was about a different manager, so nothing is changed
        host = self.skewed_host()
        with self.assertRaisesRegex(hotfix.Refused, 'manager release changed since it was confirmed'):
            host.remove('4.14.5', OWNER, self.skewed())
        self.untouched(host)

    def test_a_manager_upgrade_that_makes_the_agent_compatible_names_the_manager_not_the_agent(self):
        host = self.skewed_host()
        with self.assertRaisesRegex(hotfix.Refused, 'manager release changed since it was confirmed'):
            host.quiesce('4.14.11', OWNER, self.skewed())
        self.untouched(host)

    def test_a_mutating_action_without_the_confirmed_state_is_refused(self):
        for action in ('quiesce', 'remove'):
            with self.subTest(action=action):
                host = self.skewed_host()
                with self.assertRaisesRegex(hotfix.Refused, 'requires the confirmed state'):
                    getattr(host, action)('4.14.1', OWNER)
                self.untouched(host)

    def test_client_keys_is_compared_again_right_before_it_is_deleted(self):
        # the deregistration on the manager used the confirmed ID. If client.keys holds another enrollment by the
        # time the deletion is reached (a re-enrollment after the comparison at the start), it is NOT deleted and
        # the package is NOT purged: nothing may delete an enrollment the manager was never told about.
        host = self.skewed_host()
        real_release = hotfix.Host.release_policy

        def release_then_reenroll(self_, state):
            changed = real_release(self_, state)
            hotfix.CLIENT_KEYS.write_text('009 agent-new.example.org any ' + KEY_SECRET + '\n')
            return changed

        with unittest.mock.patch.object(hotfix.Host, 'release_policy', release_then_reenroll):
            with self.assertRaisesRegex(hotfix.Refused, 'agent state changed since it was confirmed \\(enrollment\\)'):
                host.remove('4.14.1', OWNER, self.skewed())
        self.assertEqual(hotfix.CLIENT_KEYS.read_text().split()[0], '009', 'the new enrollment was deleted')
        self.assertFalse([c for c in host.r.calls if c[0] == 'apt-get'], 'the package was purged')
        # twin: the same removal with client.keys unchanged between the two reads deletes it and purges
        twin = self.skewed_host()
        self.assertTrue(twin.remove('4.14.1', OWNER, self.skewed())['changed'])
        self.assertFalse(hotfix.CLIENT_KEYS.exists())
        self.assertTrue([c for c in twin.r.calls if c[0] == 'apt-get'])

    def test_what_a_mutation_reports_is_what_it_found_under_the_claim(self):
        # the playbook's result marker is built from this, not from the read-only observation it made earlier
        host = self.skewed_host()
        quiesced = host.quiesce('4.14.1', OWNER, self.skewed())
        self.assertEqual({k: quiesced[k] for k in ('kind', 'installed', 'manager', 'registration')},
                         {'kind': 'skewed', 'installed': '4.14.9-1', 'manager': '4.14.1',
                          'registration': {'id': '003', 'name': 'agent-new.example.org'}})
        removed = host.remove('4.14.1', OWNER, self.skewed())
        self.assertEqual(set(removed), {'changed', 'kind', 'installed', 'manager', 'registration'})
        self.assertEqual((removed['kind'], removed['installed'], removed['manager']), ('skewed', '4.14.9-1', '4.14.1'))
        self.assertNotIn(KEY_SECRET, json.dumps(removed), 'the key must never be reported')
        # quiesce and remove report the same shape
        self.assertEqual(set(quiesced), set(removed))

    # -- the command line ---------------------------------------------------------------------------

    def run_main(self, host, *args):
        out = io.StringIO()
        with unittest.mock.patch.object(hotfix.os, 'geteuid', return_value=0), \
                unittest.mock.patch.object(hotfix, 'Runner', lambda: host.r), \
                contextlib.redirect_stdout(out):
            code = hotfix.main(list(args))
        return code, json.loads(out.getvalue())

    def confirmed_args(self, manager='4.14.1', kind='skewed', installed='4.14.9-1', registration='003:agent-new.example.org'):
        return ['--confirmed-manager', manager, '--confirmed-kind', kind, '--confirmed-installed', installed, '--confirmed-registration', registration]

    def test_the_command_line_carries_the_confirmed_state_to_every_mutating_action(self):
        for action in ('quiesce', 'remove'):
            host = self.skewed_host()
            code, value = self.run_main(host, action, '--family', 'Debian', '--manager', '4.14.1', '--owner', OWNER, *self.confirmed_args())
            self.assertEqual((code, value['kind'], value['manager']), (0, 'skewed', '4.14.1'), action)
            # a confirmation that moved is the typed refusal, exit 1, with no effect
            host = self.skewed_host()
            code, value = self.run_main(host, action, '--family', 'Debian', '--manager', '4.14.1', '--owner', OWNER,
                                        *self.confirmed_args(installed='4.14.10-1'))
            self.assertEqual(code, 1, action)
            self.assertEqual(value['error_kind'], 'refused')
            self.assertIn('agent state changed since it was confirmed', value['error'])
            self.untouched(host)
            # the manager the playbook re-read is the one compared (--manager is the CURRENT one)
            host = self.skewed_host()
            code, value = self.run_main(host, action, '--family', 'Debian', '--manager', '4.14.11', '--owner', OWNER, *self.confirmed_args())
            self.assertEqual(code, 1, action)
            self.assertIn('manager release changed since it was confirmed', value['error'])
            self.untouched(host)

    def test_a_missing_or_partial_confirmed_state_on_the_command_line_is_refused(self):
        full = self.confirmed_args()
        for action in ('quiesce', 'remove'):
            for name, args in (('none at all', []), ('no manager', full[2:]), ('no kind', full[:2] + full[4:]),
                               ('no version', full[:4] + full[6:]), ('no enrollment', full[:6])):
                with self.subTest(action=action, case=name):
                    host = self.skewed_host()
                    code, value = self.run_main(host, action, '--family', 'Debian', '--manager', '4.14.1', '--owner', OWNER, *args)
                    self.assertEqual(code, 1)
                    self.assertIn('requires the confirmed state', value['error'])
                    self.untouched(host)

    def test_a_malformed_confirmed_state_on_the_command_line_is_refused(self):
        for name, kwargs in (('unknown kind', dict(kind='compatible')), ('kind and version contradict', dict(installed='none')),
                             ('residue with a version', dict(kind='residue')), ('manager not 4.14.x', dict(manager='5.0.0')),
                             ('version not a release', dict(installed='banana')), ('enrollment not id:name', dict(registration='agent-new'))):
            with self.subTest(name):
                host = self.skewed_host()
                code, value = self.run_main(host, 'remove', '--family', 'Debian', '--manager', '4.14.1', '--owner', OWNER, *self.confirmed_args(**kwargs))
                self.assertEqual(code, 1)
                self.assertEqual(value['error_kind'], 'refused')
                self.untouched(host)

    def test_inspect_compares_a_confirmation_it_is_given_and_verify_takes_none(self):
        # the read-only observation of the apply run is checked against the confirmed plan by the same comparison
        self.reset()
        hotfix.CLIENT_KEYS.write_text(CLIENT_KEYS)
        host = self.deb(dpkg=installed_deb())
        code, value = self.run_main(host, 'inspect', '--family', 'Debian', '--manager', '4.14.1', *self.confirmed_args())
        self.assertEqual((code, value['skewed']), (0, True))
        code, value = self.run_main(host, 'inspect', '--family', 'Debian', '--manager', '4.14.1', *self.confirmed_args(kind='residue', installed='none', registration='none'))
        self.assertEqual(code, 1)
        self.assertIn('agent state changed since it was confirmed (kind)', value['error'])
        code, value = self.run_main(host, 'verify', '--family', 'Debian', *self.confirmed_args())
        self.assertEqual(code, 1)
        self.assertIn('verify takes no confirmed state', value['error'])
        # and inspect without any confirmation is exactly what it was
        code, value = self.run_main(host, 'inspect', '--family', 'Debian', '--manager', '4.14.1')
        self.assertEqual((code, value['skewed'], value['manager']), (0, True, '4.14.1'))

    def test_refusals_are_typed_json_without_tool_output(self):
        error = hotfix.typed_error('refused', 'bad\nvalue\x00 with control characters')
        self.assertEqual(set(error), {'error', 'error_kind'})
        self.assertNotIn('\n', error['error'])


class EntryPointTests(unittest.TestCase):
    def test_requires_root(self):
        with unittest.mock.patch.object(hotfix.os, 'geteuid', return_value=1000):
            with self.assertRaises(SystemExit) as raised, contextlib.redirect_stderr(io.StringIO()) as stderr:
                hotfix.main(['inspect', '--family', 'Debian'])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn('requires root', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
