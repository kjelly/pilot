"""agent-start-budget-ensure and the client-side waits derived from the agent's start budget (Issue #475).

Upstream's wazuh-agent.service has `TimeoutSec=45`; `wazuh-control start` of a host with a huge process table or a
saturated CPU takes longer, systemd ends the start with Result=timeout and the apply fails. pilot installs ONE fixed
drop-in (AgentStartBudget.DROPIN) that sets only `TimeoutStartSec`, and every wait pilot itself puts on the agent is
derived from the same constant. The real AgentStartBudget, ConfigSnapshots.restore, Agent.restore_service,
Agent.whodata_ensure and AuditRuntime.settled run here:
  * the drop-in is a real file in a temporary tree (exact bytes, owner, mode, atomic replacement, refusals);
  * systemd is a declared model: `systemctl show -p NeedDaemonReload --value` answers `yes`/`no` and `daemon-reload`
    clears it. The answer shapes (the two words) are the ones systemd documents; no native capture of this probe is
    committed, which spec row C12 and the target run cover instead;
  * time is simulated (the who-data harness's clock): nothing really waits.
This certifies the coordinator's logic, not systemd: whether a longer TimeoutStartSec actually lets a slow start finish
is the native target arm of the Issue.
"""
import contextlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import wazuh_transaction_test as existing
import wazuh_whodata_ensure_test as ensure

w = existing.w
OWNER = 'd' * 32
TEXT = '[Service]\nTimeoutStartSec=300\n'


class Systemd:
    """The slice of `systemctl` the start-budget action and the agent start sites use; records every call."""

    def __init__(self, native=None):
        self.native = native  # everything that is not systemctl (tar, du) is the harness's real or modeled command
        self.calls, self.need_reload, self.fail_reload, self.show_text = [], False, False, None
        self.units = {'wazuh-agent': {'active': True, 'enabled': 'enabled'}, 'auditd': {'active': True, 'enabled': 'enabled'}}

    def run(self, argv, **kwargs):
        argv = [str(value) for value in argv]
        if argv[0] != 'systemctl' and self.native is not None:
            return self.native.run(argv, **kwargs)
        self.calls.append((argv, kwargs.get('timeout')))
        if argv[:2] == ['systemctl', 'daemon-reload']:
            if self.fail_reload:
                raise w.Refused('operation failed: reload systemd for the wazuh-agent start budget rc=1')
            self.need_reload = False
            return subprocess.CompletedProcess(argv, 0, '', '')
        if argv[:2] == ['systemctl', 'show'] and '-p' in argv and 'NeedDaemonReload' in argv:
            text = self.show_text if self.show_text is not None else ('yes\n' if self.need_reload else 'no\n')
            return subprocess.CompletedProcess(argv, 0, text, '')
        if argv[:2] == ['systemctl', 'show']:  # RefuseManualStop
            return subprocess.CompletedProcess(argv, 0, 'no\n', '')
        if argv[:2] == ['systemctl', 'is-active']:
            return subprocess.CompletedProcess(argv, 0 if self.units[argv[2]]['active'] else 3, '', '')
        if argv[:2] == ['systemctl', 'is-enabled']:
            return subprocess.CompletedProcess(argv, 0, self.units[argv[2]]['enabled'], '')
        if argv[:2] in (['systemctl', 'start'], ['systemctl', 'restart']):
            self.units[argv[2]]['active'] = True
        elif argv[:2] == ['systemctl', 'stop']:
            self.units[argv[2]]['active'] = False
        elif argv[:2] in (['systemctl', 'enable'], ['systemctl', 'disable']):
            self.units[argv[2]]['enabled'] = 'enabled' if argv[1] == 'enable' else 'disabled'
        return subprocess.CompletedProcess(argv, 0, '', '')

    def commands(self, *prefix):
        return [call for call in self.calls if call[0][:len(prefix)] == list(prefix)]


class StartBudgetActionTests(unittest.TestCase):
    @contextlib.contextmanager
    def budget(self, claim=True, owner=OWNER):
        with tempfile.TemporaryDirectory(prefix='start-budget-') as temporary:
            root = Path(temporary)
            ledger = root / 'ledger'
            units = root / 'etc-systemd-system'
            units.mkdir()
            dropin = units / 'wazuh-agent.service.d' / '10-pilot-start-timeout.conf'
            if claim:
                w.HostWriter(ledger).claim(OWNER, 'agent')
            systemd = Systemd()
            action = w.AgentStartBudget(owner, runner=systemd, root=ledger, dropin=dropin)
            yield action, systemd, dropin

    def test_fresh_host_gets_exactly_the_drop_in_and_one_reload(self):
        with self.budget() as (action, systemd, dropin):
            self.assertEqual(action.ensure(), {'changed': True, 'budget': 300})
            self.assertEqual(dropin.read_bytes(), TEXT.encode(), 'only [Service] and TimeoutStartSec, nothing else')
            info = dropin.lstat()
            self.assertEqual((stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_nlink), (0o644, os.geteuid(), os.getegid(), 1))
            self.assertEqual(stat.S_IMODE(dropin.parent.stat().st_mode), 0o755)
            self.assertEqual([path.name for path in dropin.parent.iterdir()], [dropin.name], 'no temporary file is left behind')
            self.assertEqual(len(systemd.commands('systemctl', 'daemon-reload')), 1)
            self.assertEqual(systemd.commands('systemctl', 'daemon-reload')[0][1], 120)

    def test_the_drop_in_sets_the_start_budget_and_nothing_else(self):
        # TimeoutStopSec stays upstream's, and the whole-unit `TimeoutSec=` (which would also move the stop time) is
        # never used; a later-sorting override.conf wins over the file name's `10-`.
        self.assertEqual(w.AgentStartBudget.TEXT, TEXT)
        for forbidden in ('TimeoutStopSec', 'TimeoutSec', 'TimeoutReloadSec', 'TimeoutAbortSec', 'ExecStart', 'Restart'):
            self.assertNotIn(forbidden, w.AgentStartBudget.TEXT.replace('TimeoutStartSec', ''))
        # The sandbox redirects the class attribute, so the real location is read from the source it is declared in.
        source = (existing.REPO / 'playbooks/apply/files/wazuh-transaction.py').read_text()
        declared = re.search(r"^    DROPIN = '([^']+)'$", source, re.M)[1]
        self.assertEqual(declared, '/etc/systemd/system/wazuh-agent.service.d/10-pilot-start-timeout.conf')
        self.assertTrue(Path(declared).name < 'override.conf', 'sorts before the conventional operator override')

    def test_the_second_run_changes_nothing_and_does_not_reload(self):
        with self.budget() as (action, systemd, dropin):
            action.ensure()
            before = (dropin.stat().st_ino, dropin.stat().st_mtime_ns)
            systemd.calls.clear()
            self.assertEqual(action.ensure(), {'changed': False, 'budget': 300})
            self.assertEqual((dropin.stat().st_ino, dropin.stat().st_mtime_ns), before, 'the file is not rewritten')
            self.assertEqual(systemd.commands('systemctl', 'daemon-reload'), [], 'no reload when nothing changed')

    def test_drift_of_content_mode_or_owner_group_is_repaired_with_a_reload(self):
        drifts = {
            'an operator edit of the value': lambda p: p.write_text('[Service]\nTimeoutStartSec=45\n'),
            'extra lines': lambda p: p.write_text(TEXT + 'TimeoutStopSec=5\n'),
            'an empty file': lambda p: p.write_text(''),
            'a private mode': lambda p: p.chmod(0o600),
            'a group-writable mode': lambda p: p.chmod(0o664),
        }
        for name, drift in drifts.items():
            with self.subTest(drift=name), self.budget() as (action, systemd, dropin):
                action.ensure()
                drift(dropin)
                systemd.calls.clear()
                self.assertEqual(action.ensure(), {'changed': True, 'budget': 300})
                self.assertEqual(dropin.read_bytes(), TEXT.encode())
                self.assertEqual(stat.S_IMODE(dropin.stat().st_mode), 0o644)
                self.assertEqual(len(systemd.commands('systemctl', 'daemon-reload')), 1)
                self.assertEqual(action.ensure(), {'changed': False, 'budget': 300}, 'and it converges')

    def test_a_reload_that_failed_once_is_retried_instead_of_leaving_the_budget_unloaded(self):
        with self.budget() as (action, systemd, dropin):
            systemd.fail_reload = True
            with self.assertRaisesRegex(w.Refused, 'reload systemd'):
                action.ensure()
            self.assertEqual(dropin.read_bytes(), TEXT.encode(), 'the file was written before the reload failed')
            # systemd itself reports that the unit on disk is newer than what it loaded
            systemd.need_reload, systemd.fail_reload = True, False
            systemd.calls.clear()
            self.assertEqual(action.ensure(), {'changed': True, 'budget': 300})
            self.assertEqual(len(systemd.commands('systemctl', 'daemon-reload')), 1, 'the pending reload is done')
            self.assertEqual(action.ensure(), {'changed': False, 'budget': 300})

    def test_an_unreadable_reload_state_is_a_typed_refusal_not_a_guess(self):
        for text in ('', 'maybe\n', 'NeedDaemonReload=yes\n'):
            with self.subTest(answer=text), self.budget() as (action, systemd, dropin):
                action.ensure()
                systemd.show_text = text
                systemd.calls.clear()
                with self.assertRaisesRegex(w.Refused, 'reload state of the Wazuh agent unit could not be read'):
                    action.ensure()
                self.assertEqual(systemd.commands('systemctl', 'daemon-reload'), [])

    def test_only_the_exact_host_wide_writer_owner_may_install_it(self):
        with self.budget(claim=False) as (action, systemd, dropin):
            with self.assertRaisesRegex(w.Refused, 'exact host-wide Wazuh writer owner'):
                action.ensure()
            self.assertFalse(dropin.parent.exists(), 'nothing is created without the writer claim')
            self.assertEqual(systemd.calls, [])
        with self.budget() as (action, systemd, dropin):
            other = w.AgentStartBudget('e' * 32, runner=systemd, root=action.root, dropin=dropin)
            with self.assertRaisesRegex(w.Refused, 'exact host-wide Wazuh writer owner'):
                other.ensure()
            self.assertFalse(dropin.parent.exists())
        for bad in ('', 'xyz', 'D' * 32, None):
            with self.subTest(owner=bad), self.assertRaisesRegex(w.Refused, 'invalid Wazuh agent start budget identity'):
                w.AgentStartBudget(bad)

    def test_a_wrong_component_writer_may_not_install_it(self):
        with tempfile.TemporaryDirectory(prefix='start-budget-') as temporary:
            ledger = Path(temporary) / 'ledger'
            w.HostWriter(ledger).claim(OWNER, 'central')
            action = w.AgentStartBudget(OWNER, runner=Systemd(), root=ledger, dropin=Path(temporary) / 'd' / 'f.conf')
            with self.assertRaisesRegex(w.Refused, 'exact host-wide Wazuh writer owner'):
                action.ensure()

    def test_unsafe_layouts_are_refused_before_anything_is_written_or_reloaded(self):
        def make_directory(path):
            path.mkdir()
            path.chmod(0o755)  # independent of the test runner's umask
        def symlinked_file(action, dropin):
            make_directory(dropin.parent)
            target = dropin.parent.parent / 'elsewhere'
            target.write_text('operator data')
            dropin.symlink_to(target)
            return target
        def directory_in_place(action, dropin):
            make_directory(dropin.parent)
            dropin.mkdir()
        def hard_linked(action, dropin):
            make_directory(dropin.parent)
            dropin.write_text(TEXT)
            os.link(dropin, dropin.parent / 'other-name')
        def group_writable_directory(action, dropin):
            make_directory(dropin.parent)
            dropin.parent.chmod(0o775)
        def symlinked_directory(action, dropin):
            real = dropin.parent.parent / 'real-dir'
            make_directory(real)
            dropin.parent.symlink_to(real, target_is_directory=True)
        def file_as_directory(action, dropin):
            dropin.parent.write_text('not a directory')
        cases = {'a symlinked drop-in file': (symlinked_file, 'symlink'),
                 'a directory where the file belongs': (directory_in_place, 'regular single-link file'),
                 'a hard-linked drop-in file': (hard_linked, 'regular single-link file'),
                 'a group-writable drop-in directory': (group_writable_directory, 'writable by group or others'),
                 'a symlinked drop-in directory': (symlinked_directory, 'symlink'),
                 'a file where the directory belongs': (file_as_directory, 'non-directory|must be a real directory')}
        for name, (setup, reason) in cases.items():
            with self.subTest(layout=name), self.budget() as (action, systemd, dropin):
                setup(action, dropin)
                with self.assertRaisesRegex(w.Refused, reason):
                    action.ensure()
                self.assertEqual(systemd.commands('systemctl', 'daemon-reload'), [], 'no reload of a refused layout')
                if name == 'a symlinked drop-in file':
                    self.assertEqual((dropin.parent.parent / 'elsewhere').read_text(), 'operator data', 'the link target is untouched')

    def test_a_foreign_owner_is_refused(self):
        with self.budget() as (action, systemd, dropin):
            action.ensure()
            with mock.patch.object(w.os, 'geteuid', lambda: os.getuid() + 12345):
                with self.assertRaisesRegex(w.Refused, 'drop-in directory has a foreign owner'):
                    action.directory()
                with self.assertRaisesRegex(w.Refused, 'start budget drop-in has a foreign owner'):
                    action.current()

    def test_the_cli_runs_the_action_and_a_refusal_is_typed(self):
        with tempfile.TemporaryDirectory(prefix='start-budget-cli-') as temporary:
            units = Path(temporary) / 'units'
            units.mkdir()
            dropin = units / 'wazuh-agent.service.d' / '10-pilot-start-timeout.conf'
            systemd = Systemd()
            def invoke(owner):
                out = io.StringIO()
                argv = ['pilot-wazuh-transaction', 'agent-start-budget-ensure', '--owner', owner]
                with mock.patch.object(sys, 'argv', argv), mock.patch.object(w, 'is_root', lambda: True), \
                        mock.patch.object(w, 'Runner', lambda: systemd), \
                        mock.patch.object(w.AgentStartBudget, 'DROPIN', str(dropin)), contextlib.redirect_stdout(out):
                    rc = w.main()
                return rc, json.loads(out.getvalue())
            rc, value = invoke(OWNER)
            self.assertEqual((rc, value['error_kind']), (1, 'refused'), 'no writer claim: refused, typed')
            self.assertIn('exact host-wide Wazuh writer owner', value['error'])
            self.assertFalse(dropin.exists())
            w.HostWriter().claim(OWNER, 'agent')
            try:
                self.assertEqual(invoke(OWNER), (0, {'budget': 300, 'changed': True}))
                self.assertEqual(dropin.read_bytes(), TEXT.encode())
                self.assertEqual(invoke(OWNER), (0, {'budget': 300, 'changed': False}))
            finally:
                w.HostWriter().release(OWNER)


class DerivedWaitTests(unittest.TestCase):
    """Every wait pilot puts on the agent outlasts the unit's own budget, and is derived from the one constant."""

    def test_the_numbers_and_what_they_are_derived_from(self):
        self.assertEqual((w.AGENT_START_BUDGET, w.AGENT_STOP_TIMEOUT, w.AGENT_WAIT_MARGIN), (300, 45, 30))
        self.assertEqual(w.AGENT_START_WAIT, 330)
        self.assertEqual(w.AGENT_RESTART_WAIT, 375)
        self.assertGreater(w.AGENT_START_WAIT, w.AGENT_START_BUDGET, 'a start may use its whole budget')
        self.assertGreaterEqual(w.AGENT_RESTART_WAIT, w.AGENT_STOP_TIMEOUT + w.AGENT_START_BUDGET, 'a restart is a stop and a start')
        self.assertEqual(w.AuditRuntime.SETTLE_WAIT, 60 + w.AGENT_START_BUDGET + w.AGENT_STOP_TIMEOUT + 60)
        self.assertEqual(w.AuditRuntime.SETTLE_WAIT, 465)

    def test_the_old_bounds_were_shorter_than_a_start_that_takes_the_new_budget(self):
        # The control for the constants above: the bounds the code had (90 and 120 s) would have given up while systemd
        # was still successfully starting an agent, so the derivation is not decoration.
        for old in (90, 120):
            self.assertLess(old, w.AGENT_START_BUDGET)

    def test_the_drop_in_budget_is_the_constant(self):
        self.assertIn('TimeoutStartSec=%d\n' % w.AGENT_START_BUDGET, w.AgentStartBudget.TEXT)


class StartSiteTimeoutTests(unittest.TestCase):
    """What the real code passes as the bound of each agent start or restart (and what it leaves alone)."""

    def snapshot(self, systemd, agent, operation):
        return w.ConfigSnapshots(OWNER, operation, runner=systemd, root=agent.root)

    def test_rollback_start_and_restart_of_the_agent_get_the_budget_auditd_and_stops_keep_90(self):
        with existing.RestoreScopeTests().agent() as (agent, native, path, root):
            systemd = Systemd(native)
            config = path('/var/ossec/etc/ossec.conf')
            # start: the agent was active before the apply and is not now (the failed start left it down)
            snapshot = self.snapshot(systemd, agent, 'a' * 32)
            snapshot.save('agent-service')
            systemd.units['wazuh-agent']['active'] = False
            systemd.calls.clear()
            snapshot.restore(['agent-service'])
            self.assertEqual([timeout for argv, timeout in systemd.commands('systemctl', 'start', 'wazuh-agent')], [w.AGENT_START_WAIT])
            # restart: config restored and the agent is active and was active
            snapshot = self.snapshot(systemd, agent, 'b' * 32)
            snapshot.save('config', '/var/ossec/etc/ossec.conf')
            snapshot.save('agent-service')
            config.write_text('changed by the failed apply')
            systemd.units['wazuh-agent']['active'] = True
            systemd.calls.clear()
            snapshot.restore(['config', 'agent-service'])
            self.assertEqual([timeout for argv, timeout in systemd.commands('systemctl', 'restart', 'wazuh-agent')], [w.AGENT_RESTART_WAIT])
            # stop: the agent was inactive before the apply and is active now: a stop keeps its bound
            systemd.units['wazuh-agent']['active'] = False
            snapshot = self.snapshot(systemd, agent, 'c' * 32)
            snapshot.save('agent-service')
            systemd.units['wazuh-agent']['active'] = True
            systemd.calls.clear()
            snapshot.restore(['agent-service'])
            self.assertEqual([timeout for argv, timeout in systemd.commands('systemctl', 'stop', 'wazuh-agent')], [90])
            # auditd keeps 90 s for a start: only the agent has a start budget
            snapshot = self.snapshot(systemd, agent, 'd' * 32)
            snapshot.save('audit-service')
            systemd.units['auditd']['active'] = False
            systemd.calls.clear()
            snapshot.restore(['audit-service'])
            self.assertEqual([timeout for argv, timeout in systemd.commands('systemctl', 'start', 'auditd')], [90])

    def test_the_activation_after_an_agent_transaction_restores_with_the_start_budget(self):
        systemd = Systemd()
        agent = w.Agent('Debian', runner=systemd)
        agent.restore_service({'enabled': 'enabled', 'active': True})
        self.assertEqual([timeout for argv, timeout in systemd.commands('systemctl', 'start', 'wazuh-agent')], [w.AGENT_START_WAIT])
        systemd.calls.clear()
        agent.restore_service({'enabled': 'disabled', 'active': False})
        self.assertEqual([timeout for argv, timeout in systemd.commands('systemctl', 'stop', 'wazuh-agent')], [90])

    def test_the_who_data_restart_of_the_agent_gets_the_restart_bound(self):
        probe = ensure.WhodataEnsureTests()
        with probe.host() as (agent, model):
            model.plugin_conf()
            model.socket_file()
            model.listening = True
            model.health_check_fails = True
            model.at(29.0, lambda: setattr(model, 'health_check_fails', False))
            model.kill_syscheckd()
            seen = []
            original = model.run

            def recording(argv, **kwargs):
                if [str(value) for value in argv[:3]] == ['systemctl', 'restart', 'wazuh-agent']:
                    seen.append(kwargs.get('timeout'))
                return original(argv, **kwargs)
            model.run = recording
            self.assertEqual(agent.whodata_ensure(ensure.OWNER), {'changed': True, 'watches': 2})
            self.assertEqual(seen, [w.AGENT_RESTART_WAIT])


class SettleBoundTests(unittest.TestCase):
    """The longer in-flight bound only costs time when a unit really stays in flight (the broken-config case still fails fast)."""

    def spent(self, state, job):
        probe = ensure.WhodataEnsureTests()
        with probe.host() as (agent, model):
            model.unit_state, model.job = state, job
            runtime = agent.audit_runtime()
            before = model.clock.now
            outcome = runtime.poll(runtime.settled, runtime.SETTLE_WAIT)
            return bool(outcome), model.clock.now - before

    def test_a_failed_or_inactive_unit_with_nothing_queued_settles_at_once(self):
        # `Result=exit-code`/`timeout` ends in `failed`: nothing is in flight, so the wait ends in zero (simulated) seconds.
        for state in ('failed', 'inactive'):
            with self.subTest(state=state):
                settled, seconds = self.spent(state, '')
                self.assertTrue(settled)
                self.assertEqual(seconds, 0)

    def test_a_unit_that_stays_in_flight_is_waited_for_the_whole_bound_and_then_refused(self):
        for state in ('activating', 'reloading'):
            with self.subTest(state=state):
                settled, seconds = self.spent(state, '17')
                self.assertFalse(settled)
                self.assertGreaterEqual(seconds, w.AuditRuntime.SETTLE_WAIT)
                self.assertLess(seconds, w.AuditRuntime.SETTLE_WAIT + 5)


if __name__ == '__main__':
    unittest.main()
