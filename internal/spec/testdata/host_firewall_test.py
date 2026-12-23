"""Behaviour of playbooks/apply/files/pilot-host-firewall.py without a kernel."""
import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    'hfw', ROOT / 'playbooks/apply/files/pilot-host-firewall.py')
hfw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hfw)

POLICY = '''
schema_version: 1
default_inbound: deny
endpoints:
  mgmt: {cidrs: [10.0.0.0/24]}
  node: {hosts: [192.0.2.5]}
services:
  ssh: {tcp: [22]}
  web: {tcp: [8000]}
allow:
  - {id: ssh, from: [mgmt], to: [node], services: [ssh]}
  - {id: web, from: [mgmt], to: [node], services: [web]}
'''
LOCAL = ['192.0.2.5']


def compiled(text=POLICY, local=LOCAL):
    return hfw.compile_policy(hfw.load_policy(text), local)


class Policy(unittest.TestCase):
    def test_example_policy_is_valid(self):
        text = (ROOT / 'docs/examples/host-firewall-policy.example.yml').read_text()
        self.assertTrue(compiled(text, ['192.168.100.20'])['rules'])

    def test_only_rules_addressed_to_this_host(self):
        self.assertEqual([], compiled(local=['192.0.2.9'])['rules'])

    def test_order_does_not_change_the_kernel_text(self):
        lines = POLICY.rstrip().split('\n')
        swapped = '\n'.join(lines[:-2] + [lines[-1], lines[-2]])
        for chain, _ in hfw.CHAINS:
            self.assertEqual(hfw.chain_rules(compiled(), chain),
                             hfw.chain_rules(compiled(swapped), chain))

    def test_every_invalid_policy_is_refused(self):
        bad = {
            'duplicate key': POLICY + 'default_inbound: deny\n',
            'unknown field': POLICY + 'extra: 1\n',
            'default accept': POLICY.replace('default_inbound: deny', 'default_inbound: accept'),
            'version': POLICY.replace('schema_version: 1', 'schema_version: true'),
            'duplicate id': POLICY.replace('id: web', 'id: ssh'),
            'undefined endpoint': POLICY.replace('from: [mgmt], to: [node], services: [web]',
                                                 'from: [nobody], to: [node], services: [web]'),
            'empty from': POLICY.replace('from: [mgmt], to: [node], services: [web]',
                                         'from: [], to: [node], services: [web]'),
            'port range': POLICY.replace('[8000]', '[65536]'),
            'ipv6': POLICY.replace('192.0.2.5', "'::1'"),
            'host bits': POLICY.replace('10.0.0.0/24', '10.0.0.1/24'),
            'reserved any': POLICY.replace('  node:', '  any:'),
            'deny rule': POLICY.replace('services: [web]}', 'services: [web], action: deny}'),
            'octal port': POLICY.replace('[8000]', '[022]'),
        }
        for name, text in bad.items():
            with self.subTest(name), self.assertRaises(hfw.Refused):
                compiled(text)

    def test_only_listed_docker_bridges_bypass_the_policy(self):
        text = '\n'.join(hfw.chain_rules(hfw.compile_policy(
            hfw.load_policy(POLICY), LOCAL, ['docker0']), 'PILOT-FW-IN'))
        self.assertIn('-i docker0 -j RETURN', text)
        self.assertNotIn('br-', text)
        links = json.dumps([{'ifname': n} for n in
                            ('docker0', 'br-0123456789ab', 'br-lan', 'br-ex')])
        with mock.patch.object(hfw, 'run', return_value=links):
            self.assertEqual(['docker0', 'br-0123456789ab'], hfw.docker_bridges())

    def test_cidr_destination_survives_an_address_change(self):
        text = POLICY.replace('node: {hosts: [192.0.2.5]}', 'node: {cidrs: [192.0.2.0/24]}')
        rules = compiled(text)
        self.assertEqual('ssh', hfw.check_management_path(rules, '10.0.0.7', '192.0.2.99', 22))

    def test_boot_fails_open_when_the_management_address_is_gone(self):
        with tempfile.TemporaryDirectory() as state, \
                mock.patch.object(hfw, 'STATE_DIR', state), \
                mock.patch.object(hfw, 'run') as run:
            hfw.store('committed.json', {'ruleset': compiled(), 'live': {}, 'server': '192.0.2.5'})
            with mock.patch.object(hfw, 'local_addresses', return_value=['192.0.2.6']), \
                    self.assertRaises(hfw.Refused):
                hfw.restore()
            run.assert_not_called()
            with mock.patch.object(hfw, 'local_addresses', return_value=['192.0.2.5']):
                hfw.restore()
            run.assert_called_once()

    def test_a_failed_arm_leaves_nothing_pending(self):
        with tempfile.TemporaryDirectory() as state, \
                mock.patch.object(hfw, 'STATE_DIR', state), \
                mock.patch.object(hfw, 'plan', return_value={'changed': True}), \
                mock.patch.object(hfw, 'desired', return_value=(compiled(), [])), \
                mock.patch.object(hfw, 'snapshot', return_value={}), \
                mock.patch.object(hfw, 'probe'), \
                mock.patch.object(hfw, 'run', side_effect=OSError('no systemd-run')), \
                mock.patch.object(hfw, 'install') as install:
            with self.assertRaises(OSError):
                hfw.apply({'rollback_seconds': 30})
            install.assert_not_called()
            self.assertIsNone(hfw.load('pending.json'))

    def test_covered_rule_is_reported(self):
        extra = POLICY + '  - {id: again, from: [mgmt], to: [node], services: [web]}\n'
        warnings = hfw.lint(hfw.parse_policy(hfw.load_policy(extra)))
        self.assertIn('rule again is fully covered by: web', warnings)
        self.assertEqual([], hfw.lint(hfw.parse_policy(hfw.load_policy(POLICY))))

    def test_removed_rule_names_what_still_allows_it(self):
        extra = POLICY + '  - {id: again, from: [mgmt], to: [node], services: [web]}\n'
        self.assertEqual({'again': ['web']}, hfw.still_allowed(compiled(extra), compiled()))
        without_web = compiled(POLICY.replace(
            '  - {id: web, from: [mgmt], to: [node], services: [web]}\n', ''))
        self.assertEqual({}, hfw.still_allowed(compiled(), without_web))

    def test_removed_rule_leaves_no_kernel_line(self):
        without_web = compiled(POLICY.replace(
            '  - {id: web, from: [mgmt], to: [node], services: [web]}\n', ''))
        for chain, _ in hfw.CHAINS:
            self.assertNotIn('8000', '\n'.join(hfw.chain_rules(without_web, chain)))


class Exceptions(unittest.TestCase):
    def test_only_echo_request_is_accepted_without_a_rule(self):
        lines = [r for r in hfw.chain_rules(compiled(), 'PILOT-FW-IN') if 'icmp' in r]
        self.assertEqual(['-p icmp -m icmp --icmp-type 8 -j ACCEPT'], lines)

    def test_active_ufw_needs_an_explicit_decision(self):
        with mock.patch.object(hfw.shutil, 'which', return_value='/usr/sbin/ufw'):
            for status, request, refused in (
                    ('Status: active\n', {'state': 'present'}, True),
                    ('Status: active\n', {'state': 'present', 'allow_ufw': 'true'}, True),
                    ('Status: active\n', {'state': 'present', 'allow_ufw': True}, False),
                    ('Status: active\n', {'state': 'absent'}, False),
                    ('Status: inactive\n', {'state': 'present'}, False)):
                with self.subTest(status=status, request=request), \
                        mock.patch.object(hfw, 'run', return_value=status):
                    if refused:
                        with self.assertRaises(hfw.Refused):
                            hfw.check_ufw(request)
                    else:
                        hfw.check_ufw(request)


class Lockout(unittest.TestCase):
    def test_management_session_needs_an_explicit_allow(self):
        self.assertEqual('ssh', hfw.check_management_path(compiled(), '10.0.0.7', '192.0.2.5', 22))
        for client, server, port in (('10.0.1.7', '192.0.2.5', 22), ('10.0.0.7', '192.0.2.6', 22),
                                     ('10.0.0.7', '192.0.2.5', 2222), ('fd00::1', '192.0.2.5', 22)):
            with self.subTest(client=client, server=server, port=port), self.assertRaises(hfw.Refused):
                hfw.check_management_path(compiled(), client, server, port)

    def test_replay_restores_saved_lines_and_reports_failure(self):
        saved = {'PILOT-FW-IN': ['-N PILOT-FW-IN', '-A PILOT-FW-IN -j RETURN']}
        script = hfw.as_script(hfw.replay_script(saved))
        self.assertIn('-A PILOT-FW-IN -j RETURN\nCOMMIT', script)
        self.assertIn('iptables -w -X PILOT-FW-DOCKER', script)
        self.assertTrue(script.startswith('status=0\n') and script.endswith('exit $status\n'))

    def test_confirm_needs_a_session_newer_than_the_change(self):
        with tempfile.TemporaryDirectory() as state, \
                mock.patch.object(hfw, 'STATE_DIR', state), \
                mock.patch.object(hfw, 'snapshot', return_value={}), \
                mock.patch.object(hfw, 'disarm'):
            hfw.store('pending.json', {'change_id': 't', 'ruleset': compiled(), 'applied': 100})
            for started, change_id in ((99, 't'), (100, 't'), (101, 'other')):
                with mock.patch.object(hfw, 'ssh_session',
                                       return_value=('10.0.0.7', '192.0.2.5', 22, started)), \
                        self.assertRaises(hfw.Refused):
                    hfw.confirm(change_id)
            self.assertIsNone(hfw.load('committed.json'))
            self.assertFalse(pathlib.Path(state, 'boot.sh').exists())
            with mock.patch.object(hfw, 'ssh_session',
                                   return_value=('10.0.0.7', '192.0.2.5', 22, 101)):
                hfw.confirm('t')
            self.assertIsNone(hfw.load('pending.json'))
            self.assertTrue(pathlib.Path(state, 'boot.sh').exists())

    def test_timer_is_armed_before_the_first_change(self):
        calls = []
        with tempfile.TemporaryDirectory() as state, \
                mock.patch.object(hfw, 'STATE_DIR', state), \
                mock.patch.object(hfw, 'plan', return_value={'changed': True}), \
                mock.patch.object(hfw, 'desired', return_value=(compiled(), [])), \
                mock.patch.object(hfw, 'snapshot', return_value={}), \
                mock.patch.object(hfw, 'probe'), \
                mock.patch.object(hfw, 'run', side_effect=lambda *a, **k: calls.append(a[0])), \
                mock.patch.object(hfw, 'install', side_effect=lambda r: calls.append('install')):
            hfw.apply({'rollback_seconds': 30})
            self.assertEqual(['systemd-run', 'install'], calls)


if __name__ == '__main__':
    unittest.main()
