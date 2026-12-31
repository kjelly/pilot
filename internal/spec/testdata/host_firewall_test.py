"""Behaviour of playbooks/apply/files/pilot-host-firewall.py without a kernel."""
import ast
import base64
import builtins
import collections
import contextlib
import errno
import fcntl
import io
import ipaddress
import importlib.util
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
HELPER = pathlib.Path(os.environ.get('PILOT_HFW_HELPER', ROOT / 'playbooks/apply/files/pilot-host-firewall.py'))
SPEC = importlib.util.spec_from_file_location('hfw', HELPER)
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


CHANGE = '0123456789abcdef'


def write_pending(state, change, body):
    """A change waiting for confirmation, as apply leaves it (no kernel involved)."""
    directory = os.path.join(state, 'v.' + change)
    os.mkdir(directory)
    pathlib.Path(directory, 'pending.json').write_text(json.dumps(body))
    os.symlink('v.' + change, os.path.join(state, 'pending'))


def write_confirmed(state, committed, boot='exit 0\n', change=CHANGE):
    """A confirmed version, as confirm leaves it."""
    directory = os.path.join(state, 'v.' + change)
    os.mkdir(directory)
    pathlib.Path(directory, 'committed.json').write_text(json.dumps(committed))
    pathlib.Path(directory, 'boot.sh').write_text(boot)
    os.symlink('v.' + change, os.path.join(state, 'current'))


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
            'deny rule': POLICY.replace('services: [web]}', 'services: [web], action: deny}'),
            'octal port': POLICY.replace('[8000]', '[022]'),
        }
        for name, text in bad.items():
            with self.subTest(name), self.assertRaises(hfw.Refused):
                compiled(text)

    def test_any_is_reserved_not_merely_undefined(self):
        # A second endpoint named any would silently redefine "everyone".
        text = POLICY.replace('  node: {hosts: [192.0.2.5]}',
                              '  node: {hosts: [192.0.2.5]}\n  any: {hosts: [192.0.2.6]}')
        with self.assertRaisesRegex(hfw.Refused, 'any is reserved'):
            compiled(text)
        self.assertEqual('0.0.0.0/0', compiled(POLICY.replace(
            'from: [mgmt], to: [node], services: [web]',
            'from: [any], to: [node], services: [web]'))['rules'][-1]['source'])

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
            write_confirmed(state, {'ruleset': compiled(), 'live': {}, 'server': '192.0.2.5'})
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
            self.assertIsNone(hfw.pending())
            self.assertFalse(os.path.lexists(os.path.join(state, 'pending')))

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
        saved = {'PILOT-FW-IN': {'rules': ['-N PILOT-FW-IN', '-A PILOT-FW-IN -j RETURN'],
                                 'positions': [1]}}
        script = hfw.as_script(hfw.replay_script(saved))
        self.assertIn('-A PILOT-FW-IN -j RETURN\nCOMMIT', script)
        self.assertIn('iptables -w -X PILOT-FW-DOCKER', script)
        self.assertTrue(script.startswith('status=0\n') and script.endswith('exit $status\n'))

    def test_confirm_needs_a_session_newer_than_the_change(self):
        with tempfile.TemporaryDirectory() as state, \
                mock.patch.object(hfw, 'STATE_DIR', state), \
                mock.patch.object(hfw, 'verify_installed', return_value={}), \
                mock.patch.object(hfw, 'live', return_value={}), \
                mock.patch.object(hfw, 'disarm'):
            write_pending(state, CHANGE, {'ruleset': compiled(), 'applied': 100})
            for started, change_id in ((99, CHANGE), (100, CHANGE), (101, 'other')):
                with mock.patch.object(hfw, 'ssh_session',
                                       return_value=('10.0.0.7', '192.0.2.5', 22, started)), \
                        self.assertRaises(hfw.Refused):
                    hfw.confirm(change_id)
            self.assertIsNone(hfw.confirmed()[1])
            self.assertIsNone(hfw.pointed('current'))
            with mock.patch.object(hfw, 'ssh_session',
                                   return_value=('10.0.0.7', '192.0.2.5', 22, 101)):
                hfw.confirm(CHANGE)
            self.assertIsNone(hfw.pending())
            self.assertTrue(pathlib.Path(state, 'current', 'boot.sh').exists())

    def test_timer_is_armed_before_the_first_change(self):
        calls = []
        with tempfile.TemporaryDirectory() as state, \
                mock.patch.object(hfw, 'STATE_DIR', state), \
                mock.patch.object(hfw, 'plan', return_value={'changed': True}), \
                mock.patch.object(hfw, 'desired', return_value=(compiled(), [])), \
                mock.patch.object(hfw, 'snapshot', return_value={}), \
                mock.patch.object(hfw, 'probe'), \
                mock.patch.object(hfw, 'run', side_effect=lambda *a, **k: calls.append(a[0])), \
                mock.patch.object(hfw, 'verify_installed'), \
                mock.patch.object(hfw, 'install', side_effect=lambda r: calls.append('install')):
            hfw.apply({'rollback_seconds': 30})
            self.assertEqual(['systemd-run', 'install'], calls)


# ---- a fake kernel ---------------------------------------------------------
# iptables, iptables-restore, systemd-run, systemctl, ip and ufw are small
# scripts on PATH over one JSON file, so the helper, rollback.sh and boot.sh
# all run for real (/bin/sh included) against the same pretend kernel.

FAKE = r"""#!%(python)s
import json, os, sys
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
path = os.environ['HFW_FAKE']
st = json.load(open(path))
def save():
    json.dump(st, open(path, 'w'))
def done(code=0, out='', err=''):
    save()
    sys.stdout.write(out)
    sys.stderr.write(err)
    sys.exit(code)
st['calls'].append([name] + args)
line = ' '.join([name] + args)
for needle in st['fail_always']:
    if needle in line:
        done(1, err='injected failure: ' + needle + '\n')
for i, needle in enumerate(st['fail']):
    if needle in line:
        del st['fail'][i]
        done(1, err='injected failure: ' + needle + '\n')
chains = st['chains']
if name == 'iptables':
    args = [a for a in args if a != '-w']
    op = args[0]
    if op == '-S' and len(args) == 1:
        # the whole table, as iptables-nft prints it: policies, then user chains, then rules
        out = [st['comment']] if st['comment'] else []
        out += ['-P %%s ACCEPT' %% c for c, v in chains.items() if v['builtin']]
        out += ['-N ' + c for c, v in chains.items() if not v['builtin']]
        out += ['-A %%s %%s' %% (c, r) for c, v in chains.items() for r in v['rules']]
        done(0, '\n'.join(out) + '\n')
    if op in ('-S', '-F', '-X', '-D', '-I', '-A') and args[1 if op != '-I' else 1] not in chains:
        done(1, err='iptables: No chain/target/match by that name.\n')
    chain = args[1]
    if op == '-S':
        # real iptables-nft prints the incompatible-base-chains comment only for the whole table
        head = '-P %%s ACCEPT' %% chain if chains[chain]['builtin'] else '-N ' + chain
        done(0, '\n'.join([head] + ['-A %%s %%s' %% (chain, r) for r in chains[chain]['rules']]) + '\n')
    if op == '-D':
        rule = ' '.join(args[2:])
        if rule not in chains[chain]['rules']:
            done(1, err='iptables: Bad rule (does a matching rule exist in that chain?).\n')
        chains[chain]['rules'].remove(rule)
        done()
    if op == '-I':
        position, rule = int(args[2]), ' '.join(args[3:])
        if position > len(chains[chain]['rules']) + 1:
            done(1, err='iptables: Index of insertion too big.\n')
        chains[chain]['rules'].insert(position - 1, rule)
        done()
    if op == '-A':
        chains[chain]['rules'].append(' '.join(args[2:]))
        done()
    if op == '-F':
        chains[chain]['rules'] = []
        done()
    if op == '-X':
        if chains[chain]['builtin'] or any('-j ' + chain == r for c in chains.values() for r in c['rules']):
            done(1, err='iptables: Too many links.\n')
        del chains[chain]
        done()
    done(99, err='fake iptables: unsupported ' + line + '\n')
if name == 'iptables-restore':
    staged = json.loads(json.dumps(chains))
    committed = False
    for text in sys.stdin.read().splitlines():
        if text.startswith(':'):
            staged.setdefault(text[1:].split()[0], {'builtin': False, 'rules': []})['rules'] = []
        elif text.startswith('-A '):
            chain, rule = text[3:].split(' ', 1)
            if chain not in staged:
                done(1, err='iptables-restore: chain %%s not declared\n' %% chain)
            staged[chain]['rules'].append(rule)
        elif text == 'COMMIT':
            committed = True
    if not committed:
        done(1, err='iptables-restore: no COMMIT\n')
    if st.get('restore_drops_last'):
        for chain in [c for c in staged if c not in chains or staged[c] != chains[c]]:
            staged[chain]['rules'] = staged[chain]['rules'][:-1]
    st['chains'] = staged
    done()
if name == 'ip':
    done(0, json.dumps(st['addresses'] if 'address' in args else st['bridges']))
if name == 'ufw':
    done(0, st['ufw_raw'] if st.get('ufw_raw') is not None else 'Status: %%s\n' %% st['ufw'])
if name == 'systemd-run':
    st['timer'] = {'unit': args[0], 'argv': args[-2:]}
    done()
if name == 'systemctl':
    if args[0] == 'stop':
        st['timer'] = None
        st['stopped'].append(args[1])
    done()
done(99, err='fake: unsupported ' + line + '\n')
"""

POLICY_SSH_ONLY = POLICY.replace(
    '  - {id: web, from: [mgmt], to: [node], services: [web]}\n', '')
INPUT_RULE = '-m conntrack --ctstate ESTABLISHED -j ACCEPT'


class OnHost(unittest.TestCase):
    """The helper against a fake kernel, a synthetic /proc and a temporary state dir."""

    docker = True

    def setUp(self):
        top = tempfile.TemporaryDirectory()
        self.addCleanup(top.cleanup)
        self.top = pathlib.Path(top.name)
        self.bin, self.proc = self.top / 'bin', self.top / 'proc'
        self.state, self.fake = self.top / 'state', self.top / 'fake.json'
        for d in (self.bin, self.proc, self.state):
            d.mkdir()
        for name in ('iptables', 'iptables-restore', 'systemd-run', 'systemctl', 'ip', 'ufw'):
            tool = self.bin / name
            tool.write_text(FAKE % {'python': sys.executable})
            tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
        self.reboot()
        self.session(started=10)
        for patch in (mock.patch.dict(os.environ, {'PATH': '%s:/usr/bin:/bin' % self.bin,
                                                   'HFW_FAKE': str(self.fake)}),
                      mock.patch.object(hfw, 'STATE_DIR', str(self.state)),
                      mock.patch.object(hfw, 'PROC', str(self.proc)),
                      mock.patch.object(hfw, 'now_ticks', return_value=1000)):
            patch.start()
            self.addCleanup(patch.stop)

    # -- the kernel
    def kernel(self):
        return json.loads(self.fake.read_text())

    def edit(self, change):
        kernel = self.kernel()
        change(kernel)
        self.fake.write_text(json.dumps(kernel))

    def reboot(self, docker=None, ufw='inactive'):
        """A kernel with no pilot chains, and Docker's DOCKER-USER when Docker is up."""
        docker = self.docker if docker is None else docker
        chains = {'INPUT': {'builtin': True, 'rules': []}}
        if docker:
            chains['DOCKER-USER'] = {'builtin': False, 'rules': ['-j RETURN']}
        self.fake.write_text(json.dumps({
            'chains': chains, 'calls': [], 'fail': [], 'fail_always': [], 'comment': '', 'ufw_raw': None, 'timer': None, 'stopped': [], 'ufw': ufw,
            'addresses': [{'ifname': 'lo', 'addr_info': [{'local': '127.0.0.1'}]},
                          {'ifname': 'eth0', 'addr_info': [{'local': '192.0.2.5'}]}],
            'bridges': []}))

    def rules(self, chain):
        return self.kernel()['chains'][chain]['rules']

    def hooks(self, parent, chain):
        return [n for n, rule in enumerate(self.rules(parent), 1) if rule == '-j ' + chain]

    def has(self, chain):
        return chain in self.kernel()['chains']

    def seed(self, chain, rules, parent_rules=None, parent=None):
        """Pretend an earlier pilot (or an operator) left this chain behind."""
        def change(kernel):
            kernel['chains'][chain] = {'builtin': False, 'rules': rules}
            if parent:
                kernel['chains'][parent]['rules'] = parent_rules
        self.edit(change)

    def timer_script(self):
        """The rollback script the armed timer will run."""
        timer = self.kernel()['timer']
        self.assertIsNotNone(timer, 'no rollback timer is armed')
        return pathlib.Path(timer['argv'][-1])

    def fire_timer(self):
        """What systemd does when the armed rollback timer runs out."""
        timer = self.kernel()['timer']
        self.assertIsNotNone(timer, 'no rollback timer is armed')
        return subprocess.run(timer['argv'], capture_output=True, text=True)

    # -- the session (synthetic /proc)
    def session(self, started, client='10.0.0.7', server='192.0.2.5', port=22, comm='sshd',
                environ=True, ancestors=None):
        """leaf python -> bash -> sshd, the way an ansible command reaches the helper."""
        shutil.rmtree(self.proc)
        self.proc.mkdir()
        leaf = os.getpid()
        chain = ancestors or [(leaf, 'python3', 3002, 7000), (3002, 'bash', 3001, 6000),
                              (3001, comm, 1, started)]
        for pid, name, parent, start in chain:
            home = self.proc / str(pid)
            home.mkdir()
            # fields after "(comm)": state, ppid, then filler that must never be read as either
            filler = ' '.join(str(100 + i) for i in range(2, 19))
            (home / 'stat').write_text('%d (%s) S %d %s %d 0 0\n' % (pid, name, parent, filler, start))
            if environ and pid == chain[1][0]:
                (home / 'environ').write_bytes(
                    b'HOME=/root\0SSH_CONNECTION=%s %d %s %d\0TERM=x\0'
                    % (client.encode(), 51000, server.encode(), port))
        (self.proc / '1').mkdir()
        (self.proc / '1' / 'stat').write_text('1 (systemd) S 0 ' + ' '.join(['0'] * 17) + ' 1 0 0\n')

    # -- requests
    def request(self, policy=POLICY, **more):
        request = {'state': 'present', 'rollback_seconds': 30, 'allow_ufw': False,
                   'policy_b64': base64.b64encode(policy.encode()).decode()}
        request.update(more)
        return request

    def absent(self, **more):
        return self.request(state='absent', policy_b64='', **more)

    def change_and_confirm(self, request):
        """Apply from the old connection, confirm from a newer one."""
        self.session(started=10)
        result = hfw.apply(request)
        self.session(started=2000)
        hfw.confirm(result['change_id'])
        self.session(started=2000)
        return result

    INCOMPLETE = "# Table `filter' contains incompatible base-chains, use 'nft' tool to list them."

    def mutating(self):
        """Calls that change the firewall or arm anything."""
        return [c for c in self.kernel()['calls']
                if c[0] in ('systemd-run', 'iptables-restore')
                or (c[0] == 'iptables' and any(a in c for a in ('-D', '-I', '-A', '-F', '-X')))]

    def assert_untouched(self):
        self.assertEqual([], self.mutating())
        self.assertIsNone(self.kernel()['timer'])
        self.assertEqual([], sorted(os.listdir(self.state)))

    def pilot_chains(self):
        return sorted(c for c in self.kernel()['chains'] if c.startswith('PILOT-FW'))

    def boot(self):
        """boot.sh of the confirmed version (a path that does not exist when nothing is confirmed)."""
        change = hfw.pointed('current')
        return pathlib.Path(self.state, 'v.' + change if change else 'no-confirmed-version', 'boot.sh')


class Kernel(OnHost):
    def test_a_confirmed_change_installs_and_commits_what_the_kernel_holds(self):
        self.change_and_confirm(self.request())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual([1], self.hooks('DOCKER-USER', 'PILOT-FW-DOCKER'))
        self.assertEqual('-j DROP', self.rules('PILOT-FW-IN')[-1])
        committed = hfw.confirmed()[1]
        self.assertEqual([1], committed['live']['PILOT-FW-IN']['positions'])
        self.assertEqual(self.rules('PILOT-FW-IN'),
                         [r[len('-A PILOT-FW-IN '):] for r in committed['live']['PILOT-FW-IN']['rules']
                          if r.startswith('-A ')])
        self.assertIsNone(hfw.pending())
        self.assertIsNone(self.kernel()['timer'])

    def test_an_unconfirmed_change_is_undone_by_the_timer(self):
        self.seed('PILOT-FW-IN', ['-j RETURN'], [INPUT_RULE, '-j PILOT-FW-IN'], 'INPUT')
        hfw.apply(self.request())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual(0, self.fire_timer().returncode)
        self.assertEqual(['-j RETURN'], self.rules('PILOT-FW-IN'))
        self.assertEqual([INPUT_RULE, '-j PILOT-FW-IN'], self.rules('INPUT'))
        self.assertEqual(['PILOT-FW-IN'], self.pilot_chains())
        self.assertIsNone(hfw.pending())
        self.assertFalse(os.path.lexists(self.state / 'pending'))

    def test_rollback_from_nothing_removes_everything_pilot_added(self):
        hfw.apply(self.request())
        self.assertEqual(0, self.fire_timer().returncode)
        self.assertEqual([], self.pilot_chains())
        self.assertEqual([], self.rules('INPUT'))
        self.assertEqual(['-j RETURN'], self.rules('DOCKER-USER'))

    def test_a_stale_rollback_never_undoes_a_later_confirmed_change(self):
        self.session(started=10)
        first = hfw.apply(self.request())
        stale = self.timer_script()
        copy = self.top / 'stale-rollback.sh'
        copy.write_text(stale.read_text())  # survives the garbage collection of its version
        self.session(started=2000)
        hfw.confirm(first['change_id'])
        confirmed = self.kernel()['chains']
        # systemd had already started the old timer's job when confirm ran
        for name, script in (('own version', stale), ('after another change was confirmed', copy)):
            if name != 'own version':
                self.session(started=10)
                second = hfw.apply(self.request(POLICY_SSH_ONLY))
                self.session(started=3000)
                hfw.confirm(second['change_id'])
                confirmed = self.kernel()['chains']
            with self.subTest(name):
                self.assertEqual(0, subprocess.run(['/bin/sh', str(script)]).returncode)
                self.assertEqual(confirmed, self.kernel()['chains'])
        # another change is waiting: not this script's change, so it is not this script's to undo
        os.mkdir(self.state / 'v.fedcba9876543210')
        os.symlink('v.fedcba9876543210', self.state / 'pending')
        self.assertEqual(0, subprocess.run(['/bin/sh', str(copy)]).returncode)
        self.assertEqual(confirmed, self.kernel()['chains'])
        self.assertEqual('v.fedcba9876543210', os.readlink(self.state / 'pending'))

    def test_rollback_reports_a_chain_it_could_not_restore(self):
        self.seed('PILOT-FW-IN', ['-j RETURN'], [INPUT_RULE, '-j PILOT-FW-IN'], 'INPUT')
        hfw.apply(self.request())
        self.edit(lambda k: k['fail'].append('iptables-restore'))
        self.assertNotEqual(0, self.fire_timer().returncode)

    def test_install_failure_restores_the_old_chains_disarms_and_forgets(self):
        self.seed('PILOT-FW-IN', ['-j RETURN'], [INPUT_RULE, '-j PILOT-FW-IN'], 'INPUT')
        before = self.kernel()['chains']
        self.edit(lambda k: k['fail'].append('iptables -w -I INPUT'))
        with self.assertRaisesRegex(hfw.Refused, 'failed'):
            hfw.apply(self.request())
        self.assertEqual(before, self.kernel()['chains'])
        self.assertIsNone(self.kernel()['timer'])
        self.assertEqual(['pilot-host-firewall-rollback.timer'], self.kernel()['stopped'])
        self.assertIsNone(hfw.pending())
        self.assertFalse(os.path.lexists(self.state / 'pending'))

    def test_a_second_change_waits_for_the_pending_one(self):
        hfw.apply(self.request())
        after_first = self.kernel()['chains']
        with self.assertRaisesRegex(hfw.Refused, 'unconfirmed change is pending'):
            hfw.apply(self.request(POLICY_SSH_ONLY))
        self.assertEqual(after_first, self.kernel()['chains'])
        self.assertEqual(1, [c[0] for c in self.kernel()['calls']].count('systemd-run'))

    def test_rollback_seconds_must_be_30_to_900(self):
        for seconds in (29, 901, 0, -5, True, 60.5, 'abc', ' 60', [60], {}, False):
            with self.subTest(seconds=seconds), self.assertRaisesRegex(
                    hfw.Refused, 'host_firewall_rollback_seconds is .*from 30 to 900'):
                hfw.apply(self.request(rollback_seconds=seconds))
        self.assertEqual([], self.pilot_chains())
        self.assertIsNone(self.kernel()['timer'])
        # plain decimal text and an integer-valued float are numbers; null, "" and a missing key are unset (120)
        for seconds in (30, 900, '60', 60.0):
            self.reboot()
            hfw.apply(self.request(rollback_seconds=seconds))
            self.assertTrue(self.has('PILOT-FW-IN'))
            self.assertEqual(0, self.fire_timer().returncode)

    def test_an_unset_rollback_seconds_is_the_contract_default_and_a_set_one_is_never_replaced_by_it(self):
        for seconds in (None, ''):
            with self.subTest(seconds=seconds):
                request = self.request(rollback_seconds=seconds)
                hfw.plan(request)
                self.assertEqual(120, request['rollback_seconds'])
        request = self.request()
        del request['rollback_seconds']
        hfw.plan(request)
        self.assertEqual(120, request['rollback_seconds'])
        request = self.request(rollback_seconds='60')
        hfw.plan(request)
        self.assertEqual(60, request['rollback_seconds'])
        self.assertEqual([], self.pilot_chains())

    def test_plan_refuses_what_apply_refuses_before_any_change(self):
        # one function (check_change_allowed) is both: a preview and every host's plan refuse an
        # out-of-range or invalid rollback_seconds and an unconfirmed change, in the same words
        for seconds in (29, 901, 0, -5, True, 60.5, 'abc', False, [30]):
            with self.subTest(seconds=seconds), self.assertRaisesRegex(
                    hfw.Refused, 'host_firewall_rollback_seconds is .*from 30 to 900'):
                hfw.plan(self.request(rollback_seconds=seconds))
        for seconds in (30, 900, '300', 300.0):
            hfw.plan(self.request(rollback_seconds=seconds))
        self.assertEqual([], self.pilot_chains())
        self.assertIsNone(self.kernel()['timer'])
        self.assertIsNone(hfw.pending())

    def test_allow_ufw_is_a_boolean_or_unset_and_is_judged_even_when_ufw_is_inactive(self):
        # ufw is inactive on this host; garbage is still refused, not read as false
        for value in ('garbage', 2, -1, 1.5, [], {}, 'tru'):
            with self.subTest(value=value), self.assertRaisesRegex(
                    hfw.Refused, 'host_firewall_allow_ufw is .*not a boolean'):
                hfw.plan(self.request(allow_ufw=value))
        for value, want in ((True, True), ('yes', True), ('ON', True), (1, True), ('1', True),
                            (False, False), ('no', False), (0, False), ('', False), (None, False)):
            with self.subTest(value=value):
                request = self.request(allow_ufw=value)
                hfw.plan(request)
                self.assertIs(want, request['allow_ufw'])
        request = self.request()
        del request['allow_ufw']
        hfw.plan(request)
        self.assertIs(False, request['allow_ufw'])
        self.assertEqual([], self.pilot_chains())

    def test_plan_refuses_while_a_change_waits_for_its_confirmation(self):
        hfw.plan(self.request())  # nothing pending: a plan is fine
        hfw.apply(self.request())
        after_apply = self.kernel()['chains']
        with self.assertRaisesRegex(hfw.Refused, 'unconfirmed change is pending'):
            hfw.plan(self.request())
        with self.assertRaisesRegex(hfw.Refused, 'unconfirmed change is pending'):
            hfw.plan(self.request(POLICY_SSH_ONLY))
        self.assertEqual(after_apply, self.kernel()['chains'])  # a refused plan changed nothing
        self.assertEqual(0, self.fire_timer().returncode)  # unconfirmed: the timer rolls it back
        self.assertIsNone(hfw.pending())
        self.assertTrue(hfw.plan(self.request())['changed'])  # rolled back: the plan is possible again

    def test_a_confirmed_change_is_not_pending_for_the_plan(self):
        self.change_and_confirm(self.request())
        self.assertFalse(hfw.plan(self.request())['changed'])

    def test_apply_and_plan_refuse_the_same_way(self):
        for seconds in (29, 901):
            with self.assertRaises(hfw.Refused) as planned:
                hfw.plan(self.request(rollback_seconds=seconds))
            with self.assertRaises(hfw.Refused) as applied:
                hfw.apply(self.request(rollback_seconds=seconds))
            self.assertEqual(str(planned.exception), str(applied.exception))

    def test_restore_at_boot_drops_an_unconfirmed_change_and_replays_the_confirmed_one(self):
        self.change_and_confirm(self.request())
        confirmed = self.kernel()['chains']
        self.session(started=10)
        hfw.apply(self.request(POLICY_SSH_ONLY))  # never confirmed
        self.assertIsNotNone(hfw.pending())
        self.reboot()
        self.assertEqual({'changed': True}, hfw.restore())
        self.assertIsNone(hfw.pending())
        self.assertFalse(os.path.lexists(self.state / 'pending'))
        self.assertEqual(confirmed, self.kernel()['chains'])

    def test_a_duplicate_hook_is_collapsed_to_one(self):
        self.seed('PILOT-FW-IN', ['-j DROP'], ['-j PILOT-FW-IN', '-j PILOT-FW-IN', INPUT_RULE], 'INPUT')
        hfw.apply(self.request())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual([INPUT_RULE], [r for r in self.rules('INPUT') if 'PILOT' not in r])
        self.assertEqual(1, len(self.hooks('INPUT', 'PILOT-FW-IN')))


class Rollback(OnHost):
    """The way back restores the hook state it found, not only the chain text (class
    snapshot-omits-hook-and-parent-state)."""

    def test_a_chain_released_from_the_console_stays_released(self):
        self.seed('PILOT-FW-IN', ['-j RETURN'], [INPUT_RULE], 'INPUT')
        self.seed('PILOT-FW-DOCKER', ['-j RETURN'])
        hfw.apply(self.request())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual(0, self.fire_timer().returncode)
        self.assertEqual([], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual([], self.hooks('DOCKER-USER', 'PILOT-FW-DOCKER'))
        self.assertEqual([INPUT_RULE], self.rules('INPUT'))
        self.assertEqual(['-j RETURN'], self.rules('PILOT-FW-IN'))
        self.assertEqual(['-j RETURN'], self.rules('PILOT-FW-DOCKER'))

    def test_only_the_released_chain_stays_released(self):
        self.seed('PILOT-FW-IN', ['-j RETURN'], [INPUT_RULE, '-j PILOT-FW-IN'], 'INPUT')
        self.seed('PILOT-FW-DOCKER', ['-j RETURN'])
        hfw.apply(self.request())
        self.assertEqual(0, self.fire_timer().returncode)
        self.assertEqual([2], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual([], self.hooks('DOCKER-USER', 'PILOT-FW-DOCKER'))

    def test_hook_position_and_count_come_back(self):
        self.seed('PILOT-FW-IN', ['-j RETURN'],
                  [INPUT_RULE, '-j PILOT-FW-IN', '-p tcp -j ACCEPT', '-j PILOT-FW-IN'], 'INPUT')
        hfw.apply(self.request())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual(0, self.fire_timer().returncode)
        self.assertEqual([INPUT_RULE, '-j PILOT-FW-IN', '-p tcp -j ACCEPT', '-j PILOT-FW-IN'],
                         self.rules('INPUT'))

    def test_a_hook_beyond_the_end_is_appended(self):
        replay = hfw.as_script(hfw.replay_script(
            {'PILOT-FW-IN': {'rules': ['-N PILOT-FW-IN', '-A PILOT-FW-IN -j DROP'], 'positions': [9]}}))
        self.assertEqual(0, subprocess.run(['/bin/sh', '-c', replay], capture_output=True).returncode)
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))

    def test_the_confirmed_boot_script_hooks_where_the_kernel_had_it(self):
        self.seed('PILOT-FW-IN', ['-j DROP'], [INPUT_RULE], 'INPUT')
        self.change_and_confirm(self.request())
        self.assertEqual([1], hfw.confirmed()[1]['live']['PILOT-FW-IN']['positions'])
        self.assertIn('iptables -w -I INPUT 1 -j PILOT-FW-IN', self.boot().read_text())


class ParentChain(OnHost):
    """Docker stopped or removed: DOCKER-USER is not there, and pilot must still work (AC6)."""

    def test_a_leftover_chain_without_its_parent_does_not_block_a_change(self):
        self.reboot(docker=False)
        self.seed('PILOT-FW-DOCKER', ['-j DROP'])
        self.session(started=10)
        for request in (self.request(), self.absent()):
            self.assertTrue(hfw.plan(request)['changed'])
        hfw.apply(self.request())
        self.assertFalse(self.has('PILOT-FW-DOCKER'))
        self.assertTrue(self.has('PILOT-FW-IN'))

    def test_boot_without_docker_leaves_no_orphan_and_reports_it(self):
        self.change_and_confirm(self.request())
        self.assertTrue(self.has('PILOT-FW-DOCKER'))
        self.reboot(docker=False)
        with self.assertRaisesRegex(hfw.Refused, 'failed'):
            hfw.restore()
        self.assertEqual(['PILOT-FW-IN'], self.pilot_chains())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))
        # pilot keeps working: it sees the stale confirmed state and rewrites it
        self.session(started=2000)
        self.assertTrue(hfw.plan(self.request())['changed'])
        self.change_and_confirm(self.request())
        self.assertNotIn(':PILOT-FW-DOCKER', self.boot().read_text())
        self.assertEqual(['PILOT-FW-IN'], sorted(hfw.confirmed()[1]['live']))
        self.assertFalse(hfw.plan(self.request())['changed'])

    def test_absent_still_removes_everything_after_such_a_boot(self):
        self.change_and_confirm(self.request())
        self.reboot(docker=False)
        with self.assertRaises(hfw.Refused):
            hfw.restore()
        self.change_and_confirm(self.absent())
        self.assertEqual([], self.pilot_chains())
        self.assertEqual([], self.rules('INPUT'))
        self.assertIsNone(hfw.confirmed()[1])
        self.assertFalse(self.boot().exists())
        self.assertFalse(hfw.plan(self.absent())['changed'])

    def test_replay_removes_an_orphan_when_the_parent_is_missing(self):
        self.reboot(docker=False)
        self.seed('PILOT-FW-DOCKER', ['-j DROP'])
        replay = hfw.as_script(hfw.replay_script(
            {'PILOT-FW-DOCKER': {'rules': ['-N PILOT-FW-DOCKER', '-A PILOT-FW-DOCKER -j DROP'],
                                 'positions': [1]}}))
        self.assertEqual(1, subprocess.run(['/bin/sh', '-c', replay], capture_output=True).returncode)
        self.assertEqual([], self.pilot_chains())

    def test_live_reports_a_chain_whose_parent_is_missing_as_unhooked(self):
        self.reboot(docker=False)
        self.seed('PILOT-FW-DOCKER', ['-j DROP'])
        self.assertEqual({'PILOT-FW-DOCKER': {'rules': ['-N PILOT-FW-DOCKER', '-A PILOT-FW-DOCKER -j DROP'],
                                              'positions': []}}, hfw.live())


class Convergence(OnHost):
    def test_an_applied_policy_is_not_a_change_and_every_drift_is(self):
        self.change_and_confirm(self.request())
        self.assertFalse(hfw.plan(self.request())['changed'])
        self.assertTrue(hfw.plan(self.request(POLICY_SSH_ONLY))['changed'])
        self.assertTrue(hfw.plan(self.absent())['changed'])

        def drift(name, change):
            with self.subTest(name):
                saved = self.kernel()
                self.edit(change)
                self.assertTrue(hfw.plan(self.request())['changed'], name)
                self.fake.write_text(json.dumps(saved))
                self.assertFalse(hfw.plan(self.request())['changed'], name + ' (restored)')

        drift('a rule edited', lambda k: k['chains']['PILOT-FW-IN']['rules'].insert(1, '-j ACCEPT'))
        drift('unhooked', lambda k: k['chains']['INPUT']['rules'].clear())
        drift('docker unhooked', lambda k: k['chains']['DOCKER-USER']['rules'].remove('-j PILOT-FW-DOCKER'))
        drift('hooked twice', lambda k: k['chains']['INPUT']['rules'].append('-j PILOT-FW-IN'))
        drift('hook not first', lambda k: k['chains']['INPUT']['rules'].insert(0, INPUT_RULE))
        drift('chain gone', lambda k: k['chains'].pop('PILOT-FW-DOCKER'))
        boot = self.boot()
        text = boot.read_text()
        boot.write_text(text + '# edited\n')
        self.assertTrue(hfw.plan(self.request())['changed'], 'boot.sh edited')
        boot.unlink()
        self.assertTrue(hfw.plan(self.request())['changed'], 'boot.sh missing')

    def test_absent_is_converged_only_when_nothing_is_left(self):
        self.assertFalse(hfw.plan(self.absent())['changed'])
        self.change_and_confirm(self.request())
        self.change_and_confirm(self.absent())
        self.assertFalse(hfw.plan(self.absent())['changed'])
        self.seed('PILOT-FW-IN', ['-j DROP'])
        self.assertTrue(hfw.plan(self.absent())['changed'])


class Acceptance(OnHost):
    """Each refusal that keeps a change from locking the operator out, end to end."""

    def untouched(self):
        self.assertEqual([], self.pilot_chains())
        self.assertIsNone(self.kernel()['timer'])
        self.assertEqual([], [c for c in self.kernel()['calls'] if c[0] in ('systemd-run', 'iptables-restore')])
        self.assertIsNone(hfw.pending())

    def test_a_policy_that_does_not_allow_this_session_changes_nothing(self):
        self.session(started=10, client='10.9.9.9')
        for call in (hfw.plan, hfw.apply):
            with self.subTest(call.__name__), self.assertRaisesRegex(hfw.Refused, 'explicitly allows'):
                call(self.request())
        self.untouched()

    def test_an_active_ufw_needs_the_decision_in_plan_and_apply(self):
        self.reboot(ufw='active')
        for call in (hfw.plan, hfw.apply):
            with self.subTest(call.__name__), self.assertRaisesRegex(hfw.Refused, 'ufw is active'):
                call(self.request())
        self.untouched()
        hfw.plan(self.absent())
        self.assertTrue(hfw.plan(self.request(allow_ufw=True))['changed'])

    def test_confirm_rechecks_the_path_of_the_confirming_session(self):
        self.session(started=10)
        change_id = hfw.apply(self.request())['change_id']
        self.session(started=2000, client='10.9.9.9')  # a new connection, but not an allowed one
        with self.assertRaisesRegex(hfw.Refused, 'explicitly allows'):
            hfw.confirm(change_id)
        self.assertIsNone(hfw.confirmed()[1])
        self.assertFalse(self.boot().exists())
        self.assertIsNotNone(hfw.pending())
        self.session(started=2000)
        hfw.confirm(change_id)
        self.assertIsNotNone(hfw.confirmed()[1])

    def test_only_a_connection_opened_after_the_change_confirms(self):
        self.session(started=10)
        change_id = hfw.apply(self.request())['change_id']  # applied at tick 1000
        for started in (10, 999, 1000):
            self.session(started=started)
            with self.subTest(started=started), self.assertRaisesRegex(hfw.Refused, 'opened before'):
                hfw.confirm(change_id)
        self.session(started=1001)
        with self.assertRaisesRegex(hfw.Refused, 'no pending change'):
            hfw.confirm('somebody-elses-change')
        self.assertIsNone(hfw.confirmed()[1])
        hfw.confirm(change_id)
        self.assertIsNone(hfw.pending())

    def test_confirming_twice_is_refused_after_the_first(self):
        change_id = self.change_and_confirm(self.request())['change_id']
        with self.assertRaisesRegex(hfw.Refused, 'no pending change'):
            hfw.confirm(change_id)


class QueryFailure(OnHost):
    """A failed or partial read of the firewall is a refusal, never "nothing is there"
    (class query-failure-read-as-absent)."""

    BROKEN = {
        'the read fails': lambda host: host.edit(lambda k: k['fail_always'].append(' -S')),
        'an incomplete table (rc 0 and a comment line)':
            lambda host: host.edit(lambda k: k.update(comment=OnHost.INCOMPLETE)),
        'a line pilot cannot read':
            lambda host: host.edit(lambda k: k.update(comment='-X surprise')),
        'a rule of a chain that was never declared':
            lambda host: host.edit(lambda k: k.update(comment='-A GHOST -j DROP')),
    }

    def test_nothing_is_decided_from_a_table_that_could_not_be_read(self):
        for name, break_it in self.BROKEN.items():
            for label, request in (('present', self.request()), ('absent', self.absent())):
                for call in (hfw.plan, hfw.apply):
                    with self.subTest(name, state=label, call=call.__name__):
                        self.reboot()
                        break_it(self)
                        with self.assertRaises(hfw.Refused):
                            call(request)
                        self.assert_untouched()

    def test_a_table_without_input_is_refused(self):
        self.edit(lambda k: k['chains'].pop('INPUT'))
        with self.assertRaisesRegex(hfw.Refused, 'INPUT'):
            hfw.plan(self.request())

    def test_confirm_refuses_when_the_table_cannot_be_read(self):
        self.session(started=10)
        change_id = hfw.apply(self.request())['change_id']
        self.edit(lambda k: k['fail_always'].append(' -S'))
        self.session(started=2000)
        with self.assertRaises(hfw.Refused):
            hfw.confirm(change_id)
        self.assertIsNotNone(hfw.pending())
        self.assertIsNone(hfw.confirmed()[1])
        self.assertFalse(self.boot().exists())
        self.assertIsNotNone(self.kernel()['timer'])

    def test_apply_undoes_a_change_the_kernel_does_not_show_afterwards(self):
        broken = {
            'hook missing': lambda k: k['chains']['INPUT']['rules'].remove('-j PILOT-FW-IN'),
            'hooked twice': lambda k: k['chains']['INPUT']['rules'].append('-j PILOT-FW-IN'),
            'hooked second': lambda k: k['chains']['INPUT']['rules'].reverse(),
            'a rule lost': lambda k: k['chains']['PILOT-FW-IN']['rules'].pop(1),
            'no final drop': lambda k: k['chains']['PILOT-FW-IN']['rules'].__setitem__(-1, '-j ACCEPT'),
            'chain missing': lambda k: k['chains'].pop('PILOT-FW-DOCKER'),
            'docker hook missing': lambda k: k['chains']['DOCKER-USER']['rules'].remove('-j PILOT-FW-DOCKER'),
        }
        install = hfw.install
        for name, damage in broken.items():
            with self.subTest(name):
                self.reboot()
                self.seed('PILOT-FW-IN', ['-j RETURN'], [INPUT_RULE, '-j PILOT-FW-IN'], 'INPUT')
                before = self.kernel()['chains']
                hfw.unpoint('pending')
                with mock.patch.object(hfw, 'install', side_effect=lambda r: (install(r), self.edit(damage))):
                    with self.assertRaises(hfw.Refused):
                        hfw.apply(self.request())
                self.assertEqual(before, self.kernel()['chains'])
                self.assertIsNone(self.kernel()['timer'])
                self.assertIsNone(hfw.pending())

    def test_apply_absent_undoes_a_removal_that_did_not_happen(self):
        self.change_and_confirm(self.request())
        before = self.kernel()['chains']
        with mock.patch.object(hfw, 'install'):  # the removal silently does nothing
            with self.assertRaisesRegex(hfw.Refused, 'still present'):
                hfw.apply(self.absent())
        self.assertEqual(before, self.kernel()['chains'])
        self.assertIsNone(hfw.pending())

    def test_confirm_rechecks_the_kernel_before_it_commits(self):
        for name, damage in (('unhooked', lambda k: k['chains']['INPUT']['rules'].clear()),
                             ('chain lost', lambda k: k['chains'].pop('PILOT-FW-IN'))):
            with self.subTest(name):
                self.reboot()
                self.session(started=10)
                change_id = hfw.apply(self.request())['change_id']
                self.edit(damage)
                self.session(started=2000)
                with self.assertRaises(hfw.Refused):
                    hfw.confirm(change_id)
                self.assertIsNotNone(hfw.pending())
                self.assertIsNone(hfw.confirmed()[1])
                self.assertFalse(self.boot().exists())
                self.assertIsNotNone(self.kernel()['timer'])
                hfw.unpoint('pending')

    def test_confirming_an_absent_change_checks_the_chains_are_gone(self):
        self.change_and_confirm(self.request())
        self.session(started=10)
        change_id = hfw.apply(self.absent())['change_id']
        self.assertEqual([], self.pilot_chains())
        self.seed('PILOT-FW-IN', ['-j DROP'])
        self.session(started=2000)
        with self.assertRaisesRegex(hfw.Refused, 'still present'):
            hfw.confirm(change_id)
        self.assertIsNotNone(hfw.confirmed()[1])
        self.assertIsNotNone(hfw.pending())


class ReplayIsHonest(OnHost):
    """rollback.sh and boot.sh end by reading the table once: rc 1 unless it matches what was
    saved, and INPUT is restored whatever happens to Docker's chain."""

    SAVED = {'PILOT-FW-IN': {'rules': ['-N PILOT-FW-IN', '-A PILOT-FW-IN -j DROP'], 'positions': [1]},
             'PILOT-FW-DOCKER': {'rules': ['-N PILOT-FW-DOCKER', '-A PILOT-FW-DOCKER -j DROP'],
                                 'positions': [1]}}

    def replay(self, saved=None):
        script = hfw.as_script(hfw.replay_script(self.SAVED if saved is None else saved))
        return subprocess.run(['/bin/sh', '-c', script], capture_output=True, text=True).returncode

    def test_a_clean_replay_is_rc_0(self):
        self.assertEqual(0, self.replay())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual([1], self.hooks('DOCKER-USER', 'PILOT-FW-DOCKER'))

    def test_a_failed_final_read_is_not_success_and_input_is_still_restored(self):
        self.edit(lambda k: k['fail_always'].append(' -S'))
        self.assertEqual(1, self.replay())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))

    def test_an_incomplete_final_table_is_not_success(self):
        self.edit(lambda k: k.update(comment=OnHost.INCOMPLETE))
        self.assertEqual(1, self.replay())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))

    def test_a_hook_that_cannot_be_removed_is_reported(self):
        self.seed('PILOT-FW-IN', ['-j RETURN'], ['-j PILOT-FW-IN'], 'INPUT')
        self.edit(lambda k: k['fail_always'].append('iptables -w -D INPUT'))
        self.assertEqual(1, self.replay())
        self.assertEqual([1, 2], self.hooks('INPUT', 'PILOT-FW-IN'))

    def test_a_chain_that_cannot_be_removed_is_reported(self):
        self.seed('PILOT-FW-DOCKER', ['-j DROP'])
        self.edit(lambda k: k['fail_always'].append('iptables -w -X PILOT-FW-DOCKER'))
        self.assertEqual(1, self.replay({'PILOT-FW-IN': self.SAVED['PILOT-FW-IN']}))
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))

    def test_without_docker_input_is_restored_and_the_rc_says_so(self):
        self.reboot(docker=False)
        self.assertEqual(1, self.replay())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual(['PILOT-FW-IN'], self.pilot_chains())

    def test_a_restore_that_loses_rules_is_reported(self):
        self.edit(lambda k: k.update(restore_drops_last=True))
        self.assertEqual(1, self.replay())

    def test_a_restore_that_fails_leaves_the_chain_unhooked_and_says_so(self):
        self.edit(lambda k: k['fail'].append('iptables-restore'))
        self.assertEqual(1, self.replay())
        self.assertEqual([], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual([1], self.hooks('DOCKER-USER', 'PILOT-FW-DOCKER'))

    def test_rollback_with_an_unreadable_pending_link_still_rolls_back(self):
        self.seed('PILOT-FW-IN', ['-j RETURN'], [INPUT_RULE, '-j PILOT-FW-IN'], 'INPUT')
        hfw.apply(self.request())
        pending = self.state / 'pending'
        pending.unlink()
        pending.mkdir()  # exists, but readlink cannot read it
        self.fire_timer()
        self.assertEqual(['-j RETURN'], self.rules('PILOT-FW-IN'))
        self.assertEqual([INPUT_RULE, '-j PILOT-FW-IN'], self.rules('INPUT'))


class UfwOutput(OnHost):
    def test_only_the_two_known_first_lines_are_understood(self):
        for raw, refused in (('Status: active\n', False), ('Status: inactive\n', False),
                             ('', True), ('ERROR: you need to be root\n', True),
                             ('Status: activated\n', True), ('status: active\n', True),
                             ('WARN: ignoring\nStatus: active\n', True),
                             ('Status: active (logging on)\n', True)):
            with self.subTest(raw=raw):
                self.edit(lambda k: k.update(ufw_raw=raw))
                request = self.request(allow_ufw=raw.startswith('Status: active\n'))
                if refused:
                    with self.assertRaisesRegex(hfw.Refused, 'ufw status'):
                        hfw.plan(request)
                else:
                    hfw.plan(request)


def reads_the_firewall_wrongly(source):
    """Where the helper asks iptables something other than through filter_table()."""
    tree, problems = ast.parse(source), []

    def visit(node, function):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if isinstance(node, ast.Call):
            args = [a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
            name = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, 'attr', '')
            if name == 'probe' and args[:1] and args[0].startswith('iptables'):
                problems.append('%s: iptables state judged by probe()' % function)
            if name in ('run', 'probe') and args[:1] == ['iptables'] \
                    and any(a in args for a in ('-S', '-L', '-C', '--list', '--check', '--list-rules')) \
                    and function != 'filter_table':
                problems.append('%s: iptables is read outside filter_table()' % function)
            if name == 'run' and isinstance(node.func, ast.Attribute) and function not in ('run', 'probe'):
                problems.append('%s: subprocess.run called directly' % function)
        if isinstance(node, ast.Attribute) and node.attr == 'returncode' and function not in ('run', 'probe'):
            problems.append('%s: a return code is judged outside run()/probe()' % function)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                and re.search(r'iptables(?:-\w+)? -w -[SCL]\s+[A-Za-z%$]', node.value):
            problems.append('%s: generated shell asks about one chain before acting' % function)
        for child in ast.iter_child_nodes(node):
            visit(child, function)

    visit(tree, '<module>')
    return problems


class IptablesIsReadOnlyThroughOnePlace(unittest.TestCase):
    """class query-failure-read-as-absent: existence, hooks and rules come from filter_table()."""

    def test_the_helper_reads_iptables_only_in_filter_table(self):
        self.assertEqual([], reads_the_firewall_wrongly(
            HELPER.read_text()))

    def test_generated_shell_never_asks_about_one_chain_first(self):
        saved = {'PILOT-FW-IN': {'rules': ['-N PILOT-FW-IN'], 'positions': [1]}}
        for chains in ({}, saved):
            script = hfw.as_script(hfw.replay_script(chains))
            self.assertIsNone(re.search(r'iptables(?:-\w+)? -w -[SCL]\s+[A-Za-z%$]', script), script)
            self.assertIn('$(iptables -w -S)', script)

    def test_the_guard_fires_on_what_it_must_catch(self):
        bad = {
            'probe': "def chain_exists(c):\n    return probe('iptables', '-w', '-S', c)\n",
            'read elsewhere': "def live():\n    return run('iptables', '-w', '-S', 'INPUT')\n",
            'check elsewhere': "def f():\n    return run('iptables', '-C', 'INPUT')\n",
            'return code': "def f():\n    return subprocess.run(['iptables']).returncode == 0\n",
            'shell precheck': "def f():\n    return 'if iptables -w -S %s >/dev/null; then'\n",
            'shell precheck restore': "X = 'iptables-restore -w -S FOO'\n",
        }
        for name, source in bad.items():
            with self.subTest(name):
                self.assertTrue(reads_the_firewall_wrongly(source), name)
        good = {
            'reader': "def filter_table():\n    return run('iptables', '-w', '-S')\n",
            'change': "def f():\n    run('iptables', '-w', '-D', 'INPUT', '-j', 'X')\n",
            'systemd': "def f():\n    return probe('systemctl', 'stop', 'x')\n",
            'whole table in shell': "X = 'table=$(iptables -w -S) || status=1'\n",
            'run itself': "def run(*a):\n    return subprocess.run(a).returncode\n",
        }
        for name, source in good.items():
            with self.subTest(name):
                self.assertEqual([], reads_the_firewall_wrongly(source), name)


class SpecRows(OnHost):
    """C1-C3 run against the fake kernel: a read that fails or is incomplete is a 1."""

    def row(self, row_id):
        text = (ROOT / 'docs/verification/host-firewall.md').read_text()
        command = re.search(r"^\| %s \|.*? \| 0 \| (sh -c '.*') \|$" % row_id, text, re.M).group(1)
        return command.replace('/usr/sbin/iptables', str(self.bin / 'iptables'))

    def verdict(self, row_id):
        result = subprocess.run(['/bin/sh', '-c', self.row(row_id)], capture_output=True, text=True)
        return result.stdout.strip()

    def test_rows_pass_on_an_applied_host_and_fail_when_the_table_cannot_be_trusted(self):
        self.change_and_confirm(self.request())
        self.assertEqual(['0', '0', '0'], [self.verdict(r) for r in ('C1', 'C2', 'C3')])
        for name in list(QueryFailure.BROKEN)[:2]:  # a garbled line cannot be told from a rule here
            break_it = QueryFailure.BROKEN[name]
            with self.subTest(name):
                saved = self.kernel()
                break_it(self)
                self.assertEqual(['1', '1', '1'], [self.verdict(r) for r in ('C1', 'C2', 'C3')])
                self.fake.write_text(json.dumps(saved))

    def test_rows_still_catch_a_missing_hook(self):
        self.change_and_confirm(self.request())
        self.edit(lambda k: k['chains']['DOCKER-USER']['rules'].remove('-j PILOT-FW-DOCKER'))
        self.assertEqual('1', self.verdict('C3'))
        self.edit(lambda k: k['chains']['INPUT']['rules'].insert(0, INPUT_RULE))
        self.assertEqual('1', self.verdict('C1'))
        self.edit(lambda k: k['chains']['PILOT-FW-IN']['rules'].pop())
        self.assertEqual('1', self.verdict('C2'))

    def state_verdict(self, row_id):
        command = self.row(row_id).replace('/var/lib/pilot/host-firewall', str(self.state))
        return subprocess.run(['/bin/sh', '-c', command], capture_output=True, text=True).stdout.strip()

    def test_c5_and_c6_follow_the_confirmed_version_and_the_pending_link(self):
        rows = lambda: [self.state_verdict('C5'), self.state_verdict('C6')]
        self.assertEqual(['1', '0'], rows(), 'nothing confirmed, nothing pending')
        self.session(started=10)
        first = hfw.apply(self.request())['change_id']
        self.assertEqual(['1', '1'], rows(), 'pending, nothing confirmed')
        self.session(started=2000)
        hfw.confirm(first)
        self.assertEqual(['0', '0'], rows(), 'confirmed')
        self.session(started=10)
        second = hfw.apply(self.request(POLICY_SSH_ONLY))['change_id']
        self.assertEqual(['0', '1'], rows(), 'confirmed, and a second change waiting')
        self.assertEqual(0, self.fire_timer().returncode)
        self.assertEqual(['0', '0'], rows(), 'rolled back')
        pending = self.state / 'pending'
        os.symlink(os.readlink(self.state / 'current'), pending)
        self.assertEqual(['0', '0'], rows(), 'a pending link to the confirmed version is not pending')
        os.unlink(pending)
        pending.mkdir()
        self.assertEqual(['0', '1'], rows(), 'a pending that is not a link is not confirmed')
        pending.rmdir()
        self.session(started=10)
        gone = hfw.apply(self.absent())['change_id']
        self.session(started=2000)
        hfw.confirm(gone)
        self.assertEqual(['1', '0'], rows(), 'absent confirmed: no boot script')

    def test_c3_passes_without_docker(self):
        self.reboot(docker=False)
        self.assertEqual('0', self.verdict('C3'))

    def test_the_fake_kernel_prints_the_incomplete_comment_only_for_the_whole_table(self):
        # real iptables-nft: `iptables -S` prints it, `iptables -S <chain>` does not (rc 0, no comment)
        self.change_and_confirm(self.request())
        self.edit(lambda k: k.update(comment=self.INCOMPLETE))
        whole = subprocess.run([str(self.bin / 'iptables'), '-S'], capture_output=True, text=True)
        one = subprocess.run([str(self.bin / 'iptables'), '-S', 'INPUT'], capture_output=True, text=True)
        self.assertIn('#', whole.stdout)
        self.assertEqual((0, False), (one.returncode, '#' in one.stdout))

    def test_rows_read_the_whole_table_so_an_incomplete_one_is_a_one(self):
        text = (ROOT / 'docs/verification/host-firewall.md').read_text()
        for row_id in ('C1', 'C2', 'C3'):
            command = re.search(r"^\| %s \|.*? \| 0 \| (sh -c '.*') \|$" % row_id, text, re.M).group(1)
            self.assertNotRegex(command, r'iptables -S [A-Z]', row_id)

    def test_rows_on_the_real_captures(self):
        for name, table, want in (('pilot installed', LEGIT_PILOT, ['0', '0']),
                                  ('not installed', LEGIT, ['1', '1']),
                                  ('incomplete', "# Table `filter' contains incompatible base-chains, use 'nft' tool to list them.\n" + LEGIT_PILOT, ['1', '1'])):
            with self.subTest(name):
                fake = self.bin / 'iptables-capture'
                fake.write_text('#!/bin/sh\ncat <<"EOF"\n' + table + 'EOF\n')
                fake.chmod(0o755)
                got = []
                for row_id in ('C1', 'C2'):
                    command = self.row(row_id).replace(str(self.bin / 'iptables'), str(fake))
                    got.append(subprocess.run(['/bin/sh', '-c', command], capture_output=True, text=True).stdout.strip())
                self.assertEqual(want, got)


CAPTURES = ROOT / 'internal/spec/testdata/host-firewall'
LEGIT = (CAPTURES / 'iptables-S-legit.txt').read_text()
LEGIT_PILOT = (CAPTURES / 'iptables-S-legit-pilot.txt').read_text()
LEGIT_POLICY = '''
schema_version: 1
default_inbound: deny
endpoints:
  lab: {cidrs: [192.168.122.0/24]}
  node: {hosts: [192.168.122.11]}
services:
  ssh: {tcp: [22]}
  app: {tcp: [8000, 8443]}
allow:
  - {id: ssh, from: [lab], to: [node], services: [ssh]}
  - {id: app, from: [lab], to: [node], services: [app]}
'''


def read_as(text):
    """filter_table() as if `iptables -w -S` had printed text."""
    with mock.patch.object(hfw, 'run', return_value=text) as run:
        table = hfw.filter_table()
    run.assert_called_once_with('iptables', '-w', '-S')
    return table


class RealTables(unittest.TestCase):
    """The accept side of the parser, from real iptables-nft output (Docker, ufw, third-party
    chains, quoted comments, `!`, `-j LOG`, a rule with no match and no target). A parser that
    refuses a legal host is as wrong as one that accepts a partial table."""

    def test_both_captures_parse_into_every_chain_and_rule(self):
        for name, text in (('without pilot', LEGIT), ('with pilot', LEGIT_PILOT)):
            with self.subTest(name):
                table = read_as(text)
                names = [l.split()[1] for l in text.splitlines() if l.startswith(('-P ', '-N '))]
                rules = [l for l in text.splitlines() if l.startswith('-A ')]
                self.assertEqual(sorted(names), sorted(table))
                self.assertEqual(sorted(rules), sorted(r for lines in table.values() for r in lines))
                for chain, lines in table.items():
                    self.assertTrue(all(l == '-A ' + chain or l.startswith('-A %s ' % chain) for l in lines))

    def test_the_odd_rules_survive_unchanged(self):
        table = read_as(LEGIT)
        self.assertEqual('-A INPUT', table['INPUT'][-1])
        self.assertEqual(7, len(table['INPUT']))
        self.assertEqual('-A OPERATOR -m comment --comment "keep these words; \\"quoted\\" ! -j x" -j RETURN',
                         table['OPERATOR'][0])
        self.assertIn('-A DOCKER ! -i docker0 -o docker0 -j DROP', table['DOCKER'])
        self.assertIn('-A ufw-after-logging-input -m limit --limit 3/min --limit-burst 10 '
                      '-j LOG --log-prefix "[UFW BLOCK] "', table['ufw-after-logging-input'])
        self.assertEqual(['FORWARD', 'INPUT', 'OPERATOR', 'OUTPUT'],
                         sorted(c for c in table if c.isupper() and not c.startswith('DOCKER')))

    def test_hooks_are_found_in_the_real_table(self):
        table = read_as(LEGIT_PILOT)
        self.assertEqual([1], hfw.hook_positions(table, 'PILOT-FW-IN', 'INPUT'))
        self.assertEqual([1], hfw.hook_positions(table, 'PILOT-FW-DOCKER', 'DOCKER-USER'))
        self.assertEqual({'PILOT-FW-IN': [1], 'PILOT-FW-DOCKER': [1]},
                         {c: v['positions'] for c, v in hfw.live(table).items()})
        self.assertEqual('-N PILOT-FW-IN', hfw.live(table)['PILOT-FW-IN']['rules'][0])
        plain = read_as(LEGIT)
        self.assertEqual([], hfw.hook_positions(plain, 'PILOT-FW-IN', 'INPUT'))
        self.assertEqual({}, hfw.live(plain))

    def ruleset(self):
        return hfw.compile_policy(hfw.load_policy(LEGIT_POLICY), ['192.168.122.11'],
                                  ['br-10d2d84f1e15', 'docker0'])

    def test_the_helper_writes_what_the_real_capture_shows(self):
        # iptables-nft prints `--ctorigdst 1.2.3.4` for the /32 pilot writes; nothing else differs
        table = read_as(LEGIT_PILOT)
        for chain in ('PILOT-FW-IN', 'PILOT-FW-DOCKER'):
            written = ['-A %s %s' % (chain, r.replace('/32 --ctorigdstport', ' --ctorigdstport'))
                       for r in hfw.chain_rules(self.ruleset(), chain)]
            self.assertEqual(written, table[chain])

    def test_verify_installed_accepts_the_real_capture_and_only_that_state(self):
        with mock.patch.object(hfw, 'run', return_value=LEGIT_PILOT):
            self.assertIn('PILOT-FW-IN', hfw.verify_installed(self.ruleset()))
            with self.assertRaisesRegex(hfw.Refused, 'still present'):
                hfw.verify_installed(None)
        with mock.patch.object(hfw, 'run', return_value=LEGIT):
            hfw.verify_installed(None)
            with self.assertRaisesRegex(hfw.Refused, 'missing'):
                hfw.verify_installed(self.ruleset())


class RealTablesInShell(unittest.TestCase):
    """The shell a replay ends with, run by /bin/sh against a fake iptables that prints a capture."""

    def setUp(self):
        top = tempfile.TemporaryDirectory()
        self.addCleanup(top.cleanup)
        self.top = pathlib.Path(top.name)
        (self.top / 'bin').mkdir()

    def replay(self, capture, saved):
        (self.top / 'table.txt').write_text(capture)
        fake = self.top / 'bin' / 'iptables'
        fake.write_text('#!/bin/sh\ncase "$*" in\n  *-S) cat %s ;;\n  *\" -D \"*) exit 1 ;;\n  *) exit 0 ;;\nesac\n'
                        % (self.top / 'table.txt'))
        restore = self.top / 'bin' / 'iptables-restore'
        restore.write_text('#!/bin/sh\ncat >/dev/null\n')
        for tool in (fake, restore):
            tool.chmod(0o755)
        script = hfw.as_script(hfw.replay_script(saved))
        return subprocess.run(['/bin/sh', '-c', script], capture_output=True, text=True,
                              env={'PATH': '%s/bin:/usr/bin:/bin' % self.top}).returncode

    def saved(self, text):
        return hfw.live(read_as(text))

    def test_a_replay_that_matches_the_real_capture_succeeds(self):
        self.assertEqual(0, self.replay(LEGIT_PILOT, self.saved(LEGIT_PILOT)))
        self.assertEqual(0, self.replay(LEGIT, {}))

    def test_every_difference_from_the_saved_state_is_reported(self):
        saved = self.saved(LEGIT_PILOT)
        drop_a_rule = json.loads(json.dumps(saved))
        drop_a_rule['PILOT-FW-IN']['rules'].pop(2)
        unhooked = json.loads(json.dumps(saved))
        unhooked['PILOT-FW-DOCKER']['positions'] = []
        self.assertEqual(1, self.replay(LEGIT_PILOT, drop_a_rule))
        self.assertEqual(1, self.replay(LEGIT_PILOT, unhooked))
        self.assertEqual(1, self.replay(LEGIT, saved))  # saved, but the kernel shows no pilot
        self.assertEqual(1, self.replay(LEGIT_PILOT, {}))  # nothing saved, but pilot is there

    def test_a_rule_with_no_trailing_text_is_counted_the_same_by_python_and_shell(self):
        # derived from the real capture: one bare rule added to a pilot chain
        table = LEGIT_PILOT.replace('-A PILOT-FW-IN -j DROP\n', '-A PILOT-FW-IN -j DROP\n-A PILOT-FW-IN\n')
        self.assertNotEqual(table, LEGIT_PILOT)
        saved = self.saved(table)
        self.assertEqual('-A PILOT-FW-IN', saved['PILOT-FW-IN']['rules'][-1])
        self.assertEqual(0, self.replay(table, saved))
        without = json.loads(json.dumps(saved))
        without['PILOT-FW-IN']['rules'].pop()
        self.assertEqual(1, self.replay(table, without))


class Session(OnHost):
    def test_the_session_is_the_nearest_sshd_and_the_ssh_connection(self):
        self.session(started=4321, client='10.0.0.7', server='192.0.2.5', port=2222)
        self.assertEqual(('10.0.0.7', '192.0.2.5', 2222, 4321), hfw.ssh_session())
        self.session(started=4321, comm='sshd-session')
        self.assertEqual(4321, hfw.ssh_session()[3])

    def test_the_nearest_sshd_is_the_session_not_the_listener(self):
        self.session(started=0, ancestors=[
            (os.getpid(), 'python3', 3002, 9999), (3002, 'bash', 3001, 6000),
            (3001, 'sshd', 3000, 5000), (3000, 'sshd', 1, 5)])
        self.assertEqual(5000, hfw.ssh_session()[3])

    def test_no_sshd_ancestor_is_not_an_ssh_session(self):
        # tmux keeps the environment of whoever started it, but it is not a connection
        self.session(started=0, ancestors=[
            (os.getpid(), 'python3', 3002, 9999), (3002, 'tmux: server', 1, 6000)])
        with self.assertRaisesRegex(hfw.Refused, 'not running inside an SSH session'):
            hfw.ssh_session()

    def test_an_sshd_without_ssh_connection_is_not_an_ssh_session(self):
        self.session(started=10, environ=False)
        with self.assertRaisesRegex(hfw.Refused, 'not running inside an SSH session'):
            hfw.ssh_session()

    def test_now_ticks_is_time_since_boot(self):
        real = importlib.util.module_from_spec(SPEC)
        SPEC.loader.exec_module(real)
        uptime = float(pathlib.Path('/proc/uptime').read_text().split()[0])
        ticks = os.sysconf('SC_CLK_TCK')
        self.assertLess(abs(real.now_ticks() - uptime * ticks), 2 * ticks)


def lint_rule(rule_id, sources, dests, *ports):
    """A parsed rule as lint() reads it: (id, [source nets], [dest nets], [(proto, port)])."""
    nets = lambda values: [hfw.ipaddress.IPv4Network(v) for v in values]
    return (rule_id, nets(sources), nets(dests), [p if isinstance(p, tuple) else ('tcp', p) for p in ports])


class LintCoverage(unittest.TestCase):
    """lint() judges coverage by the union of the other rules, not by one network."""

    def lint(self, *rules):
        return hfw.lint(list(rules))

    def covered(self, rule, *others):
        """The warning for `rule`, or None, when judged against `others`."""
        every = [rule] + list(others)
        found = [w for w in self.lint(*every) if w.startswith('rule %s ' % rule[0])]
        return found[0] if found else None

    def test_review_example_through_the_policy_parser(self):
        text = POLICY.replace('mgmt: {cidrs: [10.0.0.0/24]}', 'mgmt: {cidrs: [10.0.0.0/24]}\n'
                              '  split: {cidrs: [10.0.0.0/25, 10.0.0.128/25, 10.1.0.0/24]}') \
            + '  - {id: extra, from: [split], to: [node], services: [ssh]}\n'
        warnings = hfw.lint(hfw.parse_policy(hfw.load_policy(text)))
        self.assertIn('rule ssh is fully covered by: extra', warnings)
        self.assertNotIn('rule extra', ' '.join(warnings))

    def test_two_rules_each_cover_half_of_one_source(self):
        ssh = lint_rule('ssh', ['10.0.0.0/24'], ['192.0.2.5/32'], 22)
        low = lint_rule('low', ['10.0.0.0/25'], ['192.0.2.5/32'], 22)
        high = lint_rule('high', ['10.0.0.128/25'], ['192.0.2.5/32'], 22)
        self.assertEqual('rule ssh is fully covered by: high, low', self.covered(ssh, low, high))
        self.assertIsNone(self.covered(ssh, low))
        self.assertEqual('rule low is fully covered by: ssh', self.covered(low, ssh, high))

    def test_listed_ids_are_the_overlapping_rules_only(self):
        ssh = lint_rule('ssh', ['10.0.0.0/24'], ['192.0.2.5/32'], 22)
        wide = lint_rule('wide', ['10.0.0.0/16'], ['192.0.2.5/32'], 22)
        elsewhere = lint_rule('elsewhere', ['172.16.0.0/12'], ['192.0.2.5/32'], 22)
        otherport = lint_rule('otherport', ['10.0.0.0/24'], ['192.0.2.5/32'], 80)
        self.assertEqual('rule ssh is fully covered by: wide',
                         self.covered(ssh, wide, elsewhere, otherport))

    def test_destinations_are_a_union_too(self):
        r = lint_rule('r', ['10.0.0.0/24'], ['192.0.2.0/24'], 22)
        a = lint_rule('a', ['10.0.0.0/24'], ['192.0.2.0/25'], 22)
        b = lint_rule('b', ['10.0.0.0/24'], ['192.0.2.128/25'], 22)
        self.assertEqual('rule r is fully covered by: a, b', self.covered(r, a, b))
        self.assertIsNone(self.covered(r, a))

    def test_every_declared_destination_must_be_covered(self):
        r = lint_rule('r', ['10.0.0.0/24'], ['192.0.2.1/32', '192.0.2.9/32'], 22)
        a = lint_rule('a', ['10.0.0.0/24'], ['192.0.2.1/32'], 22)
        b = lint_rule('b', ['10.0.0.0/24'], ['192.0.2.9/32'], 22)
        self.assertEqual('rule r is fully covered by: a, b', self.covered(r, a, b))
        self.assertIsNone(self.covered(r, a))

    def test_two_dimensional_tiling_and_its_hole(self):
        r = lint_rule('r', ['10.0.0.0/24'], ['192.0.2.0/24'], 22)
        tiles = [lint_rule('ll', ['10.0.0.0/25'], ['192.0.2.0/25'], 22),
                 lint_rule('lh', ['10.0.0.0/25'], ['192.0.2.128/25'], 22),
                 lint_rule('hl', ['10.0.0.128/25'], ['192.0.2.0/25'], 22),
                 lint_rule('hh', ['10.0.0.128/25'], ['192.0.2.128/25'], 22)]
        self.assertEqual('rule r is fully covered by: hh, hl, lh, ll', self.covered(r, *tiles))
        for hole in range(4):
            self.assertIsNone(self.covered(r, *(t for i, t in enumerate(tiles) if i != hole)))

    def test_staggered_boxes_without_a_single_covering_rule(self):
        r = lint_rule('r', ['10.0.0.0/24'], ['192.0.2.0/24'], 22)
        a = lint_rule('a', ['10.0.0.0/25'], ['192.0.2.0/24'], 22)
        b = lint_rule('b', ['10.0.0.128/25'], ['192.0.2.0/25'], 22)
        c = lint_rule('c', ['10.0.0.64/26'], ['192.0.2.128/25'], 22)
        self.assertIsNone(self.covered(r, a, b, c))   # 10.0.0.128/25 x 192.0.2.128/25 is open
        d = lint_rule('d', ['10.0.0.128/25'], ['192.0.2.128/25'], 22)
        self.assertEqual('rule r is fully covered by: a, b, c, d', self.covered(r, a, b, c, d))

    def test_partial_overlap_and_gaps_do_not_warn(self):
        r = lint_rule('r', ['10.0.0.0/24'], ['192.0.2.5/32'], 22)
        self.assertIsNone(self.covered(r, lint_rule('o', ['10.0.0.0/25'], ['192.0.2.5/32'], 22)))
        self.assertIsNone(self.covered(r, lint_rule('o', ['10.0.0.0/25', '10.0.0.129/32'], ['192.0.2.5/32'], 22),
                                       lint_rule('p', ['10.0.0.130/31', '10.0.0.132/30'], ['192.0.2.5/32'], 22)))
        self.assertIsNone(self.covered(r, lint_rule('o', ['10.0.0.0/24'], ['192.0.2.6/32'], 22)))
        self.assertIsNone(self.covered(r, lint_rule('o', ['10.0.1.0/24'], ['192.0.2.5/32'], 22)))

    def test_adjacent_ranges_join_but_a_one_address_gap_does_not(self):
        r = lint_rule('r', ['10.0.0.0/31'], ['192.0.2.5/32'], 22)
        host0 = lint_rule('h0', ['10.0.0.0/32'], ['192.0.2.5/32'], 22)
        host1 = lint_rule('h1', ['10.0.0.1/32'], ['192.0.2.5/32'], 22)
        host2 = lint_rule('h2', ['10.0.0.2/32'], ['192.0.2.5/32'], 22)
        self.assertEqual('rule r is fully covered by: h0, h1', self.covered(r, host0, host1))
        self.assertIsNone(self.covered(r, host0, host2))
        wide = lint_rule('w', ['10.0.0.0/30'], ['192.0.2.5/32'], 22)
        self.assertIsNone(self.covered(wide, host0, host1, host2))     # 10.0.0.3 is missing
        host3 = lint_rule('h3', ['10.0.0.3/32'], ['192.0.2.5/32'], 22)
        self.assertEqual('rule w is fully covered by: h0, h1, h2, h3',
                         self.covered(wide, host0, host1, host2, host3))
        dst = lint_rule('d', ['10.0.0.0/24'], ['192.0.2.4/31'], 22)
        self.assertIsNone(self.covered(dst, lint_rule('a', ['10.0.0.0/24'], ['192.0.2.4/32'], 22),
                                       lint_rule('b', ['10.0.0.0/24'], ['192.0.2.6/32'], 22)))
        self.assertIsNotNone(self.covered(dst, lint_rule('a', ['10.0.0.0/24'], ['192.0.2.4/32'], 22),
                                          lint_rule('b', ['10.0.0.0/24'], ['192.0.2.5/32'], 22)))

    def test_ports_are_judged_separately(self):
        r = lint_rule('r', ['10.0.0.0/24'], ['192.0.2.5/32'], 22, 80)
        ssh = lint_rule('ssh', ['10.0.0.0/24'], ['192.0.2.5/32'], 22)
        web = lint_rule('web', ['10.0.0.0/24'], ['192.0.2.5/32'], 80)
        self.assertIsNone(self.covered(r, ssh))
        self.assertEqual('rule r is fully covered by: ssh, web', self.covered(r, ssh, web))
        # The same number over another protocol is another port.
        udp = lint_rule('udp', ['10.0.0.0/24'], ['192.0.2.5/32'], ('udp', 22))
        self.assertIsNone(self.covered(lint_rule('t', ['10.0.0.0/24'], ['192.0.2.5/32'], 22), udp))
        # A rule covering the union of the sources on one port does not help another port.
        low = lint_rule('low', ['10.0.0.0/25'], ['192.0.2.5/32'], 22, 80)
        high = lint_rule('high', ['10.0.0.128/25'], ['192.0.2.5/32'], 22)
        self.assertIsNone(self.covered(r, low, high))

    def test_two_halves_of_the_address_space_cover_any(self):
        r = lint_rule('r', ['0.0.0.0/0'], ['0.0.0.0/0'], 22)
        low = lint_rule('low', ['0.0.0.0/1'], ['0.0.0.0/0'], 22)
        high = lint_rule('high', ['128.0.0.0/1'], ['0.0.0.0/0'], 22)
        self.assertEqual('rule r is fully covered by: high, low', self.covered(r, low, high))
        self.assertIsNone(self.covered(r, low))
        dlow = lint_rule('dlow', ['0.0.0.0/0'], ['0.0.0.0/1'], 22)
        dhigh = lint_rule('dhigh', ['0.0.0.0/0'], ['128.0.0.0/1'], 22)
        self.assertEqual('rule r is fully covered by: dhigh, dlow', self.covered(r, dlow, dhigh))
        edge = lint_rule('edge', ['255.255.255.255/32'], ['255.255.255.255/32'], 22)
        self.assertIsNone(self.covered(edge, lint_rule('o', ['255.255.255.254/32'], ['0.0.0.0/0'], 22)))
        self.assertIsNotNone(self.covered(edge, lint_rule('o', ['255.255.255.254/31'], ['0.0.0.0/0'], 22)))

    def test_duplicates_warn_each_other(self):
        a = lint_rule('a', ['10.0.0.0/24'], ['192.0.2.5/32'], 22)
        b = lint_rule('b', ['10.0.0.0/24'], ['192.0.2.5/32'], 22)
        self.assertEqual(['rule a is fully covered by: b', 'rule b is fully covered by: a'],
                         self.lint(a, b))

    def test_a_rules_own_overlap_is_not_coverage(self):
        r = lint_rule('r', ['10.0.0.0/24', '10.0.0.0/25'], ['192.0.2.5/32', '192.0.2.5/32'], 22, 22)
        self.assertEqual([], self.lint(r))
        self.assertIsNone(self.covered(r, lint_rule('o', ['10.0.0.0/25'], ['192.0.2.5/32'], 22)))
        # The other rule's own pieces count, a rule's pieces never count for itself.
        halves = lint_rule('halves', ['10.0.0.0/25', '10.0.0.128/25'], ['192.0.2.5/32'], 22)
        whole = lint_rule('whole', ['10.0.0.0/24'], ['192.0.2.5/32'], 22)
        self.assertEqual(['rule halves is fully covered by: whole',
                          'rule whole is fully covered by: halves'], self.lint(halves, whole))

    def test_order_does_not_change_the_result(self):
        rules = [lint_rule('ssh', ['10.0.0.0/24'], ['192.0.2.5/32'], 22),
                 lint_rule('low', ['10.0.0.0/25'], ['192.0.2.5/32'], 22),
                 lint_rule('high', ['10.0.0.128/25'], ['192.0.2.5/32'], 22),
                 lint_rule('web', ['10.0.0.0/24'], ['192.0.2.5/32'], 80)]
        want = sorted(self.lint(*rules))
        import itertools
        for order in itertools.permutations(rules):
            self.assertEqual(want, sorted(self.lint(*order)))
        self.assertEqual(3, len(want))

    def test_agrees_with_brute_force_enumeration(self):
        import itertools
        import random
        sources = [n for p in range(28, 33)
                   for n in hfw.ipaddress.IPv4Network('10.0.0.0/28').subnets(new_prefix=p)]
        dests = [n for p in range(29, 33)
                 for n in hfw.ipaddress.IPv4Network('192.0.2.0/29').subnets(new_prefix=p)]
        ports = [('tcp', 22), ('tcp', 80), ('udp', 22)]

        def points(rule, only=None):
            return {(s, d, p) for sn in rule[1] for s in sn for dn in rule[2] for d in dn
                    for p in rule[3] if only is None or p in only}

        def brute(rules):
            out = []
            for r in rules:
                mine = points(r)
                others = {}
                for o in rules:
                    if o is not r:
                        others[o[0]] = points(o)
                union = set().union(*others.values()) if others else set()
                if mine <= union:
                    out.append('rule %s is fully covered by: %s' % (r[0], ', '.join(sorted(
                        i for i, pts in others.items() if pts & mine))))
            return out

        rng = random.Random(20260624)
        warned = clean = 0
        for _ in range(4000):
            rules = [(('r%d' % i), rng.sample(sources, rng.randint(1, 3)),
                      rng.sample(dests, rng.randint(1, 2)), rng.sample(ports, rng.randint(1, 2)))
                     for i in range(rng.randint(1, 6))]
            got, want = hfw.lint(rules), brute(rules)
            self.assertEqual(want, got, rules)
            warned += bool(want)
            clean += not want
        # Both outcomes happen often enough for the comparison to mean something.
        self.assertGreater(warned, 300)
        self.assertGreater(clean, 300)


# ---- crash consistency -------------------------------------------------------
# The helper is driven through its real entry point (main) while every write it makes
# under the state directory and every change it makes to the kernel is a numbered step.
# A step can fail with ENOSPC (before it), end the process (after it), or cut the power
# (after it); then the timer runs, the machine reboots, `restore` runs, and what the
# kernel holds must be the old confirmed state or the new one, the same one whichever
# way it got there. Only the os layer and the kernel are touched, so none of this knows
# how the helper lays out its state. The kernel is a small awk program over a text file
# (an iptables of the real tools' syntax), fast enough to try every step.

KERNEL_AWK = r'''
function add_chain(name, kind) { if (!(name in kind_of)) { chains[++nchains] = name; kind_of[name] = kind; count[name] = 0 } }
function add_rule(c, r) { rules[c, ++count[c]] = r }
function drop_rule(c, p,   i) { for (i = p; i < count[c]; i++) rules[c, i] = rules[c, i + 1]; delete rules[c, count[c]]; count[c]-- }
function fail(message) { print message > "/dev/stderr"; failed = 1; exit 1 }
function dump(file,   i, c, j) {
    for (i = 1; i <= nchains; i++) print kind_of[chains[i]], chains[i] > file
    for (i = 1; i <= nchains; i++) { c = chains[i]; for (j = 1; j <= count[c]; j++) print "A", c, rules[c, j] > file }
    close(file)
}
BEGIN { op = ENVIRON["HFW_OP"]; chain = ENVIRON["HFW_CHAIN"]; pos = ENVIRON["HFW_POS"] + 0; text = ENVIRON["HFW_RULE"] }
FILENAME == ARGV[1] {
    if ($0 == "") next
    kind = substr($0, 1, 1); rest = substr($0, 3)
    if (kind == "A") { sp = index(rest, " "); add_rule(substr(rest, 1, sp - 1), substr(rest, sp + 1)) } else add_chain(rest, kind)
    next
}
{   # iptables-restore --noflush: ":CHAIN - [0:0]" declares and empties, "-A CHAIN rule" appends
    if ($0 ~ /^:/) { split(substr($0, 2), w, " "); add_chain(w[1], "N"); for (j = count[w[1]]; j >= 1; j--) delete rules[w[1], j]; count[w[1]] = 0 }
    else if ($0 ~ /^-A /) {
        rest = substr($0, 4); sp = index(rest, " "); c = substr(rest, 1, sp - 1)
        if (!(c in kind_of)) fail("iptables-restore: chain " c " not declared")
        add_rule(c, substr(rest, sp + 1))
    } else if ($0 == "COMMIT") committed = 1
}
END {
    if (failed) exit 1
    if (op == "S") {
        for (i = 1; i <= nchains; i++) if (kind_of[chains[i]] == "P") print "-P " chains[i] " ACCEPT"
        for (i = 1; i <= nchains; i++) if (kind_of[chains[i]] == "N") print "-N " chains[i]
        for (i = 1; i <= nchains; i++) { c = chains[i]; for (j = 1; j <= count[c]; j++) print "-A " c " " rules[c, j] }
        exit 0
    }
    if (op == "R") { if (!committed) fail("iptables-restore: no COMMIT"); dump(ENVIRON["HFW_OUT"]); exit 0 }
    if (!(chain in kind_of)) fail("iptables: No chain/target/match by that name.")
    if (op == "D") {
        for (i = 1; i <= count[chain]; i++) if (rules[chain, i] == text) { drop_rule(chain, i); dump(ENVIRON["HFW_OUT"]); exit 0 }
        fail("iptables: Bad rule (does a matching rule exist in that chain?).")
    }
    if (op == "I") { if (pos > count[chain] + 1) fail("iptables: Index of insertion too big."); for (i = count[chain]; i >= pos; i--) rules[chain, i + 1] = rules[chain, i]; rules[chain, pos] = text; count[chain]++ }
    if (op == "A") add_rule(chain, text)
    if (op == "F") { for (j = count[chain]; j >= 1; j--) delete rules[chain, j]; count[chain] = 0 }
    if (op == "X") {
        if (kind_of[chain] == "P") fail("iptables: Too many links.")
        for (i = 1; i <= nchains; i++) for (j = 1; j <= count[chains[i]]; j++) if (rules[chains[i], j] == "-j " chain) fail("iptables: Too many links.")
        for (i = 1; i <= nchains; i++) if (chains[i] == chain) { for (; i < nchains; i++) chains[i] = chains[i + 1]; delete chains[nchains--]; break }
        delete kind_of[chain]
    }
    dump(ENVIRON["HFW_OUT"])
}
'''

KERNEL_TOOLS = {
    'iptables': r'''#!/bin/sh
[ "$1" = -w ] && shift
op=$1; shift
case $op in
    -S) [ $# -eq 0 ] || exit 99; HFW_OP=S; HFW_CHAIN=; HFW_POS=; HFW_RULE= ;;
    -D|-A|-F|-X) HFW_OP=${op#-}; HFW_CHAIN=$1; shift; HFW_POS=; HFW_RULE="$*" ;;
    -I) HFW_OP=I; HFW_CHAIN=$1; HFW_POS=$2; shift 2; HFW_RULE="$*" ;;
    *) echo "fake iptables: unsupported $op" >&2; exit 99 ;;
esac
export HFW_OP HFW_CHAIN HFW_POS HFW_RULE
if [ "$HFW_OP" = S ]; then exec awk -f "$HFW_AWK" "$HFW_KERN"; fi
. "$HFW_DIR/mutate.sh"
''',
    'iptables-restore': r'''#!/bin/sh
HFW_OP=R; export HFW_OP
. "$HFW_DIR/mutate.sh"
''',
    'systemd-run': '#!/bin/sh\nprintf \'%s\\n\' "$@" > "$HFW_DIR/timer"\n',
    'systemctl': '#!/bin/sh\n[ "$1" = stop ] && rm -f "$HFW_DIR/timer"\nexit 0\n',
}
# sourced by the tools above: run the awk program, replace the kernel, then maybe end the caller
KERNEL_MUTATE = r'''
if [ "$HFW_OP" = R ]; then HFW_OUT="$HFW_KERN.new" awk -f "$HFW_AWK" "$HFW_KERN" - || exit 1
else HFW_OUT="$HFW_KERN.new" awk -f "$HFW_AWK" "$HFW_KERN" || exit 1; fi
mv "$HFW_KERN.new" "$HFW_KERN"
if [ -n "$HFW_KILL_AT" ]; then   # end the calling shell after the n-th change, as a kill -9 would
    n=$(($(cat "$HFW_KERN.count" 2>/dev/null || echo 0) + 1)); echo $n > "$HFW_KERN.count"
    [ "$n" = "$HFW_KILL_AT" ] && kill -9 $PPID
fi
exit 0
'''
BASE_KERNEL = 'P INPUT\nN DOCKER-USER\nA DOCKER-USER -j RETURN\n'


def parse_kernel(text):
    chains = {}
    for line in text.splitlines():
        kind, rest = line[0], line[2:]
        if kind == 'A':
            chain, rule = rest.split(' ', 1)
            chains[chain]['rules'].append(rule)
        else:
            chains[rest] = {'builtin': kind == 'P', 'rules': []}
    return chains


class Crash(BaseException):
    """The process is gone: nothing after this point runs."""


Op = collections.namedtuple('Op', 'kind path other')


def tree_of(volume):
    """The whole volume as {relative path: ('D', None) | ('L', target) | ('F', bytes)}."""
    tree = {}
    for here, dirs, files in os.walk(volume):
        for name in dirs + files:
            full = os.path.join(here, name)
            rel = os.path.relpath(full, volume)
            if os.path.islink(full):
                tree[rel] = ('L', os.readlink(full))
            elif os.path.isdir(full):
                tree[rel] = ('D', None)
            else:
                tree[rel] = ('F', pathlib.Path(full).read_bytes())
    return tree


def materialize(volume, tree):
    for name in os.listdir(volume):
        full = os.path.join(volume, name)
        if os.path.isdir(full) and not os.path.islink(full):
            shutil.rmtree(full)
        else:
            os.unlink(full)
    for rel in sorted(tree, key=lambda r: r.count(os.sep)):
        kind, value = tree[rel]
        full = os.path.join(volume, rel)
        if kind == 'D':
            os.mkdir(full)
        elif kind == 'L':
            os.symlink(value, full)
        else:
            pathlib.Path(full).write_bytes(value)


class Disk:
    """What a power cut leaves: a directory's entries as of its last fsync, a file's bytes as of
    its last fsync (nothing, if it was never synced, or if it was truncated since: a file
    rewritten in place is empty after the crash unless it was synced)."""

    def __init__(self, volume):
        self.volume = os.path.realpath(volume)
        self.names, self.data = {}, {}
        self.root = os.stat(volume).st_ino
        for here, dirs, files in os.walk(volume):
            self.names[os.stat(here).st_ino] = self.entries(here)
            for name in files:
                full = os.path.join(here, name)
                if not os.path.islink(full):
                    self.data[os.stat(full).st_ino] = pathlib.Path(full).read_bytes()

    @staticmethod
    def entries(directory):
        found = {}
        for name in os.listdir(directory):
            full = os.path.join(directory, name)
            info = os.lstat(full)
            if stat.S_ISLNK(info.st_mode):
                found[name] = ('L', os.readlink(full))
            elif stat.S_ISDIR(info.st_mode):
                found[name] = ('D', info.st_ino)
            else:
                found[name] = ('F', info.st_ino)
        return found

    def inside(self, path):
        return path == self.volume or path.startswith(self.volume + os.sep)

    def fsync(self, fd):
        where = os.readlink('/proc/self/fd/%d' % fd)
        if not self.inside(where):
            return
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            self.names[info.st_ino] = self.entries(where)
        else:
            self.data[info.st_ino] = pathlib.Path('/proc/self/fd/%d' % fd).read_bytes()

    def truncated(self, handle):
        self.data[os.fstat(handle.fileno()).st_ino] = b''

    def tree(self):
        found = {}

        def walk(ino, prefix):
            for name, (kind, value) in self.names.get(ino, {}).items():
                found[prefix + name] = ('D', None) if kind == 'D' else \
                    ('L', value) if kind == 'L' else ('F', self.data.get(value, b''))
                if kind == 'D':
                    walk(value, prefix + name + '/')
        walk(self.root, '')
        return found


class CrashHost(OnHost):
    """The helper on a volume it can lose, over a kernel that can be rebooted."""

    def setUp(self):
        super().setUp()
        self.volume = self.top / 'volume'
        self.volume.mkdir()
        self.state = self.volume / 'pilot' / 'host-firewall'
        self.fast = self.top / 'fast'
        (self.fast / 'bin').mkdir(parents=True)
        for name, text in KERNEL_TOOLS.items():
            (self.fast / 'bin' / name).write_text(text)
            (self.fast / 'bin' / name).chmod(0o755)
        (self.fast / 'kernel.awk').write_text(KERNEL_AWK)
        (self.fast / 'mutate.sh').write_text(KERNEL_MUTATE)
        self.kfile, self.timer = self.fast / 'kernel', self.fast / 'timer'
        for patch in (mock.patch.dict(os.environ, {
                          'PATH': '%s:/usr/bin:/bin' % (self.fast / 'bin'), 'HFW_KERN': str(self.kfile),
                          'HFW_AWK': str(self.fast / 'kernel.awk'), 'HFW_DIR': str(self.fast)}),
                      mock.patch.object(hfw, 'STATE_DIR', str(self.state)),
                      mock.patch.object(hfw, 'address_table', return_value=[('eth0', '192.0.2.5', False)]),
                      mock.patch.object(hfw, 'docker_bridges', return_value=[]),
                      mock.patch.object(hfw, 'ufw_active', return_value=False)):
            patch.start()
            self.addCleanup(patch.stop)
        self.power_on()
        self.session(started=10)

    # -- the kernel (it does not survive a reboot, and neither does the timer)
    def kernel_state(self):
        return self.kfile.read_text(), self.timer.read_text() if self.timer.exists() else ''

    def set_kernel(self, state):
        self.kfile.write_text(state[0])
        if state[1]:
            self.timer.write_text(state[1])
        elif self.timer.exists():
            self.timer.unlink()

    def power_on(self):
        self.set_kernel((BASE_KERNEL, ''))

    def chains(self):
        return parse_kernel(self.kfile.read_text())

    def fire_timer(self, kill_at=None):
        """systemd runs the armed timer's command; kill_at ends that shell after its n-th change."""
        argv = self.timer.read_text().split('\n')[-3:-1]
        env = dict(os.environ, **({'HFW_KILL_AT': str(kill_at)} if kill_at else {}))
        (self.fast / 'kernel.count').unlink(missing_ok=True)
        return subprocess.run(argv, capture_output=True, text=True, env=env)

    # -- the helper, through its entry point
    def call(self, action, payload=None):
        argv, stdin = ['pilot-host-firewall', action], ''
        if action == 'plan':
            argv.append(base64.b64encode(json.dumps(payload).encode()).decode())
        elif action == 'apply':
            stdin = json.dumps(payload)
        elif action == 'confirm':
            stdin = payload
        out = io.StringIO()
        with mock.patch.object(sys, 'stdin', io.StringIO(stdin)), contextlib.redirect_stdout(out):
            try:
                hfw.main(argv)
            except hfw.Refused as error:
                return {'error': str(error)}
        return json.loads(out.getvalue())

    def policy(self, which):
        return {None: self.absent(), 'absent': self.absent(), 'S': self.request(POLICY_SSH_ONLY),
                'P': self.request(POLICY)}[which]

    def settle(self, which):
        """Apply and confirm `which` from two sessions, completely."""
        if which is None:
            return
        self.session(started=10)
        result = self.call('apply', self.policy(which))
        self.session(started=2000)
        self.assertTrue(self.call('confirm', result['change_id'])['confirmed'])

    # -- one injected run
    def injected(self, pre, action, k, mode, started):
        """Run action from the state `pre` with step k failing as `mode` says; returns the run."""
        self.set_kernel(pre[0])
        materialize(self.volume, pre[1])
        self.session(started=started)
        return Run(self, action, k, mode)

    def after(self, state, tree, power):
        """Evaluate a crashed machine: the timer (unless the power went), a reboot, `restore`."""
        self.set_kernel(state)
        materialize(self.volume, tree)
        self.session(started=3000)
        if not power and self.timer.exists():
            self.fire_timer()
        stayed = self.chains()
        self.power_on()
        try:
            restored = self.call('restore')
        except Exception as error:  # a reboot that cannot even read its state
            restored = {'crashed': type(error).__name__}
        return stayed, self.chains(), restored


class Run:
    """Drive `action` with the Nth step failing; afterwards self.state/self.tree is what is left."""

    def __init__(self, host, action, k, mode):
        self.host, self.k, self.mode = host, k, mode
        self.n, self.ops, self.dead, self.frozen = 0, [], False, None
        self.error = None
        self.result = None
        self.disk = Disk(host.volume)
        self.volume = self.disk.volume
        self.drive(action)

    def rel(self, path):
        path = os.path.abspath(str(path))
        real = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
        return os.path.relpath(real, self.volume) if self.disk.inside(real) else path

    def step(self, op, do):
        self.n += 1
        self.ops.append(op)
        if self.dead:
            raise Crash(op)
        if self.mode == 'raise' and self.n == self.k:
            raise OSError(errno.ENOSPC, 'injected before %s' % (op,))
        failure, result = None, None
        try:
            result = do()
        except Exception as error:  # a step that fails by itself (unlinking what is not there) is still a step
            failure = error
        if self.n == self.k and self.mode in ('kill', 'power'):
            self.dead = True
            self.frozen = (self.host.kernel_state(),
                           self.disk.tree() if self.mode == 'power' else tree_of(self.host.volume))
            if hasattr(result, 'close'):
                result.close()
            raise Crash(op)
        if failure is not None:
            raise failure
        return result

    def drive(self, action):
        run_, probe_, open_, rmtree_ = hfw.run, hfw.probe, builtins.open, shutil.rmtree
        me, disk = self, self.disk

        class Os:
            def __getattr__(self, name):
                real = getattr(os, name)
                if name == 'fsync':
                    return lambda fd: me.step(Op('fsync', me.rel(os.readlink('/proc/self/fd/%d' % fd)), None),
                                              lambda: disk.fsync(fd))
                if name in ('replace', 'rename'):
                    return lambda a, b: me.step(Op(name, me.rel(a), me.rel(b)), lambda: real(a, b))
                if name in ('unlink', 'remove', 'rmdir', 'chmod', 'mkdir'):
                    return lambda p, *a: me.step(Op(name, me.rel(p), None), lambda: real(p, *a))
                if name == 'symlink':
                    return lambda target, link: me.step(Op('symlink', me.rel(link), target), lambda: real(target, link))
                if name == 'makedirs':
                    def makedirs(p, mode=0o777, exist_ok=False):
                        missing, top = [], os.path.abspath(p)
                        while not os.path.isdir(top):
                            missing.append(top)
                            top = os.path.dirname(top)
                        if not missing and not exist_ok:
                            os.makedirs(p, mode)  # raises the real error
                        for directory in reversed(missing):
                            me.step(Op('mkdir', me.rel(directory), None), lambda d=directory: os.mkdir(d, mode))
                    return makedirs
                if name in ('link', 'truncate', 'write'):
                    raise AssertionError('os.%s is not a step the model knows' % name)
                return real

        class Shutil:
            def __getattr__(self, name):
                if name == 'rmtree':
                    return lambda p, *a, **k: me.step(Op('rmtree', me.rel(p), None), lambda: rmtree_(p, *a, **k))
                return getattr(shutil, name)

        def opener(path, mode='r', *a, **k):
            if not any(c in mode for c in 'wax+'):
                return open_(path, mode, *a, **k)
            existed = os.path.lexists(path)

            def do():
                handle = open_(path, mode, *a, **k)
                if existed and 'w' in mode:
                    disk.truncated(handle)
                return handle
            return me.step(Op('rewrite' if existed else 'create', me.rel(path), None), do)

        def mutates(argv):
            return argv[0] in ('iptables-restore', 'systemd-run', '/bin/sh') or \
                (argv[0] == 'iptables' and any(a in argv for a in ('-D', '-I', '-A', '-F', '-X')))

        def run(*argv, **kw):
            if mutates(argv):
                return me.step(Op('run', ' '.join(argv[:4]), None), lambda: run_(*argv, **kw))
            return run_(*argv, **kw)

        def probe(*argv):
            return me.step(Op('probe', ' '.join(argv[:3]), None), lambda: probe_(*argv))

        with mock.patch.object(hfw, 'os', Os()), mock.patch.object(hfw, 'open', opener, create=True), \
                mock.patch.object(hfw, 'shutil', Shutil()), mock.patch.object(hfw, 'run', run), \
                mock.patch.object(hfw, 'probe', probe):
            try:
                self.result = action()
            except Crash:
                pass
            except Exception as error:
                self.error = error

    def left(self):
        """(kernel, tree, power) of what a reboot finds: the frozen machine, or the finished one."""
        if self.frozen:
            return self.frozen[0], self.frozen[1], self.mode == 'power'
        return self.host.kernel_state(), tree_of(self.host.volume), False

    def power_cut_after_return(self):
        return self.host.kernel_state(), self.disk.tree(), True


class Scenario:
    def __init__(self, name, which, old, new):
        self.name, self.which, self.old, self.new = name, which, old, new


SCENARIOS = [
    Scenario('apply, add a rule', 'apply', 'S', 'P'),
    Scenario('apply, remove a rule', 'apply', 'P', 'S'),
    Scenario('apply, absent', 'apply', 'P', 'absent'),
    Scenario('apply, first change on a host with no state', 'apply', None, 'P'),
    Scenario('confirm, add a rule', 'confirm', 'S', 'P'),
    Scenario('confirm, remove a rule', 'confirm', 'P', 'S'),
    Scenario('confirm, absent', 'confirm', 'P', 'absent'),
    Scenario('confirm, first change on a host with no state', 'confirm', None, 'P'),
]


Prepared = collections.namedtuple('Prepared', 'scenario pre action started old new old_request new_request ops memo')


class Explorer(CrashHost):
    """Shared machinery: reach a starting state, then fail every step of one action."""

    def prepare(self, scenario):
        self.power_on()
        materialize(self.volume, {})
        self.settle(scenario.old)
        old = self.chains()
        new, started = None, 10
        if scenario.which == 'confirm':
            self.session(started=10)
            applied = self.call('apply', self.policy(scenario.new))
            new, started = self.chains(), 2000
            action = lambda: self.call('confirm', applied['change_id'])
        elif scenario.which == 'restore':
            self.session(started=10)
            self.call('apply', self.policy(scenario.new))  # never confirmed
            self.power_on()
            action = lambda: self.call('restore')
        else:
            action = lambda: self.call('apply', self.policy(scenario.new))
        pre = (self.kernel_state(), tree_of(self.volume))
        prepared = Prepared(scenario, pre, action, started, old, new, self.policy(scenario.old),
                            self.policy(scenario.new), [], {})
        dry = self.injected(pre, action, 0, 'none', started)
        self.assertIsNone(dry.error, scenario.name)
        prepared.ops.extend(dry.ops)
        return prepared, dry

    def verdict(self, prepared, run):
        """(kernel after the timer, kernel after the reboot, restore's answer, plan's `changed`)."""
        state, tree, power = run.left()
        return self.outcome(prepared, state, tree, power)

    def outcome(self, prepared, state, tree, power):
        key = (None if power else state, power, tuple(sorted(tree.items())))
        if key not in prepared.memo:
            stayed, booted, restored = self.after(state, tree, power)
            request = prepared.old_request if booted == prepared.old else \
                prepared.new_request if booted == prepared.new else None
            plan = None
            if request is not None:
                self.session(started=3000)
                try:
                    plan = self.call('plan', request)
                except Exception as error:
                    plan = {'crashed': type(error).__name__}
            prepared.memo[key] = (stayed, booted, restored, plan)
        return prepared.memo[key]

    def kind_of(self, prepared, chains):
        return 'old' if chains == prepared.old else 'new' if chains == prepared.new else 'neither'

    # where the new version becomes the confirmed one: the step that points `current` at it,
    # and the first sync of the state directory after that
    def commit_steps(self, prepared):
        replace = next((i for i, op in enumerate(prepared.ops, 1)
                        if op.kind == 'replace' and os.path.basename(op.other) == 'current'), None)
        if replace is None:
            return None, None
        state = os.path.relpath(str(self.state), str(self.volume))
        synced = next((i for i, op in enumerate(prepared.ops, 1)
                       if i > replace and op.kind == 'fsync' and op.path == state), None)
        return replace, synced

    def expected(self, prepared, k, mode):
        """'old' or 'new': what a reboot must find after step k failed as `mode`."""
        if prepared.scenario.which != 'confirm':
            return 'old'
        replace, synced = self.commit_steps(prepared)
        if replace is None:
            return None
        return 'new' if {'raise': k > replace, 'kill': k >= replace, 'power': k >= synced}[mode] else 'old'

    def judge(self, prepared, run, k, mode):
        problems = []
        stayed, booted, restored, plan = self.verdict(prepared, run)
        left = self.kind_of(prepared, booted)
        if mode != 'power' and prepared.scenario.which != 'restore':
            if stayed != booted:
                problems.append('the timer left %s but the reboot found %s'
                                % (self.kind_of(prepared, stayed), left))
        want = self.expected(prepared, k, mode)
        if prepared.scenario.which == 'confirm' and run.error is None and run.frozen is None and left != 'new':
            problems.append('confirm answered success but the reboot found %s' % left)
        if prepared.scenario.which == 'confirm' and mode == 'raise':
            replace, synced = self.commit_steps(prepared)
            if synced is not None and k > synced and run.error is not None:
                problems.append('a failure after the new version was made current was reported as a failed confirm: %r'
                                % (run.error,))
        if want is None:
            if left == 'neither':
                problems.append('the reboot found neither the old nor the new state')
        elif left != want:
            problems.append('the reboot found %s, want %s' % (left, want))
        if left != 'neither' and (not isinstance(plan, dict) or plan.get('changed') is not False):
            problems.append('plan for the state the reboot found is %s' % (plan,))
        if 'crashed' in restored:
            problems.append('restore crashed: %s' % restored['crashed'])
        return problems

    def sweep(self, prepared, modes, reply_then_power=True):
        found = []
        count = len(prepared.ops)
        for mode in modes:
            for k in range(1, count + 1):
                run = self.injected(prepared.pre, prepared.action, k, mode, prepared.started)
                for problem in self.judge(prepared, run, k, mode):
                    found.append('%s@%d %s: %s' % (mode, k, tuple(prepared.ops[k - 1]), problem))
                if reply_then_power and mode == 'raise' and run.error is None and run.frozen is None:
                    # the failure was swallowed as housekeeping and the action answered success
                    state, tree, power = run.power_cut_after_return()
                    stayed, booted, restored, plan = self.outcome(prepared, state, tree, power)
                    want = 'new' if prepared.scenario.which == 'confirm' else 'old'
                    if self.kind_of(prepared, booted) != want:
                        found.append('raise@%d %s: success reported, then the power went: the reboot found %s'
                                     % (k, tuple(prepared.ops[k - 1]), self.kind_of(prepared, booted)))
        return found


class CrashMatrix(Explorer):
    MODES = ('raise', 'kill', 'power')

    def check(self, scenario, modes=MODES):
        prepared, dry = self.prepare(scenario)
        problems = self.sweep(prepared, modes)
        # a run with nothing failing: the answer is success, and a power cut right after it is that state
        state, tree, power = dry.power_cut_after_return()
        _, booted, _, plan = self.outcome(prepared, state, tree, power)
        want = 'new' if scenario.which == 'confirm' else 'old'
        if self.kind_of(prepared, booted) != want:
            problems.append('after a clean %s and a power cut the reboot found %s'
                            % (scenario.which, self.kind_of(prepared, booted)))
        # the model must see the helper's writes, or every verdict above is empty
        if scenario.which == 'confirm':
            replace, synced = self.commit_steps(prepared)
            if replace is None or synced is None:
                problems.append('no step makes the new version current and syncs the state directory')
        floors = {'apply': 25, 'confirm': 16, 'restore': 8}
        if len(prepared.ops) < floors[scenario.which]:
            problems.append('only %d steps were seen (the model is not seeing the helper)' % len(prepared.ops))
        self.assertEqual([], problems, '\n%s: %d steps, %d problems\n%s' % (
            scenario.name, len(prepared.ops), len(problems), '\n'.join(problems[:14])))

    def test_every_step_of_apply_fails_safely(self):
        for scenario in SCENARIOS[:4]:
            with self.subTest(scenario.name):
                self.check(scenario)

    def test_every_step_of_confirm_fails_safely(self):
        for scenario in SCENARIOS[4:]:
            with self.subTest(scenario.name):
                self.check(scenario)

    def test_a_restore_that_is_cut_off_is_repeated_safely(self):
        self.check(Scenario('restore after an unconfirmed change', 'restore', 'P', 'S'))


def unsynced_entries(ops):
    """Directory-entry steps whose directory is not synced before the next kernel step or the end."""
    problems = []
    for i, op in enumerate(ops):
        if op.kind in ('replace', 'rename'):
            places = [os.path.dirname(op.path), os.path.dirname(op.other)]
        elif op.kind in ('create', 'mkdir', 'symlink', 'unlink', 'rmdir', 'rmtree'):
            places = [os.path.dirname(op.path)]
        else:
            continue
        for place in places:
            place = place or '.'
            if os.path.isabs(place) or os.path.basename(op.path) == 'lock':
                continue  # outside the volume; the lock file is only a lock
            for later in ops[i + 1:]:
                if later.kind == 'fsync' and later.path == place:
                    break
                if later.kind in ('run', 'probe'):
                    problems.append('%s %s: next kernel step %s comes before %s is synced'
                                    % (op.kind, op.path, later.path, place))
                    break
            else:
                problems.append('%s %s: %s is never synced' % (op.kind, op.path, place))
    return problems


class DurabilityLog(Explorer):
    """Every directory entry the helper makes is synced before the helper answers or acts on it."""

    ALL = SCENARIOS + [Scenario('restore after an unconfirmed change', 'restore', 'P', 'S')]

    def test_every_directory_entry_is_synced_before_the_next_kernel_step_and_before_the_answer(self):
        for scenario in self.ALL:
            with self.subTest(scenario.name):
                prepared, _ = self.prepare(scenario)
                self.assertEqual([], unsynced_entries(prepared.ops), scenario.name)

    def test_the_check_fires_on_what_it_must_catch(self):
        ok = [Op('mkdir', 'a/v.1', None), Op('fsync', 'a', None), Op('create', 'a/v.1/x.tmp', None),
              Op('fsync', 'a/v.1/x.tmp', None), Op('replace', 'a/v.1/x.tmp', 'a/v.1/x'),
              Op('fsync', 'a/v.1', None), Op('run', 'iptables', None)]
        self.assertEqual([], unsynced_entries(ok))
        bad = {
            'never synced': ok[:-2],
            'a kernel step first': ok[:1] + [Op('run', 'iptables', None)] + ok[1:],
            'the wrong directory': [Op('replace', 'a/v.1/x.tmp', 'a/v.1/x'), Op('fsync', 'a', None)],
            'a rename across directories': [Op('rename', 'a/x', 'b/x'), Op('fsync', 'a', None)],
            'an unlink': [Op('unlink', 'a/pending', None)],
            'a removed tree': [Op('rmtree', 'a/v.0', None), Op('probe', 'systemctl stop', None)],
            'a link': [Op('symlink', 'a/current.new', 'v.1'), Op('replace', 'a/current.new', 'a/current')],
        }
        for name, ops in bad.items():
            with self.subTest(name):
                self.assertTrue(unsynced_entries(ops), name)
        self.assertEqual([], unsynced_entries([Op('create', 'a/lock', None)]))


class NamedCrashes(Explorer):
    """The failures that matter, each on its own, for a rule added, removed and for absent."""

    CONFIRMS = [s for s in SCENARIOS if s.which == 'confirm']

    def runs(self, prepared, mode, wanted=lambda op: True):
        for k, op in enumerate(prepared.ops, 1):
            if wanted(op):
                yield k, op, self.injected(prepared.pre, prepared.action, k, mode, prepared.started)

    def kinds(self, prepared, run):
        stayed, booted, _, plan = self.verdict(prepared, run)
        return self.kind_of(prepared, stayed), self.kind_of(prepared, booted), plan

    def test_a_failed_write_is_undone_by_the_timer_and_the_reboot_finds_the_old_state(self):
        # ENOSPC on any step that writes boot.sh or committed.json, which the helper cannot tell
        # apart from a full disk at the worst moment
        for scenario in self.CONFIRMS:
            with self.subTest(scenario.name):
                prepared, _ = self.prepare(scenario)
                steps = 0
                for k, op, run in self.runs(prepared, 'raise', lambda op: any(
                        os.path.basename(p or '').startswith(('boot.sh', 'committed.json'))
                        for p in (op.path, op.other))):
                    steps += 1
                    self.assertIsNotNone(run.error, (k, op))
                    self.assertEqual(('old', 'old'), self.kinds(prepared, run)[:2], (k, op))
                self.assertGreaterEqual(steps, 3, 'the writes were not seen')

    def test_a_confirm_cut_off_before_the_switch_boots_the_old_state_and_after_it_the_new_one(self):
        for scenario in self.CONFIRMS:
            with self.subTest(scenario.name):
                prepared, _ = self.prepare(scenario)
                seen = []
                for k, op, run in self.runs(prepared, 'kill'):
                    seen.append(self.kinds(prepared, run))
                switch = next((k for k, (_, booted, _) in enumerate(seen, 1) if booted == 'new'), None)
                self.assertIsNotNone(switch, 'no step ever makes the reboot find the new state')
                for k, (stayed, booted, plan) in enumerate(seen, 1):
                    where = (k, tuple(prepared.ops[k - 1]))
                    if k < switch:
                        self.assertEqual(('old', 'old'), (stayed, booted), where)
                    else:
                        # past the switch the timer must not undo it, and the reboot keeps it
                        self.assertEqual(('new', 'new'), (stayed, booted), where)
                        self.assertEqual(False, plan['changed'], where)

    def test_a_reply_of_success_is_followed_by_the_new_state_even_if_the_power_goes(self):
        for scenario in self.CONFIRMS:
            with self.subTest(scenario.name):
                prepared, dry = self.prepare(scenario)
                state, tree, power = dry.power_cut_after_return()
                _, booted, _, plan = self.outcome(prepared, state, tree, power)
                self.assertEqual('new', self.kind_of(prepared, booted))
                self.assertEqual(False, plan['changed'])

    def test_an_apply_that_is_cut_off_anywhere_does_not_change_what_boots(self):
        for scenario in SCENARIOS[:4]:
            with self.subTest(scenario.name):
                prepared, _ = self.prepare(scenario)
                for mode in ('kill', 'power'):
                    for k, op, run in self.runs(prepared, mode):
                        self.assertEqual('old', self.kinds(prepared, run)[1], (mode, k, tuple(op)))

    def test_an_old_timer_script_is_never_rewritten_by_the_next_apply(self):
        for first, second in (('S', 'P'), ('P', 'S'), ('P', 'absent')):
            with self.subTest(first=first, second=second):
                self.power_on()
                materialize(self.volume, {})
                self.session(started=10)
                one = self.call('apply', self.policy(first))
                script = pathlib.Path(self.timer.read_text().split('\n')[-2])
                text = script.read_text()
                self.session(started=2000)
                self.call('confirm', one['change_id'])
                self.session(started=10)
                two = self.call('apply', self.policy(second))
                waiting = self.chains()
                if script.exists():
                    self.assertEqual(text, script.read_text(), 'the next apply rewrote the first change\'s script')
                    subprocess.run(['/bin/sh', str(script)], check=True)
                    self.assertEqual(waiting, self.chains(), 'the first change\'s script undid the next change')
                self.session(started=2000)
                self.call('confirm', two['change_id'])
                done = self.chains()
                if script.exists():
                    subprocess.run(['/bin/sh', str(script)], check=True)
                self.assertEqual(done, self.chains())


class RollbackScript(CrashHost):
    """rollback.sh itself: serialised with the helper, and safe to run again after it was killed."""

    def pending(self, first='S', second='P'):
        self.power_on()
        materialize(self.volume, {})
        self.settle(first)
        old = self.chains()
        self.session(started=10)
        self.call('apply', self.policy(second))
        return old, pathlib.Path(self.timer.read_text().split('\n')[-2])

    def test_the_script_waits_for_the_helper_to_let_go_of_the_state_lock(self):
        old, script = self.pending()
        new = self.chains()
        with open(self.state / 'lock', 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            waiting = subprocess.Popen(['/bin/sh', str(script)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    waiting.wait(timeout=1)
                self.assertEqual(new, self.chains())
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
        self.assertEqual(0, waiting.wait(timeout=20))
        self.assertEqual(old, self.chains())

    def test_a_script_killed_in_the_middle_is_run_again_to_the_old_state_and_boot_agrees(self):
        for first, second in (('S', 'P'), ('P', 'S'), ('P', 'absent'), (None, 'P')):
            old, script = self.pending(first, second)
            before = self.kernel_state(), tree_of(self.volume)
            self.fire_timer(kill_at=10 ** 6)
            calls = int((self.fast / 'kernel.count').read_text())
            self.assertGreaterEqual(calls, 4, 'the replay changes nothing?')
            for cut in range(1, calls):
                with self.subTest(first=first, second=second, cut=cut):
                    self.set_kernel(before[0])
                    materialize(self.volume, before[1])
                    self.fire_timer(kill_at=cut)
                    half = self.kernel_state(), tree_of(self.volume)
                    self.assertTrue(os.path.lexists(self.state / 'pending'), 'a killed replay must not forget it')
                    self.assertEqual(0, self.fire_timer().returncode)
                    self.assertEqual(old, self.chains())
                    self.assertFalse(os.path.lexists(self.state / 'pending'))
                    # and without a second run: the reboot finds the confirmed state
                    self.set_kernel(half[0])
                    materialize(self.volume, half[1])
                    self.power_on()
                    self.session(started=3000)
                    try:
                        self.call('restore')
                    except hfw.Refused:
                        pass
                    self.assertEqual(old, self.chains())


class StateLinks(unittest.TestCase):
    """What the helper believes of the links in its state directory, and what it deletes."""

    def setUp(self):
        top = tempfile.TemporaryDirectory()
        self.addCleanup(top.cleanup)
        self.state = pathlib.Path(top.name)
        for patch in (mock.patch.object(hfw, 'STATE_DIR', top.name), mock.patch.object(hfw, 'run')):
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_link_is_followed_only_when_it_names_a_version_directory(self):
        outside = self.state / 'outside'
        outside.mkdir()
        (outside / 'committed.json').write_text('{"ruleset": null}')
        (outside / 'pending.json').write_text('{"ruleset": null, "applied": 1}')
        readers = {'current': (hfw.confirmed, hfw.restore, hfw.gc), 'pending': (hfw.pending, hfw.gc)}
        for name, calls in readers.items():
            for target in ('../outside', '/etc', 'v.0123', 'v.0123456789ABCDEF', 'v.0123456789abcdef/..',
                           'v.0123456789abcdefg', ''):
                with self.subTest(link=name, target=target):
                    link = self.state / name
                    if os.path.lexists(link):
                        link.rmdir() if link.is_dir() and not link.is_symlink() else os.unlink(link)
                    if target:
                        os.symlink(target, link)
                    else:
                        link.mkdir()  # not a link at all
                    for call in calls:
                        with self.assertRaises(hfw.Refused):
                            call()
                    self.assertTrue(outside.exists())
                    hfw.run.assert_not_called()
            os.unlink(self.state / name) if os.path.islink(self.state / name) else (self.state / name).rmdir()

    def test_gc_removes_only_versions_nothing_names_and_half_made_links(self):
        for name in ('v.0000000000000001', 'v.0000000000000002', 'v.0000000000000003'):
            (self.state / name).mkdir()
            (self.state / name / 'boot.sh').write_text('x')
        os.symlink('v.0000000000000001', self.state / 'current')
        os.symlink('v.0000000000000002', self.state / 'pending')
        os.symlink('v.0000000000000003', self.state / 'current.new')
        for name in ('lock', 'boot.sh', 'committed.json', 'pending.json', 'something'):
            (self.state / name).write_text('legacy')
        (self.state / 'v.short').mkdir()
        hfw.gc()
        self.assertEqual(['boot.sh', 'committed.json', 'current', 'lock', 'pending', 'pending.json',
                          'something', 'v.0000000000000001', 'v.0000000000000002', 'v.short'],
                         sorted(os.listdir(self.state)))

    def test_a_pending_link_to_the_confirmed_version_is_not_pending(self):
        (self.state / 'v.0000000000000001').mkdir()
        (self.state / 'v.0000000000000001' / 'pending.json').write_text('{"ruleset": null, "applied": 1}')
        os.symlink('v.0000000000000001', self.state / 'pending')
        self.assertEqual('0000000000000001', hfw.pending()['change_id'])
        os.symlink('v.0000000000000001', self.state / 'current')
        self.assertIsNone(hfw.pending())

    def test_nothing_confirmed_means_nothing_to_replay(self):
        self.assertEqual({'changed': False}, hfw.restore())
        (self.state / 'v.0000000000000001').mkdir()
        (self.state / 'v.0000000000000001' / 'committed.json').write_text(
            json.dumps({'ruleset': None, 'live': {}, 'server': '192.0.2.5'}))
        os.symlink('v.0000000000000001', self.state / 'current')
        self.assertEqual({'changed': False}, hfw.restore())
        hfw.run.assert_not_called()


# ---- what writes: only the primitives, and the shell they generate -----------

STATE_WRITERS = {'put', 'point', 'unpoint', 'make_version', 'ensure_state_dir', 'gc', 'locked'}
WRITE_OS = {'replace', 'rename', 'renames', 'unlink', 'remove', 'removedirs', 'symlink', 'link', 'mkdir',
            'makedirs', 'rmdir', 'truncate', 'ftruncate', 'chmod', 'chown', 'lchown', 'fchmod', 'fchown',
            'utime', 'write', 'pwrite', 'mkfifo', 'mknod', 'setxattr', 'removexattr'}
READ_FLAGS = {'O_RDONLY', 'O_DIRECTORY', 'O_CLOEXEC', 'O_NOFOLLOW'}


def writes_outside_the_primitives(source):
    """File-system writes in the helper's Python that are not in one of STATE_WRITERS."""
    tree, problems = ast.parse(source), []

    def visit(node, function):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] + [getattr(node, 'module', None) or '']
            for name in names:
                if name.split('.')[0] in ('pathlib', 'tempfile', 'distutils', 'glob'):
                    problems.append('%s: imports %s' % (function, name))
        if isinstance(node, ast.Call):
            func = node.func
            where = None
            if isinstance(func, ast.Name) and func.id == 'open':
                mode = node.args[1] if len(node.args) > 1 else next(
                    (k.value for k in node.keywords if k.arg == 'mode'), None)
                if mode is None:
                    pass  # read
                elif not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)):
                    where = 'open with a mode that is not a literal'
                elif set(mode.value) & set('wax+'):
                    where = 'open(..., %r)' % mode.value
            elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                owner, name = func.value.id, func.attr
                if owner == 'os' and name in WRITE_OS:
                    where = 'os.' + name
                elif owner == 'os' and name == 'open':
                    flags = {n.attr for a in node.args[1:2] for n in ast.walk(a) if isinstance(n, ast.Attribute)}
                    if not flags or flags - READ_FLAGS:
                        where = 'os.open with %s' % sorted(flags or {'no flags'})
                elif owner == 'shutil' and name != 'which':
                    where = 'shutil.' + name
            if isinstance(func, ast.Attribute) and func.attr in (
                    'write_text', 'write_bytes', 'touch', 'symlink_to', 'hardlink_to', 'write', 'writelines'):
                where = '.' + func.attr
            if where and function not in STATE_WRITERS:
                problems.append('%s: %s' % (function, where))
        for child in ast.iter_child_nodes(node):
            visit(child, function)

    visit(tree, '<module>')
    return problems


def shell_writes(script, state):
    """What a generated script does to the file system: only `rm -f STATE/pending` in a rollback."""
    # the rule text of a replay is data, not commands
    script = re.sub(r"<<'PILOT_RULES'\n.*?\nPILOT_RULES\n", '<<heredoc\n', script, flags=re.S)
    found = []
    for line in script.splitlines():
        for segment in re.split(r'[;&|(){}]|\bthen\b|\bdo\b|\belse\b', line):
            words = [w for w in segment.split() if w not in ('if', 'while', 'until', '!', 'elif')]
            if words and words[0] in ('rm', 'mv', 'cp', 'ln', 'tee', 'mkdir', 'rmdir', 'touch', 'truncate', 'dd',
                                      'sed', 'install', 'chmod', 'chown', 'cat'):
                found.append(line.strip())
        for target in re.findall(r'(?<![<$-])\d*>>?\s*([^\s;)"|&]*)', line):
            if target not in ('', '/dev/null', '%s/lock' % state):
                found.append(line.strip())
    allowed = ['rm -f %s/pending' % state]
    return [f for f in found if not any(a in f for a in allowed)] + \
        ['more than one pending removal'] * max(0, script.count('rm -f') - 1)


class WritesAreDeclared(Explorer):
    def test_the_helper_writes_the_state_directory_only_in_the_primitives(self):
        self.assertEqual([], writes_outside_the_primitives(HELPER.read_text()))

    def test_the_guard_fires_on_what_it_must_catch(self):
        bad = {
            'open for writing': "def apply():\n    open('x', 'w').write('1')\n",
            'open for appending': "def f():\n    open('x', mode='a')\n",
            'a mode nobody can read': "def f(m):\n    open('x', m)\n",
            'os.replace': "def confirm():\n    os.replace('a', 'b')\n",
            'os.unlink': "def restore():\n    os.unlink('a')\n",
            'os.symlink': "def f():\n    os.symlink('a', 'b')\n",
            'os.makedirs': "def f():\n    os.makedirs('a')\n",
            'os.open to write': "def f():\n    os.open('a', os.O_WRONLY | os.O_CREAT)\n",
            'os.open without flags': "def f():\n    os.open('a')\n",
            'rmtree': "def f():\n    shutil.rmtree('a')\n",
            'shutil.copy': "def f():\n    shutil.copy('a', 'b')\n",
            'pathlib': "import pathlib\n",
            'write_text': "def f(p):\n    p.write_text('x')\n",
            'at module level': "os.mkdir('a')\n",
        }
        for name, source in bad.items():
            with self.subTest(name):
                self.assertTrue(writes_outside_the_primitives(source), name)
        good = {
            'a primitive': "def put():\n    open('x', 'w')\n    os.replace('a', 'b')\n",
            'a read': "def read():\n    return open('x').read() + open('y', 'rb').read()\n",
            'the directory fsync': "def fsync_dir(d):\n    os.open(d, os.O_RDONLY | os.O_DIRECTORY)\n",
            'which': "def f():\n    return shutil.which('ufw')\n",
            'a string method': "def f(s):\n    return s.replace('a', 'b')\n",
        }
        for name, source in good.items():
            with self.subTest(name):
                self.assertEqual([], writes_outside_the_primitives(source), name)

    def test_generated_scripts_remove_nothing_but_the_pending_link(self):
        for scenario in (SCENARIOS[0], SCENARIOS[2], SCENARIOS[3]):
            prepared, _ = self.prepare(scenario)
            self.set_kernel(prepared.pre[0])
            materialize(self.volume, prepared.pre[1])
            self.session(started=10)
            changed = self.call('apply', prepared.new_request)
            self.session(started=2000)
            self.call('confirm', changed['change_id'])
            state = str(self.state)
            scripts = {name: pathlib.Path(here, name).read_text()
                       for here, _, files in os.walk(state) for name in files if name.endswith('.sh')}
            self.assertTrue(any(n == 'rollback.sh' for n in scripts), scripts.keys())
            for here, _, files in os.walk(state):
                for name in files:
                    if name.endswith('.sh'):
                        text = pathlib.Path(here, name).read_text()
                        with self.subTest(scenario=scenario.name, script=name):
                            found = shell_writes(text, state)
                            self.assertEqual([], found)
                            self.assertEqual(name == 'rollback.sh', 'rm -f %s/pending' % state in text)
        replay = hfw.as_script(hfw.replay_script(
            {'PILOT-FW-IN': {'rules': ['-N PILOT-FW-IN', '-A PILOT-FW-IN -j DROP'], 'positions': [1]}}))
        self.assertEqual([], shell_writes(replay, '/state'))

    def test_the_shell_guard_fires_on_what_it_must_catch(self):
        state = '/state'
        bad = {
            'another rm': 'rm -f /state/pending\nrm -f /state/current\n',
            'rm of something else': 'rm -rf /state/v.1\n',
            'mv': 'mv /state/a /state/b\n',
            'redirect': 'echo x > /state/pending\n',
            'append': 'echo x >> /state/boot.sh\n',
            'tee': 'echo x | tee /state/x\n',
            'in a branch': 'if true; then rm /state/current; fi\n',
            'ln': 'ln -s a /state/current\n',
            'dd': 'dd if=/dev/zero of=/state/x\n',
        }
        for name, script in bad.items():
            with self.subTest(name):
                self.assertTrue(shell_writes(script, state), name)
        good = {
            'the pending removal': 'rm -f /state/pending\n',
            'the lock': 'exec 9>/state/lock\nflock 9\n',
            'quiet failures': 'iptables -w -D INPUT -j X 2>/dev/null\n',
            'a heredoc of rules': "if iptables-restore -w --noflush <<'PILOT_RULES'\n*filter\n"
                                  "-A X -m comment --comment 'rm -f x > y'\nCOMMIT\nPILOT_RULES\nthen\n:\nfi\n",
        }
        for name, script in good.items():
            with self.subTest(name):
                self.assertEqual([], shell_writes(script, state), name)

# The inventory-derived allows (docs/verification/host-firewall.md section 1.8).

def consumer(roles=('fleet',), scope='role', component='audit-log-forwarding', **more):
    body = {'component': component, 'roles': list(roles), 'scope': scope}
    body.update(more)
    return body


def flow(ident='auto-log-server.syslog', proto='tcp', port=514, audience='peers', port_var='', roles=('fleet',),
         provider=True, when=None, scope='role', consumers=None, **more):
    body = {'id': ident, 'proto': proto, 'port': port, 'audience': audience, 'provider': provider,
            'consumers': [consumer(roles, scope)] if consumers is None else consumers}
    if port_var:
        body['port_var'] = port_var
    if when:
        body['when'] = when
    body.update(more)
    return body


def condition(input_, op='equals', type_='boolean', value=None, unset=None, unset_when='undefined', **more):
    body = {'input': input_, 'op': op, 'type': type_, 'unset_when': unset_when, 'unset': unset}
    if value is not None:
        body['value'] = value
    body.update(more)
    return body


def auto_input(flows=None, members=None, addresses=None, ports=None, me='hub', given=None, groups=None,
               probes=None, names=None, probe_hosts=None):
    """Inventory data in the shape the playbook sends: a host table and role -> indexes into it.

    addresses maps a host to its ansible_host (None: the key is absent); given maps a host to more
    inventory keys (host_firewall_source_address, condition inputs ...); ports is this host's vars.
    """
    members = {'fleet': ['hub', 'a', 'b']} if members is None else members
    names_ = sorted({h for hosts_ in members.values() for h in hosts_})
    default = {'hub': '192.0.2.5', 'a': '10.0.1.10', 'b': '10.0.1.11'}
    addresses = {h: default.get(h, '10.9.9.9') for h in names_} if addresses is None else addresses
    table = sorted(set(names_) | set(addresses))
    given = given or {}

    def keys(host):
        body = {} if addresses.get(host) is None else {'ansible_host': addresses[host]}
        body.update(given.get(host, {}))
        return body
    return {'self': me, 'flows': [flow()] if flows is None else flows,
            'hosts': [[h, keys(h)] for h in table],
            'members': {role: [table.index(h) for h in hosts_] for role, hosts_ in members.items()},
            'vars': {} if ports is None else ports,
            'groups': groups or {}, 'probes': probes or [], 'names': names or [],
            'login_probe_hosts': probe_hosts or {}}


def derived(auto, local=LOCAL):
    rules, ports = hfw.auto_rules(auto, local)
    return sorted(rules), ports


def own_refusals(source, function):
    """Every `require(...)` call and every `raise Refused(...)` that the function itself makes.

    A bare `raise` that re-raises is not one: apply undoes its half-made change and re-raises.
    """
    tree = ast.parse(source)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == function:
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call) and getattr(inner.func, 'id', '') == 'require':
                    found.append('require() at line %d' % inner.lineno)
                if isinstance(inner, ast.Raise) and isinstance(inner.exc, ast.Call) \
                        and getattr(inner.exc.func, 'id', '') == 'Refused':
                    found.append('raise Refused() at line %d' % inner.lineno)
    return found


class ApplyRefusesNothingOfItsOwn(unittest.TestCase):
    """A refusal that only `apply` makes is found when the host's turn comes, after the earlier
    hosts were changed. Every read-only refusal belongs to plan (check_change_allowed and the
    rest); what apply does after the first change is not a refusal but an undo."""

    def test_apply_has_no_refusal_of_its_own_and_plan_makes_the_shared_ones(self):
        source = HELPER.read_text()
        self.assertEqual([], own_refusals(source, 'apply'))
        plan_calls = {getattr(n.func, 'id', '') for f in ast.walk(ast.parse(source))
                      if isinstance(f, ast.FunctionDef) and f.name == 'plan'
                      for n in ast.walk(f) if isinstance(n, ast.Call)}
        self.assertIn('check_change_allowed', plan_calls)
        self.assertIn('check_management_path', plan_calls)
        self.assertIn('check_ufw', plan_calls)

    def test_the_guard_sees_a_refusal_in_apply(self):
        self.assertEqual(['require() at line 3'], own_refusals(
            'def apply(request):\n    result = plan(request)\n    require(pending() is None, "x")\n', 'apply'))
        self.assertEqual(['raise Refused() at line 3'], own_refusals(
            'def apply(request):\n    if request:\n        raise Refused("x")\n', 'apply'))
        # the undo-and-re-raise shape is allowed; so is a refusal in another function
        self.assertEqual([], own_refusals(
            'def apply(r):\n    try:\n        install(r)\n    except Refused:\n        undo()\n        raise\n'
            'def plan(r):\n    require(r, "x")\n', 'apply'))


class DerivedAllows(unittest.TestCase):
    def test_sources_are_the_other_hosts_of_the_consumer_roles(self):
        rules, ports = derived(auto_input())
        # a and b are adjacent addresses: one collapsed network, destination any local address
        self.assertEqual([('auto-log-server.syslog', '10.0.1.10/31', '0.0.0.0/0', 'tcp', 514)], rules)
        self.assertEqual({'auto-log-server.syslog': [514]}, ports)

    def test_the_host_never_allows_itself_and_a_shared_address_is_one_source(self):
        auto = auto_input(addresses={'hub': '192.0.2.5', 'a': '10.0.1.10', 'b': '10.0.1.10'})
        self.assertEqual([('auto-log-server.syslog', '10.0.1.10/32', '0.0.0.0/0', 'tcp', 514)], derived(auto)[0])
        # a host at one of this host's own addresses is not a source either
        auto = auto_input(addresses={'hub': '192.0.2.5', 'a': '192.0.2.5', 'b': '10.0.1.11'})
        self.assertEqual(['10.0.1.11/32'], [r[1] for r in derived(auto)[0]])

    def test_the_host_is_not_a_source_for_itself_whatever_address_it_is_known_by(self):
        # hub is known by an address that is not one of its own (a NAT'd or bastion address): it still
        # never becomes a source for its own flows, and its address is never even looked at.
        for known_as in ('203.0.113.9', 'hub.example.net', None):
            with self.subTest(known_as=known_as):
                auto = auto_input(addresses={'hub': known_as, 'a': '10.0.1.10', 'b': '10.0.1.11'})
                self.assertEqual(['10.0.1.10/31'], [r[1] for r in derived(auto)[0]])

    def test_no_consumer_host_means_no_allow(self):
        self.assertEqual([], derived(auto_input(members={'fleet': ['hub']}))[0])
        self.assertEqual([], derived(auto_input(members={}))[0])

    def test_udp_and_a_union_of_roles(self):
        auto = auto_input(flows=[flow('auto-dns.dnsUdp', 'udp', 53, roles=('r1', 'r2'))],
                          members={'r1': ['a'], 'r2': ['b', 'hub']})
        self.assertEqual([('auto-dns.dnsUdp', '10.0.1.10/31', '0.0.0.0/0', 'udp', 53)], derived(auto)[0])

    def test_first_non_empty_takes_the_first_role_that_has_hosts(self):
        consumer = {'component': 'log-shipping', 'scope': 'role', 'roles': ['log-server', 'wazuh-manager'],
                    'first_non_empty': True}
        for name, members, want in (
                ('both', {'log-server': ['a'], 'wazuh-manager': ['b']}, ['10.0.1.10/32']),
                ('only the fallback', {'log-server': [], 'wazuh-manager': ['b']}, ['10.0.1.11/32']),
                ('neither', {'log-server': [], 'wazuh-manager': []}, [])):
            with self.subTest(name):
                auto = auto_input(flows=[dict(flow(), consumers=[consumer])], members=members)
                self.assertEqual(want, [r[1] for r in derived(auto)[0]])
        # without the flag the roles are a union
        auto = auto_input(flows=[dict(flow(), consumers=[dict(consumer, first_non_empty=False)])],
                          members={'log-server': ['a'], 'wazuh-manager': ['b']})
        self.assertEqual(['10.0.1.10/31'], [r[1] for r in derived(auto)[0]])

    def test_the_port_comes_from_the_variable_when_this_host_sets_one(self):
        cases = (('unset', None, 514), ('empty', '', 514), ('integer', 2514, 2514), ('decimal string', '2514', 2514),
                 ('integer valued float (ansible-inventory --list)', 2514.0, 2514))
        for name, value, want in cases:
            with self.subTest(name):
                ports = {} if value is None else {'siem_receiver_tcp_port': value}
                auto = auto_input(flows=[flow(port_var='siem_receiver_tcp_port')], ports=ports)
                self.assertEqual(want, derived(auto)[0][0][4])
        # null is unset too, like a missing key
        auto = auto_input(flows=[flow(port_var='siem_receiver_tcp_port')], ports={'siem_receiver_tcp_port': None})
        self.assertEqual(514, derived(auto)[0][0][4])
        # a flow without a port variable ignores the variables
        auto = auto_input(ports={'siem_receiver_tcp_port': 2514})
        self.assertEqual(514, derived(auto)[0][0][4])

    def test_every_bad_port_is_refused_naming_the_flow_and_the_variable(self):
        # an explicit value that is not a port is refused; false, 0 and [] are values, not "unset"
        for name, value in (('zero', 0), ('too big', 65536), ('negative', -1), ('boolean', True), ('false', False),
                            ('word', 'abc'), ('leading zero', '0514'), ('float', 514.5), ('list', [514]),
                            ('empty list', []), ('range', '1-5'), ('blank', ' '), ('padded', ' 514 '),
                            ('too big text', '70000'), ('mapping', {})):
            with self.subTest(name):
                auto = auto_input(flows=[flow(port_var='siem_receiver_tcp_port')], ports={'siem_receiver_tcp_port': value})
                with self.assertRaisesRegex(hfw.Refused, 'auto-log-server.syslog: siem_receiver_tcp_port is .*not an integer from 1 to 65535'):
                    derived(auto)

    def test_every_unusable_source_address_is_refused_naming_the_host(self):
        for name, value in (('name', 'web1.example.com'), ('ipv6', '2001:db8::1'), ('network', '10.0.1.0/24'),
                            ('loopback', '127.0.0.1'), ('unspecified', '0.0.0.0'), ('multicast', '224.0.0.1'),
                            ('broadcast', '255.255.255.255'), ('empty', ''), ('blank', '  '), ('none', None),
                            ('number', 167838986), ('leading zero', '10.0.01.5'), ('port', '10.0.1.10:22'),
                            ('padded', ' 10.0.1.10 ')):
            with self.subTest(name):
                auto = auto_input(addresses={'hub': '192.0.2.5', 'a': value, 'b': '10.0.1.11'})
                with self.assertRaisesRegex(hfw.Refused, 'host a has no usable source address.*host_firewall_source_address'):
                    derived(auto)
        # a host nothing derives a rule from may have no address at all
        auto = auto_input(members={'fleet': ['hub', 'a'], 'other': ['z']}, addresses={'hub': '192.0.2.5', 'a': '10.0.1.10'})
        self.assertEqual(1, len(derived(auto)[0]))

    def test_an_explicit_but_invalid_source_override_is_refused_and_never_replaced_by_ansible_host(self):
        # merge gate round 3, P2-B: false and 0 used to fall back to ansible_host silently
        for name, value in (('false', False), ('zero', 0), ('empty list', []), ('empty mapping', {}), ('true', True),
                            ('blank', '  '), ('number', 123), ('list', ['10.0.1.77']), ('padded', ' 10.0.1.77 '),
                            ('name', 'a.example.net'), ('ipv6', '::1'), ('network', '10.0.1.0/24')):
            with self.subTest(name):
                auto = auto_input(given={'a': {'host_firewall_source_address': value}})
                with self.assertRaisesRegex(hfw.Refused, 'host a has no usable source address: '
                                                         'host_firewall_source_address'):
                    derived(auto)
        # unset means unset: absent, null and "" use ansible_host; a set override wins over it
        for name, given in (('absent', {}), ('null', {'host_firewall_source_address': None}),
                            ('empty string', {'host_firewall_source_address': ''})):
            with self.subTest(name):
                self.assertEqual(['10.0.1.10/31'], [r[1] for r in derived(auto_input(given={'a': given}))[0]])
        auto = auto_input(given={'a': {'host_firewall_source_address': '10.0.1.99'}})
        self.assertEqual(['10.0.1.11/32', '10.0.1.99/32'], [r[1] for r in derived(auto)[0]])

    def test_an_invalid_ansible_host_is_refused_naming_ansible_host(self):
        for value in (False, 0, [], 12):
            with self.subTest(value=value):
                auto = auto_input(addresses={'hub': '192.0.2.5', 'a': value, 'b': '10.0.1.11'})
                with self.assertRaisesRegex(hfw.Refused, 'host a has no usable source address: ansible_host is '):
                    derived(auto)
        # neither key set
        auto = auto_input(addresses={'hub': '192.0.2.5', 'a': None, 'b': '10.0.1.11'})
        with self.assertRaisesRegex(hfw.Refused, 'neither host_firewall_source_address nor ansible_host is set'):
            derived(auto)

    def test_the_inventory_data_is_validated(self):
        bad = {
            'no flows': lambda a: a.pop('flows'),
            'unknown key': lambda a: a.update(extra=1),
            'flow id': lambda a: a['flows'][0].update(id='syslog'),
            'flow id spaces': lambda a: a['flows'][0].update(id='auto-a b'),
            'duplicate flow': lambda a: a['flows'].append(dict(a['flows'][0])),
            'proto': lambda a: a['flows'][0].update(proto='icmp'),
            'port': lambda a: a['flows'][0].update(port=0),
            'port type': lambda a: a['flows'][0].update(port='514'),
            'audience': lambda a: a['flows'][0].update(audience='local'),
            'consumers': lambda a: a['flows'][0].update(consumers=None),
            'empty roles': lambda a: a['flows'][0]['consumers'][0].update(roles=[]),
            'consumer key': lambda a: a['flows'][0]['consumers'][0].update(host='a'),
            'consumer scope': lambda a: a['flows'][0]['consumers'][0].update(scope='everyone'),
            'consumer component': lambda a: a['flows'][0]['consumers'][0].pop('component'),
            'provider flag': lambda a: a['flows'][0].update(provider='yes'),
            'operator without why': lambda a: a['flows'][0]['consumers'][0].update(scope='operator'),
            'group-input without its input': lambda a: a['flows'][0]['consumers'][0].update(scope='group-input'),
            'probe without a selector': lambda a: a['flows'][0]['consumers'][0].update(scope='login-probe-targets'),
            'condition op': lambda a: a['flows'][0].update(when=[condition('x', op='contains')]),
            'condition type': lambda a: a['flows'][0].update(when=[condition('x', type_='objectList')]),
            'condition unset mode': lambda a: a['flows'][0].update(when=[condition('x', unset_when='never')]),
            'condition key': lambda a: a['flows'][0].update(when=[dict(condition('x'), extra=1)]),
            'vars': lambda a: a.update(vars=[]),
            'groups': lambda a: a.update(groups={'g': 'not-a-list'}),
            'names': lambda a: a.update(names=[1]),
            'probes': lambda a: a.update(probes=[{'no': 'name'}]),
            'host keys': lambda a: a['hosts'][0].__setitem__(1, ['not', 'a', 'dict']),
            'old shape': lambda a: a.update(ports={}),
            'members': lambda a: a.update(members=[]),
            'member index': lambda a: a['members'].update(fleet=[99]),
            'member index type': lambda a: a['members'].update(fleet=['a']),
            'member bool': lambda a: a['members'].update(fleet=[True]),
            'host entry': lambda a: a['hosts'].append(['only-a-name']),
            'host without inputs': lambda a: a['hosts'].append(['only-a-name', 'address']),
            'self': lambda a: a.update({'self': ''}),
        }
        for name, break_it in bad.items():
            with self.subTest(name):
                auto = auto_input()
                break_it(auto)
                with self.assertRaises(hfw.Refused):
                    derived(auto)
        derived(auto_input())

    def ruleset_for(self, auto, *operator):
        """The host's ruleset as desired() builds it: the derived allows plus the operator's rules."""
        derived_rules, _ = hfw.auto_rules(auto, LOCAL)
        keys = ('id', 'source', 'dest', 'proto', 'port')
        return {'rules': [dict(zip(keys, r)) for r in sorted(derived_rules)] + list(operator), 'bridges': []}

    def test_users_endpoints_without_an_operator_rule_are_warned_about(self):
        auto = auto_input(flows=[flow('auto-dashboard.grafana', 'tcp', 3000, 'users', roles=('fleet',)),
                                 flow('auto-log-server.syslog', 'tcp', 514, 'peers')])
        ssh = {'id': 'ssh', 'source': '10.0.0.0/24', 'dest': '192.0.2.5/32', 'proto': 'tcp', 'port': 22}
        warnings, notes = hfw.auto_report(auto, self.ruleset_for(auto, ssh), LOCAL)
        self.assertEqual(1, len(warnings), warnings)
        self.assertIn('auto-dashboard.grafana (tcp/3000) is for users, but no rule in the policy allows it', warnings[0])
        self.assertEqual([], notes)
        # an operator rule for the proto and port, from any source, closes the warning
        grafana = {'id': 'grafana', 'source': '10.7.0.0/16', 'dest': '192.0.2.5/32', 'proto': 'tcp', 'port': 3000}
        self.assertEqual(([], []), hfw.auto_report(auto, self.ruleset_for(auto, ssh, grafana), LOCAL))
        # a derived allow with the same id never counts as the operator's rule
        derived_only = {'rules': [{'id': 'auto-dashboard.grafana', 'source': '10.0.1.0/24', 'dest': '0.0.0.0/0',
                                   'proto': 'tcp', 'port': 3000}]}
        self.assertEqual(['auto-dashboard.grafana'], [w.split(' ')[1] for w in hfw.auto_report(auto, derived_only, LOCAL)[0]])

    def test_a_peers_and_users_endpoint_only_components_reach_is_a_note_not_a_warning(self):
        auto = auto_input(flows=[flow('auto-keycloak.oidc', 'tcp', 8080, 'peers-and-users')])
        ssh = {'id': 'ssh', 'source': '10.0.0.0/24', 'dest': '192.0.2.5/32', 'proto': 'tcp', 'port': 22}
        warnings, notes = hfw.auto_report(auto, self.ruleset_for(auto, ssh), LOCAL)
        self.assertEqual([], warnings)
        self.assertEqual(1, len(notes), notes)
        # worded so that it cannot be read as "nobody can reach it"
        self.assertIn('auto-keycloak.oidc (tcp/8080): only components can reach it', notes[0])
        self.assertIn('no operator rule allows users', notes[0])
        self.assertNotIn('nobody', notes[0])
        # an operator rule for the proto and port closes the note
        users = {'id': 'oidc', 'source': '10.7.0.0/16', 'dest': '192.0.2.5/32', 'proto': 'tcp', 'port': 8080}
        self.assertEqual(([], []), hfw.auto_report(auto, self.ruleset_for(auto, ssh, users), LOCAL))

    def test_a_peers_and_users_endpoint_nothing_opens_is_the_warning(self):
        # no host holds a consuming role: no derived allow exists, so nobody can reach it
        auto = auto_input(flows=[flow('auto-keycloak.oidc', 'tcp', 8080, 'peers-and-users', roles=('nobody',))],
                          members={'fleet': ['hub', 'a', 'b'], 'nobody': []})
        warnings, notes = hfw.auto_report(auto, self.ruleset_for(auto), LOCAL)
        self.assertEqual([], notes)
        self.assertEqual(1, len(warnings), warnings)
        self.assertIn('nobody can reach it', warnings[0])

    def test_a_port_variable_moves_the_users_report_with_the_port(self):
        auto = auto_input(flows=[flow('auto-dashboard.grafana', 'tcp', 3000, 'users', port_var='grafana_port')],
                          ports={'grafana_port': 3001})
        operator = {'id': 'g', 'source': '0.0.0.0/0', 'dest': '0.0.0.0/0', 'proto': 'tcp', 'port': 3000}
        self.assertEqual(1, len(hfw.auto_report(auto, self.ruleset_for(auto, operator), LOCAL)[0]))
        operator['port'] = 3001
        self.assertEqual(([], []), hfw.auto_report(auto, self.ruleset_for(auto, operator), LOCAL))

    def test_auto_diff_counts_exactly_and_lists_a_bounded_sample(self):
        def rules(*sources, ident='auto-x.y'):
            return {'rules': [{'id': ident, 'source': s, 'dest': '0.0.0.0/0', 'proto': 'tcp', 'port': 1} for s in sources]
                    + [{'id': 'ssh', 'source': '10.0.0.0/24', 'dest': '0.0.0.0/0', 'proto': 'tcp', 'port': 22}]}
        self.assertEqual({'count': 1, 'added_count': 1, 'removed_count': 0, 'added': ['auto-x.y 10.0.0.1/32 tcp/1'], 'removed': []},
                         hfw.auto_diff(None, rules('10.0.0.1/32')))
        diff = hfw.auto_diff(rules('10.0.0.1/32', '10.0.0.2/32'), rules('10.0.0.2/32', '10.0.0.3/32'))
        self.assertEqual((2, 1, 1), (diff['count'], diff['added_count'], diff['removed_count']))
        self.assertEqual(['auto-x.y 10.0.0.3/32 tcp/1'], diff['added'])
        self.assertEqual(['auto-x.y 10.0.0.1/32 tcp/1'], diff['removed'])
        # the operator's own rules are never part of the report
        self.assertEqual(0, hfw.auto_diff(None, {'rules': rules()['rules']})['count'])
        many = ['10.1.%d.%d/32' % (i // 200, i % 200) for i in range(1000)]
        diff = hfw.auto_diff(None, rules(*many))
        self.assertEqual((1000, 1000), (diff['count'], diff['added_count']))
        self.assertEqual(hfw.MAX_AUTO_LISTED, len(diff['added']))

    def test_operator_ids_that_start_with_auto_are_refused_any_case(self):
        for rule_id in ('auto-ssh', 'AUTO-ssh', 'Auto-x.y', 'auto-'):
            with self.subTest(rule_id):
                text = POLICY.replace('id: web,', 'id: %s,' % rule_id)
                with self.assertRaisesRegex(hfw.Refused, 'reserved'):
                    compiled(text)
        for rule_id in ('automatic', 'auto', 'my-auto-ssh', 'auto_ssh'):
            with self.subTest(rule_id):
                compiled(POLICY.replace('id: web,', 'id: %s,' % rule_id))

    def test_the_management_path_is_only_ever_proven_by_the_operators_rules(self):
        auto = auto_input(flows=[flow('auto-pilot-access-gateway.ssh', 'tcp', 22, 'peers')],
                          members={'fleet': ['hub', 'a']}, addresses={'hub': '192.0.2.5', 'a': '10.0.0.7'})
        rules, _ = hfw.auto_rules(auto, LOCAL)
        ssh_less = POLICY_SSH_ONLY.replace('services: [ssh]', 'services: [web]').replace('id: ssh', 'id: web-only')
        policy = hfw.compile_policy(hfw.load_policy(ssh_less), LOCAL, (), rules)
        # the derived rule allows exactly this session (10.0.0.7 -> tcp/22) and still does not count
        self.assertTrue(any(r[0].startswith('auto-') and r[1] == '10.0.0.7/32' for r in rules))
        with self.assertRaisesRegex(hfw.Refused, 'no rule explicitly allows the management SSH session'):
            hfw.check_management_path(policy, '10.0.0.7', '192.0.2.5', 22)
        # the operator's own rule passes, with or without the derived one beside it
        own = hfw.compile_policy(hfw.load_policy(POLICY), LOCAL, (), rules)
        self.assertEqual('ssh', hfw.check_management_path(own, '10.0.0.7', '192.0.2.5', 22))

    def test_derived_rules_compile_without_a_destination_match(self):
        auto = auto_input()
        rules, _ = hfw.auto_rules(auto, LOCAL)
        ruleset = hfw.compile_policy(hfw.load_policy(POLICY), LOCAL, ['docker0'], rules)
        self.assertIn('-s 10.0.1.10/31 -p tcp -m tcp --dport 514 -j ACCEPT', hfw.chain_rules(ruleset, 'PILOT-FW-IN'))
        self.assertIn('-s 10.0.1.10/31 -p tcp -m conntrack --ctstate DNAT --ctorigdstport 514 -j RETURN',
                      hfw.chain_rules(ruleset, 'PILOT-FW-DOCKER'))
        # an operator rule that names an address keeps it
        self.assertIn('-s 10.0.0.0/24 -d 192.0.2.5/32 -p tcp -m tcp --dport 22 -j ACCEPT', hfw.chain_rules(ruleset, 'PILOT-FW-IN'))
        self.assertIn('-s 10.0.0.0/24 -p tcp -m conntrack --ctstate DNAT --ctorigdst 192.0.2.5/32 --ctorigdstport 22 -j RETURN',
                      hfw.chain_rules(ruleset, 'PILOT-FW-DOCKER'))

    def test_the_order_of_hosts_and_roles_does_not_change_the_ruleset(self):
        addresses = {'hub': '192.0.2.5', 'a': '10.0.1.10', 'b': '10.0.1.11', 'c': '10.0.4.4'}
        one = auto_input(members={'fleet': ['hub', 'a', 'b'], 'x': ['c']}, flows=[flow(roles=('fleet', 'x'))],
                         addresses=addresses)
        two = auto_input(members={'x': ['c'], 'fleet': ['b', 'a', 'hub']}, flows=[flow(roles=('x', 'fleet'))],
                         addresses=dict(reversed(list(addresses.items()))))
        two['hosts'].reverse()
        two['members'] = {role: [len(two['hosts']) - 1 - i for i in idx] for role, idx in two['members'].items()}
        self.assertNotEqual(one['hosts'], two['hosts'])
        self.assertEqual(derived(one), derived(two))


class ConditionsAndScopes(unittest.TestCase):
    """The conditions, group selectors and operator scope of docs/verification/host-firewall.md section 1.8.

    Each case has one input that fires the condition and one that does not; a value of the wrong
    type is refused by name, never read as "unset" (merge gate round 3, class B).
    """

    RELP = condition('siem_receiver_relp_enabled', value=True, unset=False)
    PLAIN = condition('siem_receiver_relp_enabled', value=False, unset=False)
    TOPOLOGY = condition('freeipa_client_topology_mode', 'notEquals', 'string', 'single', 'auto', allowed=['auto', 'single', 'ha'])
    TARGETS = condition('node_exporter_targets', 'empty', 'stringList', unset_when='empty', otherwise='warn')
    STORE_URL = condition('pilot_access_gateway_recording_session_store_url', 'nonEmpty', 'string', unset_when='empty')

    def rules(self, **kwargs):
        return [(r[0], r[1], r[4]) for r in derived(auto_input(**kwargs))[0]]

    def test_a_provider_side_condition_gates_the_endpoint_silently(self):
        relp = flow('auto-log-server.relp', port=20514, when=[self.RELP])
        plain = flow('auto-log-server.syslog', when=[self.PLAIN])
        for name, hub_vars, want_relp, want_plain in (
                ('unset is the contract default (RELP off)', None, False, True),
                ('RELP on', True, True, False),
                ('RELP explicitly off', False, False, True),
                ('yes is a boolean', 'yes', True, False),
                ('text false', 'false', False, True)):
            with self.subTest(name):
                ports = {} if hub_vars is None else {'siem_receiver_relp_enabled': hub_vars}
                got = {r[0] for r in derived(auto_input(flows=[relp, plain], ports=ports))[0]}
                self.assertEqual(want_relp, 'auto-log-server.relp' in got, got)
                self.assertEqual(want_plain, 'auto-log-server.syslog' in got, got)

    def test_a_provider_side_condition_refuses_what_is_not_the_inputs_type(self):
        relp = flow('auto-log-server.relp', port=20514, when=[self.RELP])
        for value in ('garbage', '', None, 2, [], {}, 1.5):
            with self.subTest(value=value):
                with self.assertRaisesRegex(hfw.Refused, 'this host \\(hub\\): siem_receiver_relp_enabled is .*not a boolean'):
                    derived(auto_input(flows=[relp], ports={'siem_receiver_relp_enabled': value}))

    def test_a_consumer_side_condition_selects_which_consumer_hosts_are_sources(self):
        topology = flow('auto-freeipa-server-replica.ldap', 'tcp', 389,
                        consumers=[consumer(('fleet',), when=[self.TOPOLOGY])])
        for name, mode, want in (('unset is auto', None, ['10.0.1.10/31']),
                                 ('auto', 'auto', ['10.0.1.10/31']),
                                 ('ha', 'ha', ['10.0.1.10/31']),
                                 ('single: the primary only, no replica is contacted', 'single', [])):
            with self.subTest(name):
                given = {} if mode is None else {'a': {'freeipa_client_topology_mode': mode},
                                                 'b': {'freeipa_client_topology_mode': mode}}
                self.assertEqual(want, [r[1] for r in derived(auto_input(flows=[topology], given=given))[0]])
        # host b says single, host a says nothing: only a is a source
        given = {'b': {'freeipa_client_topology_mode': 'single'}}
        self.assertEqual(['10.0.1.10/32'], [r[1] for r in derived(auto_input(flows=[topology], given=given))[0]])

    def test_a_closed_set_input_refuses_every_other_value(self):
        topology = flow('auto-freeipa-server-replica.ldap', 'tcp', 389,
                        consumers=[consumer(('fleet',), when=[self.TOPOLOGY])])
        for value in ('SINGLE', '', 'other', False, 0, [], None, 1):
            with self.subTest(value=value):
                given = {'a': {'freeipa_client_topology_mode': value}}
                with self.assertRaisesRegex(hfw.Refused, 'host a: freeipa_client_topology_mode is '):
                    derived(auto_input(flows=[topology], given=given))

    def test_an_explicit_target_list_derives_nothing_and_warns_on_the_provider(self):
        metrics = flow('auto-host-monitoring.metrics', 'tcp', 9100, consumers=[consumer(('fleet',), component='prometheus', when=[self.TARGETS])])
        for name, value in (('unset', None), ('empty list', []), ('null', 'null'), ('empty string', '')):
            with self.subTest(name):
                given = {} if value is None else {'a': {'node_exporter_targets': None if value == 'null' else value},
                                                  'b': {'node_exporter_targets': None if value == 'null' else value}}
                auto = auto_input(flows=[metrics], given=given)
                rules, _, warnings, _ = hfw.auto_derive(auto, LOCAL)
                self.assertEqual(['10.0.1.10/31'], [r[1] for r in rules])
                self.assertEqual([], warnings)
        given = {'a': {'node_exporter_targets': ['10.0.1.77:9100']}}
        rules, _, warnings, _ = hfw.auto_derive(auto_input(flows=[metrics], given=given), LOCAL)
        self.assertEqual(['10.0.1.11/32'], [r[1] for r in rules])
        self.assertEqual([hfw.T_EXPLICIT.format(
            flow='auto-host-monitoring.metrics', proto='tcp', port=9100, component='prometheus', host='a',
            addr='10.0.1.10', input='node_exporter_targets')], warnings)
        # the explicit list wins on a host that is not the provider too, silently
        rules, _, warnings, _ = hfw.auto_derive(auto_input(flows=[dict(metrics, provider=False)], given=given), LOCAL)
        self.assertEqual(([], []), (list(rules), warnings))

    def test_a_list_input_that_is_not_a_list_of_strings_is_refused(self):
        metrics = flow('auto-host-monitoring.metrics', 'tcp', 9100, consumers=[consumer(('fleet',), when=[self.TARGETS])])
        for value in ('a:9100', False, 0, {'a': 1}, [1], 7):
            with self.subTest(value=value):
                with self.assertRaisesRegex(hfw.Refused, 'host a: node_exporter_targets is .*not a list of strings'):
                    derived(auto_input(flows=[metrics], given={'a': {'node_exporter_targets': value}}))

    def test_a_non_empty_url_input_is_the_condition_and_empty_means_unset(self):
        ingest = flow('auto-pilot-session-store.session-store-ingest', 'tcp', 18443,
                      consumers=[consumer(('fleet',), component='pilot-access-gateway', when=[self.STORE_URL])])
        for name, given, want in (('unset', {}, 0), ('empty', {'a': {'pilot_access_gateway_recording_session_store_url': ''},
                                                              'b': {'pilot_access_gateway_recording_session_store_url': None}}, 0),
                                  ('a url on a', {'a': {'pilot_access_gateway_recording_session_store_url': 'https://s:18443'}}, 1)):
            with self.subTest(name):
                self.assertEqual(want, len(derived(auto_input(flows=[ingest], given=given))[0]))
        with self.assertRaisesRegex(hfw.Refused, 'pilot_access_gateway_recording_session_store_url is bool False, not a string'):
            derived(auto_input(flows=[ingest], given={'a': {'pilot_access_gateway_recording_session_store_url': False}}))

    def test_a_group_input_selects_the_provider_hosts_the_consumer_connects_to(self):
        store = consumer(('fleet',), 'group-input', 'thanos-query', input='thanos_query_store_group',
                         unset_when='undefined', unset_value='prometheus')
        sidecar = flow('auto-prometheus.sidecar', 'tcp', 10901, provider=False, consumers=[store])
        groups = {'prometheus': ['hub'], 'edge': ['other']}
        # the default group is prometheus: the hub is in it, so every consumer host is a source
        self.assertEqual(['10.0.1.10/31'], [r[1] for r in derived(auto_input(flows=[sidecar], groups=groups))[0]])
        # a consumer that names another group connects to that group's hosts only
        named = {'a': {'thanos_query_store_group': 'edge'}, 'b': {'thanos_query_store_group': 'edge'}}
        self.assertEqual([], list(derived(auto_input(flows=[sidecar], groups=groups, given=named))[0]))
        mixed = {'a': {'thanos_query_store_group': 'edge'}}
        self.assertEqual(['10.0.1.11/32'], [r[1] for r in derived(auto_input(flows=[sidecar], groups=groups, given=mixed))[0]])
        # a group nobody is in derives nothing, silently
        gone = {'a': {'thanos_query_store_group': 'no-such-group'}, 'b': {'thanos_query_store_group': 'no-such-group'}}
        self.assertEqual([], list(derived(auto_input(flows=[sidecar], groups=groups, given=gone))[0]))
        # "" is a value in undefined mode (the playbook default does not replace it): group "" has no hosts
        blank = {'a': {'thanos_query_store_group': ''}, 'b': {'thanos_query_store_group': ''}}
        self.assertEqual([], list(derived(auto_input(flows=[sidecar], groups=groups, given=blank))[0]))
        for value in (False, 0, [], ['prometheus']):
            with self.subTest(value=value):
                bad = {'a': {'thanos_query_store_group': value}}
                with self.assertRaisesRegex(hfw.Refused, 'host a: thanos_query_store_group is .*not a group name'):
                    derived(auto_input(flows=[sidecar], groups=groups, given=bad))

    def test_a_group_input_flow_is_derived_on_a_host_that_holds_no_provider_role(self):
        # the target set is whatever the consumer is configured to connect to (D1): the host is in the
        # named group but is not a prometheus host
        store = consumer(('fleet',), 'group-input', 'thanos-query', input='thanos_query_store_group',
                         unset_when='undefined', unset_value='prometheus')
        sidecar = flow('auto-prometheus.sidecar', 'tcp', 10901, provider=False, consumers=[store])
        named = {'a': {'thanos_query_store_group': 'edge'}}
        got = derived(auto_input(flows=[sidecar], groups={'prometheus': [], 'edge': ['hub']}, given=named))[0]
        self.assertEqual(['10.0.1.10/32'], [r[1] for r in got])

    def operator_fleet(self, hosts=('gw1',), addresses=None):
        why = 'when this host is a transport target in the gateway portal scope'
        policy_flow = flow('auto-pilot-access-target-policy.ssh', 'tcp', 22, 'peers-and-users', roles=(),
                           consumers=[consumer(('gw',), 'operator', 'pilot-access-gateway', why=why)])
        return auto_input(flows=[policy_flow], me='t1', members={'gw': list(hosts), 'tp': ['t1']},
                          addresses=addresses or {'gw1': '192.0.2.5', 't1': '10.5.0.9'})

    def management(self, source='10.0.0.0/24', port=22):
        return {'id': 'ssh', 'source': source, 'dest': '0.0.0.0/0', 'proto': 'tcp', 'port': port}

    def report(self, auto, *operator):
        return hfw.auto_report(auto, {'rules': list(operator), 'bridges': []}, ['10.5.0.9'])

    def test_an_operator_scope_derives_nothing_and_the_preview_names_the_missing_rule(self):
        auto = self.operator_fleet()
        self.assertEqual([], list(derived(auto, ['10.5.0.9'])[0]))
        warnings, notes = self.report(auto, self.management())
        want = hfw.T_OPERATOR.format(
            flow='auto-pilot-access-target-policy.ssh', proto='tcp', port=22, component='pilot-access-gateway', host='gw1',
            addr='192.0.2.5', why='when this host is a transport target in the gateway portal scope')
        self.assertEqual([want], warnings)
        self.assertEqual([], notes)
        self.assertIn('gw1 (192.0.2.5) connects to this host when this host is a transport target', want)
        self.assertIn('no rule in the policy allows 192.0.2.5 on tcp/22', want)

    def test_an_operator_rule_that_covers_the_gateway_closes_the_warning_and_only_that_rule_does(self):
        auto = self.operator_fleet()
        covers = {'id': 'gw', 'source': '192.0.2.5/32', 'dest': '0.0.0.0/0', 'proto': 'tcp', 'port': 22}
        self.assertEqual(([], []), self.report(auto, covers))
        # a management rule whose source network contains the gateway counts: it allows it already
        self.assertEqual(([], []), self.report(auto, self.management('192.0.2.0/24')))
        # another host, another port and another protocol do not
        for name, rule in (('another host', dict(covers, source='192.0.2.6/32')),
                           ('another port', dict(covers, port=2222)),
                           ('another protocol', dict(covers, proto='udp'))):
            with self.subTest(name):
                warnings, _ = self.report(auto, rule)
                self.assertEqual(1, len(warnings), warnings)
                self.assertIn('no rule in the policy allows 192.0.2.5 on tcp/22', warnings[0])
        # a derived allow of the same id never counts as the operator's rule
        warnings, _ = hfw.auto_report(auto, {'rules': [dict(covers, id='auto-pilot-access-target-policy.ssh')], 'bridges': []},
                                      ['10.5.0.9'])
        self.assertEqual(1, len(warnings))

    def test_every_gateway_host_is_named_once_and_no_gateway_means_no_warning(self):
        warnings, _ = self.report(self.operator_fleet(('gw1', 'gw2'), {'gw1': '192.0.2.5', 'gw2': '192.0.2.6', 't1': '10.5.0.9'}))
        self.assertEqual(2, len(warnings), warnings)
        self.assertEqual({'gw1', 'gw2'}, {'gw1' if 'gw1 (' in w else 'gw2' for w in warnings})
        # a provider host with no gateway in the inventory has nothing to warn about, only the old
        # "no host holds a consuming role" words for the endpoint people reach
        warnings, _ = self.report(self.operator_fleet(()))
        self.assertTrue(all('nobody can reach it' in w for w in warnings), warnings)

    def test_a_gateway_with_an_invalid_source_address_is_refused(self):
        auto = self.operator_fleet()
        auto['hosts'][[h[0] for h in auto['hosts']].index('gw1')][1]['host_firewall_source_address'] = False
        with self.assertRaisesRegex(hfw.Refused, 'host gw1 has no usable source address: host_firewall_source_address is bool False'):
            self.report(auto)

    def test_an_operator_scope_is_not_evaluated_on_a_host_that_provides_nothing(self):
        auto = self.operator_fleet()
        auto['flows'][0]['provider'] = False
        self.assertEqual(([], []), self.report(auto))

    def test_a_consumer_condition_gates_an_operator_scope_too(self):
        auto = self.operator_fleet()
        auto['flows'][0]['consumers'][0]['when'] = [condition('pilot_access_gateway_transport_enabled', value=True, unset=False)]
        self.assertEqual([], [w for w in self.report(auto)[0] if 'connects to this host' in w])
        gw = auto['hosts'][[h[0] for h in auto['hosts']].index('gw1')][1]
        gw['pilot_access_gateway_transport_enabled'] = True
        self.assertEqual(1, len([w for w in self.report(auto)[0] if 'connects to this host' in w]))


class LoginProbeSelection(unittest.TestCase):
    """probe_targets mirrors login-probe-apply.yml; internal/spec runs the real playbook on the same
    inventories (TestRegression_FirewallLoginProbeSelectionMatchesTheProbe)."""

    SELECTOR = {'target_group_unset': 'freeipa-client', 'ssh_port_unset': 22, 'domain_unset': 'ipa.example'}

    def targets(self, probe=None, names=('p1', 'web01', 'web02'), groups=None, probe_hosts=None):
        auto = auto_input(groups={'freeipa-client': ['web01', 'web02']} if groups is None else groups,
                          names=list(names), probe_hosts=probe_hosts or {})
        return hfw.probe_targets(dict({'name': 'p1'}, **(probe or {})), auto, self.SELECTOR)

    def test_the_default_is_every_host_of_the_default_group_on_port_22(self):
        self.assertEqual(([('web01', 22), ('web02', 22)], []), self.targets())

    def test_an_explicit_entry_selects_exactly_the_host_it_names(self):
        for entry, want in (('web01=web01.ipa.example', [('web01', 22)]),
                            ('web01=web01', [('web01', 22)]),
                            ('x=WEB01.IPA.EXAMPLE', [('web01', 22)]),
                            ('web01=web01.ipa.example:2222', [('web01', 2222)])):
            with self.subTest(entry):
                self.assertEqual((want, []), self.targets({'login_probe_targets': [entry]}))

    def test_an_entry_with_no_inventory_host_derives_nothing_and_warns_never_the_whole_group(self):
        for entry in ('ghost=ghost.ipa.example', 'x=203.0.113.9', 'web=10.0.0.5'):
            with self.subTest(entry):
                mapped, warnings = self.targets({'login_probe_targets': [entry]})
                self.assertEqual([], mapped)
                self.assertEqual([hfw.T_UNMAPPED.format(probe='p1', entry=entry, proto='tcp', port=22, domain='ipa.example')], warnings)
        # an IP literal is never matched against ansible_host (the connection address is not an identity)
        auto = auto_input(groups={'freeipa-client': ['web01']}, names=['p1', 'web01'], given={'web01': {'ansible_host': '10.0.1.10'}})
        mapped, warnings = hfw.probe_targets({'name': 'p1', 'login_probe_targets': ['w=10.0.1.10']}, auto, self.SELECTOR)
        self.assertEqual(([], 1), (mapped, len(warnings)))

    def test_an_entry_two_hosts_match_is_ambiguous_and_derives_nothing(self):
        mapped, warnings = self.targets({'login_probe_targets': ['w=shared.ipa.example']}, names=('p1', 'web01', 'web02'),
                                        probe_hosts={'web01': 'shared.ipa.example', 'web02': 'SHARED.ipa.example'})
        self.assertEqual([], mapped)
        self.assertEqual([hfw.T_AMBIGUOUS.format(probe='p1', entry='w=shared.ipa.example', hosts='web01, web02')], warnings)

    def test_login_probe_host_is_a_name_an_entry_can_use(self):
        mapped, _ = self.targets({'login_probe_targets': ['w=front.example.net']}, probe_hosts={'web02': 'front.example.net'})
        self.assertEqual([('web02', 22)], mapped)

    def test_exclusions_remove_entries_by_name_or_host_before_mapping(self):
        entries = ['web01=web01.ipa.example', 'web02=web02.ipa.example']
        self.assertEqual([('web02', 22)], self.targets({'login_probe_targets': entries, 'login_probe_exclude_targets': ['web01']})[0])
        self.assertEqual([('web01', 22)], self.targets({'login_probe_targets': entries, 'login_probe_exclude_targets': 'WEB02.ipa.example'})[0])
        self.assertEqual([('web02', 22)], self.targets({'login_probe_exclude_targets': ['web01']})[0])

    def test_a_bad_entry_or_a_bad_inventory_name_is_what_the_probe_refuses_so_nothing_is_derived(self):
        mapped, warnings = self.targets({'login_probe_targets': ['web01=web01.ipa.example', 'Bad Entry']})
        self.assertEqual(([], [hfw.T_BADENTRY.format(probe='p1', entry='Bad Entry')]), (mapped, warnings))
        # the entry format is the playbook's exactly: a lower-case name, an FQDN that starts alphanumeric, a port of up to 5 digits
        for entry in ('Web01=web01.ipa.example', 'web01=-web01.ipa.example', 'web01=web01.ipa.example:123456', 'web01=web01_x', '=web01.ipa.example',
                      'web01=web01.ipa.example:', ' web01=web01.ipa.example'):
            with self.subTest(entry=entry):
                self.assertEqual(([], [hfw.T_BADENTRY.format(probe='p1', entry=entry)]),
                                 self.targets({'login_probe_targets': [entry]}))
        mapped, warnings = self.targets(groups={'freeipa-client': ['web01', 'Web02']})
        self.assertEqual(([], [hfw.T_BADNAMES.format(probe='p1', group='freeipa-client', names='Web02')]), (mapped, warnings))
        self.assertEqual(([], [hfw.T_EMPTYGROUP.format(probe='p1', group='freeipa-client')]), self.targets(groups={}))
        mapped, warnings = self.targets({'login_probe_targets': ['a=web01.ipa.example:99999']})
        self.assertEqual(([], [hfw.T_PORT.format(probe='p1', entry='a=web01.ipa.example:99999', port=99999)]), (mapped, warnings))

    def test_the_group_and_port_inputs_move_the_selection(self):
        self.assertEqual([('web03', 2200)], self.targets(
            {'login_probe_target_group': 'linux', 'login_probe_ssh_port': 2200}, groups={'linux': ['web03']})[0])
        self.assertEqual([('web01', 22), ('web02', 22)], self.targets({'login_probe_target_group': ''})[0])
        self.assertEqual([('web01', 22)], self.targets({'login_probe_targets': ['a=web01', 'b=nobody.x'],
                                                        'login_probe_ssh_port': ''})[0])

    def test_a_value_the_probe_playbook_would_coerce_is_refused_by_name(self):
        for key, value, pattern in (
                ('login_probe_ssh_port', 0, 'login_probe_ssh_port is 0'),
                ('login_probe_ssh_port', 'abc', 'login_probe_ssh_port is str'),
                ('login_probe_ssh_port', False, 'login_probe_ssh_port is bool'),
                ('login_probe_ssh_port', 70000, 'login_probe_ssh_port is 70000'),
                ('login_probe_targets', False, 'login_probe_targets is bool'),
                ('login_probe_targets', 'web01=x', 'login_probe_targets is str'),
                ('login_probe_target_group', 5, 'login_probe_target_group is int'),
                ('login_probe_target_group', False, 'login_probe_target_group is bool'),
                ('freeipa_domain', 5, 'freeipa_domain is int'),
                ('login_probe_exclude_targets', 5, 'login_probe_exclude_targets is int')):
            with self.subTest(key=key, value=value):
                with self.assertRaisesRegex(hfw.Refused, 'login-probe host p1: ' + pattern):
                    self.targets({key: value})
        with self.assertRaisesRegex(hfw.Refused, 'host web01: login_probe_host is bool False, not a host name'):
            self.targets({'login_probe_targets': ['a=web01']}, probe_hosts={'web01': False})

    def derive_on(self, me, auto):
        rules, _, warnings, _ = hfw.auto_derive(auto, ['10.5.0.9'])
        return sorted(r[1] for r in rules), warnings

    def test_only_the_selected_hosts_get_an_allow_from_the_probe_host(self):
        probe_flow = flow('auto-freeipa-client.ssh', 'tcp', 22, 'peers-and-users', provider=False, roles=(),
                          consumers=[consumer(('probe',), 'login-probe-targets', 'login-probe', selector=self.SELECTOR)])
        for me, want in (('web01', ['192.0.2.30/32']), ('web02', [])):
            with self.subTest(me):
                auto = auto_input(flows=[probe_flow], me=me, members={'probe': ['p1']},
                                  addresses={'p1': '192.0.2.30', 'web01': '10.0.1.1', 'web02': '10.0.1.2'},
                                  groups={'freeipa-client': ['web01', 'web02']}, names=['p1', 'web01', 'web02'],
                                  probes=[{'name': 'p1', 'login_probe_targets': ['web01=web01.ipa.example']}])
                self.assertEqual((want, []), self.derive_on(me, auto))

    def test_the_warnings_reach_every_host_and_a_probe_host_is_never_its_own_source(self):
        probe_flow = flow('auto-freeipa-client.ssh', 'tcp', 22, 'peers-and-users', provider=False, roles=(),
                          consumers=[consumer(('probe',), 'login-probe-targets', 'login-probe', selector=self.SELECTOR)])
        for me in ('p1', 'web01', 'unrelated'):
            with self.subTest(me):
                auto = auto_input(flows=[probe_flow], me=me, members={'probe': ['p1']},
                                  addresses={'p1': '192.0.2.30'}, groups={'freeipa-client': ['p1']},
                                  names=['p1', 'web01', 'unrelated'],
                                  probes=[{'name': 'p1', 'login_probe_targets': ['ghost=ghost.ipa.example']}])
                rules, warnings = self.derive_on(me, auto)
                self.assertEqual([], rules)
                self.assertEqual(1, len(warnings), warnings)
        auto = auto_input(flows=[probe_flow], me='p1', members={'probe': ['p1']}, addresses={'p1': '192.0.2.30'},
                          groups={'freeipa-client': ['p1']}, names=['p1'], probes=[{'name': 'p1'}])
        self.assertEqual(([], []), self.derive_on('p1', auto))


class DerivedAllowsOnHost(OnHost):
    def request_with(self, auto=None, policy=POLICY, **more):
        return self.request(policy, auto=auto_input() if auto is None else auto, **more)

    def test_a_plan_reports_what_the_inventory_adds_and_is_converged_after_the_apply(self):
        request = self.request_with()
        plan = hfw.plan(request)
        self.assertTrue(plan['changed'])
        self.assertEqual(1, plan['auto_rules']['added_count'])
        self.assertEqual(['auto-log-server.syslog 10.0.1.10/31 tcp/514'], plan['auto_rules']['added'])
        self.assertIn('-s 10.0.1.10/31 -p tcp -m tcp --dport 514 -j ACCEPT', plan['rules'])
        self.change_and_confirm(request)
        self.assertIn('-s 10.0.1.10/31 -p tcp -m tcp --dport 514 -j ACCEPT', self.rules('PILOT-FW-IN'))
        again = hfw.plan(request)
        self.assertFalse(again['changed'])
        self.assertEqual((1, 0, 0), (again['auto_rules']['count'], again['auto_rules']['added_count'],
                                     again['auto_rules']['removed_count']))

    def test_a_new_host_in_the_inventory_is_a_change_and_a_removed_one_is_too(self):
        self.change_and_confirm(self.request_with())
        grown = auto_input(members={'fleet': ['hub', 'a', 'b', 'c']},
                           addresses={'hub': '192.0.2.5', 'a': '10.0.1.10', 'b': '10.0.1.11', 'c': '10.0.1.12'})
        plan = hfw.plan(self.request_with(grown))
        self.assertTrue(plan['changed'])
        # a, b stay one /31; the new host adds its own network and nothing is taken away
        self.assertEqual([], plan['auto_rules']['removed'])
        self.assertEqual(['auto-log-server.syslog 10.0.1.12/32 tcp/514'], plan['auto_rules']['added'])
        shrunk = auto_input(members={'fleet': ['hub', 'a']}, addresses={'hub': '192.0.2.5', 'a': '10.0.1.10'})
        plan = hfw.plan(self.request_with(shrunk))
        self.assertTrue(plan['changed'])
        self.assertEqual((1, 1), (plan['auto_rules']['added_count'], plan['auto_rules']['removed_count']))
        # the removal reaches the kernel
        self.session(started=10)
        result = hfw.apply(self.request_with(shrunk))
        self.session(started=2000)
        hfw.confirm(result['change_id'])
        self.assertNotIn('-s 10.0.1.10/31 -p tcp -m tcp --dport 514 -j ACCEPT', self.rules('PILOT-FW-IN'))
        self.assertIn('-s 10.0.1.10/32 -p tcp -m tcp --dport 514 -j ACCEPT', self.rules('PILOT-FW-IN'))

    def test_a_refused_input_changes_nothing_and_arms_nothing(self):
        for call in (hfw.plan, hfw.apply):
            with self.subTest(call.__name__):
                bad = auto_input(addresses={'hub': '192.0.2.5', 'a': 'web1.example.com', 'b': '10.0.1.11'})
                with self.assertRaisesRegex(hfw.Refused, 'host a has no usable source address'):
                    call(self.request_with(bad))
                self.assert_untouched()

    def test_derived_ssh_does_not_replace_the_management_rule(self):
        auto = auto_input(flows=[flow('auto-pilot-access-gateway.ssh', 'tcp', 22, 'peers')],
                          members={'fleet': ['hub', 'a']}, addresses={'hub': '192.0.2.5', 'a': '10.0.0.7'})
        for call in (hfw.plan, hfw.apply):
            with self.subTest(call.__name__):
                with self.assertRaisesRegex(hfw.Refused, 'no rule explicitly allows the management SSH session'):
                    call(self.request_with(auto, POLICY_SSH_ONLY.replace('services: [ssh]', 'services: [web]')))
                self.assert_untouched()

    def operator_auto(self, gateway='10.7.0.5'):
        why = "when this host is a transport target in the gateway's portal scope"
        policy_flow = flow('auto-pilot-access-target-policy.ssh', 'tcp', 22, 'peers-and-users', roles=(),
                           consumers=[consumer(('gw',), 'operator', 'pilot-access-gateway', why=why)])
        return auto_input(flows=[policy_flow], me='hub', members={'gw': ['gw1'], 'tp': ['hub']},
                          addresses={'gw1': gateway, 'hub': '192.0.2.5'})

    def test_an_operator_relation_derives_no_rule_and_the_plan_names_the_missing_one(self):
        auto = self.operator_auto()
        plan = hfw.plan(self.request_with(auto))
        self.assertEqual(0, plan['auto_rules']['count'])
        want = hfw.T_OPERATOR.format(
            flow='auto-pilot-access-target-policy.ssh', proto='tcp', port=22, component='pilot-access-gateway', host='gw1',
            addr='10.7.0.5', why="when this host is a transport target in the gateway's portal scope")
        self.assertIn(want, plan['warnings'])
        self.assertFalse([r for r in plan['rules'] if '10.7.0.5' in r])
        # the policy that allows the gateway closes the warning; one for another address does not
        for source, closed in (('10.7.0.5', True), ('10.7.0.0/24', True), ('10.7.0.6', False)):
            with self.subTest(source=source):
                kind = 'cidrs' if '/' in source else 'hosts'
                policy = POLICY.replace('node: {hosts: [192.0.2.5]}',
                                        'node: {hosts: [192.0.2.5]}\n  gw: {%s: [%s]}' % (kind, source)
                                        ).replace('allow:\n', 'allow:\n  - {id: gw, from: [gw], to: [node], services: [ssh]}\n')
                plan = hfw.plan(self.request_with(auto, policy))
                self.assertEqual(not closed, want in plan['warnings'], plan['warnings'])
        # an invalid source address on the gateway is refused, not skipped
        bad = self.operator_auto()
        [h for h in bad['hosts'] if h[0] == 'gw1'][0][1]['host_firewall_source_address'] = 0
        with self.assertRaisesRegex(hfw.Refused, 'host gw1 has no usable source address: host_firewall_source_address is int 0'):
            hfw.plan(self.request_with(bad))
        self.assert_untouched()

    def test_users_endpoint_warning_reaches_the_plan(self):
        auto = auto_input(flows=[flow('auto-dashboard.grafana', 'tcp', 3000, 'users')])
        plan = hfw.plan(self.request_with(auto))
        self.assertTrue([w for w in plan['warnings'] if 'auto-dashboard.grafana (tcp/3000)' in w], plan['warnings'])
        open_policy = POLICY.replace('web: {tcp: [8000]}', 'web: {tcp: [3000]}')
        plan = hfw.plan(self.request_with(auto, open_policy))
        self.assertEqual([], [w for w in plan['warnings'] if 'grafana' in w])

    def test_a_peers_and_users_endpoint_is_a_note_in_the_plan_and_never_fails_it(self):
        auto = auto_input(flows=[flow('auto-keycloak.oidc', 'tcp', 8080, 'peers-and-users'),
                                 flow('auto-dashboard.grafana', 'tcp', 3000, 'users')])
        plan = hfw.plan(self.request_with(auto))
        self.assertEqual([], [w for w in plan['warnings'] if 'keycloak' in w], plan['warnings'])
        self.assertTrue([w for w in plan['warnings'] if 'auto-dashboard.grafana' in w], plan['warnings'])
        self.assertEqual(1, len(plan['notes']), plan['notes'])
        self.assertIn('auto-keycloak.oidc (tcp/8080): only components can reach it', plan['notes'][0])
        self.assertTrue(plan['changed'])  # the plan still succeeds and still wants the change
        # an operator rule for the port, or a request without inventory data, leaves no note
        opened = POLICY.replace('web: {tcp: [8000]}', 'web: {tcp: [8080]}')
        self.assertEqual([], hfw.plan(self.request_with(auto, opened))['notes'])
        self.assertEqual([], hfw.plan(self.request())['notes'])

    def test_a_request_without_inventory_data_derives_nothing(self):
        plan = hfw.plan(self.request())
        self.assertEqual(0, plan['auto_rules']['count'])
        self.assertTrue(plan['changed'])

    def test_a_thousand_host_inventory_fits_the_plan_argument_and_collapses(self):
        names = ['host-%04d' % i for i in range(1000)]
        addresses = {name: '10.%d.%d.%d' % (20 + i // 250, (i // 50) % 5 * 50 // 50, i % 250 + 1) for i, name in enumerate(names)}
        auto = auto_input(flows=[flow('auto-log-server.syslog', roles=('fleet',)),
                                 flow('auto-log-server.relp', port=20514, roles=('fleet',)),
                                 flow('auto-seaweedfs-s3.s3', port=8333, roles=('fleet', 'backup'))],
                          members={'fleet': ['hub'] + names, 'backup': names},
                          addresses=dict(addresses, hub='192.0.2.5'))
        request = self.request_with(auto)
        encoded = base64.b64encode(json.dumps(request).encode()).decode()
        self.assertLess(len(encoded), 120000, 'one command argument carries the plan request')
        captured = []
        with mock.patch.object(hfw, 'plan', side_effect=lambda r: captured.append(r) or {'changed': False}), \
                contextlib.redirect_stdout(io.StringIO()):
            hfw.main(['helper', 'plan', encoded])
        self.assertEqual([request], captured)
        rules, _ = hfw.auto_rules(auto, LOCAL)
        by_id = collections.Counter(r[0] for r in rules)
        # 1000 consecutive-ish addresses collapse into far fewer networks than hosts
        self.assertEqual(3, len(by_id))
        for ident, count in by_id.items():
            self.assertLess(count, 1000, ident)
        covered = {ipaddress.ip_address(a) for a in addresses.values()}
        for ident in by_id:
            nets = [ipaddress.ip_network(r[1]) for r in rules if r[0] == ident]
            self.assertTrue(all(any(a in n for n in nets) for a in covered), ident)
            self.assertEqual(len(covered), sum(n.num_addresses for n in nets), ident)


class AnyDestination(OnHost):
    """A policy that is nothing but the management SSH rule addressed to any (docs section 1.6)."""

    SSH_TO_ANY = POLICY_SSH_ONLY.replace('to: [node]', 'to: [any]')

    def test_a_single_ssh_rule_to_any_applies_confirms_and_converges(self):
        request = self.request(self.SSH_TO_ANY)
        plan = hfw.plan(request)
        self.assertTrue(plan['changed'])
        self.assertIn('-s 10.0.0.0/24 -p tcp -m tcp --dport 22 -j ACCEPT', plan['rules'])
        self.change_and_confirm(request)
        self.assertIn('-s 10.0.0.0/24 -p tcp -m tcp --dport 22 -j ACCEPT', self.rules('PILOT-FW-IN'))
        self.assertIn('-s 10.0.0.0/24 -p tcp -m conntrack --ctstate DNAT --ctorigdstport 22 -j RETURN',
                      self.rules('PILOT-FW-DOCKER'))
        self.assertEqual('-j DROP', self.rules('PILOT-FW-IN')[-1])
        self.assertFalse(hfw.plan(request)['changed'])
        self.assertEqual('0.0.0.0/0', hfw.confirmed()[1]['ruleset']['rules'][0]['dest'])

    def test_any_as_the_destination_still_needs_the_session_to_be_allowed(self):
        other_source = self.SSH_TO_ANY.replace('10.0.0.0/24', '10.9.0.0/24')
        other_port = self.SSH_TO_ANY.replace('ssh: {tcp: [22]}', 'ssh: {tcp: [2222]}')
        for name, policy in (('another source', other_source), ('another port', other_port)):
            with self.subTest(name):
                for call in (hfw.plan, hfw.apply):
                    with self.assertRaisesRegex(hfw.Refused, 'no rule explicitly allows the management SSH session'):
                        call(self.request(policy))
                    self.assert_untouched()

    def test_a_rule_to_any_applies_on_every_host(self):
        self.assertEqual(1, len(compiled(self.SSH_TO_ANY, ['203.0.113.77'])['rules']))
        self.assertEqual(1, len(compiled(self.SSH_TO_ANY, ['192.0.2.5'])['rules']))



if __name__ == '__main__':
    unittest.main()
