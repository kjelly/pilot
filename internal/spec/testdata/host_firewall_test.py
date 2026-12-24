"""Behaviour of playbooks/apply/files/pilot-host-firewall.py without a kernel."""
import ast
import base64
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


class Kernel(OnHost):
    def test_a_confirmed_change_installs_and_commits_what_the_kernel_holds(self):
        self.change_and_confirm(self.request())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual([1], self.hooks('DOCKER-USER', 'PILOT-FW-DOCKER'))
        self.assertEqual('-j DROP', self.rules('PILOT-FW-IN')[-1])
        committed = hfw.load('committed.json')
        self.assertEqual([1], committed['live']['PILOT-FW-IN']['positions'])
        self.assertEqual(self.rules('PILOT-FW-IN'),
                         [r[len('-A PILOT-FW-IN '):] for r in committed['live']['PILOT-FW-IN']['rules']
                          if r.startswith('-A ')])
        self.assertIsNone(hfw.load('pending.json'))
        self.assertIsNone(self.kernel()['timer'])

    def test_an_unconfirmed_change_is_undone_by_the_timer(self):
        self.seed('PILOT-FW-IN', ['-j RETURN'], [INPUT_RULE, '-j PILOT-FW-IN'], 'INPUT')
        hfw.apply(self.request())
        self.assertEqual([1], self.hooks('INPUT', 'PILOT-FW-IN'))
        self.assertEqual(0, self.fire_timer().returncode)
        self.assertEqual(['-j RETURN'], self.rules('PILOT-FW-IN'))
        self.assertEqual([INPUT_RULE, '-j PILOT-FW-IN'], self.rules('INPUT'))
        self.assertEqual(['PILOT-FW-IN'], self.pilot_chains())
        self.assertIsNone(hfw.load('pending.json'))
        self.assertFalse(pathlib.Path(self.state, 'pending.id').exists())

    def test_rollback_from_nothing_removes_everything_pilot_added(self):
        hfw.apply(self.request())
        self.assertEqual(0, self.fire_timer().returncode)
        self.assertEqual([], self.pilot_chains())
        self.assertEqual([], self.rules('INPUT'))
        self.assertEqual(['-j RETURN'], self.rules('DOCKER-USER'))

    def test_a_stale_rollback_never_undoes_a_later_confirmed_change(self):
        self.change_and_confirm(self.request())
        confirmed = self.kernel()['chains']
        # systemd had already started the old timer's job when confirm ran
        stale = pathlib.Path(self.state, 'rollback.sh')
        self.assertEqual(0, subprocess.run(['/bin/sh', str(stale)]).returncode)
        self.assertEqual(confirmed, self.kernel()['chains'])
        pathlib.Path(self.state, 'pending.id').write_text('another-change\n')
        self.assertEqual(0, subprocess.run(['/bin/sh', str(stale)]).returncode)
        self.assertEqual(confirmed, self.kernel()['chains'])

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
        self.assertIsNone(hfw.load('pending.json'))
        self.assertFalse(pathlib.Path(self.state, 'pending.id').exists())

    def test_a_second_change_waits_for_the_pending_one(self):
        hfw.apply(self.request())
        after_first = self.kernel()['chains']
        with self.assertRaisesRegex(hfw.Refused, 'unconfirmed change is pending'):
            hfw.apply(self.request(POLICY_SSH_ONLY))
        self.assertEqual(after_first, self.kernel()['chains'])
        self.assertEqual(1, [c[0] for c in self.kernel()['calls']].count('systemd-run'))

    def test_rollback_seconds_must_be_30_to_900(self):
        for seconds in (29, 901, 0, -5, '120', 120.0, True, None):
            with self.subTest(seconds=seconds), self.assertRaisesRegex(hfw.Refused, '30-900'):
                hfw.apply(self.request(rollback_seconds=seconds))
        self.assertEqual([], self.pilot_chains())
        self.assertIsNone(self.kernel()['timer'])
        for seconds in (30, 900):
            self.reboot()
            hfw.apply(self.request(rollback_seconds=seconds))
            self.assertTrue(self.has('PILOT-FW-IN'))
            self.assertEqual(0, self.fire_timer().returncode)

    def test_restore_at_boot_drops_an_unconfirmed_change_and_replays_the_confirmed_one(self):
        self.change_and_confirm(self.request())
        confirmed = self.kernel()['chains']
        self.session(started=10)
        hfw.apply(self.request(POLICY_SSH_ONLY))  # never confirmed
        self.assertIsNotNone(hfw.load('pending.json'))
        self.reboot()
        self.assertEqual({'changed': True}, hfw.restore())
        self.assertIsNone(hfw.load('pending.json'))
        self.assertFalse(pathlib.Path(self.state, 'pending.id').exists())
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
        self.assertEqual([1], hfw.load('committed.json')['live']['PILOT-FW-IN']['positions'])
        self.assertIn('iptables -w -I INPUT 1 -j PILOT-FW-IN', pathlib.Path(self.state, 'boot.sh').read_text())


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
        self.assertNotIn(':PILOT-FW-DOCKER', pathlib.Path(self.state, 'boot.sh').read_text())
        self.assertEqual(['PILOT-FW-IN'], sorted(hfw.load('committed.json')['live']))
        self.assertFalse(hfw.plan(self.request())['changed'])

    def test_absent_still_removes_everything_after_such_a_boot(self):
        self.change_and_confirm(self.request())
        self.reboot(docker=False)
        with self.assertRaises(hfw.Refused):
            hfw.restore()
        self.change_and_confirm(self.absent())
        self.assertEqual([], self.pilot_chains())
        self.assertEqual([], self.rules('INPUT'))
        self.assertIsNone(hfw.load('committed.json'))
        self.assertFalse(pathlib.Path(self.state, 'boot.sh').exists())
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
        boot = pathlib.Path(self.state, 'boot.sh')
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
        self.assertIsNone(hfw.load('pending.json'))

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
        self.assertIsNone(hfw.load('committed.json'))
        self.assertFalse(pathlib.Path(self.state, 'boot.sh').exists())
        self.assertIsNotNone(hfw.load('pending.json'))
        self.session(started=2000)
        hfw.confirm(change_id)
        self.assertIsNotNone(hfw.load('committed.json'))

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
        self.assertIsNone(hfw.load('committed.json'))
        hfw.confirm(change_id)
        self.assertIsNone(hfw.load('pending.json'))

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
        self.assertIsNotNone(hfw.load('pending.json'))
        self.assertIsNone(hfw.load('committed.json'))
        self.assertFalse(pathlib.Path(self.state, 'boot.sh').exists())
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
                hfw.discard_pending()
                with mock.patch.object(hfw, 'install', side_effect=lambda r: (install(r), self.edit(damage))):
                    with self.assertRaises(hfw.Refused):
                        hfw.apply(self.request())
                self.assertEqual(before, self.kernel()['chains'])
                self.assertIsNone(self.kernel()['timer'])
                self.assertIsNone(hfw.load('pending.json'))

    def test_apply_absent_undoes_a_removal_that_did_not_happen(self):
        self.change_and_confirm(self.request())
        before = self.kernel()['chains']
        with mock.patch.object(hfw, 'install'):  # the removal silently does nothing
            with self.assertRaisesRegex(hfw.Refused, 'still present'):
                hfw.apply(self.absent())
        self.assertEqual(before, self.kernel()['chains'])
        self.assertIsNone(hfw.load('pending.json'))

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
                self.assertIsNotNone(hfw.load('pending.json'))
                self.assertIsNone(hfw.load('committed.json'))
                self.assertFalse(pathlib.Path(self.state, 'boot.sh').exists())
                self.assertIsNotNone(self.kernel()['timer'])
                hfw.discard_pending()

    def test_confirming_an_absent_change_checks_the_chains_are_gone(self):
        self.change_and_confirm(self.request())
        self.session(started=10)
        change_id = hfw.apply(self.absent())['change_id']
        self.assertEqual([], self.pilot_chains())
        self.seed('PILOT-FW-IN', ['-j DROP'])
        self.session(started=2000)
        with self.assertRaisesRegex(hfw.Refused, 'still present'):
            hfw.confirm(change_id)
        self.assertIsNotNone(hfw.load('committed.json'))
        self.assertIsNotNone(hfw.load('pending.json'))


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

    def test_rollback_with_an_unreadable_pending_id_still_rolls_back(self):
        self.seed('PILOT-FW-IN', ['-j RETURN'], [INPUT_RULE, '-j PILOT-FW-IN'], 'INPUT')
        hfw.apply(self.request())
        pending_id = pathlib.Path(self.state, 'pending.id')
        pending_id.unlink()
        pending_id.mkdir()  # exists, but cat cannot read it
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
            (ROOT / 'playbooks/apply/files/pilot-host-firewall.py').read_text()))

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


if __name__ == '__main__':
    unittest.main()
