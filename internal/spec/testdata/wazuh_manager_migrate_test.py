"""Unit controls for playbooks/apply/files/wazuh-manager-migrate.py (pilot hotfix wazuh-manager-migrate).

Every refusal has a passing twin: a control that only ever sees the refusing input proves nothing about the
matcher. The file-level manifest and the tar round trip run on real files with the real tar; the docker
boundary is a scripted fake (the shapes it returns are the ones the helper's own parsers were written for:
`docker inspect` JSON, `agent_control -l` lines, the indexer's `_count` JSON).
"""
import contextlib
from fractions import Fraction
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
FILES = REPO / 'playbooks/apply/files'
SPEC = REPO / 'docs/verification/wazuh-manager-migrate-hotfix.md'
spec = importlib.util.spec_from_file_location('wazuh_manager_migrate', FILES / 'wazuh-manager-migrate.py')
mig = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mig)

OWNER = 'a1' * 16
# What the source stack runs and what the operator confirmed: three different images, one id each.
IMAGES = {
    'manager': ('wazuh/wazuh-manager:4.14.1', 'sha256:' + 'a1' * 32),
    'indexer': ('wazuh/wazuh-indexer:4.14.1', 'sha256:' + 'b2' * 32),
    'dashboard': ('wazuh/wazuh-dashboard:4.14.1', 'sha256:' + 'c3' * 32),
}
CONFIRMED_VERSION = '4.14.1'
CONFIRMED_IMAGES = ','.join(IMAGES[s][0] + '=' + IMAGES[s][1] for s in ('manager', 'indexer', 'dashboard'))
# `wazuh-control info` as the real 4.14.1 manager prints it (internal/spec/testdata/native-captures); a refusal case
# changes only the WAZUH_VERSION line and so keeps the captured shape.
INFO_CAPTURE = (REPO / 'internal/spec/testdata/native-captures/wazuh-control-info.manager.rc0.txt').read_text()
OTHER = 'b2' * 16
SHA = 'c0' * 32
PUB = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholder12 ' + mig.KEY_MARK + '-' + OWNER


def info_for(version):
    assert 'WAZUH_VERSION="v4.14.1"\n' in INFO_CAPTURE, 'the captured wazuh-control info changed shape'
    return INFO_CAPTURE.replace('WAZUH_VERSION="v4.14.1"', 'WAZUH_VERSION="v' + version + '"')


class Result:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


class FakeRunner:
    """Scripted docker boundary. `script(argv)` returns a Result or None (None means rc 0, empty output)."""
    def __init__(self, script=None):
        self.script, self.calls = script or (lambda argv: None), []

    def run(self, argv, allowed=(0,), timeout=0, operation=None, input=None):
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        result = self.script(argv) or Result()
        if result.returncode not in allowed:
            raise mig.Refused('operation failed: ' + (operation or argv[0]) + ' rc=' + str(result.returncode))
        return result

    def json(self, argv, **kwargs):
        return json.loads(self.run(argv, **kwargs).stdout)


def container(running=True, restart='always', name='x', labels=None, mounts=None):
    return json.dumps([{'Name': '/' + name, 'State': {'Running': running}, 'Image': 'sha256:' + SHA,
                        'Config': {'Image': 'wazuh/' + name + ':4.14.1', 'Labels': labels or {}},
                        'Mounts': mounts or [], 'HostConfig': {'RestartPolicy': {'Name': restart}}}])


RUNAWAY_SECONDS = 100000  # a wait still going after this many simulated seconds never ends: fail it, do not hang the harness


class SimClock:
    """What the helper sees as its `time`: a clock only the helper's own sleep advances (kjelly/pilot#579).

    Installed on the helper module alone (patch.object(mig, 'time', clock)), never on the shared time module. Exact arithmetic
    (Fraction), so a wait of HEALTH_STALL_SECONDS measures exactly that. `time()` follows the same clock (a deadline
    read with time.time() moves with a sleep too); everything else is the real time module's.
    """
    def __init__(self):
        self.now = Fraction(0)
        self.base = time.time()
        self.sleeps = []

    def monotonic(self):
        return self.now

    def time(self):
        return self.base + float(self.now)

    def sleep(self, seconds):
        self.sleeps.append((self.now, seconds))
        self.now += Fraction(seconds)
        if self.now > RUNAWAY_SECONDS:
            raise AssertionError('the wait was still going after %d simulated seconds: it has no end' % RUNAWAY_SECONDS)

    def __getattr__(self, name):
        return getattr(time, name)


class Sandbox:
    """Redirect every absolute path the helper owns into a temp directory, and make root-only checks pass."""
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='migrate-test-'))
        self.patches = []
        self.clock = SimClock()

    def __enter__(self):
        t = self.tmp
        for name, value in {
            'ROOT': t / 'wazuh', 'STAGING': t / 'wazuh' / 'migrate-staging', 'JOURNAL': t / 'wazuh' / 'migration-active.json',
            'RESULT': t / 'wazuh' / 'migration-result.json', 'AWAY': t / 'wazuh' / 'migrated-away.json',
            'COMPOSE_ROOT': t / 'opt' / 'wazuh-docker', 'AUTHORIZED_KEYS': t / 'ssh' / 'authorized_keys',
            'RSYSLOG_DIR': t / 'rsyslog.d',
        }.items():
            patcher = unittest.mock.patch.object(mig, name, value)
            patcher.start()
            self.patches.append(patcher)
        (t / 'wazuh').mkdir(parents=True)
        (t / 'ssh').mkdir()
        patcher = unittest.mock.patch.object(mig, 'private_dir', lambda p: (Path(p).mkdir(parents=True, exist_ok=True), Path(p))[1])
        patcher.start()
        self.patches.append(patcher)
        patcher = unittest.mock.patch.object(mig, 'time', self.clock)
        patcher.start()
        self.patches.append(patcher)
        return self

    def __exit__(self, *exc):
        for patcher in self.patches:
            patcher.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)


class ManifestControls(unittest.TestCase):
    def tree(self, root):
        (root / 'd').mkdir()
        (root / 'd' / 'f').write_text('x' * 10)
        os.symlink('f', root / 'd' / 'l')

    def test_identical_trees_compare_clean_and_sockets_are_not_recorded(self):
        import socket
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.tree(root)
            sock = socket.socket(socket.AF_UNIX)
            sock.bind(str(root / 'd' / 's'))
            manifest = mig.tree_manifest(root)
            self.assertNotIn('d/s', manifest)
            self.assertEqual(mig.compare_manifests(manifest, mig.tree_manifest(root)), [])

    def test_changed_extra_and_missing_paths_are_each_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.tree(root)
            manifest = mig.tree_manifest(root)
            (root / 'd' / 'f').write_text('y' * 10)  # same size, other content
            self.assertEqual(mig.compare_manifests(manifest, mig.tree_manifest(root)), ['d/f'])
            (root / 'd' / 'extra').write_text('')
            os.unlink(root / 'd' / 'l')
            self.assertEqual(mig.compare_manifests(manifest, mig.tree_manifest(root)), ['d/extra', 'd/f', 'd/l'])

    def test_mode_change_is_found_even_when_content_is_equal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.tree(root)
            manifest = mig.tree_manifest(root)
            os.chmod(root / 'd' / 'f', 0o600)
            self.assertEqual(mig.compare_manifests(manifest, mig.tree_manifest(root)), ['d/f'])

    def test_tar_round_trip_with_the_helpers_own_tar_arguments_restores_an_equal_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp) / 'src', Path(tmp) / 'dst'
            source.mkdir()
            dest.mkdir()
            self.tree(source)
            os.chmod(source / 'd' / 'f', 0o640)
            (source / 'sparse').write_bytes(b'\0' * 100000 + b'tail')
            manifest = mig.tree_manifest(source)
            archive = Path(tmp) / 'v.tar'
            subprocess.run(['tar', *mig.TAR_ARGS, '--sparse', '-cpf', str(archive), '-C', str(source), '.'], check=True)
            subprocess.run(['tar', *mig.TAR_ARGS, '--same-owner', '--same-permissions', '-xpf', str(archive), '-C', str(dest)],
                           check=True)
            self.assertEqual(mig.compare_manifests(manifest, mig.tree_manifest(dest)), [])
            (dest / 'd' / 'f').write_text('z' * 10)
            self.assertEqual(mig.compare_manifests(manifest, mig.tree_manifest(dest)), ['d/f'])


class ResultMarkerControls(unittest.TestCase):
    DATA = {'role': 'target', 'peer': 'a', 'version': '4.14.1', 'client_keys_sha256': SHA, 'agent_count': 3,
            'alerts_docs': 1234, 'manifest_mismatches': 0, 'volumes': 9, 'active_agent_ids': ['001', '002'],
            'migrated_at': '2026-12-07T00:00:00Z'}

    def host(self):
        return mig.Host(FakeRunner())

    def test_marker_is_one_key_per_line_and_the_specs_sed_expressions_read_every_value(self):
        sed = re.compile(r'sed -n "((?:[^"\\]|\\.)*)"')
        expressions = [e.replace('\\"', '"') for e in sed.findall(SPEC.read_text())]
        self.assertGreaterEqual(len(expressions), 7)
        with Sandbox():
            self.host().write_result(self.DATA)
            marker = mig.RESULT
            self.assertEqual(oct(marker.stat().st_mode & 0o777), '0o644')
            seen = {}
            for expression in expressions:
                out = subprocess.run(['sed', '-n', expression, str(marker)], capture_output=True, text=True).stdout.strip()
                key = re.search(r'"([a-z0-9_]+)"', expression).group(1)
                if key not in mig.RESULT_KEYS:
                    continue  # a sed over some other output (the indexer's _count reply), not over the marker
                self.assertNotEqual(out, '', 'the spec reads ' + key + ' but sed finds nothing in the marker')
                seen[key] = out
            self.assertEqual(seen['version'], '4.14.1')
            self.assertEqual(seen['agent_count'], '3')
            self.assertEqual(seen['alerts_docs'], '1234')
            self.assertEqual(seen['manifest_mismatches'], '0')
            self.assertEqual(seen['volumes'], '9')
            self.assertEqual(seen['client_keys_sha256'], SHA)
            self.assertEqual(seen['active_agent_ids'], '"001", "002"')

    def test_an_empty_active_agent_list_is_written_as_an_empty_list_not_left_out(self):
        # F3: no agent was Active when the source stopped. The marker must still carry the field (C13 tells "none to
        # wait for" from "the field is missing" by its presence), and the list is empty, not a missing key.
        with Sandbox():
            data = dict(self.DATA, active_agent_ids=[])
            self.host().write_result(data)
            text = mig.RESULT.read_text()
            self.assertIn('  "active_agent_ids": []', text)
            self.assertEqual(json.loads(text)['active_agent_ids'], [])
            self.assertTrue(any(line.strip().startswith('"active_agent_ids": []') for line in text.splitlines()))

    def test_missing_unknown_mistyped_and_malformed_values_are_refused(self):
        with Sandbox():
            host = self.host()
            for mutate in (lambda d: d.pop('version'), lambda d: d.update(extra=1), lambda d: d.update(agent_count='3'),
                           lambda d: d.update(client_keys_sha256='nothex'), lambda d: d.update(active_agent_ids=['x1'])):
                data = dict(self.DATA)
                mutate(data)
                with self.assertRaises(mig.Refused):
                    host.write_result(data)
            self.assertFalse(mig.RESULT.exists())


class KeyControls(unittest.TestCase):
    def host(self, permit='prohibit-password'):
        return mig.Host(FakeRunner(lambda argv: Result(stdout='permitrootlogin ' + permit + '\n') if argv[:2] == ['sshd', '-T'] else None))

    def test_install_writes_one_restricted_forced_command_line_and_keeps_foreign_keys(self):
        with Sandbox():
            mig.AUTHORIZED_KEYS.write_text('ssh-ed25519 AAAAforeign someone@else\n')
            self.host().key_install(OWNER, PUB, '10.0.0.5')
            lines = mig.AUTHORIZED_KEYS.read_text().splitlines()
            self.assertEqual(lines[0], 'ssh-ed25519 AAAAforeign someone@else')
            self.assertEqual(len(lines), 2)
            self.assertTrue(lines[1].startswith('restrict,from="10.0.0.5",command="tar -xpf - -C ' + str(mig.STAGING)
                                                + ' --no-same-owner" ssh-ed25519 '))
            self.assertTrue(lines[1].endswith(mig.KEY_MARK + '-' + OWNER))

    def test_install_refuses_each_unsafe_input_and_a_root_login_the_sshd_forbids(self):
        with Sandbox():
            host = self.host()
            for kwargs in ({'public_key': PUB.replace(OWNER, OTHER)}, {'public_key': 'ssh-rsa AAAA ' + mig.KEY_MARK + '-' + OWNER},
                           {'source_address': '10.0.0.5"; rm -rf /'}):
                args = {'public_key': PUB, 'source_address': '10.0.0.5', **kwargs}
                with self.assertRaises(mig.Refused):
                    host.key_install(OWNER, args['public_key'], args['source_address'])
            with self.assertRaises(mig.Refused):
                self.host(permit='no').key_install(OWNER, PUB, '10.0.0.5')
            self.assertFalse(mig.AUTHORIZED_KEYS.exists())
            host.key_install(OWNER, PUB, '10.0.0.5')  # the passing twin
            with self.assertRaises(mig.Refused):
                host.key_install(OWNER, PUB, '10.0.0.5')  # a second install of the same key

    def test_remove_takes_only_this_runs_line_and_key_files_unless_all_is_asked(self):
        with Sandbox():
            host = self.host()
            other = PUB.replace(OWNER, OTHER)
            mig.AUTHORIZED_KEYS.write_text('ssh-ed25519 AAAAforeign someone\nrestrict ' + PUB + '\nrestrict ' + other + '\n')
            for owner in (OWNER, OTHER):
                (mig.ROOT / (mig.KEY_PREFIX + owner)).write_text('k')
                (mig.ROOT / (mig.KEY_PREFIX + owner + '.pub')).write_text('p')
            self.assertTrue(host.key_remove(OWNER)['changed'])
            text = mig.AUTHORIZED_KEYS.read_text()
            self.assertIn('AAAAforeign', text)
            self.assertNotIn(OWNER, text)
            self.assertIn(OTHER, text)
            self.assertFalse((mig.ROOT / (mig.KEY_PREFIX + OWNER)).exists())
            self.assertTrue((mig.ROOT / (mig.KEY_PREFIX + OTHER)).exists())
            self.assertFalse(host.key_remove(OWNER)['changed'])  # idempotent
            host.key_remove('', everything=True)
            self.assertEqual(mig.AUTHORIZED_KEYS.read_text(), 'ssh-ed25519 AAAAforeign someone\n')
            self.assertFalse(list(mig.ROOT.glob(mig.KEY_PREFIX + '*')))

    def test_send_refuses_a_non_numeric_host_or_a_host_key_that_is_not_ed25519(self):
        with Sandbox():
            host = mig.Host(FakeRunner())
            for target, key in (('b.example.org', 'ssh-ed25519 ' + 'A' * 30), ('10.0.0.9', 'ssh-rsa ' + 'A' * 30), ('10.0.0.9', '')):
                with self.assertRaises(mig.Refused):
                    host.send(OWNER, target, key, True)


def inventory_script(running=(True, True, True), restart='always', agents='', versions=None, reader=False, extra=None):
    """The docker answers of a healthy source stack, with knobs for the refusals."""
    versions = versions or {}
    state = {'i': 0}

    def script(argv):
        if argv[:2] == ['docker', 'inspect']:
            service = argv[2].split('wazuh.')[1].split('-1')[0]
            index = mig.SERVICES.index(service)
            labels = {'com.docker.compose.project': mig.PROJECT,
                      'com.docker.compose.project.working_dir': str(mig.COMPOSE_ROOT / 'wazuh-docker-4.14.1' / 'single-node'),
                      'com.docker.compose.project.config_files': str(mig.COMPOSE_ROOT / 'wazuh-docker-4.14.1' / 'single-node' / 'docker-compose.yml')}
            mounts = [{'Type': 'volume', 'Name': 'single-node_wazuh_etc', 'Destination': '/var/ossec/etc'}]
            return Result(stdout=container(running[index], restart, argv[2], labels, mounts))
        if argv[:3] == ['docker', 'volume', 'ls']:
            return Result(stdout='single-node_wazuh_etc\n')
        if argv[:3] == ['docker', 'volume', 'inspect']:
            return Result(stdout=json.dumps([{'Driver': 'local', 'Options': None, 'Labels': {'com.docker.compose.project': mig.PROJECT},
                                              'Mountpoint': '/var/lib/docker/volumes/' + argv[3] + '/_data'}]))
        if argv[:2] == ['docker', 'info']:
            return Result(stdout='/var/lib/docker\n')
        if argv[:2] == ['du', '-sx']:
            return Result(stdout='1000\t' + argv[-1] + '\n')
        if argv[:2] == ['docker', 'exec'] and argv[-2].endswith('agent_control') and argv[-1] == '-l':
            return Result(stdout='Wazuh agent_control. List of available agents:\n   ID: 000, Name: wazuh.manager (server), IP: 127.0.0.1, Active/Local\n' + agents)
        if argv[:2] == ['docker', 'exec'] and '-i' in argv:
            ident = argv[-1]
            return Result(stdout='   Client version: ' + versions.get(ident, 'Wazuh v4.14.1') + '\n')
        if extra:
            return extra(argv)
        return None
    return script


AGENTS = '   ID: 001, Name: web1, IP: any, Active\n   ID: 002, Name: web2, IP: any, Disconnected\n'


class SourceInspectionControls(unittest.TestCase):
    def inspect(self, free=10 ** 12, **kwargs):
        host = mig.Host(FakeRunner(inventory_script(**kwargs)))
        with unittest.mock.patch.object(mig.Host, 'free_bytes', staticmethod(lambda p: free)), \
                unittest.mock.patch.object(mig.Host, 'route_source', staticmethod(lambda d: '10.0.0.5')):
            return host.inspect_source('10.0.0.9')

    def test_the_source_must_have_room_for_the_cold_backup_before_anything_stops(self):
        # F1: the capacity of A is judged in the read-only play, not after the stack is down. The fake `du` reports
        # 1000 bytes for each of the two trees, so the size is 2000 and the rule is 2000 x 1.2 + 1 GiB.
        need = mig.Host(FakeRunner()).need(2000)
        with Sandbox():
            with self.assertRaises(mig.Refused) as raised:
                self.inspect(free=need - 1)
            self.assertEqual(str(raised.exception), mig.INSUFFICIENT_BACKUP_ROOM)
        with Sandbox():
            info = self.inspect(free=need)  # the passing twin: exactly enough is enough
            self.assertEqual(info['need_bytes'], need)
            self.assertEqual(info['root_free_bytes'], need)

    def test_a_healthy_stack_is_described_with_its_agents_images_and_size(self):
        with Sandbox():
            info = self.inspect(agents=AGENTS)
            self.assertEqual(info['active'], 1)
            self.assertEqual([a['id'] for a in info['agents']], ['001', '002'])
            self.assertEqual(info['etc_volume'], 'single-node_wazuh_etc')
            self.assertEqual(info['route_src'], '10.0.0.5')
            self.assertEqual(sorted(info['containers']), sorted(mig.SERVICES))
            self.assertTrue(info['need_bytes'] > info['bytes'])

    def test_each_refusal_fires_and_leaves_no_trace(self):
        cases = {
            'a container is not running': dict(running=(True, False, True)),
            'an agent that never connected': dict(agents=AGENTS, versions={'001': '(null)'}),
        }
        for what, kwargs in cases.items():
            with self.subTest(what), Sandbox():
                with self.assertRaises(mig.Refused):
                    self.inspect(**kwargs)
        with self.subTest('migrated away'), Sandbox():
            mig.AWAY.write_text('{}')
            with self.assertRaises(mig.Refused):
                self.inspect()
        with self.subTest('writer active'), Sandbox():
            (mig.ROOT / 'writer-active.json').write_text('{}')
            with self.assertRaises(mig.Refused):
                self.inspect()
        with self.subTest('host reader'), Sandbox():
            mig.RSYSLOG_DIR.mkdir()
            (mig.RSYSLOG_DIR / '31-pilot-wazuh.conf').write_text('input(type="imfile" Tag="' + mig.READER_TAG + '")\n')
            with self.assertRaises(mig.Refused):
                self.inspect()
        with self.subTest('an unrelated rsyslog file is not a reader'), Sandbox():
            mig.RSYSLOG_DIR.mkdir()
            (mig.RSYSLOG_DIR / '50-default.conf').write_text('*.* /var/log/syslog\n')
            self.inspect()


def target_script(containers=False, volumes=False, listening=''):
    def script(argv):
        if argv[:2] == ['docker', 'inspect']:
            return Result(stdout=container(True, name=argv[2]) if containers else '', returncode=0 if containers else 1)
        if argv[:3] == ['docker', 'volume', 'ls']:
            return Result(stdout='single-node_wazuh_etc\n' if volumes else '')
        if argv[:3] == ['docker', 'volume', 'inspect']:
            return Result(stdout=json.dumps([{'Driver': 'local', 'Options': None, 'Labels': {'com.docker.compose.project': mig.PROJECT},
                                              'Mountpoint': '/var/lib/docker/volumes/' + argv[3] + '/_data'}]))
        if argv[:2] == ['docker', 'info']:
            return Result(stdout='/var/lib/docker\n')
        if argv[:2] == ['docker', 'ps']:
            return Result(stdout='abc\n' if containers else '')
        if argv[:2] == ['ss', '-ltn']:
            return Result(stdout='LISTEN 0 4096 0.0.0.0:' + listening + ' 0.0.0.0:*\n' if listening else 'LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\n')
        return None
    return script


_REAL_STAT = os.stat


def same_device_stat(path, *args, **kwargs):
    """Report one device for the two roots the capacity check compares; everything else is the real stat.

    Python 3.12's Path.exists() and mkdir() call os.stat themselves, so the replacement must keep the real
    mode and existence of these paths and change only the device."""
    if str(path) not in (str(mig.ROOT), '/var/lib/docker'):
        return _REAL_STAT(path, *args, **kwargs)
    try:
        real = _REAL_STAT(path, *args, **kwargs)
        fields = {name: getattr(real, name) for name in dir(real) if name.startswith('st_')}
    except FileNotFoundError:
        fields = {'st_mode': 0o040755}
    fields['st_dev'] = 1
    return type('S', (), fields)()


class TargetInspectionControls(unittest.TestCase):
    def inspect(self, free=10 ** 12, **kwargs):
        host = mig.Host(FakeRunner(target_script(**kwargs)))
        with unittest.mock.patch.object(mig.shutil, 'which', lambda n: '/usr/bin/' + n), \
                unittest.mock.patch.object(mig.Host, 'free_bytes', staticmethod(lambda p: free)), \
                unittest.mock.patch.object(mig.Host, 'docker_root', lambda self: Path('/var/lib/docker')), \
                unittest.mock.patch.object(mig.os, 'stat', same_device_stat):
            return host.inspect_target(1000)

    def test_a_fresh_host_with_room_is_accepted(self):
        with Sandbox():
            self.assertTrue(self.inspect()['fresh'])

    def test_every_trace_of_a_central_stack_and_every_shortage_is_refused(self):
        cases = {
            'containers': dict(containers=True), 'volumes': dict(volumes=True), 'a port in use': dict(listening='1514'),
            'no room': dict(free=10),
        }
        for what, kwargs in cases.items():
            with self.subTest(what), Sandbox():
                with self.assertRaises(mig.Refused):
                    self.inspect(**kwargs)
        for path in ('COMPOSE_ROOT', 'STAGING', 'JOURNAL', 'AWAY'):
            with self.subTest('leftover ' + path), Sandbox():
                getattr(mig, path).parent.mkdir(parents=True, exist_ok=True)
                getattr(mig, path).write_text('x') if path in ('JOURNAL', 'AWAY') else getattr(mig, path).mkdir(parents=True, exist_ok=True)
                with self.assertRaises(mig.Refused):
                    self.inspect()


def health_body(status='yellow', percent=75.0, initializing=0, relocating=0, unassigned=3, **extra):
    """`GET /_cluster/health` as the OpenSearch cluster health documentation shows it: DOCUMENTED SHAPE, NOT A TARGET CAPTURE.

    Every field of the documented response is here (cluster_name and the like included, so a test can plant text in one that must
    never reach a refusal); only the five the helper reads matter.
    """
    body = {'cluster_name': 'wazuh-cluster', 'status': status, 'timed_out': False, 'number_of_nodes': 1,
            'number_of_data_nodes': 1, 'discovered_master': True, 'active_primary_shards': 11, 'active_shards': 11,
            'relocating_shards': relocating, 'initializing_shards': initializing, 'unassigned_shards': unassigned,
            'delayed_unassigned_shards': 0, 'number_of_pending_tasks': 0, 'number_of_in_flight_fetch': 0,
            'task_max_waiting_in_queue_millis': 0, 'active_shards_percent_as_number': percent}
    body.update(extra)
    return json.dumps(body)


class StackFake:
    """A stateful docker boundary for the source stack: containers run, stop and start, and a container's restart
    policy is state that `docker update` really changes and `docker inspect` reads back. Knobs inject the faults."""

    def __init__(self, running=True, policies=None, agents=AGENTS, counts=(7,), fail_update=(), fail_stop=(),
                 start_effect=True, health=200, manager_answers=True, missing=(), images=None, info=None, info_rc=0,
                 health_status='yellow', health_script=None):
        # `health` is the HTTP status of GET _cluster/health (a body of the documented shape comes with a 200, with `health_status`);
        # `health_script(n)` replaces it with a (code, body) of the n-th such GET (1-based), `health_gets` counts them.
        self.health_status, self.health_script, self.health_gets = health_status, health_script, 0
        self.images = dict(IMAGES, **(images or {}))
        self.info, self.info_rc = INFO_CAPTURE if info is None else info, info_rc
        self.state = {s: {'running': running, 'policy': (policies or {}).get(s, 'always')} for s in mig.SERVICES}
        self.agents, self.counts = agents, list(counts)
        self.fail_update, self.fail_stop, self.start_effect = set(fail_update), set(fail_stop), start_effect
        self.health, self.manager_answers, self.missing = health, manager_answers, set(missing)
        self.base = inventory_script(agents=agents)
        self.runner = FakeRunner(self.script)

    def service(self, name):
        for service, container_name in mig.CONTAINERS.items():
            if container_name == name:
                return service
        raise AssertionError('unknown container ' + name)

    def script(self, argv):
        if argv[:2] == ['docker', 'inspect']:
            service = self.service(argv[2])
            if service in self.missing:
                return Result(returncode=1)
            policy = self.state[service]['policy']
            name, _, retries = policy.partition(':')
            labels = {'com.docker.compose.project': mig.PROJECT,
                      'com.docker.compose.project.working_dir': str(mig.COMPOSE_ROOT / 'wazuh-docker-4.14.1' / 'single-node'),
                      'com.docker.compose.project.config_files': str(mig.COMPOSE_ROOT / 'wazuh-docker-4.14.1' / 'single-node' / 'docker-compose.yml')}
            mounts = [{'Type': 'volume', 'Name': 'single-node_wazuh_etc', 'Destination': '/var/ossec/etc'}]
            return Result(stdout=json.dumps([{'Name': '/' + argv[2], 'State': {'Running': self.state[service]['running']},
                                              'Image': self.images[service][1], 'Config': {'Image': self.images[service][0], 'Labels': labels},
                                              'Mounts': mounts,
                                              'HostConfig': {'RestartPolicy': {'Name': name, 'MaximumRetryCount': int(retries or 0)}}}]))
        if argv[:2] == ['docker', 'update']:
            service = self.service(argv[-1])
            if service in self.fail_update:
                return Result(returncode=1)
            self.state[service]['policy'] = argv[2].split('=', 1)[1]
            return None
        if argv[:2] == ['docker', 'stop']:
            service = self.service(argv[-1])
            if service in self.fail_stop:
                return Result(returncode=1)
            self.state[service]['running'] = False
            return None
        if argv[:2] == ['docker', 'start']:
            if self.start_effect:
                self.state[self.service(argv[-1])]['running'] = True
            return None
        if argv[:2] == ['docker', 'exec'] and argv[2] == mig.CONTAINERS['manager']:
            if not self.state['manager']['running'] or not self.manager_answers:
                return Result(returncode=1)
        if argv[:2] == ['docker', 'exec'] and argv[-2:] == ['/var/ossec/bin/wazuh-control', 'info']:
            return Result(returncode=self.info_rc, stdout=self.info)
        if argv[:2] == ['docker', 'exec'] and 'curl' in argv:
            url = argv[-1]
            if url.endswith('/wazuh-alerts-*/_count'):
                value = self.counts.pop(0) if len(self.counts) > 1 else self.counts[0]
                return Result(stdout='{"count": ' + str(value) + '}\n200')
            if '_cat/indices' in url:
                return Result(stdout='[{"index":"wazuh-alerts-4.x-2026.12.07","health":"green","docs.count":"7"}]\n200')
            if url.endswith('/_cluster/health'):
                self.health_gets += 1
                if self.health_script:
                    code, body = self.health_script(self.health_gets)
                elif self.health == 200:
                    code, body = 200, health_body(self.health_status)
                else:
                    code, body = self.health, 'OpenSearch Security not initialized.'  # a stand-in for a non-200 body, not a capture
                return Result(stdout=body + '\n' + str(code))
            return Result(stdout='200')
        return self.base(argv)

    def host(self):
        return mig.Host(self.runner)

    def calls(self, *prefix):
        return [c for c in self.runner.calls if c[:len(prefix)] == list(prefix)]

    def policies(self):
        return {s: self.state[s]['policy'] for s in mig.SERVICES}

    def running(self):
        return {s: self.state[s]['running'] for s in mig.SERVICES}


def claim(owner=OWNER):
    (mig.ROOT / 'writer-active.json').write_text(json.dumps({'owner': owner, 'component': 'central', 'mode': 'apply'}))


def stop(fake, version=CONFIRMED_VERSION, images=CONFIRMED_IMAGES, owner=OWNER):
    """stop-source with what the operator confirmed (by default exactly what the fake stack runs)."""
    return fake.host().stop_source(owner, version, images)


def source_host_room():
    """The capacity answers of a host with plenty of room, as one patch context."""
    return unittest.mock.patch.object(mig.Host, 'free_bytes', staticmethod(lambda p: 10 ** 12))


class StopSourceControls(unittest.TestCase):
    def test_the_manager_and_dashboard_stop_before_the_indexer_and_the_count_is_taken_between(self):
        with Sandbox(), source_host_room():
            claim()
            fake = StackFake(counts=[5, 7, 7, 7])
            state = stop(fake)
            stops = [c[-1] for c in fake.calls('docker', 'stop')]
            self.assertEqual(stops, [mig.CONTAINERS['manager'], mig.CONTAINERS['dashboard'], mig.CONTAINERS['indexer']])
            self.assertEqual(state['alerts_docs'], 7)
            self.assertEqual(state['agent_count'], 3)
            self.assertEqual(state['active_agent_ids'], ['001'])

    def test_a_source_with_no_active_agent_records_an_empty_list(self):
        with Sandbox(), source_host_room():
            claim()
            fake = StackFake(agents='', counts=[7])
            state = stop(fake)
            self.assertEqual(state['active_agent_ids'], [])
            self.assertEqual(state['agent_count'], 1, 'only the manager itself (ID 000) is registered')

    def test_a_count_that_never_settles_refuses_before_the_indexer_is_stopped(self):
        with Sandbox(), source_host_room():
            claim()
            fake = StackFake(counts=list(range(1, 100)))
            with self.assertRaises(mig.Refused):
                stop(fake)
            self.assertNotIn(mig.CONTAINERS['indexer'], [c[-1] for c in fake.calls('docker', 'stop')])

    def test_stopping_needs_the_writer_this_run_holds(self):
        with Sandbox(), source_host_room():
            fake = StackFake()
            with self.assertRaises(mig.Refused):
                stop(fake)
            claim(OTHER)
            with self.assertRaises(mig.Refused):
                stop(fake)
            self.assertEqual(fake.calls('docker', 'stop'), [])
            self.assertEqual(fake.calls('docker', 'update'), [])

    def test_every_restart_policy_is_recorded_then_set_to_no_before_the_first_container_stops(self):
        # M1: restart: always would let a docker daemon restart during the cold backup start the stopped stack by
        # itself. The recorded policies are what resume-source puts back.
        with Sandbox(), source_host_room():
            claim()
            fake = StackFake(policies={'manager': 'always', 'indexer': 'unless-stopped', 'dashboard': 'on-failure:3'})
            stop(fake)
            self.assertEqual(fake.policies(), {s: 'no' for s in mig.SERVICES})
            self.assertEqual(sorted(c[-1] for c in fake.calls('docker', 'update')), sorted(mig.CONTAINERS.values()))
            first_stop = fake.runner.calls.index(fake.calls('docker', 'stop')[0])
            self.assertTrue(all(fake.runner.calls.index(c) < first_stop for c in fake.calls('docker', 'update')))
            journal = json.loads(mig.JOURNAL.read_text())
            self.assertEqual(journal['phase'], 'stopped')
            self.assertEqual(journal['policies'], {'manager': 'always', 'indexer': 'unless-stopped', 'dashboard': 'on-failure:3'})

    def test_the_capacity_is_judged_again_under_the_claim_before_anything_changes(self):
        # F1 (TOCTOU): the data grew between Play A's judgement and the stop. Nothing may have changed when it refuses.
        for what, size in (('the data grew past the free space', 10 ** 12), ('the passing twin', 1000)):
            with self.subTest(what), Sandbox():
                claim()
                fake = StackFake()
                with unittest.mock.patch.object(mig.Host, 'tree_bytes', lambda self, paths: size), \
                        unittest.mock.patch.object(mig.Host, 'free_bytes', staticmethod(lambda p: 5 * 10 ** 9)):
                    if size == 1000:
                        stop(fake)
                        continue
                    with self.assertRaises(mig.Refused) as raised:
                        stop(fake)
                self.assertEqual(str(raised.exception), mig.INSUFFICIENT_BACKUP_ROOM)
                self.assertEqual(fake.calls('docker', 'update'), [])
                self.assertEqual(fake.calls('docker', 'stop'), [])
                self.assertFalse(mig.JOURNAL.exists(), 'a refusal under the claim must leave no journal')
                self.assertEqual(fake.running(), {s: True for s in mig.SERVICES})
                self.assertEqual(fake.policies(), {s: 'always' for s in mig.SERVICES})

    def test_a_policy_change_that_fails_stops_nothing_and_resume_puts_every_policy_back(self):
        # T3: each of the three updates failing in turn. The stack is never stopped, and the recorded policies bring
        # back whatever was already changed.
        for failing in mig.SERVICES:
            with self.subTest(failing), Sandbox(), source_host_room():
                claim()
                original = {'manager': 'always', 'indexer': 'unless-stopped', 'dashboard': 'always'}
                fake = StackFake(policies=original, fail_update={failing})
                with self.assertRaises(mig.Refused):
                    stop(fake)
                self.assertEqual(fake.calls('docker', 'stop'), [], 'a stack whose policy could not be changed must not be stopped')
                fake.fail_update = set()
                result = fake.host().resume_source(OWNER)
                self.assertTrue(result['verified'])
                self.assertEqual(fake.policies(), original)
                self.assertEqual(fake.running(), {s: True for s in mig.SERVICES})
                self.assertFalse(mig.JOURNAL.exists())

    def test_an_update_that_exits_zero_without_changing_the_policy_is_refused(self):
        with Sandbox(), source_host_room():
            claim()
            fake = StackFake()
            real = fake.script

            def lying(argv):
                if argv[:2] == ['docker', 'update']:
                    return None  # rc 0, nothing changed
                return real(argv)
            fake.runner.script = lying
            with self.assertRaises(mig.Refused):
                stop(fake)
            self.assertEqual(fake.calls('docker', 'stop'), [])


class StopSourceRereadsWhatWasConfirmedControls(unittest.TestCase):
    """Class confirmed-state-not-rechecked-under-lock: Play A observed the source and the operator confirmed what it
    showed; stop-source runs later, under the writer claim, and must compare the source with the confirmed state before
    the first call that changes it. Every refusal here has the passing twin below it (the same fake stack, the confirmed
    state equal to what it runs), and every one proves the source was left exactly as it was."""

    def assert_untouched(self, fake, why):
        # Nothing that changes the source ran: no policy update, no stop, no start, and no journal or backup directory.
        self.assertEqual(fake.calls('docker', 'update'), [], why)
        self.assertEqual(fake.calls('docker', 'stop'), [], why)
        self.assertEqual(fake.calls('docker', 'start'), [], why)
        self.assertFalse(mig.JOURNAL.exists(), 'a refusal before the first change must leave no journal: ' + why)
        self.assertFalse((mig.ROOT / (mig.OUT_PREFIX + OWNER)).exists(), why)
        self.assertEqual(fake.policies(), {s: 'always' for s in mig.SERVICES}, why)
        self.assertEqual(fake.running(), {s: True for s in mig.SERVICES}, why)

    def refused(self, fake, text, **confirmed):
        with self.assertRaises(mig.Refused) as raised:
            stop(fake, **confirmed)
        self.assertIn(text, str(raised.exception))
        return str(raised.exception)

    def index_of(self, fake, *prefix):
        for i, call in enumerate(fake.runner.calls):
            if call[:len(prefix)] == list(prefix) or (len(prefix) == 1 and prefix[0] in call):
                return i
        self.fail('the call ' + ' '.join(prefix) + ' never happened: ' + str(fake.runner.calls))

    def test_the_passing_twin_reads_the_identity_after_the_capacity_and_before_the_first_change(self):
        for what, images in (('as confirmed', CONFIRMED_IMAGES),
                             ('the same three pairs in another order', ','.join(reversed(CONFIRMED_IMAGES.split(','))))):
            with self.subTest(what), Sandbox(), source_host_room():
                claim()
                fake = StackFake()
                state = stop(fake, images=images)
                self.assertEqual(state['agent_count'], 3)
                self.assertEqual(json.loads(mig.JOURNAL.read_text())['phase'], 'stopped')
                du = self.index_of(fake, 'du')
                info = self.index_of(fake, 'docker', 'exec', mig.CONTAINERS['manager'], '/var/ossec/bin/wazuh-control', 'info')
                update = self.index_of(fake, 'docker', 'update')
                self.assertLess(du, info, 'the capacity is measured first: the identity is read as late as it can be')
                self.assertLess(info, update, 'the native version is read before the first call that changes the source')

    def test_a_version_that_changed_after_the_plan_was_shown_refuses_before_any_change(self):
        # The supported manager upgrade (4.14.1 -> 4.14.11, or a patch release) finished between Play A and the claim.
        for now in ('4.14.2', '4.14.11', '4.14.0'):
            with self.subTest(now), Sandbox(), source_host_room():
                claim()
                fake = StackFake(info=info_for(now))
                text = self.refused(fake, mig.SOURCE_CHANGED)
                self.assertIn(now, text)
                self.assertIn(CONFIRMED_VERSION, text)
                self.assertIn('Nothing on the source was changed', text)
                self.assertEqual(len(mig.typed_error('refused', text)['error']), len(text), 'the typed text must not be cut off')
                self.assert_untouched(fake, now)
                self.assertGreater(self.index_of(fake, 'docker', 'exec', mig.CONTAINERS['manager'], '/var/ossec/bin/wazuh-control', 'info'),
                                   self.index_of(fake, 'du'))

    def test_an_image_that_changed_refuses_before_any_change_for_each_of_the_three_services(self):
        for service in mig.SERVICES:
            ref, ident = IMAGES[service]
            for what, replacement in (('the image id', (ref, 'sha256:' + 'f9' * 32)), ('the image ref', (ref.replace('4.14.1', '4.14.11'), ident))):
                with self.subTest(service + ' ' + what), Sandbox(), source_host_room():
                    claim()
                    fake = StackFake(images={service: replacement})
                    text = self.refused(fake, mig.SOURCE_CHANGED)
                    self.assertIn(service, text)
                    self.assertIn(replacement[0], text)
                    self.assertIn(replacement[1][:19], text)
                    self.assertIn('Nothing on the source was changed', text)
                    self.assertEqual(len(mig.typed_error('refused', text)['error']), len(text), 'the typed text must not be cut off')
                    self.assert_untouched(fake, service + ' ' + what)

    def test_a_version_that_cannot_be_read_is_a_refusal_not_a_pass(self):
        cases = {'the control tool fails': dict(info_rc=1, info=''), 'it prints nothing': dict(info=''),
                 'two release lines': dict(info='WAZUH_VERSION="v4.14.1"\nWAZUH_VERSION="v4.14.2"\n'),
                 'another major': dict(info=info_for('4.14.1').replace('v4.14.1', 'v5.0.0')),
                 'the line is indented': dict(info=' WAZUH_VERSION="v4.14.1"\n')}
        for what, kwargs in cases.items():
            with self.subTest(what), Sandbox(), source_host_room():
                claim()
                fake = StackFake(**kwargs)
                with self.assertRaises(mig.Refused):
                    stop(fake)
                self.assert_untouched(fake, what)

    def test_a_missing_or_malformed_confirmation_refuses_before_any_docker_call(self):
        text = 'stop-source needs the version and images the operator confirmed'
        bad = {'no version': dict(version=''), 'a version that is not 4.14.x': dict(version='4.14'),
               'a version with a suffix': dict(version='4.14.1; rm'), 'no images': dict(images=''),
               'two images': dict(images=','.join(CONFIRMED_IMAGES.split(',')[:2])),
               'four images': dict(images=CONFIRMED_IMAGES + ',' + CONFIRMED_IMAGES.split(',')[0]),
               'an image without an identity': dict(images=CONFIRMED_IMAGES.replace('=' + IMAGES['manager'][1], '')),
               'an unsafe reference': dict(images=CONFIRMED_IMAGES.replace('wazuh/wazuh-manager:4.14.1', 'Wazuh/$(x)'))}
        for what, confirmed in bad.items():
            with self.subTest(what), Sandbox(), source_host_room():
                claim()
                fake = StackFake()
                self.refused(fake, text, **confirmed)
                self.assertEqual(fake.runner.calls, [], 'the confirmed values are judged before any docker call')
                self.assert_untouched(fake, what)

    def test_a_host_reader_that_appeared_after_the_plan_refuses_before_any_change(self):
        with Sandbox(), source_host_room():
            claim()
            mig.RSYSLOG_DIR.mkdir()
            (mig.RSYSLOG_DIR / '31-pilot-wazuh.conf').write_text('input(type="imfile" Tag="' + mig.READER_TAG + '")\n')
            fake = StackFake()
            self.refused(fake, 'a host rsyslog reader of the Wazuh alerts is configured')
            self.assert_untouched(fake, 'reader')
        with Sandbox(), source_host_room():  # the passing twin: an unrelated rsyslog file is not a reader
            claim()
            mig.RSYSLOG_DIR.mkdir()
            (mig.RSYSLOG_DIR / '50-default.conf').write_text('*.* /var/log/syslog\n')
            stop(StackFake())

    def test_a_source_that_already_migrated_away_is_named_not_reported_as_stopped_stack(self):
        with Sandbox(), source_host_room():
            claim()
            mig.AWAY.write_text('{}')
            fake = StackFake(running=False)  # the real shape: the stack is down, the marker is the reason
            self.refused(fake, 'already migrated its Wazuh manager away')
            self.assertEqual(fake.calls('docker', 'update'), [])
            self.assertEqual(fake.calls('docker', 'start'), [])
            self.assertFalse(mig.JOURNAL.exists())
        with Sandbox(), source_host_room():  # the passing twin: without the marker the same running stack is stopped
            claim()
            stop(StackFake())

    def test_main_needs_the_confirmed_values_and_hands_them_to_the_stop(self):
        def run(argv, fake):
            out = io.StringIO()
            with unittest.mock.patch.object(mig, 'Runner', lambda: fake.runner), \
                    unittest.mock.patch.object(mig.os, 'geteuid', lambda: 0), contextlib.redirect_stdout(out):
                code = mig.main(argv)
            return code, json.loads(out.getvalue())
        with Sandbox(), source_host_room():
            claim()
            for what, argv in (('no version', ['stop-source', '--owner', OWNER, '--images', CONFIRMED_IMAGES]),
                               ('no images', ['stop-source', '--owner', OWNER, '--confirmed-version', CONFIRMED_VERSION])):
                fake = StackFake()
                code, result = run(argv, fake)
                self.assertEqual((code, result['error_kind']), (1, 'refused'), what)
                self.assertIn('needs the version and images', result['error'], what)
                self.assertEqual(fake.runner.calls, [], what)
            fake = StackFake(info=info_for('4.14.2'))
            code, result = run(['stop-source', '--owner', OWNER, '--confirmed-version', CONFIRMED_VERSION, '--images', CONFIRMED_IMAGES], fake)
            self.assertEqual(code, 1)
            self.assertIn(mig.SOURCE_CHANGED, result['error'])
            self.assert_untouched(fake, 'main, version changed')
            fake = StackFake()  # the passing twin
            code, result = run(['stop-source', '--owner', OWNER, '--confirmed-version', CONFIRMED_VERSION, '--images', CONFIRMED_IMAGES], fake)
            self.assertEqual(code, 0)
            self.assertEqual(result['agent_count'], 3)

    def test_the_images_string_has_one_definition_and_both_actions_read_it(self):
        # inspect-source reports it, pull-images and stop-source both take it: the pairs they read are the pairs the
        # stack runs, in the order of SERVICES, and an unsafe reference is refused where it is first produced.
        found = {s: {'Config': {'Image': IMAGES[s][0]}, 'Image': IMAGES[s][1]} for s in mig.SERVICES}
        self.assertEqual(mig.images_arg(found), CONFIRMED_IMAGES)
        self.assertEqual(mig.parse_images(CONFIRMED_IMAGES), [IMAGES[s] for s in ('manager', 'indexer', 'dashboard')])
        for bad in ('', ',', 'ref-without-identity'):
            with self.subTest(bad), self.assertRaises(mig.Refused):
                mig.parse_images(bad)
        found['indexer']['Config']['Image'] = 'x,y=z'
        with self.assertRaises(mig.Refused):
            mig.images_arg(found)

    def test_the_refusal_sentence_is_one_text_the_playbook_the_runbook_and_the_spec_quote(self):
        playbook = (REPO / 'playbooks/apply/wazuh-manager-migrate-hotfix.yml').read_text()
        for path in ('docs/runbooks/hotfix-wazuh-manager-migrate.md', 'docs/verification/wazuh-manager-migrate-hotfix.md'):
            self.assertIn(mig.SOURCE_CHANGED, (REPO / path).read_text(), path)
        self.assertIn(mig.SOURCE_CHANGED + '.', ' '.join(playbook.split()), 'Play A gate must say the same sentence')


class ResumeSourceControls(unittest.TestCase):
    def stopped(self, **kwargs):
        """A stack that stop-source took down: a journal with the recorded policies, a cold backup directory."""
        claim()
        fake = StackFake(running=False, policies={s: 'no' for s in mig.SERVICES}, **kwargs)
        mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'source', 'phase': 'backed-up',
                                           'policies': {'manager': 'always', 'indexer': 'unless-stopped', 'dashboard': 'always'}}))
        out = mig.ROOT / (mig.OUT_PREFIX + OWNER)
        out.mkdir()
        (out / 'vol.tar').write_text('x')
        return fake, out

    def test_a_verified_resume_starts_the_stack_restores_the_policies_and_only_then_deletes_the_journal(self):
        with Sandbox():
            fake, out = self.stopped()
            result = fake.host().resume_source(OWNER)
            self.assertEqual(result['verified'], True)
            self.assertEqual(fake.running(), {s: True for s in mig.SERVICES})
            self.assertEqual(fake.policies(), {'manager': 'always', 'indexer': 'unless-stopped', 'dashboard': 'always'})
            self.assertEqual(result['policies'], fake.policies())
            starts = [c[-1] for c in fake.calls('docker', 'start')]
            self.assertEqual(starts, [mig.CONTAINERS[s] for s in mig.START_ORDER])
            self.assertFalse(out.exists())
            self.assertFalse(mig.JOURNAL.exists())

    def test_the_cutover_marker_stops_it_before_any_docker_call_and_its_twin_without_the_marker_passes(self):
        # I2: the guard is in the helper, so no caller (and no playbook condition) has to be right for the stack to stay down.
        # T4: the marker can be written whole or not at all; a failure around the rename leaves one of the two.
        with Sandbox():
            fake, out = self.stopped()
            mig.AWAY.write_text('{}')
            with self.assertRaises(mig.Refused) as raised:
                fake.host().resume_source(OWNER)
            self.assertIn('already migrated', str(raised.exception))
            self.assertEqual(fake.runner.calls, [], 'the guard must come before every docker call')
            self.assertTrue(mig.JOURNAL.exists())
            self.assertTrue(out.exists())
        with Sandbox():
            fake, _ = self.stopped()
            self.assertTrue(fake.host().resume_source(OWNER)['verified'])
        with Sandbox():  # a marker that is a dangling symlink is still a marker
            fake, _ = self.stopped()
            os.symlink('/nonexistent/x', mig.AWAY)
            with self.assertRaises(mig.Refused):
                fake.host().resume_source(OWNER)
            self.assertEqual(fake.calls('docker', 'start'), [])

    def test_a_start_that_exits_zero_but_leaves_a_container_down_is_not_a_resume(self):
        with Sandbox():
            fake, out = self.stopped(start_effect=False)
            with self.assertRaises(mig.Refused):
                fake.host().resume_source(OWNER)
            self.assertTrue(mig.JOURNAL.exists(), 'an unverified resume must keep the journal')
            self.assertTrue(out.exists(), 'an unverified resume must keep the cold backup')

    def test_a_manager_that_does_not_answer_is_not_a_resume(self):
        with Sandbox():
            fake, out = self.stopped(manager_answers=False)
            with self.assertRaises(mig.Refused) as raised:
                fake.host().resume_source(OWNER)
            self.assertIn('manager answer wait timed out after 1200 seconds (stalled)', str(raised.exception))
            self.assertTrue(mig.JOURNAL.exists() and out.exists())

    def test_an_indexer_that_is_not_healthy_is_not_a_resume(self):
        with Sandbox():
            fake, out = self.stopped(health=503)
            with self.assertRaises(mig.Refused):
                fake.host().resume_source(OWNER)
            self.assertTrue(mig.JOURNAL.exists() and out.exists())

    def test_a_missing_container_refuses_before_starting_anything(self):
        # M6: a service that is not there used to be skipped silently, and the journal and the backup were deleted.
        with Sandbox():
            fake, out = self.stopped(missing={'dashboard'})
            with self.assertRaises(mig.Refused) as raised:
                fake.host().resume_source(OWNER)
            self.assertIn('dashboard', str(raised.exception))
            self.assertEqual(fake.calls('docker', 'start'), [])
            self.assertTrue(mig.JOURNAL.exists() and out.exists())

    def test_a_policy_that_was_not_restored_is_not_a_resume(self):
        with Sandbox():
            fake, out = self.stopped()
            real = fake.script

            def stuck(argv):
                if argv[:2] == ['docker', 'update']:
                    return None  # rc 0, nothing changed
                return real(argv)
            fake.runner.script = stuck
            with self.assertRaises(mig.Refused) as raised:
                fake.host().resume_source(OWNER)
            self.assertIn('restart policy', str(raised.exception))
            self.assertTrue(mig.JOURNAL.exists() and out.exists())

    def test_a_journal_that_is_another_runs_is_neither_restored_from_nor_deleted(self):
        with Sandbox():
            claim()
            fake = StackFake(running=False, policies={s: 'no' for s in mig.SERVICES})
            mig.JOURNAL.write_text(json.dumps({'owner': OTHER, 'role': 'source', 'phase': 'stopped', 'policies': {'manager': 'always'}}))
            fake.host().resume_source(OWNER)
            self.assertTrue(mig.JOURNAL.exists())
            self.assertEqual(fake.policies(), {s: 'no' for s in mig.SERVICES}, 'another run\'s policies are not this run\'s to restore')

    def test_a_journal_with_an_unusable_policy_is_refused_before_anything_starts(self):
        for bad in ({'manager': 'bogus'}, {'manager': 'always; rm'}, {'nginx': 'always'}):
            with self.subTest(bad), Sandbox():
                fake, _ = self.stopped()
                mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'source', 'phase': 'stopped', 'policies': bad}))
                with self.assertRaises(mig.Refused):
                    fake.host().resume_source(OWNER)
                self.assertEqual(fake.runner.calls, [])

    def test_a_resume_of_a_stack_that_was_never_stopped_is_a_verified_noop(self):
        # stop-source refused before it changed anything (capacity, the claim): there is no journal, and the stack runs.
        with Sandbox():
            claim()
            fake = StackFake(policies={'manager': 'always', 'indexer': 'always', 'dashboard': 'always'})
            result = fake.host().resume_source(OWNER)
            self.assertTrue(result['verified'])
            self.assertEqual(fake.calls('docker', 'start'), [])
            self.assertEqual(fake.calls('docker', 'update'), [])


class SourceJournalPoliciesControls(unittest.TestCase):
    """resume-source restores from the journal's recorded restart policies, so the journal must record exactly one usable
    policy per container. stop-source writes all three before its first `docker update` and every later phase carries
    them forward: an incomplete journal of this run cannot come from the helper, and read as "nothing to restore" it
    used to start the stack, delete the journal and the cold backup and report verified while a container stayed at
    restart=no. Every refusal here happens before the first docker call and leaves the journal and the backup as they were."""

    PHRASE = 'one usable restart policy'
    FULL = {'manager': 'always', 'indexer': 'unless-stopped', 'dashboard': 'on-failure:3'}

    def kept(self, journal):
        """A stopped source (every policy at no) with this journal on disk and a cold backup of this run."""
        claim()
        fake = StackFake(running=False, policies={s: 'no' for s in mig.SERVICES})
        mig.JOURNAL.write_text(json.dumps(journal))
        out = mig.ROOT / (mig.OUT_PREFIX + OWNER)
        out.mkdir()
        (out / 'vol.tar').write_text('x')
        return fake, out, mig.JOURNAL.read_bytes()

    def assertNothingChanged(self, fake, out, journal_bytes, label):
        self.assertEqual(fake.runner.calls, [], label + ': no docker call (inspect, start or update) may precede the refusal')
        self.assertEqual(mig.JOURNAL.read_bytes(), journal_bytes, label + ': the journal is kept byte for byte')
        self.assertTrue(out.is_dir() and (out / 'vol.tar').read_text() == 'x', label + ': the cold backup is kept')
        self.assertEqual(fake.policies(), {s: 'no' for s in mig.SERVICES}, label)
        self.assertEqual(fake.running(), {s: False for s in mig.SERVICES}, label)

    def incomplete(self):
        base = {'owner': OWNER, 'role': 'source', 'phase': 'backed-up'}
        cases = {'policies absent': dict(base), 'policies null': dict(base, policies=None),
                 'policies empty': dict(base, policies={}), 'policies a list': dict(base, policies=[]),
                 'policies a string': dict(base, policies=''),
                 'only the manager': dict(base, policies={'manager': 'always'}),
                 'three plus an unknown service': dict(base, policies=dict(self.FULL, nginx='always')),
                 'a value that is a number': dict(base, policies=dict(self.FULL, manager=1)),
                 'a value that is null': dict(base, policies=dict(self.FULL, indexer=None)),
                 'a value that is not a policy': dict(base, policies=dict(self.FULL, dashboard='bogus')),
                 'a value that carries a command': dict(base, policies=dict(self.FULL, dashboard='always; rm -rf /'))}
        for missing in mig.SERVICES:
            cases['without the ' + missing + ' policy'] = dict(base, policies={s: v for s, v in self.FULL.items() if s != missing})
        return cases

    def test_a_source_journal_without_one_policy_per_service_is_refused_before_anything_starts(self):
        for label, journal in self.incomplete().items():
            with self.subTest(label), Sandbox():
                fake, out, before = self.kept(journal)
                with self.assertRaises(mig.Refused) as raised:
                    fake.host().resume_source(OWNER)
                self.assertIn(self.PHRASE, str(raised.exception), label)
                self.assertNothingChanged(fake, out, before, label)

    def test_the_same_refusal_comes_out_of_main_as_a_typed_refused(self):
        for label in ('policies absent', 'only the manager', 'a value that is not a policy'):
            with self.subTest(label), Sandbox():
                fake, out, before = self.kept(self.incomplete()[label])
                stdout = io.StringIO()
                with unittest.mock.patch.object(mig, 'Runner', lambda: fake.runner), \
                        unittest.mock.patch.object(mig.os, 'geteuid', lambda: 0), contextlib.redirect_stdout(stdout):
                    code = mig.main(['resume-source', '--owner', OWNER])
                result = json.loads(stdout.getvalue())
                self.assertEqual((code, result['error_kind']), (1, 'refused'), label)
                self.assertIn(self.PHRASE, result['error'], label)
                self.assertNothingChanged(fake, out, before, label)

    def test_a_journal_of_this_run_that_is_not_a_source_journal_is_refused(self):
        for label, journal in (('a target journal', {'owner': OWNER, 'role': 'target', 'phase': 'restoring', 'policies': self.FULL}),
                               ('no role', {'owner': OWNER, 'phase': 'stopped', 'policies': self.FULL}),
                               ('a target journal without policies', {'owner': OWNER, 'role': 'target', 'phase': 'started'})):
            with self.subTest(label), Sandbox():
                fake, out, before = self.kept(journal)
                with self.assertRaises(mig.Refused) as raised:
                    fake.host().resume_source(OWNER)
                self.assertIn('not a source journal', str(raised.exception), label)
                self.assertNothingChanged(fake, out, before, label)

    def test_a_complete_journal_is_the_passing_twin_of_every_refusal(self):
        # The same fixture shape as the refusals, one policy per container and nothing else different.
        with Sandbox():
            fake, out, _ = self.kept({'owner': OWNER, 'role': 'source', 'phase': 'backed-up', 'policies': self.FULL})
            result = fake.host().resume_source(OWNER)
            self.assertTrue(result['verified'])
            self.assertEqual(fake.policies(), self.FULL)
            self.assertEqual(fake.running(), {s: True for s in mig.SERVICES})
            self.assertFalse(out.exists())
            self.assertFalse(mig.JOURNAL.exists())

    def test_what_stop_source_wrote_and_the_later_phases_carried_forward_is_complete_and_is_restored(self):
        # The round trip the tightening must not break: the only writer of `policies` is stop-source, and every later
        # phase carries them forward, so the journal resume-source reads after a backup is complete.
        with Sandbox(), source_host_room():
            claim()
            fake = StackFake(policies=self.FULL)
            stop(fake)
            fake.host().journal(OWNER, 'source', 'backed-up')
            recorded = json.loads(mig.JOURNAL.read_text())
            self.assertEqual(recorded['phase'], 'backed-up')
            self.assertEqual(recorded['policies'], self.FULL)
            out = mig.ROOT / (mig.OUT_PREFIX + OWNER)
            out.mkdir()
            result = fake.host().resume_source(OWNER)
            self.assertTrue(result['verified'])
            self.assertEqual(fake.policies(), self.FULL)
            self.assertEqual(fake.running(), {s: True for s in mig.SERVICES})
            self.assertFalse(out.exists())
            self.assertFalse(mig.JOURNAL.exists())

    def test_no_journal_and_another_runs_journal_keep_the_behaviour_they_had(self):
        # Deliberately unchanged: with no journal there is nothing recorded to judge (a stack that stop-source never
        # touched is a verified no-op), and another run's journal is neither restored from nor deleted.
        with Sandbox():
            claim()
            fake = StackFake(policies={s: 'always' for s in mig.SERVICES})
            self.assertTrue(fake.host().resume_source(OWNER)['verified'])
            self.assertEqual(fake.calls('docker', 'start') + fake.calls('docker', 'update'), [])
        with Sandbox():
            claim()
            fake = StackFake(running=False, policies={s: 'no' for s in mig.SERVICES})
            mig.JOURNAL.write_text(json.dumps({'owner': OTHER, 'role': 'target', 'phase': 'started'}))
            fake.host().resume_source(OWNER)
            self.assertTrue(mig.JOURNAL.exists())


class StageVerifyControls(unittest.TestCase):
    """stage-verify (B): what arrived in the staging directory is exactly the backup the manifest describes. Each
    refusal is one change to an otherwise passing staged directory, so the pass control is the same directory untouched."""

    VOLUME, COMPOSE = 'single-node_wazuh_etc', 'compose'

    def staged(self, owner=OWNER, mutate=None):
        """A staged directory as `send` leaves it: a manifest with its checksum, and a tar and a file list per tree."""
        mig.STAGING.mkdir(parents=True)
        trees = []
        for kind, name, tar_name in (('volume', self.VOLUME, 'vol-' + self.VOLUME + '.tar'), ('compose', self.COMPOSE, 'compose.tar')):
            files_name = 'files-' + name + '.json'
            (mig.STAGING / tar_name).write_bytes(b'tar bytes of ' + name.encode())
            (mig.STAGING / files_name).write_text(json.dumps({'a': {'size': 1}}))
            trees.append({'kind': kind, 'name': name, 'tar': tar_name, 'tar_sha256': mig.digest(mig.STAGING / tar_name),
                          'files': files_name, 'files_sha256': mig.digest(mig.STAGING / files_name), 'labels': {}})
        manifest = {'version': 1, 'owner': owner, 'trees': trees}
        if mutate:
            mutate(manifest)
        self.write_manifest(manifest)
        return manifest

    @staticmethod
    def write_manifest(manifest):
        (mig.STAGING / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True))
        (mig.STAGING / 'manifest.sha256').write_text(mig.digest(mig.STAGING / 'manifest.json') + '\n')

    @staticmethod
    def flip(path):
        data = bytearray(path.read_bytes())
        data[0] ^= 0x01
        path.write_bytes(bytes(data))

    def refused(self, text, owner=OWNER):
        with self.assertRaises(mig.Refused) as raised:
            mig.Host(FakeRunner()).stage_verify(owner)
        self.assertIn(text, str(raised.exception))

    def test_a_staged_directory_that_matches_its_manifest_passes(self):
        with Sandbox():
            self.staged()
            self.assertEqual(mig.Host(FakeRunner()).stage_verify(OWNER), {'ok': True, 'trees': 2})

    def test_one_flipped_byte_in_any_staged_tar_or_file_list_is_refused_and_names_the_file(self):
        for name in ('vol-' + StageVerifyControls.VOLUME + '.tar', 'files-' + StageVerifyControls.VOLUME + '.json', 'compose.tar', 'files-compose.json'):
            with self.subTest(name), Sandbox():
                self.staged()
                self.flip(mig.STAGING / name)
                self.refused('a staged file does not match its checksum (' + name + ')')

    def test_a_manifest_that_changed_after_its_checksum_was_written_is_refused(self):
        with Sandbox():
            self.staged()
            path = mig.STAGING / 'manifest.json'
            path.write_text(path.read_text() + ' ')
            self.refused('the staged manifest is missing or does not match its checksum')
        with Sandbox():
            self.staged()
            (mig.STAGING / 'manifest.json').unlink()
            self.refused('the staged manifest is missing or does not match its checksum')

    def test_a_manifest_that_is_consistent_but_not_this_migrations_is_refused(self):
        with Sandbox():
            self.staged(owner=OTHER)
            self.refused('the staged backup does not belong to this migration')
        with Sandbox():
            self.staged()
            self.refused('the staged backup does not belong to this migration', owner=OTHER)
        with Sandbox():
            self.staged(mutate=lambda m: m.update(version=2))
            self.refused('the staged backup does not belong to this migration')

    def test_an_unsafe_name_in_a_consistent_manifest_is_refused(self):
        with Sandbox():
            self.staged(mutate=lambda m: m['trees'][0].update(tar='../escape.tar'))
            self.refused('unsafe name in the staged manifest')
        with Sandbox():
            self.staged(mutate=lambda m: m['trees'][0].update(name='bad/name'))
            self.refused('unsafe volume name in the staged manifest')

    def test_a_file_the_manifest_does_not_list_is_refused(self):
        with Sandbox():
            self.staged()
            (mig.STAGING / 'extra.tar').write_text('x')
            self.refused('the staging directory does not hold exactly the backup')


class RetireSourceControls(unittest.TestCase):
    def stopped(self, policies='no'):
        claim()
        fake = StackFake(running=False, policies={s: policies for s in mig.SERVICES})
        mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'source', 'phase': 'backed-up',
                                           'policies': {s: 'always' for s in mig.SERVICES}}))
        return fake

    def test_retiring_only_verifies_a_stopped_stack_with_policy_no_and_then_writes_the_marker(self):
        with Sandbox():
            claim()
            fake = StackFake(running=True)
            with self.assertRaises(mig.Refused):
                fake.host().finish_source(OWNER, 'b', '4.14.1')
            self.assertFalse(mig.AWAY.exists())
        with Sandbox():
            fake = self.stopped()
            result = fake.host().finish_source(OWNER, 'b', '4.14.1')
            self.assertEqual(result, {'changed': True})
            self.assertEqual(fake.calls('docker', 'update'), [], 'stop-source already set the policies; retiring changes nothing')
            self.assertEqual(json.loads(mig.AWAY.read_text())['target'], 'b')
            self.assertEqual(json.loads(mig.JOURNAL.read_text())['phase'], 'retired')

    def test_retiring_refuses_before_the_marker_when_a_restart_policy_is_not_no(self):
        with Sandbox():
            fake = self.stopped(policies='always')
            with self.assertRaises(mig.Refused):
                fake.host().finish_source(OWNER, 'b', '4.14.1')
            self.assertFalse(mig.AWAY.exists())

    def test_a_journal_that_cannot_be_written_before_the_marker_is_a_failure_before_the_cutover(self):
        # T4 for the journal: the 'retiring' write is the last thing that can fail before the commit point.
        with Sandbox():
            fake = self.stopped()
            with unittest.mock.patch.object(mig.Host, 'journal', side_effect=OSError('disk full')):
                with self.assertRaises(OSError):
                    fake.host().finish_source(OWNER, 'b', '4.14.1')
            self.assertFalse(mig.AWAY.exists(), 'no journal, no marker: nothing may be committed without the journal')

    def test_a_marker_write_that_fails_before_the_rename_leaves_no_marker_and_the_resume_goes_ahead(self):
        with Sandbox():
            fake = self.stopped()
            real = os.replace

            def fail_before(src, dst):
                if Path(dst) == mig.AWAY:
                    raise OSError('injected: before the rename')
                return real(src, dst)
            with unittest.mock.patch.object(mig.os, 'replace', fail_before):
                with self.assertRaises(OSError):
                    fake.host().finish_source(OWNER, 'b', '4.14.1')
            self.assertFalse(mig.AWAY.exists())
            self.assertEqual([p.name for p in mig.ROOT.iterdir() if p.name.startswith('.migrated-away')], [], 'the temp file is removed')
            self.assertTrue(fake.host().resume_source(OWNER)['verified'])
            self.assertEqual(fake.policies(), {s: 'always' for s in mig.SERVICES})

    def test_a_marker_write_that_fails_after_the_rename_is_the_cutover_and_the_resume_refuses(self):
        with Sandbox():
            fake = self.stopped()
            real = os.replace

            def fail_after(src, dst):
                real(src, dst)
                if Path(dst) == mig.AWAY:
                    raise OSError('injected: after the rename')
            with unittest.mock.patch.object(mig.os, 'replace', fail_after):
                result = fake.host().finish_source(OWNER, 'b', '4.14.1')
            self.assertTrue(mig.AWAY.is_file())
            self.assertEqual(result['changed'], True)
            with self.assertRaises(mig.Refused):
                fake.host().resume_source(OWNER)
            self.assertEqual(fake.calls('docker', 'start'), [])

    def test_a_journal_that_fails_after_the_marker_is_a_note_not_a_failure(self):
        # I7, T5: the cutover happened; bookkeeping after it must not make the caller undo it.
        with Sandbox():
            fake = self.stopped()
            real = mig.Host.journal
            calls = []

            def journal(self_, owner, role, phase, policies=None):
                calls.append(phase)
                if phase == 'retired':
                    raise OSError('injected: journal after the cutover')
                return real(self_, owner, role, phase, policies)
            with unittest.mock.patch.object(mig.Host, 'journal', journal):
                result = fake.host().finish_source(OWNER, 'b', '4.14.1')
            self.assertEqual(calls, ['retiring', 'retired'])
            self.assertTrue(mig.AWAY.is_file())
            self.assertEqual(result['changed'], True)
            self.assertIn('journal', result['journal_note'])
            with self.assertRaises(mig.Refused):
                fake.host().resume_source(OWNER)
            self.assertEqual(fake.calls('docker', 'start'), [])

    def test_the_journal_keeps_the_recorded_policies_through_every_phase(self):
        with Sandbox():
            claim()
            host = mig.Host(FakeRunner())
            host.journal(OWNER, 'source', 'stopping', policies={'manager': 'always'})
            for phase in ('stopped', 'backed-up', 'retiring', 'retired'):
                host.journal(OWNER, 'source', phase)
                self.assertEqual(json.loads(mig.JOURNAL.read_text())['policies'], {'manager': 'always'}, phase)
            host.journal(OTHER, 'source', 'stopping')  # another run starts clean
            self.assertNotIn('policies', json.loads(mig.JOURNAL.read_text()))


class StopTargetControls(unittest.TestCase):
    """B's containers: removed, and proven gone, before the source may start (the two must never both run)."""

    def target(self, containers=('single-node-wazuh.manager-1', 'single-node-wazuh.indexer-1'), stuck=()):
        state = {'names': list(containers)}
        calls = []

        def script(argv):
            calls.append(argv)
            if argv[:2] == ['docker', 'ps']:
                assert 'label=com.docker.compose.project=' + mig.PROJECT in argv, 'the listing must be scoped to the compose project'
                return Result(stdout='\n'.join(state['names']) + ('\n' if state['names'] else ''))
            if argv[:3] == ['docker', 'rm', '-f']:
                if argv[3] not in stuck:
                    state['names'].remove(argv[3])
                return None
            return None
        return mig.Host(FakeRunner(script)), state, calls

    def test_the_containers_of_this_run_are_removed_and_none_is_left(self):
        with Sandbox():
            claim()
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'target', 'phase': 'started'}))
            host, state, calls = self.target()
            self.assertEqual(host.stop_target(OWNER), {'stopped': True, 'remaining': []})
            self.assertEqual(state['names'], [])
            self.assertEqual([c[3] for c in calls if c[:3] == ['docker', 'rm', '-f']],
                             ['single-node-wazuh.indexer-1', 'single-node-wazuh.manager-1'])

    def test_a_container_that_will_not_go_is_refused_and_named(self):
        with Sandbox():
            claim()
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'target', 'phase': 'started'}))
            host, state, _ = self.target(stuck=('single-node-wazuh.manager-1',))
            with self.assertRaises(mig.Refused) as raised:
                host.stop_target(OWNER)
            self.assertIn('single-node-wazuh.manager-1', str(raised.exception))
            self.assertNotIn('indexer', str(raised.exception))

    def test_without_a_journal_nothing_was_started_and_a_container_there_is_not_this_runs_to_remove(self):
        with Sandbox():
            claim()
            host, _, calls = self.target(containers=())
            self.assertEqual(host.stop_target(OWNER), {'stopped': True, 'noop': True, 'remaining': []})
            self.assertEqual([c for c in calls if c[:2] == ['docker', 'rm']], [])
        with Sandbox():
            claim()
            host, state, calls = self.target()
            with self.assertRaises(mig.Refused):
                host.stop_target(OWNER)
            self.assertEqual([c for c in calls if c[:2] == ['docker', 'rm']], [])
            self.assertEqual(len(state['names']), 2)

    def test_another_runs_or_another_roles_journal_is_refused(self):
        for item in ({'owner': OTHER, 'role': 'target', 'phase': 'started'}, {'owner': OWNER, 'role': 'source', 'phase': 'stopped'}):
            with self.subTest(item), Sandbox():
                claim()
                mig.JOURNAL.write_text(json.dumps(item))
                host, state, calls = self.target()
                with self.assertRaises(mig.Refused):
                    host.stop_target(OWNER)
                self.assertEqual([c for c in calls if c[:2] == ['docker', 'rm']], [])

    def test_it_needs_the_writer_this_run_holds_and_an_unsafe_name_is_refused(self):
        with Sandbox():
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'target', 'phase': 'started'}))
            host, _, _ = self.target()
            with self.assertRaises(mig.Refused):
                host.stop_target(OWNER)  # no claim
        with Sandbox():
            claim()
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'target', 'phase': 'started'}))
            host, _, calls = self.target(containers=('x; rm -rf /',))
            with self.assertRaises(mig.Refused):
                host.stop_target(OWNER)
            self.assertEqual([c for c in calls if c[:2] == ['docker', 'rm']], [])


class TargetCleanupControls(unittest.TestCase):
    def test_before_the_restore_only_the_staging_directory_goes(self):
        with Sandbox():
            (mig.ROOT / 'writer-active.json').write_text(json.dumps({'owner': OWNER, 'component': 'central', 'mode': 'apply'}))
            mig.STAGING.mkdir()
            (mig.STAGING / 'f').write_text('x')
            runner = FakeRunner()
            mig.Host(runner).cleanup_target(OWNER)
            self.assertFalse(mig.STAGING.exists())
            self.assertEqual(runner.calls, [])

    def test_another_runs_journal_is_refused_and_this_runs_removes_what_it_restored(self):
        with Sandbox():
            (mig.ROOT / 'writer-active.json').write_text(json.dumps({'owner': OWNER, 'component': 'central', 'mode': 'apply'}))
            mig.JOURNAL.write_text(json.dumps({'owner': OTHER, 'role': 'target', 'phase': 'restoring'}))
            host = mig.Host(FakeRunner(target_script()))
            with self.assertRaises(mig.Refused):
                host.cleanup_target(OWNER)
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'target', 'phase': 'restoring'}))
            mig.COMPOSE_ROOT.mkdir(parents=True)
            runner = FakeRunner(target_script(volumes=True))
            mig.Host(runner).cleanup_target(OWNER)
            self.assertFalse(mig.COMPOSE_ROOT.exists())
            self.assertIn(['docker', 'volume', 'rm', '-f', 'single-node_wazuh_etc'], runner.calls)


class VersionAndRescueCleanupControls(unittest.TestCase):
    def test_native_version_reads_exactly_one_release_and_refuses_anything_else(self):
        def info(text):
            return mig.Host(FakeRunner(lambda argv: Result(stdout=text)))
        self.assertEqual(info('WAZUH_VERSION="v4.14.1"\nWAZUH_REVISION="1"\n').native_version(), {'version': '4.14.1'})
        for bad in ('', 'WAZUH_VERSION="v5.0.0"\n', 'WAZUH_VERSION="v4.14.1"\nWAZUH_VERSION="v4.14.2"\n', ' WAZUH_VERSION="v4.14.1"\n'):
            with self.subTest(bad), self.assertRaises(mig.Refused):
                info(bad).native_version()

    def test_a_resumed_source_keeps_no_trace_of_this_run_and_none_of_anothers_is_touched(self):
        with Sandbox():
            claim()
            mine, theirs = mig.ROOT / (mig.OUT_PREFIX + OWNER), mig.ROOT / (mig.OUT_PREFIX + OTHER)
            for d in (mine, theirs):
                d.mkdir()
                (d / 'vol.tar').write_text('x')
            # What stop-source writes: one recorded policy per container (a journal without them is refused, see
            # SourceJournalPoliciesControls).
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'source', 'phase': 'stopped',
                                               'policies': {'manager': 'always', 'indexer': 'always', 'dashboard': 'always'}}))
            fake = StackFake(running=False)
            fake.host().resume_source(OWNER)
            self.assertFalse(mine.exists())
            self.assertTrue(theirs.exists())
            self.assertFalse(mig.JOURNAL.exists())
            # another run's journal is not this run's to delete
            mig.JOURNAL.write_text(json.dumps({'owner': OTHER, 'role': 'source', 'phase': 'stopped'}))
            fake.host().resume_source(OWNER)
            self.assertTrue(mig.JOURNAL.exists())

    def test_a_cleaned_target_has_no_journal_left_to_block_the_next_inspection(self):
        with Sandbox():
            (mig.ROOT / 'writer-active.json').write_text(json.dumps({'owner': OWNER, 'component': 'central', 'mode': 'apply'}))
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'target', 'phase': 'restoring'}))
            mig.Host(FakeRunner(target_script())).cleanup_target(OWNER)
            self.assertFalse(mig.JOURNAL.exists())


class JournalClearControls(unittest.TestCase):
    def test_only_this_runs_journal_is_cleared(self):
        with Sandbox():
            host = mig.Host(FakeRunner())
            mig.JOURNAL.write_text(json.dumps({'owner': OTHER, 'role': 'target', 'phase': 'started'}))
            self.assertEqual(host.clear_journal(OWNER), {'changed': False})
            self.assertTrue(mig.JOURNAL.exists())
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'target', 'phase': 'started'}))
            self.assertEqual(host.clear_journal(OWNER), {'changed': True})
            self.assertFalse(mig.JOURNAL.exists())
            self.assertEqual(host.clear_journal(OWNER), {'changed': False})


class JournalReadControls(unittest.TestCase):
    """A journal that exists but cannot be read is a refusal, never 'no journal' (read as none, resume-source reported a
    verified stack with its restart policies still lost, cleanup-target reported a cleanup that removed nothing, and a
    later phase wrote a journal without the policies). A missing journal is the one legitimate {}."""

    BAD = {
        'truncated JSON': lambda path: path.write_text('{"owner": "' + OWNER + '", "role": "source", "policies": {"manager": "always"'),
        'not JSON at all': lambda path: path.write_text('not json'),
        'a JSON list': lambda path: path.write_text('[1, 2]\n'),
        'a JSON string': lambda path: path.write_text('"text"\n'),
        'a directory (EISDIR)': lambda path: path.mkdir(),
    }

    def test_a_missing_journal_is_the_empty_journal_and_a_readable_one_is_returned(self):
        with Sandbox():
            host = mig.Host(FakeRunner())
            self.assertEqual(host.read_journal(), {})
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'target'}))
            self.assertEqual(host.read_journal(), {'owner': OWNER, 'role': 'target'})

    def test_an_unreadable_journal_is_refused_by_every_action_that_reads_it(self):
        for label, damage in self.BAD.items():
            with self.subTest(label), Sandbox():
                claim()
                damage(mig.JOURNAL)
                for action in ('stop_target', 'cleanup_target', 'clear_journal', 'resume_source'):
                    fake = StackFake(running=False, policies={s: 'no' for s in mig.SERVICES})
                    host = fake.host()
                    with self.assertRaises(mig.Refused, msg=action) as raised:
                        getattr(host, action)(OWNER)
                    self.assertIn('journal', str(raised.exception), action)
                    # Nothing was started, removed or deleted on the way to the refusal.
                    self.assertEqual(fake.calls('docker', 'start') + fake.calls('docker', 'update') + fake.calls('docker', 'rm'), [], action)
                    self.assertTrue(mig.JOURNAL.exists() or mig.JOURNAL.is_symlink(), action)
                host = StackFake(running=True).host()
                with self.assertRaises(mig.Refused):
                    host.journal(OWNER, 'source', 'stopped')

    def test_a_refused_cleanup_removes_nothing_of_the_target(self):
        with Sandbox():
            claim()
            mig.JOURNAL.write_text('not json')
            mig.COMPOSE_ROOT.mkdir(parents=True)
            (mig.COMPOSE_ROOT / 'docker-compose.yml').write_text('x')
            fake = StackFake(running=True)
            with self.assertRaises(mig.Refused):
                fake.host().cleanup_target(OWNER)
            self.assertTrue(mig.COMPOSE_ROOT.exists())
            self.assertEqual(fake.calls('docker', 'rm') + fake.calls('docker', 'volume'), [])

    def test_a_refused_later_phase_does_not_overwrite_the_journal_that_holds_the_policies(self):
        with Sandbox():
            claim()
            mig.JOURNAL.write_text('{"owner": "' + OWNER + '", "role": "source", "policies": {"manager": "always"')
            before = mig.JOURNAL.read_text()
            with self.assertRaises(mig.Refused):
                StackFake(running=True).host().journal(OWNER, 'source', 'stopped')
            self.assertEqual(mig.JOURNAL.read_text(), before)

    def test_the_cutover_survives_a_journal_that_cannot_be_updated_afterwards(self):
        # finish-source already treats a journal failure after the marker as a note: the new refusal keeps that.
        with Sandbox():
            claim()
            fake = StackFake(running=False, policies={s: 'no' for s in mig.SERVICES})
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'source', 'phase': 'backed-up', 'policies': {}}))
            host = fake.host()
            real = host.read_journal
            calls = {'n': 0}

            def flaky():
                calls['n'] += 1
                if calls['n'] > 1:
                    raise mig.Refused('the journal is not valid JSON')
                return real()
            host.read_journal = flaky
            result = host.finish_source(OWNER, 'tgt-b', '4.14.1')
            self.assertEqual(result['changed'], True)
            self.assertTrue(mig.AWAY.exists())


class HealthWaitControls(unittest.TestCase):
    """kjelly/pilot#579: every wait of this helper for the indexer (or the manager) is the shared progress-based wait.

    Ready means at least yellow, not an HTTP 200. The deadline moves forward only while the shards show progress, fails after
    HEALTH_STALL_SECONDS without it and ends at HEALTH_CEILING_SECONDS. The clock is simulated (Sandbox.clock); the cluster
    health bodies are of the documented shape, not target captures. Each refusal has a passing twin.
    """

    def stopped(self, **kwargs):
        return ResumeSourceControls.stopped(self, **kwargs)

    def moving(self, sandbox, until, every=300, start=100):
        """A health script: red with the unassigned shards going down every `every` seconds, yellow from `until` on."""
        clock = sandbox.clock

        def script(n):
            if clock.now >= until:
                return 200, health_body('yellow', 90.0, 0, 0, 2)
            return 200, health_body('red', 50.0, 0, 0, start - int(clock.now // every))
        return script

    def test_http_200_with_a_red_cluster_is_not_ready_but_yellow_and_green_are(self):
        for status in ('yellow', 'green'):
            with self.subTest(status), Sandbox():
                fake, out = self.stopped(health_status=status)
                self.assertTrue(fake.host().resume_source(OWNER)['verified'])
        with Sandbox():
            fake, out = self.stopped(health_status='red')
            with self.assertRaises(mig.Refused) as raised:
                fake.host().resume_source(OWNER)
            self.assertEqual(str(raised.exception),
                             'indexer readiness wait timed out after 1200 seconds (stalled); '
                             'shards red 75.0% init=0 reloc=0 unassigned=3; last probe: the indexer is not at least yellow')
            self.assertTrue(mig.JOURNAL.exists() and out.exists(), 'an indexer that is not ready keeps the journal and the cold backup')

    def test_a_200_that_is_not_the_documented_shape_or_has_an_unknown_status_is_not_ready(self):
        for what, answer in {'an empty object': (200, '{}'), 'not JSON': (200, 'Open sesame'), 'a status that is not one of the three': (200, health_body('purple')),
                             'a count that is a bool': (200, health_body(unassigned=True)), 'a negative count': (200, health_body(initializing=-1)),
                             'a percent over 100': (200, health_body(percent=100.5)),
                             'a 503': (503, 'OpenSearch Security not initialized.'), 'a 408': (408, health_body('yellow'))}.items():
            with self.subTest(what), Sandbox():
                fake, _ = self.stopped(health_script=lambda n, answer=answer: answer)
                with self.assertRaises(mig.Refused) as raised:
                    fake.host().resume_source(OWNER)
                self.assertIn('indexer readiness wait timed out after 1200 seconds (stalled); shards unknown', str(raised.exception))

    def test_a_cluster_that_keeps_assigning_shards_is_waited_for_far_past_the_former_ten_minutes(self):
        with Sandbox() as sandbox:
            fake, out = self.stopped(health_script=lambda n: None)
            fake.health_script = self.moving(sandbox, until=2000)
            result = fake.host().resume_source(OWNER)
            self.assertTrue(result['verified'])
            self.assertTrue(2000 <= sandbox.clock.now < 2000 + mig.HEALTH_POLL_SECONDS + 1, sandbox.clock.now)
            self.assertFalse(mig.JOURNAL.exists())

    def test_the_same_cluster_whose_shards_stopped_moving_fails_at_the_stall_window_after_its_last_progress(self):
        with Sandbox() as sandbox:
            fake, out = self.stopped()
            clock = sandbox.clock

            def stuck_after_1500(n):
                moved = min(clock.now, 1500)
                return 200, health_body('red', 50.0, 0, 0, 100 - int(moved // 300))
            fake.health_script = stuck_after_1500
            with self.assertRaises(mig.Refused) as raised:
                fake.host().resume_source(OWNER)
            self.assertTrue(str(raised.exception).startswith('indexer readiness wait timed out after 2700 seconds (stalled); '
                                                              'shards red 50.0% init=0 reloc=0 unassigned=95;'), str(raised.exception))
            self.assertEqual(clock.now, 2700)
            self.assertTrue(mig.JOURNAL.exists() and out.exists())

    def test_progress_that_never_ends_stops_at_the_ceiling_and_a_cluster_that_turns_yellow_before_it_passes(self):
        for turns_yellow, passes in ((None, False), (3500, True)):
            with self.subTest(turns_yellow=turns_yellow), Sandbox() as sandbox:
                fake, out = self.stopped()
                clock = sandbox.clock

                def forever(n):
                    if turns_yellow is not None and clock.now >= turns_yellow:
                        return 200, health_body('yellow', 90.0, 0, 0, 2)
                    return 200, health_body('red', 50.0, 0, 0, 10 ** 9 - int(clock.now // 60))
                fake.health_script = forever
                if passes:
                    self.assertTrue(fake.host().resume_source(OWNER)['verified'])
                    self.assertTrue(3500 <= clock.now < 3510, clock.now)
                else:
                    with self.assertRaises(mig.Refused) as raised:
                        fake.host().resume_source(OWNER)
                    self.assertTrue(str(raised.exception).startswith('indexer readiness wait timed out after 3600 seconds (ceiling); shards red 50.0%'),
                                    str(raised.exception))
                    self.assertEqual(clock.now, mig.HEALTH_CEILING_SECONDS)

    def test_the_check_after_the_restart_requires_at_least_yellow_too(self):
        # The wait passes (the first GET is yellow); the one-shot check after the policies are restored reads the cluster again.
        with Sandbox():
            fake, out = self.stopped(health_script=lambda n: (200, health_body('yellow') if n == 1 else health_body('red')))
            with self.assertRaises(mig.Refused) as raised:
                fake.host().resume_source(OWNER)
            self.assertEqual(str(raised.exception), 'the indexer is not at least yellow')
            self.assertTrue(mig.JOURNAL.exists() and out.exists())
        with Sandbox():  # the passing twin: still yellow, and a 200 that carries green passes as well
            fake, out = self.stopped(health_script=lambda n: (200, health_body('yellow' if n == 1 else 'green')))
            self.assertTrue(fake.host().resume_source(OWNER)['verified'])

    def test_the_manager_wait_has_no_shards_to_show_so_its_bound_is_the_stall_window(self):
        with Sandbox() as sandbox:
            fake, out = self.stopped(manager_answers=False)
            with self.assertRaises(mig.Refused) as raised:
                fake.host().resume_source(OWNER)
            self.assertEqual(str(raised.exception), 'manager answer wait timed out after 1200 seconds (stalled); shards unknown; '
                                                    'last probe: operation failed: docker rc=1')
            self.assertEqual(sandbox.clock.now, 1200 + 0, 'the indexer answered at once, so the whole 1200 s are the manager wait')
        with Sandbox() as sandbox:  # the twin: the manager answers late but inside the window
            fake, out = self.stopped()
            real = fake.script

            def late(argv):
                if argv[:2] == ['docker', 'exec'] and argv[2] == mig.CONTAINERS['manager'] and sandbox.clock.now < 1100:
                    return Result(returncode=1)
                return real(argv)
            fake.runner.script = late
            self.assertTrue(fake.host().resume_source(OWNER)['verified'])
            self.assertTrue(1100 <= sandbox.clock.now < 1105, sandbox.clock.now)

    def started(self, sandbox, script):
        claim()
        fake = StackFake(health_script=script, policies={s: 'always' for s in mig.SERVICES})
        working = mig.COMPOSE_ROOT / 'wazuh-docker-4.14.1' / 'single-node'
        mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'target', 'phase': 'restored'}))
        return fake, str(working), [str(working / 'docker-compose.yml')]

    def test_start_target_waits_past_the_former_900_seconds_while_the_shards_move(self):
        with Sandbox() as sandbox:
            fake, working, files = self.started(sandbox, None)
            fake.health_script = self.moving(sandbox, until=1500)
            self.assertEqual(fake.host().start_target(OWNER, working, files), {'changed': True})
            self.assertTrue(1500 <= sandbox.clock.now < 1505, sandbox.clock.now)
            self.assertEqual(json.loads(mig.JOURNAL.read_text())['phase'], 'started')

    def test_start_target_gives_up_when_the_shards_do_not_move_and_still_needs_every_container_and_the_manager(self):
        with Sandbox() as sandbox:
            fake, working, files = self.started(sandbox, lambda n: (200, health_body('red', 50.0, 0, 0, 40)))
            with self.assertRaises(mig.Refused) as raised:
                fake.host().start_target(OWNER, working, files)
            self.assertEqual(str(raised.exception), 'restored stack start wait timed out after 1200 seconds (stalled); '
                                                    'shards red 50.0% init=0 reloc=0 unassigned=40; last probe: the indexer is not at least yellow')
            self.assertEqual(json.loads(mig.JOURNAL.read_text())['phase'], 'restored', 'a stack that did not start is not journaled as started')
        for what in ('a container that is not running', 'a manager that does not answer'):
            with self.subTest(what), Sandbox() as sandbox:
                fake, working, files = self.started(sandbox, lambda n: (200, health_body('yellow')))
                if what.startswith('a container'):
                    fake.state['dashboard']['running'] = False
                else:
                    fake.manager_answers = False
                with self.assertRaises(mig.Refused) as raised:
                    fake.host().start_target(OWNER, working, files)
                self.assertIn('restored stack start wait timed out after 1200 seconds (stalled); shards yellow 75.0%', str(raised.exception))
                self.assertEqual(json.loads(mig.JOURNAL.read_text())['phase'], 'restored')
        with Sandbox() as sandbox:  # the passing twin
            fake, working, files = self.started(sandbox, lambda n: (200, health_body('green', 100.0, 0, 0, 0)))
            self.assertEqual(fake.host().start_target(OWNER, working, files), {'changed': True})
            self.assertEqual(sandbox.clock.now, 0, 'a stack that is up at once is not waited for')

    def test_a_cluster_that_is_ready_at_once_is_not_asked_a_second_time_by_the_wait(self):
        with Sandbox():
            fake, _ = self.stopped()
            fake.host().resume_source(OWNER)
            self.assertEqual(fake.health_gets, 2, 'one GET for the wait (probe and sample are the same read) and one for the final check')


class RefusalTextControls(unittest.TestCase):
    def test_a_failed_tool_never_puts_its_output_into_the_refusal(self):
        secret = 'hunter2-should-never-appear'
        real = mig.Runner()
        with unittest.mock.patch.object(mig.subprocess, 'run', return_value=Result(2, secret, secret)):
            with self.assertRaises(mig.Refused) as raised:
                real.run(['docker', 'info'])
        self.assertNotIn(secret, str(raised.exception))
        self.assertNotIn(secret, json.dumps(mig.typed_error('refused', raised.exception)))

    def test_owner_must_be_32_hex_characters(self):
        for bad in ('', 'x', 'A' * 32, 'a' * 31):
            with self.assertRaises(mig.Refused):
                mig.Host.check_owner(bad)
        mig.Host.check_owner(OWNER)


if __name__ == '__main__':
    unittest.main()
