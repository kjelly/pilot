"""Unit controls for playbooks/apply/files/wazuh-manager-migrate.py (pilot hotfix wazuh-manager-migrate).

Every refusal has a passing twin: a control that only ever sees the refusing input proves nothing about the
matcher. The file-level manifest and the tar round trip run on real files with the real tar; the docker
boundary is a scripted fake (the shapes it returns are the ones the helper's own parsers were written for:
`docker inspect` JSON, `agent_control -l` lines, the indexer's `_count` JSON).
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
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
OTHER = 'b2' * 16
SHA = 'c0' * 32
PUB = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholder12 ' + mig.KEY_MARK + '-' + OWNER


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


class Sandbox:
    """Redirect every absolute path the helper owns into a temp directory, and make root-only checks pass."""
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='migrate-test-'))
        self.patches = []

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
        patcher = unittest.mock.patch.object(mig.time, 'sleep', lambda s: None)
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
    def inspect(self, **kwargs):
        host = mig.Host(FakeRunner(inventory_script(**kwargs)))
        with unittest.mock.patch.object(mig.Host, 'free_bytes', staticmethod(lambda p: 10 ** 12)), \
                unittest.mock.patch.object(mig.Host, 'route_source', staticmethod(lambda d: '10.0.0.5')):
            return host.inspect_source('10.0.0.9')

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


class StopAndRetireControls(unittest.TestCase):
    def source(self, counts, running=True, restart='always'):
        seq = iter(counts)
        last = {'v': counts[-1]}

        def extra(argv):
            if argv[:2] == ['docker', 'exec'] and 'curl' in argv:
                url = argv[-1]
                if url.endswith('/wazuh-alerts-*/_count'):
                    try:
                        last['v'] = next(seq)
                    except StopIteration:
                        pass
                    return Result(stdout='{"count": ' + str(last['v']) + '}\n200')
                if '_cat/indices' in url:
                    return Result(stdout='[{"index":"wazuh-alerts-4.x-2026.12.07","health":"green","docs.count":"7"}]\n200')
                return Result(stdout='200')
            return None
        runner = FakeRunner(inventory_script(running=(running,) * 3, restart=restart, agents=AGENTS, extra=extra))
        return mig.Host(runner), runner

    def claim(self):
        (mig.ROOT / 'writer-active.json').write_text(json.dumps({'owner': OWNER, 'component': 'central', 'mode': 'apply'}))

    def test_the_manager_and_dashboard_stop_before_the_indexer_and_the_count_is_taken_between(self):
        with Sandbox():
            self.claim()
            host, runner = self.source([5, 7, 7, 7])
            with unittest.mock.patch.object(mig.Host, 'containers', side_effect=self.containers_after_stop(runner)):
                state = host.stop_source(OWNER)
            stops = [c[-1] for c in runner.calls if c[:2] == ['docker', 'stop']]
            self.assertEqual(stops, [mig.CONTAINERS['manager'], mig.CONTAINERS['dashboard'], mig.CONTAINERS['indexer']])
            self.assertEqual(state['alerts_docs'], 7)
            self.assertEqual(state['agent_count'], 3)
            self.assertEqual(state['active_agent_ids'], ['001'])

    @staticmethod
    def containers_after_stop(runner):
        def containers(self_or_none=None):
            stopped = {c[-1] for c in runner.calls if c[:2] == ['docker', 'stop']}
            return {s: {'State': {'Running': mig.CONTAINERS[s] not in stopped}} for s in mig.SERVICES}
        return lambda *a, **k: containers()

    def test_a_count_that_never_settles_refuses_before_the_indexer_is_stopped(self):
        with Sandbox():
            self.claim()
            host, runner = self.source(list(range(1, 100)))
            with unittest.mock.patch.object(mig.Host, 'containers', side_effect=self.containers_after_stop(runner)):
                with self.assertRaises(mig.Refused):
                    host.stop_source(OWNER)
            self.assertNotIn(mig.CONTAINERS['indexer'], [c[-1] for c in runner.calls if c[:2] == ['docker', 'stop']])

    def test_stopping_needs_the_writer_this_run_holds(self):
        with Sandbox():
            host, runner = self.source([1])
            with self.assertRaises(mig.Refused):
                host.stop_source(OWNER)
            (mig.ROOT / 'writer-active.json').write_text(json.dumps({'owner': OTHER, 'component': 'central', 'mode': 'apply'}))
            with self.assertRaises(mig.Refused):
                host.stop_source(OWNER)
            self.assertEqual([c for c in runner.calls if c[:2] == ['docker', 'stop']], [])

    def test_retiring_sets_restart_no_on_all_three_and_writes_the_marker_only_when_they_are_stopped(self):
        with Sandbox():
            self.claim()
            host, runner = self.source([1], running=True)
            with self.assertRaises(mig.Refused):
                host.finish_source(OWNER, 'b', '4.14.1')
            self.assertFalse(mig.AWAY.exists())
            host, runner = self.source([1], running=False, restart='no')
            host.finish_source(OWNER, 'b', '4.14.1')
            updates = [c[-1] for c in runner.calls if c[:3] == ['docker', 'update', '--restart=no']]
            self.assertEqual(sorted(updates), sorted(mig.CONTAINERS.values()))
            self.assertEqual(json.loads(mig.AWAY.read_text())['target'], 'b')

    def test_retiring_refuses_when_a_restart_policy_did_not_change(self):
        with Sandbox():
            self.claim()
            host, _ = self.source([1], running=False, restart='always')
            with self.assertRaises(mig.Refused):
                host.finish_source(OWNER, 'b', '4.14.1')
            self.assertFalse(mig.AWAY.exists())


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
            (mig.ROOT / 'writer-active.json').write_text(json.dumps({'owner': OWNER, 'component': 'central', 'mode': 'apply'}))
            mine, theirs = mig.ROOT / (mig.OUT_PREFIX + OWNER), mig.ROOT / (mig.OUT_PREFIX + OTHER)
            for d in (mine, theirs):
                d.mkdir()
                (d / 'vol.tar').write_text('x')
            mig.JOURNAL.write_text(json.dumps({'owner': OWNER, 'role': 'source', 'phase': 'stopped'}))
            host = mig.Host(FakeRunner(inventory_script(running=(False, False, False))))
            with unittest.mock.patch.object(mig.Host, 'wait_indexer', lambda self, seconds=0: None):
                host.resume_source(OWNER)
            self.assertFalse(mine.exists())
            self.assertTrue(theirs.exists())
            self.assertFalse(mig.JOURNAL.exists())
            # another run's journal is not this run's to delete
            mig.JOURNAL.write_text(json.dumps({'owner': OTHER, 'role': 'source', 'phase': 'stopped'}))
            with unittest.mock.patch.object(mig.Host, 'wait_indexer', lambda self, seconds=0: None):
                host.resume_source(OWNER)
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
