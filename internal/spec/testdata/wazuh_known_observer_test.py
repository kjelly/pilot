"""Known source observers of a central Wazuh transaction (kjelly/pilot#559).

log-shipping's pilot-promtail bind-mounts the Wazuh logs volume read-only and tails alerts/alerts.json, so it is a host
process that holds a Wazuh producer source FD: before this change source admission refused it (and so did the preview) and
`pilot hotfix wazuh-manager-upgrade` could not run on a host that ships Wazuh alerts to Loki. The coordinator now carries one
built-in registry (KNOWN_OBSERVERS), admits a container only after verifying its identity every time, stops it before the stack
and restarts the SAME container in every terminal path.

What is real here: the coordinator (its source_users runs for real against a modeled /proc tree), the private journal, the host
writer, the tar backup and restore, the reader admission. What is modeled: the docker daemon (ps, inspect, stop, start) and /proc.
The docker answers and the process/mount shape come from the 2026-12-10 target capture (native-captures/docker-*.pilot-promtail.*,
proc-promtail-init.*); test_the_docker_model_answers_the_captured_filters and the captured-proc tests tie the model to them.
These controls do not certify Docker, cgroups or a VM: the candidate target run does.
"""
import wazuh_hermetic  # noqa: F401  (tripwire first: no harness may touch real host state)
import ast
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
import wazuh_models
import wazuh_reader_model as model
import wazuh_transaction_test as existing

w = existing.w
REPO = existing.REPO
COORDINATOR = REPO / 'playbooks/apply/files/wazuh-transaction.py'
INSPECT = 'docker-inspect.pilot-promtail.running.ubuntu2404.json'
CAPTURED = json.loads(wazuh_models.capture(INSPECT))
ID = CAPTURED['Id']
DECOY_ID = 'f' * 64
SCOPE = '0::/system.slice/docker-%s.scope\n'
UNOWNED = 'unowned process retains a Wazuh producer source FD'
IDENTITY = 'known source observer does not match its registered identity'
FD = 'known source observer holds a writable or opaque source FD or one on a writable mount'
COMMITTED = 'central upgrade committed but a known source observer it stopped did not restart; journal retained'
RECOVERED = 'central upgrade failed and was recovered, but a known source observer it stopped did not restart; journal retained'
FAILED = 'central upgrade failed; previous images, data and availability recovered'
O_PATH = 0o10000000


class Crash(BaseException):
    """A coordinator killed mid-transaction: not an Exception, so no failure handler of the coordinator runs."""


class ObserverDocker(existing.Commands):
    """The docker daemon as the coordinator sees the observer (ps filters, inspect, stop, start) plus the native agent model.

    containers maps an id to its `docker inspect` document. A stopped container's init process is gone from /proc (the
    kernel removes it); a started one gets a new pid and a new modeled process. Knobs are named for the fault they model.
    """
    def __init__(self, central):
        super().__init__()
        self.agent_release = '4.14.1'
        self.central = central
        self.containers = {}
        self.events = []
        self.inspections = 0
        self.after_inspect = None
        self.after_stop = None
        self.crash_on_stop = False
        self.refuse_start = False
        self.stop_does_nothing = False
        self.stop_keeps_process = False
        self.start_stays_down = False

    def run(self, argv, **kwargs):
        argv = [str(value) for value in argv]
        if argv[:2] == ['docker', 'ps'] and '--filter' in argv:
            self.calls.append(argv)
            kind, _, value = argv[argv.index('--filter') + 1].partition('=')
            ids = [identity for identity, document in self.containers.items()
                   if (kind == 'name' and re.search(value, document['Name'])) or (kind == 'id' and identity.startswith(value))]
            return subprocess.CompletedProcess(argv, 0, ''.join(identity + '\n' for identity in ids), '')
        if argv[:2] == ['docker', 'stop']:
            self.calls.append(argv)
            self.events.append(('docker', 'stop', argv[-1], self.central.path.exists()))
            if self.crash_on_stop:
                raise Crash()
            document = self.containers[argv[-1]]
            if not self.stop_does_nothing and document['State']['Running']:
                self.central.halt(document, keep_process=self.stop_keeps_process)
            if self.after_stop:
                self.after_stop(self)
            return subprocess.CompletedProcess(argv, 0, argv[-1] + '\n', '')
        if argv[:2] == ['docker', 'start']:
            self.calls.append(argv)
            self.events.append(('docker', 'start', argv[-1], self.central.path.exists()))
            if self.refuse_start:
                raise w.Refused('operation failed: start known source observer rc=1')
            document = self.containers[argv[-1]]
            if not document['State']['Running'] and not self.start_stays_down:
                self.central.boot(document)
            return subprocess.CompletedProcess(argv, 0, argv[-1] + '\n', '')
        return super().run(argv, **kwargs)

    def json(self, argv, **kwargs):
        argv = [str(value) for value in argv]
        if argv[:2] == ['docker', 'inspect'] and argv[2] in self.containers:
            self.calls.append(argv)
            self.inspections += 1
            answer = copy.deepcopy(self.containers[argv[2]])
            if self.after_inspect:
                self.after_inspect(self.containers[argv[2]], self.inspections)
            return [answer]
        return super().json(argv, **kwargs)

    def stops(self):
        return [event for event in self.events if event[:2] == ('docker', 'stop')]

    def starts(self):
        return [event for event in self.events if event[:2] == ('docker', 'start')]

    def mutations(self):
        return [argv for argv in self.calls if argv[:2] in (['docker', 'stop'], ['docker', 'start'], ['docker', 'compose'], ['docker', 'pull'])]

    def observer_commands(self):
        return [argv for argv in self.calls if argv[:2] in (['docker', 'stop'], ['docker', 'start'])]


class ObserverCentral(existing.FakeCentral):
    """FakeCentral whose reader runs the REAL source_users against a modeled /proc, with the modeled docker above.

    FakeCentral stubs source_users (no host to scan); here every process in the modeled /proc is scanned by the production
    code, and the central stack's own paths include a real alerts/alerts.json under the volume.
    """
    PID = 4242

    def __init__(self, workspace, **kwargs):
        super().__init__(workspace, **kwargs)
        (self.volume / 'alerts').mkdir()
        (self.volume / 'alerts/alerts.json').write_text('{"agent":{"name":"a"}}\n')
        self.logs = w.canonical(self.volume)
        self.proc = workspace / 'proc'
        self.proc.mkdir()
        model.proc_root(self.proc, self.logs)
        self.docker = ObserverDocker(self)
        self.r = self.command = self.docker
        self.events = self.docker.events
        self.hooks = {}
        self.process_args = {}
        self.stale = False
        self.next_pid = self.PID + 1000
        self.reader = self.make_reader()

    def make_reader(self, checker_hash='', request=None, ack=False):
        reader = w.Central.make_reader(self, checker_hash, request, ack)
        reader.source = lambda state: str(self.volume)
        reader.observe = lambda loaded=True: {
            'schema': 2, 'mode_candidate': 'never', 'files': {}, 'profile': None, 'pid': 0,
            'resources': [], 'authorization': 'UNVALIDATED_OBSERVATIONS'}
        if hasattr(self, 'proc'):
            reader.PROC = self.proc
        return reader

    def hook(self, key):
        """Run (once) what a test registered for an event key: ('journal', phase) after that write, ('compose', verb) after it."""
        action = self.hooks.pop(key, None)
        if action:
            action()

    def write(self, item, phase):
        self.events.append(('journal', phase, tuple(entry['state'] for entry in item.get('observers', ()))))
        super().write(item, phase)
        self.hook(('journal', phase))

    def compose_run(self, item, *args, **kwargs):
        self.events.append(('compose', args[0]))
        result = super().compose_run(item, *args, **kwargs)
        self.hook(('compose', args[0]))
        return result

    def restore(self, *args, **kwargs):
        self.events.append(('restore',))
        return super().restore(*args, **kwargs)

    def add_observer(self, running=True, edit=None, identity=ID, **process):
        """A pilot-promtail container shaped like the capture, its logs mount rewritten to this volume."""
        document = copy.deepcopy(CAPTURED)
        document['Id'] = identity
        for mount in document['Mounts']:
            if mount['Destination'].endswith('_data'):
                mount['Source'] = mount['Destination'] = str(self.logs)
        document['State'].update(Pid=self.PID if running else 0, Running=running, Status='running' if running else 'exited')
        if edit:
            edit(document)
        self.docker.containers[document['Id']] = document
        if document['State']['Running']:
            self.spawn(document, **process)
        return document

    def spawn(self, document, **overrides):
        args = dict(exe='/usr/bin/promtail', cgroup=SCOPE % document['Id'], flags='02100000',
                    mount={'id': '661', 'options': 'ro,relatime'})
        args.update(self.process_args)
        args.update(overrides)
        if self.stale and 'root' not in args:
            old = self.proc.parent / 'old-tree'
            old.mkdir(exist_ok=True)
            tree = self.proc.parent / ('stale-root-%d' % document['State']['Pid'])
            link = tree / str(self.logs).lstrip('/')
            link.parent.mkdir(parents=True, exist_ok=True)
            if not link.is_symlink():
                link.symlink_to(old)
            args['root'] = str(tree)
        model.process(self.proc, str(self.logs), document['State']['Pid'], **args)

    def halt(self, document, keep_process=False):
        if not keep_process:
            shutil.rmtree(self.proc / str(document['State']['Pid']), ignore_errors=True)
        document['State'].update(Running=False, Pid=0, Status='exited')

    def boot(self, document):
        self.next_pid += 1
        document['State'].update(Running=True, Pid=self.next_pid, Status='running', StartedAt='2026-12-10T11:00:00.000000001Z')
        self.spawn(document)

    def process(self, pid, exe, cgroup='0::/user.slice/user-1000.slice/session-3.scope\n', **kwargs):
        """Another process holding the alerts file open (a host `tail -F`, a `docker exec` shell, ...)."""
        model.process(self.proc, str(self.logs), pid, exe=exe, cgroup=cgroup, **kwargs)

    def run_transaction(self, **kwargs):
        return self.execute('4.14.9', upgrade=True, **kwargs)

    def journal(self):
        return self.active()

    def manifest(self):
        paths = list(self.root.glob('central-*/manifest.json'))
        return json.loads(paths[0].read_text()) if paths else None


class Base(unittest.TestCase):
    def central(self, fail=False, **kwargs):
        # A committed upgrade keeps the data the oracle captured; a failing one must have changed it (and restore it).
        kwargs.setdefault('migrate', fail)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return ObserverCentral(Path(temporary.name), fail=fail, **kwargs)

    def assertRefusedWith(self, text, call, *args, **kwargs):
        with self.assertRaises(w.Refused) as caught:
            call(*args, **kwargs)
        self.assertEqual(str(caught.exception), text)
        return caught.exception

    def assertNothingChanged(self, central):
        """A refusal at admission touched nothing: no stop, no start, no compose, no journal, no pull."""
        self.assertEqual(central.docker.mutations(), [])
        self.assertEqual(central.calls, [])
        self.assertFalse(central.path.exists())
        self.assertEqual(list(central.root.glob('central-*')), [])
        self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')


class AdmissionTests(Base):
    """PASS cases: what a verified observer may do, and that nothing else changes."""

    def test_a_verified_observer_holding_the_alerts_file_is_admitted_and_the_preview_changes_nothing(self):
        central = self.central()
        central.add_observer()
        result = central.run_transaction(preview=True)
        self.assertTrue(result['planned_upgrade'])
        self.assertNothingChanged(central)
        # The admission really looked at the container (the case is not vacuous): the anchored name lookup and one inspect by id.
        self.assertIn(['docker', 'ps', '-aq', '--no-trunc', '--filter', 'name=^/?pilot-promtail$'], central.docker.calls)
        self.assertIn(['docker', 'inspect', ID], central.docker.calls)
        self.assertEqual(central.docker.inspections, 2)  # once to admit, once after the FD scan

    def test_without_a_pilot_promtail_container_nothing_differs_from_a_host_without_one(self):
        central = self.central()
        central.add_observer(running=False)
        del central.docker.containers[ID]
        result = central.run_transaction()
        self.assertTrue(result['changed'])
        self.assertEqual(central.docker.observer_commands(), [])
        self.assertNotIn('observers', central.manifest())
        self.assertEqual(central.docker.inspections, 0)
        self.assertEqual([call[:5] for call in central.docker.calls if call[:2] == ['docker', 'ps']],
                         [['docker', 'ps', '-aq', '--no-trunc', '--filter']])

    def test_an_observer_that_is_not_running_is_recorded_and_never_started(self):
        central = self.central()
        central.add_observer(running=False)
        central.run_transaction()
        self.assertEqual(central.docker.stops(), [])
        self.assertEqual(central.docker.starts(), [])
        self.assertEqual([entry['state'] for entry in central.manifest()['observers']], ['not-running'])
        self.assertFalse(central.path.exists())

    def test_a_same_named_container_that_mounts_none_of_the_stack_is_ignored(self):
        central = self.central()
        central.add_observer(running=False, edit=lambda document: document['Mounts'].pop())
        central.run_transaction()
        self.assertNotIn('observers', central.manifest())
        self.assertEqual(central.docker.observer_commands(), [])
        # If such a container does hold a source FD it is the original unowned refusal, not an admission.
        other = self.central()
        other.add_observer(edit=lambda document: document['Mounts'].pop())
        self.assertRefusedWith(UNOWNED, other.run_transaction, preview=True)
        self.assertNothingChanged(other)

    def test_the_image_may_carry_a_tag_a_digest_or_neither(self):
        digest = '@sha256:' + 'c' * 64
        for image in ('grafana/promtail:2.9.8', 'grafana/promtail', 'grafana/promtail:2.9.8' + digest, 'grafana/promtail' + digest):
            with self.subTest(image=image):
                central = self.central()
                central.add_observer(edit=lambda document: document['Config'].update(Image=image))
                self.assertTrue(central.run_transaction(preview=True)['planned_upgrade'])

    def test_every_reader_mode_hands_the_admitted_observers_to_the_scan(self):
        """admit() passes the same verified list from its two call sites (mode never end to end above); here the
        disabled and enabled shapes: a rsyslogd that holds nothing (disabled) or the alerts file (enabled) beside the observer."""
        for label, reader_fds, reader_opened in (('never', False, None), ('disabled', False, False), ('enabled', True, True)):
            with self.subTest(mode=label):
                central = self.central()
                central.add_observer()
                if reader_opened is not None:
                    model.process(central.proc, str(central.logs), 3000, opened=reader_opened)
                state = {'images': {}, 'paths': [str(central.volume)]}
                entries = [{'name': 'pilot-promtail', 'id': ID, 'pid': central.PID, 'state': 'admitted'}]
                central.reader.source_users(state, str(central.logs), 3000 if reader_opened is not None else None,
                                            reader_fds=reader_fds, observers=entries)
                with self.assertRaisesRegex(w.Refused, UNOWNED):
                    central.reader.source_users(state, str(central.logs), 3000 if reader_opened is not None else None,
                                                reader_fds=reader_fds)

    def test_the_captured_process_passes_and_each_captured_field_it_is_judged_by_triggers(self):
        """observer_reads on the verbatim 2026-12-10 capture (init pid, cgroup, FD flags 02100000, the in-process mountinfo row):
        read-only on a read-only mount passes; the same row read-write, a read-write FD and an O_PATH FD refuse."""
        sections = {}
        name = None
        for line in wazuh_models.capture('proc-promtail-init.alerts-fd.ubuntu2404.txt').splitlines():
            if line.startswith('### '):
                name = line[4:]
                sections[name] = []
            elif name and not line.startswith('#'):
                sections[name].append(line)
        exe, cgroup, fdinfo, row = sections['exe'][0], '\n'.join(sections['cgroup']) + '\n', sections['fdinfo'], sections['mountinfo'][0]
        flags = int(next(line.split(':', 1)[1] for line in fdinfo if line.startswith('flags')), 8)
        mount = int(next(line.split(':', 1)[1] for line in fdinfo if line.startswith('mnt_id')))
        self.assertEqual((flags & os.O_ACCMODE, flags & O_PATH), (os.O_RDONLY, 0))
        pid = CAPTURED['State']['Pid']
        entry = [{'name': 'pilot-promtail', 'id': ID, 'pid': pid, 'state': 'admitted'}]
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            (proc / str(pid)).mkdir()
            def judged(mountinfo=row, flag=flags, executable=exe, scope=cgroup, observers=entry, process=pid):
                (proc / str(pid)).joinpath('mountinfo').write_text(mountinfo + '\n')
                return w.observer_reads(proc, process, observers, executable, scope, [{'mount': mount, 'flags': flag}])
            self.assertTrue(judged())
            self.assertRefusedWith(FD, judged, mountinfo=row.replace(' ro,relatime ', ' rw,relatime '))
            self.assertRefusedWith(FD, judged, flag=0o2100002)
            self.assertRefusedWith(FD, judged, flag=flags | O_PATH)
            # Not the init pid, another executable, another container's cgroup: not an observer (the caller refuses as unowned).
            self.assertFalse(judged(process=pid + 1))
            self.assertFalse(judged(executable='/usr/bin/tail'))
            self.assertFalse(judged(scope=SCOPE % ('b' * 64)))
            self.assertFalse(judged(observers=[]))
            self.assertFalse(judged(observers=[dict(entry[0], state='not-running')]))

    def test_the_docker_model_answers_the_captured_filters(self):
        """The model's `docker ps --filter` is held to the capture (anchored name matches exactly one; the unanchored name also
        matches the decoy), and the volume filter (which does NOT list promtail) is what the coordinator's own listings rely on."""
        central = self.central()
        central.add_observer()
        decoy = copy.deepcopy(CAPTURED)
        decoy.update(Name='/pilot-promtail2', Id=DECOY_ID)
        central.docker.containers[DECOY_ID] = decoy
        capture = {}
        key = None
        for line in wazuh_models.capture('docker-ps-name-filter.pilot-promtail.ubuntu2404.txt').splitlines():
            if line.startswith('filter '):
                key = line[len('filter '):-1]
                capture[key] = []
            elif key and re.fullmatch('[a-f0-9]{64}', line):
                capture[key].append(line)
        self.assertEqual(set(capture), {'name=^/?pilot-promtail$', 'name=^/pilot-promtail$', 'name=pilot-promtail'})
        for query, ids in capture.items():
            answer = central.docker.run(['docker', 'ps', '-aq', '--no-trunc', '--filter', query]).stdout.split()
            expected = {identity if identity == ID else DECOY_ID for identity in ids}
            self.assertEqual(set(answer), expected, query)
        volume = wazuh_models.capture('docker-ps-volume-filter.wazuh-logs.ubuntu2404.txt')
        self.assertIn('filter volume=single-node_wazuh_logs:\n0d5db684', volume)
        self.assertNotIn(ID, volume.split('filter volume=/var/lib/docker')[0])


class AmbiguityTests(unittest.TestCase):
    def test_a_name_lookup_that_returns_two_containers_is_refused(self):
        class Two:
            def run(self, argv, **kwargs):
                return subprocess.CompletedProcess(argv, 0, ID + '\n' + DECOY_ID + '\n', '')
        with self.assertRaises(w.Refused) as caught:
            w.KnownObservers(Two(), Path('/nonexistent-proc')).admit({'paths': []}, lambda: '/nonexistent-source')
        self.assertEqual(str(caught.exception), 'known source observer name is ambiguous')


class RefusalTests(Base):
    """TRIGGER cases: each one refuses before anything changes; the healthy shape beside them is the passing control."""

    def refused(self, text, build, **kwargs):
        central = self.central()
        build(central)
        self.assertRefusedWith(text, central.run_transaction, **kwargs)
        self.assertNothingChanged(central)
        return central

    def test_a_host_tail_holding_the_alerts_file_is_refused_with_a_healthy_observer_beside_it(self):
        def build(central):
            central.add_observer()
            central.process(5000, '/usr/bin/tail')
        self.refused(UNOWNED, build, preview=True)
        self.refused(UNOWNED, build)

    def test_only_the_container_init_process_is_admitted(self):
        for label, executable in (('exec shell', '/usr/bin/tail'), ('a second promtail', '/usr/bin/promtail')):
            with self.subTest(label):
                def build(central):
                    central.add_observer()
                    central.process(4300, executable, cgroup=SCOPE % ID, flags='02100000',
                                    mount={'id': '661', 'options': 'ro,relatime'})
                self.refused(UNOWNED, build, preview=True)

    def test_an_fd_that_could_write_or_that_is_opaque_is_refused(self):
        for label, flags in (('O_RDWR', '02100002'), ('O_WRONLY', '02100001'), ('O_PATH', '012100000')):
            with self.subTest(label):
                self.refused(FD, lambda central: central.add_observer(flags=flags), preview=True)

    def test_an_fd_on_a_read_write_mount_is_refused_even_when_the_fd_is_read_only(self):
        self.refused(FD, lambda central: central.add_observer(mount={'id': '661', 'options': 'rw,relatime'}), preview=True)

    def test_a_different_image_is_refused(self):
        for image in ('grafana/loki:2.9.8', 'evil/promtail:2.9.8', 'docker.io/grafana/promtail:2.9.8', 'grafana/promtail-x',
                      'registry.example/grafana/promtail', ''):
            with self.subTest(image=image):
                self.refused(IDENTITY, lambda central: central.add_observer(edit=lambda d: d['Config'].update(Image=image)), preview=True)

    def test_a_privileged_container_is_refused(self):
        self.refused(IDENTITY, lambda central: central.add_observer(edit=lambda d: d['HostConfig'].update(Privileged=True)), preview=True)

    def test_a_logs_mount_that_is_not_the_exact_read_only_bind_is_refused(self):
        logs = lambda document: document['Mounts'][3]  # the capture's Wazuh logs bind
        def edits(central):
            return {
                'a volume mount': lambda d: logs(d).update(Type='volume'),
                'read-write flag': lambda d: logs(d).update(RW=True, Mode='rw'),
                'mode is not ro': lambda d: logs(d).update(Mode='rw'),
                'RW says writable': lambda d: logs(d).update(RW=True),
                'source is not the destination': lambda d: logs(d).update(Destination='/var/ossec/logs'),
                'destination is not the source': lambda d: logs(d).update(Source=str(central.logs / 'alerts')),
                'a second mount of the same tree': lambda d: d['Mounts'].append(dict(logs(d), Destination='/other')),
                'a descendant mount': lambda d: d['Mounts'].append(dict(logs(d), Source=str(central.logs / 'alerts'),
                                                                        Destination=str(central.logs / 'alerts'))),
                'an ancestor mount': lambda d: logs(d).update(Source=str(central.logs.parent), Destination=str(central.logs.parent)),
            }
        for label in edits(self.central()):
            with self.subTest(label):
                self.refused(IDENTITY, lambda central: central.add_observer(edit=edits(central)[label]), preview=True)

    def test_an_identifier_that_is_not_sixty_four_hex_digits_is_refused(self):
        for identity in ('deadbeef', 'A' * 64, 'a' * 63):
            with self.subTest(identity):
                self.refused(IDENTITY, lambda central: central.add_observer(identity=identity), preview=True)

    def test_a_process_that_is_not_the_registered_executable_or_container_is_unowned(self):
        self.refused(UNOWNED, lambda central: central.add_observer(exe='/usr/bin/other'), preview=True)
        self.refused(UNOWNED, lambda central: central.add_observer(cgroup=SCOPE % ('b' * 64)), preview=True)

    def test_a_container_that_changes_while_the_source_is_excluded_is_refused(self):
        changes = {
            'restarted': lambda d: d['State'].update(StartedAt='2026-12-10T12:00:00Z'),
            'became privileged': lambda d: d['HostConfig'].update(Privileged=True),
            'other image': lambda d: d.update(Image='sha256:' + 'd' * 64),
            'new pid': lambda d: d['State'].update(Pid=d['State']['Pid'] + 1),
            'stopped': lambda d: d['State'].update(Running=False),
            'extra mount': lambda d: d['Mounts'].append(dict(d['Mounts'][0], Destination='/extra')),
        }
        for label, change in changes.items():
            with self.subTest(label):
                central = self.central()
                central.add_observer()
                central.docker.after_inspect = lambda document, count: change(document) if count == 1 else None
                self.assertRefusedWith('known source observer changed during source exclusion', central.run_transaction, preview=True)
                self.assertNothingChanged(central)
        control = self.central()
        control.add_observer()
        self.assertTrue(control.run_transaction(preview=True)['planned_upgrade'])

    def test_a_strict_site_never_admits_an_observer(self):
        """pause, cold_ready and resume_same_epoch call source_users without the keyword, so a running observer there is the
        original unowned refusal; only admission passes it."""
        central = self.central()
        central.add_observer()
        state = {'images': {}, 'paths': [str(central.volume)]}
        for kwargs in (dict(producers=False, reader_fds=False), dict(producers=False, reader_fds=False, reader_pid=None)):
            self.assertRefusedWith(UNOWNED, central.reader.source_users, state, str(central.logs), **kwargs)

    def test_only_the_two_admission_call_sites_pass_observers_to_the_scan(self):
        tree = ast.parse(COORDINATOR.read_text())
        owner = {}
        def visit(node, name):
            for child in ast.iter_child_nodes(node):
                scope = name
                if isinstance(child, (ast.FunctionDef, ast.ClassDef)):
                    scope = child.name if not name else name + '.' + child.name
                owner[child] = scope
                visit(child, scope)
        visit(tree, '')
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                 and node.func.attr == 'source_users']
        passing = sorted(owner[call] for call in calls if any(keyword.arg == 'observers' for keyword in call.keywords))
        strict = sorted(owner[call] for call in calls if not any(keyword.arg == 'observers' for keyword in call.keywords))
        self.assertEqual(passing, ['Reader.admit', 'Reader.admit'])
        self.assertEqual(len(strict), 6)
        self.assertNotIn('Reader.admit', strict)
        self.assertTrue({'Reader.cold_ready', 'Reader.pause', 'Reader.resume_same_epoch'} <= set(strict), strict)

    def test_a_process_that_outlives_the_stopped_container_is_refused_at_pause_and_the_stack_is_recovered(self):
        """The strict pause check, end to end: `docker stop` reports the container stopped but its process is still in /proc
        holding the alerts file. The transaction fails before the backup, recovers, and puts the observer back."""
        central = self.central()
        central.add_observer()
        central.docker.stop_keeps_process = True
        error = self.assertRefusedWith(FAILED, central.run_transaction)
        self.assertEqual(str(error.__cause__), UNOWNED)
        self.assertFalse(central.path.exists())
        self.assertEqual(len(central.docker.starts()), 1)
        self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')

    def test_a_stop_that_leaves_the_container_running_fails_before_the_stack_is_touched(self):
        """`docker stop` returns success but the container is still running: that is not a stop, so nothing else is stopped."""
        central = self.central()
        central.add_observer()
        central.docker.stop_does_nothing = True
        error = self.assertRefusedWith(FAILED, central.run_transaction)
        self.assertEqual(str(error.__cause__), 'known source observer did not stop')
        self.assertNotIn(('compose', 'stop'), central.events)
        self.assertEqual(central.docker.starts(), [])  # it never stopped, so nothing is started
        self.assertFalse(central.path.exists())
        self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')


class TransactionTests(Base):
    """Stop before the stack, restart the same container in every terminal path, keep the obligation when it fails."""

    @staticmethod
    def as_committed(central):
        """What discovery reports once the target is live (FakeCentral reports the source release forever)."""
        base = central.discover
        def discover():
            value = base()
            value.update(version='4.14.9', images={service: dict(value['images'][service], id='sha256:new') for service in w.SERVICES})
            return value
        central.discover = discover

    def test_commit_orders_intent_then_stop_then_the_stack_and_restarts_once_after_the_terminal_write(self):
        central = self.central()
        central.add_observer()
        result = central.run_transaction()
        self.assertTrue(result['changed'])
        events = central.events
        intent = next(i for i, event in enumerate(events) if event == ('journal', 'stopping', ('stop-intent',)))
        stop = next(i for i, event in enumerate(events) if event[:2] == ('docker', 'stop'))
        compose = next(i for i, event in enumerate(events) if event == ('compose', 'stop'))
        self.assertLess(intent, stop)
        self.assertLess(stop, compose)
        # The journal existed at the stop and at the start; the terminal phase was written before the start.
        self.assertTrue(central.docker.stops()[0][3] and central.docker.starts()[0][3])
        terminal = events.index(('journal', 'committed', ('stopped',)))
        start = next(i for i, event in enumerate(events) if event[:2] == ('docker', 'start'))
        self.assertLess(terminal, start)
        self.assertLess(compose, terminal)
        self.assertEqual(len(central.docker.stops()), 1)
        self.assertEqual(len(central.docker.starts()), 1)
        self.assertEqual(events[start + 1], ('journal', 'committed', ('resumed',)))
        self.assertFalse(central.path.exists())
        self.assertEqual([entry['state'] for entry in central.manifest()['observers']], ['resumed'])
        self.assertTrue(central.docker.containers[ID]['State']['Running'])

    def test_a_rollback_restarts_the_observer_after_the_data_is_restored(self):
        central = self.central(fail=True)
        central.add_observer()
        before = central.compose.read_bytes()
        error = self.assertRefusedWith(FAILED, central.run_transaction)
        self.assertEqual(str(error.__cause__), 'injected failure after data changed')
        self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')
        self.assertEqual(central.compose.read_bytes(), before)
        self.assertEqual(len(central.docker.stops()), 1)
        self.assertEqual(len(central.docker.starts()), 1)
        self.assertLess(max(i for i, event in enumerate(central.events) if event == ('restore',)),
                        next(i for i, event in enumerate(central.events) if event[:2] == ('docker', 'start')))
        self.assertTrue(central.docker.starts()[0][3])
        self.assertEqual(central.manifest()['phase'], 'recovered')
        self.assertFalse(central.path.exists())
        self.assertTrue(central.docker.containers[ID]['State']['Running'])

    def test_a_restarted_observer_that_does_not_see_the_restored_source_keeps_the_obligation(self):
        central = self.central(fail=True)
        central.add_observer()
        central.stale = True  # the container the coordinator starts sees the tree it was created with
        self.assertRefusedWith(RECOVERED, central.run_transaction)
        self.assertEqual(central.journal()['phase'], 'recovered')
        self.assertTrue(w.HostWriter(central.root).active())
        # The operator restarts it so it sees the source as it is now; the rerun of recovery starts nothing and completes.
        document = central.docker.containers[ID]
        central.halt(document)
        central.stale = False
        central.boot(document)
        before = len(central.docker.starts())
        central.execute('4.14.9', recover=True)
        self.assertEqual(len(central.docker.starts()), before)
        self.assertFalse(central.path.exists())

    def test_commit_then_a_failed_restart_is_a_failure_that_keeps_the_journal_and_never_rolls_back(self):
        central = self.central()
        central.add_observer()
        central.docker.refuse_start = True
        error = self.assertRefusedWith(COMMITTED, central.run_transaction)
        self.assertIsInstance(error, w.ObserverRestartFailed)
        self.assertEqual(central.journal()['phase'], 'committed')
        self.assertTrue(w.HostWriter(central.root).active())
        # No recovery ran over the committed upgrade: the target selectors stay and nothing was restored or brought down.
        self.assertIn(':4.14.9', central.compose.read_text())
        self.assertNotIn('restore', {event[0] for event in central.events})
        self.assertEqual([call for call in central.calls if call[1][0] == 'down'], [])
        # The operator starts the failing thing again; recovery completes the committed transaction and starts the container.
        central.docker.refuse_start = False
        self.as_committed(central)
        result = central.execute('4.14.9', recover=True)
        self.assertTrue(result['completed'])
        self.assertFalse(central.path.exists())
        self.assertEqual(len(central.docker.starts()), 2)
        self.assertTrue(central.docker.containers[ID]['State']['Running'])
        self.assertEqual([entry['state'] for entry in central.manifest()['observers']], ['resumed'])

    def test_a_rollback_then_a_failed_restart_keeps_the_journal_and_names_the_recovered_stack(self):
        central = self.central(fail=True)
        central.add_observer()
        central.docker.refuse_start = True
        error = self.assertRefusedWith(RECOVERED, central.run_transaction)
        self.assertIsInstance(error, w.ObserverRestartFailed)
        self.assertEqual(central.journal()['phase'], 'recovered')
        self.assertTrue(w.HostWriter(central.root).active())
        self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')
        central.docker.refuse_start = False
        central.execute('4.14.9', recover=True)
        self.assertFalse(central.path.exists())
        self.assertTrue(central.docker.containers[ID]['State']['Running'])

    def test_a_restart_that_leaves_the_container_down_is_a_failure(self):
        central = self.central()
        central.add_observer()
        central.docker.start_stays_down = True
        with mock.patch.object(w.KnownObservers, 'START_WAIT', 0):
            self.assertRefusedWith(COMMITTED, central.run_transaction)
        self.assertEqual(central.journal()['phase'], 'committed')

    def test_an_observer_that_is_already_running_is_not_started_again(self):
        """A crash after the stop intent but before the stop: the container is still running; recovery starts nothing."""
        central = self.central()
        central.add_observer()
        central.docker.crash_on_stop = True
        with self.assertRaises(Crash):
            central.run_transaction()
        self.assertEqual(central.journal()['phase'], 'stopping')
        self.assertEqual([entry['state'] for entry in central.journal()['observers']], ['stop-intent'])
        central.docker.crash_on_stop = False
        central.execute('4.14.9', recover=True)
        self.assertEqual(central.docker.starts(), [])
        self.assertFalse(central.path.exists())
        self.assertTrue(central.docker.containers[ID]['State']['Running'])
        self.assertEqual([entry['state'] for entry in central.manifest()['observers']], ['resumed'])

    def test_recovery_before_the_switch_restarts_a_stopped_observer(self):
        central = self.central()
        central.add_observer()
        real = central.compose_run
        def crash(item, *args, **kwargs):
            if args[0] == 'stop':
                raise Crash()
            return real(item, *args, **kwargs)
        central.compose_run = crash
        with self.assertRaises(Crash):
            central.run_transaction()
        self.assertEqual(central.journal()['phase'], 'stopping')
        self.assertFalse(central.docker.containers[ID]['State']['Running'])
        central.compose_run = real
        central.execute('4.14.9', recover=True)
        self.assertEqual(len(central.docker.starts()), 1)
        self.assertFalse(central.path.exists())
        self.assertTrue(central.docker.containers[ID]['State']['Running'])

    def test_a_restore_recovery_stops_an_observer_somebody_started_and_restarts_it_at_the_end(self):
        central = self.central()
        central.add_observer()
        real = central.compose_run
        def crash(item, *args, **kwargs):
            if args[0] == 'up' and item['phase'] == 'switching':
                raise Crash()
            return real(item, *args, **kwargs)
        central.compose_run = crash
        with self.assertRaises(Crash):
            central.run_transaction()
        self.assertEqual(central.journal()['phase'], 'switching')
        document = central.docker.containers[ID]
        central.boot(document)  # the operator started it by hand while the transaction was down
        central.compose_run = real
        central.execute('4.14.9', recover=True)
        self.assertEqual(len(central.docker.stops()), 2)
        self.assertEqual(len(central.docker.starts()), 1)
        self.assertLess(max(i for i, event in enumerate(central.events) if event[:2] == ('docker', 'stop')),
                        next(i for i, event in enumerate(central.events) if event[:2] == ('docker', 'start')))
        self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')
        self.assertFalse(central.path.exists())
        self.assertTrue(document['State']['Running'])

    def test_a_container_that_vanished_is_refused_and_a_registered_replacement_is_accepted(self):
        def vanish(central, replacement=None, ghost=False):
            def after():
                central.docker.containers.pop(ID)
                if replacement:
                    document = central.add_observer(identity='e' * 64, edit=replacement)
                    if ghost:  # the container is reported stopped, yet the pid it reports still resolves to an attached process
                        central.spawn(document)
            central.hooks[('journal', 'validating')] = after  # after the strict pause checks, before the terminal write
        central = self.central()
        central.add_observer()
        vanish(central)
        self.assertRefusedWith(COMMITTED, central.run_transaction)
        self.assertEqual(central.journal()['phase'], 'committed')
        self.assertEqual(central.docker.starts(), [])
        # Recreated by somebody (a log-shipping apply): the one registered container, running and attached, is accepted, never started.
        central = self.central()
        central.add_observer()
        vanish(central, replacement=lambda document: None)
        central.run_transaction()
        self.assertEqual(central.docker.starts(), [])
        self.assertEqual([(entry['state'], entry['replaced']) for entry in central.manifest()['observers']], [('replaced', ID)])
        self.assertFalse(central.path.exists())
        # A replacement that is not the registered shape, or is not running, is not accepted.
        for label, edit in (('other image', lambda d: d['Config'].update(Image='grafana/loki:2.9.8')),
                            ('privileged', lambda d: d['HostConfig'].update(Privileged=True)),
                            ('stopped', lambda d: d['State'].update(Running=False, Pid=0))):
            with self.subTest(label):
                central = self.central()
                central.add_observer()
                vanish(central, replacement=edit)
                self.assertRefusedWith(COMMITTED, central.run_transaction)
                self.assertEqual(central.journal()['phase'], 'committed')
        # Not running is refused on its own, not only because a stopped container reports pid 0.
        central = self.central()
        central.add_observer()
        vanish(central, replacement=lambda d: d['State'].update(Running=False), ghost=True)
        self.assertRefusedWith(COMMITTED, central.run_transaction)
        self.assertEqual(central.journal()['phase'], 'committed')
        self.assertEqual(central.docker.starts(), [])

    def test_a_container_that_became_something_else_before_the_stop_is_neither_stopped_nor_started(self):
        changed = 'known source observer changed since it was admitted'
        missing = 'known source observer stopped by this transaction is missing or replaced; journal retained'
        # (what happens to the container after admission, why the stop refused, why the recovery's restart refused)
        changes = {
            'privileged': (lambda d: d['HostConfig'].update(Privileged=True), IDENTITY, IDENTITY),
            'recreated image': (lambda d: d.update(Image='sha256:' + 'd' * 64), changed, missing),
            'logs mount gone': (lambda d: d['Mounts'].pop(), changed, missing),
        }
        for label, (change, stop_cause, resume_cause) in changes.items():
            with self.subTest(label):
                central = self.central()
                central.add_observer()
                central.hooks[('journal', 'stopping')] = lambda: change(central.docker.containers[ID])
                error = self.assertRefusedWith(RECOVERED, central.run_transaction)
                self.assertEqual(str(error.__cause__.__context__), stop_cause)
                self.assertEqual(str(error.__cause__), resume_cause)
                self.assertEqual(central.docker.stops(), [])
                self.assertEqual(central.docker.starts(), [])
                self.assertEqual(central.journal()['phase'], 'recovered-before-switch')
                self.assertTrue(w.HostWriter(central.root).active())

    def test_a_container_that_became_something_else_while_the_stack_was_down_is_not_started(self):
        central = self.central()
        central.add_observer()
        central.hooks[('compose', 'stop')] = lambda: central.docker.containers[ID]['HostConfig'].update(Privileged=True)
        self.assertRefusedWith(COMMITTED, central.run_transaction)
        self.assertEqual(central.docker.starts(), [])
        self.assertEqual(central.journal()['phase'], 'committed')

    def test_the_stop_and_start_of_an_observer_are_each_written_once_in_the_shared_helper(self):
        """One restart path (kjelly/pilot#559): the start command exists once, inside KnownObservers.resume, which only
        Central.finish calls; the stop command exists once, inside KnownObservers.stop, which only the apply path and the
        restore call."""
        tree = ast.parse(COORDINATOR.read_text())
        owner = {}
        def visit(node, name):
            for child in ast.iter_child_nodes(node):
                scope = name
                if isinstance(child, (ast.FunctionDef, ast.ClassDef)):
                    scope = child.name if not name else name + '.' + child.name
                owner[child] = scope
                visit(child, scope)
        visit(tree, '')
        starts = [owner[node] for node in ast.walk(tree) if isinstance(node, ast.Constant) and node.value == 'start known source observer']
        stops = [owner[node] for node in ast.walk(tree) if isinstance(node, ast.Constant) and node.value == 'stop known source observer']
        self.assertEqual(starts, ['KnownObservers.resume'])
        self.assertEqual(stops, ['KnownObservers.stop'])
        callers = lambda attribute: sorted(owner[node] for node in ast.walk(tree) if isinstance(node, ast.Call)
                                           and isinstance(node.func, ast.Attribute) and node.func.attr == attribute
                                           and isinstance(node.func.value, ast.Call) and getattr(node.func.value.func, 'id', '') == 'KnownObservers')
        self.assertEqual(callers('resume'), ['Central.finish'])
        calls = sorted(owner[node] for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                       and node.func.attr == 'stop' and isinstance(node.func.value, ast.Name) and node.func.value.id == 'observers')
        self.assertEqual(calls, ['Central.execute'])
        self.assertEqual(callers('stop'), ['Central.rollback'])
        finished = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and owner[node] == 'Central.finish']
        self.assertEqual(len(finished), 1)

    def test_the_registry_is_one_literal_with_the_registered_shape(self):
        self.assertEqual(w.KNOWN_OBSERVERS, ({'name': 'pilot-promtail', 'repository': 'grafana/promtail', 'exe': '/usr/bin/promtail'},))
        tree = ast.parse(COORDINATOR.read_text())
        assigned = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'KNOWN_OBSERVERS' for target in node.targets)]
        self.assertEqual(len(assigned), 1)
        self.assertEqual(ast.literal_eval(assigned[0].value), w.KNOWN_OBSERVERS)


if __name__ == '__main__':
    unittest.main(verbosity=2)
