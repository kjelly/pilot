"""Explicit native account/process observations for local reader caller models.

Real source files, native-shaped cursor bytes and private journals remain real.
These observations do not certify rsyslog/systemd/VM behavior.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
from unittest import mock
import wazuh_models
import wazuh_rsyslog_captures as captures
import wazuh_transaction_test as existing
w = existing.w


def resources(source, spool, owner):
    expected = {'type':'imfile','file':str(Path(source)/'alerts/alerts.json'),
        'tag':'pilot-wazuh-alert:','facility':'local5','severity':'info','persiststateinterval':'1',
        'freshstarttail':'off','reopenontruncate':'on','addmetadata':'off','ruleset':'pilotWazuhForward'}
    return [{'kind':'module','attrs':{'load':'imfile','statefile.directory':str(Path(spool)/'state')},
             'file':str(owner),'workdirectory':None},
            {'kind':'input','attrs':expected,'file':str(owner),'workdirectory':None}]


def cursor(spool, source, **changes):
    state = Path(spool)/'state'; state.mkdir(mode=0o700,exist_ok=True)
    path=Path(source)/'alerts/alerts.json'; info=path.stat()
    suffix=w.imfile_id(path.read_bytes()[:512])
    name='imfile-state:'+str(info.st_ino)+(':'+suffix if suffix else '')
    value={'filename':str(path),'prev_was_nl':0,'curr_offs':info.st_size,'strt_offs':info.st_size}
    value.update(changes)
    target=state/name;target.write_text(json.dumps(value));target.chmod(0o600)
    return target


def proc_root(proc, source):
    proc=Path(proc); (proc/'self').mkdir(parents=True,exist_ok=True)
    boot=proc/'sys/kernel/random';boot.mkdir(parents=True,exist_ok=True)
    (boot/'boot_id').write_text('explicit-modeled-boot\n')
    dev=Path(source).stat().st_dev
    text=f'1 0 {os.major(dev)}:{os.minor(dev)} / / rw - ext4 fixture rw\n'
    (proc/'self/mountinfo').write_text(text)
    return text


def process(proc, source, pid, exe='/usr/sbin/rsyslogd', opened=True, cgroup='', maps=None):
    """One modeled rsyslogd process. maps is its /proc/<pid>/maps text; the default is the
    native capture of a rsyslogd that loaded no imfile (what a disabled or never-configured
    host runs), so an enabled reader must pass Rsyslog.maps(imfile=True) explicitly."""
    proc=Path(proc);text=proc_root(proc,source);folder=proc/str(pid)
    (folder/'fd').mkdir(parents=True,exist_ok=True);(folder/'fdinfo').mkdir(exist_ok=True)
    (folder/'ns').mkdir(exist_ok=True);(folder/'ns/mnt').touch()
    (folder/'stat').write_text(str(pid)+' (native-model) S '+'0 '*18+'123\n')
    (folder/'mountinfo').write_text(text);(folder/'cgroup').write_text(cgroup)
    (folder/'maps').write_text(wazuh_models.capture('rsyslog-maps.no-imfile.ubuntu2404.txt') if maps is None else maps)
    for name,target in [('exe',exe),('root','/')]:
        path=folder/name
        if path.is_symlink():path.unlink()
        path.symlink_to(target)
    for path in (folder/'fd').iterdir():path.unlink()
    for path in (folder/'fdinfo').iterdir():path.unlink()
    if opened:
        path=Path(source)/'alerts/alerts.json';info=path.stat()
        (folder/'fd/5').symlink_to(path)
        (folder/'fdinfo/5').write_text(f'pos:\t{info.st_size}\nflags:\t0100000\nmnt_id:\t1\nino:\t{info.st_ino}\n')
    return folder


class Rsyslog:
    """The native observations the real Reader.qualify reads, so qualification runs in a harness.

    Modeled leaves, each answered from a native capture of the chosen build (Ubuntu 24.04, by default
    rsyslog 8.2312.0-3ubuntu9.2, internal/spec/testdata/native-captures):
    the governed on-disk files (rsyslogd and the modules omfwd/imfile load) are private files whose
    package checksums are written to a private dpkg info directory, `rsyslogd -v`, and the dpkg
    commands PackageIntegrity runs (`dpkg-query -W`/`-S`, `dpkg-divert --truename`, `dpkg --verify`)
    with the captured answers, and /proc/<pid>/maps (rsyslog-maps.*.txt, with only the device, inode
    and path of imfile.so substituted by the private file's). The behavior probe is the one leaf that
    needs a live daemon: observe returns the capture's own probe observation. Only the root UID of
    the private files is substituted. The comparison itself (series, integrity, identity, mapping) is
    production code: qualify is never stubbed. Knobs for faults: version, verify, owners, truename,
    probe_observation.
    """
    ENGINE = '/usr/sbin/rsyslogd'
    MODULE = '/usr/lib/x86_64-linux-gnu/rsyslog/imfile.so'

    def __init__(self, root, build=None):
        self.captures = captures
        self.build = build or 'ubuntu2404-8.2312.0-3ubuntu9.2'
        self.q = captures.qualification(self.build)
        folder = Path(root) / 'rsyslog-engine'
        folder.mkdir()
        self.info = folder / 'dpkg-info'
        self.info.mkdir()
        self.private = {}
        for index, path in enumerate(w.RsyslogBuild.GOVERNED):
            private = (folder / Path(path).name).resolve()
            private.write_bytes(('modeled native %s identity %d' % (Path(path).name, index)).encode())
            private.chmod(0o755 if path == self.ENGINE else 0o644)
            self.private[path] = private
        self.engine, self.module = self.private[self.ENGINE], self.private[self.MODULE]
        self.version = self.q['packages']['rsyslog']['fields']['Version']
        self.verify = ''.join(line + '\n' for item in self.q['dpkg_verify'].values() for line in item['stdout'].splitlines())
        self.owners, self.truename = {}, {}
        self.probe_observation = captures.probe_observation(self.q)
        self.probes = 0
        self.commands = []
        self.write_checksums()

    def write_checksums(self):
        """The package checksum lists dpkg keeps (`<md5>  <path without the leading slash>`), for the private files."""
        lines = [hashlib.md5(private.read_bytes(), usedforsecurity=False).hexdigest() + '  ' + path.lstrip('/')
                 for path, private in self.private.items()]
        (self.info / 'rsyslog.md5sums').write_text('\n'.join(lines) + '\n')

    def enter(self, case, root_uid=None, observe=True):
        """Point the production qualify at this engine for the duration of one test case.

        root_uid is the owner the harness's file-metadata leaf reports for the private files: the real
        effective uid by default (the files really belong to it), or 0 when the caller's own leaf
        already synthesizes root ownership for them.
        """
        real = w.canonical
        mapping = {path: private for path, private in self.private.items()}
        case.enterContext(mock.patch.object(w, 'canonical', lambda value: real(mapping.get(str(value), value))))
        case.enterContext(mock.patch.object(w.PackageIntegrity, 'INFO', self.info))
        case.enterContext(mock.patch.object(w.PackageIntegrity, 'ROOT_UID', os.geteuid() if root_uid is None else root_uid))
        def probed(probe):
            self.probes += 1
            return copy.deepcopy(self.probe_observation)
        if observe:
            # The behavior probe needs a live daemon: answer it with the capture's own observation. A caller
            # that models the daemon (wazuh_rsyslog_qualification_test.Host) passes observe=False.
            case.enterContext(mock.patch.object(w.RsyslogProbe, 'observe', probed))
        return self

    def run(self, argv):
        """The native commands qualify issues (version, dpkg), else None (not this model's command)."""
        argv = [str(value) for value in argv]
        self.commands.append(argv)
        if argv == [str(self.engine), '-v']:
            return subprocess.CompletedProcess(argv, 0, wazuh_models.capture('rsyslogd-v.ubuntu2404.rc0.txt'), '')
        if argv[:2] == ['dpkg-query', '-W'] and '${Conffiles}' in argv[2]:
            return subprocess.CompletedProcess(argv, 0, '', '')
        if argv[:2] == ['dpkg-query', '-W']:
            name = argv[-1]
            field = self.q['packages'].get(name)
            if not field or not field['fields']:
                return subprocess.CompletedProcess(argv, 1, '', 'dpkg-query: no packages found matching ' + name + '\n')
            text = field['raw']
            if name == 'rsyslog':
                text = text.replace(field['fields']['Version'], self.version)
            return subprocess.CompletedProcess(argv, 0, text, '')
        if argv[:2] == ['dpkg-query', '-S']:
            if argv[2] in self.owners:
                return subprocess.CompletedProcess(argv, 0, self.owners[argv[2]], '')
            rows = {spelling: item for row in self.q['integrity'].values() for spelling, item in row['dpkg_query_S'].items()}
            item = rows[argv[2]]
            return subprocess.CompletedProcess(argv, item['rc'], item['stdout'], item['stderr'])
        if argv[:2] == ['dpkg-divert', '--truename']:
            return subprocess.CompletedProcess(argv, 0, self.truename.get(argv[2], self.q['integrity'][argv[2]]['divert_truename']) + '\n', '')
        if argv[:2] == ['dpkg', '--verify']:
            return subprocess.CompletedProcess(argv, 0, self.verify, '')
        return None

    def maps(self, imfile=False, inode=None):
        """/proc/<pid>/maps of a running rsyslogd: with the real imfile mapping when it loaded the module
        (inode overrides the mapped file's inode to model a different file than the qualified one)."""
        text = wazuh_models.capture('rsyslog-maps.no-imfile.ubuntu2404.txt')
        if not imfile:
            return text
        info = self.module.stat()
        device = format(os.major(info.st_dev), '02x') + ':' + format(os.minor(info.st_dev), '02x')
        lines = []
        for line in wazuh_models.capture('rsyslog-maps.imfile.ubuntu2404.txt').splitlines():
            fields = line.split()
            fields[3:6] = [device, str(info.st_ino if inode is None else inode), str(self.module)]
            lines.append(' '.join(fields))
        return text + '\n'.join(lines) + '\n'
