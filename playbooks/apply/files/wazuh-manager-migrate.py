#!/usr/bin/env python3
"""Wazuh manager migration helper (pilot hotfix wazuh-manager-migrate).

Runs as root on the source (A) or the target (B) manager host through
ansible.builtin.script, driven by playbooks/apply/wazuh-manager-migrate-hotfix.yml.
Spec: docs/verification/wazuh-manager-migrate-hotfix.md.

The single-node Wazuh stack (manager, indexer and dashboard containers of the
compose project `single-node`) is moved by a COLD copy: the source containers are
stopped, every persistent volume and the compose root are archived with a
file-level manifest, the archives travel from A to B over a temporary ssh key whose
only permission on B is "untar into the staging directory", B restores them and
compares what it restored with the manifest taken from A's live files. A's data is
never modified: it only stops, and keeps everything as the recovery point.

Actions (A = source, B = target)
  inspect-source   A  read-only: containers, volumes, compose root, agents, size, free space
  inspect-target   B  read-only: B is fresh (no trace of a central stack), has room and free ports
  key-generate     A  temporary ed25519 key pair for this run
  key-install      B  authorize that key: restrict, from=<A>, forced command = untar into staging
  key-remove       A,B remove this run's key (or every pilot-wazuh-migrate key with --all)
  pull-images      B  pull the three images and require the identity A runs
  stop-source      A  under the writer claim re-check what the operator confirmed (native version, the three image
                      identities, no host reader, no migrated-away marker) and the capacity, all before any change;
                      then record and set restart policy no, stop manager, dashboard, let the indexer settle,
                      record counts, stop indexer
  resume-source    A  undo stop-source before the cutover: refuses once migrated-away.json exists, and refuses
                      (nothing started, journal and cold backup kept) when this run's journal does not record one
                      valid restart policy for each of manager, indexer and dashboard; starts the stack, restores
                      the recorded restart policies, and deletes the journal and the cold backup only after the
                      running stack was verified
  stop-target      B  remove the containers this run created on B and prove none is left
  backup           A  manifest every tree, tar it, checksum everything
  send             A  stream the backup to B (--probe sends an empty archive)
  stage-verify     B  checksum what arrived against the manifest
  restore          B  create the volumes, extract, compare with the manifest
  start-target     B  compose up, wait until the stack answers
  observe-target   B  facts the result marker needs (read live, from the running stack)
  write-result     A,B the result marker the spec rows compare against
  finish-source    A  leave A stopped for good: verify stopped and policy no, then the migrated-away marker
  cleanup-target   B  remove what this run created on B (failure before the cutover)
  cleanup-staging  B  remove B's staging copy after a verified migration
  journal          A,B record the phase this run reached

Every action refuses on anything it does not recognise. Refusals are typed JSON
({"error", "error_kind"}) with exit 1; tool stderr is never echoed (it may carry
private values). The constants below are duplicated from wazuh-transaction.py and
wazuh-manager-apply.yml on purpose (neither is touched);
internal/spec/wazuh_manager_migrate_regression_test.go locks them equal.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path('/var/backups/pilot/wazuh')
PROJECT = 'single-node'
SERVICES = ('manager', 'indexer', 'dashboard')
CONTAINERS = {name: 'single-node-wazuh.' + name + '-1' for name in SERVICES}
STOP_ORDER = ('manager', 'dashboard', 'indexer')
START_ORDER = ('indexer', 'manager', 'dashboard')
COMPOSE_ROOT = Path('/opt/pilot/wazuh-docker')
COORDINATOR = Path('/usr/local/sbin/pilot-wazuh-transaction')
STAGING = ROOT / 'migrate-staging'
OUT_PREFIX = 'migrate-out-'
KEY_PREFIX = 'migrate-key-'
JOURNAL = ROOT / 'migration-active.json'
RESULT = ROOT / 'migration-result.json'
AWAY = ROOT / 'migrated-away.json'
INSUFFICIENT_BACKUP_ROOM = 'insufficient backup capacity before downtime'
# The one sentence every "the source is not what the operator confirmed" refusal carries: Play A's gate says it
# (wazuh-manager-migrate-hotfix.yml), stop-source says it, and the runbook and the spec quote it. A test locks them equal.
SOURCE_CHANGED = 'its state changed after the plan was shown'
RERUN = 'Nothing on the source was changed. Rerun pilot hotfix wazuh-manager-migrate to plan and confirm again.'
KEY_MARK = 'pilot-wazuh-migrate'
WRITER_MARKERS = ('writer-active.json', 'agent-active.json', 'central-active.json')
SERVER_PORTS = (1514, 1515, 55000)
AUTHORIZED_KEYS = Path('/root/.ssh/authorized_keys')
READER_TAG = 'pilot-wazuh-alert:'
RSYSLOG_DIR = Path('/etc/rsyslog.d')
INDEXER_CERTS = '/usr/share/wazuh-indexer/config/certs/'
INDEXER_URL = 'https://wazuh.indexer:9200'
OWNER = re.compile(r'^[a-f0-9]{32}$')
AGENT_LINE = re.compile(r'^\s*ID: ([0-9]{3,}), Name: ([^,]+), IP: ([^,]+), (\S+)\s*$', re.M)
SAFE_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$')
SAFE_REF = re.compile(r'^[a-z0-9][a-z0-9._/-]{0,127}(:[A-Za-z0-9_.-]{1,64})?$')
IMAGE_ID = re.compile(r'^sha256:[a-f0-9]{64}$')
CONFIRMED_VERSION = re.compile(r'^4\.14\.[0-9]+$')
POLICY_ARG = re.compile(r'^(no|always|unless-stopped|on-failure(:[0-9]{1,6})?)$')
PERMIT_KEYS = ('yes', 'prohibit-password', 'without-password', 'forced-commands-only')
# Cold archives are uncompressed: need size plus 20% and 1 GiB (the formula of wazuh-transaction.py capacity()).
HEADROOM = 1.2
FLOOR = 1024 ** 3
TAR_ARGS = ['--acls', '--xattrs', '--xattrs-include=*', '--selinux', '--numeric-owner']
RESULT_KEYS = {
    'role': str, 'peer': str, 'version': str, 'client_keys_sha256': str, 'agent_count': int,
    'alerts_docs': int, 'manifest_mismatches': int, 'volumes': int, 'active_agent_ids': list,
    'migrated_at': str,
}


class Refused(RuntimeError):
    """A typed, fixed-text refusal. Never built from tool output."""


def typed_error(kind, text):
    assert kind in ('refused', 'native')
    return {'error': re.sub(r'[^ !#-\[\]-z|~]', '?', str(text))[:300], 'error_kind': kind}


# --- BEGIN shared health wait (kjelly/pilot#579) -------------------------------------------------------------------------
# This block is byte-identical in wazuh-transaction.py and wazuh-manager-migrate.py. Each helper is delivered to the host on
# its own, so there is no module to share; internal/spec/testdata/wazuh_health_wait_test.py compares the two copies (text and
# syntax tree). Change both or neither.
#
# How long a stack that is coming back up may take to answer. A restarted indexer recovers its shards before it answers, how
# long that takes grows with the data, and no single number is right for every site: one on-site stack needed 414 s
# (kjelly/pilot#576), the 420 s it was given judged a healthy upgrade failed, and the 1200 s that replaced it is still a guess
# (kjelly/pilot#579). So a wait is not a fixed time. Its deadline moves forward while the indexer's own `_cluster/health` shows
# shard progress, and it fails when no progress was seen for HEALTH_STALL_SECONDS, or when HEALTH_CEILING_SECONDS have gone by
# in all, whichever comes first.
#
# HEALTH_STALL_SECONDS is 1200, the former fixed budget, on purpose: a probe can fail for a reason that never shows shard
# progress (the manager's daemons still starting, a version probe), and a smaller stall would fail a stack that the single
# 1200 s budget passed, which is #576 again. With it the deadline of a wait is never earlier than the old one. The ceiling
# bounds one wait whatever the indexer reports. One upgrade attempt can spend a wait after the switch and another after the
# rollback, so the --timeout of `pilot hotfix wazuh-manager-upgrade` (hotfixMgrUpDefaultTimeout) is derived from it: twice the
# ceiling, plus the ~490 s the rest of an attempt took on the small data set of the #576 drills, plus headroom for a larger
# one (internal/spec TestRegression_HealthWaitCeilingFitsTheHotfixTimeouts). They are constants, not inventory variables: a
# per-host value would be one more number to keep equal to that timeout.
HEALTH_CEILING_SECONDS = 3600
HEALTH_STALL_SECONDS = 1200
HEALTH_POLL_SECONDS = 5
HEALTH_STATUSES = ('green', 'yellow', 'red')
# "Ready" means at least yellow: a single node keeps its replica shards unassigned, so yellow is its healthy state. An HTTP
# 200 alone is not readiness; the body says which status the cluster is in.
HEALTH_READY_STATUSES = ('yellow', 'green')
HEALTH_COUNTS = ('initializing_shards', 'relocating_shards', 'unassigned_shards')


def shard_state(code, body):
    """What a plain `GET /_cluster/health` says about the shards, or None when it says nothing usable.

    The result is (status, active shards percent, initializing, relocating, unassigned). Only an HTTP 200 whose body is a JSON
    object with the documented fields counts: the three counts are whole numbers >= 0 (a bool is not one), the percent is a
    number within 0..100 (NaN and infinity are not) and the status is one of HEALTH_STATUSES. Anything else (another code, a body
    that is not JSON, a field missing, mistyped or out of range) is None, never an exception, and no other field of the body is
    read: a cluster name or any other text can never reach a refusal. The shapes are those of the OpenSearch cluster health
    documentation, not a capture from a target.
    """
    if code != 200:
        return None
    try:
        value = json.loads(body)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(value, dict):
        return None
    counts = []
    for name in HEALTH_COUNTS:
        count = value.get(name)
        if type(count) is not int or count < 0:
            return None
        counts.append(count)
    percent = value.get('active_shards_percent_as_number')
    if type(percent) not in (int, float) or not 0 <= percent <= 100:
        return None
    status = value.get('status')
    if type(status) is not str or status not in HEALTH_STATUSES:
        return None
    return (status, percent, counts[0], counts[1], counts[2])


class HealthProgress:
    """What one health wait has seen of the shards, and when it last got better.

    A sample is progress when one of the three counts is below the lowest value this wait has seen so far, or the percent is
    above the highest: judged against the best so far, not against the previous sample, so a count that goes 5, 6, 5, 6 is
    never progress. The first usable sample is only the baseline. A sample that is None (not readable) is nothing at all: not
    progress, and it does not move the baseline either.
    """

    def __init__(self, now):
        self.started = now
        self.progressed = now
        self.best = None
        self.last = None

    def observe(self, state, now):
        if state is None:
            return False
        self.last = state
        measure = (state[1], state[2], state[3], state[4])
        if self.best is None:
            self.best = measure
            return False
        better = measure[0] > self.best[0] or any(new < old for new, old in zip(measure[1:], self.best[1:]))
        self.best = (max(measure[0], self.best[0]),) + tuple(min(new, old) for new, old in zip(measure[1:], self.best[1:]))
        if better:
            self.progressed = now
        return better

    def deadline(self):
        """(monotonic time, 'ceiling' or 'stalled') this wait ends at, unless it makes more progress first."""
        stall = self.progressed + HEALTH_STALL_SECONDS
        ceiling = self.started + HEALTH_CEILING_SECONDS
        if ceiling <= stall:
            return ceiling, 'ceiling'
        return stall, 'stalled'

    def describe(self):
        """The last usable shard state as words and integers only (the status is one of HEALTH_STATUSES)."""
        if self.last is None:
            return 'shards unknown'
        status, percent, initializing, relocating, unassigned = self.last
        return 'shards %s %.1f%% init=%d reloc=%d unassigned=%d' % (status, percent, initializing, relocating, unassigned)


def wait_with_progress(label, probe, sample):
    """Call probe() until it returns. The one wait for a stack that is coming back up (see the constants above).

    Only a Refused is a failed probe worth waiting out; anything else (a native failure, a bug) surfaces at once. After a failed
    probe sample() is asked for the shard state (shard_state's result, or None; a Refused from it is None) and the deadline is
    moved forward if it shows progress. A probe that passes makes no sample. The clock is read after the sample and BEFORE the
    sleep, and the sleep is cut to what is left, so a poll never sleeps past the deadline: the last probe starts at the
    deadline, not after it. A probe or a sample that starts before the deadline may end after it, by at most its own commands'
    timeouts, so a wait is bounded by its deadline plus one probe and one sample. The refusal names the wait (a fixed label),
    how long it ran, whether it stalled or hit the ceiling, the last shard state seen (integers and closed words only) and the
    last probe's reason. It does not hide the probe from the failure chain (no `from None`): the failure this wait was part of
    recovering from is behind it.
    """
    started = time.monotonic()
    progress = HealthProgress(started)
    while True:
        try:
            probe()
            return
        except Refused as failed:
            try:
                state = sample()
            except Refused:
                state = None
            now = time.monotonic()
            progress.observe(state, now)
            limit, cause = progress.deadline()
            left = limit - now
            if left <= 0:
                raise Refused(label + ' timed out after ' + str(int(now - started)) + ' seconds (' + cause + '); '
                              + progress.describe() + '; last probe: ' + str(failed))
            time.sleep(min(HEALTH_POLL_SECONDS, left))
# --- END shared health wait ----------------------------------------------------------------------------------------------


def recorded_policies(mark, owner):
    """The restart policies this run's source journal recorded: exactly one per container in SERVICES, each a usable
    `docker update --restart=` argument; None when the journal is absent or another run's (not this run's to restore).

    stop-source writes all three before its first `docker update`, and every later phase carries them forward, so a
    journal of this run that records fewer (none, null, {}, a subset), more (an unknown service) or an unusable value
    cannot come from this helper. Read as "nothing to restore", resume-source would start the stack, delete the
    journal and the cold backup and report a verified stack while the containers it left at restart=no stay so. This
    refuses instead, with nothing started and nothing deleted. A journal of this run that is not a source journal is
    refused for the same reason: resume-source would delete it without having anything to restore from it.
    """
    if not mark or mark.get('owner') != owner:
        return None
    if mark.get('role') != 'source':
        raise Refused('the journal of this run is not a source journal; nothing was started and the journal and the cold backup are kept')
    policies = mark.get('policies')
    if not isinstance(policies, dict) or set(policies) != set(SERVICES) or not all(
            isinstance(v, str) and POLICY_ARG.fullmatch(v) for v in policies.values()):
        raise Refused('the journal does not record one usable restart policy for each of the three containers; '
                      'nothing was started and the journal and the cold backup are kept')
    return policies


def images_arg(found):
    """The three images a stack runs as the one `ref=image_id,...` string pull-images and stop-source both take.

    Written here once, in the order of SERVICES, from `docker inspect` records (Config.Image and Image): inspect-source
    reports it, the playbook hands the same string to both actions, and parse_images reads it back.
    """
    pairs = []
    for service in SERVICES:
        ref, want = found[service]['Config']['Image'], found[service]['Image']
        if not SAFE_REF.fullmatch(ref) or not IMAGE_ID.fullmatch(want):
            raise Refused('unsafe image reference or identity')
        pairs.append(ref + '=' + want)
    return ','.join(pairs)


def parse_images(text):
    """`ref=image_id,...` back into (ref, image_id) pairs; the structure only (callers judge the values)."""
    pairs = [tuple(item.split('=', 1)) for item in (text or '').split(',') if item]
    if not pairs or any(len(p) != 2 for p in pairs):
        raise Refused('no image identities given')
    return pairs


class Runner:
    def run(self, argv, allowed=(0,), timeout=300, operation=None, input=None):
        label = operation or str(argv[0])
        try:
            result = subprocess.run([str(a) for a in argv], text=True, capture_output=True, timeout=timeout,
                                    input=input, env=dict(os.environ, LC_ALL='C'))
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise Refused('operation unavailable or timed out: ' + label) from exc
        if result.returncode not in allowed:
            raise Refused('operation failed: ' + label + ' rc=' + str(result.returncode))
        return result

    def json(self, argv, **kwargs):
        try:
            return json.loads(self.run(argv, **kwargs).stdout)
        except (ValueError, TypeError) as exc:
            raise Refused('invalid native JSON probe') from exc


def digest(path):
    result = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(chunk)
    return result.hexdigest()


def atomic_write(path, text, mode=0o600):
    path = Path(path)
    fd, name = tempfile.mkstemp(prefix='.' + path.name + '.', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(name, mode)
        os.replace(name, path)
    except BaseException:
        try:
            os.unlink(name)
        except OSError:
            pass
        raise


def private_dir(path):
    path = Path(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
        raise Refused('a migration directory is not a root-owned directory')
    os.chmod(path, 0o700)
    return path


def tree_manifest(root):
    """(relative path -> type, size, mode, owner and sha256 or link target) for a tree.

    Sockets are skipped (tar does not carry them either); everything else is recorded, so a restored
    tree is compared with what the live source held, not with what tar happened to write.
    """
    root = Path(root)
    entries = {}
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(dirs + files):
            path = Path(current) / name
            info = path.lstat()
            rel = str(path.relative_to(root))
            mode = stat.S_IMODE(info.st_mode)
            if stat.S_ISSOCK(info.st_mode):
                continue
            if stat.S_ISLNK(info.st_mode):
                entries[rel] = {'t': 'l', 'm': mode, 'u': info.st_uid, 'g': info.st_gid, 'l': os.readlink(path)}
            elif stat.S_ISDIR(info.st_mode):
                entries[rel] = {'t': 'd', 'm': mode, 'u': info.st_uid, 'g': info.st_gid}
            elif stat.S_ISREG(info.st_mode):
                entries[rel] = {'t': 'f', 'm': mode, 'u': info.st_uid, 'g': info.st_gid,
                                's': info.st_size, 'h': digest(path)}
            else:
                entries[rel] = {'t': 'o', 'm': mode, 'u': info.st_uid, 'g': info.st_gid}
    return entries


def compare_manifests(expected, observed):
    """Every path whose record differs, is missing, or is extra; the top level directory itself is not listed."""
    bad = [path for path in expected if expected[path] != observed.get(path)]
    bad += [path for path in observed if path not in expected]
    return sorted(set(bad))


class Host:
    def __init__(self, runner=None):
        self.r = runner or Runner()

    # -- observation (read-only) ---------------------------------------------------

    def docker_root(self):
        out = self.r.run(['docker', 'info', '--format', '{{.DockerRootDir}}'], timeout=60).stdout.strip()
        if not out.startswith('/'):
            raise Refused('docker root directory unknown')
        return Path(os.path.realpath(out))

    def writer_idle(self, owner=''):
        """Refuse while any Wazuh writer or unfinished transaction owns the host.

        A mutating action runs under the writer claim this hotfix took itself, so it names its owner and
        exactly that one writer marker is accepted; a read-only inspection names none and accepts nothing.
        Journals (agent-active.json, central-active.json) are never accepted: they mean an interrupted
        transaction that needs its own recovery.
        """
        for name in WRITER_MARKERS:
            path = ROOT / name
            if not (path.exists() or path.is_symlink()):
                continue
            if name == 'writer-active.json' and owner and self.owns_writer(path, owner):
                continue
            raise Refused('a Wazuh writer or unfinished transaction is active on this host (' + name
                          + '); recover or finish it before the migration')
        if owner and not (ROOT / 'writer-active.json').exists():
            raise Refused('this migration does not hold the Wazuh writer claim it must run under')

    @staticmethod
    def owns_writer(path, owner):
        if path.is_symlink() or not OWNER.fullmatch(owner):
            return False
        try:
            item = json.loads(path.read_text())
        except (OSError, ValueError):
            return False
        return isinstance(item, dict) and item.get('owner') == owner and item.get('component') == 'central'

    def containers(self):
        """name -> inspect record for every one of the three containers that exists; refuses unknown extras."""
        found = {}
        for service, name in CONTAINERS.items():
            result = self.r.run(['docker', 'inspect', name], allowed=(0, 1), timeout=60)
            if result.returncode == 1:
                continue
            try:
                found[service] = json.loads(result.stdout)[0]
            except (ValueError, IndexError) as exc:
                raise Refused('invalid native JSON probe') from exc
        return found

    def project_volumes(self):
        """The persistent volumes of the compose project, each proven local, label-owned and under the docker root."""
        root = self.docker_root()
        names = self.r.run(['docker', 'volume', 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + PROJECT],
                           timeout=60).stdout.split()
        volumes = []
        for name in sorted(names):
            if not SAFE_NAME.fullmatch(name):
                raise Refused('unsafe persistent volume name')
            info = self.r.json(['docker', 'volume', 'inspect', name], timeout=60)[0]
            labels = info.get('Labels') or {}
            if (info.get('Driver') != 'local' or info.get('Options')
                    or labels.get('com.docker.compose.project') != PROJECT
                    or Path(info.get('Mountpoint', '')) != root / 'volumes' / name / '_data'):
                raise Refused('unowned or non-local persistent volume')
            volumes.append({'name': name, 'mountpoint': str(root / 'volumes' / name / '_data'), 'labels': labels})
        return volumes

    def tree_bytes(self, paths):
        size = 0
        for path in paths:
            out = self.r.run(['du', '-sx', '--block-size=1', str(path)], timeout=600).stdout.split()
            try:
                size += int(out[0])
            except (ValueError, IndexError) as exc:
                raise Refused('invalid size probe') from exc
        return size

    @staticmethod
    def free_bytes(path):
        return shutil.disk_usage(path).free

    def need(self, size):
        return int(size * HEADROOM + FLOOR)

    def reader_present(self):
        """A host rsyslog reader of the Wazuh alerts (wazuh-alert-forward.yml tags every line it forwards)."""
        if not RSYSLOG_DIR.is_dir():
            return False
        for path in sorted(RSYSLOG_DIR.iterdir()):
            try:
                if path.is_file() and READER_TAG in path.read_text(errors='replace'):
                    return True
            except OSError:
                raise Refused('cannot read the rsyslog configuration to rule out a host reader')
        return False

    def agents(self):
        """Registered agents as (id, name, ip, status, version) from the running manager (server row excluded)."""
        out = self.r.run(['docker', 'exec', CONTAINERS['manager'], '/var/ossec/bin/agent_control', '-l'],
                         timeout=120).stdout
        agents = []
        for ident, name, ip, status in AGENT_LINE.findall(out):
            if ident == '000':
                continue
            info = self.r.run(['docker', 'exec', CONTAINERS['manager'], '/var/ossec/bin/agent_control', '-i', ident],
                              timeout=120).stdout
            found = re.search(r'Client version: (.*)', info)
            agents.append({'id': ident, 'name': name, 'ip': ip, 'status': status,
                           'version': found.group(1).strip() if found else '(null)'})
        return agents

    def native_version(self):
        """The manager's native release, read the way the coordinator's `manager-version` reads it.

        The coordinator refuses that read while any writer is active, and this run holds the writer claim on
        the target until the very end, so the same one-line read is done here (the same pattern, locked equal
        to the coordinator's by a regression test).
        """
        text = self.r.run(['docker', 'exec', CONTAINERS['manager'], '/var/ossec/bin/wazuh-control', 'info'],
                          timeout=60).stdout
        values = re.findall(r'^WAZUH_VERSION="v?(4\.14\.[0-9]+)"$', text, re.M)
        if len(values) != 1:
            raise Refused('unknown manager version')
        return {'version': values[0]}

    def agent_rows(self):
        """The server row included: the same count `agent_control -l | grep -c '^   ID:'` gives the spec."""
        out = self.r.run(['docker', 'exec', CONTAINERS['manager'], '/var/ossec/bin/agent_control', '-l'],
                         timeout=120).stdout
        return sum(1 for line in out.splitlines() if line.startswith('   ID:'))

    def indexer_get(self, path):
        """(HTTP status, body) of a GET to the indexer with the admin client certificate."""
        argv = ['docker', 'exec', CONTAINERS['indexer'], 'curl', '-sk', '--max-time', '60', '-w', '\n%{http_code}',
                '--cacert', INDEXER_CERTS + 'root-ca.pem', '--cert', INDEXER_CERTS + 'admin.pem',
                '--key', INDEXER_CERTS + 'admin-key.pem', INDEXER_URL + path]
        out = self.r.run(argv, timeout=120).stdout
        body, _, code = out.rpartition('\n')
        try:
            return int(code), body
        except ValueError as exc:
            raise Refused('invalid indexer response') from exc

    def indexer_post(self, path):
        argv = ['docker', 'exec', CONTAINERS['indexer'], 'curl', '-sk', '--max-time', '120', '-X', 'POST',
                '-o', '/dev/null', '-w', '%{http_code}', '--cacert', INDEXER_CERTS + 'root-ca.pem',
                '--cert', INDEXER_CERTS + 'admin.pem', '--key', INDEXER_CERTS + 'admin-key.pem', INDEXER_URL + path]
        return int(self.r.run(argv, timeout=180).stdout.strip() or 0)

    def alerts_docs(self):
        code, body = self.indexer_get('/wazuh-alerts-*/_count')
        if code == 404:
            return 0
        if code != 200:
            raise Refused('indexer document count unavailable')
        try:
            return int(json.loads(body)['count'])
        except (ValueError, KeyError, TypeError) as exc:
            raise Refused('invalid indexer count response') from exc

    def indices(self):
        code, body = self.indexer_get('/_cat/indices?format=json&h=index,health,docs.count')
        if code != 200:
            raise Refused('indexer index listing unavailable')
        try:
            rows = json.loads(body)
            return {row['index']: {'health': row['health'], 'docs': int(row['docs.count'] or 0)} for row in rows}
        except (ValueError, KeyError, TypeError) as exc:
            raise Refused('invalid indexer index listing') from exc

    def compose_location(self, containers):
        labels = containers['manager']['Config']['Labels']
        working = labels.get('com.docker.compose.project.working_dir', '')
        configs = labels.get('com.docker.compose.project.config_files', '')
        files = [item for item in configs.split(',') if item]
        if (not working or not files or labels.get('com.docker.compose.project') != PROJECT
                or not Path(working).is_absolute()):
            raise Refused('the manager container has no usable compose project labels')
        try:
            Path(os.path.realpath(working)).relative_to(COMPOSE_ROOT)
        except ValueError as exc:
            raise Refused('the compose project is not under ' + str(COMPOSE_ROOT)) from exc
        return {'working_dir': working, 'config_files': files}

    @staticmethod
    def route_source(dest):
        """The address this host uses to reach dest (what B will see as the client address)."""
        result = subprocess.run(['ip', '-4', 'route', 'get', dest], text=True, capture_output=True, timeout=30)
        found = re.search(r'\bsrc ([0-9.]+)', result.stdout)
        if result.returncode != 0 or not found:
            raise Refused('no route from this host to the target address')
        return found.group(1)

    def listening(self, port):
        out = self.r.run(['ss', '-ltn'], timeout=30).stdout
        return any(re.search(r':' + str(port) + r'\s', line) for line in out.splitlines())

    # -- actions ------------------------------------------------------------------

    def inspect_source(self, dest=''):
        if (AWAY.exists() or AWAY.is_symlink()):
            raise Refused('this host already migrated its Wazuh manager away; see migrated-away.json')
        self.writer_idle()
        found = self.containers()
        if sorted(found) != sorted(SERVICES):
            raise Refused('the manager, indexer and dashboard containers are not all present')
        for service, record in found.items():
            if not record['State']['Running']:
                raise Refused('the ' + service + ' container is not running')
        if self.reader_present():
            raise Refused('a host rsyslog reader of the Wazuh alerts is configured; the migration does not carry its state')
        volumes = self.project_volumes()
        if not volumes:
            raise Refused('the stack has no persistent volumes to migrate')
        compose = self.compose_location(found)
        agents = self.agents()
        null = [a['id'] for a in agents if a['version'] in ('(null)', '')]
        if null:
            raise Refused('unknown agent version in the manager registry (agent ID ' + null[0]
                          + '); fix the registry before migrating')
        mounts = {m['Destination']: m.get('Name', '') for m in found['manager']['Mounts'] if m['Type'] == 'volume'}
        etc_volume = mounts.get('/var/ossec/etc', '')
        if etc_volume not in [v['name'] for v in volumes]:
            raise Refused('the manager etc volume is not one of the project volumes')
        paths = [v['mountpoint'] for v in volumes] + [str(COMPOSE_ROOT)]
        size = self.tree_bytes(paths)
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        free = self.free_bytes(ROOT)
        # The cold backup is written on this host AFTER the stack stopped: a shortage found there is found when the
        # source is already down. Every refusal that can be predicted is made here, before any change (spec step 4).
        if free < self.need(size):
            raise Refused(INSUFFICIENT_BACKUP_ROOM)
        return {
            'containers': {s: {'ref': r['Config']['Image'], 'image_id': r['Image']} for s, r in found.items()},
            'images': images_arg(found),
            'volumes': [{'name': v['name'], 'labels': v['labels']} for v in volumes],
            'compose': compose, 'etc_volume': etc_volume, 'bytes': size,
            'root_free_bytes': free, 'need_bytes': self.need(size),
            'agents': agents, 'active': sum(1 for a in agents if a['status'].startswith('Active')),
            'docker_root': str(self.docker_root()),
            'route_src': self.route_source(dest) if dest else '',
        }

    def inspect_target(self, source_bytes):
        self.writer_idle()
        if not shutil.which('docker') or not shutil.which('ss'):
            raise Refused('docker or ss is not available on the target')
        self.r.run(['docker', 'compose', 'version'], timeout=60)
        if self.containers():
            raise Refused('the target already has a Wazuh central container')
        if self.project_volumes():
            raise Refused('the target already has Wazuh central volumes')
        leftovers = self.r.run(['docker', 'ps', '-aq', '--filter', 'name=single-node-wazuh'], timeout=60).stdout.split()
        if leftovers:
            raise Refused('the target already has Wazuh central containers')
        for path in (COMPOSE_ROOT, STAGING, JOURNAL, AWAY):
            if path.exists() or path.is_symlink():
                raise Refused('the target already has a trace of a Wazuh central stack (' + str(path) + ')')
        for port in SERVER_PORTS:
            if self.listening(port):
                raise Refused('a port the Wazuh manager needs is already in use on the target (' + str(port) + ')')
        root = self.docker_root()
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        need = self.need(source_bytes)
        staging_free, docker_free = self.free_bytes(ROOT), self.free_bytes(root)
        same = os.stat(ROOT).st_dev == os.stat(root).st_dev
        if (same and staging_free < need * 2) or (not same and (staging_free < need or docker_free < need)):
            raise Refused('insufficient capacity on the target for the staging copy and the restored data')
        return {'fresh': True, 'docker_root': str(root), 'free_bytes': docker_free, 'need_bytes': need}

    def key_generate(self, owner):
        self.check_owner(owner)
        private_dir(ROOT)
        path = ROOT / (KEY_PREFIX + owner)
        for name in (path, Path(str(path) + '.pub')):
            if name.exists() or name.is_symlink():
                raise Refused('a migration key already exists for this owner')
        self.r.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', KEY_MARK + '-' + owner, '-f', str(path)],
                   timeout=60)
        os.chmod(path, 0o600)
        return {'public_key': Path(str(path) + '.pub').read_text().strip()}

    def key_install(self, owner, public_key, source_address):
        self.check_owner(owner)
        if not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]{20,} ' + KEY_MARK + '-' + owner, public_key):
            raise Refused('the public key is not this migration key')
        if not re.fullmatch(r'[0-9a-f:.]{3,45}', source_address):
            raise Refused('the source address is not a numeric address')
        mode = ''
        for line in self.r.run(['sshd', '-T'], timeout=60).stdout.splitlines():
            if line.startswith('permitrootlogin '):
                mode = line.split()[1]
        if mode not in PERMIT_KEYS:
            raise Refused('the target sshd does not allow root login with a key; the migration needs it')
        private_dir(STAGING)
        ssh_dir = AUTHORIZED_KEYS.parent
        ssh_dir.mkdir(mode=0o700, exist_ok=True)
        line = ('restrict,from="' + source_address + '",command="tar -xpf - -C ' + str(STAGING)
                + ' --no-same-owner" ' + public_key + '\n')
        current = AUTHORIZED_KEYS.read_text() if AUTHORIZED_KEYS.exists() else ''
        if KEY_MARK + '-' + owner in current:
            raise Refused('a migration key for this owner is already authorized')
        atomic_write(AUTHORIZED_KEYS, current + ('' if not current or current.endswith('\n') else '\n') + line)
        return {'changed': True}

    def key_remove(self, owner, everything=False):
        removed = False
        if AUTHORIZED_KEYS.exists():
            text = AUTHORIZED_KEYS.read_text()
            marker = KEY_MARK + '-' if everything else KEY_MARK + '-' + owner
            kept = [line for line in text.splitlines(True) if marker not in line]
            if len(kept) != len(text.splitlines(True)):
                atomic_write(AUTHORIZED_KEYS, ''.join(kept))
                removed = True
        for path in sorted(ROOT.glob(KEY_PREFIX + ('*' if everything else owner + '*'))) if ROOT.is_dir() else []:
            if path.is_file() or path.is_symlink():
                path.unlink()
                removed = True
        return {'changed': removed}

    def pull_images(self, pairs):
        for ref, want in pairs:
            if not SAFE_REF.fullmatch(ref) or not IMAGE_ID.fullmatch(want):
                raise Refused('unsafe image reference or identity')
            self.r.run(['docker', 'pull', ref], timeout=3600)
            got = self.r.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', ref], timeout=60).stdout.strip()
            if got != want:
                raise Refused('the image the target obtains is not the image the source runs (' + ref + ')')
        return {'changed': True}

    def source_capacity(self):
        """(bytes to back up, bytes needed, bytes free) for the cold backup, measured now."""
        paths = [v['mountpoint'] for v in self.project_volumes()] + [str(COMPOSE_ROOT)]
        size = self.tree_bytes(paths)
        return size, self.need(size), self.free_bytes(ROOT)

    @staticmethod
    def policy_arg(record):
        """The `docker update --restart=` argument that puts a container's recorded restart policy back."""
        policy = (record.get('HostConfig', {}).get('RestartPolicy') or {})
        name = policy.get('Name') or 'no'
        if name == 'on-failure' and policy.get('MaximumRetryCount'):
            name += ':' + str(int(policy['MaximumRetryCount']))
        if not POLICY_ARG.fullmatch(name):
            raise Refused('a source container has a restart policy this migration cannot record')
        return name

    @staticmethod
    def policy_name(record):
        return (record.get('HostConfig', {}).get('RestartPolicy') or {}).get('Name') or 'no'

    def stop_source(self, owner, confirmed_version, confirmed_images):
        """Stop the source stack, after proving under the writer claim that it is still what the operator confirmed.

        The order is the point (class confirmed-state-not-rechecked-under-lock): Play A observed the source and the
        operator confirmed what it showed, but a supported manager upgrade, an image change or a new host reader can
        land between that observation and this claim. Everything the plan showed that this run relies on is read again
        here, under the claim, and compared with the confirmed values BEFORE the first call that changes the source
        (the journal, `docker update --restart=no`, `docker stop`): a mismatch refuses with SOURCE_CHANGED and leaves the
        source exactly as it was. The slow capacity measurement (`du` can take minutes) comes before the identity checks,
        so the window between reading the identity and acting on it is as short as it can be.
          1. the owner, and the confirmed values themselves are well formed (before any docker call);
          2. the writer claim this run holds, the cutover marker, the three containers running, the capacity;
          3. the three containers' image identities, the native version and the host reader, read now;
          4. only then are the restart policies recorded, the journal written and the stack stopped.
        """
        self.check_owner(owner)
        if not CONFIRMED_VERSION.fullmatch(confirmed_version or ''):
            raise Refused('stop-source needs the version and images the operator confirmed')
        try:
            wanted = parse_images(confirmed_images)
        except Refused as exc:
            raise Refused('stop-source needs the version and images the operator confirmed') from exc
        if len(wanted) != len(SERVICES) or any(not SAFE_REF.fullmatch(r) or not IMAGE_ID.fullmatch(i) for r, i in wanted):
            raise Refused('stop-source needs the version and images the operator confirmed')
        self.writer_idle(owner)
        if AWAY.exists() or AWAY.is_symlink():
            raise Refused('this host already migrated its Wazuh manager away; see migrated-away.json')
        found = self.containers()
        for service in SERVICES:
            if service not in found or not found[service]['State']['Running']:
                raise Refused('the stack is not running; refusing to start a migration')
        # The capacity Play A judged was measured before the writer claim: judge it again under the claim, before
        # anything is changed, so a refusal here leaves the source exactly as it was (no journal, no policy, no stop).
        size, need, free = self.source_capacity()
        if free < need:
            raise Refused(INSUFFICIENT_BACKUP_ROOM)
        # What the operator confirmed, read again now. The restart policies recorded below come from this same read,
        # so they are the policies of the containers whose images were just compared.
        found = self.containers()
        remaining = list(wanted)
        for service in SERVICES:
            if service not in found or not found[service]['State']['Running']:
                raise Refused('the stack is not running; refusing to start a migration')
            pair = (found[service]['Config']['Image'], found[service]['Image'])
            if pair not in remaining:
                raise Refused('the source runs ' + service + ' image ' + pair[0] + ' (' + pair[1][:19] + ') now, not the confirmed one; '
                              + SOURCE_CHANGED + '. ' + RERUN)
            remaining.remove(pair)
        now = self.native_version()['version']
        if now != confirmed_version:
            raise Refused('the source manager is at ' + now + ' now, the confirmed plan showed ' + confirmed_version + '; '
                          + SOURCE_CHANGED + '. ' + RERUN)
        if self.reader_present():
            raise Refused('a host rsyslog reader of the Wazuh alerts is configured; the migration does not carry its state')
        policies = {service: self.policy_arg(found[service]) for service in SERVICES}
        # The journal records the restart policies BEFORE they are changed: a run that dies at any later point can
        # put them back (resume-source), and the journal is the only place they are kept.
        self.journal(owner, 'source', 'stopping', policies=policies)
        # With restart: always (the official compose) a docker daemon restart during the cold backup would start the
        # stopped stack again, and two managers would hold one client.keys: from here the stack can only be started
        # by this migration.
        for service in SERVICES:
            self.r.run(['docker', 'update', '--restart=no', CONTAINERS[service]], timeout=60)
        for service, record in self.containers().items():
            if self.policy_name(record) != 'no':
                raise Refused('the restart policy of the ' + service + ' container is not no')
        # The expectations C5 and C13 compare against can only be measured while the manager still answers.
        agent_count = self.agent_rows()
        active = [a['id'] for a in self.agents() if a['status'].startswith('Active')]
        for service in ('manager', 'dashboard'):
            self.r.run(['docker', 'stop', '-t', '120', CONTAINERS[service]], timeout=300)
        self.indexer_post('/_refresh')
        previous, counts = -1, -1
        for _ in range(24):
            counts = self.alerts_docs()
            if counts == previous:
                break
            previous = counts
            time.sleep(5)
        else:
            raise Refused('the indexer document count did not settle after the manager stopped')
        state = {'alerts_docs': counts, 'indices': self.indices(), 'agent_count': agent_count,
                 'active_agent_ids': active}
        self.indexer_post('/_flush')
        self.r.run(['docker', 'stop', '-t', '300', CONTAINERS['indexer']], timeout=600)
        for service in SERVICES:
            if self.containers()[service]['State']['Running']:
                raise Refused('a container is still running after the stop')
        self.journal(owner, 'source', 'stopped')
        return state

    def resume_source(self, owner):
        """Undo stop-source while this host's data is still the only copy, and prove the stack is back.

        The cutover is decided by one durable fact, migrated-away.json on this host: once it exists the target owns
        the data and this action refuses, whatever the caller believes (two managers must never hold one client.keys).
        Before it, the stack is started, the restart policies stop-source recorded are put back, and only a stack
        that is verified running and answering lets the journal and this run's cold backup go. A journal of this run
        must record one valid policy for each of the three containers (recorded_policies): an incomplete one is
        refused before any docker call, with the journal and the cold backup kept, because the containers it does
        not cover would stay at restart=no behind a "verified" result.
        """
        if AWAY.exists() or AWAY.is_symlink():
            raise Refused('this host already migrated its Wazuh manager away; refusing to start it')
        self.check_owner(owner)
        self.writer_idle(owner)
        policies = recorded_policies(self.read_journal(), owner)
        mine = policies is not None
        policies = policies or {}
        found = self.containers()
        missing = [s for s in SERVICES if s not in found]
        if missing:
            raise Refused('a source container is missing (' + ', '.join(missing) + '); the stack cannot be restored')
        for service in START_ORDER:
            if not found[service]['State']['Running']:
                self.r.run(['docker', 'start', CONTAINERS[service]], timeout=300)
            if service == 'indexer':
                self.wait_indexer('indexer readiness wait')
        for service, wanted in sorted(policies.items()):
            self.r.run(['docker', 'update', '--restart=' + wanted, CONTAINERS[service]], timeout=60)
        self.wait_manager()
        restored = self.containers()
        for service in SERVICES:
            if service not in restored or not restored[service]['State']['Running']:
                raise Refused('the ' + service + ' container is not running after the restart')
            if service in policies and self.policy_arg(restored[service]) != policies[service]:
                raise Refused('the restart policy of the ' + service + ' container was not restored')
        self.indexer_ready()
        # Verified: the cold backup is a derived copy and the journal says nothing that a rerun needs (a stale
        # journal would make the next inspection refuse).
        out = ROOT / (OUT_PREFIX + owner)
        if out.is_dir() and not out.is_symlink():
            shutil.rmtree(out)
        if mine:
            JOURNAL.unlink()
        return {'verified': True, 'policies': {s: self.policy_name(restored[s]) for s in SERVICES}}

    def indexer_state(self):
        """The shard state one plain GET /_cluster/health gives (shard_state: None unless it is a 200 of the documented shape).

        A curl that fails at all raises Refused (indexer_get). The documented shape, not a capture from a target (kjelly/pilot#579).
        """
        code, body = self.indexer_get('/_cluster/health')
        return shard_state(code, body)

    def indexer_ready(self, seen=None):
        """Require the indexer to be at least yellow, and return its shard state. The one readiness predicate of this helper.

        A bare HTTP 200 is not enough (kjelly/pilot#579): the body's status must be in HEALTH_READY_STATUSES, so a red cluster
        or an answer that is not the documented shape is not ready. `seen`, when given, is emptied and then receives the state
        this call read (None when unreadable), so a wait can judge progress from the very GET its probe made instead of asking again.
        """
        if seen is not None:
            del seen[:]
        state = self.indexer_state()
        if seen is not None:
            seen.append(state)
        if state is None or state[0] not in HEALTH_READY_STATUSES:
            raise Refused('the indexer is not at least yellow')
        return state

    def wait_indexer(self, label, also=None):
        """Wait until the indexer is at least yellow (and `also()`, when given, does not refuse): the shared wait_with_progress.

        The deadline is judged by the shard state of the probe's own GET: it moves forward while shards initialize, relocate or get
        assigned (kjelly/pilot#579), stalls out after HEALTH_STALL_SECONDS without progress and ends at HEALTH_CEILING_SECONDS.
        """
        seen = []

        def probe():
            self.indexer_ready(seen)
            if also is not None:
                also()
        wait_with_progress(label, probe, lambda: seen[0] if seen else None)

    def wait_manager(self):
        """Wait until the manager answers `agent_control -l`. It has no shard state to show progress with, so its bound is the stall window."""
        wait_with_progress('manager answer wait', self.agent_rows, lambda: None)

    def backup(self, owner, facts):
        self.check_owner(owner)
        self.writer_idle(owner)
        found = self.containers()
        if any(r['State']['Running'] for r in found.values()):
            raise Refused('the stack must be stopped before the cold backup')
        volumes = self.project_volumes()
        paths = [v['mountpoint'] for v in volumes] + [str(COMPOSE_ROOT)]
        size = self.tree_bytes(paths)
        if self.free_bytes(ROOT) < self.need(size):
            raise Refused(INSUFFICIENT_BACKUP_ROOM)
        out = private_dir(ROOT / (OUT_PREFIX + owner))
        if any(out.iterdir()):
            raise Refused('the backup directory is not empty')
        trees = []
        for kind, name, source, labels in ([('volume', v['name'], Path(v['mountpoint']), v['labels']) for v in volumes]
                                           + [('compose', 'compose', COMPOSE_ROOT, {})]):
            files = tree_manifest(source)
            files_name = 'files-' + name + '.json'
            atomic_write(out / files_name, json.dumps(files, sort_keys=True))
            tar_name = ('vol-' if kind == 'volume' else '') + name + '.tar'
            self.r.run(['tar', *TAR_ARGS, '--sparse', '-cpf', str(out / tar_name), '-C', str(source), '.'], timeout=7200)
            self.r.run(['tar', '-tf', str(out / tar_name)], timeout=1800)
            trees.append({'kind': kind, 'name': name, 'tar': tar_name, 'tar_sha256': digest(out / tar_name),
                          'files': files_name, 'files_sha256': digest(out / files_name),
                          'file_count': len(files), 'labels': labels})
        manifest = {'version': 1, 'owner': owner, 'docker_root_source': str(self.docker_root()),
                    'compose_root': str(COMPOSE_ROOT), 'trees': trees, 'facts': facts}
        atomic_write(out / 'manifest.json', json.dumps(manifest, sort_keys=True))
        atomic_write(out / 'manifest.sha256', digest(out / 'manifest.json') + '\n')
        self.journal(owner, 'source', 'backed-up')
        return {'dir': str(out), 'bytes': size, 'trees': len(trees)}

    def send(self, owner, host, host_key, probe):
        self.check_owner(owner)
        if not re.fullmatch(r'[0-9a-f:.]{3,45}', host):
            raise Refused('the target address is not a numeric address')
        if not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]{20,}', host_key):
            raise Refused('the target host key is not an ed25519 public key')
        key = ROOT / (KEY_PREFIX + owner)
        if not key.is_file():
            raise Refused('this migration has no key')
        with tempfile.TemporaryDirectory(prefix='pilot-migrate-kh-', dir=str(ROOT)) as tmp:
            known = Path(tmp) / 'known_hosts'
            known.write_text(host + ' ' + host_key + '\n')
            ssh = ['ssh', '-i', str(key), '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
                   '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + str(known),
                   '-o', 'ConnectTimeout=20', '-o', 'ServerAliveInterval=30', 'root@' + host, 'true']
            if probe:
                tar = ['tar', '-cf', '-', '-T', '/dev/null']
            else:
                out = ROOT / (OUT_PREFIX + owner)
                if not (out / 'manifest.json').is_file():
                    raise Refused('there is no backup to send')
                tar = ['tar', '-cf', '-', '-C', str(out), '.']
            try:
                producer = subprocess.Popen(tar, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                consumer = subprocess.run(ssh, stdin=producer.stdout, capture_output=True, timeout=14400)
                producer.stdout.close()
                produced = producer.wait(timeout=60)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise Refused('the transfer to the target failed or timed out') from exc
        if consumer.returncode != 0 or produced != 0:
            raise Refused('the transfer to the target failed')
        return {'changed': not probe}

    def stage_verify(self, owner):
        self.check_owner(owner)
        manifest = self.load_manifest(owner)
        expected = {'manifest.json', 'manifest.sha256'}
        for tree in manifest['trees']:
            expected |= {tree['tar'], tree['files']}
            for field, name in (('tar_sha256', tree['tar']), ('files_sha256', tree['files'])):
                if digest(STAGING / name) != tree[field]:
                    raise Refused('a staged file does not match its checksum (' + name + ')')
        present = {p.name for p in STAGING.iterdir()}
        if present != expected:
            raise Refused('the staging directory does not hold exactly the backup')
        return {'ok': True, 'trees': len(manifest['trees'])}

    def load_manifest(self, owner):
        path = STAGING / 'manifest.json'
        if not path.is_file() or (STAGING / 'manifest.sha256').read_text().strip() != digest(path):
            raise Refused('the staged manifest is missing or does not match its checksum')
        manifest = json.loads(path.read_text())
        if manifest.get('version') != 1 or manifest.get('owner') != owner:
            raise Refused('the staged backup does not belong to this migration')
        for tree in manifest['trees']:
            for field in ('tar', 'files'):
                if not SAFE_NAME.fullmatch(tree[field]):
                    raise Refused('unsafe name in the staged manifest')
            if tree['kind'] == 'volume' and not SAFE_NAME.fullmatch(tree['name']):
                raise Refused('unsafe volume name in the staged manifest')
        return manifest

    def restore(self, owner):
        self.check_owner(owner)
        self.writer_idle(owner)
        manifest = self.load_manifest(owner)
        if self.containers() or self.project_volumes() or COMPOSE_ROOT.exists():
            raise Refused('the target is no longer fresh')
        self.journal(owner, 'target', 'restoring')
        root = self.docker_root()
        mismatches = 0
        for tree in manifest['trees']:
            tar = STAGING / tree['tar']
            files = json.loads((STAGING / tree['files']).read_text())
            if tree['kind'] == 'volume':
                labels = [x for k, v in sorted(tree['labels'].items()) for x in ('--label', k + '=' + v)]
                self.r.run(['docker', 'volume', 'create', *labels, tree['name']], timeout=120)
                target = root / 'volumes' / tree['name'] / '_data'
                if Path(self.r.json(['docker', 'volume', 'inspect', tree['name']], timeout=60)[0]['Mountpoint']) != target:
                    raise Refused('the created volume is not where the docker root says')
            else:
                target = COMPOSE_ROOT
                target.mkdir(mode=0o755, parents=True)
            self.r.run(['tar', *TAR_ARGS, '--same-owner', '--same-permissions', '-xpf', str(tar), '-C', str(target)],
                       timeout=7200)
            bad = compare_manifests(files, tree_manifest(target))
            # The root directory's own mode/owner is not part of the file manifest; the contents are.
            mismatches += len(bad)
        self.journal(owner, 'target', 'restored')
        return {'manifest_mismatches': mismatches, 'trees': len(manifest['trees']),
                'compose': self.manifest_compose(manifest)}

    @staticmethod
    def manifest_compose(manifest):
        return manifest['facts'].get('compose', {})

    def start_target(self, owner, working_dir, config_files):
        self.check_owner(owner)
        self.writer_idle(owner)
        for path in [working_dir] + config_files:
            try:
                Path(os.path.realpath(path)).relative_to(COMPOSE_ROOT)
            except ValueError as exc:
                raise Refused('a compose path is not under ' + str(COMPOSE_ROOT)) from exc
        argv = ['docker', 'compose', '--project-name', PROJECT, '--project-directory', working_dir]
        for path in config_files:
            argv += ['-f', path]
        self.r.run(argv + ['up', '-d', '--pull', 'never'], timeout=1800)

        def stack_up():
            found = self.containers()
            if sorted(found) != sorted(SERVICES) or not all(r['State']['Running'] for r in found.values()):
                raise Refused('the stack containers are not all running')
            if self.agent_rows() < 1:
                raise Refused('the manager lists no agent row yet')
        # The restored indexer recovers its shards before it answers: the same wait as the coordinator's (kjelly/pilot#579), not
        # the fixed 900 s it was before.
        self.wait_indexer('restored stack start wait', stack_up)
        self.journal(owner, 'target', 'started')
        return {'changed': True}

    def observe_target(self, wait_agents, agent_ids):
        keys = self.r.run(['docker', 'exec', CONTAINERS['manager'], 'sha256sum', '/var/ossec/etc/client.keys'],
                          timeout=60).stdout.split()[0]
        deadline = time.time() + wait_agents
        active = []
        while True:
            active = [a['id'] for a in self.agents() if a['status'].startswith('Active')]
            if all(i in active for i in agent_ids) or time.time() >= deadline:
                break
            time.sleep(5)
        return {'client_keys_sha256': keys, 'agent_count': self.agent_rows(), 'alerts_docs': self.alerts_docs(),
                'active_agent_ids': active}

    def source_facts(self, etc_volume):
        """What the result marker needs from A: client.keys of A's etc volume, read from the stopped volume."""
        for volume in self.project_volumes():
            if volume['name'] == etc_volume:
                return {'client_keys_sha256': digest(Path(volume['mountpoint']) / 'client.keys')}
        raise Refused('the manager etc volume is not one of the project volumes')

    def write_result(self, data):
        for key, kind in RESULT_KEYS.items():
            if key not in data or not isinstance(data[key], kind):
                raise Refused('the result marker is missing or mistyped: ' + key)
        if set(data) != set(RESULT_KEYS):
            raise Refused('the result marker has unknown keys')
        ids = data['active_agent_ids']
        if not all(isinstance(i, str) and re.fullmatch(r'[0-9]{3,}', i) for i in ids):
            raise Refused('the active agent IDs are not agent IDs')
        if not re.fullmatch(r'[0-9a-f]{64}', data['client_keys_sha256']):
            raise Refused('the client.keys checksum is not a sha256')
        # One key per line, every value on one line: the spec rows read them with sed.
        lines = ['  ' + json.dumps(key) + ': ' + json.dumps(data[key]) for key in sorted(data)]
        atomic_write(RESULT, '{\n' + ',\n'.join(lines) + '\n}\n', 0o644)
        return {'changed': True}

    def finish_source(self, owner, target, version):
        """Leave the source stopped for good. The commit point is the migrated-away marker, one atomic write.

        Everything before it can still be undone (resume-source), so every check and the 'retiring' journal come
        first and any failure of them is a failure BEFORE the cutover. Nothing after the marker may fail the action:
        the cutover has happened, and a bookkeeping failure must not make a caller undo it.
        """
        self.check_owner(owner)
        self.writer_idle(owner)
        found = self.containers()
        for service in SERVICES:
            if service not in found:
                raise Refused('a source container is missing; the stack cannot be retired')
        if any(r['State']['Running'] for r in found.values()):
            raise Refused('the source stack must be stopped before it is retired')
        # stop-source already set restart: no on all three (so a docker restart could never start the stack during
        # the backup); retiring only verifies it. restart: always would start the stack again after a reboot, and two
        # managers would then hold the same client.keys.
        for service in SERVICES:
            if self.policy_name(found[service]) != 'no':
                raise Refused('the restart policy of a retired container is not no')
        self.journal(owner, 'source', 'retiring')
        record = json.dumps({'target': target, 'version': version,
                             'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}, sort_keys=True) + '\n'
        try:
            atomic_write(AWAY, record, 0o644)
        except OSError:
            # The write is one rename: either the marker exists whole (the cutover happened, and the failure was
            # after the rename) or it does not exist at all (nothing happened). Only the file says which.
            if not (AWAY.is_file() and not AWAY.is_symlink()):
                raise
        result = {'changed': True}
        try:
            self.journal(owner, 'source', 'retired')
        except (OSError, Refused) as exc:
            result['journal_note'] = 'the journal was not updated after the cutover (' + type(exc).__name__ + ')'
        return result

    def project_containers(self):
        """Names of every container of the compose project, running or not."""
        out = self.r.run(['docker', 'ps', '-a', '--filter', 'label=com.docker.compose.project=' + PROJECT,
                          '--format', '{{.Names}}'], timeout=60).stdout.split()
        for name in out:
            if not SAFE_NAME.fullmatch(name):
                raise Refused('unsafe container name')
        return sorted(out)

    def stop_target(self, owner):
        """Remove the containers this run created on the target and prove that none is left.

        This is the step that has to be proven before the source may be started again: the source and the target
        must never both run a manager. Volumes, the compose root and staging are cleanup-target's.
        """
        self.check_owner(owner)
        self.writer_idle(owner)
        mark = self.read_journal()
        if mark and (mark.get('owner') != owner or mark.get('role') != 'target'):
            raise Refused('the target journal does not belong to this migration')
        names = self.project_containers()
        if not mark:
            if names:
                raise Refused('the target has containers of the compose project but no journal of this migration; refusing to remove them')
            return {'stopped': True, 'noop': True, 'remaining': []}
        for name in names:
            self.r.run(['docker', 'rm', '-f', name], timeout=300)
        left = self.project_containers()
        if left:
            raise Refused('containers of the compose project remain on the target: ' + ', '.join(left))
        return {'stopped': True, 'remaining': []}

    def cleanup_target(self, owner):
        """Remove what this run created on the target. Only after the journal says this run was restoring."""
        self.check_owner(owner)
        self.writer_idle(owner)
        mark = self.read_journal()
        if not mark:
            # The run failed before the restore began: the only thing it created here is the staging directory
            # (inspect-target proved there was none before it).
            if STAGING.exists():
                shutil.rmtree(STAGING)
            return {'changed': True}
        if mark.get('owner') != owner or mark.get('role') != 'target':
            raise Refused('the target journal does not belong to this migration')
        found = self.containers()
        for name in found.values():
            self.r.run(['docker', 'rm', '-f', name['Name'].lstrip('/')], timeout=300)
        for volume in self.project_volumes():
            self.r.run(['docker', 'volume', 'rm', '-f', volume['name']], timeout=300)
        if COMPOSE_ROOT.exists():
            shutil.rmtree(COMPOSE_ROOT)
        if STAGING.exists():
            shutil.rmtree(STAGING)
        JOURNAL.unlink()
        return {'changed': True}

    def cleanup_staging(self, owner):
        self.check_owner(owner)
        if STAGING.exists():
            shutil.rmtree(STAGING)
        return {'changed': True}

    def read_journal(self):
        """The journal as a dict; {} only when there is none. A journal that exists but cannot be read is a refusal:
        read as 'no journal' it would let resume-source report a verified stack while the restart policies it
        recorded stay lost, let cleanup-target report a cleanup that removed nothing, and let a later phase write a
        journal without the policies."""
        try:
            text = JOURNAL.read_text()
        except FileNotFoundError:
            return {}
        except OSError as error:
            raise Refused('the journal cannot be read: ' + error.__class__.__name__)
        try:
            mark = json.loads(text)
        except ValueError:
            raise Refused('the journal is not valid JSON')
        if not isinstance(mark, dict):
            raise Refused('the journal is not a JSON object')
        return mark

    def clear_journal(self, owner):
        """Remove this run's own journal once the migration is over (a journal of another run is left alone)."""
        self.check_owner(owner)
        mark = self.read_journal()
        if mark and mark.get('owner') == owner:
            JOURNAL.unlink()
            return {'changed': True}
        return {'changed': False}

    def journal(self, owner, role, phase, policies=None):
        """Record the phase this run reached. A source journal carries the restart policies stop-source recorded
        through every later phase: they must still be there when a late failure asks resume-source to put them back."""
        self.check_owner(owner)
        private_dir(ROOT)
        item = {'owner': owner, 'role': role, 'phase': phase}
        if role == 'source':
            if policies is None:
                prior = self.read_journal()
                if prior.get('owner') == owner and prior.get('role') == 'source':
                    policies = prior.get('policies')
            if policies:
                item['policies'] = policies
        atomic_write(JOURNAL, json.dumps(item, sort_keys=True) + '\n')
        return {'phase': phase}

    @staticmethod
    def check_owner(owner):
        if not OWNER.fullmatch(owner or ''):
            raise Refused('invalid migration owner')


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=[
        'inspect-source', 'inspect-target', 'key-generate', 'key-install', 'key-remove', 'pull-images',
        'stop-source', 'resume-source', 'stop-target', 'backup', 'send', 'stage-verify', 'restore', 'start-target',
        'observe-target', 'target-version', 'source-facts', 'write-result', 'finish-source', 'cleanup-target', 'cleanup-staging',
        'clear-journal', 'journal'])
    parser.add_argument('--owner', default='')
    parser.add_argument('--dest', default='')
    parser.add_argument('--source-bytes', type=int, default=0)
    parser.add_argument('--public-key', default='')
    parser.add_argument('--source-address', default='')
    parser.add_argument('--all', action='store_true')
    parser.add_argument('--images', default='')
    parser.add_argument('--confirmed-version', default='')
    parser.add_argument('--host', default='')
    parser.add_argument('--host-key', default='')
    parser.add_argument('--probe', action='store_true')
    parser.add_argument('--facts', default='{}')
    parser.add_argument('--working-dir', default='')
    parser.add_argument('--config-files', default='')
    parser.add_argument('--wait-agents', type=int, default=0)
    parser.add_argument('--agent-ids', default='')
    parser.add_argument('--etc-volume', default='')
    parser.add_argument('--data', default='{}')
    parser.add_argument('--target', default='')
    parser.add_argument('--version', default='')
    parser.add_argument('--role', default='')
    parser.add_argument('--phase', default='')
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print(json.dumps(typed_error('refused', 'must run as root')))
        return 1
    host = Host()
    try:
        action = args.action
        if action == 'inspect-source':
            result = host.inspect_source(args.dest)
        elif action == 'inspect-target':
            result = host.inspect_target(args.source_bytes)
        elif action == 'key-generate':
            result = host.key_generate(args.owner)
        elif action == 'key-install':
            result = host.key_install(args.owner, args.public_key, args.source_address)
        elif action == 'key-remove':
            result = host.key_remove(args.owner, args.all)
        elif action == 'pull-images':
            result = host.pull_images(parse_images(args.images))
        elif action == 'stop-source':
            result = host.stop_source(args.owner, args.confirmed_version, args.images)
        elif action == 'resume-source':
            result = host.resume_source(args.owner)
        elif action == 'stop-target':
            result = host.stop_target(args.owner)
        elif action == 'backup':
            result = host.backup(args.owner, json.loads(args.facts))
        elif action == 'send':
            result = host.send(args.owner, args.host, args.host_key, args.probe)
        elif action == 'stage-verify':
            result = host.stage_verify(args.owner)
        elif action == 'restore':
            result = host.restore(args.owner)
        elif action == 'start-target':
            result = host.start_target(args.owner, args.working_dir, [c for c in args.config_files.split(',') if c])
        elif action == 'observe-target':
            result = host.observe_target(args.wait_agents, [i for i in args.agent_ids.split(',') if i])
        elif action == 'target-version':
            result = host.native_version()
        elif action == 'source-facts':
            result = host.source_facts(args.etc_volume)
        elif action == 'write-result':
            result = host.write_result(json.loads(args.data))
        elif action == 'finish-source':
            result = host.finish_source(args.owner, args.target, args.version)
        elif action == 'cleanup-target':
            result = host.cleanup_target(args.owner)
        elif action == 'cleanup-staging':
            result = host.cleanup_staging(args.owner)
        elif action == 'clear-journal':
            result = host.clear_journal(args.owner)
        else:
            result = host.journal(args.owner, args.role, args.phase)
    except Refused as exc:
        print(json.dumps(typed_error('refused', exc)))
        return 1
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps(typed_error('native', type(exc).__name__)))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
