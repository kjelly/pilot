#!/usr/bin/env python3
"""Wazuh's bounded release policy and durable, private upgrade transactions.

Read-only observations of a central stack's and an agent's effective Wazuh release, one
deterministic compatibility plan, and the native package guard of an agent (APT hold plus
preference, or an owned DNF versionlock rule), including the signed exact fresh RPM install
path. The invariant for every agent with an observed manager M: installed agent V <= M before
and after apply. A fresh install is exactly the requested release, or M; a compatible
installed agent is kept as-is. A release change of an agent or of an existing central stack
is a typed refusal before the first mutation unless the operator authorized a controlled
upgrade (wazuh_upgrade). A central stack may only move along CENTRAL_TRANSITIONS; an agent upgrade
is only ever to 4.14.9. An authorized upgrade runs as a durable transaction below. A caller that confirmed
a specific source release with its operator (the hotfix) passes it as upgrade_only_from and the coordinator
re-checks it under the writer lock: the release found there decides between "upgrade", "already at the
target, change nothing" and a typed refusal, so a release that moved in between is never acted on.

Central transactions hold flock for their complete lifetime. Agent transactions
span Ansible package tasks: a durable owner/phase journal reserves the resource,
and each transition checks that owner under flock. Debian installation remains
in apt-package-install.yml, including recovery; this module only probes APT
plans and never performs an APT/dpkg installation.
"""
import argparse
import contextlib
import configparser
import copy
import errno
import fcntl
import hashlib
import ipaddress
import importlib.util
import io
import fnmatch
import glob
import json
import os
import pwd
import grp
from decimal import Decimal
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import threading
import time
import uuid
from urllib.parse import urlsplit


ROOT = Path('/var/backups/pilot/wazuh')
SERVICES = ('wazuh.manager', 'wazuh.indexer', 'wazuh.dashboard')
VERSION = re.compile(r'^4\.14\.(0|[1-9][0-9]*)$')
CENTRAL_RECOVERY = {
    'reserved': 'resume-old', 'stopping': 'resume-old',
    'backed-up': 'restore-old', 'switching': 'restore-old',
    'validating': 'restore-old', 'recovering': 'restore-old',
    'committed': 'complete-target', 'recovered': 'complete-old',
    'recovered-before-switch': 'complete-old',
}
AGENT_RECOVERY = {
    'reserved': 'resume-old', 'staged': 'resume-old', 'stopping': 'resume-old',
    'backed-up': 'restore-old', 'installing': 'restore-old', 'recovering': 'restore-old',
    'restored': 'verify-old', 'committed': 'verify-target', 'recovered': 'verify-old',
    'recovered-before-install': 'resume-old',
}
# The only central release changes an explicit upgrade (wazuh_upgrade) may perform, as (source, target).
# It is the single source: the transition rule, the Compose directory an upgraded stack may keep and the image
# selectors that are rewritten are all derived from it. The hotfix's target constant, the typed refusal text
# in Central.execute and the spec/runbook/example tables are kept equal to it by tests (Issue #488). Agents
# are a separate rule (agent_plan) and are not listed here.
CENTRAL_TRANSITIONS = (('4.14.1', '4.14.9'), ('4.14.1', '4.14.11'))
# The one exception to "a host process that holds a Wazuh producer source FD is refused" (kjelly/pilot#559): read-only readers of the
# Wazuh logs volume that another pilot role runs next to the stack (log-shipping's pilot-promtail tails alerts/alerts.json). A
# container is admitted only while KnownObservers.verify holds for every field below and the process is its init process; a central
# transaction stops it before the stack and restarts the SAME container in every terminal path (Central.finish). This is a constant,
# not an inventory input: an operator cannot widen who may hold the source. internal/spec/wazuh_known_observers_regression_test.go
# keeps it equal to log-shipping-apply.yml, and fails when another container mounts the Wazuh logs without being listed here.
KNOWN_OBSERVERS = (
    {'name': 'pilot-promtail', 'repository': 'grafana/promtail', 'exe': '/usr/bin/promtail'},
)

# The one start budget of wazuh-agent.service, in seconds (Issue #475). Upstream ships the unit Type=forking with
# `TimeoutSec=45` for start and stop, and `wazuh-control start` of a host with a huge process table or a saturated CPU
# takes longer: systemd then ends the start with Result=timeout and the apply fails (and its rollback used to leave the
# agent disabled). pilot manages ONE fixed drop-in, AgentStartBudget.DROPIN, that sets only `TimeoutStartSec` to this
# value; TimeoutStopSec is deliberately not touched. It is a constant, not an inventory variable: a per-host value
# would be a second thing to keep equal to every client-side wait below. An operator who needs another value overrides
# it with a later-sorting drop-in (`override.conf`); `TimeoutStartUSec` in spec row C12 then shows the difference.
# Every other number here is derived from these two, and tests keep audit-whodata.py, the playbooks and spec row C12
# equal to them (TestRegression_WazuhAgentStartBudgetHasOneSource).
AGENT_START_BUDGET = 300
AGENT_STOP_TIMEOUT = 45  # upstream TimeoutStopSec of wazuh-agent.service (unchanged by pilot)
AGENT_WAIT_MARGIN = 30
SERVICE_WAIT = 90  # what a plain start or stop of an ordinary unit (auditd, a stop of the agent) may take
# A client-side wait on `systemctl start` / `restart` must outlast the unit's own budget, or pilot would give up and report a
# failure while systemd is still (successfully) starting the agent. systemctl blocks until the job ends, so a start that
# fails at once (broken configuration) still returns at once: the margin is only paid when systemd itself is waiting.
AGENT_START_WAIT = AGENT_START_BUDGET + AGENT_WAIT_MARGIN
AGENT_RESTART_WAIT = AGENT_STOP_TIMEOUT + AGENT_START_BUDGET + AGENT_WAIT_MARGIN


class Refused(RuntimeError):
    pass


class ObserverRestartFailed(Refused):
    """The transaction reached its terminal phase but a known source observer it stopped did not restart.

    The journal and the host writer are retained (a rerun with wazuh_recover=true retries only the restart), and the
    failure handler of Central.execute must not run another recovery over an already finished transaction.
    """


class LayoutRefused(Refused):
    """A refusal of ScopeLayout.inspect whose text already says which inspection gave it up, and where it knows, the directory.

    ScopeLayout.inspect adds the inspection (`[<purpose>]`) to every other refusal that leaves it; this is how it tells the two
    apart so that nothing is named twice (kjelly/pilot#578).
    """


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

# typed_error() keeps this many characters and no more; the failure chain below is composed to fit it.
TYPED_ERROR_LIMIT = 300
CAUSE_SEPARATOR = ' | caused by: '
CAUSE_DEPTH = 4  # the refusal itself and at most three causes
NON_REFUSAL_CAUSE = 'non-refusal error'


def typed_error(kind, text):
    """Bounded, secret-free failure field for Ansible output.

    A typed failure is what the operator sees when a coordinator task fails, so
    it must stay readable without no_log. kind is a closed set. text is only
    ever a fixed Refused literal (or refusal_text's chain of them) or the generic
    native message (a regression test scans every Refused() call site for
    non-literal arguments); it is still reduced to printable ASCII without
    quote, backslash or brace, so it needs no JSON escaping, cannot carry Jinja
    markers into Ansible's templating, and can be extracted by a strict pattern.
    Tool stdout/stderr/argv never reach it.
    """
    assert kind in ('refused', 'native')
    return {'error': re.sub(r'[^ !#-\[\]-z|~]', '?', str(text))[:TYPED_ERROR_LIMIT], 'error_kind': kind}


def fair_shares(sizes, budget):
    """Split budget between parts: a part that fits keeps all of it and only the longer parts are cut, to equal shares."""
    shares = [0] * len(sizes)
    remaining = budget
    for position, index in enumerate(sorted(range(len(sizes)), key=lambda i: sizes[i])):
        shares[index] = min(sizes[index], remaining // (len(sizes) - position))
        remaining -= shares[index]
    return shares


def refusal_text(failure):
    """What main() prints for a Refused: its own message, then what it was raised because of.

    A failure that wraps another (`raise Refused(...) from cause`, or one raised while another was being handled) used to print
    only the outer message, `central upgrade failed AND recovery failed; persistent journal retained`, with no reason at all
    (kjelly/pilot#576). The chain is followed through __cause__ and __context__ (an explicit `from None` ends it) and rendered as
    `outer | caused by: inner | caused by: ...`, at most CAUSE_DEPTH parts.

    ONLY a Refused contributes its text: every Refused message is a fixed literal or a reviewed composition
    (TypedErrorContractTests), so it is as safe to print as the outer one. Any other exception (OSError, a subprocess failure,
    a KeyError over a parsed document) can carry a path, an argv or a value, so it never contributes its text and the walk stops
    there. A deliberate `from <not a Refused>` is a cause worth saying exists: it contributes the fixed NON_REFUSAL_CAUSE. An
    implicit __context__ that is not a Refused is only "being handled when this was raised", which also holds for an unrelated
    exception (a contextmanager that yields inside its `except` hands it to every refusal raised in the `with` body): it adds
    nothing. A link whose text the part before it already quotes (the wait's `last probe: ...`) is not printed again, and the
    walk goes on through it. A refusal with no cause is printed exactly as before. When the parts do not fit TYPED_ERROR_LIMIT
    each keeps an equal share of what is left, so a long outer message never cuts the inner reasons away (typed_error would
    cut the end).
    """
    texts, seen, node, deliberate = [], set(), failure, True
    while node is not None and id(node) not in seen and len(texts) < CAUSE_DEPTH:
        seen.add(id(node))
        if not isinstance(node, Refused):
            if deliberate:
                texts.append(NON_REFUSAL_CAUSE)
            break
        if not texts or str(node) not in texts[-1]:  # a link the previous part already quotes adds nothing
            texts.append(str(node))
        if node.__cause__ is not None:
            node, deliberate = node.__cause__, True
        elif not node.__suppress_context__:
            node, deliberate = node.__context__, False
        else:
            node = None
    if len(texts) == 1:
        return texts[0]
    shares = fair_shares([len(text) for text in texts], TYPED_ERROR_LIMIT - len(CAUSE_SEPARATOR) * (len(texts) - 1))
    return CAUSE_SEPARATOR.join(
        text if len(text) <= share else (text[:share - 3] + '...' if share > 3 else text[:share])
        for text, share in zip(texts, shares))


def version(value):
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise Refused('unsupported Wazuh release; expected stable 4.14.x')
    return tuple(map(int, value.split('.')))


def desired(common='', legacy=''):
    if common and legacy and common != legacy:
        raise Refused('wazuh_version conflicts with wazuh_docker_version')
    result = common or legacy or '4.14.1'
    version(result)
    return result


def central_sources(target):
    """Every release from which an explicit central upgrade to target is listed."""
    return tuple(source for source, destination in CENTRAL_TRANSITIONS if destination == target)


def agent_plan(installed, manager, requested='', upgrade=False):
    """Separate observed compatibility from an operator's desired release."""
    if manager:
        version(manager)
    if installed:
        # Only known Wazuh packaging is accepted; epoch/build surprises fail.
        match = re.fullmatch(r'(4\.14\.(?:0|[1-9][0-9]*))-([1-9][0-9]*)', installed)
        if not match:
            raise Refused('unknown installed Wazuh agent package version')
        current = match[1]
        if manager and version(current) > version(manager):
            raise Refused('installed Wazuh agent is newer than the observed manager')
    else:
        current = ''
    target = requested or (current if current else manager) or '4.14.1'
    version(target)
    if manager and version(target) > version(manager):
        raise Refused('requested Wazuh agent is newer than the observed manager')
    if current and version(target) < version(current):
        raise Refused('Wazuh agent downgrade refused')
    change = bool(current and target != current)
    if change and not manager:
        raise Refused('controlled agent upgrade requires an observed manager version')
    if change and (not upgrade or target != '4.14.9'):
        raise Refused('agent upgrade requires wazuh_upgrade=true and target 4.14.9')
    return {'installed': installed, 'version': target, 'package': target + '-1' if change or not installed else installed,
            'change': change, 'install': not installed, 'manager': manager}


# The three pinned inspection helpers (pilot-wazuh-heartbeat inspect-reader, pilot-wazuh-delivery
# local, which also runs pilot-siem-relp-check) read when rsyslog started from `systemctl show` and
# date(1) in whatever zone they run in; their digests are pinned by the journal (kjelly/pilot#502): heartbeat and relp-check keep
# their bytes, delivery may change only together with a HELPER_SUCCESSORS entry (kjelly/pilot#593), and the pinned check_local
# still reads the start time as it always did, so this zone rule stays with the caller.
# Without TZ=UTC the text ends in the local zone's abbreviation, which uutils date (the Ubuntu 25.10+
# default) reads from its own table (CST is US Central, 14 h off in Asia/Taipei): the start time is
# read late and a config newer than rsyslog is judged loaded. Only the three places that start a
# pinned helper pass this (kjelly/pilot#534); the rest of the coordinator's commands keep the
# caller's zone.
PINNED_HELPER_ENV = {'TZ': 'UTC'}


class Runner:
    def run(self, argv, cwd=None, allowed=(0,), timeout=900, input=None, operation=None, env=None):
        label = operation or str(argv[0])
        try:
            result = subprocess.run([str(a) for a in argv], cwd=cwd, input=input,
                                    text=True, capture_output=True, timeout=timeout,
                                    env={**os.environ, 'LC_ALL': 'C', **(env or {})})
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise Refused('operation unavailable or timed out: ' + label) from exc
        if result.returncode not in allowed:
            # Tool stderr can include credentials. Never put it in Ansible output.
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


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refused('durable artifact is not a regular file')
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(Path(path).parent)


def sync_tree(path):
    path = Path(path)
    if not path.is_dir():
        sync_file(path)
        return
    for directory, _, files in os.walk(path, topdown=False, followlinks=False):
        for name in files:
            filename = Path(directory) / name
            if stat.S_ISREG(filename.lstat().st_mode):
                sync_file(filename)
        sync_directory(directory)
    sync_directory(path.parent)


def durable_unlink(path):
    """Restore absence durably, including an already absent replay target."""
    path = Path(path)
    canonical(path.parent)
    if path.exists() or path.is_symlink():
        if path.is_dir() and not path.is_symlink():
            raise Refused('absence restoration expected a file')
        path.unlink()
    sync_directory(path.parent)


def private_dir(path):
    path = Path(path)
    # Reject symlink parents, including a symlink introduced at a prior step.
    for parent in reversed((path, *path.parents)):
        if parent.exists() or parent.is_symlink():
            info = parent.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise Refused('unsafe backup directory')
        else:
            parent.mkdir(mode=0o700)
            sync_directory(parent.parent)
            sync_directory(parent)
    if path.stat().st_uid != os.geteuid():
        raise Refused('backup directory has a different owner')
    path.chmod(0o700)
    sync_directory(path)
    return path


def canonical(path):
    """Return an absolute path only if every existing ancestor is non-symlink."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise Refused('non-canonical transaction path')
    for parent in (path, *path.parents):
        if parent.is_symlink():
            raise Refused('transaction path contains a symlink')
    return path.resolve()


def disjoint(paths, backup):
    paths = [canonical(path) for path in paths]
    backup = canonical(backup)
    for index, path in enumerate(paths):
        if path == backup or path in backup.parents or backup in path.parents:
            raise Refused('backup overlaps transaction source data')
        for other in paths[index + 1:]:
            if path == other or path in other.parents or other in path.parents:
                raise Refused('transaction backup sources overlap')


class MountTable:
    """The current host mount namespace, including same-device bind mounts."""
    def __init__(self, text=None):
        if text is None:
            text = Path('/proc/self/mountinfo').read_text()
        self.rows = []
        for line in text.splitlines():
            fields, separator, filesystem = line.partition(' - ')
            fields, filesystem = fields.split(), filesystem.split()
            if not separator or len(fields) < 6 or len(filesystem) < 3 or not re.fullmatch(r'[0-9]+:[0-9]+', fields[2]):
                raise Refused('unknown host mount namespace')
            decode = lambda value: re.sub(r'\\(040|011|012|134)', lambda m: chr(int(m[1], 8)), value)
            root, point = Path(decode(fields[3])), Path(decode(fields[4]))
            if not point.is_absolute() or '..' in root.parts or '..' in point.parts:
                raise Refused('non-canonical host mount namespace')
            # Kernel object mounts (e.g. nsfs net:[inode]) have no filesystem
            # root; they are kept only so a descendant mount is still seen.
            root = root if root.is_absolute() else None
            self.rows.append({'id': fields[0], 'device': fields[2], 'root': root, 'point': point,
                              'writable': 'rw' in fields[5].split(',')})
        if not self.rows:
            raise Refused('empty host mount namespace')

    def containing(self, path):
        candidates = [row for row in self.rows if path == row['point'] or row['point'] in path.parents]
        if not candidates:
            raise Refused('path has no known enclosing host mount')
        depth = max(len(row['point'].parts) for row in candidates)
        selected = [row for row in candidates if len(row['point'].parts) == depth]
        if len({(row['device'], row['root'], row['writable']) for row in selected}) != 1:
            raise Refused('selected path has ambiguous stacked mounts')
        return selected[0]

    def project(self, path):
        """Read-only physical identity; this grants no recovery/write authority."""
        row = self.containing(path)
        if row['root'] is None:
            raise Refused('selected path has a non-filesystem mount root')
        return row['device'], row['root'] / path.relative_to(row['point'])

    def physical(self, path):
        row = self.containing(path)
        if not row['writable']:
            raise Refused('selected recovery filesystem is read-only')
        return self.project(path)

    def backup(self, root):
        root = canonical(root)
        row = self.containing(root)
        if not row['writable']:
            raise Refused('backup filesystem is read-only')
        if row['root'] != Path('/'):
            raise Refused('backup store has unsupported subtree or bind-mount ancestry')
        if any(root in mount['point'].parents for mount in self.rows):
            raise Refused('backup store contains an unsupported nested mount')
        return root


def path_shape(filename, kind, missing=False):
    """Validate every ancestor before following a selected source or artifact."""
    path = canonical(filename)
    for parent in path.parents:
        if parent.exists() and not parent.is_dir():
            raise Refused('transaction path has a non-directory ancestor')
    if not path.exists():
        if missing:
            return path
        raise Refused('required transaction source is absent')
    info = path.lstat()
    if kind == 'directory' and not stat.S_ISDIR(info.st_mode):
        raise Refused('transaction source must be a real directory')
    if kind in ('file', 'linked-file') and (not stat.S_ISREG(info.st_mode) or (kind == 'file' and info.st_nlink != 1)):
        raise Refused('transaction source must be a regular single-link file')
    return path


def restore_sources(specs, backup, missing=(), mounts=None):
    """Reject layouts the bounded tar/delete/recreate recovery cannot restore.

    Sources may live below ordinary filesystem mounts, but a selected root or
    descendant mount cannot be deleted/recreated. Compare mount-backed physical
    paths too, so a backup bind alias cannot evade lexical overlap checks.
    """
    mounts = mounts or MountTable()
    backup = mounts.backup(path_shape(backup, 'directory', missing=True))
    paths = [path_shape(name, kind, missing=name in missing) for name, kind in specs.items()]
    disjoint(paths, backup)
    for path in paths:
        if any(row['point'] == path or path in row['point'].parents for row in mounts.rows):
            raise Refused('transaction source contains an unsupported mount or nested mount')
    physical = [mounts.physical(path) for path in [*paths, backup]]
    for index, (device, path) in enumerate(physical):
        for other_device, other in physical[index + 1:]:
            if device == other_device and (path == other or path in other.parents or other in path.parents):
                raise Refused('transaction source or backup has a physical filesystem alias')


def private_file(filename, parent):
    path = path_shape(filename, 'file')
    parent = path_shape(parent, 'directory')
    info = parent.stat()
    if path.parent != parent or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise Refused('retained artifact escaped its exact private directory')
    if path.stat().st_uid != os.geteuid():
        raise Refused('retained artifact has a different owner')
    return path


class ClosedCapture:
    """A no-dereference, complete inode/link inventory of bounded roots.

    Runtime sockets are inventoried but are not persistent archive contents.
    Their owning runtime must separately prove quiescence or exact endpoint
    preservation; this class never follows an external target to expand scope.
    """
    @staticmethod
    def identity(info):
        return [info.st_dev, info.st_ino, info.st_nlink, info.st_mode,
                info.st_uid, info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns]

    @staticmethod
    def attrs(path):
        return {name: hashlib.sha256(os.getxattr(path, name, follow_symlinks=False)).hexdigest()
                for name in sorted(os.listxattr(path, follow_symlinks=False))}

    @staticmethod
    def file_hash(path, expected):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if ClosedCapture.identity(os.fstat(fd)) != expected:
                raise Refused('capture file changed while being read')
            value = hashlib.sha256()
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                value.update(chunk)
            if ClosedCapture.identity(os.fstat(fd)) != expected:
                raise Refused('capture file changed while being read')
            return value.hexdigest()
        finally:
            os.close(fd)

    @staticmethod
    def resolve_link(path, nodes, roots):
        # Resolve components in kernel order. Normalizing '..' before resolving
        # a preceding symlink would incorrectly accept paths with external
        # effective targets.
        current, pending, links = Path('/'), list(path.parts[1:]), 0
        while pending:
            part = pending.pop(0)
            if part in ('', '.'):
                continue
            if part == '..':
                current = current.parent
                continue
            candidate = current / part
            node = nodes.get(str(candidate))
            if node is None:
                if not any(candidate in root.parents for root in roots):
                    raise Refused('capture symlink escapes or has an unrecorded target')
                current = candidate
                continue
            if node['type'] == 'symlink':
                links += 1
                if links > 40:
                    raise Refused('capture symlink resolution exceeded its bound')
                target = node['target']
                if target.startswith('/'):
                    current = Path('/')
                pending = target.split('/') + pending
            else:
                if pending and node['type'] != 'directory':
                    raise Refused('capture symlink traverses a non-directory')
                current = candidate
        if str(current) not in nodes:
            raise Refused('capture contains a dangling symlink')
        return str(current)

    @classmethod
    def close_links(cls, nodes, groups, roots):
        # Shared closure policy for live namespace inspection and strict cold
        # capture. Neither walk may omit an outside alias or follow its data.
        for aliases in groups.values():
            if any(nodes[name]['identity'][2] != len(aliases) for name in aliases):
                raise Refused('capture has an uncaptured external hardlink alias')
        for name, node in nodes.items():
            if node['type'] == 'symlink':
                node['resolved'] = cls.resolve_link(Path(name), nodes, [Path(root) for root in roots])
        return sorted(sorted(aliases) for aliases in groups.values() if len(aliases) > 1)

    @classmethod
    def take(cls, specs, backup, missing=(), sealed=False):
        restore_sources(specs, backup, missing=missing)
        roots = {str(path_shape(name, kind, missing=name in missing)): kind for name, kind in specs.items()}
        nodes, groups, absent = {}, {}, []
        def walk(path):
            info = path.lstat()
            before = cls.identity(info)
            if stat.S_ISDIR(info.st_mode): kind = 'directory'
            elif stat.S_ISREG(info.st_mode): kind = 'file'
            elif stat.S_ISLNK(info.st_mode): kind = 'symlink'
            elif stat.S_ISSOCK(info.st_mode): kind = 'socket'
            else: raise Refused('capture contains an unsupported special file')
            node = {'type': kind, 'identity': before, 'mode': stat.S_IMODE(info.st_mode),
                    'uid': info.st_uid, 'gid': info.st_gid, 'mtime_ns': info.st_mtime_ns,
                    'xattrs': cls.attrs(path)}
            if kind == 'file':
                node['size'] = info.st_size
                group = groups.setdefault((info.st_dev, info.st_ino), [])
                group.append(str(path))
                if sealed:
                    node['sha256'] = cls.file_hash(path, before) if len(group) == 1 else nodes[group[0]]['sha256']
            elif kind == 'symlink':
                node['target'] = os.readlink(path)
            nodes[str(path)] = node
            if kind == 'directory':
                with os.scandir(path) as entries:
                    children = sorted(entry.name for entry in entries)
                for name in children:
                    walk(path / name)
            if cls.identity(path.lstat()) != before or cls.attrs(path) != node['xattrs']:
                raise Refused('capture metadata changed during the complete walk')
        try:
            for name in roots:
                path = Path(name)
                if path.exists(): walk(path)
                else: absent.append(name)
            # Recheck all entries, including earlier roots, before accepting the
            # complete graph. Nothing unreadable or newly changed is omitted.
            for name, node in nodes.items():
                if cls.identity(Path(name).lstat()) != node['identity'] or cls.attrs(name) != node['xattrs']:
                    raise Refused('capture metadata changed before closure was sealed')
            hardlinks = cls.close_links(nodes, groups, roots)
        except OSError as exc:
            raise Refused('complete capture metadata is unreadable or changed') from exc
        return {'roots': roots, 'nodes': nodes, 'absent': sorted(absent), 'sealed': sealed,
                'hardlinks': hardlinks}

    @staticmethod
    def persistent(capture, deferred=()):
        deferred = set(deferred)
        return {'roots': {name: kind for name, kind in capture['roots'].items() if name not in deferred},
                'absent': [name for name in capture['absent'] if name not in deferred],
                'hardlinks': capture['hardlinks'],
                'nodes': {name: {key: value for key, value in node.items() if key != 'identity'}
                          for name, node in capture['nodes'].items() if node['type'] != 'socket' and name not in deferred}}

    @classmethod
    def verify(cls, expected, backup, deferred=()):
        if not expected.get('sealed'):
            raise Refused('cold capture was not content-sealed')
        actual = cls.take(expected['roots'], backup, missing=expected['absent'], sealed=True)
        if cls.persistent(actual, deferred) != cls.persistent(expected, deferred):
            raise Refused('persistent capture differs from its verified cold state')
        return actual

    @classmethod
    def relink(cls, expected, backup, deferred=()):
        # Extracted per-root archives may contain independent copies of a
        # cross-root inode. Validate every copy before changing any link.
        actual = cls.take(expected['roots'], backup, missing=expected['absent'], sealed=True)
        for aliases in expected['hardlinks']:
            for name in aliases:
                old, new = expected['nodes'][name], actual['nodes'].get(name)
                if not new or any(new.get(key) != old.get(key) for key in ('type', 'sha256', 'mode', 'uid', 'gid', 'xattrs', 'size')):
                    raise Refused('restored hardlink member differs from the sealed old file')
        for aliases in expected['hardlinks']:
            first = Path(aliases[0])
            for name in aliases[1:]:
                path = Path(name)
                if (path.stat().st_dev, path.stat().st_ino) != (first.stat().st_dev, first.stat().st_ino):
                    durable_unlink(path)
                    os.link(first, path, follow_symlinks=False)
                    sync_file(path)
        for name, node in sorted(expected['nodes'].items(), key=lambda pair: len(Path(pair[0]).parts), reverse=True):
            if node['type'] == 'directory':
                info = Path(name).lstat()
                os.utime(name, ns=(info.st_atime_ns, node['mtime_ns']), follow_symlinks=False)
                sync_directory(name)
        cls.verify(expected, backup, deferred)


class ScopeLayout:
    """Non-freezing admission only; never a recoverable content snapshot.

    Ordinary file appends may change size/timestamps. Every observed namespace
    entry, alias and mount must still be accounted for. The strict identity
    retained on each node is used only to hash selected managed key/config
    files separately, not to freeze a running data tree.

    What is consistent is each DIRECTORY at the moment it is read (kjelly/pilot#578), not the whole tree at one instant. A
    running stack never holds still: Lucene segments, translogs, registries and log rotation add, remove and rename entries all
    the time, so asking every directory to be unchanged from its first read until the end of the walk refused a healthy
    upgrade (and rolled it back) with a probability that grows with the size of the tree. Nothing reads the layout as one
    snapshot: a reader takes the file inodes it needs and proves each of them again with its own strict identity, the managed
    key/config files are hashed against the identity read here, and the cold backup and restore authority is the strict
    ClosedCapture.take of the STOPPED stack, which this class never replaces. A directory is therefore listed, its entries
    read (lstat, xattrs, link target), listed again, and its own inode checked again; any difference reads that directory
    again, in DIR_ROUNDS rounds with a doubling wait, and only a directory that never settles is refused. What counts as
    churn is CHURN: an entry or a directory that is no longer there (FileNotFoundError), something on the way to it that is no
    longer a directory (NotADirectoryError: a directory replaced by a file between the listing and the read), and a symlink that
    was replaced by something that is not one between its lstat and its readlink (EINVAL). Whatever is not a matter of churn is
    refused at once, without a second read: an unsupported special file, an error that says the entry cannot be read
    (PermissionError, EIO, ...), a mount, a physical alias, an absent source that appeared.

    Every refusal that leaves inspect() says which inspection gave it up, `<text> [<purpose>]`, and where the walk knows it,
    the directory too (`<root>:<directory>`, then `rounds=<n>` for a directory that never settled); an entry's own name is never
    printed. The text before `[` is the one the coordinator has always printed for that refusal.

    The relations BETWEEN directories (hardlink groups, symlink targets, the final inode of every directory) are checked once
    the walk is complete. They were read at different moments, so a rename across directories can make them disagree for
    one walk; the whole walk is repeated up to WALK_ATTEMPTS times before the original closure refusal stands.
    """
    # Why the layout is being inspected. It is named in a refusal so an operator can tell which of the call sites of one
    # attempt (admission, before the stop, after the switch, each recovery step) gave up. A closed set: every call passes one
    # of these as a literal (a lint over this file checks that and that each name is used), and a name is part of the
    # refusal text a playbook and `pilot hotfix` print. `central-` names are the Central transaction, whose only root that
    # is not a Docker volume is the Compose directory.
    PURPOSES = ('central-admission', 'central-pre-stop', 'central-post-switch', 'central-recovery-scope',
                'central-pre-switch', 'central-restored', 'central-finalized',
                'reader-source', 'reader-spool', 'preview-tools', 'agent-capture', 'agent-managed')
    # kjelly/pilot#578: a directory is read in at most DIR_ROUNDS rounds. A round that saw it change is followed by a wait that
    # doubles from DIR_WAIT_FIRST and none follows the last round, so one directory adds at most
    # DIR_WAIT_FIRST * (2 ** (DIR_ROUNDS - 1) - 1) = 0.05 * 31 = 1.55 s of waiting (plus its DIR_ROUNDS reads) and then, never
    # settling, is refused with its purpose and path. The numbers are the ones ReaderSource.FD_ROUNDS and FD_WAIT_FIRST use for
    # the same question about a process's FD table; a test pins them so the bound is not enlarged quietly. A walk that finds its
    # directories moved, or its cross-directory closure inconsistent, is repeated at most WALK_ATTEMPTS times in all (no wait:
    # a walk takes far longer than any churn it is waiting out). The worst case is therefore
    # WALK_ATTEMPTS * (the directories' reads + 1.55 s for every directory that settles late). A directory that never settles
    # aborts the whole inspection with its refusal, so 1.55 s is the most any one directory can make a walk wait; an ordinary
    # walk waits for none.
    DIR_ROUNDS = 6
    DIR_WAIT_FIRST = 0.05
    WALK_ATTEMPTS = 3
    # The refusal texts of the live layout (fixed; the purpose, and where it is known the root and the directory, follow them).
    # A directory that never settles is MEMBERSHIP, NAMESPACE (the directory itself became another inode) or UNREADABLE (a listed
    # entry was gone when it was read). UNREADABLE is also the text of an error that is not churn, of a root that is gone and of
    # an OSError the walk cannot place in a directory; SPECIAL and ABSENT are refused at once.
    MEMBERSHIP = 'live layout directory membership changed during inspection'
    NAMESPACE = 'live layout namespace changed during inspection'
    UNREADABLE = 'complete live layout namespace is unreadable or changed'
    SPECIAL = 'layout contains an unsupported special file'
    ABSENT = 'live layout absent source appeared during inspection'
    # Not a failure to read but the walk meeting something that moved: the thing it was about to read is not there any more as what
    # it was listed as. FileNotFoundError: gone. NotADirectoryError: something on the way to it is no longer a directory (a
    # directory replaced by a file after its parent was listed). A symlink replaced by something that is not one raises EINVAL
    # from readlink; build() turns that into FileNotFoundError, so it is in this tuple too.
    CHURN = (FileNotFoundError, NotADirectoryError)
    # How much of a root and of a directory a refusal shows (the typed refusal keeps 300 characters in all).
    ROOT_SHOWN = 40
    DIRECTORY_SHOWN = 60

    @staticmethod
    def identity(info):
        return [info.st_dev, info.st_ino, info.st_nlink, stat.S_IFMT(info.st_mode)]

    @staticmethod
    def stable(identity):
        """What a directory must keep while it is being read: the same inode, still a directory.

        Its link count and its entries are the churn that is tolerated; replacing it by another inode (or a symlink) is not,
        because every path below it would then be read through something else.
        """
        return [identity[0], identity[1], identity[3]]

    @staticmethod
    def root_label(root, purpose):
        """A short, typed_error-clean name for a root: its Docker volume, `compose-dir`, or the last component of its path."""
        root = Path(root)
        if root.name == '_data' and re.fullmatch(r'single-node_[A-Za-z0-9_.-]+', root.parent.name):
            return ReaderSource.label(root.parent.name, ScopeLayout.ROOT_SHOWN)
        if purpose.startswith('central-'):
            return 'compose-dir'
        return ReaderSource.label(root.name, 24) or '?'

    @classmethod
    def named(cls, text, purpose, roots=(), path=None, rounds=None):
        """A refusal text that says which inspection gave it up: `<text> [<purpose>]`, then where and for how long when known.

        `path` is a DIRECTORY (a root, or one the walk was reading), never an entry in one: the text goes on with
        `<root>:<directory>`, the root as a short label and the directory relative to it. `rounds` adds ` rounds=<n>`.

        The path is controlled by whoever writes into the data tree, so it is reduced to ReaderSource.label's alphabet and cut
        (its tail is kept: that is where the churning directory is), and the NAMES of the entries are never printed, only the
        directory. The purpose comes before the directory: a chain of refusals is cut from its end to fit the typed limit.
        """
        named = '%s [%s]' % (text, purpose)
        if path is not None:
            path = Path(path)
            root = next((Path(name) for name in sorted(roots, key=len, reverse=True)
                         if path == Path(name) or Path(name) in path.parents), path)
            relative = '/' if path == root else '/' + str(path.relative_to(root))
            named += ' %s:%s' % (cls.root_label(root, purpose), ReaderSource.label(relative, cls.DIRECTORY_SHOWN))
        if rounds is not None:
            named += ' rounds=%d' % rounds
        return named

    @classmethod
    def unsettled(cls, prefix, purpose, roots, path, rounds):
        """The refusal for a directory that never settled: its fixed prefix, then which inspection, which root and directory."""
        return cls.named(prefix, purpose, roots, path, rounds)

    @classmethod
    def walk(cls, roots, purpose):
        """One walk of every root: (nodes, hardlink groups, absent roots). A directory that never settles is refused here."""
        nodes, groups, absent = {}, {}, []
        def children(path):
            with os.scandir(path) as entries:
                return sorted(entry.name for entry in entries)
        def build(path, info):
            if stat.S_ISDIR(info.st_mode): kind = 'directory'
            elif stat.S_ISREG(info.st_mode): kind = 'file'
            elif stat.S_ISLNK(info.st_mode): kind = 'symlink'
            elif stat.S_ISSOCK(info.st_mode): kind = 'socket'
            else: raise LayoutRefused(cls.named(cls.SPECIAL, purpose, roots, path if str(path) in roots else path.parent))
            node = {'type': kind, 'scope_identity': cls.identity(info),
                    'identity': ClosedCapture.identity(info), 'xattrs': ClosedCapture.attrs(path)}
            if kind == 'symlink':
                try:
                    node['target'] = os.readlink(path)
                except OSError as exc:
                    if exc.errno != errno.EINVAL:
                        raise
                    # lstat said symlink and readlink says it is not one: it was replaced in between, which is the entry being
                    # gone as what it was (CHURN), not something that cannot be read.
                    raise FileNotFoundError(errno.ENOENT, 'a symlink was replaced while it was read') from exc
            return node, info
        def entry(path):
            return build(path, path.lstat())
        def scan(path):
            # What a directory's parent reads of it is only that it is one: the directory is read, whole, when it is visited.
            info = path.lstat()
            return None if stat.S_ISDIR(info.st_mode) else build(path, info)
        def record(path, node, info):
            if node['type'] == 'file':
                groups.setdefault((info.st_dev, info.st_ino), []).append(str(path))
            nodes[str(path)] = node
        def visit(path):
            wait, cause = cls.DIR_WAIT_FIRST, None
            for attempt in range(1, cls.DIR_ROUNDS + 1):
                # A directory that is gone (CHURN) is raised here: its parent (or the walk, for a root) decides what that means.
                # The directory itself is read again every round, so one replaced by a file or a link is read as that.
                try:
                    node, info = entry(path)
                except cls.CHURN:
                    raise
                except OSError as exc:
                    raise LayoutRefused(cls.named(cls.UNREADABLE, purpose, roots, path)) from exc
                if node['type'] != 'directory':
                    record(path, node, info)
                    return
                try:
                    names = children(path)
                    found = {name: scan(path / name) for name in names}
                    if children(path) != names:
                        cause = cls.MEMBERSHIP
                    elif cls.stable(cls.identity(path.lstat())) != cls.stable(node['scope_identity']):
                        cause = cls.NAMESPACE
                    else:
                        cause = None
                except cls.CHURN:
                    # An entry listed a moment ago was gone when it was read, or the directory itself became a file: the listing
                    # was already stale.
                    cause = cls.UNREADABLE
                except OSError as exc:
                    # Not churn: this directory cannot be read. Refused at once, naming it.
                    raise LayoutRefused(cls.named(cls.UNREADABLE, purpose, roots, path)) from exc
                if cause is None:
                    break
                if attempt < cls.DIR_ROUNDS:
                    time.sleep(wait)
                    wait *= 2
            else:
                raise LayoutRefused(cls.unsettled(cause, purpose, roots, path, cls.DIR_ROUNDS))
            node['children'] = names
            record(path, node, info)
            for name in names:
                if found[name] is not None:
                    record(path / name, *found[name])
                    continue
                try:
                    visit(path / name)
                except cls.CHURN:
                    pass  # a directory that went away after its parent was read: not recorded, as if it had gone a moment later
        for name in roots:
            path = Path(name)
            if os.path.lexists(path):
                try:
                    visit(path)
                except cls.CHURN as exc:
                    # The source of the whole layout is gone (or no longer reachable as a directory): not "a moment later".
                    raise LayoutRefused(cls.named(cls.UNREADABLE, purpose, roots, path)) from exc
            else: absent.append(name)
        return nodes, groups, absent

    @classmethod
    def moved_directory(cls, nodes):
        """The first recorded directory that is no longer the inode (and kind) it was read as, else None.

        The per-directory read follows paths; a directory swapped for a link after its own read would let every path below it
        be read through something else. This is the check of that, and only of that: entries, link counts and everything
        beneath a directory are churn.
        """
        for name, node in nodes.items():
            if node['type'] != 'directory':
                continue
            try:
                if cls.stable(cls.identity(os.lstat(name))) != cls.stable(node['scope_identity']):
                    return name
            except cls.CHURN:
                return name
        return None

    @classmethod
    def inspect(cls, specs, backup, missing=(), *, purpose):
        """The layout of the live roots, or a refusal that says which inspection (`purpose`) gave it up.

        The one place a refusal gets its purpose: whatever read() lets out is named here, so a new check cannot refuse
        anonymously. A LayoutRefused already says it (with the directory, where the walk knew it); any other Refused (a mount,
        a physical alias, a closure violation, an absent source) gets `[<purpose>]` after its own text; an OSError nobody
        placed in a directory is UNREADABLE with the purpose.
        """
        if purpose not in cls.PURPOSES:
            raise ValueError('unknown live layout purpose')
        try:
            return cls.read(specs, backup, missing, purpose)
        except LayoutRefused:
            raise
        except Refused as exc:
            raise Refused(cls.named(str(exc), purpose)) from exc
        except OSError as exc:
            raise Refused(cls.named(cls.UNREADABLE, purpose)) from exc

    @classmethod
    def read(cls, specs, backup, missing, purpose):
        restore_sources(specs, backup, missing=missing)
        roots = {str(path_shape(name, kind, missing=name in missing)): kind for name, kind in specs.items()}
        for attempt in range(1, cls.WALK_ATTEMPTS + 1):
            nodes, groups, absent = cls.walk(roots, purpose)
            moved = cls.moved_directory(nodes)
            if moved is not None:
                if attempt < cls.WALK_ATTEMPTS:
                    continue
                raise LayoutRefused(cls.unsettled(cls.NAMESPACE, purpose, roots, moved, attempt))
            appeared = next((name for name in absent if os.path.lexists(name)), None)
            if appeared is not None:
                raise LayoutRefused(cls.named(cls.ABSENT, purpose, roots, appeared))
            # Refresh root/ancestor/mount/physical-disjoint checks after the
            # complete namespace walk too. No mutable file data is frozen.
            restore_sources(specs, backup, missing=missing)
            try:
                hardlinks = ClosedCapture.close_links(nodes, groups, roots)
            except Refused:
                # Aliases and link targets relate entries read at different moments; the walk is repeated before the
                # inconsistency is believed. A persistent one (an outside alias, an escaping link) fails every attempt
                # with the same closure text, which inspect() then names.
                if attempt < cls.WALK_ATTEMPTS:
                    continue
                raise
            return {'roots': roots, 'nodes': nodes, 'absent': sorted(absent),
                    'hardlinks': hardlinks, 'sealed': False, 'purpose': 'live-layout-only'}


def agent_socket_gate(capture, stopped=False, preserved=None):
    """Fail closed on external runtime writers; never archive a live endpoint.

    The only supported external writer is the separately proven exact audit
    listener. Other endpoints must belong to Wazuh, then disappear at stop.
    """
    paths = {name for name, node in capture['nodes'].items() if node['type'] == 'socket'}
    active = {}
    try:
        for line in Path('/proc/net/unix').read_text().splitlines()[1:]:
            fields = line.split(maxsplit=7)
            if len(fields) == 8 and fields[7] in paths:
                active.setdefault(fields[7], set()).add(fields[6])
        endpoint = str(Path('/var/ossec/queue/sockets/audit'))
        if stopped and set(active) - ({endpoint} if preserved else set()):
            raise Refused('agent runtime endpoints remain active after quiescence')
        for name, inodes in active.items():
            owners = set()
            for process in Path('/proc').iterdir():
                if not process.name.isdecimal(): continue
                try:
                    for descriptor in (process / 'fd').iterdir():
                        if os.readlink(descriptor) in {'socket:[' + inode + ']' for inode in inodes}:
                            owners.add((int(process.name), os.readlink(process / 'exe')))
                except (FileNotFoundError, ProcessLookupError):
                    continue
            allowed = {(preserved['listener']['pid'], preserved['listener']['exe'])} if preserved and name == endpoint else None
            if not owners or (owners != allowed if allowed else any(not value.startswith('/var/ossec/bin/') for _, value in owners)):
                raise Refused('controlled upgrade cannot restore an unknown live external agent endpoint')
    except OSError as exc:
        raise Refused('agent runtime endpoint ownership is unreadable') from exc


class AuditRuntime:
    """Preserve one demonstrated same-boot external endpoint, never recreate it.

    Native feasibility: exact old/target packages, audit processes, directory
    anchors and a genuine who-data event were independently probed before this
    implementation. Final candidate/platform evidence remains separate.
    """
    def __init__(self, runner): self.r = runner

    # Bounds, in seconds, of the ordinary apply's who-data endpoint ensure (never of the upgrade proof): how long
    # the Wazuh agent may take to write af_wazuh.conf after its first start, to open the endpoint after the one
    # SIGHUP, to connect syscheckd to an existing listener, and to arm its watches after the one agent restart.
    PLUGIN_WAIT, LISTENER_WAIT, CLIENT_GRACE, READY_WAIT = 60, 30, 30, 60

    # Bound, in seconds, of the wait for an in-flight reload or restart of wazuh-agent.service to finish before the ensure
    # restarts it (Issue #330): a `systemctl restart` issued while Wazuh's own `restart.sh agent reload` runs is merged
    # into that job and leaves the old wazuh-syscheckd running. A bounded, fail-closed wait sized from upstream
    # behaviour (restart.sh waits up to 60 s for the unit to be active, then `systemctl reload` runs ExecReload under
    # the unit's start budget) and one native observation of a reload job that hung through two 45 s "Reload
    # operation timed out" cycles before "Reload failed". A reload that stays in flight longer than the bound is
    # refused without a restart; the next apply recovers. It is not one of the four bounds above and is never used
    # for them. Issue #475 raised the unit's start budget from the upstream 45 s to AGENT_START_BUDGET, so the bound
    # is derived from it: restart.sh's 60 s wait, one reload under the budget, one stop (AGENT_STOP_TIMEOUT) and 60 s
    # of margin = 465 s. That a reload is bounded by TimeoutStartSec (not by a longer reload timeout of its own) was
    # observed natively on AlmaLinux 9 (systemd 252, 2026-12-08): an ExecReload that hung timed out at exactly
    # TimeoutStartSec (20 s with TimeoutStopSec=5). The same probe on Ubuntu 24.04 (systemd 255) was interrupted by a
    # `Connection reset by peer` after 7 s and is INCONCLUSIVE, so on Ubuntu the longer of the two readings stays
    # assumed. The wait is a poll that ends the moment the unit is in a stable state (`failed` and `inactive` count), so
    # a broken configuration still fails fast; only a unit that really stays `activating` or `reloading` uses the whole
    # bound.
    SETTLE_WAIT = 60 + AGENT_START_BUDGET + AGENT_STOP_TIMEOUT + 60
    AGENT_UNIT, AGENT_CGROUP, SYSCHECKD = 'wazuh-agent', 'wazuh-agent.service', '/var/ossec/bin/wazuh-syscheckd'
    RESTART_SCRIPT = 'active-response/bin/restart.sh'
    # `systemctl show -p ActiveState` values: a state in flight (or a queued job) means a transition is not finished.
    STABLE_STATES = ('active', 'inactive', 'failed', 'maintenance')
    TRANSITIONAL_STATES = ('reloading', 'activating', 'deactivating', 'refreshing')

    @staticmethod
    def endpoint(): return Path('/var/ossec/queue/sockets/audit')

    @staticmethod
    def plugin(): return Path('/etc/audit/plugins.d/af_wazuh.conf')

    @classmethod
    def plugin_active(cls):
        """Whether auditd is configured to run the Wazuh af_unix plugin (the one source of this fact)."""
        plugin = cls.plugin()
        return plugin.exists() and re.search(r'^\s*active\s*=\s*yes\s*$', plugin.read_text(), re.M) is not None

    @staticmethod
    def watch_lines(text):
        """The kernel audit rules Wazuh's who-data engine armed (the one source of what counts as a wazuh_fim watch)."""
        return sorted(line for line in text.splitlines() if re.search(r'(?:key=|\-k\s+)wazuh_fim(?:\s|$)', line))

    @classmethod
    def anchors(cls):
        endpoint = cls.endpoint()
        return [Path('/var/ossec'), endpoint.parent.parent, endpoint.parent, endpoint]

    @staticmethod
    def node(path):
        info = path.lstat()
        value = {'device': info.st_dev, 'inode': info.st_ino, 'type': stat.S_IFMT(info.st_mode),
                'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid,
                'xattrs': ClosedCapture.attrs(path)}
        if stat.S_ISSOCK(info.st_mode): value['links'] = info.st_nlink
        return value

    @staticmethod
    def boot(): return Path('/proc/sys/kernel/random/boot_id').read_text().strip()

    @staticmethod
    def process(pid):
        path = Path('/proc') / str(pid)
        fields = (path / 'stat').read_text().rsplit(') ', 1)[1].split()
        return {'pid': int(pid), 'ppid': int(fields[1]), 'start': fields[19],
                'exe': os.readlink(path / 'exe'),
                'argv': (path / 'cmdline').read_bytes().decode().rstrip('\0').split('\0')}

    def audit_processes(self):
        value = self.r.run(['systemctl', 'show', 'auditd', '-p', 'MainPID', '--value'], timeout=30,
                           operation='native audit daemon identity').stdout.strip()
        if not value.isdecimal() or int(value) <= 1:
            raise Refused('audit daemon identity is unavailable')
        audit, listeners = self.process(int(value)), []
        if audit['exe'] != '/usr/sbin/auditd':
            raise Refused('unsupported audit daemon executable')
        for path in Path('/proc').iterdir():
            if not path.name.isdecimal(): continue
            try: process = self.process(int(path.name))
            except (FileNotFoundError, ProcessLookupError): continue
            if process['ppid'] == audit['pid'] and process['exe'] == '/usr/sbin/audisp-af_unix' and str(self.endpoint()) in process['argv']:
                listeners.append(process)
        if len(listeners) != 1:
            raise Refused('exact external audit listener is missing or ambiguous')
        return audit, listeners[0]

    def kernel(self):
        text = self.r.run(['auditctl', '-s'], timeout=30, operation='native kernel audit settings').stdout
        values = {}
        for line in text.splitlines():
            fields = line.split(maxsplit=1)
            if len(fields) == 2:
                if fields[0] in values: raise Refused('ambiguous kernel audit status')
                values[fields[0]] = fields[1]
        keys = ('enabled', 'failure', 'pid', 'rate_limit', 'backlog_limit', 'backlog_wait_time', 'loginuid_immutable', 'lost')
        if not set(keys).issubset(values) or values['enabled'] not in ('1', '2'):
            raise Refused('unknown kernel audit settings')
        return {key: values[key] for key in keys}

    def ready(self, proof):
        deadline = time.monotonic() + 60
        while True:
            lines = self.r.run(['ss', '-xHap'], timeout=15, operation='native audit client connection').stdout.splitlines()
            servers = [line.split() for line in lines if str(self.endpoint()) in line and 'u_str' in line and 'ESTAB' in line
                       and ('pid=' + str(proof['listener']['pid']) + ',') in line]
            clients = [line.split() for line in lines if 'wazuh-syscheckd' in line and 'u_str' in line and 'ESTAB' in line]
            paired = [client for server in servers for client in clients if len(server) > 7 and len(client) > 7
                      and server[5] == client[7] and server[7] == client[5]]
            pids = {int(value) for client in paired for value in re.findall(r'pid=([0-9]+)', ' '.join(client))}
            text = self.r.run(['auditctl', '-l'], timeout=15, operation='native Wazuh audit watches').stdout
            watches = self.watch_lines(text)
            if len(pids) == 1 and watches and set(proof.get('watches', [])).issubset(watches):
                process = self.process(pids.pop())
                if process['exe'] != '/var/ossec/bin/wazuh-syscheckd' or digest(Path('/proc') / str(process['pid']) / 'exe') != digest(Path('/var/ossec/bin/wazuh-syscheckd')):
                    raise Refused('executed audit client differs from the installed native binary')
                return watches
            if time.monotonic() >= deadline:
                raise Refused('native Wazuh audit client/watch readiness timed out')
            time.sleep(0.5)

    @classmethod
    def endpoint_kind(cls):
        """'absent' or 'socket'; any other object at the endpoint path (file, symlink, directory) is refused."""
        try:
            mode = os.lstat(cls.endpoint()).st_mode
        except FileNotFoundError:
            return 'absent'
        if not stat.S_ISSOCK(mode):
            raise Refused('the external audit endpoint is not a socket')
        return 'socket'

    @classmethod
    def parse_streams(cls, text):
        """What one `ss -xHap` snapshot says about the Wazuh audit endpoint, whoever listens on it.

        The listening side is not identified by program (an external audisp-af_unix and auditd's builtin af_unix are
        both legitimate). The endpoint is `listening` when some socket in LISTEN is bound to its path, and
        `connected` when an ESTAB socket bound to that path (the accepted, server side) is the exact peer of an
        ESTAB socket owned by wazuh-syscheckd: each one's own inode is the other's peer inode. Columns:
        netid state recv-q send-q local-address local-inode peer-address peer-inode [users:(...)].
        """
        endpoint, listening, servers, clients = str(cls.endpoint()), False, set(), set()
        for line in text.splitlines():
            fields = line.split()
            if len(fields) < 8: continue
            if fields[1] == 'LISTEN' and fields[4] == endpoint:
                listening = True
            elif fields[1] == 'ESTAB':
                if fields[4] == endpoint: servers.add((fields[5], fields[7]))
                if 'wazuh-syscheckd' in line: clients.add((fields[7], fields[5]))
        return {'listening': listening, 'connected': bool(servers & clients)}

    def streams(self):
        return self.parse_streams(self.r.run(['ss', '-xHap'], timeout=15, operation='native audit client connection').stdout)

    def watches(self):
        return self.watch_lines(self.r.run(['auditctl', '-l'], timeout=15, operation='native Wazuh audit watches').stdout)

    def listening(self): return self.endpoint_kind() == 'socket' and self.streams()['listening']

    def connected(self):
        state = self.streams()
        return self.endpoint_kind() == 'socket' and state['listening'] and state['connected']

    @staticmethod
    def boot_ticks():
        """Clock ticks since boot, the time base of field 22 (starttime) of /proc/<pid>/stat, read from /proc/uptime.

        Both are the boot-time clock at 10 ms resolution, truncated, so a process that started at or after an
        instant read here has a starttime that is not smaller than it. Captured starttime and uptime pairs from
        AlmaLinux 9.8 (testdata/native-captures/proc-sampler.syscheckd) are on this base.
        """
        try:
            return int(Decimal(Path('/proc/uptime').read_text().split()[0]) * os.sysconf('SC_CLK_TCK'))
        except (OSError, IndexError, ValueError, ArithmeticError) as exc:
            raise Refused('the boot-relative clock could not be read from /proc/uptime') from exc

    def agent_unit(self):
        """(ActiveState, whether a job is queued) of wazuh-agent.service, from `systemctl show` key=value lines.

        Anything that is not a loaded unit with a known state and an empty or numeric Job is a typed refusal. The
        texts of the not-found, loaded-inactive, activating, active, deactivating and reloading states, with `Job=`
        empty when nothing is queued and the job id otherwise, are captured on AlmaLinux 9.8
        (testdata/native-captures/systemctl-show-wazuh-agent-job.*).
        """
        text = self.r.run(['systemctl', 'show', self.AGENT_UNIT, '-p', 'LoadState', '-p', 'ActiveState', '-p', 'Job'],
                          timeout=30, operation='native Wazuh agent service state').stdout
        values = {}
        for line in text.splitlines():
            key, separator, value = line.partition('=')
            if separator:
                if key in values:
                    raise Refused('the Wazuh agent service state could not be read or its unit is not loaded')
                values[key] = value.strip()
        state, job = values.get('ActiveState'), values.get('Job', '')
        if values.get('LoadState') != 'loaded' or state not in self.STABLE_STATES + self.TRANSITIONAL_STATES or (job and not job.isdecimal()):
            raise Refused('the Wazuh agent service state could not be read or its unit is not loaded')
        return state, bool(job) and int(job) > 0

    def agent_processes(self):
        """Every live process of wazuh-agent.service's cgroup as {comm, argv, exe, start}, read from /proc.

        Only the service's own cgroup is looked at, so an operator's shell or another service never counts. A process
        that exits while it is being read is skipped; any other failure to read /proc is a typed refusal. The comm,
        cmdline, exe, cgroup and stat starttime of Wazuh's restart.sh and of wazuh-syscheckd are captured on AlmaLinux
        9.8 (testdata/native-captures/proc-sampler.*).
        """
        found = []
        try:
            for entry in Path('/proc').iterdir():
                if not entry.name.isdecimal(): continue
                try:
                    if not any(len(fields) == 3 and self.AGENT_CGROUP in fields[2].split('/')
                               for fields in (line.split(':', 2) for line in (entry / 'cgroup').read_text().splitlines())):
                        continue
                    found.append({'comm': (entry / 'comm').read_text().strip(),
                                  'argv': (entry / 'cmdline').read_bytes().decode(errors='replace').rstrip('\0').split('\0'),
                                  'exe': os.readlink(entry / 'exe'),
                                  'start': int((entry / 'stat').read_text().rsplit(') ', 1)[1].split()[19])})
                except (FileNotFoundError, ProcessLookupError):
                    continue
        except (OSError, IndexError, ValueError) as exc:
            raise Refused('the Wazuh agent service processes could not be read from /proc') from exc
        return found

    def restart_scripts(self, processes):
        """The processes among these that are Wazuh's own restart.sh (comm, or the script in the first arguments)."""
        suffix = '/' + self.RESTART_SCRIPT
        return [process for process in processes if process['comm'] == 'restart.sh'
                or any(argument == self.RESTART_SCRIPT or argument.endswith(suffix) for argument in process['argv'][:3])]

    def settled(self):
        """No reload or restart of wazuh-agent.service is in flight: its unit is in a stable state with no queued job
        and none of its processes is restart.sh. An inactive or failed unit with nothing queued is settled (a restart
        starts it, as before this check existed); an unreadable state is a refusal, never a pass."""
        state, job = self.agent_unit()
        return state in self.STABLE_STATES and not job and not self.restart_scripts(self.agent_processes())

    def syscheckd_starts(self):
        """The start times (boot ticks) of every wazuh-syscheckd of the agent service's cgroup."""
        return sorted(process['start'] for process in self.agent_processes() if process['exe'] == self.SYSCHECKD)

    def fresh_armed(self):
        """The wazuh_fim watches (a non-empty list) when the agent service has exactly one syscheckd and it is
        connected to the live endpoint; [] while either is missing. It is only asked about a syscheckd that started at
        or after the endpoint mark, and a process that replaces it can only be newer, so no age check is needed here."""
        if len(self.syscheckd_starts()) != 1: return []
        return self.watches() if self.connected() else []

    def await_fresh_stream(self, mark):
        """After the agent restart: exactly one wazuh-syscheckd, started at or after `mark`, connected, with watches.

        A syscheckd that started before the endpoint was listening cannot connect to it and falls back to real-time.
        That it also stays unarmed was observed in the Issue #330 vm-target run (a merged restart left it and no watch
        existed after READY_WAIT; the sanitized record is docs/evidence/wazuh-fim/LATEST.md when it lists this change)
        and, with a HUP alone, in the sequence probes of docs/verification/wazuh-fim.md section 2. On that basis one
        older than `mark` is refused at once instead of waiting: the restart did not replace it.
        The other conditions may still be settling and are polled for READY_WAIT; at the deadline the refusal names
        the one that holds. Every message is a fixed literal.
        """
        deadline = time.monotonic() + self.READY_WAIT
        while True:
            starts = self.syscheckd_starts()
            if any(start < mark for start in starts):
                raise Refused('a wazuh-syscheckd that started before the audit endpoint was listening survived the agent restart, so who-data cannot connect')
            if len(starts) != 1:
                why = 'process'
            else:
                state = self.streams() if self.endpoint_kind() == 'socket' else {'listening': False, 'connected': False}
                if not state['listening']:
                    why = 'endpoint'
                elif not state['connected']:
                    why = 'stream'
                else:
                    watches = self.watches()
                    if watches: return watches
                    why = 'watch'
            if time.monotonic() >= deadline:
                if why == 'process':
                    raise Refused('the Wazuh agent service did not have exactly one wazuh-syscheckd after the agent restart')
                if why == 'endpoint':
                    raise Refused('the audit endpoint was no longer listening after the agent restart')
                if why == 'stream':
                    raise Refused('the restarted wazuh-syscheckd did not connect to the audit endpoint after the agent restart')
                raise Refused('wazuh-syscheckd connected to the audit endpoint but no wazuh_fim kernel audit watch appeared after the agent restart')
            time.sleep(0.5)

    @staticmethod
    def poll(ready, seconds):
        """The first truthy ready() within the bound (checked once more at the deadline), else False."""
        deadline = time.monotonic() + seconds
        while True:
            value = ready()
            if value: return value
            if time.monotonic() >= deadline: return False
            time.sleep(0.5)

    def reload_plugins(self):
        """Send ONE SIGHUP to the validated auditd main process so it loads a plugin that appeared after it started.

        EL's auditd refuses `systemctl reload/restart` (RefuseManualStop) and minimal EL9 ships no `service`
        command, so the signal is the only supported way to load a plugin into a running auditd. The target is
        the systemd MainPID whose executable is exactly /usr/sbin/auditd, held by a pidfd so a recycled PID is
        never signalled. Nothing is retried and no other process is ever signalled.
        """
        value = self.r.run(['systemctl', 'show', 'auditd', '-p', 'MainPID', '--value'], timeout=30,
                           operation='native audit daemon identity').stdout.strip()
        if not value.isdecimal() or int(value) <= 1:
            raise Refused('audit daemon identity is unavailable')
        descriptor = os.pidfd_open(int(value))
        try:
            if self.process(int(value))['exe'] != '/usr/sbin/auditd':
                raise Refused('unsupported audit daemon executable')
            signal.pidfd_send_signal(descriptor, signal.SIGHUP)
        finally:
            os.close(descriptor)

    def snapshot(self, capture):
        endpoint = self.endpoint()
        if not endpoint.exists():
            if self.plugin_active():
                raise Refused('configured external audit endpoint is unavailable before upgrade')
            agent_socket_gate(capture)
            return None
        nodes = {str(path): self.node(path_shape(path, 'directory' if path != endpoint else 'socket')) for path in self.anchors()}
        if any(value['type'] != (stat.S_IFSOCK if name == str(endpoint) else stat.S_IFDIR) for name, value in nodes.items()):
            raise Refused('unsupported audit runtime anchor type')
        if nodes[str(endpoint)]['links'] != 1:
            raise Refused('external audit socket has an unowned hardlink alias')
        audit, listener = self.audit_processes()
        proof = {'boot': self.boot(), 'anchors': nodes, 'audit': audit, 'listener': listener, 'kernel': self.kernel()}
        if proof['kernel']['pid'] != str(audit['pid']):
            raise Refused('kernel audit daemon differs from native service identity')
        agent_socket_gate(capture, preserved=proof)
        proof['watches'] = self.ready(proof)
        return proof

    def check(self, proof, capture, stopped=False, ready=False):
        if proof:
            if (set(proof['anchors']) != {str(path) for path in self.anchors()} or self.boot() != proof['boot']
                    or any(self.node(path) != proof['anchors'][str(path)] for path in self.anchors())
                    or self.audit_processes() != (proof['audit'], proof['listener']) or self.kernel() != proof['kernel']):
                raise Refused('preserved audit endpoint/process/security/boot proof changed; explicit recovery required')
            if ready: self.ready(proof)
        agent_socket_gate(capture, stopped=stopped, preserved=proof)

    def validate_archive(self, source, archive, capture, proof):
        if not proof: return
        source = Path(source)
        expected = {name for name, node in capture['nodes'].items() if (Path(name) == source or source in Path(name).parents)
                    and node['type'] != 'socket' and Path(name) != self.endpoint()}
        seen = set()
        try:
            with tarfile.open(archive, 'r:') as stream:
                for member in stream:
                    relative = Path(member.name)
                    target = source.parent / relative
                    name = str(target)
                    if relative.is_absolute() or '..' in relative.parts or name in seen or name not in expected:
                        raise Refused('sealed archive escaped its exact persistent capture set')
                    seen.add(name)
                    node = capture['nodes'][name]
                    if (target == self.endpoint() or (target in self.endpoint().parents and not member.isdir())
                            or (node['type'] == 'directory' and not member.isdir())
                            or (node['type'] == 'symlink' and (not member.issym() or member.linkname != node['target']))
                            or (node['type'] == 'file' and not (member.isfile() or member.islnk()))):
                        raise Refused('sealed archive would replace a live anchor or persistent type')
                    if member.islnk():
                        linked = Path(member.linkname)
                        other = str(source.parent / linked)
                        if linked.is_absolute() or '..' in linked.parts or not any(name in group and other in group for group in capture['hardlinks']):
                            raise Refused('sealed archive hardlink escaped its captured inode group')
                    if node['type'] == 'file':
                        content = stream.extractfile(member)
                        if content is None:
                            raise Refused('sealed archive file payload is unavailable')
                        checksum = hashlib.sha256()
                        for chunk in iter(lambda: content.read(1024 * 1024), b''): checksum.update(chunk)
                        if checksum.hexdigest() != node['sha256']:
                            raise Refused('sealed archive payload differs from its cold content proof')
                if seen != expected:
                    raise Refused('sealed archive omitted persistent captured entries')
        except (tarfile.TarError, OSError) as exc:
            raise Refused('sealed persistent archive is unreadable') from exc

    def prune(self, source, proof):
        # Called only after complete source/archive validation and stopped
        # Wazuh. Keep each exact real ancestor and the socket inode in place.
        endpoint = self.endpoint()
        for entry in os.scandir(source):
            child = Path(entry.path)
            if child == endpoint: continue
            if child in endpoint.parents:
                if self.node(child) != proof['anchors'][str(child)]:
                    raise Refused('live audit ancestor changed before preserving prune')
                self.prune(child, proof)
            elif entry.is_dir(follow_symlinks=False):
                shutil.rmtree(child)
                sync_directory(child.parent)
            else:
                durable_unlink(child)


def atomic_text(path, text, private=False, mtime_ns=None):
    """Durable policy replacement; retain existing owner/mode/ACL/xattrs."""
    path = path_shape(path, 'file', missing=True)
    original = path.stat() if path.exists() else None
    if original and original.st_uid != os.geteuid():
        raise Refused('policy file has a foreign owner')
    tmp = path.with_name(path.name + '.' + uuid.uuid4().hex)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        written = tmp.stat()
        if original and not private:
            shutil.copystat(path, tmp, follow_symlinks=False)
            os.chown(tmp, original.st_uid, original.st_gid)
        else:
            tmp.chmod(0o600 if private else 0o644)
        if mtime_ns is not None:
            info = tmp.stat()
            os.utime(tmp, ns=(info.st_atime_ns, mtime_ns), follow_symlinks=False)
        elif original and not private:
            os.utime(tmp, ns=(written.st_atime_ns, written.st_mtime_ns), follow_symlinks=False)
        sync_file(tmp)
        os.replace(tmp, path)
        sync_directory(path.parent)
    finally:
        if tmp.exists():
            durable_unlink(tmp)


DNF_POLICY_PLAN = r'''
import json,sys,dnf,dnf.subject,hawkey
p=json.load(sys.stdin)
if p['action']=='names':
 result=[]
 for pattern in p['patterns']:
  values=list(dnf.subject.Subject(pattern.lstrip('!')).get_nevra_possibilities(forms=[hawkey.FORM_NEVRA,hawkey.FORM_NEVR,hawkey.FORM_NEV,hawkey.FORM_NA,hawkey.FORM_NAME]))
  if not values: raise ValueError('invalid foreign lock')
  result.append(sorted(set(v.name for v in values if v.name)))
 print(json.dumps(result)); sys.exit(0)
with dnf.Base() as base:
 base.conf.read(p['config'])
 if not base.conf.plugins or base.conf.installroot!='/': raise ValueError('unsupported plugin/install context')
 base.conf.cacheonly=p.get('cacheonly',True)
 base.conf.disable_excludes=['wazuh']
 base.init_plugins(); base.pre_configure_plugins(); base.read_all_repos(); base.configure_plugins()
 loaded=sorted(plugin.name for plugin in base._plugins.plugins)
 if 'versionlock' not in loaded: raise ValueError('versionlock not loaded')
 base.fill_sack(load_system_repo=True,load_available_repos=not bool(p.get('artifact')))
 if p['action']=='providers':
  version,release=p['package'].rsplit('-',1)
  values=base.sack.query(flags=hawkey.IGNORE_EXCLUDES).available().filter(name='wazuh-agent',epoch=0,version=version,release=release,arch='x86_64')
  result=[]
  for value in values:
   algorithm,checksum=value.returnIdSum(); repo=base.repos[value.reponame]
   result.append({'repo':value.reponame,'url':value.remote_location(),'checksum_type':algorithm,'sha256':checksum,
                  'gpgcheck':bool(repo.gpgcheck),'gpgkey':list(repo.gpgkey),'baseurl':list(repo.baseurl)})
  print(json.dumps(result)); sys.exit(0)
 if p['action']=='upgrade': base.upgrade('wazuh-agent')
 elif p.get('artifact'):
  values=base.add_remote_rpms([p['artifact']],strict=True)
  if len(values)!=1: raise ValueError('invalid local package set')
  if p.get('reinstall'): base.package_reinstall(values[0])
  elif p.get('downgrade'): base.package_downgrade(values[0],strict=True)
  else: base.package_upgrade(values[0])
 elif p.get('reinstall'): base.reinstall(p['spec'])
 else: base.install(p['spec'],strict=True)
 base.resolve(allow_erasing=False)
 def package(value): return {'name':value.name,'version':value.version+'-'+value.release,'epoch':str(value.epoch or '0'),'arch':value.arch}
 print(json.dumps({'plugins':loaded,'install':[package(v) for v in base.transaction.install_set],
                   'remove':[package(v) for v in base.transaction.remove_set]}))
'''


class PackageGuard:
    """Native hold/versionlock enforcement, with Wazuh-only scoped overrides.

    DNF plugin lifecycle and transaction sets follow the supported DNF 4 API:
    https://dnf.readthedocs.io/en/latest/api_base.html
    https://github.com/rpm-software-management/dnf-plugins-core/blob/4.3.0/plugins/versionlock.py
    No resolving plan performs a package transaction.
    """
    BEGIN = '# BEGIN PILOT WAZUH VERSIONLOCK\n'
    END = '# END PILOT WAZUH VERSIONLOCK\n'
    MAIN = '/etc/dnf/dnf.conf'
    PLUGIN = '/etc/dnf/plugins/versionlock.conf'
    LOCKS = '/etc/dnf/plugins/versionlock.list'
    PREF = '/etc/apt/preferences.d/pilot-wazuh-agent'

    def __init__(self, family, runner, root=None):
        self.family, self.r, self.root = family, runner, Path(ROOT if root is None else root)

    @staticmethod
    def parser(text):
        value = configparser.ConfigParser(interpolation=None, strict=True)
        try:
            value.read_string(text)
        except configparser.Error as exc:
            raise Refused('ambiguous native package policy configuration') from exc
        return value

    @staticmethod
    def file_state(filename):
        path = path_shape(filename, 'file', missing=True)
        if not path.exists(): return {'present': False}
        info = path.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise Refused('native package policy permissions are unsafe')
        return {'present': True, 'text': path.read_text(), 'sha256': digest(path),
                'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid,
                'mtime_ns': info.st_mtime_ns, 'xattrs': ClosedCapture.attrs(path)}

    def split_locks(self, text):
        if not text.count(self.BEGIN) and not text.count(self.END):
            return text, None
        if text.count(self.BEGIN) != 1 or text.count(self.END) != 1:
            raise Refused('ambiguous owned versionlock block')
        before, rest = text.split(self.BEGIN)
        owned, after = rest.split(self.END)
        if not re.fullmatch(r'wazuh-agent-0:4\.14\.(?:0|[1-9][0-9]*)-[1-9][0-9]*\.x86_64\n', owned):
            raise Refused('unknown owned Wazuh versionlock rule')
        return before + after, owned.strip()

    def lock_text(self, original, package):
        foreign, _ = self.split_locks(original)
        return foreign + ('' if not foreign or foreign.endswith('\n') else '\n') + self.BEGIN + self.nevra(package) + '\n' + self.END

    @staticmethod
    def nevra(package):
        if not re.fullmatch(r'4\.14\.(?:0|[1-9][0-9]*)-[1-9][0-9]*', package):
            raise Refused('unknown exact Wazuh package for native guard')
        return 'wazuh-agent-0:' + package + '.x86_64'

    def dnf_native(self, payload):
        return self.r.json([sys.executable, '-c', DNF_POLICY_PLAN], input=json.dumps(payload), timeout=300,
                           operation='native DNF versionlock resolving plan')

    def dnf_context(self, dependency_optional=False):
        main = self.file_state(self.MAIN)
        if not main['present']:
            raise Refused('native DNF main configuration is absent')
        parsed = self.parser(main['text'])
        if not parsed.has_section('main') or not parsed.getboolean('main', 'plugins', fallback=True):
            raise Refused('global DNF plugins are disabled')
        section = parsed['main']
        if (section.get('installroot', '/') != '/' or section.get('pluginconfpath', '/etc/dnf/plugins').strip() != '/etc/dnf/plugins'
                or 'pluginpath' in section or 'include' in section):
            raise Refused('redirected or unknown native DNF plugin context')
        plugin = self.file_state(self.PLUGIN)
        if not plugin['present']:
            if dependency_optional:
                latent = self.file_state(self.LOCKS)
                if any(line.strip() and not line.lstrip().startswith('#') for line in latent.get('text', '').splitlines()):
                    raise Refused('installing versionlock would activate latent global rules')
                return {'main': main, 'plugin': plugin, 'locks': latent}
            raise Refused('native versionlock dependency/configuration is absent')
        settings = self.parser(plugin['text'])
        if (not settings.has_section('main') or not settings.getboolean('main', 'enabled', fallback=True)
                or settings.get('main', 'locklist', fallback='') != self.LOCKS):
            raise Refused('disabled or redirected native versionlock configuration')
        locks = self.file_state(self.LOCKS)
        foreign, owned = self.split_locks(locks.get('text', ''))
        patterns = [line.strip() for line in foreign.splitlines() if line.strip() and not line.lstrip().startswith('#')]
        if patterns:
            names = self.dnf_native({'action': 'names', 'patterns': patterns})
            if len(names) != len(patterns) or any(not values for values in names):
                raise Refused('unknown foreign versionlock rule')
            if any(fnmatch.fnmatchcase('wazuh-agent', value) for values in names for value in values):
                raise Refused('foreign versionlock ownership overlaps Wazuh')
        return {'main': main, 'plugin': plugin, 'locks': locks, 'foreign': foreign, 'owned': owned}

    def apt_state(self):
        selection = self.r.run(['dpkg', '--get-selections', 'wazuh-agent'], timeout=30,
                               operation='native Wazuh dpkg selection').stdout
        match = re.fullmatch(r'wazuh-agent(?::amd64)?\s+(hold|install)\s*', selection)
        holds = self.r.run(['apt-mark', 'showhold'], timeout=30, operation='native APT holds').stdout.splitlines()
        held = any(value in ('wazuh-agent', 'wazuh-agent:amd64') for value in holds)
        if not match or (match[1] == 'hold') != held:
            raise Refused('native APT/dpkg hold observations disagree')
        text = self.r.run(['apt-cache', 'policy', 'wazuh-agent'], timeout=30,
                          operation='effective APT agent candidate/priorities').stdout
        installed = re.findall(r'^\s*Installed:\s*(\S+)\s*$', text, re.M)
        candidate = re.findall(r'^\s*Candidate:\s*(\S+)\s*$', text, re.M)
        if len(installed) != 1 or len(candidate) != 1:
            raise Refused('unknown effective APT agent policy')
        return {'selection': match[1], 'held': held, 'holds': sorted(holds),
                'installed': installed[0], 'candidate': candidate[0]}

    def ownership(self):
        if self.family == 'Debian':
            pref = self.file_state(self.PREF)
            if pref['present'] and not re.fullmatch(
                    r'Package: wazuh-agent\nPin: version 4\.14\.(?:0|[1-9][0-9]*)-[1-9][0-9]*\nPin-Priority: 1000\n\n'
                    r'Package: wazuh-agent\nPin: version \*\nPin-Priority: -1\n', pref['text']):
                raise Refused('foreign ownership at the managed APT preference path')
            return {'preference': pref}
        return self.dnf_context(dependency_optional=True)

    def snapshot(self):
        self.ownership()
        if self.family == 'Debian':
            return dict(self.apt_state(), preference=self.file_state(self.PREF))
        return self.dnf_context()

    def same_context(self, before, after):
        if self.family == 'Debian':
            return {k: v for k, v in before.items() if k != 'candidate'} == {k: v for k, v in after.items() if k != 'candidate'}
        return before == after

    def protect(self, package, require_installed=True):
        """Establish the native guard for the package; idempotent (changed reports whether it acted)."""
        self.nevra(package)
        self.ownership()
        if self.family == 'Debian':
            changed = not self.apt_state()['held']
            if changed:
                self.r.run(['apt-mark', 'hold', 'wazuh-agent'], timeout=60, operation='hold only Wazuh agent')
            if not require_installed:
                if not self.apt_state()['held']:
                    raise Refused('recovery did not establish the native Wazuh hold')
                return {'guard': 'apt-hold', 'changed': changed}
        else:
            context = self.dnf_context()
            content = self.lock_text(context['locks'].get('text', ''), package)
            changed = content != context['locks'].get('text', '')
            if changed:
                atomic_text(self.LOCKS, content)
        return dict(self.verify(package), changed=changed)

    def verify(self, package):
        self.nevra(package)
        if self.family == 'Debian':
            state = self.apt_state()
            if not state['held'] or state['installed'] != package:
                raise Refused('effective agent is not protected by its native APT hold')
            return {'guard': 'apt-hold', 'candidate': state['candidate']}
        context = self.dnf_context()
        if context['owned'] != self.nevra(package):
            raise Refused('native global Wazuh versionlock differs from installed package')
        plan = self.dnf_native({'action': 'upgrade', 'config': self.MAIN, 'cacheonly': True})
        self.validate_dnf_plan(plan, package, unchanged=True)
        return {'guard': 'dnf-global-versionlock'}

    @staticmethod
    def validate_dnf_plan(plan, package, unchanged=False):
        if 'versionlock' not in plan.get('plugins', []):
            raise Refused('resolving DNF transaction did not load versionlock')
        install, remove = plan['install'], plan['remove']
        if unchanged and (install or remove):
            raise Refused('native versionlock permits a replacement transaction')
        for value in [*install, *remove]:
            if value['name'] != 'wazuh-agent' or value['epoch'] != '0' or value['arch'] != 'x86_64':
                raise Refused('native Wazuh transaction changes an unsupported dependency/package')
        if not unchanged and (len(install) != 1 or install[0]['version'] != package):
            raise Refused('native DNF plan did not select the exact authorized agent')

    def apt_plan(self, package, artifact=''):
        self.nevra(package)
        argv = ['apt-get', '-s', '-o', 'APT::Get::AllowUnauthenticated=false', '--no-install-recommends',
                '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold',
                '--no-remove', '--allow-change-held-packages', '--reinstall']
        if artifact:
            if Path(artifact).name != 'wazuh-agent_' + package + '_amd64.deb':
                raise Refused('retained artifact has an unsupported native APT cache basename')
            argv += ['--allow-downgrades', '--no-download', '-o', 'Dir::Cache::archives=' + str(Path(artifact).parent) + '/',
                     '-o', 'APT::Keep-Downloaded-Packages=true']
        argv += ['install', artifact or 'wazuh-agent=' + package]
        text = self.r.run(argv, timeout=180, operation='native Wazuh-only APT held-change plan').stdout
        selected = []
        for line in text.splitlines():
            if line.startswith(('Remv ', 'Purg ')):
                raise Refused('authorized APT plan removes packages')
            if line.startswith('Inst '):
                match = re.match(r'^Inst (\S+)(?: \[[^\]]*\])? \((\S+)', line)
                if not match or match[1] not in ('wazuh-agent', 'wazuh-agent:amd64') or match[2] != package:
                    raise Refused('authorized APT plan changes another held package or dependency')
                selected.append(match[2])
            elif line.startswith('Conf ') and line.split()[1] not in ('wazuh-agent', 'wazuh-agent:amd64'):
                raise Refused('authorized APT plan configures an unrelated package')
        if selected != [package]:
            raise Refused('native APT plan did not select exactly the authorized Wazuh package')
        return {'authorized': True}

    def overlay(self, owner, package, installed=''):
        context = self.dnf_context()
        folder = private_dir(self.root / ('agent-policy-' + owner))
        plugins = private_dir(folder / ('plugins-' + package))
        locks = plugins / 'versionlock.list'
        plugin = plugins / 'versionlock.conf'
        config = folder / ('dnf-' + package + '.conf')
        atomic_text(locks, self.lock_text(context['locks'].get('text', ''), package), private=True)
        settings = self.parser(context['plugin']['text']); settings.set('main', 'locklist', str(locks))
        stream = io.StringIO(); settings.write(stream); atomic_text(plugin, stream.getvalue(), private=True)
        settings = self.parser(context['main']['text'])
        before = {section: dict(settings[section]) for section in settings.sections()}
        settings.set('main', 'pluginconfpath', '/etc/dnf/plugins, ' + str(plugins))
        after = {section: dict(settings[section]) for section in settings.sections()}
        after['main'].pop('pluginconfpath', None); before['main'].pop('pluginconfpath', None)
        if before != after:
            raise Refused('private DNF override changed unrelated native configuration')
        stream = io.StringIO(); settings.write(stream); atomic_text(config, stream.getvalue(), private=True)
        result = {'owner': owner, 'package': package, 'config': str(config),
                  'files': {str(path): digest(path) for path in (config, plugin, locks)},
                  'foreign': context['foreign'], 'main_sha256': context['main']['sha256'],
                  'plugin_sha256': context['plugin']['sha256']}
        for path in (config, plugin, locks): private_file(path, path.parent)
        plan = self.dnf_native({'action': 'install', 'config': str(config), 'spec': self.nevra(package),
                                'reinstall': package == installed, 'cacheonly': False})
        self.validate_dnf_plan(plan, package)
        return result

    def verify_overlay(self, overlay, owner):
        if overlay['owner'] != owner:
            raise Refused('private DNF policy belongs to another writer')
        folder = canonical(self.root / ('agent-policy-' + owner))
        self.nevra(overlay['package'])
        expected = {str(folder / ('dnf-' + overlay['package'] + '.conf')),
                    str(folder / ('plugins-' + overlay['package']) / 'versionlock.conf'),
                    str(folder / ('plugins-' + overlay['package']) / 'versionlock.list')}
        if set(overlay['files']) != expected or overlay['config'] != str(folder / ('dnf-' + overlay['package'] + '.conf')):
            raise Refused('private DNF overlay escaped its exact owned artifact set')
        for name, checksum in overlay['files'].items():
            path = private_file(name, Path(name).parent)
            if folder not in path.parents or digest(path) != checksum:
                raise Refused('private DNF policy fingerprint/scope changed')
        context = self.dnf_context()
        if (context['foreign'] != overlay['foreign'] or context['main']['sha256'] != overlay['main_sha256']
                or context['plugin']['sha256'] != overlay['plugin_sha256']):
            raise Refused('foreign/global DNF policy changed during the owned override')
        return overlay['config']

    def artifact_plan(self, overlay, owner, artifact, package, recovery=False, reinstall=False):
        config = self.verify_overlay(overlay, owner)
        plan = self.dnf_native({'action': 'install', 'config': config, 'artifact': str(artifact),
                                'downgrade': recovery, 'reinstall': reinstall, 'cacheonly': True})
        self.validate_dnf_plan(plan, package)
        return config

    def official_rpm_provider(self, overlay, package):
        records = self.dnf_native({'action': 'providers', 'config': overlay['config'], 'package': package, 'cacheonly': False})
        hashes = {item['sha256'] for item in records if item.get('checksum_type') == 'sha256' and re.fullmatch('[a-f0-9]{64}', item.get('sha256', ''))}
        if not records or len(hashes) != 1 or any(item.get('checksum_type') != 'sha256' or item.get('sha256') not in hashes for item in records):
            raise Refused('missing or ambiguous same-NEVRA RPM payload providers')
        def official(value, base=False):
            parsed = urlsplit(value or '')
            if parsed.scheme != 'https' or parsed.netloc != 'packages.wazuh.com' or parsed.query or parsed.fragment:
                return False
            return parsed.path.rstrip('/') == '/4.x/yum' if base else parsed.path.startswith('/4.x/yum/')
        allowed = [item for item in records if item['repo'] == 'wazuh' and official(item['url'])
                   and item['gpgcheck'] and item['gpgkey'] == ['https://packages.wazuh.com/key/GPG-KEY-WAZUH']
                   and item['baseurl'] and all(official(value, base=True) for value in item['baseurl'])]
        if not allowed or any(item['sha256'] not in hashes for item in allowed):
            raise Refused('RPM payload is not bound to the declared official Wazuh source')
        return allowed[0]

    def rpm_keyring_scope(self, database, owner):
        if not re.fullmatch('[a-f0-9]{32}', owner):
            raise Refused('invalid private RPM keyring owner')
        root = path_shape(self.root, 'directory')
        folder = path_shape(root / ('agent-policy-' + owner), 'directory')
        database = path_shape(database, 'directory')
        if (database.parent != folder or not re.fullmatch('official-keyring-[a-f0-9]{32}', database.name)
                or any(path.stat().st_uid != os.geteuid() or stat.S_IMODE(path.stat().st_mode) != 0o700
                       for path in (root, folder, database))):
            raise Refused('private RPM keyring escaped its exact root-owned private scope')
        MountTable().backup(root)
        return database

    def rpm_keyring_type(self):
        state = self.r.run(['getenforce'], timeout=30, operation='observe native SELinux state for private RPM DB').stdout.strip()
        if state == 'Disabled':
            return None
        if state not in ('Enforcing', 'Permissive'):
            raise Refused('unknown native SELinux state for private RPM DB')
        native = self.r.run(['rpm', '--eval', '%{_dbpath}'], timeout=30, operation='observe native RPM database path').stdout.strip()
        if native not in ('/var/lib/rpm', '/usr/lib/sysimage/rpm'):
            raise Refused('unsupported native RPM database policy path')
        policy = self.r.run(['matchpathcon', '-n', '--', native], timeout=30,
                            operation='observe installed native RPM database SELinux policy').stdout.strip()
        if self.rpm_context_parts(policy)[2] != 'rpm_var_lib_t':
            raise Refused('unsupported native RPM database SELinux policy type')
        return 'rpm_var_lib_t'

    @staticmethod
    def rpm_context_parts(value):
        parts = value.split(':', 3)
        if (len(parts) != 4 or any(not re.fullmatch('[A-Za-z0-9_]+', field) for field in parts[:3])
                or not re.fullmatch(r's[0-9]+(?:-s[0-9]+)?(?::c[0-9]+(?:[.,]c?[0-9]+)*)?', parts[3])):
            raise Refused('invalid native private RPM DB SELinux context')
        return parts

    @classmethod
    def rpm_context(cls, path):
        try:
            value = os.getxattr(path, 'security.selinux', follow_symlinks=False).decode().rstrip('\0')
        except (OSError, UnicodeError) as exc:
            raise Refused('native private RPM DB SELinux context is unavailable') from exc
        cls.rpm_context_parts(value)
        return value

    def prepare_rpm_keyring(self, database, owner):
        # Only the newly created, still empty exact directory may be labeled.
        # Retained DBs are verified below and never silently repaired.
        database = self.rpm_keyring_scope(database, owner)
        if any(database.iterdir()):
            raise Refused('private RPM DB context preparation requires a new empty directory')
        native_type = self.rpm_keyring_type()
        if native_type is None:
            return None
        before = self.rpm_context_parts(self.rpm_context(database))
        self.r.run(['chcon', '--type=' + native_type, '--', database], timeout=30,
                   operation='prepare exact private RPM database SELinux type')
        after = self.rpm_context(database)
        parts = self.rpm_context_parts(after)
        if parts[2] != native_type or before[:2] + before[3:] != parts[:2] + parts[3:]:
            raise Refused('private RPM DB type preparation changed native user/range or failed')
        sync_directory(database)
        return after

    def verify_rpm_keyring(self, keyring, owner):
        database = self.rpm_keyring_scope(keyring['database'], owner)
        folder = database.parent
        key = private_file(keyring['key'], folder)
        if digest(key) != keyring['sha256']:
            raise Refused('authenticated private RPM key changed')
        native_type = self.rpm_keyring_type()
        if native_type is not None:
            context = self.rpm_context(database)
            if self.rpm_context_parts(context)[2] != native_type or context != keyring.get('context'):
                raise Refused('retained private RPM DB SELinux context drift; journal retained')
        children = list(database.iterdir())
        allowed = {'.rpm.lock', 'rpmdb.sqlite', 'rpmdb.sqlite-shm', 'rpmdb.sqlite-wal'}
        if not {'.rpm.lock', 'rpmdb.sqlite'}.issubset({path.name for path in children}):
            raise Refused('private RPM DB is missing native SQLite/lock artifacts')
        for path in children:
            private_file(path, database)
            if path.name not in allowed or path.stat().st_mode & 0o022:
                raise Refused('unsupported private RPM database artifact shape or permissions')
            if native_type is not None and self.rpm_context(path) != context:
                raise Refused('retained private RPM DB child SELinux context drift; journal retained')
        keys = self.r.run(['rpm', '--dbpath', database, '-qa', '--qf', '%{NAME}-%{VERSION}-%{RELEASE}\n'], timeout=60,
                          operation='verify private vendor-only public-key inventory').stdout.splitlines()
        if (len(keys) != 1 or not re.fullmatch('gpg-pubkey-[a-f0-9]+-[a-f0-9]+', keys[0])
                or keys != keyring.get('keys')):
            raise Refused('private RPM DB vendor-only key inventory changed')
        return database

    def official_rpm_keyring(self, owner):
        if not re.fullmatch('[a-f0-9]{32}', owner):
            raise Refused('invalid private RPM keyring owner')
        folder = private_dir(self.root / ('agent-policy-' + owner))
        key = folder / ('official-wazuh-' + uuid.uuid4().hex + '.key')
        self.r.run(['curl', '--fail', '--silent', '--show-error', '--max-time', '30', '--proto', '=https',
                    '--output', key, 'https://packages.wazuh.com/key/GPG-KEY-WAZUH'], timeout=40,
                   operation='authenticated official Wazuh public key')
        private_file(key, folder); key.chmod(0o600); sync_file(key)
        database = folder / ('official-keyring-' + uuid.uuid4().hex)
        try:
            database.mkdir(mode=0o700)
        except FileExistsError as exc:
            raise Refused('private RPM DB creation requires an exclusive new directory') from exc
        sync_directory(folder)
        context = self.prepare_rpm_keyring(database, owner)
        self.r.run(['rpm', '--dbpath', database, '--initdb'], operation='initialize private vendor keyring')
        self.r.run(['rpm', '--dbpath', database, '--import', key], operation='import only official Wazuh key')
        keys = self.r.run(['rpm', '--dbpath', database, '-qa', '--qf', '%{NAME}-%{VERSION}-%{RELEASE}\n'], timeout=60,
                          operation='record private vendor-only public-key inventory').stdout.splitlines()
        result = {'key': str(key), 'sha256': digest(key), 'database': str(database), 'context': context, 'keys': keys}
        self.verify_rpm_keyring(result, owner)
        sync_tree(database)
        return result

    def verify_official_rpm(self, path, provider, keyring, owner):
        database = self.verify_rpm_keyring(keyring, owner)
        if digest(path) != provider['sha256']:
            raise Refused('official RPM provider/key/payload identity changed')
        text = self.r.run(['rpmkeys', '--dbpath', database, '-Kv', path], timeout=60,
                          operation='RPM signature against only official Wazuh key').stdout
        if not re.search(r'Signature.*: OK', text):
            raise Refused('RPM is not signed by the authenticated official Wazuh key')

    def restore_prior(self, before):
        if self.family == 'Debian':
            self.r.run(['apt-mark', 'hold' if before['held'] else 'unhold', 'wazuh-agent'], timeout=60,
                       operation='restore only previous Wazuh hold selection')
            if self.apt_state()['selection'] != before['selection']:
                raise Refused('previous native Wazuh selection was not restored')
            if self.file_state(self.PREF) != before['preference']:
                raise Refused('previous managed APT preference state was not restored')
            return
        current = self.dnf_context()
        if current['foreign'] != before['foreign'] or current['main']['sha256'] != before['main']['sha256'] or current['plugin']['sha256'] != before['plugin']['sha256']:
            raise Refused('refusing to overwrite changed foreign DNF policy')
        saved = before['locks']
        if saved['present']:
            atomic_text(self.LOCKS, saved['text'], mtime_ns=saved['mtime_ns'])
        else:
            durable_unlink(self.LOCKS)
        after = self.dnf_context()
        if after['locks'] != saved:
            raise Refused('previous global versionlock state was not restored')


def atomic_json(path, value):
    tmp = path.with_name(path.name + '.' + uuid.uuid4().hex)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if tmp.exists():
            durable_unlink(tmp)


@contextlib.contextmanager
def bounded_flock(filename, shared=False, timeout=30):
    fd = os.open(filename, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise Refused('unsafe Wazuh coordinator lock')
        until = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= until:
                    raise Refused('Wazuh coordinator lock acquisition timed out') from exc
                time.sleep(0.02)
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def shared_existing(filename, timeout=30):
    """Shared flock on a lock file that already exists; it never creates one.

    An observation must not write (a check-mode preview creates nothing): when the lock file does
    not exist no writer has ever taken it, so there is nothing to exclude. When it exists, a
    writer holding it exclusively still makes the observation wait and then refuse.
    """
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        yield
        return
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise Refused('unsafe Wazuh coordinator lock')
        until = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= until:
                    raise Refused('Wazuh coordinator lock acquisition timed out') from exc
                time.sleep(0.02)
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def shared_existing_component(filename):
    """The component lock of a pure observation: shared, immediate refusal, never created."""
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        yield
        return
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise Refused('unsafe transaction lock')
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Refused('another Wazuh transaction is running') from exc
        yield
    finally:
        os.close(fd)


class HostWriter:
    """One durable owner for all Wazuh writers on this host, including hosts.

    The short coordinator mutex precedes component mutexes. A marker survives
    controller death; only explicit same-owner resume with stopped-operation
    confirmation may continue it. No expiry, PID inference or token takeover.
    """
    def __init__(self, root=None):
        self.root = Path(ROOT if root is None else root)
        self.path = self.root / 'writer-active.json'

    @contextlib.contextmanager
    def mutex(self, shared=False):
        MountTable().backup(path_shape(self.root, 'directory', missing=True))
        private_dir(self.root)
        with bounded_flock(self.root / 'coordinator.lock', shared=shared):
            yield

    def active(self):
        if self.path.is_symlink():
            raise Refused('unsafe Wazuh writer marker')
        if not self.path.exists():
            return None
        info = self.path.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise Refused('unsafe Wazuh writer marker permissions')
        try:
            item = json.loads(self.path.read_text())
            if (not re.fullmatch('[a-f0-9]{32}', item['owner'])
                    or item['component'] not in ('central', 'agent')
                    or item['mode'] not in ('apply', 'recover', 'canary')):
                raise ValueError('invalid writer identity')
            return item
        except (ValueError, KeyError, TypeError) as exc:
            raise Refused('invalid Wazuh writer marker; explicit inspection required') from exc

    def journals(self):
        return [item for kind in ('central', 'agent')
                if (item := Transaction(kind, root=self.root).active()) is not None]

    @staticmethod
    def identity(owner, component, mode):
        if (not re.fullmatch('[a-f0-9]{32}', owner) or component not in ('central', 'agent')
                or mode not in ('apply', 'recover', 'canary')):
            raise Refused('invalid Wazuh writer identity')

    def claim(self, owner, component, mode='apply'):
        self.identity(owner, component, mode)
        with self.mutex(shared=True):
            if self.active():
                raise Refused('another Wazuh writer owns this host; inspect and explicitly resume if interrupted')
        with self.mutex():
            if self.active():
                raise Refused('another Wazuh writer owns this host; inspect and explicitly resume if interrupted')
            if self.journals():
                raise Refused('unfinished component journal prevents a new Wazuh writer')
            if any((self.root / (kind + '-' + owner)).exists() for kind in ('central', 'agent')):
                raise Refused('writer owner would reuse a retained transaction backup')
            item = {'owner': owner, 'component': component, 'mode': mode}
            atomic_json(self.path, item)
            return item

    def resume(self, owner, component, mode='apply', confirmed=False):
        self.identity(owner, component, mode)
        if not confirmed:
            raise Refused('resume requires confirmation that the previous operation has stopped')
        with self.mutex():
            marker = self.active()
            journals = self.journals()
            if marker and (marker['owner'] != owner or marker['component'] != component):
                raise Refused('interrupted writer owner or component does not match')
            if any(item['owner'] != owner or item['kind'] != component for item in journals):
                raise Refused('component journal does not belong to the interrupted writer')
            if not marker and not journals:
                raise Refused('no interrupted writer or matching component journal to resume')
            item = {'owner': owner, 'component': component, 'mode': mode}
            atomic_json(self.path, item)
            return item

    def release(self, owner):
        with self.mutex():
            marker = self.active()
            if not marker or marker['owner'] != owner:
                raise Refused('writer release requires its exact active owner')
            if self.journals():
                raise Refused('unfinished component journal prevents writer release')
            durable_unlink(self.path)
            return {'released': True}

    def inspect(self):
        with self.mutex(shared=True):
            return {'writer': self.active(), 'journals': [
                {'component': item['kind'], 'owner': item['owner'], 'phase': item['phase']}
                for item in self.journals()]}

    @contextlib.contextmanager
    def guard(self, owner, component):
        with self.mutex(shared=True):
            marker = self.active()
            if not marker or marker['owner'] != owner or marker['component'] != component:
                raise Refused('operation requires the exact host-wide Wazuh writer owner')
            yield

    @contextlib.contextmanager
    def observe_mutex(self):
        """The shared coordinator lock for a pure observation: never creates the state root or lock."""
        path_shape(self.root, 'directory', missing=True)
        with shared_existing(self.root / 'coordinator.lock'):
            yield

    @contextlib.contextmanager
    def reader(self, component, owner=None, observe=False):
        with (self.observe_mutex() if observe else self.mutex(shared=True)):
            marker = self.active()
            if marker:
                own = owner and marker['owner'] == owner and marker['component'] == component
                stable_manager = component == 'central' and marker['component'] == 'agent'
                if not own and not stable_manager:
                    raise Refused('active Wazuh writer prevents a stable external read')
            elif owner:
                raise Refused('reader owner has no active Wazuh writer claim')
            yield


class Transaction:
    """Per-component mutual exclusion for the few mutating coordinator actions.

    Reads take no lock and create nothing, so a check-mode preview never writes.
    """
    def __init__(self, kind, runner=None, root=None):
        self.r = runner or Runner()
        self.kind = kind
        # Resolved per call, not at definition time, so ROOT is one overridable seam.
        self.root = Path(ROOT if root is None else root)
        self.path = self.root / (kind + '-active.json')

    @contextlib.contextmanager
    def lock(self, owner=None, reader=False):
        if reader:
            # A pure observation never creates the state root, a lock or a journal (a check-mode
            # preview must not write): it takes non-creating shared locks on whatever a writer left.
            absent = not (self.root.exists() or self.root.is_symlink())
            with HostWriter(self.root).reader(self.kind, owner, observe=True):
                with shared_existing_component(self.root / (self.kind + '.lock')):
                    yield
            if absent and (self.root.exists() or self.root.is_symlink()):
                # With no state root there is no lock to hold, so a writer may claim while the
                # observation runs. A writer creates the root before it changes anything, so a
                # root that appeared means the observation may have seen a transaction's
                # temporary state: discard it instead of returning it.
                raise Refused('a Wazuh writer claimed this host during the observation')
            return
        MountTable().backup(path_shape(self.root, 'directory', missing=True))
        private_dir(self.root)
        host = HostWriter(self.root)
        scope = host.guard(owner, self.kind) if owner is not None else contextlib.nullcontext()
        with scope:
            with self.component_lock(shared=False):
                yield

    @contextlib.contextmanager
    def component_lock(self, shared=False):
        fd = os.open(self.root / (self.kind + '.lock'),
                     os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise Refused('unsafe transaction lock')
            try:
                fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Refused('another Wazuh transaction is running') from exc
            yield
        finally:
            os.close(fd)

    def active(self):
        if self.path.is_symlink():
            raise Refused('unsafe transaction journal')
        if not self.path.exists():
            return None
        info = self.path.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise Refused('unsafe transaction journal permissions')
        try:
            result = json.loads(self.path.read_text())
            if result['kind'] != self.kind or not re.fullmatch('[a-f0-9]{32}', result['owner']):
                raise ValueError('invalid journal identity')
            return result
        except (KeyError, TypeError, ValueError) as exc:
            raise Refused('invalid transaction journal; manual recovery required') from exc

    def idle(self):
        if self.active():
            raise Refused('incomplete Wazuh transaction; explicit recovery with its owner is required')

    def owned(self, owner, phases=None):
        item = self.active()
        if not item or item['owner'] != owner or (phases and item['phase'] not in phases):
            raise Refused('transaction owner or phase mismatch')
        return item

    def write(self, item, phase):
        item['phase'] = phase
        atomic_json(self.path, item)
        atomic_json(Path(item['backup']) / 'manifest.json', item)

    def begin(self, owner, state):
        self.idle()
        if not re.fullmatch('[a-f0-9]{32}', owner):
            raise Refused('invalid transaction owner')
        destination = self.root / (self.kind + '-' + owner)
        if destination.exists() or destination.is_symlink():
            raise Refused('transaction would reuse retained recovery material')
        backup = private_dir(destination)
        item = dict(state, kind=self.kind, owner=owner, backup=str(backup))
        self.write(item, 'reserved')
        return item

    def finish(self, item, phase):
        self.write(item, phase)
        durable_unlink(self.path)

    def capacity(self, paths, extra_bytes=0):
        size = 0
        for path in paths:
            # du accounts for sparse files and real allocated blocks.
            result = self.r.run(['du', '-sx', '--block-size=1', path], timeout=300)
            try:
                size += int(result.stdout.split()[0])
            except (ValueError, IndexError) as exc:
                raise Refused('invalid backup size probe') from exc
        # Cold archives are uncompressed: require size plus 20% and 1 GiB.
        if shutil.disk_usage(self.root).free < (size + extra_bytes) * 1.2 + 1024 ** 3:
            raise Refused('insufficient backup capacity before downtime')
        return size

    def archive(self, source, dest, capture=None, excluded=()):
        source = Path(source)
        kind = 'directory' if source.is_dir() else 'linked-file'
        if capture is None:
            capture = ClosedCapture.take({str(source): kind}, self.root, sealed=True)
        if not capture.get('sealed'):
            raise Refused('archive requires a content-sealed cold capture')
        if str(canonical(source)) not in capture['roots']:
            raise Refused('archive source escaped its complete cold capture')
        restore_sources({str(source): kind}, self.root)
        path_shape(Path(dest).parent, 'directory')
        if Path(dest).exists() or Path(dest).is_symlink():
            raise Refused('archive destination already exists')
        self.r.run(['tar', '--acls', '--xattrs', '--xattrs-include=*', '--selinux', '--numeric-owner', '--sparse',
                    *['--exclude=' + str(Path(path).relative_to(source.parent)) for path in excluded],
                    '-cpf', dest, '-C', source.parent, source.name], timeout=1800)
        self.r.run(['tar', '-tf', dest], timeout=300)
        checksum = digest(dest)
        sync_file(dest)
        return checksum

    def restore(self, source, archive, checksum, capture=None, runtime=None, proof=None):
        kind = 'directory' if Path(source).is_dir() else 'linked-file'
        if capture is None:
            ClosedCapture.take({str(source): kind}, self.root, missing=(str(source),))
        else:
            if str(canonical(source)) not in capture['roots']:
                raise Refused('restore source escaped its complete cold capture')
            ClosedCapture.take(capture['roots'], self.root, missing=tuple(capture['roots']))
        restore_sources({str(source): kind}, self.root, missing=(str(source),))
        private_file(archive, Path(archive).parent)
        if digest(archive) != checksum:
            raise Refused('backup checksum mismatch; refusing restore')
        source = canonical(source)
        archive = canonical(archive)
        disjoint([source], self.root)
        if source.exists():
            if runtime and proof and source == Path('/var/ossec'):
                runtime.prune(source, proof)
            elif source.is_dir():
                shutil.rmtree(source)
            else:
                durable_unlink(source)
        self.r.run(['tar', '--acls', '--xattrs', '--xattrs-include=*', '--selinux', '--numeric-owner', '--same-owner',
                    '--same-permissions', '-xpf', archive, '-C', source.parent], timeout=1800)
        sync_tree(source)



class PackageIntegrity:
    """Package-database evidence that governed files are what their Ubuntu package shipped.

    The evidence is collected once (collect) and judged by pure code (judge), so the
    same decision runs over native captures. What each fact does and does not prove
    was measured on Ubuntu 24.04 (dpkg 1.22.6) and is the reason for the shape below:

    * ``dpkg --verify`` always exits 0; the printed lines are the only signal. It
      compares md5 sums (and file type), so it reports a changed, missing or
      symlink-replaced file but NOT a mode-only change, an owner-only change, an
      extra hard link, or a file edited together with its md5sums list. Owner, mode
      and link count are therefore read from the file itself (node), and the file is
      hashed against its package checksum here as well, so a package whose checksum
      list is absent cannot pass by being silently skipped.
    * It honours a diversion silently: a third-party package diverting a governed
      path leaves the verification output empty while the file at the path is not
      the package's. ``dpkg-divert --truename`` and the ``diversion by`` lines of
      ``dpkg-query -S`` expose it.
    * usrmerge: dpkg may list /usr/sbin/apparmor_parser as /sbin/apparmor_parser
      (verify output and ``dpkg-query -S`` use that spelling), so both are tried.
    The behavior probe is the backstop for what a package database cannot prove.
    """
    STATUS = ('ii ', 'hi ')  # installed, or installed and held (the hold the runbook asks for)
    ARCH = 'amd64'
    ROOT_UID = 0
    INFO = Path('/var/lib/dpkg/info')
    LINE = re.compile(r'(missing|[?.A-Za-z0-9]{9}) +(?:c )?(/.+)')

    def __init__(self, runner):
        self.r = runner

    @staticmethod
    def merged(path):
        """The /usr spelling of a usrmerge path."""
        return '/usr' + path if path.startswith(('/bin/', '/sbin/', '/lib/', '/lib64/')) else path

    @staticmethod
    def spellings(path):
        return [path, path[4:]] if path.startswith(('/usr/bin/', '/usr/sbin/', '/usr/lib/', '/usr/lib64/')) else [path]

    def packages(self, names):
        result = {}
        for name in sorted(names):
            text = self.r.run(['dpkg-query', '-W', '-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t'
                               '${db:Status-Status}\t${Multi-Arch}\n', name], allowed=(0, 1), timeout=15,
                              operation='reader native package state').stdout
            for line in text.splitlines():
                fields = line.split('\t')
                if len(fields) == 6 and fields[0] == name:
                    result[name] = {'version': fields[1], 'arch': fields[2], 'status': fields[3]}
        return result

    @staticmethod
    def node(path):
        try:
            info = Path(canonical(path)).lstat()
        except OSError:
            return None
        return {'regular': stat.S_ISREG(info.st_mode), 'uid': info.st_uid,
                'mode': stat.S_IMODE(info.st_mode), 'nlink': info.st_nlink}

    def checksums(self, governed):
        """The package checksum of every governed path: md5sums lines, else the Conffiles field."""
        table = {}
        for package in sorted(set(governed.values())):
            listed = {}
            for name in (package, package + ':' + self.ARCH):
                try:
                    text = (self.INFO / (name + '.md5sums')).read_text()
                except OSError:
                    continue
                for line in text.splitlines():
                    checksum, _, name = line.partition('  ')
                    if re.fullmatch('[0-9a-f]{32}', checksum) and name:
                        listed['/' + name] = checksum
            if any(path.startswith('/etc/') and owner == package for path, owner in governed.items()):
                text = self.r.run(['dpkg-query', '-W', '-f=${Conffiles}\n', package], allowed=(0, 1), timeout=15,
                                  operation='reader package conffiles').stdout
                for line in text.splitlines():
                    fields = line.split()
                    # ` <path> <md5>` is a conffile the installed version ships. A third token is a dpkg flag:
                    # ` obsolete` keeps the md5 an EARLIER version shipped for a file the package no longer owns
                    # (dpkg --verify stays silent for a file put back to that content), and
                    # ` newconffile remove-on-upgrade` has no md5 at all. Neither says what the installed package shipped.
                    if len(fields) == 2 and re.fullmatch('[0-9a-f]{32}', fields[1]):
                        listed.setdefault(fields[0], fields[1])
            for path, owner in governed.items():
                if owner == package:
                    table[path] = next((listed[name] for name in self.spellings(path) + [self.merged(path)] if name in listed), None)
        return table

    def md5(self, path):
        try:
            with open(canonical(path), 'rb') as stream:
                return hashlib.md5(stream.read(), usedforsecurity=False).hexdigest()
        except OSError:
            return None

    def collect(self, governed):
        """The dpkg facts for ``governed`` (path -> owning package), one command per question."""
        facts = {'packages': self.packages(set(governed.values())), 'owners': {}, 'truename': {}, 'nodes': {}, 'md5': {}}
        expected = self.checksums(governed)
        for path in governed:
            facts['md5'][path] = {'actual': self.md5(path), 'expected': expected[path]}
            facts['owners'][path] = [
                result.stdout for result in (
                    self.r.run(['dpkg-query', '-S', name], allowed=(0, 1), timeout=15, operation='reader file ownership')
                    for name in self.spellings(path)) if result.returncode == 0]
            facts['truename'][path] = self.r.run(['dpkg-divert', '--truename', path], timeout=15,
                                                 operation='reader file diversion').stdout.strip()
            facts['nodes'][path] = self.node(path)
        facts['verify'] = self.r.run(['dpkg', '--verify', *sorted(set(governed.values()))], timeout=300,
                                     operation='reader package verification').stdout.splitlines()
        return facts

    @classmethod
    def installed(cls, facts, packages):
        for name in sorted(packages):
            state = facts['packages'].get(name)
            if not state or state['status'] not in cls.STATUS:
                raise Refused('reader governed package is not cleanly installed')
            if state['arch'] != cls.ARCH:
                raise Refused('reader governed package architecture is not qualified')

    @classmethod
    def files(cls, facts, governed):
        for path, package in governed.items():
            owners = facts['owners'].get(path) or []
            if not owners:
                raise Refused('reader governed file is not owned by an installed package')
            for text in owners:
                lines = text.splitlines()
                if any(line.startswith('diversion by ') for line in lines):
                    raise Refused('reader governed file is diverted by another package')
                names = {name.strip() for line in lines for name in line.split(': ', 1)[0].split(',')}
                if names != {package}:
                    raise Refused('reader governed file is owned by an unexpected package')
            if facts['truename'].get(path) != path:
                raise Refused('reader governed file is diverted by another package')
            node = facts['nodes'].get(path)
            if (not node or not node['regular'] or node['uid'] != cls.ROOT_UID
                    or node['mode'] & 0o022 or node['nlink'] != 1):
                raise Refused('reader governed file is missing or has an unsafe type, owner or link count')
            checksum = facts['md5'].get(path) or {}
            if not checksum.get('expected'):
                raise Refused('reader governed file has no package checksum')
            if checksum.get('actual') != checksum['expected']:
                raise Refused('reader governed file does not match its package checksum')
        merged = {cls.merged(path) for path in governed}
        for line in facts['verify']:
            match = cls.LINE.fullmatch(line)
            if not match:
                raise Refused('reader package verification output is not understood')
            if cls.merged(match[2]) in merged:
                raise Refused('reader package verification reports a governed file as changed')

    @classmethod
    def judge(cls, facts, governed):
        cls.installed(facts, set(governed.values()))
        cls.files(facts, governed)

    def check(self, governed):
        self.judge(self.collect(governed), governed)


class RsyslogBuild:
    """Which native rsyslog builds may govern retained Wazuh reader data, by behavior and integrity.

    A build is qualified by its series and package integrity, not by an exact build hash: the
    series 8.2312.0 with an Ubuntu 3ubuntuN revision (security updates keep the file formats), amd64,
    classic-linked-list queue files, tcp transport, whose governed files are the package's own
    (PackageIntegrity), and which passes the admission-time behavior probe (RsyslogProbe). Anything
    else is refused before any effect: a new series (the queue and cursor formats changed in 8.2610)
    is qualified by capturing the same probe against it, never by widening this pattern.
    """
    PACKAGE, SERIES = 'rsyslog', '8.2312.0'
    REVISION = re.compile(r'8\.2312\.0-3ubuntu[0-9]+(?:\.[0-9]+)*')
    EXE = '/usr/sbin/rsyslogd'
    DIRECTORY = '/usr/lib/x86_64-linux-gnu/rsyslog/'
    IMFILE = DIRECTORY + 'imfile.so'
    # The modules omfwd (tcp) and imfile load, from the captured probe maps; the integrity-checked set.
    MODULES = tuple(map(DIRECTORY.__add__, ('imfile.so', 'lmnet.so', 'lmnetstrms.so', 'lmtcpclt.so', 'lmnsd_ptcp.so')))
    ENGINE, TRANSPORT = 'classic-linked-list', 'tcp'
    GOVERNED = dict.fromkeys((EXE, *MODULES), PACKAGE)

    def __init__(self, runner):
        self.r = runner

    def banner(self):
        """The first line of ``rsyslogd -v``: this EXECUTES the governed binary, so it is asked last (static)."""
        lines = self.r.run([canonical(self.EXE), '-v'], timeout=15, operation='reader software build').stdout.splitlines()
        return lines[0] if lines else ''

    @classmethod
    def judge_package(cls, integrity):
        """What the package database and the files say, judged before anything of the build is executed."""
        PackageIntegrity.installed(integrity, {cls.PACKAGE})
        if not cls.REVISION.fullmatch(integrity['packages'][cls.PACKAGE]['version']):
            raise Refused('reader rsyslog series or Ubuntu revision has not been qualified')
        PackageIntegrity.files(integrity, cls.GOVERNED)

    @classmethod
    def judge_banner(cls, banner):
        if not re.fullmatch(re.escape('rsyslogd') + r'\s+' + re.escape(cls.SERIES) + r'\s.*', banner):
            raise Refused('reader native software identity differs from qualification')

    @classmethod
    def judge(cls, facts):
        cls.judge_package(facts['integrity'])
        cls.judge_banner(facts['banner'])

    def static(self):
        """Verify, then execute: the binary is run for its banner only after the package evidence passed.

        ``rsyslogd -v`` runs the file at /usr/sbin/rsyslogd as root, so an unqualified file (an edited,
        diverted, replaced or foreign build) must be refused from the package database and the file's own
        metadata and checksum first; nothing the static check does executes a build it has not already accepted.
        """
        integrity = PackageIntegrity(self.r).collect(self.GOVERNED)
        self.judge_package(integrity)
        self.judge_banner(self.banner())

    def identity(self):
        """What a later boundary compares: the observed build, cheap and free of dpkg verification."""
        state = PackageIntegrity(self.r).packages({self.PACKAGE}).get(self.PACKAGE)
        if not state:
            raise Refused('reader governed package is not cleanly installed')
        try:
            hashes = {path: digest(canonical(path)) for path in (self.EXE, *self.MODULES)}
        except OSError as exc:
            raise Refused('reader governed file is missing or has an unsafe type, owner or link count') from exc
        return {'schema': 2, 'series': self.SERIES, 'package': state['version'], 'engine': self.ENGINE,
                'transport': self.TRANSPORT, 'sha256': hashes[self.EXE], 'imfile_sha256': hashes[self.IMFILE],
                'modules': {Path(path).name: value for path, value in hashes.items()
                            if path not in (self.EXE, self.IMFILE)}}

    @staticmethod
    def same(recorded, observed):
        """The build recorded at admission is still the build on disk.

        A journal written before series qualification carries the version 1 identity (exact package,
        imfile and engine digests): it is compared on exactly those fields, so a transaction admitted
        by the earlier code is still protected against a build change and never loosened.
        """
        if recorded.get('schema') == 2:
            return recorded == observed
        return recorded == {'version': observed['series'], 'package': observed['package'],
                            'imfile_sha256': observed['imfile_sha256'], 'engine': observed['engine'],
                            'transport': observed['transport'], 'sha256': observed['sha256']}


READER_PHASES = {
    'admitted', 'producer-stop-intent', 'producers-stopped', 'drained',
    'reader-stop-intent', 'reader-stopped', 'queue-sealed', 'cursor-prepare-intent',
    'cursor-prepared', 'cursor-retire-intent', 'cursor-retired',
    'cursor-publish-intent', 'cursor-published', 'exposure-intent',
    'reader-active', 'producers-start-intent', 'active', 'final',
}


def imfile_id(data):
    """The 8.2312 imfile file identifier: SipHash2-4, key 00..0f, output as little-endian bytes.

    Ported from plugins/imfile/siphash.c and imfile.c get_file_id_hash/getFileID of the Ubuntu 8.2312
    orig tarball (authenticated members siphash.c SHA5a26dbc0..., imfile.c SHA7cf15f39...). It is the
    series' state file format, not a property of one build; the admission behavior probe (RsyslogProbe)
    compares it with the state file name the real rsyslogd writes, so a series that changes it is
    refused. A short read has NO suffix; this identifier disambiguates, it does not authenticate.
    """
    if len(data) < 512:
        return ''
    data = data[:512]
    mask = (1 << 64) - 1
    key = bytes(range(16))
    k0, k1 = int.from_bytes(key[:8], 'little'), int.from_bytes(key[8:], 'little')
    v = [0x736f6d6570736575 ^ k0, 0x646f72616e646f6d ^ k1,
         0x6c7967656e657261 ^ k0, 0x7465646279746573 ^ k1]
    def rotate(value, count): return ((value << count) | (value >> (64 - count))) & mask
    def rounds(count):
        for _ in range(count):
            v[0] = (v[0] + v[1]) & mask; v[1] = rotate(v[1], 13) ^ v[0]; v[0] = rotate(v[0], 32)
            v[2] = (v[2] + v[3]) & mask; v[3] = rotate(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & mask; v[3] = rotate(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & mask; v[1] = rotate(v[1], 17) ^ v[2]; v[2] = rotate(v[2], 32)
    for offset in range(0, len(data) // 8 * 8, 8):
        block = int.from_bytes(data[offset:offset + 8], 'little')
        v[3] ^= block; rounds(2); v[0] ^= block
    block = (len(data) & 255) << 56
    for offset, byte in enumerate(data[len(data) // 8 * 8:]): block |= byte << (8 * offset)
    v[3] ^= block; rounds(2); v[0] ^= block; v[2] ^= 255; rounds(4)
    return (v[0] ^ v[1] ^ v[2] ^ v[3]).to_bytes(8, 'little').hex()


class FdRound:
    """What the descriptors of ONE classification round of ONE process share (kjelly/pilot#589, #604).

    ReaderSource.fds() classifies a live FD table in rounds (kjelly/pilot#326). Three things belong to the round, not to a descriptor:

    * The process's mount table. descriptor() used to parse /proc/<pid>/mountinfo once per descriptor (about 0.7 ms each, the
      dominant cost of the scan, and the window in which another process changes the table); it is read once per round, when the
      first descriptor that needs a mount row asks, and every row is looked up in that read. A row taken from it is never trusted
      past the round: stale() reads the table again at the end of the round and names the descriptors whose classification relied on
      a row that is no longer exactly what the process's table says, and fds() then treats the round as a changed round (the same
      wait and retry as a changed listing), so a stale row can only cause a retry, never an acceptance. A mount id the first read
      does not have causes one fresh read at once (a mount made since is normal); only an id the fresh read lacks too is unknown.
      A row on another device than the descriptor's own is read once more as well (kjelly/pilot#604: the kernel hands out the lowest
      free mount id, so an id the table of this round maps to one mount can name another by the time a descriptor asks); the row it
      first relied on stays among the used ones, so a table that changed is a changed round and never a refusal on a stale row.
      Only the rows that were USED are compared, so a mount change that no classification relied on cannot cause a refusal.
    * How many of its descriptors needed the expensive stage (fdinfo and a mount row) in the CURRENT PASS (a round has two, see
      ReaderSource.fds): the number FD_EXPENSIVE_BOUND bounds. fds() sets it to 0 when a pass starts.
    * What the first stat of each descriptor saw (``seen``: descriptor number -> (device, inode, type)). descriptor() writes it;
      ReaderSource.judge reads it to tell a descriptor that was swapped for another file while it was classified from one that is
      still the file it started with, without a second stat of its own.
    """

    def __init__(self, folder):
        self.path = Path(folder) / 'mountinfo'
        self.table = None      # mount id -> the rows of that id, as of the last read of this round
        self.used = {}         # mount id -> the distinct rows a classification of this round relied on
        self.numbers = {}      # mount id -> the descriptor numbers that relied on it
        self.expensive = 0     # the descriptors of this pass that reached the expensive stage
        self.seen = {}         # descriptor number -> (device, inode, type) its classification saw first

    def read(self):
        rows = {}
        for row in MountTable(self.path.read_text()).rows:
            rows.setdefault(row['id'], []).append(row)
        return rows

    def remember(self, number, mount, row):
        """``number`` relied on ``row`` of mount id ``mount``: stale() compares it with the table of the end of the round."""
        if row not in self.used.setdefault(mount, []): self.used[mount].append(row)
        self.numbers.setdefault(mount, []).append(number)

    def row(self, number, mount, device=None):
        """The single mount row of id ``mount`` with a filesystem root, or None: no such row (after one fresh read), more than one
        row for the id, or a kernel object mount without a root. A row that is returned is remembered as used by ``number``.

        ``device`` (the descriptor's own, from fstat) asks for a fresh read when the first row names another device, and the row of
        the first read is remembered as used as well: it is the row a classification would otherwise have refused on."""
        if self.table is None: self.table = self.read()
        rows = self.table.get(mount)
        if (device is not None and rows is not None and len(rows) == 1 and rows[0]['root'] is not None
                and rows[0]['device'] != device):
            self.remember(number, mount, rows[0])
            rows = None
        if rows is None:
            self.table = self.read()
            rows = self.table.get(mount)
        if rows is None or len(rows) != 1 or rows[0]['root'] is None:
            return None
        self.remember(number, mount, rows[0])
        return rows[0]

    def stale(self, number=None):
        """The descriptor numbers that relied on a row the process's mount table no longer has exactly as it was used (a fresh read).
        With ``number`` only that descriptor's rows are compared (the answer is then that one number, or nothing)."""
        if not self.used: return set()
        used = {mount: rows for mount, rows in self.used.items() if number is None or number in self.numbers[mount]}
        if not used: return set()
        fresh = self.read()
        changed = set()
        for mount, rows in used.items():
            now = fresh.get(mount)
            if now is None or len(now) != 1 or any(row != now[0] for row in rows):
                changed.update(self.numbers[mount] if number is None else {number})
        return changed


class ReaderSource:
    """Fresh Docker-bound source closure; proc names never grant FD authority."""

    # kjelly/pilot#326, #604: a live process's FD table is classified in bounded rounds, and a round settles on the descriptors that
    # can alias the source, never on the whole table. A round is two passes over the table with the process's identity checked
    # between them: pass 1 classifies every listed descriptor, pass 2 lists the table again and asks, of each descriptor that was
    # quiet (cannot alias the source: a socket, a pipe, an anonymous inode, a device node, a regular file of another filesystem, or
    # one of the source's filesystem that is not related to it), only whether its first stat still says the same file, and
    # classifies again every other one (a record, one that could not be classified because it changed under the scan, one that was
    # not there in pass 1, and a quiet one whose first stat now says another file). The round is a CHANGED round, followed by a wait
    # that doubles from FD_WAIT_FIRST, when a descriptor that can alias the source differs between the passes (a record that is gone,
    # new or no longer the same device, inode, flags and mount; one that changed under its own classification in either pass; one
    # that vanished while classified; or one that relied on a mount row the process's table no longer has, FdRound). A quiet
    # descriptor that comes and goes, or is closed and reused for another unrelated file, is NOT a change: an unrelated busy
    # process (a scraper opening and closing sockets) never makes a round a changed one. Only a changed round waits, and none
    # follows the last round. FD_ROUNDS rounds therefore add at most FD_WAIT_FIRST * (2 ** (FD_ROUNDS - 1) - 1) = 0.05 * 31 = 1.55 s
    # to one process; a table that never settles is still refused (fail-closed), with the process named and the numbers that kept
    # changing (those that can alias the source). The bound is a design choice, not an oracle: long enough for a short burst of
    # descriptor churn to settle, short enough that source_users(), which scans EVERY process on the host, stays bounded when
    # several processes churn. A test pins both constants so the bound is not enlarged quietly. What stays a snapshot, as before:
    # a descriptor whose whole life is inside one pass is not seen at all.
    FD_ROUNDS = 6
    FD_WAIT_FIRST = 0.05
    # kjelly/pilot#604: the refusals of descriptor() that two reads of ONE /proc fd entry can produce when the process closes the
    # descriptor and opens another file under the same number between the reads. None of them is a verdict on a descriptor on its
    # own: judge() stats the entry again, and only a descriptor that is still the very same file is refused (named, at once). Every
    # other refusal of descriptor() is a function of data the reads already agreed on (the stat, fdinfo and mount row of one file),
    # so it is refused at once, named. ReaderSourceClassificationGuardTests (internal/spec/testdata/wazuh_transaction_test.py)
    # classifies every raise of descriptor() into one of the two (or as already naming the process), so a new refusal cannot be
    # added without deciding which it is.
    CONSISTENCY = ('source FD inode/offset metadata differs', 'source FD mount identity is unknown',
                   'source FD mount device differs from fstat', 'source FD changed during classification')
    # The one refusal that is a change whatever a stat says: the descriptor's own fields changed between its first and last read.
    CHANGED = 'source FD changed during classification'
    # The prefix of a refusal that already names the process (exceeds); judge() raises it as it is.
    COUNT = 'source FD count exceeds bound'
    # kjelly/pilot#589: two bounds on ONE process's FD table, each an always-refusal (never a skip: a descriptor that was not
    # classified cannot be proved unrelated to the source). Neither is an inventory variable or a tunable (AGENTS.md 4.6).
    # FD_EXPENSIVE_BOUND: the descriptors of ONE process, per PASS (kjelly/pilot#604: a round has two, and each counts from 0, so what
    # appeared since pass 1 cannot push a table that was at the bound over it), that pass the cheap pre-filters of descriptor() (a
    # regular file on the source's filesystem, or one in the source's inode groups or under its path) and so need fdinfo and a mount row. A
    # healthy single-node OpenSearch Indexer has many: its data volume is on the same filesystem as the logs volume. Its default
    # cluster.max_shards_per_node is 1000 (an upstream default, not verified on any one host) and one production Indexer measured
    # about 9.5 descriptors per open shard (477 shards, about 4,550 descriptors), so a node at that default holds about 9,500;
    # 16,384 leaves the headroom of merges, translogs and a few thousand more. The time envelope below is for exactly that kind of
    # descriptor, one on the source's filesystem that is NOT related to the source: with one mount table read per round (FdRound)
    # it costs about 0.07 to 0.1 ms (a local measurement: 16,001 of them in about 1.2 s), so a full pass is about 1.2 to 1.7 s, no
    # more than the 4,096 x about 0.73 ms (about 3 s) that the old per-descriptor mount parse accepted at its old bound; pass 2 then
    # costs one stat of each of them (about 0.005 ms: a local measurement, 20,003 stats in 0.106 s), because a quiet descriptor is not classified again unless its stat changed. A descriptor
    # that IS related to the source (an alias of an alerts file) takes the visible loop of descriptor(), which scans the host's whole
    # mount table and stats through the process's root (about 0.9 ms, a local measurement; about 1.6 ms before this change): this
    # bound does not make that envelope, and nothing bounds the sum over several processes. A process holding thousands of related
    # descriptors is refused by the owner rules (unowned or orphan) after it is classified, so that cost is spent only on a stack
    # that is already going to be refused.
    # FD_TABLE_BOUND: the entries of the listing of /proc/<pid>/fd. A descriptor that fails the pre-filters costs only a stat and a
    # readlink (about 0.011 ms), so 262,144 entries are about 3 s a pass (and about 1.4 s more for the stat of pass 2; local measurements, 20,003 entries: 0.205 s for a stat and a readlink, 0.106 s for a stat). The listing (ReaderSource.listing, through os.scandir)
    # stops asking for entries once it has seen one more than the bound; the kernel batch already read when it stops is at most
    # about 1,365 entries more of /proc/<pid>/fd (one 32 KiB getdents), not the whole table. 16 x FD_EXPENSIVE_BOUND.
    FD_EXPENSIVE_BOUND = 16384
    FD_TABLE_BOUND = 262144
    # How many changed descriptor numbers a refusal names (the rest are only counted): the message must stay inside typed_error's 300.
    FD_NAMES_SHOWN = 6

    def __init__(self, source, backup, proc=Path('/proc'), missing=()):
        self.source, self.backup, self.proc = canonical(source), backup, Path(proc)
        self.layout = ScopeLayout.inspect({str(self.source): 'directory'}, backup, missing=missing, purpose='reader-source')
        # Explicit host/process mount namespaces: pure projection, not restore
        # policy or an assumption that container paths use host spelling.
        self.mounts = MountTable((self.proc / 'self/mountinfo').read_text())
        self.projection = None
        self.groups = {}
        for name, node in self.layout['nodes'].items():
            if node['type'] == 'file':
                key = tuple(node['scope_identity'][:2])
                self.groups.setdefault(key, []).append(name)
        self.current = None
        name = str(self.source / 'alerts/alerts.json')
        node = self.layout['nodes'].get(name)
        if node and node['type'] == 'symlink': node = self.layout['nodes'].get(node['resolved'])
        if node and node['type'] == 'file': self.current = tuple(node['scope_identity'][:2])

    @staticmethod
    def stamp(info):
        return [info.st_dev, info.st_ino, info.st_nlink, info.st_mode, info.st_uid,
                info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns]

    def process(self, pid):
        text = (self.proc / str(pid) / 'stat').read_text()
        fields = text.rsplit(') ', 1)[1].split()
        if fields[0] in ('Z', 'X', 'x'):
            raise Refused('source FD process is not live')
        return [pid, fields[19], os.stat(self.proc / str(pid) / 'ns/mnt').st_ino,
                (self.proc / 'sys/kernel/random/boot_id').read_text().strip()]

    def alert_name(self, name):
        path = Path(name)
        return path == self.source / 'alerts/alerts.json' or self.source / 'alerts' in path.parents

    def group(self, key):
        aliases = self.groups.get(key)
        if not aliases:
            raise Refused('source descriptor has no closed inode group')
        if any(not self.alert_name(name) for name in aliases):
            raise Refused('unknown non-alert native reader source group')
        return aliases

    def custody(self, key, physical, location):
        """Can this unlinked/unknown source inode hold alert data the reader owns?

        Only the alerts tree is reader custody. Wazuh's own rotation leaves
        other logs (api.log.<date>, ossec.log rotations) unlinked in the same
        volume while the producer container's API/analysis daemons still hold
        them; those are not alert data. An inode that any closed alias places
        in alerts, or whose last dentry label is under alerts, stays refused.
        """
        alerts = location / 'alerts'
        return (physical is not None and alerts in physical.parents) or any(
            self.alert_name(name) for name in self.groups.get(key, ()))

    def source_projection(self):
        """The source's (device, physical location), computed on first use and kept (kjelly/pilot#326).

        It is a pure function of the mount table and the source path, both fixed when this capability was built, so every
        later call returns exactly what a fresh projection would. descriptor() needs it for every regular-file FD of every
        process, and each projection scans the whole mount table: recomputing it stretched one classification round of a
        host with many descriptors to seconds, which is the window in which another process can change the table. Only a
        success is kept; a refusal is raised again by every use (it is computed lazily, never in __init__, because callers that
        only read ``current`` or call frozen() must not be refused for it).
        """
        if self.projection is None:
            self.projection = self.mounts.project(self.source)
        return self.projection

    @staticmethod
    def identity(info):
        """What a stat of a descriptor says about WHICH file it is: (device, inode, file type)."""
        return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode))

    def identity_of(self, link):
        """identity() of the descriptor entry ``link`` now, or None when the entry is gone."""
        try:
            return self.identity(link.stat())
        except FileNotFoundError:
            return None

    @staticmethod
    def device_name(device):
        """The ``major:minor`` spelling of a device number that mountinfo and fdinfo use."""
        return str(os.major(device)) + ':' + str(os.minor(device))

    def candidate(self, identity, link=None):
        """Can a descriptor with this identity alias the source: the ONE definition of 'related enough to classify'.

        A regular file that is in one of the source's inode groups, or on the source's backing filesystem, or (only when ``link``,
        the descriptor entry, is given, because that costs a readlink) whose name is under the source path. Everything else (a
        socket, a pipe, an anonymous inode, a device node, a regular file of another filesystem) cannot alias the source, and
        descriptor() skips it before the expensive stage; fds() settles a round on the descriptors this accepts and on no other
        (kjelly/pilot#604), and judge() uses it to tell whether a descriptor that vanished could have been one. Given only an
        identity it is the answer that does not need the name, which is what a descriptor that is already gone can be asked.
        """
        device, inode, kind = identity
        if kind != stat.S_IFREG: return False
        if (device, inode) in self.groups or self.device_name(device) == self.source_projection()[0]: return True
        # This name clause never changes what descriptor() finally classifies as related (that needs the inode group or the source's
        # device, both accepted above): it only affects the expensive counter and the refusal path of odd metadata, and is kept as the
        # defensive check the pre-filter has always had.
        return link is not None and os.readlink(link).startswith(str(self.source) + '/')

    def descriptor(self, pid, number, protected_reader=False, producer=False, cycle=None):
        """Classify one descriptor of ``pid``: its record, None when it cannot alias the source, or a Refused.

        ``cycle`` is the FdRound of the scan this descriptor belongs to (fds() passes it, so the process's mount table is read once
        per round and the expensive stage is counted); a caller that classifies one descriptor alone gets a round of its own. The
        identity its first stat saw is left in ``cycle.seen`` for judge().
        """
        folder = self.proc / str(pid)
        cycle = cycle or FdRound(folder)
        link = folder / 'fd' / number
        info = link.stat()
        identity = cycle.seen[number] = self.identity(info)
        if not self.candidate(identity, link): return None  # It cannot alias the source: another kind of file or another filesystem.
        name = os.readlink(link)
        key = (info.st_dev, info.st_ino)
        # Only what reaches this point costs fdinfo and a mount row (kjelly/pilot#589): that is what FD_EXPENSIVE_BOUND bounds, and
        # past it the scan refuses rather than skips, because an uncounted descriptor cannot be proved unrelated.
        cycle.expensive += 1
        if cycle.expensive > self.FD_EXPENSIVE_BOUND:
            raise Refused(self.exceeds(pid, cycle.expensive, self.FD_EXPENSIVE_BOUND, 'classified'))
        raw = (folder / 'fdinfo' / number).read_text()
        fields = dict(line.split(':', 1) for line in raw.splitlines() if ':' in line)
        if not all(re.fullmatch(r'\s*[0-9]+\s*', fields.get(key, '')) for key in ('pos', 'mnt_id', 'ino')):
            raise Refused('unknown source FD metadata')
        if not re.fullmatch(r'\s*[0-7]+\s*', fields.get('flags', '')):
            raise Refused('unknown source FD flags')
        position, flags = int(fields['pos']), int(fields['flags'], 8)
        if position > (1 << 63) - 1 or int(fields['ino']) != info.st_ino:
            raise Refused('source FD inode/offset metadata differs')
        device = self.device_name(info.st_dev)
        row = cycle.row(number, fields['mnt_id'].strip(), device)
        if row is None:
            raise Refused('source FD mount identity is unknown')
        if row['device'] != device:
            raise Refused('source FD mount device differs from fstat')
        # The diagnostic suffix is used ONLY to reject an unknown protected
        # orphan. Acceptance always requires the closed live inode group.
        label = Path(name.removesuffix(' (deleted)'))
        physical = None
        if label.is_absolute() and (label == row['point'] or row['point'] in label.parents):
            physical = row['root'] / label.relative_to(row['point'])
        source_device, source_location = self.source_projection()
        related = (key in self.groups or (row['device'] == source_device and physical is not None
                   and (physical == source_location or source_location in physical.parents)))
        if not related: return None
        if key not in self.groups or info.st_nlink == 0:
            # A selected-stack producer container may legitimately hold an
            # unlinked/new non-alert log (Wazuh's 00:00 UTC rotation leaves
            # api.log.<date> (deleted) with nlink 0). That is classified
            # BEFORE this gate; the reader, host processes and anything in
            # the alerts custody tree are still refused.
            if producer and not self.custody(key, physical, source_location):
                return None
            raise Refused('orphan or unknown protected source FD')
        aliases = self.group(key) if protected_reader else self.groups[key]
        if info.st_nlink != len(aliases):
            raise Refused('source FD has an outside hardlink alias')
        if protected_reader and ((flags & os.O_ACCMODE) != os.O_RDONLY
                                 or flags & getattr(os, 'O_PATH', 0)):
            raise Refused('native reader has a writable or opaque source FD')
        # At least one captured alias must be visible through THIS descriptor's
        # mount; an inode match alone does not bless an unknown bind namespace.
        visible = False
        for alias in aliases:
            alias_device, alias_location = self.mounts.project(Path(alias))
            if alias_device == row['device'] and (alias_location == row['root'] or row['root'] in alias_location.parents):
                logical = row['point'] / alias_location.relative_to(row['root'])
                try:
                    observed = (folder / 'root' / str(logical).lstrip('/')).stat()
                    visible |= (observed.st_dev, observed.st_ino, observed.st_nlink) == (info.st_dev, info.st_ino, len(aliases))
                except FileNotFoundError:
                    pass
        if not visible:
            raise Refused('source FD mount does not expose a closed source alias')
        after = link.stat()
        again = dict(line.split(':', 1) for line in (folder / 'fdinfo' / number).read_text().splitlines() if ':' in line)
        # Appends and normal reads may change size/time/position during live
        # observation. None is descriptor identity or logical drain authority.
        if (self.stamp(after)[:6] != self.stamp(info)[:6]
                or any(again.get(key) != fields.get(key) for key in ('ino', 'flags', 'mnt_id'))):
            raise Refused('source FD changed during classification')
        return {'fd': number, 'device': info.st_dev, 'inode': info.st_ino,
                'links': info.st_nlink, 'size': info.st_size, 'position': position,
                'flags': flags, 'mount': int(fields['mnt_id']), 'aliases': sorted(aliases)}

    def judge(self, pid, number, reader, producer, cycle):
        """Classify one descriptor of one pass and say what it is: ``(kind, identity, record)`` (kjelly/pilot#604).

        The ONE place a refusal of descriptor() is decided, so that an unrelated process's ordinary churn is never mistaken for an
        anomaly and a real anomaly always names its process:

        * ``quiet``: descriptor() found it cannot alias the source (``record`` None). ``identity`` is what its first stat saw.
        * ``record``: a descriptor of the source, as descriptor() returns it.
        * ``moved``: it could not be classified because it changed under the classification: the entry vanished while a descriptor that
          could alias the source was being classified, or a read of it disagreed with another (CONSISTENCY) and the entry is now another
          file or gone, or its own fields changed (CHANGED), or a mount row it relied on is no longer what the process's table says.
          A process closes a descriptor and reuses its number all the time; this is a changed round, not a verdict.
        * ``gone``: the entry was gone before it was first stat'ed, or it vanished and could not have aliased the source. Nothing to
          classify.

        Anything else descriptor() refuses is raised at once and now names the process and the descriptor: it is a property of what the
        process holds, not of when it was looked at. A refusal that already names the process (COUNT) is raised as it is.
        """
        if not number.isdecimal(): raise Refused(self.named('unknown source FD entry', pid, number))
        link = self.proc / str(pid) / 'fd' / number
        try:
            record = self.descriptor(pid, number, reader, producer, cycle=cycle)
        except FileNotFoundError:
            seen = cycle.seen.get(number)
            return ('moved', seen, None) if seen is not None and self.candidate(seen) else ('gone', None, None)
        except Refused as refusal:
            text = str(refusal)
            if text.startswith(self.COUNT): raise
            seen = cycle.seen.get(number)
            if seen is not None and (text == self.CHANGED or (text in self.CONSISTENCY and self.identity_of(link) != seen)
                                     or number in cycle.stale(number)):
                return ('moved', seen, None)
            raise Refused(self.named(text, pid, number)) from None
        seen = cycle.seen.get(number)
        return ('quiet', seen, None) if record is None else ('record', seen, record)

    @staticmethod
    def fingerprint(record):
        """What of a record must be the same at the start and the end of a round: which file, how it is open, on which mount. Not its
        position or size, which a live producer moves all the time."""
        return (record['device'], record['inode'], record['flags'], record['mount'])

    def differences(self, first, second):
        """The descriptor numbers whose state, as far as it can alias the source, differs between pass 1 and pass 2 of a round.

        ``first`` and ``second`` map a number to its judge() answer (a number absent from ``second`` is not in the second listing).
        A record that is not the same record in both, a descriptor that could not be classified in pass 2, and one that could not be
        classified in pass 1 and is gone in pass 2 while it could have aliased the source: those are changes. A quiet descriptor, one
        that was only ever quiet or gone, never is.
        """
        changed = set()
        for number in set(first) | set(second):
            a, b = first.get(number), second.get(number)
            a = None if a is None or a[0] == 'gone' else a
            b = None if b is None or b[0] == 'gone' else b
            if b is not None and b[0] == 'moved':
                changed.add(number)
            elif (a is not None and a[0] == 'record') or (b is not None and b[0] == 'record'):
                if not (a is not None and b is not None and a[0] == b[0] == 'record'
                        and self.fingerprint(a[2]) == self.fingerprint(b[2])):
                    changed.add(number)
            elif a is not None and a[0] == 'moved' and b is None and self.candidate(a[1]):
                changed.add(number)
        return changed

    def fds(self, pid, reader=True, producer=False):
        if not pid: return []
        if producer and reader:
            raise Refused('a native reader is never classified as a producer container')
        before = self.process(pid)
        moved, wait = set(), self.FD_WAIT_FIRST
        for attempt in range(self.FD_ROUNDS):
            cycle = FdRound(self.proc / str(pid))
            names = self.listing(pid)
            first = {number: self.judge(pid, number, reader, producer, cycle) for number in names}
            # A descriptor that vanished while it was classified, or a process that ended, is a changed round or an absence; a
            # process that is not the one this round started with (the pid was reused) is not classified at all.
            if self.process(pid) != before:
                raise Refused('source FD process changed during classification')
            # Pass 2 (kjelly/pilot#604): the table is listed again, and what can alias the source is classified again. A quiet
            # descriptor is not, unless its first stat now says another file: the stat is what makes a number that was closed and
            # reused for the source (or any related file) after it was judged unrelated show up here.
            cycle.expensive = 0
            second = {}
            for number in self.listing(pid):
                earlier = first.get(number)
                if earlier is not None and earlier[0] == 'quiet':
                    now = self.identity_of(self.proc / str(pid) / 'fd' / number)
                    if now is None: continue  # closed since it was listed: nothing of it is left to classify
                    if now == earlier[1]:
                        second[number] = earlier
                        continue
                second[number] = self.judge(pid, number, reader, producer, cycle)
            changed = self.differences(first, second) | cycle.stale()
            if not changed:
                return [first[number][2] for number in names if first[number][0] == 'record']
            moved.update(changed)
            if attempt + 1 < self.FD_ROUNDS:
                time.sleep(wait)
                wait *= 2
        raise Refused(self.unsettled(pid, moved))

    def listing(self, pid):
        """The sorted entry names of a process's FD directory: the one place this class reads it.

        A table with more than FD_TABLE_BOUND entries is refused as soon as it is seen to be, whatever the descriptors are: the
        directory is read through os.scandir, entry by entry, so the loop never holds more than FD_TABLE_BOUND + 1 names and stops
        asking for more at that point. (Path.iterdir() would not do: CPython 3.11 to 3.14 read the whole directory with os.listdir
        before it yields the first entry.) What scandir cannot avoid is the batch that is already read: the kernel returns the
        entries a getdents call fills its 32 KiB buffer with, about 1,365 of /proc/<pid>/fd, and only the entries the loop pulls
        become Python objects. A refused table therefore costs at most one batch more than the bound, never the whole table.
        """
        names = []
        with os.scandir(self.proc / str(pid) / 'fd') as entries:
            for entry in entries:
                names.append(entry.name)
                if len(names) > self.FD_TABLE_BOUND:
                    raise Refused(self.exceeds(pid, len(names), self.FD_TABLE_BOUND, 'table'))
        return sorted(names)

    @staticmethod
    def label(value, limit):
        """A process-controlled string reduced to what typed_error keeps unchanged, cut to ``limit`` (its tail is kept)."""
        text = re.sub(r'[^A-Za-z0-9._+:@/() -]', '?', value)
        return text if len(text) <= limit else '...' + text[len(text) - limit + 3:]

    def who(self, pid):
        """``pid=<pid> comm=[<comm>] exe=[<exe>]`` for a refusal that names a process.

        comm and exe are read best effort from this capability's own proc root ('?' when unreadable: the refusal must still be a
        Refused) and are controlled by the process, so each is reduced to a typed_error-clean alphabet and cut; cmdline, environ, cwd and
        the targets of the FD links are never read. At most 125 characters.
        """
        folder = self.proc / str(pid)
        try:
            comm = (folder / 'comm').read_bytes().decode('utf-8', 'replace').split('\n')[0]
        except OSError:
            comm = ''
        try:
            exe = os.readlink(folder / 'exe')
        except OSError:
            exe = ''
        return 'pid=%s comm=[%s] exe=[%s]' % (self.label(str(pid), 10), self.label(comm, 16) or '?', self.label(exe, 80) or '?')

    def exceeds(self, pid, count, bound, kind):
        """The refusal for a process whose FD table is too big to classify in bounded time (kjelly/pilot#589).

        The fixed prefix is the text the playbook and the hotfix already extract (and the one this refusal always had); what follows
        names the process (who) and which bound was crossed: ``kind=table`` is the listing of the FD directory against
        FD_TABLE_BOUND, ``kind=classified`` is the descriptors that reached the expensive stage against FD_EXPENSIVE_BOUND. The scan
        stops at the first value over the bound, so ``count`` is that value (always bound + 1), not the size of the table. Built from
        the process's pid, comm and exe and three integers or a fixed word, at most 220 characters, inside typed_error's 300.
        """
        return ('source FD count exceeds bound: %s count=%d bound=%d kind=%s' % (self.who(pid), count, bound, kind))

    def named(self, text, pid, number):
        """``text`` with the process and the descriptor it is about: ``<text>: pid=<pid> comm=[<comm>] exe=[<exe>] fd=<number>``.

        The refusal of a descriptor that is the same file on every read (kjelly/pilot#604; it used to be the bare ``text``, from which
        an operator could not tell which process to look at). ``text`` stays the prefix; what follows is built from the pid, the
        process's comm and exe (who) and the descriptor number cut to ten characters and reduced to typed_error's alphabet (a
        descriptor entry that is not a number is named too): at most 54 + 2 + 125 + 14 characters, inside typed_error's 300.
        """
        return '%s: %s fd=%s' % (text, self.who(pid), self.label(number, 10))

    def unsettled(self, pid, moved):
        """The refusal for a live FD table that did not settle in FD_ROUNDS rounds (kjelly/pilot#326).

        It names the process and the descriptor numbers that kept changing, so an operator can tell which process to look at. The
        prefix is the fixed text the playbook and the hotfix already extract. Everything after it is built from five values and
        nothing else: the pid, the process's comm and exe (who), the round count and the changed descriptor NUMBERS. ``fds`` is the
        union over the rounds of what fds() found different between the two passes of a round (kjelly/pilot#604): only descriptors that
        can alias the source (a record that came, went or changed; one that changed under its own classification or vanished while it
        was classified), plus the descriptors that relied on a mount row that had changed by the end of the round (kjelly/pilot#589,
        FdRound). A socket or pipe or unrelated file that comes and goes is never in it. The result is at most 280 characters, inside
        typed_error's 300.
        """
        numbers = sorted(int(name) for name in moved if re.fullmatch(r'[0-9]{1,10}', name))
        shown = numbers[:self.FD_NAMES_SHOWN]
        listed = ','.join(map(str, shown)) + (',...' if len(moved) > len(shown) else '')
        return ('source FD set changed during bounded classification: %s rounds=%d fds=%s total=%d'
                % (self.who(pid), self.FD_ROUNDS, listed or '?', len(moved)))

    def frozen(self, keys):
        result = {}
        for key in sorted(keys):
            aliases = self.group(key)
            name = aliases[0]
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                before = os.fstat(fd)
                if (before.st_dev, before.st_ino) != key or before.st_nlink != len(aliases):
                    raise Refused('source group changed before fingerprint')
                if before.st_size == 0:
                    raise Refused('empty native input is not qualified for handoff')
                prefix = os.pread(fd, min(512, before.st_size), 0)
                last = os.pread(fd, 1, before.st_size - 1)
                if self.stamp(os.fstat(fd)) != self.stamp(before):
                    raise Refused('source changed during endpoint inspection')
                result[str(key[0]) + ':' + str(key[1])] = {
                    'identity': self.stamp(before), 'aliases': sorted(aliases),
                    'fingerprint': imfile_id(prefix), 'complete': last == b'\n'}
            finally:
                os.close(fd)
        return result


class NativeCursor:
    """Qualified native O_TRUNC state reader; live coherence is not durability."""
    LIMIT = 1024 * 1024
    @staticmethod
    def json(data):
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result: raise Refused('duplicate native cursor key')
                result[key] = value
            return result
        try:
            value = json.loads(data, object_pairs_hook=unique)
        except (ValueError, UnicodeError) as exc:
            raise Refused('incoherent native cursor JSON') from exc
        required = {'filename', 'prev_was_nl', 'curr_offs', 'strt_offs'}
        if (not isinstance(value, dict) or not required.issubset(value)
                or set(value) - required - {'prev_line_segment', 'prev_msg_segment'}
                or not isinstance(value['filename'], str)
                or type(value['prev_was_nl']) is not int or value['prev_was_nl'] not in (0, 1)
                or any(type(value[key]) is not int or not 0 <= value[key] <= (1 << 63) - 1
                       for key in ('curr_offs', 'strt_offs'))
                or any(not isinstance(value[key], str) for key in ('prev_line_segment', 'prev_msg_segment') if key in value)):
            raise Refused('unsupported native cursor schema/types')
        return value

    @staticmethod
    def at_eof(value, size):
        """The one definition of a complete end position of a source of ``size`` bytes."""
        return (value['curr_offs'] == size and value['strt_offs'] == size and value['prev_was_nl'] == 0
                and not value.get('prev_line_segment') and not value.get('prev_msg_segment'))

    @classmethod
    def read(cls, data, source, required, eof=False, frozen=None):
        with data.directory() as directory:
            namespace = data.identity(os.fstat(directory))
            if data.identity(os.stat('state', dir_fd=data.fd, follow_symlinks=False)) != namespace:
                raise Refused('native cursor directory changed')
            names = sorted(os.listdir(directory))
            if not names or len(names) > 2048:
                raise Refused('missing or excessive native cursor state')
            records, bound = {}, set()
            for name in names:
                match = re.fullmatch(r'imfile-state:([1-9][0-9]*)(?::([a-f0-9]{16}))?', name)
                if not match: raise Refused('unknown native cursor basename')
                inode = int(match[1]); candidates = [key for key in source.groups if key[1] == inode]
                if len(candidates) != 1: raise Refused('native cursor inode is stale or ambiguous')
                key = candidates[0]
                endpoint = source.frozen({key})
                identifier = str(key[0]) + ':' + str(key[1]); group = endpoint[identifier]
                if (match[2] or '') != group['fingerprint']:
                    raise Refused('native cursor fingerprint differs from closed source')
                if key in bound: raise Refused('competing native cursors for one source group')
                bound.add(key)
                with data.file(name, directory) as (opened, info):
                    if info.st_uid != data.stamp[3] or info.st_gid != data.stamp[4] or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > cls.LIMIT:
                        raise Refused('unsafe native cursor ownership/size')
                    payload = os.read(opened, cls.LIMIT + 1)
                    if len(payload) != info.st_size:
                        raise Refused('native cursor short coherent read')
                    value = cls.json(payload)
                    if (ReaderSource.stamp(os.fstat(opened)) != ReaderSource.stamp(info)
                            or ReaderSource.stamp(os.stat(name, dir_fd=directory, follow_symlinks=False)) != ReaderSource.stamp(info)
                            or os.pread(opened, cls.LIMIT + 1, 0) != payload):
                        raise Refused('native cursor changed during coherent read')
                if value['filename'] not in (str(source.source / 'alerts/alerts.json'), *group['aliases']):
                    raise Refused('native cursor label has no watched/retained provenance')
                size = group['identity'][6]
                if not 0 <= value['strt_offs'] <= value['curr_offs'] <= size:
                    raise Refused('native cursor logical range differs from source')
                if (eof or key not in required) and (not group['complete'] or not cls.at_eof(value, size)):
                    raise Refused('native logical input has not reached a complete EOF')
                if frozen is not None and frozen.get(identifier) != group:
                    raise Refused('frozen source changed before native cursor witness')
                records[name] = {'source': identifier, 'logical': {key: value[key] for key in ('curr_offs','strt_offs','prev_was_nl')},
                                 'segments': {key: len(value.get(key, '')) for key in ('prev_line_segment','prev_msg_segment')},
                                 'identity': ReaderSource.stamp(info), 'sha256': hashlib.sha256(payload).hexdigest()}
            if not set(required).issubset(bound):
                raise Refused('native cursor is missing a current or retained input group')
            if (data.identity(os.fstat(directory)) != namespace
                    or data.identity(os.stat('state', dir_fd=data.fd, follow_symlinks=False)) != namespace):
                raise Refused('native cursor directory changed')
            if sorted(os.listdir(directory)) != names:
                raise Refused('native cursor membership changed during coherent read')
            data.namespace()
            return {'schema': 1, 'namespace': namespace, 'records': records, 'groups': source.frozen(bound)}


class ReaderData:
    """Pinned service-data capability. Syslog parents are not root controlled."""
    def __init__(self, path):
        self.path = canonical(path)
        restore_sources({str(self.path): 'directory'}, ROOT)
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.stamp = self.identity(os.fstat(self.fd))

    @staticmethod
    def identity(info):
        return [info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode),
                info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)]

    def close(self):
        os.close(self.fd)

    def namespace(self):
        if (self.identity(self.path.lstat()) != self.stamp
                or self.identity(os.fstat(self.fd)) != self.stamp
                or os.readlink('/proc/self/fd/' + str(self.fd)) != str(self.path)):
            raise Refused('reader service-data namespace changed')
        restore_sources({str(self.path): 'directory'}, ROOT)

    @contextlib.contextmanager
    def file(self, name, directory=None):
        if not isinstance(name, str) or name in ('', '.', '..') or '/' in name or '\0' in name:
            raise Refused('invalid reader data child')
        parent = self.fd if directory is None else directory
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            value = os.fstat(fd)
            if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1:
                raise Refused('reader data has unsupported type or external alias')
            yield fd, value
        finally:
            os.close(fd)

    def files(self, fd, prefix=None, copy_to=None):
        names, result, size = sorted(os.listdir(fd)), {}, 0
        if len(names) > 2048:
            raise Refused('reader file count exceeds qualified bound')
        for name in names:
            if prefix and not name.startswith(prefix):
                continue
            if prefix and not re.fullmatch(r'wazuh_alerts(?:\.[0-9]+|\.qi|\.da-engine)?', name):
                raise Refused('unknown native Wazuh queue file family')
            with self.file(name, fd) as (opened, info):
                if info.st_uid not in (0, self.stamp[3]):
                    raise Refused('foreign reader data owner')
                size += info.st_size
                if size > 512 * 1024 ** 2:
                    raise Refused('reader data exceeds qualified capacity bound')
                attrs = {key: os.getxattr(opened, key).hex() for key in sorted(os.listxattr(opened))}
                value = hashlib.sha256()
                destination = open(Path(copy_to) / name, 'xb') if copy_to is not None else None
                try:
                    while True:
                        block = os.read(opened, 1024 * 1024)
                        if not block:
                            break
                        value.update(block)
                        if destination:
                            destination.write(block)
                    if destination:
                        destination.flush()
                        os.fchmod(destination.fileno(), 0o600)
                        os.fsync(destination.fileno())
                    os.fsync(opened)
                    if os.fstat(opened) != info:
                        # atime may change from the read; content identities
                        # below deliberately compare every persistent field.
                        after = os.fstat(opened)
                        if any(getattr(after, field) != getattr(info, field) for field in
                               ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid',
                                'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')):
                            raise Refused('reader data changed during cold seal')
                finally:
                    if destination:
                        destination.close()
                result[name] = {'identity': self.identity(info), 'links': info.st_nlink,
                                'size': info.st_size, 'mtime': info.st_mtime_ns,
                                'sha256': value.hexdigest(), 'xattrs': attrs}
        os.fsync(fd)
        if copy_to is not None:
            sync_directory(copy_to)
        self.namespace()
        return result

    def layout(self, fd, queue=False):
        names = os.listdir(fd)
        if len(names) > 2048:
            raise Refused('reader namespace exceeds qualified file count')
        total = 0
        for name in names:
            if queue and not name.startswith('wazuh_alerts'):
                continue
            if queue and not re.fullmatch(r'wazuh_alerts(?:\.[0-9]+|\.qi|\.da-engine)?', name):
                raise Refused('unknown reader queue file family')
            with self.file(name, fd) as (_, info):
                if info.st_uid not in (0, self.stamp[3]):
                    raise Refused('reader namespace has foreign ownership')
                total += info.st_size
        if total > 512 * 1024 ** 2:
            raise Refused('reader namespace exceeds qualified size')
        self.namespace()

    def queue(self, copy_to=None):
        return self.files(self.fd, 'wazuh_alerts', copy_to)

    @classmethod
    def custody(cls, spool, identity, generation=None, checkpoint=None, cold=False):
        """CURRENT cold bytes before first exposure; live layout afterwards."""
        data = cls(spool)
        try:
            if data.stamp != identity:
                raise Refused('CURRENT reader queue changed before resume')
            if generation:
                actual = data.identity(os.stat('state', dir_fd=data.fd, follow_symlinks=False))
                if actual != generation['new']:
                    raise Refused('pending cursor generation changed')
                with data.directory() as state:
                    data.layout(state)
            if cold:
                if checkpoint is None or data.queue() != checkpoint['queue']:
                    raise Refused('CURRENT reader queue changed before resume')
            else:
                data.layout(data.fd, queue=True)
        finally:
            data.close()

    @contextlib.contextmanager
    def directory(self, name='state'):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self.fd)
        try:
            value = os.fstat(fd)
            if value.st_uid != self.stamp[3] or stat.S_IMODE(value.st_mode) != 0o700:
                raise Refused('unsupported cursor directory ownership')
            yield fd
        finally:
            os.close(fd)


class ReaderInputProfile:
    # The fixed attributes of the production imfile input (wazuh-alert-forward.yml). The input qualifier
    # below and the admission behavior probe (RsyslogProbe) both read these, so the probe exercises the
    # configuration the reader really runs; ProbeConfigMatchesProductionTests (wazuh_rsyslog_qualification_test.py)
    # parses the rendered task template and fails if either side drifts.
    INPUT = (('Tag', 'pilot-wazuh-alert:'), ('Facility', 'local5'), ('Severity', 'info'),
             ('PersistStateInterval', '1'), ('freshStartTail', 'off'), ('reopenOnTruncate', 'on'),
             ('addMetadata', 'off'), ('ruleset', 'pilotWazuhForward'))

    @classmethod
    def input_attrs(cls, filename):
        return {'type': 'imfile', 'file': str(filename), **{name.lower(): value for name, value in cls.INPUT}}

    @classmethod
    def qualify(cls, observed, source, spool, owner):
        inputs, modules = [], []
        for entry in observed['resources']:
            attrs = entry['attrs']
            if entry['file'] == owner and entry['kind'] == 'input' and attrs.get('type', '').lower() == 'imfile': inputs.append(entry)
            if entry['file'] == owner and entry['kind'] == 'module' and Path(attrs.get('load', '')).name in ('imfile', 'imfile.so'): modules.append(entry)
        expected = cls.input_attrs(Path(source) / 'alerts/alerts.json')
        module = {'load':'imfile', 'statefile.directory':str(Path(spool) / 'state')}
        if (len(inputs) != 1 or len(modules) != 1 or inputs[0]['file'] != owner
                or modules[0]['file'] != owner or inputs[0]['attrs'] != expected or modules[0]['attrs'] != module):
            raise Refused('unqualified complete native imfile input/module semantics')
        return {'schema':1, 'input':expected, 'module':module}


class RsyslogProbe:
    """Admission-time behavior probe: does THIS rsyslog replay a saved queue after a restart?

    A private rsyslogd (a transient systemd unit, its own configuration and spool directory under
    /var/spool/rsyslog) loads only the production imfile input and a tcp omfwd action with the
    production queue attributes (ACTION, ReaderInputProfile.INPUT), reads six nonce lines to the end
    of a private file while the receiver port is closed, is stopped with SIGTERM, and is started
    again with a listener up. The build is accepted only when the evidence of that run (judge) shows
    what the coordinator relies on: the cursor file in the format NativeCursor reads, the classic
    LinkedList queue file family saved at stop, every nonce delivered exactly once after the restart,
    an unchanged cursor, an empty queue afterwards, only package-checked modules loaded, and the
    stock AppArmor profile enforced. The production reader is never touched: it keeps its own
    process, spool and port.

    Privilege boundary (the class this probe must not reopen): the coordinator runs as root, but
    /var/spool/rsyslog belongs to the account the private rsyslogd drops privileges to (syslog), and so
    does the probe's directory from the moment it is handed over. That account can rename, replace or
    delete any name in a directory it owns (a symlink, a FIFO, a directory of its own), at any time.
    The probe therefore keeps to one invariant: root writes only to objects it created itself, verified
    and held by descriptor; it hands the spool directory over as its very last write and afterwards
    only reads, never following a link or waiting on a FIFO, within a bound; and the root rsyslogd
    (-N1 and both starts, before it drops privileges) reads its configuration only from a directory
    that root controls (CONFIG_ROOT/<probe name>/probe.conf, the root and every ancestor checked at
    run time), never from a name the syslog account can replace. Every path below is resolved from
    the two pinned roots, no root operation resolves a name in a directory that account owns, and
    removal (sweep and teardown) unlinks below a descriptor and never follows. Known limit: a
    compromised syslog account can still forge what the daemon reports, so the verdict is not
    evidence against that account; it cannot, through the probe, gain any effect outside the probe's
    own objects.

    Crash safety (AGENTS.md section 5.14): the unit carries RuntimeMaxSec, so an interrupted
    coordinator leaves no running rsyslogd, and the next probe (sweep, under the coordinator lock)
    removes any leftover directory (in both roots) or unit. The probe is deterministic on the three
    qualified 8.2312 builds and refuses the 8.2610 build on its cursor schema and queue files
    (captured in internal/spec/testdata/native-captures); it adds about ten seconds to a real
    admission.
    """
    ROOT = Path('/var/spool/rsyslog')
    # The directory root controls: the private configuration of each probe lives in CONFIG_ROOT/<name>/. The
    # production reader's own files are there too (31-pilot-wazuh.conf), the stock AppArmor profile lets
    # rsyslogd read it, and no $IncludeConfig glob of the stock rsyslog.conf matches a directory without a
    # .conf suffix. CONFIG_ANCHOR is where the ownership walk starts: the root directory.
    CONFIG_ROOT = Path('/etc/rsyslog.d')
    CONFIG_ANCHOR = Path('/')
    PREFIX = 'pilot-wazuh-probe-'
    PROC = Path('/proc')
    # Every descriptor the probe opens below another one: never a link, never waiting on a FIFO.
    DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    # What may be listed or removed below a directory the syslog account owns: a probe tree is a handful of
    # entries three levels deep; anything beyond this bound is residue, not work for the coordinator.
    ENTRIES, DEPTH, BUDGET = 256, 4, 1024
    LINES, WIDTH = 6, 560
    # What the probe's private receiver accepts. Its port is random but any local user can find it, and the syslog
    # account is a legitimate client of it, so the receiver is bounded: the traffic of a correct daemon is LINES lines
    # of WIDTH bytes, each wrapped by the action template in an RFC 5424 header (FRAME bytes are allowed per line, the
    # header fields are bounded) on one connection. COPIES times that much, over at most CONNECTIONS connections, is
    # the headroom for a daemon that replays more than once (still counted, and refused by judge as such); more of
    # either ends the probe. The buffer, the decoding and the number of threads are bounded by these three.
    FRAME, COPIES, CONNECTIONS = 512, 16, 4
    RECEIVED_LIMIT = COPIES * LINES * (WIDTH + FRAME)
    PROPERTIES = ('Type=simple', 'RuntimeMaxSec=300', 'KillMode=control-group', 'SendSIGKILL=yes',
                  'TimeoutStopSec=30', 'LogRateLimitIntervalSec=5', 'LogRateLimitBurst=40')
    # The omfwd action of wazuh-alert-forward.yml for the tcp transport and the auto queue engine, in
    # its order. None is the private spool directory (production: /var/spool/rsyslog/pilot-wazuh).
    ACTION = (('template', 'RSYSLOG_SyslogProtocol23Format'), ('protocol', 'tcp'), ('ResendLastMSGOnReconnect', 'on'),
              ('action.resumeRetryCount', '-1'), ('action.resumeInterval', '1'), ('action.resumeIntervalMax', '10'),
              ('queue.type', 'LinkedList'), ('queue.filename', 'wazuh_alerts'), ('queue.spoolDirectory', None),
              ('queue.size', '10000'), ('queue.highWatermark', '8000'), ('queue.lowWatermark', '2000'),
              ('queue.maxDiskSpace', '256m'), ('queue.maxFileSize', '1m'), ('queue.saveOnShutdown', 'on'),
              ('queue.discardSeverity', '8'))
    REQUIRED = frozenset(RsyslogBuild.DIRECTORY + name for name in ('imfile.so', 'lmnet.so', 'lmnetstrms.so', 'lmtcpclt.so'))
    QUEUE = re.compile(r'wazuh_alerts\.(?:qi|[0-9]+)')
    QUEUE_HEAD = '<OPB:1:qqueue:1:'
    POLL, SETTLE, DUPLICATES, CURSOR_DEADLINE, DELIVERY_DEADLINE, START_DEADLINE = 0.1, 1.0, 4.0, 40, 60, 10

    def __init__(self, runner):
        self.r = runner

    # --- pure judgement over the observations -----------------------------------------------
    @classmethod
    def judge(cls, obs):
        if not isinstance(obs, dict) or obs.get('schema') != 1 or type(obs.get('config_rc')) is not int:
            raise Refused('reader behavior probe observations are malformed')
        if obs['config_rc'] != 0:
            raise Refused('reader behavior probe configuration was rejected by rsyslogd')
        if (len(obs.get('starts', ())) != 2 or not isinstance(obs.get('cursor'), dict)
                or not isinstance(obs.get('queue'), dict) or not isinstance(obs.get('received'), dict)
                or not isinstance(obs.get('residue'), dict)
                or not {'directory', 'config', 'units'} <= set(obs['residue'])):
            raise Refused('reader behavior probe observations are malformed')
        if any(start['exe'] != RsyslogBuild.EXE or start['mac'] != 'rsyslogd (enforce)' for start in obs['starts']):
            raise Refused('reader behavior probe ran an unexpected executable or AppArmor profile')
        mapped = {path for start in obs['starts'] for path in start['modules']}
        if not mapped <= set(RsyslogBuild.MODULES) or not cls.REQUIRED <= set(obs['starts'][1]['modules']):
            raise Refused('reader behavior probe loaded modules other than the package checked set')
        cursor = obs['cursor']
        if not cursor['reached']:
            raise Refused('reader behavior probe input never reached a complete end position')
        if cursor['error'] or cursor['value'] is None or not cursor['eof']:
            raise Refused('reader behavior probe cursor is not the qualified native format')
        if cursor['names'] != [cursor['expected']]:
            raise Refused('reader behavior probe cursor name is not the qualified native identifier')
        queue = obs['queue']['stopped']
        if (len(queue) < 2 or any(not cls.QUEUE.fullmatch(name) or entry['kind'] != 'file' for name, entry in queue.items())
                or queue.get('wazuh_alerts.qi', {}).get('head') != cls.QUEUE_HEAD):
            raise Refused('reader behavior probe queue is not the qualified classic file family')
        if cursor['digests']['stopped'] != cursor['digests']['drained']:
            raise Refused('reader behavior probe changed its cursor across a restart')
        received = obs['received']
        if (sorted(received) != sorted(obs['nonces']) or any(count != 1 for count in received.values())
                or obs['received_lines'] != len(obs['nonces'])):
            raise Refused('reader behavior probe did not replay each queued message exactly once')
        if obs['queue']['drained']:
            raise Refused('reader behavior probe left queue files after the replay')
        if obs['residue']['directory'] or obs['residue']['config'] or obs['residue']['units']:
            raise Refused('reader behavior probe residue could not be removed')

    def run(self):
        self.judge(self.observe())

    # --- private configuration --------------------------------------------------------------
    @classmethod
    def config(cls, directory, port):
        directory = Path(directory)
        action = [('name', 'wazuh_alerts'), ('type', 'omfwd'), ('target', '127.0.0.1'), ('port', str(port)),
                  *((name, str(directory) if value is None else value) for name, value in cls.ACTION)]
        entry = [('type', 'imfile'), ('File', str(directory / 'src/alerts/alerts.json')), *ReaderInputProfile.INPUT]
        render = lambda pairs: ' '.join(name + '="' + value + '"' for name, value in pairs)
        return '\n'.join([
            '# Private behavior probe of the Wazuh reader. Managed by wazuh-transaction.py; removed after the run.',
            '$FileOwner syslog', '$FileGroup adm', '$FileCreateMode 0640', '$DirCreateMode 0755', '$Umask 0022',
            '$PrivDropToUser syslog', '$PrivDropToGroup syslog', '$WorkDirectory ' + str(directory),
            'module(load="imfile" statefile.directory="' + str(directory / 'state') + '")',
            'ruleset(name="pilotWazuhForward") {', '  action(' + render(action) + ')', '  stop', '}',
            'input(' + render(entry) + ')', ''])

    # --- unit and process facts -------------------------------------------------------------
    def show(self, unit):
        text = self.r.run(['systemctl', 'show', unit, '-p', 'ActiveState', '-p', 'MainPID'], timeout=20,
                          operation='reader behavior probe unit state').stdout
        return dict(line.split('=', 1) for line in text.splitlines() if '=' in line)

    def start(self, config, unit):
        self.r.run(['systemd-run', '--unit', unit, '--collect', '--quiet',
                    *[value for prop in self.PROPERTIES for value in ('-p', prop)],
                    RsyslogBuild.EXE, '-n', '-f', str(config), '-iNONE'],
                   timeout=30, operation='reader behavior probe start')
        deadline = time.monotonic() + self.START_DEADLINE
        while True:
            state = self.show(unit)
            if state.get('ActiveState') == 'active' and state.get('MainPID', '0').isdigit() and int(state['MainPID']) > 0:
                return int(state['MainPID'])
            if time.monotonic() >= deadline:
                raise Refused('reader behavior probe did not start')
            time.sleep(self.POLL)

    def process(self, pid):
        folder = self.PROC / str(pid)
        try:
            maps = (folder / 'maps').read_text().splitlines()
            return {'exe': os.readlink(folder / 'exe'), 'mac': (folder / 'attr/current').read_text().strip(),
                    'modules': sorted({line.split()[-1] for line in maps
                                       if '/rsyslog/' in line and line.split()[-1].endswith('.so')})}
        except OSError as exc:
            raise Refused('reader behavior probe process is not observable') from exc

    def stop(self, unit):
        self.r.run(['systemctl', 'stop', unit], timeout=60, operation='reader behavior probe stop')

    # --- directories, cursor, queue and delivery -------------------------------------------------
    class Bound(OSError):
        """A directory the syslog account can fill held more names than the probe allows itself to list."""

    @classmethod
    def listing(cls, fd, limit=None):
        """The sorted names in the directory ``fd``, at most ``limit`` of them (the bound is a Bound, not a prefix).

        The descriptor is listed, not a path, and the listing stops at the bound, so a directory the syslog
        account stuffed with names costs the coordinator a bounded amount of work.
        """
        limit = cls.ENTRIES if limit is None else limit
        names = []
        with os.scandir(fd) as entries:
            for entry in entries:
                names.append(entry.name)
                if len(names) > limit:
                    raise cls.Bound('directory exceeds the probe bound')
        return sorted(names)

    @staticmethod
    def read_owned(anchor, parts, limit):
        """At most ``limit`` bytes of the regular file ``parts`` below the directory descriptor ``anchor``.

        The probe runs as root; the private directory, its state directory and the spool files belong to the
        account the private rsyslogd drops to, so any name there may be whatever that account made it: a
        symlink to a file root can read, or a FIFO or device that would block or never end. Every component is
        opened with O_NOFOLLOW below the descriptor of the previous one (the anchor is the pinned directory,
        never a name resolved again), O_NONBLOCK keeps a FIFO from blocking the open, and the type is judged on
        the open descriptor, so nothing swapped in after a check is read. The anchor stays open and belongs to
        the caller; every descriptor opened here is closed. None means "not a regular file we may read": the
        caller records an observation the judge refuses.
        """
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd, owned = anchor, False
        try:
            for index, part in enumerate(parts):
                inner = os.open(part, flags | (os.O_DIRECTORY if index < len(parts) - 1 else 0), dir_fd=fd)
                if owned:
                    os.close(fd)
                fd, owned = inner, True
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                return stream.read(limit)
        except OSError:
            return None
        finally:
            if owned:
                os.close(fd)

    @classmethod
    def read_cursor(cls, anchor, written):
        """The cursor files as the coordinator reads them (NativeCursor.json, then NativeCursor.at_eof)."""
        result = {'names': [], 'value': None, 'error': '', 'eof': False, 'sha256': ''}
        try:
            state = os.open('state', cls.DIRECTORY, dir_fd=anchor)
        except OSError:
            result['error'] = 'native cursor state directory is not a directory'
            return result
        try:
            try:
                result['names'] = cls.listing(state)
            except OSError:
                result['error'] = 'native cursor state directory cannot be listed'
                return result
            if len(result['names']) != 1:
                return result
            data = cls.read_owned(state, (result['names'][0],), NativeCursor.LIMIT + 1)
            if data is None or len(data) > NativeCursor.LIMIT:
                result['error'] = 'native cursor is not a bounded regular file'
                return result
            result['sha256'] = hashlib.sha256(data).hexdigest()
            try:
                result['value'] = NativeCursor.json(data)
            except Refused as exc:
                result['error'] = str(exc)
                return result
            except RecursionError:  # content nested deeper than the parser allows: not a ValueError, and not a cursor
                result['error'] = 'incoherent native cursor JSON'
                return result
            result['eof'] = NativeCursor.at_eof(result['value'], written['size'])
            return result
        finally:
            os.close(state)

    @classmethod
    def read_queue(cls, anchor):
        family = {}
        try:
            names = cls.listing(anchor)
        except OSError:
            return {'unlisted': {'kind': 'other', 'head': ''}}
        for name in names:
            if name.startswith('wazuh_alerts'):
                try:
                    info = os.stat(name, dir_fd=anchor, follow_symlinks=False)
                except OSError:
                    family[name] = {'kind': 'other', 'head': ''}
                    continue
                kind = 'file' if stat.S_ISREG(info.st_mode) else ('dir' if stat.S_ISDIR(info.st_mode) else 'other')
                head = ''
                if kind == 'file':
                    data = cls.read_owned(anchor, (name,), 16)
                    if data is None:  # replaced after the type check: no longer the regular file that was seen
                        kind = 'other'
                    else:
                        head = data.decode('ascii', errors='replace')
                family[name] = {'kind': kind, 'head': head}
        return family

    def wait_for_cursor(self, anchor, written):
        deadline = time.monotonic() + self.CURSOR_DEADLINE
        while time.monotonic() < deadline:
            try:
                state = os.open('state', self.DIRECTORY, dir_fd=anchor)
            except OSError:
                state = None
            if state is not None:
                try:
                    for name in self.listing(state):
                        data = self.read_owned(state, (name,), NativeCursor.LIMIT)
                        try:
                            value = None if data is None else json.loads(data)
                        except (ValueError, RecursionError):  # unparseable, or nested deeper than the parser allows
                            continue
                        if isinstance(value, dict) and value.get('curr_offs') == written['size']:
                            return True
                except OSError:
                    pass
                finally:
                    os.close(state)
            time.sleep(self.POLL)
        return False

    def receive(self, port, nonces, observe):
        """Listen on the probe port; ``observe`` runs while the listener is up and returns after delivery.

        The receiver is bounded (RECEIVED_LIMIT bytes in all, CONNECTIONS connections, one thread each): more of
        either is not the probe's own daemon, and the next ``counts()`` raises the typed refusal that ends the
        probe. ``counts()`` decodes and counts again only when data arrived since its last answer. Every thread
        and socket the receiver opened is closed when this returns or raises.
        """
        received, lock, stopping, excess = bytearray(), threading.Lock(), threading.Event(), threading.Event()
        workers, answer, server = [], {'size': -1, 'value': None}, None
        try:
            server = socket.socket()
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(('127.0.0.1', port))
            server.listen(8)
            server.settimeout(0.2)
        except OSError as exc:
            if server is not None:
                server.close()
            raise Refused('reader behavior probe could not listen on its private port') from exc

        def pump(connection):
            try:
                connection.settimeout(0.2)
                while not stopping.is_set() and not excess.is_set():
                    try:
                        chunk = connection.recv(65536)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    with lock:
                        if len(received) + len(chunk) > self.RECEIVED_LIMIT:
                            excess.set()
                            break
                        received.extend(chunk)
            finally:
                connection.close()

        def accept():
            while not stopping.is_set() and not excess.is_set():
                try:
                    connection, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                if len(workers) >= self.CONNECTIONS:
                    excess.set()
                    connection.close()
                    break
                workers.append(threading.Thread(target=pump, args=(connection,), daemon=True))
                workers[-1].start()
        thread = threading.Thread(target=accept, daemon=True)
        thread.start()

        def counts():
            with lock:
                if excess.is_set():
                    raise Refused('reader behavior probe receiver got more than the probe sent')
                if len(received) != answer['size']:
                    text = bytes(received).decode('utf-8', errors='replace')
                    answer['size'] = len(received)
                    answer['value'] = ({nonce: text.count(nonce) for nonce in nonces}, len([line for line in text.split('\n') if line]))
                return dict(answer['value'][0]), answer['value'][1]
        try:
            observe(counts)
            return counts()
        finally:
            stopping.set()
            server.close()
            thread.join(5)
            for worker in workers:
                worker.join(5)

    # --- the probe --------------------------------------------------------------------------
    class Roots:
        """The spool and the configuration directory, each held by one descriptor for the whole probe."""
        def __init__(self, spool, config):
            self.spool, self.config = spool, config

        def close(self):
            for fd in (self.spool, self.config):
                with contextlib.suppress(OSError):
                    os.close(fd)

    @classmethod
    def pin_roots(cls):
        """Open the spool and the configuration directory once, as descriptors; a typed refusal for anything else."""
        try:
            spool = os.open(canonical(cls.ROOT), cls.DIRECTORY)
        except (Refused, OSError) as exc:
            raise Refused('reader behavior probe spool is not available') from exc
        try:
            return cls.Roots(spool, cls.pin_config_root())
        except BaseException:
            os.close(spool)
            raise

    @classmethod
    def pin_config_root(cls):
        """A descriptor of CONFIG_ROOT, after checking that only root can change what its name leads to.

        The anchor, every directory below it down to CONFIG_ROOT, and CONFIG_ROOT itself must belong to root (or
        the effective user) and must not be writable by group or others; a sticky directory that others can write
        (a /tmp) is acceptable only as an ancestor whose next component belongs to root or the effective user.
        Each component is opened with O_NOFOLLOW below the descriptor of the previous one, so a link anywhere on
        the path is a refusal too, and what is judged is the directory that is then used, not a name.
        """
        trusted = (0, os.geteuid())

        def sound(info, child):
            if info.st_uid not in trusted:
                return False
            if not info.st_mode & 0o022:
                return True
            return bool(info.st_mode & stat.S_ISVTX) and child is not None and child.st_uid in trusted
        try:
            parts = Path(cls.CONFIG_ROOT).relative_to(cls.CONFIG_ANCHOR).parts
        except ValueError as exc:
            raise Refused('reader behavior probe configuration directory is not root controlled') from exc
        if '..' in parts:
            raise Refused('reader behavior probe configuration directory is not root controlled')
        fd = None
        try:
            fd = os.open(cls.CONFIG_ANCHOR, cls.DIRECTORY)
            info = os.fstat(fd)
            for part in parts:
                inner = os.open(part, cls.DIRECTORY, dir_fd=fd)
                child = os.fstat(inner)
                good = sound(info, child)
                os.close(fd)
                fd, info = inner, child
                if not good:
                    raise Refused('reader behavior probe configuration directory is not root controlled')
            if not sound(info, None):
                raise Refused('reader behavior probe configuration directory is not root controlled')
            kept, fd = fd, None
            return kept
        except OSError as exc:
            raise Refused('reader behavior probe configuration directory is not root controlled') from exc
        finally:
            if fd is not None:
                os.close(fd)

    @staticmethod
    def write_all(fd, data):
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]

    def write_config(self, roots, name, port):
        """CONFIG_ROOT/<name>/probe.conf: created by root below the pinned root, and never handed to anyone.

        The root rsyslogd reads this file before it drops privileges (-N1 and both starts), so no name the syslog
        account can replace may lead to it. Returns the path the daemon is given with -f.
        """
        text = self.config(self.ROOT / name, port).encode()
        directory = None
        try:
            os.mkdir(name, 0o755, dir_fd=roots.config)
            directory = os.open(name, self.DIRECTORY, dir_fd=roots.config)
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or info.st_nlink not in (1, 2) or self.listing(directory):
                raise Refused('reader behavior probe configuration directory is not root controlled')
            os.fchmod(directory, 0o755)
            fd = os.open('probe.conf', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644,
                         dir_fd=directory)
            try:
                self.write_all(fd, text)
                os.fchmod(fd, 0o644)
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise Refused('reader behavior probe configuration directory is not root controlled') from exc
        finally:
            if directory is not None:
                os.close(directory)
        return Path(self.CONFIG_ROOT) / name / 'probe.conf'

    def make_tree(self, roots, name, nonces, owner, group):
        """The private spool directory and everything in it, built while it is root's alone and then handed over.

        The directory is created below the pinned spool, pinned itself with O_NOFOLLOW, and checked to be what
        mkdir made (owned by root, mode 0700, nothing in it); anything else is a typed refusal. While it is
        root-only the state directory, src/alerts and alerts.json are built through descriptors, the source is
        measured once from the descriptor and the bytes written, and the state directory is given to the
        syslog account. Handing over the directory itself is the last write root makes in the spool; from then
        on root only reads (anchored on the returned descriptor, which the caller closes) and removes.
        Returns that descriptor and the measurement of the source.
        """
        opened, kept = [], None

        def below(parent, folder, mode):
            os.mkdir(folder, mode, dir_fd=parent)
            fd = os.open(folder, self.DIRECTORY, dir_fd=parent)
            opened.append(fd)
            os.fchmod(fd, mode)
            return fd
        try:
            os.mkdir(name, 0o700, dir_fd=roots.spool)
            directory = os.open(name, self.DIRECTORY, dir_fd=roots.spool)
            opened.append(directory)
            info = os.fstat(directory)
            # btrfs reports 1 for every directory, other filesystems 2 for an empty one
            if info.st_uid != os.geteuid() or info.st_nlink not in (1, 2) or self.listing(directory):
                raise Refused('reader behavior probe private directory changed before it was handed over')
            os.fchmod(directory, 0o700)
            if stat.S_IMODE(os.fstat(directory).st_mode) != 0o700:
                raise Refused('reader behavior probe private directory changed before it was handed over')
            state = below(directory, 'state', 0o700)
            alerts = below(below(directory, 'src', 0o755), 'alerts', 0o755)
            lines = []
            for index, nonce in enumerate(nonces):
                head = '{"probe":"pilot-wazuh-probe","seq":%d,"nonce":"%s","pad":"' % (index, nonce)
                lines.append(head + 'x' * (self.WIDTH - len(head) - 3) + '"}\n')
            data = ''.join(lines).encode()
            fd = os.open('alerts.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644,
                         dir_fd=alerts)
            try:
                self.write_all(fd, data)
                os.fchmod(fd, 0o644)
                os.fsync(fd)
                written = {'ino': os.fstat(fd).st_ino, 'size': len(data), 'head': data[:512]}
            finally:
                os.close(fd)
            os.fchown(state, owner.pw_uid, group.gr_gid)
            os.fchown(directory, owner.pw_uid, group.gr_gid)  # the handover: the last write root makes in the spool
            kept = directory
        except OSError as exc:
            raise Refused('reader behavior probe private directory changed before it was handed over') from exc
        finally:
            for fd in opened:
                if fd != kept:
                    os.close(fd)
        return kept, written

    @classmethod
    def purge(cls, parent, name, depth=0, budget=None):
        """Remove ``name`` below the directory descriptor ``parent``; already gone is success.

        unlink first: it never follows a link and never blocks, whatever the name was swapped for. Only a
        directory (EISDIR) is entered, with a descriptor opened O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK, so a link or
        a FIFO put there after the unlink is refused instead of followed; the directory is emptied below that
        descriptor and removed by name. Depth and the number of entries are bounded: what exceeds a bound is
        left as residue (an OSError), which the caller reports. This replaces shutil.rmtree, which resolves
        every name from the path and so reaches wherever a replaced name points.
        """
        if not name or name in ('.', '..') or '/' in name:
            raise OSError('not a single path component')
        budget = [cls.BUDGET] if budget is None else budget
        budget[0] -= 1
        if budget[0] < 0:
            raise OSError('removal exceeds the probe bound')
        try:
            os.unlink(name, dir_fd=parent)
            return
        except FileNotFoundError:
            return
        except IsADirectoryError:
            pass
        if depth >= cls.DEPTH:
            raise OSError('removal is nested deeper than a probe tree')
        try:
            fd = os.open(name, cls.DIRECTORY, dir_fd=parent)
        except FileNotFoundError:
            return
        try:
            for child in cls.listing(fd):
                cls.purge(fd, child, depth + 1, budget)
        finally:
            os.close(fd)
        with contextlib.suppress(FileNotFoundError):
            os.rmdir(name, dir_fd=parent)

    def sweep(self, roots):
        """Remove what an interrupted earlier probe left, in both roots. The coordinator lock makes any such leftover stale."""
        text = self.r.run(['systemctl', 'list-units', '--all', '--no-legend', '--plain', self.PREFIX + '*'],
                          timeout=20, operation='reader behavior probe leftovers').stdout
        for line in text.splitlines():
            if line.split() and line.split()[0].startswith(self.PREFIX):
                self.r.run(['systemctl', 'stop', line.split()[0]], allowed=(0, 5), timeout=60,
                           operation='reader behavior probe leftover stop')
                self.r.run(['systemctl', 'reset-failed', line.split()[0]], allowed=(0, 1, 5), timeout=20,
                           operation='reader behavior probe reset')
        for fd, own in ((roots.spool, False), (roots.config, True)):
            try:
                names = self.listing(fd, 4096)
            except self.Bound as exc:  # more names than any probe leaves behind: not residue the sweep can account for
                raise Refused('reader behavior probe found foreign residue in the spool or the configuration directory') from exc
            except OSError as exc:
                if own:
                    raise Refused('reader behavior probe configuration directory is not root controlled') from exc
                raise Refused('reader behavior probe spool is not available') from exc
            for name in names:
                if not name.startswith(self.PREFIX):
                    continue
                try:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    raise Refused('reader behavior probe found foreign residue in the spool or the configuration directory') from exc
                if not stat.S_ISDIR(info.st_mode) or (own and info.st_uid != os.geteuid()):
                    raise Refused('reader behavior probe found foreign residue in the spool or the configuration directory')
                try:
                    self.purge(fd, name)
                except OSError as exc:
                    raise Refused('reader behavior probe residue could not be removed') from exc

    def teardown(self, directory, units, roots=None):
        """Try every cleanup step whatever the others did, then report what is still there.

        A failed ``systemctl stop`` must not leave the other unit running or the private directories behind
        (AGENTS.md section 5.14): each unit is stopped, each reset, the spool directory and the configuration
        directory removed (already gone is success, teardown is idempotent) and the leftovers listed. When any
        step failed, one typed refusal says so after all were tried; the next admission's sweep removes what is
        left. The judge still refuses any residue a successful teardown reports. ``roots`` are the pinned
        roots of the probe; a teardown that is not part of a probe pins its own.
        """
        failed = []
        name = Path(directory).name

        def attempt(step, *arguments, **options):
            try:
                return step(*arguments, **options)
            except (Refused, OSError):
                failed.append(step)
                return None

        def present(fd):
            try:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return False
            except OSError:
                return True
            return True
        own = roots is None
        if own:
            roots = attempt(self.pin_roots)
        try:
            for unit in units:
                attempt(self.r.run, ['systemctl', 'stop', unit], allowed=(0, 5), timeout=60, operation='reader behavior probe stop')
            for unit in units:
                attempt(self.r.run, ['systemctl', 'reset-failed', unit], allowed=(0, 1, 5), timeout=20,
                        operation='reader behavior probe reset')
            if roots is not None:
                attempt(self.purge, roots.spool, name)
                attempt(self.purge, roots.config, name)
            listing = attempt(self.r.run, ['systemctl', 'list-units', '--all', '--no-legend', '--plain', self.PREFIX + '*'],
                              timeout=20, operation='reader behavior probe leftovers')
            if failed or listing is None:
                raise Refused('reader behavior probe residue could not be removed')
            return {'directory': present(roots.spool), 'config': present(roots.config), 'units': listing.stdout.strip()}
        finally:
            if own and roots is not None:
                roots.close()

    def observe(self):
        """Run the probe and return its observations. The directories and units never outlive this call."""
        try:
            owner, group = pwd.getpwnam('syslog'), grp.getgrnam('syslog')
        except KeyError as exc:
            raise Refused('reader behavior probe needs the syslog account') from exc
        roots = self.pin_roots()
        try:
            self.sweep(roots)
            name = self.PREFIX + uuid.uuid4().hex[:8]
            units = [name + '-1', name + '-2']
            with socket.socket() as probe:
                probe.bind(('127.0.0.1', 0))
                port = probe.getsockname()[1]
            obs = {'schema': 1, 'nonces': [uuid.uuid4().hex for _ in range(self.LINES)], 'starts': [], 'cursor': {}, 'queue': {}}
            try:
                self.exercise(obs, name, units, port, owner, group, roots)
            except BaseException:
                # The refusal that ended the probe is what the operator must see. A cleanup that fails here is
                # left to the next admission, whose sweep removes it before anything else runs.
                with contextlib.suppress(Refused, OSError):
                    self.teardown(name, units, roots)
                raise
            obs['residue'] = self.teardown(name, units, roots)
            return obs
        finally:
            roots.close()

    def exercise(self, obs, name, units, port, owner, group, roots):
        config = self.write_config(roots, name, port)
        anchor, written = self.make_tree(roots, name, obs['nonces'], owner, group)
        try:
            obs['config_rc'] = self.r.run([canonical(RsyslogBuild.EXE), '-N1', '-f', str(config)], allowed=(0, 1), timeout=30,
                                          operation='reader behavior probe configuration check').returncode
            if obs['config_rc'] != 0:
                return
            with socket.socket() as closed:
                if closed.connect_ex(('127.0.0.1', port)) == 0:
                    raise Refused('reader behavior probe port is not free')
            # Run 1: the receiver is down, so the action queue must hold everything the input read.
            pid = self.start(config, units[0])
            reached = self.wait_for_cursor(anchor, written)
            time.sleep(self.SETTLE)
            obs['starts'].append(self.process(pid))
            self.stop(units[0])
            cursor = self.read_cursor(anchor, written)
            obs['cursor'] = {'reached': reached, 'names': cursor['names'], 'value': cursor['value'], 'error': cursor['error'],
                             'eof': cursor['eof'], 'digests': {'stopped': cursor['sha256']},
                             'expected': 'imfile-state:%d:%s' % (written['ino'], imfile_id(written['head']))}
            obs['queue']['stopped'] = self.read_queue(anchor)

            # Run 2: the receiver is up; every saved message must arrive exactly once.
            def deliver(counts):
                pid2 = self.start(config, units[1])
                deadline = time.monotonic() + self.DELIVERY_DEADLINE
                while time.monotonic() < deadline and not all(count >= 1 for count in counts()[0].values()):
                    time.sleep(self.POLL)
                time.sleep(self.DUPLICATES)
                obs['starts'].append(self.process(pid2))
            obs['received'], obs['received_lines'] = self.receive(port, obs['nonces'], deliver)
            obs['cursor']['digests']['drained'] = self.read_cursor(anchor, written)['sha256']
            self.stop(units[1])
            obs['queue']['drained'] = self.read_queue(anchor)
        finally:
            os.close(anchor)


class ReaderNamespace:
    """One coordinator authority for live source closure and physical extent."""
    def __init__(self, source, spool, layout, mounts=None, owner_config=Path('/etc/rsyslog.d/31-pilot-wazuh.conf')):
        self.owner_config = str(owner_config)
        self.source, self.spool = Path(source), Path(spool)
        self.layout, self.mounts = layout, mounts or MountTable()
        self.roots = (self.source, self.spool)
        self.projected = [self.mounts.project(path) for path in self.roots]
        self.inodes = {tuple(node['scope_identity'][:2]) for node in layout['nodes'].values()
                       if node['type'] == 'file'}

    def path(self, value):
        if (not isinstance(value, str) or not value.startswith('/') or value.startswith('//')
                or os.path.normpath(value) != value or any(c in value for c in '$%\\\x00')):
            raise Refused('unknown noncanonical reader resource namespace')
        path = Path(value)
        if self.source == path or self.source in path.parents:
            # Only the already closed producer tree may contain supported
            # internal symlinks. External selectors cannot follow aliases.
            resolved = path.resolve()
            if resolved != self.source and self.source not in resolved.parents:
                raise Refused('reader selector escaped the closed producer source')
            return resolved
        return canonical(path)

    def literal(self, value):
        path = self.path(value)
        device, physical = self.mounts.project(path)
        if any(device == target_device and (physical == target or target in physical.parents)
               for target_device, target in self.projected):
            return True
        if path.exists() and path.is_file():
            info = path.stat()
            if (info.st_dev, info.st_ino) in self.inodes:
                return True
        return False

    def pattern(self, value):
        self.path(value)
        if not isinstance(value, str) or '**' in value:
            raise Refused('unknown recursive reader source pattern')
        parts = Path(value).parts
        first = next((i for i, part in enumerate(parts) if glob.has_magic(part)), None)
        if first is None:
            return self.literal(value)
        if any(part.count('[') != part.count(']') for part in parts):
            raise Refused('unknown reader source pattern syntax')
        prefix = self.path(str(Path(*parts[:first])))
        device, physical = self.mounts.project(prefix)
        candidate = (*physical.parts, *parts[first:])
        for target_device, target in self.projected:
            # Component matching preserves native path separators. Even an
            # empty future glob below a protected root cannot prove absence.
            if device == target_device and len(candidate) >= len(target.parts):
                if all(fnmatch.fnmatchcase(actual, pattern)
                       for actual, pattern in zip(target.parts, candidate)):
                    return True
        for count, match in enumerate(glob.iglob(value)):
            if count >= 2048:
                raise Refused('reader source pattern exceeds qualified bound')
            if self.literal(match):
                return True
        return False

    def resources(self, observed):
        if (observed.get('schema') != 2
                or observed.get('authorization') != 'UNVALIDATED_OBSERVATIONS'
                or not isinstance(observed.get('resources'), list)
                or len(observed['resources']) > 2048):
            raise Refused('reader observations lack the pinned typed resource protocol')
        mode = observed.get('mode_candidate')
        if mode not in ('never', 'disabled', 'enabled'):
            raise Refused('unknown reader baseline candidate')
        if mode == 'never' and (self.spool.exists() or self.spool.is_symlink()):
            raise Refused('retained Wazuh data cannot be classified as never configured')
        for resource in observed['resources']:
            if (not isinstance(resource, dict) or set(resource) != {'kind','attrs','workdirectory','file'}
                    or not isinstance(resource['attrs'], dict)
                    or resource['file'] not in observed.get('files', {})):
                raise Refused('unknown typed reader declaration')
            kind, attrs, anchor = resource['kind'], resource['attrs'], resource['workdirectory']
            related = False
            if kind == 'input' and attrs.get('type', '').lower() == 'imfile':
                if not attrs.get('file'):
                    raise Refused('unknown imfile source selector')
                related |= self.pattern(attrs['file'])
                if 'statefile' in attrs:
                    state = attrs['statefile']
                    if not state.startswith('/'):
                        raise Refused('unsupported explicit relative imfile state file')
                    related |= self.literal(state)
            if kind == 'module' and Path(attrs.get('load', '')).name in ('imfile', 'imfile.so'):
                directory = attrs.get('statefile.directory') or anchor
                if not directory:
                    raise Refused('unknown inherited imfile state directory')
                related |= self.literal(directory)
            if 'queue.spooldirectory' in attrs:
                # Directory alone is an anchor, not recursive queue access.
                anchor = attrs['queue.spooldirectory']
                self.path(anchor)
            filename = attrs.get('queue.filename')
            if filename is not None:
                if filename.startswith('/'):
                    location = filename
                else:
                    if (not anchor or filename in ('.', '..')
                            or not re.fullmatch(r'[A-Za-z0-9_.:-]+', filename)):
                        raise Refused('unknown inherited reader queue filename')
                    location = str(self.path(anchor) / filename)
                related |= self.literal(location)
            elif (attrs.get('queue.type', '').lower() == 'disk'
                  or attrs.get('queue.saveonshutdown', '').lower() in ('on', 'true', '1')):
                raise Refused('unknown native persistent queue filename')
            reserved = ((kind == 'input' and attrs.get('ruleset') == 'pilotWazuhForward')
                        or (kind == 'module' and Path(attrs.get('load', '')).name in ('imfile', 'imfile.so'))
                        or (kind == 'action' and attrs.get('name') == 'wazuh_alerts')
                        or (kind == 'ruleset' and attrs.get('name') == 'pilotWazuhForward'))
            owned = mode == 'enabled' and resource['file'] == self.owner_config and reserved
            if related and not owned:
                raise Refused('unowned reader declarations access a protected physical namespace')
            if kind == 'ruleset' and attrs.get('name') == 'pilotWazuhForward' and not owned:
                raise Refused('unowned reader still declares its reserved ruleset')
        result = dict(observed, mode=mode)
        if mode == 'enabled':
            result['input_profile'] = ReaderInputProfile.qualify(observed, self.source, self.spool, self.owner_config)
        return result


class ReaderPrestart:
    """Qualified Ubuntu vendor hook; OS loader/runtime remains the trusted baseline.

    The governed members are the files the stock prestart reads or runs. At admission each must be
    the file its Ubuntu package shipped (PackageIntegrity: owned by that package, undiverted, intact
    under dpkg --verify, root owned, not writable by others, one link), not a hash of one build, so a
    package security update does not refuse a transaction. Within a transaction the recorded node of
    every member (content digest included) is compared again at each boundary, so a build change
    after admission still refuses. The full policy tree is sealed conservatively; unrelated static
    edits also refuse. Compiled cache bytes are outputs of -W/-T, never immutable input authority.
    """
    HOOK = '/usr/lib/rsyslog/reload-apparmor-profile'
    GOVERNED = {
        '/usr/lib/systemd/system/rsyslog.service': 'rsyslog',
        HOOK: 'rsyslog',
        '/usr/bin/dash': 'dash',
        '/usr/sbin/aa-status': 'apparmor',
        '/usr/sbin/apparmor_parser': 'apparmor',
        '/etc/apparmor/parser.conf': 'apparmor',
    }
    CONTEXT = ('Environment', 'EnvironmentFiles', 'PassEnvironment', 'UnsetEnvironment',
               'ExecSearchPath', 'RootDirectory', 'RootImage', 'WorkingDirectory',
               'PAMName', 'User', 'Group', 'BindPaths', 'BindReadOnlyPaths',
               'ReadWritePaths', 'InaccessiblePaths', 'TemporaryFileSystem')
    POLICY = Path('/etc/apparmor.d')
    CONFIG = Path('/etc/apparmor')
    FEATURES = Path('/sys/kernel/security/apparmor/features')
    CACHE = Path('/var/cache/apparmor')

    def __init__(self, runner):
        self.r = runner

    @staticmethod
    def node(path, contents=True):
        path = canonical(path)
        before = path.lstat()
        if (before.st_uid != 0 or before.st_mode & 0o022
                or not (stat.S_ISDIR(before.st_mode) or stat.S_ISREG(before.st_mode))
                or (stat.S_ISREG(before.st_mode) and before.st_nlink != 1)):
            raise Refused('unsafe prestart input/output namespace')
        result = [before.st_dev, before.st_ino, stat.S_IFMT(before.st_mode),
                  before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)]
        if stat.S_ISREG(before.st_mode) and contents:
            result += [before.st_size, before.st_mtime_ns, before.st_ctime_ns, digest(path)]
        after = path.lstat()
        if (before.st_dev, before.st_ino, before.st_mode, before.st_nlink,
                before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_mode, after.st_nlink,
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise Refused('prestart input changed during inspection')
        return result

    @classmethod
    def tree(cls, root, contents=True):
        result, pending = {}, [Path(root)]
        while pending:
            path = pending.pop()
            if len(result) >= 4096:
                raise Refused('prestart namespace exceeds qualified bounds')
            result[str(path)] = cls.node(path, contents)
            if path.is_dir():
                names = sorted(os.listdir(path))
                pending.extend(path / name for name in names)
                result[str(path)].append(names)
        # Recheck membership and object identities after the walk. This is a
        # static closure, deliberately not the live producer ScopeLayout.
        for name, expected in result.items():
            current = cls.node(name, contents)
            if Path(name).is_dir():
                current.append(sorted(os.listdir(name)))
            if current != expected:
                raise Refused('prestart closure changed during inspection')
        return result

    @classmethod
    def includes(cls):
        pending, seen = [cls.POLICY / 'usr.sbin.rsyslogd'], set()
        while pending:
            path = pending.pop()
            if path in seen:
                continue
            seen.add(path)
            if not path.exists():
                raise Refused('required prestart policy input absent')
            if path.is_dir():
                pending.extend(path / name for name in sorted(os.listdir(path))
                               if not name.startswith('.'))
                continue
            for line in path.read_text().splitlines():
                if re.match(r'^\s*#\s+include\b', line):
                    raise Refused('unknown prestart policy include syntax')
                if not re.match(r'^\s*(?:#?include|abi)\b', line):
                    if (not line.lstrip().startswith('#')
                            and re.search(r'\b(?:include|abi)\s', line.split('#', 1)[0])):
                        raise Refused('unknown inline prestart policy include syntax')
                    continue
                match = re.fullmatch(r'\s*(#?include|abi)\s+(?:(if exists)\s+)?'
                                     r'(?:<([^<>]+)>|"([^"\n]+)")\s*,?\s*(?:#.*)?', line)
                if not match:
                    raise Refused('unknown prestart policy include syntax')
                name = match[3] or match[4]
                if (not re.fullmatch(r'[A-Za-z0-9_./+-]+', name)
                        or '..' in Path(name).parts):
                    raise Refused('unknown prestart policy include target')
                target = Path(name) if name.startswith('/') else cls.POLICY / name
                if target != cls.POLICY and cls.POLICY not in target.parents:
                    raise Refused('prestart policy include escapes sealed inputs')
                if target.exists():
                    pending.append(target)
                elif not match[2]:
                    raise Refused('required prestart policy include absent')

    @staticmethod
    def ancestry(path):
        result = {}
        for parent in reversed((Path(path), *Path(path).parents)):
            if parent.exists() or parent.is_symlink():
                result[str(parent)] = ReaderPrestart.node(parent, contents=False)
            else:
                result[str(parent)] = None
        return result

    def environment(self, pid):
        text = self.r.run(['systemctl', 'show-environment'], timeout=20,
                          operation='reader service execution environment').stdout
        values = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
        if set(values) != {'LANG', 'PATH'} or values['LANG'] not in ('C.UTF-8', 'C', 'en_US.UTF-8'):
            raise Refused('unqualified reader manager execution environment')
        allowed = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin'
        if values['PATH'] not in (allowed, allowed + ':/snap/bin'):
            raise Refused('unqualified reader service PATH')
        if pid:
            raw = (Path('/proc') / str(pid) / 'environ').read_bytes().split(b'\0')
            live = dict(value.decode().split('=', 1) for value in raw if b'=' in value)
            runtime = {'NOTIFY_SOCKET', 'LISTEN_PID', 'LISTEN_FDS', 'LISTEN_FDNAMES', 'USER',
                       'INVOCATION_ID', 'JOURNAL_STREAM', 'SYSTEMD_EXEC_PID',
                       'MEMORY_PRESSURE_WATCH', 'MEMORY_PRESSURE_WRITE'}
            if (set(live) - runtime != {'LANG', 'PATH'}
                    or any(live.get(name) != value for name, value in values.items())):
                raise Refused('reader live execution environment differs from qualified manager')
        return values

    def tools(self, env):
        result = {}
        for tool in ('aa-status', 'apparmor_parser'):
            result.update(self.resolve_tool(tool, '/usr/sbin/' + tool, env['PATH'].split(':')))
        return result

    def resolve_tool(self, tool, expected, directories):
        result = {}
        for directory in directories:
            name = Path(directory) / tool
            result.update(self.ancestry(name.parent))
            if name.exists() or name.is_symlink():
                if str(name) != expected:
                    raise Refused('reader prestart PATH shadowed before authenticated tool')
                result[str(name)] = self.node(name)
                return result
            result[str(name)] = None
        raise Refused('authenticated reader prestart tool absent from service PATH')

    @staticmethod
    def aliases():
        result = {}
        for name, target in (('/bin', 'usr/bin'), ('/sbin', 'usr/sbin'), ('/usr/bin/sh', 'dash')):
            info = Path(name).lstat()
            if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or os.readlink(name) != target:
                raise Refused('unqualified prestart interpreter alias')
            result[name] = [info.st_dev, info.st_ino, target]
        return result

    def inspect(self, service, protected, qualify=False):
        """The static prestart closure. ``qualify`` also demands package integrity of the governed
        members (admission); a boundary recomputes the closure and compares it with the recorded one."""
        if (any(service.get(name, '') for name in self.CONTEXT)
                or service.get('DynamicUser') != 'no' or service.get('ProtectSystem') != 'no'
                or service.get('FragmentPath') != '/usr/lib/systemd/system/rsyslog.service'):
            raise Refused('unqualified prestart service execution context')
        if not protected:
            raise Refused('prestart namespace lacks actual protected transaction roots')
        files = {}
        for name in self.GOVERNED:
            files[name] = self.node(name)
            member_mode = 0o644 if name.endswith(('rsyslog.service', 'parser.conf')) else 0o755
            if files[name][4:6] != [0, member_mode]:
                raise Refused('reader prestart differs from authenticated Ubuntu member')
        if qualify:
            PackageIntegrity(self.r).check(self.GOVERNED)
        # Deliberately finite stock usrmerge/interpreter aliases, not arbitrary
        # resolution followed by trusting whatever target happens to exist.
        aliases = self.aliases()
        env = self.environment(int(service.get('MainPID', '0')))
        search = self.tools(env)
        policy = {**self.tree(self.CONFIG), **self.tree(self.POLICY), **self.tree(self.FEATURES)}
        self.includes()
        cache = self.CACHE
        output = self.r.run(['/usr/sbin/apparmor_parser', '--print-cache-dir'], timeout=20,
                            operation='qualified AppArmor cache destination').stdout.strip()
        if (not re.fullmatch(re.escape(str(cache)) + r'/[A-Za-z0-9_.-]+', output)
                or Path(output).name in ('.', '..')):
            raise Refused('unqualified prestart cache destination')
        if not cache.is_dir() or not Path(output).is_dir():
            raise Refused('prestart cache namespace is not a directory')
        self.tree(cache, contents=False)
        roots = [self.CONFIG, self.POLICY, self.FEATURES, cache]
        table = MountTable()
        for root in roots:
            canonical(root)
            if table.containing(root)['root'] != Path('/'):
                raise Refused('prestart namespace uses a foreign bind/subtree mount')
            if any(row['point'] != root and root in row['point'].parents for row in table.rows):
                raise Refused('prestart namespace contains a foreign mount')
        ancestry = {}
        for root in [*roots, *(Path(name).parent for name in self.GOVERNED)]:
            ancestry.update(self.ancestry(root))
        if not table.containing(cache)['writable']:
            raise Refused('prestart cache output filesystem is read-only')
        projections = [(str(root), table.project(root)) for root in roots]
        for name, (device, location) in projections:
            for other in [Path(value) for value in protected]:
                other_device, other_location = table.project(canonical(other))
                if device == other_device and (location == other_location or location in other_location.parents
                                               or other_location in location.parents):
                    raise Refused('prestart inputs/cache overlap protected transaction data')
            for other_name, (other_device, other_location) in projections:
                if name != other_name and device == other_device and (location == other_location
                        or location in other_location.parents or other_location in location.parents):
                    raise Refused('prestart policy input/output namespaces overlap')
        return {'schema': 1, 'files': files, 'aliases': aliases, 'environment': env,
                'search': search, 'ancestry': ancestry, 'policy': policy, 'cache': self.node(cache, False),
                'cache_destination': output, 'cache_directory': self.node(output, False),
                'mounts': {name: [device, str(location)] for name, (device, location) in projections},
                'protected': sorted(set(str(value) for value in protected))}


class ReaderUnits:
    """Narrow native unit protocol. A stop request is never a save proof."""
    SERVICE, SOCKET = 'rsyslog.service', 'syslog.socket'
    STATIC = ('Id', 'Names', 'FragmentPath', 'DropInPaths', 'Requires', 'After', 'Triggers',
              'TriggeredBy', 'UnitFileState', 'ExecStart', 'Listen', 'Accept',
              'RemoveOnStop', 'KillMode', 'SendSIGKILL', 'Restart', 'TimeoutStopUSec',
              'ExecStartPre', 'ExecStartPost', 'ExecStop', 'ExecStopPost', 'ExecStopPre',
              'RefuseManualStart', 'RefuseManualStop', 'ExecCondition', 'ExecReload',
              *ReaderPrestart.CONTEXT, 'DynamicUser', 'ProtectSystem')
    RUNTIME = ('LoadState', 'ActiveState', 'SubState', 'MainPID', 'InvocationID',
               'ControlGroup', 'Result', 'ExecMainCode', 'ExecMainStatus', 'ExecMainStartTimestampMonotonic', 'ExecMainExitTimestampMonotonic', 'ControlPID', 'Job')
    def __init__(self, runner):
        self.r = runner

    def show(self, unit):
        text = self.r.run(['systemctl', 'show', unit, '--no-pager'] +
                          [value for field in self.STATIC + self.RUNTIME for value in ('-p', field)],
                          timeout=20, operation='reader native unit state').stdout
        result = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
        required = {'LoadState', 'ActiveState', 'SubState', 'InvocationID', 'ControlGroup',
                    'Result', 'ControlPID', 'Job'}
        if unit == self.SERVICE:
            required.update({'MainPID', 'ExecMainCode', 'ExecMainStatus',
                             'ExecMainStartTimestampMonotonic', 'ExecMainExitTimestampMonotonic'})
        if not required.issubset(result) or result.get('LoadState') != 'loaded':
            raise Refused('unknown reader native unit properties')
        return result

    @staticmethod
    def control(value):
        result = {key: value.get(key, '') for key in ReaderUnits.STATIC}
        for key in ReaderUnits.STATIC:
            if key.startswith('Exec') and key not in ('ExecSearchPath',):
                result[key] = ReaderUnits.commands(result[key])
        for key in ('Names', 'Requires', 'After', 'Triggers', 'TriggeredBy'):
            result[key] = sorted(result[key].split())
        return result

    @staticmethod
    def commands(text):
        """Consume every native declared-command record; discard only runtime fields.

        Qualified systemctl serialization uses unquoted plain argv tokens here.
        Unknown escapes/quoting are refused rather than interpreted differently
        from systemd. A second command can never hide after a first regex match.
        """
        records = []
        pattern = re.compile(r'\s*\{ path=([^ ;{}]+) ; argv\[\]=([^;{}]+) ; '
                             r'ignore_errors=(yes|no) ; start_time=(\[[^]{}]*\]) ; '
                             r'stop_time=(\[[^]{}]*\]) ; pid=([0-9]+) ; '
                             r'code=([^ ;{}]+) ; status=([0-9]+(?:/[0-9]+)?) \}')
        offset = 0
        while offset < len(text):
            if offset and text.startswith(' ; ', offset):
                offset += 3
            match = pattern.match(text, offset)
            if not match:
                raise Refused('unknown reader declared Exec command serialization')
            argv = match[2].split()
            if (not argv or any(not re.fullmatch(r'[A-Za-z0-9_./:=+-]+', value) for value in argv)
                    or argv[0] != match[1]):
                raise Refused('unknown reader declared Exec argv')
            records.append({'path': match[1], 'argv': argv, 'ignore_errors': match[3] == 'yes'})
            offset = match.end()
        return records

    @staticmethod
    def static(proof):
        if proof.get('schema') != 2 or 'prestart' not in proof:
            raise Refused('reader native proof lacks qualified static authority')
        return {name: proof[name] for name in ('schema', 'units', 'fragments', 'prestart', 'boot')}

    @staticmethod
    def process(pid):
        result = AuditRuntime.process(pid)
        path = Path('/proc') / str(pid)
        fields = (path / 'stat').read_text().rsplit(') ', 1)[1].split()
        if fields[0] in ('Z', 'X', 'x'):
            raise Refused('reader process is not live')
        status = (path / 'status').read_text()
        result.update(boot=AuditRuntime.boot(), mac=(path / 'attr/current').read_text().strip(),
                      executable_sha256=digest(path / 'exe'),
                      uid=re.search(r'^Uid:\s+(.+)$', status, re.M)[1].split(),
                      gid=re.search(r'^Gid:\s+(.+)$', status, re.M)[1].split())
        return result

    def admit(self, protected=(), qualify=True):
        release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines()
                       if '=' in line)
        if release.get('ID', '').strip('"') != 'ubuntu' or release.get('VERSION_ID', '').strip('"') != '24.04':
            raise Refused('reader pause supports the qualified Ubuntu24 unit lifecycle only')
        service, socket = self.show(self.SERVICE), self.show(self.SOCKET)
        for value, unit, enabled in ((service, self.SERVICE, 'enabled'), (socket, self.SOCKET, 'static')):
            if (value['Id'] != unit or value['ActiveState'] != 'active'
                    or value['UnitFileState'] != enabled or value['DropInPaths']
                    or value['Job'] not in ('', '0')):
                raise Refused('unsupported reader unit state or extra activation')
        if (set(service['Names'].split()) != {'rsyslog.service', 'syslog.service'}
                or socket['Names'].split() != ['syslog.socket']
                or set(service['After'].split()) != {'sysinit.target', 'system.slice', 'syslog.socket',
                                                    'systemd-journald.socket', 'basic.target'}
                or set(socket['After'].split()) != {'-.mount', 'system.slice'}
                or set(service['Requires'].split()) != {'sysinit.target', 'syslog.socket', 'system.slice'}
                or service['TriggeredBy'].split() != [self.SOCKET] or service['Triggers']
                or socket['TriggeredBy'] or socket['Triggers'].split() != [self.SERVICE]
                or set(socket['Requires'].split()) != {'-.mount', 'system.slice'}
                or socket['Listen'] != '/run/systemd/journal/syslog (Datagram)'
                or socket['Accept'] != 'no' or socket['RemoveOnStop'] != 'no'
                or service['KillMode'] != 'control-group' or service['SendSIGKILL'] != 'yes'
                or service['Restart'] != 'on-failure' or service['TimeoutStopUSec'] not in ('1min 30s', '90s')
                or any(value.get(hook) for value in (service, socket)
                       for hook in ('ExecStartPost', 'ExecStop', 'ExecStopPost', 'ExecStopPre', 'ExecCondition', 'ExecReload'))
                or bool(socket.get('ExecStartPre'))
                or any(value.get(key) == 'yes' for value in (service, socket)
                       for key in ('RefuseManualStart', 'RefuseManualStop'))):
            raise Refused('unsupported reader unit/socket dependency graph')
        controls = {self.SERVICE: self.control(service), self.SOCKET: self.control(socket)}
        command = lambda path, argv: {'path': path, 'argv': argv, 'ignore_errors': False}
        if (controls[self.SERVICE]['ExecStart'] != [command('/usr/sbin/rsyslogd', ['/usr/sbin/rsyslogd', '-n', '-iNONE'])]
                or controls[self.SOCKET]['ExecStart']):
            raise Refused('unsupported reader declared start commands')
        prestart = None
        if controls[self.SERVICE]['ExecStartPre']:
            if controls[self.SERVICE]['ExecStartPre'] != [command(ReaderPrestart.HOOK, [ReaderPrestart.HOOK])]:
                raise Refused('unsupported reader declared prestart commands')
            prestart = ReaderPrestart(self.r).inspect(service, protected, qualify=qualify)
        if service['ControlGroup'] != '/system.slice/rsyslog.service':
            raise Refused('reader cgroup escaped qualified service scope')
        process = self.process(int(service['MainPID']))
        if (process['argv'] != ['/usr/sbin/rsyslogd', '-n', '-iNONE']
                or process['exe'] != '/usr/sbin/rsyslogd'
                or process['mac'] != 'rsyslogd (enforce)'):
            raise Refused('unsupported loaded reader executable/config/MAC')
        files = {}
        for value in (service, socket):
            filename = canonical(value['FragmentPath'])
            info = filename.stat()
            if info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022:
                raise Refused('unsafe reader unit fragment')
            files[str(filename)] = digest(filename)
        for policy in (ReaderPrestart.POLICY / 'usr.sbin.rsyslogd', ReaderPrestart.POLICY / 'local/usr.sbin.rsyslogd'):
            if policy.exists() or policy.is_symlink():
                path_shape(policy, 'file')
                if policy.stat().st_uid != 0 or policy.stat().st_mode & 0o022:
                    raise Refused('reader MAC policy has unknown ownership')
                files[str(policy)] = digest(policy)
        return {'schema': 2, 'units': controls, 'prestart': prestart,
                'process': process, 'invocation': service['InvocationID'],
                'cgroup': service['ControlGroup'], 'start_monotonic': service['ExecMainStartTimestampMonotonic'], 'fragments': files,
                'boot': AuditRuntime.boot()}

    def boundary(self, proof):
        self.static(proof)
        if AuditRuntime.boot() != proof['boot']:
            raise Refused('reader lifecycle reboot is not qualified')
        for unit, expected in proof['units'].items():
            if self.control(self.show(unit)) != expected:
                raise Refused('reader unit policy changed during transaction')
        if proof['prestart'] is not None:
            observed = ReaderPrestart(self.r).inspect(self.show(self.SERVICE), proof['prestart']['protected'])
            if observed != proof['prestart']:
                raise Refused('reader prestart execution/input authority changed')
        if any(digest(path) != value for path, value in proof['fragments'].items()):
            raise Refused('reader unit fragment changed during transaction')

    def stop(self, proof, requested=False):
        self.boundary(proof)
        if not requested:
            if self.process(proof['process']['pid']) != proof['process']:
                raise Refused('reader invocation changed before stop')
            self.r.run(['systemctl', 'stop', '--no-block', self.SOCKET, self.SERVICE],
                       timeout=20, operation='request graceful reader unit stop')
        if requested:
            current = self.show(self.SERVICE)
            if current['ActiveState'] == 'active' and current['Job'] in ('', '0'):
                if self.process(int(current['MainPID'])) != proof['process']:
                    raise Refused('reader reactivated with an unknown invocation')
                self.r.run(['systemctl', 'stop', '--no-block', self.SOCKET, self.SERVICE],
                           timeout=20, operation='reconcile recorded reader stop intent')
        deadline = time.monotonic() + 110
        while True:
            service, socket = self.show(self.SERVICE), self.show(self.SOCKET)
            self.boundary(proof)
            old = Path('/proc') / str(proof['process']['pid'])
            if service['ActiveState'] == socket['ActiveState'] == 'inactive':
                if (service['ExecMainStartTimestampMonotonic'] != proof['start_monotonic']
                        or not service['ExecMainExitTimestampMonotonic'].isdigit()
                        or int(service['ExecMainExitTimestampMonotonic']) < int(proof['start_monotonic'])
                        or service['ControlPID'] != '0'
                        or service['InvocationID'] not in ('', proof['invocation'])
                        or service['Job'] not in ('', '0') or socket['Job'] not in ('', '0')
                        or service['Result'] != 'success' or socket['Result'] != 'success'
                        or service['ExecMainCode'] != '1' or service['ExecMainStatus'] != '0'
                        or old.exists() or service['MainPID'] != '0'):
                    raise Refused('reader did not prove a qualified graceful exit')
                cgroup = Path('/sys/fs/cgroup') / proof['cgroup'].lstrip('/')
                if cgroup.exists() and any((node / 'cgroup.procs').read_text().strip()
                                           for node in [cgroup] + list(cgroup.rglob('*'))
                                           if node.is_dir() and (node / 'cgroup.procs').exists()):
                    raise Refused('reader cgroup still has processes')
                # A stale filesystem pathname is permitted, a live kernel
                # activation socket/held socket FD is not.
                if any(line.split()[-1:] == ['/run/systemd/journal/syslog']
                       for line in Path('/proc/net/unix').read_text().splitlines()[1:]):
                    raise Refused('reader activation socket remains held in the kernel')
                return {'graceful': True, 'invocation': proof['invocation'],
                        'exit': [service['ExecMainCode'], service['ExecMainStatus']]}
            if time.monotonic() >= deadline:
                raise Refused('reader stop timed out; no queue save authority')
            time.sleep(0.25)

    def start(self, proof):
        self.boundary(proof)
        # These are exactly the prior-active admitted units; never enable,
        # disable, mask, relabel, kill or rewrite policy.
        self.r.run(['systemctl', 'start', self.SOCKET, self.SERVICE], timeout=110,
                   operation='resume prior active reader units')
        service, socket = self.show(self.SERVICE), self.show(self.SOCKET)
        self.boundary(proof)
        if service['ActiveState'] != 'active' or socket['ActiveState'] != 'active':
            raise Refused('reader prior active units did not resume')
        return self.process(int(service['MainPID']))


READER_TRANSITIONS = {
    'admitted': {'producer-stop-intent', 'producers-stopped', 'final'},
    'producer-stop-intent': {'producers-stopped', 'final'},
    'producers-stopped': {'drained', 'queue-sealed', 'exposure-intent', 'producers-start-intent', 'final'},
    'drained': {'reader-stop-intent'},
    'reader-stop-intent': {'reader-stopped'},
    'reader-stopped': {'queue-sealed', 'exposure-intent', 'final'},
    'queue-sealed': {'reader-stopped', 'cursor-prepare-intent', 'cursor-retire-intent', 'cursor-publish-intent', 'cursor-published', 'exposure-intent', 'producers-start-intent', 'final'},
    'cursor-prepare-intent': {'cursor-prepared', 'reader-stopped', 'queue-sealed'},
    'cursor-prepared': {'cursor-retire-intent', 'cursor-publish-intent', 'reader-stopped', 'queue-sealed'},
    'cursor-retire-intent': {'cursor-retired', 'cursor-publish-intent', 'reader-stopped', 'queue-sealed'},
    'cursor-retired': {'cursor-publish-intent', 'reader-stopped', 'queue-sealed'},
    'cursor-publish-intent': {'cursor-published', 'reader-stopped', 'queue-sealed'},
    'cursor-published': {'exposure-intent', 'producers-start-intent', 'reader-stopped', 'queue-sealed', 'final'},
    'exposure-intent': {'reader-active', 'drained'},
    'reader-active': {'producers-start-intent', 'drained', 'final'},
    'producers-start-intent': {'active', 'drained', 'final'},
    'active': {'drained', 'reader-stopped', 'queue-sealed', 'producers-start-intent', 'final'},
    'final': {'drained', 'reader-stopped', 'queue-sealed', 'producers-start-intent', 'final'},
}
# The reader phases a transaction can still be in while it has done nothing to the reader: no stop was requested
# and no queue, cursor or handoff custody exists. They are exactly the phases READER_TRANSITIONS enters only from
# other such phases (a test derives that set from the graph and compares it with this one): 'drained' is not one,
# it is entered again from the phases after a stop, and the preliminary proof is written before it. Single
# definition, read by Reader.untouched; recovery may adopt a reader invocation that changed only in these phases.
NO_EFFECT_PHASES = frozenset({'admitted', 'producer-stop-intent', 'producers-stopped'})
# The reader phases in which a recovery rerun that finds the cold restore already complete (Reader.restore_completed, kjelly/pilot#577)
# must not retire the cursor or resume the reader again: the reader is already exposed, or past exposure. They are exactly the phases
# reachable from 'reader-active' without passing a phase that stops the reader or seals its queue again; a test derives that set from
# READER_TRANSITIONS and compares it with this one, so a phase added to or rewired in the graph cannot silently join or leave it.
# Single definition, read by Central.reader_before_producers. Every other phase of a completed restore (the cursor-* phases,
# 'exposure-intent', 'queue-sealed') replays the recorded arrangement exactly as the restore itself did.
READER_RESUMED_PHASES = frozenset({'reader-active', 'producers-start-intent', 'active', 'final'})



def preview_tools(value, owner, operation, checker, tools):
    """Authenticate fixed desired delivery code BEFORE loading its validator.

    All execution entry points still explicitly require --preview. This object
    is invocation-only and is never serialized into a transaction or receipt.
    """
    names={'pilot-wazuh-heartbeat','pilot-wazuh-delivery','pilot-siem-relp-check'}
    expected=dict(tools, **{'pilot-wazuh-heartbeat':checker})
    if (not isinstance(value,dict) or set(value)!={'schema','kind','owner','operation','path','identity','tools'}
            or value['schema']!=1 or value['kind']!='WAZUH_PREVIEW_TOOLS'
            or value['owner']!=owner or value['operation']!=operation
            or not re.fullmatch('[a-f0-9]{32}',owner) or not re.fullmatch('[a-f0-9]{32}',operation)
            or set(expected)!=names or value['tools']!=expected
            or any(not re.fullmatch('[a-f0-9]{64}',h) for h in expected.values())):
        raise Refused('preview capability differs from the desired invocation source')
    path=canonical(value['path'])
    if str(path)!=value['path'] or path.parent!=Path('/run') or not re.fullmatch('pilot-wazuh-preview-'+owner+'-'+operation+'-[a-zA-Z0-9_]+',path.name):
        raise Refused('preview assets are outside the fixed transient namespace')
    path_shape(path,'directory')
    for parent in (path,*path.parents):
        info=parent.stat()
        if info.st_uid!=0 or info.st_mode & 0o022:raise Refused('preview source has untrusted ancestry')
    info=path.stat()
    identity=[info.st_dev,info.st_ino,info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode)]
    if identity!=value['identity'] or identity[2:]!=[0,0,0o700]:
        raise Refused('preview source scope identity differs')
    marker=HostWriter().active()
    if marker!={'owner':owner,'component':'central','mode':'apply'}:
        raise Refused('preview assets lack the genuine central writer')
    ScopeLayout.inspect({str(path):'directory'},ROOT,purpose='preview-tools')
    if set(os.listdir(path))!=names:raise Refused('preview source member set differs')
    # Bind all three members before importing any desired source bytes.
    for name in sorted(names):
        file=path/name;path_shape(file,'file');info=file.stat()
        if (info.st_uid!=0 or info.st_gid!=0 or stat.S_IMODE(info.st_mode)!=0o700
                or not 0<info.st_size<=1024*1024 or digest(file)!=expected[name]):
            raise Refused('preview fixed member differs from trusted desired source')
    delivery=path/'pilot-wazuh-delivery'
    fd=os.open(delivery,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd);payload=os.read(fd,1024*1024+1)
        if (hashlib.sha256(payload).hexdigest()!=expected['pilot-wazuh-delivery']
                or ReaderSource.stamp(os.fstat(fd))!=ReaderSource.stamp(before)
                or ReaderSource.stamp(delivery.lstat())!=ReaderSource.stamp(before)):
            raise Refused('preview delivery changed before authenticated code load')
    finally:os.close(fd)
    namespace={'__name__':'_pilot_preview_delivery','__file__':str(delivery)}
    exec(compile(payload,str(delivery),'exec'),namespace)
    try:
        return namespace['PreviewTools'](value,owner,operation)
    except ValueError as exc:
        raise Refused(str(exc)) from exc


# Helper digests an unfinished journal or a retained replay receipt written by an already-deployed pilot may still pin, each mapped
# to the ONE digest the tracked helper has now (kjelly/pilot#502 for the mechanism, kjelly/pilot#593 for its first entry: the preview
# cleanup of pilot-wazuh-delivery refused a host for the size of /proc). Exactly one successor per (helper, digest); never a chain
# (a pinned digest accepts its own successor only, not the successor's successor), never the other direction, and only for the
# helper named. pilot-wazuh-heartbeat and pilot-siem-relp-check have no entry: their bytes stay pinned exactly.
# Single definition: read by helper_pin_accepts (the only judgment of a pin against the bytes that exist) and helper_pin_writable
# (a new journal never pins a superseded digest) and by nothing else; internal/spec/wazuh_journal_pinned_helpers_regression_test.go
# keeps it equal to the tracked sources, and HelperPinGuardTests keeps every comparison of a pin going through that function.
HELPER_SUCCESSORS = {
    ('pilot-wazuh-delivery', '87513f32efdbbde496c518ea34807814b7b5a418d1f800b6f83373c22030a4f0'):
        '715c7702bfb89ba9f07f80571e666fd85fbc00491ca1418ac6eddfe918c6c3f7',
}


def helper_pin_accepts(name, pinned, actual):
    """May a helper whose bytes hash to `actual` stand for the digest `pinned` that a journal or receipt recorded?

    Yes when they are the same 64 lowercase hex digits, or when HELPER_SUCCESSORS declares `actual` the replacement of `pinned` for
    this helper. Anything else, an absent, empty or malformed value included, is no: not a chain, not the reverse, not another helper.
    """
    if not (isinstance(name, str) and isinstance(pinned, str) and isinstance(actual, str)
            and re.fullmatch('[a-f0-9]{64}', pinned) and re.fullmatch('[a-f0-9]{64}', actual)):
        return False
    return actual == pinned or HELPER_SUCCESSORS.get((name, pinned)) == actual


def helper_pin_writable(name, pin):
    """May a journal written now pin `pin` for this helper? Not a digest that HELPER_SUCCESSORS declares replaced."""
    return not (isinstance(pin, str) and (name, pin) in HELPER_SUCCESSORS)


def helper_required(capability, name, pinned):
    """The digest to hand to a preview capability for `name`: its own (desired) one when that stands for `pinned`, else `pinned`.

    The capability compares what it is given with the desired digest it authenticated, exactly. A pin that
    helper_pin_accepts judges replaced by that desired digest is asked for as the desired digest; everything else is passed through
    unchanged, so the capability refuses it with the text it always had.
    """
    desired = capability.value['tools'].get(name)
    return desired if helper_pin_accepts(name, pinned, desired) else pinned


def preview_tool(capability,name,required):
    try:return capability.tool(name,helper_required(capability,name,required))
    except ValueError as exc:raise Refused(str(exc)) from exc

def preview_argv(capability,name,required,*arguments):
    try:return capability.argv(name,helper_required(capability,name,required),*arguments)
    except ValueError as exc:raise Refused(str(exc)) from exc

def container_scope(cgroups, identity):
    """Does this /proc/<pid>/cgroup text place the process in the Docker container whose full id is identity?"""
    return bool(re.search(r'(?:/docker/' + re.escape(identity) + r'(?:/|$)|/docker-' + re.escape(identity) + r'\.scope(?:/|$))', cgroups))


def observer_reads(proc, pid, observers, executable, cgroups, records):
    """May this process hold the source FDs `records` because it is a verified known observer? (kjelly/pilot#559)

    Only the container's init process counts (State.Pid at admission, in the container's cgroup, running the registered
    executable): another process in the same cgroup, such as a `docker exec` shell, is a different pid and stays unowned.
    Every FD it holds must be read-only (not O_PATH either) and on a mount that is read-only in its own mount namespace.
    """
    entry = next((value for value in observers if value['state'] == 'admitted' and value['pid'] == pid), None)
    spec = next((value for value in KNOWN_OBSERVERS if entry and value['name'] == entry['name']), None)
    if not spec or executable != spec['exe'] or not container_scope(cgroups, entry['id']):
        return False
    table = MountTable((Path(proc) / str(pid) / 'mountinfo').read_text())
    for record in records:
        rows = [row for row in table.rows if row['id'] == str(record['mount'])]
        if ((record['flags'] & os.O_ACCMODE) != os.O_RDONLY or record['flags'] & getattr(os, 'O_PATH', 0)
                or len(rows) != 1 or rows[0]['writable']):
            raise Refused('known source observer holds a writable or opaque source FD or one on a writable mount')
    return True


class Reader:
    """Current queue custody. Cursor archives/evidence are never restore input."""
    PROC = Path('/proc')
    SPOOL = Path('/var/spool/rsyslog/pilot-wazuh')
    PROFILE = Path('/etc/rsyslog.d/pilot-wazuh/profile.json')
    CONFIG = Path('/etc/rsyslog.d/31-pilot-wazuh.conf')
    CHECKER = Path('/usr/local/libexec/pilot-wazuh-heartbeat')
    RSYSLOG = Path('/etc/rsyslog.conf')
    # Fields of a reader process this transaction relies on being the admitted executable, account and MAC
    # context: a reader the transaction started (start_reader) and one it adopts (adopt_external_invocation).
    IDENTITY_FIELDS = ('exe', 'argv', 'executable_sha256', 'uid', 'gid', 'mac', 'boot')
    # Journal records only an effect on the reader writes. While none exists and the phase is in NO_EFFECT_PHASES
    # the transaction never touched the reader, so a changed invocation is somebody else's act, not an effect.
    EFFECT_RECORDS = ('exit', 'handoff', 'preliminary', 'resumed_process', 'resume_custody', 'restore_intent',
                      'restore_plan', 'generation', 'generations', 'checkpoints', 'checkpoint_intents')
    # Bound, in seconds, of the wait for an in-flight start, stop or restart of the reader units (a queued job or
    # a transitional state) to finish before recovery judges them. Longer than that is judged as not running.
    SETTLE_WAIT = 30
    # resume_unmodified result: the reader was found stopped before any effect; the stack may be restored but the
    # transaction cannot be completed until the operator starts the reader again.
    STOPPED_OUTSIDE = 'reader-stopped-outside-the-transaction'
    def __init__(self, central, checker_hash='', request=None, ack=False, preview=None):
        self.preview_tools=preview
        self.t, self.r = central, central.r
        self.checker_hash, self.request, self.ack = checker_hash, request or {}, ack
        self.units = ReaderUnits(self.r)

    @classmethod
    def check_tool_destinations(cls):
        folder = Path('/usr/local/libexec')
        path_shape(folder, 'directory', missing=True)
        for parent in (folder, *folder.parents):
            if parent.exists() and (parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022):
                raise Refused('reader control-code directory is writable or foreign')
        for name in ('pilot-wazuh-heartbeat', 'pilot-wazuh-delivery', 'pilot-siem-relp-check'):
            path = folder / name
            if path.exists() or path.is_symlink():
                path_shape(path, 'file')
                if path.stat().st_uid != 0 or path.stat().st_mode & 0o022:
                    raise Refused('reader control-code target has foreign ownership or permissions')
        return {'control_code_scope': True, 'create_directory': not folder.exists()}

    def observe(self, loaded=True):
        # Old journals and fresh unmanaged hosts need no adjacent helper.
        resources = any(path.exists() or path.is_symlink() for path in
                        (self.PROFILE, self.CONFIG, self.SPOOL, self.RSYSLOG))
        if not self.checker_hash:
            if resources:
                raise Refused('configured reader requires the pinned inspection helper')
            return {'schema': 2, 'mode_candidate': 'never', 'files': {}, 'profile': None,
                    'pid': 0, 'resources': [], 'authorization': 'UNVALIDATED_OBSERVATIONS'}
        checker=preview_tool(self.preview_tools,'pilot-wazuh-heartbeat',self.checker_hash) if self.preview_tools else self.CHECKER
        path_shape(checker, 'file')
        info = checker.stat()
        if any(parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022 for parent in checker.parents):
            raise Refused('reader inspection helper has untrusted ancestors')
        if (info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022
                or not helper_pin_accepts('pilot-wazuh-heartbeat', self.checker_hash, digest(checker))):
            raise Refused('reader inspection helper differs from tracked source')
        # A failed or timed-out tool child does NOT latch the preview unsettled:
        # Runner.run reaps its direct child on every path, and a descendant that
        # still names/holds the transient scope is refused by cleanup's own
        # /proc census (PreviewTools.remove), which retains scope and writer.
        arguments=['inspect-reader'] + ([] if loaded else ['--cold'])
        argv=preview_argv(self.preview_tools,'pilot-wazuh-heartbeat',self.checker_hash,*arguments) if self.preview_tools else [checker,*arguments]
        return self.r.json(argv, timeout=40, env=PINNED_HELPER_ENV,
                           operation='inspect effective owned reader baseline')

    def inspect(self, state=None, loaded=True):
        # Discovery has no registry-bound C12 gate: original version skew may
        # legitimately be the baseline being repaired/restored.
        state = state if state is not None else self.t.discover()
        source = self.source(state)
        missing = (source,) if not Path(source).exists() and state.get('phase') == 'recovering' else ()
        layout = ScopeLayout.inspect({source: 'directory'}, self.t.root, missing=missing, purpose='reader-source')
        mounts = MountTable()
        observed = self.observe(loaded=loaded)
        result = ReaderNamespace(source, self.SPOOL, layout, mounts, self.CONFIG).resources(observed)
        if result['mode'] != 'never' and result.get('profile', {}).get('source') not in (source, ''):
            raise Refused('owned reader profile source differs from actual Docker source')
        result['source_proof'] = {'source': source, 'helper': self.checker_hash,
                                  'root_identity': layout['nodes'].get(source, {}).get('scope_identity'),
                                  'physical': [str(value) for value in mounts.project(Path(source))]}
        return result

    def source(self, state):
        """Fresh Docker source authority, independent of profile/request text."""
        ids = self.r.run(['docker', 'ps', '-aq', '--no-trunc', '--filter',
                          'label=com.docker.compose.project=single-node', '--filter',
                          'label=com.docker.compose.service=wazuh.manager'], timeout=30,
                         operation='current reader producer identity').stdout.split()
        if len(ids) == 1:
            container = self.r.json(['docker', 'inspect', ids[0]], timeout=30,
                                    operation='reader actual producer mount')[0]
            labels = container['Config']['Labels']
            if (labels.get('com.docker.compose.project') != 'single-node'
                    or labels.get('com.docker.compose.service') != 'wazuh.manager'):
                raise Refused('reader producer is outside the owned project')
            values = [entry for entry in container['Mounts']
                      if entry['Destination'] == '/var/ossec/logs']
            if len(values) != 1 or values[0]['Type'] != 'volume':
                raise Refused('reader producer lacks one owned logs volume')
            binding = {'name': values[0]['Name'], 'path': values[0]['Source']}
        elif not ids:
            # Containers may be absent only during genuine cold rollback.
            # The private active journal, writer, all backup artifacts and fresh
            # volume/root ownership jointly authorize this narrow fallback.
            owner = state.get('owner')
            active = self.t.owned(owner, ('recovering',))
            writer = HostWriter(self.t.root).active()
            if (active.get('kind') != 'central' or not writer
                    or writer['owner'] != owner or writer['component'] != 'central'
                    or state.get('backup') != active.get('backup')):
                raise Refused('absent reader producer lacks owned recovery authority')
            self.t.validate_restore_scope(active)
            binding = active.get('reader_source_volume')
            if not binding:
                raise Refused('cold journal lacks native logs volume binding')
        else:
            raise Refused('reader producer inventory is ambiguous')
        if (not isinstance(binding, dict) or set(binding) != {'name','path'}
                or not re.fullmatch(r'single-node_[A-Za-z0-9_.-]+', binding['name'])):
            raise Refused('unknown reader source volume binding')
        volume = self.r.json(['docker', 'volume', 'inspect', binding['name']], timeout=30,
                             operation='current reader source volume ownership')[0]
        docker_root = canonical(self.r.run(['docker', 'info', '--format', '{{.DockerRootDir}}'],
                                           timeout=30, operation='current reader Docker data root').stdout.strip())
        expected = docker_root / 'volumes' / binding['name'] / '_data'
        if (volume.get('Driver') != 'local' or volume.get('Options')
                or volume.get('Labels', {}).get('com.docker.compose.project') != 'single-node'
                or canonical(volume['Mountpoint']) != expected
                or canonical(binding['path']) != expected or str(expected) not in state['paths']
                or (state.get('docker_root') and canonical(state['docker_root']) != docker_root)):
            raise Refused('reader source is not the current owned selected volume')
        recorded = state.get('reader_source_volume')
        if recorded and recorded != binding:
            raise Refused('reader source volume changed during the owned operation')
        state['reader_source_volume'] = binding
        return str(expected)


    def source_capability(self, state, source=None):
        source = source or self.source(state)
        missing = ()
        if not Path(source).exists():
            if state.get('phase') != 'recovering' or self.source(state) != str(source):
                raise Refused('absent producer source lacks validated cold recovery authority')
            missing = (str(source),)
        return ReaderSource(source, self.t.root, self.PROC, missing)

    def source_users(self, state, source, reader_pid=None, producers=True, reader_fds=True, observers=()):
        capability = self.source_capability(state, source)
        containers = {entry['container'] for entry in state['images'].values()} if producers else set()
        for process in self.PROC.iterdir():
            if not process.name.isdecimal() or int(process.name) == os.getpid(): continue
            try:
                executable = os.readlink(process / 'exe'); pid = int(process.name)
                if Path(executable.removesuffix(' (deleted)')).name == 'rsyslogd' and pid != reader_pid:
                    raise Refused('unknown additional native reader invocation')
                cgroups = (process / 'cgroup').read_text()
                container = any(container_scope(cgroups, identity) for identity in containers if re.fullmatch('[a-f0-9]{64}', identity))
                # Classify container ownership BEFORE FD admission: the orphan
                # gate must know whether this is a selected-stack producer.
                records = capability.fds(pid, reader=pid == reader_pid,
                                         producer=container and pid != reader_pid)
                if (records and not (reader_fds and pid == reader_pid) and not container
                        and not observer_reads(self.PROC, pid, observers, executable, cgroups, records)):
                    raise Refused('unowned process retains a Wazuh producer source FD')
            except (FileNotFoundError, ProcessLookupError):
                if reader_pid and int(process.name) == reader_pid:
                    raise Refused('native reader disappeared during source exclusion')
                continue

    def fds(self, pid, source, drained=False):
        if drained:
            raise Refused('kernel FD positions cannot grant logical drain authority')
        # Caller boundary has freshly bound this path to the actual Docker
        # volume; this shared capability never accepts a profile path instead.
        return ReaderSource(source, self.t.root, self.PROC).fds(pid)

    def cursor(self, item, pid=0, eof=False, frozen=None, retry=False):
        value = self.use(item)
        deadline = time.monotonic() + (30 if retry else 0)
        while True:
            try:
                capability = self.source_capability(item, value['source'])
                if capability.current is None:
                    raise Refused('current native input has no closed source group')
                records = capability.fds(pid) if pid else []
                required = {(entry['device'], entry['inode']) for entry in records}
                if pid and capability.current not in required:
                    raise Refused('native reader has no classified current input FD')
                required.add(capability.current)
                if frozen is not None:
                    required.update(tuple(map(int, key.split(':'))) for key in frozen)
                data = ReaderData(self.SPOOL)
                try:
                    if data.stamp != value['spool_identity']:
                        raise Refused('native cursor spool identity changed')
                    result = NativeCursor.read(data, capability, required, eof=eof, frozen=frozen)
                    expected = value['generation']['new'] if value.get('generation') else value.get('cursor_identity')
                    if result['namespace'] != expected:
                        raise Refused('native cursor current generation differs')
                finally:
                    data.close()
                # Refresh namespace after coherent file reads too. Appends are
                # allowed only in admission; frozen proof is exact thereafter.
                after = self.source_capability(item, value['source'])
                if frozen is not None:
                    keys = {tuple(map(int, key.split(':'))) for key in frozen}
                    if after.frozen(keys) != frozen:
                        raise Refused('frozen producer source changed during cursor proof')
                result['watch'] = [{'device': entry['device'], 'inode': entry['inode']} for entry in records]
                return result
            except (Refused, FileNotFoundError, ProcessLookupError):
                if time.monotonic() >= deadline: raise
                time.sleep(0.05)

    def qualify(self, baseline, mode, admission=False, preview=False):
        """Qualify the native rsyslog build that governs this reader's retained data.

        ``mode`` is the reader state being qualified and is deliberately mandatory. Only a reader
        with retained data (disabled with a kept cursor or queue) or an enabled one has an identity:
        a never-configured reader or a disabled one without retained data keeps nothing the engine
        governs, so its ordinary enable and migration paths stay unqualified (the old exact-build
        gate also refused every other build before the reader was ever enabled).

        ``admission`` runs the full qualification once, when the transaction is admitted: series and
        package integrity (RsyslogBuild), and, unless ``preview`` (a check run changes nothing and
        must not start a daemon), the behavior probe (RsyslogProbe). Every later boundary and both
        recovery entries call this without ``admission``: they recompute only the cheap identity and
        the caller compares it with the recorded one (RsyslogBuild.same), so a build that changed
        during the transaction is refused. For an enabled reader the live process is also compared
        with the on-disk imfile.so; a disabled or never-configured reader has no owned input loaded,
        so its rsyslogd legitimately maps no imfile.so (native run 19cfe69b, R2c/R2d).
        """
        if mode not in ('disabled', 'enabled'):
            raise Refused('unknown reader baseline mode')
        action = baseline.get('action', {})
        if baseline['profile']['transport'] != RsyslogBuild.TRANSPORT or action.get('queue.diskqueuetype') is not None:
            raise Refused('actual native reader queue engine has not been qualified')
        build = RsyslogBuild(self.r)
        if admission:
            build.static()
        identity = build.identity()
        if mode == 'enabled' and baseline['pid']:
            module = canonical(RsyslogBuild.IMFILE)
            info = module.stat()
            maps = (self.PROC / str(baseline['pid']) / 'maps').read_text().splitlines()
            entries = [line.split() for line in maps if str(module) in line]
            device = format(os.major(info.st_dev), '02x') + ':' + format(os.minor(info.st_dev), '02x')
            if not entries or any(len(entry) != 6 or entry[3] != device
                                  or entry[4] != str(info.st_ino) or entry[5] != str(module)
                                  for entry in entries):
                raise Refused('loaded imfile module differs from qualified on-disk identity')
        if admission and not preview:
            RsyslogProbe(self.r).run()
        return identity

    def admit(self, state, preview=False):
        observed = self.inspect(state)
        mode = observed['mode']
        if mode not in ('never', 'disabled', 'enabled'):
            raise Refused('unknown reader baseline mode')
        if self.request.get('selected'):
            requested_enabled = self.request.get('enabled')
            if type(requested_enabled) is not bool:
                raise Refused('unknown desired forwarding request')
            actual_enabled = mode == 'enabled'
            if requested_enabled != actual_enabled:
                raise Refused('mixed forwarding/profile and version transition refused')
            if mode != 'never':
                profile = observed['profile']
                if self.request.get('transport') != profile['transport']:
                    raise Refused('mixed forwarding transport and version transition refused')
                if actual_enabled:
                    action = observed['action']
                    if str(self.request.get('port')) != action.get('port'):
                        raise Refused('mixed receiver port and version transition refused')
                    hostlines = Path('/etc/hosts').read_text().splitlines()
                    addresses = [line.split('#', 1)[0].split()[0] for line in hostlines
                                 if 'siem-log-server' in line.split('#', 1)[0].split()[1:]]
                    try:
                        pinned = [str(ipaddress.ip_address(value)) for value in addresses]
                        desired = str(ipaddress.ip_address(self.request['address']))
                    except (ValueError, KeyError, TypeError) as exc:
                        raise Refused('unknown numeric receiver address binding') from exc
                    if pinned != [desired]:
                        raise Refused('mixed receiver address and version transition refused')
                    if profile['transport'] == 'relp':
                        tls = Path('/etc/rsyslog.d/pilot-relp-wazuh-sender')
                        expected = self.request.get('tls', {})
                        for name in ('ca.pem', 'cert.pem', 'key.pem'):
                            if digest(canonical(tls / name)) != expected.get(name):
                                raise Refused('mixed TLS material and version transition refused')
                        if observed['action'].get('tls.permittedpeer') != self.request.get('peer'):
                            raise Refused('mixed TLS peer and version transition refused')
        # checker_sha256 and request.tools pin helper bytes into the journal. Heartbeat and relp-check bytes may not change; a delivery
        # change needs a HELPER_SUCCESSORS entry (internal/spec/wazuh_journal_pinned_helpers_regression_test.go, kjelly/pilot#502,
        # #593). A journal written now pins what is deployed now, never a digest that table declares replaced.
        tools = self.request.get('tools')
        pins = dict(tools if isinstance(tools, dict) else {}, **{'pilot-wazuh-heartbeat': self.checker_hash})
        if not all(helper_pin_writable(name, pin) for name, pin in pins.items()):
            raise Refused('new reader journal cannot pin a superseded helper digest')
        result = {'schema': 1, 'protocol': 2, 'source_epoch': uuid.uuid4().hex,
                  'mode': mode, 'phase': 'admitted', 'cycle': 0,
                  'generation': None, 'checkpoints': [], 'checker_sha256': self.checker_hash,
                  'baseline': observed, 'ack': self.ack, 'request': self.request,
                  'source': observed['source_proof']['source']}
        if mode == 'enabled':
            result['data_epoch'] = result['source_epoch']
        if mode == 'never':
            source = result['source']
            self.source_users(state, source, observed['pid'] or None, reader_fds=False, observers=state.get('observers', ()))
            if observed['pid'] and (self.fds(observed['pid'], source)
                    or any(fnmatch.fnmatchcase(str(Path(source) / 'alerts/alerts.json'), entry.get('file', ''))
                           for entry in observed.get('imfile_inputs', []))):
                raise Refused('unowned Wazuh runtime reader cannot be treated as absent')
            if self.SPOOL.exists():
                raise Refused('retained Wazuh data cannot be classified as never configured')
            return result
        source = result['source']
        self.source_users(state, source, observed['pid'] or None, reader_fds=mode == 'enabled', observers=state.get('observers', ()))
        if observed['profile']['source'] not in (source, ''):
            raise Refused('owned reader profile source differs from the actual volume')
        if self.SPOOL.exists():
            restore_sources(dict({path: 'directory' for path in state['paths']}, **{str(self.SPOOL): 'directory'}), self.t.root)
            ScopeLayout.inspect({str(self.SPOOL): 'directory'}, self.t.root, purpose='reader-spool')
            data = ReaderData(self.SPOOL)
            try:
                # Live admission is namespace-only. File data may still change.
                native_user, native_group = pwd.getpwnam('syslog'), grp.getgrnam('syslog')
                if data.stamp[3:] != [native_user.pw_uid, native_group.gr_gid, 0o700]:
                    raise Refused('managed reader spool is not private native syslog data')
                result['spool_identity'] = data.stamp
                result['cursor_present'] = 'state' in os.listdir(data.fd)
                result['cursor_identity'] = data.identity(os.stat('state', dir_fd=data.fd, follow_symlinks=False)) if result['cursor_present'] else None
                if result['cursor_present']:
                    with data.directory() as cursor:
                        data.layout(cursor)
                data.layout(data.fd, queue=True)
                names = os.listdir(data.fd)
                if mode == 'enabled' and any(name.endswith(('.da-engine', '.segq')) for name in names):
                    raise Refused('actual reader queue uses an unqualified file engine')
                if any(name.startswith('wazuh_alerts') and not re.fullmatch(
                        r'wazuh_alerts(?:\.[0-9]+|\.qi|\.da-engine)?', name) for name in names):
                    raise Refused('unknown actual native queue file engine')
                result['queue_present'] = any(name.startswith('wazuh_alerts') for name in names)
            finally:
                data.close()
        else:
            result.update(spool_identity=None, cursor_present=False, queue_present=False, cursor_identity=None)
        if mode == 'disabled':
            if result['cursor_present'] or result['queue_present']:
                result['engine'] = self.qualify(observed, mode, admission=True, preview=preview)
                if any(name.endswith(('.da-engine', '.segq')) for name in names):
                    raise Refused('retained disabled queue uses an unqualified engine')
            if self.fds(observed['pid'], source):
                raise Refused('disabled Wazuh reader still holds source FDs')
            if (result['cursor_present'] or result['queue_present']) and not self.ack and not preview:
                raise Refused('disabled retained reader recovery requires replay acknowledgement')
            return result
        if not self.ack and not preview:
            raise Refused('configured version upgrade requires rsyslog downtime and replay acknowledgement')
        result['engine'] = self.qualify(observed, mode, admission=True, preview=preview)
        if not result.get('spool_identity') or not result.get('cursor_present'):
            raise Refused('enabled native input lacks a qualified nonempty cursor baseline')
        native = self.cursor(dict(state, reader=result), pid=observed['pid'], retry=True)
        if any(not group['complete'] for group in native['groups'].values()):
            raise Refused('incomplete native input baseline is not qualified before downtime')
        result['units'] = self.units.admit(protected=[*state['paths'], str(ROOT), str(self.SPOOL)])
        self.verify_tools()
        self.local('current effective local C11 baseline')
        return result

    def verify_tools(self):
        # The journal's request.tools pins these helpers by sha256, judged only by helper_pin_accepts (HELPER_SUCCESSORS declares the
        # one delivery digest an older journal may still pin): see internal/spec/wazuh_journal_pinned_helpers_regression_test.go (kjelly/pilot#502, #593)
        tools = self.request.get('tools', {})
        for name in ('pilot-wazuh-delivery', 'pilot-siem-relp-check'):
            path = preview_tool(self.preview_tools,name,tools.get(name)) if self.preview_tools else Path('/usr/local/libexec') / name
            path_shape(path, 'file')
            if path.stat().st_uid != 0 or path.stat().st_mode & 0o022 or not helper_pin_accepts(name, tools.get(name), digest(path)):
                raise Refused('reader proof tool differs from tracked source')

    def local(self, operation):
        argv=['/usr/local/libexec/pilot-wazuh-delivery','local']
        if self.preview_tools:
            argv=preview_argv(self.preview_tools,'pilot-wazuh-delivery',self.request.get('tools',{}).get('pilot-wazuh-delivery'),
                  'local','--preview-tools-json',json.dumps(self.preview_tools.value,sort_keys=True))
        self.r.run(argv,timeout=50,env=PINNED_HELPER_ENV,operation=operation)

    def use(self, item):
        value = item['reader']
        if value.get('schema') != 1 or value.get('phase') not in READER_PHASES:
            raise Refused('unknown durable reader phase')
        self.checker_hash = value['checker_sha256']
        self.request = value['request']
        return value

    def write(self, item, phase):
        if phase not in READER_PHASES:
            raise Refused('invalid reader phase transition')
        value = self.use(item)
        if phase != value['phase'] and phase not in READER_TRANSITIONS[value['phase']]:
            reentry = (value.get('mode'), value['phase'], phase) in (
                ('disabled', 'producers-start-intent', 'queue-sealed'),
                ('enabled', 'exposure-intent', 'reader-stopped'))
            if not reentry:
                raise Refused('reader phase cannot grant this next effect')
            active = self.t.owned(item.get('owner'), ('recovering',))
            marker = HostWriter(self.t.root).active()
            if (not marker or marker['owner'] != active['owner'] or marker['component'] != 'central'
                    or active.get('reader', {}).get('mode') != value['mode']
                    or active.get('reader', {}).get('phase') != value['phase']):
                raise Refused('reader reentry lacks the matching durable recovery context')
            # Only pause writes these edges: after qualified StopProof for the
            # enabled branch, or after producer/FD exclusion and a fresh,
            # durable CURRENT seal for the disabled branch. No new effect
            # authority is inferred from an in-memory phase/proof flag.
        value['phase'] = phase
        if phase.startswith('cursor-') and value.get('generation'):
            value['generation']['phase'] = phase
        if value.get('generation'):
            value.setdefault('generations', {})[value['generation']['id']] = copy.deepcopy(value['generation'])
        self.t.write(item, item['phase'])

    def boundary(self, item, running=False):
        value = self.use(item)
        if value['mode'] == 'never':
            current = self.inspect(item, loaded=running)
            if current['mode'] != 'never':
                raise Refused('reader appeared during version-only transaction')
            return
        current = self.inspect(item, loaded=running)
        baseline = value['baseline']
        # inspect-reader runtime checks require an active reader. Cold boundary
        # checks immutable physical config/profile hashes without invoking it.
        for path, checksum in baseline['files'].items():
            if digest(canonical(path)) != checksum:
                raise Refused('reader include/config boundary changed')
        if digest(canonical(self.PROFILE)) != baseline['profile_sha256']:
            raise Refused('reader profile boundary changed')
        if current and (current['mode'] != value['mode'] or current['files'] != baseline['files']):
            raise Refused('reader runtime boundary differs from admitted baseline')
        if value['mode'] == 'enabled':
            self.units.boundary(value['units'])
        if value.get('engine'):
            software = current if current else dict(baseline, pid=0)
            if not RsyslogBuild.same(value['engine'], self.qualify(software, value['mode'])):
                raise Refused('native reader software/engine changed before an effect')


    @staticmethod
    def proof_hash(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

    def context(self, item):
        active = self.t.owned(item.get('owner'))
        marker = HostWriter(self.t.root).active()
        if (not marker or marker['owner'] != active['owner'] or marker['component'] != 'central'
                or marker['mode'] not in ('apply', 'recover') or item.get('backup') != active.get('backup')):
            raise Refused('reader proof lacks genuine journal/writer ownership')
        value = self.use(item)
        if value['mode'] == 'enabled' and (value.get('protocol') != 2
                or not re.fullmatch('[a-f0-9]{32}', value.get('source_epoch', ''))):
            raise Refused('old reader journal lacks logical handoff protocol')
        return active, value

    def input_binding(self, value):
        return self.proof_hash({'profile':value['baseline']['profile_sha256'],
                               'files':value['baseline']['files'],
                               'input':value['baseline']['input_profile'], 'engine':value['engine'],
                               'checker':value['checker_sha256'],
                               'static_units':ReaderUnits.static(value['units'])})

    def stopped(self, value):
        service, socket = self.units.show(ReaderUnits.SERVICE), self.units.show(ReaderUnits.SOCKET)
        if service['ActiveState'] != 'inactive' or socket['ActiveState'] != 'inactive':
            raise Refused('reader cold authority requires the original stopped invocation')
        return self.units.stop(value['units'], requested=True)

    def seal_current(self, item):
        value = self.use(item)
        if not value.get('spool_identity'):
            return {'cursor_identity':None, 'cursor':{}, 'checkpoint':None}
        ScopeLayout.inspect({str(self.SPOOL): 'directory'}, self.t.root, purpose='reader-spool')
        data = ReaderData(self.SPOOL)
        try:
            if data.stamp != value['spool_identity']:
                raise Refused('reader spool identity changed')
            cursor_identity, cursor_files = None, {}
            if 'state' in os.listdir(data.fd):
                with data.directory() as cursor:
                    cursor_identity = data.identity(os.fstat(cursor))
                    cursor_files = data.files(cursor)
            cycle = value['cycle'] + 1
            destination = Path(item['backup']) / ('reader-queue-evidence-' + uuid.uuid4().hex)
            value.setdefault('checkpoint_intents', []).append({'cycle':cycle, 'evidence':str(destination)})
            self.t.write(item, item['phase'])
            if destination.exists(): raise Refused('reader evidence name already exists')
            private_dir(destination)
            queue = data.queue(destination)
            checkpoint = {'cycle':cycle, 'kind':'CURRENT_EVIDENCE_ONLY', 'queue':queue, 'evidence':str(destination)}
            value['cycle'] = cycle; value['checkpoints'].append(checkpoint)
            return {'cursor_identity':cursor_identity, 'cursor':cursor_files, 'checkpoint':checkpoint}
        finally:
            data.close()

    def cursor_custody(self, value, authority, generation=False):
        ReaderData.custody(self.SPOOL, value['spool_identity'], checkpoint=authority['checkpoint'], cold=True)
        data = ReaderData(self.SPOOL)
        try:
            gen = value.get('generation')
            if generation and gen and gen.get('data_epoch') == value.get('data_epoch'):
                # Cursor preparation/reconciliation already has durable intents.
                # It cannot be replaced or reset here. An exposed but never
                # actually activated generation still must be exactly empty.
                names = set(os.listdir(data.fd))
                def identity(name):
                    return data.identity(os.stat(name, dir_fd=data.fd, follow_symlinks=False)) if name in names else None
                current, prepared, retired = (identity(name) for name in ('state', gen['prepared'], gen['retired']))
                if 'new' not in gen:
                    # A durable prepare intent grants only the same existing
                    # cursor plus a private EMPTY creation at its unique name.
                    # It does not grant adoption of an unknown data generation.
                    if (gen.get('phase') != 'cursor-prepare-intent' or current != gen.get('old')
                            or retired is not None):
                        raise Refused('unfinished cursor creation lost its original arrangement')
                    if prepared is not None:
                        fd = os.open(gen['prepared'], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=data.fd)
                        try:
                            info = os.fstat(fd)
                            if (os.listdir(fd) or info.st_uid not in (os.geteuid(),data.stamp[3])
                                    or stat.S_IMODE(info.st_mode) != 0o700 or info.st_nlink != 2):
                                raise Refused('unknown unfinished prepared cursor')
                        finally: os.close(fd)
                    with data.directory() as directory:
                        if data.files(directory) != authority['cursor']:
                            raise Refused('retained original cursor changed')
                else:
                    arrangements = ((gen.get('old'), gen['new'], None),
                                    (None, gen['new'], gen.get('old')),
                                    (gen['new'], None, gen.get('old')))
                    if (current,prepared,retired) not in arrangements:
                        raise Refused('restore intent cursor arrangement is foreign')
                    for name, observed in (('state',current), (gen['prepared'],prepared), (gen['retired'],retired)):
                        if observed is None: continue
                        with data.directory(name) as directory:
                            files = data.files(directory)
                            if observed == gen.get('old'):
                                if files != authority['cursor']: raise Refused('retained original cursor changed')
                            elif files:
                                raise Refused('new cursor generation changed before qualified activation')
            else:
                with data.directory() as cursor:
                    if data.identity(os.fstat(cursor)) != authority['cursor_identity'] or data.files(cursor) != authority['cursor']:
                        raise Refused('CURRENT native cursor changed before cold authority')
        finally:
            data.close()

    def certificate(self, item):
        active, value = self.context(item)
        proof = value.get('handoff')
        durable = active.get('reader', {}).get('handoff')
        if (not isinstance(proof, dict) or proof != durable or proof.get('schema') != 1
                or proof.get('kind') != 'NATIVE_INPUT_HANDOFF' or proof.get('owner') != item['owner']
                or proof.get('binding') != self.input_binding(value) or proof.get('cycle') != value['cycle']
                or proof.get('epoch') != value.get('preliminary', {}).get('epoch')
                or proof.get('cycle') != proof['checkpoint']['cycle']
                or proof.get('stop') != value.get('exit') or not proof['stop'].get('graceful')):
            raise Refused('cold effect lacks a durable native handoff certificate')
        return value, proof

    def cold_ready(self, item):
        value = self.use(item)
        if value['mode'] != 'enabled':
            self.unchanged_queue(item)
            return
        value, proof = self.certificate(item)
        self.stopped(value)
        self.source_users(item, value['source'], producers=False, reader_fds=False)
        self.cursor_custody(value, proof, generation=bool(value.get('restore_intent')))
        intent = value.get('restore_intent')
        if intent:
            active = self.t.owned(item['owner'])
            if (active.get('reader', {}).get('restore_intent') != intent
                    or intent.get('schema') != 1 or intent.get('kind') != 'SOURCE_RESTORE_INTENT'
                    or intent.get('owner') != item['owner'] or intent.get('certificate') != self.proof_hash(proof)
                    or intent.get('source_data_epoch') != proof['epoch']
                    or intent.get('restore_epoch') != value.get('restore_plan', {}).get('epoch')
                    or value.get('data_epoch') != (intent['restore_epoch'] if intent.get('state') == 'restored' else proof['epoch'])):
                raise Refused('source restore intent differs from its durable handoff')
            # Source may already be absent/replaced by our recorded restoration.
            # Never bind its old cursor to a new inode on this replay path.
            return
        if proof['source_epoch'] != value['source_epoch'] or proof['epoch'] != value.get('data_epoch'):
            raise Refused('handoff no longer describes this source epoch')
        self.cursor(item, eof=True, frozen=proof['source'])

    def restore_intent(self, item):
        value = self.use(item)
        self.cold_ready(item)
        if value['mode'] != 'enabled': return
        if value.get('restore_intent'): return
        proof = value['handoff']
        value['restore_intent'] = {'schema':1, 'kind':'SOURCE_RESTORE_INTENT', 'owner':item['owner'],
            'certificate':self.proof_hash(proof), 'source_epoch':proof['source_epoch'],
            'source_data_epoch':proof['epoch'], 'restore_epoch':value['restore_plan']['epoch'],
            'state':'prepared', 'exposed':False}
        self.t.write(item, item['phase'])

    def restore_plan(self, item):
        value = self.use(item)
        previous = value.get('restore_intent')
        if previous:
            try:
                self.cold_ready(item)
                return True  # Prior stopped/custody proof permits partial replay.
            except Refused:
                if self.units.show(ReaderUnits.SERVICE)['ActiveState'] != 'active':
                    raise  # Do not adopt a different, unexpectedly exited reader.
                value.setdefault('restore_history', []).append(previous)
                value.pop('restore_intent')
        generation = (value.get('generation') or {}).get('id')
        plan = value.get('restore_plan')
        if not plan or plan.get('generation') != generation or plan.get('source_epoch') != value.get('source_epoch'):
            plan = {'epoch':uuid.uuid4().hex, 'generation':generation, 'source_epoch':value.get('source_epoch')}
            value['restore_plan'] = plan
        # Intent for the post-restore epoch is durable BEFORE the certificate.
        # The current source/data epoch does not change until physical replay;
        # restore_intent explicitly binds both epochs to that certificate.
        self.t.write(item, item['phase'])
        return False

    def restored(self, item):
        value = self.use(item)
        if value['mode'] == 'enabled':
            self.cold_ready(item)
            value['restore_intent']['state'] = 'restored'
            value['source_epoch'] = value['restore_intent']['restore_epoch']
        value['data_epoch'] = value['restore_plan']['epoch']
        self.t.write(item, item['phase'])

    @staticmethod
    def restore_completed(item):
        """Does the durable journal prove that the cold restore of this recovery already completed? (kjelly/pilot#577)

        `restored` is the one writer of the proof: when the physical restore is done it makes the data epoch the epoch of the
        restore plan, and in the enabled mode it marks the restore intent `restored`, in a single journal write. A restore
        that was interrupted, or that has not started, leaves the data epoch at the epoch of the data the transaction began
        with. The decision reads only those facts: never the reader phase, which a completed restore can be in any of, and
        never a restore plan that is merely present (a plan is written before the restore). A journal without a reader
        (written before the reader custody existed) proves nothing and is restored again, as it always was.
        This is the one definition: the recovery dispatch of Central.rollback is the only reader. A rerun that finds it true
        must not stop, remove or restore anything again, because what was written to the restored data since would be lost.
        """
        value = item.get('reader')
        if not isinstance(value, dict):
            return False
        plan = value.get('restore_plan')
        epoch = plan.get('epoch') if isinstance(plan, dict) else None
        if not isinstance(epoch, str) or not epoch or value.get('data_epoch') != epoch:
            return False
        if value.get('mode') == 'enabled':
            intent = value.get('restore_intent')
            return isinstance(intent, dict) and intent.get('state') == 'restored'
        return True

    def readmit_units(self, item, value):
        """Fresh native proof of the running reader, bound to the static policy admitted for this transaction.

        The one place that re-admits a running reader: the first reader boundary (pause) and recovery that adopts
        an invocation which changed before any reader effect (adopt_external_invocation) both read it.
        """
        proof = self.units.admit(protected=[*item['paths'], str(ROOT), str(self.SPOOL)], qualify=False)
        if ReaderUnits.static(proof) != ReaderUnits.static(value['units']):
            raise Refused('recovery reader differs from the admitted native policy')
        return proof

    def pause(self, item, restoring=False):
        value = self.use(item)
        if value['mode'] == 'never':
            self.boundary(item)
            self.source_users(item, value['source'], value['baseline']['pid'] or None, producers=False, reader_fds=False)
            return
        self.boundary(item)
        current_pid = int(self.units.show(ReaderUnits.SERVICE)['MainPID']) if value['mode'] == 'enabled' else value['baseline']['pid']
        self.source_users(item, value['source'], current_pid or None, producers=False, reader_fds=value['mode'] == 'enabled')
        if value['mode'] == 'enabled':
            state = self.units.show(ReaderUnits.SERVICE)
            if state['ActiveState'] == 'active':
                process = self.units.process(int(state['MainPID']))
                expected = value.get('resumed_process', value['units']['process'])
                if process != expected and value['phase'] != 'exposure-intent':
                    raise Refused('reader invocation changed outside a recorded exposure')
                proof = self.readmit_units(item, value)
                value['units'] = proof
                self.context(item)
                first = self.cursor(item, pid=process['pid'], retry=True)
                frozen = first['groups']
                logical = self.cursor(item, pid=process['pid'], eof=True, frozen=frozen, retry=True)
                recorded_stop = value['phase'] == 'reader-stop-intent'
                previous = value.get('preliminary') if recorded_stop else None
                if recorded_stop and (not previous or previous.get('source') != frozen or previous.get('source_epoch') != value['source_epoch'] or previous.get('epoch') != value['data_epoch']):
                    raise Refused('recorded stop intent lacks its unchanged logical source barrier')
                value['preliminary'] = {'schema':1, 'kind':'LOGICAL_PRELIMINARY_ONLY', 'owner':item['owner'],
                    'epoch':previous['epoch'] if previous else value['data_epoch'], 'source_epoch':value['source_epoch'],
                    'source':frozen, 'logical':logical, 'binding':self.input_binding(value)}
                self.t.write(item, item['phase'])
                if not recorded_stop:
                    self.write(item, 'drained'); self.write(item, 'reader-stop-intent')
                value['exit'] = self.units.stop(proof, requested=recorded_stop)
            elif state['ActiveState'] == 'inactive' and value['phase'] in ('reader-stop-intent','reader-stopped','queue-sealed','exposure-intent'):
                self.context(item)
                value['exit'] = self.stopped(value)
            else:
                raise Refused('reader stop has unknown or unfinished native state')
            preliminary = value.get('preliminary')
            if (not preliminary or preliminary.get('schema') != 1 or preliminary.get('kind') != 'LOGICAL_PRELIMINARY_ONLY'
                    or preliminary.get('owner') != item['owner'] or preliminary.get('source_epoch') != value['source_epoch']
                    or preliminary.get('epoch') != value.get('data_epoch')
                    or preliminary.get('binding') != self.input_binding(value)):
                raise Refused('stopped reader lacks its native preliminary source proof')
            self.write(item, 'reader-stopped')
            self.source_users(item, value['source'], producers=False, reader_fds=False)
            # Mandatory final native logical proof AFTER genuine StopProof.
            logical = self.cursor(item, eof=True, frozen=preliminary['source'])
            sealed = self.seal_current(item)
            again = self.cursor(item, eof=True, frozen=preliminary['source'])
            if logical != again:
                raise Refused('native cursor changed across the complete cold seal')
            value['handoff'] = dict(sealed, schema=1, kind='NATIVE_INPUT_HANDOFF', owner=item['owner'],
                cycle=value['cycle'], epoch=preliminary['epoch'], source_epoch=value['source_epoch'],
                source=preliminary['source'], logical=logical, stop=value['exit'], binding=self.input_binding(value))
            self.t.write(item, item['phase'])
            self.write(item, 'queue-sealed')
            self.cold_ready(item)
            return
        self.source_users(item, value['source'], current_pid or None, producers=False, reader_fds=False)
        if not value.get('spool_identity'): return
        self.seal_current(item)
        self.write(item, 'queue-sealed')

    def resume_same_epoch(self, item):
        active, value = self.context(item)
        if value.get('restore_intent'):
            raise Refused('resume-only cannot cross an existing source restore intent')
        preliminary = value.get('preliminary')
        if (not preliminary or preliminary.get('owner') != item['owner']
                or preliminary.get('source_epoch') != value.get('source_epoch')
                or preliminary.get('epoch') != value.get('data_epoch')
                    or preliminary.get('binding') != self.input_binding(value)):
            raise Refused('same-epoch resume lacks its original frozen source proof')
        self.boundary(item)
        value['exit'] = self.stopped(value)
        self.write(item, 'reader-stopped')
        self.source_users(item, value['source'], producers=False, reader_fds=False)
        logical = self.cursor(item, frozen=preliminary['source'])
        sealed = self.seal_current(item)
        if logical != self.cursor(item, frozen=preliminary['source']):
            raise Refused('resume-only native cursor changed across cold custody')
        authority = dict(sealed, schema=1, kind='SAME_EPOCH_RESUME_ONLY', owner=item['owner'],
                         source_epoch=value['source_epoch'], source=preliminary['source'],
                         logical=logical, stop=value['exit'], binding=self.input_binding(value), exposed=False)
        value['resume_custody'] = authority
        self.t.write(item, item['phase'])
        durable = self.t.owned(item['owner'])['reader'].get('resume_custody')
        if durable != authority:
            raise Refused('resume-only custody was not durably published')
        self.cursor_custody(value, authority)
        self.cursor(item, frozen=authority['source'])
        authority['exposed'] = True
        self.write(item, 'exposure-intent')
        self.start_reader(item)

    def resume_unmodified(self, item):
        """Cancel without restore/reset; malformed stopped state retains owner."""
        value = self.use(item)
        if value['mode'] != 'enabled': return
        state, socket = self.units.show(ReaderUnits.SERVICE), self.units.show(ReaderUnits.SOCKET)
        expected = value.get('resumed_process', value['units']['process'])
        if (state['ActiveState'] == socket['ActiveState'] == 'active'
                and state['Job'] in ('', '0') and socket['Job'] in ('', '0')
                and self.units.process(int(state['MainPID'])) == expected):
            self.boundary(item, running=True)
            if value['phase'] != 'reader-stop-intent':
                return
            # A still-active SAME stop intent must be reconciled once; it is
            # not the stopped/failed-witness cancellation case below. Never
            # rewind to drained or infer a cold certificate from active=true.
            try:
                self.pause(item)
            except Refused:
                self.resume_same_epoch(item)
            else:
                self.resume(item)
            return
        if self.untouched(value):
            # Nothing was ever done to the reader, so the stop/handoff proofs below cannot exist and are not
            # the question: the reader is either running a new invocation (adopt it) or not running (see below).
            return self.adopt_external_invocation(item)
        try:
            self.cold_ready(item)
        except Refused:
            self.resume_same_epoch(item)
        else:
            self.resume(item)

    def untouched(self, value):
        """Whether this transaction has not acted on the reader (phase and records, see NO_EFFECT_PHASES)."""
        return (value['mode'] == 'enabled' and value['phase'] in NO_EFFECT_PHASES and not value.get('cycle')
                and not any(value.get(key) for key in self.EFFECT_RECORDS))

    def settled(self):
        """Both reader units once no start, stop or restart is in flight (bounded by SETTLE_WAIT)."""
        deadline = time.monotonic() + self.SETTLE_WAIT
        while True:
            units = self.units.show(ReaderUnits.SERVICE), self.units.show(ReaderUnits.SOCKET)
            if all(unit['Job'] in ('', '0') and unit['ActiveState'] not in AuditRuntime.TRANSITIONAL_STATES
                   for unit in units) or time.monotonic() >= deadline:
                return units
            time.sleep(0.25)

    @staticmethod
    def invocation(proof):
        return {'pid': proof['process']['pid'], 'start': proof['process']['start'],
                'invocation': proof['invocation'], 'start_monotonic': proof['start_monotonic']}

    def adopt_external_invocation(self, item):
        """Cancel a transaction that never touched the reader, whatever happened to the reader meanwhile.

        Unlike every later phase this needs no stop proof, handoff certificate or frozen source: there is no
        stop to prove and the reader's queue and cursor were never sealed or moved. A reader that somebody
        restarted keeps reading the same source from its own state, so the new invocation is adopted once it is
        again the admitted native policy (same static units, executable and MAC) and the engine boundary holds;
        it is never stopped or started here. A reader that is not running is not adopted and not started by
        this transaction (it did not stop it, nobody authorized it to start it): the caller restores the
        producers and then refuses, and the operator starts the reader and recovers again.
        """
        value = self.use(item)
        self.context(item)
        service, socket = self.settled()
        if (service['ActiveState'] != 'active' or socket['ActiveState'] != 'active'
                or service['Job'] not in ('', '0') or socket['Job'] not in ('', '0')):
            return self.STOPPED_OUTSIDE
        recorded = value['units']
        process = self.units.process(int(service['MainPID']))
        if process != recorded['process']:
            proof = self.readmit_units(item, value)
            if proof['process'] != process:
                raise Refused('reader invocation changed during re-admission')
            for field in self.IDENTITY_FIELDS:
                if process.get(field) != recorded['process'].get(field):
                    raise Refused('adopted reader differs from admitted executable/privileges/MAC')
            value['units'] = proof
            value.setdefault('external_invocations', []).append(
                {'phase': value['phase'], 'previous': self.invocation(recorded), 'current': self.invocation(proof)})
            self.t.write(item, item['phase'])
        self.boundary(item, running=True)

    def unchanged_queue(self, item):
        value = self.use(item)
        if value['mode'] == 'never' or not value.get('spool_identity'):
            return
        if not value['checkpoints']:
            raise Refused('cold restore lacks CURRENT queue authority')
        ReaderData.custody(self.SPOOL, value['spool_identity'],
                           checkpoint=value['checkpoints'][-1], cold=True)

    def retire_cursor(self, item):
        value = self.use(item)
        self.cold_ready(item)
        if value['mode'] == 'never' or not value.get('spool_identity'):
            return
        self.boundary(item)
        self.unchanged_queue(item)
        if not value.get('cursor_present') and not value.get('queue_present'):
            return
        data = ReaderData(self.SPOOL)
        try:
            generation = value.get('generation')
            if not generation or generation.get('data_epoch') != value.get('data_epoch'):
                old = os.stat('state', dir_fd=data.fd, follow_symlinks=False) if 'state' in os.listdir(data.fd) else None
                epoch = uuid.uuid4().hex
                generation = {'id': epoch, 'data_epoch': value['data_epoch'],
                              'old': data.identity(old) if old else None,
                              'prepared': '.state-prepared-' + epoch,
                              'retired': '.state-retired-' + epoch, 'exposed': False}
                if value.get('generation'):
                    previous = value['generation']
                    value.setdefault('generations', {})[previous['id']] = copy.deepcopy(previous)
                value['generation'] = generation
                self.write(item, 'cursor-prepare-intent')
            if 'new' not in generation:
                # The creation intent grants only an empty, private directory
                # at one unique name. It never grants replacement of unknown
                # content, another owner, a linked object or a mount.
                old = os.stat('state', dir_fd=data.fd, follow_symlinks=False) if 'state' in os.listdir(data.fd) else None
                if (data.identity(old) if old else None) != generation['old']:
                    raise Refused('cursor changed before generation preparation')
                if old:
                    with data.directory() as cursor:
                        captured = data.files(cursor)
                        if generation.get('sealed_cursor') not in (None, captured):
                            raise Refused('cursor changed while its archive was prepared')
                        generation['sealed_cursor'] = captured
                        if not generation.get('archive'):
                            archive = Path(item['backup']) / ('reader-cursor-' + uuid.uuid4().hex + '.tar')
                            generation.setdefault('archive_intents', []).append(str(archive))
                            self.t.write(item, item['phase'])
                            with tarfile.open(archive, 'x') as output:
                                for name, node in captured.items():
                                    with data.file(name, cursor) as (fd, info):
                                        entry = tarfile.TarInfo(name)
                                        entry.size, entry.uid, entry.gid = info.st_size, info.st_uid, info.st_gid
                                        entry.mode, entry.mtime = stat.S_IMODE(info.st_mode), info.st_mtime
                                        with os.fdopen(os.dup(fd), 'rb') as stream:
                                            output.addfile(entry, stream)
                            os.chmod(archive, 0o600)
                            sync_file(archive)
                            generation['archive'] = {'path': str(archive), 'sha256': digest(archive)}
                            self.t.write(item, item['phase'])
                        private_file(generation['archive']['path'], item['backup'])
                        if digest(generation['archive']['path']) != generation['archive']['sha256']:
                            raise Refused('retained cursor archive changed')
                name = generation['prepared']
                if name not in os.listdir(data.fd):
                    os.mkdir(name, mode=0o700, dir_fd=data.fd)
                    os.fsync(data.fd)
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=data.fd)
                try:
                    info = os.fstat(fd)
                    if (os.listdir(fd) or info.st_uid not in (os.geteuid(), data.stamp[3])
                            or stat.S_IMODE(info.st_mode) != 0o700 or info.st_nlink != 2):
                        raise Refused('unknown prepared cursor object; refusing adoption')
                    os.fchown(fd, data.stamp[3], data.stamp[4])
                    os.fchmod(fd, 0o700)
                    os.fsync(fd)
                    generation['new'] = data.identity(os.fstat(fd))
                finally:
                    os.close(fd)
                os.fsync(data.fd)
                self.write(item, 'cursor-prepared')
            if generation.get('archive'):
                private_file(generation['archive']['path'], item['backup'])
                if digest(generation['archive']['path']) != generation['archive']['sha256']:
                    raise Refused('retained cursor archive changed before retirement')
            self.reconcile_cursor(item, data, generation)
        finally:
            data.close()

    def reconcile_cursor(self, item, data, generation):
        if generation.get('exposed'):
            if 'state' not in os.listdir(data.fd) or data.identity(
                    os.stat('state', dir_fd=data.fd, follow_symlinks=False)) != generation['new']:
                raise Refused('exposed reader generation changed; refusing reset')
            return
        names = os.listdir(data.fd)
        identify = lambda name: data.identity(os.stat(name, dir_fd=data.fd, follow_symlinks=False)) if name in names else None
        old, prepared, retired = identify('state'), identify(generation['prepared']), identify(generation['retired'])
        if old == generation.get('old') and prepared == generation.get('new') and retired is None:
            self.write(item, 'cursor-retire-intent')
            if old is not None:
                os.rename('state', generation['retired'], src_dir_fd=data.fd, dst_dir_fd=data.fd)
                os.fsync(data.fd)
            self.write(item, 'cursor-retired')
            old, retired = None, generation.get('old')
        if old is None and prepared == generation.get('new') and retired == generation.get('old'):
            self.write(item, 'cursor-publish-intent')
            os.rename(generation['prepared'], 'state', src_dir_fd=data.fd, dst_dir_fd=data.fd)
            os.fsync(data.fd)
            self.write(item, 'cursor-published')
        elif old != generation.get('new') or prepared is not None or retired != generation.get('old'):
            raise Refused('cursor generation arrangement is unknown; preserving all objects')
        else:
            if generation.get('phase') not in ('cursor-publish-intent', 'cursor-published'):
                raise Refused('published cursor lacks its prior durable publication intent')
            self.write(item, 'cursor-published')
        data.namespace()

    def resume(self, item):
        value = self.use(item)
        if value['mode'] != 'enabled':
            self.boundary(item)
            return
        self.boundary(item)
        self.cold_ready(item)
        self.unchanged_queue(item)
        if value.get('restore_intent'):
            value['restore_intent']['exposed'] = True
        if value.get('generation'):
            data = ReaderData(self.SPOOL)
            try:
                self.reconcile_cursor(item, data, value['generation'])
            finally:
                data.close()
            value['generation']['exposed'] = True
        self.write(item, 'exposure-intent')
        self.start_reader(item)

    def start_reader(self, item):
        value = self.use(item)
        value['resumed_process'] = self.units.start(value['units'])
        expected, current = value['units']['process'], value['resumed_process']
        for field in self.IDENTITY_FIELDS:
            if current.get(field) != expected.get(field):
                raise Refused('resumed reader differs from admitted executable/privileges/MAC')
        self.write(item, 'reader-active')
        self.boundary(item, running=True)
        self.r.run(['runuser', '-u', 'syslog', '--', 'test', '-r',
                    str(Path(value['source']) / 'alerts/alerts.json')], timeout=15,
                   operation='restored reader source access')
        deadline = time.monotonic() + 20
        while True:
            capability = self.source_capability(item, value['source'])
            records = capability.fds(value['resumed_process']['pid'])
            if capability.current is not None and capability.current in {(entry['device'],entry['inode']) for entry in records}:
                break
            if time.monotonic() >= deadline:
                raise Refused('resumed native reader does not watch the current restored input')
            time.sleep(0.25)

    def final(self, item):
        value = self.use(item)
        if value.get('spool_identity'):
            data = ReaderData(self.SPOOL)
            try:
                expected = value['generation']['new'] if value.get('generation') else value.get('cursor_identity')
                actual = data.identity(os.stat('state', dir_fd=data.fd, follow_symlinks=False)) if 'state' in os.listdir(data.fd) else None
                if data.stamp != value['spool_identity'] or actual != expected:
                    raise Refused('reader final generation or spool identity differs')
            finally:
                data.close()
        self.boundary(item, running=value['mode'] == 'enabled')
        if value['mode'] == 'enabled':
            self.verify_tools()
            self.local('final effective local C11')
        if (value['mode'] == 'disabled' and value.get('data_epoch') and value.get('spool_identity')
                and (value.get('cursor_present') or value.get('queue_present'))):
            ReplayReceipt(self.t).publish(item)
        self.write(item, 'final')


class ReplayReceipt:
    """Local replay ACK/custody record, never a remote delivery certificate."""
    def __init__(self, central, preview=None):
        self.preview_tools=preview
        self.t, self.r = central, central.r
        self.path = central.root / 'reader-replay-pending.json'

    def inspect(self):
        if not self.path.exists() and not self.path.is_symlink():
            return None
        private_file(self.path, self.t.root)
        value = json.loads(self.path.read_text())
        if value.get('schema') != 1 or value.get('kind') != 'LOCAL_REPLAY_ACK':
            raise Refused('unknown local replay receipt')
        return value

    def publish(self, item):
        reader = item['reader']
        self.t.reader.inspect(item, loaded=False)
        ReaderData.custody(Reader.SPOOL, reader['spool_identity'], reader['generation'],
                           reader['checkpoints'][-1] if reader['checkpoints'] else None, cold=True)
        value = {'schema': 1, 'kind': 'LOCAL_REPLAY_ACK', 'central_owner': item['owner'],
                 'source': reader['source'], 'profile_sha256': reader['baseline']['profile_sha256'],
                 'spool_identity': reader['spool_identity'], 'generation': reader['generation'],
                 'checkpoint': reader['checkpoints'][-1] if reader['checkpoints'] else None,
                 'status': 'pending', 'attempt': None, 'ever_exposed': False, 'attempts': [],
                 'checker_sha256': reader['checker_sha256'],
                 'tools': reader['request'].get('tools', {})}
        existing = self.inspect()
        if existing and existing.get('generation') == value['generation']:
            # Publication cannot erase prior exposure within this generation.
            if 'ever_exposed' not in existing:
                raise Refused('unknown replay exposure provenance')
            value['ever_exposed'] = existing['ever_exposed']
            value['attempts'] = existing.get('attempts', [])
            value['attempt'] = existing.get('attempt')
        if existing and existing['central_owner'] != item['owner']:
            # A new disabled restore must explicitly carry forward the prior
            # receipt, never discard unacknowledged custody.
            if item.get('previous_reader_receipt') != existing:
                raise Refused('unknown earlier replay receipt prevents finalization')
            value['previous'] = digest(self.path)
        atomic_json(self.path, value)

    def custody(self, value, native=True):
        if type(value.get('ever_exposed')) is not bool:
            raise Refused('unknown replay exposure provenance')
        proof = Reader(self.t, value.get('checker_sha256', ''),
                       {'tools': value.get('tools', {})}, preview=self.preview_tools)
        if self.preview_tools:proof.verify_tools()
        observed = proof.inspect(loaded=native)
        if observed['source_proof']['source'] != value['source']:
            raise Refused('pending replay actual Docker source changed')
        ReaderData.custody(Reader.SPOOL, value['spool_identity'], value['generation'],
                           value['checkpoint'], cold=not value['ever_exposed'])
        if value['ever_exposed']:
            if (observed.get('mode') not in ('enabled', 'disabled')
                    or observed.get('profile', {}).get('source') != value['source']):
                raise Refused('exposed replay lost its native profile provenance')
            proof.verify_tools()

    def operation(self, owner, operation, action, ack=False, preview=False):
        if self.preview_tools and (not preview or action!='admit'):
            raise Refused('transient tool context is preview admission only')
        if not re.fullmatch('[a-f0-9]{32}', operation):
            raise Refused('invalid local replay invocation identity')
        with self.t.lock(owner=owner):
            self.t.idle()
            value = self.inspect()
            if self.preview_tools and value:
                retained=dict(value.get('tools',{}), **{'pilot-wazuh-heartbeat':value.get('checker_sha256','')})
                for name in sorted(self.preview_tools.NAMES):preview_tool(self.preview_tools,name,retained.get(name))
            if not value:
                if action == 'verify':
                    self.r.run(['/usr/local/libexec/pilot-wazuh-delivery', 'local'], timeout=50, env=PINNED_HELPER_ENV,
                               operation='selected precommit local C11')
                return {'pending': False}
            if action == 'admit':
                if not ack:
                    raise Refused('pending replay requires a new explicit acknowledgement before enable')
                current_hash = digest(canonical(Reader.PROFILE))
                if current_hash != value['profile_sha256']:
                    prior = value.get('attempt') or {}
                    current = json.loads(Reader.PROFILE.read_text())
                    permitted = (prior.get('verified_profile_sha256') == current_hash
                                 or value.get('ever_exposed') is True)
                    if (not permitted or current.get('enabled') is not True
                            or current.get('source') != value['source']):
                        raise Refused('pending replay profile changed outside its recorded enable attempt')
                    proof=Reader(self.t, request={'tools':value.get('tools',{})},preview=self.preview_tools)
                    proof.verify_tools()
                    proof.local('reconcile previous local replay enable attempt')
                self.custody(value)
                if preview:
                    return {'pending': True, 'planned': True}
                if value.get('attempt'):
                    attempts = value.get('attempts', [])
                    if len(attempts) >= 256:
                        raise Refused('replay attempt history exceeds supported bound')
                    value['attempts'] = attempts + [value['attempt']]
                value['attempt'] = {'owner': owner, 'operation': operation, 'exposed': False}
            else:
                if (value.get('attempt') or {}).get('owner') != owner or (value.get('attempt') or {}).get('operation') != operation:
                    raise Refused('replay receipt operation owner mismatch')
                if value['attempt'].get('failed') and action in ('expose', 'verify', 'complete'):
                    raise Refused('failed local enable requires a fresh acknowledged invocation')
                if action == 'expose':
                    # Native loaded-profile admission occurred before selected
                    # configuration writes. Here the new config may correctly
                    # await activation; queue/generation/source custody must
                    # still hold before any reader can consume it.
                    self.custody(value, native=False)
                    value['ever_exposed'] = True
                    value['attempt']['exposed'] = True
                elif action == 'failed':
                    value['attempt']['failed'] = True
                elif action == 'verify':
                    self.custody(value)
                    proof = Reader(self.t, request={'tools': value.get('tools', {})}, preview=self.preview_tools)
                    proof.verify_tools()
                    proof.local('committed local replay enable convergence')
                    value['attempt']['verified_profile_sha256'] = digest(canonical(Reader.PROFILE))
                elif action == 'complete':
                    if (not value['attempt'].get('verified_profile_sha256')
                            or digest(canonical(Reader.PROFILE)) != value['attempt']['verified_profile_sha256']):
                        raise Refused('local replay enable has not passed its precommit native proof')
                    self.custody(value)
                    value['status'] = 'locally_acknowledged'
                    history = self.t.root / ('reader-replay-ack-' + operation + '.json')
                    if history.exists():
                        private_file(history, self.t.root)
                        if json.loads(history.read_text()) != value:
                            raise Refused('replay acknowledgement history would be overwritten')
                    else:
                        atomic_json(history, value)
                    durable_unlink(self.path)
                    return {'pending': False, 'local_acknowledged': True, 'remote_delivery_certified': False}
                else:
                    raise Refused('unknown local replay operation')
            atomic_json(self.path, value)
            return {'pending': True, 'operation': operation}

class KnownObservers:
    """Registered read-only readers of the Wazuh logs volume (KNOWN_OBSERVERS) that a central transaction stops and restarts (kjelly/pilot#559).

    Admission only reads. The journal records an observer's journey in item['observers'] (admitted | not-running -> stop-intent ->
    stopped -> resumed | replaced): intent is durable before the stop, and a finished transaction removes its journal only after
    resume() has put the SAME container back. Anything that does not match the registered identity is refused, never trusted.
    """
    PENDING = ('stop-intent', 'stopped')
    START_WAIT = 30

    def __init__(self, runner, proc):
        self.r, self.proc, self.seen = runner, Path(proc), {}

    @staticmethod
    def overlaps(left, right):
        left, right = Path(os.path.realpath(left)), Path(os.path.realpath(right))
        return left == right or left in right.parents or right in left.parents

    def find(self, name):
        return self.r.run(['docker', 'ps', '-aq', '--no-trunc', '--filter', 'name=^/?' + name + '$'], timeout=30,
                          operation='known source observer lookup').stdout.split()

    def exists(self, identity):
        return identity in self.r.run(['docker', 'ps', '-aq', '--no-trunc', '--filter', 'id=' + identity], timeout=30,
                                      operation='known source observer lookup').stdout.split()

    def inspect(self, identity):
        document = self.r.json(['docker', 'inspect', identity], timeout=30, operation='known source observer inspect')[0]
        try:
            return {'id': document['Id'], 'name': document['Name'], 'image': document['Image'], 'configured': document['Config']['Image'],
                    'privileged': document['HostConfig']['Privileged'], 'running': document['State']['Running'],
                    'pid': document['State']['Pid'], 'started': document['State']['StartedAt'],
                    'mounts': sorted((m['Type'], m['Source'], m['Destination'], m['RW'], m['Mode']) for m in document['Mounts'])}
        except (KeyError, TypeError) as exc:
            raise Refused('known source observer inspect result is not understood') from exc

    def verify(self, spec, view, paths, source):
        """False: this container does not touch the stack (not an observer, ignored). True: it is the registered read-only observer.

        A same-named container that touches the stack's paths and differs in any way from the registered shape is refused.
        """
        touching = [mount for mount in view['mounts'] if any(self.overlaps(mount[1], path) for path in paths)]
        if not touching:
            return False
        image = view['configured'].split('@', 1)[0]
        head, _, last = image.rpartition('/')
        repository = (head + '/' if head else '') + last.split(':', 1)[0]
        logs = str(canonical(source()))
        if (view['name'] != '/' + spec['name'] or not re.fullmatch('[a-f0-9]{64}', view['id']) or repository != spec['repository']
                or view['privileged'] is not False or len(touching) != 1 or touching[0][0] != 'bind' or touching[0][3] is not False
                or 'ro' not in str(touching[0][4]).split(',') or not touching[0][1] == touching[0][2] == logs):
            raise Refused('known source observer does not match its registered identity')
        return True

    def admit(self, state, source):
        entries = []
        for spec in KNOWN_OBSERVERS:
            found = self.find(spec['name'])
            if len(found) > 1:
                raise Refused('known source observer name is ambiguous')
            if not found:
                continue
            view = self.inspect(found[0])
            if view['id'] != found[0] or not self.verify(spec, view, state['paths'], source):
                continue
            self.seen[spec['name']] = view
            entries.append({'name': spec['name'], 'id': view['id'], 'image': view['image'], 'started_at': view['started'],
                            'source': str(canonical(source())), 'pid': view['pid'],
                            'state': 'admitted' if view['running'] else 'not-running'})
        return entries

    def recheck(self, entries):
        for entry in entries:
            if self.inspect(entry['id']) != self.seen[entry['name']]:
                raise Refused('known source observer changed during source exclusion')

    def registered(self, entry):
        return next(spec for spec in KNOWN_OBSERVERS if spec['name'] == entry['name'])

    def stop(self, item):
        """Stop every observer this transaction owns that is running (idempotent: a rollback or a recovery stops it again)."""
        for entry in item.get('observers', ()):
            if entry['state'] not in self.PENDING or not self.exists(entry['id']):
                continue  # a vanished container holds nothing; finish() decides whether that may be accepted
            view = self.inspect(entry['id'])
            if (not self.verify(self.registered(entry), view, item['paths'], lambda: entry['source'])
                    or view['image'] != entry['image']):
                raise Refused('known source observer changed since it was admitted')
            if view['running']:
                self.r.run(['docker', 'stop', '--time', '30', entry['id']], timeout=90, operation='stop known source observer')
                if self.inspect(entry['id'])['running']:
                    raise Refused('known source observer did not stop')
            entry['state'] = 'stopped'

    def attached(self, pid, destination):
        """Does the running container see the source directory that exists NOW? (A restore replaces it: a container kept running sees the old one.)"""
        try:
            seen, host = os.stat(self.proc / str(pid) / 'root' / destination.lstrip('/')), os.stat(destination)
        except OSError:
            return False
        return (seen.st_dev, seen.st_ino) == (host.st_dev, host.st_ino)

    def resume(self, item, save):
        """Put every observer this transaction stopped back, once: the same container, started only if it is not running."""
        for entry in item.get('observers', ()):
            if entry['state'] not in self.PENDING:
                continue
            spec = self.registered(entry)
            if self.exists(entry['id']):
                view = self.inspect(entry['id'])
                if not self.verify(spec, view, item['paths'], lambda: entry['source']) or view['image'] != entry['image']:
                    raise Refused('known source observer stopped by this transaction is missing or replaced; journal retained')
            else:
                # Somebody recreated it (a log-shipping apply): accepted only when it is the one registered container, running and
                # already attached to the source as it is now, never started or stopped here.
                found = self.find(spec['name'])
                view = self.inspect(found[0]) if len(found) == 1 else None
                if (not view or not self.verify(spec, view, item['paths'], lambda: entry['source']) or not view['running']
                        or not self.attached(view['pid'], entry['source'])):
                    raise Refused('known source observer stopped by this transaction is missing or replaced; journal retained')
                entry.update(state='replaced', replaced=entry['id'], id=view['id'])
                save()
                continue
            if not view['running']:
                self.r.run(['docker', 'start', entry['id']], timeout=60, operation='start known source observer')
                deadline = time.monotonic() + self.START_WAIT
                while not (view['running'] and view['pid'] > 0):
                    if time.monotonic() >= deadline:
                        raise Refused('known source observer did not start; journal retained')
                    time.sleep(0.5)
                    view = self.inspect(entry['id'])
            if not self.attached(view['pid'], entry['source']):
                raise Refused('known source observer is attached to a stale source; journal retained')
            entry['state'] = 'resumed'
            save()


class Central(Transaction):
    def __init__(self, managed_root=Path('/opt/pilot/wazuh-docker'), **kwargs):
        super().__init__('central', **kwargs)
        # Internal filesystem seam for discovery tests; the CLI never exposes
        # this setting and always enforces the production pilot-owned root.
        self.managed_root = Path(managed_root)
        self.reader = self.make_reader()

    def make_reader(self, checker_hash='', request=None, ack=False):
        return Reader(self, checker_hash, request, ack)

    def finish(self, item, phase):
        """Write the terminal phase, put back every known source observer this transaction stopped, then drop the journal.

        The ONLY place an observer is restarted: commit, rollback and both recovery entries all end here. A restart that fails
        keeps the journal (and so the host writer) and the transaction is reported as failed even though its stack outcome stands.
        """
        self.write(item, phase)
        if item.get('observers'):
            try:
                KnownObservers(self.r, self.reader.PROC).resume(item, lambda: self.write(item, phase))
            except Exception as failure:
                if phase == 'committed':
                    raise ObserverRestartFailed('central upgrade committed but a known source observer it stopped did not restart; journal retained') from failure
                raise ObserverRestartFailed('central upgrade failed and was recovered, but a known source observer it stopped did not restart; journal retained') from failure
        durable_unlink(self.path)

    def project_directory(self, directory):
        directory = canonical(directory)
        try:
            relative = directory.relative_to(canonical(self.managed_root))
        except ValueError as exc:
            raise Refused('active Compose directory is outside the pilot-owned single-node layout') from exc
        if not re.fullmatch(r'wazuh-docker-4\.14\.[0-9]+/single-node', str(relative)):
            raise Refused('active Compose directory is outside the pilot-owned single-node layout')
        return directory

    def image_provenance(self, image, repository, release):
        identities = image.get('RepoDigests') or []
        valid = re.compile(re.escape(repository) + r'@sha256:[a-f0-9]{64}$')
        if any(valid.fullmatch(value) for value in identities):
            return identities
        # docker load may restore an authenticated saved image's ID without
        # its RepoDigests. Trust only exact IDs durably recorded from official
        # digests before our own upgrade, never a mutable local tag alone.
        filename = self.root / 'image-provenance.json'
        if filename.is_symlink() or not filename.is_file():
            raise Refused('central image lacks official immutable release provenance')
        info = filename.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise Refused('unsafe retained image provenance')
        record = json.loads(filename.read_text()).get(image['Id'], {})
        if (record.get('repository') != repository or record.get('version') != release
                or not any(valid.fullmatch(value) for value in record.get('digests', []))):
            raise Refused('loaded central image does not match retained immutable provenance')
        return record['digests']

    def retain_images(self, item):
        filename = self.root / 'image-provenance.json'
        if filename.is_symlink():
            raise Refused('unsafe retained image provenance')
        records = json.loads(filename.read_text()) if filename.exists() else {}
        for service, image in item['images'].items():
            records[image['id']] = {'repository': 'wazuh/' + service.replace('.', '-'),
                                    'version': item['version'], 'digests': image['digests']}
        atomic_json(filename, records)
        archive = Path(item['backup']) / 'old-images.tar'
        self.r.run(['docker', 'image', 'save', '--output', archive,
                    *sorted({image['id'] for image in item['images'].values()})], timeout=1800,
                   operation='retain exact old image artifacts')
        self.r.run(['tar', '-tf', archive], timeout=300)
        checksum = digest(archive)
        sync_file(archive)
        item['image_archive'] = {'path': str(archive), 'sha256': checksum}
        self.write(item, item['phase'])

    def observe_manager(self):
        # This atomic read cannot observe a temporary upgraded manager that a
        # central transaction may still roll back. Supported transitions only
        # move forward, so a bound to this committed version remains safe.
        with self.lock(reader=True):
            self.idle()
            text = self.r.run(['docker', 'exec', 'single-node-wazuh.manager-1',
                               '/var/ossec/bin/wazuh-control', 'info'], timeout=30, operation='committed manager version').stdout
            values = re.findall(r'^WAZUH_VERSION="v?(4\.14\.[0-9]+)"$', text, re.M)
            if len(values) != 1:
                raise Refused('unknown committed manager version')
            version(values[0])
            return {'version': values[0]}

    def verify_agent(self, identifier, name, expected):
        if not re.fullmatch('[0-9]+', identifier) or not name or '\n' in name:
            raise Refused('invalid exact agent identity')
        version(expected)
        with self.lock(reader=True):
            self.idle()
            text = self.r.run(['docker', 'exec', 'single-node-wazuh.manager-1',
                               '/var/ossec/bin/agent_control', '-i', identifier], timeout=30).stdout
            if (re.findall(r'^\s*Agent ID:\s*([0-9]+)\s*$', text, re.M) != [identifier]
                    or re.findall(r'^\s*Agent Name:\s*(\S+)\s*$', text, re.M) != [name]
                    or re.findall(r'^\s*Status:\s*(\S+)\s*$', text, re.M) != ['Active']
                    or re.findall(r'^\s*Client version:\s*Wazuh v(4\.14\.[0-9]+)\s*$', text, re.M) != [expected]):
                raise Refused('manager has not observed the exact active agent identity and version')
            return {'pass': True}

    def verify(self, canary=False, owner=None):
        if canary and not owner:
            raise Refused('canary requires host-wide central writer ownership')
        with self.lock(owner=owner, reader=not canary):
            self.idle()
            state = self.discover()
            if not state:
                raise Refused('central stack is absent')
            self.check_agents(state['version'])
            result = {'pass': True, 'version': state['version']}
            if canary:
                result['canary'] = self.canary()
            return result

    def discover(self):
        self.r.run(['docker', 'info'], timeout=30)
        docker_root = canonical(self.r.run(['docker', 'info', '--format', '{{.DockerRootDir}}'], timeout=30).stdout.strip())
        ids = self.r.run(['docker', 'ps', '-aq', '--no-trunc', '--filter',
                         'label=com.docker.compose.project=single-node'], timeout=30).stdout.split()
        if not ids:
            return None
        raw = self.r.json(['docker', 'inspect', *ids], timeout=30)
        found = {}
        for container in raw:
            labels = container['Config'].get('Labels', {})
            service = labels.get('com.docker.compose.service')
            if service not in SERVICES or service in found:
                raise Refused('unexpected or duplicate Compose service')
            if not container['State']['Running']:
                raise Refused('existing central component is not running')
            found[service] = container
        if set(found) != set(SERVICES):
            raise Refused('partial Wazuh central stack')
        directories = {c['Config']['Labels'].get('com.docker.compose.project.working_dir') for c in raw}
        files = {c['Config']['Labels'].get('com.docker.compose.project.config_files') for c in raw}
        if len(directories) != 1 or len(files) != 1:
            raise Refused('inconsistent Compose provenance')
        directory = Path(directories.pop() or '')
        compose = files.pop() or ''
        if not directory.is_absolute() or ',' in compose or Path(compose).resolve().parent != directory.resolve():
            raise Refused('unsupported Compose location or multiple configuration files')
        if directory.is_symlink() or not Path(compose).is_file():
            raise Refused('missing or unsafe active Compose file')
        directory = canonical(directory)
        canonical(compose)
        if Path(compose).stat().st_nlink != 1:
            raise Refused('active Compose file has an outside hardlink alias')
        self.project_directory(directory)
        images = {}
        paths = {str(directory.resolve())}
        volume_names = set()
        for service, container in found.items():
            image = self.r.json(['docker', 'image', 'inspect', container['Image']], timeout=30)[0]
            repo = 'wazuh/' + service.replace('.', '-')
            expected = re.fullmatch(re.escape(repo) + r':(4\.14\.[0-9]+)', container['Config']['Image'])
            if not expected:
                raise Refused('central image lacks official immutable release provenance')
            identities = self.image_provenance(image, repo, expected[1])
            if not isinstance(image.get('Size'), int) or image['Size'] <= 0:
                raise Refused('unknown old image size for backup capacity')
            images[service] = {'id': image['Id'], 'version': expected[1],
                               'digests': identities, 'container': container['Id'], 'size': image['Size'],
                               'config_hash': container['Config']['Labels'].get('com.docker.compose.config-hash')}
            for mount in container['Mounts']:
                source = Path(mount['Source'])
                if mount['Type'] == 'volume':
                    volume = self.r.json(['docker', 'volume', 'inspect', mount['Name']], timeout=30)[0]
                    if volume.get('Driver') != 'local' or volume.get('Options') or volume.get('Labels', {}).get('com.docker.compose.project') != 'single-node':
                        raise Refused('unowned or non-local persistent volume')
                    expected = docker_root / 'volumes' / mount['Name'] / '_data'
                    if (not re.fullmatch(r'single-node_[A-Za-z0-9_.-]+', mount['Name'])
                            or canonical(source) != canonical(volume['Mountpoint'])
                            or canonical(source) != expected):
                        raise Refused('persistent volume source or Docker ownership mismatch')
                    volume_names.add(mount['Name'])
                    paths.add(str(source))
                elif mount['Type'] == 'bind':
                    if not source.resolve().is_relative_to(directory.resolve()):
                        raise Refused('bind mount outside managed Compose directory')
                else:
                    raise Refused('unsupported persistent mount type')
        releases = {value['version'] for value in images.values()}
        if len(releases) != 1:
            raise Refused('central components have mixed Wazuh releases')
        release = releases.pop()
        restore_sources({path: 'directory' for path in paths}, self.root)
        for name in volume_names:
            consumers = self.r.run(['docker', 'ps', '-aq', '--no-trunc', '--filter', 'volume=' + name], timeout=30).stdout.split()
            if not consumers or not set(consumers).issubset(set(ids)):
                raise Refused('persistent volume has consumers outside the selected stack')
        self.health(release, images)
        return {'directory': str(directory), 'compose': compose, 'images': images,
                'version': release, 'paths': sorted(paths), 'volumes': sorted(volume_names),
                'docker_root': str(docker_root), 'compose_sha256': digest(compose)}

    def check_agents(self, target, baseline=None):
        """Every registered agent must be at or below the manager release.

        baseline is for recovery only: the registry captured at admission. An agent in it is judged exactly as always. An agent
        that registered after the capture is only READ (the transaction does not own the registry: an agent can enroll while the
        stack is down or being restored, kjelly/pilot#576): its release when it reports one this coordinator can compare, None
        when it does not (never connected, pre-4.14), and it is never a refusal here; recovery_outcome judges what it reports.
        """
        registry = {}
        listing = self.r.run(['docker', 'exec', 'single-node-wazuh.manager-1',
                              '/var/ossec/bin/agent_control', '-l'], timeout=30).stdout
        identifiers = re.findall(r'^\s+ID: ([0-9]+),', listing, re.M)
        if not identifiers or len(identifiers) != len(set(identifiers)):
            raise Refused('unknown or ambiguous manager agent registry')
        for identifier in identifiers:
            if int(identifier) == 0:
                continue
            text = self.r.run(['docker', 'exec', 'single-node-wazuh.manager-1',
                               '/var/ossec/bin/agent_control', '-i', identifier], timeout=30).stdout
            ids = re.findall(r'^\s*Agent ID:\s*([0-9]+)\s*$', text, re.M)
            releases = re.findall(r'^\s*Client version:\s*Wazuh v(4\.14\.[0-9]+)\s*$', text, re.M)
            # Only the registry's own numeric id (bounded) names the offender: a registered agent
            # that never connected (Client version: (null)) or reports a pre-4.14 release blocks
            # until it is removed from the manager (manage_agents -r), by design (fail closed).
            later = baseline is not None and identifier not in baseline
            if ids != [identifier] or len(releases) != 1:
                if later:
                    registry[identifier] = None
                    continue
                raise Refused('unknown retained agent version in manager registry (agent ID ' + identifier[:9] + ')')
            registry[identifier] = releases[0]
            if not later and version(releases[0]) > version(target):
                raise Refused('a registered agent is newer than the central release (agent ID ' + identifier[:9] + ')')
        return registry

    def compose_graph(self, directory, text):
        return self.r.json(['docker', 'compose', '--project-name', 'single-node',
                            '--project-directory', directory, '-f', '-', 'config', '--format', 'json'],
                           cwd=directory, input=text, timeout=60, operation='resolved Compose configuration')

    @staticmethod
    def graph_hash(graph):
        return hashlib.sha256(json.dumps(graph, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

    def service_hash(self, directory, text, service):
        value = self.r.run(['docker', 'compose', '--project-name', 'single-node',
                            '--project-directory', directory, '-f', '-', 'config', '--hash', service],
                           cwd=directory, input=text, timeout=60, operation='native Compose service hash').stdout
        matches = re.fullmatch(re.escape(service) + r' ([a-f0-9]{64})\n?', value)
        if not matches:
            raise Refused('unknown native Compose service hash output')
        return matches[1]

    def validate_compose_transition(self, state, old_text, new_text, target):
        for service in SERVICES:
            expected = state['images'][service].get('config_hash')
            if not expected or self.service_hash(state['directory'], old_text, service) != expected:
                raise Refused('rendered Compose control differs from the running container; apply configuration separately first')
        before = self.compose_graph(state['directory'], old_text)
        after = self.compose_graph(state['directory'], new_text)
        masked_before, masked_after = copy.deepcopy(before), copy.deepcopy(after)
        for service in SERVICES:
            repository = 'wazuh/' + service.replace('.', '-')
            if (before.get('services', {}).get(service, {}).get('image') != repository + ':' + state['version']
                    or after.get('services', {}).get(service, {}).get('image') != repository + ':' + target):
                raise Refused('resolved Compose images do not match the exact bounded transition')
            masked_before['services'][service]['image'] = '<managed-Wazuh-image>'
            masked_after['services'][service]['image'] = '<managed-Wazuh-image>'
        if masked_before != masked_after:
            raise Refused('version-only upgrade would alter resolved operator configuration outside image fields')
        state['compose_graph_sha256'] = self.graph_hash(before)
        state['target_graph_sha256'] = self.graph_hash(after)
        state['target_config_hashes'] = {service: self.service_hash(state['directory'], new_text, service) for service in SERVICES}

    def validate_persisted_graph(self, item, target=False):
        text = Path(item['compose']).read_bytes().decode('utf-8')
        graph = self.compose_graph(item['directory'], text)
        expected = item['target_graph_sha256'] if target else item['compose_graph_sha256']
        if self.graph_hash(graph) != expected:
            raise Refused('persisted Compose graph differs from the validated version-only configuration')

    def assert_volume_consumers(self, item, allow_empty=False):
        expected = {image['container'] for image in item['images'].values()}
        for name in item.get('volumes', []):
            actual = set(self.r.run(['docker', 'ps', '-aq', '--no-trunc', '--filter', 'volume=' + name], timeout=30).stdout.split())
            if (not actual and not allow_empty) or not actual.issubset(expected):
                raise Refused('persistent volume acquired a foreign consumer')

    def quiesce_for_restore(self, item, remove=True, inspect_only=False):
        """Replayable even when a previous restore removed live Compose files."""
        ids = self.r.run(['docker', 'ps', '-aq', '--no-trunc', '--filter',
                         'label=com.docker.compose.project=single-node'], timeout=30).stdout.split()
        if not ids:
            self.assert_volume_consumers(item, allow_empty=True)
            return
        containers = self.r.json(['docker', 'inspect', *ids], timeout=30)
        seen = set()
        for container in containers:
            labels = container['Config'].get('Labels', {})
            service = labels.get('com.docker.compose.service')
            if service not in SERVICES or service in seen:
                raise Refused('unexpected project service during recovery')
            seen.add(service)
            allowed = {item['images'][service]['id'], item['target_images'][service]['id']}
            if (container['Image'] not in allowed
                    or labels.get('com.docker.compose.project.working_dir') != item['directory']
                    or labels.get('com.docker.compose.project.config_files') != item['compose']):
                raise Refused('current project container escaped recovery ownership')
            for mount in container['Mounts']:
                if mount['Type'] == 'volume':
                    expected = Path(item['docker_root']) / 'volumes' / mount['Name'] / '_data'
                    if mount['Name'] not in item['volumes'] or canonical(mount['Source']) != expected:
                        raise Refused('current recovery container has an unowned volume')
                elif mount['Type'] == 'bind':
                    if not canonical(mount['Source']).is_relative_to(canonical(item['directory'])):
                        raise Refused('current recovery container has an unowned bind mount')
                else:
                    raise Refused('unsupported recovery container mount')
        for name in item['volumes']:
            consumers = self.r.run(['docker', 'ps', '-aq', '--no-trunc', '--filter', 'volume=' + name], timeout=30).stdout.split()
            if not set(consumers).issubset(set(ids)):
                raise Refused('recovery volume has a foreign consumer')
        if inspect_only:
            return
        self.r.run(['docker', 'stop', '--time', '60', *ids], timeout=120, operation='quiesce owned recovery containers')
        states = self.r.json(['docker', 'inspect', *ids], timeout=30)
        if any(container['State']['Running'] for container in states):
            raise Refused('owned recovery container did not stop')
        if not remove:
            return
        self.r.run(['docker', 'rm', *ids], timeout=60, operation='remove quiesced owned recovery containers')
        # No recorded project volume may have any remaining consumer now.
        for name in item['volumes']:
            if self.r.run(['docker', 'ps', '-aq', '--no-trunc', '--filter', 'volume=' + name], timeout=30).stdout.strip():
                raise Refused('persistent volume still has a consumer before restore')

    def health(self, release, images):
        manager = self.r.run(['docker', 'exec', images['wazuh.manager']['container'],
                              '/var/ossec/bin/wazuh-control', 'info'], timeout=30, operation='manager native version').stdout
        match = re.search(r'^WAZUH_VERSION="v?(4\.14\.[0-9]+)"$', manager, re.M)
        if not match or match[1] != release:
            raise Refused('manager effective version probe failed')
        dashboard = self.r.json(['docker', 'exec', images['wazuh.dashboard']['container'],
                                 'cat', '/usr/share/wazuh-dashboard/plugins/wazuh/package.json'], timeout=30, operation='dashboard Wazuh plugin version')
        if dashboard.get('version') != release:
            raise Refused('dashboard Wazuh plugin version probe failed')
        indexer = self.r.json(['docker', 'exec', images['wazuh.indexer']['container'],
                               'cat', '/usr/share/wazuh-indexer/VERSION.json'], timeout=30, operation='indexer native Wazuh version')
        if indexer.get('version') != release:
            raise Refused('indexer effective Wazuh version probe failed')
        self.indexer(['/_cluster/health?wait_for_status=yellow&timeout=20s'])
        status = self.r.run(['docker', 'exec', images['wazuh.manager']['container'],
                             '/var/ossec/bin/wazuh-control', 'status'], timeout=30,
                            allowed=(0, 1), operation='manager native daemon status')
        # Native 4.14.1 on the disposable i244-manager returns rc1 whenever
        # intentionally disabled optional daemons are stopped (capture
        # /tmp/issue-to-pr-244/dev-native-status-coder.log, 2026-11-03).
        # Do not turn that rc into either universal failure or universal PASS.
        observed = re.findall(r'^(wazuh-[a-z0-9-]+) (is running|not running)\.\.\.$', status.stdout, re.M)
        required = {'wazuh-modulesd', 'wazuh-logcollector', 'wazuh-remoted', 'wazuh-analysisd',
                    'wazuh-execd', 'wazuh-db', 'wazuh-authd', 'wazuh-apid'}
        if (not observed or len(observed) != len(status.stdout.splitlines()) or status.stderr
                or len(dict(observed)) != len(observed)
                or any(dict(observed).get(name) != 'is running' for name in required)):
            raise Refused('required manager native daemons are not healthy')

    @staticmethod
    def indexer_argv(path, options):
        # Read credentials from the container environment inside the container;
        # neither argv nor returned JSON contains them. Use its admin TLS cert.
        return ['docker', 'exec', 'single-node-wazuh.indexer-1', 'curl', *options, '--cacert',
                '/usr/share/wazuh-indexer/config/certs/root-ca.pem', '--cert',
                '/usr/share/wazuh-indexer/config/certs/admin.pem', '--key',
                '/usr/share/wazuh-indexer/config/certs/admin-key.pem',
                'https://wazuh.indexer:9200' + path]

    def indexer(self, suffix):
        cmd = self.indexer_argv(suffix[0], ['--fail', '--silent', '--show-error', '--max-time', '30'])
        value = self.r.json(cmd, timeout=40, operation='authenticated indexer API probe')
        if 'status' in value and value['status'] not in HEALTH_READY_STATUSES:
            raise Refused('indexer health failed')
        return value

    def shard_sample(self):
        """One plain `GET /_cluster/health`, read for the shard state a failed health probe is judged against (kjelly/pilot#579).

        Deliberately not `indexer()`: that is `curl --fail` on `?wait_for_status=yellow&timeout=20s`, which answers HTTP 408 when
        the cluster is not yet yellow (documented behavior, not captured) and 503 while the security plugin is not initialised,
        and then no body comes back at all. This asks without waiting and reads the HTTP status itself (the `-w` form the
        migration helper's indexer_get uses). Whatever the indexer or the command can do wrong is None, which the wait counts as no
        progress: a command that fails or times out (Refused), output that is not UTF-8 (UnicodeDecodeError, a ValueError, raised by
        the decoding inside Runner.run and not a Refused), a status line that is not a number, a status other than 200, a body that
        is not the documented shape. Only a bug in this code raises. Both bounds are needed: curl's --max-time 30 ends the
        request, the Runner's timeout=40 ends the command if curl itself hangs (wazuh_recovery_entry_test.py pins both).
        """
        cmd = self.indexer_argv('/_cluster/health', ['--silent', '--max-time', '30', '-w', '\n%{http_code}'])
        try:
            out = self.r.run(cmd, timeout=40, operation='indexer shard progress sample').stdout
            body, _, code = out.rpartition('\n')
            return shard_state(int(code), body)
        except (Refused, ValueError):
            return None

    def data(self):
        # Bounded representative oracle: retain one real indexed document,
        # including its content hash, rather than assuming volume files suffice.
        value = self.indexer(['/wazuh-alerts-*/_search?size=1&sort=timestamp:desc'])
        hits = value.get('hits', {}).get('hits', [])
        if not hits:
            raise Refused('upgrade requires an existing representative indexed alert')
        hit = hits[0]
        return {'index': hit['_index'], 'id': hit['_id'],
                'sha256': hashlib.sha256(json.dumps(hit['_source'], sort_keys=True).encode()).hexdigest()}

    def check_data(self, expected):
        from urllib.parse import quote
        result = self.indexer(['/' + quote(expected['index'], safe='') + '/_doc/' + quote(expected['id'], safe='')])
        actual = hashlib.sha256(json.dumps(result.get('_source'), sort_keys=True).encode()).hexdigest()
        if actual != expected['sha256']:
            raise Refused('representative indexed data changed or is missing')

    def canary(self):
        """Real analysis -> Filebeat -> indexer oracle, without an auth attempt.

        Native framing and SOCK_DGRAM transport are documented at
        https://documentation.wazuh.com/current/development/message-format.html
        and implemented in wazuh/v4.14.9/src/shared/mq_op.c SendMSGAction.
        The upstream 0095-sshd_rules.xml defines child rule 5760 (of 5716)
        for Failed password; native 4.14.1 canary capture confirmed 5760.
        Agent transport is verified separately by the topology tests.
        """
        from urllib.parse import urlencode
        nonce = uuid.uuid4().hex
        user = 'pilot_canary_' + nonce
        # A nonce-derived benchmark address avoids accumulating multiple
        # independent canaries into the same-source brute-force correlation.
        address = '198.18.' + str(int(nonce[:2], 16)) + '.' + str(int(nonce[2:4], 16))
        message = time.strftime('%b %d %H:%M:%S', time.gmtime()) + ' pilot-canary sshd[244]: Failed password for ' + user + ' from ' + address + ' port 12345 ssh2'
        payload = '1:pilot-wazuh-upgrade-canary:' + message
        program = ('import socket,sys; s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); '
                   's.settimeout(10); s.connect("/var/ossec/queue/sockets/queue"); '
                   's.send(sys.stdin.buffer.read()); s.close()')
        self.r.run(['docker', 'exec', '-i', 'single-node-wazuh.manager-1',
                    '/var/ossec/framework/python/bin/python3', '-c', program], input=payload, timeout=30, operation='synthetic analysis queue event')
        until = time.monotonic() + 120
        query = '/wazuh-alerts-*/_search?' + urlencode({'q': 'full_log:"' + user + '"', 'size': 10})
        while True:
            result = self.indexer([query])
            for hit in result.get('hits', {}).get('hits', []):
                source = hit.get('_source', {})
                if (user in source.get('full_log', '') and str(source.get('rule', {}).get('id')) == '5760'
                        and str(source.get('agent', {}).get('id')) == '000'):
                    return {'index': hit['_index'], 'id': hit['_id'], 'nonce': nonce}
            if time.monotonic() >= until:
                raise Refused('new synthetic analysis event was not indexed within 120 seconds')
            time.sleep(3)

    def compose_run(self, item, *args, override=None):
        cmd = ['docker', 'compose', '--project-name', 'single-node', '-f', item['compose']]
        if override:
            cmd += ['-f', override]
        return self.r.run(cmd + list(args), cwd=item['directory'], timeout=900)

    def wait(self, release, images):
        """Wait until every health probe passes: wait_with_progress (HEALTH_* above), over the probes below.

        The deadline of a wait that sees no shard progress is the old fixed 1200 s; it moves forward while the indexer's
        `_cluster/health` (shard_sample, asked only after a probe failed) shows initializing, relocating or unassigned shards
        going down or the active percent going up, up to HEALTH_CEILING_SECONDS. This wait is called after the upgrade's switch,
        after a rollback's restore and after a pre-switch recovery, so one `pilot hotfix wazuh-manager-upgrade` attempt can spend
        it twice: that is why its default --timeout is 3h (hotfixMgrUpDefaultTimeout), twice the ceiling and the rest of an
        attempt with headroom. Only a Refused is a failed probe worth waiting out; the refusal names the wait, its duration, why it
        ended and the last probe's reason: the reader of `AND recovery failed` needs it.
        """
        def probe():
            # Container IDs change on recreation; inspect known names.
            current = dict(images)
            for service in SERVICES:
                value = self.r.json(['docker', 'inspect', 'single-node-' + service + '-1'], timeout=30)[0]
                if not value['State']['Running'] or value['Image'] != images[service]['id']:
                    raise Refused('central image identity or availability mismatch')
                if (images[service].get('config_hash')
                        and value['Config']['Labels'].get('com.docker.compose.config-hash') != images[service]['config_hash']):
                    raise Refused('recreated central service configuration hash differs from its validated control')
                current[service] = dict(images[service], container=value['Id'])
            self.health(release, current)
        wait_with_progress('central health wait', probe, self.shard_sample)

    def validate_project_scope(self, item):
        directory = self.project_directory(item['directory'])
        compose = canonical(item['compose'])
        if compose.parent != directory or (compose.exists() and (not compose.is_file() or compose.stat().st_nlink != 1)):
            raise Refused('recovery Compose file scope is invalid')
        if canonical(item['backup']).parent != canonical(self.root):
            raise Refused('recovery backup escaped its private store')
        disjoint(item['paths'], self.root)
        docker_root = canonical(self.r.run(['docker', 'info', '--format', '{{.DockerRootDir}}'], timeout=30).stdout.strip())
        if str(docker_root) != item['docker_root']:
            raise Refused('Docker data root changed during the transaction')
        expected_paths = {str(directory)}
        for name in item['volumes']:
            if not re.fullmatch(r'single-node_[A-Za-z0-9_.-]+', name):
                raise Refused('recovery volume identity is invalid')
            expected = docker_root / 'volumes' / name / '_data'
            info = self.r.json(['docker', 'volume', 'inspect', name], timeout=30)[0]
            if (info.get('Driver') != 'local' or info.get('Options')
                    or info.get('Labels', {}).get('com.docker.compose.project') != 'single-node'
                    or canonical(info['Mountpoint']) != expected):
                raise Refused('recovery volume ownership or source changed')
            expected_paths.add(str(expected))
        if set(item['paths']) != expected_paths:
            raise Refused('recovery source paths escaped the recorded owned project')
        restore_sources({path: 'directory' for path in item['paths']}, self.root, missing=item['paths'])
        ScopeLayout.inspect({path: 'directory' for path in item['paths']}, self.root, missing=item['paths'], purpose='central-recovery-scope')

    def validate_restore_scope(self, item):
        self.validate_project_scope(item)
        expected_roots = {str(canonical(path)): 'directory' for path in item['paths']}
        if item['capture']['roots'] != expected_roots or not item['capture']['sealed']:
            raise Refused('central cold capture escaped its exact source set')
        if {entry['path'] for entry in item['archives']} != set(item['paths']):
            raise Refused('recovery archive scope does not match recorded sources')
        for entry in item['archives']:
            if canonical(entry['archive']).parent != canonical(item['backup']):
                raise Refused('recovery archive escaped the retained backup')
            private_file(entry['archive'], item['backup'])
        # Validate every archive before stopping any currently running stack.
        for entry in item['archives']:
            if digest(entry['archive']) != entry['sha256']:
                raise Refused('recovery archive checksum mismatch')
        image_archive = item['image_archive']
        private_file(image_archive['path'], item['backup'])
        if (canonical(image_archive['path']).parent != canonical(item['backup'])
                or digest(image_archive['path']) != image_archive['sha256']):
            raise Refused('old image archive checksum or scope mismatch')

    def recover_pre_switch(self, item):
        self.validate_project_scope(item)
        if 'reader' in item:
            self.reader.boundary(item)
        if digest(item['compose']) != item['compose_sha256']:
            raise Refused('pre-switch Compose configuration changed; refusing to guess recovery')
        self.validate_persisted_graph(item)
        for service, image in item['images'].items():
            self.r.run(['docker', 'image', 'tag', image['id'],
                        'wazuh/' + service.replace('.', '-') + ':' + item['version']], timeout=30)
        left_stopped = False
        if 'reader' in item:
            value = self.reader.use(item)
            left_stopped = self.reader.resume_unmodified(item) == Reader.STOPPED_OUTSIDE
        self.compose_run(item, 'up', '-d', '--pull', 'never')
        self.wait(item['version'], item['images'])
        self.check_data(item['data'])
        self.canary()
        ScopeLayout.inspect({path: 'directory' for path in item['paths']}, self.root, purpose='central-pre-switch')
        if left_stopped:
            # The stack is back, so producers are available again; the journal and writer stay until the reader
            # runs and a rerun of recovery adopts it (the reader proofs below need a running reader).
            raise Refused('reader stopped outside the transaction before any reader effect; producers restored, start the reader and rerun recovery')
        self.final_reader(item, restored=True)
        self.finish(item, 'recovered-before-switch')

    def complete_finalized(self, item):
        expected = item['target_version'] if item['phase'] == 'committed' else item['version']
        images = item['target_images'] if item['phase'] == 'committed' else item['images']
        current = self.discover()
        if (not current or current['version'] != expected
                or any(current['images'][service]['id'] != images[service]['id'] for service in SERVICES)):
            raise Refused('finalized transaction no longer matches its effective state')
        expected_hash = item['target_compose_sha256'] if item['phase'] == 'committed' else item['compose_sha256']
        if digest(item['compose']) != expected_hash:
            raise Refused('finalized Compose configuration no longer matches its durable version selectors')
        self.validate_persisted_graph(item, target=item['phase'] == 'committed')
        ScopeLayout.inspect({path: 'directory' for path in item['paths']}, self.root, purpose='central-finalized')
        self.check_data(item['data'])
        if 'reader' in item:
            self.reader.final(item)
        if item['phase'] != 'committed':
            self.recovery_outcome(item)
        else:
            self.check_agents(item['target_version'])
        self.finish(item, item['phase'])

    def rollback(self, item, retry_reader=False):
        # Only the durable journal supplies cold restore authority. A caller's
        # in-memory phase/paths cannot promote an incomplete or foreign state.
        phases = tuple(phase for phase, action in CENTRAL_RECOVERY.items() if action == 'restore-old')
        active = self.owned(item.get('owner'), phases)
        writer = HostWriter(self.root).active()
        if (not writer or writer['owner'] != active['owner']
                or writer['component'] != 'central' or writer['mode'] not in ('apply', 'recover')
                or item.get('backup') != active.get('backup')):
            raise Refused('cold recovery journal and host writer authority differ')
        self.validate_restore_scope(active)
        self.quiesce_for_restore(active, inspect_only=True)
        if self.reader.restore_completed(active):
            # The cold restore of this very recovery is durably complete (kjelly/pilot#577): what remains is to start the
            # restored stack and run the proofs, which the first attempt did not get to finish. Restoring again would stop
            # the stack and discard everything written to the restored data since, and the reader custody would then refuse
            # the second restore anyway, after it had already happened. No destructive step is taken here (nothing is stopped,
            # removed, loaded or restored); the idempotent `compose up --pull never`, the image tags and the forward-only reader
            # journal write may precede a refusal. A proof that fails refuses with the state intact, so the operator can fix it and rerun.
            item.clear()
            item.update(active)
            self.start_restored(item, rerun=True)
            return
        # The fully validated intent must precede every consumer of absent-
        # manager source authority. A failed boundary leaves this retryable.
        self.write(active, 'recovering')
        item.clear()
        item.update(active)
        if item.get('observers'):
            # A retried restore stops an observer somebody started meanwhile; the restart is finish(), after the stack is back.
            KnownObservers(self.r, self.reader.PROC).stop(item)
            self.write(item, 'recovering')
        if 'reader' in item:
            self.reader.boundary(item)
        self.r.run(['docker', 'image', 'load', '--input', item['image_archive']['path']], timeout=1800,
                   operation='load retained old image artifacts')
        if 'reader' in item:
            value = self.reader.use(item)
            self.capacity([], extra_bytes=768 * 1024 ** 2)
            self.quiesce_for_restore(item, remove=False)
            replay = self.reader.restore_plan(item)
            if not replay:
                try:
                    self.reader.pause(item, restoring=True)
                except Refused:
                    if not retry_reader or value.get('restore_intent'):
                        raise
                    value.setdefault('redrain_attempts', []).append({'source_epoch':value.get('source_epoch'), 'cycle':value['cycle']})
                    self.write(item, 'recovering')
                    self.reader.resume_same_epoch(item)
                    self.reader.pause(item, restoring=True)
            self.write(item, 'recovering')
            self.reader.unchanged_queue(item)
            self.reader.restore_intent(item)
        self.quiesce_for_restore(item)
        ClosedCapture.take({path: 'directory' for path in item['paths']}, self.root, missing=item['paths'], sealed=True)
        for entry in item['archives']:
            self.restore(entry['path'], entry['archive'], entry['sha256'], capture=item['capture'])
        ClosedCapture.relink(item['capture'], self.root)
        if 'reader' in item:
            self.reader.restored(item)
        self.start_restored(item)

    def start_restored(self, item, rerun=False):
        """The second half of a rollback: the old data is back (this attempt's restore, or a restore an earlier attempt
        completed and journalled, see Reader.restore_completed), so start the restored stack and prove it. The proofs are the
        same on both paths. `rerun` is only the second: the reader arrangement the earlier attempt reached is not redone."""
        if digest(item['compose']) != item['compose_sha256']:
            raise Refused('restored Compose selectors differ from the old durable configuration')
        self.validate_persisted_graph(item)
        # Restore the tags from exact retained image identities, then check
        # the actual recreated container IDs. Do not leave an override file in
        # Compose labels: subsequent discovery must inspect the original config.
        for service, image in item['images'].items():
            self.r.run(['docker', 'image', 'tag', image['id'],
                        'wazuh/' + service.replace('.', '-') + ':' + item['version']], timeout=30)
        self.reader_before_producers(item, restored=True, rerun=rerun)
        self.compose_run(item, 'up', '-d', '--pull', 'never')
        self.wait(item['version'], item['images'])
        self.check_data(item['data'])
        self.canary()
        ScopeLayout.inspect(item['capture']['roots'], self.root, purpose='central-restored')
        self.final_reader(item, restored=True)
        self.finish(item, 'recovered')

    def recovery_outcome(self, item):
        """Judge the restored registry against the baseline captured at admission, then record the outcome.

        Every agent of the baseline must still be there at the same release: a missing or changed one is a registry this
        recovery did not restore, and it is refused (the oracle must stay able to fail). An agent that is NOT in the baseline
        registered after the capture, while the stack was down or being restored; that is not the transaction's doing and not
        a reason to leave the journal in `recovering` (kjelly/pilot#576). Such a journal is rerun without a second restore when it
        proves the cold restore completed (Reader.restore_completed, kjelly/pilot#577): the rerun only starts the stack and
        re-proves it, this judgement included; a restore that did not complete is still restored again. It is recorded in `new_agents` (release, or `unknown` when it reports none this coordinator can
        compare) and never blocks the recovery. It does count against the fleet: a late agent newer than the restored manager,
        or one whose release is unknown (never connected, pre-4.14), is a registry `verify()` (the C12 oracle) rejects, so the
        outcome is degraded (`fleet_compatible`, `overall_success` and `c12_pass` false) instead of claiming compatibility
        nothing proved.
        """
        if 'registry' not in item:  # Pre-reader journals keep their original proof boundary.
            return {}
        baseline = item['registry']
        current = self.check_agents(item['target_version'], baseline)
        for identifier, release in baseline.items():
            if identifier not in current:
                raise Refused('restored registry lacks an agent of the captured native version baseline (agent ID ' + identifier[:9] + ')')
            if current[identifier] != release:
                raise Refused('restored registry differs from the captured native version baseline (agent ID ' + identifier[:9] + ')')
        later = {identifier: release or 'unknown' for identifier, release in current.items() if identifier not in baseline}
        restored = version(item['version'])
        baseline_compatible = all(version(value) <= restored for value in baseline.values())
        newer = any(version(value) > restored for value in later.values() if value != 'unknown')
        unverified = any(value == 'unknown' for value in later.values())
        compatible = baseline_compatible and not newer and not unverified
        if compatible:
            name = 'restored_baseline'
        elif not baseline_compatible:
            name = 'restored_preexisting_incompatible_baseline'
        elif newer:
            name = 'restored_baseline_with_newer_agent'
        else:
            name = 'restored_baseline_with_unverified_agent'
        item['outcome'] = {
            'outcome': name, 'restored_native_available': True, 'fleet_compatible': compatible,
            'overall_success': compatible, 'c12_pass': compatible}
        if later:
            item['outcome']['new_agents'] = later
        self.write(item, item['phase'])
        return item['outcome']

    def reader_before_producers(self, item, restored=False, rerun=False):
        if 'reader' in item:
            value = self.reader.use(item)
            if rerun and value['phase'] in READER_RESUMED_PHASES:
                # A recovery rerun after a completed restore (kjelly/pilot#577): the reader was already put back before the
                # producers, so it is neither retired nor resumed again. Prove it is still the one that was, with the boundary
                # final() starts with, and only complete the intent an interrupted attempt did not get to write.
                self.reader.boundary(item, running=value['mode'] == 'enabled')
                if value['phase'] == 'reader-active':
                    self.reader.write(item, 'producers-start-intent')
                return
            if restored:
                self.reader.retire_cursor(item)
            self.reader.resume(item)
            self.reader.write(item, 'producers-start-intent')

    def final_reader(self, item, restored=False):
        if 'reader' in item:
            self.reader.final(item)
        if restored:
            return self.recovery_outcome(item)
        self.check_agents(item['target_version'])
        return {}

    def expect_directory(self, state, target):
        """The active Compose project must be the requested release's own directory. A controlled upgrade
        retains the SOURCE release's directory, so the directory of every release the transition table lists as
        a source of this target is accepted too (an upgraded 4.14.11 stack may still live in wazuh-docker-4.14.1);
        any other directory is refused."""
        allowed = {canonical(self.managed_root / ('wazuh-docker-' + release) / 'single-node')
                   for release in (target, *central_sources(target))}
        if Path(state['directory']) not in allowed:
            raise Refused('active Compose directory does not match the requested release')

    def execute(self, target, upgrade=False, preview=False, recover=False, owner='',
                reader_request=None, reader_checker='', reader_ack=False, preview_assets=None,
                upgrade_only_from=''):
        """Run (or preview) the central version operation under the host writer.

        upgrade_only_from is the release a caller (pilot hotfix wazuh-manager-upgrade) observed BEFORE it took
        the writer and confirmed with the operator. It turns the call into a version-only operation whose
        decision is made here, under the lock, against the release actually found: found == upgrade_only_from
        runs the listed upgrade, found == target changes nothing and reports `version_only`, anything else
        (a stack that is absent, a third release, a recovery) is refused before any change and before the
        reader admission. The result then names the `outcome` and the `source` release so the caller can tell
        an upgrade it performed from one somebody else already performed. Without it nothing here differs.
        """
        version(target)
        if upgrade_only_from:
            version(upgrade_only_from)
            if not upgrade:
                raise Refused('upgrade-only requires the explicit upgrade authorization')
            if recover:
                raise Refused('upgrade-only cannot be combined with recovery')
            if (upgrade_only_from, target) not in CENTRAL_TRANSITIONS:
                raise Refused('upgrade-only source is not a listed central transition source of the target')
        if preview_assets and (not preview or recover):
            raise Refused('transient assets cannot authorize apply or recovery')
        if preview and recover:
            raise Refused('check mode cannot execute central recovery')
        with self.lock(owner=owner):
            self.reader = self.make_reader(reader_checker, reader_request, reader_ack)
            self.reader.preview_tools=preview_assets
            if recover:
                item = self.active()
                if not item:
                    raise Refused('no active central transaction to recover')
                if item['owner'] != owner:
                    raise Refused('central journal does not belong to the host writer owner')
                action = CENTRAL_RECOVERY.get(item['phase'])
                if action == 'resume-old':
                    self.recover_pre_switch(item)
                    return dict({'changed': True, 'recovered': True}, **item.get('outcome', {}))
                if action in ('complete-target', 'complete-old'):
                    self.complete_finalized(item)
                    return dict({'changed': False, 'completed': True}, **item.get('outcome', {}))
                if action != 'restore-old':
                    raise Refused('no fully backed-up central transaction to recover')
                self.rollback(item, retry_reader=True)
                return dict({'changed': True, 'recovered': True}, **item.get('outcome', {}))
            self.idle()
            state = self.discover()
            if not state:
                if upgrade_only_from:
                    raise Refused('upgrade-only found no central stack; a fresh install is not a version-only operation')
                return {'changed': False, 'fresh': True, 'version': target}
            if upgrade_only_from and state['version'] not in (upgrade_only_from, target):
                raise Refused('manager release changed since it was confirmed')
            state['registry'] = self.check_agents(target)
            if state['version'] == target:
                self.expect_directory(state, target)
                if upgrade_only_from:
                    return {'changed': False, 'fresh': False, 'version': target, 'directory': state['directory'],
                            'version_only': True, 'outcome': 'already-target', 'source': target}
                return {'changed': False, 'fresh': False, 'version': target,
                        'directory': state['directory']}
            if not upgrade or (state['version'], target) not in CENTRAL_TRANSITIONS:
                raise Refused('only explicit central 4.14.1 -> 4.14.9 and 4.14.1 -> 4.14.11 upgrades are supported')
            observers = KnownObservers(self.r, self.reader.PROC)
            known = observers.admit(state, lambda: self.reader.source(state))
            if known:
                state['observers'] = known
            state['reader'] = self.reader.admit(state, preview)
            observers.recheck(known)
            state['previous_reader_receipt'] = ReplayReceipt(self).inspect()
            state['admission_capture'] = ScopeLayout.inspect({path: 'directory' for path in state['paths']}, self.root, purpose='central-admission')
            image_bytes = sum(image['size'] for image in state['images'].values())
            if state['reader']['mode'] != 'never':
                image_bytes += 768 * 1024 ** 2  # bounded queue evidence + memory-save/cursor allowance
            self.capacity(state['paths'], extra_bytes=image_bytes)
            state['data'] = self.data()
            old_text = Path(state['compose']).read_bytes().decode('utf-8')
            text = old_text
            for service in SERVICES:
                repo = 'wazuh/' + service.replace('.', '-')
                text, count = re.subn(re.escape(repo) + ':' + re.escape(state['version']) + r'(?=[\s\"\']|$)', repo + ':' + target, text)
                if count != 1:
                    raise Refused('expected exactly one pinned image selector per central component')
            state['target_compose_sha256'] = hashlib.sha256(text.encode('utf-8')).hexdigest()
            self.validate_compose_transition(state, old_text, text, target)
            if preview:
                result = {'changed': False, 'planned_upgrade': True, 'directory': state['directory'], 'version': target}
                if upgrade_only_from:
                    result.update(version_only=True, outcome='planned-upgrade', source=state['version'])
                return result
            # Prove the old pipeline works before accepting downtime. A failed
            # preflight never grants restore or stop authority.
            self.canary()
            target_images = {}
            for service in SERVICES:
                image = 'wazuh/' + service.replace('.', '-') + ':' + target
                self.r.run(['docker', 'pull', image], timeout=900)
                info = self.r.json(['docker', 'image', 'inspect', image], timeout=30)[0]
                if not any(d.startswith(image.split(':')[0] + '@sha256:') for d in info.get('RepoDigests', [])):
                    raise Refused('target image lacks immutable official provenance')
                target_images[service] = {'id': info['Id'], 'digests': info['RepoDigests'],
                                          'config_hash': state['target_config_hashes'][service]}
            # Re-evaluate capacity after pulls, before granting any downtime.
            self.capacity(state['paths'], extra_bytes=image_bytes)
            state['target_version'] = target
            state['target_images'] = target_images
            state['admission_capture'] = ScopeLayout.inspect({path: 'directory' for path in state['paths']}, self.root, purpose='central-admission')
            item = self.begin(owner, state)
            try:
                self.retain_images(item)
                ScopeLayout.inspect({path: 'directory' for path in item['paths']}, self.root, purpose='central-pre-stop')
                for entry in item.get('observers', ()):
                    if entry['state'] == 'admitted':
                        entry['state'] = 'stop-intent'  # durable in the same write as `stopping`, before any stop
                self.write(item, 'stopping')
                self.reader.write(item, 'producer-stop-intent')
                observers.stop(item)
                self.compose_run(item, 'stop', '--timeout', '60')
                for image in item['images'].values():
                    stopped = self.r.json(['docker', 'inspect', image['container']], timeout=30)[0]
                    if stopped['State']['Running']:
                        raise Refused('central component did not quiesce')
                self.assert_volume_consumers(item)
                self.reader.write(item, 'producers-stopped')
                self.reader.pause(item)
                self.reader.cold_ready(item)
                item['capture'] = ClosedCapture.take({path: 'directory' for path in item['paths']}, self.root, sealed=True)
                self.write(item, 'stopping')
                item['archives'] = []
                for index, path in enumerate(item['paths']):
                    archive = str(Path(item['backup']) / ('state-' + str(index) + '.tar'))
                    item['archives'].append({'path': path, 'archive': archive,
                                             'sha256': self.archive(path, archive, capture=item['capture'])})
                ClosedCapture.verify(item['capture'], self.root)
                self.validate_restore_scope(item)
                self.write(item, 'backed-up')
                # Preserve the active config, credentials and certificates;
                # the supported patch transition changes only image selectors.
                compose = Path(item['compose'])
                self.write(item, 'switching')
                compose.write_bytes(text.encode('utf-8'))
                sync_file(compose)
                if digest(compose) != item['target_compose_sha256']:
                    raise Refused('target Compose configuration was not durably written')
                self.validate_persisted_graph(item, target=True)
                self.reader_before_producers(item)
                self.compose_run(item, 'up', '-d', '--pull', 'never')
                self.reader.write(item, 'active')
                self.write(item, 'validating')
                self.wait(target, target_images)
                self.check_data(item['data'])
                item['canary'] = self.canary()
                ScopeLayout.inspect({path: 'directory' for path in item['paths']}, self.root, purpose='central-post-switch')
                self.final_reader(item)
                self.finish(item, 'committed')
                result = {'changed': True, 'version': target, 'directory': item['directory'], 'backup': item['backup']}
                if upgrade_only_from:
                    result.update(version_only=True, outcome='upgraded', source=state['version'])
                return result
            except ObserverRestartFailed:
                raise  # finish() already wrote the terminal phase; only the observer is outstanding, a recovery rerun retries it
            except Exception as failure:
                try:
                    if item['phase'] in ('backed-up', 'switching', 'validating', 'recovering'):
                        self.rollback(item)
                    else:
                        # Backup failure changed no package/data. Restart old
                        # stack without restoring an incomplete archive.
                        self.recover_pre_switch(item)
                except ObserverRestartFailed:
                    raise
                except Exception as recovery:
                    raise Refused('central upgrade failed AND recovery failed; persistent journal retained') from recovery
                raise Refused('central upgrade failed; previous images, data and availability recovered') from failure


class ConfigSnapshots:
    """Bounded ordinary config/service rollback within one selected invocation.

    These are private snapshots, not upgrade journals or package authority.
    The caller supplies only resources it selected/attempted this invocation;
    a new operation UUID prevents a resumed verifier using an older snapshot.
    """
    FILES = {'config': '/var/ossec/etc/ossec.conf', 'hosts': '/etc/hosts'}
    SERVICES = {'agent-service': 'wazuh-agent', 'audit-service': 'auditd'}

    def __init__(self, owner, operation, runner=None, root=None, paths=None):
        if not all(re.fullmatch('[a-f0-9]{32}', value or '') for value in (owner, operation)):
            raise Refused('invalid ordinary configuration snapshot identity')
        self.owner, self.operation, self.r, self.root = owner, operation, runner or Runner(), Path(ROOT if root is None else root)
        # Internal filesystem seam; the CLI exposes only the fixed resources.
        self.paths = paths or self.FILES
        self.folder = self.root / ('normal-' + owner + '-' + operation)
        self.manifest = self.folder / 'manifest.json'

    def state(self):
        if not self.manifest.exists():
            return {'owner': self.owner, 'operation': self.operation, 'resources': {}}
        private_file(self.manifest, self.folder)
        item = json.loads(self.manifest.read_text())
        if item['owner'] != self.owner or item['operation'] != self.operation or not set(item['resources']).issubset(self.FILES.keys() | self.SERVICES.keys()):
            raise Refused('ordinary snapshot identity or resource scope changed')
        return item

    @contextlib.contextmanager
    def lock(self):
        with HostWriter(self.root).guard(self.owner, 'agent'):
            transaction = Transaction('agent', runner=self.r, root=self.root)
            with transaction.component_lock():
                transaction.idle()
                yield transaction

    def service(self, unit):
        active = self.r.run(['systemctl', 'is-active', unit], allowed=(0, 3, 4), timeout=30).returncode == 0
        enabled = self.r.run(['systemctl', 'is-enabled', unit], allowed=(0, 1, 3, 4), timeout=30).stdout.strip()
        if enabled not in ('enabled', 'disabled'):
            raise Refused('unsupported prior ordinary service enablement state')
        return {'active': active, 'enabled': enabled}

    def save(self, resource, selected_path=''):
        if resource not in self.FILES and resource not in self.SERVICES:
            raise Refused('unknown ordinary Wazuh resource')
        if selected_path and selected_path != self.FILES.get(resource):
            raise Refused('ordinary configuration path is outside its bounded resource')
        with self.lock() as transaction:
            private_dir(self.folder)
            item = self.state()
            if resource not in item['resources']:
                if resource in self.FILES:
                    path = str(Path(self.paths[resource]))
                    capture = ClosedCapture.take({path: 'file'}, self.root, missing=(path,), sealed=True)
                    entry = {'path': path, 'capture': capture, 'archive': None, 'sha256': None}
                    if not capture['absent']:
                        archive = self.folder / (resource + '.tar')
                        entry.update(archive=str(archive), sha256=transaction.archive(path, archive, capture=capture))
                    item['resources'][resource] = entry
                else:
                    unit = self.SERVICES[resource]
                    previous = self.service(unit)
                    if not previous['active']:
                        stoppable = self.r.run(['systemctl', 'show', unit, '-p', 'RefuseManualStop', '--value'], timeout=30).stdout.strip()
                        if stoppable != 'no':
                            raise Refused('inactive ordinary service cannot be safely restored after start')
                    item['resources'][resource] = previous
                atomic_json(self.manifest, item)
            return {'saved': resource}

    def restore(self, resources):
        if (not isinstance(resources, list) or len(resources) != len(set(resources))
                or not set(resources).issubset(self.FILES.keys() | self.SERVICES.keys())):
            raise Refused('invalid ordinary rollback resource authority')
        if not resources: return {'restored': [], 'services': []}
        with self.lock() as transaction:
            item = self.state()
            if not set(resources).issubset(item['resources']):
                raise Refused('ordinary rollback has no snapshot for selected resource')
            current = {}
            # Check every selected source and archive before changing any file.
            for resource in resources:
                if resource not in self.FILES: continue
                entry = item['resources'][resource]
                path = str(Path(self.paths[resource]))
                if entry['path'] != path or entry['capture']['roots'] != {path: 'file'} or not entry['capture']['sealed']:
                    raise Refused('ordinary snapshot escaped its fixed file scope')
                absent = entry['capture']['absent']
                if (absent not in ([], [path]) or bool(entry['archive']) == bool(absent)
                        or set(entry['capture']['nodes']) != (set() if absent else {path})):
                    raise Refused('ordinary snapshot presence is inconsistent')
                current[resource] = ClosedCapture.take({path: 'file'}, self.root, missing=(path,), sealed=True)
                if entry['archive']:
                    if entry['archive'] != str(self.folder / (resource + '.tar')):
                        raise Refused('ordinary archive escaped its snapshot directory')
                    private_file(entry['archive'], self.folder)
                    if digest(entry['archive']) != entry['sha256']:
                        raise Refused('ordinary snapshot checksum changed')
            restored, services = [], []
            for resource in resources:
                if resource not in self.FILES: continue
                entry = item['resources'][resource]
                if ClosedCapture.persistent(current[resource]) == ClosedCapture.persistent(entry['capture']): continue
                if entry['archive']:
                    transaction.restore(entry['path'], entry['archive'], entry['sha256'])
                else:
                    durable_unlink(entry['path'])
                ClosedCapture.verify(entry['capture'], self.root)
                restored.append(resource)
            for resource in resources:
                if resource not in self.SERVICES: continue
                unit, before = self.SERVICES[resource], item['resources'][resource]
                if not isinstance(before.get('active'), bool) or before.get('enabled') not in ('enabled', 'disabled'):
                    raise Refused('ordinary snapshot service state is invalid')
                actual = self.service(unit)
                if actual['enabled'] != before['enabled']:
                    self.r.run(['systemctl', 'enable' if before['enabled'] == 'enabled' else 'disable', unit], timeout=60)
                    services.append(resource)
                # Only the agent can take longer than 90 s: it is given its start budget (AGENT_START_WAIT, derived from
                # AGENT_START_BUDGET, Issue #475). A stop, and auditd, keep the bound they always had.
                start_wait = AGENT_START_WAIT if resource == 'agent-service' else SERVICE_WAIT
                if actual['active'] != before['active']:
                    self.r.run(['systemctl', 'start' if before['active'] else 'stop', unit],
                               timeout=start_wait if before['active'] else SERVICE_WAIT)
                    services.append(resource)
                elif resource == 'agent-service' and before['active'] and restored:
                    # Only a service selected/attempted by this invocation can
                    # have loaded its changed config. Never restart auditd.
                    self.r.run(['systemctl', 'restart', unit], timeout=AGENT_RESTART_WAIT)
                    services.append(resource)
                if self.service(unit) != before:
                    raise Refused('selected ordinary service state was not restored')
            return {'restored': sorted(restored), 'services': sorted(set(services))}


class AgentStartBudget:
    """The one fixed systemd drop-in that gives wazuh-agent.service its start budget (Issue #475).

    Upstream's unit starts with `TimeoutSec=45`; a host whose process table is huge or whose CPU is saturated takes
    longer for `wazuh-control start`, systemd ends the start with Result=timeout, the apply fails, and its rollback
    used to leave the agent disabled. This action writes exactly one drop-in, `10-pilot-start-timeout.conf`, whose only
    content is `[Service]` and `TimeoutStartSec=AGENT_START_BUDGET`, then asks systemd to read it. It sorts before the
    conventional `override.conf`, so an operator's own override wins; TimeoutStopSec is not changed. The drop-in is
    never part of a rollback: it is a bound on how long systemd waits, not state an apply changed the agent through,
    and it stays after a rollback, a hotfix and a decommission (documented in docs/runbooks/wazuh-fim.md).

    Safe to repeat: the file is rewritten only when its bytes, owner or mode differ, and `systemctl daemon-reload` runs
    only when the file was written or systemd itself says the unit's definition on disk is newer than what it loaded
    (`NeedDaemonReload=yes`), so a daemon-reload that failed once is retried by the next run instead of leaving the
    budget unloaded. The result is `{changed, budget}`; `changed` is true iff this call wrote the file or reloaded.
    It runs under the exact host-wide writer owner of the apply, before anything that can start or restart the agent.
    """
    UNIT = 'wazuh-agent.service'
    DROPIN = '/etc/systemd/system/wazuh-agent.service.d/10-pilot-start-timeout.conf'
    TEXT = '[Service]\nTimeoutStartSec=' + str(AGENT_START_BUDGET) + '\n'

    def __init__(self, owner, runner=None, root=None, dropin=None):
        if not re.fullmatch('[a-f0-9]{32}', owner or ''):
            raise Refused('invalid Wazuh agent start budget identity')
        self.owner, self.r, self.root = owner, runner or Runner(), Path(ROOT if root is None else root)
        self.dropin = Path(self.DROPIN if dropin is None else dropin)

    def directory(self):
        """The drop-in directory, created root-owned 0755 when absent; refused when it is not safe to trust."""
        path = path_shape(self.dropin.parent, 'directory', missing=True)
        if not path.exists():
            path.mkdir(mode=0o755)
            path.chmod(0o755)
            sync_directory(path.parent)
            sync_directory(path)
            return path
        info = path.lstat()
        if info.st_uid != os.geteuid():
            raise Refused('the wazuh-agent drop-in directory has a foreign owner')
        if stat.S_IMODE(info.st_mode) & 0o022:
            raise Refused('the wazuh-agent drop-in directory is writable by group or others')
        return path

    def current(self):
        """True when the drop-in already holds exactly TEXT with the owner and mode this action gives it."""
        path = path_shape(self.dropin, 'file', missing=True)
        if not path.exists():
            return False
        info = path.lstat()
        if info.st_uid != os.geteuid():
            raise Refused('the wazuh-agent start budget drop-in has a foreign owner')
        return (stat.S_IMODE(info.st_mode) == 0o644 and info.st_gid == os.getegid()
                and path.read_bytes() == self.TEXT.encode())

    def write(self):
        """Durable replacement with exactly TEXT, owned by the coordinator, mode 0644."""
        tmp = self.dropin.with_name(self.dropin.name + '.' + uuid.uuid4().hex)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'w') as stream:
                stream.write(self.TEXT)
                stream.flush()
                os.fchmod(stream.fileno(), 0o644)
                os.fchown(stream.fileno(), os.geteuid(), os.getegid())
                os.fsync(stream.fileno())
            os.replace(tmp, self.dropin)
            sync_directory(self.dropin.parent)
        finally:
            if tmp.exists():
                durable_unlink(tmp)

    def needs_reload(self):
        value = self.r.run(['systemctl', 'show', self.UNIT, '-p', 'NeedDaemonReload', '--value'], timeout=30,
                           operation='native Wazuh agent unit reload state').stdout.strip()
        if value not in ('yes', 'no'):
            raise Refused('the systemd reload state of the Wazuh agent unit could not be read')
        return value == 'yes'

    def ensure(self):
        with HostWriter(self.root).guard(self.owner, 'agent'):
            self.directory()
            written = not self.current()
            if written:
                self.write()
            reload = written or self.needs_reload()
            if reload:
                self.r.run(['systemctl', 'daemon-reload'], timeout=120, operation='reload systemd for the wazuh-agent start budget')
            return {'changed': reload, 'budget': AGENT_START_BUDGET}


class Agent(Transaction):
    POLICY_HOOK = '/usr/sbin/policy-rc.d'
    POLICY_TEMP = '#!/bin/sh\nexit 101\n'
    def __init__(self, family, **kwargs):
        super().__init__('agent', **kwargs)
        if family not in ('Debian', 'RedHat'):
            raise Refused('unsupported agent package backend')
        self.family = family

    def pin_path(self):
        return '/etc/apt/preferences.d/pilot-wazuh-agent' if self.family == 'Debian' else '/etc/yum.repos.d/wazuh.repo'

    def guard(self):
        return PackageGuard(self.family, self.r, self.root)

    def audit_runtime(self): return AuditRuntime(self.r)

    def whodata_ensure(self, owner):
        """Leave the who-data endpoint of an EL ordinary apply live and connected, or refuse with a typed reason.

        RedHat family only: Debian's auditd ships its own af_unix and its behavior is not changed here. The
        endpoint is judged without naming its listener (AuditRuntime.parse_streams), and a kernel watch is
        required only after this call's own agent restart: a host whose watches were flushed by another role
        while the endpoint and the connection survived stays a no-op, so a second apply reports no change.
        Mutation happens only when needed and at most once each: an endpoint that is a listening socket with a
        connected syscheckd is only verified; a listener with no connected syscheckd after a bounded grace costs
        at most one agent restart and no signal; a missing endpoint under an active plugin costs one SIGHUP to
        auditd, a bounded wait for the listening endpoint, then at most one agent restart (a syscheckd that started
        without an endpoint silently fell back to real-time, so it must start after it) and proof that the stream
        and at least one wazuh_fim watch exist. `changed` is true iff this call sent the SIGHUP or restarted.

        The restart is issued only once no reload or restart of wazuh-agent.service is in flight (Issue #330): on
        a fresh host Wazuh runs its own `restart.sh agent reload` when the first shared configuration arrives,
        and a `systemctl restart` issued during it is merged into that job, which leaves the old syscheckd (started
        before the endpoint existed) running; this was observed in the Issue #330 vm-target run. The instant the
        endpoint was first seen listening is taken as a boot-clock mark. The mark is read after the first
        observation of the listener (the poll cadence plus the 10 ms truncation of the boot clock), so a syscheckd
        that started after the endpoint bound but before that observation (about 0.6 s at most) counts as stale and
        gets the immediate restart: conservative, it cannot yield a false success; a process that started before the
        endpoint was listening can never pass.

        After the settle the agent's syscheckd is looked at once more before anything is restarted. Exactly one
        syscheckd that started at or after the mark (it came up after the endpoint, e.g. spawned by Wazuh's own
        reload) is NOT restarted: it is given READY_WAIT to be connected with at least one wazuh_fim watch, and if it
        is, the call succeeds without a restart. In the observed run a restart issued right after the settle killed
        such a syscheckd after its who-data engine started and before it armed, and the next syscheckd's audit health
        check failed, so it never armed: a correlation, the mechanism is unproven. Only if that syscheckd did not
        arm in time, or there is none, more than one, or one older than the mark, is the one restart issued. After
        the window the settle is checked again (a Wazuh reload can start inside it), for another bounded
        SETTLE_WAIT, and a unit that does not settle is refused with the same text and no restart; the paths with no
        window go to the restart straight after the first settle. After the restart exactly one syscheckd must be
        running in the service's cgroup and it must have started at or after the mark. Worst case: PLUGIN 60 +
        LISTENER 30 + SETTLE 465 + READY 60 (the chance given to a post-endpoint syscheckd) + SETTLE 465 (again, only
        after that window) + restart (up to AGENT_RESTART_WAIT = 375) + READY 60 seconds (Issue #475 derived SETTLE and
        the restart bound from the agent's start budget; a broken configuration still ends each wait at once, only a
        unit that really stays in flight uses it). No Wazuh process is ever signalled or killed by
        pilot other than through that one `systemctl restart`.

        Everything else is a typed refusal that changes nothing further, each with its own fixed text: a plugin
        that never becomes active (af_wazuh.conf is written by the agent's first start, so it is awaited
        first), an endpoint that is not a socket, a socket nobody listens on, an endpoint that does not appear
        after the signal (this step does not restart the agent), an agent service still reloading or restarting
        after SETTLE_WAIT (this step does not restart the agent; a SIGHUP already sent stays), a syscheckd older than the mark
        that survived the restart, and after the restart: not exactly one syscheckd, the endpoint no longer
        listening, a syscheckd that did not connect, or a connection without a wazuh_fim watch. Any /proc or
        systemctl probe that cannot be read is a refusal too. This runs under the host-wide writer owner and the
        component lock of the ordinary apply.

        "Does not restart the agent" is about this step's own command only. The playbook's rescue (unchanged
        ConfigSnapshots.restore) restores ossec.conf and /etc/hosts when this apply also changed them and then runs
        `systemctl restart wazuh-agent` if the agent was active before; it does not wait for the unit to settle.
        The no-op path (listening endpoint, connected syscheckd) probes no agent unit, signals and restarts nothing and
        reads no audit rules; its only new action is one read-only /proc/uptime read, which is a refusal if unreadable.
        """
        if self.family != 'RedHat':
            raise Refused('the who-data endpoint ensure supports only the RedHat family')
        with self.lock(owner=owner):
            self.idle()
            runtime = self.audit_runtime()
            repair, mark, signalled = False, None, False

            def listening():
                # The mark is the boot clock read right after the endpoint was first observed listening, in every
                # path that can lead to the restart: it is never earlier than the instant the endpoint appeared.
                nonlocal mark
                if not runtime.listening(): return False
                if mark is None: mark = runtime.boot_ticks()
                return True
            if runtime.endpoint_kind() == 'absent':
                if not runtime.poll(runtime.plugin_active, runtime.PLUGIN_WAIT):
                    raise Refused('the Wazuh audit plugin is not active, so no who-data endpoint can exist')
                if runtime.endpoint_kind() == 'absent':
                    runtime.reload_plugins()
                    signalled = True
                    if not runtime.poll(listening, runtime.LISTENER_WAIT):
                        raise Refused('external audit endpoint did not appear after reloading the audit daemon')
                    repair = True
            if not repair:
                if not runtime.poll(listening, runtime.LISTENER_WAIT):
                    raise Refused('the external audit endpoint socket has no listener')
                repair = not runtime.poll(runtime.connected, runtime.CLIENT_GRACE)
            if not repair:
                return {'changed': False}
            if mark is None:
                # Unreachable while every path to a restart passed a successful listening() observation; kept so that
                # a missing mark is a typed refusal and never a comparison against None.
                raise Refused('the audit endpoint was not observed listening, so no restart or proof of a fresh syscheckd is possible')

            def settle():
                if not runtime.poll(runtime.settled, runtime.SETTLE_WAIT):
                    raise Refused('the Wazuh agent service did not finish an in-flight reload or restart within the bound, so it was not restarted')
            settle()
            starts = runtime.syscheckd_starts()
            if len(starts) == 1 and starts[0] >= mark:
                # A syscheckd that came up after the endpoint was listening (spawned by Wazuh's own reload) is given
                # its bounded chance to arm instead of being killed while it initialises: in the observed Issue #330
                # run a restart right after the settle was followed by a syscheckd whose audit health check failed.
                # Nothing is signalled or killed here. If it did not arm, the settle is checked again (a Wazuh reload
                # may have started inside the window, and a restart issued during one is merged into it) and then the
                # one restart follows.
                watches = runtime.poll(runtime.fresh_armed, runtime.READY_WAIT)
                if watches:
                    return {'changed': signalled, 'watches': len(watches)}
                settle()
            self.r.run(['systemctl', 'restart', 'wazuh-agent'], timeout=AGENT_RESTART_WAIT,
                       operation='restart wazuh-agent so its who-data engine connects to the audit endpoint')
            return {'changed': True, 'watches': len(runtime.await_fresh_stream(mark))}

    def audit_check(self, item, stopped=False, ready=False, capture=None):
        self.audit_runtime().check(item.get('audit_runtime'), capture or self.capture_sources(recovery=True), stopped, ready)

    def hook_original(self, item):
        """Validate only sealed hook material; independent of live audit/data."""
        if self.family != 'Debian' or 'policy_hook' not in item: return None
        hook = item['policy_hook']
        path = path_shape(self.POLICY_HOOK, 'file', missing=True)
        if hook['path'] != self.POLICY_HOOK or hook['temporary_sha256'] != hashlib.sha256(self.POLICY_TEMP.encode()).hexdigest():
            raise Refused('policy hook authority escaped its exact resource')
        expected = item['capture']['nodes'].get(str(path))
        if bool(expected) != hook['present'] or expected != hook['node']:
            raise Refused('original policy hook differs from sealed cold capture')
        if hook['present']:
            entry = hook['archive']
            if entry not in item['archives'] or entry['path'] != self.POLICY_HOOK:
                raise Refused('policy hook archive escaped its original transaction')
            private_file(entry['archive'], item['backup'])
            if digest(entry['archive']) != entry['sha256']:
                raise Refused('original policy hook archive checksum mismatch')
            try:
                with tarfile.open(entry['archive'], 'r:') as archive:
                    members = archive.getmembers()
                    if len(members) != 1 or members[0].name != path.name or not members[0].isfile():
                        raise Refused('original policy hook archive is not a single regular file')
                    content = archive.extractfile(members[0])
                    if content is None or hashlib.sha256(content.read()).hexdigest() != expected['sha256']:
                        raise Refused('original policy hook payload is not its sealed bytes')
            except tarfile.TarError as exc:
                raise Refused('original policy hook archive is unreadable') from exc
        elif str(path) not in item['capture']['absent'] or hook['archive'] is not None:
            raise Refused('policy hook absence is not its sealed original state')
        return hook

    def hook_matches(self, hook):
        path = path_shape(self.POLICY_HOOK, 'file', missing=True)
        if not path.exists(): return not hook['present']
        if not hook['present']: return False
        actual = ClosedCapture.take({str(path): 'file'}, self.root, sealed=True)['nodes'][str(path)]
        return {key: value for key, value in actual.items() if key != 'identity'} == {key: value for key, value in hook['node'].items() if key != 'identity'}

    def hook_current_owned(self, hook):
        if self.hook_matches(hook): return
        path = path_shape(self.POLICY_HOOK, 'file', missing=True)
        # A stopped native module may have moved the original aside or be
        # between atomic creation and chmod. These are recorded owned gaps.
        if not path.exists(): return
        info = path.stat()
        if (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) not in (0o600, 0o755)
                or digest(path) != hook['temporary_sha256']):
            raise Refused('unknown foreign policy hook drift; refusing overwrite')

    def hook_prepare(self, owner):
        with self.lock(owner=owner):
            item = self.owned(owner, ('installing', 'recovering'))
            self.audit_check(item, stopped=True)
            hook = self.hook_original(item)
            if hook is None: raise Refused('installer has no sealed policy hook authority')
            self.hook_current_owned(hook)
            item['hook_state'] = 'preparing'
            self.write(item, item['phase'])
            atomic_text(self.POLICY_HOOK, self.POLICY_TEMP, private=True)
            path = path_shape(self.POLICY_HOOK, 'file'); path.chmod(0o755); sync_file(path)
            item['hook_state'] = 'prepared'
            self.write(item, item['phase'])
            return {'prepared': True}

    def hook_cleanup(self, owner, confirmed=False):
        if not confirmed:
            raise Refused('policy hook cleanup requires confirmation previous installer jobs stopped')
        with self.lock(owner=owner):
            item = self.owned(owner)
            hook = self.hook_original(item)
            if hook is None: return {'changed': False}
            self.hook_current_owned(hook)
            if hook['present']:
                if not self.hook_matches(hook):
                    entry = hook['archive']
                    self.restore(self.POLICY_HOOK, entry['archive'], entry['sha256'])
                else:
                    sync_file(Path(self.POLICY_HOOK))
            else:
                durable_unlink(self.POLICY_HOOK)
            if not self.hook_matches(hook):
                raise Refused('original global policy hook was not restored')
            item['hook_state'] = 'restored'
            self.write(item, item['phase'])
            return {'changed': False, 'restored': True}

    def hook_verify(self, item):
        hook = self.hook_original(item)
        if hook is not None and not self.hook_matches(hook):
            raise Refused('original global policy hook must be restored before native proof')

    def policy_stage_file(self, owner):
        if not re.fullmatch('[a-f0-9]{32}', owner):
            raise Refused('invalid policy-stage owner')
        return self.root / ('agent-policy-' + owner) / 'stage.json'

    def prepare_policy_stage(self, owner, plan):
        actual = agent_plan(self.installed(), plan['manager'], plan['version'], True)
        if not actual['change'] or any(plan[key] != actual[key] for key in ('installed', 'version', 'package', 'manager', 'change')):
            raise Refused('policy stage does not match the native compatible upgrade plan')
        guard = self.guard()
        before = guard.snapshot()
        if self.family == 'Debian' and before['installed'] != plan['installed']:
            raise Refused('native APT installed policy differs from the package probe')
        folder = private_dir(self.policy_stage_file(owner).parent)
        overlays = {}
        providers, keyring = {}, None
        if self.family == 'RedHat':
            for package in (plan['installed'], plan['package']):
                overlays[package] = guard.overlay(owner, package, plan['installed'])
                providers[package] = guard.official_rpm_provider(overlays[package], package)
            keyring = guard.official_rpm_keyring(owner)
        item = {'owner': owner, 'family': self.family, 'installed': plan['installed'], 'package': plan['package'],
                'policy_before': before, 'overlays': overlays, 'providers': providers, 'keyring': keyring}
        atomic_json(folder / 'stage.json', item)
        return item

    def load_policy_stage(self, owner):
        filename = self.policy_stage_file(owner)
        private_file(filename, filename.parent)
        item = json.loads(filename.read_text())
        if item['owner'] != owner or item['family'] != self.family:
            raise Refused('policy stage belongs to another writer/backend')
        self.guard().nevra(item['installed']); self.guard().nevra(item['package'])
        if self.family == 'RedHat':
            if set(item['overlays']) != {item['installed'], item['package']}:
                raise Refused('policy stage has an unsupported package set')
            for overlay in item['overlays'].values():
                self.guard().verify_overlay(overlay, owner)
        return item

    def authorize_apt(self, owner, package, stage=False, artifact=''):
        with self.lock(owner=owner):
            if self.family != 'Debian':
                raise Refused('APT authorization requires the Debian backend')
            item = self.active()
            if stage:
                if item:
                    raise Refused('package downloads cannot reuse installation/recovery authority')
                prepared = self.load_policy_stage(owner)
                if artifact or package not in (prepared['installed'], prepared['package']):
                    raise Refused('APT stage escaped its exact prepared versions')
                if self.installed() != prepared['installed'] or not self.guard().same_context(prepared['policy_before'], self.guard().snapshot()):
                    raise Refused('native package/policy changed since stage admission')
            else:
                item = self.owned(owner, ('installing', 'recovering'))
                self.audit_check(item, stopped=True)
                expected = item['package'] if item['phase'] == 'installing' else item['installed']
                info = item['packages'].get(expected)
                if package != expected or not info or artifact != info['path']:
                    raise Refused('APT installation escaped its exact owned retained artifact')
                private_file(artifact, item['backup'])
                if digest(artifact) != info['sha256']:
                    raise Refused('authorized APT artifact changed')
            return self.guard().apt_plan(package, artifact)

    def authorize_rpm(self, owner, recovery=False):
        item = self.owned(owner, ('recovering',) if recovery else ('installing',))
        package = item['installed'] if recovery else item['package']
        self.validate_packages(item)
        artifact = item['packages'][package]['path']
        guard = self.guard()
        guard.verify_official_rpm(artifact, item['packages'][package]['provider'], item['policy_stage']['keyring'], owner)
        config = guard.artifact_plan(item['policy_stage']['overlays'][package], owner, artifact, package,
                                     recovery=recovery and self.installed() != package, reinstall=self.installed() == package)
        return {'package_path': artifact, 'dnf_conf_file': config,
                'dnf_action': 'reinstall' if self.installed() == package else 'downgrade' if recovery else 'install'}

    def protect_package(self, owner):
        with self.lock(owner=owner):
            item = self.active()
            package = self.installed()
            if item:
                self.owned(owner, ('installing',))
                self.audit_check(item)
                if package != item['package']:
                    raise Refused('cannot advance native protection before the exact target is installed')
            if not package:
                raise Refused('cannot protect an absent Wazuh agent package')
            return self.guard().protect(package)

    def policy_ownership(self, owner):
        with self.lock(owner=owner):
            if self.active():
                self.owned(owner, ('installing',))
                self.audit_check(self.active())
            state = self.guard().ownership()
            return {'checked': True, 'prerequisite_plugin_present': state.get('plugin', {}).get('present')}

    def fresh_rpm(self, owner, plan):
        # The owner names private directories; it is this run's random token.
        if not isinstance(owner, str) or not re.fullmatch('[a-f0-9]{32}', owner):
            raise Refused('invalid private RPM stage owner')
        with self.lock(owner=owner):
            self.idle()
            if self.family != 'RedHat' or self.installed() or plan != agent_plan('', plan['manager'], plan['version']):
                raise Refused('fresh RPM stage requires the current compatible fresh plan')
            # A stage that fails or is refused leaves nothing behind: only directories this call
            # created are removed (a pre-existing one is never touched). A successful stage keeps
            # both, because the playbook installs the staged RPM from them right afterwards.
            created = [path for path in (self.root / ('agent-policy-' + owner), self.root / ('rpm-fresh-' + owner))
                       if not (path.exists() or path.is_symlink())]
            try:
                return self.stage_fresh_rpm(owner, plan)
            except BaseException:
                # The original refusal is the truth to report; a leftover root-private directory
                # that cannot be removed must not replace it.
                for path in created:
                    with contextlib.suppress(OSError):
                        if path.is_dir() and not path.is_symlink():
                            shutil.rmtree(path)
                raise

    def source_specs(self):
        specs = {'/var/ossec': 'directory', '/etc/hosts': 'file', self.pin_path(): 'file',
                 '/etc/audit/plugins.d/af_wazuh.conf': 'linked-file'}
        if self.family == 'RedHat':
            specs.update({PackageGuard.MAIN: 'file', PackageGuard.PLUGIN: 'file', PackageGuard.LOCKS: 'file'})
        else:
            specs[self.POLICY_HOOK] = 'file'
        return specs

    def capture_sources(self, sealed=False, recovery=False):
        specs = self.source_specs()
        path_shape(Path('/etc/audit/plugins.d/af_wazuh.conf').parent, 'directory')
        missing = tuple(specs) if recovery else tuple(name for name in specs if name != '/var/ossec')
        capture = (ClosedCapture.take(specs, self.root, missing=missing, sealed=True) if sealed
                   else ScopeLayout.inspect(specs, self.root, missing=missing, purpose='agent-capture'))
        capture['managed_files'] = self.managed_files(capture, missing=recovery)
        plugin = str(Path('/etc/audit/plugins.d/af_wazuh.conf'))
        if plugin in capture['nodes'] and not recovery:
            internal = ClosedCapture.resolve_link(Path('/var/ossec/etc/af_wazuh.conf'), capture['nodes'],
                                                 [Path(root) for root in capture['roots']])
            if sorted([plugin, internal]) not in capture['hardlinks']:
                raise Refused('component audit plugin must be the exact captured two-link pair')
        return capture

    def source_paths(self):
        specs = self.source_specs()
        self.capture_sources()
        return [name for name in specs if Path(name).exists()]

    def managed_files(self, capture=None, missing=False):
        # These files are directly read/written by enrollment/configuration;
        # preserving only an alias would omit their effective old contents.
        if capture is None:
            capture = ScopeLayout.inspect(self.source_specs(), self.root, missing=tuple(self.source_specs()) if missing else
                                         tuple(name for name in self.source_specs() if name != '/var/ossec'),
                                         purpose='agent-managed')
        managed = {}
        for filename in ('/var/ossec/etc/client.keys', '/var/ossec/etc/ossec.conf'):
            try:
                effective = ClosedCapture.resolve_link(Path(filename), capture['nodes'], [Path(root) for root in capture['roots']])
            except Refused:
                if missing:
                    continue
                raise
            if capture['nodes'][effective]['type'] != 'file':
                raise Refused('managed agent identity/configuration must resolve to a captured regular file')
            managed[str(Path(filename))] = {'effective': effective,
                                          'sha256': ClosedCapture.file_hash(effective, capture['nodes'][effective]['identity'])}
        return managed

    def validate_agent_layout(self, item, recovery=False):
        pin = self.pin_path()
        expected = set(self.source_specs()) - set(item['absent_sources'])
        if (set(item['paths']) != expected or '/var/ossec' not in expected
                or len(item['absent_sources']) != len(set(item['absent_sources']))
                or not set(item['absent_sources']).issubset(set(self.source_specs()) - {'/var/ossec'})
                or item['pin_state']['path'] != pin or item['pin_state']['present'] != (pin in expected)):
            raise Refused('agent selected recovery sources escaped their exact allowed scope')
        self.capture_sources(recovery=recovery)
        if not recovery and set(self.source_paths()) != expected:
            raise Refused('agent source presence changed before cold backup')

    def validate_packages(self, item):
        if self.family == 'RedHat':
            self.guard().verify_rpm_keyring(item['policy_stage']['keyring'], item['owner'])
        if set(item['packages']) != {item['installed'], item['package']}:
            raise Refused('retained exact package set changed')
        for info in item['packages'].values():
            path = private_file(info['path'], item['backup'])
            if digest(path) != info['sha256']:
                raise Refused('retained package checksum mismatch')

    def validate_stage_scope(self):
        if self.family == 'Debian':
            # A cache bind alias into agent data is also an output-scope escape,
            # even though it has no symlink components. Debian package writes
            # remain entirely in the sanctioned framework.
            cache = '/var/cache/apt/archives'
            restore_sources({'/var/ossec': 'directory', '/etc/hosts': 'file',
                             self.pin_path(): 'file', cache: 'directory'}, self.root,
                            missing=('/etc/hosts', self.pin_path()))

    def stage_preflight(self, owner, plan=None):
        with self.lock(owner=owner):
            self.idle()
            self.source_paths()
            self.validate_stage_scope()
            if self.family == 'RedHat':
                cache = self.root / 'rpm-stage'
                path_shape(cache, 'directory', missing=True)
                private_dir(cache)
                # Do not let stale aliases become DNF output destinations.
                for path in cache.glob('*'):
                    private_file(path, cache)
            result = {'ready': True}
            if plan is not None:
                prepared = self.prepare_policy_stage(owner, plan)
                result['dnf_configs'] = {package: value['config'] for package, value in prepared['overlays'].items()}
            return result

    def capture_pin(self):
        path = path_shape(self.pin_path(), 'file', missing=True)
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise Refused('unsafe agent pin state')
        return {'path': self.pin_path(), 'present': path.exists(),
                'sha256': digest(path) if path.exists() else None}

    def verify_pin(self, item, target=False):
        expected = item['target_pin_state'] if target else item['pin_state']
        if expected['path'] != self.pin_path() or self.capture_pin() != expected:
            raise Refused('agent version pin does not match the verified transaction state')

    def restore_absence(self, item):
        self.validate_agent_layout(item, recovery=True)
        expected = item['absent_sources']
        if item['absent_pins'] != expected or set(expected) & set(item['paths']):
            raise Refused('agent absence restoration escaped its recorded scope')
        for filename in expected:
            if self.family != 'RedHat' or filename != PackageGuard.LOCKS:
                durable_unlink(filename)

    def verify_managed_pin(self, installed):
        return self.guard().verify(installed)

    def installed(self):
        if self.family == 'Debian':
            result = self.r.run(['dpkg-query', '-W', '-f=${Status}\t${Version}\t${Architecture}', 'wazuh-agent'], allowed=(0, 1))
            if result.returncode == 1:
                # Native local capture 2026-11-03: absence is rc1, empty stdout,
                # and this exact C-locale diagnostic; query errors are distinct.
                if result.stdout or result.stderr.strip() != 'dpkg-query: no packages found matching wazuh-agent':
                    raise Refused('Debian installed-package probe failed')
                return ''
            fields = result.stdout.split('\t')
            if len(fields) != 3 or fields[0] not in ('install ok installed', 'hold ok installed') or fields[2] != 'amd64':
                raise Refused('unknown agent package state or architecture')
            return fields[1]
        result = self.r.run(['rpm', '-q', '--qf', '%{VERSION}-%{RELEASE}\t%{ARCH}', 'wazuh-agent'], allowed=(0, 1))
        if result.returncode == 1:
            # rpm rc=1 is only treated as absent for its native not-installed
            # response. Database/query errors must never become fresh installs.
            if result.stdout.strip() != 'package wazuh-agent is not installed':
                raise Refused('RPM installed-package probe failed')
            return ''
        fields = result.stdout.split('\t')
        if len(fields) != 2 or fields[1] != 'x86_64':
            raise Refused('unknown agent RPM architecture')
        return fields[0]

    def check(self, manager='', requested='', upgrade=False, owner=None):
        with self.lock(owner=owner, reader=True):
            self.idle()
            return agent_plan(self.installed(), manager, requested, upgrade)

    def package_archives(self, installed, target):
        # The sanctioned package framework populates this authenticated cache
        # before reserve/quiesce. Copy exact old and new artifacts privately.
        result = {}
        self.validate_stage_scope()
        if self.family == 'Debian':
            filename = Path(__file__).with_name('apt-exact-stage.py')
            spec = importlib.util.spec_from_file_location('pilot_apt_exact_stage', filename)
            if spec is None or spec.loader is None:
                raise Refused('shared APT stage verifier is unavailable')
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            try:
                for release in (installed, target):
                    if release:
                        verified = module.verify({'wazuh-agent': release})[0]
                        provider = module.verify_wazuh_source({'wazuh-agent': release})[release]
                        if (provider['sha256'] != verified['sha256']
                                or Path(verified['path']).name != 'wazuh-agent_' + release + '_amd64.deb'):
                            raise ValueError('official provider differs from staged bytes')
                        result[release] = {'path': Path(verified['path']), 'sha256': verified['sha256'], 'provider': provider}
            except (ValueError, KeyError, OSError, ImportError, SystemError, subprocess.SubprocessError) as exc:
                raise Refused('exact staged Debian artifact failed authenticated metadata validation') from exc
            return result
        cache = self.root / 'rpm-stage'
        path_shape(cache, 'directory')
        if cache.stat().st_uid != os.geteuid() or stat.S_IMODE(cache.stat().st_mode) != 0o700:
            raise Refused('unsafe private RPM staging directory')
        for path in cache.glob('*.rpm'):
            private_file(path, cache)
        marker = HostWriter(self.root).active()
        if not marker or marker['component'] != 'agent':
            raise Refused('RPM verification requires its exact agent writer')
        prepared = self.load_policy_stage(marker['owner'])
        for path in cache.glob('*.rpm'):
            path = private_file(path, cache)
            signature = self.r.run(['rpmkeys', '-Kv', path]).stdout
            if not re.search(r'Signature.*: OK', signature):
                raise Refused('staged RPM lacks a verified trusted signature')
            value = self.r.run(['rpm', '-qp', '--qf', '%{NAME}\n%{VERSION}-%{RELEASE}\n%{ARCH}', path]).stdout.splitlines()
            if len(value) == 3 and value[0] == 'wazuh-agent' and value[2] == 'x86_64':
                if value[1] not in (installed, target):
                    continue
                provider = prepared['providers'][value[1]]
                self.guard().verify_official_rpm(path, provider, prepared['keyring'], marker['owner'])
                if value[1] in result and result[value[1]]['sha256'] != digest(path):
                    raise Refused('ambiguous staged same-NEVRA RPM bytes')
                result[value[1]] = {'path': path, 'sha256': digest(path), 'provider': provider}
        for expected in (installed, target):
            if expected and expected not in result:
                raise Refused('exact signed package artifact missing before downtime')
        return result

    def reserve(self, owner, plan):
        with self.lock(owner=owner):
            self.idle()
            if not plan.get('installed') or not plan.get('change'):
                raise Refused('durable agent transactions are only for existing enrolled-agent upgrades')
            if self.installed() != plan['installed']:
                raise Refused('installed package changed since compatibility probe')
            admission = self.capture_sources()
            runtime = self.audit_runtime().snapshot(admission)
            paths = [name for name in self.source_specs() if Path(name).exists()]
            self.validate_stage_scope()
            keys = Path('/var/ossec/etc/client.keys')
            if keys.stat().st_size == 0:
                raise Refused('controlled upgrade requires an existing enrolled agent identity')
            effective_keys = ClosedCapture.resolve_link(keys, admission['nodes'], [Path(root) for root in admission['roots']])
            keys_hash = ClosedCapture.file_hash(effective_keys, admission['nodes'][effective_keys]['identity'])
            if not self.policy_stage_file(owner).exists():
                self.prepare_policy_stage(owner, plan)
            prepared = self.load_policy_stage(owner)
            packages = self.package_archives(plan['installed'], plan['package'])
            for release, artifact in packages.items():
                if release in (plan['installed'], plan['package']):
                    retained_source = path_shape(artifact['path'], 'file')
                    if retained_source.stat().st_uid != os.geteuid():
                        raise Refused('staged package has a different owner')
            pin = self.pin_path()
            policy_before = self.guard().snapshot()
            if not self.guard().same_context(prepared['policy_before'], policy_before):
                raise Refused('native package policy changed between staging and reservation')
            self.capacity(paths)
            active = self.r.run(['systemctl', 'is-active', 'wazuh-agent'], allowed=(0, 3, 4)).returncode == 0
            enabled = self.r.run(['systemctl', 'is-enabled', 'wazuh-agent'], allowed=(0, 1, 3, 4)).stdout.strip()
            if enabled not in ('enabled', 'disabled'):
                raise Refused('unsupported previous agent service enablement state')
            if self.source_paths() != paths:
                raise Refused('agent source presence changed before reservation')
            admission = self.capture_sources()
            self.audit_runtime().check(runtime, admission)
            if digest(keys) != keys_hash:
                raise Refused('agent identity changed before reservation')
            plugin_present = Path('/etc/audit/plugins.d/af_wazuh.conf').exists()
            absent = [name for name in self.source_specs() if name not in paths]
            item = self.begin(owner, dict(plan, active=active, enabled=enabled, family=self.family,
                                          paths=paths, absent_pins=absent, absent_sources=absent,
                                          audit_plugin_present=plugin_present, admission_capture=admission,
                                          pin_state=self.capture_pin(), keys=keys_hash,
                                          policy_before=policy_before, policy_stage=prepared, audit_runtime=runtime))
            item['packages'] = {}
            for release, artifact in packages.items():
                if release not in (plan['installed'], plan['package']):
                    continue
                path_shape(artifact['path'], 'file')
                destination = Path(item['backup']) / artifact['path'].name
                if destination.exists() or destination.is_symlink():
                    raise Refused('retained package destination already exists')
                shutil.copy2(artifact['path'], destination)
                private_file(destination, item['backup'])
                if digest(destination) != artifact['sha256']:
                    raise Refused('signed package changed between staging and private retention')
                sync_file(destination)
                item['packages'][release] = {'path': str(destination), 'sha256': artifact['sha256'],
                                             'provider': artifact.get('provider')}
            self.write(item, 'staged')
            return {'backup': item['backup'], 'changed': False}

    def cold_backup(self, owner):
        with self.lock(owner=owner):
            item = self.owned(owner, ('staged',))
            self.validate_agent_layout(item)
            self.audit_check(item)
            self.verify_pin(item)
            self.validate_packages(item)
            self.write(item, 'stopping')
            if item['installed']:
                self.r.run(['systemctl', 'stop', 'wazuh-agent'], timeout=90)
                if self.r.run(['systemctl', 'is-active', 'wazuh-agent'], allowed=(0, 3, 4)).returncode == 0:
                    raise Refused('agent failed to quiesce')
            item['capture'] = self.capture_sources(sealed=True)
            self.audit_check(item, stopped=True, capture=item['capture'])
            self.write(item, 'stopping')
            item['archives'] = []
            for index, path in enumerate(item['paths']):
                archive = str(Path(item['backup']) / ('agent-state-' + str(index) + '.tar'))
                excluded = [AuditRuntime.endpoint()] if item['audit_runtime'] and Path(path) == Path('/var/ossec') else []
                item['archives'].append({'path': path, 'archive': archive,
                                         'sha256': self.archive(path, archive, capture=item['capture'], excluded=excluded)})
            ClosedCapture.verify(item['capture'], self.root)
            self.validate_agent_archives(item)
            keys = Path('/var/ossec/etc/client.keys')
            if (digest(keys) if keys.is_file() else None) != item['keys']:
                raise Refused('agent identity changed before cold backup completed')
            self.write(item, 'backed-up')
            return {'changed': False}

    def authorize_install(self, owner):
        with self.lock(owner=owner):
            item = self.owned(owner, ('backed-up',))
            self.validate_agent_archives(item)
            ClosedCapture.verify(item['capture'], self.root)
            self.audit_check(item, stopped=True)
            if self.family == 'Debian':
                path = str(Path(self.POLICY_HOOK))
                node = item['capture']['nodes'].get(path)
                item['policy_hook'] = {'path': self.POLICY_HOOK, 'present': node is not None, 'node': node,
                                       'archive': next((entry for entry in item['archives'] if entry['path'] == self.POLICY_HOOK), None),
                                       'temporary_sha256': hashlib.sha256(self.POLICY_TEMP.encode()).hexdigest()}
            self.write(item, 'installing')
            self.guard().protect(item['installed'])
            result = {'changed': False, 'package_path': item['packages'][item['package']]['path']}
            if self.family == 'RedHat':
                result.update(self.authorize_rpm(owner))
            return result

    def prepare_recovery(self, owner):
        with self.lock(owner=owner):
            item = self.owned(owner)
            self.validate_agent_layout(item, recovery=True)
            self.audit_check(item)
            action = AGENT_RECOVERY.get(item['phase'])
            if action == 'resume-old':
                # No package/data restore authority exists before a cold backup.
                self.restore_service(item)
                self.verify_old_state(item)
                self.finish(item, 'recovered-before-install')
                return {'reinstall': False, 'restored': True, 'need_commit': False}
            if action in ('verify-old', 'verify-target'):
                if action == 'verify-old':
                    self.restore_absence(item)
                self.verify_pin(item, target=action == 'verify-target')
                return {'reinstall': False, 'restored': True, 'need_commit': True,
                        'manager_host': item.get('manager_host', '')}
            if action != 'restore-old':
                raise Refused('agent transaction is not recoverable')
            if not item['installed']:
                raise Refused('fresh install failed; explicit cleanup required, journal retained')
            # Validate ALL old state before even a recovery package mutation.
            self.validate_agent_archives(item)
            self.hook_verify(item)
            old = item['packages'].get(item['installed'])
            if item['installed'] and (not old or digest(old['path']) != old['sha256']):
                raise Refused('old agent package is unavailable; journal retained')
            # kjelly/pilot#581: when the journal already proves the cold restore of this recovery completed (restore_completed),
            # the retained old package was reinstalled and the state restored by the earlier attempt, so neither is repeated:
            # a second reinstall and a second restore would discard what the restored agent has written since. The package must
            # still be exactly the old one, and that is proved before the agent is touched.
            completed = self.restore_completed(item)
            if completed and self.installed() != item['installed']:
                raise Refused('old exact package has not been reinstalled')
            self.r.run(['systemctl', 'stop', 'wazuh-agent'], timeout=90)
            if self.r.run(['systemctl', 'is-active', 'wazuh-agent'], allowed=(0, 3, 4)).returncode == 0:
                raise Refused('agent failed to quiesce before recovery')
            cold = self.capture_sources(sealed=True, recovery=True)
            self.audit_check(item, stopped=True, capture=cold)
            self.write(item, 'recovering')
            self.guard().protect(item['installed'], require_installed=False)
            result = {'reinstall': bool(item['installed']) and not completed, 'version': item['installed'],
                    'package_path': old['path'] if old else '', 'restored': False,
                    'need_commit': True, 'manager_host': item.get('manager_host', '')}
            if self.family == 'RedHat' and not completed:
                result.update(self.authorize_rpm(owner, recovery=True))
            return result

    def validate_agent_archives(self, item):
        self.validate_agent_layout(item, recovery=True)
        self.validate_packages(item)
        allowed = set(self.source_specs())
        if not set(item['paths']).issubset(allowed) or {entry['path'] for entry in item['archives']} != set(item['paths']):
            raise Refused('agent recovery path scope is invalid')
        disjoint(item['paths'], self.root)
        if item['capture']['roots'] != {str(Path(name)): kind for name, kind in self.source_specs().items()} or not item['capture']['sealed']:
            raise Refused('agent cold capture escaped its exact bounded source set')
        if item['capture']['absent'] != sorted(str(Path(name)) for name in item['absent_sources']):
            raise Refused('agent cold capture absence differs from the admitted sources')
        for entry in item['archives']:
            private_file(entry['archive'], item['backup'])
            if canonical(entry['archive']).parent != canonical(item['backup']) or digest(entry['archive']) != entry['sha256']:
                raise Refused('agent recovery archive validation failed before restoration')
            self.audit_runtime().validate_archive(entry['path'], entry['archive'], item['capture'], item.get('audit_runtime'))

    @staticmethod
    def restored_archives(item):
        """What restore_state records once the cold restore is complete, and the one thing restore_completed accepts: the
        digest of every archive of THIS transaction, in order. Binding the record to the archives keeps it from ever being
        taken for the proof of another transaction's restore (or of an archive that has since been replaced)."""
        return [entry['sha256'] for entry in item['archives']]

    @classmethod
    def restore_completed(cls, item):
        """Does the durable journal prove that the cold restore of this recovery already completed? (kjelly/pilot#581)

        restore_state writes `restored_archives` once, after the last step of the physical restore (every archive extracted,
        the absent sources removed, the hardlinks re-established and verified, each synced to disk), and BEFORE the proofs of
        availability, identity and pin that follow it. A failure in one of those proofs therefore leaves the restored state
        on disk with this record in the journal; a restore that was interrupted, or that has not started, leaves no record.
        The decision reads only that record: never the phase, which a completed restore shares with an unfinished one
        (`recovering`), and never anything that is merely present. A record that is missing, not a list, empty, or not exactly
        the digests of the archives of this transaction (an older coordinator wrote none; a journal can be edited) proves
        nothing, and the state is restored again, as it always was.
        This is the one definition: prepare_recovery and restore_state are its only readers. A rerun that finds it true must
        neither reinstall the old package nor restore the archives again, because what the restored agent has written since
        would be lost.
        """
        recorded = item.get('restored_archives')
        if not isinstance(recorded, list) or not recorded or not all(isinstance(value, str) for value in recorded):
            return False
        try:
            return recorded == cls.restored_archives(item)
        except (KeyError, TypeError):
            return False

    def restore_state(self, owner):
        with self.lock(owner=owner):
            item = self.owned(owner, ('recovering',))
            self.validate_agent_archives(item)
            self.hook_verify(item)
            if item['installed'] and self.installed() != item['installed']:
                raise Refused('old exact package has not been reinstalled')
            self.audit_check(item, stopped=True)
            # Decided before anything is changed (kjelly/pilot#581): a restore the journal proves complete is not repeated.
            completed = self.restore_completed(item)
            if not completed:
                for entry in item['archives']:
                    self.restore(entry['path'], entry['archive'], entry['sha256'], capture=item['capture'],
                                 runtime=self.audit_runtime(), proof=item.get('audit_runtime'))
                self.restore_absence(item)
            # Native protection stays on old while availability/identity are
            # proved; its exact original state is restored at final recovery.
            self.guard().protect(item['installed'])
            if not completed:
                deferred = [str(Path(PackageGuard.LOCKS))] if self.family == 'RedHat' else []
                ClosedCapture.relink(item['capture'], self.root, deferred=deferred)
                # Everything restored above is already on disk (each archive is synced when extracted, the absent sources and
                # the links when they are removed or made), and the agent is stopped for all of it, so a crash before this write
                # only restores again. After it, a rerun does not: the proofs below can fail and be repeated without the restore.
                item['restored_archives'] = self.restored_archives(item)
                self.write(item, 'recovering')
            self.verify_pin(item)
            self.hook_verify(item)
            self.audit_check(item, stopped=True)
            self.restore_service(item)
            self.audit_check(item, ready=item['active'])
            self.check_identity(item)
            self.write(item, 'restored')
            return {'changed': True, 'restored': True, 'need_commit': True}

    def finish_recovery(self, owner):
        with self.lock(owner=owner):
            item = self.owned(owner, ('restored', 'committed', 'recovered'))
            self.validate_agent_layout(item, recovery=True)
            self.managed_files()
            already_committed = item['phase'] == 'committed'
            expected = item['package'] if already_committed else item['installed']
            if self.installed() != expected:
                raise Refused('restored package version changed before recovery commit')
            self.check_identity(item)
            self.verify_pin(item, target=already_committed)
            runtime = self._runtime()
            if (already_committed and not runtime['active']) or (not already_committed and runtime['active'] != item['active']):
                raise Refused('previous agent availability changed before recovery commit')
            self.audit_check(item, ready=runtime['active'])
            self.hook_verify(item)
            if already_committed:
                self.guard().verify(item['package'])
            else:
                self.guard().restore_prior(item['policy_before'])
            self.finish(item, 'committed' if already_committed else 'recovered')
            return {'changed': False, 'restored': not already_committed}

    def restore_service(self, item):
        if item['enabled'] in ('enabled', 'disabled'):
            self.r.run(['systemctl', 'enable' if item['enabled'] == 'enabled' else 'disable', 'wazuh-agent'], timeout=60)
        # A start is given the agent's start budget (Issue #475); a stop keeps the SERVICE_WAIT it always had.
        self.r.run(['systemctl', 'start' if item['active'] else 'stop', 'wazuh-agent'],
                   timeout=AGENT_START_WAIT if item['active'] else SERVICE_WAIT)
        active = self.r.run(['systemctl', 'is-active', 'wazuh-agent'], allowed=(0, 3, 4)).returncode == 0
        if active != item['active']:
            raise Refused('previous agent availability was not restored')
        enabled = self.r.run(['systemctl', 'is-enabled', 'wazuh-agent'], allowed=(0, 1, 3, 4)).stdout.strip()
        if enabled != item['enabled']:
            raise Refused('previous agent enablement was not restored')

    def verify_old_state(self, item):
        if self.installed() != item['installed']:
            raise Refused('previous exact agent package was not restored')
        runtime = self._runtime()
        if runtime['active'] != item['active']:
            raise Refused('previous native agent availability was not restored')
        self.check_identity(item)
        self.verify_pin(item)
        self.hook_verify(item)
        self.audit_check(item, ready=item['active'])

    def check_identity(self, item):
        layout = self.capture_sources()
        keys = layout['managed_files'].get(str(Path('/var/ossec/etc/client.keys')))
        if (keys['sha256'] if keys else None) != item.get('keys'):
            raise Refused('agent enrollment identity changed')

    def commit(self, owner):
        with self.lock(owner=owner):
            item = self.owned(owner, ('installing',))
            self.validate_agent_layout(item, recovery=True)
            self.managed_files()
            if self.installed() != item['package']:
                raise Refused('agent effective package version does not match frozen target')
            native = self.r.run(['/var/ossec/bin/wazuh-control', 'info'], timeout=30).stdout
            if re.findall(r'^WAZUH_VERSION="v?(4\.14\.[0-9]+)"$', native, re.M) != [item['version']]:
                raise Refused('agent runtime Wazuh version probe failed')
            self.check_identity(item)
            if item['active'] and self.r.run(['systemctl', 'is-active', 'wazuh-agent'], allowed=(0, 3, 4)).returncode != 0:
                raise Refused('previously active agent is not active after upgrade')
            self.verify_managed_pin(item['package'])
            self.audit_check(item, ready=item['active'])
            self.hook_verify(item)
            for filename in ('/var/ossec/etc/ossec.conf', '/var/ossec/etc/client.keys', '/etc/hosts', self.pin_path()):
                sync_file(filename)
            item['target_pin_state'] = self.capture_pin()
            self.finish(item, 'committed')
            return {'changed': True, 'backup': item['backup']}

    def activate(self, owner):
        with self.lock(owner=owner):
            item = self.owned(owner, ('installing',))
            self.audit_check(item)
            self.restore_service(item)
            self.audit_check(item, ready=item['active'])
            return {'changed': False}

    def stage_fresh_rpm(self, owner, plan):
        guard = self.guard()
        overlay = guard.overlay(owner, plan['package'])
        provider = guard.official_rpm_provider(overlay, plan['package'])
        keyring = guard.official_rpm_keyring(owner)
        folder = private_dir(self.root / ('rpm-fresh-' + owner))
        for path in folder.iterdir(): private_file(path, folder)
        self.r.run(['dnf', '-c', overlay['config'], '-y', '--disableexcludes=wazuh',
                    '--setopt=gpgcheck=1', '--setopt=localpkg_gpgcheck=1', 'install', '--downloadonly',
                    '--downloaddir=' + str(folder), guard.nevra(plan['package'])], timeout=900,
                   operation='stage exact official fresh Wazuh RPM')
        matches = []
        for path in folder.glob('*.rpm'):
            private_file(path, folder)
            if digest(path) == provider['sha256']: matches.append(path)
        if len(matches) != 1:
            raise Refused('fresh RPM stage does not contain one exact official payload')
        path = matches[0]
        guard.verify_official_rpm(path, provider, keyring, owner)
        fields = self.r.run(['rpm', '-qp', '--qf', '%{NAME}\n%{VERSION}-%{RELEASE}\n%{ARCH}', path]).stdout.splitlines()
        if fields != ['wazuh-agent', plan['package'], 'x86_64']:
            raise Refused('fresh official RPM package identity mismatch')
        config = guard.verify_overlay(overlay, owner)
        return {'package_path': str(path), 'dnf_conf_file': config}

    def _runtime(self):
        package = self.installed()
        if not package:
            raise Refused('agent package is not installed')
        text = self.r.run(['/var/ossec/bin/wazuh-control', 'info'], timeout=30).stdout
        release = package.rsplit('-', 1)[0]
        if re.findall(r'^WAZUH_VERSION="v?(4\.14\.[0-9]+)"$', text, re.M) != [release]:
            raise Refused('installed agent and native binary release differ')
        result = {'version': release, 'active': self.r.run(['systemctl', 'is-active', 'wazuh-agent'], allowed=(0, 3, 4)).returncode == 0}
        keys = Path('/var/ossec/etc/client.keys')
        if keys.is_file() and keys.stat().st_size:
            lines = keys.read_text().splitlines()
            if len(lines) != 1 or len(lines[0].split()) != 4:
                raise Refused('unknown agent enrollment identity')
            fields = lines[0].split()
            result.update(id=fields[0], name=fields[1])
        return result

    def runtime(self, owner=None):
        with self.lock(owner=owner, reader=True):
            item = self.active()
            if item and (not owner or item['owner'] != owner):
                raise Refused('external agent reader cannot inspect an incomplete transaction')
            if item:
                self.owned(owner, ('installing', 'restored', 'committed', 'recovered'))
            return self._runtime()

    def verify(self, owner=None):
        with self.lock(owner=owner, reader=True):
            self.idle()
            result = self._runtime()
            if not result['active']:
                raise Refused('agent native service is inactive')
            installed = self.installed()
            guard = self.verify_managed_pin(installed)
            return dict(result, **{'pass': True, 'guard': guard['guard']})


def preview_attestation(args, assets):
    """Positive cleanup attestation for a desired-code preview foreground.

    "Settled" means no tool child of this invocation is in flight. Runner.run is
    the only child-spawn site and subprocess.run reaps its direct child on
    success, failure and timeout, so that holds whenever this process reports,
    including after an in-process refusal such as the central version gate. A
    descendant that still names or holds the transient scope is refused by
    cleanup's own /proc census (PreviewTools.remove), which retains scope and
    writer. Cleanup still requires this field to be literally true: a missing,
    false or foreign attestation leaves the scope and the writer retained.
    """
    return {'preview_children_settled': assets.settled if assets else True,
            'preview_owner': args.owner, 'preview_operation': args.operation,
            'preview_source_sha256': digest(Path(__file__))}


def is_root():
    return os.geteuid() == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['writer-inspect', 'writer-claim', 'writer-resume', 'writer-release',
                                         'central', 'central-verify', 'manager-version', 'verify-agent', 'agent-verify', 'agent-runtime', 'agent-check', 'agent-stage', 'agent-reserve', 'agent-backup',
                                         'agent-install', 'agent-recovery', 'agent-restore', 'agent-recovery-commit', 'agent-commit', 'agent-activate',
                                         'agent-policy-check', 'agent-protect', 'agent-apt-plan', 'agent-rpm-fresh',
                                         'agent-hook-prepare', 'agent-hook-cleanup', 'agent-whodata-ensure', 'agent-config-save', 'agent-config-restore',
                                         'agent-start-budget-ensure',
                                         'reader-tools-check', 'reader-enable-admit', 'reader-enable-expose', 'reader-enable-verify', 'reader-enable-complete', 'reader-enable-failed'])
    parser.add_argument('--version', default='')
    parser.add_argument('--legacy', default='')
    parser.add_argument('--manager', default='')
    parser.add_argument('--family', choices=['Debian', 'RedHat'], default='Debian')
    parser.add_argument('--owner', default='')
    parser.add_argument('--component', choices=['central', 'agent'], default='central')
    parser.add_argument('--mode', choices=['apply', 'recover', 'canary'], default='apply')
    parser.add_argument('--confirm-previous-stopped', action='store_true')
    parser.add_argument('--agent-id', default='')
    parser.add_argument('--agent-name', default='')
    parser.add_argument('--upgrade', action='store_true')
    parser.add_argument('--upgrade-only-from', default='')
    parser.add_argument('--preview', action='store_true')
    parser.add_argument('--recover', action='store_true')
    parser.add_argument('--canary', action='store_true')
    parser.add_argument('--stage', action='store_true')
    parser.add_argument('--artifact', default='')
    parser.add_argument('--operation', default='')
    parser.add_argument('--resource', default='')
    parser.add_argument('--path', default='')
    parser.add_argument('--resources', default='[]')
    parser.add_argument('--preview-tools-json',default='')
    parser.add_argument('--reader-desired-json', default='{}')
    parser.add_argument('--reader-checker-sha256', default='')
    parser.add_argument('--ack-rsyslog-downtime-and-replay', action='store_true')
    args = parser.parse_args()
    if not is_root():
        parser.error('Wazuh transactions require root')
    try:
        assets=None
        if args.upgrade_only_from and args.action != 'central':
            raise Refused('--upgrade-only-from is only valid for the central action')
        if args.preview_tools_json:
            if not args.preview or args.recover or args.action not in ('central','reader-enable-admit'):
                raise Refused('preview tool context is forbidden for this operation')
            request=json.loads(args.reader_desired_json)
            assets=preview_tools(json.loads(args.preview_tools_json),args.owner,args.operation,
                                 args.reader_checker_sha256,request.get('tools',{}))
        if args.action == 'writer-inspect':
            value = HostWriter().inspect()
        elif args.action == 'writer-claim':
            value = HostWriter().claim(args.owner, args.component, args.mode)
        elif args.action == 'writer-resume':
            value = HostWriter().resume(args.owner, args.component, args.mode, args.confirm_previous_stopped)
        elif args.action == 'writer-release':
            value = HostWriter().release(args.owner)
        elif args.action == 'manager-version':
            value = Central().observe_manager()
        elif args.action == 'verify-agent':
            value = Central().verify_agent(args.agent_id, args.agent_name, args.version)
        elif args.action == 'central-verify':
            if args.canary and not args.owner:
                foreground = uuid.uuid4().hex
                HostWriter().claim(foreground, 'central', 'canary')
                try:
                    value = Central().verify(True, foreground)
                finally:
                    HostWriter().release(foreground)
            else:
                value = Central().verify(args.canary, args.owner or None)
        elif args.action == 'central':
            value = Central().execute(desired(args.version, args.legacy), args.upgrade, args.preview, args.recover, args.owner,
                                      json.loads(args.reader_desired_json), args.reader_checker_sha256,
                                      args.ack_rsyslog_downtime_and_replay,assets,upgrade_only_from=args.upgrade_only_from)
        elif args.action == 'reader-tools-check':
            with HostWriter().guard(args.owner, 'central'):
                value = Reader.check_tool_destinations()
        elif args.action.startswith('reader-enable-'):
            value = ReplayReceipt(Central(),assets).operation(args.owner, args.operation,
                        args.action.removeprefix('reader-enable-'),
                        args.ack_rsyslog_downtime_and_replay, args.preview)
        elif args.action == 'agent-start-budget-ensure':
            value = AgentStartBudget(args.owner).ensure()
        elif args.action in ('agent-config-save', 'agent-config-restore'):
            snapshot = ConfigSnapshots(args.owner, args.operation)
            value = snapshot.save(args.resource, args.path) if args.action == 'agent-config-save' else snapshot.restore(json.loads(args.resources))
        else:
            agent = Agent(args.family)
            if args.action == 'agent-check':
                value = agent.check(args.manager, args.version, args.upgrade, args.owner or None)
            elif args.action == 'agent-stage':
                value = agent.stage_preflight(args.owner, json.load(sys.stdin))
            elif args.action == 'agent-policy-check':
                value = agent.policy_ownership(args.owner)
            elif args.action == 'agent-protect':
                value = agent.protect_package(args.owner)
            elif args.action == 'agent-apt-plan':
                value = agent.authorize_apt(args.owner, args.version, args.stage, args.artifact)
            elif args.action == 'agent-rpm-fresh':
                value = agent.fresh_rpm(args.owner, json.load(sys.stdin))
            elif args.action == 'agent-hook-prepare':
                value = agent.hook_prepare(args.owner)
            elif args.action == 'agent-hook-cleanup':
                value = agent.hook_cleanup(args.owner, args.confirm_previous_stopped)
            elif args.action == 'agent-whodata-ensure':
                value = agent.whodata_ensure(args.owner)
            elif args.action == 'agent-runtime':
                value = agent.runtime(args.owner or None)
            elif args.action == 'agent-verify':
                value = agent.verify(args.owner or None)
            elif args.action == 'agent-reserve':
                value = agent.reserve(args.owner, json.load(sys.stdin))
            else:
                method = {'agent-backup': agent.cold_backup, 'agent-install': agent.authorize_install,
                          'agent-recovery': agent.prepare_recovery, 'agent-restore': agent.restore_state,
                          'agent-commit': agent.commit, 'agent-activate': agent.activate,
                          'agent-recovery-commit': agent.finish_recovery}[args.action]
                value = method(args.owner)
        if args.preview_tools_json:
            value=dict(value,**preview_attestation(args,assets))
        print(json.dumps(value, sort_keys=True))
        return 0 if value.get('overall_success', True) else 2
    except Refused as exc:
        value=typed_error('refused',refusal_text(exc))
        if args.preview_tools_json and args.preview and args.action in ('central','reader-enable-admit') and not args.recover:
            value.update(preview_attestation(args,assets))
        print(json.dumps(value))
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        # Native JSON/config/tool failures may carry private values. Do not
        # expose tool stderr, argv, parsed documents or exception repr here.
        value=typed_error('native','native transaction probe or state operation failed; private journal retained if present')
        if args.preview_tools_json and args.preview and args.action in ('central','reader-enable-admit') and not args.recover:
            value.update(preview_attestation(args,assets))
        print(json.dumps(value))
        return 1


if __name__ == '__main__':
    sys.exit(main())
