"""Behavioral controls for the real Wazuh coordinator (no host mutation).

The coordinator is imported and driven in-process. Native commands (dpkg, rpm,
apt, dnf, docker, systemctl) are an explicit model: they prove the policy, the
parsing and the ordering of the real code, not VM/systemd/native evidence. The
private filesystem, flock and file-policy code run for real in temporary
directories; cold-backup recovery tests use real GNU tar and actual changed
filesystem data.
"""
import wazuh_hermetic  # noqa: F401  (tripwire first: no harness may touch real host state)
from wazuh_models import Docker, capture
import ast
import errno
import hashlib
import importlib.util
import contextlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
import shutil
import stat
import tempfile
import threading
import types
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest import mock


REPO = Path(__file__).resolve().parents[3]

# What Central.wait's refusal says up to its last probe's reason (kjelly/pilot#579): the shared wait's text. These tests only need a
# realistic text to feed refusal_text and the two readers of it; the exact composition is locked by wazuh_health_wait_test.py.
WAIT_TIMEOUT = ('central health wait timed out after 1200 seconds (stalled); shards red 29.4% init=0 reloc=0 unassigned=24; '
                'last probe: ')
# The same refusal when the shards could not be read: short enough that a three-part chain fits typed_error's 300 characters whole,
# for the tests that are about which links are printed and not about the cut.
UNREADABLE_WAIT_TIMEOUT = 'central health wait timed out after 1200 seconds (stalled); shards unknown; last probe: '


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, REPO / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


w = load('wazuh_transaction', 'playbooks/apply/files/wazuh-transaction.py')
HERMETIC_ROOT = wazuh_hermetic.sandbox(w)
apt = load('apt_exact_stage', 'playbooks/apply/files/apt-exact-stage.py')
ROOT_STARTED_ABSENT = not Path(w.ROOT).exists()

# No test creates host mounts. Feed the real mountinfo decoder an explicit
# disposable namespace, independent of the runner's sandbox/bind ancestry.
# Scope counterexamples replace this data, never the production validator.
RealMountTable = w.MountTable
MOUNT_NAMESPACE = {'text': '1 0 8:1 / / rw - ext4 /dev/synthetic rw\n'}
w.MountTable = lambda text=None: RealMountTable(MOUNT_NAMESPACE['text'] if text is None else text)


# `rpmkeys -Kv <rpm>`: native captures from the part-A target run (rpm 4.16 on AlmaLinux 9, a real
# Wazuh 4.14.9 RPM; native-captures/rpmkeys-Kv.<case>.rc<N>.txt). The return code of each case is the
# captured one. Two things the captures pin down:
#   * a TAMPERED payload still prints `Header V3 RSA/SHA256 Signature, key ID 29111145: OK` on its first
#     line, so the coordinator's line-level `Signature.*: OK` assertion alone cannot refuse it: only rpm's
#     non-zero status does (rc 1);
#   * an UNSIGNED package exits 0 with digest lines only, so only the line-level assertion refuses it.
# The *-rc0 shapes below are NOT captures: they are the captured text with the return code forced to 0, to
# prove the line-level assertion independently of rc.
def rpmkeys_kv(name, path):
    rc = int(re.search(r'\.rc([0-9])\.txt$', name)[1])
    first, rest = capture(name).split('\n', 1)
    return path + ':\n' + rest, rc


RPMKEYS_KV = {
    'signed': lambda path: rpmkeys_kv('rpmkeys-Kv.signed.rc0.txt', path),
    'digest-only': lambda path: rpmkeys_kv('rpmkeys-Kv.unsigned.rc0.txt', path),
    'nokey': lambda path: rpmkeys_kv('rpmkeys-Kv.nokey.rc1.txt', path),
    'tampered': lambda path: rpmkeys_kv('rpmkeys-Kv.tampered.rc1.txt', path),
    'truncated': lambda path: rpmkeys_kv('rpmkeys-Kv.truncated.rc1.txt', path),
    'nokey-rc0': lambda path: (rpmkeys_kv('rpmkeys-Kv.nokey.rc1.txt', path)[0], 0),
    'tampered-rc0': lambda path: (rpmkeys_kv('rpmkeys-Kv.tampered.rc1.txt', path)[0], 0),
    'empty': lambda path: ('', 0),
}


def package_row(version):
    return {'name': 'wazuh-agent', 'version': version, 'epoch': '0', 'arch': 'x86_64'}


class HermeticHarnessTests(unittest.TestCase):
    """The harnesses never reach real host state, even when run as root."""

    def test_the_tripwire_is_enforcing(self):
        self.assertEqual(wazuh_hermetic.MODE, 'enforce', 'PILOT_WAZUH_HERMETIC=record is for surveys only')

    def test_every_host_state_access_is_refused_before_it_reaches_the_host(self):
        for operation in (lambda: Path('/var/ossec/etc/client.keys').exists(),
                          lambda: open('/etc/hosts').read(),
                          lambda: os.stat('/etc/dnf/dnf.conf'),
                          lambda: os.listdir('/etc/apt/preferences.d'),
                          lambda: Path('/etc/apt/preferences.d/pilot-wazuh-agent').read_bytes(),
                          lambda: Path('/var/spool/rsyslog/pilot-wazuh').exists(),
                          lambda: os.listdir('/etc/rsyslog.d'),
                          lambda: Path('/etc/apparmor.d/usr.sbin.rsyslogd').read_bytes(),
                          lambda: Path('/var/lib/dpkg/info/rsyslog.md5sums').read_text(),
                          # Mutations of host state are refused too: as root they would succeed.
                          lambda: os.mkdir('/var/backups/pilot/hermetic-probe'),
                          lambda: Path('/etc/dnf/plugins/versionlock.list').write_text('x'),
                          lambda: Path('/usr/local/libexec/pilot-wazuh-heartbeat').write_text('x'),
                          lambda: os.rename('/tmp/definitely-absent', '/opt/pilot/probe')):
            with self.assertRaises(wazuh_hermetic.HostStateTouched):
                operation()
        # Control: ordinary temporary files are not host state.
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / 'x').write_text('ok')
            self.assertEqual((Path(temporary) / 'x').read_text(), 'ok')

    def test_default_coordinator_paths_are_redirected_to_a_private_tree(self):
        redirected = {'ROOT': w.ROOT, 'Reader.SPOOL': w.Reader.SPOOL, 'Reader.PROFILE': w.Reader.PROFILE,
                      'Reader.CONFIG': w.Reader.CONFIG, 'Reader.CHECKER': w.Reader.CHECKER,
                      'Reader.RSYSLOG': w.Reader.RSYSLOG}
        for name in ('POLICY', 'CONFIG', 'FEATURES', 'CACHE'):
            redirected['ReaderPrestart.' + name] = getattr(w.ReaderPrestart, name)
        redirected['PackageIntegrity.INFO'] = w.PackageIntegrity.INFO
        for name, value in redirected.items():
            self.assertIsNone(wazuh_hermetic.offending(value), name + ' still names real host state')
            self.assertTrue(str(value).startswith(str(HERMETIC_ROOT)), name)
            if name == 'ROOT':
                self.assertTrue(ROOT_STARTED_ABSENT, 'ROOT must start absent like a bare host')
            else:
                self.assertFalse(Path(value).exists(), name + ' must start absent like a bare host')

    def test_an_unredirected_native_policy_path_fails_loudly_instead_of_reading_the_host(self):
        # The guard's /etc/dnf constants are literals: a test that forgets to
        # point them at a temporary tree must trip, not read the runner's DNF.
        with self.assertRaises(wazuh_hermetic.HostStateTouched):
            w.PackageGuard('RedHat', Commands('RedHat')).dnf_context()
        with self.assertRaises(wazuh_hermetic.HostStateTouched):
            w.PackageGuard('Debian', Commands('Debian')).ownership()

    def test_modeled_absent_paths_never_reach_the_host(self):
        with wazuh_hermetic.absent('/etc/apt/preferences.d'):
            with self.assertRaises(FileNotFoundError):
                Path('/etc/apt/preferences.d/pilot-wazuh-agent').stat()
        with self.assertRaises(wazuh_hermetic.HostStateTouched):
            Path('/etc/apt/preferences.d/pilot-wazuh-agent').stat()
        with wazuh_hermetic.absent('/var/spool/rsyslog'):
            with self.assertRaises(FileNotFoundError):
                Path('/var/spool/rsyslog/pilot-wazuh').stat()
        with self.assertRaises(wazuh_hermetic.HostStateTouched):
            Path('/var/spool/rsyslog/pilot-wazuh').stat()


class TypedErrorContractTests(unittest.TestCase):
    """The no_log-hidden coordinator failure is disclosed from a typed field only.

    That is safe only while every Refused() message is a fixed literal. A single
    f-string or concatenation of tool output would put it on the user's screen.
    """
    DELIVERY = REPO / 'playbooks/files/pilot-wazuh-delivery'
    """The failure is disclosed from a typed field only, so no_log is not needed.

    That is safe only while every Refused() message is a fixed literal. A single
    f-string or concatenation of tool output would put it on the user's screen.
    """

    @staticmethod
    def enclosing(tree):
        owner = {}

        def visit(node, name):
            for child in ast.iter_child_nodes(node):
                scope = name
                if isinstance(child, (ast.FunctionDef, ast.ClassDef)):
                    scope = child.name if not name else name + '.' + child.name
                owner[child] = scope
                visit(child, scope)
        visit(tree, '')
        return owner

    def test_every_refused_message_is_a_fixed_literal_or_a_reviewed_composition(self):
        source = (REPO / 'playbooks/apply/files/wazuh-transaction.py').read_text()
        tree = ast.parse(source)
        owner = self.enclosing(tree)
        dynamic = set()
        literal = 0
        for node in ast.walk(tree):
            # ObserverRestartFailed is a Refused subclass (kjelly/pilot#559): its messages reach the screen the same way.
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ('Refused', 'ObserverRestartFailed', 'LayoutRefused'):
                self.assertEqual(len(node.args), 1, 'Refused takes exactly one message (line %d)' % node.lineno)
                if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    literal += 1
                    self.assertRegex(node.args[0].value, r'^[ !#-\[\]-z|~]*$',
                                     'line %d: a fixed refusal must already be typed_error-clean' % node.lineno)
                else:
                    dynamic.add((owner[node], ast.unparse(node.args[0])))
        self.assertGreater(literal, 500, 'the scan must actually see the coordinator refusals')
        self.assertEqual(dynamic, {
            # label is a fixed operation name or argv[0]; the child's output is never appended.
            ('Runner.run', "'operation unavailable or timed out: ' + label"),
            ('Runner.run', "'operation failed: ' + label + ' rc=' + str(result.returncode)"),
            # identifier is the registry's own numeric id (regex [0-9]+), cut to nine digits: no name, IP or text.
            ('Central.check_agents', "'unknown retained agent version in manager registry (agent ID ' + identifier[:9] + ')'"),
            ('Central.check_agents', "'a registered agent is newer than the central release (agent ID ' + identifier[:9] + ')'"),
            # kjelly/pilot#576: the same numeric id of a baseline agent, from the durable journal (written from that same regex).
            ('Central.recovery_outcome', "'restored registry lacks an agent of the captured native version baseline (agent ID ' + identifier[:9] + ')'"),
            ('Central.recovery_outcome', "'restored registry differs from the captured native version baseline (agent ID ' + identifier[:9] + ')'"),
            # kjelly/pilot#576, #579: the shared wait (the same text sits in wazuh-manager-migrate.py). `label` is a fixed literal of
            # every caller (HealthWaitGuardTests.test_every_wait_passes_a_fixed_label); the duration is an int of seconds; `cause` is
            # one of the two words ceiling and stalled; HealthProgress.describe is `shards unknown` or the status word of
            # HEALTH_STATUSES with three integers and a percent formatted with %.1f (shard_state admits nothing else, and no other field
            # of the indexer's answer is ever read, HealthWaitTests.test_nothing_but_the_five_fields_can_reach_a_message); the last
            # probe's reason is itself a Refused message from this table (an exception that is not a Refused is never waited out, so
            # none of its text can reach here).
            ('wait_with_progress', "label + ' timed out after ' + str(int(now - started)) + ' seconds (' + cause + '); ' + progress.describe() + '; last probe: ' + str(failed)"),
            # Fixed ValueError literals of pilot-wazuh-delivery (TypedErrorContractTests below).
            ('preview_tools', 'str(exc)'), ('preview_tool', 'str(exc)'), ('preview_argv', 'str(exc)'),
            # kjelly/pilot#326: names the process whose FD table did not settle. The text is the fixed prefix plus the caller's
            # integer pid, the process's comm and exe (read from its own /proc entry, each reduced to typed_error's alphabet and
            # cut), the round count and the changed descriptor NUMBERS (digits), at most 280 characters in all; cmdline, environ,
            # cwd and FD link targets are never read (FdTableSettlingTests.test_the_refusal_never_carries_what_it_must_not_read).
            ('ReaderSource.fds', 'self.unsettled(pid, moved)'),
            # kjelly/pilot#604: a refusal of ONE descriptor that is the same on every read, now naming the process and the descriptor.
            # `text` is one of the fixed literals of descriptor() (ReaderSourceClassificationGuardTests.test_every_refusal_of_a_
            # descriptor_is_classified lists them) or of the mount table descriptor() reads (MountTable: an unknown, non-canonical or
            # empty host mount namespace, a path with no known enclosing host mount, ambiguous stacked mounts, a non-filesystem mount
            # root); nothing else can reach judge(); pid is the caller's integer; `number` is the
            # decimal digits of an FD entry (or, for an entry that is not a number, the entry name as ReaderSource.label reduced it
            # to typed_error's alphabet and cut it); who() adds comm and exe the same way as every other naming refusal. At most 300
            # characters (FdChurnTests.test_the_named_refusal_is_typed_clean_bounded_and_read_whole_by_both_consumers).
            ('ReaderSource.judge', "self.named('unknown source FD entry', pid, number)"),
            ('ReaderSource.judge', 'self.named(text, pid, number)'),
            # kjelly/pilot#589: a process whose FD table is too big to classify. The fixed prefix, then ReaderSource.who (pid, comm and
            # exe, each reduced to typed_error's alphabet and cut), `count=`, `bound=` and `kind=` with two integers and one of the two
            # words table or classified: at most 220 characters (FdBoundTests). The two call sites are the listing of the table
            # against FD_TABLE_BOUND and the expensive stage of one descriptor against FD_EXPENSIVE_BOUND.
            ('ReaderSource.listing', "self.exceeds(pid, len(names), self.FD_TABLE_BOUND, 'table')"),
            ('ReaderSource.descriptor', "self.exceeds(pid, cycle.expensive, self.FD_EXPENSIVE_BOUND, 'classified')"),
            # kjelly/pilot#578: a refusal of the live layout. Always one of the five fixed texts of ScopeLayout (MEMBERSHIP,
            # NAMESPACE, UNREADABLE, SPECIAL, ABSENT; or, for a Refused that came from restore_sources or the closure, that
            # Refused's own fixed text), then `[<purpose>]`, then where it is known `<root>:<directory>` and `rounds=<n>`: the
            # purpose is a member of the closed ScopeLayout.PURPOSES (every call passes a literal, LiveLayoutPurposeTests), the
            # root is a Docker volume name or `compose-dir` or the last component of a coordinator path, the directory is
            # relative to the root, and both are reduced to ReaderSource.label's alphabet and cut; the names of the ENTRIES are
            # never printed and the whole text is at most 300 characters (LiveLayoutRefusalTests, LiveLayoutChurnTests.
            # test_the_refusal_is_typed_clean_bounded_and_never_names_an_entry). LayoutRefused takes only these compositions
            # (LiveLayoutPurposeTests.test_only_named_text_is_raised_as_a_layout_refusal).
            ('ScopeLayout.read', 'cls.unsettled(cls.NAMESPACE, purpose, roots, moved, attempt)'),
            ('ScopeLayout.read', 'cls.named(cls.ABSENT, purpose, roots, appeared)'),
            ('ScopeLayout.inspect', 'cls.named(str(exc), purpose)'),
            ('ScopeLayout.inspect', 'cls.named(cls.UNREADABLE, purpose)'),
            ('ScopeLayout.walk', 'cls.named(cls.UNREADABLE, purpose, roots, path)'),
            ('ScopeLayout.walk.build', 'cls.named(cls.SPECIAL, purpose, roots, path if str(path) in roots else path.parent)'),
            ('ScopeLayout.walk.visit', 'cls.named(cls.UNREADABLE, purpose, roots, path)'),
            ('ScopeLayout.walk.visit', 'cls.unsettled(cause, purpose, roots, path, cls.DIR_ROUNDS)'),
        }, 'a new non-literal Refused message can carry tool output or secrets onto the screen')

    # kjelly/pilot#593: the preview cleanup's census refuses with a process, so its texts are the one composition of this file that is
    # not a bare literal: a fixed literal, then `pid=`, an optional `fd=` and `processes=` with integers only (PreviewTools.named
    # applies int() to each, so nothing read from /proc can reach the text). Every other ValueError of the helper is a fixed literal.
    DELIVERY_NAMED = {
        ('PreviewTools.census', "self.named('preview child has not exited', pid, scanned)"),
        ('PreviewTools.census', "self.named('preview child retains its scope', pid, scanned)"),
        ('PreviewTools.census', "self.named('preview child retains an open member', pid, scanned, int(entry.name) if entry.name.isdecimal() else None)"),
        ('PreviewTools.census', "self.named('preview process is unreadable', pid, scanned)"),
    }

    def delivery_value_errors(self, source):
        """({fixed literals}, {(function, composition)}) of every `raise ValueError(...)` of the delivery helper."""
        tree = ast.parse(source)
        owner = self.enclosing(tree)
        literals, composed = 0, set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and getattr(node.exc.func, 'id', '') == 'ValueError':
                self.assertEqual(len(node.exc.args), 1, 'ValueError at line %d takes exactly one message' % node.lineno)
                argument = node.exc.args[0]
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                    literals += 1
                else:
                    composed.add((owner[node], ast.unparse(argument)))
        return literals, composed

    def test_every_delivery_value_error_is_a_fixed_literal(self):
        literals, composed = self.delivery_value_errors(self.DELIVERY.read_text())
        self.assertGreater(literals, 30)
        self.assertEqual(composed, self.DELIVERY_NAMED, 'a new non-literal ValueError can carry /proc text or a secret onto the screen')

    def test_the_named_census_texts_are_a_fixed_literal_and_integers_and_typed_error_clean(self):
        # The composition itself, run: every refusal of the census is `<fixed literal>: pid=<int> [fd=<int>] processes=<int>`, built
        # with int() so no other text can enter, inside typed_error's alphabet and its 300 characters.
        loaded = runpy.run_path(str(self.DELIVERY))
        named, typed = loaded['PreviewTools'].named, loaded['typed_error']
        for text in ('preview child has not exited', 'preview child retains its scope', 'preview process is unreadable'):
            value = named(text, 4242, 7)
            self.assertEqual(value, text + ': pid=4242 processes=7')
            self.assertEqual(typed('refused', value)['error'], value, 'typed_error must not rewrite a refusal of the census')
        value = named('preview child retains an open member', 4242, 7, 9001)
        self.assertEqual(value, 'preview child retains an open member: pid=4242 fd=9001 processes=7')
        self.assertEqual(typed('refused', value)['error'], value)
        self.assertRegex(value, r'^[ !#-\[\]-z|~]*$')
        self.assertLessEqual(len(value), 300)
        # int() is the only door: a value that is not a number is an error, and one that int() accepts (4242 with a newline, bytes, a
        # float) becomes digits, never the text it came from.
        for hostile in ('1; rm -rf /', '{"x": 1}', None, [1], '4242\n', b'7', 1.5e30):
            with self.subTest(pid=hostile):
                try:
                    value = named('preview child has not exited', hostile, 1)
                except (ValueError, TypeError):
                    continue
                self.assertRegex(value, r'^preview child has not exited: pid=-?[0-9]+ processes=1$')
        # and the playbook's own extraction (wazuh-manager-apply.yml, wazuh_cleanup_reason) reads the whole text back
        encoded = json.dumps(typed('refused', value))
        self.assertEqual(re.search('(?<="error": ")[^"{}]{1,300}(?=", "error_kind")', encoded).group(0), value)

    def test_the_delivery_value_error_scan_fires_on_what_it_must_catch(self):
        # A scan that finds nothing proves nothing: an f-string, a concatenation with a variable, a format call and a composition
        # outside the census are all non-literal and must be reported; a literal, and a literal built by the census, must not.
        source = ("class PreviewTools:\n    def census(self, pid):\n        raise ValueError(self.named('x', pid, 1))\n"
                  "    def other(self, pid, text):\n        raise ValueError('a literal')\n"
                  "def f(text):\n    raise ValueError(f'bad {text}')\n    raise ValueError('bad ' + text)\n    raise ValueError('bad %s' % text)\n")
        literals, composed = self.delivery_value_errors(source)
        self.assertEqual(literals, 1)
        self.assertEqual(composed, {('PreviewTools.census', "self.named('x', pid, 1)"), ('f', "f'bad {text}'"),
                                    ('f', "'bad ' + text"), ('f', "'bad %s' % text")})

    def test_coordinator_and_delivery_typed_errors_agree_and_never_need_escaping(self):
        delivery = runpy.run_path(str(self.DELIVERY))['typed_error']
        pattern = re.compile('(?<="error": ")[^"]{1,300}(?=", "error_kind")')
        for text in ('plain text', 'quote " and backslash \\ end', 'unicode \u00e9\u4e2d', 'new\nline\ttab', 'x' * 500,
                     "apostrophe ' ok", 'braces {} [] ok'):
            for kind in ('refused', 'native'):
                value = w.typed_error(kind, text)
                self.assertEqual(value, delivery(kind, text))
                self.assertEqual(set(value), {'error', 'error_kind'})
                self.assertLessEqual(len(value['error']), 300)
                encoded = json.dumps(value)
                self.assertEqual(json.loads(encoded), value)
                # json.dumps() adds no escape sequence, so the strict pattern recovers it exactly.
                self.assertNotIn('\\', value['error'])
                self.assertFalse(set(value['error']) & set('{}"'), 'braces would reach Jinja')
                self.assertEqual(pattern.search(encoded).group(0), value['error'])
        with self.assertRaises(AssertionError):
            w.typed_error('anything-else', 'x')

    def test_typed_error_is_bounded_and_never_needs_escaping(self):
        pattern = re.compile('(?<="error": ")[^"]{1,300}(?=", "error_kind")')
        for text in ('plain text', 'quote " and backslash \\ end', 'unicode é中', 'new\nline\ttab', 'x' * 500,
                     "apostrophe ' ok", 'braces {} [] ok'):
            for kind in ('refused', 'native'):
                value = w.typed_error(kind, text)
                self.assertEqual(set(value), {'error', 'error_kind'})
                self.assertLessEqual(len(value['error']), 300)
                encoded = json.dumps(value)
                self.assertEqual(json.loads(encoded), value)
                # json.dumps() adds no escape sequence, so the strict pattern recovers it exactly.
                self.assertNotIn('\\', value['error'])
                self.assertFalse(set(value['error']) & set('{}"'), 'braces would reach Jinja')
                self.assertEqual(pattern.search(encoded).group(0), value['error'])
        with self.assertRaises(AssertionError):
            w.typed_error('anything-else', 'x')


class ProcFdTableScanTests(unittest.TestCase):
    """kjelly/pilot#326: every walk over a process's descriptor directory goes through ReaderSource.fds, where it is bounded, backed
    off and refused with the process named. A second, unreviewed scan would bring back the immediate retry and the anonymous refusal.
    The listing itself is one method of that class, ReaderSource.listing (kjelly/pilot#589), which refuses a table over
    FD_TABLE_BOUND without reading the rest of it; fds() reads the directory only through it.

    The guard reads the coordinator's syntax tree for calls that iterate a directory (iterdir, listdir, scandir, glob, rglob, iglob,
    walk) whose path mentions an ``fd`` or ``fdinfo`` component, directly or through a name assigned from such a path in the same
    function. It reads text: it cannot see a path built at run time from pieces, or kept on an attribute and iterated by another
    method; those need review. What it must not flag is not an iteration over the table: os.readlink('/proc/self/fd/N') (the
    service-data namespace check), iterating /proc or /proc/<pid>/ for process ids, and reading one fdinfo file.

    Honest scope: the structure this guard checks already holds before the change that introduced it; the behavior the change fixes is
    locked by FdTableSettlingTests and LiveFdTableTests. What this adds is that a NEW scan cannot appear unreviewed.
    """
    SOURCE = REPO / 'playbooks/apply/files/wazuh-transaction.py'
    SCAN = 'ReaderSource.listing'
    ITERATING = {'iterdir', 'listdir', 'scandir', 'glob', 'rglob', 'iglob', 'walk'}
    COMPONENTS = {'fd', 'fdinfo'}
    # Reviewed scans outside ReaderSource.fds; each says why it is not the closed-set classification of #326.
    ALLOWED = {
        'agent_socket_gate': '#561: looks up which processes own a given socket inode and compares no two listings of a table, so '
                             'there is no settling to bound. It skips a whole process when one of its descriptors vanishes '
                             'mid-listing, the same fail-open shape #326 fixed in ReaderSource.fds: a separate defect (a different '
                             'invariant, the owner of one socket), tracked in #561 and not fixed here',
    }

    @classmethod
    def names_fd(cls, node, tainted):
        for part in ast.walk(node):
            if isinstance(part, ast.Constant) and isinstance(part.value, str) and cls.COMPONENTS & set(part.value.split('/')):
                return True
            if isinstance(part, ast.Name) and part.id in tainted:
                return True
        return False

    @classmethod
    def taint(cls, function, inherited):
        tainted = set(inherited)
        for _ in range(4):
            for node in ast.walk(function):
                if isinstance(node, ast.Assign) and cls.names_fd(node.value, tainted):
                    for target in node.targets:
                        tainted.update(name.id for name in ast.walk(target) if isinstance(name, ast.Name))
        return tainted

    @classmethod
    def iterates_fd(cls, call, tainted):
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr in cls.ITERATING:
            # a method on a path (folder.iterdir()) or a module function (os.listdir(x), glob.glob(x))
            return cls.names_fd(func.value, tainted) or any(cls.names_fd(arg, tainted) for arg in call.args)
        if isinstance(func, ast.Name) and func.id in cls.ITERATING:
            return any(cls.names_fd(arg, tainted) for arg in call.args)
        return False

    @classmethod
    def scans(cls, source):
        """[(enclosing function, call text)] of every iteration over a descriptor directory."""
        found = []
        def visit(node, scope, tainted):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    visit(child, scope + '.' + child.name if scope else child.name, cls.taint(child, tainted))
                elif isinstance(child, ast.ClassDef):
                    visit(child, scope + '.' + child.name if scope else child.name, tainted)
                else:
                    if isinstance(child, ast.Call) and cls.iterates_fd(child, tainted):
                        found.append((scope, ast.unparse(child)))
                    visit(child, scope, tainted)
        visit(ast.parse(source), '', set())
        return found

    @classmethod
    def unreviewed(cls, source):
        return sorted({scope for scope, _ in cls.scans(source) if scope != cls.SCAN and scope not in cls.ALLOWED})

    def test_every_descriptor_directory_scan_is_the_bounded_one_or_reviewed(self):
        source = self.SOURCE.read_text()
        scans = self.scans(source)
        owners = {scope for scope, _ in scans}
        self.assertIn(self.SCAN, owners, 'the guard must see the classification scan it protects')
        self.assertEqual(self.unreviewed(source), [],
                         'a new walk over /proc/<pid>/fd must go through ReaderSource.fds and so ReaderSource.listing (bounded, '
                         'backed off, names the process), or be listed in ALLOWED with the reason it is not the same scan')
        self.assertEqual(sorted(set(self.ALLOWED) - owners), [], 'an ALLOWED entry whose scan is gone must be deleted')
        for scope, reason in self.ALLOWED.items():
            self.assertRegex(reason, r'#[0-9]+', scope + ': the reason names the issue that reviewed it')

    def test_a_new_scan_appended_to_the_real_coordinator_is_found(self):
        source = self.SOURCE.read_text()
        extra = "\n\ndef extra(pid):\n    return sorted(path.name for path in (Path('/proc') / str(pid) / 'fd').iterdir())\n"
        self.assertEqual(self.unreviewed(source + extra), ['extra'])

    def test_the_bounded_listing_reads_the_directory_through_scandir_and_nothing_else(self):
        # Path.iterdir() reads the whole directory before it yields the first entry (CPython 3.11 to 3.14), so a loop over it cannot
        # stop at the bound; os.scandir hands the entries out as getdents returns them. The behavior is FdBoundTests'; this is the
        # structure that keeps a refactor from putting an eager call back where the bound is read.
        found = [call for scope, call in self.scans(self.SOURCE.read_text()) if scope == self.SCAN]
        self.assertEqual(len(found), 1, found)
        self.assertTrue(found[0].startswith('os.scandir('), found[0])

    def test_the_classification_reads_the_table_only_through_the_bounded_listing(self):
        # The round lists the table before it classifies and again after: both are ReaderSource.listing, and fds() names no
        # directory of its own.
        tree = ast.parse(self.SOURCE.read_text())
        klass = next(node for node in ast.walk(tree) if isinstance(node, ast.ClassDef) and node.name == 'ReaderSource')
        fds = next(node for node in klass.body if isinstance(node, ast.FunctionDef) and node.name == 'fds')
        listed = [node for node in ast.walk(fds) if isinstance(node, ast.Call) and ast.unparse(node.func) == 'self.listing']
        self.assertEqual(len(listed), 2, 'the listing before the round and the one after it')
        self.assertFalse([node for node in ast.walk(fds) if isinstance(node, ast.Attribute) and node.attr in self.ITERATING],
                         'fds() must not iterate a directory itself')

    def test_the_guard_fires_on_what_it_must_catch_and_passes_what_it_must_not(self):
        fires = {
            'a path joined with fd': ("def a(pid):\n    return list((Path('/proc') / str(pid) / 'fd').iterdir())\n", 'a'),
            'a name assigned from such a path': (
                "def a(pid):\n    folder = Path('/proc') / str(pid) / 'fd'\n    return sorted(p.name for p in folder.iterdir())\n", 'a'),
            'a name assigned from a name assigned from one': (
                "def a(pid):\n    base = Path('/proc') / str(pid)\n    folder = base / 'fd'\n    same = folder\n"
                "    return list(same.iterdir())\n", 'a'),
            'os.listdir of a formatted path': ("def a(pid):\n    return os.listdir('/proc/%d/fd' % pid)\n", 'a'),
            'os.scandir of an f-string': ("def a(pid):\n    return os.scandir(f'/proc/{pid}/fd')\n", 'a'),
            'a glob across every process': ("def a():\n    return glob.glob('/proc/*/fd/*')\n", 'a'),
            'fdinfo': ("def a(pid):\n    return list(Path('/proc/' + str(pid) + '/fdinfo').iterdir())\n", 'a'),
            'Path.glob on a name': ("def a(folder):\n    fd = folder / 'fd'\n    return list(fd.glob('*'))\n", 'a'),
            'os.walk of os.path.join': ("def a(pid):\n    return os.walk(os.path.join('/proc', str(pid), 'fd'))\n", 'a'),
            'a method of a class': (
                "class K:\n    def a(self, pid):\n        return os.listdir(os.path.join('/proc', str(pid), 'fd'))\n", 'K.a'),
            'a nested function that reads its outer name': (
                "def a(pid):\n    folder = Path('/proc') / str(pid) / 'fd'\n    def inner():\n        return list(folder.iterdir())\n"
                "    return inner()\n", 'a.inner'),
        }
        for name, (source, scope) in fires.items():
            with self.subTest(fires=name):
                self.assertEqual([found for found, _ in self.scans(source)], [scope])
        passes = {
            'readlink of one descriptor (the namespace check)': "def a(n):\n    return os.readlink('/proc/self/fd/' + str(n))\n",
            'iterating /proc for process ids': "def a():\n    return [p for p in Path('/proc').iterdir() if p.name.isdecimal()]\n",
            'iterating an unrelated directory': "def a(database):\n    return list(database.iterdir())\n",
            'a variable that is merely called fd': "def a(fd):\n    return os.listdir(fd)\n",
            'reading one fdinfo file': "def a(pid, n):\n    return (Path('/proc') / str(pid) / 'fdinfo' / n).read_text()\n",
            'a name assigned in another function': (
                "def a(pid):\n    folder = Path('/proc') / str(pid) / 'fd'\n    return folder\n\n"
                "def b(folder):\n    return list(folder.iterdir())\n"),
            'a path that only contains the letters fd': "def a(pid):\n    return os.listdir('/proc/%d/cgroup-fdisk' % pid)\n",
            'a string method that takes fd': "def a(text):\n    return text.split('fd')\n",
        }
        for name, source in passes.items():
            with self.subTest(passes=name):
                self.assertEqual(self.scans(source), [])
        # The reviewed exception is exactly the function it names, and the bounded listing is the one allowed owner. A scan inside
        # fds() itself is no longer the bounded one: it would read the whole table before any bound applied.
        self.assertEqual(self.unreviewed("def agent_socket_gate(p):\n    return list((p / 'fd').iterdir())\n"), [])
        self.assertEqual(self.unreviewed("class ReaderSource:\n    def listing(self, p):\n        return list((p / 'fd').iterdir())\n"), [])
        self.assertEqual(self.unreviewed("class ReaderSource:\n    def fds(self, p):\n        return list((p / 'fd').iterdir())\n"),
                         ['ReaderSource.fds'])
        self.assertEqual(self.unreviewed("def elsewhere(p):\n    return list((p / 'fd').iterdir())\n"), ['elsewhere'])


class ProcLengthBoundGuardTests(unittest.TestCase):
    """kjelly/pilot#589 (class fixed-bound-below-the-normal-state-it-inspects): no helper under playbooks/ refuses a /proc scan for
    the SIZE of what it listed, against a number written into the comparison.

    The 4096 of ReaderSource.fds refused every process with more entries in its FD directory, before one entry was classified, and a
    healthy Indexer of a production stack holds about 4,550 (one per open shard file; the count only grows with the number of indices).
    A bound on a /proc listing is a named class constant with its derivation, and it refuses what could not be classified
    (ReaderSource.FD_EXPENSIVE_BOUND, FD_TABLE_BOUND): never a bare number in a comparison.

    The guard reads every Python helper under playbooks/ (a ``.py`` file, or a file without a suffix whose first line is a python
    shebang). In each function or method (the outermost one, nested functions included) that iterates a directory of /proc (iterdir,
    listdir, scandir, glob, rglob, iglob or walk on a path that names /proc, an ``fd`` or ``fdinfo`` component, or a PROC attribute,
    directly or through a name assigned from one) it flags every comparison of a ``len(...)`` with an integer literal of 1024 or more.
    It reads text: it cannot see a path built at run time, a bound kept in a variable, or a bound applied by a helper that is
    called from the scanning function; those need review. A lexical rule over the function, not over one value, is deliberate: it
    also flags a length taken from something the scan produced, such as the cmdline read of a process.
    """
    ROOT = REPO / 'playbooks'
    LIMIT = 1024
    ITERATING = ProcFdTableScanTests.ITERATING
    COMPONENTS = {'fd', 'fdinfo'}
    # Reviewed sites, each a ratchet: the entry names the file and function and how many comparisons it holds, so a new one in the
    # same function fails too, and an entry that no longer matches anything must be deleted. Empty since the preview cleanup of
    # pilot-wazuh-delivery streams its census (kjelly/pilot#593): its three bounds, 8192 processes, 8192 descriptors of one process
    # and 65536 bytes of one command line, were the last entries.
    ALLOWED = {}

    @classmethod
    def names_proc(cls, node, tainted):
        for part in ast.walk(node):
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                if '/proc' in part.value or cls.COMPONENTS & set(part.value.split('/')): return True
            if isinstance(part, ast.Attribute) and part.attr.lower() == 'proc': return True
            if isinstance(part, ast.Name) and (part.id in tainted or part.id.lower() == 'proc'): return True
        return False

    @classmethod
    def taint(cls, function):
        tainted = set()
        for _ in range(4):
            for node in ast.walk(function):
                if isinstance(node, ast.Assign) and cls.names_proc(node.value, tainted):
                    for target in node.targets:
                        tainted.update(name.id for name in ast.walk(target) if isinstance(name, ast.Name))
        return tainted

    @classmethod
    def scans_proc(cls, function):
        tainted = cls.taint(function)
        for call in (node for node in ast.walk(function) if isinstance(node, ast.Call)):
            func = call.func
            if isinstance(func, ast.Attribute) and func.attr in cls.ITERATING:
                if cls.names_proc(func.value, tainted) or any(cls.names_proc(arg, tainted) for arg in call.args): return True
            if isinstance(func, ast.Name) and func.id in cls.ITERATING and any(cls.names_proc(arg, tainted) for arg in call.args):
                return True
        return False

    @classmethod
    def sized(cls, compare):
        sides = [compare.left] + compare.comparators
        length = any(isinstance(side, ast.Call) and isinstance(side.func, ast.Name) and side.func.id == 'len' for side in sides)
        literal = any(isinstance(side, ast.Constant) and type(side.value) is int and side.value >= cls.LIMIT for side in sides)
        return length and literal

    @classmethod
    def found(cls, source):
        """[(outermost function, line)] of every length compared with a big literal inside a function that scans /proc."""
        result = []
        def visit(node, scope):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    name = (scope + '.' if scope else '') + child.name
                    if cls.scans_proc(child):
                        result.extend((name, compare.lineno) for compare in ast.walk(child)
                                      if isinstance(compare, ast.Compare) and cls.sized(compare))
                elif isinstance(child, ast.ClassDef):
                    visit(child, (scope + '.' if scope else '') + child.name)
                else:
                    visit(child, scope)
        visit(ast.parse(source), '')
        return result

    @classmethod
    def helpers(cls):
        for path in sorted(cls.ROOT.rglob('*')):
            if not path.is_file() or path.is_symlink(): continue
            if path.suffix == '.py':
                yield path
            elif path.suffix == '':
                with path.open('rb') as stream: first = stream.readline(200)
                if first.startswith(b'#!') and b'python' in first: yield path

    @classmethod
    def problems(cls, flagged, allowed):
        """What is wrong with ``flagged`` ({file::function: [lines]}) against the reviewed ``allowed``."""
        wrong = []
        for key, lines in sorted(flagged.items()):
            if key not in allowed:
                wrong.append('%s compares the length of a /proc listing with a literal of %d or more (line %s): name the bound and '
                             'derive it, or review it into ALLOWED' % (key, cls.LIMIT, ', '.join(map(str, lines))))
            elif len(lines) != allowed[key][0]:
                wrong.append('%s holds %d such comparisons, ALLOWED says %d' % (key, len(lines), allowed[key][0]))
        for key in sorted(set(allowed) - set(flagged)):
            wrong.append('%s is in ALLOWED and no longer matches anything: delete the entry' % key)
        for key, (_, reason) in allowed.items():
            if not re.search(r'#[0-9]+', reason): wrong.append(key + ': the reason names no issue')
        return wrong

    @classmethod
    def tree(cls):
        flagged = {}
        for path in cls.helpers():
            for scope, line in cls.found(path.read_text()):
                flagged.setdefault(path.relative_to(REPO).as_posix() + '::' + scope, []).append(line)
        return flagged

    def test_no_helper_refuses_a_proc_scan_for_its_size_against_a_literal(self):
        files = {path.relative_to(REPO).as_posix() for path in self.helpers()}
        self.assertIn('playbooks/apply/files/wazuh-transaction.py', files, 'the guard must read the coordinator it protects')
        self.assertIn('playbooks/files/pilot-wazuh-delivery', files, 'a helper without a suffix is read too')
        self.assertEqual(self.problems(self.tree(), self.ALLOWED), [])

    # What the delivery helper's preview cleanup was before kjelly/pilot#593 (its three bounds, verbatim in shape): the guard must keep
    # firing on it, so that "no entry in ALLOWED" below means the helper is clean and not that the guard went blind.
    OLD_DELIVERY_CENSUS = (
        "class PreviewTools:\n    def remove(self):\n        processes = list(self.PROC.iterdir())\n"
        "        if len(processes) > 8192: raise ValueError('preview process census exceeds bound')\n"
        "        for process in processes:\n            with (process / 'cmdline').open('rb') as stream: raw = stream.read(65537)\n"
        "            if len(raw) > 65536: raise ValueError('preview child identity exceeds bound')\n"
        "            descriptors = list((process / 'fd').iterdir())\n"
        "            if len(descriptors) > 8192: raise ValueError('preview descriptor census exceeds bound')\n")

    def test_the_guard_sees_the_scans_of_the_real_helpers(self):
        # The coordinator's bounded listing is a /proc scan with no literal bound (what the guard must pass); so is the delivery
        # helper's streamed census (kjelly/pilot#593), and nothing in the tree is left to flag.
        listing = ast.parse((REPO / 'playbooks/apply/files/wazuh-transaction.py').read_text())
        klass = next(node for node in ast.walk(listing) if isinstance(node, ast.ClassDef) and node.name == 'ReaderSource')
        function = next(node for node in klass.body if isinstance(node, ast.FunctionDef) and node.name == 'listing')
        self.assertTrue(self.scans_proc(function))
        self.assertEqual([self.sized(node) for node in ast.walk(function) if isinstance(node, ast.Compare)], [False])
        delivery = ast.parse((REPO / 'playbooks/files/pilot-wazuh-delivery').read_text())
        klass = next(node for node in ast.walk(delivery) if isinstance(node, ast.ClassDef) and node.name == 'PreviewTools')
        census = next(node for node in klass.body if isinstance(node, ast.FunctionDef) and node.name == 'census')
        self.assertTrue(self.scans_proc(census), 'the guard must see the delivery helper scan /proc, or an empty tree proves nothing')
        self.assertEqual([self.sized(node) for node in ast.walk(census) if isinstance(node, ast.Compare)].count(True), 0)
        self.assertEqual(self.tree(), {})

    def test_the_old_bounds_of_the_delivery_helper_are_what_the_guard_fires_on(self):
        self.assertEqual([scope for scope, _ in self.found(self.OLD_DELIVERY_CENSUS)], ['PreviewTools.remove'] * 3)

    def test_the_old_bound_of_the_coordinator_is_what_the_guard_fires_on(self):
        old = ("class ReaderSource:\n    def fds(self, pid):\n        folder = self.proc / str(pid) / 'fd'\n"
               "        for attempt in range(6):\n            names = sorted(path.name for path in folder.iterdir())\n"
               "            if len(names) > 4096: raise Refused('source FD count exceeds bound')\n")
        self.assertEqual([scope for scope, _ in self.found(old)], ['ReaderSource.fds'])

    def test_the_guard_fires_on_what_it_must_catch_and_passes_what_it_must_not(self):
        fires = {
            'the old bound': ("class K:\n    def fds(self, pid):\n        names = list((self.proc / str(pid) / 'fd').iterdir())\n"
                              "        if len(names) > 4096: raise ValueError()\n", 'K.fds'),
            'the length on the right': ("def a(pid):\n    names = os.listdir('/proc/%d/fd' % pid)\n    return 4096 < len(names)\n", 'a'),
            'at least': ("def a(pid):\n    names = os.listdir('/proc/%d/fd' % pid)\n    return len(names) >= 8192\n", 'a'),
            'a process census': ("class K:\n    def a(self):\n        processes = list(self.PROC.iterdir())\n"
                                 "        if len(processes) > 8192: raise ValueError()\n", 'K.a'),
            'a length taken from what the scan read': ("def a(pid):\n    for entry in Path('/proc').iterdir():\n"
                                                       "        raw = (entry / 'cmdline').read_bytes()\n"
                                                       "        if len(raw) > 65536: raise ValueError()\n", 'a'),
            'a nested function': ("def a(pid):\n    names = os.listdir('/proc/%d/fd' % pid)\n    def inner():\n"
                                  "        return len(names) > 4096\n    return inner()\n", 'a'),
            'exactly the limit': ("def a(pid):\n    return len(os.listdir('/proc/%d/fd' % pid)) == 1024\n", 'a'),
            'a name assigned from a /proc path': ("def a(pid):\n    base = Path('/proc') / str(pid)\n    folder = base / 'fdinfo'\n"
                                                  "    names = list(folder.iterdir())\n    return len(names) > 5000\n", 'a'),
            'glob': ("def a():\n    names = glob.glob('/proc/*/fd/*')\n    return len(names) > 100000\n", 'a'),
            'the bounded listing written with scandir and a bare literal': (
                "class K:\n    def listing(self, pid):\n        names = []\n        with os.scandir(self.proc / str(pid) / 'fd') as entries:\n"
                "            for entry in entries:\n                names.append(entry.name)\n"
                "                if len(names) > 262144: raise ValueError()\n        return sorted(names)\n", 'K.listing'),
        }
        for name, (source, scope) in fires.items():
            with self.subTest(fires=name):
                self.assertEqual([found for found, _ in self.found(source)], [scope])
        passes = {
            'the bounded listing with a named constant': "class K:\n    def listing(self, pid):\n        names = []\n"
                "        with os.scandir(self.proc / str(pid) / 'fd') as entries:\n            for entry in entries:\n"
                "                names.append(entry.name)\n                if len(names) > self.FD_TABLE_BOUND: raise ValueError()\n"
                "        return sorted(names)\n",
            'a named constant': "class K:\n    def a(self, pid):\n        names = list((self.proc / str(pid) / 'fd').iterdir())\n"
                                "        return len(names) > self.FD_TABLE_BOUND\n",
            'a small literal': "def a(pid):\n    names = os.listdir('/proc/%d/fd' % pid)\n    return len(names) > 8\n",
            'just under the limit': "def a(pid):\n    return len(os.listdir('/proc/%d/fd' % pid)) > 1023\n",
            'a directory that is not /proc': "def a(directory):\n    names = sorted(os.listdir(directory))\n    return len(names) > 2048\n",
            'a variable that is merely called fd': "def a(fd):\n    names = os.listdir(fd)\n    return len(names) > 4096\n",
            'a literal that is not compared with a length': "def a(pid):\n    names = os.listdir('/proc/%d/fd' % pid)\n    return 4096 + len(names)\n",
            'a length of a function that scans nothing': "def a(text):\n    return len(text) > 65536\n",
            'a float': "def a(pid):\n    return len(os.listdir('/proc/%d/fd' % pid)) > 4096.5\n",
        }
        for name, source in passes.items():
            with self.subTest(passes=name):
                self.assertEqual(self.found(source), [])

    def test_the_ratchet_fails_for_a_new_a_changed_a_stale_and_an_unexplained_entry(self):
        key = 'playbooks/files/x::K.a'
        self.assertEqual(self.problems({key: [3, 7]}, {key: (2, 'tracked in #1')}), [])
        self.assertEqual(len(self.problems({key: [3]}, {})), 1, 'a site nobody reviewed')
        self.assertEqual(len(self.problems({key: [3, 7, 9]}, {key: (2, 'tracked in #1')})), 1, 'a third comparison in a reviewed function')
        self.assertEqual(len(self.problems({}, {key: (2, 'tracked in #1')})), 1, 'an entry that matches nothing is stale')
        self.assertEqual(len(self.problems({key: [3, 7]}, {key: (2, 'no issue here')})), 1, 'an entry names the issue that reviewed it')


class ReaderSourceClassificationGuardTests(unittest.TestCase):
    """kjelly/pilot#604 (class live-consistency-check-refuses-ordinary-churn, second occurrence after #578): the places in
    ReaderSource where the scan of a live process's descriptor table decides between 'it changed under me, look again' and 'this
    is an anomaly, refuse'.

    Both halves of the defect were a decision made in the wrong place: fds() called a round settled by comparing the WHOLE listing
    of a process with itself a moment later (an unrelated process's sockets and pipes made that false forever), and descriptor()
    refused on the spot when two reads of one entry disagreed, which is what a closed and reused FD number looks like. Now every
    refusal descriptor() can raise is a member of exactly one reviewed class, judge() is the one place that applies the class, and
    fds() compares RECORDS (ReaderSource.differences), never listings. This test reads the coordinator's syntax tree:

    * every ``raise Refused`` of ReaderSource.descriptor (and of group(), which it calls) is one of the texts below, so
      a new refusal cannot appear without being put in a class (PERSISTENT: the same on every read, refused at once and named;
      CONSISTENCY: two reads of one entry disagreed, so it is asked again; COUNT: already names the process);
    * ReaderSource.CONSISTENCY, CHANGED and COUNT are what this table says, and judge() raises only named text or re-raises;
    * the can-it-alias-the-source decision is ReaderSource.candidate, used by descriptor() and judge(), with no second copy;
    * fds() never compares two listings: see ProcListingComparisonGuardTests for the repo-wide rule.

    It reads text: it cannot see a refusal that is raised by a function descriptor() calls and that is not listed here (group() is the
    one it classifies; the fixed literals of MountTable reach judge() as well, through source_projection(), mounts.project() and
    FdRound.read(), and are not in this table: judge() refuses them at once and names the process like any other refusal, unless
    the descriptor relied on a mount row that has changed since, which is a changed round for every refusal; process(), which fds()
    calls itself and which judge() never sees, keeps its own unnamed text), nor a table that is edited together with the code.
    FdChurnTests drives each class.
    """
    SOURCE = REPO / 'playbooks/apply/files/wazuh-transaction.py'
    # Refused text -> why it is persistent. Each one is a property of what the process holds: it is the same on every read of the same
    # file, so retrying cannot clear it, and it is refused at once with the process and the descriptor named.
    PERSISTENT = {
        'unknown source FD metadata': 'fdinfo does not hold the three numbers',
        'unknown source FD flags': 'the flags field is not octal',
        'orphan or unknown protected source FD': 'a file of the source in no closed group (#592: not relaxed here)',
        'source FD has an outside hardlink alias': 'the link count is not the closed group',
        'native reader has a writable or opaque source FD': 'the reader holds it writable or O_PATH',
        'source FD mount does not expose a closed source alias': 'no closed alias is visible through the descriptor\'s mount',
        'source descriptor has no closed inode group': 'raised by group()',
        'unknown non-alert native reader source group': 'raised by group()',
    }
    CONSISTENCY = {
        'source FD inode/offset metadata differs': 'fdinfo disagrees with the entry: a reused number, or a real forgery',
        'source FD mount identity is unknown': 'the mount row of the round is absent: a reused mount id, or a real unknown mount',
        'source FD mount device differs from fstat': 'the mount row of the round names another device: a reused mount id, or a real one',
        'source FD changed during classification': 'the descriptor\'s own fields changed between its first and last read',
    }
    EXCEEDS = '<exceeds>'
    CLASS = 'ReaderSource'

    @classmethod
    def klass(cls, source=None):
        tree = ast.parse(source or cls.SOURCE.read_text())
        return next(node for node in ast.walk(tree) if isinstance(node, ast.ClassDef) and node.name == cls.CLASS)

    @staticmethod
    def method(klass, name):
        return next(node for node in klass.body if isinstance(node, ast.FunctionDef) and node.name == name)

    @classmethod
    def refusals(cls, function):
        """[text] of every ``raise Refused(...)`` in ``function``: the literal, or EXCEEDS for ``self.exceeds(...)``, else the source."""
        found = []
        for node in ast.walk(function):
            if not (isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and ast.unparse(node.exc.func) == 'Refused'): continue
            argument = node.exc.args[0]
            if isinstance(argument, ast.Constant): found.append(argument.value)
            elif isinstance(argument, ast.Call) and ast.unparse(argument.func) == 'self.exceeds': found.append(cls.EXCEEDS)
            else: found.append(ast.unparse(argument))
        return found

    @classmethod
    def problems(cls, source):
        """What is wrong with the descriptor refusals of ``source``: unclassified, classified twice, or no longer raised."""
        klass = cls.klass(source)
        raised = []
        for name in ('descriptor', 'group'):
            raised.extend(cls.refusals(cls.method(klass, name)))
        wrong = []
        classes = set(cls.PERSISTENT) | set(cls.CONSISTENCY) | {cls.EXCEEDS}
        for text in sorted(set(raised) - classes): wrong.append('descriptor() can refuse %r and no class says what that means' % text)
        for text in sorted(classes - set(raised)): wrong.append('%r is classified here and no longer raised' % text)
        for text in sorted(set(cls.PERSISTENT) & set(cls.CONSISTENCY)): wrong.append('%r is in both classes' % text)
        return wrong

    def test_every_refusal_of_a_descriptor_is_classified(self):
        self.assertEqual(self.problems(self.SOURCE.read_text()), [])

    def test_the_classes_in_the_code_are_the_classes_in_this_table(self):
        self.assertEqual(set(w.ReaderSource.CONSISTENCY), set(self.CONSISTENCY))
        self.assertEqual(len(w.ReaderSource.CONSISTENCY), len(self.CONSISTENCY))
        self.assertIn(w.ReaderSource.CHANGED, self.CONSISTENCY)
        self.assertEqual(w.ReaderSource.COUNT, 'source FD count exceeds bound')
        # exceeds() starts with COUNT: judge() re-raises it as it is because it already names the process.
        bare = w.ReaderSource.__new__(w.ReaderSource)
        bare.proc = Path('/nonexistent-proc')
        self.assertTrue(bare.exceeds(1, 2, 3, 'table').startswith(w.ReaderSource.COUNT))
        klass = self.klass()
        judge = self.method(klass, 'judge')
        raised = [ast.unparse(node.exc.args[0]) for node in ast.walk(judge)
                  if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and ast.unparse(node.exc.func) == 'Refused']
        self.assertEqual(sorted(raised), ["self.named('unknown source FD entry', pid, number)", 'self.named(text, pid, number)'],
                         'judge() refuses with named text only: a refusal that does not name the process is the defect')
        self.assertEqual(len([node for node in ast.walk(judge) if isinstance(node, ast.Raise) and node.exc is None]), 1,
                         'and re-raises exactly the refusal that already names it (COUNT)')

    def test_one_definition_decides_whether_a_descriptor_can_alias_the_source(self):
        klass = self.klass()
        descriptor, candidate = self.method(klass, 'descriptor'), self.method(klass, 'candidate')
        text = ast.unparse(descriptor)
        self.assertIn('self.candidate(', text, 'descriptor() asks the shared definition')
        self.assertIn('self.candidate(', ast.unparse(self.method(klass, 'judge')), 'and so does judge()')
        for name in ('S_ISREG', 'S_IFREG'):
            self.assertNotIn(name, text, 'a second copy of the definition would let fds() and descriptor() disagree')
        self.assertIn('S_IFREG', ast.unparse(candidate))
        self.assertNotIn('startswith', text)

    def test_fds_asks_differences_and_nothing_else_about_what_changed(self):
        fds = self.method(self.klass(), 'fds')
        calls = [ast.unparse(node.func) for node in ast.walk(fds) if isinstance(node, ast.Call)]
        self.assertIn('self.differences', calls)
        self.assertIn('self.judge', calls)
        self.assertNotIn('self.descriptor', calls, 'a refusal of a descriptor is decided by judge(), nowhere else')
        raised = sorted(ast.unparse(node.exc.args[0]) for node in ast.walk(fds)
                        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and ast.unparse(node.exc.func) == 'Refused')
        self.assertEqual(raised, ["'a native reader is never classified as a producer container'",
                                  "'source FD process changed during classification'", 'self.unsettled(pid, moved)'])

    def test_the_guard_fires_on_what_it_must_catch(self):
        source = self.SOURCE.read_text()
        extra = ("class ReaderSource:\n    def descriptor(self):\n        raise Refused('a brand new refusal')\n"
                 "    def group(self):\n        raise Refused('source descriptor has no closed inode group')\n"
                 "    def process(self):\n        raise Refused('source FD process is not live')\n")
        self.assertEqual(self.problems(source.replace("raise Refused('source FD has an outside hardlink alias')",
                                                      "raise Refused('source FD has an outside hardlink alias or not')")),
                         ["descriptor() can refuse 'source FD has an outside hardlink alias or not' and no class says what that means",
                          "'source FD has an outside hardlink alias' is classified here and no longer raised"])
        added = source.replace("raise Refused('source FD changed during classification')",
                               "raise Refused('source FD changed during classification')\n        raise Refused('a brand new refusal')")
        self.assertEqual(self.problems(added), ["descriptor() can refuse 'a brand new refusal' and no class says what that means"])
        dynamic = source.replace("raise Refused('unknown source FD flags')", "raise Refused('flags ' + fields['flags'])")
        self.assertEqual(len(self.problems(dynamic)), 2, self.problems(dynamic))
        self.assertEqual(self.refusals(self.method(self.klass(extra), 'descriptor')), ['a brand new refusal'])


class ProcListingComparisonGuardTests(unittest.TestCase):
    """kjelly/pilot#604 (class live-consistency-check-refuses-ordinary-churn): no helper under playbooks/ decides that a live /proc
    table 'did not settle' by comparing two listings of it.

    The listing of /proc/<pid>/fd holds every socket, pipe and file the process has open; a process that is busy with anything else
    changes it all the time, so two listings of one table are different in exactly the cases nobody is looking at. ReaderSource.fds
    did this (``after == names`` and ``set(names) ^ set(after)``): an unrelated Prometheus or wazuh-modulesd made the table 'not
    settle' in 6 rounds and refused the admission. What a scan must compare is the state of the things it will act on: the
    classified records (ReaderSource.differences), never the names.

    The guard reads every Python helper under playbooks/ (ProcLengthBoundGuardTests.helpers). In each function (outermost, nested
    functions included) that reads a /proc directory at least twice (a call that iterates one, as in the other /proc guards, or a call
    of a function of the same file that does, such as ReaderSource.listing) it follows the name of everything those reads produced,
    through assignments, loops, comprehensions and ``with ... as``, and flags a comparison (==, !=, <, in ...), a set operation
    (``-`` ``^`` ``&`` ``|``, ``.difference`` ``.symmetric_difference`` ...) whose two sides come from DIFFERENT reads. A comparison of
    one read with a constant, or of anything with a value that did not come from a listing, is not flagged. It reads text: it cannot
    see a comparison made by a helper the function calls with both listings (ReaderSource.differences is such a helper, and compares
    records), a listing kept on an attribute, or one read by another function and passed in; those need review.
    """
    ROOT = ProcLengthBoundGuardTests.ROOT
    COMPARES = (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn)
    BINARY = (ast.BitXor, ast.Sub, ast.BitAnd, ast.BitOr)
    METHODS = {'difference', 'symmetric_difference', 'intersection', 'union', 'issubset', 'issuperset', 'isdisjoint', 'difference_update'}
    MUTATORS = {'add', 'append', 'update', 'extend', 'setdefault', 'insert'}
    PRESERVING = {'set', 'frozenset', 'list', 'tuple', 'sorted', 'reversed', 'dict', 'iter', 'enumerate', 'copy', 'keys'}
    # Reviewed sites, each a ratchet (file::function and how many comparisons it holds); empty since ReaderSource.fds was fixed.
    ALLOWED = {}

    @classmethod
    def reads_here(cls, call, producers):
        """Does this call read a /proc directory: it iterates one, or it is a call of a function of the same file that does."""
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr in ProcLengthBoundGuardTests.ITERATING:
            if ProcLengthBoundGuardTests.names_proc(func.value, set()) or any(ProcLengthBoundGuardTests.names_proc(a, set()) for a in call.args):
                return True
        if isinstance(func, ast.Name) and func.id in ProcLengthBoundGuardTests.ITERATING:
            if any(ProcLengthBoundGuardTests.names_proc(a, set()) for a in call.args): return True
        name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else None
        return name in producers

    @classmethod
    def found(cls, source):
        """[(outermost function, line)] of every comparison of two listings of a /proc table made inside one function."""
        tree = ast.parse(source)
        functions = [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        producers = {function.name for function in functions if ProcLengthBoundGuardTests.scans_proc(function)}
        result = []
        def visit(node, scope):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    name = (scope + '.' if scope else '') + child.name
                    result.extend((name, line) for line in cls.compared(child, producers))
                elif isinstance(child, ast.ClassDef):
                    visit(child, (scope + '.' if scope else '') + child.name)
                else:
                    visit(child, scope)
        visit(tree, '')
        return result

    @classmethod
    def compared(cls, function, producers):
        reads = sorted((node for node in ast.walk(function) if isinstance(node, ast.Call) and cls.reads_here(node, producers)),
                       key=lambda node: (node.lineno, node.col_offset))
        if len(reads) < 2: return []
        ident = {id(node): index for index, node in enumerate(reads)}
        taint = {}
        def flow(node):
            """The reads whose NAMES ``node`` holds: the listing itself, a copy, a sorted or set form of it, a comprehension over it
            that yields its names, a set operation on two of them. What is computed FROM a name (a stat, a lookup, a record) is not."""
            if isinstance(node, ast.Name): return set(taint.get(node.id, ()))
            if isinstance(node, ast.Attribute): return flow(node.value)
            if isinstance(node, ast.Starred): return flow(node.value)
            if isinstance(node, ast.IfExp): return flow(node.body) | flow(node.orelse)
            if isinstance(node, (ast.List, ast.Tuple, ast.Set)): return set().union(*(flow(e) for e in node.elts)) if node.elts else set()
            if isinstance(node, ast.Dict): return set().union(*(flow(k) for k in node.keys if k is not None)) if node.keys else set()
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)): return flow(node.elt)
            if isinstance(node, ast.DictComp): return flow(node.key)
            if isinstance(node, ast.Subscript): return flow(node.value) if isinstance(node.slice, ast.Slice) else set()
            if isinstance(node, ast.BinOp) and isinstance(node.op, cls.BINARY + (ast.Add,)): return flow(node.left) | flow(node.right)
            if isinstance(node, ast.Call):
                if id(node) in ident: return {ident[id(node)]}
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ''
                if name in cls.PRESERVING or name in cls.METHODS:
                    found = set().union(*(flow(a) for a in node.args)) if node.args else set()
                    return found | (flow(func.value) if isinstance(func, ast.Attribute) else set())
            return set()
        def names(target):
            return {part.id for part in ast.walk(target) if isinstance(part, ast.Name)}
        def grow(targets, found):
            for name in targets:
                if not found <= taint.setdefault(name, set()): taint[name] |= found
        for _ in range(6):
            for node in ast.walk(function):
                if isinstance(node, ast.Assign):
                    grow(set().union(*(names(t) for t in node.targets if not isinstance(t, ast.Subscript))), flow(node.value))
                elif isinstance(node, (ast.AugAssign, ast.AnnAssign)) and node.value is not None and not isinstance(node.target, ast.Subscript):
                    grow(names(node.target), flow(node.value))
                elif isinstance(node, (ast.For, ast.AsyncFor)):
                    found = flow(node.iter)
                    grow(names(node.target), found)
                elif isinstance(node, ast.With):
                    for item in node.items:
                        if item.optional_vars is not None: grow(names(item.optional_vars), flow(item.context_expr))
                elif isinstance(node, ast.comprehension):
                    grow(names(node.target), flow(node.iter))
                # A container that receives names, one at a time: seen[number] = ..., seen.add(number), names.append(entry.name)
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name): grow({target.value.id}, flow(target.slice))
                elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in cls.MUTATORS
                      and isinstance(node.func.value, ast.Name) and node.args):
                    grow({node.func.value.id}, set().union(*(flow(a) for a in node.args)))
        lines = []
        for node in ast.walk(function):
            pairs = []
            if isinstance(node, ast.Compare) and any(isinstance(op, cls.COMPARES) for op in node.ops):
                operands = [node.left] + node.comparators
                pairs = list(zip(operands, operands[1:]))
            elif isinstance(node, ast.BinOp) and isinstance(node.op, cls.BINARY): pairs = [(node.left, node.right)]
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in cls.METHODS and node.args:
                pairs = [(node.func.value, node.args[0])]
            for left, right in pairs:
                a, b = flow(left), flow(right)
                if a and b and len(a | b) >= 2: lines.append(node.lineno)
        return sorted(set(lines))

    @classmethod
    def tree(cls):
        flagged = {}
        for path in ProcLengthBoundGuardTests.helpers():
            for scope, line in cls.found(path.read_text()):
                flagged.setdefault(path.relative_to(REPO).as_posix() + '::' + scope, []).append(line)
        return flagged

    @classmethod
    def problems(cls, flagged, allowed):
        wrong = []
        for key, lines in sorted(flagged.items()):
            if key not in allowed:
                wrong.append('%s compares two listings of a /proc table (line %s): compare what was classified, not the names '
                             '(ReaderSource.differences), or review it into ALLOWED' % (key, ', '.join(map(str, lines))))
            elif len(lines) != allowed[key][0]:
                wrong.append('%s holds %d such comparisons, ALLOWED says %d' % (key, len(lines), allowed[key][0]))
        for key in sorted(set(allowed) - set(flagged)):
            wrong.append('%s is in ALLOWED and no longer matches anything: delete the entry' % key)
        for key, (_, reason) in allowed.items():
            if not re.search(r'#[0-9]+', reason): wrong.append(key + ': the reason names no issue')
        return wrong

    def test_no_helper_decides_a_proc_table_changed_by_comparing_two_listings_of_it(self):
        files = {path.relative_to(REPO).as_posix() for path in ProcLengthBoundGuardTests.helpers()}
        self.assertIn('playbooks/apply/files/wazuh-transaction.py', files, 'the guard must read the coordinator it protects')
        self.assertEqual(self.problems(self.tree(), self.ALLOWED), [])

    def test_the_old_settling_test_of_the_coordinator_is_what_the_guard_fires_on(self):
        old = (
            "class ReaderSource:\n"
            "    def listing(self, pid):\n        return sorted(path.name for path in (self.proc / str(pid) / 'fd').iterdir())\n"
            "    def fds(self, pid):\n        for attempt in range(6):\n            names = self.listing(pid)\n"
            "            result = [self.descriptor(pid, n) for n in names]\n            after = self.listing(pid)\n"
            "            if after == names: return result\n            moved = set(names) ^ set(after)\n")
        self.assertEqual([scope for scope, _ in self.found(old)], ['ReaderSource.fds', 'ReaderSource.fds'])
        # and the real coordinator: reads two listings, and compares neither with the other
        source = (REPO / 'playbooks/apply/files/wazuh-transaction.py').read_text()
        klass = next(node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.ClassDef) and node.name == 'ReaderSource')
        fds = next(node for node in klass.body if isinstance(node, ast.FunctionDef) and node.name == 'fds')
        producers = {'listing'}
        reads = [node for node in ast.walk(fds) if isinstance(node, ast.Call) and self.reads_here(node, producers)]
        self.assertEqual(len(reads), 2, 'fds() reads the table twice, so the guard is looking at the function it protects')
        self.assertEqual(self.compared(fds, producers), [])

    def test_the_guard_fires_on_what_it_must_catch_and_passes_what_it_must_not(self):
        listing = "def listing(pid):\n    return sorted(p.name for p in Path('/proc/%d/fd' % pid).iterdir())\n"
        fires = {
            'two listings compared for equality': ("def a(pid):\n    first = listing(pid)\n    second = listing(pid)\n"
                                                   "    return first == second\n", 'a'),
            'two listings compared for inequality': ("def a(pid):\n    first = listing(pid)\n    second = listing(pid)\n"
                                                     "    return first != second\n", 'a'),
            'a symmetric difference': ("def a(pid):\n    first = listing(pid)\n    second = listing(pid)\n"
                                       "    return set(first) ^ set(second)\n", 'a'),
            'a difference': ("def a(pid):\n    first = listing(pid)\n    second = listing(pid)\n    return set(first) - set(second)\n", 'a'),
            'the method form': ("def a(pid):\n    first = set(listing(pid))\n    second = set(listing(pid))\n"
                                "    return first.symmetric_difference(second)\n", 'a'),
            'a name in the other listing': ("def a(pid):\n    first = listing(pid)\n    second = listing(pid)\n"
                                            "    return [n for n in second if n not in first]\n", 'a'),
            'a listing read directly twice': ("def a(pid):\n    first = os.listdir('/proc/%d/fd' % pid)\n"
                                              "    second = os.listdir('/proc/%d/fd' % pid)\n    return first == second\n", 'a'),
            'a name derived from a listing through a loop': (
                "def a(pid):\n    first = listing(pid)\n    seen = set()\n    for n in listing(pid):\n        seen.add(n)\n"
                "    return seen != set(first)\n", 'a'),
            'a with block': ("def a(pid):\n    first = listing(pid)\n    with os.scandir('/proc/%d/fd' % pid) as entries:\n"
                             "        second = [e.name for e in entries]\n    return first == second\n", 'a'),
            'a method of a class': ("class K:\n    def a(self, pid):\n        first = listing(pid)\n        second = listing(pid)\n"
                                    "        return first == second\n", 'K.a'),
            'a nested function': ("def a(pid):\n    first = listing(pid)\n    second = listing(pid)\n    def same():\n"
                                  "        return first == second\n    return same()\n", 'a'),
        }
        for name, (body, scope) in fires.items():
            with self.subTest(fires=name):
                self.assertEqual([found for found, _ in self.found(listing + body)], [scope])
        passes = {
            'one listing': "def a(pid):\n    first = listing(pid)\n    return first == ['0']\n",
            'two listings that are never compared': "def a(pid):\n    first = listing(pid)\n    second = listing(pid)\n    return len(first) + len(second)\n",
            'a listing against a constant': "def a(pid):\n    first = listing(pid)\n    second = listing(pid)\n    return first == [] or second == []\n",
            'a listing against something that is not a listing': "def a(pid, other):\n    first = listing(pid)\n    second = listing(pid)\n    return first == other\n",
            'the two listings in two functions': "def a(pid):\n    return listing(pid) == ['0']\n\ndef b(pid):\n    return listing(pid) == []\n",
            'records compared by a helper': ("def a(pid):\n    first = {n: classify(n) for n in listing(pid)}\n    second = {n: classify(n) for n in listing(pid)}\n"
                                             "    return differences(first, second)\n"),
            'a number taken from the second listing and looked up in the first record map': (
                "def a(pid):\n    first = {n: classify(n) for n in listing(pid)}\n    for n in listing(pid):\n"
                "        earlier = first.get(n)\n        if earlier is not None and earlier[0] == 'quiet': continue\n"),
        }
        for name, body in passes.items():
            with self.subTest(passes=name):
                self.assertEqual(self.found(listing + body), [])

    def test_the_ratchet_fails_for_a_new_a_changed_a_stale_and_an_unexplained_entry(self):
        key = 'playbooks/files/x::K.a'
        self.assertEqual(self.problems({key: [3, 7]}, {key: (2, 'tracked in #1')}), [])
        self.assertEqual(len(self.problems({key: [3]}, {})), 1, 'a site nobody reviewed')
        self.assertEqual(len(self.problems({key: [3, 7, 9]}, {key: (2, 'tracked in #1')})), 1)
        self.assertEqual(len(self.problems({}, {key: (2, 'tracked in #1')})), 1, 'an entry that matches nothing is stale')
        self.assertEqual(len(self.problems({key: [3, 7]}, {key: (2, 'no issue here')})), 1)


class HelperPinGuardTests(unittest.TestCase):
    """kjelly/pilot#593 (the mechanism of kjelly/pilot#502): a helper digest recorded by an already-deployed pilot is judged in ONE
    place, helper_pin_accepts, against ONE table, HELPER_SUCCESSORS.

    Before, every reader compared the pin with the bytes it had, exactly, so a helper could never change. #593 needed the delivery helper
    to change, so one digest is now allowed to stand for another. A second, unreviewed judgment of a pin (a comparison that forgets the
    table, or one that reads the table differently) would strand a journal on the old side, or accept a pin it must refuse on the new.
    The guard reads the coordinator's syntax tree and requires that:

    * HELPER_SUCCESSORS is read by exactly two functions: helper_pin_accepts (the judgment) and helper_pin_writable (a journal
      written now never pins a digest the table declares replaced);
    * no comparison that names a pin (checker_hash, checker_sha256, tools, or one of the three helper names) exists outside
      preview_tools, where the desired source is compared with the bytes staged for it, exactly, which is not a pin;
    * a preview capability is asked for a tool or an argv only by preview_tool and preview_argv, each handing it the digest that
      helper_required chose, and only helper_required reads the capability's own tool digests.

    It reads text: a comparison made through a helper the function calls, or a digest passed around by name, needs review.
    """
    SOURCE = REPO / 'playbooks/apply/files/wazuh-transaction.py'
    TABLE = 'HELPER_SUCCESSORS'
    JUDGES = {'helper_pin_accepts', 'helper_pin_writable'}
    HELPERS = {'pilot-wazuh-heartbeat', 'pilot-wazuh-delivery', 'pilot-siem-relp-check'}
    PIN_NAMES = {'checker_hash', 'checker_sha256', 'reader_checker_sha256', 'tools'}
    COMPARES = (ast.Eq, ast.NotEq, ast.In, ast.NotIn, ast.Is, ast.IsNot)
    # Reviewed pin comparisons outside the judgment, each a ratchet (function: how many, why): the desired source against the bytes
    # staged for it, inside the capability's own constructor, which is exact by design (a pin is judged by helper_pin_accepts).
    ALLOWED = {
        'preview_tools': (3, 'the desired invocation descriptor against the request it was built from, and the desired delivery '
                             'against the bytes staged for it: both are the SAME desired digest, not a retained pin (#593)'),
    }

    @classmethod
    def scopes(cls, tree):
        return TypedErrorContractTests.enclosing(tree)

    @classmethod
    def table_readers(cls, source):
        """{enclosing function: lines} of every read of HELPER_SUCCESSORS (the module-level assignment is a write)."""
        tree = ast.parse(source)
        owner = cls.scopes(tree)
        found = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == cls.TABLE and isinstance(node.ctx, ast.Load):
                found.setdefault(owner.get(node, ''), []).append(node.lineno)
        return found

    @classmethod
    def mentions_a_pin(cls, node):
        for part in ast.walk(node):
            if isinstance(part, ast.Name) and part.id in cls.PIN_NAMES: return True
            if isinstance(part, ast.Attribute) and part.attr in cls.PIN_NAMES: return True
            if isinstance(part, ast.Constant) and isinstance(part.value, str) and (part.value in cls.HELPERS or part.value in ('checker_sha256', 'tools')):
                return True
        return False

    @classmethod
    def pin_compares(cls, source):
        """{enclosing function: lines} of every comparison one of whose sides names a helper pin."""
        tree = ast.parse(source)
        owner = cls.scopes(tree)
        found = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Compare) and any(isinstance(op, cls.COMPARES) for op in node.ops):
                if any(cls.mentions_a_pin(side) for side in [node.left] + node.comparators):
                    found.setdefault(owner.get(node, ''), []).append(node.lineno)
        return found

    @classmethod
    def capability_problems(cls, source):
        """What is wrong with how the source reaches a preview capability's tool, argv and desired digests."""
        tree = ast.parse(source)
        owner = cls.scopes(tree)
        wrong = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ('tool', 'argv'):
                home = 'preview_' + node.func.attr
                if owner.get(node) != home:
                    wrong.append('%s() is called outside %s (line %d)' % (node.func.attr, home, node.lineno))
                    continue
                second = node.args[1] if len(node.args) > 1 else None
                if not (isinstance(second, ast.Call) and isinstance(second.func, ast.Name) and second.func.id == 'helper_required'):
                    wrong.append('%s() in %s is not handed helper_required(...) as the digest (line %d)' % (node.func.attr, home, node.lineno))
            if (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and node.value.attr == 'value'
                    and isinstance(node.slice, ast.Constant) and node.slice.value == 'tools' and owner.get(node) != 'helper_required'):
                wrong.append("a capability's own tool digests are read outside helper_required (line %d)" % node.lineno)
        return wrong

    @classmethod
    def problems(cls, source, allowed):
        wrong = []
        readers = cls.table_readers(source)
        if set(readers) != cls.JUDGES:
            wrong.append('%s is read by %s, want exactly %s' % (cls.TABLE, sorted(readers) or 'nothing', sorted(cls.JUDGES)))
        flagged = cls.pin_compares(source)
        for scope, lines in sorted(flagged.items()):
            if scope not in allowed:
                wrong.append('%s compares a helper pin (line %s): judge it with helper_pin_accepts' % (scope or 'module level', ', '.join(map(str, lines))))
            elif len(lines) != allowed[scope][0]:
                wrong.append('%s holds %d comparisons of a pin, ALLOWED says %d' % (scope, len(lines), allowed[scope][0]))
        for scope in sorted(set(allowed) - set(flagged)):
            wrong.append('%s is in ALLOWED and no longer matches anything: delete the entry' % scope)
        return wrong + cls.capability_problems(source)

    def test_every_judgment_of_a_helper_pin_goes_through_the_one_function(self):
        source = self.SOURCE.read_text()
        self.assertEqual(self.problems(source, self.ALLOWED), [])
        self.assertEqual(sorted(self.table_readers(source)), sorted(self.JUDGES), 'the guard must see the two readers of the table')

    def test_the_guard_fires_on_what_it_must_catch_and_passes_what_it_must_not(self):
        table = "HELPER_SUCCESSORS = {}\n"
        judges = ("def helper_pin_accepts(name, pinned, actual):\n    return actual == pinned or HELPER_SUCCESSORS.get((name, pinned)) == actual\n"
                  "def helper_pin_writable(name, pin):\n    return (name, pin) not in HELPER_SUCCESSORS\n")
        good = (table + judges
                + "def helper_required(capability, name, pinned):\n    return capability.value['tools'].get(name)\n"
                  "def preview_tool(capability, name, required):\n    return capability.tool(name, helper_required(capability, name, required))\n"
                  "def preview_argv(capability, name, required, *a):\n    return capability.argv(name, helper_required(capability, name, required), *a)\n")
        self.assertEqual(self.problems(good, {}), [], 'the shape the coordinator has must pass')
        fires = {
            'a third reader of the table': good + "def cheat(name, pin):\n    return HELPER_SUCCESSORS[(name, pin)]\n",
            'the judgment lost its table': good.replace("or HELPER_SUCCESSORS.get((name, pinned)) == actual", ""),
            'the old exact comparison': good + "class Reader:\n    def verify_tools(self, path):\n        tools = self.request.get('tools', {})\n"
                                              "        return digest(path) != tools.get('pilot-wazuh-delivery')\n",
            'the heartbeat compared exactly': good + "class Reader:\n    def observe(self, checker):\n        return digest(checker) != self.checker_hash\n",
            'a pin compared with in': good + "def f(name, digests):\n    return 'pilot-wazuh-delivery' in digests\n",
            'a pin compared at module level': good + "assert checker_hash == 'x'\n",
            'a capability asked for a tool directly': good + "def f(capability, name, required):\n    return capability.tool(name, required)\n",
            'preview_tool not using helper_required': good.replace("helper_required(capability, name, required))\ndef preview_argv", "required)\ndef preview_argv", 1),
            'a capability asked for an argv directly': good + "def f(capability, name, required):\n    return capability.argv(name, required)\n",
            "a second reader of the capability's digests": good + "def f(capability, name):\n    return capability.value['tools'][name]\n",
        }
        for name, source in fires.items():
            with self.subTest(fires=name):
                self.assertNotEqual(self.problems(source, {}), [], name)
        passes = {
            'a comparison that names no pin': good + "def f(a, b):\n    return a == b or a in (1, 2)\n",
            'a digest of something else': good + "def f(path, expected):\n    return digest(path) != expected\n",
            'a reviewed comparison with its ratchet': good + "def preview_tools(value, expected):\n    return value['tools'] != expected\n",
        }
        for name, source in passes.items():
            with self.subTest(passes=name):
                self.assertEqual(self.problems(source, {'preview_tools': (1, 'reviewed')} if 'ratchet' in name else {}), [], name)
        # the ratchet is both ways: a second pin comparison in the reviewed function, and a reviewed entry that matches nothing
        two = good + "def preview_tools(value, expected):\n    return value['tools'] != expected or value['tools'] == expected\n"
        self.assertEqual(len(self.problems(two, {'preview_tools': (1, 'reviewed')})), 1)
        self.assertEqual(len(self.problems(good, {'preview_tools': (1, 'reviewed')})), 1)


class HelperPinTests(unittest.TestCase):
    """kjelly/pilot#593: what helper_pin_accepts and helper_pin_writable answer, for every shape of pin and every direction.

    OLD is the delivery helper as released before #593 (its digest is what journals written by that pilot pin); NEW is the tracked
    helper now. The behavior of the paths that consult them (verify_tools, the receipt checks, the preview capability, Reader.admit)
    is in wazuh_preview_tools_test.py and below.
    """
    OLD = '87513f32efdbbde496c518ea34807814b7b5a418d1f800b6f83373c22030a4f0'
    DELIVERY = 'pilot-wazuh-delivery'
    HEARTBEAT = 'pilot-wazuh-heartbeat'
    RELP = 'pilot-siem-relp-check'

    @classmethod
    def new(cls):
        return hashlib.sha256((REPO / 'playbooks/files' / cls.DELIVERY).read_bytes()).hexdigest()

    def test_the_table_is_exactly_the_one_reviewed_successor(self):
        self.assertEqual(w.HELPER_SUCCESSORS, {(self.DELIVERY, self.OLD): self.new()})

    def test_a_pin_is_accepted_exactly_or_through_its_one_declared_successor(self):
        new, other = self.new(), 'c' * 64
        for name, pinned, actual, want in (
                (self.DELIVERY, self.OLD, new, True),      # a journal of the released pilot, the helper of this one
                (self.DELIVERY, new, new, True),           # a journal of this pilot
                (self.DELIVERY, self.OLD, self.OLD, True),  # still the released helper
                (self.DELIVERY, other, other, True),       # any equal pair of digests is exact equality
                (self.DELIVERY, new, self.OLD, False),     # the reverse direction: a journal of this pilot, the released helper
                (self.DELIVERY, self.OLD, other, False),   # a third digest
                (self.DELIVERY, other, new, False),
                (self.HEARTBEAT, self.OLD, new, False),    # another helper has no successor
                (self.RELP, self.OLD, new, False),
                ('pilot-unknown', self.OLD, new, False),
                (self.HEARTBEAT, other, other, True),
                (self.RELP, other, other, True)):
            with self.subTest(name=name, pinned=pinned[:8], actual=actual[:8]):
                self.assertIs(w.helper_pin_accepts(name, pinned, actual), want)

    def test_a_missing_or_malformed_digest_is_never_accepted_not_even_equal_to_itself(self):
        new = self.new()
        bad = (None, '', 'x' * 64, 'A' * 64, 'a' * 63, 'a' * 65, new + '\n', ' ' + new, new.upper(), 7, True, b'a' * 64, [new], {}, ())
        for value in bad:
            with self.subTest(value=repr(value)[:30]):
                self.assertIs(w.helper_pin_accepts(self.DELIVERY, value, new), False)
                self.assertIs(w.helper_pin_accepts(self.DELIVERY, self.OLD, value), False)
                self.assertIs(w.helper_pin_accepts(self.DELIVERY, value, value), False)
        for name in (None, 7, b'pilot-wazuh-delivery', ['pilot-wazuh-delivery']):
            with self.subTest(name=repr(name)):
                self.assertIs(w.helper_pin_accepts(name, self.OLD, new), False)

    def test_there_is_no_chain_and_no_reverse_whatever_the_table_holds(self):
        a, b, c = 'a' * 64, 'b' * 64, 'c' * 64
        with mock.patch.object(w, 'HELPER_SUCCESSORS', {(self.DELIVERY, a): b, (self.DELIVERY, b): c}):
            self.assertIs(w.helper_pin_accepts(self.DELIVERY, a, b), True)
            self.assertIs(w.helper_pin_accepts(self.DELIVERY, b, c), True)
            self.assertIs(w.helper_pin_accepts(self.DELIVERY, a, c), False, 'a pin accepts its own successor only, not the successor of that')
            self.assertIs(w.helper_pin_accepts(self.DELIVERY, c, a), False)
            self.assertIs(w.helper_pin_accepts(self.DELIVERY, b, a), False, 'never the reverse')
            self.assertIs(w.helper_pin_accepts(self.DELIVERY, c, b), False)
            self.assertIs(w.helper_pin_accepts(self.HEARTBEAT, a, b), False, 'only the helper the entry names')
        with mock.patch.object(w, 'HELPER_SUCCESSORS', {}):
            self.assertIs(w.helper_pin_accepts(self.DELIVERY, self.OLD, self.new()), False, 'without the entry the old pin is refused')

    def test_a_new_journal_never_pins_a_digest_the_table_declares_replaced(self):
        for name, pin, want in ((self.DELIVERY, self.OLD, False), (self.DELIVERY, self.new(), True), (self.HEARTBEAT, self.OLD, True),
                                (self.RELP, self.OLD, True), (self.DELIVERY, None, True), (self.DELIVERY, '', True),
                                (self.DELIVERY, ['unhashable'], True)):
            with self.subTest(name=name, pin=repr(pin)[:12]):
                self.assertIs(w.helper_pin_writable(name, pin), want)

    def admit(self, tools, checker=''):
        """The real Reader.admit over a stand-in reader that has already inspected a host with no reader (mode never)."""
        with tempfile.TemporaryDirectory() as temporary:
            observed = {'mode': 'never', 'pid': 0, 'source_proof': {'source': '/modeled/source'}}
            reader = types.SimpleNamespace(inspect=lambda state: observed, request={'tools': tools}, checker_hash=checker, ack=False,
                                           source_users=lambda *args, **kwargs: None, SPOOL=Path(temporary) / 'absent')
            return w.Reader.admit(reader, {})

    def test_the_journal_written_by_admit_refuses_a_superseded_digest_and_records_the_current_one(self):
        new = self.new()
        tools = {self.DELIVERY: new, self.RELP: 'd' * 64}
        written = self.admit(tools, checker='e' * 64)
        self.assertEqual((written['request']['tools'], written['checker_sha256']), (tools, 'e' * 64))
        for name, pin in ((self.DELIVERY, self.OLD),):
            with self.subTest(name=name):
                with self.assertRaisesRegex(w.Refused, 'cannot pin a superseded helper digest'):
                    self.admit(dict(tools, **{name: pin}), checker='e' * 64)
        # another helper's digest equal to the superseded one is not superseded for it: the table is keyed by helper
        self.assertEqual(self.admit(dict(tools, **{self.RELP: self.OLD}))['request']['tools'][self.RELP], self.OLD)
        # and no request, or none with tools, is as before
        self.assertEqual(self.admit({})['request'], {'tools': {}})


class PolicyTests(unittest.TestCase):
    def test_native_failure_does_not_echo_argv_or_tool_output(self):
        sentinel = 'PILOT_SYNTHETIC_SECRET_244'
        with self.assertRaises(w.Refused) as failure:
            w.Runner().run(['python3', '-c', 'import sys; print(sys.argv[1]); print(sys.argv[1],file=sys.stderr); sys.exit(1)', sentinel])
        self.assertNotIn(sentinel, str(failure.exception))

    def test_common_legacy_conflict_and_default(self):
        self.assertEqual(w.desired(), '4.14.1')
        self.assertEqual(w.desired('4.14.9'), '4.14.9')
        self.assertEqual(w.desired('', '4.14.6'), '4.14.6')
        with self.assertRaisesRegex(w.Refused, 'conflicts'):
            w.desired('4.14.9', '4.14.1')

    def test_installed_older_equal_newer_and_explicit_upgrade(self):
        for installed in ('4.14.1-1', '4.14.6-1', '4.14.9-1', '4.14.9-2'):
            plan = w.agent_plan(installed, '4.14.9')
            self.assertFalse(plan['change'])
            self.assertEqual(plan['package'], installed)
        with self.assertRaisesRegex(w.Refused, 'newer than the observed manager'):
            w.agent_plan('4.14.9-1', '4.14.1')
        with self.assertRaisesRegex(w.Refused, 'requires'):
            w.agent_plan('4.14.6-1', '4.14.9', '4.14.9')
        self.assertTrue(w.agent_plan('4.14.6-1', '4.14.9', '4.14.9', True)['change'])
        with self.assertRaisesRegex(w.Refused, 'downgrade'):
            w.agent_plan('4.14.9-1', '4.14.9', '4.14.6', True)

    def test_unknown_versions_and_candidate_bound(self):
        for invalid in ('', '4.14', '5.0.0', '4.14.9-rc1', 'v4.14.9', '4.14.09'):
            if invalid:
                with self.assertRaises(w.Refused):
                    w.agent_plan('', invalid)
        with self.assertRaises(w.Refused):
            w.agent_plan('4.14.9-rc1', '4.14.9')
        with self.assertRaisesRegex(w.Refused, 'newer'):
            w.agent_plan('', '4.14.1', '4.14.9')
        self.assertEqual(w.agent_plan('', '4.14.9')['package'], '4.14.9-1')

    def test_standalone_retention_and_fresh_install_do_not_authorize_unobserved_upgrade(self):
        for family in ('Debian', 'RedHat'):
            with tempfile.TemporaryDirectory() as temporary:
                agent = w.Agent(family, root=Path(temporary) / 'private', runner=Commands(family, '4.14.1-1'))
                self.assertFalse(agent.check('')['change'])
                with self.assertRaisesRegex(w.Refused, 'requires an observed manager version'):
                    agent.check('', '4.14.9', True)
        self.assertEqual(w.agent_plan('', '')['package'], '4.14.1-1')

    def test_a_compatible_installed_agent_is_kept_whatever_its_build_or_age(self):
        for installed, manager, requested in (('4.14.1-1', '4.14.1', ''), ('4.14.6-1', '4.14.9', ''),
                                              ('4.14.9-1', '4.14.9', ''), ('4.14.9-2', '4.14.9', '4.14.9'),
                                              ('4.14.6-1', '', ''), ('4.14.1-1', '4.14.9', '4.14.1')):
            plan = w.agent_plan(installed, manager, requested)
            self.assertEqual((plan['package'], plan['install']), (installed, False), (installed, manager, requested))
            self.assertEqual(plan['version'], installed.rsplit('-', 1)[0])

    def test_every_release_change_of_an_installed_agent_is_refused_with_its_reason(self):
        cases = ((('4.14.9-1', '4.14.1', ''), 'newer than the observed manager'),
                 (('4.14.9-1', '4.14.1', '4.14.1'), 'newer than the observed manager'),
                 (('4.14.6-1', '4.14.9', '4.14.9'), 'agent upgrade requires wazuh_upgrade=true and target 4.14.9'),
                 (('4.14.6-1', '', '4.14.9'), 'controlled agent upgrade requires an observed manager version'),
                 (('4.14.9-1', '4.14.9', '4.14.6'), 'downgrade'))
        for args, reason in cases:
            with self.assertRaisesRegex(w.Refused, reason, msg=str(args)):
                w.agent_plan(*args)

    def test_unknown_installed_or_manager_versions_never_pass(self):
        for installed in ('4.14.9-rc1', '5.0.0-1', '4.14.1', '4.14.09-1', '1:4.14.1-1', '4.14.1-0', '4.13.9-1'):
            with self.assertRaises(w.Refused, msg=installed):
                w.agent_plan(installed, '4.14.9')
        for manager in ('4.14', '5.0.0', '4.14.9-rc1', 'v4.14.9', '4.14.09'):
            with self.assertRaises(w.Refused, msg=manager):
                w.agent_plan('', manager)
        with self.assertRaises(w.Refused):
            w.agent_plan('', '', 'not-a-release')

    def test_a_fresh_install_is_exactly_the_requested_release_or_the_managers(self):
        self.assertEqual(w.agent_plan('', '4.14.9')['package'], '4.14.9-1')
        self.assertEqual(w.agent_plan('', '')['package'], '4.14.1-1')
        self.assertEqual(w.agent_plan('', '4.14.9', '4.14.6')['package'], '4.14.6-1')
        self.assertEqual(w.agent_plan('', '', '4.14.9')['package'], '4.14.9-1')
        plan = w.agent_plan('', '4.14.9')
        self.assertEqual((plan['install'], plan['installed'], plan['manager']), (True, '', '4.14.9'))
        with self.assertRaisesRegex(w.Refused, 'newer than the observed manager'):
            w.agent_plan('', '4.14.1', '4.14.9')

    def test_the_plan_is_a_pure_function_of_native_probes_for_both_backends(self):
        for family in ('Debian', 'RedHat'):
            for release in ('4.14.1-1', '4.14.9-1'):
                command = Commands(family, release)
                agent = w.Agent(family, runner=command, root=HERMETIC_ROOT / 'unused')
                self.assertEqual(agent.check('4.14.9')['package'], release)
                with self.assertRaisesRegex(w.Refused, 'newer'):
                    agent.check('4.14.0')
                self.assertTrue(any(call[0] == ('dpkg-query' if family == 'Debian' else 'rpm') for call in command.calls))
            self.assertEqual(w.Agent(family, runner=Commands(family, ''), root=HERMETIC_ROOT / 'unused').check('4.14.9')['package'], '4.14.9-1')


class NativePackageGuardTests(unittest.TestCase):
    def test_apt_hold_is_the_effective_guard_even_when_foreign_priority_changes_candidate(self):
        class Native:
            def __init__(self): self.held = True; self.calls = []
            def run(self, argv, **kwargs):
                self.calls.append(argv)
                if argv[0] == 'dpkg': text = 'wazuh-agent\t' + ('hold' if self.held else 'install') + '\n'
                elif argv[:2] == ['apt-mark', 'showhold']: text = 'unrelated-held\n' + ('wazuh-agent\n' if self.held else '')
                elif argv[:2] == ['apt-mark', 'hold']: self.held = True; text = ''
                elif argv[:2] == ['apt-cache', 'policy']: text = '  Installed: 4.14.1-1\n  Candidate: 4.14.9-1\n'
                else: raise AssertionError(argv)
                return subprocess.CompletedProcess(argv, 0, text, '')
        native = Native(); guard = w.PackageGuard('Debian', native)
        result = guard.verify('4.14.1-1')
        self.assertEqual(result['candidate'], '4.14.9-1', 'do not pretend APT priorities freeze the candidate')
        native.held = False
        with self.assertRaisesRegex(w.Refused, 'native APT hold'):
            guard.verify('4.14.1-1')
        # The policy ownership boundary is separately tested with real files.
        guard.ownership = lambda: {}
        guard.protect('4.14.1-1')
        self.assertIn(['apt-mark', 'hold', 'wazuh-agent'], native.calls)
        self.assertFalse(any('unrelated-held' in argv for argv in native.calls))

    def test_apt_scoped_plan_rejects_unrelated_packages_and_wrong_target(self):
        class Native:
            def __init__(self, output): self.output = output
            def run(self, argv, **kwargs):
                self.argv = argv
                return subprocess.CompletedProcess(argv, 0, self.output, '')
        good = 'Inst wazuh-agent [4.14.1-1] (4.14.9-1 native [amd64])\nConf wazuh-agent (4.14.9-1 native [amd64])\n'
        native = Native(good); guard = w.PackageGuard('Debian', native)
        self.assertTrue(guard.apt_plan('4.14.9-1')['authorized'])
        self.assertIn('--allow-change-held-packages', native.argv)
        for output in (good + 'Inst other-held (2 native [amd64])\n', good + 'Remv foreign [1]\n',
                       good.replace('4.14.9-1', '4.14.10-1'), ''):
            native.output = output
            with self.assertRaises(w.Refused): guard.apt_plan('4.14.9-1')
        native.output = good
        self.assertTrue(guard.apt_plan('4.14.9-1', '/private/wazuh-agent_4.14.9-1_amd64.deb')['authorized'])
        self.assertIn('Dir::Cache::archives=/private/', native.argv)
        self.assertIn('--no-download', native.argv)
        self.assertIn('APT::Keep-Downloaded-Packages=true', native.argv)
        with self.assertRaisesRegex(w.Refused, 'unsupported native APT cache basename'):
            guard.apt_plan('4.14.9-1', '/private/renamed.deb')

    def test_resolving_dnf_oracle_requires_loaded_plugin_exact_target_and_no_dependencies(self):
        package = {'name': 'wazuh-agent', 'version': '4.14.9-1', 'epoch': '0', 'arch': 'x86_64'}
        plan = {'plugins': ['versionlock'], 'install': [package], 'remove': []}
        w.PackageGuard.validate_dnf_plan(plan, '4.14.9-1')
        for broken in ({**plan, 'plugins': []}, {**plan, 'install': []},
                       {**plan, 'install': [package, {**package, 'name': 'foreign'}]},
                       {**plan, 'remove': [{**package, 'name': 'foreign'}]}):
            with self.assertRaises(w.Refused): w.PackageGuard.validate_dnf_plan(broken, '4.14.9-1')
        with self.assertRaisesRegex(w.Refused, 'permits a replacement'):
            w.PackageGuard.validate_dnf_plan(plan, '4.14.1-1', unchanged=True)

    def test_rpm_provider_requires_official_hash_and_rejects_competing_same_nevra(self):
        official = {'repo': 'wazuh', 'url': 'https://packages.wazuh.com/4.x/yum/wazuh-agent.rpm',
                    'sha256': 'a' * 64, 'checksum_type': 'sha256', 'gpgcheck': True,
                    'gpgkey': ['https://packages.wazuh.com/key/GPG-KEY-WAZUH'],
                    'baseurl': ['https://packages.wazuh.com/4.x/yum/']}
        guard = w.PackageGuard('RedHat', Commands('RedHat'))
        records = [official]
        guard.dnf_native = lambda payload: records
        self.assertEqual(guard.official_rpm_provider({'config': 'private'}, '4.14.9-1')['sha256'], 'a' * 64)
        for records in ([{**official, 'repo': 'foreign'}],
                        [official, {**official, 'repo': 'foreign', 'sha256': 'b' * 64}],
                        [official, {**official, 'repo': 'foreign', 'sha256': 'invalid'}],
                        [{**official, 'gpgcheck': False}], [{**official, 'gpgkey': ['https://other/key']}], []):
            with self.assertRaises(w.Refused): guard.official_rpm_provider({'config': 'private'}, '4.14.9-1')

    def test_dnf_prerequisite_refuses_latent_disabled_redirected_and_foreign_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); folder = root / 'dnf'; (folder / 'plugins').mkdir(parents=True)
            main = folder / 'dnf.conf'; main.write_text('[main]\nplugins=1\n'); main.chmod(0o644)
            plugin = folder / 'plugins/versionlock.conf'; locks = folder / 'plugins/versionlock.list'
            real_path = w.Path
            def path(value):
                value = str(value)
                return folder / value.removeprefix('/etc/dnf').lstrip('/') if value == '/etc/dnf' or value.startswith('/etc/dnf/') else real_path(value)
            guard = w.PackageGuard('RedHat', Commands('RedHat'), root / 'private')
            guard.dnf_native = lambda payload: [['wazuh-agent']] if payload['action'] == 'names' else None
            w.Path = path
            try:
                self.assertFalse(guard.ownership()['plugin']['present'])
                locks.write_text('unrelated-0:1-1.x86_64\n'); locks.chmod(0o644)
                with self.assertRaisesRegex(w.Refused, 'activate latent global rules'): guard.ownership()
                locks.write_text('')
                for settings, error in (('[main]\nenabled=0\nlocklist=/etc/dnf/plugins/versionlock.list\n', 'disabled'),
                                        ('[main]\nenabled=1\nlocklist=/outside/rules\n', 'redirected')):
                    plugin.write_text(settings); plugin.chmod(0o644)
                    with self.assertRaisesRegex(w.Refused, error): guard.ownership()
                plugin.write_text('[main]\nenabled=1\nlocklist=/etc/dnf/plugins/versionlock.list\n')
                locks.write_text('wazuh-agent-*\n')
                with self.assertRaisesRegex(w.Refused, 'foreign versionlock ownership'): guard.ownership()
                main.write_text('[main]\nplugins=0\n')
                with self.assertRaisesRegex(w.Refused, 'plugins are disabled'): guard.ownership()
            finally: w.Path = real_path

    def test_live_external_unix_endpoint_is_refused_without_guessing_reload(self):
        # Kernel socket/proc records are explicit fixtures; this sandbox does
        # not permit AF_UNIX bind. The ownership parser and gate stay real.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); proc = root / 'proc'; (proc / 'net').mkdir(parents=True)
            (proc / '123/fd').mkdir(parents=True)
            (proc / '123/fd/5').symlink_to('socket:[42]')
            (proc / '123/exe').symlink_to('/usr/bin/python3')
            source = root / 'state'; source.mkdir()
            records = proc / 'net/unix'
            records.write_text('Num RefCount Protocol Flags Type St Inode Path\n1: 1 0 0 0002 01 42 ' + str(source / 'audit') + '\n')
            real_path = w.Path
            def path(value):
                value = str(value)
                return proc / value.removeprefix('/proc').lstrip('/') if value == '/proc' or value.startswith('/proc/') else real_path(value)
            capture = {'nodes': {str(source / 'audit'): {'type': 'socket'}}}
            w.Path = path
            try:
                with self.assertRaisesRegex(w.Refused, 'live external agent endpoint'):
                    w.agent_socket_gate(capture)
                with self.assertRaisesRegex(w.Refused, 'remain active after quiescence'):
                    w.agent_socket_gate(capture, stopped=True)
                records.write_text('Num RefCount Protocol Flags Type St Inode Path\n')
                w.agent_socket_gate(capture, stopped=True)
            finally: w.Path = real_path


class NativeComposeControlTests(unittest.TestCase):
    """Real Compose parser/config hashing; no daemon, containers or network."""
    def test_version_only_graph_and_anchor_side_effect(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            central = w.Central(root=directory / 'private')
            for anchored in (False, True):
                old = ('x-manager-image: &manager_image wazuh/wazuh-manager:4.14.1\n' if anchored else '')
                old += 'services:\n'
                for service in w.SERVICES:
                    old += '  ' + service + ':\n'
                    old += '    image: ' + ('*manager_image' if anchored and service == 'wazuh.manager'
                                             else 'wazuh/' + service.replace('.', '-') + ':4.14.1') + '\n'
                    if service == 'wazuh.manager':
                        old += '    environment:\n      NON_IMAGE_SETTING: ' + ('*manager_image' if anchored else 'preserved') + '\n'
                state = {'directory': str(directory), 'version': '4.14.1',
                         'images': {s: {'config_hash': central.service_hash(str(directory), old, s)} for s in w.SERVICES}}
                new = old.replace(':4.14.1', ':4.14.9')
                if anchored:
                    with self.assertRaisesRegex(w.Refused, 'outside image fields'):
                        central.validate_compose_transition(state, old, new, '4.14.9')
                else:
                    central.validate_compose_transition(state, old, new, '4.14.9')
                    self.assertEqual(set(state['target_config_hashes']), set(w.SERVICES))

    def test_pending_environment_edit_refuses_before_any_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            central = w.Central(root=Path(temporary) / 'private')
            original = 'services:\n' + ''.join('  ' + s + ':\n    image: wazuh/' + s.replace('.', '-') + ':4.14.1\n    environment:\n      SETTING: applied\n' for s in w.SERVICES)
            state = {'directory': temporary, 'version': '4.14.1',
                     'images': {s: {'config_hash': central.service_hash(temporary, original, s)} for s in w.SERVICES}}
            pending = original.replace('SETTING: applied', 'SETTING: unapplied')
            with self.assertRaisesRegex(w.Refused, 'differs from the running container'):
                central.validate_compose_transition(state, pending, pending.replace(':4.14.1', ':4.14.9'), '4.14.9')
            self.assertFalse(central.root.exists())


class IndexerHeapUpgradeTests(unittest.TestCase):
    """Issue #505: an Indexer heap rendered by wazuh-manager-apply.yml survives the supported patch upgrades.

    Real Compose parser and config hashing (no daemon); the coordinator is not modified. The compose text is the
    sanitized upstream v4.14.1 single-node file (the three supported releases are identical apart from the image
    tags); the heap line is rewritten the way the apply playbook's Step 7b does, and the image selectors the way the
    coordinator's upgrade path does (the re.subn loop over w.SERVICES in Central's central upgrade).
    """
    FIXTURE = REPO / 'internal/spec/testdata/wazuh-indexer-heap/upstream-single-node-4.14.1.docker-compose.yml'
    LINE = '      - "OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g"'

    def upstream(self):
        return self.FIXTURE.read_text()

    def rendered(self, options):
        text = self.upstream()
        self.assertEqual(text.count(self.LINE), 1)
        return text.replace(self.LINE, '      - "OPENSEARCH_JAVA_OPTS=' + options + '"')

    def retarget(self, text, version, target):
        for service in w.SERVICES:
            repository = 'wazuh/' + service.replace('.', '-')
            text, count = re.subn(re.escape(repository) + ':' + re.escape(version) + r'(?=[\s\"\']|$)',
                                  repository + ':' + target, text)
            self.assertEqual(count, 1, service)
        return text

    def running_state(self, central, directory, running_text):
        return {'directory': directory, 'version': '4.14.1',
                'images': {s: {'config_hash': central.service_hash(directory, running_text, s)} for s in w.SERVICES}}

    def indexer_options(self, central, directory, text):
        return central.compose_graph(directory, text)['services']['wazuh.indexer']['environment']['OPENSEARCH_JAVA_OPTS']

    def test_the_rendered_heap_is_in_the_target_graph_of_both_supported_upgrades(self):
        with tempfile.TemporaryDirectory() as temporary:
            central = w.Central(root=Path(temporary) / 'private')
            for options in ('-Xms4g -Xmx4g', '-Xms3000m -Xmx3000m'):
                for target in ('4.14.9', '4.14.11'):
                    old = self.rendered(options)
                    new = self.retarget(old, '4.14.1', target)
                    state = self.running_state(central, temporary, old)
                    central.validate_compose_transition(state, old, new, target)
                    self.assertEqual(self.indexer_options(central, temporary, new), options, (options, target))
                    # The indexer is recreated with the rendered heap, not with the upstream 1g one.
                    pristine = self.retarget(self.upstream(), '4.14.1', target)
                    self.assertNotEqual(state['target_config_hashes']['wazuh.indexer'],
                                        central.service_hash(temporary, pristine, 'wazuh.indexer'), (options, target))
                    self.assertEqual(state['target_config_hashes']['wazuh.indexer'],
                                     central.service_hash(temporary, new, 'wazuh.indexer'))

    def test_a_pending_heap_edit_is_refused_before_any_mutation(self):
        # Trigger: the file says 4g but the running container was created from the 1g file (the heap was rendered
        # and the indexer not yet recreated); the upgrade must not start from that state.
        with tempfile.TemporaryDirectory() as temporary:
            central = w.Central(root=Path(temporary) / 'private')
            running = self.upstream()
            pending = self.rendered('-Xms4g -Xmx4g')
            for target in ('4.14.9', '4.14.11'):
                state = self.running_state(central, temporary, running)
                with self.assertRaisesRegex(w.Refused, 'rendered Compose control differs from the running container'):
                    central.validate_compose_transition(state, pending, self.retarget(pending, '4.14.1', target), target)
            self.assertFalse(central.root.exists())

    def test_an_upgrade_that_would_drop_the_rendered_heap_is_refused(self):
        # Trigger: a target compose rebuilt from the pristine upstream file (the heap line back at 1g) is a change
        # outside the image fields; the coordinator's own guard refuses it, which is why it need not be modified.
        with tempfile.TemporaryDirectory() as temporary:
            central = w.Central(root=Path(temporary) / 'private')
            old = self.rendered('-Xms4g -Xmx4g')
            for target in ('4.14.9', '4.14.11'):
                state = self.running_state(central, temporary, old)
                dropped = self.retarget(self.upstream(), '4.14.1', target)
                with self.assertRaisesRegex(w.Refused, 'outside image fields'):
                    central.validate_compose_transition(state, old, dropped, target)


class DiscoveryFilesystemTests(unittest.TestCase):
    """Production discover call chain with real filesystem ownership aliases.

    Docker service facts are an explicit native-command harness. No discovery
    guard or health method is replaced, so removing the hardlink guard lets the
    alias case traverse every later check and incorrectly succeed.
    """
    def central(self, root):
        managed = root / 'managed'
        project = managed / 'wazuh-docker-4.14.1/single-node'
        project.mkdir(parents=True)
        compose = project / 'docker-compose.yml'
        compose.write_text('services: {}\n')
        docker = root / 'docker-data'
        containers, images, volumes = [], {}, {}
        for number, service in enumerate(w.SERVICES):
            identifier = 'container-' + str(number)
            image = 'sha256:' + str(number + 1) * 64
            name = 'single-node_volume_' + str(number)
            mount = docker / 'volumes' / name / '_data'
            mount.mkdir(parents=True)
            containers.append({'Id': identifier, 'Image': image, 'State': {'Running': True},
                               'Config': {'Image': 'wazuh/' + service.replace('.', '-') + ':4.14.1',
                                          'Labels': {'com.docker.compose.project': 'single-node',
                                                     'com.docker.compose.service': service,
                                                     'com.docker.compose.project.working_dir': str(project),
                                                     'com.docker.compose.project.config_files': str(compose),
                                                     'com.docker.compose.config-hash': 'a' * 64}},
                               'Mounts': [{'Type': 'volume', 'Name': name, 'Source': str(mount),
                                           'Destination': '/var/ossec/logs' if service == 'wazuh.manager' else '/data'}]})
            images[image] = {'Id': image, 'Size': 1024,
                             'RepoDigests': ['wazuh/' + service.replace('.', '-') + '@' + image]}
            volumes[name] = {'Driver': 'local', 'Options': None, 'Mountpoint': str(mount),
                              'Labels': {'com.docker.compose.project': 'single-node'}}
        class Native:
            def __init__(self):
                self.calls = []
            def run(self, argv, **kwargs):
                argv = [str(value) for value in argv]
                self.calls.append(argv)
                if argv[:2] == ['docker', 'info']:
                    text = str(docker) if '--format' in argv else ''
                elif argv[:2] == ['docker', 'ps']:
                    selected = [row['Id'] for row in containers]
                    if 'label=com.docker.compose.service=wazuh.manager' in argv:
                        selected = [row['Id'] for row in containers if row['Config']['Labels']['com.docker.compose.service']=='wazuh.manager']
                    if argv[-1].startswith('volume='):
                        selected = [row['Id'] for row in containers if row['Mounts'][0]['Name'] == argv[-1].split('=', 1)[1]]
                    text = '\n'.join(selected)
                elif argv[-1] == 'info':
                    text = 'WAZUH_VERSION="v4.14.1"\n'
                elif argv[-1] == 'status':
                    required = ('modulesd', 'logcollector', 'remoted', 'analysisd', 'execd', 'db', 'authd', 'apid')
                    text = '\n'.join('wazuh-' + name + ' is running...' for name in required) + '\nwazuh-clusterd not running...\n'
                    return subprocess.CompletedProcess(argv, 1, text, '')
                else:
                    raise AssertionError(argv)
                return subprocess.CompletedProcess(argv, 0, text, '')
            def json(self, argv, **kwargs):
                self.calls.append(list(argv))
                if argv[:2] == ['docker', 'inspect']:
                    return [row for row in containers if row['Id'] in argv[2:]]
                if argv[:3] == ['docker', 'image', 'inspect']:
                    return [images[argv[-1]]]
                if argv[:3] == ['docker', 'volume', 'inspect']:
                    return [volumes[argv[-1]]]
                if 'curl' in argv:
                    return {'status': 'green'}
                if argv[-1] in ('/usr/share/wazuh-dashboard/plugins/wazuh/package.json', '/usr/share/wazuh-indexer/VERSION.json'):
                    return {'version': '4.14.1'}
                raise AssertionError(argv)
        native = Native()
        return w.Central(root=root / 'private', managed_root=managed, runner=native), compose, native

    def test_normal_discovery_accepts_the_complete_control_fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            central, _, _ = self.central(Path(temporary))
            self.assertEqual(central.discover()['version'], '4.14.1')

    def test_discovery_rejects_real_compose_hardlink_without_touching_outside_alias(self):
        import os
        for location in ('outside', 'inside-captured-project'):
            with self.subTest(location=location), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                central, compose, native = self.central(root)
                alias = (root if location == 'outside' else compose.parent) / 'operator-unrelated.yml'
                os.link(compose, alias)
                original = alias.read_bytes()
                self.assertEqual(compose.stat().st_nlink, 2)
                with self.assertRaisesRegex(w.Refused, 'hardlink'):
                    central.discover()
                self.assertEqual(alias.read_bytes(), original)
                self.assertFalse(any(call[1] in ('stop', 'rm', 'compose') for call in native.calls))


class Commands:
    """Native dpkg/rpm model shared by the agent tests (rpm -q absent: native capture, rc 1 and the stdout text)."""
    def __init__(self, family='Debian', installed='4.14.6-1'):
        self.family, self.installed = family, installed
        self.calls = []
        self.agent_release = '4.14.9'
        self.unknown = False

    def run(self, argv, **kwargs):
        argv = [str(value) for value in argv]
        self.calls.append(argv)
        if argv[0] == 'tar' or argv[0] == 'du':
            return w.Runner().run(argv, **kwargs)
        if argv[0] == 'dpkg-query':
            text, rc = ('install ok installed\t' + self.installed + '\tamd64', 0) if self.installed else ('', 1)
        elif argv[:2] == ['rpm', '-q']:
            text, rc = (self.installed + '\tx86_64', 0) if self.installed else ('package wazuh-agent is not installed\n', 1)
        elif '-l' in argv:
            text, rc = ('   ID: 000, Name: local (server)\n   ID: 001, Name: synthetic, Active\n', 0)
        elif '-i' in argv:
            text, rc = ('Agent ID: 001\nClient version: ' + ('unknown' if self.unknown else 'Wazuh v' + self.agent_release), 0)
        elif argv[0] == 'systemctl':
            text, rc = ('enabled', 0) if argv[1] == 'is-enabled' else ('', 3)
        else:
            text, rc = '', 0
        if rc not in kwargs.get('allowed', (0,)):
            raise w.Refused('injected native probe failure')
        diagnostic = 'dpkg-query: no packages found matching wazuh-agent\n' if argv[0] == 'dpkg-query' and not self.installed else ''
        return subprocess.CompletedProcess(argv, rc, text, diagnostic)

    def json(self, argv, **kwargs):
        self.calls.append([str(value) for value in argv])
        if argv[:3] == ['docker', 'image', 'inspect']:
            return [{'Id': 'sha256:new', 'RepoDigests': [str(argv[-1]).split(':')[0] + '@sha256:new']}]
        if argv[:2] == ['docker', 'inspect']:
            return [{'State': {'Running': False}}]
        raise AssertionError(argv)


class BackendTests(unittest.TestCase):

    def test_unsupported_backend_is_refused(self):
        with self.assertRaises(w.Refused):
            w.Agent('Suse')
    def test_native_held_dpkg_status_remains_an_installed_compatible_agent(self):
        class Native(Commands):
            def run(self, argv, **kwargs):
                return subprocess.CompletedProcess(argv, 0, 'hold ok installed\t4.14.1-1\tamd64', '')
        with tempfile.TemporaryDirectory() as temporary:
            # The journal path is fixed at construction: assigning agent.root
            # afterwards left it on the real host ledger.
            agent = w.Agent('Debian', runner=Native(), root=Path(temporary) / 'private')
            self.assertEqual(agent.installed(), '4.14.1-1')
            self.assertFalse(agent.check('4.14.9')['change'])

    def test_incomplete_dpkg_states_and_foreign_architectures_are_not_an_installed_agent(self):
        for text in ('install ok half-installed\t4.14.1-1\tamd64', 'deinstall ok config-files\t4.14.1-1\tamd64',
                     'install ok installed\t4.14.1-1\ti386', 'hold reinstreq installed\t4.14.1-1\tamd64', 'junk'):
            class Native(Commands):
                def run(self, argv, **kwargs):
                    return subprocess.CompletedProcess(argv, 0, text, '')
            with self.assertRaises(w.Refused, msg=text):
                w.Agent('Debian', runner=Native(), root=HERMETIC_ROOT / 'unused').installed()
        class Rpm(Commands):
            def run(self, argv, **kwargs):
                return subprocess.CompletedProcess(argv, 0, '4.14.1-1\taarch64', '')
        with self.assertRaisesRegex(w.Refused, 'architecture'):
            w.Agent('RedHat', runner=Rpm(), root=HERMETIC_ROOT / 'unused').installed()

    def test_known_absent_and_unknown_query_failure_are_distinct(self):
        for family in ('Debian', 'RedHat'):
            native = Commands(family, '')
            self.assertEqual(w.Agent(family, runner=native).installed(), '')
        class BadQuery(Commands):
            def run(self, argv, **kwargs):
                return subprocess.CompletedProcess(argv, 1, '', 'database query failed')
        with self.assertRaisesRegex(w.Refused, 'probe failed'):
            w.Agent('Debian', runner=BadQuery()).installed()

    def test_both_package_backends_enforce_same_policy(self):
        with tempfile.TemporaryDirectory() as temp:
            for family in ('Debian', 'RedHat'):
                for release in ('4.14.1-1', '4.14.9-1'):
                    command = Commands(family, release)
                    agent = w.Agent(family, runner=command, root=Path(temp) / family)
                    self.assertEqual(agent.check('4.14.9')['package'], release)
                    with self.assertRaisesRegex(w.Refused, 'newer'):
                        agent.check('4.14.0')
                    self.assertTrue(any(call[0] == ('dpkg-query' if family == 'Debian' else 'rpm') for call in command.calls))

    def test_probe_errors_never_become_fresh_installs(self):
        class Broken(Commands):
            def run(self, argv, **kwargs):
                if argv[0] == 'rpm':
                    return subprocess.CompletedProcess(argv, 1, 'rpmdb: query failed', '')
                raise w.Refused('query failed')
        for family in ('Debian', 'RedHat'):
            with self.assertRaises(w.Refused):
                w.Agent(family, runner=Broken()).installed()

    def test_registry_all_retained_agents_bound_target(self):
        command = Commands()
        central = w.Central(runner=command)
        with self.assertRaisesRegex(w.Refused, 'registered agent is newer than the central release'):
            central.check_agents('4.14.1')
        central.check_agents('4.14.9')
        command.unknown = True
        with self.assertRaisesRegex(w.Refused, 'unknown retained'):
            central.check_agents('4.14.9')


class NativeDebianGuardTests(unittest.TestCase):
    """APT hold is the effective guard; the preference is only an extra limit."""

    class Native:
        def __init__(self, installed='4.14.1-1', held=False, candidate='4.14.9-1'):
            self.installed, self.held, self.candidate, self.calls = installed, held, candidate, []

        def run(self, argv, **kwargs):
            argv = [str(a) for a in argv]
            self.calls.append(argv)
            if argv[0] == 'dpkg':
                text = 'wazuh-agent\t' + ('hold' if self.held else 'install') + '\n'
            elif argv[:2] == ['apt-mark', 'showhold']:
                text = 'unrelated-held\n' + ('wazuh-agent\n' if self.held else '')
            elif argv[:2] == ['apt-mark', 'hold']:
                self.held = True; text = ''
            elif argv[:2] == ['apt-cache', 'policy']:
                # MODELED unless policy_text is the captured output (native-captures/apt-cache-policy.*).
                text = getattr(self, 'policy_text', None) or '  Installed: ' + self.installed + '\n  Candidate: ' + self.candidate + '\n'
            else:
                raise AssertionError(argv)
            return subprocess.CompletedProcess(argv, 0, text, '')

    def guard(self, native, folder):
        guard = w.PackageGuard('Debian', native, folder / 'private')
        guard.PREF = str(folder / 'pilot-wazuh-agent')
        return guard

    def test_verify_requires_the_native_hold_and_the_exact_installed_package(self):
        with tempfile.TemporaryDirectory() as temporary:
            native = self.Native(held=True)
            guard = self.guard(native, Path(temporary))
            result = guard.verify('4.14.1-1')
            self.assertEqual(result['candidate'], '4.14.9-1', 'do not pretend APT priorities freeze the candidate')
            native.held = False
            with self.assertRaisesRegex(w.Refused, 'native APT hold'):
                guard.verify('4.14.1-1')
            native.held = True; native.installed = '4.14.6-1'
            with self.assertRaisesRegex(w.Refused, 'native APT hold'):
                guard.verify('4.14.1-1')
            with self.assertRaises(w.Refused):
                guard.verify('latest')

    def test_the_captured_apt_policy_of_a_held_and_preferred_agent_verifies(self):
        # Native capture: with the hold and the version preference in place the candidate is the installed
        # version and newer repository versions carry priority -1 (a modeled foreign priority is the other
        # test above). The real text, not a rebuilt one, goes through the real parser.
        with tempfile.TemporaryDirectory() as temporary:
            native = self.Native(installed='4.14.1-1', held=True)
            native.policy_text = capture('apt-cache-policy.held-with-preference.rc0.txt')
            state = self.guard(native, Path(temporary)).apt_state()
            self.assertEqual((state['installed'], state['candidate'], state['held']), ('4.14.1-1', '4.14.1-1', True))
            self.assertEqual(self.guard(native, Path(temporary)).verify('4.14.1-1')['guard'], 'apt-hold')

    def test_protect_holds_only_wazuh_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temporary:
            native = self.Native()
            guard = self.guard(native, Path(temporary))
            first = guard.protect('4.14.1-1')
            self.assertTrue(first['changed'])
            self.assertEqual(first['guard'], 'apt-hold')
            self.assertEqual([c for c in native.calls if c[:2] == ['apt-mark', 'hold']], [['apt-mark', 'hold', 'wazuh-agent']])
            native.calls.clear()
            second = guard.protect('4.14.1-1')
            self.assertFalse(second['changed'], 'an already held package is not a change')
            self.assertFalse(any(c[:2] == ['apt-mark', 'hold'] for c in native.calls))
            self.assertFalse(any('unrelated-held' in argv for argv in native.calls))

    def test_dpkg_and_apt_mark_disagreement_refuses_instead_of_guessing(self):
        class Disagree(self.Native):
            def run(self, argv, **kwargs):
                if argv[:2] == ['apt-mark', 'showhold']:
                    return subprocess.CompletedProcess(argv, 0, '', '')
                return super().run(argv, **kwargs)
        with tempfile.TemporaryDirectory() as temporary:
            guard = self.guard(Disagree(held=True), Path(temporary))
            with self.assertRaisesRegex(w.Refused, 'disagree'):
                guard.verify('4.14.1-1')

    def test_a_foreign_preference_file_is_refused_before_any_hold(self):
        with tempfile.TemporaryDirectory() as temporary:
            native = self.Native()
            guard = self.guard(native, Path(temporary))
            owned = ('Package: wazuh-agent\nPin: version 4.14.1-1\nPin-Priority: 1000\n\n'
                     'Package: wazuh-agent\nPin: version *\nPin-Priority: -1\n')
            path = Path(guard.PREF)
            path.write_text(owned); path.chmod(0o644)
            self.assertTrue(guard.protect('4.14.1-1')['changed'])
            native.calls.clear(); native.held = False
            for text in (owned.replace('1000', '500'), 'Package: *\nPin: release a=foreign\nPin-Priority: 900\n',
                         owned.replace('4.14.1-1', 'latest')):
                path.write_text(text)
                with self.assertRaisesRegex(w.Refused, 'foreign ownership'):
                    guard.protect('4.14.1-1')
            self.assertFalse(any(c[:2] == ['apt-mark', 'hold'] for c in native.calls))
            path.chmod(0o666); path.write_text(owned)
            with self.assertRaisesRegex(w.Refused, 'permissions are unsafe'):
                guard.protect('4.14.1-1')


class DnfGuardTests(unittest.TestCase):
    """Global versionlock ownership with real files; the DNF resolver is modeled."""

    def tree(self, temporary, locks=None, plugin_enabled=True, plugins=True):
        folder = Path(temporary) / 'dnf'; (folder / 'plugins').mkdir(parents=True)
        main = folder / 'dnf.conf'; main.write_text('[main]\nplugins=' + ('1' if plugins else '0') + '\n'); main.chmod(0o644)
        plugin = folder / 'plugins/versionlock.conf'
        plugin.write_text('[main]\nenabled=' + ('1' if plugin_enabled else '0') + '\nlocklist=' + str(folder / 'plugins/versionlock.list') + '\n')
        plugin.chmod(0o644)
        if locks is not None:
            (folder / 'plugins/versionlock.list').write_text(locks); (folder / 'plugins/versionlock.list').chmod(0o644)
        guard = w.PackageGuard('RedHat', Commands('RedHat'), Path(temporary) / 'private')
        guard.MAIN, guard.PLUGIN, guard.LOCKS = str(main), str(plugin), str(folder / 'plugins/versionlock.list')
        self.plans = []
        def native(payload):
            self.plans.append(payload)
            if payload['action'] == 'names':
                # DNF's own NEVRA possibilities parser is modeled: a wazuh-agent glob names wazuh-agent.
                return [['wazuh-agent'] if pattern.startswith('wazuh-agent') else ['unrelated'] for pattern in payload['patterns']]
            return {'plugins': ['versionlock'], 'install': [], 'remove': []}
        guard.dnf_native = native
        return guard, folder

    def test_resolving_dnf_oracle_requires_loaded_plugin_exact_target_and_no_dependencies(self):
        plan = {'plugins': ['versionlock'], 'install': [package_row('4.14.1-1')], 'remove': []}
        w.PackageGuard.validate_dnf_plan(plan, '4.14.1-1')
        for broken in ({**plan, 'plugins': []}, {**plan, 'install': []},
                       {**plan, 'install': [package_row('4.14.1-1'), {**package_row('4.14.1-1'), 'name': 'foreign'}]},
                       {**plan, 'install': [package_row('4.14.9-1')]},
                       {**plan, 'remove': [{**package_row('4.14.1-1'), 'name': 'foreign'}]},
                       {**plan, 'install': [{**package_row('4.14.1-1'), 'epoch': '1'}]}):
            with self.assertRaises(w.Refused, msg=str(broken)):
                w.PackageGuard.validate_dnf_plan(broken, '4.14.1-1')
        with self.assertRaisesRegex(w.Refused, 'permits a replacement'):
            w.PackageGuard.validate_dnf_plan(plan, '4.14.1-1', unchanged=True)
        w.PackageGuard.validate_dnf_plan({'plugins': ['versionlock'], 'install': [], 'remove': []}, '4.14.1-1', unchanged=True)

    def test_protect_writes_only_the_owned_rule_preserves_foreign_rules_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temporary:
            guard, folder = self.tree(temporary, locks='# operator\nunrelated-0:1-1.x86_64\n')
            first = guard.protect('4.14.1-1')
            self.assertTrue(first['changed']); self.assertEqual(first['guard'], 'dnf-global-versionlock')
            text = (folder / 'plugins/versionlock.list').read_text()
            self.assertEqual(text, '# operator\nunrelated-0:1-1.x86_64\n' + guard.BEGIN + 'wazuh-agent-0:4.14.1-1.x86_64\n' + guard.END)
            before = (folder / 'plugins/versionlock.list').read_bytes()
            second = guard.protect('4.14.1-1')
            self.assertFalse(second['changed'])
            self.assertEqual((folder / 'plugins/versionlock.list').read_bytes(), before)
            # The installed package moved (operator action): the owned rule follows it, foreign rules stay.
            third = guard.protect('4.14.6-1')
            self.assertTrue(third['changed'])
            self.assertIn('wazuh-agent-0:4.14.6-1.x86_64', (folder / 'plugins/versionlock.list').read_text())
            self.assertIn('unrelated-0:1-1.x86_64', (folder / 'plugins/versionlock.list').read_text())

    def test_verify_requires_the_exact_owned_rule_and_a_plan_that_replaces_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            guard, folder = self.tree(temporary, locks='')
            with self.assertRaisesRegex(w.Refused, 'differs from installed'):
                guard.verify('4.14.1-1')
            guard.protect('4.14.1-1')
            guard.verify('4.14.1-1')
            with self.assertRaisesRegex(w.Refused, 'differs from installed'):
                guard.verify('4.14.9-1')
            guard.dnf_native = lambda payload: {'plugins': ['versionlock'], 'install': [package_row('4.14.9-1')], 'remove': [package_row('4.14.1-1')]}
            with self.assertRaisesRegex(w.Refused, 'permits a replacement'):
                guard.verify('4.14.1-1')

    def test_prerequisite_refuses_latent_disabled_redirected_and_foreign_policy_before_any_write(self):
        with tempfile.TemporaryDirectory() as temporary:
            guard, folder = self.tree(temporary)
            locks, plugin, main = folder / 'plugins/versionlock.list', folder / 'plugins/versionlock.conf', folder / 'dnf.conf'
            plugin.unlink()
            # Control: a host with no versionlock plugin and no rules may gain the dependency.
            self.assertFalse(guard.ownership()['plugin']['present'])
            locks.write_text('unrelated-0:1-1.x86_64\n'); locks.chmod(0o644)
            with self.assertRaisesRegex(w.Refused, 'activate latent global rules'):
                guard.ownership()
            locks.write_text('')
            for settings, error in (('[main]\nenabled=0\nlocklist=' + guard.LOCKS + '\n', 'disabled'),
                                    ('[main]\nenabled=1\nlocklist=/outside/rules\n', 'redirected')):
                plugin.write_text(settings); plugin.chmod(0o644)
                with self.assertRaisesRegex(w.Refused, error):
                    guard.ownership()
            plugin.write_text('[main]\nenabled=1\nlocklist=' + guard.LOCKS + '\n')
            locks.write_text('wazuh-agent-*\n')
            with self.assertRaisesRegex(w.Refused, 'foreign versionlock ownership'):
                guard.ownership()
            locks.write_text(guard.BEGIN + 'wazuh-agent-0:4.14.1-1.x86_64\n' + guard.BEGIN + guard.END)
            with self.assertRaisesRegex(w.Refused, 'ambiguous owned'):
                guard.ownership()
            locks.write_text(guard.BEGIN + 'wazuh-agent-0:4.14.1-1.x86_64\n' + guard.END)
            self.assertEqual(guard.ownership()['owned'], 'wazuh-agent-0:4.14.1-1.x86_64')
            locks.write_text(guard.BEGIN + 'wazuh-agent-0:5.0.0-1.x86_64\n' + guard.END)
            with self.assertRaisesRegex(w.Refused, 'unknown owned'):
                guard.ownership()
            locks.write_text('')
            main.write_text('[main]\nplugins=0\n')
            with self.assertRaisesRegex(w.Refused, 'plugins are disabled'):
                guard.ownership()
            main.write_text('[main]\nplugins=1\npluginconfpath=/redirected\n')
            with self.assertRaisesRegex(w.Refused, 'redirected or unknown'):
                guard.ownership()
            main.write_text('[main]\nplugins=1\ninstallroot=/mnt/image\n')
            with self.assertRaisesRegex(w.Refused, 'redirected or unknown'):
                guard.ownership()
            self.assertEqual(locks.read_text(), '', 'a refused policy never rewrites the foreign state')

    def test_an_unresolvable_foreign_rule_refuses_instead_of_being_assumed_unrelated(self):
        with tempfile.TemporaryDirectory() as temporary:
            guard, folder = self.tree(temporary, locks='something-odd\n')
            guard.dnf_native = lambda payload: [[]]
            with self.assertRaisesRegex(w.Refused, 'unknown foreign versionlock rule'):
                guard.ownership()
            guard.dnf_native = lambda payload: [['wazuh-agent']]
            with self.assertRaisesRegex(w.Refused, 'overlaps Wazuh'):
                guard.ownership()

    def test_rpm_provider_requires_official_hash_and_rejects_competing_same_nevra(self):
        official = {'repo': 'wazuh', 'url': 'https://packages.wazuh.com/4.x/yum/wazuh-agent.rpm',
                    'sha256': 'a' * 64, 'checksum_type': 'sha256', 'gpgcheck': True,
                    'gpgkey': ['https://packages.wazuh.com/key/GPG-KEY-WAZUH'],
                    'baseurl': ['https://packages.wazuh.com/4.x/yum/']}
        guard = w.PackageGuard('RedHat', Commands('RedHat'))
        records = [official]
        guard.dnf_native = lambda payload: records
        self.assertEqual(guard.official_rpm_provider({'config': 'private'}, '4.14.1-1')['sha256'], 'a' * 64)
        for records in ([{**official, 'repo': 'foreign'}],
                        [official, {**official, 'repo': 'foreign', 'sha256': 'b' * 64}],
                        [official, {**official, 'repo': 'foreign', 'sha256': 'invalid'}],
                        [{**official, 'gpgcheck': False}], [{**official, 'gpgkey': ['https://other/key']}],
                        [{**official, 'url': 'http://packages.wazuh.com/4.x/yum/x.rpm'}],
                        [{**official, 'url': 'https://packages.wazuh.com.evil/4.x/yum/x.rpm'}],
                        [{**official, 'baseurl': ['https://mirror.example/4.x/yum/']}], []):
            with self.assertRaises(w.Refused, msg=str(records)):
                guard.official_rpm_provider({'config': 'private'}, '4.14.1-1')


class RpmFixture:
    """Real private filesystem/scope; explicit native SELinux/RPM substitute.

    The model reproduces only the observed rpmdb_t/var_t failure and the
    vendor-key distinction. Actual native MAC and signature behavior is target
    evidence; these tests are not a VM acceptance receipt.
    """
    OWNER = 'e' * 32
    PACKAGE = '4.14.1-1'

    @contextlib.contextmanager
    def fixture(self, state='Enforcing'):
        test = self
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'private'; w.private_dir(root)

            class Native:
                def __init__(native):
                    native.calls = []; native.contexts = {}; native.state = state
                    native.policy = 'system_u:object_r:rpm_var_lib_t:s0'
                    native.dbpath = '/var/lib/rpm'; native.failure = None
                    native.chcon_effect = 'type'; native.keys = ['gpg-pubkey-29111145-591cd381']
                    native.installed = ''; native.payload = b'official:' + test.PACKAGE.encode()
                    native.identity = test.PACKAGE
                    native.rpmkeys = 'content'

                def context(native, path):
                    return native.contexts.get(str(path), 'unconfined_u:object_r:var_t:s0')

                def run(native, argv, **kwargs):
                    argv = [str(value) for value in argv]; native.calls.append(argv); text = ''; rc = 0
                    if native.failure == argv[0]: raise w.Refused('injected missing/failed native tool: ' + argv[0])
                    if argv[0] == 'getenforce': text = native.state
                    elif argv[0] == 'matchpathcon': text = native.policy
                    elif argv[:2] == ['rpm', '--eval']: text = native.dbpath
                    elif argv[0] == 'chcon':
                        test.assertEqual(argv[1:3], ['--type=rpm_var_lib_t', '--'])
                        test.assertEqual(len(argv), 4, 'only the exact new directory may be labeled')
                        path = Path(argv[3]); test.assertEqual(list(path.iterdir()), [])
                        if native.chcon_effect == 'type':
                            parts = native.context(path).split(':', 3); parts[2] = 'rpm_var_lib_t'
                            native.contexts[str(path)] = ':'.join(parts)
                        elif native.chcon_effect == 'user':
                            native.contexts[str(path)] = 'system_u:object_r:rpm_var_lib_t:s0'
                    elif argv[0] == 'curl':
                        Path(argv[argv.index('--output') + 1]).write_bytes(b'HTTPS authenticated official public key fixture')
                    elif argv[0] == 'rpm' and '--dbpath' in argv:
                        db = Path(argv[argv.index('--dbpath') + 1])
                        if '--initdb' in argv:
                            if native.state == 'Enforcing' and native.context(db).split(':')[2] != 'rpm_var_lib_t':
                                raise w.Refused('modeled native rpmdb_t write denied on var_t')
                            for name in ('.rpm.lock', 'rpmdb.sqlite', 'rpmdb.sqlite-wal', 'rpmdb.sqlite-shm'):
                                child = db / name; child.write_bytes(b'private SQLite native fixture'); child.chmod(0o644)
                                native.contexts[str(child)] = native.context(db)
                        elif '--import' not in argv: text = '\n'.join(native.keys) + '\n'
                    elif argv[0] == 'rpmkeys':
                        scenario = native.rpmkeys
                        if scenario == 'content':
                            # Default: the payload decides, as a vendor-only key ring would.
                            official = Path(argv[-1]).read_bytes().startswith(b'official:')
                            scenario = 'signed' if official or '--dbpath' not in argv else 'nokey'
                        text, rc = RPMKEYS_KV[scenario](argv[-1])
                    elif argv[:2] == ['rpm', '-q']:
                        text = native.installed + '\tx86_64' if native.installed else 'package wazuh-agent is not installed'; rc = 0 if native.installed else 1
                    elif argv[:2] == ['rpm', '-qp']:
                        text = 'wazuh-agent\n' + native.identity + '\nx86_64'
                    elif argv[0] == 'dnf':
                        test.assertIn('--downloadonly', argv, 'the coordinator only stages; the playbook installs')
                        folder = Path(next(value.split('=', 1)[1] for value in argv if value.startswith('--downloaddir=')))
                        (folder / 'fresh.rpm').write_bytes(native.payload)
                    else: raise AssertionError(argv)
                    if rc not in kwargs.get('allowed', (0,)):
                        # Exactly what Runner.run reports for a non-zero tool status.
                        raise w.Refused('operation failed: ' + (kwargs.get('operation') or argv[0]) + ' rc=' + str(rc))
                    return subprocess.CompletedProcess(argv, rc, text, '')
            native = Native(); guard = w.PackageGuard('RedHat', native, root)
            original = w.os.getxattr

            def xattr(path, name, **kwargs):
                if name == 'security.selinux': return (native.context(path) + '\0').encode()
                return original(path, name, **kwargs)
            with mock.patch.object(w.os, 'getxattr', side_effect=xattr):
                yield root, native, guard


class PrivateRpmKeyringTests(unittest.TestCase):
    """Real private filesystem/scope; explicit native SELinux/RPM substitute.

    The model reproduces only the observed rpmdb_t/var_t failure and vendor
    key distinction. The separate owned Alma probe supplies actual native MAC
    and signature evidence; these tests are not a VM acceptance receipt.
    """
    OWNER = 'e' * 32

    @contextlib.contextmanager
    def fixture(self, state='Enforcing'):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'private'; w.private_dir(root)
            class Native:
                def __init__(native):
                    native.calls = []; native.contexts = {}; native.state = state
                    native.policy = 'system_u:object_r:rpm_var_lib_t:s0'
                    native.dbpath = '/var/lib/rpm'; native.failure = None
                    native.chcon_effect = 'type'; native.keys = ['gpg-pubkey-29111145-591cd381']
                    native.installed = '4.14.1-1'
                def context(native, path):
                    return native.contexts.get(str(path), 'unconfined_u:object_r:var_t:s0')
                def run(native, argv, **kwargs):
                    argv = [str(value) for value in argv]; native.calls.append(argv); text = ''; rc = 0
                    if native.failure == argv[0]: raise w.Refused('injected missing/failed native tool: ' + argv[0])
                    if argv[0] == 'getenforce': text = native.state
                    elif argv[0] == 'matchpathcon': text = native.policy
                    elif argv[:2] == ['rpm', '--eval']: text = native.dbpath
                    elif argv[0] == 'chcon':
                        self.assertEqual(argv[1:3], ['--type=rpm_var_lib_t', '--'])
                        self.assertEqual(len(argv), 4, 'only the exact new directory may be labeled')
                        path = Path(argv[3]); self.assertEqual(list(path.iterdir()), [])
                        if native.chcon_effect == 'type':
                            parts = native.context(path).split(':', 3); parts[2] = 'rpm_var_lib_t'
                            native.contexts[str(path)] = ':'.join(parts)
                        elif native.chcon_effect == 'user':
                            native.contexts[str(path)] = 'system_u:object_r:rpm_var_lib_t:s0'
                    elif argv[0] == 'curl':
                        Path(argv[argv.index('--output') + 1]).write_bytes(b'HTTPS authenticated official public key fixture')
                    elif argv[0] == 'rpm' and '--dbpath' in argv:
                        db = Path(argv[argv.index('--dbpath') + 1])
                        if '--initdb' in argv:
                            if native.state == 'Enforcing' and native.context(db).split(':')[2] != 'rpm_var_lib_t':
                                raise w.Refused('modeled native rpmdb_t write denied on var_t')
                            for name in ('.rpm.lock', 'rpmdb.sqlite', 'rpmdb.sqlite-wal', 'rpmdb.sqlite-shm'):
                                child = db / name; child.write_bytes(b'private SQLite native fixture'); child.chmod(0o644)
                                native.contexts[str(child)] = native.context(db)
                        elif '--import' not in argv: text = '\n'.join(native.keys) + '\n'
                    elif argv[0] == 'rpmkeys':
                        if '--dbpath' in argv and not Path(argv[-1]).read_bytes().startswith(b'official:'):
                            text = 'RSA/SHA256 Signature, key ID b86b3716: NOKEY\n'; rc = 1
                        else: text = 'RSA/SHA256 Signature, key ID 29111145: OK\n'
                    elif argv[:2] == ['rpm', '-q']: text = native.installed + '\tx86_64' if native.installed else 'package wazuh-agent is not installed'; rc = 0 if native.installed else 1
                    elif argv[:2] == ['rpm', '-qp']:
                        text = 'wazuh-agent\n' + Path(argv[-1]).read_bytes().decode().split(':')[1] + '\nx86_64'
                    elif argv[0] == 'dnf':
                        folder = Path(next(value.split('=', 1)[1] for value in argv if value.startswith('--downloaddir=')))
                        (folder / 'fresh.rpm').write_bytes(b'official:4.14.9-1')
                    else: raise AssertionError(argv)
                    if rc not in kwargs.get('allowed', (0,)):
                        raise w.Refused('modeled native RPM signature NOKEY')
                    return subprocess.CompletedProcess(argv, rc, text, '')
            native = Native(); guard = w.PackageGuard('RedHat', native, root)
            original = w.os.getxattr
            def xattr(path, name, **kwargs):
                if name == 'security.selinux': return (native.context(path) + '\0').encode()
                return original(path, name, **kwargs)
            with mock.patch.object(w.os, 'getxattr', side_effect=xattr):
                yield root, native, guard

    def test_shared_builder_prepares_before_init_import_and_proves_native_children(self):
        for state in ('Enforcing', 'Permissive', 'Disabled'):
            with self.subTest(state=state), self.fixture(state) as (_, native, guard):
                ring = guard.official_rpm_keyring(self.OWNER)
                commands = [call[0] for call in native.calls]
                first_init = next(i for i, call in enumerate(native.calls) if '--initdb' in call)
                first_import = next(i for i, call in enumerate(native.calls) if '--import' in call)
                self.assertLess(first_init, first_import)
                if state == 'Disabled':
                    self.assertNotIn('chcon', commands); self.assertNotIn('matchpathcon', commands)
                    self.assertIsNone(ring['context'])
                else:
                    self.assertLess(commands.index('chcon'), first_init)
                    self.assertEqual(ring['context'], 'unconfined_u:object_r:rpm_var_lib_t:s0')
                    self.assertTrue(all(native.context(child) == ring['context'] for child in Path(ring['database']).iterdir()))
                self.assertEqual(ring['keys'], ['gpg-pubkey-29111145-591cd381'])
                self.assertTrue(all('--dbpath' in call for call in native.calls if '--import' in call))
                artifact = Path(ring['database']).parent / 'official.rpm'; artifact.write_bytes(b'official:4.14.9-1')
                guard.verify_official_rpm(artifact, {'sha256': w.digest(artifact)}, ring, self.OWNER)
                self.assertTrue(all('--dbpath' in call for call in native.calls if call[0] == 'rpmkeys'))

    def test_policy_state_tools_or_type_change_refuse_before_any_init_or_import(self):
        cases = [('state', 'unknown'), ('failure', 'getenforce'), ('failure', 'matchpathcon'),
                 ('failure', 'chcon'), ('policy', 'system_u:object_r:var_t:s0'), ('policy', 'bad context'),
                 ('dbpath', '/operator/redirected-db'), ('chcon_effect', 'ignored'), ('chcon_effect', 'user')]
        for field, value in cases:
            with self.subTest(field=field, value=value), self.fixture() as (_, native, guard):
                setattr(native, field, value)
                with self.assertRaises(w.Refused): guard.official_rpm_keyring(self.OWNER)
                self.assertFalse(any('--initdb' in call or '--import' in call for call in native.calls))

    def test_preparation_withdrawal_reproduces_enforcing_init_denial(self):
        with self.fixture() as (_, native, guard):
            with mock.patch.object(guard, 'prepare_rpm_keyring', return_value=None):
                with self.assertRaisesRegex(w.Refused, 'rpmdb_t write denied on var_t'):
                    guard.official_rpm_keyring(self.OWNER)
            self.assertTrue(any('--initdb' in call for call in native.calls))
            self.assertFalse(any('--import' in call for call in native.calls))

    def test_existing_or_nonempty_database_never_gains_relabel_authority(self):
        with self.fixture() as (root, native, guard):
            ring = guard.official_rpm_keyring(self.OWNER); native.calls.clear()
            with self.assertRaisesRegex(w.Refused, 'new empty'):
                guard.prepare_rpm_keyring(ring['database'], self.OWNER)
            self.assertFalse(any(call[0] == 'chcon' for call in native.calls))
            # An existing empty UUID collision is still refused before relabel.
            collision = Path(ring['database']).parent / ('official-keyring-' + 'a' * 32); collision.mkdir(mode=0o700)
            with mock.patch.object(w.uuid, 'uuid4', return_value=type('UUID', (), {'hex': 'a' * 32})()):
                with self.assertRaisesRegex(w.Refused, 'exclusive new'):
                    guard.official_rpm_keyring(self.OWNER)
            self.assertEqual(list(collision.iterdir()), [])
            self.assertFalse(any(call[0] == 'chcon' for call in native.calls))

    def test_retained_label_inventory_or_native_child_shape_drift_never_repairs_or_verifies_signature(self):
        cases = ('directory-label', 'child-label', 'missing-child', 'child-symlink', 'child-hardlink',
                 'unexpected-child', 'writable-child', 'extra-key', 'directory-symlink', 'foreign-owner', 'mount')
        for case in cases:
            with self.subTest(case=case), self.fixture() as (root, native, guard):
                ring = guard.official_rpm_keyring(self.OWNER); db = Path(ring['database'])
                artifact = db.parent / 'official.rpm'; artifact.write_bytes(b'official:4.14.9-1')
                native.calls.clear(); namespace = MOUNT_NAMESPACE['text']
                with contextlib.ExitStack() as stack:
                    if case == 'directory-label': native.contexts[str(db)] = 'unconfined_u:object_r:var_t:s0'
                    elif case == 'child-label': native.contexts[str(db / 'rpmdb.sqlite')] = 'unconfined_u:object_r:var_t:s0'
                    elif case == 'missing-child': (db / 'rpmdb.sqlite').unlink()
                    elif case == 'child-symlink':
                        (db / 'rpmdb.sqlite').unlink(); (db / 'rpmdb.sqlite').symlink_to(artifact)
                    elif case == 'child-hardlink': w.os.link(db / 'rpmdb.sqlite', db.parent / 'foreign-alias')
                    elif case == 'unexpected-child': (db / 'foreign').write_bytes(b'foreign')
                    elif case == 'writable-child': (db / 'rpmdb.sqlite').chmod(0o666)
                    elif case == 'extra-key': native.keys.append('gpg-pubkey-b86b3716-61e69f29')
                    elif case == 'directory-symlink':
                        moved = db.with_name('outside'); db.rename(moved); db.symlink_to(moved, target_is_directory=True)
                    elif case == 'foreign-owner': stack.enter_context(mock.patch.object(w.os, 'geteuid', return_value=w.os.geteuid() + 1))
                    else: MOUNT_NAMESPACE['text'] += f'2 1 8:1 / {db} rw - ext4 /dev/synthetic rw\n'
                    try:
                        with self.assertRaises(w.Refused):
                            guard.verify_official_rpm(artifact, {'sha256': w.digest(artifact)}, ring, self.OWNER)
                    finally: MOUNT_NAMESPACE['text'] = namespace
                self.assertFalse(any(call[0] in ('chcon', 'rpmkeys') or '--import' in call for call in native.calls))

    def test_retained_context_native_tool_failure_does_not_relabel_or_fall_back(self):
        for field, value in (('state', 'unknown'), ('policy', 'system_u:object_r:var_t:s0'),
                             ('failure', 'getenforce'), ('failure', 'matchpathcon')):
            with self.subTest(field=field, value=value), self.fixture() as (_, native, guard):
                ring = guard.official_rpm_keyring(self.OWNER)
                artifact = Path(ring['database']).parent / 'official.rpm'; artifact.write_bytes(b'official:4.14.9-1')
                native.calls.clear(); setattr(native, field, value)
                with self.assertRaises(w.Refused):
                    guard.verify_official_rpm(artifact, {'sha256': w.digest(artifact)}, ring, self.OWNER)
                self.assertFalse(any(call[0] in ('chcon', 'rpmkeys') or '--import' in call for call in native.calls))

    def test_actual_cold_and_recovery_entrypoints_refuse_label_drift_before_stop_or_data_restore(self):
        for boundary in ('cold', 'prepare-recovery', 'restore-state'):
            with self.subTest(boundary=boundary), RestoreScopeTests().agent('RedHat') as (agent, daemon, path, _):
                with self.fixture() as (_, native, _):
                    guard = w.PackageGuard('RedHat', native, agent.root)
                    ring = guard.official_rpm_keyring('d' * 32)
                    plan = w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True)
                    agent.reserve('d' * 32, plan)
                    item = agent.active(); item['policy_stage']['keyring'] = ring; agent.write(item, item['phase'])
                    harness = PackagePolicyHarness(daemon)
                    harness.verify_rpm_keyring = guard.verify_rpm_keyring
                    agent.guard = lambda: harness
                    if boundary != 'cold':
                        agent.cold_backup('d' * 32)
                        agent.authorize_install('d' * 32)
                        daemon.installed = '4.14.9-1'; daemon.active = True
                        if boundary == 'restore-state':
                            item = agent.active(); agent.write(item, 'recovering')
                    native.contexts[ring['database']] = 'unconfined_u:object_r:var_t:s0'
                    before = sum(call[:2] == ['systemctl', 'stop'] for call in daemon.calls)
                    phase = agent.active()['phase']
                    config = path('/var/ossec/etc/ossec.conf'); config.write_text('changed live state must not be restored on refusal')
                    action = {'cold': agent.cold_backup, 'prepare-recovery': agent.prepare_recovery,
                              'restore-state': agent.restore_state}[boundary]
                    with self.assertRaisesRegex(w.Refused, 'SELinux context drift'):
                        action('d' * 32)
                    self.assertEqual(agent.active()['phase'], phase, 'strong recovery journal must be retained')
                    self.assertEqual(sum(call[:2] == ['systemctl', 'stop'] for call in daemon.calls), before)
                    self.assertTrue(daemon.active)
                    self.assertEqual(config.read_text(), 'changed live state must not be restored on refusal')

    def test_vendor_only_signature_remains_required_even_for_matching_provider_hash(self):
        with self.fixture() as (_, native, guard):
            ring = guard.official_rpm_keyring(self.OWNER)
            artifact = Path(ring['database']).parent / 'foreign-alma.rpm'; artifact.write_bytes(b'foreign:3.1.5-8.el9')
            native.calls.clear()
            with self.assertRaisesRegex(w.Refused, 'NOKEY'):
                guard.verify_official_rpm(artifact, {'sha256': w.digest(artifact)}, ring, self.OWNER)
            self.assertEqual(len([call for call in native.calls if call[0] == 'rpmkeys']), 1)
            self.assertIn('--dbpath', native.calls[-1])

    def test_fresh_stage_admission_forward_and_recovery_share_private_verification(self):
        with self.fixture() as (root, native, guard):
            native.installed = ''
            guard.overlay = lambda owner, package, installed='': {'config': package}
            def provider(overlay, package):
                return {'sha256': __import__('hashlib').sha256(('official:' + package).encode()).hexdigest()}
            guard.official_rpm_provider = provider
            guard.verify_overlay = lambda overlay, owner: overlay['config']
            guard.snapshot = lambda: {'installed': native.installed}
            guard.artifact_plan = lambda overlay, owner, *args, **kwargs: overlay['config']
            agent = w.Agent('RedHat', runner=native, root=root); agent.guard = lambda: guard
            owner = self.OWNER; w.HostWriter(root).claim(owner, 'agent', 'apply')
            fresh = agent.fresh_rpm(owner, w.agent_plan('', '4.14.9'))
            self.assertEqual(w.digest(fresh['package_path']), provider({}, '4.14.9-1')['sha256'])
            self.assertTrue(any(call[0] == 'chcon' for call in native.calls))
            native.installed = '4.14.1-1'
            plan = w.agent_plan(native.installed, '4.14.9', '4.14.9', True)
            prepared = agent.prepare_policy_stage(owner, plan)
            stage = w.private_dir(root / 'rpm-stage')
            for package in (plan['installed'], plan['package']): (stage / (package + '.rpm')).write_bytes(('official:' + package).encode())
            packages = agent.package_archives(plan['installed'], plan['package'])
            item = {'owner': owner, 'installed': plan['installed'], 'package': plan['package'],
                    'backup': str(stage), 'policy_stage': prepared,
                    'packages': {release: {**value, 'path': str(value['path'])} for release, value in packages.items()}}
            for recovery in (False, True):
                item['phase'] = 'recovering' if recovery else 'installing'
                with mock.patch.object(agent, 'owned', return_value=item):
                    agent.authorize_rpm(owner, recovery=recovery)
            private_checks = [call for call in native.calls if call[0] == 'rpmkeys' and '--dbpath' in call]
            self.assertEqual(len(private_checks), 5, 'fresh + staged old/new + forward + recovery all require private signatures')
            native.contexts[prepared['keyring']['database']] = 'unconfined_u:object_r:var_t:s0'
            native.calls.clear()
            for entry in (lambda: agent.validate_packages(item), lambda: agent.authorize_rpm(owner),
                          lambda: agent.authorize_rpm(owner, recovery=True)):
                with mock.patch.object(agent, 'owned', return_value=item):
                    with self.assertRaisesRegex(w.Refused, 'SELinux context drift'): entry()
            self.assertFalse(any(call[0] in ('chcon', 'rpmkeys', 'systemctl', 'dnf') for call in native.calls))





class PackagePolicyHarness:
    """Native package-policy seam for filesystem/phase tests only.

    The real PackageGuard is tested separately, including native container
    resolving controls. Capture, tar, restoration and ownership stay real here.
    """
    nevra = staticmethod(w.PackageGuard.nevra)
    def __init__(self, native): self.native = native
    def snapshot(self): return {'installed': self.native.installed, 'held': False}
    def same_context(self, before, after): return before == after
    def ownership(self): return {}
    def protect(self, *args, **kwargs): return {}
    def verify(self, *args, **kwargs): return {}
    def restore_prior(self, *args, **kwargs): return None
    def overlay(self, owner, package, installed=''): return {'config': package}
    def official_rpm_provider(self, overlay, package): return {'synthetic': package}
    def official_rpm_keyring(self, owner): return {}
    def verify_overlay(self, overlay, owner): return overlay['config']
    def verify_official_rpm(self, *args): return None
    def verify_rpm_keyring(self, *args): return None
    def artifact_plan(self, overlay, owner, *args, **kwargs): return overlay['config']


class ManagerVersion(Commands):
    """Only the manager's native version probe, for tests about reading it."""
    def run(self, argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, 'WAZUH_VERSION="v4.14.1"\n', '')


class CommonWriterTests(unittest.TestCase):
    def test_all_writer_modes_and_roles_exclude_a_second_admitted_writer(self):
        for first in ('agent', 'central'):
            for mode in ('apply', 'recover', 'canary'):
                with self.subTest(first=first, mode=mode), tempfile.TemporaryDirectory() as temporary:
                    writer = w.HostWriter(Path(temporary) / 'private')
                    writer.claim('1' * 32, first, mode)
                    for second in ('agent', 'central'):
                        with self.assertRaisesRegex(w.Refused, 'another Wazuh writer'):
                            writer.claim('2' * 32, second)
                    with self.assertRaisesRegex(w.Refused, 'another Wazuh writer'):
                        writer.claim('1' * 32, first)
                    with self.assertRaisesRegex(w.Refused, 'exact active owner'):
                        writer.release('2' * 32)
                    self.assertEqual(writer.inspect()['writer']['owner'], '1' * 32)
                    writer.release('1' * 32)

    def test_interrupted_resume_needs_exact_owner_confirmation_and_journal_binding(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'private'
            writer = w.HostWriter(root)
            writer.claim('3' * 32, 'agent')
            with self.assertRaisesRegex(w.Refused, 'confirmation'):
                writer.resume('3' * 32, 'agent')
            with self.assertRaisesRegex(w.Refused, 'does not match'):
                writer.resume('4' * 32, 'agent', confirmed=True)
            writer.resume('3' * 32, 'agent', confirmed=True)
            tx = w.Agent('Debian', root=root)
            with tx.lock(owner='3' * 32):
                item = tx.begin('3' * 32, {'secret': 'SYNTHETIC_PRIVATE_VALUE'})
            with self.assertRaisesRegex(w.Refused, 'unfinished component journal'):
                writer.release('3' * 32)
            self.assertNotIn('SYNTHETIC_PRIVATE_VALUE', json.dumps(writer.inspect()))
            with self.assertRaisesRegex(w.Refused, 'exact host-wide'):
                tx.authorize_install('4' * 32)
            with tx.lock(owner='3' * 32):
                tx.finish(item, 'recovered-before-install')
            writer.release('3' * 32)

    def test_orphan_journal_attachment_requires_matching_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'private'
            tx = w.Transaction('central', root=root)
            with tx.lock():
                item = tx.begin('5' * 32, {})
            writer = w.HostWriter(root)
            with self.assertRaisesRegex(w.Refused, 'unfinished component journal'):
                writer.claim('6' * 32, 'central')
            with self.assertRaisesRegex(w.Refused, 'does not belong'):
                writer.resume('6' * 32, 'central', 'recover', True)
            writer.resume('5' * 32, 'central', 'recover', True)
            with tx.lock(owner='5' * 32):
                tx.finish(item, 'recovered-before-switch')
            writer.release('5' * 32)

    def test_parallel_stable_manager_readers_and_agent_host_writer(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'private'
            w.private_dir(root)
            barrier = threading.Barrier(2)
            class Native(Commands):
                def run(self, argv, **kwargs):
                    barrier.wait(timeout=3)
                    return subprocess.CompletedProcess(argv, 0, 'WAZUH_VERSION="v4.14.9"\n', '')
            central = w.Central(root=root, runner=Native())
            for agent_writer in (False, True):
                if agent_writer:
                    w.HostWriter(root).claim('7' * 32, 'agent')
                with ThreadPoolExecutor(2) as pool:
                    results = list(pool.map(lambda _: central.observe_manager(), range(2)))
                self.assertEqual(results, [{'version': '4.14.9'}] * 2)
                if agent_writer:
                    w.HostWriter(root).release('7' * 32)
            w.HostWriter(root).claim('8' * 32, 'central')
            with self.assertRaisesRegex(w.Refused, 'active Wazuh writer'):
                central.observe_manager()
            w.HostWriter(root).release('8' * 32)

    def test_reader_finishes_before_writer_claim_then_new_read_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'private'
            entered, finish = threading.Event(), threading.Event()
            class Native(Commands):
                def run(self, argv, **kwargs):
                    entered.set()
                    if not finish.wait(3):
                        raise AssertionError('reader barrier did not release')
                    return subprocess.CompletedProcess(argv, 0, 'WAZUH_VERSION="v4.14.1"\n', '')
            # The state root and its lock already exist (an earlier writer ran): a read holds the shared
            # lock, so the next claim waits for it. (With no state root a read holds nothing: see
            # test_a_read_on_a_host_without_state_never_adopts_a_concurrent_claim.)
            w.HostWriter(root).claim('1' * 32, 'central'); w.HostWriter(root).release('1' * 32)
            central = w.Central(root=root, runner=Native())
            writer = w.HostWriter(root)
            with ThreadPoolExecutor(2) as pool:
                read = pool.submit(central.observe_manager)
                self.assertTrue(entered.wait(3))
                claim = pool.submit(writer.claim, '9' * 32, 'central')
                with self.assertRaises(TimeoutError):
                    claim.result(timeout=0.1)
                finish.set()
                self.assertEqual(read.result(timeout=3), {'version': '4.14.1'})
                self.assertEqual(claim.result(timeout=3)['owner'], '9' * 32)
            with self.assertRaisesRegex(w.Refused, 'active Wazuh writer'):
                central.observe_manager()
            writer.release('9' * 32)


    def test_a_read_on_a_host_without_state_creates_nothing_and_never_adopts_a_concurrent_claim(self):
        # A's guarantee (a check-mode preview never writes) next to B's (a read never reports a
        # transaction's temporary state): with no state root there is no lock to hold, so the read
        # creates nothing and a root that appears while it runs makes it discard what it saw.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'private'
            central = w.Central(root=root, runner=ManagerVersion())
            self.assertEqual(central.observe_manager(), {'version': '4.14.1'})
            self.assertFalse(root.exists(), 'a read must not create the state root, a lock or a journal')
            entered, finish = threading.Event(), threading.Event()
            class Native(Commands):
                def run(self, argv, **kwargs):
                    entered.set()
                    if not finish.wait(3):
                        raise AssertionError('reader barrier did not release')
                    return subprocess.CompletedProcess(argv, 0, 'WAZUH_VERSION="v4.14.9"\n', '')
            central = w.Central(root=root, runner=Native())
            with ThreadPoolExecutor(2) as pool:
                read = pool.submit(central.observe_manager)
                self.assertTrue(entered.wait(3))
                w.HostWriter(root).claim('2' * 32, 'central')   # a writer starts while the read runs
                finish.set()
                with self.assertRaisesRegex(w.Refused, 'claimed this host during the observation'):
                    read.result(timeout=3)

    def test_a_running_central_writer_still_makes_an_external_read_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'private'
            central = w.Central(root=root, runner=ManagerVersion())
            # 1. The durable writer marker: the read is refused, and it created nothing of its own.
            w.HostWriter(root).claim('3' * 32, 'central')
            before = sorted(path.name for path in root.iterdir())
            with self.assertRaisesRegex(w.Refused, 'active Wazuh writer prevents a stable external read'):
                central.observe_manager()
            self.assertEqual(sorted(path.name for path in root.iterdir()), before)
            w.HostWriter(root).release('3' * 32)
            # 2. A writer holding the component lock without a marker (mid-transaction): refused at once.
            with central.component_lock():
                with self.assertRaisesRegex(w.Refused, 'another Wazuh transaction is running'):
                    central.observe_manager()
            self.assertEqual(central.observe_manager(), {'version': '4.14.1'})

    def test_policy_is_replanned_after_writer_admission(self):
        with tempfile.TemporaryDirectory() as temporary:
            native = Commands('Debian', '4.14.1-1')
            agent = w.Agent('Debian', root=Path(temporary) / 'private', runner=native)
            self.assertFalse(agent.check('4.14.1')['change'])
            native.installed = '4.14.9-1'
            w.HostWriter(agent.root).claim('a' * 32, 'agent')
            with self.assertRaisesRegex(w.Refused, 'newer than the observed manager'):
                agent.check('4.14.1', owner='a' * 32)
            self.assertFalse(agent.path.exists())
            w.HostWriter(agent.root).release('a' * 32)


class JournalTests(unittest.TestCase):
    # The one deletion that is not a durable publication. RsyslogProbe.purge removes the behavior probe's private scratch
    # tree (a handful of throwaway files in a directory the unprivileged syslog account owns): there is no durability
    # contract to keep (a removal that does not survive a crash is residue the next admission's sweep removes), and what
    # it needs from unlink is the opposite of a publication barrier: act only below a pinned descriptor (dir_fd=), never
    # follow a link and never block, whatever the account swapped a name for. The exemption is this one function and
    # only for os.unlink with dir_fd; any other deletion anywhere still has to pass durable_unlink.
    PRIVATE_SCRATCH_REMOVERS = {('RsyslogProbe', 'purge')}

    def test_all_direct_file_deletions_use_the_durable_absence_primitive(self):
        import ast
        tree = ast.parse((REPO / 'playbooks/apply/files/wazuh-transaction.py').read_text())
        owners = {item: node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)
                  for item in node.body if isinstance(item, ast.FunctionDef)}
        exempted = []
        for function in (node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)):
            private = (owners.get(function), function.name) in self.PRIVATE_SCRATCH_REMOVERS
            for call in ast.walk(function):
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr in ('unlink', 'remove'):
                    if private:
                        receiver = call.func.value
                        self.assertTrue(isinstance(receiver, ast.Name) and receiver.id == 'os' and call.func.attr == 'unlink'
                                        and any(keyword.arg == 'dir_fd' for keyword in call.keywords),
                                        'the private scratch remover unlinks below a descriptor: os.unlink(name, dir_fd=...)')
                        exempted.append(function.name)
                        continue
                    self.assertEqual(function.name, 'durable_unlink', 'native file absence must pass the durable publication barrier')
        self.assertEqual(exempted, ['purge'], 'the exemption is used exactly where it is written: a stale one is removed')

    def test_durable_absence_replay_syncs_parent_even_when_already_absent(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'pin'
            path.write_text('target-only pin')
            observed = []
            original = w.sync_directory
            def sync(directory):
                self.assertFalse(path.exists())
                original(directory)
                observed.append(str(directory))
            w.sync_directory = sync
            try:
                w.durable_unlink(path)
                w.durable_unlink(path)
            finally:
                w.sync_directory = original
            self.assertEqual(observed, [temporary, temporary])

    def test_every_published_phase_has_a_declared_recovery_action(self):
        import ast
        module = ast.parse((REPO / 'playbooks/apply/files/wazuh-transaction.py').read_text())
        for class_name, matrix in (('Central', w.CENTRAL_RECOVERY), ('Agent', w.AGENT_RECOVERY)):
            node = next(item for item in module.body if isinstance(item, ast.ClassDef) and item.name == class_name)
            published = {'reserved'}
            for call in ast.walk(node):
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and isinstance(call.func.value, ast.Name) and call.func.value.id == 'self'
                        and call.func.attr in ('write', 'finish') and len(call.args) >= 2):
                    value = call.args[1]
                    candidates = [value] if not isinstance(value, ast.IfExp) else [value.body, value.orelse]
                    published.update(item.value for item in candidates if isinstance(item, ast.Constant) and isinstance(item.value, str))
            self.assertEqual(published - set(matrix), set(), (class_name, published))

    def test_unknown_recovery_phase_never_dispatches_a_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            central = FakeCentral(Path(temporary))
            with central.lock():
                item = central.begin('d' * 32, central.discover())
                central.write(item, 'unknown-future-phase')
            with self.assertRaisesRegex(w.Refused, 'no fully backed-up'):
                central.execute('4.14.9', recover=True)
            self.assertEqual(central.calls, [])

    def test_path_scope_rejects_ancestor_overlap_and_symlink_parent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'source').mkdir()
            (root / 'source' / 'backup').mkdir()
            with self.assertRaisesRegex(w.Refused, 'overlaps'):
                w.disjoint([root / 'source'], root / 'source' / 'backup')
            with self.assertRaisesRegex(w.Refused, 'sources overlap'):
                w.disjoint([root / 'source', root / 'source' / 'child'], root / 'other')
            (root / 'link').symlink_to(root / 'source', target_is_directory=True)
            with self.assertRaisesRegex(w.Refused, 'symlink'):
                w.canonical(root / 'link' / 'child')

    def test_owner_exclusion_and_incomplete_transaction(self):
        with tempfile.TemporaryDirectory() as temp:
            tx = w.Transaction('agent', root=Path(temp) / 'private')
            with tx.lock():
                item = tx.begin('a' * 32, {})
            with tx.lock():
                with self.assertRaisesRegex(w.Refused, 'incomplete'):
                    tx.idle()
                with self.assertRaisesRegex(w.Refused, 'owner'):
                    tx.owned('b' * 32)
                with self.assertRaisesRegex(w.Refused, 'phase'):
                    tx.owned('a' * 32, ('backed-up',))
                self.assertEqual(tx.owned('a' * 32)['owner'], 'a' * 32)
                tx.finish(item, 'recovered')
                tx.idle()
            self.assertTrue((Path(item['backup']) / 'manifest.json').exists())
            self.assertEqual(tx.root.stat().st_mode & 0o777, 0o700)

    def test_lock_and_symlink_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            tx = w.Transaction('central', root=Path(temp) / 'private')
            with tx.lock():
                with self.assertRaisesRegex(w.Refused, 'another'):
                    with w.Transaction('central', root=tx.root).lock():
                        pass
            link = Path(temp) / 'alias'
            link.symlink_to(tx.root, target_is_directory=True)
            with self.assertRaisesRegex(w.Refused, 'transaction path contains a symlink'):
                with w.Transaction('central', root=link).lock():
                    pass


class FakeCentral(w.Central):
    def __init__(self, workspace, fail=False, source='4.14.1', migrate=True):
        self.command = Commands()
        self.command.agent_release = '4.14.1'
        super().__init__(runner=self.command, root=workspace / 'backups')
        self.source = source
        # migrate: starting the target rewrites the data (what a failed upgrade must restore); a committed
        # upgrade keeps the data the data oracle captured before the switch.
        self.migrate = migrate
        self.workspace = workspace
        self.project = workspace / 'project'
        self.volume = workspace / 'volume'
        self.project.mkdir()
        self.volume.mkdir()
        (self.volume / 'document').write_text('original indexed data')
        self.compose = self.project / 'docker-compose.yml'
        self.compose.write_text('\n'.join('image: wazuh/' + s.replace('.', '-') + ':' + source for s in w.SERVICES))
        self.fail = fail
        self.calls = []

    def make_reader(self, checker_hash='', request=None, ack=False):
        reader = super().make_reader(checker_hash, request, ack)
        # All native Docker/proc inspection is an explicit command-model leaf.
        # Real files/tar/layout/version policy remain production code.
        reader.source = lambda state: str(self.volume)
        reader.observe = lambda loaded=True: {
            'schema':2,'mode_candidate':'never','files':{},'profile':None,'pid':0,
            'resources':[],'authorization':'UNVALIDATED_OBSERVATIONS'}

        reader.source_users = lambda *args, **kwargs: None
        return reader

    def execute(self, target, upgrade=False, preview=False, recover=False, owner='', upgrade_only_from=''):
        # Existing transaction tests enter through the real common owner API.
        # An explicit recovery call in this fixture represents the operator's
        # stopped-operation acknowledgement; production never infers it.
        writer = w.HostWriter(self.root)
        marker = writer.inspect()['writer']
        if marker:
            owner = marker['owner']
        elif recover and self.active():
            owner = self.active()['owner']
            writer.resume(owner, 'central', 'recover', confirmed=True)
        else:
            owner = '1' * 32
            writer.claim(owner, 'central')
        try:
            return super().execute(target, upgrade, preview, recover, owner, upgrade_only_from=upgrade_only_from)
        finally:
            if not self.active():
                writer.release(owner)

    def discover(self):
        return {'directory': str(self.project), 'compose': str(self.compose), 'version': self.source,
                'images': {s: {'id': 'sha256:old', 'container': s, 'size': 1} for s in w.SERVICES},
                'paths': [str(self.project), str(self.volume)], 'compose_sha256': w.digest(self.compose)}

    def capacity(self, paths, extra_bytes=0):
        return 1

    def validate_compose_transition(self, state, old_text, new_text, target):
        # Native Compose has a separate parser/anchor behavioral test.
        state['target_config_hashes'] = {service: 'b' * 64 for service in w.SERVICES}

    def validate_persisted_graph(self, item, target=False):
        pass

    def data(self):
        return {'content': (self.volume / 'document').read_text()}

    def check_data(self, data):
        if (self.volume / 'document').read_text() != data['content']:
            raise w.Refused('data oracle failed')

    def canary(self):
        return {'synthetic-command-harness': True}

    def compose_run(self, item, *args, **kwargs):
        self.calls.append((item['phase'], args))
        if args[0] == 'up' and item['phase'] == 'switching' and self.migrate:
            (self.volume / 'document').write_text('new schema migrated data')

    def validate_restore_scope(self, item):
        # The fixture intentionally lives under a temporary directory; native
        # production path validation has independent rejection controls below.
        w.disjoint(item['paths'], self.root)
        for entry in item['archives']:
            if w.digest(entry['archive']) != entry['sha256']:
                raise w.Refused('backup checksum mismatch')

    def validate_project_scope(self, item):
        w.disjoint(item['paths'], self.root)

    def retain_images(self, item):
        # Native docker-save/load is covered by the separate target evidence.
        # This explicit command harness still retains a real durable artifact.
        archive = Path(item['backup']) / 'old-images.tar'
        archive.write_bytes(b'synthetic image archive')
        w.sync_file(archive)
        item['image_archive'] = {'path': str(archive), 'sha256': w.digest(archive)}
        self.write(item, item['phase'])

    def quiesce_for_restore(self, item, remove=True, inspect_only=False):
        if inspect_only:
            return
        self.calls.append((item['phase'], ('down',)))

    def wait(self, release, images):
        if release != self.source and self.fail:
            raise w.Refused('injected failure after data changed')


class CentralTransactionTests(unittest.TestCase):
    def test_interrupted_restore_replays_with_live_compose_directory_absent(self):
        with tempfile.TemporaryDirectory() as temporary:
            central = FakeCentral(Path(temporary), fail=True)
            original = central.compose.read_bytes()
            interrupted = False
            restore = central.restore
            def fault(source, archive, checksum, **kwargs):
                nonlocal interrupted
                if not interrupted:
                    interrupted = True
                    import shutil
                    shutil.rmtree(source)
                    raise w.Refused('injected interruption after destination removal')
                return restore(source, archive, checksum, **kwargs)
            central.restore = fault
            with self.assertRaisesRegex(w.Refused, 'AND recovery failed'):
                central.execute('4.14.9', True)
            self.assertFalse(central.compose.exists())
            self.assertEqual(central.active()['phase'], 'recovering')
            central.execute('4.14.9', recover=True)
            self.assertEqual(central.compose.read_bytes(), original)
            self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')
            self.assertFalse(central.path.exists())

    def test_all_durable_phases_have_exact_recovery_dispatch(self):
        for phase, expected in w.CENTRAL_RECOVERY.items():
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                central = FakeCentral(Path(temporary))
                with central.lock():
                    item = central.begin('e' * 32, central.discover())
                    central.write(item, phase)
                calls = []
                def action(label):
                    def run(state, **kwargs):
                        calls.append(label)
                        central.finish(state, 'recovered')
                    return run
                central.recover_pre_switch = action('resume-old')
                central.rollback = action('restore-old')
                central.complete_finalized = action(expected)
                central.execute('4.14.9', recover=True)
                self.assertEqual(calls, [expected])
                self.assertFalse(central.path.exists())

    def test_recovery_in_check_mode_never_executes_commands(self):
        with tempfile.TemporaryDirectory() as temp:
            central = FakeCentral(Path(temp))
            with self.assertRaisesRegex(w.Refused, 'check mode'):
                central.execute('4.14.9', upgrade=True, preview=True, recover=True)
            self.assertEqual(central.calls, [])
            self.assertEqual(central.command.calls, [])

    def test_post_mutation_failure_restores_real_cold_data_and_compose(self):
        with tempfile.TemporaryDirectory() as temp:
            central = FakeCentral(Path(temp), fail=True)
            before = central.compose.read_bytes()
            with self.assertRaisesRegex(w.Refused, 'previous images, data and availability recovered'):
                central.execute('4.14.9', upgrade=True)
            self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')
            self.assertEqual(central.compose.read_bytes(), before)
            self.assertFalse(central.path.exists())
            backup = list(central.root.glob('central-*/manifest.json'))
            self.assertEqual(len(backup), 1)
            self.assertEqual(json.loads(backup[0].read_text())['phase'], 'recovered')
            self.assertTrue(any(phase == 'recovering' and args[0] == 'up' for phase, args in central.calls))

    def test_no_opt_in_or_unsupported_transition_never_stops_stack(self):
        for target, upgrade in [('4.14.9', False), ('4.14.8', True), ('4.14.0', True)]:
            with tempfile.TemporaryDirectory() as temp:
                central = FakeCentral(Path(temp))
                with self.assertRaises(w.Refused):
                    central.execute(target, upgrade)
                self.assertEqual(central.calls, [])
                self.assertFalse(central.path.exists())

    def test_capacity_and_registry_failure_never_stops_stack(self):
        for cause in ('capacity', 'registry'):
            with tempfile.TemporaryDirectory() as temp:
                central = FakeCentral(Path(temp))
                if cause == 'capacity':
                    def capacity(paths, extra_bytes=0):
                        raise w.Refused('insufficient backup capacity')
                    central.capacity = capacity
                else:
                    central.command.unknown = True
                with self.assertRaises(w.Refused):
                    central.execute('4.14.9', True)
                self.assertEqual(central.calls, [])
                self.assertFalse(central.path.exists())

    def test_backup_tamper_preserves_journal_and_refuses_recovery_success(self):
        with tempfile.TemporaryDirectory() as temp:
            central = FakeCentral(Path(temp), fail=True)
            restore = central.restore
            def corrupt(source, archive, checksum, **kwargs):
                Path(archive).write_bytes(b'corrupt')
                return restore(source, archive, checksum, **kwargs)
            central.restore = corrupt
            with self.assertRaisesRegex(w.Refused, 'AND recovery failed'):
                central.execute('4.14.9', True)
            self.assertTrue(central.path.exists())


    def test_an_authorized_upgrade_to_each_listed_target_rewrites_the_selectors_and_commits(self):
        # Issue #488: 4.14.1 -> 4.14.11 is listed next to 4.14.1 -> 4.14.9; both run the same durable transaction.
        for target in ('4.14.9', '4.14.11'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temp:
                central = FakeCentral(Path(temp), migrate=False)
                result = central.execute(target, upgrade=True)
                self.assertEqual((result['changed'], result['version']), (True, target))
                self.assertEqual(central.compose.read_text().splitlines(),
                                 ['image: wazuh/' + service.replace('.', '-') + ':' + target for service in w.SERVICES])
                self.assertFalse(central.path.exists(), 'a committed transaction leaves no active journal')
                manifests = list(central.root.glob('central-*/manifest.json'))
                self.assertEqual([json.loads(m.read_text())['phase'] for m in manifests], ['committed'])
                self.assertEqual(json.loads(manifests[0].read_text())['target_version'], target)

    def test_a_failed_upgrade_to_4_14_11_restores_the_old_data_and_compose(self):
        with tempfile.TemporaryDirectory() as temp:
            central = FakeCentral(Path(temp), fail=True)
            before = central.compose.read_bytes()
            with self.assertRaisesRegex(w.Refused, 'previous images, data and availability recovered'):
                central.execute('4.14.11', upgrade=True)
            self.assertEqual(central.compose.read_bytes(), before)
            self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')
            self.assertFalse(central.path.exists())

    def test_the_image_selector_is_rewritten_from_the_observed_source_release_not_a_fixed_one(self):
        # Nothing but the table may name a source release: one added row must be enough for a new pair, and the
        # three selectors are matched on the release actually observed (a fixed `:4.14.1` selector finds none).
        table = w.CENTRAL_TRANSITIONS + (('4.14.6', '4.14.11'),)
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(w, 'CENTRAL_TRANSITIONS', table):
            central = FakeCentral(Path(temp), source='4.14.6', migrate=False)
            result = central.execute('4.14.11', upgrade=True)
            self.assertEqual((result['changed'], result['version']), (True, '4.14.11'))
            self.assertEqual(central.compose.read_text().splitlines(),
                             ['image: wazuh/' + service.replace('.', '-') + ':4.14.11' for service in w.SERVICES])

    def test_a_pair_outside_the_table_never_reaches_the_selector_rewrite_even_with_the_authorization(self):
        for source, target in (('4.14.6', '4.14.11'), ('4.14.9', '4.14.11'), ('4.14.1', '4.14.10'), ('4.14.11', '4.14.1')):
            with self.subTest(source=source, target=target), tempfile.TemporaryDirectory() as temp:
                central = FakeCentral(Path(temp), source=source)
                before = central.compose.read_bytes()
                with self.assertRaisesRegex(w.Refused, TRANSITION_REFUSAL):
                    central.execute(target, upgrade=True)
                self.assertEqual(central.calls, [])
                self.assertEqual(central.compose.read_bytes(), before)
                self.assertFalse(central.path.exists())
                self.assertFalse(list(central.root.glob('central-*')))

    def test_a_preview_of_an_authorized_upgrade_only_plans_it(self):
        # The check-mode preview of the hotfix input (wazuh_upgrade + target): reached the plan, changed nothing.
        for target in ('4.14.9', '4.14.11'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temp:
                central = FakeCentral(Path(temp))
                before = central.compose.read_bytes()
                result = central.execute(target, upgrade=True, preview=True)
                self.assertEqual(result, {'changed': False, 'planned_upgrade': True, 'directory': str(central.project), 'version': target})
                self.assertEqual(central.calls, [])
                self.assertEqual(central.compose.read_bytes(), before)
                self.assertFalse(list(central.root.glob('central-*')), 'a preview creates no backup or journal')
                self.assertFalse(any(call[:1] == ['docker'] and call[1] in ('pull', 'compose', 'stop', 'rm', 'run', 'up', 'restart')
                                     for call in central.command.calls), central.command.calls)
                self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')

    def test_the_preview_of_an_unlisted_pair_is_refused_like_the_real_run(self):
        with tempfile.TemporaryDirectory() as temp:
            central = FakeCentral(Path(temp), source='4.14.9')
            with self.assertRaisesRegex(w.Refused, TRANSITION_REFUSAL):
                central.execute('4.14.11', upgrade=True, preview=True)


class ExactArtifactTests(unittest.TestCase):
    def test_loaded_images_require_exact_retained_official_provenance(self):
        with tempfile.TemporaryDirectory() as temporary:
            central = w.Central(root=Path(temporary) / 'private')
            w.private_dir(central.root)
            image = {'Id': 'sha256:synthetic-exact-id', 'RepoDigests': []}
            repository = 'wazuh/wazuh-indexer'
            official = repository + '@sha256:' + 'a' * 64
            with self.assertRaisesRegex(w.Refused, 'lacks official'):
                central.image_provenance(image, repository, '4.14.1')
            w.atomic_json(central.root / 'image-provenance.json', {
                image['Id']: {'repository': repository, 'version': '4.14.1', 'digests': [official]}})
            self.assertEqual(central.image_provenance(image, repository, '4.14.1'), [official])
            with self.assertRaisesRegex(w.Refused, 'does not match'):
                central.image_provenance(image, repository, '4.14.9')
            with self.assertRaisesRegex(w.Refused, 'does not match'):
                central.image_provenance(dict(image, Id='sha256:other-image'), repository, '4.14.1')

    def test_metadata_sha256_and_package_identity_are_both_required(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            artifact = root / 'wazuh-agent_4.14.9-1_amd64.deb'
            artifact.write_bytes(b'authenticated package bytes')
            checksum = hashlib.sha256(artifact.read_bytes()).hexdigest()
            original = apt.run
            identity = ['wazuh-agent', '4.14.9-1', 'amd64']
            conflicting_payload = False
            def command(argv):
                if argv[0] == 'dpkg':
                    return 'amd64\n'
                if argv[0] == 'apt-cache':
                    record = '\n'.join(['Package: wazuh-agent', 'Version: 4.14.9-1', 'Architecture: amd64',
                                        'Filename: pool/' + artifact.name, 'SHA256: ' + checksum])
                    return record + ('\n\n' + record.replace(checksum, 'a' * 64) if conflicting_payload else '')
                return '\n'.join(identity)
            apt.run = command
            try:
                self.assertEqual(apt.verify({'wazuh-agent': '4.14.9-1'}, root)[0]['sha256'], checksum)
                conflicting_payload = True
                with self.assertRaisesRegex(ValueError, 'ambiguous authenticated'):
                    apt.verify({'wazuh-agent': '4.14.9-1'}, root)
                conflicting_payload = False
                identity[1] = '4.14.10-1'
                with self.assertRaises(ValueError):
                    apt.verify({'wazuh-agent': '4.14.9-1'}, root)
                identity[1] = '4.14.9-1'
                artifact.write_bytes(b'tampered package bytes')
                with self.assertRaises(ValueError):
                    apt.verify({'wazuh-agent': '4.14.9-1'}, root)
            finally:
                apt.run = original


class RestoreScopeTests(unittest.TestCase):
    def test_backup_bind_alias_is_rejected_before_private_metadata_changes(self):
        import stat
        with tempfile.TemporaryDirectory() as temporary:
            backup = Path(temporary) / 'backup'; backup.mkdir(); backup.chmod(0o775)
            original = MOUNT_NAMESPACE['text']
            MOUNT_NAMESPACE['text'] += f'2 1 8:1 /var/ossec/data {backup} rw - ext4 /dev/synthetic rw\n'
            try:
                with self.assertRaisesRegex(w.Refused, 'subtree or bind-mount ancestry'):
                    w.HostWriter(backup).claim('d' * 32, 'agent')
                with self.assertRaisesRegex(w.Refused, 'subtree or bind-mount ancestry'):
                    with w.Transaction('agent', root=backup).lock(owner='d' * 32):
                        pass
                self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o775)
                self.assertEqual(list(backup.iterdir()), [])
            finally:
                MOUNT_NAMESPACE['text'] = original

    def test_mountinfo_decodes_paths_and_keeps_unrelated_kernel_object_mounts(self):
        table = RealMountTable('1 0 8:1 / / rw - ext4 /dev/synthetic rw\n'
                               '2 1 8:1 /source\\040with\\134slash /dest\\011tab rw - ext4 /dev/synthetic rw\n'
                               '3 1 0:5 net:[42] /run/netns/test rw - nsfs nsfs rw\n')
        self.assertEqual(table.rows[1]['root'], Path('/source with\\slash'))
        self.assertEqual(table.rows[1]['point'], Path('/dest\ttab'))
        self.assertEqual(table.physical(Path('/ordinary')), ('8:1', Path('/ordinary')))
        with self.assertRaisesRegex(w.Refused, 'non-filesystem'):
            table.physical(Path('/run/netns/test'))
        for invalid in ('', 'not mountinfo', '1 0 invalid / / rw - ext4 disk rw'):
            with self.assertRaises(w.Refused):
                RealMountTable(invalid)

    def test_physical_alias_and_distinct_backup_filesystem(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, backup = root / 'source', root / 'backup'
            source.mkdir(); backup.mkdir()
            base = MOUNT_NAMESPACE['text']
            # An ordinary distinct backup filesystem is supported.
            table = RealMountTable(base + f'2 1 9:1 / {backup} rw - xfs /dev/backup rw\n')
            w.restore_sources({str(source): 'directory'}, backup, mounts=table)
            # Whole-filesystem bind aliases can have root=/; physical device
            # paths still detect overlap even when lexical paths are disjoint.
            table = RealMountTable(base + f'2 1 8:1 / {backup} rw - ext4 /dev/synthetic rw\n')
            with self.assertRaisesRegex(w.Refused, 'physical filesystem alias'):
                w.restore_sources({str(source): 'directory'}, backup, mounts=table)
            table = RealMountTable(base + f'2 1 8:1 {source} {backup} rw - ext4 /dev/synthetic rw\n')
            with self.assertRaisesRegex(w.Refused, 'subtree or bind-mount ancestry'):
                w.restore_sources({str(source): 'directory'}, backup, mounts=table)
            alias = root / 'alias'; (alias / 'child').mkdir(parents=True)
            table = RealMountTable(base + f'2 1 8:1 {source} {alias} rw - ext4 /dev/synthetic rw\n')
            with self.assertRaisesRegex(w.Refused, 'physical filesystem alias'):
                w.restore_sources({str(source): 'directory', str(alias / 'child'): 'directory'}, backup, mounts=table)

    def test_real_tar_top_level_symlink_omits_data_but_coordinator_refuses_before_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data, link = root / 'data', root / 'ossec'
            data.mkdir(); (data / 'retained-state').write_text('must survive')
            link.symlink_to(data, target_is_directory=True)
            native_archive = root / 'unsafe.tar'
            subprocess.run(['tar', '-cpf', str(native_archive), '-C', str(root), 'ossec'], check=True, capture_output=True)
            members = subprocess.check_output(['tar', '-tf', str(native_archive)], text=True).splitlines()
            self.assertEqual(members, ['ossec'])
            private = w.private_dir(root / 'private')
            with self.assertRaisesRegex(w.Refused, 'symlink'):
                w.Transaction('agent', root=private).archive(link, private / 'safe.tar')
            self.assertFalse((private / 'safe.tar').exists())
            self.assertEqual((data / 'retained-state').read_text(), 'must survive')

    @contextlib.contextmanager
    def agent(self, family='Debian'):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            real_path, old_mounts = w.Path, MOUNT_NAMESPACE['text']
            mapped = ('/var/ossec', '/etc/hosts', '/etc/apt/preferences.d', '/etc/yum.repos.d', '/var/cache/apt/archives', '/etc/audit/plugins.d', '/etc/dnf', '/usr/sbin/policy-rc.d')
            def path(value):
                value = str(value)
                return root / 'host' / value.lstrip('/') if any(value == p or value.startswith(p + '/') for p in mapped) else real_path(value)
            class Native(Commands):
                def __init__(self):
                    super().__init__(family, '4.14.1-1')
                    self.active = True
                def run(self, argv, **kwargs):
                    if argv[0] == 'du':
                        argv = [*argv[:-1], str(path(argv[-1]))]
                    if argv[0] == '/var/ossec/bin/wazuh-control':
                        return subprocess.CompletedProcess(argv, 0, 'WAZUH_VERSION="v' + self.installed.rsplit('-', 1)[0] + '"\n', '')
                    if argv[0] == 'systemctl':
                        self.calls.append(list(argv))
                        if argv[1] in ('stop', 'start'):
                            self.active = argv[1] == 'start'
                        return subprocess.CompletedProcess(argv, 0 if self.active or argv[1] != 'is-active' else 3,
                                                           'enabled' if argv[1] == 'is-enabled' else '', '')
                    return super().run(argv, **kwargs)
            class Agent(w.Agent):
                def guard(self): return PackagePolicyHarness(self.r)
                def package_archives(self, installed, target):
                    # Signed/native package identity has independent controls;
                    # this call-chain fixture supplies verified artifact bytes.
                    return {v: {'path': root / 'stage' / (v + '.pkg'), 'sha256': w.digest(root / 'stage' / (v + '.pkg'))}
                            for v in (installed, target)}
            w.Path = path
            try:
                for name, content in {'/var/ossec/etc/client.keys': '001 synthetic any TEST_KEY\n',
                                      '/var/ossec/etc/ossec.conf': 'original data', '/etc/hosts': 'original hosts',
                                      '/etc/apt/preferences.d/pilot-wazuh-agent': 'original pin',
                                      '/etc/yum.repos.d/wazuh.repo': 'original repo'}.items():
                    destination = path(name); destination.parent.mkdir(parents=True, exist_ok=True); destination.write_text(content)
                (root / 'stage').mkdir(mode=0o700)
                path('/var/cache/apt/archives').mkdir(parents=True)
                path('/etc/audit/plugins.d').mkdir(parents=True)
                path('/etc/dnf/plugins').mkdir(parents=True)
                path('/usr/sbin/policy-rc.d').parent.mkdir(parents=True)
                for release in ('4.14.1-1', '4.14.9-1'):
                    (root / 'stage' / (release + '.pkg')).write_text(release)
                native = Native()
                agent = Agent(family, root=root / 'private', runner=native)
                w.HostWriter(agent.root).claim('d' * 32, 'agent')
                yield agent, native, path, root
            finally:
                w.Path = real_path
                MOUNT_NAMESPACE['text'] = old_mounts

    def test_agent_reserve_rejects_every_selected_symlink_and_file_alias_before_authority(self):
        import os, shutil
        for family in ('Debian', 'RedHat'):
            for selected in ('/var/ossec', '/etc/hosts', 'pin', 'pin-parent', 'absent-pin-parent', 'hosts-hardlink',
                             '/var/ossec/etc/ossec.conf', 'config-hardlink', 'key-parent'):
                with self.subTest(family=family, selected=selected), self.agent(family) as (agent, native, path, root):
                    name = agent.pin_path() if selected in ('pin', 'pin-parent', 'absent-pin-parent') else selected
                    victim = path(name if selected != 'hosts-hardlink' else '/etc/hosts')
                    if selected == 'config-hardlink': victim = path('/var/ossec/etc/ossec.conf')
                    if selected == 'key-parent': victim = path('/var/ossec/etc')
                    if selected in ('pin-parent', 'absent-pin-parent'):
                        if selected == 'absent-pin-parent':
                            victim.unlink()
                        victim = victim.parent
                    alias = root / 'outside'
                    if selected in ('hosts-hardlink', 'config-hardlink'):
                        os.link(victim, alias)
                    else:
                        shutil.move(victim, alias)
                        victim.symlink_to(alias, target_is_directory=alias.is_dir())
                    with self.assertRaisesRegex(w.Refused, 'symlink|single-link|uncaptured external hardlink'):
                        agent.reserve('d' * 32, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                    self.assertFalse(agent.path.exists(), 'unsafe source must never acquire reserve authority')
                    self.assertFalse(any(call[:2] == ['systemctl', 'stop'] for call in native.calls))
                    self.assertTrue(native.active)

    def test_agent_reserve_rejects_root_and_descendant_mounts_before_authority(self):
        for family in ('Debian', 'RedHat'):
            for name in ('/var/ossec', '/var/ossec/nested', '/etc/hosts', 'pin', '/var/cache/apt/archives'):
                if family == 'RedHat' and name == '/var/cache/apt/archives':
                    continue
                with self.subTest(family=family, name=name), self.agent(family) as (agent, native, path, _):
                    point = path(agent.pin_path() if name == 'pin' else name)
                    MOUNT_NAMESPACE['text'] += f'2 1 8:1 {point} {point} rw - ext4 /dev/synthetic rw\n'
                    with self.assertRaisesRegex(w.Refused, 'unsupported mount or nested mount'):
                        agent.reserve('d' * 32, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                    self.assertFalse(agent.path.exists(), 'mounted source must never acquire reserve authority')
                    self.assertFalse(any(call[:2] == ['systemctl', 'stop'] for call in native.calls))

    def test_agent_revalidates_staged_sources_and_all_recovery_inputs_before_stop(self):
        for boundary in ('cold', 'recovery', 'retained-package', 'retained-parent'):
            with self.subTest(boundary=boundary), self.agent() as (agent, native, path, root):
                agent.reserve('d' * 32, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                if boundary != 'cold':
                    agent.cold_backup('d' * 32)
                before = sum(call[:2] == ['systemctl', 'stop'] for call in native.calls)
                if boundary == 'retained-parent':
                    item = agent.active()
                    item['packages']['4.14.1-1']['path'] = str(root / 'stage/4.14.1-1.pkg')
                    agent.write(item, item['phase'])
                elif boundary == 'retained-package':
                    package = Path(next(iter(agent.active()['packages'].values()))['path'])
                    package.unlink(); package.symlink_to(root / 'stage/4.14.1-1.pkg')
                else:
                    point = path('/var/ossec/nested')
                    MOUNT_NAMESPACE['text'] += f'2 1 8:1 {point} {point} rw - ext4 /dev/synthetic rw\n'
                phase = agent.active()['phase']
                with self.assertRaisesRegex(w.Refused, 'unsupported mount|symlink|exact private directory'):
                    (agent.cold_backup if boundary == 'cold' else agent.prepare_recovery)('d' * 32)
                self.assertEqual(agent.active()['phase'], phase)
                self.assertEqual(sum(call[:2] == ['systemctl', 'stop'] for call in native.calls), before)

    def test_rpm_staging_refuses_cache_and_artifact_aliases_before_native_tools(self):
        import os
        for target in ('stage-directory', 'artifact-symlink', 'artifact-hardlink'):
            with self.subTest(target=target), self.agent('RedHat') as (fixture, native, _, root):
                agent = w.Agent('RedHat', root=fixture.root, runner=native)
                agent.stage_preflight('d' * 32)
                stage = agent.root / 'rpm-stage'
                outside = root / 'outside.rpm'; outside.write_bytes(b'outside package bytes')
                if target == 'stage-directory':
                    stage.rmdir(); stage.symlink_to(root, target_is_directory=True)
                elif target == 'artifact-symlink':
                    (stage / 'old.rpm').symlink_to(outside)
                else:
                    os.link(outside, stage / 'old.rpm')
                with self.assertRaisesRegex(w.Refused, 'symlink|single-link'):
                    agent.stage_preflight('d' * 32)
                with self.assertRaisesRegex(w.Refused, 'symlink|single-link'):
                    agent.package_archives('4.14.1-1', '4.14.9-1')
                self.assertFalse(any(call[0] == 'rpmkeys' for call in native.calls))
                self.assertEqual(outside.read_bytes(), b'outside package bytes')

    def test_debian_cache_ancestor_and_artifact_aliases_refuse_before_metadata(self):
        import os
        for target in ('cache-ancestor', 'artifact-symlink', 'artifact-hardlink'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                cache = root / 'real/cache'; cache.mkdir(parents=True)
                cache.chmod(0o755)
                outside = root / 'outside.deb'; outside.write_bytes(b'outside package bytes')
                self.assertEqual(apt.validate_cache(cache), cache)
                if target == 'cache-ancestor':
                    (root / 'link').symlink_to(root / 'real', target_is_directory=True)
                    cache = root / 'link/cache'
                elif target == 'artifact-symlink':
                    (cache / 'old.deb').symlink_to(outside)
                else:
                    os.link(outside, cache / 'old.deb')
                with self.assertRaisesRegex(ValueError, 'symlink|untrusted'):
                    apt.validate_cache(cache)
                previous = apt.run
                calls = []
                apt.run = lambda argv: calls.append(argv)
                try:
                    with self.assertRaisesRegex(ValueError, 'symlink|untrusted'):
                        apt.verify({'wazuh-agent': '4.14.1-1'}, cache)
                    self.assertEqual(calls, [])
                finally:
                    apt.run = previous

    def test_private_debian_recovery_checks_every_ancestor_and_manifest_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = w.private_dir(Path(temporary) / 'private')
            parent = w.private_dir(root / ('agent-' + 'd' * 32))
            artifact = parent / 'old.deb'; artifact.write_bytes(b'verified old package bytes')
            item = {'owner': 'd' * 32, 'phase': 'recovering', 'family': 'Debian', 'kind': 'agent',
                    'installed': '4.14.1-1', 'backup': str(parent),
                    'packages': {'4.14.1-1': {'path': str(artifact), 'sha256': w.digest(artifact)}}}
            w.atomic_json(parent / 'manifest.json', item)
            w.atomic_json(root / 'agent-active.json', item)
            previous = apt.run
            apt.run = lambda argv: 'wazuh-agent\n4.14.1-1\namd64'
            try:
                self.assertEqual(apt.verify_recovery(artifact, {'wazuh-agent': '4.14.1-1'}, root)['version'], '4.14.1-1')
                with self.assertRaisesRegex(ValueError, 'native APT cache basename'):
                    apt.verify_recovery(artifact, {'wazuh-agent': '4.14.1-1'}, root, require_cache_name=True)
                parent.chmod(0o755)
                with self.assertRaisesRegex(ValueError, 'unsafe recovery directory'):
                    apt.verify_recovery(artifact, {'wazuh-agent': '4.14.1-1'}, root)
                parent.chmod(0o700)
                manifest = parent / 'manifest.json'
                manifest.rename(parent / 'real-manifest.json'); manifest.symlink_to(parent / 'real-manifest.json')
                with self.assertRaisesRegex(ValueError, 'symlink ancestor'):
                    apt.verify_recovery(artifact, {'wazuh-agent': '4.14.1-1'}, root)
            finally:
                apt.run = previous

    def test_retained_debian_target_and_recovery_have_distinct_phase_and_version_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = w.private_dir(Path(temporary) / 'private'); parent = w.private_dir(root / ('agent-' + 'd' * 32))
            old, new = parent / 'old.deb', parent / 'new.deb'; old.write_bytes(b'verified old bytes'); new.write_bytes(b'verified target bytes')
            item = {'owner': 'd' * 32, 'phase': 'installing', 'family': 'Debian', 'kind': 'agent',
                    'installed': '4.14.1-1', 'package': '4.14.9-1', 'backup': str(parent),
                    'packages': {'4.14.1-1': {'path': str(old), 'sha256': w.digest(old)},
                                 '4.14.9-1': {'path': str(new), 'sha256': w.digest(new)}}}
            previous = apt.run
            apt.run = lambda argv: 'wazuh-agent\n' + ('4.14.1-1' if argv[-1] == str(old) else '4.14.9-1') + '\namd64'
            try:
                for phase in ('installing', 'recovering'):
                    item['phase'] = phase; w.atomic_json(parent / 'manifest.json', item); w.atomic_json(root / 'agent-active.json', item)
                    artifact, version = (new, '4.14.9-1') if phase == 'installing' else (old, '4.14.1-1')
                    self.assertEqual(apt.verify_recovery(artifact, {'wazuh-agent': version}, root, installation=phase == 'installing')['version'], version)
                    with self.assertRaises(ValueError):
                        apt.verify_recovery(artifact, {'wazuh-agent': version}, root, installation=phase != 'installing')
                    with self.assertRaises(ValueError):
                        apt.verify_recovery(new if phase == 'recovering' else old, {'wazuh-agent': version}, root, installation=phase == 'installing')
                    active = dict(item, owner='e' * 32); w.atomic_json(root / 'agent-active.json', active)
                    with self.assertRaisesRegex(ValueError, 'owner is no longer active'):
                        apt.verify_recovery(artifact, {'wazuh-agent': version}, root, installation=phase == 'installing')
            finally: apt.run = previous

    def test_central_discovery_rejects_volume_mounts_and_backup_bind_alias(self):
        for target in ('volume-root', 'volume-descendant', 'project-root', 'backup-alias'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                central, compose, native = DiscoveryFilesystemTests().central(root)
                baseline = MOUNT_NAMESPACE['text']
                point = root / 'docker-data/volumes/single-node_volume_0/_data'
                if target == 'volume-descendant': point = point / 'nested'
                if target == 'project-root': point = compose.parent
                mount_root = point
                if target == 'backup-alias': point = central.root
                MOUNT_NAMESPACE['text'] += f'2 1 8:1 {mount_root} {point} rw - ext4 /dev/synthetic rw\n'
                try:
                    with self.assertRaisesRegex(w.Refused, 'unsupported mount|subtree or bind-mount ancestry'):
                        central.discover()
                    self.assertFalse(central.path.exists())
                    self.assertFalse(any(call[1] in ('stop', 'rm', 'compose') for call in native.calls))
                finally:
                    MOUNT_NAMESPACE['text'] = baseline


class AgentColdRecoveryTests(unittest.TestCase):
    def test_real_cold_state_and_identity_restored_for_both_backends(self):
        # Map only the coordinator's fixed host paths into disposable local
        # files. Real GNU tar still creates, verifies and restores the archives.
        # Native package/service state is an explicit command harness.
        for family, absent_pin in (('Debian', False), ('Debian', True), ('RedHat', False)):
            with self.subTest(family=family, absent_pin=absent_pin), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                real_path = w.Path
                real_sync_file, real_sync_tree, real_sync_directory = w.sync_file, w.sync_tree, w.sync_directory
                sealed, restored, synced_directories = set(), set(), set()
                relinked, seen_records = [], []
                relink_descriptor, real_relink = w.ClosedCapture.__dict__['relink'], w.ClosedCapture.relink
                def relink(*args, **kwargs):
                    outcome = real_relink(*args, **kwargs)
                    relinked.append(True)
                    return outcome
                def sync_directory(filename):
                    real_sync_directory(filename)
                    synced_directories.add(str(filename))
                def seal(filename):
                    real_sync_file(filename)
                    sealed.add(str(filename))
                def barrier(filename):
                    real_sync_tree(filename)
                    restored.add(str(filename))
                mapped = ('/var/ossec', '/etc/hosts', '/etc/apt/preferences.d', '/etc/yum.repos.d', '/var/cache/apt/archives', '/etc/audit/plugins.d', '/etc/dnf', '/usr/sbin/policy-rc.d')
                def path(value):
                    value = str(value)
                    if any(value == prefix or value.startswith(prefix + '/') for prefix in mapped):
                        return Path(root / 'host' / value.lstrip('/'))
                    return real_path(value)
                class Native(Commands):
                    def __init__(self):
                        super().__init__(family, '4.14.1-1')
                        self.active = True
                    def run(self, argv, **kwargs):
                        if argv[0] == 'du':
                            argv = list(argv[:-1]) + [str(path(argv[-1]))]
                        if argv[0] == 'systemctl':
                            self.calls.append(list(argv))
                            action = argv[1]
                            if action in ('start', 'stop'):
                                self.active = action == 'start'
                            code = 0 if action != 'is-active' or self.active else 3
                            return subprocess.CompletedProcess(argv, code, 'enabled' if action == 'is-enabled' else '', '')
                        if argv[0] == '/var/ossec/bin/wazuh-control':
                            return subprocess.CompletedProcess(argv, 0, 'WAZUH_VERSION="v' + self.installed.rsplit('-', 1)[0] + '"\n', '')
                        return super().run(argv, **kwargs)
                class LocalAgent(w.Agent):
                    def guard(self): return PackagePolicyHarness(self.r)
                    def write(self, item, phase):
                        if phase == 'staged':
                            self_test.assertTrue({entry['path'] for entry in item['packages'].values()}.issubset(sealed))
                        if phase == 'backed-up':
                            self_test.assertTrue({entry['archive'] for entry in item['archives']}.issubset(sealed))
                        if phase == 'recovering' and 'restored_archives' in item:
                            # kjelly/pilot#581: the record that stops a recovery rerun from restoring again is written once, and only
                            # after everything it vouches for is on disk and verified: every archive extracted and synced (sync_tree),
                            # the absent sources removed with their parent synced, and the hardlinks re-established (relink).
                            seen_records.append(dict(item))
                            self_test.assertTrue({str(path(value)) for value in item['paths']}.issubset(restored),
                                                 'the restore record must not precede the synced restore of every path')
                            self_test.assertEqual(relinked, [True], 'the restore record must follow the verified relink')
                            if not item['pin_state']['present']:
                                self_test.assertFalse(path(self.pin_path()).exists())
                                self_test.assertIn(str(path(self.pin_path()).parent), synced_directories,
                                                   'absent pin deletion must sync its parent before the restore record')
                        if phase == 'restored':
                            self_test.assertTrue({str(path(value)) for value in item['paths']}.issubset(restored))
                            if not item['pin_state']['present']:
                                self_test.assertFalse(path(self.pin_path()).exists())
                                self_test.assertIn(str(path(self.pin_path()).parent), synced_directories,
                                                   'absent pin deletion must sync its parent before restored authority')
                        return super().write(item, phase)
                    def package_archives(self, installed, target):
                        return {release: {'path': root / (release + '.pkg'), 'sha256': w.digest(root / (release + '.pkg'))}
                                for release in (installed, target)}
                self_test = self
                w.Path, w.sync_file, w.sync_tree, w.sync_directory = path, seal, barrier, sync_directory
                w.ClosedCapture.relink = staticmethod(relink)
                try:
                    for filename, content in {
                        '/var/ossec/etc/client.keys': '001 synthetic any SYNTHETIC_KEY_ONLY\n',
                        '/var/ossec/etc/ossec.conf': 'old config and data', '/etc/hosts': 'old hosts',
                        '/etc/apt/preferences.d/pilot-wazuh-agent': 'old apt pin',
                        '/etc/yum.repos.d/wazuh.repo': 'old rpm pin',
                    }.items():
                        destination = path(filename)
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        destination.write_text(content)
                    if absent_pin:
                        path('/etc/apt/preferences.d/pilot-wazuh-agent').unlink()
                    path('/var/cache/apt/archives').mkdir(parents=True)
                    path('/etc/audit/plugins.d').mkdir(parents=True)
                    path('/etc/dnf/plugins').mkdir(parents=True)
                    path('/usr/sbin/policy-rc.d').parent.mkdir(parents=True)
                    for release in ('4.14.1-1', '4.14.9-1'):
                        (root / (release + '.pkg')).write_text(release)
                    native = Native()
                    agent = LocalAgent(family, runner=native, root=root / 'backups')
                    (agent.root / 'rpm-stage').mkdir(parents=True)
                    plan = w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True)
                    owner = 'c' * 32
                    w.HostWriter(agent.root).claim(owner, 'agent')
                    agent.reserve(owner, plan)
                    agent.cold_backup(owner)
                    agent.authorize_install(owner)
                    native.installed = '4.14.9-1'
                    path('/var/ossec/etc/ossec.conf').write_text('new migrated data')
                    path('/var/ossec/etc/client.keys').write_text('002 changed any SYNTHETIC_WRONG_KEY\n')
                    path('/etc/hosts').write_text('new hosts')
                    if absent_pin:
                        path('/etc/apt/preferences.d/pilot-wazuh-agent').write_text('target-only pin')
                    agent.activate(owner)
                    with self.assertRaisesRegex(w.Refused, 'identity changed'):
                        agent.commit(owner)
                    self.assertTrue(agent.path.exists())
                    recovery = agent.prepare_recovery(owner)
                    self.assertTrue(recovery['reinstall'])
                    native.installed = '4.14.1-1'  # shared framework's retained-package reinstall
                    restored.clear(); synced_directories.clear()  # what is asserted below was synced by THIS restore
                    agent.restore_state(owner)
                    self.assertEqual(len(seen_records), 1, 'the restore record is written exactly once, by the restore itself')
                    self.assertEqual(seen_records[0]['restored_archives'], [entry['sha256'] for entry in seen_records[0]['archives']])
                    self.assertEqual(path('/var/ossec/etc/ossec.conf').read_text(), 'old config and data')
                    self.assertEqual(path('/etc/hosts').read_text(), 'old hosts')
                    self.assertEqual(path('/var/ossec/etc/client.keys').read_text(), '001 synthetic any SYNTHETIC_KEY_ONLY\n')
                    self.assertTrue(native.active)
                    self.assertEqual(agent.active()['phase'], 'restored')
                    if absent_pin:
                        path(agent.pin_path()).write_text('simulate resurrected target pin')
                        with self.assertRaisesRegex(w.Refused, 'version pin does not match'):
                            agent.finish_recovery(owner)
                        self.assertTrue(agent.path.exists())
                        self.assertTrue(agent.prepare_recovery(owner)['need_commit'])
                        self.assertFalse(path(agent.pin_path()).exists())
                    agent.finish_recovery(owner)
                    self.assertFalse(agent.path.exists())
                    w.HostWriter(agent.root).release(owner)
                finally:
                    w.Path = real_path
                    w.sync_file, w.sync_tree, w.sync_directory = real_sync_file, real_sync_tree, real_sync_directory
                    w.ClosedCapture.relink = relink_descriptor


class CaptureClosureTests(unittest.TestCase):
    def test_unreadable_or_changing_complete_metadata_never_grants_reserve_authority(self):
        from unittest.mock import patch
        for fault in ('unreadable', 'changed-earlier-root'):
            with self.subTest(fault=fault), RestoreScopeTests().agent() as (agent, native, path, root):
                original = w.ClosedCapture.attrs
                changed = False
                def attrs(filename):
                    nonlocal changed
                    if str(filename) == str(path('/etc/hosts')):
                        if fault == 'unreadable': raise OSError('synthetic denied metadata')
                        if not changed:
                            path('/var/ossec/etc/ossec.conf').write_text('changed during complete capture')
                            changed = True
                    return original(filename)
                with patch.object(w.ClosedCapture, 'attrs', side_effect=attrs):
                    with self.assertRaisesRegex(w.Refused, 'metadata is unreadable|metadata changed|layout namespace is unreadable|file changed'):
                        agent.reserve('d' * 32, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                self.assertIsNone(agent.active())
                self.assertFalse(any(call[:2] == ['systemctl', 'stop'] for call in native.calls))

    def test_external_descendant_data_alias_is_rejected_by_reserve_before_authority(self):
        import shutil
        for family in ('Debian', 'RedHat'):
            with self.subTest(family=family), RestoreScopeTests().agent(family) as (agent, native, path, root):
                outside = root / 'external-queue'; outside.mkdir()
                state = outside / 'data'; state.write_text('old persistent data')
                path('/var/ossec/queue').symlink_to(outside, target_is_directory=True)
                # Real tar demonstrates the original incomplete-capture bug:
                # restoring the alias cannot restore its external effective data.
                archive = root / 'incomplete.tar'
                subprocess.run(['tar', '-cpf', str(archive), '-C', str(path('/var/ossec').parent), 'ossec'], check=True, capture_output=True)
                state.write_text('new state survives incomplete restore')
                shutil.rmtree(path('/var/ossec'))
                subprocess.run(['tar', '-xpf', str(archive), '-C', str(path('/var/ossec').parent)], check=True, capture_output=True)
                self.assertEqual(state.read_text(), 'new state survives incomplete restore')
                with self.assertRaisesRegex(w.Refused, 'symlink escapes'):
                    agent.reserve('d' * 32, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                self.assertIsNone(agent.active())
                self.assertFalse(any(call[:2] == ['systemctl', 'stop'] for call in native.calls))

    def test_closed_internal_symlinks_and_complete_hardlinks_survive_real_recovery(self):
        import os
        for family in ('Debian', 'RedHat'):
            with self.subTest(family=family), RestoreScopeTests().agent(family) as (agent, native, path, root):
                conf = path('/var/ossec/etc/af_wazuh.conf'); conf.write_text('active component audit config')
                plugin = path('/etc/audit/plugins.d/af_wazuh.conf'); os.link(conf, plugin)
                os.setxattr(conf, 'user.issue244', b'preserved audit config attribute')
                data = path('/var/ossec/closed-data'); data.mkdir()
                (data / 'old').write_text('old persistent queue')
                os.link(data / 'old', data / 'other-name')
                path('/var/ossec/queue').symlink_to('closed-data', target_is_directory=True)
                owner = 'd' * 32
                agent.reserve(owner, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                agent.cold_backup(owner)
                capture = agent.active()['capture']
                self.assertIn(sorted([str(conf), str(plugin)]), capture['hardlinks'])
                agent.authorize_install(owner)
                native.installed = '4.14.9-1'
                (data / 'old').write_text('migrated new data')
                conf.write_text('new plugin config')
                agent.prepare_recovery(owner); native.installed = '4.14.1-1'
                agent.restore_state(owner)
                self.assertEqual((path('/var/ossec/queue') / 'old').read_text(), 'old persistent queue')
                self.assertEqual(conf.read_text(), 'active component audit config')
                self.assertEqual((conf.stat().st_dev, conf.stat().st_ino), (plugin.stat().st_dev, plugin.stat().st_ino))
                self.assertEqual(conf.stat().st_nlink, 2)
                self.assertEqual(os.getxattr(plugin, 'user.issue244'), b'preserved audit config attribute')
                agent.finish_recovery(owner)

    def test_unknown_third_audit_alias_refuses_admission_and_pre_stop_recheck(self):
        import os
        for boundary in ('admission', 'staged'):
            with self.subTest(boundary=boundary), RestoreScopeTests().agent() as (agent, native, path, root):
                conf = path('/var/ossec/etc/af_wazuh.conf'); conf.write_text('old plugin')
                os.link(conf, path('/etc/audit/plugins.d/af_wazuh.conf'))
                if boundary == 'staged':
                    agent.reserve('d' * 32, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                os.link(conf, root / 'uncaptured-third-link')
                with self.assertRaisesRegex(w.Refused, 'uncaptured external hardlink'):
                    if boundary == 'admission':
                        agent.reserve('d' * 32, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                    else: agent.cold_backup('d' * 32)
                self.assertFalse(any(call[:2] == ['systemctl', 'stop'] for call in native.calls))
                self.assertEqual(agent.active()['phase'] if agent.active() else None, 'staged' if boundary == 'staged' else None)

    def test_explicit_admission_checks_all_volume_descendants_and_complete_link_groups(self):
        import os
        for mutation in ('closed-pair', 'third-alias', 'external-symlink'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); central, _, native = DiscoveryFilesystemTests().central(root)
                volume = next((root / 'docker-data/volumes').glob('*/_data'))
                data = volume / 'data'; data.write_text('persistent central data')
                os.link(data, volume / 'alias')
                if mutation == 'third-alias': os.link(data, root / 'outside-data')
                if mutation == 'external-symlink': (volume / 'queue').symlink_to(root, target_is_directory=True)
                if mutation == 'closed-pair':
                    state = central.discover()
                    self.assertEqual(state['version'], '4.14.1')
                    w.ScopeLayout.inspect({name: 'directory' for name in state['paths']}, central.root, purpose='central-admission')
                else:
                    state = central.discover()
                    with self.assertRaisesRegex(w.Refused, 'uncaptured external hardlink|symlink escapes|dangling symlink'):
                        w.ScopeLayout.inspect({name: 'directory' for name in state['paths']}, central.root, purpose='central-admission')
                self.assertFalse(any(call[1] in ('stop', 'rm', 'compose') for call in native.calls))

    def test_content_seal_and_symlink_component_resolution_are_discriminating(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root / 'source'; source.mkdir()
            (source / 'data').write_text('old'); (source / 'nested').mkdir()
            (source / 'valid').symlink_to('nested/../data')
            capture = w.ClosedCapture.take({str(source): 'directory'}, root / 'private', sealed=True)
            self.assertEqual(capture['nodes'][str(source / 'valid')]['resolved'], str(source / 'data'))
            (source / 'data').write_text('new')
            with self.assertRaisesRegex(w.Refused, 'differs from'):
                w.ClosedCapture.verify(capture, root / 'private')
            (source / 'nested/link').symlink_to(root, target_is_directory=True)
            (source / 'escape').symlink_to('nested/link/../outside')
            with self.assertRaisesRegex(w.Refused, 'symlink escapes'):
                w.ClosedCapture.take({str(source): 'directory'}, root / 'private')


class LiveLayoutTests(unittest.TestCase):
    @contextlib.contextmanager
    def append_on(self, trigger, log, enabled=lambda: True):
        # A real writer thread, deterministically admitted between the log's
        # lstat and the final complete-walk verification. No synthetic stat.
        original = w.ClosedCapture.attrs
        writes = []
        def attrs(filename):
            if str(filename) == str(trigger) and enabled():
                failures = []
                def append():
                    try:
                        with log.open('a') as stream:
                            stream.write('real active log append\n'); stream.flush()
                        writes.append(log.stat().st_size)
                    except BaseException as exc: failures.append(exc)
                thread = threading.Thread(target=append);thread.start();thread.join(3)
                self.assertFalse(thread.is_alive(), 'controlled writer did not finish')
                if failures: raise failures[0]
            return original(filename)
        with mock.patch.object(w.ClosedCapture, 'attrs', side_effect=attrs):
            yield writes

    def test_regular_append_is_live_layout_only_and_strict_cold_capture_still_refuses(self):
        for reader in ('layout', 'strict-unsealed', 'strict-sealed'):
            with self.subTest(reader=reader), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); source = root / 'source'; source.mkdir()
                log = source / '00-live.log'; log.write_text('old log\n')
                trigger = source / '99-trigger'; trigger.write_text('static')
                specs = {str(source): 'directory'}; backup = root / 'backups'
                with self.append_on(trigger, log) as writes:
                    if reader == 'layout':
                        layout = w.ScopeLayout.inspect(specs, backup, purpose='agent-capture')
                        self.assertFalse(layout['sealed']);self.assertEqual(layout['purpose'], 'live-layout-only')
                        with self.assertRaisesRegex(w.Refused, 'not content-sealed'):
                            w.ClosedCapture.verify(layout, backup)
                        with self.assertRaisesRegex(w.Refused, 'content-sealed cold capture'):
                            w.Transaction('agent', root=backup).archive(source, backup / 'forbidden.tar', capture=layout)
                    else:
                        with self.assertRaisesRegex(w.Refused, 'capture metadata changed'):
                            w.ClosedCapture.take(specs, backup, sealed=reader == 'strict-sealed')
                self.assertTrue(writes, 'the real file must change during the walk')

    # kjelly/pilot#578: the test that stood here (`..._remain_inconclusive`) asked a live layout to be refused when ANY directory
    # changed between its read and the end of the walk, which a running stack does constantly. It is now three: a change that
    # settles is accepted, a directory that keeps changing is refused naming where, and what is not churn is refused at once.
    def test_namespace_rotation_membership_and_missing_nodes_settle(self):
        for mutation in ('rotation', 'added-child', 'removed-node', 'unreadable-later-entry'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); source = root / 'source'; source.mkdir()
                log = source / '00-live.log'; log.write_text('old log')
                trigger = source / '99-trigger'; trigger.write_text('stable')
                later = source / '99-zz-later'; later.write_text('read after the trigger')
                original = w.ClosedCapture.attrs; changed = False
                def attrs(filename):
                    nonlocal changed
                    if str(filename) == str(trigger) and not changed:
                        changed = True
                        if mutation == 'rotation':
                            log.rename(source / 'old.log');log.write_text('new log inode')
                        elif mutation == 'added-child': (source / 'unseen').write_text('new')
                        elif mutation == 'removed-node': log.unlink()
                        else: later.unlink()  # listed a moment ago, gone when it is read
                    return original(filename)
                sleeps = []
                with mock.patch.object(w.ClosedCapture, 'attrs', side_effect=attrs), mock.patch.object(w.time, 'sleep', side_effect=sleeps.append):
                    layout = w.ScopeLayout.inspect({str(source): 'directory'}, root / 'private', purpose='agent-capture')
                self.assertTrue(changed)
                # The directory was read again: what was recorded is what is there now, and one short wait separated the rounds.
                self.assertEqual(layout['nodes'][str(source)]['children'], sorted(os.listdir(source)))
                self.assertEqual(sleeps, [w.ScopeLayout.DIR_WAIT_FIRST])

    def test_a_directory_that_keeps_changing_is_refused_naming_its_purpose_and_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root / 'source'; source.mkdir()
            (source / '00-live.log').write_text('old log')
            trigger = source / '99-trigger'; trigger.write_text('stable')
            original = w.ClosedCapture.attrs; serial = 0
            def attrs(filename):
                nonlocal serial
                if str(filename) == str(trigger):
                    serial += 1; (source / ('unseen-%d' % serial)).write_text('new')
                return original(filename)
            sleeps = []
            with mock.patch.object(w.ClosedCapture, 'attrs', side_effect=attrs), mock.patch.object(w.time, 'sleep', side_effect=sleeps.append):
                with self.assertRaises(w.Refused) as caught:
                    w.ScopeLayout.inspect({str(source): 'directory'}, root / 'private', purpose='agent-capture')
            self.assertEqual(str(caught.exception),
                             'live layout directory membership changed during inspection [agent-capture] source:/ rounds=6')
            self.assertEqual(serial, w.ScopeLayout.DIR_ROUNDS)
            self.assertEqual(len(sleeps), w.ScopeLayout.DIR_ROUNDS - 1)

    def test_an_outside_alias_and_an_unreadable_entry_are_refused_at_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root / 'source'; source.mkdir()
            log = source / '00-live.log'; log.write_text('old log')
            (source / '99-trigger').write_text('stable')
            w.os.link(log, root / 'outside-alias')  # an alias outside the walked root that exists from the start: not churn
            sleeps = []
            with mock.patch.object(w.time, 'sleep', side_effect=sleeps.append):
                with self.assertRaisesRegex(w.Refused, 'uncaptured external hardlink alias'):
                    w.ScopeLayout.inspect({str(source): 'directory'}, root / 'private', purpose='agent-capture')
            self.assertEqual(sleeps, [], 'a persistent violation is not waited out')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root / 'source'; source.mkdir()
            (source / '00-live.log').write_text('old log')
            trigger = source / '99-trigger'; trigger.write_text('stable')
            original = w.ClosedCapture.attrs; reads = []
            def attrs(filename):
                if str(filename) == str(trigger):
                    reads.append(filename)
                    raise OSError(errno.EACCES, 'bounded unreadable metadata')
                return original(filename)
            sleeps = []
            with mock.patch.object(w.ClosedCapture, 'attrs', side_effect=attrs), mock.patch.object(w.time, 'sleep', side_effect=sleeps.append):
                with self.assertRaises(w.Refused) as caught:
                    w.ScopeLayout.inspect({str(source): 'directory'}, root / 'private', purpose='agent-capture')
            self.assertEqual(str(caught.exception), 'complete live layout namespace is unreadable or changed [agent-capture] source:/')
            self.assertEqual((len(reads), sleeps), (1, []), 'an error that is not a vanished entry is neither retried nor waited out')

    def test_readonly_central_health_never_recursively_inspects_live_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            central, _, native = DiscoveryFilesystemTests().central(Path(temporary))
            checked = []; central.check_agents = lambda target: checked.append(target)
            with mock.patch.object(w.ClosedCapture, 'take', side_effect=w.Refused('strict capture invoked on live data')):
                with mock.patch.object(w.ScopeLayout, 'inspect', side_effect=AssertionError('C12 performed a data-tree walk')):
                    result = central.verify()
            self.assertEqual(result, {'pass': True, 'version': '4.14.1'})
            self.assertEqual(checked, ['4.14.1'])
            self.assertTrue(any(call[-1] == 'info' for call in native.calls))
            self.assertFalse(any(call[1] in ('stop', 'rm') for call in native.calls))

    def test_readonly_health_with_real_appends_has_no_live_content_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary);central, _, native = DiscoveryFilesystemTests().central(root)
            volume = next((root / 'docker-data/volumes').glob('*/_data'))
            log = volume / '00-live.log';log.write_text('running')
            trigger = volume / '99-trigger';trigger.write_text('stable')
            central.check_agents = lambda target: None
            original = native.run; writes = []
            def run(argv, **kwargs):
                def append():
                    with log.open('a') as stream:stream.write('native observation active append\n')
                    writes.append(log.stat().st_size)
                writer=threading.Thread(target=append);writer.start();writer.join(3)
                self.assertFalse(writer.is_alive())
                return original(argv, **kwargs)
            native.run = run
            # If the old recursive snapshot is restored, this second real
            # writer deterministically mutates its earlier log node mid-walk.
            with self.append_on(trigger, log):
                self.assertTrue(central.verify()['pass'])
            self.assertTrue(writes)

    def test_native_recovery_scope_validation_is_nonfreezing_before_quiescence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);central,_,_=DiscoveryFilesystemTests().central(root)
            state=central.discover();state['backup']=str(w.private_dir(central.root/'retained'))
            volume=next((root/'docker-data/volumes').glob('*/_data'))
            log=volume/'00-live.log';log.write_text('running')
            trigger=volume/'99-trigger';trigger.write_text('stable')
            with self.append_on(trigger,log) as writes:
                central.validate_project_scope(state)
            self.assertTrue(writes)

    def test_pre_switch_and_finalized_completion_use_live_layout_after_restart(self):
        for method in ('recover_pre_switch', 'complete_finalized'):
            with self.subTest(method=method), tempfile.TemporaryDirectory() as temporary:
                central = FakeCentral(Path(temporary))
                log = central.volume / '00-live.log';log.write_text('running')
                trigger = central.volume / '99-trigger';trigger.write_text('stable')
                owner = '1' * 32;w.HostWriter(central.root).claim(owner, 'central')
                with central.lock(owner=owner):
                    state=central.discover();state['data']=central.data()
                    item=central.begin(owner,state)
                    if method=='complete_finalized':central.write(item,'recovered')
                    with self.append_on(trigger, log) as writes:
                        getattr(central,method)(item)
                    self.assertTrue(writes)
                self.assertFalse(central.path.exists());w.HostWriter(central.root).release(owner)

    def test_mutating_data_after_agent_stop_cannot_grant_cold_backup_authority(self):
        with RestoreScopeTests().agent() as (agent,native,path,_):
            logs=path('/var/ossec/logs');logs.mkdir()
            log=logs/'ossec.log';log.write_text('old')
            owner='d'*32;agent.reserve(owner,w.agent_plan('4.14.1-1','4.14.9','4.14.9',True))
            with self.append_on(path('/etc/hosts'),log,lambda:not native.active) as writes:
                with self.assertRaisesRegex(w.Refused,'capture metadata changed'):
                    agent.cold_backup(owner)
            self.assertTrue(writes);self.assertEqual(agent.active()['phase'],'stopping')
            self.assertNotIn('archives',agent.active())
            self.assertFalse(list(Path(agent.active()['backup']).glob('*.tar')))

    def test_central_live_admission_and_poststart_commit_and_recovery_allow_data_append(self):
        for recovery in (False, True):
            with self.subTest(recovery=recovery), tempfile.TemporaryDirectory() as temporary:
                class ActiveCentral(FakeCentral):
                    running = True
                    def compose_run(self, item, *args, **kwargs):
                        self.calls.append((item['phase'], args))
                        if args[0] == 'stop': self.running = False
                        if args[0] == 'up': self.running = True
                    def quiesce_for_restore(self, item, remove=True, inspect_only=False):
                        if not inspect_only:self.running = False
                        super().quiesce_for_restore(item, remove, inspect_only=inspect_only)
                central = ActiveCentral(Path(temporary), fail=recovery)
                log = central.volume / '00-live.log';log.write_text('old log')
                trigger = central.volume / '99-trigger';trigger.write_text('stable')
                with self.append_on(trigger, log, lambda: central.running) as writes:
                    if recovery:
                        with self.assertRaisesRegex(w.Refused, 'previous images, data and availability recovered'):
                            central.execute('4.14.9', upgrade=True)
                    else:
                        self.assertTrue(central.execute('4.14.9', upgrade=True)['changed'])
                self.assertGreaterEqual(len(writes), 3)
                self.assertFalse(central.path.exists())
                manifest = json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
                self.assertEqual(manifest['phase'], 'recovered' if recovery else 'committed')
                self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')

    def test_agent_live_admission_activate_commit_and_recovery_use_layout_but_cold_stays_strict(self):
        for family in ('Debian', 'RedHat'):
            for recovery in (False, True):
                with self.subTest(family=family, recovery=recovery), RestoreScopeTests().agent(family) as (agent, native, path, _):
                    logs = path('/var/ossec/logs');logs.mkdir()
                    log = logs / 'ossec.log';log.write_text('old running log')
                    trigger = path('/etc/hosts')
                    owner = 'd' * 32;plan = w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True)
                    sync_file = w.sync_file
                    with self.append_on(trigger, log, lambda: native.active) as writes:
                        agent.reserve(owner, plan);agent.cold_backup(owner);agent.authorize_install(owner)
                        native.installed = '4.14.9-1'
                        agent.activate(owner)
                        if recovery:
                            agent.prepare_recovery(owner);native.installed = '4.14.1-1'
                            agent.restore_state(owner);agent.finish_recovery(owner)
                        else:
                            with mock.patch.object(w, 'sync_file', side_effect=lambda name: sync_file(path(name))):
                                agent.commit(owner)
                    self.assertGreaterEqual(len(writes), 3)
                    self.assertTrue(native.active);self.assertFalse(agent.path.exists())

    def test_live_layout_does_not_relax_exact_managed_key_or_config_hashes(self):
        for selected in ('/var/ossec/etc/client.keys', '/var/ossec/etc/ossec.conf'):
            with self.subTest(selected=selected), RestoreScopeTests().agent() as (agent, native, path, _):
                original = w.ClosedCapture.attrs; changed = False
                def attrs(filename):
                    nonlocal changed
                    if str(filename) == str(path('/etc/hosts')) and not changed:
                        path(selected).write_text('changed managed contents during layout');changed = True
                    return original(filename)
                with mock.patch.object(w.ClosedCapture, 'attrs', side_effect=attrs):
                    with self.assertRaisesRegex(w.Refused, 'capture file changed'):
                        agent.reserve('d' * 32, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                self.assertIsNone(agent.active());self.assertTrue(native.active)

    def test_layout_keeps_pre_stop_external_links_and_mount_refusals(self):
        for mutation in ('symlink', 'external-hardlink', 'nested-mount'):
            with self.subTest(mutation=mutation), RestoreScopeTests().agent() as (agent, native, path, root):
                data = path('/var/ossec/queue-data');data.write_text('persistent')
                if mutation == 'symlink': path('/var/ossec/queue').symlink_to(root, target_is_directory=True)
                elif mutation == 'external-hardlink': w.os.link(data, root / 'uncaptured-alias')
                else:
                    mount = path('/var/ossec/nested');mount.mkdir()
                    MOUNT_NAMESPACE['text'] += f'2 1 8:1 / {mount} rw - ext4 /dev/synthetic rw\n'
                with self.assertRaisesRegex(w.Refused, 'symlink escapes|dangling symlink|uncaptured external hardlink|unsupported mount'):
                    agent.reserve('d' * 32, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                self.assertIsNone(agent.active());self.assertTrue(native.active)
                self.assertFalse(any(call[:2] == ['systemctl','stop'] for call in native.calls))


class LayoutChurn:
    """Real changes to one directory of a running tree, one per call (kjelly/pilot#578).

    What a running stack does to its data directories: entries appear, disappear, are renamed, are rotated (renamed away and
    created again under the same name, with another inode), gain subdirectories, lose the last entry of a listing that was just
    taken, or the whole directory is replaced by another inode with the same entries. Every change is a real filesystem
    operation on a real directory; nothing is simulated in a stat result.
    """
    KINDS = ('create', 'delete', 'rename', 'subdir', 'rotate')
    ALL_KINDS = KINDS + ('vanish', 'replace')

    def __init__(self, folder, kinds=KINDS):
        self.folder, self.kinds, self.count = Path(folder), tuple(kinds), 0

    def step(self):
        kind = self.kinds[self.count % len(self.kinds)]
        self.count += 1
        number = self.count
        files = sorted(entry for entry in self.folder.iterdir() if entry.is_file())
        if kind == 'delete' and files: files[0].unlink()
        elif kind == 'rename' and files: files[0].rename(self.folder / ('r%d' % number))
        elif kind == 'subdir': (self.folder / ('d%d' % number)).mkdir()
        elif kind == 'rotate' and files:
            files[0].rename(self.folder / (files[0].name + '.old%d' % number))
            files[0].write_text('rotated: another inode under the same name')
        elif kind == 'vanish' and files:
            files[-1].unlink()
            (self.folder / ('g%d' % number)).write_text('a newer entry')
        elif kind == 'replace': self.swap(self.folder, number)
        else: (self.folder / ('n%d' % number)).write_text('a new entry')
        return kind

    @staticmethod
    def swap(folder, serial):
        """The directory becomes another inode with the same entries (it was renamed away and made again, as a rotation does)."""
        old = folder.with_name(folder.name + '.old%d' % serial)
        folder.rename(old)
        folder.mkdir()
        for entry in old.iterdir():
            if entry.is_file(): shutil.copy2(entry, folder / entry.name)


class LiveTree:
    """A tree whose directories are read in this order: a-hot (the one that churns), m-cold, zz-late."""
    def __init__(self, base, entries=5):
        self.base = Path(base)
        self.source = self.base / 'source'
        self.hot, self.cold, self.late = (self.source / name for name in ('a-hot', 'm-cold', 'zz-late'))
        for folder in (self.hot, self.cold, self.late):
            folder.mkdir(parents=True)
            for number in range(entries):
                (folder / ('f%d' % number)).write_text('entry %d' % number)
        self.specs, self.backup = {str(self.source): 'directory'}, self.base / 'private'

    def inspect(self, purpose='agent-capture', **kwargs):
        return w.ScopeLayout.inspect(self.specs, self.backup, purpose=purpose, **kwargs)


class LayoutHarness(unittest.TestCase):
    """What a layout walk does, observable: every entry it reads, every walk it starts, every wait. The clock is stopped."""
    SCHEDULE = [0.05, 0.1, 0.2, 0.4, 0.8]  # 0.05 doubled between the six rounds of one directory: 1.55 s in all
    ROUNDS = 6                              # the bound, spelled here so a behavior failure is not an AttributeError
    MEMBERSHIP = 'live layout directory membership changed during inspection'
    NAMESPACE = 'live layout namespace changed during inspection'
    UNREADABLE = 'complete live layout namespace is unreadable or changed'
    SPECIAL = 'layout contains an unsupported special file'
    ABSENT = 'live layout absent source appeared during inspection'

    @contextlib.contextmanager
    def driven(self, on_read=None, sleeping=False, on_sleep=None):
        sleeps, walks, reads = [], [], []
        def sleep(seconds):
            sleeps.append(seconds)
            if on_sleep: on_sleep()
        original = w.ClosedCapture.attrs
        def attrs(filename):
            reads.append(Path(filename))
            if on_read: on_read(Path(filename))
            return original(filename)
        patches = [mock.patch.object(w.ClosedCapture, 'attrs', side_effect=attrs)]
        if hasattr(w.ScopeLayout, 'walk'):
            real_walk = w.ScopeLayout.walk
            def walk(roots, purpose):
                walks.append(purpose)
                return real_walk(roots, purpose)
            patches.append(mock.patch.object(w.ScopeLayout, 'walk', walk))
        if not sleeping: patches.append(mock.patch.object(w.time, 'sleep', side_effect=sleep))
        with contextlib.ExitStack() as stack:
            for patch in patches: stack.enter_context(patch)
            yield types.SimpleNamespace(sleeps=sleeps, walks=walks, reads=reads)

    def assertSleeps(self, run, expected):
        self.assertEqual([round(value, 6) for value in run.sleeps], expected)

    @staticmethod
    def when_read(folder, action):
        """A hook for driven(): action(n) runs when the n-th entry of `folder` (counted over the whole run) is read."""
        count = 0
        def hook(path):
            nonlocal count
            if path.parent == folder:
                count += 1
                action(count)
        return hook


class LiveLayoutChurnTests(LayoutHarness):
    """kjelly/pilot#578: a running stack never holds still, so a live layout is consistent per directory, not per tree.

    The tests change real directories from inside the walk (deterministically) and from a real thread, and read what the walk
    returned or refused. Persistent violations (the other half of every control) are refused as before.
    """

    def test_the_bounds_are_pinned(self):
        self.assertEqual(w.ScopeLayout.DIR_ROUNDS, self.ROUNDS)
        self.assertEqual(len(self.SCHEDULE), self.ROUNDS - 1)
        self.assertEqual(w.ScopeLayout.DIR_WAIT_FIRST, 0.05)
        self.assertEqual(w.ScopeLayout.WALK_ATTEMPTS, 3)
        longest = sum(w.ScopeLayout.DIR_WAIT_FIRST * 2 ** step for step in range(w.ScopeLayout.DIR_ROUNDS - 1))
        self.assertAlmostEqual(longest, 1.55)
        self.assertLessEqual(longest, 2.0, 'one directory waits at most this long; do not enlarge it quietly')
        # The same bound the FD table of a process gets: one definition of "how long a live thing may keep changing".
        self.assertEqual((w.ScopeLayout.DIR_ROUNDS, w.ScopeLayout.DIR_WAIT_FIRST), (w.ReaderSource.FD_ROUNDS, w.ReaderSource.FD_WAIT_FIRST))

    def test_churn_in_a_directory_that_was_read_earlier_never_refuses_any_purpose(self):
        for purpose in w.ScopeLayout.PURPOSES:
            with self.subTest(purpose=purpose), tempfile.TemporaryDirectory() as base:
                tree = LiveTree(base)
                churn = LayoutChurn(tree.hot)
                before = sorted(os.listdir(tree.hot))
                with self.driven(self.when_read(tree.late, lambda n: churn.step())) as run:
                    layout = tree.inspect(purpose)
                self.assertEqual(churn.count, 5, 'every kind of change happened while the walk was in the other directories')
                self.assertNotEqual(sorted(os.listdir(tree.hot)), before, 'the hot directory really changed')
                # hot was consistent when it was read: what is recorded is what it held then, and nobody had to wait for it.
                self.assertEqual(layout['nodes'][str(tree.hot)]['children'], before)
                self.assertEqual(sorted(path for path in layout['nodes'] if Path(path).parent == tree.late),
                                 sorted(str(tree.late / name) for name in os.listdir(tree.late)))
                self.assertEqual((run.walks, run.sleeps), ([purpose], []))
                self.assertEqual((layout['sealed'], layout['purpose']), (False, 'live-layout-only'))

    def test_each_kind_of_change_in_a_directory_read_earlier_is_tolerated(self):
        for kind in LayoutChurn.KINDS:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as base:
                tree = LiveTree(base)
                churn = LayoutChurn(tree.hot, (kind,))
                with self.driven(self.when_read(tree.late, lambda n: churn.step())) as run:
                    tree.inspect()
                self.assertEqual((churn.count, run.walks, run.sleeps), (5, ['agent-capture'], []))

    def test_a_directory_that_changes_while_it_is_read_is_read_again(self):
        # Each kind is one of the old refusals: an entry added, renamed, removed or rotated while the directory was read
        # (membership), a listed entry that was gone when it was read (unreadable), the directory itself replaced by another
        # inode with the same entries (namespace).
        for kind in LayoutChurn.ALL_KINDS:
            for changed in range(self.ROUNDS):
                with self.subTest(kind=kind, rounds_that_change=changed), tempfile.TemporaryDirectory() as base:
                    tree = LiveTree(base)
                    churn = LayoutChurn(tree.hot, (kind,))
                    rounds, fired = 0, set()
                    def hook(path):
                        nonlocal rounds
                        if path == tree.hot: rounds += 1
                        elif path.parent == tree.hot and rounds <= changed and rounds not in fired:
                            fired.add(rounds); churn.step()
                    with self.driven(hook) as run:
                        layout = tree.inspect()
                    self.assertEqual(rounds, changed + 1, 'one more round, which was quiet')
                    self.assertSleeps(run, self.SCHEDULE[:changed])
                    self.assertEqual(run.walks, ['agent-capture'], 'no second walk of the tree was needed')
                    final = os.lstat(tree.hot)
                    node = layout['nodes'][str(tree.hot)]
                    self.assertEqual(node['children'], sorted(os.listdir(tree.hot)), 'the quiet round is what is recorded')
                    self.assertEqual(node['scope_identity'][:2], [final.st_dev, final.st_ino], 'and it is the directory that is there now')
                    for name in node['children']:
                        self.assertIn(str(tree.hot / name), layout['nodes'])

    def test_a_directory_that_never_settles_is_refused_with_each_of_the_three_texts(self):
        for text, kind in ((self.MEMBERSHIP, 'create'), (self.UNREADABLE, 'vanish'), (self.NAMESPACE, 'replace')):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as base:
                tree = LiveTree(base)
                churn = LayoutChurn(tree.hot, (kind,))
                rounds = 0
                def hook(path):
                    nonlocal rounds
                    if path == tree.hot: rounds += 1
                    elif path == tree.hot / 'f0': churn.step()
                with self.driven(hook) as run:
                    with self.assertRaises(w.Refused) as caught:
                        tree.inspect('central-pre-stop')
                self.assertEqual(str(caught.exception), '%s [central-pre-stop] compose-dir:/a-hot rounds=6' % text)
                self.assertEqual(rounds, self.ROUNDS, 'six reads of the directory and no more')
                self.assertSleeps(run, self.SCHEDULE)
                self.assertAlmostEqual(sum(run.sleeps), 1.55)
                self.assertEqual(run.walks, ['central-pre-stop'], 'a directory that does not settle does not buy a second walk')
                self.assertEqual(w.typed_error('refused', str(caught.exception))['error'], str(caught.exception))

    def test_the_refusal_names_the_purpose_the_volume_or_the_compose_directory_and_the_directory(self):
        for purpose in w.ScopeLayout.PURPOSES:
            with self.subTest(purpose=purpose), tempfile.TemporaryDirectory() as base:
                volume = Path(base) / 'docker-data/volumes/single-node_wazuh_logs/_data'
                compose = Path(base) / 'managed/wazuh-docker-4.14.1/single-node'
                (volume / 'alerts/2026').mkdir(parents=True); compose.mkdir(parents=True)
                (volume / 'alerts/2026/a.json').write_text('x'); (compose / 'docker-compose.yml').write_text('x')
                specs = {str(compose): 'directory', str(volume): 'directory'}
                for folder, where in ((volume / 'alerts/2026', 'single-node_wazuh_logs:/alerts/2026'),
                                      (compose, ('compose-dir' if purpose.startswith('central-') else 'single-node') + ':/')):
                    count = 0
                    def hook(path):
                        nonlocal count
                        if path.parent == folder: count += 1; (folder / ('n%d' % count)).write_text('new')
                    with self.driven(hook):
                        with self.assertRaises(w.Refused) as caught:
                            w.ScopeLayout.inspect(specs, Path(base) / 'private', purpose=purpose)
                    self.assertEqual(str(caught.exception), '%s [%s] %s rounds=6' % (self.MEMBERSHIP, purpose, where))

    def test_the_refusal_is_typed_clean_bounded_and_never_names_an_entry(self):
        sentinel = 'secret-entry-' + secrets.token_hex(8)
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            deep = tree.hot / ('x' * 70) / ('y"{}\\é\n' * 12)
            deep.mkdir(parents=True)
            (deep / sentinel).write_text('x'); (deep / 'other').write_text('x')
            count = 0
            def hook(path):
                nonlocal count
                if path.parent == deep: count += 1; (deep / ('n%d' % count)).write_text('new')
            with self.driven(hook):
                with self.assertRaises(w.Refused) as caught:
                    tree.inspect('agent-managed')
            text = str(caught.exception)
            self.assertRegex(text, r'^[ !#-\[\]-z|~]*$', 'the typed refusal needs no escaping')
            self.assertEqual(w.typed_error('refused', text)['error'], text)
            self.assertLessEqual(len(text), w.TYPED_ERROR_LIMIT)
            self.assertTrue(text.startswith(self.MEMBERSHIP + ' [agent-managed] source:...'), text)
            self.assertTrue(text.endswith(' rounds=6'))
            self.assertNotIn(sentinel, text)
            self.assertNotIn('other', text)
            self.assertNotIn(str(base), text, 'no absolute path of the host')

    def test_a_persistent_closure_violation_is_refused_with_its_original_text_after_the_bounded_walks(self):
        # Aliases and links relate entries that were read at different moments, so the walk is repeated (WALK_ATTEMPTS in all)
        # before such an inconsistency is believed; a violation that is really there fails every attempt, with the closure's own
        # text and nothing appended, and is not waited for.
        for case, expected in (('escape', 'capture symlink escapes or has an unrecorded target'),
                               ('dangling', 'capture contains a dangling symlink'),
                               ('external-hardlink', 'capture has an uncaptured external hardlink alias')):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as base:
                tree = LiveTree(base)
                outside = Path(base) / 'outside'; outside.mkdir()
                if case == 'escape': (tree.cold / 'out').symlink_to(outside, target_is_directory=True)
                elif case == 'dangling': (tree.cold / 'up').symlink_to('../..')
                else: os.link(tree.cold / 'f0', Path(base) / 'outside-alias')
                churn = LayoutChurn(tree.hot, ('create', 'delete', 'rename', 'subdir'))
                with self.driven(self.when_read(tree.late, lambda n: churn.step())) as run:
                    with self.assertRaises(w.Refused) as caught:
                        tree.inspect()
                self.assertEqual(str(caught.exception), expected + ' [agent-capture]', 'the original text, then only the inspection')
                self.assertEqual(run.walks, ['agent-capture'] * w.ScopeLayout.WALK_ATTEMPTS)
                self.assertEqual(run.sleeps, [], 'a repeated walk is not preceded by a wait')

    def test_special_files_mounts_absent_sources_and_unreadable_entries_are_refused_without_a_second_walk(self):
        saved = MOUNT_NAMESPACE['text']
        try:
            for case, expected in (('fifo', r'^layout contains an unsupported special file \[agent-capture\] source:/m-cold$'),
                                   ('mount', r'unsupported mount or nested mount \[agent-capture\]$'),
                                   ('mount-appears-during-the-walk', r'unsupported mount or nested mount \[agent-capture\]$'),
                                   ('absent-source-appears', r'^live layout absent source appeared during inspection \[agent-capture\] absent-source:/$'),
                                   ('unreadable', r'^complete live layout namespace is unreadable or changed \[agent-capture\] source:/m-cold$')):
                with self.subTest(case=case), tempfile.TemporaryDirectory() as base:
                    tree = LiveTree(base)
                    specs, missing = dict(tree.specs), ()
                    absent = Path(base) / 'absent-source'  # a root that is not there when the walk starts, listed before the source
                    mount_row = '2 1 8:1 / %s rw - ext4 /dev/synthetic rw\n' % tree.cold
                    def hook(path):
                        if path.parent != tree.late: return
                        if case == 'mount-appears-during-the-walk': MOUNT_NAMESPACE['text'] = saved + mount_row
                        if case == 'absent-source-appears': absent.mkdir(exist_ok=True)
                    def fail_one(path):
                        if case == 'unreadable' and path == tree.cold / 'f1': raise PermissionError(errno.EACCES, 'denied')
                        hook(path)
                    if case == 'fifo': os.mkfifo(tree.cold / 'pipe')
                    if case == 'mount': MOUNT_NAMESPACE['text'] = saved + mount_row
                    if case == 'absent-source-appears': specs, missing = {str(absent): 'directory', **specs}, (str(absent),)
                    with self.driven(fail_one) as run:
                        with self.assertRaisesRegex(w.Refused, expected):
                            w.ScopeLayout.inspect(specs, tree.backup, missing=missing, purpose='agent-capture')
                    self.assertEqual(run.sleeps, [])
                    self.assertLessEqual(len(run.walks), 1, 'refused at once: at most the one walk that met it')
                    MOUNT_NAMESPACE['text'] = saved
        finally:
            MOUNT_NAMESPACE['text'] = saved

    def test_a_directory_swapped_for_a_link_to_outside_is_never_followed_or_returned(self):
        # Replaced before its own read: the parent listed a directory, the link is what is read, and it is not descended into.
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            outside = Path(base) / 'outside'; (outside / 'secret-dir').mkdir(parents=True)
            (outside / 'f0').write_text('outside data')
            swapped = False
            def swap(path):
                nonlocal swapped
                if path == tree.hot / 'f4' and not swapped:  # the last read before m-cold
                    swapped = True
                    tree.cold.rename(tree.source / 'm-cold.real'); tree.cold.symlink_to(outside, target_is_directory=True)
            scanned, real_scandir = [], os.scandir
            def scandir(path):
                scanned.append(str(path)); return real_scandir(path)
            with self.driven(swap) as run, mock.patch.object(w.os, 'scandir', scandir):
                with self.assertRaisesRegex(w.Refused, 'capture symlink escapes or has an unrecorded target'):
                    tree.inspect()
            self.assertTrue(swapped)
            self.assertFalse([name for name in scanned if str(outside) in name], 'the directory outside was never listed')
            self.assertFalse([path for path in run.reads if str(outside) in str(path)], 'and none of its entries was read')
        # Replaced after its own read, while the walk was below it: what was read through the link is never returned.
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            (tree.late / 'sub').mkdir()
            outside = Path(base) / 'outside'; (outside / 'sub').mkdir(parents=True)
            swapped = False
            def swap_late(path):
                nonlocal swapped
                if path == tree.late / 'sub' and not swapped:
                    swapped = True
                    tree.late.rename(Path(base) / 'real-late'); tree.late.symlink_to(outside, target_is_directory=True)
            with self.driven(swap_late) as run:
                with self.assertRaisesRegex(w.Refused, 'capture symlink escapes or has an unrecorded target'):
                    tree.inspect()
            self.assertTrue(swapped)
            self.assertEqual(run.walks, ['agent-capture'] * w.ScopeLayout.WALK_ATTEMPTS)

    def test_relations_between_directories_read_at_different_moments_settle_in_a_second_walk(self):
        # (walks, waits) of each case. The walk is repeated for what relates two directories; a directory whose own entry
        # vanished is read again after one short wait.
        for case, expected in (('link-target-created', (2, [])), ('hardlink-removed', (2, [0.05])),
                               ('hardlink-added', (2, [0.05])), ('symlink-retargeted', (1, []))):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as base:
                tree = LiveTree(base)
                fired = []
                def once(action):
                    def hook(path):
                        if path.parent == tree.late and not fired: fired.append(path); action()
                    return hook
                if case == 'link-target-created':
                    # a-hot was read, then a link to a file that did not exist yet is read, then the file appears there.
                    (tree.late / 'cur').symlink_to('../a-hot/newest')
                    hook = once(lambda: (tree.hot / 'newest').write_text('appeared after a-hot was read'))
                elif case == 'hardlink-removed':
                    os.link(tree.hot / 'f0', tree.late / 'alias-of-f0')
                    hook = once(lambda: (tree.late / 'alias-of-f0').unlink())
                elif case == 'hardlink-added':
                    hook = once(lambda: os.link(tree.hot / 'f0', tree.late / 'alias-of-f0'))
                else:
                    # The 4th refusal of the old walk ("symlink target changed"): a link retargeted after it was read.
                    (tree.cold / 'current').symlink_to('../a-hot/f0')
                    hook = once(lambda: ((tree.cold / 'current').unlink(), (tree.cold / 'current').symlink_to('../a-hot/f1')))
                with self.driven(hook) as run:
                    layout = tree.inspect()
                self.assertEqual(len(fired), 1)
                self.assertEqual((len(run.walks), [round(value, 6) for value in run.sleeps]), expected)
                self.assertEqual(layout['nodes'][str(tree.source)]['type'], 'directory')

    def test_a_directory_replaced_after_its_read_is_read_in_a_second_walk(self):
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            serial = 0
            def swap(n):
                nonlocal serial
                if n == 1: serial += 1; LayoutChurn.swap(tree.hot, serial)
            with self.driven(self.when_read(tree.late, swap)) as run:
                layout = tree.inspect()
            self.assertEqual(run.walks, ['agent-capture'] * 2)
            final = os.lstat(tree.hot)
            self.assertEqual(layout['nodes'][str(tree.hot)]['scope_identity'][:2], [final.st_dev, final.st_ino])
        # Replaced during every walk, it is refused with the text of a moved namespace and the number of walks it took.
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            serial = 0
            def keep_swapping(path):
                nonlocal serial
                if path == tree.late / 'f0': serial += 1; LayoutChurn.swap(tree.hot, serial)
            with self.driven(keep_swapping) as run:
                with self.assertRaises(w.Refused) as caught:
                    tree.inspect('central-post-switch')
            self.assertEqual(str(caught.exception), '%s [central-post-switch] compose-dir:/a-hot rounds=3' % self.NAMESPACE)
            self.assertEqual(run.walks, ['central-post-switch'] * w.ScopeLayout.WALK_ATTEMPTS)

    def test_the_cold_capture_is_as_strict_as_before_under_the_same_change(self):
        for sealed in (False, True):
            with self.subTest(sealed=sealed), tempfile.TemporaryDirectory() as base:
                tree = LiveTree(base)
                churn = LayoutChurn(tree.hot, ('subdir',))
                with self.driven(self.when_read(tree.late, lambda n: churn.step() if n == 1 else None)) as run:
                    with self.assertRaisesRegex(w.Refused, 'capture metadata changed'):
                        w.ClosedCapture.take(tree.specs, tree.backup, sealed=sealed)
                self.assertEqual((churn.count, run.sleeps, run.walks), (1, [], []), 'refused at once, no wait, not walked again')
        # The very same change, once, is accepted by the live layout.
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            churn = LayoutChurn(tree.hot, ('subdir',))
            with self.driven(self.when_read(tree.late, lambda n: churn.step() if n == 1 else None)):
                self.assertEqual(tree.inspect()['purpose'], 'live-layout-only')
            self.assertEqual(churn.count, 1)

    def test_an_outside_alias_made_after_its_file_was_read_is_left_to_the_next_check_and_the_cold_capture(self):
        # The one thing the per-directory read no longer sees: the old walk compared every link count again at the end, so an
        # alias created outside the tree DURING the walk was caught by that walk. It is persistent, so the next live inspection
        # (the stop is preceded by one) and the strict capture of the stopped stack refuse it; nothing about the data changes.
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            alias = Path(base) / 'outside-alias'
            with self.driven(self.when_read(tree.late, lambda n: os.link(tree.hot / 'f0', alias) if n == 1 else None)):
                tree.inspect()
            self.assertTrue(alias.exists())
            with self.assertRaisesRegex(w.Refused, 'uncaptured external hardlink alias'):
                tree.inspect()
            with self.assertRaisesRegex(w.Refused, 'uncaptured external hardlink alias'):
                w.ClosedCapture.take(tree.specs, tree.backup)

    def test_a_persistent_outside_alias_hidden_by_a_cross_directory_rename_is_accepted_live_and_refused_by_every_later_check(self):
        # kjelly/pilot#578, a limit the independent review found. This test records the CURRENT behavior; it does not claim it is
        # safe. A file with a persistent hardlink outside the tree (link count 2) is renamed from a directory that was already read
        # (A) into one that is not read yet (B). The walk records the same inode twice, as A/f (as it was read) and B/f (as it was
        # found): that is a hardlink group of two for a link count of two, so the closure sees no outside alias and the live
        # inspection accepts. The old whole-tree walk refused the same tree because A's listing had changed.
        # What still sees the alias: the next live inspection (central-pre-stop runs right before `docker stop`, and a still tree
        # has no rename to hide behind), the strict capture of the stopped stack and the recovery's own scope check (the same
        # closure). The last one matters: if the alias got past both live inspections, the stack is stopped when the cold
        # capture refuses, and recovery refuses it again, so that path ends in `AND recovery failed`, not in a restart.
        def build(base):
            source, outside = Path(base) / 'source', Path(base) / 'outside'
            for folder in (source / 'A', source / 'B', outside): folder.mkdir(parents=True)
            (source / 'A' / 'f').write_text('data')
            os.link(source / 'A' / 'f', outside / 'alias')
            return source, outside / 'alias', {str(source): 'directory'}, Path(base) / 'private'
        ALIAS = 'capture has an uncaptured external hardlink alias'
        with tempfile.TemporaryDirectory() as base:
            source, alias, specs, backup = build(base)
            done = []
            def rename(path):
                if path == source / 'B' and not done:
                    done.append(path); os.rename(source / 'A' / 'f', source / 'B' / 'f')
            with self.driven(rename) as run:
                layout = w.ScopeLayout.inspect(specs, backup, purpose='central-admission')
            moved = source / 'B' / 'f'
            self.assertEqual((len(done), run.walks, run.sleeps), (1, ['central-admission'], []), 'accepted at once: not refused, not walked again, nobody waited')
            self.assertFalse(os.path.lexists(source / 'A' / 'f'))
            self.assertEqual(os.lstat(moved).st_nlink, 2)
            self.assertTrue(os.path.samefile(moved, alias), 'the outside alias is there, and it is the same inode')
            # Why it was accepted: the file is recorded at BOTH names, so the group is as large as the link count.
            self.assertIn(str(source / 'A' / 'f'), layout['nodes'], 'the stale record of the name it had when it was read')
            self.assertIn(str(moved), layout['nodes'])
            self.assertEqual(layout['hardlinks'], [sorted([str(source / 'A' / 'f'), str(moved)])])
            # The state that is left is a still tree with an outside alias, and every later check refuses it.
            for purpose in ('central-pre-stop', 'central-post-switch'):
                with self.subTest(next_live_inspection=purpose), self.driven() as again:
                    with self.assertRaises(w.Refused) as caught:
                        w.ScopeLayout.inspect(specs, backup, purpose=purpose)
                self.assertEqual(str(caught.exception), '%s [%s]' % (ALIAS, purpose))
                self.assertEqual(again.walks, [purpose] * w.ScopeLayout.WALK_ATTEMPTS)
            for purpose in ('central-recovery-scope', 'central-pre-switch'):
                with self.subTest(recovery_check=purpose):
                    with self.assertRaises(w.Refused) as caught:
                        w.ScopeLayout.inspect(specs, backup, missing=tuple(specs), purpose=purpose)
                    self.assertEqual(str(caught.exception), '%s [%s]' % (ALIAS, purpose))
            for sealed in (False, True):
                with self.subTest(cold_capture_sealed=sealed):
                    with self.assertRaises(w.Refused) as caught:
                        w.ClosedCapture.take(specs, backup, sealed=sealed)
                    self.assertEqual(str(caught.exception), ALIAS)
        # Control: the same tree without the rename is refused by the very first live inspection, after the closure walked it again.
        with tempfile.TemporaryDirectory() as base:
            source, alias, specs, backup = build(base)
            with self.driven() as run:
                with self.assertRaises(w.Refused) as caught:
                    w.ScopeLayout.inspect(specs, backup, purpose='central-admission')
            self.assertEqual(str(caught.exception), ALIAS + ' [central-admission]')
            self.assertEqual((run.walks, run.sleeps), (['central-admission'] * w.ScopeLayout.WALK_ATTEMPTS, []))
        # The strict capture is not a way around it either: the same rename while the stopped stack is captured is a changed tree.
        with tempfile.TemporaryDirectory() as base:
            source, alias, specs, backup = build(base)
            done = []
            def rename_cold(path):
                if path == source / 'B' and not done:
                    done.append(path); os.rename(source / 'A' / 'f', source / 'B' / 'f')
            with self.driven(rename_cold):
                with self.assertRaisesRegex(w.Refused, 'capture metadata changed'):
                    w.ClosedCapture.take(specs, backup)
            self.assertEqual(len(done), 1)

    def test_a_directory_that_vanishes_after_its_parent_was_read_is_tolerated_but_a_vanished_root_is_refused(self):
        # The parent listed `sub` and read it as a directory; before `sub` itself was read it was gone. That is a directory that
        # went away a moment later: it is not recorded, nobody waits and the tree is not walked again.
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            (tree.cold / 'sub').mkdir()
            (tree.cold / 'sub' / 'x').write_text('x')
            gone = []
            def hook(path):
                if path == tree.cold / 'sub' and not gone:
                    gone.append(path)
                    (tree.cold / 'sub' / 'x').unlink(); (tree.cold / 'sub').rmdir()
            with self.driven(hook) as run:
                layout = tree.inspect()
            self.assertEqual(len(gone), 1)
            self.assertNotIn(str(tree.cold / 'sub'), layout['nodes'])
            self.assertNotIn(str(tree.cold / 'sub' / 'x'), layout['nodes'])
            self.assertEqual((run.walks, run.sleeps), (['agent-capture'], []))
        # Control: the same disappearance of a ROOT is not "a moment later": the source of the whole layout is gone.
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            gone = []
            def vanish_root(path):
                if path == tree.source and not gone:
                    gone.append(path); shutil.rmtree(tree.source)
            with self.driven(vanish_root) as run:
                with self.assertRaises(w.Refused) as caught:
                    tree.inspect()
            self.assertEqual(str(caught.exception), self.UNREADABLE + ' [agent-capture] source:/')
            self.assertEqual((len(gone), run.sleeps), (1, []), 'refused at once, nobody waited')
            self.assertLessEqual(len(run.walks), 1)

    def test_a_directory_deleted_after_it_was_read_is_read_in_a_second_walk_and_never_left_in_the_layout(self):
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            (tree.hot / 'sub').mkdir(); (tree.hot / 'sub' / 'x').write_text('x')
            fired = []
            def hook(path):
                if path.parent == tree.late and not fired:
                    fired.append(path)
                    (tree.hot / 'sub' / 'x').unlink(); (tree.hot / 'sub').rmdir()
            with self.driven(hook) as run:
                layout = tree.inspect()
            self.assertEqual(len(fired), 1)
            self.assertEqual(run.walks, ['agent-capture'] * 2, 'the recorded directory was gone: one more walk, which is the quiet one')
            self.assertEqual(run.sleeps, [])
            self.assertNotIn(str(tree.hot / 'sub'), layout['nodes'], 'no stale node for a directory that is not there')
            self.assertNotIn(str(tree.hot / 'sub' / 'x'), layout['nodes'])
            self.assertEqual(layout['nodes'][str(tree.hot)]['children'], sorted(os.listdir(tree.hot)))
        # A different recorded directory is deleted during every walk: refused with the namespace text and the walks it took.
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            for number in (1, 2, 3): (tree.hot / ('s%d' % number)).mkdir()
            walk = 0
            def hook(path):
                nonlocal walk
                if path == tree.late:
                    walk += 1; (tree.hot / ('s%d' % walk)).rmdir()
            with self.driven(hook) as run:
                with self.assertRaises(w.Refused) as caught:
                    tree.inspect('central-post-switch')
            self.assertEqual(str(caught.exception), '%s [central-post-switch] compose-dir:/a-hot/s3 rounds=3' % self.NAMESPACE)
            self.assertEqual(run.walks, ['central-post-switch'] * w.ScopeLayout.WALK_ATTEMPTS)

    def test_a_file_or_subtree_moved_into_a_directory_already_read_is_left_to_the_next_check_and_the_cold_capture(self):
        # Same class as the outside alias above: a move from a directory not read yet into one that was read is not in the layout
        # of this walk (the old walk refused it through the directory's changed listing). The consumers that were checked
        # do not treat the layout as a snapshot (admission_capture has no reader; ReaderSource classifies a descriptor by its
        # inode when it uses it; agent managed files are re-verified with their strict identity), but ReaderSource.groups,
        # ReaderNamespace's inode set and agent_socket_gate read it as a set of what exists, so a file this walk missed is only
        # tolerated off the source paths (an outside alias, a socket created after its directory was read). The next live
        # inspection (one precedes the stop) and the cold capture of the stopped stack see it.
        for what in ('file', 'subtree'):
            def build(base):
                tree = LiveTree(base)
                (tree.late / 'sub').mkdir(); (tree.late / 'sub' / 'x').write_text('x')
                done = []
                def mover(path):
                    if path == tree.late and not done:
                        done.append(path)
                        if what == 'file': os.rename(tree.late / 'f0', tree.hot / 'moved')
                        else: os.rename(tree.late / 'sub', tree.hot / 'sub')
                return tree, done, mover
            moved = {'file': [('a-hot', 'moved')], 'subtree': [('a-hot', 'sub'), ('a-hot', 'sub/x')]}[what]
            gone = {'file': [('zz-late', 'f0')], 'subtree': [('zz-late', 'sub'), ('zz-late', 'sub/x')]}[what]
            with self.subTest(what=what), tempfile.TemporaryDirectory() as base:
                tree, done, mover = build(base)
                with self.driven(mover) as run:
                    layout = tree.inspect()
                self.assertEqual((len(done), run.walks, run.sleeps), (1, ['agent-capture'], []), 'not refused, not walked again')
                for folder, name in moved + gone:
                    self.assertNotIn(str(tree.source / folder / name), layout['nodes'], 'the layout of this walk has neither place')
                for folder, name in moved:
                    self.assertTrue(os.path.lexists(tree.source / folder / name), 'and it exists now')
                # The next live inspection sees it where it is.
                again = tree.inspect()
                for folder, name in moved:
                    self.assertIn(str(tree.source / folder / name), again['nodes'])
            with self.subTest(what=what, capture='cold'), tempfile.TemporaryDirectory() as base:
                tree, done, mover = build(base)
                with self.driven(mover) as run:
                    with self.assertRaisesRegex(w.Refused, 'capture metadata changed'):
                        w.ClosedCapture.take(tree.specs, tree.backup)
                self.assertEqual((len(done), run.sleeps), (1, []), 'the same move is refused at once by the strict capture')

    def test_a_file_replaced_by_a_new_inode_after_its_scan_is_left_to_the_next_check_and_the_cold_capture(self):
        # The layout keeps the identity the file had when it was read; the old walk compared it again at the end and refused.
        # A reader that uses an inode proves it again with its own strict identity, so the stale record grants nothing.
        def build(base):
            tree = LiveTree(base)
            done = []
            def replace(path):
                if path == tree.late and not done:
                    done.append(path)
                    spare = Path(base) / 'spare'; spare.write_text('another inode under the same name')
                    os.replace(spare, tree.hot / 'f0')
            return tree, done, replace
        with tempfile.TemporaryDirectory() as base:
            tree, done, replace = build(base)
            before = os.lstat(tree.hot / 'f0').st_ino
            with self.driven(replace) as run:
                layout = tree.inspect()
            now = os.lstat(tree.hot / 'f0')
            self.assertEqual((len(done), run.walks, run.sleeps), (1, ['agent-capture'], []), 'not refused, not walked again')
            self.assertEqual(layout['nodes'][str(tree.hot / 'f0')]['scope_identity'][:2], [now.st_dev, before], 'the identity it had when it was read')
            self.assertNotEqual(before, now.st_ino)
            # The next live inspection records the file that is there.
            again = tree.inspect()
            self.assertEqual(again['nodes'][str(tree.hot / 'f0')]['scope_identity'][:2], [now.st_dev, now.st_ino])
        with tempfile.TemporaryDirectory() as base:
            tree, done, replace = build(base)
            with self.driven(replace) as run:
                with self.assertRaisesRegex(w.Refused, 'capture metadata changed'):
                    w.ClosedCapture.take(tree.specs, tree.backup)
            self.assertEqual((len(done), run.sleeps), (1, []))

    def test_the_layout_of_a_quiet_tree_is_exactly_what_it_was(self):
        with tempfile.TemporaryDirectory() as base:
            base = os.path.realpath(base)
            source = Path(base) / 'source'
            (source / 'alerts/2026/Dec').mkdir(parents=True); (source / 'empty').mkdir(); (source / 'api').mkdir()
            (source / 'alerts/2026/Dec/ossec-alerts-13.json').write_text('{"a":1}')
            os.link(source / 'alerts/2026/Dec/ossec-alerts-13.json', source / 'alerts/alerts.json')
            (source / 'alerts/current').symlink_to('2026/Dec/ossec-alerts-13.json')
            (source / 'api/api.log').write_text('log')
            try: os.setxattr(source / 'api/api.log', 'user.pilot-test', b'value')
            except OSError: pass  # this filesystem has no user xattrs: the comparison below is of whatever attrs() reads
            layout = w.ScopeLayout.inspect({str(source): 'directory'}, Path(base) / 'private', purpose='reader-source')
            expected = []
            def walk(path):
                expected.append(str(path))
                if path.is_dir() and not path.is_symlink():
                    for name in sorted(os.listdir(path)): walk(path / name)
            walk(source)
            self.assertEqual(list(layout['nodes']), expected, 'the same nodes in the same (pre-order) sequence')
            groups = {}
            for name, node in layout['nodes'].items():
                info = os.lstat(name)
                kind = {stat.S_IFDIR: 'directory', stat.S_IFREG: 'file', stat.S_IFLNK: 'symlink'}[stat.S_IFMT(info.st_mode)]
                keys = {'type', 'scope_identity', 'identity', 'xattrs'} | {'directory': {'children'}, 'symlink': {'target', 'resolved'}}.get(kind, set())
                self.assertEqual(set(node), keys, name)
                self.assertEqual(node['type'], kind)
                self.assertEqual(node['scope_identity'], [info.st_dev, info.st_ino, info.st_nlink, stat.S_IFMT(info.st_mode)])
                self.assertEqual(node['identity'], w.ClosedCapture.identity(info))
                self.assertEqual(node['xattrs'], w.ClosedCapture.attrs(name))
                if kind == 'directory': self.assertEqual(node['children'], sorted(os.listdir(name)))
                if kind == 'symlink': self.assertEqual(node['target'], os.readlink(name))
                if kind == 'file': groups.setdefault((info.st_dev, info.st_ino), []).append(name)
            self.assertEqual(layout['hardlinks'], [sorted(aliases) for aliases in groups.values() if len(aliases) > 1])
            self.assertEqual(layout['nodes'][str(source / 'alerts/current')]['resolved'], str(source / 'alerts/2026/Dec/ossec-alerts-13.json'))
            self.assertEqual((layout['roots'], layout['absent'], layout['sealed'], layout['purpose']),
                             ({str(source): 'directory'}, [], False, 'live-layout-only'))
            # What the readers make of it.
            proc = Path(base) / 'proc'; (proc / 'self').mkdir(parents=True)
            (proc / 'self/mountinfo').write_text(MOUNT_NAMESPACE['text'])
            capability = w.ReaderSource(source, Path(base) / 'private', proc)
            self.assertEqual(capability.groups, groups)
            info = os.lstat(source / 'alerts/2026/Dec/ossec-alerts-13.json')
            self.assertEqual(capability.current, (info.st_dev, info.st_ino))
            namespace = w.ReaderNamespace(source, Path(base) / 'spool', layout, w.MountTable(MOUNT_NAMESPACE['text']))
            self.assertEqual(namespace.inodes, set(groups))

    # kjelly/pilot#578 (review): two more ways a directory or a link is replaced while it is read, which a running stack does as
    # often as it removes an entry: a directory becomes a FILE between its listing and its read (NotADirectoryError), and a
    # symlink becomes a regular file between its lstat and its readlink (EINVAL). Both are churn like a vanished entry (CHURN):
    # the directory is read again, and only one that never settles is refused. An error that says the entry CANNOT be read
    # (PermissionError, EIO, EINVAL from anywhere but readlink) is still refused at once, at the same points.

    def test_a_directory_replaced_by_a_file_while_it_is_read_is_read_again(self):
        for where in ('before-its-listing', 'while-its-entries-are-read'):
            with self.subTest(where=where), tempfile.TemporaryDirectory() as base:
                tree = LiveTree(base)
                done = []
                def hook(path):
                    if not done and path == (tree.hot if where == 'before-its-listing' else tree.hot / 'f1'):
                        done.append(path)
                        shutil.rmtree(tree.hot); tree.hot.write_text('now a file')
                with self.driven(hook) as run:
                    layout = tree.inspect()
                self.assertEqual(len(done), 1)
                self.assertEqual(layout['nodes'][str(tree.hot)]['type'], 'file', 'read again: what is there now is what is recorded')
                self.assertEqual([name for name in layout['nodes'] if Path(name).parent == tree.hot], [], 'and none of what it held')
                self.assertSleeps(run, self.SCHEDULE[:1])
                self.assertEqual(run.walks, ['agent-capture'], 'one walk: the directory was read again, not the tree')

    def test_a_directory_that_keeps_being_replaced_by_a_file_is_refused_naming_it(self):
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            def to_file(path):
                if path == tree.hot: shutil.rmtree(tree.hot); tree.hot.write_text('a file')
            def to_directory():
                tree.hot.unlink(); tree.hot.mkdir(); (tree.hot / 'f0').write_text('a directory again')
            with self.driven(to_file, on_sleep=to_directory) as run:
                with self.assertRaises(w.Refused) as caught:
                    tree.inspect('central-pre-stop')
            self.assertEqual(str(caught.exception), '%s [central-pre-stop] compose-dir:/a-hot rounds=6' % self.UNREADABLE)
            self.assertSleeps(run, self.SCHEDULE)
            self.assertEqual(run.walks, ['central-pre-stop'], 'a directory that does not settle does not buy a second walk')

    def test_a_symlink_replaced_by_a_file_before_it_is_read_is_read_again(self):
        for persistent in (False, True):
            with self.subTest(persistent=persistent), tempfile.TemporaryDirectory() as base:
                tree = LiveTree(base)
                link = tree.cold / 'current'
                link.symlink_to('../a-hot/f0')
                done = []
                def hook(path):  # after the lstat that said "symlink", before the readlink
                    if path == link and (persistent or not done):
                        done.append(path); link.unlink(); link.write_text('a regular file now')
                def relink():
                    if not link.is_symlink(): link.unlink(); link.symlink_to('../a-hot/f0')
                with self.driven(hook, on_sleep=relink if persistent else None) as run:
                    if persistent:
                        with self.assertRaises(w.Refused) as caught:
                            tree.inspect()
                    else:
                        layout = tree.inspect()
                if persistent:
                    self.assertEqual(str(caught.exception), '%s [agent-capture] source:/m-cold rounds=6' % self.UNREADABLE)
                    self.assertSleeps(run, self.SCHEDULE)
                else:
                    self.assertEqual(len(done), 1)
                    self.assertEqual(layout['nodes'][str(link)]['type'], 'file', 'read again, as what it is now')
                    self.assertNotIn('target', layout['nodes'][str(link)])
                    self.assertSleeps(run, self.SCHEDULE[:1])
                self.assertEqual(run.walks, ['agent-capture'])

    def test_an_error_that_is_not_churn_is_refused_at_once_where_churn_is_read_again(self):
        # The same one-shot failure at the three points where the walk reads something; only what the error says differs. ENOENT
        # and ENOTDIR are what a replaced entry raises. EINVAL is that too, but only from readlink (the path stopped being a
        # symlink); from anywhere else, like the errors that say the entry cannot be read, no second read is expected to help.
        # (`churn` is what is read again, `refused` what is refused at once; at the directory itself a vanished directory is
        # let go by its parent, as one removed a moment later.)
        everything = (errno.ENOENT, errno.ENOTDIR, errno.EINVAL, errno.EACCES, errno.EPERM, errno.EIO)
        points = {'an entry': (errno.ENOENT, errno.ENOTDIR), 'the directory itself': (errno.ENOENT, errno.ENOTDIR),
                  'a symlink target': (errno.ENOENT, errno.ENOTDIR, errno.EINVAL)}
        for point, churn in points.items():
            for code in everything:
                with self.subTest(point=point, error=errno.errorcode[code]), tempfile.TemporaryDirectory() as base:
                    tree = LiveTree(base)
                    link = tree.hot / 'current'
                    link.symlink_to('f0')
                    fired, real_readlink = [], os.readlink
                    def fail_once(path):
                        if point != 'a symlink target' and not fired and path == (tree.hot / 'f1' if point == 'an entry' else tree.hot):
                            fired.append(path)
                            raise OSError(code, 'injected')
                    def readlink(path, *args, **kwargs):
                        if point == 'a symlink target' and not fired and Path(path) == link:
                            fired.append(path)
                            raise OSError(code, 'injected')
                        return real_readlink(path, *args, **kwargs)
                    with self.driven(fail_once) as run, mock.patch.object(w.os, 'readlink', readlink):
                        if code not in churn:
                            with self.assertRaises(w.Refused) as caught:
                                tree.inspect()
                            self.assertEqual(str(caught.exception), '%s [agent-capture] source:/a-hot' % self.UNREADABLE)
                            self.assertEqual(run.sleeps, [], 'neither retried nor waited for')
                            self.assertLessEqual(len(run.walks), 1)
                        elif point == 'the directory itself':  # gone: its parent lets it go
                            layout = tree.inspect()
                            self.assertNotIn(str(tree.hot), layout['nodes'])
                            self.assertEqual(run.sleeps, [])
                        else:
                            layout = tree.inspect()
                            self.assertEqual(sorted(layout['nodes'][str(tree.hot)]['children']), sorted(os.listdir(tree.hot)))
                            self.assertEqual(layout['nodes'][str(link)]['type'], 'symlink', 'read again, and read')
                            self.assertSleeps(run, self.SCHEDULE[:1])
                    self.assertEqual(len(fired), 1)

    def test_a_subdirectory_below_a_directory_that_became_a_file_is_let_go_and_the_walk_repeated(self):
        # a-hot has two subdirectories; while the first is read, a-hot itself is replaced by a file. The subdirectories are
        # gone (ENOTDIR: something on the way is no longer a directory), their parent lets them go, and the check that every
        # recorded directory is still the inode it was read as finds a-hot changed: the walk is repeated, and reads a file.
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            for name in ('s1', 's2'): (tree.hot / name).mkdir()
            done = []
            def hook(path):
                if path == tree.hot / 's1' and not done:
                    done.append(path); shutil.rmtree(tree.hot); tree.hot.write_text('now a file')
            with self.driven(hook) as run:
                layout = tree.inspect()
            self.assertEqual(len(done), 1)
            self.assertEqual(layout['nodes'][str(tree.hot)]['type'], 'file')
            self.assertEqual([name for name in layout['nodes'] if Path(name).parent == tree.hot], [])
            self.assertEqual(run.walks, ['agent-capture'] * 2, 'the second walk is the quiet one')

    def test_a_recorded_directory_under_something_that_became_a_file_counts_as_moved(self):
        # moved_directory() is the post-walk check that every recorded directory is still the inode it was read as. A recorded
        # directory whose own parent became a file raises ENOTDIR from lstat: it moved (the walk is repeated), it did not fail.
        with tempfile.TemporaryDirectory() as base:
            under = Path(base) / 'became-a-file'; under.write_text('x')
            real = Path(base) / 'real'; real.mkdir()
            info = os.lstat(real)
            node = {'type': 'directory', 'scope_identity': w.ScopeLayout.identity(info)}
            self.assertIsNone(w.ScopeLayout.moved_directory({str(real): node}), 'control: a directory that did not move')
            self.assertEqual(w.ScopeLayout.moved_directory({str(real): node, str(under / 'sub'): node}), str(under / 'sub'))
            self.assertEqual(w.ScopeLayout.moved_directory({str(Path(base) / 'gone'): node}), str(Path(base) / 'gone'))
            with mock.patch.object(w.os, 'lstat', side_effect=PermissionError(errno.EACCES, 'denied')):
                with self.assertRaises(PermissionError):
                    w.ScopeLayout.moved_directory({str(real): node})

    def test_a_walk_that_a_background_writer_keeps_changing_is_accepted(self):
        # A real thread that keeps adding, removing, renaming, rotating and creating subdirectories in the hot directory for the
        # whole walk. Started once the hot directory has been read (the old walk refused this every time) and, in the second
        # case, from the very start (the directory is read again until it settles). The other directories take much longer
        # to walk than the period of the changes.
        for from_the_start in (False, True):
            with self.subTest(from_the_start=from_the_start), tempfile.TemporaryDirectory() as base:
                tree = LiveTree(base, entries=12)
                for number in range(120):
                    folder = tree.cold / ('dir%03d' % number); folder.mkdir()
                    for index in range(3): (folder / ('f%d' % index)).write_text('x')
                churn = LayoutChurn(tree.hot)
                stop, started, failures = threading.Event(), threading.Event(), []
                def writer():
                    started.wait(5)
                    try:
                        while not stop.is_set():
                            churn.step()
                            stop.wait(0.02 if from_the_start else 0.003)
                    except BaseException as exc: failures.append(exc)
                thread = threading.Thread(target=writer); thread.start()
                if from_the_start: started.set()
                pause = threading.Event()
                def hook(path):
                    if path.parent.parent == tree.cold:
                        started.set()
                        pause.wait(0.0003)
                try:
                    with self.driven(hook, sleeping=True) as run:
                        layout = tree.inspect()
                finally:
                    stop.set(); thread.join(10)
                self.assertFalse(thread.is_alive()); self.assertEqual(failures, [])
                self.assertGreaterEqual(churn.count, 3, 'the writer kept changing the hot directory during the walk')
                self.assertEqual(len(layout['nodes'][str(tree.cold)]['children']), 120 + 12)
                self.assertEqual(run.walks, ['agent-capture'])


class LiveLayoutRefusalTests(LayoutHarness):
    """kjelly/pilot#578 (ask 1): every refusal that leaves ScopeLayout.inspect says which inspection gave it up.

    The report said `live layout directory membership changed during inspection` and nothing about which of the fifteen
    inspections (admission, before the stop, after the switch, each recovery step) or which directory. The three churn texts
    name both; this is the rest: an unsupported special file, an entry or a directory that cannot be read, a source that is gone
    or appeared, a closure violation, a mount, an alias. Each case is caused for real, on a tree of real directories (a FIFO, a
    mount row, an alias made outside the root, a root removed during the walk), for every purpose, and read back as the text
    main() prints and both consumers of it read. Only an error no filesystem here can be made to raise (EIO) is injected.
    """
    ENTRY = 'secret-entry-' + secrets.token_hex(8)  # the name of the entry a refusal is about: a refusal never prints it
    OUTER = 'central upgrade failed AND recovery failed; persistent journal retained'

    # case -> (the text before `[`, where the refusal says it happened: 'cold', 'hot', 'root', 'absent' or None, rounds waited)
    CASES = {
        'special-file': (LayoutHarness.SPECIAL, 'cold'),
        'unreadable-entry': (LayoutHarness.UNREADABLE, 'cold'),
        'io-error-on-an-entry': (LayoutHarness.UNREADABLE, 'cold'),
        'unreadable-directory': (LayoutHarness.UNREADABLE, 'hot'),
        'vanished-root': (LayoutHarness.UNREADABLE, 'root'),
        'absent-source-appears': (LayoutHarness.ABSENT, 'absent'),
        'closure-escape': ('capture symlink escapes or has an unrecorded target', None),
        'closure-dangling': ('capture contains a dangling symlink', None),
        'closure-hardlink': ('capture has an uncaptured external hardlink alias', None),
        'mount': ('transaction source contains an unsupported mount or nested mount', None),
        'source-absent': ('required transaction source is absent', None),
        'an-oserror-no-directory-is-known-for': (LayoutHarness.UNREADABLE, None),
    }

    @staticmethod
    def label(purpose, name):
        return 'compose-dir' if purpose.startswith('central-') else name

    def refuse(self, case, purpose, base):
        """(the refusal inspect() raised, the text it must have, what the walk did). The tree is real; see the class docstring."""
        tree = LiveTree(base)
        entry, outside = tree.cold / self.ENTRY, Path(base) / 'outside'
        entry.write_text('x'); outside.mkdir()
        specs, missing, hook, patches = dict(tree.specs), (), None, []
        absent = Path(base) / 'absent-source'
        saved, gone = MOUNT_NAMESPACE['text'], []
        text, where = self.CASES[case]
        def raising(code, target):
            def hook(path):
                if path == target: raise OSError(code, 'refused on purpose')
            return hook
        if case == 'special-file': entry.unlink(); os.mkfifo(entry)
        elif case == 'unreadable-entry': hook = raising(errno.EACCES, entry)
        elif case == 'io-error-on-an-entry': hook = raising(errno.EIO, entry)
        elif case == 'unreadable-directory': hook = raising(errno.EACCES, tree.hot)
        elif case == 'vanished-root':
            def hook(path):
                if path == tree.source and not gone: gone.append(path); shutil.rmtree(tree.source)
        elif case == 'absent-source-appears':
            specs, missing = {str(absent): 'directory', **specs}, (str(absent),)
            def hook(path):
                if path.parent == tree.late: absent.mkdir(exist_ok=True)
        elif case == 'closure-escape': (tree.cold / 'out').symlink_to(outside, target_is_directory=True)
        elif case == 'closure-dangling': (tree.cold / 'up').symlink_to('../..')
        elif case == 'closure-hardlink': os.link(entry, Path(base) / 'outside-alias')
        elif case == 'mount': MOUNT_NAMESPACE['text'] += '2 1 8:1 / %s rw - ext4 /dev/synthetic rw\n' % tree.cold
        elif case == 'source-absent': specs = {str(Path(base) / 'nothing-here'): 'directory'}
        elif case == 'an-oserror-no-directory-is-known-for':
            patches.append(mock.patch.object(w.ScopeLayout, 'moved_directory', side_effect=OSError(errno.EIO, 'injected')))
        place = {'cold': '%s:/m-cold' % self.label(purpose, 'source'), 'hot': '%s:/a-hot' % self.label(purpose, 'source'),
                 'root': '%s:/' % self.label(purpose, 'source'), 'absent': '%s:/' % self.label(purpose, 'absent-source'),
                 None: ''}[where]
        expected = '%s [%s]%s' % (text, purpose, ' ' + place if place else '')
        try:
            with contextlib.ExitStack() as stack:
                for patch in patches: stack.enter_context(patch)
                with self.driven(hook) as run:
                    with self.assertRaises(w.Refused) as caught:
                        w.ScopeLayout.inspect(specs, tree.backup, missing=missing, purpose=purpose)
        finally:
            MOUNT_NAMESPACE['text'] = saved
        return caught.exception, expected, run

    def test_every_refusal_names_its_inspection_and_where_it_knows_the_directory(self):
        for purpose in w.ScopeLayout.PURPOSES:
            for case in self.CASES:
                with self.subTest(purpose=purpose, case=case), tempfile.TemporaryDirectory() as base:
                    exc, expected, run = self.refuse(case, purpose, base)
                    text = str(exc)
                    self.assertEqual(text, expected)
                    self.assertRegex(text, r'^[ !#-\[\]-z|~]*$', 'typed_error needs no escaping')
                    self.assertEqual(w.typed_error('refused', text)['error'], text)
                    self.assertLessEqual(len(text), w.TYPED_ERROR_LIMIT)
                    self.assertNotIn(self.ENTRY, text, 'the name of an entry is never printed')
                    self.assertNotIn(str(base), text, 'nor an absolute path of the host')
                    self.assertEqual(run.sleeps, [], 'not churn: nobody waited')
                    if case.startswith('closure-'):  # a relation between directories is believed only after the walk is repeated
                        self.assertEqual(run.walks, [purpose] * w.ScopeLayout.WALK_ATTEMPTS)
                    else:
                        self.assertLessEqual(len(run.walks), 1, 'and nothing was read a second time')

    def test_the_refusal_reaches_main_and_both_consumers_whole(self):
        # What a real failure prints: Central.execute raises its own refusal from the one inspect() raised, and main() types the
        # chain. The playbook rescue (a regex over the coordinator's stdout) and internal/hotfix (a pattern over the playbook's
        # disclosure line) read it back; the layout refusal, with its inspection, is in what they read.
        cli = CommandLineTests('failing_with')
        playbook = (REPO / 'playbooks/apply/wazuh-manager-apply.yml').read_text()
        error_pattern, = {value for value in re.findall(r"regex_search\('([^']+)'\)", playbook) if value.startswith('(?<="error": ")')}
        go = (REPO / 'internal/hotfix/wazuh_manager_upgrade.go').read_text()
        disclosed = re.search(r'coordinatorRefusal = regexp\.MustCompile\(`([^`]+)`\)', go).group(1)
        for case in self.CASES:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as base:
                exc, expected, _ = self.refuse(case, 'central-pre-stop', base)
                outer = w.Refused(self.OUTER)
                outer.__cause__ = exc
                status, value = cli.failing_with(outer)
                self.assertEqual((status, value['error_kind']), (1, 'refused'))
                self.assertTrue(value['error'].startswith(self.OUTER + w.CAUSE_SEPARATOR + expected), value['error'])
                self.assertLessEqual(len(value['error']), w.TYPED_ERROR_LIMIT)
                self.assertEqual(re.search(error_pattern, json.dumps(value)).group(0), value['error'])
                line = 'ok: [host] => {"msg": "Wazuh coordinator refusal: central refused: %s"}' % value['error']
                self.assertEqual(re.search(disclosed, line).group(1), 'central refused: ' + value['error'])

    def test_a_refusal_that_is_churn_is_still_retried_not_named_and_given_up(self):
        # The control of the matrix above: the same tree, a directory whose listing changes once, is not refused at all.
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            fired = []
            def hook(path):
                if path == tree.hot / 'f1' and not fired: fired.append(path); (tree.hot / 'late-entry').write_text('x')
            with self.driven(hook) as run:
                self.assertEqual(tree.inspect()['purpose'], 'live-layout-only')
            self.assertSleeps(run, self.SCHEDULE[:1])


class LiveLayoutPurposeTests(LayoutHarness):
    """Every call of the layout inspection says why, from a closed set (kjelly/pilot#578)."""
    SOURCE = REPO / 'playbooks/apply/files/wazuh-transaction.py'

    @staticmethod
    def purposes_called(tree):
        """(enclosing class, the purpose keyword or None) of every ScopeLayout.inspect(...) call in a parsed module."""
        found = []
        def visit(node, owner):
            for child in ast.iter_child_nodes(node):
                scope = child.name if isinstance(child, ast.ClassDef) else owner
                if (isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr == 'inspect'
                        and isinstance(child.func.value, ast.Name) and child.func.value.id == 'ScopeLayout'):
                    keyword = next((kw.value for kw in child.keywords if kw.arg == 'purpose'), None)
                    found.append((scope, keyword.value if isinstance(keyword, ast.Constant) else (None if keyword is None else ast.unparse(keyword))))
                visit(child, scope)
        visit(tree, '')
        return found

    @staticmethod
    def declared(tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == 'ScopeLayout':
                for item in node.body:
                    if isinstance(item, ast.Assign) and [target.id for target in item.targets] == ['PURPOSES']:
                        return tuple(ast.literal_eval(item.value))
        raise AssertionError('ScopeLayout.PURPOSES is not a literal tuple')

    def problems(self, tree):
        names, calls = self.declared(tree), self.purposes_called(tree)
        problems = ['%s calls ScopeLayout.inspect with %r' % (scope or 'module', value) for scope, value in calls if value not in names]
        problems += ['%r is declared and never passed' % name for name in names if name not in [value for _, value in calls]]
        problems += ['%s passes a Central purpose' % scope for scope, value in calls if scope != 'Central' and str(value).startswith('central-')]
        problems += ['Central passes %r' % value for scope, value in calls if scope == 'Central' and not str(value).startswith('central-')]
        return problems

    def test_every_inspection_names_a_declared_purpose_as_a_literal(self):
        tree = ast.parse(self.SOURCE.read_text())
        self.assertEqual(self.problems(tree), [])
        self.assertGreaterEqual(len(self.purposes_called(tree)), 15, 'the scan must actually see the call sites')
        self.assertEqual(self.declared(tree), w.ScopeLayout.PURPOSES)
        self.assertEqual(len(set(w.ScopeLayout.PURPOSES)), len(w.ScopeLayout.PURPOSES))
        for name in w.ScopeLayout.PURPOSES:  # a name goes into a typed refusal: it must be clean and short
            self.assertRegex(name, r'^[a-z]+(-[a-z]+)*$')
            self.assertLessEqual(len(name), 24)

    def test_the_purpose_guard_fires_on_what_it_must_catch(self):
        header = "class ScopeLayout:\n    PURPOSES = ('central-admission', 'agent-capture')\n"
        good = (header + "class Central:\n    def f(self): ScopeLayout.inspect({}, 1, purpose='central-admission')\n"
                "class Agent:\n    def g(self): ScopeLayout.inspect({}, 1, missing=(), purpose='agent-capture')\n")
        self.assertEqual(self.problems(ast.parse(good)), [])
        for name, source in {
            'no purpose': good + "class Agent2:\n    def h(self): ScopeLayout.inspect({}, 1)\n",
            'a name that is not declared': good.replace("purpose='agent-capture'", "purpose='nonsense'"),
            'a computed purpose': good.replace("purpose='agent-capture'", "purpose='agent-' + 'capture'"),
            'a variable purpose': good.replace("purpose='agent-capture'", "purpose=name"),
            'a declared name nobody passes': good.replace("'agent-capture')\n", "'agent-capture', 'unused')\n", 1),
            'a Central name outside Central': good.replace("purpose='agent-capture'", "purpose='central-admission'"),
            'Central with a non-central name': good.replace("purpose='central-admission'", "purpose='agent-capture'"),
        }.items():
            with self.subTest(case=name):
                self.assertTrue(self.problems(ast.parse(source)), name)

    @staticmethod
    def layout_refusals(tree):
        """The arguments of every LayoutRefused(...) call in a parsed module, unparsed (None for a call without exactly one)."""
        return [ast.unparse(node.args[0]) if len(node.args) == 1 and not node.keywords else None
                for node in ast.walk(tree)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'LayoutRefused']

    @classmethod
    def unnamed_layout_refusals(cls, tree):
        return [text for text in cls.layout_refusals(tree) if text is None or not re.match(r'^cls\.(named|unsettled)\(', text)]

    def test_only_named_text_is_raised_as_a_layout_refusal(self):
        # A LayoutRefused is the one refusal inspect() lets out as it is. If it could carry anything but a text built by
        # ScopeLayout.named, a refusal could leave without its inspection.
        tree = ast.parse(self.SOURCE.read_text())
        self.assertEqual(self.unnamed_layout_refusals(tree), [])
        self.assertGreaterEqual(len(self.layout_refusals(tree)), 7, 'the scan must actually see the raise sites')

    def test_the_layout_refusal_guard_fires_on_what_it_must_catch(self):
        good = "def f(cls):\n    raise LayoutRefused(cls.named(cls.SPECIAL, purpose, roots, path))\n    raise LayoutRefused(cls.unsettled(a, b, c, d, 6))\n"
        self.assertEqual(self.unnamed_layout_refusals(ast.parse(good)), [])
        for name, bad in {
            'a literal': "raise LayoutRefused('layout contains an unsupported special file')",
            'the text of another refusal': "raise LayoutRefused(str(exc))",
            'an exception': "raise LayoutRefused(exc)",
            'a formatted text': "raise LayoutRefused('%s [x]' % text)",
            'no message': "raise LayoutRefused()",
            'two messages': "raise LayoutRefused(cls.named(a, b), 'more')",
            'a keyword': "raise LayoutRefused(text=cls.named(a, b))",
        }.items():
            with self.subTest(case=name):
                self.assertTrue(self.unnamed_layout_refusals(ast.parse(good + bad + '\n')), name)

    def test_an_unknown_or_missing_purpose_is_a_programming_error_not_a_refusal(self):
        with tempfile.TemporaryDirectory() as base:
            tree = LiveTree(base)
            with self.assertRaises(ValueError):
                tree.inspect('not-a-purpose')
            with self.assertRaises(TypeError):
                w.ScopeLayout.inspect(tree.specs, tree.backup)

    def test_the_prefixes_are_the_texts_the_coordinator_has_always_printed(self):
        source = self.SOURCE.read_text()
        self.assertEqual(w.ScopeLayout.UNREADABLE, self.UNREADABLE)
        self.assertEqual((w.ScopeLayout.MEMBERSHIP, w.ScopeLayout.NAMESPACE), (self.MEMBERSHIP, self.NAMESPACE))
        self.assertEqual((w.ScopeLayout.SPECIAL, w.ScopeLayout.ABSENT), (self.SPECIAL, self.ABSENT))
        # Each text is spelled once, as the fixed literal of its class constant: every refusal is built from the constant, with
        # `[<purpose>]` (and where it is known the directory) after it, so the part before `[` is the text it has always been.
        for text in (self.MEMBERSHIP, self.NAMESPACE, self.UNREADABLE, self.SPECIAL, self.ABSENT):
            self.assertEqual(source.count("'%s'" % text), 1, text)

    def test_the_root_label_is_a_volume_the_compose_directory_or_a_clean_short_name(self):
        label = w.ScopeLayout.root_label
        self.assertEqual(label('/var/lib/docker/volumes/single-node_wazuh_logs/_data', 'central-admission'), 'single-node_wazuh_logs')
        self.assertEqual(label('/var/lib/docker/volumes/single-node_wazuh_logs/_data', 'reader-source'), 'single-node_wazuh_logs')
        self.assertEqual(label('/opt/pilot/wazuh-docker-4.14.1/single-node', 'central-restored'), 'compose-dir')
        self.assertEqual(label('/var/spool/rsyslog/pilot-wazuh', 'reader-spool'), 'pilot-wazuh')
        self.assertEqual(label('/var/ossec', 'agent-capture'), 'ossec')
        self.assertEqual(label('/srv/a"b{c}', 'agent-capture'), 'a?b?c?')
        self.assertEqual(label('/srv/' + 'n' * 80, 'preview-tools'), '...' + 'n' * 21)
        # A directory that only looks like a volume is not one.
        self.assertEqual(label('/var/lib/docker/volumes/not-a-stack-volume/_data', 'reader-source'), '_data')


class LayoutCommands(Commands):
    """The two Docker questions the production recovery-scope check asks, answered from a real data-root layout."""
    def __init__(self, docker_root):
        super().__init__()
        self.docker_root = docker_root

    def run(self, argv, **kwargs):
        argv = [str(value) for value in argv]
        if argv[:2] == ['docker', 'info']:
            self.calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, str(self.docker_root) + '\n', '')
        if argv[:2] == ['docker', 'ps'] and argv[-1].startswith('volume='):
            self.calls.append(argv)  # the stack's own containers are the only consumers of its volume
            return subprocess.CompletedProcess(argv, 0, '\n'.join(w.SERVICES) + '\n', '')
        return super().run(argv, **kwargs)

    def json(self, argv, **kwargs):
        argv = [str(value) for value in argv]
        if argv[:3] == ['docker', 'volume', 'inspect']:
            self.calls.append(argv)
            return [{'Driver': 'local', 'Options': None, 'Labels': {'com.docker.compose.project': 'single-node'},
                     'Mountpoint': str(self.docker_root / 'volumes' / argv[3] / '_data')}]
        return super().json(argv, **kwargs)


class LayoutCentral(FakeCentral):
    """FakeCentral over a real pilot-owned layout and Docker data root, so the production recovery scope check really runs."""
    VOLUME = 'single-node_volume_0'

    def __init__(self, workspace, **kwargs):
        super().__init__(workspace, **kwargs)
        self.managed_root = workspace / 'managed'
        self.docker_root = workspace / 'docker-data'
        project = self.managed_root / 'wazuh-docker-4.14.1/single-node'
        volume = self.docker_root / 'volumes' / self.VOLUME / '_data'
        project.mkdir(parents=True); volume.mkdir(parents=True)
        for old, new in ((self.project, project), (self.volume, volume)):
            for child in old.iterdir(): child.rename(new / child.name)
            old.rmdir()
        self.project, self.volume, self.compose = project, volume, project / 'docker-compose.yml'
        runner = LayoutCommands(self.docker_root)
        runner.agent_release = '4.14.1'
        self.r = self.command = runner
        self.stop_fails = False

    def discover(self):
        found = super().discover()
        found.update({'docker_root': str(w.canonical(self.docker_root)), 'volumes': [self.VOLUME],
                      'paths': [str(w.canonical(self.project)), str(w.canonical(self.volume))]})
        return found

    validate_project_scope = w.Central.validate_project_scope  # the production scope check, which inspects the live layout

    def validate_restore_scope(self, item):
        self.validate_project_scope(item)
        super().validate_restore_scope(item)

    def compose_run(self, item, *args, **kwargs):
        if args[0] == 'stop' and self.stop_fails:
            raise w.Refused('injected failure while stopping')
        super().compose_run(item, *args, **kwargs)


class CentralLayoutChurnTests(unittest.TestCase):
    """kjelly/pilot#578 on the real call sites: the transaction's live layout inspections while the stack keeps changing."""

    @contextlib.contextmanager
    def churning(self, central):
        """While a LIVE layout inspection runs, the root read before the one being read gets a new entry (real writes).

        Only the live inspection is disturbed: the cold capture of the stopped stack is strict and is not touched, as on a host
        where nothing writes to a stopped stack. `seen` holds the purpose of every live inspection, `made` every change made.
        """
        state = types.SimpleNamespace(seen=[], made=[], entered=None)
        real_inspect, real_attrs = w.ScopeLayout.inspect, w.ClosedCapture.attrs
        roots = (central.project, central.volume)
        def inspect(specs, backup, missing=(), **kwargs):
            state.seen.append(kwargs.get('purpose')); state.entered = []
            try: return real_inspect(specs, backup, missing, **kwargs)
            finally: state.entered = None
        def attrs(filename):
            if state.entered is not None:
                path = Path(filename)
                root = next((value for value in roots if path == value or value in path.parents), None)
                if root is not None and root not in state.entered:
                    for earlier in state.entered:
                        name = 'churn-%d' % (len(state.made) + 1)
                        if len(state.made) % 2: (earlier / name).mkdir()
                        else: (earlier / name).write_text('a log that grew a sibling')
                        state.made.append(earlier / name)
                    state.entered.append(root)
            return real_attrs(filename)
        with mock.patch.object(w.ScopeLayout, 'inspect', inspect), mock.patch.object(w.ClosedCapture, 'attrs', side_effect=attrs):
            yield state

    def test_a_committed_upgrade_is_not_refused_by_a_stack_that_keeps_changing(self):
        with tempfile.TemporaryDirectory() as temporary:
            central = LayoutCentral(Path(temporary), migrate=False)
            with self.churning(central) as live:
                result = central.execute('4.14.9', upgrade=True)
            self.assertTrue(result['changed'])
            self.assertFalse(central.path.exists(), 'a committed transaction leaves no active journal')
            manifest = json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
            self.assertEqual(manifest['phase'], 'committed')
            self.assertFalse(any(phase == 'recovering' for phase, _ in central.calls), 'no rollback was started')
            # The coordinator's own inspections, in order (reader-source is the reader's view of the producer volume alone).
            self.assertEqual([name for name in live.seen if name.startswith('central-')],
                             ['central-admission', 'central-admission', 'central-pre-stop', 'central-recovery-scope', 'central-post-switch'])
            self.assertEqual(len(live.made), 5, 'every inspection of the two roots was disturbed after its first root was read')

    def test_a_failed_upgrade_is_recovered_while_the_stack_keeps_changing(self):
        # After the switch: rollback validates the recovery scope (production code over a real layout) and starts the restored stack.
        with tempfile.TemporaryDirectory() as temporary:
            central = LayoutCentral(Path(temporary), fail=True)
            before = central.compose.read_bytes()
            with self.churning(central) as live:
                with self.assertRaisesRegex(w.Refused, 'previous images, data and availability recovered'):
                    central.execute('4.14.9', upgrade=True)
            self.assertEqual([name for name in live.seen if name.startswith('central-')][-2:], ['central-recovery-scope', 'central-restored'])
            self.assertEqual(len(live.made), len([name for name in live.seen if name.startswith('central-')]))
            self.assertEqual((central.volume / 'document').read_text(), 'original indexed data')
            self.assertEqual(central.compose.read_bytes(), before)
            self.assertFalse(central.path.exists())
            manifest = json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
            self.assertEqual(manifest['phase'], 'recovered')
        # Before the stack was stopped: the stack is started again without a restore.
        with tempfile.TemporaryDirectory() as temporary:
            central = LayoutCentral(Path(temporary), migrate=False)
            central.stop_fails = True
            with self.churning(central) as live:
                with self.assertRaisesRegex(w.Refused, 'previous images, data and availability recovered'):
                    central.execute('4.14.9', upgrade=True)
            self.assertEqual([name for name in live.seen if name.startswith('central-')][-2:], ['central-recovery-scope', 'central-pre-switch'])
            self.assertEqual(len(live.made), len([name for name in live.seen if name.startswith('central-')]))
            manifest = json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
            self.assertEqual(manifest['phase'], 'recovered-before-switch')

    def test_a_stack_that_changes_during_every_read_is_refused_naming_where_and_never_recovered_as_healthy(self):
        # The control for the two tests above: a directory that really never settles is refused (and the refusal says which
        # inspection it was and which directory), here the admission one, before anything was changed.
        with tempfile.TemporaryDirectory() as temporary:
            central = LayoutCentral(Path(temporary), migrate=False)
            count = 0
            real_attrs = w.ClosedCapture.attrs
            def attrs(filename):
                nonlocal count
                if Path(filename) == central.compose:
                    count += 1; (central.project / ('n%d' % count)).write_text('new')
                return real_attrs(filename)
            with mock.patch.object(w.ClosedCapture, 'attrs', side_effect=attrs), mock.patch.object(w.time, 'sleep'):
                with self.assertRaises(w.Refused) as caught:
                    central.execute('4.14.9', upgrade=True)
            self.assertEqual(str(caught.exception), '%s [central-admission] compose-dir:/ rounds=6' % LayoutHarness.MEMBERSHIP)
            self.assertIsNone(central.active(), 'nothing was begun: no stop, no journal')
            self.assertFalse(any(args[0] == 'stop' for _, args in central.calls))


class AuditNativeObservationTests(unittest.TestCase):
    def test_proc_identity_parser_preserves_real_usrmerge_executable_and_argv(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); process = root / '100'; process.mkdir()
            fields = ['S', '1'] + ['0'] * 17 + ['4242']
            (process / 'stat').write_text('100 (auditd) ' + ' '.join(fields))
            (process / 'cmdline').write_bytes(b'/sbin/auditd\0')
            (process / 'exe').symlink_to('/usr/sbin/auditd')
            real_path = w.Path
            w.Path = lambda value: root / str(value).removeprefix('/proc').lstrip('/') if str(value) == '/proc' else real_path(value)
            try:
                self.assertEqual(w.AuditRuntime.process(100), {'pid': 100, 'ppid': 1, 'start': '4242',
                                 'exe': '/usr/sbin/auditd', 'argv': ['/sbin/auditd']})
            finally: w.Path = real_path

    def test_real_native_connection_watch_parser_and_executed_binary_countercontrol(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root / 'proc/102').mkdir(parents=True); (root / 'ossec/bin').mkdir(parents=True)
            binary = root / 'ossec/bin/wazuh-syscheckd'; binary.write_bytes(b'installed target native executable')
            running = root / 'old-executed'; running.write_bytes(binary.read_bytes())
            (root / 'proc/102/exe').symlink_to(running)
            endpoint = str(root / 'ossec/queue/sockets/audit')
            class Native:
                def __init__(self): self.connected = True; self.watch = True
                def run(self, argv, **kwargs):
                    if argv[0] == 'ss':
                        text = ('u_str ESTAB 0 0 ' + endpoint + ' 100 * 200 users:(("audisp-af_unix",pid=101,fd=4))\n'
                                'u_str ESTAB 0 0 * 200 * ' + ('100' if self.connected else '999') + ' users:(("wazuh-syscheckd",pid=102,fd=7))')
                    else: text = '-a always,exit -F dir=/etc -F key=wazuh_fim' if self.watch else 'No rules'
                    return subprocess.CompletedProcess(argv, 0, text, '')
            native = Native(); runtime = w.AuditRuntime(native)
            runtime.process = lambda pid: {'pid': pid, 'exe': '/var/ossec/bin/wazuh-syscheckd'}
            real_path = w.Path
            def path(value):
                value = str(value)
                if value == '/proc': return root / 'proc'
                if value == '/var/ossec' or value.startswith('/var/ossec/'): return root / 'ossec' / value.removeprefix('/var/ossec').lstrip('/')
                return real_path(value)
            w.Path = path
            proof = {'listener': {'pid': 101}, 'watches': ['-a always,exit -F dir=/etc -F key=wazuh_fim']}
            try:
                self.assertEqual(runtime.ready(proof), proof['watches'])
                for fault in ('connection', 'kernel-watch'):
                    native.connected, native.watch = fault != 'connection', fault != 'kernel-watch'
                    with patch.object(w.time, 'monotonic', side_effect=[0, 61]):
                        with self.assertRaisesRegex(w.Refused, 'readiness timed out'): runtime.ready(proof)
                native.connected = native.watch = True
                binary.write_bytes(b'new package installed while old native process still executes')
                with self.assertRaisesRegex(w.Refused, 'executed audit client differs'): runtime.ready(proof)
            finally: w.Path = real_path


class PreservedAuditRuntimeTests(unittest.TestCase):
    """Real tar/prune/link recovery; kernel/socket/process probes are a harness.

    AF_UNIX bind is unavailable in this sandbox, so the single filesystem
    endpoint is a real regular sentinel whose reported native type is socket.
    The restoration algorithm, inode/security comparisons and archive guard
    remain production code. Root's native VM proof is separately required.
    """
    @contextlib.contextmanager
    def fixture(self):
        import os
        with RestoreScopeTests().agent() as (agent, native, path, root):
            endpoint = path('/var/ossec/queue/sockets/audit'); endpoint.parent.mkdir(parents=True)
            endpoint.write_text('external socket sentinel must not be unlinked')
            endpoint.chmod(0o640); os.setxattr(endpoint, 'user.issue244', b'live endpoint metadata')
            conf = path('/var/ossec/etc/af_wazuh.conf'); conf.write_text('active = yes\n')
            os.link(conf, path('/etc/audit/plugins.d/af_wazuh.conf'))
            class Runtime(w.AuditRuntime):
                def __init__(self, runner):
                    super().__init__(runner); self.boot_id = 'same-native-boot'; self.listener_start = '100'; self.kernel_setting = '1'; self.readiness = []
                def node(self, filename):
                    value = super().node(filename)
                    if filename == endpoint:
                        value['type'] = __import__('stat').S_IFSOCK
                        value['links'] = filename.stat().st_nlink
                    return value
                def boot(self): return self.boot_id
                def audit_processes(self):
                    return ({'pid': 100, 'ppid': 1, 'start': '99', 'exe': '/usr/sbin/auditd', 'argv': ['/sbin/auditd']},
                            {'pid': 101, 'ppid': 100, 'start': self.listener_start, 'exe': '/usr/sbin/audisp-af_unix',
                             'argv': ['/sbin/audisp-af_unix', '0640', str(endpoint)]})
                def kernel(self): return {'pid': '100', 'enabled': self.kernel_setting, 'lost': '0'}
                def ready(self, proof):
                    self.readiness.append(native.installed)
                    return ['-a always,exit -F dir=/etc -F key=wazuh_fim']
            runtime = Runtime(native)
            agent.audit_runtime = lambda: runtime
            yield agent, native, path, root, runtime

    def test_real_preserving_restore_replays_after_prune_interruption(self):
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted), self.fixture() as (agent, native, path, root, runtime):
                owner = 'd' * 32
                anchors = {str(name): runtime.node(name) for name in runtime.anchors()}
                agent.reserve(owner, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                agent.cold_backup(owner); agent.authorize_install(owner)
                native.installed = '4.14.9-1'; agent.activate(owner)
                sentinel = path('/var/ossec/new-migrated-state'); sentinel.write_text('new state must disappear')
                path('/var/ossec/etc/ossec.conf').write_text('new config')
                agent.prepare_recovery(owner); native.installed = '4.14.1-1'
                original_prune = runtime.prune
                fired = False
                def prune(source, proof):
                    nonlocal fired
                    original_prune(source, proof)
                    if source == path('/var/ossec') and not fired:
                        fired = True
                        raise w.Refused('controlled crash after preserving prune before extract')
                if interrupted:
                    runtime.prune = prune
                    with self.assertRaisesRegex(w.Refused, 'controlled crash after preserving prune'):
                        agent.restore_state(owner)
                    self.assertEqual(agent.active()['phase'], 'recovering')
                    self.assertTrue(path('/var/ossec/queue/sockets/audit').exists())
                    self.assertFalse(path('/var/ossec/etc/ossec.conf').exists())
                    self.assertEqual({str(name): runtime.node(name) for name in runtime.anchors()}, anchors)
                    agent.prepare_recovery(owner)
                    runtime.prune = original_prune
                try:
                    agent.restore_state(owner)
                except (OSError, w.Refused):
                    self.assertTrue(runtime.endpoint().exists(), 'restoration deleted the live external endpoint')
                    raise
                self.assertFalse(sentinel.exists())
                self.assertEqual(path('/var/ossec/etc/ossec.conf').read_text(), 'original data')
                self.assertEqual({str(name): runtime.node(name) for name in runtime.anchors()}, anchors)
                internal = path('/var/ossec/etc/af_wazuh.conf'); external = path('/etc/audit/plugins.d/af_wazuh.conf')
                self.assertEqual((internal.stat().st_dev, internal.stat().st_ino), (external.stat().st_dev, external.stat().st_ino))
                self.assertEqual(internal.stat().st_nlink, 2)
                agent.finish_recovery(owner)
                self.assertFalse(agent.path.exists())
                self.assertIn('4.14.9-1', runtime.readiness); self.assertIn('4.14.1-1', runtime.readiness)

    def test_changed_boot_listener_anchor_or_security_refuses_before_stop_or_restore(self):
        import os
        for phase in ('staged', 'installing'):
            for fault in ('boot', 'listener-start', 'endpoint-inode', 'anchor-security', 'kernel'):
                with self.subTest(phase=phase, fault=fault), self.fixture() as (agent, native, path, root, runtime):
                    owner = 'd' * 32
                    agent.reserve(owner, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                    if phase == 'installing': agent.cold_backup(owner); agent.authorize_install(owner)
                    if fault == 'boot': runtime.boot_id = 'different-boot'
                    if fault == 'listener-start': runtime.listener_start = 'reused-pid-new-process'
                    if fault == 'endpoint-inode':
                        endpoint = runtime.endpoint(); endpoint.rename(endpoint.with_name('old-socket')); endpoint.write_text('replacement endpoint')
                    if fault == 'anchor-security': os.chmod(runtime.endpoint().parent, 0o700)
                    if fault == 'kernel': runtime.kernel_setting = '2'
                    stops = sum(call[:2] == ['systemctl', 'stop'] for call in native.calls)
                    with self.assertRaisesRegex(w.Refused, 'endpoint/process/security/boot proof changed'):
                        (agent.cold_backup if phase == 'staged' else agent.prepare_recovery)(owner)
                    self.assertEqual(agent.active()['phase'], phase)
                    self.assertEqual(sum(call[:2] == ['systemctl', 'stop'] for call in native.calls), stops)
                    self.assertEqual(path('/var/ossec/etc/ossec.conf').read_text(), 'original data')

    def test_sealed_archive_cannot_replace_live_socket_or_redirect_ancestor(self):
        import io,tarfile
        for member_name,kind in (('ossec/queue/sockets/audit', 'file'), ('ossec/queue', 'symlink')):
            with self.subTest(member=member_name), self.fixture() as (agent, native, path, root, runtime):
                owner = 'd' * 32
                agent.reserve(owner, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                agent.cold_backup(owner); agent.authorize_install(owner)
                item = agent.active(); entry = next(entry for entry in item['archives'] if entry['path'] == '/var/ossec')
                # Model an invalid archive producer with matching recorded digest;
                # the semantic scope guard must still refuse before any restore.
                with tarfile.open(entry['archive'], 'r:') as archive:
                    saved = [(member, archive.extractfile(member).read() if member.isfile() else None) for member in archive]
                with tarfile.open(entry['archive'], 'w:') as archive:
                    for member, content in saved:
                        if kind == 'symlink' and member.name.rstrip('/') == member_name:
                            member.type = tarfile.SYMTYPE; member.linkname = '/outside'; member.size = 0; content = None
                        archive.addfile(member, io.BytesIO(content) if content is not None else None)
                    if kind == 'file':
                        member = tarfile.TarInfo(member_name); member.size = 3
                        archive.addfile(member, io.BytesIO(b'bad'))
                entry['sha256'] = w.digest(entry['archive']); agent.write(item, 'installing')
                before = runtime.node(runtime.endpoint())
                with self.assertRaisesRegex(w.Refused, 'sealed archive'):
                    agent.prepare_recovery(owner)
                self.assertEqual(agent.active()['phase'], 'installing')
                self.assertEqual(runtime.node(runtime.endpoint()), before)
                self.assertEqual(path('/var/ossec/etc/ossec.conf').read_text(), 'original data')


class PolicyHookRecoveryTests(unittest.TestCase):
    def test_original_policy_or_absence_is_durably_replayed_independent_of_broken_audit(self):
        import os
        from unittest.mock import patch
        for present in (False, True):
            with self.subTest(present=present), PreservedAuditRuntimeTests().fixture() as (agent, native, path, root, runtime):
                filename = path(agent.POLICY_HOOK)
                if present:
                    filename.write_text('#!/bin/sh\n# original operator policy\nexit 0\n'); filename.chmod(0o750)
                    os.setxattr(filename, 'user.issue244', b'original policy metadata')
                    original = w.ClosedCapture.take({str(filename): 'file'}, agent.root, sealed=True)
                owner = 'd' * 32
                agent.reserve(owner, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True)); agent.cold_backup(owner); agent.authorize_install(owner)
                agent.hook_prepare(owner)
                self.assertEqual(filename.read_text(), agent.POLICY_TEMP)
                with self.assertRaisesRegex(w.Refused, 'confirmation previous installer jobs stopped'):
                    agent.hook_cleanup(owner)
                with self.assertRaises(w.Refused): agent.hook_cleanup('e' * 32, True)
                runtime.boot_id = 'unsupported new boot'
                with self.assertRaisesRegex(w.Refused, 'endpoint/process/security/boot proof changed'):
                    agent.prepare_recovery(owner)
                synced, original_sync = [], w.sync_directory
                def sync(value): synced.append(str(value)); original_sync(value)
                with patch.object(w, 'sync_directory', side_effect=sync):
                    try:
                        agent.hook_cleanup(owner, True)
                    except w.Refused:
                        self.fail('known owned global hook cleanup was stranded behind a failed component proof')
                    agent.hook_cleanup(owner, True)  # exact replay, including durable absence
                self.assertIn(str(filename.parent), synced)
                if not present:
                    self.assertGreaterEqual(synced.count(str(filename.parent)), 2, 'absence replay must sync parent even when already absent')
                if present: w.ClosedCapture.verify(original, agent.root)
                else: self.assertFalse(filename.exists())
                self.assertEqual(agent.active()['phase'], 'installing')
                agent.hook_verify(agent.active())
                with self.assertRaisesRegex(w.Refused, 'endpoint/process/security/boot proof changed'):
                    agent.prepare_recovery(owner)
                with self.assertRaisesRegex(w.Refused, 'unfinished component journal'):
                    w.HostWriter(agent.root).release(owner)

    def test_partial_temporary_creation_and_unknown_foreign_hook_drift(self):
        for fault in ('prepared-600', 'moved-away', 'foreign'):
            with self.subTest(fault=fault), RestoreScopeTests().agent() as (agent, native, path, root):
                hook = path(agent.POLICY_HOOK); hook.write_text('original hook'); hook.chmod(0o755)
                owner = 'd' * 32
                agent.reserve(owner, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True)); agent.cold_backup(owner); agent.authorize_install(owner)
                agent.hook_prepare(owner)
                if fault == 'prepared-600': hook.chmod(0o600)
                if fault == 'moved-away': hook.unlink()
                if fault == 'foreign': hook.write_text('unknown foreign hook change')
                if fault == 'foreign':
                    with self.assertRaisesRegex(w.Refused, 'unknown foreign policy hook drift'):
                        agent.hook_cleanup(owner, True)
                    self.assertEqual(hook.read_text(), 'unknown foreign hook change')
                else:
                    agent.hook_cleanup(owner, True)
                    self.assertEqual(hook.read_text(), 'original hook')
                self.assertEqual(agent.active()['phase'], 'installing')

    def test_policy_hook_scope_and_aliases_refuse_before_reservation(self):
        import os,shutil
        for fault in ('symlink', 'hardlink', 'ancestor', 'bind-mount'):
            with self.subTest(fault=fault), RestoreScopeTests().agent() as (agent, native, path, root):
                hook = path(agent.POLICY_HOOK); hook.write_text('old hook'); hook.chmod(0o755)
                if fault == 'symlink': hook.rename(root / 'outside'); hook.symlink_to(root / 'outside')
                if fault == 'hardlink': os.link(hook, root / 'outside')
                if fault == 'ancestor':
                    parent = hook.parent; shutil.move(parent, root / 'outside'); parent.symlink_to(root / 'outside', target_is_directory=True)
                if fault == 'bind-mount': MOUNT_NAMESPACE['text'] += f'2 1 8:1 {hook} {hook} rw - ext4 /dev/synthetic rw\n'
                with self.assertRaisesRegex(w.Refused, 'symlink|single-link|unsupported mount'):
                    agent.reserve('d' * 32, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
                self.assertIsNone(agent.active())
                self.assertFalse(any(call[:2] == ['systemctl', 'stop'] for call in native.calls))


class OrdinaryConfigAuthorityTests(unittest.TestCase):
    def test_restore_only_actual_changed_selected_files_with_complete_metadata(self):
        import os
        with RestoreScopeTests().agent() as (agent, native, path, root):
            config, hosts = path('/var/ossec/etc/ossec.conf'), path('/etc/hosts')
            config.chmod(0o640); os.setxattr(config, 'user.issue244', b'prior metadata')
            old = w.ClosedCapture.take({str(config): 'file'}, agent.root, sealed=True)
            snapshot = w.ConfigSnapshots('d' * 32, 'a' * 32, runner=native, root=agent.root)
            snapshot.save('config', '/var/ossec/etc/ossec.conf'); snapshot.save('hosts', '/etc/hosts')
            config.write_text('partial failure changed config'); config.chmod(0o600)
            hosts.write_text('unselected preexisting hosts sentinel')
            result = snapshot.restore(['config'])
            self.assertEqual(result, {'restored': ['config'], 'services': []})
            w.ClosedCapture.verify(old, agent.root)
            self.assertEqual(hosts.read_text(), 'unselected preexisting hosts sentinel')
            self.assertEqual(snapshot.restore(['config']), {'restored': [], 'services': []})
            other = w.ConfigSnapshots('d' * 32, 'b' * 32, runner=native, root=agent.root)
            with self.assertRaisesRegex(w.Refused, 'no snapshot for selected resource'): other.restore(['config'])
            self.assertEqual(other.restore([]), {'restored': [], 'services': []})
            self.assertFalse(any(call[:2] == ['systemctl', 'restart'] for call in native.calls))

    def test_selected_service_restores_active_enabled_without_unselected_audit_restart(self):
        with RestoreScopeTests().agent() as (agent, native, path, root):
            class Services:
                def __init__(self):
                    self.units = {'wazuh-agent': {'active': False, 'enabled': 'disabled'}, 'auditd': {'active': True, 'enabled': 'enabled'}}
                    self.calls = []
                    self.refuse_stop = False
                def run(self, argv, **kwargs):
                    if argv[0] != 'systemctl': return native.run(argv, **kwargs)
                    operation, unit = argv[1:3]; state = self.units[unit]; self.calls.append((operation, unit))
                    if operation == 'is-active': return subprocess.CompletedProcess(argv, 0 if state['active'] else 3, '', '')
                    if operation == 'is-enabled': return subprocess.CompletedProcess(argv, 0, state['enabled'], '')
                    if operation == 'show': return subprocess.CompletedProcess(argv, 0, 'yes' if self.refuse_stop else 'no', '')
                    if operation in ('start', 'stop'): state['active'] = operation == 'start'
                    if operation in ('enable', 'disable'): state['enabled'] = 'enabled' if operation == 'enable' else 'disabled'
                    return subprocess.CompletedProcess(argv, 0, '', '')
            services = Services()
            snapshot = w.ConfigSnapshots('d' * 32, 'a' * 32, runner=services, root=agent.root)
            snapshot.save('agent-service')
            services.units['wazuh-agent'] = {'active': True, 'enabled': 'enabled'}
            snapshot.restore(['agent-service'])
            self.assertEqual(services.units['wazuh-agent'], {'active': False, 'enabled': 'disabled'})
            self.assertFalse(any(unit == 'auditd' for operation, unit in services.calls))
            services.refuse_stop = True
            another = w.ConfigSnapshots('d' * 32, 'b' * 32, runner=services, root=agent.root)
            with self.assertRaisesRegex(w.Refused, 'cannot be safely restored after start'):
                another.save('agent-service')

    def test_snapshot_rejects_unbounded_file_alias_before_any_mutation_authority(self):
        import os
        for kind in ('symlink', 'hardlink'):
            with self.subTest(kind=kind), RestoreScopeTests().agent() as (agent, native, path, root):
                config = path('/var/ossec/etc/ossec.conf'); outside = root / 'outside'
                if kind == 'hardlink': os.link(config, outside)
                else: config.rename(outside); config.symlink_to(outside)
                snapshot = w.ConfigSnapshots('d' * 32, 'a' * 32, runner=native, root=agent.root)
                with self.assertRaisesRegex(w.Refused, 'symlink|single-link'): snapshot.save('config', '/var/ossec/etc/ossec.conf')
                self.assertEqual(outside.read_text(), 'original data')
                with self.assertRaisesRegex(w.Refused, 'outside its bounded resource'):
                    snapshot.save('config', '/operator/other-file')


class AgentRecoveryDispatchTests(unittest.TestCase):
    def test_all_durable_phases_have_bounded_recovery_authority(self):
        for phase, action in w.AGENT_RECOVERY.items():
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                calls = []; self_test = self
                class Native(Commands):
                    def run(self, argv, **kwargs):
                        calls.append(str(argv[0]) + ':' + str(argv[1]))
                        if argv[0] == 'systemctl' and argv[1] == 'stop':
                            return subprocess.CompletedProcess(argv, 0, '', '')
                        return super().run(argv, **kwargs)
                class Agent(w.Agent):
                    def guard(self): return PackagePolicyHarness(self.r)
                    def authorize_rpm(self, owner, recovery=False): return {}
                    def audit_check(self, *args, **kwargs): return None
                    def validate_agent_layout(self, item, recovery=False):
                        calls.append('validate-layout')
                    def restore_service(self, item):
                        calls.append('restore-service')
                    def verify_old_state(self, item):
                        calls.append('verify-old-state')
                    def validate_agent_archives(self, item):
                        calls.append('validate-all-archives')
                    def capture_sources(self, sealed=False, recovery=False):
                        self_test.assertTrue(sealed and recovery)
                        calls.append('strict-cold-sources')
                        return {'sealed': True}
                    def restore_absence(self, item):
                        calls.append('restore-absence')
                    def verify_pin(self, item, target=False):
                        calls.append('verify-target-pin' if target else 'verify-old-pin')
                agent = Agent('RedHat', runner=Native(), root=root / 'backups')
                (agent.root / 'rpm-stage').mkdir(parents=True)
                package = root / 'old.rpm'
                package.write_bytes(b'synthetic package; native signature is a separate test')
                w.HostWriter(agent.root).claim('f' * 32, 'agent')
                with agent.lock():
                    item = agent.begin('f' * 32, {'installed': '4.14.1-1', 'manager_host': 'synthetic-manager',
                                                'packages': {'4.14.1-1': {'path': str(package), 'sha256': w.digest(package)}}})
                    agent.write(item, phase)
                result = agent.prepare_recovery('f' * 32)
                self.assertEqual(calls.pop(0), 'validate-layout')
                if action == 'resume-old':
                    self.assertEqual(calls, ['restore-service', 'verify-old-state'])
                    self.assertFalse(agent.path.exists())
                    self.assertFalse(result['need_commit'])
                elif action == 'restore-old':
                    self.assertEqual(calls[0], 'validate-all-archives')
                    self.assertIn('systemctl:stop', calls)
                    self.assertGreater(calls.index('strict-cold-sources'), calls.index('systemctl:stop'))
                    self.assertTrue(result['reinstall'])
                    self.assertEqual(agent.active()['phase'], 'recovering')
                else:
                    self.assertEqual(calls, ['verify-target-pin'] if action == 'verify-target'
                                     else ['restore-absence', 'verify-old-pin'])
                    self.assertTrue(result['need_commit'])
                    self.assertEqual(agent.active()['phase'], phase)

    def test_a_recovering_journal_that_records_a_completed_restore_dispatches_without_a_reinstall(self):
        # kjelly/pilot#581: the same dispatch, for the one phase that has two meanings. `recovering` with the record means the
        # earlier attempt restored the state and failed in a proof; without it, the restore has to be done (and the old package
        # reinstalled) as before. The same journal is built both ways, so the record is the only difference.
        for family in ('Debian', 'RedHat'):
            for record in (True, False):
                with self.subTest(family=family, record=record), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    calls = []
                    class Native(Commands):
                        def __init__(self): super().__init__(family, '4.14.1-1')
                        def run(self, argv, **kwargs):
                            calls.append(str(argv[0]) + ':' + str(argv[1]))
                            if argv[0] == 'systemctl' and argv[1] == 'stop':
                                return subprocess.CompletedProcess(argv, 0, '', '')
                            return super().run(argv, **kwargs)
                    class Guard(PackagePolicyHarness):
                        def protect(self, *args, **kwargs): calls.append('protect')
                    class Agent(w.Agent):
                        def guard(self): return Guard(self.r)
                        def authorize_rpm(self, owner, recovery=False):
                            calls.append('authorize-rpm')
                            return {'dnf_action': 'reinstall'}
                        def audit_check(self, *args, **kwargs): return None
                        def validate_agent_layout(self, item, recovery=False): return None
                        def validate_agent_archives(self, item): calls.append('validate-all-archives')
                        def hook_verify(self, item): calls.append('hook-verify')
                        def capture_sources(self, sealed=False, recovery=False):
                            calls.append('strict-cold-sources')
                            return {'sealed': True}
                    agent = Agent(family, runner=Native(), root=root / 'backups')
                    (agent.root / 'rpm-stage').mkdir(parents=True)
                    package = root / 'old.pkg'
                    package.write_bytes(b'synthetic retained old package')
                    archives = [{'path': '/var/ossec', 'archive': str(root / 'a.tar'), 'sha256': 'a' * 64},
                                {'path': '/etc/hosts', 'archive': str(root / 'b.tar'), 'sha256': 'b' * 64}]
                    w.HostWriter(agent.root).claim('f' * 32, 'agent')
                    with agent.lock():
                        item = agent.begin('f' * 32, {'installed': '4.14.1-1', 'manager_host': 'synthetic-manager', 'archives': archives,
                                                    'packages': {'4.14.1-1': {'path': str(package), 'sha256': w.digest(package)}}})
                        if record:
                            item['restored_archives'] = [entry['sha256'] for entry in archives]
                        agent.write(item, 'recovering')
                    result = agent.prepare_recovery('f' * 32)
                    self.assertEqual(calls[:2], ['validate-all-archives', 'hook-verify'])
                    self.assertIn('systemctl:stop', calls, 'the agent is stopped for the proofs either way: availability only')
                    self.assertGreater(calls.index('strict-cold-sources'), calls.index('systemctl:stop'))
                    self.assertEqual(result['reinstall'], not record)
                    self.assertEqual('authorize-rpm' in calls, family == 'RedHat' and not record)
                    self.assertEqual(calls.count('protect'), 1, 'the old package stays protected whether or not it is reinstalled')
                    self.assertFalse(result['restored'], 'the restore-state step of the playbook still runs, and proves the tail')
                    self.assertTrue(result['need_commit'])
                    self.assertEqual(agent.active()['phase'], 'recovering')
                    self.assertEqual('restored_archives' in agent.active(), record)


class AgentRecoveryRerunTests(unittest.TestCase):
    """kjelly/pilot#581: a recovery rerun after the cold restore completed neither reinstalls the old package nor restores again.

    The agent transaction's `recovering` phase is written before the restore and stays the phase while the proofs after it
    (pin, hook, audit, service, identity) run, so a failure in one of them used to leave a journal that was byte-for-byte the
    journal of an unrestored agent: the break-glass rerun reinstalled the retained package again and extracted every archive
    again, discarding what the restored agent and the operator had written in between. restore_state now records the digests of
    this transaction's archives once, after the last step of the physical restore; Agent.restore_completed is the one
    judgment on that record, and prepare_recovery and restore_state are its only readers.

    The restore is real (GNU tar, prune, relink) in a temporary tree; the native package, systemd and audit answers are the
    harness of RestoreScopeTests.agent. Every fixture here starts where the playbook leaves the agent after its retained old
    package is reinstalled: phase `recovering`, the old package installed, the target's changes still on disk.
    """
    OWNER = 'd' * 32
    RECORD = 'restored_archives'
    FAMILIES = (('Debian', False), ('Debian', True), ('RedHat', False))
    # The proofs that follow the restore, in the order restore_state runs them; a failure in any of them is after the record.
    POINTS = ('verify_pin', 'hook_verify', 'audit_stopped', 'restore_service', 'audit_ready', 'check_identity')

    @contextlib.contextmanager
    def recovering(self, family='Debian', absent_pin=False):
        with RestoreScopeTests().agent(family) as (agent, native, path, root):
            pin = path(agent.pin_path())
            if absent_pin:
                pin.unlink()
            agent.reserve(self.OWNER, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
            agent.cold_backup(self.OWNER)
            agent.authorize_install(self.OWNER)
            native.installed = '4.14.9-1'
            path('/var/ossec/etc/ossec.conf').write_text('target migrated config')
            if absent_pin:
                pin.write_text('target-only pin')
            agent.activate(self.OWNER)
            self.trace(agent, native)
            entry = agent.prepare_recovery(self.OWNER)  # the automatic recovery entry
            self.assertTrue(entry['reinstall'])
            native.installed = '4.14.1-1'  # the playbook's reinstall of the retained old package
            journal = agent.active()
            self.assertEqual(journal['phase'], 'recovering')
            self.assertNotIn(self.RECORD, journal)
            yield agent, native, path, root

    @staticmethod
    def trace(agent, native):
        """Put the coordinator's own steps on the native command list, so one list says in what order everything ran."""
        for name in ('restore', 'restore_absence', 'verify_pin', 'hook_verify', 'audit_check', 'check_identity', 'restore_service',
                     'authorize_rpm'):
            def spy(name, real):
                def call(*args, **kwargs):
                    label = name + (':stopped' if kwargs.get('stopped') else ':ready' if kwargs.get('ready') else '')
                    native.calls.append(['TRACE', label, str(native.active)])
                    return real(*args, **kwargs)
                return call
            setattr(agent, name, spy(name, getattr(agent, name)))
        # The native protection (hold / versionlock) is set through the guard: trace its protect() as well, so a rerun that
        # skipped it (the old package would be left unprotected while the proofs run) is seen, not only one that skipped a proof.
        real_guard = agent.guard
        def guard():
            held = real_guard()
            real_protect = held.protect
            def protect(*args, **kwargs):
                native.calls.append(['TRACE', 'protect', str(native.active)])
                return real_protect(*args, **kwargs)
            held.protect = protect
            return held
        agent.guard = guard

    @staticmethod
    def timeline(calls):
        """The events that say what a stretch of the run did, in order: coordinator steps, systemctl stop and start, tar extraction."""
        events = []
        for call in calls:
            if call[0] == 'TRACE':
                events.append(call[1])
            elif call[:2] == ['systemctl', 'stop']:
                events.append('systemctl-stop')
            elif call[:2] == ['systemctl', 'start']:
                events.append('systemctl-start')
            elif call[0] == 'tar' and '-xpf' in call:
                events.append('tar-extract')
        return events

    @staticmethod
    def leave_a_trace(path):
        """What the restored agent (or the operator) writes after the restore: a second restore would discard it."""
        marker = path('/var/ossec/queue/written-after-the-restore')
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text('state written after the restore')
        return marker

    def fail_once(self, agent, native, path, point):
        """Make the first restore_state fail once at `point`; for the proofs that is after the restore record is written."""
        armed = [True]
        def recorded():
            return self.RECORD in agent.active()
        def around(name, applies=lambda *args, **kwargs: True):
            real = getattr(agent, name)
            def call(*args, **kwargs):
                if armed and recorded() and applies(*args, **kwargs):
                    armed.pop()
                    raise w.Refused('injected failure of ' + point)
                return real(*args, **kwargs)
            setattr(agent, name, call)
        if point == 'verify_pin':
            around('verify_pin')
        elif point == 'hook_verify':
            around('hook_verify')
        elif point == 'audit_stopped':
            around('audit_check', lambda item, stopped=False, ready=False, capture=None: stopped)
        elif point == 'audit_ready':
            around('audit_check', lambda item, stopped=False, ready=False, capture=None: ready)
        elif point in ('restore_service', 'check_identity'):
            real_run = native.run
            def run(argv, **kwargs):
                if point == 'restore_service' and armed and [str(value) for value in argv][:2] == ['systemctl', 'start']:
                    armed.pop()
                    raise w.Refused('injected: systemctl start wazuh-agent failed')
                result = real_run(argv, **kwargs)
                if point == 'check_identity' and armed and [str(value) for value in argv][:2] == ['systemctl', 'start']:
                    armed.pop()  # the restored agent starts and enrolls again: its identity is no longer the original one
                    path('/var/ossec/etc/client.keys').write_text('009 reenrolled any SYNTHETIC_NEW\n')
                return result
            native.run = run
        else:
            raise AssertionError(point)

    def first_attempt(self, agent, native, path, point):
        """restore_state, failing at `point`; returns what the operator is left with."""
        self.fail_once(agent, native, path, point)
        mark = len(native.calls)
        with self.assertRaises(w.Refused) as failure:
            agent.restore_state(self.OWNER)
        self.assertIn('tar-extract', self.timeline(native.calls[mark:]), 'the premise: this attempt did restore the archives')
        journal = agent.active()
        self.assertEqual(journal['phase'], 'recovering')
        self.assertTrue(w.Agent.restore_completed(journal), 'the premise: the journal proves the restore completed')
        self.assertEqual(journal[self.RECORD], [entry['sha256'] for entry in journal['archives']])
        self.assertEqual(path('/var/ossec/etc/ossec.conf').read_text(), 'original data')
        return str(failure.exception)

    # What a rerun does after a completed restore, in order: prove the old package is still there, quiesce, check the stopped
    # state (prepare_recovery); then, with no restore, run every proof that follows it (restore_state).
    # Native protection of the old package (`protect`) is set again in both steps: it is not part of the restore that is skipped.
    PREPARE = ['audit_check', 'hook_verify', 'systemctl-stop', 'audit_check:stopped', 'protect']
    PROOFS = ['hook_verify', 'audit_check:stopped', 'protect', 'verify_pin', 'hook_verify', 'audit_check:stopped', 'restore_service',
              'systemctl-start', 'audit_check:ready', 'check_identity']

    def assert_rerun_prepares_without_reinstalling(self, agent, native, path, family):
        mark = len(native.calls)
        entry = agent.prepare_recovery(self.OWNER)
        self.assertEqual({key: entry[key] for key in ('reinstall', 'restored', 'need_commit')},
                         {'reinstall': False, 'restored': False, 'need_commit': True},
                         'nothing to reinstall; the restore-state step still runs to prove the rest')
        self.assertNotIn('dnf_conf_file', entry, 'a completed restore has no RPM reinstall to authorize')
        calls = native.calls[mark:]
        self.assertEqual(self.timeline(calls), self.PREPARE)
        self.assertEqual([call[2] for call in calls if call[:2] == ['TRACE', 'audit_check:stopped']], ['False'],
                         'the agent really was stopped when the stopped state was checked')
        self.assertEqual(agent.active()['phase'], 'recovering')
        self.assertTrue(w.Agent.restore_completed(agent.active()))

    def assert_rerun_proves_without_restoring(self, agent, native, marker):
        mark = len(native.calls)
        agent.restore_state(self.OWNER)
        calls = native.calls[mark:]
        self.assertEqual(self.timeline(calls), self.PROOFS)
        self.assertEqual([call[2] for call in calls if call[:2] == ['TRACE', 'audit_check:stopped']], ['False', 'False'])
        self.assertTrue(marker.exists(), 'what was written after the restore is still there')
        self.assertEqual(marker.read_text(), 'state written after the restore')
        self.assertEqual(agent.active()['phase'], 'restored')

    def test_a_rerun_after_a_failed_service_start_reinstalls_and_restores_nothing(self):
        # The case of the Issue: the restore completed, the agent could not be started (systemctl start failed), and the rerun
        # went through the whole recovery again.
        for family, absent_pin in self.FAMILIES:
            with self.subTest(family=family, absent_pin=absent_pin), self.recovering(family, absent_pin) as (agent, native, path, root):
                self.assertIn('injected: systemctl start', self.first_attempt(agent, native, path, 'restore_service'))
                marker = self.leave_a_trace(path)
                self.assert_rerun_prepares_without_reinstalling(agent, native, path, family)
                self.assert_rerun_proves_without_restoring(agent, native, marker)
                self.assertTrue(native.active, 'the previous availability is restored')
                agent.finish_recovery(self.OWNER)
                self.assertFalse(agent.path.exists(), 'the recovery completes')
                self.assertTrue(marker.exists())
                self.assertEqual(path('/var/ossec/etc/ossec.conf').read_text(), 'original data')
                if absent_pin:
                    self.assertFalse(path(agent.pin_path()).exists())

    def test_every_proof_after_the_restore_can_fail_and_be_rerun_without_restoring_again(self):
        # The six proofs that follow the restore. Two of them (the audit check of a ready agent, the enrollment identity) fail
        # with the restored agent already RUNNING: the rerun must stop it before it checks the stopped state.
        for family, absent_pin in self.FAMILIES:
            for point in self.POINTS:
                if point == 'check_identity':
                    continue  # its rerun refuses again by design: test_a_changed_enrollment_identity_keeps_refusing_until_it_is_put_back
                with self.subTest(family=family, absent_pin=absent_pin, point=point), self.recovering(family, absent_pin) as (agent, native, path, root):
                    self.assertIn('injected', self.first_attempt(agent, native, path, point))
                    running = native.active
                    self.assertEqual(running, point == 'audit_ready', 'the premise: the agent runs when the ready check failed')
                    marker = self.leave_a_trace(path)
                    self.assert_rerun_prepares_without_reinstalling(agent, native, path, family)
                    self.assert_rerun_proves_without_restoring(agent, native, marker)
                    agent.finish_recovery(self.OWNER)
                    self.assertFalse(agent.path.exists())
                    self.assertTrue(marker.exists())

    def test_a_changed_enrollment_identity_keeps_refusing_until_it_is_put_back(self):
        # The agent enrolled again once it was started, so client.keys is no longer the original. A rerun does not undo that
        # by restoring again (it would discard everything written since): it refuses again, with the data kept, until the
        # operator puts the original client.keys back (docs/runbooks/wazuh-fim.md).
        for family, absent_pin in self.FAMILIES:
            with self.subTest(family=family, absent_pin=absent_pin), self.recovering(family, absent_pin) as (agent, native, path, root):
                original_keys = path('/var/ossec/etc/client.keys').read_text()
                self.assertIn('agent enrollment identity changed', self.first_attempt(agent, native, path, 'check_identity'))
                self.assertTrue(native.active)
                reenrolled = path('/var/ossec/etc/client.keys').read_text()
                self.assertNotEqual(reenrolled, original_keys)
                marker = self.leave_a_trace(path)
                for attempt in (1, 2):  # and again, and again: it never restores in the meantime
                    self.assert_rerun_prepares_without_reinstalling(agent, native, path, family)
                    mark = len(native.calls)
                    with self.assertRaisesRegex(w.Refused, 'agent enrollment identity changed'):
                        agent.restore_state(self.OWNER)
                    self.assertEqual(self.timeline(native.calls[mark:]), self.PROOFS, 'the proofs ran and the last one refused')
                    self.assertEqual(agent.active()['phase'], 'recovering')
                    self.assertEqual(path('/var/ossec/etc/client.keys').read_text(), reenrolled, 'the data is kept')
                    self.assertTrue(marker.exists())
                # The operator puts the original identity back (the agent is stopped for it, as prepare_recovery leaves it).
                path('/var/ossec/etc/client.keys').write_text(original_keys)
                self.assert_rerun_prepares_without_reinstalling(agent, native, path, family)
                self.assert_rerun_proves_without_restoring(agent, native, marker)
                agent.finish_recovery(self.OWNER)
                self.assertFalse(agent.path.exists())

    def test_a_failure_before_the_restore_is_complete_leaves_no_record_and_restores_again(self):
        # The control of every test above: the record is written only after the last step of the physical restore, so a failure
        # in the restore itself is replayed in full, exactly as it always was (a record written earlier would turn it into a
        # restore that is never finished).
        class FailingGuard(PackagePolicyHarness):
            def protect(self, *args, **kwargs): raise w.Refused('injected failure of protect')
        for family, absent_pin in self.FAMILIES:
            for point in ('restore', 'restore_absence', 'protect', 'relink'):
                with self.subTest(family=family, absent_pin=absent_pin, point=point), self.recovering(family, absent_pin) as (agent, native, path, root):
                    boundary = contextlib.ExitStack()
                    if point == 'restore':
                        real, extracted = agent.restore, [0]
                        def restore(*args, **kwargs):
                            if extracted[0]:
                                raise w.Refused('injected failure of the second archive')
                            extracted[0] += 1
                            return real(*args, **kwargs)
                        agent.restore = restore
                    elif point == 'restore_absence':
                        def refuse(item): raise w.Refused('injected failure of restore_absence')
                        agent.restore_absence = refuse
                    elif point == 'protect':
                        agent.guard = lambda: FailingGuard(agent.r)
                    else:
                        boundary.enter_context(mock.patch.object(w.ClosedCapture, 'relink', side_effect=w.Refused('injected failure of relink')))
                    with boundary:
                        with self.assertRaisesRegex(w.Refused, 'injected failure'):
                            agent.restore_state(self.OWNER)
                    for name in ('restore', 'restore_absence', 'guard'):
                        agent.__dict__.pop(name, None)
                    self.trace(agent, native)
                    journal = agent.active()
                    self.assertEqual(journal['phase'], 'recovering')
                    self.assertNotIn(self.RECORD, journal, 'the restore had not completed: nothing may say it had')
                    self.assertFalse(w.Agent.restore_completed(journal))
                    marker = self.leave_a_trace(path)  # a restore that is replayed in full discards it
                    mark = len(native.calls)
                    entry = agent.prepare_recovery(self.OWNER)
                    self.assertTrue(entry['reinstall'])
                    self.assertEqual('authorize_rpm' in self.timeline(native.calls[mark:]), family == 'RedHat')
                    mark = len(native.calls)
                    agent.restore_state(self.OWNER)
                    self.assertIn('tar-extract', self.timeline(native.calls[mark:]))
                    self.assertFalse(marker.exists(), 'an incomplete restore is replayed in full')
                    self.assertEqual(path('/var/ossec/etc/ossec.conf').read_text(), 'original data')
                    self.assertEqual(agent.active()['phase'], 'restored')
                    self.assertTrue(w.Agent.restore_completed(agent.active()), 'and now it is complete, and says so')
                    agent.finish_recovery(self.OWNER)
                    self.assertFalse(agent.path.exists())

    def test_restore_completed_accepts_only_the_exact_digests_of_this_transactions_archives(self):
        archives = [{'sha256': 'a' * 64}, {'sha256': 'b' * 64}]
        exact = ['a' * 64, 'b' * 64]
        judge = w.Agent.restore_completed
        self.assertIs(judge({'archives': archives, self.RECORD: exact}), True)
        # Only the record is read: not the phase (a completed restore shares `recovering` with an unfinished one), not the rest.
        for phase in (*w.AGENT_RECOVERY, 'installing', None):
            self.assertIs(judge({'archives': archives, self.RECORD: exact, 'phase': phase}), True, phase)
        for name, item in {
            'no record (a journal an older coordinator left)': {'archives': archives},
            'an empty journal': {},
            'record None': {'archives': archives, self.RECORD: None},
            'a bare True': {'archives': archives, self.RECORD: True},
            'a digest string': {'archives': archives, self.RECORD: 'a' * 64},
            'a dict': {'archives': archives, self.RECORD: {'a' * 64: 'b' * 64}},
            'an empty list': {'archives': archives, self.RECORD: []},
            'an empty list for no archives': {'archives': [], self.RECORD: []},
            'too short': {'archives': archives, self.RECORD: exact[:1]},
            'too long': {'archives': archives, self.RECORD: exact + ['c' * 64]},
            'another order': {'archives': archives, self.RECORD: exact[::-1]},
            'one digest of another transaction': {'archives': archives, self.RECORD: ['a' * 64, 'c' * 64]},
            'another case': {'archives': archives, self.RECORD: ['A' * 64, 'b' * 64]},
            'not strings': {'archives': archives, self.RECORD: [['a' * 64], ['b' * 64]]},
            'a number among the digests': {'archives': archives, self.RECORD: ['a' * 64, 1]},
            'the archives were replaced': {'archives': [{'sha256': 'a' * 64}, {'sha256': 'd' * 64}], self.RECORD: exact},
            'no archives to compare': {self.RECORD: exact},
            'archives that are not a list': {'archives': 'x', self.RECORD: exact},
            'an archive without a digest': {'archives': [{'sha256': 'a' * 64}, {}], self.RECORD: exact},
            'an archive that is not a mapping': {'archives': [{'sha256': 'a' * 64}, None], self.RECORD: exact},
        }.items():
            with self.subTest(case=name):
                self.assertIs(judge(item), False)

    def test_a_record_that_is_not_this_transactions_proves_nothing_and_the_restore_is_done_again(self):
        # End to end, the same judgment: the journal of another transaction (or an edited one) has a record of its own archives,
        # not these; the safe reading is the old behaviour, a full reinstall and restore.
        for family, absent_pin in self.FAMILIES[::2]:
            with self.subTest(family=family), self.recovering(family, absent_pin) as (agent, native, path, root):
                self.first_attempt(agent, native, path, 'restore_service')
                item = agent.active()
                item[self.RECORD] = ['0' * 64] + item[self.RECORD][1:]
                agent.write(item, 'recovering')
                marker = self.leave_a_trace(path)
                mark = len(native.calls)
                entry = agent.prepare_recovery(self.OWNER)
                self.assertTrue(entry['reinstall'])
                agent.restore_state(self.OWNER)
                self.assertIn('tar-extract', self.timeline(native.calls[mark:]))
                self.assertFalse(marker.exists())
                self.assertEqual(agent.active()[self.RECORD], [entry['sha256'] for entry in agent.active()['archives']],
                                 'the restore that was done again records its own archives')

    def test_a_journal_from_before_the_record_existed_is_restored_in_full_and_one_with_it_is_not(self):
        # Mixed coordinators on one journal: the record is an added key, so a coordinator that does not know it ignores it, and
        # this one treats a journal without it as it always did. The same failed attempt, with and without the record.
        for family, absent_pin in self.FAMILIES[::2]:
            for older in (True, False):
                with self.subTest(family=family, older_coordinator=older), self.recovering(family, absent_pin) as (agent, native, path, root):
                    self.first_attempt(agent, native, path, 'restore_service')
                    item = agent.active()
                    if older:
                        del item[self.RECORD]  # what the journal looked like before this coordinator wrote the record
                        agent.write(item, 'recovering')
                    marker = self.leave_a_trace(path)
                    mark = len(native.calls)
                    entry = agent.prepare_recovery(self.OWNER)
                    self.assertEqual(entry['reinstall'], older)
                    agent.restore_state(self.OWNER)
                    self.assertEqual('tar-extract' in self.timeline(native.calls[mark:]), older)
                    self.assertEqual(marker.exists(), not older)
                    self.assertEqual(agent.active()['phase'], 'restored')
                    self.assertIn(self.RECORD, agent.active(), 'a journal without the record is brought up to date by the restore')
                    agent.finish_recovery(self.OWNER)
                    self.assertFalse(agent.path.exists())

    def test_documented_limit_a_record_outlives_an_old_coordinators_interrupted_restore(self):
        # DOCUMENTED LIMIT, not a behaviour to keep (docs/runbooks/wazuh-fim.md section 7, AGENTS.md v1.109): the record is an added
        # key, so a coordinator from before it ignores it and writes it back with the rest of the journal. If that old coordinator
        # runs the recovery of a journal that already holds the record (reinstalls, and its restore is interrupted midway), the
        # record is still there when the NEW coordinator reruns, and the half-restored tree is accepted as restored. The two
        # coordinators must not be mixed on one journal. If this limit is ever removed, this test is the one to change.
        for family, absent_pin in self.FAMILIES[::2]:
            with self.subTest(family=family), self.recovering(family, absent_pin) as (agent, native, path, root):
                self.first_attempt(agent, native, path, 'restore_service')
                agent.write(agent.active(), 'recovering')  # what the old coordinator's prepare_recovery does: every key written back
                self.assertIn(self.RECORD, agent.active())
                path('/etc/hosts').write_text('what the target left')  # and its restore, interrupted midway, leaves the tree half restored
                self.assertTrue(w.Agent.restore_completed(agent.active()),
                                'the limit: nothing in the journal says the record is not the old coordinator\'s to trust')
                marker = self.leave_a_trace(path)
                self.assert_rerun_prepares_without_reinstalling(agent, native, path, family)
                self.assert_rerun_proves_without_restoring(agent, native, marker)
                self.assertEqual(path('/etc/hosts').read_text(), 'what the target left', 'the half-restored tree was accepted as restored')

    def test_a_package_that_changed_between_the_attempts_is_refused_before_the_agent_is_touched(self):
        # The old package is not reinstalled by the rerun, so it must still be exactly the old one. This is checked before the
        # stop: nothing is stopped, written or authorized for a package that is not the one the restore was made for.
        for family, absent_pin in self.FAMILIES[::2]:
            for installed in ('4.14.9-1', ''):  # the target, or nothing at all
                with self.subTest(family=family, installed=installed), self.recovering(family, absent_pin) as (agent, native, path, root):
                    self.first_attempt(agent, native, path, 'restore_service')
                    before = (agent.path.read_bytes(), (Path(agent.active()['backup']) / 'manifest.json').read_bytes())
                    native.installed = installed
                    mark = len(native.calls)
                    for step in (agent.prepare_recovery, agent.restore_state):
                        with self.assertRaisesRegex(w.Refused, 'old exact package has not been reinstalled'):
                            step(self.OWNER)
                    self.assertNotIn('systemctl-stop', self.timeline(native.calls[mark:]))
                    self.assertNotIn('tar-extract', self.timeline(native.calls[mark:]))
                    self.assertNotIn('authorize_rpm', self.timeline(native.calls[mark:]))
                    self.assertEqual((agent.path.read_bytes(), (Path(agent.active()['backup']) / 'manifest.json').read_bytes()), before)
                    native.installed = '4.14.1-1'  # put right, the rerun goes on
                    marker = self.leave_a_trace(path)
                    self.assert_rerun_prepares_without_reinstalling(agent, native, path, family)
                    self.assert_rerun_proves_without_restoring(agent, native, marker)

    def test_a_retained_archive_that_changed_after_a_completed_restore_is_still_refused(self):
        # The archives are what a restore would use and what the record is bound to: the journal's scope is validated against
        # them before the record is even read, so a changed one refuses, before the stop, whether or not the restore completed.
        for family, absent_pin in self.FAMILIES[::2]:
            with self.subTest(family=family), self.recovering(family, absent_pin) as (agent, native, path, root):
                self.first_attempt(agent, native, path, 'restore_service')
                marker = self.leave_a_trace(path)
                archive = Path(agent.active()['archives'][0]['archive'])
                original = archive.read_bytes()
                archive.write_bytes(original + b'tampered')
                before = agent.path.read_bytes()
                mark = len(native.calls)
                for step in (agent.prepare_recovery, agent.restore_state):
                    with self.assertRaisesRegex(w.Refused, 'recovery archive validation failed'):
                        step(self.OWNER)
                self.assertEqual(self.timeline(native.calls[mark:]), ['audit_check'],
                                 'only the read-only audit check at the head of prepare_recovery ran: no stop, no restore')
                self.assertEqual(agent.path.read_bytes(), before)
                archive.write_bytes(original)
                self.assert_rerun_prepares_without_reinstalling(agent, native, path, family)
                self.assert_rerun_proves_without_restoring(agent, native, marker)

    def test_a_preserved_audit_runtime_is_neither_pruned_nor_disturbed_by_a_rerun_after_a_completed_restore(self):
        # The same position on the fixture whose restore is the preserving one (prune keeps the live audit endpoint): the first
        # attempt prunes, the rerun not at all, the endpoint and its anchors are exactly what they were, and the audit
        # proofs (stopped, then ready on the old package) still pass.
        with PreservedAuditRuntimeTests().fixture() as (agent, native, path, root, runtime):
            anchors = {str(name): runtime.node(name) for name in runtime.anchors()}
            agent.reserve(self.OWNER, w.agent_plan('4.14.1-1', '4.14.9', '4.14.9', True))
            agent.cold_backup(self.OWNER); agent.authorize_install(self.OWNER)
            native.installed = '4.14.9-1'; agent.activate(self.OWNER)
            path('/var/ossec/etc/ossec.conf').write_text('new config')
            agent.prepare_recovery(self.OWNER); native.installed = '4.14.1-1'
            self.trace(agent, native)
            pruned, real_prune = [], runtime.prune
            def prune(source, proof):
                pruned.append(str(source))
                return real_prune(source, proof)
            runtime.prune = prune
            self.first_attempt(agent, native, path, 'restore_service')
            self.assertTrue(pruned, 'the premise: the first attempt pruned the data it restored over')
            pruned_by_the_first_attempt = len(pruned)
            marker = self.leave_a_trace(path)
            self.assert_rerun_prepares_without_reinstalling(agent, native, path, 'Debian')
            self.assert_rerun_proves_without_restoring(agent, native, marker)
            self.assertEqual(len(pruned), pruned_by_the_first_attempt, 'the rerun did not prune the restored data')
            self.assertTrue(runtime.endpoint().exists())
            self.assertEqual({str(name): runtime.node(name) for name in runtime.anchors()}, anchors)
            self.assertEqual(path('/var/ossec/etc/ossec.conf').read_text(), 'original data')
            agent.finish_recovery(self.OWNER)
            self.assertFalse(agent.path.exists())
            self.assertIn('4.14.1-1', runtime.readiness)

    def test_a_proof_that_failed_the_first_time_is_proved_again_not_assumed(self):
        # The rerun does not trust the record for the proofs: each one still has to hold now. The pin, for one, is what the
        # old state has (the target-only pin must not come back); a proof that fails again refuses and the record stays.
        with self.recovering('Debian', True) as (agent, native, path, root):
            self.first_attempt(agent, native, path, 'restore_service')
            marker = self.leave_a_trace(path)
            path(agent.pin_path()).write_text('a pin that is not the original state (absent)')
            self.assert_rerun_prepares_without_reinstalling(agent, native, path, 'Debian')
            with self.assertRaisesRegex(w.Refused, 'version pin does not match'):
                agent.restore_state(self.OWNER)
            self.assertEqual(agent.active()['phase'], 'recovering')
            self.assertTrue(w.Agent.restore_completed(agent.active()))
            self.assertTrue(marker.exists())
            path(agent.pin_path()).unlink()  # the operator removes it, and the rerun goes on
            self.assert_rerun_prepares_without_reinstalling(agent, native, path, 'Debian')
            self.assert_rerun_proves_without_restoring(agent, native, marker)


class RecoveryRestoreJudgmentGuardTests(unittest.TestCase):
    """A coordinator method that restores archives must first ask restore_completed (kjelly/pilot#581, after #577).

    Both transactions had the same shape: the restore is journalled as `recovering` before it starts and the proofs after it fail
    in the same phase, so a restore that is repeated blindly discards what was written since. Central.rollback asks
    Reader.restore_completed and Agent.restore_state asks Agent.restore_completed; a new method that calls self.restore(...)
    has to do the same (or be listed with the reason it cannot repeat harm). The scan reads the syntax tree: it sees the methods
    that call `self.restore(`, not other restore flows (the config snapshot's `transaction.restore` is a separate flow).
    """
    SOURCE = REPO / 'playbooks/apply/files/wazuh-transaction.py'
    EXEMPT = {
        # hook_cleanup puts back the one global policy hook file, and only while hook_matches says it is not the sealed original:
        # the restore is guarded by the content it restores, so repeating it is a no-op and it can never discard newer state.
        'Agent.hook_cleanup': 'content-guarded: restores only while the hook differs from the sealed original',
    }

    @staticmethod
    def restorers(tree):
        """{'Class.method': (line of the first self.restore call, line of the first restore_completed call or None)}."""
        found = {}
        for owner in ast.walk(tree):
            if not isinstance(owner, ast.ClassDef):
                continue
            for method in owner.body:
                if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                calls = [node for node in ast.walk(method) if isinstance(node, ast.Call)]
                restores = [call.lineno for call in calls if isinstance(call.func, ast.Attribute) and call.func.attr == 'restore'
                            and isinstance(call.func.value, ast.Name) and call.func.value.id == 'self']
                if restores:
                    asks = [call.lineno for call in calls if (isinstance(call.func, ast.Attribute) and call.func.attr == 'restore_completed')
                            or (isinstance(call.func, ast.Name) and call.func.id == 'restore_completed')]
                    found[owner.name + '.' + method.name] = (min(restores), min(asks) if asks else None)
        return found

    def problems(self, tree, exempt):
        found = self.restorers(tree)
        problems = []
        for name, (restore, asks) in sorted(found.items()):
            if name in exempt:
                if asks is not None:
                    problems.append('%s is exempt but already asks restore_completed: remove it from the exemptions' % name)
            elif asks is None:
                problems.append('%s restores archives without asking restore_completed' % name)
            elif asks > restore:
                problems.append('%s asks restore_completed only after it restores' % name)
        problems += ['%s is exempt but no longer calls self.restore' % name for name in sorted(exempt) if name not in found]
        return problems

    def test_every_method_that_restores_archives_asks_restore_completed_first(self):
        tree = ast.parse(self.SOURCE.read_text())
        self.assertEqual(self.problems(tree, self.EXEMPT), [])
        self.assertEqual(set(self.restorers(tree)), {'Central.rollback', 'Agent.restore_state', 'Agent.hook_cleanup'},
                         'the scan must see the restorers this guard is about: a new one has to be judged here')

    def test_the_guard_fires_on_what_it_must_catch_and_passes_what_it_must_not(self):
        good = ("class Central:\n"
                "    def rollback(self, item):\n"
                "        if self.reader.restore_completed(item): return\n"
                "        for entry in item: self.restore(entry)\n"
                "class Agent:\n"
                "    def restore_state(self, item):\n"
                "        completed = self.restore_completed(item)\n"
                "        if not completed: self.restore(item)\n"
                "    def hook_cleanup(self):\n"
                "        self.restore('hook')\n"
                "    def other(self): return self.restored_archives({})\n")
        exempt = {'Agent.hook_cleanup': 'reason'}
        self.assertEqual(self.problems(ast.parse(good), exempt), [])
        for name, source in {
            'a restorer that never asks': good + "class New:\n    def go(self, item): self.restore(item)\n",
            'a restorer that asks after it restores': good.replace(
                "        completed = self.restore_completed(item)\n        if not completed: self.restore(item)\n",
                "        self.restore(item)\n        completed = self.restore_completed(item)\n"),
            'the question is asked of something else': good.replace('self.restore_completed(item)', 'self.restored_completed(item)'),
            'a restorer that was exempt and now asks': good.replace(
                "        self.restore('hook')\n", "        if self.restore_completed(1): return\n        self.restore('hook')\n"),
            'an exemption for a method that no longer restores': good.replace("        self.restore('hook')\n", "        pass\n"),
        }.items():
            with self.subTest(case=name):
                self.assertTrue(self.problems(ast.parse(source), exempt), name)
        # Only calls on self count as restores: another object's restore is another flow.
        self.assertEqual(self.restorers(ast.parse("class A:\n    def f(self): transaction.restore(1)\n")), {})


class OfficialRpmSignatureTests(RpmFixture, unittest.TestCase):
    """A's signature-line contract, kept on A's RpmFixture model (the shapes rpmkeys can print)."""

    def test_only_a_verified_signature_line_authorizes_the_rpm_whatever_the_return_code(self):
        # Accept case first: the signed shape passes and rpmkeys ran against the private key ring.
        with self.fixture() as (_, native, guard):
            ring = guard.official_rpm_keyring(self.OWNER)
            artifact = Path(ring['database']).parent / 'official.rpm'; artifact.write_bytes(b'official:4.14.1-1')
            provider = {'sha256': w.digest(artifact)}
            native.rpmkeys = 'signed'; native.calls.clear()
            guard.verify_official_rpm(artifact, provider, ring, self.OWNER)
            call = next(c for c in native.calls if c[0] == 'rpmkeys')
            self.assertEqual((call[1], call[3], call[-1]), ('--dbpath', '-Kv', str(artifact)))
            # Trigger cases for the coordinator's OWN line-level assertion: no verified signature line, rc 0.
            # 'digest-only' is the captured unsigned package; the other rc0 shapes force the return code.
            for shape in ('digest-only', 'nokey-rc0', 'empty'):
                with self.subTest(shape=shape):
                    native.rpmkeys = shape
                    with self.assertRaisesRegex(w.Refused, 'not signed by the authenticated official Wazuh key'):
                        guard.verify_official_rpm(artifact, provider, ring, self.OWNER)
            # rpm's own non-zero status is refused first, with the rc named (captured: NOKEY, tampered, truncated).
            for shape in ('nokey', 'tampered', 'truncated'):
                with self.subTest(shape=shape):
                    native.rpmkeys = shape
                    with self.assertRaisesRegex(w.Refused, 'RPM signature against only official Wazuh key rc=1'):
                        guard.verify_official_rpm(artifact, provider, ring, self.OWNER)

    def test_a_tampered_rpm_is_stopped_by_rpms_status_because_its_signature_line_still_says_ok(self):
        # Native capture: flipping one payload byte leaves `Header V3 RSA/SHA256 Signature ...: OK` as the
        # FIRST line (the payload digest and the *payload* signature lines are the BAD ones), so the
        # coordinator's line assertion is satisfied by a tampered package and only rc=1 refuses it.
        tampered = capture('rpmkeys-Kv.tampered.rc1.txt')
        self.assertTrue(re.search(r'Signature.*: OK', tampered), 'the capture must keep the property this test pins')
        self.assertIn('Payload SHA256 digest: BAD', tampered)
        with self.fixture() as (_, native, guard):
            ring = guard.official_rpm_keyring(self.OWNER)
            artifact = Path(ring['database']).parent / 'official.rpm'; artifact.write_bytes(b'official:4.14.1-1')
            provider = {'sha256': w.digest(artifact)}
            native.rpmkeys = 'tampered'
            with self.assertRaisesRegex(w.Refused, 'RPM signature against only official Wazuh key rc=1'):
                guard.verify_official_rpm(artifact, provider, ring, self.OWNER)
            # With the status forced to 0 the line assertion is satisfied: the status IS the control.
            native.rpmkeys = 'tampered-rc0'
            guard.verify_official_rpm(artifact, provider, ring, self.OWNER)

    def test_a_scope_or_owner_that_is_not_the_exact_private_directory_is_refused(self):
        with self.fixture() as (root, native, guard):
            for owner in ('../x', 'E' * 32, 'e' * 31, '', 'e' * 32 + '/..'):
                with self.assertRaises(w.Refused, msg=owner):
                    guard.official_rpm_keyring(owner)
            self.assertEqual(list(root.iterdir()), [], 'a refused owner must create nothing')
            self.assertEqual(native.calls, [])
            ring = guard.official_rpm_keyring(self.OWNER)
            with self.assertRaisesRegex(w.Refused, 'escaped its exact'):
                guard.verify_rpm_keyring(dict(ring, database=str(root)), self.OWNER)
            with self.assertRaisesRegex(w.Refused, 'invalid private RPM keyring owner'):
                guard.verify_rpm_keyring(ring, 'f' * 31)
            MOUNT_NAMESPACE['text'] = '1 0 8:1 /sub / rw - ext4 /dev/synthetic rw\n'
            try:
                with self.assertRaisesRegex(w.Refused, 'subtree or bind-mount'):
                    guard.verify_rpm_keyring(ring, self.OWNER)
            finally:
                MOUNT_NAMESPACE['text'] = '1 0 8:1 / / rw - ext4 /dev/synthetic rw\n'


class FreshRpmTests(RpmFixture, unittest.TestCase):
    """The signed exact fresh RPM: stage, bind to the official source and the vendor-only key."""

    def agent(self, root, native, official=True):
        guard = w.PackageGuard('RedHat', native, root)
        context = {'main': {'text': '[main]\nplugins=1\n', 'sha256': 'a' * 64},
                   'plugin': {'text': '[main]\nenabled=1\nlocklist=' + guard.LOCKS + '\n', 'sha256': 'b' * 64, 'present': True},
                   'locks': {'text': ''}, 'foreign': '', 'owned': None}
        guard.dnf_context = lambda dependency_optional=False: context
        self.plans = []

        def dnf(payload):
            self.plans.append(payload)
            if payload['action'] == 'providers':
                digest = hashlib.sha256(native.payload).hexdigest()
                url = 'https://packages.wazuh.com/4.x/yum/wazuh-agent-' + self.PACKAGE + '.x86_64.rpm'
                return [{'repo': 'wazuh' if official else 'foreign', 'url': url, 'checksum_type': 'sha256', 'sha256': digest,
                         'gpgcheck': True, 'gpgkey': ['https://packages.wazuh.com/key/GPG-KEY-WAZUH'],
                         'baseurl': ['https://packages.wazuh.com/4.x/yum/']}]
            return {'plugins': ['versionlock'], 'install': [package_row(payload['spec'].split(':', 1)[1].rsplit('.', 1)[0])], 'remove': []}
        guard.dnf_native = dnf
        agent = w.Agent('RedHat', runner=native, root=root)
        agent.guard = lambda: guard
        # B's ownership contract: the stage runs under the exact host-wide writer owner.
        w.HostWriter(root).claim(self.OWNER, 'agent', 'apply')
        return agent, guard

    def plan(self):
        return w.agent_plan('', '4.14.1')

    def test_fresh_stage_returns_the_exact_verified_payload_and_only_downloads(self):
        with self.fixture() as (root, native, _):
            agent, guard = self.agent(root, native)
            staged = agent.fresh_rpm(self.OWNER, self.plan())
            self.assertEqual(w.digest(staged['package_path']), hashlib.sha256(native.payload).hexdigest())
            self.assertTrue(staged['package_path'].startswith(str(root / ('rpm-fresh-' + self.OWNER))))
            self.assertEqual(Path(staged['dnf_conf_file']).parent, root / ('agent-policy-' + self.OWNER))
            dnf = [call for call in native.calls if call[0] == 'dnf']
            self.assertEqual(len(dnf), 1)
            for token in ('--downloadonly', '--setopt=gpgcheck=1', '--setopt=localpkg_gpgcheck=1', '--disableexcludes=wazuh',
                          'wazuh-agent-0:' + self.PACKAGE + '.x86_64'):
                self.assertIn(token, dnf[0])
            signatures = [call for call in native.calls if call[0] == 'rpmkeys']
            self.assertEqual(len(signatures), 1, 'the staged payload is checked once, against the private vendor-only key ring')
            self.assertIn('--dbpath', signatures[0]); self.assertEqual(signatures[0][-1], staged['package_path'])
            self.assertTrue(all('--dbpath' in call for call in native.calls if call[:2] == ['rpm', '--import']))
            commands = [call[0] for call in native.calls]
            self.assertLess(commands.index('chcon'), commands.index('dnf'))
            self.assertFalse(any(call[:2] == ['rpm', '-U'] or 'install' in call and '--downloadonly' not in call for call in native.calls))

    def test_every_binding_failure_refuses_before_a_package_is_offered_for_install(self):
        cases = {
            'a payload signed by another key': (lambda native: setattr(native, 'payload', b'foreign:' + self.PACKAGE.encode()), 'RPM signature against only official Wazuh key rc=1'),
            'an unsigned payload whose digests verify': (lambda native: setattr(native, 'rpmkeys', 'digest-only'),
                                                         'not signed by the authenticated official Wazuh key'),
            'an RPM that is another package version': (lambda native: setattr(native, 'identity', '4.14.9-1'), 'package identity mismatch'),
            'a competing-provider source': (None, 'not bound to the declared official Wazuh source'),
        }
        for name, (break_it, reason) in cases.items():
            with self.subTest(name), self.fixture() as (root, native, _):
                agent, guard = self.agent(root, native, official=break_it is not None)
                if break_it:
                    break_it(native)
                with self.assertRaisesRegex(w.Refused, reason):
                    agent.fresh_rpm(self.OWNER, self.plan())
                self.assertFalse(any(call[0] == 'dnf' and '--downloadonly' not in call for call in native.calls))
                self.assertEqual(self.leftovers(root), [], 'a refused stage must leave no private directory behind')

    @staticmethod
    def leftovers(root):
        return sorted(path.name for path in root.iterdir() if path.name.startswith(('agent-policy-', 'rpm-fresh-')))

    def test_a_failed_stage_removes_only_what_it_created_and_a_successful_one_keeps_it_for_the_install(self):
        with self.fixture() as (root, native, _):
            agent, guard = self.agent(root, native)
            staged = agent.fresh_rpm(self.OWNER, self.plan())
            self.assertEqual(self.leftovers(root), ['agent-policy-' + self.OWNER, 'rpm-fresh-' + self.OWNER],
                             'the playbook installs the staged RPM from these right after the stage')
            self.assertTrue(Path(staged['package_path']).is_file())
        # Failures at every depth: the key download, the provider check and an unexpected exception type.
        def fails(native, guard):
            native.failure = 'curl'
        def breaks_provider(native, guard):
            guard.official_rpm_provider = mock.Mock(side_effect=KeyError('provider'))
        for name, setup, error in (('key download', fails, w.Refused), ('unexpected exception', breaks_provider, KeyError)):
            with self.subTest(name), self.fixture() as (root, native, _):
                agent, guard = self.agent(root, native)
                setup(native, guard)
                with self.assertRaises(error):
                    agent.fresh_rpm(self.OWNER, self.plan())
                self.assertEqual(self.leftovers(root), [])
                self.assertTrue((root / 'agent.lock').exists(), 'only the lock file remains')
        # A directory that already existed (the same token reused) is never removed.
        with self.fixture() as (root, native, _):
            agent, guard = self.agent(root, native)
            folder = w.private_dir(root / ('rpm-fresh-' + self.OWNER))
            (folder / 'earlier-evidence.txt').write_text('kept')
            native.failure = 'curl'
            with self.assertRaises(w.Refused):
                agent.fresh_rpm(self.OWNER, self.plan())
            self.assertEqual(self.leftovers(root), ['rpm-fresh-' + self.OWNER])
            self.assertEqual((folder / 'earlier-evidence.txt').read_text(), 'kept')

    def test_a_payload_whose_hash_differs_from_the_authenticated_provider_is_not_selected(self):
        with self.fixture() as (root, native, _):
            agent, guard = self.agent(root, native)
            original = guard.dnf_native
            def dnf(payload):
                value = original(payload)
                if payload['action'] == 'providers':
                    value[0]['sha256'] = 'c' * 64
                return value
            guard.dnf_native = dnf
            with self.assertRaisesRegex(w.Refused, 'one exact official payload'):
                agent.fresh_rpm(self.OWNER, self.plan())

    def test_fresh_stage_is_refused_for_the_wrong_backend_installed_agent_or_plan_before_any_native_tool(self):
        with self.fixture() as (root, native, _):
            agent, _ = self.agent(root, native)
            for plan in ({**self.plan(), 'install': False}, {**self.plan(), 'package': '4.14.9-1'},
                         w.agent_plan('4.14.1-1', '4.14.1')):
                with self.assertRaisesRegex(w.Refused, 'current compatible fresh plan'):
                    agent.fresh_rpm(self.OWNER, plan)
            # A plan above the manager it names is not a compatible fresh plan either.
            with self.assertRaisesRegex(w.Refused, 'newer than the observed manager'):
                agent.fresh_rpm(self.OWNER, {**self.plan(), 'version': '4.14.9'})
            native.installed = '4.14.1-1'
            with self.assertRaisesRegex(w.Refused, 'current compatible fresh plan'):
                agent.fresh_rpm(self.OWNER, self.plan())
            self.assertFalse(any(call[0] in ('dnf', 'curl', 'chcon', 'rpmkeys') for call in native.calls))
            debian = w.Agent('Debian', runner=native, root=root)
            with self.assertRaises(w.Refused):
                debian.fresh_rpm(self.OWNER, self.plan())
            for owner in ('../escape', 'x' * 32, ''):
                with self.assertRaisesRegex(w.Refused, 'invalid private RPM stage owner'):
                    agent.fresh_rpm(owner, self.plan())
            self.assertFalse(any(path.name.startswith(('agent-policy-', 'rpm-fresh-')) for path in root.iterdir()))

    def test_the_fresh_stage_is_exclusive_per_component(self):
        with self.fixture() as (root, native, _):
            agent, _ = self.agent(root, native)
            locks = []
            real = w.bounded_flock

            @contextlib.contextmanager
            def recording(filename, **kwargs):
                locks.append(Path(filename).name)
                with real(filename, **kwargs):
                    yield
            components = []
            real_component = agent.component_lock

            @contextlib.contextmanager
            def component(shared=False):
                components.append(('agent.lock', shared))
                with real_component(shared=shared):
                    yield
            agent.component_lock = component
            with mock.patch.object(w, 'bounded_flock', recording):
                agent.fresh_rpm(self.OWNER, self.plan())
            # B's contract: the shared host-writer mutex checks the owner, and the stage then holds the
            # component lock EXCLUSIVELY (the lock A recorded as bounded_flock('agent.lock')).
            self.assertEqual(locks, ['coordinator.lock'])
            self.assertEqual(components, [('agent.lock', False)])

    def test_a_stale_or_aliased_artifact_in_the_stage_directory_is_refused(self):
        with self.fixture() as (root, native, _):
            agent, _ = self.agent(root, native)
            folder = w.private_dir(root / ('rpm-fresh-' + self.OWNER))
            outside = root / 'outside.rpm'; outside.write_bytes(b'x')
            (folder / 'alias.rpm').symlink_to(outside)
            with self.assertRaises(w.Refused):
                agent.fresh_rpm(self.OWNER, self.plan())
            self.assertFalse(any(call[0] == 'dnf' for call in native.calls))


class InstalledCoordinatorTests(unittest.TestCase):
    """The coordinator is installed 0700 as /usr/local/sbin/pilot-wazuh-transaction and run directly by the
    pin task, the fresh-RPM stage and the C10/C12 rows: the file itself must be executable, not just importable."""
    SOURCE = REPO / 'playbooks/apply/files/wazuh-transaction.py'

    def install(self, directory, text=None):
        path = Path(directory) / 'pilot-wazuh-transaction'
        path.write_text(self.SOURCE.read_text() if text is None else text)
        path.chmod(0o700)
        return path

    def test_the_first_line_is_a_portable_python3_shebang(self):
        self.assertEqual(self.SOURCE.read_text().split('\n', 1)[0], '#!/usr/bin/env python3')

    def test_the_installed_file_executes_directly_as_the_playbook_runs_it(self):
        with tempfile.TemporaryDirectory(prefix='pilot-wazuh-installed-') as directory:
            path = self.install(directory)
            try:
                help_run = subprocess.run([str(path), '--help'], capture_output=True, text=True, timeout=60)
                bogus = subprocess.run([str(path), 'agent-upgrade'], capture_output=True, text=True, timeout=60)
            except OSError as exc:
                self.fail('the installed coordinator cannot be executed directly (%s); is %s mounted noexec?' % (exc, directory))
            self.assertEqual(help_run.returncode, 0, help_run.stderr)
            self.assertIn('agent-verify', help_run.stdout)
            # Python's own argument parser rejected the action: the program ran (an exec failure never gets here).
            self.assertEqual(bogus.returncode, 2)
            self.assertIn('invalid choice', bogus.stderr)

    def test_negative_control_a_copy_without_the_shebang_cannot_be_executed(self):
        # This is the defect found on the native run: line 1 was a docstring, and executing the installed
        # file failed with `[Errno 8] Exec format error`. The same harness must see it.
        with tempfile.TemporaryDirectory(prefix='pilot-wazuh-installed-') as directory:
            path = self.install(directory, self.SOURCE.read_text().split('\n', 1)[1])
            with self.assertRaises(OSError) as failure:
                subprocess.run([str(path), '--help'], capture_output=True, text=True, timeout=60)
            self.assertEqual(failure.exception.errno, errno.ENOEXEC)


class ProtectionFlowTests(unittest.TestCase):
    """Agent.protect_package / verify through the real class, one native model per family."""

    def agent(self, native, folder):
        agent = w.Agent(native.family, runner=native, root=folder / 'private')
        return agent

    def test_protect_refuses_an_absent_package_and_takes_the_component_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            native = Commands('Debian', '')
            agent = self.agent(native, Path(temporary))
            locks = []
            real = w.bounded_flock

            @contextlib.contextmanager
            def recording(filename, **kwargs):
                locks.append(Path(filename).name)
                with real(filename, **kwargs):
                    yield
            owner = 'd' * 32
            w.HostWriter(agent.root).claim(owner, 'agent')
            with mock.patch.object(w, 'bounded_flock', recording):
                with self.assertRaisesRegex(w.Refused, 'absent'):
                    agent.protect_package(owner)
            # B's contract: the shared host-writer mutex, then the component lock file (never skipped).
            self.assertEqual(locks, ['coordinator.lock'])
            self.assertTrue((agent.root / 'agent.lock').is_file())
            self.assertEqual(oct((Path(temporary) / 'private').stat().st_mode & 0o777), '0o700')

    @wazuh_hermetic.absent('/var/ossec/etc/client.keys')
    def test_verify_reports_the_stable_native_release_pin_and_availability(self):
        with tempfile.TemporaryDirectory() as temporary:
            class Native(Commands):
                active, release, held = True, '4.14.1', True
                def run(inner, argv, **kwargs):
                    if argv[0] == '/var/ossec/bin/wazuh-control':
                        return subprocess.CompletedProcess(argv, 0, 'WAZUH_VERSION="v' + inner.release + '"\nWAZUH_REVISION="40100"\n', '')
                    if argv[:2] == ['systemctl', 'is-active']:
                        return subprocess.CompletedProcess(argv, 0 if inner.active else 3, '', '')
                    return super().run(argv, **kwargs)
            native = Native('Debian', '4.14.1-1')
            agent = self.agent(native, Path(temporary))
            guard = mock.Mock()
            guard.verify.return_value = {'guard': 'apt-hold'}
            agent.guard = lambda: guard
            self.assertEqual(agent.verify(), {'pass': True, 'version': '4.14.1', 'active': True, 'guard': 'apt-hold'})
            guard.verify.assert_called_once_with('4.14.1-1')
            native.release = '4.14.9'
            with self.assertRaisesRegex(w.Refused, 'release differ'):
                agent.verify()
            native.release = '4.14.1'; native.active = False
            with self.assertRaisesRegex(w.Refused, 'inactive'):
                agent.verify()
            native.active = True; guard.verify.side_effect = w.Refused('effective agent is not protected by its native APT hold')
            with self.assertRaisesRegex(w.Refused, 'native APT hold'):
                agent.verify()
            native.installed = ''
            with self.assertRaisesRegex(w.Refused, 'not installed'):
                agent.verify()
            self.assertFalse((Path(temporary) / 'private').exists(), 'a read-only verify creates nothing')

    def test_reads_take_no_lock_and_create_nothing_so_check_mode_is_read_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            native = Commands('RedHat', '4.14.1-1')
            agent = self.agent(native, Path(temporary))
            with mock.patch.object(w, 'bounded_flock', side_effect=AssertionError('a read must not lock')):
                agent.check('4.14.9')
                agent.check('')
            self.assertFalse((Path(temporary) / 'private').exists())

    def test_policy_ownership_runs_only_under_the_exact_writer_owner(self):
        # B's contract: the foreign-policy admission is an owned step (it is not a read).
        with tempfile.TemporaryDirectory() as temporary:
            agent = self.agent(Commands('RedHat', '4.14.1-1'), Path(temporary))
            agent.guard = lambda: mock.Mock(ownership=lambda: {'plugin': {'present': False}})
            with self.assertRaisesRegex(w.Refused, 'exact host-wide Wazuh writer owner'):
                agent.policy_ownership('f' * 32)
            w.HostWriter(agent.root).claim('f' * 32, 'agent')
            self.assertEqual(agent.policy_ownership('f' * 32), {'checked': True, 'prerequisite_plugin_present': False})

    def test_the_cli_privilege_check_follows_the_effective_uid(self):
        with mock.patch.object(w.os, 'geteuid', return_value=1000):
            self.assertFalse(w.is_root())
        with mock.patch.object(w.os, 'geteuid', return_value=0):
            self.assertTrue(w.is_root())

    def test_a_second_concurrent_mutator_is_refused_instead_of_interleaving(self):
        with tempfile.TemporaryDirectory() as temporary:
            agent = self.agent(Commands('Debian', '4.14.1-1'), Path(temporary))
            with agent.lock():
                with self.assertRaisesRegex(w.Refused, 'timed out'):
                    with w.bounded_flock(agent.root / 'agent.lock', timeout=0.1):
                        self.fail('the component lock must be exclusive')
            with agent.lock():
                pass


CENTRAL_OWNER = 'c' * 32
# The one typed refusal for every central release change the transition table does not authorize
# (Issue #488): it names exactly the table's pairs, and a consistency test keeps the two equal.
TRANSITION_REFUSAL = 'only explicit central 4.14.1 -> 4.14.9 and 4.14.1 -> 4.14.11 upgrades are supported'


def central_execute(central, target, **kwargs):
    """An apply-time central action runs under the host-wide writer (B's ownership contract): claim it
    for the call, run the real Central.execute with that owner (no upgrade authorization unless the
    caller passes one) and release it, so later external reads see an idle host."""
    w.HostWriter(central.root).claim(CENTRAL_OWNER, 'central')
    try:
        return central.execute(target, owner=CENTRAL_OWNER, **kwargs)
    finally:
        w.HostWriter(central.root).release(CENTRAL_OWNER)


class CentralTests(unittest.TestCase):
    def central(self, release='4.14.1', agents=None):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        docker = Docker(w, root, release, agents)
        return w.Central(root=root / 'private', managed_root=docker.managed, runner=docker), docker

    def test_observe_manager_reports_the_native_effective_release_only(self):
        central, docker = self.central('4.14.6')
        self.assertEqual(central.observe_manager(), {'version': '4.14.6'})
        self.assertEqual(docker.calls[-1][:3], ['docker', 'exec', 'single-node-wazuh.manager-1'])
        for text in ('', 'WAZUH_VERSION="v5.0.0"\n', 'WAZUH_VERSION="v4.14.1"\nWAZUH_VERSION="v4.14.9"\n', 'WAZUH_VERSION="4.14.9-rc1"\n'):
            central.r.run = lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, text, '')
            with self.assertRaisesRegex(w.Refused, 'unknown committed manager version'):
                central.observe_manager()
        def down(argv, **kwargs):
            raise w.Refused('operation failed: docker rc=1')
        central.r.run = down
        with self.assertRaises(w.Refused):
            central.observe_manager()

    def test_discovery_accepts_the_complete_healthy_stack_and_reports_its_release(self):
        central, docker = self.central()
        state = central.discover()
        self.assertEqual((state['version'], state['directory']), ('4.14.1', str(docker.project)))
        self.assertEqual(set(state['images']), set(w.SERVICES))

    def test_discovery_of_no_stack_is_absence_but_a_docker_failure_is_never_absence(self):
        central, docker = self.central()
        docker.drop = set(w.SERVICES)
        self.assertIsNone(central.discover())
        def broken(argv, **kwargs):
            raise w.Refused('operation failed: docker rc=1')
        central.r.run = broken
        with self.assertRaises(w.Refused):
            central.discover()

    def test_discovery_refuses_every_unidentifiable_or_unhealthy_stack(self):
        cases = {
            'partial stack': (lambda d: setattr(d, 'drop', {'wazuh.dashboard'}), 'partial Wazuh central stack'),
            'stopped component': (lambda d: d.containers[0]['State'].update(Running=False), 'not running'),
            'mixed releases': (lambda d: d.tags.update({'wazuh.dashboard': '4.14.9'}), 'mixed Wazuh releases'),
            'unknown release tag': (lambda d: d.tags.update({s: 'latest' for s in w.SERVICES}), 'official immutable release provenance'),
            'no official digest': (lambda d: setattr(d, 'repo_digests', False), 'official immutable release provenance'),
            'digest of another repository': (lambda d: setattr(d, 'repo_digests', 'foreign'), 'official immutable release provenance'),
            'malformed digest or a mutable tag': (lambda d: setattr(d, 'repo_digests', 'malformed'), 'official immutable release provenance'),
            'indexer unhealthy': (lambda d: setattr(d, 'indexer_status', 'red'), 'indexer health failed'),
            'manager daemon down': (lambda d: d.stopped_daemons.add('remoted'), 'daemons are not healthy'),
        }
        for name, (break_it, reason) in cases.items():
            with self.subTest(name):
                central, docker = self.central()
                break_it(docker)
                with self.assertRaisesRegex(w.Refused, reason):
                    central.discover()

    def test_discovery_refuses_a_native_release_that_disagrees_with_the_image_tag(self):
        central, docker = self.central()
        docker.release = '4.14.9'
        with self.assertRaisesRegex(w.Refused, 'effective version probe failed'):
            central.discover()

    def test_each_of_the_three_components_must_report_the_requested_release_natively(self):
        # Legs 2 and 3 of the "three components run one release" claim: the dashboard's Wazuh plugin
        # (package.json) and the indexer (VERSION.json) are read separately from the manager.
        legs = (('dashboard_release', 'dashboard Wazuh plugin version probe failed'),
                ('indexer_release', 'indexer effective Wazuh version probe failed'))
        for knob, reason in legs:
            for reported in ('4.14.9', '4.14.0', ''):
                with self.subTest(component=knob, reported=reported):
                    central, docker = self.central('4.14.1')
                    setattr(docker, knob, reported)
                    # Every path that claims the release: discovery, the ordinary-apply gate and C12.
                    for action in (central.discover, lambda: central_execute(central, '4.14.1'), central.verify):
                        with self.assertRaisesRegex(w.Refused, reason):
                            action()
                    self.assertFalse(any(call[1] in ('compose', 'pull', 'stop', 'rm', 'up') for call in docker.calls if call[0] == 'docker'))
        # The dashboard's ROOT package.json carries the OpenSearch Dashboards release at the top level and the
        # Wazuh release one level down (native capture): reading it must not satisfy the plugin leg.
        central, docker = self.central('4.14.1')
        docker.dashboard_shape = 'opensearch-root'
        for action in (central.discover, lambda: central_execute(central, '4.14.1'), central.verify):
            with self.assertRaisesRegex(w.Refused, 'dashboard Wazuh plugin version probe failed'):
                action()
        # Accept case: both agree with the manager (also when stated explicitly, so the knob itself is inert).
        central, docker = self.central('4.14.1')
        docker.dashboard_release = docker.indexer_release = '4.14.1'
        self.assertEqual(central_execute(central, '4.14.1')['version'], '4.14.1')
        self.assertEqual(central.verify(), {'pass': True, 'version': '4.14.1'})
        # A disagreeing manager is still the first leg and is reported as such.
        central, docker = self.central('4.14.1')
        docker.release = '4.14.9'; docker.dashboard_release = docker.indexer_release = '4.14.1'
        with self.assertRaisesRegex(w.Refused, 'manager effective version probe failed'):
            central.verify()

    def test_an_active_compose_project_outside_the_pilot_layout_is_refused(self):
        central, docker = self.central()
        central.managed_root = docker.managed.parent / 'elsewhere'
        with self.assertRaisesRegex(w.Refused, 'outside the pilot-owned single-node layout'):
            central.discover()
        central.managed_root = docker.managed
        wrong = docker.managed / 'wazuh-docker-4.14.1' / 'multi-node'
        wrong.mkdir(parents=True); (wrong / 'docker-compose.yml').write_text('services: {}\n')
        docker.project, docker.compose = wrong, wrong / 'docker-compose.yml'
        with self.assertRaisesRegex(w.Refused, 'outside the pilot-owned single-node layout'):
            central.discover()

    def test_execute_is_a_noop_on_an_absent_stack_so_a_fresh_install_pins_the_requested_release(self):
        central, docker = self.central()
        docker.drop = set(w.SERVICES)
        self.assertEqual(central_execute(central, '4.14.6'), {'changed': False, 'fresh': True, 'version': '4.14.6'})

    def test_execute_accepts_an_existing_stack_at_exactly_the_requested_release(self):
        central, docker = self.central('4.14.1')
        result = central_execute(central, '4.14.1')
        self.assertEqual(result, {'changed': False, 'fresh': False, 'version': '4.14.1', 'directory': str(docker.project)})

    def test_execute_refuses_an_unauthorized_release_change_before_looking_at_anything_that_could_mutate(self):
        # Without wazuh_upgrade authorization only an exact match passes. An unauthorized 4.14.1 -> 4.14.9
        # (and any other pair) is refused by the upgrade rule; a request below the running release is
        # refused earlier, because the registered agents (running at the manager release) would be newer.
        reasons = {('4.14.1', '4.14.9'): TRANSITION_REFUSAL,
                   ('4.14.1', '4.14.11'): TRANSITION_REFUSAL,
                   ('4.14.9', '4.14.1'): 'registered agent is newer than the central release',
                   ('4.14.6', '4.14.9'): TRANSITION_REFUSAL,
                   ('4.14.9', '4.14.6'): 'registered agent is newer than the central release'}
        for (running, requested), reason in reasons.items():
            with self.subTest(running=running, requested=requested):
                central, docker = self.central(running)
                with self.assertRaisesRegex(w.Refused, reason):
                    central_execute(central, requested)
                self.assertFalse(any(call[1] in ('compose', 'pull', 'stop', 'rm', 'run', 'up', 'restart', 'image') and call[:3] != ['docker', 'image', 'inspect']
                                     for call in docker.calls if call[0] == 'docker'), docker.calls)

    def test_execute_refuses_every_pair_outside_the_table_before_any_mutating_docker_call(self):
        # The transition table (CENTRAL_TRANSITIONS) is the only authority, with or without the authorization.
        # Agents sit at the source release so the refusal under test is the pair itself, not the registry bound.
        cases = (('4.14.1', '4.14.11', False), ('4.14.1', '4.14.10', True), ('4.14.6', '4.14.11', True),
                 ('4.14.9', '4.14.11', True), ('4.14.10', '4.14.11', True), ('4.14.11', '4.14.1', True),
                 ('4.14.11', '4.14.9', True), ('4.14.11', '4.14.10', True))
        for running, requested, upgrade in cases:
            with self.subTest(running=running, requested=requested, upgrade=upgrade):
                central, docker = self.central(running, agents={'001': '4.14.1'})
                with self.assertRaisesRegex(w.Refused, TRANSITION_REFUSAL):
                    central_execute(central, requested, upgrade=upgrade)
                self.assertFalse(any(call[1] in ('compose', 'pull', 'stop', 'rm', 'run', 'up', 'restart', 'image') and call[:3] != ['docker', 'image', 'inspect']
                                     for call in docker.calls if call[0] == 'docker'), docker.calls)

    def test_a_stack_at_a_listed_target_is_accepted_in_its_own_or_a_source_release_directory_only(self):
        # A controlled upgrade keeps the SOURCE release's Compose directory, so the identical rerun at the target
        # (4.14.11 living in wazuh-docker-4.14.1) must be accepted. The accepted set comes from the table: the
        # target's own directory plus the directory of each source that can reach it, nothing else.
        cases = (('4.14.11', '4.14.11', True), ('4.14.11', '4.14.1', True),
                 ('4.14.11', '4.14.6', False), ('4.14.11', '4.14.9', False), ('4.14.11', '4.14.10', False),
                 ('4.14.9', '4.14.9', True), ('4.14.9', '4.14.1', True), ('4.14.9', '4.14.11', False),
                 ('4.14.6', '4.14.6', True), ('4.14.6', '4.14.1', False),
                 ('4.14.1', '4.14.1', True), ('4.14.1', '4.14.11', False))
        for release, directory, accepted in cases:
            with self.subTest(release=release, directory=directory):
                central, docker = self.central(release, agents={'001': '4.14.1'})
                other = docker.managed / ('wazuh-docker-' + directory) / 'single-node'
                if not other.exists():
                    other.mkdir(parents=True); (other / 'docker-compose.yml').write_text('services: {}\n')
                docker.project, docker.compose = other, other / 'docker-compose.yml'
                if accepted:
                    result = central_execute(central, release)
                    self.assertEqual((result['changed'], result['version'], result['directory']), (False, release, str(other)))
                else:
                    with self.assertRaisesRegex(w.Refused, 'does not match the requested release'):
                        central_execute(central, release)

    def test_the_transition_table_is_well_formed_and_the_refusal_names_exactly_its_pairs(self):
        table = w.CENTRAL_TRANSITIONS
        self.assertIsInstance(table, tuple)
        self.assertEqual(len(table), len(set(table)), 'a pair is listed once')
        for source, target in table:
            self.assertGreater(w.version(target), w.version(source), 'the table only lists upgrades')
        self.assertIn(('4.14.1', '4.14.9'), table, 'the existing 4.14.1 -> 4.14.9 upgrade must stay supported')
        self.assertIn(('4.14.1', '4.14.11'), table)
        self.assertEqual(w.central_sources('4.14.11'), ('4.14.1',))
        self.assertEqual(w.central_sources('4.14.9'), ('4.14.1',))
        self.assertEqual(w.central_sources('4.14.1'), (), 'no source reaches 4.14.1')
        central, docker = self.central('4.14.1')
        with self.assertRaises(w.Refused) as refusal:
            central_execute(central, '4.14.11')
        named = tuple(re.findall(r'([0-9]+[.][0-9]+[.][0-9]+) -> ([0-9]+[.][0-9]+[.][0-9]+)', str(refusal.exception)))
        self.assertEqual(sorted(named), sorted(table), 'the refusal text and the table must list the same pairs')
        self.assertEqual(str(refusal.exception), TRANSITION_REFUSAL)

    def test_execute_refuses_an_invalid_or_unsupported_target(self):
        central, _ = self.central()
        for target in ('', '5.0.0', '4.14', 'latest', '4.14.1-1'):
            with self.assertRaises(w.Refused, msg=target):
                central_execute(central, target)

    def test_execute_refuses_a_registered_agent_newer_than_the_running_manager(self):
        central, docker = self.central('4.14.1', agents={'001': '4.14.1', '002': '4.14.9'})
        with self.assertRaisesRegex(w.Refused, 'registered agent is newer than the central release'):
            central_execute(central, '4.14.1')
        docker.agents['002'] = '4.14.1'
        central_execute(central, '4.14.1')

    def test_execute_refuses_when_the_active_compose_directory_is_not_the_requested_releases(self):
        central, docker = self.central('4.14.1')
        other = docker.managed / 'wazuh-docker-4.14.9' / 'single-node'
        other.mkdir(parents=True); (other / 'docker-compose.yml').write_text('services: {}\n')
        docker.project, docker.compose = other, other / 'docker-compose.yml'
        with self.assertRaisesRegex(w.Refused, 'does not match the requested release'):
            central_execute(central, '4.14.1')

    def test_registry_bounds_every_retained_agent_and_unknown_versions_are_refused(self):
        central, docker = self.central('4.14.1', agents={'001': '4.14.1', '002': '4.14.6'})
        self.assertEqual(central.check_agents('4.14.6'), {'001': '4.14.1', '002': '4.14.6'})
        with self.assertRaisesRegex(w.Refused, r'newer than the central release \(agent ID 002\)'):
            central.check_agents('4.14.1')
        docker.agents = {}
        self.assertEqual(central.check_agents('4.14.1'), {}, 'a registry with only the manager is valid')
        original = docker.run
        docker.run = lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, 'garbage', '') if '-l' in argv else original(argv, **kwargs)
        with self.assertRaisesRegex(w.Refused, 'unknown or ambiguous manager agent registry'):
            central.check_agents('4.14.9')

    def test_captured_agent_states_connected_older_and_disconnected_are_accepted_never_connected_blocks(self):
        # Native captures (agent_control -l/-i): an Active agent on an older release and a Disconnected
        # one still report their release and are fine; a registered agent that never connected reports
        # `Client version: (null)` with rc 0 and blocks (fail closed, decision A4) until it is removed.
        central, docker = self.central('4.14.9', agents={'001': '4.14.1', '002': {'status': 'Disconnected', 'release': '4.14.9'}})
        listing = docker.agent_list()
        self.assertIn('Active', listing); self.assertIn('Disconnected', listing)
        self.assertEqual(central.check_agents('4.14.9'), {'001': '4.14.1', '002': '4.14.9'})
        self.assertEqual(central.verify(), {'pass': True, 'version': '4.14.9'})
        docker.agents['003'] = {'status': 'Never connected'}
        self.assertIn('Never connected', docker.agent_list())
        self.assertIn('Client version:      (null)', docker.agent_info('003'))
        for action in (lambda: central.check_agents('4.14.9'), central.verify, lambda: central_execute(central, '4.14.9')):
            with self.assertRaises(w.Refused) as refusal:
                action()
            self.assertEqual(str(refusal.exception), 'unknown retained agent version in manager registry (agent ID 003)')
        # The refusal names the offending agent by its numeric id only: never its name, address or any text.
        value = w.typed_error('refused', str(refusal.exception))
        for leaked in ('ghost-never', '10.9.9.9', 'agent-003'):
            self.assertNotIn(leaked, json.dumps(value))
        # Removing the agent (manage_agents -r) restores the ordinary path.
        del docker.agents['003']
        self.assertEqual(central.verify(), {'pass': True, 'version': '4.14.9'})

    def test_a_pre_4_14_agent_or_an_unparsable_registry_entry_blocks_and_is_named(self):
        for release in ('4.8.0', '3.13.6'):
            central, docker = self.central('4.14.1', agents={'001': '4.14.1', '017': release})
            with self.assertRaisesRegex(w.Refused, r'unknown retained agent version in manager registry \(agent ID 017\)'):
                central.verify()
        # An id with many digits is bounded in the message.
        central, docker = self.central('4.14.1', agents={'1234567890123': {'status': 'Never connected'}})
        with self.assertRaises(w.Refused) as refusal:
            central.verify()
        self.assertEqual(str(refusal.exception), 'unknown retained agent version in manager registry (agent ID 123456789)')

    def test_verify_is_the_read_only_native_oracle_for_c12(self):
        central, docker = self.central('4.14.1', agents={'001': '4.14.1'})
        self.assertEqual(central.verify(), {'pass': True, 'version': '4.14.1'})
        docker.agents['001'] = '4.14.9'
        with self.assertRaisesRegex(w.Refused, 'newer than the central release'):
            central.verify()
        docker.agents['001'] = '4.14.1'; docker.drop = set(w.SERVICES)
        with self.assertRaisesRegex(w.Refused, 'central stack is absent'):
            central.verify()

    def test_central_reads_never_lock_or_create_state(self):
        central, docker = self.central()
        with mock.patch.object(w, 'bounded_flock', side_effect=AssertionError('a read must not lock')):
            central.observe_manager(); central.verify()
        self.assertFalse((docker.managed.parent / 'private').exists())
        for call in docker.calls:
            self.assertNotIn(call[1], ('compose', 'pull', 'stop', 'rm', 'up', 'restart'), call)


MUTATING_DOCKER = ('compose', 'pull', 'stop', 'rm', 'run', 'up', 'restart', 'image')


class UpgradeOnlyTests(unittest.TestCase):
    """`--upgrade-only-from S` (pilot hotfix wazuh-manager-upgrade, PR 498 round 2): the release found UNDER the writer
    lock decides, so a manager that moved after the operator confirmed it is never given the ordinary apply or
    another operation. Without the argument nothing changes (T7)."""

    def docker_central(self, release):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        docker = Docker(w, root, release, None)
        central = w.Central(root=root / 'private', managed_root=docker.managed, runner=docker)
        return central, docker

    def spy_on_admission(self, central):
        admitted = []
        make = central.make_reader
        def wrapped(*args, **kwargs):
            reader = make(*args, **kwargs)
            def admit(state, preview):
                admitted.append(preview)
                raise AssertionError('reader admission must not be reached')
            reader.admit = admit
            return reader
        central.make_reader = wrapped
        return admitted

    def mutating(self, docker):
        return [call for call in docker.calls
                if call[0] == 'docker' and call[1] in MUTATING_DOCKER and call[:3] != ['docker', 'image', 'inspect']]

    # T1
    def test_a_manager_still_on_the_confirmed_source_is_upgraded_and_reports_who_did_it(self):
        for target in ('4.14.9', '4.14.11'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temp:
                central = FakeCentral(Path(temp), migrate=False)
                result = central.execute(target, upgrade=True, upgrade_only_from='4.14.1')
                self.assertEqual((result['changed'], result['version'], result['outcome'], result['source'], result['version_only']),
                                 (True, target, 'upgraded', '4.14.1', True))
                self.assertEqual(central.compose.read_text().splitlines(),
                                 ['image: wazuh/' + service.replace('.', '-') + ':' + target for service in w.SERVICES])

    # T2
    def test_a_manager_already_at_the_target_changes_nothing_and_never_reaches_admission(self):
        central, docker = self.docker_central('4.14.11')
        admitted = self.spy_on_admission(central)
        for preview in (False, True):
            result = central_execute(central, '4.14.11', upgrade=True, upgrade_only_from='4.14.1', preview=preview)
            self.assertEqual(result, {'changed': False, 'fresh': False, 'version': '4.14.11', 'directory': str(docker.project),
                                      'version_only': True, 'outcome': 'already-target', 'source': '4.14.11'}, preview)
        self.assertEqual(admitted, [])
        self.assertEqual(self.mutating(docker), [])
        self.assertFalse(list((central.root).glob('central-*')), 'no backup or journal')

    # T3
    def test_a_manager_that_moved_to_any_other_release_is_refused_before_admission_and_any_change(self):
        for running in ('4.14.9', '4.14.6', '4.14.10'):
            for preview in (False, True):
                with self.subTest(running=running, preview=preview):
                    central, docker = self.docker_central(running)
                    admitted = self.spy_on_admission(central)
                    with self.assertRaisesRegex(w.Refused, '^manager release changed since it was confirmed$'):
                        central_execute(central, '4.14.11', upgrade=True, upgrade_only_from='4.14.1', preview=preview)
                    self.assertEqual(admitted, [])
                    self.assertEqual(self.mutating(docker), [])

    # T4
    def test_an_absent_stack_is_refused_not_installed(self):
        central, docker = self.docker_central('4.14.1')
        docker.drop = set(w.SERVICES)
        for preview in (False, True):
            with self.assertRaisesRegex(w.Refused, 'found no central stack'):
                central_execute(central, '4.14.11', upgrade=True, upgrade_only_from='4.14.1', preview=preview)
        self.assertEqual(self.mutating(docker), [])
        # The same absence without the argument is still the fresh-install signal the ordinary apply relies on.
        self.assertEqual(central_execute(central, '4.14.11'), {'changed': False, 'fresh': True, 'version': '4.14.11'})

    # T5
    def test_the_preview_of_a_confirmed_source_names_the_planned_upgrade(self):
        with tempfile.TemporaryDirectory() as temp:
            central = FakeCentral(Path(temp))
            result = central.execute('4.14.11', upgrade=True, preview=True, upgrade_only_from='4.14.1')
            self.assertEqual(result, {'changed': False, 'planned_upgrade': True, 'directory': str(central.project), 'version': '4.14.11',
                                      'version_only': True, 'outcome': 'planned-upgrade', 'source': '4.14.1'})
            self.assertEqual(central.calls, [])
            self.assertFalse(list(central.root.glob('central-*')))

    # T6
    def test_the_argument_is_refused_without_the_authorization_with_recovery_or_when_malformed_or_unlisted(self):
        cases = (
            ('no authorization', dict(upgrade=False, upgrade_only_from='4.14.1'), 'requires the explicit upgrade authorization'),
            ('with recovery', dict(upgrade=True, recover=True, upgrade_only_from='4.14.1'), 'cannot be combined with recovery'),
            ('malformed', dict(upgrade=True, upgrade_only_from='4.14'), 'unsupported Wazuh release'),
            ('not stable', dict(upgrade=True, upgrade_only_from='4.14.1-1'), 'unsupported Wazuh release'),
            ('unlisted pair', dict(upgrade=True, upgrade_only_from='4.14.6'), 'not a listed central transition source'),
            ('the target itself', dict(upgrade=True, upgrade_only_from='4.14.11'), 'not a listed central transition source'),
        )
        for name, kwargs, reason in cases:
            with self.subTest(name):
                central, docker = self.docker_central('4.14.1')
                with self.assertRaisesRegex(w.Refused, reason):
                    central_execute(central, '4.14.11', **kwargs)
                self.assertEqual(self.mutating(docker), [])
                self.assertEqual([call for call in docker.calls if call[0] == 'docker'], [], 'refused before it looked at the stack')

    # T7
    def test_without_the_argument_the_results_are_exactly_what_they_were(self):
        central, docker = self.docker_central('4.14.11')
        self.assertEqual(central_execute(central, '4.14.11', upgrade=True),
                         {'changed': False, 'fresh': False, 'version': '4.14.11', 'directory': str(docker.project)})
        with tempfile.TemporaryDirectory() as temp:
            central = FakeCentral(Path(temp), migrate=False)
            result = central.execute('4.14.11', upgrade=True)
            self.assertEqual(set(result), {'changed', 'version', 'directory', 'backup'})
        with tempfile.TemporaryDirectory() as temp:
            central = FakeCentral(Path(temp))
            self.assertEqual(set(central.execute('4.14.11', upgrade=True, preview=True)), {'changed', 'planned_upgrade', 'directory', 'version'})


class CommandLineTests(unittest.TestCase):
    """The real entry point: arguments, exit status and the typed JSON a playbook consumes."""

    def invoke(self, *argv, stdin='', commands=None, family='Debian'):
        commands = commands or Commands(family)
        stdout = io.StringIO()
        with mock.patch.object(sys, 'argv', ['wazuh-transaction.py', *argv]), mock.patch.object(sys, 'stdin', io.StringIO(stdin)), \
                mock.patch.object(w, 'is_root', return_value=True), mock.patch.object(w, 'Runner', lambda: commands), \
                contextlib.redirect_stdout(stdout):
            status = w.main()
        return status, json.loads(stdout.getvalue())

    def test_agent_check_prints_the_plan_and_exits_zero(self):
        status, value = self.invoke('agent-check', '--family', 'Debian', '--manager', '4.14.9', '--version', '',
                                    commands=Commands('Debian', '4.14.1-1'))
        self.assertEqual((status, value['package'], value['install']), (0, '4.14.1-1', False))
        status, value = self.invoke('agent-check', '--family', 'RedHat', '--manager', '4.14.9', commands=Commands('RedHat', ''))
        self.assertEqual((status, value['package'], value['install']), (0, '4.14.9-1', True))

    def test_a_refusal_is_a_nonzero_exit_with_only_the_typed_pair_on_stdout(self):
        status, value = self.invoke('agent-check', '--family', 'Debian', '--manager', '4.14.0')
        self.assertEqual(status, 1)
        self.assertEqual(set(value), {'error', 'error_kind'})
        self.assertEqual((value['error_kind'], value['error']), ('refused', 'installed Wazuh agent is newer than the observed manager'))
        status, value = self.invoke('agent-check', '--family', 'Debian', '--manager', '4.14.9', '--version', '4.14.6',
                                    commands=Commands('Debian', '4.14.9-1'))
        self.assertEqual((status, value['error']), (1, 'Wazuh agent downgrade refused'))
        status, value = self.invoke('agent-check', '--family', 'Debian', '--manager', '4.14.9', '--version', '4.14.9')
        self.assertEqual((status, value['error']), (1, 'agent upgrade requires wazuh_upgrade=true and target 4.14.9'))
        status, value = self.invoke('central', '--version', '4.14.9', '--legacy', '4.14.1')
        self.assertEqual((status, value['error']), (1, 'wazuh_version conflicts with wazuh_docker_version'))

    def test_a_native_failure_is_typed_without_leaking_what_failed(self):
        class Broken(Commands):
            def run(self, argv, **kwargs):
                raise KeyError('SECRET_SENTINEL')
        status, value = self.invoke('agent-check', commands=Broken())
        self.assertEqual((status, value['error_kind']), (1, 'native'))
        self.assertNotIn('SECRET_SENTINEL', json.dumps(value))

    # kjelly/pilot#576 (P2): a refusal raised because of another one printed only its own message
    # (`central upgrade failed AND recovery failed; persistent journal retained`): no reason at all.

    def failing_with(self, failure):
        """What main() prints (and returns) when the action raises `failure`; the real entry point, only the action is replaced."""
        def refuse(*args, **kwargs):
            raise failure
        with mock.patch.object(w, 'agent_plan', refuse):
            return self.invoke('agent-check', '--family', 'Debian', '--manager', '4.14.9')

    @staticmethod
    def caused(outer, *causes):
        """Refused(outer) raised `from` a chain of the given causes (a string is a Refused, anything else an exception)."""
        node = None
        for cause in reversed(causes):
            made = w.Refused(cause) if isinstance(cause, str) else cause
            made.__cause__ = node
            node = made
        failure = w.Refused(outer)
        failure.__cause__ = node
        return failure

    def test_a_refusal_raised_because_of_another_prints_both_and_still_only_the_typed_pair(self):
        status, value = self.failing_with(self.caused('central upgrade failed AND recovery failed; persistent journal retained',
                                                      WAIT_TIMEOUT + 'indexer health failed'))
        self.assertEqual((status, set(value), value['error_kind']), (1, {'error', 'error_kind'}, 'refused'))
        self.assertEqual(value['error'], 'central upgrade failed AND recovery failed; persistent journal retained'
                                         ' | caused by: ' + WAIT_TIMEOUT + 'indexer health failed')

    def test_the_chain_follows_an_explicit_cause_then_an_implicit_context_and_stops_at_from_none(self):
        # The real shape of Central.execute: the recovery error is raised while the failure is being handled (context) and the
        # outer refusal is raised `from` it (cause), so the printed order is outer, recovery, original failure.
        try:
            try:
                raise w.Refused('original failure')
            except w.Refused:
                try:
                    raise w.Refused('recovery failure')
                except w.Refused as recovery:
                    raise w.Refused('outer text') from recovery
        except w.Refused as chained:
            status, value = self.failing_with(chained)
        self.assertEqual(value['error'], 'outer text | caused by: recovery failure | caused by: original failure')
        try:
            try:
                raise w.Refused('hidden by from-none')
            except w.Refused:
                raise w.Refused('outer text') from None
        except w.Refused as silenced:
            status, value = self.failing_with(silenced)
        self.assertEqual(value['error'], 'outer text')

    def test_only_a_refusal_ever_contributes_its_text_to_the_chain(self):
        sentinel = secrets.token_hex(12)
        paths = '/etc/pilot-' + sentinel
        causes = (OSError(2, 'No such file ' + sentinel, paths), KeyError(sentinel), ValueError(sentinel),
                  subprocess.CalledProcessError(1, ['docker', '--token=' + sentinel], output=sentinel, stderr=sentinel))
        for cause in causes:
            with self.subTest(cause=type(cause).__name__):
                status, value = self.failing_with(self.caused('central upgrade failed AND recovery failed; persistent journal retained', cause))
                self.assertEqual(value['error'], 'central upgrade failed AND recovery failed; persistent journal retained'
                                                 ' | caused by: non-refusal error')
                self.assertNotIn(sentinel, json.dumps(value))
                # The walk stops at it: a refusal behind a foreign exception is not reached through it.
                status, value = self.failing_with(self.caused('outer', cause, 'behind the foreign exception'))
                self.assertEqual(value['error'], 'outer | caused by: non-refusal error')
        # An exception that was merely being handled when the refusal was raised says nothing about why: nothing is added.
        try:
            try:
                raise OSError(sentinel)
            except OSError:
                raise w.Refused('an unrelated refusal')
        except w.Refused as implicit:
            status, value = self.failing_with(implicit)
        self.assertEqual(value['error'], 'an unrelated refusal')
        self.assertNotIn(sentinel, json.dumps(value))

    def test_a_long_chain_keeps_every_reason_visible_inside_the_typed_limit(self):
        outer = 'central upgrade failed AND recovery failed; persistent journal retained' + ' outer' * 40
        inner = WAIT_TIMEOUT + 'indexer health failed ' * 8
        status, value = self.failing_with(self.caused(outer, inner, 'original ' + 'x' * 400))
        self.assertLessEqual(len(value['error']), w.TYPED_ERROR_LIMIT)
        parts = value['error'].split(w.CAUSE_SEPARATOR)
        self.assertEqual(len(parts), 3, value['error'])
        self.assertTrue(parts[0].startswith('central upgrade failed AND recovery failed'), 'the outer text leads')
        self.assertTrue(parts[1].startswith('central health wait timed out after 1200 seconds'), 'the inner reason survives a long outer text')
        self.assertTrue(parts[2].startswith('original xxx'))
        self.assertTrue(all(part.endswith('...') for part in parts), parts)
        # Short texts are never cut because a neighbour is long.
        status, value = self.failing_with(self.caused('short outer', 'short inner', 'z' * 500))
        self.assertTrue(value['error'].startswith('short outer | caused by: short inner | caused by: zzz'))
        self.assertLessEqual(len(value['error']), w.TYPED_ERROR_LIMIT)

    def test_the_chain_is_bounded_and_survives_a_cycle(self):
        status, value = self.failing_with(self.caused('r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6'))
        self.assertEqual(value['error'], 'r0 | caused by: r1 | caused by: r2 | caused by: r3')
        first, second = w.Refused('first'), w.Refused('second')
        first.__cause__, second.__cause__ = second, first
        status, value = self.failing_with(first)
        self.assertEqual(value['error'], 'first | caused by: second')

    def test_a_link_the_previous_part_already_quotes_is_not_printed_again_and_the_walk_goes_on(self):
        probe = w.Refused('indexer health failed: cluster status is red')
        original = w.Refused('native Compose removed manager before target creation failed')
        probe.__cause__ = original
        timeout = w.Refused(UNREADABLE_WAIT_TIMEOUT + str(probe))
        timeout.__cause__ = probe
        outer = w.Refused('central upgrade failed AND recovery failed; persistent journal retained')
        outer.__cause__ = timeout
        status, value = self.failing_with(outer)
        self.assertEqual(value['error'], 'central upgrade failed AND recovery failed; persistent journal retained'
                                         ' | caused by: ' + UNREADABLE_WAIT_TIMEOUT +
                                         'indexer health failed: cluster status is red'
                                         ' | caused by: native Compose removed manager before target creation failed')
        # Two different reasons are both kept: only a text the previous part contains is dropped.
        status, value = self.failing_with(self.caused('first', 'second', 'third'))
        self.assertEqual(value['error'], 'first | caused by: second | caused by: third')

    def test_the_fair_shares_never_cut_a_part_that_fits_and_never_exceed_the_budget(self):
        for sizes, budget, expected in (([10, 20, 30], 100, [10, 20, 30]), ([200, 10, 200], 150, [70, 10, 70]),
                                        ([500, 500, 500], 99, [33, 33, 33]), ([5, 500], 100, [5, 95])):
            with self.subTest(sizes=sizes):
                shares = w.fair_shares(sizes, budget)
                self.assertEqual(shares, expected)
                self.assertLessEqual(sum(shares), budget)
                self.assertTrue(all(share <= size for share, size in zip(shares, sizes)))

    def test_the_typed_limit_is_one_value_for_the_cut_the_playbook_pattern_and_the_chain(self):
        self.assertEqual(w.TYPED_ERROR_LIMIT, 300)
        self.assertEqual(len(w.typed_error('refused', 'x' * 1000)['error']), w.TYPED_ERROR_LIMIT)
        playbook = (REPO / 'playbooks/apply/wazuh-manager-apply.yml').read_text()
        pattern, = {value for value in re.findall(r"regex_search\('([^']+)'\)", playbook) if value.startswith('(?<="error": ")')}
        self.assertIn('{1,%d}' % w.TYPED_ERROR_LIMIT, pattern, 'the playbook reads exactly what typed_error keeps')

    def test_both_consumers_of_a_typed_refusal_read_the_whole_chain(self):
        # The two readers of main()'s output, from their own source: the manager playbook's rescue (a Jinja regex_search over the
        # coordinator's stdout) and internal/hotfix.CoordinatorRefusals (the Go pattern over the playbook's disclosure line).
        playbook = (REPO / 'playbooks/apply/wazuh-manager-apply.yml').read_text()
        error_pattern, = {value for value in re.findall(r"regex_search\('([^']+)'\)", playbook) if value.startswith('(?<="error": ")')}
        go = (REPO / 'internal/hotfix/wazuh_manager_upgrade.go').read_text()
        disclosed = re.search(r'coordinatorRefusal = regexp\.MustCompile\(`([^`]+)`\)', go).group(1)
        failure = self.caused('central upgrade failed AND recovery failed; persistent journal retained',
                              WAIT_TIMEOUT + 'indexer health failed',
                              'indexer health failed: cluster status is red')
        status, value = self.failing_with(failure)
        printed = json.dumps(value)  # what Ansible's task result holds in stdout
        self.assertEqual(re.search(error_pattern, printed).group(0), value['error'])
        self.assertEqual(value['error'].count(w.CAUSE_SEPARATOR), 2)
        line = 'ok: [host] => {"msg": "Wazuh coordinator refusal: central refused: %s"}' % value['error']
        self.assertEqual(re.search(disclosed, line).group(1), 'central refused: ' + value['error'])

    def test_a_live_layout_refusal_keeps_its_purpose_through_the_chain_and_both_consumers_read_it_whole(self):
        # kjelly/pilot#578: the refusal of a directory that never settled is `<prefix> [<purpose>] <root>:<directory> rounds=<n>`.
        # It is the last part of the chain Central.execute prints when the recovery that follows a failure hits it, so it is cut
        # to its share, from the end: the purpose comes before the directory for that reason. Both readers of the printed text
        # (the playbook rescue's regex over stdout, internal/hotfix.CoordinatorRefusals over the disclosure line) read it whole.
        walk = w.ScopeLayout.unsettled(w.ScopeLayout.MEMBERSHIP, 'central-recovery-scope',
                                       {'/var/lib/docker/volumes/single-node_wazuh-indexer-data/_data': 'directory'},
                                       '/var/lib/docker/volumes/single-node_wazuh-indexer-data/_data/nodes/0/indices', 6)
        self.assertEqual(walk, 'live layout directory membership changed during inspection [central-recovery-scope] '
                               'single-node_wazuh-indexer-data:/nodes/0/indices rounds=6')
        outer = 'central upgrade failed AND recovery failed; persistent journal retained'
        status, two = self.failing_with(self.caused(outer, walk))
        self.assertEqual((status, two['error']), (1, outer + w.CAUSE_SEPARATOR + walk), 'two parts fit: nothing is cut')
        status, three = self.failing_with(self.caused(outer, WAIT_TIMEOUT
                                                      + 'indexer health failed' * 5, walk))
        self.assertLessEqual(len(three['error']), w.TYPED_ERROR_LIMIT)
        self.assertEqual(three['error'].count(w.CAUSE_SEPARATOR), 2)
        self.assertIn('live layout directory membership changed during inspection [central-recovery-scope] ', three['error'],
                      'the cut never takes the purpose away')
        playbook = (REPO / 'playbooks/apply/wazuh-manager-apply.yml').read_text()
        error_pattern, = {value for value in re.findall(r"regex_search\('([^']+)'\)", playbook) if value.startswith('(?<="error": ")')}
        go = (REPO / 'internal/hotfix/wazuh_manager_upgrade.go').read_text()
        disclosed = re.search(r'coordinatorRefusal = regexp\.MustCompile\(`([^`]+)`\)', go).group(1)
        for value in (two, three):
            self.assertEqual(re.search(error_pattern, json.dumps(value)).group(0), value['error'])
            line = 'ok: [host] => {"msg": "Wazuh coordinator refusal: central refused: %s"}' % value['error']
            self.assertEqual(re.search(disclosed, line).group(1), 'central refused: ' + value['error'])
        # The Go test reads the very same text from a fixture shaped like the playbook's output (internal/hotfix/testdata).
        fixture = (REPO / 'internal/hotfix/testdata/ansible-coordinator-refusal-layout.txt').read_text()
        self.assertIn('Wazuh coordinator refusal: central refused: ' + two['error'], fixture)

    def test_two_layout_causes_in_one_chain_keep_each_purpose_and_cut_only_the_directories(self):
        # kjelly/pilot#578 (review P3-2). The upgrade fails on a live layout refusal and so does the recovery that follows it:
        # the chain is the outer text and two layout refusals, which share the 300 characters. Each keeps its `[<purpose>]`
        # (it comes before the directory), but the directory and `rounds=` can be cut to `...`, so the whole directory is not in
        # the chain. This records that limit; it is the documented behavior, not a claim that the text is complete.
        root = '/var/lib/docker/volumes/single-node_wazuh-indexer-data/_data'
        deep = Path(root) / 'nodes/0/indices/AbCdEfGhIjKlMnOpQrStUv/0/index'
        walk = lambda purpose: w.LayoutRefused(w.ScopeLayout.unsettled(w.ScopeLayout.MEMBERSHIP, purpose, {root: 'directory'}, deep, 6))
        upgrade, recovery = walk('central-post-switch'), walk('central-restored')
        outer = 'central upgrade failed AND recovery failed; persistent journal retained'
        whole = str(upgrade)
        self.assertEqual(whole, 'live layout directory membership changed during inspection [central-post-switch] '
                                'single-node_wazuh-indexer-data:/nodes/0/indices/AbCdEfGhIjKlMnOpQrStUv/0/index rounds=6')
        # The shape Central.execute raises: the recovery is raised while the upgrade failure is being handled (context), and the
        # outer refusal is raised `from` the recovery (cause).
        try:
            try:
                raise upgrade
            except w.Refused:
                try:
                    raise recovery
                except w.Refused as caught:
                    raise w.Refused(outer) from caught
        except w.Refused as chained:
            status, value = self.failing_with(chained)
        text = value['error']
        self.assertEqual((status, value['error_kind']), (1, 'refused'))
        self.assertLessEqual(len(text), w.TYPED_ERROR_LIMIT)
        parts = text.split(w.CAUSE_SEPARATOR)
        self.assertEqual(len(parts), 3, text)
        self.assertEqual(parts[0], outer)
        for part, purpose in ((parts[1], 'central-restored'), (parts[2], 'central-post-switch')):
            self.assertTrue(part.startswith('live layout directory membership changed during inspection [%s] ' % purpose),
                            'the purpose survives the cut: ' + part)
        # The limit: the directory is cut, and with it `rounds=`; the whole text is not anywhere in the chain.
        self.assertTrue(parts[1].endswith('...') and parts[2].endswith('...'), parts)
        self.assertNotIn('rounds=', text)
        self.assertNotIn(whole, text)
        self.assertNotIn('/nodes/0/indices/AbCdEfGhIjKlMnOpQrStUv/0/index', text)
        # Control: a single layout refusal, or one behind the short outer text of a recovered upgrade, is not cut.
        status, single = self.failing_with(upgrade)
        self.assertEqual(single['error'], whole)
        status, recovered = self.failing_with(self.caused('central upgrade failed; previous images, data and availability recovered', upgrade))
        self.assertEqual(recovered['error'], 'central upgrade failed; previous images, data and availability recovered'
                                             + w.CAUSE_SEPARATOR + whole)

    def test_central_actions_run_execute_under_the_writer_and_the_c12_oracle(self):
        with tempfile.TemporaryDirectory() as temporary:
            docker = Docker(w, Path(temporary), '4.14.1')
            root = Path(temporary) / 'p'
            with mock.patch.object(w.Central, '__init__', lambda self, **kwargs: w.Transaction.__init__(self, 'central', runner=docker, root=root) or setattr(self, 'managed_root', docker.managed)):
                def run(*action):
                    # `central` is a mutating action: it needs the exact host-wide writer owner (B's contract).
                    if action[0] != 'central':
                        return self.invoke(*action, commands=docker)
                    w.HostWriter(root).claim(CENTRAL_OWNER, 'central')
                    try:
                        return self.invoke(*action, '--owner', CENTRAL_OWNER, commands=docker)
                    finally:
                        w.HostWriter(root).release(CENTRAL_OWNER)
                self.assertEqual(run('manager-version'), (0, {'version': '4.14.1'}))
                self.assertEqual(run('central', '--version', '4.14.1')[1]['fresh'], False)
                self.assertEqual(run('central-verify'), (0, {'pass': True, 'version': '4.14.1'}))
                # No authorization, or an authorization for a pair the table does not list: the same typed refusal.
                for requested, extra in (('4.14.9', ()), ('4.14.11', ()), ('4.14.10', ('--upgrade',))):
                    status, value = run('central', '--version', requested, *extra)
                    self.assertEqual((status, value['error'], value['error_kind']), (1, TRANSITION_REFUSAL, 'refused'), (requested, extra))
                # Without the writer owner the same action is refused before it looks at anything.
                status, value = self.invoke('central', '--version', '4.14.1', '--owner', CENTRAL_OWNER, commands=docker)
                self.assertEqual((status, value['error']), (1, 'operation requires the exact host-wide Wazuh writer owner'))
                # The C12 command and the apply action both refuse a dashboard or indexer on another release.
                for knob, reason in (('dashboard_release', 'dashboard Wazuh plugin version probe failed'),
                                     ('indexer_release', 'indexer effective Wazuh version probe failed')):
                    setattr(docker, knob, '4.14.9')
                    for action in (('central-verify',), ('central', '--version', '4.14.1')):
                        status, value = run(*action)
                        self.assertEqual((status, value['error'], value['error_kind']), (1, reason, 'refused'), (knob, action))
                    setattr(docker, knob, None)
                self.assertEqual(run('central-verify'), (0, {'pass': True, 'version': '4.14.1'}))
                self.assertEqual(run('central')[0], 0, 'the default release is the shipped 4.14.1')

    def test_the_central_action_wires_the_argument_and_refuses_it_on_any_other_action(self):
        with tempfile.TemporaryDirectory() as temporary:
            docker = Docker(w, Path(temporary), '4.14.11')
            root = Path(temporary) / 'p'
            with mock.patch.object(w.Central, '__init__', lambda self, **kwargs: w.Transaction.__init__(self, 'central', runner=docker, root=root) or setattr(self, 'managed_root', docker.managed)):
                def run(*action):
                    w.HostWriter(root).claim(CENTRAL_OWNER, 'central')
                    try:
                        return self.invoke(*action, '--owner', CENTRAL_OWNER, commands=docker)
                    finally:
                        w.HostWriter(root).release(CENTRAL_OWNER)
                status, value = run('central', '--version', '4.14.11', '--upgrade', '--upgrade-only-from', '4.14.1')
                self.assertEqual((status, value['outcome'], value['version_only'], value['changed']), (0, 'already-target', True, False))
                status, value = run('central', '--version', '4.14.11', '--upgrade-only-from', '4.14.1')
                self.assertEqual((status, value['error'], value['error_kind']), (1, 'upgrade-only requires the explicit upgrade authorization', 'refused'))
                status, value = run('manager-version', '--upgrade-only-from', '4.14.1')
                self.assertEqual((status, value['error']), (1, '--upgrade-only-from is only valid for the central action'))
                docker.release = '4.14.9'
                docker.tags.update({service: '4.14.9' for service in w.SERVICES})
                status, value = run('central', '--version', '4.14.11', '--upgrade', '--upgrade-only-from', '4.14.1')
                self.assertEqual((status, value['error']), (1, 'manager release changed since it was confirmed'))

    def test_the_cli_refuses_to_run_unprivileged_and_unknown_actions(self):
        with mock.patch.object(sys, 'argv', ['x', 'agent-check']), mock.patch.object(w, 'is_root', return_value=False):
            with self.assertRaises(SystemExit) as stop, contextlib.redirect_stderr(io.StringIO()):
                w.main()
            self.assertEqual(stop.exception.code, 2)
        # writer-claim is a real action since the host-writer ownership contract (it is exercised by CommonWriterTests).
        for action in ('agent-upgrade', 'central-recover'):
            with mock.patch.object(sys, 'argv', ['x', action]), mock.patch.object(w, 'is_root', return_value=True):
                with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                    w.main()

    def test_fresh_rpm_reads_its_plan_from_stdin_and_validates_the_owner(self):
        status, value = self.invoke('agent-rpm-fresh', '--family', 'RedHat', '--owner', '../x',
                                    stdin=json.dumps(w.agent_plan('', '4.14.1')), commands=Commands('RedHat', ''))
        self.assertEqual((status, value['error']), (1, 'invalid private RPM stage owner'))
        # Without the exact host-wide writer owner the stage is refused (B's ownership contract) ...
        status, value = self.invoke('agent-rpm-fresh', '--family', 'RedHat', '--owner', 'a' * 32,
                                    stdin='{}', commands=Commands('RedHat', ''))
        self.assertEqual((status, value['error']), (1, 'operation requires the exact host-wide Wazuh writer owner'))
        # ... and with it a malformed plan is a typed native failure, not a traceback.
        w.HostWriter().claim('a' * 32, 'agent')
        try:
            status, value = self.invoke('agent-rpm-fresh', '--family', 'RedHat', '--owner', 'a' * 32,
                                        stdin='{}', commands=Commands('RedHat', ''))
        finally:
            w.HostWriter().release('a' * 32)
        self.assertEqual((status, value['error_kind']), (1, 'native'), 'a malformed plan is a typed native failure, not a traceback')


if __name__ == '__main__':
    unittest.main(verbosity=2)
