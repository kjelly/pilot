"""RV18 logical handoff controls, independent of kernel read-ahead offsets.

Real filesystem/proc FDs, native-shaped state and actual private journals/callers
are used. Docker and systemd leaves in recovery.fixture are explicit models;
these tests do not certify native queue save, service/MAC or delivery.
"""
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
import wazuh_transaction_test as existing
import wazuh_reader_model as model
import wazuh_recovery_entry_test as recovery
w=existing.w


class CursorTests(unittest.TestCase):
    def fixture(self, root, content=b'x'*700+b'\n'):
        source=root/'source';(source/'alerts/2026/Nov').mkdir(parents=True)
        current=source/'alerts/alerts.json';current.write_bytes(content)
        os.link(current,source/'alerts/2026/Nov/current.json')
        spool=root/'spool';spool.mkdir(mode=0o700);(spool/'state').mkdir(mode=0o700)
        state=model.cursor(spool,source)
        return source,spool,state
    def read(self,root,source,spool,eof=True,frozen=None):
        capability=w.ReaderSource(source,root/'private')
        data=w.ReaderData(spool)
        try:return w.NativeCursor.read(data,capability,{capability.current},eof=eof,frozen=frozen)
        finally:data.close()

    def test_siphash_matches_authenticated_independent_reference_c(self):
        # Original CC0 rsyslog8.2312 member, unchanged bytes; no Python mirror.
        reference=Path(__file__).with_name('rsyslog_imfile_siphash_reference.c')
        self.assertEqual(hashlib.sha256(reference.read_bytes()).hexdigest(),
            '5a26dbc04d736e70692e369bbe1ff1a4bb4e6a1b36a8ba6af87291a1c42c71c3')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);driver=root/'driver.c';binary=root/'reference'
            driver.write_text('#include <stdint.h>\n#include <stdio.h>\n#include <stddef.h>\n'
                'extern int rs_siphash(const uint8_t*,size_t,const uint8_t*,uint8_t*,size_t);\n'
                'int main(void){uint8_t b[512],k[16],o[8];for(int i=0;i<16;i++)k[i]=i;'
                'if(fread(b,1,512,stdin)!=512)return 2;rs_siphash(b,512,k,o,8);'
                'for(int i=0;i<8;i++)printf("%02x",o[i]);return 0;}')
            subprocess.run(['cc','-std=c99','-O0',str(reference),str(driver),'-o',str(binary)],check=True,capture_output=True)
            for content in (bytes(512),bytes(range(256))*2,b'x'*512,bytes((i*79)%256 for i in range(512))):
                result=subprocess.run([str(binary)],input=content,capture_output=True,check=True).stdout.decode()
                self.assertEqual(w.imfile_id(content),result)
                self.assertEqual(w.imfile_id(content+b'not part of the prefix'),result)
            self.assertEqual(w.imfile_id(b'x'*511),'')

    def test_native_current_date_pair_small_no_suffix_and_rotated_informational_label(self):
        for content in (b'small\n',b'x'*700+b'\n'):
            with self.subTest(size=len(content)),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);source,spool,state=self.fixture(root,content)
                proof=self.read(root,source,spool)
                self.assertEqual(len(proof['groups']),1)
                self.assertEqual(len(next(iter(proof['groups'].values()))['aliases']),2)
                self.assertEqual(':' in state.name[len('imfile-state:')+len(str((source/'alerts/alerts.json').stat().st_ino)):],len(content)>=512)
                # Native retained cursor.filename still says alerts.json while
                # the watched name now denotes another group. Bind by inode.
                (source/'alerts/alerts.json').unlink();(source/'alerts/alerts.json').write_bytes(b'NEW\n')
                model.cursor(spool,source)
                proof=self.read(root,source,spool)
                self.assertEqual(len(proof['groups']),2)

    def test_kernel_eof_never_substitutes_for_logical_or_pending_segments(self):
        for change in ({'curr_offs':512,'strt_offs':512}, {'strt_offs':0},
                       {'prev_was_nl':1},{'prev_line_segment':'pending'}, {'prev_msg_segment':'pending'}):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);source,spool,state=self.fixture(root)
                value=json.loads(state.read_text());value.update(change);state.write_text(json.dumps(value))
                with self.assertRaisesRegex(w.Refused,'complete EOF'):self.read(root,source,spool)
                self.read(root,source,spool,eof=False)  # structural resume-only, not handoff

    def test_strict_schema_hash_namespace_and_foreign_cursor_controls(self):
        for failure in ('bool','negative','overflow','range','unknown','duplicate','stale-hash',
                        'foreign-label','stale-inode','competing','hardlink','symlink','mode','missing','empty'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);source,spool,state=self.fixture(root)
                value=json.loads(state.read_text())
                if failure=='bool':value['curr_offs']=True
                elif failure=='negative':value['strt_offs']=-1
                elif failure=='overflow':value['curr_offs']=1<<64
                elif failure=='range':value['strt_offs']=value['curr_offs']+1
                elif failure=='unknown':value['readmode']=0
                elif failure=='foreign-label':value['filename']=str(root/'foreign')
                if failure=='duplicate':state.write_text(state.read_text()[:-1]+',"curr_offs":701}')
                elif failure=='stale-hash':state.rename(state.with_name(state.name[:-16]+'0'*16))
                elif failure=='stale-inode':state.rename(state.with_name('imfile-state:999999999:0000000000000000'))
                elif failure=='competing':(state.parent/state.name.split(':',2)[0:1][0]).write_text('foreign')
                elif failure=='hardlink':os.link(state,root/'outside')
                elif failure=='symlink':state.unlink();state.symlink_to(root/'outside')
                elif failure=='mode':state.chmod(0o644)
                elif failure=='missing':state.unlink()
                elif failure=='empty':state.write_bytes(b'')
                else:state.write_text(json.dumps(value))
                with self.assertRaises((w.Refused,OSError)):self.read(root,source,spool)

    def test_source_frozen_endpoint_and_empty_incomplete_baselines_fail_closed(self):
        for content in (b'',b'unterminated'):
            with self.subTest(content=content),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);source,spool,state=self.fixture(root,content)
                with self.assertRaises(w.Refused):self.read(root,source,spool)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source,spool,state=self.fixture(root)
            proof=self.read(root,source,spool)
            with (source/'alerts/alerts.json').open('ab') as stream:stream.write(b'late\n')
            model.cursor(spool,source)
            with self.assertRaisesRegex(w.Refused,'frozen source'):self.read(root,source,spool,frozen=proof['groups'])

    def test_live_o_trunc_empty_partial_and_changed_reads_retry_before_stop(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source,spool,state=self.fixture(root)
            central=w.Central(root=root/'private');reader=w.Reader(central)
            reader.SPOOL=spool;reader.source=lambda _:str(source)
            data=w.ReaderData(spool)
            try:value={'spool_identity':data.stamp,'cursor_identity':data.identity((spool/'state').stat()),
                'generation':None,'schema':1,'phase':'admitted','request':{},'checker_sha256':'','source':str(source)}
            finally:data.close()
            payload=state.read_bytes();actual=w.NativeCursor.read;attempts=[]
            def transient(*args,**kwargs):
                attempts.append(True)
                if len(attempts)==1:state.write_bytes(b'')
                elif len(attempts)==2:state.write_bytes(payload[:20])
                else:state.write_bytes(payload)
                return actual(*args,**kwargs)
            with mock.patch.object(w.NativeCursor,'read',side_effect=transient):
                result=reader.cursor({'reader':value},eof=True,retry=True)
            self.assertEqual(len(attempts),3);self.assertEqual(len(result['records']),1)
            self.assertIsNone(central.active(),'coherent read cannot create stop/journal authority')

    def test_input_module_full_parameter_names_are_not_subset_qualification(self):
        import runpy
        helper=runpy.run_path(str(existing.REPO/'playbooks/files/pilot-wazuh-heartbeat'))
        source='/selected/logs';spool='/selected/spool';owner='/owned.conf'
        canonical=model.resources(source,spool,owner)
        observed={'resources':canonical}
        w.ReaderInputProfile.qualify(observed,source,spool,owner)
        for key in ('readmode','startmsg.regex','endmsg.regex','trimlineoverbytes','ratelimit.interval',
                    'delay','readtimeout','maxsubmitatonce','statefile'):
            changed=copy.deepcopy(canonical);changed[1]['attrs'][key]='secret-sentinel'
            with self.subTest(key=key),self.assertRaises(w.Refused):
                w.ReaderInputProfile.qualify({'resources':changed},source,spool,owner)
        # Actual tokenizer preserves unknown semantic NAME without secret value.
        raw={'/root.conf':'module(load="imfile" statefile.directory="/selected/spool/state")\n'
             'input(type="imfile" File="/selected/logs/alerts/alerts.json" password="secret-sentinel")'}
        result=helper['reader_resources'](raw,root='/root.conf')
        self.assertIn('password',result[1]['attrs']);self.assertNotIn('secret-sentinel',json.dumps(result))
        # Unrelated disjoint inputs do not alter the protected canonical input.
        observed['resources']=canonical+[{'kind':'input','attrs':{'type':'imfile','file':'/unrelated'},'file':'/other.conf'}]
        w.ReaderInputProfile.qualify(observed,source,spool,owner)


class PhysicalDescriptorTests(unittest.TestCase):
    def child(self,path):
        program=('import os,sys\nf=os.open(sys.argv[1],os.O_RDONLY)\nprint(f,flush=True)\n'
            'for line in sys.stdin:\n'
            ' if line.strip()=="quit":break\n'
            ' if line.startswith("reuse "):os.close(f);f=os.open(line.strip()[6:],os.O_RDONLY);print(f,flush=True)\n')
        child=subprocess.Popen([sys.executable,'-u','-c',program,str(path)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        number=child.stdout.readline().strip()
        self.addCleanup(self.reap,child)
        return child,number
    @staticmethod
    def reap(child):
        if child.poll() is None:child.stdin.write('quit\n');child.stdin.flush()
        child.wait(timeout=10);child.stdin.close();child.stdout.close()
    def fixture(self,root):
        source=root/'source';(source/'alerts/dated').mkdir(parents=True)
        original=source/'alerts/original';original.write_bytes(b'real data\n')
        child,number=self.child(original)
        dated=source/'alerts/dated/retained';os.link(original,dated);original.unlink()
        current=source/'alerts/alerts.json';os.link(dated,current)
        return source,current,dated,child,number
    def test_real_deleted_dentry_with_two_closed_aliases_and_append_is_valid(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source,current,dated,child,number=self.fixture(root)
            self.assertTrue(os.readlink(Path('/proc')/str(child.pid)/'fd'/number).endswith(' (deleted)'))
            cap=w.ReaderSource(source,root/'private');records=cap.fds(child.pid)
            self.assertEqual(len(records),1);self.assertEqual(records[0]['links'],2)
            with current.open('ab') as output:output.write(b'append\n')
            self.assertEqual(len(cap.fds(child.pid)),1,'live append must not freeze data metadata')
            with self.assertRaisesRegex(w.Refused,'kernel FD positions'):
                w.Reader(w.Central(root=root/'private')).fds(child.pid,source,drained=True)
    def test_descriptor_mount_inode_flags_and_closed_namespace_cannot_be_forged(self):
        for failure in ('mount','inode','writable','opaque'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);source,current,dated,child,number=self.fixture(root)
                path=Path('/proc')/str(child.pid)/'fdinfo'/number;actual=Path.read_text
                def changed(filename,*args,**kwargs):
                    value=actual(filename,*args,**kwargs)
                    if filename==path:
                        key,replacement={'mount':('mnt_id','999999999'), 'inode':('ino','1'),
                            'writable':('flags','0100002'),'opaque':('flags','010000000')}[failure]
                        value='\n'.join(key+':\t'+replacement if line.startswith(key+':') else line for line in value.splitlines())+'\n'
                    return value
                with mock.patch.object(Path,'read_text',changed),self.assertRaises(w.Refused):
                    w.ReaderSource(source,root/'private').fds(child.pid)

    def test_real_orphan_outside_alias_and_fd_reuse_refuse(self):
        # kjelly/pilot#604: a number that is closed and reopened for another file between the reads of its entry is ordinary churn
        # ('reuse': the descriptor that was the source is an unrelated file now, so there is nothing to refuse and nothing held);
        # one that never stops being reopened is a table that does not settle ('reuse-forever'), refused with the settling text.
        for failure in ('orphan','outside','reuse','reuse-forever','process-reuse'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);source,current,dated,child,number=self.fixture(root)
                if failure=='outside':
                    os.link(current,root/'foreign')
                    with self.assertRaisesRegex(w.Refused,'alias'):w.ReaderSource(source,root/'private')
                    continue
                if failure=='orphan':
                    current.unlink();dated.unlink()
                    with self.assertRaisesRegex(w.Refused,'orphan'):w.ReaderSource(source,root/'private').fds(child.pid)
                    continue
                cap=w.ReaderSource(source,root/'private')
                if failure in ('reuse','reuse-forever'):
                    foreign=root/'foreign';foreign.write_bytes(b'outside')
                    original=cap.descriptor;seen=[]
                    def changed(pid,fd,reader,producer=False,**extra):
                        original_stat=w.os.readlink
                        def link(path,*args,**kwargs):
                            result=original_stat(path,*args,**kwargs)
                            if str(path).endswith('/fd/'+number) and (failure=='reuse-forever' or not seen):
                                target=foreign if len(seen)%2==0 else dated
                                seen.append(True);child.stdin.write('reuse '+str(target)+'\n');child.stdin.flush()
                                self.assertEqual(child.stdout.readline().strip(),number)
                            return result
                        with mock.patch.object(w.os,'readlink',side_effect=link):return original(pid,fd,reader,producer,**extra)
                    with mock.patch.object(cap,'descriptor',side_effect=changed),mock.patch.object(w.time,'sleep'):
                        if failure=='reuse':
                            self.assertEqual(cap.fds(child.pid),[]);self.assertEqual(len(seen),1,'the number was reused once, between the reads of its entry')
                        else:
                            with self.assertRaisesRegex(w.Refused,'^source FD set changed during bounded classification: pid=%d '%child.pid):cap.fds(child.pid)
                else:
                    actual=cap.process;calls=[]
                    def identity(pid):
                        value=actual(pid);calls.append(1)
                        if len(calls)>1:value[1]='different-start'
                        return value
                    with mock.patch.object(cap,'process',side_effect=identity),self.assertRaisesRegex(w.Refused,'process changed'):cap.fds(child.pid)


class ProducerOrphanTests(unittest.TestCase):
    """Wazuh's daily rotation leaves api.log.<date> (deleted), nlink 0, held by the
    selected stack's API container in the logs volume (D1 of PR #258).

    Real unlinked inodes and real /proc FD/fdinfo/mountinfo of a live child are
    used; only the process identity (cgroup, exe name) is modeled with a private
    proc directory whose entries link to the real child. These controls do not
    certify Docker, cgroup layout or native Wazuh behavior.
    """
    CONTAINER = 'a' * 64
    DOCKER = '0::/system.slice/docker-' + CONTAINER + '.scope\n'
    HOST = '0::/system.slice/cron.service\n'

    def hold(self, path):
        program = ('import os,sys\nf=os.open(sys.argv[1],os.O_RDONLY)\nprint(f,flush=True)\n'
                   'sys.stdin.readline()\n')
        child = subprocess.Popen([sys.executable, '-u', '-c', program, str(path)],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        number = child.stdout.readline().strip()
        self.addCleanup(PhysicalDescriptorTests.reap, child)
        return child, number

    def source(self, root):
        source = root / 'source'
        (source / 'alerts/2026/Nov').mkdir(parents=True)
        (source / 'alerts/alerts.json').write_bytes(b'live\n')
        return source

    def orphan(self, root, relative, link=None):
        """A real nlink==0 inode (labelled '<relative> (deleted)') held by a live child."""
        source = root / 'source'
        victim = source / relative
        victim.parent.mkdir(parents=True, exist_ok=True)
        victim.write_bytes(b'rotated\n')
        if link: os.link(victim, link)
        child, number = self.hold(victim)
        victim.unlink()
        if link: Path(link).unlink()
        real = Path('/proc') / str(child.pid) / 'fd' / number
        self.assertTrue(os.readlink(real).endswith(' (deleted)'))
        self.assertEqual(real.stat().st_nlink, 0)
        return child

    def view(self, root, child, pid, cgroup, exe):
        proc = root / 'proc'
        proc.mkdir(exist_ok=True)
        for name, target in (('self', '/proc/self'), ('sys', '/proc/sys')):
            if not os.path.lexists(proc / name): (proc / name).symlink_to(target)
        folder = proc / str(pid)
        folder.mkdir()
        for name in ('stat', 'fd', 'fdinfo', 'mountinfo', 'ns', 'root'):
            (folder / name).symlink_to(Path('/proc') / str(child.pid) / name)
        (folder / 'cgroup').write_text(cgroup)
        (folder / 'exe').symlink_to(exe)
        return proc

    def reader(self, root, proc):
        reader = w.Reader(w.Central(root=root / 'private'))
        reader.PROC = proc
        return reader, {'images': {'wazuh.manager': {'container': self.CONTAINER}}}

    API = '/var/ossec/framework/python/bin/python3'

    def test_producer_container_unlinked_non_alert_log_does_not_refuse_admission(self):
        for relative in ('api.log.2026-11-04', 'ossec/ossec-04.log'):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); source = self.source(root)
                child = self.orphan(root, relative)
                proc = self.view(root, child, 4242, self.DOCKER, self.API)
                reader, state = self.reader(root, proc)
                reader.source_users(state, source)
                # The alerts reader is held to its own closed-group rules in the same pass.
                live, number = self.hold(source / 'alerts/alerts.json')
                self.view(root, live, 4243, self.HOST, '/usr/sbin/rsyslogd')
                reader.source_users(state, source, 4243)
                reader.source_users(state, source, 4243, reader_fds=True)

    def test_same_orphan_is_refused_for_every_non_producer(self):
        for who, cgroup, exe, arguments in (
                ('host process', self.HOST, '/usr/bin/tail', {}),
                ('foreign container', '0::/system.slice/docker-' + 'b' * 64 + '.scope\n', self.API, {}),
                ('lookalike scope', '0::/system.slice/docker-' + self.CONTAINER + '.scope-foreign\n', self.API, {}),
                ('producers excluded (cold/reader-owned call)', self.DOCKER, self.API, {'producers': False}),
                ('the reader itself (host)', self.HOST, '/usr/sbin/rsyslogd', {'reader_pid': 4242}),
                ('the reader pid even inside a container cgroup', self.DOCKER, '/usr/sbin/rsyslogd',
                 {'reader_pid': 4242})):
            with self.subTest(who=who), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); source = self.source(root)
                child = self.orphan(root, 'api.log.2026-11-04')
                proc = self.view(root, child, 4242, cgroup, exe)
                reader, state = self.reader(root, proc)
                with self.assertRaisesRegex(w.Refused, 'orphan or unknown protected source FD'):
                    reader.source_users(state, source, **arguments)

    def test_producer_orphan_inside_the_alerts_custody_tree_still_refuses(self):
        for relative in ('alerts/2026/Nov/ossec-alerts-04.json', 'alerts/alerts.json.gone'):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); source = self.source(root)
                child = self.orphan(root, relative)
                proc = self.view(root, child, 4242, self.DOCKER, self.API)
                reader, state = self.reader(root, proc)
                with self.assertRaisesRegex(w.Refused, 'orphan or unknown protected source FD'):
                    reader.source_users(state, source)

    def test_group_and_unknown_inode_classification_for_a_producer_descriptor(self):
        # Direct capability controls: the layout is closed BEFORE the namespace changes.
        for label, kind, expect in (
                ('closed non-alert group unlinked after inspection', 'group-gone', 'ignored'),
                ('closed group with an alerts alias unlinked, label outside alerts', 'alias-gone', 'refused'),
                ('new non-alert file after inspection (nlink>0)', 'new-outside', 'ignored'),
                ('new file under alerts after inspection (nlink>0)', 'new-alerts', 'refused')):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); source = self.source(root)
                if kind == 'group-gone': (source / 'ossec.log').write_bytes(b'x\n')
                if kind == 'alias-gone':
                    (source / 'other.log').write_bytes(b'x\n')
                    os.link(source / 'other.log', source / 'alerts/x.json')
                proc = root / 'proc'; proc.mkdir()
                (proc / 'self').symlink_to('/proc/self'); (proc / 'sys').symlink_to('/proc/sys')
                # The inspection is captured with a placeholder holder so the layout
                # closure exists first; then the child opens/unlinks to model rotation.
                cap = w.ReaderSource(source, root / 'private', proc)
                if kind == 'group-gone': target, drop = source / 'ossec.log', [source / 'ossec.log']
                elif kind == 'alias-gone': target, drop = source / 'other.log', [source / 'other.log', source / 'alerts/x.json']
                elif kind == 'new-outside': target, drop = source / 'api.log', []
                else: target, drop = source / 'alerts/new.json', []
                if not target.exists(): target.write_bytes(b'x\n')
                child, number = self.hold(target)
                for path in drop: path.unlink()
                folder = proc / '4242'; folder.mkdir()
                for name in ('stat', 'fd', 'fdinfo', 'mountinfo', 'ns', 'root'):
                    (folder / name).symlink_to(Path('/proc') / str(child.pid) / name)
                (folder / 'cgroup').write_text(self.DOCKER); (folder / 'exe').symlink_to(self.API)
                if expect == 'ignored':
                    self.assertEqual(cap.fds(4242, reader=False, producer=True), [])
                else:
                    with self.assertRaisesRegex(w.Refused, 'orphan or unknown protected source FD'):
                        cap.fds(4242, reader=False, producer=True)
                with self.assertRaisesRegex(w.Refused, 'orphan or unknown protected source FD'):
                    cap.fds(4242, reader=False, producer=False)
                with self.assertRaisesRegex(w.Refused, 'never classified as a producer'):
                    cap.fds(4242, reader=True, producer=True)


class LiveFdHarness(unittest.TestCase):
    """A real child process on the real /proc whose descriptor table the test drives (LiveFdTableTests, kjelly/pilot#326, #604;
    LiveFdBoundTests, kjelly/pilot#589): the child answers one line of its stdin with one line of its stdout."""
    PROGRAM = ('import os,socket,sys\nprint(os.open(sys.argv[1],os.O_RDONLY),flush=True)\nkeep=[]\n'
               'for line in sys.stdin:\n'
               ' word=line.split()\n'
               ' if word[0]=="open":print(os.open(word[1],os.O_RDONLY),flush=True)\n'
               ' elif word[0]=="close":os.close(int(word[1]));print("closed",flush=True)\n'
               ' elif word[0]=="swap":\n'
               '  fd=os.open(word[2],os.O_RDONLY);os.dup2(fd,int(word[1]));os.close(fd);print("swapped",flush=True)\n'
               ' elif word[0]=="socket":\n'
               '  keep.append(socket.socketpair());print(keep[-1][0].fileno(),flush=True)\n'
               ' elif word[0]=="drop":\n'
               '  for pair in keep[:int(word[1])]:\n'
               '   for end in pair:end.close()\n'
               '  del keep[:int(word[1])];print("dropped",flush=True)\n'
               ' elif word[0]=="quit":break\n')
    PREFIX = 'source FD set changed during bounded classification'
    ROUNDS = 6                                  # the bound (ReaderSource.FD_ROUNDS, pinned in FdTableSettlingTests)
    SCHEDULE = [0.05, 0.1, 0.2, 0.4, 0.8]

    def live(self, root, first=None):
        source = root / 'source'
        (source / 'alerts').mkdir(parents=True)
        (source / 'alerts/alerts.json').write_bytes(b'live\n')
        child = subprocess.Popen([sys.executable, '-u', '-c', self.PROGRAM, str(first or source / 'alerts/alerts.json')],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.stop, child)
        child.stdout.readline()                      # the child holds the source's current input in one descriptor
        return source, child

    @staticmethod
    def stop(child):
        if child.poll() is None:
            try:
                child.stdin.write('quit\n'); child.stdin.flush()
            except OSError:
                child.kill()
        child.wait(timeout=10)
        try: child.stdin.close()
        except OSError: pass
        child.stdout.close()

    @staticmethod
    def ask(child, command):
        child.stdin.write(command + '\n'); child.stdin.flush()
        return child.stdout.readline().strip()

    @contextlib.contextmanager
    def driven(self, capability, after=None, before=None, during=None):
        """``after`` runs once per round between pass 1 and the second listing, ``before`` just before a descriptor is classified and
        ``during`` after its first stat, when its fdinfo is read (kjelly/pilot#604): with (round, number). ``self.phase`` is 1 in pass 1
        of a round and 2 in pass 2."""
        calls, sleeps, rounds, capability_pid = [], [], [], [None]
        process, descriptor, read_text = capability.process, capability.descriptor, w.Path.read_text
        self.phase = 1
        def identity(pid):
            calls.append(1)
            capability_pid[0] = pid
            if after and len(calls) > 1: after(len(calls) - 1)
            value = process(pid)
            self.phase = 2
            return value
        def classify(pid, number, *args, **kwargs):
            if not rounds or rounds[-1] is not kwargs.get('cycle'):
                rounds.append(kwargs.get('cycle')); self.phase = 1
            if before: before(len(calls), number)
            return descriptor(pid, number, *args, **kwargs)
        def read(path, *args, **kwargs):
            if during and path.parent.name == 'fdinfo' and path.parent.parent.name == str(capability_pid[0]):
                during(len(calls), path.name)
            return read_text(path, *args, **kwargs)
        with (mock.patch.object(capability, 'process', side_effect=identity),
              mock.patch.object(capability, 'descriptor', side_effect=classify),
              mock.patch.object(w.Path, 'read_text', read),
              mock.patch.object(w.time, 'sleep', side_effect=sleeps.append)):
            yield types.SimpleNamespace(sleeps=sleeps, rounds=lambda: len(calls) - 1, pid=capability_pid)

    def assertSleeps(self, run, expected):
        self.assertEqual([round(value, 6) for value in run.sleeps], expected)

    def expected_message(self, child, numbers):
        comm = (Path('/proc') / str(child.pid) / 'comm').read_text().strip()
        exe = os.readlink(Path('/proc') / str(child.pid) / 'exe')
        listed = ','.join(map(str, sorted(map(int, numbers))[:6])) + (',...' if len(numbers) > 6 else '')
        return comm, exe, ' fds=%s total=%d' % (listed, len(numbers))


class LiveFdTableTests(LiveFdHarness):
    """kjelly/pilot#326, #604 on the real /proc: a real child process changes its own descriptor table while ReaderSource.fds() scans it.

    The child opens and closes descriptors when it is asked to (one line on its stdin, one answer on its stdout), so every step is
    ordered and nothing depends on timing. The hooks run once per classification round: ``after`` between a round's pass 1 and its
    second listing, ``before`` just before one descriptor is classified (the child closes it first: the kernel answers ENOENT for
    a slot the listing named, which is before its first stat and therefore nothing is known of it) and ``during`` after its first
    stat and before its fdinfo is read (the child closes or swaps it there: the case kjelly/pilot#604 is about). A descriptor
    that can alias the source is another open of the source's current input; anything else the child opens (sockets, /dev/null,
    a file of another filesystem, an unrelated file of the same one) is unrelated churn. The clock is stopped. comm and exe are
    what the kernel reports for the child, read here independently.
    """
    def test_a_real_table_that_changes_for_three_rounds_and_then_settles_is_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.live(root)
            capability = w.ReaderSource(source, root / 'private')
            quiet = capability.fds(child.pid)
            self.assertEqual(len(quiet), 1)
            opened = []
            def after(round):
                if round <= 3: opened.append(self.ask(child, 'open ' + str(source / 'alerts/alerts.json')))
            with self.driven(capability, after=after) as run:
                records = capability.fds(child.pid)
            self.assertEqual(len(opened), 3)
            self.assertEqual(sorted(record['fd'] for record in records), sorted([quiet[0]['fd']] + opened))
            self.assertEqual(run.rounds(), 4)
            self.assertSleeps(run, self.SCHEDULE[:3])

    def test_a_real_table_that_never_settles_is_refused_and_names_the_real_process(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.live(root)
            capability = w.ReaderSource(source, root / 'private')
            opened = []
            def after(round): opened.append(self.ask(child, 'open ' + str(source / 'alerts/alerts.json')))
            with self.driven(capability, after=after) as run:
                with self.assertRaises(w.Refused) as caught:
                    capability.fds(child.pid)
            self.assertEqual(run.rounds(), self.ROUNDS)
            self.assertSleeps(run, self.SCHEDULE)
            comm, exe, fds = self.expected_message(child, opened)
            message = str(caught.exception)
            self.assertTrue(message.startswith('%s: pid=%d comm=[%s] exe=[' % (self.PREFIX, child.pid, comm)), message)
            self.assertIn(os.path.basename(exe), message)
            self.assertTrue(message.endswith(fds), message)
            self.assertEqual(w.typed_error('refused', message)['error'], message)

    def test_a_real_descriptor_that_vanishes_from_a_live_process_is_refused_and_named(self):
        # The kernel answers ENOENT for a slot the listing named, after the descriptor's first stat said it can alias the source;
        # the process is still the same live process.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.live(root)
            capability = w.ReaderSource(source, root / 'private')
            extras = [self.ask(child, 'open ' + str(source / 'alerts/alerts.json')) for _ in range(8)]
            def close(round, number):
                if self.phase == 1 and round <= len(extras) and number == extras[round - 1]: self.ask(child, 'close ' + number)
            with self.driven(capability, during=close) as run:
                with self.assertRaises(w.Refused) as caught:
                    capability.fds(child.pid)
            self.assertEqual(run.rounds(), self.ROUNDS)
            self.assertSleeps(run, self.SCHEDULE)
            comm, exe, fds = self.expected_message(child, extras[:6])
            message = str(caught.exception)
            self.assertTrue(message.startswith('%s: pid=%d comm=[%s] exe=[' % (self.PREFIX, child.pid, comm)), message)
            self.assertTrue(message.endswith(fds), message)

    def test_a_real_vanishing_descriptor_that_stops_vanishing_is_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.live(root)
            capability = w.ReaderSource(source, root / 'private')
            extras = [self.ask(child, 'open ' + str(source / 'alerts/alerts.json')) for _ in range(8)]
            quiet = capability.fds(child.pid)
            def close(round, number):
                if self.phase == 1 and round <= 2 and number == extras[round - 1]: self.ask(child, 'close ' + number)
            with self.driven(capability, during=close) as run:
                records = capability.fds(child.pid)
            self.assertEqual(records, [record for record in quiet if record['fd'] not in extras[:2]])
            self.assertEqual(run.rounds(), 3)
            self.assertSleeps(run, self.SCHEDULE[:2])

    def test_a_real_descriptor_that_is_gone_before_its_first_stat_is_ignored(self):
        # kjelly/pilot#604 (a decision): nothing is known of it, as of a descriptor whose whole life is inside one pass.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.live(root)
            capability = w.ReaderSource(source, root / 'private')
            extras = [self.ask(child, 'open ' + str(source / 'alerts/alerts.json')) for _ in range(3)]
            quiet = capability.fds(child.pid)
            def close(round, number):
                if self.phase == 1 and round == 1 and number == extras[0]: self.ask(child, 'close ' + number)
            with self.driven(capability, before=close) as run:
                records = capability.fds(child.pid)
            self.assertEqual(records, [record for record in quiet if record['fd'] != extras[0]])
            self.assertEqual(run.rounds(), 1)
            self.assertSleeps(run, [])

    def test_a_real_process_that_ends_is_gone_not_refused(self):
        # What the real kernel raises once the process is gone: the callers (source_users) skip exactly these.
        for moment in ('before', 'after'):
            with self.subTest(moment=moment), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); source, child = self.live(root)
                capability = w.ReaderSource(source, root / 'private')
                extras = [self.ask(child, 'open /dev/null') for _ in range(2)]
                def end():
                    child.kill(); child.wait()       # no timeout: Popen.wait(timeout) polls with time.sleep, which is stopped here
                hooks = ({'before': lambda round, number: end() if child.poll() is None else None} if moment == 'before'
                         else {'after': lambda round: end() if child.poll() is None else None})
                with self.driven(capability, **hooks) as run:
                    with self.assertRaises((FileNotFoundError, ProcessLookupError)):
                        capability.fds(child.pid)
                self.assertSleeps(run, [])

    def test_real_regular_file_descriptors_ask_for_the_source_projection_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.live(root)
            unrelated = root / 'unrelated'
            unrelated.write_bytes(b'not the source\n')
            for _ in range(60): self.ask(child, 'open ' + str(unrelated))
            capability = w.ReaderSource(source, root / 'private')
            real, asked = capability.mounts.project, []
            def counted(path):
                if path == capability.source: asked.append(path)
                return real(path)
            opened = []
            def after(round):
                if round <= 2: opened.append(self.ask(child, 'open ' + str(source / 'alerts/alerts.json')))
            with mock.patch.object(capability.mounts, 'project', side_effect=counted), self.driven(capability, after=after) as run:
                records = capability.fds(child.pid)
            self.assertEqual(run.rounds(), 3, 'sixty regular files in each of three rounds')
            self.assertEqual(len(records), 3, 'the descriptor on the source and the two that were opened on it; the sixty are not records')
            self.assertEqual(len(asked), 1)

    # kjelly/pilot#604: what an unrelated process does to its own table is not a reason to refuse

    def test_a_real_process_that_opens_and_closes_sockets_all_the_time_is_accepted_in_one_round(self):
        # The measured case: Prometheus and wazuh-modulesd turn sockets over faster than a round is classified. Before, the whole
        # listing was compared and 60 of 120 samples of one 0.25 s window were different.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.live(root)
            capability = w.ReaderSource(source, root / 'private')
            quiet = capability.fds(child.pid)
            for _ in range(4): self.ask(child, 'socket')
            steps = []
            def churn(round=None, number=None):
                steps.append(1)
                self.ask(child, 'drop 1'); self.ask(child, 'socket'); self.ask(child, 'socket')
            with self.driven(capability, after=churn, before=churn) as run:
                records = capability.fds(child.pid)
            self.assertGreater(len(steps), 3, 'the table changed while it was scanned')
            self.assertEqual(records, quiet)
            self.assertEqual(run.rounds(), 1)
            self.assertSleeps(run, [])

    def test_a_real_process_that_churns_unrelated_files_of_the_same_filesystem_is_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.live(root)
            unrelated = root / 'unrelated'
            unrelated.write_bytes(b'not the source\n')
            capability = w.ReaderSource(source, root / 'private')
            quiet = capability.fds(child.pid)
            opened = [self.ask(child, 'open ' + str(unrelated)) for _ in range(3)]
            def churn(round):
                number = opened[round % 3]
                self.ask(child, 'close ' + number); self.ask(child, 'swap %s %s' % (number, unrelated))
            with self.driven(capability, after=churn) as run:
                records = capability.fds(child.pid)
            self.assertEqual(records, quiet)
            self.assertEqual(run.rounds(), 1)
            self.assertSleeps(run, [])

    def test_a_real_number_reused_between_stat_and_fdinfo_is_not_a_refusal(self):
        # The defect itself, on the real kernel: the descriptor the first stat judged is closed and the number reopened for another
        # file before fdinfo is read; fdinfo then belongs to the new file. Before: 'source FD inode/offset metadata differs'.
        for into in ('an unrelated file', 'the source'):
            with self.subTest(reused_for=into), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); source, child = self.live(root)
                unrelated = root / 'unrelated'
                unrelated.write_bytes(b'not the source\n')
                target = source / 'alerts/alerts.json' if into == 'the source' else unrelated
                capability = w.ReaderSource(source, root / 'private')
                initial = [record['fd'] for record in capability.fds(child.pid)]
                held = self.ask(child, 'open ' + str(unrelated if into == 'the source' else source / 'alerts/alerts.json'))
                done = []
                def swap(round, number):
                    if number == held and not done:
                        done.append(1); self.ask(child, 'swap %s %s' % (held, target))
                with self.driven(capability, during=swap) as run:
                    records = capability.fds(child.pid)
                self.assertEqual(done, [1])
                if into == 'the source':
                    # stat'd as an unrelated file of the same filesystem, the source by the time fdinfo was read: a changed round, then found.
                    self.assertEqual(sorted(record['fd'] for record in records), sorted(initial + [held]))
                    self.assertEqual(run.rounds(), 2)
                    self.assertSleeps(run, self.SCHEDULE[:1])
                else:
                    # the source when stat'd, an unrelated file by the time fdinfo was read: not a refusal, and not a record.
                    self.assertEqual([record['fd'] for record in records], initial)
                    self.assertEqual(run.rounds(), 1)
                    self.assertSleeps(run, [])

    def test_a_real_descriptor_swapped_to_the_source_after_it_was_judged_unrelated_is_found(self):
        # Same number in both listings, a different file behind it: the listings are equal, the entry's first stat is not.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.live(root)
            unrelated = root / 'unrelated'
            unrelated.write_bytes(b'not the source\n')
            held = self.ask(child, 'open ' + str(unrelated))
            capability = w.ReaderSource(source, root / 'private')
            quiet = capability.fds(child.pid)
            def swap(round):
                if round == 1: self.ask(child, 'swap %s %s' % (held, source / 'alerts/alerts.json'))
            with self.driven(capability, after=swap) as run:
                records = capability.fds(child.pid)
            self.assertEqual(sorted(record['fd'] for record in records), sorted([quiet[0]['fd'], held]))
            self.assertEqual(run.rounds(), 2)
            self.assertSleeps(run, self.SCHEDULE[:1])

    def test_a_real_descriptor_swapped_from_the_source_to_something_unrelated_is_a_change_and_not_returned_stale(self):
        # The other direction (record -> quiet): the number is in both listings, a record in pass 1 and a file that cannot alias the
        # source in pass 2. The record of pass 1 is stale and must not be returned; the round is done again.
        for into in ('an unrelated file of the same filesystem', 'a device node'):
            with self.subTest(swapped_to=into), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); source, child = self.live(root)
                unrelated = root / 'unrelated'
                unrelated.write_bytes(b'not the source\n')
                target = unrelated if into == 'an unrelated file of the same filesystem' else Path('/dev/null')
                held = self.ask(child, 'open ' + str(source / 'alerts/alerts.json'))
                capability = w.ReaderSource(source, root / 'private')
                quiet = capability.fds(child.pid)
                self.assertIn(held, [record['fd'] for record in quiet])
                def swap(round):
                    if round == 1: self.ask(child, 'swap %s %s' % (held, target))
                with self.driven(capability, after=swap) as run:
                    records = capability.fds(child.pid)
                self.assertEqual(records, [record for record in quiet if record['fd'] != held])
                self.assertEqual(run.rounds(), 2)
                self.assertSleeps(run, self.SCHEDULE[:1])

    def test_a_real_process_that_opens_and_closes_the_source_all_the_time_is_still_not_settled(self):
        # What can alias the source and keeps changing is the one thing that is never accepted (fail closed).
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.live(root)
            capability = w.ReaderSource(source, root / 'private')
            opened = []
            def churn(round):
                if opened: self.ask(child, 'close ' + opened.pop())
                else: opened.append(self.ask(child, 'open ' + str(source / 'alerts/alerts.json')))
            with self.driven(capability, after=churn) as run, self.assertRaises(w.Refused) as caught:
                capability.fds(child.pid)
            self.assertEqual(run.rounds(), self.ROUNDS)
            self.assertSleeps(run, self.SCHEDULE)
            self.assertTrue(str(caught.exception).startswith(self.PREFIX + ': pid=%d comm=[' % child.pid), str(caught.exception))


class LiveFdBoundTests(LiveFdHarness):
    """kjelly/pilot#589 on the real /proc: a real child process holds thousands of real descriptors while ReaderSource.fds() scans it.

    The child raises its own RLIMIT_NOFILE soft limit to the hard limit. A host whose hard limit is below what a case needs FAILS the
    case (it never skips: a bound that cannot be exercised is not shown to hold). Every number is a literal, so a regression is a
    behavior failure. comm and exe are what the kernel reports for the child, read here independently.
    """
    PROGRAM = ('import os,resource,socket,sys\n'
               'soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)\n'
               'resource.setrlimit(resource.RLIMIT_NOFILE,(hard,hard))\n'
               'keep=[]\n'
               'print(os.open(sys.argv[1],os.O_RDONLY),flush=True)\n'
               'for line in sys.stdin:\n'
               ' word=line.split()\n'
               ' if word[0]=="limit":print(resource.getrlimit(resource.RLIMIT_NOFILE)[0],flush=True)\n'
               ' elif word[0]=="open":print(os.open(word[1],os.O_RDONLY),flush=True)\n'
               ' elif word[0]=="many":\n'
               '  last=[os.open(word[2],os.O_RDONLY) for _ in range(int(word[1]))][-1]\n'
               '  print(last,flush=True)\n'
               ' elif word[0]=="sockets":\n'
               '  keep.extend(socket.socketpair() for _ in range(int(word[1])//2))\n'
               '  print(len(keep),flush=True)\n'
               ' elif word[0]=="quit":break\n')
    COUNT = 'source FD count exceeds bound'

    def holder(self, root, need, first=None):
        source, child = self.live(root, first)
        limit = int(self.ask(child, 'limit'))
        self.assertGreaterEqual(limit, need, 'this host lets a process hold %d descriptors; the case needs %d: raise the hard '
                                'RLIMIT_NOFILE of the test runner (the case fails and does not skip)' % (limit, need))
        return source, child

    @staticmethod
    def same_filesystem(root):
        path = root / 'unrelated'
        path.write_bytes(b'not the source\n')
        return path

    def test_a_real_process_with_thousands_of_unrelated_descriptors_is_not_refused_and_reads_its_mounts_twice(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.holder(root, 6000)
            unrelated = self.same_filesystem(root)
            self.ask(child, 'many 5000 %s' % unrelated)
            capability = w.ReaderSource(source, root / 'private')
            real, reads = w.Path.read_text, []
            def counted(path, *args, **kwargs):
                if path == Path('/proc') / str(child.pid) / 'mountinfo': reads.append(1)
                return real(path, *args, **kwargs)
            with mock.patch.object(w.Path, 'read_text', counted):
                records = capability.fds(child.pid)
            self.assertEqual(len(records), 1, '5,001 descriptors on the source filesystem, one of them the source')
            self.assertEqual(len(reads), 2, 'the mount table once for the round and once to check it at the end, not once per descriptor')

    def test_a_real_current_input_and_a_real_orphan_beyond_the_old_bound_are_classified_as_before(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.holder(root, 6000, first=self.same_filesystem(root))
            self.ask(child, 'many 5000 %s' % (root / 'unrelated'))
            number = self.ask(child, 'open %s' % (source / 'alerts/alerts.json'))
            self.assertGreater(int(number), 4096, 'the source descriptor sits behind the first 4,096 entries of the table')
            records = w.ReaderSource(source, root / 'private').fds(child.pid)
            self.assertEqual([record['fd'] for record in records], [number])
            self.assertEqual(records[0]['aliases'], [str(source / 'alerts/alerts.json')])
        for position in ('first', 'behind 5,000'):
            with self.subTest(orphan=position), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); source, child = self.holder(root, 6000, first=self.same_filesystem(root))
                orphan = source / 'alerts/orphan.json'
                orphan.write_bytes(b'an alerts file that will be unlinked while it is held\n')
                if position != 'first': self.ask(child, 'many 5000 %s' % (root / 'unrelated'))
                orphaned = self.ask(child, 'open %s' % orphan)
                orphan.unlink()
                capability = w.ReaderSource(source, root / 'private')    # built after the unlink: no closed group holds it
                with self.assertRaises(w.Refused) as caught:
                    capability.fds(child.pid, reader=False, producer=False)
                comm = (Path('/proc') / str(child.pid) / 'comm').read_text().strip()
                exe = os.readlink(Path('/proc') / str(child.pid) / 'exe')
                self.assertEqual(str(caught.exception), 'orphan or unknown protected source FD: pid=%d comm=[%s] exe=[%s] fd=%s' % (
                    child.pid, comm, exe, orphaned))

    def test_a_real_process_over_the_expensive_bound_is_refused_with_the_process_named(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.holder(root, 17000)
            unrelated = self.same_filesystem(root)
            self.ask(child, 'many 16383 %s' % unrelated)                 # with the source descriptor: 16,384 on the source's filesystem
            capability = w.ReaderSource(source, root / 'private')
            self.assertEqual(len(capability.fds(child.pid)), 1, '16,384 are exactly the bound')
            self.ask(child, 'open %s' % unrelated)                       # 16,385
            with self.assertRaises(w.Refused) as caught:
                capability.fds(child.pid)
            comm = (Path('/proc') / str(child.pid) / 'comm').read_text().strip()
            exe = os.readlink(Path('/proc') / str(child.pid) / 'exe')
            message = str(caught.exception)
            self.assertTrue(message.startswith('%s: pid=%d comm=[%s] exe=[' % (self.COUNT, child.pid, comm)), message)
            self.assertIn(os.path.basename(exe), message)
            self.assertTrue(message.endswith(' count=16385 bound=16384 kind=classified'), message)
            self.assertEqual(w.typed_error('refused', message)['error'], message)

    def test_descriptors_that_are_cheap_to_reject_do_not_count_toward_the_expensive_bound(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.holder(root, 40000)
            self.assertNotEqual(Path('/proc/version').stat().st_dev, source.stat().st_dev, 'a regular file of another filesystem')
            self.ask(child, 'many 17000 /proc/version')
            self.ask(child, 'sockets 17000')
            records = w.ReaderSource(source, root / 'private').fds(child.pid)
            self.assertEqual(len(records), 1, 'over 34,000 descriptors, 16,384 is the bound and only one of them needed fdinfo')

    def test_a_real_big_table_whose_source_descriptors_never_settle_is_refused_with_the_settling_text_and_one_that_settles_is_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source, child = self.holder(root, 6000)
            self.ask(child, 'many 5000 %s' % self.same_filesystem(root))
            capability = w.ReaderSource(source, root / 'private')
            quiet = capability.fds(child.pid)
            self.assertEqual(len(quiet), 1)
            related = source / 'alerts/alerts.json'
            settled = []
            def settles(round):
                if round <= 2: settled.append(self.ask(child, 'open %s' % related))
            with self.driven(capability, after=settles) as run:
                records = capability.fds(child.pid)
            self.assertEqual(sorted(record['fd'] for record in records), sorted([quiet[0]['fd']] + settled))
            self.assertEqual(run.rounds(), 3)
            self.assertSleeps(run, self.SCHEDULE[:2])
            opened = []
            def never(round): opened.append(self.ask(child, 'open %s' % related))
            with self.driven(capability, after=never) as run, self.assertRaises(w.Refused) as caught:
                capability.fds(child.pid)
            self.assertEqual(run.rounds(), self.ROUNDS)
            self.assertSleeps(run, self.SCHEDULE)
            comm, exe, fds = self.expected_message(child, opened)
            message = str(caught.exception)
            self.assertTrue(message.startswith('%s: pid=%d comm=[%s] exe=[' % (self.PREFIX, child.pid, comm)), message)
            self.assertTrue(message.endswith(fds), message)


class HandoffCallerTests(recovery.RecoveryEntryTests):
    # Only new tests: explicitly remove inherited methods below. Reuse fixture
    # admission/real archives and whole production recovery entry as a fixture.
    def stopped_intent(self,root):
        central,document,compose,spool=self.create(root,None,'enabled')
        central.interrupt='stop-intent'
        with self.assertRaises(recovery.Interrupted):central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
        return central,central.active(),spool
    def test_full_handoff_after_real_stop_proof_is_required_before_cold_effects(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,item,spool=self.stopped_intent(Path(temporary));reader=central.reader
            reader.pause(item)
            value=item['reader'];self.assertEqual(value['phase'],'queue-sealed')
            self.assertEqual(value['handoff']['kind'],'NATIVE_INPUT_HANDOFF')
            self.assertTrue(value['handoff']['stop']['graceful'])
            reader.cold_ready(item)
            self.assertEqual(central.active()['reader']['handoff'],value['handoff'])
            value.pop('handoff');central.write(item,item['phase'])
            for effect in (reader.cold_ready,reader.retire_cursor,reader.restore_intent):
                with self.subTest(effect=effect.__name__),self.assertRaisesRegex(w.Refused,'handoff certificate'):effect(item)
    def test_final_cold_lower_missing_malformed_segment_source_change_never_grants_handoff(self):
        for failure in ('lower','missing','malformed','segment','source'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as temporary:
                central,item,spool=self.stopped_intent(Path(temporary));reader=central.reader;actual=reader.units.stop
                def stop(*args,**kwargs):
                    result=actual(*args,**kwargs);state=next((spool/'state').iterdir())
                    if failure=='missing':state.unlink()
                    elif failure=='malformed':state.write_text('{')
                    elif failure=='source':
                        with (Path(item['reader']['source'])/'alerts/alerts.json').open('a') as out:out.write('late\n')
                    else:
                        value=json.loads(state.read_text())
                        if failure=='lower':value.update(curr_offs=0,strt_offs=0)
                        else:value['prev_msg_segment']='pending'
                        state.write_text(json.dumps(value))
                    return result
                with mock.patch.object(reader.units,'stop',side_effect=stop),self.assertRaises(w.Refused):reader.pause(item)
                self.assertEqual(central.active()['reader']['phase'],'reader-stopped')
                self.assertNotIn('handoff',central.active()['reader'])
                self.assertEqual(item['reader']['checkpoints'],[], 'no CURRENT seal before final native witness')
                self.assertEqual(central.active()['reader']['checkpoints'],[],
                    'final logical witness must precede even the cold CURRENT checkpoint')
                self.assertNotIn('capture',central.active())
                self.assertFalse(any(event[:2]==('effect','restore') for event in central.r.events))
    def test_safe_same_epoch_resume_only_cancels_cold_lower_witness_without_recursion(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,item,spool=self.stopped_intent(Path(temporary));reader=central.reader
            actual=reader.units.stop
            def stop(*args,**kwargs):
                result=actual(*args,**kwargs);model.cursor(spool,item['reader']['source'],curr_offs=0,strt_offs=0);return result
            with mock.patch.object(reader.units,'stop',side_effect=stop),self.assertRaises(w.Refused):reader.pause(item)
            with mock.patch.object(reader,'pause',side_effect=AssertionError('cancellation must not recurse pause')):
                reader.resume_unmodified(item)
            value=central.active()['reader'];self.assertEqual(value['resume_custody']['kind'],'SAME_EPOCH_RESUME_ONLY')
            self.assertNotIn('handoff',value);self.assertIsNone(value['generation'])
            self.assertEqual(central.r.service['ActiveState'],'active')
            with self.assertRaises(w.Refused):reader.restore_intent(item)
    def test_resume_only_never_crosses_durable_restore_intent_or_old_protocol(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,item,spool=self.stopped_intent(Path(temporary));reader=central.reader
            reader.pause(item);reader.restore_plan(item);reader.restore_intent(item)
            before=central.r.service.copy()
            with self.assertRaisesRegex(w.Refused,'cannot cross'):reader.resume_same_epoch(item)
            self.assertEqual(before,central.r.service)
            item['reader']['protocol']=1;central.write(item,item['phase'])
            with self.assertRaisesRegex(w.Refused,'old reader journal'):reader.cold_ready(item)

    def test_interrupted_cold_checkpoint_or_certificate_publication_reseals_without_invented_handoff(self):
        for where in ('checkpoint','certificate'):
            with self.subTest(where=where),tempfile.TemporaryDirectory() as temporary:
                central,item,spool=self.stopped_intent(Path(temporary));actual=central.write;once=[]
                def interrupted(value,phase):
                    result=actual(value,phase)
                    reader=value.get('reader',{})
                    hit=(where=='checkpoint' and reader.get('checkpoint_intents') and not reader.get('handoff')
                         or where=='certificate' and reader.get('handoff') and reader['phase']=='reader-stopped')
                    if hit and not once:
                        once.append(1);raise recovery.Interrupted('after durable '+where)
                    return result
                with mock.patch.object(central,'write',side_effect=interrupted),self.assertRaises(recovery.Interrupted):central.reader.pause(item)
                durable=central.active();self.assertEqual(durable['reader']['phase'],'reader-stopped')
                central.reader.pause(durable)
                central.reader.cold_ready(durable)
                self.assertEqual(durable['reader']['handoff']['cycle'],durable['reader']['cycle'])

    def test_malformed_stopped_cursor_retains_owner_and_no_restart_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,item,spool=self.stopped_intent(Path(temporary));reader=central.reader
            central.interrupt='after-stop'
            with self.assertRaises(recovery.Interrupted):reader.pause(item)
            next((spool/'state').iterdir()).write_text('{')
            starts=central.r.service['ExecMainStartTimestampMonotonic']
            with self.assertRaises(w.Refused):reader.resume_unmodified(item)
            self.assertEqual(central.r.service['ExecMainStartTimestampMonotonic'],starts)
            self.assertEqual(w.HostWriter(central.root).active()['owner'],self.OWNER)
            self.assertIsNotNone(central.active())
    def test_preswitch_explicit_cancellation_reconciles_still_active_same_stop_intent(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,item,spool=self.stopped_intent(Path(temporary))
            self.assertEqual(central.r.service['ActiveState'],'active')
            w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
            central.execute('4.14.9',recover=True,owner=self.OWNER)
            self.assertIsNone(central.active())
            self.assertEqual(central.r.service['ActiveState'],'active')
            self.assertEqual(central.discover()['version'],'4.14.1')
            manifest=json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
            self.assertEqual(manifest['reader']['handoff']['kind'],'NATIVE_INPUT_HANDOFF')
            self.assertIn(('stop-proof',True),central.r.unit_calls)

    def test_post_stop_crash_retries_cold_certificate_without_live_pid_fds(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,item,spool=self.stopped_intent(Path(temporary));central.interrupt='after-stop'
            with self.assertRaises(recovery.Interrupted):central.reader.pause(item)
            durable=central.active();self.assertEqual(durable['reader']['phase'],'reader-stop-intent')
            central.reader.pause(durable)
            self.assertEqual(central.active()['reader']['phase'],'queue-sealed')
    def test_cursor_creation_and_both_rename_interruptions_replay_only_recorded_arrangements(self):
        for failure in ('mkdir',1,2):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);central,document,compose,spool=self.create(root,'interrupt','enabled')
                with self.assertRaises(recovery.Interrupted):central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                real_mkdir=w.os.mkdir;real_rename=w.os.rename;count=[]
                def mkdir(name,*args,**kwargs):
                    result=real_mkdir(name,*args,**kwargs)
                    if failure=='mkdir' and str(name).startswith('.state-prepared-'):
                        raise recovery.Interrupted('after actual prepared directory creation')
                    return result
                def rename(*args,**kwargs):
                    result=real_rename(*args,**kwargs);count.append(1)
                    if failure==len(count):raise recovery.Interrupted('after actual owned cursor rename')
                    return result
                with mock.patch.object(w.os,'mkdir',side_effect=mkdir),mock.patch.object(w.os,'rename',side_effect=rename):
                    with self.assertRaises(recovery.Interrupted):central.rollback(central.active())
                before=central.active();self.assertIn('restore_intent',before['reader'])
                self.assertEqual(before['reader']['restore_intent']['state'],'restored')
                central.rollback(before)
                self.assert_restored(central,document,compose,spool)

    def test_explicit_one_redrain_after_failed_cold_witness_has_no_unbounded_loop(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);central,_,_,spool=self.create(root,'interrupt','enabled')
            with self.assertRaises(recovery.Interrupted):central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            actual=central.reader.units.stop;once=[]
            def cold_lower(*args,**kwargs):
                result=actual(*args,**kwargs)
                if not once:
                    once.append(1);model.cursor(spool,central.active()['reader']['source'],curr_offs=0,strt_offs=0)
                return result
            # A genuine explicit same-owner retry uses one same-epoch restart
            # then a new logical drain/cold certificate. No cursor is reset.
            w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
            with mock.patch.object(central.reader.units,'stop',side_effect=cold_lower):
                central.rollback(central.active(),retry_reader=True)
            manifest=json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
            self.assertEqual(len(manifest['reader']['redrain_attempts']),1)
            self.assertEqual(manifest['reader']['resume_custody']['kind'],'SAME_EPOCH_RESUME_ONLY')
            self.assertEqual(manifest['reader']['handoff']['kind'],'NATIVE_INPUT_HANDOFF')
            self.assertIsNone(central.active())

    def test_epoch_restore_intent_survives_partial_replay_without_old_cursor_rebinding(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);central,document,compose,spool=self.create(root,'interrupt','enabled')
            with self.assertRaises(recovery.Interrupted):central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            # Produce a native state for target-era input via explicit model.
            actual=central.restore;calls=[]
            def interrupted(*args,**kwargs):
                result=actual(*args,**kwargs);calls.append(1)
                if len(calls)==2:raise recovery.Interrupted('after physical old source restoration')
                return result
            with mock.patch.object(central,'restore',side_effect=interrupted),self.assertRaises(recovery.Interrupted):central.rollback(central.active())
            item=central.active();intent=item['reader']['restore_intent'];proof=item['reader']['handoff']
            self.assertEqual(intent['certificate'],central.reader.proof_hash(proof))
            self.assertNotEqual(intent['restore_epoch'],proof['source_epoch'])
            # Restoration changed inodes: retry uses validated intent/custody,
            # not a fresh match between target-era cursor and old restored data.
            central.rollback(item)
            self.assert_restored(central,document,compose,spool)

# Inherit fixture helpers only, not the nine previously counted tests.
for _name in list(recovery.RecoveryEntryTests.__dict__):
    if _name.startswith('test_'):setattr(HandoffCallerTests,_name,None)

if __name__=='__main__':unittest.main(verbosity=2)
