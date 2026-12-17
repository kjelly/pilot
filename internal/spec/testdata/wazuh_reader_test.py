"""Reader custody controls: real files/tar/renames, declared native unit substitutes.

These do not certify systemd, native queue-save, Wazuh rotation or delivery.
The paired isolated native engine experiment and full candidate target evidence
are independently required.
"""
import ast
import contextlib
import copy
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import tracemalloc
import types
import unittest
from unittest import mock
import datetime
import wazuh_hermetic as hermetic
import wazuh_models
import wazuh_transaction_test as existing
import wazuh_reader_model as native_model

w = existing.w


class Journal(w.Central):
    def __init__(self, root):
        super().__init__(root=root)
        self.events = []
    def write(self, item, phase):
        self.events.append((phase, (item.get('reader') or {}).get('phase')))
        super().write(item, phase)


class ReaderFilesystemTests(unittest.TestCase):
    def fixture(self, root):
        backup = root / 'private'
        central = Journal(backup)
        w.private_dir(backup)
        spool = root / 'spool'; spool.mkdir(mode=0o700)
        state = spool / 'state'; state.mkdir(mode=0o700)
        (state / 'imfile-state:123456').write_text('old cursor offset')
        queue = spool / 'wazuh_alerts.00000001'
        queue.write_bytes(b'OLD1\nTARGET2_AFTER_BACKUP\n')
        profile = root / 'profile.json'
        profile.write_text(json.dumps({'enabled':False,'source':str(root/'old-source'),'transport':'tcp'}))
        self.enterContext(mock.patch.object(w.Reader,'SPOOL',spool))
        self.enterContext(mock.patch.object(w.Reader,'PROFILE',profile))
        source=root/'old-source';source.mkdir(exist_ok=True)
        central.discover=lambda:{'paths':[str(source)],'images':{}}
        self.enterContext(mock.patch.object(w.Reader,'source',lambda _,state:str(source)))
        def native_observation(_,loaded=True):
            current=json.loads(profile.read_text())
            return {'schema':2,'mode_candidate':'enabled' if current['enabled'] else 'disabled',
                    'files':{},'profile':current,'profile_sha256':w.digest(profile),'pid':0,
                    'resources':[],'authorization':'UNVALIDATED_OBSERVATIONS'}
        self.enterContext(mock.patch.object(w.Reader,'observe',native_observation))

        reader = w.Reader(central)
        central.reader = reader
        reader.source_users=lambda *args,**kwargs:None  # native proc leaf, separately modeled below
        data = w.ReaderData(spool)
        try:
            baseline={'schema':1,'mode':'disabled','profile_sha256':w.digest(profile),'files':{},'profile':{'enabled':False},'pid':0}
            state_data={'schema':1,'mode':'disabled','phase':'producers-stopped','cycle':0,
                        'generation':None,'checkpoints':[],'checker_sha256':'','request':{},
                        'baseline':baseline,'source':str(root/'old-source'),'spool_identity':data.stamp,
                        'cursor_present':True,'cursor_identity':data.identity(state.stat()),
                        'queue_present':True,'ack':True}
        finally:
            data.close()
        item = central.begin('1'*32, {'reader':state_data})
        return central,reader,item,spool,queue,profile

    def test_current_queue_survives_real_old_source_restore_and_cursor_reset(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); central,reader,item,spool,queue,_=self.fixture(root)
            source=root/'old-source';source.mkdir(exist_ok=True);(source/'alerts').write_bytes(b'OLD1\n')
            old=root/'old.tar'
            checksum=central.archive(source,old)
            reader.pause(item)
            checkpoint=copy.deepcopy(item['reader']['checkpoints'][-1])
            (source/'alerts').write_bytes(b'OLD1\nTARGET2_AFTER_BACKUP\n')
            central.restore(source,old,checksum)
            self.assertEqual((source/'alerts').read_bytes(),b'OLD1\n')
            item['reader']['data_epoch']='2'*32
            reader.retire_cursor(item)
            self.assertEqual(queue.read_bytes(),b'OLD1\nTARGET2_AFTER_BACKUP\n')
            self.assertEqual(list((spool/'state').iterdir()),[])
            self.assertEqual((spool/item['reader']['generation']['retired']/'imfile-state:123456').read_text(),'old cursor offset')
            reader.unchanged_queue(item)
            self.assertEqual(checkpoint['queue'],item['reader']['checkpoints'][-1]['queue'])
            self.assertEqual(checkpoint['kind'],'CURRENT_EVIDENCE_ONLY')
            self.assertIn(b'TARGET2_AFTER_BACKUP',(Path(checkpoint['evidence'])/queue.name).read_bytes())
            # A stale initial checkpoint cannot substitute for CURRENT.
            queue.write_bytes(b'OLD1\n')
            with self.assertRaisesRegex(w.Refused,'CURRENT reader queue changed'):
                reader.unchanged_queue(item)

    def test_cursor_rename_interruptions_reconcile_without_replaying_queue(self):
        for ordinal in (1,2):
            with self.subTest(rename=ordinal),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);central,reader,item,spool,queue,_=self.fixture(root)
                reader.pause(item);item['reader']['data_epoch']='2'*32
                original=w.os.rename;calls=[]
                def interrupted(*args,**kwargs):
                    result=original(*args,**kwargs);calls.append(args)
                    if len(calls)==ordinal:raise RuntimeError('controller interruption after actual rename')
                    return result
                with mock.patch.object(w.os,'rename',interrupted):
                    with self.assertRaises(RuntimeError):
                        reader.retire_cursor(item)
                durable=central.active()
                reader.retire_cursor(durable)
                generation=durable['reader']['generation']
                self.assertEqual(reader.use(durable)['phase'],'cursor-published')
                self.assertEqual(list((spool/'state').iterdir()),[])
                self.assertEqual(queue.read_bytes(),b'OLD1\nTARGET2_AFTER_BACKUP\n')
                self.assertEqual((spool/generation['retired']/'imfile-state:123456').read_text(),'old cursor offset')
                generation['exposed']=True
                (spool/'state'/'native-new-offset').write_text('new live cursor')
                reader.retire_cursor(durable)
                self.assertEqual((spool/'state'/'native-new-offset').read_text(),'new live cursor')

    def test_foreign_prepared_cursor_and_tampered_archive_never_gain_rename_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);central,reader,item,spool,_,_=self.fixture(root)
            reader.pause(item);item['reader']['data_epoch']='2'*32
            real=w.os.mkdir
            def stop_after_prepare(name,*args,**kwargs):
                result=real(name,*args,**kwargs)
                if str(name).startswith('.state-prepared-'):raise RuntimeError('interrupted before prepared identity')
                return result
            with mock.patch.object(w.os,'mkdir',stop_after_prepare):
                with self.assertRaises(RuntimeError):reader.retire_cursor(item)
            generation=item['reader']['generation']
            (spool/generation['prepared']/'FOREIGN').write_text('do not adopt')
            with self.assertRaisesRegex(w.Refused,'unknown prepared cursor'):
                reader.retire_cursor(item)
            self.assertTrue((spool/'state'/'imfile-state:123456').exists())
            self.assertTrue((spool/generation['prepared']/'FOREIGN').exists())
            (spool/generation['prepared']/'FOREIGN').unlink()
            Path(generation['archive']['path']).write_bytes(b'tampered')
            with self.assertRaisesRegex(w.Refused,'cursor archive changed'):
                reader.retire_cursor(item)
            self.assertTrue((spool/'state'/'imfile-state:123456').exists())

    def test_scope_hardlinks_symlinks_mount_and_namespace_swap_are_discriminating(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);_,reader,item,spool,queue,_=self.fixture(root)
            outside=root/'foreign';os.link(queue,outside)
            data=w.ReaderData(spool)
            try:
                with self.assertRaisesRegex(w.Refused,'alias'):data.queue()
                outside.unlink();queue.unlink();queue.symlink_to(outside)
                with self.assertRaises(OSError):data.queue()
                queue.unlink();queue.write_text('safe')
                renamed=root/'renamed';spool.rename(renamed);spool.mkdir()
                with self.assertRaisesRegex(w.Refused,'namespace changed'):data.namespace()
            finally:data.close()

    def test_disabled_receipt_precedes_finalize_and_new_local_ack_does_not_claim_remote_delivery(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);central,reader,item,spool,queue,profile=self.fixture(root)
            reader.pause(item);item['reader']['data_epoch']='2'*32;reader.retire_cursor(item)
            reader.final(item)
            receipt=w.ReplayReceipt(central)
            self.assertEqual(receipt.inspect()['status'],'pending')
            self.assertIsNotNone(central.active(),'receipt is durable before active journal removal')
            central.finish(item,'recovered')
            owner='3'*32;operation='4'*32
            w.HostWriter(central.root).claim(owner,'central')
            with self.assertRaisesRegex(w.Refused,'new explicit acknowledgement'):
                receipt.operation(owner,operation,'admit')
            self.assertTrue(receipt.operation(owner,operation,'admit',ack=True)['pending'])
            receipt.operation(owner,operation,'expose')
            receipt.operation(owner,operation,'failed')
            self.assertTrue(receipt.inspect()['attempt']['exposed'])
            self.assertTrue(receipt.inspect()['attempt']['failed'])
            with self.assertRaisesRegex(w.Refused,'owner mismatch'):
                receipt.operation(owner,'5'*32,'complete')
            with self.assertRaisesRegex(w.Refused,'fresh acknowledged invocation'):
                receipt.operation(owner,operation,'complete')
            operation='6'*32
            # Native inspector/tool identity is a declared leaf substitute;
            # actual queue/generation/receipt/locks remain real throughout retry.
            self.enterContext(mock.patch.object(w.Reader,'verify_tools',lambda _:None))
            receipt.operation(owner,operation,'admit',ack=True)
            receipt.operation(owner,operation,'expose')
            # Native availability is an explicit leaf substitute; all receipt
            # ownership/custody/durability/queue operations above remain real.
            central.r=existing.Commands();receipt.r=central.r
            def run(argv,**kwargs):
                self.assertEqual(argv,['/usr/local/libexec/pilot-wazuh-delivery','local'])
                # kjelly/pilot#534: the pinned helper reads when rsyslog started, so it runs under TZ=UTC.
                self.assertEqual(kwargs.get('env'),w.PINNED_HELPER_ENV)
                return subprocess.CompletedProcess(argv,0,'local proof','')
            with mock.patch.object(w.Reader,'verify_tools',lambda _:None),mock.patch.object(central.r,'run',run):
                receipt.operation(owner,operation,'verify')
                result=receipt.operation(owner,operation,'complete')
            self.assertFalse(result['remote_delivery_certified'])
            self.assertIsNone(receipt.inspect())
            history=central.root/('reader-replay-ack-'+operation+'.json')
            self.assertEqual(json.loads(history.read_text())['status'],'locally_acknowledged')
            self.assertEqual(queue.read_bytes(),b'OLD1\nTARGET2_AFTER_BACKUP\n')
            # kjelly/pilot#534: with no pending receipt the same local check runs before the commit (the third
            # place that starts the pinned pilot-wazuh-delivery), and it too runs under TZ=UTC.
            precommit=[]
            def precommit_run(argv,**kwargs):
                precommit.append((argv,kwargs.get('env')))
                return subprocess.CompletedProcess(argv,0,'local proof','')
            with mock.patch.object(central.r,'run',precommit_run):
                self.assertEqual(receipt.operation(owner,'7'*32,'verify'),{'pending':False})
            self.assertEqual(precommit,[(['/usr/local/libexec/pilot-wazuh-delivery','local'],w.PINNED_HELPER_ENV)])
            w.HostWriter(central.root).release(owner)

    def test_receipt_preview_and_pure_failure_have_no_other_generation_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);central,reader,item,_,_,_=self.fixture(root)
            reader.pause(item);item['reader']['data_epoch']='2'*32;reader.retire_cursor(item);reader.final(item)
            central.finish(item,'recovered');owner='3'*32;w.HostWriter(central.root).claim(owner,'central')
            receipt=w.ReplayReceipt(central);before=receipt.path.read_bytes()
            receipt.operation(owner,'4'*32,'admit',ack=True,preview=True)
            self.assertEqual(before,receipt.path.read_bytes())
            with self.assertRaisesRegex(w.Refused,'owner mismatch'):
                receipt.operation(owner,'4'*32,'failed')
            self.assertEqual(before,receipt.path.read_bytes())

    def test_pending_cold_custody_rejects_mutation_at_admit_expose_and_final_publish(self):
        changes = ('truncate', 'remove', 'rename', 'replace', 'symlink', 'hardlink')
        for stage in ('publish', 'admit', 'expose'):
            for change in changes:
                with self.subTest(stage=stage, change=change), tempfile.TemporaryDirectory() as temporary:
                    root=Path(temporary);central,reader,item,spool,queue,_=self.fixture(root)
                    reader.pause(item);item['reader']['data_epoch']='2'*32;reader.retire_cursor(item)
                    receipt=w.ReplayReceipt(central)
                    if stage != 'publish':
                        reader.final(item);central.finish(item,'recovered')
                        w.HostWriter(central.root).claim('3'*32,'central')
                        if stage == 'expose':
                            receipt.operation('3'*32,'4'*32,'admit',ack=True)
                    before=receipt.path.read_bytes() if receipt.path.exists() else None
                    if change=='truncate':queue.write_bytes(b'')
                    elif change=='remove':queue.unlink()
                    elif change=='rename':queue.rename(spool/'unrelated')
                    elif change=='replace':
                        payload=queue.read_bytes();queue.unlink();queue.write_bytes(payload)
                    elif change=='symlink':
                        queue.rename(root/'outside');queue.symlink_to(root/'outside')
                    else:os.link(queue,root/'outside')
                    with self.assertRaises((w.Refused,OSError)):
                        if stage=='publish':reader.final(item)
                        else:receipt.operation('3'*32,'4'*32,stage,ack=True)
                    self.assertEqual(receipt.path.read_bytes() if receipt.path.exists() else None,before)
                    self.assertEqual(list(central.root.glob('reader-replay-ack-*')),[])

    def test_cold_empty_and_absent_queue_and_live_consumed_retry_keep_generation(self):
        for mode in ('unchanged','empty','absent'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);central,reader,item,spool,queue,_=self.fixture(root)
                if mode=='empty':queue.write_bytes(b'')
                if mode=='absent':queue.unlink()
                reader.pause(item);item['reader']['data_epoch']='2'*32;reader.retire_cursor(item);reader.final(item)
                central.finish(item,'recovered');receipt=w.ReplayReceipt(central)
                owner='3'*32;operation='4'*32
                w.HostWriter(central.root).claim(owner,'central')
                receipt.operation(owner,operation,'admit',ack=True)
                receipt.operation(owner,operation,'expose');receipt.operation(owner,operation,'failed')
                generation=receipt.inspect()['generation']
                # Actual native consumption and new writes are allowed only
                # after durable exposure, under the same generation/provenance.
                if queue.exists():queue.unlink()
                (spool/'wazuh_alerts.00000002').write_bytes(b'new native queue')
                (spool/'state'/'imfile-state:456').write_text('new offset')
                w.HostWriter(central.root).release(owner);owner='5'*32
                w.HostWriter(central.root).claim(owner,'central')
                with mock.patch.object(w.Reader,'verify_tools',lambda _:None):
                    receipt.operation(owner,'6'*32,'admit',ack=True)
                    current=receipt.inspect()
                    self.assertTrue(current['ever_exposed'])
                    self.assertEqual(current['generation'],generation)
                    self.assertTrue(current['attempts'][0]['failed'])
                    receipt.operation(owner,'6'*32,'expose')
                    # Native C11 is a leaf substitute, not a queue validator.
                    with mock.patch.object(receipt.r,'run',return_value=subprocess.CompletedProcess([],0,'','')):
                        receipt.operation(owner,'6'*32,'verify')
                    receipt.operation(owner,'6'*32,'complete')
                history=json.loads((central.root/('reader-replay-ack-'+'6'*32+'.json')).read_text())
                self.assertTrue(history['ever_exposed'])
                self.assertEqual(history['generation'],generation)
                self.assertTrue((spool/'state'/'imfile-state:456').exists())

    def test_invalid_phase_never_grants_cursor_effect_and_all_phases_have_reconciliation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);_,reader,item,spool,_,_=self.fixture(root)
            with self.assertRaisesRegex(w.Refused,'phase cannot grant'):
                reader.write(item,'cursor-publish-intent')
            self.assertTrue((spool/'state'/'imfile-state:123456').exists())
        self.assertEqual(set(w.READER_TRANSITIONS),w.READER_PHASES)
        self.assertTrue(all(set(next_phases)<=w.READER_PHASES for next_phases in w.READER_TRANSITIONS.values()))


class RepairOutcomeTests(unittest.TestCase):
    def test_original_skew_is_restored_honestly_without_permanent_owner_or_agent_downgrade(self):
        with tempfile.TemporaryDirectory() as temporary:
            central=existing.FakeCentral(Path(temporary),fail=True)
            central.command.agent_release='4.14.9'
            with self.assertRaisesRegex(w.Refused,'previous images, data and availability recovered'):
                central.execute('4.14.9',upgrade=True)
            self.assertIsNone(central.active())
            self.assertIsNone(w.HostWriter(central.root).inspect()['writer'])
            manifest=json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
            self.assertEqual(manifest['outcome']['outcome'],'restored_preexisting_incompatible_baseline')
            self.assertFalse(manifest['outcome']['overall_success'])
            self.assertFalse(manifest['outcome']['c12_pass'])
            self.assertTrue(manifest['outcome']['restored_native_available'])
            self.assertEqual(central.command.agent_release,'4.14.9')
            self.assertIn('4.14.1',central.compose.read_text())

    def test_target_bound_unknown_and_newer_registry_still_refuse_before_stop(self):
        for release in ('4.14.10','unknown'):
            with self.subTest(release=release),tempfile.TemporaryDirectory() as temporary:
                central=existing.FakeCentral(Path(temporary));central.command.agent_release=release
                with self.assertRaises(w.Refused):central.execute('4.14.9',upgrade=True)
                self.assertFalse(any(args[0]=='stop' for _,args in central.calls))
                self.assertIsNone(central.active())




class SelectedReceiptGraphTests(unittest.TestCase):
    fixture = ReaderFilesystemTests.fixture
    # Reuse only fixture construction, not inherited test execution.
    def test_selected_ordinary_chokepoints_stop_before_config_or_activation(self):
        import shlex
        import yaml
        from wazuh_manager_script_args_test import picked
        source=yaml.safe_load((existing.REPO/'playbooks/apply/wazuh-manager-apply.yml').read_text())[0]
        forward=yaml.safe_load((existing.REPO/'playbooks/apply/tasks/wazuh-alert-forward.yml').read_text())
        expose=next(task for task in forward if task['name']=='Wazuh: durably record potential replay cursor exposure before activation')
        with tempfile.TemporaryDirectory(prefix='wazuh-receipt-graph-') as temporary:
            workspace=Path(temporary);plays=[];expectations=[]
            for tag,change in (('C10','before'),('C11','before'),('C12','before'),
                               ('C10','between'),('C11','between'),('C10','none')):
                root=workspace/(tag+change);root.mkdir()
                central,reader,item,spool,queue,profile=self.fixture(root)
                reader.pause(item);item['reader']['data_epoch']='2'*32
                reader.retire_cursor(item);reader.final(item);central.finish(item,'recovered')
                owner='3'*32;operation='4'*32;w.HostWriter(central.root).claim(owner,'central')
                receipt=w.ReplayReceipt(central);before=receipt.path.read_bytes()
                if change=='before':queue.unlink()
                events=root/'calls'
                worker=root/'worker.py'
                worker.write_text(
                    'import importlib.util,json,sys\nfrom pathlib import Path\n'
                    's=importlib.util.spec_from_file_location("product",'+repr(str(existing.REPO/'playbooks/apply/files/wazuh-transaction.py'))+')\n'
                    'w=importlib.util.module_from_spec(s);s.loader.exec_module(w)\n'
                    'w.Reader.SPOOL=Path('+repr(str(spool))+');w.Reader.PROFILE=Path('+repr(str(profile))+')\n'
                    'c=w.Central(root=Path('+repr(str(central.root))+'))\n'
                    'source=Path('+repr(str(root/'old-source'))+')\n'
                    'c.discover=lambda:{"paths":[str(source)],"images":{}}\n'
                    'w.Reader.source=lambda self,state:str(source)\n'
                    'w.Reader.observe=lambda self,loaded=True:{"schema":2,"mode_candidate":"disabled","files":{},"profile":json.loads(w.Reader.PROFILE.read_text()),"pid":0,"resources":[],"authorization":"UNVALIDATED_OBSERVATIONS"}\n'

                    'with open('+repr(str(events))+',"a") as f:f.write(sys.argv[1]+"\\n")\n'
                    'try:\n'
                    ' result=w.ReplayReceipt(c).operation('+repr(owner)+','+repr(operation)+',sys.argv[1].removeprefix("reader-enable-"),ack=True)\n'
                    ' print(json.dumps(result))\n'
                    'except w.Refused:\n print("typed custody refusal");sys.exit(2)\n')
                admit=picked(source,'Admit selected ordinary enable against any pending local replay receipt')
                expression=admit['ansible.builtin.command']['argv']
                admit['ansible.builtin.command']['argv']=expression.replace(
                    "'/usr/local/sbin/pilot-wazuh-transaction'", "'python3', "+repr(str(worker)))
                exposure=copy.deepcopy(expose)
                exposure['ansible.builtin.command']['argv']=['python3',str(worker)]+exposure['ansible.builtin.command']['argv'][1:]
                tasks=[picked(source,"Reset this play's actual forwarding selection"),
                       picked(source,'Mark selected forwarding intent without granting container authority'),admit]
                config_marker=root/'selected-config-mutation'
                tasks.append({'ansible.builtin.copy':{'dest':str(config_marker),'content':'selected','mode':'0600'},'tags':['C10','C11']})
                if change=='between':
                    tasks.append({'ansible.builtin.file':{'path':str(queue),'state':'absent'},'tags':['C10','C11']})
                exposure_file=root/'exposure.yml'
                exposure_file.write_text(yaml.safe_dump([exposure],sort_keys=False))
                include=picked(source,'Step 9c: Configure isolated host imfile forwarding')
                include['ansible.builtin.include_tasks']['file']=str(exposure_file)
                tasks.append(include)
                marker=root/'configuration-or-activation'
                tasks.append({'ansible.builtin.copy':{'dest':str(marker),'content':'selected','mode':'0600'},'tags':['C10','C11']})
                # Execute each actual selection separately, preserving no_log.
                play=workspace/(tag+change+'.yml')
                play.write_text(yaml.safe_dump([{'hosts':'localhost','connection':'local','gather_facts':False,
                    'vars':{'siem_forwarding_enabled':True,'pilot_wazuh_manager_preview_fresh':False,
                            'wazuh_writer_owner':owner,'wazuh_reader_operation':{'stdout':operation},
                            'wazuh_reader_enable_admitted':True,'wazuh_ack_rsyslog_downtime_and_replay':True},
                    'tasks':tasks}],sort_keys=False))
                run=subprocess.run(['ansible-playbook','-i','localhost,',str(play),'--tags',tag],
                    cwd=existing.REPO,capture_output=True,text=True,timeout=90,
                    env=dict(os.environ,ANSIBLE_CONFIG=str(existing.REPO/'ansible.cfg'),
                        ANSIBLE_CACHE_PLUGIN='memory',ANSIBLE_LOCAL_TEMP=str(root/'local'),
                        ANSIBLE_REMOTE_TEMP=str(root/'remote')))
                self.assertEqual(run.returncode,0 if change=='none' or tag=='C12' else 2,(tag,change,run.stdout,run.stderr))
                self.assertEqual(marker.exists(),change=='none')
                self.assertEqual(config_marker.exists(),change!='before')
                if change=='before':
                    self.assertEqual(receipt.path.read_bytes(),before)
                    self.assertEqual(events.exists(),tag!='C12')
                if change=='between':
                    self.assertFalse(receipt.inspect()['ever_exposed'])
                    self.assertEqual(events.read_text().splitlines(),['reader-enable-admit','reader-enable-expose'])
                self.assertEqual(list(central.root.glob('reader-replay-ack-*')),[])


class SelectedReceiverIdentityTests(unittest.TestCase):
    def test_numeric_pin_matches_bound_transport_not_raw_host_and_changes_refuse(self):
        for pin,desired,success in (
            ('192.0.2.15','192.0.2.15',True),
            ('2001:0db8:0:0:0:0:0:15','2001:db8::15',True),
            ('192.0.2.16','192.0.2.15',False),
            ('not-an-address','192.0.2.15',False),
            ('192.0.2.15 siem-log-server\n192.0.2.15','192.0.2.15',False),
        ):
            with self.subTest(pin=pin),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);central=Journal(root/'private')
                source=root/'source';source.mkdir()
                reader=w.Reader(central,request={'selected':True,'enabled':True,
                    'host':'receiver.example.test','address':desired,'port':514,'transport':'tcp'},ack=True)
                reader.SPOOL=root/'spool';reader.SPOOL.mkdir(mode=0o700);(reader.SPOOL/'state').mkdir(mode=0o700)
                reader.CONFIG=root/'forward';reader.CONFIG.write_text('native canonical leaf')
                reader.cursor=lambda *args,**kwargs:{'declared_native_cursor_leaf':True,'groups':{'explicit':{'complete':True}}}
                self.enterContext(mock.patch.object(w.pwd,'getpwnam',return_value=type('U',(),{'pw_uid':os.geteuid()})()))
                self.enterContext(mock.patch.object(w.grp,'getgrnam',return_value=type('G',(),{'gr_gid':os.getegid()})()))
                reader.observe=lambda loaded=True:{'schema':2,'mode_candidate':'enabled',
                    'authorization':'UNVALIDATED_OBSERVATIONS','resources':native_model.resources(source,reader.SPOOL,reader.CONFIG),
                    'pid':42,'files':{str(reader.CONFIG):w.digest(reader.CONFIG)},'profile_sha256':'nativehash',
                    'profile':{'enabled':True,'source':str(source),'transport':'tcp'},'action':{'port':'514'}}
                reader.source=lambda _:str(source)
                reader.source_users=lambda *args,**kwargs:None
                # Reader.qualify is the production code over the declared native engine leaves.
                engine=native_model.Rsyslog(root).enter(self)
                (root/'proc/42').mkdir(parents=True);(root/'proc/42/maps').write_text(engine.maps(imfile=True))
                reader.PROC=root/'proc'
                reader.verify_tools=lambda:None
                reader.units.admit=lambda **kwargs: {'native':'unit-leaf'}
                original=Path.read_text
                def text(path,*args,**kwargs):
                    if str(path)=='/etc/hosts':return pin+' siem-log-server\n'
                    return original(path,*args,**kwargs)
                def native(argv,**kwargs):
                    return engine.run(argv) or subprocess.CompletedProcess(argv,0,'native C11','')
                with mock.patch.object(Path,'read_text',text),mock.patch.object(reader.r,'run',side_effect=native):
                    if success:self.assertEqual(reader.admit({'paths':[]})['mode'],'enabled')
                    else:
                        with self.assertRaisesRegex(w.Refused,'receiver address'):
                            reader.admit({'paths':[]})


class ReaderUnitOutcomeTests(unittest.TestCase):
    def model(self, root, outcome='graceful'):
        kernel=root/'unix';kernel.write_text('Num RefCount Protocol Flags Type St Inode Path\n')
        proc=root/'absent-process';cgroup=root/'absent-cgroup'
        properties={'LoadState':'loaded','ActiveState':'active','SubState':'running',
                    'MainPID':'1073741824','InvocationID':'native-invocation','ControlGroup':'/fixture',
                    'Result':'success','ExecMainCode':'0','ExecMainStatus':'0',
                    'ExecMainStartTimestampMonotonic':'123','ExecMainExitTimestampMonotonic':'0',
                    'ControlPID':'0','Job':''}
        service=properties.copy();socket=properties.copy()
        process={'pid':1073741824,'start':'123','boot':'boot','native_identity':'same'}
        proof={'process':process,'invocation':'native-invocation','start_monotonic':'123','cgroup':'/fixture'}
        class Native:
            calls=[]
            def run(self,argv,**kwargs):
                self.calls.append(argv)
                service.update(ActiveState='inactive',MainPID='0',ExecMainCode='1',ExecMainStatus='0',
                               ExecMainExitTimestampMonotonic='124')
                socket['ActiveState']='inactive'
                if outcome=='forced':service.update(ExecMainCode='2',ExecMainStatus='9')
                if outcome=='failed-result':service['Result']='timeout'
                if outcome=='job':socket['Job']='42'
                if outcome=='foreign-invocation':service['InvocationID']='foreign'
                if outcome=='start-drift':service['ExecMainStartTimestampMonotonic']='100'
                if outcome=='held-datagram':
                    kernel.write_text('Num RefCount Protocol Flags Type St Inode Path\n1: 1 0 00000000 0002 01 209 /run/systemd/journal/syslog\n')
                return subprocess.CompletedProcess(argv,0,'','')
        native=Native();native.calls=[]
        units=w.ReaderUnits(native)
        units.show=lambda unit:service if unit==units.SERVICE else socket
        units.process=lambda pid:process
        units.boundary=lambda _:None  # immutable policy is a separate admission control
        original_path=w.Path
        def paths(value):
            if str(value)=='/proc/net/unix':return kernel
            if str(value)=='/proc':return root/'empty-proc'
            if str(value)=='/sys/fs/cgroup':return root/'empty-cgroup'
            return original_path(value)
        return units,proof,native,paths

    def test_stop_rc_zero_does_not_replace_graceful_invocation_jobs_and_dgram_fd_proof(self):
        for outcome in ('graceful','forced','failed-result','job','foreign-invocation','start-drift','held-datagram'):
            with self.subTest(outcome=outcome),tempfile.TemporaryDirectory() as temporary:
                units,proof,native,paths=self.model(Path(temporary),outcome)
                with mock.patch.object(w,'Path',paths):
                    if outcome=='graceful':
                        self.assertTrue(units.stop(proof)['graceful'])
                    else:
                        with self.assertRaises(w.Refused):units.stop(proof)
                self.assertEqual(native.calls,[['systemctl','stop','--no-block','syslog.socket','rsyslog.service']])

    def test_same_owned_stop_intent_reconciles_before_or_after_request_without_unknown_signals(self):
        with tempfile.TemporaryDirectory() as temporary:
            units,proof,native,paths=self.model(Path(temporary))
            with mock.patch.object(w,'Path',paths):
                self.assertTrue(units.stop(proof,requested=True)['graceful'])
                count=len(native.calls)
                self.assertTrue(units.stop(proof,requested=True)['graceful'])
                self.assertEqual(len(native.calls),count,'already stopped invocation must not request blind stop')
            self.assertFalse(any('kill' in item for argv in native.calls for item in argv))


class EnabledReaderIntegrationTests(unittest.TestCase):
    def test_real_central_transaction_preserves_target_period_current_queue_and_retires_cursor(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            class Units:
                def __init__(self,central):
                    self.central=central;self.active=True;self.pid=100;self.events=[]
                def process(self,pid):return {'pid':self.pid,'executed':'declared-native-leaf'}
                def show(self,unit):
                    return {'ActiveState':'active' if self.active else 'inactive','MainPID':str(self.pid) if self.active else '0','Job':''}
                def admit(self, **kwargs):
                    if not self.active:raise w.Refused('native substitute inactive')
                    return {'schema':2,'boot':'native-boot-leaf','prestart':None,'process':self.process(self.pid),'units':{'fixed':'policy'},'fragments':{'fixed':'hash'}}
                def boundary(self,proof):pass
                def stop(self,proof,requested=False):
                    if self.central.producing:raise AssertionError('reader stopped before producers')
                    if self.active:
                        native_model.cursor(self.central.spool,self.central.volume)
                        self.active=False;self.events.append('stop')
                    return {'graceful':True}
                def start(self,proof):
                    if self.central.producing:raise AssertionError('producers started before reader')
                    self.active=True;self.pid+=1;self.events.append('start')
                    native_model.cursor(self.central.spool,self.central.volume)
                    import shutil
                    for entry in self.central.reader.PROC.iterdir():
                        if entry.name.isdecimal():shutil.rmtree(entry)
                    native_model.process(self.central.reader.PROC,self.central.volume,self.pid)
                    return self.process(self.pid)
            class Native(existing.Commands):
                def run(self,argv,**kwargs):
                    if str(argv[0]) in ('/usr/local/libexec/pilot-wazuh-delivery','runuser'):
                        return subprocess.CompletedProcess(argv,0,'declared local native leaf','')
                    return super().run(argv,**kwargs)
            class ActualReader(w.Reader):
                def source_users(self,*args,**kwargs):pass
                def observe(self,loaded=True):
                    return {'schema':2,'mode_candidate':'enabled',
                            'authorization':'UNVALIDATED_OBSERVATIONS','resources':native_model.resources(self.t.volume,self.SPOOL,self.CONFIG),'profile':{'enabled':True,'source':str(self.t.volume),'transport':'tcp'},
                            'profile_sha256':w.digest(self.PROFILE),'pid':self.units.pid if self.units.active else 0,
                            'action':{'port':'514','queue.type':'LinkedList'},
                            'files':{str(self.t.forward):w.digest(self.t.forward)}}
                def source(self,state):return str(self.t.volume)
                def qualify(self,baseline,mode,**kwargs):return {'schema':2,'engine':'explicit-native-leaf'}
                def verify_tools(self):pass
                def fds(self,pid,source,drained=False):
                    info=(Path(source)/'alerts/alerts.json').stat()
                    return [{'device':info.st_dev,'inode':info.st_ino,'size':info.st_size,'position':info.st_size}]
            class Central(existing.FakeCentral):
                def __init__(self,workspace):
                    self.producing=True
                    super().__init__(workspace,fail=True)
                    self.command=Native();self.command.agent_release='4.14.9';self.r=self.command
                    self.spool=workspace/'spool';self.spool.mkdir(mode=0o700)
                    (self.spool/'state').mkdir(mode=0o700)
                    # Native-shaped cursor is written after source creation below.
                    (self.spool/'wazuh_alerts.00000001').write_bytes(b'OLD1\n')
                    self.profile=workspace/'profile.json';self.profile.write_text('{"enabled":true}')
                    self.forward=workspace/'forward.conf';self.forward.write_text('native known profile fixture')
                    (self.volume/'alerts').mkdir()
                    (self.volume/'alerts/alerts.json').write_bytes(b'OLD1\n')
                    native_model.cursor(self.spool,self.volume)
                    self.native_units=Units(self)
                def make_reader(self,checker_hash='',request=None,ack=False):
                    if not hasattr(self,'native_units'):return w.Reader(self)
                    reader=ActualReader(self,checker_hash,request,ack)
                    reader.SPOOL=self.spool;reader.PROFILE=self.profile;reader.CONFIG=self.forward;reader.units=self.native_units
                    reader.PROC=root/'proc';native_model.process(reader.PROC,self.volume,self.native_units.pid)
                    return reader
                def compose_run(self,item,*args,**kwargs):
                    super().compose_run(item,*args,**kwargs)
                    if args[0]=='stop':self.producing=False
                    if args[0]=='up':
                        if not self.native_units.active:raise AssertionError('producer-before-reader')
                        self.producing=True
                        if item['phase']=='switching':
                            (self.volume/'alerts/alerts.json').write_bytes(b'OLD1\nTARGET2_AFTER_BACKUP\n')
                            with (self.spool/'wazuh_alerts.00000001').open('ab') as queue:queue.write(b'TARGET2_AFTER_BACKUP\n')
                            native_model.cursor(self.spool,self.volume)
                def quiesce_for_restore(self,item,remove=True,inspect_only=False):
                    if not inspect_only:self.producing=False
                    super().quiesce_for_restore(item,remove,inspect_only=inspect_only)
            central=Central(root);owner='1'*32;w.HostWriter(central.root).claim(owner,'central')
            user=type('NativeUser',(),{'pw_uid':os.geteuid()})()
            group=type('NativeGroup',(),{'gr_gid':os.getegid()})()
            with mock.patch.object(w.pwd,'getpwnam',return_value=user),mock.patch.object(w.grp,'getgrnam',return_value=group):
                with self.assertRaisesRegex(w.Refused,'previous images, data and availability recovered'):
                    w.Central.execute(central,'4.14.9',upgrade=True,owner=owner,reader_ack=True)
            self.assertEqual(central.native_units.events,['stop','start','stop','start'])
            self.assertEqual((central.volume/'alerts/alerts.json').read_bytes(),b'OLD1\n')
            self.assertEqual((central.spool/'wazuh_alerts.00000001').read_bytes(),b'OLD1\nTARGET2_AFTER_BACKUP\n')
            self.assertEqual(len(list((central.spool/'state').iterdir())),1)
            self.assertEqual(json.loads(next((central.spool/'state').iterdir()).read_text())['curr_offs'],len(b'OLD1\n'))
            manifest=json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
            checkpoints=manifest['reader']['checkpoints']
            self.assertEqual(len(checkpoints),2)
            self.assertNotEqual(checkpoints[0]['queue'],checkpoints[1]['queue'])
            self.assertTrue(manifest['reader']['generation']['exposed'])
            self.assertEqual(manifest['outcome']['outcome'],'restored_preexisting_incompatible_baseline')
            self.assertIsNone(central.active())
            w.HostWriter(central.root).release(owner)





class ReaderSourceRecoveryAuthorityTests(unittest.TestCase):
    def test_removed_container_source_requires_real_owned_journal_backup_and_fresh_volume(self):
        import tarfile
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);central,_,native=existing.DiscoveryFilesystemTests().central(root)
            state=central.discover();reader=w.Reader(central)
            source=reader.source(state)
            owner='8'*32;w.HostWriter(central.root).claim(owner,'central',mode='apply')
            item=central.begin(owner,state)
            item['capture']=w.ClosedCapture.take({path:'directory' for path in item['paths']},central.root,sealed=True)
            item['archives']=[]
            for ordinal,path in enumerate(item['paths']):
                archive=Path(item['backup'])/(str(ordinal)+'.tar')
                with tarfile.open(archive,'x') as output:output.add(path,arcname=Path(path).name)
                archive.chmod(0o600)
                item['archives'].append({'path':path,'archive':str(archive),'sha256':w.digest(archive)})
            image=Path(item['backup'])/'images.tar';image.write_bytes(b'explicit synthetic native-image leaf')
            image.chmod(0o600);item['image_archive']={'path':str(image),'sha256':w.digest(image)}
            central.write(item,'recovering')
            original=native.run
            def removed(argv,**kwargs):
                if 'label=com.docker.compose.service=wazuh.manager' in argv:
                    return subprocess.CompletedProcess(argv,0,'','')
                return original(argv,**kwargs)
            with mock.patch.object(native,'run',removed):
                # Real validate_restore_scope, private artifacts and source
                # ownership run; only Docker facts are native substitutes.
                self.assertEqual(reader.source(item),source)
                self.assertEqual(w.HostWriter(central.root).active()['mode'],'apply')
                Path(source).rmdir()  # interrupted delete/recreate recovery
                reader.PROC=root/'empty-proc';reader.PROC.mkdir()
                native_model.proc_root(reader.PROC,Path(source).parent)
                self.assertEqual(reader.source(item),source)
                reader.source_users(item,source,producers=False,reader_fds=False)

                wrong=dict(item,owner='9'*32)
                with self.assertRaisesRegex(w.Refused,'owner or phase'):reader.source(wrong)
                central.write(item,'backed-up')
                with self.assertRaisesRegex(w.Refused,'owner or phase'):reader.source(item)
                central.write(item,'recovering')
                (Path(item['archives'][0]['archive'])).write_bytes(b'corrupt')
                with self.assertRaisesRegex(w.Refused,'checksum'):reader.source(item)
                w.durable_unlink(central.path)
                with self.assertRaisesRegex(w.Refused,'owner or phase'):reader.source(item)


class ReaderPhysicalNamespaceTests(unittest.TestCase):
    def test_projection_patterns_and_readonly_disjoint_resources(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=root/'producer';source.mkdir()
            (source/'alerts').mkdir();(source/'alerts/current.json').write_text('data')
            spool=root/'spool';outside=root/'outside';outside.mkdir()
            layout=w.ScopeLayout.inspect({str(source):'directory'},root/'private',purpose='reader-source')
            # Explicit mount models, not real bind mounts. Full-filesystem bind
            # root=/ projects a different spelling into a protected descendant.
            text=('1 0 8:1 / / rw - ext4 /dev/model rw\n'
                  '2 1 8:1 / '+str(outside)+' ro - ext4 /dev/model ro\n')
            mounts=w.MountTable(text)
            policy=w.ReaderNamespace(source,spool,layout,mounts)
            self.assertTrue(policy.literal(str(source/'alerts/current.json')))
            self.assertTrue(policy.pattern(str(source/'alerts/current.json')))
            self.assertTrue(policy.pattern(str(source/'future'/'*.json')))
            self.assertFalse(policy.pattern(str(root/'unrelated'/'*.json')))
            alias=outside/str(source/'alerts/current.json').lstrip('/')
            self.assertTrue(policy.literal(str(alias)),'whole-filesystem bind descendant must project into source')
            self.assertFalse(policy.literal(str(outside/'unrelated-input')))
            mounts.project(outside/'unrelated-input')  # pure projection supports RO
            with self.assertRaisesRegex(w.Refused,'read-only'):
                mounts.physical(outside/'unrelated-input')
            for value in (str(source)+'/alerts/.',str(root)+'/producer//alerts',
                          'relative/state','$dynamic'):
                with self.assertRaises(w.Refused):policy.pattern(value)
            observed={'schema':2,'authorization':'UNVALIDATED_OBSERVATIONS',
                      'mode_candidate':'never','files':{'trusted':'a'*64},'resources':[
                {'kind':'action','attrs':{'queue.filename':'foreign'},
                 'workdirectory':str(root),'file':'trusted'},
                {'kind':'input','attrs':{'type':'imfile','file':str(root/'wazuh-disjoint'/'*.log')},
                 'workdirectory':str(root),'file':'trusted'}]}
            self.assertEqual(policy.resources(observed)['mode'],'never')
            observed['resources'][0]['attrs']['queue.filename']='../spool/wazuh_alerts'
            with self.assertRaisesRegex(w.Refused,'queue filename'):policy.resources(observed)
            observed['resources']=[{'kind':'ruleset','attrs':{
                'name':'foreign','queue.filename':str(alias)},'workdirectory':None,'file':'trusted'}]
            with self.assertRaisesRegex(w.Refused,'protected physical'):policy.resources(observed)


class ReaderInspectionTests(unittest.TestCase):
    def fixture(self, root, configured=False, enabled=False):
        import runpy
        import types
        helper=runpy.run_path(str(existing.REPO/'playbooks/files/pilot-wazuh-heartbeat'))
        inspect=helper['inspect_reader'];env=inspect.__globals__
        parts=root/'rsyslog.d';parts.mkdir()
        config=root/'rsyslog.conf';owner=parts/'31-pilot-wazuh.conf'
        extra=parts/'90-operator.conf';profile_dir=parts/'pilot-wazuh';profile_dir.mkdir()
        extra.write_text('# unrelated baseline include\n')
        profile=profile_dir/'profile.json'
        docker=root/'docker';source=docker/'volumes/single-node_logs/_data';source.mkdir(parents=True)
        # Actual native-shaped closed pairs, all under one generic producer
        # root whose spelling need not contain "wazuh".
        groups=(('alerts/alerts.json','alerts/2026/Nov/ossec-alerts-04.json'),
                ('alerts/alerts.log','alerts/2026/Nov/ossec-alerts-04.log'),
                ('archives/archives.log','archives/2026/Nov/ossec-archive-04.log'),
                ('firewall/firewall.log','firewall/2026/Nov/ossec-firewall-04.log'))
        for current,dated in groups:
            first,second=source/current,source/dated
            first.parent.mkdir(parents=True,exist_ok=True);second.parent.mkdir(parents=True,exist_ok=True)
            first.write_text('synthetic native record\n');os.link(first,second)
        (source/'internal').symlink_to('alerts/alerts.json')
        config.write_text('$WorkDirectory '+str(root/'shared-parent')+'\n$IncludeConfig '+str(parts/'*.conf')+'\n')
        (root/'shared-parent').mkdir()
        if configured:
            profile.write_text(json.dumps({'enabled':enabled,'transport':'tcp','source':str(source),'heartbeat_interval':0}))
        if enabled:
            owner.write_text(helper['HEADER']+'\n'
                'module(load="imfile" statefile.directory="'+str(root/'spool/state')+'")\n'
                'ruleset(name="pilotWazuhForward") {\n'
                'action(name="wazuh_alerts" type="omfwd" target="siem-log-server" port="514" '
                'queue.filename="wazuh_alerts" queue.spoolDirectory="/var/spool/rsyslog/pilot-wazuh" '
                'queue.type="LinkedList" queue.saveOnShutdown="on" queue.discardSeverity="8" '
                'queue.maxDiskSpace="256m" queue.size="10000")\n}\n'
                'input(type="imfile" File="'+str(source)+'/alerts/alerts.json" ruleset="pilotWazuhForward" '
                'Tag="pilot-wazuh-alert:" Facility="local5" Severity="info" addMetadata="off" '
                'PersistStateInterval="1" freshStartTail="off" reopenOnTruncate="on")\n')
        # Native captures (Ubuntu 24.04, rsyslog 8.2312.0): a rsyslogd that loaded no imfile maps only imklog,
        # imuxsock and lmnet; once it loaded the module its maps also carry the imfile.so lines.
        # Reader.qualify is the production code over these declared native leaves (never a stub).
        # The private engine files are reported root owned by this fixture's own metadata leaf (below).
        engine=native_model.Rsyslog(root).enter(self,root_uid=0);self.engine=engine
        (root/'proc/42').mkdir(parents=True)
        maps=root/'proc/42/maps';maps.write_text(engine.maps(imfile=enabled))
        # When rsyslog.service last became active. None: after every file the apply wrote (nothing is stale);
        # a test sets an epoch to model a rsyslogd started BEFORE the profile/includes were written, which is
        # what an ordinary apply leaves on a host that does not forward (it restarts rsyslog only to forward).
        self.clock={'started':None}
        def started():
            if self.clock['started'] is not None:return self.clock['started']
            return max(Path(name).stat().st_mtime for name in (config,extra,profile,owner) if Path(name).exists())+10
        argv=root/'cmdline';argv.write_bytes(b'/usr/sbin/rsyslogd\0-n\0-iNONE\0')
        checker=root/'checker';checker.write_bytes((existing.REPO/'playbooks/files/pilot-wazuh-heartbeat').read_bytes());checker.chmod(0o700)
        real_path=Path
        def path(value,*parts):
            name=str(real_path(value,*parts))
            return {'/etc/rsyslog.conf':config,'/proc/42/maps':maps,
                    '/proc/42/cmdline':argv}.get(name,real_path(value,*parts))
        calls=[]
        def native(command,**kwargs):
            calls.append(command)
            if command[:2]==['systemctl','show']:
                # `systemctl show --timestamp=us -p ActiveEnterTimestamp --value`: "Tue 2026-11-10 09:37:25.703371 UTC".
                text=(datetime.datetime.fromtimestamp(started(),datetime.timezone.utc).strftime('%a %Y-%m-%d %H:%M:%S.%f UTC')+'\n'
                      if 'ActiveEnterTimestamp' in command else '42\n')
            elif command[0]=='date':
                # `date -d <that text> +%s.%N`, converted from the text it was given.
                when=datetime.datetime.strptime(command[2].removesuffix(' UTC'),'%a %Y-%m-%d %H:%M:%S.%f')
                text='%.9f\n'%when.replace(tzinfo=datetime.timezone.utc).timestamp()
            elif command[:2]==['rsyslogd','-N1']:text=''
            else:raise AssertionError('undeclared native call '+repr(command))
            return subprocess.CompletedProcess(command,0,text,'')
        original_stat=Path.stat;original_lstat=Path.lstat
        def trusted(read):
            def metadata(filename,*args,**kwargs):
                info=read(filename,*args,**kwargs)
                # Only native control-code/config ownership is synthesized.
                # Private journals and daemon data retain actual inode metadata.
                if any(Path(filename)==area or area in Path(filename).parents
                       for area in (root/'private',root/'spool',docker)):
                    return info
                attributes={key:getattr(info,key) for key in dir(info) if key.startswith('st_')}
                attributes['st_uid']=0;attributes['st_mode']=info.st_mode & ~0o022
                return types.SimpleNamespace(**attributes)
            return metadata
        trusted_metadata=trusted(original_stat)
        env['OWNER']=owner;env['pathlib']=types.SimpleNamespace(Path=path,PurePath=__import__('pathlib').PurePath)
        # The helper's owned-action profile hard-codes the default spool path in the
        # rendered config text; the coordinator canonicalizes every path a config names.
        # Model that default host tree (the path and its ancestors) as absent instead of probing the real host.
        self.enterContext(hermetic.absent('/var/spool/rsyslog'))
        self.enterContext(mock.patch.object(Path,'stat',trusted_metadata))
        # lstat reads the same native leaf on every supported interpreter (before 3.13 Path.lstat calls stat).
        self.enterContext(mock.patch.object(Path,'lstat',trusted(original_lstat)))
        self.enterContext(mock.patch.object(env['subprocess'],'run',native))
        state={'paths':[str(source)],'images':{},'docker_root':str(docker)}
        # (command, env) of every coordinator command: the environment the Runner was asked to add.
        self.envs=envs=[]
        class Native:
            def run(self,command,**kwargs):
                calls.append(command);envs.append((command,kwargs.get('env')))
                if engine.run(command) is not None:return engine.run(command)
                if command[:3]==['docker','ps','-aq']:text='c'*64+'\n'
                elif command[:2]==['docker','info']:text=str(docker)+'\n'
                elif command==['/usr/local/libexec/pilot-wazuh-delivery','local']:text='native leaf'
                else:raise AssertionError('undeclared coordinator command '+repr(command))
                return subprocess.CompletedProcess(command,0,text,'')
            def json(self,command,**kwargs):
                calls.append(command);envs.append((command,kwargs.get('env')))
                if str(command[0])==str(checker):
                    return inspect(cold='--cold' in command)
                if command[:2]==['docker','inspect']:
                    return [{'Config':{'Labels':{'com.docker.compose.project':'single-node',
                                                  'com.docker.compose.service':'wazuh.manager'}},
                             'Mounts':[{'Destination':'/var/ossec/logs','Type':'volume',
                                        'Name':'single-node_logs','Source':str(source)}]}]
                if command[:3]==['docker','volume','inspect']:
                    return [{'Driver':'local','Options':{},'Labels':{'com.docker.compose.project':'single-node'},
                             'Mountpoint':str(source)}]
                raise AssertionError('undeclared native JSON command '+repr(command))
        central=w.Central(root=root/'private',runner=Native())
        central.discover=lambda:state  # native Compose/health leaf only
        reader=w.Reader(central,checker_hash=w.digest(checker),ack=True)
        reader.CHECKER=checker;reader.PROFILE=profile;reader.CONFIG=owner;reader.SPOOL=root/'spool'
        reader.source_users=lambda *args,**kwargs:None  # native FD leaf
        reader.fds=lambda *args,**kwargs:[]              # native FD leaf
        reader.PROC=root/'proc'
        reader.verify_tools=lambda:None
        reader.units.admit=lambda **kwargs:{'units':'native-policy-leaf'}
        # This class tests actual inspector/layout call chain, not native cursor.
        reader.cursor=lambda *args,**kwargs:{'declared_native_cursor_leaf':True,'groups':{'explicit':{'complete':True}}}
        if enabled:
            reader.SPOOL.mkdir(mode=0o700);(reader.SPOOL/'state').mkdir(mode=0o700)
            self.enterContext(mock.patch.object(w.pwd,'getpwnam',return_value=type('U',(),{'pw_uid':os.geteuid()})()))
            self.enterContext(mock.patch.object(w.grp,'getgrnam',return_value=type('G',(),{'gr_gid':os.getegid()})()))
        return reader,state,inspect,extra,profile,owner,source,argv,calls

    def test_actual_inspect_admit_accepts_native_closed_pairs_append_and_internal_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);reader,state,inspect,extra,profile,owner,source,argv,calls=self.fixture(root,True,True)
            raw=inspect()
            self.assertNotIn('mode',raw,'standalone facts cannot authorize absence/custody')
            self.assertEqual(raw['authorization'],'UNVALIDATED_OBSERVATIONS')
            before={str(path):w.digest(path) for path in (owner,profile)}
            original=w.ClosedCapture.attrs
            appended=[]
            def append_during_walk(path):
                if Path(path)==source/'alerts/alerts.json' and not appended:
                    with Path(path).open('a') as stream:stream.write('live append\n')
                    appended.append(True)
                return original(path)
            with mock.patch.object(w.ClosedCapture,'attrs',append_during_walk):
                self.assertEqual(reader.admit(state)['mode'],'enabled')
            self.assertTrue(appended)
            extra.write_text('action(type="omfwd" queue.filename="foreign" queue.spoolDirectory="'+str(reader.SPOOL)+'")\n')
            with self.assertRaisesRegex(w.Refused,'protected physical'):reader.admit(state)
            extra.write_text('action(type="omfwd" queue.filename="wazuh-named-disjoint")\n')
            self.assertEqual(reader.admit(state)['mode'],'enabled')
            self.assertEqual(before,{str(path):w.digest(Path(path)) for path in before})
            os.link(source/'alerts/alerts.json',root/'external-third')
            with self.assertRaisesRegex(w.Refused,'alias'):
                reader.admit(state)
            (root/'external-third').unlink()
            (source/'external').symlink_to(root/'outside')
            with self.assertRaisesRegex(w.Refused,'capture'):
                reader.admit(state)


    def test_pinned_helpers_are_started_under_utc_and_nothing_else_is(self):
        # kjelly/pilot#534. The pinned pilot-wazuh-heartbeat and pilot-wazuh-delivery read when rsyslog started
        # from `systemctl show` and `date -d` in the zone they run in; with uutils date a zone abbreviation
        # (CST in Asia/Taipei) is read as US Central and a config newer than rsyslog is judged loaded. Their
        # bytes are pinned, so the coordinator starts them with TZ=UTC. Only them: every other native
        # command keeps the caller's environment.
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);reader,state,inspect,extra,profile,owner,source,argv,calls=self.fixture(root,True,True)
            reader.observe()
            reader.observe(loaded=False)
            reader.local('selected local C11')
            reader.admit(state)
            observed=[env for command,env in self.envs if str(command[0])==str(reader.CHECKER)]
            self.assertEqual(observed,[w.PINNED_HELPER_ENV]*len(observed))
            self.assertGreaterEqual(len(observed),3,'observe(), observe(loaded=False) and admit() each run the inspector')
            local=[env for command,env in self.envs if command==['/usr/local/libexec/pilot-wazuh-delivery','local']]
            self.assertTrue(local,'Reader.local ran the delivery helper');self.assertEqual(local,[w.PINNED_HELPER_ENV]*len(local))
            others=[(command,env) for command,env in self.envs
                    if str(command[0])!=str(reader.CHECKER) and command!=['/usr/local/libexec/pilot-wazuh-delivery','local']]
            self.assertTrue(others,'the fixture ran other native commands (docker, rsyslogd): they must be unchanged')
            self.assertEqual([(command,env) for command,env in others if env is not None],[])

    # --- Issue #244 native run 19cfe69b, defect D4: a fresh standalone manager whose ordinary apply recorded
    # the (never-configured or disabled) reader state without restarting rsyslog has a profile/include newer
    # than the running rsyslogd. The helper refused it as "not loaded", so the version transaction could not
    # even be admitted (`inspect effective owned reader baseline rc=1`). The helper is called directly: main()
    # masks its message.
    def stale(self,root,configured,enabled,imfile=None,newer=True):
        reader,state,inspect,extra,profile,owner,source,argv,calls=self.fixture(root,configured,enabled)
        # imfile=None keeps the fixture's default (an enabled reader's rsyslogd has loaded imfile). An explicit
        # value states what the running rsyslogd mapped, so an enabled reader whose rsyslogd never loaded imfile
        # (imfile=False) is really modeled and not silently given the enabled default mapping.
        if imfile is not None:(root/'proc/42/maps').write_text(self.engine.maps(imfile=imfile))
        if newer:
            files=[extra]+([profile] if configured else [])
            self.clock['started']=min(Path(name).stat().st_mtime for name in files)-60
        return reader,state,inspect

    def test_inspector_trusts_the_live_rsyslogd_for_unloaded_modes_and_still_requires_loaded_readers_to_be_current(self):
        refused='reader profile/include changes are not loaded'
        # (configured, enabled, imfile mapped by the running rsyslogd, files newer than rsyslog) -> mode or refusal
        for configured,enabled,imfile,newer,want in (
                (False,False,False,True,'never'),      # never configured, unrelated operator include edited after start
                (True,False,False,True,'disabled'),    # disabled by an ordinary apply that did not restart rsyslog
                (False,False,True,True,refused),       # an imfile input IS loaded (operator's own): staleness matters
                (True,False,True,True,refused),
                (True,True,False,True,refused),        # an enabled reader must have loaded its configuration
                (True,True,True,True,refused),
                (False,False,False,False,'never'),     # controls: nothing newer than the running rsyslogd
                (True,False,False,False,'disabled'),
                (True,True,True,False,'enabled')):
            with self.subTest(configured=configured,enabled=enabled,imfile=imfile,newer=newer),tempfile.TemporaryDirectory() as temporary:
                reader,state,inspect=self.stale(Path(temporary),configured,enabled,imfile,newer)
                if want==refused:
                    with self.assertRaisesRegex(ValueError,refused):inspect()
                else:
                    self.assertEqual(inspect()['mode_candidate'],want)
                # A cold inspection never judged freshness, so it is unchanged by the model's clock.
                if configured or not enabled:self.assertIn(inspect(cold=True)['mode_candidate'],('never','disabled','enabled'))

    def converged(self,configured,enabled,retained):
        """Postcondition closure for the reader side. A state the ordinary apply converges to ({never, disabled
        fresh, disabled with the retained cursor/queue of a once-enabled reader, enabled}) is admitted by the REAL
        helper + REAL qualify, then crosses a cold and a loaded boundary with the same predicate. Only the
        unloaded modes have rsyslog older than their files (an enabled reader is restarted by the apply)."""
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            reader,state,inspect=self.stale(root,configured,enabled,newer=not enabled)
            self.enterContext(mock.patch.object(w.pwd,'getpwnam',return_value=type('U',(),{'pw_uid':os.geteuid()})()))
            self.enterContext(mock.patch.object(w.grp,'getgrnam',return_value=type('G',(),{'gr_gid':os.getegid()})()))
            if retained and not enabled:
                reader.SPOOL.mkdir(mode=0o700);(reader.SPOOL/'state').mkdir(mode=0o700)
                (reader.SPOOL/'state'/'native-offset').write_text('old offset');(reader.SPOOL/'wazuh_alerts.00000001').write_text('retained')
            reader.units.boundary=lambda proof:None  # immutable native policy leaf, covered by the unit tests
            central=reader.t;central.reader=reader
            state['reader']=reader.admit(state)
            self.assertEqual(state['reader']['mode'],'enabled' if enabled else ('disabled' if configured else 'never'))
            if configured and not enabled and retained:
                self.assertEqual(state['reader']['engine']['sha256'],w.digest(self.engine.engine))
            owner='1'*32;w.HostWriter(central.root).claim(owner,'central')
            item=central.begin(owner,state)
            reader.boundary(item)
            if not enabled:reader.boundary(item,running=True)
            central.finish(item,'recovered');w.HostWriter(central.root).release(owner)

    def test_converged_never_configured_state_is_admitted_and_crosses_every_boundary(self):
        self.converged(False,False,False)

    def test_converged_disabled_fresh_state_is_admitted_and_crosses_every_boundary(self):
        self.converged(True,False,False)

    def test_converged_disabled_state_with_retained_cursor_is_admitted_and_crosses_every_boundary(self):
        self.converged(True,False,True)

    def test_converged_enabled_state_is_admitted_and_crosses_every_boundary(self):
        self.converged(True,True,True)

    def test_pending_receipt_refreshes_actual_source_and_pinned_observer(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);reader,state,inspect,extra,profile,owner_config,source,argv,calls=self.fixture(root,True,False)
            spool=reader.SPOOL;spool.mkdir(mode=0o700);(spool/'state').mkdir(mode=0o700)
            self.enterContext(mock.patch.object(w.Reader,'SPOOL',spool))
            self.enterContext(mock.patch.object(w.Reader,'PROFILE',profile))
            self.enterContext(mock.patch.object(w.Reader,'CHECKER',reader.CHECKER))

            (spool/'state'/'native-offset').write_text('old offset')
            (spool/'wazuh_alerts.00000001').write_text('retained')
            central=reader.t;central.reader=reader
            user=type('NativeUser',(),{'pw_uid':os.geteuid()})()
            group=type('NativeGroup',(),{'gr_gid':os.getegid()})()
            owner='1'*32;w.HostWriter(central.root).claim(owner,'central')
            with mock.patch.object(w.pwd,'getpwnam',return_value=user),mock.patch.object(w.grp,'getgrnam',return_value=group):
                state['reader']=reader.admit(state)
            item=central.begin(owner,state)
            # Declared native producer-stop leaf; persistent custody phases,
            # journals, queues, cursor renames and proofs remain production.
            reader.write(item,'producer-stop-intent');reader.write(item,'producers-stopped')
            reader.pause(item)
            item['reader']['data_epoch']='2'*32;reader.retire_cursor(item);reader.final(item)
            central.finish(item,'recovered');w.HostWriter(central.root).release(owner)
            owner='3'*32;w.HostWriter(central.root).claim(owner,'central')
            receipt=w.ReplayReceipt(central);before=receipt.path.read_bytes()
            real_json=central.r.json
            def wrong_volume(command,**kwargs):
                value=real_json(command,**kwargs)
                if command[:3]==['docker','volume','inspect']:
                    value[0]['Mountpoint']=str(root/'foreign-volume')
                return value
            with mock.patch.object(w.Reader,'CHECKER',reader.CHECKER),mock.patch.object(w.Reader,'PROFILE',profile),mock.patch.object(w.Reader,'SPOOL',spool):
                with mock.patch.object(central.r,'json',wrong_volume):
                    with self.assertRaisesRegex(w.Refused,'current owned selected volume'):
                        receipt.operation(owner,'4'*32,'admit',ack=True)
                self.assertEqual(receipt.path.read_bytes(),before)
                self.assertEqual(list(central.root.glob('reader-replay-ack-*')),[])
                real_stat=Path.stat
                def unsafe_parent(path,*args,**kwargs):
                    info=real_stat(path,*args,**kwargs)
                    if Path(path)==profile.parent:
                        import types
                        fields={key:getattr(info,key) for key in dir(info) if key.startswith('st_')}
                        fields['st_mode'] |= 0o022
                        return types.SimpleNamespace(**fields)
                    return info
                with mock.patch.object(Path,'stat',unsafe_parent):
                    with self.assertRaisesRegex(ValueError,'profile ancestors'):
                        receipt.operation(owner,'4'*32,'admit',ack=True)

                receipt.operation(owner,'4'*32,'admit',ack=True)
                self.assertFalse(receipt.inspect()['ever_exposed'])

    def test_actual_inspect_admit_covers_literals_empty_globs_contexts_and_disjoint_names(self):
        for configured in (False,True):
            with self.subTest(configured=configured),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);reader,state,inspect,extra,profile,owner,source,argv,calls=self.fixture(root,configured,False)
                expected='disabled' if configured else 'never'
                unrelated=root/'wazuh-named-disjoint.log';unrelated.write_text('unrelated')
                extra.write_text('module(load="imfile")\ninput(type="imfile" File="'+str(unrelated)+'")\n'
                                 'ruleset(name="foreign" queue.filename="other") {\n'
                                 'action(type="omfwd" queue.filename="foreign")\n}\n'
                                 '$ActionQueueFileName old-foreign\n')
                self.assertEqual(reader.admit(state)['mode'],expected)
                secret='UNRELATED_CREDENTIAL_SENTINEL'
                extra.write_text('action(type="omfwd" target="127.0.0.1" password="'+secret+'" queue.filename="foreign")\n')
                self.assertNotIn(secret,json.dumps(inspect()))
                for selector in (str(source/'alerts/alerts.json'),str(source/'future'/'*.json')):
                    extra.write_text('module(load="imfile")\ninput(type="imfile" File="'+selector+'")\n')
                    with self.assertRaisesRegex(w.Refused,'protected physical'):
                        reader.admit(state)
                for text in (
                    'module(load="imfile" statefile.directory="'+str(reader.SPOOL)+'/state/.")\n',
                    'global(workDirectory="'+str(reader.SPOOL)+'")\naction(type="omfwd" queue.filename="foreign")\n',
                    'ruleset(name="foreign" queue.spoolDirectory="'+str(reader.SPOOL)+'" queue.filename="foreign") {}\n',
                    'action(type="omfwd" queue.filename="../spool/foreign")\n',
                    'input(type="imfile" File="$dynamic")\n',
                    'main_queue(queue.type="Disk")\n',
                    '$MainMsgQueueSaveOnShutdown on\n',

                ):
                    extra.write_text(text)
                    with self.assertRaises((w.Refused,ValueError)):reader.admit(state)
                original_config=(root/'rsyslog.conf').read_text()
                (root/'rsyslog.conf').write_text('$WorkDirectory '+str(reader.SPOOL)+'\n$IncludeConfig '+str(root/'rsyslog.d'/'*.conf')+'\n')
                extra.write_text('ruleset(name="foreign" queue.filename="persisted") {}\n')
                with self.assertRaisesRegex(w.Refused,'protected physical'):reader.admit(state)
                (root/'rsyslog.conf').write_text(original_config)
                extra.write_text('$ModLoad imfile\n$InputFileName '+str(unrelated)+'\n$InputRunFileMonitor\n')
                with self.assertRaisesRegex(ValueError,'legacy imfile'):reader.admit(state)
                extra.write_text('# valid disjoint include\n')
                os.link(root/'rsyslog.conf',root/'external-config-alias')
                with self.assertRaisesRegex(ValueError,'unsafe reader configuration'):
                    reader.admit(state)


class SourceProcessClosureTests(unittest.TestCase):
    def test_unknown_source_fds_and_other_readers_refuse_without_stopping_unrelated_daemon(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=root/'source';(source/'alerts').mkdir(parents=True);data=source/'alerts/alerts.json';data.write_text('old data')
            proc=root/'proc';proc.mkdir()
            def process(pid,exe,cgroup='',opened=False):
                return native_model.process(proc,source,pid,exe,opened,cgroup)
            canonical=process(101,'/usr/sbin/rsyslogd',opened=True)
            central=Journal(root/'private');reader=w.Reader(central);reader.PROC=proc
            state={'images':{'wazuh.manager':{'container':'a'*64}}}
            reader.source_users(state,source,101)
            with self.assertRaisesRegex(w.Refused,'unowned process'):
                reader.source_users(state,source,101,reader_fds=False)
            (canonical/'fd/5').unlink()
            # Never/disabled does not stop or reject unrelated canonical
            # syslog merely because it owns the shared activation socket.
            reader.source_users(state,source,101,reader_fds=False)
            other=process(102,'/usr/bin/tail',opened=True)
            with self.assertRaisesRegex(w.Refused,'unowned process'):
                reader.source_users(state,source,101)
            (other/'fd/5').unlink();(other/'exe').unlink();(other/'exe').symlink_to('/usr/sbin/rsyslogd')
            with self.assertRaisesRegex(w.Refused,'additional native reader'):
                reader.source_users(state,source,101)
            (other/'exe').unlink();(other/'exe').symlink_to('/usr/bin/tail')
            owned=process(103,'/var/ossec/bin/wazuh-analysisd',
                          '0::/system.slice/docker-'+'a'*64+'.scope\n',opened=True)
            reader.source_users(state,source,101,producers=True)
            (owned/'cgroup').write_text('0::/system.slice/docker-'+'a'*64+'.scope-foreign\n')
            with self.assertRaisesRegex(w.Refused,'unowned process'):
                reader.source_users(state,source,101,producers=True)
            (owned/'cgroup').write_text('0::/system.slice/docker-'+'a'*64+'.scope\n')
            with self.assertRaisesRegex(w.Refused,'unowned process'):
                reader.source_users(state,source,101,producers=False)
            self.assertEqual(data.read_text(),'old data')

class FdProcHarness(unittest.TestCase):
    """A synthetic /proc whose FD table is driven from outside, shared by FdTableSettlingTests (kjelly/pilot#326) and
    FdBoundTests (kjelly/pilot#589): the helpers below are the ones the first of them documents."""
    PREFIX = 'source FD set changed during bounded classification'
    ROUNDS = 6                                  # the bound, spelled here so a behavior failure is not an AttributeError
    SCHEDULE = [0.05, 0.1, 0.2, 0.4, 0.8]       # 0.05 doubled between the six rounds: 1.55 s in all
    STATE = {'images': {'wazuh.manager': {'container': 'a' * 64}}}

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.worlds = 0

    def world(self):
        """A fresh source and proc (one per case: the rounds mutate the proc)."""
        self.worlds += 1
        root = self.base / ('world%d' % self.worlds)
        source = root / 'source'
        (source / 'alerts').mkdir(parents=True)
        (source / 'alerts/alerts.json').write_text('old data')
        proc = root / 'proc'
        proc.mkdir()
        return types.SimpleNamespace(root=root, source=source, proc=proc)

    @staticmethod
    def capability(world):
        return w.ReaderSource(world.source, world.root / 'private', world.proc)

    @staticmethod
    def host(world, pid, exe='/usr/bin/tail', comm=None):
        """A modeled process holding the source in fd 5."""
        return native_model.process(world.proc, world.source, pid, exe, comm=comm)

    @staticmethod
    def reader(world):
        reader = w.Reader(Journal(world.root / 'private'))
        reader.PROC = world.proc
        return reader

    @staticmethod
    def appear(folder, *numbers):
        """Entries that are not regular files (a directory stands for a socket, a pipe, an anonymous inode): they change the table
        and can never alias the source, which is what ordinary churn of an unrelated process is made of (kjelly/pilot#604)."""
        for number in numbers: (folder / 'fd' / str(number)).mkdir()

    @staticmethod
    def quiet(world, pid, exe='/usr/bin/tail'):
        """A modeled process that holds NO source descriptor (the harness's host() gives it the source in fd 5)."""
        return native_model.process(world.proc, world.source, pid, exe, opened=False)

    @staticmethod
    def table(world, *rows):
        """The text of a process's mountinfo: one ``(id, root, point)`` row each, all on the device of the source."""
        device = world.source.stat().st_dev
        return ''.join('%s 0 %d:%d %s %s rw - ext4 fixture rw\n' % (mount, os.major(device), os.minor(device), root, point)
                       for mount, root, point in rows)

    @staticmethod
    def links(folder, target, numbers, mount='1', flags='0100000'):
        """Descriptors ``numbers`` of the modeled process, each open on ``target`` (fdinfo says what the kernel would)."""
        inode = Path(target).stat().st_ino
        for number in numbers:
            (folder / 'fd' / str(number)).symlink_to(target)
            (folder / 'fdinfo' / str(number)).write_text('pos:\t0\nflags:\t%s\nmnt_id:\t%s\nino:\t%d\n' % (flags, mount, inode))

    @staticmethod
    def unrelated(world):
        path = world.root / 'unrelated'
        path.write_text('not the source')
        return path

    # What an unrelated process holds that can NOT alias the source (kjelly/pilot#604), as the synthetic /proc models it.
    QUIET = ('a directory entry', 'a pipe', 'a device node', 'a regular file of another filesystem',
             'an unrelated file of the same filesystem')

    def entry(self, world, folder, kind, number):
        """Descriptor ``number`` of the modeled process, open on something of ``kind`` (one of QUIET)."""
        if kind == 'a directory entry': self.appear(folder, number)
        elif kind == 'a pipe':
            fifo = world.root / 'pipe'
            if not fifo.exists(): os.mkfifo(fifo)
            (folder / 'fd' / str(number)).symlink_to(fifo)
        elif kind == 'a device node': (folder / 'fd' / str(number)).symlink_to('/dev/null')
        elif kind == 'a regular file of another filesystem':
            self.assertNotEqual(Path('/proc/version').stat().st_dev, world.source.stat().st_dev)
            self.links(folder, Path('/proc/version'), [number], mount='99')
        else: self.links(folder, self.unrelated(world), [number])

    @classmethod
    def related(cls, world, folder, *numbers):
        """Descriptors ``numbers`` open on the source's current input: what a round settles on (it can alias the source)."""
        cls.links(folder, world.source / 'alerts/alerts.json', numbers)

    @staticmethod
    def close(folder, *numbers):
        """Descriptors ``numbers`` of the modeled process are closed, whatever they were."""
        for number in numbers:
            for name in ('fd', 'fdinfo'):
                path = folder / name / str(number)
                if path.is_dir() and not path.is_symlink(): path.rmdir()
                elif path.is_symlink() or path.exists(): path.unlink()

    @classmethod
    def reopen(cls, folder, number, target, **kwargs):
        """Descriptor ``number`` is closed and the same number is open on ``target`` (the kernel hands back the lowest free one)."""
        cls.close(folder, number)
        cls.links(folder, target, [number], **kwargs)

    def vanishing(self, folder, pid, limit=None):
        """Descriptor 40+n, listed at the start of round n, is closed just before it is classified in pass 1 (rounds up to ``limit``).
        It is gone before its first stat, so nothing is known of it: kjelly/pilot#604 ignores it, as it ignores a descriptor whose
        whole life is inside one pass. A descriptor that can alias the source and vanishes later is ``vanishing_midway``."""
        def hook(who, round, number):
            if who == pid and number == str(40 + round) and self.phase == 1 and (limit is None or round <= limit):
                self.close(folder, number)
        return hook

    def vanishing_midway(self, folder, pid, limit=None):
        """The hook of ``driven(during_descriptor=...)``: descriptor 40+n, listed at the start of round n, is closed after its first
        stat and before its fdinfo is read, in pass 1 (rounds up to ``limit``): the kernel answers ENOENT for a descriptor whose
        identity is known."""
        def hook(who, round, number):
            if who == pid and number == str(40 + round) and self.phase == 1 and (limit is None or round <= limit):
                self.close(folder, number)
        return hook

    @contextlib.contextmanager
    def driven(self, after_classification=None, before_descriptor=None, after_identity=None, during_descriptor=None):
        """The table is driven from outside: ``after_classification`` and ``after_identity`` run once per round (between pass 1 and
        the second listing), ``before_descriptor`` before a descriptor is classified and ``during_descriptor`` after its first stat,
        just before its fdinfo is read. Each is called with (pid, round[, number])."""
        calls, sleeps, rounds = {}, [], {}
        process, descriptor = w.ReaderSource.process, w.ReaderSource.descriptor
        read_text = w.Path.read_text
        self.phase = 1                       # which pass of its round the scan is in: 1 until the identity check, 2 after it
        def identity(capability, pid):
            calls[pid] = calls.get(pid, 0) + 1
            if after_classification and calls[pid] > 1:
                after_classification(pid, calls[pid] - 1)
            value = process(capability, pid)
            self.phase = 2
            if after_identity and calls[pid] > 1:
                after_identity(pid, calls[pid] - 1)
            return value
        def classify(capability, pid, number, *args, **kwargs):
            if rounds.get(pid) is not kwargs.get('cycle'):        # a new FdRound: a new round, and pass 1 of it
                rounds[pid] = kwargs.get('cycle'); self.phase = 1
            if before_descriptor: before_descriptor(pid, calls.get(pid, 0), number)
            return descriptor(capability, pid, number, *args, **kwargs)
        def read(path, *args, **kwargs):
            if during_descriptor and path.parent.name == 'fdinfo' and path.parent.parent.name.isdecimal():
                during_descriptor(int(path.parent.parent.name), calls.get(int(path.parent.parent.name), 0), path.name)
            return read_text(path, *args, **kwargs)
        with (mock.patch.object(w.ReaderSource, 'process', identity),
              mock.patch.object(w.ReaderSource, 'descriptor', classify),
              mock.patch.object(w.Path, 'read_text', read),
              mock.patch.object(w.time, 'sleep', side_effect=sleeps.append)):
            yield types.SimpleNamespace(sleeps=sleeps, rounds=lambda pid: calls.get(pid, 0) - 1)

    def assertSleeps(self, run, expected):
        self.assertEqual([round(value, 6) for value in run.sleeps], expected)

    @contextlib.contextmanager
    def reading(self, pid):
        """The reads of /proc/<pid>/mountinfo made while the block runs (not the capability's own /proc/self/mountinfo)."""
        reads, real = [], w.Path.read_text
        def counted(path, *args, **kwargs):
            if path.name == 'mountinfo' and path.parent.name == str(pid): reads.append(1)
            return real(path, *args, **kwargs)
        with mock.patch.object(w.Path, 'read_text', counted):
            yield reads

    def consumers(self):
        """The two patterns that take a typed coordinator refusal off the controller's output, from their own source."""
        playbook = (existing.REPO / 'playbooks/apply/wazuh-manager-apply.yml').read_text()
        error_pattern, = {value for value in re.findall(r"regex_search\('([^']+)'\)", playbook) if value.startswith('(?<="error"')}
        hotfix = (existing.REPO / 'internal/hotfix/wazuh_manager_upgrade.go').read_text()
        return error_pattern, re.search(r'coordinatorRefusal = regexp\.MustCompile\(`([^`]+)`\)', hotfix).group(1)

    @staticmethod
    def persistent(text, pid, number, comm='tail', exe='/usr/bin/tail'):
        """A refusal of one descriptor that is the same file on every read (kjelly/pilot#604): the text, then the process and the fd."""
        return '%s: pid=%s comm=[%s] exe=[%s] fd=%s' % (text, pid, comm, exe, number)

    def expected(self, pid, comm, exe, fds, total):
        return ('%s: pid=%s comm=[%s] exe=[%s] rounds=%d fds=%s total=%d'
                % (self.PREFIX, pid, comm, exe, self.ROUNDS, fds, total))


class FdTableSettlingTests(FdProcHarness):
    """kjelly/pilot#326, #604: a live process's FD table is classified in bounded, backed-off rounds; a table whose DESCRIPTORS THAT
    CAN ALIAS THE SOURCE do not settle is refused with the process named, and one of them that vanishes from a live process is a
    changed round, not an absence. What an unrelated descriptor does (a socket or pipe that comes and goes, a file of another
    filesystem, a number that is closed and reused for another unrelated file) is never a change (kjelly/pilot#604).

    The table is driven from outside, one step per classification round. ReaderSource.fds() takes the process identity once and
    then once per round (after pass 1 of that round's classification, before its second listing): the n-th call after the first is
    that moment of round n. A descriptor that can alias the source is a symlink to the source's current input with the fdinfo the
    kernel would show (``related``); `descriptor` classifies one FD, so a slot removed just before it raises the FileNotFoundError
    the kernel raises for a closed one. A directory entry (``appear``) stands for the sockets and pipes of a real process: it
    changes the table without being able to alias the source. The clock is stopped (time.sleep records its argument). This is a
    synthetic /proc, so it proves the classification and refusal logic; the real /proc is exercised in wazuh_reader_logical_test.py.
    """
    # AC1: settling

    def test_a_quiet_table_is_classified_in_one_round_without_waiting(self):
        world = self.world()
        self.host(world, 202)
        with self.driven() as run:
            records = self.capability(world).fds(202)
        self.assertEqual(len(records), 1)
        self.assertEqual(run.rounds(202), 1)
        self.assertSleeps(run, [])

    def test_a_table_that_settles_within_the_bound_is_accepted_with_the_quiet_result(self):
        for changed in range(self.ROUNDS):
            with self.subTest(changed_rounds=changed):
                world = self.world()
                folder = self.host(world, 202)
                capability = self.capability(world)
                quiet = capability.fds(202)
                self.assertEqual(len(quiet), 1)
                def churn(pid, round):
                    if round <= changed: self.related(world, folder, 100 + round)
                with self.driven(after_classification=churn) as run:
                    records = capability.fds(202)
                self.assertEqual(sorted(record['fd'] for record in records),
                                 sorted(['5'] + [str(100 + round) for round in range(1, changed + 1)]),
                                 'a settled table holds the descriptors that settled')
                self.assertEqual([record for record in records if record['fd'] == '5'], quiet,
                                 'and classifies each exactly as a quiet table does')
                self.assertEqual(run.rounds(202), changed + 1)
                self.assertSleeps(run, self.SCHEDULE[:changed])

    def test_a_removal_or_a_swap_is_a_change_as_well(self):
        world = self.world()
        folder = self.host(world, 202)
        self.related(world, folder, 70, 71)
        capability = self.capability(world)
        self.assertEqual({record['fd'] for record in capability.fds(202)}, {'5', '70', '71'})
        def churn(pid, round):
            if round == 1: self.close(folder, 70)                                          # one descriptor fewer
            elif round == 2:
                self.close(folder, 71); self.related(world, folder, 72)                    # same count, another number
        with self.driven(after_classification=churn) as run:
            records = capability.fds(202)
        self.assertEqual({record['fd'] for record in records}, {'5', '72'})
        self.assertEqual(run.rounds(202), 3)
        self.assertSleeps(run, self.SCHEDULE[:2])

    def test_a_related_descriptor_that_is_replaced_by_another_inode_or_other_flags_is_a_change(self):
        # Same number, same listing: what differs is which file it is, how it is open or on which mount (kjelly/pilot#604: the
        # records of the two passes are compared, as the two listings were, and a number that kept its name is not the same thing).
        for what in ('another source file', 'other flags', 'another mount'):
            with self.subTest(what=what):
                world = self.world()
                folder = self.host(world, 202)
                other = world.source / 'alerts/other.json'
                other.write_text('another file of the source')
                capability = self.capability(world)         # built after `other` exists: it is in a closed group of its own
                (folder / 'mountinfo').write_text((folder / 'mountinfo').read_text() + self.table(world, ('7', '/', '/')))
                self.related(world, folder, 70)
                def churn(pid, round):
                    if round != 1: return
                    self.close(folder, 70)
                    if what == 'another source file': self.links(folder, other, [70])
                    elif what == 'other flags': self.links(folder, world.source / 'alerts/alerts.json', [70], flags='0100002')
                    else: self.links(folder, world.source / 'alerts/alerts.json', [70], mount='7')
                with self.driven(after_classification=churn) as run:
                    records = capability.fds(202, reader=False)
                self.assertEqual(sorted(record['fd'] for record in records), ['5', '70'])
                self.assertEqual(run.rounds(202), 2, 'the replaced descriptor made round 1 a changed round')
                self.assertSleeps(run, self.SCHEDULE[:1])

    def test_a_related_descriptor_that_became_unrelated_is_a_change_and_its_stale_record_is_not_returned(self):
        # ReaderSource.differences, the record -> quiet case: the number is in both listings and was a record in pass 1, and in pass 2
        # it is a file that cannot alias the source (a pipe, a device node, ...). That is a changed round, so the record of pass 1 is
        # not the answer: the round is done again and the settled one holds no record. (Control: an unrelated number that comes and
        # goes is not a change, test_unrelated_churn_of_every_kind_is_accepted_in_one_round_without_waiting.)
        for kind in self.QUIET:
            with self.subTest(became=kind):
                world = self.world()
                folder = self.quiet(world, 202)
                self.related(world, folder, 60)
                capability = self.capability(world)
                self.assertEqual([record['fd'] for record in capability.fds(202)], ['60'])
                def swap(pid, round):
                    if round == 1: self.close(folder, 60); self.entry(world, folder, kind, 60)
                with self.driven(after_classification=swap) as run:
                    records = capability.fds(202)
                self.assertEqual(records, [], 'the record of pass 1 is stale: the descriptor is no longer one of the source')
                self.assertEqual(run.rounds(202), 2, 'a changed round, then the settled one')
                self.assertSleeps(run, self.SCHEDULE[:1])

    def test_unrelated_churn_of_every_kind_is_accepted_in_one_round_without_waiting(self):
        # kjelly/pilot#604: Prometheus-like churn. Nothing in it can alias the source, so no round is a changed round, whatever comes
        # and goes between the two listings: before, this refused after six rounds.
        for kind in self.QUIET:
            with self.subTest(kind=kind):
                world = self.world()
                folder = self.host(world, 202)
                capability = self.capability(world)
                quiet = capability.fds(202)
                for number in range(100, 106): self.entry(world, folder, kind, number)
                ran = []
                def churn(pid, round):
                    ran.append(round)
                    if round > 1: return                                         # a scan that retries is the failure, not the churn
                    self.close(folder, 100, 101)                                 # two listed entries are closed,
                    self.entry(world, folder, kind, 200)                         # a new one is opened,
                    self.close(folder, 102); self.entry(world, folder, kind, 102)   # and a number is reused for another one
                with self.driven(after_classification=churn) as run:
                    records = capability.fds(202)
                self.assertEqual(ran, [1], 'the churn ran')
                self.assertEqual(records, quiet)
                self.assertEqual(run.rounds(202), 1)
                self.assertSleeps(run, [])

    def test_unrelated_churn_never_ends_and_a_round_still_settles(self):
        # The churn goes on during pass 1 itself and between the passes of every round, of every kind at once.
        world = self.world()
        folder = self.host(world, 202)
        capability = self.capability(world)
        quiet = capability.fds(202)
        steps = []
        def churn(pid, round, number=None):
            step = len(steps); steps.append(step)
            kind = self.QUIET[step % len(self.QUIET)]
            self.close(folder, 100 + step - 3)
            self.entry(world, folder, kind, 100 + step)
        with self.driven(after_classification=churn, before_descriptor=churn) as run:
            records = capability.fds(202)
        self.assertGreater(len(steps), 3, 'the churn ran while the table was classified')
        self.assertEqual(records, quiet)
        self.assertEqual(run.rounds(202), 1)
        self.assertSleeps(run, [])

    def test_a_descriptor_swapped_to_the_source_after_it_was_judged_unrelated_is_not_missed(self):
        # The number is in both listings, so a comparison of the listings sees nothing (before: the source descriptor was missed).
        for kind in self.QUIET:
            with self.subTest(was=kind):
                world = self.world()
                folder = self.quiet(world, 202)
                self.entry(world, folder, kind, 60)
                capability = self.capability(world)
                self.assertEqual(capability.fds(202), [])
                def swap(pid, round):
                    if round == 1: self.close(folder, 60); self.related(world, folder, 60)
                with self.driven(after_classification=swap) as run:
                    records = capability.fds(202)
                self.assertEqual([record['fd'] for record in records], ['60'])
                self.assertEqual(run.rounds(202), 2, 'a changed round, then the settled one')
                self.assertSleeps(run, self.SCHEDULE[:1])

    def test_a_descriptor_that_moves_to_a_quiet_number_is_not_missed_either(self):
        # dup2(source, quiet number); close(source number): the listing loses one number and the other changes its file.
        world = self.world()
        folder = self.quiet(world, 202)
        self.related(world, folder, 50)
        self.entry(world, folder, 'a device node', 60)
        capability = self.capability(world)
        self.assertEqual([record['fd'] for record in capability.fds(202)], ['50'])
        def move(pid, round):
            if round == 1: self.close(folder, 50, 60); self.related(world, folder, 60)
        with self.driven(after_classification=move) as run:
            records = capability.fds(202)
        self.assertEqual([record['fd'] for record in records], ['60'])
        self.assertEqual(run.rounds(202), 2)
        self.assertSleeps(run, self.SCHEDULE[:1])

    # AC2: a table that never settles

    def test_a_table_that_never_settles_is_refused_inside_the_bound_and_names_the_process(self):
        world = self.world()
        folder = self.host(world, 202)
        capability = self.capability(world)
        def churn(pid, round):
            self.related(world, folder, *(100 + 3 * round + step for step in range(3)))
        with self.driven(after_classification=churn) as run:
            with self.assertRaises(w.Refused) as caught:
                capability.fds(202)
        self.assertEqual(run.rounds(202), self.ROUNDS)
        self.assertSleeps(run, self.SCHEDULE)
        self.assertLessEqual(sum(run.sleeps), 2.0, 'the wait added to one process stays bounded')
        message = str(caught.exception)
        self.assertEqual(message, self.expected(202, 'tail', '/usr/bin/tail', '103,104,105,106,107,108,...', 18))
        self.assertEqual(w.typed_error('refused', message)['error'], message)

    def test_a_table_that_changes_only_in_the_last_round_is_still_refused(self):
        world = self.world()
        folder = self.host(world, 202)
        def churn(pid, round):
            if round <= self.ROUNDS: self.related(world, folder, 100 + round)
        with self.driven(after_classification=churn) as run:
            with self.assertRaisesRegex(w.Refused, '^' + self.PREFIX):
                self.capability(world).fds(202)
        self.assertEqual(run.rounds(202), self.ROUNDS)
        self.assertEqual(len(run.sleeps), self.ROUNDS - 1, 'no wait follows the last round')

    # AC3: a descriptor that vanishes from a live process

    def test_a_descriptor_that_keeps_vanishing_is_refused_and_named_not_retried_into_absence(self):
        # It can alias the source (its first stat said so) and is gone when its fdinfo is read: ENOENT of a live process.
        world = self.world()
        folder = self.host(world, 202)
        self.related(world, folder, *range(41, 50))
        with self.driven(during_descriptor=self.vanishing_midway(folder, 202)) as run:
            with self.assertRaises(w.Refused) as caught:
                self.capability(world).fds(202)
        self.assertEqual(run.rounds(202), self.ROUNDS)
        self.assertSleeps(run, self.SCHEDULE)
        self.assertEqual(str(caught.exception), self.expected(202, 'tail', '/usr/bin/tail', '41,42,43,44,45,46', 6))

    def test_a_vanishing_descriptor_that_stops_vanishing_is_accepted(self):
        world = self.world()
        folder = self.host(world, 202)
        self.related(world, folder, *range(41, 50))
        capability = self.capability(world)
        quiet = capability.fds(202)
        with self.driven(during_descriptor=self.vanishing_midway(folder, 202, limit=2)) as run:
            records = capability.fds(202)
        self.assertEqual(records, [record for record in quiet if record['fd'] not in ('41', '42')])
        self.assertEqual(run.rounds(202), 3)
        self.assertSleeps(run, self.SCHEDULE[:2])

    def test_a_descriptor_that_is_gone_before_its_first_stat_is_ignored_not_retried(self):
        # kjelly/pilot#604 (a decision, not an oracle): nothing is known of it, and a descriptor whose whole life is inside one pass
        # was never seen before either. A descriptor that can alias the source and vanishes after its stat is the test above.
        world = self.world()
        folder = self.host(world, 202)
        self.related(world, folder, *range(41, 50))
        capability = self.capability(world)
        with self.driven(before_descriptor=self.vanishing(folder, 202, limit=1)) as run:
            records = capability.fds(202)
        self.assertEqual(sorted(record['fd'] for record in records), sorted(['5'] + [str(number) for number in range(42, 50)]))
        self.assertEqual(run.rounds(202), 1)
        self.assertSleeps(run, [])

    def test_a_host_process_holding_the_source_that_keeps_losing_a_descriptor_is_refused_not_skipped(self):
        # Before: the third round re-raised FileNotFoundError and source_users skipped the pid, so a host process that holds the
        # source in fd 5 passed the exclusion because another of its descriptors kept disappearing.
        world = self.world()
        self.host(world, 101, '/usr/sbin/rsyslogd')
        other = self.host(world, 102)
        self.related(world, other, *range(41, 50))
        reader = self.reader(world)
        with self.driven(during_descriptor=self.vanishing_midway(other, 102)):
            with self.assertRaises(w.Refused) as caught:
                reader.source_users(self.STATE, world.source, 101)
        self.assertEqual(str(caught.exception), self.expected(102, 'tail', '/usr/bin/tail', '41,42,43,44,45,46', 6))
        # The same process with a table that does not vanish is refused for what it holds, as before.
        quiet = self.world()
        self.host(quiet, 101, '/usr/sbin/rsyslogd')
        self.host(quiet, 102)
        with self.assertRaisesRegex(w.Refused, 'unowned process'):
            self.reader(quiet).source_users(self.STATE, quiet.source, 101)

    def test_the_reader_that_keeps_losing_a_descriptor_is_named_not_reported_as_gone(self):
        world = self.world()
        folder = self.host(world, 101, '/usr/sbin/rsyslogd')
        self.related(world, folder, *range(41, 50))
        with self.driven(during_descriptor=self.vanishing_midway(folder, 101)):
            with self.assertRaises(w.Refused) as caught:
                self.reader(world).source_users(self.STATE, world.source, 101)
        message = str(caught.exception)
        self.assertEqual(message, self.expected(101, 'rsyslogd', '/usr/sbin/rsyslogd', '41,42,43,44,45,46', 6))
        self.assertNotIn('disappeared', message)

    def test_a_process_that_really_ends_is_still_skipped_and_a_reader_that_ends_is_still_refused(self):
        # The process itself is gone (its stat is unreadable), which is not a vanished descriptor of a live process.
        for when in ('while a descriptor is classified', 'between classification and the identity check',
                     'between the identity check and the re-listing'):
            for is_reader in (False, True):
                with self.subTest(when=when, reader=is_reader):
                    world = self.world()
                    if not is_reader: self.host(world, 101, '/usr/sbin/rsyslogd')
                    other = self.host(world, 102, '/usr/sbin/rsyslogd' if is_reader else '/usr/bin/tail')
                    def end(pid, round, number=None):
                        if pid == 102 and round == 1 and other.exists(): shutil.rmtree(other)
                    hooks = {'while a descriptor is classified': {'before_descriptor': end},
                             'between classification and the identity check': {'after_classification': end},
                             'between the identity check and the re-listing': {'after_identity': end}}[when]
                    reader = self.reader(world)
                    with self.driven(**hooks) as run:
                        if is_reader:
                            with self.assertRaisesRegex(w.Refused, 'native reader disappeared during source exclusion'):
                                reader.source_users(self.STATE, world.source, 102)
                        else:
                            reader.source_users(self.STATE, world.source, 101)     # skipped: it is gone
                    self.assertFalse(other.exists())
                    self.assertSleeps(run, [])

    def test_a_changed_process_identity_is_refused_as_changed_vanished_descriptor_or_not(self):
        for case in ('descriptor vanished', 'table changed'):
            with self.subTest(case=case):
                world = self.world()
                folder = self.host(world, 202)
                self.appear(folder, 41)
                vanish = self.vanishing(folder, 202)
                def restart():                        # a new process now has this pid: another start time
                    (folder / 'stat').write_text('202 (native-model) S ' + '0 ' * 18 + '124\n')
                def vanish_and_restart(pid, round, number):
                    vanish(pid, round, number)
                    restart()
                hooks = ({'before_descriptor': vanish_and_restart} if case == 'descriptor vanished'
                         else {'after_classification': lambda pid, round: restart()})
                with self.driven(**hooks) as run:
                    with self.assertRaisesRegex(w.Refused, 'source FD process changed during classification'):
                        self.capability(world).fds(202)
                self.assertSleeps(run, [])

    # AC4: the refusal is safe to print

    def test_the_refusal_is_typed_clean_and_bounded_for_the_worst_process(self):
        world = self.world()
        pid = 1234567
        folder = self.host(world, pid, '/' + 'e' * 499)
        (folder / 'comm').write_bytes('a"{}\\é中z'.encode('utf-8') + b'\n')
        def churn(who, round):
            self.related(world, folder, *(9000000000 + 3 * round + step for step in range(3)))
        with self.driven(after_classification=churn):
            with self.assertRaises(w.Refused) as caught:
                self.capability(world).fds(pid)
        message = str(caught.exception)
        self.assertRegex(message, '^' + re.escape(self.PREFIX) + r': pid=1234567 comm=\[a\?{6}z\] exe=\[\.\.\.e{77}\] rounds=6 ')
        self.assertLessEqual(len(message), 300)
        self.assertEqual(w.typed_error('refused', message)['error'], message)
        self.assertTrue(message.isascii())
        self.assertFalse(set(message) & set('"{}\\'))
        self.assertIn('fds=9000000003,9000000004,9000000005,9000000006,9000000007,9000000008,... total=18', message)

    def test_the_refusal_stays_bounded_for_any_number_of_changed_descriptors(self):
        world = self.world()
        folder = self.host(world, 202, '/' + 'x' * 120, comm='c' * 15)
        capability = self.capability(world)
        names = {str(number) for number in range(30000)} | {'x' * 5000, '٣٤', '1' * 11}
        message = capability.unsettled(202, names)
        self.assertEqual(w.typed_error('refused', message)['error'], message)
        self.assertIn(' fds=0,1,2,3,4,5,... total=30003', message)
        # Every field at its widest: a ten digit pid and ten digit descriptor numbers.
        wide = world.proc / '9999999999'
        shutil.copytree(folder, wide, symlinks=True)
        widest = capability.unsettled(9999999999, {str(9000000000 + number) for number in range(10 ** 5)})
        self.assertEqual(w.typed_error('refused', widest)['error'], widest)
        self.assertLessEqual(len(widest), 280, 'the documented bound of ReaderSource.unsettled')
        self.assertIn('pid=9999999999 comm=[' + 'c' * 15 + '] exe=[...' + 'x' * 77 + ']', widest)

    def test_the_refusal_is_read_by_the_playbook_extraction_and_by_the_hotfix(self):
        # The two consumers of a typed coordinator refusal, taken from their own source so that a change of either pattern is seen here:
        # the manager playbook's rescue (Jinja regex_search on the coordinator's stdout) and internal/hotfix.CoordinatorRefusals.
        playbook = (existing.REPO / 'playbooks/apply/wazuh-manager-apply.yml').read_text()
        error_pattern, = {value for value in re.findall(r"regex_search\('([^']+)'\)", playbook) if value.startswith('(?<="error"')}
        hotfix = (existing.REPO / 'internal/hotfix/wazuh_manager_upgrade.go').read_text()
        disclosed_pattern = re.search(r'coordinatorRefusal = regexp\.MustCompile\(`([^`]+)`\)', hotfix).group(1)
        world = self.world()
        folder = self.host(world, 1234567, '/' + 'e' * 499)
        (folder / 'comm').write_bytes('a"{}\\\u00e9\u4e2dz'.encode('utf-8') + b'\n')
        for pid, name in ((202, 'tail'), (1234567, 'hostile')):
            with self.subTest(process=name):
                if pid == 202: self.host(world, 202)
                moved = {str(number) for number in range(30000)}
                message = self.capability(world).unsettled(pid, moved)
                printed = json.dumps(w.typed_error('refused', message))
                self.assertEqual(re.search(error_pattern, printed).group(0), message)
                line = 'ok: [host] => {"msg": "Wazuh coordinator refusal: central refused: %s"}' % message
                self.assertEqual(re.search(disclosed_pattern, line).group(1), 'central refused: ' + message)

    def test_the_refusal_never_carries_what_it_must_not_read(self):
        world = self.world()
        folder = self.host(world, 202)
        sentinel = secrets.token_hex(12)
        (folder / 'cmdline').write_bytes(('tail\0--sentinel=' + sentinel + '\0').encode())
        (folder / 'environ').write_bytes(('SECRET=' + sentinel + '\0').encode())
        (world.root / ('cwd-' + sentinel)).mkdir()
        (folder / 'cwd').symlink_to(world.root / ('cwd-' + sentinel))
        (world.root / ('fd-target-' + sentinel)).mkdir()
        (folder / 'fd/60').symlink_to(world.root / ('fd-target-' + sentinel))
        def churn(pid, round): self.related(world, folder, 100 + round)
        with self.driven(after_classification=churn):
            with self.assertRaises(w.Refused) as caught:
                self.capability(world).fds(202)
        self.assertNotIn(sentinel, str(caught.exception))
        # The code that builds the refusal does not even name the files that carry them.
        production = (existing.REPO / 'playbooks/apply/files/wazuh-transaction.py').read_text()
        tree = ast.parse(production)
        klass = next(node for node in ast.walk(tree) if isinstance(node, ast.ClassDef) and node.name == 'ReaderSource')
        named = {node.value for node in ast.walk(klass) if isinstance(node, ast.Constant) and isinstance(node.value, str)}
        self.assertFalse(named & {'cmdline', 'environ', 'cwd'}, 'only comm and exe are read for the diagnosis')

    def test_unreadable_comm_or_exe_is_a_question_mark_and_still_a_refusal(self):
        for case, comm, exe in (('both missing', '?', '?'), ('comm is a directory', '?', '/usr/bin/tail'),
                                ('comm is empty', '?', '/usr/bin/tail'), ('exe is not a link', 'tail', '?')):
            with self.subTest(case=case):
                world = self.world()
                folder = self.host(world, 202)
                if case == 'both missing': (folder / 'comm').unlink(); (folder / 'exe').unlink()
                elif case == 'comm is a directory': (folder / 'comm').unlink(); (folder / 'comm').mkdir()
                elif case == 'comm is empty': (folder / 'comm').write_text('\n')
                else: (folder / 'exe').unlink(); (folder / 'exe').write_text('not a link')
                def churn(pid, round): self.related(world, folder, 100 + round)
                with self.driven(after_classification=churn):
                    with self.assertRaises(w.Refused) as caught:
                        self.capability(world).fds(202)
                message = str(caught.exception)
                self.assertTrue(message.startswith(self.PREFIX + ': pid=202 comm=[' + comm + '] exe=[' + exe + '] '), message)
                self.assertEqual(w.typed_error('refused', message)['error'], message)

    # AC5: the source projection

    def many_unrelated_descriptors(self, world, folder, count):
        unrelated = world.root / 'unrelated'
        unrelated.write_text('not the source')
        for number in range(10, 10 + count):
            (folder / 'fd' / str(number)).symlink_to(unrelated)
            (folder / 'fdinfo' / str(number)).write_text(
                'pos:\t0\nflags:\t0100000\nmnt_id:\t1\nino:\t%d\n' % unrelated.stat().st_ino)

    def test_the_source_projection_is_computed_once_per_capability_not_once_per_descriptor(self):
        world = self.world()
        folder = self.host(world, 202)
        self.many_unrelated_descriptors(world, folder, 40)
        capability = self.capability(world)
        real, asked = capability.mounts.project, []
        def counted(path):
            if path == capability.source: asked.append(path)
            return real(path)
        def churn(pid, round):
            if round <= 2: self.related(world, folder, 100 + round)
        with mock.patch.object(capability.mounts, 'project', side_effect=counted), self.driven(after_classification=churn) as run:
            records = capability.fds(202)
        self.assertEqual(run.rounds(202), 3, '40 descriptors in each of three rounds')
        self.assertEqual(len(asked), 1)
        self.assertEqual(len(records), 3, 'the descriptor on the source and the two related ones that were opened; the 40 are not records')

    def test_the_cached_projection_classifies_exactly_as_a_fresh_one(self):
        world = self.world()
        folder = self.host(world, 202)
        self.many_unrelated_descriptors(world, folder, 12)
        cached = self.capability(world)
        fresh = self.capability(world)
        fresh.source_projection = lambda: fresh.mounts.project(fresh.source)
        self.assertEqual(cached.fds(202), fresh.fds(202))
        self.assertEqual(cached.fds(202), fresh.fds(202), 'and the second use of the cache')

    def test_a_projection_that_is_refused_is_raised_again_by_every_use_and_never_kept(self):
        world = self.world()
        self.host(world, 202)
        capability = self.capability(world)
        good = capability.mounts
        capability.mounts = w.MountTable('1 0 8:1 / /elsewhere rw - ext4 fixture rw\n')
        real, asked = capability.mounts.project, []
        def counted(path):
            if path == capability.source: asked.append(path)
            return real(path)
        with mock.patch.object(capability.mounts, 'project', side_effect=counted):
            for _ in range(2):
                with self.assertRaisesRegex(w.Refused, 'no known enclosing host mount'):
                    capability.fds(202)
        self.assertEqual(len(asked), 2)
        self.assertIsNone(capability.projection)
        capability.mounts = good
        self.assertEqual(len(capability.fds(202)), 1)
        self.assertIsNotNone(capability.projection)

    def test_the_projection_is_not_taken_when_the_capability_is_built(self):
        # Callers that only read ``current`` or call frozen() must not be refused for a mount table that does not cover the source.
        world = self.world()
        self.host(world, 202)
        (world.proc / 'self/mountinfo').write_text('1 0 8:1 / /elsewhere rw - ext4 fixture rw\n')
        capability = self.capability(world)
        self.assertIsNone(capability.projection)
        self.assertEqual(len(capability.frozen({capability.current})), 1)
        with self.assertRaisesRegex(w.Refused, 'no known enclosing host mount'):
            capability.fds(202)

    # AC6: what the rounds do not change

    def test_the_other_refusals_of_the_scan_are_unchanged(self):
        world = self.world()
        folder = self.host(world, 202)
        capability = self.capability(world)
        self.appear(folder, 'abc')
        with self.driven() as run, self.assertRaisesRegex(w.Refused, 'unknown source FD entry'):
            capability.fds(202)
        self.assertSleeps(run, [])
        (folder / 'fd/abc').rmdir()
        # kjelly/pilot#589: the fixed 4096-entry refusal of the whole table is gone. A table of 4,196 entries of which one is a
        # source descriptor is classified in one round, and what it holds is the one record (FdBoundTests: the bounds that remain).
        self.appear(folder, *range(100, 100 + 4096))
        with self.driven() as run:
            records = capability.fds(202)
        self.assertEqual([record['fd'] for record in records], ['5'])
        self.assertEqual(run.rounds(202), 1)
        self.assertSleeps(run, [])
        for number in range(100, 100 + 4096): (folder / 'fd' / str(number)).rmdir()
        (folder / 'stat').write_text('202 (native-model) Z ' + '0 ' * 18 + '123\n')
        with self.assertRaisesRegex(w.Refused, 'source FD process is not live'):
            capability.fds(202)
        with self.assertRaisesRegex(w.Refused, 'never classified as a producer'):
            capability.fds(202, reader=True, producer=True)

    # AC7: the bound

    def test_the_wait_added_to_one_process_is_pinned(self):
        self.assertEqual(w.ReaderSource.FD_ROUNDS, self.ROUNDS)
        self.assertEqual(len(self.SCHEDULE), self.ROUNDS - 1)
        self.assertEqual(w.ReaderSource.FD_WAIT_FIRST, 0.05)
        longest = sum(w.ReaderSource.FD_WAIT_FIRST * 2 ** step for step in range(w.ReaderSource.FD_ROUNDS - 1))
        self.assertAlmostEqual(longest, 1.55)
        self.assertLessEqual(longest, 2.0, 'source_users() scans every process of the host; do not enlarge this quietly')


class FdBoundTests(FdProcHarness):
    """kjelly/pilot#589: a healthy process with a big FD table is not refused for its size, a descriptor related to the source is
    classified exactly as before wherever it sits in the table, and what stays bounded is refused with the process named.

    Before: ReaderSource.fds() refused ANY process with more than 4096 FD entries before it classified one (a production Indexer
    holds about 4,550: one per open shard file, on the same filesystem as the logs volume), and every one of its descriptors that
    could be related to the source parsed the process's whole mountinfo. Now two named bounds apply (FD_EXPENSIVE_BOUND: the
    descriptors that need fdinfo and a mount row; FD_TABLE_BOUND: the entries of the listing), and the mount table is read once per
    round and read again at its end (FdRound). This is a synthetic /proc, so it proves the classification and refusal logic; the
    real /proc, with a real process holding thousands of descriptors, is LiveFdBoundTests in wazuh_reader_logical_test.py.
    Every number a case depends on is written here as a literal, so a regression is a behavior failure and not an AttributeError.
    """
    COUNT = 'source FD count exceeds bound'

    def source_file(self, world, name='alerts/alerts.json'):
        return world.source / name

    def named(self, pid, comm, exe, count, bound, kind):
        return '%s: pid=%s comm=[%s] exe=[%s] count=%d bound=%d kind=%s' % (self.COUNT, pid, comm, exe, count, bound, kind)

    # AC1: size alone is not a reason to refuse

    def test_a_table_the_old_bound_refused_is_not_refused_for_its_size_when_nothing_in_it_is_related(self):
        world = self.world()
        folder = self.quiet(world, 202)
        self.links(folder, self.unrelated(world), range(10, 5010))
        self.links(folder, world.source / 'alerts/alerts.json', [5])
        with self.driven() as run:
            records = self.capability(world).fds(202)
        self.assertEqual([record['fd'] for record in records], ['5'], '5,001 same-filesystem descriptors, one of them the source')
        self.assertEqual(run.rounds(202), 1)
        self.assertSleeps(run, [])

    def test_the_host_scan_passes_a_big_process_that_holds_nothing_related(self):
        world = self.world()
        self.host(world, 101, '/usr/sbin/rsyslogd')
        self.links(self.quiet(world, 102), self.unrelated(world), range(10, 5010))
        self.reader(world).source_users(self.STATE, world.source, 101)
        # The same process, as soon as one of its descriptors is the source, is refused for what it holds.
        self.links(world.proc / '102', world.source / 'alerts/alerts.json', [6000])
        with self.assertRaisesRegex(w.Refused, 'unowned process retains a Wazuh producer source FD'):
            self.reader(world).source_users(self.STATE, world.source, 101)

    # AC2: a related descriptor is classified as before, wherever it is

    def test_a_related_descriptor_beyond_the_old_bound_is_classified_exactly_as_before(self):
        for position in (10, 4097, 6000):
            with self.subTest(position=position):
                world = self.world()
                folder = self.quiet(world, 202)
                capability = self.capability(world)
                self.links(folder, self.unrelated(world), [number for number in range(100, 5100) if number != position])
                self.links(folder, world.source / 'alerts/alerts.json', [position])
                records = capability.fds(202)
                self.assertEqual([record['fd'] for record in records], [str(position)])
                self.assertEqual(records[0]['aliases'], [str(world.source / 'alerts/alerts.json')])

    def test_an_orphan_beyond_the_old_bound_is_refused_with_the_same_text_and_now_names_the_descriptor(self):
        for position in (10, 6000):
            for producer in (False, True):
                with self.subTest(position=position, producer=producer):
                    world = self.world()
                    folder = self.quiet(world, 202)
                    capability = self.capability(world)                   # the source as it is now: the next file is not in it
                    orphan = world.source / 'alerts/orphan.json'
                    orphan.write_text('an alerts file that is in no closed group')
                    self.links(folder, self.unrelated(world), range(100, 5100))
                    self.links(folder, orphan, [position])
                    with self.assertRaises(w.Refused) as caught:
                        capability.fds(202, reader=False, producer=producer)
                    self.assertEqual(str(caught.exception), self.persistent('orphan or unknown protected source FD', 202, position))

    def test_a_producers_non_alert_log_beyond_the_old_bound_is_still_tolerated(self):
        world = self.world()
        folder = self.quiet(world, 202)
        capability = self.capability(world)
        rotated = world.source / 'api.log.2026-12-14'
        rotated.write_text('rotated at 00:00 UTC, still held by the API daemon')
        self.links(folder, self.unrelated(world), range(100, 5100))
        self.links(folder, rotated, [6000])
        self.assertEqual(capability.fds(202, reader=False, producer=True), [])
        with self.assertRaises(w.Refused) as caught:
            capability.fds(202, reader=False, producer=False)       # a host process holding it is refused, as before
        self.assertEqual(str(caught.exception), self.persistent('orphan or unknown protected source FD', 202, 6000))

    def test_a_host_process_holding_the_current_input_beyond_the_old_bound_is_refused_by_the_scan(self):
        world = self.world()
        self.host(world, 101, '/usr/sbin/rsyslogd')
        holder = self.quiet(world, 102)
        self.links(holder, self.unrelated(world), range(100, 5100))
        self.links(holder, world.source / 'alerts/alerts.json', [7000])
        with self.assertRaisesRegex(w.Refused, 'unowned process retains a Wazuh producer source FD'):
            self.reader(world).source_users(self.STATE, world.source, 101)

    # AC3: what stays bounded is refused, never skipped, and names the process

    def test_the_bound_on_descriptors_that_need_fdinfo_counts_only_those_and_refuses_the_next_one(self):
        with mock.patch.object(w.ReaderSource, 'FD_EXPENSIVE_BOUND', 50):
            world = self.world()
            folder = self.host(world, 202)                                # fd 5: the source, one of the 50
            self.links(folder, self.unrelated(world), range(100, 149))   # 49 more on the source's filesystem: 50 in all
            for number in range(200, 320): (folder / 'fd' / str(number)).mkdir()                      # not regular files
            self.links(folder, Path('/proc/version'), range(400, 520), mount='99')                    # regular, another device
            self.assertNotEqual(Path('/proc/version').stat().st_dev, world.source.stat().st_dev)
            capability = self.capability(world)
            with self.driven() as run:
                self.assertEqual([record['fd'] for record in capability.fds(202)], ['5'], '50 are exactly the bound')
            self.assertEqual(run.rounds(202), 1)
            self.links(folder, self.unrelated(world), [149])
            with self.driven() as run, self.assertRaises(w.Refused) as caught:
                capability.fds(202)
            self.assertEqual(str(caught.exception), self.named(202, 'tail', '/usr/bin/tail', 51, 50, 'classified'))
            self.assertEqual(run.rounds(202), 0, 'refused inside the first round: no round finished, none was waited for')
            self.assertSleeps(run, [])

    def test_the_host_scan_refuses_a_process_over_the_bound_and_does_not_skip_it(self):
        with mock.patch.object(w.ReaderSource, 'FD_EXPENSIVE_BOUND', 50):
            world = self.world()
            self.host(world, 101, '/usr/sbin/rsyslogd')
            self.links(self.quiet(world, 102), self.unrelated(world), range(100, 151))
            with self.assertRaises(w.Refused) as caught:
                self.reader(world).source_users(self.STATE, world.source, 101)
            self.assertEqual(str(caught.exception), self.named(102, 'tail', '/usr/bin/tail', 51, 50, 'classified'))

    def test_the_bound_on_the_table_refuses_the_listing_and_names_the_table(self):
        with mock.patch.object(w.ReaderSource, 'FD_TABLE_BOUND', 300):
            world = self.world()
            folder = self.host(world, 202)                                # one entry
            self.appear(folder, *range(100, 399))                         # 300 entries: exactly the bound
            capability = self.capability(world)
            with self.driven() as run:
                self.assertEqual(len(capability.fds(202)), 1)
            self.appear(folder, 500)                                      # 301
            with self.driven() as run, self.assertRaises(w.Refused) as caught:
                capability.fds(202)
            self.assertEqual(str(caught.exception), self.named(202, 'tail', '/usr/bin/tail', 301, 300, 'table'))
            self.assertSleeps(run, [])
            with self.assertRaises(w.Refused) as scan:                    # and the host scan does not skip it
                self.reader(world).source_users(self.STATE, world.source, 202)
            self.assertEqual(str(scan.exception), str(caught.exception))

    def test_a_table_that_grows_past_the_bound_while_it_is_classified_is_refused(self):
        with mock.patch.object(w.ReaderSource, 'FD_TABLE_BOUND', 300):
            world = self.world()
            folder = self.host(world, 202)
            self.appear(folder, *range(100, 399))                         # 300 entries
            def grow(pid, round): self.appear(folder, 500 + round)
            with self.driven(after_classification=grow) as run, self.assertRaises(w.Refused) as caught:
                self.capability(world).fds(202)
            self.assertEqual(str(caught.exception), self.named(202, 'tail', '/usr/bin/tail', 301, 300, 'table'))
            self.assertEqual(run.rounds(202), 1, 'the first round finished, its second listing was the one over the bound')
            self.assertSleeps(run, [])

    def huge_table(self, entries):
        """A real FD directory with ``entries`` real entries (symlinks, so the directory is the kind /proc has), for a process whose
        comm and exe the model sets; the table bound is lowered to 100 so the table is over it by a wide margin."""
        world = self.world()
        folder = self.quiet(world, 202)
        for number in range(10, 10 + entries):
            (folder / 'fd' / str(number)).symlink_to('/dev/null')
        return world

    def test_the_listing_stops_asking_a_real_directory_for_entries_at_the_bound(self):
        # The oracle is the REAL os.scandir on a real directory of 20,000 entries: a wrapper counts how many entries the listing
        # pulls out of that real iterator and whether it was closed. Path.iterdir() cannot pass: CPython 3.11 to 3.14 read the
        # whole directory with os.listdir before iterdir yields the first entry, so it never asks the scandir wrapper at all.
        world = self.huge_table(20000)
        capability = self.capability(world)
        folder = str(world.proc / '202' / 'fd')
        real, opened = w.os.scandir, []
        class Counting:
            def __init__(self, inner): self.inner, self.pulled, self.closed = inner, 0, False
            def __enter__(self): self.inner.__enter__(); return self
            def __exit__(self, *error): self.closed = True; return self.inner.__exit__(*error)
            def __iter__(self): return self
            def __next__(self):
                entry = next(self.inner); self.pulled += 1; return entry
        def spy(path=None):
            if os.fspath(path) != folder: return real(path)
            opened.append(Counting(real(path))); return opened[-1]
        with mock.patch.object(w.ReaderSource, 'FD_TABLE_BOUND', 100), mock.patch.object(w.os, 'scandir', spy):
            with self.assertRaises(w.Refused) as caught:
                capability.listing(202)
        self.assertEqual(str(caught.exception), self.named(202, 'tail', '/usr/bin/tail', 101, 100, 'table'))
        self.assertEqual(len(opened), 1, 'the directory is read through os.scandir, once')
        self.assertEqual(opened[0].pulled, 101, 'the listing pulled the bound plus one entries from a directory of 20,000 and no more')
        self.assertTrue(opened[0].closed, 'the scandir iterator is closed when the refusal leaves the loop')

    def test_a_table_over_the_bound_costs_bounded_memory_whatever_its_size(self):
        # A second oracle that does not name the API: the memory the listing allocates while it refuses a real directory of 50,000
        # entries. Reading it whole (os.listdir, Path.iterdir, a scandir loop that lists first) holds 50,000 names, about 3 MB;
        # stopping at the bound holds 101 names (a few KB measured). The limit is a literal 500,000 bytes, far from both.
        world = self.huge_table(50000)
        capability = self.capability(world)
        tracemalloc.start()
        try:
            with mock.patch.object(w.ReaderSource, 'FD_TABLE_BOUND', 100):
                with self.assertRaises(w.Refused):
                    capability.listing(202)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 500000, 'refusing a table of 50,000 entries allocated %d bytes: it was read whole' % peak)

    def test_the_listing_of_a_table_at_or_under_the_bound_is_the_whole_sorted_table_and_a_missing_directory_is_still_absence(self):
        world = self.huge_table(100)
        capability = self.capability(world)
        with mock.patch.object(w.ReaderSource, 'FD_TABLE_BOUND', 100):
            listed = capability.listing(202)
        self.assertEqual(listed, sorted(str(number) for number in range(10, 110)), 'the whole table, in the order fds() compares')
        with self.assertRaises(FileNotFoundError):
            capability.listing(99999)                    # a process that is gone
        shutil.rmtree(world.proc / '202' / 'fd')
        with self.assertRaises(FileNotFoundError):
            capability.listing(202)

    # AC4: the mount table is read once per round, and a row is never trusted past the round

    def test_the_mount_table_is_read_a_constant_number_of_times_per_round(self):
        for count in (10, 300):
            with self.subTest(descriptors=count):
                world = self.world()
                folder = self.quiet(world, 202)
                self.links(folder, self.unrelated(world), range(10, 10 + count))
                with self.reading(202) as reads:
                    self.capability(world).fds(202)
                self.assertEqual(len(reads), 2, 'one read for the round and one to check it again at its end')
        world = self.world()
        folder = self.quiet(world, 202)
        self.links(folder, self.unrelated(world), range(10, 40))
        capability = self.capability(world)
        def churn(pid, round):
            if round <= 2: self.related(world, folder, 100 + round)
        with self.reading(202) as reads, self.driven(after_classification=churn) as run:
            capability.fds(202)
        self.assertEqual((run.rounds(202), len(reads)), (3, 6), 'two reads in each of three rounds')

    def test_a_process_with_nothing_that_needs_a_mount_row_never_reads_its_mount_table(self):
        world = self.world()
        folder = self.quiet(world, 202)
        for number in range(10, 100): (folder / 'fd' / str(number)).mkdir()
        self.links(folder, Path('/proc/version'), range(200, 300), mount='99')     # regular files of another filesystem
        with self.reading(202) as reads:
            self.assertEqual(self.capability(world).fds(202), [])
        self.assertEqual(reads, [])

    def test_a_row_that_changed_by_the_end_of_the_round_is_never_accepted_stale(self):
        world = self.world()
        folder = self.quiet(world, 202)
        self.links(folder, self.unrelated(world), [10])
        (folder / 'mountinfo').write_text(self.table(world, ('1', '/', '/')))
        capability = self.capability(world)
        # Mount 1 as it becomes during round 1: rooted in the source and mounted where `unrelated` is, so the descriptor that was
        # classified as unrelated is a file inside the source that no closed group holds.
        moved = self.table(world, ('1', world.source, world.root))
        def move(pid, round):
            if round == 1: (folder / 'mountinfo').write_text(moved)
        with self.driven(after_classification=move) as run, self.assertRaises(w.Refused) as caught:
            capability.fds(202)
        self.assertEqual(str(caught.exception), self.persistent('orphan or unknown protected source FD', 202, 10))
        self.assertEqual(run.rounds(202), 1, 'round 1 finished, then was waited for and classified again; it was not accepted')
        self.assertSleeps(run, [0.05])

    def test_a_row_that_never_stops_changing_refuses_with_the_descriptors_that_relied_on_it(self):
        world = self.world()
        folder = self.quiet(world, 202)
        self.links(folder, self.unrelated(world), [10, 11])
        (folder / 'mountinfo').write_text(self.table(world, ('1', '/', '/')))
        alternating = [self.table(world, ('1', '/', '/')), self.table(world, ('1', '/elsewhere', '/'))]
        def toggle(pid, round): (folder / 'mountinfo').write_text(alternating[round % 2])
        with self.driven(after_classification=toggle) as run, self.assertRaises(w.Refused) as caught:
            self.capability(world).fds(202)
        self.assertEqual(run.rounds(202), self.ROUNDS)
        self.assertSleeps(run, self.SCHEDULE)
        self.assertEqual(str(caught.exception), self.expected(202, 'tail', '/usr/bin/tail', '10,11', 2))

    def test_a_mount_change_no_classification_relied_on_is_not_a_changed_round(self):
        world = self.world()
        folder = self.quiet(world, 202)
        self.links(folder, self.unrelated(world), [10])
        (folder / 'mountinfo').write_text(self.table(world, ('1', '/', '/'), ('7', '/var', '/mnt/old')))
        def unrelated_churn(pid, round):
            (folder / 'mountinfo').write_text(self.table(world, ('1', '/', '/'), ('7', '/srv', '/mnt/other'), ('8', '/x', '/mnt/new')))
        with self.driven(after_classification=unrelated_churn) as run:
            self.assertEqual(self.capability(world).fds(202), [])
        self.assertEqual(run.rounds(202), 1)
        self.assertSleeps(run, [])

    def test_stale_compares_only_the_rows_of_the_descriptor_it_is_asked_about(self):
        # FdRound.stale(number) is what ReaderSource.judge asks: a mount row that only ANOTHER descriptor relied on must not make this
        # one's refusal a retry. Two descriptors rely on two different mount ids; only the second one's row changes.
        world = self.world()
        folder = self.quiet(world, 202)
        (folder / 'mountinfo').write_text(self.table(world, ('1', '/', '/'), ('2', '/var', '/mnt')))
        device = w.ReaderSource.device_name(world.source.stat().st_dev)
        cycle = w.FdRound(folder)
        self.assertIsNotNone(cycle.row('10', '1', device))
        self.assertIsNotNone(cycle.row('11', '2', device))
        self.assertEqual((cycle.stale(), cycle.stale('10'), cycle.stale('11')), (set(), set(), set()), 'nothing changed: nothing is stale')
        (folder / 'mountinfo').write_text(self.table(world, ('1', '/', '/'), ('2', '/srv', '/mnt')))
        self.assertEqual(cycle.stale(), {'11'}, 'the round names the one that relied on the row that changed')
        self.assertEqual(cycle.stale('11'), {'11'}, 'asked about it, it is stale')
        self.assertEqual(cycle.stale('10'), set(), 'asked about the one whose row did not change, it is not')
        self.assertEqual(cycle.stale('99'), set(), 'a descriptor that relied on no row is never stale')

    def test_a_row_that_disappears_by_the_end_of_the_round_ends_as_an_unknown_mount(self):
        world = self.world()
        folder = self.quiet(world, 202)
        self.links(folder, self.unrelated(world), [10])
        (folder / 'mountinfo').write_text(self.table(world, ('1', '/', '/'), ('2', '/', '/mnt')))
        def unmount(pid, round): (folder / 'mountinfo').write_text(self.table(world, ('2', '/', '/mnt')))
        with self.driven(after_classification=unmount) as run, self.assertRaises(w.Refused) as caught:
            self.capability(world).fds(202)
        self.assertEqual(str(caught.exception), self.persistent('source FD mount identity is unknown', 202, 10))
        self.assertEqual(run.rounds(202), 1, 'round 1 finished as a changed round; round 2 is where the mount is unknown')
        self.assertSleeps(run, [0.05])

    def test_a_mount_id_the_table_lacks_is_read_fresh_and_only_a_second_miss_is_unknown(self):
        world = self.world()
        folder = self.quiet(world, 202)
        source = world.source / 'alerts/alerts.json'
        self.links(folder, source, [10], mount='1')
        self.links(folder, source, [20], mount='99')
        (folder / 'mountinfo').write_text(self.table(world, ('1', '/', '/')))
        def mounted(pid, round, number):
            if number == '20': (folder / 'mountinfo').write_text(self.table(world, ('1', '/', '/'), ('99', '/', '/')))
        with self.reading(202) as reads, self.driven(before_descriptor=mounted) as run:
            records = self.capability(world).fds(202)
        self.assertEqual([(record['fd'], record['mount']) for record in records], [('10', 1), ('20', 99)])
        self.assertEqual((run.rounds(202), len(reads)), (1, 3), 'the round read, the miss read again, the end checked it')
        # A mount that is in no read is unknown, at once and as before: no retry, one more read than a round that found it.
        other = self.world()
        holder = self.quiet(other, 202)
        self.links(holder, other.source / 'alerts/alerts.json', [10], mount='98')
        with self.reading(202) as reads, self.driven() as run, self.assertRaises(w.Refused) as caught:
            self.capability(other).fds(202)
        self.assertEqual(str(caught.exception), self.persistent('source FD mount identity is unknown', 202, 10))
        self.assertEqual((run.rounds(202), len(reads)), (0, 2), 'refused inside the first round after one miss read')
        self.assertSleeps(run, [])

    def test_a_mount_row_that_cannot_identify_a_filesystem_is_unknown_as_before(self):
        for case, text in (('the id twice', None), ('a kernel object mount', '5 0 0:4 net:[4026531840] /run/netns/x rw - nsfs nsfs rw\n')):
            with self.subTest(case=case):
                world = self.world()
                folder = self.quiet(world, 202)
                self.links(folder, world.source / 'alerts/alerts.json', [10], mount='1' if text is None else '5')
                body = self.table(world, ('1', '/', '/'))
                (folder / 'mountinfo').write_text(body + body if text is None else body + text)
                with self.assertRaises(w.Refused) as caught:
                    self.capability(world).fds(202)
                self.assertEqual(str(caught.exception), self.persistent('source FD mount identity is unknown', 202, 10))

    def test_the_other_classification_refusals_are_unchanged_for_a_descriptor_in_a_big_table(self):
        # The descriptor that is judged is the same one with the same refusal text whether it is alone or behind 5,000 others. Since
        # kjelly/pilot#604 the text names the process and the descriptor, and a descriptor that is the same file on every read is
        # refused at once (the faked ino is indistinguishable from a reuse by its fdinfo alone, and the entry's own stat says it is
        # still the same file: no retry).
        for case, change, text in (
                ('metadata', lambda folder, n: (folder / 'fdinfo' / n).write_text('pos:\tx\nflags:\t0100000\nmnt_id:\t1\nino:\t1\n'),
                 'unknown source FD metadata'),
                ('flags', lambda folder, n: (folder / 'fdinfo' / n).write_text(
                    'pos:\t0\nflags:\t9\nmnt_id:\t1\nino:\t%d\n' % (folder / 'fd' / n).stat().st_ino), 'unknown source FD flags'),
                ('inode', lambda folder, n: (folder / 'fdinfo' / n).write_text('pos:\t0\nflags:\t0100000\nmnt_id:\t1\nino:\t1\n'),
                 'source FD inode/offset metadata differs'),
                ('position', lambda folder, n: (folder / 'fdinfo' / n).write_text(
                    'pos:\t%d\nflags:\t0100000\nmnt_id:\t1\nino:\t%d\n' % (1 << 63, (folder / 'fd' / n).stat().st_ino)),
                 'source FD inode/offset metadata differs')):
            for crowd in (0, 5000):
                with self.subTest(case=case, crowd=crowd):
                    world = self.world()
                    folder = self.quiet(world, 202)
                    if crowd: self.links(folder, self.unrelated(world), range(100, 100 + crowd))
                    self.links(folder, world.source / 'alerts/alerts.json', [10])
                    change(folder, '10')
                    with self.driven() as run, self.assertRaises(w.Refused) as caught:
                        self.capability(world).fds(202)
                    self.assertEqual(str(caught.exception), self.persistent(text, 202, 10))
                    self.assertEqual(run.rounds(202), 0, 'refused inside the first round: no retry, no wait')
                    self.assertSleeps(run, [])

    # AC5: the refusal is safe to print and both consumers take it whole

    def test_the_refusal_is_typed_clean_bounded_and_read_whole_by_both_consumers(self):
        error_pattern, disclosed_pattern = self.consumers()
        for kind in ('classified', 'table'):
            with self.subTest(kind=kind), mock.patch.object(w.ReaderSource, 'FD_EXPENSIVE_BOUND', 3), \
                    mock.patch.object(w.ReaderSource, 'FD_TABLE_BOUND', 3 if kind == 'table' else 300):
                world = self.world()
                pid = 1234567
                folder = self.quiet(world, pid, '/' + 'e' * 499)
                (folder / 'comm').write_bytes('a"{}\\\u00e9\u4e2dz'.encode('utf-8') + b'\n')
                self.links(folder, self.unrelated(world), range(10, 14))
                with self.assertRaises(w.Refused) as caught:
                    self.capability(world).fds(pid)
                message = str(caught.exception)
                bound, count = (3, 4)
                self.assertEqual(message, self.named(pid, 'a??????z', '...' + 'e' * 77, count, bound, kind))
                self.assertLessEqual(len(message), 300)
                self.assertEqual(w.typed_error('refused', message)['error'], message)
                self.assertTrue(message.isascii())
                self.assertFalse(set(message) & set('"{}\\'))
                printed = json.dumps(w.typed_error('refused', message))
                self.assertEqual(re.search(error_pattern, printed).group(0), message)
                line = 'ok: [host] => {"msg": "Wazuh coordinator refusal: central refused: %s"}' % message
                self.assertEqual(re.search(disclosed_pattern, line).group(1), 'central refused: ' + message)
        widest = self.capability(world).exceeds(9999999999, 10 ** 10, 10 ** 10, 'classified')
        self.assertLessEqual(len(widest), 220)
        self.assertEqual(w.typed_error('refused', widest)['error'], widest)

    def test_the_refusal_never_carries_what_it_must_not_read(self):
        with mock.patch.object(w.ReaderSource, 'FD_EXPENSIVE_BOUND', 3):
            world = self.world()
            folder = self.quiet(world, 202)
            sentinel = secrets.token_hex(12)
            (folder / 'cmdline').write_bytes(('tail\0--sentinel=' + sentinel + '\0').encode())
            (folder / 'environ').write_bytes(('SECRET=' + sentinel + '\0').encode())
            target = world.root / ('unrelated-' + sentinel)
            target.write_text('x')
            self.links(folder, target, range(10, 14))
            with self.assertRaises(w.Refused) as caught:
                self.capability(world).fds(202)
            self.assertNotIn(sentinel, str(caught.exception), 'the target of a descriptor is not part of the refusal')

    # AC6: the bounds are named, derived, pinned and not tunable

    def test_every_place_that_states_the_two_bounds_states_the_classes_values(self):
        # The same two numbers are written in the runbook, in AGENTS.md section 8, in the hotfix fixture and its README row, and in
        # the Go test that reads the fixture (AGENTS.md 5.7: a fact written in two places needs a test that holds them together).
        # The runbook and AGENTS.md are read by their own anchors, so a rewording that drops a number fails here too.
        repo = existing.REPO
        bound = {'classified': w.ReaderSource.FD_EXPENSIVE_BOUND, 'table': w.ReaderSource.FD_TABLE_BOUND}
        named = {'FD_EXPENSIVE_BOUND': bound['classified'], 'FD_TABLE_BOUND': bound['table']}
        runbook = (repo / 'docs/runbooks/hotfix-wazuh-manager-upgrade.md').read_text()
        self.assertEqual(runbook.count('\n### process 的 FD 表太大'), 1, 'the runbook section that states the bounds')
        section = runbook.split('\n### process 的 FD 表太大', 1)[1].split('\n### ', 1)[0]
        for name, value in named.items():
            self.assertEqual(re.findall(r'\*\*(\d+)\*\*[^\n]*?`%s`' % name, section), [str(value)], 'runbook: %s' % name)
        self.assertEqual(sorted(re.findall(r'`kind=(classified|table)`[^\n]*?`bound=(\d+)`', section)),
                         sorted((kind, str(value)) for kind, value in bound.items()), 'runbook: bound= beside kind=')
        agents = (repo / 'AGENTS.md').read_text()
        self.assertEqual(sorted(re.findall(r'`(FD_EXPENSIVE_BOUND|FD_TABLE_BOUND) = (\d+)`', agents)),
                         sorted((name, str(value)) for name, value in named.items()), 'AGENTS.md section 8 states each bound once')
        examples = {
            'hotfix fixture': (repo / 'internal/hotfix/testdata/ansible-coordinator-refusal-fd-bound.txt').read_text(),
            'fixture README': (repo / 'internal/hotfix/testdata/README.md').read_text(),
            'Go test': (repo / 'internal/hotfix/wazuh_manager_upgrade_test.go').read_text(),
        }
        for where, text in examples.items():
            found = re.findall(r'count=(\d+) bound=(\d+) kind=(classified|table)', text)
            self.assertTrue(found, '%s shows no refusal with count, bound and kind' % where)
            for count, limit, kind in found:
                self.assertEqual((int(count), int(limit)), (bound[kind] + 1, bound[kind]), '%s: kind=%s' % (where, kind))

    def test_the_two_bounds_are_named_pinned_derived_and_not_tunable(self):
        self.assertEqual(w.ReaderSource.FD_EXPENSIVE_BOUND, 16384)
        self.assertEqual(w.ReaderSource.FD_TABLE_BOUND, 262144)
        self.assertEqual(w.ReaderSource.FD_TABLE_BOUND, 16 * w.ReaderSource.FD_EXPENSIVE_BOUND)
        # The inputs of the derivation in the comment above them: OpenSearch's default shard limit of one node (an upstream default,
        # not verified on any one host) and the descriptors per open shard measured on a production Indexer (4,550 / 477 shards).
        shards, per_shard = 1000, 9.5
        self.assertLessEqual(shards * per_shard, 9500)
        self.assertGreaterEqual(w.ReaderSource.FD_EXPENSIVE_BOUND, 1.5 * shards * per_shard, 'headroom over a node at the default')
        # One mount table read per round makes a descriptor that is on the source's filesystem but not related to it cost about 0.1
        # ms: a full round of those is no longer than what the old per-descriptor parse (about 0.73 ms) already spent at the old
        # bound of 4,096. A RELATED descriptor (about 0.9 ms) and the sum over several processes are not covered by this bound.
        self.assertLessEqual(w.ReaderSource.FD_EXPENSIVE_BOUND * 0.0001, 4096 * 0.00073)
        # The rounds and their wait are the ones #326 pinned: this change does not spend more of the host scan's time on a churn.
        self.assertEqual((w.ReaderSource.FD_ROUNDS, w.ReaderSource.FD_WAIT_FIRST), (6, 0.05))
        names = ('fd_expensive_bound', 'fd_table_bound')
        for folder in ('contracts', 'group_vars'):
            for path in sorted((existing.REPO / folder).glob('*')):
                if path.is_file():
                    self.assertFalse([name for name in names if name in path.read_text().lower()], str(path) + ' offers a bound as an input')

    def test_no_function_of_the_class_compares_a_length_with_a_literal_bound(self):
        tree = ast.parse((existing.REPO / 'playbooks/apply/files/wazuh-transaction.py').read_text())
        klass = next(node for node in ast.walk(tree) if isinstance(node, ast.ClassDef) and node.name == 'ReaderSource')
        found = []
        for function in (node for node in ast.walk(klass) if isinstance(node, ast.FunctionDef)):
            for node in ast.walk(function):
                if isinstance(node, ast.Compare):
                    sides = [node.left] + node.comparators
                    sized = any(isinstance(side, ast.Call) and getattr(side.func, 'id', '') == 'len' for side in sides)
                    literals = [side.value for side in sides if isinstance(side, ast.Constant) and isinstance(side.value, int)]
                    if sized and any(value >= 1024 for value in literals): found.append((function.name, node.lineno))
        self.assertEqual(found, [], 'a bound on a length is a named class constant with its derivation')


class FdChurnTests(FdProcHarness):
    """kjelly/pilot#604: a descriptor whose number is closed and reused is ordinary churn, not an anomaly, and an anomaly is named.

    Before: two reads of one /proc fd entry that disagreed (stat and fdinfo of different files, because the process closed the
    descriptor and opened another under the same number between them) were refused on the spot, unnamed, and the settle test
    compared the whole listing of the process, sockets and pipes included, so a busy unrelated process (Prometheus: 60 of 120
    samples of 0.25 s with a different listing) refused admission at random. Now ReaderSource.judge asks the entry again: another
    file or gone is a changed round; the same file is a real anomaly and is refused at once, naming the process and the descriptor.
    The table is driven from outside exactly as in FdTableSettlingTests; ``during_descriptor`` runs after the first stat of a
    descriptor and before its fdinfo is read, where the kernel lets the number be reused.
    """

    def swap_once(self, folder, number, target, **kwargs):
        """The hook of ``during_descriptor``: the first time fdinfo of ``number`` is read, the descriptor is another file."""
        done = []
        def hook(pid, round, which):
            if which == str(number) and not done:
                done.append(1)
                self.reopen(folder, number, target, **kwargs)
        return hook

    # the discriminator: consistency refusals of descriptor()

    def test_a_number_reused_between_stat_and_fdinfo_for_an_unrelated_file_is_not_a_refusal(self):
        world = self.world()
        folder = self.quiet(world, 202)
        self.related(world, folder, 10)
        with self.driven(during_descriptor=self.swap_once(folder, 10, self.unrelated(world))) as run:
            records = self.capability(world).fds(202)
        self.assertEqual(records, [], 'the number is an unrelated file now: the source descriptor is closed')
        self.assertEqual(run.rounds(202), 1)
        self.assertSleeps(run, [])

    def test_a_number_reused_between_stat_and_fdinfo_for_the_source_is_a_changed_round_and_then_found(self):
        world = self.world()
        folder = self.quiet(world, 202)
        self.links(folder, self.unrelated(world), [10])
        with self.driven(during_descriptor=self.swap_once(folder, 10, world.source / 'alerts/alerts.json')) as run:
            records = self.capability(world).fds(202)
        self.assertEqual([record['fd'] for record in records], ['10'])
        self.assertEqual(run.rounds(202), 2)
        self.assertSleeps(run, self.SCHEDULE[:1])

    def test_a_number_reused_for_a_file_with_an_unknown_mount_is_a_changed_round_and_then_a_named_refusal(self):
        # The text is the same ('mount identity is unknown') for the reused number and for the real anomaly: the entry's own stat
        # tells them apart. Here it is first a reuse (the file behind the number changed), then the anomaly it turned out to be.
        world = self.world()
        folder = self.quiet(world, 202)
        self.links(folder, self.unrelated(world), [10])
        hook = self.swap_once(folder, 10, world.source / 'alerts/alerts.json', mount='98')
        with self.driven(during_descriptor=hook) as run, self.assertRaises(w.Refused) as caught:
            self.capability(world).fds(202)
        self.assertEqual(str(caught.exception), self.persistent('source FD mount identity is unknown', 202, 10))
        self.assertEqual(run.rounds(202), 1, 'pass 2 of round 1 saw the anomaly on a number that is no longer being swapped')
        self.assertSleeps(run, [])

    def test_a_descriptor_that_changes_its_own_fields_is_a_change_whatever_its_stat_says(self):
        # CHANGED is the one refusal that is a change even when the entry is still the same file: nothing else says the descriptor
        # is not what it was a moment ago. Once, it settles; every round, it never does.
        for every in (False, True):
            with self.subTest(every_round=every):
                world = self.world()
                folder = self.quiet(world, 202)
                self.related(world, folder, 10)
                reads = []
                def hook(pid, round, which):
                    if which != '10': return
                    reads.append(round)
                    if len(reads) % 2 == 0 and (every or len(reads) == 2):      # the post-check read of a classification
                        flags = '0100004' if len(reads) // 2 % 2 else '0100000'
                        self.close(folder, 10); self.links(folder, world.source / 'alerts/alerts.json', [10], flags=flags)
                with self.driven(during_descriptor=hook) as run:
                    if every:
                        with self.assertRaises(w.Refused) as caught:
                            self.capability(world).fds(202, reader=False)
                        self.assertEqual(str(caught.exception), self.expected(202, 'tail', '/usr/bin/tail', '10', 1))
                        self.assertEqual(run.rounds(202), self.ROUNDS)
                        self.assertSleeps(run, self.SCHEDULE)
                    else:
                        records = self.capability(world).fds(202, reader=False)
                        self.assertEqual([(record['fd'], record['flags']) for record in records], [('10', 0o100004)])
                        self.assertEqual(run.rounds(202), 2)
                        self.assertSleeps(run, self.SCHEDULE[:1])

    def test_a_persistent_refusal_that_a_stale_mount_row_caused_is_a_changed_round_not_a_refusal(self):
        # The mount table is read once per round. A row it gave a descriptor can be out of date by the time the descriptor is
        # judged; a refusal built on it is retried, and a refusal built on a table that still says the same thing is not.
        for moved in (True, False):
            with self.subTest(table_changes=moved):
                world = self.world()
                folder = self.quiet(world, 202)
                self.links(folder, world.source / 'alerts/alerts.json', [10])
                self.links(folder, self.unrelated(world), [20], mount='99')
                good = (folder / 'mountinfo').read_text() + self.table(world, ('99', '/', '/'))
                bad = (folder / 'mountinfo').read_text() + self.table(world, ('99', world.source, world.root))
                (folder / 'mountinfo').write_text(bad)          # mount 99 is rooted in the source: `unrelated` looks like an orphan of it
                def change(pid, round, number):
                    if number == '20' and moved and not getattr(change, 'done', False):
                        change.done = True
                        (folder / 'mountinfo').write_text(good)
                capability = self.capability(world)
                with self.driven(before_descriptor=change) as run:
                    if moved:
                        records = capability.fds(202, reader=False)
                        self.assertEqual([record['fd'] for record in records], ['10'])
                        self.assertEqual(run.rounds(202), 2)
                        self.assertSleeps(run, self.SCHEDULE[:1])
                    else:
                        with self.assertRaises(w.Refused) as caught:
                            capability.fds(202, reader=False)
                        self.assertEqual(str(caught.exception), self.persistent('orphan or unknown protected source FD', 202, 20))
                        self.assertEqual(run.rounds(202), 0)

    def test_a_mount_id_reused_within_a_round_is_read_fresh_and_is_a_changed_round_not_a_refusal(self):
        # The kernel hands out the lowest free mount id: the id the table of this round maps to one device can name another by the
        # time a descriptor asks. One fresh read decides; the row the descriptor first met stays among the used ones, so the round
        # that relied on it is a changed round. A table that still says another device after that read is a real anomaly.
        wrong = '99 0 8:99 / / rw - ext4 fixture rw\n'
        for table_changes in (True, False):
            with self.subTest(table_changes=table_changes):
                world = self.world()
                folder = self.quiet(world, 202)
                source = world.source / 'alerts/alerts.json'
                self.links(folder, source, [10], mount='1')
                self.links(folder, source, [20], mount='99')
                (folder / 'mountinfo').write_text((folder / 'mountinfo').read_text() + wrong)
                def mounted(pid, round, number):
                    if number == '20' and table_changes and not getattr(mounted, 'done', False):
                        mounted.done = True
                        (folder / 'mountinfo').write_text((folder / 'mountinfo').read_bytes().decode().replace(wrong, self.table(world, ('99', '/', '/'))))
                with self.reading(202) as reads, self.driven(before_descriptor=mounted) as run:
                    if table_changes:
                        records = self.capability(world).fds(202, reader=False)
                        self.assertEqual([(record['fd'], record['mount']) for record in records], [('10', 1), ('20', 99)])
                        self.assertEqual(run.rounds(202), 2, 'round 1 relied on the row that is gone: a changed round')
                        self.assertSleeps(run, self.SCHEDULE[:1])
                        self.assertEqual(len(reads), 3 + 2, 'round 1: the table, the fresh read, the end check; round 2: the table and the end check')
                    else:
                        with self.assertRaises(w.Refused) as caught:
                            self.capability(world).fds(202, reader=False)
                        self.assertEqual(str(caught.exception), self.persistent('source FD mount device differs from fstat', 202, 20))
                        self.assertEqual(run.rounds(202), 0)
                        self.assertEqual(len(reads), 3, 'the table, the one fresh read, and the check that the table did not change under the refusal')

    # a persistent anomaly is refused at once and names the process and the descriptor

    def test_every_persistent_refusal_names_the_process_and_the_descriptor(self):
        def hardlink(world, folder, capability, number):
            os.link(world.source / 'alerts/alerts.json', world.root / 'foreign')      # after the closed group was taken
        def other_log(world, folder, capability, number):
            (world.source / 'ossec.log').write_text('not an alert')
        cases = (
            ('unknown source FD metadata', lambda world, folder, n: (folder / 'fdinfo' / n).write_text('pos:\tx\nflags:\t0100000\nmnt_id:\t1\nino:\t1\n'), {}),
            ('unknown source FD flags', lambda world, folder, n: (folder / 'fdinfo' / n).write_text(
                'pos:\t0\nflags:\t9\nmnt_id:\t1\nino:\t%d\n' % (folder / 'fd' / n).stat().st_ino), {}),
            ('source FD inode/offset metadata differs', lambda world, folder, n: (folder / 'fdinfo' / n).write_text(
                'pos:\t%d\nflags:\t0100000\nmnt_id:\t1\nino:\t%d\n' % (1 << 63, (folder / 'fd' / n).stat().st_ino)), {}),
            ('source FD has an outside hardlink alias', lambda world, folder, n: os.link(world.source / 'alerts/alerts.json', world.root / 'foreign'), {}),
            ('native reader has a writable or opaque source FD', lambda world, folder, n: (folder / 'fdinfo' / n).write_text(
                'pos:\t0\nflags:\t0100002\nmnt_id:\t1\nino:\t%d\n' % (folder / 'fd' / n).stat().st_ino), {'reader': True}),
            ('source FD mount does not expose a closed source alias', lambda world, folder, n: (
                (folder / 'root').unlink(), (folder / 'root').symlink_to(world.root / 'nothing-here')), {}),
        )
        for text, change, kwargs in cases:
            with self.subTest(text=text):
                world = self.world()
                (world.root / 'nothing-here').mkdir()
                folder = self.quiet(world, 202)
                capability = self.capability(world)
                self.related(world, folder, 10)
                change(world, folder, '10')
                with self.driven() as run, self.assertRaises(w.Refused) as caught:
                    capability.fds(202, **({'reader': False} | kwargs))
                self.assertEqual(str(caught.exception), self.persistent(text, 202, 10))
                self.assertEqual(run.rounds(202), 0, 'refused inside the first round: no retry, no wait')
                self.assertSleeps(run, [])
        # a source group that holds a file that is not an alert, for the native reader (raised by group(), through descriptor())
        world = self.world()
        (world.source / 'ossec.log').write_text('not an alert')
        folder = self.quiet(world, 202)
        capability = self.capability(world)
        self.links(folder, world.source / 'ossec.log', [10])
        with self.assertRaises(w.Refused) as caught:
            capability.fds(202, reader=True)
        self.assertEqual(str(caught.exception), self.persistent('unknown non-alert native reader source group', 202, 10))

    def test_an_entry_that_is_not_a_number_is_named_as_it_is_written_and_cleaned(self):
        world = self.world()
        folder = self.host(world, 202)
        self.appear(folder, 'a"{}\\z')
        with self.assertRaises(w.Refused) as caught:
            self.capability(world).fds(202)
        message = str(caught.exception)
        self.assertEqual(message, self.persistent('unknown source FD entry', 202, 'a????z'))
        self.assertEqual(w.typed_error('refused', message)['error'], message)

    def test_the_named_refusal_is_typed_clean_bounded_and_read_whole_by_both_consumers(self):
        error_pattern, disclosed_pattern = self.consumers()
        world = self.world()
        pid = 1234567
        folder = self.quiet(world, pid, '/' + 'e' * 499)
        (folder / 'comm').write_bytes('a"{}\\é中z'.encode('utf-8') + b'\n')
        capability = self.capability(world)
        longest = 'source FD mount does not expose a closed source alias'
        for text in w.ReaderSource.CONSISTENCY + (longest, 'native reader has a writable or opaque source FD'):
            with self.subTest(text=text):
                message = capability.named(text, 9999999999, '9' * 25)
                self.assertTrue(message.startswith(text + ': pid=9999999999 comm=['), message)
                self.assertTrue(message.endswith(' fd=...' + '9' * 7), message)
                self.assertLessEqual(len(message), 300)
                self.assertLessEqual(len(message), len(text) + 2 + 125 + 14)
                self.assertEqual(w.typed_error('refused', message)['error'], message)
                self.assertTrue(message.isascii())
                self.assertFalse(set(message) & set('"{}\\'))
                printed = json.dumps(w.typed_error('refused', message))
                self.assertEqual(re.search(error_pattern, printed).group(0), message)
                line = 'ok: [host] => {"msg": "Wazuh coordinator refusal: central refused: %s"}' % message
                self.assertEqual(re.search(disclosed_pattern, line).group(1), 'central refused: ' + message)
        hostile = capability.named(longest, pid, '1')
        self.assertIn('comm=[a??????z] exe=[...' + 'e' * 77 + '] fd=1', hostile)

    def test_the_refusal_names_nothing_the_process_controls_but_comm_exe_and_the_descriptor_number(self):
        world = self.world()
        folder = self.quiet(world, 202)
        sentinel = secrets.token_hex(12)
        (folder / 'cmdline').write_bytes(('tail\0--sentinel=' + sentinel + '\0').encode())
        (folder / 'environ').write_bytes(('SECRET=' + sentinel + '\0').encode())
        target = world.root / ('unrelated-' + sentinel)
        target.write_text('x')
        self.links(folder, target, [10], flags='9')
        with self.assertRaises(w.Refused) as caught:
            self.capability(world).fds(202)
        self.assertEqual(str(caught.exception), self.persistent('unknown source FD flags', 202, 10))
        self.assertNotIn(sentinel, str(caught.exception))

    # the refusal a table-driven reading of every class gives

    def test_judge_applies_the_class_of_every_refusal_descriptor_can_raise(self):
        # The table is the guard's (wazuh_transaction_test.ReaderSourceClassificationGuardTests): a refusal added to descriptor() is in
        # it or that guard fails, and then it is driven here. descriptor() is replaced by one that raises the text after the first stat,
        # exactly where the real one raises it; the entry is then left as it was, replaced by another file, or closed.
        guard = existing.ReaderSourceClassificationGuardTests
        texts = [(text, 'persistent') for text in guard.PERSISTENT] + [(text, 'consistency') for text in guard.CONSISTENCY]
        for text, kind in texts:
            for what in ('unchanged', 'replaced by another file', 'closed'):
                with self.subTest(text=text, entry=what):
                    world = self.world()
                    folder = self.quiet(world, 202)
                    self.related(world, folder, 10)
                    capability = self.capability(world)
                    cycle = w.FdRound(folder)
                    def refusing(pid, number, reader=False, producer=False, cycle=None):
                        cycle.seen[number] = capability.identity((folder / 'fd' / number).stat())
                        if what == 'replaced by another file': self.reopen(folder, 10, self.unrelated(world))
                        elif what == 'closed': self.close(folder, 10)
                        raise w.Refused(text)
                    with mock.patch.object(capability, 'descriptor', side_effect=refusing):
                        if kind == 'consistency' and (what != 'unchanged' or text == w.ReaderSource.CHANGED):
                            self.assertEqual(capability.judge(202, '10', False, False, cycle)[0], 'moved')
                        else:
                            with self.assertRaises(w.Refused) as caught:
                                capability.judge(202, '10', False, False, cycle)
                            self.assertEqual(str(caught.exception), self.persistent(text, 202, 10))

    def test_judge_turns_a_refusal_into_a_retry_only_for_a_mount_row_that_descriptor_relied_on(self):
        # The refusal of a descriptor is a changed round when the mount row IT relied on has changed (FdRound.stale(number)), and a
        # verdict when only another descriptor's row changed. Both descriptors are refused with the same persistent text.
        world = self.world()
        folder = self.quiet(world, 202)
        self.related(world, folder, 10, 11)
        (folder / 'mountinfo').write_text(self.table(world, ('1', '/', '/'), ('2', '/var', '/mnt')))
        capability = self.capability(world)
        device = capability.device_name(world.source.stat().st_dev)
        cycle = w.FdRound(folder)
        changed = self.table(world, ('1', '/', '/'), ('2', '/srv', '/mnt'))
        def refusing(pid, number, reader=False, producer=False, cycle=None):
            cycle.seen[number] = capability.identity((folder / 'fd' / number).stat())
            cycle.row(number, '1' if number == '10' else '2', device)       # what this descriptor's classification relied on
            if number == '11': (folder / 'mountinfo').write_text(changed)  # ... and mount 2's row changes under descriptor 11 only
            raise w.Refused('orphan or unknown protected source FD')
        with mock.patch.object(capability, 'descriptor', side_effect=refusing):
            self.assertEqual(capability.judge(202, '11', False, False, cycle)[0], 'moved',
                             'its own row is no longer what the process says: a changed round')
            with self.assertRaises(w.Refused) as caught:
                capability.judge(202, '10', False, False, cycle)
        self.assertEqual(str(caught.exception), self.persistent('orphan or unknown protected source FD', 202, 10),
                         'its row did not change; the change of another descriptor\'s row does not clear its refusal')

    def test_judge_lets_a_refusal_that_names_its_process_through_as_it_is(self):
        world = self.world()
        folder = self.quiet(world, 202)
        self.related(world, folder, 10)
        capability = self.capability(world)
        text = capability.exceeds(202, 16385, 16384, 'classified')
        with mock.patch.object(capability, 'descriptor', side_effect=w.Refused(text)):
            with self.assertRaises(w.Refused) as caught:
                capability.judge(202, '10', False, False, w.FdRound(folder))
        self.assertEqual(str(caught.exception), text)

    def test_a_vanished_descriptor_is_a_change_only_if_it_could_have_aliased_the_source(self):
        # ENOENT after the first stat: the identity says whether anything is lost. A socket or a file of another filesystem is not.
        for kind, expected in (('a pipe', 'gone'), ('a regular file of another filesystem', 'gone'), ('a related file', 'moved')):
            with self.subTest(vanished=kind):
                world = self.world()
                folder = self.quiet(world, 202)
                if kind == 'a related file': self.related(world, folder, 10)
                else: self.entry(world, folder, kind, 10)
                capability = self.capability(world)
                cycle = w.FdRound(folder)
                def vanishing(pid, number, reader=False, producer=False, cycle=None):
                    cycle.seen[number] = capability.identity((folder / 'fd' / number).stat())
                    raise FileNotFoundError(number)
                with mock.patch.object(capability, 'descriptor', side_effect=vanishing):
                    self.assertEqual(capability.judge(202, '10', False, False, cycle)[0], expected)

    # the end of the chain: source_users

    def test_an_unrelated_busy_process_does_not_refuse_the_admission_and_one_that_holds_the_source_is_refused_for_that(self):
        # kjelly/pilot#604 as the operator met it: Reader.source_users scans every process of the host. A process with nothing to do with
        # the source whose table keeps changing (Prometheus, wazuh-modulesd) refused the whole admission with the settling text.
        for holds in (False, True):
            with self.subTest(unrelated_process_holds_the_source=holds):
                world = self.world()
                canonical = native_model.process(world.proc, world.source, 101, '/usr/sbin/rsyslogd', opened=True)
                busy = native_model.process(world.proc, world.source, 202, '/usr/bin/prometheus', opened=holds)
                central = Journal(world.root / 'private')
                reader = w.Reader(central)
                reader.PROC = world.proc
                steps = []
                def churn(pid, round):
                    if pid != 202: return
                    steps.append(round)
                    self.close(busy, 400 + round - 1)
                    self.entry(world, busy, self.QUIET[round % len(self.QUIET)], 400 + round)
                with self.driven(after_classification=churn) as run:
                    if holds:
                        with self.assertRaisesRegex(w.Refused, 'unowned process'):
                            reader.source_users(self.STATE, world.source, 101)
                    else:
                        reader.source_users(self.STATE, world.source, 101)
                self.assertTrue(steps, 'the busy process was scanned while its table changed')
                self.assertSleeps(run, [])

    # the expensive stage is bounded per pass

    def test_what_appears_in_pass_2_cannot_push_a_table_that_was_at_the_bound_over_it(self):
        with mock.patch.object(w.ReaderSource, 'FD_EXPENSIVE_BOUND', 10):
            world = self.world()
            folder = self.host(world, 202)                                  # the record: 1 of the 10
            self.links(folder, self.unrelated(world), range(100, 109))       # 9 same-filesystem files: 10 in all, exactly the bound
            capability = self.capability(world)
            def appear(pid, round):
                if round == 1: self.links(folder, self.unrelated(world), [150])
            with self.driven(after_classification=appear) as run:
                self.assertEqual([record['fd'] for record in capability.fds(202)], ['5'])
            self.assertEqual(run.rounds(202), 1)
            self.assertSleeps(run, [])

    def test_a_pass_2_that_is_itself_over_the_bound_is_refused_not_skipped(self):
        with mock.patch.object(w.ReaderSource, 'FD_EXPENSIVE_BOUND', 10):
            world = self.world()
            folder = self.host(world, 202)
            capability = self.capability(world)
            def appear(pid, round):
                if round == 1: self.links(folder, self.unrelated(world), range(150, 165))
            with self.driven(after_classification=appear), self.assertRaises(w.Refused) as caught:
                capability.fds(202)
            self.assertEqual(str(caught.exception), 'source FD count exceeds bound: pid=202 comm=[tail] exe=[/usr/bin/tail] '
                                                    'count=11 bound=10 kind=classified')


class RunnerEnvironmentTests(unittest.TestCase):
    """kjelly/pilot#534: the Runner adds an environment only to the call that asks for it."""
    SHOW=['sh','-c','printf "%s,%s" "${TZ-unset}" "$LC_ALL"']

    def run_with(self,zone,**kwargs):
        environment=dict(os.environ)
        environment.pop('TZ',None)
        if zone:environment['TZ']=zone
        with mock.patch.dict(os.environ,environment,clear=True):
            return w.Runner().run(self.SHOW,**kwargs).stdout

    def test_only_the_call_that_asks_runs_under_utc(self):
        self.assertEqual(w.PINNED_HELPER_ENV,{'TZ':'UTC'})
        self.assertEqual(self.run_with('Asia/Taipei'),'Asia/Taipei,C')
        self.assertEqual(self.run_with('Asia/Taipei',env=w.PINNED_HELPER_ENV),'UTC,C')
        self.assertEqual(self.run_with(None),'unset,C')
        self.assertEqual(self.run_with(None,env=w.PINNED_HELPER_ENV),'UTC,C')

    def test_the_environment_of_one_call_does_not_leak_into_the_next_or_into_the_process(self):
        self.run_with('Asia/Taipei',env=w.PINNED_HELPER_ENV)
        self.assertEqual(self.run_with('Asia/Taipei'),'Asia/Taipei,C')
        self.assertEqual(w.PINNED_HELPER_ENV,{'TZ':'UTC'},'the shared mapping is never mutated')

    def test_a_json_probe_passes_the_environment_through(self):
        with mock.patch.dict(os.environ,{'TZ':'Asia/Taipei'}):
            value=w.Runner().json(['sh','-c','printf \'{"tz":"%s"}\' "$TZ"'],env=w.PINNED_HELPER_ENV)
        self.assertEqual(value,{'tz':'UTC'})


if __name__=='__main__':unittest.main(verbosity=2)
