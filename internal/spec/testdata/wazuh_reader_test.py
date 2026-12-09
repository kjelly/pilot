"""Reader custody controls: real files/tar/renames, declared native unit substitutes.

These do not certify systemd, native queue-save, Wazuh rotation or delivery.
The paired isolated native engine experiment and full candidate target evidence
are independently required.
"""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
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
            layout=w.ScopeLayout.inspect({str(source):'directory'},root/'private')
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
