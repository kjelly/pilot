"""Whole production recovery callers with real journals/archives/files.

Only Docker/Compose/indexer and rsyslog account/software observations are native
models. No rollback, source, boundary, artifact, namespace or outcome guard is
replaced. This does not certify a VM, image payload, systemd or delivery.
"""
import copy
from fractions import Fraction
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest import mock
import yaml
import wazuh_transaction_test as existing
import wazuh_reader_model as native_model
w=existing.w


class Interrupted(BaseException):
    pass


class SimulatedTime:
    """What the coordinator module sees as its `time`: a clock only the coordinator's own sleep advances.

    Installed on the coordinator module alone (mock.patch.object(w, 'time', clock)), never on the shared time
    module: subprocess, unittest and the fixture's real du/tar sleep through the real module, so they cannot move
    this clock. Exact arithmetic (Fraction), so a wait of SETTLE_WAIT seconds measures exactly SETTLE_WAIT
    whatever the clock read before. Everything but monotonic and sleep is the real time module's.
    """
    def __init__(self):
        self.now,self.hooks,self.waiting=Fraction(0),[],None
    def monotonic(self):
        return self.now
    def sleep(self,seconds):
        self.now+=Fraction(seconds)
        for hook in self.hooks:hook(self.now)
    def __getattr__(self,name):
        return getattr(time,name)


def fixture(root, failure='partial', mode='disabled', retained=True, engine=None):
    """engine is the native_model.Rsyslog behind the real Reader.qualify (never a stub)."""
    library=w
    managed=root/'managed';project=managed/'wazuh-docker-4.14.1/single-node'
    project.mkdir(parents=True)
    docker=root/'docker';volume=docker/'volumes/single-node_logs/_data';volume.mkdir(parents=True)
    document=volume/'document.json';document.write_text(json.dumps({'baseline':'old'}))
    (volume/'alerts/2026/Nov').mkdir(parents=True)
    (volume/'alerts/alerts.json').write_text('old alert\n')
    os.link(volume/'alerts/alerts.json',volume/'alerts/2026/Nov/dated.json')
    compose=project/'docker-compose.yml'
    def graph(release):
        return {'services':{service:{'image':'wazuh/'+service.replace('.','-')+':'+release}
                            for service in library.SERVICES}}
    compose.write_text(yaml.safe_dump(graph('4.14.1'),sort_keys=False))
    profile=root/'profile.json'
    if mode!='never':
        profile.write_text(json.dumps({'enabled':mode=='enabled','transport':'tcp','source':str(volume)}))
    spool=root/'spool'
    if retained and mode!='never':
        spool.mkdir(mode=0o700);(spool/'state').mkdir(mode=0o700)
        native_model.cursor(spool,volume) if mode=='enabled' else (spool/'state'/'native-offset').write_text('old offset')
        (spool/'wazuh_alerts.00000001').write_text('CURRENT retained queue')
    proc=root/'empty-proc';proc.mkdir();native_model.proc_root(proc,volume)
    maps=lambda loaded:engine.maps(imfile=loaded) if engine else None

    class Native:
        def __init__(self):
            self.release='4.14.1';self.present=set(library.SERVICES)
            self.running=set(library.SERVICES);self.failure=failure
            self.events=[];self.canary=None;self.foreign_volume=False
            self.foreign_consumer=False;self.cached_old=True;self.boundary_fail=False
            self.unit_starts=[];self.policy='unchanged'  # starts the transaction asked for; the static native policy
            self.unit_calls=[];self.unit_process={'pid':1073741824,'start':'123','boot':'modeled-boot',
                'exe':'/usr/sbin/rsyslogd','argv':['/usr/sbin/rsyslogd','-n','-iNONE'],
                'executable_sha256':'a'*64,'uid':[102]*4,'gid':[104]*4,'mac':'rsyslogd(enforce)'}
            self.service={'ActiveState':'active','MainPID':'1073741824','InvocationID':'invocation-123',
                'ControlGroup':'/fixture','Result':'success','ExecMainCode':'0','ExecMainStatus':'0',
                'ExecMainStartTimestampMonotonic':'123','ExecMainExitTimestampMonotonic':'0',
                'ControlPID':'0','Job':''}
            self.socket={'ActiveState':'active','Job':'','Result':'success'}
            self.kernel=root/'unit-unix';self.kernel.write_text('Num RefCount Protocol Flags Type St Inode Path\n')

        def phase(self):
            item=central.active()
            return item['phase'] if item else 'idle'
        def proc_model(self):
            import shutil
            for entry in proc.iterdir():
                if entry.name.isdecimal():shutil.rmtree(entry)
            if self.service['ActiveState']=='active':
                native_model.process(proc,volume,int(self.service['MainPID']),opened=mode=='enabled',maps=maps(mode=='enabled'))
        def external_restart(self,**changes):
            """Somebody else (an operator, a package maintainer script, a watchdog) restarts rsyslog: a new invocation
            that the transaction did not start. Never through units.start, so unit_starts/unit_calls do not see it."""
            self.unit_process['pid']+=7
            stamp=str(int(self.unit_process['start'])+50)
            self.unit_process.update(start=stamp,**changes)
            self.service.update(ActiveState='active',MainPID=str(self.unit_process['pid']),
                InvocationID='invocation-external-'+stamp,Result='success',ExecMainStartTimestampMonotonic=stamp,
                ExecMainExitTimestampMonotonic='0',ExecMainCode='0',ExecMainStatus='0',ControlPID='0',Job='')
            self.socket.update(ActiveState='active',Job='',Result='success')
            self.proc_model()
        def external_stop(self,crash=False):
            """Somebody else stops rsyslog (or it dies): the units are down, no process, nothing the transaction did."""
            state='failed' if crash else 'inactive'
            self.service.update(ActiveState=state,MainPID='0',Job='',Result='signal' if crash else 'success',
                ExecMainCode='2' if crash else '1',ExecMainStatus='11' if crash else '0',
                ExecMainExitTimestampMonotonic=str(int(self.unit_process['start'])+1))
            self.socket.update(ActiveState=state,Job='')
            self.proc_model()
        def event(self,kind,name):
            self.events.append((kind,name,self.phase()))
        def image(self,service,release):
            digit=str(library.SERVICES.index(service)+(1 if release=='4.14.1' else 4))
            identity='sha256:'+digit*64
            return {'Id':identity,'Size':1024,'RepoDigests':['wazuh/'+service.replace('.','-')+'@'+identity]}
        def config_hash(self,service,release):
            return hashlib.sha256(json.dumps(graph(release)['services'][service],sort_keys=True).encode()).hexdigest()
        def container(self,service):
            return {'Id':'container-'+service,'Image':self.image(service,self.release)['Id'],
                'State':{'Running':service in self.running},
                'Config':{'Image':'wazuh/'+service.replace('.','-')+':'+self.release,'Labels':{
                    'com.docker.compose.project':'single-node','com.docker.compose.service':service,
                    'com.docker.compose.project.working_dir':str(project),
                    'com.docker.compose.project.config_files':str(compose),
                    'com.docker.compose.config-hash':self.config_hash(service,self.release)}},
                'Mounts':[{'Type':'volume','Name':'single-node_logs','Source':str(volume),
                           'Destination':'/var/ossec/logs' if service=='wazuh.manager' else '/data'}]}
        def run(self,argv,**kwargs):
            argv=[str(value) for value in argv]
            if argv[:3]==['runuser','-u','syslog']:
                if Path(argv[-1])!=volume/'alerts/alerts.json' or not os.access(argv[-1],os.R_OK):
                    raise library.Refused('modeled native syslog source access failed')
                return subprocess.CompletedProcess(argv,0,'','')
            if engine is not None and engine.run(argv) is not None:
                return engine.run(argv)
            if argv[:2]==['/usr/local/libexec/pilot-wazuh-delivery','local']:
                if self.running!=set(library.SERVICES) or self.service['ActiveState']!='active':
                    raise library.Refused('modeled native local C11 unavailable')
                self.event('native-proof','local-c11-'+self.service['MainPID'])
                return subprocess.CompletedProcess(argv,0,'native local C11 leaf','')
            if argv[0]!='docker':
                if argv[0] not in ('du','tar'):
                    raise AssertionError('undeclared controller native command '+repr(argv))
                return library.Runner().run(argv,**kwargs)
            text=''
            if argv[1]=='info':text=str(docker)
            elif argv[1]=='ps':
                selected=set(self.present)
                if 'label=com.docker.compose.service=wazuh.manager' in argv:selected &= {'wazuh.manager'}
                # kjelly/pilot#559: docker applies `--filter name=<regex>` and `--filter id=<prefix>` to the container itself; the modeled
                # stack has no known source observer, so those lookups select nothing (they must not return every container).
                for value in argv:
                    if value.startswith('name='):selected={service for service in selected if re.search(value[5:],'/container-'+service)}
                    if value.startswith('id='):selected={service for service in selected if ('container-'+service).startswith(value[3:])}
                text='\n'.join('container-'+service for service in sorted(selected))
                if self.foreign_consumer and any(value.startswith('volume=') for value in argv):
                    text+='\nforeign-container'
            elif argv[1:3]==['image','save']:
                destination=Path(argv[argv.index('--output')+1])
                with tarfile.open(destination,'x') as output:
                    payload=b'explicit synthetic native image archive'
                    member=tarfile.TarInfo('modeled-image');member.size=len(payload)
                    output.addfile(member,io.BytesIO(payload))
            elif argv[1:3]==['image','load']:
                self.event('effect','image-load');self.cached_old=True
            elif argv[1:3]==['image','tag']:
                if not self.cached_old:raise AssertionError('old image required before retained image load')
            elif argv[1]=='pull':pass
            elif argv[1]=='compose':
                if 'config' in argv:
                    value=yaml.safe_load(kwargs['input'])
                    service=argv[-1]
                    text=service+' '+hashlib.sha256(json.dumps(value['services'][service],sort_keys=True).encode()).hexdigest()
                elif 'stop' in argv:
                    self.event('effect','compose-stop');self.running.clear()
                elif 'up' in argv:
                    release=yaml.safe_load(compose.read_text())['services']['wazuh.manager']['image'].rsplit(':',1)[1]
                    self.event('effect','compose-up-'+release)
                    if release=='4.14.9' and self.failure:
                        self.present.clear();self.running.clear();self.release=release
                        document.write_text(json.dumps({'baseline':'target-only'}))
                        if self.failure=='interrupt':raise Interrupted('controller lost after partial replacement')
                        raise library.Refused('native Compose removed manager before target creation failed')
                    self.release=release;self.present=set(library.SERVICES);self.running=set(library.SERVICES)
            elif argv[1]=='stop':
                self.event('effect','stop');self.running.clear()
            elif argv[1]=='rm':
                self.event('effect','remove');self.present.clear()
            elif argv[1]=='exec':
                if argv[-1]=='info':text='WAZUH_VERSION="v'+self.release+'"\n'
                elif argv[-1]=='status':
                    text='\n'.join('wazuh-'+name+' is running...' for name in
                        ('modulesd','logcollector','remoted','analysisd','execd','db','authd','apid'))
                    text+='\nwazuh-clusterd not running...\n'
                    return subprocess.CompletedProcess(argv,1,text,'')
                elif argv[-1]=='-l':text='   ID: 001, Name: retained-agent, IP: any, Active\n'
                elif '-i' in argv and 'agent_control' in argv[-3]:
                    text='Agent ID: 001\nClient version: Wazuh v4.14.9\n'
                elif '-i' in argv and kwargs.get('input'):
                    if self.running!=set(library.SERVICES):raise AssertionError('canary before restored availability')
                    self.canary={'full_log':kwargs['input'],'rule':{'id':'5760'},'agent':{'id':'000'}}
                    self.event('native-proof','canary')
                else:raise AssertionError('undeclared Docker command '+repr(argv))
            else:raise AssertionError('undeclared Docker command '+repr(argv))
            return subprocess.CompletedProcess(argv,0,text,'')
        def json(self,argv,**kwargs):
            argv=[str(value) for value in argv]
            if argv[1:3]==['compose','--project-name']:
                return yaml.safe_load(kwargs['input'])
            if argv[1]=='inspect':
                requested=argv[2:]
                return [self.container(service) for service in library.SERVICES if service in self.present
                    and ('container-'+service in requested or 'single-node-'+service+'-1' in requested)]
            if argv[1:3]==['image','inspect']:
                value=argv[-1]
                for release in ('4.14.1','4.14.9'):
                    for service in library.SERVICES:
                        info=self.image(service,release)
                        if value in (info['Id'],'wazuh/'+service.replace('.','-')+':'+release):
                            if release=='4.14.1' and not self.cached_old:raise AssertionError('uncached old image queried before load')
                            return [info]
                raise AssertionError(value)
            if argv[1:3]==['volume','inspect']:
                return [{'Driver':'foreign' if self.foreign_volume else 'local','Options':None,
                    'Labels':{'com.docker.compose.project':'single-node'},'Mountpoint':str(volume)}]
            if 'curl' in argv:
                url=argv[-1]
                if '_cluster' in url:return {'status':'green'}
                if 'size=1&sort=' in url:
                    return {'hits':{'hits':[{'_index':'alerts','_id':'old','_source':json.loads(document.read_text())}]}}
                if '/_doc/' in url:return {'_source':json.loads(document.read_text())}
                return {'hits':{'hits':[{'_index':'alerts','_id':'canary','_source':self.canary}]}}
            if argv[-1] in ('/usr/share/wazuh-dashboard/plugins/wazuh/package.json','/usr/share/wazuh-indexer/VERSION.json'):
                return {'version':self.release}
            raise AssertionError('undeclared native JSON '+repr(argv))


    def unit_model(native):
        """Actual StopProof with explicit native properties/private namespaces."""
        class Systemd:
            def run(self,argv,**kwargs):
                assert argv==['systemctl','stop','--no-block','syslog.socket','rsyslog.service']
                native.unit_calls.append(('systemctl-stop',True))
                native.service.update(ActiveState='inactive',MainPID='0',ExecMainCode='1',
                    ExecMainStatus='0',ExecMainExitTimestampMonotonic=str(int(native.unit_process['start'])+1))
                native.socket['ActiveState']='inactive'
                import shutil
                for entry in proc.iterdir():
                    if entry.name.isdecimal():shutil.rmtree(entry)
                return subprocess.CompletedProcess(argv,0,'','')
        units=library.ReaderUnits(Systemd())
        units.show=lambda name:native.service if name==units.SERVICE else native.socket
        units.process=lambda pid:dict(native.unit_process)
        units.boundary=lambda proof:None  # immutable native policy/software leaf
        def proof(**kwargs):
            return {'schema':2,'boot':'native-boot-leaf','prestart':None,'process':dict(native.unit_process),'invocation':native.service['InvocationID'],
                'start_monotonic':native.service['ExecMainStartTimestampMonotonic'],
                'cgroup':'/fixture','units':{'native-policy':native.policy},'fragments':{}}
        units.admit=proof
        actual_stop=units.stop
        def stop(value,requested=False):
            native.unit_calls.append(('stop-proof',requested))
            original=library.Path
            def paths(value):
                if str(value)=='/proc/net/unix':return native.kernel
                if str(value)=='/proc':return proc
                if str(value)=='/sys/fs/cgroup':return root/'empty-cgroup'
                return original(value)
            with mock.patch.object(library,'Path',paths):
                result=actual_stop(value,requested=requested)
            import shutil
            for entry in proc.iterdir():
                if entry.name.isdecimal():shutil.rmtree(entry)
            if central.interrupt=='after-stop':
                central.interrupt=None;raise Interrupted('after exact stop before durable stopped phase')
            return result
        units.stop=stop
        def start(value):
            native.unit_starts.append(value['process']['pid'])
            native.unit_process['pid']+=1
            stamp=str(int(native.unit_process['start'])+2);native.unit_process['start']=stamp
            native.service.update(ActiveState='active',MainPID=str(native.unit_process['pid']),
                InvocationID='invocation-'+stamp,ExecMainStartTimestampMonotonic=stamp,
                ExecMainExitTimestampMonotonic='0',ExecMainCode='0',ExecMainStatus='0',Job='')
            native.socket.update(ActiveState='active',Job='')
            native_model.cursor(spool,volume)
            import shutil
            for entry in proc.iterdir():
                if entry.name.isdecimal():shutil.rmtree(entry)
            native_model.process(proc,volume,native.unit_process['pid'],maps=maps(True))
            return dict(native.unit_process)
        units.start=start  # declared qualified native start observation leaf
        return units

    class Central(library.Central):
        def __init__(self):
            super().__init__(root=root/'private',managed_root=managed,runner=Native())
            self.interrupt=None;self.stopping_count=0;self.stop_at=None
        def make_reader(self,checker_hash='',request=None,ack=False):
            reader=library.Reader(self,checker_hash,request,ack)
            reader.PROFILE=profile;reader.SPOOL=spool;reader.CONFIG=root/'owned-config';reader.PROC=proc
            if mode=='enabled' and not reader.CONFIG.exists():reader.CONFIG.write_text('canonical declared native config leaf')
            def observe(loaded=True):
                self.r.event('observe','reader-'+('loaded' if loaded else 'cold'))
                if self.r.boundary_fail:raise library.Refused('native reader observation unavailable')
                # Native fact (pilot-wazuh-heartbeat inspect_reader, R2c on 19cfe69b): the helper reports
                # the live rsyslog MainPID in EVERY mode, including disabled and never-configured.
                value={'schema':2,'mode_candidate':mode,'files':{},'profile':None,'pid':int(self.r.service['MainPID']),
                       'resources':[],'authorization':'UNVALIDATED_OBSERVATIONS'}
                if mode!='never':
                    value.update(files={str(profile):library.digest(profile)},profile=json.loads(profile.read_text()),
                                 profile_sha256=library.digest(profile))
                if mode=='enabled':
                    value['resources']=native_model.resources(volume,spool,reader.CONFIG)
                    value['files'][str(reader.CONFIG)]=library.digest(reader.CONFIG)
                return value
            reader.observe=observe
            # The running rsyslogd as /proc shows it. Only an enabled reader has loaded imfile; a disabled
            # or never-configured host runs the same daemon with no imfile mapping and no source FD.
            # Reader.qualify is the production code over the engine's declared native leaves.
            native_model.process(proc,volume if volume.exists() else root,int(self.r.service['MainPID']),
                opened=mode=='enabled' and volume.exists(),maps=maps(mode=='enabled'))
            if mode=='enabled':
                reader.units=unit_model(self.r)
                reader.verify_tools=lambda:None  # native installed-tool identity leaf
                def fds(pid,source,drained=False):
                    info=(Path(source)/'alerts/alerts.json').stat()
                    return [{'device':info.st_dev,'inode':info.st_ino,'size':info.st_size,'position':info.st_size}]
                reader.fds=fds

            return reader
        def write(self,item,phase):
            if phase=='stopping':self.stopping_count+=1
            if self.interrupt=='before-intent' and phase=='recovering':
                self.interrupt=None;raise Interrupted('before recovery intent')
            super().write(item,phase)
            self.r.events.append(('write',phase,phase))
            if 'reader' in item:self.r.events.append(('reader-state',item['reader']['phase'],phase))
            if self.interrupt in ('exposure','stop-intent') and item.get('reader',{}).get('phase')==(
                    'exposure-intent' if self.interrupt=='exposure' else 'reader-stop-intent'):
                self.interrupt=None;raise Interrupted('after durable reader effect intent')

            if self.stop_at and item.get('reader',{}).get('phase')==self.stop_at:
                # Stop right after the journal durably holds this reader phase (a controller lost at that point).
                self.stop_at=None;raise Interrupted('after the durable reader phase')
            if self.interrupt=='producers-stopped' and item.get('reader',{}).get('phase')=='producers-stopped':
                # The journal native run 19cfe69b stranded (R2c): producers stopped, first reader boundary not run.
                self.interrupt=None;raise Interrupted('after producers stopped, before the first reader boundary')

            if self.interrupt=='after-intent' and phase=='recovering':
                self.interrupt=None;raise Interrupted('after recovery intent')
            if self.interrupt=='stopping' and phase=='stopping' and self.stopping_count==2:
                self.interrupt=None;raise Interrupted('incomplete archives before switch')
            if self.interrupt=='committed' and phase=='committed':
                self.interrupt=None;raise Interrupted('after durable finalization')
        def restore(self,*args,**kwargs):
            self.r.event('effect','restore')
            return super().restore(*args,**kwargs)
    central=Central()
    return central,document,compose,spool


class RecoveryEntryTests(unittest.TestCase):
    OWNER='1'*32
    def create(self,root,failure='partial',mode='disabled',retained=True):
        engine=native_model.Rsyslog(root).enter(self)
        user=type('NativeUser',(),{'pw_uid':os.geteuid()})()
        group=type('NativeGroup',(),{'gr_gid':os.getegid()})()
        self.enterContext(mock.patch.object(w.pwd,'getpwnam',return_value=user))
        self.enterContext(mock.patch.object(w.grp,'getgrnam',return_value=group))
        central,document,compose,spool=fixture(root,failure,mode,retained,engine)
        self.engine=engine
        # Production has one installed constant path; this private filesystem
        # seam covers receipts instantiated independently during finalization.
        self.enterContext(mock.patch.object(w.Reader,'SPOOL',spool))
        self.enterContext(mock.patch.object(w.Reader,'PROFILE',root/'profile.json'))
        w.HostWriter(central.root).claim(self.OWNER,'central')
        return central,document,compose,spool
    def prepare(self,root,mode='disabled',retained=True):
        central,document,compose,spool=self.create(root,'interrupt',mode,retained)
        with self.assertRaises(Interrupted):
            central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
        self.assertEqual(central.active()['phase'],'switching')
        self.assertFalse(central.r.present)
        return central,document,compose,spool
    def assert_restored(self,central,document,compose,spool):
        self.assertIsNone(central.active())
        self.assertEqual(json.loads(document.read_text()),{'baseline':'old'})
        self.assertIn(':4.14.1',compose.read_text());self.assertNotIn(':4.14.9',compose.read_text())
        self.assertEqual(central.discover()['version'],'4.14.1')
        manifest=json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
        self.assertEqual(manifest['outcome']['outcome'],'restored_preexisting_incompatible_baseline')
        self.assertFalse(manifest['outcome']['overall_success']);self.assertFalse(manifest['outcome']['c12_pass'])
        if spool.exists():
            self.assertEqual((spool/'wazuh_alerts.00000001').read_text(),'CURRENT retained queue')
        self.assertEqual((central.root/'reader-replay-pending.json').exists(),
                         manifest['reader']['mode']=='disabled' and spool.exists())
        effects=[entry for entry in central.r.events if entry[0]=='effect']
        self.assertTrue(all(entry[2]=='recovering' for entry in effects if entry[1] in ('image-load','restore')))
        w.HostWriter(central.root).release(self.OWNER)

    def test_automatic_execute_partial_compose_failure_restores_old_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary))
            with self.assertRaisesRegex(w.Refused,'previous images, data and availability recovered'):
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assert_restored(central,document,compose,spool)

    def test_all_cold_phases_modes_partial_subset_uncached_images_and_absent_root(self):
        for phase in ('backed-up','switching','validating','recovering'):
            for mode in ('apply','recover'):
                with self.subTest(phase=phase,mode=mode),tempfile.TemporaryDirectory() as temporary:
                    central,document,compose,spool=self.prepare(Path(temporary))
                    item=central.active();central.write(item,phase)
                    central.r.present={'wazuh.indexer','wazuh.dashboard'}
                    central.r.running=set(central.r.present);central.r.cached_old=False
                    if phase=='recovering':
                        import shutil
                        shutil.rmtree(document.parent)
                    start=len(central.r.events)
                    if mode=='recover':
                        w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
                        result=central.execute('4.14.9',recover=True,owner=self.OWNER)
                        self.assertTrue(result['recovered']);self.assertFalse(result['c12_pass'])
                    else:
                        with central.lock(owner=self.OWNER):central.rollback(central.active())
                    trace=central.r.events[start:]
                    intent=next(i for i,event in enumerate(trace) if event[:2]==('write','recovering'))
                    observe=next(i for i,event in enumerate(trace) if event[0]=='observe')
                    self.assertLess(intent,observe)
                    self.assert_restored(central,document,compose,spool)


    def test_never_and_disabled_without_spool_whole_callers_do_not_invent_data(self):
        for mode in ('never','disabled'):
            for explicit in (False,True):
                with self.subTest(mode=mode,explicit=explicit),tempfile.TemporaryDirectory() as temporary:
                    if explicit:
                        central,document,compose,spool=self.prepare(Path(temporary),mode,False)
                        w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
                        central.execute('4.14.9',recover=True,owner=self.OWNER)
                    else:
                        central,document,compose,spool=self.create(Path(temporary),'partial',mode,False)
                        with self.assertRaisesRegex(w.Refused,'previous images, data and availability recovered'):
                            central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                    manifest=json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
                    self.assertEqual(manifest['reader']['checkpoints'],[])
                    self.assertIsNone(manifest['reader']['generation'])
                    self.assertFalse(spool.exists())
                    self.assert_restored(central,document,compose,spool)
        with tempfile.TemporaryDirectory() as temporary:
            central,_,_,spool=self.prepare(Path(temporary),'never',False)
            spool.mkdir();foreign=spool/'foreign';foreign.write_text('do not adopt')
            start=len(central.r.events)
            with self.assertRaisesRegex(w.Refused,'never configured'):
                with central.lock(owner=self.OWNER):central.rollback(central.active())
            self.assertEqual(central.active()['phase'],'recovering')
            self.assertFalse(any(event[0]=='effect' for event in central.r.events[start:]))
            self.assertEqual(foreign.read_text(),'do not adopt')

    def test_enabled_prestart_exposure_requires_exact_original_stop_proof(self):
        for fault in (None,'new-invocation','bad-exit','job','socket'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,'enabled')
                central.interrupt='exposure'
                with self.assertRaises(Interrupted):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                item=central.active()
                self.assertEqual(item['phase'],'switching')
                self.assertEqual(item['reader']['phase'],'exposure-intent')
                self.assertEqual(central.r.service['ActiveState'],'inactive')
                central.r.present.clear();central.r.running.clear()
                if fault=='new-invocation':
                    central.r.service.update(InvocationID='foreign',ExecMainStartTimestampMonotonic='999',
                                             ExecMainExitTimestampMonotonic='1000')
                elif fault=='bad-exit':central.r.service.update(ExecMainCode='2',ExecMainStatus='9')
                elif fault=='job':central.r.socket['Job']='42'
                elif fault=='socket':
                    central.r.kernel.write_text('Num RefCount Protocol Flags Type St Inode Path\n1: 1 0 00000000 0002 01 209 /run/systemd/journal/syslog\n')
                start=len(central.r.events);cycle=item['reader']['cycle']
                w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
                if fault:
                    with self.assertRaises(w.Refused):central.execute('4.14.9',recover=True,owner=self.OWNER)
                    current=central.active()
                    self.assertEqual(current['phase'],'recovering')
                    self.assertEqual(current['reader']['phase'],'exposure-intent')
                    self.assertEqual(current['reader']['cycle'],cycle)
                    self.assertFalse(any(event[:2]==('effect','restore') for event in central.r.events[start:]))
                    self.assertEqual(central.r.unit_calls[-1],('stop-proof',True))
                else:
                    central.execute('4.14.9',recover=True,owner=self.OWNER)
                    self.assertIn(('stop-proof',True),central.r.unit_calls)
                    self.assert_restored(central,document,compose,spool)

    def test_recorded_stop_intent_reconciles_active_inactive_and_rejects_unknown(self):
        for state in ('active','inactive','unknown'):
            with self.subTest(state=state),tempfile.TemporaryDirectory() as temporary:
                central,_,_,_=self.create(Path(temporary),None,'enabled')
                central.interrupt='after-stop' if state=='inactive' else 'stop-intent'
                with self.assertRaises(Interrupted):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                item=central.active()
                self.assertEqual(item['phase'],'stopping')
                self.assertEqual(item['reader']['phase'],'reader-stop-intent')
                if state=='unknown':central.r.unit_process['start']='foreign'
                start=len(central.r.events);requests=len(central.r.unit_calls)
                with central.lock(owner=self.OWNER):
                    if state=='unknown':
                        with self.assertRaisesRegex(w.Refused,'invocation changed'):
                            central.reader.pause(item)
                    else:central.reader.pause(item)
                trace=central.r.events[start:]
                self.assertNotIn(('reader-state','drained','stopping'),trace,'recorded stop intent must not rewind')
                if state=='unknown':
                    self.assertEqual(central.active()['reader']['phase'],'reader-stop-intent')
                    self.assertEqual(len(central.r.unit_calls),requests)
                else:
                    self.assertEqual(central.active()['reader']['phase'],'queue-sealed')
                    self.assertIn(('stop-proof',True),central.r.unit_calls[requests:])


    def test_narrow_reentry_does_not_authorize_other_modes_or_forged_substate(self):
        import copy
        for mode in ('disabled','enabled','never'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,_,_,_=self.prepare(Path(temporary),mode,mode!='never')
                central.interrupt='after-intent'
                with self.assertRaises(Interrupted):
                    with central.lock(owner=self.OWNER):central.rollback(central.active())
                item=central.active()
                self.assertEqual(item['phase'],'recovering')
                if mode!='disabled':
                    with self.assertRaisesRegex(w.Refused,'phase cannot grant'):
                        central.reader.write(item,'queue-sealed')
                # Forged in-memory mode/substate is a negative control only;
                # its genuine durable journal must never authorize that edge.
                forged=copy.deepcopy(item)
                forged['reader'].update(mode='enabled',phase='exposure-intent')
                with self.assertRaisesRegex(w.Refused,'matching durable recovery context'):
                    central.reader.write(forged,'reader-stopped')
                self.assertEqual(central.active()['reader']['phase'],'producers-start-intent')

    def test_bad_later_archive_image_owner_writer_backup_and_volume_never_grant(self):
        for fault in ('late-archive','image','owner','writer-owner','component','mode','backup','volume','consumer','memory-phase','missing-journal'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.prepare(Path(temporary));item=central.active()
                if fault=='late-archive':Path(item['archives'][-1]['archive']).write_bytes(b'corrupt')
                elif fault=='image':Path(item['image_archive']['path']).write_bytes(b'corrupt')
                elif fault=='owner':item['owner']='2'*32
                elif fault=='writer-owner':w.atomic_json(w.HostWriter(central.root).path,{'owner':'2'*32,'component':'central','mode':'apply'})
                elif fault=='component':w.atomic_json(w.HostWriter(central.root).path,{'owner':self.OWNER,'component':'agent','mode':'apply'})
                elif fault=='mode':w.atomic_json(w.HostWriter(central.root).path,{'owner':self.OWNER,'component':'central','mode':'canary'})
                elif fault=='backup':item['backup']=str(central.root/'foreign')
                elif fault=='volume':central.r.foreign_volume=True
                elif fault=='consumer':central.r.foreign_consumer=True
                elif fault=='missing-journal':w.durable_unlink(central.path)
                else:
                    durable=central.active();central.write(durable,'stopping');item['phase']='switching'
                start=len(central.r.events);prior=central.active()['phase'] if central.active() else None
                with self.assertRaises(w.Refused):central.rollback(item)
                self.assertEqual(central.active()['phase'] if central.active() else None,prior)
                self.assertFalse(any(event[0] in ('effect','write') for event in central.r.events[start:]))
                self.assertEqual(json.loads(document.read_text()),{'baseline':'target-only'})

    def test_interruption_and_boundary_failure_retry_revalidates_durable_intent(self):
        for fault in ('before-intent','after-intent','boundary'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.prepare(Path(temporary))
                central.interrupt=fault if fault!='boundary' else None
                central.r.boundary_fail=fault=='boundary'
                with self.assertRaises(w.Refused if fault=='boundary' else Interrupted):
                    with central.lock(owner=self.OWNER):central.rollback(central.active())
                self.assertEqual(central.active()['phase'],'switching' if fault=='before-intent' else 'recovering')
                self.assertFalse(any(event[1]=='image-load' for event in central.r.events))
                central.r.boundary_fail=False
                w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
                central.execute('4.14.9',recover=True,owner=self.OWNER)
                self.assert_restored(central,document,compose,spool)

    def test_direct_earlier_source_and_restart_only_and_finalized_never_gain_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,_,_,_=self.prepare(Path(temporary))
            for phase in ('reserved','stopping','backed-up','switching','validating'):
                item=central.active();central.write(item,phase)
                with self.assertRaisesRegex(w.Refused,'owner or phase'):central.reader.source(item)
        for missing in (False,True):
            with self.subTest(restart_missing=missing),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None);central.interrupt='stopping'
                with self.assertRaises(Interrupted):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertEqual(central.active()['phase'],'stopping')
                self.assertNotIn('archives',central.active())
                if missing:central.r.present.clear();central.r.running.clear()
                start=len(central.r.events)
                w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
                if missing:
                    with self.assertRaises(w.Refused):central.execute('4.14.9',recover=True,owner=self.OWNER)
                    self.assertEqual(central.active()['phase'],'stopping')
                else:
                    central.execute('4.14.9',recover=True,owner=self.OWNER)
                    self.assertIsNone(central.active())
                self.assertFalse(any(event[1] in ('image-load','restore') or event[:2]==('write','recovering')
                                     for event in central.r.events[start:]))
        with tempfile.TemporaryDirectory() as temporary:
            central,_,_,_=self.create(Path(temporary),None);central.interrupt='committed'
            with self.assertRaises(Interrupted):
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertEqual(central.active()['phase'],'committed')
            central.r.present.clear();central.r.running.clear();start=len(central.r.events)
            w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
            with self.assertRaises(w.Refused):central.execute('4.14.9',recover=True,owner=self.OWNER)
            self.assertEqual(central.active()['phase'],'committed')
            self.assertFalse(any(event[0] in ('effect','write') for event in central.r.events[start:]))


    # --- Issue #244 native run 19cfe69b, defect D3 (R2c/R2d): the engine qualification is the
    # real Reader.qualify over declared native leaves (native_model.Rsyslog), and the helper
    # reports the live rsyslog MainPID in every mode, as it does natively. A disabled or
    # never-configured host runs rsyslogd with NO imfile mapping; that is its converged state.
    def trace(self):
        """Record every Reader.qualify call and every live /proc/<pid>/maps read, with the
        mode the enclosing qualify call was given (None for a read outside qualify)."""
        calls,reads,current=[],[],[]
        real_qualify,real_read=w.Reader.qualify,Path.read_text
        def qualify(reader,baseline,*mode,**keywords):
            # Pass the arguments through untouched: a caller that does not name the mode is recorded as None.
            named=mode[0] if mode else None
            calls.append((named,baseline['pid']));current.append(named)
            try:return real_qualify(reader,baseline,*mode,**keywords)
            finally:current.pop()
        def read_text(path,*args,**kwargs):
            if path.name=='maps' and path.parent.name.isdecimal():reads.append(current[-1] if current else None)
            return real_read(path,*args,**kwargs)
        self.enterContext(mock.patch.object(w.Reader,'qualify',qualify))
        self.enterContext(mock.patch.object(Path,'read_text',read_text))
        return calls,reads
    def committed(self,central):
        manifest=json.loads(next(central.root.glob('central-*/manifest.json')).read_text())
        return manifest

    def test_disabled_and_never_reader_upgrade_completes_with_no_live_imfile_mapping(self):
        for mode,retained in (('disabled',True),('disabled',False),('never',False)):
            with self.subTest(mode=mode,retained=retained),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,mode,retained)
                pid=int(central.r.service['MainPID'])
                # Precondition: the converged state is a live rsyslogd with no imfile mapping (native capture).
                self.assertNotIn('imfile',(central.make_reader().PROC/str(pid)/'maps').read_text())
                calls,reads=self.trace()
                result=central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertEqual(result['version'],'4.14.9')
                manifest=self.committed(central)
                self.assertEqual((manifest['phase'],manifest['reader']['mode'],manifest['reader']['phase']),('committed',mode,'final'))
                self.assertEqual(manifest['reader'].get('cursor_present'),True if retained and mode=='disabled' else (False if mode=='disabled' else None))
                if mode=='disabled' and retained:
                    # The retained cursor/queue are what the engine identity protects; they are kept untouched.
                    self.assertEqual((spool/'wazuh_alerts.00000001').read_text(),'CURRENT retained queue')
                    # The REAL qualify ran (a stub returns a fixed dict with no digest of the engine file).
                    self.assertEqual(manifest['reader']['engine']['sha256'],w.digest(self.engine.engine))
                self.assertTrue(all(call[0]==mode and call[1]==pid for call in calls),calls)
                # Admission qualifies the engine only when there is retained data it governs, and then runs the
                # behavior probe exactly once; every other state is neither qualified nor probed.
                self.assertEqual(bool(calls),mode=='disabled' and retained,calls)
                self.assertEqual(self.engine.probes,1 if mode=='disabled' and retained else 0)
                self.assertEqual(reads,[],'a non-enabled reader must never be compared against live imfile mappings')
                w.HostWriter(central.root).release(self.OWNER)

    def test_enabled_reader_without_its_live_imfile_mapping_is_still_refused(self):
        # Negative control: the live-mapping identity check still guards an enabled running reader.
        for fault,expected in (('no-imfile-mapping','loaded imfile module differs from qualified on-disk identity'),
                               ('foreign-imfile-inode','loaded imfile module differs from qualified on-disk identity'),
                               ('on-disk-module-changed','reader governed file does not match its package checksum')):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,'enabled')
                # The proc model is rebuilt on every make_reader, so the fault is injected into what the
                # running rsyslogd is modeled to map.
                real=self.engine.maps
                if fault=='no-imfile-mapping':self.engine.maps=lambda imfile=False:real(imfile=False)
                elif fault=='foreign-imfile-inode':self.engine.maps=lambda imfile=False:real(imfile=imfile,inode=999999999)
                else:self.engine.module.write_bytes(b'a different imfile.so than the qualified build')
                with self.assertRaisesRegex(w.Refused,expected):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertIsNone(central.active(),'refused at admission, before any journal or downtime')
                self.assertEqual(central.r.running,set(w.SERVICES))
                w.HostWriter(central.root).release(self.OWNER)

    def test_disabled_reader_still_qualifies_the_on_disk_engine_identity(self):
        # The disabled check is narrower, not removed: a build outside the qualified series, a changed on-disk
        # module or engine, or a package that no longer verifies still refuses, before any journal or downtime.
        lmnet=w.RsyslogBuild.DIRECTORY+'lmnet.so'
        for fault,expected in (('imfile-module','reader governed file does not match its package checksum'),
                               ('engine-binary','reader governed file does not match its package checksum'),
                               ('series','reader rsyslog series or Ubuntu revision has not been qualified'),
                               ('verify','reader package verification reports a governed file as changed')):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,'disabled')
                if fault=='imfile-module':self.engine.module.write_bytes(b'unqualified native build')
                elif fault=='engine-binary':self.engine.engine.write_bytes(b'unqualified native build')
                elif fault=='series':self.engine.version='8.2610.0-0adiscon1noble1'
                else:self.engine.verify='??5?????? '+lmnet+'\n'
                with self.assertRaisesRegex(w.Refused,expected):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertIsNone(central.active())
                self.assertEqual(self.engine.probes,0,'a refused static qualification never starts the probe')
                w.HostWriter(central.root).release(self.OWNER)

    def test_the_behavior_probe_runs_only_after_the_process_closure_of_the_source_is_checked(self):
        # The probe starts a private rsyslogd. It must not run before source_users has refused an unknown
        # rsyslogd or a stray producer holding the source: admission order is (static, source users, probe).
        for mode,retained in (('disabled',True),('enabled',True)):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,mode,retained)
                events=[]
                real_users,real_run=w.Reader.source_users,w.RsyslogProbe.run
                def users(reader,*args,**keywords):
                    events.append('users');return real_users(reader,*args,**keywords)
                def run(probe):
                    events.append('probe');return real_run(probe)
                with mock.patch.object(w.Reader,'source_users',users),mock.patch.object(w.RsyslogProbe,'run',run):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertEqual(events.count('probe'),1,events)
                self.assertIn('users',events[:events.index('probe')],'the source process closure is checked before the probe starts')
                self.assertEqual(self.engine.probes,1)
                w.HostWriter(central.root).release(self.OWNER)

    def strand(self,root,mode,qualify=None):
        """A transaction interrupted after the producers stopped, before the first reader boundary."""
        central,document,compose,spool=self.create(root,None,mode)
        central.interrupt='producers-stopped'
        if qualify is None:
            with self.assertRaises(Interrupted):
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
        else:
            real=w.Reader.qualify
            def written(reader,baseline,named,admission=False,preview=False):
                identity=real(reader,baseline,named,admission=admission,preview=preview)
                return qualify(identity) if admission else identity
            with mock.patch.object(w.Reader,'qualify',written),self.assertRaises(Interrupted):
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
        self.assertEqual(central.active()['reader']['phase'],'producers-stopped')
        return central,document,compose,spool

    def recover(self,central):
        w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
        return central.execute('4.14.9',recover=True,owner=self.OWNER)

    def security_update(self):
        """What an unattended security update leaves: a new rsyslogd and imfile.so under a new package revision
        whose checksum list matches them (the package database is consistent; only the admitted build changed)."""
        self.engine.engine.write_bytes(b'rsyslogd of the security update')
        self.engine.module.write_bytes(b'imfile.so of the security update')
        self.engine.version='8.2312.0-3ubuntu9.6'
        self.engine.write_checksums()

    def test_a_security_update_during_the_transaction_is_refused_at_the_boundary_and_changes_nothing(self):
        for mode in ('disabled','enabled'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.strand(Path(temporary),mode)
                admitted=(self.engine.engine.read_bytes(),self.engine.module.read_bytes(),self.engine.version)
                self.security_update()
                before=len(central.r.events)
                with self.assertRaisesRegex(w.Refused,'native reader software/engine changed before an effect'):
                    self.recover(central)
                self.assertIsNotNone(central.active(),'the journal is retained: fail closed, not abandoned')
                self.assertFalse(any(event[0]=='effect' for event in central.r.events[before:]),central.r.events[before:])
                if mode=='disabled':
                    self.assertEqual((spool/'wazuh_alerts.00000001').read_text(),'CURRENT retained queue')
                # The admitted build is what unblocks it: put it back (the runbook's hold keeps it from moving) and
                # the very same journal recovers.
                self.engine.engine.write_bytes(admitted[0]);self.engine.module.write_bytes(admitted[1])
                self.engine.version=admitted[2];self.engine.write_checksums()
                self.assertTrue(self.recover(central)['recovered'])
                self.assertIsNone(central.active())
                w.HostWriter(central.root).release(self.OWNER)

    def test_a_journal_written_by_the_previous_coordinator_recovers_on_an_unchanged_build_only(self):
        # The previous coordinator recorded {version, package, imfile_sha256, engine, transport, sha256}. The same
        # build must still recover that journal (and its input binding hashes what was recorded), a changed one must not.
        def previous(identity):
            return {'version':'8.2312.0','package':identity['package'],'imfile_sha256':identity['imfile_sha256'],
                    'engine':'classic-linked-list','transport':'tcp','sha256':identity['sha256']}
        for mode in ('disabled','enabled'):
            with self.subTest(mode=mode,build='unchanged'),tempfile.TemporaryDirectory() as temporary:
                central,*_=self.strand(Path(temporary),mode,previous)
                recorded=central.active()['reader']['engine']
                self.assertNotIn('schema',recorded);self.assertEqual(len(recorded),6)
                self.assertTrue(self.recover(central)['recovered'])
                self.assertIsNone(central.active())
                w.HostWriter(central.root).release(self.OWNER)
            for change in ('engine','imfile','package'):
                with self.subTest(mode=mode,build='changed '+change),tempfile.TemporaryDirectory() as temporary:
                    central,*_=self.strand(Path(temporary),mode,previous)
                    if change=='engine':self.engine.engine.write_bytes(b'another rsyslogd')
                    elif change=='imfile':self.engine.module.write_bytes(b'another imfile.so')
                    else:self.engine.version='8.2312.0-3ubuntu9.6'
                    self.engine.write_checksums()
                    with self.assertRaisesRegex(w.Refused,'native reader software/engine changed before an effect'):
                        self.recover(central)
                    self.assertIsNotNone(central.active(),'refused, journal retained')

    def test_the_identity_recorded_at_admission_is_schema_2_and_bound_into_the_proof(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,*_=self.strand(Path(temporary),'enabled')
            item=central.active();recorded=item['reader']['engine']
            self.assertEqual((recorded['schema'],recorded['series'],recorded['engine'],recorded['transport']),
                             (2,'8.2312.0','classic-linked-list','tcp'))
            self.assertEqual(recorded['sha256'],w.digest(self.engine.engine))
            self.assertEqual(recorded['imfile_sha256'],w.digest(self.engine.module))
            reader=central.make_reader()
            before=reader.input_binding(item['reader'])
            changed=copy.deepcopy(item['reader']);changed['engine']['modules']['lmnet.so']='0'*64
            self.assertNotEqual(before,reader.input_binding(changed))

    def test_stranded_disabled_journal_from_native_run_recovers_before_switch(self):
        # Journal exactly as R2c left it: phase stopping, reader disabled/producers-stopped with a retained
        # cursor, containers stopped. Native explicit recovery (R2d) refused it with "loaded imfile module
        # differs from qualified on-disk identity" because it demanded the imfile mapping of a disabled reader.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None,'disabled')
            central.interrupt='producers-stopped'
            with self.assertRaises(Interrupted):
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            item=central.active()
            self.assertEqual(item['phase'],'stopping')
            self.assertEqual({key:item['reader'].get(key) for key in ('mode','phase','cursor_present','ack')},
                             {'mode':'disabled','phase':'producers-stopped','cursor_present':True,'ack':True})
            self.assertEqual(central.r.running,set())
            calls,reads=self.trace()
            w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
            result=central.execute('4.14.9',recover=True,owner=self.OWNER)
            self.assertTrue(result['recovered'])
            self.assertEqual(self.committed(central)['phase'],'recovered-before-switch')
            self.assertIsNone(central.active())
            self.assertEqual(central.r.running,set(w.SERVICES),'the stack is available again')
            self.assertEqual((spool/'wazuh_alerts.00000001').read_text(),'CURRENT retained queue')
            self.assertEqual((spool/'state'/'native-offset').read_text(),'old offset')
            self.assertTrue(calls and all(call[0]=='disabled' for call in calls),calls)
            self.assertEqual(reads,[])
            w.HostWriter(central.root).release(self.OWNER)

    def test_every_qualify_call_names_the_mode_across_forward_automatic_and_explicit_recovery(self):
        # Class lock: admission, every boundary and both recovery entries use ONE predicate. For a disabled
        # reader no live maps are read; for an enabled one every read comes with mode "enabled" (control).
        def forward(case,mode):
            central,*_=case.create(Path(tempfile.mkdtemp(dir=case.work)),None,mode)
            central.execute('4.14.9',upgrade=True,owner=case.OWNER,reader_ack=True)
            return central
        def automatic(case,mode):
            central,*_=case.create(Path(tempfile.mkdtemp(dir=case.work)),None,mode)
            failure=[]
            real=w.Reader.pause
            def pause(reader,item,restoring=False):
                if not failure:
                    failure.append(1);raise w.Refused('injected failure at the first reader boundary')
                return real(reader,item,restoring)
            with mock.patch.object(w.Reader,'pause',pause),self.assertRaisesRegex(w.Refused,'previous images, data and availability recovered'):
                central.execute('4.14.9',upgrade=True,owner=case.OWNER,reader_ack=True)
            self.assertEqual(case.committed(central)['phase'],'recovered-before-switch')
            return central
        def explicit(case,mode):
            central,*_=case.create(Path(tempfile.mkdtemp(dir=case.work)),None,mode)
            central.interrupt='producers-stopped'
            with case.assertRaises(Interrupted):
                central.execute('4.14.9',upgrade=True,owner=case.OWNER,reader_ack=True)
            w.HostWriter(central.root).resume(case.OWNER,'central','recover',confirmed=True)
            central.execute('4.14.9',recover=True,owner=case.OWNER)
            self.assertEqual(case.committed(central)['phase'],'recovered-before-switch')
            return central
        self.work=Path(self.enterContext(tempfile.TemporaryDirectory()))
        for mode in ('disabled','enabled'):
            for name,entry in (('forward',forward),('automatic recovery',automatic),('explicit recovery',explicit)):
                with self.subTest(mode=mode,path=name):
                    calls,reads=self.trace()
                    central=entry(self,mode)
                    self.assertTrue(calls,'the engine was qualified')
                    self.assertTrue(all(call[0]==mode for call in calls),calls)
                    self.assertTrue(set(reads)<={'enabled'},reads)
                    self.assertEqual(bool(reads),mode=='enabled','live maps are read only for an enabled reader',)
                    w.HostWriter(central.root).release(self.OWNER)

    def test_every_converged_reader_state_is_accepted_at_admission_boundaries_and_recovery(self):
        # Postcondition closure: each state the ordinary apply converges to ({never, disabled fresh,
        # disabled with a retained cursor/queue after having been enabled, enabled}) is accepted by
        # admission and every later boundary (forward run) and by same-owner recovery of the journal
        # stranded at the first boundary, with the same predicate.
        states=(('never',False),('disabled',False),('disabled',True),('enabled',True))
        for mode,retained in states:
            with self.subTest(state=(mode,retained),run='forward'),tempfile.TemporaryDirectory() as temporary:
                central,*_=self.create(Path(temporary),None,mode,retained)
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                manifest=self.committed(central)
                self.assertEqual((manifest['phase'],manifest['reader']['mode'],manifest['reader']['phase']),('committed',mode,'final'))
                w.HostWriter(central.root).release(self.OWNER)
            with self.subTest(state=(mode,retained),run='recovery'),tempfile.TemporaryDirectory() as temporary:
                central,*_=self.create(Path(temporary),None,mode,retained)
                central.interrupt='producers-stopped'
                with self.assertRaises(Interrupted):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
                self.assertTrue(central.execute('4.14.9',recover=True,owner=self.OWNER)['recovered'])
                self.assertEqual(self.committed(central)['phase'],'recovered-before-switch')
                w.HostWriter(central.root).release(self.OWNER)


    # --- kjelly/pilot#503: a reader invocation that changes before the transaction has done anything to the
    # reader. The forward gate (Reader.pause) refuses it, which is right: the upgrade must not continue past an
    # unknown invocation. Recovery then has nothing to prove (no stop, no handoff, no frozen source exist yet
    # and cannot ever be produced for an invocation that was not stopped), so it must cancel, not strand.
    def snapshot(self,spool):
        """Every byte of the reader's queue and cursor."""
        return {str(path.relative_to(spool)):path.read_bytes() for path in sorted(spool.rglob('*')) if path.is_file()}

    def after(self,central,step,action):
        """Run action once, right after the named step of the forward upgrade (still inside the window between the
        reader's admission and its first boundary)."""
        done=[]
        def once():
            if not done:done.append(1);action()
        if step=='pull':
            real=central.r.run
            def run(argv,**kwargs):
                result=real(argv,**kwargs)
                if [str(value) for value in argv][:2]==['docker','pull']:once()
                return result
            central.r.run=run
        elif step=='retain-images':
            real=central.retain_images
            def retain(item):
                real(item);once()
            central.retain_images=retain
        elif step=='compose-stop':
            real=central.compose_run
            def compose_run(item,*args,**kwargs):
                result=real(item,*args,**kwargs)
                if args[:1]==('stop',):once()
                return result
            central.compose_run=compose_run
        else:
            raise AssertionError(step)

    def pause_refusals(self):
        """What the forward gate said every time it refused (the gate itself is never relaxed)."""
        seen=[];real=w.Reader.pause
        def pause(reader,item,restoring=False):
            try:return real(reader,item,restoring)
            except w.Refused as exc:
                seen.append(str(exc));raise
        self.enterContext(mock.patch.object(w.Reader,'pause',pause))
        return seen

    RECOVERED='central upgrade failed; previous images, data and availability recovered'
    STILL_STOPPED=('reader stopped outside the transaction before any reader effect; producers restored, '
                   'start the reader and rerun recovery')

    def effects(self,central):
        return [event[1] for event in central.r.events if event[0]=='effect']

    def assert_adopted(self,central,spool,before,admitted,phase,count=1):
        """The upgrade was cancelled with the old stack restored and the reader left exactly as the outside actor
        made it: running its new invocation, which the transaction neither stopped nor started."""
        manifest=self.committed(central)
        self.assertIsNone(central.active())
        self.assertEqual(manifest['phase'],'recovered-before-switch')
        self.assertEqual(central.r.running,set(w.SERVICES))
        self.assertEqual(central.r.release,'4.14.1')
        effects=self.effects(central)
        self.assertIn('compose-up-4.14.1',effects);self.assertNotIn('compose-up-4.14.9',effects)
        self.assertEqual(central.r.unit_calls,[],'the transaction never requested a reader stop')
        self.assertEqual(central.r.unit_starts,[],'the transaction never started the reader')
        self.assertEqual(self.snapshot(spool),before,'the reader queue and cursor are untouched')
        reader=manifest['reader']
        self.assertEqual(reader['phase'],'final')
        self.assertNotEqual(admitted,central.r.unit_process)
        self.assertEqual(reader['units']['process'],central.r.unit_process,'the adopted invocation is the recorded one')
        self.assertEqual(len(reader['external_invocations']),count)
        record=reader['external_invocations'][0]
        self.assertEqual(record['phase'],phase)
        self.assertEqual(record['previous']['pid'],admitted['pid'])
        self.assertEqual(record['previous']['start'],admitted['start'])
        # The final reader proof ran against the adopted invocation, after the stack was back.
        proofs=[index for index,event in enumerate(central.r.events) if event[:2]==('native-proof','local-c11-'+central.r.service['MainPID'])]
        self.assertTrue(proofs and proofs[-1]>max(index for index,event in enumerate(central.r.events) if event[1]=='compose-up-4.14.1'),central.r.events)
        w.HostWriter(central.root).release(self.OWNER)

    def test_a_reader_restarted_before_any_reader_effect_is_adopted_and_the_transaction_recovers(self):
        for step in ('pull','retain-images','compose-stop'):
            with self.subTest(step=step),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,'enabled')
                refusals=self.pause_refusals()
                before=self.snapshot(spool);admitted=dict(central.r.unit_process)
                self.after(central,step,central.r.external_restart)
                with self.assertRaises(w.Refused) as caught:
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                message=str(caught.exception)
                self.assertTrue(message.startswith(self.RECOVERED),message)
                self.assertNotIn('AND recovery failed',message)
                self.assertEqual(refusals,['reader invocation changed outside a recorded exposure'],
                                 'the forward gate refuses the unknown invocation exactly as before')
                self.assert_adopted(central,spool,before,admitted,'producers-stopped')

    def test_a_restart_during_a_failing_early_step_does_not_strand_the_journal_in_reserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None,'enabled')
            refusals=self.pause_refusals()
            before=self.snapshot(spool);admitted=dict(central.r.unit_process)
            real=central.retain_images
            def retain(item):
                real(item);central.r.external_restart()
                raise w.Refused('injected retain failure')
            central.retain_images=retain
            with self.assertRaises(w.Refused) as caught:
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertTrue(str(caught.exception).startswith(self.RECOVERED),str(caught.exception))
            self.assertEqual(str(caught.exception.__cause__),'injected retain failure')
            self.assertEqual(refusals,[],'the forward gate was never reached')
            self.assert_adopted(central,spool,before,admitted,'admitted')

    def test_a_journal_stranded_by_the_old_coordinator_recovers_from_every_phase_before_the_first_effect(self):
        # kjelly/pilot#503 left these journals behind: the reader restarted, the first boundary refused, recovery
        # refused too. The recovery entry (not only the automatic path) must now complete them.
        for phase,journal in (('admitted','reserved'),('producer-stop-intent','stopping'),('producers-stopped','stopping')):
            with self.subTest(reader_phase=phase),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,'enabled')
                central.stop_at=phase
                with self.assertRaises(Interrupted):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                item=central.active()
                self.assertEqual((item['phase'],item['reader']['phase']),(journal,phase))
                before=self.snapshot(spool);admitted=dict(central.r.unit_process)
                central.r.external_restart()
                result=self.recover(central)
                self.assertTrue(result['recovered'])
                self.assert_adopted(central,spool,before,admitted,phase)

    def test_adopting_a_restart_is_idempotent_and_recorded_before_the_running_boundary(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None,'enabled')
            before=self.snapshot(spool);admitted=dict(central.r.unit_process)
            central.stop_at='producers-stopped'
            with self.assertRaises(Interrupted):
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            central.r.external_restart()
            # The first running boundary after the adoption fails: the adoption is already durable.
            real,failures=w.Reader.boundary,[]
            def boundary(reader,item,running=False):
                if running and not failures:
                    failures.append(1);raise w.Refused('injected running boundary failure')
                return real(reader,item,running)
            with mock.patch.object(w.Reader,'boundary',boundary):
                with self.assertRaisesRegex(w.Refused,'injected running boundary failure'):
                    self.recover(central)
            durable=central.active()['reader']
            self.assertEqual(durable['units']['process'],central.r.unit_process)
            self.assertEqual(len(durable['external_invocations']),1)
            self.assertEqual(central.r.unit_calls,[]);self.assertEqual(central.r.unit_starts,[])
            self.assertFalse(any(effect=='compose-up-4.14.1' for effect in self.effects(central)))
            # A rerun finds the recorded invocation current: it completes without recording it a second time.
            self.assertTrue(self.recover(central)['recovered'])
            self.assert_adopted(central,spool,before,admitted,'producers-stopped',count=1)

    def test_a_reader_stopped_before_any_reader_effect_is_not_adopted_nor_started_and_recovery_is_resumable(self):
        for crash in (False,True):
            for step in ('retain-images','compose-stop'):
                with self.subTest(crash=crash,step=step),tempfile.TemporaryDirectory() as temporary:
                    central,document,compose,spool=self.create(Path(temporary),None,'enabled')
                    refusals=self.pause_refusals()
                    before=self.snapshot(spool);admitted=dict(central.r.unit_process)
                    self.after(central,step,lambda:central.r.external_stop(crash))
                    with self.assertRaises(w.Refused) as caught:
                        central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                    self.assertEqual(refusals,['reader stop has unknown or unfinished native state'])
                    self.assertTrue(str(caught.exception).startswith('central upgrade failed AND recovery failed; persistent journal retained'))
                    self.assertEqual(str(caught.exception.__cause__),self.STILL_STOPPED)
                    # Producers are back; the reader is not touched; the journal and the writer stay.
                    effects=self.effects(central)
                    self.assertIn('compose-up-4.14.1',effects);self.assertNotIn('compose-up-4.14.9',effects)
                    self.assertEqual(central.r.running,set(w.SERVICES))
                    self.assertEqual((central.r.unit_calls,central.r.unit_starts),([],[]))
                    self.assertEqual(central.r.service['ActiveState'],'failed' if crash else 'inactive')
                    item=central.active()
                    self.assertEqual((item['phase'],item['reader']['phase']),('stopping','producers-stopped'))
                    self.assertNotIn('external_invocations',item['reader'])
                    self.assertEqual(item['reader']['units']['process'],admitted)
                    self.assertEqual(self.snapshot(spool),before)
                    with self.assertRaises(w.Refused):
                        w.HostWriter(central.root).release(self.OWNER)
                    # Rerunning recovery before the reader is started repeats the same refusal and keeps everything.
                    with self.assertRaises(w.Refused) as again:
                        self.recover(central)
                    self.assertEqual(str(again.exception),self.STILL_STOPPED)
                    self.assertIsNotNone(central.active())
                    # The operator starts the reader; the very same journal then completes.
                    central.r.external_restart()
                    self.assertTrue(self.recover(central)['recovered'])
                    self.assert_adopted(central,spool,before,admitted,'producers-stopped')

    def test_every_phase_before_the_first_effect_leaves_a_stopped_reader_stopped(self):
        for phase in sorted(w.NO_EFFECT_PHASES):
            with self.subTest(reader_phase=phase),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,'enabled')
                central.stop_at=phase
                with self.assertRaises(Interrupted):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                central.r.external_stop()
                with self.assertRaises(w.Refused) as caught:
                    self.recover(central)
                self.assertEqual(str(caught.exception),self.STILL_STOPPED)
                self.assertEqual((central.r.unit_calls,central.r.unit_starts),([],[]))
                self.assertIsNotNone(central.active())
                self.assertEqual(central.active()['reader']['phase'],phase)

    def test_recovery_waits_a_bounded_time_for_a_restart_in_flight_and_then_judges_the_settled_state(self):
        for job in ('4711',''):
            for outcome in ('finishes','never-finishes'):
                with self.subTest(job=job,outcome=outcome),tempfile.TemporaryDirectory() as temporary:
                    central,document,compose,spool=self.create(Path(temporary),None,'enabled')
                    before=self.snapshot(spool);admitted=dict(central.r.unit_process)
                    clock=SimulatedTime()
                    def restarting():
                        # systemctl restart rsyslog is in flight: the old invocation is gone, the new one not yet active.
                        central.r.external_stop()
                        central.r.service.update(ActiveState='activating',Job=job);central.r.socket.update(Job=job)
                        if outcome=='finishes':
                            # The restart finishes two seconds into the recovery's wait.
                            clock.hooks.append(lambda now:central.r.external_restart()
                                               if clock.waiting is not None and now>=clock.waiting+2
                                               and central.r.service['ActiveState']=='activating' else None)
                    self.after(central,'compose-stop',restarting)
                    waits,real=[],w.Reader.settled
                    def settled(reader):
                        started=clock.waiting=clock.now
                        try:return real(reader)
                        finally:waits.append(clock.now-started);clock.waiting=None
                    with mock.patch.object(w,'time',clock),mock.patch.object(w.Reader,'settled',settled):
                        with self.assertRaises(w.Refused) as caught:
                            central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                    self.assertEqual(len(waits),1,'the recovery judged the units once, after waiting')
                    if outcome=='finishes':
                        self.assertTrue(str(caught.exception).startswith(self.RECOVERED),str(caught.exception))
                        self.assertTrue(2<=waits[0]<w.Reader.SETTLE_WAIT,waits)
                        self.assert_adopted(central,spool,before,admitted,'producers-stopped')
                    else:
                        self.assertEqual(str(caught.exception.__cause__),self.STILL_STOPPED)
                        self.assertTrue(w.Reader.SETTLE_WAIT<=waits[0]<w.Reader.SETTLE_WAIT+1,waits)
                        self.assertEqual((central.r.unit_calls,central.r.unit_starts),([],[]))
                        self.assertIsNotNone(central.active())
                        self.assertNotIn('external_invocations',central.active()['reader'])

    def test_a_restarted_reader_under_another_static_policy_or_identity_is_refused_and_recoverable_once_fixed(self):
        faults=[('policy',None,'recovery reader differs from the admitted native policy')]
        faults+=[(field,value,'adopted reader differs from admitted executable/privileges/MAC') for field,value in (
            ('exe','/usr/sbin/another'),('argv',['/usr/sbin/rsyslogd','-n']),('executable_sha256','b'*64),
            ('uid',[0]*4),('gid',[0]*4),('mac','unconfined'),('boot','another-boot'))]
        self.assertEqual({field for field,_,_ in faults[1:]},set(w.Reader.IDENTITY_FIELDS),'every identity field is judged')
        for field,value,reason in faults:
            with self.subTest(field=field),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,'enabled')
                before=self.snapshot(spool);admitted=dict(central.r.unit_process)
                central.stop_at='producers-stopped'
                with self.assertRaises(Interrupted):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                if field=='policy':
                    central.r.external_restart();central.r.policy='changed'
                else:
                    central.r.external_restart(**{field:value})
                with self.assertRaisesRegex(w.Refused,reason):
                    self.recover(central)
                item=central.active()
                self.assertIsNotNone(item,'the journal is retained')
                self.assertNotIn('external_invocations',item['reader'])
                self.assertEqual(item['reader']['units']['process'],admitted,'nothing was adopted')
                self.assertEqual((central.r.unit_calls,central.r.unit_starts),([],[]))
                self.assertFalse(any(effect.startswith('compose-up') for effect in self.effects(central)))
                # Put the reader back the way it was admitted (another restart, same executable and policy).
                central.r.policy='unchanged'
                central.r.external_restart(**{key:admitted[key] for key in w.Reader.IDENTITY_FIELDS})
                self.assertTrue(self.recover(central)['recovered'])
                self.assert_adopted(central,spool,before,admitted,'producers-stopped')

    def test_a_running_reader_service_without_its_active_socket_is_not_adopted(self):
        for state in ('inactive','failed','activating'):
            with self.subTest(socket=state),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,'enabled')
                before=self.snapshot(spool);admitted=dict(central.r.unit_process)
                def socket_down():
                    central.r.external_restart();central.r.socket.update(ActiveState=state)
                self.after(central,'compose-stop',socket_down)
                clock=SimulatedTime()
                with mock.patch.object(w,'time',clock):
                    with self.assertRaises(w.Refused) as caught:
                        central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertEqual(str(caught.exception.__cause__),self.STILL_STOPPED)
                self.assertEqual((central.r.unit_calls,central.r.unit_starts),([],[]))
                item=central.active()
                self.assertNotIn('external_invocations',item['reader'])
                self.assertEqual(item['reader']['units']['process'],admitted)
                self.assertEqual(self.snapshot(spool),before)

    def test_a_second_restart_between_reading_the_process_and_re_admitting_it_is_not_adopted(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.strand(Path(temporary),'enabled')
            before=self.snapshot(spool);admitted=dict(central.r.unit_process)
            central.r.external_restart()
            real=w.Reader.readmit_units
            def again(reader,item,value):
                central.r.external_restart()  # restarted once more after the invocation was read, before it is re-admitted
                return real(reader,item,value)
            with mock.patch.object(w.Reader,'readmit_units',again):
                with self.assertRaisesRegex(w.Refused,'reader invocation changed during re-admission'):
                    self.recover(central)
            item=central.active()
            self.assertIsNotNone(item,'the journal is retained')
            self.assertNotIn('external_invocations',item['reader'])
            self.assertEqual(item['reader']['units']['process'],admitted,'nothing was adopted')
            self.assertEqual((central.r.unit_calls,central.r.unit_starts),([],[]))
            # The reader has settled on its latest invocation: the same journal now recovers.
            self.assertTrue(self.recover(central)['recovered'])
            self.assert_adopted(central,spool,before,admitted,'producers-stopped')

    def test_the_forward_pause_still_binds_the_running_reader_to_the_admitted_static_policy(self):
        # Reader.pause and the recovery adoption re-admit the reader through one helper; the forward gate's own
        # refusal of a changed static policy (same invocation, changed native policy) is not relaxed by it.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None,'enabled')
            refusals=self.pause_refusals()
            self.after(central,'compose-stop',lambda:setattr(central.r,'policy','changed'))
            with self.assertRaises(w.Refused) as caught:
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertEqual(refusals,['recovery reader differs from the admitted native policy'])
            self.assertTrue(str(caught.exception).startswith(self.RECOVERED),str(caught.exception))
            self.assertNotIn('external_invocations',self.committed(central)['reader'])
            w.HostWriter(central.root).release(self.OWNER)

    def test_a_restart_together_with_a_software_update_is_still_refused_at_the_boundary(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.strand(Path(temporary),'enabled')
            before=self.snapshot(spool);admitted=dict(central.r.unit_process)
            admitted_build=(self.engine.engine.read_bytes(),self.engine.module.read_bytes(),self.engine.version)
            self.security_update();central.r.external_restart()
            with self.assertRaisesRegex(w.Refused,'native reader software/engine changed before an effect'):
                self.recover(central)
            item=central.active()
            self.assertNotIn('external_invocations',item['reader'])
            self.assertFalse(any(effect.startswith('compose-up') for effect in self.effects(central)))
            self.engine.engine.write_bytes(admitted_build[0]);self.engine.module.write_bytes(admitted_build[1])
            self.engine.version=admitted_build[2];self.engine.write_checksums()
            self.assertTrue(self.recover(central)['recovered'])
            self.assert_adopted(central,spool,before,admitted,'producers-stopped')

    def test_an_unchanged_reader_is_not_adopted_and_an_early_failure_recovers_as_before(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None,'enabled')
            admitted=dict(central.r.unit_process);before=self.snapshot(spool)
            real=central.retain_images
            def retain(item):
                real(item);raise w.Refused('injected retain failure')
            central.retain_images=retain
            with self.assertRaises(w.Refused) as caught:
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertTrue(str(caught.exception).startswith(self.RECOVERED),str(caught.exception))
            manifest=self.committed(central)
            self.assertEqual(manifest['phase'],'recovered-before-switch')
            self.assertNotIn('external_invocations',manifest['reader'])
            self.assertEqual(manifest['reader']['units']['process'],admitted)
            self.assertEqual((central.r.unit_calls,central.r.unit_starts),([],[]))
            self.assertEqual(self.snapshot(spool),before)
            w.HostWriter(central.root).release(self.OWNER)

    def test_a_restart_outside_the_enabled_reader_mode_recovers_exactly_as_before(self):
        # disabled/never: the forward gate refuses the unknown rsyslogd and recovery never touched reader proofs.
        for mode,retained in (('disabled',True),('disabled',False),('never',False)):
            with self.subTest(mode=mode,retained=retained),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None,mode,retained)
                refusals=self.pause_refusals()
                self.after(central,'compose-stop',central.r.external_restart)
                with self.assertRaises(w.Refused) as caught:
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertTrue(str(caught.exception).startswith(self.RECOVERED),str(caught.exception))
                self.assertEqual(len(refusals),1,refusals)
                manifest=self.committed(central)
                self.assertEqual(manifest['phase'],'recovered-before-switch')
                self.assertNotIn('external_invocations',manifest['reader'])
                self.assertEqual((central.r.unit_calls,central.r.unit_starts),([],[]))
                w.HostWriter(central.root).release(self.OWNER)

    def test_a_reader_invocation_changed_after_the_first_effect_is_never_adopted(self):
        # Every reader phase that is not provably free of effects: whatever the journal says happened, an
        # invocation that changed after the transaction started acting on the reader is not adopted.
        for phase in sorted(w.READER_PHASES-w.NO_EFFECT_PHASES):
            with self.subTest(reader_phase=phase),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.strand(Path(temporary),'enabled')
                admitted=dict(central.r.unit_process)
                item=central.active();item['reader']['phase']=phase;central.write(item,item['phase'])
                central.r.external_restart()
                with central.lock(owner=self.OWNER):
                    with self.assertRaises(w.Refused):
                        central.reader.resume_unmodified(central.active())
                durable=central.active()['reader']
                self.assertNotIn('external_invocations',durable)
                self.assertEqual(durable['units']['process'],admitted)
                self.assertEqual((central.r.unit_calls,central.r.unit_starts),([],[]))

    def test_a_reader_with_any_recorded_effect_is_never_adopted_even_in_an_effect_free_phase(self):
        records={'exit':{'graceful':True},'handoff':{'forged':1},'preliminary':{'forged':1},'resumed_process':{'pid':1},
                 'resume_custody':{'forged':1},'restore_intent':{'forged':1},'restore_plan':{'forged':1},
                 'generation':{'id':'x'},'generations':{'x':{}},'checkpoints':[{'forged':1}],
                 'checkpoint_intents':[{'forged':1}]}
        self.assertEqual(set(records),set(w.Reader.EFFECT_RECORDS),'every effect record is judged')
        for key,forged in records.items():
            with self.subTest(record=key),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.strand(Path(temporary),'enabled')
                admitted=dict(central.r.unit_process)
                item=central.active();item['reader'][key]=forged;central.write(item,item['phase'])
                central.r.external_restart()
                with central.lock(owner=self.OWNER):
                    with self.assertRaises(w.Refused):
                        central.reader.resume_unmodified(central.active())
                self.assertNotIn('external_invocations',central.active()['reader'])
                self.assertEqual(central.active()['reader']['units']['process'],admitted)
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.strand(Path(temporary),'enabled')
            item=central.active();item['reader']['cycle']=1;central.write(item,item['phase'])
            central.r.external_restart()
            with central.lock(owner=self.OWNER):
                with self.assertRaises(w.Refused):
                    central.reader.resume_unmodified(central.active())

    def test_adoption_requires_the_genuine_journal_and_writer_ownership(self):
        for fault in ('writer-owner','component','mode'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.strand(Path(temporary),'enabled')
                admitted=dict(central.r.unit_process);item=central.active()
                central.r.external_restart()
                marker={'owner':'2'*32 if fault=='writer-owner' else self.OWNER,
                        'component':'agent' if fault=='component' else 'central','mode':'canary' if fault=='mode' else 'apply'}
                w.atomic_json(w.HostWriter(central.root).path,marker)
                with self.assertRaisesRegex(w.Refused,'genuine journal/writer ownership'):
                    central.reader.resume_unmodified(item)
                self.assertNotIn('external_invocations',central.active()['reader'])
                self.assertEqual(central.active()['reader']['units']['process'],admitted)

    def test_a_queued_job_on_a_running_reader_unit_is_waited_for_not_judged_while_it_is_pending(self):
        # A restart queued behind another job leaves the unit 'active' (the new invocation already shows) with a
        # pending Job: not yet settled, so recovery waits for the job instead of treating the reader as stopped.
        for unit in ('service','socket'):
            for outcome in ('finishes','never-finishes'):
                with self.subTest(unit=unit,outcome=outcome),tempfile.TemporaryDirectory() as temporary:
                    central,document,compose,spool=self.create(Path(temporary),None,'enabled')
                    before=self.snapshot(spool);admitted=dict(central.r.unit_process)
                    clock=SimulatedTime()
                    def queued():
                        central.r.external_restart()
                        getattr(central.r,unit).update(Job='4711')
                        if outcome=='finishes':
                            clock.hooks.append(lambda now:getattr(central.r,unit).update(Job='')
                                               if clock.waiting is not None and now>=clock.waiting+2 else None)
                    self.after(central,'compose-stop',queued)
                    waits,real=[],w.Reader.settled
                    def settled(reader):
                        started=clock.waiting=clock.now
                        try:return real(reader)
                        finally:waits.append(clock.now-started);clock.waiting=None
                    with mock.patch.object(w,'time',clock),mock.patch.object(w.Reader,'settled',settled):
                        with self.assertRaises(w.Refused) as caught:
                            central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                    if outcome=='finishes':
                        self.assertTrue(str(caught.exception).startswith(self.RECOVERED),str(caught.exception))
                        self.assertTrue(2<=waits[0]<w.Reader.SETTLE_WAIT,waits)
                        self.assert_adopted(central,spool,before,admitted,'producers-stopped')
                    else:
                        self.assertEqual(str(caught.exception.__cause__),self.STILL_STOPPED)
                        self.assertTrue(w.Reader.SETTLE_WAIT<=waits[0]<w.Reader.SETTLE_WAIT+1,waits)
                        self.assertEqual((central.r.unit_calls,central.r.unit_starts),([],[]))
                        self.assertNotIn('external_invocations',central.active()['reader'])

    def test_only_an_enabled_reader_with_no_recorded_effect_in_an_effect_free_phase_is_untouched(self):
        # The recovery entry already returns before this for disabled/never; the predicate itself says the same.
        for mode in ('disabled','never','enabled'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.strand(Path(temporary),mode)
                reader=central.active()['reader']
                self.assertEqual(central.reader.untouched(reader),mode=='enabled',(mode,reader['phase']))
                for phase in sorted(w.READER_PHASES-w.NO_EFFECT_PHASES):
                    self.assertFalse(central.reader.untouched(dict(reader,phase=phase)),(mode,phase))

    def test_the_effect_free_phases_are_exactly_the_phases_only_entered_from_effect_free_phases(self):
        # The recovery that adopts a changed invocation is only sound where no reader effect can have happened.
        # Derive that set from the reader state machine itself and compare it with the one definition recovery
        # reads, so a phase added to or rewired in READER_TRANSITIONS cannot silently become (or stop being) one.
        graph=w.READER_TRANSITIONS
        self.assertEqual(set(graph),set(w.READER_PHASES))
        entered={phase:{source for source,targets in graph.items() if phase in targets and source!=phase}
                 for phase in w.READER_PHASES}
        free={phase for phase,sources in entered.items() if not sources}
        self.assertEqual(free,{'admitted'},'the only start state is admitted')
        while True:
            more={phase for phase,sources in entered.items() if sources and sources<=free}-free
            if not more:break
            free|=more
        self.assertEqual(free,set(w.NO_EFFECT_PHASES))
        self.assertNotIn('drained',free,'drained is entered again after a stop')
        self.assertTrue(w.NO_EFFECT_PHASES<=set(w.READER_PHASES))


if __name__=='__main__':unittest.main()
