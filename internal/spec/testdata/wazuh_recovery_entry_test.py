"""Whole production recovery callers with real journals/archives/files.

Only Docker/Compose/indexer and rsyslog account/software observations are native
models. No rollback, source, boundary, artifact, namespace or outcome guard is
replaced. This does not certify a VM, image payload, systemd or delivery.
"""
import ast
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


RUNAWAY_SECONDS=100000  # a wait still going after this many simulated seconds never ends: fail it, do not hang the harness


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
        if self.now>RUNAWAY_SECONDS:raise AssertionError('the wait was still going after %d simulated seconds: it has no end'%RUNAWAY_SECONDS)
        for hook in self.hooks:hook(self.now)
    def __getattr__(self,name):
        return getattr(time,name)


def health_body(status='yellow',percent=75.0,initializing=0,relocating=0,unassigned=3,**extra):
    """`GET /_cluster/health` as the OpenSearch cluster health documentation shows it: DOCUMENTED SHAPE, NOT A TARGET CAPTURE."""
    body={'cluster_name':'wazuh-cluster','status':status,'timed_out':False,'number_of_nodes':1,'number_of_data_nodes':1,
          'discovered_master':True,'active_primary_shards':11,'active_shards':11,'relocating_shards':relocating,
          'initializing_shards':initializing,'unassigned_shards':unassigned,'delayed_unassigned_shards':0,
          'number_of_pending_tasks':0,'number_of_in_flight_fetch':0,'task_max_waiting_in_queue_millis':0,
          'active_shards_percent_as_number':percent}
    body.update(extra)
    return json.dumps(body)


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
            # kjelly/pilot#576. The manager's registry (agent id -> the `Client version:` it reports, '(null)' for an agent that never
            # connected): agents may enroll while the stack is down, so a test changes it from a hook. `hooks` run when an event is
            # recorded. The indexer is `red` for `slow_start=(seconds, releases)` simulated seconds after a `compose up` of one of
            # those releases (an indexer recovering its shards); `probe_cost` seconds pass per cluster-health probe; `probes`
            # lists (release, simulated start time) of every one of them.
            self.agents={'001':'4.14.9'};self.hooks={}
            self.clock=None;self.slow_start=None;self.probe_cost=0;self.up_at=-10**9;self.probes=[]
            # kjelly/pilot#579. The plain `GET /_cluster/health` a failed wait probe is judged against (Central.shard_sample): `shards`
            # is None (a red cluster of the documented shape that never moves) or a function of the simulated time the GET starts at
            # returning (HTTP status, body) or raising the Refused a failed curl raises; `sample_cost` seconds pass per GET; `samples`
            # lists (release, simulated start time, argv) of every one of them. A health body is the DOCUMENTED SHAPE, not a target capture.
            self.shards=None;self.sample_cost=0;self.samples=[];self.sample_kwargs=[]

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
            if (kind,name) in self.hooks:self.hooks[(kind,name)]()
        def cluster_status(self):
            """The indexer's `_cluster/health` status, judged at the time the probe STARTS (the probe then takes probe_cost)."""
            begun=self.clock.now if self.clock is not None else 0
            self.probes.append((self.release,begun))
            if self.clock is not None:self.clock.now+=self.probe_cost
            if self.slow_start and self.clock is not None:
                seconds,releases=self.slow_start
                if self.release in releases and begun-self.up_at<seconds:return 'red'
            return 'green'
        def sample_answer(self,argv,kwargs):
            """What `curl -w '\\n%{http_code}' .../_cluster/health` prints; a failed curl raises like Runner.run does."""
            begun=self.clock.now if self.clock is not None else 0
            self.samples.append((self.release,begun,argv));self.sample_kwargs.append(dict(kwargs))
            if self.clock is not None:self.clock.now+=self.sample_cost
            code,body=self.shards(begun) if self.shards is not None else (200,health_body('red',29.4,0,0,24))
            return body+'\n'+str(code)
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
                    self.up_at=self.clock.now if self.clock is not None else 0
            elif argv[1]=='stop':
                self.event('effect','stop');self.running.clear()
            elif argv[1]=='rm':
                self.event('effect','remove');self.present.clear()
            elif argv[1]=='exec':
                if 'curl' in argv and argv[-1].endswith('/_cluster/health'):text=self.sample_answer(argv,kwargs)
                elif argv[-1]=='info':text='WAZUH_VERSION="v'+self.release+'"\n'
                elif argv[-1]=='status':
                    text='\n'.join('wazuh-'+name+' is running...' for name in
                        ('modulesd','logcollector','remoted','analysisd','execd','db','authd','apid'))
                    text+='\nwazuh-clusterd not running...\n'
                    return subprocess.CompletedProcess(argv,1,text,'')
                elif argv[-1]=='-l':text=''.join('   ID: '+identifier+', Name: retained-agent, IP: any, Active\n' for identifier in self.agents)
                elif '-i' in argv and 'agent_control' in argv[-3]:
                    reported=self.agents[argv[-1]]
                    text='Agent ID: '+argv[-1]+'\nClient version: '+('Wazuh v'+reported if reported!='(null)' else '(null)')+'\n'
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
                if '_cluster' in url:return {'status':self.cluster_status()}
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


def strict_outcome(self,item):
    """The judgement of the coordinator before kjelly/pilot#576: the restored registry must equal the baseline exactly.

    Installed in place of Central.recovery_outcome to leave a journal stuck in `recovering` exactly as that coordinator did."""
    if 'registry' not in item:return {}
    if self.check_agents(item['target_version'])!=item['registry']:
        raise w.Refused('restored registry differs from the captured native version baseline')
    return {}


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


    # kjelly/pilot#576 (P1): how long a (re)started central stack may take to turn healthy, in an upgrade, a rollback and a
    # pre-switch recovery. The clock is simulated and only the coordinator's own sleep (and a probe's declared cost) advances it.

    def slow(self,central,seconds,releases,cost=0):
        """An indexer that stays red for `seconds` simulated seconds after the stack starts on one of `releases`."""
        clock=SimulatedTime()
        central.r.clock=clock;central.r.slow_start=(seconds,releases);central.r.probe_cost=cost
        return clock

    def probes(self,central,release):
        return [begun for probed,begun in central.r.probes if probed==release]

    TIMEOUT=('central health wait timed out after 1200 seconds (stalled); shards red 29.4% init=0 reloc=0 unassigned=24; '
             'last probe: indexer health failed')
    FAILED_RECOVERY='central upgrade failed AND recovery failed; persistent journal retained'

    def test_the_health_wait_is_the_shared_progress_wait_with_no_number_of_its_own_and_every_wait_goes_through_it(self):
        # kjelly/pilot#579: the stall window is the former fixed budget (so a wait without shard progress ends exactly where it did),
        # the ceiling bounds a wait that keeps progressing, and Central.wait holds neither number nor a deadline of its own.
        self.assertEqual((w.HEALTH_STALL_SECONDS,w.HEALTH_CEILING_SECONDS,w.HEALTH_POLL_SECONDS),(1200,3600,5))
        tree=ast.parse((existing.REPO/'playbooks/apply/files/wazuh-transaction.py').read_text())
        central=next(node for node in ast.walk(tree) if isinstance(node,ast.ClassDef) and node.name=='Central')
        wait=next(node for node in central.body if isinstance(node,ast.FunctionDef) and node.name=='wait')
        numbers={node.value for node in ast.walk(wait) if isinstance(node,ast.Constant) and type(node.value) in (int,float)}
        calls=[ast.unparse(node.func) for node in ast.walk(wait) if isinstance(node,ast.Call)]
        self.assertIn('wait_with_progress',calls)
        self.assertFalse({420,1200,3600,5}&numbers,'a number of its own in Central.wait is a second definition of the wait')
        self.assertFalse([call for call in calls if call.startswith('time.')],'Central.wait must not read the clock or sleep itself')
        callers={node.name for node in ast.walk(central) if isinstance(node,ast.FunctionDef)
                 and any(isinstance(call,ast.Call) and ast.unparse(call.func)=='self.wait' for call in ast.walk(node))}
        # `start_restored` is the second half of `rollback` (kjelly/pilot#577): the restored stack is started and waited for there,
        # by an attempt that restored and by a rerun that found the restore complete.
        self.assertEqual(callers,{'recover_pre_switch','start_restored','execute'},'every wait of the central stack goes through Central.wait')

    def test_an_indexer_that_needs_longer_than_the_former_allowance_to_turn_healthy_is_waited_for(self):
        for seconds in (430,700,1100):
            with self.subTest(seconds=seconds),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None)
                clock=self.slow(central,seconds,{'4.14.9'})
                with mock.patch.object(w,'time',clock):
                    result=central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertTrue(result['changed'])
                self.assertIsNone(central.active(),'the transaction committed and its journal is gone')
                self.assertEqual(central.discover()['version'],'4.14.9')
                self.assertTrue(seconds<=clock.now<seconds+w.HEALTH_POLL_SECONDS,clock.now)
                self.assertNotIn('image-load',self.effects(central),'nothing was rolled back')
                w.HostWriter(central.root).release(self.OWNER)

    def test_a_stack_that_never_turns_healthy_is_refused_at_the_limit_naming_the_limit_and_the_last_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            clock=self.slow(central,10**9,{'4.14.9'})
            with mock.patch.object(w,'time',clock),self.assertRaises(w.Refused) as caught:
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertTrue(str(caught.exception).startswith(self.RECOVERED),str(caught.exception))
            timeout=caught.exception.__cause__
            self.assertIsInstance(timeout,w.Refused)
            self.assertEqual(str(timeout),self.TIMEOUT)
            self.assertIsInstance(timeout.__context__,w.Refused)
            self.assertIn(str(timeout.__context__),str(timeout),'the last probe is quoted in the message')
            target=self.probes(central,'4.14.9')
            self.assertEqual((target[0],target[-1]),(0,1200),'it probes from the start until the limit, no longer and no shorter')
            self.assertEqual(target[1]-target[0],w.HEALTH_POLL_SECONDS)
            self.assert_restored(central,document,compose,spool)

    def test_the_wait_never_sleeps_past_its_limit_and_its_last_probe_starts_at_the_limit(self):
        # A probe that takes 2 s and a poll of 5 s: 1200 is not a multiple of 7, so the last sleep has to be cut.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            clock=self.slow(central,10**9,{'4.14.9'},cost=2)
            sleeps,real=[],clock.sleep
            def sleep(seconds):
                sleeps.append((clock.now,seconds));real(seconds)
            clock.sleep=sleep
            with mock.patch.object(w,'time',clock),self.assertRaises(w.Refused):
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            target=self.probes(central,'4.14.9')
            limit=target[0]+w.HEALTH_STALL_SECONDS
            self.assertTrue(all(begun<=limit for begun in target),target[-3:])
            self.assertEqual(target[-1],limit,'the last probe starts at the limit, not after it')
            self.assertTrue(all(begun+seconds<=limit for begun,seconds in sleeps),[entry for entry in sleeps if entry[0]+entry[1]>limit])
            self.assertTrue(any(seconds<w.HEALTH_POLL_SECONDS for _,seconds in sleeps),'the sleep before the limit was cut short')
            last=max(index for index,(release,_) in enumerate(central.r.probes) if release=='4.14.9')
            self.assertEqual(central.r.probes[last+1][1],limit+2,'it gave up when its last probe ended: the limit plus one probe')

    def test_a_probe_that_fails_for_any_reason_but_a_refusal_is_never_waited_out(self):
        # Only a Refused is a probe that may turn healthy; an OSError or a KeyError is a bug or a broken host and surfaces at once
        # (waiting 20 minutes for it would only delay the operator, and the typed text would be one that was never reviewed).
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            images=central.discover()['images']
            for failure in (OSError('boom'),KeyError('boom'),ValueError('boom')):
                with self.subTest(failure=type(failure).__name__):
                    clock=SimulatedTime()
                    def health(release,current,failure=failure):
                        raise failure
                    with mock.patch.object(central,'health',health),mock.patch.object(w,'time',clock),self.assertRaises(type(failure)) as caught:
                        central.wait('4.14.1',images)
                    self.assertIs(caught.exception,failure)
                    self.assertEqual(clock.now,0,'it did not sleep and try again')
            # The control: a refusal IS waited out, up to the limit.
            clock=SimulatedTime();calls=[]
            def refusing(release,current):
                calls.append(clock.now)
                if clock.now<12:raise w.Refused('indexer health failed')
            with mock.patch.object(central,'health',refusing),mock.patch.object(w,'time',clock):
                central.wait('4.14.1',images)
            self.assertEqual(calls,[0,5,10,15])

    def test_the_wait_after_a_rollback_has_the_same_limit(self):
        # An upgrade whose Compose start failed is rolled back; the restored stack's indexer is slow to start too.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),'partial')
            clock=self.slow(central,700,{'4.14.1'})
            with mock.patch.object(w,'time',clock),self.assertRaises(w.Refused) as caught:
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertTrue(str(caught.exception).startswith(self.RECOVERED),str(caught.exception))
            self.assertGreaterEqual(clock.now,700)
            self.assert_restored(central,document,compose,spool)
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),'partial')
            clock=self.slow(central,10**9,{'4.14.1'})
            with mock.patch.object(w,'time',clock),self.assertRaises(w.Refused) as caught:
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertTrue(str(caught.exception).startswith(self.FAILED_RECOVERY),str(caught.exception))
            self.assertEqual(str(caught.exception.__cause__),self.TIMEOUT)
            # What main() prints for this real chain: the rollback's own reason and then the failure that started it.
            printed=w.refusal_text(caught.exception)
            self.assertTrue(printed.startswith(self.FAILED_RECOVERY+w.CAUSE_SEPARATOR+self.TIMEOUT[:60]),printed)
            self.assertIn('central health wait timed out after 1200 seconds (stalled); shards red 29.4%',printed)
            self.assertIn('; last probe: ',printed)
            self.assertEqual(printed.count(w.CAUSE_SEPARATOR),2,'outer, the failed recovery, the failure it was recovering from')
            self.assertEqual(printed.count('indexer health failed'),1,'the last probe is quoted once, not again as its own link')
            self.assertTrue(printed.endswith(w.CAUSE_SEPARATOR+'native Compose removed manager before target creation failed'),printed)
            self.assertLessEqual(len(printed),w.TYPED_ERROR_LIMIT)
            restored=self.probes(central,'4.14.1')[1:]  # the first is the admission probe, before the upgrade
            self.assertEqual((restored[0],restored[-1]),(0,1200))
            self.assertEqual(central.active()['phase'],'recovering','the journal stays for the operator')

    def test_the_wait_of_a_recovery_before_the_switch_has_the_same_limit(self):
        for seconds in (700,10**9):
            with self.subTest(seconds=seconds),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None);central.interrupt='stopping'
                with self.assertRaises(Interrupted):
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertEqual(central.active()['phase'],'stopping')
                clock=self.slow(central,seconds,{'4.14.1'})
                with mock.patch.object(w,'time',clock):
                    if seconds<10**9:
                        self.assertTrue(self.recover(central)['recovered'])
                        self.assertGreaterEqual(clock.now,seconds)
                        self.assertIsNone(central.active())
                    else:
                        with self.assertRaises(w.Refused) as caught:
                            self.recover(central)
                        self.assertEqual(str(caught.exception),self.TIMEOUT)
                        self.assertEqual(central.active()['phase'],'stopping')
                        restarted=self.probes(central,'4.14.1')[1:]
                        self.assertEqual((restarted[0],restarted[-1]),(0,1200))

    # kjelly/pilot#579: the wait follows the shards. Its deadline moves forward only while the indexer's own plain `_cluster/health` (the
    # fake's `shards`: a DOCUMENTED SHAPE, not a target capture) shows initializing/relocating/unassigned shards going down or the
    # active percent going up; it fails after HEALTH_STALL_SECONDS without progress and at HEALTH_CEILING_SECONDS in all.

    def moving(self,central,every=300,start=100,until=None):
        """The unassigned shards go down by one every `every` seconds after the stack started (and stop going down at `until`)."""
        def script(now):
            moved=now-central.r.up_at
            if until is not None:moved=min(moved,until)
            return 200,health_body('red',50.0,0,0,start-int(moved//every))
        central.r.shards=script

    def test_an_indexer_that_keeps_assigning_shards_is_waited_for_past_the_stall_window(self):
        for seconds in (1500,2000,3400):
            with self.subTest(seconds=seconds),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None)
                clock=self.slow(central,seconds,{'4.14.9'})
                self.moving(central)
                with mock.patch.object(w,'time',clock):
                    result=central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertTrue(result['changed'])
                self.assertEqual(central.discover()['version'],'4.14.9')
                self.assertTrue(seconds<=clock.now<seconds+w.HEALTH_POLL_SECONDS,clock.now)
                self.assertNotIn('image-load',self.effects(central),'nothing was rolled back')
                self.assertTrue(central.r.samples,'the progress was read from the indexer')
                w.HostWriter(central.root).release(self.OWNER)

    def test_the_same_slow_indexer_whose_shards_do_not_move_is_refused_at_the_stall_window_and_rolled_back(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            clock=self.slow(central,2000,{'4.14.9'})
            central.r.shards=lambda now:(200,health_body('red',50.0,0,0,40))
            with mock.patch.object(w,'time',clock),self.assertRaises(w.Refused) as caught:
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertTrue(str(caught.exception).startswith(self.RECOVERED),str(caught.exception))
            self.assertEqual(str(caught.exception.__cause__),
                             'central health wait timed out after 1200 seconds (stalled); shards red 50.0% init=0 reloc=0 unassigned=40; '
                             'last probe: indexer health failed')
            self.assertEqual(self.probes(central,'4.14.9')[-1],1200)
            self.assert_restored(central,document,compose,spool)

    def test_progress_that_stops_is_given_one_more_stall_window_from_the_last_progress(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            clock=self.slow(central,10**9,{'4.14.9'})
            self.moving(central,until=1500)
            with mock.patch.object(w,'time',clock),self.assertRaises(w.Refused) as caught:
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertEqual(str(caught.exception.__cause__),
                             'central health wait timed out after 2700 seconds (stalled); shards red 50.0% init=0 reloc=0 unassigned=95; '
                             'last probe: indexer health failed')
            target=self.probes(central,'4.14.9')
            self.assertEqual((target[0],target[-1]),(0,2700))
            self.assert_restored(central,document,compose,spool)

    def test_a_wait_that_keeps_progressing_still_ends_at_the_ceiling_and_one_that_turns_healthy_before_it_passes(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            clock=self.slow(central,10**9,{'4.14.9'})
            self.moving(central,every=60,start=10**6)
            with mock.patch.object(w,'time',clock),self.assertRaises(w.Refused) as caught:
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertTrue(str(caught.exception.__cause__).startswith('central health wait timed out after 3600 seconds (ceiling); shards red 50.0%'),
                            str(caught.exception.__cause__))
            target=self.probes(central,'4.14.9')
            self.assertEqual((target[0],target[-1]),(0,w.HEALTH_CEILING_SECONDS))
            self.assert_restored(central,document,compose,spool)
        with tempfile.TemporaryDirectory() as temporary:  # the control: the same progress, healthy at 3500
            central,document,compose,spool=self.create(Path(temporary),None)
            clock=self.slow(central,3500,{'4.14.9'})
            self.moving(central,every=60,start=10**6)
            with mock.patch.object(w,'time',clock):
                self.assertTrue(central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)['changed'])
            self.assertTrue(3500<=clock.now<3505,clock.now)
            w.HostWriter(central.root).release(self.OWNER)

    def test_a_wait_asks_the_indexer_for_its_shards_only_after_a_probe_failed(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            result=central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            self.assertTrue(result['changed'])
            self.assertEqual(central.r.samples,[],'a healthy stack makes no sample: the probe passed')
            w.HostWriter(central.root).release(self.OWNER)
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            clock=self.slow(central,430,{'4.14.9'})
            with mock.patch.object(w,'time',clock):
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            failed=len(self.probes(central,'4.14.9'))-1  # every probe but the last (the passing one) failed
            self.assertEqual(len([sample for sample in central.r.samples if sample[0]=='4.14.9']),failed,'one sample per failed probe')
            w.HostWriter(central.root).release(self.OWNER)

    def test_the_sample_is_a_plain_get_that_reads_the_status_itself_and_the_probe_still_waits_and_fails_on_a_bad_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            self.assertIsNotNone(central.shard_sample())
            argv=central.r.samples[-1][2]
            self.assertEqual(argv[:4],['docker','exec','single-node-wazuh.indexer-1','curl'])
            self.assertEqual(argv[-1],'https://wazuh.indexer:9200/_cluster/health','no wait_for_status, no timeout in the query')
            self.assertNotIn('--fail',argv,'a 503 or a 408 must come back as a status to read, not as a failed command with no body')
            self.assertIn('-w',argv)
            self.assertEqual(argv[argv.index('-w')+1],'\n%{http_code}')
            # Both bounds, each on its own: curl ends the request, the Runner's timeout ends the command when curl itself hangs.
            self.assertIn('--max-time',argv,'the request is bounded by curl')
            self.assertEqual(argv[argv.index('--max-time')+1],'30')
            self.assertEqual(central.r.sample_kwargs[-1].get('timeout'),40,'the command is bounded by the Runner')
            self.assertGreater(central.r.sample_kwargs[-1]['timeout'],int(argv[argv.index('--max-time')+1]),
                               'the Runner outlives curl, so curl is what normally ends a slow request')
            with mock.patch.object(central.r,'json',wraps=central.r.json) as spy:
                central.indexer(['/_cluster/health?wait_for_status=yellow&timeout=20s'])
            probe=spy.call_args[0][0]
            self.assertIn('--fail',probe)
            self.assertEqual(probe[-1],'https://wazuh.indexer:9200/_cluster/health?wait_for_status=yellow&timeout=20s')
            self.assertEqual(probe[:4],argv[:4],'the same container and the same credentials')
            self.assertEqual(probe[probe.index('--cacert'):probe.index('--cacert')+6],argv[argv.index('--cacert'):argv.index('--cacert')+6])

    def test_a_sample_that_cannot_be_read_is_none_and_never_raises(self):
        def refused(now):
            raise w.Refused('operation failed: indexer shard progress sample rc=7')
        def undecodable(now):
            # what subprocess.run(text=True) raises inside Runner.run for output that is not UTF-8: a ValueError, not a Refused
            raise UnicodeDecodeError('utf-8',b'\xff',0,1,'invalid start byte')
        for what,answer in {'a failed command':refused,'output that is not UTF-8':undecodable,'a 503':lambda now:(503,health_body('red')),'a 408':lambda now:(408,health_body('red')),
                            'not JSON':lambda now:(200,'<html>'),'a bool count':lambda now:(200,health_body(unassigned=True)),
                            'a negative count':lambda now:(200,health_body(initializing=-1)),'a status outside the three':lambda now:(200,health_body('purple')),
                            'a missing field':lambda now:(200,'{"status": "red"}'),'an array':lambda now:(200,'[1, 2]')}.items():
            with self.subTest(what),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None)
                central.r.shards=answer
                self.assertIsNone(central.shard_sample())
        with tempfile.TemporaryDirectory() as temporary:  # the passing twin
            central,document,compose,spool=self.create(Path(temporary),None)
            central.r.shards=lambda now:(200,health_body('yellow',90.0,1,2,3))
            self.assertEqual(central.shard_sample(),('yellow',90.0,1,2,3))
        with tempfile.TemporaryDirectory() as temporary:  # and the catch is narrow: a bug in the sampler is not a stalled cluster
            central,document,compose,spool=self.create(Path(temporary),None)
            def broken(now):
                raise KeyError('a bug is not a failed sample')
            central.r.shards=broken
            with self.assertRaises(KeyError):
                central.shard_sample()

    def test_a_wait_whose_samples_are_never_readable_still_ends_at_the_stall_window_and_says_the_shards_are_unknown(self):
        def refused(now):
            raise w.Refused('operation failed: indexer shard progress sample rc=7')
        def undecodable(now):
            raise UnicodeDecodeError('utf-8',b'\xff',0,1,'invalid start byte')
        for what,answer in (('a failed command',refused),('output that is not UTF-8',undecodable)):
            with self.subTest(what),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),None)
                clock=self.slow(central,10**9,{'4.14.9'})
                central.r.shards=answer
                with mock.patch.object(w,'time',clock),self.assertRaises(w.Refused) as caught:
                    central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                self.assertEqual(str(caught.exception.__cause__),
                                 'central health wait timed out after 1200 seconds (stalled); shards unknown; last probe: indexer health failed')
                self.assertEqual(self.probes(central,'4.14.9')[-1],1200)

    def test_nothing_the_indexer_says_beyond_the_five_fields_reaches_the_refusal(self):
        # The sample's cluster name is text the indexer chose; only the status word and the integers of the five fields are printed.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            clock=self.slow(central,10**9,{'4.14.9'})
            central.r.shards=lambda now:(200,health_body('red',50.0,0,0,40,cluster_name='LEAK"}{ secret-sentinel \\ %s',leak='secret-sentinel'))
            with mock.patch.object(w,'time',clock),self.assertRaises(w.Refused) as caught:
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            printed=w.refusal_text(caught.exception)
            self.assertNotIn('secret-sentinel',printed)
            self.assertNotIn('LEAK',printed)
            self.assertIn('shards red 50.0% init=0 reloc=0 unassigned=40',printed)

    def test_the_two_consumers_of_the_refusal_text_read_the_wait_timeout_whole_with_its_shard_segment(self):
        # The strict pattern of wazuh-manager-apply.yml's "Extract only the bounded typed refusal" task, and the one the hotfix reads.
        text=(existing.REPO/'playbooks/apply/wazuh-manager-apply.yml').read_text()
        pattern=re.search(r"regex_search\('(\(\?<=\"error\": \"\)\[\^\"\{\}\]\{1,300\}\(\?=\", \"error_kind\"\))'\)",text)
        self.assertIsNotNone(pattern,'the playbook still extracts the typed error with this strict pattern')
        wait=w.typed_error('refused',self.TIMEOUT)
        encoded=json.dumps(wait)
        self.assertEqual(re.search(pattern.group(1),encoded).group(0),self.TIMEOUT)
        self.assertEqual(wait['error'],self.TIMEOUT,'the typed field keeps every character of the text')
        self.assertLessEqual(len(wait['error']),w.TYPED_ERROR_LIMIT)

    # kjelly/pilot#576 (P3): an agent that registers while the stack is down or being restored is not a reason to leave recovery stuck.

    def enroll(self,central,identifier,reported):
        """`identifier` registers with the manager (reporting `reported`) in the middle of the cold restore."""
        earlier=central.r.hooks.get(('effect','image-load'))
        def register():
            if earlier:earlier()
            central.r.agents[identifier]=reported
        central.r.hooks[('effect','image-load')]=register

    def restored(self,central,failure='partial'):
        with self.assertRaises(w.Refused) as caught:
            central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
        return caught.exception

    def test_agents_that_register_during_the_restore_are_recorded_and_do_not_block_the_recovery(self):
        for name,later,outcome,compatible,recorded in (
                ('known and not newer',{'002':'4.14.1'},'restored_baseline',True,{'002':'4.14.1'}),
                ('never connected',{'002':'(null)'},'restored_baseline_with_unverified_agent',False,{'002':'unknown'}),
                ('newer than the restored manager',{'002':'4.14.9'},'restored_baseline_with_newer_agent',False,{'002':'4.14.9'}),
                ('several kinds',{'002':'4.14.1','003':'(null)','004':'4.14.9'},'restored_baseline_with_newer_agent',False,
                 {'002':'4.14.1','003':'unknown','004':'4.14.9'}),
                ('known and never connected',{'002':'4.14.1','003':'(null)'},'restored_baseline_with_unverified_agent',False,
                 {'002':'4.14.1','003':'unknown'})):
            with self.subTest(name),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),'partial')
                central.r.agents={'001':'4.14.1'}  # a baseline that is itself compatible with the restored 4.14.1
                for identifier,reported in later.items():self.enroll(central,identifier,reported)
                failure=self.restored(central)
                self.assertTrue(str(failure).startswith(self.RECOVERED),str(failure))
                self.assertIsNone(central.active(),'recovery finished: no journal is left stuck in `recovering`')
                manifest=self.committed(central)
                self.assertEqual(manifest['phase'],'recovered')
                self.assertEqual(manifest['outcome'],{'outcome':outcome,'restored_native_available':True,'fleet_compatible':compatible,
                                                      'overall_success':compatible,'c12_pass':compatible,'new_agents':recorded})
                self.assertEqual(manifest['registry'],{'001':'4.14.1'},'the baseline in the journal is never rewritten')
                w.HostWriter(central.root).release(self.OWNER)
                # The receipt must agree with the C12 oracle, which judges the actual registry on its own (kjelly/pilot#576 review).
                try:
                    central.verify()
                    oracle=True
                except w.Refused:
                    oracle=False
                self.assertEqual(manifest['outcome']['c12_pass'],oracle,'the recovery receipt claims what Central.verify() would say')

    def test_a_baseline_that_is_already_incompatible_keeps_its_name_whatever_registers_later(self):
        # Precedence: an incompatible baseline outranks a newer or an unverified late agent (kjelly/pilot#576 review).
        for reported in ('(null)','4.14.9'):
            with self.subTest(late=reported),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),'partial')
                central.r.agents={'001':'4.14.9'}
                self.enroll(central,'002',reported)
                self.restored(central)
                outcome=self.committed(central)['outcome']
                self.assertEqual(outcome['outcome'],'restored_preexisting_incompatible_baseline')
                self.assertEqual((outcome['fleet_compatible'],outcome['overall_success'],outcome['c12_pass']),(False,False,False))
                w.HostWriter(central.root).release(self.OWNER)

    def test_an_explicit_recovery_with_an_unverified_late_agent_finishes_degraded_and_fails_the_command(self):
        # The receipt `main()` turns into the exit code: finished and released, but not a success (rc 2), as for a preexisting skew.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.prepare(Path(temporary))
            item=central.active();item['registry']={'001':'4.14.1'};central.r.agents={'001':'4.14.1'}  # a compatible baseline
            central.write(item,'recovering')
            self.enroll(central,'002','(null)')
            w.HostWriter(central.root).resume(self.OWNER,'central','recover',confirmed=True)
            result=central.execute('4.14.9',recover=True,owner=self.OWNER)
            self.assertTrue(result['recovered'])
            self.assertEqual(result['outcome'],'restored_baseline_with_unverified_agent')
            self.assertEqual((result['fleet_compatible'],result['overall_success'],result['c12_pass']),(False,False,False))
            self.assertEqual(result['new_agents'],{'002':'unknown'})
            self.assertIsNone(central.active(),'the journal is finalized')
            w.HostWriter(central.root).release(self.OWNER)

    def test_without_a_new_agent_the_outcome_is_exactly_what_it_always_was(self):
        for registry,outcome,compatible in (({'001':'4.14.1'},'restored_baseline',True),
                                            ({'001':'4.14.9'},'restored_preexisting_incompatible_baseline',False)):
            with self.subTest(registry=registry),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),'partial')
                central.r.agents=dict(registry)
                self.restored(central)
                self.assertEqual(self.committed(central)['outcome'],{'outcome':outcome,'restored_native_available':True,
                    'fleet_compatible':compatible,'overall_success':compatible,'c12_pass':compatible},'no new_agents key without a new agent')
                w.HostWriter(central.root).release(self.OWNER)

    def test_a_baseline_agent_that_is_missing_or_changed_after_the_restore_is_still_refused_and_named(self):
        for name,after,reason in (
                ('gone, another agent remains',{'002':'4.14.1'},'restored registry lacks an agent of the captured native version baseline (agent ID 001)'),
                ('gone, only the manager remains',{'000':'4.14.1'},'restored registry lacks an agent of the captured native version baseline (agent ID 001)'),
                ('another release',{'001':'4.14.1'},'restored registry differs from the captured native version baseline (agent ID 001)'),
                ('another release and a new agent',{'001':'4.14.1','002':'4.14.1'},'restored registry differs from the captured native version baseline (agent ID 001)'),
                ('no longer reports a release',{'001':'(null)'},'unknown retained agent version in manager registry (agent ID 001)')):
            with self.subTest(name),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),'partial')
                central.r.hooks[('effect','image-load')]=lambda after=after:(central.r.agents.clear(),central.r.agents.update(after))
                failure=self.restored(central)
                self.assertTrue(str(failure).startswith(self.FAILED_RECOVERY),str(failure))
                self.assertEqual(str(failure.__cause__),reason)
                self.assertIn(w.CAUSE_SEPARATOR+reason,w.refusal_text(failure),'the operator reads which agent, not only that recovery failed')
                self.assertEqual(central.active()['phase'],'recovering','the journal stays: nothing was proven')

    def test_checking_agents_without_a_baseline_is_exactly_as_strict_as_before(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            central.r.agents={'001':'4.14.9','002':'(null)'}
            with self.assertRaises(w.Refused) as unknown:
                central.check_agents('4.14.9')
            self.assertEqual(str(unknown.exception),'unknown retained agent version in manager registry (agent ID 002)')
            central.r.agents={'001':'4.14.1','002':'4.14.9'}
            with self.assertRaises(w.Refused) as newer:
                central.check_agents('4.14.1')
            self.assertEqual(str(newer.exception),'a registered agent is newer than the central release (agent ID 002)')
            # With a baseline only an agent OUTSIDE it is read leniently; one inside it is judged as always.
            self.assertEqual(central.check_agents('4.14.1',{'001':'4.14.1'}),{'001':'4.14.1','002':'4.14.9'})
            with self.assertRaises(w.Refused) as inside:
                central.check_agents('4.14.1',{'001':'4.14.1','002':'4.14.1'})
            self.assertEqual(str(inside.exception),str(newer.exception))
            central.r.agents={'001':'4.14.1','002':'(null)'}
            self.assertEqual(central.check_agents('4.14.1',{'001':'4.14.1'}),{'001':'4.14.1','002':None})
            with self.assertRaises(w.Refused):
                central.check_agents('4.14.1',{'001':'4.14.1','002':'4.14.1'})

    def test_an_agent_that_registers_during_the_upgrade_still_fails_the_commit_and_is_rolled_back(self):
        # The forward path is unchanged: only the judgement of the RESTORED registry is lenient about a later agent.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),None)
            central.r.agents={'001':'4.14.1'}
            central.r.hooks[('effect','compose-up-4.14.9')]=lambda:central.r.agents.update({'002':'(null)'})
            failure=self.restored(central)
            self.assertTrue(str(failure).startswith(self.RECOVERED),str(failure))
            self.assertEqual(str(failure.__cause__),'unknown retained agent version in manager registry (agent ID 002)')
            self.assertEqual(self.committed(central)['outcome']['new_agents'],{'002':'unknown'})
            w.HostWriter(central.root).release(self.OWNER)

    def test_a_journal_left_in_recovering_by_the_strict_judgement_is_completed_by_the_lenient_one(self):
        # What the coordinator of #576's base did: it refused a registry with one more agent than the baseline and left the
        # journal in `recovering` (it was written before the refusal). Reproduce exactly that with the strict judgement, then
        # recover the very same journal with the real one: its format has not changed, so it must complete.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),'partial')
            central.r.agents={'001':'4.14.1'}
            self.enroll(central,'002','4.14.1')
            with mock.patch.object(w.Central,'recovery_outcome',strict_outcome):
                failure=self.restored(central)
            self.assertTrue(str(failure).startswith(self.FAILED_RECOVERY))
            self.assertEqual(str(failure.__cause__),'restored registry differs from the captured native version baseline')
            stuck=central.active()
            self.assertEqual((stuck['phase'],stuck['registry']),('recovering',{'001':'4.14.1'}),'the baseline format: id -> release')
            self.assertNotIn('outcome',stuck)
            restores=len([event for event in central.r.events if event[1]=='restore'])
            marker=self.write_after_restore(central)
            result,effects,*_=self.rerun(central)
            self.assertTrue(result['recovered'])
            self.assertEqual(result['outcome'],'restored_baseline')
            self.assertEqual(result['new_agents'],{'002':'4.14.1'})
            self.assertIsNone(central.active())
            self.assertEqual(self.committed(central)['phase'],'recovered')
            # kjelly/pilot#577: the journal proves the cold restore completed, so the rerun does NOT restore the cold backup
            # again (it used to, and whatever was written since the first restore was gone): it only starts the stack and proves it.
            self.assertEqual(len([event for event in central.r.events if event[1]=='restore']),restores)
            self.assertEqual(effects,['compose-up-4.14.1'])
            self.assertEqual(marker.read_text(),'written after the first restore')


    # kjelly/pilot#577: a recovery rerun after the cold restore completed must not restore again.
    #
    # An automatic rollback that restores the cold backup and then fails in a LATER step (the restored indexer never turns healthy,
    # the registry proof refuses, `compose up` fails) leaves the journal in `recovering`. The break-glass recovery used to treat that
    # journal like one that never restored: it stopped the stack, removed the containers, restored the cold backup a second time
    # (discarding everything written since) and only then, with an rsyslog reader, was refused by the reader custody
    # (`new cursor generation changed before qualified activation`), leaving the host stuck for good. The journal proves a completed
    # restore (Reader.restore_completed); then the rerun only starts the restored stack and runs the unchanged proofs.

    DESTRUCTIVE=('compose-stop','stop','remove','restore','image-load')
    MARKER='written after the first restore'

    def stuck(self,root,mode,kind):
        """An automatic rollback that completed the cold restore and then failed in `kind`: (central, document, compose, spool, failure)."""
        central,document,compose,spool=self.create(root,'partial',mode)
        central.r.agents={'001':'4.14.1'}
        if kind=='unhealthy':
            clock=self.slow(central,10**9,{'4.14.1'})
            with mock.patch.object(w,'time',clock):
                failure=self.restored(central)
            central.r.slow_start=None  # the indexer recovers while the operator looks
        elif kind=='registry':
            self.enroll(central,'002','4.14.1')
            with mock.patch.object(w.Central,'recovery_outcome',strict_outcome):
                failure=self.restored(central)
        elif kind=='compose-up':
            failing=[1]
            def fail():
                if failing:
                    failing.pop();raise w.Refused('modeled Compose failure after the restore')
            central.r.hooks[('effect','compose-up-4.14.1')]=fail
            failure=self.restored(central)
        elif kind=='reader-active':
            real,armed=w.Reader.start_reader,[]
            central.r.hooks[('effect','image-load')]=lambda:armed.append(1)  # the rollback has begun: only ITS reader start fails
            def start_reader(reader,item):
                real(reader,item)
                if armed==[1]:
                    armed.append(2);raise w.Refused('modeled failure after the reader was exposed')
            with mock.patch.object(w.Reader,'start_reader',start_reader):
                failure=self.restored(central)
        else:
            raise AssertionError(kind)
        stuck=central.active()
        self.assertEqual(stuck['phase'],'recovering','the journal stays for the operator')
        self.assertTrue(w.Reader.restore_completed(stuck),'the premise: this journal proves the cold restore completed')
        return central,document,compose,spool,failure

    def volume(self,central):
        return next(Path(path) for path in central.active()['paths'] if path.endswith('_data'))

    def write_after_restore(self,central):
        """What the restored stack wrote after the first restore: a recovery that restored again would lose it."""
        marker=self.volume(central)/'written-after-the-first-restore'
        marker.write_text(self.MARKER)
        return marker

    def rerun(self,central):
        """The break-glass recovery once: what it returned (or the refusal it raised), every effect it had, the reader
        stops and starts it asked for."""
        mark,calls,starts=len(central.r.events),len(central.r.unit_calls),len(central.r.unit_starts)
        try:
            result=self.recover(central)
        except w.Refused as refusal:
            result=refusal
        effects=[event[1] for event in central.r.events[mark:] if event[0]=='effect']
        return result,effects,central.r.unit_calls[calls:],central.r.unit_starts[starts:]

    def journal_bytes(self,central):
        item=central.active()
        return central.path.read_bytes(),(Path(item['backup'])/'manifest.json').read_bytes()

    def assert_completed_without_restoring(self,central,spool,marker,outcome,reader_untouched=True):
        """The rerun finished: only the idempotent `compose up` was done, nothing was stopped, removed, loaded or restored."""
        result,effects,calls,starts=outcome
        self.assertIsInstance(result,dict,result)
        self.assertTrue(result['recovered'],result)
        self.assertEqual(effects,['compose-up-4.14.1'],'nothing was stopped, removed, loaded or restored again')
        self.assertNotIn(('systemctl-stop',True),calls,'the reader units were never stopped')
        if reader_untouched:
            self.assertEqual(calls,[],'the reader was exposed by the first attempt: not even its stop proof is asked for again')
            self.assertEqual(starts,[],'the reader was exposed by the first attempt: it is not started again')
        self.assertIsNone(central.active(),'the journal is finalized')
        manifest=self.committed(central)
        self.assertEqual(manifest['phase'],'recovered')
        self.assertEqual(marker.read_text(),self.MARKER,'what was written after the first restore is still there')
        self.assertEqual(central.discover()['version'],'4.14.1')
        self.assertEqual(central.r.running,set(w.SERVICES))
        w.HostWriter(central.root).release(self.OWNER)  # refused while a journal is unfinished
        return manifest

    def test_a_rerun_after_a_restored_stack_that_never_turned_healthy_starts_it_and_restores_nothing(self):
        # The A3 drill of kjelly/pilot#577: the restored indexer never became healthy, the automatic rollback gave up.
        for mode in ('enabled','disabled','never'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'unhealthy')
                self.assertTrue(str(failure).startswith(self.FAILED_RECOVERY),str(failure))
                self.assertEqual(str(failure.__cause__),self.TIMEOUT)
                marker=self.write_after_restore(central)
                before=self.snapshot(spool) if spool.exists() else {}
                identity=os.stat(spool/'state').st_ino if mode=='enabled' else None
                generation=(central.active()['reader'].get('generation') or {}).get('id')
                outcome=self.rerun(central)
                manifest=self.assert_completed_without_restoring(central,spool,marker,outcome)
                self.assertEqual(manifest['outcome']['outcome'],'restored_baseline')
                if mode=='enabled':
                    self.assertEqual(central.r.service['ActiveState'],'active','rsyslog kept running')
                    self.assertEqual(os.stat(spool/'state').st_ino,identity,'the cursor generation is the one the first attempt published')
                    self.assertEqual(self.snapshot(spool),before,'its files are untouched')
                    self.assertEqual(manifest['reader']['generation']['id'],generation)
                    self.assertEqual(manifest['reader']['phase'],'final')

    def test_a_rerun_after_the_registry_proof_refused_the_restored_stack_records_the_late_agent_and_restores_nothing(self):
        # The staging report of kjelly/pilot#577: the first recovery restored everything and was then refused by the strict
        # registry proof (an agent enrolled while the stack was down); the reader was already `final`.
        for mode in ('enabled','disabled','never'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'registry')
                self.assertEqual(str(failure.__cause__),'restored registry differs from the captured native version baseline')
                self.assertEqual(central.active()['reader']['phase'],'final')
                marker=self.write_after_restore(central)
                before=self.snapshot(spool) if spool.exists() else {}
                outcome=self.rerun(central)
                manifest=self.assert_completed_without_restoring(central,spool,marker,outcome)
                self.assertEqual(outcome[0]['outcome'],'restored_baseline')
                self.assertEqual(outcome[0]['new_agents'],{'002':'4.14.1'})
                self.assertEqual(manifest['outcome']['new_agents'],{'002':'4.14.1'})
                if mode=='enabled':
                    self.assertEqual(self.snapshot(spool),before)

    def test_a_rerun_after_compose_up_failed_creates_the_stack_from_the_restored_data(self):
        # The containers were removed before the restore and `compose up` failed: a rerun that only re-verified would be refused for good.
        for mode in ('enabled','disabled','never'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'compose-up')
                self.assertEqual(str(failure.__cause__),'modeled Compose failure after the restore')
                self.assertEqual(central.r.present,set(),'no container exists')
                marker=self.write_after_restore(central)
                outcome=self.rerun(central)
                self.assert_completed_without_restoring(central,spool,marker,outcome)
                self.assertEqual(central.r.present,set(w.SERVICES))

    def test_a_rerun_after_a_failure_with_the_reader_exposed_but_the_producers_not_started_completes(self):
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool,failure=self.stuck(Path(temporary),'enabled','reader-active')
            self.assertEqual(str(failure.__cause__),'modeled failure after the reader was exposed')
            self.assertEqual(central.active()['reader']['phase'],'reader-active')
            self.assertEqual(central.r.service['ActiveState'],'active')
            marker=self.write_after_restore(central)
            before=self.snapshot(spool)
            mark=len(central.r.events)
            outcome=self.rerun(central)
            self.assert_completed_without_restoring(central,spool,marker,outcome)
            self.assertEqual(self.snapshot(spool),before)
            events=central.r.events[mark:]
            intent=events.index(('reader-state','producers-start-intent','recovering'))
            self.assertLess(intent,events.index(('effect','compose-up-4.14.1','recovering')),
                            'the intent to start the producers is durable before they are started, as in the first attempt')

    def test_a_proof_that_still_fails_on_the_rerun_refuses_with_the_journal_unchanged_and_the_next_rerun_completes(self):
        # The indexer is still red on the rerun: a typed refusal, nothing destroyed, the journal byte for byte as it was.
        for mode in ('enabled','disabled'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'unhealthy')
                marker=self.write_after_restore(central)
                journal=self.journal_bytes(central)
                before=self.snapshot(spool) if spool.exists() else {}
                clock=self.slow(central,10**9,{'4.14.1'})
                with mock.patch.object(w,'time',clock):
                    result,effects,calls,starts=self.rerun(central)
                self.assertIsInstance(result,w.Refused)
                self.assertEqual(str(result),self.TIMEOUT)
                self.assertEqual(effects,['compose-up-4.14.1'],'only the idempotent `compose up`; nothing destroyed')
                self.assertEqual((calls,starts),([],[]),'the reader was not touched')
                self.assertEqual(self.journal_bytes(central),journal,'the journal is exactly as it was')
                self.assertEqual(central.active()['phase'],'recovering')
                self.assertEqual(marker.read_text(),self.MARKER)
                if spool.exists():
                    self.assertEqual(self.snapshot(spool),before)
                # The operator fixes the cause; the same command now completes.
                central.r.slow_start=None
                outcome=self.rerun(central)
                self.assert_completed_without_restoring(central,spool,marker,outcome)

    def test_a_baseline_agent_that_is_missing_on_the_rerun_is_still_refused_and_nothing_is_destroyed(self):
        # The strictness of #576 is deliberate: the recovery proof must stay able to fail. It now fails without costing anything.
        for mode in ('enabled','disabled'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'registry')
                reason='restored registry lacks an agent of the captured native version baseline (agent ID 001)'
                central.r.agents.pop('001')  # the baseline agent is gone from the registry
                marker=self.write_after_restore(central)
                journal=self.journal_bytes(central)
                result,effects,calls,starts=self.rerun(central)
                self.assertIsInstance(result,w.Refused)
                self.assertEqual(str(result),reason)
                self.assertEqual(effects,['compose-up-4.14.1'])
                self.assertEqual((calls,starts),([],[]))
                self.assertEqual(self.journal_bytes(central),journal,'the journal is exactly as it was')
                self.assertEqual(marker.read_text(),self.MARKER)
                central.r.agents['001']='4.14.1'  # it registers again
                outcome=self.rerun(central)
                manifest=self.assert_completed_without_restoring(central,spool,marker,outcome)
                self.assertEqual(manifest['outcome']['new_agents'],{'002':'4.14.1'})

    def interrupted_restore(self,root,mode):
        """The first rollback is lost after the PHYSICAL restore, before it was journalled as complete."""
        central,document,compose,spool=self.create(root,'partial',mode)
        def lost(reader,item):
            raise Interrupted('controller lost after the physical restore, before it was journalled')
        with mock.patch.object(w.Reader,'restored',lost),self.assertRaises(Interrupted):
            central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
        return central,document,compose,spool

    def test_a_restore_that_was_interrupted_before_it_was_journalled_is_restored_again(self):
        # The control: only the journal can prove a completed restore. Without that proof the rerun restores, as it always did.
        for mode in ('enabled','disabled','never'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.interrupted_restore(Path(temporary),mode)
                stuck=central.active()
                self.assertEqual(stuck['phase'],'recovering')
                self.assertIn('restore_plan',stuck['reader'],'a plan is written BEFORE the restore: it alone proves nothing')
                self.assertFalse(w.Reader.restore_completed(stuck))
                result,effects,calls,starts=self.rerun(central)
                self.assertIsInstance(result,dict,result)
                self.assertTrue(result['recovered'])
                self.assertIn('restore',effects)
                self.assertIn('image-load',effects)
                self.assertIsNone(central.active())
                self.assertEqual(json.loads(document.read_text()),{'baseline':'old'})
                w.HostWriter(central.root).release(self.OWNER)

    def test_a_journal_without_a_reader_proves_no_completed_restore(self):
        # A journal written before the reader custody existed has no `reader`: nothing in it proves a restore, so its recovery keeps the
        # behaviour it always had (restore again). Only the predicate is exercised: no harness fixture produces such a journal.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool,failure=self.stuck(Path(temporary),'disabled','unhealthy')
            journal=central.active()
            journal.pop('reader')
            self.assertFalse(w.Reader.restore_completed(journal))

    def test_what_a_completed_restore_means_is_read_from_the_durable_restore_facts_only(self):
        # The one predicate, on real journals, one fact at a time. It never depends on the reader phase (a completed restore can be
        # in any of them) and never on a plan that is merely present.
        for mode in ('enabled','disabled'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'unhealthy')
                real=central.active()
                def with_change(change):
                    journal=copy.deepcopy(real);change(journal['reader']);return journal
                def wipe(key):
                    return lambda reader:reader.pop(key,None)
                def intent(state):
                    return lambda reader:reader['restore_intent'].update(state=state)
                refused_once=lambda reader:reader.update(restore_plan=dict(reader['restore_plan'],epoch='e'*32))
                cases=[('the journal as the first attempt left it',lambda reader:None,True),
                       ('the data epoch is still the original one',lambda reader:reader.update(data_epoch='o'*32),False),
                       ('no data epoch',wipe('data_epoch'),False),
                       ('no restore plan',wipe('restore_plan'),False),
                       ('a later plan than the data epoch (a rerun was already refused after planning)',refused_once,False),
                       ('an empty plan epoch equal to an empty data epoch',lambda reader:reader.update(restore_plan={'epoch':''},data_epoch=''),False),
                       ('the plan is not a mapping',lambda reader:reader.update(restore_plan='x'),False)]
                if mode=='enabled':
                    cases+=[('the restore intent is only prepared',intent('prepared'),False),
                            ('no restore intent',wipe('restore_intent'),False),
                            ('the restore intent is not a mapping',lambda reader:reader.update(restore_intent='restored'),False)]
                else:
                    self.assertNotIn('restore_intent',real['reader'],'a disabled reader has no restore intent to ask for')
                for name,change,expected in cases:
                    for phase in sorted(w.READER_PHASES):
                        with self.subTest(case=name,phase=phase):
                            journal=with_change(change);journal['reader']['phase']=phase
                            self.assertIs(w.Reader.restore_completed(journal),expected)
                self.assertIs(w.Reader.restore_completed({}),False)
                self.assertIs(w.Reader.restore_completed({'reader':None}),False)

    def post_restore_phases(self,mode):
        """The reader phases the journal holds from the moment `restored` journalled the completed restore until the rollback
        ends, read from a whole successful rollback of the production code (never written down here)."""
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),'partial',mode)
            central.r.agents={'001':'4.14.1'}
            self.restored(central)
            events=central.r.events
            begun=max(index for index,event in enumerate(events) if event[:2]==('effect','restore'))
            seen=[]
            for event in events[begun:]:
                if event[0]=='reader-state' and event[1] not in seen:seen.append(event[1])
            self.assertIsNone(central.active())
            return seen

    def test_a_rerun_completes_from_every_reader_phase_a_completed_restore_can_be_interrupted_in(self):
        # kjelly/pilot#577: the matrix. The phases are the ones the production rollback itself journals after the restore
        # (post_restore_phases), so a phase added to that path is covered the day it is added. The controller is lost right after the
        # journal holds each of them, once the restore itself was journalled as complete; the rerun must complete without destroying
        # anything. A phase the reader was already in BEFORE the restore (producers-start-intent in the never mode, left by the failed
        # upgrade) is only interesting after it, which is why the interruption is armed by the restore, not by the start of recovery.
        for mode in ('enabled','disabled','never'):
            phases=self.post_restore_phases(mode)
            self.assertTrue(set(phases)<=set(w.READER_PHASES),phases)
            self.assertIn('final',phases)
            for phase in phases:
                with self.subTest(mode=mode,phase=phase),tempfile.TemporaryDirectory() as temporary:
                    central,document,compose,spool=self.create(Path(temporary),'partial',mode)
                    central.r.agents={'001':'4.14.1'}
                    real=w.Reader.restored
                    def restored(reader,item,phase=phase,central=central,real=real):
                        real(reader,item)
                        if item['reader']['phase']==phase:
                            raise Interrupted('controller lost right after the restore was journalled')
                        central.stop_at=phase
                    with mock.patch.object(w.Reader,'restored',restored),self.assertRaises(Interrupted):
                        central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
                    stuck=central.active()
                    self.assertEqual(stuck['reader']['phase'],phase)
                    self.assertEqual(stuck['phase'],'recovering')
                    self.assertTrue(w.Reader.restore_completed(stuck))
                    marker=self.write_after_restore(central)
                    before=self.snapshot(spool) if spool.exists() else {}
                    outcome=self.rerun(central)
                    resumed=phase in w.READER_RESUMED_PHASES
                    self.assert_completed_without_restoring(central,spool,marker,outcome,reader_untouched=resumed)
                    if mode=='enabled':
                        if resumed:
                            self.assertEqual(self.snapshot(spool),before,'an exposed reader and its cursor generation are left alone')
                        else:
                            self.assertEqual(len(outcome[3]),1,'a reader that was not yet exposed is exposed exactly once')
                    self.assertEqual(self.committed(central)['reader']['phase'],'final')

    def test_a_rerun_proves_the_exposed_reader_before_it_starts_the_producers(self):
        # The first attempt proved the reader at the boundary before it started the producers; the rerun that skips the reader's
        # retire and resume must still prove it, at the same place: a reader that cannot be proven is refused before `compose up`
        # (so before anything at all is done), with the journal untouched, and the rerun after the cause is gone completes.
        for mode in ('enabled','disabled','never'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'registry')
                self.assertEqual(central.active()['reader']['phase'],'final')
                marker=self.write_after_restore(central)
                journal=self.journal_bytes(central)
                central.r.boundary_fail=True
                result,effects,calls,starts=self.rerun(central)
                self.assertIsInstance(result,w.Refused)
                self.assertEqual(str(result),'native reader observation unavailable')
                self.assertEqual((effects,calls,starts),([],[],[]),'nothing at all was done, not even `compose up`')
                self.assertEqual(self.journal_bytes(central),journal)
                central.r.boundary_fail=False
                outcome=self.rerun(central)
                self.assert_completed_without_restoring(central,spool,marker,outcome)

    def refused_rerun(self,central,reason):
        """One rerun that must be refused with `reason` and must have done nothing at all: no effect (not even the idempotent
        `compose up`), no reader unit call, the journal and the manifest byte for byte as they were."""
        journal=self.journal_bytes(central)
        result,effects,calls,starts=self.rerun(central)
        self.assertIsInstance(result,w.Refused,result)
        self.assertEqual(str(result),reason)
        self.assertEqual((effects,calls,starts),([],[],[]),'the refusal precedes every effect')
        self.assertEqual(self.journal_bytes(central),journal,'the journal is exactly as it was')

    def test_a_rerun_after_a_completed_restore_still_refuses_a_foreign_consumer_of_the_volumes(self):
        # The dispatch to the no-restore path sits AFTER the ownership checks every recovery has to pass: no consumer outside this
        # stack may have appeared on its volumes since the first attempt. A rerun that skipped the check would start a stack on
        # volumes it has not re-validated. The refusal is before every effect and the same command completes once the cause is gone.
        for mode in ('enabled','disabled','never'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'registry')
                marker=self.write_after_restore(central)
                central.r.foreign_consumer=True  # somebody else started a container on the logs volume
                self.refused_rerun(central,'recovery volume has a foreign consumer')
                central.r.foreign_consumer=False
                outcome=self.rerun(central)
                self.assert_completed_without_restoring(central,spool,marker,outcome)

    def test_a_rerun_after_a_completed_restore_still_refuses_a_retained_archive_that_changed(self):
        # The same position, the scope half: the retained archives are still the recorded ones (they are what a restore would use,
        # and what the journal's scope is validated against), checked before the dispatch.
        for mode in ('enabled','disabled','never'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'registry')
                marker=self.write_after_restore(central)
                archive=Path(central.active()['archives'][0]['archive'])
                original=archive.read_bytes()
                archive.write_bytes(original+b'tampered')
                self.refused_rerun(central,'recovery archive checksum mismatch')
                archive.write_bytes(original)
                outcome=self.rerun(central)
                self.assert_completed_without_restoring(central,spool,marker,outcome)

    def test_a_rerun_after_a_completed_restore_needs_the_exact_host_writer_before_anything_else(self):
        # The writer and its owner are checked before the journal is even asked whether the restore completed. Three ways the authority
        # can differ between the attempts: the marker is gone, it belongs to another owner, or it is not a recovery or apply writer
        # (a canary marker passes the generic owner guard and is refused only by rollback's own check, which the dispatch must follow).
        for mode in ('enabled','disabled'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'registry')
                marker=self.write_after_restore(central)
                writer=w.HostWriter(central.root)
                # 1. the marker is gone
                original=writer.path.read_bytes()
                writer.path.unlink()
                self.refused_rerun_without_resume(central,'operation requires the exact host-wide Wazuh writer owner')
                writer.path.write_bytes(original);writer.path.chmod(0o600)
                # 2. another owner holds the host
                writer.path.write_text(json.dumps({'owner':'2'*32,'component':'central','mode':'recover'}))
                self.refused_rerun_without_resume(central,'operation requires the exact host-wide Wazuh writer owner')
                # 3. the right owner and component but a writer mode that is not a recovery's
                writer.path.write_text(json.dumps({'owner':self.OWNER,'component':'central','mode':'canary'}))
                self.refused_rerun_without_resume(central,'cold recovery journal and host writer authority differ')
                writer.path.write_bytes(original)
                outcome=self.rerun(central)
                self.assert_completed_without_restoring(central,spool,marker,outcome)

    def refused_rerun_without_resume(self,central,reason):
        """refused_rerun for a writer marker the test set up itself (self.rerun's recover() would replace it)."""
        journal=self.journal_bytes(central)
        mark,calls,starts=len(central.r.events),len(central.r.unit_calls),len(central.r.unit_starts)
        with self.assertRaises(w.Refused) as caught:
            central.execute('4.14.9',recover=True,owner=self.OWNER)
        self.assertEqual(str(caught.exception),reason)
        self.assertEqual([event for event in central.r.events[mark:] if event[0]=='effect'],[],'the refusal precedes every effect')
        self.assertEqual((central.r.unit_calls[calls:],central.r.unit_starts[starts:]),([],[]))
        self.assertEqual(self.journal_bytes(central),journal,'the journal is exactly as it was')

    def test_the_rerun_proves_the_exposed_reader_with_the_boundary_of_its_mode_before_compose_up(self):
        # `reader_before_producers` re-proves the reader with `boundary(running=<the reader is enabled>)`: an enabled reader is
        # observed loaded (the runtime check of the running rsyslogd), a disabled or never-configured one cold (no rsyslogd
        # expectation). The first observation of a rerun is that proof and precedes `compose up`; a wrong `running` argument changes
        # which observation is made, so it is read from the recorded observations.
        for mode,observation in (('enabled','reader-loaded'),('disabled','reader-cold'),('never','reader-cold')):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'registry')
                marker=self.write_after_restore(central)
                mark=len(central.r.events)
                outcome=self.rerun(central)
                self.assert_completed_without_restoring(central,spool,marker,outcome)
                names=[event[1] for event in central.r.events[mark:] if event[0] in ('observe','effect')]
                before=names[:names.index('compose-up-4.14.1')]
                self.assertEqual(before,[observation],'the reader is proven once, in its own mode, before the producers start')

    def test_a_rerun_with_the_enabled_reader_down_is_refused_without_a_destructive_step_and_completes_once_it_is_back(self):
        # rsyslog died between the attempts while the journal holds an exposed reader phase. The reader is not restarted by the rerun
        # (it is the exposed reader's custody, not this coordinator's to start), the stack is brought up (idempotent, no data lost)
        # and the native proof of the running reader (local C11) refuses; the journal is as it was. Restart rsyslog and the same
        # command completes. In the coordinator's model the refusal comes after `compose up`; the real helper may refuse at the
        # boundary before it, which only makes it earlier (the runbook says so).
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool,failure=self.stuck(Path(temporary),'enabled','registry')
            self.assertIn(central.active()['reader']['phase'],w.READER_RESUMED_PHASES)
            marker=self.write_after_restore(central)
            before=self.snapshot(spool)
            central.r.external_stop()
            journal=self.journal_bytes(central)
            result,effects,calls,starts=self.rerun(central)
            self.assertIsInstance(result,w.Refused,result)
            self.assertEqual(str(result),'modeled native local C11 unavailable')
            self.assertEqual(effects,['compose-up-4.14.1'],'no destructive step: only the idempotent `compose up`')
            self.assertEqual((calls,starts),([],[]),'the exposed reader is not stopped or started by the rerun')
            self.assertEqual(central.r.service['ActiveState'],'inactive')
            self.assertEqual(self.journal_bytes(central),journal)
            self.assertEqual(marker.read_text(),self.MARKER)
            self.assertEqual(self.snapshot(spool),before)
            central.r.external_restart()  # the operator starts rsyslog again
            outcome=self.rerun(central)
            self.assert_completed_without_restoring(central,spool,marker,outcome)

    def test_a_rerun_with_the_disabled_or_never_reader_does_not_need_rsyslog_running(self):
        # The converse: with no reader to protect the boundary is cold and nothing expects rsyslogd to be up.
        for mode in ('disabled','never'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool,failure=self.stuck(Path(temporary),mode,'registry')
                marker=self.write_after_restore(central)
                central.r.external_stop()
                outcome=self.rerun(central)
                self.assert_completed_without_restoring(central,spool,marker,outcome)
                self.assertEqual(central.r.service['ActiveState'],'inactive','rsyslog was not started by the rerun')

    def test_a_rollback_that_restores_replays_the_reader_in_every_mode_and_a_rerun_after_it_does_not(self):
        # The skip is for the rerun only. A rollback that restored itself keeps retiring the cursor and resuming the reader in every
        # mode, including the never mode, whose journal still holds the reader phase the failed upgrade left (producers-start-intent,
        # one of the phases a rerun skips). A rerun from a reader that is already exposed does neither.
        for mode in ('enabled','disabled','never'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as temporary:
                central,document,compose,spool=self.create(Path(temporary),'partial',mode)
                central.r.agents={'001':'4.14.1'}
                calls=[]
                retire,resume=w.Reader.retire_cursor,w.Reader.resume
                def spy(name,real):
                    def call(reader,item):
                        calls.append(name);return real(reader,item)
                    return call
                central.r.hooks[('effect','image-load')]=lambda:calls.clear()  # only what the rollback does is counted, not the upgrade
                with mock.patch.object(w.Reader,'retire_cursor',spy('retire',retire)),mock.patch.object(w.Reader,'resume',spy('resume',resume)):
                    self.restored(central)
                    self.assertEqual(calls,['retire','resume'],'the rollback that restored replays the reader once')
                    del calls[:]
                    (Path(temporary)/'again').mkdir()
                    central2,document2,compose2,spool2,failure=self.stuck(Path(temporary)/'again',mode,'registry')
                    del calls[:]
                    result=self.rerun(central2)
                    self.assertIsInstance(result[0],dict,result[0])
                    self.assertEqual(calls,[],'a rerun from an exposed reader neither retires the cursor nor resumes the reader')

    def test_a_journal_that_the_old_coordinator_already_refused_once_stays_refused_and_is_not_made_worse(self):
        # The documented limit (runbook §5.6): the coordinator before kjelly/pilot#577 restored a SECOND time on the rerun and was
        # then refused by the reader custody, leaving the journal at `queue-sealed` with a `prepared` restore intent and a data epoch that
        # is not the plan's. That journal proves no completed restore, so the reader custody is not relaxed for it (nothing here loosens
        # `cursor_custody`): the rerun is refused again with the same typed text and, because the stack is already gone, does nothing
        # destructive. The state is reached by running the old behaviour (the predicate answering no) once.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool,failure=self.stuck(Path(temporary),'enabled','unhealthy')
            refusal='new cursor generation changed before qualified activation'
            with mock.patch.object(w.Reader,'restore_completed',staticmethod(lambda item:False)):
                result,effects,calls,starts=self.rerun(central)
            self.assertEqual(str(result),refusal)
            self.assertIn('restore',effects,'the old behaviour restored a second time before it was refused')
            stuck=central.active()
            self.assertEqual((stuck['reader']['phase'],stuck['reader']['restore_intent']['state']),('queue-sealed','prepared'))
            self.assertFalse(w.Reader.restore_completed(stuck),'no completed restore is proven by this journal')
            journal=self.journal_bytes(central)
            result,effects,calls,starts=self.rerun(central)
            self.assertIsInstance(result,w.Refused)
            self.assertEqual(str(result),refusal)
            self.assertFalse({'stop','remove','restore','compose-stop'}&set(effects),effects)
            self.assertEqual(self.journal_bytes(central),journal)

    def test_a_reader_started_by_an_interrupted_exposure_is_refused_before_anything_is_changed(self):
        # `exposure-intent` is written before the reader units are started. If they were started and the controller was lost before
        # `reader-active` was journalled, the arrangement cannot be resumed from the journal: the existing cold proof refuses it.
        with tempfile.TemporaryDirectory() as temporary:
            central,document,compose,spool=self.create(Path(temporary),'partial','enabled')
            central.r.agents={'001':'4.14.1'}
            central.r.hooks[('effect','image-load')]=lambda:setattr(central,'stop_at','exposure-intent')
            with self.assertRaises(Interrupted):
                central.execute('4.14.9',upgrade=True,owner=self.OWNER,reader_ack=True)
            central.r.hooks.pop(('effect','image-load'))  # the interruption was for the first attempt only
            central.r.external_restart()  # the reader units were started
            stuck=central.active()
            self.assertEqual(stuck['reader']['phase'],'exposure-intent')
            self.assertTrue(w.Reader.restore_completed(stuck))
            marker=self.write_after_restore(central)
            journal=self.journal_bytes(central)
            result,effects,calls,starts=self.rerun(central)
            self.assertIsInstance(result,w.Refused)
            self.assertEqual(str(result),'reader cold authority requires the original stopped invocation')
            self.assertEqual((effects,calls,starts),([],[],[]),'nothing at all was done')
            self.assertEqual(self.journal_bytes(central),journal)
            self.assertEqual(marker.read_text(),self.MARKER)

    def test_the_reader_phases_a_rerun_does_not_replay_are_derived_from_the_reader_state_machine(self):
        # The recovery that skips the reader's retire and resume is only sound where the reader is already exposed. Derive that set from
        # READER_TRANSITIONS and compare it with the one definition the recovery reads, so a phase added to or rewired in the graph
        # cannot silently join or leave it: everything reachable from 'reader-active' without passing a phase that stops the
        # reader or seals its queue again.
        graph=w.READER_TRANSITIONS
        self.assertEqual(set(graph),set(w.READER_PHASES))
        stops={'drained','reader-stopped','queue-sealed'}
        resumed,pending={'reader-active'},['reader-active']
        while pending:
            for target in graph[pending.pop()]:
                if target not in stops and target not in resumed:
                    resumed.add(target);pending.append(target)
        self.assertEqual(resumed,set(w.READER_RESUMED_PHASES))
        for phase in stops:
            self.assertNotIn(phase,w.READER_RESUMED_PHASES)
        # The phases a rollback leaves the reader in after the restore are each either replayed or skipped: none is unclassified.
        for mode in ('enabled','disabled','never'):
            for phase in self.post_restore_phases(mode):
                self.assertIn(phase,set(w.READER_PHASES))


if __name__=='__main__':unittest.main()
