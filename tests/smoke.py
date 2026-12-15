#!/usr/bin/env python3
"""End-to-end server test via a local temporary database. No real update commands."""
import gzip, json, os, subprocess, tempfile, time, urllib.request, urllib.error, socket, uuid, sqlite3, tarfile, io
from pathlib import Path
ADMIN='a'*64
INGEST='i'*64
SERVER_VERSION=subprocess.check_output(['target/debug/isec-server','--version'],text=True).strip()
CURRENT_VERSION=subprocess.check_output(['target/debug/isec-agent','--version'],text=True).strip()
assert CURRENT_VERSION == Path('AGENT_VERSION').read_text().strip()
major,minor,patch_version=map(int,CURRENT_VERSION.split('.'))
NEXT_VERSION=f'{major}.{minor}.{patch_version+1}'
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}'
with tempfile.TemporaryDirectory() as work:
    env=dict(os.environ, ISEC_ADMIN_TOKEN=ADMIN,ISEC_VULN_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(Path(work)/'test.db'))
    # Exercise the actual archive importer, not just a prebuilt SQLite fixture.
    archive=Path(work)/'fixture.tar.xz'
    record={"id":"UBUNTU-CVE-2025-1234","severity":[{"type":"Ubuntu","score":"high"}],"affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"git"},"versions":["1.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}
    record["affected"].append({"package":{"ecosystem":"Ubuntu:26.04:LTS","name":"git"},"versions":["3.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4.0"}]}]})
    with tarfile.open(archive,"w:xz") as tar:
        raw=json.dumps(record).encode()
        info=tarfile.TarInfo("osv/cve/2025/UBUNTU-CVE-2025-1234.json")
        info.size=len(raw);tar.addfile(info,io.BytesIO(raw))
    subprocess.run(["target/debug/isec-server","import-osv",str(archive)],env=env,check=True)
    # A corrupt replacement must not erase the previous usable cache.
    broken=Path(work)/"broken.tar.xz";broken.write_bytes(b"not an archive")
    assert subprocess.run(["target/debug/isec-server","import-osv",str(broken)],env=env,capture_output=True).returncode!=0
    feed=sqlite3.connect(str(Path(work)/'test.db.ubuntu-osv.sqlite'))
    assert feed.execute("SELECT count(*) FROM entries").fetchone()[0]==2
    feed.close()
    p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
    def call(path,token=None,body=None,method=None,status=200):
        data=json.dumps(body).encode() if body is not None else None
        headers={'Content-Type':'application/json'}
        if token:headers['Authorization']='Bearer '+token
        request=urllib.request.Request(base+path,data=data,headers=headers,method=method or ('POST' if data is not None else 'GET'))
        try:
            with urllib.request.urlopen(request,timeout=10) as r:
                assert r.status==status,(path,r.status,status)
                data=r.read();return json.loads(data) if 'application/json' in r.headers.get('Content-Type','') else data
        except urllib.error.HTTPError as e:
            assert e.code==status,(path,e.code,status,e.read());return None
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server did not start')
        assert call('/healthz') == {'status':'ok','protocol':1,'version':SERVER_VERSION}
        assert SERVER_VERSION.encode() in call('/')
        ap='/api/v1/admin/devices';call(ap,status=401)
        a=call(ap,ADMIN,{'label':'PILOT-LINUX','platform':'linux'});b=call(ap,ADMIN,{'label':'PILOT-MAC','platform':'macos'});id=a['device_id'];key=a['token'];other=b['token'];agent=f'/api/v1/agent/{id}'
        assert key!=other;call(agent+'/poll',other,{},status=401);call(ap,key,status=401)
        linux_uuid='ea8e1d91a828af98191e7402f1dff3c50ff36ba746f2a208dca68665940b013e'
        snap={'protocol':1,'agent_version':'0.1.0','platform':'linux','hostname':'PILOT-LINUX','os_version':'Ubuntu','arch':'x86_64','hardware_uuid':linux_uuid,'hardware_uuid_kind':'openvpn3_machine_hash','packages':[{'source':'apt','name':'git:amd64','version':'1.0'}],'available':[{'source':'apt','name':'git','target':'2.0'}],'sources':[{'source':'apt','state':'ok','detail':'verified'}],'reboot_required':False}
        def confirm_station(device_id):
            route=ap+'/'+device_id
            classification=call(route,ADMIN)['device']['classification']
            call(route+'/role',ADMIN,{'role':'workstation','environment':'test','revision':classification['revision']})
        confirm_station(id)
        # Automatic enrollment uses a bounded, revocable bootstrap key; agents retain unique credentials.
        kp='/api/v1/admin/enrollment-keys'
        call(kp,key,status=401)
        bk=call(kp,ADMIN,{'label':'Test batch','ttl_minutes':60,'max_uses':1})
        secret=bk['key'];eid=str(uuid.uuid4());etoken=uuid.uuid4().hex+uuid.uuid4().hex
        payload={'device_id':eid,'token':etoken,'platform':'linux','hostname':'AUTO-LINUX','os_version':'Ubuntu','arch':'x86_64','agent_version':'0.2.0','username':'employee','hardware_uuid':None}
        call('/api/v1/enroll',secret,dict(payload,hardware_uuid=linux_uuid),status=400)
        call('/api/v1/enroll','0'*64,payload,status=401)
        assert call('/api/v1/enroll',secret,payload)['approval']=='pending'
        assert call('/api/v1/enroll',secret,payload)['device_id']==eid
        klist=call(kp,ADMIN)['keys'];assert len(klist)==1 and klist[0]['uses']==1 and 'key' not in klist[0]
        call('/api/v1/enroll',secret,dict(payload,device_id=str(uuid.uuid4()),token=uuid.uuid4().hex+uuid.uuid4().hex),status=401)
        epath='/api/v1/agent/'+eid
        assert call(epath+'/status',etoken)['approval']=='pending'
        call(epath+'/status',secret,status=401)
        call(epath+'/inventory',etoken,snap,status=403)
        call(epath+'/poll',etoken,{},status=403)
        call(ap+'/'+eid+'/jobs',ADMIN,{'kind':'scan'},status=409)
        ed=call(ap+'/'+eid,ADMIN)['device'];assert ed['hostname']=='AUTO-LINUX' and ed['approval']=='pending' and 'token' not in ed['enrollment']
        call(ap+'/'+eid+'/approve',etoken,{},status=401)
        call(ap+'/'+eid+'/approve',ADMIN,{})
        assert call(epath+'/status',etoken)['approval']=='approved'
        call(epath+'/inventory',etoken,snap)
        observed=call(ap+'/'+eid,ADMIN)['device']['enrollment'];assert observed['hardware_uuid']==linux_uuid and observed['hardware_uuid_kind']=='openvpn3_machine_hash'
        changed_uuid='b'*64;call(epath+'/inventory',etoken,dict(snap,hardware_uuid=changed_uuid))
        observed=call(ap+'/'+eid,ADMIN)['device']['enrollment'];assert observed['hardware_uuid']==changed_uuid
        with sqlite3.connect(str(Path(work)/'test.db')) as conn:
            assert conn.execute("SELECT count(*) FROM device_identifiers WHERE device_id=? AND kind='openvpn3_machine_hash'",(eid,)).fetchone()[0]==2
        call(epath+'/inventory',etoken,snap)
        confirm_station(eid)
        call(kp+'/'+bk['id']+'/revoke',ADMIN,{})
        assert call(epath+'/status',etoken)['approval']=='approved'
        # Retry after expiry or revocation is accepted only with the original device credentials.
        assert call('/api/v1/enroll',secret,payload)['approval']=='approved'
        call('/api/v1/enroll',secret,dict(payload,token=uuid.uuid4().hex+uuid.uuid4().hex),status=409)
        bk2=call(kp,ADMIN,{'label':'Auto pilot','ttl_minutes':60,'max_uses':2,'auto_approve':True})
        payload2=dict(payload,device_id=str(uuid.uuid4()),token=uuid.uuid4().hex+uuid.uuid4().hex,platform='macos')
        assert call('/api/v1/enroll',bk2['key'],payload2)['approval']=='approved'
        call(kp+'/'+bk2['id']+'/revoke',ADMIN,{})
        call('/api/v1/enroll',bk2['key'],dict(payload,device_id=str(uuid.uuid4()),token=uuid.uuid4().hex+uuid.uuid4().hex),status=401)
        # Exercise the actual agent's enrollment and private config in the unprivileged CI runner.
        if os.getuid()!=0:
            bk3=call(kp,ADMIN,{'label':'CLI pilot','ttl_minutes':60,'max_uses':1})
            config=Path(work)/'agent.json';kf=Path(work)/'key';kf.write_text(bk3['key']);kf.chmod(0o600)
            args=['target/debug/isec-agent','enroll','--server',base,'--allow-local-http','--config',str(config),'--key-file',str(kf)]
            subprocess.run(args,check=True,timeout=60)
            cfg=json.loads(config.read_text());assert config.stat().st_mode & 0o077==0 and not Path(str(config)+'.pending').exists()
            assert call('/api/v1/agent/'+cfg['device_id']+'/status',cfg['token'])['approval']=='pending'
            assert subprocess.run(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode!=0
            kf.unlink()
        call(agent+'/inventory',key,snap);assert call(ap+'/'+id,ADMIN)['device']['enrollment']['hardware_uuid']==linux_uuid
        call(agent+'/inventory',key,dict(snap,platform='macos'),status=400)
        snap['packages'][0]['version']='2.0';call(agent+'/inventory',key,snap)
        detail=call(ap+'/'+id,ADMIN);assert detail['inventory']['packages'][0]['version']=='2.0';assert detail['changes'][0]['details']['items'][0]['before']==['1.0']
        # Failure to read a source must never create a false removal.
        call(agent+'/inventory',key,dict(snap,packages=[],sources=[{'source':'apt','state':'unavailable','detail':'test failure'}]));assert len(call(ap+'/'+id,ADMIN)['changes'])==1
        call('/api/v1/ingest/findings',INGEST,{},status=404)
        job=call(ap+'/'+id+'/jobs',ADMIN,{'kind':'scan'});call(ap+'/'+id+'/jobs',ADMIN,{'kind':'scan'},status=409);call(ap+'/'+id+'/jobs',ADMIN,{'kind':'scan','command':'whoami'},status=422)
        lease=call(agent+'/poll',key,{});assert lease['id']==job['id'];result=f"{agent}/jobs/{job['id']}/result"
        report={'nonce':lease['nonce'],'outcome':'scanned','exit_code':None,'message':'Inventory received'};call(result,key,dict(report,nonce='invalid'),status=409);call(result,key,report);assert call(result,key,report)['duplicate']
        assert call(agent+'/poll',key,{}) is None
        # Rename affects the existing ID, never credentials, enrollment or jobs.
        before=call(ap+'/'+id,ADMIN)
        renamed=dict(snap,hostname='PILOT-LINUX-RENAMED')
        call(agent+'/inventory',other,renamed,status=401)
        call(agent+'/inventory',key,renamed)
        after=call(ap+'/'+id,ADMIN)
        assert after['device']['id']==id and after['device']['label']==renamed['hostname']
        assert after['device']['hostname']==renamed['hostname'] and after['jobs']==before['jobs'] and after['changes']==before['changes']
        assert next(d for d in call(ap,ADMIN)['devices'] if d['id']==id)['label']==renamed['hostname']
        for name in ['unknown','   ',renamed['hostname']]:
            call(agent+'/inventory',key,dict(snap,hostname=name))
            assert call(ap+'/'+id,ADMIN)['device']['label']==renamed['hostname']
        events=[x for x in call('/api/v1/admin/audit',ADMIN)['events'] if x['device_id']==id and x['action']=='device.hostname.changed']
        assert len(events)==1 and json.loads(events[0]['detail'])=={'before':'PILOT-LINUX','after':renamed['hostname']}
        snap['hostname']=renamed['hostname']

        # Legacy script assignment and delivery cannot be used after migration.
        call(ap+'/'+id+'/jobs',ADMIN,{'kind':'request_update'},status=409)
        call(agent+'/jobs/'+str(uuid.uuid4())+'/updater',key,status=404)
        # Native approval is available only for exact versions in a fresh supported snapshot.
        snap.update(agent_version='0.4.0',distro_id='ubuntu',distro_version='24.04',native_apt=True,
                    packages=[{'source':'apt','name':'git:amd64','version':'1.0','source_package':'git','source_version':'1.0'}],
                    available=[{'source':'apt','name':'git:amd64','target':'2.0'}],
                    sources=[{'source':'apt','state':'ok','detail':'verified'},{'source':'apt_updates','state':'cached','detail':'cached'}])
        call(agent+'/inventory',key,snap)
        d=call(ap+'/'+id,ADMIN);assert d['assessment']['high']==1 and d['assessment']['items'][0]['cve']=='CVE-2025-1234'
        patch_path=ap+'/'+id+'/patches'
        plan={'updates':[{'name':'git:amd64','installed':'1.0','target':'2.0'}]}
        call(patch_path,key,plan,status=401)
        call(patch_path,ADMIN,{'updates':[{'name':'git:amd64','installed':'1.0','target':'3.0'}]},status=409)
        call(patch_path,ADMIN,{'updates':[{'name':'--bad:amd64','installed':'1.0','target':'2.0'}]},status=400)
        call(patch_path,ADMIN,dict(plan,command='sudo bash'),status=422)
        job=call(patch_path,ADMIN,plan);jid=job['id'];patch=agent+'/patches/'+jid
        call(patch_path,ADMIN,plan,status=409)
        assert call(agent+'/patches/pending',key)['id']==jid
        call(agent+'/patches/pending',other,status=401)
        call(patch+'/claim',key,{'plan':plan,'consent':False,'network_confirmed':True},status=400)
        call(patch+'/claim',key,{'plan':plan,'consent':True,'network_confirmed':False},status=400)
        pending=call(agent+'/patches/pending',key)
        assert pending['reminders']==0 and pending['next_reminder']<=time.time()
        deferred=call(patch+'/defer',key,{'choice':'deferred'})
        assert int(time.time())+14395<=deferred['next_reminder']<=int(time.time())+14405
        call(patch+'/defer',key,{'choice':'ignored'},status=409)
        assert call(agent+'/patches/pending',key)['reminders']==1
        db=sqlite3.connect(str(Path(work)/'test.db'));db.execute("UPDATE patch_assignments SET next_reminder=? WHERE id=?",(int(time.time())-1,jid));db.commit();db.close()
        call(patch+'/defer',key,{'choice':'ignored'})
        assert call(agent+'/patches/pending',key)['reminders']==2
        # A deferred assignment can still be voluntarily installed before the next reminder.
        lease=call(patch+'/claim',key,{'plan':plan,'consent':True,'network_confirmed':True})
        assert call(agent+'/patches/pending',key) is None
        call(patch+'/claim',key,{'plan':plan,'consent':True,'network_confirmed':True},status=409)
        call(patch_path+'/'+jid+'/cancel',ADMIN,{},status=409)
        report={'nonce':lease['nonce'],'exit_code':0,'message':'verified','inventory_verified':True,'reboot_required':True,'packages':[{'name':'git:amd64','before':'1.0','target':'2.0','after':'2.0'}]}
        call(patch+'/report',key,dict(report,nonce='invalid'),status=409)
        call(patch+'/report',key,dict(report,packages=[]),status=400)
        snap['packages'][0].update(version='2.0',source_version='2.0');snap['available']=[]
        call(agent+'/inventory',key,snap)
        assert call(patch+'/report',key,report)['status']=='reboot_required'
        assert call(patch+'/report',key,report)['duplicate']
        d=call(ap+'/'+id,ADMIN);assert d['patches'][0]['report']['packages'][0]['after']=='2.0'
        assert d['assessment']['total']==0
        # Cancellation prevents installation; old approvals cannot be claimed.
        snap['packages'][0].update(version='1.0',source_version='1.0');snap['available']=[{'source':'apt','name':'git:amd64','target':'2.0'}]
        call(agent+'/inventory',key,snap)
        cancel=call(patch_path,ADMIN,plan)['id']
        call(patch_path+'/'+cancel+'/cancel',ADMIN,{})
        call(agent+'/patches/'+cancel+'/claim',key,{'plan':plan,'consent':True,'network_confirmed':True},status=409)
        assert call(agent+'/patches/pending',key) is None
        # Exact Snap candidate and backward compatibility: 0.4.0 does not
        # advertise native Snap, so it cannot receive a Snap assignment.
        snap['packages'].append({'source':'snap','name':'core22','version':'20261001@rev3100'})
        snap['available'].append({'source':'snap','name':'core22','target':'20261106@rev3177'})
        snap['sources'] += [{'source':'snap','state':'ok','detail':'verified'},{'source':'snap_updates','state':'ok','detail':'listed'}]
        sp={'updates':[{'source':'snap','name':'core22','installed':'20261001@rev3100','target':'20261106@rev3177'}]}
        call(agent+'/inventory',key,snap)
        call(patch_path,ADMIN,sp,status=409)
        snap.update(agent_version='0.4.1',native_snap=True)
        call(agent+'/inventory',key,snap)
        call(patch_path,ADMIN,{'updates':[dict(sp['updates'][0],target='20261106@rev3178')]},status=409)
        call(patch_path,ADMIN,{'updates':[dict(sp['updates'][0],target='v@rev1;whoami')]},status=400)
        sj=call(patch_path,ADMIN,sp)['id'];spath=agent+'/patches/'+sj
        assert call(agent+'/patches/pending',key)['plan']==sp
        sl=call(spath+'/claim',key,{'plan':sp,'consent':True,'network_confirmed':True})
        sr={'nonce':sl['nonce'],'exit_code':0,'message':'verified','inventory_verified':True,'reboot_required':False,'packages':[{'source':'snap','name':'core22','before':'20261001@rev3100','target':'20261106@rev3177','after':'20261106@rev3177'}]}
        call(spath+'/report',key,dict(sr,packages=[dict(sr['packages'][0],source='apt')]),status=400)
        snap['packages'][-1]['version']='20261106@rev3177';snap['available']=[];call(agent+'/inventory',key,snap)
        assert call(spath+'/report',key,sr)['status']=='succeeded'
        # A complete 100-package assignment and scoped device views; no real installation.
        large=dict(snap,agent_version='0.4.6',hostname='AUTO-LINUX',packages=[{'source':'apt','name':f'pkg{i:04d}:amd64','version':'1.0','source_package':f'pkg{i:04d}','source_version':'1.0'} for i in range(1500)],available=[{'source':'apt','name':f'pkg{i:04d}:amd64','target':'2.0'} for i in range(100)])
        call(epath+'/inventory',etoken,large)
        view=ap+'/'+eid+'/view/'
        assert len(call(view+'inventory',ADMIN)['inventory']['packages'])==1500
        uv=call(view+'updates',ADMIN);assert len(uv['inventory']['packages'])==100 and len(uv['inventory']['available'])==100 and 'assessment' not in uv
        assert set(call(view+'jobs',ADMIN))=={'jobs','patches'}
        assert set(call(view+'vulnerabilities',ADMIN))=={'assessment','feed_sync'}
        assert set(call(view+'agent',ADMIN))=={'agent_releases','release_catalog'}
        assert set(call(view+'changes',ADMIN))=={'changes'}
        call(view+'inventory',etoken,status=401)
        req=urllib.request.Request(base+view+'inventory',headers={'Authorization':'Bearer '+ADMIN,'Accept-Encoding':'gzip'})
        with urllib.request.urlopen(req,timeout=10) as r:
            assert r.headers.get('Content-Encoding')=='gzip';compressed=r.read();raw=gzip.decompress(compressed)
            assert len(json.loads(raw)['inventory']['packages'])==1500 and len(compressed)*3<len(raw),(len(compressed),len(raw))
            print(f'PASS: inventory gzip {len(raw)} -> {len(compressed)} bytes',flush=True)
        plan100={'updates':[{'source':'apt','name':f'pkg{i:04d}:amd64','installed':'1.0','target':'2.0'} for i in range(100)]}
        p100=call(ap+'/'+eid+'/patches',ADMIN,plan100)['id'];delivery=epath+'/patches/'+p100+'/delivery'
        assert len(call(epath+'/patches/pending',etoken)['plan']['updates'])==100
        pview=lambda:next(p for p in call(view+'jobs',ADMIN)['patches'] if p['id']==p100)
        assert pview()['received_at'] is None
        call(delivery,key,{'state':'presenting'},status=401)
        call(delivery,etoken,{'state':'invented'},status=400)
        call(delivery,etoken,{'state':'waiting_session'});assert pview()['received_at'] and pview()['delivery_state']=='waiting_session'
        call(delivery,etoken,{'state':'presenting'});assert pview()['delivery_state']=='presenting' and pview()['status']=='awaiting_user'
        # No delivery state may silently authorize execution.
        call(epath+'/patches/'+p100+'/claim',etoken,{'plan':plan100,'consent':False,'network_confirmed':True},status=400)
        call(ap+'/'+eid+'/patches/'+p100+'/cancel',ADMIN,{})
        call(delivery,etoken,{'state':'presenting'},status=409)
        print('PASS: 100 exact packages, authenticated delivery receipt, pending/desktop states, no implicit consent',flush=True)
        # Fleet CVEs are deduplicated across binaries, and exact plans use each distro's candidate.
        vp='/api/v1/admin/vulnerabilities'
        call(vp,status=401)
        call('/api/v1/admin/updates/approve-all',key,{},status=401)
        # Clear earlier fixture CVE; retain the old agent to exercise the >100 gate.
        snap['packages'][0].update(version='2.0',source_version='2.0');snap['available']=[];call(agent+'/inventory',key,snap)
        old_large=dict(large,available=[{'source':'apt','name':f'pkg{i:04d}:amd64','target':'2.0'} for i in range(150)])
        call(epath+'/inventory',etoken,old_large)
        call(ap+'/'+eid+'/patches/all',ADMIN,{},status=409)
        fixtures=[]
        for rel,before,target in [('24.04','1.0','2.0'),('26.04','3.0','4.0')]:
            reg=call(ap,ADMIN,{'label':'CVE-'+rel,'platform':'linux'})
            path='/api/v1/agent/'+reg['device_id']
            inv=dict(large,agent_version='0.4.7',hostname='CVE-'+rel,distro_version=rel,os_version='Ubuntu '+rel,
                packages=large['packages'][:150]+[{'source':'apt','name':'git:'+arch,'version':before,'source_package':'git','source_version':before} for arch in ['amd64','arm64']],
                available=[{'source':'apt','name':f'pkg{i:04d}:amd64','target':'2.0'} for i in range(150)]+[{'source':'apt','name':'git:'+arch,'target':target} for arch in ['amd64','arm64']])
            call(path+'/inventory',reg['token'],inv)
            confirm_station(reg['device_id'])
            fixtures.append((reg,path,inv,target))
        def wait_index():
            for _ in range(100):
                r=call(vp+'?q=CVE-2025-1234',ADMIN)
                if r['items'] and r['items'][0]['device_count']==2 and r['items'][0]['fixable_devices']==2:return r
                time.sleep(.1)
            raise AssertionError(('fleet CVE index not ready',r))
        r=wait_index();assert r['items'][0]['update_count']==4
        details=call(vp+'/CVE-2025-1234',ADMIN)
        for reg,path,inv,target in fixtures:
            item=next(x for x in details['devices'] if x['device_id']==reg['device_id'])
            assert {u['target'] for u in item['updates']}=={target}
            d=next(x for x in call(ap,ADMIN)['devices'] if x['id']==reg['device_id'])
            assert d['cve']['total']==1 and d['cve']['high']==1
            assert d['package_count']==len(inv['packages']) and d['available_count']==len(inv['available']),d
            assert d['hostname']==inv['hostname'] and d['agent_version']==inv['agent_version'],d
        approved=call(vp+'/CVE-2025-1234/approve',ADMIN,{})
        assert approved['created']==2
        assert call(vp+'/approve-all',ADMIN,{})['already_approved']==2
        old_pending=[call(path+'/patches/pending',reg['token']) for reg,path,inv,target in fixtures]
        assert all(len(p['plan']['updates'])==2 for p in old_pending)
        bulk=call('/api/v1/admin/updates/approve-all',ADMIN,{})
        assert bulk['extended']>=2 and bulk['skipped']>=1
        for (reg,path,inv,target),old in zip(fixtures,old_pending):
            pending=call(path+'/patches/pending',reg['token'])
            assert pending['id']==old['id'] and len(pending['plan']['updates'])==152
            call(path+'/patches/'+old['id']+'/claim',reg['token'],{'plan':old['plan'],'consent':True,'network_confirmed':True},status=409)
            assert call(ap+'/'+reg['device_id']+'/patches/all',ADMIN,{})['status']=='already_approved'
            call(ap+'/'+reg['device_id']+'/patches/'+old['id']+'/cancel',ADMIN,{})
        print('PASS: fleet deduplicated CVEs across releases, distinct exact fixes, all 152 updates, old agent gate, stale consent rejected',flush=True)
        # Catalog groups OS releases; individual and group approval keep exact
        # per-device targets and never select the other OS group.
        from urllib.parse import urlencode
        up='/api/v1/admin/updates'
        call(up,key,status=401)
        catalog=call(up+'?'+urlencode({'q':'git:amd64'}),ADMIN)
        group_rows=[r for r in catalog['items'] if r['name']=='git:amd64' and 'Ubuntu ' in r['os']]
        assert len(group_rows)>=2,group_rows
        for reg,path,inv,target in fixtures:
            os_group='linux · '+inv['os_version']
            items=call(up+'?'+urlencode({'os':os_group,'q':'git:amd64'}),ADMIN)['items']
            item=next(r for r in items if r['target']==target)
            selector={k:item[k] for k in ('os','source','name','target')}
            assert call(up+'/detail?'+urlencode(selector),ADMIN)['devices'][0]['label']
            result=call(up+'/approve',ADMIN,selector)
            assert result['created']>=1
            pending=call(path+'/patches/pending',reg['token']);assert pending['plan']['updates'][0]['target']==target
            for other_device,otherpath,_,_ in fixtures:
                if other_device['device_id']!=reg['device_id']:assert call(otherpath+'/patches/pending',other_device['token']) is None
            result=call(up+'/approve-os',ADMIN,{'os':os_group})
            assert result['extended']>=1
            pending=call(path+'/patches/pending',reg['token']);assert len(pending['plan']['updates'])==152
            call(ap+'/'+reg['device_id']+'/patches/'+pending['id']+'/cancel',ADMIN,{})
        print('PASS: OS-grouped update registry, exact package approval, OS-scoped bulk approval',flush=True)
        # One employee consent; expanded dependencies are audited under the
        # same running lease, never need an operator action.
        reg,path,inv,target=fixtures[0]
        inv=dict(inv,agent_version=CURRENT_VERSION);call(path+'/inventory',reg['token'],inv)
        pp=ap+'/'+reg['device_id']+'/patches'
        original={'updates':[{'name':'git:amd64','installed':'1.0','target':'2.0'}]}
        expanded={'updates':original['updates']+[
            {'name':'pkg0001:amd64','installed':'1.0','target':'2.0'},
            {'name':'isec-newdep:all','installed':'','target':'1.0'}]}
        call(pp,ADMIN,expanded,status=409)
        j=call(pp,ADMIN,original)['id'];pjob=path+'/patches/'+j
        lease=call(pjob+'/claim',reg['token'],{'plan':original,'consent':True,'network_confirmed':True})
        payload={'nonce':lease['nonce'],'plan':expanded}
        call(pjob+'/resolve',key,payload,status=401)
        call(pjob+'/resolve',reg['token'],dict(payload,nonce='wrong'),status=409)
        call(pjob+'/resolve',reg['token'],dict(payload,plan={'updates':[dict(original['updates'][0],target='3.0')]+expanded['updates'][1:]}),status=400)
        assert call(pjob+'/resolve',reg['token'],payload)['additional']==2
        assert call(pjob+'/resolve',reg['token'],payload)['status']=='running'
        assert call(path+'/patches/pending',reg['token']) is None
        call(pp+'/all',ADMIN,{},status=409)
        detail=next(p for p in call(ap+'/'+reg['device_id']+'/view/jobs',ADMIN)['patches'] if p['id']==j)
        assert detail['status']=='running' and detail['plan']==original and detail['proposal']==expanded
        report={'nonce':lease['nonce'],'exit_code':0,'message':'synthetic verified','inventory_verified':True,'reboot_required':False,
                'packages':[{'name':u['name'],'before':u['installed'],'target':u['target'],'after':u['target']} for u in expanded['updates']]}
        call(pjob+'/report',reg['token'],dict(report,packages=report['packages'][:1]),status=400)
        assert call(pjob+'/report',reg['token'],report)['status']=='succeeded'
        detail=next(p for p in call(ap+'/'+reg['device_id']+'/view/jobs',ADMIN)['patches'] if p['id']==j)
        assert len(detail['report']['packages'])==3 and detail['plan']==original and detail['proposal']==expanded
        # Older binaries stop after proposing, so automatically requeue the
        # exact expanded plan for another employee consent, never the operator.
        j=call(pp,ADMIN,original)['id'];pjob=path+'/patches/'+j
        lease=call(pjob+'/claim',reg['token'],{'plan':original,'consent':True,'network_confirmed':True})
        payload={'nonce':lease['nonce'],'plan':expanded}
        assert call(pjob+'/propose',reg['token'],payload)['status']=='awaiting_user'
        assert call(pjob+'/propose',reg['token'],payload)['status']=='awaiting_user'
        assert call(path+'/patches/pending',reg['token'])['plan']==expanded
        call(pp+'/'+j+'/cancel',ADMIN,{})
        print('PASS: automatic dependency recording, exact expanded report, same lease and legacy consent compatibility',flush=True)
        # Disabled offline feed status is admin-only and cannot queue a job.
        call('/api/v1/admin/vulnerability-feed',key,status=401)
        assert call('/api/v1/admin/vulnerability-feed',ADMIN)['phase']=='disabled'
        call('/api/v1/admin/vulnerability-feed',ADMIN,{},status=409)
        # Managed release flow never invokes a desktop prompt or asks for
        # package-update consent. A stripped real agent is signed; no installer executes it in this test.
        kdir=Path(work)/'signing';release_dir=Path(work)/'agent-releases';payload=Path(work)/'fixture-agent'
        subprocess.run(['strip','-o',str(payload),'target/debug/isec-agent'],check=True)
        subprocess.run(['target/debug/isec-server','release-keygen',str(kdir)],check=True,timeout=10)
        for wrong,v,arch in [(payload,NEXT_VERSION,'x86_64'),(payload,CURRENT_VERSION,'aarch64'),(Path('target/debug/isec-server'),CURRENT_VERSION,'x86_64')]:
            wrong_dir=Path(work)/'wrong-release'
            result=subprocess.run(['target/debug/isec-server','sign-agent-release',str(kdir/'private.pkcs8'),str(wrong),v,arch,str(wrong_dir)],capture_output=True,timeout=20)
            assert result.returncode!=0 and not wrong_dir.exists(),result.stderr

        subprocess.run(['target/debug/isec-server','sign-agent-release',str(kdir/'private.pkcs8'),str(payload),CURRENT_VERSION,'x86_64',str(release_dir)],check=True,timeout=10,stdout=subprocess.DEVNULL)
        (release_dir/'agent-release.pub').write_bytes((kdir/'agent-release.pub').read_bytes())
        m=json.loads((release_dir/'current.json').read_text())
        rp=ap+'/'+id+'/releases'
        call(rp,ADMIN,{'sha256':m['sha256']},status=409)
        snap['agent_release_key']=m['public_key'];call(agent+'/inventory',key,snap)
        assert not call(ap+'/'+id,ADMIN)['release_catalog']['eligible'] # desktop alone is insufficient
        hb={'version':'0.4.8','arch':'x86_64','public_key':m['public_key']}
        mp=agent+'/releases/managed-poll'
        call(mp,other,hb,status=401)
        call(mp,key,dict(hb,version='0.4.1'),status=400)
        assert call(mp,key,dict(hb,arch='aarch64')) is None
        call(rp,ADMIN,{'sha256':m['sha256']},status=409)
        assert call(mp,key,dict(hb,public_key='0'*64)) is None
        call(rp,ADMIN,{'sha256':m['sha256']},status=409)
        assert call(mp,key,hb) is None
        assert call(ap+'/'+id,ADMIN)['release_catalog']['eligible']
        call(rp,key,{'sha256':m['sha256']},status=401)
        call(rp,ADMIN,{'sha256':'0'*64},status=409)
        fleet_path='/api/v1/admin/agents';bulk_path=fleet_path+'/releases'
        call(fleet_path,key,status=401)
        call(bulk_path,key,{'sha256':m['sha256'],'device_ids':[id]},status=401)
        call(bulk_path,ADMIN,{'sha256':m['sha256'],'device_ids':[]},status=400)
        call(bulk_path,ADMIN,{'sha256':'0'*64,'device_ids':[id]},status=409)
        # Multiple explicitly selected stations, incompatible and missing modules,
        # duplicate IDs, current version, patch conflict, old heartbeats.
        canary=call(ap,ADMIN,{'label':'CANARY','platform':'linux'})
        canary_id=canary['device_id'];canary_mp='/api/v1/agent/'+canary_id+'/releases/managed-poll'
        assert call(canary_mp,canary['token'],dict(hb,supervisor='configured')) is None
        call(canary_mp,canary['token'],dict(hb,supervisor='invalid'),status=400)
        skip=call(ap,ADMIN,{'label':'NO-MODULE','platform':'linux'})
        drows={d['id']:d for d in call(fleet_path,ADMIN)['devices']}
        assert drows[id]['eligible'] and drows[id]['managed_updater']['supervisor'] is None
        assert drows[canary_id]['managed_updater']['supervisor']=='configured'
        assert drows[skip['device_id']]['reason']=='updater_missing'
        assert drows[b['device_id']]['reason']=='not_published'
        assert drows[id]['agent_version']=='0.4.1' and drows[id]['managed_updater']['version']=='0.4.8'
        assert 'packages' not in drows[id] and 'token' not in drows[id]
        bulk=call(bulk_path,ADMIN,{'sha256':m['sha256'],'device_ids':[id,id,canary_id,skip['device_id'],b['device_id']]})
        assert bulk['created']==2 and bulk['skipped']==2,bulk
        assigned={d['device_id']:d['result'] for d in bulk['devices']}
        assert assigned[skip['device_id']]['reason']=='updater_missing'
        assert call(bulk_path,ADMIN,{'sha256':m['sha256'],'device_ids':[id,canary_id]})['created']==0
        assert next(d for d in call(fleet_path,ADMIN)['devices'] if d['id']==id)['reason']=='release_active'
        for did in [id,canary_id]:call(ap+'/'+did+'/releases/'+assigned[did]['id']+'/cancel',ADMIN,{})
        # A package assignment reserves the station until the operator closes it.
        blocked_patch=str(uuid.uuid4());t=int(time.time())
        with sqlite3.connect(Path(work)/'test.db') as db:
            db.execute("INSERT INTO patch_assignments(id,device_id,plan,status,created_at,updated_at,next_reminder) VALUES(?,?,?,'awaiting_user',?,?,?)",(blocked_patch,canary_id,json.dumps({'updates':[]}),t,t,t))
        assert call(bulk_path,ADMIN,{'sha256':m['sha256'],'device_ids':[canary_id]})['devices'][0]['result']['reason']=='patch_active'
        call(ap+'/'+canary_id+'/patches/'+blocked_patch+'/cancel',ADMIN,{})
        assert call(canary_mp,canary['token'],dict(hb,version=m['version'],supervisor='configured')) is None
        assert next(d for d in call(fleet_path,ADMIN)['devices'] if d['id']==canary_id)['reason']=='already_current'
        # Old heartbeat and incompatible key cannot be bypassed by bulk assignment.
        with sqlite3.connect(Path(work)/'test.db') as db:
            db.execute("UPDATE managed_updaters SET last_seen=0 WHERE device_id=?",(canary_id,))
        assert call(bulk_path,ADMIN,{'sha256':m['sha256'],'device_ids':[canary_id]})['devices'][0]['result']['reason']=='heartbeat_stale'
        assert call(canary_mp,canary['token'],dict(hb,public_key='0'*64)) is None
        assert call(bulk_path,ADMIN,{'sha256':m['sha256'],'device_ids':[canary_id]})['devices'][0]['result']['reason']=='incompatible'
        print('PASS: fleet diagnostics, canary/mass approval, shared compatibility gate, deduplication and authorization',flush=True)
        cancelled=call(rp,ADMIN,{'sha256':m['sha256']})
        assert cancelled['status']=='queued'
        call(rp+'/'+cancelled['id']+'/cancel',ADMIN,{})
        assert call(mp,key,hb) is None
        rj=call(rp,ADMIN,{'sha256':m['sha256']})['id'];rpath=agent+'/releases/'+rj
        call(rp,ADMIN,{'sha256':m['sha256']},status=409)
        assert call(agent+'/releases/pending',key) is None # old GUI cannot acquire managed job
        assert call(mp,key,hb)['manifest']==m
        call(rpath+'/binary',key,status=404)
        call(rpath+'/claim',key,{'sha256':m['sha256'],'consent':True,'network_confirmed':True},status=422)
        rl=call(rpath+'/claim',key,{'sha256':m['sha256']})
        assert call(rpath+'/binary',key)==payload.read_bytes()
        call(rpath+'/binary',other,status=401)
        call(rp+'/'+rj+'/cancel',ADMIN,{},status=409)
        rr={'nonce':rl['nonce'],'installed':True,'message':'installed, restart pending'}
        call(rpath+'/report',key,dict(rr,nonce='invalid'),status=409)
        assert call(rpath+'/report',key,rr)['status']=='installed_pending_restart'
        assert call(ap+'/'+id,ADMIN)['agent_releases'][0]['status']=='installed_pending_restart'
        assert call(mp,key,hb) is None
        failed=call(ap+'/'+id,ADMIN)['agent_releases'][0]
        assert failed['status']=='failed' and 'actual managed updater 0.4.8' in failed['message']
        frow=next(d for d in call(fleet_path,ADMIN)['devices'] if d['id']==id)
        assert frow['latest_release']['status']=='failed' and frow['last_error']['kind']=='agent' and 'actual managed updater' in frow['last_error']['message']
        # A recovered updater may retry the correct release; do not unlock an unrelated active job.
        rj=call(rp,ADMIN,{'sha256':m['sha256']})['id'];rpath=agent+'/releases/'+rj
        assert call(mp,key,hb)['manifest']==m
        rl=call(rpath+'/claim',key,{'sha256':m['sha256']})
        assert call(rpath+'/report',key,dict(rr,nonce=rl['nonce']))['status']=='installed_pending_restart'
        assert call(mp,key,dict(hb,version=CURRENT_VERSION)) is None # no employee session needed
        detail=call(ap+'/'+id,ADMIN)
        assert detail['agent_releases'][0]['status']=='succeeded'
        assert detail['release_catalog']['managed_updater']['version']==CURRENT_VERSION
        assert detail['device']['agent_version']=='0.4.1' # desktop inventory is independent
        call(rp,ADMIN,{'sha256':m['sha256']},status=409) # no same-version reinstall/downgrade
        assert len(call('/api/v1/admin/audit',ADMIN)['events'])>=5
        call(ap+'/'+id+'/revoke',ADMIN,{});call(agent+'/poll',key,{},status=401);call(ap+'/'+id+'/jobs',ADMIN,{'kind':'scan'},status=404)
        # Restoration is server-only and requires an explicit, exact device confirmation.
        restored=call(ap,ADMIN,{'label':'RESTORE-PILOT','platform':'linux'})
        rid=restored['device_id'];rt=restored['token'];route=ap+'/'+rid;ra='/api/v1/agent/'+rid
        call(ra+'/inventory',rt,snap)
        confirm_station(rid)
        before=call(route,ADMIN)['device']
        queued=call(route+'/jobs',ADMIN,{'kind':'scan'})['id']
        call(route+'/revoke',ADMIN,{})
        call(ra+'/status',rt,status=401)
        call(route+'/restore',rt,{'confirmation':rid,'credentials_safe':True},status=401)
        call(route+'/restore',ADMIN,{'confirmation':'wrong','credentials_safe':True},status=400)
        call(route+'/restore',ADMIN,{'confirmation':rid,'credentials_safe':False},status=400)
        assert call(route+'/restore',ADMIN,{'confirmation':rid,'credentials_safe':True})['approval']=='approved'
        after=call(route,ADMIN)
        assert after['device']['id']==rid and not after['device']['revoked'] and not after['device']['online']
        assert after['device']['last_seen'] is None and after['device']['inventory_at'] is None
        assert after['device']['restore_pending_inventory'] is True and after['device']['package_count'] is None
        assert after['device']['inventory_revision']>before['inventory_revision']
        assert after['device']['classification']==before['classification']
        assert after['inventory']['hostname']==snap['hostname']  # historical raw snapshot retained
        assert next(j for j in after['jobs'] if j['id']==queued)['status']=='cancelled'
        assert call(route+'/view/updates',ADMIN)['eligible_updates']==[]
        assert call(ra+'/status',rt)['has_inventory'] is False
        assert call(ra+'/poll',rt,{}) is None
        call(ra+'/status',other,status=401)
        call(ra+'/inventory',rt,snap)
        assert call(route,ADMIN)['device']['online']
        assert call(route,ADMIN)['device']['inventory_at'] is not None
        assert call(route,ADMIN)['device']['restore_pending_inventory'] is False
        call(route+'/restore',ADMIN,{'confirmation':rid,'credentials_safe':True},status=409)
        # Revoke while an unresolved local operation is recorded: fail closed.
        active=call(route+'/jobs',ADMIN,{'kind':'scan'})['id']
        with sqlite3.connect(Path(work)/'test.db') as db:
            db.execute("UPDATE jobs SET status='manual_review' WHERE id=?",(active,))
        call(route+'/revoke',ADMIN,{})
        call(route+'/restore',ADMIN,{'confirmation':rid,'credentials_safe':True},status=409)
        call(ra+'/status',rt,status=401)
        # Marking compromised survives a subsequent ordinary revoke.
        compromised=call(ap,ADMIN,{'label':'COMPROMISED-PILOT','platform':'linux'})
        cid=compromised['device_id'];cr=ap+'/'+cid;ca='/api/v1/agent/'+cid
        call(cr+'/revoke-compromised',compromised['token'],{'confirmation':cid},status=401)
        call(cr+'/revoke-compromised',ADMIN,{'confirmation':'wrong'},status=400)
        call(cr+'/revoke-compromised',ADMIN,{'confirmation':cid})
        call(cr+'/revoke',ADMIN,{})
        call(cr+'/restore',ADMIN,{'confirmation':cid,'credentials_safe':True},status=409)
        call(ca+'/status',compromised['token'],status=401)
        # A scoped, short-lived permit replaces compromised credentials on the
        # existing record. It never authorizes inventory, jobs or a new ID.
        old_token=compromised['token'];new_token=uuid.uuid4().hex+uuid.uuid4().hex
        rebind_payload={'device_id':cid,'token':new_token,'platform':'linux','hostname':'COMPROMISED-REBIND','os_version':'Ubuntu','arch':'x86_64','agent_version':'0.8.33','username':'employee','hardware_uuid':None}
        permit_body={'confirmation':cid,'reason':'Verified recovery after credential compromise','ttl_minutes':15}
        call(cr+'/rebind-permits',old_token,permit_body,status=401)
        call(cr+'/rebind-permits',ADMIN,{**permit_body,'confirmation':'wrong'},status=400)
        first=call(cr+'/rebind-permits',ADMIN,permit_body)['permit']
        second=call(cr+'/rebind-permits',ADMIN,permit_body)['permit']
        call('/api/v1/rebind',first,rebind_payload,status=401)
        call('/api/v1/rebind',second,{**rebind_payload,'platform':'macos'},status=409)
        rebound=call('/api/v1/rebind',second,rebind_payload)
        assert rebound['device_id']==cid and rebound['approval']=='approved' and rebound['awaiting_inventory']
        assert call('/api/v1/rebind',second,rebind_payload)['duplicate']
        call('/api/v1/rebind',second,{**rebind_payload,'token':uuid.uuid4().hex+uuid.uuid4().hex},status=409)
        call(ca+'/status',old_token,status=401)
        assert call(ca+'/status',new_token)['approval']=='approved'
        rebound_detail=call(cr,ADMIN)
        assert rebound_detail['device']['id']==cid and rebound_detail['device']['restore_pending_inventory']
        retired_key=call(kp,ADMIN,{'label':'Retired credential guard','ttl_minutes':60,'max_uses':1})['key']
        call('/api/v1/enroll',retired_key,{**rebind_payload,'device_id':str(uuid.uuid4()),'token':old_token},status=409)
        with sqlite3.connect(Path(work)/'test.db') as db:
            assert db.execute('SELECT count(*) FROM retired_device_credentials WHERE device_id=?',(cid,)).fetchone()[0]==1
            assert db.execute('PRAGMA foreign_key_check').fetchall()==[]
        assert any(e['action']=='device.rebind' and e['device_id']==cid for e in call('/api/v1/admin/audit',ADMIN)['events'])
        print('PASS: one-time secure rebind, atomic token rotation, retired credential guard, replay idempotence and preserved identity',flush=True)
        if os.getuid()!=0:
            cli_record=call(ap,ADMIN,{'label':'REBIND-CLI','platform':'linux'})
            cli_id=cli_record['device_id'];cli_old=cli_record['token'];cli_route=ap+'/'+cli_id
            cli_cfg=Path(work)/'rebind-agent.json';cli_permit=Path(work)/'rebind-permit'
            cli_cfg.write_text(json.dumps({'server':base,'device_id':cli_id,'token':cli_old,'interval_seconds':60,'inventory_interval_seconds':3600,'allow_local_http':True,'updater_path':None,'ca_certificate':None,'updater_public_key':None,'macos_app_store_catalog':True}));cli_cfg.chmod(0o600)
            call(cli_route+'/revoke-compromised',ADMIN,{'confirmation':cli_id})
            cli_secret=call(cli_route+'/rebind-permits',ADMIN,{'confirmation':cli_id,'reason':'CLI atomic replacement test','ttl_minutes':15})['permit']
            cli_permit.write_text(cli_secret);cli_permit.chmod(0o600)
            cli_args=['target/debug/isec-agent','rebind','--server',base,'--allow-local-http','--device-id',cli_id,'--config',str(cli_cfg),'--permit-file',str(cli_permit),'--replace-existing',cli_id,'--defer-inventory']
            subprocess.run(cli_args,check=True,timeout=60)
            replaced=json.loads(cli_cfg.read_text())
            assert replaced['device_id']==cli_id and replaced['token']!=cli_old and not Path(str(cli_cfg)+'.rebind-pending').exists()
            call('/api/v1/agent/'+cli_id+'/status',cli_old,status=401)
            assert call('/api/v1/agent/'+cli_id+'/status',replaced['token'])['approval']=='approved'
            cli_permit.unlink()
        # Pending approval cannot be elevated through restoration.
        pk=call(kp,ADMIN,{'label':'Pending restore','ttl_minutes':60,'max_uses':1})
        pid=str(uuid.uuid4());pt=uuid.uuid4().hex+uuid.uuid4().hex
        pp={'device_id':pid,'token':pt,'platform':'linux','hostname':'PENDING-RESTORE','os_version':'Ubuntu','arch':'x86_64','agent_version':'0.2.0','username':'employee','hardware_uuid':None}
        call('/api/v1/enroll',pk['key'],pp)
        pr=ap+'/'+pid;pa='/api/v1/agent/'+pid
        call(pr+'/revoke',ADMIN,{})
        assert call(pr+'/restore',ADMIN,{'confirmation':pid,'credentials_safe':True})['approval']=='pending'
        assert call(pa+'/status',pt)['approval']=='pending'
        call(pa+'/inventory',pt,snap,status=403)
        # Completed removal receipt is a permanent block even on a legacy revoke.
        removed=call(ap,ADMIN,{'label':'REMOVED-PILOT','platform':'macos'})
        did=removed['device_id'];dr=ap+'/'+did
        with sqlite3.connect(Path(work)/'test.db') as db:
            ts=int(time.time())
            db.execute("INSERT INTO managed_removals(id,device_id,layout,status,created_at,updated_at,expires_at) VALUES(?,?,?,'removed',?,?,?)",(str(uuid.uuid4()),did,'macos',ts,ts,ts+100))
        call(dr+'/revoke',ADMIN,{})
        call(dr+'/restore',ADMIN,{'confirmation':did,'credentials_safe':True},status=409)
        call('/api/v1/agent/'+did+'/status',removed['token'],status=401)
        assert any(e['action']=='device.restore' and e['device_id']==pid for e in call('/api/v1/admin/audit',ADMIN)['events'])
        print('PASS: explicit restoration, preserved identity, pending approval, cancelled assignments, fresh evidence, compromise and removal blocks',flush=True)
        # Archive is a separate reversible record state. It revokes active
        # access, preserves history, and never reactivates credentials on return.
        archived=call(ap,ADMIN,{'label':'ARCHIVE-PILOT','platform':'linux'})
        aid=archived['device_id'];at=archived['token'];ar=ap+'/'+aid;aa='/api/v1/agent/'+aid
        call(aa+'/inventory',at,snap);queued=call(ar+'/jobs',ADMIN,{'kind':'scan'})['id']
        archive_body={'confirmation':aid,'reason':'Device retired from pilot','stop_management':True}
        call(ar+'/archive',at,archive_body,status=401)
        call(ar+'/archive',ADMIN,{**archive_body,'confirmation':'wrong'},status=400)
        call(ar+'/archive',ADMIN,{**archive_body,'stop_management':False},status=409)
        call(ar+'/archive',ADMIN,archive_body)
        archived_detail=call(ar,ADMIN)
        assert archived_detail['device']['archived_at'] is not None
        assert archived_detail['device']['archived_reason']=='Device retired from pilot'
        assert archived_detail['device']['revoked'] and not archived_detail['device']['online']
        assert archived_detail['inventory']['hostname']==snap['hostname']
        assert next(j for j in archived_detail['jobs'] if j['id']==queued)['status']=='cancelled'
        call(aa+'/status',at,status=401)
        call(ar+'/restore',ADMIN,{'confirmation':aid,'credentials_safe':True},status=409)
        call(ar+'/archive',ADMIN,archive_body,status=409)
        call(ar+'/unarchive',at,{'confirmation':aid},status=401)
        call(ar+'/unarchive',ADMIN,{'confirmation':'wrong'},status=400)
        call(ar+'/unarchive',ADMIN,{'confirmation':aid})
        returned=call(ar,ADMIN)['device']
        assert returned['archived_at'] is None and returned['archived_reason'] is None and returned['revoked']
        call(aa+'/status',at,status=401)
        call(ar+'/restore',ADMIN,{'confirmation':aid,'credentials_safe':True})
        call(aa+'/inventory',at,snap)
        assert call(ar,ADMIN)['device']['online']
        # A local operation with an uncertain result blocks archival.
        blocked=call(ap,ADMIN,{'label':'ARCHIVE-BLOCKED','platform':'linux'})
        bid=blocked['device_id'];br=ap+'/'+bid
        running=call(br+'/jobs',ADMIN,{'kind':'scan'})['id']
        with sqlite3.connect(Path(work)/'test.db') as db:
            db.execute("UPDATE jobs SET status='manual_review' WHERE id=?",(running,))
        call(br+'/archive',ADMIN,{'confirmation':bid,'reason':'Must review local work first','stop_management':True},status=409)
        events=call('/api/v1/admin/audit',ADMIN)['events']
        assert any(e['action']=='device.archive' and e['device_id']==aid for e in events)
        assert any(e['action']=='device.unarchive' and e['device_id']==aid for e in events)
        print('PASS: reversible archive, explicit active stop, preserved history, revoked return and unresolved-operation block',flush=True)
        # Permanent record deletion is transactional and keeps a credential
        # tombstone, so neither the old ID nor token can enroll again.
        deleted=call(ap,ADMIN,{'label':'DELETE-PILOT','platform':'linux'})
        xid=deleted['device_id'];xt=deleted['token'];xr=ap+'/'+xid;xa='/api/v1/agent/'+xid
        call(xa+'/inventory',xt,snap);call(xr+'/jobs',ADMIN,{'kind':'scan'})
        delete_body={'confirmation':xid,'reason':'Pilot record retired','stop_management':True,'agent_may_remain':True}
        call(xr+'/delete',xt,delete_body,status=401)
        call(xr+'/delete',ADMIN,{**delete_body,'confirmation':'wrong'},status=400)
        call(xr+'/delete',ADMIN,{**delete_body,'agent_may_remain':False},status=400)
        call(xr+'/delete',ADMIN,{**delete_body,'stop_management':False},status=409)
        call(xr+'/delete',ADMIN,delete_body)
        call(xr,ADMIN,status=404);call(xa+'/status',xt,status=401)
        reuse_key=call(kp,ADMIN,{'label':'Deleted identity guard','ttl_minutes':60,'max_uses':3})['key']
        reuse={'device_id':xid,'token':xt,'platform':'linux','hostname':'DELETED-REUSE','os_version':'Ubuntu','arch':'x86_64','agent_version':'0.8.32','username':'employee','hardware_uuid':None}
        call('/api/v1/enroll',reuse_key,reuse,status=409)
        call('/api/v1/enroll',reuse_key,{**reuse,'device_id':str(uuid.uuid4())},status=409)
        call(br+'/delete',ADMIN,{'confirmation':bid,'reason':'Must review local work first','stop_management':True,'agent_may_remain':True},status=409)
        events=call('/api/v1/admin/audit',ADMIN)['events']
        deleted_events=[e for e in events if e['device_id']==xid]
        assert len(deleted_events)==1 and deleted_events[0]['action']=='device.delete'
        with sqlite3.connect(Path(work)/'test.db') as db:
            assert db.execute('PRAGMA foreign_key_check').fetchall()==[]
            assert db.execute('SELECT count(*) FROM deleted_devices WHERE device_id=?',(xid,)).fetchone()[0]==1
        print('PASS: permanent transactional deletion, minimal audit, referential integrity and deleted credential tombstone',flush=True)
        # Batch deletion validates the whole set before one transaction and
        # never implicitly revokes an active device.
        bulk_a=call(ap,ADMIN,{'label':'BULK-DELETE-A','platform':'linux'})
        bulk_b=call(ap,ADMIN,{'label':'BULK-DELETE-B','platform':'macos'})
        bulk_active=call(ap,ADMIN,{'label':'BULK-ACTIVE-BLOCK','platform':'linux'})
        for item in (bulk_a,bulk_b):call(ap+'/'+item['device_id']+'/revoke',ADMIN,{})
        bulk_ids=[bulk_a['device_id'],bulk_b['device_id']]
        bulk_body={'ids':bulk_ids,'confirmation':'DELETE 2','reason':'Retired pilot batch','agent_may_remain':True}
        call(ap+'/delete',bulk_a['token'],bulk_body,status=401)
        call(ap+'/delete',ADMIN,{**bulk_body,'ids':[bulk_ids[0],bulk_ids[0]]},status=400)
        call(ap+'/delete',ADMIN,{**bulk_body,'confirmation':'DELETE'},status=400)
        call(ap+'/delete',ADMIN,{**bulk_body,'ids':[bulk_ids[0],bulk_active['device_id']]},status=409)
        assert call(ap+'/'+bulk_ids[0],ADMIN)['device']['revoked']
        assert not call(ap+'/'+bulk_active['device_id'],ADMIN)['device']['revoked']
        assert call(ap+'/delete',ADMIN,bulk_body)['deleted']==2
        for item in (bulk_a,bulk_b):
            call(ap+'/'+item['device_id'],ADMIN,status=404)
            call('/api/v1/agent/'+item['device_id']+'/status',item['token'],status=401)
        events=call('/api/v1/admin/audit',ADMIN)['events']
        assert sum(e['action']=='device.delete' and e['device_id'] in bulk_ids for e in events)==2
        assert any(e['action']=='device.bulk_delete' for e in events)
        with sqlite3.connect(Path(work)/'test.db') as db:
            assert db.execute('PRAGMA foreign_key_check').fetchall()==[]
            assert db.execute('SELECT count(*) FROM deleted_devices WHERE device_id IN (?,?)',bulk_ids).fetchone()[0]==2
        print('PASS: atomic bulk deletion, revoked-only scope, all-set validation, tombstones and audit summary',flush=True)
        print('PASS: enrollment keys, automatic registration, approval, CLI configuration, portal, authorization boundaries, isolated device credentials, inventory deltas, Ubuntu OSV, typed APT/Snap patch assignment, silent managed signed agent release flow, package reminders and consent, exact reports, audit and revocation')
    finally:
        p.terminate();p.wait(timeout=10)
