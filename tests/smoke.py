#!/usr/bin/env python3
"""End-to-end server test via a local temporary database. No real update commands."""
import json, os, subprocess, tempfile, time, urllib.request, urllib.error, socket, uuid
from pathlib import Path
ADMIN='a'*64
INGEST='i'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}'
with tempfile.TemporaryDirectory() as work:
    env=dict(os.environ, ISEC_ADMIN_TOKEN=ADMIN,ISEC_INGEST_TOKEN=INGEST,ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(Path(work)/'test.db'))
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
        assert b'ISEC' in call('/')
        ap='/api/v1/admin/devices';call(ap,status=401)
        a=call(ap,ADMIN,{'label':'PILOT-LINUX','platform':'linux'});b=call(ap,ADMIN,{'label':'PILOT-MAC','platform':'macos'});id=a['device_id'];key=a['token'];other=b['token'];agent=f'/api/v1/agent/{id}'
        assert key!=other;call(agent+'/poll',other,{},status=401);call(ap,key,status=401)
        snap={'protocol':1,'agent_version':'0.1.0','platform':'linux','hostname':'PILOT-LINUX','os_version':'Ubuntu','arch':'x86_64','packages':[{'source':'apt','name':'git:amd64','version':'1.0'}],'available':[{'source':'apt','name':'git','target':'2.0'}],'sources':[{'source':'apt','state':'ok','detail':'verified'}],'reboot_required':False}
        # Automatic enrollment uses a bounded, revocable bootstrap key; agents retain unique credentials.
        kp='/api/v1/admin/enrollment-keys'
        call(kp,key,status=401)
        bk=call(kp,ADMIN,{'label':'Test batch','ttl_minutes':60,'max_uses':1})
        secret=bk['key'];eid=str(uuid.uuid4());etoken=uuid.uuid4().hex+uuid.uuid4().hex
        payload={'device_id':eid,'token':etoken,'platform':'linux','hostname':'AUTO-LINUX','os_version':'Ubuntu','arch':'x86_64','agent_version':'0.2.0','username':'employee','hardware_uuid':None}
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
        call(agent+'/inventory',key,snap);call(agent+'/inventory',key,dict(snap,platform='macos'),status=400)
        snap['packages'][0]['version']='2.0';call(agent+'/inventory',key,snap)
        detail=call(ap+'/'+id,ADMIN);assert detail['inventory']['packages'][0]['version']=='2.0';assert detail['changes'][0]['details']['items'][0]['before']==['1.0']
        # Failure to read a source must never create a false removal.
        call(agent+'/inventory',key,dict(snap,packages=[],sources=[{'source':'apt','state':'unavailable','detail':'test failure'}]));assert len(call(ap+'/'+id,ADMIN)['changes'])==1
        f={'device_id':id,'critical':3,'high':7,'vulnerable_software':2,'observed_at':int(time.time())};call('/api/v1/ingest/findings',ADMIN,f,status=401);call('/api/v1/ingest/findings',INGEST,f);call('/api/v1/ingest/findings',INGEST,dict(f,observed_at=f['observed_at']-1),status=409)
        job=call(ap+'/'+id+'/jobs',ADMIN,{'kind':'scan'});call(ap+'/'+id+'/jobs',ADMIN,{'kind':'scan'},status=409);call(ap+'/'+id+'/jobs',ADMIN,{'kind':'scan','command':'whoami'},status=422)
        lease=call(agent+'/poll',key,{});assert lease['id']==job['id'];result=f"{agent}/jobs/{job['id']}/result"
        report={'nonce':lease['nonce'],'outcome':'scanned','exit_code':None,'message':'Inventory received'};call(result,key,dict(report,nonce='invalid'),status=409);call(result,key,report);assert call(result,key,report)['duplicate']
        assert call(agent+'/poll',key,{}) is None
        job=call(ap+'/'+id+'/jobs',ADMIN,{'kind':'request_update'});jid=job['id'];lease=call(agent+'/poll',key,{});call(f'{agent}/jobs/{jid}/claim',key,{},status=409)
        call(f'{agent}/jobs/{jid}/result',key,{'nonce':lease['nonce'],'outcome':'awaiting_user','exit_code':None,'message':'Local consent required'})
        assert call(agent+'/pending',key)['jobs'][0]['id']==jid
        run=call(f'{agent}/jobs/{jid}/claim',key,{});assert run['nonce']!=lease['nonce'];call(f'{agent}/jobs/{jid}/claim',key,{},status=409)
        call(f'{ap}/{id}/jobs/{jid}/cancel',ADMIN,{},status=409)
        call(f'{agent}/jobs/{jid}/result',key,{'nonce':run['nonce'],'outcome':'completed','exit_code':4,'message':'invalid'},status=409)
        call(f'{agent}/jobs/{jid}/result',key,{'nonce':run['nonce'],'outcome':'manual_review','exit_code':4,'message':'Manual review required'})
        assert next(j for j in call(ap+'/'+id,ADMIN)['jobs'] if j['id']==jid)['status']=='manual_review'
        assert len(call('/api/v1/admin/audit',ADMIN)['events'])>=5
        call(ap+'/'+id+'/revoke',ADMIN,{});call(agent+'/poll',key,{},status=401);call(ap+'/'+id+'/jobs',ADMIN,{'kind':'scan'},status=404)
        print('PASS: enrollment keys, automatic registration, approval, CLI configuration, portal, authorization boundaries, isolated device credentials, inventory deltas, findings, typed jobs, nonce/transition checks, local claim, audit and revocation')
    finally:
        p.terminate();p.wait(timeout=10)
