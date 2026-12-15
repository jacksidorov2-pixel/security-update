#!/usr/bin/env python3
"""Role isolation, existing agents, manual override, and persistent audit."""
import json, os, socket, sqlite3, subprocess, tempfile, time, urllib.request, urllib.error
from pathlib import Path
admin='a'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}';ap='/api/v1/admin'
with tempfile.TemporaryDirectory() as work:
    dbpath=str(Path(work)/'test.db')
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_DB=dbpath,ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_APPLE_SYNC='0')
    def start():
        proc=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
        for _ in range(100):
            try:
                if call('/healthz')['status']=='ok':return proc
            except OSError:time.sleep(.1)
        proc.terminate();proc.wait();raise AssertionError('server did not start')
    def call(path,token=admin,body=None,status=200):
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        try:
            with urllib.request.urlopen(req,timeout=15) as result:
                assert result.status==status,(path,result.status,status)
                return json.loads(result.read())
        except urllib.error.HTTPError as e:
            assert e.code==status,(path,e.code,status,e.read())
    def make(label,os_version,profile=None):
        d=call(ap+'/devices',body={'label':label,'platform':'linux'})
        route=ap+'/devices/'+d['device_id'];agent='/api/v1/agent/'+d['device_id']
        inv=dict(protocol=1,agent_version='0.8.15',platform='linux',hostname=label,os_version=os_version,arch='x86_64',distro_id='ubuntu',distro_version='24.04',native_apt=True,
          packages=[dict(source='apt',name='git:amd64',version='1.0',source_package='git',source_version='1.0')]+([dict(source='apt',name=profile,version='1')] if profile else []),
          available=[dict(source='apt',name='git:amd64',target='2.0')],sources=[dict(source='apt',state='ok',detail='verified'),dict(source='apt_updates',state='ok',detail='fresh')],reboot_required=False)
        call(agent+'/inventory',d['token'],inv)
        return route,agent,d['token'],inv
    def role(route):return call(route)['device']['classification']
    def set_role(route,value,environment=''):
        return call(route+'/role',body={'role':value,'environment':environment,'revision':role(route)['revision']})
    p=start()
    try:
        installer=urllib.request.urlopen(base+'/install.sh',timeout=15).read()
        assert b'@@HEADLESS_UNIT@@' not in installer and b'run-headless --config /var/lib/isec-agent-headless/' in installer
        subprocess.run(['bash','-n'],input=installer,check=True)
        s,sa,st,si=make('SERVER','Ubuntu 24.04','ubuntu-server')
        w,wa,wt,wi=make('WORKSTATION','Ubuntu 24.04','ubuntu-desktop')
        u,ua,ut,ui=make('AMBIGUOUS','Ubuntu 24.04','openssh-server')
        assert [role(x)['role'] for x in (s,w,u)]==['server','workstation','unknown']
        # New optional Linux observations use the existing protocol 1 source list.
        ui['distro_id']='fedora'
        ui['sources'].append(dict(source='device_observations_v1',state='ok',detail=json.dumps(dict(profile='fedora-server',ips=['10.0.0.2','2001:db8::1'],gui=True,active_session=True))))
        call(ua+'/inventory',ut,ui)
        detected=role(u)['automatic']
        assert detected['role']=='server' and detected['ips']==['10.0.0.2','2001:db8::1'] and detected['gui'] is True and detected['active_session'] is True
        ui['sources'][-1]['detail']=json.dumps(dict(ips=['127.0.0.1'],profile='fedora-workstation'))
        call(ua+'/inventory',ut,ui)
        assert role(u)['role']=='unknown' and role(u)['automatic'].get('ips') is None
        ui['sources'][-1]['detail']=json.dumps(dict(ips=['10.0.0.2'],active_session=False))
        call(ua+'/inventory',ut,ui)
        assert role(u)['role']=='unknown' and role(u)['automatic']['active_session'] is False
        ui['sources'].pop()
        call(ua+'/inventory',ut,ui)
        assert role(u)['automatic'].get('active_session') is None
        for route,agent,token in [(s,sa,st),(u,ua,ut)]:
            assert call(route+'/view/updates')['eligible_updates']==[]
            call(route+'/patches/all',body={},status=409)
            assert call(agent+'/patches/pending',token) is None
            call(route+'/jobs',body={'kind':'scan'})
        call(s+'/role',st,{'role':'workstation','environment':'','revision':role(s)['revision']},status=401)
        call(s+'/role',body={'role':'server','environment':'','revision':-1},status=409)
        call(s+'/role',body={'role':'invalid','environment':'','revision':role(s)['revision']},status=400)
        rules=call(ap+'/policies')['default_rules']
        for route in (s,u):
            call(ap+'/policies',body={'id':None,'revision':None,'name':'Denied','enabled':True,'rules':rules,'exclusions':[],'device_ids':[route.rsplit('/',1)[1]]},status=409)
        group=call(ap+'/policies',body={'id':None,'revision':None,'name':'Pilot','enabled':False,'rules':rules,'exclusions':[],'device_ids':[w.rsplit('/',1)[1]]})
        assert call(w+'/view/updates')['eligible_updates']
        result=call(ap+'/updates/approve-all',body={})
        assert result['created']==1 and result['skipped']==2,result
        pending=call(wa+'/patches/pending',wt);assert pending
        changed=set_role(w,'server','production');assert changed['role']=='server' and changed['automatic']['role']=='workstation'
        assert call(wa+'/patches/pending',wt) is None
        call(wa+'/patches/'+pending['id']+'/claim',wt,{'plan':pending['plan'],'network_confirmed':True,'consent':True},status=409)
        assert any(j['id']==pending['id'] and j['status']=='cancelled' for j in call(w+'/view/jobs')['patches'])
        # Existing group membership remains, but cannot create server jobs.
        assert any(m['device_id']==w.rsplit('/',1)[1] for g in call(ap+'/policies')['groups'] if g['id']==group['id'] for m in g['members'])
        call(wa+'/inventory',wt,wi)
        assert role(w)['role']=='server' and role(w)['environment']=='production'
        p.terminate();p.wait(timeout=15);p=start()
        assert role(w)['role']=='server' and role(w)['override']=='server'
        assert set_role(w,None)['role']=='workstation'
        assert call(wa+'/patches/pending',wt) is None
        assert call(w+'/patches/all',body={})['status']=='awaiting_user'
        # Contradictory explicit profiles must be unclassified.
        wi['packages'].append(dict(source='apt',name='ubuntu-server',version='1'))
        call(wa+'/inventory',wt,wi)
        assert role(w)['role']=='unknown'
        assert call(wa+'/patches/pending',wt) is None
        # Audit records and registration IDs survive all transitions.
        rows=call(ap+'/devices')['devices'];assert len(rows)==3
        assert {d['classification']['role'] for d in rows}=={'server','unknown'}
        assert any(e['action']=='device.role.change' for e in call(ap+'/audit')['events'])
        # macOS observations use the same protocol; no role is inferred
        # from a console session or network addresses, and overrides survive.
        mac=call(ap+'/devices',body={'label':'MAC','platform':'macos'})
        mr=ap+'/devices/'+mac['device_id'];ma='/api/v1/agent/'+mac['device_id']
        mi=dict(protocol=1,agent_version='0.8.27',platform='macos',hostname='MAC',os_version='27.2',arch='aarch64',packages=[],available=[],sources=[],reboot_required=False)
        call(ma+'/inventory',mac['token'],mi)
        assert role(mr)['role']=='workstation'
        mi['sources']=[dict(source='device_observations_v1',state='ok',detail=json.dumps(dict(ips=['10.0.0.3','2001:db8::3'],gui=True,active_session=True)))]
        call(ma+'/inventory',mac['token'],mi)
        obs=role(mr)['automatic']
        assert obs['ips']==['10.0.0.3','2001:db8::3'] and obs['gui'] is True and obs['active_session'] is True
        assert set_role(mr,'server','test')['role']=='server'
        call(ma+'/inventory',mac['token'],mi)
        assert role(mr)['role']=='server' and role(mr)['environment']=='test'
        mi['sources'][0]['detail']=json.dumps(dict(profile='fedora-server',ips=['10.0.0.3']))
        call(ma+'/inventory',mac['token'],mi)
        assert role(mr)['automatic'].get('ips') is None and role(mr)['role']=='server'
        mi['sources'][0]['detail']=json.dumps(dict(ips=['10.0.0.3'],gui=False,active_session=False))
        call(ma+'/inventory',mac['token'],mi)
        assert role(mr)['automatic'].get('active_session') is None
        mi['sources'][0]['detail']=json.dumps(dict(ips=['10.0.0.3']))
        call(ma+'/inventory',mac['token'],mi)
        assert role(mr)['automatic']['ips']==['10.0.0.3'] and role(mr)['automatic'].get('gui') is None
        assert set_role(mr,None)['role']=='workstation'
        # Explicit headless capability restricts workstation jobs without
        # rewriting role. Loss of observations or role changes cannot reopen it.
        h,ha,ht,hi=make('HEADLESS','Ubuntu 24.04','ubuntu-desktop')
        assert role(h)['role']=='workstation'
        approved=call(h+'/patches/all',body={})
        assert approved['status']=='awaiting_user'
        pending=call(ha+'/patches/pending',ht)
        assert pending and pending['id']==approved['id']
        hi['agent_version']='0.8.28'
        hi['sources'].append(dict(source='agent_mode',state='ok',detail='headless_inventory_only'))
        call(ha+'/inventory',ht,hi)
        assert role(h)['role']=='workstation' and role(h)['automatic']['headless_inventory_only'] is True
        assert call(h+'/view/updates')['eligible_updates']==[]
        assert call(ha+'/patches/pending',ht) is None
        call(h+'/patches/all',body={},status=409)
        call(ha+'/patches/'+pending['id']+'/claim',ht,{'plan':pending['plan'],'network_confirmed':True,'consent':True},status=409)
        assert any(j['id']==pending['id'] and j['status']=='cancelled' for j in call(h+'/view/jobs')['patches'])
        hi['sources'].pop()
        call(ha+'/inventory',ht,hi)
        assert role(h)['automatic']['headless_inventory_only'] is True
        assert set_role(h,'server','production')['role']=='server'
        assert set_role(h,'workstation')['automatic']['headless_inventory_only'] is True
        call(h+'/patches/all',body={},status=409)
        p.terminate();p.wait(timeout=15);p=start()
        assert role(h)['automatic']['headless_inventory_only'] is True
        call(h+'/patches/all',body={},status=409)
        call(h+'/jobs',body={'kind':'scan'})
        assert any(e['action']=='device.mode.headless' for e in call(ap+'/audit')['events'])
        # Server review is separate from the workstation queue and has
        # no claim/execute endpoint. A fresh exact offer is mandatory.
        sr,sa2,st2,si2=make('SERVER-PLAN','Ubuntu 24.04','ubuntu-server')
        route=sr+'/server-plans'
        assert not call(route)['eligible']
        si2['agent_version']='0.8.29'
        si2['sources'].append(dict(source='agent_mode',state='ok',detail='headless_inventory_only'))
        call(sa2+'/inventory',st2,si2)
        data=call(route)
        assert data['eligible'] and data['execution_enabled'] is False
        assert data['candidates']==[dict(name='git:amd64',installed='1.0',target='2.0')],data
        request=dict(inventory_revision=data['inventory_revision'],plan=dict(updates=data['candidates']))
        call(route,st2,request,status=401)
        call(route,body=dict(request,inventory_revision=-1),status=409)
        call(route,body=dict(request,plan=dict(updates=[dict(name='git:amd64',installed='1.0',target='9.0')])),status=409)
        call(route,body=dict(request,plan=dict(updates=[dict(source='snap',name='git',installed='1',target='2')])),status=400)
        call(w+'/server-plans',body=request,status=409)
        first=call(route,body=request)
        assert first['status']=='awaiting_review' and first['execution_enabled'] is False
        assert call(sa2+'/server-plans/pending',st2)==first
        call(sa2+'/server-plans/pending',wt,status=401)
        call(route,body=request,status=409)
        assert call(sa2+'/patches/pending',st2) is None
        call(sr+'/patches/all',body={},status=409)
        call(sa2+'/server-plans/'+first['id']+'/claim',st2,{},status=404)
        # Repeated identical inventory does not destroy a valid plan.
        call(sa2+'/inventory',st2,si2)
        assert call(sa2+'/server-plans/pending',st2)['id']==first['id']
        p.terminate();p.wait(timeout=15);p=start()
        assert call(sa2+'/server-plans/pending',st2)['id']==first['id']
        # Any exact version change invalidates the immutable original.
        si2['available'][0]['target']='3.0'
        call(sa2+'/inventory',st2,si2)
        assert call(sa2+'/server-plans/pending',st2) is None
        assert any(x['id']==first['id'] and x['status']=='stale' for x in call(route)['history'])
        def new_review():
            d=call(route)
            return call(route,body=dict(inventory_revision=d['inventory_revision'],plan=dict(updates=d['candidates'])))
        second=new_review()
        call(route+'/'+second['id']+'/cancel',st2,{},status=401)
        call(route+'/'+second['id']+'/cancel',body={})
        assert call(sa2+'/server-plans/pending',st2) is None
        third=new_review()
        set_role(sr,'workstation')
        assert call(sa2+'/server-plans/pending',st2) is None
        assert any(x['id']==third['id'] and x['status']=='stale' for x in call(route)['history'])
        set_role(sr,'server')
        fourth=new_review()
        # Missing mode is fail-closed even though the sticky guard remains.
        si2['sources'].pop()
        call(sa2+'/inventory',st2,si2)
        assert not call(route)['eligible'] and call(sa2+'/server-plans/pending',st2) is None
        si2['sources'].append(dict(source='agent_mode',state='ok',detail='headless_inventory_only'))
        call(sa2+'/inventory',st2,si2)
        fifth=new_review()
        with sqlite3.connect(dbpath,timeout=10) as conn:
            conn.execute('UPDATE server_review_plans SET expires_at=0 WHERE id=?',(fifth['id'],))
        assert call(sa2+'/server-plans/pending',st2) is None
        assert any(x['id']==fifth['id'] and x['status']=='expired' for x in call(route)['history'])
        sixth=new_review()
        call(sr+'/revoke',body={})
        call(sa2+'/server-plans/pending',st2,status=401)
        assert any(x['id']==sixth['id'] and x['status']=='cancelled' for x in call(route)['history'])
        assert any(e['action']=='server.plan.create' for e in call(ap+'/audit')['events'])
        assert any(e['action']=='server.plan.close' for e in call(ap+'/audit')['events'])
        print('PASS: isolated immutable server review plans, exact offer validation, authorization, expiry, reclassification, revocation and no execution route')
        # Removal readiness is a typed read-only queue, never a deletion lease.
        pr,pa,pt,pi=make('REMOVAL-PREFLIGHT','Ubuntu 24.04','ubuntu-server')
        other,oa,ot,oi=make('REMOVAL-OTHER','Ubuntu 24.04','ubuntu-desktop')
        pid=pr.rsplit('/',1)[1];oid=other.rsplit('/',1)[1]
        rp=ap+'/agents/removal-preflight';poll=pa+'/removal-preflight/poll'
        hb=dict(version='0.8.30',arch='x86_64',public_key='a'*64,supervisor='configured')
        probe=dict(version='0.8.30')
        call(rp,pt,dict(device_ids=[pid]),status=401)
        call(rp,body=dict(device_ids=[pid],command='rm'),status=422)
        assert call(rp,body=dict(device_ids=[pid]))['results'][0]['status']=='unsupported'
        call(poll,pt,probe,status=409)
        call(pa+'/releases/managed-poll',pt,hb)
        assert call(poll,pt,probe) is None
        call(poll,ot,probe,status=401)
        batch=call(rp,body=dict(device_ids=[pid,pid,oid]))
        assert batch['created']==1 and batch['execution_enabled'] is False
        j=next(x for x in batch['results'] if x['device_id']==pid)
        assert next(x for x in batch['results'] if x['device_id']==oid)['status']=='unsupported'
        assert call(rp,body=dict(device_ids=[pid]))['results'][0]['status']=='already_pending'
        assert call(pr)['release_catalog']['removal_preflight']['latest']['id']==j['id']
        # Queue persists without connectivity, including server restart.
        p.terminate();p.wait(timeout=15);p=start()
        assert call(pr)['release_catalog']['removal_preflight']['latest']['status']=='queued'
        call(pr+'/removal-preflight/'+j['id']+'/cancel',pt,{},status=401)
        call(pr+'/removal-preflight/'+j['id']+'/cancel',body={})
        assert call(poll,pt,probe) is None
        def queue_preflight():
            return call(rp,body=dict(device_ids=[pid]))['results'][0]['id']
        job=queue_preflight();lease=call(poll,pt,probe)
        assert lease['id']==job and lease['kind']=='removal_preflight_v1'
        assert call(poll,pt,probe) is None
        call(pr+'/removal-preflight/'+job+'/cancel',body={},status=409)
        report=dict(nonce=lease['nonce'],checks=dict(layout='headless',protected_install=True,system_service_present=True,updater_timer_present=True))
        target=pa+'/removal-preflight/'+job+'/report'
        call(target,ot,report,status=401)
        call(target,pt,dict(report,nonce='0'*64),status=409)
        call(target,pt,dict(report,checks=dict(report['checks'],shell='no')),status=422)
        # A lost response can be re-leased; old nonces cannot report.
        with sqlite3.connect(dbpath,timeout=10) as conn:
            conn.execute('UPDATE removal_preflights SET lease_until=0 WHERE id=?',(job,))
        new=call(poll,pt,probe)
        assert new['id']==job and new['nonce']!=lease['nonce']
        call(target,pt,report,status=409)
        report['nonce']=new['nonce'];assert call(target,pt,report)['execution_enabled'] is False
        assert call(pr)['release_catalog']['removal_preflight']['latest']['status']=='checked'
        assert not call(pr)['device']['revoked']
        call(pa+'/removal-preflight/'+job+'/execute',pt,{},status=404)
        job=queue_preflight()
        with sqlite3.connect(dbpath,timeout=10) as conn:
            conn.execute('UPDATE removal_preflights SET expires_at=0 WHERE id=?',(job,))
        assert call(poll,pt,probe) is None
        assert call(pr)['release_catalog']['removal_preflight']['latest']['status']=='expired'
        job=queue_preflight();call(pr+'/revoke',body={})
        assert call(pr)['release_catalog']['removal_preflight']['latest']['status']=='cancelled'
        call(poll,pt,probe,status=401)
        print('PASS: capability-gated individual/bulk preflight, persistent offline queue, cancellation, lease replay protection, expiry and no uninstall path')
        # A distinct headless removal permit is not an unattended remote job.
        dr,da,dt,di=make('HEADLESS-REMOVE','Ubuntu 24.04','ubuntu-server')
        did=dr.rsplit('/',1)[1]
        di['agent_version']='0.8.31'
        di['sources'].append(dict(source='agent_mode',state='ok',detail='headless_inventory_only'))
        call(da+'/inventory',dt,di)
        permit=dr+'/headless-removal';agent_remove=da+'/headless-removal'
        req=dict(preflight_id='missing',confirmation='REMOVE_HEADLESS')
        call(permit,body=req,status=409)
        hb['version']='0.8.31';probe['version']='0.8.31'
        call(da+'/releases/managed-poll',dt,hb)
        assert call(da+'/removal-preflight/poll',dt,probe) is None
        check=call(rp,body=dict(device_ids=[did]))['results'][0]['id']
        lease=call(da+'/removal-preflight/poll',dt,probe)
        call(da+'/removal-preflight/'+check+'/report',dt,dict(nonce=lease['nonce'],checks=dict(layout='headless',protected_install=True,system_service_present=True,updater_timer_present=True)))
        req['preflight_id']=check
        call(permit,dt,req,status=401)
        call(permit,body=dict(req,confirmation=''),status=400)
        assert call(dr)['release_catalog']['headless_removal']['eligible']
        call(dr+'/jobs',body={'kind':'scan'})
        call(permit,body=req,status=409)
        scan=next(j for j in call(dr)['jobs'] if j['status']=='queued')
        call(dr+'/jobs/'+scan['id']+'/cancel',body={})
        first=call(permit,body=req)
        assert first['status']=='awaiting_local'
        assert call(agent_remove+'/pending',dt)['id']==first['id']
        call(agent_remove+'/pending',ot,status=401)
        call(dr+'/jobs',body={'kind':'scan'},status=409)
        call(permit,body=req,status=409)
        call(permit+'/'+first['id']+'/cancel',body={})
        assert call(agent_remove+'/pending',dt) is None
        second=call(permit,body=req)
        with sqlite3.connect(dbpath,timeout=10) as conn:
            conn.execute('UPDATE headless_removals SET expires_at=0 WHERE id=?',(second['id'],))
        assert call(agent_remove+'/pending',dt) is None
        third=call(permit,body=req)
        receipt='c'*64
        claim_path=agent_remove+'/'+third['id']+'/claim'
        report_path=agent_remove+'/'+third['id']+'/report'
        call(claim_path,ot,dict(receipt=receipt),status=401)
        assert call(claim_path,dt,dict(receipt=receipt))['claimed']
        assert call(claim_path,dt,dict(receipt=receipt))['claimed']
        call(claim_path,dt,dict(receipt='d'*64),status=409)
        call(permit+'/'+third['id']+'/cancel',body={},status=409)
        p.terminate();p.wait(timeout=15);p=start()
        assert call(dr)['release_catalog']['headless_removal']['latest']['status']=='running'
        call(report_path,dt,dict(receipt='d'*64,core_removed=True),status=401)
        call(report_path,dt,dict(receipt=receipt,core_removed=False),status=401)
        with sqlite3.connect(dbpath,timeout=10) as conn:
            conn.execute('UPDATE headless_removals SET claim_until=0 WHERE id=?',(third['id'],))
        assert call(dr)['release_catalog']['headless_removal']['latest']['status']=='manual_review'
        call(dr+'/jobs',body={'kind':'scan'},status=409)
        assert call(report_path,dt,dict(receipt=receipt,core_removed=True))['status']=='core_removed'
        assert call(dr)['device']['revoked']
        assert call(report_path,dt,dict(receipt=receipt,core_removed=True))['status']=='core_removed'
        call(da+'/status',dt,status=401)
        assert len([e for e in call(ap+'/audit')['events'] if e['action']=='headless.remove.core_report' and e['device_id']==did])==1
        print('PASS: headless permit, busy isolation, cancellation, expiry, scoped receipt, restart, manual review and idempotent revocation')
        # Full managed removal is supported only after an actual worker
        # advertises its fixed platform layout. No old-agent auto-deletion.
        hr,ha,ht,hi=make('MANAGED-HEADLESS','Ubuntu 24.04','ubuntu-server')
        wr,wa,wt2,wi=make('MANAGED-DESKTOP','Ubuntu 24.04','ubuntu-desktop')
        mac=call(ap+'/devices',body={'label':'MANAGED-MAC','platform':'macos'})
        mr=ap+'/devices/'+mac['device_id'];ma='/api/v1/agent/'+mac['device_id'];mt=mac['token']
        ids=[x.rsplit('/',1)[1] for x in (hr,wr,mr)]
        bulk=ap+'/agents/managed-removal'
        request=dict(device_ids=ids,confirmation='REMOVE_MANAGED_AGENTS')
        call(bulk,ht,request,status=401)
        call(bulk,body=dict(request,confirmation=''),status=400)
        call(bulk,body=dict(request,command='rm'),status=422)
        assert call(bulk,body=request)['created']==0
        workers=[(ha,ht,'headless'),(wa,wt2,'desktop'),(ma,mt,'macos')]
        for route,token,layout in workers:
            poll=route+'/managed-removal/poll'
            call(poll,token,dict(version='0.8.31',layout=layout),status=400)
            assert call(poll,token,dict(version='0.8.32',layout=layout)) is None
        call(wa+'/managed-removal/poll',wt2,dict(version='0.8.32',layout='macos'),status=400)
        assert call(wr)['release_catalog']['managed_removal']['eligible']
        call(wr+'/jobs',body={'kind':'scan'})
        result=call(bulk,body=dict(device_ids=ids+[ids[0]],confirmation='REMOVE_MANAGED_AGENTS'))
        assert result['created']==2 and len(result['results'])==3,result
        assert next(x for x in result['results'] if x['device_id']==ids[1])['status']=='busy'
        # Cancel offline, no worker may act on a cancelled permit.
        hjob=next(x['id'] for x in result['results'] if x['device_id']==ids[0])
        mjob=next(x['id'] for x in result['results'] if x['device_id']==ids[2])
        call(hr+'/managed-removal/'+hjob+'/cancel',body={})
        assert call(ha+'/managed-removal/poll',ht,dict(version='0.8.32',layout='headless')) is None
        cancelled=call(ha+'/managed-removal/'+hjob+'/claim',ht,dict(receipt='a'*64,layout='headless'))
        assert cancelled['status']=='cancelled' and not cancelled['claimed']
        call(mr+'/jobs',body={'kind':'scan'},status=409)
        # Unclaimed queued jobs survive a server restart.
        p.terminate();p.wait(timeout=15);p=start()
        assert call(mr)['release_catalog']['managed_removal']['latest']['status']=='queued'
        poll=ma+'/managed-removal/poll';claim=ma+'/managed-removal/'+mjob+'/claim';report=ma+'/managed-removal/'+mjob+'/report'
        assert call(poll,mt,dict(version='0.8.32',layout='macos'))['id']==mjob
        receipt='e'*64
        call(claim,ht,dict(receipt=receipt,layout='macos'),status=401)
        assert call(claim,mt,dict(receipt=receipt,layout='macos'))['claimed']
        assert call(claim,mt,dict(receipt=receipt,layout='macos'))['claimed']
        call(claim,mt,dict(receipt='d'*64,layout='macos'),status=409)
        call(mr+'/managed-removal/'+mjob+'/cancel',body={},status=409)
        call(report,mt,dict(receipt='d'*64,core_removed=True),status=401)
        call(report,mt,dict(receipt=receipt,core_removed=True,cleanup_complete=True),status=409)
        assert call(report,mt,dict(receipt=receipt,core_removed=False))['status']=='manual_review'
        assert not call(mr)['device']['revoked']
        assert call(report,mt,dict(receipt=receipt,core_removed=True))['status']=='core_removed'
        assert call(mr)['device']['revoked']
        call(ma+'/status',mt,status=401)
        assert call(report,receipt,dict(receipt=receipt,core_removed=True,cleanup_complete=True))['status']=='removed'
        assert call(report,receipt,dict(receipt=receipt,core_removed=True,cleanup_complete=True))['status']=='removed'
        assert call(mr)['release_catalog']['managed_removal']['latest']['status']=='removed'
        assert not call(hr)['device']['revoked'] and not call(wr)['device']['revoked']
        assert len([x for x in call(ap+'/audit')['events'] if x['action']=='managed.remove.cleanup_report' and x['device_id']==ids[2]])==1
        print('PASS: mixed-platform bulk removal, capability gating, busy exclusion, offline persistence, cancellation, scoped claims and distinct cleanup acknowledgement')
        # A revoked agent receives no ordinary access. An operator may issue a
        # short-lived, one-time permit only for its own fixed removal worker.
        rr,ra,rt,ri=make('REVOKED-REMOVAL','Ubuntu 24.04','ubuntu-desktop')
        assert call(ra+'/managed-removal/poll',rt,dict(version='0.8.34',layout='desktop')) is None
        call(rr+'/revoke',body={});call(ra+'/status',rt,status=401)
        permit_path=rr+'/revoked-removal-permits';confirm=rr.rsplit('/',1)[1]
        request=dict(confirmation=confirm,reason='verified local retirement',ttl_minutes=15)
        call(permit_path,rt,request,status=401)
        first=call(permit_path,body=request);second=call(permit_path,body=request)
        claim=ra+'/revoked-removal/claim';receipt='f'*64
        call(claim,body=dict(permit=first['permit'],receipt=receipt,layout='desktop',version='0.8.34'),status=401)
        call(claim,body=dict(permit=second['permit'],receipt=receipt,layout='desktop',version='0.8.33'),status=401)
        claimed=call(claim,body=dict(permit=second['permit'],receipt=receipt,layout='desktop',version='0.8.34'))
        assert claimed['id']==second['job_id'] and claimed['kind']=='managed_remove_v1'
        assert call(claim,body=dict(permit=second['permit'],receipt=receipt,layout='desktop',version='0.8.34'))['duplicate']
        call(claim,body=dict(permit=second['permit'],receipt='e'*64,layout='desktop',version='0.8.34'),status=409)
        call(ra+'/status',second['permit'],status=401)
        report=ra+'/managed-removal/'+claimed['id']+'/report'
        assert call(report,body=dict(receipt=receipt,core_removed=True))['status']=='core_removed'
        assert call(report,body=dict(receipt=receipt,core_removed=True,cleanup_complete=True))['status']=='removed'
        assert call(rr)['device']['revoked']
        print('PASS: revoked-agent one-time removal permit, minimum worker version, replay safety, no ordinary authorization and preserved revocation')
        print('PASS: role isolation, legacy agents, mixed fleet, role overrides, reclassification, cancelled unclaimed jobs, policy guard and restart')
    finally:
        p.terminate();p.wait(timeout=15)
