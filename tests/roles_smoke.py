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
        print('PASS: role isolation, legacy agents, mixed fleet, role overrides, reclassification, cancelled unclaimed jobs, policy guard and restart')
    finally:
        p.terminate();p.wait(timeout=15)
