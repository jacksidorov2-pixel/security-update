#!/usr/bin/env python3
"""Real server API, opt-in policy and SLA tests in a disposable SQLite DB."""
import json, os, socket, sqlite3, subprocess, tarfile, tempfile, time, urllib.request, urllib.error, io
from pathlib import Path
ADMIN='a'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}'
with tempfile.TemporaryDirectory() as work:
    root=Path(work);dbpath=root/'test.db';archive=root/'fixture.tar.xz'
    env=dict(os.environ,ISEC_ADMIN_TOKEN=ADMIN,ISEC_VULN_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(dbpath))
    with tarfile.open(archive,'w:xz') as tar:
        for i,(name,priority) in enumerate([('git','high'),('openvpn','critical'),('custom-agent','high'),('libdemo','medium'),('libmeh','negligible')],start=1001):
            record={'id':f'UBUNTU-CVE-2025-{i}','severity':[{'type':'Ubuntu','score':priority}],
                    'affected':[{'package':{'ecosystem':'Ubuntu:24.04:LTS','name':name},'versions':['1.0'],'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':'2.0'}]}]}]}
            raw=json.dumps(record).encode();info=tarfile.TarInfo('osv/cve/2025/'+record['id']+'.json');info.size=len(raw);tar.addfile(info,io.BytesIO(raw))
    subprocess.run(['target/debug/isec-server','import-osv',str(archive)],env=env,check=True)
    p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
    def call(path,token=ADMIN,body=None,status=200):
        headers={'Content-Type':'application/json'}
        if token:headers['Authorization']='Bearer '+token
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
        try:
            with urllib.request.urlopen(req,timeout=10) as r:
                assert r.status==status,(path,r.status,status)
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            assert e.code==status,(path,e.code,status,e.read());return None
    def wait_for(fn):
        for _ in range(80):
            value=fn()
            if value:return value
            time.sleep(.2)
        raise AssertionError('condition did not become true before timeout')
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server did not start')
        # The sampler must persist independently of an operator visiting Dashboard.
        def history_saved():
            with sqlite3.connect(dbpath) as db:
                return db.execute('SELECT count(*) FROM dashboard_history').fetchone()[0]
        wait_for(history_saved)
        initial=call('/api/v1/admin/dashboard/history?period=24h')
        assert any(r['observed_at'] is not None for r in initial['items']),initial
        ap='/api/v1/admin/devices';pp='/api/v1/admin/policies'
        a=call(ap,body={'label':'Policy Linux','platform':'linux'});b=call(ap,body={'label':'Manual Linux','platform':'linux'})
        id=a['device_id'];key=a['token'];agent='/api/v1/agent/'+id
        names=['git','openvpn','custom-agent','libdemo','libmeh']
        snap={'protocol':1,'agent_version':'0.5.0','platform':'linux','hostname':'Policy Linux','os_version':'Ubuntu 24.04','arch':'x86_64','distro_id':'ubuntu','distro_version':'24.04','native_apt':True,
              'packages':[{'source':'apt','name':n+':amd64','version':'1.0','source_package':n,'source_version':'1.0'} for n in names],
              'available':[{'source':'apt','name':n+':amd64','target':'2.0'} for n in names],
              'sources':[{'source':'apt','state':'ok','detail':'verified'},{'source':'apt_updates','state':'ok','detail':'fresh'}],
              'reboot_required':False}
        call(agent+'/inventory',key,snap)
        call('/api/v1/agent/'+b['device_id']+'/inventory',b['token'],dict(snap,hostname='Manual Linux'))
        # Distinct inventory hostnames are necessary for the real UI search test:
        # the server synchronizes the device label with the reported hostname.
        assert {d['hostname'] for d in call(ap)['devices']}=={'Policy Linux','Manual Linux'}
        for fixture in (a,b):
            route=ap+'/'+fixture['device_id']
            role=call(route)['device']['classification']
            call(route+'/role',body={'role':'workstation','environment':'test','revision':role['revision']})
        catalog=call(pp);rules=catalog['default_rules']
        assert rules['critical']['auto_approve'] and rules['critical']['sla_hours']==24
        assert rules['high']['auto_approve'] and not rules['medium']['auto_approve']
        call(pp,key,status=401)
        body={'id':None,'revision':None,'name':'Pilot','enabled':False,'rules':rules,'exclusions':['custom-*'],'device_ids':[id]}
        call(pp,key,body,status=401);call(pp,body=dict(body,exclusions=['*']),status=400)
        group=call(pp,body=body);gid=group['id'];gp=pp+'/'+gid
        def get_group():return next(g for g in call(pp)['groups'] if g['id']==gid)
        def run():return call(gp+'/run',body={})['devices'][0]['result']
        def assessed():
            r=run();return r if r['status']=='disabled' else None
        r=wait_for(assessed)
        assert r['candidates']==1,r # protected openvpn, custom and manual medium not approved
        assert call(agent+'/patches/pending',key) is None
        g=get_group();assert g['sla']['critical']['total']==1 and g['sla']['critical']['excluded']==1
        assert g['sla']['high']['total']==2 and g['sla']['high']['fixable']==1
        assert g['sla']['unknown']['total']==1
        assert call(gp+'/sla')['total']==5
        # A device may only be in one group. No implicit reassignment.
        call(pp,body=dict(body,name='Other'),status=409)
        # SLA starts at first observation and survives repeated assessment.
        with sqlite3.connect(dbpath) as db:
            db.execute("UPDATE policy_findings SET first_seen=? WHERE device_id=? AND cve=?", (int(time.time())-4*86400,id,'CVE-2025-1001'))
        overdue=call(gp+'/sla?overdue=true')
        assert overdue['total']==1 and overdue['items'][0]['cve']=='CVE-2025-1001'
        old=overdue['items'][0]['first_seen'];assert get_group()['sla']['high']['overdue']==1
        dashboard='/api/v1/admin/dashboard/sla'
        call(dashboard,None,status=401);call(dashboard,key,status=401)
        sla=call(dashboard)
        assert sla['approved_devices']==2 and sla['policy_members']==1 and sla['evaluated_members']==1,sla
        assert sla['open_pairs']==5 and sla['overdue_pairs']==1 and sla['no_deadline_pairs']==1,sla
        assert sla['overdue_devices']==1 and sla['top_overdue'][0]['device_id']==id,sla
        # The same exact scope drives both the current risk overview and SLA.
        scope='?group='+gid+'&role=workstation&platform=linux&environment=test'
        scoped=call(dashboard+scope)
        assert scoped['approved_devices']==1 and scoped['policy_members']==1 and scoped['overdue_pairs']==1,scoped
        assert call(dashboard+'?group=none')['policy_members']==0
        assert call(dashboard+'?role=server')['approved_devices']==0
        call(dashboard+'?group=invalid',status=400)
        board=call('/api/v1/admin/dashboard'+scope)
        assert board['summary']['approved_devices']==1 and board['devices'][0]['id']==id,board
        assert board['scope']==scoped['scope'],board
        assert next(d for d in call(ap)['devices'] if d['id']==id)['policy_group_id']==gid
        if os.environ.get('ISEC_BROWSER_TEST')=='1':
            # Exercise old and new snapshot schemas in the disposable test DB only.
            # The actual sampler was independently checked at startup above.
            def ready_board():
                risk=call('/api/v1/admin/dashboard')['summary']
                return risk if risk['evaluated_devices']==2 and risk['confirmed_pairs']==10 else None
            current=wait_for(ready_board)
            assert sum(current['severity_pairs'].values())==10,current
            current=dict(current,unassessed_devices=0)
            previous=dict(current);previous.pop('severity_pairs')
            ts=int(time.time());hour=ts//3600*3600
            with sqlite3.connect(dbpath) as db:
                for slot,data in [(hour-3*3600,previous),(hour-2*3600,current),(hour,current)]:
                    db.execute('INSERT OR REPLACE INTO dashboard_history(hour,observed_at,risk,sla) VALUES(?,?,?,?)',(slot,ts if slot==hour else slot+10,json.dumps(data),json.dumps(sla)))
            pulse={row['from']:row for row in call('/api/v1/admin/dashboard/history?period=24h')['items']}
            assert pulse[hour-3*3600]['risk'].get('severity_pairs') is None and pulse[hour-3600]['risk'] is None,pulse
            assert pulse[hour]['risk']['severity_pairs']==current['severity_pairs'],pulse
            subprocess.run(['node','tests/dashboard_browser.cjs'],env=dict(os.environ,ISEC_BROWSER_BASE=base,ISEC_BROWSER_ADMIN=ADMIN,ISEC_BROWSER_GROUP=gid),check=True,timeout=120)
        # Explicit enable, optimistic revision, only selected device gets a job.
        enabled=dict(body,id=gid,revision=group['revision'],enabled=True)
        group=call(pp,body=enabled)
        call(pp,body=enabled,status=409)
        r=run();assert r['status'] in ('assigned','no_candidates'),r
        pending=call(agent+'/patches/pending',key);assert pending and len(pending['plan']['updates'])==1,pending
        assert pending['plan']['updates'][0]['name']=='git:amd64'
        assert call('/api/v1/agent/'+b['device_id']+'/patches/pending',b['token']) is None
        aid=pending['id'];devpatch=ap+'/'+id+'/patches';job=agent+'/patches/'+aid
        assert next(x for x in call(ap+'/'+id+'/view/jobs')['patches'] if x['id']==aid)['policy_group']=='Pilot'
        # No implicit merge, and no unauthenticated/automatic local installation.
        call(devpatch+'/all',body={},status=409)
        call(job+'/claim',key,{'plan':pending['plan'],'consent':False,'network_confirmed':True},status=400)
        lease=call(job+'/claim',key,{'plan':pending['plan'],'consent':True,'network_confirmed':True})
        # Required excluded dependency cannot be approved by employee alone.
        expanded={'updates':pending['plan']['updates']+[{'name':'openvpn:amd64','installed':'1.0','target':'2.0'}]}
        call(job+'/resolve',key,{'nonce':lease['nonce'],'plan':expanded},status=409)
        call(job+'/propose',key,{'nonce':lease['nonce'],'plan':expanded},status=409)
        report={'nonce':lease['nonce'],'exit_code':None,'message':'Excluded dependency; installation not started','inventory_verified':True,'reboot_required':False,'packages':[{'name':'git:amd64','before':'1.0','target':'2.0','after':'1.0'}]}
        assert call(job+'/report',key,report)['status']=='manual_review'
        # Never retry the same exact automatic update after a terminal failure.
        assert run()['status']=='no_candidates'
        assert call(agent+'/patches/pending',key) is None
        assert call(gp+'/sla?overdue=true')['items'][0]['first_seen']==old
        # A changed target may be approved; disabling the rule cancels only
        # unconsented policy jobs and leaves historical reports intact.
        snap['available'][0]['target']='2.1'
        call(agent+'/inventory',key,snap)
        def changed():
            r=run()
            p=call(agent+'/patches/pending',key)
            return p if p and p['plan']['updates'][0]['target']=='2.1' else None
        pending2=wait_for(changed);assert pending2['id']!=aid
        group=call(pp,body=dict(enabled,revision=group['revision'],enabled=False))
        assert call(agent+'/patches/pending',key) is None
        oldjobs=call(ap+'/'+id+'/view/jobs')['patches']
        assert any(x['id']==pending2['id'] and x['status']=='cancelled' for x in oldjobs)
        assert any(x['id']==aid and x['status']=='manual_review' for x in oldjobs)
        # Establish the new disabled policy revision before observing a closure.
        wait_for(lambda:run()['status']=='disabled')
        # Fresh complete inventory proving the source version changed closes
        # the matching CVE; stale/incomplete inventory must not close it.
        stale=dict(snap,packages=[dict(x) for x in snap['packages']])
        stale['packages'][0].pop('source_version')
        call(agent+'/inventory',key,stale)
        wait_for(lambda:run()['status']=='unassessed')
        assert call(gp+'/sla')['total']==5
        sla=call(dashboard)
        assert sla['unassessed_members']==1 and sla['open_pairs']==0 and sla['historical_unassessed_pairs']==5,sla
        snap['packages'][0]['version']='2.1';snap['packages'][0]['source_version']='2.1';snap['available']=snap['available'][1:]
        call(agent+'/inventory',key,snap)
        def remaining():
            run();return call(gp+'/sla')['total']==4
        wait_for(remaining)
        assert call(gp+'/sla?overdue=true')['total']==0
        sla=call(dashboard);assert sla['open_pairs']==4 and sla['overdue_pairs']==0,sla
        history='/api/v1/admin/dashboard/history'
        call(history,None,status=401);call(history,key,status=401);call(history+'?period=1y',status=400)
        for period,buckets in [('24h',24),('7d',7),('30d',30),('90d',90)]:
            chart=call(history+'?period='+period);assert chart['timezone']=='UTC' and len(chart['items'])==buckets,chart
        assert sum(((r['events'] or {}).get('policy_no_longer_matched_pairs') or 0) for r in chart['items'])==1,chart
        assert sum(((r['events'] or {}).get('review_reports') or 0) for r in chart['items'])>=1,chart

        # Manual update remains possible for protected packages.
        manual=call(devpatch,body={'updates':[{'name':'openvpn:amd64','installed':'1.0','target':'2.0'}]})
        assert manual['status']=='awaiting_user'
        # Archiving group preserves manual job, policy history and enrollment.
        call(gp+'/archive',body={'revision':group['revision']})
        assert call(pp)['groups']==[]
        assert call(dashboard)['policy_members']==0
        assert call(agent+'/patches/pending',key)['id']==manual['id']
        assert any(x['action']=='policy.assign' and x['actor']=='policy' for x in call('/api/v1/admin/audit')['events'])
        print('PASS: opt-in policy, per-group scope, SLA persistence, protected package/dependency checks, consent, no automatic retry, policy cancellation, verified reassessment and audit',flush=True)
    finally:
        p.terminate();p.wait(timeout=10)
