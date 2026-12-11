#!/usr/bin/env python3
"""Debian tracker import, scope, revision cache, and safe approval boundaries."""
import json, os, socket, sqlite3, subprocess, tempfile, time, urllib.error, urllib.request
from pathlib import Path
admin='d'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}';ap='/api/v1/admin'
with tempfile.TemporaryDirectory() as work:
    db=Path(work)/'test.db';file=Path(work)/'tracker.json';cache=Path(str(db)+'.debian-tracker.sqlite')
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(db))
    def rel(status,fixed=None,urgency='high'):
        return dict(status=status,urgency=urgency,**({'fixed_version':fixed} if fixed is not None else {}))
    def item(**releases):return dict(releases=releases)
    record={'openssl':{
        'CVE-2026-10001':item(bookworm=rel('resolved','1:3.0-1+deb12u2'),trixie=rel('resolved','0')),
        'CVE-2026-10002':item(bookworm=rel('open',urgency='medium')),
        'CVE-2026-10003':item(bookworm=rel('undetermined')),
        'CVE-2026-10004':item(bookworm=rel('resolved','0')),
        'CVE-2026-10005':item(bookworm=rel('open',urgency='unimportant')),
        'CVE-2026-10006':item(bookworm=rel('resolved','1:3.0-1+deb12u1')),
        'CVE-2026-10007':item(trixie=rel('open')),
        'CVE-2026-10008':item(bookworm=rel('resolved','1:3.0-1~rc1')),
        'CVE-2026-10009':item(bookworm=rel('resolved','not a version')),
        'CVE-2026-10010':item(bookworm=rel('open','0')),
    },'libssl3':{'CVE-2026-20001':item(bookworm=rel('open'))}}
    def import_feed(data):
        file.write_text(json.dumps(data));subprocess.run(['target/debug/isec-server','import-debian',str(file)],env=env,check=True)
    import_feed(record);good=cache.read_bytes()
    for data in ['{"openssl":', '{}', '{"openssl":{"CVE-2026-1234":{"releases":{"bookworm":{"status":true}}}}}']:
        file.write_text(data);assert subprocess.run(['target/debug/isec-server','import-debian',str(file)],env=env,capture_output=True).returncode
        assert cache.read_bytes()==good,'failed import replaced good cache'
    p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
    def call(path,token=admin,body=None,status=200):
        h={'Authorization':'Bearer '+token,'Content-Type':'application/json'}
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers=h)
        try:
            with urllib.request.urlopen(req,timeout=10) as r:
                assert status==r.status
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            assert e.code==status,(path,e.code,status,e.read());return None
    original={'protocol':1,'agent_version':'0.7.2','platform':'linux','hostname':'debian-pilot','os_version':'Debian 12','arch':'x86_64','distro_id':'debian','distro_version':'12','native_apt':True,
          'packages':[dict(source='apt',name=n,version='1:3.0-1+deb12u1',source_package='openssl',source_version='1:3.0-1+deb12u1') for n in ('openssl:amd64','libssl3:amd64')],
          'available':[dict(source='apt',name='openssl:amd64',target='1:3.0-1+deb12u2')],
          'sources':[dict(source='apt',state='ok',detail='fixture'),dict(source='apt_updates',state='ok',detail='fixture')],'reboot_required':False}
    def device(label,inv):
        reg=call(ap+'/devices',body={'label':label,'platform':'linux'})
        route='/api/v1/agent/'+reg['device_id']
        call(route+'/inventory',reg['token'],inv)
        dev=ap+'/devices/'+reg['device_id']
        role=call(dev)['device']['classification']
        call(dev+'/role',body={'role':'workstation','environment':'test','revision':role['revision']})
        return reg,route,dev
    def assess(d):return call(d+'/view/vulnerabilities')['assessment']
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server not started')
        sources={s['id']:s for s in call(ap+'/sources')['items']}
        assert sources['debian']['metadata']['fresh'] is True
        assert sources['debian']['interval_hours']==24
        assert sources['canonical']['metadata'] is None
        call(ap+'/sources/debian/settings',body={'hours':12})
        assert next(s for s in call(ap+'/sources')['items'] if s['id']=='debian')['interval_hours']==12
        call(ap+'/sources/debian/settings',body={'hours':1},status=400)
        reg,route,d=device('Debian 12',original)
        a=assess(d);assert a['status']=='ok' and a['vendor']=='debian' and a['release']=='bookworm',a
        assert a['total']==2 and a['cve_count']==2 and a['high']==1,a
        assert {x['cve'] for x in a['items']}=={'CVE-2026-10001','CVE-2026-10002'},a
        by={x['cve']:x for x in a['items']}
        assert len(by['CVE-2026-10001']['binaries'])==2
        assert by['CVE-2026-10002']['state']=='reported_needs_review'
        # Old agents already have source-version inventory; no new install required.
        assert call(d+'/view/updates')['eligible_updates'][0]['target']=='1:3.0-1+deb12u2'
        # Fleet index retains the findings, but cannot create a CVE job.
        for _ in range(80):
            fleet=call(ap+'/vulnerabilities')
            if fleet['unique_cves']==2:break
            time.sleep(.25)
        else:raise AssertionError(fleet)
        assert all(x['fixable_devices']==0 for x in fleet['items']),fleet
        cve=call(ap+'/vulnerabilities/CVE-2026-10001')
        assert cve['devices'][0]['findings'][0]['vendor']=='debian'
        assert call(ap+'/vulnerabilities/CVE-2026-10001/approve',body={})['created']==0
        # 0.7.4: qualifying source version, local repository scope and exact
        # candidate are required; old agents and ambiguous/foreign rows remain
        # visible but must never become CVE-approval targets.
        evidence=dict(name='openssl:amd64',installed='1:3.0-1+deb12u1',target='1:3.0-1+deb12u2',
                      source_package='openssl',source_version='1:3.0-1+deb12u2',suite='bookworm-security')
        modern=dict(original,agent_version='0.7.4',sources=original['sources']+[dict(source='apt_origin',state='ok',detail='fixture')])
        goodreg,goodroute,gooddev=device('Verified Debian',dict(modern,apt_evidence=[evidence]))
        for label,rows in [
            ('wrong suite',[dict(evidence,suite='trixie')]),
            ('wrong source',[dict(evidence,source_package='other')]),
            ('unfixed source',[dict(evidence,source_version='1:3.0-1+deb12u1')]),
            ('wrong candidate',[dict(evidence,target='1:3.0-1+deb12u3')]),
            ('ambiguous',[evidence,evidence]),
        ]:
            device(label,dict(modern,apt_evidence=rows))
        for _ in range(80):
            cve=call(ap+'/vulnerabilities/CVE-2026-10001')
            if cve['device_count']==7:break
            time.sleep(.25)
        else:raise AssertionError(cve)
        assert cve['fixable_devices']==1,cve
        assert call(ap+'/vulnerabilities/CVE-2026-10001/approve',body={})['created']==1
        pending=call(goodroute+'/patches/pending',goodreg['token'])
        assert pending['plan']['updates'][0]['target']==evidence['target']
        assert call(ap+'/vulnerabilities/CVE-2026-10002/approve',body={})['created']==0
        # The operator can still explicitly approve a normal exact version.
        assert call(d+'/patches/all',body={})['packages']==1
        for label,inv,status,ids in [
            ('Debian 13',dict(original,distro_version='13'), 'ok',{'CVE-2026-10007'}),
            ('Debian 14',dict(original,distro_version='14'), 'release_not_covered',set()),
            ('Mint',dict(original,distro_id='linuxmint'), 'unsupported',set()),
            ('Ubuntu',dict(original,distro_id='ubuntu',distro_version='24.04'), 'feed_unavailable',set()),
            ('missing source',dict(original,packages=[dict(source='apt',name='openssl:amd64',version='1.0')]),'incomplete_inventory',set()),
            ('all backports',dict(original,packages=[dict(source='apt',name='openssl:amd64',version='1.0~bpo12+1',source_package='openssl',source_version='1.0~bpo12+1')]),'incomplete_inventory',set()),
            ('fixed',dict(original,packages=[dict(source='apt',name='openssl:amd64',version='1:3.0-1+deb12u2',source_package='openssl',source_version='1:3.0-1+deb12u2')]),'ok',{'CVE-2026-10002'}),
        ]:
            _,_,other=device(label,inv);a=assess(other)
            assert a['status']==status and {x['cve'] for x in a['items']}==ids,(label,a)
        # Replacing the tracker invalidates both detail and fleet cache.
        import_feed({'openssl':{'CVE-2026-10099':item(bookworm=rel('open'))}})
        assert {x['cve'] for x in assess(d)['items']}=={'CVE-2026-10099'}
        with sqlite3.connect(cache) as c:c.execute('UPDATE metadata SET fetched_at=?',(int(time.time())-49*3600,))
        assert assess(d)['status']=='stale'
        print('PASS: Debian official-suite matching, version comparison, cache rollback, source separation and approval safeguards')
    finally:
        p.terminate();p.wait(timeout=10)
