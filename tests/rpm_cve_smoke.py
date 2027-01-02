#!/usr/bin/env python3
"""Server verification: RPM partial scope, exact EVR, distro isolation and safe approval."""
import json, os, socket, sqlite3, subprocess, tempfile, time, urllib.error, urllib.request
from pathlib import Path
admin='d'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}';ap='/api/v1/admin'
with tempfile.TemporaryDirectory() as work:
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(Path(work)/'test.db'))
    # Simulate previously downloaded, verified updateinfo snapshots. The Rust
    # parser/import test independently checks XML, scope and checksum.
    with sqlite3.connect(env['ISEC_DB']+'.rpm-updateinfo.sqlite') as c:
        c.executescript("CREATE TABLE scopes(scope TEXT PRIMARY KEY,checked_at INTEGER,records INTEGER); CREATE TABLE entries(scope TEXT,name TEXT,cve TEXT,fixed TEXT,severity TEXT,repo TEXT,PRIMARY KEY(scope,name,cve,fixed,severity,repo)) WITHOUT ROWID;")
        c.executemany("INSERT INTO scopes VALUES(?,?,?)",[('fedora/44/x86_64',int(time.time()),5),('rocky/9/x86_64',int(time.time())-172801,1)])
        c.executemany("INSERT INTO entries VALUES(?,?,?,?,?,?)",[
            ('fedora/44/x86_64','demo.x86_64','CVE-2026-1234','1:2-1.fc44','high','updates'),
            ('fedora/44/x86_64','demo.x86_64','CVE-2026-2000','1:2-1.fc44','critical','updates'),
            ('fedora/44/x86_64','demo.x86_64','CVE-2026-2000','1:3-1.fc44','critical','updates'),
            ('fedora/44/x86_64','demo.i686','CVE-2026-2001','1:2-1.fc44','high','updates'),
            ('fedora/44/x86_64','third.x86_64','CVE-2026-2002','0:2-1.fc44','high','updates'),
            ('rocky/9/x86_64','demo.x86_64','CVE-2026-2003','1:2-1.el9','high','baseos')])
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
    def device(label,inv):
        reg=call(ap+'/devices',body={'label':label,'platform':'linux'})
        route='/api/v1/agent/'+reg['device_id']
        call(route+'/inventory',reg['token'],inv)
        dev=ap+'/devices/'+reg['device_id']
        role=call(dev)['device']['classification']
        call(dev+'/role',body={'role':'workstation','environment':'test','revision':role['revision']})
        return reg,route,dev
    def pkg(name,version):return dict(source='rpm',name=name,version=version)
    a=dict(cve='CVE-2026-1234',name='demo.x86_64',fixed='1:2-1.fc44',severity='high',repo='updates')
    raw=dict(protocol=1,agent_version='0.7.4',platform='linux',hostname='fedora',os_version='Fedora 44',arch='x86_64',
        distro_id='fedora',distro_version='44',native_rpm=True,
        packages=[pkg('demo.x86_64','1:1-1.fc44'),pkg('demo.i686','1:3-1.fc44'),pkg('kernel-core.x86_64','0:6-1'),pkg('kernel-core.x86_64','0:7-1')],
        available=[dict(source='rpm',name='demo.x86_64',target='1:2-1.fc44')],
        sources=[dict(source=s,state='ok',detail='fixture') for s in ('rpm','rpm_updates','rpm_advisories')],
        rpm_advisory_at=int(time.time()),rpm_advisories=[a,dict(a,cve='CVE-2026-1235',repo='third-party'),
            dict(a,cve='CVE-2026-1236',name='demo.i686'),dict(a,cve='CVE-2026-1237',name='kernel-core.x86_64',fixed='0:8-1')],reboot_required=None)
    def wait_ready():
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server not started')
    try:
        wait_ready()
        _,_,d=device('Fedora',raw)
        found=call(d+'/view/vulnerabilities')['assessment']
        assert found['status']=='partial' and found['cve_count']==1 and found['high']==1,found
        assert found['items'][0]['cve']==a['cve']
        assert call(d+'/view/updates')['eligible_updates'][0]['name']==a['name']
        for label,inv,status,count in [
            ('Stale',dict(raw,rpm_advisory_at=int(time.time())-86401),'stale',1),
            ('Old',dict(raw,agent_version='0.7.3'),'agent_upgrade_required',None),
            ('Missing metadata',dict(raw,sources=raw['sources'][:2]),'incomplete_inventory',None),
            ('RHEL no cross-match',dict(raw,distro_id='rhel',distro_version='9'),'partial',0),
            ('RHEL valid',dict(raw,distro_id='rhel',distro_version='9',rpm_advisories=[dict(a,repo='rhel-9-for-x86_64-baseos-rpms')]),'partial',1),
            ('Rocky old',dict(raw,distro_id='rocky',distro_version='9'),'agent_upgrade_required',None),
            ('Rocky',dict(raw,agent_version='0.7.5',distro_id='rocky',distro_version='9'),'partial',0),
            ('AlmaLinux',dict(raw,agent_version='0.7.5',distro_id='almalinux',distro_version='9'),'partial',0),
        ]:
            _,_,other=device(label,inv);result=call(other+'/view/vulnerabilities')['assessment']
            assert result['status']==status and result.get('cve_count')==count,(label,result)
        for _ in range(80):
            cve=call(ap+'/vulnerabilities')
            if cve['unique_cves']==1 and cve['affected']==3:break
            time.sleep(.25)
        else:raise AssertionError(cve)
        assert cve['items'][0]['fixable_devices']==0
        assert call(ap+'/vulnerabilities/'+a['cve']+'/approve',body={})['created']==0
        assert call(d+'/patches/all',body={})['packages']==1
        current=dict(raw,agent_version='0.7.6',packages=[dict(raw['packages'][0],source_package='demo'),dict(raw['packages'][1],source_package='demo'),pkg('third.x86_64','0:1-1.fc44')],
            sources=raw['sources']+[dict(source='rpm_vendor_identity',state='ok',detail='fixture'),dict(source='rpm_candidate_origin',state='ok',detail='fixture')],
            rpm_candidate_origins=[dict(name=a['name'],target=a['fixed'],repo='updates'),dict(name=a['name'],target=a['fixed'],repo='third-party')])
        _,_,central=device('Central Fedora',current)
        found=call(central+'/view/vulnerabilities')['assessment']
        assert found['central_status']=='ready' and found['review_cves']==1 and found['cve_count']==2,found
        assert {x['cve']:x['state'] for x in found['items']}=={'CVE-2026-1234':'repository_advisory','CVE-2026-2000':'reported_needs_review'},found
        assert next(x for x in found['items'] if x['cve']=='CVE-2026-2000')['fixed_source_version']=='1:2-1.fc44'
        assert call(central+'/view/updates')['inventory']['rpm_candidate_origins']==[current['rpm_candidate_origins'][0]]
        _,_,fixed=device('Already fixed',dict(current,packages=[dict(current['packages'][0],version='1:2-1.fc44')],rpm_advisories=[]))
        assert call(fixed+'/view/vulnerabilities')['assessment']['cve_count']==0
        _,_,wrong=device('Wrong vendor',dict(current,distro_id='almalinux',distro_version='9',rpm_advisories=[]))
        assert call(wrong+'/view/vulnerabilities')['assessment']['central_status']=='feed_unavailable'
        _,_,rocky=device('Rocky stale',dict(current,distro_id='rocky',distro_version='9.6',packages=[dict(current['packages'][0],version='1:1-1.el9')],rpm_advisories=[]))
        found=call(rocky+'/view/vulnerabilities')['assessment'];assert found['status']=='stale' and found['cve_count']==1,found
        for _ in range(80):
            rows=call(ap+'/vulnerabilities')['items']
            review=next((x for x in rows if x['cve']=='CVE-2026-2000'),None)
            if review and review['review_devices']==1:break
            time.sleep(.25)
        else:raise AssertionError(rows)
        assert call(ap+'/vulnerabilities/CVE-2026-2000')['review_devices']==1
        assert call(ap+'/vulnerabilities/CVE-2026-2000/approve',body={})['created']==0
        # Native advisory + trusted local candidate source, ordinary
        # distro EVR and exact repository pin now enable manual CVE approval.
        pin=dict(repo='updates',source_package='demo',vendor='Fedora Project')
        evidence=dict(name=a['name'],target=a['fixed'],pin=pin)
        pinned=dict(current,agent_version='0.7.8',sources=current['sources']+[dict(source='rpm_candidate_evidence',state='ok',detail='fixture')],rpm_candidate_evidence=[evidence])
        good,route,good_url=device('Pinned Fedora',pinned)
        # Existing ordinary approval may be strengthened; consent must use the
        # new pin. A later unpinned approval cannot remove the restriction.
        assert call(good_url+'/patches/all',body={})['packages']==1
        for label,inv in [
            ('Wrong repo',dict(pinned,rpm_candidate_evidence=[dict(evidence,pin=dict(pin,repo='misc'))])),
            ('Wrong source',dict(pinned,rpm_candidate_evidence=[dict(evidence,pin=dict(pin,source_package='unrelated'))])),
            ('Wrong vendor',dict(pinned,rpm_candidate_evidence=[dict(evidence,pin=dict(pin,vendor='Other vendor'))])),
            ('Old agent',dict(pinned,agent_version='0.7.7')),
            ('Stale pin',dict(pinned,rpm_advisory_at=int(time.time())-86401)),
            ('Cached candidate',dict(pinned,sources=[dict(x,state='cached') if x['source']=='rpm_updates' else x for x in pinned['sources']])),
            ('Ambiguous same repo',dict(pinned,rpm_candidate_evidence=[evidence,dict(evidence,pin=dict(pin,source_package='alternate'))])),
        ]:device(label,inv)
        for _ in range(120):
            detail=call(ap+'/vulnerabilities/'+a['cve'])
            if len(detail['devices'])>=11 and detail['fixable_devices']==1:break
            time.sleep(.25)
        else:raise AssertionError(detail)
        assert [x['device_id'] for x in detail['devices'] if x['updates']]==[good['device_id']],detail
        assert detail['fixable_devices']==1
        assert next(x for x in detail['devices'] if x['updates'])['updates'][0]['rpm_pin']==pin
        result=call(ap+'/vulnerabilities/'+a['cve']+'/approve',body={})
        assert result['extended']==1 and result['created']==0,result
        assert call(good_url+'/patches/all',body={})['status']=='already_approved'
        # Examine the stored plan instead of relying on the UI.
        with sqlite3.connect(env['ISEC_DB']) as db:
            row=db.execute("SELECT plan FROM patch_assignments WHERE device_id=? AND status='awaiting_user'",(good['device_id'],)).fetchone()
            assert json.loads(row[0])['updates'][0]['rpm_pin']==pin
        assert call(ap+'/vulnerabilities/CVE-2026-2000/approve',body={})['created']==0
        print('PASS: manual RPM CVE pin, pending plan strengthening, no unpinning, stale/old/wrong source denied')
        m=next(x for x in call(ap+'/sources')['items'] if x['id']=='rpm')
        assert m['interval_hours']==24 and len(m['metadata']['scopes'])==2
        # A pre-audit cache must remain readable without invented counters.
        assert all(scope['import_reports'] is None for scope in m['metadata']['scopes'])
        print('PASS: central RPM review, exact scope and EVR, deduplication, stale snapshot, candidate repository display, no CVE approval')
        print('PASS: RPM partial CVE assessment, exact EVR and architecture, no cross-distro or untrusted fix approval')
        # Frozen Fedora 43 snapshot, no new agent requests after registration.
        then=int(time.time())-8*86400
        offline=dict(current,os_version='Fedora 43',distro_version='43',
            packages=[dict(current['packages'][0],version='1:1-1.fc43')],
            available=[],rpm_advisories=[],rpm_advisory_at=then,rpm_candidate_origins=[])
        feed=Path(env['ISEC_DB']+'.rpm-updateinfo.sqlite')
        scope='fedora/43/x86_64'
        marker='CVE-2026-4311'
        def publish(fixed,preserve=False):
            tmp=feed.with_suffix('.next')
            stat=feed.stat()
            tmp.write_bytes(feed.read_bytes())
            with sqlite3.connect(tmp) as db:
                db.execute("INSERT OR REPLACE INTO scopes VALUES(?,?,1)",(scope,int(time.time())))
                db.execute("DELETE FROM entries WHERE scope=?",(scope,))
                db.execute("INSERT INTO entries VALUES(?,?,?,?,?,?)",(scope,'demo.x86_64',marker,fixed,'high','updates'))
            db.close()
            if preserve:
                assert tmp.stat().st_size==stat.st_size
                os.utime(tmp,ns=(stat.st_atime_ns,stat.st_mtime_ns))
            tmp.replace(feed)
            if preserve:
                assert feed.stat().st_mtime_ns==stat.st_mtime_ns
        def card():
            return call(url+'/view/vulnerabilities')['assessment']
        publish('1:1-1.fc43')
        reg,_,url=device('Offline Fedora 43',offline)
        did=reg['device_id']
        with sqlite3.connect(env['ISEC_DB']) as db:
            db.execute("UPDATE devices SET last_seen=?,inventory_at=? WHERE id=?",(then,then,did))
        def snapshot():
            with sqlite3.connect(env['ISEC_DB']) as db:
                return db.execute("SELECT last_seen,inventory_at,inventory_revision,inventory_json FROM devices WHERE id=?",(did,)).fetchone()
        frozen=snapshot()
        assert frozen[:2]==(then,then)
        def verify(stage,expected):
            start=time.monotonic()
            while True:
                listing=call(ap+'/vulnerabilities')
                device_row=next(x for x in call(ap+'/devices')['devices'] if x['id']==did)
                counts=device_row['cve']
                assessment=card()
                matches=[x for x in listing['items'] if x['cve']==marker]
                actual=[x['cve'] for x in assessment['items']]
                elapsed=time.monotonic()-start
                if (listing['indexing']==0 and not counts.get('refreshing') and
                        counts.get('total')==len(expected)==len(matches) and actual==expected):
                    break
                assert elapsed<20,(stage,'missing',set(expected)-set(actual),'extra',set(actual)-set(expected),
                                   'registry',len(matches),'counts',counts,'elapsed',elapsed)
                time.sleep(.25)
            assert snapshot()==frozen
            assert assessment['inventory_at']==device_row['inventory_at']==then
            assert then<assessment['assessed_at']<=int(time.time())
            assert then<counts['assessed_at']<=int(time.time())
            assert counts['status']==assessment['native_status']=='stale' and counts['fetched_at']==then
            assert assessment['central_status']=='ready' and assessment['central_feed']['fresh']
            assert assessment['central_feed']['scope']==scope and assessment['central_feed']['checked_at']>then
            assert counts['review_cves']==assessment['cve_count']==len(expected)
            if expected:
                assert matches[0]['review_devices']==1 and matches[0]['fixable_devices']==0
                detail=call(ap+'/vulnerabilities/'+marker)
                assert [x['device_id'] for x in detail['devices']]==[did]
                assert detail['devices'][0]['inventory_at']==then and not detail['devices'][0]['updates']
                assert call(ap+'/vulnerabilities/'+marker+'/approve',body={})['created']==0
            print(f'PASS: offline Fedora 43 {stage}, missing=0 extra=0 native=stale central=fresh elapsed={elapsed:.3f}s')
            return listing['unique_cves'],listing['affected']
        baseline=verify('at fixed boundary',[])
        first=card()['assessed_at']
        # Reopening an unchanged assessment must not report a new calculation.
        time.sleep(1.1)
        assert card()['assessed_at']==first
        full=call(url)['assessment']
        assert full['inventory_at']==then and full['assessed_at']>then
        # Replacing a file atomically can preserve both its length and mtime.
        publish('1:2-1.fc43',True)
        changed=verify('changed boundary',[marker])
        assert changed==(baseline[0]+1,baseline[1]+1)
        assert card()['assessed_at']>first
        assert next(x for x in call(ap+'/devices')['devices'] if x['id']==did)['cve']['assessed_at']>first
        publish('1:2-1.fc43',True)
        assert verify('reimport',[marker])==changed
        p.terminate()
        p.wait(timeout=10)
        p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
        wait_ready()
        assert verify('restart',[marker])==changed

        # No central source and no native findings is unknown, not zero.
        backup=feed.with_suffix('.offline')
        feed.rename(backup)
        unavailable=card()
        assert unavailable['central_status']=='feed_unavailable' and unavailable['native_status']=='stale'
        assert unavailable['status']=='feed_unavailable'
        assert unavailable['inventory_at']==then and unavailable['assessed_at'] is None
        assert all(unavailable.get(k) is None for k in ('cve_count','total','critical','high'))
        # A known native advisory must survive the very same outage.
        known=call(central+'/view/vulnerabilities')['assessment']
        assert known['central_status']=='feed_unavailable' and known['cve_count']==1
        assert [x['cve'] for x in known['items']]==[a['cve']]
        for _ in range(80):
            counts=next(x for x in call(ap+'/devices')['devices'] if x['id']==did)['cve']
            if counts['status']=='feed_unavailable' and not counts.get('refreshing'):break
            time.sleep(.25)
        else:raise AssertionError(counts)
        assert counts['total'] is None and counts['fetched_at']==then and counts['assessed_at'] is None
        assert snapshot()==frozen
        print('PASS: offline Fedora 43 unavailable feed, unknown totals, native evidence preserved')
        backup.rename(feed)
        assert verify('restore',[marker])==changed
        publish('1:1-1.fc43',True)
        assert verify('corrected boundary',[])==baseline
        # An identical payload can have a different receipt time. The
        # response must carry the device row's timestamp even on a cache hit.
        other,_,other_url=device('Fedora 43 second copy',offline)
        with sqlite3.connect(env['ISEC_DB']) as db:
            db.execute("UPDATE devices SET inventory_at=? WHERE id=?",(then+600,other['device_id']))
        assert call(other_url+'/view/vulnerabilities')['assessment']['inventory_at']==then+600
        assert card()['inventory_at']==then
        assert snapshot()==frozen
        print('PASS: independent inventory and assessment timestamps across refresh, outage and cache reuse')
        with sqlite3.connect(env['ISEC_DB']) as db:
            assert not db.execute("SELECT 1 FROM patch_assignments WHERE device_id=?",(did,)).fetchone()
        # Two published Fedora 43 updates. Only the fixture is changed,
        # never the stored device snapshots. See docs/fedora-43-reference.md.
        old='2:1.6.50-2.fc43'
        first_fix='2:1.6.51-1.fc43'
        second_fix='2:1.6.53-1.fc43'
        dec02={'CVE-2025-64506','CVE-2025-64720','CVE-2025-65018'}
        dec14={'CVE-2025-66293'}
        cases={}
        for evr in (old,first_fix,second_fix):
            inventory=dict(offline,packages=[dict(pkg('libpng.x86_64',evr),source_package='libpng')])
            registration,_,route=device('Reference '+evr,inventory)
            cases[evr]=(registration['device_id'],route)
        with sqlite3.connect(env['ISEC_DB']) as db:
            db.executemany('UPDATE devices SET last_seen=?,inventory_at=? WHERE id=?',
                           [(then,then,d) for d,_ in cases.values()])
        def observations():
            with sqlite3.connect(env['ISEC_DB']) as db:
                return [db.execute('SELECT last_seen,inventory_at,inventory_revision,inventory_json FROM devices WHERE id=?',
                                   (d,)).fetchone() for d,_ in cases.values()]
        original=observations()
        def check_reference(stage,expected):
            started=time.monotonic()
            pairs={(cases[evr][0],cid) for evr,ids in expected.items() for cid in ids}
            while True:
                rows=call(ap+'/vulnerabilities')
                if not rows['indexing']:break
                assert time.monotonic()-started<20,stage
                time.sleep(.25)
            observed=set()
            for evr,(d,route) in cases.items():
                result=call(route+'/view/vulnerabilities')['assessment']
                assert result['central_status']=='ready' and result['native_status']=='stale'
                assert result['cve_count']==len(result['items'])
                for entry in result['items']:
                    assert entry['state']=='reported_needs_review'
                    assert entry['fixed_source_version']==(first_fix if entry['cve'] in dec02 else second_fix)
                    observed.add((d,entry['cve']))
            missing=pairs-observed
            extra=observed-pairs
            print(f'Fedora 43 {stage}: matches={len(pairs & observed)} missing={len(missing)} extra={len(extra)} elapsed={time.monotonic()-started:.3f}s')
            assert not missing and not extra,(stage,missing,extra)
            wanted={cid for _,cid in pairs}
            registry={r['cve'] for r in rows['items']} & (dec02|dec14)
            assert registry==wanted,(stage,registry,wanted)
            for cid in wanted:
                detail=call(ap+'/vulnerabilities/'+cid)
                assert detail['fixable_devices']==0
                assert {x['device_id'] for x in detail['devices']}=={d for d,c in pairs if c==cid}
                assert call(ap+'/vulnerabilities/'+cid+'/approve',body={})['created']==0
            assert observations()==original
        def add_update(ids,evr):
            with sqlite3.connect(feed) as db:
                db.executemany('INSERT INTO entries VALUES(?,?,?,?,?,?)',
                               [(scope,'libpng.x86_64',cid,evr,'unknown','updates') for cid in ids])
                db.execute('UPDATE scopes SET records=records+?, checked_at=? WHERE scope=?',
                           (len(ids),int(time.time()),scope))
            db.close()
        add_update(dec02,first_fix)
        check_reference('2025-12-02',{old:dec02,first_fix:set(),second_fix:set()})
        add_update(dec14,second_fix)
        check_reference('2025-12-14',{old:dec02|dec14,first_fix:dec14,second_fix:set()})
        with sqlite3.connect(env['ISEC_DB']) as db:
            for d,_ in cases.values():
                assert not db.execute('SELECT 1 FROM patch_assignments WHERE device_id=?',(d,)).fetchone()
    finally:
        p.terminate();p.wait(timeout=10)
