#!/usr/bin/env python3
"""Offline end-to-end enrichment, risk filters, cache validation, and policy isolation."""
import csv, datetime, gzip, hashlib, io, json, os, socket, sqlite3, subprocess, tarfile, tempfile, time, zipfile
from pathlib import Path
import urllib.request, urllib.error
ADMIN='a'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}'
with tempfile.TemporaryDirectory() as work:
    root=Path(work);dbpath=root/'test.db';riskpath=root/'test.db.risk.sqlite';archive=root/'fixture.tar.xz'
    env=dict(os.environ,ISEC_EXPLOIT_EPSS_THRESHOLD='0.20',ISEC_ADMIN_TOKEN=ADMIN,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(dbpath))
    def run(*args,ok=True):
        p=subprocess.run(['target/debug/isec-server',*map(str,args)],env=env,capture_output=True,text=True,timeout=30)
        assert (p.returncode==0)==ok,(args,p.stdout,p.stderr)
    ids=[f'CVE-2025-{n}' for n in range(1001,1006)]
    names=['git','libdemo','libhello','libmeh','libunknown']
    levels=['low','medium','low','high','negligible']
    today=datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    with tarfile.open(archive,'w:xz') as tar:
        for id,name,priority in zip(ids,names,levels):
            record={'id':f'UBUNTU-{id}','severity':[{'type':'Ubuntu','score':priority}],
                    'affected':[{'package':{'ecosystem':'Ubuntu:24.04:LTS','name':name},'versions':['1.0'],'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':'2.0'}]}]}]}
            raw=json.dumps(record).encode();info=tarfile.TarInfo('osv/cve/2025/'+record['id']+'.json');info.size=len(raw);tar.addfile(info,io.BytesIO(raw))
    run('import-osv',archive)
    kev=root/'kev.json';kev.write_text(json.dumps({'dateReleased':today+'T00:00:00Z','count':1,'vulnerabilities':[{'cveID':ids[0],'dateAdded':'2025-01-01','dueDate':'2025-02-01','knownRansomwareCampaignUse':'Known'}]}))
    run('import-risk','kev',kev)
    epss=root/'epss.gz'
    with gzip.open(epss,'wt') as f:f.write(f'#model_version:v2025.03.14,score_date:{today}T12:00:21Z\ncve,epss,percentile\n{ids[1]},0.15,0.98\n{ids[2]},0.25,0.99\n')
    run('import-risk','epss',epss)
    def metric(version,score,source='nvd@nist.gov',kind='Primary'):
        return {'source':source,'type':kind,'cvssData':{'version':version,'baseScore':score,'vectorString':'CVSS:'+version+'/AV:N'}}
    records=[{'cve':{'id':i,'lastModified':'2025-05-01T00:00:00.000','vulnStatus':'Analyzed','metrics':m}} for i,m in [
        (ids[0],{'cvssMetricV31':[metric('3.1',3.1)]}),
        (ids[2],{'cvssMetricV40':[metric('4.0',9.5),metric('4.0',9.9,'cna@example.org','Secondary')],'cvssMetricV31':[metric('3.1',8.5)]}),
        (ids[3],{}),(ids[4],{})]]
    records[2]['cve']['references']=[{'url':'https://example.invalid/metadata-only','tags':['Exploit']}]
    raw=json.dumps({'vulnerabilities':records}).encode()
    gz=root/'nvd.gz';gz.write_bytes(gzip.compress(raw))
    meta=root/'nvd.meta'
    def metadata(hash):meta.write_text(f'lastModifiedDate:2025-05-01T00:00:00-04:00\nsize:{len(raw)}\ngzSize:{gz.stat().st_size}\nsha256:{hash}\n')
    metadata(hashlib.sha256(raw).hexdigest());run('import-risk','nvd','2025',gz,meta)
    metadata('0'*64);run('import-risk','nvd','2025',gz,meta,ok=False)
    legacy=root/'legacy.gz';legacy.write_bytes(gzip.compress(f'#model_version:v2025.03.14,score_date:{today}\ncve,epss,percentile\n{ids[1]},0.15,0.98\n{ids[2]},0.25,0.99\n'.encode()))
    run('import-risk','epss',legacy)
    bad=root/'bad.gz';bad.write_bytes(gzip.compress(f'#model_version:x,score_date:{today}\ncve,epss,percentile\n{ids[1]},2.0,0.5\n'.encode()))
    run('import-risk','epss',bad,ok=False)
    kev.write_text(json.dumps({'dateReleased':today+'T00:00:00Z','count':5,'vulnerabilities':[]}));run('import-risk','kev',kev,ok=False)
    # A previous installation can retain the retired BDU tables. Verify
    # that the server ignores them, without destructively migrating the DB.
    with sqlite3.connect(riskpath) as c:
        c.execute("CREATE TABLE bdu_records(id TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT NOT NULL,updated TEXT,record_json TEXT NOT NULL)")
        c.execute("INSERT INTO bdu_records VALUES(?,?,?,?,?)",('BDU:2025-00001','Legacy','Legacy',today,'{}'))
        c.execute("CREATE TABLE bdu_cves(cve TEXT NOT NULL,bdu_id TEXT NOT NULL,PRIMARY KEY(cve,bdu_id))")
        c.execute("INSERT INTO bdu_cves VALUES(?,?)",(ids[0],'BDU:2025-00001'))
    run('import-risk','bdu',root/'retired.zip',ok=False)
    run('sync-risk','bdu',ok=False)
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
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server did not start')
        ap='/api/v1/admin/devices';vp='/api/v1/admin/vulnerabilities';rp='/api/v1/admin/risk-feeds'
        assert call(rp)['nvd_years_loaded']==1
        sp='/api/v1/admin/sources'
        sources={x['id']:x for x in call(sp)['items']}
        assert sources['epss']['metadata']['source_date']==today and sources['epss']['metadata']['records']==2
        assert sources['canonical']['metadata']['rows']==5
        assert sources['nvd:annual']['loaded']==1 and sources['nvd:annual']['interval_hours']==168
        assert sources['epss']['interval_hours']==24
        assert 'bdu' not in sources and len(sources)==10
        assert 'bdu' not in call(rp)['sources']
        call('/api/v1/admin/bdu',status=404)
        call(sp+'/bdu/settings',body={'hours':24},status=404)
        call(sp+'/bdu/refresh',body={},status=404)
        call(sp,None,status=401)
        call(sp+'/epss/settings',None,{'hours':12},status=401)
        call(sp+'/epss/settings',body={'hours':0},status=400)
        call(sp+'/other/settings',body={'hours':24},status=404)
        call(sp+'/epss/refresh',body={},status=409)
        assert call(sp+'/epss/settings',body={'hours':12})['hours']==12
        assert next(x for x in call(sp)['items'] if x['id']=='epss')['interval_hours']==12
        # restart preserves settings, and does not erase existing feed cache.
        p.terminate();p.wait(timeout=10)
        p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server did not restart')
        assert next(x for x in call(sp)['items'] if x['id']=='epss')['interval_hours']==12

        call(rp,None,status=401);call(rp,body={},status=409)
        reg=call(ap,body={'label':'Risk Linux','platform':'linux'});id=reg['device_id'];key=reg['token'];agent='/api/v1/agent/'+id
        call(rp,key,status=401)
        empty=call('/api/v1/admin/dashboard')
        assert empty['summary']['approved_devices']==1 and empty['summary']['evaluated_devices']==0,empty
        assert empty['summary']['confirmed_pairs'] is None and empty['applications'] is None,empty
        snap={'protocol':1,'agent_version':'0.5.0','platform':'linux','hostname':'Risk Linux','os_version':'Ubuntu 24.04','arch':'x86_64','distro_id':'ubuntu','distro_version':'24.04','native_apt':True,
              'packages':[{'source':'apt','name':n+':amd64','version':'1.0','source_package':n,'source_version':'1.0'} for n in names],
              'available':[{'source':'apt','name':n+':amd64','target':'2.0'} for n in names],
              'sources':[{'source':'apt','state':'ok','detail':'verified'},{'source':'apt_updates','state':'ok','detail':'fresh'}],
              'reboot_required':False}
        call(agent+'/inventory',key,snap)
        route=ap+'/'+id
        role=call(route)['device']['classification']
        call(route+'/role',body={'role':'workstation','environment':'test','revision':role['revision']})
        for _ in range(100):
            a=call(vp)
            if a['total']==5:break
            time.sleep(.15)
        else:raise AssertionError(a)
        dashboard='/api/v1/admin/dashboard'
        call(dashboard,None,status=401);call(dashboard,key,status=401)
        events=dashboard+'/events'
        call(events,None,status=401);call(events,key,status=401)
        call(events+'?limit=101',status=400);call(events+'?category=invalid',status=400);call(events+'?before=0',status=400)
        page=call(events+'?category=device&limit=1')
        assert len(page['events'])==1 and page['next_before'] is not None,page
        older=call(events+'?category=device&limit=1&before='+str(page['next_before']))
        assert older['events'][0]['id']<page['events'][0]['id'],older
        assert not call(events+'?category=risk')['events'] # first assessment is baseline
        board=call(dashboard)
        assert board['summary']=={'approved_devices':1,'evaluated_devices':1,'partial_devices':0,'affected_devices':1,'confirmed_pairs':5,'unique_confirmed_cves':5,'review_pairs':0,'severity_pairs':{'critical':0,'high':1,'medium':1,'low':2,'unknown':1},'incomplete_devices':0},board
        assert call(dashboard+'?role=workstation&platform=linux&environment=test&group=none')['summary']==board['summary']
        for query in ['role=server','platform=macos','environment=prod']:
            excluded=call(dashboard+'?'+query)
            assert excluded['summary']['approved_devices']==0 and excluded['summary']['confirmed_pairs'] is None and not excluded['devices'],excluded
        for query in ['role=bogus','platform=windows','group=bogus','unexpected=1']:
            call(dashboard+'?'+query,status=400)
        apps=board['applications'];assert apps['total_components']==5,apps
        assert all(x['confirmed_pairs']==1 and x['confirmed_devices']==1 and x['review_pairs']==0 for x in apps['items']),apps
        tile=board['devices'][0]
        assert tile['id']==id and tile['state']=='p1' and tile['counts']['confirmed']==5 and tile['counts']['kev']==1,tile
        assert tile['revision']==call(route)['device']['inventory_revision']
        rows={r['cve']:r for r in a['items']}
        assert a['risk_summary']=={'urgent':2,'kev':1,'cvss_scored':2,'epss_scored':2,'public_exploits':0,'exploit_epss':0},a
        assert 'bdu' not in rows[ids[0]]['risk']
        assert call(vp+'?q=BDU%3A2025-00001')['total']==0
        assert call(vp+'?source=cve')['total']==5
        call(vp+'?source=bdu',status=400)
        assert rows[ids[0]]['risk']['priority']=='p1' and rows[ids[0]]['priority']=='low'
        assert rows[ids[1]]['risk']['priority']=='p2' and rows[ids[1]]['risk']['epss']['score']==.15
        assert rows[ids[2]]['risk']['priority']=='p1' and rows[ids[2]]['risk']['cvss']['score']==9.5
        assert rows[ids[3]]['risk']['priority']=='p2'
        assert rows[ids[4]]['risk']['cvss'] is None and rows[ids[4]]['risk']['cvss_status']=='not_scored'
        assert rows[ids[4]]['risk']['kev'] is False and rows[ids[4]]['risk']['epss'] is None
        assert call(vp+'?kev=true')['items'][0]['cve']==ids[0] and call(vp+'?kev=true')['total']==1
        assert call(vp+'?risk=p1')['total']==2
        assert call(vp+'?min_cvss=9')['total']==1
        assert call(vp+'?min_epss=0.1&sort=epss')['items'][0]['cve']==ids[2]
        call(vp+'?min_cvss=11',status=400);call(vp+'?sort=bad',status=400)
        d=call(vp+'/'+ids[0]);assert d['risk']['kev'] is True and d['fixable_devices']==1
        dev=call(ap+'/'+id+'/view/vulnerabilities')['assessment']
        assert next(x for x in dev['items'] if x['cve']==ids[2])['risk']['cvss']['version']=='4.0'
        assert call(agent+'/patches/pending',key) is None
        # No downloaded catalog: KEV does not imply a public PoC; an NVD tag
        # only supports review. No blanket absence from a missing data source.
        assert rows[ids[0]]['risk']['public_exploit']['status']=='unknown'
        assert rows[ids[3]]['risk']['public_exploit']['status']=='review'
        assert rows[ids[3]]['risk']['public_exploit']['nvd_tagged_references']==1
        edb=root/'catalog.csv'
        def catalog(entries):
            with edb.open('w',newline='') as f:
                w=csv.writer(f)
                w.writerow(['id','file','description','date_published','verified','codes'])
                for i,verified,codes in entries:w.writerow([i,'unused','a quoted, description',today,verified,codes])
                # Simulate full catalog size and links without including unrelated real CVEs.
                if len(entries)==3:
                    for n in range(30000):
                        w.writerow([1000+n,'unused','fixture',today,0,'CVE-2099-'+str(10000+n) if n<1000 else ''])
        catalog([(100,1,ids[1]+';'+ids[2]+';'+ids[2]),(101,0,ids[3]),(102,1,'prefix-'+ids[4]+';'+ids[4]+'0')])
        run('import-risk','exploitdb',edb)
        a=call(vp);rows={r['cve']:r for r in a['items']}
        assert rows[ids[0]]['risk']['public_exploit']['status']=='not_found'
        assert rows[ids[0]]['risk']['priority']=='p1' and rows[ids[0]]['risk']['kev']
        assert rows[ids[1]]['risk']['public_exploit']['status']=='present'
        assert rows[ids[1]]['risk']['priority']=='p2' and rows[ids[1]]['risk']['public_exploit']['combined'] is False
        assert rows[ids[2]]['risk']['public_exploit']['combined'] is True
        assert rows[ids[3]]['risk']['public_exploit']['status']=='review'
        assert rows[ids[4]]['risk']['public_exploit']['status']=='not_found'
        assert call(vp+'?exploit=present')['total']==2
        assert call(vp+'?exploit=review')['total']==1
        assert call(vp+'?exploit_epss=true')['total']==1
        assert call(vp+'?exploit=not_found')['total']==2
        call(vp+'?exploit=bad',status=400)
        assert call(vp+'/'+ids[1])['risk']['public_exploit']['verified_edb_id']==100
        assert next(x for x in call(ap+'/'+id+'/view/vulnerabilities')['assessment']['items'] if x['cve']==ids[1])['risk']['public_exploit']['status']=='present'
        assert next(x for x in call(sp)['items'] if x['id']=='exploitdb')['metadata']['records']==30003
        # Duplicate IDs, malformed marker and incomplete data cannot erase the last-good snapshot.
        catalog([(100,1,ids[1]),(100,0,ids[4])]);run('import-risk','exploitdb',edb,ok=False)
        catalog([(100,'bad',ids[1])]);run('import-risk','exploitdb',edb,ok=False)
        catalog([(100,1,ids[1])]);run('import-risk','exploitdb',edb,ok=False)
        assert call(vp+'?exploit=present')['total']==2
        # Real catalog may repeat identifiers. Conflicting rows never imply a verified match.
        catalog([(100,1,ids[1]),(100,1,ids[4]),(101,1,ids[2])])
        run('import-risk','exploitdb',edb)
        a=call(vp);rows={r['cve']:r for r in a['items']}
        assert rows[ids[1]]['risk']['public_exploit']['status']=='review'
        assert rows[ids[4]]['risk']['public_exploit']['status']=='review'
        assert rows[ids[2]]['risk']['public_exploit']['status']=='present'
        catalog([(100,1,ids[1]+';'+ids[2]),(100,1,ids[2]+';'+ids[1]),(101,0,ids[3])])
        run('import-risk','exploitdb',edb)
        assert call(vp+'?exploit=present')['total']==2
        assert call(vp+'?exploit=not_found')['total']==2
        # Configurable threshold, still only an analytical recommendation.
        p.terminate();p.wait(timeout=10)
        env['ISEC_EXPLOIT_EPSS_THRESHOLD']='0.10'
        p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server did not restart')
        for _ in range(100):
            a=call(vp)
            if a['total']==5:break
            time.sleep(.15)
        assert a['total']==5,a
        assert call(vp+'?exploit_epss=true')['total']==2
        assert call(vp+'/'+ids[1])['risk']['reason']=='exploit_and_epss'
        assert call(vp+'/'+ids[1])['risk']['priority']=='p1'
        assert call(agent+'/patches/pending',key) is None
        # Risk enrichment must not change vendor-level automatic policy selection.
        pp='/api/v1/admin/policies';rules=call(pp)['default_rules']
        group=call(pp,body={'id':None,'revision':None,'name':'Risk advisory','enabled':False,'rules':rules,'exclusions':[],'device_ids':[id]})
        assert call(pp+'/'+group['id']+'/run',body={})['devices'][0]['result']['candidates']==1
        # Expired snapshots remain available, but stale EPSS does not promote.
        with sqlite3.connect(riskpath) as c:
            c.execute("UPDATE risk_meta SET checked_at=0 WHERE source IN ('kev','epss','exploitdb')")
        old=call(vp);rows={r['cve']:r for r in old['items']}
        assert rows[ids[0]]['risk']['kev'] is True and rows[ids[0]]['risk']['kev_status']=='stale'
        assert rows[ids[1]]['risk']['kev'] is None and rows[ids[1]]['risk']['epss_status']=='stale' and rows[ids[1]]['risk']['priority']=='p2' and rows[ids[1]]['risk']['reason']=='public_exploit'
        assert call(vp+'?min_epss=0.1')['total']==0
        assert call(vp+'?exploit_epss=true')['total']==0
        assert rows[ids[4]]['risk']['public_exploit']['status']=='unknown'
        assert rows[ids[1]]['risk']['public_exploit']['status']=='present' and not rows[ids[1]]['risk']['public_exploit']['edb_fresh']
        # Old BDU data remain intact for rollback, but are never queried.
        with sqlite3.connect(riskpath) as c:
            assert c.execute("SELECT id FROM bdu_records").fetchall()==[('BDU:2025-00001',)]
        assert call(vp)['unique_cves']==5
        assert call(vp+'/'+ids[0])['fixable_devices']==1
        print('PASS: retired BDU source absent, old database preserved, existing CVE and policy behavior unchanged')
        print('PASS: offline CVSS/KEV/EPSS/public exploit, exact catalog joins, configurable combined prioritization, advisory priority, last-good cache, filters, device view, vendor-only policy, stale values and auth')
    finally:
        p.terminate();p.wait(timeout=10)
