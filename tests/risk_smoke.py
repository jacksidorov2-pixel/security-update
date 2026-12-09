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
    def run(*args,ok=True,error=None):
        p=subprocess.run(['target/debug/isec-server',*map(str,args)],env=env,capture_output=True,text=True,timeout=30)
        assert (p.returncode==0)==ok,(args,p.stdout,p.stderr)
        if error is not None:
            assert error in p.stderr,(args,p.stdout,p.stderr)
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
    bdu=root/'bdu.zip'
    def make_bdu(count=10000,declared=None,duplicate=False,independent=False):
        with zipfile.ZipFile(bdu,'w',zipfile.ZIP_DEFLATED) as z:
            records=[]
            for n in range(1,count+1):
                bid=f'BDU:2025-{1 if duplicate else n:05d}'
                if n>10:
                    # Keep the real import floor without repeating enrichment
                    # fields on padding rows that never match test inventory.
                    records.append(f'<vul><identifier>{bid}</identifier><name>Test {n}</name></vul>')
                    continue
                links=f'<identifier type="CVE">{ids[0]}</identifier><identifier type="other">{ids[1]}</identifier>' if n==1 else ''
                sw='<name>Demo</name><vendor>Example</vendor><version>1.0</version>'
                if independent and 1<=n<=10:
                    rule={1:'1.0',2:'до 2.0',3:'до 1.0',4:'2.0',5:'1.x',6:'1.0',7:'1.0',8:'1.0',9:'1.0',10:'1.0'}[n]
                    target='windows' if n==6 else 'macos' if n==7 else '*'
                    part='h' if n==8 else 'a'
                    cpever='2.0' if n==9 else '*'
                    sw=f'<name>Git</name><vendor>Git SCM</vendor><version>{rule}</version><bducpe>bducpe:1.0:{part}:git-scm:git:{cpever}:*:*:*:*:{target}:*:*</bducpe>'
                    if n==10:links='<identifier type="CVE">invalid</identifier>'
                records.append(f'<vul><identifier>{bid}</identifier><name>Test {n}</name><description>Text &amp; metadata</description><last_upd_date>01.05.2025</last_upd_date><vulnerable_software><soft>{sw}</soft></vulnerable_software><cvss3><vector score="9.8">CVSS:3.1/AV:N</vector></cvss3><exploit_status>Существует</exploit_status><identifiers>{links}</identifiers></vul>')
            z.writestr('export/','')
            z.writestr('export/vulxml.xml',f'<vulnerabilities count="{declared if declared is not None else count}">'+''.join(records)+'</vulnerabilities>')
    make_bdu();run('import-risk','bdu',bdu)
    run('import-risk','bdu',bdu)
    def bdu_snapshot():
        with sqlite3.connect(riskpath) as c:
            return (c.execute("SELECT * FROM risk_meta WHERE source='bdu'").fetchone(),
                    c.execute("SELECT * FROM bdu_app_meta WHERE id=1").fetchone())
    before=bdu_snapshot()
    make_bdu(declared=10001);run('import-risk','bdu',bdu,ok=False,error='truncated/incomplete BDU XML')
    assert bdu_snapshot()==before
    make_bdu(duplicate=True);run('import-risk','bdu',bdu,ok=False)
    make_bdu(count=100);run('import-risk','bdu',bdu,ok=False)
    with sqlite3.connect(riskpath) as c:
        assert c.execute("SELECT count(*) FROM bdu_records").fetchone()[0]==10000
        assert c.execute("SELECT cve,bdu_id FROM bdu_cves").fetchall()==[(ids[0],'BDU:2025-00001')]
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
        assert sources['bdu']['metadata']['records']==10000 and sources['bdu']['tls_unverified']
        bp='/api/v1/admin/bdu'
        assert call(bp)['total']==10000
        assert call(bp+'?q='+ids[0])['items'][0]['id']=='BDU:2025-00001'
        assert call(bp+'/BDU:2025-00001')['description']=='Text & metadata'
        assert call(bp+'/BDU:2025-00002')['identifiers']['identifier']==[]
        call(bp,None,status=401)
        call(bp+'/BDU:2025-00001',None,status=401)
        call(bp+'/BDU:2025-99999',status=404)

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
        snap={'protocol':1,'agent_version':'0.5.0','platform':'linux','hostname':'Risk Linux','os_version':'Ubuntu 24.04','arch':'x86_64','distro_id':'ubuntu','distro_version':'24.04','native_apt':True,
              'packages':[{'source':'apt','name':n+':amd64','version':'1.0','source_package':n,'source_version':'1.0'} for n in names],
              'available':[{'source':'apt','name':n+':amd64','target':'2.0'} for n in names],
              'sources':[{'source':'apt','state':'ok','detail':'verified'},{'source':'apt_updates','state':'ok','detail':'fresh'}],
              'reboot_required':False}
        call(agent+'/inventory',key,snap)
        for _ in range(100):
            a=call(vp)
            if a['total']==5:break
            time.sleep(.15)
        else:raise AssertionError(a)
        rows={r['cve']:r for r in a['items']}
        assert a['risk_summary']=={'urgent':2,'kev':1,'cvss_scored':2,'epss_scored':2,'public_exploits':0,'exploit_epss':0},a
        assert rows[ids[0]]['risk']['bdu']['links'][0]['id']=='BDU:2025-00001'
        assert rows[ids[1]]['risk']['bdu']['links']==[]
        assert call(vp+'?q=BDU%3A2025-00001')['total']==1
        assert call(vp+'?q=BDU%3A2025-00002')['total']==0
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
        # Index a newer archive; all existing CVEs and native fixes survive.
        make_bdu(independent=True);run('import-risk','bdu',bdu)
        bid='BDU:2025-00002'
        for _ in range(100):
            a=call(vp)
            if a['unique_bdu']==1 and a['total']==6:break
            time.sleep(.15)
        else:raise AssertionError(a)
        assert a['unique_cves']==5 and a['unique_vulnerabilities']==6
        assert call(vp+'?source=bdu')['total']==2
        assert call(vp+'?source=bdu_only')['total']==1
        assert call(vp+'?source=cve')['total']==5
        call(vp+'?source=other',status=400)
        d=call(vp+'/'+bid)
        assert d['review_devices']==1 and d['fixable_devices']==0
        assert call(vp+'/'+bid+'/approve',body={})['created']==0
        assert d['risk']['bdu']['links'][0]['id']==bid
        assert d['risk']['public_exploit']['status']=='unknown' and d['risk']['kev'] is None
        a=call(ap+'/'+id+'/view/vulnerabilities')['assessment']
        assert a['status']=='ok' and a['cve_count']==5 and a['bdu_count']==1 and a['vulnerability_count']==6
        f=next(x for x in a['items'] if x['cve']==bid)
        assert f['evidence']=='bdu_applicability_review' and f['bdu_version_rule']=='до 2.0'
        assert call(vp+'/'+ids[0])['fixable_devices']==1
        # The existing vendor policy must stay unchanged.
        assert call(pp+'/'+group['id']+'/run',body={})['devices'][0]['result']['candidates']==1
        assert call(agent+'/patches/pending',key) is None
        # Simulate upgrading from the 0.8.17 on-disk catalog with sync disabled.
        p.terminate();p.wait(timeout=10)
        with sqlite3.connect(riskpath) as c:
            c.execute("DROP TABLE bdu_app_meta")
            c.execute("DROP TABLE bdu_app_index")
        p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
        for _ in range(100):
            try:
                a=call(vp)
                if a['unique_bdu']==1:break
            except OSError:pass
            time.sleep(.15)
        else:raise AssertionError('local BDU index migration failed')
        with sqlite3.connect(riskpath) as c:
            assert c.execute("SELECT revision FROM bdu_app_meta").fetchone()==(1,)
            assert c.execute("SELECT count(*) FROM bdu_records").fetchone()==(10000,)
        # Identical archive doesn't invalidate the fleet; bad archive keeps it.
        run('import-risk','bdu',bdu)
        with sqlite3.connect(riskpath) as c:
            assert c.execute("SELECT revision FROM bdu_app_meta").fetchone()==(1,)
        before=bdu_snapshot()
        make_bdu(declared=10001);run('import-risk','bdu',bdu,ok=False,error='truncated/incomplete BDU XML')
        assert bdu_snapshot()==before
        assert call(vp+'?source=bdu_only')['total']==1
        # A replacement archive removing the candidate invalidates old results.
        make_bdu();run('import-risk','bdu',bdu)
        for _ in range(100):
            a=call(vp)
            if a['unique_bdu']==0:break
            time.sleep(.15)
        else:raise AssertionError('removed BDU still present')
        print('PASS: independent BDU, version and platform exclusions, deduplication, source filters, local upgrade, last-good cache, vendor policy isolation')
        print('PASS: offline CVSS/KEV/EPSS/public exploit, exact catalog joins, configurable combined prioritization, advisory priority, last-good cache, filters, device view, vendor-only policy, stale values and auth')
    finally:
        p.terminate();p.wait(timeout=10)
