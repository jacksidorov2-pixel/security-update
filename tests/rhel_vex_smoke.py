"""Atomic VEX snapshot import, exact product/component scope, API/fleet isolation."""
import datetime,io,json,os,socket,sqlite3,subprocess,tarfile,tempfile,time,urllib.error,urllib.request
from pathlib import Path
admin='a'*64
binary=str(Path('target/debug/isec-server').resolve())
def record(cve,component='demo',arch='src',state='known_affected',major='9',cpe=None,other_state=None):
    p='rhel-'+major;cid=component+'-'+arch;rel=p+':'+cid
    return {'document':{'category':'csaf_vex','csaf_version':'2.0','publisher':{'name':'Red Hat Product Security','namespace':'https://www.redhat.com'},'tracking':{'id':cve},'aggregate_severity':{'text':'Important'}},'product_tree':{'branches':[{'category':'vendor','name':'Red Hat','branches':[{'category':'product_name','product':{'product_id':p,'product_identification_helper':{'cpe':cpe or 'cpe:/o:redhat:enterprise_linux:'+major}}},{'category':'product_version','product':{'product_id':cid,'product_identification_helper':{'purl':'pkg:rpm/redhat/'+component+'?arch='+arch}}}]}],'relationships':[{'category':'default_component_of','product_reference':cid,'relates_to_product_reference':p,'full_product_name':{'product_id':rel}}]},'vulnerabilities':[{'cve':cve,'product_status':{state:[rel],**({other_state:[rel]} if other_state else {})}}]}
def archive(work,records):
    p=Path(work)/'fixture.tar';z=Path(work)/'fixture.tar.zst'
    with tarfile.open(p,'w') as t:
        for item in records:
            name,r=item if isinstance(item,tuple) else (item['document']['tracking']['id'].lower()+'.json',item)
            raw=json.dumps(r).encode();i=tarfile.TarInfo(name);i.size=len(raw);t.addfile(i,io.BytesIO(raw))
    subprocess.run(['zstd','-q','-f',str(p),'-o',str(z)],check=True);return z
with tempfile.TemporaryDirectory() as work:
    db=Path(work)/'isec.db';env=dict(os.environ,ISEC_DB=str(db),ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_ADMIN_TOKEN=admin)
    feed=archive(work,[record('CVE-2026-10001'),record('CVE-2026-10002','demo-libs','x86_64','under_investigation'),record('CVE-2026-10003',major='8'),record('CVE-2026-10004',state='known_not_affected'),record('CVE-2026-10005',cpe='cpe:/o:redhat:rhel_eus:9.4'),record('CVE-2026-10006',other_state='known_not_affected'),record('CVE-2026-10007','demo-libs','aarch64'),record('CVE-2026-10008','third-party'),record('CVE-2026-10009','demo-libs','x86_64')])
    date=datetime.datetime.now(datetime.timezone.utc).date();name=f'csaf_vex_{date}.tar.zst'
    cmd=[binary,'import-rhel-vex',str(feed),name];subprocess.run(cmd,env=env,check=True)
    cache=Path(str(db)+'.rhel-vex.sqlite');before=cache.read_bytes()
    # Reproduce the reported archive failure with a valid document beyond
    # the previous 32 MiB cap; large unused metadata must not become a DOM.
    large_dir=Path(work)/'large';large_dir.mkdir()
    large_env=dict(env,ISEC_DB=str(large_dir/'large.db'))
    large=record('CVE-2026-10010')
    large['document']['notes']=[{'category':'description','text':'x'*(33*1024*1024)}]
    giant=archive(large_dir,[large]);del large
    subprocess.run([binary,'import-rhel-vex',str(giant),name],env=large_env,check=True)
    with sqlite3.connect(str(large_dir/'large.db')+'.rhel-vex.sqlite') as c:
        assert c.execute('SELECT rows,documents FROM metadata').fetchone()==(1,1)
    # Strict rejection of duplicates and filename/tracking mismatch, even
    # when the document would produce zero relevant RHEL findings.
    for records,expected in [
        ([record('CVE-2026-10001'),record('CVE-2026-10001')],'duplicate VEX archive record: CVE-2026-10001'),
        ([('cve-2026-10011.json',record('CVE-2026-10012',state='known_not_affected'))],'VEX filename/CVE mismatch'),
        ([('cve-invalid.json',record('CVE-2026-10001'))],'invalid VEX archive filename'),
    ]:
        archive(work,records)
        result=subprocess.run(cmd,env=env,capture_output=True,text=True)
        assert result.returncode!=0 and expected in result.stderr+result.stdout,result
        assert cache.read_bytes()==before

    with sqlite3.connect(cache) as c:
        assert c.execute('SELECT rows,documents FROM metadata').fetchone()==(6,9)
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    env['ISEC_LISTEN']=f'127.0.0.1:{port}';p=subprocess.Popen([binary],env=env,stdout=subprocess.DEVNULL)
    base=f'http://127.0.0.1:{port}';ap='/api/v1/admin'
    def call(path,token=admin,body=None,status=200):
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        try:
            with urllib.request.urlopen(req,timeout=10) as r:assert status==r.status;return json.loads(r.read())
        except urllib.error.HTTPError as e:assert e.code==status,(path,e.code,e.read());return None
    def device(label,inv):
        reg=call(ap+'/devices',body={'label':label,'platform':'linux'});route='/api/v1/agent/'+reg['device_id']
        call(route+'/inventory',reg['token'],inv)
        dev=ap+'/devices/'+reg['device_id']
        role=call(dev)['device']['classification']
        call(dev+'/role',body={'role':'workstation','environment':'test','revision':role['revision']})
        return dev
    def assess(d):return call(d+'/view/vulnerabilities')['assessment']
    raw=dict(protocol=1,agent_version='0.7.5',platform='linux',hostname='test-rhel',os_version='Red Hat Enterprise Linux 9',arch='x86_64',distro_id='rhel',distro_version='9.6',native_rpm=True,
     packages=[dict(source='rpm',name='demo-libs.x86_64',version='0:1-1.el9',source_package='demo'),dict(source='rpm',name='third-party.x86_64',version='0:1-1.el9')],available=[dict(source='rpm',name='demo-libs.x86_64',target='0:2-1.el9')],
     sources=[dict(source=s,state='ok',detail='fixture') for s in ('rpm','rpm_updates','rpm_advisories','rpm_vendor_identity')],rpm_advisory_at=int(time.time()),rpm_advisories=[dict(cve='CVE-2026-10009',name='demo-libs.x86_64',fixed='0:2-1.el9',severity='high',repo='rhel-9-for-x86_64-baseos-rpms')],reboot_required=None)
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server not started')
        d=device('RHEL',raw);a=assess(d);assert a['status']=='partial' and a['central_status']=='ready' and a['cve_count']==3 and a['review_cves']==1 and a['investigating_cves']==1,a
        assert {x['cve']:x['state'] for x in a['items']}=={'CVE-2026-10001':'reported_needs_review','CVE-2026-10002':'vendor_investigating','CVE-2026-10009':'repository_advisory'},a
        assert a['items'][0]['vendor']=='rhel'
        d2=device('Old',dict(raw,agent_version='0.7.4'));assert assess(d2)['central_status']=='agent_upgrade_required' and assess(d2)['cve_count']==1
        d3=device('Alma',dict(raw,distro_id='almalinux'));assert assess(d3)['cve_count']==0
        d4=device('Wrong release',dict(raw,distro_version='8.10',rpm_advisories=[]));assert assess(d4)['cve_count']==0
        d8=device('RHEL 8',dict(raw,distro_version='8.10',rpm_advisories=[],packages=[dict(raw['packages'][0],version='0:1-1.el8')]));assert {x['cve'] for x in assess(d8)['items']}=={'CVE-2026-10003'}
        d5=device('No advisories',dict(raw,sources=[s for s in raw['sources'] if s['source']!='rpm_advisories'],rpm_advisories=[]));assert assess(d5)['cve_count']==3
        source=next(x for x in call(ap+'/sources')['items'] if x['id']=='rhel');assert source['interval_hours']==24 and source['metadata']['documents']==9 and source['fresh']
        call(ap+'/sources/rhel/settings',body={'hours':48});assert next(x for x in call(ap+'/sources')['items'] if x['id']=='rhel')['interval_hours']==48
        for _ in range(80):
            listing=call(ap+'/vulnerabilities')
            if any(x['cve']=='CVE-2026-10001' and x['device_count']==2 for x in listing['items']):break
            time.sleep(.25)
        else:raise AssertionError(listing)
        detail=call(ap+'/vulnerabilities/CVE-2026-10001')
        assert detail['review_devices']==2 and detail['fixable_devices']==0 and call(ap+'/vulnerabilities/CVE-2026-10001/approve',body={})['created']==0
        # A stale snapshot cannot be made fresh merely by downloading it again.
        original=archive(work,[record('CVE-2026-10001')]);subprocess.run([binary,'import-rhel-vex',str(original),'csaf_vex_2020-01-01.tar.zst'],env=env,check=True)
        assert assess(d)['central_status']=='stale' and assess(d)['status']=='stale'
        print('PASS: central RHEL VEX product isolation, review-only state, dedup, source settings, atomic rollback, historical snapshot staleness')
    finally:p.terminate();p.wait(timeout=10)
