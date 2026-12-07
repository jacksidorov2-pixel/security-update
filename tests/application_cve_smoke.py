#!/usr/bin/env python3
"""Offline real API: supplementary CVEs, platform scope, full device list and no patch authorization."""
import gzip,hashlib,json,os,socket,subprocess,tempfile,time,urllib.request
from pathlib import Path
admin='a'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}';ap='/api/v1/admin'
with tempfile.TemporaryDirectory() as work:
    root=Path(work)
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(root/'test.db'))
    def record(n,vendor,product,target='*',end='121',operator='OR',status='Analyzed'):
        m={'vulnerable':True,'criteria':f'cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:{target}:*:*','versionEndExcluding':end}
        return {'cve':{'id':f'CVE-2025-{n}','lastModified':'2025-11-18T00:00:00.000','vulnStatus':status,'configurations':[{'operator':operator,'nodes':[{'operator':'OR','cpeMatch':[m]}]}]}}
    records=[record(n,'google','chrome','macos') for n in range(10000,12005)]
    records.extend([record(13001,'mozilla','firefox','linux'),record(13002,'google','chrome','linux'),record(13003,'google','chrome','macos','120'),record(13004,'google','chrome','macos',operator='AND'),record(13005,'google','chrome','macos',status='Rejected')])
    raw=json.dumps({'vulnerabilities':records}).encode()
    gz=root/'nvd.gz';gz.write_bytes(gzip.compress(raw))
    meta=root/'nvd.meta';meta.write_text(f'lastModifiedDate:2025-11-18T00:00:00-04:00\nsize:{len(raw)}\ngzSize:{gz.stat().st_size}\nsha256:{hashlib.sha256(raw).hexdigest()}\n')
    subprocess.run(['target/debug/isec-server','import-risk','nvd','2025',str(gz),str(meta)],env=env,check=True,timeout=60)
    p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
    def call(path,token=admin,body=None):
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=20) as res:return json.loads(res.read())
    def device(inv):
        reg=call(ap+'/devices',body={'label':inv['hostname'],'platform':inv['platform']})
        agent='/api/v1/agent/'+reg['device_id']
        call(agent+'/inventory',reg['token'],inv)
        return ap+'/devices/'+reg['device_id'],agent,reg['token']
    def pkg(source,name,version,**kw):return dict(source=source,name=name,version=version,**kw)
    def app(name,bundle,version,build,signer):
        return dict(name=name,scope='global',relative_path=name+'.app',bundle_id=bundle,short_version=version,build_version=build,signature='signed_metadata',team_id='AB12345678',signer=signer,origin='unattributed',store_receipt=False,store_id=None,homebrew_receipt=None,store_catalog=None)
    def sources(*names):return [dict(source=n,state='ok',detail='fixture') for n in names]
    try:
        for _ in range(100):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server not started')
        chrome=app('Google Chrome','com.google.Chrome','120.0.1','120.0.1','Google LLC')
        kes=app('Kaspersky Endpoint Security','com.kaspersky.kes','12.2.0','694','Kaspersky')
        mac,ma,mt=device(dict(protocol=1,agent_version='0.8.12',platform='macos',hostname='MAC-APP-CVE',os_version='14.7.2',arch='aarch64',packages=[pkg('apple','macOS','14.7.2@23H311'),pkg('app_bundle',chrome['name'],'120.0.1'),pkg('app_bundle',kes['name'],'12.2.0')],mac_apps=[chrome,kes],available=[],sources=sources('apple','apple_updates','apple_native','app_bundle'),reboot_required=None))
        fed,fa,ft=device(dict(protocol=1,agent_version='0.8.12',platform='linux',hostname='FEDORA-APP-CVE',os_version='Fedora 44',arch='x86_64',distro_id='fedora',distro_version='44',packages=[pkg('rpm','firefox.x86_64','0:120.0.1-1.fc44',source_package='firefox'),pkg('rpm','kesl.x86_64','0:12.4.0-1225')],available=[],sources=sources('rpm','rpm_updates'),reboot_required=False))
        m=call(mac+'/view/vulnerabilities')['assessment'];f=call(fed+'/view/vulnerabilities')['assessment']
        expected={f'CVE-2025-{n}' for n in range(10000,12005)}|{'CVE-2025-64984'}
        assert {x['cve'] for x in m['items']}==expected,(len(m['items']),m['supplemental'])
        assert {x['cve'] for x in f['items']}=={'CVE-2025-13001','CVE-2025-64984'},f
        assert m['cve_count']==2006 and not m['truncated'] and m['supplemental']['nvd_matches']==2005
        assert all(x['state']=='reported_needs_review' for x in m['items']+f['items'])
        route=ap+'/vulnerabilities/CVE-2025-64984'
        for _ in range(100):
            d=call(route)
            if d['device_count']==2:break
            time.sleep(.15)
        else:raise AssertionError(d)
        assert d['review_devices']==2 and d['fixable_devices']==0,d
        assert call(route+'/approve',body={})['created']==0
        assert call(ma+'/patches/pending',mt) is None
        assert call(fa+'/patches/pending',ft) is None
        print('PASS: Mac and Fedora supplemental index, Kaspersky review, >2000 CVEs, scope and no approval')
    finally:
        p.terminate();p.wait(timeout=10)
