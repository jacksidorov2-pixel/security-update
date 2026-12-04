#!/usr/bin/env python3
"""Server verification: RPM partial scope, exact EVR, distro isolation and safe approval."""
import json, os, socket, subprocess, tempfile, time, urllib.error, urllib.request
from pathlib import Path
admin='d'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}';ap='/api/v1/admin'
with tempfile.TemporaryDirectory() as work:
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(Path(work)/'test.db'))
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
        return reg,route,ap+'/devices/'+reg['device_id']
    def pkg(name,version):return dict(source='rpm',name=name,version=version)
    a=dict(cve='CVE-2026-1234',name='demo.x86_64',fixed='1:2-1.fc44',severity='high',repo='updates')
    raw=dict(protocol=1,agent_version='0.7.4',platform='linux',hostname='fedora',os_version='Fedora 44',arch='x86_64',
        distro_id='fedora',distro_version='44',native_rpm=True,
        packages=[pkg('demo.x86_64','1:1-1.fc44'),pkg('demo.i686','1:3-1.fc44'),pkg('kernel-core.x86_64','0:6-1'),pkg('kernel-core.x86_64','0:7-1')],
        available=[dict(source='rpm',name='demo.x86_64',target='1:2-1.fc44')],
        sources=[dict(source=s,state='ok',detail='fixture') for s in ('rpm','rpm_updates','rpm_advisories')],
        rpm_advisory_at=int(time.time()),rpm_advisories=[a,dict(a,cve='CVE-2026-1235',repo='third-party'),
            dict(a,cve='CVE-2026-1236',name='demo.i686'),dict(a,cve='CVE-2026-1237',name='kernel-core.x86_64',fixed='0:8-1')],reboot_required=None)
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server not started')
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
        print('PASS: RPM partial CVE assessment, exact EVR and architecture, no cross-distro or untrusted fix approval')
    finally:
        p.terminate();p.wait(timeout=10)
