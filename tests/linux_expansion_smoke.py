#!/usr/bin/env python3
"""Real server API: version-gated Linux managers and no speculative CVE matching."""
import json, os, socket, subprocess, tempfile, time, urllib.error, urllib.request
from pathlib import Path
admin='a'*64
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
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server not started')
        rpm={'protocol':1,'agent_version':'0.7.0','platform':'linux','hostname':'Fedora','os_version':'Fedora 43','arch':'x86_64','distro_id':'fedora','distro_version':'43','native_rpm':True,
          'packages':[{'source':'rpm','name':n,'version':v} for n,v in [('demo.x86_64','0:1-1'),('kernel-core.x86_64','0:6-1'),('demo2.noarch','0:2-1'),('demo2.noarch','0:1-1'),('downgrade.noarch','0:9-1')]]+[
            {'source':'flatpak_user','name':'flathub:app/org.example.App/x86_64/stable','version':'a'*64}],
          'available':[{'source':'rpm','name':n,'target':v} for n,v in [('demo.x86_64','0:2-1'),('kernel-core.x86_64','0:7-1'),('demo2.noarch','0:3-1'),('downgrade.noarch','0:8-1')]]+[
            {'source':'flatpak_user','name':'flathub:app/org.example.App/x86_64/stable','target':'b'*64}],
          'sources':[{'source':n,'state':state,'detail':'fixture'} for n,state in [('rpm','ok'),('rpm_updates','ok'),('flatpak_user','ok'),('flatpak_user_updates','cached')]],'reboot_required':None}
        reg,agent,dev=device('Fedora native',rpm)
        assert call(dev+'/view/vulnerabilities')['assessment']['status']=='unsupported'
        plan=call(dev+'/view/updates')['eligible_updates']
        assert len(plan)==1 and plan[0]['name']=='demo.x86_64' and plan[0]['source']=='rpm',plan
        r=call(dev+'/patches/all',body={});assert r['packages']==1
        pending=call(agent+'/patches/pending',reg['token']);assert pending['plan']['updates']==plan
        call(agent+'/patches/'+pending['id']+'/claim',reg['token'],{'plan':pending['plan'],'consent':False,'network_confirmed':True},status=400)
        lease=call(agent+'/patches/'+pending['id']+'/claim',reg['token'],{'plan':pending['plan'],'consent':True,'network_confirmed':True})
        report={'nonce':lease['nonce'],'exit_code':0,'message':'DNF5 replay completed','inventory_verified':True,'reboot_required':None,'packages':[{'source':'rpm','name':'demo.x86_64','before':'0:1-1','target':'0:2-1','after':'0:2-1'}]}
        assert call(agent+'/patches/'+pending['id']+'/report',reg['token'],report)['status']=='succeeded'
        for label,inv in [('Old agent',dict(rpm,agent_version='0.6.0')),('DNF4 only',dict(rpm,native_rpm=False)),('Unknown distro',dict(rpm,distro_id='other'))]:
            _,_,d=device(label,inv);assert call(d+'/view/updates')['eligible_updates']==[];call(d+'/patches/all',body={},status=409)
        deb=dict(rpm,hostname='Debian',os_version='Debian 13',distro_id='debian',distro_version='13',native_rpm=False,native_apt=True,
            packages=[{'source':'apt','name':'git:amd64','version':'1.0','source_package':'git','source_version':'1.0'}],available=[{'source':'apt','name':'git:amd64','target':'2.0'}],
            sources=[{'source':'apt','state':'ok','detail':'fixture'},{'source':'apt_updates','state':'cached','detail':'fixture'}])
        _,_,d=device('Debian',deb)
        assert call(d+'/view/updates')['eligible_updates'][0]['name']=='git:amd64'
        assert call(d+'/view/vulnerabilities')['assessment']['status']=='unsupported'
        assert call(d+'/patches/all',body={})['packages']==1
        print('PASS: RPM and Debian exact approvals, version gate, DNF4/Flatpak read-only, no false vendor CVEs, consent, reports')
    finally:p.terminate();p.wait(timeout=10)
