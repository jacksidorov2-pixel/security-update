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
        dev=ap+'/devices/'+reg['device_id']
        role=call(dev)['device']['classification']
        call(dev+'/role',body={'role':'workstation','environment':'test','revision':role['revision']})
        return reg,route,dev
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
        assert call(dev+'/view/vulnerabilities')['assessment']['status']=='agent_upgrade_required'
        plan=call(dev+'/view/updates')['eligible_updates']
        assert len(plan)==1 and plan[0]['name']=='demo.x86_64' and plan[0]['source']=='rpm',plan
        r=call(dev+'/patches/all',body={});assert r['packages']==1
        pending=call(agent+'/patches/pending',reg['token']);assert pending['plan']['updates']==plan
        call(agent+'/patches/'+pending['id']+'/claim',reg['token'],{'plan':pending['plan'],'consent':False,'network_confirmed':True},status=400)
        lease=call(agent+'/patches/'+pending['id']+'/claim',reg['token'],{'plan':pending['plan'],'consent':True,'network_confirmed':True})
        report={'nonce':lease['nonce'],'exit_code':0,'message':'DNF5 replay completed','inventory_verified':True,'reboot_required':None,'packages':[{'source':'rpm','name':'demo.x86_64','before':'0:1-1','target':'0:2-1','after':'0:2-1'}]}
        assert call(agent+'/patches/'+pending['id']+'/report',reg['token'],report)['status']=='succeeded'
        # Older agent (0.7.0) must never be permitted to add RPM dependencies.
        def request_dependency_extension(reg,agent,dev,inv,expected_status):
            call(dev+'/patches/all',body={})
            pending=call(agent+'/patches/pending',reg['token'])
            endpoint=agent+'/patches/'+pending['id']
            lease=call(endpoint+'/claim',reg['token'],{'plan':pending['plan'],'consent':True,'network_confirmed':True})
            original=lease['plan']['updates']
            dependencies=[{'source':'rpm','name':'newdep.noarch','installed':'','target':'0:1-1'},
                          {'source':'rpm','name':'common.noarch','installed':'0:1-1','target':'0:2-1'}]
            details={'nonce':lease['nonce'],'plan':{'updates':original+dependencies}}
            if expected_status==200:
                altered=dict(details,plan={'updates':[dict(original[0],target='0:3-1')]+dependencies})
                call(endpoint+'/resolve',reg['token'],altered,status=400)
                wrong_source=dict(details,plan={'updates':original+[{'name':'foreign:amd64','installed':'','target':'1.0'}]})
                call(endpoint+'/resolve',reg['token'],wrong_source,status=400)
                call(endpoint+'/propose',reg['token'],details,status=400)
                bad_existing=dict(details,plan={'updates':original+[dict(dependencies[0],name='common.noarch')]})
                call(endpoint+'/resolve',reg['token'],bad_existing,status=409)
            result=call(endpoint+'/resolve',reg['token'],details,status=expected_status)
            if expected_status==200:
                assert result['additional']==2
                report={'nonce':lease['nonce'],'exit_code':0,'message':'DNF4/5 transaction complete','inventory_verified':True,'reboot_required':None,
                   'packages':[{'source':'rpm','name':u['name'],'before':u['installed'],'target':u['target'],'after':u['target']} for u in details['plan']['updates']]}
                assert call(endpoint+'/report',reg['token'],report)['status']=='succeeded'
        old_inv=dict(rpm,packages=rpm['packages']+[{'source':'rpm','name':'common.noarch','version':'0:1-1'}])
        reg,agent,dev=device('Old RPM agent',old_inv)
        request_dependency_extension(reg,agent,dev,old_inv,409)
        modern_inv=dict(old_inv,agent_version='0.7.1',hostname='Rocky',distro_id='rocky',distro_version='9')
        reg,agent,dev=device('DNF4 native',modern_inv)
        assert call(dev+'/view/updates')['eligible_updates']==plan
        request_dependency_extension(reg,agent,dev,modern_inv,200)
        for label,inv in [('Old agent',dict(rpm,agent_version='0.6.0')),('DNF4 API unavailable',dict(rpm,native_rpm=False)),('Unknown distro',dict(rpm,distro_id='other'))]:
            _,_,d=device(label,inv);assert call(d+'/view/updates')['eligible_updates']==[];call(d+'/patches/all',body={},status=409)
        # SUSE catalogue is visible, but neither a genuine read-only report
        # nor a forged native_rpm flag on old agents can enable Zypper execution.
        for distro in ('opensuse-leap','opensuse-tumbleweed','sles'):
            suse=dict(rpm,hostname=distro,distro_id=distro,agent_version='0.7.9',native_rpm=False,
                packages=[{'source':'rpm','name':'demo.noarch','version':'1:1.9-1'}],
                available=[{'source':'rpm','name':'demo.noarch','target':'1:1.10-1'}],
                sources=[{'source':'rpm','state':'ok','detail':'fixture'},{'source':'rpm_updates','state':'cached','detail':'Zypper read-only'}])
            for flag in (False,True):
                _,_,d=device(distro+str(flag),dict(suse,native_rpm=flag))
                view=call(d+'/view/updates')
                assert view['eligible_updates']==[],view
                assert view['inventory']['available']==suse['available'],view
                call(d+'/patches/all',body={},status=409)
                call(d+'/patches',body={'updates':[{'source':'rpm','name':'demo.noarch','installed':'1:1.9-1','target':'1:1.10-1'}]},status=409)
        # A modern agent must explicitly report the native Zypper adapter.
        v712=dict(suse,agent_version='0.7.12',native_rpm=True,
            sources=suse['sources']+[{'source':'zypper_native','state':'ok','detail':'fixture'}])
        for bad in (dict(v712,native_rpm=False),dict(v712,agent_version='0.7.11'),dict(v712,sources=suse['sources'])):
            _,_,d=device('Unavailable Zypper',bad)
            assert call(d+'/view/updates')['eligible_updates']==[]
            call(d+'/patches/all',body={},status=409)
        reg,agent,dev=device('Native Zypper',v712)
        plan=call(dev+'/view/updates')['eligible_updates']
        assert len(plan)==1 and plan[0]['target']=='1:1.10-1',plan
        call(dev+'/patches/all',body={})
        pending=call(agent+'/patches/pending',reg['token'])
        endpoint=agent+'/patches/'+pending['id']
        lease=call(endpoint+'/claim',reg['token'],{'plan':pending['plan'],'consent':True,'network_confirmed':True})
        original=lease['plan']['updates']
        deps=[dict(source='rpm',name='dep.noarch',installed='',target='1:1.0-1')]
        request={'nonce':lease['nonce'],'plan':{'updates':original+deps}}
        assert call(endpoint+'/resolve',reg['token'],request)['additional']==1
        report={'nonce':lease['nonce'],'exit_code':0,'message':'Zypper exact transaction complete','inventory_verified':True,'reboot_required':None,
                'packages':[dict(source=u['source'],name=u['name'],before=u['installed'],target=u['target'],after=u['target']) for u in original+deps]}
        assert call(endpoint+'/report',reg['token'],report)['status']=='succeeded'
        deb=dict(rpm,hostname='Debian',os_version='Debian 13',distro_id='debian',distro_version='13',native_rpm=False,native_apt=True,
            packages=[{'source':'apt','name':'git:amd64','version':'1.0','source_package':'git','source_version':'1.0'}],available=[{'source':'apt','name':'git:amd64','target':'2.0'}],
            sources=[{'source':'apt','state':'ok','detail':'fixture'},{'source':'apt_updates','state':'cached','detail':'fixture'}])
        _,_,d=device('Debian',deb)
        assert call(d+'/view/updates')['eligible_updates'][0]['name']=='git:amd64'
        assert call(d+'/view/vulnerabilities')['assessment']['status']=='feed_unavailable'
        assert call(d+'/patches/all',body={})['packages']==1
        # Exact Flatpak commits are installable only when libflatpak is ready
        # and a recent agent reported the scoped native catalog.
        app='flathub:app/org.example.App/x86_64/stable'
        runtime='flathub:runtime/org.example.Platform/x86_64/2'
        scopes=['flatpak_system','flatpak_user']
        finv=dict(rpm,hostname='Flatpak',agent_version='0.7.2',native_rpm=False,
            packages=[dict(source=s,name=app,version='a'*64) for s in scopes],
            available=[dict(source=s,name=app,target='b'*64) for s in scopes],
            sources=[dict(source=s+n,state='ok',detail='fixture') for s in scopes for n in ('','_updates')])
        _,_,d=device('Old Flatpak agent',dict(finv,agent_version='0.7.1'))
        assert call(d+'/view/updates')['eligible_updates']==[]
        reg,agent,dev=device('Flatpak native',finv)
        plan=call(dev+'/view/updates')['eligible_updates']
        assert len(plan)==2 and {u['source'] for u in plan}==set(scopes)
        call(dev+'/patches/all',body={})
        pending=call(agent+'/patches/pending',reg['token'])
        endpoint=agent+'/patches/'+pending['id']
        lease=call(endpoint+'/claim',reg['token'],{'plan':pending['plan'],'consent':True,'network_confirmed':True})
        original=lease['plan']['updates']
        deps=[dict(source=s,name=runtime,installed='',target='c'*64) for s in scopes]
        wrong=dict(deps[0],name='flathub:app/org.example.Unrelated/x86_64/stable')
        call(endpoint+'/resolve',reg['token'],{'nonce':lease['nonce'],'plan':{'updates':original+[wrong]}},status=400)
        changed=dict(original[0],target='d'*64)
        call(endpoint+'/resolve',reg['token'],{'nonce':lease['nonce'],'plan':{'updates':[changed]+original[1:]+deps}},status=400)
        request={'nonce':lease['nonce'],'plan':{'updates':original+deps}}
        call(endpoint+'/propose',reg['token'],request,status=400)
        assert call(endpoint+'/resolve',reg['token'],request)['additional']==2
        report={'nonce':lease['nonce'],'exit_code':0,'message':'Flatpak transaction complete','inventory_verified':True,'reboot_required':None,
                'packages':[dict(source=u['source'],name=u['name'],before=u['installed'],target=u['target'],after=u['target']) for u in original+deps]}
        assert call(endpoint+'/report',reg['token'],report)['status']=='succeeded'
        print('PASS: RPM/Debian/Flatpak exact approvals, version gates, scoped runtime and RPM dependency audit, no false vendor CVEs, consent, reports')
    finally:p.terminate();p.wait(timeout=10)
