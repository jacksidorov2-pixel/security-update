#!/usr/bin/env python3
"""Real API: Cask app identity, version, artifact pin, consent, and report gates."""
import copy,json,os,socket,subprocess,tempfile,time,urllib.error,urllib.request
from pathlib import Path
admin='a'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}';ap='/api/v1/admin'
with tempfile.TemporaryDirectory() as work:
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(Path(work)/'test.db'))
    p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
    def call(path,token=admin,body=None,status=200):
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        try:
            with urllib.request.urlopen(req,timeout=10) as r:
                assert status==r.status,(path,status,r.status)
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            assert e.code==status,(path,e.code,status,e.read());return None
    def device(inv):
        reg=call(ap+'/devices',body={'label':inv['hostname'],'platform':inv['platform']})
        agent='/api/v1/agent/'+reg['device_id']
        call(agent+'/inventory',reg['token'],inv)
        return reg['token'],agent,ap+'/devices/'+reg['device_id']
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server not started')
        app='aarch64:homebrew/cask/joplin';source='homebrew_cask_app'
        identity={'bundle_id':'net.cozic.joplin-desktop','team_id':'AB12345678'}
        pin=dict(identity,sha256='a'*64,recipe_sha256='b'*64)
        inv={'protocol':1,'agent_version':'0.8.6','platform':'macos','hostname':'MAC-CASK','os_version':'14.7.2','arch':'aarch64',
             'packages':[{'source':'homebrew_cask','name':app,'version':'3.4.4'},{'source':source,'name':app,'version':'3.4.4','cask_identity':identity}],
             'available':[{'source':source,'name':app,'target':'3.4.5','cask_pin':pin}],
             'sources':[{'source':n,'state':'ok','detail':'fixture'} for n in (source,'homebrew_cask','homebrew_cask_app_updates','homebrew_cask_native')],'reboot_required':None}
        for bad in (dict(inv,agent_version='0.8.5'),dict(inv,arch='x86_64'),dict(inv,platform='linux',distro_id='fedora'),
                    dict(inv,sources=inv['sources'][:-1]),dict(inv,packages=inv['packages'][:1]),
                    dict(inv,packages=[inv['packages'][0],dict(inv['packages'][1],cask_identity=dict(identity,team_id='XX12345678'))]),
                    dict(inv,available=[dict(inv['available'][0],source='homebrew_cask',cask_pin=None)]),
                    dict(inv,available=[dict(inv['available'][0],cask_pin=None)]),
                    dict(inv,available=inv['available']+[dict(inv['available'][0],cask_pin=dict(pin,sha256='c'*64))])):
            token,agent,dev=device(bad)
            assert not call(dev+'/view/updates')['eligible_updates'],bad
        token,agent,dev=device(inv)
        plan=call(dev+'/view/updates')['eligible_updates']
        assert plan==[{'source':source,'name':app,'installed':'3.4.4','target':'3.4.5','cask_pin':pin}],plan
        u=plan[0]
        for bad in (dict(u,cask_pin=None),dict(u,name='aarch64:homebrew/cask/firefox'),dict(u,target='3.4.3'),dict(u,cask_pin=dict(pin,sha256='no_check'))):
            call(dev+'/patches',body={'updates':[bad]},status=400)
        call(dev+'/patches',body={'updates':[dict(u,cask_pin=dict(pin,sha256='c'*64))]},status=409)
        call(dev+'/patches',body={'updates':plan})
        pending=call(agent+'/patches/pending',token);path=agent+'/patches/'+pending['id']
        call(path+'/claim',token,{'plan':pending['plan'],'consent':False,'network_confirmed':True},status=400)
        call(path+'/claim',token,{'plan':{'updates':[dict(u,cask_pin=dict(pin,sha256='d'*64))]},'consent':True,'network_confirmed':True},status=409)
        lease=call(path+'/claim',token,{'plan':pending['plan'],'consent':True,'network_confirmed':True})
        call(path+'/resolve',token,{'nonce':lease['nonce'],'plan':{'updates':plan+[dict(u,name='aarch64:homebrew/cask/krita')]}},status=400)
        report={'nonce':lease['nonce'],'exit_code':None,'message':'Cask signature failed','inventory_verified':True,'reboot_required':None,
                'packages':[{'source':source,'name':app,'before':'3.4.4','target':'3.4.5','after':None}]}
        assert call(path+'/report',token,report)['status']=='manual_review'
        expanded=copy.deepcopy(inv);expanded['agent_version']='0.8.22';expanded['hostname']='MAC-CASK-EXPANDED'
        new_app='aarch64:homebrew/cask/example-new-app'
        for record in expanded['packages']+expanded['available']:record['name']=new_app
        _,_,d=device(expanded)
        assert [x['name'] for x in call(d+'/view/updates')['eligible_updates']]==[new_app]
        expanded['agent_version']='0.8.20';_,_,d=device(expanded)
        assert not call(d+'/view/updates')['eligible_updates']
        print('PASS: Cask platform/version/scope gates, real bundle identity, receipt, immutable approval pin, ambiguity, consent and failure report')
    finally:
        p.terminate();p.wait(timeout=10)
