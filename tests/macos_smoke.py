#!/usr/bin/env python3
"""Real server API: Apple exact version/build, local consent, pending restart."""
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
        h={'Authorization':'Bearer '+token,'Content-Type':'application/json'}
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers=h)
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
    def inv_entry(source,name,version):
        return {'source':source,'name':name,'version':version}
    def offer(source,name,target):
        return {'source':source,'name':name,'target':target}
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server not started')
        inv={'protocol':1,'agent_version':'0.8.0','platform':'macos','hostname':'MAC-PILOT','os_version':'14.7.2','arch':'aarch64',
          'packages':[inv_entry('apple','macOS','14.7.2@23H311'),inv_entry('apple','Safari','18.2'),inv_entry('homebrew','git','2.1')],
          'available':[offer('apple','macOS','14.7.7@23H723'),offer('apple','Safari','18.6'),offer('apple_catalog','macOS Sequoia 15.6-24G84','15.6'),offer('homebrew','git','2.2'),
                       offer('apple','Xcode','16.2')],
          'sources':[{'source':n,'state':'ok','detail':'fixture'} for n in ('apple','apple_updates','apple_native','homebrew')],'reboot_required':None}
        # Old agents, missing marker, Linux spoof and ambiguous candidates.
        for bad in (dict(inv,agent_version='0.7.12'),dict(inv,sources=inv['sources'][:-2]),
                    dict(inv,platform='linux',distro_id='fedora')):
            token,agent,dev=device(bad)
            assert call(dev+'/view/updates')['eligible_updates']==[]
            call(dev+'/patches/all',body={},status=409)
        token,agent,dev=device(inv)
        plan=call(dev+'/view/updates')['eligible_updates']
        assert len(plan)==2 and {u['name'] for u in plan}=={'macOS','Safari'},plan
        osplan=next(u for u in plan if u['name']=='macOS')
        safari=next(u for u in plan if u['name']=='Safari')
        for bad in (dict(osplan,target='15.6@24G84'),dict(osplan,target='14.7.7@23H999'),
                    dict(osplan,target='14.7.1@23H100'),dict(osplan,name='--all'),dict(safari,installed='18.1')):
            call(dev+'/patches',body={'updates':[bad]},status=400 if bad['name']=='--all' or bad['target'] in ['15.6@24G84','14.7.1@23H100'] else 409)
        ambiguous=copy.deepcopy(inv);ambiguous['available'].append(offer('apple','macOS','14.7.8@23H724'))
        call(agent+'/inventory',token,ambiguous)
        assert [u['name'] for u in call(dev+'/view/updates')['eligible_updates']]==['Safari']
        call(agent+'/inventory',token,inv)
        r=call(dev+'/patches/all',body={});assert r['packages']==2
        pending=call(agent+'/patches/pending',token)
        path=agent+'/patches/'+pending['id']
        call(path+'/delivery',token,{'state':'waiting_terminal'})
        pending=call(agent+'/patches/pending',token)
        assert pending['next_reminder']>time.time()+3600
        call(path+'/claim',token,{'plan':pending['plan'],'consent':False,'network_confirmed':True},status=400)
        call(path+'/claim',token,{'plan':pending['plan'],'consent':True,'network_confirmed':False},status=400)
        call(path+'/claim',token,{'plan':{'updates':[osplan]},'consent':True,'network_confirmed':True},status=409)
        lease=call(path+'/claim',token,{'plan':pending['plan'],'consent':True,'network_confirmed':True})
        # Required dependencies and mixed native managers are not Apple plans.
        call(path+'/resolve',token,{'nonce':lease['nonce'],'plan':{'updates':plan+[{'source':'rpm','name':'extra.noarch','installed':'','target':'0:1-1'}]}},status=400)
        report={'nonce':lease['nonce'],'exit_code':0,'message':'Native returned zero; target not yet observed','inventory_verified':True,'reboot_required':True,
                'packages':[{'source':'apple','name':u['name'],'before':u['installed'],'target':u['target'],
                             'after':u['installed'] if u['name']=='macOS' else u['target']} for u in plan]}
        assert call(path+'/report',token,report)['status']=='reboot_required'
        call(dev+'/patches/all',body={},status=409)
        def last():
            return next(x for x in call(dev+'/view/jobs')['patches'] if x['id']==pending['id'])
        assert last()['status']=='reboot_required'
        wrong=copy.deepcopy(inv)
        wrong['packages'][0]['version']='14.7.7@23H999'
        wrong['packages'][1]['version']='18.6'
        call(agent+'/inventory',token,wrong)
        assert last()['status']=='reboot_required'
        # Exact target only, not catalogue disappearance or same release with a different build.
        final=copy.deepcopy(wrong);final['packages'][0]['version']='14.7.7@23H723';final['available']=[]
        call(agent+'/inventory',token,final)
        assert last()['status']=='succeeded' and all(x['after']==x['target'] for x in last()['report']['packages'])
        # Nonzero installer or unknown post-state is not success.
        call(agent+'/inventory',token,inv)
        r=call(dev+'/patches',body={'updates':[safari]})
        pending=call(agent+'/patches/pending',token);path=agent+'/patches/'+pending['id']
        lease=call(path+'/claim',token,{'plan':pending['plan'],'consent':True,'network_confirmed':True})
        failed={'nonce':lease['nonce'],'exit_code':1,'message':'Local authentication failed','inventory_verified':True,'reboot_required':None,
                'packages':[{'source':'apple','name':'Safari','before':'18.2','target':'18.6','after':'18.2'}]}
        assert call(path+'/report',token,failed)['status']=='failed'
        print('PASS: Apple exact target/build, platform and version gates, local consent, terminal handoff, restart reconciliation, failure')
    finally:
        p.terminate();p.wait(timeout=10)
