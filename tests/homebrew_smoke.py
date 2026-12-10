#!/usr/bin/env python3
"""Real server API: Homebrew source, scope, consent, no expansion and mixed Apple reconciliation."""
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
        tree='aarch64:homebrew/core/tree'
        intel='x86_64:homebrew/core/tree'
        cask='aarch64:homebrew/cask/firefox'
        review='aarch64:homebrew/core/python@3.14'
        inv={'protocol':1,'agent_version':'0.8.5','platform':'macos','hostname':'MAC-BREW','os_version':'14.7.2','arch':'aarch64',
          'packages':[inv_entry('apple','macOS','14.7.2@23H311'),inv_entry('homebrew_formula',tree,'2.1.0'),inv_entry('homebrew_keg',tree,'2.0.0'),
                      inv_entry('homebrew_formula',intel,'2.0.0'),inv_entry('homebrew_cask',cask,'120.0'),inv_entry('homebrew_formula',review,'3.14.0')],
          'available':[offer('apple','macOS','14.7.7@23H723'),offer('homebrew_formula',tree,'2.2.0'),offer('homebrew_formula',intel,'2.2.0'),
                       offer('homebrew_cask',cask,'121.0'),offer('homebrew_formula_review',review,'3.14.1'),offer('homebrew_formula',review,'3.14.1')],
          'sources':[{'source':n,'state':'ok','detail':'fixture'} for n in ('apple','apple_updates','apple_native','homebrew_formula','homebrew_formula_updates','homebrew_native','homebrew_cask')],'reboot_required':None}
        for bad in (dict(inv,agent_version='0.8.4'),dict(inv,sources=[s for s in inv['sources'] if s['source']!='homebrew_native']),
                    dict(inv,platform='linux',distro_id='fedora')):
            token,agent,dev=device(bad)
            assert not any(u['source']=='homebrew_formula' for u in call(dev+'/view/updates')['eligible_updates'])
        token,agent,dev=device(inv)
        plan=call(dev+'/view/updates')['eligible_updates']
        assert len(plan)==2 and {u['name'] for u in plan}=={'macOS',tree},plan
        formula=next(u for u in plan if u['name']==tree)
        for bad in (dict(formula,target='2.3.0'),dict(formula,installed='2.0.0'),dict(formula,name=intel)):
            call(dev+'/patches',body={'updates':[bad]},status=409)
        for bad in (dict(formula,name='aarch64:homebrew/core/--force'),dict(formula,name=review),dict(formula,installed='')):
            call(dev+'/patches',body={'updates':[bad]},status=400)
        ambiguous=copy.deepcopy(inv);ambiguous['available'].append(offer('homebrew_formula',tree,'2.3.0'))
        call(agent+'/inventory',token,ambiguous)
        assert [u['name'] for u in call(dev+'/view/updates')['eligible_updates']]==['macOS']
        call(agent+'/inventory',token,inv)
        r=call(dev+'/patches/all',body={});assert r['packages']==2
        pending=call(agent+'/patches/pending',token);path=agent+'/patches/'+pending['id']
        call(path+'/claim',token,{'plan':pending['plan'],'consent':False,'network_confirmed':True},status=400)
        call(path+'/claim',token,{'plan':pending['plan'],'consent':True,'network_confirmed':False},status=400)
        lease=call(path+'/claim',token,{'plan':pending['plan'],'consent':True,'network_confirmed':True})
        extra=dict(formula,name='aarch64:homebrew/core/hello')
        call(path+'/resolve',token,{'nonce':lease['nonce'],'plan':{'updates':plan+[extra]}},status=400)
        report={'nonce':lease['nonce'],'exit_code':0,'message':'Apple staged, exact Formula verified','inventory_verified':True,'reboot_required':True,
                'packages':[{'source':u['source'],'name':u['name'],'before':u['installed'],'target':u['target'],
                             'after':u['installed'] if u['name']=='macOS' else u['target']} for u in plan]}
        assert call(path+'/report',token,report)['status']=='reboot_required'
        def last():
            return next(x for x in call(dev+'/view/jobs')['patches'] if x['id']==pending['id'])
        wrong=copy.deepcopy(inv);wrong['packages'][0]['version']='14.7.7@23H723'
        call(agent+'/inventory',token,wrong);assert last()['status']=='reboot_required'
        final=copy.deepcopy(wrong);final['packages'][1]['version']='2.2.0';final['available']=[]
        call(agent+'/inventory',token,final);assert last()['status']=='succeeded'
        call(agent+'/inventory',token,inv)
        call(dev+'/patches',body={'updates':[formula]})
        pending=call(agent+'/patches/pending',token);path=agent+'/patches/'+pending['id']
        lease=call(path+'/claim',token,{'plan':pending['plan'],'consent':True,'network_confirmed':True})
        # Native post-check detected extra changes despite target installed.
        report={'nonce':lease['nonce'],'exit_code':None,'message':'Homebrew exact post-check failed','inventory_verified':True,'reboot_required':None,
                'packages':[{'source':formula['source'],'name':tree,'before':'2.1.0','target':'2.2.0','after':'2.2.0'}]}
        assert call(path+'/report',token,report)['status']=='manual_review'
        # A new official formula is not rejected by product name; old agents still cannot claim it.
        expanded=copy.deepcopy(inv);expanded['agent_version']='0.8.22';expanded['hostname']='MAC-BREW-EXPANDED'
        new_name='aarch64:homebrew/core/example-new-tool'
        expanded['packages']=[inv_entry('homebrew_formula',new_name,'1.0')]
        expanded['available']=[offer('homebrew_formula',new_name,'1.1')]
        t,a,d=device(expanded)
        assert [x['name'] for x in call(d+'/view/updates')['eligible_updates']]==[new_name]
        old=copy.deepcopy(expanded);old['agent_version']='0.8.20'
        _,_,old_dev=device(old);assert not call(old_dev+'/view/updates')['eligible_updates']
        print('PASS: Homebrew version/platform/arch/marker gates, review-only sources, consent, no expansion, mixed Apple verification, post-install manual review')
    finally:
        p.terminate();p.wait(timeout=10)
