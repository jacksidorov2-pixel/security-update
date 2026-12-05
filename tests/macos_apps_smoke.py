#!/usr/bin/env python3
"""Real API: rich App Store observations stay read-only and retain their identity."""
import copy,json,os,socket,subprocess,tempfile,time,urllib.error,urllib.request,urllib.parse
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
        key='1234567:org.example.demo';source='app_store_review';cask='aarch64:homebrew/cask/other'
        store={'name':'Demo','scope':'global','relative_path':'Demo.app','bundle_id':'org.example.demo','short_version':'1.9','build_version':'123',
            'signature':'signed_metadata','team_id':'AB12345678','signer':'Demo signer','origin':'app_store_receipt','store_receipt':True,'store_id':'1234567',
            'homebrew_receipt':None,'store_catalog':{'country':'us','version':'1.10','minimum_os':'14.0','state':'newer'}}
        other=dict(store,name='Other',relative_path='Tools/Other.app',bundle_id='org.example.other',short_version='2.0.1',origin='homebrew_receipt',
                   store_receipt=False,store_id=None,store_catalog=None,homebrew_receipt={'key':cask,'version':'2.0'})
        inv={'protocol':1,'agent_version':'0.8.7','platform':'macos','hostname':'MAC-APPS','os_version':'14.7.2','arch':'aarch64',
            'packages':[{'source':'apple','name':'macOS','version':'14.7.2@23H311'},
                        {'source':'app_bundle','name':'Demo','version':'1.9'},{'source':'app_bundle','name':'Other','version':'2.0.1'},
                        {'source':'homebrew_cask','name':cask,'version':'2.0'}],
            'available':[{'source':source,'name':key,'target':'1.10'}],
            'sources':[{'source':n,'state':'ok','detail':'fixture'} for n in ('app_bundle','app_store_receipts','app_store_catalog','homebrew_cask','apple','apple_updates','apple_native')],
            'reboot_required':None,'mac_apps':[store,other]}
        token,agent,dev=device(inv)
        got=call(dev+'/view/inventory')['inventory'];assert got['mac_apps']==[store,other],got
        update=call(dev+'/view/updates');assert not update['eligible_updates'],update
        assert update['inventory']['mac_apps']==[store],update
        assert update['inventory']['available']==inv['available']
        call(dev+'/patches/all',body={},status=409)
        call(dev+'/patches',body={'updates':[{'source':source,'name':key,'installed':'1.9','target':'1.10'}]},status=422)
        # Fleet materialization shows real installed version but never an
        # eligible candidate, including all-device approval.
        for _ in range(100):
            items=call(ap+'/updates')['items']
            if any(x['name']==key and x['source']==source for x in items):break
            time.sleep(.15)
        else:raise AssertionError('App Store review not indexed')
        item=next(x for x in items if x['name']==key)
        assert item['eligible_devices']==0,item
        q={k:item[k] for k in ('os','source','name','target')}
        rows=call(ap+'/updates/detail?'+urllib.parse.urlencode(q))['devices']
        assert len(rows)==1 and rows[0]['installed']=='1.9' and not rows[0]['eligible'],rows
        # Malformed/contradictory data rejected without replacing prior snapshot.
        for bad in (
            dict(inv,mac_apps=[dict(store,relative_path='../Demo.app'),other]),
            dict(inv,mac_apps=[dict(store,signature='ad_hoc'),other]),
            dict(inv,mac_apps=[store,dict(other,homebrew_receipt={'key':cask,'version':'9.0'})]),
            dict(inv,mac_apps=[store,dict(other,bundle_id=store['bundle_id'])]),
            dict(inv,mac_apps=[store,dict(other,scope='user',name='Demo',relative_path='Demo.app',origin='app_store_receipt',homebrew_receipt=None,store_receipt=True,store_id=store['store_id'])]),
            dict(inv,mac_apps=[store,store]),
            dict(inv,mac_apps=[dict(store,store_catalog=dict(store['store_catalog'],minimum_os='15.0')),other]),
            dict(inv,available=[dict(inv['available'][0],target='9.0')]),
            dict(inv,available=[]),
            dict(inv,available=inv['available']*2),
            dict(inv,mac_apps=[]),
            dict(inv,platform='linux',distro_id='fedora'),
        ):
            call(agent+'/inventory',token,bad,status=400)
        assert call(dev+'/view/inventory')['inventory']['mac_apps']==[store,other]
        # Existing native Apple offers remain executable; Store is ignored.
        mixed=dict(inv,available=inv['available']+[{'source':'apple','name':'macOS','target':'14.7.7@23H723'}])
        call(agent+'/inventory',token,mixed)
        assert [u['source'] for u in call(dev+'/view/updates')['eligible_updates']]==['apple']
        # Older clients do not need the new field and retain old inventory.
        older=dict(inv,agent_version='0.8.6',available=[]);del older['mac_apps']
        call(agent+'/inventory',token,older)
        assert 'mac_apps' not in call(dev+'/view/inventory')['inventory']
        print('PASS: app identities, origin evidence, regional version, review-only fleet, invalid projection and legacy agents')
    finally:
        p.terminate();p.wait(timeout=10)
