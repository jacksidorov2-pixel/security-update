#!/usr/bin/env python3
"""Real API: individual manual App Store handoff, exact version and expiry."""
import sqlite3,copy,json,os,socket,subprocess,tempfile,time,urllib.error,urllib.request,urllib.parse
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
        key='409201541:com.apple.iWork.Pages';source='app_store_manual'
        store={'name':'Pages','scope':'global','relative_path':'Pages.app','bundle_id':'com.apple.iWork.Pages','short_version':'14.0','build_version':'123',
            'signature':'signed_metadata','team_id':'AB12345678','signer':'Apple','origin':'app_store_receipt','store_receipt':True,'store_id':'409201541',
            'apple_signature_verified':True,'homebrew_receipt':None,'store_catalog':{'country':'us','version':'14.1','minimum_os':'14.0','state':'newer'}}
        inv={'protocol':1,'agent_version':'0.8.8','platform':'macos','hostname':'MAC-STORE','os_version':'14.7.2','arch':'aarch64',
            'packages':[{'source':'app_bundle','name':'Pages','version':'14.0'},{'source':'apple','name':'macOS','version':'14.7.2@23H311'}],
            'available':[{'source':'app_store_review','name':key,'target':'14.1'}],
            'sources':[{'source':n,'state':'ok','detail':'fixture'} for n in ('app_bundle','app_store_receipts','app_store_catalog','apple','apple_updates','apple_native')],
            'reboot_required':None,'mac_apps':[store]}
        token,agent,dev=device(inv)
        u={'source':source,'name':key,'installed':'14.0','target':'14.1'};plan={'updates':[u]}
        def updates():return call(dev+'/view/updates')
        assert updates()['app_store_updates']==[u] and not updates()['eligible_updates']
        call(dev+'/patches/all',body={},status=409)
        call(dev+'/patches',body=plan,status=400)
        call(dev+'/patches/store',body={'updates':[u,u]},status=400)
        call(agent+'/inventory',token,dict(inv,available=[dict(inv['available'][0],source=source)]),status=400)
        for invalid in (
            dict(inv,agent_version='0.8.7'),
            dict(inv,mac_apps=[dict(store,apple_signature_verified=False)]),
            dict(inv,sources=[dict(s,state='unavailable') if s['source']=='app_bundle' else s for s in inv['sources']]),
            dict(inv,mac_apps=[dict(store,scope='user',apple_signature_verified=False)]),
        ):
            call(agent+'/inventory',token,invalid)
            assert not updates()['app_store_updates'],invalid
            call(dev+'/patches/store',body=plan,status=409)
        call(agent+'/inventory',token,inv)
        def status(job):
            rows=call(dev+'/view/jobs')['patches']
            return next(x for x in rows if x['id']==job)
        def snapshot(version,verified=True):
            copy_inv=copy.deepcopy(inv);copy_inv['mac_apps'][0].update(short_version=version,store_catalog=None,apple_signature_verified=verified)
            copy_inv['packages'][0]['version']=version;copy_inv['available']=[]
            return copy_inv
        def start():
            call(agent+'/inventory',token,inv)
            job=call(dev+'/patches/store',body=plan)['id'];endpoint=agent+'/patches/'+job
            assert call(agent+'/patches/pending',token)['id']==job
            call(endpoint+'/store-opened',token,{'nonce':'x'*64},status=409)
            call(endpoint+'/claim',token,{'plan':plan,'consent':False,'network_confirmed':True},status=400)
            call(endpoint+'/claim',token,{'plan':plan,'consent':True,'network_confirmed':False},status=400)
            nonce=call(endpoint+'/claim',token,{'plan':plan,'consent':True,'network_confirmed':True})['nonce']
            call(endpoint+'/store-opened',token,{'nonce':'x'*64},status=409)
            call(endpoint+'/store-opened',token,{'nonce':nonce},status=409)
            report={'nonce':nonce,'exit_code':0,'message':'claimed success','reboot_required':None,'inventory_verified':True,'packages':[{'source':source,'name':key,'before':'14.0','target':'14.1','after':'14.1'}]}
            call(endpoint+'/report',token,report,status=400)
            call(agent+'/inventory',token,inv)
            assert call(endpoint+'/store-opened',token,{'nonce':nonce})['status']=='awaiting_store'
            assert call(endpoint+'/store-opened',token,{'nonce':nonce})['duplicate']
            call(endpoint+'/report',token,report,status=409)
            call(dev+'/patches/store',body=plan,status=409)
            assert status(job)['status']=='awaiting_store'
            return job,endpoint,nonce
        job,endpoint,nonce=start()
        call(agent+'/inventory',token,inv);assert status(job)['status']=='awaiting_store'
        call(agent+'/inventory',token,snapshot('14.1',False));assert status(job)['status']=='awaiting_store'
        call(agent+'/inventory',token,snapshot('14.1'))
        result=status(job)
        assert result['status']=='succeeded' and result['report']['exit_code'] is None and result['report']['packages'][0]['after']=='14.1',result
        assert call(endpoint+'/store-opened',token,{'nonce':nonce})['status']=='succeeded'
        job,_,_=start();call(agent+'/inventory',token,snapshot('14.2'));assert status(job)['status']=='manual_review'
        job,_,_=start();call(dev+'/patches/'+job+'/cancel',body={});call(agent+'/inventory',token,snapshot('14.1'));assert status(job)['status']=='cancelled'
        job,_,_=start()
        with sqlite3.connect(env['ISEC_DB']) as db:db.execute("UPDATE patch_assignments SET lease_until=0 WHERE id=?",(job,))
        call(agent+'/inventory',token,snapshot('14.1'));assert status(job)['status']=='manual_review'
        expanded=copy.deepcopy(inv);expanded['agent_version']='0.8.22';expanded['hostname']='MAC-STORE-EXPANDED'
        new_key='123456:org.example.editor'
        expanded['mac_apps'][0].update(name='Editor',relative_path='Editor.app',bundle_id='org.example.editor',store_id='123456')
        expanded['packages'][0]['name']='Editor';expanded['available'][0]['name']=new_key
        t,a,d=device(expanded)
        assert call(d+'/view/updates')['app_store_updates']==[dict(u,name=new_key)]
        # A second station makes the exact manual offer a fleet candidate.
        other=copy.deepcopy(expanded);other['hostname']='MAC-STORE-SECOND';device(other)
        for _ in range(60):
            rows=call(ap+'/updates')['items']
            item=next((x for x in rows if x['name']==new_key),None)
            if item and item['eligible_devices']==2:break
            time.sleep(.2)
        else:raise AssertionError(rows)
        k={x:item[x] for x in ('os','source','name','target')}
        result=call(ap+'/updates/approve',body=k)
        assert result['created']==2,result
        invalid=copy.deepcopy(expanded);invalid['mac_apps'][0]['apple_signature_verified']=False
        _,_,d=device(invalid);assert not call(d+'/view/updates')['app_store_updates']
        # Arbitrary standalone applications, no product allowlist or installer.
        generic=copy.deepcopy(inv);generic.update(hostname='MAC-GENERIC',agent_version='0.8.23',available=[])
        app=dict(store,name='Arbitrary Editor',relative_path='Arbitrary Editor.app',bundle_id='org.example.arbitrary',origin='unattributed',
            store_receipt=False,store_id=None,store_catalog=None,apple_signature_verified=False,short_version='1.0',build_version='1')
        generic['mac_apps']=[app];generic['packages']=[{'source':'app_bundle','name':app['name'],'version':'1.0'}]
        gt,ga,gd=device(generic)
        entry=call(gd+'/view/updates')['macos_catalog'][0];gkey=entry['manual_key'];assert gkey.startswith('Arbitrary Editor#')
        gu={'source':'macos_bundle_manual','name':gkey,'installed':'1.0','target':'2.0'};gp={'updates':[gu]}
        assert not call(gd+'/view/updates')['eligible_updates']
        call(gd+'/patches/all',body={},status=409)
        call(gd+'/patches',body=gp,status=400)
        call(gd+'/patches/bundle',body={'updates':[gu,gu]},status=400)
        call(gd+'/patches/bundle',body={'updates':[dict(gu,target='0.9')]},status=400)
        call(ga+'/inventory',gt,dict(generic,agent_version='0.8.22'))
        call(gd+'/patches/bundle',body=gp,status=409)
        call(ga+'/inventory',gt,generic)
        gj=call(gd+'/patches/bundle',body=gp)['id'];ge=ga+'/patches/'+gj
        call(ge+'/claim',gt,{'plan':gp,'consent':False,'network_confirmed':True},status=400)
        gn=call(ge+'/claim',gt,{'plan':gp,'consent':True,'network_confirmed':True})['nonce']
        call(ge+'/store-opened',gt,{'nonce':gn},status=409)
        call(ga+'/inventory',gt,generic)
        assert call(ge+'/store-opened',gt,{'nonce':gn})['status']=='awaiting_store'
        def generic_status():return next(x for x in call(gd+'/view/jobs')['patches'] if x['id']==gj)
        bad_identity=copy.deepcopy(generic);bad_identity['mac_apps'][0].update(short_version='2.0',team_id='XY12345678')
        bad_identity['packages'][0]['version']='2.0'
        call(ga+'/inventory',gt,bad_identity);assert generic_status()['status']=='awaiting_store'
        final=copy.deepcopy(generic);final['mac_apps'][0]['short_version']='2.0';final['packages'][0]['version']='2.0'
        call(ga+'/inventory',gt,final);assert generic_status()['status']=='succeeded' and generic_status()['report']['exit_code'] is None
        print('PASS: arbitrary macOS manual app identity, historical agent gate, consent, no bulk, fresh independent exact version')
        print('PASS: isolated App Store approval, local consent, revision gate, no native success, exact observed version, mismatch, cancellation, expiry')
    finally:
        p.terminate();p.wait(timeout=10)
