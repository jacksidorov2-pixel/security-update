#!/usr/bin/env python3
"""Real API: Office separate exact pilot: gates, leases, reports and independently posted inventory."""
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
        key='MSWD2019';source='microsoft_office_review';native='microsoft_office'
        old='16.39@20071300';target='16.40@20081000'
        app={'name':'Microsoft Word','scope':'global','relative_path':'Microsoft Word.app','bundle_id':'com.microsoft.Word',
             'short_version':'16.39.0','build_version':'16.39.20071300','signature':'signed_metadata',
             'team_id':'UBF8T346G9','signer':'Microsoft Corporation','origin':'unattributed','store_receipt':False,
             'store_id':None,'homebrew_receipt':None,'store_catalog':None,
             'microsoft_signature_verified':True,'microsoft_update':{'app_id':key,'installed':old,'target':target,'native_ready':True}}
        offer={'source':source,'name':key,'target':target}
        sources=[{'source':n,'state':'ok','detail':'fixture'} for n in ('app_bundle','app_store_receipts','microsoft_office_catalog','microsoft_office_installed')]
        sources.append({'source':'homebrew_cask','state':'not_supported','detail':'absent'})
        inv={'protocol':1,'agent_version':'0.8.11','platform':'macos','hostname':'MAC-MAU-NATIVE','os_version':'26.2','arch':'aarch64',
             'packages':[{'source':'app_bundle','name':'Microsoft Word','version':'16.39.0'}],
             'available':[offer],'sources':sources,'reboot_required':None,'mac_apps':[app]}
        token,agent,dev=device(inv)
        u={'source':native,'name':key,'installed':old,'target':target};plan={'updates':[u]}
        def candidates():return call(dev+'/view/updates')['microsoft_office_updates']
        def put(i):call(agent+'/inventory',token,i)
        assert candidates()==[u]
        assert not call(dev+'/view/updates')['eligible_updates']
        call(dev+'/patches/all',body={},status=409)
        call(dev+'/patches',body=plan,status=400)
        call(dev+'/patches/microsoft',body={'updates':[u,u]},status=400)
        call(dev+'/patches/microsoft',body={'updates':[dict(u,name='WDAV00')]},status=400)
        call(dev+'/patches/microsoft',body={'updates':[dict(u,target='16.40.1@20081000')]},status=400)
        call(dev+'/patches/microsoft',body={'updates':[dict(u,target='16.41@20091000')]},status=409)
        for bad in (
            dict(inv,agent_version='0.8.10'),
            dict(inv,mac_apps=[dict(app,microsoft_signature_verified=False)]),
            dict(inv,mac_apps=[dict(app,scope='user')]),
            dict(inv,mac_apps=[dict(app,team_id='AB12345678')]),
            dict(inv,mac_apps=[app,dict(app,scope='user',microsoft_signature_verified=False,microsoft_update=None)]),
            dict(inv,sources=[s for s in sources if s['source']!='microsoft_office_installed']),
            dict(inv,available=[dict(offer,source=native)]),
        ):
            call(agent+'/inventory',token,bad,status=400)
        review=copy.deepcopy(inv);review['mac_apps'][0]['microsoft_update']['native_ready']=False
        put(review);assert not candidates()
        call(dev+'/patches/microsoft',body=plan,status=409)
        put(inv);assert candidates()==[u]
        def assign():
            job=call(dev+'/patches/microsoft',body=plan)['id']
            return job,agent+'/patches/'+job
        def claim(endpoint):
            return call(endpoint+'/claim',token,{'plan':plan,'consent':True,'network_confirmed':True})['nonce']
        def status(job):return next(x for x in call(dev+'/view/jobs')['patches'] if x['id']==job)['status']
        def report(endpoint,nonce,after=target,rc=0,verified=True,message='MAU command completed'):
            return call(endpoint+'/report',token,{'nonce':nonce,'exit_code':rc,'message':message,'reboot_required':None,
                'inventory_verified':verified,'packages':[{'source':native,'name':key,'before':old,'target':target,'after':after}]})
        job,ep=assign()
        assert call(agent+'/patches/pending',token)['plan']==plan
        call(ep+'/claim',token,dict(plan=plan,consent=False,network_confirmed=True),status=400)
        call(ep+'/claim',token,dict(plan=plan,consent=True,network_confirmed=False),status=400)
        put(review);call(ep+'/claim',token,dict(plan=plan,consent=True,network_confirmed=True),status=409)
        call(dev+'/patches/'+job+'/cancel',body={})
        put(inv)
        job,ep=assign();nonce=claim(ep)
        call(ep+'/resolve',token,{'nonce':nonce,'plan':plan},status=400)
        # A fabricated successful CLI report without a newer inventory is not success.
        assert report(ep,nonce)['status']=='manual_review' and status(job)=='manual_review'
        call(dev+'/patches/microsoft',body=plan,status=409)
        call(dev+'/patches/'+job+'/cancel',body={})
        job,ep=assign();nonce=claim(ep);put(inv)
        # Newer observation of the OLD build still does not prove success.
        assert report(ep,nonce)['status']=='manual_review'
        call(dev+'/patches/'+job+'/cancel',body={})
        job,ep=assign();nonce=claim(ep)
        assert report(ep,nonce,after=old,rc=1,message='MAU not started: Office is running')['status']=='failed'
        job,ep=assign();nonce=claim(ep)
        assert report(ep,nonce,after=old,rc=None,message='MAU wait timed out')['status']=='manual_review'
        call(dev+'/patches/'+job+'/cancel',body={})
        job,ep=assign();nonce=claim(ep)
        # Catalogue no longer offers target (or fails) after update, but
        # the independently signed installed build must still verify.
        after=copy.deepcopy(inv);after['available']=[]
        after['mac_apps'][0].pop('microsoft_update')
        after['mac_apps'][0]['short_version']='16.40.0'
        after['mac_apps'][0]['build_version']='16.40.20081000'
        after['packages'][0]['version']='16.40.0'
        next(s for s in after['sources'] if s['source']=='microsoft_office_catalog')['state']='unavailable'
        put(after);assert report(ep,nonce)['status']=='succeeded' and status(job)=='succeeded'
        assert report(ep,nonce)['duplicate']
        print('PASS: native MAU single exact lease, legacy/unsafe gating, fresh signed result, no false success or uncertain retry')
    finally:
        p.terminate();p.wait(timeout=10)
