#!/usr/bin/env python3
"""Real API: MAU review observations remain read-only and retain exact build evidence."""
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
        key='MSWD2019';source='microsoft_office_review'
        old='16.39.0@20071300';target='16.40@20081000'
        app={'name':'Microsoft Word','scope':'global','relative_path':'Microsoft Word.app','bundle_id':'com.microsoft.Word',
             'short_version':'16.39.0','build_version':'16.39.20071300','signature':'signed_metadata',
             'team_id':'UBF8T346G9','signer':'Developer ID Application: Microsoft Corporation',
             'origin':'unattributed','store_receipt':False,'store_id':None,'homebrew_receipt':None,'store_catalog':None,
             'microsoft_update':{'app_id':key,'installed':old,'target':target}}
        offered={'source':source,'name':key,'target':target}
        sources=[{'source':n,'state':'ok','detail':'fixture'} for n in ('app_bundle','app_store_receipts','microsoft_office_catalog')]
        sources.append({'source':'homebrew_cask','state':'not_supported','detail':'absent'})
        inv={'protocol':1,'agent_version':'0.8.10','platform':'macos','hostname':'MAC-MAU','os_version':'26.2','arch':'aarch64',
             'packages':[{'source':'app_bundle','name':'Microsoft Word','version':'16.39.0'}],
             'available':[offered],'sources':sources,'reboot_required':None,'mac_apps':[app]}
        token,agent,dev=device(inv)
        assert call(dev+'/view/inventory')['inventory']['mac_apps']==[app]
        updates=call(dev+'/view/updates')
        assert updates['inventory']['mac_apps']==[app] and not updates['eligible_updates'],updates
        assert updates['inventory']['available']==[offered]
        call(dev+'/patches/all',body={},status=409)
        call(dev+'/patches',body={'updates':[dict(offered,installed=old)]},status=422)
        for _ in range(100):
            items=call(ap+'/updates')['items']
            if any(x['source']==source and x['name']==key for x in items):break
            time.sleep(.15)
        else:raise AssertionError('MAU review not indexed')
        item=next(x for x in items if x['source']==source)
        assert item['eligible_devices']==0,item
        q={k:item[k] for k in ('os','source','name','target')}
        rows=call(ap+'/updates/detail?'+urllib.parse.urlencode(q))['devices']
        assert len(rows)==1 and rows[0]['installed']==old and not rows[0]['eligible'],rows
        def altered(**kw):return dict(inv,mac_apps=[dict(app,**kw)])
        def observation(**kw):return altered(microsoft_update=dict(app['microsoft_update'],**kw))
        for bad in (
            dict(inv,agent_version='0.8.9'),dict(inv,platform='linux'),
            dict(inv,available=[]),dict(inv,available=[offered,offered]),
            dict(inv,mac_apps=[]),dict(inv,mac_apps=[app,dict(app,scope='user',microsoft_update=None)]),
            altered(team_id='AB12345678'),altered(scope='user'),altered(relative_path='Other/Microsoft Word.app'),
            altered(build_version='16.40.20071300'),
            altered(origin='app_store_receipt',store_receipt=True,store_id='123456'),
            observation(app_id='WDAV00'),observation(installed='16.39.0@20071301'),
            dict(observation(target='16.38@20081000'),available=[dict(offered,target='16.38@20081000')]),
            dict(observation(target='16.39.1@20071300'),available=[dict(offered,target='16.39.1@20071300')]),
            dict(inv,sources=[s for s in sources if s['source']!='microsoft_office_catalog']),
            dict(inv,sources=[dict(s,state='unavailable') if s['source']=='microsoft_office_catalog' else s for s in sources]),
            dict(inv,sources=[dict(s,state='unavailable') if s['source']=='homebrew_cask' else s for s in sources]),
            dict(inv,sources=sources+[{'source':'inventory_limit','state':'unavailable','detail':'fixture'}]),
            dict(inv,packages=inv['packages']+[{'source':source,'name':key,'version':old}]),
            dict(inv,available=[dict(offered,target='16.41@20091000')]),
        ):
            call(agent+'/inventory',token,bad,status=400)
        assert call(dev+'/view/updates')['inventory']['available']==[offered]
        # An older agent and an unavailable MAU probe are both valid
        # snapshots, but neither invents an update.
        call(agent+'/inventory',token,dict(inv,agent_version='0.8.9',available=[],mac_apps=[{k:v for k,v in app.items() if k!='microsoft_update'}],sources=sources[:2]))
        assert not call(dev+'/view/updates')['inventory']['available']
        print('PASS: MAU exact local Office build, review-only fleet, forged evidence rejected, legacy snapshot')
    finally:
        p.terminate();p.wait(timeout=10)
