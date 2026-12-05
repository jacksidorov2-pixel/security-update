#!/usr/bin/env python3
"""Real server API: macOS employee compatibility choice, separate major path, revalidation and result."""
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
        old='26.2@25C100';target='27.1@26B200';minor='26.3@25D200'
        inv={'protocol':1,'agent_version':'0.8.9','platform':'macos','hostname':'MAC-MAJOR','os_version':'26.2','arch':'aarch64',
          'packages':[inv_entry('apple','macOS',old),inv_entry('apple','Safari','26.2')],
          'available':[offer('apple','macOS',minor),offer('apple','Safari','26.3'),offer('apple_major_review','macOS',target)],
          'sources':[{'source':n,'state':'ok','detail':'fixture'} for n in ('apple','apple_updates','apple_native')],'reboot_required':None}
        token,agent,dev=device(inv)
        u={'source':'apple','name':'macOS','installed':old,'target':target};plan={'updates':[u]}
        ordinary=call(dev+'/view/updates')['eligible_updates'];assert len(ordinary)==2
        def snapshot(value):
            i=copy.deepcopy(inv)
            if value is not None:i['macos_major_policy']={'major':26,'keep_current':value}
            return i
        def candidates():return call(dev+'/view/updates')['macos_major_updates']
        for choice in (None,True):
            call(agent+'/inventory',token,snapshot(choice))
            assert not candidates()
            assert call(dev+'/view/updates')['eligible_updates']==ordinary
            call(dev+'/patches/major',body=plan,status=409)
        # Old agents and a response from another OS major cannot authorize this transition.
        older=snapshot(False);older['agent_version']='0.8.8'
        call(agent+'/inventory',token,older,status=400)
        wrong=snapshot(False);wrong['macos_major_policy']['major']=25
        call(agent+'/inventory',token,wrong,status=400)
        wrong=snapshot(False);wrong['platform']='linux';wrong['distro_id']='ubuntu'
        call(agent+'/inventory',token,wrong,status=400)
        call(agent+'/inventory',token,snapshot(False))
        assert candidates()==[u]
        assert call(dev+'/view/updates')['eligible_updates']==ordinary
        call(dev+'/patches',body=plan,status=400)
        call(dev+'/patches/major',body={'updates':[u,ordinary[0]]},status=400)
        call(dev+'/patches/major',body={'updates':[dict(u,target='27.1@26B201')]},status=409)
        # Duplicated exact major rows and plain apple major rows cannot bypass review gating.
        dup=snapshot(False);dup['available'].append(offer('apple_major_review','macOS',target))
        call(agent+'/inventory',token,dup);assert not candidates()
        raw=snapshot(False);raw['available']=[offer('apple','macOS',target)]
        call(agent+'/inventory',token,raw);assert not candidates() and not call(dev+'/view/updates')['eligible_updates']
        call(agent+'/inventory',token,snapshot(False))
        # Bulk approval explicitly excludes major even when allowed.
        bulk=call(dev+'/patches/all',body={})['id'];pending=call(agent+'/patches/pending',token)
        assert pending['plan']['updates']==ordinary
        call(dev+'/patches/'+bulk+'/cancel',body={})
        def assign():
            job=call(dev+'/patches/major',body=plan)['id'];return job,agent+'/patches/'+job
        def result(job):return next(x for x in call(dev+'/view/jobs')['patches'] if x['id']==job)
        job,endpoint=assign()
        call(dev+'/patches/all',body={},status=409)
        call(endpoint+'/claim',token,dict(plan=plan,consent=False,network_confirmed=True),status=400)
        call(endpoint+'/claim',token,dict(plan=plan,consent=True,network_confirmed=False),status=400)
        # Employee changes answer after operator approval; pending job is cancelled.
        call(agent+'/inventory',token,snapshot(True))
        assert result(job)['status']=='cancelled'
        call(endpoint+'/claim',token,dict(plan=plan,consent=True,network_confirmed=True),status=409)
        assert call(agent+'/patches/pending',token) is None
        call(agent+'/inventory',token,snapshot(False));job,endpoint=assign()
        # Offer vanished but employee answer unchanged: claim still fails.
        stale=snapshot(False);stale['available']=stale['available'][:-1]
        call(agent+'/inventory',token,stale)
        call(endpoint+'/claim',token,dict(plan=plan,consent=True,network_confirmed=True),status=409)
        call(agent+'/inventory',token,snapshot(False))
        lease=call(endpoint+'/claim',token,dict(plan=plan,consent=True,network_confirmed=True))
        report={'nonce':lease['nonce'],'exit_code':0,'message':'Native finished; reboot needed','inventory_verified':True,'reboot_required':True,'packages':[{'source':'apple','name':'macOS','before':old,'target':target,'after':old}]}
        assert call(endpoint+'/report',token,report)['status']=='reboot_required'
        after=copy.deepcopy(inv);after['os_version']='27.1';after['packages'][0]['version']='27.1@26B201';after['available']=[]
        call(agent+'/inventory',token,after);assert result(job)['status']=='reboot_required'
        after['packages'][0]['version']=target
        call(agent+'/inventory',token,after)
        assert result(job)['status']=='succeeded' and not candidates()
        assert 'macos_major_policy' not in call(dev+'/view/inventory')['inventory']
        print('PASS: developer yes/no/unanswered, independent major approval, no bulk, revocation, stale exact offer, consent, restart/build verification and new-major reset')
    finally:
        p.terminate();p.wait(timeout=10)
