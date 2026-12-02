#!/usr/bin/env python3
"""End-to-end signed delivery. Never runs actual package updates."""
import json, os, shlex, socket, subprocess, tempfile, time, urllib.request, urllib.error
from pathlib import Path
ADMIN='a'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}'
def call(path,token=None,body=None,status=200,method=None):
    data=json.dumps(body).encode() if body is not None else None
    headers={'Content-Type':'application/json'}
    if token: headers['Authorization']='Bearer '+token
    req=urllib.request.Request(base+path,data=data,headers=headers,method=method or ('POST' if data is not None else 'GET'))
    try:
        with urllib.request.urlopen(req,timeout=10) as r:
            assert r.status==status,(path,r.status,status)
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        assert e.code==status,(path,e.code,status,e.read())
        return None
with tempfile.TemporaryDirectory() as work:
    root=Path(work);key=root/'signing.pem';script=root/'script.sh';bundle=root/'updater.json';marker=root/'executed'
    script.write_text('#!/bin/bash\nprintf OK > '+shlex.quote(str(marker))+'\nexit 0\n')
    subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(key)],check=True)
    subprocess.run(['python3','deploy/publish-updater.py','--script',str(script),'--key',str(key),'--output',str(bundle)],check=True)
    public=json.loads(bundle.read_text())['public_key']
    env=dict(os.environ,ISEC_ADMIN_TOKEN=ADMIN,ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(root/'test.db'),ISEC_UPDATER_BUNDLE=str(bundle))
    p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server did not start')
        ap='/api/v1/admin/devices'
        a=call(ap,ADMIN,{'label':'Test','platform':'linux'})
        b=call(ap,ADMIN,{'label':'Other','platform':'linux'})
        id=a['device_id'];token=a['token'];agent=f'/api/v1/agent/{id}'
        job=call(ap+'/'+id+'/jobs',ADMIN,{'kind':'request_update'})['id'];path=f'{agent}/jobs/{job}/updater'
        call(path,token,status=404);call(path,b['token'],status=401);call(path,status=401)
        lease=call(agent+'/poll',token,{})
        call(agent+'/jobs/'+job+'/result',token,{'nonce':lease['nonce'],'outcome':'awaiting_user','exit_code':None,'message':'Local consent required'})
        assert call(path,token)==json.loads(bundle.read_text())
        if os.getuid()!=0:
            cfg=root/'agent.json'
            cfg.write_text(json.dumps({'server':base,'device_id':id,'token':token,'allow_local_http':True}))
            cfg.chmod(0o600)
            trust=['target/debug/isec-agent','trust-updater','--config',str(cfg),'--key']
            subprocess.run(trust+[public],check=True)
            assert json.loads(cfg.read_text())['updater_public_key']==public
            assert cfg.stat().st_mode & 0o077==0
            assert subprocess.run(trust+['00'*32],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0
            # Refuse the new package before executing anything, then run a harmless signed updater with a real TTY.
            command=shlex.join(['target/debug/isec-agent','update','--config',str(cfg)])
            subprocess.run(['script','-q','-e','-c',command,'/dev/null'],input=b'n\n',check=True,timeout=60)
            assert not marker.exists() and call(agent+'/pending',token)['jobs'][0]['status']=='awaiting_user'
            subprocess.run(['script','-q','-e','-c',command,'/dev/null'],input=b'y\n',check=True,timeout=180)
            assert marker.read_text()=='OK'
            detail=call(ap+'/'+id,ADMIN)
            assert next(j for j in detail['jobs'] if j['id']==job)['status']=='succeeded'
            call(path,token,status=404)
        else:
            call(agent+'/jobs/'+job+'/claim',token,{})
            call(path,token,status=404)
        print('PASS: signed bundle, isolated authorization, explicit trust, consent, real local execution, result')
    finally:
        p.terminate();p.wait(timeout=10)
