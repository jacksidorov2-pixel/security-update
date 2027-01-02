#!/usr/bin/env python3
"""Read-only integration API authentication, bounded export and cursor behavior."""
import json, os, re, socket, sqlite3, subprocess, tempfile, time, tomllib, urllib.error, urllib.request
from pathlib import Path

# Server releases follow the package manifest, independently of AGENT_VERSION.
with Path('Cargo.toml').open('rb') as manifest:
    server_version=tomllib.load(manifest)['package']['version']
assert re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',server_version), 'expected numeric server version'
cli_version=subprocess.check_output(['target/debug/isec-server','--version'],text=True,timeout=10).strip()
assert cli_version==server_version, ('binary/manifest version mismatch',cli_version,server_version)

admin='a'*64
integration='b'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}'

with tempfile.TemporaryDirectory() as work:
    root=Path(work)
    token_file=root/'integration.token'
    token_file.write_text(integration+'\n')
    token_file.chmod(0o600)
    env=dict(os.environ,
        ISEC_ADMIN_TOKEN=admin,
        ISEC_INTEGRATION_TOKEN_FILE=str(token_file),
        ISEC_DB=str(root/'test.db'),
        ISEC_LISTEN=f'127.0.0.1:{port}',
        ISEC_VULN_SYNC='0',
        ISEC_RISK_SYNC='0',
        ISEC_APPLE_SYNC='0')
    env.pop('ISEC_AUDIT_WEBHOOK_FILE',None)
    for slot in range(2,17):
        env.pop(f'ISEC_AUDIT_WEBHOOK_{slot}_FILE',None)
    subscriptions='/api/v1/admin/audit-subscriptions'
    scoped={}
    for route,letter in zip(('summary','events','devices'),'cde'):
        p=root/(route+'.token')
        p.write_text(letter*64+'\n')
        p.chmod(0o600)
        name='ISEC_INTEGRATION_'+route.upper()+'_TOKEN_FILE'
        env.pop(name,None)
        scoped[route]=(name,str(p),letter*64)
    hook=root/'hook'
    hook.write_text('https://n8n.example/webhook/private-test-path\n'+integration+'\n')
    hook.chmod(0o600)
    rejected=subprocess.run(['target/debug/isec-server'],env=dict(env,ISEC_AUDIT_WEBHOOK_FILE=str(hook)),
                            capture_output=True,text=True,timeout=10)
    assert rejected.returncode!=0 and 'separate 64 hex' in rejected.stderr
    assert integration not in rejected.stderr and 'private-test-path' not in rejected.stderr
    def refuse(settings,reason):
        result=subprocess.run(['target/debug/isec-server'],env=settings,
                              capture_output=True,text=True,timeout=10)
        assert result.returncode!=0 and reason in result.stderr
        assert all(secret not in result.stderr for secret in
                   [admin,integration,'private-test-path']+[v[2] for v in scoped.values()])

    summary_name,summary_file,summary_key=scoped['summary']
    events_name,events_file,events_key=scoped['events']
    limited=env.copy()
    del limited['ISEC_INTEGRATION_TOKEN_FILE']
    limited[summary_name]=summary_file
    refuse(dict(limited,ISEC_AUDIT_WEBHOOK_FILE=str(hook)),'requires an events reader')
    refuse({**limited,events_name:summary_file},'must be distinct')
    refuse({**env,summary_name:str(token_file)},'must be distinct')
    conflict=root/'conflict'
    conflict.write_text(admin)
    conflict.chmod(0o600)
    refuse({**env,events_name:str(conflict)},'must differ from the administrator')
    conflict.chmod(0o660)
    refuse({**env,events_name:str(conflict)},'group write')
    link=root/'link'
    link.symlink_to(summary_file)
    refuse({**env,events_name:str(link)},'not a symlink')
    limited[events_name]=events_file
    hook.write_text('https://n8n.example/webhook/private-test-path\n'+summary_key+'\n')
    refuse(dict(limited,ISEC_AUDIT_WEBHOOK_FILE=str(hook)),'separate 64 hex')
    for name,p,_ in scoped.values():
        env[name]=p
    process=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)

    def call(path,token=None,body=None,status=200,method=None):
        headers={'Content-Type':'application/json'}
        if token is not None:headers['Authorization']='Bearer '+token
        data=None if body is None else json.dumps(body).encode()
        request=urllib.request.Request(base+path,data=data,headers=headers,method=method)
        try:
            with urllib.request.urlopen(request,timeout=15) as result:
                assert result.status==status,(path,result.status,status)
                return json.loads(result.read())
        except urllib.error.HTTPError as error:
            assert error.code==status,(path,error.code,status,error.read())
            payload=error.read()
            return json.loads(payload) if payload else None

    try:
        for _ in range(100):
            try:
                health=call('/healthz')
                if health['status']=='ok':break
            except OSError:
                time.sleep(.1)
        else:
            raise AssertionError('server did not start')
        assert health['version']==server_version, ('health/manifest version mismatch',health['version'],server_version)

        call('/api/v1/integrations/v1/summary',status=401)
        call('/api/v1/integrations/v1/summary',admin,status=401)
        call('/api/v1/admin/devices',integration,status=401)
        assert call(subscriptions,admin)=={'items':[]}
        call(subscriptions+'/1',admin,{'paused':True},status=404)
        created=call('/api/v1/admin/devices',admin,{'label':'n8n-fixture','platform':'linux'})
        assert created['device_id']

        summary=call('/api/v1/integrations/v1/summary',integration)
        assert summary['schema_version']==1
        assert summary['server_version']==server_version, ('summary/manifest version mismatch',summary['server_version'],server_version)
        assert summary['fleet']['approved']==1
        assert summary['fleet']['platforms']=={'linux':1}
        assert summary['fleet']['roles']=={'unknown':1}
        assert summary['risk']['approved_devices']==1

        devices=call('/api/v1/integrations/v1/devices?limit=1',integration)
        assert devices['schema_version']==1 and len(devices['items'])==1
        device=devices['items'][0]
        assert device['id']==created['device_id']
        assert device['label']=='n8n-fixture' and device['platform']=='linux'
        assert device['role']=='unknown' and device['online'] is False
        assert set(device)=={'id','label','platform','created_at','last_seen','inventory_at',
                             'online','hostname','os_version','agent_version','role',
                             'environment','arch','inventory_revision'}
        assert devices['next_cursor']==created['device_id']
        assert call('/api/v1/integrations/v1/devices?after_id='+devices['next_cursor'],integration)['items']==[]
        call('/api/v1/integrations/v1/devices?after_id=not-a-uuid',integration,status=400)
        call('/api/v1/integrations/v1/devices?limit=501',integration,status=400)
        call('/api/v1/integrations/v1/devices',integration,{},status=405,method='POST')

        path='/api/v1/integrations/v1/devices'
        call(path,status=401)
        call(path,admin,status=401)
        call(path+'?limit=0',integration,status=400)
        # Fixed UUIDs make the lexical cursor boundary deterministic across runs.
        ids=[f'{prefix}0000000-0000-4000-8000-000000000001' for prefix in 'Aabcdef']
        with sqlite3.connect(env['ISEC_DB']) as db:
            assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='audit_webhook_state'").fetchall()
            db.execute('UPDATE devices SET revoked=1 WHERE id=?',(created['device_id'],))
            db.executemany("INSERT INTO devices(id,label,platform,token_hash,created_at) VALUES(?,?,'linux',randomblob(32),1)",
                           [(uid,'fixture-'+uid[0]) for uid in ids])
            db.execute("INSERT INTO enrollment_keys(id,label,token_hash,created_at,expires_at,max_uses) VALUES('key','fixture',randomblob(32),1,2,1)")
            db.execute("INSERT INTO enrollments(device_id,key_id,state,metadata_json) VALUES(?,'key','pending','{}')",(ids[3],))
            db.execute('UPDATE devices SET archived_at=2 WHERE id=?',(ids[4],))
            db.execute('UPDATE devices SET revoked=1 WHERE id=?',(ids[5],))
        db.close()
        page=call(path+'?limit=1',integration)
        assert page['has_more'] and page['next_cursor']==ids[0]
        page=call(path+'?limit=2&after_id='+page['next_cursor'],integration)
        assert [row['id'] for row in page['items']]==ids[1:3] and page['has_more']
        for cursor in (page['next_cursor'],ids[2].upper(),ids[2].replace('-','')):
            last=call(path+'?limit=500&after_id='+cursor,integration)
            assert [row['id'] for row in last['items']]==[ids[6]]
            assert not last['has_more'] and last['next_cursor']==ids[6]

        first=call('/api/v1/integrations/v1/events?after_id=0&limit=1',integration)
        assert first['schema_version']==1 and len(first['items'])==1
        assert first['next_cursor']==first['items'][-1]['id']
        second=call('/api/v1/integrations/v1/events?after_id='+str(first['next_cursor'])+'&limit=500',integration)
        assert all(item['id']>first['next_cursor'] for item in second['items'])
        call('/api/v1/integrations/v1/events?limit=0',integration,status=400)
        call('/api/v1/integrations/v1/events?limit=501',integration,status=400)
        call('/api/v1/integrations/v1/summary',integration,{},status=405,method='POST')

        contract=call('/api/v1/integrations/v1/openapi.json',integration)
        assert contract['openapi']=='3.1.0'
        assert contract['security']==[{'bearerAuth':[]}]
        assert set(contract['paths'])=={
            '/api/v1/integrations/v1/summary',
            '/api/v1/integrations/v1/events',
            '/api/v1/integrations/v1/devices',
            '/api/v1/integrations/v1/openapi.json'}
        prefix='/api/v1/integrations/v1/'
        for route,(_,_,key) in scoped.items():
            call('/api/v1/admin/devices',key,status=401)
            spec=call(prefix+'openapi.json',key)
            for target in scoped:
                op=spec['paths'][prefix+target]['get']
                assert op['x-required-scope']==target and '403' in op['responses']
                reply=call(prefix+target,key,status=200 if target==route else 403)
                if target!=route:assert reply=={'error':'integration scope required'}
            call(prefix+route,key,{},status=405,method='POST')
        print('PASS: separate read-only token, bounded summary/events/device export, cursors and authenticated OpenAPI')
    finally:
        process.terminate()
        try:process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill();process.wait()
        stderr=process.stderr.read()
        assert integration not in stderr and admin not in stderr

    # Restart without the legacy reader. An events token suffices for the webhook.
    # This fixture never connects to a real receiver.
    hook.write_text('https://127.0.0.1:1/fixture\n'+'f'*64+'\n')
    limited['ISEC_AUDIT_WEBHOOK_FILE']=str(hook)
    second=root/'second'
    second.write_text('https://127.0.0.1:1/other\n'+'f'*64+'\n')
    second.chmod(0o600)
    limited['ISEC_AUDIT_WEBHOOK_16_FILE']=str(second)
    refuse(limited,'duplicate audit webhook')
    second.write_text('https://127.0.0.1:1/fixture\n'+'9'*64+'\n')
    refuse(limited,'duplicate audit webhook')
    second.write_text('https://127.0.0.1:1/other\n'+'9'*64+'\n')
    process=subprocess.Popen(['target/debug/isec-server'],env=limited,stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE,text=True)
    try:
        for _ in range(100):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:
                time.sleep(.1)
        else:
            raise AssertionError('scoped-only startup failed')
        call(prefix+'events',events_key)
        call(prefix+'events',integration,status=401)
        call(prefix+'devices',scoped['devices'][2],status=401)
        call(prefix+'events',summary_key,status=403)
        call(prefix+'summary','f'*64,status=401)
        for token in (None,events_key,summary_key,integration):
            call(subscriptions,token,status=401)
            call(subscriptions+'/16',token,{'paused':True},status=401)
        call(subscriptions+'/2',admin,{'paused':True},status=404)
        items=call(subscriptions,admin)['items']
        assert [x['slot'] for x in items]==[1,16]
        assert all(set(x)=={'slot','paused','delivered','pending','failures','next_try'} for x in items)
        assert not any(x['paused'] for x in items)
        for paused in (True,False):
            for changed in (True,False):
                result=call(subscriptions+'/16',admin,{'paused':paused})
                assert result=={'slot':16,'paused':paused,'changed':changed}
                assert [x['paused'] for x in call(subscriptions,admin)['items']]==[False,paused]
        with sqlite3.connect(env['ISEC_DB']) as conn:
            rows=conn.execute("SELECT action,detail FROM audit WHERE action LIKE 'audit_subscription_%' ORDER BY id").fetchall()
            assert rows==[('audit_subscription_paused','slot=16'),('audit_subscription_resumed','slot=16')]
        conn.close()
        print('PASS: subscription isolation, admin-only control, idempotent audit')
        print('PASS: scoped readers, key separation, legacy removal and events webhook')
    finally:
        process.terminate()
        try:process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill();process.wait()
        stderr=process.stderr.read()
        assert all(key not in stderr for key in (summary_key,events_key,'f'*64,'9'*64,'127.0.0.1:1/other'))
