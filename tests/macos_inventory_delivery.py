#!/usr/bin/env python3
"""Real native user agent sends first inventory before scanning Apple catalogue."""
import json, os, socket, subprocess, tempfile, time, urllib.error, urllib.request
from pathlib import Path
assert os.geteuid()!=0,'macOS delivery test must use the employee account'
admin='a'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}';ap='/api/v1/admin'
with tempfile.TemporaryDirectory() as work:
    root=Path(work);root.chmod(0o700)
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',
        ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(root/'test.db'))
    def call(path,body=None):
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),
            headers={'Authorization':'Bearer '+admin,'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=10) as r:return json.loads(r.read())
    with open(root/'server.log','w') as server_log,open(root/'agent.log','w') as agent_log:
        server=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=server_log,stderr=subprocess.STDOUT)
        agent=None
        try:
            for _ in range(60):
                try:
                    if call('/healthz')['status']=='ok':break
                except OSError:time.sleep(.1)
            else:raise AssertionError('server not started')
            reg=call(ap+'/devices',{'label':'Native Mac','platform':'macos'})
            config=root/'agent.json'
            config.write_text(json.dumps(dict(server=base,device_id=reg['device_id'],token=reg['token'],
                allow_local_http=True,interval_seconds=15,inventory_interval_seconds=3600)))
            config.chmod(0o600)
            agent=subprocess.Popen(['target/debug/isec-agent','run','--config',str(config)],stdout=agent_log,stderr=subprocess.STDOUT)
            dev=ap+'/devices/'+reg['device_id']
            version=subprocess.check_output(['/usr/bin/sw_vers','-productVersion'],text=True).strip()
            build=subprocess.check_output(['/usr/bin/sw_vers','-buildVersion'],text=True).strip()
            end=time.monotonic()+45
            while time.monotonic()<end:
                assert agent.poll() is None,'user agent exited'
                i=call(dev+'/view/inventory')['inventory']
                if i and any(x['source']=='apple' and x['name']=='macOS' and x['version']==version+'@'+build for x in i['packages']):break
                time.sleep(.5)
            else:raise AssertionError('no first real macOS inventory within 45 seconds')
            assert 'Initial macOS inventory sent' in (root/'agent.log').read_text()
            print('PASS: native macOS user agent delivered first inventory before full catalogue')
            # Full inventory may report unavailable Apple catalog (no update or
            # network on CI). It must still be delivered without losing Apple OS identity.
            end=time.monotonic()+300
            while time.monotonic()<end:
                assert agent.poll() is None,'user agent exited'
                if 'Inventory sent:' in (root/'agent.log').read_text():
                    i=call(dev+'/view/inventory')['inventory']
                    assert any(x['source']=='apple' and x['name']=='macOS' and x['version']==version+'@'+build for x in i['packages'])
                    assert any(x['source']=='apple_updates' for x in i['sources'])
                    break
                time.sleep(1)
            else:raise AssertionError('full native macOS inventory did not arrive')
            print('PASS: full inventory delivered, Apple source state explicit')
        finally:
            if agent:
                agent.terminate();agent.wait(timeout=10)
            server.terminate();server.wait(timeout=10)
            print((root/'agent.log').read_text()[-4000:])
