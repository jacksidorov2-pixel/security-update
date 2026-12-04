#!/usr/bin/env python3
"""Native launchd starts the actual agent with the delivered production argv."""
import json, os, plistlib, socket, subprocess, tempfile, time, urllib.request
from pathlib import Path
assert os.geteuid()!=0,'macOS delivery test must use the employee account'
assert os.uname().sysname=='Darwin'
admin='a'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}';ap='/api/v1/admin'
binary=Path('target/debug/isec-agent').resolve()
label=f'ru.isec.update.agent.ci.{os.getpid()}'
domain=f'gui/{os.getuid()}'
if subprocess.run(['launchctl','print',domain],capture_output=True).returncode:
    # Hosted macOS may not expose an Aqua session. Exercise launchd's user
    # domain in that case, with precisely the same production argv.
    domain=f'user/{os.getuid()}'
    subprocess.run(['launchctl','print',domain],check=True,stdout=subprocess.DEVNULL)
print('Testing real launchd domain:',domain,flush=True)
service=domain+'/'+label
with tempfile.TemporaryDirectory() as work:
    root=Path(work);root.chmod(0o700)
    home=root/'Employee & QA';home.mkdir(mode=0o700)
    cfgdir=home/'.config/isec-update';cfgdir.mkdir(mode=0o700,parents=True)
    config=cfgdir/'agent.json'
    logs=home/'Library/Logs/ISEC Update';logs.mkdir(mode=0o700,parents=True)
    out=logs/'agent.log';err=logs/'agent.err.log'
    plist=root/'agent.plist'
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_APPLE_SYNC='0',
        ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(root/'test.db'))
    def call(path,body=None):
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),
            headers={'Authorization':'Bearer '+admin,'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=10) as r:return json.loads(r.read())
    def content(path):
        return path.read_text(errors='replace') if path.exists() else ''
    def launch(data):
        plist.write_bytes(plistlib.dumps(data));plist.chmod(0o600)
        subprocess.run(['plutil','-lint',plist],check=True)
        subprocess.run(['launchctl','bootstrap',domain,plist],check=True,timeout=30)
    def stop():
        subprocess.run(['launchctl','bootout',service],capture_output=True,timeout=30)
    def live():
        status=subprocess.check_output(['launchctl','print',service],text=True,timeout=10)
        assert 'state = running' in status,status
    with open(root/'server.log','w') as server_log:
        server=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=server_log,stderr=subprocess.STDOUT)
        try:
            for _ in range(60):
                try:
                    if call('/healthz')['status']=='ok':break
                except OSError:time.sleep(.1)
            else:raise AssertionError('server not started')
            reg=call(ap+'/devices',{'label':'Native Mac LaunchAgent','platform':'macos'})
            config.write_text(json.dumps(dict(server=base,device_id=reg['device_id'],token=reg['token'],
                allow_local_http=True,interval_seconds=15,inventory_interval_seconds=3600)))
            config.chmod(0o600)
            # Render the code actually delivered by the built server, not a
            # hand-written command that could bypass the original installer bug.
            script=urllib.request.urlopen(base+'/install.sh',timeout=10).read()
            def embedded(marker):
                return script.split(b"<<'"+marker+b"'\n",1)[1].split(b"\n"+marker+b"\n",1)[0]
            template=root/'template.plist';template.write_bytes(embedded(b'ISEC_MAC_AGENT'))
            renderer=root/'render.pl';renderer.write_bytes(embedded(b'ISEC_MAC_RENDER'))
            raw=subprocess.check_output(['/usr/bin/perl',renderer,template,home])
            data=plistlib.loads(raw)
            assert data['ProgramArguments']==['/Library/PrivilegedHelperTools/ru.isec.update.agent','run','--config',str(config)],data
            assert data['StandardOutPath']==str(out) and data['StandardErrorPath']==str(err)
            # Unique disposable label and debug executable avoid modifying
            # real installations. All other production argv are unmodified.
            data['Label']=label;data['ProgramArguments'][0]=str(binary)
            if domain.startswith('user/'):data.pop('LimitLoadToSessionType',None)
            launch(data)
            dev=ap+'/devices/'+reg['device_id']
            version=subprocess.check_output(['/usr/bin/sw_vers','-productVersion'],text=True).strip()
            build=subprocess.check_output(['/usr/bin/sw_vers','-buildVersion'],text=True).strip()
            end=time.monotonic()+45
            while time.monotonic()<end:
                assert 'unexpected arguments' not in content(err),content(err)
                i=call(dev+'/view/inventory')['inventory']
                if i and any(x['source']=='apple' and x['name']=='macOS' and x['version']==version+'@'+build for x in i['packages']):break
                time.sleep(.5)
            else:raise AssertionError('no first real macOS inventory within 45 seconds')
            assert 'Initial macOS inventory sent' in content(out)
            assert 'Background agent started' in content(out)
            live()
            print('PASS: real macOS launchd job delivered first inventory before full catalogue',flush=True)
            end=time.monotonic()+570
            while time.monotonic()<end:
                live()
                if 'Inventory sent:' in content(out):
                    i=call(dev+'/view/inventory')['inventory']
                    assert any(x['source']=='apple' and x['name']=='macOS' and x['version']==version+'@'+build for x in i['packages'])
                    assert any(x['source']=='apple_updates' for x in i['sources'])
                    break
                time.sleep(1)
            else:raise AssertionError('full native macOS inventory did not arrive')
            print('PASS: full inventory delivered automatically and Apple source state explicit',flush=True)
            # KeepAlive restarts an older malformed on-disk plist after the
            # signed binary alone has changed. Only the known stale placeholder
            # is accepted; unexpected extra args are rejected by Rust tests.
            stop();out.write_text('');err.write_text('')
            data['ProgramArguments'].append('/Users/REPLACE_ME/.config/isec-update/agent.json')
            launch(data)
            end=time.monotonic()+30
            while time.monotonic()<end:
                if 'Background agent started' in content(out) and 'Collecting full macOS inventory' in content(out):
                    break
                time.sleep(.5)
            else:raise AssertionError('legacy launchd argv did not start background agent')
            assert 'Legacy macOS LaunchAgent placeholder ignored' in content(err)
            assert 'unexpected arguments' not in content(err)
            live()
            print('PASS: legacy extra template argument survives a binary-only update and starts inventory',flush=True)
        finally:
            stop()
            server.terminate();server.wait(timeout=10)
            print(content(out)[-4000:]);print(content(err)[-4000:])
