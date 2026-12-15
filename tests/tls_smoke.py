#!/usr/bin/env python3
"""Exercise the built-in HTTPS listener with a temporary CA, separate routes and a real agent."""
import json
import hashlib
import lzma
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sqlite3
from http.client import BadStatusLine
import os
import socket
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ADMIN = 'a' * 64
INGEST = 'i' * 64
SERVER_VERSION = subprocess.check_output(['target/debug/isec-server','--version'],text=True).strip()
CURRENT_VERSION = subprocess.check_output(['target/debug/isec-agent','--version'],text=True).strip()
assert CURRENT_VERSION == Path('AGENT_VERSION').read_text().strip()
major, minor, patch_version = map(int,CURRENT_VERSION.split('.'))
NEXT_VERSION = f'{major}.{minor}.{patch_version+1}'
BROKEN_VERSION = f'{major}.{minor}.{patch_version+2}'

def available_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

def openssl(*args):
    subprocess.run(['openssl', *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def call(base, path, token=None, body=None, status=200, context=None, method=None, extra_headers=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(base + path, data=data, headers=headers,
                                 method=method or ('POST' if data is not None else 'GET'))
    try:
        with urllib.request.urlopen(req, timeout=5, context=context) as resp:
            assert resp.status == status
            content = resp.read()
            return json.loads(content) if 'application/json' in resp.headers.get('Content-Type', '') else content
    except urllib.error.HTTPError as err:
        assert err.code == status, (path, err.code, status, err.read())
        return None

def verify_interrupted_transfer(root, script, compressed):
    """Use the served Bash downloader, with an intentionally broken TLS connection."""
    helper=script.decode().split('download_agent() {',1)[1].split('\nmain() {',1)[0]
    command='download_agent() {'+helper+'\ndownload_agent "$@"'
    attempts=[]
    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1'
        def log_message(self, *args): pass
        def do_GET(self):
            value=self.headers.get('Range'); attempts.append(value)
            if len(attempts)==1:
                self.send_response(200)
                self.send_header('Content-Length',str(len(compressed)))
                self.end_headers(); self.wfile.write(compressed[:1234]); self.wfile.flush()
                self.close_connection=True
                self.connection.shutdown(socket.SHUT_RDWR)
            else:
                assert value=='bytes=1234-',value
                self.send_response(206)
                self.send_header('Content-Length',str(len(compressed)-1234))
                self.send_header('Content-Range',f'bytes 1234-{len(compressed)-1}/{len(compressed)}')
                self.end_headers(); self.wfile.write(compressed[1234:]); self.wfile.flush()
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root/'server.pem',root/'server.key')
    server.socket=context.wrap_socket(server.socket,server_side=True)
    th=threading.Thread(target=server.serve_forever,daemon=True); th.start()
    try:
        out=root/'interrupted-agent.xz'; auth=root/'transfer-test-auth'; auth.write_text('Authorization: Bearer test-fixture\n')
        result=subprocess.run(['bash','-c',command,'download',f'https://127.0.0.1:{server.server_port}/binary',str(out),str(auth)],
            env=dict(os.environ,CURL_CA_BUNDLE=str(root/'ca.pem')),timeout=25,capture_output=True,text=True)
        assert result.returncode==0,result.stderr
        assert len(attempts)==2 and attempts[1]=='bytes=1234-',attempts
        assert out.read_bytes()==compressed
    finally:
        server.shutdown(); server.server_close(); th.join(timeout=3)

def verify_install_api(root, http, https, tls, manifest, candidate):
    kp='/api/v1/admin/enrollment-keys'
    key=call(http,kp,ADMIN,{'label':'installer integration test','ttl_minutes':60,'max_uses':1})
    mt='/install/manifest/x86_64'
    bt='/install/binary/'+manifest['sha256']
    script=tls('/install.sh')
    assert b'@@USER_UNIT@@' not in script and b'@@UPDATER_UNIT@@' not in script and b'@@UPDATER_TIMER@@' not in script and b'@@SUPERVISOR@@' not in script
    assert b'--defer-inventory' in script and b'--version' in script
    subprocess.run(['bash','-n'],input=script,check=True)
    tls(mt,status=401)
    tls(bt,status=401)
    tls(mt,token='0'*64,status=401)
    tls('/install/manifest/aarch64',token=key['key'],status=409)
    tls('/install/binary/'+'0'*64,token=key['key'],status=409)
    response=tls(mt,token=key['key'])
    assert response==manifest
    b=tls(bt,token=key['key'])
    assert b==Path(candidate).read_bytes() and hashlib.sha256(b).hexdigest()==manifest['sha256'] and len(b)==manifest['size']
    xz=bt+'/xz'
    tls(xz,status=401)
    tls(xz,token='0'*64,status=401)
    tls('/install/binary/'+'0'*64+'/xz',token=key['key'],status=409)
    compressed=tls(xz,token=key['key'])
    assert lzma.decompress(compressed)==b and len(compressed)<len(b)
    assert tls(xz,token=key['key'],status=206,extra_headers={'Range':'bytes=1234-'})==compressed[1234:]
    assert tls(xz,token=key['key'],status=206,extra_headers={'Range':'bytes=0-63'})==compressed[:64]
    tls(xz,token=key['key'],status=416,extra_headers={'Range':f'bytes={len(compressed)}-'})
    # Resume a partial file using the actual HTTPS endpoint and the real script helper.
    helper=script.decode().split('download_agent() {',1)[1].split('\nmain() {',1)[0]
    part=root/'resumed-agent.xz'; part.write_bytes(compressed[:1234])
    auth=root/'installer-auth'; auth.write_text('Authorization: Bearer '+key['key']+'\n'); auth.chmod(0o600)
    subprocess.run(['bash','-c','download_agent() {'+helper+'\ndownload_agent "$@"','download',https+xz,str(part),str(auth)],
                   env=dict(os.environ,CURL_CA_BUNDLE=str(root/'ca.pem')),check=True,timeout=25)
    assert part.read_bytes()==compressed
    verify_interrupted_transfer(root,script,compressed)
    # Run the production bounded decompressor and verify it rejects altered data.
    unpack=root/'installer-unpack'; unpack.mkdir(); (unpack/'manifest.json').write_text(json.dumps(manifest)); (unpack/'agent.xz').write_bytes(compressed)
    code='import hashlib,json,lzma,pathlib,sys'+script.decode().split('import hashlib,json,lzma,pathlib,sys',1)[1].split('\nPY',1)[0]
    subprocess.run(['python3','-c',code,str(unpack)],check=True)
    assert (unpack/'agent').read_bytes()==b
    (unpack/'agent.xz').write_bytes(lzma.compress(b[:-1]+bytes([b[-1]^1])))
    assert subprocess.run(['python3','-c',code,str(unpack)],capture_output=True).returncode!=0
    print(f'PASS: compressed installer {len(b)} -> {len(compressed)} bytes, HTTPS resume, interrupted connection retry, size and digest enforcement',flush=True)
    (root/'installer-pub.der').write_bytes(bytes.fromhex('302a300506032b6570032100'+manifest['public_key']))
    (root/'installer.sig').write_bytes(bytes.fromhex(manifest['signature']))
    payload='ISEC-AGENT-RELEASE-V1\n'+manifest['version']+'\nlinux\n'+manifest['arch']+'\n'+str(manifest['size'])+'\n'+manifest['sha256']+'\n'
    (root/'installer.payload').write_text(payload)
    openssl('pkeyutl','-verify','-pubin','-inkey',str(root/'installer-pub.der'),'-keyform','DER','-rawin','-in',str(root/'installer.payload'),'-sigfile',str(root/'installer.sig'))
    assert next(k for k in call(http,kp,ADMIN)['keys'] if k['id']==key['id'])['uses']==0
    # The download itself must never consume the key. Exercise enrollment of a real agent.
    keyfile=root/'install-enrollment.key'; keyfile.write_text(key['key']); keyfile.chmod(0o600)
    cfg=root/'installed-agent.json'
    subprocess.run([candidate,'enroll','--server',https,'--ca-certificate',str(root/'ca.pem'),'--config',str(cfg),'--key-file',str(keyfile),'--defer-inventory'],check=True,timeout=60)
    assert next(k for k in call(http,kp,ADMIN)['keys'] if k['id']==key['id'])['uses']==1
    tls(mt,token=key['key'],status=401)
    tls(xz,token=key['key'],status=401)
    enrolled=json.loads(cfg.read_text())
    assert tls('/api/v1/agent/'+enrolled['device_id']+'/status',token=enrolled['token'])['approval']=='pending'
    revoked=call(http,kp,ADMIN,{'label':'revoked test','ttl_minutes':60,'max_uses':1})
    call(http,kp+'/'+revoked['id']+'/revoke',ADMIN,{})
    tls(mt,token=revoked['key'],status=401)
    tls(xz,token=revoked['key'],status=401)
    expired=call(http,kp,ADMIN,{'label':'expired test','ttl_minutes':60,'max_uses':1})
    with sqlite3.connect(root/'test.db') as db:
        db.execute('UPDATE enrollment_keys SET expires_at=0 WHERE id=?',(expired['id'],))
    tls(mt,token=expired['key'],status=401)
    tls(xz,token=expired['key'],status=401)
    print('PASS: HTTPS installer script, published Ed25519 signature, exact binary SHA-256, enrollment key limits and actual registration',flush=True)

def verify_managed_update(root, ca, http, https, device, tls):
    """Run the same fixed-path, root-only command as the timer on an ephemeral CI runner."""
    candidate = os.environ.get('ISEC_MANAGED_TEST_BINARY')
    if not candidate:
        return
    assert os.environ.get('GITHUB_ACTIONS') == 'true', 'privileged integration test is CI-only'
    assert subprocess.check_output([candidate,'--version'],text=True).strip() == NEXT_VERSION
    installed = Path('/usr/local/bin/isec-agent')
    previous = Path('/usr/local/bin/isec-agent.previous')
    good = Path('/usr/local/bin/isec-agent.known-good')
    supervisor = Path.cwd()/'deploy/isec-agent-supervisor.sh'
    payload = Path('/usr/local/bin/isec-agent.payload')
    installed_supervisor = Path('/usr/local/bin/isec-agent-supervisor')
    unit = Path('/etc/systemd/system/isec-agent-updater.service')
    protected = Path('/etc/isec-update')
    for path in (installed, previous, good, protected, payload, installed_supervisor, unit):
        assert not os.path.lexists(path), f'refusing to overwrite {path}'
    def sudo(*args, check=True):
        return subprocess.run(['sudo','-n',*map(str,args)], check=check, timeout=90)
    signing=root/'release-key'
    published=root/'agent-releases'
    subprocess.run(['target/debug/isec-server','release-keygen',str(signing)],check=True)
    subprocess.run(['target/debug/isec-server','sign-agent-release',str(signing/'private.pkcs8'),candidate,NEXT_VERSION,'x86_64',str(published)],check=True)
    manifest=json.loads((published/'current.json').read_text())
    ap='/api/v1/admin/devices/'+device['device_id']
    cfg=root/'root-updater.json'
    cfg.write_text(json.dumps(dict(device,ca_certificate='/etc/isec-update/server-ca.pem')))
    cfg.chmod(0o600)
    old=Path('target/debug/isec-agent')
    # Hosted CI images can have developer-writable /usr/local directories.
    # Temporarily establish production-style ownership only in this disposable
    # runner; never relax the program's production trust checks.
    changed=[]
    try:
        for directory in (Path('/usr/local'),Path('/usr/local/bin')):
            m=directory.lstat()
            assert stat.S_ISDIR(m.st_mode), f'not a real directory: {directory}'
            print(f'CI trust directory {directory}: uid={m.st_uid} gid={m.st_gid} mode={stat.S_IMODE(m.st_mode):o}',flush=True)
            if m.st_uid!=0 or m.st_mode&0o022:
                changed.append((directory,m.st_uid,m.st_gid,stat.S_IMODE(m.st_mode)))
                sudo('chown','root:root',directory)
                sudo('chmod',f'{stat.S_IMODE(m.st_mode)&~0o022:o}',directory)
        sudo('install','-d','-o','root','-g','root','-m','755',protected)
        sudo('install','-o','root','-g','root','-m','644',ca,protected/'server-ca.pem')
        sudo('install','-o','root','-g','root','-m','600',cfg,protected/'agent-updater.json')
        sudo('install','-o','root','-g','root','-m','755',old,installed)
        assert subprocess.run([str(installed),'managed-update'],capture_output=True,timeout=10).returncode!=0
        assert not (protected/'agent-release.pub').exists()
        # First use cannot invent a key. Then publish it only on the server.
        signing_path='/api/v1/agent/'+device['device_id']+'/releases/signing-key'
        tls(signing_path,status=401)
        tls(signing_path,token=device['token'],status=409)
        assert sudo(installed,'managed-update',check=False).returncode!=0
        assert not (protected/'agent-release.pub').exists()
        server_pub=published/'agent-release.pub'
        server_pub.write_bytes((signing/'agent-release.pub').read_bytes())
        assert tls(signing_path,token=device['token'])=={'public_key':manifest['public_key']}
        verify_install_api(root,http,https,tls,manifest,candidate)
        sudo(installed,'managed-update')  # auto-pin and actual heartbeat
        local_pub=protected/'agent-release.pub'
        assert local_pub.read_bytes()==server_pub.read_bytes()
        assert local_pub.stat().st_uid==0 and stat.S_IMODE(local_pub.stat().st_mode)==0o644
        assert call(http,ap,ADMIN)['release_catalog']['eligible']
        # A subsequently changed server key must never replace a pinned key.
        server_pub.write_text('0'*64+'\n')
        sudo(installed,'managed-update')
        assert local_pub.read_text().strip()==manifest['public_key']
        server_pub.write_bytes((signing/'agent-release.pub').read_bytes())
        # A fresh current-version installation still works under the current supervisor.
        sudo('bash',supervisor)
        assert good.read_bytes()==old.read_bytes()
        # Simulate the original unit left on a station upgraded remotely.
        legacy = root/'legacy.service'
        legacy.write_text('[Service]\nExecStart=/usr/local/bin/isec-agent managed-update\nProtectSystem=strict\nReadWritePaths=/usr/local/bin /etc/isec-update\n')
        sudo('install','-o','root','-g','root','-m','644',legacy,unit)
        sudo(installed,'managed-update')
        entry_bytes=installed.read_bytes()
        assert entry_bytes.startswith(b'#!/bin/bash\n# ISEC_STABLE_ENTRYPOINT_V1\n')
        assert entry_bytes==(Path.cwd()/'deploy/isec-agent-entrypoint.sh').read_bytes()
        assert installed_supervisor.read_bytes()==supervisor.read_bytes()
        assert payload.read_bytes()==old.read_bytes()
        assert good.read_bytes()==old.read_bytes()
        assert unit.read_bytes()==legacy.read_bytes()
        row=next(d for d in call(http,'/api/v1/admin/agents',ADMIN)['devices'] if d['id']==device['device_id'])
        assert row['managed_updater']['supervisor']=='configured'
        assert subprocess.check_output([str(installed),'--version'],text=True).strip()==CURRENT_VERSION
        print('PASS: existing systemd unit migrated automatically without modification',flush=True)
        # Run the actual headless service while the signed payload is replaced.
        # The production unit is used with a disposable account and state directory.
        account_upgrade='isec-ci-upgrade'
        home_upgrade=Path('/run/isec-ci-upgrade')
        unit_upgrade=Path('/run/systemd/system/isec-ci-upgrade.service')
        assert not any(os.path.lexists(p) for p in (home_upgrade,unit_upgrade))
        assert subprocess.run(['getent','passwd',account_upgrade],capture_output=True).returncode!=0
        sudo('useradd','--system','--user-group','--home-dir',home_upgrade,'--shell','/usr/sbin/nologin','--no-create-home',account_upgrade)
        try:
            for directory in (home_upgrade,home_upgrade/'.config',home_upgrade/'.config/isec-update'):
                sudo('install','-d','-o',account_upgrade,'-g',account_upgrade,'-m','700',directory)
            service_cfg=root/'upgrade-headless.json'
            service_cfg.write_text(json.dumps(dict(device,ca_certificate='/etc/isec-update/server-ca.pem',interval_seconds=15,inventory_interval_seconds=60)))
            service_cfg.chmod(0o600)
            sudo('install','-o',account_upgrade,'-g',account_upgrade,'-m','600',service_cfg,home_upgrade/'.config/isec-update/agent.json')
            service_template=(Path.cwd()/'deploy/isec-agent-headless.service').read_text()
            service_source=root/'upgrade-headless.service'
            service_source.write_text(service_template.replace('/var/lib/isec-agent-headless',str(home_upgrade)).replace('User=isec-agent-headless','User='+account_upgrade).replace('Group=isec-agent-headless','Group='+account_upgrade))
            sudo('install','-o','root','-g','root','-m','644',service_source,unit_upgrade)
            sudo('systemctl','daemon-reload')
            sudo('systemctl','start',unit_upgrade.name)
            def service_pid():
                return int(subprocess.check_output(['systemctl','show',unit_upgrade.name,'-p','MainPID','--value'],text=True).strip())
            old_pid=service_pid()
            assert old_pid>1
            old_inode=os.stat(payload).st_ino
            # Wait for the entrypoint to exec the original payload, not the shell.
            deadline=time.monotonic()+15
            while time.monotonic()<deadline:
                p=subprocess.run(['sudo','-n','stat','-Lc','%i',f'/proc/{old_pid}/exe'],capture_output=True,text=True)
                if p.returncode==0 and p.stdout.strip()==str(old_inode):break
                time.sleep(.2)
            else:raise AssertionError('headless service did not execute old payload')
            job=call(http,ap+'/releases',ADMIN,{'sha256':manifest['sha256']})
            sudo(installed,'managed-update')  # unchanged legacy command now calls supervisor
            new_inode=os.stat(payload).st_ino
            assert new_inode!=old_inode
            deadline=time.monotonic()+90
            while time.monotonic()<deadline:
                new_pid=service_pid()
                if new_pid>1 and new_pid!=old_pid:
                    p=subprocess.run(['sudo','-n','stat','-Lc','%i',f'/proc/{new_pid}/exe'],capture_output=True,text=True)
                    if p.returncode==0 and p.stdout.strip()==str(new_inode):break
                time.sleep(.5)
            else:raise AssertionError('headless service did not restart into signed payload')
            sudo('systemctl','is-active','--quiet',unit_upgrade.name)
            print('PASS: running unprivileged headless systemd service automatically restarted into signed payload',flush=True)
        finally:
            sudo('systemctl','stop',unit_upgrade.name,check=False)
            sudo('rm','-f',unit_upgrade,check=False)
            sudo('systemctl','daemon-reload',check=False)
            sudo('userdel',account_upgrade,check=False)
            sudo('rm','-rf',home_upgrade,check=False)
        assert subprocess.check_output([str(installed),'--version'],text=True).strip()==NEXT_VERSION
        assert payload.read_bytes()==Path(candidate).read_bytes()
        assert installed.read_bytes()==entry_bytes
        assert unit.read_bytes()==legacy.read_bytes()
        assert previous.read_bytes()==old.read_bytes()
        rs=call(http,ap,ADMIN)['agent_releases']
        assert next(x for x in rs if x['id']==job['id'])['status']=='installed_pending_restart'
        sudo(installed,'managed-update')  # next timer confirms new executable
        detail=call(http,ap,ADMIN)
        assert detail['release_catalog']['managed_updater']['version']==NEXT_VERSION
        assert next(x for x in detail['agent_releases'] if x['id']==job['id'])['status']=='succeeded'
        print(f'PASS: real root-only headless {CURRENT_VERSION} -> {NEXT_VERSION} HTTPS auto-pin, immutable trust, agent replacement, backup and verified next execution',flush=True)
        assert good.read_bytes()==Path(candidate).read_bytes()
        # Actual root updater checks fixed paths via HTTPS. Even successful
        # readiness must not remove files, disable units or revoke credentials.
        preflight='/api/v1/admin/agents/removal-preflight'
        def removal_summary():
            return call(http,ap,ADMIN)['release_catalog']['removal_preflight']
        assert removal_summary()['supported'] is True
        timer=Path('/etc/systemd/system/isec-agent-updater.timer')
        headless=Path('/etc/systemd/system/isec-agent-headless.service')
        marker=protected/'headless-mode'
        assert not any(os.path.lexists(v) for v in (timer,headless,marker))
        def check_preflight():
            unit_before=unit.read_bytes()
            result=call(http,preflight,ADMIN,{'device_ids':[device['device_id']]})
            assert result['created']==1 and result['execution_enabled'] is False
            sudo(installed,'managed-update')
            latest=removal_summary()['latest']
            assert latest['id']==result['results'][0]['id']
            assert not call(http,ap,ADMIN)['device']['revoked']
            assert installed.read_bytes()==entry_bytes and payload.read_bytes()==Path(candidate).read_bytes()
            assert unit.read_bytes()==unit_before and good.read_bytes()==Path(candidate).read_bytes()
            return latest
        blocked=check_preflight()
        assert blocked['status']=='blocked' and blocked['result']['layout']=='desktop' and blocked['result']['updater_timer_present'] is False,blocked
        try:
            sudo('install','-o','root','-g','root','-m','644',Path.cwd()/'deploy/isec-agent-updater.timer',timer)
            ready=check_preflight()
            assert ready['status']=='checked' and ready['result']['layout']=='desktop',ready
            mark=root/'headless-marker';mark.write_text('v1\n')
            sudo('install','-o','root','-g','root','-m','600',mark,marker)
            sudo('install','-o','root','-g','root','-m','644',Path.cwd()/'deploy/isec-agent-headless.service',headless)
            ready=check_preflight()
            assert ready['status']=='checked' and ready['result']['layout']=='headless' and ready['result']['system_service_present'],ready
            assert timer.is_file() and headless.is_file() and marker.is_file()
            print('PASS: real root-only removal readiness over HTTPS, desktop/headless layouts, missing component, unchanged binary/service/config and credentials',flush=True)
        finally:
            sudo('rm','-f',timer,headless,marker,check=False)
        # A valid signature and embedded version do not prove executable
        # startup. Deliberately sign an invalid ELF fixture on disposable CI.
        broken=root/'invalid-agent'
        b=bytearray(64);b[:7]=b'\x7fELF\x02\x01\x01';b[16:18]=(3).to_bytes(2,'little');b[18:20]=(62).to_bytes(2,'little')
        broken.write_bytes(b+b'\0ISEC-AGENT-IDENTITY-V1:'+BROKEN_VERSION.encode()+b'\0')
        subprocess.run(['target/debug/isec-server','sign-agent-release',str(signing/'private.pkcs8'),str(broken),BROKEN_VERSION,'x86_64',str(published)],check=True)
        bad_manifest=json.loads((published/'current.json').read_text())
        bad_job=call(http,ap+'/releases',ADMIN,{'sha256':bad_manifest['sha256']})
        assert sudo(installed,'managed-update',check=False).returncode!=0
        assert payload.read_bytes()==Path(candidate).read_bytes()
        assert installed.read_bytes()==entry_bytes
        assert unit.read_bytes()==legacy.read_bytes()
        assert good.read_bytes()==Path(candidate).read_bytes()
        bad_result=next(x for x in call(http,ap,ADMIN)['agent_releases'] if x['id']==bad_job['id'])
        assert bad_result['status']=='failed' and 'last-known-good restored' in bad_result['message'],bad_result
        # Recovery remains possible if the installed file disappears between runs.
        sudo('rm','-f',payload)
        assert sudo(installed,'managed-update',check=False).returncode!=0
        assert payload.read_bytes()==Path(candidate).read_bytes()
        assert installed.read_bytes()==entry_bytes
        assert unit.read_bytes()==legacy.read_bytes()
        print('PASS: independent supervisor restored signed-but-unlaunchable agent, reported rollback, recovered missing executable',flush=True)

        # Real local removal on the disposable systemd runner. The same
        # signed agent is used, with a dedicated account and standard units.
        account='isec-agent-headless'
        home=Path('/var/lib/isec-agent-headless')
        timer=Path('/etc/systemd/system/isec-agent-updater.timer')
        headless=Path('/etc/systemd/system/isec-agent-headless.service')
        marker=protected/'headless-mode'
        lockfile=protected/'install.lock'
        recovery=protected/'headless-removal-helper'
        removal_state=protected/'headless-removal-state.json'
        assert not any(os.path.lexists(v) for v in (home,timer,headless,marker,recovery,removal_state))
        assert subprocess.run(['getent','passwd',account],capture_output=True).returncode!=0
        assert subprocess.run(['getent','group',account],capture_output=True).returncode!=0
        created=False
        try:
            sudo('useradd','--system','--user-group','--home-dir',home,'--shell','/usr/sbin/nologin','--no-create-home',account)
            created=True
            for directory in (home,home/'.config',home/'.config/isec-update'):
                sudo('install','-d','-o',account,'-g',account,'-m','700',directory)
            user_cfg=home/'.config/isec-update/agent.json'
            sudo('install','-o',account,'-g',account,'-m','600',cfg,user_cfg)
            sentinel=root/'keep';sentinel.write_text('non-agent data')
            sudo('install','-o',account,'-g',account,'-m','600',sentinel,home/'keep')
            mark=root/'headless-marker';mark.write_text('v1\n')
            sudo('install','-o','root','-g','root','-m','600',mark,marker)
            for name,dst in [('isec-agent-headless.service',headless),('isec-agent-updater.service',unit),('isec-agent-updater.timer',timer)]:
                sudo('install','-o','root','-g','root','-m','644',Path.cwd()/'deploy'/name,dst)
            sudo('systemctl','daemon-reload')
            sudo('systemctl','enable',headless.name,timer.name)
            sudo('systemctl','start',headless.name)
            sudo('systemctl','is-active','--quiet',headless.name)
            agent_route='/api/v1/agent/'+device['device_id']
            # The server mode signal is also sent by the actual running unit.
            tls(agent_route+'/inventory',token=device['token'],body=dict(protocol=1,agent_version=NEXT_VERSION,platform='linux',hostname='headless-removal-ci',os_version='Ubuntu 24.04',arch='x86_64',distro_id='ubuntu',distro_version='24.04',native_apt=True,packages=[dict(source='apt',name='ubuntu-server',version='1')],available=[],sources=[dict(source='apt',state='ok',detail='verified'),dict(source='agent_mode',state='ok',detail='headless_inventory_only')],reboot_required=False))
            sudo(installed,'managed-update')
            ready=check_preflight()
            assert ready['status']=='checked' and ready['result']['layout']=='headless',ready
            assert call(http,ap,ADMIN)['release_catalog']['headless_removal']['eligible']
            permit=call(http,ap+'/headless-removal',ADMIN,{'preflight_id':ready['id'],'confirmation':'REMOVE_HEADLESS'})
            assert permit['status']=='awaiting_local'
            # Piped input is not authorization, even with root.
            assert sudo(installed,'remove-headless',check=False).returncode!=0
            assert installed.exists() and unit.exists() and headless.exists()
            # script provides a real PTY; no test-only bypass in production.
            result=subprocess.run(['script','-q','-e','-c','sudo -n /usr/local/bin/isec-agent remove-headless','/dev/null'],
                input='REMOVE '+device['device_id']+'\n',text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=240)
            print(result.stdout[-5000:],flush=True)
            assert result.returncode==0,result.stdout
            for item in (installed,payload,previous,good,installed_supervisor,unit,timer,headless,protected/'agent-updater.json',recovery,removal_state):
                assert not os.path.lexists(item),f'removal left {item}'
            assert marker.is_file() and local_pub.is_file()
            sudo('test','!','-e',user_cfg)
            sudo('test','-f',home/'keep')
            assert subprocess.run(['getent','passwd',account],capture_output=True).returncode==0
            for name in (headless.name,timer.name,unit.name):
                assert subprocess.run(['systemctl','is-active','--quiet',name]).returncode!=0
            detail=call(http,ap,ADMIN)
            assert detail['device']['revoked'] and detail['release_catalog']['headless_removal']['latest']['status']=='core_removed'
            tls(agent_route+'/status',token=device['token'],status=401)
            print('PASS: real headless systemd deinstallation with local PTY, fixed file removal, preserved non-agent data, acknowledged report and revoked token',flush=True)
        finally:
            sudo('systemctl','stop',timer.name,unit.name,headless.name,check=False)
            sudo('systemctl','disable',timer.name,headless.name,check=False)
            sudo('rm','-f',timer,headless,marker,recovery,removal_state,check=False)
            sudo('systemctl','daemon-reload',check=False)
            if created:
                sudo('userdel',account,check=False)
                sudo('rm','-rf',home,check=False)


    finally:
        sudo('rm','-f',installed,previous,good,payload,installed_supervisor,unit,check=False)
        sudo('rm','-rf',protected,check=False)
        for directory,uid,gid,mode in reversed(changed):
            sudo('chown',f'{uid}:{gid}',directory,check=False)
            sudo('chmod',f'{mode:o}',directory,check=False)

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    ca, ca_key = root/'ca.pem', root/'ca.key'
    cert, key, csr, ext = root/'server.pem', root/'server.key', root/'server.csr', root/'ext.cnf'
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=ISEC Test CA',
            '-addext','basicConstraints=critical,CA:TRUE',
            '-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',str(ca_key),'-out',str(ca))
    openssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=localhost','-keyout',str(key),'-out',str(csr))
    ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n')
    openssl('x509','-req','-in',str(csr),'-CA',str(ca),'-CAkey',str(ca_key),'-CAcreateserial',
            '-days','1','-extfile',str(ext),'-out',str(cert))
    openssl('verify','-x509_strict','-purpose','sslserver','-verify_ip','127.0.0.1','-CAfile',str(ca),str(cert))
    key.chmod(0o600)
    # Reserve separate port numbers; both listeners are loopback in CI.
    local, external = available_port(), available_port()
    while external == local:
        external = available_port()
    portal_port=available_port()
    while portal_port in (local,external):
        portal_port=available_port()
    env = dict(os.environ, ISEC_ADMIN_TOKEN=ADMIN, ISEC_VULN_SYNC='0',
               ISEC_LISTEN=f'127.0.0.1:{local}', ISEC_DB=str(root/'test.db'),
               ISEC_HTTPS_LISTEN=f'127.0.0.1:{external}',
               ISEC_PORTAL_HTTPS_LISTEN=f'127.0.0.1:{portal_port}',
               ISEC_TLS_CERT=str(cert), ISEC_TLS_KEY=str(key))
    http, https = f'http://127.0.0.1:{local}', f'https://127.0.0.1:{external}'
    context = ssl.create_default_context(cafile=str(ca))
    def tls(path, **kw):
        return call(https, path, context=context, **kw)
    def portal(path, **kw):
        return call(f'https://127.0.0.1:{portal_port}',path,context=context,**kw)
    # Partial TLS configuration must not silently expose plaintext on the TLS port.
    partial = dict(env)
    partial.pop('ISEC_TLS_KEY')
    assert subprocess.run(['target/debug/isec-server'], env=partial, timeout=10,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0
    for bad_port in (f'127.0.0.1:{external}','127.0.0.1:0'):
        invalid=dict(env,ISEC_PORTAL_HTTPS_LISTEN=bad_port)
        assert subprocess.run(['target/debug/isec-server'],env=invalid,timeout=10,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0
    p = subprocess.Popen(['target/debug/isec-server'], env=env, stdout=subprocess.DEVNULL)
    try:
        last_error = None
        for _ in range(60):
            try:
                assert tls('/healthz')['status'] == 'ok'
                break
            except OSError as e:
                last_error = e
                if p.poll() is not None:
                    raise AssertionError(f'Server exited with code {p.returncode}') from e
                time.sleep(.1)
        else:
            raise AssertionError(f'TLS listener did not start: {last_error}')
        assert SERVER_VERSION.encode() in call(http, '/')
        assert portal('/healthz') == {'status':'ok','protocol':1,'version':SERVER_VERSION}
        assert SERVER_VERSION.encode() in portal('/')
        assert b'function' in portal('/app.js')
        assert portal('/style.css')
        portal('/api/v1/admin/devices',status=401)
        portal('/api/v1/admin/devices',token='x'*64,status=401)
        assert portal('/api/v1/admin/devices',token=ADMIN)['devices']==[]
        assert portal('/api/v1/admin/agents',token=ADMIN)['devices']==[]
        assert portal('/api/v1/admin/policies',token=ADMIN)['groups']==[]
        assert portal('/api/v1/admin/risk-feeds',token=ADMIN)['enabled'] is False
        portal('/api/v1/admin/risk-feeds',status=401)
        assert {x['id'] for x in portal('/api/v1/admin/sources',token=ADMIN)['items']}=={'canonical','debian','rhel','rpm','apple','kev','epss','exploitdb','nvd:modified','nvd:annual'}
        portal('/api/v1/admin/sources',status=401)
        portal('/api/v1/admin/bdu',token=ADMIN,status=404)
        portal('/api/v1/admin/bdu/BDU:2025-00001',token=ADMIN,status=404)
        portal('/api/v1/admin/policies',status=401)
        portal('/api/v1/admin/agents',status=401)
        portal('/api/v1/enroll',token=ADMIN,body={},status=404)
        portal('/api/v1/agent/test/status',token=ADMIN,status=404)
        try:
            call(f'http://127.0.0.1:{portal_port}', '/')
        except (BadStatusLine,OSError):
            pass
        else:
            raise AssertionError('operator TLS socket accepted plaintext HTTP')
        for path in ['/', '/app.js', '/style.css', '/api/v1/admin/devices',
                     '/api/v1/admin/enrollment-keys', '/api/v1/admin/agents', '/api/v1/admin/agents/releases', '/api/v1/admin/policies', '/api/v1/admin/policies/test/run', '/api/v1/admin/audit', '/api/v1/admin/devices/test/patches', '/api/v1/admin/vulnerability-feed', '/api/v1/admin/risk-feeds', '/api/v1/admin/sources', '/api/v1/admin/sources/epss/settings', '/api/v1/admin/sources/epss/refresh', '/api/v1/admin/sources/exploitdb/settings', '/api/v1/admin/sources/exploitdb/refresh', '/api/v1/admin/bdu', '/api/v1/admin/bdu/BDU:2025-00001', '/api/v1/admin/devices/test/releases']:
            tls(path, token=ADMIN, status=404)
        tls('/api/v1/admin/enrollment-keys', token=ADMIN, body={}, status=404)
        tls('/api/v1/ingest/findings', token=INGEST, body={}, status=404)
        portal('/install.sh', status=404)
        try:
            call(https, '/healthz')  # default roots must not accept our private CA
        except urllib.error.URLError as e:
            assert isinstance(e.reason, ssl.SSLCertVerificationError), e
        else:
            raise AssertionError('untrusted certificate accepted')
        try:
            call(f'http://127.0.0.1:{external}', '/healthz')
        except BadStatusLine as e:
            # A TLS alert is a binary record, not an HTTP response.
            assert e.line.startswith('\x15\x03'), repr(e.line)
        except OSError:
            pass
        else:
            raise AssertionError('TLS socket accepted plaintext HTTP')
        if os.getuid() != 0:
            kp = '/api/v1/admin/enrollment-keys'
            bk = portal(kp, token=ADMIN, body={'label':'TLS pilot','ttl_minutes':60,'max_uses':1})
            keyfile = root/'enrollment.key'
            keyfile.write_text(bk['key'])
            keyfile.chmod(0o600)
            cfg = root/'agent.json'
            cmd = ['target/debug/isec-agent','enroll','--server',https,'--ca-certificate',str(ca),
                   '--config',str(cfg),'--key-file',str(keyfile)]
            subprocess.run(cmd, check=True, timeout=60)
            device = json.loads(cfg.read_text())
            assert device['server'] == https and not device['allow_local_http']
            ap = '/api/v1/agent/' + device['device_id']
            assert tls(ap+'/status', token=device['token'])['approval']=='pending'
            assert len(call(http, '/api/v1/admin/devices', ADMIN)['devices'])==1
            portal('/api/v1/admin/devices/'+device['device_id']+'/approve',token=ADMIN,body={})
            portal('/api/v1/admin/devices',token=device['token'],status=401)
            portal(ap+'/releases/signing-key',token=device['token'],status=404)
            assert tls(ap+'/status',token=device['token'])['approval']=='approved'
            tls(ap+'/poll', token=device['token'], body={})
            assert tls(ap+'/patches/pending',token=device['token']) is None
            verify_managed_update(root,ca,http,https,device,tls)
        print('PASS: separate native HTTPS operator and agent listeners, strict authentication, no plaintext, isolated routes, TLS agent registration')
    finally:
        p.terminate()
        p.wait(timeout=10)
