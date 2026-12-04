#!/usr/bin/env python3
"""Real macOS root updater over private fixture TLS. ONLY run on disposable CI."""
import hashlib,json,os,platform,socket,ssl,stat,subprocess,tempfile,time,urllib.request
from pathlib import Path
assert os.environ.get('ISEC_MACOS_MANAGED_TEST')=='1' and platform.system()=='Darwin'
admin='a'*64
server=Path('target/debug/isec-server').resolve()
old=Path(os.environ['ISEC_MACOS_TEST_OLD']).resolve()
new=Path(os.environ['ISEC_MACOS_TEST_NEW']).resolve()
version=subprocess.check_output([old,'--version'],text=True).strip()
next_version=subprocess.check_output([new,'--version'],text=True).strip()
arch='aarch64' if platform.machine()=='arm64' else 'x86_64'
support=Path('/Library/Application Support/ISEC Update')
helpers=Path('/Library/PrivilegedHelperTools')
agent=helpers/'ru.isec.update.agent'
previous=helpers/'ru.isec.update.agent.previous'
daemon=Path('/Library/LaunchDaemons/ru.isec.update.updater.plist')
assert not any(os.path.lexists(p) for p in (support,agent,previous,daemon)), 'Never overwrite existing installation'
def sudo(*args,check=True):
    return subprocess.run(['sudo','-n',*map(str,args)],check=check,timeout=100)
def run(*args):
    subprocess.run([*map(str,args)],check=True,timeout=30)
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
with tempfile.TemporaryDirectory() as work:
    root=Path(work); cert=root/'server.pem'; key=root/'server.key'; ca=root/'ca.pem'; cakey=root/'ca.key'
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',cakey,'-out',ca,'-days','1','-subj','/CN=ISEC disposable CI CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
    csr=root/'server.csr';ext=root/'ext'
    ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n')
    run('openssl','req','-new','-newkey','rsa:2048','-nodes','-keyout',key,'-out',csr,'-subj','/CN=127.0.0.1')
    run('openssl','x509','-req','-in',csr,'-CA',ca,'-CAkey',cakey,'-CAcreateserial','-days','1','-extfile',ext,'-out',cert)
    key.chmod(0o600)
    listening=port();secure=port()
    while secure==listening:secure=port()
    origin=f'https://127.0.0.1:{secure}'
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{listening}',ISEC_HTTPS_LISTEN=f'127.0.0.1:{secure}',ISEC_TLS_CERT=str(cert),ISEC_TLS_KEY=str(key),ISEC_DB=str(root/'test.db'))
    p=subprocess.Popen([server],env=env,stdout=subprocess.DEVNULL)
    ctx=ssl.create_default_context(cafile=str(ca))
    def call(path,token=admin,body=None,tls=False):
        uri=(origin if tls else f'http://127.0.0.1:{listening}')+path
        req=urllib.request.Request(uri,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=10,context=ctx if tls else None) as response:return json.loads(response.read())
    changed=[]; created_helpers=not helpers.exists()
    try:
        for i in range(90):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('no server')
        keys=root/'signing'; published=root/'agent-releases'
        run(server,'release-keygen',keys)
        def publish(binary,ver):
            m=json.loads(subprocess.check_output([server,'sign-agent-target',keys/'private.pkcs8',binary,ver,'macos',arch,published]))
            if not (published/'agent-release.pub').exists(): (published/'agent-release.pub').write_bytes((keys/'agent-release.pub').read_bytes())
            return m
        m=publish(new,next_version)
        # Native Mac artifacts, not just a synthetic Mach-O header.
        verify=root/'verify';verify.mkdir();(verify/'manifest.json').write_text(json.dumps(m))
        run('/usr/bin/perl','deploy/macos-verify-release.pl',verify,arch,keys/'agent-release.pub',version)
        with (verify/'payload').open('rb') as f:subprocess.run(['/usr/bin/ssh-keygen','-Y','verify','-f',verify/'allowed_signers','-I','isec-agent','-n','isec-release','-s',verify/'signature'],stdin=f,check=True)
        reg=call('/api/v1/admin/devices',body={'label':'MAC-UPDATER-CI','platform':'macos'})
        device='/api/v1/admin/devices/'+reg['device_id']
        root_config=root/'root.json'
        root_config.write_text(json.dumps(dict(server=origin,device_id=reg['device_id'],token=reg['token'],ca_certificate=str(support/'ca.pem'))))
        # Hosted runner only: establish protected parents, then restore modes.
        if created_helpers:sudo('install','-d','-o','root','-g','wheel','-m','755',helpers)
        for directory in (Path('/Library/Application Support'),helpers,Path('/Library/LaunchDaemons')):
            st=directory.lstat();assert stat.S_ISDIR(st.st_mode)
            if st.st_uid!=0 or st.st_mode&0o022:
                changed.append((directory,st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode)))
                sudo('chown','root:wheel',directory);sudo('chmod',f'{stat.S_IMODE(st.st_mode)&~0o022:o}',directory)
        sudo('install','-d','-o','root','-g','wheel','-m','755',support)
        for src,dst,mode in ((root_config,support/'agent-updater.json','600'),(keys/'agent-release.pub',support/'agent-release.pub','644'),(ca,support/'ca.pem','644'),(old,agent,'755'),(Path('deploy/isec-macos-supervisor.sh'),support/'isec-macos-supervisor.sh','755'),(Path('deploy/ru.isec.update.updater.plist'),daemon,'644')):
            sudo('install','-o','root','-g','wheel','-m',mode,src,dst)
        assert subprocess.run([agent,'managed-update'],capture_output=True,timeout=10).returncode!=0
        sudo(agent,'managed-health')
        supervisor=support/'isec-macos-supervisor.sh'
        sudo(supervisor)
        assert call(device+'/view/agent')['release_catalog']['eligible']
        job=call(device+'/releases',body={'sha256':m['sha256']})['id']
        sudo(supervisor)
        assert agent.read_bytes()==new.read_bytes()
        assert previous.read_bytes()==old.read_bytes()
        assert (support/'isec-agent.known-good').read_bytes()==old.read_bytes()
        assert call(device+'/view/agent')['agent_releases'][0]['status']=='installed_pending_restart'
        sudo(supervisor)
        result=call(device+'/view/agent')['agent_releases'][0]
        assert result['status']=='succeeded',result
        assert (support/'isec-agent.known-good').read_bytes()==new.read_bytes()
        # With a malformed current executable, watchdog restores last-known-good.
        broken=root/'broken';broken.write_text('not a valid executable')
        sudo('install','-o','root','-g','wheel','-m','755',broken,agent)
        assert sudo(supervisor,check=False).returncode!=0
        assert agent.read_bytes()==new.read_bytes()
        print(f'PASS: REAL macOS native signed update {version} -> {next_version}; root-only TLS, exact binary replacement, next heartbeat, local rollback',flush=True)
    finally:
        sudo('rm','-f',agent,previous,daemon,check=False)
        sudo('rm','-rf',support,check=False)
        for directory,uid,gid,mode in reversed(changed):
            sudo('chown',f'{uid}:{gid}',directory,check=False);sudo('chmod',f'{mode:o}',directory,check=False)
        if created_helpers:sudo('rmdir',helpers,check=False)
        p.terminate();p.wait(timeout=10)
