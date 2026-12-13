#!/usr/bin/env python3
"""Actual systemd/launchd removal of isolated installations on disposable CI.
No production host or pre-existing installation may be used.
"""
import json, os, pathlib, platform, pwd, shutil, socket, ssl, stat, subprocess, tempfile, time, urllib.error, urllib.request
P=pathlib.Path
assert os.environ.get('GITHUB_ACTIONS')=='true'
assert os.environ.get('ISEC_NATIVE_REMOVAL_TEST')=='1'
linux=platform.system()=='Linux'
assert linux or platform.system()=='Darwin'
agent_source=P(os.environ.get('ISEC_REMOVAL_TEST_AGENT','target/debug/isec-agent')).resolve()
server=P('target/debug/isec-server').resolve()
version=subprocess.check_output([agent_source,'--version'],text=True).strip()
assert tuple(map(int,version.split('.')))>=(0,8,32)
rootdir=P('/etc/isec-update' if linux else '/Library/Application Support/ISEC Update')
agent=P('/usr/local/bin/isec-agent' if linux else '/Library/PrivilegedHelperTools/ru.isec.update.agent')
service=P('/etc/systemd/system/isec-agent-updater.service' if linux else '/Library/LaunchDaemons/ru.isec.update.updater.plist')
worker_unit=P('/etc/systemd/system/isec-agent-removal.service' if linux else '/Library/LaunchDaemons/ru.isec.update.removal.plist')
timer=P('/etc/systemd/system/isec-agent-updater.timer')
removal_timer=P('/etc/systemd/system/isec-agent-removal.timer')
headless_unit=P('/etc/systemd/system/isec-agent-headless.service')
supervisor=P('/usr/local/bin/isec-agent-supervisor' if linux else rootdir/'isec-macos-supervisor.sh')
admin='a'*64
def run(*args,check=True,timeout=120):
    return subprocess.run(list(map(str,args)),check=check,timeout=timeout,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
def sudo(*args,check=True,timeout=120):
    return run('sudo','-n',*args,check=check,timeout=timeout)
def absent(p):
    return sudo('test','!','-e',p,check=False).returncode==0 and sudo('test','!','-L',p,check=False).returncode==0
def wait(fn,seconds=180):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if fn():return
        time.sleep(2)
    raise AssertionError('timed out waiting for native removal')
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def install(src,dst,mode='644',owner='root',group=None):
    sudo('install','-o',owner,'-g',group or ('root' if linux else 'wheel'),'-m',mode,src,dst)
def assert_safe_fixture():
    paths=[rootdir,agent,P(str(agent)+'.previous'),service,worker_unit]
    if linux:paths += [supervisor,timer,removal_timer,headless_unit,P('/usr/local/bin/isec-agent.payload'),P('/usr/local/bin/isec-agent.known-good')]
    assert all(absent(p) for p in paths), 'refuse to overwrite any existing ISEC installation'
assert_safe_fixture()
with tempfile.TemporaryDirectory() as td:
    temp=P(td);cert=temp/'cert.pem';key=temp/'key.pem';ca=temp/'ca.pem';cakey=temp/'ca.key';csr=temp/'csr';ext=temp/'ext'
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',cakey,'-out',ca,'-days','1','-subj','/CN=ISEC removal CI','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
    run('openssl','req','-newkey','rsa:2048','-nodes','-keyout',key,'-out',csr,'-subj','/CN=127.0.0.1')
    ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n')
    run('openssl','x509','-req','-in',csr,'-CA',ca,'-CAkey',cakey,'-CAcreateserial','-days','1','-extfile',ext,'-out',cert)
    key.chmod(0o600)
    local,tls=port(),port()
    while tls==local:tls=port()
    origin=f'https://127.0.0.1:{tls}'
    ctx=ssl.create_default_context(cafile=str(ca))
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{local}',ISEC_HTTPS_LISTEN=f'127.0.0.1:{tls}',ISEC_TLS_CERT=str(cert),ISEC_TLS_KEY=str(key),ISEC_DB=str(temp/'isec.db'))
    proc=subprocess.Popen([server],env=env,stdout=subprocess.DEVNULL)
    def call(path,body=None,token=admin,secure=False,status=200):
        req=urllib.request.Request((origin if secure else f'http://127.0.0.1:{local}')+path,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        try:
            with urllib.request.urlopen(req,timeout=10,context=ctx if secure else None) as resp:
                assert resp.status==status,(path,resp.status,status)
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            assert exc.code==status,(path,exc.code,status,exc.read())
    def healthy():
        try:return call('/healthz')['status']=='ok'
        except OSError:return False
    changes=[];made_helpers=False
    try:
        wait(healthy,30)
        keys=temp/'keys';run(server,'release-keygen',keys)
        parents=[P('/usr/local'),P('/usr/local/bin')] if linux else [P('/Library/Application Support'),P('/Library/LaunchDaemons'),agent.parent]
        if not linux and not agent.parent.exists():
            sudo('install','-d','-o','root','-g','wheel','-m','755',agent.parent);made_helpers=True
        for d in parents:
            st=d.lstat();assert stat.S_ISDIR(st.st_mode)
            if st.st_uid!=0 or st.st_mode&0o022:
                changes.append((d,st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode)))
                sudo('chown','root:root' if linux else 'root:wheel',d);sudo('chmod',f'{stat.S_IMODE(st.st_mode)&~0o022:o}',d)
        for layout in (['headless','desktop'] if linux else ['macos']):
            if linux:
                user='isec-agent-headless' if layout=='headless' else 'isec-removal-ci'
                try:pwd.getpwnam(user)
                except KeyError:pass
                else:raise AssertionError('test account already exists')
                home=P('/var/lib/isec-agent-headless' if layout=='headless' else '/home/isec-removal-ci')
                assert absent(home)
                args=['useradd','--user-group','--home-dir',home,'--shell','/usr/sbin/nologin' if layout=='headless' else '/bin/bash','--no-create-home',user]
                if layout=='headless':args.insert(1,'--system')
                sudo(*args)
                group=user;uid=pwd.getpwnam(user).pw_uid
                sudo('install','-d','-o',user,'-g',group,'-m','700',home)
            else:
                user=pwd.getpwuid(os.getuid()).pw_name;uid=os.getuid();home=P(pwd.getpwuid(uid).pw_dir);group=str(os.getgid())
            cfgdir=home/'.config/isec-update';cfg=cfgdir/'agent.json'
            user_unit=home/('.config/systemd/user/isec-agent.service' if linux else 'Library/LaunchAgents/ru.isec.update.agent.plist')
            sentinel=cfgdir/'preserve-ci.txt'
            assert absent(cfgdir) and absent(user_unit), 'refuse to touch pre-existing user configuration'
            unit_parent_created=not user_unit.parent.exists()
            try:
                sudo('install','-d','-o','root','-g','root' if linux else 'wheel','-m','755',rootdir)
                sudo('install','-d','-o',user,'-g',group,'-m','700',cfgdir)
                reg=call('/api/v1/admin/devices',{'label':'REMOVAL-CI-'+layout,'platform':'linux' if linux else 'macos'})
                did=reg['device_id'];token=reg['token'];detail='/api/v1/admin/devices/'+did
                data=temp/'root.json';data.write_text(json.dumps(dict(server=origin,device_id=did,token=token,ca_certificate=str(rootdir/'ca.pem'))))
                install(data,rootdir/'agent-updater.json','600');install(data,cfg,'600',user,group)
                install(ca,rootdir/'ca.pem');install(keys/'agent-release.pub',rootdir/'agent-release.pub')
                marker=temp/'marker';marker.write_text('v1\n');empty=temp/'empty';empty.write_text('')
                install(empty,rootdir/'install.lock','600');install(marker,sentinel,'600',user,group)
                install(agent_source,agent,'755')
                if linux:
                    install('deploy/isec-agent-supervisor.sh',supervisor,'755')
                    install('deploy/isec-agent-updater.service',service);install('deploy/isec-agent-updater.timer',timer)
                    if layout=='headless':
                        install(marker,rootdir/'headless-mode','600')
                        install('deploy/isec-agent-headless.service',headless_unit)
                    else:
                        sudo('install','-d','-o',user,'-g',group,'-m','700',user_unit.parent)
                        install('deploy/isec-agent.service',user_unit,'644',user,group)
                    sudo('systemctl','daemon-reload');sudo('systemctl','enable',timer.name)
                    if layout=='headless':
                        sudo('systemctl','enable','--now',headless_unit.name)
                    else:
                        sudo('loginctl','enable-linger',user);sudo('systemctl','start',f'user@{uid}.service')
                        bus=f'/run/user/{uid}/bus'
                        # /run/user/<uid> is intentionally mode 0700; the CI
                        # runner is a different user. Check the actual socket
                        # with sudo, then exercise the real user manager.
                        try:
                            wait(lambda:sudo('test','-S',bus,check=False).returncode==0,30)
                        except AssertionError:
                            print(sudo('systemctl','status',f'user@{uid}.service',f'user-runtime-dir@{uid}.service','--no-pager',check=False).stdout,flush=True)
                            print(sudo('journalctl','-u',f'user@{uid}.service','-n','40','--no-pager',check=False).stdout,flush=True)
                            raise
                        def us(*a):return sudo('runuser','-u',user,'--','env',f'XDG_RUNTIME_DIR=/run/user/{uid}',f'DBUS_SESSION_BUS_ADDRESS=unix:path={bus}','systemctl','--user',*a)
                        us('daemon-reload');us('enable','--now','isec-agent.service')
                else:
                    install('deploy/isec-macos-supervisor.sh',supervisor,'755');install('deploy/ru.isec.update.updater.plist',service)
                    sudo('install','-d','-o',user,'-g',group,'-m','700',user_unit.parent)
                    rendered=temp/'agent.plist';rendered.write_text(run('/usr/bin/perl','deploy/macos-render-launchagent.pl','deploy/ru.isec.update.agent.plist',home).stdout)
                    install(rendered,user_unit,'600',user,group)
                    # A real GUI service on the hosted macOS runner, not a mocked launchctl.
                    sudo('launchctl','bootstrap',f'gui/{uid}',user_unit)
                    sudo('launchctl','print',f'gui/{uid}/ru.isec.update.agent')
                # The worker must refuse an unprivileged invocation; provision only locally as root.
                assert run(agent,'enable-managed-removal','--owner',user,check=False).returncode!=0
                result=sudo(agent,'enable-managed-removal','--owner',user,check=False)
                assert result.returncode==0,result.stdout
                if linux:
                    attempt=sudo('systemctl','start','isec-agent-removal.service',check=False)
                    if attempt.returncode:print(attempt.stdout,flush=True)
                else:sudo('launchctl','kickstart','system/ru.isec.update.removal',check=False)
                def state():return call(detail+'/view/agent')['release_catalog']['managed_removal']
                wait(lambda:state()['eligible'],90)
                request={'device_ids':[did],'confirmation':'REMOVE_MANAGED_AGENTS'}
                queued=call('/api/v1/admin/agents/managed-removal',request)
                assert queued['created']==1,queued
                if linux:
                    # Execute the real system service, which deletes its own persistent files.
                    sudo('systemctl','start','isec-agent-removal.service',check=False,timeout=240)
                else:sudo('launchctl','kickstart','system/ru.isec.update.removal',check=False)
                def done():
                    st=state()['latest']['status']
                    if st=='manual_review':
                        if linux:print(sudo('journalctl','-u','isec-agent-removal.service','-n','60','--no-pager',check=False).stdout)
                        raise AssertionError('native removal reported manual review: '+str(state()))
                    return st=='removed'
                wait(done,180)
                for p in [agent,service,worker_unit,supervisor,rootdir/'removal-worker',rootdir/'agent-updater.json',rootdir/'removal-owner.json',rootdir/'managed-removal-state.json',cfg]:
                    assert absent(p),f'persistent agent component left: {p}'
                if linux:
                    for p in [timer,removal_timer,headless_unit]:assert absent(p),p
                    for name in ['isec-agent-updater.timer','isec-agent-headless.service','isec-agent-removal.timer']:assert sudo('systemctl','is-active','--quiet',name,check=False).returncode!=0,name
                    if layout=='desktop':assert absent(user_unit)
                else:
                    assert absent(user_unit)
                    wait(lambda:sudo('launchctl','print','system/ru.isec.update.removal',check=False).returncode!=0,30)
                    assert sudo('launchctl','print',f'gui/{uid}/ru.isec.update.agent',check=False).returncode!=0
                assert not absent(sentinel), 'unrelated user file was deleted'
                assert sudo('cat',sentinel).stdout=='v1\n'
                call('/api/v1/agent/'+did+'/status',token=token,secure=True,status=401)
                print('PASS: real '+layout+' managed removal, protected enrollment, service teardown, persistent worker cleanup, scoped receipt and preserved non-agent data',flush=True)
            finally:
                if linux:print(sudo('journalctl','-u','isec-agent-removal.service','-n','80','--no-pager',check=False).stdout[-12000:],flush=True)
                else:
                    for log in ('removal.log','removal.err.log'):
                        print(sudo('tail','-n','80',rootdir/log,check=False).stdout[-12000:],flush=True)
                # Only fixture paths on an explicitly disposable CI runner.
                if linux:
                    for unit in ['isec-agent-removal.timer','isec-agent-removal.service','isec-agent-updater.timer','isec-agent-updater.service','isec-agent-headless.service']:
                        sudo('systemctl','stop',unit,check=False);sudo('systemctl','disable',unit,check=False)
                    if layout=='desktop':sudo('loginctl','disable-linger',user,check=False);sudo('loginctl','terminate-user',user,check=False)
                    sudo('rm','-f',timer,removal_timer,headless_unit,check=False)
                    sudo('userdel',user,check=False);sudo('rm','-rf',home,check=False)
                else:
                    sudo('launchctl','bootout','system/ru.isec.update.removal',check=False);sudo('launchctl','bootout','system/ru.isec.update.updater',check=False)
                    sudo('launchctl','bootout',f'gui/{uid}/ru.isec.update.agent',check=False)
                    sudo('launchctl','enable','system/ru.isec.update.removal',check=False)
                    sudo('rm','-f',user_unit,check=False);sudo('rm','-rf',cfgdir,check=False)
                sudo('rm','-f',agent,service,worker_unit,supervisor,check=False);sudo('rm','-rf',rootdir,check=False)
                if linux:sudo('systemctl','daemon-reload',check=False)
    finally:
        for d,uid,gid,mode in reversed(changes):
            sudo('chown',f'{uid}:{gid}',d,check=False);sudo('chmod',f'{mode:o}',d,check=False)
        if made_helpers:sudo('rmdir',agent.parent,check=False)
        proc.terminate();proc.wait(timeout=10)
