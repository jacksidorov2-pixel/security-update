#!/usr/bin/env python3
"""Real server, four independent manifests, native SSHSIG verification, assignment gates."""
import base64, hashlib, json, os, socket, sqlite3, struct, subprocess, tempfile, time, urllib.error, urllib.request, uuid
from pathlib import Path
server=Path('target/debug/isec-server').resolve()
server_version=subprocess.check_output([server,'--version'],text=True).strip()
version=subprocess.check_output([str(server.with_name('isec-agent')),'--version'],text=True).strip()
assert version==Path('AGENT_VERSION').read_text().strip()
next_version='.'.join(version.split('.')[:-1]+[str(int(version.split('.')[-1])+1)])
admin='a'*64
ap='/api/v1/admin'
with tempfile.TemporaryDirectory() as work:
    root=Path(work); keys=root/'key'; pub=root/'agent-releases'
    subprocess.run([server,'release-keygen',keys],check=True)
    manifests={}
    for platform,arch,cpu in [('linux','x86_64',62),('linux','aarch64',183),('macos','x86_64',0x01000007),('macos','aarch64',0x0100000c)]:
        path=root/(platform+'-'+arch); b=bytearray(64)
        if platform=='linux':
            b[:7]=b'\x7fELF\x02\x01\x01'; struct.pack_into('<HH',b,16,3,cpu)
        else:
            struct.pack_into('<IIII',b,0,0xfeedfacf,cpu,0,2)
        b+=b'\0ISEC-AGENT-IDENTITY-V1:'+next_version.encode()+b'\0'
        path.write_bytes(b)
        cmd=[server,'sign-agent-target',keys/'private.pkcs8',path,next_version,platform,arch,pub]
        manifest=json.loads(subprocess.check_output(cmd))
        manifests[platform,arch]=(manifest,bytes(b))
        wrong=list(cmd);wrong[6]='aarch64' if arch=='x86_64' else 'x86_64'
        assert subprocess.run(wrong,capture_output=True).returncode!=0
        if platform=='macos':
            verify=root/'verify';verify.mkdir(exist_ok=True)
            (verify/'manifest.json').write_text(json.dumps(manifest))
            subprocess.run(['perl','deploy/macos-verify-release.pl',verify,arch,keys/'agent-release.pub',version],check=True)
            with (verify/'payload').open('rb') as f:
                subprocess.run(['ssh-keygen','-Y','verify','-f',verify/'allowed_signers','-I','isec-agent','-n','isec-release','-s',verify/'signature'],stdin=f,check=True)
            assert subprocess.run(['ssh-keygen','-Y','verify','-f',verify/'allowed_signers','-I','isec-agent','-n','isec-release','-s',verify/'signature'],input=b'tampered',capture_output=True).returncode!=0
            assert subprocess.run(['perl','deploy/macos-verify-release.pl',verify,arch,keys/'agent-release.pub','99.0.0'],capture_output=True).returncode!=0
    (pub/'agent-release.pub').write_bytes((keys/'agent-release.pub').read_bytes())
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    process=subprocess.Popen([server],env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(root/'test.db')),stdout=subprocess.DEVNULL)
    def call(path,token=admin,body=None,status=200,headers=None):
        h={'Authorization':'Bearer '+token,'Content-Type':'application/json',**(headers or {})}
        req=urllib.request.Request(f'http://127.0.0.1:{port}'+path,data=None if body is None else json.dumps(body).encode(),headers=h)
        try:
            with urllib.request.urlopen(req,timeout=10) as r:
                assert r.status==status,(path,status,r.status)
                data=r.read()
                return json.loads(data) if 'application/json' in r.headers.get('Content-Type','') else data
        except urllib.error.HTTPError as e:
            assert e.code==status,(path,status,e.code,e.read());return None
    try:
        for i in range(90):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('no server')
        assert call('/healthz') == {'status':'ok','protocol':1,'version':server_version}
        key=call(ap+'/enrollment-keys',body={'label':'test','ttl_minutes':30,'max_uses':1})['key']
        script=call('/install.sh')
        assert b'@@MAC_' not in script and b'@@USER_UNIT@@' not in script
        subprocess.run(['bash','-n'],input=script,check=True)
        for marker,path in ((b'ISEC_MAC_AGENT','deploy/ru.isec.update.agent.plist'),(b'ISEC_MAC_RENDER','deploy/macos-render-launchagent.pl')):
            embedded=script.split(b"<<'"+marker+b"'\n",1)[1].split(b"\n"+marker+b"\n",1)[0]
            assert embedded==Path(path).read_bytes().rstrip(),path
        assert b'plutil -replace ProgramArguments.3' not in script
        for (platform,arch),(m,b) in manifests.items():
            mt=f'/install/manifest/{platform}/{arch}';bt='/install/binary/'+m['sha256']
            call(mt,'0'*64,status=401)
            assert call(mt,key)==m
            assert call(bt,key)==b
            assert call(bt,key,status=206,headers={'Range':'bytes=3-9'})==b[3:10]
            if platform=='linux':assert call('/install/manifest/'+arch,key)==m
            reg=call(ap+'/devices',body={'label':platform+'/'+arch,'platform':platform})
            agent='/api/v1/agent/'+reg['device_id']; dev=ap+'/devices/'+reg['device_id']
            hb={'version':version,'arch':arch,'public_key':m['public_key'],'supervisor':'configured'}
            if platform=='macos':
                call(agent+'/releases/managed-poll',reg['token'],dict(hb,version='0.8.0'),status=400)
            assert call(agent+'/releases/managed-poll',reg['token'],hb) is None
            cat=call(dev+'/view/agent')['release_catalog'];assert cat['manifest']==m and cat['eligible'],cat
            # A newer server and even an available signed agent do not create an assignment.
            assert call(dev+'/view/agent')['agent_releases']==[]
            # Linux reboot notices are historical, while staged Apple transactions
            # must be verified/closed before replacing their reporting agent.
            pending=str(uuid.uuid4());now=int(time.time())
            with sqlite3.connect(root/'test.db') as db:
                db.execute("INSERT INTO patch_assignments(id,device_id,plan,status,created_at,updated_at,next_reminder) VALUES(?,?,?,'reboot_required',?,?,?)",(pending,reg['device_id'],'{"updates":[]}',now,now,now))
            cat=call(dev+'/view/agent')['release_catalog']
            if platform=='macos':
                assert not cat['eligible'] and cat['reason']=='patch_active',cat
                call(dev+'/releases',body={'sha256':m['sha256']},status=409)
                call(dev+'/patches/'+pending+'/cancel',body={})
            else:assert cat['eligible'],cat
            wrong=next(value[0] for target,value in manifests.items() if target!=(platform,arch))
            call(dev+'/releases',body={'sha256':wrong['sha256']},status=409)
            job=call(dev+'/releases',body={'sha256':m['sha256']})['id']
            assignment=call(agent+'/releases/managed-poll',reg['token'],hb);assert assignment['manifest']==m
            rp=agent+'/releases/'+job
            lease=call(rp+'/claim',reg['token'],{'sha256':m['sha256']})
            assert call(rp+'/binary',reg['token'])==b
            call(rp+'/report',reg['token'],{'nonce':lease['nonce'],'installed':True,'message':'installed'})
            assert call(agent+'/releases/managed-poll',reg['token'],dict(hb,version=next_version)) is None
            assert call(dev+'/view/agent')['agent_releases'][0]['status']=='succeeded'
        fleet=call(ap+'/agents')
        assert len(fleet['manifests'])==4 and all(r['target_manifest']['platform']==r['platform'] for r in fleet['devices'])
        print('PASS: four release slots, stock SSHSIG Ed25519 verification, tamper/downgrade denial, authenticated resume, target-bound self-update and new heartbeat')
    finally:
        process.terminate();process.wait(timeout=10)
