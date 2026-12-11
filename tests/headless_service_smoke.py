#!/usr/bin/env python3
"""Exercise the actual hardened system unit on a disposable Linux CI runner."""
import json, os, pathlib, shutil, subprocess, tempfile, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

if os.getuid()==0 or not pathlib.Path('/run/systemd/system').is_dir():
    raise SystemExit('requires systemd and a non-root CI operator with sudo')
key='a'*64
device=str(uuid.uuid4())
job=str(uuid.uuid4())
mode_seen=threading.Event()
result_seen=threading.Event()
poll_seen=threading.Event()
unexpected=[]
inventory=[]
reports=[]
issued=False
lock=threading.Lock()

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def reply(self,value,status=200):
        data=json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        try: self.wfile.write(data)
        except (BrokenPipeError,ConnectionResetError): pass
    def authorized(self):
        return self.headers.get('Authorization')=='Bearer '+key and self.path.startswith('/api/v1/agent/'+device+'/')
    def do_GET(self):
        if not self.authorized(): return self.reply({},401)
        if self.path.endswith('/status'): return self.reply({'approval':'approved'})
        if self.path.endswith('/server-plans/pending'):
            return self.reply({'id':job,'status':'awaiting_review','execution_enabled':False,'plan':{'updates':[{'name':'git:amd64','installed':'1.0','target':'2.0'}]}})
        unexpected.append(self.path)
        return self.reply({},409)
    def do_POST(self):
        global issued
        if not self.authorized(): return self.reply({},401)
        body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path.endswith('/poll'):
            poll_seen.set()
            with lock:
                if not issued:
                    issued=True
                    return self.reply({'id':job,'kind':'scan','nonce':'headless-fixture','expires_at':int(time.time())+600})
            return self.reply(None)
        if self.path.endswith('/inventory'):
            inventory.append(body)
            if any(x.get('source')=='agent_mode' and x.get('state')=='ok' and x.get('detail')=='headless_inventory_only' for x in body.get('sources',[])):
                mode_seen.set()
            return self.reply({'ok':True})
        if self.path.endswith('/jobs/'+job+'/result'):
            reports.append(body);result_seen.set()
            return self.reply({'ok':True})
        unexpected.append(self.path)
        return self.reply({},409)

def root(*args,check=True):
    return subprocess.run(['sudo','-n',*map(str,args)],check=check,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=60)

http=ThreadingHTTPServer(('127.0.0.1',0),Handler)
thread=threading.Thread(target=http.serve_forever,daemon=True);thread.start()
suffix=uuid.uuid4().hex[:8]
account='isec-ci-'+suffix
unit=account+'.service'
unit_path='/run/systemd/system/'+unit
base='/run/'+account
home=base+'/state'
cfg=home+'/.config/isec-update/agent.json'
created_user=False
try:
    root('install','-d','-m','755',base)
    nologin='/usr/sbin/nologin' if pathlib.Path('/usr/sbin/nologin').is_file() else '/sbin/nologin'
    root('useradd','--system','--user-group','--home-dir',home,'--shell',nologin,'--no-create-home',account)
    created_user=True
    for path in (home,home+'/.config',home+'/.config/isec-update'):
        root('install','-d','-o',account,'-g',account,'-m','700',path)
    root('install','-o','root','-g','root','-m','755',pathlib.Path('target/debug/isec-agent').resolve(),base+'/agent')
    with tempfile.TemporaryDirectory() as work:
        source=pathlib.Path(work)/'config'
        source.write_text(json.dumps({'server':f'http://127.0.0.1:{http.server_port}','device_id':device,'token':key,'interval_seconds':15,'inventory_interval_seconds':60,'allow_local_http':True}))
        source.chmod(0o600)
        root('install','-o',account,'-g',account,'-m','600',source,cfg)
        template=pathlib.Path('deploy/isec-agent-headless.service').read_text()
        assert 'WantedBy=multi-user.target' in template and 'NoNewPrivileges=true' in template
        assert 'CapabilityBoundingSet=\n' in template
        source_unit=pathlib.Path(work)/'unit'
        source_unit.write_text(template.replace('/var/lib/isec-agent-headless',home).replace('/usr/local/bin/isec-agent',base+'/agent').replace('User=isec-agent-headless','User='+account).replace('Group=isec-agent-headless','Group='+account))
        root('install','-m','644',source_unit,unit_path)
    root('systemctl','daemon-reload')
    assert root(base+'/agent','run-headless','--config',cfg,check=False).returncode!=0,'root agent unexpectedly accepted'
    root('systemctl','start',unit)
    assert poll_seen.wait(20),'headless poll not started'
    assert mode_seen.wait(180),'headless inventory not delivered'
    assert result_seen.wait(30),'headless scan result not delivered'
    assert reports[-1]['outcome']=='scanned',reports
    assert inventory[-1]['packages'],'no installed packages collected'
    assert not unexpected,unexpected
    review=root('runuser','-u',account,'--',base+'/agent','server-plans','--config',cfg).stdout
    assert 'git:amd64' in review and '"execution_enabled": false' in review,review
    assert not unexpected,unexpected
    pid=int(root('systemctl','show',unit,'-p','MainPID','--value').stdout.strip())
    assert pid>1
    proc=root('cat',f'/proc/{pid}/status').stdout
    assert 'NoNewPrivs:\t1' in proc and 'CapEff:\t0000000000000000' in proc
    uid=int(subprocess.check_output(['id','-u',account],text=True))
    assert next(l for l in proc.splitlines() if l.startswith('Uid:')).split()[1:]==[str(uid)]*4
    # A real service restart keeps the config and registration, without a login session.
    poll_seen.clear()
    root('systemctl','restart',unit)
    assert poll_seen.wait(20),'headless service did not poll after restart'
    newpid=int(root('systemctl','show',unit,'-p','MainPID','--value').stdout.strip())
    assert newpid>1 and newpid!=pid
    assert not unexpected,unexpected
    print('PASS: actual systemd service, unprivileged UID, zero effective capabilities, inventory, scan result, restart and no workstation patch calls',flush=True)
finally:
    if created_user:
        print(root('journalctl','-u',unit,'-n','25','--no-pager',check=False).stdout[-6000:],flush=True)
    root('systemctl','stop',unit,check=False)
    root('rm','-f',unit_path,check=False)
    root('systemctl','daemon-reload',check=False)
    if created_user: root('userdel',account,check=False)
    root('rm','-rf',base,check=False)
    http.shutdown();http.server_close();thread.join(timeout=3)
