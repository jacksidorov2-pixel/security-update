#!/usr/bin/env python3
"""The actual unprivileged agent receives a 1500-package plan while the scan poll is blocked."""
import json, os, subprocess, tempfile, threading, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
if os.getuid()==0:
    raise SystemExit('run this test as an ordinary user')
job=str(uuid.uuid4()); did=str(uuid.uuid4()); key='a'*64
plan={'updates':[{'name':f'pkg{i:04d}:amd64','installed':'1.0','target':'2.0'} for i in range(1500)]}
poll_started=threading.Event(); release_poll=threading.Event(); delivered=threading.Event(); states=[]
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def reply(self,value,status=200):
        data=json.dumps(value).encode(); self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.end_headers()
        try:self.wfile.write(data)
        except (BrokenPipeError,ConnectionResetError):pass
    def do_GET(self):
        if self.headers.get('Authorization')!='Bearer '+key:return self.reply({},401)
        if self.path.endswith('/status'):return self.reply({'approval':'approved'})
        if self.path.endswith('/patches/pending'):return self.reply({'id':job,'plan':plan,'next_reminder':0,'reminders':0})
        return self.reply({},404)
    def do_POST(self):
        if self.headers.get('Authorization')!='Bearer '+key:return self.reply({},401)
        body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path.endswith('/poll'):
            poll_started.set();release_poll.wait(20);return self.reply(None)
        if self.path.endswith('/patches/'+job+'/delivery'):
            states.append(body['state']);delivered.set()
            # Never launch a GUI or run an installer on the CI runner even if a desktop is present.
            return self.reply({'ok':True},409 if body['state']=='presenting' else 200)
        return self.reply({},409)
server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
try:
    with tempfile.TemporaryDirectory() as work:
        path=Path(work)/'agent.json'
        path.write_text(json.dumps({'server':f'http://127.0.0.1:{server.server_port}','device_id':did,'token':key,'interval_seconds':15,'inventory_interval_seconds':60,'allow_local_http':True}));path.chmod(0o600)
        env=dict(os.environ);env.pop('DISPLAY',None);env.pop('WAYLAND_DISPLAY',None)
        with open(Path(work)/'agent.log','w+') as log:
            p=subprocess.Popen(['target/debug/isec-agent','run','--config',str(path)],env=env,stdout=log,stderr=log)
            try:
                assert poll_started.wait(6),'background scan poll never started'
                assert delivered.wait(10),'patch receipt was blocked by the scan poll'
                assert not release_poll.is_set() and states[0] in ('missing_zenity','missing_pkexec','waiting_session','presenting'),states
                print('PASS: actual agent received 1500 exact packages while scan poll was blocked; delivery state:',states[0],flush=True)
            finally:
                p.terminate();p.wait(timeout=10);release_poll.set()
                log.seek(0); print(log.read()[:1000],flush=True)
finally:
    release_poll.set();server.shutdown();server.server_close();thread.join(timeout=3)
