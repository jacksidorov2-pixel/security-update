#!/usr/bin/env python3
"""Exercise the actual Rust HTTPS downloader and importer against the official feed."""
import os, sqlite3, subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as work:
    db=Path(work)/'test.db'
    env=dict(os.environ,ISEC_DB=str(db),ISEC_BDU_TLS_INSECURE='1')
    p=subprocess.run(['target/debug/isec-server','sync-risk','bdu'],env=env,capture_output=True,text=True,timeout=390)
    print(p.stdout+p.stderr,flush=True)
    p.check_returncode()
    c=sqlite3.connect(str(db)+'.risk.sqlite')
    rows=c.execute('SELECT count(*) FROM bdu_records').fetchone()[0]
    links=c.execute('SELECT count(*) FROM bdu_cves').fetchone()[0]
    independent=c.execute('SELECT count(*) FROM bdu_records WHERE id NOT IN (SELECT bdu_id FROM bdu_cves)').fetchone()[0]
    assert rows>=10000 and links>=1000 and independent>0,(rows,links,independent)
    assert c.execute("SELECT records FROM risk_meta WHERE source='bdu'").fetchone()[0]==rows
    scores=c.execute('SELECT count(*) FROM bdu_cvss').fetchone()[0]
    assert scores>1000,('insufficient published BDU CVSS',scores)
    assert c.execute("SELECT count(*) FROM bdu_cvss WHERE score<0 OR score>10").fetchone()==(0,)
    assert c.execute("SELECT count(*) FROM bdu_cvss s WHERE s.cve IS NOT NULL AND (SELECT count(*) FROM bdu_cves v WHERE v.bdu_id=s.id)!=1").fetchone()==(0,)
    print('Official BDU CVSS index:',scores,'scores; by version:',c.execute('SELECT version,count(*) FROM bdu_cvss GROUP BY version').fetchall(),flush=True)
    rules=c.execute('SELECT count(*) FROM bdu_app_index').fetchone()[0]
    assert c.execute('SELECT revision FROM bdu_app_meta').fetchone()==(1,)
    assert c.execute('SELECT count(*) FROM bdu_app_index x JOIN bdu_cves v ON x.bdu_id=v.bdu_id').fetchone()==(0,)
    print(f'Independent BDU indexed rules: {rules}',flush=True)
    assert rules>100,'official export has insufficient supported independent version rules'
    keys=set(c.execute('SELECT DISTINCT vendor,product FROM bdu_app_index'))
    known=keys.intersection({('google','chrome'),('mozilla','firefox'),('openbsd','openssh_server'),('linux','linux_kernel'),('microsoft','onedrive'),('python','python'),('debian','debian_linux')})
    print('Independent production product matches:',sorted(known),flush=True)
    assert len(known)>=3,known
    for row in c.execute("SELECT vendor,product,part,scope,version FROM bdu_app_index LIMIT 12"):
        print('BDU rule sample:',row,flush=True)
    print(f'PASS: official BDU import: {rows} records, {links} exact CVE associations, {independent} without CVE',flush=True)
    # Verify an actual BDU rule end-to-end using a synthetic, historical Mac
    # inventory. The inventory never leaves the local test server.
    import json,re,socket,time,urllib.request
    aliases={('google','chrome'):('Chrome','com.google.Chrome'),
             ('mozilla','firefox'):('Firefox','org.mozilla.firefox'),
             ('microsoft','onedrive'):('OneDrive','com.microsoft.OneDrive')}
    candidate=None
    for v,p,bid,version,cv in c.execute("SELECT vendor,product,bdu_id,version,cpe_version FROM bdu_app_index WHERE scope IN ('*','macos') AND part='a' ORDER BY bdu_id"):
        if (v,p) in aliases and re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,7}',version) and cv in ('*',version):
            candidate=(aliases[(v,p)],bid,version);break
    assert candidate,'no supported historical desktop app rule in official export'
    (name,bundle),bid,version=candidate
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    admin='a'*64
    env.update(ISEC_ADMIN_TOKEN=admin,ISEC_RISK_SYNC='0',ISEC_VULN_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}')
    server=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
    def call(path,token=admin,body=None):
        req=urllib.request.Request(f'http://127.0.0.1:{port}'+path,data=None if body is None else json.dumps(body).encode(),
                                   headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=10) as res:return json.loads(res.read())
    try:
        for _ in range(100):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('local test server did not start')
        ap='/api/v1/admin/devices'
        reg=call(ap,body={'label':'BDU historical fixture','platform':'macos'})
        inv=dict(protocol=1,agent_version='0.8.15',platform='macos',hostname='BDU fixture',os_version='27.2.1',arch='aarch64',
                 packages=[],available=[],sources=[],reboot_required=False,
                 mac_apps=[dict(name=name,scope='global',relative_path=name+'.app',bundle_id=bundle,short_version=version,signature='signed_metadata',
                                origin='unattributed',store_receipt=False,team_id='AB12345678',signer='Fixture metadata')])
        call('/api/v1/agent/'+reg['device_id']+'/inventory',reg['token'],inv)
        a=call(ap+'/'+reg['device_id']+'/view/vulnerabilities')['assessment']
        assert any(f['cve']==bid and f['evidence']=='bdu_applicability_review' for f in a['items']),(bid,version,a)
        print(f'PASS: official independent BDU rule evaluated against offline historical {name} {version}: {bid}',flush=True)
    finally:
        server.terminate();server.wait(timeout=10)
