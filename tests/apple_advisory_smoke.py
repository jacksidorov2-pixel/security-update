#!/usr/bin/env python3
"""Replay Apple-shaped HTML, verify source isolation and operator-only CVE review."""
import datetime, json, os, socket, sqlite3, subprocess, tempfile, time
from pathlib import Path
import urllib.request, urllib.error

ADMIN='a'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}'; ap='/api/v1/admin'
with tempfile.TemporaryDirectory() as work:
    root=Path(work);db=root/'test.db';cache=Path(str(db)+'.apple-advisories.sqlite')
    env=dict(os.environ, ISEC_ADMIN_TOKEN=ADMIN, ISEC_VULN_SYNC='0', ISEC_RISK_SYNC='0',
             ISEC_LISTEN=f'127.0.0.1:{port}', ISEC_DB=str(db))
    def run(*args,ok=True):
        p=subprocess.run(['target/debug/isec-server',*map(str,args)],env=env,capture_output=True,text=True,timeout=30)
        assert (p.returncode==0)==ok,(args,p.stdout,p.stderr)
    articles=[
        ('100001','macOS Sonoma 14.7.3','macOS Sonoma', [('macOS Sonoma','CVE-2026-10001')]),
        ('100002','macOS Sonoma 14.7.7','macOS Sonoma', [('macOS Sonoma','CVE-2026-10001'),('macOS Sonoma','CVE-2026-10002')]),
        ('100003','macOS Sequoia 15.6','macOS Sequoia',[('macOS Sequoia','CVE-2026-10003')]),
        ('100004','Safari 18.6','macOS Ventura and macOS Sonoma',[('macOS Sonoma','CVE-2026-10004'),('macOS Ventura','CVE-2026-10005')]),
        ('100005','Safari 26','macOS Sonoma and macOS Sequoia',[('macOS Sonoma and macOS Sequoia','CVE-2026-10006')]),
        ('100006','macOS Golden Gate 27.3','macOS Golden Gate',[('macOS Golden Gate','CVE-2026-10007')]),
        ('100007','Safari 27.2','macOS Sequoia and macOS Tahoe',[('macOS Sequoia and macOS Tahoe','CVE-2026-10008')]),
    ]
    index='<h1>Apple security releases</h1><table>'+''.join(
        f'<tr><td><a href="/en-us/{id}">{title}</a></td><td>{scope}</td><td>12 Nov 2026</td></tr>'
        for id,title,scope,_ in articles
    )+'<tr><td><a href="/en-us/100099">iOS 27</a></td><td>iPhone</td></tr><tr><td>macOS Sonoma 14.7.5 This update has no published CVE entries.</td><td>macOS Sonoma</td></tr></table>'
    (root/'index.html').write_text(index)
    for id,title,scope,entries in articles:
        (root/(id+'.html')).write_text(f'<h1>About the security content of {title}</h1><h2>About Apple security updates</h2><p>CVE-2026-99999</p><h2>{title}</h2><p>Released November 12, 2026</p>'+''.join(
            f'<h3>Component</h3><p>Available for: {available}</p><p>Impact: Example</p><p><strong>{cve}</strong>: Researcher</p><p>{cve}: Duplicate</p>'
            for available,cve in entries
        )+'<h2>Other release</h2><p>CVE-2026-99999: Not this release</p>')
    run('import-apple',root)
    good=cache.read_bytes()
    # Interrupted/replaced/misdirected pages cannot replace the last good cache.
    (root/'index.html').write_text(index.replace('/en-us/100004','https://evil.invalid/en-us/100004'))
    run('import-apple',root,ok=False);assert cache.read_bytes()==good
    (root/'index.html').write_text(index)
    bad=root/'100002.html';actual=bad.read_text();bad.write_text('<h1>Access denied</h1>')
    run('import-apple',root,ok=False);assert cache.read_bytes()==good
    bad.write_text(actual)
    kev=root/'kev.json';today=datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    kev.write_text(json.dumps({'dateReleased':today+'T00:00:00Z','count':1,'vulnerabilities':[{'cveID':'CVE-2026-10001','dateAdded':'2025-01-01','dueDate':'2025-02-01','knownRansomwareCampaignUse':'Known'}]}))
    run('import-risk','kev',kev)
    p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
    def call(path,token=ADMIN,body=None,status=200):
        h={'Authorization':'Bearer '+token,'Content-Type':'application/json'}
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers=h)
        try:
            with urllib.request.urlopen(req,timeout=10) as r:
                assert status==r.status,(path,status,r.status)
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            assert e.code==status,(path,e.code,status,e.read());return None
    def inv(osver='14.7.2@23H311',safari='18.2',platform='macos'):
        packages=[dict(source='apple',name='macOS',version=osver)]
        if safari is not None:packages.append(dict(source='apple',name='Safari',version=safari))
        return dict(protocol=1,agent_version='0.8.2',platform=platform,hostname='Mac-Test',os_version=osver.split('@')[0],
            arch='aarch64',packages=packages,available=[dict(source='apple',name='macOS',target='14.7.7@23H723')],
            sources=[dict(source=n,state='ok',detail='fixture') for n in ('apple','apple_updates','apple_native')],reboot_required=None)
    def device(data):
        reg=call(ap+'/devices',body={'label':data['hostname'],'platform':data['platform']})
        agent='/api/v1/agent/'+reg['device_id']
        assert call(agent+'/status',reg['token'])['has_inventory'] is False
        call(agent+'/inventory',reg['token'],data)
        assert call(agent+'/status',reg['token'])['has_inventory'] is True
        return ap+'/devices/'+reg['device_id'],agent,reg['token']
    def assess(d):return call(d+'/view/vulnerabilities')['assessment']
    def ids(a):return {x['cve'] for x in a['items']}
    try:
        for _ in range(60):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server not started')
        source=next(x for x in call(ap+'/sources')['items'] if x['id']=='apple')
        assert source['metadata']['documents']==7 and source['fresh'] is True,source
        assert source['interval_hours']==24
        call(ap+'/sources/apple/settings',body={'hours':12})
        assert next(x for x in call(ap+'/sources')['items'] if x['id']=='apple')['interval_hours']==12
        call(ap+'/sources/apple/refresh',body={},status=409)
        dev,agent,token=device(inv())
        a=assess(dev)
        assert a['status']=='partial' and a['vendor']=='apple' and a['os_build']=='23H311',a
        assert ids(a)=={'CVE-2026-10001','CVE-2026-10002','CVE-2026-10004','CVE-2026-10006'},a
        by={x['cve']:x for x in a['items']}
        assert by['CVE-2026-10001']['fixed_source_version']=='14.7.3'
        assert by['CVE-2026-10001']['risk']['kev'] is True
        assert all(x['evidence']=='apple_security_advisory' and x['state']=='reported_needs_review' for x in a['items'])
        assert a['critical'] is None and a['high'] is None and a['review_cves']==4
        assert call(dev+'/view/updates')['eligible_updates'][0]['target']=='14.7.7@23H723'
        for _ in range(80):
            fleet=call(ap+'/vulnerabilities')
            if fleet['unique_cves']==4:break
            time.sleep(.25)
        else:raise AssertionError(fleet)
        assert all(x['review_devices']==1 and x['fixable_devices']==0 for x in fleet['items']),fleet
        detail=call(ap+'/vulnerabilities/CVE-2026-10001')
        assert detail['review_devices']==1 and detail['fixable_devices']==0
        assert detail['devices'][0]['findings'][0]['advisory_id']=='100001'
        result=call(ap+'/vulnerabilities/CVE-2026-10001/approve',body={})
        assert result['created']==0 and result['skipped']==1
        # Same CVE repeated later does not turn an earlier patched version vulnerable.
        call(agent+'/inventory',token,inv('14.7.3@23H999','18.6'))
        assert ids(assess(dev))=={'CVE-2026-10002','CVE-2026-10006'}
        call(agent+'/inventory',token,inv('14.7.7@23H723','26.0'))
        assert ids(assess(dev))==set()
        # Safari fixes are restricted by OS branch; newest macOS naming works.
        d,_,_=device(inv('15.5@24F100','18.6'))
        assert ids(assess(d))=={'CVE-2026-10003','CVE-2026-10006','CVE-2026-10008'}
        d,_,_=device(inv('27.2.1@27C100','27.1'))
        assert ids(assess(d))=={'CVE-2026-10007'}
        # A published fix is not itself an installable offer. Reproduce the
        # observed 27.2.1 -> 27.3 gap with an old compatible agent.
        golden=inv('27.2.1@26B131','27.1')
        golden['agent_version']='0.8.22'
        golden['macos_major_policy']={'major':27,'keep_current':True}
        golden['available']=[]
        g,ga,gt=device(golden)
        def fix():return next(x for x in assess(g)['items'] if x['cve']=='CVE-2026-10007')['apple_fix_offer']
        def diag():return call(g+'/view/updates')['apple_update_diagnostics']
        assert fix()=={'status':'not_offered','target':None},fix()
        assert diag()['catalog_status']=='ok' and diag()['products'][0]['status']=='not_offered'
        assert call(g+'/view/updates')['eligible_updates']==[]
        golden['sources']=[dict(x,state='unavailable') if x['source']=='apple_updates' else x for x in golden['sources']]
        call(ga+'/inventory',gt,golden)
        assert fix()['status']=='catalog_unavailable' and diag()['catalog_status']=='unavailable'
        golden['sources']=[dict(x,state='ok') if x['source']=='apple_updates' else x for x in golden['sources']]
        golden['available']=[dict(source='apple_catalog',name='Unrecognized Apple label',target='27.3')]
        call(ga+'/inventory',gt,golden)
        assert fix()['status']=='not_offered' and diag()['unattributed_review_count']==1
        assert not call(g+'/view/updates')['eligible_updates']
        golden['available']=[dict(source='apple_catalog',name='macOS\u00a027.3-26C62',target='27.3'),dict(source='apple_catalog',name='Command Line Tools for Xcode 27.3-27.3',target='27.3')]
        call(ga+'/inventory',gt,golden)
        assert fix()['status']=='review_only_catalog'
        products={p['product']:p for p in diag()['products']}
        assert products['macOS']['status']=='review_only_catalog' and products['Safari']['status']=='not_offered'
        assert products['Command Line Tools for Xcode']['status']=='installed_unknown'
        golden['agent_version']='0.8.37'
        golden['sources'].append(dict(source='apple_clt',state='unavailable',detail='receipt_format_unrecognized'))
        golden['available']=[dict(source='apple',name='macOS',target='27.3@26C62'),dict(source='apple_catalog',name='Command Line Tools for Xcode 27.3-27.3',target='27.3')]
        call(ga+'/inventory',gt,golden)
        assert diag()['clt_status']=='receipt_format_unrecognized' and diag()['agent_version']=='0.8.37'
        assert fix()=={'status':'candidate','target':'27.3@26C62'}
        assert [u['name'] for u in call(g+'/view/updates')['eligible_updates']]==['macOS']
        golden['available']=[dict(source='apple',name='macOS',target='27.3@26C100')]
        call(ga+'/inventory',gt,golden)
        assert fix()=={'status':'candidate','target':'27.3@26C100'},fix()
        assert diag()['products'][0]['candidate_targets']==['27.3@26C100']
        assert call(g+'/view/updates')['eligible_updates'][0]['target']=='27.3@26C100'
        # Ambiguous exact offers cannot be approved by the diagnostic.
        golden['available'].append(dict(source='apple',name='macOS',target='27.4@26D100'))
        call(ga+'/inventory',gt,golden)
        assert fix()['status']=='blocked' and not call(g+'/view/updates')['eligible_updates']
        # A newer version below the advisory fix is not a matching candidate.
        golden['available']=[dict(source='apple',name='macOS',target='27.2.2@26B200')]
        call(ga+'/inventory',gt,golden)
        assert fix()['status']=='not_offered',fix()
        # The diagnostic does not turn advisory review into CVE auto-approval.
        assert call(ap+'/vulnerabilities/CVE-2026-10007/approve',body={})['created']==0
        d,_,_=device(inv('12.7.6@21H100','17.0'))
        assert assess(d)['status']=='release_not_covered'
        d,_,_=device(inv('14.7.2@23H311',None))
        assert ids(assess(d))=={'CVE-2026-10001','CVE-2026-10002'}
        duplicate=inv();duplicate['packages'].append(dict(source='apple',name='macOS',version='14.7.7@23H723'))
        d,_,_=device(duplicate);assert assess(d)['status']=='incomplete_inventory'
        d,_,_=device(inv(platform='linux'));assert assess(d).get('vendor')!='apple'
        # A stale snapshot still provides review data but is never current.
        with sqlite3.connect(cache) as c:c.execute('UPDATE metadata SET checked_at=?',(int(time.time())-4*86400,))
        call(agent+'/inventory',token,inv())
        assert assess(dev)['status']=='stale'
        print('PASS: Apple HTML import, last-good cache, macOS/Safari scope, deduplication, risk enrichment, fleet review-only and stale status')
    finally:
        p.terminate();p.wait(timeout=10)
