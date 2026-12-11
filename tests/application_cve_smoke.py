#!/usr/bin/env python3
"""Offline real API: supplementary CVEs, platform scope, full device list and no patch authorization."""
import gzip,hashlib,json,os,socket,sqlite3,subprocess,tempfile,time,urllib.request,urllib.error
from pathlib import Path
admin='a'*64
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}';ap='/api/v1/admin'
with tempfile.TemporaryDirectory() as work:
    root=Path(work)
    env=dict(os.environ,ISEC_ADMIN_TOKEN=admin,ISEC_VULN_SYNC='0',ISEC_RISK_SYNC='0',ISEC_LISTEN=f'127.0.0.1:{port}',ISEC_DB=str(root/'test.db'))
    def record(n,vendor,product,target='*',end='121',operator='OR',status='Analyzed',part='a',version='*',qualifier='*'):
        m={'vulnerable':True,'criteria':f'cpe:2.3:{part}:{vendor}:{product}:{version}:{qualifier}:*:*:*:{target}:*:*'}
        if end:m['versionEndExcluding']=end
        return {'cve':{'id':f'CVE-2025-{n}','lastModified':'2025-11-18T00:00:00.000','vulnStatus':status,'configurations':[{'operator':operator,'nodes':[{'operator':'OR','cpeMatch':[m]}]}]}}
    records=[record(n,'google','chrome','macos') for n in range(10000,12005)]
    records.extend([record(13001,'mozilla','firefox','linux'),record(13002,'google','chrome','linux'),record(13003,'google','chrome','macos','120'),record(13004,'google','chrome','macos',operator='AND'),record(13005,'google','chrome','macos',status='Rejected')])
    # Real NVD CPE shapes: macOS OS product, Safari, exact signed bundle
    # identity including a split build, and application + macOS prerequisite.
    records.extend([record(13006,'apple','macos',end='14.7.3',part='o'),record(13007,'apple','safari',end='18.3',qualifier='-'),record(13008,'examplevendor','endpoint_security_for_mac',end=None,version='12.2.0.694'),record(13009,'examplevendor','endpoint_security_for_mac',end=None,version='12.2.0.695')])
    def conditional(n,os_end,os_vendor='apple',os_product='mac_os_x'):
        v=record(n,'google','chrome',operator='AND')
        v['cve']['configurations'][0]['nodes'].append({'operator':'OR','cpeMatch':[{'vulnerable':False,'criteria':f'cpe:2.3:o:{os_vendor}:{os_product}:*:*:*:*:*:*:*:*','versionEndExcluding':os_end}]})
        return v
    records += [conditional(13010,'15'),conditional(13011,'14'),conditional(13012,'15','microsoft','windows_11')]
    # NVD 2.0 affected/affectedData schema (introduced June 2026).
    # No CPE configuration is required for a CNA-only record. A full
    # numeric build can be an exact hit, but cannot establish a fix by itself.
    cna_source='security@example.invalid'
    def affected_record(n,status='affected',version='12.2.0.694',platform='MacOS',source=cna_source,**extra):
        product=dict(vendor='ExampleVendor',product='ExampleVendor Endpoint Security',platforms=[platform],
            defaultStatus='unaffected',versions=[dict(version=version,status=status)])
        product.update(extra)
        return {'cve':dict(id=f'CVE-2025-{n}',lastModified='2025-11-18T00:00:00.000',vulnStatus='Received',
            sourceIdentifier=cna_source,affected=[dict(source=source,affectedData=[product])])}
    records += [
        affected_record(13014),affected_record(13015,status='unknown'),
        affected_record(13016,status='unaffected'),affected_record(13017,version='12.2.0.695'),
        affected_record(13018,platform='Windows'),affected_record(13019,source='other@example.invalid'),
        affected_record(13020,versions=[dict(version='12.0.0',lessThan='13.0.0',versionType='semver',status='affected'),dict(version='12.2.0',status='unaffected')]),
        affected_record(13021,versions=[dict(version='12.0.0',lessThan='13.0.0',versionType='semver',status='affected')]),
        affected_record(13022,versions=[dict(version='12.2.0.694',status='affected',changes=[dict(at='12.3.0',status='unaffected')])]),
        affected_record(13023,product='Unrelated application'),
        affected_record(13024,versions=[dict(version='12.2.0.694',status='unknown'),dict(version='12.2.0.694',status='unaffected')]),
    ]
    # A CPE and source affected row for the same CVE/package deduplicate.
    for entry in records:
        if entry['cve']['id']=='CVE-2025-13008':
            cna=affected_record(13008)['cve']
            entry['cve'].update(sourceIdentifier=cna['sourceIdentifier'],affected=cna['affected'])
    # Regression using public CVE identities/criteria and the pilot's exact
    # product metadata; no personal device data or external requests.
    # NVD CVE-2025-1398 uses a version-independent macOS "-" prerequisite.
    mm=record(1398,'mattermost','mattermost_desktop',end='5.11.0',operator='AND')
    mm['cve']['configurations'][0]['nodes'].append({'operator':'OR','cpeMatch':[{'vulnerable':False,'criteria':'cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*'}]})
    records.append(mm)
    # A server-only CPE must not cross into the desktop client.
    records.append(record(15001,'mattermost','mattermost',end='7'))
    records.append(record(15002,'mozilla','firefox',target='macos',end='161'))
    # The published CNA record contains exact affected older Mac builds,
    # an explicitly unknown build, and a default of unaffected.
    kes_record=affected_record(64984,vendor='Kaspersky',product='Kaspersky Endpoint Security',
        versions=[dict(version='12.0.0.325',status='affected'),dict(version='12.1.0.553',status='affected'),dict(version='12.2.0.694',status='unknown')])
    records.append(kes_record)
    def import_records(records,label='2025',bad_hash=False):
        raw=json.dumps({'vulnerabilities':records}).encode()
        gz=root/'nvd.gz';gz.write_bytes(gzip.compress(raw))
        meta=root/'nvd.meta';meta.write_text(f'lastModifiedDate:2025-11-18T00:00:00-04:00\nsize:{len(raw)}\ngzSize:{gz.stat().st_size}\nsha256:{"0"*64 if bad_hash else hashlib.sha256(raw).hexdigest()}\n')
        proc=subprocess.run(['target/debug/isec-server','import-risk','nvd',label,str(gz),str(meta)],env=env,timeout=60)
        assert (proc.returncode==0)!=bad_hash
    import_records(records)
    import_records([record(14001,'google','chrome','macos')],bad_hash=True)
    with sqlite3.connect(str(root/'test.db.risk.sqlite')) as c:
        assert c.execute("SELECT COUNT(*) FROM nvd WHERE cve='CVE-2025-14001'").fetchone()[0]==0
        assert c.execute("SELECT COUNT(*) FROM risk_meta WHERE source='app4:2025'").fetchone()[0]==1
    p=subprocess.Popen(['target/debug/isec-server'],env=env,stdout=subprocess.DEVNULL)
    def call(path,token=admin,body=None):
        req=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=20) as res:return json.loads(res.read())
    def device(inv):
        reg=call(ap+'/devices',body={'label':inv['hostname'],'platform':inv['platform']})
        agent='/api/v1/agent/'+reg['device_id']
        call(agent+'/inventory',reg['token'],inv)
        return ap+'/devices/'+reg['device_id'],agent,reg['token']
    def pkg(source,name,version,**kw):return dict(source=source,name=name,version=version,**kw)
    def app(name,bundle,version,build,signer):
        return dict(name=name,scope='global',relative_path=name+'.app',bundle_id=bundle,short_version=version,build_version=build,signature='signed_metadata',team_id='AB12345678',signer=signer,origin='unattributed',store_receipt=False,store_id=None,homebrew_receipt=None,store_catalog=None)
    def sources(*names):return [dict(source=n,state='ok',detail='fixture') for n in names]
    try:
        for _ in range(100):
            try:
                if call('/healthz')['status']=='ok':break
            except OSError:time.sleep(.1)
        else:raise AssertionError('server not started')
        chrome=app('Google Chrome','com.google.Chrome','120.0.1','120.0.1','Google LLC')
        kes=app('ExampleVendor Endpoint Security','com.examplevendor.endpoint','12.2.0','694','ExampleVendor')
        mac,ma,mt=device(dict(protocol=1,agent_version='0.8.13',platform='macos',hostname='MAC-APP-CVE',os_version='14.7.2',arch='aarch64',packages=[pkg('apple','macOS','14.7.2@23H311'),pkg('apple','Safari','18.2'),pkg('app_bundle',chrome['name'],'120.0.1'),pkg('app_bundle',kes['name'],'12.2.0')],mac_apps=[chrome,kes],available=[],sources=sources('apple','apple_updates','apple_native','app_bundle'),reboot_required=None))
        fed,fa,ft=device(dict(protocol=1,agent_version='0.8.13',platform='linux',hostname='FEDORA-APP-CVE',os_version='Fedora 44',arch='x86_64',distro_id='fedora',distro_version='44',packages=[pkg('rpm','firefox.x86_64','0:120.0.1-1.fc44',source_package='firefox'),pkg('rpm','kesl.x86_64','0:12.4.0-1225')],available=[],sources=sources('rpm','rpm_updates'),reboot_required=False))
        m=call(mac+'/view/vulnerabilities')['assessment'];f=call(fed+'/view/vulnerabilities')['assessment']
        expected={f'CVE-2025-{n}' for n in range(10000,12005)}|{f'CVE-2025-{n}' for n in (13006,13007,13008,13010,13014,13015,13021)}
        assert {x['cve'] for x in m['items']}==expected,(len(m['items']),m['supplemental'])
        assert {x['cve'] for x in f['items']}=={'CVE-2025-13001'},f
        assert m['cve_count']==2012 and not m['truncated'] and m['supplemental']['nvd_matches']==2012
        cna={x['cve']:x for x in m['items'] if x['evidence']=='nvd_cna_affected_review'}
        assert set(cna)=={'CVE-2025-13008','CVE-2025-13014','CVE-2025-13015','CVE-2025-13021'},cna
        assert cna['CVE-2025-13015']['affected_status']=='unknown'
        assert cna['CVE-2025-13014']['upstream_version']=='12.2.0.694'
        assert cna['CVE-2025-13021']['upstream_version']=='12.2.0'
        assert m['supplemental']['cna_matches']==4 and m['supplemental']['affected_years']==1
        assert all(x['state']=='reported_needs_review' for x in m['items']+f['items'])
        assert call(ap+'/risk-feeds')['nvd_years_indexed']==1
        route=ap+'/vulnerabilities/CVE-2025-13014'
        for _ in range(100):
            try:d=call(route)
            except urllib.error.HTTPError as e:
                if e.code!=404:raise
                time.sleep(.15);continue
            if d['device_count']==1:break
            time.sleep(.15)
        else:raise AssertionError(d)
        assert d['review_devices']==1 and d['fixable_devices']==0,d
        assert call(route+'/approve',body={})['created']==0
        assert call(ma+'/patches/pending',mt) is None
        assert call(fa+'/patches/pending',ft) is None
        # Import while serving: already calculated rows must never disappear
        # between feed commit and registry rebuild. All review rows stay non-actionable.
        for _ in range(100):
            fleet=call(ap+'/vulnerabilities')
            if fleet['unique_cves']==2013 and fleet['affected']==2:break
            time.sleep(.15)
        else:raise AssertionError(fleet)
        # Repeated pages and filters must use one coherent fleet assessment;
        # never accidentally cache a particular request's filter or offset.
        baseline=call(ap+'/vulnerabilities?limit=100')
        started=time.monotonic()
        for _ in range(3):
            warm=call(ap+'/vulnerabilities?limit=100')
            assert warm['items']==baseline['items'] and warm['risk_summary']==baseline['risk_summary']
        print('Warm fleet registry (3 requests, 2013 CVEs): %.3fs'%(time.monotonic()-started),flush=True)
        page2=call(ap+'/vulnerabilities?limit=100&offset=100')
        assert page2['total']==baseline['total']==2013
        assert not {x['cve'] for x in baseline['items']} & {x['cve'] for x in page2['items']}
        filtered=call(ap+'/vulnerabilities?q=CVE-2025-13014')
        assert filtered['total']==1 and filtered['unique_cves']==2013
        assert filtered['risk_summary']==baseline['risk_summary']
        assert filtered['items'][0]['fixable_devices']==0
        new=record(13013,'google','chrome','macos')
        import_records([new],label='modified')
        fleet=call(ap+'/vulnerabilities')
        assert fleet['unique_cves']>=2013 and fleet['affected']==2,fleet
        assert call(mac+'/view/vulnerabilities')['assessment']['cve_count']==2013
        for _ in range(100):
            refreshed=call(ap+'/vulnerabilities')
            if refreshed['unique_cves']==2014:break
            time.sleep(.15)
        else:raise AssertionError(refreshed)
        # Rejected/newer data removes a previous CNA-only row, never leaves
        # stale positive applicability after a source update.
        rejected=affected_record(13014);rejected['cve']['vulnStatus']='Rejected';rejected['cve']['lastModified']='2025-11-19T00:00:00.000'
        import_records([rejected],label='modified')
        refreshed=call(mac+'/view/vulnerabilities')['assessment']
        assert 'CVE-2025-13014' not in {x['cve'] for x in refreshed['items']}
        # Test the actual pilot shapes, including a system bundle without an
        # identifier, current standalone versions, and the unsigned helper.
        system=app('Calculator','com.apple.calculator','12.0','225','macOS Software Signing')
        system.update(scope='system',origin='system',team_id=None)
        system2=app('Image Capture',None,'8.0','1106','macOS Software Signing')
        system2.update(scope='system',origin='system',team_id=None)
        ff=app('Firefox','org.mozilla.firefox','161.0','16126.11.18','Developer ID Application: Mozilla Corporation (43AQ936H96)')
        actual_kes=app('Kaspersky Anti-Virus For Mac','com.kaspersky.kav','12.2.1.191','12.2.1.191','Developer ID Application: Kaspersky Lab Switzerland GmbH (2Y8XE5CQ94)')
        actual_mm=app('Mattermost','Mattermost.Desktop','6.4.0','438145774761','Developer ID Application: Mattermost, Inc. (UQ8HT4Q2XM)')
        helper=app('uninstall','com.installbuilder.appinstaller.uninstall','3.0','3.0',None)
        helper.update(signature='unavailable',team_id=None)
        def real_mac(host,apps):
            return device(dict(protocol=1,agent_version='0.8.13',platform='macos',hostname=host,os_version='27.2.1',arch='aarch64',
                packages=[pkg('apple','macOS','27.2.1@26B131'),pkg('apple','Safari','27.2')]+[pkg('app_bundle',a['name'],a['short_version']) for a in apps],
                mac_apps=apps,available=[],sources=sources('apple','apple_updates','apple_native','app_bundle'),reboot_required=None))
        pilot,pa,pt=real_mac('MAC-PILOT-FIXTURE',[system,system2,ff,actual_kes,actual_mm,helper])
        assessed=call(pilot+'/view/vulnerabilities')['assessment']
        assert not assessed['items'],assessed
        coverage=assessed['supplemental']
        assert coverage['system_components']==2 and coverage['standalone_apps']==4 and coverage['standalone_mapped']==3,coverage
        assert {a['name']:a['state'] for a in coverage['app_coverage']}=={'Firefox':'catalog_match','Kaspersky Anti-Virus For Mac':'catalog_match','Mattermost':'catalog_match','uninstall':'signature_unavailable'},coverage
        old_kes=dict(actual_kes,short_version='12.0.0.325',build_version='12.0.0.325')
        old_mm=dict(actual_mm,short_version='5.10.0',build_version='5.10.0')
        old,oa,ot=real_mac('MAC-OLD-FIXTURE',[old_kes,old_mm])
        old_assessment=call(old+'/view/vulnerabilities')['assessment']
        assert {a['cve'] for a in old_assessment['items']}=={'CVE-2025-1398','CVE-2025-64984'},old_assessment
        assert all(a['state']=='reported_needs_review' for a in old_assessment['items'])
        assert call(oa+'/patches/pending',ot) is None
        # Notices accompany a supported update; the direct apps are not a plan.
        old_ff=dict(ff,short_version='160.0',build_version='160.0')
        direct_apps=[old_ff,old_kes,old_mm]
        def notice_inv(apps):
            return dict(protocol=1,agent_version='0.8.24',platform='macos',hostname='MAC-NOTICE',os_version='14.7.2',arch='aarch64',
                packages=[pkg('apple','macOS','14.7.2@23H311'),pkg('apple','Safari','18.2')]+[pkg('app_bundle',a['name'],a['short_version']) for a in apps],
                mac_apps=apps,available=[dict(source='apple',name='Safari',target='18.6')],
                sources=sources('apple','apple_updates','apple_native','app_bundle'),reboot_required=None)
        nd,na,nt=device(notice_inv(direct_apps))
        call(nd+'/patches/all',body={})
        pending=call(na+'/patches/pending',nt)
        assert [x['name'] for x in pending['plan']['updates']]==['Safari'],pending
        notices={x['name']:x['cves'] for x in pending['manual_apps']}
        assert notices=={'Firefox':['CVE-2025-15002'],'Kaspersky Anti-Virus For Mac':['CVE-2025-64984'],'Mattermost':['CVE-2025-1398']},notices
        assert not pending.get('manual_apps_pending')
        # A manual update to any app invalidates the previous assessment.
        call(na+'/inventory',nt,notice_inv([ff,old_kes,actual_mm]))
        pending=call(na+'/patches/pending',nt)
        assert {x['name'] for x in pending['manual_apps']}=={'Kaspersky Anti-Virus For Mac'},pending
        assert not {'Firefox','Mattermost'} & {x['source_package'] for x in call(nd+'/view/vulnerabilities')['assessment']['items']}
        call(na+'/inventory',nt,notice_inv([ff,actual_kes,actual_mm]))
        pending=call(na+'/patches/pending',nt)
        assert not pending.get('manual_apps') and not pending.get('manual_apps_pending'),pending
        assert {a['name']:a['short_version'] for a in call(nd+'/view/inventory')['inventory']['mac_apps']}=={'Firefox':'161.0','Kaspersky Anti-Virus For Mac':'12.2.1.191','Mattermost':'6.4.0'}
        # A revoked device must disappear immediately even with a warm
        # cached aggregate and before the next background fleet rebuild.
        for _ in range(100):
            row=call(ap+'/vulnerabilities?q=CVE-2025-13001')
            if row['total']==1:break
            time.sleep(.15)
        else:raise AssertionError(row)
        assert row['items'][0]['device_count']==1,row
        call(fed+'/revoke',body={})
        assert call(ap+'/vulnerabilities?q=CVE-2025-13001')['total']==0
        assert all(x['device_count']>0 for x in call(ap+'/vulnerabilities')['items'])
        print('PASS: warm registry filters, pagination, risk summary, feed invalidation and immediate revoked-device exclusion')
        print('PASS: CVE notices for multiple standalone apps and fresh versions after manual updates')
        print('PASS: observed Mac bundle IDs, system component coverage, current versions excluded, older public CVE matches, no desktop/server conflation')
        print('PASS: Mac OS/Safari, CPE + CNA affected exact build, numeric range, explicit unknown, platform/source exclusions, rejection, >2000 CVEs, digest rollback, retained fleet assessment and no approval')
    finally:
        p.terminate();p.wait(timeout=10)
