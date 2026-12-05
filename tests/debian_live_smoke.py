#!/usr/bin/env python3
"""Live vendor data: validate supported suites, or prove fail-closed on a vendor snapshot without them."""
import json, os, sqlite3, subprocess, tempfile, urllib.request
from pathlib import Path
URL='https://security-tracker.debian.org/tracker/data/json'
SUPPORTED={'bullseye','bookworm','trixie'}
MAX_BYTES=256*1024*1024
with tempfile.TemporaryDirectory() as work:
    db=Path(work)/'test.db';cache=Path(str(db)+'.debian-tracker.sqlite')
    env=dict(os.environ,ISEC_DB=str(db))
    # Seed a disposable last-known-good cache to exercise preservation even
    # when the live vendor temporarily publishes no supported release.
    seed=Path(work)/'seed.json'
    seed.write_text(json.dumps({'openssl':{'CVE-2026-10001':{'releases':{
        'bookworm':{'status':'resolved','fixed_version':'1:3.0-1+deb12u2','urgency':'high'}
    }}}}))
    subprocess.run(['target/debug/isec-server','import-debian',str(seed)],env=env,check=True)
    good=cache.read_bytes()
    p=subprocess.run(['target/debug/isec-server','sync-debian'],env=env,capture_output=True,text=True,timeout=660)
    print(p.stdout+p.stderr,flush=True)
    if p.returncode:
        # Never waive connectivity, parser, database, or unexpected import
        # errors. A successful re-download must independently prove that
        # every supported suite is absent from the official vendor document.
        assert 'empty Debian tracker feed' in p.stderr,p.stderr
        assert cache.read_bytes()==good,'failed live import replaced good cache'
        with urllib.request.urlopen(URL,timeout=60) as response:
            assert response.geturl()==URL and response.status==200
            raw=response.read(MAX_BYTES+1)
        assert 0<len(raw)<=MAX_BYTES
        data=json.loads(raw);assert isinstance(data,dict) and data
        suites=set()
        for issues in data.values():
            assert isinstance(issues,dict)
            for issue in issues.values():
                assert isinstance(issue,dict)
                releases=issue.get('releases',{})
                assert isinstance(releases,dict)
                suites.update(releases)
        assert suites and SUPPORTED.isdisjoint(suites) and suites.intersection({'sid','forky'}),suites
        vendor=Path(work)/'vendor.json';vendor.write_bytes(raw)
        rejected=subprocess.run(['target/debug/isec-server','import-debian',str(vendor)],env=env,capture_output=True,text=True,timeout=120)
        assert rejected.returncode and 'empty Debian tracker feed' in rejected.stderr,rejected.stderr
        assert cache.read_bytes()==good,'unsupported live document replaced good cache'
        print('::warning::Debian vendor JSON currently lacks all supported suites; live coverage unavailable, last-good cache retained. Observed suites: '+','.join(sorted(suites)))
        print('PASS: unsupported-only actual vendor snapshot rejected; cache unchanged (NOT a successful live coverage refresh)')
    else:
        with sqlite3.connect(str(cache)) as c:
            suites=dict(c.execute('SELECT suite,count(*) FROM entries GROUP BY suite'))
            print('Actual Debian tracker records:',suites,flush=True)
            assert suites.get('bookworm',0)>1000 and suites.get('trixie',0)>1000,suites
            assert c.execute("SELECT COUNT(*) FROM entries WHERE source='openssl' AND fixed IS NOT NULL").fetchone()[0]>0
        print('PASS: downloaded, validated and indexed the live Debian Security Tracker')
