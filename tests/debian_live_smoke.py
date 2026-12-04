#!/usr/bin/env python3
"""Read the actual vendor JSON, with no inventories sent to the vendor."""
import os, sqlite3, subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as work:
    db=Path(work)/'test.db'
    p=subprocess.run(['target/debug/isec-server','sync-debian'],env=dict(os.environ,ISEC_DB=str(db)),capture_output=True,text=True,timeout=660)
    print(p.stdout+p.stderr,flush=True)
    p.check_returncode()
    with sqlite3.connect(str(db)+'.debian-tracker.sqlite') as c:
        suites=dict(c.execute('SELECT suite,count(*) FROM entries GROUP BY suite'))
        print('Actual Debian tracker records:',suites,flush=True)
        assert suites.get('bookworm',0)>1000 and suites.get('trixie',0)>1000,suites
        assert c.execute("SELECT COUNT(*) FROM entries WHERE source='openssl' AND fixed IS NOT NULL").fetchone()[0]>0
    print('PASS: downloaded, validated and indexed the live Debian Security Tracker')
