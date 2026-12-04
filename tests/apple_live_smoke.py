#!/usr/bin/env python3
"""Verify the actual vendor index and full Apple advisory snapshot."""
import os, re, sqlite3, subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as work:
    db=Path(work)/'test.db'
    result=subprocess.run(['target/debug/isec-server','sync-apple'],env=dict(os.environ,ISEC_DB=str(db)),
                          capture_output=True,text=True,timeout=540)
    print(result.stdout+result.stderr,flush=True)
    if result.returncode:
        # A vendor transport outage is not a successful live verification.
        # Keep the offline parser/API checks mandatory and visibly warn.
        if re.search(r'Apple HTTP (?:403|429|5\d\d)\b|Apple HTTPS (?:request|response) failed|Apple synchronization timeout',result.stderr):
            print('::warning::LIVE Apple verification unavailable due to vendor transport; offline HTML/API checks still mandatory.',flush=True)
            raise SystemExit(0)
        result.check_returncode()
    with sqlite3.connect(str(db)+'.apple-advisories.sqlite') as c:
        products=dict(c.execute('SELECT product,count(*) FROM entries GROUP BY product'))
        branches=dict(c.execute("SELECT major,count(*) FROM entries WHERE product='macOS' GROUP BY major"))
        print('Apple CVE rows by product:',products,'macOS branches:',branches,flush=True)
        assert products.get('macOS',0)>100 and products.get('Safari',0)>10,products
        assert branches.get(15,0)>10 and branches.get(26,0)>10,branches
        assert c.execute('SELECT documents FROM metadata').fetchone()[0]>10
    print('PASS: actual Apple security release index and full macOS/Safari advisory snapshot imported',flush=True)
