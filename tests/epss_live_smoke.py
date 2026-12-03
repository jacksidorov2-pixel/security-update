#!/usr/bin/env python3
"""Verify the exact Rust HTTP downloader and importer against the official daily file."""
import datetime, os, sqlite3, subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as work:
    db=Path(work)/'live.db'
    env=dict(os.environ,ISEC_DB=str(db))
    subprocess.run(['target/debug/isec-server','sync-risk','epss'],env=env,check=True,timeout=180)
    with sqlite3.connect(str(db)+'.risk.sqlite') as c:
        date,count=c.execute("SELECT source_date,records FROM risk_meta WHERE source='epss'").fetchone()
        n=c.execute("SELECT COUNT(*) FROM epss WHERE score>=0 AND score<=1 AND percentile>=0 AND percentile<=1").fetchone()[0]
        age=(datetime.datetime.now(datetime.timezone.utc).date()-datetime.date.fromisoformat(date)).days
        assert n==count and n>10000 and -1<=age<=3,(n,count,date,age)
    print(f'PASS: official EPSS {date}, {count:,} scored CVEs, verified Rust downloader/importer')
