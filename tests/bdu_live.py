#!/usr/bin/env python3
"""Exercise the actual Rust HTTPS downloader and importer against the official feed."""
import os, sqlite3, subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as work:
    db=Path(work)/'test.db'
    env=dict(os.environ,ISEC_DB=str(db),ISEC_BDU_TLS_INSECURE='1')
    p=subprocess.run(['target/debug/isec-server','sync-risk','bdu'],env=env,capture_output=True,text=True,timeout=300)
    print(p.stdout+p.stderr,flush=True)
    p.check_returncode()
    c=sqlite3.connect(str(db)+'.risk.sqlite')
    rows=c.execute('SELECT count(*) FROM bdu_records').fetchone()[0]
    links=c.execute('SELECT count(*) FROM bdu_cves').fetchone()[0]
    independent=c.execute('SELECT count(*) FROM bdu_records WHERE id NOT IN (SELECT bdu_id FROM bdu_cves)').fetchone()[0]
    assert rows>=10000 and links>=1000 and independent>0,(rows,links,independent)
    assert c.execute("SELECT records FROM risk_meta WHERE source='bdu'").fetchone()[0]==rows
    print(f'PASS: official BDU import: {rows} records, {links} exact CVE associations, {independent} without CVE',flush=True)
