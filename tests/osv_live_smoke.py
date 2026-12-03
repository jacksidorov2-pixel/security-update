#!/usr/bin/env python3
"""Exercise the actual Canonical archive and native HTTPS downloader.
Never uses endpoint inventories or test fixture content to fake coverage."""
import os, re, sqlite3, subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as work:
    db=Path(work)/"isec.db"
    result=subprocess.run(["target/debug/isec-server","sync-osv"],env=dict(os.environ,ISEC_DB=str(db)),capture_output=True,text=True,timeout=540)
    print(result.stdout+result.stderr,flush=True)
    if result.returncode:
        # External HTTP availability is not a regression in the importer.
        # A schema, decompression or coverage failure still fails this job.
        if re.search(r'Error: "Ubuntu OSV HTTP (?:429|5\d\d)\b',result.stderr):
            print("::warning::LIVE OSV verification unavailable: Canonical returned a transient HTTP error after retry; offline archive tests still required.",flush=True)
            raise SystemExit(0)
        result.check_returncode()
    cache=sqlite3.connect(str(db)+".ubuntu-osv.sqlite")
    releases=dict(cache.execute("SELECT release,count(*) FROM entries GROUP BY release"))
    print("Actual Ubuntu OSV rows by release:",releases,flush=True)
    assert releases.get("24.04",0)>1000
    assert releases.get("26.04",0)>100
    assert cache.execute("SELECT count(*) FROM entries WHERE cve LIKE 'CVE-%'").fetchone()[0]>10000
    print("PASS: actual Canonical archive downloaded, decompressed, parsed and indexed with Ubuntu 26.04 coverage",flush=True)
