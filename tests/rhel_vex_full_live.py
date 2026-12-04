#!/usr/bin/env python3
"""Verify the actual weekly Red Hat archive with the production importer.
Run on VEX importer changes and on demand, not on unrelated commits."""
import hashlib, os, re, resource, sqlite3, subprocess, tempfile, urllib.request
from pathlib import Path
BASE='https://security.access.redhat.com/data/csaf/v2/vex/'
LIMIT=1024**3
def small(path,limit):
    with urllib.request.urlopen(BASE+path,timeout=60) as r:
        raw=r.read(limit+1)
        assert len(raw)<=limit
        return raw.decode().strip()
name=small('archive_latest.txt',256)
assert re.fullmatch(r'csaf_vex_\d{4}-\d{2}-\d{2}\.tar\.zst',name),name
checksum=small(name+'.sha256',1024).split()
assert len(checksum)==2 and re.fullmatch('[0-9a-fA-F]{64}',checksum[0]) and checksum[1].lstrip('*')==name,checksum
with tempfile.TemporaryDirectory() as work:
    d=Path(work); archive=d/name; db=d/'isec.db'
    digest=hashlib.sha256(); total=0
    with urllib.request.urlopen(BASE+name,timeout=90) as r, archive.open('wb') as f:
        for chunk in iter(lambda:r.read(1024*1024),b''):
            total+=len(chunk)
            assert total<=LIMIT,'Red Hat archive exceeds download limit'
            digest.update(chunk);f.write(chunk)
    assert total>0 and digest.hexdigest()==checksum[0].lower(),'archive SHA-256 mismatch'
    print(f'Verified {name}: {total:,} compressed bytes',flush=True)
    # Independently count unique per-CVE file headers through streaming tar.
    # This proves the importer did not silently skip an oversized document.
    import tarfile
    expected=set(); largest=0
    decoder=subprocess.Popen(['zstd','-dc',str(archive)],stdout=subprocess.PIPE)
    with tarfile.open(fileobj=decoder.stdout,mode='r|') as t:
        for e in t:
            if not e.isfile():continue
            base=e.name.rsplit('/',1)[-1].lower()
            if not (base.startswith('cve-') and base.endswith('.json')):continue
            assert re.fullmatch(r'cve-\d{4}-\d{4,20}\.json',base),e.name
            assert base not in expected,e.name
            expected.add(base);largest=max(largest,e.size)
    while decoder.stdout.read(1024*1024):pass
    assert decoder.wait()==0 and len(expected)>10000
    print(f'Actual archive: {len(expected):,} documents; largest {largest:,} bytes',flush=True)
    binary=Path(os.environ.get('ISEC_SERVER_BINARY','target/release/isec-server')).resolve()
    subprocess.run([str(binary),'import-rhel-vex',str(archive),name],env=dict(os.environ,ISEC_DB=str(db)),check=True,timeout=720)
    with sqlite3.connect(str(db)+'.rhel-vex.sqlite') as c:
        rows,docs,snapshot=c.execute('SELECT rows,documents,snapshot FROM metadata').fetchone()
        assert docs==len(expected) and rows>0 and snapshot==name,(rows,docs,snapshot)
        assert c.execute('SELECT count(*) FROM entries').fetchone()[0]==rows
        assert c.execute('PRAGMA quick_check').fetchone()[0]=='ok'
    print(f'PASS: all {docs:,} official VEX documents imported; {rows:,} rows; child peak RSS {resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss:,} KiB')
