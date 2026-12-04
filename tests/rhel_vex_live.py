"""Check real Red Hat metadata and real VEX documents with the production archive importer.
Avoid downloading the several hundred MB weekly snapshot on every push."""
import io,json,os,re,sqlite3,subprocess,tarfile,tempfile,urllib.request,urllib.error
from pathlib import Path
base='https://security.access.redhat.com/data/csaf/v2/vex/'
def get(path,limit):
    with urllib.request.urlopen(base+path,timeout=60) as r:
        data=r.read(limit+1)
        assert len(data)<=limit
        return data
try:
    snapshot=get('archive_latest.txt',256).decode().strip()
    assert re.fullmatch(r'csaf_vex_\d{4}-\d{2}-\d{2}\.tar\.zst',snapshot),snapshot
    checksum=get(snapshot+'.sha256',1024).decode().split()
    assert len(checksum)==2 and re.fullmatch('[0-9a-fA-F]{64}',checksum[0]) and checksum[1].lstrip('*')==snapshot,checksum
    records={}
    for cve in ['cve-2025-38095','cve-2025-21839','cve-2025-15467','cve-2023-20593']:
        doc=get(cve.split('-')[1]+'/'+cve+'.json',32*1024*1024);j=json.loads(doc)
        assert j['document']['tracking']['id']==cve.upper()
        records[cve]=doc
except urllib.error.HTTPError as e:
    if e.code==429 or 500<=e.code<600:
        print('::warning::Live Red Hat verification unavailable: HTTP',e.code);raise SystemExit(0)
    raise
with tempfile.TemporaryDirectory() as work:
    d=Path(work);tar=d/'live.tar';archive=d/'live.tar.zst';db=d/'isec.db'
    with tarfile.open(tar,'w') as t:
        for cve,doc in records.items():
            info=tarfile.TarInfo(cve+'.json');info.size=len(doc);t.addfile(info,io.BytesIO(doc))
    subprocess.run(['zstd','-q',str(tar),'-o',str(archive)],check=True)
    subprocess.run(['target/debug/isec-server','import-rhel-vex',str(archive),snapshot],env=dict(os.environ,ISEC_DB=str(db)),check=True)
    with sqlite3.connect(str(db)+'.rhel-vex.sqlite') as c:
        rows=c.execute('SELECT major,component,arch,cve,state FROM entries ORDER BY cve,major,component').fetchall()
        print('Actual Red Hat VEX component observations:',rows[:25], 'total:',len(rows))
        assert rows and all(r[0] in ('8','9','10') and r[4] in ('reported_needs_review','vendor_investigating') for r in rows)
        assert c.execute('SELECT documents,snapshot FROM metadata').fetchone()==(len(records),snapshot)
    print('PASS: actual Red Hat archive pointer/checksum format and official per-CVE VEX data decoded and indexed')
