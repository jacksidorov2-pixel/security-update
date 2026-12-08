#!/usr/bin/env python3
"""Read only the official vulnerability XML archive to verify its schema.
Network unavailability is reported explicitly; this probe does not integrate BDU."""
import collections, time, tempfile, urllib.request, urllib.error, urllib.parse, zipfile
import xml.etree.ElementTree as ET
URL='https://bdu.fstec.ru/files/documents/vulxml.zip'
class OfficialOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        u=urllib.parse.urlsplit(newurl)
        if u.scheme!='https' or u.netloc!='bdu.fstec.ru':
            raise urllib.error.URLError('refused non-official redirect')
        return super().redirect_request(req,fp,code,msg,headers,newurl)
with tempfile.TemporaryFile() as f:
    try:
        req=urllib.request.Request(URL,headers={'User-Agent':'ISEC-Update-Center/0.8.16 schema-probe'})
        with urllib.request.build_opener(OfficialOnly()).open(req,timeout=30) as r:
            size=0;started=time.monotonic()
            while chunk:=r.read(65536):
                size+=len(chunk)
                if time.monotonic()-started>115:raise TimeoutError("official BDU download exceeded probe time budget")
                if size>128*1024*1024:raise ValueError('BDU ZIP exceeds compressed size limit')
                f.write(chunk)
    except (OSError,urllib.error.URLError) as e:
        print('::warning::Official BDU export not reachable from CI:',str(e)[:200],flush=True)
        raise SystemExit(0)
    f.seek(0)
    if not zipfile.is_zipfile(f):
        print("::warning::Official BDU URL did not return a ZIP archive; no verified schema")
        raise SystemExit(0)
    f.seek(0)
    with zipfile.ZipFile(f) as z:
        docs=[i for i in z.infolist() if not i.is_dir() and i.filename.lower().endswith('.xml')]
        assert len(docs)==1,'Expected a single official XML file'
        assert 0<docs[0].file_size<=1024**3,'Unexpected XML size'
        print('Official archive member:',docs[0].filename,'uncompressed bytes:',docs[0].file_size,flush=True)
        tag=lambda e:e.tag.rsplit('}',1)[-1]
        with z.open(docs[0]) as source:
            parser=ET.iterparse(source,events=('start','end'))
            depth=0;fields=collections.Counter();records=0;root=None
            for event,e in parser:
                if event=='start':
                    depth+=1
                    if depth==1:
                        root=e
                        print('Root:',tag(root),'attribute names:',list(root.attrib),flush=True)
                else:
                    if depth==2:
                        fields.update([tag(e)]+[tag(child) for child in e])
                        records+=1
                        if records>=1000:break
                        root.remove(e)
                    depth-=1
            assert records>0,'No direct XML records'
            print('Direct records sampled:',records,'element names:',dict(fields),flush=True)
            print('PASS: official BDU archive accessible and structural sample parsed; importer is a separate stage',flush=True)
