#!/usr/bin/env python3
"""Verify the official archive using the authorized, source-local TLS exception."""
import ssl, urllib.request, tempfile, time, zipfile, xml.etree.ElementTree as ET
URL='https://bdu.fstec.ru/files/documents/vulxml.zip'
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
def download(path):
    context=ssl._create_unverified_context()
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=context))
    req=urllib.request.Request(URL,headers={'User-Agent':'ISEC-Update-Center BDU importer test'})
    with opener.open(req,timeout=60) as r,open(path,'wb') as f:
        size=0;started=time.monotonic()
        while chunk:=r.read(65536):
            size+=len(chunk)
            if size>128*1024*1024 or time.monotonic()-started>240:
                raise ValueError('BDU download exceeds bounds')
            f.write(chunk)
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:
        path=d+'/bdu.zip'
        print('BDU TLS exception: official URL only, no redirects',flush=True)
        download(path)
        with zipfile.ZipFile(path) as z:
            infos=[i for i in z.infolist() if not i.is_dir() and i.filename.lower().endswith('.xml')]
            assert len(z.infolist())<=32 and len(infos)==1 and infos[0].filename.lower().endswith('.xml') and 0<infos[0].file_size<=1024**3
            with z.open(infos[0]) as f:
                parser=ET.iterparse(f,events=('start','end'))
                _,root=next(parser)
                assert root.tag=='vulnerabilities' and int(root.attrib['count'])>10000
                print('PASS: official BDU ZIP schema; declared count:',root.attrib['count'],'XML bytes:',infos[0].file_size,flush=True)
