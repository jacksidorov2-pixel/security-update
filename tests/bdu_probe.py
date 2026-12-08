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
                # Sample the publisher's independent records, without
                # descriptions, links, or any device information.
                from collections import Counter
                declared=int(root.attrib["count"]);counts=Counter();platforms=Counter();products=Counter();versions=Counter()
                examples=[];known=[];total=0
                for event,e in parser:
                    if event!='end' or e.tag!='vul':continue
                    total+=1
                    identifiers=e.findall('./identifiers/identifier')
                    if not any((x.attrib.get('type','').upper()=='CVE' or (x.text or '').strip().upper().startswith('CVE-')) for x in identifiers):
                        counts['independent']+=1
                        for soft in e.findall('./vulnerable_software/soft'):
                            vendor=(soft.findtext('vendor') or '').strip()
                            name=(soft.findtext('name') or '').strip()
                            version=(soft.findtext('version') or '').strip()
                            platform=(soft.findtext('platform') or '').strip()
                            cpe=(soft.findtext('bducpe') or '').strip()
                            fields=cpe.split(':')
                            counts[f'CPE parts={len(fields)}']+=1
                            if len(fields)>2:counts['part '+fields[2]]+=1
                            platforms[platform[:120]]+=1
                            products[(vendor[:100],name[:100])]+=1
                            versions[version[:120]]+=1
                            sample=(vendor[:100],name[:100],version[:180],platform[:120],cpe[:250])
                            if len(examples)<35 and (len(fields)>2 and fields[2] in ['a','o'] or not cpe):examples.append(sample)
                            if len(known)<40 and any(x in (name+' '+vendor+' '+cpe).lower() for x in ['linux','macos','mac os','firefox','chrome','openssl','kaspersky','nginx','git','onedrive','mattermost','vlc','openssh','kernel','apple','libreoffice','postgresql']):known.append(sample)
                    root.clear()
                assert total==declared
                print('Independent structure:',counts,flush=True)
                print('Independent platforms:',platforms.most_common(20),flush=True)
                print('Independent products:',products.most_common(25),flush=True)
                print('Independent versions:',versions.most_common(25),flush=True)
                for sample in examples:print('Independent software example:',sample,flush=True)
                for sample in known:print('Known software example:',sample,flush=True)
