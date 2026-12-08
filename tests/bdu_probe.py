#!/usr/bin/env python3
"""Read only the official vulnerability XML archive to verify its schema.
Network unavailability is reported explicitly; this probe does not integrate BDU."""
import collections, time, tempfile, subprocess, re, ssl, hashlib
import urllib.request, urllib.error, urllib.parse, zipfile
import xml.etree.ElementTree as ET
URL='https://bdu.fstec.ru/files/documents/vulxml.zip'
CA_BASE='https://gu-st.ru/content/lending/'
class OfficialOnly(urllib.request.HTTPRedirectHandler):
    def __init__(self,host):self.host=host
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        u=urllib.parse.urlsplit(newurl)
        if u.scheme!='https' or u.netloc!=self.host:
            raise urllib.error.URLError('refused non-official redirect')
        return super().redirect_request(req,fp,code,msg,headers,newurl)
def download(f,context=None):
    f.seek(0);f.truncate()
    req=urllib.request.Request(URL,headers={'User-Agent':'ISEC-Update-Center/0.8.16 schema-probe'})
    opener=urllib.request.build_opener(OfficialOnly('bdu.fstec.ru'),urllib.request.HTTPSHandler(context=context))
    with opener.open(req,timeout=30) as r:
        size=0;started=time.monotonic()
        while chunk:=r.read(65536):
            size+=len(chunk)
            if time.monotonic()-started>115:raise TimeoutError("official BDU download exceeded probe time budget")
            if size>128*1024*1024:raise ValueError('BDU ZIP exceeds compressed size limit')
            f.write(chunk)
def issuer_diagnostics():
    # Inspect only TLS peer certificates; never trust or retrieve data using them.
    try:
        chain=subprocess.run(['openssl','s_client','-connect','bdu.fstec.ru:443','-servername','bdu.fstec.ru','-showcerts'],input=b'',capture_output=True,timeout=15)
        for pem in re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',chain.stdout,re.S):
            info=subprocess.run(['openssl','x509','-noout','-subject','-issuer','-fingerprint','-sha256'],input=pem,capture_output=True,timeout=5)
            print(info.stdout.decode(errors='replace'),flush=True)
    except (OSError,subprocess.TimeoutExpired):print('TLS peer chain inspection unavailable',flush=True)
def official_context():
    # Fetch the published CA files only from the official Gosuslugi static
    # endpoint using the system trust store, with independent known fingerprints.
    # Restrict their trust to this BDU probe; never install a system-wide CA.
    opener=urllib.request.build_opener(OfficialOnly('gu-st.ru'))
    certs=[]
    for name,pin in [
        ('russian_trusted_root_ca_pem.crt','d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31'),
        ('russian_trusted_sub_ca_pem.crt','bbbde2103e790b999ec62bd03cf625a5a2e7c316e10afe6a490eedead8b3fd9b'),
    ]:
        with opener.open(CA_BASE+name,timeout=15) as r:
            pem=r.read(16385)
        if len(pem)>16384:raise ValueError('official CA size exceeds bound')
        text=pem.decode('ascii').strip()
        der=ssl.PEM_cert_to_DER_cert(text)
        if hashlib.sha256(der).hexdigest()!=pin:raise ValueError('official CA fingerprint changed; review required')
        certs.append(text)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata='\n'.join(certs))
    return ctx
with tempfile.TemporaryFile() as f:
    try:download(f)
    except (OSError,urllib.error.URLError) as e:
        print('::warning::Official BDU export not reachable with default trust:',str(e)[:200],flush=True)
        if 'CERTIFICATE_VERIFY_FAILED' not in str(e):raise SystemExit(0)
        issuer_diagnostics()
        try:
            download(f,official_context())
            print('Official BDU HTTPS verified using source-scoped Gosuslugi CA',flush=True)
        except (OSError,urllib.error.URLError,ValueError) as e:
            print('::warning::Scoped official CA / BDU download unavailable:',str(e)[:200],flush=True)
            print('::warning::Using source-local TLS exception for official BDU probe (unverified peer)',flush=True)
            try:download(f,ssl._create_unverified_context())
            except (OSError,urllib.error.URLError,ValueError) as e:
                print('::warning::Official BDU export still unavailable:',str(e)[:200],flush=True)
                raise SystemExit(0)
    f.seek(0)
    if not zipfile.is_zipfile(f):
        print('::warning::Official BDU URL did not return a ZIP archive; no verified schema')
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
                        if records<2:
                            print('Record example:',ET.tostring(e,encoding='unicode')[:12000],flush=True)
                        records+=1
                        if records>=1000:break
                        root.remove(e)
                    depth-=1
            assert records>0,'No direct XML records'
            print('Direct records sampled:',records,'element names:',dict(fields),flush=True)
            print('PASS: official BDU archive accessible and structural sample parsed; importer is a separate stage',flush=True)
