"""Public repository schema probe; run on a CI runner with direct HTTPS."""
import collections
import concurrent.futures
import gzip
import lzma
import subprocess
import urllib.request
import xml.etree.ElementTree as ET

BASES = {
    "fedora-44-updates": "https://dl.fedoraproject.org/pub/fedora/linux/updates/44/Everything/x86_64/",
    "alma-9-baseos": "https://repo.almalinux.org/almalinux/9/BaseOS/x86_64/os/",
    "alma-9-appstream": "https://repo.almalinux.org/almalinux/9/AppStream/x86_64/os/",
    "rocky-9-baseos": "https://download.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/",
    "rocky-9-appstream": "https://download.rockylinux.org/pub/rocky/9/AppStream/x86_64/os/",
}
def get(url, limit):
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(limit+1)
        if len(data)>limit: raise ValueError("metadata exceeds limit")
        return data

def probe(name,base):
    try:
        root=ET.fromstring(get(base+"repodata/repomd.xml",1024*1024))
        loc=root.find(".//{*}data[@type='updateinfo']/{*}location")
        assert loc is not None, "no updateinfo"
        href=loc.attrib["href"]
        raw=get(base+href,32*1024*1024)
        if href.endswith(".gz"): xml=gzip.decompress(raw)
        elif href.endswith(".xz"): xml=lzma.decompress(raw)
        elif href.endswith(".zst"): xml=subprocess.run(["zstd","-q","-d","-c"],input=raw,stdout=subprocess.PIPE,check=True).stdout
        else: xml=raw
        updates=ET.fromstring(xml)
        lines=[f"{name}: {href} -> {len(xml)} bytes; root {updates.tag}"]
        stats=collections.Counter()
        for u in updates.findall("{*}update"):
            stats[(u.get("type"),u.get("status"),(u.findtext("{*}id") or "").split("-")[0])]+=1
        lines.append(f"{name}: type/status/id prefix: {stats}")
        security=[u for u in updates.findall("{*}update") if u.get("type")=="security"]
        lines.append(f"{name}: security advisories={len(security)}, references={collections.Counter(r.get('type') for u in security for r in u.findall('./{*}references/{*}reference'))}")
        for u in security[:3]:
            lines.append(f"{name}: advisory {u.attrib}; id={u.findtext('{*}id')}; sev={u.findtext('{*}severity')}; refs={[r.attrib for r in u.findall('./{*}references/{*}reference')][:3]}; pkgs={[p.attrib for p in u.findall('./{*}pkglist/{*}collection/{*}package')][:3]}")
        return "\n".join(lines)
    except Exception as exc:
        return f"{name}: error {type(exc).__name__}: {exc}"

with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
    for result in pool.map(lambda p:probe(*p),BASES.items()):print(result,flush=True)
