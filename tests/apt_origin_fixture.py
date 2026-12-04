#!/usr/bin/env python3
"""Exercise python-apt against an isolated signed Debian-shaped repository.
The local test key simulates APT trust; no system indexes or packages are modified."""
import hashlib, os, subprocess, tempfile
from pathlib import Path
import apt_pkg
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src/adapters'))
import apt_origin

with tempfile.TemporaryDirectory(prefix='isec-origin-') as work:
    d=Path(work)
    for part in ('repo/dists/bookworm-security/main/binary-amd64','lists/partial','cache/archives/partial','aptparts','gnupg'):
        (d/part).mkdir(parents=True)
    (d/'gnupg').chmod(0o700)
    env=dict(os.environ,GNUPGHOME=str(d/'gnupg'),LC_ALL='C',LANG='C')
    subprocess.run(['gpg','--batch','--pinentry-mode','loopback','--passphrase','','--quick-generate-key','ISEC CI <ci@example.invalid>','ed25519','sign','0'],env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    (d/'key.gpg').write_bytes(subprocess.check_output(['gpg','--export'],env=env))
    packages=b'''Package: isec-demo
Version: 2.0
Architecture: amd64
Source: isec-source (2.0-1)
Filename: pool/isec-demo.deb
Size: 1
Description: Test

'''
    suite=d/'repo/dists/bookworm-security'
    (suite/'main/binary-amd64/Packages').write_bytes(packages)
    (suite/'Release').write_text('Origin: Debian\nLabel: Debian-Security\nSuite: oldstable-security\nCodename: bookworm-security\nArchitectures: amd64\nComponents: main\nSHA256:\n '+hashlib.sha256(packages).hexdigest()+f' {len(packages)} main/binary-amd64/Packages\n')
    subprocess.run(['gpg','--batch','--yes','--clearsign','-o',str(suite/'InRelease'),str(suite/'Release')],env=env,check=True,timeout=30)
    (d/'status').write_text('Package: isec-demo\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\nDescription: Test\n\n')
    (d/'sources.list').write_text(f'deb [signed-by={d}/key.gpg] file:{d}/repo bookworm-security main\n')
    opts={'Dir::Etc::sourcelist':d/'sources.list','Dir::Etc::sourceparts':d/'aptparts',
          'Dir::State::status':d/'status','Dir::State::lists':d/'lists','Dir::Cache':d/'cache',
          'Debug::NoLocking':'true','APT::Sandbox::User':subprocess.check_output(['id','-un'],text=True).strip(),
          'Acquire::Languages':'none','Dir::Etc::preferences':'/dev/null','Dir::Etc::preferencesparts':d/'aptparts'}
    args=['apt-get']+[v for k,value in opts.items() for v in ['-o',f'{k}={value}']]
    subprocess.run(args+['update'],env=env,check=True,timeout=60)
    for k,v in opts.items():apt_pkg.config.set(k,str(v))
    rows=apt_origin.collect('bookworm')
    assert rows==[dict(name='isec-demo:amd64',installed='1.0',target='2.0',source_package='isec-source',source_version='2.0-1',suite='bookworm-security')],rows
    assert apt_origin.collect('trixie')==[]
    print('PASS: Python APT reads actual signed candidate source version and suite; mismatched suite rejected')
