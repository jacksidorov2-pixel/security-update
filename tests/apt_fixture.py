#!/usr/bin/env python3
"""Real APT solver on a private, synthetic package index. Never installs packages."""
import os, subprocess, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory(prefix="isec-apt-") as work:
    d=Path(work)
    for part in ["repo","lists/partial","cache/archives/partial","aptparts"]:
        (d/part).mkdir(parents=True)
    (d/"status").write_text("""Package: isec-demo
Status: install ok installed
Architecture: amd64
Version: 1.0
Description: Test

Package: isec-common
Status: install ok installed
Architecture: all
Version: 1.0
Description: Test
""")
    (d/"repo/Packages").write_text("""Package: isec-demo
Version: 2.0
Architecture: amd64
Depends: isec-common (= 2.0), isec-newdep
Filename: isec-demo.deb
Size: 1
Description: Test

Package: isec-common
Version: 2.0
Architecture: all
Filename: isec-common.deb
Size: 1
Description: Test

Package: isec-newdep
Version: 1.0
Architecture: all
Filename: isec-newdep.deb
Size: 1
Description: Test
""")
    (d/"sources.list").write_text(f"deb [trusted=yes] file:{d}/repo ./\n")
    env=dict(os.environ,LC_ALL="C",LANG="C")
    params={"Dir::Etc::sourcelist":d/"sources.list","Dir::Etc::sourceparts":d/"aptparts",
            "Dir::State::status":d/"status","Dir::State::lists":d/"lists","Dir::Cache":d/"cache",
            "Debug::NoLocking":"true","APT::Sandbox::User":subprocess.check_output(["id","-un"],text=True).strip(),
            "Acquire::Languages":"none","Dir::Etc::preferences":"/dev/null","Dir::Etc::preferencesparts":d/"aptparts"}
    args=["apt-get"]+[x for k,v in params.items() for x in ["-o",f"{k}={v}"]]
    subprocess.run(args+["update"],env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
    common=["-s","--no-remove","--no-install-recommends"]
    for name,extra in [
        ("selected.txt",["--only-upgrade","install","--","isec-demo:amd64=2.0"]),
        ("expanded.txt",["install","--","isec-demo:amd64=2.0","isec-common:all=2.0","isec-newdep:all=1.0"]),
        ("upgrade.txt",["--with-new-pkgs","upgrade"])]:
        result=subprocess.run(args+common+extra,env=env,check=True,capture_output=True,text=True,timeout=60)
        (d/name).write_text(result.stdout)
        print(name, "\n", result.stdout,flush=True)
    subprocess.run(["cargo","test","--lib","apt_real_fixture","--","--nocapture"],env=dict(env,ISEC_APT_FIXTURE_DIR=work),check=True,timeout=120)
