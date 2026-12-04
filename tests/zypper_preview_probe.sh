#!/usr/bin/env bash
# Real native Zypper XML and cache-only inventory on a disposable container.
set -euo pipefail
test -f /.dockerenv
test -x /usr/bin/zypper
zypper --non-interactive --gpg-auto-import-keys install --no-recommends -y rpm-build createrepo_c shadow util-linux python3
TOP=/tmp/isec-rpmbuild
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT} /tmp/isec-zypper-repo /tmp/isec-old-repos
build_rpm() {
  local name="$1" version="$2" requirements="${3:-}"
  cat >"$TOP/SPECS/demo.spec" <<SPEC
Name: $name
Version: $version
Release: 1
Epoch: 1
Vendor: ISEC CI
Summary: Disposable Zypper catalogue fixture
License: MIT
BuildArch: noarch
$requirements
%description
Test data only; never shipped.
%install
mkdir -p %{buildroot}/usr/share/$name
echo $version > %{buildroot}/usr/share/$name/version
%files
/usr/share/$name/version
SPEC
  rpmbuild -bb --define "_topdir $TOP" "$TOP/SPECS/demo.spec"
}
build_rpm isec-ci-zypper 1.9
build_rpm isec-ci-zypper 1.10 $'Requires: isec-ci-zypper-dep >= 1:2.0-1\nRequires: isec-ci-zypper-new = 1:1.0-1'
build_rpm isec-ci-zypper-dep 1.0
build_rpm isec-ci-zypper-dep 2.0
build_rpm isec-ci-zypper-new 1.0
rpm -i "$TOP/RPMS/noarch/isec-ci-zypper-1.9-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-zypper-dep-1.0-1.noarch.rpm"
cp "$TOP/RPMS/noarch/isec-ci-zypper-1.10-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-zypper-dep-2.0-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-zypper-new-1.0-1.noarch.rpm" /tmp/isec-zypper-repo/
createrepo_c /tmp/isec-zypper-repo
# Use only the temporary local fixture. No signature policy changes on any
# real workstation; this repository tests catalogue parsing, not trust.
mv /etc/zypp/repos.d/*.repo /tmp/isec-old-repos/ 2>/dev/null || true
zypper --non-interactive addrepo --no-gpgcheck "dir:/tmp/isec-zypper-repo" isec-ci-local
zypper --non-interactive refresh isec-ci-local
rpm -qa --qf '%{NAME}.%{ARCH}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' | sort >/tmp/before
python3 - <<'PY'
import os, pty, select, time, signal, xml.etree.ElementTree as ET
args=['/usr/bin/zypper','--no-refresh','--xmlout','update','--no-recommends','--','isec-ci-zypper.noarch=1:1.10-1']
pid,fd=pty.fork()
if pid==0:
    os.execve(args[0],args,{'PATH':'/usr/bin:/usr/sbin:/bin:/sbin','LC_ALL':'C','LANG':'C','HOME':'/root','TERM':'dumb'})
raw=bytearray()
try:
    end=time.monotonic()+30
    while b'</prompt>' not in raw:
        if time.monotonic()>end or len(raw)>1024*1024: raise RuntimeError('prompt not reached')
        ready,_,_=select.select([fd],[],[],0.5)
        if ready: raw.extend(os.read(fd,65536))
    xml=bytes(raw)
    print(xml.decode(errors='replace'),flush=True)
    a=xml.index(b'<install-summary')
    b=xml.index(b'</install-summary>')+len(b'</install-summary>')
    summary=ET.fromstring(xml[a:b])
    assert summary.get('packages-to-change')=='3'
    assert b'<prompt id="0">' in xml
    # Stay stopped at the confirmation prompt; confirm database version
    # separately in the shell after sending a negative response.
    ready,_,_=select.select([fd],[],[],1)
    if ready:
        raw.extend(os.read(fd,65536))
    os.write(fd,b'n\n')
    while time.monotonic()<end:
        child,status=os.waitpid(pid,os.WNOHANG)
        if child: break
        ready,_,_=select.select([fd],[],[],0.5)
        if ready:
            try: raw.extend(os.read(fd,65536))
            except OSError: pass
    else: raise RuntimeError('no cancellation')
    print('PTY cancellation process status:',os.waitstatus_to_exitcode(status))
    print(bytes(raw).decode(errors='replace'),flush=True)
finally:
    try: os.kill(pid,signal.SIGKILL)
    except ProcessLookupError: pass
    try: os.waitpid(pid,0)
    except ChildProcessError: pass
    os.close(fd)
PY
rpm -qa --qf '%{NAME}.%{ARCH}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' | sort >/tmp/after
cmp /tmp/before /tmp/after
echo 'PASS: native confirmation prompt reached and cancelled, no RPM state changed'
