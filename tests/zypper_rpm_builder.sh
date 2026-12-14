#!/usr/bin/env bash
# Build disposable unsigned RPM payloads on a stable Fedora builder. The
# Tumbleweed fixture signs and consumes them in its own isolated trust domain.
set -euo pipefail
test -d /out
dnf -y install rpm-build >/dev/null
TOP=/tmp/isec-rpmbuild
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT}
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
  rpmbuild -bb --define "_topdir $TOP" "$TOP/SPECS/demo.spec" >/dev/null
}
build_rpm isec-ci-zypper 1.9
build_rpm isec-ci-zypper 1.10 $'Requires: isec-ci-zypper-dep >= 1:2.0-1\nRequires: isec-ci-zypper-new = 1:1.0-1'
build_rpm isec-ci-zypper-dep 1.0
build_rpm isec-ci-zypper-dep 2.0
build_rpm isec-ci-zypper-new 1.0
build_rpm isec-ci-zypper-unrelated 1.0
build_rpm isec-ci-zypper-unrelated 2.0
cp "$TOP"/RPMS/noarch/*.rpm /out/
test "$(find /out -maxdepth 1 -name '*.rpm' | wc -l)" -eq 7
