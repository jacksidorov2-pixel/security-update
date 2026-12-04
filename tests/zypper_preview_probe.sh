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
/usr/bin/zypper --non-interactive --no-refresh --xmlout update --dry-run --no-recommends -- isec-ci-zypper.noarch=1:1.10-1 >/tmp/preview.xml
cat /tmp/preview.xml
test "$(rpm -q --qf '%{VERSION}' isec-ci-zypper)" = 1.9
