#!/usr/bin/env bash
# Real native Zypper XML and cache-only inventory on a disposable container.
set -euo pipefail
test -f /.dockerenv
test -x /usr/bin/zypper
zypper --non-interactive --gpg-auto-import-keys install --no-recommends -y rpm-build createrepo_c shadow util-linux python3
TOP=/tmp/isec-rpmbuild
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT} /tmp/isec-zypper-repo /tmp/isec-old-repos
build_rpm() {
  local version="$1"
  cat >"$TOP/SPECS/demo.spec" <<SPEC
Name: isec-ci-zypper
Version: $version
Release: 1
Epoch: 1
Vendor: ISEC CI
Summary: Disposable Zypper catalogue fixture
License: MIT
BuildArch: noarch
%description
Test data only; never shipped.
%install
mkdir -p %{buildroot}/usr/share/isec-ci-zypper
echo $version > %{buildroot}/usr/share/isec-ci-zypper/version
%files
/usr/share/isec-ci-zypper/version
SPEC
  rpmbuild -bb --define "_topdir $TOP" "$TOP/SPECS/demo.spec"
}
build_rpm 1.9
build_rpm 1.10
rpm -i "$TOP/RPMS/noarch/isec-ci-zypper-1.9-1.noarch.rpm"
cp "$TOP/RPMS/noarch/isec-ci-zypper-1.10-1.noarch.rpm" /tmp/isec-zypper-repo/
createrepo_c /tmp/isec-zypper-repo
# Use only the temporary local fixture. No signature policy changes on any
# real workstation; this repository tests catalogue parsing, not trust.
mv /etc/zypp/repos.d/*.repo /tmp/isec-old-repos/ 2>/dev/null || true
zypper --non-interactive addrepo --no-gpgcheck "dir:/tmp/isec-zypper-repo" isec-ci-local
zypper --non-interactive refresh isec-ci-local
/usr/bin/zypper --non-interactive --no-refresh --xmlout update --dry-run --no-recommends -- isec-ci-zypper.noarch=1:1.10-1 >/tmp/preview.xml
cat /tmp/preview.xml
test "$(rpm -q --qf '%{VERSION}' isec-ci-zypper)" = 1.9
