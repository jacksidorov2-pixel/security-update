#!/usr/bin/env bash
# Real native Zypper XML and cache-only inventory on a disposable container.
set -euo pipefail
test -f /.dockerenv
test -x /usr/bin/zypper
zypper --non-interactive --gpg-auto-import-keys install --no-recommends -y rpm-build createrepo_c shadow util-linux python3 gpg2
export GNUPGHOME=/tmp/isec-zypper-gpg
mkdir -m 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'ISEC Zypper CI <ci@example.invalid>' rsa2048 sign 0
FPR="$(gpg --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10;exit}')"
gpg --armor --export "$FPR" >/tmp/isec-zypper-key.asc
rpm --import /tmp/isec-zypper-key.asc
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
  local rpmfile="$TOP/RPMS/noarch/$name-$version-1.noarch.rpm"
  rpmsign --define "_openpgp_sign gpg" --define "_openpgp_sign_id $FPR" --define "_gpg_name $FPR" --addsign "$rpmfile"
  rpm -K "$rpmfile"
}
build_rpm isec-ci-zypper 1.9
build_rpm isec-ci-zypper 1.10 $'Requires: isec-ci-zypper-dep >= 1:2.0-1\nRequires: isec-ci-zypper-new = 1:1.0-1'
build_rpm isec-ci-zypper-dep 1.0
build_rpm isec-ci-zypper-dep 2.0
build_rpm isec-ci-zypper-new 1.0
build_rpm isec-ci-zypper-unrelated 1.0
build_rpm isec-ci-zypper-unrelated 2.0
rpm -i "$TOP/RPMS/noarch/isec-ci-zypper-1.9-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-zypper-dep-1.0-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-zypper-unrelated-1.0-1.noarch.rpm"
cp "$TOP/RPMS/noarch/isec-ci-zypper-1.10-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-zypper-dep-2.0-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-zypper-new-1.0-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-zypper-unrelated-2.0-1.noarch.rpm" /tmp/isec-zypper-repo/
createrepo_c /tmp/isec-zypper-repo
gpg --batch --yes --armor --detach-sign --local-user "$FPR" -o /tmp/isec-zypper-repo/repodata/repomd.xml.asc /tmp/isec-zypper-repo/repodata/repomd.xml
cp /tmp/isec-zypper-key.asc /tmp/isec-zypper-repo/repodata/repomd.xml.key
# Use only the temporary, signed local test repository. The test key is
# trusted exclusively in this disposable container.
mv /etc/zypp/repos.d/*.repo /tmp/isec-old-repos/ 2>/dev/null || true
zypper --non-interactive addrepo --gpgcheck "dir:/tmp/isec-zypper-repo" isec-ci-local
zypper --non-interactive --gpg-auto-import-keys refresh isec-ci-local
zypper --non-interactive --no-refresh --xmlout repos
printf 'modified fixture' >>/tmp/isec-zypper-repo/isec-ci-zypper-1.10-1.noarch.rpm
# The isolated controller transport is deliberately exercised without the Rust
# summary gate for this diagnostic. Only test fixture RPMs in this container.
set +e
printf y | timeout 50s python3 -I /pty.py 'isec-ci-zypper.noarch=1:1.10-1' >/tmp/frame
rc=$?
set -e
echo "Transport status: $rc"
rpm -q --qf '%{VERSION}\n' isec-ci-zypper
test "$rc" -eq 1
test "$(wc -c </tmp/frame)" -gt 4
test "$(rpm -q --qf '%{VERSION}' isec-ci-zypper)" = 1.9
