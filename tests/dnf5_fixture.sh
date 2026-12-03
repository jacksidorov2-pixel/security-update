#!/usr/bin/env bash
# Run only inside a disposable Fedora container, never on a workstation.
set -euo pipefail
test -f /.dockerenv
test -x /usr/bin/dnf5
dnf5 -y --setopt=install_weak_deps=False install rpm-build rpm-sign gnupg2 createrepo_c
export GNUPGHOME=/tmp/isec-gpg
mkdir -m 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'ISEC CI <ci@example.invalid>' rsa2048 sign 0
FPR="$(gpg --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10;exit}')"
gpg --armor --export "$FPR" >/tmp/isec-pubkey.asc
rpm --import /tmp/isec-pubkey.asc
TOP=/tmp/isec-rpmbuild
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT} /tmp/isec-repo
for version in 1.0 2.0; do
  cat > "$TOP/SPECS/demo.spec" <<SPEC
Name: isec-ci-fixture
Version: $version
Release: 1
Summary: Disposable ISEC fixture
License: MIT
BuildArch: noarch
%description
Disposable test package.
%install
mkdir -p %{buildroot}/usr/share/isec-ci-fixture
echo $version > %{buildroot}/usr/share/isec-ci-fixture/version
%files
/usr/share/isec-ci-fixture/version
SPEC
  rpmbuild -bb --define "_topdir $TOP" "$TOP/SPECS/demo.spec"
  rpmfile="$TOP/RPMS/noarch/isec-ci-fixture-$version-1.noarch.rpm"
  rpmsign --define "_openpgp_sign gpg" --define "_openpgp_sign_id $FPR" --define "_gpg_name $FPR" --addsign "$rpmfile"
  rpm -K "$rpmfile"
done
rpm -i "$TOP/RPMS/noarch/isec-ci-fixture-1.0-1.noarch.rpm"
cp "$TOP/RPMS/noarch/isec-ci-fixture-2.0-1.noarch.rpm" /tmp/isec-repo/
createrepo_c /tmp/isec-repo
# Ignore network repos during this test. Only the signed local fixture is available.
mkdir -p /tmp/old-repos
mv /etc/yum.repos.d/*.repo /tmp/old-repos/ 2>/dev/null || true
cat >/etc/yum.repos.d/isec-ci.repo <<REPO
[isec-ci]
name=ISEC local signed test
baseurl=file:///tmp/isec-repo
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///tmp/isec-pubkey.asc
REPO
dnf5 -q makecache
dnf5 -q repoquery --upgrades --latest-limit=1 --queryformat '%{name}.%{arch}|%{epoch}:%{version}-%{release}\n'
test "$(rpm -q --qf '%{VERSION}' isec-ci-fixture)" = 1.0
# Execute the actual native root helper, including real stored-transaction
# validation, package signature checks, exact replay and version verification.
# This is a local isolated test, not a remote task on a real workstation.
printf '%s' '{"updates":[{"source":"rpm","name":"isec-ci-fixture.noarch","installed":"0:1.0-1","target":"0:2.0-1"}]}' |
  /isec-agent apply-native-apt --stdin-plan
test "$(rpm -q --qf '%{VERSION}' isec-ci-fixture)" = 2.0
test "$(cat /usr/share/isec-ci-fixture/version)" = 2.0
echo 'PASS: signed real DNF5 exact transaction replay in disposable Fedora container'
