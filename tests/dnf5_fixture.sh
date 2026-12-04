#!/usr/bin/env bash
# Run only inside disposable Fedora (DNF5) or Rocky Linux (DNF4) containers.
set -euo pipefail
test -f /.dockerenv
MODE="${1:-dnf5}"
case "$MODE" in
  dnf5) DNF=/usr/bin/dnf5 ;;
  dnf4) DNF=/usr/bin/dnf ;;
  *) exit 2 ;;
esac
test -x "$DNF"
"$DNF" -y --setopt=install_weak_deps=False install rpm-build rpm-sign gnupg2 createrepo_c shadow-utils util-linux python3
export GNUPGHOME=/tmp/isec-gpg
mkdir -m 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'ISEC CI <ci@example.invalid>' rsa2048 sign 0
FPR="$(gpg --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10;exit}')"
gpg --armor --export "$FPR" >/tmp/isec-pubkey.asc
rpm --import /tmp/isec-pubkey.asc
TOP=/tmp/isec-rpmbuild
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT} /tmp/isec-repo
build_rpm() {
  local name="$1" version="$2" requirements="$3"
  cat > "$TOP/SPECS/demo.spec" <<SPEC
Name: $name
Version: $version
Release: 1
Summary: Disposable ISEC fixture
License: MIT
BuildArch: noarch
$requirements
%description
Disposable test package.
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
build_rpm isec-ci-common 1.0 ''
build_rpm isec-ci-common 2.0 ''
build_rpm isec-ci-newdep 1.0 ''
build_rpm isec-ci-unrelated 1.0 ''
build_rpm isec-ci-unrelated 2.0 ''
build_rpm isec-ci-fixture 1.0 'Requires: isec-ci-common >= 1.0'
build_rpm isec-ci-fixture 2.0 $'Requires: isec-ci-common >= 2.0\nRequires: isec-ci-newdep >= 1.0'
rpm -i "$TOP/RPMS/noarch/isec-ci-fixture-1.0-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-common-1.0-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-unrelated-1.0-1.noarch.rpm"
cp "$TOP/RPMS/noarch/"*-2.0-1.noarch.rpm "$TOP/RPMS/noarch/isec-ci-newdep-1.0-1.noarch.rpm" /tmp/isec-repo/
createrepo_c /tmp/isec-repo
mkdir -p /tmp/old-repos
mv /etc/yum.repos.d/*.repo /tmp/old-repos/ 2>/dev/null || true
# Rocky/DNF4 may use additional repositories from a vendor plugin. Limit the
# disposable container's repository configuration to the signed test fixture.
cat >/etc/yum.repos.d/isec-ci.repo <<REPO
[isec-ci]
name=ISEC local signed test
baseurl=file:///tmp/isec-repo
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///tmp/isec-pubkey.asc
REPO
"$DNF" -q makecache
"$DNF" -q repoquery --upgrades --latest-limit=1 --queryformat '%{name}.%{arch}|%{epoch}:%{version}-%{release}\n'
test "$(rpm -q --qf '%{VERSION}' isec-ci-fixture)" = 1.0
useradd -m isec-fixture-user
original='{"updates":[{"source":"rpm","name":"isec-ci-fixture.noarch","installed":"0:1.0-1","target":"0:2.0-1"}]}'
# Resolve as a real unprivileged user, which must not change installed RPMs.
printf '%s' "$original" | runuser -u isec-fixture-user -- /isec-agent plan-native-rpm --stdin-plan >/tmp/resolved.json
cat /tmp/resolved.json
python3 - "$original" <<'PY'
import json, sys
original=json.loads(sys.argv[1])
resolved=json.load(open('/tmp/resolved.json'))
updates={u['name']:(u['installed'],u['target']) for u in resolved['updates']}
assert updates=={
    'isec-ci-fixture.noarch':('0:1.0-1','0:2.0-1'),
    'isec-ci-common.noarch':('0:1.0-1','0:2.0-1'),
    'isec-ci-newdep.noarch':('','0:1.0-1'),
},updates
with open('/tmp/native-request.json','w') as f:
    json.dump({'original':original,'effective':resolved},f)
PY
test "$(rpm -q --qf '%{VERSION}' isec-ci-fixture)" = 1.0
test "$(rpm -q --qf '%{VERSION}' isec-ci-common)" = 1.0
if rpm -q isec-ci-newdep; then echo "unexpected dependency installation"; exit 1; fi
# Without the recorded dependency expansion, the root helper must refuse.
if printf '%s' "$original" | /isec-agent apply-native-apt --stdin-plan; then
  echo 'ERROR: unrecorded dependencies installed'; exit 1
fi
test "$(rpm -q --qf '%{VERSION}' isec-ci-fixture)" = 1.0
test "$(rpm -q --qf '%{VERSION}' isec-ci-common)" = 1.0
if rpm -q isec-ci-newdep; then echo "unexpected dependency installation"; exit 1; fi
# Re-resolve and install the exact expanded transaction with signatures enabled.
/isec-agent apply-native-apt --stdin-resolved-plan </tmp/native-request.json
test "$(rpm -q --qf '%{VERSION}' isec-ci-fixture)" = 2.0
test "$(rpm -q --qf '%{VERSION}' isec-ci-common)" = 2.0
test "$(rpm -q --qf '%{VERSION}' isec-ci-newdep)" = 1.0
test "$(rpm -q --qf '%{VERSION}' isec-ci-unrelated)" = 1.0
test "$(cat /usr/share/isec-ci-fixture/version)" = 2.0
echo "PASS: $MODE unprivileged resolution, refused unrecorded dependencies, signed RPM upgrade, dependency installation, unrelated package unchanged"
