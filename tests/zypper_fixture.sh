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
useradd -m isec-ci-user
su -s /bin/sh isec-ci-user -c '/usr/bin/zypper --non-interactive --no-refresh --xmlout list-updates --type package' >/tmp/isec-zypper-native.xml
cat /tmp/isec-zypper-native.xml
su -s /bin/sh isec-ci-user -c '/isec-agent inventory-json' >/tmp/isec-inventory.json
python3 - <<'PY'
import json, xml.etree.ElementTree as ET
raw=ET.parse('/tmp/isec-zypper-native.xml')
assert any(row.get('name')=='isec-ci-zypper' and row.get('edition')=='1:1.10-1' for row in raw.findall('./update-status/update-list/update')), ET.tostring(raw.getroot())
data=json.load(open('/tmp/isec-inventory.json'))
assert data['native_rpm'] is False, data
status={s['source']:s for s in data['sources']}
assert status['rpm']['state']=='ok', status
assert status['rpm_updates']['state']=='cached', status
assert any(p['source']=='rpm' and p['name']=='isec-ci-zypper.noarch' and p['version']=='1:1.9-1' for p in data['packages']), data
assert {'source':'rpm','name':'isec-ci-zypper.noarch','target':'1:1.10-1'} in data['available'],data
assert not data.get('rpm_advisories') and not data.get('rpm_candidate_evidence'), data
PY
test "$(rpm -q --qf '%{VERSION}' isec-ci-zypper)" = 1.9
# The native diagnostic is local-admin-only and resolves mandatory dependencies,
# including one existing RPM upgrade and one new package. No RPM changes.
cat >/tmp/isec-plan.json <<'JSON'
{"updates":[{"source":"rpm","name":"isec-ci-zypper.noarch","installed":"1:1.9-1","target":"1:1.10-1"}]}
JSON
chmod 644 /tmp/isec-plan.json
rpm -qa --qf '%{NAME}.%{ARCH}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' | sort >/tmp/isec-rpm-before
/usr/bin/zypper --non-interactive --no-refresh --xmlout update --dry-run --no-recommends -- isec-ci-zypper.noarch=1:1.10-1 >/tmp/isec-transaction.xml
cat /tmp/isec-transaction.xml
/isec-agent plan-native-zypper --stdin-plan </tmp/isec-plan.json >/tmp/isec-expanded.json
cat /tmp/isec-expanded.json
python3 - <<'PY'
import json
plan=json.load(open('/tmp/isec-expanded.json'))
rows={u['name']:(u['installed'],u['target']) for u in plan['updates']}
assert rows=={'isec-ci-zypper.noarch':('1:1.9-1','1:1.10-1'),
              'isec-ci-zypper-dep.noarch':('1:1.0-1','1:2.0-1'),
              'isec-ci-zypper-new.noarch':('','1:1.0-1')},plan
PY
if su -s /bin/sh isec-ci-user -c '/isec-agent plan-native-zypper --stdin-plan </tmp/isec-plan.json'; then
  echo 'Unexpected non-root diagnostic success'; exit 1
fi
sed 's/1:1.9-1/1:1.8-1/' /tmp/isec-plan.json >/tmp/isec-stale.json
if /isec-agent plan-native-zypper --stdin-plan </tmp/isec-stale.json; then
  echo 'Unexpected stale plan success'; exit 1
fi
# The generic installer must remain unavailable, even when run as root.
if /isec-agent apply-native-apt --stdin-plan </tmp/isec-plan.json; then
  echo 'Unexpected SUSE installation success'; exit 1
fi
rpm -qa --qf '%{NAME}.%{ARCH}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' | sort >/tmp/isec-rpm-after
cmp /tmp/isec-rpm-before /tmp/isec-rpm-after
# An independently installed update should disappear from the catalogue.
rpm -U "$TOP/RPMS/noarch/isec-ci-zypper-1.10-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-zypper-dep-2.0-1.noarch.rpm" "$TOP/RPMS/noarch/isec-ci-zypper-new-1.0-1.noarch.rpm"
su -s /bin/sh isec-ci-user -c '/isec-agent inventory-json' >/tmp/isec-current.json
python3 - <<'PY'
import json
data=json.load(open('/tmp/isec-current.json'))
assert any(s['source']=='rpm_updates' and s['state']=='cached' for s in data['sources']),data
assert not any(p['source']=='rpm' and p['name']=='isec-ci-zypper.noarch' for p in data['available']),data
PY
echo 'PASS: Zypper XML catalogue and exact dependency preview; non-root and stale plans rejected; no RPM changes'
