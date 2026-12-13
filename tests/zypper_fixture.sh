#!/usr/bin/env bash
# Real native Zypper XML and cache-only inventory on a disposable container.
set -euo pipefail
test -f /.dockerenv
test -x /usr/bin/zypper
# Rolling-release mirrors can briefly disagree with repository metadata.
# Retry only dependency setup, never the signed native transaction assertions.
# The fixture dependencies are all in OSS. Do not refresh Non-Oss,
# multimedia codecs or the update repository in this disposable container.
# Keep the same signature verification and use the official HTTPS OSS URL.
mkdir -p /tmp/isec-bootstrap-repos
mv /etc/zypp/repos.d/*.repo /tmp/isec-bootstrap-repos/ 2>/dev/null || true
zypper --non-interactive addrepo --gpgcheck https://download.opensuse.org/tumbleweed/repo/oss/ isec-bootstrap-oss
bootstrap_ok=0
for attempt in 1 2 3; do
  echo "openSUSE test dependency setup: attempt $attempt/3"
  if timeout 240s zypper --non-interactive --gpg-auto-import-keys refresh --force isec-bootstrap-oss &&
     timeout 300s zypper --non-interactive --gpg-auto-import-keys install --no-recommends -y rpm-build createrepo_c shadow util-linux python3 gpg2; then
    bootstrap_ok=1
    break
  fi
  if [ "$attempt" -lt 3 ]; then
    zypper --non-interactive clean --all
    sleep "$((attempt * 5))"
  fi
done
if [ "$bootstrap_ok" -ne 1 ]; then
  echo "ERROR: openSUSE CI dependencies unavailable after three attempts" >&2
  exit 1
fi
for tool in rpmbuild rpmsign createrepo_c python3 gpg useradd su; do
  command -v "$tool" >/dev/null
done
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
useradd -m isec-ci-user
su -s /bin/sh isec-ci-user -c '/usr/bin/zypper --non-interactive --no-refresh --xmlout list-updates --type package' >/tmp/isec-zypper-native.xml
cat /tmp/isec-zypper-native.xml
su -s /bin/sh isec-ci-user -c '/isec-agent inventory-json' >/tmp/isec-inventory.json
python3 - <<'PY'
import json, xml.etree.ElementTree as ET
raw=ET.parse('/tmp/isec-zypper-native.xml')
assert any(row.get('name')=='isec-ci-zypper' and row.get('edition')=='1:1.10-1' for row in raw.findall('./update-status/update-list/update')), ET.tostring(raw.getroot())
data=json.load(open('/tmp/isec-inventory.json'))
assert data['native_rpm'] is True, data
assert any(s['source']=='zypper_native' and s['state']=='ok' for s in data['sources']),data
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
# Direct unexpanded native requests must remain blocked, even as root.
if /isec-agent apply-native-apt --stdin-plan </tmp/isec-plan.json; then
  echo 'Unexpected unexpanded SUSE installation success'; exit 1
fi
rpm -qa --qf '%{NAME}.%{ARCH}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' | sort >/tmp/isec-rpm-after
cmp /tmp/isec-rpm-before /tmp/isec-rpm-after
# The verified live summary must exactly reproduce the approved dependency
# plan. Omitting mandatory dependencies must never start installation.
python3 - <<'PY'
import json
original=json.load(open('/tmp/isec-plan.json'))
expanded=json.load(open('/tmp/isec-expanded.json'))
json.dump({'original':original,'effective':original},open('/tmp/isec-no-deps.json','w'))
json.dump({'original':original,'effective':expanded},open('/tmp/isec-consented.json','w'))
wrong=json.loads(json.dumps(expanded))
next(u for u in wrong['updates'] if u['name']=='isec-ci-zypper-dep.noarch')['target']='1:3.0-1'
json.dump({'original':original,'effective':wrong},open('/tmp/isec-wrong.json','w'))
PY
for plan in /tmp/isec-no-deps.json /tmp/isec-wrong.json; do
  if /isec-agent apply-native-apt --stdin-resolved-plan <"$plan"; then
    echo "Unexpected success for $plan"; exit 1
  fi
done
if su -s /bin/sh isec-ci-user -c '/isec-agent apply-native-apt --stdin-resolved-plan </tmp/isec-consented.json'; then
  echo 'Unexpected non-root installation success'; exit 1
fi
# Explicitly relaxed trust is rejected before the native transaction begins.
zypper --non-interactive modifyrepo --no-gpgcheck isec-ci-local
if /isec-agent apply-native-apt --stdin-resolved-plan </tmp/isec-consented.json; then
  echo 'Unexpected unsigned-repository installation success'; exit 1
fi
zypper --non-interactive modifyrepo --gpgcheck isec-ci-local
zypper --non-interactive --gpg-auto-import-keys refresh isec-ci-local
mkdir -p /etc/zypp/zypp.conf.d
printf '[main]\npkg_gpgcheck = off\n' >/etc/zypp/zypp.conf.d/99-isec-fixture.conf
if /isec-agent apply-native-apt --stdin-resolved-plan </tmp/isec-consented.json; then
  echo 'Unexpected relaxed global signature policy success'; exit 1
fi
rm /etc/zypp/zypp.conf.d/99-isec-fixture.conf
rpm -qa --qf '%{NAME}.%{ARCH}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' | sort >/tmp/isec-rpm-rejected
cmp /tmp/isec-rpm-before /tmp/isec-rpm-rejected
# Corrupt a package *after* signing the repository metadata. The real
# transaction must not accept a checksum/signature failure or a follow-up
# prompt. Restore the exact signed bytes before the success test.
RPM_FILE=/tmp/isec-zypper-repo/isec-ci-zypper-1.10-1.noarch.rpm
cp "$RPM_FILE" /tmp/isec-good-package.rpm
printf 'modified fixture' >>"$RPM_FILE"
set +e
timeout 30s /isec-agent apply-native-apt --stdin-resolved-plan </tmp/isec-consented.json
rc=$?
set -e
if [ "$rc" -eq 0 ] || [ "$rc" -eq 124 ] || [ "$rc" -ge 128 ]; then
  echo "Modified signed RPM was not safely rejected (status $rc)"; exit 1
fi
mv /tmp/isec-good-package.rpm "$RPM_FILE"
zypper --non-interactive clean isec-ci-local
rpm -qa --qf '%{NAME}.%{ARCH}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' | sort >/tmp/isec-rpm-corrupt
cmp /tmp/isec-rpm-before /tmp/isec-rpm-corrupt
# Confirm the same native process, install precisely the three consented
# signed RPMs, and verify that the unrelated eligible upgrade stays untouched.
/isec-agent apply-native-apt --stdin-resolved-plan </tmp/isec-consented.json
test "$(rpm -q --qf '%{VERSION}' isec-ci-zypper)" = 1.10
test "$(rpm -q --qf '%{VERSION}' isec-ci-zypper-dep)" = 2.0
test "$(rpm -q --qf '%{VERSION}' isec-ci-zypper-new)" = 1.0
test "$(rpm -q --qf '%{VERSION}' isec-ci-zypper-unrelated)" = 1.0
rpm -qa --qf '%{NAME}.%{ARCH}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' | sort >/tmp/isec-rpm-installed
python3 - <<'PY'
before=dict(line.rstrip().split('|',1) for line in open('/tmp/isec-rpm-before'))
after=dict(line.rstrip().split('|',1) for line in open('/tmp/isec-rpm-installed'))
before.update({'isec-ci-zypper.noarch':'1:1.10-1','isec-ci-zypper-dep.noarch':'1:2.0-1','isec-ci-zypper-new.noarch':'1:1.0-1'})
assert before==after, sorted(set(before.items())^set(after.items()))
PY
su -s /bin/sh isec-ci-user -c '/isec-agent inventory-json' >/tmp/isec-current.json
python3 - <<'PY'
import json
data=json.load(open('/tmp/isec-current.json'))
assert any(s['source']=='rpm_updates' and s['state']=='cached' for s in data['sources']),data
assert not any(p['source']=='rpm' and p['name']=='isec-ci-zypper.noarch' for p in data['available']),data
assert any(p['source']=='rpm' and p['name']=='isec-ci-zypper-unrelated.noarch' for p in data['available']),data
PY
echo 'PASS: signed exact native Zypper transaction, mandatory dependency audit, rejected stale/changed/untrusted plans, unrelated RPM untouched'
