#!/usr/bin/env bash
# Run only inside disposable Fedora (DNF5) or Rocky Linux (DNF4) containers.
set -euo pipefail
test -f /.dockerenv
MODE="${1:-dnf5}"
case "$MODE" in
  dnf5) DNF=/usr/bin/dnf5; REPO=updates; ADVISORY=FEDORA-2026-isecfixture; VENDOR="Fedora Project"; RELEASE="1.fc$(rpm -E %fedora)" ;;
  dnf4) DNF=/usr/bin/dnf; REPO=rhel-9-for-x86_64-baseos-rpms; ADVISORY=RHSA-2026:1234; VENDOR="Red Hat, Inc."; RELEASE=1.el9 ;;
  *) exit 2 ;;
esac
test -x "$DNF"
"$DNF" --version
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
  local name="$1" version="$2" requirements="$3" release="${4:-1}" vendor="${5:-ISEC CI}"
  cat > "$TOP/SPECS/demo.spec" <<SPEC
Name: $name
Version: $version
Release: $release
Vendor: $vendor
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
  local rpmfile="$TOP/RPMS/noarch/$name-$version-$release.noarch.rpm"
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
build_rpm isec-ci-vendor 1.0 '' "$RELEASE" "$VENDOR"
build_rpm isec-ci-vendor 2.0 '' "$RELEASE" "$VENDOR"
rpm -i "$TOP/RPMS/noarch/isec-ci-vendor-1.0-$RELEASE.noarch.rpm"
cp "$TOP/RPMS/noarch/isec-ci-vendor-2.0-$RELEASE.noarch.rpm" /tmp/isec-repo/
if [ "$MODE" = dnf5 ]; then
  # Candidate exists in signed repo metadata but its exact dependency cannot
  # be satisfied. Neither the unprivileged nor root phase may apply anything.
  build_rpm isec-ci-broken 1.0 ''
  build_rpm isec-ci-broken 2.0 'Requires: isec-ci-absent-dependency >= 9'
  rpm -i "$TOP/RPMS/noarch/isec-ci-broken-1.0-1.noarch.rpm"
  cp "$TOP/RPMS/noarch/isec-ci-broken-2.0-1.noarch.rpm" /tmp/isec-repo/
fi
createrepo_c /tmp/isec-repo
# Use HTTP in the disposable container so DNF5 stores real downloaded
# RPMs rather than falling back to an existing file:// repo during replay.
python3 -m http.server 18879 --bind 127.0.0.1 --directory /tmp/isec-repo >/tmp/isec-http.log 2>&1 &
HTTP_PID=$!
cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ] && [ "$MODE" = dnf5 ]; then
    # CI container only; fixture repo URLs and names are synthetic.
    for log in /var/log/dnf5.log /var/log/libdnf5.log /tmp/isec-http.log; do
      if [ -f "$log" ]; then echo "=== $log ==="; tail -n 100 "$log"; fi
    done
  fi
  kill "$HTTP_PID" 2>/dev/null || true
  return "$rc"
}
trap cleanup EXIT
sleep 1
# Actual native updateinfo metadata in a disposable signed package repository.
# Fixture repo IDs match the relevant supported layout only in this container.
cat >/tmp/updateinfo.xml <<XML
<updates><update from="ci@example.invalid" status="stable" type="security" version="1">
<id>$ADVISORY</id><title>ISEC disposable security advisory</title><severity>Important</severity><release>ISEC CI</release><issued date="2026-11-01 10:00:00"/>
<description>Test of native advisory discovery</description>
<references><reference href="https://example.invalid/CVE-2026-1234" id="CVE-2026-1234" title="Fixture" type="cve"/></references>
<pkglist><collection short="ci"><name>ISEC CI</name><package name="isec-ci-fixture" epoch="0" version="2.0" release="1" arch="noarch" src="isec-ci-fixture-2.0-1.src.rpm"><filename>isec-ci-fixture-2.0-1.noarch.rpm</filename></package></collection></pkglist></update></updates>
XML
modifyrepo_c --mdtype=updateinfo /tmp/updateinfo.xml /tmp/isec-repo/repodata
if [ "$MODE" = dnf4 ]; then
  # Only the disposable container: emulate the RHEL repo naming/identity
  # used by DNF4, without claiming external Red Hat service verification.
  rm -f /etc/os-release
  printf 'ID=rhel\nVERSION_ID="9"\nPRETTY_NAME="RHEL fixture"\n' >/etc/os-release
fi
mkdir -p /tmp/old-repos
mv /etc/yum.repos.d/*.repo /tmp/old-repos/ 2>/dev/null || true
# Rocky/DNF4 may use additional repositories from a vendor plugin. Limit the
# disposable container's repository configuration to the signed test fixture.
cat >/etc/yum.repos.d/isec-ci.repo <<REPO
[$REPO]
name=ISEC local signed test
baseurl=http://127.0.0.1:18879
enabled=1
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///tmp/isec-pubkey.asc
REPO
"$DNF" -q makecache
"$DNF" -q repoquery --upgrades --latest-limit=1 --queryformat '%{name}.%{arch}|%{epoch}:%{version}-%{release}\n'
test "$(rpm -q --qf '%{VERSION}' isec-ci-fixture)" = 1.0
useradd -m isec-fixture-user
# Exercise the exact same native parser and inventory code as deployed.
runuser -u isec-fixture-user -- "$DNF" -q --repo="$REPO" makecache
# Independently capture what the actual DNF version reports. Some native
# versions return unknown severity in the CVE-list mode even when updateinfo
# has a severity tag. Do not invent a high priority in that case.
if [ "$MODE" = dnf5 ]; then
  runuser -u isec-fixture-user -- "$DNF" -q --repo="$REPO" advisory list --available --security --with-cve --json >/tmp/isec-native-advisories
else
  runuser -u isec-fixture-user -- "$DNF" -q --repo="$REPO" updateinfo list --available --security --with-cve >/tmp/isec-native-advisories
fi
cat /tmp/isec-native-advisories
# Keep the real query output visible for version-dependent DNF formatting.
runuser -u isec-fixture-user -- "$DNF" -q --cacheonly --repo="$REPO" repoquery --upgrades --latest-limit=1 --queryformat '%{name}.%{arch}|%{epoch}:%{version}-%{release}|%{sourcerpm}|%{vendor}\n'
runuser -u isec-fixture-user -- /isec-agent inventory-json >/tmp/isec-inventory.json
python3 - "$REPO" "$MODE" "$VENDOR" "$RELEASE" <<'PYCODE'
import json,sys
data=json.load(open('/tmp/isec-inventory.json'))
raw=open('/tmp/isec-native-advisories').read()
if sys.argv[2]=='dnf5':
    rows=json.loads(raw)
    assert len(rows)==1 and rows[0]['advisory_type']=='security',rows
    assert rows[0]['references'][0]['reference_id']=='CVE-2026-1234',rows
    severity=rows[0]['advisory_severity']
else:
    rows=[line.split() for line in raw.splitlines() if line.strip()]
    assert len(rows)==1 and rows[0][0]=='CVE-2026-1234' and rows[0][1].endswith('/Sec.'),rows
    severity=rows[0][1].removesuffix('/Sec.')
expected={'critical':'critical','important':'high','high':'high','moderate':'medium','medium':'medium','low':'low'}.get(severity.strip().lower(),'unknown')
assert any(s['source']=='rpm_advisories' and s['state']=='ok' for s in data['sources']),data['sources']
assert data['rpm_advisories']==[dict(cve='CVE-2026-1234',name='isec-ci-fixture.noarch',fixed='0:2.0-1',severity=expected,repo=sys.argv[1])],data.get('rpm_advisories')
if sys.argv[2]=='dnf4':
    assert any(s['source']=='rpm_vendor_identity' and s['state']=='ok' for s in data['sources']),data['sources']
    assert any(p['name']=='isec-ci-vendor.noarch' and p.get('source_package')=='isec-ci-vendor' for p in data['packages']),data['packages']
assert any(s['source']=='rpm_candidate_evidence' and s['state']=='ok' for s in data['sources']),data['sources']
assert any(p['name']=='isec-ci-vendor.noarch' and p.get('source_package')=='isec-ci-vendor' for p in data['packages']),data['packages']
pin={'repo':sys.argv[1],'source_package':'isec-ci-vendor','vendor':sys.argv[3]}
target='0:2.0-'+sys.argv[4]
assert dict(name='isec-ci-vendor.noarch',target=target,pin=pin) in data['rpm_candidate_evidence'],data.get('rpm_candidate_evidence')
original={'updates':[dict(source='rpm',name='isec-ci-vendor.noarch',installed='0:1.0-'+sys.argv[4],target=target,rpm_pin=pin)]}
with open('/tmp/pinned.json','w') as f:json.dump(original,f)
bad=json.loads(json.dumps(original));bad['updates'][0]['rpm_pin']['repo']='third-party'
with open('/tmp/pinned-wrong.json','w') as f:json.dump(bad,f)
print('PASS: native DNF security advisory discovered from actual updateinfo.xml; severity:',repr(severity),'->',expected)
PYCODE
if [ "$MODE" = dnf5 ]; then
  # The pilot uses 5.2.17.0, whose CLI privilege check rejects --store
  # alone unless the invocation is explicitly non-mutating. Exercise both
  # flags in a genuinely unprivileged process and require the manifest.
  probe="$(mktemp -d /var/tmp/isec-dnf5-probe.XXXXXX)"
  chown isec-fixture-user "$probe"
  runuser -u isec-fixture-user -- "$DNF" -y --setopt=gpgcheck=1 \
    --setopt=install_weak_deps=False upgrade --downloadonly --store="$probe/transaction" isec-ci-fixture-0:2.0-1.noarch
  test -s "$probe/transaction/transaction.json"
  test "$(rpm -q --qf '%{VERSION}' isec-ci-fixture)" = 1.0
  rm -rf "$probe"
  echo 'PASS: DNF5 --downloadonly + --store produced a manifest without elevation or RPM installation'
  broken='{"updates":[{"source":"rpm","name":"isec-ci-broken.noarch","installed":"0:1.0-1","target":"0:2.0-1"}]}'
  if printf '%s' "$broken" | runuser -u isec-fixture-user -- /isec-agent plan-native-rpm --stdin-plan >/tmp/broken-plan.json 2>/tmp/broken-user.log; then
    echo 'ERROR: unsatisfiable RPM plan accepted'; exit 1
  fi
  cat /tmp/broken-user.log
  grep -E 'DNF5 user preparation/download: exit [0-9]+; approved 1 RPMs; .*dependency or package conflict' /tmp/broken-user.log
  if printf '%s' "$broken" | /isec-agent apply-native-apt --stdin-plan >/tmp/broken-root.out 2>/tmp/broken-root.log; then
    echo 'ERROR: unsatisfiable RPM plan installed'; exit 1
  fi
  cat /tmp/broken-root.log
  grep -E 'DNF5 root preparation/download: exit [0-9]+; approved 1 RPMs; .*dependency or package conflict' /tmp/broken-root.log
  test "$(rpm -q --qf '%{VERSION}' isec-ci-broken)" = 1.0
  echo 'PASS: DNF5 user/root diagnostics identify unsatisfiable dependency without installing'
fi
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

# The signed pin must survive the actual unprivileged resolver and root
# transaction. A fabricated repository/source must never be accepted.
if runuser -u isec-fixture-user -- /isec-agent plan-native-rpm --stdin-plan </tmp/pinned-wrong.json; then
  echo 'ERROR: wrong RPM repository accepted'; exit 1
fi
if /isec-agent apply-native-apt --stdin-plan </tmp/pinned-wrong.json; then
  echo 'ERROR: wrong RPM repository installed'; exit 1
fi
test "$(rpm -q --qf '%{VERSION}' isec-ci-vendor)" = 1.0
runuser -u isec-fixture-user -- /isec-agent plan-native-rpm --stdin-plan </tmp/pinned.json >/tmp/pinned-resolved.json
python3 - <<'PYCODE'
import json
a=json.load(open('/tmp/pinned.json'));b=json.load(open('/tmp/pinned-resolved.json'))
assert a==b,(a,b)
PYCODE
/isec-agent apply-native-apt --stdin-plan </tmp/pinned-resolved.json
test "$(rpm -q --qf '%{VERSION}' isec-ci-vendor)" = 2.0
echo "PASS: $MODE exact pinned repository and source candidate, invalid pin refused, signed native RPM installed"
