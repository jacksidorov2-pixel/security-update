#!/usr/bin/env bash
# Real Flatpak/OSTree transaction in an isolated Ubuntu 24.04 container.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends flatpak gir1.2-flatpak-1.0 python3-gi gnupg ostree dbus-x11 ca-certificates
# The headless container has no systemd/login session, but Flatpak app
# installation consults D-Bus. Provide actual buses instead of mocking them.
mkdir -p /run/dbus
dbus-daemon --system --fork
FIXTURE=/tmp/isec-flatpak
mkdir -p "$FIXTURE/repo" "$FIXTURE/gpg"
chmod 700 "$FIXTURE/gpg"
export GNUPGHOME="$FIXTURE/gpg"
gpg --batch --passphrase '' --quick-generate-key 'ISEC CI <flatpak@example.invalid>' rsa2048 sign 0
KEY=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10;exit}')
gpg --batch --export "$KEY" > "$FIXTURE/key.gpg"
ARCH=$(flatpak --default-arch)
RUNTIME=org.isec.CIRuntime
APP=org.isec.CIApp
OTHER=org.isec.CIOther
repo="$FIXTURE/repo"
runtime(){
    local branch=$1
    mkdir -p "$FIXTURE/runtime/usr" "$FIXTURE/runtime/files"
    printf 'runtime %s\n' "$branch" > "$FIXTURE/runtime/usr/version"
    printf '[Runtime]\nname=%s\nruntime=%s/%s/%s\nsdk=%s/%s/%s\n' "$RUNTIME" "$RUNTIME" "$ARCH" "$branch" "$RUNTIME" "$ARCH" "$branch" > "$FIXTURE/runtime/metadata"
    flatpak build-export --runtime --arch="$ARCH" --gpg-sign="$KEY" --gpg-homedir="$GNUPGHOME" "$repo" "$FIXTURE/runtime" "$branch"
}
app(){
    local id=$1 version=$2 branch=$3
    mkdir -p "$FIXTURE/app/files/bin" "$FIXTURE/app/export"
    printf '#!/bin/sh\necho %s\n' "$version" > "$FIXTURE/app/files/bin/demo"
    chmod +x "$FIXTURE/app/files/bin/demo"
    printf '[Application]\nname=%s\nruntime=%s/%s/%s\nsdk=%s/%s/%s\ncommand=demo\n' "$id" "$RUNTIME" "$ARCH" "$branch" "$RUNTIME" "$ARCH" "$branch" > "$FIXTURE/app/metadata"
    flatpak build-export --arch="$ARCH" --gpg-sign="$KEY" --gpg-homedir="$GNUPGHOME" "$repo" "$FIXTURE/app" stable
}
runtime one
app "$APP" 1 one
app "$OTHER" 1 one
flatpak build-update-repo --gpg-sign="$KEY" --gpg-homedir="$GNUPGHOME" "$repo"
chmod -R a+rX "$repo"
useradd -m isec-employee
employee_uid=$(id -u isec-employee)
install -d -o isec-employee -g isec-employee -m 700 "/run/user/$employee_uid"
user(){ runuser -u isec-employee -- env -u GNUPGHOME XDG_RUNTIME_DIR="/run/user/$employee_uid" dbus-run-session -- "$@"; }
# Keep separate scope installations even for identical refs.
flatpak remote-add --system --gpg-import="$FIXTURE/key.gpg" ci "file://$repo"
user flatpak remote-add --user --gpg-import="$FIXTURE/key.gpg" ci "file://$repo"
user flatpak install --user -y --noninteractive ci "runtime/$RUNTIME/$ARCH/one" "app/$APP/$ARCH/stable" "app/$OTHER/$ARCH/stable"
dbus-run-session -- flatpak install --system -y --noninteractive ci "runtime/$RUNTIME/$ARCH/one" "app/$APP/$ARCH/stable" "app/$OTHER/$ARCH/stable"
old=$(flatpak info --system --show-commit "$APP")
other_old=$(flatpak info --system --show-commit "$OTHER")
runtime two
app "$APP" 2 two
app "$OTHER" 2 one
flatpak build-update-repo --gpg-sign="$KEY" --gpg-homedir="$GNUPGHOME" "$repo"
chmod -R a+rX "$repo"
target=$(ostree --repo="$repo" rev-parse "app/$APP/$ARCH/stable")
new_runtime=$(ostree --repo="$repo" rev-parse "runtime/$RUNTIME/$ARCH/two")
adapter=/flatpak.py
# Use actual current repository metadata, not obsolete cached summary.
for scope in flatpak_user flatpak_system; do
    user /usr/bin/python3 -I "$adapter" catalog "$scope" > "$FIXTURE/catalog-$scope.json"
    cat "$FIXTURE/catalog-$scope.json"
    python3 - "$scope" "$ARCH" "$APP" "$RUNTIME" "$old" "$target" "$new_runtime" <<'PY'
import json,sys
scope,arch,app,runtime,old,target,new_runtime=sys.argv[1:]
base='/tmp/isec-flatpak/'
name=f'ci:app/{app}/{arch}/stable'
catalog=json.load(open(base+'catalog-'+scope+'.json'))
assert catalog['updates_ok'],catalog
assert {'name':name,'version':old} in catalog['installed'],catalog
assert {'name':name,'target':target} in catalog['available'],catalog
plan={'updates':[dict(source=scope,name=name,installed=old,target=target)]}
with open(base+'original-'+scope+'.json','w') as f:json.dump(plan,f)
PY
    orig="$FIXTURE/original-$scope.json"
    effective="$FIXTURE/effective-$scope.json"
    if test -x /isec-agent; then
        user /isec-agent plan-native-flatpak --stdin-plan < "$orig" > "$effective"
    else
        python3 - "$orig" <<'PY' | user /usr/bin/python3 -I "$adapter" resolve "$scope" > "$effective"
import json,sys
print(json.dumps({'original':json.load(open(sys.argv[1])),'effective':None}))
PY
    fi
    cat "$effective"
    python3 - "$scope" "$ARCH" "$RUNTIME" "$new_runtime" <<'PY'
import json,sys
scope,arch,runtime,target=sys.argv[1:]
base='/tmp/isec-flatpak/'
original=json.load(open(base+'original-'+scope+'.json'))
effective=json.load(open(base+'effective-'+scope+'.json'))
assert len(effective['updates'])==2,effective
assert original['updates'][0] in effective['updates'],effective
assert dict(source=scope,name=f'ci:runtime/{runtime}/{arch}/two',installed='',target=target) in effective['updates'],effective
for label,plan in [('wrong',original),('right',effective)]:
    with open(base+label+'-'+scope+'.json','w') as f:json.dump(dict(original=original,effective=plan),f)
PY
done
# Read-only resolution must not install anything.
test "$(flatpak info --system --show-commit "$APP")" = "$old"
test "$(user flatpak info --user --show-commit "$APP")" = "$old"
if flatpak info --system "$RUNTIME//two"; then exit 1; fi
if user flatpak info --user "$RUNTIME//two"; then exit 1; fi
# User scope must never be applied as root.
if /usr/bin/python3 -I "$adapter" apply flatpak_user < "$FIXTURE/right-flatpak_user.json"; then exit 1; fi
if user /usr/bin/python3 -I "$adapter" apply flatpak_user < "$FIXTURE/wrong-flatpak_user.json"; then exit 1; fi
test "$(user flatpak info --user --show-commit "$APP")" = "$old"
user /usr/bin/python3 -I "$adapter" apply flatpak_user < "$FIXTURE/right-flatpak_user.json"
test "$(user flatpak info --user --show-commit "$APP")" = "$target"
test "$(user flatpak info --user --show-commit "$RUNTIME//two")" = "$new_runtime"
test "$(user flatpak info --user --show-commit "$OTHER")" = "$other_old"
test "$(flatpak info --system --show-commit "$APP")" = "$old"
if test -x /isec-agent; then
    if /isec-agent apply-native-apt --stdin-resolved-plan < "$FIXTURE/wrong-flatpak_system.json"; then exit 1; fi
    test "$(flatpak info --system --show-commit "$APP")" = "$old"
    /isec-agent apply-native-apt --stdin-resolved-plan < "$FIXTURE/right-flatpak_system.json"
else
    if /usr/bin/python3 -I "$adapter" apply flatpak_system < "$FIXTURE/wrong-flatpak_system.json"; then exit 1; fi
    test "$(flatpak info --system --show-commit "$APP")" = "$old"
    /usr/bin/python3 -I "$adapter" apply flatpak_system < "$FIXTURE/right-flatpak_system.json"
fi
test "$(flatpak info --system --show-commit "$APP")" = "$target"
test "$(flatpak info --system --show-commit "$OTHER")" = "$other_old"
test "$(flatpak info --system --show-commit "$RUNTIME//two")" = "$new_runtime"
echo 'PASS: signed Flatpak user/system, exact commit and runtime installation, unaudited dependency rejected, unrelated refs and scopes unchanged'
