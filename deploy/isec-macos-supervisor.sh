#!/bin/bash
# Independent root-owned watchdog. Network errors do not roll back an agent.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 077
dir='/Library/Application Support/ISEC Update'
agent=/Library/PrivilegedHelperTools/ru.isec.update.agent
good="$dir/isec-agent.known-good"
trusted(){
    [[ ! -L "$1" && "$(stat -f %u "$1")" == 0 ]] || return 1
    local mode
    mode="$(stat -f %Lp "$1")"
    (( (8#$mode & 8#022) == 0 ))
}
[[ "$(id -u)" == 0 ]] || exit 1
for d in / /Library '/Library/Application Support' "$dir" /Library/PrivilegedHelperTools; do
    [[ -d "$d" ]] && trusted "$d" || exit 1
done
lock="$dir/install.lock"
if [[ -e "$lock" || -L "$lock" ]]; then [[ -f "$lock" ]] && trusted "$lock" || exit 1; fi
exec 9<>"$lock"
# BSD flock(2) is held by the inherited open file description in this shell.
perl -MFcntl=:flock -e 'open my $f,"<&=9" or die $!; flock($f,LOCK_EX|LOCK_NB) or exit 1' || exit 0
bounded(){
    # macOS has no coreutils timeout. Perl alarm survives exec(2).
    perl -e 'alarm shift; exec @ARGV or die $!' "$@"
}
health(){
    [[ -f "$1" ]] && trusted "$1" || return 1
    local v
    v="$(bounded 20 "$1" --version 2>/dev/null)" || return 1
    [[ "$v" =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] || return 1
    codesign --verify --strict "$1" >/dev/null 2>&1 || return 1
    # managed-health validates fixed root config and pin, never contacts server.
    bounded 25 "$1" managed-health >/dev/null 2>&1
}
copy_atomic(){
    local tmp parent
    parent="$(dirname "$2")"
    tmp="$(mktemp "$parent/.isec-supervisor.XXXXXXXX")"
    if ! install -o root -g wheel -m 755 "$1" "$tmp" || ! mv -f "$tmp" "$2"; then
        rm -f "$tmp"; return 1
    fi
}
restore(){
    health "$good" || { echo 'No healthy known-good binary; manual recovery required' >&2; return 1; }
    copy_atomic "$good" "$agent"
    echo "Restored known-good macOS agent: $("$agent" --version)" >&2
    ISEC_ROLLBACK_REASON='Local macOS startup check failed; last-known-good restored' "$agent" managed-update || true
}
if ! health "$agent"; then restore; exit 1; fi
if ! health "$good"; then copy_atomic "$agent" "$good"; fi
before="$(shasum -a 256 "$agent" | cut -d' ' -f1)"
rc=0
"$agent" managed-update || rc=$?
if ! health "$agent"; then restore; exit 1; fi
after="$(shasum -a 256 "$agent" | cut -d' ' -f1)"
if [[ "$before" != "$after" ]]; then
    echo "New macOS agent passed startup check; awaiting subsequent heartbeat."
elif (( rc == 0 )) && ! cmp -s "$agent" "$good"; then
    copy_atomic "$agent" "$good"
fi
exit "$rc"
