#!/bin/bash
# Stable, root-owned watchdog. Do not replace it in ordinary agent releases.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
entry=/usr/local/bin/isec-agent
agent="$entry"
good=/usr/local/bin/isec-agent.known-good
lock=/etc/isec-update/install.lock
# Installation and the stable supervisor share a lock.
[[ "$(id -u)" == 0 ]] || exit 1
for directory in / /usr /usr/local /usr/local/bin /etc /etc/isec-update; do
    [[ -d "$directory" && ! -L "$directory" && "$(stat -c %u "$directory")" == 0 ]] || exit 1
    mode="$(stat -c %a "$directory")"
    (( (8#$mode & 022) == 0 )) || exit 1
done
if [[ -e "$lock" || -L "$lock" ]]; then
    [[ -f "$lock" && ! -L "$lock" && "$(stat -c %u "$lock")" == 0 ]] || exit 1
    mode="$(stat -c %a "$lock")"
    (( (8#$mode & 022) == 0 )) || exit 1
fi
exec 9>"$lock"
flock -n 9 || exit 0
trusted() {
    [[ -f "$1" && ! -L "$1" && "$(stat -c %u "$1")" == 0 ]] || return 1
    local mode
    mode="$(stat -c %a "$1")"
    (( (8#$mode & 022) == 0 ))
}
# Detect the immutable compatibility entrypoint. This remains true even
# if the payload is missing or cannot execute, so restoration targets it.
prefix=$'#!/bin/bash\n# ISEC_STABLE_ENTRYPOINT_V1\n'
if trusted "$entry" && cmp -n "${#prefix}" -s <(printf '%s' "$prefix") "$entry"; then
    agent=/usr/local/bin/isec-agent.payload
fi
health() {
    local v major minor patch
    trusted "$1" || return 1
    v="$(timeout -k 5s 15s "$1" --version 2>/dev/null)" || return 1
    [[ "$v" =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] || return 1
    IFS=. read -r major minor patch <<< "$v"
    (( major > 0 || minor > 4 || (minor == 4 && patch >= 7) )) || return 1
    if [[ "$agent" != "$entry" ]]; then
        (( major > 0 || minor > 4 || (minor == 4 && patch >= 11) )) || return 1
    fi
    # 0.4.10+ explicitly checks the local startup/config/trust path without network.
    # Older, already deployed 0.4.7–0.4.9 understand only --version.
    if (( major > 0 || minor > 4 || (minor == 4 && patch >= 10) )); then
        timeout -k 5s 25s "$1" managed-health >/dev/null 2>&1 || return 1
    fi
}
copy_atomic() {
    local tmp
    tmp="$(mktemp /usr/local/bin/.isec-supervisor.XXXXXX)"
    if ! install -o root -g root -m 755 "$1" "$tmp"; then rm -f -- "$tmp"; return 1; fi
    sync -f "$tmp" || { rm -f -- "$tmp"; return 1; }
    if ! mv -fT -- "$tmp" "$2"; then rm -f -- "$tmp"; return 1; fi
    sync -f "$2"
}
restore() {
    if ! health "$good"; then
        echo 'ISEC supervisor: no verified last-known-good binary; manual recovery required' >&2
        return 1
    fi
    copy_atomic "$good" "$agent"
    echo "ISEC supervisor: restored $( "$agent" --version ) after failed local startup check" >&2
    # This heartbeat closes an installed_pending_restart job with a version
    # mismatch. A network failure is retried by the next timer, not rolled back.
    ISEC_ROLLBACK_REASON='Local startup check failed; last-known-good restored' "$agent" managed-update || true
}
if ! health "$agent"; then
    restore
    exit 1
fi
# Persist a good copy BEFORE a remote replacement. Keep the prior verified
# executable until a subsequent genuine managed-update invocation succeeds.
# A transient network failure does not invalidate a local startup check.
if ! trusted "$good"; then
    copy_atomic "$agent" "$good"
fi
before="$(sha256sum "$agent" | cut -d' ' -f1)"
rc=0
"$agent" managed-update || rc=$?
if ! health "$agent"; then
    restore
    exit 1
fi
after="$(sha256sum "$agent" | cut -d' ' -f1)"
if [[ "$before" != "$after" ]]; then
    echo "ISEC supervisor: local startup check passed for $( "$agent" --version ); awaiting next real startup"
elif (( rc == 0 )) && ! cmp -s "$agent" "$good"; then
    copy_atomic "$agent" "$good"
    echo "ISEC supervisor: verified managed startup for $( "$agent" --version )"
fi
exit "$rc"
