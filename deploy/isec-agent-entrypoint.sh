#!/bin/bash
# ISEC_STABLE_ENTRYPOINT_V1
# Root-owned compatibility entrypoint: old systemd units need no changes.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
payload=/usr/local/bin/isec-agent.payload
supervisor=/usr/local/bin/isec-agent-supervisor
trusted() {
    [[ -f "$1" && ! -L "$1" && "$(stat -c %u "$1")" == 0 ]] || return 1
    local mode
    mode="$(stat -c %a "$1")"
    (( (8#$mode & 022) == 0 ))
}
for directory in / /usr /usr/local /usr/local/bin; do
    [[ -d "$directory" && ! -L "$directory" && "$(stat -c %u "$directory")" == 0 ]] || exit 1
    mode="$(stat -c %a "$directory")"
    (( (8#$mode & 022) == 0 )) || exit 1
done
if [[ "${1:-}" == managed-update ]]; then
    [[ "$#" == 1 ]] || exit 1
    trusted "$supervisor" || exit 1
    exec "$supervisor"
fi
trusted "$payload" || exit 1
exec "$payload" "$@"
