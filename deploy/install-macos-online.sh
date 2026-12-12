#!/bin/bash
# Invoked only by the universal HTTPS bootstrap. Root runs fixed actions;
# employee-owned paths are accessed exclusively as that employee.
set -euo pipefail
set +x
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
fail(){ printf 'Ошибка: %s\n' "$*" >&2; exit 1; }
trusted(){
    [[ ! -L "$1" && "$(stat -f %u "$1")" == 0 ]] || return 1
    local mode
    mode="$(stat -f %Lp "$1")"
    (( (8#$mode & 8#022) == 0 ))
}
main(){
    local upgrade=0
    if [[ "${1:-}" == --upgrade ]]; then upgrade=1; shift; fi
    [[ $# -ge 2 && $# -le 3 && "$(id -u)" == 0 ]] || fail 'Использование: sudo bash -s -- [--upgrade] HTTPS_SERVER REGISTRATION_KEY [USER]'
    local server="${1%/}" key="$2" employee="${3:-${SUDO_USER:-}}"
    [[ "$server" =~ ^https://[a-zA-Z0-9.:-]+$ && "$key" =~ ^[[:xdigit:]]{64}$ ]] || fail 'Неверный HTTPS адрес или ключ.'
    [[ -n "$employee" && "$employee" != root ]] || fail 'Укажите имя обычной учётной записи.'
    local uid home arch
    uid="$(id -u "$employee")" || fail 'Учётная запись не найдена.'
    [[ "$uid" -ge 501 && "$uid" == "$(stat -f %u /dev/console)" ]] || fail 'Требуется активный локальный сеанс сотрудника.'
    home="$(dscacheutil -q user -a name "$employee" | sed -n 's/^dir: //p')"
    [[ "$home" == /* && "$home" != / && "$home" != *$'\n'* ]] || fail 'Не найден домашний каталог сотрудника.'
    as_user(){ sudo -H -u "$employee" -- "$@"; }
    as_gui(){ launchctl asuser "$uid" sudo -H -u "$employee" -- "$@"; }
    arch="$(uname -m)"
    # Detect the real processor even if the terminal is running under Rosetta.
    if [[ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" == 1 ]]; then arch=aarch64; fi
    case "$arch" in arm64) arch=aarch64;; aarch64|x86_64) ;; *) fail "Неподдерживаемая архитектура: $arch";; esac
    for cmd in curl perl ssh-keygen shasum codesign plutil launchctl; do command -v "$cmd" >/dev/null || fail "Требуется $cmd"; done
    local dir='/Library/Application Support/ISEC Update' helpers=/Library/PrivilegedHelperTools
    local agent="$helpers/ru.isec.update.agent" daemon=/Library/LaunchDaemons/ru.isec.update.updater.plist
    local pin="$dir/agent-release.pub" rootcfg="$dir/agent-updater.json" supervisor="$dir/isec-macos-supervisor.sh"
    for d in / /Library '/Library/Application Support' /Library/LaunchDaemons; do [[ -d "$d" ]] && trusted "$d" || fail "Незащищённый каталог: $d"; done
    for d in "$dir" "$helpers"; do
        if [[ ! -e "$d" && ! -L "$d" ]]; then install -d -o root -g wheel -m 755 "$d"; fi
        [[ -d "$d" ]] && trusted "$d" || fail "Незащищённый каталог: $d"
    done
    for f in "$agent" "$agent.previous" "$daemon" "$pin" "$rootcfg" "$supervisor" "$dir/isec-agent.known-good" "$dir/install.lock" "$dir/updater.log" "$dir/updater.err.log"; do
        if [[ -e "$f" || -L "$f" ]]; then [[ -f "$f" ]] && trusted "$f" || fail "Незащищённый файл: $f"; fi
    done
    exec 9<>"$dir/install.lock"
    perl -MFcntl=:flock -e 'open my $f,"<&=9" or die $!; flock($f,LOCK_EX|LOCK_NB) or exit 1' || fail 'Установщик или системный модуль уже работает.'
    [[ ! -e "$dir/managed-removal-state.json" && ! -L "$dir/managed-removal-state.json" ]] || fail 'Незавершённое удаление; сначала завершите восстановление.'
    local cfgdir="$home/.config/isec-update" cfg="$home/.config/isec-update/agent.json"
    local tmp version='' published_version staged='' user_key=''
    tmp="$(mktemp -d /private/var/tmp/isec-install.XXXXXXXX)"
    # EXIT executes before main's locals unwind on macOS Bash; capture paths independently.
    cleanup_tmp="$tmp"; cleanup_employee="$employee"; cleanup_key=''; cleanup_staged=''
    cleanup(){ [[ -z "$cleanup_key" ]] || sudo -H -u "$cleanup_employee" -- rm -f "$cleanup_key" || true; [[ -z "$cleanup_staged" ]] || rm -f "$cleanup_staged"; rm -rf "$cleanup_tmp"; }
    trap cleanup EXIT
    as_user mkdir -p "$cfgdir"; as_user chmod 700 "$cfgdir"
    # Config is copied as the employee, bounded, and parsed in a root-private directory.
    validate_config(){
        as_user test -f "$cfg" && as_user test ! -L "$cfg" || fail 'Нет безопасной пользовательской конфигурации.'
        as_user head -c 8193 "$cfg" > "$tmp/user.json"
        perl -MJSON::PP -e '
            use strict; use warnings;
            my($in,$out,$server,$existing)=@ARGV;
            sub readjson { open my $f,"<",$_[0] or die $!; local $/; my $s=<$f>; die "Config too large" if length($s)>8192; return decode_json($s); }
            my $c=readjson($in); my $u=$c->{server}; $u=~s{/$}{};
            die "Server or TLS configuration mismatch" unless $u eq $server && !$c->{allow_local_http} && !$c->{ca_certificate};
            die "Invalid device identity" unless $c->{device_id}=~/\A[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z/ && $c->{token}=~/\A[0-9a-fA-F]{64}\z/;
            my $safe={server=>$server,device_id=>$c->{device_id},token=>$c->{token},interval_seconds=>60,inventory_interval_seconds=>3600,allow_local_http=>JSON::PP::false};
            if(-e $existing){my $old=readjson($existing); for(qw(server device_id token)){die "Existing updater identity mismatch" unless $old->{$_} eq $safe->{$_}} die "Unsafe existing updater" if $old->{allow_local_http}||$old->{ca_certificate};}
            open my $f,">",$out or die $!; print $f encode_json($safe),"\n"; close $f or die $!;
        ' "$tmp/user.json" "$tmp/root.json" "$server" "$rootcfg"
    }
    if [[ -e "$rootcfg" ]] && ! as_user test -e "$cfg"; then fail 'Существующий системный модуль привязан к другой регистрации.'; fi
    if as_user test -e "$cfg"; then validate_config; fi
    if [[ -f "$agent" ]]; then version="$(as_user "$agent" --version 2>/dev/null || true)"; [[ -z "$version" || "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Неверная установленная версия."; fi
    printf '[1/4] macOS (%s): проверка подписанного релиза\n' "$arch"
    printf 'Authorization: Bearer %s\n' "$key" > "$tmp/auth"
    fetch(){ curl -q --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 180 --fail --silent --show-error --header @"$tmp/auth" --max-filesize 8192 "$1" -o "$2"; }
    fetch "$server/install/manifest/macos/$arch" "$tmp/manifest.json" || fail 'Нет опубликованной подписанной сборки для Mac или ключ истёк.'
    cat > "$tmp/verify.pl" <<'ISEC_MAC_VERIFY'
@@MAC_VERIFY@@
ISEC_MAC_VERIFY
    perl "$tmp/verify.pl" "$tmp" "$arch" "$pin" "$version"
    ssh-keygen -Y verify -f "$tmp/allowed_signers" -I isec-agent -n isec-release -s "$tmp/signature" < "$tmp/payload" || fail 'Подпись агента не прошла проверку.'
    published_version="$(cat "$tmp/version")"
    if [[ "$version" != "$published_version" || "$upgrade" == 1 || ! -f "$pin" || ! -f "$rootcfg" ]]; then
        local size attempt
        size="$(cat "$tmp/size")"
        printf 'Загрузка подписанного агента %s\n' "$published_version"
        for attempt in 1 2 3 4; do
            if curl -q --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 450 --speed-limit 256 --speed-time 90 --fail --show-error --progress-bar --continue-at - --max-filesize "$size" --header @"$tmp/auth" "$server/install/binary/$(cat "$tmp/digest")" -o "$tmp/agent"; then break; fi
            [[ "$attempt" != 4 ]] || fail 'Не удалось скачать агент.'
            sleep 2
        done
        [[ "$(stat -f %z "$tmp/agent")" == "$size" && "$(shasum -a 256 "$tmp/agent" | cut -d' ' -f1)" == "$(cat "$tmp/digest")" ]] || fail 'Контроль целостности агента не пройден.'
        codesign --verify --strict "$tmp/agent" || fail 'Неверная подпись Mach-O.'
        staged="$(mktemp "$helpers/.isec-agent.XXXXXXXX")"; cleanup_staged="$staged"
        install -o root -g wheel -m 755 "$tmp/agent" "$staged"
        local actual_version
        if ! actual_version="$(as_user "$staged" --version)"; then
            fail 'Не удалось запустить проверенный бинарник агента (см. сообщение dyld выше). Проверьте совместимость сборки и обновите публикацию на сервере; Homebrew не требуется.'
        fi
        [[ "$actual_version" == "$published_version" ]] || fail 'Версия бинарника не соответствует подписанному манифесту.'
        if [[ ! -e "$pin" ]]; then install -o root -g wheel -m 644 "$tmp/key.pub" "$pin"; fi
        as_gui launchctl bootout "gui/$uid/ru.isec.update.agent" 2>/dev/null || true
        if [[ -f "$agent" ]]; then install -o root -g wheel -m 755 "$agent" "$agent.previous"; fi
        mv -f "$staged" "$agent"; cleanup_staged=''
    else
        printf 'Агент %s уже установлен.\n' "$version"
    fi
    printf '[2/4] Регистрация\n'
    if ! as_user test -e "$cfg"; then
        user_key="$(as_user mktemp "$cfgdir/.enroll.XXXXXXXX")"; cleanup_key="$user_key"
        printf '%s\n' "$key" | as_user tee "$user_key" >/dev/null
        as_user "$agent" enroll --server "$server" --config "$cfg" --key-file "$user_key" --defer-inventory
        as_user rm -f "$user_key"; cleanup_key=''
    else printf 'Существующая регистрация сохранена.\n'; fi
    unset key; rm -f "$tmp/auth"
    validate_config
    if [[ ! -e "$rootcfg" ]]; then install -o root -g wheel -m 600 "$tmp/root.json" "$rootcfg"; fi
    "$agent" managed-health
    if [[ ! -e "$dir/isec-agent.known-good" ]]; then install -o root -g wheel -m 755 "$agent" "$dir/isec-agent.known-good"; fi
    printf '[3/4] Настройка LaunchAgent и LaunchDaemon\n'
    cat > "$tmp/agent.template.plist" <<'ISEC_MAC_AGENT'
@@MAC_AGENT_PLIST@@
ISEC_MAC_AGENT
    cat > "$tmp/render-launchagent.pl" <<'ISEC_MAC_RENDER'
@@MAC_RENDER@@
ISEC_MAC_RENDER
    cat > "$tmp/daemon.plist" <<'ISEC_MAC_DAEMON'
@@MAC_UPDATER_PLIST@@
ISEC_MAC_DAEMON
    cat > "$tmp/supervisor" <<'ISEC_MAC_SUPERVISOR'
@@MAC_SUPERVISOR@@
ISEC_MAC_SUPERVISOR
    local launch="$home/Library/LaunchAgents" logs="$home/Library/Logs/ISEC Update" plist
    plist="$launch/ru.isec.update.agent.plist"
    as_user mkdir -p "$launch" "$logs"; as_user chmod 700 "$logs"
    perl "$tmp/render-launchagent.pl" "$tmp/agent.template.plist" "$home" > "$tmp/agent.plist"
    plutil -lint "$tmp/agent.plist" "$tmp/daemon.plist"
    plutil -extract ProgramArguments json -o - "$tmp/agent.plist" |
        perl -MJSON::PP -MEncode=encode_utf8 -e 'local $/; my $a=decode_json(<STDIN>); die "Invalid LaunchAgent arguments\n" unless ref($a) eq "ARRAY" && @$a==4 && encode_utf8($a->[0]) eq $ARGV[0] && $a->[1] eq "run" && $a->[2] eq "--config" && encode_utf8($a->[3]) eq $ARGV[1]' "$agent" "$cfg"
    as_gui launchctl bootout "gui/$uid/ru.isec.update.agent" 2>/dev/null || true
    local userplist
    userplist="$(as_user mktemp "$launch/.isec-agent.XXXXXXXX")"
    as_user tee "$userplist" < "$tmp/agent.plist" >/dev/null
    as_user chmod 600 "$userplist"; as_user mv -f "$userplist" "$plist"
    install -o root -g wheel -m 755 "$tmp/supervisor" "$supervisor"
    launchctl bootout system/ru.isec.update.updater 2>/dev/null || true
    install -o root -g wheel -m 644 "$tmp/daemon.plist" "$daemon"
    as_gui launchctl bootstrap "gui/$uid" "$plist"
    launchctl bootstrap system "$daemon"
    launchctl print system/ru.isec.update.updater >/dev/null
    local ready=0 attempt
    for attempt in 1 2 3 4 5 6 7 8; do
        if as_gui launchctl print "gui/$uid/ru.isec.update.agent" 2>/dev/null |
            grep -E '^[[:space:]]*state = running$' >/dev/null; then ready=1; break; fi
        sleep 2
    done
    [[ "$ready" == 1 ]] || fail "LaunchAgent не работает. Проверьте разрешение фонового запуска и $logs/agent.err.log."
    printf '[4/4] Готово: ISEC Agent %s. Проверьте и одобрите регистрацию в портале.\n' "$(as_user "$agent" --version)"
    exec 9>&-
    if perl -e 'my @v=split /\\./,$ARGV[0]; exit((@v==3 && ($v[0]>0 || $v[1]>8 || ($v[1]==8 && $v[2]>=32)))?0:1)' "$published_version"; then
        "$agent" enable-managed-removal --owner "$employee" || fail 'Агент установлен, но подключение модуля удаления не завершено.'
    fi
    cleanup; trap - EXIT
}
main "$@"
