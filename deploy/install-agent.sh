#!/usr/bin/env bash
# ISEC Linux installer. All installation work is inside main and runs only
# after the complete script has been parsed. Trust starts at HTTPS.
set -euo pipefail
set +x
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
fail() { printf 'Ошибка: %s\n' "$*" >&2; exit 1; }
# Download the XZ representation with HTTP Range resume. Limit the whole
# transfer rather than aborting a healthy but slow connection after 3 minutes.
download_agent() {
    local url="$1" out="$2" auth="$3" attempt rc remaining
    local deadline=$((SECONDS + 1800))
    for attempt in 1 2 3 4; do
        remaining=$((deadline - SECONDS))
        (( remaining > 0 )) || return 28
        if curl -q --proto '=https' --tlsv1.2 --connect-timeout 20 \
            --max-time "$remaining" --speed-limit 256 --speed-time 90 \
            --fail --show-error --progress-bar --continue-at - \
            --header @"$auth" "$url" -o "$out"; then
            return 0
        else
            rc=$?
        fi
        case "$rc" in
            6|7|18|28|52|55|56|92) ;;
            *) return "$rc" ;;
        esac
        (( attempt < 4 && SECONDS < deadline )) || return "$rc"
        printf '\nСвязь прервана. Докачка, попытка %s из 4...\n' "$((attempt + 1))" >&2
        sleep 2
    done
    return 1
}
main() {
    local upgrade=0 headless=0
    while [[ "${1:-}" == --upgrade || "${1:-}" == --headless ]]; do
        case "$1" in
            --upgrade) [[ "$upgrade" == 0 ]] || fail 'Повторный --upgrade.'; upgrade=1 ;;
            --headless) [[ "$headless" == 0 ]] || fail 'Повторный --headless.'; headless=1 ;;
        esac
        shift
    done
    [[ $# -ge 2 && $# -le 3 ]] || fail 'Использование: install.sh [--upgrade] [--headless] HTTPS_SERVER REGISTRATION_KEY [USER]'
    if [[ "$headless" == 1 ]]; then
        [[ $# == 2 ]] || fail 'В --headless не указывайте USER; используется отдельная системная учётная запись.'
    fi
    [[ "$(id -u)" == 0 ]] || fail 'Первоначальная установка требует root (sudo).'
    local server="${1%/}" key="$2" employee="${3:-${SUDO_USER:-}}"
    [[ "$key" =~ ^[[:xdigit:]]{64}$ ]] || fail 'Неверный формат ключа регистрации.'
    if [[ "$headless" == 1 ]]; then
        employee=isec-agent-headless
    else
        [[ -n "$employee" && "$employee" != root && "$employee" != isec-agent-headless ]] || fail 'При запуске от root укажите обычную учётную запись сотрудника.'
    fi
    local c
    for c in curl python3 openssl systemctl runuser getent install flock mktemp timeout cmp stat sync; do
        command -v "$c" >/dev/null || fail "Требуется $c."
    done
    python3 -c 'import lzma' || fail 'Требуется Python 3 с поддержкой XZ (lzma).'
    [[ -d /run/systemd/system ]] || fail 'Требуется Linux с systemd.'
    python3 - "$server" <<'PY'
import sys, urllib.parse
s=sys.argv[1]
u=urllib.parse.urlsplit(s)
if u.scheme!="https" or not u.hostname or u.username or u.password or u.path or u.query or u.fragment or any(c.isspace() for c in s):
    raise SystemExit("Требуется адрес HTTPS API без пути или учётных данных.")
PY
    local entry uid gid home arch shell nologin
    arch="$(uname -m)"
    [[ "$arch" == x86_64 || "$arch" == aarch64 ]] || fail "Неподдерживаемая архитектура: $arch"
    # Refuse unsafe paths; never elevate via files writable by the employee.
    python3 - <<'PY'
import os, stat
for p in ("/","/usr","/usr/local","/usr/local/bin","/etc","/etc/isec-update","/etc/systemd","/etc/systemd/system"):
    if p=="/etc/isec-update" and not os.path.lexists(p):continue
    s=os.lstat(p)
    if s.st_uid!=0 or s.st_mode&0o022 or not stat.S_ISDIR(s.st_mode):
        raise SystemExit(f"Незащищённый системный каталог: {p}")
PY
    install -d -o root -g root -m 755 /etc/isec-update
    python3 - <<'PY'
import os,stat
p="/etc/isec-update/install.lock"
if os.path.lexists(p):
    s=os.lstat(p)
    if s.st_uid!=0 or s.st_mode&0o022 or not stat.S_ISREG(s.st_mode):
        raise SystemExit("Незащищённый файл блокировки.")
PY
    exec 9>/etc/isec-update/install.lock
    flock -n 9 || fail 'Установка уже выполняется.'
    for pending in /etc/isec-update/headless-removal-state.json /etc/isec-update/headless-removal-helper /etc/isec-update/managed-removal-state.json; do
        [[ ! -e "$pending" && ! -L "$pending" ]] || fail 'Незавершённое удаление агента. Завершите восстановление перед установкой.'
    done
    local marker=/etc/isec-update/headless-mode
    python3 - "$marker" <<'PY'
import os,stat,sys
p=sys.argv[1]
if os.path.lexists(p):
    s=os.lstat(p)
    if s.st_uid!=0 or s.st_mode&0o077 or not stat.S_ISREG(s.st_mode) or s.st_size!=3 or open(p,"rb").read()!=b"v1\n":
        raise SystemExit("Незащищённый или неизвестный маркер headless.")
PY
    if [[ "$headless" == 1 ]]; then
        for c in useradd id; do command -v "$c" >/dev/null || fail "Требуется $c."; done
        nologin=/usr/sbin/nologin
        [[ -x "$nologin" ]] || nologin=/sbin/nologin
        [[ -x "$nologin" ]] || fail 'Требуется nologin.'
        # This pilot is for fresh server installs. Never silently create a
        # second identity or migrate an already enrolled workstation.
        if [[ ! -e "$marker" ]]; then
            for old in /usr/local/bin/isec-agent /usr/local/bin/isec-agent.payload /usr/local/bin/isec-agent.previous /usr/local/bin/isec-agent.known-good /usr/local/bin/isec-agent-supervisor /etc/isec-update/agent-updater.json /etc/isec-update/agent-release.pub /etc/systemd/system/isec-agent.service /etc/systemd/system/isec-agent-updater.service /etc/systemd/system/isec-agent-updater.timer /etc/systemd/system/isec-agent-headless.service /var/lib/isec-agent-headless; do
                [[ ! -e "$old" && ! -L "$old" ]] || fail "Обнаружена существующая установка: $old. Автоматическая миграция запрещена."
            done
            if getent passwd "$employee" >/dev/null || getent group "$employee" >/dev/null; then fail 'Зарезервированная учётная запись/группа уже существует.'; fi
            printf 'v1\n' > "$marker"
        fi
        if ! getent passwd "$employee" >/dev/null; then
            useradd --system --user-group --home-dir /var/lib/isec-agent-headless --shell "$nologin" --no-create-home "$employee"
        fi
        entry="$(getent passwd "$employee")"
        IFS=: read -r employee _ uid gid _ home shell <<<"$entry"
        [[ "$employee" == isec-agent-headless && "$uid" =~ ^[0-9]+$ && "$uid" -gt 0 && "$uid" -lt 1000 && "$home" == /var/lib/isec-agent-headless && "$shell" == "$nologin" ]] || fail 'Неверные атрибуты служебной учётной записи.'
        [[ "$(id -gn "$employee")" == "$employee" && "$(id -G "$employee")" == "$gid" ]] || fail 'Служебная учётная запись имеет неожиданные группы.'
        # Parent is root-owned; never follow an existing symlink as root.
        python3 - "$home" "$uid" "$gid" <<'PY'
import os,stat,sys
home,uid,gid=sys.argv[1:]
for p in ("/var","/var/lib"):
    s=os.lstat(p)
    if s.st_uid!=0 or s.st_mode&0o022 or not stat.S_ISDIR(s.st_mode):
        raise SystemExit(f"Незащищённый каталог: {p}")
if os.path.lexists(home):
    s=os.lstat(home)
    if s.st_uid!=int(uid) or s.st_gid!=int(gid) or stat.S_IMODE(s.st_mode)!=0o700 or not stat.S_ISDIR(s.st_mode):
        raise SystemExit("Незащищённый каталог headless.")
PY
        if [[ ! -e "$home" ]]; then install -d -o "$employee" -g "$employee" -m 700 "$home"; fi
    else
        [[ ! -e "$marker" ]] || fail 'Устройство установлено в headless-режиме; используйте --headless.'
        entry="$(getent passwd "$employee")" || fail 'Учётная запись не найдена.'
        IFS=: read -r employee _ uid gid _ home shell <<<"$entry"
        [[ "$uid" =~ ^[0-9]+$ && "$uid" -ge 1000 && "$home" == /* && "$home" != / ]] || fail 'Нужна обычная непривилегированная учётная запись.'
    fi
    local tmp cfg_dir cfg user_key=''
    tmp="$(mktemp -d)"
    cfg_dir="$home/.config/isec-update"
    cfg="$cfg_dir/agent.json"
    as_user() { runuser -u "$employee" -- env HOME="$home" "$@"; }
    # EXIT runs after Bash unwinds main() on some failures. Keep cleanup state
    # in global variables so that temporary enrollment secrets are removed.
    cleanup_tmp="$tmp"; cleanup_employee="$employee"; cleanup_home="$home"; cleanup_user_key=''
    cleanup() {
        if [[ -n "${cleanup_user_key:-}" ]]; then
            runuser -u "$cleanup_employee" -- env HOME="$cleanup_home" rm -f -- "$cleanup_user_key" || true
        fi
        if [[ -n "${cleanup_tmp:-}" ]]; then rm -rf -- "$cleanup_tmp"; fi
    }
    trap cleanup EXIT
    as_user mkdir -p -- "$cfg_dir"
    as_user chmod 700 -- "$cfg_dir"
    # All user config reads are performed as the user, never as root.
    if [[ -e /etc/isec-update/agent-updater.json ]] && ! as_user test -e "$cfg"; then
        fail "Системный модуль уже подключён, но пользовательская конфигурация отсутствует."
    fi
    if as_user test -e "$cfg"; then
        as_user cat -- "$cfg" > "$tmp/existing.json"
        python3 - "$tmp/existing.json" "$server" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
if c.get("server","").rstrip("/")!=sys.argv[2] or c.get("allow_local_http") or c.get("ca_certificate"):
    raise SystemExit("Уже зарегистрировано на другом сервере или с частным CA; автоматическая смена запрещена.")
PY
    fi
    printf '[1/4] Проверка и установка агента ISEC\n'
    local agent=/usr/local/bin/isec-agent previous=/usr/local/bin/isec-agent.previous pin=/etc/isec-update/agent-release.pub version=''
    # Check trust of any existing binary and pin, including symlinks.
    python3 - "$agent" "$agent.new" "$previous" /usr/local/bin/isec-agent.payload /usr/local/bin/isec-agent.payload.new /usr/local/bin/isec-agent-supervisor /usr/local/bin/isec-agent.known-good "$pin" /etc/isec-update/agent-updater.json /etc/systemd/system/isec-agent-updater.service /etc/systemd/system/isec-agent-updater.timer /etc/systemd/system/isec-agent-headless.service <<'PY'
import os,stat,sys
for p in sys.argv[1:]:
    if not os.path.lexists(p):continue
    s=os.lstat(p)
    if s.st_uid!=0 or s.st_mode&0o022 or not stat.S_ISREG(s.st_mode):
        raise SystemExit(f"Незащищённый файл: {p}")
PY
    # A legacy station may already have the remotely migrated dispatcher.
    # Preserve it and update only the signed payload during manual maintenance.
    local entry_prefix=$'#!/bin/bash\n# ISEC_STABLE_ENTRYPOINT_V1\n'
    if [[ -f "$agent" ]] && cmp -n "${#entry_prefix}" -s <(printf '%s' "$entry_prefix") "$agent"; then
        agent=/usr/local/bin/isec-agent.payload
    fi
    if [[ -f "$agent" ]]; then version="$(as_user "$agent" --version 2>/dev/null || true)"; fi
    if [[ "$upgrade" == 1 ]] || ! python3 - "$version" "$headless" <<'PY'
import re,sys
v=sys.argv[1]
minimum=(0,8,28) if sys.argv[2]=="1" else (0,4,4)
raise SystemExit(0 if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",v) and tuple(map(int,v.split(".")))>=minimum else 1)
PY
    then
        printf 'Authorization: Bearer %s\n' "$key" > "$tmp/auth"
        fetch() { curl -q --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 180 --fail --silent --show-error --header @"$tmp/auth" "$1" -o "$2"; }
        fetch "$server/install/manifest/$arch" "$tmp/manifest.json" || fail 'Не удалось получить подписанную сборку; проверьте ключ и публикацию на сервере.'
        python3 - "$tmp" "$arch" "$pin" "$version" "$headless" <<'PY'
import json,re,sys,pathlib
p=pathlib.Path(sys.argv[1]); m=json.loads((p/"manifest.json").read_text())
required={"version","platform","arch","size","sha256","public_key","signature"}
if set(m)!=required or m["platform"]!="linux" or m["arch"]!=sys.argv[2]:raise SystemExit("Неверная платформа/архитектура.")
v=m["version"]
if not isinstance(v,str) or not re.fullmatch(r"[0-9]{1,10}\.[0-9]{1,10}\.[0-9]{1,10}",v) or tuple(map(int,v.split(".")))<(0,4,4):raise SystemExit("Неподдерживаемая версия агента.")
if sys.argv[5]=="1" and tuple(map(int,v.split(".")))<(0,8,28):raise SystemExit("Headless требует Linux-агент не ниже 0.8.28.")
current=sys.argv[4]
if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",current) and tuple(map(int,v.split(".")))<tuple(map(int,current.split("."))):raise SystemExit("Понижение версии агента запрещено.")
if type(m["size"]) is not int or not 0<m["size"]<=32*1024*1024:raise SystemExit("Неверный размер бинарника.")
for key,n in (("sha256",64),("public_key",64),("signature",128)):
    if not isinstance(m[key],str) or not re.fullmatch(f"[0-9a-f]{{{n}}}",m[key]):raise SystemExit("Неверный манифест.")
pin=pathlib.Path(sys.argv[3])
if pin.exists() and pin.read_text().strip()!=m["public_key"]:raise SystemExit("Ключ подписи отличается от ранее закреплённого.")
(p/"payload").write_bytes(("ISEC-AGENT-RELEASE-V1\n"+v+"\nlinux\n"+m["arch"]+"\n"+str(m["size"])+"\n"+m["sha256"]+"\n").encode())
(p/"pub.der").write_bytes(bytes.fromhex("302a300506032b6570032100"+m["public_key"]))
(p/"sig").write_bytes(bytes.fromhex(m["signature"]))
(p/"key.pub").write_text(m["public_key"]+"\n")
(p/"digest").write_text(m["sha256"])
PY
        openssl pkeyutl -verify -pubin -inkey "$tmp/pub.der" -keyform DER -rawin -in "$tmp/payload" -sigfile "$tmp/sig" >/dev/null || fail 'Подпись агента не прошла проверку.'
        local published_version
        published_version="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$tmp/manifest.json")"
        printf 'Доступная подписанная версия: %s\n' "$published_version"
        printf 'Загрузка сжатой сборки агента (с докачкой):\n'
        download_agent "$server/install/binary/$(cat "$tmp/digest")/xz" "$tmp/agent.xz" "$tmp/auth" || fail 'Не удалось скачать бинарник. Проверьте сеть и срок действия ключа регистрации.'
        python3 - "$tmp" <<'PY'
import hashlib,json,lzma,pathlib,sys
p=pathlib.Path(sys.argv[1]);m=json.loads((p/"manifest.json").read_text());b=p/"agent"
# Limit unpacked bytes to the signed size; never execute partial downloads.
remaining=m["size"]; digest=hashlib.sha256()
with lzma.open(p/"agent.xz","rb") as src, b.open("wb") as dst:
    while remaining:
        chunk=src.read(min(65536,remaining))
        if not chunk:raise SystemExit("Загрузка неполная или архив повреждён.")
        dst.write(chunk);digest.update(chunk);remaining-=len(chunk)
    if src.read(1) or digest.hexdigest()!=m["sha256"]:
        raise SystemExit("Контроль целостности агента не пройден.")
PY
        # The verified first-use trust anchor stays root-owned, and is never replaced.
        if [[ ! -e "$pin" ]]; then install -o root -g root -m 644 "$tmp/key.pub" "$pin"; fi
        install -o root -g root -m 755 "$tmp/agent" "$agent.new"
        version="$(as_user "$agent.new" --version 2>/dev/null || true)"
        if [[ "$version" != "$published_version" ]]; then
            rm -f -- "$agent.new"
            fail "Версия бинарника не соответствует подписанному манифесту."
        fi
        # Stop any legacy updater before swapping; the new supervisor shares
        # the already-held installation lock.
        if [[ -f /etc/systemd/system/isec-agent-updater.service ]]; then
            systemctl stop isec-agent-updater.service
        fi
        if [[ -f "$agent" ]]; then cp -a -- "$agent" "$previous"; fi
        mv -fT -- "$agent.new" "$agent"
        printf 'Установлена версия агента: %s\n' "$version"
    else
        printf 'Агент %s уже установлен; бинарник сохраняется.\n' "$version"
    fi
    printf '[2/4] Регистрация устройства\n'
    if ! as_user test -e "$cfg"; then
        user_key="$(as_user mktemp "$cfg_dir/.enroll.XXXXXX")"
        cleanup_user_key="$user_key"
        printf '%s\n' "$key" | as_user tee "$user_key" >/dev/null
        as_user "$agent" enroll --server "$server" --config "$cfg" --key-file "$user_key" --defer-inventory
        as_user rm -f -- "$user_key"; user_key=''; cleanup_user_key=''
    else
        printf 'Существующая регистрация сохранена.\n'
    fi
    unset key
    # Canonicalize a user-owned config without trusting user-supplied CA paths
    # or alternative origins for privileged updates.
    as_user cat -- "$cfg" > "$tmp/user.json"
    python3 - "$tmp" "$server" <<'PY'
import json,pathlib,re,sys,uuid
p=pathlib.Path(sys.argv[1]); c=json.loads((p/"user.json").read_text())
if c.get("server","").rstrip("/")!=sys.argv[2] or c.get("allow_local_http") or c.get("ca_certificate"):
    raise SystemExit("Несовместимая конфигурация агента.")
uuid.UUID(c["device_id"])
if not re.fullmatch(r"[0-9a-fA-F]{64}",c["token"]):raise SystemExit("Неверный токен устройства.")
safe=dict(server=sys.argv[2],device_id=c["device_id"],token=c["token"],interval_seconds=60,inventory_interval_seconds=3600,allow_local_http=False)
dst=pathlib.Path("/etc/isec-update/agent-updater.json")
if dst.exists():
    old=json.loads(dst.read_text())
    if any(old.get(k)!=safe[k] for k in ("server","device_id","token")) or old.get("allow_local_http") or old.get("ca_certificate"):
        raise SystemExit("Системный модуль уже подключён с другими параметрами; автоматическая замена запрещена.")
(p/"root.json").write_text(json.dumps(safe)+"\n")
PY
    if [[ ! -e /etc/isec-update/agent-updater.json ]]; then
        install -o root -g root -m 600 "$tmp/root.json" /etc/isec-update/agent-updater.json
    fi
    printf '[3/4] Настройка фоновых служб\n'
    if [[ "$headless" == 1 ]]; then
        cat > "$tmp/headless.service" <<'ISEC_HEADLESS_UNIT'
@@HEADLESS_UNIT@@
ISEC_HEADLESS_UNIT
        install -o root -g root -m 644 "$tmp/headless.service" /etc/systemd/system/isec-agent-headless.service
    else
        local user_units="$home/.config/systemd/user"
        as_user mkdir -p -- "$user_units/default.target.wants"
        as_user tee "$user_units/isec-agent.service" >/dev/null <<'ISEC_USER_UNIT'
@@USER_UNIT@@
ISEC_USER_UNIT
        as_user ln -sfn ../isec-agent.service "$user_units/default.target.wants/isec-agent.service"
    fi
    cat > "$tmp/supervisor" <<'ISEC_SUPERVISOR'
@@SUPERVISOR@@
ISEC_SUPERVISOR
    install -o root -g root -m 755 "$tmp/supervisor" /usr/local/bin/isec-agent-supervisor
    cat > "$tmp/updater.service" <<'ISEC_UPDATER_UNIT'
@@UPDATER_UNIT@@
ISEC_UPDATER_UNIT
    cat > "$tmp/updater.timer" <<'ISEC_UPDATER_TIMER'
@@UPDATER_TIMER@@
ISEC_UPDATER_TIMER
    install -o root -g root -m 644 "$tmp/updater.service" /etc/systemd/system/isec-agent-updater.service
    install -o root -g root -m 644 "$tmp/updater.timer" /etc/systemd/system/isec-agent-updater.timer
    systemctl daemon-reload
    systemctl enable --now isec-agent-updater.timer
    systemctl start --no-block isec-agent-updater.service || printf 'Системный модуль повторит попытку по таймеру.\n' >&2
    if [[ "$headless" == 1 ]]; then
        systemctl enable isec-agent-headless.service
        systemctl restart isec-agent-headless.service
        systemctl is-active --quiet isec-agent-headless.service || fail 'Headless-служба не запустилась.'
        printf 'Headless: инвентаризация и сканирование без GUI; установка обновлений пока запрещена.\n'
    else
        if [[ -S "/run/user/$uid/bus" ]]; then
            as_user env XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" systemctl --user daemon-reload
            as_user env XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" systemctl --user restart isec-agent.service
        else
            printf 'Пользовательская служба запустится при следующем входе сотрудника.\n'
        fi
        if ! command -v zenity >/dev/null || ! command -v pkexec >/dev/null; then
            printf 'Для графических запросов обновлений ПО на Linux установите zenity и pkexec штатным способом.\n' >&2
        fi
    fi
    printf '[4/4] Готово: ISEC Agent %s. Проверьте устройство в портале; если регистрация ожидает одобрения, одобрите её.\n' "$(as_user "$agent" --version)"
    # Release the installer lock before the separate trusted provisioning command.
    flock -u 9
    exec 9>&-
    if python3 - "$version" <<'PY'
import re,sys
v=sys.argv[1]
raise SystemExit(0 if re.fullmatch(r"[0-9]+\\.[0-9]+\\.[0-9]+",v) and tuple(map(int,v.split("."))) >= (0,8,32) else 1)
PY
    then
        /usr/local/bin/isec-agent enable-managed-removal --owner "$employee" || fail 'Агент установлен, но подключение модуля удаления не завершено.'
    else
        printf 'Для централизованного удаления требуется агент 0.8.32+ и enable-managed-removal.\\n'
    fi
    cleanup
    trap - EXIT
}
main "$@"
