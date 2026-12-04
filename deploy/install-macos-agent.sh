#!/bin/bash
# Pilot installation from a verified versioned artifact. Run as the employee,
# not root. The root-owned helper is the same binary as the LaunchAgent.
set -euo pipefail
fail(){ printf '%s\n' "$*" >&2; exit 1; }
[[ "$(uname -s)" == Darwin ]] || fail "Этот комплект предназначен для macOS."
[[ "$(id -u)" != 0 ]] || fail "Запустите от сотрудника из Terminal, без sudo."
[[ $# -ge 1 && $# -le 3 && "$1" == https://* ]] || fail "Использование: bash install-macos-agent.sh HTTPS_SERVER [--ca-certificate PEM]"
SERVER="$1"; shift
if [[ $# -ne 0 ]]; then
    [[ $# -eq 2 && "$1" == --ca-certificate && -f "$2" ]] || fail "Неверные параметры CA."
fi
cd "$(dirname "$0")"
shasum -a 256 -c SHA256SUMS
chmod u+x ./isec-agent
if ! ACTUAL_VERSION="$(./isec-agent --version)"; then
    fail "Не удалось запустить проверенный бинарник агента (см. сообщение dyld выше). Используйте исправленную совместимую сборку; Homebrew не требуется."
fi
[[ "$(cat VERSION)" == "$ACTUAL_VERSION" ]] || fail "Версия бинарника не соответствует комплекту."
arch="$(uname -m)"
[[ "$arch" == "$(cat ARCH)" ]] || fail "Выберите архив для $arch (Apple Silicon: arm64, Intel: x86_64; запускайте native Terminal)."
uid="$(id -u)"
[[ "$(stat -f %u /dev/console)" == "$uid" ]] || fail "Требуется активный локальный сеанс сотрудника."
HELPER_DIR="/Library/PrivilegedHelperTools"
HELPER="$HELPER_DIR/ru.isec.update.agent"
if [[ ! -d "$HELPER_DIR" ]]; then sudo install -d -o root -g wheel -m 755 "$HELPER_DIR"; fi
# Do not relax or modify existing system directories. Fail on symlinks,
# non-root owners or writable directories; a helper must not be replaceable.
for p in / /Library "$HELPER_DIR"; do
    [[ -d "$p" && ! -L "$p" ]] || fail "Небезопасный системный каталог: $p"
    [[ "$(stat -f %u "$p")" == 0 ]] || fail "Неверный владелец: $p"
    mode="$(stat -f %Lp "$p")"; (( (8#$mode & 8#022) == 0 )) || fail "Небезопасные права: $p"
done
if [[ -e "$HELPER" || -L "$HELPER" ]]; then
    [[ -f "$HELPER" && ! -L "$HELPER" && "$(stat -f %u "$HELPER")" == 0 ]] || fail "Небезопасная существующая копия агента."
    sudo cp -p "$HELPER" "$HELPER.previous"
fi
# The temporary path is created within the protected directory, not /tmp.
NEW="$(sudo mktemp "$HELPER_DIR/.isec-agent.XXXXXXXX")"
trap 'sudo rm -f "$NEW"' EXIT
sudo install -o root -g wheel -m 755 ./isec-agent "$NEW"
sudo cmp ./isec-agent "$NEW"
sudo mv -f "$NEW" "$HELPER"
trap - EXIT
CONFIG_DIR="$HOME/.config/isec-update"
CONFIG="$CONFIG_DIR/agent.json"
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"
if [[ ! -e "$CONFIG" ]]; then
    "$HELPER" enroll --server "$SERVER" --config "$CONFIG" "$@"
else
    echo "Существующая регистрация сохранена: $CONFIG"
fi
[[ -f "$CONFIG" && ! -L "$CONFIG" ]] || fail "Регистрация не завершена."
chmod 600 "$CONFIG"
# LaunchAgent runs in GUI session only, with the original user registration.
LABEL=ru.isec.update.agent
LAUNCH="$HOME/Library/LaunchAgents"
LOGDIR="$HOME/Library/Logs/ISEC Update"
mkdir -p "$LAUNCH" "$LOGDIR"
chmod 700 "$LOGDIR"
PLIST="$LAUNCH/$LABEL.plist"
TMP="$(mktemp "$LAUNCH/.isec-agent.XXXXXXXX")"
trap 'rm -f "$TMP"' EXIT
/usr/bin/perl macos-render-launchagent.pl ru.isec.update.agent.plist "$HOME" > "$TMP"
plutil -lint "$TMP"
plutil -extract ProgramArguments json -o - "$TMP" |
    /usr/bin/perl -MJSON::PP -MEncode=encode_utf8 -e 'local $/; my $a=decode_json(<STDIN>); die "Invalid LaunchAgent arguments\n" unless ref($a) eq "ARRAY" && @$a==4 && encode_utf8($a->[0]) eq $ARGV[0] && $a->[1] eq "run" && $a->[2] eq "--config" && encode_utf8($a->[3]) eq $ARGV[1]' "$HELPER" "$CONFIG"
chmod 600 "$TMP"
# Caller is responsible for not replacing a currently installing agent.
launchctl bootout "gui/$uid/$LABEL" 2>/dev/null || true
mv -f "$TMP" "$PLIST"
trap - EXIT
launchctl bootstrap "gui/$uid" "$PLIST"
ready=0
for attempt in 1 2 3 4 5 6 7 8; do
    if launchctl print "gui/$uid/$LABEL" 2>/dev/null |
        grep -E '^[[:space:]]*state = running$' >/dev/null; then ready=1; break; fi
    sleep 2
done
[[ "$ready" == 1 ]] || fail "LaunchAgent не работает. Проверьте разрешение фонового запуска и $LOGDIR/agent.err.log."
echo "Агент установлен: $("$HELPER" --version)"
echo "Откройте веб-портал и одобрите регистрацию, если она ожидает подтверждения."
echo "Проверка: launchctl print gui/$uid/$LABEL"
echo "Вручную: \"$HELPER\" once --config \"$CONFIG\""
