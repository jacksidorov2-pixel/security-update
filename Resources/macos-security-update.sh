#!/bin/bash
# ISEC macOS Update Center | 1.2.0-gui.1 | Bash 3.2+
# Publish this reviewed file on a trusted corporate HTTPS server.
# Avoid nounset on empty arrays: macOS ships Bash 3.2.
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C LANG=C

VERSION="1.2.0-gui.1"
# The production endpoint is installed separately, never stored in source control.
WEBHOOK=''
load_webhook() {
  local f value
  for f in '/Library/Application Support/ISEC/webhook.conf' "${ISEC_WEBHOOK_FILE:-}" "$HOME/Library/Application Support/ISEC/webhook.conf"; do
    [[ -n "$f" && -f "$f" && -r "$f" ]] || continue
    value=''
    IFS= read -r value < "$f" || [[ -n "$value" ]] || continue
    # HTTPS only, no whitespace, credentials, or shell evaluation.
    [[ "$value" =~ ^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]+)?/[A-Za-z0-9._~/%-]+$ ]] || return 1
    WEBHOOK="$value"
    return 0
  done
  return 1
}
# Corporate VPN or office network is confirmed by the employee; no network probe.

branch_of() {
  local v="$1" a b
  [[ "$v" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)*$ ]] || return 1
  a=${v%%.*}; b=${v#*.}; b=${b%%.*}
  if [[ "$a" == 10 ]]; then printf '%s.%s\n' "$a" "$b"
  else printf '%s\n' "$a"; fi
}

# Parse Apple's modern two-line format; do not infer a version from build ID.
# Return label<TAB>version; unrecognized/missing metadata retains empty version.
parse_updates() {
  /usr/bin/awk '
    function emit() { if (label != "") print label "\t" ver; label=""; ver="" }
    /^[[:space:]]*\*[[:space:]]*Label:[[:space:]]*/ {
      emit(); label=$0; sub(/^[[:space:]]*\*[[:space:]]*Label:[[:space:]]*/, "", label); sub(/\r$/, "", label); next
    }
    label != "" && /Version:[[:space:]]*/ && ver == "" {
      v=$0; sub(/^.*Version:[[:space:]]*/, "", v); sub(/,.*/, "", v); sub(/[[:space:]]+$/, "", v); ver=v
    }
    END { emit() }'
}
# Return 0 iff v1 > v2, comparing numeric version components.
version_gt() {
  /usr/bin/awk -v a="$1" -v b="$2" 'BEGIN {
    n=split(a,A,"."); m=split(b,B,"."); max=n>m?n:m;
    for(i=1;i<=max;i++){ if(A[i]+0>B[i]+0)exit 0; if(A[i]+0<B[i]+0)exit 1 } exit 1 }'
}
# Emits one of os, apple, excluded. Unknown labels and unknown OS versions fail closed.
classify() {
  local label="$1" v="$2" mode="$3" current="$4" target_branch current_branch
  case "$label" in
    macOS\ *|macOS\-*|OS\ X\ *)
      target_branch=$(branch_of "$v") || { echo excluded; return; }
      current_branch=$(branch_of "$current") || { echo excluded; return; }
      if version_gt "$v" "$current" && { [[ "$mode" == full ]] || [[ "$target_branch" == "$current_branch" ]]; }; then
        echo os
      else echo excluded; fi ;;
    # These are Apple security/application updates, not OS upgrades.
    Safari*|XProtect*|Gatekeeper*|MRTConfigData*) echo apple ;;
    # CLT, Xcode, unknown products: no blanket install in either mode.
    *) echo excluded ;;
  esac
}

if [[ "${1:-}" == '--self-test' ]]; then
  set -e
  [[ "$(branch_of 10.15.7)" == 10.15 ]]
  [[ "$(branch_of 26.7.3)" == 26 ]]
  [[ "$(branch_of 27.1.0)" == 27 ]]
  ! branch_of 'unknown'
  version_gt 26.10.1 26.9.9
  ! version_gt 26.9.0 26.10
  [[ "$(classify 'macOS Tahoe 26.7.3-25G123' 26.7.3 minor 26.6.1)" == os ]]
  [[ "$(classify 'macOS Golden Gate 27.2-26B123' 27.2 minor 26.6.1)" == excluded ]]
  [[ "$(classify 'macOS Golden Gate 27.2-26B123' 27.2 full 26.6.1)" == os ]]
  [[ "$(classify 'macOS Golden Gate 27.2-26B123' '' minor 26.6.1)" == excluded ]]
  [[ "$(classify 'macOS Catalina 10.15.8' 10.15.8 minor 10.14.6)" == excluded ]]
  [[ "$(classify 'Safari27.2' 27.2 minor 26.6.1)" == apple ]]
  [[ "$(classify 'Command Line Tools for Xcode-27' 27 minor 26.6.1)" == excluded ]]
  [[ "$(classify 'macOS Tahoe 26.6.1' 26.6.1 minor 26.6.1)" == excluded ]]
  fixture=$'Software Update found the following new or updated software:\n* Label: Safari27.2\n    Title: Safari, Version: 27.2, Size: 123K, Recommended: YES,\n* Label: macOS Tahoe 26.7.3-25G123\n    Title: macOS Tahoe 26.7.3, Version: 26.7.3, Size: 123K, Action: restart,\n* Label: macOS Golden Gate 27.2-26B123\n    Title: macOS Golden Gate 27.2, Version: 27.2, Size: 123K, Action: restart,\n* Label: macOS Unknown\n    Title: macOS Unknown'
  [[ "$(printf '%s\n' "$fixture" | parse_updates)" == $'Safari27.2\t27.2\nmacOS Tahoe 26.7.3-25G123\t26.7.3\nmacOS Golden Gate 27.2-26B123\t27.2\nmacOS Unknown\t' ]]
  echo 'Self-test: PASS (version, fail-closed classification, parsing).'
  exit 0
fi

GUI=0; UI_TOKEN=''
if [[ "${1:-}" == '--gui' ]]; then
  GUI=1
  UI_TOKEN="${ISEC_UI_TOKEN:-}"
  [[ "$UI_TOKEN" =~ ^[A-Za-z0-9-]{36}$ ]] || { echo 'Invalid UI session'; exit 64; }
  unset ISEC_UI_TOKEN
  export NONINTERACTIVE=1 HOMEBREW_NO_INTERACTIVE=1
fi
ui_emit() {
  [[ "$GUI" == 1 ]] || return 0
  local value="${2:-}"
  value="${value//$'\n'/ }"; value="${value//$'\r'/ }"
  printf '\nISEC|%s|%s|%s\n' "$UI_TOKEN" "$1" "$value"
}

if [[ "$(/usr/bin/uname -s)" != Darwin ]]; then echo 'Ошибка: программа предназначена для macOS.' >&2; exit 64; fi
if [[ "$EUID" == 0 ]]; then echo 'Запустите скрипт от своего пользователя, без sudo.' >&2; exit 64; fi
if [[ "$GUI" == 0 ]] && [[ ! -t 0 || ! -t 1 ]]; then echo 'Запустите скачанный скрипт в интерактивном Терминале.' >&2; exit 64; fi

BOLD='' CYAN='' GREEN='' YELLOW='' RED='' RESET=''
if [[ "${TERM:-dumb}" != dumb ]] && [[ -z "${NO_COLOR:-}" ]]; then
  BOLD=$'\033[1m'; CYAN=$'\033[36m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RED=$'\033[31m'; RESET=$'\033[0m'
fi
hr() { printf '%s%s%s\n' "$CYAN" '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' "$RESET"; }
step() { ui_emit stage "$1"; printf '\n%s%s[%s/5] %s%s\n' "$BOLD" "$CYAN" "$1" "$2" "$RESET"; }
ok() { printf '%s✓ %s%s\n' "$GREEN" "$*" "$RESET"; }
warn() { ui_emit warning "$*"; printf '%s! %s%s\n' "$YELLOW" "$*" "$RESET" >&2; }
fail() { ui_emit warning "$*"; printf '%s✗ %s%s\n' "$RED" "$*" "$RESET" >&2; }
ask() {
  local response kind="${2:-unknown}"
  if [[ "$GUI" == 1 ]]; then
    ui_emit question "$kind"
    IFS= read -r response || return 2
    case "$response" in 1) return 0;; 2) return 1;; *) return 2;; esac
  fi
  while true; do
    printf '%s%s [1 — Да / 2 — Нет]: %s' "$BOLD" "$1" "$RESET"
    IFS= read -r response || return 2
    case "$response" in 1) return 0;; 2) return 1;; *) warn 'Введите 1 или 2.';; esac
  done
}

HOST=$(/usr/sbin/scutil --get ComputerName 2>/dev/null || /bin/hostname)
EXECUTOR=$(/usr/bin/id -un)
OS_BEFORE=$(/usr/bin/sw_vers -productVersion)
MODE='not_selected'; VPN_STATUS='not_confirmed'; NETWORK_STATUS='not_confirmed'
OS_FOUND=0; APP_FOUND=0; SCAN_ERRORS=0; SUDO_USED=0
DETAIL='cancelled'; APP_STATUS='not_started'; OS_STATUS='not_started'
OS_TARGET=''; BLOCKED=0; OS_MANUAL=0; ERRORS=0; MANUAL=0; APP_ERRORS=0; APP_ATTEMPTS=0
REPORT=0; WORK=''; LOG_DIR="$HOME/Library/Logs/ISEC"
if ! /bin/mkdir -p "$LOG_DIR"; then fail 'Не удалось создать каталог журнала.'; exit 1; fi
LOG=$(/usr/bin/mktemp "$LOG_DIR/macos-update-XXXXXX") || exit 1
WORK=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/isec-macos.XXXXXX") || exit 1

report() {
  local rc="$1" status after
  after=$(/usr/bin/sw_vers -productVersion 2>/dev/null || printf '%s' "$OS_BEFORE")
  if [[ "$rc" == 0 ]]; then status='command_success'; else status='command_failed'; fi
  if ! load_webhook; then
    warn 'Конфигурация адреса отчёта отсутствует или некорректна. Обратитесь в ИБ.'
    return 1
  fi
  /usr/bin/curl -fsS --proto '=https' --connect-timeout 5 --max-time 20 \
    --request POST "$WEBHOOK" \
    --data-urlencode 'event=macos_update_attempt' \
    --data-urlencode 'platform=macos' \
    --data-urlencode "hostname=$HOST" \
    --data-urlencode "username=$EXECUTOR" \
    --data-urlencode 'distro=macos' \
    --data-urlencode "os_version=$OS_BEFORE" \
    --data-urlencode "result=$status" \
    --data-urlencode "exit_code=$rc" \
    --data-urlencode "timestamp=$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --data-urlencode "os_version_after=$after" \
    --data-urlencode "target_version=$OS_TARGET" \
    --data-urlencode "update_mode=$MODE" \
    --data-urlencode "vpn_status=$VPN_STATUS" \
    --data-urlencode "network_status=$NETWORK_STATUS" \
    --data-urlencode "network_access=corporate_vpn_or_office" \
    --data-urlencode "os_updates_found=$OS_FOUND" \
    --data-urlencode "app_updates_found=$APP_FOUND" \
    --data-urlencode "scan_errors=$SCAN_ERRORS" \
    --data-urlencode "excluded_updates=$BLOCKED" \
    --data-urlencode "manual_review_count=$((MANUAL+OS_MANUAL))" \
    --data-urlencode "status_detail=$DETAIL" \
    --data-urlencode "os_status=$OS_STATUS" \
    --data-urlencode "app_status=$APP_STATUS" \
    --data-urlencode "app_attempts=$APP_ATTEMPTS" \
    --data-urlencode "app_errors=$APP_ERRORS" \
    --data-urlencode "script_version=$VERSION" >/dev/null
}

finish() {
  local rc=$?
  trap - EXIT INT TERM
  ui_emit detail "$DETAIL"
  ui_emit os_status "$OS_STATUS"
  ui_emit app_status "$APP_STATUS"
  ui_emit os_after "$(/usr/bin/sw_vers -productVersion 2>/dev/null || printf '%s' "$OS_BEFORE")"
  ui_emit mode "$MODE"
  ui_emit errors "$((ERRORS+SCAN_ERRORS))"
  ui_emit manual "$((MANUAL+OS_MANUAL))"
  ui_emit report pending
  if [[ "$REPORT" == 1 ]]; then
    if report "$rc"; then ui_emit report sent; ok 'Результат попытки передан в отдел ИБ.'
    else ui_emit report failed; warn 'Отчёт не доставлен. Проверьте подключение к корпоративному VPN или офисной сети и сообщите в ИБ.'; fi
  else ui_emit report not_sent; fi
  ui_emit log_path "$LOG"
  ui_emit exit_code "$rc"
  if [[ "$SUDO_USED" == 1 ]]; then /usr/bin/sudo -k 2>/dev/null || :; fi
  [[ -n "$WORK" && -d "$WORK" ]] && /bin/rm -rf -- "$WORK"
  printf '\nЖурнал: %s\n' "$LOG"
  exit "$rc"
}
trap finish EXIT
trap 'DETAIL=interrupted; exit 130' INT
trap 'DETAIL=interrupted; exit 143' TERM
run() {
  if [[ "$GUI" == 1 ]]; then
    "$@" </dev/null 2>&1 | /usr/bin/tee -a "$LOG"
    return "${PIPESTATUS[0]}"
  else
    "$@" 2>&1 | /usr/bin/tee -a "$LOG"
    return "${PIPESTATUS[0]}"
  fi
}

ui_emit host "$HOST"
ui_emit user "$EXECUTOR"
ui_emit os_before "$OS_BEFORE"
ui_emit version "$VERSION"
hr
printf '%s%s  ISEC  •  ЦЕНТР ОБНОВЛЕНИЯ macOS%s\n' "$BOLD" "$CYAN" "$RESET"
printf '  Устройство: %s\n  Пользователь: %s\n  macOS: %s\n  Версия утилиты: %s\n' "$HOST" "$EXECUTOR" "$OS_BEFORE" "$VERSION"
hr
step 1 'Подключение к корпоративной сети'
warn 'Перед обновлением ОБЯЗАТЕЛЬНО подключитесь к корпоративному VPN или находитесь в корпоративной офисной сети.'
warn 'Не отключайтесь от корпоративной сети до завершения работы. Сохраните документы и подключите питание.'
if ! ask 'Вы подключены к корпоративному VPN или офисной сети?' network; then
  warn 'Установка отменена. Подключитесь к корпоративному VPN или офисной сети и повторите запуск.'
  exit 3
fi
VPN_STATUS='user_confirmed'; NETWORK_STATUS='user_confirmed'; REPORT=1
ok 'Подключение к корпоративной сети подтверждено вами.'

step 2 'Поиск доступных обновлений'
branch_of "$OS_BEFORE" >/dev/null || { DETAIL='unknown_os_version'; fail 'Не удалось определить ветку macOS.'; exit 1; }
if ! /usr/sbin/softwareupdate --list </dev/null >"$WORK/apple-list" 2>&1; then
  /bin/cat "$WORK/apple-list" | /usr/bin/tee -a "$LOG"
  OS_STATUS='scan_failed'; DETAIL='apple_scan_failed'; SCAN_ERRORS=$((SCAN_ERRORS+1)); exit 1
fi
/bin/cat "$WORK/apple-list" >>"$LOG"
parse_updates <"$WORK/apple-list" >"$WORK/apple-parsed"
if [[ ! -s "$WORK/apple-parsed" ]] && ! /usr/bin/grep -qi 'No new software available' "$WORK/apple-list"; then
  OS_STATUS='scan_unrecognized'; DETAIL='apple_scan_unrecognized'; SCAN_ERRORS=$((SCAN_ERRORS+1))
  fail 'Неизвестный формат списка Apple; автоматическая установка остановлена.'; exit 1
fi
APPLE_LABELS=()
FULL_LABEL=''; FULL_VERSION=''; MINOR_LABEL=''; MINOR_VERSION=''
while IFS=$'\t' read -r label v; do
  [[ -n "$label" ]] || continue
  kind=$(classify "$label" "${v:-}" full "$OS_BEFORE")
  case "$kind" in
    apple) APPLE_LABELS+=("$label"); OS_FOUND=$((OS_FOUND+1)); ui_emit candidate "Apple · $label"; printf '  + %s\n' "$label";;
    os)
      OS_FOUND=$((OS_FOUND+1))
      ui_emit candidate "macOS · $label"; printf '  + %s\n' "$label"
      if [[ -z "$FULL_VERSION" ]] || version_gt "$v" "$FULL_VERSION"; then FULL_LABEL="$label"; FULL_VERSION="$v"; fi
      if [[ "$(classify "$label" "$v" minor "$OS_BEFORE")" == os ]]; then
        if [[ -z "$MINOR_VERSION" ]] || version_gt "$v" "$MINOR_VERSION"; then MINOR_LABEL="$label"; MINOR_VERSION="$v"; fi
      fi ;;
    excluded)
      BLOCKED=$((BLOCKED+1))
      case "$label" in macOS\ *|macOS\-*|OS\ X\ *)
        if ! branch_of "${v:-}" >/dev/null; then OS_MANUAL=$((OS_MANUAL+1)); fi ;;
      esac
      printf '  - %s (исключено политикой)\n' "$label";;
  esac
done <"$WORK/apple-parsed"
if [[ "$OS_FOUND" == 0 ]]; then
  if [[ "$BLOCKED" == 0 ]]; then OS_STATUS='no_updates_available'; ok 'Обновлений Apple не найдено.'
  else OS_STATUS='no_eligible_updates'; warn 'Обновления Apple имеются, но не входят в разрешённый перечень.'; fi
else OS_STATUS='updates_available'; fi

# Scan applications before any installation prompt. Only installed managers are used.
APP_POLICY=(
  'Google Chrome.app|google-chrome|Меню Chrome → Справка → О браузере Google Chrome'
  'Firefox.app|firefox|Меню Firefox → О Firefox'
  'Microsoft Edge.app|microsoft-edge|Меню Edge → Справка и отзывы → О Microsoft Edge'
  'zoom.us.app|zoom|Меню профиля Zoom → Проверить наличие обновлений'
  'Slack.app|slack|Меню Slack → Проверить наличие обновлений'
)
BREW=''; BREW_CANDIDATES=(); BREW_INSTALLED=()
for p in /opt/homebrew/bin/brew /usr/local/bin/brew; do
  if [[ -x "$p" ]]; then BREW="$p"; break; fi
done
BREW_INVENTORY_OK=0
if [[ -n "$BREW" ]]; then
  if "$BREW" list --cask </dev/null > "$WORK/brew-casks" 2>>"$LOG"; then
    BREW_INVENTORY_OK=1
    for entry in "${APP_POLICY[@]}"; do
      IFS='|' read -r app cask help <<<"$entry"
      if /usr/bin/grep -Fxq "$cask" "$WORK/brew-casks"; then BREW_INSTALLED+=("$cask"); fi
    done
    if [[ ${#BREW_INSTALLED[@]} -gt 0 ]]; then
      printf '  Проверка Homebrew…\n'
      # No --greedy-latest: lack of a comparable version is not a confirmed update.
      if run "$BREW" update &&
         "$BREW" outdated --cask --quiet --greedy-auto-updates </dev/null >"$WORK/brew-outdated" 2>>"$LOG"; then
        /bin/cat "$WORK/brew-outdated" >>"$LOG"
        for cask in "${BREW_INSTALLED[@]}"; do
          if /usr/bin/grep -Fxq "$cask" "$WORK/brew-outdated"; then
            BREW_CANDIDATES+=("$cask"); ui_emit candidate "Homebrew · $cask"; printf '  + Homebrew: %s\n' "$cask"
          fi
        done
      else warn 'Не удалось проверить обновления Homebrew.'; SCAN_ERRORS=$((SCAN_ERRORS+1)); fi
    fi
  else warn 'Не удалось получить список установленных casks.'; SCAN_ERRORS=$((SCAN_ERRORS+1)); fi
fi
for entry in "${APP_POLICY[@]}"; do
  IFS='|' read -r app cask help <<<"$entry"
  if [[ "$BREW_INVENTORY_OK" == 1 ]] && /usr/bin/grep -Fxq "$cask" "$WORK/brew-casks"; then continue; fi
  if [[ -d "/Applications/$app" || -d "$HOME/Applications/$app" ]]; then
    if [[ -f "/Applications/$app/Contents/_MASReceipt/receipt" || -f "$HOME/Applications/$app/Contents/_MASReceipt/receipt" ]]; then continue; fi
    warn "$app: автоматическая проверка недоступна — $help."
    MANUAL=$((MANUAL+1))
  fi
done

# Microsoft AutoUpdate: scan first; install only identified, allowed app IDs.
MAU='/Library/Application Support/Microsoft/MAU2.0/Microsoft AutoUpdate.app/Contents/MacOS/msupdate'
OFFICE_IDS=(); OFFICE_CANDIDATES=()
for entry in 'Microsoft Word.app|MSWD2019' 'Microsoft Excel.app|XCEL2019' 'Microsoft PowerPoint.app|PPT32019' 'Microsoft Outlook.app|OPIM2019' 'Microsoft OneNote.app|ONMC2019'; do
  IFS='|' read -r app id <<<"$entry"
  if [[ -d "/Applications/$app" && ! -f "/Applications/$app/Contents/_MASReceipt/receipt" ]]; then OFFICE_IDS+=("$id"); fi
done
if [[ ${#OFFICE_IDS[@]} -gt 0 ]]; then
  if [[ -x "$MAU" ]]; then
    printf '  Проверка Microsoft Office…\n'
    if "$MAU" --list </dev/null >"$WORK/mau-list" 2>&1; then
      /bin/cat "$WORK/mau-list" >>"$LOG"
      for id in "${OFFICE_IDS[@]}"; do
        if /usr/bin/grep -Eq "^[[:space:]]*$id([[:space:]:]|$)" "$WORK/mau-list"; then
          OFFICE_CANDIDATES+=("$id"); ui_emit candidate "Microsoft Office · $id"; printf '  + Microsoft Office: %s\n' "$id"
        fi
      done
      if [[ ${#OFFICE_CANDIDATES[@]} == 0 ]] &&
         ! /usr/bin/grep -Eqi 'no (new |available )?updates( are)? available|all apps are up.to.date|no updates found' "$WORK/mau-list"; then
        # Unrecognized or unrelated updates (e.g. MAU itself) are not a clean scan.
        warn 'Microsoft AutoUpdate: результат не подтверждает отсутствие обновлений Office.'
        MANUAL=$((MANUAL+1))
      fi
    else warn 'Не удалось проверить обновления Microsoft Office.'; SCAN_ERRORS=$((SCAN_ERRORS+1)); fi
  else warn 'Microsoft Office: проверьте обновления вручную (Справка → Проверить наличие обновлений).'; MANUAL=$((MANUAL+1)); fi
fi

MAS=''; MAS_CANDIDATES=()
for p in /opt/homebrew/bin/mas /usr/local/bin/mas; do
  if [[ -x "$p" ]]; then MAS="$p"; break; fi
done
if /usr/bin/find /Applications "$HOME/Applications" -maxdepth 3 -name _MASReceipt -print -quit 2>/dev/null | /usr/bin/grep -q .; then
  if [[ -n "$MAS" ]]; then
    printf '  Проверка App Store…\n'
    if "$MAS" outdated </dev/null >"$WORK/mas-outdated" 2>>"$LOG"; then
      /bin/cat "$WORK/mas-outdated" >>"$LOG"
      while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        if [[ "$line" =~ ^[[:space:]]*([0-9]+)[[:space:]]+(.+)[[:space:]]+\(.*\)[[:space:]]*$ ]]; then
          id="${BASH_REMATCH[1]}"; name="${BASH_REMATCH[2]}"
          name="$(printf '%s' "$name" | /usr/bin/sed 's/[[:space:]]*$//')"
          case "$name" in
            Pages|Numbers|Keynote|Slack|'Microsoft Word'|'Microsoft Excel'|'Microsoft PowerPoint'|'Microsoft Outlook'|'Microsoft OneNote')
              MAS_CANDIDATES+=("$id"); ui_emit candidate "App Store · $name"; printf '  + App Store: %s\n' "$name";;
            *) warn "App Store: $name — обновление вне автоматического перечня."; BLOCKED=$((BLOCKED+1)); MANUAL=$((MANUAL+1));;
          esac
        elif [[ ! "$line" =~ ^[[:space:]]*No[[:space:]]+(outdated[[:space:]]+apps|updates)[[:space:][:punct:]]*$ ]]; then
          warn 'App Store: не распознана строка списка устаревших приложений.'; MANUAL=$((MANUAL+1))
        fi
      done <"$WORK/mas-outdated"
    else warn 'Не удалось проверить обновления App Store.'; SCAN_ERRORS=$((SCAN_ERRORS+1)); fi
  else warn 'Приложения App Store: проверьте обновления вручную в App Store.'; MANUAL=$((MANUAL+1)); fi
fi
APP_FOUND=$(( ${#BREW_CANDIDATES[@]} + ${#OFFICE_CANDIDATES[@]} + ${#MAS_CANDIDATES[@]} ))
if [[ "$APP_FOUND" == 0 ]]; then
  if [[ "$SCAN_ERRORS" -gt 0 ]]; then APP_STATUS='scan_failed'
  elif [[ "$MANUAL" -gt 0 ]]; then APP_STATUS='manual_review_needed'
  else APP_STATUS='no_updates_available'; fi
else APP_STATUS='updates_available'; fi
ui_emit os_count "$OS_FOUND"
ui_emit app_count "$APP_FOUND"
printf '\n  Найдено обновлений Apple: %s\n  Найдено автоматических обновлений приложений: %s\n' "$OS_FOUND" "$APP_FOUND"

# Do not ask anything else if no installable updates are available.
# A partial/failed scan is explicitly distinct from a confirmed clean scan.
finish_no_work() {
  hr
  if [[ "$SCAN_ERRORS" -gt 0 ]]; then
    DETAIL='update_scan_failed'
    fail 'Проверка обновлений завершилась с ошибками. Часть источников недоступна.'
    exit 1
  elif [[ "$MANUAL" -gt 0 || "$OS_MANUAL" -gt 0 ]]; then
    DETAIL='no_eligible_updates_manual_review'
    warn 'Обновлений для автоматической установки не найдено. Для некоторых приложений нужна ручная проверка.'
    exit 4
  elif [[ "$BLOCKED" -gt 0 || "$OS_STATUS" == no_eligible_updates ]]; then
    DETAIL='no_eligible_updates'
    ok 'Обновлений в разрешённом режиме не найдено. Исключённые позиции не устанавливались.'
    exit 0
  else
    DETAIL='no_updates_available'
    ok 'Доступных обновлений не найдено. Установка не требуется.'
    exit 0
  fi
}
if [[ "$OS_FOUND" == 0 && "$APP_FOUND" == 0 ]]; then finish_no_work; fi

step 3 'Выбор режима и подтверждение'
BEST_LABEL=''; BEST_VERSION=''
if [[ -n "$FULL_VERSION" ]]; then
  printf 'Необходимо ли вам использовать текущую major-версию macOS для разработки или тестирования приложений?\n'
  printf '  1  Да  — сохранить текущую ветку macOS (только minor/patch).\n'
  printf '  2  Нет — разрешить переход на новую совместимую major-версию.\n'
  if ask 'Сохранить текущую major-версию macOS?' mode; then
    MODE=minor; BEST_LABEL="$MINOR_LABEL"; BEST_VERSION="$MINOR_VERSION"
  else
    rc=$?
    [[ "$rc" == 1 ]] || { DETAIL='cancelled'; exit 2; }
    MODE=full; BEST_LABEL="$FULL_LABEL"; BEST_VERSION="$FULL_VERSION"
  fi
else MODE='not_required'; fi
ui_emit mode "$MODE"
if [[ -n "$BEST_VERSION" ]]; then
  OS_TARGET="$BEST_VERSION"; ui_emit target "$OS_TARGET"; printf '  → macOS %s → %s\n' "$OS_BEFORE" "$OS_TARGET"
elif [[ "${#APPLE_LABELS[@]}" == 0 && "$OS_FOUND" -gt 0 ]]; then
  OS_STATUS='no_eligible_updates'
  if [[ "$OS_FOUND" -gt 0 ]]; then
    BLOCKED=$((BLOCKED+OS_FOUND))
    warn 'Доступный переход на другую major-версию исключён выбранным режимом.'
  fi
fi
if [[ ${#APPLE_LABELS[@]} == 0 && -z "$BEST_LABEL" && "$APP_FOUND" == 0 ]]; then finish_no_work; fi
warn 'Автоматически не обновляются Xcode, CLT, VPN, средства ИБ и среды разработки.'
if ! ask 'Подтверждаете установку найденных обновлений?' confirm; then DETAIL='cancelled'; exit 2; fi

step 4 'Обновление приложений'
for cask in "${BREW_CANDIDATES[@]}"; do
  APP_ATTEMPTS=$((APP_ATTEMPTS+1))
  ui_emit installing "Homebrew · $cask"
  printf '\n  → Homebrew: %s\n' "$cask"
  if ! run /usr/bin/env HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 "$BREW" upgrade --cask --skip-cask-deps --no-quit --greedy-auto-updates "$cask"; then
    APP_ERRORS=$((APP_ERRORS+1))
  fi
done
if [[ ${#OFFICE_CANDIDATES[@]} -gt 0 ]]; then
  APP_ATTEMPTS=$((APP_ATTEMPTS+1))
  ui_emit installing "Microsoft Office"
  if ! run "$MAU" --install --apps "${OFFICE_CANDIDATES[@]}"; then APP_ERRORS=$((APP_ERRORS+1)); fi
fi
for id in "${MAS_CANDIDATES[@]}"; do
  APP_ATTEMPTS=$((APP_ATTEMPTS+1))
  ui_emit installing "App Store · $id"
  if ! run "$MAS" upgrade "$id"; then APP_ERRORS=$((APP_ERRORS+1)); fi
done
if [[ "$APP_ERRORS" -gt 0 ]]; then APP_STATUS='some_failed'; ERRORS=$((ERRORS+APP_ERRORS))
elif [[ "$SCAN_ERRORS" -gt 0 ]]; then APP_STATUS='scan_failed'
elif [[ "$MANUAL" -gt 0 ]]; then APP_STATUS='manual_review_needed'
elif [[ "$APP_ATTEMPTS" -gt 0 ]]; then APP_STATUS='attempts_completed'
else APP_STATUS='no_updates_available'; fi

step 5 'Обновление macOS'
install_apple_gui() {
  local label="$1"
  # Only known update labels. Pass as argv, never interpolate in AppleScript source.
  case "$label" in macOS\ *|macOS\-*|OS\ X\ *|Safari*|XProtect*|Gatekeeper*|MRTConfigData*) ;; *) return 64;; esac
  [[ "$label" != *$'\n'* && "$label" != *$'\r'* ]] || return 64
  run /usr/bin/osascript \
    -e 'on run argv' \
    -e 'set updateLabel to item 1 of argv' \
    -e 'set cmd to "/usr/sbin/softwareupdate --install " & quoted form of updateLabel' \
    -e 'do shell script cmd with administrator privileges' \
    -e 'end run' "$label"
}
if [[ ${#APPLE_LABELS[@]} -gt 0 || -n "$BEST_LABEL" ]]; then
  apple_failed=0
  if [[ "$GUI" == 1 ]]; then
    ui_emit authorization 'macOS может запросить пароль администратора в системном диалоге.'
    for label in "${APPLE_LABELS[@]}"; do
      ui_emit installing "$label"
      if ! install_apple_gui "$label"; then apple_failed=1; break; fi
    done
    if [[ "$apple_failed" == 0 && -n "$BEST_LABEL" ]]; then
      ui_emit installing "$BEST_LABEL"
      if ! install_apple_gui "$BEST_LABEL"; then apple_failed=1; fi
    fi
  else
    SUDO_USED=1
    if ! /usr/bin/sudo -v; then OS_STATUS='authorization_failed'; ERRORS=$((ERRORS+1)); apple_failed=2
    else
      for label in "${APPLE_LABELS[@]}"; do
        if ! run /usr/bin/sudo /usr/sbin/softwareupdate --install "$label"; then apple_failed=1; fi
      done
      if [[ -n "$BEST_LABEL" ]]; then
        if ! run /usr/bin/sudo /usr/sbin/softwareupdate --install "$BEST_LABEL"; then apple_failed=1; fi
      fi
    fi
  fi
  if [[ "$apple_failed" == 1 ]]; then OS_STATUS='command_failed'; ERRORS=$((ERRORS+1))
  elif [[ "$apple_failed" == 0 ]]; then
    if [[ -n "$BEST_LABEL" ]]; then OS_STATUS='install_attempt_completed'
    else OS_STATUS='apple_updates_attempted'; fi
  fi
fi

OS_AFTER=$(/usr/bin/sw_vers -productVersion)
if [[ -n "$OS_TARGET" && "$OS_AFTER" != "$OS_TARGET" ]] && [[ "$OS_STATUS" == install_attempt_completed ]]; then
  OS_STATUS='restart_or_confirmation_required'; MANUAL=$((MANUAL+1))
fi
if [[ "$MODE" == full && -n "$OS_TARGET" && "$(branch_of "$OS_TARGET")" == "$(branch_of "$OS_BEFORE")" ]]; then
  warn 'При необходимости проверьте наличие major-обновлений в штатном разделе обновлений Apple.'
fi
if [[ "$OS_STATUS" == command_failed || "$OS_STATUS" == authorization_failed || "$OS_STATUS" == restart_or_confirmation_required ]]; then
  warn 'При необходимости завершите обновление в «Системные настройки → Основные → Обновление ПО».'
  if [[ "$MODE" == minor ]]; then warn 'Выбирайте только обновления текущей ветки; НЕ переходите на новую major-версию.'; fi
fi
hr
printf '%sИТОГ%s\n' "$BOLD" "$RESET"
printf '  macOS до проверки:   %s\n  macOS сейчас:        %s\n  Целевая версия:      %s\n  Режим:               %s\n  Статус ОС:           %s\n  Статус приложений:   %s\n  Ошибок:              %s\n' "$OS_BEFORE" "$OS_AFTER" "${OS_TARGET:-не предложена}" "$MODE" "$OS_STATUS" "$APP_STATUS" "$((ERRORS+SCAN_ERRORS))"
warn 'При необходимости перезагрузитесь вручную. Затем подключитесь к корпоративному VPN или офисной сети и повторите проверку.'
warn 'Устранение CVE подтверждается только повторной инвентаризацией Lansweeper.'
if [[ "$ERRORS" -gt 0 || "$SCAN_ERRORS" -gt 0 ]]; then DETAIL='some_commands_failed'; exit 1
elif [[ "$MANUAL" -gt 0 || "$OS_MANUAL" -gt 0 ]]; then DETAIL='manual_review_or_restart_required'; exit 4
else DETAIL='commands_completed'; exit 0; fi
