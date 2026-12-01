#!/bin/bash
# ISEC — managed install and launch. Run only from a trusted management agent.
# No user-supplied commands, no curl|bash, no Gatekeeper exceptions.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C LANG=C
APP='/Applications/ISEC Security Update Center.app'
BUNDLE_ID='tech.itrf.isec.updatecenter'
CONFIG_DIR='/Library/Application Support/ISEC'
WORK=''
STAGED=''
die() { printf 'ISEC_BOOTSTRAP_ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf 'ISEC_BOOTSTRAP: %s\n' "$*"; }
cleanup() {
  [[ -z "$WORK" ]] || /bin/rm -rf -- "$WORK"
  [[ -z "$STAGED" ]] || /bin/rm -rf -- "$STAGED"
}
trap cleanup EXIT
[[ "$(/usr/bin/uname -s)" == Darwin ]] || die 'macOS required'
[[ "$EUID" == 0 ]] || die 'Run via the authorized management agent as root'
MODE="${1:-}"
CONSOLE_UID=$(/usr/bin/stat -f '%u' /dev/console)
CONSOLE_USER=$(/usr/bin/stat -f '%Su' /dev/console)
[[ "$CONSOLE_UID" =~ ^[0-9]+$ && "$CONSOLE_UID" -ge 501 ]] || die 'No eligible logged-in GUI user'
[[ "$CONSOLE_USER" =~ ^[A-Za-z0-9._-]+$ && "$CONSOLE_USER" != loginwindow ]] || die 'Invalid console user'
[[ "$(/usr/bin/id -u "$CONSOLE_USER")" == "$CONSOLE_UID" ]] || die 'Console identity mismatch'
/bin/launchctl print "gui/$CONSOLE_UID" >/dev/null 2>&1 || die 'GUI session unavailable'
if [[ "$MODE" == --probe ]]; then
  [[ "$#" == 1 ]] || die 'Unexpected probe arguments'
  log "management_agent=root; console_user=$CONSOLE_USER; uid=$CONSOLE_UID"
  /bin/launchctl asuser "$CONSOLE_UID" /usr/bin/sudo -n -u "$CONSOLE_USER" -- /usr/bin/open -a Calculator
  log 'probe_open_requested'
  exit 0
fi
[[ "$MODE" == --deploy && "$#" == 6 ]] || die 'Usage: --deploy EXPECTED_USER HTTPS_ZIP SHA256 TEAM_ID VERSION'
EXPECTED_USER="$2"; URL="$3"; SHA="$4"; TEAM="$5"; VERSION="$6"
[[ "$EXPECTED_USER" == "$CONSOLE_USER" ]] || die 'The intended employee is not the active console user'
[[ "$URL" =~ ^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]+)?/[A-Za-z0-9._~/%-]+\.zip$ ]] || die 'Invalid fixed HTTPS ZIP URL'
[[ "$SHA" =~ ^[a-f0-9]{64}$ ]] || die 'Invalid pinned SHA-256'
[[ "$TEAM" =~ ^[A-Z0-9]{10}$ ]] || die 'Invalid Developer ID Team ID'
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'Invalid allowed version'
verify_app() {
  local p="$1" id version
  [[ -d "$p" && ! -L "$p" && -f "$p/Contents/Info.plist" ]] || return 1
  id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$p/Contents/Info.plist") || return 1
  version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$p/Contents/Info.plist") || return 1
  [[ "$id" == "$BUNDLE_ID" && "$version" == "$VERSION" ]] || return 1
  /usr/bin/codesign --verify --deep --strict -R "anchor apple generic and identifier \"$BUNDLE_ID\" and certificate leaf[subject.OU] = \"$TEAM\"" "$p" || return 1
  /usr/sbin/spctl --assess --type execute "$p" || return 1
}
verify_config() {
  local p="$1" value=''
  [[ -f "$p" && ! -L "$p" ]] || return 1
  IFS= read -r value < "$p" || [[ -n "$value" ]] || return 1
  [[ "$value" =~ ^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]+)?/[A-Za-z0-9._~/%-]+$ ]]
}
# Global managed configuration is authoritative. Never overwrite an existing one.
ensure_config() {
  local source="$1" target="$CONFIG_DIR/webhook.conf"
  [[ ! -L "$CONFIG_DIR" ]] || die 'Managed configuration directory is a symbolic link'
  local file_mode dir_mode
  if [[ -e "$CONFIG_DIR" ]]; then
    [[ -d "$CONFIG_DIR" && "$(/usr/bin/stat -f '%u' "$CONFIG_DIR")" == 0 ]] || die 'Existing configuration directory is not root-owned'
    dir_mode=$(/usr/bin/stat -f '%Lp' "$CONFIG_DIR")
    (( (8#$dir_mode & 022) == 0 )) || die 'Configuration directory is writable by other users'
  fi
  if [[ -e "$target" || -L "$target" ]]; then
    verify_config "$target" || die 'Existing webhook configuration invalid'
    [[ "$(/usr/bin/stat -f '%u' "$target")" == 0 ]] || die 'Existing webhook configuration is not root-owned'
    file_mode=$(/usr/bin/stat -f '%Lp' "$target")
    (( (8#$file_mode & 022) == 0 )) || die 'Managed configuration is writable by other users'
    return 0
  fi
  verify_config "$source" || die 'Approved ZIP does not contain a valid webhook configuration'
  /usr/bin/install -d -o root -g wheel -m 755 "$CONFIG_DIR"
  /usr/bin/install -o root -g wheel -m 644 "$source" "$target"
}
# Existing approved app is reused; download only to install app or repair missing config.
NEED_APP=1
if [[ -e "$APP" || -L "$APP" ]]; then
  verify_app "$APP" || die 'Installed app is unapproved or not the authorized version; no replacement performed'
  NEED_APP=0
fi
if [[ "$NEED_APP" == 0 && ( -e "$CONFIG_DIR/webhook.conf" || -L "$CONFIG_DIR/webhook.conf" ) ]]; then
  ensure_config /nonexistent
  log 'already_installed'
else
  WORK=$(/usr/bin/mktemp -d /private/tmp/isec-bootstrap.XXXXXX)
  # URL, SHA and signing team are set only in a preapproved management task.
  /usr/bin/curl --fail --silent --show-error --proto '=https' --connect-timeout 10 --max-time 180 --output "$WORK/release.zip" "$URL" || die 'Download failed'
  ACTUAL=$(/usr/bin/shasum -a 256 "$WORK/release.zip" | /usr/bin/awk '{print $1}')
  [[ "$ACTUAL" == "$SHA" ]] || die 'Archive SHA-256 mismatch'
  /usr/bin/ditto -x -k "$WORK/release.zip" "$WORK/extracted" || die 'Could not extract approved ZIP'
  CANDIDATE="$WORK/extracted/ISEC Security Update Center.app"
  verify_app "$CANDIDATE" || die 'Release signature, version or Gatekeeper assessment failed'
  ensure_config "$WORK/extracted/ISEC-webhook.conf"
  if [[ "$NEED_APP" == 1 ]]; then
    # Stage in /Applications to make the final rename on the same filesystem.
    STAGED=$(/usr/bin/mktemp -d /Applications/.isec-stage.XXXXXX)
    /usr/bin/ditto "$CANDIDATE" "$STAGED/ISEC Security Update Center.app"
    verify_app "$STAGED/ISEC Security Update Center.app" || die 'Staged copy verification failed'
    [[ ! -e "$APP" && ! -L "$APP" ]] || die 'App appeared during installation; retry safely'
    /bin/mv -n "$STAGED/ISEC Security Update Center.app" "$APP"
    [[ ! -e "$STAGED/ISEC Security Update Center.app" ]] || die 'Concurrent installation detected; retry safely'
    verify_app "$APP" || die 'Final signature verification failed'
    log 'installed'
  else
    log 'already_installed_config_restored'
  fi
fi
# Recheck console owner immediately before opening the app.
[[ "$(/usr/bin/stat -f '%u' /dev/console)" == "$CONSOLE_UID" ]] || die 'Console user changed'
/bin/launchctl asuser "$CONSOLE_UID" /usr/bin/sudo -n -u "$CONSOLE_USER" -- /usr/bin/open -a "$APP" || die 'Unable to request GUI launch'
log 'launch_requested'
