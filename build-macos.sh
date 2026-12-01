#!/bin/bash
# Build a universal macOS 13+ application using the native Apple toolchain.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"
if [[ "$(uname -s)" != Darwin ]]; then
  echo 'Сборка SwiftUI требует macOS и Apple SDK.' >&2; exit 64
fi
if ! xcode-select -p >/dev/null 2>&1 || ! xcrun --find swiftc >/dev/null 2>&1; then
  echo 'Установите Xcode или Command Line Tools: xcode-select --install' >&2
  exit 64
fi
APP="$ROOT/dist/ISEC Security Update Center.app"
BIN="$APP/Contents/MacOS"
RES="$APP/Contents/Resources"
ZIP="$ROOT/dist/ISEC-Security-Update-Center-0.1.0.zip"
BUILD="$ROOT/.build"
SDK="$(xcrun --sdk macosx --show-sdk-path)"
SWIFTC="$(xcrun --find swiftc)"
ARCHES=(arm64 x86_64)
if [[ "${1:-}" == '--native' ]]; then ARCHES=("$(uname -m)"); fi
mkdir -p "$BUILD" "$BIN" "$RES"
cp Resources/Info.plist "$APP/Contents/Info.plist"
cp Resources/macos-security-update.sh "$RES/"
cp Resources/AppIcon.icns "$RES/"
chmod 755 "$RES/macos-security-update.sh"
binaries=()
for arch in "${ARCHES[@]}"; do
  out="$BUILD/ISECUpdateCenter-$arch"
  echo "Сборка ${arch}…"
  "$SWIFTC" -swift-version 5 -parse-as-library -O \
    -sdk "$SDK" -target "$arch-apple-macos13.0" \
    -framework SwiftUI -framework AppKit -framework Combine \
    Sources/ISECApp.swift Sources/UpdateModel.swift Sources/Dashboard.swift -o "$out"
  binaries+=("$out")
done
if [[ ${#binaries[@]} -eq 1 ]]; then cp "${binaries[0]}" "$BIN/ISECUpdateCenter"
else /usr/bin/lipo -create "${binaries[@]}" -output "$BIN/ISECUpdateCenter"; fi
chmod 755 "$BIN/ISECUpdateCenter"
/usr/bin/plutil -lint "$APP/Contents/Info.plist"
# Local pilot only unless a corporate Developer ID Application identity is configured.
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  /usr/bin/codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$APP"
else
  /usr/bin/codesign --force --sign - "$APP"
  echo 'Внимание: ad-hoc подпись подходит для локального пилота, не для массовой рассылки.'
fi
/usr/bin/codesign --verify --strict --verbose=2 "$APP"
/usr/bin/lipo -info "$BIN/ISECUpdateCenter"
rm -f "$ZIP"
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"
if [[ -n "${NOTARY_PROFILE:-}" ]]; then
  if [[ -z "${SIGN_IDENTITY:-}" ]]; then
    echo 'Для нотариализации требуется Developer ID Application.' >&2; exit 64
  fi
  xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$APP"
  xcrun stapler validate "$APP"
  /usr/bin/codesign --verify --strict --verbose=2 "$APP"
  rm -f "$ZIP"
  /usr/bin/ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"
fi
echo
echo "Готово: $APP"
echo "Архив: $ZIP"
/usr/bin/shasum -a 256 "$ZIP"
echo "Демо: open -n \"$APP\" --args --demo"
