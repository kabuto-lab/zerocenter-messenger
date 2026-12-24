#!/usr/bin/env bash
# Checks a built bundle: check-app.sh <app> "<archs>" <minimum macOS>
set -euo pipefail
app=$1 archs=$2 minimum=$3
binary="$app/Contents/MacOS/ME55AGUI"
fail() { echo "BAD BUNDLE: $*" >&2; exit 1; }

codesign --verify --strict "$app"
[ "$(ls "$app/Contents/MacOS")" = ME55AGUI ] || fail "unexpected executables"
for key in NSMicrophoneUsageDescription NSLocalNetworkUsageDescription; do
  [ -n "$(plutil -extract $key raw -o - "$app/Contents/Info.plist")" ] || fail "no $key"
done
if grep -q FILLED-BY-BUILD "$app/Contents/Info.plist"; then fail "Info.plist template is not filled in"; fi

[ "$(lipo -archs "$binary" | tr ' ' '\n' | sort)" = "$(echo "$archs" | tr ' ' '\n' | sort)" ] || fail "architectures: $(lipo -archs "$binary")"
for arch in $archs; do
  found=$(otool -arch "$arch" -l "$binary" | awk '$1 == "minos" { print $2; exit }')
  [ "$found" = "$minimum" ] || fail "$arch needs macOS $found, Info.plist says $minimum"
  # Anything outside the system would be missing on another Mac (Homebrew, for example).
  foreign=$(otool -arch "$arch" -L "$binary" | awk 'NR > 1 { print $1 }' | grep -Ev '^(/usr/lib/|/System/Library/)' || true)
  [ -z "$foreign" ] || fail "$arch links to $foreign"
done
echo "bundle is consistent: $archs, macOS $minimum+"
