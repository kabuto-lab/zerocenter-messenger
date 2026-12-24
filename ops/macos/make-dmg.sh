#!/usr/bin/env bash
# make-dmg.sh <app> <file.dmg>: disk image with the app, a link to Applications
# and, for an unsigned app, the first-launch text. Writes <file.dmg>.sha256 too.
set -euo pipefail
app=$1 dmg=$2
here=$(cd "$(dirname "$0")" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

ditto "$app" "$stage/$(basename "$app")"
ln -s /Applications "$stage/Applications"
signature=$(codesign -dv "$app" 2>&1 || true)
if ! grep -q '^TeamIdentifier=[A-Z0-9]\{10\}$' <<<"$signature"; then
  cp "$here/FIRST-LAUNCH.txt" "$stage/Прочитайте перед запуском.txt"
fi

rm -f "$dmg"
# hdiutil sometimes answers "Resource busy" on CI machines.
for attempt in 1 2 3; do
  if hdiutil create -volname "ME55 Messenger" -srcfolder "$stage" -fs HFS+ -format UDZO -ov "$dmg"; then break; fi
  [ $attempt -lt 3 ] || exit 1
  sleep 5
done
hdiutil verify "$dmg"
(cd "$(dirname "$dmg")" && shasum -a 256 "$(basename "$dmg")" | tee "$(basename "$dmg").sha256")
