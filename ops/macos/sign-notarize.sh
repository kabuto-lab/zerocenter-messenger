#!/usr/bin/env bash
# Developer ID signature and notarization. The owner runs this, see README.md.
#   sign-notarize.sh <unsigned.dmg> <signed.dmg>
# SIGN_IDENTITY   "Developer ID Application: Name (TEAMID)"
# and one of the two for Apple's notary service:
#   NOTARY_PROFILE                                    saved with `notarytool store-credentials`
#   NOTARY_KEY_PATH, NOTARY_KEY_ID, NOTARY_ISSUER     App Store Connect API key (CI)
set -euo pipefail
: "${SIGN_IDENTITY:?}"
unsigned=$1 signed=$2
here=$(cd "$(dirname "$0")" && pwd)
if [ -n "${NOTARY_PROFILE:-}" ]; then
  notary=(--keychain-profile "$NOTARY_PROFILE")
else
  notary=(--key "${NOTARY_KEY_PATH:?}" --key-id "${NOTARY_KEY_ID:?}" --issuer "${NOTARY_ISSUER:?}")
fi

work=$(mktemp -d)
trap 'hdiutil detach "$work/mount" -quiet 2>/dev/null || true; rm -rf "$work"' EXIT
hdiutil attach "$unsigned" -nobrowse -readonly -mountpoint "$work/mount" -quiet
app="$work/ME55 Messenger.app"
ditto "$work/mount/ME55 Messenger.app" "$app"

submit() { # notarytool exits with 0 for a rejected file as well.
  xcrun notarytool submit "$1" "${notary[@]}" --wait --output-format json | tee "$work/answer.json"
  [ "$(plutil -extract status raw -o - "$work/answer.json")" = Accepted ] || { echo "Apple did not accept $1" >&2; exit 1; }
}

codesign --force --options runtime --timestamp --entitlements "$here/entitlements.plist" --sign "$SIGN_IDENTITY" "$app"
codesign --verify --strict --verbose=2 "$app"
ditto -c -k --keepParent "$app" "$work/app.zip"
submit "$work/app.zip"
xcrun stapler staple "$app"

"$here/make-dmg.sh" "$app" "$signed"
codesign --force --timestamp --sign "$SIGN_IDENTITY" "$signed"
submit "$signed"
xcrun stapler staple "$signed"
spctl --assess --type execute --verbose=2 "$app"
spctl --assess --type open --context context:primary-signature --verbose=2 "$signed"
# Signature and ticket changed the file after make-dmg.sh.
(cd "$(dirname "$signed")" && shasum -a 256 "$(basename "$signed")" | tee "$(basename "$signed").sha256")
