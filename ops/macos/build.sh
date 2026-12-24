#!/usr/bin/env bash
# Builds "ME55 Messenger.app" and an unsigned .dmg. Run on a Mac, any folder:
#   ops/macos/build.sh [universal|arm64|x86_64]     (default: universal)
#
# Not `cargo tauri build`: it needs `default-run` in Cargo.toml, which would change
# plain `cargo run` everywhere, and it puts the command-line tools into the bundle.
#
# "Unsigned" means without a Developer ID. The bundle still gets an ad hoc
# signature: Apple Silicon refuses to run code that has none.
set -euo pipefail
cd "$(dirname "$0")/../.."

case "${1:-universal}" in
  universal) archs="arm64 x86_64" ;;
  arm64 | x86_64) archs=$1 ;;
  *) echo "usage: $0 [universal|arm64|x86_64]" >&2; exit 2 ;;
esac
kind=${1:-universal}
target_dir=${CARGO_TARGET_DIR:-target}
out=$target_dir/macos/$kind
config() { plutil -extract "$2" raw -o - "$1"; }
version=$(config tauri.conf.json version)
identifier=$(config tauri.conf.json identifier)
minimum=$(config tauri.macos.conf.json bundle.macOS.minimumSystemVersion)

# C code (BoringSSL, SQLite) follows this variable. The Rust binary gets the same
# value from tauri.macos.conf.json through tauri-build.
export MACOSX_DEPLOYMENT_TARGET=$minimum

binaries=()
for arch in $archs; do
  triple=${arch/arm64/aarch64}-apple-darwin
  cargo build --locked --release --features gui --bin ME55AGUI --target "$triple"
  binaries+=("$target_dir/$triple/release/ME55AGUI")
done

rm -rf "$out"
app="$out/ME55 Messenger.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
lipo -create "${binaries[@]}" -output "$app/Contents/MacOS/ME55AGUI"

plist="$app/Contents/Info.plist"
cp ops/macos/Info.plist "$plist"
plutil -replace CFBundleIdentifier -string "$identifier" "$plist"
plutil -replace CFBundleShortVersionString -string "$version" "$plist"
plutil -replace CFBundleVersion -string "$version" "$plist"
plutil -replace LSMinimumSystemVersion -string "$minimum" "$plist"
plutil -lint "$plist"

iconset=$out/ME55.iconset
mkdir "$iconset"
for size in 16 32 128 256 512; do
  sips -z $size $size icons/icon.png --out "$iconset/icon_${size}x${size}.png" >/dev/null
  half=$((size / 2))
  if [ $half -ge 16 ] && [ $half -ne 64 ]; then
    cp "$iconset/icon_${size}x${size}.png" "$iconset/icon_${half}x${half}@2x.png"
  fi
done
sips -z 64 64 icons/icon.png --out "$iconset/icon_32x32@2x.png" >/dev/null
iconutil -c icns "$iconset" -o "$app/Contents/Resources/ME55.icns"
rm -rf "$iconset"

codesign --force --sign - "$app"
ops/macos/check-app.sh "$app" "$archs" "$minimum"
ops/macos/make-dmg.sh "$app" "$out/ME55-$version-macos-$kind-unsigned.dmg"
