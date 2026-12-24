#!/usr/bin/env bash
# Starts the app from a .dmg twice on a temporary profile: smoke.sh <file.dmg>
# Proves: it starts on this Mac, opens a window, keeps the profile in Application
# Support and its key in the Keychain, and opens the same profile again.
# Does not prove: anything seen or heard by a person. No server is contacted.
set -euo pipefail
dmg=$1
work=$(mktemp -d)
profile=claude-r7-smoke-$$
data="$HOME/Library/Application Support/ME55/$profile"
pid=
cleanup() {
  [ -z "$pid" ] || kill "$pid" 2>/dev/null || true
  hdiutil detach "$work/mount" -quiet 2>/dev/null || true
  security delete-generic-password -s ME55-messenger -a "$profile" >/dev/null 2>&1 || true
  rm -rf "$data" "$work"
}
trap cleanup EXIT
fail() { echo "SMOKE FAILED: $*" >&2; tail -50 "$work"/*.log >&2 || true; exit 1; }
[ ! -e "$data" ] || { echo "profile $profile already exists" >&2; exit 1; }

hdiutil attach "$dmg" -nobrowse -readonly -mountpoint "$work/mount" -quiet
ditto "$work/mount/ME55 Messenger.app" "$work/ME55 Messenger.app"

cat > "$work/window.swift" <<'SWIFT'
import CoreGraphics
let pid = Int(CommandLine.arguments[1])!
let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
let sizes = list.filter { $0[kCGWindowOwnerPID as String] as? Int == pid }
    .compactMap { $0[kCGWindowBounds as String] as? [String: Double] }
print(sizes.contains { ($0["Width"] ?? 0) >= 800 && ($0["Height"] ?? 0) >= 600 } ? "yes" : "no")
SWIFT
swiftc -o "$work/window" "$work/window.swift"

launch() { # launch <log>; leaves the process running in $pid
  RUST_LOG=info NO_COLOR=1 "$work/ME55 Messenger.app/Contents/MacOS/ME55AGUI" \
    --profile "$profile" --no-default-bootstrap --no-mdns >"$1" 2>&1 &
  pid=$!
  for _ in $(seq 60); do
    kill -0 "$pid" 2>/dev/null || { pid=; fail "the app exited"; }
    if grep -q 'P2P node running' "$1" && [ "$("$work/window" "$pid")" = yes ]; then return; fi
    sleep 1
  done
  fail "no running node with a window after 60 seconds"
}
quit() { kill "$pid"; wait "$pid" 2>/dev/null || true; pid=; }
peer() { sed -n 's/.*P2P node running\. Peer ID: \([A-Za-z0-9]*\).*/\1/p' "$1" | head -1; }

launch "$work/first.log"
[ -f "$data/identity.json" ] && [ -f "$data/messages.db" ] || fail "no profile in Application Support"
security find-generic-password -s ME55-messenger -a "$profile" >/dev/null || fail "no key in the Keychain"
grep -q 'Generated new DEK and stored in OS keyring' "$work/first.log" || fail "first start did not create the key"
quit
launch "$work/second.log"
grep -q 'Loaded DEK from OS keyring' "$work/second.log" || fail "second start did not load the key"
[ -n "$(peer "$work/first.log")" ] && [ "$(peer "$work/first.log")" = "$(peer "$work/second.log")" ] || fail "identity changed"
quit
echo "smoke passed on $(uname -m), macOS $(sw_vers -productVersion)"
