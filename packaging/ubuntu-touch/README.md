# ME55 on Ubuntu Touch (native tap-to-launch app)

A click package that puts an **ME55 icon in the Lomiri app grid**; tapping it
opens the existing chat UI (`dist/index.html`) in a WebView backed by the
Rust node. Tauri does not target Ubuntu Touch, so instead of Tauri IPC the
node exposes its command surface over a localhost WebSocket (the `webbridge`
feature, `src/webbridge.rs`) and a small JS shim (`www/me55-bridge.js`)
reimplements the slice of `window.__TAURI__` the frontend uses.

```
WebView (Morph)  ──file://──►  dist/index.html + me55-bridge.js
      │  ws://127.0.0.1:8787 (invoke / listen)
      ▼
ME55 --webbridge 8787  ──libp2p/relay──►  peers
```

## Contents

| File | Role |
|------|------|
| `manifest.json` | click manifest (framework `ubuntu-sdk-20.04`, arch `arm64`) |
| `me55.apparmor` | `unconfined` (native binary needs raw sockets for libp2p) |
| `me55.desktop`  | app-grid entry; `Exec=./run.sh` |
| `run.sh`        | starts the node, waits for the ws port, launches `webapp-container` |
| `www/me55-bridge.js` | Tauri-API shim over the WebSocket |
| `me55.png`      | app icon |

## Build

1. Cross-compile the node for the device (glibc 2.31, works on UT 20.04/24.04),
   **with the `webbridge` feature**:

   ```sh
   cargo zigbuild --release --target aarch64-unknown-linux-gnu.2.31 --features webbridge
   ```

2. Stage the click tree (on the device or any arm64-aware host with `click`):

   ```sh
   mkdir -p stage/www
   cp target/aarch64-unknown-linux-gnu/release/ME55 stage/ME55
   cp packaging/ubuntu-touch/{run.sh,me55.png,manifest.json,me55.apparmor,me55.desktop} stage/
   cp packaging/ubuntu-touch/www/me55-bridge.js stage/www/
   # patched frontend: dist/index.html with the shim <script> added right
   # after the qrcode.js include:
   sed 's#<script src="qrcode.js"></script>#&\n    <script src="me55-bridge.js"></script>#' \
       dist/index.html > stage/www/index.html
   cp dist/qrcode.js stage/www/qrcode.js
   ```

3. Build + install:

   ```sh
   click build stage
   sudo click install --user=phablet --allow-unauthenticated me55.kabuto_0.1.0_arm64.click
   ```

The ME55 icon then appears in the app grid. `run.sh` reuses the `ut2` profile
under `~/.local/share/ME55/ut2` (identity + file-backed DEK).

## Gotchas (learned the hard way)

- The click install dir (`/opt/click.ubuntu.com/...`) is **read-only** — all
  runtime writes (logs) must go to `$HOME/.cache/me55`, never `$APPDIR`.
- `pkcon` is absent on device; use `click install --allow-unauthenticated`
  (a locally-built click is unsigned → `debsig` would otherwise reject it).
- Launching from adb: `setsid lomiri-app-launch me55.kabuto_me55_0.1.0 \
  </dev/null >/dev/null 2>&1 &` — a bare `&` gets SIGHUP'd when the adb shell
  exits and the app never starts. A failed unit blocks relaunch until
  `XDG_RUNTIME_DIR=/run/user/32011 systemctl --user reset-failed`.
- `file://` → `ws://127.0.0.1` is **not** blocked by the WebView CSP.
