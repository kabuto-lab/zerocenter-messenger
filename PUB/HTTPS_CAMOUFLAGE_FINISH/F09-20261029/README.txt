ME55 HTTPS camouflage — F09 candidates, 2026-10-29

NOT a stable release. Live dual-origin publication is BLOCKED (see
plans/HTTPS_CAMOUFLAGE/evidence/HC13_ROLLOUT.md): primary VPS me55 account
compromise + only one public hostname.

Windows (gui,https-transport), built this tree after F06 compile fix:
  PC\ME55AGUI.exe
  PC\ME55.exe
  PC\me55-tools.exe
Hashes: PC\SHA256SUMS.txt

Default missing transport-settings.json → Legacy. Strict:
  ME55AGUI.exe --profile YOUR_PROFILE --transport https-only
Without published https_endpoints, HTTPS shows degraded (no silent raw fallback).

Android APK:
  ANDROID\ME55-0.1.0-f09-20261029-arm64-x86_64.apk
  SHA256 edc56d8ff0fa159963315024bb49211babda063670dc876db27235edf55a236d
Linux cross-build from this Windows host: NOT shipped (no x86_64-linux-gnu-gcc).

Do not deploy WSS on 45.9.40.37 until the me55 compromise is cleaned.
