ME55 F05 Android candidate — 2026-10-29

File: ME55-0.1.0-f05-20261029-arm64-x86_64.apk
Package: network.me55.app
Version: 0.1.0 / 1000
ABIs: arm64-v8a and x86_64; minimum Android API 24, target API 36.
SHA-256: b830f00a90025aa3a42f1c481735ed7f00e17055381155fb02315412a30a1a71
Signer SHA-256: 64cb683bc34d79f82ce59d60afbb9d01c06cafacec964e6c3478282a581b788e

Built with gui,https-transport using the existing signing configuration.
The actual APK signature verified; both native libraries are included.
Release manifest: cleartext disabled, backup disabled, Service not exported.

Update the compatible existing installation without deleting its data:
  adb -s emulator-5554 install -r ME55-0.1.0-f05-20261029-arm64-x86_64.apk
  adb -s emulator-5554 shell am start -n network.me55.app/.MainActivity
Choose another explicit device serial when installing on a different device.
Do not uninstall or clear data to work around an incompatible signature.

Native settings: Profile -> Connection method -> HTTPS or Ordinary connection
-> Save and reconnect. Saved choice and actual runtime connection state are
displayed separately. HTTPS with no reachable trusted endpoint stays degraded;
it does not automatically select ordinary transport.

This is the F05 intermediate candidate. It predates the subsequent UI-only fix
that translates node_failed and related runtime codes to actionable text.
That fix is verified in Node VM and must be included in the final F09 rebuild.
Do not mistake this candidate for the final deployment release.

Native proof and limitations:
  plans/HTTPS_CAMOUFLAGE/evidence/HC08_ANDROID_NATIVE.md
  target/https-camouflage-validation/HC08/finish-20261029/
No production-trusted positive WSS exchange or physical-device/battery claim
is attached to this intermediate emulator validation.

Known native lifecycle limitation F05-ANDROID-LIFECYCLE-01: explicit Activity
finish followed immediately by a fresh Activity (`am start -W -R 2`) caused
Tauri to exit the process. Normal background timeout/resume and later explicit
launch recovered with the same profile and saved HTTPS policy. This scenario
is FAIL, not passed configuration recreation. Review and repeat it on the final
candidate; see the native report for source mechanism and exact evidence.
Raw device screenshots, UI trees and logcat are PRIVATE_LOCAL under target/;
they are intentionally excluded from this publication directory.
