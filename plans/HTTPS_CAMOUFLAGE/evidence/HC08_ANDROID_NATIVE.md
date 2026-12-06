# HC08 — Android native candidate validation

2026-10-29. **LOCAL_VERIFIED + NATIVE_PARTIAL**. This report covers the native Android application;
no browser or headless browser was launched. Evidence paths below are relative
to `target/https-camouflage-validation/HC08/finish-20261029/`.

**PRIVATE_LOCAL evidence boundary:** raw device XML/JSON UI trees, screenshots,
logcat, activity/service dumps and exit information stay only in local `target/`.
They may contain the existing profile's contact IDs or conversation content.
Do not include them in PUB, release source archives or distributable evidence.
Only this anonymized report, artifact/signature/ABI proofs, commands and hashes
are suitable for export. `android-native-evidence-index.json` classifies files.

## Environment and preservation boundary

- ADB serial `emulator-5554`; Android 14 / API 34; model `2203121C`;
  `ro.boot.qemu=1`. This is an emulator, not a physical Xiaomi phone.
- Advertised ABIs: x86_64, arm64-v8a, x86, armeabi-v7a, armeabi. The installed
  candidate uses `primaryCpuAbi=x86_64`, with no secondary ABI.
- Existing application: `network.me55.app`, version 0.1.0 / code 1000.
- Existing APK backup: `device-before.apk`; signature proof:
  `device-before-signature.txt`. Expected certificate SHA-256:
  `64cb683bc34d79f82ce59d60afbb9d01c06cafacec964e6c3478282a581b788e`.
- The existing profile remains `main`. No uninstall, data clear, root,
  certificate bypass, global device setting or signing-key mutation is used.
- The pre-update contact ID was read through the application's native profile
  screen. Its SHA-256 is recorded in `android-native-before.json`; native UI
  proof is in `android-before-code.xml`. This permits identity comparison
  without exporting the identity file or Keystore material.
- `adb shell run-as network.me55.app pwd` was actually attempted and rejected
  with `package not debuggable`. No bypass was attempted. Private DB/DEK file
  comparisons are not claimed from this release application.

## Verified build and update

The parent-owned `cargo tauri android build --apk --target aarch64 x86_64
--features gui,https-transport` completed with exit 0 (`android-release-1.exit`).
No second Cargo or Gradle build was started for this validation. The parent
stopped the completed build's Gradle daemon to close its inherited output pipe;
see `gradle-stop-after-build.log`.

The new APK is 40,884,209 bytes, SHA-256
`b830f00a90025aa3a42f1c481735ed7f00e17055381155fb02315412a30a1a71`.
`apksigner verify --verbose --print-certs` succeeded with one signer and APK v2
signature. Its certificate equals the installed certificate above. ZIP entries
and direct ELF header checks confirm ARM64 machine 183 and x86_64 machine 62,
both ELF64; see `android-candidate-libs.json` and `android-elf-proof.json`.
The packaged manifest keeps `usesCleartextTraffic=false`, `allowBackup=false`,
and `ME55Service exported=false`; no debuggable flag is present.

`adb install -r` succeeded (`android-install-1.log/.exit`). The package retains
its original first-install timestamp and ceDataInode 1381. The contact ID read
through the native application before and after installation is identical
(`android-identity-comparison.json`). Existing conversation content was still
visible; this is not a complete private-database comparison.

Artifacts, SHA256SUMS, certificate/ABI proof and launch/update instructions:
`PUB/HTTPS_CAMOUFLAGE_FINISH/F05-20261029/ANDROID/`.

## Native settings observations

Native UIAutomator dumps and Android screenshots were taken directly from the
installed application, without WebView debugging or browser automation.

- Initial effective policy: Ordinary connection, runtime Running, two relay
  reservations (`android-transport-legacy.xml/.png`).
- Selected HTTPS and pressed Save and reconnect in the native UI. After
  replacement: runtime Running, effective policy HTTPS, relay count zero,
  "Нет доступного HTTPS-адреса" and explicit no-automatic-fallback/queue copy
  (`android-https-degraded.xml/.png`). An intermediate capture correctly showed
  the effective policy not yet confirmed, rather than claiming connection.
- `am force-stop network.me55.app` followed by native launch preserved the HTTPS
  selection and effective HTTPS/degraded state; screenshot visually confirms
  the HTTPS radio selected (`android-https-persisted.xml/.png`).
- External `am start-foreground-service` was actually attempted and rejected:
  `Requires permission not exported from uid 10115`
  (`android-external-service-denied.txt`). No boundary bypass was attempted.

## Background budget and normal resume: PASS

HOME was requested at host time 2026-10-29 01:58:55 +03:00, with actual elapsed
time sampled every 30 seconds. `android-background-budget.ps1` records device
uptime, process ID and Service/foreground state through 630 seconds. The emulator
wall clock differs from the host clock; neither clock was changed. Device epoch
and uptime are captured separately so later Service logs are not compared to an
unrelated host wall clock. No duration or production timeout was shortened.

The actual Activity `wm_on_stop_called` event occurred at device epoch
1793187701.143. The Service logged "Background budget elapsed; releasing Service
lease" at 1793188301.153 and "Stopping Service (budget)" at 1793188301.157:
**600.010 seconds from onStop to lease release**, with normal scheduler precision.
The coarse pre-HOME device epoch is not used as the onStop timestamp.
FGS/Service were present at elapsed 572.021 seconds and absent at 602.104 and
632.193 seconds. The process remained PID 10414 throughout. See
`android-background-budget.json/.log/.exit`, `android-service-logcat.txt`,
`android-activity-events.txt` and service snapshots 19–21.

Normal `am start -W` then brought the same Activity to front (HOT). The same
process logged a new `Starting ME55 (Android)` worker for profile `main`, and the
UI returned to Running, effective HTTPS, zero relay, explicit degraded state.
This supports actual worker shutdown/reacquisition after the Service release;
the private runtime DTO was not queried while hidden. The contact ID still
matched. See `android-worker-after-resume.txt`, `android-resume-1.log`,
`android-resumed-https.xml/.png`, `android-code-resumed.xml`.

## F05-ANDROID-LIFECYCLE-01: explicit finish + fresh Activity fails

Reproduction after successful normal resume:
`adb -s emulator-5554 shell am start-activity -W -R 2 -n network.me55.app/.MainActivity`.
ADB's own help specifies that `-R` **finishes** the prior Activity before repeat;
this is not a configuration recreation via `Activity.recreate()`.

Observed: a new Activity was created/resumed in PID 10414 before the old Activity
was destroyed. Old `wm_on_destroy_called` occurred at epoch 1793188401.614;
the log reported FORTIFY `pthread_mutex_trylock called on a destroyed mutex` at
.739. Android exit-info recorded **EXIT_SELF / status 0** at .823. The launcher
became foreground; thus this finish/new-Activity scenario is **FAIL**, regardless
of the launch command's exit 0. No new fatal Rust panic was identified, and the
older crash-buffer entry from October 27 is not attributed to this candidate.
Evidence: `android-activity-recreate.log/.exit`, `android-recreation-events.txt`,
`android-recreation-diagnostics.txt`, `android-exit-info.txt` (PRIVATE_LOCAL).

Local locked-dependency source explains the process-exit path: Tauri 2.11.2
`Builder::run` supplies an empty event callback; runtime-wry 2.11.2 turns removal
of the last Rust window into an unprevented ExitRequested; Tao 0.35.2 Android
`EventLoop::run` then invokes `std::process::exit`. Wry's new Activity has a new
ID without saved state, so blindly preventing exit does not establish correct
window registration or event subscriptions. These dependency mechanisms are
unchanged by this transport package. **Native baseline comparison NOT_RUN**;
this is not claimed to be a newly introduced regression or an emulator-only bug.
No speculative lifecycle patch or dependency upgrade was applied. Track this
issue in F07 review and repeat affected native acceptance on the final candidate.

The system subsequently restarted the non-exported Service in PID 11053; this
is an observed Service restart, not proof that a Service-only worker had reached
Running. A normal explicit app launch recovered the UI, preserved the exact
contact ID and retained effective HTTPS/degraded state (`android-final-code.xml`,
`android-final-https.xml/.png`). The saved setting remains HTTPS. The visible UI
reset the background allowance as designed; its prior persisted remainder was
not directly measured on this native run.

## Native/host scope ledger

| Check | Result |
|---|---|
| Actual signed dual-ABI APK, update without data clear | PASS |
| Same contact ID after update, cold process start, budget/resume and final recovery | PASS |
| Native HTTPS selection, persistence and actual degraded status | PASS |
| Actual ten-minute background release and normal same-process resume | PASS |
| Explicit Activity finish + fresh Activity while process owner exists | FAIL, F05-ANDROID-LIFECYCLE-01 |
| Real configuration recreation (`Activity.recreate`) | NOT_RUN; no supported release ADB recreate entry; no global setting or instrumentation bypass |
| Cold non-exported Service start from external shell | Correctly denied; system sticky Service restart separately observed |
| Persisted remaining allowance across native process death; both onTimeout injections | NOT_RUN native; covered by 11/11 host ForegroundBudget tests |
| Private DB/DEK byte equality | NOT_RUN; release run-as denied; no secret export |
| Production-trusted positive Android WSS/application delivery | NOT_RUN; public ingress deployment/HC15 repeat remains |
| Physical ARM64 execution, Wi-Fi/mobile/VPN switching and battery | EXTERNAL_PENDING physical device/network scope |

## Candidate/source distinction

The native APK above predates a later narrow frontend finding fix: Windows
Failed startup displayed the raw `node_failed` code. Source now localizes known
runtime codes, preserves detailed platform errors, and exposes a direct settings
recovery action. Actual-source Node VM checks pass 18/18, revision/resume baseline
passes, and JS syntax passes (`ui-transport-2.*`, `ui-revision-resync-2.*`). This
UI-only follow-up is **not** claimed to be present in this APK; the final F09
build must include it. No native build was launched concurrently to hide that
distinction.

The Service is `exported=false`; an external ADB cold-Service start must not be
used to bypass that boundary. Physical Wi-Fi/mobile/VPN transitions, battery
measurement and ARM64 execution on a physical device remain external checks.
