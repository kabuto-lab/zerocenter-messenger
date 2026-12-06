# HC08 — shared Windows / Android transport runtime

2026-10-29. F05 LOCAL_VERIFIED / NATIVE_PARTIAL. Evidence directory:
`target/https-camouflage-validation/HC08/finish-20261029/`.

## Implemented boundaries

- `transport-settings.json` stores policy and separate bootstrap/relay/keeper
  endpoint lists, apart from identity, DEK and SQLite. Missing fields migrate to
  Legacy. Unknown/malformed values fail closed. Up to16 direct WSS443 origins and
  8 expected peers are admitted before startup; file reads/writes are bounded to
  64 KiB. Atomic replacement and role preservation are tested on Windows.
- CLI without `--transport` loads the saved policy. An explicit policy overrides
  the file without rewriting it or importing its grants. Explicit role lists win
  over saved lists; CLI-controlled transport settings are locked in the GUI.
- Windows GUI and Android use one process coordinator. Applying settings saves
  the desired configuration and requests replacement after the old worker drops.
  Failure stays Failed; settings and retry use a control plane outside node
  commands. The GUI separates saved selection from effective node policy/route.
  Corrupt settings open an explicit repair form with no preselected mode; no
  default node is started. Android retains profile `main` and Application context.
- Android coordinator creation now uses one `OnceLock::get_or_init`, preventing
  concurrent Activity/Service entries from calling Tauri's runtime setter twice.
- Strict WSS uses the OS resolver inside WsConfig, preserving DNS host/SNI/Host.
  Its5 s deadline includes permit wait; at most8 blocking OS lookups survive
  cancellation across node replacements, and each yields at most8 IP addresses.
  A blocking OS call itself cannot be forcibly cancelled; it retains its permit
  until completion and cannot initiate a late TCP dial. No public DNS fallback,
  application DNS cache, or Android resolv.conf access was introduced.
- Android Service persists its elapsed-time deadline and boot marker before
  acquiring the background lease. Cold/null starts get a bounded allowance;
  recreation/repeated intents restore only the remainder. Both onTimeout paths
  release the lease and persist exhaustion. UI visibility explicitly resets the
  budget. Corrupt state, clock/boot mismatch and persistence failure fail closed.
  No wake lock, alarm, FGS type or ping-driven budget extension was added.

## Executed checks so far

| Check | Result | Evidence |
|---|---|---|
| Settings with HTTPS feature off | 5/5 PASS | settings-feature-off-1.log/.exit |
| Settings/failed replacement/control and explicit CLI policy | 6+1 PASS | settings-1.log, transport-cli-1.log and .log.exit |
| Runtime owner | 11/11 PASS | runtime-owner-1.log and .log.exit |
| OS DNS bound/cancel/recreation/re-resolution + actual localhost TCP | 6/6 PASS | dns-unit-1.log and .log.exit |
| Actual TLS1.3 SNI/ALPN/HTTP Host after OS DNS | 1/1 PASS | dns-sni-1.log and .log.exit |
| TLS/HTTP/TCP typed failures and existing security regressions | 3+8 PASS | transport-errors-1.log, transport-security-1.log and .log.exit |
| Actual WSS circuits and Legacy↔strict socket/owner replacement after DNS change | 3+2 PASS | circuit-1.log, policy-switch-1.log and .log.exit |
| Android Service compilation and foreground policy host tests | 11/11 JUnit PASS, no skipped tests | android-budget-unit-2.log/.exit/.xml |
| Actual frontend source in Node VM: settings/status/races/recovery | 18/18 PASS after native error-copy repair | ui-transport-2.log/.exit |
| Existing frontend revision/resume/draft regression | PASS | ui-revision-resync-1.log/.exit |
| Desktop GUI and all binaries with gui,https-transport | cargo check PASS, exit0 | gui-check-1.log/.exit |
| Actual Windows release, gui,https-transport | PASS, exit0, 12m23s | windows-release-1.log/.exit; windows-artifacts.json |
| Actual Android cfg(mobile), gui,https-transport, ARM64+x86_64 universal APK | PASS, exit0 | android-release-1.log/.exit; native package verification follows |
| Windows native launch, saved strict policy, close/relaunch | PASS for startup/status/persistence scope | windows-accessibility.txt, windows-accessibility-restart.txt; windows-profile-before-restart.json / after-restart.json |
| Crypto/protocol/storage/identity/profile source preservation | 48/48 byte-identical to initial dirty-tree snapshot | invariant-source-comparison.json |

The first Gradle host test compiled Kotlin but could not fetch the already
declared JUnit dependency in offline mode. The second invocation downloaded it
and passed. No dependency, signing or Gradle configuration was changed. The
host task graph contained no Rust build tasks; this is not APK build evidence.

## Device/build scope

ADB now reports `emulator-5554` online, Android14/API34, qemu=1, x86_64 with ARM
translation. It is an emulator, not a physical phone. The installed version is
0.1.0/code1000. Its APK signature was checked using apksigner and matches the
existing ME55 Throwaway certificate SHA256
`64cb683bc34d79f82ce59d60afbb9d01c06cafacec964e6c3478282a581b788e`.
No uninstall, app-data clearing or new signing key was performed.

Windows candidates are in `PUB/HTTPS_CAMOUFLAGE_FINISH/F05-20261029/PC/`.
ME55AGUI.exe SHA256 is
`9b84f863fb420212cc0eb1729292404336162007e232a3c51ca9fd678d29a54d`.
The actual EXE was launched twice with the newly created explicit test profile
`hc08-native-20261029`. Native accessibility observed the application document
and `HTTPS: соединение недоступно`; this reflects the running strict/degraded
status, not a claim that an ingress connected. Identity and settings file hashes
were identical before/after restart. Both test processes exited using Alt+F4.

Windows screenshot capture failed twice (`FrameArrived timed out` and
`window capture timed out`). Accessibility reads succeeded, but mouse input
failed with `coordinate input geometry is unavailable`; Tab did not move focus
into the document. Therefore native visual layout and interactive settings-save
acceptance remain NOT_RUN in this desktop-control environment. The source/Node
VM settings tests above passed; they do not substitute for native interaction.
An actual positive ingress run of this GUI remains for live acceptance.
An additional ordinary visible-window launch ruled out the initial hidden launch
as the sole capture cause: capture still returned `window capture timed out`;
accessibility again read the strict/degraded state (`windows-accessibility-visible.txt`).
That test process was closed with Alt+F4 as well. No browser was involved.

A native corrupt-settings test changed only the owned synthetic profile's
nonsecret settings to an invalid enum. The GUI stayed available with retry and
Failed state (`windows-accessibility-corrupt.txt`). The original settings were
restored, and identity/settings hashes stayed equal to the pre-test snapshot
(`windows-profile-after-corrupt-test.json`). This exposed a presentation issue:
the build rendered raw `node_failed` instead of a localized explanation. A narrow
frontend repair passed18 actual-source VM cases and the revision/resume test;
the intermediate APK/EXE predate that repair. The only production source delta
since their manifest is `dist/app.js` (`post-build-source-changes.json`).
Final F09 candidates must include it and repeat affected native acceptance.

The actual Android build produced a universal APK. After Cargo exited, its one
Gradle daemon retained the redirected output pipe; `gradlew.bat --stop` cleanly
stopped that daemon and the build shell returned exit0. No build error was masked.
Android signature and both `arm64-v8a`/`x86_64` libraries were verified, and
`adb install -r` succeeded without clearing app data. The candidate is
`PUB/HTTPS_CAMOUFLAGE_FINISH/F05-20261029/ANDROID/ME55-0.1.0-f05-20261029-arm64-x86_64.apk`, SHA256
`b830f00a90025aa3a42f1c481735ed7f00e17055381155fb02315412a30a1a71`.
The existing PeerId stayed equal. Native UI selected HTTPS and showed the actual
strict/degraded state with zero relays and no HTTPS address; cold process restart
preserved that selection. The real background check observed600.010s from
Activity stop to Service lease release. Service/FGS were present at572s and
absent at602s/632s, with the same process alive. Ordinary resume restarted the
node with the same PeerId and strict/degraded status. See HC08_ANDROID_NATIVE.md
for native timestamps and evidence scope.

HC08-L01 remains a native lifecycle finding: `am start -W -R2` finishes an
Activity and creates a fresh one, then the old window's destruction drives the
locked Tauri runtime's default `EXIT_SELF(0)` path. The Service subsequently
restarts in a new process and ordinary UI launch recovers the same profile and
strict setting. This is FAIL for that explicit finish/relaunch scenario, not a
successful configuration recreation. Real configuration recreation, cold-Service
remaining-budget injection and both Android timeout callbacks are NOT_RUN native;
host policy tests cover their budget decisions only. The finding is carried to
F07 review; no speculative prevent-exit patch or framework upgrade was applied.
Raw existing-device XML/screenshots/logs stay PRIVATE_LOCAL under target and must
not enter the distributable release/source/evidence archive.
No browsers or headless browser tests were launched. Node VM checks are not a
claim of native rendering or physical Wi-Fi/mobile/VPN/battery acceptance.
