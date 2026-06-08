# ME55 Android — release APK signing

This explains how the signed-APK build pipeline works and, most importantly, how
**you** create the real release keystore. The repo deliberately contains **no
keystore and no password** — only the wiring that reads them at build time.

## How the pipeline reads signing material

`gen/android/app/build.gradle.kts` reads four values from a **gitignored** file
`gen/android/keystore.properties`:

```properties
storeFile=ABSOLUTE/OR/RELATIVE/path/to/your-release.jks
storePassword=...
keyAlias=...
keyPassword=...
```

Behaviour is **graceful**:

- If `keystore.properties` exists **and** its `storeFile` points at a real file,
  a `signingConfigs.release` is created and applied to `buildTypes.release`, so
  `cargo tauri android build --apk` produces a **signed** release APK.
- If the file is missing (or points at a missing keystore), no signingConfig is
  created and the release build proceeds **unsigned** instead of failing. This
  keeps debug builds and CI working on machines without the keystore.

`keystore.properties`, `*.jks`, and `*.keystore` are gitignored at the repo root
and inside `gen/android/.gitignore`. Never commit any of them.

## Create your REAL release keystore (you do this, once)

`keytool` ships with the JDK (e.g. Android Studio's JBR:
`C:\Program Files\AndroidStudio\jbr\bin\keytool.exe`). Run, choosing your own
strong passwords and a path **outside the repo**:

```powershell
& "C:\Program Files\AndroidStudio\jbr\bin\keytool.exe" `
  -genkeypair -v `
  -keystore "PATH\OUTSIDE\REPO\me55-release.jks" `
  -alias me55 `
  -keyalg RSA -keysize 4096 -validity 10000 `
  -storepass "YOUR_STRONG_STORE_PASSWORD" `
  -keypass  "YOUR_STRONG_KEY_PASSWORD" `
  -dname "CN=Your Name, O=ME55, C=XX"
```

Notes:
- `-keysize 4096` and a long validity (10000 days) are recommended for an app
  signing key. Use a strong, unique password for both store and key.
- Then create `gen/android/keystore.properties` (gitignored) pointing at it:
  ```properties
  storeFile=PATH/OUTSIDE/REPO/me55-release.jks
  storePassword=YOUR_STRONG_STORE_PASSWORD
  keyAlias=me55
  keyPassword=YOUR_STRONG_KEY_PASSWORD
  ```
  In `.properties` files use forward slashes or escaped backslashes for Windows
  paths (e.g. `storeFile=E:/keys/me55-release.jks`).

## Key continuity — your decision, not the tooling's

The signing key **is** your app's identity for updates:

- **Google Play / any store:** every update to the same app must be signed by the
  same key (or enrolled in Play App Signing). If you lose this key and are not on
  Play App Signing, you can no longer publish updates under the same listing —
  you'd have to ship a new app. **Back the keystore up securely** (e.g. encrypted
  offline copy) and record the passwords in a password manager.
- **Sideloaded APKs (no store):** Android refuses to *update-install* over an app
  signed by a different key (signature mismatch); users must uninstall first,
  losing local data. So key continuity matters here too.

Because this identity/continuity choice has real consequences, it is **yours** to
make. The repo only provides the plumbing.

## Build command

```powershell
$env:Path="$env:USERPROFILE\.cargo\bin;$env:Path"
$env:ANDROID_NDK_HOME="C:\Users\a\AppData\Local\Android\Sdk\ndk\27.2.12479018"
$env:ANDROID_HOME="C:\Users\a\AppData\Local\Android\Sdk"
$env:JAVA_HOME="C:\Program Files\AndroidStudio\jbr"
cargo tauri android build --apk --target aarch64 --features gui
```

`cargo tauri android build` builds in **release** mode by default (there is no
`--release` flag in tauri-cli 2.11; use `--debug` to opt out). With LTO enabled
this is a heavy build — keep an eye on free disk on the build drive; if a build
fails with `LNK1318` / "os error 112" / disk-full, delete
`target\debug\incremental` and `target\<triple>\incremental` and retry.

Output APK:
`gen/android/app/build/outputs/apk/<flavor>/release/app-<...>-release.apk`
(also reported on the final line of the tauri build output).

## Verify the signature

```powershell
& "C:\Users\a\AppData\Local\Android\Sdk\build-tools\37.0.0\apksigner.bat" `
  verify --print-certs "PATH\TO\app-release.apk"
```

A signed APK prints its signer certificate(s); an unsigned one errors with
"DOES NOT VERIFY".
