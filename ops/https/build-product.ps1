# Product GUI release with HTTPS camouflage carrier compiled in.
# Runtime default remains Legacy; UI can switch to HttpsOnly when endpoints exist.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File ops\https\build-product.ps1
#   powershell -ExecutionPolicy Bypass -File ops\https\build-product.ps1 -Android
param(
    [switch]$Android,
    [switch]$SkipTests,
    [string]$Nasm,
    [string]$LibClang,
    [string]$Ndk = $env:ANDROID_NDK_HOME
)

$ErrorActionPreference = 'Stop'
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..\..'))
. ./vendor/libp2p-websocket/build/env.ps1 -Android:$Android -Nasm $Nasm -LibClang $LibClang -Ndk $Ndk

Write-Host '== cargo check (gui pulls browser-tls) =='
cargo check --locked --features gui
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $SkipTests) {
    Write-Host '== https carrier unit tests =='
    cargo test --locked --features browser-tls --lib https_
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host '== Windows GUI release =='
cargo build --locked --release --features gui --bin ME55AGUI
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($Android) {
    Write-Host '== Android APK (gui pulls browser-tls; ARM64 + x86_64) =='
    cargo tauri android build --apk --ci --target aarch64 x86_64 --features gui
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    ./ops/https/check-android-runtime.ps1 -Apk 'gen/android/app/build/outputs/apk/universal/release/app-universal-release.apk' -Ndk $Ndk
}

Write-Host ''
Write-Host 'Product binary includes https-transport; default policy is still Legacy.'
Write-Host 'Live WSS endpoints remain EXTERNAL_ACCEPTANCE_PENDING until dual-origin publish.'
Write-Host "Windows: target\release\ME55AGUI.exe"
