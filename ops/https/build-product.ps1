# Product GUI release with HTTPS camouflage carrier compiled in.
# Runtime default remains Legacy; UI can switch to HttpsOnly when endpoints exist.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File ops\https\build-product.ps1
#   powershell -ExecutionPolicy Bypass -File ops\https\build-product.ps1 -Android
param(
    [switch]$Android,
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..\..'))

Write-Host '== cargo check (gui pulls https-transport) =='
cargo check --features gui
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $SkipTests) {
    Write-Host '== https carrier unit tests =='
    cargo test --features https-transport --lib https_
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host '== Windows GUI release =='
cargo build --release --features gui --bin ME55AGUI
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($Android) {
    Write-Host '== Android APK (gui + https-transport) =='
    npx tauri android build --apk -- --features gui
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host ''
Write-Host 'Product binary includes https-transport; default policy is still Legacy.'
Write-Host 'Live WSS endpoints remain EXTERNAL_ACCEPTANCE_PENDING until dual-origin publish.'
Write-Host "Windows: target\release\ME55AGUI.exe"
