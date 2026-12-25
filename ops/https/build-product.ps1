<#
Builds the product: the Windows GUI, and with -Android the ARM64 + x86_64 APK.

  pwsh -NoProfile -File ops\https\build-product.ps1 [-Android]            developer build
  pwsh -NoProfile -File ops\https\build-product.ps1 -Release -Android -Out DIR
                                                                           release build

-Release needs a clean commit and the tool versions from release/toolchain.json,
writes the commit into the binaries, removes local paths and collects the results
in -Out. Nothing is ever signed here: see release/SIGNING.md.
The runtime default stays Legacy; the UI can switch to HttpsOnly.
#>
param(
    [switch]$Android,
    [switch]$SkipWindows,
    [switch]$SkipTests,
    [switch]$Release,
    [string]$Out,
    [string]$Nasm,
    [string]$LibClang,
    [string]$Ndk = $env:ANDROID_NDK_HOME
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $root
if ($Release -and -not $Out) { throw '-Release needs -Out DIR.' }
if (-not $Ndk) { $Ndk = $env:NDK_HOME }
. ./vendor/libp2p-websocket/build/env.ps1 -Android:$Android -Nasm $Nasm -LibClang $LibClang -Ndk $Ndk
if ($Android) {
    $env:NDK_HOME = $env:ANDROID_NDK_HOME
    # Tauri overrides NDK_HOME with the last directory in the SDK and packs libc++ from there.
    $used = Get-ChildItem -LiteralPath (Join-Path $env:ANDROID_HOME 'ndk') -Directory -ErrorAction SilentlyContinue | Sort-Object FullName | Select-Object -Last 1
    if ($used -and $used.Name -ne (Split-Path $env:ANDROID_NDK_HOME -Leaf)) { throw "Tauri would build with NDK $($used.Name) instead of $env:ANDROID_NDK_HOME. Remove it from the SDK." }
}

function Invoke-Checked([string]$Title, [scriptblock]$Command) {
    Write-Host "== $Title =="
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$Title failed with code $LASTEXITCODE" }
}

$target = if ($env:CARGO_TARGET_DIR) { [IO.Path]::GetFullPath($env:CARGO_TARGET_DIR) } else { Join-Path $root 'target' }
$info = [ordered]@{}
if ($Release) {
    $env:CARGO_INCREMENTAL = '0'
    # Packages are signed later, on another machine if possible.
    if ($env:ME55_SIGN_APK) { throw 'Unset ME55_SIGN_APK: a release is built unsigned.' }
    $commit = (& git rev-parse HEAD).Trim()
    if (& git status --porcelain --untracked-files=no) { throw 'There are uncommitted changes: a release is built from a commit.' }
    Invoke-Checked 'version' { node release/version.cjs }

    # Tools
    $pins = Get-Content release/toolchain.json -Raw | ConvertFrom-Json
    $have = [ordered]@{
        rust = if ((& rustc --version) -match '^rustc (\S+)') { $Matches[1] }
        msvc = $env:VCToolsVersion
        nasm = if ((& nasm -v) -match 'version (\S+)') { $Matches[1] }
        cmake = if ((& cmake --version)[0] -match '(\d\S+)') { $Matches[1] }
        ninja = (& ninja --version)
    }
    if ($Android) {
        $have.tauriCli = if ((& cargo tauri --version) -match '(\d\S+)') { $Matches[1] }
        $have.ndk = if ((Get-Content (Join-Path $Ndk 'source.properties') -Raw) -match 'Pkg\.Revision\s*=\s*(\S+)') { $Matches[1] }
        $have.gradle = if ((Get-Content gen/android/gradle/wrapper/gradle-wrapper.properties -Raw) -match 'gradle-([\d.]+)-bin') { $Matches[1] }
        $java = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin/java' } else { 'java' }
        $have.jdkMajor = if ("$(& $java -version 2>&1)" -match 'version "(\d+)') { $Matches[1] }
    }
    foreach ($pin in $pins.exact.PSObject.Properties) {
        if ($have.Contains($pin.Name) -and $have[$pin.Name] -ne $pin.Value) { throw "$($pin.Name) is $($have[$pin.Name]), a release needs $($pin.Value)." }
    }
    foreach ($pin in $pins.recorded.PSObject.Properties) {
        if ($have[$pin.Name] -ne $pin.Value) { Write-Warning "$($pin.Name) is $($have[$pin.Name]), not $($pin.Value): the result may differ byte for byte." }
    }

    # Identity of the source instead of the time and place of the build.
    $env:ME55_SOURCE_ID = $commit
    $env:SOURCE_DATE_EPOCH = (& git show -s --format=%ct HEAD).Trim()
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
    $maps = [ordered]@{ $root = '/me55'; $cargoHome = '/cargo'; (& rustc --print sysroot).Trim() = '/rust'; $target = '/target' }
    if (@($maps.Keys) -match '\s') { throw 'Release builds need paths without spaces.' }
    $remap = @($maps.GetEnumerator() | ForEach-Object { "--remap-path-prefix=$($_.Key)=$($_.Value)" }) -join ' '
    # Per-target variables: RUSTFLAGS would discard the 16 KB alignment flags in .cargo/config.toml.
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = "$remap -Clink-arg=/Brepro"
    # cl.exe reads CL; both spellings of a path, because Ninja passes forward slashes.
    $pathmap = @($maps.GetEnumerator() | ForEach-Object { "/pathmap:$($_.Key)=$($_.Value)"; "/pathmap:$($_.Key.Replace('\', '/'))=$($_.Value)" })
    $env:CL = (@('/Brepro', '/experimental:deterministic') + $pathmap) -join ' '
    $prefix = @($maps.GetEnumerator() | ForEach-Object { "-ffile-prefix-map=$($_.Key.Replace('\', '/'))=$($_.Value)"; "-ffile-prefix-map=$($_.Key.Replace('\', '\\'))=$($_.Value)" }) -join ' '
    foreach ($triple in 'aarch64_linux_android', 'x86_64_linux_android') {
        Set-Item "env:CARGO_TARGET_$($triple.ToUpperInvariant())_RUSTFLAGS" $remap
        Set-Item "env:CFLAGS_$triple" $prefix
        Set-Item "env:CXXFLAGS_$triple" $prefix
    }
    $info = [ordered]@{ version = (Get-Content tauri.conf.json -Raw | ConvertFrom-Json).version; sourceId = $commit; sourceDate = [long]$env:SOURCE_DATE_EPOCH; tools = $have }
}

if (-not $SkipTests) {
    Invoke-Checked 'https carrier unit tests' { cargo test --locked --features browser-tls --lib https_ }
}
$results = [ordered]@{}
if (-not $SkipWindows) {
    Invoke-Checked 'Windows GUI and release tool' { cargo build --locked --release --features gui --bin ME55AGUI --bin me55-release }
    $results['ME55AGUI.exe'] = Join-Path $target 'release/ME55AGUI.exe'
    $results['me55-release.exe'] = Join-Path $target 'release/me55-release.exe'
}
if ($Android) {
    Invoke-Checked 'Android APK (ARM64 + x86_64)' { cargo tauri android build --apk --ci --target aarch64 x86_64 --features gui }
    $outputs = 'gen/android/app/build/outputs/apk/universal/release'
    $apk = if ($env:ME55_SIGN_APK) { "$outputs/app-universal-release.apk" } else { "$outputs/app-universal-release-unsigned.apk" }
    ./ops/https/check-android-runtime.ps1 -Apk $apk -Ndk $Ndk
    $results['ME55-unsigned.apk'] = Join-Path $root $apk
}

if ($Release) {
    $marker = "me55-source:$commit"
    New-Item -ItemType Directory -Force $Out | Out-Null
    foreach ($name in $results.Keys) { Copy-Item -LiteralPath $results[$name] -Destination (Join-Path $Out $name) -Force }
    $info | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $Out 'build-info.json') -Encoding utf8
    # Every program must name this commit and must not name this computer.
    Invoke-Checked 'source ID and local paths' { node release/compare.cjs inspect $Out $marker $root $cargoHome $target }
    $sums = Get-ChildItem -LiteralPath $Out -File | Where-Object Name -ne 'SHA256SUMS.txt' | Sort-Object Name | ForEach-Object {
        '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
    }
    ($sums -join "`n") + "`n" | Set-Content (Join-Path $Out 'SHA256SUMS.txt') -Encoding ascii -NoNewline
    Write-Host "UNSIGNED release build of $commit is in $Out"
} else {
    $results.GetEnumerator() | ForEach-Object { Write-Host "$($_.Key): $($_.Value)" }
}
