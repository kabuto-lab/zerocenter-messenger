<#
Prepares the current PowerShell session to build with `--features browser-tls`
(BoringSSL). Dot-source it, then call cargo as usual:

  . vendor/libp2p-websocket/build/env.ps1                 # Windows MSVC
  . vendor/libp2p-websocket/build/env.ps1 -Android        # + Android (NDK r27)

Nothing is installed or downloaded. Required: Visual Studio C++ tools, CMake and
Ninja (both come with them), NASM, libclang (LLVM or `pip install libclang`), git,
rustfmt of the toolchain in use (`rustup component add rustfmt`).
Pass -Nasm / -LibClang when they are not found automatically.
#>
param(
    [switch]$Android,
    [switch]$CompilerOnly, # just the Visual Studio environment, for builds without browser-tls
    [string]$Nasm,
    [string]$LibClang,
    [string]$Ndk = $env:ANDROID_NDK_HOME
)
$ErrorActionPreference = 'Stop'
if (-not (Get-Command link.exe -ErrorAction SilentlyContinue | Where-Object Source -like '*\VC\*')) {
    $vcvars = Get-ChildItem -Path "$env:ProgramFiles/Microsoft Visual Studio/*/*/VC/Auxiliary/Build/vcvars64.bat", "${env:ProgramFiles(x86)}/Microsoft Visual Studio/*/*/VC/Auxiliary/Build/vcvars64.bat" -ErrorAction SilentlyContinue | Sort-Object {
        # Newest compiler wins: its libraries link objects of older ones, not vice versa.
        $tools = Get-ChildItem -LiteralPath (Join-Path $_.Directory.Parent.Parent.FullName 'Tools/MSVC') -Directory -ErrorAction SilentlyContinue
        ($tools | ForEach-Object { [version]$_.Name } | Measure-Object -Maximum).Maximum
    } -Descending | Select-Object -First 1
    if (-not $vcvars) { throw 'vcvars64.bat not found: install the Visual Studio C++ tools.' }
    & cmd /c "`"$($vcvars.FullName)`" >nul 2>&1 && set" | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process') }
    }
}
if ($CompilerOnly) { return }
if ($Nasm) { $env:PATH = "$([IO.Path]::GetFullPath($Nasm));$env:PATH" }
if ($LibClang) { $env:LIBCLANG_PATH = [IO.Path]::GetFullPath($LibClang) }
if (-not $env:LIBCLANG_PATH) {
    $found = "$env:ProgramFiles/LLVM/bin", $env:VCINSTALLDIR | Where-Object { $_ } | ForEach-Object { Get-ChildItem -LiteralPath $_ -Filter libclang.dll -Recurse -ErrorAction SilentlyContinue } | Where-Object FullName -notmatch 'ARM64|x86\\' | Select-Object -First 1
    if ($found) { $env:LIBCLANG_PATH = $found.DirectoryName }
}
if (-not $env:LIBCLANG_PATH) { throw 'libclang.dll not found: pass -LibClang <directory>.' }
foreach ($tool in 'nasm', 'ninja', 'cmake', 'git') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool not found in PATH (NASM can be given as -Nasm <directory>)." }
}
# Without rustfmt bindgen only warns and writes the bindings in one line. boring-sys
# looks for "ERR_LIB_SSL:" there, does not find it and assumes `_bindgen_ty_1`. For
# ARM64 that is right by chance; for x86_64 Android the build ends with
# "unresolved import `_bindgen_ty_1`". rustup installs no rustfmt with the minimal
# profile, and its rustfmt.exe exists even then, so it has to be run.
$rustfmt = if ($env:RUSTFMT) { $env:RUSTFMT } else { 'rustfmt' }
$works = $false
if (Get-Command $rustfmt -ErrorAction SilentlyContinue) {
    & $rustfmt --version 2>$null | Out-Null
    $works = $LASTEXITCODE -eq 0
}
if (-not $works) { throw 'rustfmt does not run, and without it the BoringSSL bindings come out broken. Install it: rustup component add rustfmt' }
$env:CMAKE_GENERATOR = 'Ninja'
if ($Android) {
    if (-not $Ndk -or -not (Test-Path -LiteralPath $Ndk)) { throw 'Android NDK not found: pass -Ndk or set ANDROID_NDK_HOME.' }
    $env:ANDROID_NDK_HOME = [IO.Path]::GetFullPath($Ndk)
    $llvm = Join-Path $env:ANDROID_NDK_HOME 'toolchains/llvm/prebuilt/windows-x86_64'
    $headers = (Get-ChildItem -LiteralPath (Join-Path $llvm 'lib/clang') -Directory | Select-Object -First 1).FullName.Replace('\', '/') + '/include'
    foreach ($target in @{ rust = 'aarch64-linux-android'; clang = 'aarch64-linux-android24' }, @{ rust = 'x86_64-linux-android'; clang = 'x86_64-linux-android24' }) {
        $name = $target.rust.Replace('-', '_')
        Set-Item "env:CARGO_TARGET_$($name.ToUpperInvariant())_LINKER" (Join-Path $llvm "bin/$($target.clang)-clang.cmd")
        Set-Item "env:CC_$name" (Join-Path $llvm "bin/$($target.clang)-clang.cmd")
        Set-Item "env:CXX_$name" (Join-Path $llvm "bin/$($target.clang)-clang++.cmd")
        Set-Item "env:AR_$name" (Join-Path $llvm 'bin/llvm-ar.exe')
        Set-Item "env:CMAKE_TOOLCHAIN_FILE_$name" (Join-Path $PSScriptRoot 'android-ndk.cmake')
        # BoringSSL also uses C++17 optional/variant and STL algorithms. c++abi
        # alone leaves unresolved symbols in the cdylib and it fails at dlopen.
        # Tauri bundles this NDK runtime beside the application library per ABI.
        Set-Item "env:BORING_BSSL_RUST_CPPLIB_$name" 'c++_shared'
        # A libclang from a full LLVM brings its own stdint.h. Next to the NDK's one the
        # shared include guard hides Android's types, so only the NDK headers are used.
        Set-Item "env:BINDGEN_EXTRA_CLANG_ARGS_$name" "-nobuiltininc -isystem $headers"
    }
}
