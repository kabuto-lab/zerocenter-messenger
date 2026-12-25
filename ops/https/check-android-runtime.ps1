# Verify the Android loader can resolve all strong native imports using the
# packaged libraries and public NDK stubs at the declared minimum API level.
# No device data, signing material or third-party Python packages are needed.
param(
    [Parameter(Mandatory=$true)][string]$Apk,
    [string]$Ndk = $env:ANDROID_NDK_HOME,
    [int]$MinApi = 24,
    # The Java part needs more than the native one: jackson-databind in Tauri uses
    # classes of Android 8, and on Android 7 the application crashes at start.
    [int]$MinSdk = 26,
    [string]$Aapt2,
    [string]$ReportJson
)
$ErrorActionPreference = 'Stop'
if (-not $Ndk) { throw 'Pass -Ndk or set ANDROID_NDK_HOME.' }
$llvm = Join-Path $Ndk 'toolchains/llvm/prebuilt/windows-x86_64'
$readelf = Join-Path $llvm 'bin/llvm-readelf.exe'
if (-not (Test-Path -LiteralPath $readelf)) { throw "NDK readelf not found: $readelf" }
$script:elfCache = @{}
function Read-Elf([string]$Path) {
    if ($script:elfCache.ContainsKey($Path)) { return $script:elfCache[$Path] }
    $exports = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $imports = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $symbols = & $readelf --dyn-syms --wide $Path
    if ($LASTEXITCODE -ne 0) { throw "Cannot read ELF symbols: $Path" }
    foreach ($line in $symbols) {
        if ($line -match '^\s*\d+:\s+\S+\s+\S+\s+\S+\s+(GLOBAL|WEAK|UNIQUE)\s+\S+\s+(\S+)\s+([^\s@]+)') {
            $binding=$Matches[1]; $section=$Matches[2]; $name=$Matches[3]
            if ($section -eq 'UND') {
                if ($binding -ne 'WEAK') { [void]$imports.Add($name) }
            } else { [void]$exports.Add($name) }
        }
    }
    $dynamic = & $readelf --dynamic $Path
    if ($LASTEXITCODE -ne 0) { throw "Cannot read ELF dependencies: $Path" }
    $needed = @($dynamic | ForEach-Object { if ($_ -match 'Shared library: \[([^\]]+)\]') { $Matches[1] } })
    $segments = & $readelf --program-headers --wide $Path
    if ($LASTEXITCODE -ne 0) { throw "Cannot read ELF segments: $Path" }
    $loadAlignments = @($segments | ForEach-Object { if ($_ -match '^\s*LOAD\s+.*\s+0x([a-fA-F0-9]+)\s*$') { [Convert]::ToInt64($Matches[1],16) } })
    $result = [pscustomobject]@{ exports=$exports; imports=$imports; needed=$needed; loadAlignments=$loadAlignments }
    $script:elfCache[$Path]=$result
    return $result
}
$apkFile = (Resolve-Path -LiteralPath $Apk).Path
if (-not $Aapt2) {
    if (-not $env:ANDROID_HOME) { throw 'Pass -Aapt2 or set ANDROID_HOME.' }
    $Aapt2 = Get-ChildItem (Join-Path $env:ANDROID_HOME 'build-tools') -Directory | Sort-Object { [version]($_.Name -replace '-.*') } -Descending |
        Select-Object -First 1 | ForEach-Object { Join-Path $_.FullName 'aapt2.exe' }
}
$badging = & $Aapt2 dump badging $apkFile
if ($LASTEXITCODE -ne 0) { throw 'aapt2 cannot read the APK.' }
$declared = if ("$badging" -match "minSdkVersion:'(\d+)'") { [int]$Matches[1] } else { 1 }
if ($declared -lt $MinSdk) { throw "The APK installs on API $declared, where it cannot start; it must declare $MinSdk." }
Write-Host "PASS minSdk $declared"
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('me55-apk-runtime-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($scratch)
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($apkFile)
$bundled = @{}
try {
    foreach ($entry in $zip.Entries) {
        if ($entry.FullName -match '^lib/(arm64-v8a|x86_64)/([A-Za-z0-9_+.-]+\.so)$') {
            $abi=$Matches[1]; $name=$Matches[2]
            if (-not $bundled.ContainsKey($abi)) { $bundled[$abi]=@{} }
            $dir=Join-Path $scratch $abi; [void][IO.Directory]::CreateDirectory($dir)
            $path=Join-Path $dir $name
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$path)
            $bundled[$abi][$name]=$path
        }
    }
} finally { $zip.Dispose() }
$reports = @()
foreach ($abi in 'arm64-v8a','x86_64') {
    if (-not $bundled.ContainsKey($abi) -or -not $bundled[$abi].ContainsKey('libME55_messenger.so')) { throw "Missing ME55 library for $abi" }
    $triple = if ($abi -eq 'arm64-v8a') { 'aarch64-linux-android' } else { 'x86_64-linux-android' }
    $systemDir=Join-Path $llvm "sysroot/usr/lib/$triple/$MinApi"
    foreach ($libraryName in @($bundled[$abi].Keys | Sort-Object)) {
        $queue=[Collections.Generic.Queue[string]]::new(); $queue.Enqueue($libraryName)
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $available=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $required=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $missingLibraries=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        while ($queue.Count) {
            $name=$queue.Dequeue()
            if (-not $seen.Add($name)) { continue }
            $path = if ($bundled[$abi].ContainsKey($name)) { $bundled[$abi][$name] } else { Join-Path $systemDir $name }
            if (-not (Test-Path -LiteralPath $path)) { [void]$missingLibraries.Add($name); continue }
            $elf=Read-Elf $path
            foreach ($symbol in $elf.exports) { [void]$available.Add($symbol) }
            foreach ($symbol in $elf.imports) { [void]$required.Add($symbol) }
            foreach ($dep in $elf.needed) {
                if ($dep -notmatch '^[A-Za-z0-9_+.-]+\.so$') { throw "Invalid native dependency name: $dep" }
                $queue.Enqueue($dep)
            }
        }
        $unresolved=@($required | Where-Object { -not $available.Contains($_) } | Sort-Object)
        $ownElf=Read-Elf $bundled[$abi][$libraryName]
        $aligned=($ownElf.loadAlignments.Count -gt 0 -and @($ownElf.loadAlignments | Where-Object { $_ -lt 16384 }).Count -eq 0)
        $report=[pscustomobject]@{ abi=$abi; library=$libraryName; dependencies=@($seen | Sort-Object); missingLibraries=@($missingLibraries | Sort-Object); unresolvedStrongSymbols=$unresolved; loadAlignments=$ownElf.loadAlignments; pass=($unresolved.Count -eq 0 -and $missingLibraries.Count -eq 0 -and $aligned) }
        $reports += $report
        if ($report.pass) { Write-Host "PASS $abi/$libraryName : native dependency closure" }
        else { Write-Host "FAIL $abi/$libraryName : missing libraries=$($missingLibraries -join ','); unresolved=$($unresolved -join ','); 16KB alignment=$aligned" }
    }
}
$result=[ordered]@{ apk=$apkFile; minimumApi=$MinApi; scratch=$scratch; libraries=$reports; pass=(@($reports | Where-Object { -not $_.pass }).Count -eq 0) }
if ($ReportJson) { $result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $ReportJson -Encoding utf8 }
if (-not $result.pass) { throw 'APK contains unresolved native imports; it cannot be released.' }
