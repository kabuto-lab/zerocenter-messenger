# Tests sign-apk.ps1 with keys made here and deleted at the end. Never uses real keys.
#   pwsh -NoProfile -File release\test-sign-apk.ps1 -Apk UNSIGNED.apk
param([Parameter(Mandatory)][string]$Apk)
$ErrorActionPreference = 'Stop'
$work = Join-Path ([IO.Path]::GetTempPath()) "me55-sign-test-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory $work | Out-Null
$sign = Join-Path $PSScriptRoot 'sign-apk.ps1'
$java = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin' } else { Split-Path (Get-Command java).Source }
$buildTools = Get-ChildItem (Join-Path $env:ANDROID_HOME 'build-tools') -Directory | Sort-Object { [version]($_.Name -replace '-.*') } -Descending | Select-Object -First 1 -ExpandProperty FullName
$apksigner = Join-Path $buildTools "apksigner$(if ($IsWindows) { '.bat' })"
$env:ME55_TEST_PASS = [guid]::NewGuid().ToString('N')
function New-Key([string]$Name) {
    $store = Join-Path $work "$Name.p12"
    & (Join-Path $java 'keytool') -genkeypair -keystore $store -storetype PKCS12 -alias $Name -keyalg RSA -keysize 2048 -validity 30 -storepass:env ME55_TEST_PASS -dname "CN=ME55 TEST $Name" 2>&1 | Out-Null
    $text = & (Join-Path $java 'keytool') -list -v -keystore $store -alias $Name -storepass:env ME55_TEST_PASS
    if ("$text" -notmatch 'SHA256: ([0-9A-F:]{95})') { throw 'keytool failed' }
    @{ store = $store; name = $Name; hash = $Matches[1].Replace(':', '').ToLowerInvariant() }
}
function Assert-Refused([string]$What, [string]$Reason, [hashtable]$Arguments) {
    try { & $sign @Arguments | Out-Null } catch {
        if ("$_" -notmatch $Reason) { throw "${What}: refused for another reason: $_" }
        if ($What -ne 'does not overwrite' -and (Test-Path $Arguments.Out)) { throw "${What}: left a file behind" }
        Write-Host "PASS  $What"; return
    }
    throw "${What}: was accepted"
}
try {
    $old = New-Key 'old'; $new = New-Key 'new'
    $one = @{ Apk = $Apk; Out = "$work\one.apk"; KeyStore = $old.store; Alias = 'old'; PassEnv = 'ME55_TEST_PASS'; ExpectSigner = $old.hash }
    & $sign @one | Out-Null; Write-Host 'PASS  one key'
    Assert-Refused 'does not overwrite' 'already exists' $one
    $signed = $one.Clone(); $signed.Apk = "$work\one.apk"; $signed.Out = "$work\x.apk"
    Assert-Refused 'signed input' 'already signed' $signed
    $wrong = $one.Clone(); $wrong.Out = "$work\x.apk"; $wrong.ExpectSigner = $new.hash
    Assert-Refused 'wrong key' 'expected' $wrong

    $lineage = "$work\test.lineage"
    & $apksigner rotate --out $lineage --old-signer --ks $old.store --ks-key-alias old --ks-pass env:ME55_TEST_PASS --new-signer --ks $new.store --ks-key-alias new --ks-pass env:ME55_TEST_PASS
    if ($LASTEXITCODE -ne 0) { throw 'rotate failed' }
    $two = @{ Apk = $Apk; Out = "$work\two.apk"; KeyStore = $new.store; Alias = 'new'; PassEnv = 'ME55_TEST_PASS'; OldKeyStore = $old.store; OldAlias = 'old'; OldPassEnv = 'ME55_TEST_PASS'; Lineage = $lineage; ExpectSigner = $new.hash }
    $report = & $sign @two 6>&1 | Out-String
    if ($report -notmatch "9 and later: $($new.hash)" -or $report -notmatch "8.0 to 8.1:  $($old.hash)") { throw "rotation: $report" }
    Write-Host 'PASS  rotated key: new on Android 9+, old on Android 8.0-8.1'
    & node (Join-Path $PSScriptRoot 'compare.cjs') "$work\one.apk" "$work\two.apk"
    if ($LASTEXITCODE -ne 0) { throw 'two signatures changed the contents' }
    Write-Host 'PASS  the contents do not depend on the key'
    $half = $two.Clone(); $half.Out = "$work\x.apk"; $half.Remove('Lineage')
    Assert-Refused 'rotation without lineage' 'together' $half
} finally {
    Remove-Item Env:ME55_TEST_PASS
    Remove-Item -LiteralPath $work -Recurse -Force
}
