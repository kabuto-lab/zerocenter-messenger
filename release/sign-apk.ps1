<#
Signs a finished UNSIGNED APK. The owner runs it, on their own machine.

  One key:
    release\sign-apk.ps1 -Apk ME55-unsigned.apk -Out ME55-1.0.0.apk -KeyStore KEYS\me55.jks -Alias me55 -ExpectSigner HEX

  After a rotation (Android 9+ gets the new key, Android 8.0-8.1 stays on the old one):
    ... -KeyStore KEYS\new.jks -Alias me55 -OldKeyStore KEYS\old.jks -OldAlias OLD -Lineage KEYS\me55.lineage -ExpectSigner HEX

apksigner asks for the passwords itself. They never belong on a command line; for an
unattended run name environment variables with -PassEnv and -OldPassEnv.
#>
param(
    [Parameter(Mandatory)][string]$Apk,
    [Parameter(Mandatory)][string]$Out,
    [Parameter(Mandatory)][string]$KeyStore,
    [Parameter(Mandatory)][string]$Alias,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectSigner, # certificate SHA-256 of the current key
    [string]$OldKeyStore,
    [string]$OldAlias,
    [string]$Lineage,
    [string]$PassEnv,
    [string]$OldPassEnv,
    [string]$BuildTools
)
$ErrorActionPreference = 'Stop'
$rotated = [bool]$OldKeyStore
if ($rotated -and -not ($OldAlias -and $Lineage)) { throw 'A rotated key needs -OldKeyStore, -OldAlias and -Lineage together.' }
if (Test-Path -LiteralPath $Out) { throw "$Out already exists." }
if (-not $BuildTools) {
    $BuildTools = Get-ChildItem (Join-Path $env:ANDROID_HOME 'build-tools') -Directory | Sort-Object { [version]($_.Name -replace '-.*') } -Descending | Select-Object -First 1 -ExpandProperty FullName
}
$suffix = if ($IsWindows) { '.bat', '.exe' } else { '', '' }
$apksigner = Join-Path $BuildTools "apksigner$($suffix[0])"; $zipalign = Join-Path $BuildTools "zipalign$($suffix[1])"

& $apksigner verify $Apk *> $null
if ($LASTEXITCODE -eq 0) { throw 'This APK is already signed.' }
& $zipalign -c -P 16 4 $Apk | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The APK is not aligned; signing would not repair that.' }

function Get-Signer([string]$Store, [string]$Name, [string]$Variable) {
    @('--ks', $Store, '--ks-key-alias', $Name) + $(if ($Variable) { @('--ks-pass', "env:$Variable") })
}
$options = @('sign', '--v1-signing-enabled', 'false', '--v2-signing-enabled', 'true', '--v3-signing-enabled', 'true', '--v4-signing-enabled', 'false')
if ($rotated) {
    # Without 28 apksigner would show the new key only to Android 13 and later.
    $options += @('--lineage', $Lineage, '--rotation-min-sdk-version', '28') + (Get-Signer $OldKeyStore $OldAlias $OldPassEnv) + '--next-signer'
}
$options += (Get-Signer $KeyStore $Alias $PassEnv) + @('--in', $Apk, '--out', $Out)
& $apksigner @options
if ($LASTEXITCODE -ne 0) { throw 'apksigner failed.' }

try {
    function Get-Certificate([int]$Sdk) {
        $text = & $apksigner verify --print-certs --min-sdk-version $Sdk --max-sdk-version $Sdk $Out
        if ($LASTEXITCODE -ne 0) { throw "The signature is not valid on API $Sdk." }
        @($text | ForEach-Object { if ($_ -match 'certificate SHA-256 digest: ([0-9a-f]{64})') { $Matches[1] } } | Select-Object -Unique)
    }
    $modern = Get-Certificate 28; $oldest = Get-Certificate 26
    if ("$modern" -ne $ExpectSigner) { throw "Signed by $modern, expected $ExpectSigner." }
    if ($rotated -eq ("$oldest" -eq "$modern")) { throw "Unexpected certificate on Android 8: $oldest" }
    & node (Join-Path $PSScriptRoot 'compare.cjs') $Apk $Out
    if ($LASTEXITCODE -ne 0) { throw 'Signing changed the contents.' }
} catch {
    Remove-Item -LiteralPath $Out
    throw
}
Write-Host "Android 9 and later: $modern"
Write-Host "Android 8.0 to 8.1:  $oldest"
Write-Host "For me55-release describe: $(@(@($oldest) + $modern | Select-Object -Unique | ForEach-Object { "--android-signer $_" }) -join ' ')"
