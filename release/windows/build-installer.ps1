<#
Windows installer around a finished ME55AGUI.exe (signed with Authenticode first,
if there is a certificate). Downloads nothing.

  pwsh -NoProfile -File release\windows\build-installer.ps1 -App DIR\ME55AGUI.exe -OutDir DIR -WebView2 MicrosoftEdgeWebview2Setup.exe

-WebView2 is Microsoft's small bootstrapper for computers without WebView2. Without
it the installer is built all the same and does not offer to install WebView2.
#>
param(
    [Parameter(Mandatory)][string]$App,
    [Parameter(Mandatory)][string]$OutDir,
    [string]$WebView2,
    [string]$Crt,
    [string]$MakeNsis
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if ((& node (Join-Path $root 'release/version.cjs')) -notmatch '^((\d+)\.(\d+)\.(\d+)\S*) \(versionCode (\d+)\)$') { throw 'Versions do not agree: node release/version.cjs' }
$version = $Matches[1]; $code = $Matches[5]
$numeric = "$($Matches[2]).$($Matches[3]).$($Matches[4]).$([int]$code % 100)"

if (-not $MakeNsis) {
    $MakeNsis = @((Get-Command makensis -ErrorAction SilentlyContinue).Source, "$env:LOCALAPPDATA\tauri\NSIS\makensis.exe", "${env:ProgramFiles(x86)}\NSIS\makensis.exe") |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    if (-not $MakeNsis) { throw 'makensis not found: install NSIS 3 or pass -MakeNsis.' }
}
if (-not $Crt) {
    $Crt = Get-ChildItem "$env:ProgramFiles\Microsoft Visual Studio\*\*\VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT" -Directory -ErrorAction SilentlyContinue |
        Sort-Object { [version]$_.Parent.Parent.Name } -Descending | Select-Object -First 1 -ExpandProperty FullName
    if (-not $Crt) { throw 'Visual C++ runtime not found: pass -Crt.' }
}
$foreign = @('msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll' | ForEach-Object { Join-Path $Crt $_ })
if ($WebView2) { $foreign += (Resolve-Path -LiteralPath $WebView2).Path }
foreach ($file in $foreign) {
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "Not signed by Microsoft: $file" }
}
New-Item -ItemType Directory -Force $OutDir | Out-Null
$out = Join-Path (Resolve-Path $OutDir).Path "ME55-Setup-$version.exe"
$defines = @("/DAPP=$((Resolve-Path -LiteralPath $App).Path)", "/DCRT=$Crt", "/DICON=$root\icons\icon.ico", "/DOUT=$out", "/DVERSION=$version", "/DNUMERIC=$numeric", "/DCODE=$code")
if ($WebView2) { $defines += "/DWV2=$($foreign[-1])" }
& $MakeNsis /V2 /WX /INPUTCHARSET UTF8 @defines (Join-Path $PSScriptRoot 'me55.nsi')
if ($LASTEXITCODE -ne 0) { throw "makensis failed with code $LASTEXITCODE" }
foreach ($file in @($App) + $foreign + $out) { '{0}  {1}' -f (Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant(), (Split-Path $file -Leaf) }
