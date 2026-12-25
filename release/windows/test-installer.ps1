# Installs, upgrades and removes a stand-in program under a test name. The real ME55,
# its registry entry and its profiles are not touched.
#   pwsh -NoProfile -File release\windows\test-installer.ps1 [-MakeNsis PATH]
param([string]$MakeNsis = "$env:LOCALAPPDATA\tauri\NSIS\makensis.exe")
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$id = "ME55-installer-test-$PID"
$work = Join-Path ([IO.Path]::GetTempPath()) $id
$folder = Join-Path $env:LOCALAPPDATA "Programs\$id"
$key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$id"
$aumid = "network.me55.test.$PID"
$toasts = "HKCU:\Software\Classes\AppUserModelId\$aumid"
$link = Join-Path ([Environment]::GetFolderPath('Programs')) "$id.lnk"
New-Item -ItemType Directory "$work\crt", "$work\1", "$work\2" | Out-Null
foreach ($name in 'msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') { Set-Content "$work\crt\$name" $name }
function New-Setup([string]$Version, [int]$Code, [string]$Folder) {
    Set-Content "$work\$Folder\ME55AGUI.exe" "stand-in $Version"
    & $MakeNsis /V1 /WX /INPUTCHARSET UTF8 "/DID=$id" "/DAUMID=$aumid" "/DAPP=$work\$Folder\ME55AGUI.exe" "/DCRT=$work\crt" "/DICON=$root\icons\icon.ico" "/DOUT=$work\setup$Code.exe" "/DVERSION=$Version" '/DNUMERIC=1.0.0.1' "/DCODE=$Code" "$PSScriptRoot\me55.nsi"
    if ($LASTEXITCODE -ne 0) { throw 'makensis failed' }
}
function Assert-Run([string]$What, [string]$File, [int]$Expected, [string]$Content) {
    $code = (Start-Process $File '/S' -Wait -PassThru).ExitCode
    if ($code -ne $Expected) { throw "${What}: exit code $code, expected $Expected" }
    if ($Content -and (Get-Content "$folder\ME55AGUI.exe") -ne "stand-in $Content") { throw "${What}: wrong program installed" }
    Write-Host "PASS  $What"
}
try {
    New-Setup '1.0.0-rc.1' 1000001 1
    New-Setup '1.0.0' 1000099 2
    $first = (Get-FileHash "$work\setup1000001.exe").Hash
    Start-Sleep -Seconds 2 # the files get other time stamps
    New-Setup '1.0.0-rc.1' 1000001 1
    if ((Get-FileHash "$work\setup1000001.exe").Hash -ne $first) { throw 'two installers of the same files differ' }
    Write-Host 'PASS  same files, same installer'

    Assert-Run 'new installation' "$work\setup1000001.exe" 0 '1.0.0-rc.1'
    if ((Get-ItemPropertyValue $key VersionCode) -ne 1000001 -or -not (Test-Path $link)) { throw 'not registered' }
    $shell = New-Object -ComObject Shell.Application
    $named = $shell.Namespace((Split-Path $link)).ParseName((Split-Path $link -Leaf)).ExtendedProperty('System.AppUserModel.ID')
    if ($named -ne $aumid) { throw "the shortcut has the notification name '$named', expected '$aumid'" }
    if ((New-Object -ComObject WScript.Shell).CreateShortcut($link).TargetPath -ne "$folder\ME55AGUI.exe") { throw 'the shortcut lost its target' }
    Write-Host 'PASS  shortcut carries the notification name'
    New-Item $toasts -Force | New-ItemProperty -Name DisplayName -Value ME55 | Out-Null # as the program does
    $open = [IO.File]::Open("$folder\ME55AGUI.exe", 'Open', 'Read', 'Read')
    try { Assert-Run 'open program is not replaced' "$work\setup1000099.exe" 2 '1.0.0-rc.1' } finally { $open.Dispose() }
    if ((Get-ItemPropertyValue $key VersionCode) -ne 1000001) { throw 'a failed upgrade changed the record' }
    Assert-Run 'upgrade' "$work\setup1000099.exe" 0 '1.0.0'
    Assert-Run 'older version is refused' "$work\setup1000001.exe" 4 '1.0.0'
    Assert-Run 'same version again' "$work\setup1000099.exe" 0 '1.0.0'
    Start-Process "$folder\uninstall.exe" "/S _?=$folder" -Wait
    if ((Test-Path "$folder\ME55AGUI.exe") -or (Test-Path $key) -or (Test-Path $link) -or (Test-Path $toasts)) { throw 'not removed' }
    Write-Host 'PASS  removal'
} finally {
    foreach ($path in $work, $folder, $link, $key, $toasts) { if (Test-Path $path) { Remove-Item $path -Recurse -Force } }
}
