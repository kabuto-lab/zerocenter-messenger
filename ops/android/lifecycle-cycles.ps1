# HC08-L01: closes and opens the application over and over in one process and
# checks after every cycle that there is still one process, one node and one
# profile lock, and that the page is on screen.
#
# Emulator with root only ("Google APIs" image): the counts come from /proc.
# The APK must be installed. Data is not cleared, the test needs no network.
# `-Only restore` reboots the emulator: Android reads that setting at boot.
#
#   pwsh ops/android/lifecycle-cycles.ps1 -Serial emulator-5580 -Out C:\Temp\lifecycle
param(
    [Parameter(Mandatory)][ValidatePattern('^emulator-\d+$')][string]$Serial,
    [int]$Cycles = 20,
    [ValidateSet('recents', 'replace', 'font', 'restore')][string[]]$Only = @('recents', 'replace', 'font'),
    [string]$Adb = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe",
    [string]$Out = (Join-Path ([IO.Path]::GetTempPath()) 'me55-lifecycle')
)
$ErrorActionPreference = 'Stop'
$package = 'network.me55.app'
$activity = "$package/.MainActivity"
[void](New-Item -ItemType Directory -Force $Out)
function Invoke-Shell([string]$Command) { (& $Adb -s $Serial shell $Command 2>&1 | Out-String).Trim() }
function Get-AppPid { Invoke-Shell "pidof $package" }
function Get-Tasks {
    # Task ids of our package that still hold an Activity.
    @([regex]::Matches((Invoke-Shell "dumpsys activity activities"), "Hist\s+#\d+: ActivityRecord\{\S+ u0 $([regex]::Escape($package))/\.MainActivity\S*\s+t(\d+)") |
        ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
}
function Get-Fds([string]$AppPid, [string]$Name) {
    [int](Invoke-Shell "ls -l /proc/$AppPid/fd 2>/dev/null | grep -c '/$Name`$'")
}
function Wait-Page([int]$Seconds = 40) {
    $until = (Get-Date).AddSeconds($Seconds)
    do {
        [void](Invoke-Shell 'uiautomator dump /data/local/tmp/me55-ui.xml')
        $ui = Invoke-Shell 'cat /data/local/tmp/me55-ui.xml'
        # Text of our page, seen through accessibility: the window is not blank.
        if ($ui -match "package=`"$([regex]::Escape($package))`"" -and $ui -match 'Чаты') { return $true }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $until)
    return $false
}
function Get-Destroyed { [int](Invoke-Shell "logcat -b events -d | grep -c 'wm_on_destroy_called.*$package'") }
function Wait-NoActivity {
    foreach ($i in 1..40) { if ((Get-Tasks).Count -eq 0) { return $true }; Start-Sleep -Milliseconds 250 }
    return $false
}
[Console]::OutputEncoding = [Text.Encoding]::UTF8
if ((& $Adb -s $Serial root 2>&1 | Out-String) -match 'cannot') { throw 'This image has no root.' }
& $Adb -s $Serial wait-for-device
if ('restore' -in $Only) {
    [void](Invoke-Shell 'settings put global always_finish_activities 1')
    & $Adb -s $Serial reboot
    Start-Sleep -Seconds 10
    & $Adb -s $Serial wait-for-device
    foreach ($i in 1..120) { if ((Invoke-Shell 'getprop sys.boot_completed') -eq '1') { break }; Start-Sleep -Seconds 2 }
    Start-Sleep -Seconds 15
    [void](& $Adb -s $Serial root 2>&1); & $Adb -s $Serial wait-for-device
    [void](Invoke-Shell 'wm dismiss-keyguard')
}
[void](& $Adb -s $Serial logcat -c)
[void](Invoke-Shell "am force-stop $package")
[void](Invoke-Shell "pm grant $package android.permission.POST_NOTIFICATIONS")
[void](Invoke-Shell "am start -W -n $activity")
if (-not (Wait-Page 90)) { throw 'The application did not show its page at the first start.' }
$first = Get-AppPid
$rows = @()
$scenarios = @(
    @{ name = 'recents'; count = $Cycles }   # the user swipes the application away
    @{ name = 'replace'; count = $Cycles }   # HC08 repro: the new Activity comes before the old one is gone
    @{ name = 'restore'; count = $Cycles }   # Android destroys the hidden Activity and restores it later
    @{ name = 'font'; count = $Cycles }      # a new font size recreates the Activity in place
)
foreach ($scenario in $scenarios) {
    if ($scenario.name -notin $Only) { continue }
    try {
        foreach ($cycle in 1..$scenario.count) {
            $closed = $true
            switch ($scenario.name) {
                'recents' {
                    foreach ($task in Get-Tasks) { [void](Invoke-Shell "am stack remove $task") }
                    $closed = Wait-NoActivity
                    [void](Invoke-Shell "am start -W -n $activity")
                }
                'replace' { [void](Invoke-Shell "am start -W -R 2 -n $activity") }
                'restore' {
                    $before = Get-Destroyed
                    [void](Invoke-Shell 'input keyevent KEYCODE_HOME')
                    foreach ($i in 1..20) { $closed = (Get-Destroyed) -gt $before; if ($closed) { break }; Start-Sleep -Milliseconds 250 }
                    [void](Invoke-Shell "am start -W -n $activity")
                }
                'font' { [void](Invoke-Shell "settings put system font_scale $(1 + 0.15 * ($cycle % 2))"); Start-Sleep -Milliseconds 1500 }
            }
            $page = Wait-Page
            $now = Get-AppPid
            $row = [pscustomobject]@{
                scenario = $scenario.name; cycle = $cycle; pid = $now; samePid = ($now -eq $first)
                closed = $closed; page = $page
                locks = Get-Fds $now '.me55.lock'; databases = Get-Fds $now 'messages.db'
                tasks = (Get-Tasks).Count
            }
            $rows += $row
            Write-Host ("{0,-8} {1,2}  pid {2} same={3} closed={4} page={5} locks={6} db={7} activities={8}" -f
                $row.scenario, $cycle, $now, $row.samePid, $closed, $page, $row.locks, $row.databases, $row.tasks)
        }
    } finally {
        if ($scenario.name -eq 'restore') { [void](Invoke-Shell 'settings delete global always_finish_activities') }
        if ($scenario.name -eq 'font') { [void](Invoke-Shell 'settings delete system font_scale') }
    }
}
$log = Join-Path $Out 'logcat.txt'
& $Adb -s $Serial logcat -d -v threadtime | Set-Content -Encoding utf8 $log
$rows | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $Out 'cycles.json')
$text = Get-Content -Raw $log
$starts = [regex]::Matches($text, 'Starting ME55 \(Android\)').Count
$windows = [regex]::Matches($text, 'UI window attached').Count
$crashes = @(Select-String -Path $log -Pattern "FATAL EXCEPTION|Fatal signal|FORTIFY|panicked at|ANR in $package|Process $package .*has died|profile is already in use")
$bad = @($rows | Where-Object { -not ($_.samePid -and $_.closed -and $_.page) -or $_.locks -ne 1 -or $_.tasks -ne 1 })
Write-Host "cycles: $($rows.Count), bad: $($bad.Count), pid: $first, node starts: $starts, windows: $windows, crash lines: $($crashes.Count)"
$crashes | Select-Object -First 10 | ForEach-Object { Write-Host $_.Line }
if ($bad.Count -or $crashes.Count -or $starts -ne 1) { throw 'FAIL' }
Write-Host 'PASS'
