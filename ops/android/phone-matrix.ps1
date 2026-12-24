# Checks of ME55 on a real phone, step by step. The person holding the phone
# does what the script asks for; the script installs, switches, waits, counts
# and writes a table. Run it only with the owner's permission for this phone.
#
# The second side is a normal ME55 on the computer (or another phone), added as
# a contact in both directions before step 2. The script reads nothing from the
# conversation and saves no contact IDs.
#
#   pwsh ops/android/phone-matrix.ps1 -Serial <id from "adb devices"> -Apk <signed.apk> -Out C:\Temp\phone1
#   ... -Only install,messages     run some steps
#   ... -DryRun                    print the plan, touch nothing
#
# Never uninstalls the application and never clears its data.
param(
    [Parameter(Mandatory)][string]$Serial,
    [string]$Apk,
    [string]$Out = (Join-Path ([IO.Path]::GetTempPath()) ('me55-phone-' + (Get-Date -Format yyyyMMdd-HHmm))),
    [ValidateSet('install', 'messages', 'voice', 'network', 'closed', 'doze', 'reboot')][string[]]$Only,
    [string]$Adb = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe",
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$package = 'network.me55.app'
$results = [Collections.Generic.List[object]]::new()

function Invoke-Adb([string[]]$Arguments) {
    if ($DryRun) { Write-Host "  [adb] $($Arguments -join ' ')"; return '' }
    (& $Adb -s $Serial @Arguments 2>&1 | Out-String).Trim()
}
function Invoke-Shell([string]$Command) { Invoke-Adb @('shell', $Command) }
function Read-Answer([string]$Question) {
    if ($DryRun) { Write-Host "  [вопрос] $Question"; return '' }
    Read-Host $Question
}
function Add-Result([string]$Step, [string]$Outcome, [string]$Details) {
    $results.Add([pscustomobject]@{ step = $Step; result = $Outcome; details = $Details; time = (Get-Date -Format s) })
    Write-Host "== $Step : $Outcome  $Details"
}
function Confirm-Step([string]$Step, [string]$Question, [string]$Details = '') {
    $answer = Read-Answer "$Question (д - да, н - нет, п - пропустить; можно дописать заметку)"
    $outcome = switch -Regex ($answer) { '^\s*[дy]' { 'PASS' } '^\s*[нn]' { 'FAIL' } default { 'SKIPPED' } }
    Add-Result $Step $outcome "$Details $answer".Trim()
}
function Get-State {
    $running = Invoke-Shell "pidof $package"
    $service = Invoke-Shell "dumpsys activity services $package"
    [pscustomobject]@{ pid = $running; service = ($service -match 'ME55Service' -and $service -match 'isForeground=true') }
}
function Read-Count([string]$What) {
    $value = 0
    if (-not [int]::TryParse((Read-Answer $What), [ref]$value)) { return -1 }
    $value
}

if (-not $DryRun) {
    if ((Invoke-Adb @('get-state')) -ne 'device') { throw "Телефон $Serial не подключён или не разрешил отладку." }
    [void](New-Item -ItemType Directory -Force $Out)
}
$steps = [ordered]@{
    install = {
        if (-not $Apk) { Add-Result 'install' 'SKIPPED' 'не задан -Apk'; return }
        # -r keeps the data. A different signature must fail here, not be "fixed".
        $answer = Invoke-Adb @('install', '-r', $Apk)
        if ($DryRun) { return }
        if ($answer -notmatch 'Success') { Add-Result 'install' 'FAIL' $answer; return }
        $version = [regex]::Match((Invoke-Shell "dumpsys package $package"), 'versionName=(\S+)').Groups[1].Value
        [void](Invoke-Shell "am start -W -n $package/.MainActivity")
        Confirm-Step 'install' 'Приложение открылось, старая переписка на месте, узел подключился?' "версия $version, APK $((Get-FileHash $Apk).Hash)"
    }
    messages = {
        [void](Read-Answer 'Отправьте 100 коротких сообщений с номерами с компьютера и 100 с телефона. Enter, когда закончили')
        $phone = Read-Count 'Сколько из 100 пришло на телефон'
        $computer = Read-Count 'Сколько из 100 пришло на компьютер'
        $repeats = Read-Count 'Сколько пришло дважды или не по порядку'
        if ($DryRun) { return }
        Add-Result 'messages' $(if ($phone -eq 100 -and $computer -eq 100 -and $repeats -eq 0) { 'PASS' } else { 'FAIL' }) "на телефон $phone, на компьютер $computer, повторов $repeats"
    }
    voice = {
        Confirm-Step 'voice' 'Запишите голосовое с телефона (10 с) и с компьютера. Оба пришли и слышны полностью?'
    }
    network = {
        # Only the Wi-Fi switch; mobile data stays as the owner has it.
        $before = Invoke-Shell 'settings get global wifi_on'
        try {
            [void](Invoke-Shell 'svc wifi disable')
            Confirm-Step 'wifi-to-mobile' 'Wi-Fi выключен. Сообщения ходят в обе стороны не позже чем через минуту?'
        } finally {
            if ($DryRun -or $before -ne '0') { [void](Invoke-Shell 'svc wifi enable') }
        }
        Confirm-Step 'mobile-to-wifi' 'Wi-Fi снова включён. Сообщения ходят в обе стороны не позже чем через минуту?'
    }
    closed = {
        [void](Read-Answer 'Смахните ME55 из списка недавних приложений и подождите 12 минут. Enter')
        $state = Get-State
        Add-Result 'service-ended' $(if ($DryRun) { 'PLAN' } elseif ($state.service) { 'FAIL' } else { 'PASS' }) "служба работает: $($state.service)"
        [void](Read-Answer 'Отправьте на телефон одно сообщение и заблокируйте экран. Enter')
        $sent = Get-Date
        [void](Read-Answer 'Не открывайте ME55. Enter, когда придёт уведомление (или через 2 часа)')
        Confirm-Step 'closed-delivery' 'Уведомление пришло без текста и имени, а нажатие открыло нужный чат?' "ожидание $([int]((Get-Date) - $sent).TotalMinutes) мин"
    }
    doze = {
        try {
            [void](Invoke-Shell 'input keyevent KEYCODE_HOME')
            [void](Invoke-Shell 'dumpsys battery unplug')
            [void](Invoke-Shell 'dumpsys deviceidle force-idle deep')
            $idle = Invoke-Shell 'dumpsys deviceidle get deep'
            [void](Read-Answer "Режим сна: $idle. Отправьте на телефон одно сообщение и подождите 5 минут. Enter")
        } finally {
            [void](Invoke-Shell 'dumpsys deviceidle unforce')
            [void](Invoke-Shell 'dumpsys battery reset')
        }
        Confirm-Step 'doze' 'После выхода из сна сообщение дошло и не потерялось (сразу или при открытии ME55)?' "deep=$idle"
    }
    reboot = {
        [void](Invoke-Adb @('reboot'))
        [void](Read-Answer 'Телефон перезагружается. Разблокируйте его, ME55 не открывайте, отправьте на него одно сообщение. Enter')
        [void](Invoke-Adb @('wait-for-device'))
        $jobs = Invoke-Shell "dumpsys jobscheduler $package"
        Add-Result 'reboot-schedule' $(if ($DryRun) { 'PLAN' } elseif ($jobs -match 'SystemJobService') { 'PASS' } else { 'FAIL' }) 'фоновая проверка снова в расписании Android'
        Confirm-Step 'reboot-delivery' 'Уведомление пришло без открытия ME55 (подождите до 2 часов)?'
    }
}
foreach ($name in $steps.Keys) {
    if ($Only -and $name -notin $Only) { continue }
    Write-Host "`n--- $name"
    & $steps[$name]
}
if ($DryRun) { Write-Host "`nDRY RUN: телефон не тронут."; return }
$device = [ordered]@{
    model = Invoke-Shell 'getprop ro.product.model'; android = Invoke-Shell 'getprop ro.build.version.release'
    sdk = Invoke-Shell 'getprop ro.build.version.sdk'; bucket = Invoke-Shell "am get-standby-bucket $package"
}
# Reasons of past exits, no log text: logcat can name contacts.
$exits = [regex]::Matches((Invoke-Shell "dumpsys activity exit-info $package"), 'reason=\d+ \([^)]*\)') | ForEach-Object Value | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" }
[ordered]@{ device = $device; exits = @($exits); results = $results } | ConvertTo-Json -Depth 5 |
    Set-Content -Encoding utf8 (Join-Path $Out 'matrix.json')
$results | Format-Table step, result, details -Wrap
Write-Host "Итог: $(Join-Path $Out 'matrix.json')"
if ($results | Where-Object result -eq 'FAIL') { exit 1 }
