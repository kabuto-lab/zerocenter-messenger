# ME55 launcher: добавляет обход VPN для relay-сервера (если нужно) и запускает приложение.
#
# Зачем: полнотуннельные VPN (MantaRay и т.п.) перехватывают ВЕСЬ трафик и
# часто рвут долгие TCP-соединения (у MantaRay — ровно на 60-й секунде),
# из-за чего связь с relay постоянно обрывается. Лечится точечным маршрутом
# /32 ТОЛЬКО для IP relay мимо туннеля — весь остальной трафик остаётся в VPN.
# Сообщения relay всё равно читать не может (сквозное шифрование).
param([switch]$RouteOnly)

$RelayIp   = '45.9.40.37'
$RelayArg  = '--relay /ip4/45.9.40.37/tcp/4001/p2p/12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9'
$VpnRegex  = 'TUN|TAP|Wintun|WireGuard|OpenVPN|Tailscale|MantaRay|VPN'

function Test-NeedsBypass {
    # уже есть /32-обход?
    if (Get-NetRoute -DestinationPrefix "$RelayIp/32" -ErrorAction SilentlyContinue) { return $false }
    $sel = (Find-NetRoute -RemoteIPAddress $RelayIp -ErrorAction SilentlyContinue) | Select-Object -Last 1
    if (-not $sel) { return $false }
    $ad = Get-NetAdapter -InterfaceIndex $sel.InterfaceIndex -ErrorAction SilentlyContinue
    return ($ad -and $ad.InterfaceDescription -match $VpnRegex)
}

function Add-Bypass {
    $phys = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object {
        $a = Get-NetAdapter -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue
        $a -and $a.Status -eq 'Up' -and $a.InterfaceDescription -notmatch $VpnRegex
    } | Sort-Object RouteMetric | Select-Object -First 1
    if ($phys) {
        New-NetRoute -DestinationPrefix "$RelayIp/32" -InterfaceIndex $phys.ifIndex `
            -NextHop $phys.NextHop -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
        Write-Host "VPN-обход добавлен: $RelayIp -> шлюз $($phys.NextHop)"
    } else {
        Write-Host "Физический шлюз не найден — запускаю без обхода."
    }
}

if ($RouteOnly) { Add-Bypass; exit }

if (Test-NeedsBypass) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
               ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdmin) {
        Add-Bypass
    } else {
        # поднять права только на добавление маршрута; само приложение — без прав
        Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden `
            -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -RouteOnly"
    }
}

# Double-click of the exe also opens "main" (see entry::agui_launched_without_profile).
# Pass it here too so the launcher does not depend on that default.
$exeArgs = @('--profile', 'main') + ($RelayArg -split ' ', 2)
Start-Process "$PSScriptRoot\ME55AGUI.exe" -ArgumentList $exeArgs
