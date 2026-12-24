# Выдаёт ли сервер скрытый адрес тому, кто его проверяет. Только обычные запросы,
# ключей не нужно, на сервере ничего не меняется.
#
#   powershell -ExecutionPolicy Bypass -File ops\https\check-camouflage.ps1 -HostName ДОМЕН -Path /live/updates
#   ... -ConnectTo 203.0.113.5     идти на этот IP, если DNS на этом ПК подменяет адрес
#   ... -Closed 4001,19443         ещё и проверить, что эти порты снаружи закрыты
#
# Каждый запрос отправляется на скрытый адрес и на два заведомо несуществующих.
# Ответы должны совпасть целиком: код, заголовки (кроме часов), тело.
# Код выхода: 0 - адрес неотличим и туннель отвечает, 1 - есть отличие, 2 - проверить не удалось.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$HostName,
    [Parameter(Mandatory)][ValidatePattern('^(/[A-Za-z0-9_-]+)+$')][string]$Path,
    [string]$ConnectTo = '',
    [string]$Closed = '',
    # Только для локальной проверки.
    [int]$Port = 443,
    [string]$TestRootThumbprint = ''
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$target = if ($ConnectTo) { $ConnectTo } else { $HostName }
$latin = [Text.Encoding]::GetEncoding(28591)

function Send-Raw([string]$Request) {
    $tcp = New-Object Net.Sockets.TcpClient
    try {
        if (-not $tcp.ConnectAsync($target, $Port).Wait(10000)) { throw 'сервер не отвечает' }
        $tcp.ReceiveTimeout = 10000
        $tcp.SendTimeout = 10000
        $check = [Net.Security.RemoteCertificateValidationCallback] {
            param($origin, $certificate, $chain, $errors)
            if ($errors -eq [Net.Security.SslPolicyErrors]::None) { return $true }
            return ($TestRootThumbprint -and $errors -eq [Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors -and
                $certificate.GetCertHashString() -eq $TestRootThumbprint)
        }
        $tls = New-Object Net.Security.SslStream($tcp.GetStream(), $false, $check)
        $tls.AuthenticateAsClient($HostName)
        $bytes = $latin.GetBytes($Request)
        $tls.Write($bytes, 0, $bytes.Length)
        $tls.Flush()
        $memory = New-Object IO.MemoryStream
        $buffer = New-Object byte[] 8192
        while (($count = $tls.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $memory.Write($buffer, 0, $count)
            if ($memory.Length -gt 1MB) { throw 'слишком большой ответ' }
            # An accepted tunnel stays open, there is nothing to wait for.
            $text = $latin.GetString($memory.ToArray())
            if ($text -match '^HTTP/1\.1 101' -and $text.Contains("`r`n`r`n")) { break }
        }
        return $latin.GetString($memory.ToArray())
    } finally { $tcp.Dispose() }
}
function Get-Visible([string]$Answer, [string]$Address) {
    $text = $Answer -replace '(?im)^Date:.*\r?\n', ''
    # A new cookie value on every visit is normal, a new cookie name is not.
    $text = $text -replace '(?im)^(Set-Cookie: *[^=]+=)[^;\r\n]*', '$1*'
    return $text.Replace($Address, '<path>').Replace([Uri]::EscapeDataString($Address), '<path>')
}

$tail = if ($Path[-1] -ceq 'q') { 'x', 'z' } else { 'q', 'z' }
if ($Path[-1] -ceq 'z') { $tail = 'q', 'x' }
$absent = $Path.Substring(0, $Path.Length - 1) + $tail[0]
$second = $Path.Substring(0, $Path.Length - 1) + $tail[1]
$base = "Host: $HostName`r`nConnection: close`r`n"
$key = 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=='
$upgrade = "Host: $HostName`r`nUpgrade: websocket`r`nConnection: Upgrade, close`r`n"
$probes = [ordered]@{
    'GET'                     = { param($p) "GET $p HTTP/1.1`r`n$base`r`n" }
    'HEAD'                    = { param($p) "HEAD $p HTTP/1.1`r`n$base`r`n" }
    'POST'                    = { param($p) "POST $p HTTP/1.1`r`n${base}Content-Length: 3`r`n`r`nabc" }
    'PUT'                     = { param($p) "PUT $p HTTP/1.1`r`n${base}Content-Length: 0`r`n`r`n" }
    'OPTIONS'                 = { param($p) "OPTIONS $p HTTP/1.1`r`n$base`r`n" }
    'HTTP/1.0'                = { param($p) "GET $p HTTP/1.0`r`nHost: $HostName`r`n`r`n" }
    'с параметром'            = { param($p) "GET $p`?a=1 HTTP/1.1`r`n$base`r`n" }
    'Upgrade без ключа'       = { param($p) "GET $p HTTP/1.1`r`n${upgrade}Sec-WebSocket-Version: 13`r`n`r`n" }
    'Upgrade, версия 12'      = { param($p) "GET $p HTTP/1.1`r`n$upgrade$key`r`nSec-WebSocket-Version: 12`r`n`r`n" }
    'Upgrade, короткий ключ'  = { param($p) "GET $p HTTP/1.1`r`n${upgrade}Sec-WebSocket-Key: YWJj`r`nSec-WebSocket-Version: 13`r`n`r`n" }
    'Upgrade с параметром'    = { param($p) "GET $p`?a=1 HTTP/1.1`r`n$upgrade$key`r`nSec-WebSocket-Version: 13`r`n`r`n" }
    'Upgrade методом POST'    = { param($p) "POST $p HTTP/1.1`r`n$upgrade$key`r`nSec-WebSocket-Version: 13`r`nContent-Length: 0`r`n`r`n" }
}
$worst = 0
try {
    foreach ($name in $probes.Keys) {
        $real = Get-Visible (Send-Raw (& $probes[$name] $Path)) $Path
        $one = Get-Visible (Send-Raw (& $probes[$name] $absent)) $absent
        $two = Get-Visible (Send-Raw (& $probes[$name] $second)) $second
        if (-not $one) { throw "$name`: пустой ответ" }
        $code = ($one -split ' ')[1]
        if ($real -ceq $one) { "OK        $name -> $code" }
        elseif ($one -cne $two) {
            "ВНИМАНИЕ  $name`: страницы сайта сами меняются от запроса к запросу, сравнить точно нельзя"
            if (($real -split ' ')[1] -ne $code) { "ОШИБКА    $name`: код $(($real -split ' ')[1]) вместо $code"; $worst = 1 }
        } else {
            $worst = 1
            "ОШИБКА    $name`: скрытый адрес выдаёт себя"
            Compare-Object ($one -split "`r?`n") ($real -split "`r?`n") | Select-Object -First 6 |
                ForEach-Object { "            $(if ($_.SideIndicator -eq '=>') { 'скрытый адрес ' } else { 'обычная страница' }): $($_.InputObject)" }
        }
    }
    $full = "GET $Path HTTP/1.1`r`nHost: $HostName`r`nUpgrade: websocket`r`nConnection: Upgrade, close`r`n$key`r`nSec-WebSocket-Version: 13`r`n`r`n"
    $code = ((Send-Raw $full) -split ' ')[1]
    if ($code -eq '101') { 'OK        верное рукопожатие открывает туннель -> 101' }
    else { "ОШИБКА    туннель не отвечает: код $code вместо 101"; $worst = 1 }
} catch {
    $reason = $_.Exception
    while ($reason.InnerException) { $reason = $reason.InnerException }
    "ОШИБКА    проверить не удалось: $($reason.Message)"
    exit 2
}
foreach ($number in ($Closed -split ',' | Where-Object { $_ })) {
    $tcp = New-Object Net.Sockets.TcpClient
    $open = $false
    try { $open = $tcp.ConnectAsync($target, [int]$number).Wait(4000) -and $tcp.Connected } catch { } finally { $tcp.Dispose() }
    if ($open) { "ОШИБКА    порт $number открыт снаружи"; $worst = 1 } else { "OK        порт $number закрыт" }
}
if ($worst) { 'ИТОГ: адрес можно отличить от обычной страницы.' } else { 'ИТОГ: адрес неотличим от несуществующей страницы.' }
exit $worst
