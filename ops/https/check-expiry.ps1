# Когда истекают подписанный манифест и TLS-сертификат. Только чтение, без ключей.
#
#   powershell -ExecutionPolicy Bypass -File ops\https\check-expiry.ps1
#   ... -Manifest https://a.example/x.json,https://b.example/y.json   другие адреса;
#       если их несколько, все зеркала должны отдавать один и тот же список
#   ... -Tools C:\path\me55-tools.exe     ещё и проверить подпись
#   ... -Log C:\path\expiry.log           дописать итог в файл
#
# Код выхода: 0 - всё в порядке, 1 - осталось меньше 21 дня, 2 - меньше 7 дней,
# срок вышел или проверить не удалось.
# Работает в Windows PowerShell 5.1 и PowerShell 7. Настройка Планировщика: RUNBOOK.md.
[CmdletBinding()]
param(
    [string[]]$Manifest = @('https://xn--h1aaqp8c.xn--p1ai/me55/bootstrap/manifest.json'),
    [int]$WarnDays = 21,
    [int]$ErrorDays = 7,
    [string]$Tools = '',
    [string]$Log = '',
    # Только для локальной проверки: к какому IP подключаться и какому сертификату верить.
    [string]$ConnectTo = '',
    [string]$TestRootThumbprint = ''
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
# powershell -File передаёт список через запятую одной строкой.
$Manifest = @($Manifest | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
$script:worst = 0
$lines = New-Object System.Collections.Generic.List[string]

function Add-Result([int]$Level, [string]$Text) {
    $line = '{0,-9} {1}' -f @('OK', 'ВНИМАНИЕ', 'ОШИБКА')[$Level], $Text
    $lines.Add($line)
    Write-Output $line
    if ($Level -gt $script:worst) { $script:worst = $Level }
}
function Add-Expiry([string]$What, [DateTime]$Until) {
    $left = [Math]::Floor(($Until - [DateTime]::UtcNow).TotalDays)
    $level = 0
    if ($left -lt $WarnDays) { $level = 1 }
    if ($left -lt $ErrorDays) { $level = 2 }
    $state = if ($Until -le [DateTime]::UtcNow) { 'СРОК ВЫШЕЛ' } else { "осталось дней: $left" }
    Add-Result $level ('{0}: до {1:dd.MM.yyyy HH:mm} UTC, {2}' -f $What, $Until, $state)
}

# Одно TLS-соединение на запрос: так виден сертификат и нет переходов на другой адрес.
function Read-Https([Uri]$Url, [int]$Limit) {
    $target = if ($ConnectTo) { $ConnectTo } else { $Url.DnsSafeHost }
    $tcp = New-Object Net.Sockets.TcpClient
    try {
        if (-not $tcp.ConnectAsync($target, $Url.Port).Wait(10000)) { throw 'сервер не отвечает' }
        $tcp.ReceiveTimeout = 10000
        $tcp.SendTimeout = 10000
        $check = [Net.Security.RemoteCertificateValidationCallback] {
            param($origin, $certificate, $chain, $errors)
            if ($errors -eq [Net.Security.SslPolicyErrors]::None) { return $true }
            return ($TestRootThumbprint -and $errors -eq [Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors -and
                $certificate.GetCertHashString() -eq $TestRootThumbprint)
        }
        $tls = New-Object Net.Security.SslStream($tcp.GetStream(), $false, $check)
        $tls.AuthenticateAsClient($Url.IdnHost)
        $until = (New-Object Security.Cryptography.X509Certificates.X509Certificate2($tls.RemoteCertificate)).NotAfter.ToUniversalTime()
        $request = "GET $($Url.AbsolutePath) HTTP/1.0`r`nHost: $($Url.IdnHost)`r`nConnection: close`r`n`r`n"
        $bytes = [Text.Encoding]::ASCII.GetBytes($request)
        $tls.Write($bytes, 0, $bytes.Length)
        $tls.Flush()
        $memory = New-Object IO.MemoryStream
        $buffer = New-Object byte[] 8192
        while (($count = $tls.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $memory.Write($buffer, 0, $count)
            if ($memory.Length -gt $Limit + 16384) { throw 'слишком большой ответ' }
        }
        $all = $memory.ToArray()
        $text = [Text.Encoding]::GetEncoding(28591).GetString($all)
        $split = $text.IndexOf("`r`n`r`n")
        if ($split -lt 0) { throw 'непонятный ответ сервера' }
        $code = ($text.Substring(0, $split) -split ' ')[1]
        $body = New-Object byte[] ($all.Length - $split - 4)
        [Array]::Copy($all, $split + 4, $body, 0, $body.Length)
        return @{ Code = $code; Body = $body; Until = $until }
    } finally { $tcp.Dispose() }
}

$seen = @{}
$copies = @{}
foreach ($address in $Manifest) {
    try {
        $url = [Uri]$address
        if ($url.Scheme -ne 'https') { throw 'нужен адрес https' }
        $answer = Read-Https $url 65536
        if (-not $seen[$url.Authority]) {
            $seen[$url.Authority] = $true
            Add-Expiry "Сертификат $($url.DnsSafeHost)" $answer.Until
        }
        if ($answer.Code -ne '200') { throw "сервер ответил кодом $($answer.Code)" }
        $json = [Text.Encoding]::UTF8.GetString($answer.Body) | ConvertFrom-Json
        if (-not $json.expires_at) { throw 'в манифесте нет срока' }
        $until = (New-Object DateTime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).AddSeconds([double]$json.expires_at)
        Add-Expiry "Манифест $address" $until
        $sha = [Security.Cryptography.SHA256]::Create()
        $copies[$address] = @{ Issued = [double]$json.issued_at; Hash = [BitConverter]::ToString($sha.ComputeHash($answer.Body)) }
        if ($Tools) {
            $signature = Read-Https ([Uri]"$address.sig") 64
            if ($signature.Code -ne '200') { throw "подпись: код $($signature.Code)" }
            $folder = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
            New-Item -ItemType Directory $folder | Out-Null
            try {
                [IO.File]::WriteAllBytes("$folder\manifest.json", $answer.Body)
                [IO.File]::WriteAllBytes("$folder\manifest.json.sig", $signature.Body)
                $previous = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                $report = & $Tools validate-manifest --in "$folder\manifest.json" 2>&1 | Out-String
                $exit = $LASTEXITCODE
                $ErrorActionPreference = $previous
                if ($exit -eq 0) { Add-Result 0 "Подпись и состав манифеста $address" }
                else { Add-Result 2 "Клиенты не примут манифест ${address}: $($report.Trim())" }
            } finally { Remove-Item -Recurse -Force $folder }
        }
    } catch {
        $reason = $_.Exception
        while ($reason.InnerException) { $reason = $reason.InnerException }
        Add-Result 2 "${address}: $($reason.Message)"
    }
}
$newest = $copies.Values | Sort-Object { $_.Issued } -Descending | Select-Object -First 1
foreach ($address in $Manifest) {
    if ($copies[$address] -and $copies[$address].Hash -ne $newest.Hash) {
        Add-Result 1 "Зеркало $address отдаёт другой список, чем самое свежее: опубликуй там те же файлы"
    }
}
if ($script:worst -gt 0) { Write-Output 'Как продлить: ops\RELEASE_INFRA.md, части 4 (манифест) и 6 (сертификат).' }
if ($Log) {
    $stamp = [DateTime]::Now.ToString('yyyy-MM-dd HH:mm')
    $lines | ForEach-Object { "$stamp  $_" } | Out-File -FilePath $Log -Append -Encoding utf8
}
exit $script:worst
