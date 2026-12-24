# Проверка check-expiry.ps1 на локальном nginx. Сеть не нужна, живые серверы не трогает.
# usage: $env:ME55_NGINX_EXE='...nginx.exe'; powershell -ExecutionPolicy Bypass -File ops\https\test-check-expiry.ps1 [-Tools me55-tools.exe]
param([string]$Nginx = $env:ME55_NGINX_EXE, [string]$OpenSsl = 'openssl', [string]$Tools = '')
$ErrorActionPreference = 'Stop'
if (-not $Nginx -or -not (Test-Path $Nginx)) { throw 'set ME55_NGINX_EXE' }
$work = Join-Path ([IO.Path]::GetTempPath()) ('me55-expiry-' + [Guid]::NewGuid())
$here = $PSScriptRoot
New-Item -ItemType Directory "$work\logs", "$work\temp", "$work\html" | Out-Null
$server = $null
$failed = 0
function Get-FreePort { $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l.Start(); $p = $l.LocalEndpoint.Port; $l.Stop(); $p }
function Invoke-Native([string]$File, [string[]]$List) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $out = & $File @List 2>&1 | Out-String
    $ErrorActionPreference = $old
    if ($LASTEXITCODE -ne 0) { throw "$File failed: $out" }
}
try {
    $now = [int64]([DateTime]::UtcNow - (New-Object DateTime(1970, 1, 1))).TotalSeconds
    foreach ($pair in @(@('fresh', 80), @('soon', 15), @('late', 3), @('gone', -2))) {
        [IO.File]::WriteAllText("$work\html\$($pair[0]).json", "{`"version`":1,`"expires_at`":$($now + $pair[1] * 86400 + 600)}")
    }
    [IO.File]::WriteAllText("$work\html\copy.json", [IO.File]::ReadAllText("$work\html\fresh.json"))
    [IO.File]::WriteAllText("$work\html\stale.json", "{`"version`":1,`"issued_at`":5,`"expires_at`":$($now + 60 * 86400)}")
    [IO.File]::WriteAllText("$work\html\newer.json", "{`"version`":1,`"issued_at`":9,`"expires_at`":$($now + 80 * 86400)}")
    [IO.File]::WriteAllText("$work\html\broken.json", 'not json')
    Copy-Item "$here\..\bootstrap\manifest.json", "$here\..\bootstrap\manifest.json.sig" "$work\html"
    $good = Get-FreePort
    $short = Get-FreePort
    $thumb = @{}
    foreach ($pair in @(@('good', 80), @('short', 5))) {
        Invoke-Native $OpenSsl @('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', "$($pair[1])", '-subj', '/CN=check.example.test',
            '-addext', 'subjectAltName=DNS:check.example.test', '-keyout', "$work\$($pair[0]).key", '-out', "$work\$($pair[0]).pem")
        $thumb[$pair[0]] = (New-Object Security.Cryptography.X509Certificates.X509Certificate2("$work\$($pair[0]).pem")).Thumbprint
    }
    $servers = "server { listen 127.0.0.1:$good ssl; ssl_certificate good.pem; ssl_certificate_key good.key; root html; }" +
        "server { listen 127.0.0.1:$short ssl; ssl_certificate short.pem; ssl_certificate_key short.key; root html; }"
    [IO.File]::WriteAllText("$work\nginx.conf", "daemon off; master_process off; pid logs/nginx.pid; error_log logs/error.log; events {} http { access_log off; client_body_temp_path temp/c; ssl_protocols TLSv1.2 TLSv1.3; $servers }")
    $server = Start-Process $Nginx -ArgumentList '-p', "`"$($work -replace '\\','/')/`"", '-c', 'nginx.conf' -PassThru -WindowStyle Hidden
    Start-Sleep 2
    if ($server.HasExited) { throw (Get-Content "$work\logs\error.log" | Out-String) }
    $shell = (Get-Process -Id $PID).Path
    function Test-Case([string]$Name, [int]$Want, [string]$Text, [string]$Url, [string]$Root, [string[]]$More = @()) {
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $out = & $shell -NoProfile -ExecutionPolicy Bypass -File "$here\check-expiry.ps1" -Manifest $Url -ConnectTo 127.0.0.1 -TestRootThumbprint $Root @More 2>&1 | Out-String
        $code = $LASTEXITCODE
        $ErrorActionPreference = $old
        if ($code -eq $Want -and $out -match $Text) { "PASS  $Name -> $code" }
        else { $script:failed++; "FAIL  $Name -> $code, expected $Want and '$Text'`n$out" }
    }
    $a = "https://check.example.test:$good"
    $b = "https://check.example.test:$short"
    Test-Case 'fresh' 0 '(?s)OK.*OK' "$a/fresh.json" $thumb.good
    Test-Case 'under 21 days' 1 '15' "$a/soon.json" $thumb.good
    Test-Case 'under 7 days' 2 ': 3' "$a/late.json" $thumb.good
    Test-Case 'expired' 2 '1970|20\d\d' "$a/gone.json" $thumb.good
    Test-Case 'not json' 2 'broken' "$a/broken.json" $thumb.good
    Test-Case 'missing' 2 '404' "$a/none.json" $thumb.good
    Test-Case 'short certificate' 2 'check.example.test' "$b/fresh.json" $thumb.short
    Test-Case 'untrusted certificate' 2 'check.example.test' "$a/fresh.json" 'none'
    Test-Case 'two addresses, worst wins' 1 'soon' "$a/fresh.json,$a/soon.json" $thumb.good
    Test-Case 'equal mirrors' 0 'OK' "$a/fresh.json,$a/copy.json" $thumb.good
    Test-Case 'a mirror with an older list' 1 '(?m)stale\.json \p{L}+ \p{L}+ \p{L}+' "$a/newer.json,$a/stale.json" $thumb.good
    Test-Case 'nobody listens' 2 '' "https://check.example.test:$(Get-FreePort)/x.json" $thumb.good
    Test-Case 'log file' 0 'OK' "$a/fresh.json" $thumb.good @('-Log', "$work\run.log")
    if ((Get-Content "$work\run.log").Count -ne 2) { $failed++; 'FAIL  log file content' }
    if ($Tools) { Test-Case 'client rules reject an expired signed pair' 2 'manifest' "$a/manifest.json" $thumb.good @('-Tools', (Resolve-Path $Tools).Path) }
} finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    Start-Sleep -Milliseconds 500
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
if ($failed) { "$failed FAILED"; exit 1 }
'ALL PASS'
