# Проверка check-camouflage.ps1 на локальном nginx: новая настройка проходит, старая (426, 405) ловится.
# usage: $env:ME55_NGINX_EXE='...nginx.exe'; powershell -ExecutionPolicy Bypass -File ops\https\test-check-camouflage.ps1
param([string]$Nginx = $env:ME55_NGINX_EXE, [string]$OpenSsl = 'openssl')
$ErrorActionPreference = 'Stop'
if (-not $Nginx -or -not (Test-Path $Nginx)) { throw 'set ME55_NGINX_EXE' }
$here = $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) ('me55-camo-' + [Guid]::NewGuid())
New-Item -ItemType Directory "$work\logs", "$work\temp", "$work\html" | Out-Null
$server = $null
$failed = 0
function Get-FreePort { $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l.Start(); $p = $l.LocalEndpoint.Port; $l.Stop(); $p }
try {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    & $OpenSsl req -x509 -newkey rsa:2048 -nodes -days 30 -subj '/CN=check.example.test' -addext 'subjectAltName=DNS:check.example.test' -keyout "$work\a.key" -out "$work\a.pem" 2>&1 | Out-Null
    $ErrorActionPreference = $old
    $thumb = (New-Object Security.Cryptography.X509Certificates.X509Certificate2("$work\a.pem")).Thumbprint
    $new = Get-FreePort; $leaky = Get-FreePort; $backend = Get-FreePort; $closedPort = Get-FreePort
    Copy-Item "$here\nginx-http-limits.conf" "$work\limits.conf"
    (Get-Content -Raw "$here\nginx-transport.conf").Replace('ME55_WS_PORT', "$backend") | Set-Content -NoNewline "$work\transport.conf"
    'no such page' | Set-Content "$work\html\404.html"
    # The stand-in for the relay only has to answer 101 to a handshake.
    [IO.File]::WriteAllText("$work\nginx.conf", @"
daemon off; master_process off; pid logs/nginx.pid; error_log logs/error.log; events {}
http {
  access_log off; client_body_temp_path temp/c; proxy_temp_path temp/p; ssl_protocols TLSv1.2 TLSv1.3;
  ssl_certificate a.pem; ssl_certificate_key a.key;
  include limits.conf;
  server { listen 127.0.0.1:$backend; location / { return 101; } }
  server { listen 127.0.0.1:$new ssl; root html; error_page 404 /404.html; location / { try_files `$uri =404; } include transport.conf; }
  server { listen 127.0.0.1:$leaky ssl; root html; error_page 404 /404.html; location / { try_files `$uri =404; }
    location = /live/updates { if (`$request_method != GET) { return 405; } if (`$http_upgrade = '') { return 426; } proxy_pass http://127.0.0.1:$backend; proxy_http_version 1.1; proxy_set_header Upgrade websocket; proxy_set_header Connection upgrade; } }
}
"@)
    $server = Start-Process $Nginx -ArgumentList '-p', "`"$($work -replace '\\','/')/`"", '-c', 'nginx.conf' -PassThru -WindowStyle Hidden
    Start-Sleep 2
    if ($server.HasExited) { throw (Get-Content "$work\logs\error.log" | Out-String) }
    $shell = (Get-Process -Id $PID).Path
    function Test-Case([string]$Name, [int]$Want, [string]$Text, [string[]]$More) {
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $out = & $shell -NoProfile -ExecutionPolicy Bypass -File "$here\check-camouflage.ps1" -HostName check.example.test -ConnectTo 127.0.0.1 -TestRootThumbprint $thumb @More 2>&1 | Out-String
        $code = $LASTEXITCODE; $ErrorActionPreference = $old
        if ($code -eq $Want -and $out -match $Text) { "PASS  $Name -> $code" } else { $script:failed++; "FAIL  $Name -> $code, expected $Want and '$Text'`n$out" }
    }
    Test-Case 'new template, neutral path' 0 '101' @('-Port', "$new", '-Path', '/live/updates', '-Closed', "$closedPort")
    Test-Case 'new template, old path' 0 '101' @('-Port', "$new", '-Path', '/me55/transport/v1')
    Test-Case 'old kind of location is caught' 1 '426' @('-Port', "$leaky", '-Path', '/live/updates')
    Test-Case 'no tunnel on this path' 1 '404' @('-Port', "$new", '-Path', '/live/other')
    Test-Case 'open port is caught' 1 "$backend" @('-Port', "$new", '-Path', '/live/updates', '-Closed', "$backend")
    Test-Case 'nobody listens' 2 '' @('-Port', "$closedPort", '-Path', '/live/updates')
} finally {
    if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    Start-Sleep -Milliseconds 500
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
if ($failed) { "$failed FAILED"; exit 1 }
'ALL PASS'
