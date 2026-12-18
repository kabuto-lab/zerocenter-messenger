# ME55 HTTPS ingress operations

The existing relay process owns both the Legacy listener and the new WS backend.
Keep its profile, service user, working directory, XDG_DATA_HOME, DEK and PeerId.
Never start another process against that profile. Production changes follow HC12
review, then standby, then primary. Templates do not prove a live deployment.

Step-by-step live commands: [ROLLOUT_C7.md](ROLLOUT_C7.md). A new, empty VPS is
prepared by `provision-ingress.sh` (shows a plan unless `--apply` is given).

## Prepare and validate

1. Run `bash ops/https/preflight.sh SERVICE PUBLIC_HOST CANDIDATE_PORT` on the target.
   Inventory the existing site, certificate names and service arguments locally;
   do not copy private keys or print secrets from environment/unit files.
   The script is read-only. A candidate port must have no listener.
2. Build the Linux relay with `--features https-transport`. Use the existing
   versioned `/opt/me55/releases/.../ME55` layout and verify its hash. Preserve all
   service arguments; add `--transport legacy` for the dual server,
   `--https-ingress-listen /ip4/127.0.0.1/tcp/PORT/x-parity-ws/%2Fme55%2Ftransport%2Fv1`
   and one `--https-external PUBLIC_MULTIADDR` per verified origin. The explicit
   ingress requires `--relay-server`. Preserve the existing keeper flag.
   HttpsOnly servers omit raw listeners; ordinary clients have no WS listener.
3. Generate the public address using the typed helper (no network or secrets):
   `me55-tools https-address --host PUBLIC_HOST --peer EXISTING_PEER_ID`.
   Canonical text uses `x-parity-wss/%2Fme55%2Ftransport%2Fv1`; appending a path
   after `/wss` is invalid. Local tests alone may add `--port HIGH_PORT --lab`;
   production uses 443 and WebPKI.
4. Include `nginx-http-limits.conf` once in the existing `http {}`. Other sites
   do not use these zones automatically. Replace `ME55_WS_PORT` with the checked
   numeric port in `nginx-transport.conf`; include it at server level of the
   correct TLS server. nginx 1.17.6 or newer is required. The carrier has no
   location of its own: only a complete WebSocket handshake on a listed path is
   passed to the relay, without the site's authentication. Every other request
   is handled by the site itself. Preserve its root, unknown paths and discovery.
5. Header settings belong to http/server scope. A dedicated ingress vhost should
   use `client_header_buffer_size 4k;`, `large_client_header_buffers 4 4k;`,
   `client_header_timeout 10s;` and `keepalive_timeout 30s;`.
   HTTP nginx uses the header timeout during its initial TLS handshake (the
   stream module's `ssl_handshake_timeout` is not an HTTP directive).
   Inspect a shared site's existing values before
   changing them; the backend independently caps aggregate Upgrade headers at
   16 KiB. Native clients enforce TLS1.3 and ALPN http/1.1. Do not disable H2 or
   change the shared site's TLS policy for unrelated visitors.
6. Save original affected includes, unit overrides and binary symlink targets in
   a versioned deployment record. Run `nginx -t` before reload. Restart only the
   relay after a graceful stop (ProfileLock released), then reload nginx. Never
   restore an old database over current delivery state or recreate the profile
   with a bootstrap install script.

## Limits and trust boundary

The edge uses socket `$binary_remote_addr`: 5 upgrade requests/second, burst 20,
64 simultaneous connections per IP. The fixed loopback backend receives only the
five handshake headers: no cookies, Authorization, XFF or extensions.
Headers never authorize a peer or select a destination.
The backend checks exact path and RFC6455 handshake independently.

### What a prober sees

Any request that is not a complete handshake on the exact path gets the site's own
answer for an address it does not have: same code, headers and body. So does a
complete handshake over the limit or while the relay is down. The refusals are
visible to the operator in the nginx error log ("limiting requests", "connect()
failed"), not in the response code.

Not hidden, and not claimed:

- A complete handshake on the right path answers 101. Paths are public: they are in
  the signed manifest. Junk after it only closes the connection (a silent one after
  30 s), but someone who speaks the libp2p negotiation will be answered in kind.
- Server address, domain, timing and volume. Two servers with the same cover page
  resemble each other, so edit `cover-site` for each domain.

### Paths

| Use | Address |
|---|---|
| Carrier, released clients, server 46 | `/me55/transport/v1` (must stay) |
| Carrier, new ingress | `/live/updates`, or any `--path` of your own |
| Manifest, released clients | `/me55/bootstrap/manifest.json` and `.sig` (must stay) |
| Manifest, neutral alias | `/assets/site-data.json` and `.sig` |

A relay must announce (`--https-external`) the path its clients use. A client drops
a reservation announced under a path it was not given. One relay can currently
announce one path only, so 46 stays on the old path and a new ingress gets the new one.

Legacy dual servers also retain globally routable raw IP/TCP advertisements for
older clients. HttpsOnly clients reject those routes before I/O. Backend,
loopback, private and unspecified addresses are never public advertisements.

Only the explicitly configured loopback IP/TCP/WS path is exempt from the
aggregate per-IP relay token bucket. Every other address retains it. Noise
per-peer and global reservation/circuit limits remain active. This trusts the
local host and fixed nginx upstream, not forwarded IP text. Bind loopback only
and check `ss -ltnp` after start; no firewall/routing change is needed. A remote
backend is outside this configuration and needs a separately authenticated hop.

## Health and evidence

| Layer | Required evidence |
|---|---|
| Certificate | valid chain/hostname/time; `openssl s_client -tls1_3 -alpn http/1.1 -connect HOST:443 -servername HOST -verify_hostname HOST -verify_return_error` succeeds |
| HTTP | carrier path without a complete handshake equals a missing page; valid Upgrade 101; root/unknown auth and discovery unchanged |
| Identity | WSS+Noise reaches the existing PeerId; wrong expected PeerId fails |
| Relay | outbound client reservation; Identify/reservation exclude private WS backend |
| Application | recipient DM history + commit ACK, beyond connection success |
| Keeper | explicit trusted keeper durable store/fetch when role enabled |
| Recovery | reload preserves identity; backend stop fails boundedly and reconnect restores delivery |

Load and adversarial probes run only in local harnesses. Execute the ignored
`tests/https_ingress.rs` test with `ME55_NGINX_EXE`; a skipped test is NOT PASS.
`nginx_carrier_path_answers_probes_exactly_like_a_missing_page` is the probing test.
`test-provision-docker.sh LINUX_BINARY [debian:12]` rehearses the new-VPS script in
a disposable systemd container; `test-check-expiry.ps1` checks the expiry script.
Its profiles and CA are temporary; never distribute the CA key. Archive sanitized
logs, exit codes, public certificates and source hashes. Existing service limits
(512 MiB memory, 4096 FDs, 128 tasks where configured) remain. Proxy connection
timeout is 10 s and duplex idle timeouts 180 s with existing ping cadence. Actual
RSS, idle duration and overload measurements belong in HC05/HC09 evidence.

## Rollback and renewal

Before signed publication, restore the old binary symlink/unit override if smoke
fails, restart only that relay, restore its previous nginx include, validate
`nginx -t` and reload. Keep the current profile/database; verify original PeerId
and Legacy health. Nginx workers drain on reload. A relay restart reconnects
clients through the normal coordinator.

After publication, keep at least one independently verified HTTPS origin while
rolling back the other. Use the existing versioned CAS publication scripts in
`ops/bootstrap`, exact JSON bytes and detached signature. Never edit signed bytes
in place or remove every endpoint while strict clients rely on them.

Certificate and signed-manifest renewal are separate. Preserve existing private
key ownership and certificate-manager timer. Run its renewal dry-run, validate
nginx before the reload hook and recheck WSS/Noise after renewal. Renewing TLS
does not extend manifest `expires_at`. Never generate replacement maintainer or
application identity keys as part of transport deployment.

## Чтобы сроки больше не истекали незаметно

`check-expiry.ps1` читает опубликованный манифест и сертификат по HTTPS. Ключи ему не нужны.

```powershell
powershell -ExecutionPolicy Bypass -File ops\https\check-expiry.ps1
```

Код выхода: 0 — в порядке; 1 — меньше 21 дня; 2 — меньше 7 дней, срок вышел или проверить не удалось.
`-Manifest адрес1,адрес2` — несколько входов; `-Tools путь\me55-tools.exe` — ещё и проверка подписи
теми же правилами, что у клиента; `-Log файл` — дописать итог в файл.

Пример для Планировщика Windows: каждый день в 10:00, окно с текстом только при проблеме. Задача сама не
создаётся, выполни это один раз, подставив свою папку:

```powershell
$script = 'E:\__Qwen1\ME55\ops\https\check-expiry.ps1'
$command = "& '$script' -Log `"`$env:LOCALAPPDATA\me55-expiry.log`"; if (`$LASTEXITCODE) { msg.exe * 'ME55: скоро истекает манифест или сертификат. Подробности в me55-expiry.log' }"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand $encoded"
$trigger = New-ScheduledTaskTrigger -Daily -At 10:00
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable
Register-ScheduledTask -TaskName 'ME55 expiry check' -Action $action -Trigger $trigger -Settings $settings
```

Удалить: `Unregister-ScheduledTask -TaskName 'ME55 expiry check'`. В Windows Home нет `msg.exe`: там смотри журнал.

Продление манифеста — часть В в ROLLOUT_C7.md, раз в два месяца. Сертификат продлевает certbot;
предупреждение о нём значит, что автоматическое продление сломалось: `certbot renew --dry-run` на сервере.
