# HC15 finish — off-box WSS+Noise Identify (46 only) — 2026-11-02

Scope: primary `46.21.250.147` (Zomro). 45 not touched. No browsers. No fake PASS.

## DNS bypass

Windows OS resolver returned fake-IP `198.18.9.67` for `xn--h1aaqp8c.xn--p1ai`.
Temporary hosts override:

```text
46.21.250.147    xn--h1aaqp8c.xn--p1ai    # ME55 HC15 offbox WSS DNS override
```

After the dial, the hosts line was **removed** and DNS again returned `198.18.9.67`.

## Edge re-check (curl `--resolve`, no hosts)

| Check | Result |
|---|---|
| Connect via `--resolve xn--h1aaqp8c.xn--p1ai:443:46.21.250.147` | Connected to 46.21.250.147 |
| TLS + WebPKI (`ssl_verify_result=0`), ALPN http/1.1 | PASS |
| GET `/me55/transport/v1` (no Upgrade) | **426** |
| GET + RFC6455 Upgrade | **101** |
| POST | **405** |
| GET `/me55/bootstrap/manifest.json` (+ `.sig`) | **200** / **200** |
| Live `https_endpoints` | **0** (unsigned publish still pending) |

Artifacts: `curl-426.err`, `curl-101.txt`, `curl-405.txt`, `manifest-live.json`, `manifest-live.json.sig`.

## Off-box WSS+Noise Identify

Binary: `target/release/ME55.exe` (https-transport present).
Throwaway profile: `hc15-offbox-wss-135655` (not a production profile).

```text
ME55.exe --cli --daemon --profile hc15-offbox-wss-135655 \
  --transport https-only --no-default-bootstrap --no-mdns --allow-ephemeral-dek \
  --bootstrap /dns4/xn--h1aaqp8c.xn--p1ai/tcp/443/x-parity-wss/%2Fme55%2Ftransport%2Fv1/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1 \
  --relay    /dns4/xn--h1aaqp8c.xn--p1ai/tcp/443/x-parity-wss/%2Fme55%2Ftransport%2Fv1/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1
```

Client log (`wss-noise-identify.log`):

```text
TransportPolicy=HttpsOnly: assembling WSS(DNS(TCP))+Noise+Yamux
Connected to: 12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1 via Dialer {
  address: /dns4/xn--h1aaqp8c.xn--p1ai/tcp/443/x-parity-wss/%2Fme55%2Ftransport%2Fv1/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1,
  role_override: Dialer }
Identify from 12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1 (13 protocols announced)
```

VPS `me55-relay@standby` journal (same second):

```text
Connected to: 12D3KooWRpt1tvMRcoXPhk4AbYP7BnzfB9U1bMxFrvb8Gj3cWHrU via Listener {
  local_addr: /ip4/127.0.0.1/tcp/19443/x-parity-ws/%2Fme55%2Ftransport%2Fv1, ... }
Identify from 12D3KooWRpt1tvMRcoXPhk4AbYP7BnzfB9U1bMxFrvb8Gj3cWHrU (11 protocols announced)
```

nginx access (public client → transport):

```text
<CLIENT_IP> - - [02/Nov/2026:12:57:05 +0200] "GET /me55/transport/v1 HTTP/1.1" 101 ...
```

**Verdict:** off-box WSS+Noise Identify to expected PeerId **PASS** (single origin 46). Not a dual-origin claim. Not browser fingerprint equality.

## Manifest candidate

See `SIGN_AND_PUBLISH.md` and `manifest-candidate/manifest.json` (UNSIGNED).
Publish remains **OWNER ONLY** (maintainer signing key path or owner-run `me55-tools sign`).
