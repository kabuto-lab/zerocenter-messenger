# HC13 follow-up — single-origin live on 46.21.250.147 (02.11.2026)

Owner scope: primary = Zomro `46.21.250.147` only. 45.x deferred/DOWN — not touched.
Dual-origin: **NOT PASS** (not claimed). Browsers not used. Profile/PeerId/keeper preserved.

## Deployed

| Item | Value |
|---|---|
| Binary | `/opt/me55/versions/43d0e289ca8f8b6b2fc406a710b59afd78ace497a87a9b863fc2171c1d5b4791/ME55` |
| SHA256 | `43d0e289ca8f8b6b2fc406a710b59afd78ace497a87a9b863fc2171c1d5b4791` |
| Features | `--features https-transport` (CLI exposes `--transport` / `--https-ingress-listen` / `--https-external`) |
| Build | `/opt/me55/src-build/tree-https` → `EXIT:0` (~10m) |
| Unit | `me55-relay@standby` + drop-in `https-transport.conf` (`%%2F` systemd escapes) |
| PeerId | `12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1` (unchanged after restart) |
| Legacy | `0.0.0.0:4001` listening |
| WS backend | `127.0.0.1:19443` only (`ss` confirms loopback) |
| nginx | `conf.d/me55-https-limits.conf` + `snippets/me55-transport.conf` in `etoii.conf` TLS server |
| Public multiaddr (typed) | `/dns4/xn--h1aaqp8c.xn--p1ai/tcp/443/x-parity-wss/%2Fme55%2Ftransport%2Fv1/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1` |
| Rollback binary | `/opt/me55/versions/33a6df189b9b7b19650fbaef19d3cfdd62191caf9c23277082a170107c3a4059` retained |
| Deploy record | `/var/backups/me55/https-deploy-20261102T103014Z` |

## Smoke (46 on-box)

| Check | Result |
|---|---|
| TLS1.3 + WebPKI hostname verify (IP connect + SNI) | **PASS** (`TLS_AES_256_GCM_SHA384`, ALPN `http/1.1`, verify 0) |
| GET `/me55/transport/v1` no Upgrade | **426** |
| GET + Upgrade websocket (loopback `--resolve` and public IP) | **101** |
| POST | **405** |
| GET + Upgrade + query string | **400** |
| `/me55/bootstrap/manifest.json` | **200** |
| Legacy dial + Noise Identify to expected PeerId | **PASS** |
| Direct client dial of loopback WS backend | **rejected** (`Unsupported resolved address`) — expected policy |
| Same-host public WSS+Noise dial | **FAIL / inconclusive** — libp2p DNS did not reach nginx (no access-log hit); not claimed PASS |
| Off-box WSS+Noise from this Windows workstation | **PASS** (02.11 finish) — hosts override → 46; Identify expected PeerId — see `hc15-finish-20261102/HC15_OFFBOX_WSS_IDENTIFY.md` |
| Signed `https_endpoints` | still **0** live; UNSIGNED candidate ready (`SIGN_AND_PUBLISH.md`) |

## Local regression note

`lost_applied_after_receiver_commit_survives_both_cold_restarts_without_duplicate_history` **FAILED** again (~47s): `direct WSS/Noise peers did not connect through Applied gate: Elapsed(())`. Treat as open flake/bug, not deploy blocker for edge TLS/Upgrade.

## Honesty

- Single-origin **edge + Legacy identity** live on 46.
- End-to-end **WSS+Noise** from an independent Windows client: **PASS** (hosts DNS override; see hc15-finish-20261102).
- Dual-origin / 45 failover: **NOT PASS / deferred**.
- Manifest `https_endpoints` publish: **PENDING** (owner sign; unsigned candidate prepared).
- Browser fingerprint equality: **NOT_TESTED**.
