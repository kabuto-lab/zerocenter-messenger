# HC09 — TLS/WSS observations and fingerprint boundaries

2026-10-29. F06 completed locally for short/lab scope. Full 30-cold/100-DM/900s
idle remains opt-in (`-Stage Full -QuietPhaseApproved`) and is **NOT claimed PASS**.

Evidence roots:
- `target/https-camouflage-validation/HC09/finish-20261029/manual-short-2/`
- Parser unit captures via `https_measurements` (5/5 PASS)
- Prior pktmon probe: `tools/pktmon-probe/` (0 packets — capture limitation)

## Observers (unchanged)

Public client link sees IP/DNS/SNI/ALPN/timing/lengths. Nginx TLS terminator sees
HTTP Upgrade path. Loopback WS backend is not a public TLS hop. Relay/keeper see
authenticated peers and opaque application ciphertext.

## Executed measurements

| Check | Result | Notes |
|---|---|---|
| Capture/parser unit tests | 5/5 PASS | TLS reassembly, oversize reject, WS header bounds, filtered gateway |
| `smoke_wss_measurement_fixture` | PASS exit 0 | Short fixture only — not Full workload |
| `smoke_legacy_measurement_fixture` | PASS exit 0 | Short fixture only |
| `tls443_filter_rejects_raw_accepts_committed_wss_dm` | PASS exit 0 | Lab filter: raw fails, WSS DM commits |
| ClientHello TLS1.3/h1 only (HC10 security suite) | PASS | `actual_client_hello_offers_only_tls13_h1_and_no_early_data` |
| Browser reference PCAP | ABSENT | Browsers prohibited; equality NOT_TESTED |
| Windows pktmon loopback | 0 packets | Tool limitation; no invented JA3/JA4 |
| Full 30/100/900 | NOT_RUN | Requires reserved quiet phase |

## Claims ledger

| Claim | Verdict |
|---|---|
| Outer hop is real TLS1.3 + HTTP/1.1 WebSocket | OBSERVED (lab + nginx) |
| Application DM delivers over WSS under TLS443 lab filter | OBSERVED (short filter test) |
| Indistinguishable from Chrome→Cloudflare | NOT_TESTED / REFUTED as acceptance claim |
| Hides destination IP / membership | NOT CLAIMED |
| uTLS/H2/ECH required for this package | OUT OF SCOPE (future ADR) |

## Script note

`ops/https/run-measurements.ps1` tripped on PowerShell treating native stderr as
terminating errors; nginx `-V` and cargo progress fixed with Continue/cmd wrappers.
Manual short runs used the built `https_measurements` executable with the same
`ME55_NGINX_EXE` / `ME55_MEASUREMENT_DIR` contract.

## Status

HC09 LOCAL_VERIFIED for short/lab observations. Full performance table deferred.
No browser-equality PASS. Proceed with HC10 closure already recorded.
