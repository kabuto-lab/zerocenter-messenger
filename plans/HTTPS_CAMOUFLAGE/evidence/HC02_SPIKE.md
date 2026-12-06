# HC02 — Carrier spike evidence

Date: 2026-10-28 Europe/Moscow. Agent session continuation.  
Baseline: HC00 run `20261028-180605`. Feature: `https-transport`.

## Decision (closes D02)

**Chosen implementation:** upstream `libp2p-websocket` **0.43.2** (via `libp2p` 0.53.2 feature `websocket`).  
No vendored patch required for duplex/TLS/hostname/path/1 MiB cap/zero redirects.

| Item | Value |
|---|---|
| Crate | `libp2p-websocket` 0.43.2 |
| Outer stack | `WSS(DNS(TCP))` → Noise XX → Yamux |
| Path | `/me55/transport/v1` (`Protocol::Wss`) |
| Frame cap | `ws.set_max_data_size(1 MiB)` dial+listen |
| Redirects | `ws.set_max_redirects(0)` |
| TLS | rustls via libp2p-websocket (`with_safe_default_protocol_versions`) |
| Lab trust | temporary CA + leaf (rcgen); never in production roots |
| Production client | `websocket::tls::Config::client()` (webpki roots) |

## Code

- `src/network/https_transport/{mod,endpoint,policy}.rs`
- `tests/https_wss_spike.rs`
- `Cargo.toml` feature `https-transport = ["libp2p/websocket"]` + dev-dep `rcgen`

## Commands / exit codes

```text
cargo test --features https-transport --test https_wss_spike -- --nocapture --test-threads=1
→ EXIT=0  (3 passed: wrong_hostname_rejected, wss_request_response_payload_digest, wss_swarm_ping_roundtrip)
Log: target/https-camouflage-validation/HC02/20261028-spike/test9.log

cargo test --features https-transport --lib https_transport
→ EXIT=0  (4 unit tests)
Log: target/https-camouflage-validation/HC02/20261028-spike/lib_https_transport.log

cargo check   # feature off baseline
→ EXIT=0
Log: target/https-camouflage-validation/HC02/20261028-spike/feature_off_check.log
```

## Acceptance mapping (spike scope)

| ID | Result | Note |
|---|---|---|
| T01 WSS dial/listen | **PASS** | Swarm ConnectionEstablished ~15–30 ms |
| T02 Noise+Yamux | **PASS** | ping RTT ~0.5 ms; request_response echo |
| T03 Bidirectional digests | **PASS** | 4099 B + 65553 B SHA-256 match |
| T04 Wrong hostname | **PASS** | TLS handshake EOF before Noise |
| T05 max_data / no redirect | **PASS** | set in `build_wss_noise_yamux` |
| T06 TLS1.3 policy | **PARTIAL** | rustls safe-default versions; no live Wireshark dissection this run |
| T07 Feature-off compile | **PASS** | `cargo check` without feature |
| T08 Android/Linux targets present | **PASS** | rustup: aarch64-linux-android, aarch64-unknown-linux-gnu installed; full APK deferred HC08/HC14 |
| T09 PCAP dissection | **NOT RUN** | `tshark` absent; `PktMon.exe` present but no admin capture performed — see EXTERNAL_BLOCKERS |

## Limits enforced

| Direction | Mechanism | Cap |
|---|---|---|
| Client receive | `WsConfig::set_max_data_size` before dial | 1 MiB |
| Server receive | same config on listen swarm | 1 MiB |
| Redirect follow | `set_max_redirects(0)` | 0 |

## Non-claims

- No claim of browser JA3/uTLS indistinguishability.
- No production WebPKI leaf used in spike (temp CA only).
- Spike module not yet wired into `P2PNode::start` (HC04).

## Next

HC03 typed admission + ultimate dial/listen guard before I/O.
