# HC03 — Transport policy / admission evidence

Date: 2026-10-28. Depends on HC02.

## What landed

| Piece | Path |
|---|---|
| Always-on policy enum | `src/network/transport_policy.rs` |
| Pure dial/listen admission | `src/network/admission.rs` |
| CLI | `--transport legacy\|https-only`, `--https-lab-ports` |
| Config | `Config.transport_policy`, `Config.https_lab_ports` |
| Guards | `P2PNode::start` listen + obfs; `connect_to_peer`; bootstrap/relay filter; mDNS/DCUtR off under HttpsOnly |

## Commands

```text
cargo test --lib admission -- --test-threads=1
→ EXIT=0  (7 tests; includes rejects_raw/ws/quic, good WSS+circuit, lab ports, listen deny, obfs)
Log: target/https-camouflage-validation/HC03/admission_test2.log

cargo test --features https-transport --test https_wss_spike -- --test-threads=1
→ EXIT=0  (HC02 regression)
```

## Behaviour notes

- Denial is pure (no socket). Provenance = `AdmissionDeny::{PolicyDenied,Malformed,FeatureRequired}`.
- HttpsOnly + `--obfs-key` fails at entry/start.
- HttpsOnly without `https-transport` feature fails at entry.
- HttpsOnly still cannot complete a useful `start()` listen until HC04/HC05 provide WSS (raw listen denied) — intentional.
- Seed/relay string candidates filtered before dial; PEX raw cannot elevate under HttpsOnly.

## P01–P06 (policy slice)

| Check | Status |
|---|---|
| Typed policy + migration default Legacy | PASS |
| Validator table raw/ws/wss/circuit/quic | PASS |
| connect_to_peer pre-I/O guard | PASS (unit + code path) |
| listen raw denied under HttpsOnly | PASS |
| No OrTransport raw fallback after deny | PASS (deny returns Err before dial) |
| Runtime WSS swarm under HttpsOnly | TODO HC04 |

## Next

HC04: assemble WSS Noise/Yamux in `P2PNode::start` when policy+feature require it.
