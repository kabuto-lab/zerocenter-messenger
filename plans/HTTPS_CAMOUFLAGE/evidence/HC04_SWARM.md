# HC04 — Swarm WSS integration evidence

Date: 2026-10-28.

## Landed

- `P2PNode::start` branches on `TransportPolicy::HttpsOnly` + feature `https-transport`:
  - WSS(DNS(TCP))+Noise+Yamux via `build_wss_noise_yamux` / `tls_for_node`
  - **No** outer `with_dns()` on WSS path (SNI preserved)
  - Legacy path unchanged (`build_legacy_swarm` + Scramble + `with_dns`)
- HttpsOnly skips raw public listen; lab WSS listen when `https_lab_server_cert_key` set
- Config lab fields: `https_lab_trust_ders`, `https_lab_server_cert_key`

## Tests

```text
cargo test --features https-transport --lib https_wss_node_tests -- --test-threads=1
→ EXIT=0  two_p2p_nodes_establish_over_wss
Log: target/https-camouflage-validation/HC04/node_wss4.log

cargo check --features https-transport → EXIT=0
```

## Honest gaps (not claimed PASS)

| Item | Status |
|---|---|
| Bidirectional application DM / ratchet ACK over WSS | **NOT RUN** this step (connection only) |
| Forced relay circuit over WSS | **NOT RUN** |
| Group onboarding over WSS | **NOT RUN** |
| Public nginx ingress | HC05/HC13 |
| Feature-off legacy e2e suite re-run | deferred (compile check done earlier HC02) |

## Next

HC05 local ingress templates + loopback WS role; then HC06 `https_endpoints` discovery.

## FINISH F01 — in progress (2026-10-28)

Baseline HEAD: `6036ab936fef5f260ca5b0804da3a3a9df5416ee`; existing dirty work retained.
Source snapshot and initial status: `target/https-camouflage-validation/HC04/finish-20261028/`.
New application fixtures: `tests/https_application.rs`, `tests/https_circuit.rs`.
These exercise actual P2PNode history, hybrid establishment, recipient commit ACK,
receiver transaction failure, immutable retry bytes/expiry, cold group membership,
outbound-only relay clients and the expected Noise identity. Runtime results pending.

Source audit found that the upstream WS carrier also accepts plain WS, whereas
NodeCommand::Connect bypasses the helper admission check. A guard around the full
WSS+relay transport is required before strict-mode acceptance. Existing connection
tests alone do not demonstrate this property. TLS1.3/ALPN and dial-side WS limits
are being made explicit; earlier cap and hostname claims require revalidation.

### FINISH executed results

Logs below are in `target/https-camouflage-validation/HC04/finish-20261028/`.
All commands used `--locked --offline`; no browser or production endpoint was used.

| Command (cargo test) | Result | Log |
|---|---|---|
| `--features https-transport --test https_application -- --test-threads=1 --nocapture` | PASS 2/2, exit 0 | `application-4.log` |
| `--features https-transport --test https_circuit -- --test-threads=1` | PASS 2/2, exit 0 | `circuit-1.log` |
| `--features https-transport --test https_transport_security -- --test-threads=1 --nocapture` | PASS 8/8, exit 0 | `security-2.log` |
| `--lib -- --test-threads=1` (feature off) | PASS 383/383, exit 0 | `legacy-lib.log` |
| `--test two_node_e2e dm_bidirectional_and_second_message -- --test-threads=1 --nocapture` (feature off) | PASS 1/1, exit 0 | `legacy-dm.log` |

Application assertions cover persisted recipient history and delivery ACK, first
hybrid DM/reply/second ratchet message, failed receiver SQLite transaction (no
premature ACK), unchanged retry wire and original expiry, cold third group member
and group payload. Circuit tests use outbound-only clients and also reject a
wrong expected Noise PeerId, followed by a positive control at the same endpoint.
The fixture distinguishes outbox IDs from history IDs; an initial fixture failure
was corrected without changing application delivery code.

The complete composed WSS+relay transport now has a final admission guard, including
`dial_as_listener` and listen paths. A pinned vendored websocket patch enforces
TLS1.3, ALPN http/1.1, no early data, both-direction receive limits, 64 KiB send
chunks, binary-only stream data and bounded HTTP headers. The hostname negative
case now reaches a real localhost TLS listener. Earlier wrong-host DNS failure
and dial-side-cap claims are superseded by these tests. On Windows, oversize
HTTP request rejection may finish with a TCP reset; its test requires bounded
failure without 101, while ordinary malformed/path requests require 400/404.

Remaining package work includes trusted-origin authority (F03), explicit proxy
listener advertisement/quota behavior (F02), stage deadlines and broader failure
tests (F06). These are not implied by F01 application PASS.
