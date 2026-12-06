# HC12 — Security review (self-review + crypto-sentinel)

2026-10-29. Read-only first, then confirmed Medium source fixes. Browsers not used.
No crypto primitive changes for carrier.

Independent review: [HC12 crypto-transport review](b6d38fc7-9088-4d83-87e6-b0447a4d9dd9).

## Self-review ledger

| ID | Sev | Finding | Verdict |
|---|---|---|---|
| HC12-S01 | Critical (ops) | Primary VPS `me55` account running xmrig + reverse shells | **Confirmed** HC13 — blocks live deploy; not a ME55 source bug |
| HC12-S02 | Medium | Nested GuardedTransport layering smell | Confirmed; outer authority+opts enforce production dials |
| HC12-S03 | Medium | HC08-L01 Activity finish→EXIT_SELF | Confirmed native; deferred |
| HC12-S04 | Low | `run-measurements.ps1` PowerShell stderr Stop | Fixed |
| HC12-S05 | Low | Bare OrTransport Noise without Swarm | Documented; Swarm fixtures cover auth |
| HC12-S06 | Info | Lab trust / non-443 | Tightened — see HC12-01/02 resolutions |
| HC12-S07 | Info | Browser equality / uTLS | Correctly NOT claimed |

## crypto-sentinel ledger

| ID | Sev | Finding | Verdict / resolution |
|---|---|---|---|
| HC12-C01 | — | Carrier changed E2EE crypto | **Refuted** |
| HC12-C02 | — | TLS/Noise → false session_repair | **Confirmed clean** |
| HC12-C03 | — | Policy/origin bypass PEX/Kad/Identify | **Confirmed clean** (lab) |
| HC12-C04 | — | Unbounded WS/HTTP allocation | **Confirmed clean** (lab) |
| HC12-C05 | — | Lab trust in production discovery | **Confirmed clean** |
| **HC12-01** | Medium | Production `--https-lab-ports` | **Fixed**: requires `--features https-lab`; refused otherwise in `entry.rs` |
| **HC12-02** | Medium | Lab TLS fields deserializable on `Config` | **Fixed**: `skip_deserializing` + regression test |
| HC12-03 | Medium | Sticky manual Connect authority | **Mitigated** 02.11 — `revoke_explicit` on failed dial; success still sticky |
| HC12-04 | Medium | Signed expiry keeps live sessions | **Residual** (design); documented HC06/HC12 |
| HC12-05 | Low | Connect path helper drift | **Fixed** 02.11 — `NodeCommand::Connect` → `connect_to_peer` |
| HC12-06 | Low | Long seed parse `allow_non_443` | Residual / follow-up |
| HC12-07 | Low | DNS semaphore abandoned lookups | Residual / follow-up |
| HC12-08 | Info | Nested GuardedTransport | Known |
| HC12-09 | Info | No live https_endpoints | Known — HC13 blocked |
| HC12-10 | Info | Browser fingerprint non-claim | Known |
| HC12-11 | Info | INVARIANTS lack HTTPS §§ | Follow-up docs |
| HC12-12 | Info | nginx strips proxy-auth metadata | Template clean |

## Fixes applied (post-review)

1. `Cargo.toml`: feature `https-lab = ["https-transport"]`.
2. `entry.rs`: `--https-lab-ports` without `https-lab` → hard error; flag ignored unless feature on.
3. `config.rs`: `https_lab_ports` / `https_lab_trust_ders` / `https_lab_server_cert_key` use `skip_deserializing` (+ existing skip_serializing).
4. Unit test `lab_tls_and_ports_cannot_be_injected_via_config_json`.

## Residuals (accepted for this package)

- HC12-03 success-path sticky explicit grants until process exit (failed dials revoke).
- HC12-04 established sessions survive signed-origin expiry (new dials gated).
- Ops Critical HC12-S01 / HC13 primary compromise — blocks live publication.
- Nested GuardedTransport smell (HC12-08).

## Follow-ups applied 02.11.2026

5. `gui` → `https-transport` in product Cargo feature graph.
6. `HttpsAuthority::revoke_explicit` + dial-failure revoke in `connect_to_peer`.
7. `NodeCommand::Connect` unified onto `connect_to_peer` (HC12-05).
8. `ops/https/build-product.ps1` release helper.

No Critical/High **source** findings remain open after HC12-01/02.
