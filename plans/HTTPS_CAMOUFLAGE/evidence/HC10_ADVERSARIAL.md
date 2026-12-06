# HC10 — Adversarial / negative suite

2026-10-29. F06 continued after Codex stop. Evidence:
`target/https-camouflage-validation/HC10/finish-20261029/`.

## Compile gate

Prior F06 leave-behind: `BoundedTransport<O>` poll error path `.boxed()` required
`O: Send`. Fixed in `src/network/https_transport/negotiation.rs`.
`cargo check --locked --offline --features https-transport` → exit 0
(`compile-fix-send-1.log/.exit`).

## Executed suites

| Suite | Result | Log |
|---|---|---|
| `https_adversarial_tls` | 4/4 PASS | carrier-tls-suite-1.log |
| `https_carrier_adversarial` | 8/8 PASS | carrier-tls-suite-1.log |
| `https_negotiation` | 3/3 PASS | negotiation-5.log/.exit |
| `https_transport_errors` | 3/3 PASS | security-errors-regression-1.log |
| `https_transport_security` | 8/8 PASS | security-errors-regression-1.log |
| lib `f06_*` (PEX/Identify/Kad/mDNS/DCUtR) | 2/2 PASS | discovery-f06-2.log/.exit |
| lib `lost_applied_after_receiver_commit_*` | 1/1 PASS, 13.30s | lost-applied-1.log/.exit |

Combined carrier+TLS command exit 0. Lost-Applied retained exact wire SHA-256,
single history row after both cold restarts, TLS-first carriers, no session repair.

## Negatives covered

- Expired/future certs; 302/307/200HTML/invalid Accept/giant headers → no Noise, no redirect I/O
- IPv6/raw/plain WS/QUIC/encoded paths denied before socket I/O
- Scramble keyless probe still replies (threat-model corrected earlier)
- WS: giant advertised frames, text frames, masking role, assembled overflow, short-write 64KiB bound, pong cannot reset cap
- Negotiation: 8 cold dials, 9th no socket; shared listen upgrades; 7 circuit permits leave outer dial() reserve
- Late discovery: cached PEX no authority; Kad/mDNS/Identify/PEX/DCUtR-style dials → PolicyDenied or immediate no-address; zero TCP accepts
- Lost Applied after durable commit survives dual cold restart without duplicate history

## Honest gaps

- Bare OrTransport Noise completion without Swarm poll loop is not used as a
  PASS criterion (Swarm fixtures cover authenticated paths). Dial-time budget
  reserve is what this step locks.
- Process-wide OS handle/RSS census and Full 30/100/900 measurement are HC09;
  short measurement is fixture-only.
- Live dual-origin / production capacity remain F08.

## Status

HC10 LOCAL_VERIFIED for the executed matrix above. Proceed F07.
