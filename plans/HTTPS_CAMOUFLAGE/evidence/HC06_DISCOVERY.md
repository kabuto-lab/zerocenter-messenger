# HC06 — Verified signed discovery and origin authority

Date: 2026-10-29. F03 VERIFIED locally; live publication remains F08.
Evidence root: `target/https-camouflage-validation/HC06/finish-20261029/`.

## Implementation

- `PreparedStartup` resolves verified signed discovery before Swarm construction,
  listening, relay maintenance or any P2P dial. Strict mode never loads raw
  hardcoded defaults, unsigned DNSADDR or cached PEX as origin authority.
- Explicit configured routes remain distinct from signed routes; discovery does
  not mutate Config. Explicit relay/keeper lists take precedence for those roles.
  `--no-default-bootstrap` disables the fetch. Invalid discovery supplies no signed
  routes and leaves queued messages intact. No signed cache is introduced.
- JSON/signature URLs are exact HTTPS URLs with redirects disabled, bounded bodies
  (64 KiB/64 bytes), a 5 s connection bound and 10 s request timeout. Original bytes
  are verified against the existing Ed25519 pin before parsing/canonicalization.
- Additive JSON v1 endpoints have canonical DNS A-labels, exact paths, expected
  PeerId, port 443, unique closed role names, max16 routes/max8 peers. A mailbox
  endpoint requires matching signed keeper capability and unchanged limits.
  Lab trust/ports for the manifest exist only under cfg(test), not runtime settings.
- The final WSS+relay guard authorizes exact host/port/path/outer-hop PeerId before
  I/O, including behavior-generated dials and dial-as-listener. Explicit operator
  connect may grant authority; PEX/Kad/Identify may not. Signed expiry or replacement
  also cancels an in-progress handshake. Expired signatures never become explicit
  authority on restart. A still-valid signed replay remains possible until expiry;
  no monotonic anti-rollback guarantee is claimed.
  An already authenticated connection is not forcibly disconnected at manifest
  expiry; the expiry gate covers new dials and pending handshakes.
- Reservation advertisements are filtered at the transport boundary. Denied raw or
  foreign WSS routes cannot become strict listener addresses. Expiry events for
  previously published routes still propagate after authority revocation.
- Relay recovery accepts up to16 endpoint routes with at most8 distinct peers.
  Mailbox scheduling registers all routes but counts one replica/receipt per PeerId.

## Executed checks

All Cargo runs are offline; after the new test-only direct dependency was resolved,
subsequent runs use `--locked`. Production pin/profile/DEK/crypto were not changed.

| Check | Result | Log |
|---|---|---|
| Feature library compilation | PASS | compile-1.log |
| Native HTTPS discovery/parser matrix | 15/15 PASS | network-bootstrap-1.log |
| Authority exact origin/bounds/expiry provenance | 3/3 PASS | authority-1.log |
| Mailbox route and replica identity limits | 2/2 PASS | route_tests-1.log |
| Relay budget, retry, stale callbacks, multi-connection and alternate-route recovery | 8/8 PASS | relay-recovery-4.log |
| Real TCP no-I/O denial, pending TLS expiry/revocation/caller cancel | 4/4 PASS | origin-authority-1.log |
| Existing production signed manifest through new full validator | PASS; 2 raw seeds, 2 keeper identities, 0 HTTPS endpoints | publication-validator-1.log |
| Typed WSS encoder canonicalizes Example.COM and encodes exact path | PASS | address-tool-1.log |
| Signed startup: verification gate, first TLS byte, expected Noise peer, reservation, DM/ACK; invalid discovery preserves queue | 3/3 PASS | https_discovery_tests-2.log |
| Lab public advertisement is restricted to explicit loopback TLS fixture | 1/1 PASS | ingress_lab_wss-2.log |
| Actual WSS circuit, same-peer secondary endpoint, wrong Noise peer | 3/3 PASS | circuit-4.log |
| Mixed reservation publication/expiry filtering | 1/1 PASS | integration-3.log |
| F01 application and F02 quota/Legacy advertisement regression | 4/4 PASS | integration-3.log (separate failed circuit case was repaired in circuit-4.log) |
| Real nginx DM/ACK, reload, backend outage/queued recovery, one raw+WS identity | 2/2 PASS | nginx-regression-4.log |

The parser matrix includes original-byte forgery, expired/future timestamps,
unsupported version/roles/limits, duplicate/case-equivalent origins, bad path/host/
PeerId/port, JSON/signature mismatch, old/new additive manifests with a frozen
Legacy parser, streamed oversized bodies and both JSON/signature 302 traps with
zero redirect hits. The native fixture asserts TLS1.3 and ALPN http/1.1. No browser.

Initial integration failures (`https_discovery_tests-1.log`, `origin-circuit-1.log`) exposed lab relays advertising their internal
IP-WSS listener and the discovery probe's backend port. The strict guard correctly
rejected those addresses. Corrections publish the actual canonical DNS endpoint;
the authorization checks are retained. These failures are preserved in the logs.

The two-address/same-peer fixture then exposed a real retry bug: concurrent relay
ListenReq operations collide with libp2p's per-peer dial deduplication. The failing
run observed 10 connections to the dead endpoint, no healthy connection and no
reservation (`circuit-debug-1.log`, exit101). Recovery now permits one pending or
active reservation per relay identity, selecting the oldest eligible route after
failure while different peers remain independent. Reservations are counted by
distinct PeerId. The unchanged application assertion passes in `circuit-debug-2.log`
(17.55 s) and all three circuit regressions in `circuit-4.log` (33.25 s). The native
nginx regression passes after this fix too (30.68 s). A missing required method in
the event-only test transport was fixed after `integration-2.log` compile failure.

## Publication boundary

`ops/bootstrap/HTTPS-PUBLICATION.md` and unsigned
`ops/bootstrap/manifest-https.example.json` describe publication. The new
`me55-tools validate-manifest --in PATH` runs the production pin and complete
runtime schema validation. The old signature-only verifier remains available for
provenance records. The public manifest and its signature are unchanged; real
origins/signature publication require F08 smoke checks on both servers.
