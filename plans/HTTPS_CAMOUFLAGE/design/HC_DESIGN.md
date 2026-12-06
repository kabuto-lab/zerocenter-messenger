# HC Design Freeze (HC01)

Frozen: 2026-10-28 after HC00 run `20261028-180605`.  
Authority: `03_DECISIONS_AND_WIRE_CONTRACT.md` + this file. HC02 may ADR only the library adaptation path.

## Carrier sequence

### Direct-to-ingress (client → relay hop)

```text
TCP/443 → TLS 1.3 (WebPKI hostname) → HTTP/1.1 Upgrade → RFC6455 binary WS
  → libp2p multistream → Noise XX (expected PeerId) → Yamux → ME55 substreams
```

### Relayed end-to-end (A ↔ B via R)

```text
A --outer WSS+Noise--> R <--outer WSS+Noise-- B
A ========== inner Noise/Yamux circuit via R ========== B
```

Outer hop is WSS; inner circuit is existing libp2p relay semantics. Scramble is **not** placed before TLS. Application ciphertext/TTL/ACK unchanged.

### Dual-stack server

- Keep raw `/ip4/0.0.0.0/tcp/4001` for explicit **Legacy** only.
- Add loopback WS backend (port chosen at inventory; not assumed free as 4101).
- Nginx exact location → fixed loopback upstream; public advertise only WSS `/dns4/<host>/tcp/443/<Wss(path)>/p2p/<PeerId>`.

## Trust layers (independent)

| Layer | Check | Does not prove |
|---|---|---|
| Discovery | Ed25519 pin + exact bytes + times + bounds | Node up |
| TLS | WebPKI + hostname + time + TLS1.3 policy | ME55 PeerId |
| Noise | expected PeerId | Message commit |
| Application | E2E / PQ / receipts / ACK | Fingerprint camouflage |

## Wire / protocol freeze

| Item | Decision |
|---|---|
| Outer | TLS 1.3 only (no silent TLS 1.2); no 0-RTT for upgrade/app |
| ALPN | Prefer `http/1.1`; HC02 records if candidate cannot set it |
| HTTP | HTTP/1.1 Upgrade only; H2/RFC8441 out of v1 |
| WS | RFC6455 binary; client masks; no per-message compression |
| Path (proposed) | `/me55/transport/v1` — verify no route clash before deploy |
| Multiaddr | Typed `Dns` + `Tcp(443)` + `Wss(path)` + `P2p`; never string-concat |
| DNS placement | **WSS(DNS(TCP))** — hostname preserved for SNI |
| IP-only WSS | Unsupported in first release (0.43 hostname requirement) |
| Feature flag | `https-transport` (Cargo) reaches GUI / Android / Linux relay |
| uTLS / Chrome clone | Explicitly **out of scope** for PASS; HC09 measures only |

## TransportPolicy

```text
enum TransportPolicy { Legacy, HttpsOnly }
// HttpsPreferred deferred unless full fallback UX+matrix exists (not required for DoD)
```

### HttpsOnly

- Only signed/explicit-owner WSS :443 (+ circuits through them).
- No raw TCP/Noise, Scramble-as-outer, QUIC, public `ws://`, mDNS, DCUtR listen.
- Raw/PEX/Kad/Identify/CLI candidates rejected **before I/O** by ultimate guard.
- Unavailable ingress → degraded visible state + durable queue; **no raw fallback**.
- Policy switch closes established raw conns before claiming strict-active.
- Settings persisted separately from secrets; same effective policy on Windows+Android.

### Precedence

1. Explicit operator endpoint overrides (validated struct)  
2. Persisted `TransportPolicy`  
3. Signed discovery `https_endpoints` (after verify)  
4. Defaults: **Legacy** until HC13 dual live ingress verified; then new client builds default **HttpsOnly**. Missing field migration → Legacy (deterministic), documented.

## Discovery startup order

```text
persisted policy
  → fetch/verify signed manifest (HTTPS, no cleartext/cross-origin redirect)
  → validate/canonicalize https_endpoints + roles
  → build RelayRecovery + SeedRecovery + keeper routes from effective set
  → allow dial/listen
```

Additive JSON v1 field `https_endpoints[]`: `{peer_id, host, port, path, roles[]}`.  
Legacy parsers ignore unknown field. Cap ≤16 endpoints, ≤8 distinct peers.  
PEX never elevates keeper roles.

## Ingress / quotas

- One process: raw 4001 + loopback WS; same PeerId/profile/DEK.
- Advertise only public WSS external addr (never loopback/0.0.0.0).
- Edge limits on real client IP / trusted proxy chain; backend peer/global quotas retained.
- If libp2p sees all as loopback upstream: document boundary + load test; do not disable quotas.

## Budgets (initial; change only with evidence)

| Resource | Limit |
|---|---|
| DNS | 5s |
| Full dial (TCP+TLS+WS+Noise) | 30s (TLS≤10, WS≤10 inside) |
| HTTP headers | 16 KiB |
| WS frame / assembled message | ≤1 MiB; send chunks ≤64 KiB |
| Pending / connection | ≤1 MiB + bounded events |
| Negotiating conns | client ≤8 |
| Reconnect | backoff + jitter, cap 75s |
| Edge idle | ~180s with ping ~15s (measure) |
| Android FGS | existing ≤10 min; no extension via ping |

## Typed errors

`policy_denied`, `endpoint_missing`, `dns_failed`, `tcp_failed`, `tls_certificate_invalid`, `tls_policy_mismatch`, `ws_upgrade_rejected`, `peer_mismatch`, `ingress_unavailable`, `cancelled`.  
TLS failures must not surface as BadAEAD / session_reset.

## Library adaptation (only open internal fork → HC02)

Primary candidate: `libp2p-websocket` 0.43.x compatible with libp2p 0.53.2.  
If insufficient: (1) minimal vendored patch with upstream hash/license, or (2) thin Transport adapter on rustls + tokio-tungstenite. **Pick one.**

## Explicit non-goals (v1)

H2 WS, uTLS browser impersonation, domain fronting, cover traffic, replacing Noise with WebPKI, Scramble-before-TLS, ephemeral DEK flags, new messaging backend, wiping profiles.
