# CHANGE_MAP — module ownership & implementation order

## New / extended modules (proposed names; verify no collision)

| Module | Role |
|---|---|
| `src/network/transport/` | Build TCP / WSS / MaybeScrambled stacks; feature-gated |
| `src/network/transport_policy.rs` | `TransportPolicy`, admission guard, candidate filter |
| `src/network/https_endpoint.rs` | Parse/validate/canonicalize endpoint + Multiaddr |
| `src/network/bootstrap.rs` | Additive `https_endpoints`; strict HTTPS fetch (no bad redirects) |
| `src/core/config.rs` | Persist policy; CLI/env; reject invalid combos |
| `src/core/node.rs` | Wire transport builder; rebuild recovery after discovery |
| `src/core/relay_recovery.rs` | Preserve WSS prefixes on retry/reservation |
| `src/core/seed_recovery.rs` | Order: discovery before first dial; filter seeds by policy |
| `src/cli.rs` / `src/entry.rs` / `src/mobile.rs` | Unified config path Windows+Android |
| `src/gui/` + `dist/app.js` | Minimal diagnostics / policy status (no redesign) |
| `ops/bootstrap/` | nginx location, systemd notes, publish scripts |
| `gen/android/**` | Feature flags only; no FGS contract change |
| tests + `target/https-camouflage-validation/HC*` | Evidence |

## Dial / listen admission sites (ultimate guard required)

- `P2PNode::start` transport construction / listeners  
- `NodeCommand::Connect` / `connect_to_peer`  
- `ConnectionEstablished` / PEX writeback  
- Behaviour: mDNS, Kad, Identify, request-response returned addrs  
- `RelayRecovery::dial_*` / maintain  
- `SeedRecovery` dials  
- `mailbox_*` `add_peer_address` / send_request  
- CLI bootstrap overrides  

High-level filters feed the guard; they do not replace it.

## Implementation order

HC02 carrier spike → HC03 policy guard → HC04 swarm integrate → HC05 local ingress → HC06 signed discovery → HC07 recovery → HC08 platforms → HC09–HC12 quality → HC13 live → HC14 artifacts → HC15 acceptance.

## Acceptance ID traceability (primary)

| Area | IDs |
|---|---|
| Carrier/TLS | T01–T10 |
| Policy | P01–P06 |
| Relay/discovery | R01–R06, D01–D06 |
| Mailbox/app | M01–M06 |
| OS/fingerprint/release | O01–O06, F01–F04, B01–B07 |
