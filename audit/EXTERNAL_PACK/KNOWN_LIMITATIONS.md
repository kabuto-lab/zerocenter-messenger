# Known limitations

What we already know is weak or open at commit `13532c2`. A reviewer should
confirm or deepen these rather than only rediscover them. Fuller text:
[THREAT_MODEL.md](../THREAT_MODEL.md), [SELF_AUDIT.md](../SELF_AUDIT.md).

## At rest and local

- `identity.json` is plaintext. Anyone who copies the profile folder gets the
  long-term Ed25519 and X25519 keys and can act as the user. This is the single
  biggest at-rest exposure and is accepted in the current threat model.
- On Linux and Ubuntu Touch the DEK is a 0600 file next to the database, so a
  disk copy also opens the encrypted rows. Windows, macOS and Android use the OS
  secret store.
- The long-term ML-KEM-768 key is not rotated. A later theft of the device opens
  the post-quantum part of every past session that used it.
- At-rest row AEAD does not bind the row's own primary key, so an attacker who
  can write the database can swap two rows of the same kind. By design.

## Denial of service (the R8 focus)

These are the exposure of a relay or keeper, and of any node, to a stranger with
free identities. F01 to F07 come from reading; each has an ignored test in
`tests/security_redteam.rs`, see the R8 report for which ones were run. See R8 findings F02 to F07 and the gossipsub advisory.

- The keeper reader pool is global with no idle timeout, so silent streams can
  starve it (F02).
- A node sets no libp2p connection limits and keeps a 24 hour idle timeout (F03).
- Keeper quotas are per recipient and per publisher but identities are free, so a
  few dozen fill a victim's inbox or the whole store for seven days (F05).
- The relay allows 16 circuits in total and 4 per peer, each up to an hour, so one
  address with several identities can hold them all (F04).
- `List` at a keeper decrypts and verifies whole records on the single event-loop
  thread (F06); all cryptography runs on that one thread (INVARIANTS §18).
- Group recovery and repair have a small fixed number of slots that a stranger
  can occupy (F07).
- `libp2p-gossipsub` 0.46.1 has four published remote DoS advisories
  (RUSTSEC-2026-0534/0535/0536/0537); the node subscribes to a global topic, so
  any connected peer reaches that code.

## Metadata

- R8-F01: a stranger can send a sealed envelope that only claims to come from a
  chosen peer and tell from the refusal reason whether the recipient has a
  session with that peer. A silent, repeatable contact-graph oracle. The fix is
  to make every pre-session refusal on the sealed path return one uniform reason.
- The recipient PeerId is always in clear; who receives, and traffic size and
  timing, are not hidden.

## Transport and discovery

- WSS mode hides the protocol inside TLS 1.3 but not the traffic pattern, and it
  is not browser-indistinguishable.
- The browser TLS profile is a fixed Chromium build; it must be refreshed as
  Chrome moves, or it becomes a distinguisher (see the vendor README).
- QUIC is disabled in the shipped build. The quinn advisories in `cargo audit`
  are lockfile-only and not reachable; DNS (`hickory`) is reachable.

## Dependencies

- `cargo audit` on this commit reports advisories in crates that ship (gossipsub,
  hickory, serde_json, libsqlite3-sys, rustls 0.23) and in crates that are only in
  the lockfile (quinn, h2 0.3, rustls 0.21, rustls-webpki 0.101, ring 0.16).
- Vendored `libp2p-websocket` and `soketto` were checked in R8: upstream archive
  hashes match and upstream plus `upstream.patch` reproduce the vendored source
  exactly.
