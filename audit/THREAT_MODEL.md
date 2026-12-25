# THREAT_MODEL.md — Adversary Classes and Claims

This document enumerates the adversary capabilities the implementation is meant to defend against, the explicit claims for each, and the explicit non-claims. A reviewer should read this **before** the code, then use it as a checklist while reading.

## A. Passive network observer

**Capability:** sees every byte on the wire between two ME55 peers. Cannot inject, modify, or block.

| Claim | Status | Where |
|---|---|---|
| Cannot read message plaintext. | ✅ | Payload is ChaCha20-Poly1305 ciphertext under a Double-Ratchet message key. |
| Cannot link two messages by content. | ✅ | Each message has a fresh `mk`; ciphertexts are pseudorandom. |
| Cannot tell which DM session a message belongs to. | ⚠️ partial | The DH ratchet pubkey in the header is the same for many messages within a chain — observable correlator. Acceptable in this threat model. |
| Cannot identify the protocol as ME55. | ❌ no | Legacy raw Noise is recognizable. Optional Scramble changes its wire representation. HttpsOnly puts the existing Noise inside TLS1.3/WSS; its public origin and traffic pattern remain observable. None provides browser indistinguishability. See §G and HC09 evidence. |
| Cannot tell who is talking to whom (sender side). | ✅ partial | Phase 5 sealed sender encrypts the sender PeerId inside the envelope; transport-layer observers see only the recipient and an encrypted payload. Subject to the first-contact fallback window (single direct-path send per fresh contact before prekey cache is populated). See INVARIANTS §22. |
| Cannot tell who is talking to whom (recipient side). | ❌ no | Recipient PeerId is in clear in `ProtocolMessage.to` and at the libp2p layer; needed for routing + DHT-mailbox `slot_kad_key`. Hiding the recipient requires onion routing — Phase 6+. |
| Cannot tell how often or how much they talk. | ❌ no | Timing and size are unmodified. Out of scope. |

## B. Active on-path attacker (MITM)

**Capability:** A, plus can drop, modify, inject, or replay packets.

| Claim | Status | Where |
|---|---|---|
| Cannot forge a DM as another peer. | ✅ | Application-layer Ed25519 sig over a domain-separated canonical layout; `verify_strict` rejects malleable encodings. |
| Cannot replay a DM into a different session. | ✅ | AEAD AD includes both peer IDs and the ratchet header; message keys advance per-message. |
| Cannot replay a DM into the same session. | ✅ | Message keys are single-use; the chain advances. Replay either decrypts (and is a duplicate of an already-seen message) or finds the receiving chain past that point. Skipped-key cache caps the window. |
| Cannot tamper with an in-flight message undetected. | ✅ | AEAD authentication. |
| Cannot substitute their own prekey for the responder's. | ✅ | Prekeys are Ed25519-signed by the long-term identity; recipients verify before use. |
| Cannot substitute their own OTPK. | ✅ | Same — Ed25519 sig over `prekey_signing_bytes(pub)`. Reviewer should note the shared domain separator with signed prekeys (see INVARIANTS §3). |
| Cannot MITM the FIRST EVER session between two peers. | ⚠️ partial | Defended only by the assumption that PeerIds are exchanged out of band by the user. If the attacker can manipulate which PeerId the user types, they can MITM. Mitigated by the `safety` command + out-of-band fingerprint comparison. |
| Cannot retroactively decrypt past traffic by compromising a session key. | ✅ | Forward secrecy via the symmetric chain ratchet. |
| Cannot continue decrypting after the next DH ratchet step. | ✅ | Post-compromise security via the DH ratchet. |
| Cannot defeat traffic-analysis-based correlation. | ❌ no | Out of scope. |

## C. Compromised peer (your contact's device)

**Capability:** A + B, plus full control over one endpoint of the conversation.

| Claim | Status |
|---|---|
| Can read all past and future messages of conversations with you. | trivially yes — they're a legitimate endpoint |
| Can impersonate the compromised user to others. | trivially yes |
| Cannot impersonate you to others. | ✅ Your private Ed25519 + X25519 keys are not exposed to the peer. |
| Cannot decrypt conversations between you and a *third* party. | ✅ Per-session keys are isolated. |

## D. Compromised local file system (offline read)

**Capability:** can read every byte under your `<data_dir>/`, including `messages.db` and `identity.json`. Cannot read OS keyring (separate boundary).

> **Platform note (M6, 2026-07-14):** on Linux / other unixes (Ubuntu Touch, headless) there is no reboot-durable OS secret store, so the DEK is a 0600 file `<data_dir>/dek.key` — on those targets adversary **D collapses into E** (reading `data_dir` yields the DEK and therefore history). Windows/macOS (OS keyring) and Android (Keystore-wrapped blob) keep the separate-boundary claim below. See INVARIANTS §12/§13 for the acceptance rationale.

| Claim | Status | Notes |
|---|---|---|
| Cannot decrypt past message history. | ✅ Win/mac/Android; ❌ Linux (= E) | `messages.ciphertext` is AEAD-encrypted under the DEK; DEK lives in OS keyring / Keystore; on Linux in a 0600 file inside `data_dir`. |
| Cannot decrypt queued outgoing messages. | ✅ | Same — `outbox.ciphertext`. |
| Cannot decrypt or forge from ratchet sessions. | ✅ | `ratchet_sessions.state_blob` AEAD-encrypted. |
| Cannot use OTPKs to impersonate. | ✅ | OTPK private bytes AEAD-encrypted. |
| Cannot read your Ed25519 / X25519 long-term keys. | ✅ GUI on Win/mac/Android; ⚠️ GUI on Linux; ❌ servers, CLI | Since 1.0.0 builds with a window seal `identity.json` with a key of the OS key store at the first start. On Linux that key is a 0600 file outside `data_dir`, which helps only when the profile folder alone leaks. The CLI and servers keep the file in plaintext: anyone with disk read there can impersonate the user. A copy of the file made before the upgrade stays plaintext. |
| Cannot tell who you talked to (just from the file). | ❌ no | PeerId columns are plaintext (used as indices). Contact list is in `contacts` table. |
| Cannot tell what's queued for whom (just envelope). | ⚠️ partial | `outbox.peer_id` is plaintext; the *content* is encrypted but the recipient is visible on disk. Note: outbox.peer_id is the RECIPIENT of our outbound queue, not the sender — sealed sender doesn't help here. Phase 5 metadata-privacy work (HMAC the column) would. |

## E. Compromised local user session (online attacker on your machine)

**Capability:** D + can read OS keyring entries scoped to the current user (via legitimate `keyring`-crate-equivalent APIs).

| Claim | Status |
|---|---|
| Cannot do worse than D. | ❌ — they get the DEK on top, so they can read EVERYTHING. |
| Reduced to "control your account = control your communications." | ✅ (this IS the standard threat model boundary; we don't claim to defend further) |

The DEK + identity.json being co-readable by the user-session boundary is intentional. Resisting an online local attacker requires either trusted-hardware enclaves (TPM, Secure Enclave) or interactive passphrase entry on every start — out of scope for v1.

## F. Compromised libp2p / dependency

**Capability:** a malicious or buggy version of `libp2p`, `noise`, `chacha20poly1305`, etc.

| Claim | Status |
|---|---|
| Defended against bugs in `libp2p::noise`. | ❌ no — transport encryption is delegated. We rely on Noise being correct. |
| Defended against bugs in the AEAD or KDF. | ❌ no — we rely on `chacha20poly1305`, `hkdf`, `hmac`, `sha2` being correct. These are widely-used `RustCrypto` crates; a reviewer should verify the versions. |
| Defended against a supply-chain attack adding malicious code. | ❌ no — `Cargo.lock` pins versions but nothing prevents a future `cargo update` from pulling compromised code. Standard Rust ecosystem risk. |

A reviewer focused on supply chain should consider: pinning fewer transitive deps via `cargo vendor`, requiring code-signed releases, etc.

## G. State-level adversary doing DPI / censorship

**Capability:** controls a national-level router; can pattern-match traffic, block by signature, do active probing.

| Claim | Status |
|---|---|
| Cannot identify ME55 traffic by simple signature match. | Not established in general. Legacy Scramble removes the plaintext nonce/Noise opening, but random-looking bytes are not HTTPS. HttpsOnly starts real TLS1.3 with ALPN http/1.1 and carries binary WebSocket inside it; the tested filter and endpoint results are bounded observations, not a universal DPI guarantee. |
| Cannot identify by statistical analysis (entropy, packet sizes). | ❌ no such guarantee. Legacy padding and optional jitter alter lengths/timing, but no measured result here establishes that they defeat a statistical classifier. HttpsOnly adds no cover traffic or browser mimicry; long-lived flows, idle bursts, lengths and correlation remain distinguishers. |
| Cannot identify by active probing. | ❌ no. `scramble_handshake` reads32 bytes and writes its32-byte representative before using the shared obfs_key. F06's real local socket test gets that reply with arbitrary32-byte input and no key. This refutes the former no-response claim; it does not establish a Noise session or break application encryption. Public signed WSS endpoints also deliberately accept bounded unauthenticated HTTP/WS negotiation before Noise authenticates a peer. |
| Cannot block by IP. | ❌ no — IPs are visible at the network layer. |
| Cannot break authentication / confidentiality of traffic they can't block. | ✅ — full E2EE remains. |

For HttpsOnly, a passive network observer sees IP/DNS, the TLS ClientHello including
SNI/ALPN and traffic sizes/timing. The TLS terminator additionally sees the HTTP
path and WebSocket framing; it still lacks application content keys. Relay/keeper
roles expose their existing routing and mailbox metadata. TLS domain validation,
Noise expected PeerId and application commit/ACK are distinct checks.

No lawful same-era browser reference capture was supplied, and browsers are
prohibited in the HC work. Equality with Chrome, Cloudflare or any other browser
deployment is therefore unproven. Rustls parameters, WS rather than page navigation,
domain/IP/ASN/certificate, public probing and connection lifetimes can distinguish
the service. No IP hiding, secret public path, nationwide censorship bypass,
external security audit or physical-device acceptance follows from the local lab.
See `plans/HTTPS_CAMOUFLAGE/evidence/HC09_FINGERPRINT_REPORT.md` and
`tests/https_adversarial_tls.rs` for observations and their scope.

## H. Quantum adversary

**Capability:** has a fault-tolerant quantum computer capable of running Shor's algorithm in practice.

| Claim | Status |
|---|---|
| Passive archival decryption of Hybrid-established content. | Conditional: X25519+ML-KEM establishment combines both contributions; protection assumes ML-KEM and the combiner hold and endpoint secrets are unavailable. P08 defaults to mandatory Hybrid and records the actual suite. Legacy/explicit optional classical traffic has no such claim. |
| PQ authentication or post-compromise recovery. | Not provided: Ed25519/Noise authentication and subsequent X25519 DR steps remain classical; no periodic PQ ratchet is implemented. Active quantum attackers and later endpoint compromise are outside the archival establishment claim. |

## I. Coercion attacker

**Capability:** can compel a user to hand over keys, decrypt past messages, etc.

| Claim | Status |
|---|---|
| Defended against. | ❌ no — there's no deniability, no plausibly-deniable encrypted volumes, no panic-button wipe. |

Out of scope — different design space (plausible deniability, ephemeral devices, etc.).

## J. Compromised group member (Phase 5)

**Capability:** a legitimate member of a group whose device is fully compromised — they have the group's `my_sender_keys` row (their own chain) AND every `their_sender_keys` row (every other member's chain). C plus the group context.

| Claim | Status | Where |
|---|---|---|
| Can read all past and future group messages. | trivially yes — they're a legitimate group member | n/a |
| Can mint messages claiming to be themselves. | trivially yes — they own their chain's Ed25519 signing key | n/a |
| Cannot mint messages claiming to be ANOTHER member of the group. | ✅ | Per-message Ed25519 sig binds to the chain owner's keypair (born with the chain, transmitted in `SenderKeyBundle.verify_pub`). Holding the chain_key isn't enough — forging a sig requires the sign_priv that never travels. See INVARIANTS §24. |
| Cannot forge a MembershipUpdate. | ✅ unless they're the founder | Only the founder's Ed25519 sig is accepted; the founder is a specific named member. Compromising the founder DOES let an attacker push add/remove ops. See INVARIANTS §25. |
| Cannot decrypt group messages after they're removed / leave. | ⚠️ partial | All remaining members rotate their `SenderChain` on the remove/leave event; messages encrypted AFTER rotation use chain keys the departed peer never had. Messages already in flight at the moment of the rotation event remain decryptable by them. Defence-in-depth: other members no longer fan out to the departed peer. See INVARIANTS §26. |
| Can read CONTENT OF MESSAGES FROM OTHER GROUPS that the user is in. | n/a | They don't have the other groups' `their_sender_keys` rows unless they're a member there too. |

**Founder-compromise sub-case.** If the **founder's** device is compromised, the attacker gains MembershipUpdate authority for their groups: they can add Sybils, kick legitimate members, etc. The compromised founder cannot, however, decrypt messages other members exchanged BEFORE the compromise — those used pre-compromise chain keys, and the attacker's cache only contains material from the compromised window. v0 does not implement founder-key rotation as a distinct primitive (would require a CRDT or coordinator vote — design defer to v1).

## K. Untrusted local web page accessing optional IPC (P14)

A web page or another local process may connect to the loopback WebSocket port.
An unauthenticated client receives neither commands nor node events. Handshake
Origin restrictions and a private per-node-session bearer token are both
required; an opaque `null` Origin by itself is not trusted. Connection, request
size/rate and time bounds reduce unauthenticated resource consumption. The
Ubuntu Touch launcher passes the credential through private runtime files, not
URLs, installed assets or logs. Default/Tauri builds do not enable this bridge.

This does not defend against a process with the same sandbox/user privileges
that can read those private files or the node environment, or malicious code
already executing inside the authorised shell. Such a process controls the
endpoint. Protocol tests cover the IPC boundary; device shell packaging/runtime
requires separate acceptance. See INVARIANTS §35.

## L. Delayed, reordered or malicious group state (P05)

A current member may send signed but unusable group state or withhold keys. It
cannot issue a founder roster, authorize another recipient's snapshot, rewind a
chain generation/index or turn durable waiting into an application ACK. Requests
are Noise-peer-bound, signed, nonce/expiry correlated and quota limited. Actual
keys only travel inside existing pairwise DR. Repeated invalid/terminal inputs
still occupy bounded inbox quota until expiry; no unbounded terminal ledger.

A malicious authorized sender can refuse keys or lie about their availability;
availability against that endpoint is not guaranteed. Missing original key
material is explicit history_key_unavailable, with no archive/reconstruction
promise. A fresh current bundle can support later traffic. Founder disappearance
leaves unresolved membership until the original message expiry, with bounded
backoff; another member cannot promote itself to founder. Existing plaintext
group metadata on disk remains visible; new buffered content/request/peer data
uses DEK AEAD. See INVARIANTS §38 and the source/test evidence in COMPLETION_STATUS.

## M. Lost session state and colliding offline bursts (P06)

An authenticated old hello, malformed ciphertext or failed transport cannot reset
a healthy DR. Local automatic repair requires a surviving known-session anchor
and genuine blob loss; changed identity/complete DB loss does not inherit trust.
The two-nonce, signed, Noise-bound exchange proves possession of a fresh checked
X3DH/hybrid root before either replacement. Monotonic generation and durable
commit receipt prevent replay rollback. A malicious endpoint can refuse repair
or claim loss, but cannot forge its counterpart's challenge or key confirmation.

The first losing collision chain has bounded receive-only keys, fixed DH/PN and
original expiry. It cannot send, ratchet forward or resurrect consumed keys.
Expired keys are erased; bounded encrypted keyless markers can classify stale
packets. Repair/frame/pending/branch quotas bound persistent growth. Existing
identity/contact metadata and at-rest metadata tradeoffs remain unchanged.

An initiator uncertain whether Commit applied must retain its candidate and ask
for signed committed status. Missing/negative proof leaves visible uncertainty;
neither timeout nor retry silently rewrites old messages. Prepared old-session
ciphertext remains immutable and may require a new explicit user send. Permanent
peer disappearance can therefore leave one of 16 bounded repair slots unresolved.
P22 external review and P24 physical/network acceptance are not implied here.

## N. Delayed traffic across signed-prekey rotation (P07)

A replaying peer or transport cannot substitute a newer cached DH operand,
change a signed key's validity/generation, transplant a selector, or extend
message/key lifetime. Exact operands and expiry/kind/timestamp are bound by DR
AEAD even in deniable mode; selector/recipient also bind the sealed certificate.
A valid old first packet only applies within its original TTL and retained key
window, subject to the existing healthy-session/replay fences. Old unsupported
hello requires explicit resend, preserving original bytes and history.

An authenticated peer can withhold a fresh bundle and prevent new preparation;
it cannot force a clear-sender fallback or session reset. Fixed 8+1 key quota
refuses excessive early rotation; stale expiry/load cannot expand retention.
Atomic identity replacement and cache transactions avoid mismatched RAM/disk
or generation rollback on the tested write/commit fault boundaries.

The visible selector discloses the recipient's key generation and time window.
A later compromise of a retained recipient secret reveals captured sender
certificates for that key. This is not seal-layer forward secrecy; fixed key
deletion bounds exposure while content has separate DR protection. This work
does not claim 48-hour keeper retention, PQ policy completion, physical device
acceptance or external security review (P12/P13/P08/P24/P22).

## O. Policy downgrade and false suite promotion (P08)

A malicious/stripped bundle cannot silently turn an offered Hybrid establishment
into classical after encapsulation failure. Normal and repair paths use one checked
snapshot and reject invalid PQ before durable content/state/OTPK changes. Mandatory
also checks received/restored/receive-only sessions and prepared mailbox/direct
jobs. Cache capability and policy settings cannot promote old Unknown/Classical
state. Protected suite proofs bind each immutable queued wire, row, recipient and
expiry; transplanted or altered proof fails closed. Capability/Hybrid pins commit
with their authoritative state and survive cache loss. Local deletion of all DB
trust state or an endpoint controlling its DEK remains outside this guarantee.

PolicyUpgrade can replace a known healthy classical session only after signed
cause/two nonce/key confirmation and atomic commit; the previous DR is retained
until then. Lost proof stays unresolved rather than re-encrypting old traffic.
Old repair candidates resolve under their original hash/signature rules without
becoming Hybrid by assertion. An authenticated peer can refuse cooperation or
exhaust its bounded pending exchange, causing denial of service, not downgrade.
No new PQ authentication, PQ ratchet, metadata-hiding or keeper guarantee follows.
See CRYPTO §12F / INVARIANTS §41 and the source/test evidence in COMPLETION_STATUS.

## P. Immutable keeper mailbox metadata and trust (P11 foundation)

Keeper operators see publisher/recipient PeerId, sizes, times and access patterns.
This explicit sender signature is not an opaque SID index and does not hide the
publisher even when the inner envelope uses sealed sender. Message content still
requires endpoint keys. Ed25519 signatures do not provide PQ authentication.
Keeper disk bodies use existing DEK AEAD and HMAC indices; Linux DEK remains a
0600 file alongside the service profile, so service user/root can read it.

Noise-bound requests, signatures, private bounded List/Get, nonces and immutable
tuple/drop/deadline bindings prevent another peer publishing, fetching or ACKing
someone else's records. Quotas bound retention and amplification. A keeper can
still omit, censor or lose records; its signed page cannot prove completeness.
Two independent storage receipts reduce a single-node dependency and remain
different from recipient Applied ACK. Those replicas, runtime activation and
application-commit ACK are P12/P13 work; physical 48h delivery remains P24.

## Summary table

| Adversary | Confidentiality | Authenticity | Forward sec. | Post-comp. sec. | Censorship resist. |
|---|---|---|---|---|---|
| A. Passive observer | ✅ | ✅ | ✅ | ✅ | ❌ (Phase 4) |
| B. Active MITM | ✅ | ✅ | ✅ | ✅ | n/a |
| C. Compromised peer | n/a (legitimate endpoint) | n/a | n/a | n/a | n/a |
| D. Offline disk read | ✅ msg/state/otpk/group-chains (⚠️ Linux: dek.key co-located → = E) | ⚠️ identity.json plaintext in CLI and servers | ✅ | ✅ | n/a |
| E. Online local user | ❌ DEK readable | ❌ | n/a | n/a | n/a |
| F. Bad dependency | depends | depends | depends | depends | depends |
| G. State DPI | ✅ content | ✅ | ✅ | ✅ | No universal guarantee; real TLS/WSS tested against a specified local filter, statistical/probe resistance unproven |
| H. Quantum | conditional Hybrid establishment only (§H) | ❌ PQ auth | no general PQ claim | ❌ PQ recovery | n/a |
| I. Coercion | ❌ no defense | ❌ | ❌ | ❌ | ❌ |
| J. Compromised group member | n/a (legitimate) | ✅ cross-member sig unforgeable | ⚠️ rotation-on-remove best-effort | ⚠️ event-driven, not per-msg | n/a |


## Release 1.0.0 — additions

- **Backup file.** Whoever has the file and the password has the identity and the
  history. The file alone allows offline guessing against Argon2id, so the strength
  is that of the password (10 characters at least, no other check). A restore while
  the old device still runs gives two devices one identity; the program can only
  ask about it.
- **Exhaustion by many.** Per-address and per-peer limits stop one attacker. A
  person with many keys can still fill a keeper, because keys cost nothing: about
  180 fresh ones shut out first contacts and new acquaintances, and about 60 that
  wrote to each other a day earlier shut out everybody, for up to 7 days. Letters
  then stay with their senders, who get a quota error, and go directly or later.
  The rate limits (one letter a second per key, 64 connections per address at our
  nginx) stretch this to minutes, not more. Only a price for a key would end it:
  an invitation, a pass, or a limit that the keeper sees per real address. The keeper stores who wrote to whom and who acknowledged whom for 30
  days, which it could see before as well.
- **Always connected (Android).** When the user turns it on, servers see the phone
  around the clock and every change of its network.

## Integration clarification — 2026-12-15

These statements supersede earlier assumptions about default trust, client TLS,
local migration ordering and GUI acknowledgements; they describe local source,
not deployed infrastructure or independently audited resistance to detection.

- The compiled revocation list rejects compromised PeerIds across address
  sources and after Noise authentication, including an address without a PeerId.
  A different identity at the same IP is not thereby trusted.
- Product GUI enables browser-tls. WSS and manifest downloads share the TLS
  connector, chain/hostname/validity checks, bounded downloads and no redirects.
  TLS metadata, public origins, timing and traffic sizes remain observable.
- Signed discovery is cached and refreshed on expiry; unusable lists fall back
  only to permitted compiled origins. HttpsOnly does not relax into raw TCP.
  There is still just one built-in origin/keeper and one published list URL.
  Compiled discovery does not yet have the signed-list fallback IP protection.
- A durable DEK is validated before DDL and migrations. An unfingerprinted
  database with only an outbox, private OTPKs or group state is not treated as
  empty. The explicit laboratory Ephemeral exception remains disposable.
- Restored identity files get an exact protected current-user Windows DACL,
  removing inherited and explicit grants. This does not encrypt identity.json,
  undo prior disclosure, revoke already-open handles or defend against the
  current account, administrators or an offline filesystem reader.
- OTPK issuance has a durable cap of 4096 unconsumed served keys. Keys remain
  available for the full send window plus envelope lifetime and clock margin;
  the peer cooldown map also has a 4096-entry cap. Quota exhaustion returns a
  signed bundle without an OTPK, preserving the existing hybrid-PQ policy.
  This is a resource bound, not a general denial-of-service defence.
- DM receiver acknowledgement means durable receiver commit, never reading.
  Group GUI create/send/leave acknowledgements mean local durable commit;
  neither enqueue success nor keeper storage receipt is recipient delivery.
- Contact deletion atomically removes contact and local history. It does not
  cancel existing outbox/keeper jobs; confirmation explains this explicitly.

Physical Android lifecycle/background testing, a fresh owner signature and
independent redundant infrastructure remain release acceptance requirements.
