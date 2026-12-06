# Self-Audit Findings (2026-05-18)

## Methodology

Walked each of the 21 invariants in `audit/INVARIANTS.md` against the source, located the
claimed enforcement sites in `src/`, and stress-tested the suggested attacks mentally
(and against the in-tree tests where applicable). Then read `src/network/scramble.rs`,
`src/network/mailbox.rs`, the relevant slices of `src/core/node.rs`, the full ratchet
and X3DH modules, the storage layer, the signed envelope, and the identity loader.
Finally cross-checked `audit/CRYPTO.md` and `audit/README.md` against the current
code paths (Phase 4c.1 NTOR shipped, frame padding shipped, jitter shipped, DHT
mailbox shipped).

Most invariants are correctly enforced. The serious finding is in the obfuscation
layer's NTOR-derived ChaCha20 keying: the same `(key, nonce)` is used for BOTH
directions, producing identical keystreams and a textbook two-time-pad situation
on the obfs envelope when both peers transmit. The on-wire confidentiality of
message content is unaffected because Noise XX still sits above the obfs layer,
but the obfs layer's own indistinguishability claim does not hold against an
observer who captures both directions. Several smaller defense-in-depth and
documentation issues are also flagged. No issue rises to "exploitable plaintext
recovery against E2EE today" — the headline finding is a hardening defect, not
an E2EE break.

## Findings

### F1: ScrambleStream's NTOR derivation uses one (key, nonce) for both directions → keystream-reuse two-time-pad on the obfs envelope

**Severity:** High
**Location:** `src/network/scramble.rs::scramble_handshake` (lines 614–634); construction
of both ciphers in `ScrambleStream::with_jitter` (lines 229–246).

**Description.** After the elligator2 / X25519 handshake, both peers HKDF a single
44-byte OKM from `shared_secret || obfs_key` and split it into ONE `(chacha_key[32],
chacha_nonce[12])` pair. Both `ScrambleStream::out_cipher` and `in_cipher` are then
initialized with the SAME `(key, nonce)`:

```rust
let out_cipher = ChaCha20::new(key.into(), nonce.into());
let in_cipher  = ChaCha20::new(key.into(), nonce.into());
```

Concretely: on a bidirectional connection, peer A's outbound and peer B's outbound
XOR their respective plaintexts against the SAME keystream bytes. An observer who
captures both directions of a TCP connection just XORs the two captures position-by-
position and recovers `plaintext_A XOR plaintext_B` — the classic two-time-pad attack.

**Impact.** The obfuscation layer's stated goal (per `audit/INVARIANTS.md` §17 and
`audit/THREAT_MODEL.md` §G) is that a DPI box sees "only pseudo-random bytes" — i.e.
the wire is computationally indistinguishable from random. With keystream reuse,
the XOR of the two directions is NOT random: it equals `pt_libp2p_dialer XOR
pt_libp2p_listener`, where both sides are running structured Noise XX + yamux +
multistream-select traffic with substantial known / partially-known content
(fixed-size handshake messages, length-prefixes, protocol-negotiation strings).
A statistical adversary can:
1. Detect that the two directions share a keystream (the XOR will look like
   structured-protocol-XOR-structured-protocol, not random-XOR-random).
2. Recover at least the partially-known prefixes (Noise XX msg-1 begins with a
   32-byte X25519 pubkey; XOR-ing the directions and subtracting known structure
   gives the other side's pubkey).
3. Identify the underlying protocol as libp2p-Noise-XX from the XOR signature alone.

This defeats the headline censorship-resistance claim of the Phase 4c.1 NTOR
work. The frame-padding work (Phase 4c.2) doesn't help — same-length frames
in both directions still produce a recoverable XOR. E2EE of message content
is unaffected (Noise XX above us is correctly keyed), but the obfs layer's
contract is broken.

Note the existing tests `roundtrip_in_memory`, `wire_bytes_are_not_plaintext`,
`ntor_handshake_roundtrips`, etc., all exercise UNIDIRECTIONAL traffic (one
writer, one reader). The defect doesn't surface in unit tests; only a
bidirectional or full Noise-XX integration test would catch it.

**Recommendation.** HKDF-expand 88 bytes (or two separate expansions) into two
direction-distinguished `(key, nonce)` pairs. Standard practice (TLS, Noise,
WireGuard, Obfs4): use info strings like `"chacha-key-nonce-c2s"` and
`"chacha-key-nonce-s2c"` to derive distinct keying for dialer→listener and
listener→dialer. Initialize `out_cipher` from the role-appropriate key/nonce
and `in_cipher` from the other.

**Status — RESOLVED in code (confirmed 2026-06-08, swarm round 2).** The NTOR
derivation now produces direction-separated keystreams (`derive_ntor_keystream_pairs`,
info strings `ME55-chacha-d2l-v1` / `ME55-chacha-l2d-v1`), and
`ntor_derives_distinct_per_direction_keystream_pairs` passes — the two-time-pad is
gone. **Residual:** `audit/INVARIANTS.md` §17 still documents the old `zc-chacha-*`
constants → doc-drift tracked as **F27**.

---

### F2: ScrambleStream does not validate X25519 shared-secret for low-order / all-zero output

**Severity:** Low
**Location:** `src/network/scramble.rs::scramble_handshake` (line 614).

**Description.** `x25519_dalek::x25519(my_priv, their_pub)` is used as a free
function. The 2.x free function does not reject low-order public keys — if a
peer (or active MITM at the obfs layer) supplies an elligator2 representative
that decodes to a low-order point, `shared_secret` will be all-zeros or another
low-order constant. HKDF then derives the keystream from `0^32 || obfs_key`,
which is a constant for any fixed obfs_key. Per-connection key freshness is
lost on that connection — the keystream becomes a deterministic function of
the (pre-shared) obfs_key.

**Impact.** The forward-secrecy property of the obfs envelope (each session
gets a fresh keystream so a compromised `obfs_key` doesn't let a passive
recorder decrypt past sessions) collapses for any connection whose ephemeral
landed on a low-order point. Confidentiality of message content is unaffected
(Noise XX above), and an attacker without `obfs_key` still can't decrypt the
obfs envelope. The elligator2 `Randomized` decoder is generally biased toward
prime-order-subgroup points, so in practice this is unlikely to occur from
honest peers, but it can be deliberately induced by an MITM that intercepts
the 32-byte representative.

**Recommendation.** After `x25519(my_priv, their_pub)`, check whether
`shared_secret == [0u8; 32]` and either abort the handshake with `io::Error`
or proceed with a domain-separated tag in the HKDF so the failure mode is
documented and distinguishable. Combined with F1's per-direction key fix,
this hardens the obfs envelope against active manipulation.

---

### F3: `load_otpk_private` does not gate on `consumed_at`, enabling session-wipe on first-message replay

**Severity:** Medium
**Location:** `src/storage/store.rs::load_otpk_private` (line 539);
`src/core/node.rs::bootstrap_responder_and_decrypt` (line 1508);
`src/core/node.rs::process_incoming_dm` (line 1466).

**Description.** `load_otpk_private(id)` returns the encrypted private bytes as
long as the row exists, regardless of whether `consumed_at` has been set. The
row is only physically removed by `delete_otpk(id)`, which runs AFTER
`decrypt_first_message` succeeds (line 1567–1573).

Combined behavior: if Bob's in-memory session for Alice is somehow gone
(restart with corrupt persisted blob, DEK rotation, or even a Bob crash
between `bootstrap_responder_and_decrypt` and `persist_session`) AND a
replay of Alice's first message arrives before garbage-collection runs,
`bootstrap_responder_and_decrypt` will:
1. `load_otpk_private(id)` succeeds (row still there).
2. Re-derive the same SK.
3. Build a fresh `RatchetState::new_responder` and `self.sessions.insert(peer, session)` —
   **overwriting any in-memory session** that may have been restored.
4. Decrypt the first message (succeeds — same SK as original).
5. `persist_session` writes the fresh state, overwriting any newer chain
   state previously persisted.
6. `delete_otpk` runs.

If Alice's chain has advanced past message 0 in the meantime, Bob's now-
overwritten session can no longer decrypt Alice's in-flight messages —
all of Alice's subsequent traffic fails AEAD until both sides restart
the session via a fresh prekey fetch.

§2's transport-peer cross-check requires the replay to come from Alice's
transport-level PeerId or via the mailbox `provider == alice` path, so a
random attacker cannot trigger this. But a benign Alice-initiated retry
(network duplicate, mailbox redrop of an already-direct-delivered message),
hitting a Bob whose session state is missing in-memory but had been
persisted, can lose chain synchronization.

**Impact.** Self-inflicted DoS triggered by a legitimate retry path, not a
remote attack. Recovery requires both sides to start a new session.

**Recommendation.** In `load_otpk_private`, return `None` when `consumed_at IS
NOT NULL`. Equivalently, in `bootstrap_responder_and_decrypt`, refuse to
re-bootstrap if a session already exists for that peer (in-memory or
persisted); fall through to the normal `decrypt_and_store` path, where AEAD
failure will be reported but the existing chain is preserved. The current
fallback of "AEAD will fail and they'll re-handshake" is correct in spirit
but loses chain state along the way.

---

### F4: Mailbox poll can fan-out unbounded duplicate `pending_recvs` entries before the prekey response arrives

**Severity:** Low
**Location:** `src/core/node.rs::process_incoming_dm` (lines 1491–1505); the poll
tick at `poll_mailbox_slots` re-querying the current slot every cycle.

**Description.** `poll_mailbox_slots` re-queries the current slot every
`POLL_TICK_SECS` (line 1273-1276). Each fetched record arrives via
`handle_mailbox_record_result` → `process_incoming_dm`. If Bob doesn't yet
have a session and hasn't cached Alice's prekey, every fetch appends the
payload to `pending_recvs[alice]` and (after the first) is a no-op on the
prekey fetch because `inflight_prekey_fetches` has Alice. There is no
de-duplication of `pending_recvs` entries — the same payload can land in the
queue arbitrarily many times across poll cycles.

When the prekey response finally arrives, `process_pending` iterates the
full vec, bootstraps once, then runs `decrypt_and_store` N-1 more times,
each producing an AEAD-failure warning. Memory is bounded by Kad TTL (records
expire) but the queue can grow to dozens of duplicate entries during the
fetch-pending window.

**Impact.** Not exploitable, just noisy. A misconfigured mailbox-poll cadence
plus a slow prekey-fetch response amplifies log spam by orders of magnitude.

**Recommendation.** Dedupe `pending_recvs.entry(peer)` insertions by hashing
the `ct` field (or the full `EncryptedPayload`), and cap the per-peer queue
length at a small constant (e.g. 16) with oldest-first eviction.

---

### F5: `process_incoming_dm` does not check `ProtocolMessage::is_expired` before bootstrapping a session

**Severity:** Low
**Location:** `src/core/node.rs::process_incoming_dm` (lines 1420–1506);
`src/protocol/message.rs::is_expired` (line 227).

**Description.** The envelope has a `ttl` field and `is_expired()` checks
`current_timestamp() > timestamp + ttl`, but no code path in `node.rs` calls
it. A signed envelope from a year ago with `timestamp = old_now` is accepted,
parsed, the signature verified, and (if no session yet) used to bootstrap a
fresh responder ratchet. This is particularly relevant to the mailbox path:
old drops fished out of the DHT before Kad TTL expires can drive responder
bootstrap.

**Impact.** Slow rejection of stale traffic; processing cycles wasted on
messages that semantically should be dropped at the envelope layer.
Combined with F3 (session-wipe on first-message replay), an old mailbox
drop fetched after a Bob-side state loss could overwrite a fresh session
with a year-old one.

**Recommendation.** After `proto_msg.verify()` succeeds, immediately check
`proto_msg.is_expired()` and drop with a `debug!` if so. Tighten the
allowed `ttl` ceiling (currently 7 days; consider rejecting envelopes whose
`timestamp` is more than a few minutes in the future to defend against
clock-skew abuse).

---

### F6: `cli::run_cli_with_handlers` is run in a `tokio::spawn`-blocked context, leading to `futures::executor::block_on` inside handler closures

**Severity:** Informational
**Location:** `src/main.rs` lines 118, 137, 145, 152, 160, 175 (and others).

**Description.** Each CLI handler closure invokes
`futures::executor::block_on(cmd_tx.send(...))` to push a `NodeCommand` to
the node-loop task. Using `block_on` inside a function that may itself be
called from a tokio task (the line reader) is a well-known footgun — it
nests two executors and can deadlock under load. It does not surface here
because the CLI line reader runs on its own thread, but the pattern is
fragile against future refactors.

**Impact.** None today. Future-risk: a refactor that moves CLI input into
the tokio runtime would deadlock.

**Recommendation.** Replace the synchronous `block_on` calls with either a
`tokio::runtime::Handle::block_on` (when on a worker thread) or rewrite
the CLI to be fully async. Best long-term: use `try_send` and panic /
error on full so the deadlock is loud.

---

### F7: Tracing logs emit `info!("Identify from {}: {:?}", peer_id, info)` which dumps the full identify payload

**Severity:** Informational
**Location:** `src/core/node.rs::handle_behaviour_event` (line 670).

**Description.** The `identify` protocol payload contains the peer's public
key, listening addresses, agent string, and protocol set. None of it is
secret per se (it's exchanged in the clear at the libp2p layer), but
emitting it at `info!` means it appears in any remote log aggregator
configured at INFO level. The same applies to `identify::Event::Received`
logged via `info!` with the full `Debug` of `info`.

INVARIANTS §19 commits to keeping "PeerIds, error context, and outbox events"
at info but NOT plaintext. This log line goes further than the invariant
permits — it leaks network-topology metadata (listening addresses) that a
remote log aggregator can use to map who's behind which IP.

**Impact.** Metadata leak only, no plaintext exposure.

**Recommendation.** Downgrade these `info!` lines to `debug!` and replace
the `{:?}` formatter with explicit field selection (peer_id + protocol
list, omitting addresses). Same applies to the `Sent`, `Pushed`, and
`Error` arms — currently all at `info!`.

---

### F8: Outbox is drained EVEN when it was already mailbox-published, leading to duplicate plaintext delivery

**Severity:** Informational
**Location:** `src/core/node.rs::try_send_or_queue` (lines 828–854);
`drain_outbox_for` (line 883); `publish_mailbox_drop` (line 1083).

**Description.** When Alice sends to a disconnected Bob, `try_send_or_queue`
calls BOTH `outbox_add` and `publish_mailbox_drop`. The mailbox publish
encrypts and advances the ratchet state by one message (header.n = 0). When
Bob comes online later (direct connection), `drain_outbox_for` rehydrates
the plaintext from the outbox and feeds it back through `try_send_or_queue`,
which now sees Bob connected and goes through `encrypt_and_send_existing`.
This produces a SECOND ciphertext (header.n = 1) with the same plaintext.
Bob therefore receives the same plaintext twice — once via mailbox
(`header.n = 0`), once via direct (`header.n = 1`). The ratchet correctly
decrypts both because they're under different mks.

**Impact.** UX duplicate: a user sees the same DM twice in `history` and
twice on the terminal. INVARIANTS §21's claim of "ratchet's `try_skipped`
cache silently dedupes" is not what actually happens — the two ciphertexts
are at different chain positions, both decrypt cleanly, both are stored
via `store_message`. No `try_skipped` involvement.

**Recommendation.** Either:
1. On successful direct-delivery, find and delete any matching pending
   mailbox_drops row (best for the "they came back to us" case).
2. On successful mailbox-delivery, delete the matching outbox row (best
   for the "they fetched from DHT" case — but the sender can't know).
3. Dedupe at the recipient's `store_message` call by a content hash within
   a short time window.

At minimum, fix INVARIANTS §21 to reflect reality (the two paths produce
two distinct ciphertexts at distinct chain positions, both decrypt, both
are stored).

---

### F9: `decrypt_first_message`'s in-memory session is left partially installed if AEAD fails after `self.sessions.insert`

**Severity:** Low
**Location:** `src/core/node.rs::bootstrap_responder_and_decrypt` (lines 1556–1574);
`decrypt_first_message` (line 1580).

**Description.** `bootstrap_responder_and_decrypt` inserts the new session
into `self.sessions` BEFORE attempting decrypt. If `decrypt_first_message`
returns false (AEAD failure on the first message — possible if the
attacker substituted a malformed `ct` or if `pn` was tampered), the
freshly-inserted session is NOT removed; it sits in memory with no
chain-state. Subsequent legitimate messages from the same peer will
short-circuit `restore_session_if_persisted` (since `self.sessions` has
the entry) and try to decrypt under the broken session.

**Impact.** A single bad first-message after a state-loss event can wedge
the in-memory session until restart. Requires the attacker to land
either a valid Alice-signed-but-tampered-ciphertext message or a
network glitch corrupting Alice's legitimate first message in transit.

**Recommendation.** Move `self.sessions.insert(peer, session)` to AFTER
`decrypt_first_message` returns true. If decrypt fails, drop the new
session and leave the slot empty so the next legitimate first-message
attempt can re-bootstrap cleanly. Alternatively, on failure, also
remove the persisted session blob so a restart starts cleanly.

---

### F10: Documentation: `audit/CRYPTO.md` §11 describes ScrambleStream as a "Phase 4a stub" that is "not wired into libp2p yet"

**Severity:** Informational
**Location:** `audit/CRYPTO.md` §11 (lines 360–371).

**Description.** This entire section is stale. Phase 4b wired the transport,
Phase 4c.1 added NTOR, Phase 4c.2 added frame padding, and Phase 4c.2′
added IAT jitter. None of this is reflected in `CRYPTO.md`. The text says
"two independent ChaCha20 keystreams (one per direction)" which is what
the implementation SHOULD do but currently does NOT (see F1) — and the
text says "Nonce currently passed as a constructor argument" which is
true of `ScrambleStream::new` but is no longer how the production code
path acquires its nonce (NTOR derivation, see `scramble_handshake`).

A reviewer reading `audit/CRYPTO.md` would conclude the obfs layer is
much simpler than it is, and would miss the F1 keystream-reuse defect
since the doc claims "two independent" streams.

**Impact.** Doc accuracy. A real reviewer following CRYPTO.md as their
spec would not catch F1 because the doc CLAIMS the correct behavior.

**Recommendation.** Rewrite §11 to describe the actual Phase 4c.1 NTOR-
style handshake, the elligator2 representable-keypair retry loop, the
HKDF info string (`"ME55-ntor-v1"` + `"chacha-key-nonce"`), the
44-byte OKM split into `(key32, nonce12)`, the frame-padding scheme
(`FRAME_QUANTUM = 256`, `MAX_PENDING_BYTES`, `MAX_PAYLOAD_PER_FRAME`),
and the opt-in jitter. Cross-reference INVARIANTS §17 explicitly.

---

### F11: Documentation: README's "no further trivial compile-time issues" caveat is fine but the build-status line "48/48 tests pass" is out of date

**Severity:** Informational
**Location:** `audit/README.md` line 26.

**Description.** README claims "48/48" tests as of 2026-05-17. The user's
memory says the head-of-tree commit is `be3b607` with "49/49 tests" and
that Phase 4c.2 framing WIP has a known test deadlock in working tree.
The README is one commit behind reality and doesn't mention any in-flight
work. A reviewer arriving at the audit pack should know the working
tree state, not just the last-good HEAD.

**Impact.** Reviewer might run `cargo test` on a non-clean working tree
and see a deadlock, then mistake it for a fresh finding.

**Recommendation.** Bump the test count, add a "Working tree state"
section that distinguishes shipped-on-main from WIP-in-progress, and
point at the README/MEMORY notes about the Phase 4c.2 framing deadlock.

---

### F12: `outbox.peer_id` is plaintext but the column is otherwise INTEGER-keyed; consider HMAC'ing

**Severity:** Informational
**Location:** `src/storage/store.rs` outbox schema (line 144); INVARIANTS §15
already acknowledges plaintext recipient PeerIds.

**Description.** `outbox.peer_id` is BLOB and stored in clear; index
`idx_outbox_peer` is built on it. THREAT_MODEL §D admits this leak
("the *content* is encrypted but the recipient is visible"). It's
documented as a known caveat, not a bug. But a partial mitigation
exists: HMAC the PeerId under the DEK and store the HMAC instead.
Queries by-peer become "compute HMAC(peer) then SELECT WHERE
peer_hmac = ?". Same query performance, no peer-id leak on disk read.

**Impact.** Defense-in-depth gap, already documented.

**Recommendation.** Not urgent. Track for Phase 5 sealed-sender or
metadata-privacy work.

**Status — ACTIONED (2026-05-22).** `outbox.peer_id` now stores
`HMAC-SHA256(DEK, "ME55-outbox-peer-v1" || peer_id)` instead of
the raw PeerId (`store.rs::outbox_peer_tag`). The HMAC is deterministic
so the by-peer equality lookup and `idx_outbox_peer` index are
unchanged; it is one-way, which is sufficient because `drain_outbox_for`
always already holds the `PeerId`. A `PRAGMA user_version`-gated
migration re-tags rows from pre-F12 databases on first open. Two tests
added (`outbox_peer_id_is_hmac_tagged_at_rest`,
`outbox_peer_id_migration_retags_legacy_rows`).

---

## Invariants verified clean

- **§1 — Domain separators are distinct** between `ME55-dm-v1`,
  `ME55-prekey-v1`, `ME55-rk-v1`, `ME55-x3dh-v1`,
  `ME55-x3dh-otpk-v1`, `ME55-safety-v1`, `ME55-mailbox-v1`,
  `ME55-mailbox-drop-v1`, `ME55-ntor-v1`. No collisions; no
  call to `Identity::sign` or `keypair.sign` without a domain separator
  was found.

- **§2 — Transport-peer cross-check** is enforced at
  `src/core/node.rs::process_incoming_dm` lines 1446–1454. The mailbox
  path (§21) routes through the same function with the provider PeerId
  as the transport-attribution argument, so the check applies there too.

- **§4 — AEAD nonce uniqueness per `mk`** is correctly maintained.
  `aead_encrypt`/`aead_decrypt` use zero nonce; every `mk` is one-shot
  via `kdf_ck` per message. Skipped-cache hit on `try_skipped` removes
  the entry before returning, so a single `mk` cannot be re-derived.

- **§5 — `MAX_SKIP` bound** is enforced at
  `src/crypto/ratchet.rs::skip_message_keys` line 312 via the
  `until.saturating_sub(self.nr) + skipped.len() > MAX_SKIP` check, plus
  the post-loop oldest-first eviction loop at line 333. Tested by
  `too_many_skipped_returns_error`. `header.n = u32::MAX` correctly
  triggers the error path.

- **§6 — AAD bindings** include `ratchet_ad(sender, recipient) ||
  header.to_aad_bytes()` on both encrypt and decrypt sides; the peer-ID
  ordering is consistent across the encrypt site at
  `src/core/node.rs::encrypt_and_send_existing` and the decrypt sites
  in `decrypt_first_message` / `decrypt_and_store`.

- **§7 — OTPK pop atomicity** uses a single `UPDATE ... RETURNING`
  in `pop_unused_otpk`. SQLite serializes via the database-level
  write lock; concurrent callers cannot both get the same row.

- **§8 — Consume-on-publish semantics** verified at
  `src/storage/store.rs::pop_unused_otpk`; the consume happens
  unconditionally on UPDATE.

- **§9 — At-rest encryption coverage**: `store_message`, `save_session`,
  `add_my_otpk`, `outbox_add`, and `mailbox_drop_record` all route
  through `encrypt_at_rest` before INSERT. Tests
  `*_is_encrypted_at_rest` confirm the raw blobs don't contain
  plaintext markers and start with `AT_REST_VERSION = 1`. No bypass
  INSERT path was found by grepping `INSERT INTO messages|outbox|
  ratchet_sessions|my_otpks|mailbox_drops` in the source.

- **§10 — Decrypt-failure handling**: `decrypt_at_rest` returns `Err`
  on AEAD failure (line 271). `load_session` propagates with `?`.
  `get_messages`, `get_recent_messages`, `get_conversation`,
  `outbox_get_for`, `mailbox_drops_due_for_republish` all use
  `filter_map` to skip on Err with `tracing::warn!`. No silent
  garbage substitution; the test
  `message_with_wrong_dek_is_skipped_not_errored` confirms.

- **§11 — At-rest AAD is empty** (line 235, 269 in `store.rs`).
  Documented trade-off; no row-context binding. Acknowledged.

- **§12 — DEK is keyring-only** (`src/crypto/keyring.rs`). No
  `std::fs::write` or other persistence path touches DEK bytes.

- **§13 — identity.json plaintext** (`src/core/identity.rs::save`)
  is the documented exception.

- **§14 — Bootstrap parse** is enforced at
  `src/core/node.rs::parse_bootstrap_addr` (line 289).

- **§15 — Outbox DEK encryption** (not wire AEAD) verified at
  `outbox_add` (line 568) — uses `encrypt_at_rest`, the local DEK,
  not any wire-layer key.

- **§16 — In-memory pending state is volatile** confirmed: all of
  `pending_sends`, `pending_recvs`, `cached_otpks`,
  `inflight_prekey_fetches`, `pending_provider_queries`,
  `pending_record_queries` are `HashMap`/`HashSet` fields with no
  persistence.

- **§17 — ScrambleStream wiring** is structurally in place; the
  enforcement sites listed in the invariant exist as described.
  But see F1: the *correctness* of the keying is the issue, not
  the wiring.

- **§18 — Sync crypto on the event loop** — noted as a DoS surface,
  not enforced; status unchanged.

- **§19 — No plaintext in tracing logs at `info!`** — `info!` /
  `warn!` lines in `src/core/node.rs` contain only PeerIds, counts,
  and error strings. The plaintext lines were correctly downgraded
  to `debug!`. The `println!` lines that render `🔓 {}: {}` are
  deliberate UI output (out of scope). See F7 for the related
  identify-payload concern, which is metadata-not-plaintext but
  arguably crosses the invariant's spirit.

- **§20 — `--gui` build-time switch** at `src/main.rs::run_gui`
  with `#[cfg(feature = "gui")]` arms (lines 261–273).

- **§21 — Mailbox encryption + dedup** — encryption and signature
  are correctly reused via `ratchet_encrypt_and_wrap` and
  `process_incoming_dm`. The §21 transport-attribution argument
  holds: a provider for `slot_kad_key(victim, slot)` can only place
  records at `drop_kad_key(victim, that_provider, slot)`, so the
  §2 cross-check transitively prevents impersonation. BUT the
  "silently deduped by ratchet's `try_skipped` cache" claim is
  inaccurate (see F8): the two ciphertexts arrive at different chain
  positions, both decrypt cleanly under different mks, both are
  stored, and the user sees a duplicate.

## Doc accuracy

- `audit/CRYPTO.md` §11 is the most stale section — describes a Phase 4a
  stub that no longer matches the code. See F10 for the rewrite
  recommendation.

- `audit/INVARIANTS.md` §21 "Suggested attack" trio is excellent but the
  body's "silently deduped by the ratchet's `try_skipped` cache" claim
  is incorrect; the actual dedup is by AEAD failure on the second
  attempt (when same-position) or by both messages decrypting and being
  stored (when different chain positions). See F8.

- `audit/INVARIANTS.md` §17 paragraph "Per-connection key + nonce
  (Phase 4c.1 — NTOR-style hidden handshake)" describes deriving "a
  fresh ChaCha20 `(key, nonce)`" — singular. It does not state that
  the same `(key, nonce)` is used in BOTH directions. A careful
  reader would not necessarily conclude F1 from this text alone, but
  someone implementing-from-spec would build the buggy version. The
  doc should make the per-direction split explicit (and the impl
  should match).

- `audit/INVARIANTS.md` §10 — "`decrypt_at_rest` returns Err" is
  correct, but "`load_session` propagates the error up" is slightly
  misleading at the caller side: `restore_session_if_persisted`
  converts the Err into a `false` return and logs a `warn!`, which
  effectively treats the session as missing. A DEK rotation will
  cause silent session-wipe behavior even though the invariant text
  reads as if errors propagate to the user.

- `audit/README.md` build-status line "48/48 tests pass" is one
  commit behind. See F11.

- `audit/CRYPTO.md` §3 — "Storage: AEAD-encrypted private bytes,
  plaintext public + signature." Correct. But the §3 line "consumption:
  atomic SQL UPDATE ... RETURNING" pairs with §7 / §8 — together they
  are correct, but the audit pack does not flag F3 (the
  `load_otpk_private`-ignores-`consumed_at` quirk). Worth adding a
  note: "the `consumed_at` column is GC-only; physical row deletion is
  the security-relevant event."

- `audit/THREAT_MODEL.md` row G ("State DPI") claim "Cannot identify
  ME55 traffic by simple signature match" with status "⚠️
  partial — once ScrambleStream is wired (Phase 4b), naive matching
  fails" — the wording reads as if Phase 4b is still pending. Phase
  4b/4c.1/4c.2/4c.2′ are shipped per INVARIANTS §17. Update to "✅
  via ScrambleStream when `--obfs-key` is supplied, subject to F1".

# Self-Audit Round 2 — Cognitive Swarm (2026-06-08)

**Methodology.** Three Workflow-orchestrated rounds (ENTITY §9.1): domain sentinels
(`crypto-sentinel`, `wire-protocol-architect`, `storage-migration`, `network-transport`)
raised candidate findings against `INVARIANTS.md`/`CRYPTO.md`; each was then
adversarially verified by 3 independent `red-team` agents under distinct lenses
(correctness / downgrade / reproduce). A finding is **CONFIRMED** only at quorum
≥2/3 "not-refuted". 24 confirmed across the three rounds (1 Critical, 9 High,
7 Medium, 5 Low, 2 Info). Raw verifier transcripts: session task outputs
`wa5zwap8a` (R1), `wup2n4b6i` (R2), `w94tym2wo` (R3). Remediation sequencing:
`plans/MASTER_PLAN.md` (work-packages WP-G…WP-D).

**Remediation status — WP-G (F19/F20/F21/F22/F23) IMPLEMENTED 2026-06-08.** Per
`plans/WP-G-SPEC.md`, 9 steps landed: founder write-once (`group_upsert` + CreateGroup
precheck), `their_sender_watermarks`/`group_leave_watermark` + atomic `user_version 1→2`
migration, megolm `gen` rotation counter + `SenderChain::rotated()`, signed
`SenderKeyDistribution` (`canonical_skd_bytes`/`verify_skd`, anti-re-attribution), and the
node arms (SKD chain-identity replay gate via the unit-tested `skd_gate_decision`, Leave
epoch gate). `cargo test --lib` = 159/159; aarch64-linux-android cross-build green.
**Residual:** the composed gate is verified at the unit level (primitives + pure
`skd_gate_decision`); a full two-node end-to-end group-replay integration test is a
follow-up (needs M2+ multi-node harness).

**Remediation status — WP-W (F13/F17) IMPLEMENTED 2026-06-08.** Per `plans/WP-W-SPEC.md`:
identity capability-signing (`prekey_capability_signing_bytes`/`sign_prekey_capability`);
`PrekeyResponse.suites`+`capability_sig`; responder signs the offered-suite assertion;
initiator verify (`capability_consistent` bit↔field + signature) makes a stripped
`pq_prekey`/`otpk` fail closed; TOFU pin (`is_pq_downgrade`, reusing persisted pq-prekey)
rejects a cross-session PQ downgrade; `pq_mandatory` config flag (`--pq-mandatory`, default
OFF) closes the full-strip-to-legacy gap by rejecting no-PQ responses. `cargo test --lib`
164/164; aarch64 cross green. **Residual:** `/ME55/prekey/2.0.0` protocol-id cutover deferred
(the `pq_mandatory` app-level reject already fails closed); flipping `pq_mandatory` default to
ON is the recommended pre-release cutover (one-line, a deployment decision). F13 stays Medium.

**Remediation status — WP-K (F14/F31/F32/F33) PARTIAL 2026-06-08** (`plans/WP-K-SPEC.md §8`):
- **F14 DONE** — fail-closed DEK + generation-fingerprint gate (trial-decrypt-before-seed). Committed.
- **F32 DONE** — offline-outbox path persists the session before queuing the ciphertext (closes the
  F16-class reuse window there).
- **F31 PARTIAL** — rotation *mechanism* done (`rotate_signed_prekey` current/previous + zeroize + gen,
  serde). **Activation (F31b: wire-carried `x3dh_identity_pub` DH2 operand + responder current/previous
  trial + the rotation scheduler) is DEFERRED** — it changes the core X3DH handshake + first-message
  wire format and requires a 2-node integration test the lib suite can't provide. Until F31b lands the
  signed prekey still does not rotate (F31 not closed); design captured in WP-K-SPEC §8.
- **F33 — ACCEPTED v1 LIMITATION**: the long-term identity key has no rotation/revocation; a compromise
  is unrecoverable. A signed `KeyTransition` record (new key signs over old, OOB-distributed) is the
  documented future remedy. Disclosed here per the §33 finding.

**Remediation status — WP-N (F29/F30/F35) 2026-06-08** (`plans/WP-N-SPEC.md`):
- **F29 PEX-eclipse — FIXED (core):** `peer_cache` gains `source`/`dial_direction`/`subnet24`;
  `peer_cache_recent_good` re-serves OUTBOUND-dialed peers only, ≤3 per /24 (`subnet24_of`); `trim`
  evicts inbound before outbound; the node tags each `ConnectionEstablished` by direction (relayed
  circuits are not re-served). An inbound Sybil flood can no longer poison cold-start. **Seed re-rank
  (manifest > PEX) DEFERRED** — moot while `MAINTAINER_PUBKEY` is the zero placeholder (signed tier
  dead); the outbound-only filter is the active eclipse defense (WP-N-SPEC §7).
- **F35 min_client_version — FIXED:** `bootstrap::client_below_floor` (pure, unit-tested) compared at
  the manifest-success arm; warns when the client is below the floor, and `--enforce-min-version`
  (default off) refuses such a manifest's bootstraps. The field was previously inert.
- **F30 open-relay — BOUNDED (reframed):** a public relay is inherently open (a per-peer ACL would
  break the legitimate M3 path). `relay::Config` now caps `max_circuit_bytes` (was 0 = unlimited →
  a free amplifier) + circuit duration + per-peer reservation/circuit counts. Open-relay semantics
  accepted; amplification bounded.
- `cargo test --lib` 174/174; aarch64 cross green.

**Remediation status — WP-R (F15/F16) 2026-06-08** (`plans/WP-R-SPEC.md`):
- **F15 — FIXED:** `ratchet::try_skipped` now decrypts against a borrowed reference and removes the
  cached one-shot key ONLY on AEAD success (peek → decrypt → remove-on-Ok). A forged/garbage
  ciphertext at a skipped `(dh, n)` no longer evicts the legitimate key (regression test
  `forged_skipped_message_does_not_evict_cached_key`).
- **F16 — FIXED:** `persist_session` now returns `bool`; every send-critical emission site persists
  the advanced ratchet state BEFORE the ciphertext leaves the host and ABORTS on persist failure —
  `encrypt_and_send_existing`, `deliver_kind_to_member` (the per-member group fan-out, the site the
  WP-R verify flagged), megolm `group_send` (sender-chain save before fan-out), and the offline
  `try_encrypt_offline` path. A reload can no longer reuse a `(message_key, zero-nonce)` pair.
  Receive-side `persist_session` calls remain advisory. `cargo test --lib` 175/175; aarch64 cross green.

**Remediation status — WP-S (F18/F24/F25/F36) 2026-06-08** (`plans/WP-S-SPEC.md`):
- **F18 — FIXED:** the F12 outbox-peer-tag backfill loop and the `PRAGMA user_version = 1` bump now
  run inside a single `conn.unchecked_transaction()` … `tx.commit()`, so a crash mid-loop leaves the
  DB either fully-old (no bump) or fully-tagged (bump) — never half-migrated. The `user_version` gate
  stays authoritative; composes with the WP-G(1→2)/WP-K(2→3)/WP-N(3→4) ladder.
- **F24 — FIXED:** mailbox ACKs are now recipient-authenticated. The recipient publishes a 64-byte
  Ed25519 signature over canonical bytes `(recipient_pid, sender_pid, slot, SHA-256(wire_ciphertext))`
  under the new domain separator `ME55-mailbox-ack-token-v1` (`mailbox::ack_token_signing_bytes` /
  `drop_discriminator`, both unit-tested). `handle_mailbox_ack_result` looks the drop up via the new
  `store::mailbox_drop_by_id`, recovers the recipient verifying key from the inline-multihash PeerId,
  recomputes the discriminator, and `verify_strict`s BEFORE `mailbox_drop_ack` — so a forged ACK and a
  cross-drop replay (same hour-bucket slot, different ciphertext → different discriminator) both fail
  closed and republishing continues. The signed value is reused for the session-keyed ACK. Pure
  `verify_mailbox_ack_token` with forge / wrong-key / cross-drop / malformed tests.
- **F25 — FIXED:** all four mailbox-drop `kad::Record` put sites set
  `expires = now + DEFAULT_DROP_TTL_SECS`; republish (1800s ≪ 7d) refreshes it so the record never
  lapses while the sender republishes. Residual (accepted): foreign-node TTL clamp unverified.
- **F36 — FIXED:** the hourly cleanup tick now calls `evict_idle_sessions`, dropping in-memory ratchet
  sessions whose truthful on-disk `updated_at` (F16/F32) is older than `SESSION_IDLE_EVICT_SECS` (7d),
  persisting once more before drop and only evicting on persist success. Losslessness:
  `restore_session_if_persisted` reloads on outbound use, and `poll_mailbox_slots` now enumerates
  sessions from disk via `persisted_session_ids` (resident → in-memory `session_id`; non-resident →
  derived transiently from the persisted blob without re-populating the map), so an evicted-but-idle
  peer keeps having its session-keyed slots polled — closing the inbound-loss hole the verify lens
  flagged. New store getters `all_session_peer_ids` / `idle_session_peer_ids` (both tested). `cargo
  test --lib` 182/182; aarch64 cross green.

**Remediation status — WP-D (F26/F27/F28/§27 + Windows-ACL) 2026-06-08** (`plans/WP-D-SPEC.md`):
- **F26 — FIXED:** sealed-sender `HKDF_INFO` renamed `chacha-key-nonce` → `ME55-sealed-key-nonce-v1`,
  landing the sealed layer in the `ME55-*-v1` namespace. Domain-separator change (alters the derived
  key) — free pre-release. Tests `sealed_hkdf_info_is_namespaced_and_pinned` (pins the new tag value
  AND proves it derives a different key than the old tag) + `sealed_roundtrip_under_new_info`.
- **F27 — FIXED:** the NTOR info strings are now named consts `NTOR_INFO_D2L` / `NTOR_INFO_L2D`
  (+ `NTOR_HKDF_SALT`) in `scramble.rs`, used by `derive_ntor_keystream_pairs` and cited verbatim in
  INVARIANTS §17 (the stale doc-only `zc-*` names are corrected to the actual `ME55-*` constants and
  cross-referenced to the const, so code and doc cannot drift again). No behaviour change.
- **F28 — FIXED (regression lock):** `deniable_sealed_mismatched_inner_sender_fails_ratchet_aead`
  (`protocol/message.rs`) constructs a real deniable-sealed envelope claiming a false sender, asserts
  `verify_sealed` returns that claimed pid unchecked (the deniability), then proves the message —
  encrypted under the genuine Alice↔Bob ratchet — FAILS AEAD when decrypted under Bob's session for
  the impersonated Charlie, with the genuine session as the passing control. Locks that authenticity
  rests on the established session, not the sealed sender field.
- **§27 doc — DONE:** §27 extended to cover the `PrekeyResponse`-level `pq_prekey` strip (not just the
  first-message `ml_kem_ct`), recording the WP-W resolution (capability pin + TOFU `is_pq_downgrade` +
  `pq_mandatory` cutover) and the honest first-contact 1.0.0 residual.
- **Windows owner-only DACL — FIXED:** `identity.rs::save` now applies an `icacls /inheritance:r
  /grant:r <user>:F` owner-only DACL under `#[cfg(windows)]` (dependency-free), failing closed like
  the Unix `chmod 0600`, so INVARIANTS §13 (user-account boundary = identity boundary) holds on
  Windows. `#[cfg(windows)]` test `identity_file_is_owner_only_on_windows` (no inherited ACEs / no
  Everyone / no BUILTIN\Users) passes on Windows. `cargo test --lib` 186/186; aarch64 cross green.

### F20: Group founder takeover via unconditional `CreateGroup` upsert
**Severity:** Critical · **Quorum:** 3/3 · **WP-G**
**Location:** `src/core/node.rs:2651-2694` (CreateGroup arm); `src/storage/store.rs:1162-1168` (`group_upsert` `ON CONFLICT DO UPDATE SET founder_pid`).
**Description.** The CreateGroup arm calls `group_upsert` unconditionally; on conflict it overwrites the stored `founder_pid`. Any current member (who legitimately knows the 32-byte `group_id`) sends a `CreateGroup` self-signed with their own pid + themselves in `members` — all three checks (sig verifies, sender==founder_pid, self∈members) pass — and the locally-stored founder authority is silently clobbered. The attacker then issues `MembershipUpdate`s (remove the real founder, add sybils) that every victim accepts (verified against the now-poisoned `founder_pid`). Epoch is also reset to 0, defeating §25.3 monotonicity. The `MembershipUpdate` arm is correctly hardened — the asymmetry IS the bug.
**Recommendation.** `founder_pid` write-once per `group_id`: `group_get`-precheck and reject if a row exists with a different founder (`INSERT OR IGNORE` for founder_pid; never lower epoch).

### F21: SenderKeyDistribution installs a Megolm ReceiverChain with no index watermark (chain rewind / replay)
**Severity:** High · **Quorum:** 3/3 · **WP-G**
**Location:** `src/core/node.rs:2775-2814`.
**Description.** The SKD handler installs `ReceiverChain::from_bundle` unconditionally — no check that `bundle.index`/`chain_key` advances past the locally-stored chain. Existing chain state for `(group_id, sender)` is overwritten wholesale, resetting `next_index` and clearing the skipped cache → forward-only receiver chain is rewound, breaking replay-resistance (`MessageKeyMissing` no longer holds).
**Recommendation.** Persist a per-`(group_id, sender)` `(epoch, index)` watermark; reject any bundle not strictly newer.

### F22: SenderKeyDistribution ignores the bundle `epoch`
**Severity:** High · **Quorum:** 2/3 · **WP-G**
**Location:** `src/core/node.rs:2775-2815` (`epoch: _`).
**Description.** The arm binds `epoch: _` and never compares it to the recipient's current group epoch; the only gate is membership. No monotonicity on epoch or index. (Same root as F21 — install lacks a watermark.)
**Recommendation.** Reject SKD whose epoch < current group epoch; bind install to the recipient's currently-held epoch.

### F23: `Leave` is replayable → persistent denial-of-membership
**Severity:** High · **Quorum:** 3/3 · **WP-G**
**Location:** `src/core/node.rs:2816-2852`.
**Description.** The Leave arm verifies `leaver_sig` (signed over canonical bytes incl. epoch) but then ignores the epoch and unconditionally removes + rotates. Since `group_member_add` is idempotent, an attacker who captured a member's earlier signed Leave can REPLAY it to evict that member again after every re-add. INVARIANTS §25 "dropped without state mutation" does not hold here.
**Recommendation.** Track per-`(group_id, member)` last-applied Leave epoch; reject a Leave whose epoch ≤ stored.

### F19: GroupControl has no per-message version lever; `SenderKeyDistribution` is unsigned
**Severity:** Low · **Quorum:** 3/3 · **WP-G**
**Location:** `src/protocol/group.rs:156-196` (`#[serde(tag="op")]`).
**Description.** GroupControl evolution shares the DM protocol-id with no distinct version field, and the `SenderKeyDistribution` variant carries no signature, so a field-set drift cannot fail-closed.
**Recommendation.** Version the group-control domain separator (`ME55-group-ctrl-v2`) + add `ver: u32` (`#[serde(default)]`); sign SenderKeyDistribution.

### F13: PQ-X3DH downgrade fails OPEN — `pq_prekey` strip from the unsigned PrekeyResponse
**Severity:** High · **Quorum:** 2/3 · **WP-W**
**Location:** `src/network/behaviour.rs:43-60`; `src/core/node.rs:1144-1168` (initiator), `2403-2465` (responder).
**Description.** `pq_prekey` is an optional, independently-signed field inside an UNSIGNED `PrekeyResponse` aggregate. A MITM (or pre-Phase-2 / malicious responder) deletes it; the initiator silently falls back to classical 2-DH and the responder derives the classical SK — both converge, AEAD succeeds, session establishes with zero PQ protection, undetectable to both. §27's downgrade-safety proof covers only stripping `ml_kem_ct` from the FIRST MESSAGE (which fails closed via info-tag divergence); the PrekeyResponse-level strip is out of that scope. There is no signed "I support PQ" advertisement to compare against.
**Recommendation.** Fold a transcript hash over the full received PrekeyResponse (incl. `pq_prekey` presence) into the X3DH HKDF info/salt so a stripped response yields a different SK and fails closed; OR a signed capability assertion. Extend §27 scope in the docs.

**Severity update (2026-06-08, WP-W design):** reclassified **High → Medium**. The prekey
fetch is `request_response` carried inside the Noise-secured connection (`behaviour.rs:114,224`),
which authenticates the responder's PeerId — a network/relay MITM **cannot** strip `pq_prekey`
without breaking Noise. The real strip actor is a malicious/old/colluding **responder** (or a
harvest-now-decrypt-later quantum adversary), not a passive network attacker. The transcript-binding
recommendation above was found (WP-W 3-lens verify) to break legitimate classical fallback and not
close the full-strip case; the resolved fix is signed capability + TOFU pinning + a `pq_mandatory` /
`/ME55/prekey/2.0.0` cutover. See `plans/WP-W-SPEC.md`.

### F17: prekey protocol-id not bumped for OTPK/PQ additions → silent capability downgrade
**Severity:** Medium · **Quorum:** 2/3 · **WP-W**
**Location:** `src/network/behaviour.rs:114,224-230` (`/ME55/prekey/1.0.0`) vs `43-60`.
**Description.** Additive optional fields (`otpk`, `pq_prekey`) were added without bumping the protocol id. Additive fields are wire-compatible, but the protocol id no longer signals capability: an initiator cannot distinguish "peer supports PQ but it was stripped" from "peer is old". Wire-version corollary of F13.
**Recommendation.** Keep additive fields + add the F13 signed-capability/transcript binding, or introduce `/ME55/prekey-pq/1.0.0` that mandates the PQ field.

### F14: Silent ephemeral-DEK fallback corrupts at-rest after restart
**Severity:** High · **Quorum:** 3/3 · **WP-K** (desktop half) / Android M4 (Keystore half)
**Location:** `src/crypto/keyring.rs:37-45,76-84`; `src/entry.rs:55`.
**Description.** `load_or_create_dek` has two paths that return a fresh `random_dek()` with only a `warn!` when the keyring is unreachable; `entry.rs:55` then opens the store unconditionally. Data written under the ephemeral DEK_E fails AEAD after a restart that loads the real DEK_R — messages/outbox rows are silently `filter_map`-skipped, sessions wedge. On Android the `keyring` crate has no backend, so this fires every launch (blocker B1). The doc's "fail loud" is implemented as a `warn!`, invisible on the WINDOWS-subsystem GUI binary.
**Recommendation.** Hard-fail (or explicit `--allow-ephemeral-dek`) when the keyring is unreachable; persist a DEK-fingerprint and refuse to open a DB written under a different DEK generation.

### F31: Signed X25519 prekey is never rotated
**Severity:** High · **Quorum:** 3/3 · **WP-K**
**Location:** `src/core/identity.rs:362-369` (`generate_signed_prekey`) + its only call sites (generate / load_or_create).
**Description.** One signed prekey is generated for the identity's entire lifetime — no rotation/regeneration API. X3DH (DH1+DH2) uses it, so a single prekey compromise breaks forward secrecy of all first-messages and the initial ratchet keypair indefinitely (Signal rotates on a schedule precisely to bound this).
**Recommendation.** Rotating signed prekey: store current+previous with generation/created_at, rotate on schedule + on demand, retain previous only to decrypt in-flight first-messages, then zeroize.

### F32: Offline-outbox path does not persist the session before queuing the ciphertext
**Severity:** High · **Quorum:** 3/3 · **WP-K**
**Location:** `src/core/node.rs:1299-1325` (offline branch), `1716-1731` (`try_encrypt_offline`), `1462-1523` (`build_x3dh_hello`).
**Description.** The offline branch runs X3DH + encrypt and enqueues the ciphertext but never calls `persist_session`. On restart-then-drain the in-memory session is gone; the persisted ciphertext and session state are inconsistent (§16 + §21) and session continuation silently breaks.
**Recommendation.** Call `persist_session` immediately after `try_encrypt_offline` succeeds, before queuing — mirroring the on-line encrypt paths.

### F33: Long-term identity key is never revocable/rotatable
**Severity:** Medium · **Quorum:** 2/3 · **WP-K**
**Location:** `src/core/identity.rs:108-135` (generate) — no rotation/revocation API anywhere.
**Description.** The whole trust chain (prekey/envelope/group-membership auth) bottoms out at one Ed25519 key with no key-transition or revocation mechanism → identity compromise is unrecoverable.
**Recommendation.** Document as an accepted v1 limitation in THREAT_MODEL, OR add a signed key-transition record (new key signs over old) for trust migration.

### F29: PEX peer-cache poisoning → persistent eclipse
**Severity:** High · **Quorum:** 3/3 · **WP-N**
**Location:** `src/core/node.rs:899-926` (writeback) + `413-424` (seed ranking).
**Description.** `peer_cache_upsert` fires on EVERY `ConnectionEstablished` (inbound, mDNS, relayed) — `endpoint` direction is never inspected — and the PEX tier is ranked ABOVE the signed manifest and hardcoded defaults in the seed list, bounded only by an LRU-50. 50 ephemeral Sybil inbound connections evict all legitimate peers; a returning victim cold-starts dialing exclusively attacker peers, surviving reboots. The function's own doc-comment claims it is gated on DM-decrypt success — that gate does not exist in code.
**Recommendation.** Write back only outbound-dialed peers reached via a vetted seed; cap distinct entries per /24; rank PEX BELOW the signed manifest.

### F30: Relay-server mode is an open relay (no reservation/circuit ACL)
**Severity:** High · **Quorum:** 3/3 · **WP-N**
**Location:** `src/network/behaviour.rs:235-239`.
**Description.** Relay-server is built with `relay::Config::default()` — accepts reservations and forwards traffic for ANY peer. `MAINTAINER_PUBKEY` is never consulted. Any third party can pump traffic through an operator's VPS (bandwidth amplification, abuse-attribution to operator IP), and an attacker can register to position themselves on victims' circuit paths.
**Recommendation.** Gate reservations/circuits (contact-list or obfs-key-derived token) and tighten `relay::Config` rate limits; or explicitly accept+document open-relay semantics in THREAT_MODEL.

### F35: Manifest `min_client_version` floor is inert
**Severity:** Low · **Quorum:** 3/3 · **WP-N**
**Location:** `src/network/bootstrap.rs:96-100`.
**Description.** `BootstrapManifest.min_client_version` is parsed and documented as a downgrade/safety signal but no code reads or enforces it — the version-floor mechanism is dead. (Moot until `MAINTAINER_PUBKEY` is real.)
**Recommendation.** Compare against `CARGO_PKG_VERSION` at the manifest-success arm; warn (or refuse, per policy) below the floor.

### F15: `try_skipped` evicts the cached message key before AEAD authentication
**Severity:** Medium · **Quorum:** 3/3 · **WP-R**
**Location:** `src/crypto/ratchet.rs:314-326` (remove at 324, AEAD at 325).
**Description.** `try_skipped` removes the cached skipped `mk` BEFORE `aead_decrypt`; on AEAD failure the legitimate one-shot key is permanently evicted. In deniable mode (`--deniable-dm`, no per-message signature) and especially via the sealed path (transport-peer check skipped), an attacker injects garbage with `(dh,n)` matching a cached skipped key → key evicted, AEAD fails, the genuine message becomes permanently undecryptable. Targeted single-message DoS, zero key knowledge. INVARIANTS §27 line 549 ("dropped without state mutation") is false for this subcase.
**Recommendation.** Decrypt against a borrowed reference to the cached entry; `remove(pos)` only on AEAD success.

### F16: Megolm/ratchet zero-nonce reuse on persist-failure
**Severity:** Medium · **Quorum:** 3/3 · **WP-R**
**Location:** `src/crypto/megolm.rs:164-184` + `src/core/node.rs:2966-2973`; DM analogue `node.rs:1561`.
**Description.** The chain advances in-memory and the ciphertext is fanned to the wire, but persistence is `warn!`-only AFTER send. On a read-only FS / disk-full host `my_sender_key_save` fails while the prior row survives; the next `group_send` reloads the stale index and re-emits it with the same `message_key` under the fixed zero nonce for a DIFFERENT plaintext → two-time pad, Poly1305 key recoverable. The DM ratchet has the same shape on crash-after-send.
**Recommendation.** Persist the advanced chain state BEFORE the ciphertext leaves the host; treat a persist failure as a hard send failure. Optionally a persisted high-water-mark index check.

### F18: F12 outbox-peer-tag backfill migration is not atomic
**Severity:** Medium · **Quorum:** 3/3 · **WP-S**
**Location:** `src/storage/store.rs:255-274`.
**Description.** The one-time `user_version`-gated backfill that re-tags legacy `outbox.peer_id` rows is not strictly atomic/forward-only, risking partial application on interruption.
**Recommendation.** Wrap the backfill + `user_version` bump in a single transaction; make it idempotent on re-run.

### F24: Mailbox ACK records are unauthenticated and the ACK key is public
**Severity:** Medium · **Quorum:** 2/3 · **WP-S**
**Location:** `src/core/node.rs:2162-2173` (`handle_mailbox_ack_result`); `src/network/mailbox.rs:132-139` (`ack_kad_key`).
**Description.** `ack_kad_key = SHA256("ME55-mailbox-ack-v1" || recipient_pid || sender_pid || slot)` — fully computable from public PeerIds. Any third party `put_record`s an arbitrary value there; `handle_mailbox_ack_result` accepts ANY found record and calls `mailbox_drop_ack`, permanently marking the drop acknowledged so republish skips it forever → offline-message delivery suppression.
**Recommendation.** Store a recipient-signed ACK token (Ed25519 over `domain || drop_key || slot`) and verify it before `mailbox_drop_ack`; OR treat an unauthenticated ACK as a one-tick republish-pause hint; OR set `kad::Record.expires` so a halted republish still leaves the drop alive.

### F34: Outbox row deleted on hand-off to the libp2p queue, not on delivery
**Severity:** Medium · **Quorum:** 3/3 · **WP-S**
**Location:** `src/core/node.rs:1380-1402` (`drain_outbox_for`).
**Description.** The outbox row is deleted after handing the message to the request_response queue; hand-off is not delivery confirmation, so an `OutboundFailure` silently loses the message (the DHT-drop path already uses an ACK pattern).
**Recommendation.** Defer `outbox_delete` until the response/ack (track in-flight `RequestId → row_id`; re-queue on `OutboundFailure`).

### F25: Mailbox drop TTL is weaker than the documented 7 days
**Severity:** Low · **Quorum:** 3/3 · **WP-S**
**Location:** `src/core/node.rs:1759-1764,1806-1811` (`put_mailbox_drop_bytes`); `behaviour.rs:157-161`.
**Description.** No `expires` is set on the kad record, so drop persistence is bounded by foreign DHT nodes' default TTL, not the sender's intended `expires_at` — store-and-forward (§21) is materially weaker than documented.
**Recommendation.** Set `kad::Record.expires = now + DEFAULT_DROP_TTL_SECS` on the put; and/or raise the Kademlia record TTL via `kad::Config`.

### F36: Unbounded ratchet-session growth (no idle eviction)
**Severity:** Low · **Quorum:** 3/3 · **WP-S**
**Location:** `src/core/node.rs:850-878` (cleanup_tick) + `:37` (`sessions` field); `store.rs` `cleanup_expired`.
**Description.** The hourly TTL sweep cleans messages/outbox/mailbox/PEX but never evicts `ratchet_sessions` rows or in-memory `self.sessions` entries — one persistent row + HashMap entry per distinct peer ever contacted, retained for the lifetime of the DB/process with no cap.
**Recommendation.** Idle-session sweep keyed on last-activity (in-memory entries restore lazily from disk); and/or a bound on retained rows. §23 OTPK rate-limit partially blunts the abuse rate (hence Low).

### F26: Sealed-sender HKDF info string is not namespaced
**Severity:** Low · **Quorum:** 2/3 · **WP-D**
**Location:** `src/crypto/sealed.rs:62`.
**Description.** `HKDF_INFO = b"chacha-key-nonce"` is outside the `ME55-*-v1` convention (the salt `ME55-sealed-sender-v1` is namespaced, the info tag is generic) — reuse-prone footgun if another HKDF picks the same generic info under a colliding salt. Not exploitable today.
**Recommendation.** Rename to `b"ME55-sealed-key-nonce-v1"` (a domain-separator change — needs the crypto gate).

### F27: `INVARIANTS.md` §17 documents stale `zc-chacha-*` NTOR info strings
**Severity:** Info · **Quorum:** 3/3 · **WP-D**
**Location:** `src/network/scramble.rs:689,692` vs `audit/INVARIANTS.md` §17.
**Description.** §17 specifies info strings `zc-chacha-d2l-v1`/`zc-chacha-l2d-v1`; the code uses `ME55-chacha-d2l-v1`/`ME55-chacha-l2d-v1`. Per-direction separation IS correct (F1 is genuinely fixed) — this is documentation drift, but a re-implementation following §17 verbatim would fail to interoperate.
**Recommendation.** Reconcile §17 to the actual constants; pin them in one named `const`.

### F28: Deniable-sealed sender authenticity rests solely on the established ratchet session
**Severity:** Info · **Quorum:** 2/3 · **WP-D**
**Location:** `src/core/node.rs:2306-2318`.
**Description.** For sealed envelopes the §2 transport-peer cross-check is skipped, and on the deniable-sealed path `verify_sealed` returns the parsed `sender_pid` with no cryptographic check — authenticity then rests entirely on the downstream ratchet AEAD AAD. Correct today (no state-mutating path is reached before a session exists), but unguarded against future refactors.
**Recommendation.** Add a regression test asserting a deniable-sealed envelope with a mismatched inner `sender_pid` fails ratchet AEAD.

## End of self-audit
