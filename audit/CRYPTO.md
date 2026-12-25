# CRYPTO.md — Formal Specification

This document lists every cryptographic primitive and construction used by ME55, with exact parameters and a pointer to the implementation. The intent is that a reviewer can map every byte going through every KDF / AEAD / signature.

## Notation

- `||` = byte-string concatenation.
- `len_be32(x)` = the length of `x` as a 4-byte big-endian unsigned integer.
- `HKDF(salt, ikm, info, L)` = HKDF-SHA256 extracting from `ikm` with optional `salt`, expanding to `L` bytes under `info`.
- `HMAC(key, msg)` = HMAC-SHA256.
- `DH(priv, pub)` = X25519 scalar multiplication producing a 32-byte shared secret.
- `Sign(sk, msg)` = Ed25519 signature (deterministic per RFC 8032).
- `Verify(pk, msg, sig)` = strict Ed25519 verification (rejects malleable encodings).
- `AEAD(key, nonce, ad, pt)` = ChaCha20-Poly1305 encryption. Output is `ct || tag` where `|tag| = 16`.

## 1. Identity

**Goal:** long-term keypair that authenticates the peer across all interactions and embeds in the libp2p PeerId.

- **Algorithm:** Ed25519 (`ed25519-dalek` 2.1).
- **Generation:** `SigningKey::generate(&mut OsRng)` at first run.
- **PeerId:** `PeerId::from(Keypair::ed25519_from_bytes(sk_bytes).public())`. The PeerId is a multihash where code = 0 ("identity") embeds the protobuf-encoded public key inline. This lets any party extract the verifying key from a PeerId without an out-of-band exchange.
- **Storage:** plaintext at `<data_dir>/identity.json` (`chmod 0600` on Unix; default ACL on Windows — known weakness, documented).
- **File:** `src/core/identity.rs:30`

## 2. Signed Prekey

**Goal:** long-term X25519 keypair, authenticated by the Ed25519 identity, used by initiators as the first DH input in X3DH.

- **Algorithm:** X25519 (`x25519-dalek` 2.0, `static_secrets` feature).
- **Signature:** Ed25519 over `prekey_signing_bytes(pub)` where
  ```
  prekey_signing_bytes(pub) = "ME55-prekey-v1" || pub
  ```
- **Storage:** plaintext in `identity.json` alongside the Ed25519 fields.
- **Verification:** recipients extract the Ed25519 verifying key from the responder's PeerId and check the signature before using the prekey.
- **Files:**
  - generation: `src/core/identity.rs:269` (`generate_signed_prekey`)
  - canonical signing bytes: `src/core/identity.rs:255` (`prekey_signing_bytes`)
  - verification: `src/core/node.rs::verify_and_store_prekey`

## 3. One-Time Prekey (OTPK)

**Goal:** single-use X25519 keypair used as DH3 in the 3-DH variant of X3DH. Improves forward secrecy on the very first message of a session.

- **Algorithm:** X25519, same as signed prekey.
- **Signature:** Ed25519 over `prekey_signing_bytes(otpk_pub)` — same domain separator as the signed prekey. (Rationale: both are "this is a valid X25519 prekey from this identity"; the distinction between long-term and one-time lives in the database row, not in the signed bytes. A reviewer should check if this is acceptable; see [INVARIANTS.md](INVARIANTS.md) §3.)
- **Pool size:** 20 unused OTPKs at all times (`P2PNode::OTPK_POOL_TARGET`).
- **Consumption:** atomic SQL `UPDATE my_otpks SET consumed_at = ? WHERE id = (SELECT id FROM my_otpks WHERE consumed_at IS NULL ORDER BY id ASC LIMIT 1) RETURNING ...`. Marks "in-flight" on pop, not on confirm — prevents the same OTPK being handed to two concurrent requesters.
- **Storage:** AEAD-encrypted private bytes, plaintext public + signature.
- **Files:**
  - generation: `src/core/node.rs::replenish_otpk_pool`
  - atomic pop: `src/storage/store.rs::pop_unused_otpk`
  - publication: `src/core/node.rs::handle_prekey_event` (Request arm)
  - consumption: `src/core/node.rs::bootstrap_responder_and_decrypt`

## 4. Transport-layer encryption

**Goal:** hop-level confidentiality + integrity between two libp2p peers.

- **Protocol:** Noise XX pattern (`libp2p::noise` over the libp2p `Transport` stack).
- **Cipher:** ChaCha20-Poly1305.
- **Authentication:** the libp2p identity Keypair derived from our Ed25519 identity (same key material).
- **Trust assumption:** libp2p's Noise implementation is treated as a black box; not audited here.
- **File:** `src/core/node.rs::start` (swarm builder)

## 5. Application-layer envelope (`ProtocolMessage`)

**Goal:** sender-authenticated, tamper-evident message envelope. Survives across libp2p versions.

### 5.1 Structure
```rust
pub struct ProtocolMessage {
    pub to:            Vec<u8>,   // recipient PeerId bytes (always clear)
    pub from:          Vec<u8>,   // sender PeerId bytes; empty on Phase 5 sealed envelopes
    pub sealed_sender: Vec<u8>,   // Phase 5 sealed envelope; empty on legacy direct envelopes
    pub payload:       Vec<u8>,   // serialized EncryptedPayload (Phase 3+) or raw bytes
    pub timestamp:     i64,       // unix seconds
    pub ttl:           i64,       // seconds
    pub msg_type:      MessageType,
    pub signature:     Vec<u8>,   // Ed25519 sig (direct path); empty on sealed envelopes
}
```

Two authentication paths share the same struct. `is_sealed()` returns true iff `sealed_sender` is non-empty; the receiver routes to `verify` or `verify_sealed` based on that.

### 5.2 Direct-path canonical signing bytes
```
direct_signing_bytes() =
    "ME55-dm-v1"          // domain separator
 || len_be32(to)    || to
 || len_be32(from)  || from
 || len_be32(payload) || payload
 || i64_be(timestamp)
 || i64_be(ttl)
 || u8(msg_type)
```
Length-prefixed; deterministic; excludes `signature` itself.

### 5.3 Sealed-path canonical signing bytes (Phase 5)
```
sealed_signing_bytes(sender_pid) =
    "ME55-sealed-dm-v1"   // DISTINCT domain separator (§1)
 || len_be32(to)         || to
 || len_be32(sender_pid) || sender_pid
 || len_be32(payload)    || payload
 || i64_be(timestamp)
 || i64_be(ttl)
 || u8(msg_type)
```
Different domain from §5.2 so a captured direct signature can't be transplanted into a sealed envelope. `sender_pid` is passed in because the envelope's own `from` is empty for sealed envelopes — the PeerId lives inside `sealed_sender` and only appears after unsealing.

### 5.4 Direct verification (`ProtocolMessage::verify`)
1. Reject if `is_sealed()` (caller should route to `verify_sealed`).
2. Reject if signature is empty (MissingSignature).
3. Parse `from` as PeerId.
4. Reject if multihash code ≠ 0 (no inline public key).
5. Decode protobuf public key from multihash digest.
6. `Verify(pk, direct_signing_bytes(), signature)` — if false, reject (BadSignature).
7. Return the parsed PeerId.

### 5.5 Sealed verification (`ProtocolMessage::verify_sealed`)
1. Reject if not `is_sealed()`.
2. Call `crypto::sealed::unseal_sender_cert(recipient_x25519_priv, sealed_sender)`. AEAD failure → SealDecryptFailed.
3. Parse the cert as length-prefixed `sender_pid || signature`. Malformed → MalformedSealedCert.
4. Extract sender pubkey from `sender_pid` (same multihash convention as §5.4).
5. `Verify(pk, sealed_signing_bytes(sender_pid), signature)` — if false, reject (BadSignature).
6. Return the recovered sender PeerId.

### 5.6 Cross-check at receive (DIRECT path only)
After `verify` returns the *signed* sender PeerId, the receiver also checks:
- `transport_peer == verified_sender`. Reject otherwise. Prevents a connected peer relaying captured direct messages.
- **For sealed envelopes the cross-check is skipped** — the transport peer is decoupled from the signed sender by design.
- **Enforced at:** `src/core/node.rs::process_incoming_dm` (step 3, gated on the `sealed` flag).

### 5.7 Domain separators
`ME55-dm-v1` (direct) and `ME55-sealed-dm-v1` (sealed). Distinct to prevent cross-path signature replay (INVARIANTS §1).

**Files:** `src/protocol/message.rs`, `src/crypto/sealed.rs`, `src/core/node.rs::process_incoming_dm`

## 6. End-to-end payload (`EncryptedPayload`)

What lives inside `ProtocolMessage.payload` for Phase 3+ direct messages.

```rust
pub struct EncryptedPayload {
    pub dh:       [u8; 32],         // sender's current DH ratchet pubkey
    pub pn:       u32,              // previous sending chain length
    pub n:        u32,              // sequence in current sending chain
    pub ct:       Vec<u8>,          // AEAD output (includes 16-byte tag)
    pub x3dh_eph: Option<[u8; 32]>, // initiator's X3DH ephemeral pub (first msg only)
    pub otpk_id:  Option<i64>,      // responder's OTPK row id (first msg, 3-DH only)
}
```

Serialized as JSON (`serde_json`) and put into `ProtocolMessage.payload`. JSON was chosen over a binary format for debuggability; this is a minor space cost vs `bincode`.

**File:** `src/protocol/message.rs:32-78`

## 7. X3DH-lite (initial key agreement)

Both variants derive a 32-byte shared secret `SK` used as the Double Ratchet's initial root key.

### 7.1 2-DH variant (no OTPK)

```
DH1 = DH(initiator_ephemeral, responder_signed_prekey)
DH2 = DH(initiator_identity_x25519, responder_signed_prekey)
SK  = HKDF(
        salt = 0^32,
        ikm  = DH1 || DH2,
        info = "ME55-x3dh-v1",
        L    = 32)
```

- **Files:**
  - initiator: `src/crypto/x3dh.rs::initiator_derive`
  - responder: `src/crypto/x3dh.rs::responder_derive`

### 7.2 3-DH variant (with OTPK)

Active when the responder included an OTPK in its `PrekeyResponse`.

```
DH1 = DH(initiator_ephemeral, responder_signed_prekey)
DH2 = DH(initiator_identity_x25519, responder_signed_prekey)
DH3 = DH(initiator_ephemeral, responder_otpk)
SK  = HKDF(
        salt = 0^32,
        ikm  = DH1 || DH2 || DH3,
        info = "ME55-x3dh-otpk-v1",  // DISTINCT FROM 2-DH
        L    = 32)
```

- **Distinct info string** ensures 2-DH and 3-DH never produce the same SK from coincident inputs.
- **Ephemeral is `StaticSecret`-backed, not `EphemeralSecret`** — we need two DHs from the same private key; both `chacha20-dalek`'s `EphemeralSecret` and `StaticSecret` are `ZeroizeOnDrop`, so the secret is zeroed at end of scope either way. Documented in code.
- **Files:**
  - initiator: `src/crypto/x3dh.rs::initiator_derive_with_otpk`
  - responder: `src/crypto/x3dh.rs::responder_derive_with_otpk`

### 7.3 Zero salt

HKDF's salt is 32 zero bytes — conventional for X3DH-style initial derivations (Signal makes the same choice). The domain separator in `info` provides the protocol binding.

### 7.4 Test vectors

In-tree only (no external test vectors). See `src/crypto/x3dh.rs` test module: both-sides-agree, different-responders-yield-different-SK, wrong-identity-at-responder-yields-different-SK, ephemeral-is-fresh-per-call (2-DH); both-sides-agree-with-OTPK, OTPK-vs-no-OTPK-differ, wrong-OTPK-at-responder-differs (3-DH).

## 8. Double Ratchet

Faithful implementation of the Signal Double Ratchet (https://signal.org/docs/specifications/doubleratchet/).

### 8.1 Per-session state

```rust
pub struct RatchetState {
    dhs_secret:  StaticSecret,         // our current DH ratchet keypair (priv)
    dhs_public:  PublicKey,            // ...(pub)
    dhr:         Option<PublicKey>,    // peer's last-seen DH ratchet pubkey
    rk:          [u8; 32],             // root key
    cks:         Option<[u8; 32]>,     // current sending chain key
    ckr:         Option<[u8; 32]>,     // current receiving chain key
    ns:          u32,                  // messages sent in current sending chain
    nr:          u32,                  // messages received in current receiving chain
    pn:          u32,                  // length of previous sending chain
    skipped:     VecDeque<SkippedKey>, // out-of-order recovery cache
}
```

### 8.2 Initialization

**Initiator** (after X3DH yields `sk`, knows responder's signed prekey pub `spk`):
```
state.dhs_secret = StaticSecret::random()
state.dhs_public = PublicKey::from(state.dhs_secret)
state.dhr        = Some(spk)
(state.rk, state.cks) = KDF_RK(sk, DH(state.dhs_secret, spk))
state.ckr = None
state.ns = state.nr = state.pn = 0
```

**Responder** (after X3DH yields `sk`, owns signed prekey secret `spk_secret`):
```
state.dhs_secret = spk_secret
state.dhs_public = PublicKey::from(spk_secret)
state.dhr        = None
state.rk         = sk
state.cks        = state.ckr = None
state.ns = state.nr = state.pn = 0
```

### 8.3 Root-key KDF (KDF_RK)

```
(new_rk, ck) = split64(HKDF(
    salt = rk,
    ikm  = dh_out,
    info = "ME55-rk-v1",
    L    = 64))
```
First 32 bytes are the new root key; second 32 bytes are the new chain key.

**File:** `src/crypto/ratchet.rs::kdf_rk`

### 8.4 Chain-key KDF (KDF_CK)

Per Signal spec — HMAC-SHA256 with `ck` as key, separate one-byte constants for the two outputs:
```
mk     = HMAC(ck, 0x01)
new_ck = HMAC(ck, 0x02)
```

**File:** `src/crypto/ratchet.rs::kdf_ck`

### 8.5 Per-message AEAD

```
ciphertext = AEAD(
    key   = mk,
    nonce = 0^12,                              // safe: mk is single-use
    ad    = ratchet_ad(sender, recipient) || header.to_aad_bytes(),
    pt    = plaintext)
```

Where:
```
ratchet_ad(s, r) = len_be32(|s|) || s || len_be32(|r|) || r
header.to_aad_bytes() = dh(32) || pn_be(4) || n_be(4)
```

Binding the header into the AAD means any header swap (different DH pubkey, different sequence) fails AEAD verification.

**Files:**
- `src/crypto/ratchet.rs::aead_encrypt` / `aead_decrypt`
- `src/core/node.rs::ratchet_ad`

### 8.6 DH ratchet step

Triggered when a received header carries a `dh` value different from our cached `dhr`:
```
state.pn  = state.ns
state.ns  = 0
state.nr  = 0
state.dhr = Some(incoming_dh)

# Derive new receiving chain from the OLD dhs
(state.rk, state.ckr) = KDF_RK(state.rk, DH(state.dhs_secret, incoming_dh))

# Rotate keypair, derive new sending chain
state.dhs_secret = StaticSecret::random()
state.dhs_public = PublicKey::from(state.dhs_secret)
(state.rk, state.cks) = KDF_RK(state.rk, DH(state.dhs_secret, incoming_dh))
```

**File:** `src/crypto/ratchet.rs::dh_ratchet_step`

### 8.7 Skipped-key cache

When a message arrives ahead of expected `nr`, derive (and cache) the message keys for the skipped indices so they can decrypt later out-of-order arrivals.

- **Bound:** `MAX_SKIP = 1000` per session.
- **Eviction:** oldest-first (`VecDeque::pop_front`) once the cap is exceeded.
- **Sweep across DH steps:** before the DH ratchet step, derive and cache keys for the *previous* receiving chain up to `header.pn`.
- **Failure:** if a single message would require skipping more than `MAX_SKIP` keys in one step, return `TooManySkipped` and drop the message rather than burn CPU.

**Files:**
- skipping: `src/crypto/ratchet.rs::skip_message_keys`
- lookup: `src/crypto/ratchet.rs::try_skipped`

## 9. Safety number (out-of-band MITM detection)

```
fingerprint = SHA-256(
    "ME55-safety-v1"
 || len_be32(|a|) || a
 || len_be32(|b|) || b
)[:20]
```

Where `(a, b) = sort_ascending(my_pid_bytes, their_pid_bytes)` — order-independence guarantees both sides print the same string.

Displayed as 40 hex characters in 8 space-separated groups of 5: `1a2b3 c4d5e f6789 ...`.

**File:** `src/core/safety.rs` (CLI and interface use the same function). The interface can mark the number as compared; the mark lives in `local_profile` (`src/storage/local_profile.rs`) under the at-rest AEAD and holds the number itself, so it stops applying as soon as the number differs.

## 10. At-rest encryption

### 10.1 Data-Encryption Key (DEK)

- **Algorithm:** ChaCha20-Poly1305 with a random per-blob nonce.
- **Key:** 32-byte random, generated on first run via `OsRng`. Storage is per-platform (M6, 2026-07-14):
  - **Windows / macOS:** OS keyring under `service="ME55-messenger"`, `account=<profile>`, encoded as 64 hex chars.
  - **Android:** AES-GCM-wrapped by a non-exportable Android Keystore KEK; wrapped blob at `<data_dir>/dek.kek`.
  - **Linux / other unixes:** plaintext hex file `<data_dir>/dek.key`, mode 0600 (no reboot-durable OS secret store exists there; see INVARIANTS §12 for rationale and hardening details).
- **Fallback (F14, fail-closed):** if the durable store is unreachable, startup **hard-fails** unless `--allow-ephemeral-dek` is passed, in which case an ephemeral DEK is used with a loud `warn!` and the store skips the DEK-fingerprint gate. A present-but-corrupt `dek.key`/keyring entry is always a hard error (never a silent rotate).
- **File:** `src/crypto/keyring.rs`

### 10.2 At-rest blob format

```
blob = u8(AT_REST_VERSION = 1)
    || nonce(12 random bytes)
    || ChaCha20Poly1305_encrypt(
           key   = DEK,
           nonce = nonce,
           ad    = "",      // no application AAD; integrity is internal-only
           pt    = plaintext)
```

`ad = ""` is deliberate: blob context (which table, which column, which peer) is provided by the SQL row, and we don't try to bind that into the AEAD. This means a row swap (`UPDATE ratchet_sessions SET state_blob = (SELECT state_blob FROM ratchet_sessions WHERE peer_id = OTHER)`) is not detected by AEAD — but it requires write access to the DB. Reviewer should consider: is this an acceptable scope reduction?

**File:** `src/storage/store.rs::encrypt_at_rest` / `decrypt_at_rest`

### 10.3 What's encrypted at rest

- `messages.ciphertext` — local plaintext of conversation history.
- `ratchet_sessions.state_blob` — serialized RatchetState (contains current chain keys + root key + skipped MKs).
- `my_otpks.x25519_priv` — one-time prekey private bytes.
- `outbox.ciphertext` — unprepared outgoing plaintexts or prepared immutable wire bytes.
- `voice_files.body`, `voice_chunks.body`, `voice_chunks.group_body`, `voice_targets.body` (schema v11) — description, chat and sender of a recording, its frames with audio, the group ciphertext of each frame, the recipient PeerId. The same v1 blob format and empty AAD; see INVARIANTS §43 for how a row swap is detected. `voice_kept_openings.body` — receipt tag and opened part of a refused session opening, until its envelope expires. `voice_keeper_use.body` — recipient and drop id of a record of ours that a keeper still holds.

### 10.4 What's NOT encrypted at rest

- `identity.json` (Ed25519 + X25519 prekey private bytes). Chicken-and-egg: encrypting it requires another secret. Acceptable for "user-account boundary" threat model; not acceptable for "stolen disk" threat model.
- All `peer_id` columns (used as query indices).
- `contacts.public_key` (public by definition).
- `prekeys_seen.x25519_pub` / `.signature` (public).
- Timestamps and TTLs.
- For recordings: number of parts, stored size, per-recipient part masks, delivery state, whether the sender was a stranger, size and expiry of our records in each keeper. `voice_tag`, `chat_tag`, `sender_tag` and `source_tag` are HMAC-SHA256 under the DEK through the existing `repair_index` construction with the purposes `voice-file`, `voice-chat`, `voice-sender`, `voice-group-part`; these are local index labels, never sent and never used as keys.

### 10.5 Durable DM receipts (schema v3)

The local replay index stores `HMAC-SHA256(DEK, "ME55-inbox-receipt-v1" ||
LP64(sender) || LP64(recipient) || LP64(canonical EncryptedPayload JSON))`.
Each LP64 field has an unsigned 64-bit big-endian byte length. The distinct
domain separates this index from outbox peer tags and the DEK fingerprint.
The tag hides the association with an observed ciphertext from a disk reader;
its expiry remains public metadata. Existing AEAD blob formats are unchanged.

The receipt commits with DM history, ratchet state, and first-message OTPK
consumption. Direct-message/3.0.0 returns a boolean commit response over the
authenticated Noise request-response stream. It adds no signature or key
derivation: the response is authenticated by transport peer plus request ID.
No fallback to v2 is offered. See INVARIANTS §31 for retry and scope limits.

## 11. Obfuscation transport (Phase 4b / 4c.1 / 4c.2 / 4c.2′ — shipped)

`src/network/scramble.rs::ScrambleStream<S>` wraps any `futures::io::AsyncRead + AsyncWrite + Unpin` (libp2p 0.53's transport flavour) with **two independent ChaCha20 keystreams**, one per direction, derived from an NTOR-style handshake at connection open. ScrambleStream is spliced into the libp2p `Transport` via `SwarmBuilder::with_other_transport(|kp| ...)` in `src/core/node.rs::P2PNode::start`, sitting between raw TCP and the Noise XX upgrade. Activation is gated on the `--obfs-key <HEX64>` CLI flag; without it traffic is vanilla libp2p (no obfs layer).

### 11.1 Per-connection key + nonce derivation (Phase 4c.1, NTOR-style)

On every new connection, both peers run a hidden-nonce handshake:

1. **Ephemeral keypair generation.** Each side picks a random X25519 private key whose public has an elligator2 representative under the `Randomized` variant of `curve25519-elligator2 = "0.1.0-alpha.2"`. Roughly 50% of keys have a representative; the generator retries up to 64 times (2⁻⁶⁴ failure under a healthy RNG).
2. **Wire exchange.** Both sides send their 32-byte elligator2 representative. To a passive observer those 32 bytes are computationally indistinguishable from uniform random — no plaintext nonce prefix to fingerprint.
3. **X25519 DH.** Each side decodes the peer's representative back to a Montgomery point and computes `shared_secret = X25519(my_priv, their_pub)`. The handshake refuses `shared_secret == 0` (low-order peer pubkey defence; audit F2).
4. **HKDF-SHA256 dual derivation.** From `IKM = shared_secret || obfs_key` with `salt = "ME55-ntor-v1"`, expand TWO 44-byte OKMs under role-distinguished `info` strings:
   - `"zc-chacha-d2l-v1"` → dialer→listener keystream `(key32 || nonce12)`.
   - `"zc-chacha-l2d-v1"` → listener→dialer keystream `(key32 || nonce12)`.
   Per-direction keying is load-bearing: with a single shared `(key, nonce)` for both directions, both peers' outbound ciphers would generate the same keystream — a textbook two-time-pad recoverable by XOR-ing the two directions of a wire capture (audit F1, fixed at commit 2273cf5).
5. **Cipher initialization.** The dialer's `out_cipher` is initialized from the d2l pair and its `in_cipher` from the l2d pair; the listener mirrors. Both ciphers start at counter 0.

The pre-shared `obfs_key` is the obfuscation envelope's authenticator: an MITM substituting their own ephemerals (without `obfs_key`) derives a different OKM-pair and can't decrypt either side's scrambled stream.

### 11.2 Framing (Phase 4c.2 — 256-byte quantum)

Above the byte-XOR layer sits a length-prefixed frame protocol:

```
[u16-be: payload_len] [payload_len bytes payload] [pad to next FRAME_QUANTUM-multiple]
```

with `FRAME_QUANTUM = 256`. The entire frame (header + payload + pad) is XOR'd with the keystream as a unit, so an observer can't separate header from payload from pad. Effect: every frame on the wire is a multiple of 256 bytes, hiding per-message size from statistical DPI. The frame size is further bounded at `MAX_PENDING_BYTES = 4 × FRAME_QUANTUM = 1024 bytes` via `MAX_PAYLOAD_PER_FRAME = MAX_PENDING_BYTES - 2 = 1022` (caps payload per frame; `write_all` naturally splits larger writes into multiple bounded frames) — this also bounds `ScrambleStream::pending` and tightens the wire-frame-size fingerprint to `{256, 512, 768, 1024}`.

### 11.3 Inter-arrival-time jitter (Phase 4c.2′ — opt-in)

When `--obfs-jitter-ms <MAX_MS>` is supplied alongside `--obfs-key`, every `poll_write` that's about to emit a NEW frame first waits a `uniform(0..=max)` ms delay (via `tokio::time::Sleep`). State machine: `pending_sleep: Option<Pin<Box<tokio::time::Sleep>>>` on the struct, polled to completion before each frame emission. Defeats off-the-shelf emission-timing fingerprinters. Cost: up to `max` ms of added per-frame latency. Default off — users who don't ask pay nothing. Distribution is uniform; future Pareto/Poisson variants are out of scope for v0.

### 11.4 Properties

- **Per-connection forward secrecy at the obfs layer.** Ephemerals are dropped at end of handshake; even a captured `obfs_key` cannot reconstruct the keystream of past captured sessions without the ephemeral privates.
- **Drain-first discipline.** `ScrambleStream::pending` is bounded at `MAX_PENDING_BYTES = 1024`; `poll_write` drains it before scrambling new caller bytes, so the keystream is never advanced past bytes that didn't reach the inner stream (`debug_assert!` enforces the bound).

### 11.5 What this is NOT

- **Not full Obfs4 parity.** Obfs4 packs server-identity authentication and time-bucketed replay defence into its handshake; we don't need either because `obfs_key` is our authenticator and Noise XX above us provides peer authentication.
- **Not privacy.** Recipients still know who they're talking to; network-layer metadata (IPs, frame timing without jitter) is visible.
- **Not authenticated at the obfs layer.** The pre-shared key provides a MAC-of-sorts via the HKDF binding (an attacker without the key derives a different keystream and Noise XX above fails to handshake), but Noise XX is what actually authenticates peers.

**Files:**
- module: `src/network/scramble.rs`
- transport wiring: `src/core/node.rs::P2PNode::start` (`with_other_transport` closure)
- invariants: `audit/INVARIANTS.md` §17

## 11A. Sealed sender (Phase 5 — shipped)

**Goal.** Hide the sender's PeerId from network-transport observers (relays, DHT-mailbox providers, on-path nodes). The recipient is the only party who can recover the sender.

### 11A.1 Sealing construction

Per-message ECIES variant. Sender:

1. Generate ephemeral X25519 `(e_priv, e_pub)`.
2. `shared = X25519(e_priv, recipient_x25519_prekey_pub)`. Refused if `shared == 0` (low-order pubkey defence).
3. `(aead_key, aead_nonce) = HKDF-SHA256(salt="ME55-sealed-sender-v1", ikm=shared, info="chacha-key-nonce")`, 44-byte expansion split as `(32, 12)`.
4. `sender_cert = len_be32(sender_pid) || sender_pid || len_be32(signature) || signature`, where `signature` is over the sealed-path signing bytes (CRYPTO §5.3) under the sender's Ed25519 key.
5. `aead_ct = ChaCha20-Poly1305-Encrypt(aead_key, aead_nonce, sender_cert, aad=empty)`.
6. Wire: `e_pub (32 bytes) || aead_ct`. This goes into `ProtocolMessage::sealed_sender`.

The ephemeral private key is dropped before the function returns.

### 11A.2 Unsealing construction

Recipient takes their long-term X25519 prekey private and the wire `sealed` bytes:

1. Split `sealed` into `e_pub` (first 32 bytes) and `aead_ct` (rest).
2. `shared = X25519(recipient_x25519_priv, e_pub)`. Refused if zero.
3. Same HKDF derivation as §11A.1 step 3.
4. `sender_cert = ChaCha20-Poly1305-Decrypt(aead_key, aead_nonce, aead_ct, aad=empty)`. AEAD failure → reject.
5. Parse cert: `sender_pid`, `signature`. Malformed → reject.
6. Extract sender's Ed25519 pubkey from `sender_pid` (multihash code 0).
7. `Verify(sender_pk, sealed_signing_bytes(sender_pid), signature)`. Mismatch → reject.

### 11A.3 Forward secrecy

The seal has no forward secrecy against later compromise of its recipient prekey: the recorded ephemeral public key and that private key reproduce the shared secret and reveal old sender certificates. Fixed key deletion limits this exposure. Message contents have separate Double Ratchet protection.

### 11A.4 What this layer does NOT hide

- **Sender, from a keeper.** `MailboxRecord.sender` names and is signed by the publisher, which is the author unless §12I is switched on. The seal alone hides nothing from a mailbox keeper.
- **Recipient PeerId.** The outer `to` field of `ProtocolMessage` is required for libp2p routing and (when delivered via DHT mailbox) for `slot_kad_key` derivation. Hiding the recipient needs onion routing — Phase 6 or later.
- **P07 first contact.** Production waits for a verified, unexpired v2 bundle before preparing any new envelope, including on an active DR. It does not emit a clear-sender fallback. V1 constructors remain for immutable legacy bytes/tests.
- **ACK records.** Phase-5 mailbox ACKs (commit 6df48ef) publish at a Kad key derived from `(recipient, sender, slot)` with the recipient's PeerId as the value — a separate metadata leak not protected by sealed sender.

**Files:**
- module: `src/crypto/sealed.rs`
- envelope: `src/protocol/message.rs::ProtocolMessage::{new_sealed, verify_sealed, sealed_signing_bytes}`
- send-path selector: `src/core/node.rs::ratchet_encrypt_and_wrap` — picks sealed when `cached_prekey(peer)` is Some
- recv-path router: `src/core/node.rs::process_incoming_dm` — routes by `is_sealed()`; skips §2 cross-check for sealed
- invariants: `audit/INVARIANTS.md` §22

## 12. Group chats — Megolm-style sender chains (Phase 5)

**Goal:** many-to-many group encryption that encrypts each plaintext exactly once on the sender side and lets each receiver decrypt independently against the sender's chain state, with per-message authenticity that resists cross-member impersonation.

The construction is layered on top of the existing 1:1 Double Ratchet (`§8`): bundles, control messages, and group ciphertexts all ride the existing DR session between any two members. Group send fan-out is N-1 unicasts, not multicast.

### 12.1. Group identifier

- 32 random bytes generated via `OsRng::fill_bytes` at create time. Unlinkable (no founder bits leaked into the value). Rendered as 64-char lowercase hex when surfaced to a UI.
- File: `src/protocol/group.rs::GroupId = [u8; 32]`.

### 12.2. Wire envelope discrimination

`EncryptedPayload` (the §6 DR ciphertext wrapper) gained a `kind: u8` field in Phase 5:

```
kind = 0  — text DM (default; backward-compatible — pre-Phase-5 senders omit the field, recipients default it to 0).
kind = 1  — GroupControl  (cbor-or-json — currently json; see §12.4).
kind = 2  — GroupMessageEnvelope (§12.5).
kind = 3  — one part of a voice message, DM (§12H).
kind = 4  — one part of a voice message, group sender chain (§12H).
```

`#[serde(default)]` + `skip_serializing_if = "is_zero_u8"` keeps the wire bytes byte-identical for kind=0, so a non-Phase-5 peer still parses our text DMs and we still parse theirs. The discriminator is read AFTER ratchet-decrypt and routed in `src/core/node.rs::dispatch_decrypted_content`.

### 12.3. Megolm sender-chain primitives

Per-group, per-sender state. One `SenderChain` per group I belong to; one `ReceiverChain` per `(group_id, peer)` pair for every other member of every group.

**Chain advance** (mirrors §8.3 KDF_CK with the same constants):
```
message_key   = HMAC-SHA256(chain_key, 0x01)
next_chain_key= HMAC-SHA256(chain_key, 0x02)
```

**Per-message AEAD:** ChaCha20-Poly1305 with `key = message_key`, `nonce = [0u8; 12]`. Each `message_key` is used exactly once (the chain advances unconditionally on every `encrypt`), matching the §8 safety argument for zero-nonce.

**AEAD AD layout:**
```
build_group_ad_v2(group_id, sender_pid, epoch, generation, verify_pub)
  = "ME55-group-msg-v2" || version_be32(2) || group_id (32)
    || sender_pid_len_be (4) || sender_pid || epoch_be64 || generation_be64 || verify_pub(32)
```

**Per-message Ed25519 signature** binds the ciphertext to the chain owner. Each `SenderChain` is born with its own Ed25519 keypair; the public half is included in the `SenderKeyBundle` (§12.4) so receivers can verify. Canonical signing bytes:
```
GROUP_MSG_DOMAIN_V2 = b"ME55-group-msg-v2"
canonical = DOMAIN
          || index_be (4)
          || ad_len_be (4) || ad
          || ct_len_be (4) || ct
```
Length-prefixed, so byte-unambiguous. The verifier runs `verify(canonical, sig)` BEFORE any chain-state mutation — a bad signature is a no-op on the receiver's chain.

**Skipped-keys cache.** Bounded `VecDeque<SkippedKey>` with `MAX_SKIP = 1000`, mirroring §8's policy (oldest-first eviction). Out-of-order delivery within the window decrypts cleanly; replay of an already-consumed index returns `MegolmError::MessageKeyMissing(index)`.

**Wire types** (json-serialised, ride inside the DR ciphertext as `EncryptedPayload.kind=2`):
```
SenderKeyBundle    { chain_key: [u8;32], index: u32, verify_pub: [u8;32] }
EncryptedGroupMessage { index: u32, ciphertext: Vec<u8>, signature: Vec<u8> }
GroupMessageEnvelope { ver: 2, group_id: GroupId, epoch: u64,
                       generation: u64, verify_pub: [u8;32], msg: EncryptedGroupMessage }
```

The `signature` field is `Vec<u8>` (not `[u8;64]`) because serde's blanket Deserialize impls don't cover arbitrary-size byte arrays; bad-length signature blobs surface as `BadSignature` on decrypt.

Files:
- `src/crypto/megolm.rs` — `SenderChain`, `ReceiverChain`, primitives, MAX_SKIP, AEAD, sign/verify.
- `src/protocol/group.rs::GroupMessageEnvelope` + `build_group_ad`.

### 12.4. Group control envelope (kind=1)

Bootstrap and membership-change protocol. Travels as the kind=1 plaintext inside the DR ciphertext (so authentication of "who sent this control message" inherits from the 1:1 DR session). Five variants, distinguished by serde tag `op`:

```
GroupControl = CreateGroup
             | MembershipUpdate
             | MembershipSnapshot
             | SenderKeyDistribution
             | Leave

GROUP_CTRL_DOMAIN_SEPARATOR = b"ME55-group-ctrl-v1"
```

Distinct domain separator from §1's DM/sealed paths so a captured DM signature can't be replayed as group control authorization (and vice versa).

**CreateGroup.** Founder-signed. Fields: `group_id`, `name`, `founder_pid`, `members: Vec<Vec<u8>>`, `epoch=0`, `founder_sig`. Canonical signing bytes:
```
DOMAIN || "create" || group_id (32)
       || name_lp || founder_pid_lp
       || epoch_be (8)
       || count_be (4) || sorted_member_lp*
```
where `_lp` means length-prefixed (u32-be) and `sorted_member_lp*` is the member set sorted lex byte-order and length-prefixed. Sorting before encoding means semantically-equal member sets produce byte-identical signatures.

Recipient checks: (a) `founder_sig` verifies against `founder_pid`'s embedded Ed25519 pubkey; (b) the DR transport sender PID equals `founder_pid` (a stranger can't spoof the founder field); (c) the recipient is in `members` (silent ignore otherwise).

**MembershipUpdate.** Founder-signed. Fields: `group_id`, `added: Vec<Vec<u8>>`, `removed: Vec<Vec<u8>>`, `epoch`, `founder_sig`. Canonical bytes:
```
DOMAIN || "update" || group_id (32) || epoch_be (8)
       || added_count_be || sorted_added_lp*
       || removed_count_be || sorted_removed_lp*
```

Founder PID is NOT carried inside the variant — receivers re-attach the locally-stored `groups.founder_pid` at verify time via `verify_membership_update(founder_pid)`. The plain `verify_signature` deliberately returns `BadSignature` for MembershipUpdate so a careless caller can't accept an unverified update. Recipients apply only the next epoch (`epoch == stored_epoch + 1`); stale updates do nothing and gaps fail without mutation. Membership, epoch, evicted receiver keys and fresh local sender state commit atomically. Missing-epoch retrieval is still open (M09).

**SenderKeyDistribution.** Carries a `SenderKeyBundle` (§12.3) and its v2 inner signature, verified with `verify_skd` against the outer DR sender. Signed epoch/generation and chain identity pass the replay gate before installation. Both sender and recipient must be current local group members.

**MembershipSnapshot (P04).** A complete roster signed by the pinned founder,
bound to the local recipient and the DR-authenticated founder sender. Version 1
signing bytes are `ME55-group-snapshot-v1 || ver_be32 || group_id || name_lp ||
founder_pid_lp || recipient_pid_lp || epoch_be64 || count_be32 || sorted_member_lp*`.
Names are 1–1024 UTF-8 bytes, rosters 1–256 distinct valid PeerIds, controls at
most 256 KiB. Unknown groups require the local recipient in the roster. Known
groups cannot change founder, decrease epoch, or install a different roster/name
at the same epoch. An identical same-epoch snapshot does not reset keys; a local
Leave tombstone conflicts with an old invitation. A newer snapshot may skip
deltas, clears receiver chains while retaining watermarks, and atomically rotates
the local sender chain or deletes it if excluded. Needed SKD recovery is P05.

Founder add saves the newcomer-specific snapshot before its SKD jobs in the same
transaction. Existing members get the delta; removed members also get the delta
to preserve their tombstone, but no subsequent keys/payloads. Snapshot contains
no chain secrets or past history. The intermediate P04 negotiated direct-message/4.0.0; v3
peers fail negotiation and leave the sender's durable queue pending. Existing
queued ciphertext, ratchet/Megolm algorithms, AD, KDF and old signature layouts
are unchanged. This intermediate protocol line is not a published stable release.

**Leave.** Self-signed by the leaver's Ed25519 identity. Fields: `group_id`, `leaver_pid`, `epoch` (current at the time of leave), `leaver_sig`. Canonical bytes:
```
DOMAIN || "leave" || group_id (32) || leaver_pid_lp || epoch_be (8)
```
Self-signing lets other members verify the announcement even if a relay forwarded it from a peer who isn't currently a peer of theirs at the moment they see it.

Files:
- `src/protocol/group.rs::GroupControl` + `canonical_*_bytes` helpers + `GroupControl::verify_signature` / `verify_membership_update`.
- `src/storage/group_delivery.rs::apply_group_control_in` and `group_snapshot.rs::group_install_snapshot_in` — transactional recipient application.

### 12.5. Group send / receive flow

**Send** (`src/core/node.rs::group_send`):
1. `queue_group_message` checks local membership and starts one SQLite transaction. It loads or creates the sender chain; a fresh chain also creates signed SKD intents for the current members.
2. Compute `ad = build_group_ad(group_id, my_pid)` and encrypt once with the unchanged Megolm primitive.
3. Commit the advanced sender chain, one local history row and each recipient's encrypted-at-rest intent together. Any write/COMMIT failure rolls everything back; nothing has been sent yet.
4. The common durable outbox fetches missing prekeys, prepares each recipient's outer DR ciphertext and commits the advanced DR with the immutable wire bytes. Retries do not re-encrypt or extend expiry.
5. Each recipient has an independent delivery state. Its outbox row is retired atomically with its acknowledged status only after the authenticated request-bound commit ACK. Membership is rechecked before delivering queued SKD/group payloads. A backed-off bootstrap/invitation stays ahead of later payloads in that peer's queue.

**Receive** (`decrypt_received_content` → `MessageStore::commit_received_group`):
1. Check the persisted receipt before repeated bootstrap/decrypt. Decrypt the outer DR on a candidate. Require both the sender and local recipient to be current members.
2. Load a candidate `ReceiverChain`, compute `build_group_ad(group_id, sender)`, and verify/decrypt with the unchanged Megolm primitive.
3. One transaction commits receipt, outer DR, candidate receiver chain, history and any bootstrap OTPK consumption. Kind=1 instead applies the verified control and durably queues necessary SKD effects in the same transaction.
4. Only after application commit install the outer RAM candidate, emit a group message event and return Applied. P05 additionally permits an atomic encrypted dependency/outer-DR/OTPK commit returning Deferred, with no history/receipt/event. Authentication or storage failure rolls back the attempted receive. See §12.9.

### 12.6. Membership rotation — forward secrecy (Phase 5)

Triggered on remove or leave. Every remaining member generates a fresh `SenderChain` and broadcasts a new `SenderKeyDistribution` to every other remaining member. The old chain key (now cached in the departed peer's `their_sender_keys`) is useless for any post-rotation ciphertext because the chain key is replaced wholesale.

**Founder side** (`commit_local_group_control`): signs the next MembershipUpdate and commits the diff, epoch, receiver-key deletion, rotated sender chain and durable control/SKD jobs together. A failed write prevents both state change and fan-out.

**Recipient side** (`commit_received_group` / `apply_group_control_in`):
- `MembershipUpdate` with `removed.len() > 0`: rotate own chain inside the membership commit, then distribute it. If removed ourselves, drop our sender chain and gate send/receive/key installation on local membership.
- `MembershipUpdate` with `added.len() > 0`: for each added peer, forward my CURRENT bundle (no rotation — adds don't compromise existing chains).
- `Leave`: verify its signature and exact current epoch; atomically remove the member/receiver key, record the replay watermark and rotate our sender chain. A stale Leave cannot evict a later rejoiner.

Caveat: rotation is event-driven, not per-message. Messages already in flight at the moment of the rotation event remain decryptable by the departed peer with their cached old chain key — see `audit/INVARIANTS.md` §26 for the exact PFS-best-effort semantics.

Files:
- `src/storage/store.rs::group_apply_membership_in` / `group_apply_leave_in` / `group_rotate_sender_in_transaction`
- `src/storage/group_delivery.rs::commit_received_group` / `queue_bundle_in` / `commit_local_group_control`
- `src/core/group_delivery.rs`: durable group command entry points

### 12.7. Storage (at-rest)

Five new SQLite tables; sender-chain blobs and group-message plaintext are AEAD-wrapped under the §10 DEK.

```
groups            (group_id PK, name, founder_pid, epoch, created_at)        -- public metadata
group_members     ((group_id, peer_id) PK, joined_at)                        -- public metadata
my_sender_keys    (group_id PK, state_blob AEAD, updated_at)                 -- SECRET — chain state
their_sender_keys ((group_id, peer_id) PK, state_blob AEAD, updated_at)      -- SECRET — chain state
group_messages    (id PK, group_id, sender, ciphertext AEAD, ts, ttl)        -- decrypted plaintext history
voice_chain_use   (group_id PK, gen, used)                                   -- voice indexes in the current generation (schema v11)
```

PeerId columns stay in clear (same query-efficiency-over-metadata-privacy trade-off as §6 / §10). The chain state blobs use the same `encrypt_at_rest` AEAD as `ratchet_sessions.state_blob`.

File: `src/storage/store.rs` — `group_*`, `my_sender_key_*`, `their_sender_key_*`, `group_message_*` methods.

The original 2026-10-27 membership package changed transaction boundaries only.
P03 subsequently added schema v5 and durable transactional group delivery; P04
adds the signed snapshot and v4 negotiation described above, without another DB
migration. `group_create_atomic` still inserts metadata/members once; replay
cannot seed old members into an existing group. Automatic dependency/gap recovery
is implemented by P05 (§12.9). The frozen Lumen/Orbit EXE/APK snapshot predates these packages.

### 12.8. Threat model summary

| Property | Status | Notes |
|---|---|---|
| Confidentiality against non-members | ✅ | Group chain key never leaks outside; outer 1:1 DR adds a second layer. |
| Authenticity against group OUTSIDERS | ✅ | Per-message Ed25519 sig with chain-bound key; canonical bytes domain-separated. |
| Authenticity against group INSIDERS | ⚠️ partial | Chain key is shared via SenderKeyBundle; a malicious member can forge for THEMSELVES (signing key is bound to chain) but NOT for another member (need that member's Ed25519 private). |
| Forward secrecy across removes/leaves | ✅ best-effort | Sender-chain rotation on event. Pre-rotation in-flight messages are still decryptable by the departed peer if they receive them — INVARIANTS §26. |
| Replay resistance | ✅ | Single-use message keys; replay returns `MessageKeyMissing`. Out-of-order within MAX_SKIP=1000 works; outside MAX_SKIP returns `TooManySkipped`. |
| Membership integrity | ✅ | Founder-signed CreateGroup + MembershipUpdate; epoch monotonic. |
| Metadata privacy (group membership visible on disk) | ❌ | `group_members.peer_id` is in clear. Same trade-off as DM contacts. |

### 12.9. Durable dependencies and nonce-bound recovery (P05)

Schema v6 adds an encrypted bounded dependency inbox and durable outstanding
requests/nonce ledger. Direct v5 responses are Applied, Deferred or Rejected;
only Applied retires immutable outbox bytes or authorizes a mailbox ACK.
Deferred commits outer DR and bootstrap OTPK with the dependency, retaining the
original expiry and a distinct waiting state without exhausting transport retries.
Application drain commits inner state/history/receipt and removes the dependency
atomically; events follow commit. See INVARIANTS §38 for bounds and tests.

The separate group-recovery/1.0.0 channel carries only signed requests and bounded
non-secret status/founder proofs. Request canonical bytes use
`ME55-group-recovery-v1 || ver_be32 || group_id || requester_lp || responder_lp ||
need_discriminant || need_fields || nonce32 || expires_be64`. Roster need includes
optional known epoch; key need includes exact epoch/sender/generation/key/index.
Every variable field is length prefixed. Requester must equal the Noise peer.

Actual roster/SKD replies stay inside pairwise DR. Their signature uses
`ME55-group-recovery-response-v1 || ver_be32 || nonce32 || group_id || epoch_be64 ||
sender_lp || recipient_lp || expires_be64 || SHA256(exact_inner_control_bytes)`.
A durable live expected request, correct recipient/responder and inner authority
signature are all required. Forwarded founder proof supplies only a route, never
snapshot installation authority. Replaying a consumed nonce cannot reset keys.

Group message v2 uses the AD/signature domain above. ChaCha20-Poly1305, zero nonce
with one-use chain message keys, KDF and chain evolution remain unchanged. The
signing seed is local; SKD contains only verification key plus symmetric state.
Rotations require new identity and strictly larger generation. The local
generation floor survives exclusion/re-add; each received payload atomically
advances a durable next-index floor. Fresh-epoch continuation of an unchanged
chain cannot fall below it; same-epoch missing-state repair requires nonce binding.

No old chain-key archive is created. Recovery prioritizes the original pending
SKD wire. If it is gone and current bundle has passed the needed index, the old
payload becomes history_key_unavailable. A fresh nonce can obtain the current
position for future traffic. Migration preserves legacy group wire/history under
protocol_upgrade_requires_resend, never re-encrypting under the old message ID.
Current negotiation is exclusively direct-message/5.0.0, no v4 fallback. Physical
devices, production network acceptance and an independent audit are still separate.

## 12A. Post-quantum X3DH (Phase 2 — shipped)

Historical primitive description; P07 §12E and P08 §12F supersede the original
wire compatibility, defaults and policy. Current peers negotiate direct v8 and
repair v3 only, not the additive legacy fallback described by the old shapes.

**Purpose.** Defend against `harvest-now-decrypt-later` attacks. Every classical X25519 cipher session being recorded today is decryptable when a sufficiently large quantum computer arrives (Shor's algorithm). Hybrid PQ-X3DH protects against this by mixing an ML-KEM-768 (NIST FIPS 203, formerly CRYSTALS-Kyber) shared secret into the initial key agreement alongside the classical X25519 DH outputs.

**Long-term keys.** Each identity now holds, in addition to the Ed25519 signing key and the signed X25519 prekey:
- 32-byte signing key (Ed25519, unchanged)
- 32-byte X25519 prekey (unchanged)
- 64-byte Ed25519 signature over `ME55-prekey-v1 || x25519_pub` (unchanged)
- **1184-byte ML-KEM-768 encapsulation key (public, shared)**
- **2400-byte ML-KEM-768 decapsulation key (private, never transmitted)**
- **64-byte Ed25519 signature over `ME55-ml-kem-prekey-v1 || ml_kem_ek`**

The PQ signature uses a distinct domain separator from the X25519 prekey signature so a captured X25519-prekey signature cannot be transplanted onto the ML-KEM encapsulation key (INVARIANTS §1).

**Wire shape.**
```
PrekeyResponse {
    x25519_public: [u8; 32],
    signature:     [u8; 64],
    otpk:          Option<OneTimePrekey>,
    pq_prekey:     Option<MlKemPrekey>,    // ← Phase 2
}
MlKemPrekey {
    ek:        Vec<u8>,    // 1184 bytes
    signature: [u8; 64],   // over ML_KEM_PREKEY_SIG_DOMAIN || ek
}

EncryptedPayload {
    // ...existing...
    ml_kem_ct: Option<Vec<u8>>,   // 1088 bytes; present only on the
                                  // first message of a hybrid session
}
```

Both new fields use `#[serde(default, skip_serializing_if = "Option::is_none")]` so old peers ignore them (clean classical fallback) and the wire format is strictly additive.

**Hybrid KDF.** Initiator computes:
```
(ct, ss_pq) = ml_kem_encapsulate(responder.pq_prekey.ek)
SK = HKDF-SHA256(
    salt = [0u8; 32],
    ikm  = X25519_dh1 || X25519_dh2 [|| X25519_dh3] || ss_pq,
    info = "ME55-x3dh-pq-v1" [or "ME55-x3dh-otpk-pq-v1"]
)
```

Ciphertext travels in `EncryptedPayload::ml_kem_ct`. Responder decapsulates with its long-term ML-KEM decapsulation key:
```
ss_pq = ml_kem_decapsulate(my.ml_kem_dk, ct)
```

And reconstructs the same HKDF on its side.

**Domain separation.** Hybrid uses DISTINCT info tags from classical X3DH (`ME55-x3dh-pq-v1` vs `ME55-x3dh-v1`, `ME55-x3dh-otpk-pq-v1` vs `ME55-x3dh-otpk-v1`). A downgrade-attacker who strips `ml_kem_ct` causes the responder to switch to classical info tag; the resulting SKs differ, AEAD on the first message fails, no SK leak (INVARIANTS §27). A subtler vector strips `pq_prekey` from the fetched `PrekeyResponse` so the initiator never attempts the PQ leg (no AEAD tripwire) — this is over the Noise channel (network MITM can't), and WP-W defends a malicious responder with a signed capability assertion (`suites` bitmap, verified by `capability_consistent`), TOFU capability pinning (`is_pq_downgrade`), and an operator `pq_mandatory` cutover; first-contact-with-no-pin residual is documented in INVARIANTS §27.

**Sizes.**
- Long-term identity storage: +3648 bytes (ek + dk + sig).
- Per-prekey-fetch wire overhead: +1248 bytes.
- Per-first-message wire overhead: +1088 bytes.
- Per-steady-state-message: zero (ml_kem_ct absent after first message).

**File pointers.**
- `src/core/identity.rs::generate_signed_ml_kem_prekey` — keypair + signature generation.
- `src/core/identity.rs::ml_kem_prekey_signing_bytes` — canonical signing bytes.
- `src/crypto/x3dh.rs::pq_encapsulate` / `pq_decapsulate` — ML-KEM wrappers.
- `src/crypto/x3dh.rs::initiator_derive_hybrid` / `initiator_derive_with_otpk_hybrid` — hybrid 2-DH / 3-DH initiator paths.
- `src/crypto/x3dh.rs::responder_derive_hybrid` / `responder_derive_with_otpk_hybrid` — hybrid responder paths.
- `src/core/node.rs::build_x3dh_hello` — initiator integration; four-way (OTPK × PQ) ladder.
- `src/core/node.rs::bootstrap_responder_and_decrypt` — responder integration; four-way ladder.
- `src/core/node.rs::verify_pq_prekey` — sender-side signature verification before caching.
- `src/storage/store.rs::save_pq_prekey` / `load_pq_prekey` — Phase 2.B SQLite persistence.

**Limits.** ML-KEM contributes at establishment. Subsequent Double Ratchet DH
steps use X25519; no periodic PQ ratchet or PQ post-compromise recovery is
implemented. Protection against a passive archive attacker assumes the ML-KEM
contribution and hybrid combiner remain secure and endpoint secrets are not
available. This is not a claim of PQ authentication or recovery after endpoint
compromise. P08 enforces the establishment policy; it does not add new primitives.

---

## 12B. Session-ID DHT addressing (Phase 4 — shipped)

**Purpose.** Hide recipient PeerId from passive DHT observers. The legacy `drop_kad_key(recipient_pid, sender_pid, slot)` exposes both party PeerIds in the hash preimage; a wide-scale DHT crawler enumerating known PeerIds can correlate `(R, S, slot)` tuples against observed records.

**Mechanism.** After X3DH derives the root key `sk`, both peers compute:
```
session_id = HMAC-SHA256(sk, "ME55-session-id-v1")
```

Symmetric (both sides have `sk`), 32 bytes, never transmitted on the wire. Used as an opaque addressing token for DHT mailbox drops:
```
session_drop_kad_key(session_id, slot) = SHA-256(
    "ME55-session-mailbox-drop-v1" || session_id || slot_id_be8
)

session_ack_kad_key(session_id, slot) = SHA-256(
    "ME55-session-mailbox-ack-v1" || session_id || slot_id_be8
)
```

A passive observer of the DHT sees only an opaque hash — no PeerId preimage. Enumerating the 2²⁵⁶-sized session_id space is infeasible.

**Migration window.** While the network upgrades from pre-Phase-4 to Phase-4, drops are published in PARALLEL under both legacy and session-keyed addresses so pre-Phase-4 recipients can still fetch. ACKs and republish follow the same parallel pattern. After universal Phase-4 adoption the legacy path can be retired with a one-line change.

**File pointers.**
- `src/crypto/ratchet.rs::derive_session_id` + `RatchetState::session_id()` — derivation and getter.
- `src/network/mailbox.rs::session_drop_kad_key` / `session_ack_kad_key` — Kad key derivation.
- `src/core/node.rs::put_mailbox_drop_bytes` — parallel publish.
- `src/core/node.rs::poll_mailbox_slots` — parallel poll under all active session_ids.
- `src/core/node.rs::publish_mailbox_ack` — parallel ACK.
- `src/core/node.rs::republish_mailbox_drops` — parallel republish + parallel ACK polling.

**What this does NOT do.** Hide recipient from a RELAY operator. The relay still sees `(transport_peer, request_response_target)` for direct DMs. Recipient anonymity against a relay requires onion routing (Phase 6).

---

## 12C. Deniable DMs (Phase 3 — opt-in)

**Purpose.** Remove cryptographic proof-of-authorship from 1:1 DMs. With a per-message Ed25519 signature, any third party with the sender's pubkey can prove "Alice wrote this exact ciphertext at this exact time" — undesirable in coercive scenarios where a journalist / activist might be compelled to surrender past transcripts. Deniability matches Signal's standard property: any session participant could have produced the envelope (both hold the symmetric AEAD key), so no third-party proof of authorship exists.

**Mode.** Opt-in via `--deniable-dm`. Off by default for wire-compatibility with peers expecting the signed legacy path.

**Wire-level changes when deniable mode is on.**

| Path | Field | Signed mode (legacy) | Deniable mode (Phase 3) |
|---|---|---|---|
| Direct | `signature` | non-empty 64-byte Ed25519 sig over domain-separated canonical bytes | **empty** (`Vec::new()`) |
| Sealed | inner cert payload | length-prefixed `sender_pid \|\| signature` (signature non-empty) | length-prefixed `sender_pid \|\| signature` (signature length zero) |

Wire shape is unchanged at the serde level (the `signature` field is still present, just empty) — there's no protocol-ID bump, no schema migration. The receiver's `verify()` / `verify_sealed()` branches on `signature.is_empty()` to skip the cryptographic check.

**What still provides authenticity.**
- **Session establishment** is authenticated by X3DH-lite: the responder's signed X25519 prekey (Ed25519 signature over `ME55-prekey-v1 || x25519_public`) binds the session to the responder's long-term identity.
- **Per-message integrity** is authenticated by the Double-Ratchet AEAD (`§8`). The message key is symmetric and derived from a chain key shared by both participants; an AEAD verification failure on receive means either:
  - the ciphertext was tampered with in transit, OR
  - the sender's claimed `from` doesn't match the actual session-holder (forgery attempt).
  Both cases drop the message at the AEAD layer — same outcome as a `BadSignature` would produce in the signed path, just one layer downstream.

**Deniability property formally.** Given a transcript `T = (envelope_1, ..., envelope_n)` between Alice and Bob in deniable mode, and Alice's compromised long-term Ed25519 key `sk_alice`:
- A third party CANNOT cryptographically prove "Alice produced envelope_k" for any k, because:
  - The envelope carries no signature by Alice.
  - The AEAD tag is verifiable only by someone with the session symmetric key, which BOTH Alice and Bob have.
  - Bob could have produced envelope_k claiming `from = alice_pid` after the fact, and the resulting envelope is indistinguishable from one Alice actually sent.

This is "online deniability" / "offline transcript deniability" — same property Signal advertises.

**What deniability does NOT provide.**
- It doesn't hide that a conversation happened (metadata still leaks at the libp2p / DHT level; sealed sender and §28 session-ID addressing cover that orthogonally).
- It doesn't help if the third party WAS Alice's session counterparty (Bob can selectively reveal his copy of the AEAD key to prove "Alice sent these messages TO ME", but cannot prove the same to anyone else without compromising the key).
- Group chats are NOT deniable: Megolm sender chains use per-message Ed25519 signatures load-bearing for §24 (cross-member anti-impersonation). Group deniability requires a designated-verifier or MLS rewrite — deferred.

**File pointers.**
- `src/protocol/message.rs::new_direct_deniable` / `new_sealed_deniable` — deniable constructors.
- `src/protocol/message.rs::verify` / `verify_sealed` — empty-signature branch.
- `src/protocol/message.rs::is_deniable_direct` — predicate for logging/audit.
- `src/core/node.rs::ratchet_encrypt_and_wrap_bytes` — constructor selection based on `config.deniable_dm`.
- `src/cli.rs::Cli::deniable_dm` + `src/core/config.rs::Config::deniable_dm` — opt-in flag.

---

## 12D. Session repair and collision receiving branches (P06)

Negotiated direct-message/6.0.0 adds an optional repair transcript tag. Normal
same-session ciphertext retains its prior layout when the tag is absent; no
v5 negotiation fallback exists. Collision branches reuse existing DR chain KDF
and AEAD, retaining only fixed-header receiving/unconsumed skipped keys and an
opaque mailbox SID. They never retain the losing root/sending/DH-private state
or archive consumed keys. Their durable limits/expiry are INVARIANTS §39.

Repair uses signed bounded frames on /ME55/session-repair/1.0.0. Canonical signing
bytes under ME55-session-repair-v1 include version/subtype, LP identities/body,
old SID commitment, generation, both nonces, expiry and all bundle/eph/OTPK/PQ
fields. Repair-only bundles have bounded hex binary encoding; the established
prekey protocol is unchanged. Both signed Offer and Challenge plus eph/OTPK/PQ
selection produce a SHA256 transcript hash. Existing X3DH/hybrid KDFs remain
unchanged; shared capability/PQ policy and contributory-DH checks precede use.

The repaired root is HKDF-SHA256(IKM=X3DH SK, salt=transcript hash,
info=ME55-session-repair-root-v1, L=32). Directional confirmation is HMAC-SHA256
under that new SK over ME55-session-repair-confirm-v1 || role_byte || tag
(0=Commit initiator, 1=responder ACK). MAC verification is constant-time. Commit
contains a signed, AEAD-authenticated DR initialization packet using repaired AD;
its fixed confirmation plaintext is not application history. This allows the
responder to send first after commit without retaining the original root.

Repaired AD is ME55-session-repair-ad-v1 || LP(legacy peer-pair AD) || transcript
hash, followed by the unchanged DR header AD inside ratchet AEAD. Payload tag
must match the active repair anchor. Removing/replacing it does not authorize
legacy decryption. SID commitment is SHA256(ME55-session-commitment-v1 || SID);
the secret SID itself never appears in repair frames. New local index tags use
DEK-keyed HMAC ME55-session-repair-index-v1 with LP purpose and peer.

Generation and committed receipt survive blob/nonce expiry. Secret candidate
and confirmation key use existing DEK AEAD, with drop-time zeroization in memory.
Commit-sent candidates remain until authenticated resolution, without timeout
reset. A signed negative Status leaves an explicit unresolved state. Old prepared
wire is fenced rather than re-encrypted under a new root. P07 rotation, P08
complete PQ cutover, P22 independent review and P24 physical tests remain separate.

## 12E. Signed prekey lifecycle and envelope v2 (P07)

Current negotiated protocols are direct-message/7.0.0, prekey/2.0.0 and
session-repair/2.0.0, with no protocol fallback. P06 root/confirmation/repair AD
and the DR/X3DH chain KDFs are unchanged. P08 complete PQ enforcement is separate.

A locator is BE64 generation || X25519 public[32] || BE64 issued_at || BE64
send_until. Generation is at most i64::MAX; send_until=issued_at+7 days. The
ME55-prekey-ref-v2 signature authenticates this exact locator. Capability v2
signs ME55-prekey-cap-v2 || LP(locator) || ref_signature[64] || LP(existing
canonical capability fields), including public/OTPK/PQ. Reference and capability
signatures and the immutable per-peer generation/locator watermark are checked
before new preparation. No legacy cache is promoted into a v2 proof.

The signed initiator reference and exact responder locator travel in the first
payload. Responder DH uses those operands, never a newer cached initiator key.
Maximum envelope TTL is seven days, with original timestamp and expiry immutable.
New use of a key ends at send_until. Its secret remains acceptable through
accept_until=send_until+7 days, even after an early rotation. Current plus at
most eight retained keys; quota refuses extra rotation without discarding valid
keys. Fixed expiry never extends on load/retry. No old-key archive is created.

V2 DR AD is ME55-dm-ad-v2 || LP(peer-pair or repaired AD) || BE64 authored_at ||
BE64 expires_at || kind_byte || selector_presence || optional LP(locator) ||
hello_presence. A hello adds ME55-x3dh-hello-ad-v2 || ephemeral[32] ||
LP(initiator locator) || initiator ref signature[64] || LP(responder locator) ||
OTPK_presence || BE64(OTPK id, zero if absent) || PQ_presence || LP(PQ ciphertext).
The unchanged DR adds its header. Thus deniable mode also authenticates expiry,
kind, timestamp, selector and both establishment operands. V2 envelope signatures
use ME55-dm-v2 / ME55-sealed-dm-v2, version byte, LP recipient/sender/payload,
BE64 timestamp/TTL, type byte and optional LP selector with a presence byte.

Sealed v2 retains ECIES X25519 + HKDF-SHA256 + ChaCha20-Poly1305, with salt
ME55-sealed-sender-v2 and info ME55-sealed-key-nonce-v2 (44 bytes split 32/12).
AAD is ME55-sealed-selector-ad-v2 || LP(recipient) || LP(locator). The clear
selector must exactly identify a still-acceptable own key before unseal. It
reveals a recipient prekey generation/time window, not the sender. It does not
add seal-layer forward secrecy against compromise of that retained key.

Identity format 2 validates current/retained private-public pairs, signatures,
lifetimes, uniqueness, quota and ML-KEM key-pair correspondence. Legacy keys
migrate once with fixed grace; invalid material refuses replacement. The same
Ed25519 PeerId and ML-KEM identity persist. Rotation and pruning save a complete
candidate atomically under ProfileLock before RAM installation; a post-replace
flush error reloads the complete file. Startup and a 60-second tick rotate when
seven days are due, once after missed periods. A persistence error stops the
node. Normal preparation/advertising refuses an expired current key meanwhile.

Schema v8 stores the complete DEK-encrypted verified bundle plus a monotonic
locator watermark (peer equality/locator metadata is visible like prekeys_seen).
Cache/base public/PQ pin/watermark commit together. V1 active-session packets and
durable dedup retain their old authentication layout, with at most nine valid
own keys for legacy unseal. Legacy unconfirmed hello jobs retain bytes/history/
TTL but are fenced protocol_upgrade_requires_resend. Other outcomes include
expired_prekey, unknown_prekey_generation and awaiting_fresh_prekey.

Repair v2 signs ME55-session-repair-v2 and uses the own key in persisted Offer/
Challenge even after rotation. A valid older exchange can finish without rolling
back a newer cache. V8 removes pre-commit legacy pending exchanges; committed
candidates remain immutable and can only finish via matching ACK/nonce-bound
status proof or exact committed-receipt dedup. A legacy Commit never authorizes
new establishment. Tests and final source identity are in COMPLETION_STATUS.

## 12F. Mandatory hybrid establishment and authenticated policy upgrade (P08)

Config defaults to pq_mandatory=true on all entry points; missing serialized
fields use that default, explicit false/--allow-classical opt out. Optional
classical establishment requires absence of a durable PQ pin. A validated offered
PQ key must be used successfully: encapsulation failure never falls back, in
normal X3DH or repair. Both consume one fully verified persisted bundle snapshot,
not independently cached public/PQ/OTPK operands. Inbound missing/invalid PQ
ciphertext fails before history, DR advancement or private OTPK consumption.

RatchetState, receive-only branch, anchor and candidate carry EstablishmentSuite:
Unknown, ClassicalX25519 or HybridX25519MlKem768. Missing legacy fields stay
Unknown. Only actual successful establishment selects a suite; cache/policy do
not relabel it. Responder installation follows authenticated first AEAD and the
same durable receive transaction. Mandatory application sends/receives require
Hybrid; durable duplicate receipts may resolve already committed bytes first.

Schema v9 adds encrypted SuiteRecord BLOBs for prepared outbox/mailbox rows.
Each binds suite, scope, row, recipient, SHA256(wire), original expiry and slot
(mailbox only) under the existing DEK AEAD. Verification checks those bindings
and the actual submitted wire. NULL means Unknown; tampering/errors fail closed.
Preparation commits wire, suite proof, DR, anchor and PQ watermark atomically.
The new watermark uses the existing purpose-separated keyed repair index with
purpose pq-required; verified capability and actual Hybrid writes are monotonic.
Migration seeds existing PQ pins without guessing old suite; pre-commit repair
is discarded while commit-sent candidate/bytes remain. Old disallowed prepared
jobs become pq_policy_requires_resend with original wire/history/expiry intact.

Known non-Hybrid sessions under local mandatory policy may start PolicyUpgrade
without deleting the healthy DR. StateLoss still requires genuine missing blob.
Both reuse the signed two-nonce P06 exchange, exact P07 operands and key
confirmation. PolicyUpgrade requires Hybrid even for an optional responder;
replacement and pin commit together before RAM installation. Lost ACK/status
retains the candidate and uncertainty; neither timeout nor BadAEAD resets it.

New protocols are /ME55/direct-message/8.0.0 and
/ME55/session-repair/3.0.0, without fallback. Repair v3 signing bytes are
ME55-session-repair-v3 || BE32(3) || cause_byte (StateLoss=0, PolicyUpgrade=1) ||
LP(sender) || LP(recipient) || old_commitment[32] || BE64(generation) ||
nonce_a[32] || nonce_b[32] || BE64(expires_at) || LP(existing canonical body).
The transcript authenticates the signed Offer/Challenge including cause. P06
root/confirmation/repair AD KDFs, P07 envelope/AD/sealed v2, prekey v2 and all
X3DH/DR primitives remain unchanged. Legacy v1/v2 hashes omit default StateLoss
and keep their prior signature layout. They can resolve only exact durable
receipts or previously commit-sent candidates through matching ACK/nonce status;
they cannot establish a new session. A legacy candidate lacking suite activates
as Unknown and remains subject to the application policy gate.

Typed API/delivery outcomes distinguish required/encapsulation/invalid ciphertext,
session upgrade, explicit resend and awaiting upgrade confirmation. No endpoint
plaintext, SID, private key, shared secret or token is logged by these paths.
Evidence and limits are in COMPLETION_STATUS; Hybrid means PQ establishment,
not PQ DR, Noise, Ed25519 authentication, group signatures or metadata hiding.

## 12G. Immutable mailbox transport (P11 foundation)

`protocol/mailbox{,_rpc}.rs` defines record, recipient Applied ACK, keeper storage
receipt and authenticated `/ME55/mailbox/1.0.0` RPC. The exact canonical layouts
and domains are recorded in `plans/P11_P13_MAILBOX_DESIGN.md`. SHA256 drop identity
uses exact original wire bytes; record key includes both peer identities. A
shorter legacy stored expiry may reduce the signed transport deadline, never
extend the unchanged envelope. Ed25519 authenticates these transport statements;
X3DH/DR/Megolm, envelope v2 and direct8/repair3 are unchanged.

Client schema10 retains P08 actual suite proofs in encrypted jobs; no cache or
setting promotes Unknown. Keeper schema1 uses the existing profile DEK AEAD, with
HMAC-SHA256 equality indices under the three purpose-separated keeper domains in
the approved design. Record, append-only sequence and signed storage receipt
commit together. ACK tombstone replaces payload only on valid recipient signature
with identical tuple/drop/deadline. Receipt means keeper storage, not decryption,
recipient commit or read status. P12 activated opt-in storage on both public
keepers and verified two receipts, sender disconnect, SIGKILL/restart and exact
wire fetch. Sender retries/periodic PUT preserve wire/deadline; a new receipt may
refresh commit time for the same record after keeper restore without extending
retention. Full application catch-up/commit ACK remains P13; physical retention
acceptance remains P24. Binary rollback preserves current ratchet/profile data;
an advanced schema requires a compatible roll-forward, never a stale DB reset.

## 12H. Voice messages (kind 3 and 4)

Format and limits: `src/protocol/voice.rs`; decisions: `plans/VOICE_MESSAGES/reports/V0_ADR.md`.

No primitive, KDF, signature domain or AD layout is new. A part is a fixed
binary frame (`VoiceInfo`, index, length, audio, zero padding) that takes the
place of the text plaintext:

- **kind=3:** frame → Double Ratchet (§8) → `EncryptedPayload` with `ad_ver=2`.
  `associated_data_v2` already covers `kind`, so a part cannot be relabelled as
  a text or the reverse.
- **kind=4:** frame → own sender chain, `encrypt_v2` under `ME55-group-msg-v2`
  and `build_group_ad_v2` (§12.3) → binary group body → Double Ratchet as above.
  All parts of a recording are encrypted once; every member gets the same body.

Only the encoding differs: the payload is binary instead of JSON and the outer
JSON envelope is padded with spaces to exactly 16384, 49152 or 122880 bytes.
The signed or sealed envelope of §5 covers the binary payload bytes. Padding
inside the frame is covered by the AEAD; padding outside must be spaces, any
other byte is refused. Kinds 3 and 4 in the older JSON payload are refused with
`InvalidContent` before decryption, so a ciphertext has one accepted encoding.

The replay receipt (§10.5) of a part hashes the binary payload
(`voice::receipt_payload`) under the same domain. Text receipts are unchanged.

**Chain use.** A member without voice support never opens kind 4, so every voice
index is a gap for it, and `ReceiverChain` refuses gaps above 1000. The sender
replaces its chain by the ordinary rotation of §12.6 after 500 voice indexes as
soon as no text of the old generation is unconfirmed, and always before the
count passes 900. The check also runs before a text (`voice_rotation_due`).

**A refused session opening.** A part may carry the X3DH hello of §7. If the
recipient cannot store its content now, it still commits the session. The ratchet
itself is not touched: the ordinary decryption spends the message key, and the
opened part is stored in `voice_kept_openings` under the at-rest AEAD (§11) in
the transaction that saves the session, the reply prekey and the consumed one-time
prekey. Its row is named by the receipt tag of §10.5 (HMAC under the DEK, same
domain), which the body repeats, so that a swapped row is an error. The identical
ciphertext is recognised by that tag and never decrypted again. A failed
authentication changes nothing. Limits and answers: INVARIANTS §43.

**What an observer sees.** A keeper and the recipient's network see `kind` (it
was never encrypted), one of three sizes and the number of parts, hence an
approximate length. A relay sees only Noise traffic. The content, the exact
length, the duration label and `voice_id` are inside the ratchet ciphertext.

**Capability.** Support is the protocol name `/ME55/voice-message/1.0.0` in an
Identify message authenticated by Noise, or a valid recording from that peer. A
peer without it gets an ordinary text (kind 0); voice is not encrypted for it.

## 12I. Metadata formats (kind 5, publisher aliases; read by default, not sent)

`Config::metadata`, decisions and limits in `plans/RELEASE_100/reports/R4_ADR.md`. No new primitive, signature domain or AD layout.

- **Frame** (`src/protocol/metadata.rs`): `version(1) || inner kind(1) || len_be32 || content || zeros`, encrypted by the existing ratchet with `kind = 5` in the v2 AD. The receiver checks version, inner kind <= 2, length and every padding byte. Six frame lengths, each maps to one wire size (4, 8, 24, 64, 128, 256 KiB); none is a voice size.
- **Payload and wire**: the binary payload encoding of §12H in base64 inside the JSON envelope, padded with spaces that the sealed signature does not cover. A receiver accepts them only if the wire length is the step of the ciphertext length. Kind 5 in the ordinary JSON payload is refused.
- **Announcement**: `"meta":1` in the JSON payload, under the sealed signature. It counts only if the author signed; a deniable envelope never announces. Identify over Noise is the other proof.
- **Alias**: Ed25519 seed = the purpose-separated HMAC-SHA256 under the DEK, purpose `mailbox-alias-v1`, over `drop_id = SHA-256(wire)`. It signs the mailbox record and RPC requests of that one message and nothing else. A profile key compromise links old aliases to the profile; a keeper alone cannot link them.
- The recipient accepts a publisher different from the author only for a sealed text or group wire. The receipt is bound to the author from the seal, the mailbox ACK to the publisher in the record.

## 13. Random number generation

All cryptographic randomness comes from `rand::rngs::OsRng`, which on:
- **Windows:** calls `BCryptGenRandom`.
- **Linux:** reads `/dev/urandom` (or `getrandom(2)` where available).
- **macOS:** uses `SecRandomCopyBytes`.

`OsRng` is documented in the `rand` crate as a `CryptoRng`. We do not maintain our own PRNG state.

## 14. Dependencies snapshot

| Crate | Version | Used for |
|---|---|---|
| libp2p | 0.53 | Transport, Noise, Yamux, Kad, Gossipsub, mDNS, request-response |
| ed25519-dalek | 2.1 | Identity signing, envelope signing, prekey signing |
| x25519-dalek | 2.0 (`static_secrets` feature) | DH for X3DH, DH ratchet step |
| chacha20poly1305 | 0.10 | AEAD for ratchet + at-rest |
| chacha20 | 0.9 | Stream cipher for ScrambleStream |
| hkdf | 0.12 | Root-key derivation |
| hmac | 0.12 | Chain-key derivation |
| sha2 | 0.10 | HKDF/HMAC hash, safety number |
| zeroize | 1 | Drop-time zeroization of secrets |
| keyring | 3 | OS-native DEK storage |
| rusqlite | 0.30 (bundled) | Local store |
| serde / serde_json | 1.0 | DTOs and JSON wire format |
| anyhow / thiserror | 1.0 | Error types |
| tracing | 0.1 | Structured logging |
| tokio | 1.35 | Async runtime |
| rand | 0.8 | `OsRng` |
| hex | 0.4 | DEK encoding for keyring |
| clap | 4.4 | CLI parser |
| dirs | 5.0 | Platform-specific data paths |
| bs58 | 0.5 | (carry-over from earlier; PeerId base58 used implicitly via libp2p) |

No supply-chain pinning beyond `Cargo.lock`. Updates intentionally manual.
