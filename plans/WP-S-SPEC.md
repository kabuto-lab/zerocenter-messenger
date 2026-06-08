# WP-S — storage & mailbox durability: implementation spec (gate-ready)

> Closes F18 (F12-backfill-non-atomic), F36 (unbounded session growth), F24 (mailbox-ACK-unauth),
> F25 (mailbox-drop-TTL-no-expires). Swarm design (storage + network) + 2-lens verify each
> (migration sound, eviction broke; interop sound, forgery broke) + orchestrator fold-in, 2026-06-08.
> **Status: CONVERGED.** Impl + `cargo test --lib` blocked on M0.

## F18 — atomic F12 backfill (verify: SOUND)
- **File:** `src/storage/store.rs:247-274`.
- **Change:** the `PRAGMA user_version = 1` bump MUST sit **inside the same transaction** as the
  re-tag UPDATE loop (BEGIN…UPDATE…`user_version=1`…COMMIT). This is a fix to the existing `≤1` block,
  NOT a new version — it composes with the WP-G(1→2)/WP-K(2→3)/WP-N(3→4) ladder.
- The duplicate-guard stays the **`user_version` gate** (authoritative); any byte-length heuristic is
  additive only (legacy PeerIds are ~38 bytes; a 32-byte future encoding must not be mis-skipped).
- **Test:** `migration_v0_to_v1_atomic` (crash mid-loop leaves either fully-old or fully-tagged).

## F36 — idle-session eviction (verify: eviction lens BROKE the draft)
The lazy-restore primitive is sound (`RatchetState::to_json/from_json` round-trips `cks/ns/pn/nr` +
skipped cache; `restore_session_if_persisted` guards on `contains_key`). But two surrounding holes:

- **🔴 Mailbox-poll blindness (inbound message loss).** The session-keyed mailbox poll
  (`node.rs:1981-1995`) derives `session_id` only from in-memory `self.sessions`. Evicting an idle
  session stops the recipient polling that peer's `session_drop_kad_key` slots → **silent loss of all
  queued offline inbound** — worst exactly for the idle peers F36 targets. **Fix:** persist a
  `session_id → peer` index readable from disk by the poll loop (or add an enumerate-persisted-sessions
  API), OR **skip eviction for any session with an active mailbox subscription.** Eviction must not
  remove a session the poll loop still needs.
- **🔴 Offline-send `updated_at` staleness.** `try_send_or_queue` offline branch advances the in-memory
  ratchet but never `persist_session`, so `ratchet_sessions.updated_at` (bumped only by `save_session`)
  goes stale → a peer actively messaged offline can be DELETED by an `updated_at`-keyed retention sweep
  while its authoritative chain lives only in the HashMap. **Fix:** persist on the offline path (= WP-K
  F32) so `updated_at` reflects real activity; make node-side persist-before-evict and the store-side
  retention DELETE **one transaction** (or track true last-activity, not `updated_at`).
- **Test:** `evicted_idle_session_still_polls_mailbox` (or is not evicted while subscribed);
  `offline_send_advances_updated_at`; `evict_then_restore_roundtrips_chain_position`.

## F24 — recipient-signed mailbox ACK (verify: forgery lens BROKE the draft)
- **Base fix (sound):** store a recipient Ed25519-signed token at the ack key; verify-before-act in
  `handle_mailbox_ack_result` (`node.rs:2162`) — load row, require `recipient_pid==row.recipient`,
  recover pubkey via inline-multihash, ack only on signature success. New domain separators
  `ME55-mailbox-ack-token-v1` / `ME55-session-mailbox-ack-token-v1` (byte-distinct from the SHA-256
  key-derivation tags; no §1 collision). Closes the public-key-only forgery.
- **🔴 verify fix — per-drop discriminator.** The draft signs only `DOMAIN || drop_key || slot`, but
  `slot` is a **1-hour bucket** and `drop_key = H(recipient||sender||slot)` — so **all distinct
  messages from one sender within an hour share the same ack_key**, and one genuine ACK validates for
  EVERY same-slot drop → a captured/replayed ACK suppresses a later unfetched message. **Fix:** bind a
  **per-drop discriminator** (SHA-256 of `wire_ciphertext`, or the `mailbox_drops` row-id / a per-drop
  nonce) into the signed bytes AND the verify-side recomputation, so one ACK cannot cover a different
  message at the same `(recipient,sender,slot)`. Add a freshness element (bind `created_at` or a
  sender challenge) so a stale genuine ACK can't suppress a future same-slot drop.
- **Impl notes (from interop lens):** disambiguate legacy-vs-session ACK by matching `rec.record.key`
  to the recomputed key and applying the matching domain; add a `mailbox_drop_by_id` getter (does not
  exist yet) so verify can recompute the expected key.
- **Test:** two distinct drops at the same `(recipient,sender,slot)` — an ACK valid for drop A must NOT
  ack drop B (different ciphertext, never fetched); cross-slot transplant rejected.

## F25 — mailbox-drop Record.expires (verify: SOUND)
- Set `kad::Record.expires = now + DEFAULT_DROP_TTL_SECS` on both legacy and session `put_record`,
  and `set_record_ttl(7d)` + MemoryStore `record_ttl` to defeat the local libp2p-kad ~36h clamp.
  Republish (1800s ≪ 7d) refreshes expires so the record never lapses while the sender republishes.
- Residual (accepted): foreign-node TTL clamp remains; confirm libp2p-kad 0.45.3 honors a far-future
  `expires` once `set_record_ttl` is raised (not empirically verified in design).

## Steps (TLA L3)
1. **[storage]** F18 wrap backfill+bump in one tx. 2. **[storage]** F36 session_id→peer index / subscription-aware eviction + transactional persist-before-evict; depends on WP-K F32. 3. **[wire·GATE]** F24 signed ACK token + per-drop discriminator + verify-before-act + new domains + `mailbox_drop_by_id`. 4. **[wire]** F25 Record.expires + set_record_ttl. 5. **[test]** suite above.

## Residual / blocked
- F36 depends on WP-K F32 (offline persist) to make `updated_at` truthful.
- F25 foreign-node TTL clamp accepted; F24 freshness binding needs crypto-gate.
- Blocked on M0 for impl + tests.
