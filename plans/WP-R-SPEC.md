# WP-R — ratchet/megolm AEAD-ordering: implementation spec (gate-ready)

> Closes F15 (try_skipped mutation-before-auth), F16 (zero-nonce reuse on persist-failure). Swarm
> design + 2-lens verify (F15 sound; F16 incomplete) + orchestrator fold-in, 2026-06-08.
> **Status: CONVERGED.** Impl + `cargo test --lib` blocked on M0; crypto-gates noted.

## F15 — peek-then-remove-on-success (verify: SOUND)
- **File:** `src/crypto/ratchet.rs:314-326` (`try_skipped`).
- **Change:** find `pos`; borrow the entry **immutably** and attempt `aead_decrypt(&entry.mk, …)`;
  call `remove(pos)` **only on `Ok`**. On `Err` return `None`, leaving the cached one-shot key in
  place. `aead_decrypt` is a side-effect-free free function, so a borrowed-only attempt is safe;
  INV-4 (one-shot mk) preserved because removal still happens on every successful decrypt.
- Closes the deniable-mode / sealed-path single-message-DoS (forged `(dh,n)` can no longer burn the
  legitimate key). Wire/storage neutral (skipped cache is in-memory only).
- **Test:** skip a key → inject corrupted-AEAD ciphertext at the cached `(dh,n)` → assert `skipped`
  unchanged AND the genuine ciphertext at that `(dh,n)` still decrypts afterward.

## F16 — persist BEFORE send, hard-fail on persist error
- **Core:** `persist_session` (`node.rs:3828-3841`) changes from `warn!`-only to **returning a
  `Result`**; send-emitting callers gate the wire emission on success, on `Err` log `error!` + surface
  failure + `return` WITHOUT emitting. Non-emitting (receive-side) callers may stay advisory.
- **🔴 verify fix — ALL emission sites, not just one.** The draft only reordered
  `encrypt_and_send_existing` (`node.rs:1533`) + the megolm sender-chain `my_sender_key_save`. Both
  red-team lenses caught that **`deliver_kind_to_member` (`node.rs:3037-3069`)** — the outer DM
  transport for ALL group fan-out (kind=2 at `:3010`, kind=1 SKD at `:2960` and the rotation/control
  sites) — has the identical `ratchet_encrypt_and_wrap_bytes` (Ns++) → `send_request` → `persist_session`
  warn-only ordering. **Apply the same persist-before-send gate here** (gate `send_request` at `:3066`
  on persist success), else the F16 two-time-pad reuse stays live on the dominant send path.
- **Megolm group_send** (`node.rs:2964-3013`): persist `my_sender_key_save` and inspect its `Result`
  BEFORE fanning out the kind=2 envelope; on `Err`, `error!` + surface + `return` (no emission).
- **Offline path:** ensure WP-K's F32 (persist before queuing) actually lands — `try_send_or_queue`
  offline branch currently does no `persist_session` before `put_mailbox_drop_bytes`/`outbox_add`.
- **Optional hardening:** persisted monotonic high-water index; refuse to emit at index ≤ last-shipped.
- **Tests:** `save_session→Err` must abort BOTH `encrypt_and_send_existing` AND `deliver_kind_to_member`
  (no kind=1/kind=2 fan-out ciphertext on the wire); megolm `my_sender_key_save→Err` aborts fan-out.

## Steps (TLA L3)
1. **[crypto·GATE]** F15 ratchet `try_skipped` peek-then-remove + test.
2. **[crypto·GATE]** `persist_session → Result`; classify all call sites send-critical vs advisory.
3. **[crypto·GATE]** gate emission in `encrypt_and_send_existing`, `deliver_kind_to_member`, megolm `group_send`.
4. **[test]** F16 regression at every emission site.

## Residual / blocked
- Offline (F32) reuse window closes only when WP-K F32 lands — cross-WP dependency noted.
- Blocked on M0 for impl + tests; crypto-gates on steps 1-3.
