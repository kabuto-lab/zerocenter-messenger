# WP-K — key/session lifecycle hardening: implementation spec (gate-ready)

> Closes F14 (silent-ephemeral-DEK), F31 (signed-prekey-never-rotates), F32 (offline-session-
> not-persisted), F33 (identity-never-revocable). Swarm design (crypto + storage) + 3-lens verify
> (1/3 sound; persist passed) + orchestrator consolidation with the two red-team fixes folded in,
> 2026-06-08. **Status: design CONVERGED.** Impl + `cargo test --lib` blocked on M0; crypto-gates noted.

> Актуализация P07 (27.10.2026): исторический §2/остаток F31b ниже заменён
> разрешённым `P07_PREKEY_ROTATION_DESIGN.md` и INVARIANTS §40: current + до 8
> retained с фиксированными сроками, обе оси wire operands, sealed/repair v2,
> schema v8 и atomic scheduler. Одного previous/trial недостаточно. Проверки и
> границы принятия — COMPLETION_STATUS.md. Остальные старые статусы не являются
> подтверждением текущей сборки.

## 0. Single migration seam

All new at-rest state lands in ONE `user_version 2→3 (after WP-G's 1→2; see MASTER_PLAN migration allocation)` bump inside one transaction (extends the
existing block at `store.rs:255-274`): `dek_fingerprint` table, `prekeys_seen.prekey_gen` column,
`key_transitions` table. The rotating signed prekey (current+previous) stays in **identity.json**
(plaintext per INVARIANTS §13) as `#[serde(default)]` Option fields — NOT in SQLite.

## 1. F14 — fail-closed DEK + generation fingerprint

- **No silent ephemeral.** `load_or_create_dek(profile, allow_ephemeral) → DekHandle { dek, source:
  Keyring|Ephemeral }`. Both ephemeral arms (`keyring.rs:37-45,76-84`) return `Err` unless
  `--allow-ephemeral-dek` (new CLI flag, default false). NoEntry first-run path unchanged (legit fresh
  DEK). `entry.rs:55` propagates the `Err` (startup aborts) instead of `warn!`-and-continue.
- **DEK-generation fingerprint gate** (every open): `fp = HMAC-SHA256(dek, "ME55-dek-fingerprint-v1")`.
  Row present & `==fp` → proceed; `!=fp` → `Err` (refuse to open; replaces the F14 silent
  filter_map-skip-everything) unless `source==Ephemeral`. Row absent → see fix below.
- **🔴 red-team fix (legacy-DB silent-loss):** do NOT blindly seed the fingerprint on an absent row.
  If the DB is **non-empty** (any row in messages/ratchet_sessions/outbox/mailbox_drops), require a
  **trial-decrypt of one existing blob to SUCCEED** under the candidate DEK before seeding; if rows
  exist but none decrypt → `Err` (fail closed — a transiently-`NoEntry` keyring must not mint a fresh
  DEK and drop all history). Only a truly empty DB seeds unconditionally.
- **🔴 red-team fix (GUI error surface):** on `ME55AGUI.exe` (`windows_subsystem=windows`, no stderr)
  the fail-closed `Err` vanishes silently. Add an OS-level surface on the abort path (MessageBox or an
  on-disk `STARTUP_ERROR` marker) so the refusal is observable.
- Row-level `filter_map`-skip (INVARIANTS §10) **retained** for the same-DEK single-corrupt-row case.
- **Android (M4) note:** the Keystore DEK backend must honor the same fail-closed + fingerprint contract.

## 2. F31 — rotating signed prekey (current + previous)

- `SignedPrekey { gen:u64, created_at, secret, public, signature }`; `Identity` holds
  `current: SignedPrekey + previous: Option<SignedPrekey>`. Signed over the UNCHANGED
  `prekey_signing_bytes = "ME55-prekey-v1" || pub` (gen is NOT in signed bytes → never trusted from a
  peer for any security decision; responder always trial-decrypts).
- `rotate_signed_prekey`: zeroize the outgoing `previous` (ZeroizeOnDrop), `current → previous`, mint
  fresh `current` (gen+1). Trigger: 7-day schedule + on-demand. Retention ~14d (bounded FS window).
- Responder trial-decrypts the first message across its OWN `{current, previous}` (DH1/DH2 first operand).
- **🔴 red-team fix (initiator-rotation DH2 desync — wire change):** the signed prekey IS the static DH
  key; X3DH **DH2 = responder_spk · initiator_spk_pub** (`x3dh.rs:117`), and the responder gets
  `initiator_spk_pub` only from a possibly-rotated cache. If the initiator rotates after authoring an
  offline first-message, the responder computes DH2 with the wrong generation → permanent
  undecryptability. **Fix:** carry the initiator's signed-prekey **pubkey on the wire** in the first
  message (`x3dh_identity_pub` in `FirstMessageHello`/`EncryptedPayload`), verify its Ed25519 signature
  against the initiator's PeerId before use, and compute DH2 against the wire-carried operand — not the
  cache. This is a **wire bump** (cheap pre-release). ml_kem prekey does NOT rotate (internally consistent).

## 3. F32 — persist session before queuing offline ciphertext (verify PASSED)

In `try_send_or_queue` offline branch (`node.rs:1299-1325`), persist the X3DH session to disk in the
SAME transaction as the `outbox_add`, BEFORE the ciphertext is enqueued — so restart-then-drain
continues the same chain (closes the §16/§21 inconsistency). The persist lens confirmed no new
divergence when done transactionally.

## 4. F33 — identity key transition (Medium)

Recommend a signed **KeyTransition** record (new long-term key signs over old, old signs over new;
domain separator `ME55-key-transition-v1`; stored in `key_transitions`) over a docs-only limitation,
so trust can migrate after an identity-key rotation. Residual honestly disclosed: a transition signed
by an already-compromised old key is only as good as the out-of-band channel that distributes it.

## 5. Ordered steps (TLA L3)

1. **[crypto·GATE]** `keyring.rs` `DekHandle`/`DekSource` + fail-closed. 2. **[wire]** `cli.rs`
`--allow-ephemeral-dek`. 3. **[storage·GATE]** `entry.rs` propagate Err + thread `DekSource`.
4. **[storage·GATE]** `store.rs` single `user_version 2→3 (after WP-G's 1→2; see MASTER_PLAN migration allocation)` migration + fingerprint gate **with the
trial-decrypt-before-seed fix** + GUI error surface. 5. **[test]** rewrite the two wrong-DEK tests to
expect `open().is_err()`; keep a same-DEK single-corrupt-row skip test.
6. **[crypto·GATE]** `identity.rs` `SignedPrekey` current/previous + rotate + zeroize.
7. **[storage·GATE]** `identity.json` serde current+previous (migrate pre-rotation file → gen 0).
8. **[wire·GATE]** add `x3dh_identity_pub` to the first message + verify + DH2-against-wire-operand (bump).
9. **[crypto]** rotation scheduler (7d) + on-demand. 10. **[storage]** F32 transactional persist-before-queue.
11. **[crypto·GATE]** F33 KeyTransition records. 12. **[test]** regression suite (§6). **[docs]** §13/§26 notes.

## 6. Regression tests

- `keyring_unreachable_hard_fails_without_flag` · `allow_ephemeral_flag_permits_start`
- `wrong_dek_refuses_open_not_silent_skip` · `same_dek_single_corrupt_row_skipped` (§10 retained)
- `legacy_nonempty_db_under_wrong_dek_refuses_seed` (the 🔴 dek fix) · `empty_db_seeds_fingerprint`
- `rotated_prekey_first_message_decrypts_via_previous` (responder axis)
- `initiator_rotated_prekey_first_message_decrypts_via_wire_pubkey` (the 🔴 rotation fix)
- `restart_then_drain_continues_same_session` (F32) · `key_transition_double_sig_verifies_and_chains`

## 8. Implementation status (2026-06-08)

**Done + tested (169/169, aarch64 cross green):**
- **F14** ✅ fail-closed DEK (`DekHandle`/`DekSource`, `--allow-ephemeral-dek`) + fingerprint gate
  (`open_with_source`, `dek_fingerprint` table, trial-decrypt-before-seed). Committed `51c2616`.
- **F31a** ✅ identity rotation mechanism: `prev_x25519_*` + `x25519_gen` fields, `rotate_signed_prekey()`
  (zeroizes displaced previous), `signed_prekey_gen()`, `prev_x25519_public()`, `secret_for_prekey_pub()`,
  serde round-trip. *Dead until F31b wires it.*
- **F32** ✅ `try_encrypt_offline` now `persist_session` after the ratchet advance, before the caller
  queues the ciphertext (closes the F16-class reuse window on the offline path).

**F31b — GATED core-handshake + wire change (design ready; deferred to a focused pass with a
2-node integration test, which the lib suite cannot provide).** Precise design:
- X3DH (`x3dh.rs:10`): `DH1 = DH(init_ephemeral, resp_spk)`, **`DH2 = DH(init_identity_x25519, resp_spk)`**.
  Desync (A): initiator rotates its x25519 prekey → responder's *cached* `init_identity_x25519` is stale.
  Desync (B): responder rotates → initiator keyed against responder's *old* spk.
- **Fix A (wire):** add `#[serde(default)] x3dh_identity_pub: Option<[u8;32]>` to the first-message
  `EncryptedPayload` = the initiator's *current* x25519 prekey pub it used. Authenticated by the outer
  envelope Ed25519 sig (signed mode) / fail-closed via ratchet AEAD (deniable mode) — **no separate sig
  field needed**. Responder uses the wire pub for `initiator_identity_x25519` (falls back to cache when
  `None`, i.e. old peers — additive, no hard protocol bump).
- **Fix B (responder own side):** trial `responder_derive` with the current spk secret; on first-message
  AEAD failure, retry with `secret_for_prekey_pub(prev)` (F31a's retained previous).
- **Step 9 scheduler:** only ENABLE `rotate_signed_prekey()` (7d + on-demand, `save()` after) AFTER Fix
  A/B land — otherwise in-flight first messages during a rotation window break.
- **Integration test (M2+):** initiator-rotated → decrypt via wire pub; responder-rotated → decrypt via
  previous-secret trial. Cannot be covered by `cargo test --lib` (no 2-node harness).

**F33 — decision: document as an accepted v1 limitation NOW** (identity-key compromise is unrecoverable;
no rotation/revocation), recorded in `audit/SELF_AUDIT.md`. The signed `KeyTransition` record (§4) is
deferred as future work to avoid adding crypto surface mid-campaign.

## 7. Residual / blocked

- F33 transition trust bounded by the OOB distribution channel (disclosed).
- First message grows by one 32-byte pubkey + the cap is a wire bump — fine pre-release.
- Blocked on M0 for impl + tests; crypto-gates on steps 1/3/4/6/7/8/11.
