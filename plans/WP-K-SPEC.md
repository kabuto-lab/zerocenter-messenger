# WP-K — key/session lifecycle hardening: implementation spec (gate-ready)

> Closes F14 (silent-ephemeral-DEK), F31 (signed-prekey-never-rotates), F32 (offline-session-
> not-persisted), F33 (identity-never-revocable). Swarm design (crypto + storage) + 3-lens verify
> (1/3 sound; persist passed) + orchestrator consolidation with the two red-team fixes folded in,
> 2026-06-08. **Status: design CONVERGED.** Impl + `cargo test --lib` blocked on M0; crypto-gates noted.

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

## 7. Residual / blocked

- F33 transition trust bounded by the OOB distribution channel (disclosed).
- First message grows by one 32-byte pubkey + the cap is a wire bump — fine pre-release.
- Blocked on M0 for impl + tests; crypto-gates on steps 1/3/4/6/7/8/11.
