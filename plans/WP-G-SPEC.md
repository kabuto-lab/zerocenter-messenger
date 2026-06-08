# WP-G — group-control authority hardening: implementation spec (gate-ready)

> Closes F19/F20/F21/F22/F23 (audit/SELF_AUDIT.md). Produced by swarm design
> (2 rounds, 3-lens adversarial verify) + orchestrator consolidation, 2026-06-08.
> **Status: design CONVERGED.** Remaining validation = implementation + `cargo test --lib`
> (needs M0) and the human crypto-gate on Step 3 (see "Open decision").
> Design history: v1 broke 0/3 (rotation self-DoS, DB-brick migration, F18-atomicity);
> v2 fixed those, broke 0/3 on narrower edge cases; this spec folds in the v2 fixes.

## 0. Framing — ONE atomic change

F19+F20+F21+F22+F23 land **together** as a single TLA increment. They are interdependent:
the (epoch,gen) replay gate (F21) is only sound if `gen`/`epoch` are signature-bound (F19),
which requires the signed SKD that also delivers F22's epoch gate. Do NOT ship F21's gate
without F19's signed SKD — an unsigned `gen` is attacker-malleable and the gate is vacuous.

The currently-shipped SKD path is **unsigned** (`src/protocol/group.rs:179` "no inner
signature"; `verify_signature` returns `Ok(())` for SKD at ~321; `SenderKeyBundle` at
`megolm.rs:88-93` has no `gen`/sig; the node arm `node.rs:2775-2815` destructures `epoch: _`
and just calls `their_sender_key_save`). All of that is replaced here.

## 1. The converged design

- **F20 founder write-once.** `group_upsert` drops `founder_pid` from the `ON CONFLICT … DO
  UPDATE SET` clause (founder immutable after first commit) and uses `epoch = MAX(epoch,
  excluded.epoch)` (never lowers). The CreateGroup arm `group_get`-prechecks and returns a
  typed `FounderMismatch` (warn + return) when a row exists with a different founder — the
  re-CreateGroup never reaches SQL. Storage clause is defence-in-depth behind the precheck.
- **F19 signed SKD + version lever.** New `GROUP_CTRL_DOMAIN_SEPARATOR_V2 = b"ME55-group-ctrl-v2"`
  (byte-distinct from all §1 separators; v1 separator retained for create/update/leave — those
  signatures are untouched). `#[serde(default)] ver: u32` on every `GroupControl` variant
  (old peers ⇒ 0). `#[serde(default)] skd_sig: Vec<u8>` on SenderKeyDistribution.
  `canonical_skd_bytes = DOMAIN_V2 || "skd" || sender_pid_lp || ver_be(4) || verify_pub(32) ||
  group_id(32) || epoch_be(8) || gen_be(8) || chain_key(32) || index_be(4)`. New `verify_skd`
  (verify-BEFORE-install) is the **only** source of `gen`/`epoch` for the gate — never the raw
  wire field. Empty `skd_sig` ⇒ `BadSignature` in v2-strict.
- **F21 rotation counter + chain-identity gate.** `#[serde(default)] gen: u64` on `SenderKeyBundle`
  and `SenderChain`. `SenderChain::rotated(prev_gen)` = fresh chain_key + fresh Ed25519 keypair +
  index 0 + `gen = prev_gen.saturating_add(1)`. Gate (Step 3 below) keys on **chain identity**,
  not bare `(epoch,gen)` — see Open decision.
- **F22 epoch floor.** Reject SKD whose signed `epoch < stored group epoch`.
- **F23 Leave replay gate.** Per-`(group_id, member)` `group_leave_watermark`; reject a Leave whose
  `leaver_sig`-bound epoch ≤ stored. (Held sound across both verify rounds.)

## 2. Storage (no gate — not crypto/wire)

- **Schema (migration `user_version 1→2`):**
  `their_sender_watermarks(group_id BLOB, peer_id BLOB, epoch INTEGER, gen INTEGER, verify_pub BLOB,
  updated_at INTEGER, PRIMARY KEY(group_id,peer_id))` and
  `group_leave_watermark(group_id BLOB, member_pid BLOB, leave_epoch INTEGER, applied_at INTEGER,
  PRIMARY KEY(group_id,member_pid))`.
  > `verify_pub` column ADDED vs v2 to support the chain-identity gate (Open decision).
- **Migration placement (v1-bug fix):** the block goes **after all five Phase-5 group tables are
  created (~store.rs:444)**, NOT after the F12 block (~274) — else the backfill `SELECT … FROM
  their_sender_keys` raises "no such table" and bricks a fresh DB. Wrap CREATE + backfill +
  `PRAGMA user_version=2` in ONE `conn.transaction()` (atomic, fixes F18). Gate `user_version<2`.
- **Backfill (v2-fix):** `INSERT OR IGNORE … SELECT t.group_id, t.peer_id, 0, 0, t.verify_pub, now
  FROM their_sender_keys t` — **epoch floor 0**, not `COALESCE(groups.epoch,0)` (avoids dropping a
  legacy peer's in-flight lower-epoch bundles). `LEFT JOIN`/explicit floor so orphan rows get a
  defined watermark.
- **Atomic install accessor:** `their_sender_key_install_atomic(&self, …)` via
  `self.conn.unchecked_transaction()` writes the AEAD chain blob AND advances the watermark in ONE
  tx (fixes the F18-class divergence; keeps `&self` so the node arm needs no `&mut`).
- **Watermark floor accessor:** `their_sender_watermark_get → (epoch,gen,verify_pub)` returns a typed
  floor `(0,0,∅)` when absent — **never `unwrap`** (removes the remote panic-DoS).
- **Delete semantics (resolved conflict):** `their_sender_key_delete` **RETAINS** the watermark
  (closes remove+readd replay within the same group_id). `group_forget` cascade-DELETEs the
  watermark in the same tx (whole-group teardown — group_id gone, no readd vector).

## 3. The replay gate — Open decision (HUMAN CRYPTO-GATE)

The v2 `(epoch,gen)` strict gate had two holes: (a) can't bootstrap at epoch 0; (b) a sender that
loses its local chain row re-emits `gen=0` and gets permanently rejected (FS self-DoS). **Resolution
folded in here — gate on chain identity, which the red-team itself recommended:**

```
ACCEPT a verify_skd-authenticated bundle iff signed_epoch >= stored_epoch  (F22)
        AND ( watermark ABSENT                          // first-ever → accept-and-seed
            OR bundle.verify_pub != stored.verify_pub   // genuine NEW chain (rotation OR state-loss rejoin)
            OR bundle.gen        >  stored.gen )         // advance on the SAME chain
REJECT  same verify_pub AND gen <= stored.gen           // replay / rewind of the same chain
```

Because the SKD is now **signed** (F19), a new `verify_pub` is authentic — an attacker cannot mint
one without the sender's key, so accepting new-chain identity does not reopen replay, while
same-chain rewinds (the F21 attack) are still rejected. This simultaneously fixes bootstrap-at-0
(absent ⇒ accept-and-seed) and the state-loss self-DoS (new chain ⇒ new verify_pub ⇒ accepted).

> **Why this needs the gate:** it is the one genuinely cryptographic judgment in WP-G — confirm
> (i) `rotated()`/`new()` always mint a fresh `verify_pub`, (ii) no path installs a chain without
> `verify_skd` succeeding first, (iii) `gen` ordering is only relied on within a single `verify_pub`.

## 4. Ordered implementation steps (TLA L3)

1. **[storage]** `group_upsert` write-once + `epoch=MAX`; `FounderMismatch` typed error. *(F20)*
2. **[storage]** v2 migration (placement+atomic+backfill-floor-0) + watermark tables (incl.
   `verify_pub`) + `their_sender_watermark_get` floor accessor + `their_sender_key_install_atomic`
   + delete/forget semantics. *(F21/F22/F23 substrate)*
3. **[crypto·GATE]** `megolm.rs`: `gen` on `SenderKeyBundle`/`SenderChain`; `SenderChain::rotated`.
4. **[crypto·GATE]** `group.rs`: `DOMAIN_V2`, `ver`, `skd_sig`, `canonical_skd_bytes`, `verify_skd`.
5. **[wire·GATE]** `node.rs` CreateGroup arm: `group_get`-precheck + `FounderMismatch`. *(F20)*
6. **[wire·GATE]** `node.rs` SKD arm (2775-2815): `verify_skd` → F22 epoch floor → §3 chain-identity
   gate → `their_sender_key_install_atomic`. *(F19/F21/F22)*
7. **[wire·GATE]** `node.rs` Leave arm: `group_leave_watermark` epoch gate. *(F23)*
8. **[crypto·GATE]** sender rotation sites (`rotate_my_sender_chain_and_broadcast` ~3690) emit
   `rotated()` bundles with incremented `gen`, signed via `canonical_skd_bytes`.
9. **[test]** regression suite (§5).

## 5. Regression tests (must accompany the change; baseline 119/119 stays green)

- `f20_founder_takeover_poc_now_fails` · `group_upsert_founder_is_write_once` · `…never_lowers_epoch`
- `skd_unsigned_or_bad_sig_rejected` · `verify_skd_binds_gen_epoch_verify_pub` (tamper ⇒ BadSignature)
- `same_epoch_leave_rotation_ACCEPTED_when_watermark_idx_gt_0` (the v1-killer case)
- `prior_same_chain_bundle_replay_REJECTED`
- `state_loss_rejoin_new_chain_ACCEPTED` (the v2-killer case — new verify_pub)
- `first_ever_skd_at_epoch0_gen0_ACCEPTED` (bootstrap)
- `f22_stale_epoch_skd_rejected` · `f23_replayed_leave_after_readd_rejected`
- `migration_v2_atomic_on_fresh_and_legacy_db` · `…_idempotent` · `crash_between_chain_and_watermark_no_divergence`
- `their_sender_key_delete_RETAINS_watermark` · `group_forget_cascades_watermark`

## 6. Residual / blocked

- **Cross-version (ver=0 / old peer) interop:** old peers emit unsigned `gen=0` bundles; documented
  known limitation (mirror §27-style downgrade note in INVARIANTS §26). Acceptable pre-release
  (no deployed userbase; `MAINTAINER_PUBKEY` placeholder).
- **Blocked on M0:** every `[crypto/wire]` step needs `cargo test --lib` to verify, and the §3 gate
  needs the human crypto-gate. Until the toolchain exists this spec cannot be implemented or proven.
