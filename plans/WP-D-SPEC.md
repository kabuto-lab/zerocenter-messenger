# WP-D — docs & hygiene: implementation spec (gate-ready)

> Closes F26 (sealed HKDF info not namespaced), F27 (scramble §17 doc drift), F28 (deniable-sealed
> sender-auth regression test), plus the Windows-ACL gap and the §27 doc-scope extension surfaced by
> WP-W. Orchestrator-authored (docs/const/test — no adversarial verify needed), 2026-06-08.
> Impl blocked on M0 only for the parts that compile/test; pure-doc edits are M0-independent but
> still want a human glance on the crypto domain-separator rename.

## Items

### F26 — sealed-sender HKDF info string namespacing  *(crypto·GATE)*
- **File:** `src/crypto/sealed.rs:62`.
- **Change:** rename `HKDF_INFO = b"chacha-key-nonce"` → `b"ME55-sealed-key-nonce-v1"` so all sealed-layer
  tags live in the `ME55-*-v1` namespace (the salt `ME55-sealed-sender-v1` already does).
- **⚠ This is a domain-separator change** → it alters the derived sealed key, so it is **at-rest /
  wire-affecting for sealed envelopes**: a renamed-info node and an old node derive different keys.
  Pre-release this is free (no deployed peers); land it in the same wire-bump window as WP-W/WP-G.
  Needs the crypto-gate. **Test:** `sealed_roundtrip_under_new_info` + a vector pinning the new tag.

### F27 — INVARIANTS §17 NTOR info-string doc drift  *(docs)*
- **File:** `audit/INVARIANTS.md` §17.
- **Change:** reconcile the documented `zc-chacha-d2l-v1` / `zc-chacha-l2d-v1` to the actual code
  constants `ME55-chacha-d2l-v1` / `ME55-chacha-l2d-v1` (`scramble.rs:689,692`); pin them to a single
  named `const` referenced by both code and doc so they cannot drift again. No code-behavior change —
  F1 (per-direction separation) is genuinely fixed; this only fixes the spec text.

### F28 — deniable-sealed sender-auth regression test  *(test)*
- **File:** new test near the sealed/deniable handling (`src/core/node.rs` ~2306-2318 path).
- **Change:** add `deniable_sealed_mismatched_inner_sender_fails_ratchet_aead` — assert a deniable-sealed
  envelope whose inner `sender_pid` differs from the X3DH-bound session identity FAILS ratchet AEAD
  (locks the property that authenticity rests on the established session, against future refactors).
  No production change; correctness today was confirmed (F28 was Info).

### Windows ACL for identity.json  *(storage·GATE — Windows is a primary platform)*
- **File:** `src/core/identity.rs::save` (the `chmod 0600` is `#[cfg(unix)]`-only).
- **Change:** apply an explicit owner-only DACL on Windows (e.g. `SetNamedSecurityInfo` / a small ACL
  helper) so the "user-account boundary = identity boundary" assumption (INVARIANTS §13) actually holds
  on Windows, not just Unix. This was a 1/3 red-team flag (unconfirmed) but is cheap and Windows is the
  current primary target. **Test:** `identity_file_is_owner_only_on_windows` (cfg-gated).

### §27 doc-scope extension  *(docs — cross-ref WP-W)*
- **File:** `audit/INVARIANTS.md` §27 / `audit/CRYPTO.md`.
- **Change:** extend the downgrade-safety statement to explicitly cover the **PrekeyResponse-level**
  `pq_prekey` strip (not just first-message `ml_kem_ct`), and record the WP-W resolution (capability
  pinning + `pq_mandatory` cutover) + the honest 1.0.0 residual. Mirrors the F13 severity update.

## Ordered steps (TLA L3)
1. **[docs]** F27 §17 reconcile + named const. 2. **[docs]** §27 scope extension (with WP-W).
3. **[test]** F28 deniable-sealed regression. 4. **[crypto·GATE]** F26 sealed info rename (+ test/vector).
5. **[storage·GATE]** Windows DACL on `identity.rs::save` (+ cfg-gated test).

## Residual / blocked
- F26 + Windows-ACL compile/test on M0; pure-doc edits (F27, §27) are M0-independent.
- F26 is a domain-separator/wire-affecting change — bundle into the pre-release wire-bump window.
