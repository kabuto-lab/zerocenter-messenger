# WP-W — PQ-downgrade hardening: implementation spec (gate-ready)

> Closes/mitigates F13 (pq_prekey-strip), F17 (prekey proto-id capability). Swarm design
> (design-panel A=transcript-binding vs B=signed-capability) + 3-lens verify + orchestrator
> consolidation, 2026-06-08. Verify came back 0/3 — but the lenses CONVERGED on a fundamental
> truth, not fixable edge cases, plus a load-bearing transport fact I then confirmed in code.
> **Status: design RESOLVED to a bounded answer + one human deployment decision (§4).**

## 0. Corrected threat model (load-bearing — confirmed in code, lowers F13 severity)

The prekey fetch is `request_response::cbor::Behaviour<PrekeyRequest, PrekeyResponse>` over
`/ME55/prekey/1.0.0` (`behaviour.rs:114,224`), carried **inside the Noise-secured libp2p
connection**. Noise XX authenticates the responder's static key (= PeerId); a relay forwards only
Noise ciphertext (ENTITY §6). **Consequences:**

- A passive/active **network or relay MITM cannot strip `pq_prekey`** from the PrekeyResponse
  without breaking Noise — they cannot impersonate the responder's PeerId.
- The realistic F13 strip actor is therefore a **malicious / old / colluding RESPONDER** that
  declines to offer PQ, or a **harvest-now-decrypt-later quantum** adversary recording a session
  the responder downgraded.
- **F13 severity reclassified High → Medium** (no live network-MITM downgrade; it is a
  capability-negotiation/pinning gap). Update `SELF_AUDIT.md` F13 accordingly.

This does NOT make F13 a non-issue: PQ exists precisely for harvest-now-decrypt-later, so a
responder silently establishing classical defeats the reason ML-KEM was added. It bounds *who* can
trigger it and *what* the fix must be.

## 1. Why the additive-field approaches cannot fully close it (verify result)

All three red-team lenses converged:

- **Signed-capability alone is itself strippable on a back-compat protocol.** `suites`+`capability_sig`
  are `#[serde(default)]` additive fields on `/ME55/prekey/1.0.0`; a malicious responder simply emits
  `suites=0` (= "I am a pre-capability peer") and the initiator cannot distinguish strip from a
  genuine old peer. **You cannot make an optional authenticator fail-closed on a protocol that
  permits its absence.**
- **Transcript-binding into the X3DH HKDF breaks legitimate classical fallback** — `build_x3dh_hello`
  has documented SOFT classical fallbacks (PQ encapsulate failure `node.rs:1457`; post-restart
  `cached_pq_prekeys` miss `node.rs:1443-1449`; soft-dropped prekey `node.rs:1161`). If the responder
  commits its static `pq=1`, these honest classical initiators get SK divergence → first-message AEAD
  failure (self-DoS). It also does **not** close the full-strip-to-classical case (both sides see
  `pq=0` → agree). **Drop the A-layer.**

## 2. The resolved fix

1. **Signed capability assertion (detection + TOFU pinning).** Responder signs
   `suites:u32` (CLASSICAL|OTPK|PQ) bound to its identity + the offered field bytes, via a new
   `PREKEY_CAP_SIG_DOMAIN = b"ME55-prekey-cap-v1"` (length-prefixed canonical encoding, ek
   length-prefixed). Initiator verifies; **and PINS** the highest capability ever seen (signed) for
   that PeerId in storage. A later response from the same identity that drops below the pinned
   capability (e.g. was PQ, now `suites=0`/classical) is **rejected/warned** — this is the meaningful
   protection: it catches a responder that downgrades *after* a genuine PQ contact, and any
   post-first-contact strip. (First-contact downgrade by a malicious responder is a TOFU limitation,
   closed only by §2.3.)
2. **`suites`↔field-presence consistency check.** When `suites != 0`, every asserted bit MUST have its
   field present and the cap-sig MUST verify over recomputed bytes; every present field MUST have its
   bit set (blocks transplant). A partial strip (bit set, field gone) fails closed.
3. **`/ME55/prekey/2.0.0` + `pq_mandatory` for hard closure.** A second prekey protocol that MANDATES
   the PQ field; `pq_mandatory` config rejects `suites=0`/classical. In a uniform deployment this is
   the only path that makes first-contact downgrade impossible — libp2p negotiation fails cleanly
   rather than ever silently classical. This is the real F17 lever.
4. **Docs:** extend INVARIANTS §27 to explicitly cover the PrekeyResponse path (not just first-message
   `ml_kem_ct`), and state the 1.0.0 residual honestly.

## 3. Ordered steps (TLA L3)

1. **[crypto·GATE]** `identity.rs`: `PREKEY_CAP_SIG_DOMAIN`, suite consts, `prekey_capability_signing_bytes` (canonical, length-prefixed), `sign_prekey_capability`.
2. **[wire·GATE]** `behaviour.rs`: add `#[serde(default)] suites:u32` + `capability_sig: Option<[u8;64]>` (reuse existing `serde_opt_arr64`, `serde_helpers.rs:61`) to PrekeyResponse.
3. **[wire]** `node.rs` responder send (~1092-1116): set `suites`/`capability_sig` matching offered fields.
4. **[crypto·GATE]** `node.rs` initiator verify (~1232-1259): cap-sig verify + `suites`↔field consistency (a/b/c checks); reject on mismatch.
5. **[storage]** persist per-PeerId pinned capability (new column/table + `user_version` migration); `node.rs` rejects a sub-pin downgrade. *(TOFU pinning)*
6. **[wire·GATE]** `behaviour.rs`/`config.rs`: register `/ME55/prekey/2.0.0` (ProtocolSupport::Full alongside 1.0.0) + `pq_mandatory` flag that rejects `suites=0`.
7. **[crypto]** `node.rs`: do NOT add transcript binding (A-layer dropped — documented).
8. **[test]** regression suite (§5). **[docs]** INVARIANTS §27 scope + SELF_AUDIT F13 severity → Medium.

## 4. Open decision (HUMAN — deployment/product call)

**When does `/ME55/prekey/2.0.0` + `pq_mandatory` become the default?** This is the only path that
closes first-contact downgrade, but it is a **flag-day**: a mandatory-PQ node cannot talk to any
1.0.0 peer. Pre-release (no userbase, `MAINTAINER_PUBKEY` placeholder) is the cheapest moment to make
it default. Options: (a) ship `pq_mandatory=true` default now (clean, breaks nothing since no
deployed 1.0.0 peers); (b) ship capability-pinning on 1.0.0 now + `pq_mandatory` opt-in, cut over
later. **Recommend (a)** given pre-release status. Needs your call + crypto-gate on Step 1/4.

## 5. Regression tests

- `responder_with_pq_signs_capability` · `cap_sig_tamper_or_field_transplant_rejected`
- `partial_strip_bit_set_field_gone_fails_closed`
- `pinned_pq_peer_later_classical_response_rejected` (the TOFU protection)
- `pq_mandatory_rejects_classical_suites0` · `prekey_2_0_0_negotiation_fails_against_1_0_0_when_mandatory`
- `honest_classical_fallback_still_works` (encapsulate-fail / cache-miss — proves A-layer was rightly dropped)
- `old_peer_suites0_first_contact_still_interops` (back-compat, non-mandatory mode)

## 6. Residual / blocked

- **1.0.0 first-contact downgrade by a malicious responder is NOT closed** without `pq_mandatory`
  (TOFU limitation). Documented; this is inherent to capability negotiation, not a fixable bug.
- **A-layer dropped** — accepted; the transcript approach traded a self-DoS for no full-strip closure.
- **Blocked on M0** for implementation + `cargo test --lib`; crypto-gate on Steps 1/4/6 + the §4 decision.
