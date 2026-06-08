# WP-N — network-trust hardening: implementation spec (gate-ready)

> Closes/mitigates F29 (PEX-eclipse), F30 (open-relay), F35 (min-version-inert). Swarm design
> (network + storage) + 3-lens verify (1/3 sound; **eclipse defense HELD**) + orchestrator
> consolidation, 2026-06-08. **Status: design CONVERGED** with F30 reframed + DNSADDR fix +
> migration allocation. Impl + `cargo test --lib` blocked on M0.

## 0. F29 eclipse defense — HELD by red-team (the core fix works)

- **Provenance-gated writeback:** `peer_cache_upsert` gains `source` ∈ {dialed-vetted, inbound, mdns,
  relayed, legacy, dnsaddr} + `dial_direction` + `subnet24`. ONLY outbound dials to a vetted seed
  (CliBootstrap / SignedManifest / HardcodedDefault) write `source='dialed-vetted'`; inbound/mDNS/
  relayed/ExistingPex are persisted with honest tags but **never returned by `recent_good`**.
  Promote-only on conflict (a Sybil inbound cannot demote a vetted row).
- **Rank manifest above PEX:** move the signed-manifest block before the PEX read in the seed list
  (first-insert-wins in the `seen` set) so a verified manifest always outranks a poisoned cache.
- **Per-/24 diversity quota (authoritative in storage):** `recent_good` uses
  `ROW_NUMBER() OVER (PARTITION BY COALESCE(subnet24, hex(peer_id)) …) <= PER_SUBNET_SEED_CAP` (2–3);
  `trim` reserves a vetted quota instead of pure-LRU. A 50-row attacker /24 yields ≤ cap seeds.
  Result: the F29 PoC (50 Sybil inbound evict all seeds + outrank manifest) no longer works.

## 1. F30 relay — REFRAMED (red-team corrected the premise)

The original "contacts-only ACL" is **wrong**: a public-good relay VPS (`config.rs:32-41`) is a
stranger to both the NAT'd reserver and the circuit-opener — their contact relationship is with each
other, not the relay. Keying on the operator's contacts breaks the entire M3 internet path. And libp2p
0.53's relay reservation/circuit messages have **no application field** to carry an obfs-token, so the
token escape hatch is unimplementable as drafted.

**Resolved design:** a relay-server node is **inherently open**; bound abuse, don't gate identity:

- Keep `enable_relay_server` relays **open by default** (do NOT break M3).
- Tighten `relay::Config` **duration + per-peer reservation/circuit caps** below the permissive default.
- Add a **GLOBAL accept-rate limit** on reservations/circuits (per-peer caps are defeated by free
  PeerId rotation in the accept-then-prune window — must be global, not per-peer).
- `relay_allow_contacts_only` becomes an **opt-in** for *private* relays only, OFF by default.
- **Deferred:** an obfs-token side-channel (request_response / identify agent-string) as a future
  closed-relay option — design separately; not a blocker for WP-N.
- This reframes F30 from "ACL bug" to "tune amplification/rate limits + document open-relay semantics
  in THREAT_MODEL." Severity stays as raised but the fix is rate-limiting, not authorization.

## 2. F35 min-version — HELD

Read `manifest.min_client_version` at the manifest-success arm; compare to `CARGO_PKG_VERSION`.
`enforce_min_version` defaults **false** (warn-only; refuse is opt-in); malformed floor errs-safe.

## 3. DNSADDR resilience fix (red-team regression catch)

Assign DNSADDR-reached peers a **served-but-non-vetted tier** (re-dialable) — OR explicitly accept
they are never cached-for-serving. As drafted they'd be un-tiered → never re-served, so on a network
where the hardcoded VPS (`bootstrap.rs:44`) is IP-blocked but DNSADDR worked once, the node loses its
last seed. With `MAINTAINER_PUBKEY=0` (signed tier dead) DNSADDR is one of only two live default
sources, so this is a live cold-start surface. **Decision: keep DNSADDR-reached peers re-dialable.**

## 4. 🔴 Cross-WP migration allocation (campaign-wide — fixes the collision)

The independently-designed specs collided: WP-G and WP-K both claimed `user_version 1→2`, WP-N assumed
`2→3`. **Canonical allocation (apply as a sequential ladder in `store.rs::open`, each step gated on its
own `< target` and applied in order so a v1 DB runs them all — never jump a version):**

| Step | Owner | Adds |
|------|-------|------|
| `1→2` | **WP-G** | `their_sender_watermarks`, `group_leave_watermark` |
| `2→3` | **WP-K** | `dek_fingerprint`, `prekeys_seen.prekey_gen`, `key_transitions` |
| `3→4` | **WP-N** | `peer_cache` source/dial_direction/subnet24 columns + indexes |

WP-K-SPEC and WP-G-SPEC version numbers updated to match. Each migration must be present & ordered;
gate strictly so a missing predecessor is detectable rather than silently skipped.

## 5. Ordered steps (TLA L3)

1. **[storage]** `peer_cache` CREATE-table new columns (fresh DB) + `subnet24_of` helper.
2. **[storage·GATE]** `user_version 3→4` migration (ALTER ADD COLUMN ×3, idempotent, one tx, after WP-K).
3. **[storage]** `peer_cache_upsert` provenance signature + promote-only; `recent_good` diversity quota; `trim` vetted-quota.
4. **[wire]** `node.rs` seed provenance tracking + writeback gating (outbound-vetted-only; DNSADDR served-tier).
5. **[wire]** seed-list re-rank (manifest above PEX).
6. **[wire]** `behaviour.rs`/`config.rs` relay `Config` duration+caps + global accept-rate limit; `relay_allow_contacts_only` opt-in OFF.
7. **[wire]** `bootstrap.rs` min-version read+compare (warn-only default).
8. **[ops]** generate real `MAINTAINER_PUBKEY` via `me55-tools` (signed tier is dead until then — the eclipse surface).
9. **[test]** regression suite (§6).

## 6. Regression tests

- `sybil_inbound_flood_cannot_evict_seeds_or_outrank_manifest` (F29 PoC) · `per_subnet24_seed_cap_enforced`
- `inbound_mdns_relayed_never_in_recent_good` · `vetted_row_not_demoted_by_sybil_inbound`
- `dnsaddr_reached_peer_remains_redialable` (the regression fix)
- `relay_open_by_default_serves_stranger_reserver` (M3 not broken) · `relay_global_rate_limit_bounds_sybil_rotation`
- `min_client_version_below_floor_warns` · `migration_v3_to_v4_atomic_and_idempotent` · `sequential_v1_db_runs_all_migrations`

## 7. Residual / blocked

- **Seed re-rank (manifest > PEX) — DEFERRED (2026-06-08).** Moot while `MAINTAINER_PUBKEY` is the
  zero placeholder: the signed-manifest tier never contributes, so its rank vs PEX is irrelevant. The
  active eclipse defense is the **outbound-only + per-/24** PEX filter (shipped). Re-rank becomes
  worth doing once a real maintainer key is generated (ops) and the manifest tier goes live; it's a
  small seed-list reorder (move the PEX read after the manifest insert) at that point.
- **F30 global accept-rate limiter** beyond the per-peer `relay::Config` caps is not added (libp2p
  0.53 has no pre-admission hook); the per-peer caps + byte/duration limits bound amplification.

### (original residual notes)

- Public relay is inherently open (metadata-visible to operator; content E2EE). Documented, not a bug.
- Closed-relay obfs-token transport deferred to a separate design.
- With `MAINTAINER_PUBKEY=0` the signed tier never contributes — generate a real key (ops, §5.8).
- Blocked on M0 for impl + tests.
