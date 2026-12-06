# F03 — Signed discovery → first dial только WSS (добить HC06)

Читай `HTTPS_CAMOUFLAGE\prompts\HC06_SIGNED_DISCOVERY.md` и `src\network\bootstrap.rs`.

## Сделать

1. Startup order HttpsOnly: policy → fetch/verify manifest → canonicalize
   `https_endpoints` → build RelayRecovery/SeedRecovery/keeper routes → allow dial.
2. `DEFAULT_RELAYS` :4001 **не** делают first dial в HttpsOnly до discovery.
3. Precedence: explicit CLI/config > persisted policy > signed endpoints > defaults.
4. Negative fixtures: forged sig, bad host/path/peer, expired, duplicates, oversized,
   302 downgrade (redirect host must not be fetched).
5. Optional signed cache: original bytes+sig, re-validate on load; expired forbidden.
6. Publication tooling/example only — live URLs после F08/HC13.
7. Evidence `HC06_DISCOVERY.md`. Затем **F04**.