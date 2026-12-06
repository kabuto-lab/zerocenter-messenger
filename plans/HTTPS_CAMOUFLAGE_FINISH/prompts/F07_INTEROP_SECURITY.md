# F07 — Interop / migration + security review (HC11 + HC12)

Читай `HC11_INTEROP_MIGRATION.md` и `HC12_SECURITY_REVIEW.md`.

## Сделать

1. HC11: Legacy↔HttpsOnly migration; old clients ignore `https_endpoints`; new
   HttpsOnly clients не dial raw defaults; application delivery unchanged.
2. HC12: read-only crypto/transport review (можно spawn crypto-sentinel / red-team
   subagents если доступны). Fix only confirmed findings; re-verify.
3. Candidate build after fixes. Evidence. Затем **F08**.