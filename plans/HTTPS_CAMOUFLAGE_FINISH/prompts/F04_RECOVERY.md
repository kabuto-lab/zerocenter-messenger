# F04 — Recovery / failover (HC07)

Читай `HTTPS_CAMOUFLAGE\prompts\HC07_RECOVERY.md`.

## Сделать

1. HttpsOnly: недоступный ingress → visible degraded + durable queue; **no raw fallback**.
2. Failover между signed WSS endpoints (primary/standby) с backoff/jitter из design.
3. Policy switch Legacy↔HttpsOnly: закрыть несовместимые listeners/conns, пересобрать
   routes, затем статус strict-active; ProfileLock без параллельного второго node.
4. Точный wire: typed errors (`ingress_unavailable`, `tls_*`, `policy_denied`…) —
   не маскировать под BadAEAD/session_reset.
5. Tests: kill ingress, rotate endpoint, reconnect, queued DM flush after restore.
6. Evidence `HC07_RECOVERY.md`. Затем **F05**.