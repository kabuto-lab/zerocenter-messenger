# F02 — Local HTTPS ingress harness (добить HC05)

Читай `HTTPS_CAMOUFLAGE\prompts\HC05_INGRESS.md` и `ops\https\*`.

## Сделать

1. Local Linux-or-Windows-compatible stand: nginx/caddy **или** документированный
   lab listener; exact `/me55/transport/v1` → loopback upstream; HTTP/1.1 Upgrade;
   no buffering/compression/redirect; non-upgrade → controlled refusal.
2. Same PeerId/process: raw Legacy listener не поднимать в HttpsOnly; privileged
   loopback только явно.
3. Public advertise только `/dns4/<host>/tcp/443/wss/.../p2p/<PeerId>` — никогда
   127.0.0.1/0.0.0.0 в external addrs.
4. Edge IP limits vs Noise peer quotas: измерить loopback aggregation; узкий fix,
   не выключать квоты глобально.
5. Health checklist отдельно: cert / WS 101 / Noise PeerId / reservation / keeper.
6. Evidence `HC05_INGRESS.md` + configs. Live VPS — только если доступ есть; иначе
   LOCAL_VERIFIED + EXTERNAL_BLOCKERS. Затем **F03**.