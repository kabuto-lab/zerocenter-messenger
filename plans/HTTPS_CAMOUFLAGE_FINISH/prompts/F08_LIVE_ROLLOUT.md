# F08 — Live dual ingress + signed publication (HC13)

Читай `HC13_ROLLOUT.md`, `ops\https\RUNBOOK.md`, `EXTERNAL_BLOCKERS.md`.

## Инфраструктура владельца (разрешена пакетом)

- Primary: 45.9.40.37  
- Standby: 46.21.250.147  
- Discovery domain: этоии.рф  

## Сделать

1. Inventory SSH/nginx/certs/DNS. Не ломай корневой site auth вне exact ME55 locations.
2. Deploy transport location → loopback ME55; dual independent HTTPS origins
   (hostname+cert на каждом; IP:443 alone — fail).
3. Smoke: TLS1.3, WSS upgrade, Noise expected PeerId, reservation, keeper if role.
4. Signed manifest с реальными `https_endpoints`; publish; client first dial только WSS.
5. Rollback runbook проверен.
6. Если доступов нет: вся подготовка конфигов + один blocker list — не фейковый PASS.
7. Evidence `HC13_ROLLOUT.md`. Затем **F09**.