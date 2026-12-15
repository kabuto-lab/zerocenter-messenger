# HTTPS camouflage FINISH — журнал

Статус: **SINGLE_ORIGIN_EDGE_LIVE on 46.21.250.147** (02.11.2026).
Off-box WSS+Noise Identify **PASS**. 45.x deferred. Dual-origin **NOT PASS**.
Signed `https_endpoints` **PUBLISHED** (1 origin, sha256 `88c2b55d…`, 02.11 evening).
Crypto/profile/keys/PeerId сохранены. Браузеры не открывались.

| Шаг | Статус | Evidence |
|---|---|---|
| F01–F07 | LOCAL_VERIFIED (prior) | HC04–HC12 |
| F08 | **SINGLE_ORIGIN_EDGE_LIVE (46)** | [HC13_SINGLE_ORIGIN_46.md](../HTTPS_CAMOUFLAGE/evidence/HC13_SINGLE_ORIGIN_46.md) |
| F09 | LOCAL_VERIFIED + Linux on 46 | `sha256=43d0e289…` `--features https-transport` |
| F10 | **PARTIAL PASS** (single-origin) | edge + off-box WSS Identify PASS; signed `https_endpoints` published on 46 |

## Shipped on 46 (Zomro)

- ME55 `--features https-transport` → `/opt/me55/current` → `versions/43d0e289…`
- `me55-relay@standby` drop-in: Legacy `:4001` + ingress `127.0.0.1:19443` + `--https-external` typed WSS
- PeerId `12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1` unchanged
- nginx limits + transport location in `etoii.conf`; `nginx -t` + reload OK
- Smoke: TLS1.3/ALPN/426/101/405 + Legacy Noise Identify PASS (re-checked 02.11)
- **Off-box WSS+Noise Identify PASS** via Windows hosts → 46 (see hc15-finish-20261102)
- Flaky lib test `lost_applied_after_receiver_commit…` still FAIL (timeout)

## Pending / out of scope

- Second independent HTTPS origin (45 deferred) — dual **NOT** claimed
- Browser fingerprint equality — NOT_TESTED
- Manifest rollback backup: `/var/backups/me55/manifest-p12-20261102T121232Z.*`

## Optional Win GUI rebuild (02.11)

- `cargo build --release --features gui --bin ME55AGUI` → EXIT 0 (~11m36s)
- `target/release/ME55AGUI.exe` SHA256 `17b233f785fcbd18dd9316656903fd93cdeade7f743e81a2e035032fdf88fb62`
- Evidence: `../HTTPS_CAMOUFLAGE/evidence/hc15-finish-20261102/ME55AGUI_BUILD.md`

## Owner test pack (02.11 evening) — UI rename + fresh builds

- GUI copy: **«Прямое»** / **«Через веб»** (`dist/app.js`); wire `legacy`/`https_only` unchanged
- Edge re-check 46: GET `/me55/transport/v1` → **426**, Upgrade → **101**; live `https_endpoints` still **0**
- `ME55AGUI.exe` SHA256 `8306f139472220372f71726ed87d98273747b666b53b5deb814253b21de65b95`
- APK `ME55-0.1.0-hc15-20261102-arm64-x86_64.apk` SHA256 `6b918c2fea8765d2eab94be6ccbe76a90b3578e6fe6f33e992d43c13050b2a96`
- Owner pack: `PUB/HTTPS_CAMOUFLAGE_FINISH/HC15-20261102/` + `TEST.md` (RU)
- Signed live publish of `https_endpoints`: **DONE** (1 endpoint; public fetch validated)

## 06.12.2026 — «Через веб» снова работает; исправлен Connect

- **Найдено (проверено запуском):** подписанный manifest истёк 26.11.2026 (`expires_at=1795697202`). В HttpsOnly endpoints брались только из него → клиент стартовал с нулём маршрутов (`Signed bootstrap manifest unavailable: manifest expired…`, ни одного dial).
- **Исправление 1:** `bootstrap::DEFAULT_HTTPS_ENDPOINTS` / `default_https_endpoints()` — вшитый owner WSS/443 ingress (этоии.рф, `/me55/transport/v1`, PeerId standby 46). Используется в `seed_recovery.rs` только для `ManifestSource::Production`, только при HttpsOnly и только если signed discovery не дала ни одного https_endpoint. Explicit owner grant (D04): TLS-проверка + Noise PeerId pin; raw fallback нет; срок manifest не ослаблен (D08). Тест `built_in_https_endpoints_are_canonical_pinned_wss_443`.
- **Исправление 2 (причина «flaky» `lost_applied_after_receiver_commit…`):** `NodeCommand::Connect` в работающем event loop вызывал `connect_to_peer`, который искал уже вынутый `self.swarm` → «Swarm not initialized», dial не выполнялся (ручной адрес/CLI `connect` не работали в обоих режимах). Теперь `dial_manual_route(&mut swarm, …)`. Тест проходит за ~12 s.
- **Проверки (Linux, Rust 1.97, источник = рабочее дерево 06.12 + эти правки):** lib `--features https-transport,webbridge` **442/442**; https_* интеграционные — все PASS кроме `ipv6_raw_plain_…` (нет IPv6 в стенде, не продукт); two_node_e2e 21/21, relay_recovery 3/3, profile 4/4, mailbox_keeper_e2e 7/7 (вкл. 40 offline DM).
- **Живой тест (VM на ПК владельца, реальный интернет, при истёкшем manifest):** два свежих HttpsOnly CLI-клиента → WSS 443 этоии.рф → Noise Identify standby → relay circuit → DM «Привет через веб 443» расшифрован получателем.
- **Осталось:** пересобрать Windows EXE / APK с этими правками; переподписать manifest (нужен owner key); второй origin (45) — DOWN; browser fingerprint — NOT_TESTED.
