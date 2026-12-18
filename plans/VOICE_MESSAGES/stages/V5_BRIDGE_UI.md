# V5 — связка интерфейса с ядром (волна 2)

Старт после ворот владельца. Прочитай `../00_PLAN.md`, `../01_RULES.md`, `reports/V0_ADR.md`, `reports/V1.md`, `src/gui/app.rs`, `src/webbridge.rs`, `src/webbridge_tests.rs`, `tauri.conf.json`, `capabilities/`, `dist/app.js`, `dist/voice.js`.

Задача:
- Tauri-команды и webbridge-команды из отчёта V1 поверх API V4 (V4 идёт параллельно: договорись через типы из V0; до готовности V4 — feature-gated заглушка с честной ошибкой). Передача байт без base64-раздувания там, где Tauri позволяет; webbridge — частями в пределах `MAX_REQUEST_BYTES` 64 KiB, не поднимая этот лимит.
- CSP: добавить минимально `media-src 'self' blob:`; ничего шире. Проверить, что XSS-правила app.js (esc) соблюдены для имени файла/длительности.
- Подключить `voice.js` в `dist/app.js`, статусы доставки голосового в общем рендере пузырей, повтор без перекодирования.
- Тесты: `webbridge_tests.rs` (лимиты частей, авторизация), `tests/ui_voice.cjs` + `tests/ui_delivery.cjs` зелёные, `node --check`.
