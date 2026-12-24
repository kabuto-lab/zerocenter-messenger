# R4 — метаданные и рисунок трафика (волна 1, ADR-ворота)

Файлы: `src/protocol/*` (только новые версии), `src/core/*` отправка/приём, `src/network/behaviour.rs` (ping/keepalive), `src/core/voice_pacing.rs`, тесты, `tests/https_measurements.rs`.
Читай: `audit/CRYPTO.md` (sealed sender), `plans/HTTPS_CAMOUFLAGE_CLOSEOUT/stages/C5_TRAFFIC_SHAPE.md`, `plans/VOICE_MESSAGES/reports/V3.md`.

- ADR: sealed sender по умолчанию для DM и mailbox (keeper не знает отправителя), padding всех сообщений до ступеней, случайный джиттер keepalive/ping вместо ровных 15 с, cover traffic — только оценка. Совместимость со старыми клиентами и новая версия протокола, если нужна.
- Режим соединения по умолчанию: предложи «Авто» — сначала «Через веб», при недоступности — «Прямое» только если пользователь не запретил; или «Через веб» по умолчанию. Обоснуй цифрами задержек/надёжности.
- Отрицаемость (deniability): оцени включение `deniable_dm` по умолчанию и цену для групп/mailbox; реализация — только после ворот.
- Замеры HC09 Full: 30/100/900 с, размеры и интервалы до/после, сравнение с обычным HTTPS-сайтом. Цифры в отчёт.
