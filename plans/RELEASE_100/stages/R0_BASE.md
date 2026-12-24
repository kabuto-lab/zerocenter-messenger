# R0 — база (волна 0, один агент, в основной копии)

1. Закоммить текущие правки `wip/snapshot-2026-12-06` одним коммитом. Сделай `git bundle create D:\backup\me55-<дата>.bundle --all` (если D: нет — C:\Temp) и проверь `git bundle verify`.
2. Слей `voice/integration` в новую ветку `release/base` от этого коммита. Конфликты решай с сохранением обеих сторон; в коммит не попадают EXE/APK/ZIP (проверь `.gitignore`, бинарники из истории `voice/*` не тащить в `release/base`).
3. Почини старт голосовой сборки на Windows: ярлык «ME55 Голосовые» (`--profile voice`) — процесс выходит сразу, профиль не создаётся; `--profile voice-test` — окно есть, узел `node_failed`. Сними реальный вывод (`ME55AGUI.exe --profile voice > log 2>&1` с `RUST_LOG=info`, временный профиль `claude-r0`), найди причину, исправь. GUI должен показывать текст ошибки узла (сейчас `runtime_owner.rs` превращает её в `node_failed` без деталей) — добавь безопасную причину без секретов.
4. CI: `.github/workflows/ci.yml` сейчас требует clippy `-D warnings` при известном долге и не собирает GUI/APK. Сделай честный CI: lib+integration с `browser-tls`, Node-тесты, clippy без новых предупреждений (baseline-файл), сборка Windows GUI, Linux relay, Android APK (без подписи). Не пушить — только подготовить.
5. Ярлык «ME55 Messenger» в «Пуске» пользователя не трогай — опиши в отчёте, что он ведёт на 45 (`--relay`).
6. Базовая матрица из 01_RULES на `release/base`. Отчёт `reports/R0.md`. После этого оркестратор создаёт worktree волны 1 от `release/base`.
