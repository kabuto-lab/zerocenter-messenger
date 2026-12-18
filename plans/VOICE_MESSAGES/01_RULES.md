# Правила для каждого агента

1. Работай только в своём worktree `E:\__Qwen1\ME55-voice\Vx` и только в файлах своего потока (00_PLAN.md). Чужой файл нужен — опиши правку в отчёте, не делай её.
2. Не открывай браузеры (ни внешние, ни встроенные, ни headless). UI проверяется Node VM-фикстурами по образцу `tests/ui_delivery.cjs`.
3. Не трогай `C:\Users\a\.me55`, реальные профили `%LOCALAPPDATA%\ME55\*`, `identity.json`, keystore, ключ подписи манифеста. Тестовые профили — только временные каталоги.
4. Не делай push, не трогай серверы (45.9.40.37, 46.21.250.147), SSH, DNS, nginx на проде. `ops/` — только шаблоны и документы.
5. Не делай `reset --hard`, `clean`, `stash` в основной копии `E:\__Qwen1\ME55`. В своём worktree коммить по мере готовности в ветку `voice/Vx`.
6. Криптографию не менять: голос идёт тем же Double Ratchet / group sender chain, что и текст. Новые домен-сепараторы — только если ADR V0 их требует.
7. Сборка на Windows: перед cargo вызвать `"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"` (из cmd), `CARGO_INCREMENTAL=0`, `CARGO_TARGET_DIR=C:\Temp\me55-voice-Vx`. Каталог `target\debug` в основной копии — сломанная junction, не использовать.
8. Базовые проверки (после своих правок, до отчёта):
   - `cargo test --locked --lib --features browser-tls,webbridge`
   - `cargo test --locked --test two_node_e2e --test mailbox_keeper_e2e --test audit_regressions`
   - `node --check dist/app.js` и все `tests/*.cjs`
   Тест `ipv6_raw_plain_ws_quic_and_encoded_paths_are_denied_before_real_socket_io` падает без IPv6 — это окружение, не дефект.
9. Отчёт: `plans/VOICE_MESSAGES/reports/Vx.md` — что сделано, файлы, команды и их точные результаты, что не проверено, что нужно от других потоков. Первая строка: `STATUS: DONE | BLOCKED | PARTIAL`.
10. Пользователю пишешь по-русски, коротко. Не называй «работает» то, что не запускал.
