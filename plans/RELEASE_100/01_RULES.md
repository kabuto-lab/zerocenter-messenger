# Правила для каждого агента

1. Только свой worktree `E:\__Qwen1\ME55-release\Rx` и только свои файлы (таблица в stage-файле). Нужна правка в чужом — опиши в отчёте.
2. Браузеры не открывать (никакие, включая headless). UI — Node VM-фикстуры по образцу `tests/ui_delivery.cjs`.
3. Не трогать `C:\Users\a\.me55`, реальные профили `%LOCALAPPDATA%\ME55\main` и прочие, `identity.json`, keystore, ключ подписи manifest. Тестовые профили — временные.
4. Серверы (45.9.40.37, 46.21.250.147, любые новые), SSH, DNS, nginx на проде — только по явному «да» владельца на конкретную команду. До этого — шаблоны, скрипты, dry-run, Docker-стенды.
5. Push запрещён без явного разрешения владельца (репозиторий публичный). Коммиты — в свою ветку.
6. Основная копия `E:\__Qwen1\ME55`: без `reset --hard`, `clean`, `stash`.
7. Крипто и wire — по `ENTITY.md`: сначала ADR в `reports/Rx_ADR.md`, реализация за feature-флагом или новой версией протокола, включение — после ворот владельца. Старые клиенты не должны падать.
8. Сборка: из cmd `call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"`, `set CARGO_INCREMENTAL=0`, свой `CARGO_TARGET_DIR`. `target\debug` в основной копии — сломанная junction. Android: `vendor\libp2p-websocket\build\env.ps1`, затем `cargo tauri android build --apk --ci --target aarch64 x86_64 --features gui`, затем `ops\https\check-android-runtime.ps1`.
9. Базовая матрица перед отчётом:
   `cargo test --locked --lib --features browser-tls,webbridge`;
   `cargo test --locked --tests --features browser-tls,webbridge` (ipv6-тест без IPv6 — окружение);
   `node --check dist/app.js` и все `tests/*.cjs`; `cargo clippy --all-targets --features browser-tls,webbridge` без новых предупреждений.
10. Отчёт `reports/Rx.md`, первая строка `STATUS: DONE | PARTIAL | BLOCKED | NEEDS_OWNER`. Что сделано, команды и точные результаты, что не проверено, что нужно от владельца/других потоков. Не писать «работает» про то, что не запускалось.
11. Владельцу — по-русски, коротко, простыми словами.
